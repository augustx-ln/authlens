"""Capture defender-side VMnet8 flow and DNS metadata for AuthLens."""

import ipaddress
import json
import os
import secrets
import sqlite3
import struct
import subprocess
import sys
import time
from collections import OrderedDict, defaultdict
from pathlib import Path
from urllib.request import Request, urlopen

from network_service_signals import dns_reply, service_replies, service_signal, smtp_commands

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_LAB = SCRIPT_DIR.parent.parent / "Harborline-Lab"
LAB = Path(os.environ.get("AUTHLENS_HARBORLINE_DIR", DEFAULT_LAB))
CONFIG = dict(
    line.split("=", 1)
    for line in (LAB / ".env").read_text(encoding="utf-8").splitlines()
    if "=" in line
)
TOKEN = CONFIG["LAB_INGEST_TOKEN"]
BIND_IP = str(ipaddress.ip_address(CONFIG["LAB_BIND_IP"]))
SNIFFER = Path(r"C:\Program Files (x86)\VMware\VMware Workstation\vnetsniffer.exe")
NAT_CONFIG = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "VMware" / "vmnetnat.conf"
CAPTURE = LAB / "authlens-vmnet8.pcap"
MAX_CAPTURE_BYTES = 16 * 1024 * 1024
FLOW_SECONDS = 5.0
NETWORK_BATCH_EVENTS = 250
OUTBOX_PATH = LAB / "authlens-vmnet8-outbox.sqlite3"
DNS_TYPES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 10: "NULL", 12: "PTR",
    15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY",
}


def vmware_gateway():
    for raw_line in NAT_CONFIG.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if line.lower().startswith("ip ="):
            return str(ipaddress.ip_interface(line.split("=", 1)[1].strip()).ip)
    raise RuntimeError(f"VMware NAT gateway was not found in {NAT_CONFIG}")


DEFENDED_IPS = {
    str(ipaddress.ip_address(value.strip()))
    for value in CONFIG.get("LAB_DEFENDED_IPS", BIND_IP).split(",")
    if value.strip()
}
DEFENDED_IPS.update({BIND_IP, vmware_gateway()})
SESSION_ID = secrets.token_hex(12)
SEQUENCE = 0
PENDING_FLOWS = defaultdict(lambda: [0, 0])
PENDING_SERVICES = {}
PENDING_DNS_FLOWS = {}
RECENT_SMTP_SEGMENTS = OrderedDict()
LAST_FLUSH = time.monotonic()
LAST_COLLECTOR_ERROR = None
NEXT_OUTBOX_RETRY = 0.0
OUTBOX_RETRY_DELAY = 1.0
LAST_OUTBOX_CHECK = 0.0
NEXT_HEARTBEAT = 0.0


def outbox_connection():
    connection = sqlite3.connect(OUTBOX_PATH, timeout=10)
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA synchronous=FULL")
    connection.execute(
        "CREATE TABLE IF NOT EXISTS pending_batches ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT NOT NULL)"
    )
    connection.commit()
    return connection


def post_metadata(path, payload):
    request = Request(
        "http://127.0.0.1:3000" + path,
        data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
        headers={"Content-Type": "application/json", "x-lab-token": TOKEN},
        method="POST",
    )
    with urlopen(request, timeout=2):
        pass


def send_heartbeat():
    global NEXT_HEARTBEAT
    now = time.monotonic()
    if now < NEXT_HEARTBEAT:
        return
    NEXT_HEARTBEAT = now + 15.0
    try:
        connection = outbox_connection()
        try:
            pending = connection.execute("SELECT COUNT(*) FROM pending_batches").fetchone()[0]
            head = connection.execute(
                "SELECT json_extract(payload, '$[0].observedAtMs') FROM pending_batches ORDER BY id LIMIT 1"
            ).fetchone()
        finally:
            connection.close()
        post_metadata("/api/sensors/heartbeat", {
            "sensor": "vmnet8",
            "pendingBatches": pending,
            "oldestQueuedMs": head[0] if head else None,
        })
    except (OSError, sqlite3.Error):
        pass


def drain_outbox(max_batches=8):
    global LAST_COLLECTOR_ERROR, NEXT_OUTBOX_RETRY, OUTBOX_RETRY_DELAY
    now = time.monotonic()
    if now < NEXT_OUTBOX_RETRY:
        return
    sent = 0
    while sent < max_batches:
        connection = outbox_connection()
        try:
            row = connection.execute(
                "SELECT id, payload FROM pending_batches ORDER BY id LIMIT 1"
            ).fetchone()
        finally:
            connection.close()
        if row is None:
            if LAST_COLLECTOR_ERROR:
                print("AuthLens collector restored; queued network telemetry delivered.", flush=True)
            LAST_COLLECTOR_ERROR = None
            NEXT_OUTBOX_RETRY = 0.0
            OUTBOX_RETRY_DELAY = 1.0
            return
        batch_id, payload = row
        try:
            post_metadata("/api/network-events", {"events": json.loads(payload)})
        except (OSError, ValueError) as error:
            message = str(error)
            if message != LAST_COLLECTOR_ERROR:
                print(f"AuthLens collector unavailable; telemetry queued locally: {message}", file=sys.stderr, flush=True)
                LAST_COLLECTOR_ERROR = message
            NEXT_OUTBOX_RETRY = time.monotonic() + OUTBOX_RETRY_DELAY
            OUTBOX_RETRY_DELAY = min(OUTBOX_RETRY_DELAY * 2, 30.0)
            return
        connection = outbox_connection()
        try:
            connection.execute("DELETE FROM pending_batches WHERE id = ?", (batch_id,))
            connection.commit()
        finally:
            connection.close()
        sent += 1
    NEXT_OUTBOX_RETRY = time.monotonic() + 1.0


def maybe_drain_outbox():
    global LAST_OUTBOX_CHECK
    now = time.monotonic()
    if now - LAST_OUTBOX_CHECK >= 1.0:
        LAST_OUTBOX_CHECK = now
        drain_outbox()


def queue_events(events):
    global SEQUENCE
    if not events:
        return True
    numbered = []
    next_sequence = SEQUENCE
    for event in events:
        next_sequence += 1
        numbered.append({
            **event,
            "sensorSessionId": SESSION_ID,
            "sensorSequence": next_sequence,
            "sourceSensor": "VMware VMnet8 defender sensor",
        })
    batches = [numbered[index:index + NETWORK_BATCH_EVENTS]
               for index in range(0, len(numbered), NETWORK_BATCH_EVENTS)]
    connection = None
    try:
        connection = outbox_connection()
        connection.executemany(
            "INSERT INTO pending_batches(payload) VALUES (?)",
            [(json.dumps(batch, separators=(",", ":")),) for batch in batches],
        )
        connection.commit()
    except sqlite3.Error as error:
        print(f"Cannot persist {len(events)} network events to the local outbox: {error}", file=sys.stderr, flush=True)
        return False
    finally:
        if connection is not None:
            connection.close()
    SEQUENCE = next_sequence
    drain_outbox()
    return True


def send(event):
    if not queue_events([event]):
        raise RuntimeError("Network event was not queued; stopping capture rather than silently dropping it")


def dns_question(payload, tcp=False):
    if tcp:
        if len(payload) < 2:
            return None
        length = int.from_bytes(payload[:2], "big")
        if length > len(payload) - 2:
            return None
        payload = payload[2:2 + length]
    if len(payload) < 12:
        return None
    _, flags, questions = struct.unpack_from("!HHH", payload)
    if flags & 0x8000 or questions == 0:
        return None
    labels = []
    offset = 12
    while offset < len(payload):
        length = payload[offset]
        offset += 1
        if length == 0:
            break
        if length > 63 or offset + length > len(payload):
            return None
        try:
            label = payload[offset:offset + length].decode("ascii")
        except UnicodeDecodeError:
            return None
        if not label or not all(char.isalnum() or char in "-_" for char in label):
            return None
        labels.append(label.lower())
        offset += length
    if not labels or offset + 4 > len(payload):
        return None
    query_type = int.from_bytes(payload[offset:offset + 2], "big")
    dns_type = DNS_TYPES.get(query_type)
    query = ".".join(labels)
    if not dns_type or len(query) > 253:
        return None
    return query, dns_type


def queue_service(flow_key, signal_key, at_ms, action, direction, **metadata):
    source, destination, source_port, destination_port, protocol = flow_key
    PENDING_SERVICES.setdefault((flow_key, signal_key), {
        "sourceIp": source, "destinationIp": destination,
        "sourcePort": source_port, "destinationPort": destination_port,
        "protocol": protocol, "direction": direction,
        "serviceAction": action, "observedAtMs": at_ms,
        **metadata,
    })


def observe(frame, observed_at_ms):
    if len(frame) < 34:
        return
    offset = 14
    ether_type = int.from_bytes(frame[12:14], "big")
    while ether_type in (0x8100, 0x88A8):
        if len(frame) < offset + 4:
            return
        ether_type = int.from_bytes(frame[offset + 2:offset + 4], "big")
        offset += 4
    if ether_type != 0x0800 or len(frame) < offset + 20:
        return
    version_ihl = frame[offset]
    if version_ihl >> 4 != 4:
        return
    header_length = (version_ihl & 0x0F) * 4
    if header_length < 20 or len(frame) < offset + header_length:
        return
    fragment = int.from_bytes(frame[offset + 6:offset + 8], "big")
    if fragment & 0x1FFF:
        return
    protocol_number = frame[offset + 9]
    source = str(ipaddress.ip_address(frame[offset + 12:offset + 16]))
    destination = str(ipaddress.ip_address(frame[offset + 16:offset + 20]))
    incoming = destination in DEFENDED_IPS
    if not incoming and (source not in DEFENDED_IPS or protocol_number != 6):
        return
    transport = offset + header_length
    packet_end = min(len(frame), offset + int.from_bytes(frame[offset + 2:offset + 4], "big"))
    source_port = destination_port = None
    payload = b""
    if protocol_number == 17:
        if len(frame) < transport + 8:
            return
        source_port, destination_port = struct.unpack_from("!HH", frame, transport)
        protocol = "UDP"
        udp_end = transport + int.from_bytes(frame[transport + 4:transport + 6], "big")
        payload = frame[transport + 8:min(packet_end, udp_end)]
    elif protocol_number == 6:
        if len(frame) < transport + 20:
            return
        source_port, destination_port = struct.unpack_from("!HH", frame, transport)
        tcp_header = (frame[transport + 12] >> 4) * 4
        if tcp_header < 20 or len(frame) < transport + tcp_header:
            return
        protocol = "TCP"
        payload = frame[transport + tcp_header:packet_end]
    elif protocol_number == 1:
        protocol = "ICMP"
    else:
        return

    flow_key = (source, destination, source_port, destination_port, protocol)
    complete_payload = payload and source_port and destination_port and not fragment & 0x2000
    if protocol == "TCP" and source in DEFENDED_IPS and complete_payload:
        tcp_sequence = int.from_bytes(frame[transport + 4:transport + 8], "big")
        for offset, action, status in service_replies(payload, source_port):
            key = (action, (tcp_sequence + offset) & 0xFFFFFFFF)
            metadata = {"serviceStatus": status} if status is not None else {}
            queue_service(flow_key, key, observed_at_ms, action, "outbound", **metadata)

    if not incoming:
        return
    PENDING_FLOWS[flow_key][0] += len(frame)
    PENDING_FLOWS[flow_key][1] += 1
    if complete_payload:
        if dns_reply(payload, protocol, source_port):
            PENDING_DNS_FLOWS[flow_key] = "dnsReply"
        if destination_port == 53:
            question = dns_question(payload, tcp=protocol == "TCP")
            if question:
                PENDING_DNS_FLOWS[flow_key] = "dnsRequest"
                query, dns_type = question
                send({
                    "sourceIp": source,
                    "destinationIp": destination,
                    "sourcePort": source_port,
                    "destinationPort": destination_port,
                    "protocol": "DNS",
                    "direction": "inbound",
                    "dnsQuery": query,
                    "dnsType": dns_type,
                    "bytesSent": 0,
                    "bytesReceived": len(frame),
                    "observedAtMs": observed_at_ms,
                })
        if protocol == "TCP" and destination_port == 25:
            tcp_sequence = int.from_bytes(frame[transport + 4:transport + 8], "big")
            for offset, action in smtp_commands(payload):
                signal_key = (action, (tcp_sequence + offset) & 0xFFFFFFFF)
                key = (flow_key, signal_key)
                previous = RECENT_SMTP_SEGMENTS.get(key)
                if previous is not None and observed_at_ms - previous <= 60_000:
                    continue
                RECENT_SMTP_SEGMENTS[key] = observed_at_ms
                RECENT_SMTP_SEGMENTS.move_to_end(key)
                if len(RECENT_SMTP_SEGMENTS) > 4096:
                    RECENT_SMTP_SEGMENTS.popitem(last=False)
                queue_service(flow_key, signal_key, observed_at_ms, action, "inbound")
        service = service_signal(payload, protocol, destination_port)
        if service:
            action, method, path = service
            metadata = {"httpMethod": method, "httpPath": path} if method is not None else {}
            queue_service(flow_key, service, observed_at_ms, action, "inbound", **metadata)


def flush_flows(observed_at_ms=None):
    global LAST_FLUSH
    events = list(PENDING_SERVICES.values())
    for (source, destination, source_port, destination_port, protocol), (byte_count, packet_count) in list(PENDING_FLOWS.items()):
        event = {
            "sourceIp": source,
            "destinationIp": destination,
            "protocol": protocol,
            "direction": "inbound",
            "bytesSent": 0,
            "bytesReceived": byte_count,
            "packetCount": packet_count,
            "observedAtMs": observed_at_ms or int(time.time() * 1000),
        }
        if source_port is not None:
            event["sourcePort"] = source_port
        if destination_port is not None:
            event["destinationPort"] = destination_port
        dns_flag = PENDING_DNS_FLOWS.get((source, destination, source_port, destination_port, protocol))
        if dns_flag:
            event[dns_flag] = True
        events.append(event)
    if events and not queue_events(events):
        raise RuntimeError(f"Could not durably queue {len(events)} network flows; the flow buffer remains in memory")
    PENDING_FLOWS.clear()
    PENDING_SERVICES.clear()
    PENDING_DNS_FLOWS.clear()
    LAST_FLUSH = time.monotonic()


def capture_cycle():
    if CAPTURE.exists():
        CAPTURE.unlink()
    process = subprocess.Popen(
        [str(SNIFFER), "/e", "/w", str(CAPTURE), "VMnet8"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    try:
        for _ in range(50):
            if process.poll() is not None:
                error = process.stderr.read().decode("utf-8", errors="replace").strip()
                raise RuntimeError(error or "VMware vnetsniffer exited before capture started")
            if CAPTURE.exists() and CAPTURE.stat().st_size >= 24:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("VMware vnetsniffer did not create its capture file")

        with CAPTURE.open("rb") as stream:
            header = stream.read(24)
            formats = {
                b"\xd4\xc3\xb2\xa1": ("<", 1_000),
                b"\xa1\xb2\xc3\xd4": (">", 1_000),
                b"\x4d\x3c\xb2\xa1": ("<", 1_000_000),
                b"\xa1\xb2\x3c\x4d": (">", 1_000_000),
            }
            if header[:4] not in formats:
                raise RuntimeError("VMware vnetsniffer produced an unsupported capture format")
            endian, fraction_divisor = formats[header[:4]]
            while process.poll() is None:
                maybe_drain_outbox()
                send_heartbeat()
                position = stream.tell()
                record = stream.read(16)
                if len(record) < 16:
                    stream.seek(position)
                    if (PENDING_FLOWS or PENDING_SERVICES) and time.monotonic() - LAST_FLUSH >= FLOW_SECONDS:
                        flush_flows()
                    if CAPTURE.stat().st_size >= MAX_CAPTURE_BYTES:
                        return
                    time.sleep(0.1)
                    continue
                seconds, fraction, included, _ = struct.unpack(endian + "IIII", record)
                if included > 1_048_576:
                    raise RuntimeError("VMware capture record exceeded the safety limit")
                frame = stream.read(included)
                if len(frame) < included:
                    stream.seek(position)
                    time.sleep(0.1)
                    continue
                observed_at_ms = seconds * 1000 + fraction // fraction_divisor
                observe(frame, observed_at_ms)
                if PENDING_FLOWS and time.monotonic() - LAST_FLUSH >= FLOW_SECONDS:
                    flush_flows(observed_at_ms)
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
        if PENDING_FLOWS or PENDING_SERVICES:
            flush_flows()
        try:
            CAPTURE.unlink()
        except FileNotFoundError:
            pass


def main():
    if len(TOKEN) < 32:
        raise SystemExit("LAB_INGEST_TOKEN is missing or too short")
    if not SNIFFER.exists():
        raise SystemExit(f"VMware vnetsniffer was not found: {SNIFFER}")
    print(
        f"Defender sensor watching VMnet8 targets {', '.join(sorted(DEFENDED_IPS))}; "
        "raw capture rotates at 16 MB and is not retained.",
        flush=True,
    )
    drain_outbox()
    while True:
        capture_cycle()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
