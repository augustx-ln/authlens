"""Extract bounded service evidence from a single cleartext transport segment."""

import re
import struct


HTTP_REQUEST = re.compile(rb"^(GET|HEAD|POST|OPTIONS|PUT|DELETE|TRACE|PATCH) ([!-~]{1,1024}) HTTP/1\.[01]$")
HTTP_STATUS = re.compile(rb"^HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?$")
SMTP_COMMAND = re.compile(rb"(VRFY|EXPN) +[!-~][^\r\n]*\r\n", re.IGNORECASE)
SMTP_REPLY = re.compile(rb"(?:^|(?<=\r\n))(252|502)(?: [^\r\n]*)?\r\n")
IRC_WELCOME = re.compile(rb"(?:^|\r\n):[^\x00-\x20]+ 001 [^ \r\n]+ :[^\r\n]*\r\n")
VNC_GREETING = re.compile(rb"^RFB [0-9]{3}\.[0-9]{3}\n")


def service_signal(payload, protocol, destination_port):
    if protocol == "TCP" and len(payload) >= 16:
        line = payload[:1100].split(b"\r\n", 1)
        match = HTTP_REQUEST.fullmatch(line[0]) if len(line) == 2 else None
        if match:
            path = re.split(rb"[?#]", match[2], maxsplit=1)[0]
            if path.startswith(b"/") and len(path) <= 160:
                return "http_request_observed", match[1].decode("ascii"), path.decode("ascii")

        if destination_port in (139, 445) and len(payload) >= 36 and payload[0] == 0:
            # NetBIOS session framing is used by SMB on both ports.
            length = int.from_bytes(payload[1:4], "big")
            if 32 <= length <= len(payload) - 4:
                signature = payload[4:8]
                if signature == b"\xffSMB" and not payload[13] & 0x80 and payload[8] == 0x72:
                    return "smb_negotiate_observed", None, None
                if (signature == b"\xfeSMB" and length >= 64 and payload[8:10] == b"\x40\x00"
                        and not payload[20] & 1 and payload[16:18] == b"\x00\x00"):
                    return "smb_negotiate_observed", None, None

    if protocol not in ("TCP", "UDP"):
        return None
    if protocol == "TCP":
        if len(payload) < 44 or not payload[0] & 0x80:
            return None
        length = int.from_bytes(payload[:4], "big") & 0x7FFFFFFF
        if not 40 <= length <= len(payload) - 4:
            return None
        payload = payload[4:4 + length]
    if len(payload) < 40:
        return None
    _, message_type, rpc_version, program, version, procedure = struct.unpack_from("!6I", payload)
    if message_type != 0 or rpc_version != 2:
        return None
    if program == 100000 and version in (2, 3, 4) and destination_port == 111:
        if procedure == 4:
            return "rpc_program_list_observed", None, None
        if procedure == 3:
            return "rpc_program_lookup_observed", None, None
    if program == 100005 and version in (1, 2, 3) and procedure == 5:
        return "nfs_export_list_observed", None, None
    return None


def smtp_commands(payload):
    end = min(len(payload), 4096)
    offset = 0
    while command := SMTP_COMMAND.match(payload, offset, end):
        action = "smtp_vrfy_observed" if command[1].upper() == b"VRFY" else "smtp_expn_observed"
        yield offset, action
        offset = command.end()


def service_replies(payload, source_port):
    line, separator, _ = payload[:2048].partition(b"\r\n")
    if separator and (status := HTTP_STATUS.fullmatch(line)):
        yield 0, "http_response_observed", int(status[1])
    elif source_port == 25:
        for status in SMTP_REPLY.finditer(payload, 0, min(len(payload), 4096)):
            yield status.start(), "smtp_reply_observed", int(status[1])
    elif source_port == 6667 and IRC_WELCOME.search(payload[:2048]):
        yield 0, "irc_welcome_observed", None
    elif 5900 <= source_port <= 5999 and VNC_GREETING.match(payload):
        yield 0, "vnc_greeting_observed", None
    elif source_port == 3306 and len(payload) >= 35 and payload[3:5] == b"\x00\x0a":
        length = int.from_bytes(payload[:3], "little")
        version_end = payload.find(b"\x00", 5, min(64, length + 4))
        if 31 <= length <= len(payload) - 4 and version_end > 5 and payload[5:6].isdigit():
            yield 0, "mysql_greeting_observed", None


def dns_reply(payload, protocol, source_port):
    if source_port != 53 or protocol not in ("TCP", "UDP"):
        return False
    if protocol == "TCP":
        if len(payload) < 14 or not 12 <= int.from_bytes(payload[:2], "big") <= len(payload) - 2:
            return False
        payload = payload[2:]
    return len(payload) >= 12 and bool(payload[2] & 0x80)
