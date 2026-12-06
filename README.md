# AuthLens

AuthLens has a browser-based log analyzer and a local live security monitor. The Rust WebAssembly analyzer reads Windows Security `.evtx` files and Linux OpenSSH and auditd text logs. The optional Docker monitor collects lab and selected host telemetry, archives evidence in SQLite, and provides detection triage, threat hunts, reports, and endpoint exposure review.

**Try the web app:** https://augustx-ln.github.io/authlens/

**Reproduce the demo:** follow [DEMO.md](DEMO.md) for the browser sample and the optional local monitor. The live monitor runs on your laptop; the public GitHub Pages site provides file analysis.

## What it does

- Parses multiple Windows Security `.evtx` and Linux `.log`/`.txt`/auditd files together in one case.
- Parses Windows Security event IDs **4624/4625** (logons), **4672** (special privileges), **4698** (scheduled task creation), **4720/4722/4724/4725** (account lifecycle/password reset), **4728/4732/4756** (group membership additions), **1100/1102** (event logging shutdown/log clear), and **4719** (audit policy changes).
- Parses Linux OpenSSH sign-ins and `sudo` command records, plus auditd `ADD_USER`, `DEL_USER`, `ADD_GROUP`, `DEL_GROUP`, and `USER_CHAUTHTOK` records.
- Flags repeated failures for one account, password-spray patterns across accounts, and a successful login after related failures.
- Shows privileged use and account changes as timeline activity; account creation and group additions also create informational review findings.
- Shows an event timeline, searchable/filterable event table, finding details, and JSON/CSV export.
- Includes a synthetic log sample so the demo works without access to real systems or data.
- Runs a local monitor with capture sessions, archived event search, saved hunts and bookmarks, finding triage, ATT&CK-aligned reports, rule settings, and sensor and asset coverage.
- Inventories local Windows software and selected Firewall and Defender checks; imported OSV-Scanner reports add project dependency vulnerability matches. Windows application names alone are not matched to CVEs.

## Two-minute browser demo

Open the [web app](https://augustx-ln.github.io/authlens/) and choose **Open sample report**. Read a finding's evidence, search the event stream for its account or source address, then export the report as CSV or JSON. The bundled logs are fictional. For a live monitor demo and an EVTX round trip, follow [DEMO.md](DEMO.md).

![AuthLens sample investigation with fictional log data](docs/sample-report.png)

## Privacy and limits

The deployed site is static. The selected log file is read by the browser and passed to the Rust WebAssembly analyzer in the same tab; the public site has no backend, analytics, or log upload endpoint. It does not store log contents in browser storage. The optional Docker monitor stores its capture history in SQLite in a local Docker volume. Use only logs you are permitted to analyze, and avoid putting employer or customer data in public issue reports.

The combined case is limited to 25 MB and analysis is capped at 100,000 events. The report retains all parsed events and caps findings at 500, prioritizing high and medium severity first. Detection thresholds are intentionally simple and can produce false positives or miss activity. Findings are investigation leads, not proof of compromise. The Linux parser targets common OpenSSH/sudo messages and selected auditd record types; syslog timestamps have no year or timezone, so AuthLens uses the current year and displays them in the browser's local timezone. Auditd coverage depends on the host recording those event types. Windows event collection depends on the relevant audit policies being enabled. Other event types and formats are ignored.

## Run on Windows

Install Node.js 22 or newer and Rust. The Rust toolchain for Windows needs the Microsoft C++ build tools; the `wasm32-unknown-unknown` target and `wasm-pack` are also required.

From the repository root in PowerShell:

```powershell
rustup target add wasm32-unknown-unknown
cargo install wasm-pack
.\scripts\build-wasm.cmd
Push-Location web
npm ci
npm run dev
Pop-Location
```

Open the local address printed by Vite. The generated WebAssembly package is intentionally built from the Rust source rather than checked into the repository.

## Docker lab: Kali to container

The public lab puts a lightweight target web page and seven TCP probe ports in a Docker container. AuthLens records connections and HTTP requests as they arrive. The deliberately vulnerable Harborline Bank is a separate private project and is not included here. The base Compose file publishes only the monitor on Windows `localhost:3000`. The standalone target ports are opt-in through `compose.target.yaml`; `scripts/start-lab.ps1` includes that file. Harborline instead uses its Windows VMnet8 proxy for ports 8080–8087, so a normal monitor rebuild cannot take those ports. Network and web monitoring work without Windows event-log collection.

The Docker volume stores new events and finding updates in SQLite. The live view shows the latest 1,500 events from the active capture, while **Capture sessions** separates the current live capture from saved investigations. Starting a new capture closes the current one into Investigations and starts its event count at zero; a monitor restart keeps the active capture and its count. Each saved capture retains its events for review, notes, and outcome. You can archive it, resume it as the active capture, or delete it together with its captured events and finding history. Event sequence numbers remain global so event ordering stays clear across captures. Events that had already left the old 500-event window before the SQLite archive was installed cannot be recovered. Archive storage grows with traffic, so keep the Docker volume within your available disk space.

The dashboard shows HTTP/TCP/UDP/ICMP and optional DNS/Windows host metadata, findings, and a searchable event stream. The monitor UI is published only on Windows `localhost:3000`. In the private VMware lab, a defender-controlled VMnet8 sensor submits network metadata over localhost; the collector is not exposed to Kali. New traffic briefly animates the source-to-target path and incoming rows; changed findings are highlighted. Motion follows the system reduced-motion setting by default and can be changed with **Motion on/off** in the live detection panel. Select a finding and choose **View related events** to filter the stream to retained events associated with its rule. Search supports plain text and field filters such as `source:192.0.2.10 actor:ava action:login_failed status:401`; terms are combined. **Freeze view** holds the displayed snapshot while collection continues; **Resume live** shows the latest data and the number of new events. The graph uses retained events, so high-volume traffic can replace older events before the 15-minute window ends (8 minutes on narrow screens).

An instrumented local target can send authenticated audit events with an action, actor, target, outcome, reason, User-Agent, request duration, transfer amount, and optional source sensor. Failed sign-ins may include a 128-bit keyed HMAC fingerprint of the username/password pair; the secret key exists only in the private target process and rotates on restart. Neither passwords nor password hashes are recorded or sent. The event stream and detail drawer show safe metadata, and it is included in EVTX export. Raw session cookies, SQLi input, and PowerShell script text are withheld. A trusted listener on the Windows lab adapter captures the socket peer IP before Docker Desktop forwards traffic. A separate PowerShell sensor sends allowlisted host-event metadata. The deliberately vulnerable target and Kali packet sensor are local components and are not included in this public repository. Container-only events can still show a Docker gateway address; an observed peer IP is not an identity guarantee.

Live findings include credential stuffing (at least eight distinct failed pair fingerprints across five account names in ten minutes), a risky transfer/export/cross-account read after repeated failures and a matching successful sign-in, and application exhaustion only when a high request rate coincides with server errors or slow response times. A possible financial-theft mapping is reserved for a suspicious sign-in followed by a high-value transfer or a new recipient after repeated failures. Thresholds are review signals, not proof. Host events map Defender preference changes to **T1562.001**, Windows log clearing to **T1685.005**, Event Log/audit-policy changes to **T1685.001**, local account creation to **T1136.001**, privileged-group membership to **T1098.007**, and scheduled-task creation to **T1053.005**.

The authenticated `POST /api/network-events` collector accepts batches of IP addresses, ports, protocol, direction, byte counts, packet counts, and bounded DNS name/type metadata; it never accepts packet payloads. The Windows VMnet8 sensor is in `scripts/vmnet-network-sensor.py`. In this local setup it reads configuration from the sibling private `Harborline-Lab\.env`, stores its retry outbox and rotating packet capture there, and submits batches to the monitor. The private VMware lab captures the lab host and NAT/DNS gateway from Windows at VMnet8, so detection does not depend on software running on Kali. Capturing other targets still requires endpoint telemetry or a defender-controlled router mirror, TAP, or sensor with that network vantage. DNS and T1048 detections become active when a sensor sends those event types. Network scan findings use **T1046**, DNS patterns use **T1071.004**, and alternate-protocol volume is labeled **T1048** only as a possible exfiltration signal.

The private bank lab reports possible SQL injection when a submitted form value matches a small set of decoded SQLi patterns. It also flags unusual successful transfers (three in ten minutes, PHP 5,000 total, or three recipients), three or more rejected transfers in ten minutes, repeated or bulk account exports (two exports or 50 rows), and denied admin exports. These are review signals, not proof of malicious activity. Findings are rebuilt from retained events when the monitor starts, so new rules can surface against existing retained evidence.

Repeated CSRF validation failures on protected transfer, export, or logout actions produce a finding after three rejections from one source in five minutes. Rejected login requests remain visible as events but do not create this finding; missing or stale form tokens are common during automated login tests.

The local listener can forward allowed or blocked ICMP records from Windows Firewall's log, retaining their observed times even when the log flushes later. AuthLens shows their source, destination, ICMP type/code, and firewall outcome in the event stream, graph, finding drilldown, and EVTX export. Five blocked echo requests from one source in ten seconds produce a finding; allowed echo requests appear as activity. This optional sensor requires Windows Firewall packet logging to be enabled on the host. The public Docker lab alone cannot see packets handled by Windows before they reach Docker.

The private `Harborline-Lab` folder also contains an optional Windows event sensor. It reads PowerShell Operational 4104, selected Security account/group/task/log events, Task Scheduler 106, and System 7040. It forwards only allowlisted event IDs, short actor/target fields, and matched signal names; it never sends event messages, script-block text, or command lines. Script Block Logging and the relevant Windows audit policies must already be enabled. Security log access may require an account with Event Log Reader permission or an elevated sensor process. This is targeted host telemetry, not a full Sysmon or endpoint detection feed.

**Download capture .evtx** exports archived events from the active capture, in numbered EVTX parts kept below the analyzer's 25 MB file limit. Each click downloads the next part from the same archive snapshot, newest part first. The status line shows the counts and sequence range. Open each part separately in the analyzer. These are synthetic `AuthLens-LiveLab` records in the Windows Application channel, not Security events collected from the host. Open `http://localhost:3000/` to analyze a part with the matching local build; the monitor is at `/monitor`. The file analyzer recognizes these live monitor records alongside its supported Windows Security and Linux auth/audit events.

The VMnet8 sensor can also recognize cleartext HTTP request lines, SMB negotiation, ONC RPC program lookups and listings, and NFS mount service export-list requests. AuthLens links these observations to service-specific findings. HTTP paths exclude query strings and fragments. Headers, response contents, and raw packet data are not submitted. This parser observes complete requests visible in a single packet; encrypted or split requests require another source of evidence. Parsed DNS queries and replies remain in the flow history and are excluded from generic service-scan counts.

Responses from defended targets can produce separate events for HTTP status codes and for recognized IRC, VNC, and MySQL greetings. SMTP events retain the VRFY or EXPN command name and recognized 252 or 502 reply codes. Three enumeration requests from one source to the same SMTP service within one minute raise a finding. Greeting text, SMTP arguments, and response bodies stay out of event metadata. A bare TCP handshake remains a flow observation.

### Linux endpoint log pilot

The optional `authlens-syslog` receiver runs on the Windows defender and accepts classic UDP syslog SSH authentication messages from a configured set of machines. Use it on an isolated lab subnet. Configure the Windows firewall to admit the chosen UDP port only on the receiver interface and from approved source addresses. Configure each endpoint's existing syslog daemon to forward its SSH authentication records to that listener.

Set `AUTHLENS_ENDPOINT_TOKEN` to the same randomly generated 32-byte hex secret for the AuthLens monitor and receiver. Compose passes the variable through to the monitor; keep the secret in private environment configuration. Set `AUTHLENS_SYSLOG_BIND` to the defender's local lab IP and UDP port, and `AUTHLENS_SYSLOG_SOURCES` to comma-separated `sender-ip=endpoint-id` pairs, such as `192.0.2.10=linux-lab,192.0.2.11=linux-test` with your own addresses. Keep the ID when a device changes IP. From the repository root, launch `cargo run --locked -p authlens-lab --bin authlens-syslog`. The receiver forwards normalized events to the monitor over Windows loopback at port 3000 by default. `AUTHLENS_SYSLOG_MONITOR_PORT` can select another local monitor port.

In **Detection & coverage → Asset inventory**, select an endpoint to browse its archived host events or network activity associated with its latest address. The legacy feed uses collector receipt time and remains unauthenticated at the sending device. The receiver retries with a 512-event in-memory queue and reports overflows to stderr. The archive acknowledges event writes before the receiver removes them from the queue. This pilot covers OpenSSH login outcomes. It is independent of the Harborline bank.

For a background receiver on Windows, build once with `cargo build --locked -p authlens-lab --bin authlens-syslog`. Run `scripts/start-endpoint-syslog.ps1 -EnvFile <private-monitor-env-file> -Sources <sender-ip=endpoint-id>` to start listening on VMnet8 UDP 514. Use `-ListenAddress` to choose a different isolated interface. The script starts the receiver for the current Windows session and prints its PID.

1. Start Docker Desktop in Linux-container mode. In PowerShell, find the Windows address on the network shared with Kali:

   ```powershell
   Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceAlias, IPAddress
   ```

   For a Kali VM using VMware NAT, this is usually the `VMware Network Adapter VMnet8` address. Verify Kali can reach it. Use a host-only adapter instead if you want a network with no internet route. Do not use your Wi-Fi address for a private lab.

2. Install Node.js 22+, Rust, `wasm-pack`, and Docker Desktop if needed (same local build prerequisites as above). From the repository root, start the container:

   ```powershell
   .\scripts\start-lab.ps1
   ```

   The script builds the Rust WebAssembly analyzer and React frontend locally, then builds the small Rust lab image and opens the monitor. It selects the VMnet8 address automatically. For another lab adapter, pass its IPv4 address with `-LabBindIp`.

3. Open [the live monitor](http://localhost:3000/monitor) on Windows. From Kali, enter the target IP printed by the startup script when prompted:

   ```bash
   read -rp 'Windows lab IP: ' TARGET_IP
   curl "http://$TARGET_IP:8080/"
   nmap -sT -Pn -p 8081-8087 "$TARGET_IP"
   for endpoint in admin backup config debug login test secret status; do curl -s -o /dev/null "http://$TARGET_IP:8080/$endpoint"; done
   curl -A 'WhatWeb/0.5' "http://$TARGET_IP:8080/"
   ```

   The TCP scan produces a finding after four distinct probe ports in 30 seconds. Six distinct missing paths or paths redirected to sign-in because authentication is required in 60 seconds trigger a path-enumeration finding. Twelve HTTP requests in 10 seconds trigger a rapid-probing finding, including successful requests. A high-priority correlated finding appears when a burst also includes six distinct missing or login-gated paths or at least two methods rejected with `405`; it summarizes the request count, paths, and methods together. Known scanner User-Agents, common technology or exposure paths, traversal patterns, and uncommon HTTP methods (including `PUT`, `DELETE`, and `PATCH`) trigger a fingerprinting finding. Findings identify patterns, not a specific tool with certainty.

4. Stop the target when finished:

   ```powershell
   docker compose -f compose.yaml -f compose.target.yaml down
   ```

If Kali cannot reach port 8080, check that both systems share the VM network and that Windows Firewall permits inbound TCP 8080–8087 from Kali's IP on the selected adapter. Keep any firewall exception scoped to Kali's address and remove it after the lab.

The container sees connections to published ports only. A default Nmap SYN scan can complete without an application-level connection, and scans of unpublished or closed Windows host ports are outside this detector's view. Docker Desktop networking may present Kali traffic under a gateway IP; treat the displayed source as an observation from the container, not a guaranteed original IP. The detector ignores TCP connections during its first ten seconds because Docker Desktop may probe published ports at startup. The Docker volume keeps one SQLite evidence store containing capture sessions, archived events, finding history, triage, and rule configuration. The live view holds up to 1,500 events. HTTP and Windows host rules each keep their own history of up to 10,000 events so bulk flow records cannot evict their context. The overview shows SQLite disk use. A private launch with both VMnet8 and Windows event collectors can set AUTHLENS_EXPECT_SENSORS=1 to show degraded capture status when a collector stops reporting. Removing the volume (for example, with `docker compose down -v`) deletes this monitor history.

## Architecture

- `crates/analyzer` — Rust log parsers, file-analysis rules, EVTX export, and the WebAssembly interface.
- `web` — React and TypeScript file analyzer and local monitor workspaces for live telemetry, investigations, hunts, detection coverage, reports, capture sessions, and exposure review.
- `crates/lab` — local HTTP collectors, live detection rules, SQLite event and finding archive, capture management, hunt and rule APIs, reports, and endpoint inventory storage.
- `scripts/collect-endpoint-posture.ps1` — read-only Windows inventory and selected Firewall and Defender checks; [endpoint exposure setup](docs/endpoint-exposure.md) explains dependency report import.
- `Dockerfile` and Compose files — local monitor container and an optional standalone target. The base Compose file publishes only the monitor on `localhost:3000`.
- `.github/workflows/pages.yml` — builds and publishes the static file analyzer to GitHub Pages. GitHub Pages has no running monitor or archived data.

File analysis uses fixed thresholds in the Rust source, including five failures against one account in ten minutes, eight failures across five accounts from one source in ten minutes, and a related success within thirty minutes after a failure. Related authentication events from separate files in one case are evaluated together. The local monitor's **Detection & coverage** workspace can enable or disable live rules and override their severity; numeric thresholds and time windows remain in source. Rule settings and archived evidence persist in SQLite.

## Detection references

- [MITRE ATT&CK T1110: Brute Force](https://attack.mitre.org/techniques/T1110/)
- [MITRE ATT&CK T1110.003: Password Spraying](https://attack.mitre.org/techniques/T1110/003/)
- [MITRE ATT&CK T1110.004: Credential Stuffing](https://attack.mitre.org/techniques/T1110/004/)
- [MITRE ATT&CK T1046: Network Service Discovery](https://attack.mitre.org/techniques/T1046/)
- [MITRE ATT&CK T1499.003: Application Exhaustion Flood](https://attack.mitre.org/techniques/T1499/003/)
- [MITRE ATT&CK T1136: Create Account](https://attack.mitre.org/techniques/T1136/)
- [MITRE ATT&CK T1098.007: Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/)
- [MITRE ATT&CK T1685.001: Disable or Modify Windows Event Log](https://attack.mitre.org/techniques/T1685/001/)
- [MITRE ATT&CK T1685.005: Clear Windows Event Logs](https://attack.mitre.org/techniques/T1685/005/)
- [Microsoft Windows advanced audit policy event reference](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration)
- [Red Hat Enterprise Linux audit system guide](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)

## License

AuthLens is released under the MIT License. The EVTX parser dependency is dual-licensed under MIT or Apache-2.0; see its [upstream project](https://github.com/omerbenamram/evtx).
