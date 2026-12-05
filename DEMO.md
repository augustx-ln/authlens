# AuthLens demo

This repository has two demos. The browser sample needs no installation or private data. The optional Docker lab shows live traffic on an isolated Windows/Kali network. The Harborline Bank training target is private and is not part of this repository.

## Browser sample (about two minutes)

1. Open [AuthLens](https://augustx-ln.github.io/authlens/) and select **Open sample report**.
2. Open a finding to read its evidence, then switch to **Event stream** and search for its account or source address.
3. Download the CSV or JSON report. The bundled Linux logs and every account and address in them are fictional.

To run the same analyzer from source on Windows, follow [Run on Windows](README.md#run-on-windows) and open the address printed by Vite.

## Live monitor and EVTX round trip (Windows, Docker, Kali)

Prerequisites: Docker Desktop in Linux-container mode, Node.js 22+, Rust with the `wasm32-unknown-unknown` target, `wasm-pack`, a Windows lab adapter reachable from Kali, and `curl` and `nmap` on Kali. Use a host-only or NAT lab adapter; the startup script selects VMware VMnet8 unless you pass `-LabBindIp`.

1. In PowerShell at the repository root, start the public lab. The execution-policy change applies only to this PowerShell process:

   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
   .\scripts\start-lab.ps1
   ```

   Keep this PowerShell window open. The script prints the target URL and opens `http://localhost:3000/monitor` on Windows. The public target is a small web page on port 8080, with TCP probe ports 8081–8087.

2. In Kali, enter the Windows lab address printed by the script, then generate a short, bounded set of observations:

   ```sh
   printf 'Windows lab IP: '; read -r TARGET_IP
   curl -s -o /dev/null -w 'Target HTTP %{http_code}\n' "http://${TARGET_IP}:8080/"
   nmap -sT -Pn -p 8081-8084 "$TARGET_IP"
   for endpoint in admin backup config debug login test; do curl -s -o /dev/null "http://${TARGET_IP}:8080/$endpoint"; done
   ```

   The four TCP ports and six distinct missing paths should create separate findings. Allow a few seconds for the monitor to refresh. This public demo does not use a vulnerable bank or real credentials.

3. In the monitor, open a finding and choose **View related events**. Return to all events and select **Download capture .evtx**. Download each numbered part to export the archived capture as it stood when you started the download. Open each part separately in the analyzer.
4. Open `http://localhost:3000/` for the analyzer built with this monitor and upload the downloaded `.evtx`. The investigation event count should match the number reported by the download message. Its finding count can differ because the offline analyzer and live monitor apply different rules.
5. In the same PowerShell window used for startup, run `docker compose down` to stop the public lab. Its named volume keeps monitor evidence for the next run. `docker compose down -v` would remove that evidence.

The live monitor is local to Windows. Only the selected lab adapter exposes the target and sensor port. Network source addresses are observations from that adapter, not proof of a person's identity. See [Privacy and limits](README.md#privacy-and-limits) for retention and parsing limits.
