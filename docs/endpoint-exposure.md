# Endpoint exposure inventory

AuthLens keeps endpoint posture separate from attack detections. The local Windows collector reports the OS version/build, installed application display names and versions, Windows Firewall profile state, and Microsoft Defender status. It does not install an agent or change endpoint settings. A truncated SHA-256 identifier derived from the Windows machine identifier is sent so later snapshots update the same inventory record; the machine identifier itself is not sent.

From the AuthLens project directory, run:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\scripts\collect-endpoint-posture.ps1
```

The script reads `LAB_INGEST_TOKEN` from the current environment or the sibling `Harborline-Lab\.env`; if neither is available, it prompts without echoing the token. The monitor endpoint defaults to `http://127.0.0.1:3000`; overrides are restricted to HTTP on loopback, so the token and host inventory are not sent to another machine.

## Dependency vulnerability results

OSV-Scanner matches packages by ecosystem, package name, and version. It does not infer CVEs for ordinary Windows applications from a display-name match. Install the scanner on Windows, then open a new PowerShell window so its command is on `PATH`:

```powershell
winget install --id Google.OSVScanner --exact --source winget
```

Scan the AuthLens lockfiles from the project directory, save a JSON report, and import that file in the Exposure workspace:

```powershell
Set-Location "$env:USERPROFILE\Projects\AuthLens"
osv-scanner scan --all-packages --format=json --lockfile Cargo.lock --lockfile web/package-lock.json --output-file "$env:USERPROFILE\Downloads\authlens-osv-scan.json"
```

OSV-Scanner exits with code `1` when it finds vulnerabilities; the report is still written.

The report import keeps the package name, version, ecosystem, advisory IDs, severity when the source provides it, available fixed version, summary, and source filename. It omits absolute file paths. Reports are limited to 5 MB in the browser and the monitor retains the most recent 50 reports.

The absence of a match means only that the imported scan contained no OSV-Scanner vulnerability match. It does not establish that every Windows application is free of vulnerabilities.
