[CmdletBinding()]
param(
    [string]$MonitorUrl = 'http://127.0.0.1:3000',
    [string]$Token
)

$ErrorActionPreference = 'Stop'
$monitorUri = [Uri]$MonitorUrl
if (-not $monitorUri.IsAbsoluteUri -or -not $monitorUri.IsLoopback -or $monitorUri.Scheme -ne 'http') {
    throw 'Endpoint inventory can only be posted to the local HTTP monitor (localhost/127.0.0.1).'
}
$MonitorUrl = $monitorUri.AbsoluteUri.TrimEnd('/')

if (-not $Token) { $Token = $env:LAB_INGEST_TOKEN }
if (-not $Token) {
    $envFile = Join-Path (Split-Path $PSScriptRoot -Parent) '..\Harborline-Lab\.env'
    if (Test-Path -LiteralPath $envFile) {
        $line = Get-Content -LiteralPath $envFile | Where-Object { $_ -match '^\s*LAB_INGEST_TOKEN\s*=' } | Select-Object -First 1
        if ($line) { $Token = ($line -split '=', 2)[1].Trim().Trim('"').Trim("'") }
    }
}
if (-not $Token) {
    $secureToken = Read-Host 'AuthLens ingest token' -AsSecureString
    $tokenPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureToken)
    try { $Token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($tokenPointer) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($tokenPointer) }
}
if ($Token.Length -lt 32) { throw 'The AuthLens ingest token is missing or invalid.' }

function ConvertTo-JsonSafeText {
    param([AllowNull()][string]$Value)

    if ($null -eq $Value) { return '' }

    $builder = [System.Text.StringBuilder]::new()
    for ($index = 0; $index -lt $Value.Length; $index++) {
        $character = $Value[$index]
        if ([char]::IsHighSurrogate($character)) {
            if (($index + 1) -lt $Value.Length -and [char]::IsLowSurrogate($Value[$index + 1])) {
                [void]$builder.Append($character)
                $index++
                [void]$builder.Append($Value[$index])
            }
            else {
                [void]$builder.Append([char]0xFFFD)
            }
        }
        elseif ([char]::IsLowSurrogate($character)) {
            [void]$builder.Append([char]0xFFFD)
        }
        else {
            [void]$builder.Append($character)
        }
    }

    return $builder.ToString()
}

$os = Get-CimInstance -ClassName Win32_OperatingSystem
$machineGuid = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography').MachineGuid
$hasher = [Security.Cryptography.SHA256]::Create()
try {
    $endpointId = ([BitConverter]::ToString($hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($machineGuid))).Replace('-', '').Substring(0, 24)).ToLowerInvariant()
}
finally { $hasher.Dispose() }

$software = @()
$registryRoots = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
foreach ($root in $registryRoots) {
    foreach ($app in (Get-ItemProperty -Path $root -ErrorAction SilentlyContinue)) {
        if (-not $app.DisplayName -or $app.SystemComponent -eq 1 -or $app.ParentKeyName) { continue }
        $software += [pscustomobject]@{
            name = (ConvertTo-JsonSafeText -Value ([string]$app.DisplayName)).Trim()
            version = (ConvertTo-JsonSafeText -Value ([string]$app.DisplayVersion)).Trim()
            publisher = (ConvertTo-JsonSafeText -Value ([string]$app.Publisher)).Trim()
            source = $(if ($root.StartsWith('HKCU:')) { 'User registry' } else { 'Windows registry' })
        }
    }
}
$software = @($software | Sort-Object name, version, publisher -Unique | Select-Object -First 2000)

$checks = [System.Collections.Generic.List[object]]::new()
try {
    $profiles = @(Get-NetFirewallProfile -Profile Domain, Private, Public -ErrorAction Stop)
    $disabled = @($profiles | Where-Object { -not $_.Enabled } | ForEach-Object { $_.Name })
    $checks.Add([pscustomobject]@{
        key = 'windows-firewall'; title = 'Windows Firewall'; status = $(if ($disabled.Count -eq 0) { 'pass' } else { 'review' })
        severity = 'High'; observed = $(if ($disabled.Count -eq 0) { 'Domain, Private, and Public profiles are enabled' } else { 'Disabled profiles: ' + ($disabled -join ', ') })
        expected = 'All three Windows Firewall profiles enabled'
    })
}
catch {
    $checks.Add([pscustomobject]@{ key = 'windows-firewall'; title = 'Windows Firewall'; status = 'unknown'; severity = 'Info'; observed = 'Firewall profile state could not be read'; expected = 'All three Windows Firewall profiles enabled' })
}

try {
    $defender = Get-MpComputerStatus -ErrorAction Stop
    $checks.Add([pscustomobject]@{
        key = 'defender-antivirus'; title = 'Microsoft Defender Antivirus'; status = $(if ($defender.AMServiceEnabled -and $defender.AntivirusEnabled) { 'pass' } else { 'review' })
        severity = 'High'; observed = "Service enabled: $($defender.AMServiceEnabled); antivirus enabled: $($defender.AntivirusEnabled)"
        expected = 'Defender service and antivirus enabled'
    })
    $checks.Add([pscustomobject]@{
        key = 'defender-realtime'; title = 'Real-time protection'; status = $(if ($defender.RealTimeProtectionEnabled) { 'pass' } else { 'review' })
        severity = 'High'; observed = "Real-time protection enabled: $($defender.RealTimeProtectionEnabled)"
        expected = 'Real-time protection enabled'
    })
    $signatureAge = [int]$defender.AntivirusSignatureAge
    $checks.Add([pscustomobject]@{
        key = 'defender-signatures'; title = 'Antivirus signatures'; status = $(if ($signatureAge -le 7) { 'pass' } else { 'review' })
        severity = 'Medium'; observed = "Signature age: $signatureAge day(s)"; expected = 'Signatures no more than 7 days old'
    })
}
catch {
    foreach ($item in @(
        @{ key = 'defender-antivirus'; title = 'Microsoft Defender Antivirus'; severity = 'High'; expected = 'Defender service and antivirus enabled' },
        @{ key = 'defender-realtime'; title = 'Real-time protection'; severity = 'High'; expected = 'Real-time protection enabled' },
        @{ key = 'defender-signatures'; title = 'Antivirus signatures'; severity = 'Medium'; expected = 'Signatures no more than 7 days old' }
    )) {
        $checks.Add([pscustomobject]@{ key = $item.key; title = $item.title; status = 'unknown'; severity = $item.severity; observed = 'Defender status could not be read'; expected = $item.expected })
    }
}

$payload = [pscustomobject]@{
    endpointId = $endpointId
    hostname = ConvertTo-JsonSafeText -Value ([string]$env:COMPUTERNAME)
    osName = ConvertTo-JsonSafeText -Value ([string]$os.Caption)
    osVersion = ConvertTo-JsonSafeText -Value ([string]$os.Version)
    osBuild = ConvertTo-JsonSafeText -Value ([string]$os.BuildNumber)
    observedAtMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    installedApps = $software
    checks = @($checks)
}

$json = $payload | ConvertTo-Json -Depth 6 -Compress
$jsonBytes = [System.Text.UTF8Encoding]::new($false, $true).GetBytes($json)
$response = Invoke-RestMethod -Uri "$MonitorUrl/api/exposure/inventory" -Method Post -Headers @{ 'x-lab-token' = $Token } -ContentType 'application/json; charset=utf-8' -Body $jsonBytes
Write-Output "Inventory sent for $($payload.hostname): $($software.Count) installed apps, $($checks.Count) posture checks."
