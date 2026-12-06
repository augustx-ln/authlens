param(
    [Parameter(Mandatory)][string]$EnvFile,
    [Parameter(Mandatory)][string]$Sources,
    [string]$ListenAddress,
    [ValidateRange(1, 65535)][int]$Port = 514,
    [ValidateRange(1, 65535)][int]$MonitorPort = 3000
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$receiver = Join-Path $repo 'target\debug\authlens-syslog.exe'
if (-not (Test-Path -LiteralPath $receiver -PathType Leaf)) {
    throw 'From the AuthLens folder run cargo build --locked -p authlens-lab --bin authlens-syslog first.'
}

if (-not $ListenAddress) {
    $ListenAddress = Get-NetIPAddress -InterfaceAlias 'VMware Network Adapter VMnet8' -AddressFamily IPv4 |
        Where-Object { $_.AddressState -eq 'Preferred' -and $_.IPAddress -notlike '169.254.*' } |
        Select-Object -First 1 -ExpandProperty IPAddress
}
if (-not $ListenAddress) { throw 'VMnet8 has no usable address. Pass -ListenAddress for your isolated lab interface.' }
if (Get-NetUDPEndpoint -LocalAddress $ListenAddress -LocalPort $Port -ErrorAction SilentlyContinue) {
    throw "UDP port $Port on $ListenAddress is in use. Stop the existing receiver before changing sources."
}

$envPath = (Resolve-Path -LiteralPath $EnvFile).Path
$token = [regex]::Match([IO.File]::ReadAllText($envPath), '(?m)^AUTHLENS_ENDPOINT_TOKEN=([a-fA-F0-9]{64})\r?$')
if (-not $token.Success) { throw 'The monitor environment file must contain a 64-character hex AUTHLENS_ENDPOINT_TOKEN.' }

$logFolder = Join-Path $env:LOCALAPPDATA 'AuthLens'
New-Item -Path $logFolder -ItemType Directory -Force | Out-Null
$errorLog = Join-Path $logFolder 'endpoint-syslog.err.log'
$variables = @{
    AUTHLENS_ENDPOINT_TOKEN = $token.Groups[1].Value
    AUTHLENS_SYSLOG_BIND = ([Net.IPEndPoint]::new([Net.IPAddress]::Parse($ListenAddress), $Port)).ToString()
    AUTHLENS_SYSLOG_SOURCES = $Sources
    AUTHLENS_SYSLOG_MONITOR_PORT = [string]$MonitorPort
}
$previous = @{}
foreach ($name in $variables.Keys) {
    $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
    [Environment]::SetEnvironmentVariable($name, $variables[$name], 'Process')
}
try {
    $process = Start-Process -FilePath $receiver -WorkingDirectory $repo -WindowStyle Hidden -PassThru `
        -RedirectStandardError $errorLog -RedirectStandardOutput (Join-Path $logFolder 'endpoint-syslog.out.log')
} finally {
    foreach ($name in $previous.Keys) {
        [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process')
    }
}

$deadline = [DateTime]::UtcNow.AddSeconds(5)
do {
    $process.Refresh()
    if ($process.HasExited) { throw "The endpoint receiver exited. Check $errorLog." }
    $listener = Get-NetUDPEndpoint -LocalAddress $ListenAddress -LocalPort $Port -ErrorAction SilentlyContinue |
        Where-Object OwningProcess -eq $process.Id | Select-Object -First 1
    if ($listener) {
        Write-Host "AuthLens syslog listening on $ListenAddress UDP $Port (PID $($process.Id))."
        return
    }
    Start-Sleep -Milliseconds 200
} while ([DateTime]::UtcNow -lt $deadline)
throw "The receiver did not bind within five seconds. Check $errorLog."
