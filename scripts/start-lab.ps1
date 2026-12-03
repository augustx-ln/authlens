param([string]$LabBindIp)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if (-not $LabBindIp) {
    $LabBindIp = (Get-NetIPAddress -InterfaceAlias 'VMware Network Adapter VMnet8' -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notmatch '^169\.254\.' } |
        Select-Object -First 1 -ExpandProperty IPAddress)
}
if (-not $LabBindIp) {
    throw 'Pass -LabBindIp with the Windows IP on the network shared with Kali.'
}
$parsedBindIp = $null
if (-not [System.Net.IPAddress]::TryParse($LabBindIp, [ref]$parsedBindIp) -or $parsedBindIp.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
    throw "LabBindIp must be an IPv4 address. Received: $LabBindIp"
}

$harborlineRoot = Join-Path (Split-Path $repo -Parent) 'Harborline-Lab'
$harborlineProxy = Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -match 'Harborline-Lab[\\/]proxy\.py(?:\s|$)' } |
    Select-Object -First 1
$harborlineListener = if ($harborlineProxy) {
    Get-NetTCPConnection -State Listen -LocalPort 8080 -ErrorAction SilentlyContinue |
        Where-Object { $_.OwningProcess -eq $harborlineProxy.ProcessId -and $_.LocalAddress -in @($LabBindIp, '0.0.0.0') } |
        Select-Object -First 1
}
if ($harborlineListener) {
    throw "Harborline Bank owns VMnet8 target ports. Use '$harborlineRoot\start.ps1'; the standalone AuthLens launcher cannot share ports 8080–8087."
}
$env:LAB_BIND_IP = $LabBindIp
$stage = Join-Path $repo ('target\lab-web-' + [guid]::NewGuid().ToString('N'))
$targetRoot = [System.IO.Path]::GetFullPath((Join-Path $repo 'target')) + [System.IO.Path]::DirectorySeparatorChar
if (-not [System.IO.Path]::GetFullPath($stage).StartsWith($targetRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw 'Build staging path is outside the workspace target directory.'
}

Push-Location $repo
try {
    & (Join-Path $repo 'scripts\build-wasm.cmd')
    if ($LASTEXITCODE -ne 0) { throw 'Rust WebAssembly build failed.' }
    New-Item -ItemType Directory -Path $stage -Force | Out-Null
    Get-ChildItem (Join-Path $repo 'web') -Force | Where-Object { $_.Name -notin @('node_modules', 'dist') } | Copy-Item -Destination $stage -Recurse -Force
    Push-Location $stage
    try {
        npm ci
        if ($LASTEXITCODE -ne 0) { throw 'Frontend dependency install failed.' }
        npm run build
        if ($LASTEXITCODE -ne 0) { throw 'Frontend build failed.' }
    } finally { Pop-Location }
    Copy-Item -Path (Join-Path $stage 'dist\*') -Destination (Join-Path $repo 'web\dist') -Recurse -Force
    docker compose -f (Join-Path $repo 'compose.yaml') -f (Join-Path $repo 'compose.target.yaml') up -d --build
    if ($LASTEXITCODE -ne 0) { throw 'Docker lab startup failed.' }
    Write-Host "Lab target: http://${LabBindIp}:8080/"
    Write-Host 'Monitor: http://localhost:3000/monitor'
    Write-Host 'Local analyzer: http://localhost:3000/'
    Start-Process 'http://localhost:3000/monitor'
} finally {
    Pop-Location
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
}
