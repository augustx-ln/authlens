param([Parameter(Mandatory)][string]$LabRoot)

$ErrorActionPreference = 'Stop'
$lab = (Resolve-Path -LiteralPath $LabRoot).Path
$launcher = Join-Path $lab 'start.ps1'
$logPath = Join-Path $lab 'docker-collector-watcher.log'
$launchOut = Join-Path $lab 'docker-collector-startup.out.log'
$launchErr = Join-Path $lab 'docker-collector-startup.err.log'
$pidPath = Join-Path $lab 'docker-collector-watcher.pid'
$gate = [Threading.Mutex]::new($false, 'Local\AuthLens-Docker-Collector-Watcher')
$powershell = (Get-Command powershell.exe -ErrorAction Stop).Source

function Write-WatcherLog([string]$Message) {
    Add-Content -LiteralPath $logPath -Value "$(Get-Date -Format o) $Message" -Encoding UTF8
}

try {
    try { $ownsGate = $gate.WaitOne(0) } catch [Threading.AbandonedMutexException] { $ownsGate = $true }
    if (-not $ownsGate) { return }

    Set-Content -LiteralPath $pidPath -Value $PID -Encoding Ascii
    Write-WatcherLog 'Watching for the local AuthLens monitor on port 3000.'
    $api = 'http://127.0.0.1:3000/api/live'
    $monitorStarted = 0L
    $sessionId = ''
    $lastAttempt = [DateTime]::MinValue
    $confirmed = $false
    $startup = $null

    while ($true) {
        $query = if ($sessionId) { '?after=9223372036854775807&sessionId=' + [uri]::EscapeDataString($sessionId) + '&monitorStartedMs=' + $monitorStarted } else { '' }
        $capture = $null
        try { $capture = Invoke-RestMethod -Uri ($api + $query) -UseBasicParsing -TimeoutSec 4 } catch {}

        if ($capture -and $capture.monitorStartedMs -gt 0 -and $capture.sessionId -and
            $capture.PSObject.Properties['sensorHeartbeats']) {
            $newMonitor = $capture.monitorStartedMs -ne $monitorStarted
            $monitorStarted = [long]$capture.monitorStartedMs
            $sessionId = [string]$capture.sessionId
            $fresh = @($capture.sensorHeartbeats | Where-Object {
                $_.receivedMs -gt 0 -and $capture.serverTimeMs - $_.receivedMs -le 60000
            } | Select-Object -ExpandProperty sensor)
            $missing = @('vmnet8', 'windows-events' | Where-Object { $_ -notin $fresh })
            $now = [DateTime]::UtcNow

            if ((-not $startup -or $startup.HasExited) -and
                ($newMonitor -or ($missing.Count -and ($now - $lastAttempt).TotalSeconds -ge 60))) {
                $lastAttempt = $now
                $confirmed = $false
                $reason = if ($newMonitor) { 'AuthLens became available' } else { 'Missing heartbeat: ' + ($missing -join ', ') }
                Write-WatcherLog "$reason. Starting Windows collectors."
                try {
                    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -CollectorsOnly' -f $launcher
                    $startup = Start-Process -FilePath $powershell -ArgumentList $arguments -WorkingDirectory $lab `
                        -WindowStyle Hidden -PassThru -RedirectStandardOutput $launchOut -RedirectStandardError $launchErr
                    $null = $startup.Handle
                } catch {
                    Write-WatcherLog "Collector startup failed: $($_.Exception.Message)"
                }
            } elseif (-not $confirmed -and -not $missing.Count -and $capture.captureDegraded -eq $false) {
                $confirmed = $true
                Write-WatcherLog 'AuthLens received healthy VMnet8 and Windows collector heartbeats.'
            }
        }

        if ($startup -and $startup.HasExited) {
            $startup.WaitForExit()
            if ($null -ne $startup.ExitCode -and $startup.ExitCode -ne 0) {
                Write-WatcherLog "Collector startup exited with code $($startup.ExitCode). See $launchErr."
            }
            $startup.Dispose()
            $startup = $null
        }

        Start-Sleep -Seconds 8
    }
} finally {
    if ($ownsGate) {
        Remove-Item -LiteralPath $pidPath -ErrorAction SilentlyContinue
        $gate.ReleaseMutex()
    }
    $gate.Dispose()
}
