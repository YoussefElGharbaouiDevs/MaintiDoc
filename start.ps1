# Starts CyberSecAssist and opens it in the browser. Press Ctrl+C to stop.
Set-Location $PSScriptRoot
$env:PYTHONUTF8 = "1"
# An older copy would keep the port and answer with outdated code.
$running = Get-NetTCPConnection -LocalPort 8000 -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
if ($running) {
    Write-Host "Port 8000 is already in use (process $($running.OwningProcess)), probably by an older CyberSecAssist." -ForegroundColor Yellow
    Write-Host "Press Ctrl+C in its window, or run: Stop-Process -Id $($running.OwningProcess)   Then run start.ps1 again." -ForegroundColor Yellow
    exit 1
}
Start-Job { Start-Sleep 8; Start-Process "http://localhost:8000" } | Out-Null
Write-Host "CyberSecAssist: http://localhost:8000  (Ctrl+C to stop)" -ForegroundColor Green
& ".\.venv\Scripts\python.exe" -m cybersecassist.api
