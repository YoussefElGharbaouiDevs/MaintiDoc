# Starts CyberSecAssist and opens it in the browser. Press Ctrl+C to stop.
Set-Location $PSScriptRoot
$env:PYTHONUTF8 = "1"
Start-Job { Start-Sleep 8; Start-Process "http://localhost:8000" } | Out-Null
Write-Host "CyberSecAssist: http://localhost:8000  (Ctrl+C to stop)" -ForegroundColor Green
& ".\.venv\Scripts\python.exe" -m cybersecassist.api
