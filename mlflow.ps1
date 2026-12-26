# Starts the local MLflow server (experiment tracking) and opens it. Press Ctrl+C to stop.
#   .\mlflow.ps1 -Install    first time only: downloads MLflow into its own environment, away from the application
#   .\mlflow.ps1             http://127.0.0.1:5000, reachable from this computer only
param([switch]$Install)
Set-Location $PSScriptRoot
$python = ".\.venv-mlflow\Scripts\python.exe"
if ($Install) {
    uv venv .venv-mlflow --python 3.11 --allow-existing
    if ($LASTEXITCODE) { exit 1 }
    uv pip install --python $python "mlflow==3.19.0"
    if ($LASTEXITCODE) { exit 1 }
    uv pip install --python .\.venv\Scripts\python.exe "mlflow-skinny==3.19.0"
    exit $LASTEXITCODE
}
if (-not (Test-Path $python)) { Write-Host "MLflow is not installed. Run: .\mlflow.ps1 -Install" -ForegroundColor Yellow; exit 1 }
if (Get-NetTCPConnection -LocalPort 5000 -State Listen -ErrorAction SilentlyContinue) { Write-Host "Port 5000 is already in use." -ForegroundColor Yellow; exit 1 }
$env:PYTHONUTF8 = "1"
$env:MLFLOW_DISABLE_TELEMETRY = "true"
New-Item -ItemType Directory -Force data\mlflow | Out-Null
Start-Job { Start-Sleep 12; Start-Process "http://127.0.0.1:5000" } | Out-Null
& $python -m mlflow server --host 127.0.0.1 --port 5000 --backend-store-uri "sqlite:///data/mlflow/mlflow.db" --artifacts-destination "data/mlflow/artifacts"
