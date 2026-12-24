# Installs everything, then starts CyberSecAssist. Safe to run again: finished steps are skipped or updated.
# Usage: powershell -ExecutionPolicy Bypass -File setup.ps1 [-SkipStart]
param([switch]$SkipStart)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$env:PYTHONUTF8 = "1"

function Step($text) { Write-Host "`n== $text" -ForegroundColor Cyan }
function Run([scriptblock]$command, [string]$failure, [switch]$Optional) {
    & $command
    if ($LASTEXITCODE -ne 0) {
        if ($Optional) { Write-Host "Warning: $failure" -ForegroundColor Yellow } else { throw $failure }
    }
}

Step "1/7 Python environment"
$env:Path = "$HOME\.local\bin;$env:Path"
if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    powershell -ExecutionPolicy Bypass -Command "irm https://astral.sh/uv/install.ps1 | iex"
}
if (-not (Test-Path ".venv\Scripts\python.exe")) { Run { uv venv --python 3.11 .venv } "Could not create the Python environment." }
$py = ".\.venv\Scripts\python.exe"
Run { uv pip install --python $py -r requirements.lock } "Could not install the packages."
Run { uv pip install --python $py --no-deps -e . } "Could not install CyberSecAssist."

Step "2/7 Fine-tuned model and training data"
$zip = Join-Path $HOME "Downloads\data.zip"
if (Test-Path "data\models\reranker-rr1-20261219T165929Z\config.json") { Write-Host "Already there." }
elseif (Test-Path $zip) { Expand-Archive $zip -DestinationPath . -Force }
else { Write-Host "Warning: data.zip not found in Downloads. The original reranker will be used." -ForegroundColor Yellow }

Step "3/7 Key for the language model API"
if (-not (Test-Path ".env")) { Copy-Item ".env.example" ".env" }
if (-not (Select-String -Path ".env" -Pattern "^(GROQ|GEMINI)_API_KEY=\S" -Quiet)) {
    Write-Host "Create a key at https://console.groq.com/keys (or https://aistudio.google.com/apikey), then add it to the .env file: GROQ_API_KEY=... (or GEMINI_API_KEY=...)" -ForegroundColor Yellow
    Write-Host "Search works without it; answers do not. Never commit or share this key." -ForegroundColor Yellow
}

Step "4/7 Reference documents"
Run { & $py -m cybersecassist.knowledge.corpus fetch } "Some documents could not be downloaded; run setup.ps1 again later." -Optional
Run { & $py -m cybersecassist.knowledge.ingest } "Could not read the documents."

Step "5/7 Threat data"
Run { & $py -m cybersecassist.threat.snapshots sync } "Some threat feeds could not be downloaded; run setup.ps1 again later." -Optional

Step "6/7 Demo company"
Run { & $py -m cybersecassist.services.incidents.seed } "Could not create the demo data."

Step "7/7 Search index (first time: 1 to 2 hours, about 6 GB of models; you can stop and resume)"
Run { & $py -m cybersecassist.knowledge.hybrid sync } "Indexing failed. Close CyberSecAssist if it is open, then run setup.ps1 again."

Write-Host "`nInstallation finished." -ForegroundColor Green
if (-not $SkipStart) { & "$PSScriptRoot\start.ps1" }
