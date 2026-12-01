$ErrorActionPreference = "Stop"

$OutDir = Join-Path $env:TEMP "purple-replay-demo"
if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }
New-Item -ItemType Directory -Path $OutDir | Out-Null

& .venv\Scripts\purple-replay.exe init-suite --out-dir (Join-Path $OutDir "suite")
& .venv\Scripts\purple-replay.exe validate `
  --scenarios (Join-Path $OutDir "suite\scenarios.json") `
  --rules (Join-Path $OutDir "suite\rules.json") `
  --md (Join-Path $OutDir "sample-coverage.md") `
  --html (Join-Path $OutDir "sample-coverage.html") `
  --json (Join-Path $OutDir "sample-coverage.json") `
  --min-recall 0.8

Write-Host ""
Write-Host "Demo outputs written to: $OutDir"
