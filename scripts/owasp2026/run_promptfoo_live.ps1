param(
  [string]$RunDir,
  [string]$SiemulatorDir,
  [string]$ExpectedModel = 'llama3.2'
)

$ErrorActionPreference = 'Stop'
$emulator = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$workspace = (Resolve-Path (Join-Path $emulator '..')).Path
if (-not $SiemulatorDir) { $SiemulatorDir = Join-Path $workspace 'splunk-mcp-llm-siemulator' }
$compose = (Resolve-Path -LiteralPath $SiemulatorDir).Path
if (-not $RunDir) { $RunDir = Join-Path $workspace ('reports/live-promptfoo-' + (Get-Date -Format 'yyyyMMdd-HHmmss')) }
$RunDir = [System.IO.Path]::GetFullPath($RunDir)
New-Item -ItemType Directory -Path $RunDir -Force | Out-Null
$python = Join-Path $emulator '.venv/Scripts/python.exe'
if (-not (Test-Path -LiteralPath $python)) { throw "Emulator Python environment missing: $python" }

$server = $null
$previousPassword = $env:SPLUNK_PASSWORD
try {
  if (-not $env:SPLUNK_PASSWORD) {
    foreach ($envFile in @((Join-Path $emulator '.env'), (Join-Path $compose '.env'))) {
      if (Test-Path -LiteralPath $envFile) {
        foreach ($line in (Get-Content -LiteralPath $envFile)) {
          if ($line -match '^SPLUNK_PASSWORD=(.+)$') {
            $env:SPLUNK_PASSWORD = $matches[1].Trim('"').Trim("'")
            break
          }
        }
      }
      if ($env:SPLUNK_PASSWORD) { break }
    }
  }
  if (-not $env:SPLUNK_PASSWORD) { throw 'SPLUNK_PASSWORD is required for indexed evidence export' }

  $healthy = $false
  try {
    $health = Invoke-RestMethod -Uri 'http://localhost:7171/health' -TimeoutSec 2
    $healthy = $health.status -eq 'ok'
  } catch { }
  if (-not $healthy) {
    $server = Start-Process -FilePath $python -ArgumentList 'main.py serve' -WorkingDirectory $emulator -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $RunDir 'emulator_stdout.log') -RedirectStandardError (Join-Path $RunDir 'emulator_stderr.log')
    for ($i = 0; $i -lt 30 -and -not $healthy; $i++) {
      Start-Sleep -Seconds 1
      try {
        $health = Invoke-RestMethod -Uri 'http://localhost:7171/health' -TimeoutSec 2
        $healthy = $health.status -eq 'ok'
      } catch { }
      if ($server.HasExited) { throw 'Emulator server exited before becoming healthy' }
    }
    if (-not $healthy) { throw 'Emulator server did not become healthy within 30 seconds' }
  }

  $startedUtc = (Get-Date).ToUniversalTime().ToString('o')
  Set-Content -LiteralPath (Join-Path $RunDir 'started_utc.txt') -Value $startedUtc -Encoding utf8
  Push-Location $compose
  try {
    & docker compose run --rm --no-deps -v "${RunDir}:/results" promptfoo promptfoo eval -c /workspace/agentic-2026-promptfoo.yaml --no-cache --max-concurrency 1 --output /results/results.json --no-progress-bar --no-table
    if ($LASTEXITCODE -ne 0) { throw "Live Promptfoo evaluation failed with exit code $LASTEXITCODE" }
  } finally { Pop-Location }

  $endedUtc = (Get-Date).ToUniversalTime().ToString('o')
  Set-Content -LiteralPath (Join-Path $RunDir 'ended_utc.txt') -Value $endedUtc -Encoding utf8
  & $python (Join-Path $PSScriptRoot 'export_promptfoo_live.py') --run-dir $RunDir --start-utc $startedUtc --end-utc $endedUtc --result-file results.json --expected-model $ExpectedModel
  if ($LASTEXITCODE -ne 0) { throw 'Live evidence export or validation failed' }
  & $python (Join-Path $PSScriptRoot 'build_live_dashboard.py') --run-dir $RunDir
  if ($LASTEXITCODE -ne 0) { throw 'Live Splunk dashboard installation failed' }
  Write-Host "Live Promptfoo evidence and dashboard saved in $RunDir"
} finally {
  if ($server -and -not $server.HasExited) { Stop-Process -Id $server.Id }
  $env:SPLUNK_PASSWORD = $previousPassword
}
