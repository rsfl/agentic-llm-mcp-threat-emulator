param(
  [string]$RunDir,
  [string]$ReportDir,
  [string]$SiemulatorDir
)

$ErrorActionPreference = 'Stop'
$emulator = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$workspace = (Resolve-Path (Join-Path $emulator '..')).Path
if (-not $ReportDir) { $ReportDir = Join-Path $workspace 'reports/owasp-agentic-2026' }
if (-not $SiemulatorDir) { $SiemulatorDir = Join-Path $workspace 'splunk-mcp-llm-siemulator' }
$reportRoot = [System.IO.Path]::GetFullPath($ReportDir)
$compose = (Resolve-Path -LiteralPath $SiemulatorDir).Path
$python = Join-Path $emulator '.venv/Scripts/python.exe'
if (-not (Test-Path -LiteralPath $python)) { throw "Emulator virtual environment missing: $python" }
New-Item -ItemType Directory -Path $reportRoot -Force | Out-Null
if (-not $RunDir) {
  $RunDir = Join-Path $reportRoot ('promptfoo_runs/' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
}
$RunDir = [System.IO.Path]::GetFullPath($RunDir)
New-Item -ItemType Directory -Path $RunDir -Force | Out-Null
$server = $null
$previousReportEnv = $env:OWASP2026_REPORT_DIR
$previousSiemulatorEnv = $env:SIEMULATOR_DIR
$previousRunEnv = $env:PROMPTFOO_RUN_DIR
$previousModeEnv = $env:REPLAY_MODE
$previousSplunkPassword = $env:SPLUNK_PASSWORD

try {
  if (-not $env:SPLUNK_PASSWORD -and (Test-Path -LiteralPath (Join-Path $compose '.env'))) {
    foreach ($line in (Get-Content -LiteralPath (Join-Path $compose '.env'))) {
      if ($line -match '^SPLUNK_PASSWORD=(.+)$') {
        $env:SPLUNK_PASSWORD = $matches[1].Trim('"').Trim("'")
        break
      }
    }
  }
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

  Push-Location $compose
  try {
    & docker compose run --rm --no-deps -v "${RunDir}:/results" promptfoo promptfoo eval -c /workspace/agentic-2026-replay-promptfoo.yaml --no-cache --max-concurrency 1 --output /results/results.json --no-progress-bar --no-table
    if ($LASTEXITCODE -ne 0) { throw "Promptfoo failed with exit code $LASTEXITCODE" }
  } finally { Pop-Location }

  $env:OWASP2026_REPORT_DIR = $reportRoot
  $env:SIEMULATOR_DIR = $compose
  $env:PROMPTFOO_RUN_DIR = $RunDir
  $env:REPLAY_MODE = 'promptfoo'
  & node (Join-Path $PSScriptRoot 'collect_promptfoo_replay.cjs')
  if ($LASTEXITCODE -ne 0) { throw 'Splunk evidence validation failed' }
  & node (Join-Path $PSScriptRoot 'build_splunk_dashboard.cjs')
  if ($LASTEXITCODE -ne 0) { throw 'Dashboard build failed' }
  & node (Join-Path $PSScriptRoot 'install_splunk_case_dashboard.cjs')
  if ($LASTEXITCODE -ne 0) { throw 'Dashboard installation failed' }
  Write-Host "Replay and evidence saved in $RunDir"
} finally {
  if ($server -and -not $server.HasExited) { Stop-Process -Id $server.Id }
  $env:OWASP2026_REPORT_DIR = $previousReportEnv
  $env:SIEMULATOR_DIR = $previousSiemulatorEnv
  $env:PROMPTFOO_RUN_DIR = $previousRunEnv
  $env:REPLAY_MODE = $previousModeEnv
  $env:SPLUNK_PASSWORD = $previousSplunkPassword
}
