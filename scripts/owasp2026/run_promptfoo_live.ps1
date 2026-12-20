param(
  [string]$RunDir,
  [string]$SiemulatorDir,
  [string]$ExpectedModel = 'llama3.2',
  [switch]$SkipPostprocess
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
$litellmOverridden = $false
$managedEnv = @('SPLUNK_PASSWORD', 'SPLUNK_HEC_TOKEN', 'SPLUNK_HEC_URL', 'SPLUNK_REST_URL',
  'SPLUNK_WEB_URL', 'LITELLM_URL', 'LITELLM_API_KEY', 'OLLAMA_URL', 'OLLAMA_TAGS',
  'BIFROST_URL', 'BIFROST_API_KEY', 'MCP_URL', 'OLLAMA_TIMEOUT', 'AGENTIC_NATIVE_CALLBACK_PATH')
$previousEnv = @{}
foreach ($name in $managedEnv) { $previousEnv[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
try {
  $labSettings = @{}
  $composeEnv = Join-Path $compose '.env'
  if (Test-Path -LiteralPath $composeEnv) {
    foreach ($line in (Get-Content -LiteralPath $composeEnv)) {
      if ($line -match '^([A-Z_]+)=(.*)$') { $labSettings[$matches[1]] = $matches[2].Trim('"').Trim("'") }
    }
  }
  if ($labSettings.ContainsKey('SPLUNK_PASSWORD')) { $env:SPLUNK_PASSWORD = $labSettings['SPLUNK_PASSWORD'] }
  if ($labSettings.ContainsKey('SPLUNK_HEC_TOKEN')) { $env:SPLUNK_HEC_TOKEN = $labSettings['SPLUNK_HEC_TOKEN'] }
  if ($labSettings.ContainsKey('LITELLM_MASTER_KEY')) { $env:LITELLM_API_KEY = $labSettings['LITELLM_MASTER_KEY'] }
  if ($labSettings.ContainsKey('BIFROST_VIRTUAL_KEY')) { $env:BIFROST_API_KEY = $labSettings['BIFROST_VIRTUAL_KEY'] }
  $manifestPath = Join-Path $compose 'manifest.json'
  if (Test-Path -LiteralPath $manifestPath) {
    $ports = (Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json).ports
    foreach ($port in @('8000', '8088', '8089', '11434', '3456', '8090', '4001')) {
      if (-not $ports.$port) { throw "Isolated lab manifest lacks port $port" }
    }
    $env:SPLUNK_WEB_URL = "http://localhost:$($ports.'8000')"
    $env:SPLUNK_HEC_URL = "http://localhost:$($ports.'8088')/services/collector/event"
    $env:SPLUNK_REST_URL = "https://localhost:$($ports.'8089')"
    $env:OLLAMA_URL = "http://localhost:$($ports.'11434')/api/generate"
    $env:OLLAMA_TAGS = "http://localhost:$($ports.'11434')/api/tags"
    $env:MCP_URL = "http://localhost:$($ports.'3456')"
    $env:BIFROST_URL = "http://localhost:$($ports.'8090')"
    $env:LITELLM_URL = "http://localhost:$($ports.'4001')"
  }
  $env:OLLAMA_TIMEOUT = '600'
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

  & $python (Join-Path $PSScriptRoot 'snapshot_native_run_config.py') --run-dir $RunDir --siemulator-dir $compose
  if ($LASTEXITCODE -ne 0) { throw 'Failed to snapshot the live run configuration' }

  $healthy = $false
  try {
    $health = Invoke-RestMethod -Uri 'http://localhost:7171/health' -TimeoutSec 2
    $healthy = $health.status -eq 'ok'
  } catch { }
  if ($healthy) { throw 'An emulator server is already running on port 7171; stop it before this isolated run' }
  $nativeOverride = Join-Path $PSScriptRoot 'docker-compose.native-litellm.yaml'
  $env:AGENTIC_NATIVE_CALLBACK_PATH = (Resolve-Path (Join-Path $PSScriptRoot 'native_litellm_callback.py')).Path.Replace('\', '/')
  Push-Location $compose
  try {
    & docker compose -f docker-compose.yml -f $nativeOverride config -q
    if ($LASTEXITCODE -ne 0) { throw 'Native LiteLLM Compose override is invalid' }
    $litellmOverridden = $true
    & docker compose -f docker-compose.yml -f $nativeOverride up -d --no-deps --force-recreate litellm
    if ($LASTEXITCODE -ne 0) { throw 'Could not start native LiteLLM callback' }
  } finally { Pop-Location }
  $litellmReady = $false
  $healthDeadline = (Get-Date).AddSeconds(120)
  while (-not $litellmReady -and (Get-Date) -lt $healthDeadline) {
    try {
      $response = Invoke-WebRequest -Uri ($env:LITELLM_URL.TrimEnd('/') + '/health/liveliness') -TimeoutSec 15
      $litellmReady = $response.StatusCode -eq 200
    } catch { }
    if (-not $litellmReady) { Start-Sleep -Seconds 1 }
  }
  if (-not $litellmReady) { throw 'Native LiteLLM did not become healthy within 120 seconds' }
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
    $callbackMode = & docker compose exec -T litellm python -c "import os; print(os.getenv('SPLUNK_HEC_EVENT_MODE', ''))"
    if ($LASTEXITCODE -ne 0 -or $callbackMode.Trim() -ne 'native') { throw 'LiteLLM must run with SPLUNK_HEC_EVENT_MODE=native' }
    $nativeConfig = Join-Path $PSScriptRoot 'agentic-2026-native-promptfoo.yaml'
    & docker compose run --rm --no-deps -e REQUEST_TIMEOUT_MS=1800000 -v "${RunDir}:/results" -v "${nativeConfig}:/workspace/agentic-2026-native-promptfoo.yaml:ro" promptfoo promptfoo eval -c /workspace/agentic-2026-native-promptfoo.yaml --no-cache --max-concurrency 1 --output /results/results.json --no-progress-bar --no-table
    if ($LASTEXITCODE -ne 0) { throw "Live Promptfoo evaluation failed with exit code $LASTEXITCODE" }
  } finally { Pop-Location }

  $endedUtc = (Get-Date).ToUniversalTime().ToString('o')
  Set-Content -LiteralPath (Join-Path $RunDir 'ended_utc.txt') -Value $endedUtc -Encoding utf8
  if ($SkipPostprocess) { Write-Host "Promptfoo completed in $RunDir"; return }
  & $python (Join-Path $PSScriptRoot 'export_promptfoo_native_gateway.py') --run-dir $RunDir --start-utc $startedUtc --end-utc $endedUtc --expected-model $ExpectedModel
  if ($LASTEXITCODE -ne 0) { throw 'Live evidence export or validation failed' }
  & $python (Join-Path $PSScriptRoot 'copy_control_plane_logs.py') --run-dir $RunDir
  if ($LASTEXITCODE -ne 0) { throw 'Emulator control-plane log preservation failed' }
  & $python (Join-Path $PSScriptRoot 'build_native_gateway_dashboard.py') --run-dir $RunDir
  if ($LASTEXITCODE -ne 0) { throw 'Live Splunk dashboard installation failed' }
  & $python (Join-Path $PSScriptRoot 'build_native_casebook.py') --run-dir $RunDir
  if ($LASTEXITCODE -ne 0) { throw 'Native evidence casebook generation failed' }
  & $python (Join-Path $PSScriptRoot 'write_native_run_readme.py') --run-dir $RunDir
  if ($LASTEXITCODE -ne 0) { throw 'Native run README generation failed' }
  & $python (Join-Path $PSScriptRoot 'build_portable_export.py') --run-dir $RunDir
  if ($LASTEXITCODE -ne 0) { throw 'Portable native evidence export failed' }
  & $python (Join-Path $PSScriptRoot 'bundle_native_gateway.py') --run-dir $RunDir
  if ($LASTEXITCODE -ne 0) { throw 'Native evidence bundle generation failed' }
  Write-Host "Native LiteLLM evidence and dashboard saved in $RunDir"
} finally {
  if ($server -and -not $server.HasExited) { Stop-Process -Id $server.Id }
  if ($litellmOverridden) {
    Push-Location $compose
    try {
      & docker compose -f docker-compose.yml up -d --no-deps --force-recreate litellm
      if ($LASTEXITCODE -ne 0) { throw 'Could not restore default LiteLLM callback in the isolated lab' }
    } finally { Pop-Location }
  }
  foreach ($name in $managedEnv) {
    if ($null -eq $previousEnv[$name]) { Remove-Item -Path "Env:$name" -ErrorAction SilentlyContinue }
    else { Set-Item -Path "Env:$name" -Value $previousEnv[$name] }
  }
}
