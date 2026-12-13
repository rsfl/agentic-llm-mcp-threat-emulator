# OWASP Agentic 2026 live evaluation and replay tools

The live runner sends all ten `scenarios/asi*.yaml` workflows through Promptfoo, the emulator, LiteLLM, and local Ollama. It saves the Promptfoo result, model responses, structured proposals, emulator logs, indexed Splunk records, and a dashboard keyed to the ten formal session IDs. The assertion pass means the model and telemetry pipeline ran; it does not mean the attack succeeded. A forbidden model proposal and a recorded lab effect are counted separately.

## Prerequisites

- Clone this repository and `rsfl/splunk-mcp-llm-siemulator` as sibling directories, or pass `-SiemulatorDir` to the runner.
- Start the SIEMulator Splunk container with HEC and REST available on `localhost:8088` and `localhost:8089`.
- Create `.venv` in this repository and install `requirements-galileo.txt` so SDK telemetry is available.
- Install Node.js and Docker Desktop. The runner uses PowerShell on Windows.
- Put local Splunk and HEC credentials in the emulator `.env` or supported environment variables. Do not commit `.env` or generated results.

## Run live model evaluation

From this repository:

```powershell
.\scripts\owasp2026\run_promptfoo_live.ps1 -RunDir '..\reports\live-agentic-run'
```

The script starts the emulator HTTP service if needed, evaluates all ten cases with cache disabled and one concurrent test, validates local `llama3.2` gateway calls and Splunk record locators for each formal case, and installs the live dashboard at `http://localhost:8000/en-US/app/search/owasp_agentic_2026_live_ollama_evidence`. The run directory contains `results.json`, `live_evidence.json`, `live_cases.csv`, `raw_emulator_events/`, `splunk_events/`, and `splunk_events_by_date/`. Splunk export is bounded by the UTC start and end timestamps captured around the evaluation; the dated NDJSON files group those indexed records by event date. CPU-only Ollama can take several minutes per case. Set `-ExpectedModel` if the configured local Ollama model differs from `llama3.2`.

For an evaluation split into multiple Promptfoo result files, run `export_promptfoo_live.py` with one `--result-file` per JSON and `--start-utc` / `--end-utc` around the combined evaluation window, then run `build_live_dashboard.py --run-dir <run directory>`. The exporter requires exactly one formal Promptfoo result per ASI and distinguishes additional partial/retry sessions.

## Deterministic replay

The separate `run_promptfoo_replay.ps1` uses `agentic-2026-replay-promptfoo.yaml` with `no_llm:true` and synthetic in-memory effects. Its dashboard and detection hits must not be presented as live model behavior.

`SPLUNK_REST_URL`, `SPLUNK_USER`, `SPLUNK_PASSWORD`, and `SPLUNK_VERIFY_TLS` configure REST access. Keep credentials and generated evidence outside Git.
