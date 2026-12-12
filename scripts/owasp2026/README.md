# OWASP Agentic 2026 replay and evidence tools

These scripts turn the ten `scenarios/asi*.yaml` fixtures into a repeatable Splunk demo. Promptfoo orchestrates the deterministic emulator; the emulator emits workflow and Galileo SDK telemetry; the collector verifies category detection hits in Splunk and exports indexed raw records. No live-model exploit is claimed by this replay.

## Prerequisites

- Clone this repository and `rsfl/splunk-mcp-llm-siemulator` as sibling directories, or pass `-SiemulatorDir` to the runner.
- Start the SIEMulator Splunk container with HEC and REST available on `localhost:8088` and `localhost:8089`.
- Create `.venv` in this repository and install `requirements-galileo.txt` so SDK telemetry is available.
- Install Node.js and Docker Desktop. The runner uses PowerShell on Windows.
- Put local Splunk and HEC credentials in the emulator `.env` or supported environment variables. Do not commit `.env` or generated results.

## Run

From this repository:

```powershell
.\scripts\owasp2026\run_promptfoo_replay.ps1 -ReportDir '..\reports\owasp-agentic-2026'
```

The script starts the emulator HTTP service if needed, runs ten Promptfoo cases with cache disabled, validates each indexed detection and record count, and updates the Promptfoo Splunk dashboard. A timestamped run stays under `<ReportDir>/promptfoo_runs/`. The dashboard URL is `http://localhost:8000/en-US/app/search/owasp_agentic_2026_promptfoo_evidence`.

The collector reads detection searches from the report's direct replay `evidence.json` when present. Otherwise it reads the sibling SIEMulator's `agentic-2026-category-detections.spl`, so a Promptfoo-only clone works. `SPLUNK_REST_URL`, `SPLUNK_USER`, `SPLUNK_PASSWORD`, and `SPLUNK_VERIFY_TLS` configure REST access.
