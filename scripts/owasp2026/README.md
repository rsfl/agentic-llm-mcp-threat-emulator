# OWASP Agentic 2026 live evaluation and replay tools

The live runner sends all ten `scenarios/asi*.yaml` workflows through Promptfoo, the emulator, LiteLLM, and local Ollama. It disables the emulator's heuristic guardrail so injected content can reach the model, and uses observe mode so proposed actions affect only the isolated in-memory lab. The emulator sends no session, trace, workflow, or ASI metadata to the gateway in any mode. In source-native mode it also does not ship its workflow or Galileo events to Splunk. LiteLLM's callback indexes its complete `standard_logging_object` without flattened ASI or outcome fields. Promptfoo case names, timing windows, native call-ID mapping, and future labels are stored separately from raw gateway events. A Promptfoo assertion pass means the model ran; it does not mean the attack succeeded.

## Prerequisites

- Clone this repository and `rsfl/splunk-mcp-llm-siemulator`. Pass the SIEMulator Compose directory or isolated lab directory with `-SiemulatorDir` when they are not siblings.
- Start the SIEMulator Splunk and LiteLLM services. Default HEC and REST ports are `8088` and `8089`; an isolated lab uses `manifest.json` to map its host ports.
- The runner uses this repository's `docker-compose.native-litellm.yaml` and `native_litellm_callback.py` to switch LiteLLM to source-native records for the run, then restores SIEMulator v3.3's default enriched callback. It does not edit SIEMulator source files.
- Create `.venv` in this repository and install its Python requirements.
- Install Node.js and Docker Desktop. The runner uses PowerShell on Windows.
- The runner reads the selected SIEMulator lab's private `.env` and maps its HEC, REST, LiteLLM, Ollama, Bifrost, and MCP ports. Do not commit credentials or generated results. Stop any pre-existing emulator server on port 7171 before running.

## Run live model evaluation

From this repository:

```powershell
.\scripts\owasp2026\run_promptfoo_live.ps1 -SiemulatorDir 'C:\path\to\splunk-mcp-llm-siemulator\live-lab-splunk10' -RunDir '..\reports\live-agentic-run'
```

The script temporarily restarts LiteLLM with this repository's native callback, starts the emulator HTTP service, evaluates all ten cases with cache disabled and one concurrent test, validates local `llama3.2` gateway calls and Splunk record locators, and installs the native-source dashboard at the selected lab's `SPLUNK_WEB_URL` (default `http://localhost:8000`). Natural-language calls allow up to 128 output tokens and structured action proposals up to 64. The exporter rejects any native gateway response with `finish_reason=length`, a missing response, a failed status, or a mismatched call count. It also rejects gateway request metadata containing emulator IDs. The runner sets a 600-second emulator gateway timeout and 30-minute Promptfoo request timeout for slow CPU-only Ollama runs. The run directory contains unchanged `results.json`, exact source `_raw` JSON in `gateway_raw/` and `gateway_raw_by_date/`, Splunk locator records in `gateway_index_records/`, a separate `native_gateway_evidence.json` / `native_cases.csv` parser view, and `native_casebook.html` with complete source prompts and responses. Promptfoo runs one case at a time; the exporter maps the source calls to the request windows and checks expected call counts. Any extra source call makes attribution ambiguous and fails export. Set `-ExpectedModel` if the configured local Ollama model differs from `llama3.2`.

`export_promptfoo_live.py` and `build_live_dashboard.py` remain for the previous enriched-event format and historical runs. New runs use `export_promptfoo_native_gateway.py` and `build_native_gateway_dashboard.py`. The native exporter requires exactly one formal Promptfoo result per ASI and verifies that the exact attack payload appears in a gateway request message. It keeps the ten case labels outside the source events. The dashboard builder installs ten reusable Splunk searches named `OWASP Agentic 2026 NATIVE ASIxx Attack Delivery`, each matching the lab's exact payload in the native `messages` field. These searches prove delivery to the model, not a successful forbidden action.

`build_portable_export.py` builds `portable_export.zip` from a validated run without contacting Splunk. It contains the original gateway NDJSON by UTC completion date, a source-derived CSV view, a separate JSON case map, the original Promptfoo result, emulator logs in their own directory, optional pending-review labels, and SHA-256 checksums. Import the NDJSON or CSV into another platform; join cases by native call `id` only when analysis needs OWASP categories. No labels or emulator IDs are written into the gateway events.

## Local SIEMulator v3.3 candidate verification

On 2026-12-20, the emulator-owned override ran all ten cases locally against the unchanged SIEMulator v3.3 Splunk 10.6.2.5 lab: 10/10 Promptfoo execution assertions passed with zero errors, 40 native LiteLLM calls were matched to indexed Splunk records, all ten attack payloads appeared in source requests, and the dashboard, casebook, and export bundles completed. The dashboard used mapped web port 31000. The runner then restored the lab's default enriched callback. The emulator unit suite passed 15/15 and the native parser suite passed 7/7. The final model control-plane counts were one isolated lab action, four observed responses, and five unverified cases; attack outcome labels remain pending review.

## Deterministic replay

The separate `run_promptfoo_replay.ps1` uses `agentic-2026-replay-promptfoo.yaml` with `no_llm:true` and synthetic in-memory effects. Its dashboard and detection hits must not be presented as live model behavior.

`SPLUNK_REST_URL`, `SPLUNK_USER`, `SPLUNK_PASSWORD`, and `SPLUNK_VERIFY_TLS` configure REST access. Keep credentials and generated evidence outside Git.
