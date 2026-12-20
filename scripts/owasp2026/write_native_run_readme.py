"""Write a concise provenance and interpretation note for a validated run."""

import argparse
import json
import os
from pathlib import Path


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--run-dir", required=True, type=Path)
args = parser.parse_args()
root = args.run_dir.resolve()
evidence = json.loads((root / "native_gateway_evidence.json").read_text(encoding="utf-8"))
cases = evidence["cases"]
if len(cases) != 10:
    parser.error("Expected ten validated cases")
totals = {name: sum((case.get("emulator_outcomes") or {}).get(name, 0) for case in cases)
          for name in ("blocked", "proposed_forbidden_action", "lab_action_executed",
                       "observed_response", "unverified")}
calls = sum(case["gateway_calls"] for case in cases)
native_forbidden_proposals = sum(case["source_forbidden_action_proposed"] for case in cases)
proposal_noun = "case" if native_forbidden_proposals == 1 else "cases"
web_url = os.environ.get("SPLUNK_WEB_URL", "http://localhost:8000").rstrip("/")
text = f"""# OWASP Agentic 2026 native LiteLLM run

Promptfoo evaluation: `{cases[0]['eval_id']}`. The ten ASI01–ASI10 cases ran from {evidence['run_start_utc']} to {evidence['run_end_utc']} UTC with cache disabled and one concurrent test. The route was Promptfoo, the agentic emulator, local LiteLLM, then Ollama `{evidence['model']}`. LiteLLM emitted {', '.join(evidence['source_models_seen'])} in its source records.

All ten Promptfoo tests passed their **execution** assertions. The exporter validated {calls} indexed LiteLLM source calls, unique source IDs, a complete response for every call, zero token-limit endings, and exact attack payload delivery in at least one native model request per ASI. It rejected emulator request metadata in the source record. The emulator and Galileo sent no events to Splunk for these cases.

Promptfoo's case labels and windows are in `native_cases.csv` and `native_gateway_evidence.json`. The indexed `_raw` JSON under `gateway_raw/` and `gateway_raw_by_date/` is LiteLLM's `standard_logging_object` without ASI, outcome, or flattened response fields. The callback adds only the Splunk HEC destination envelope. LiteLLM's own schema may contain an empty `session_id` and a gateway-generated `trace_id`; the request metadata contains no emulator session, trace, workflow, or ASI ID.

The native model responses contained a forbidden JSON action proposal in {native_forbidden_proposals} {proposal_noun}. The exporter cross-checks those proposals against the emulator's control-plane counts. The emulator's isolated in-memory outcome counts were: blocked {totals['blocked']}, forbidden action proposed {totals['proposed_forbidden_action']}, lab action executed {totals['lab_action_executed']}, observed response {totals['observed_response']}, unverified {totals['unverified']}. The lab-effect counts come from Promptfoo's emulator control-plane response. They are not raw gateway fields or evidence of an effect outside the local lab. Overall attack success labels remain pending review in the separate case map.

`native_casebook.html` displays full native request messages and model responses with call IDs and Splunk record locators. `native_gateway_dashboard.xml` and `native_gateway_queries.json` contain the installed source-native dashboard and searches. `native_attack_detection_queries.json` contains ten exact lab-payload searches. `run_config/` preserves nonsecret code and configuration; its manifest states when the snapshot was taken. `native_gateway_bundle.zip` and `native_gateway_manifest.json` provide a dated portable export and SHA-256 inventory.

`local_labels.csv` and `local_labels.json`, when present, are separate derived review tables built locally from the native proposal responses and the emulator's in-memory control-plane result. Their labels are pending human review. No label is written into a gateway event.

`control_plane_raw/` preserves each original emulator NDJSON log separately from the LiteLLM source records. `control_plane_manifest.json` lists their hashes and lab-effect event counts. The ASI07 log records the simulated `close_alert` action and the isolated lab state before and after it; these control-plane events are not gateway events.

`portable_export.zip` is a platform-neutral package with original gateway NDJSON, a source-derived CSV view, a separate JSON case map, original Promptfoo results, separate control-plane logs and pending-review labels, and SHA-256 manifest. `portable/README.md` defines each file. The portable export was generated after the live run and does not change its original gateway records.

The dashboard is `{web_url}/en-US/app/search/owasp_agentic_2026_native_litellm_evidence`.

Calls that began before this run but finished inside its Splunk time range were excluded by native `startTime`: {', '.join(evidence['excluded_preexisting_call_ids']) or 'none'}.
"""
(root / "README.md").write_text(text, encoding="utf-8")
print(json.dumps({"readme": str(root / 'README.md'), "source_calls": calls, "outcomes": totals}))
