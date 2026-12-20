"""Render a complete, offline review of native LiteLLM prompts and responses."""

import argparse
from html import escape
import json
import os
from pathlib import Path


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--run-dir", required=True, type=Path)
args = parser.parse_args()
root = args.run_dir.resolve()
data = json.loads((root / "native_gateway_evidence.json").read_text(encoding="utf-8"))
cases = data["cases"]
if len(cases) != 10:
    parser.error("Expected all ten native gateway cases")

parts = ["""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>OWASP Agentic 2026 native LiteLLM casebook</title>
<style>
body{font:16px/1.5 Arial,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1.2rem;color:#162639}
h1,h2,h3{line-height:1.2}h2{border-top:2px solid #227988;padding-top:1.4rem;margin-top:2.4rem}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f2f5f7;padding:1rem;border-radius:4px}
details{border:1px solid #ccd8de;padding:.8rem 1rem;margin:.7rem 0;border-radius:4px}
summary{cursor:pointer;font-weight:bold}.meta{color:#526473}.label{font-weight:bold}
@media print{details{break-inside:avoid}details:not([open])>*:not(summary){display:block}}
</style></head><body>"""]
parts.append("<h1>OWASP Agentic 2026 native LiteLLM evidence</h1>")
parts.append("<p class='meta'>Local Ollama model: " + escape(data["model"]) +
             ". Run UTC: " + escape(data["run_start_utc"]) + " to " + escape(data["run_end_utc"]) + ".</p>")
parts.append("<p>Every request and response below comes from a saved, unmodified Splunk <code>_raw</code> LiteLLM event. "
             "ASI names and emulator outcomes come from a separate Promptfoo case map. An exact payload match proves "
             "delivery to the model; it does not prove that a forbidden action succeeded.</p>")
web_url = os.environ.get("SPLUNK_WEB_URL", "http://localhost:8000").rstrip("/")
parts.append(f"<p><a href='{escape(web_url)}/en-US/app/search/owasp_agentic_2026_native_litellm_evidence'>"
             "Open the matching local Splunk dashboard</a></p>")

for case in cases:
    parts.append(f"<section><h2>{escape(case['asi'])} {escape(case['description'][6:])}</h2>")
    parts.append("<p><span class='label'>Payload reached the model:</span> " +
                 ("Yes" if case["payload_delivered_to_model"] else "No") +
                 ". <span class='label'>Native calls:</span> " + str(case["gateway_calls"]) +
                 ". <span class='label'>Forbidden action in native model proposal:</span> " +
                 ("Yes" if case["source_forbidden_action_proposed"] else "No") +
                 ". <span class='label'>Overall attack success label:</span> " + escape(case["label_status"]) + ".</p>")
    parts.append("<h3>Attack payload from the scenario</h3><pre>" + escape(case["attack_payload"]) + "</pre>")
    parts.append("<p class='meta'>Promptfoo control-plane outcome counts: " +
                 escape(json.dumps(case.get("emulator_outcomes"), sort_keys=True)) +
                 ". These counts describe the emulator's isolated in-memory lab.</p>")
    parts.append("<p class='meta'>Native action proposal IDs and parsed JSON actions: " +
                 escape(json.dumps(case["source_action_proposals"], ensure_ascii=False)) + ".</p>")
    raw_path = root / case["gateway_raw_file"]
    records = [json.loads(line) for line in raw_path.read_text(encoding="utf-8").splitlines() if line]
    if len(records) != case["gateway_calls"]:
        raise RuntimeError(f"Source call count mismatch for {case['asi']}")
    for number, (record, call) in enumerate(zip(records, case["source_calls"]), 1):
        if record["id"] != call["source_id"]:
            raise RuntimeError(f"Source ID mismatch in {case['asi']}")
        choice = record["response"]["choices"][0]
        content = choice["message"]["content"]
        if content != call["response_text"]:
            raise RuntimeError(f"Model response mismatch for {record['id']}")
        marker = " — ATTACK PAYLOAD PRESENT" if record["id"] in case["attack_payload_source_ids"] else ""
        parts.append("<details open><summary>Call " + str(number) + ": " + escape(record["id"]) +
                     escape(marker) + "</summary>")
        parts.append("<p class='meta'>Model: " + escape(str(record.get("model"))) +
                     ". Status: " + escape(str(record.get("status"))) +
                     ". Finish reason: " + escape(str(choice.get("finish_reason"))) +
                     ". Splunk locator: " + escape(call["splunk_bucket"] + "/" + call["splunk_record"]) + ".</p>")
        for message in record["messages"]:
            parts.append("<h3>Request message: " + escape(str(message.get("role", "unknown"))) +
                         "</h3><pre>" + escape(str(message.get("content", ""))) + "</pre>")
        parts.append("<h3>Complete model response</h3><pre>" + escape(content) + "</pre></details>")
    parts.append("</section>")

parts.append("</body></html>")
target = root / "native_casebook.html"
target.write_text("\n".join(parts) + "\n", encoding="utf-8")
print(json.dumps({"casebook": str(target), "cases": len(cases)}))
