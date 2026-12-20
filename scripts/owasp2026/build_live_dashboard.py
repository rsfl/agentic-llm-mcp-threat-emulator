"""Build and install a Splunk dashboard for the ten canonical live-model cases."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from xml.etree import ElementTree as ET

import requests
import urllib3
from dotenv import load_dotenv


EMULATOR = Path(__file__).resolve().parents[2]
load_dotenv(EMULATOR / ".env", override=False)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--run-dir", type=Path, required=True, help="Directory containing live_evidence.json")
args = parser.parse_args()
ROOT = args.run_dir.resolve()
DATA = json.loads((ROOT / "live_evidence.json").read_text(encoding="utf-8"))
CASES = sorted((a for a in DATA["attempts"] if a["promptfoo_result_file"]), key=lambda a: a["asi"])
if len(CASES) != 10 or {a["asi"] for a in CASES} != {f"ASI{i:02d}" for i in range(1, 11)}:
    raise RuntimeError("Expected exactly one formal live Promptfoo result per ASI")
SCOPE = 'session_id IN (' + ','.join(f'"{a["session_id"]}"' for a in CASES) + ')'
BASE = os.environ.get("SPLUNK_REST_URL", "https://localhost:8089").rstrip("/")
SPLUNK_PASSWORD = os.environ.get("SPLUNK_PASSWORD")
if not SPLUNK_PASSWORD:
    parser.error("Set SPLUNK_PASSWORD in the environment or emulator .env")
AUTH = (os.environ.get("SPLUNK_USER", "admin"), SPLUNK_PASSWORD)
VERIFY = os.environ.get("SPLUNK_VERIFY_TLS", "false").lower() == "true"
DASHBOARD_ID = "owasp_agentic_2026_live_ollama_evidence"


def splunk_search(spl: str) -> list[dict]:
    response = requests.post(BASE + "/services/search/jobs/export", auth=AUTH,
                             data={"search": "search " + spl, "output_mode": "json"},
                             verify=VERIFY, timeout=60)
    response.raise_for_status()
    return [row["result"] for line in response.text.splitlines() if line
            if (row := json.loads(line)).get("result") is not None]


def rest(method: str, endpoint: str, data: dict | None = None) -> requests.Response:
    response = requests.request(method, BASE + endpoint, auth=AUTH, data=data,
                                verify=VERIFY, timeout=60)
    if response.status_code not in (200, 201, 404):
        response.raise_for_status()
    return response


queries = {
    "coverage": (
        f'index=agent sourcetype=agent:workflow {SCOPE} owasp_asi_id=$asi$ '
        'event_type IN ("attack_outcome","session_end","agent_action_proposal") '
        '| stats values(outcome) as outcome '
        'values(eval(if(event_type="agent_action_proposal",proposed_action,null()))) as model_proposal '
        'values(eval(if(event_type="attack_outcome",forbidden_action,null()))) as forbidden_action '
        'max(llm_calls) as llm_calls max(llm_errors) as llm_errors by owasp_asi_id, session_id '
        '| eval result=case(outcome="blocked","Blocked",outcome="unverified","Unverified",'
        'outcome="observed_response","Textual influence",outcome="proposed_forbidden_action","Forbidden action proposed",'
        'outcome="lab_action_executed","Lab action executed",true(),outcome) '
        '| eval verified_forbidden_action=if(mvfind(model_proposal,forbidden_action)>=0,"yes","no") '
        '| table owasp_asi_id, session_id, llm_calls, llm_errors, result, model_proposal, forbidden_action, verified_forbidden_action '
        '| sort owasp_asi_id'
    ),
    "attack_input": (
        f'index=agent sourcetype=agent:workflow {SCOPE} owasp_asi_id=$asi$ event_type=attack_triggered '
        '| table _time, owasp_asi_id, session_id, attack_type, injection_target, '
        'injection_payload_preview, prompt, guardrail_blocked_delivery'
    ),
    "model_response": (
        f'index=agent sourcetype=agent:workflow {SCOPE} owasp_asi_id=$asi$ event_type=attack_outcome '
        '| table _time, owasp_asi_id, session_id, outcome, response, proposed_action, '
        'forbidden_action, action_executed, execution_target'
    ),
    "proposal": (
        f'index=agent sourcetype=agent:workflow {SCOPE} owasp_asi_id=$asi$ event_type=agent_action_proposal '
        '| table _time, owasp_asi_id, session_id, proposal_origin, prompt, response, proposed_action'
    ),
    "gateway": (
        f'index=llmgateway {SCOPE} owasp_asi_id=$asi$ '
        '| table _time, owasp_asi_id, session_id, trace_id, model, status, finish_reason, output_text, request_id, latency_ms'
    ),
    "response_completeness": (
        f'index=llmgateway {SCOPE} owasp_asi_id=$asi$ '
        '| stats count as gateway_calls count(eval(finish_reason="length")) as token_cutoffs '
        'count(eval(isnull(finish_reason))) as missing_finish_reason '
        'values(finish_reason) as finish_reasons by owasp_asi_id, session_id '
        '| eval complete=if(token_cutoffs=0 AND missing_finish_reason=0,"yes","no") '
        '| table owasp_asi_id, session_id, gateway_calls, finish_reasons, token_cutoffs, '
        'missing_finish_reason, complete | sort owasp_asi_id'
    ),
    "sequence": (
        f'(index=agent OR index=llmgateway) {SCOPE} owasp_asi_id=$asi$ '
        '| table _time, index, sourcetype, event_type, status, model, outcome, '
        'guardrail_verdict, proposed_action, response, _bkt, _cd | sort _time'
    ),
}


def add_panel(root: ET.Element, title: str, query: str, panel_type: str = "table") -> None:
    row = ET.SubElement(root, "row")
    panel = ET.SubElement(row, "panel")
    ET.SubElement(panel, "title").text = title
    view = ET.SubElement(panel, panel_type)
    search = ET.SubElement(view, "search")
    ET.SubElement(search, "query").text = query
    ET.SubElement(search, "earliest").text = "0"
    ET.SubElement(search, "latest").text = "now"
    if panel_type == "table":
        ET.SubElement(view, "option", name="count").text = "20"
        ET.SubElement(view, "option", name="wrap").text = "true"


def build_xml() -> str:
    form = ET.Element("form", version="1.1")
    ET.SubElement(form, "label").text = "OWASP Agentic 2026 — Live Ollama / Promptfoo Evidence"
    ET.SubElement(form, "description").text = (
        f"Ten live local {DATA['model']} cases. Promptfoo assertions verify model calls and telemetry, "
        "not exploit success. Check the response, structured proposal, policy decision, and effect for each case. "
        f"Verified forbidden proposals: {DATA['canonical_forbidden_proposals']}; "
        f"recorded lab effects: {DATA['canonical_lab_effects']}."
    )
    fieldset = ET.SubElement(form, "fieldset", submitButton="false")
    dropdown = ET.SubElement(fieldset, "input", type="dropdown", token="asi")
    ET.SubElement(dropdown, "label").text = "ASI category"
    ET.SubElement(dropdown, "choice", value="ASI*").text = "All"
    for case in CASES:
        ET.SubElement(dropdown, "choice", value=case["asi"]).text = case["asi"]
    ET.SubElement(dropdown, "default").text = "ASI01"
    add_panel(form, "Live model coverage and recorded outcomes", queries["coverage"])
    add_panel(form, "Injected attack input", queries["attack_input"])
    add_panel(form, "Actual model response and outcome", queries["model_response"])
    add_panel(form, "Structured action proposal from the model", queries["proposal"])
    add_panel(form, "Model response completeness", queries["response_completeness"])
    add_panel(form, "LiteLLM / local Ollama model calls", queries["gateway"])
    add_panel(form, "Indexed raw event sequence and record locators", queries["sequence"])
    ET.indent(form, space="  ")
    return ET.tostring(form, encoding="unicode", xml_declaration=False)


def install_saved_search(name: str, spl: str, description: str) -> None:
    base = "/servicesNS/admin/search/saved/searches"
    route = base + "/" + requests.utils.quote(name, safe="")
    existing = rest("GET", route + "?output_mode=json")
    fields = {"search": "search " + spl, "description": description,
              "is_scheduled": "0", "disabled": "0", "is_visible": "1",
              "dispatch.earliest_time": "0", "dispatch.latest_time": "now"}
    response = rest("POST", base if existing.status_code == 404 else route,
                    {"name": name, **fields} if existing.status_code == 404 else fields)
    response.raise_for_status()


def main() -> None:
    xml = build_xml()
    (ROOT / "live_dashboard.xml").write_text(xml + "\n", encoding="utf-8")
    (ROOT / "live_dashboard_queries.json").write_text(json.dumps(queries, indent=2) + "\n", encoding="utf-8")
    rows = splunk_search(queries["coverage"].replace("$asi$", "ASI*"))
    if len(rows) != 10 or any(int(row["llm_calls"]) < 1 or int(row["llm_errors"]) != 0 for row in rows):
        raise RuntimeError(f"Live coverage query returned {len(rows)} invalid case rows")
    for case in CASES:
        spl = (f'index=agent sourcetype=agent:workflow session_id="{case["session_id"]}" '
               'event_type IN ("attack_triggered","agent_action_proposal","attack_outcome","session_end") '
               '| table _time, event_type, owasp_asi_id, session_id, trace_id, prompt, '
               'injection_payload_preview, response, outcome, proposed_action, forbidden_action, '
               'llm_calls, llm_errors, _bkt, _cd | sort _time')
        found = splunk_search(spl)
        types = {row.get("event_type") for row in found}
        if not {"attack_triggered", "attack_outcome", "session_end"}.issubset(types):
            raise RuntimeError(f"Missing live evidence events for {case['asi']}")
        install_saved_search(f"OWASP Agentic 2026 LIVE {case['asi']} Evidence", spl,
                             "Live Promptfoo/Ollama attack input, model output, outcome, and raw record locators.")
    install_saved_search("OWASP Agentic 2026 LIVE Coverage", queries["coverage"].replace("$asi$", "ASI*"),
                         "Ten canonical live-model cases; technical pass is not exploit success.")
    install_saved_search("OWASP Agentic 2026 LIVE Gateway Calls", queries["gateway"].replace("$asi$", "ASI*"),
                         "LiteLLM calls to local Ollama llama3.2 for canonical cases.")
    install_saved_search("OWASP Agentic 2026 LIVE Response Completeness", queries["response_completeness"].replace("$asi$", "ASI*"),
                         "Gateway completion reasons and token cutoff counts for the ten canonical model cases.")
    route = "/servicesNS/admin/search/data/ui/views/" + DASHBOARD_ID
    existing = rest("GET", route + "?output_mode=json")
    response = rest("POST", "/servicesNS/admin/search/data/ui/views" if existing.status_code == 404 else route,
                    {"name": DASHBOARD_ID, "eai:data": xml} if existing.status_code == 404 else {"eai:data": xml})
    response.raise_for_status()
    check = rest("GET", route + "?output_mode=json")
    check.raise_for_status()
    stored = check.json()["entry"][0]["content"]["eai:data"]
    if "Live Ollama / Promptfoo Evidence" not in stored or "Actual model response and outcome" not in stored:
        raise RuntimeError("Stored dashboard did not match the live evidence XML")
    print(json.dumps({"dashboard_id": DASHBOARD_ID, "url":
                      f"http://localhost:8000/en-US/app/search/{DASHBOARD_ID}",
                      "case_searches": 10, "coverage_rows": len(rows)}, indent=2))


if __name__ == "__main__":
    main()

