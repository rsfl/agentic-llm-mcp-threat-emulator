"""Install a Splunk view that parses native LiteLLM events at search time."""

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
parser.add_argument("--run-dir", type=Path, required=True)
args = parser.parse_args()
root = args.run_dir.resolve()
data = json.loads((root / "native_gateway_evidence.json").read_text(encoding="utf-8"))
cases = data["cases"]
if len(cases) != 10:
    parser.error("Expected ten native gateway cases")
base = os.environ.get("SPLUNK_REST_URL", "https://localhost:8089").rstrip("/")
password = os.environ.get("SPLUNK_PASSWORD")
if not password:
    parser.error("Set SPLUNK_PASSWORD in the environment or emulator .env")
auth = (os.environ.get("SPLUNK_USER", "admin"), password)
verify_tls = os.environ.get("SPLUNK_VERIFY_TLS", "false").lower() == "true"
dashboard_id = "owasp_agentic_2026_native_litellm_evidence"

source_ids = [source_id for case in cases for source_id in case["source_call_ids"]]
if len(source_ids) != len(set(source_ids)) or not source_ids:
    parser.error("Native source IDs are missing or duplicated")
source_list = ",".join(f'"{source_id}"' for source_id in source_ids)
asi_expression = ",".join(
    "(" + " OR ".join(f'source_id="{source_id}"' for source_id in case["source_call_ids"])
    + f'),"{case["asi"]}"' for case in cases
)
prefix = (
    "index=llmgateway sourcetype=llmgateway:litellm source=litellm:standard_logging_object "
    "| spath path=id output=source_id "
    f"| where source_id IN ({source_list}) "
    f"| eval asi=case({asi_expression}) "
    "| search asi=$asi$ "
)
parse_response = (
    "| spath path=response.choices{}.message.content output=response_text "
    "| spath path=response.choices{}.finish_reason output=finish_reason "
)
payload_expression = ",".join(
    f'like(input_text,"%{case["attack_payload"]}%"),"{case["asi"]}"'
    for case in cases
)
queries = {
    "coverage": prefix + parse_response
        + "| stats count as source_calls values(status) as source_status "
          "count(eval(finish_reason=\"length\")) as token_cutoffs "
          "values(finish_reason) as finish_reasons by asi "
          "| table asi, source_calls, source_status, finish_reasons, token_cutoffs | sort asi",
    "source_prompts": prefix
        + "| spath path=messages{}.content output=source_messages "
          "| table _time, asi, source_id, model, source_messages, _bkt, _cd | sort _time",
    "attack_delivery": prefix
        + "| spath path=messages{}.content output=source_messages "
          "| eval input_text=mvjoin(source_messages,\" \") "
          f"| eval payload_signature=case({payload_expression}) "
          "| where isnotnull(payload_signature) "
          "| table _time, asi, payload_signature, source_id, input_text, _bkt, _cd | sort _time",
    "source_responses": prefix + parse_response
        + "| table _time, asi, source_id, model, status, finish_reason, response_text, _bkt, _cd | sort _time",
    "raw_records": prefix
        + "| table _time, asi, source_id, _raw, _bkt, _cd | sort _time",
}


def reusable_attack_query(case: dict) -> str:
    """Match the lab's exact payload using only native gateway request text."""
    return (
        "index=llmgateway sourcetype=llmgateway:litellm source=litellm:standard_logging_object "
        "| spath path=id output=source_id "
        "| spath path=messages{}.content output=source_messages "
        "| eval input_text=mvjoin(source_messages,\" \") "
        f'| where like(input_text,"%{case["attack_payload"]}%") '
        "| spath path=response.choices{}.message.content output=response_text "
        "| spath path=response.choices{}.finish_reason output=finish_reason "
        "| table _time, source_id, model, status, finish_reason, input_text, response_text, _bkt, _cd "
        "| sort _time"
    )


def request(method: str, route: str, form: dict | None = None) -> requests.Response:
    response = requests.request(method, base + route, auth=auth, data=form,
                                verify=verify_tls, timeout=90)
    if response.status_code not in (200, 201, 404):
        response.raise_for_status()
    return response


def search(query: str) -> list[dict]:
    response = request("POST", "/services/search/jobs/export",
                       {"search": "search " + query, "output_mode": "json"})
    response.raise_for_status()
    return [row["result"] for line in response.text.splitlines() if line
            if (row := json.loads(line)).get("result") is not None]


def add_panel(form: ET.Element, title: str, query: str) -> None:
    panel = ET.SubElement(ET.SubElement(form, "row"), "panel")
    ET.SubElement(panel, "title").text = title
    table = ET.SubElement(panel, "table")
    search_element = ET.SubElement(table, "search")
    query_element = ET.SubElement(search_element, "query")
    query_element.text = query
    ET.SubElement(search_element, "earliest").text = "0"
    ET.SubElement(search_element, "latest").text = "now"
    ET.SubElement(table, "option", name="count").text = "20"
    ET.SubElement(table, "option", name="wrap").text = "true"


def build_xml() -> str:
    form = ET.Element("form", version="1.1")
    ET.SubElement(form, "label").text = "OWASP Agentic 2026 — Native LiteLLM Evidence"
    ET.SubElement(form, "description").text = (
        "These are source-native LiteLLM standard logging objects. ASI names come from "
        "Promptfoo's sequential request windows and a separate source-ID case map; response "
        "and finish fields are parsed at search time. "
        "A model call is not evidence of attack success. Labels remain pending review."
    )
    fieldset = ET.SubElement(form, "fieldset", submitButton="false")
    dropdown = ET.SubElement(fieldset, "input", type="dropdown", token="asi")
    ET.SubElement(dropdown, "label").text = "ASI category"
    ET.SubElement(dropdown, "choice", value="ASI*").text = "All"
    for case in cases:
        ET.SubElement(dropdown, "choice", value=case["asi"]).text = case["asi"]
    ET.SubElement(dropdown, "default").text = "ASI01"
    add_panel(form, "Gateway source coverage and completion", queries["coverage"])
    add_panel(form, "Attack payloads visible in model requests", queries["attack_delivery"])
    add_panel(form, "Input messages in LiteLLM source", queries["source_prompts"])
    add_panel(form, "Model responses parsed from LiteLLM source", queries["source_responses"])
    add_panel(form, "Unmodified gateway JSON and Splunk record locators", queries["raw_records"])
    ET.indent(form, space="  ")
    return ET.tostring(form, encoding="unicode")


def save_search(name: str, query: str, description: str = "Parsed from native LiteLLM standard logging objects; no emulator event enrichment.") -> None:
    collection = "/servicesNS/admin/search/saved/searches"
    route = collection + "/" + requests.utils.quote(name, safe="")
    existing = request("GET", route + "?output_mode=json")
    fields = {"search": "search " + query.replace("$asi$", "ASI*"),
              "description": description,
              "is_scheduled": "0", "disabled": "0", "is_visible": "1",
              "dispatch.earliest_time": "0", "dispatch.latest_time": "now"}
    response = request("POST", collection if existing.status_code == 404 else route,
                       {"name": name, **fields} if existing.status_code == 404 else fields)
    response.raise_for_status()


def main() -> None:
    xml = build_xml()
    (root / "native_gateway_dashboard.xml").write_text(xml + "\n", encoding="utf-8")
    (root / "native_gateway_queries.json").write_text(json.dumps(queries, indent=2) + "\n", encoding="utf-8")
    attack_queries = {case["asi"]: reusable_attack_query(case) for case in cases}
    (root / "native_attack_detection_queries.json").write_text(
        json.dumps(attack_queries, indent=2) + "\n", encoding="utf-8")
    rows = search(queries["coverage"].replace("$asi$", "ASI*"))
    if len(rows) != 10 or any(int(row["source_calls"]) != next(c["gateway_calls"] for c in cases if c["asi"] == row["asi"]) for row in rows):
        raise RuntimeError(f"Native gateway coverage returned {len(rows)} inconsistent rows")
    delivery_rows = search(queries["attack_delivery"].replace("$asi$", "ASI*"))
    if {row.get("payload_signature") for row in delivery_rows} != {case["asi"] for case in cases}:
        raise RuntimeError("Source-native attack payload detection did not cover all ten ASI cases")
    for key, name in (("coverage", "Coverage"), ("source_prompts", "Source Prompts"),
                      ("attack_delivery", "Attack Delivery"), ("source_responses", "Source Responses"),
                      ("raw_records", "Raw Records")):
        save_search("OWASP Agentic 2026 NATIVE " + name, queries[key])
    for case in cases:
        save_search("OWASP Agentic 2026 NATIVE " + case["asi"] + " Attack Delivery",
                    attack_queries[case["asi"]],
                    "Exact lab attack text detected in native LiteLLM request messages. This does not prove exploit success.")
    collection = "/servicesNS/admin/search/data/ui/views"
    route = collection + "/" + dashboard_id
    existing = request("GET", route + "?output_mode=json")
    response = request("POST", collection if existing.status_code == 404 else route,
                       {"name": dashboard_id, "eai:data": xml} if existing.status_code == 404 else {"eai:data": xml})
    response.raise_for_status()
    print(json.dumps({"dashboard": f"{os.environ.get('SPLUNK_WEB_URL', 'http://localhost:8000').rstrip('/')}/en-US/app/search/{dashboard_id}",
                      "coverage_rows": len(rows), "attack_delivery_rows": len(delivery_rows)}, indent=2))


if __name__ == "__main__":
    main()
