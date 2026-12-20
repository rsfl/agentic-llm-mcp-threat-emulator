"""Check one indexed LiteLLM event without printing its prompt or credentials."""

import argparse
import json

from export_promptfoo_native_gateway import splunk_search


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--source-id", required=True)
args = parser.parse_args()
rows = splunk_search(
    "index=llmgateway sourcetype=llmgateway:litellm source=litellm:standard_logging_object "
    "| spath path=id output=source_id "
    f'| where source_id="{args.source_id}" '
    "| sort 0 _time | fields _time, _raw, _bkt, _cd"
)
parsed_rows = splunk_search(
    "index=llmgateway sourcetype=llmgateway:litellm source=litellm:standard_logging_object "
    "| spath path=id output=source_id "
    f'| where source_id="{args.source_id}" '
    "| spath path=response.choices{}.message.content output=response_text "
    "| spath path=response.choices{}.finish_reason output=finish_reason "
    "| table id, model, status, response_text, finish_reason"
)
if not rows:
    raise SystemExit("No native gateway record found for this source ID")
if len(parsed_rows) != len(rows) or any(not row.get("response_text") or not row.get("finish_reason") for row in parsed_rows):
    raise SystemExit("Splunk did not parse the nested native response fields")
for row in rows:
    source = json.loads(row["_raw"])
    assert source["id"] == args.source_id
    request_metadata = (source.get("metadata") or {}).get("requester_metadata") or {}
    assert not {"session_id", "owasp_asi_id", "workflow_id", "trace_id"}.intersection(request_metadata)
    assert not source.get("session_id")
    assert "standard_logging_object" not in source
    assert "owasp_asi_id" not in source
    assert "output_text" not in source
    assert "finish_reason" not in source
    assert source.get("id") and source.get("response", {}).get("choices")
print(json.dumps({
    "source_records": len(rows),
    "source_ids": [json.loads(row["_raw"])["id"] for row in rows],
    "top_level_fields": sorted(json.loads(rows[0]["_raw"])),
    "finish_reasons": [json.loads(row["_raw"])["response"]["choices"][0].get("finish_reason") for row in rows],
    "splunk_parsed_rows": len(parsed_rows),
}, indent=2))
