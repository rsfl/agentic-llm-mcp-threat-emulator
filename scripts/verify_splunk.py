"""Verify agent and LiteLLM telemetry in the local Splunk SIEMulator.

Example: python scripts/verify_splunk.py SESSION_ID --all-asi
         python scripts/verify_splunk.py SESSION_ID --require-gateway --require-galileo-sdk
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

import requests
import urllib3


def search(spl: str) -> list[dict]:
    url = os.environ.get("SPLUNK_REST_URL", "https://localhost:8089").rstrip("/")
    user = os.environ.get("SPLUNK_USER", "admin")
    password = os.environ.get("SPLUNK_PASSWORD", "Password1")
    verify_tls = os.environ.get("SPLUNK_VERIFY_TLS", "false").lower() == "true"
    if not verify_tls:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    response = requests.post(
        url + "/services/search/jobs/export",
        auth=(user, password),
        data={"search": "search " + spl, "output_mode": "json"},
        verify=verify_tls,
        timeout=30,
    )
    response.raise_for_status()
    return [json.loads(line)["result"] for line in response.text.splitlines()
            if line and "result" in json.loads(line)]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("session_id", help="UUID returned by the emulator")
    parser.add_argument("--all-asi", action="store_true", help="Require all ten lab effect events")
    parser.add_argument("--require-gateway", action="store_true", help="Require a shared trace ID in both indexes")
    parser.add_argument("--require-galileo-sdk", action="store_true",
                        help="Require SDK trace and span events in Splunk")
    parser.add_argument("--wait", type=int, default=30, help="Seconds to wait for indexing")
    args = parser.parse_args()
    if not all(c in "0123456789abcdef-" for c in args.session_id.lower()):
        parser.error("session_id must be a UUID")
    deadline = time.monotonic() + args.wait
    while True:
        rows = search(
            f"(index=agent OR index=llmgateway) session_id={args.session_id} "
            "| stats count by index, owasp_asi_id"
        )
        effects = search(
            f"index=agent session_id={args.session_id} event_type=lab_action_executed "
            "| stats count by owasp_asi_id"
        ) if args.all_asi else []
        joined = search(
            f"(index=agent OR index=llmgateway) session_id={args.session_id} trace_id!=\"\" "
            "| stats dc(index) as sources by trace_id | where sources=2"
        ) if args.require_gateway else []
        sdk = search(
            f"index=agent session_id={args.session_id} sourcetype=agent:galileo "
            "| stats count(eval(event_type=\"galileo_trace\")) as traces "
            "count(eval(event_type=\"galileo_span\")) as spans "
            "by trace_id, owasp_asi_id | where traces>0 AND spans>0"
        ) if args.require_galileo_sdk else []
        covered = {r["owasp_asi_id"] for r in effects if int(r["count"]) > 0}
        sdk_covered = {r["owasp_asi_id"] for r in sdk}
        complete = rows and (not args.all_asi or covered == {f"ASI{i:02d}" for i in range(1, 11)})
        complete = complete and (not args.require_gateway or bool(joined))
        complete = complete and (not args.require_galileo_sdk or bool(sdk))
        complete = complete and (not args.all_asi or not args.require_galileo_sdk
                                 or sdk_covered == {f"ASI{i:02d}" for i in range(1, 11)})
        if complete or time.monotonic() >= deadline:
            break
        time.sleep(2)
    print(json.dumps({"session_id": args.session_id, "indexes": rows,
                      "asi_effects": sorted(covered), "shared_traces": joined,
                      "sdk_traces": sdk}, indent=2))
    return 0 if complete else 1


if __name__ == "__main__":
    sys.exit(main())
