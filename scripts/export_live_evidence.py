"""Export a live scenario's agent, gateway, and Galileo events from Splunk."""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from verify_splunk import search


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("session_id")
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", args.session_id):
        parser.error("session_id must be a UUID")

    scope = f'session_id="{args.session_id}"'
    counts = search(
        f'(index=agent OR index=llmgateway) {scope} '
        '| stats count as events by index, owasp_asi_id | sort index'
    )
    run = search(
        f'index=agent {scope} event_type=session_end '
        '| table session_id, trace_id, owasp_asi_id, llm_calls, llm_errors, hec_sent, hec_failed'
    )
    outcomes = search(
        f'index=agent {scope} event_type=attack_outcome '
        '| stats count by outcome, owasp_asi_id'
    )
    traces = search(
        f'index=agent {scope} sourcetype=agent:galileo '
        '| stats count(eval(event_type="galileo_trace")) as traces '
        'count(eval(event_type="galileo_span")) as spans by trace_id, owasp_asi_id'
    )
    joined = search(
        f'(index=agent OR index=llmgateway) {scope} trace_id!="" '
        '| stats dc(index) as sources by trace_id | where sources=2'
    )
    if len(run) != 1 or int(run[0]["llm_calls"]) < 1 or int(run[0]["llm_errors"]) != 0:
        raise RuntimeError("Live run lacks a successful model call summary")
    if len(joined) != 1 or len(traces) != 1 or int(traces[0]["traces"]) != 1:
        raise RuntimeError("Live run lacks a shared gateway and Galileo SDK trace")

    events = search(
        f'(index=agent OR index=llmgateway) {scope} '
        '| sort 0 _time | fields _time, _raw, sourcetype, source, index, _bkt, _cd, _indextime'
    )
    expected = sum(int(row["events"]) for row in counts)
    if len(events) != expected:
        raise RuntimeError(f"Exported {len(events)} of {expected} live events")
    if any(not event.get("_bkt") or not event.get("_cd") for event in events):
        raise RuntimeError("Exported live events lack Splunk _bkt/_cd record locators")

    args.output_dir.mkdir(parents=True, exist_ok=True)
    with (args.output_dir / "live_asi04_events.ndjson").open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps(event, ensure_ascii=False) + "\n")
    evidence = {
        "session_id": args.session_id,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "mode": "live_litellm_ollama",
        "counts": counts,
        "run": run[0],
        "outcomes": outcomes,
        "sdk_traces": traces,
        "shared_traces": joined,
        "exported_events": len(events),
        "event_file": "live_asi04_events.ndjson",
    }
    (args.output_dir / "live_asi04_evidence.json").write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps({"session_id": args.session_id, "events": len(events),
                      "llm_calls": run[0]["llm_calls"], "outcomes": outcomes}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
