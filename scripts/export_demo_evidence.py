"""Export one OWASP simulation session and validate ten Splunk detections."""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from verify_splunk import search


ROOT = Path(__file__).resolve().parents[2]
DETECTIONS = ROOT / "splunk-mcp-llm-siemulator" / "agentic-2026-category-detections.spl"


def detection_searches() -> list[tuple[str, str]]:
    content = DETECTIONS.read_text(encoding="utf-8")
    searches = []
    for block in re.split(r"(?=^-- ASI\d{2} )", content, flags=re.MULTILINE):
        match = re.match(r"-- (ASI\d{2}) ", block)
        if not match:
            continue
        spl = " ".join(line.strip() for line in block.splitlines()
                       if line.strip() and not line.lstrip().startswith("--"))
        searches.append((match.group(1), spl))
    if {name for name, _ in searches} != {f"ASI{i:02d}" for i in range(1, 11)}:
        raise RuntimeError("Expected one detection search for every ASI01–ASI10 category")
    return searches


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("session_id")
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", args.session_id):
        parser.error("session_id must be a UUID")

    summary = search(
        f'index=agent session_id="{args.session_id}" '
        '| stats count as events '
        'count(eval(event_type="attack_triggered")) as attempts '
        'count(eval(event_type="agent_action_proposal")) as proposals '
        'count(eval(event_type="lab_action_executed")) as lab_effects '
        'count(eval(event_type="galileo_trace")) as sdk_traces '
        'count(eval(event_type="galileo_span")) as sdk_spans by owasp_asi_id '
        '| sort owasp_asi_id'
    )
    if {row["owasp_asi_id"] for row in summary} != {f"ASI{i:02d}" for i in range(1, 11)}:
        raise RuntimeError("Fresh Splunk session lacks one or more ASI categories")
    if any(int(row["lab_effects"]) != 1 or int(row["sdk_traces"]) != 1 for row in summary):
        raise RuntimeError("Each ASI must have one simulated effect and one SDK trace")

    detections = []
    for asi, spl in detection_searches():
        scoped = spl.replace("index=agent", f'index=agent session_id="{args.session_id}"', 1)
        rows = search(scoped)
        if len(rows) != 1 or int(rows[0]["proposals"]) != 1:
            raise RuntimeError(f"{asi} detection returned {len(rows)} matching sessions")
        detections.append({"asi": asi, "search": spl, "hits": rows})

    events = search(
        f'index=agent session_id="{args.session_id}" '
        '| sort 0 _time | fields _time, _raw, sourcetype, source, index, _bkt, _cd, _indextime'
    )
    expected = sum(int(row["events"]) for row in summary)
    if len(events) != expected:
        raise RuntimeError(f"Exported {len(events)} of {expected} indexed events")
    if any(not event.get("_bkt") or not event.get("_cd") for event in events):
        raise RuntimeError("Exported events lack Splunk _bkt/_cd record locators")

    args.output_dir.mkdir(parents=True, exist_ok=True)
    event_path = args.output_dir / "splunk_events.ndjson"
    with event_path.open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps(event, ensure_ascii=False) + "\n")
    evidence = {
        "session_id": args.session_id,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "mode": "deterministic_attacker_replay",
        "execution_target": "in_memory_lab",
        "splunk_index": "agent",
        "persistent_volumes": ["owasp_2026_agentic_splunk_var", "owasp_2026_agentic_splunk_etc"],
        "summary_by_asi": summary,
        "detections": detections,
        "exported_events": len(events),
        "event_file": event_path.name,
    }
    (args.output_dir / "evidence.json").write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps({"session_id": args.session_id, "events": len(events),
                      "detections": len(detections), "output_dir": str(args.output_dir)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
