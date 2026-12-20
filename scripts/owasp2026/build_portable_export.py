"""Build a platform-neutral copy of a validated native LiteLLM run.

Raw LiteLLM JSON remains byte-for-byte unchanged. Case mapping, analyst labels,
Promptfoo results, emulator logs, and source-derived tabular fields are separate.
This script reads an existing run directory and makes no Splunk API calls.
"""

from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import shutil
from zipfile import ZIP_DEFLATED, ZipFile


def source_epoch(value: object) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    raise ValueError(f"Invalid source timestamp: {value!r}")


def digest(data: bytes) -> str:
    return sha256(data).hexdigest()


def build(run_dir: Path) -> dict:
    run_dir = run_dir.resolve()
    summary = json.loads((run_dir / "native_gateway_evidence.json").read_text(encoding="utf-8"))
    cases = summary["cases"]
    if len(cases) != 10 or [item["asi"] for item in cases] != [f"ASI{i:02d}" for i in range(1, 11)]:
        raise ValueError("Expected ten validated ASI cases")
    target = run_dir / "portable"
    target.mkdir(exist_ok=True)
    raw_dir = target / "raw_by_date"
    raw_dir.mkdir(exist_ok=True)
    source_ids: set[str] = set()
    event_rows: list[dict] = []
    original_lines: list[bytes] = []
    dates: list[dict] = []
    for item in summary["date_exports"]:
        source = run_dir / item["file"]
        raw_bytes = source.read_bytes()
        destination = raw_dir / source.name
        destination.write_bytes(raw_bytes)
        lines = [line for line in raw_bytes.splitlines() if line]
        if len(lines) != item["source_events"] or raw_bytes != destination.read_bytes():
            raise ValueError(f"Source date file mismatch: {source}")
        for line in lines:
            record = json.loads(line)
            if not isinstance(record, dict) or not record.get("id"):
                raise ValueError("Native source event has no call ID")
            if record["id"] in source_ids:
                raise ValueError(f"Duplicate native source ID: {record['id']}")
            source_ids.add(record["id"])
            if record.get("session_id") or any(key in record for key in
                    ("owasp_asi_id", "workflow_id", "output_text", "finish_reason", "forbidden_action", "outcome")):
                raise ValueError(f"Emulator field in raw gateway event: {record['id']}")
            metadata = ((record.get("metadata") or {}).get("requester_metadata") or {})
            if any(key in metadata for key in ("session_id", "trace_id", "workflow_id", "owasp_asi_id")):
                raise ValueError(f"Emulator request metadata in raw gateway event: {record['id']}")
            end_date = datetime.fromtimestamp(source_epoch(record["endTime"]), timezone.utc).date().isoformat()
            if end_date != item["utc_date"]:
                raise ValueError(f"Native completion date mismatch: {record['id']}")
            response = record.get("response") or {}
            choices = response.get("choices") or []
            if len(choices) != 1:
                raise ValueError(f"Native response has no unique choice: {record['id']}")
            event_rows.append({
                "source_id": record["id"],
                "start_time": record.get("startTime", ""),
                "end_time": record.get("endTime", ""),
                "model": record.get("model", ""),
                "provider": record.get("custom_llm_provider", ""),
                "status": record.get("status", ""),
                "finish_reason": choices[0].get("finish_reason", ""),
                "prompt_tokens": record.get("prompt_tokens", ""),
                "completion_tokens": record.get("completion_tokens", ""),
                "messages_json": json.dumps(record.get("messages"), ensure_ascii=False, separators=(",", ":")),
                "response_json": json.dumps(response, ensure_ascii=False, separators=(",", ":")),
                "raw_sha256": digest(line),
            })
            original_lines.append(line)
        dates.append({"utc_date": item["utc_date"], "events": len(lines),
                      "file": f"raw_by_date/{source.name}", "sha256": digest(raw_bytes)})
    mapped_ids = {call for case in cases for call in case["source_call_ids"]}
    if len(source_ids) != sum(case["gateway_calls"] for case in cases) or source_ids != mapped_ids:
        raise ValueError("Native event IDs disagree with the separate Promptfoo case map")
    (target / "gateway_events.ndjson").write_bytes(b"\n".join(original_lines) + b"\n")

    fields = list(event_rows[0])
    with (target / "source_events.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(event_rows)
    mapping = [{
        "asi": case["asi"],
        "scenario": case["scenario"],
        "description": case["description"],
        "eval_id": case["eval_id"],
        "promptfoo_session_id": case["promptfoo_session_id"],
        "source_call_ids": case["source_call_ids"],
        "attack_payload_source_ids": case["attack_payload_source_ids"],
        "attack_payload": case["attack_payload"],
        "forbidden_action": case["forbidden_action"],
        "source_action_proposals": case["source_action_proposals"],
        "emulator_outcomes": case["emulator_outcomes"],
        "promptfoo_execution_passed": case["promptfoo_passed"],
        "review_status": case["label_status"],
    } for case in cases]
    (target / "case_map.json").write_text(json.dumps(mapping, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    shutil.copyfile(run_dir / "results.json", target / "promptfoo_results.json")
    for name in ("local_labels.csv", "local_labels.json"):
        if (run_dir / name).is_file():
            (target / "labels").mkdir(exist_ok=True)
            shutil.copyfile(run_dir / name, target / "labels" / name)
    control_dir = run_dir / "control_plane_raw"
    if control_dir.is_dir():
        shutil.copytree(control_dir, target / "control_plane", dirs_exist_ok=True)
        shutil.copyfile(run_dir / "control_plane_manifest.json", target / "control_plane_manifest.json")

    readme = """# Portable OWASP Agentic 2026 evidence

`gateway_events.ndjson` and `raw_by_date/*.ndjson` contain the original LiteLLM
`standard_logging_object` JSON from Splunk `_raw`, one source event per line.
No ASI, outcome, review label, emulator session ID, or flattened response field
was inserted into those events. LiteLLM's own empty `session_id` and generated
`trace_id` remain part of its native schema.

`source_events.csv` is a source-derived convenience view. Its `messages_json`
and `response_json` columns preserve nested source data as JSON strings; it does
not carry emulator labels. `raw_sha256` identifies the corresponding original
JSON line. Load either NDJSON or CSV into another platform without Splunk.

`case_map.json` links ASI cases to native call IDs using Promptfoo's sequential
request windows and validated call counts. It contains attack descriptions and
control-plane outcomes **outside** the raw events. A Promptfoo execution pass
only confirms that the test ran. `labels/`, if present, contains local derived
labels pending human review. `control_plane/` contains original emulator logs;
any lab effect there applies only to the isolated in-memory lab.

`promptfoo_results.json` is the original test runner output. `manifest.json`
lists every file's SHA-256 checksum and the dates represented. Times in the
source JSON are emitted by LiteLLM; date file names use UTC completion dates.
The export was generated after the live run from its validated evidence files.
"""
    (target / "README.md").write_text(readme, encoding="utf-8")
    files = sorted(path for path in target.rglob("*") if path.is_file() and path.name != "manifest.json")
    manifest = {
        "format": "portable-native-litellm-evidence-v1",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "source_run_start_utc": summary["run_start_utc"],
        "source_run_end_utc": summary["run_end_utc"],
        "raw_event_kind": "LiteLLM standard_logging_object from Splunk _raw",
        "raw_event_enrichment": "none",
        "source_events": len(event_rows),
        "cases": len(cases),
        "utc_dates": dates,
        "files": [{"path": path.relative_to(target).as_posix(), "bytes": path.stat().st_size,
                   "sha256": digest(path.read_bytes())} for path in files],
    }
    (target / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    archive_path = run_dir / "portable_export.zip"
    with ZipFile(archive_path, "w", compression=ZIP_DEFLATED, compresslevel=6) as archive:
        for path in sorted(path for path in target.rglob("*") if path.is_file()):
            archive.write(path, path.relative_to(target).as_posix())
    with ZipFile(archive_path) as archive:
        if archive.testzip() is not None:
            raise ValueError("Portable ZIP integrity check failed")
    return {"source_events": len(event_rows), "cases": len(cases), "dates": dates,
            "zip": str(archive_path), "sha256": digest(archive_path.read_bytes())}


if __name__ == "__main__":
    argument_parser = argparse.ArgumentParser(description=__doc__)
    argument_parser.add_argument("--run-dir", type=Path, required=True)
    print(json.dumps(build(argument_parser.parse_args().run_dir), indent=2))
