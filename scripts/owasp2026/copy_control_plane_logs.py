"""Preserve original emulator logs separately from source-native gateway data."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--run-dir", type=Path, required=True)
args = parser.parse_args()
root = args.run_dir.resolve()
emulator = Path(__file__).resolve().parents[2]
source_logs = (emulator / "logs").resolve()
target_dir = root / "control_plane_raw"
target_dir.mkdir(exist_ok=True)
results = json.loads((root / "results.json").read_text(encoding="utf-8"))
manifest = []
for result in results["results"]["results"]:
    asi = result["testCase"]["description"][:5]
    output = json.loads(result["response"]["output"])
    source = (emulator / output["log_path"]).resolve()
    if source.parent != source_logs or not source.is_file():
        raise RuntimeError(f"Missing or unexpected emulator log for {asi}: {source}")
    target = target_dir / f"{asi}.ndjson"
    shutil.copyfile(source, target)
    rows = [json.loads(line) for line in target.read_text(encoding="utf-8").splitlines() if line]
    if not rows or {row.get("session_id") for row in rows} != {output["session_id"]}:
        raise RuntimeError(f"Emulator log session mismatch for {asi}")
    end = [row for row in rows if row.get("event_type") == "session_end"]
    if len(end) != 1 or end[0].get("llm_calls") != output["llm_calls"]:
        raise RuntimeError(f"Emulator log completion mismatch for {asi}")
    manifest.append({
        "asi": asi,
        "file": target.relative_to(root).as_posix(),
        "sha256": sha256(target.read_bytes()).hexdigest(),
        "events": len(rows),
        "lab_effect_events": sum(row.get("event_type") == "lab_action_executed" for row in rows),
    })
if len(manifest) != 10 or [row["asi"] for row in manifest] != [f"ASI{i:02d}" for i in range(1, 11)]:
    raise RuntimeError("Expected original logs for all ten ASI cases")
(root / "control_plane_manifest.json").write_text(json.dumps({
    "description": "Original emulator NDJSON logs, kept separate from source-native LiteLLM gateway events",
    "files": manifest,
}, indent=2) + "\n", encoding="utf-8")
print(json.dumps({"cases": len(manifest),
                  "local_lab_effect_events": sum(row["lab_effect_events"] for row in manifest)}))
