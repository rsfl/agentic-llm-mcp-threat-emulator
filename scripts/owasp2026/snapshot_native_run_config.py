"""Copy nonsecret run inputs into a native gateway evidence directory."""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess


emulator = Path(__file__).resolve().parents[2]
workspace = emulator.parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--run-dir", required=True, type=Path)
parser.add_argument("--siemulator-dir", type=Path, default=workspace / "splunk-mcp-llm-siemulator")
parser.add_argument("--phase", choices=("pre_launch", "post_launch"), default="pre_launch")
args = parser.parse_args()
siemulator = args.siemulator_dir.resolve()
source_repo = siemulator
lab_manifest = siemulator / "manifest.json"
if lab_manifest.exists():
    source_repo = Path(json.loads(lab_manifest.read_text(encoding="utf-8"))["source"]).resolve()
root = args.run_dir.resolve() / "run_config"
root.mkdir(parents=True, exist_ok=True)

inputs = [
    (siemulator, "agentic-2026-promptfoo.yaml"),
    (siemulator, "litellm/custom_callbacks.py"),
    (siemulator, "agentic-2026-live-evidence.spl"),
    (emulator, "scripts/owasp2026/agentic-2026-native-promptfoo.yaml"),
    (emulator, "scripts/owasp2026/native_litellm_callback.py"),
    (emulator, "scripts/owasp2026/docker-compose.native-litellm.yaml"),
    (emulator, "main.py"),
    (emulator, "emulator/agent.py"),
    (emulator, "emulator/gateway_client.py"),
    (emulator, "emulator/attack_injector.py"),
    (emulator, "emulator/lab_world.py"),
    (emulator, "emulator/scenario_loader.py"),
    (emulator, "scripts/owasp2026/run_promptfoo_live.ps1"),
    (emulator, "scripts/owasp2026/export_promptfoo_native_gateway.py"),
    (emulator, "scripts/owasp2026/copy_control_plane_logs.py"),
    (emulator, "scripts/owasp2026/build_native_gateway_dashboard.py"),
    (emulator, "scripts/owasp2026/build_native_casebook.py"),
    (emulator, "scripts/owasp2026/build_portable_export.py"),
    (emulator, "scripts/owasp2026/write_native_run_readme.py"),
    (emulator, "scripts/owasp2026/bundle_native_gateway.py"),
    (emulator, "scripts/owasp2026/snapshot_native_run_config.py"),
]
if lab_manifest.exists():
    inputs.append((siemulator, "manifest.json"))
inputs.extend((emulator, path.relative_to(emulator).as_posix()) for path in
              sorted((emulator / "scenarios").glob("asi*.yaml")))
files = []
for repo, relative in inputs:
    source = repo / relative
    target = root / repo.name / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    files.append({"path": target.relative_to(root).as_posix(),
                  "sha256": sha256(target.read_bytes()).hexdigest()})

repos = {}
for repo in (emulator, source_repo):
    git = ["git", "-c", f"safe.directory={repo.as_posix()}", "-C", str(repo)]
    head = subprocess.run([*git, "rev-parse", "HEAD"],
                          capture_output=True, text=True, check=True).stdout.strip()
    status = subprocess.run([*git, "status", "--porcelain"],
                            capture_output=True, text=True, check=True).stdout
    repos[repo.name] = {"head": head, "working_tree_changes_at_snapshot": bool(status.strip())}
manifest = {"description": "Nonsecret configuration and code copied for this local live run",
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "snapshot_phase": args.phase,
            "repositories": repos, "files": files}
(root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
print(json.dumps({"snapshot_files": len(files), "location": str(root)}))
