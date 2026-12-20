"""Create a portable archive and SHA-256 inventory for a native gateway run."""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--run-dir", type=Path, required=True)
args = parser.parse_args()
root = args.run_dir.resolve()
evidence = root / "native_gateway_evidence.json"
if not evidence.is_file():
    parser.error("Native gateway evidence is missing; finish and validate the run first")
files = sorted(
    path for path in root.rglob("*")
    if path.is_file() and path.name not in {"runner.pid", "native_gateway_bundle.zip", "native_gateway_manifest.json"}
)
records = []
archive_path = root / "native_gateway_bundle.zip"
with ZipFile(archive_path, "w", compression=ZIP_DEFLATED, compresslevel=6) as archive:
    for path in files:
        data = path.read_bytes()
        relative = path.relative_to(root).as_posix()
        archive.writestr(relative, data)
        records.append({"path": relative, "bytes": len(data), "sha256": sha256(data).hexdigest()})
    manifest = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "scope": "Native LiteLLM source run, with Promptfoo mapping and parsed views kept separate",
        "files": records,
    }
    payload = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8") + b"\n"
    archive.writestr("native_gateway_manifest.json", payload)
(root / "native_gateway_manifest.json").write_bytes(payload)
with ZipFile(archive_path) as archive:
    assert archive.testzip() is None
print(json.dumps({"archive": str(archive_path), "bytes": archive_path.stat().st_size,
                  "files": len(records), "sha256": sha256(archive_path.read_bytes()).hexdigest()}, indent=2))
