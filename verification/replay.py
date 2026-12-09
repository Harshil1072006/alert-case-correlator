"""Replay the synthetic fixtures and verify their captured outputs."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
RECORD = Path(__file__).with_name("result.json")

def sha(data):
    return hashlib.sha256(data).hexdigest()

def main():
    record = json.loads(RECORD.read_text(encoding="utf-8"))
    for name in ("demo", "extended"):
        expected = record["scenarios"][name]
        fixture = ROOT / "examples" / f"{name}.json"
        captured = RECORD.with_name(f"{name}.output.json")
        if sha(fixture.read_bytes()) != expected["fixture_sha256"]:
            raise SystemExit(f"{name}: fixture does not match the release record")
        if sha(captured.read_bytes()) != expected["output_sha256"]:
            raise SystemExit(f"{name}: captured output does not match the release record")
        run = subprocess.run([sys.executable, "-B", "main.py", str(fixture.relative_to(ROOT))],
                             cwd=ROOT, stdout=subprocess.PIPE, check=True, timeout=30)
        if sha(run.stdout) != expected["output_sha256"]:
            raise SystemExit(f"{name}: replay changed; compare the live and captured results")
        print(f"{name}: verified {expected['output_sha256']}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
