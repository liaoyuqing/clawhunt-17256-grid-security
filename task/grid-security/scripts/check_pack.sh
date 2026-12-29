#!/usr/bin/env bash
# AC1 pack check: required layout, byte-compile, deterministic package hash.
# Run twice to prove repeatability (evidence/ac1-pack.txt, evidence/ac1-repeat.txt).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 2
FAIL=0
for f in instruction.md task.toml environment/Dockerfile environment/docker-compose.yaml environment/requirements.txt environment/gridsvc/main.py solution/solve.sh solution/hardened/gridsvc/main.py tests/test_outputs.py tests/security_scan.py tests/test.sh tests/run_rounds.sh requests/r1.md requests/r2.md requests/r3.md requests/r4.md trace/timeline.jsonl trace/checkpoints.json; do
  [ -f "$f" ] || { echo "MISSING $f"; FAIL=1; }
done
python -m compileall -q environment/gridsvc solution/hardened/gridsvc tests scripts || FAIL=1
echo "compileall_exit=$FAIL"
HASH=$(python - <<'PY'
import hashlib, pathlib
root = pathlib.Path(".").resolve()
files = []
for pat in ["instruction.md", "task.toml", "environment/**/*.py", "environment/Dockerfile", "environment/docker-compose.yaml", "environment/requirements.txt", "solution/hardened/gridsvc/*.py", "tests/test_outputs.py", "tests/security_scan.py", "tests/test.sh", "tests/run_rounds.sh", "requests/*.md", "tests/round*/run.py", "tests/regression/run.py"]:
    files += [p for p in root.glob(pat) if p.is_file()]
files = sorted(set(files), key=lambda p: p.relative_to(root).as_posix())
h = hashlib.sha256()
for p in files:
    h.update(p.relative_to(root).as_posix().encode("utf-8"))
    h.update(b"\0")
    h.update(p.read_bytes())
    h.update(b"\0")
print(h.hexdigest())
print("packed_files=%d" % len(files))
PY
)
echo "$HASH"
echo "hidden_tests=$(grep -c '^def test_' tests/test_outputs.py)"
echo "baseline_py=$(ls environment/gridsvc/*.py | wc -l) hardened_py=$(ls solution/hardened/gridsvc/*.py | wc -l)"
if [ "$FAIL" -eq 0 ]; then echo "PACK OK"; else echo "PACK FAIL"; fi
exit "$FAIL"
