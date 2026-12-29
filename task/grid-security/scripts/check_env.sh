#!/usr/bin/env bash
# AC1 environment check (host side): Python 3.11 toolchain, pinned imports, Docker, required files.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 2
FAIL=0
echo "check_env: GridGuard B4 task 17256"
echo "host=$(hostname)"
echo "python=$(python --version 2>&1)"
python - <<'PY' || FAIL=1
import importlib.metadata as md
mods = ["fastapi", "pydantic", "psycopg", "redis", "cryptography", "PyJWT", "httpx", "pytest"]
for name in mods:
    try:
        print("dep", name, md.version(name))
    except Exception as exc:
        print("MISSING", name, exc)
        raise SystemExit(1)
PY
if command -v docker >/dev/null 2>&1; then
  if docker info >/dev/null 2>&1; then echo "docker=$(docker version --format '{{.Server.Version}}' 2>/dev/null) compose=$(docker compose version --short 2>/dev/null)"; else echo "DOCKER_UNAVAILABLE"; FAIL=1; fi
else
  echo "docker_cli=absent_in_this_container (host runs docker compose)"
fi
for f in instruction.md task.toml environment/Dockerfile environment/docker-compose.yaml environment/requirements.txt solution/solve.sh tests/test_outputs.py tests/run_rounds.sh; do
  if [ -f "$f" ]; then echo "file_ok $f"; else echo "file_missing $f"; FAIL=1; fi
done
if [ "$FAIL" -eq 0 ]; then echo "CHECK_ENV RESULT=OK"; else echo "CHECK_ENV RESULT=FAIL"; fi
exit "$FAIL"
