#!/usr/bin/env python3
"""Local oracle runner (Harbor-equivalent).

Builds the task image from environment/, runs the hidden grading suite inside
the app container against the compose db/redis services, and maps the pytest
exit code to the reward (0 passed -> 1, otherwise 0). For the reference
variant the reference solution is applied first via solution/solve.sh.

Usage:
  python scripts/grade.py --variant baseline  --log evidence/logs/ac2-empty.log
  python scripts/grade.py --variant reference --log evidence/logs/ac2-oracle.log
"""
import argparse
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
COMPOSE_FILE = REPO / "environment" / "docker-compose.yaml"
PROJECT = "grid17256"


def _posix(path: Path) -> str:
    return str(path.resolve()).replace("\\", "/")


def run(cmd, check=False):
    printable = " ".join(str(c) for c in cmd)
    print("+ " + printable, flush=True)
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return proc


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--variant", choices=["baseline", "reference"], required=True)
    parser.add_argument("--log", default="")
    parser.add_argument("--no-build", action="store_true")
    args = parser.parse_args(argv)

    started = time.time()
    base = ["docker", "compose", "-f", str(COMPOSE_FILE), "-p", PROJECT]
    transcript = []

    def emit(text: str):
        print(text, flush=True)
        transcript.append(text)

    # Clean any previous run of this project.
    run(base + ["down", "-v", "--remove-orphans"])

    if not args.no_build:
        build = run(base + ["build", "app"])
        emit(build.stdout + build.stderr)
        if build.returncode != 0:
            emit("BUILD_EXIT=" + str(build.returncode))
            return 60

    if args.variant == "baseline":
        inner = "python -m pytest /tests/test_outputs.py -q --tb=line"
    else:
        inner = "bash /solution/solve.sh && python -m pytest /tests/test_outputs.py -q --tb=short"

    cmd = base + [
        "run", "--rm", "-T",
        "-v", _posix(REPO / "tests") + ":/tests:ro",
    ]
    if args.variant == "reference":
        cmd += ["-v", _posix(REPO / "solution") + ":/solution:ro"]
    cmd += ["app", "bash", "-c", inner]

    proc = run(cmd)
    output = proc.stdout + ("\n" + proc.stderr if proc.stderr else "")
    emit(output)
    rc = proc.returncode
    reward = 1 if rc == 0 else 0

    down = run(base + ["down", "-v", "--remove-orphans"])
    elapsed = round(time.time() - started, 1)
    summary = (
        "\n=== grading summary ===\n"
        "variant=" + args.variant + "\n"
        "pytest_exit=" + str(rc) + "\n"
        "reward=" + str(reward) + "\n"
        "elapsed_seconds=" + str(elapsed) + "\n"
    )
    emit(summary)

    if args.log:
        log_path = Path(args.log)
        if not log_path.is_absolute():
            log_path = REPO / log_path
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text("".join(transcript), encoding="utf-8")
        print("log written to " + str(log_path))

    return 0 if reward == 1 else 1


if __name__ == "__main__":
    raise SystemExit(main())