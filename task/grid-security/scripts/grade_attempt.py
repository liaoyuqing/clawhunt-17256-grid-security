#!/usr/bin/env python3
"""Grade an independent trial attempt (AC5) with the hidden container suite.

The attempt directory must contain gridsvc/*.py. The suite never sees the
attempt during grading setup other than by copying the files into /app.
"""
import argparse
import subprocess
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
COMPOSE_FILE = REPO / "environment" / "docker-compose.yaml"
PROJECT = "grid17256"


def posix(path: Path) -> str:
    return str(path.resolve()).replace("\\", "/")


def run(cmd):
    print("+ " + " ".join(str(c) for c in cmd), flush=True)
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--attempt-dir", required=True)
    parser.add_argument("--log", required=True)
    parser.add_argument("--no-build", action="store_true")
    args = parser.parse_args(argv)
    attempt = Path(args.attempt_dir)
    if not (attempt / "gridsvc").is_dir():
        print("attempt gridsvc directory missing: " + str(attempt / "gridsvc"))
        return 2
    started = time.time()
    base = ["docker", "compose", "-f", str(COMPOSE_FILE), "-p", PROJECT]
    transcript = []
    run(base + ["down", "-v", "--remove-orphans"])
    if not args.no_build:
        b = run(base + ["build", "app"])
        transcript.append(b.stdout + b.stderr)
    inner = "cp /attempt/gridsvc/*.py /app/gridsvc/ && python -m pytest /tests/test_outputs.py -q --tb=short"
    cmd = base + ["run", "--rm", "-T",
                  "-v", posix(attempt) + ":/attempt:ro",
                  "-v", posix(REPO / "tests") + ":/tests:ro",
                  "app", "bash", "-c", inner]
    proc = run(cmd)
    transcript.append(proc.stdout + ("\n" + proc.stderr if proc.stderr else ""))
    rc = proc.returncode
    reward = 1 if rc == 0 else 0
    run(base + ["down", "-v", "--remove-orphans"])
    elapsed = round(time.time() - started, 1)
    transcript.append("\n=== trial grading summary ===\nattempt_dir=" + str(attempt) + "\npytest_exit=" + str(rc) + "\nreward=" + str(reward) + "\nelapsed_seconds=" + str(elapsed) + "\n")
    log = Path(args.log)
    if not log.is_absolute():
        log = REPO / log
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("".join(transcript), encoding="utf-8")
    print("pytest_exit={} reward={} elapsed_seconds={}".format(rc, reward, elapsed))
    print("log written to " + str(log))
    return 0 if reward == 1 else 1


if __name__ == "__main__":
    raise SystemExit(main())
