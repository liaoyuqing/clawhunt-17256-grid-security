#!/usr/bin/env python3
"""Mutation testing for the GridGuard hardening task (AC3).

Each mutant is a single, non-equivalent source change applied to the hardened
reference implementation. The full grading suite must kill every mutant.
Results are appended to evidence/ac3-mutation.jsonl and summarised in
docs/mutation-report.md.
"""
import argparse
import json
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
COMPOSE_FILE = REPO / "environment" / "docker-compose.yaml"
PROJECT = "grid17256"
HARDENED = REPO / "solution" / "hardened" / "gridsvc"
TESTS = REPO / "tests"
STAGING = REPO / ".mutants"

MUTANTS = [
    {
        "id": "M01", "file": "rbac.py", "operator": "permission-removal",
        "description": "operator_admin loses command:delete",
        "old": '    "operator_admin": {\n        "command:read", "command:write", "command:status", "command:delete",\n        "resource:read", "export:manage",\n    },',
        "new": '    "operator_admin": {\n        "command:read", "command:write", "command:status",\n        "resource:read", "export:manage",\n    },',
    },
    {
        "id": "M02", "file": "crypto.py", "operator": "return-value",
        "description": "mask_phone returns the plaintext phone",
        "old": 'def mask_phone(value: str) -> str:\n    if len(value) <= 7:\n        return "*" * len(value)\n    return value[:3] + "*" * (len(value) - 7) + value[-4:]',
        "new": 'def mask_phone(value: str) -> str:\n    return value',
    },
    {
        "id": "M03", "file": "seed.py", "operator": "encryption-bypass",
        "description": "seed stores recipient_phone as plaintext",
        "old": 'crypto.encrypt_field(dek, 1, tid_s, "recipient_phone", raw_phone),',
        "new": 'raw_phone,',
    },
    {
        "id": "M04", "file": "auth.py", "operator": "verification-weakening",
        "description": "JWT issuer/audience verification disabled",
        "old": '        issuer=settings.issuer,\n        audience=settings.audience,\n        options={"require": ["exp", "iat", "iss", "aud", "sub"]},',
        "new": '        options={"require": ["exp", "iat", "iss", "aud", "sub"], "verify_aud": False, "verify_iss": False},',
    },
    {
        "id": "M05", "file": "main.py", "operator": "trust-boundary",
        "description": "token role claim overrides the database role",
        "old": '    if not user or not user["is_active"]:\n        raise HTTPException(status_code=401, detail="account unavailable")\n    return user',
        "new": '    if not user or not user["is_active"]:\n        raise HTTPException(status_code=401, detail="account unavailable")\n    if claims.get("role"):\n        user = dict(user)\n        user["role"] = claims["role"]\n    return user',
    },
    {
        "id": "M06", "file": "auth.py", "operator": "state-machine",
        "description": "revoked refresh token is accepted again",
        "old": '    if row["revoked"]:\n        # Replay of an already rotated/revoked token: revoke every descendant.\n        _revoke_family(conn, row["family_id"])\n        return None',
        "new": '    if row["revoked"]:\n        return {"user": conn.execute("SELECT * FROM users WHERE id = %s", (row["user_id"],)).fetchone(), "refresh_token": raw}',
    },
    {
        "id": "M07", "file": "main.py", "operator": "substation-filter-removal",
        "description": "command listing drops the substation predicate",
        "old": '        conditions = ["substation_id = %s"]\n        params = [substation_id]',
        "new": '        conditions = ["1 = 1"]\n        params = []',
    },
    {
        "id": "M08", "file": "main.py", "operator": "substation-filter-removal",
        "description": "single command lookup drops the substation predicate",
        "old": '            row = conn.execute(\n                "SELECT * FROM commands WHERE id = %s AND substation_id = %s",\n                (wid, user["substation_id"]),\n            ).fetchone()\n            if not row or row["status"] == "erased":\n                raise HTTPException(status_code=404, detail="command not found")\n            if user["role"] == "resource" and str(row["resource_id"]) != str(user["resource_id"]):\n                raise HTTPException(status_code=404, detail="command not found")\n            return _command(conn, row, reveal)',
        "new": '            row = conn.execute(\n                "SELECT * FROM commands WHERE id = %s",\n                (wid,),\n            ).fetchone()\n            if not row or row["status"] == "erased":\n                raise HTTPException(status_code=404, detail="command not found")\n            if user["role"] == "resource" and str(row["resource_id"]) != str(user["resource_id"]):\n                raise HTTPException(status_code=404, detail="command not found")\n            return _command(conn, row, reveal)',
    },
    {
        "id": "M09", "file": "main.py", "operator": "authorization-scope-removal",
        "description": "resource listing no longer restricted to own commands",
        "old": '        if user["role"] == "resource":\n            conditions.append("resource_id = %s")\n            params.append(user["resource_id"])',
        "new": '        if user["role"] == "resource":\n            pass',
    },
    {
        "id": "M10", "file": "main.py", "operator": "replay-guard-removal",
        "description": "webhook nonce replay guard removed",
        "old": '            if not client.set(nonce_key, "1", nx=True, ex=settings.nonce_ttl_seconds):\n                raise HTTPException(status_code=409, detail="replayed nonce")',
        "new": '            client.set(nonce_key, "1", ex=settings.nonce_ttl_seconds)',
    },
    {
        "id": "M11", "file": "main.py", "operator": "replay-guard-removal",
        "description": "webhook timestamp window check removed",
        "old": '            if abs(now - int(timestamp)) > settings.webhook_tolerance_seconds:\n                raise HTTPException(status_code=401, detail="timestamp outside replay window")',
        "new": '            pass',
    },
    {
        "id": "M12", "file": "main.py", "operator": "throttle-bypass",
        "description": "webhook rate limit threshold raised to effectively infinite",
        "old": '            if count > settings.webhook_rate_limit:',
        "new": '            if count > 10 ** 9:',
    },
    {
        "id": "M13", "file": "audit.py", "operator": "hash-chain-break",
        "description": "audit chain previous-hash link pinned to GENESIS",
        "old": '    prev_hash = last["hash"] if last and last["hash"] else "GENESIS"',
        "new": '    prev_hash = "GENESIS"',
    },
    {
        "id": "M14", "file": "db.py", "operator": "constraint-removal",
        "description": "append-only trigger not installed",
        "old": "        for stmt in DDL + TRIGGER_DDL:",
        "new": "        for stmt in DDL:",
    },
    {
        "id": "M15", "file": "main.py", "operator": "authorization-removal",
        "description": "export approval does not require the export:approve permission",
        "old": '        _require(user, "export:approve")\n        device = (x_grid_device or "").strip()\n        eid = _parse_uuid(export_id)',
        "new": '        device = (x_grid_device or "").strip()\n        eid = _parse_uuid(export_id)',
    },
    {
        "id": "M16", "file": "main.py", "operator": "guard-removal",
        "description": "command deletion no longer checks active legal holds",
        "old": '            if _has_active_hold(conn, user["substation_id"], wid):\n                raise HTTPException(status_code=409, detail="legal hold active; erasure refused")\n            _erase_command(conn, user["substation_id"], wid, user["id"], "command.erased", str(wid), {"order_no": row["order_no"]})',
        "new": '            _erase_command(conn, user["substation_id"], wid, user["id"], "command.erased", str(wid), {"order_no": row["order_no"]})',
    },
    {
        "id": "M17", "file": "main.py", "operator": "guard-removal",
        "description": "retention purge ignores legal-hold exemptions",
        "old": '                delete_ids = [\n                    r["id"] for r in old_rows\n                    if r["command_id"] is None or str(r["command_id"]) not in held_commands\n                ]',
        "new": '                delete_ids = [r["id"] for r in old_rows]',
    },
    {
        "id": "M18", "file": "main.py", "operator": "report-stub",
        "description": "permission review stops detecting stale accounts",
        "old": '                if r["is_active"] and (r["last_login_at"] is None or r["last_login_at"] < cutoff):',
        "new": '                if False:',
    },
]


def _posix(path: Path) -> str:
    return str(path.resolve()).replace("\\", "/")


def compose(args):
    base = ["docker", "compose", "-f", str(COMPOSE_FILE), "-p", PROJECT]
    return subprocess.run(base + args, capture_output=True, text=True, encoding="utf-8", errors="replace")


def check_mutants():
    problems = []
    for m in MUTANTS:
        text = (HARDENED / m["file"]).read_text(encoding="utf-8")
        count = text.count(m["old"])
        if count != 1:
            problems.append((m["id"], m["file"], count))
    return problems


def run_one(m):
    staging = STAGING / m["id"]
    if staging.exists():
        shutil.rmtree(staging)
    (staging / "gridsvc").mkdir(parents=True, exist_ok=True)
    for src in HARDENED.glob("*.py"):
        shutil.copy2(src, staging / "gridsvc" / src.name)
    target = staging / "gridsvc" / m["file"]
    text = target.read_text(encoding="utf-8")
    target.write_text(text.replace(m["old"], m["new"], 1), encoding="utf-8")

    inner = "cp /mutant/gridsvc/*.py /app/gridsvc/ && python -m pytest /tests/test_outputs.py -q --tb=no -p no:cacheprovider"
    cmd = ["run", "--rm", "-T",
           "-v", _posix(staging) + ":/mutant:ro",
           "-v", _posix(TESTS) + ":/tests:ro",
           "app", "bash", "-c", inner]
    started = time.time()
    proc = compose(cmd)
    elapsed = round(time.time() - started, 1)
    output = proc.stdout + "\n" + proc.stderr
    failed_tests = []
    summary_line = ""
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("FAILED") and "::" in stripped:
            name = stripped.split("::", 1)[1].split(" ")[0]
            if name not in failed_tests:
                failed_tests.append(name)
        if (" passed" in stripped or " failed" in stripped) and (" in " in stripped) and "warnings" in stripped or (" passed" in stripped and " in " in stripped):
            summary_line = stripped
    exit_code = proc.returncode
    return {
        "id": m["id"],
        "file": m["file"],
        "operator": m["operator"],
        "description": m["description"],
        "killed": exit_code != 0,
        "pytest_exit": exit_code,
        "failed_count": len(failed_tests),
        "failed_tests": failed_tests[:8],
        "summary_line": summary_line,
        "elapsed_seconds": elapsed,
        "run_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }, output


def write_report(results, report_path: Path, jsonl_path: Path):
    total = len(results)
    killed = sum(1 for r in results if r["killed"])
    lines = []
    lines.append("# AC3 Mutation Testing Report")
    lines.append("")
    lines.append("- Task: GridGuard B4 hardening (pid 17256)")
    lines.append("- Method: single non-equivalent source mutation applied to the hardened reference implementation; full grading suite re-run inside the task container")
    lines.append("- Mutants defined: " + str(total))
    lines.append("- Mutants killed: " + str(killed))
    lines.append("- Mutation score: " + str(round(100.0 * killed / total if total else 0.0, 1)) + "%")
    lines.append("- Machine-readable log: [evidence/ac3-mutation.jsonl](../evidence/ac3-mutation.jsonl)")
    lines.append("")
    lines.append("| ID | File | Operator | Mutation | Killed | Exit | Failed tests | Examples |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for r in results:
        lines.append(
            "| {id} | {file} | {op} | {desc} | {killed} | {exit} | {fc} | {ex} |".format(
                id=r["id"], file=r["file"], op=r["operator"], desc=r["description"],
                killed="yes" if r["killed"] else "no", exit=r["pytest_exit"],
                fc=r["failed_count"], ex=", ".join(r["failed_tests"][:3]) or "-",
            )
        )
    lines.append("")
    if results:
        lines.append("Last run summary lines:")
        lines.append("")
        for r in results:
            lines.append("- " + r["id"] + ": " + (r["summary_line"] or "(see jsonl)"))
    lines.append("")
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    jsonl_path.write_text("\n".join(json.dumps(r, sort_keys=True) for r in results) + "\n", encoding="utf-8")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--only", default="")
    args = parser.parse_args(argv)

    if args.check:
        problems = check_mutants()
        if problems:
            print("MUTANT_CONTEXT_ERRORS", problems)
            return 2
        print("all " + str(len(MUTANTS)) + " mutant contexts match exactly once")
        return 0

    problems = check_mutants()
    if problems:
        print("MUTANT_CONTEXT_ERRORS", problems)
        return 2

    selected = [m for m in MUTANTS if not args.only or m["id"] in args.only.split(",")]
    up = compose(["up", "-d", "--wait", "db", "redis"])
    if up.returncode != 0:
        print(up.stdout + up.stderr)
        return 3

    jsonl_path = REPO / "evidence" / "ac3-mutation.jsonl"
    report_path = REPO / "docs" / "mutation-report.md"
    results = []
    if jsonl_path.exists() and args.only:
        for line in jsonl_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                results.append(json.loads(line))
        results = [r for r in results if r["id"] not in {m["id"] for m in selected}]

    for m in selected:
        record, output = run_one(m)
        results.append(record)
        results.sort(key=lambda r: r["id"])
        write_report(results, report_path, jsonl_path)
        print(json.dumps(record, sort_keys=True), flush=True)
        if not record["killed"]:
            print("SURVIVED " + m["id"] + " output tail:\n" + output[-2000:], flush=True)

    compose(["down", "-v", "--remove-orphans"])
    if STAGING.exists():
        shutil.rmtree(STAGING, ignore_errors=True)
    total = len(results)
    killed = sum(1 for r in results if r["killed"])
    print("MUTATION_SCORE {}/{} killed".format(killed, total))
    return 0 if killed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
