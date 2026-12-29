#!/usr/bin/env python3
"""Validate trace/timeline.jsonl and trace/checkpoints.json (AC4).

Checks: six milestones M0..M5 cover H0..H72 contiguously, plan timestamps
match the hour windows, dependencies are known and finish before the
dependent milestone starts (hence acyclic), every milestone has a non-empty
checkpoint and existing evidence files, and checker-friendly metadata
(anchor, wait durations, token budgets) is well formed.
"""
import json
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def main() -> int:
    problems = []
    cps = json.loads((ROOT / "trace" / "checkpoints.json").read_text(encoding="utf-8"))
    rows = [json.loads(line) for line in (ROOT / "trace" / "timeline.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    plans = [r for r in rows if r.get("kind") == "plan"]
    actuals = [r for r in rows if r.get("kind") == "actual"]
    horizon = int(cps.get("horizon_hours", 0))

    ids = [p["milestone"] for p in plans]
    if ids != ["M0", "M1", "M2", "M3", "M4", "M5"]:
        problems.append("plan milestones mismatch: " + repr(ids))
    by_id = {p["milestone"]: p for p in plans}
    prev_end = 0
    for p in plans:
        if p["start_h"] != prev_end:
            problems.append("%s start_h %s differs from previous end %s" % (p["milestone"], p["start_h"], prev_end))
        if p["end_h"] <= p["start_h"]:
            problems.append("%s end_h must be greater than start_h" % p["milestone"])
        if p["duration_hours"] != p["end_h"] - p["start_h"]:
            problems.append("%s duration_hours mismatch" % p["milestone"])
        start_at, end_at = parse_ts(p["start_at"]), parse_ts(p["end_at"])
        if abs((end_at - start_at).total_seconds() - p["duration_hours"] * 3600) > 0.001:
            problems.append("%s timestamps do not match hour window" % p["milestone"])
        for dep in p["deps"]:
            if dep not in by_id:
                problems.append("%s depends on unknown milestone %s" % (p["milestone"], dep))
            elif by_id[dep]["end_h"] > p["start_h"]:
                problems.append("%s depends on %s which ends later (cycle or invalid order)" % (p["milestone"], dep))
        if int(p.get("token_budget", 0)) <= 0:
            problems.append("%s token_budget missing" % p["milestone"])
        if int(p.get("wait_seconds", 0)) <= 0:
            problems.append("%s wait_seconds missing" % p["milestone"])
        if not p.get("checkpoint_commands"):
            problems.append("%s checkpoint_commands empty" % p["milestone"])
        if not p.get("expected"):
            problems.append("%s expected results empty" % p["milestone"])
        if not p.get("ac"):
            problems.append("%s ac list empty" % p["milestone"])
        for ev in p.get("evidence", []):
            if not (ROOT / ev).is_file():
                problems.append("%s evidence missing: %s" % (p["milestone"], ev))
        prev_end = p["end_h"]
    if prev_end != horizon:
        problems.append("horizon mismatch: plans end at H%s, expected H%s" % (prev_end, horizon))

    for a in actuals:
        if "recorded_at" not in a:
            problems.append("actual event without recorded_at")
            continue
        parse_ts(a["recorded_at"])
        if int(a.get("elapsed_seconds", 0)) < 0 or int(a.get("wait_seconds", 0)) < 0:
            problems.append("actual event with negative duration")
        if "tokens" in a and a["tokens"] is not None and int(a["tokens"]) < 0:
            problems.append("actual event with negative tokens")

    cpm = [m["id"] for m in cps.get("milestones", [])]
    if cpm != ids:
        problems.append("checkpoints.json milestone ids mismatch: " + repr(cpm))
    for m in cps.get("milestones", []):
        p = by_id.get(m["id"])
        if not p:
            continue
        if m["window"]["start_h"] != p["start_h"] or m["window"]["end_h"] != p["end_h"]:
            problems.append("%s window differs between checkpoints.json and timeline.jsonl" % m["id"])
        if not m.get("checkpoint", {}).get("commands"):
            problems.append("%s checkpoint commands empty in checkpoints.json" % m["id"])
        for ev in m.get("checkpoint", {}).get("evidence", []):
            if not (ROOT / ev).is_file():
                problems.append("%s checkpoints.json evidence missing: %s" % (m["id"], ev))

    for rel in ("docs/dependency.mmd", "docs/dependency.svg", "docs/milestones.md"):
        if not (ROOT / rel).is_file():
            problems.append("missing document: " + rel)

    summary = {
        "ok": not problems,
        "plan_milestones": len(plans),
        "horizon_hours": horizon,
        "actual_events": len(actuals),
        "total_planned_wait_seconds": sum(int(p["wait_seconds"]) for p in plans),
        "total_planned_token_budget": sum(int(p["token_budget"]) for p in plans),
        "evidence_files_checked": sum(len(p.get("evidence", [])) for p in plans),
        "actual_elapsed_seconds_recorded": round(sum(float(a.get("elapsed_seconds", 0)) for a in actuals), 1),
        "tokens_recorded": sum(1 for a in actuals if a.get("tokens") is not None),
        "problems": problems,
    }
    print(json.dumps(summary, sort_keys=True))
    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
