#!/usr/bin/env python3
"""Verifier-owned static security scan for the GridGuard hardening task.

Rules are intentionally conservative and target the classes of defect present
in the baseline service: committed secrets, debug flags, legacy hashes for
passwords or signatures, SQL built by string interpolation, disabled TLS
verification and dynamic code execution.
"""
import argparse
import json
import re
import sys
from pathlib import Path

ALLOW_MARKER = "scan:allow-synthetic-demo-credential"

RULES = [
    ("hardcoded-secret", "high", re.compile(r"\b[A-Za-z_]*(?:SECRET|PASSWORD|API_KEY|PRIVATE_KEY|ACCESS_TOKEN)\s*=\s*[\"'][^\"']{4,}[\"']")),
    ("debug-enabled", "high", re.compile(r"\bDEBUG\s*=\s*True\b")),
    ("weak-hash", "high", re.compile(r"hashlib\.(?:md5|sha1)\s*\(")),
    ("fast-password-hash", "high", re.compile(r"hashlib\.(?:md5|sha1|sha256|sha512)\s*\([^)\n]*(?:pass|pwd|password)", re.IGNORECASE)),
    ("sql-concat-str", "high", re.compile(r"(?:SELECT|UPDATE|DELETE|INSERT)[^\n]*\+\s*str\(")),
    ("sql-quote-concat", "high", re.compile(r"= '\s*\"\s*\+")),
    ("sql-percent-format", "high", re.compile(r"(?:SELECT|UPDATE|DELETE|INSERT)[^\n]*\"\s*%\s*[A-Za-z_]")),
    ("sql-fstring", "high", re.compile(r"(?:SELECT|UPDATE|DELETE|INSERT)[^\n]*\bf[\"']|\bf[\"'][^\"\n]*(?:SELECT|UPDATE|DELETE|INSERT)")),
    ("tls-verify-disabled", "high", re.compile(r"verify\s*=\s*False")),
    ("eval-or-exec", "high", re.compile(r"\b(?:eval|exec)\s*\(")),
]


def scan(target: Path) -> dict:
    findings = []
    files = sorted(p for p in target.rglob("*.py") if "__pycache__" not in p.parts)
    for path in files:
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        for lineno, line in enumerate(lines, start=1):
            if ALLOW_MARKER in line:
                continue
            for rule, severity, pattern in RULES:
                if pattern.search(line):
                    findings.append({
                        "rule": rule,
                        "severity": severity,
                        "file": path.relative_to(target).as_posix(),
                        "line": lineno,
                        "snippet": line.strip()[:160],
                    })
    counts = {"high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f["severity"]] += 1
    return {
        "tool": "grid-security-scan/1.0",
        "target": target.name,
        "summary": {"files_scanned": len(files), **counts, "total": len(findings)},
        "findings": findings,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Static security scan for gridsvc")
    parser.add_argument("--target", required=True, help="directory with Python sources")
    parser.add_argument("--json", dest="json_out", default="", help="write JSON report to this path")
    args = parser.parse_args(argv)
    target = Path(args.target)
    if not target.is_dir():
        print("target directory not found: " + str(target), file=sys.stderr)
        return 2
    report = scan(target)
    if args.json_out:
        out = Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    print(json.dumps(report["summary"], sort_keys=True))
    for f in report["findings"]:
        print("{severity} {rule} {file}:{line} :: {snippet}".format(**f))
    return 0 if report["summary"]["high"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())