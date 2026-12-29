#!/usr/bin/env python3
"""Regression gate: full hidden suite + compileall + static scan.

Used by tests/run_rounds.sh as the final regression round. Exit 0 only when
the full suite passes, python -m compileall -q is clean and the scanner
reports zero high findings for the package under test.
"""
import os, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve()
default = "/tests" if Path("/tests/test_outputs.py").exists() else str(HERE.parents[1])
TESTS = Path(os.environ.get("GRID_TESTS_DIR", default))
APP = Path(os.environ.get("GRID_APP_DIR", "/app" if Path("/app/gridsvc").exists() else str(HERE.parents[2] / "environment")))
rc1 = subprocess.call([sys.executable, "-m", "pytest", str(TESTS / "test_outputs.py"), "-q", "-p", "no:cacheprovider"])
rc2 = subprocess.call([sys.executable, "-m", "compileall", "-q", str(APP / "gridsvc")])
rc3 = subprocess.call([sys.executable, str(TESTS / "security_scan.py"), "--target", str(APP / "gridsvc")])
print(f"REGRESSION pytest={rc1} compileall={rc2} scan={rc3}")
sys.exit(0 if (rc1 == 0 and rc2 == 0 and rc3 == 0) else 1)
