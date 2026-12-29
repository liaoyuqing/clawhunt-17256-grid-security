#!/usr/bin/env python3
"""Round R4 subset runner - R4 holds, retention, four-eyes export, erasure, review and scan.

Runs the R4 tests in the shared hidden suite tests/test_outputs.py. Works inside
the task container (/tests) or from a checkout. The round requirement text is in
requests/r4.md and the authoritative contract in instruction.md.
"""
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve()
default = "/tests" if Path("/tests/test_outputs.py").exists() else str(HERE.parents[1])
TESTS = Path(os.environ.get("GRID_TESTS_DIR", default))
K = os.environ.get("GRID_ROUND_K", "test_r4_ or test_dataset_summary_matches_contract or test_r1_list_limit_boundary or test_r3_timestamp_window_boundary")
rc = subprocess.call([sys.executable, "-m", "pytest", str(TESTS / "test_outputs.py"), "-q", "-k", K, "-p", "no:cacheprovider"])
sys.exit(rc)
