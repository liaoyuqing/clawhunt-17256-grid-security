#!/usr/bin/env python3
"""Round R2 subset runner - R2 envelope encryption, masking, blind index and log hygiene.

Runs the R2 tests in the shared hidden suite tests/test_outputs.py. Works inside
the task container (/tests) or from a checkout. The round requirement text is in
requests/r2.md and the authoritative contract in instruction.md.
"""
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve()
default = "/tests" if Path("/tests/test_outputs.py").exists() else str(HERE.parents[1])
TESTS = Path(os.environ.get("GRID_TESTS_DIR", default))
K = os.environ.get("GRID_ROUND_K", "test_r2_")
rc = subprocess.call([sys.executable, "-m", "pytest", str(TESTS / "test_outputs.py"), "-q", "-k", K, "-p", "no:cacheprovider"])
sys.exit(rc)
