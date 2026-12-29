#!/bin/bash
# Harbor verifier entry point: run the hidden grading suite and write reward 0/1.
set -u
mkdir -p /logs/verifier
export GRID_APP_DIR="${GRID_APP_DIR:-/app}"
cd /tests
python -m pytest /tests/test_outputs.py -q --tb=short > /logs/verifier/pytest.log 2>&1
rc=$?
cat /logs/verifier/pytest.log
if [ "$rc" -eq 0 ]; then echo 1 > /logs/verifier/reward.txt; else echo 0 > /logs/verifier/reward.txt; fi
echo "verifier_exit=$rc"
exit $rc
