#!/usr/bin/env bash
# AC3 entry: run the mutation suite against the hardened reference.
# usage: scripts/mutation_gridsec.sh [--only M01,M02,...]
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 2
mkdir -p evidence/logs
python scripts/run_mutations.py "$@" 2>&1 | tee evidence/logs/ac3-mutation-run.log
RC=${PIPESTATUS[0]}
echo "mutation_gridsec_exit=$RC"
exit "$RC"
