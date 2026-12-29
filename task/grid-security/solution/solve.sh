#!/usr/bin/env bash
# Reference solution: install the hardened gridsvc modules over the baseline.
set -euo pipefail
SOLUTION_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="${GRID_APP_DIR:-/app}"
cp -f "$SOLUTION_DIR"/hardened/gridsvc/*.py "$APP_DIR/gridsvc/"
python -m compileall -q "$APP_DIR/gridsvc"
echo "reference solution applied to $APP_DIR/gridsvc"
