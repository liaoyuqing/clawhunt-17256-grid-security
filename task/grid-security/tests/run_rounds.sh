#!/usr/bin/env bash
# Grading entry: run R1..R4 and the regression gate inside the task container.
# usage: tests/run_rounds.sh [baseline|reference] [evidence/logs]
set -u
VARIANT="${1:-reference}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOGDIR="${2:-$ROOT/evidence/logs}"
mkdir -p "$LOGDIR"
COMPOSE=(docker compose -f "$ROOT/environment/docker-compose.yaml" -p grid17256)
PREFIX=""
MOUNT=()
if [ "$VARIANT" = "reference" ]; then
  MOUNT=(-v "$ROOT/solution:/solution:ro")
  PREFIX="bash /solution/solve.sh && "
fi
"${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1
"${COMPOSE[@]}" build app >"$LOGDIR/rounds-build.log" 2>&1 || { echo "BUILD_FAILED"; exit 60; }
OVERALL=0
for ROUND in 1 2 3 4 regression; do
  LOG="$LOGDIR/rounds-${ROUND}.log"
  "${COMPOSE[@]}" run --rm -T -v "$ROOT/tests:/tests:ro" "${MOUNT[@]}" app bash -c "${PREFIX}python /tests/${ROUND}/run.py" >"$LOG" 2>&1
  RC=$?
  echo "round=${ROUND} exit=${RC} log=${LOG}"
  [ "$RC" -ne 0 ] && OVERALL=1
done
if [ "$OVERALL" -eq 0 ]; then echo "ROUNDS PASS reward=1"; else echo "ROUNDS FAIL reward=0"; fi
echo "rounds_exit=$OVERALL"
"${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1
exit $OVERALL
