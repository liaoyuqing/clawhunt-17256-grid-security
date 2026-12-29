# GridGuard B4 - Security Hardening & Compliance (Harbor task)

A reproducible Harbor-style evaluation task in the energy-dispatch and metering domain. The agent starts from a realistic but non-compliant multi-substation FastAPI service (PostgreSQL 16, Redis 7.2) and must implement substation isolation, RBAC, JWT refresh rotation, envelope encryption, webhook trust, an immutable audit chain, legal holds, retention, four-eyes export, crypto-shredding erasure, permission review and a clean static scan.

- Difficulty: hard, category: backend, synthetic data only (see `docs/AI_AUTHORIZATION.md`)
- Reward: 1 when all 37 hidden grading tests pass, 0 otherwise
- License: MIT (see `LICENSE`, `SOURCES.csv`, `licenses/`)

## Repository layout (Harbor task format)

| Path | Purpose |
| --- | --- |
| `task.toml`, `instruction.md` | Harbor task metadata and the agent-facing contract |
| `environment/Dockerfile`, `docker-compose.yaml`, `requirements.txt` | PostgreSQL 16 + Redis 7.2 + app image; pinned deps |
| `environment/gridsvc/` | Baseline service (intentionally vulnerable) |
| `solution/solve.sh`, `solution/hardened/gridsvc/`, `solution/reference.patch`, `solution/patches/hardening.patch` | Reference solution installed over the baseline (full patch in `solution/patches/`) |
| `tests/test_outputs.py` | Hidden grading suite (37 tests, FastAPI TestClient + direct DB/Redis inspection) |
| `tests/security_scan.py` | Verifier-owned static scanner (zero high findings required) |
| `tests/test.sh`, `tests/run_rounds.sh`, `tests/round1..4/`, `tests/regression/` | Verifier wrapper: pytest exit code 0 -> reward 1, else reward 0; host round runner for R1-R4 plus regression gate |
| `requests/r1.md`..`r4.md` | Per-round requirement summaries mapped to the hidden tests |
| `scripts/grade.py`, `scripts/grade_attempt.py` | Local oracle runner (same flow in Docker, reward 1/0) and trial-attempt grader |
| `scripts/run_mutations.py`, `scripts/mutation_gridsec.sh` | 18 non-equivalent mutants; the AC3 run executes all 18 and generates `evidence/ac3-mutation.jsonl` + `docs/mutation-report.md` |
| `docs/milestones.md`, `docs/dependency.mmd`, `docs/dependency.svg`, `trace/checkpoints.json`, `trace/timeline.jsonl`, `scripts/check_trace.py` | Milestones, dependency graph, checkpoints, timeline, validator (AC4) |
| `evidence/ac5-trial/`, `scripts/audit_gridsec.py`, `evidence/ac5-audit.txt` | Model trial artifacts (patch, transcript, grading, telemetry) and anti-cheat audit (AC5) |
| `docs/mutation-report.md`, `evidence/ac3-mutation.jsonl` | Mutation results (AC3) |
| `evidence/scan/`, `evidence/logs/` | Static scan reports and real command logs |

## Requirements

- Docker Engine with the Compose plugin; local images or pull access for `postgres:16`, `redis:7.2-alpine`, `python:3.11-slim` during the first build.
- No cloud account, external API or payment service is used. Credentials in `docker-compose.yaml` are synthetic development values that only work inside this compose project.

## Quick start (local oracle)

```text
# 1. build the task image (first time only; installs pinned deps)
docker compose -f environment/docker-compose.yaml -p grid17256 build app

# 2. grade the reference solution (applies solution/solve.sh, then runs hidden tests)
python scripts/grade.py --variant reference --no-build --log evidence/logs/ac2-oracle.log
#    expected: 37 passed, pytest_exit=0, reward=1, runner exit 0

# 3. grade the empty submission (baseline as shipped)
python scripts/grade.py --variant baseline --no-build --log evidence/logs/ac2-empty.log
#    expected: 32 failed, 5 passed, pytest_exit=1, reward=0, runner exit 1

# 4. static scans and syntax check
python tests/security_scan.py --target environment/gridsvc --json evidence/scan/scan-report-baseline.json
#    expected: 8 high findings, exit 1
python tests/security_scan.py --target solution/hardened/gridsvc --json evidence/scan/scan-report-hardened.json
#    expected: 0 high findings, exit 0
python -m compileall -q environment/gridsvc solution/hardened/gridsvc tests scripts

# 5. mutation testing (18 mutants; about 30 minutes)
python scripts/mutation_gridsec.sh
#    expected: MUTATION_SCORE 18/18 killed, exit 0 (at least 12 required)

# 6. milestone timeline validation
python scripts/check_trace.py
#    expected: ok true, exit 0
```

`scripts/grade.py` maps the pytest exit code to the reward, prints `pytest_exit` / `reward` / `elapsed_seconds`, writes the full transcript to `--log`, and tears down the compose project afterwards. Inside the app container the verifier entry point is `tests/test.sh` (writes `/logs/verifier/reward.txt`).

## End-to-end flow for the solver

1. `docker compose -f environment/docker-compose.yaml up --build -d` starts `db`, `redis` and `app`; the app entrypoint runs `python -m gridsvc.seed` then serves the API.
2. The agent edits `gridsvc/` in place according to `instruction.md` (R1-R4 controls).
3. The verifier mounts `tests/` and runs `pytest /tests/test_outputs.py`; the suite resets the schema with `gridsvc.seed.reset_and_seed()` (50 substations / 3000 users / 200 resources / 80000 commands / 5000000 metering points), flushes Redis and runs black-box checks plus direct schema/row/trigger assertions.
4. Reference solution: `solution/solve.sh` copies `solution/hardened/gridsvc/*.py` over `/app/gridsvc/`; the same flow produces reward 1.

## Acceptance criteria map

| AC | Requirement | Artifact / evidence |
| --- | --- | --- |
| AC1 | Complete, reproducible Harbor environment | `task.toml`, `instruction.md`, `environment/` (Dockerfile + compose + seed), `tests/test_outputs.py`; pack checks `evidence/ac1-pack.txt`, `evidence/ac1-repeat.txt`; environment check `evidence/logs/check-env.log`; two independent container runs in `evidence/logs/ac2-oracle.log` and `evidence/logs/ac2-empty.log` |
| AC2 | Reference passes, empty submission fails | `evidence/logs/ac2-oracle.log` (37 passed, EXIT 0, reward 1) and `evidence/logs/ac2-empty.log` (32 failed / 5 passed, EXIT 1, reward 0); summaries `evidence/ac2-oracle.txt`, `evidence/ac2-empty.txt`; `scripts/grade.py` |
| AC3 | Mutation testing with results | `scripts/run_mutations.py`, `evidence/ac3-mutation.jsonl`, `docs/mutation-report.md`, `evidence/logs/ac3-mutation-run.log` (18/18 killed) |
| AC4 | Milestones, dependency graph, checkpoints | `docs/milestones.md`, `docs/dependency.mmd`, `docs/dependency.svg`, `trace/checkpoints.json`, `trace/timeline.jsonl`, `scripts/check_trace.py`, `evidence/logs/ac4-check-trace.log` |
| AC5 | Model trial + anti-cheat audit | `evidence/ac5-trial/` (attempt patch, transcript, grading log, telemetry), `scripts/audit_gridsec.py`, `evidence/ac5-audit.txt` |
| AC6 | Sources and authorization | `LICENSE`, `SOURCES.csv`, `licenses/THIRD_PARTY.md`, `licenses/*.txt`, `docs/AI_AUTHORIZATION.md`, `scripts/check_sources.py`, `evidence/ac6-sources.txt` |

## Measured results (final run, from logs)

| Check | Command | Result |
| --- | --- | --- |
| Reference oracle | `python scripts/grade.py --variant reference --no-build --log evidence/logs/ac2-oracle.log` | 37 passed, pytest_exit=0, reward=1 |
| Empty submission | `python scripts/grade.py --variant baseline --no-build --log evidence/logs/ac2-empty.log` | 32 failed, 5 passed, pytest_exit=1, reward=0 |
| Static scan (baseline) | `python tests/security_scan.py --target environment/gridsvc` | 7 files, 8 high, exit 1 |
| Static scan (hardened) | `python tests/security_scan.py --target solution/hardened/gridsvc` | 9 files, 0 high, exit 0 |
| Mutation score | `python scripts/run_mutations.py` | 18/18 killed |
| Timeline check | `python scripts/check_trace.py` | ok=true, six milestones M0-M5 over H0-H72 |
| Syntax | `python -m compileall -q ...` | exit 0 |

See `docs/REPRODUCE.md` for a compact per-AC reproduction sheet.