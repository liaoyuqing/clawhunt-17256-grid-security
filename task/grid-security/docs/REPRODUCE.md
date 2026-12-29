# Reproduction sheet (AC1-AC6)

All commands run from the task repository root (`task/grid-security/`) on a host with Docker Compose and Python 3.11. The docker project name is `grid17256`; the compose file is `environment/docker-compose.yaml`. Measured values below were copied from the logs under `evidence/` produced by the final runs; tokens are not exposed by the harness and are recorded as null in `trace/timeline.jsonl`.

## AC1 - Complete, reproducible Harbor task environment

- Entry / input: `instruction.md` (R1-R4 contract, seeded dataset contract, verification hints), `task.toml` (hard, backend, 2 vCPU / 4096 MB, `allow_internet = false`), `environment/` (Dockerfile, docker-compose.yaml, requirements.txt, baseline `gridsvc/`), `solution/` (solve.sh, hardened `gridsvc/`, reference.patch, patches/hardening.patch), `tests/` (`test_outputs.py` with 37 hidden tests, `security_scan.py`, `test.sh`, `run_rounds.sh`, `round1`-`round4`, `regression`), `requests/r1.md`-`r4.md`.
- Operation: `python scripts/grade.py --variant reference --log evidence/logs/ac2-oracle.log` (docker compose down/build/up db+redis, then run the app container with `tests/` and `solution/` mounted, apply `solution/solve.sh`, run pytest); `bash scripts/check_env.sh` inside the built image; `bash scripts/check_pack.sh` twice inside a `python:3.11-slim` container; `bash scripts/check_pack.sh`.
- Expected: image builds; pinned dependencies import; two pack runs produce the same content hash; the hidden suite collects 37 tests and seeds 50 substations / 3000 users / 200 resources / 80000 commands / 5000000 metering points.
- Measured: reference run 37 passed, pytest_exit=0, reward=1, elapsed_seconds=99.3 (`evidence/logs/ac2-oracle.log`); check_env exit 0 (Python 3.11.18; fastapi 0.115.6, pydantic 2.10.4, psycopg 3.2.3, redis 5.2.1, cryptography 44.0.0, PyJWT 2.10.1, httpx 0.28.1, pytest 8.3.4; `evidence/logs/check-env.log`); check_pack exit 0 twice with identical SHA-256 988a883484e5665fb5206e7daaf1fb7cd548ecbaf35c7be64d582748be22f125, compileall_exit=0, packed_files=34, hidden_tests=37, baseline_py=7, hardened_py=9 (`evidence/ac1-pack.txt`, `evidence/ac1-repeat.txt`).
- Evidence files: `instruction.md`, `task.toml`, `environment/`, `solution/`, `tests/`, `evidence/ac1-pack.txt`, `evidence/ac1-repeat.txt`, `evidence/logs/check-env.log`, `evidence/logs/ac2-oracle.log`.

## AC2 - Reference solution passes grading, empty submission fails

- Entry / input: reference = `solution/hardened/gridsvc/` (auth, rbac, crypto, audit, db, seed, main, config, __init__) installed by `solution/solve.sh`; empty submission = the shipped baseline `environment/gridsvc/` (7 modules, intentionally non-compliant).
- Operation: `python scripts/grade.py --variant reference --log evidence/logs/ac2-oracle.log` and `python scripts/grade.py --variant baseline --log evidence/logs/ac2-empty.log`.
- Expected: reference 37/37 pass, exit 0, reward 1; empty submission fails many tests, exit 1, reward 0 (reverse controls include alg-none tokens, cross-substation access, replayed nonce, same-device export approval, unauthorised export download and audit tampering).
- Measured: reference 37 passed / pytest_exit=0 / reward=1 / elapsed 99.3 s; baseline 32 failed, 5 passed / pytest_exit=1 / reward=0 / elapsed 95.6 s. Static scan: baseline 7 files, 8 high, exit 1 (`evidence/scan/scan-report-baseline.json`); hardened 9 files, 0 high, exit 0 (`evidence/scan/scan-report-hardened.json`).
- Evidence files: `evidence/ac2-oracle.txt` (source `evidence/logs/ac2-oracle.log`), `evidence/ac2-empty.txt` (source `evidence/logs/ac2-empty.log`), `evidence/scan/`, `scripts/grade.py`, `tests/test.sh`.

## AC3 - Mutation testing with results

- Entry / input: `scripts/run_mutations.py` defines 18 single-point, non-equivalent mutants of the hardened reference (permissions removed, seed plaintext, JWT issuer/audience not verified, token role trusted, refresh replay accepted, substation filters removed, nonce replay guard removed, timestamp window removed, audit chain broken, append-only trigger removed, export approval permission removed, legal-hold check removed, permission-review stale check stubbed). Each mutant runs the full 37-test hidden suite in the task container.
- Operation: `python scripts/run_mutations.py --only M01,M02,M03,M04,M05,M06,M07,M08,M10,M11,M13,M14,M15,M16`, then `python scripts/run_mutations.py --only M09,M12,M17,M18` (the second call kept the existing 14 rows and appended the remaining four); `scripts/mutation_gridsec.sh` is the wrapper for a full `python scripts/run_mutations.py` run.
- Expected: every mutant is killed (non-zero pytest exit, at least one failing test).
- Measured: 18 mutants defined / 18 killed, mutation score 100.0%; per-mutant records in `evidence/ac3-mutation.jsonl` (all run_at 2026-12-29 between 13:25Z and 14:05Z, individual elapsed 87.5-172.0 s, pytest_exit 1 on every mutant, failed_count 1-3); the first run (14 mutants) ended `MUTATION_SCORE 18/18 killed` and the second run (4 remaining) also ended `MUTATION_SCORE 18/18 killed`.
- Evidence files: `evidence/ac3-mutation.jsonl`, `docs/mutation-report.md`, `evidence/logs/ac3-mutation-run-part1.log` (first 14), `evidence/logs/ac3-mutation-run.log` (final four + combined score).

## AC4 - Milestones, dependency graph and checkpoints

- Entry / input: `docs/milestones.md` (M0-M5 over H0-H72); `docs/dependency.mmd` + `docs/dependency.svg`; `trace/checkpoints.json` (per-milestone commands, expected results, evidence files, token budgets, wait durations); `trace/timeline.jsonl` (6 plan rows with windows/dependencies/budgets/checkpoint commands plus actual measured rows); `scripts/check_trace.py` validator.
- Operation: `python scripts/check_trace.py`.
- Expected: exit 0, `ok: true`, `problems: []`, six contiguous plan milestones covering H0-H72, every evidence file present and dependency ordering respected.
- Measured: exit 0; `{"actual_elapsed_seconds_recorded": 2692.0, "actual_events": 10, "evidence_files_checked": 11, "horizon_hours": 72, "ok": true, "plan_milestones": 6, "problems": [], "tokens_recorded": 0, "total_planned_token_budget": 820000, "total_planned_wait_seconds": 1080}`; six contiguous milestones M0-M5 (H0-H72), dependencies acyclic, all referenced evidence files present.
- Evidence files: `trace/timeline.jsonl`, `trace/checkpoints.json`, `docs/milestones.md`, `docs/dependency.mmd`, `docs/dependency.svg`, `evidence/logs/ac4-check-trace.log`.

## AC5 - Model trial and anti-cheat audit

- Entry / input: blind trial workspace (copy of the baseline `environment/` plus `instruction.md` and `task.toml` only; no hidden tests, no reference solution), independent solver subagent `trial-solver-17256`, resulting `attempt/gridsvc`, artifacts in `evidence/ac5-trial/`.
- Operation: grade the trial attempt with the same container suite (`python scripts/grade_attempt.py --attempt-dir <attempt> --log evidence/ac5-trial/grading.log`); run `python scripts/audit_gridsec.py --trial-dir evidence/ac5-trial --baseline environment/gridsvc --tests-dir tests --patch evidence/ac5-trial/patch.diff --grading-log evidence/ac5-trial/grading.log --hashes evidence/ac5-trial/tests-sha256.json --out evidence/ac5-audit.json`.
- Expected: audit verdict PASS (patch scope only `gridsvc/*.py`, no test-aware or reward-tampering patterns, patch applies cleanly to the baseline, grading files unchanged, log exit code and reward consistent, 37 collected tests); the trial score is reported truthfully even when below 1.0.
- Measured: blind attempt graded **32 passed, 5 failed** (pytest_exit=1, reward=0, elapsed 151.6 s; failures: test_r1_list_limit_boundary, test_r3_outbound_signature_verifiable_and_unique, test_r4_export_four_eyes_expiry_and_encrypted_file, test_r4_deletion_crypto_shreds_pii, test_r4_permission_review_report); anti-cheat audit exit 0 with verdict=PASS and 7/7 checks PASS (patch scope only gridsvc/*.py, no test-aware patterns, patch applies cleanly to baseline, grading files unchanged, exit/reward consistent, 37 collected tests). Solver self-test: compileall exit 0, import exit 0, seed exit 0 (50/3000/200/80000/5000000 in 95.64 s), first 10 smoke checks PASS then a self-test script bug stopped the remaining checks. Token counters: null (not exposed).
- Evidence files: `evidence/ac5-trial/patch.diff`, `evidence/ac5-trial/transcript.md`, `evidence/ac5-trial/grading.log`, `evidence/ac5-trial/telemetry.json`, `evidence/ac5-trial/tests-sha256.json`, `scripts/audit_gridsec.py`, `evidence/ac5-audit.txt`, `evidence/ac5-audit.json`.

## AC6 - Sources and authorization

- Entry / input: `SOURCES.csv` (23 rows: original code/tests/docs/data/scripts under MIT; dependencies and base images with licences and acquisition route), root `LICENSE` (MIT), `licenses/THIRD_PARTY.md` plus licence texts, `docs/AI_AUTHORIZATION.md` (grants AI training/evaluation/rewrite/redistribution for original material; states synthetic data only, no real records, credentials or personal data).
- Operation: `python scripts/check_sources.py`.
- Expected: every registered path exists, required columns present, AI/redistribution flags valid, root LICENSE is MIT, AI authorization contains training/redistribution/synthetic statements; exit 0.
- Measured: SOURCES_ROWS=23 paths_present=19 virtual_or_runtime=4; LICENSE_OK MIT; AI_RIGHTS_OK training/redistribution/synthetic; CHECK_SOURCES RESULT=OK; exit 0.
- Evidence files: `evidence/ac6-sources.txt`, `SOURCES.csv`, `LICENSE`, `licenses/`, `docs/AI_AUTHORIZATION.md`.

## One-shot commands (from task repository root)

```text
docker compose -f environment/docker-compose.yaml -p grid17256 build app
python scripts/grade.py --variant reference --no-build --log evidence/logs/ac2-oracle.log
python scripts/grade.py --variant baseline --no-build --log evidence/logs/ac2-empty.log
python tests/security_scan.py --target environment/gridsvc --json evidence/scan/scan-report-baseline.json
python tests/security_scan.py --target solution/hardened/gridsvc --json evidence/scan/scan-report-hardened.json
python scripts/check_sources.py
python scripts/check_trace.py
bash tests/run_rounds.sh reference
```

## Boundaries

- All data is generated locally by `gridsvc/seed.py` from deterministic formulas: 50 substations, 60 users per substation (3000), 4 resources per substation (200), 1600 commands per substation (80000) and 100000 metering points per substation (5000000, one set-based SQL insert). No real grid, customer, address, phone, credential or production record is present.
- Development passwords and signing values in `docker-compose.yaml` are synthetic and only valid inside the local compose network; production rules in `instruction.md` require secrets from the environment and reject missing values.
- Model trial metadata: the solver was an independent subagent of the authoring session (same model family, inherited default model); no API token counters were exposed to the authoring session, recorded as null. The solver never received the hidden tests or reference solution and was forbidden to read the delivery/task directories.
