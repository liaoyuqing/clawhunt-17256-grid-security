# ClawHunt 17256 - GridGuard B4 security hardening and compliance (energy dispatch, Harbor task)

Public deliverable repository for order 17256. The complete Harbor-style task package is under
[`task/grid-security/`](task/grid-security/).

Quick entry points:

- Task contract: `task/grid-security/instruction.md` (+ `task/grid-security/task.toml`)
- Harbor run (from the repository root): `harbor run --path task/grid-security --agent oracle`
- Grading entry: `task/grid-security/tests/run_rounds.sh reference` (R1-R4 + regression) and
  `task/grid-security/tests/test.sh` (verifier wrapper writing reward 0/1)
- Local oracle runner: `python task/grid-security/scripts/grade.py --variant reference`
- Reproduction sheet (AC1-AC6, commands and measured values): `task/grid-security/docs/REPRODUCE.md`
- Evidence: `task/grid-security/evidence/`; milestone trace: `task/grid-security/trace/`
- Sources and licence: `task/grid-security/SOURCES.csv`, `task/grid-security/LICENSE`, `task/grid-security/docs/AI_AUTHORIZATION.md`

Environment: offline Docker image (Python 3.11, FastAPI, PostgreSQL 16, Redis 7.2); deterministic
synthetic dataset of 50 substations / 3000 users / 200 resources / 80000 commands / 5000000 metering points.
All data and credentials are synthetic; no real grid, customer or personal data is included.
