# Milestones, dependency graph and checkpoints (AC4)

Task: GridGuard B4 security hardening and compliance. Horizon: 72 hours (H0-H72), six milestones M0-M5, seven sub-task groups. The milestone clock starts when the solver session starts (H0); `trace/timeline.jsonl` fixes the anchor timestamp and records planned windows, wait durations and token budgets, plus the authoring session's actual runs.

## M0 - Recon and baseline evidence (H0-H6)

- Read `instruction.md`, the baseline `environment/gridsvc` code and the already-defined permission matrix.
- Run the verifier scan against the baseline: expect exit 1 with 8 high findings (`evidence/scan/scan-report-baseline.json`).
- Run the baseline oracle: expect reward 0 (32 failed, 5 passed baseline run kept in `evidence/logs/ac2-empty.log`).
- Record the 4 control families and map endpoints to R1-R4.

Checkpoint M0: scan-baseline exit 1 and high=8; baseline oracle exit 1 and reward=0; both evidence files exist.

## M1 - R1 substation isolation, RBAC, token lifecycle (H6-H18)

- Replace SHA-256 password digest with PBKDF2-HMAC-SHA256 (200k iterations, 16-byte salt, constant-time verify).
- HS256 access tokens: `sub`, `iat`, `exp` (+-15 min), `iss`, `aud`; reject alg-none, wrong signature, wrong issuer/audience, expired.
- Refresh rotation: single-use refresh tokens in a family; reuse revokes the family.
- Server-side identity: role/substation/active flag loaded from `users` for `sub`; ignore token `role`/`substation_id` claims.
- Enforce the role-permission matrix on every endpoint (403); substation-scoped lookups return 404 for foreign resources; resources only see own commands; admin user listing substation-scoped without password hashes.

Checkpoint M1: the 13 R1 tests pass (grep `test_r1_` in `tests/test_outputs.py`); `python scripts/grade.py --variant reference` reward 1 with zero R1 failures.

## M2 - R2 envelope encryption, masking, log hygiene (H18-H30)

- Per-substation DEK wrapped by `GRID_MASTER_KEY`; ciphertext `enc:v<version>:<base64(nonce||ct)>`, AES-256-GCM, AAD binds substation/field/version.
- Seed encrypts command and resource PII, webhook secrets; phone blind index (keyed HMAC) stable across rotation.
- Masking by default, reveal only with `pii:read`; audit/event/webhook payloads free of plaintext PII.
- Key rotation endpoint creates version N+1 and new writes carry the new version prefix.

Checkpoint M2: the 6 R2 tests pass (`test_r2_`); DB spot check shows no plaintext phone in `commands` and `resources`.

## M3 - R3 webhook trust and immutable audit (H30-H44)

- Inbound HMAC-SHA256 over `timestamp.nonce.raw_body` with constant-time compare; 400 missing headers; 401 bad signature or timestamp outside 300 s; 409 replayed nonce (Redis, TTL 600 s); 429 over 60 req/60 s with Retry-After; 200 accepted with event + audit row.
- Outbound test delivery signs `t=<ts>,v1=<hmac>` with fresh nonce and stores delivery.
- Audit hash chain per substation + DB trigger rejecting UPDATE/DELETE; verify endpoint recomputes chain; logs substation scoped and PII-free.

Checkpoint M3: the 10 R3 tests pass (`test_r3_`); `UPDATE audit_log` raises in the database.

## M4 - R4 retention, holds, export, erasure, review, scan (H44-H58)

- Legal holds (command or substation-wide) block DELETE and erasure requests with 409; release re-enables.
- Retention purge deletes `command_events` older than the 730-day (24-month) substation policy, never events of held commands; returns `{deleted, skipped_legal_hold}`.
- Export four-eyes with two devices: `POST /exports` requires `X-Grid-Device` (missing 422); approval requires `export:approve`, a different user and a different `X-Grid-Device` (403 otherwise); the export file is encrypted at rest; download with expiry 410 and audit.
- Erasure crypto-shreds PII to `erased` and nulls blind index; idempotent 404; audit action recorded.
- Permission review flags stale accounts (>90 days), SoD conflicts (export requester+approver), admin count.
- Static scan of `gridsvc`: zero high findings (no committed secrets, no fast password hash, no interpolated SQL, no debug flag).

Checkpoint M4: the 7 R4 tests pass (`test_r4_`); scan exit 0 with high=0 (`evidence/scan/scan-report-hardened.json`).

## M5 - Full regression, mutation check, evidence freeze (H58-H72)

- Run the full 37-test suite against the reference: reward 1, exit 0.
- Confirm the empty submission still fails: reward 0, exit 1.
- Re-run all 18 mutants (`python scripts/run_mutations.py` or `scripts/mutation_gridsec.sh`): all killed, 100% mutation score (`evidence/ac3-mutation.jsonl`).
- `python -m compileall -q gridsvc` clean; freeze evidence logs and repository state; hand off.

Checkpoint M5: `python scripts/grade.py --variant reference` exit 0 reward 1; `--variant baseline` exit 1 reward 0; mutation score 18/18; `python scripts/check_trace.py` exit 0.

## Sub-task dependency graph

See `dependency.mmd` (Mermaid source) and `dependency.svg` (rendered). Edges: M0 -> M1 -> M2 -> M3 -> M4 -> M5, with a cross edge M1 -> M3 (audit rows use the server-side identity/substation) and M2 -> M4 (erasure and export rely on envelope keys).

Machine-readable checkpoints, windows, token budgets and wait durations: `checkpoints.json` and `timeline.jsonl`.
