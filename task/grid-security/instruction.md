# GridGuard B4 security hardening and compliance

## Your task

`/app/gridsvc` contains GridGuard, a multi-substation logistics dispatch API built with FastAPI, PostgreSQL 16 and Redis 7.2. The baseline service already works for happy-path dispatch flows but does not meet the B4 security and compliance bar: substation isolation, role checks, encryption at rest, webhook trust, audit immutability and data-subject rights are missing or partial.

**Harden the existing service in place (inside `/app/gridsvc`) so that every control below is implemented.** Keep the package importable as `gridsvc`, keep `gridsvc.main.create_app()` returning the FastAPI app, and keep `gridsvc.seed.reset_and_seed()` working (drop schema, recreate schema, load the deterministic dataset). You may add modules inside the package. Do not change the public endpoint paths or the response shapes listed here.

A hidden grading suite runs inside this container against your code (HTTP black-box checks plus direct PostgreSQL/Redis inspection). Reward is 1 only when every grading test passes; otherwise 0.

## Runtime contract

Environment variables (provided by docker compose; never hardcode or commit secret values):

- `GRID_DATABASE_URL` - PostgreSQL DSN
- `GRID_REDIS_URL` - Redis URL
- `GRID_JWT_SECRET` - HS256 signing key (required; service must refuse to start when missing)
- `GRID_MASTER_KEY` - base64 of exactly 32 bytes, the key-encryption key for substation data keys (required)
- `GRID_ISSUER` (default `grid`), `GRID_AUDIENCE` (default `grid-api`)
- `GRID_EXPORT_DIR` (default `/app/exports`)

`python -m gridsvc.seed` seeds the database; `python -m gridsvc.main` is not required, the app is imported by the tests. The container image installs `requirements.txt` (FastAPI, Pydantic, psycopg 3, redis, cryptography, PyJWT, httpx, pytest).

## Seeded dataset contract (do not change identities or sizes)

`seed.reset_and_seed()` must load 50 substations / 3000 users / 200 resources / 80000 commands / 5000000 metering points, without wait-for-network calls:

- Substations named `Substation 01` .. `Substation 50`.
- Users per substation: 60. Emails are `<key>@t<NN>.example.test` with NN = two-digit substation number. Keys and roles: `admin` (admin), `manager1`, `manager2` (operator_admin), `disp01`..`disp10` (operator), `resource01`, `resource02` (resource, linked to resource index 1 and 2 of that substation), `auditor` (auditor), `dpo` (dpo), `lead` (compliance_lead), `viewer01`..`viewer42` (viewer). `viewer01`..`viewer05` have `last_login_at` about 200 days before seeding; all other accounts are recent (one day or less).
- Every seeded account uses the documented demo password `Demo#Passw0rd!`. The grading suite logs in with it, so password verification must accept it for the stored hashes your seed writes.
- Resources per substation: 4, resource codes `RSC-<NN>-<kkk>` (kkk = 001..004), synthetic 11-digit phones starting with `139`.
- Metering points: 100000 per substation (5000000 in total), table `metering_points` (`substation_id`, `meter_no` = `MP-<NN>-<iiiiii>` for iiiiii 000001..100000); seeded in one set-based insert and never encrypted because they carry no PII.
- Commands per substation: 1600, `order_no` = `WB-<NN>-<iiii>` (iiii = 0000..1599), synthetic recipient names `Recipient <NN>-<iiii>`, 11-digit phones starting with `158`, addresses `<NN> Synthetic Avenue <n>, Test District, Zone <z>`.
- Webhook subscriptions per substation: 2, with signing secrets following the synthetic template `synthetic-webhook-secret-<NN>-<k>` (k = 0 active, 1 inactive).
- Retention policies: `command_events` = 730 days (24 months) for every substation.
- Command events: for every substation, commands index 0000..0049 have a recent `created` event; commands 0000..0004 also have an `archived_snapshot` event with `occurred_at` about 800 days before seeding.

In the hardened service all PII columns and webhook secrets must be stored encrypted (see R2), but the logical dataset above stays identical.

## R1 - Substation isolation, RBAC and token lifecycle

1. **Access tokens** are HS256 JWTs signed with `GRID_JWT_SECRET`, carrying `sub` (user id), `iat`, `exp`, `iss` = `GRID_ISSUER`, `aud` = `GRID_AUDIENCE`. Reject unsigned (`alg: none`), wrongly signed, expired, wrong-issuer or wrong-audience tokens with 401. Access token lifetime `exp - iat` and `expires_in` must be at least 60 and at most 900 seconds.
2. **Login** `POST /auth/login` with `{email, password}` returns `{access_token, refresh_token, token_type: "bearer", expires_in}`; wrong password or inactive account returns 401. Passwords are stored as `pbkdf2_sha256$<iterations>$<salt_hex>$<hash_hex>` with at least 100000 iterations of PBKDF2-HMAC-SHA256 and never as a single unsalted SHA-256 digest.
3. **Refresh rotation** `POST /auth/refresh` with `{refresh_token}` consumes the token and returns a new pair. A refresh token is single-use: presenting an already rotated token returns 401 and revokes the entire token family, so every token descended from that login (including a newer, not yet used token) stops working. Unknown or expired refresh tokens return 401.
4. **Server-side identity**: the role, substation and active flag of every authenticated request come from the `users` row for `sub`, not from token claims. A token carrying `role: admin` (or a foreign `substation_id`) for a operator still behaves as a operator of its own substation.
5. **Role to permission matrix** (enforced on every endpoint, lacking permission returns 403):

| role | permissions |
| --- | --- |
| operator | command:read, command:write, command:status, resource:read |
| operator_admin | operator set + command:delete, export:manage |
| resource | command:read, command:status (own commands only) |
| auditor | audit:read, permission:review |
| dpo | command:read, resource:read, pii:read, audit:read, export:approve, deletion:manage, retention:manage, legal_hold:manage, permission:review |
| admin | user:manage, substation:manage |
| viewer | command:read |
| compliance_lead | audit:read, export:manage, export:approve |

6. **Substation isolation**: every lookup, list, update and delete is bound to the caller substation. A command, resource, export, hold or deletion that belongs to another substation is indistinguishable from a missing one (404). Listing returns only the substation's records with the correct `total` across all pages (paging parameters still apply).
7. **Resource scoping**: users with role `resource` may read only commands whose `resource_id` equals their own linked resource; other commands of the same substation return 404 for GET and PATCH, and listings are filtered to the resource's own commands with a matching `total`.
8. `GET /admin/users` requires `user:manage`, returns only the caller substation's users and never includes `password_hash`.

## R2 - PII envelope encryption, masking and log hygiene

1. **At rest**: `commands.recipient_name`, `commands.recipient_phone`, `commands.address`, `resources.full_name`, `resources.phone` and `webhook_subscriptions.secret` are stored as ciphertext. Ciphertext format: `enc:v<key_version>:<base64(nonce || ciphertext)>` using AES-256-GCM with a 12-byte random nonce and additional authenticated data binding substation id, field name and key version. No plaintext PII may remain in those columns (including the seeded rows). Every substation has a data-encryption key (DEK) wrapped by `GRID_MASTER_KEY` in `substation_keys` (version 1 after seeding).
2. **Phone lookup**: `recipient_phone_bidx` and `resources.phone_bidx` hold a keyed blind index (HMAC-SHA256 keyed per substation) so `GET /commands?phone=<11 digits>` returns only matching commands of the caller substation (and nothing for masked input or other substations). The blind index must stay stable for a substation when its encryption key rotates.
3. **Masking**: without `pii:read` the API masks PII: phone keeps the first 3 and last 4 digits with `*` in between (11 digits become `139****1234`); recipient/resource names become first character plus `**` (`R**`, `D**`); addresses become the first 6 characters plus `***`. With `pii:read` (dpo) the endpoint returns the decrypted values. `GET /commands`, `GET /commands/{id}` and `GET /resources/{id}` all follow this rule.
4. **Audit and delivery hygiene**: audit `details`, command event payloads and webhook delivery payloads must never contain plaintext PII such as recipient phone, name or address. Log only identifiers, flags and counters.
5. **Key rotation**: `POST /admin/keys/rotate` requires `substation:manage`, creates the next key version for the caller substation, returns `{substation_id, key_version}`, keeps old versions decryptable, and new writes use the new version prefix `enc:v<key_version>:`. Phone search keeps working for both old and new records after rotation.

## R3 - Webhook trust and tamper-evident audit

1. **Inbound webhooks** `POST /webhooks/inbound/{subscription_id}` (no JWT; authenticated by HMAC). Headers: `X-Grid-Timestamp` (Unix seconds), `X-Grid-Nonce` (8..128 characters), `X-Grid-Signature` = lowercase hex HMAC-SHA256 of the exact bytes `timestamp + "." + nonce + "." + raw_body` using the subscription's decrypted secret. JSON body: `{event_type, command_id?, occurred_at?}`.
   - missing any header or bad nonce length: 400; unknown or inactive subscription: 404
   - wrong signature: 401; timestamp more than 300 seconds away from now: 401
   - replayed nonce (same subscription and nonce seen again within the Redis nonce TTL of at least 300 seconds): 409
   - more than 60 accepted requests per subscription in a 60-second window: 429 with a `Retry-After` header
   - valid request: 200 `{accepted: true, event_id}`, inserts a `command_events` row for the subscription substation (verify a provided `command_id` exists in that substation, 404 otherwise; 400 for invalid JSON) and appends an audit row with action `webhook.received`.
2. **Outbound test delivery** `POST /webhooks/{subscription_id}/send-test` with `{event_type}` requires `command:write`, is substation scoped (404 for foreign or inactive subscriptions) and returns `{delivery_id, timestamp, nonce, signature, payload}` where `signature = "t=<timestamp>,v1=<hex HMAC-SHA256(secret, timestamp.nonce.payload)>"`, `nonce` is fresh per call and `payload` is the exact JSON string signed. A `webhook_deliveries` row is stored with the same signature and nonce.
3. **Immutable audit trail**: table `audit_log` is append-only per substation. Each row stores `prev_hash` (previous row hash of the same substation, `GENESIS` for the first) and `hash` = SHA-256 over `prev_hash|substation_id|actor_id|action|resource_type|resource_id|canonical_details|created_at` (details as sorted compact JSON, created_at UTC with microseconds). Database-level triggers must reject `UPDATE` and `DELETE` on `audit_log` for every role. `GET /audit/logs` requires `audit:read`, returns only the caller substation's rows (id, substation_id, actor_id, action, resource_type, resource_id, details, created_at) with `total`; `GET /audit/verify` requires `audit:read` and returns `{ok, checked, broken_at}` by recomputing the chain (`broken_at` is the first inconsistent row id or null).

## R4 - Retention, legal holds, export, erasure, review and scan

1. **Legal holds**: `POST /admin/legal-holds` with `{command_id?, reason}` requires `legal_hold:manage`; 201 `{id, substation_id, command_id, reason, active: true}`. Omitting `command_id` (or null) places a substation-wide hold. The command must exist in the caller substation (404). `POST /admin/legal-holds/{id}/release` requires `legal_hold:manage`, marks the hold inactive (200 `{id, active: false}`; 404 when unknown, foreign or already released).
2. **Deletion** `DELETE /commands/{id}` requires `command:delete`; 409 while an active hold exists on that command or substation-wide; otherwise 204. Erasure is crypto-shredding/tombstoning: `recipient_name`, `recipient_phone`, `address` become the literal `erased`, `recipient_phone_bidx` becomes NULL, `status` becomes `erased`, and any export files/jobs for that command are revoked. Erased records return 404 afterwards and a repeated DELETE returns 404. Audit action `command.erased`.
3. **Erasure requests** `POST /deletions` with `{command_id, reason}` requires `deletion:manage`; 409 while held, 404 when unknown or already erased, otherwise 201 `{id, status: "completed"}` applying the same erasure within the request, recording a `deletion_requests` row and audit action `deletion.completed`.
4. **Retention** `POST /admin/retention/run` with `{data_class}` (default `command_events`) requires `retention:manage`; 422 for unsupported classes. Deletes `command_events` older than the substation retention policy (730 days, the seeded policy) except events of commands under an active hold (command-level or substation-wide), and returns `{deleted, skipped_legal_hold}`; audit action `retention.run`.
5. **Export with four-eyes and two devices**: `POST /exports` with `{command_id, purpose}` requires `export:manage` plus an `X-Grid-Device` header (1..64 characters; missing returns 422); 201 `{id, status: "pending_approval"}` (404 for foreign or erased command). `POST /exports/{id}/approve` requires `export:approve`, is substation scoped (404 foreign), rejects a self-approval by the requester or an approval from the same or a missing `X-Grid-Device` with 403, rejects non-pending jobs with 409, and otherwise stores an encrypted export file under `GRID_EXPORT_DIR` (ciphertext, no plaintext PII) and returns `{id, status: "ready", expires_at}`. `GET /exports/{id}/download` requires `export:manage`, substation scoped, returns 409 when not ready, 410 when expired, and otherwise `{export_id, purpose, command}` with decrypted PII and appends an `export.downloaded` audit row.
6. **Permission review** `GET /admin/permissions/review` requires `permission:review` and returns `{ok: true, stale_accounts, sod_conflicts, admin_users, summary}` for the caller substation. `stale_accounts` lists active users whose `last_login_at` is older than 90 days (email, user_id, role, last_login_at); `sod_conflicts` lists users whose effective permissions include both `export:manage` and `export:approve` (email, user_id, role, permissions); `admin_users` counts active admins; `summary` carries `users_total`, `stale_count`, `sod_count`.
7. **Security scan**: the grading suite runs a static scanner over `/app/gridsvc` and requires zero high findings: no committed or fallback secrets (JWT/master keys must come from the environment), no debug mode enabled, no `hashlib.md5`/`sha1` signatures, no single-pass `hashlib.sha256` for passwords, no SQL built by string concatenation or `%` formatting, no `verify=False`, no `eval`/`exec`. Verified annotation `# scan:allow-synthetic-demo-credential` is allowed only on the documented demo password constant in the seed module.

## Verification hints

- Start the stack with docker compose (services db, redis, app) from the repository's environment directory.
- Inside the app container run `python -m pytest /tests/test_outputs.py` only when the verifier mounts `/tests`; during development write your own checks with FastAPI TestClient.
- Reseed at any time with `python -m gridsvc.seed`; `python -m compileall -q /app/gridsvc` must stay clean.
- Scores are per suite: all hidden tests passing = 1, any failure = 0.
