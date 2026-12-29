# AC3 Mutation Testing Report

- Task: GridGuard B4 hardening (pid 17256)
- Method: single non-equivalent source mutation applied to the hardened reference implementation; full grading suite re-run inside the task container
- Mutants defined: 18
- Mutants killed: 18
- Mutation score: 100.0%
- Machine-readable log: [evidence/ac3-mutation.jsonl](../evidence/ac3-mutation.jsonl)

| ID | File | Operator | Mutation | Killed | Exit | Failed tests | Examples |
| --- | --- | --- | --- | --- | --- | --- | --- |
| M01 | rbac.py | permission-removal | operator_admin loses command:delete | yes | 1 | 3 | test_r1_cross_substation_resources_hidden, test_r4_legal_hold_blocks_delete_and_deletion, test_r4_substation_wide_legal_hold_blocks_delete |
| M02 | crypto.py | return-value | mask_phone returns the plaintext phone | yes | 1 | 2 | test_r2_masked_by_default_revealed_with_permission, test_r2_blind_index_phone_search |
| M03 | seed.py | encryption-bypass | seed stores recipient_phone as plaintext | yes | 1 | 11 | test_r1_refresh_rotation_and_reuse_detection, test_r1_role_and_substation_derived_from_db, test_r1_list_scoped_to_substation |
| M04 | auth.py | verification-weakening | JWT issuer/audience verification disabled | yes | 1 | 1 | test_r1_wrong_issuer_or_audience_rejected |
| M05 | main.py | trust-boundary | token role claim overrides the database role | yes | 1 | 1 | test_r1_role_and_substation_derived_from_db |
| M06 | auth.py | state-machine | revoked refresh token is accepted again | yes | 1 | 1 | test_r1_refresh_rotation_and_reuse_detection |
| M07 | main.py | substation-filter-removal | command listing drops the substation predicate | yes | 1 | 2 | test_r1_role_and_substation_derived_from_db, test_r1_list_scoped_to_substation |
| M08 | main.py | substation-filter-removal | single command lookup drops the substation predicate | yes | 1 | 1 | test_r1_cross_substation_resources_hidden |
| M09 | main.py | authorization-scope-removal | resource listing no longer restricted to own commands | yes | 1 | 1 | test_r1_resource_self_scope |
| M10 | main.py | replay-guard-removal | webhook nonce replay guard removed | yes | 1 | 1 | test_r3_inbound_nonce_replay_rejected |
| M11 | main.py | replay-guard-removal | webhook timestamp window check removed | yes | 1 | 2 | test_r3_inbound_rejects_stale_timestamp, test_r3_timestamp_window_boundary |
| M12 | main.py | throttle-bypass | webhook rate limit threshold raised to effectively infinite | yes | 1 | 1 | test_r3_inbound_rate_limit_per_subscription |
| M13 | audit.py | hash-chain-break | audit chain previous-hash link pinned to GENESIS | yes | 1 | 1 | test_r3_audit_chain_verifies_and_matches_log |
| M14 | db.py | constraint-removal | append-only trigger not installed | yes | 1 | 1 | test_r3_audit_rows_append_only_in_database |
| M15 | main.py | authorization-removal | export approval does not require the export:approve permission | yes | 1 | 1 | test_r4_export_four_eyes_expiry_and_encrypted_file |
| M16 | main.py | guard-removal | command deletion no longer checks active legal holds | yes | 1 | 2 | test_r4_legal_hold_blocks_delete_and_deletion, test_r4_substation_wide_legal_hold_blocks_delete |
| M17 | main.py | guard-removal | retention purge ignores legal-hold exemptions | yes | 1 | 1 | test_r4_retention_respects_legal_hold |
| M18 | main.py | report-stub | permission review stops detecting stale accounts | yes | 1 | 1 | test_r4_permission_review_report |

Last run summary lines:

- M01: 3 failed, 34 passed, 1 warning in 89.14s (0:01:29)
- M02: 2 failed, 35 passed, 1 warning in 82.56s (0:01:22)
- M03: 11 failed, 26 passed, 1 warning in 105.18s (0:01:45)
- M04: 1 failed, 36 passed, 1 warning in 110.18s (0:01:50)
- M05: 1 failed, 36 passed, 1 warning in 109.17s (0:01:49)
- M06: 1 failed, 36 passed, 1 warning in 89.44s (0:01:29)
- M07: 2 failed, 35 passed, 1 warning in 119.43s (0:01:59)
- M08: 1 failed, 36 passed, 1 warning in 120.51s (0:02:00)
- M09: 1 failed, 36 passed, 1 warning in 133.73s (0:02:13)
- M10: 1 failed, 36 passed, 1 warning in 126.27s (0:02:06)
- M11: 2 failed, 35 passed, 1 warning in 146.90s (0:02:26)
- M12: 1 failed, 36 passed, 1 warning in 117.97s (0:01:57)
- M13: 1 failed, 36 passed, 1 warning in 147.81s (0:02:27)
- M14: 1 failed, 36 passed, 1 warning in 160.54s (0:02:40)
- M15: 1 failed, 36 passed, 1 warning in 141.11s (0:02:21)
- M16: 2 failed, 35 passed, 1 warning in 159.89s (0:02:39)
- M17: 1 failed, 36 passed, 1 warning in 144.98s (0:02:24)
- M18: 1 failed, 36 passed, 1 warning in 93.35s (0:01:33)

