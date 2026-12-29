# AI Use and Redistribution Authorization

Task: GridGuard B4 security hardening and compliance (synthetic training task).
Author: Halcyon. Year: 2026.

## What is original

- All source code in `environment/gridsvc/`, `solution/hardened/gridsvc/` and `tests/` was written for this task and is released under the root MIT License.
- The dataset (50 substations, 3000 users, 200 resources, 80000 commands, 5000000 metering points, events, webhook subscriptions) is generated locally by `gridsvc/seed.py` from deterministic formulas. It is entirely synthetic.
- Documents under `docs/` are original.

## What is NOT included

- No real production records, customer names, addresses, phone numbers, emails or identifiers.
- No valid credentials: all keys, passwords and signing secrets in the task are synthetic development values generated per run or documented demo constants.
- No personal data of any natural person.
- No third-party content other than open-source dependencies installed from public package indexes at build time (see `licenses/THIRD_PARTY.md` and `SOURCES.csv`).

## Granted rights

The task author grants, to the extent permitted by law and the MIT License, the right to:

1. use, copy, modify, merge, publish, distribute and sublicense the task package;
2. use the task, its instruction, code, synthetic data, tests and evidence logs for AI model training, fine-tuning and evaluation;
3. adapt or rewrite the task for evaluation harnesses.

Attribution: retain the root LICENSE notice in derivative distributions.
