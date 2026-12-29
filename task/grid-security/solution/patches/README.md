# Reference patches

`hardening.patch` is the full baseline-to-hardened diff (`environment/gridsvc/` to
`solution/hardened/gridsvc/`), with paths rewritten to `gridsvc/...` so it applies
inside the task container (`/app`) or against a copy of `environment/`.

The four requirement rounds are cumulative inside this single patch; per-round
requirement text lives in `requests/r1.md`..`r4.md`. `solution/solve.sh` installs the
same files by copying `solution/hardened/gridsvc/*.py` over `/app/gridsvc/`.

Apply with: `git apply --directory=. solution/patches/hardening.patch` from `environment/`,
or use `solution/solve.sh` inside the app container.
