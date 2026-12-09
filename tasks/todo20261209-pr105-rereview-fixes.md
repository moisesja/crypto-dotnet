# PR #105 re-review follow-up for issue #53

[Re-review](https://github.com/moisesja/crypto-dotnet/pull/105#pullrequestreview-6260225949) of
`a1b30e6`. The re-review confirmed that both original findings are fixed. The owner said to address
its follow-ups on this PR's head; this work stays within the plan already approved in
`todo20261208-pr105-review-fixes.md`.

## Scope decisions

- **Separate the production audit from the gate's controls.** `rust-audit.yml` gets two jobs: `audit`, the
  production gate on the real lockfile, and `gate-tests`, the unit and live controls. Neither depends
  on the other. The release `needs: rust-audit`, and a reusable-workflow call succeeds only when every
  job in it succeeds, so a release needs both.
- **Make the outage control test its own claim, not the lockfile's advisory state.** It still
  requires that every crates.io package is "yanked status unknown" and that the scan completed. A
  finding in the real lockfile, and the `scanner exited 1` that goes with it, no longer fails it. Any
  other scanner, lockfile or `audit.toml` problem still fails it.
- **Bound the whole request.** `fetch` runs the request on a daemon thread and stops waiting at the
  deadline, so connect, status line, headers and body all count. An abandoned thread cannot
  delay exit.

## Plan

- [x] Workflow: two independent jobs, each with `timeout-minutes: 30`.
- [x] Live outage test: allow advisory findings and `scanner exited 1` only together; nothing else.
- [x] `fetch`: whole-request deadline; add a delayed-header test next to the slow-body test.
- [x] Correct the test counts: 28 unit tests plus 2 live tests ("Ran 30" included the 2 skipped live tests).
- [x] Verify locally:
  - unit and live suites;
  - the outage test on the historical lockfile from `8e02808`, which the re-review used;
  - the delayed-header test fails against the old `fetch`.
- [x] Verify hosted:
  - PR head green;
  - a throwaway branch with the historical lockfile turns `audit` red and still prints the
    real-index report, while `gate-tests` stays green.
- [x] `tasks/lessons.md`, commit, push, reply on #105.

## Review

- Local: 29 unit tests and 2 live tests pass (unittest reports "Ran 31", 2 skipped without the
  live flag).
- The delayed-header test fails against the `a1b30e6` `fetch` at its elapsed-time assertion
  (77 s against a 10 s bound). Mutants are killed as follows:
  - deadline removed: killed by both slow-response tests;
  - size cap removed: killed by the oversize test;
  - truncation check removed: killed by the truncated-body case.
- Historical lockfile from `8e02808`:
  - The `a1b30e6` outage control fails at line 512, which matches the re-review; the new control passes.
  - The production gate fails on 4 vulnerabilities and RUSTSEC-2026-0097, with 50 of 50 packages
    confirmed against the real index.
- Hosted:
  - `db271a3`: [Rust audit](https://github.com/moisesja/crypto-dotnet/actions/runs/48305275913)
    passed `audit` and `gate-tests`. The [push audit](https://github.com/moisesja/crypto-dotnet/actions/runs/48305262416)
    and the [build](https://github.com/moisesja/crypto-dotnet/actions/runs/48305275851)
    (macOS, Ubuntu, Windows, BBS-absent) passed.
  - Control branch `chore/rust-audit-advisory-control-issue-53` (`6bb2e12`, head plus the historical
    lockfile): [`audit` failed](https://github.com/moisesja/crypto-dotnet/actions/runs/48305265698),
    and its log keeps the full real-index report. `gate-tests` passed in the same run. The branch is
    kept as a control, like `chore/cargo-audit-negative-control-issue-53`.
- actionlint: `rust-audit.yml` is clean.
- [Reply on #105](https://github.com/moisesja/crypto-dotnet/pull/105#issuecomment-7551928101).
  Still not on `main`: the re-review notes that the gate and lockfile must land there before the
  next release tag.
