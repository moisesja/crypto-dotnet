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

- [ ] Workflow: two independent jobs, each with `timeout-minutes: 30`.
- [ ] Live outage test: allow advisory findings and `scanner exited 1` only together; nothing else.
- [ ] `fetch`: whole-request deadline; add a delayed-header test next to the slow-body test.
- [ ] Correct the test counts: 28 unit tests plus 2 live tests ("Ran 30" included the 2 skipped live tests).
- [ ] Verify locally:
  - unit and live suites;
  - the outage test on the historical lockfile from `8e02808`, which the re-review used;
  - the delayed-header test fails against the old `fetch`.
- [ ] Verify hosted:
  - PR head green;
  - a throwaway branch with the historical lockfile turns `audit` red and still prints the
    real-index report, while `gate-tests` stays green.
- [ ] `tasks/lessons.md`, commit, push, reply on #105.

## Review

(filled in at the end)
