# PR #93 review — "Test first registration wins for every AddNetCrypto provider" (issue #40)

Read-and-report task: no approval gate (AGENTS.md, Task Management 2).

- [x] Read PR title, description, commit, diff, and issue #40's "Done when".
- [x] Check out the PR head (`985eab0`) in a scratch worktree; run the focused DI tests.
- [x] Re-run the PR's revert controls independently (four `AddSingleton` swaps, one extra registration).
- [x] Probe for mutants the new theory does not kill (override of one provider dropping another default).
- [x] Characterize the NSubstitute proxy used for `IRandomSource` (`Fill(Span<byte>)`).
- [x] Check CI status, changelog precedent, PRD wording against what the tests prove, stale references.
- [x] Post the review comment on the PR.

## Review

Posted as a comment review on PR #93 at 2026-12-04T00:51Z (changes requested in the text; GitHub does
not allow a formal "request changes" on one's own PR).

- **Verified:** 20/20 focused DI tests pass at `985eab0`. Each of the four `AddSingleton` mutants fails its
  own theory row at `BeSameAs`; the BBS mutant also fails the #56 configured-provider test. An extra
  `TimeProvider` registration fails the inventory test. Issue #40's "Done when" is met.
- **Finding 1 (must fix):** `netcrypto-prd.md:665` now claims "Overriding a provider preserves the other
  defaults" for every provider; tests prove it for `ICryptoProvider` and `IRandomSource` only. Two mutants
  survive 20/20 (BBS override drops the `IKeyGenerator` default; `IKeyGenerator` override drops the
  `ICryptoProvider` default). An 11-line loop over `DefaultProviderTypes` inside the theory kills both
  (run against the PR head) and makes the two `…OtherDefaultsStillRegistered` facts redundant.
- **Finding 2 (must resolve):** zero CI runs for the branch across two pushes (`985eab0`, then the empty
  commit `501c713`), with Actions enabled and `build.yml` triggering on `pull_request`. Cause not
  established.
- **Finding 3 (should fix):** the `IRandomSource` theory row registers an NSubstitute proxy whose `Fill`
  throws `InvalidProgramException` when called; it replaced the working `CustomRandomSource`. Fine as an
  identity token, undocumented as one.
- **Finding 4:** PR description says each mutant failed "only the corresponding override case"; false for BBS.
- **Nits:** new `### Tests` changelog heading where `### Internal` exists; mutable static dictionary; lost
  comment/`because` context; stranded test; commit without issue reference.
- **Not run:** the full managed suites and the Rust build. The mutants were applied in a scratch worktree
  that has since been removed; the main checkout was not modified apart from this file.

## Re-review at `3fb842d` (2026-12-04T01:22Z)

Posted as a second comment review: code approved, merge gated on CI. Posted without waiting for CI at the
owner's instruction.

- [x] Read the author's reply, the fix commit `0a56fb7`, and the merge of `main` (`3fb842d`).
- [x] Re-run all controls in a scratch worktree at `3fb842d`.
- [x] Post the re-review.

- **Findings 1, 3, 4 and the nits: fixed and verified.** 18/18 focused DI tests pass. The four `AddSingleton`
  controls and the extra-registration control still fail as before; both suppressed-default mutants that
  survived the first time now fail their own theory row.
- **Finding 2 (CI): still open.** Four `build` jobs passed at `501c713`, a tree that predates the fix and the
  merge. `0a56fb7` never got a run. At 01:21Z `3fb842d` had only the Rust `audit` job, in progress, and no
  `build` jobs.
- **New, not blocking:** the override case asserts on resolved instances, not descriptors. A mutant that
  registers the defaults as transient factories whenever a registration is already present passes 18/18.
  Three descriptor assertions inside the existing loop kill it (run against the PR head).
- **Merge hygiene:** the branch carries an empty commit and a merge commit; recent PRs landed as merge
  commits, so squash has to be chosen deliberately.
- **Not run:** the full managed suites and the Rust build.
