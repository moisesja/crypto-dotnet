# PR #98 review — "Name the public BBS proof message argument on null elements" (issue #43)

Read-and-report task: no approval gate (AGENTS.md, Task Management 2).

- [ ] Read PR title, description, commits, diff, and issue #43's "Done when".
- [ ] Check out the PR head (`63914a3`) in a scratch worktree; build and run the focused BBS tests.
- [ ] Re-run the revert control independently (provider change reverted, tests kept).
- [ ] Trace every argument fault `VerifyProof` / `DeriveProof` can raise through `ReadMessages`,
      `ReadIndices`, `EncodeMessages`, `EncodeIndices`; check each is pinned with a parameter-name assertion.
- [ ] Probe for mutants the changed tests do not kill (wrong name per operation, swapped names).
- [ ] Check other callers/wrappers of the BBS provider, XML docs, PRD/README/sample wording for stale names.
- [ ] Check CI status, commit hygiene, changelog.
- [ ] Post the review comment on the PR.

## Review

(pending)
