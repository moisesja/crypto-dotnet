# Review PR #137 — draft-05 BBS per-verifier pseudonyms (#36)

Read-and-report task: review head `753add1` against `main` at `61b5e8f` and post the result.

- [ ] Read the PR title, description, commit, issue #36 acceptance criteria and the full diff.
- [ ] Read the native layer (`pseudonym.rs`, `holder_binding.rs`, `lib.rs`) for FFI marshalling, length accounting, secret cleanup and panic containment.
- [ ] Read the managed layer (`DefaultBbsCryptoProvider.Pseudonym.cs`, `BbsPseudonymState.cs`, key-store changes) for input validation (NFR-3), trust boundaries (NFR-6), key lifetime (FR-18) and public surface (NFR-1).
- [ ] Check the vector file against the published draft-05 bytes and check which tests pin published bytes rather than round-trips.
- [ ] Build the head in a separate worktree and run the native and managed tests; mutate guards to confirm the tests that claim to cover them fail.
- [ ] Check docs (README, PRD FR-5, CHANGELOG, PublicAPI) against the code.
- [ ] Post the review on the PR.

## Review

(pending)
