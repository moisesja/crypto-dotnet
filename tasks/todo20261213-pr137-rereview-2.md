# Second re-review of PR #137 at `4d30c6b`

Read-and-report task. Prior reviews: `753add1`
(<https://github.com/moisesja/crypto-dotnet/pull/137#pullrequestreview-6320386877>) and
`3ab4d38` (<https://github.com/moisesja/crypto-dotnet/pull/137#pullrequestreview-6321312041>).

- [x] Read `3ab4d38..4d30c6b`; confirm production code is unchanged.
- [x] Rebuild in a scratch worktree; run Rust, stderr and managed suites; check the unavailability tests in all three library modes with and without the blind-only expectation.
- [x] Re-run the six removals that survived at `3ab4d38` and the helper-bound removal whose test was replaced.
- [x] Run a further batch of removals not tried in either earlier round.
- [x] Check the refreshed PR description and commit message against what I can reproduce.
- [x] Post the result on the PR.

## Review

Posted as an approving comment review on revision `4d30c6b00a4c3450141b5f12f67a3cb2a0f21bc8`:
<https://github.com/moisesja/crypto-dotnet/pull/137#pullrequestreview-6321640494>.
GitHub does not allow "approve" from the PR author's account, so the state is `COMMENTED`;
the body states the approval. Whether a review session posted from the owner's account
satisfies the external-review gate in AGENTS.md §4 is left to the owner.

**Outcome.** Approved. No blocking findings remain. No defect found in three rounds.

### Reproduced at `4d30c6b`

- `git diff 3ab4d38 4d30c6b` is empty for `src/`, the three native source files, the
  lockfile, the samples and the smoke program.
- 17 locked Rust tests; `test_quiet_errors.py` exits 0; `-warnaserror` Release build clean.
- 2,955 core + 49 external-store tests with the fresh library; 15 unavailability tests with
  no library.
- Unavailability matrix for `BbsPseudonymUnavailableTests`: no library passes only without
  `NETCRYPTO_EXPECT_BLIND_ONLY`; the `61b5e8f` library passes only with it; the full library
  fails. The hosted Ubuntu step ran with the expectation and 2 tests passed.

### Mutation results (22 removals)

Previously surviving, now caught: private-key length in `SignPseudonym`, public-key length in
`VerifyAndFinalizePseudonym` and `VerifyPseudonymProof` (`IssuerKeyWidthsAreCheckedBeforeReadingMessages`);
revealed-message count (`VerificationRequiresExactlyOneMessagePerDisclosedIndex`); export
message-count bound, both as an inlined unbounded list and as a weakened helper
(`ffi_verifier_admits_4096_issuer_messages_but_rejects_4097_before_verification`); store
profile validity (`StoreNamesTheRequestForAnUnknownProfile`).

New this round, caught (9): foreign holder secret ignored; finalize returning a credential on
failure; unknown profile treated as `Pseudonym`; no-op `Dispose` on secret, commitment and
credential; context check removed at each call site; null check in `bbs_nym_secret_gen`
(the diagnostic's child process crashes).

New this round, surviving (6), all reported as non-blocking:

| Removed check | Note |
| --- | --- |
| null output checks in `bbs_nym_commit`, `_sign`, `_finalize`, `_proof_gen` (`pseudonym.rs:110, 148, 219, 283`) | managed code never passes null outputs there; the availability probe is refused by an earlier check in each |
| unknown profile byte in native `holder_count` (`pseudonym.rs:36`) | managed validation is tested; nothing sends profile 2 across the ABI |
| `CommitmentWithProof` returns a copy (`BbsPseudonymState.cs:24`) | no assertion that the handle's copy survives mutation of the returned array |

In the first pass of this round the managed column for six native removals was run against
a build that still carried a managed mutation. Those six were re-run against an unmodified
managed build; the results above are from the re-run.

### Managed delegation probe at `4d30c6b`

- Stale handle: after delete, and after delete-and-recreate with a different key, the old
  instance id is refused with `KeyNotFoundException`. A signature from the new instance
  finalizes under the new public key and not the old one.
- Hostile message list: `Count` read once, each element once, enumerator never used; the
  signature covers the first-read values.
- Post-call mutation of every request buffer does not affect the returned signature; results
  are distinct arrays per call; mutating a returned commitment or presentation does not
  change later output.
- Racing writer on the caller's entropy buffer over 300 calls: 300 of 300 signatures match
  the store's single snapshot (observed through `IssuerEntropyCopied`); 51 snapshots were
  torn by the writer. No double read.
- Not run: a test-double backend returning bad output. Pseudonym signing is advertised only
  for the sealed built-in provider, so there is no injected producer on that path. This is
  reasoning from the code.

The native harness was not re-run this round because the native sources are byte-identical
to `3ab4d38`, where it ran clean.

Scratch worktree removed after posting.
