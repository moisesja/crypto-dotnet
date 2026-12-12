# PR #133 review – release the key-pair lock before provider signing (issue #127)

Read-and-report task: no approval gate. Head under review: `3f8bbee`.

## Plan

- [x] Read the PR title, body, commit, diff and issue #127.
- [x] Check the PR against the issue's "Done when" items and FR-7 / FR-12b / FR-18.
- [x] Check out the PR head in a scratch worktree, build, run the changed and new tests.
- [x] Probe the changed surface beyond the PR's cases (every `WithProviderKey` caller, the
      snapshot's lifetime, lock order, exception precedence, concurrency on one pair).
- [x] Prove the regression tests are genuine (revert the fix, confirm they fail at the intended assertion).
- [x] Post the review on the PR.

## Review

Posted as a comment review (GitHub refuses "request changes" on the author's own PR):
https://github.com/moisesja/crypto-dotnet/pull/133#pullrequestreview-6304963414

Verdict: not approved. The `src/` change is correct and fixes the reported starvation. Nothing in
`src/` or the PR branch was modified by this review.

What was run (macOS arm64, Release, BBS native library not built):

- PR head, whole core project: 2,365 pass and 480 fail of 2,845. The 480 are the absent native
  BBS library. CI at `3f8bbee`: all six checks pass, 2,833 core and 49 external-store tests.
- Dispose latency with threads signing in a loop, 9 trials each, from a scratch probe (deleted):
  - `SignAsync` at head: median 0.00 ms for Ed25519 (4 and 16 threads), P-256 and secp256k1
    (4 threads); worst single trial 0.02 ms.
  - `SignAsync` with the fix reverted: Ed25519 4 threads median 199.9 ms (max 647.9), 16 threads
    1,182 ms (2,884); P-256 4 threads 643 ms (7,638); secp256k1 4 threads 247.9 ms (864.8).
  - `SignDigestAsync` at head (not changed by the PR): 4 threads median 0.55 ms (max 1.3),
    16 threads 8.4 ms (134.1), 32 threads 4.4 ms (52.2).
- Single-site mutations of `src/`:
  - Lock held across `use` again: the new test fails with `TimeoutException` at
    `KeyPairSignerDisposalTests.cs:37` after 10 s, before `Dispose` is attempted.
  - Key copy taken after the lock is released: whole core project, no new failure.
  - `finally` wipe dropped: both rows of `ProviderKeyCopy_WipesTheSpanPassedToTheCallback` fail.
  - Disposed check dropped from the snapshot: only the last line of the new test fails.
  - Digest path restored to its pre-`e5a9464` shape: the structural test fails with
    `InvalidOperationException` from `.Single()` at `RecoverableDigestSignerTests.cs:107`.
  - `CopyAndCheck` also called inside the borrow: the structural test fails at line 116.
  - `Secp256k1Recoverable.RecoverPublicKey` called inside `SignUnderBorrow`: 136 of 136 signer
    and recovery tests pass.
- Store path, by reading: the three `RouteToProvider` call sites hold the backend gate across the
  provider call, so store-level serialization is unchanged.

Not run: the native build and the tests behind it, the external-store tests, the samples,
anything on Linux or Windows locally, and the issue's own `Adv7ContentionTests.cs`.

Findings, in the order posted:

1. No test pins that the snapshot is taken under the pair's lock.
2. The digest-path latency test was replaced by an IL-shape check that misses recovery reintroduced
   through another callee; `Dispose` against digest signing is no longer observed by any test.
3. The digest path still holds `Dispose` back; the two lock scopes are documented, not explained,
   and the new wording reads as "after one signing".
4. `KeyPair.Dispose` XML and FR-18 do not state that a snapshot can outlive `Dispose`; the
   changelog entry is under Fixed and names only `KeyPairSigner.SignAsync`; `ICryptoProvider`
   carries no thread-safety statement.
5. The new test requires four concurrent provider entries before it tries `Dispose`, so a revert
   fails on concurrency, and the PRD now makes concurrent entry an acceptance criterion.
6. The revert proof, the adversarial pass and the issue's reproduction were not run, as the PR's
   own plan file records. Same finding as #5 on PR #132.
7. A dead assertion at `ZeroizationTests.cs:238`, a dropped precedence sentence in `SignAsync`'s
   XML, an unchecked plan item, and a stale "stacked on #132" line.
