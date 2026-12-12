# PR #133 re-review – release the key-pair lock before signing (issue #127)

Read-and-report task: no approval gate. Head under review: `61f8d04` (first review: `3f8bbee`,
[tasks/todo20261211-pr133-review.md](todo20261211-pr133-review.md)).

## Plan

- [x] Read the new commit, the updated PR body and the follow-up verification record.
- [x] Check each of the seven findings of the first review against the new head.
- [x] Build the head in a scratch worktree and run the changed tests and the whole core suite.
- [x] Re-run the mutations of the first review, plus mutations of the new digest snapshot path.
- [x] Re-measure Dispose latency on both signing paths.
- [x] Look for new defects the follow-up commit introduced.
- [x] Post the re-review on the PR.

## Review

Posted as a comment review (GitHub refuses approve and "request changes" on the author's own PR):
https://github.com/moisesja/crypto-dotnet/pull/133#pullrequestreview-6309701208

Verdict: no remaining objection to `src/`; merge after one test fix (finding A). Nothing in `src/`
or the PR branch was modified by this review.

What was run (macOS arm64, Release, BBS native library not built):

- PR head, whole core project: 2,367 pass and 480 fail of 2,847. The 480 are the same tests that
  fail at `3f8bbee` for the absent native BBS library. CI at `61f8d04`: all six checks pass.
- Mutations of `src/`, focused on the key-pair, signer, zeroization and recoverable classes
  (1,077 tests) unless noted:
  - Lock held across the provider call: the disposal test fails at "disposing the pair must
    finish while the provider is blocked"; the snapshot test fails too.
  - Ordinary key copy taken after unlock, ordinary disposed check dropped, ordinary wipe dropped:
    each fails 1 or 2 tests (the first passed the whole suite at `3f8bbee`).
  - Digest private copy taken after unlock, digest disposed check dropped: the snapshot test fails.
  - Digest wipe dropped, emptied, or aimed at the public span: the digest structural test fails.
  - Digest private-length guard dropped: only the 33-byte row fails.
  - Digest private-length guard weakened to "reject only what does not fit": whole core project,
    no new failure.
  - Private-length check moved ahead of the public-length check: whole core project, no new failure.
- Scratch probes (deleted afterwards):
  - Dispose raced against six signing threads, 400 rounds per case. Ordinary Ed25519: 5,359
    provider calls, 0 wrong keys, 0 bad signatures. Ordinary secp256k1: 2,407, same. Digest:
    2,288 signatures, all recover to the original public key. Every exception was
    `ObjectDisposedException`.
  - The ordinary race with the key copy moved outside the lock: 3 wrong keys and 3 signatures
    that do not verify in 400 rounds (Ed25519). The digest race with its copy moved outside the
    lock showed nothing in 400 rounds.
  - 72 private-length × public-half combinations through `SignDigestAsync`: identical outcome,
    exception type, parameter name and message at `3f8bbee` and `61f8d04`.
  - With the weakened length guard, a pair holding a 31-byte non-zero key whose public half is
    that of the zero-padded key returns a signature. At head it throws
    `ArgumentException("privateKey")`.
  - A provider that re-enters the signer and disposes the pair inside its callback: no deadlock,
    both signatures valid.
  - Dispose latency, 9 trials: digest path median 0.001–0.002 ms at 4, 16 and 32 threads (max
    0.385 ms); ordinary Ed25519 and P-256 at 4 threads median 0.002 and 0.006 ms.
- Debug build: the disposal test and the three IL-shape tests pass (81 of 81 in their classes).

Not run: the native build and the tests behind it, the external-store tests, the samples,
anything on Linux or Windows locally.

First-review findings: 1, 2, 3, 4, 5 and 7 closed. 6 half closed (revert proof done and
reproduced; the adversarial pass was not run by the PR, and the record does not name the blocker).

Findings posted:

- A. `KeyPair.cs:214` is the only private-length check left on the digest path, and the short
  rows of `KeyPairSigner_AnInvalidPrivateScalar_IsAnArgumentException_NamingPrivateKey` are all
  zeros, so they pass with the guard weakened. Asked for before merge.
- B. The documented order of the public-length and private-length checks is not pinned.
- C. The adversarial gate was skipped again; this review ran the exploit pass.
- D. Empty body on the second commit; an unrelated deletion of the "pre-1.2.0 behavior" sentence
  from two XML docs; "Idempotent" reworded two different ways.
