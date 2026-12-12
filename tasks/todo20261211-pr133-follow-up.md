# PR #133 review follow-up · Signing lock and key-pair disposal

Review 6304963414 covers commit `3f8bbee` on `fix/signer-dispose-lock-issue-127`.
Use the existing worktree on that branch. This plan covers the follow-up to issue
#127 and FR-7, FR-12b, FR-18, and NFR-6.

## Plan

- [x] Read the review, issue #127, PR description, branch diff, and relevant
  requirements. Confirm the clean worktree matches the PR head.
- [x] Obtain approval under AGENTS.md and the issue-kickoff skill before editing
  implementation files.
- [x] Keep ordinary signing's existing lock scope. For recoverable digest
  signing, use one lock acquisition to check disposal and the public and
  private lengths, then copy both halves into bounded buffers. Use a 32-byte
  stack buffer for the private scalar and cap the public snapshot at 65 bytes.
  Release the lock before secp256k1 signing and recovery verification. Wipe the
  full private scratch span in a `finally`. Preserve the current exception
  order, bounded public-key allocation, digest snapshot, and recovery check
  against the same public bytes captured with the scalar. Leave store signing,
  BBS signing, and agreement serialized by the backend gate.
- [x] Use the existing IL inspection helper to pin both snapshots and their
  disposed checks to the monitor's protected region. Verify that the provider
  callback and digest signing and recovery run outside it. Use assertions that
  name the invariant if the relevant call or monitor region is missing.
- [x] Coordinate one ordinary signing call with a blocked provider so the test
  reaches the disposal assertion before releasing the callback. Verify its
  signature against the original public key and check that later calls reject
  the disposed pair. Check the pair's backing array in the provider-copy test
  and cover scratch cleanup on success and failure. Measure disposal during
  ordinary and digest signing loops with bounded workers using the normal
  signing cases from the original issue #127 contention harness, which is
  available locally. Record the measurements separately from the deterministic
  assertions.
- [x] In an isolated scratch copy, verify the new tests fail for the intended
  reasons when the applicable fix is reverted. Cover the ordinary callback
  under lock, unprotected snapshot or disposed check, and restored digest
  signing under the borrow. Rerun the tests with the fix restored.
- [x] Align `KeyPair`, `KeyPairSigner`, and `ICryptoProvider` XML docs, the
  PRD, and the 2.0.0 changelog. State that disposal wipes the backing arrays
  and that in-flight signing snapshots can survive until their cleanup runs.
  Tell provider authors that calls can overlap, while keeping disposal progress
  as the acceptance criterion. Restore exception precedence in the ordinary
  signing XML. Correct the original task record and the PR description's stale
  stacking reference, with evidence for the store serialization statement.
- [x] Run the locked native build, Release solution build with warnings as
  errors, native-enabled tests, and the signing samples. Obtain independent
  defensive review of lock order, snapshot and cleanup lifetime, validation
  precedence, and store call sites. Record results and the limitation on the
  exploit-execution portion of the adversarial-pass skill here.

Delivery and CI are tracked on [PR #133](https://github.com/moisesja/crypto-dotnet/pull/133).

## Review

The independent defensive reviewer found no production issue in the revised
lock scopes, bounded snapshot and wipe paths, validation order, or store gate.
Two review suggestions are covered in the tests. The monitor assertions check
that the lock uses the pair's `_gate`, and the digest cleanup assertion checks
that `ZeroMemory` receives the private snapshot span. The store retains its
backend gate across provider calls for ordinary signing, BBS signing, and key
agreement. The store also holds the gate across its separate digest-signing
path. The session's cyber-safety boundary prohibited writing or running
exploit code against the signing implementation. Scratch builds were available
and were used for defensive contract tests and source-revert checks. The
[external re-review at `61f8d04`](https://github.com/moisesja/crypto-dotnet/pull/133#pullrequestreview-6309701208)
ran the adversarial probes independently and reported no production defect.
It also found two digest-validation test gaps, tracked below.

In the scratch copy, these regressions failed at the intended assertions:

- Moving the ordinary private-key copy outside the lock failed the snapshot
  test's assertion that the copy must follow the disposed check inside the lock.
- Moving the digest disposed check outside the lock failed its snapshot test's
  assertion that the check and copies must share one lock.
- Restoring digest signing under the key-material borrow failed the assertion
  that signing must use the bounded snapshot.
- Restoring provider invocation under the lock failed the disposal assertion
  while the provider was still blocked. The callback was then released and the
  workers joined.

The locked Rust build and Release solution build passed with zero warnings or
errors. The Signers and EvmSigning examples passed. The Signers sample needed
an unsandboxed rerun to load the macOS P-256 key import backend.

The native-enabled Release suite passed 2,835 core tests and 49 external-store
tests. The snapshot and disposal regressions also passed after restoring the
fix in the scratch copy.

Disposal latency on macOS arm64 over 12 trials per signing workload, using the
normal signing cases from the issue's contention procedure and bounded
background workers. The ordinary baseline restores the provider call under
the pair lock. The digest baseline uses the borrow from `3f8bbee`. Timings are
observations. The regression assertions do not depend on these latencies.

| Signing path | Workers | Baseline median / max | Follow-up median / max |
| --- | ---: | ---: | ---: |
| Ordinary secp256k1 | 4 | 196.615 / 898.800 ms | 0.001 / 0.001 ms |
| Recoverable digest | 4 | 1.341 / 11.743 ms | 0.002 / 0.003 ms |
| Recoverable digest | 16 | 4.906 / 14.029 ms | 0.002 / 0.005 ms |
| Recoverable digest | 32 | 10.712 / 150.059 ms | 0.003 / 0.004 ms |

## Re-review at 61f8d04

The [external re-review](https://github.com/moisesja/crypto-dotnet/pull/133#pullrequestreview-6309701208)
reported that the implementation was correct and requested tighter test
coverage, a clearer review record, and small documentation restorations.

- [x] Use non-zero short private inputs in the digest-signing tests and
  add a case where both key halves have the wrong length.
- [x] Restore the non-disposing caller and idempotence wording in both
  XML doc comments.
- [x] Record the external pass and the specific constraint on the in-session
  pass. Add the review correction to the lessons log.
- [x] Run the focused regressions and native-enabled Release suite. Verify
  the new assertions with isolated guard and precedence checks.
- [x] Prepare a follow-up commit with a body documenting the digest snapshot,
  disposal semantics, and provider concurrency.

The Release build passed with zero warnings or errors. All 2,837 core tests
and 49 external-store tests passed with the native library present. In a
scratch build, the non-zero 1-byte and 31-byte cases failed their expected
`ArgumentException` assertions when the probe let short keys advance past
the width guard and stopped them before copying or signing. Moving the
private-width check first failed the 34-byte public and 31-byte private
case with the wrong exception type. All 33 focused tests passed with the
original guards restored. The follow-up changes tests and documentation.

GitHub reported a conflict with `main` after the re-review push. The sync
with `8575c38` preserves both main's lessons and the digest-width lesson,
which is now L52. The conflict was confined to that log entry.
The synced branch passed the locked native build, the Release solution build
with zero warnings or errors, and all 2,900 core and 49 external-store tests.
