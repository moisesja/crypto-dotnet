# PR #131 review – validate NIST public keys before SEC1 compression (issue #129)

Read-and-report task: no approval gate. Head under review: `b200369`.

## Plan

- [x] Read the PR title, body, commits, diff and issue #129.
- [x] Check the PR against the issue's "Done when" items and FR-19 / NFR-3.
- [x] Check out the PR head in a scratch worktree, build, run the new tests.
- [x] Probe the changed surface beyond the PR's cases (real X with wrong Y, coordinates >= p,
      hybrid prefixes, short and empty inputs, compressed pass-through, `ToUncompressed`).
- [x] Prove the regression tests are genuine (revert the fix, confirm they fail at the intended assertion).
- [x] Post the review on the PR.

## Review

Posted as a comment review (GitHub refuses "request changes" on the author's own PR):
https://github.com/moisesja/crypto-dotnet/pull/131#pullrequestreview-6300457125

Verdict: changes needed. The production fix is correct. Nothing in `src/` or the PR branch was
modified by this review.

What was run (macOS arm64, .NET 10.0.404, Release, BBS native library not built):

- PR head: `NistPublicKeyNormalizationTests` passes 15 of 15.
- `src/NetCrypto/KeyTypeExtensions.cs` restored to `main`: the three
  `NormalizeToCompressed_RejectsInvalidUncompressedPoints` rows fail at "Expected
  System.ArgumentException, but no exception was thrown". The other 12 tests pass either way.
- Mutation: `EnsureOnCurve` replaced by range + identity + "X has a square root" (Y never bound
  to X). The P-256 and P-384 rows pass. Only P-521 fails, in the new test and in the existing
  `ToUncompressed_OffCurveUncompressedInput_ThrowsArgumentException`.
- Arithmetic: `x = 1` is on P-521 and is not an x-coordinate on P-256 or P-384. `x = 0` is on all three.
- Probe at head, all three curves: real X with Y low bit flipped, Y mid bit flipped, `Y = 0`,
  X/Y swapped are rejected. On P-521, `X + p` and `Y + p` are rejected by the range check.
  `[]`, `[0x04]`, `[0x00, 0x00]`, a full-width zero buffer, hybrid `0x06`/`0x07` and compressed
  off-curve input are returned by reference. `[0x00]` throws for the NIST types and passes
  through for secp256k1.
- CI at `b200369`: all six checks pass.

Not run: the full suite locally, and any concurrency test of the snapshot claim.

Findings, in the order posted:

1. The substitution case (real X, wrong Y) is not pinned on P-256 or P-384; P-521 covers it by accident.
2. Two "Done when" items of #129 are unmet by the plan file's own statement: proof by revert
   and the adversarial pass / input-validation sweep. #129 is a closing reference on the PR.
3. The `[0x00]` arm rejects one unrecognized input while every other one passes through, and
   does not apply to secp256k1.
4. XML docs: the removed `<remarks>` was not replaced; compressed input is still returned unvalidated.
5. CHANGELOG entry is under Fixed and does not state the old substitution behavior.
6. Hygiene: stale "Stacked on #130", plan-file claims, commit prefix and empty body, untested
   `ToUncompressed` reorder, wrapper message, FR-19 rationale sentence dropped.

## Re-review at `465fcb0`

Posted as a comment review:
https://github.com/moisesja/crypto-dotnet/pull/131#pullrequestreview-6300737015

Verdict: still not approved. One blocking item is left. All six checks pass at `465fcb0`.

- [x] Read the new head, the incremental diff `b200369..465fcb0`, the revised PR body and plan file.
- [x] Map each of the six posted findings to what the revision did.
- [x] Rebuild; run the revised test class; repeat the revert and the Y-unbound mutation.
- [x] Check the new vectors (X = 7 claim, published base points).
- [x] Post the re-review on the PR.

What was run (macOS arm64, Release, BBS native library not built):

- Arithmetic: `x = 7` is an x-coordinate on none of P-256, P-384, P-521. The three published
  base points are on their curves; each with the low bit of Y flipped is not.
- Source file restored to `main`: all 12 rows of `NormalizeToCompressed_RejectsInvalidUncompressedPoints`
  fail individually. The 12 `ToUncompressed_RejectsInvalidUncompressedPoints` rows pass either way.
- Mutation in the shared helper (range + identity + "X has a square root", same messages), whole
  test project against a baseline run: three added failures, all through `ToUncompressed`
  (P-521 in `KeyTypeExtensionsToUncompressedTests`, P-384 and P-521 in `KeyInstanceSignerTests`).
  None in the PR's test class, none for P-256.
- Same mutation applied in `NormalizeNistPoint` only: 289 of 289 committed tests pass across the
  four related classes.
- Three proposed rows (base point, Y low bit flipped, through `NormalizeToCompressed`): pass at
  head, fail on revert, and are the only failures under the `NormalizeNistPoint` mutation.

Not run: the full hostile-input probe from the first review, and the full suite locally.

Status of the posted findings:

1. Open, blocking. The substitution vector was declined; `(7, 1)` replaced `(1, 1)`, which
   removed the accidental P-521 coverage. Requested: the three rows above.
2. Partly open. #129 is no longer a closing reference. Revert now done by the reviewer. The
   adversarial-pass skill has not been run; run it or record an owner waiver in the PR.
3. Resolved. `[0x00]` arm removed; pass-through and strict rejection pinned on four EC types.
4. Resolved. `<remarks>` states the validation and aliasing contract.
5. Resolved. CHANGELOG entry moved to Security with the old behavior stated.
6. Resolved. Withdrawn: the JWK substitution-vector request, already covered by
   `EcPointValidatorTests.ExtractPublicKey_OffCurveJwk_Throws`.

New, minor: L50 omits the blocking finding from its account of the review.
