# PR #134 re-review – zero-scalar rejection and receipt verification (issue #52)

Read-and-report task: no approval gate. Head under review: `9ad4481`. Previous review:
https://github.com/moisesja/crypto-dotnet/pull/134#pullrequestreview-6313374022 at `e152fae`.

## Plan

- [x] Read the new commit, the updated PR body and the incremental diff `e152fae..9ad4481`.
- [x] Check each of the six earlier findings against the new revision.
- [x] Review the new native guard: where it sits, what it reads, which exports it covers and
      which it does not, and what each caller sees on rejection.
- [x] Build the head, rerun the earlier probe, and attack the guard beyond the PR's own tests.
- [x] Prove the new regression tests are genuine (remove the guard, confirm they fail at the
      intended assertion, restore).
- [x] Check docs, sample, CHANGELOG, lessons and task files against the code.
- [x] Post the re-review on the PR.

## Review

Posted as a comment review:
https://github.com/moisesja/crypto-dotnet/pull/134#pullrequestreview-6313534660

Verdict: one blocking item, a missing regression test. The fix itself is correct. Nothing in
`src/`, `native/` or the PR branch was modified by this review.

What was run (macOS arm64, Release, native library built from the PR head with
`cargo build --release --locked`, in a scratch worktree that has since been removed):

- The exploit from the first review, with signatures re-issued from the secret key through
  `BbsProofForger.Mul`, for (messages, revealed) = (0, 0), (3, 0), (3, 2). Issued `e = 0`:
  `Verify` false, `DeriveProof` throws `CryptographicException`. The same point with the scalar
  field holding `r` or `2r`, and `e = 1` written as `r + 1`: refused the same way. Controls
  re-issued with `e` = 1, 5, 256, 2²⁴⁸ and `r − 1` verify and derive verifying proofs. 30
  crafted signatures, no bypass.
- Full suite at the head: 2,903 core and 49 external-store tests pass, including the two
  forgery classes the PR's local run excluded. The 11 other results are `BbsUnavailableTests`,
  which expect the native library to be absent. Rust: 6 of 6. CI: six green checks.
- Mutation, guard removed from `bbs_verify` only: 6 Rust tests and 2,903 + 49 managed tests
  pass; the issued `e = 0` signature verifies again.
- Mutation, guard removed from `bbs_proof_gen` only: 6 Rust tests pass;
  `VerifyAndDeriveProof_RejectSignatureWithZeroScalar` fails at "Expected
  CryptographicException, but no exception was thrown".
- A candidate regression, `Verify_RejectsAnIssuerMadeSignatureWithZeroScalar`: passes at the
  head, fails at its `BeFalse` assertion with the guard removed from `bbs_verify`. Posted in the
  review.

Not run: anything on Linux or Windows locally, the samples, the stacked branches #136 and #137.

Findings, in the order posted:

1. Blocking: nothing pins the guard in `bbs_verify`. The PR's zero-scalar test overwrites `e` in
   a valid signature, which fails the pairing equation with or without the guard, and the Rust
   test covers the helper only. FR-5's "even an issuer-generated signature" sentence has no test
   and no acceptance criterion.
2. Not blocking: the guard's completeness rests on zkryptium refusing `e ≥ r`; one assertion
   would pin it.
3. Not blocking: #136 and #137 add four signature-reading exports that use a plain `as_slice`
   (`bbs_holder_binding_verify_signature`, `bbs_holder_binding_proof_gen`, `bbs_nym_finalize`,
   `bbs_nym_proof_gen`). Not tested here.
4. Not blocking: the PR title and the body-less commit no longer describe the change; the
   CHANGELOG Security line does not say what a caller sees; no net-wallet-sdk issue carries the
   receipt check.

Earlier findings: 2, 3, 4 and 6 resolved; 1 fixed in code with the `Verify` half unpinned; 5
partly resolved.

Adversarial gate: the PR records that its exploit-execution step was not run. The crafted
signatures above are that step for `9ad4481`. Whether that satisfies AGENTS.md §4 is the
owner's decision.

Owner decision, 2026-12-12: the adversarial gate in AGENTS.md §4 is satisfied for PR #134 at
`9ad4481` by this review's exploit execution. The decision covers the gate only. The blocking
regression test for the `bbs_verify` guard is still outstanding, and the decision is not yet
recorded on the PR.

Follow-up, 2026-12-12: at the owner's request this session addressed the re-review on the PR
branch as `20c3308`. It adds the regression test for the `bbs_verify` guard and the `r`
encoding, both proven by mutation, and the documentation items. The owner's gate decision is
now recorded on the PR in
[the follow-up comment](https://github.com/moisesja/crypto-dotnet/pull/134#issuecomment-7655386363).
The full record is in `tasks/todo20261212-pr134-findings.md` on the PR branch. `20c3308` was
written by the reviewer, so it has no review from outside this session.
