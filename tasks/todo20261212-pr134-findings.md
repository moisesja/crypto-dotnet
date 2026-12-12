# PR #134 review follow-up · Issue #52

[Review of `e152fae`](https://github.com/moisesja/crypto-dotnet/pull/134#pullrequestreview-6313374022).
Continue on `docs/bbs-verify-on-receipt-issue-52` in its existing worktree. PR #134 targets
`main`. The workspace's main checkout has separate review notes and is outside this change.

## Plan

- [x] Read the review and issue #52, confirm the PR head and closing reference, and compare
      FR-5 and the public BBS documentation with the IETF draft and pinned downstream code.
- [x] Obtain approval for this plan before editing the implementation.
- [x] Keep holder verification on receipt and keep full signature verification out of
      `DeriveProof`. Reject a zero signature scalar at the native BBS signature input boundary
      shared by verification and derivation. The BBS draft treats this encoding as invalid.
      Use the existing invalid-signature behavior of each method. Keep the separate proof-scalar
      observation in FR-5 and describe its scope accurately.
- [x] Record options (a), (b), and (c) and the decision in FR-5. Attribute the measured
      verification overhead (about 70–85% of derivation time at 3, 30, and 100 messages) to
      the review of `e152fae`. Explain that a receipt check does not remove the current
      dataproofs-dotnet derivation check.
- [x] Cite the pinned dataproofs-dotnet `VerifyBaseProof` API as the trusted-key entry point.
      Explain the timing and key source of the embedded-key derivation check. Link the open
      credentials-dotnet #64 gap and record the scope of the net-wallet-sdk issue search.
- [x] Align `Verify` and `DeriveProof` XML, README, FR-5, the changelog and relevant examples.
      Restore the definite behavior for decodable signatures that fail verification and the
      empty-disclosure observation. Integrate the draft link into a sentence.
- [x] Add defensive regressions for zero-scalar rejection and for a well-formed signature
      checked against mismatched input with nonempty disclosure. Demonstrate that removing
      the new guard fails the zero-scalar regression at the expected assertion. Verify that
      genuine, unchanged signatures still pass the normal public entry points.
- [x] Run the locked native build and applicable tests, the Release build, and the local
      native-enabled suite within session limits. Inspect generated XML and request an
      independent defensive review of boundary handling and the documentation claims. Record
      the exact checks, results, and any review limits.
- [x] Correct the stale issue and conflict plans and capture the lesson from this review.
- [x] Remove the manual closing link. Confirm that GitHub reports no closing reference and
      issue #52 is open.
- [x] Check the final diff and prepare the verification record for PR #134.
- [x] Record external approval and CI before landing or closing issue #52.

## Review

Plan approved by the maintainer before implementation. PR #134 targets `main`. GitHub
confirmed that removing the manual closing link left issue #52 open and the PR with no
closing references. The pinned downstream source exposes
[`VerifyBaseProof` with an independently trusted key](https://github.com/moisesja/dataproofs-dotnet/blob/51316072a9823271d2c2349bff6d439a37313bba/src/DataProofsDotnet.Rdfc/DataIntegrity/Bbs2023Cryptosuite.cs#L517-L538).
The [derivation path](https://github.com/moisesja/dataproofs-dotnet/blob/51316072a9823271d2c2349bff6d439a37313bba/src/DataProofsDotnet.Rdfc/DataIntegrity/Bbs2023Cryptosuite.cs#L1353-L1377)
verifies against the key embedded in the base proof. [credentials-dotnet #64](https://github.com/moisesja/credentials-dotnet/issues/64)
tracks the missing receipt check. GitHub issue search did not allow access to net-wallet-sdk
under the owner name listed in the review. The search result does not establish that no issue exists.

The spec sources are [draft-15 §3.6.3](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-15.html#section-3.6.3)
for when to verify and [draft-15 §4.2.5.3](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-15.html#section-4.2.5.3)
for the signature decoding rule.

An independent defensive review checked the Rust guard's shared use, the native read
width, the point/scalar boundary, the owned signature snapshot, the absence of proof
output on rejection, and the managed error mappings. It found no blocking issue and
recommended checking byte 48 and byte 79 independently. The native test now does both.
The reviewer also ran the passing native boundary test and found a needed documentation
qualification. The proof-return guarantee assumes otherwise valid derivation inputs. FR-5,
the XML documentation and the README now all state that condition.

The review checked `Verify` wiring by reading the source. A signature with its scalar
overwritten already fails ordinary signature verification, so that assertion alone
cannot establish which check rejected it. The repository's exploit-execution procedure
was outside the session's safety boundary.

The existing `CryptographicException` for a native signature-decode failure follows FR-5.
Issue #47 owns normalizing that exception. The guard changes signature input only.

### Verification on macOS arm64

- `cargo build --release --locked`, `cargo test --release --locked` (6 tests) and
  `python3 tests/test_quiet_errors.py` passed in the native crate.
- In an isolated copy with only the zero-scalar predicate removed, the native test failed
  at the expected `None` assertion and the managed regression failed at the expected
  `CryptographicException` assertion. The real build kept the guard and passed both tests.
- The Release solution build with warnings as errors passed with zero warnings and errors.
  The native binary in the test output matched the locked build. Generated XML for
  `Verify` and `DeriveProof` was checked for the receipt, storage and derivation guidance.
- The 110 focused acceptance and empty-shape tests passed. They cover absent and
  wrong-length inputs, the semantic zero-scalar case, use with a mismatched hidden
  message, and valid sign, verify and proof round trips.
- The native-enabled managed filter passed 2,875 core and 49 external-store tests. The
  filter excluded `Category=BbsAbsent` and the existing `BbsIdentityForgeryTests` and
  `BbsForgerDraft10PinTests` classes. Windows and Linux are covered by PR CI.
- The BBS sample, `ApiCoverageCheck`, and `git diff --check` passed.

### Re-review of `9ad4481`

The approved plan included a genuine regression for both entry points. The maintainer
found that the managed `Verify` assertion could still pass by failing the pairing
equation if only the `bbs_verify` guard were removed.
[Re-review](https://github.com/moisesja/crypto-dotnet/pull/134#pullrequestreview-6313534660)

The maintainer then asked the reviewer's session to make the follow-up on this branch. The
items below replace the three drafted here before that hand-over. They cover the same ground.
The native guard is unchanged, so this follow-up adds tests and documentation only.

- [x] Add `VerifyAndDeriveProof_RejectAnIssuerMadeSignatureWithZeroScalar`, built on the test in
      the re-review. It re-issues a signature from the secret key for a chosen scalar, so the
      `e = 0` input satisfies the verification equation and only the decode rule can reject
      it. It covers `DeriveProof` for the same input.
- [x] In the same test, write the curve order `r` into the scalar field of the `e = 0` point.
      This pins the decoder refusing `e ≥ r`, which the byte check for zero depends on.
- [x] Prove both in scratch copies: with the guard removed from `bbs_verify` only, and with a
      decoder that reduces `r` to zero. Each must fail the intended assertion.
- [x] Extend the #52 acceptance criterion to the issuer-made case and the `r` encoding. Scope
      the FR-5 guard sentence to `bbs_verify` and `bbs_proof_gen`, and require the same reader
      for any later export that takes a signature (#136 and #137 add four).
- [x] State both caller outcomes in the changelog Security entry.
- [x] File the net-wallet-sdk receipt-verification issue and cite it in FR-5.
- [x] Run the locked native build and tests, the Release build and the full managed suite.
- [x] Commit, push to the PR branch, retitle PR #134 and record the results on the PR.

#### What changed

- `BbsAcceptanceTests` gains one test. No file under `src/` or `native/` changed.
- FR-5 names the two exports that read a signature, states the dependency on zkryptium
  refusing `e ≥ r`, and requires `read_signature_bytes` for later exports. The acceptance
  criterion covers the issuer-made signature and the `r` encoding.
- The changelog Security entry says what a caller sees.
- [net-wallet-sdk #24](https://github.com/moisesja/net-wallet-sdk/issues/24) tracks the
  wallet's receipt check. The repository is private and readable with the maintainer's
  credentials. It had no issue on BBS receipt verification before this one. That replaces
  the earlier note above that the search could not reach the repository.
- [L54](lessons.md) records why the first zero-scalar test could not see the `Verify` guard.

#### Verification on macOS arm64, working tree on top of `9ad4481`

- `cargo build --release --locked` and `cargo test --release --locked`: 6 of 6.
- Release solution build: 0 warnings, 0 errors. `git diff --check` clean.
- Full managed suite with the native library present: 2,904 core and 49 external-store
  tests pass. The 11 failures are `BbsUnavailableTests`, which require the native library
  to be absent and run on the no-native CI leg. `BbsIdentityForgeryTests` and
  `BbsForgerDraft10PinTests` were included.
- Mutation A, scratch copy, `bbs_verify` reading the signature without
  `read_signature_bytes`: 6 Rust tests pass. The new test fails at "Expected
  `_bbs.Verify(key.PublicKey, zero, messages)` to be False because e = 0 is an invalid
  encoding even when the equation holds, but found True". The other 125 tests in
  `BbsAcceptanceTests`, `BbsIdentityForgeryTests` and the empty-shape classes pass.
- Mutation B, scratch copy, guard kept and a scalar field equal to `r` rewritten to zero
  after the check, standing in for a decoder that reduces: the new test fails at "Expected
  `_bbs.Verify(key.PublicKey, zeroWrittenAsOrder, messages)` to be False because a scalar
  field holding r is out of range, not an encoding of zero, but found True". The other 125
  pass.
- Removing the guard from `bbs_proof_gen` only was shown in the re-review to fail
  `VerifyAndDeriveProof_RejectSignatureWithZeroScalar`. It was not repeated here.

#### Limits

- The reviewer wrote this follow-up, so the commit has no review from outside its own
  session. The external-review item above stays open.
- The maintainer accepted the re-review's exploit execution as the adversarial pass for
  `9ad4481` on 2026-12-12. The native code has not changed since.
- #136 and #137 were read, not built. Their four signature-reading exports
  (`bbs_holder_binding_verify_signature`, `bbs_holder_binding_proof_gen`,
  `bbs_nym_finalize`, `bbs_nym_proof_gen`) still use a plain `as_slice` and need
  `read_signature_bytes` when they rebase onto this branch.
- The commit `9ad4481` keeps its message. Rewriting it would force-push a branch that
  #135 and #136 are stacked on.

### Landing, 2026-12-12

- `20c3308` was pushed, PR #134 was retitled, and the results were posted in the
  [follow-up comment](https://github.com/moisesja/crypto-dotnet/pull/134#issuecomment-7655386363).
- The owner merged PR #134 as `7deb315` and decided that the merge is the external review of
  `20c3308`. The re-review covers `9ad4481`.
- CI: all six checks passed on `20c3308`. On `main` at `7deb315`, build (ubuntu, macOS,
  Windows, no-native) and the Rust dependency audit passed. The merge landed before the macOS
  and Windows jobs on the PR finished. Both passed.
- Issue #52 was closed as completed with this record in the
  [closing comment](https://github.com/moisesja/crypto-dotnet/issues/52).
