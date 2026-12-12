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
- [ ] Record external approval and CI before landing or closing issue #52.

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
