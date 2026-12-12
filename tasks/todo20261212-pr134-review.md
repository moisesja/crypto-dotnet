# PR #134 review – specify BBS holder verification on receipt (issue #52)

Read-and-report task: no approval gate. Head under review: `e152fae`.

## Plan

- [x] Read the PR title, body, commits, diff, issue #52 and its follow-up comment.
- [x] Check the PR against the issue's "Done when" items and the 2.0.0 milestone decision.
- [x] Check every factual claim the new text makes: the draft-15 §3.6.3 wording, the
      dataproofs-dotnet holder flow at `51316072`, what `Verify` / `DeriveProof` / `VerifyProof`
      do with a signature that decodes but does not verify, and the zero-scalar case.
- [x] Check what the rewrite removed from FR-5, the XML docs and the README.
- [x] Check which of the documented behaviours a test pins.
- [x] Check commits, CHANGELOG placement, task files and the gates AGENTS.md requires.
- [x] Post the review on the PR.

## Review

Posted as a comment review (GitHub refuses "request changes" on the author's own PR):
https://github.com/moisesja/crypto-dotnet/pull/134#pullrequestreview-6313374022

Verdict: not approved. Nothing in `src/` or the PR branch was modified by this review.

What was run (macOS arm64, Release, native library built from the PR head with
`cargo build --release --locked`, in a scratch worktree that has since been removed):

- A scratch probe in the test project, not pushed. It re-issues a signature for a chosen `e`
  from the secret key (`A' = A·(sk + e)/(sk + e')`), with two controls: its own `e` reproduces
  the signature byte for byte, and `e' = 5` verifies.
- Valid signature with `e` overwritten by zero: `Verify` false, `DeriveProof` returns a proof,
  `VerifyProof` false.
- Signature issued with `e = 0` (`A = B·sk⁻¹`): `Verify` **true**, `DeriveProof` returns a proof,
  `VerifyProof` **true**. Same for (messages, revealed) = (0, 0), (3, 0), (3, 2).
- Five other non-verifying inputs with 2 of 3 revealed (hidden message altered, revealed message
  altered, other header, other issuer key, `e + 1`): `Verify` false, a 304-byte proof returned,
  `VerifyProof` false as presented and as signed.
- Timing, 200 iterations after warm-up: `Verify` 3.4 / 15.1 / 44.0 ms against `DeriveProof`
  4.0 / 20.2 / 63.1 ms for 3 / 30 / 100 messages.
- draft-15 §3.6.3 fetched from the IETF archive and compared with the PR's wording: it matches.
- zkryptium 0.9.0 source read: `BBSplusSignature::from_bytes` (`signature.rs` 68–81) and
  `core_verify` have no check on `e`.
- dataproofs-dotnet `51316072` read at the cited lines and at `VerifyBaseProof`.
- CI at `e152fae`: all six checks pass.

Not run: the full suite, the samples, anything on Linux or Windows locally.

Findings, in the order posted:

1. FR-5's zero-scalar paragraph holds for one input only. An issuer-made `e = 0` signature passes
   `Verify` and derives a proof that verifies; draft-10 §4.2.4.3 step 11 says INVALID. No attack
   claimed. The issue comment's question about a decode-level `e ≠ 0` check is unanswered.
2. The cited downstream lines verify against the public key embedded in the base proof value, at
   derivation. FR-5 specifies the issuer's key, on receipt. credentials-dotnet#64 (open) records
   that gap and is not linked.
3. FR-5 does not record that (b) and (c) were considered or why they lost; the cost argument is
   unmeasured (measured here at +70–85% per derivation).
4. The rewrite weakened "returns a proof, and that proof fails" to "can yield", dropped the
   nothing-revealed sentence the acceptance criterion and test comment still point at, and left
   `Verify`'s own XML doc silent.
5. No test derives from a non-verifying signature with a message revealed, and no BBS test
   mentions a zero `e`.
6. The "independent defensive review" is a consistency check with no record; the verification
   evidence is unrelated to a docs-only diff; the PR is linked as closing #52; both task files
   have stale unchecked items.
