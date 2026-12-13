# Issue #35 · Blind BBS holder binding

- [x] Create the issue worktree and branch from #134 at `5bb2968`. The owner approved the milestone plan.
- [x] Read the issue and identify FR-5, FR-7 and native availability requirements.
- [x] Compare the W3C `HolderBinding` fixture with the pinned zkryptium 0.9.0 algorithms. Check the recorded commitment, issuer signature and presented proof separately. Pin the draft and fixture revisions.
- [x] Implement the provider and store reference flow. Verify negative contract cases and ensure the holder availability check covers every added entry point.
- [x] Update the PRD, README, public XML, API ledger, samples and changelog. Verify local native and managed tests. Add all-RID CI linking and packaged smoke coverage.
- [x] Obtain independent defensive review and address its findings.
- [ ] Record the committed PR and completed cross-platform CI.
- [ ] Record external review and successful checks for the final revision.

## Conformance findings

The W3C September CRD cites Blind BBS draft -02. The downstream fixture provenance traces the vendored `HolderBinding` vectors at dataproofs-dotnet `51316072` to W3C commit `d1036535` and records that their bytes are identical at September commit `49531085`. The locked zkryptium 0.9.0 crate implements draft -05. [W3C CRD normative references](https://www.w3.org/TR/2026/CRD-vc-di-bbs-20260910/#normative-references) · [Blind BBS draft -05](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-blind-signatures-05.html)

The isolated `holder-binding-conformance` program loaded the published commitment, issuer materials, signature, and derived proof. On macOS arm64, `cargo run --offline --release` produced these results.

| Published known-answer check | zkryptium 0.9.0 result |
| --- | --- |
| Issuer processes the recorded 144-byte commitment and proof | Accepted |
| Issuer signs all 23 ordered N-Quads with the published header | Exact 80-byte signature match |
| Holder verifies the published signature with the secret as a hashed message and the recorded blinding factor | Accepted |
| Draft -05 parser loads the published 880-byte proof directly | Rejected |
| Draft -05 verifier checks the published proof inside the expected length framing | Rejected with invalid challenge using either source of the six disclosed messages |

As a positive conformance control, zkryptium 0.6.1 verified the same unmodified published proof with the same issuer key, disclosures and indexes, message count, and headers. The older backend ran only on that published valid fixture. The 0.9.0 blind proof serializer adds an eight-byte length before the core proof. Its challenge computation also absorbs the committed-disclosure count, including zero. Framing therefore cannot recover draft -02 proof compatibility.

## Approved scope

The owner selected draft -05 on 2026-12-11 and approved revising downstream acceptance. This implementation wraps the pinned zkryptium 0.9.0 draft -05 algorithms and pins published draft -05 vectors at the primitive boundary. The holder-binding profile hashes every message, commits one always-hidden holder message, and leaves the draft's optional committed disclosures out of the public API. Issuer signing uses a stored BLS12-381 G2 key reference. The holder owns a long-lived opaque in-memory secret and one opaque blinding factor per issuance. Public APIs return the public commitment, signature or proof bytes. Holder state has a disposable lifecycle.

## Verification

The following results describe the original implementation before the rebase. See the
[PR #136 review follow-up](todo20261212-pr136-review-fixes.md) for current evidence.

- `cargo test --release --locked --offline` passed seven tests. Draft-05 §§10.1.4.4 and 10.1.5.4 pin the general primitive's exact issuer output and proof verification. The native one-holder signing entry point also reproduced the W3C published issuance signature from its exact commitment and messages.
- The warnings-as-errors Release solution build passed. Native-enabled tests passed 2,836 core and 49 external-store cases. Thirteen no-native cases passed in an isolated test directory. The BBS sample and the complete API coverage check passed. Local NuGet audit metadata was unavailable. The invocation used `-p:NuGetAudit=false` and the repo's audit workflow is unchanged.
- The BBS sample also ran with a baseline-only native binary. Ordinary signing and proof checks passed, and the holder capability reported unavailable. The built-in managed RNG wiring tests passed after delegating the new holder secret draw to the Rust backend's CSPRNG.
- Both macOS native libraries linked locally. Locked compile checks passed for Linux x64, Linux arm64 and Windows x64. The existing PR matrix performs the three host links. The added conditional steps link Linux arm64 and macOS x64, and the release smoke app exercises the holder ABI in the packaged host libraries. Cross-platform links in CI and the release package smoke remain external evidence.
- Independent defensive review checked pointer framing and size gates, holder state lifetime, store trust boundaries, fixture scope, and the old ABI. Findings drove the split availability probe, exact proof-size validation, the narrow-profile known-answer issuance check, and the holder-disposal and DI guidance. Verification used standard tests and independent source review.

| Entry point | Absent or wrong shape | Malformed or mismatched |
| --- | --- | --- |
| Holder secret and commitment generation | Absent backend gives BBS unavailable. A null, foreign or disposed holder handle reports its argument or lifetime fault. | Native randomness and commitment failure surface as a cryptographic fault. |
| Issuer signing | Malformed key or commitment length names the corresponding parameter. | Commitment point or proof rejected with a named argument failure, also mapped to the store request. |
| Holder signature verification | Wrong public key length names the parameter. Wrong signature length returns false. | Incorrect commitment state, holder secret or issuer inputs produce false. |
| Holder proof derivation | Wrong key or signature length and out-of-range or descending indices name the parameter. | The Rust decoder checks encoded shape before use. The checked output length matches framing and disclosure count. |
| Holder proof verification | Null lists and wrong key length name the parameter. Mismatched counts and over-limit framing return false. | Truncated proof, incorrect challenge, wrong message, or out-of-range disclosure returns false. |
| Issuer store route | The algorithm and reference follow the existing capability and instance gates. | Invalid commitment is a request fault. A mismatch with the advertised public key prevents signing. |
