# Second re-review of PR #136 — draft-05 Blind BBS holder binding (#35)

Read-and-report task. Head under re-review: `fc8fdd3`, base `main` at `40b1232`.
Earlier reviews: [first](https://github.com/moisesja/crypto-dotnet/pull/136#pullrequestreview-6316703824) at `5c5d157`,
[second](https://github.com/moisesja/crypto-dotnet/pull/136#pullrequestreview-6316919550) at `dd965cc`.

- [x] Read the three new commits (`c6e7390`, `60192bb`, `fc8fdd3`), the description and the fix plan.
- [x] Required item: revert the verify-side zero-scalar guard and confirm a committed test fails; re-run the issuer-made reproduction.
- [x] New issue: re-run the DI registration-order table; review the forwarding service for defects of its own.
- [x] Review the issuer-identity refactor into the provider; revert it and confirm the test still fails.
- [x] Check that the test-only observation is absent from the release binary.
- [x] Check the description's counts and CI at the head.
- [x] Post the re-review on the PR.

## Review

Posted as a comment review against `fc8fdd3`:
<https://github.com/moisesja/crypto-dotnet/pull/136#pullrequestreview-6319911774>.
Verdict: approved, with one non-blocking test gap. GitHub records it as a comment because
the posting account is the PR's author.

Probes and reverts ran in a detached scratch worktree at `fc8fdd3`, removed afterwards.
Nothing was pushed to the PR branch.

| Item from the second review | Result at `fc8fdd3` |
| --- | --- |
| Verify-side zero-scalar rule had no failing test | Resolved. Reverting the guard fails `ffi_sign_and_verify_published_holder_binding_issuance` at `tests.rs:184`. The author used a `#[cfg(test)]` handoff observation instead of the issuer-made test; accepted. The hook is absent from the release library. |
| `IBbsHolderBindingProvider` split from the configured provider | Resolved. Both interfaces follow the configured provider for registrations before or after `AddNetCrypto()`, `Replace`, and factories; a cap of 64 applies through both. |
| Store called the native binding directly | Resolved. The check lives in `DefaultBbsCryptoProvider.MatchesHolderBindingIssuerKey`. |
| Fixture provenance | Resolved. Per-field sources; sampled fields match the published files. |
| Commit messages | Resolved for the three new commits. |

Revert evidence, run against the committed tests:

| Change reverted or broken | Committed test that fails |
| --- | --- |
| Zero-scalar check in `bbs_holder_binding_verify_signature` | `ffi_sign_and_verify_published_holder_binding_issuance` |
| Zero-scalar check in `bbs_holder_binding_proof_gen` | `ffi_holder_binding_presentation_interoperates_with_draft05_primitive` |
| `MatchesHolderBindingIssuerKey` comparison | `BlindSigningChecksTheAdvertisedIssuerBeforeIssuing` |
| Forwarding service reports holder binding available for a plain provider | `AddNetCrypto_PlainBbsProviderReportsHolderBindingUnavailable` |
| Forwarding service swaps `header` and `presentationHeader` | None; the full suite passes |

Reproduced at the head: 13 locked Rust tests, the twelve-export stderr check, a
warnings-as-errors Release build, and 2,919 + 49 managed tests with native BBS. All six
GitHub checks pass.

Open, not blocking: `BbsHolderBindingService` forwards ten methods and the committed tests
call three members through it. A full flow through the service with distinct headers was
correct when run by hand; one test would pin it.

Not done: the no-native leg was not rerun locally, the order of the 23 fixture messages was
not compared with the published file, and no cross-RID build was attempted. PR #137 still
conflicts with this branch.
