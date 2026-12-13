# Re-review PR #136 — draft-05 Blind BBS holder binding (#35)

Read-and-report task. Head under re-review: `dd965cc`, base `main` at `40b1232`.
First review: <https://github.com/moisesja/crypto-dotnet/pull/136#pullrequestreview-6316703824> at `5c5d157`.

- [x] Read the three new commits (`be4a46c`, `4d32c81`, `dd965cc`), the updated description and the fix plan.
- [x] Re-run each first-review reproduction at the new head: zero-scalar blind signature, swapped advertised key, wrong holder state, published W3C holder-side check, stderr probe.
- [x] For each new guard, revert it in a scratch checkout and confirm a committed test fails at the intended assertion.
- [x] Review the new code for defects of its own (identity check, DI aliasing, baseline-only CI step, new tests).
- [x] Check the description's counts and claims against the head.
- [x] Post the re-review on the PR.

## Review

Posted as a comment review against `dd965cc`:
<https://github.com/moisesja/crypto-dotnet/pull/136#pullrequestreview-6316919550>.
Verdict: not approved yet. One required item and one new issue remain.

Probes and reverts ran in a detached scratch worktree at `dd965cc`, removed afterwards.
Nothing was pushed to the PR branch.

| First-review item | Result at `dd965cc` |
| --- | --- |
| 1. Zero-scalar signature accepted | Fixed. Issuer-made `e = 0` is refused by verify and derive; the `e = 1` control passes. |
| 2. Store signs for a key it does not advertise | Fixed. Swapped and 95-byte advertised keys give `Unavailable`. |
| 3. Process-local holder state | Documented in the description, README and PRD; tracked in #141. |
| 4. Test evidence | Closed except the verify-side zero-scalar test. |
| 5. Stale description | Counts reproduce: 13 Rust tests, 2,914 + 49 managed with native BBS, warnings-as-errors build. #35 is not a closing reference. |
| 6. Smaller items | Request-type names, input-limit wording and the twelve-export stderr check are done. |

Revert evidence, run against the committed tests:

| Guard reverted | Committed test that fails |
| --- | --- |
| Zero-scalar check in `bbs_holder_binding_proof_gen` | `ffi_holder_binding_presentation_interoperates_with_draft05_primitive` |
| Zero-scalar check in `bbs_holder_binding_verify_signature` | None |
| Store identity comparison | `BlindSigningChecksTheAdvertisedIssuerBeforeIssuing` |
| Managed 4096 cap | `HolderBindingMessageCountAccepts4096AndRejects4097` |
| Native 4096 cap | `ffi_issuer_message_limit_accepts_exact_boundary_and_rejects_one_more` |

Open after this re-review:

- Required: an issuer-made `e = 0` test with an `e = 1` control for
  `VerifyHolderBindingSignature`. The snippet in the review passes at `dd965cc` and fails
  with the guard at `holder_binding.rs:213` removed.
- New: registering `IBbsCryptoProvider` after `AddNetCrypto()` leaves
  `IBbsHolderBindingProvider` on a separate default instance, so a configured
  `MaxProofMessageCount` of 64 becomes 4096 through that interface. Asked which behavior
  is intended.
- Smaller: the store's direct `ZkryptiumNative` call, the fixture's source line for
  `holderSecret`, commit messages without bodies or prefixes, and PR #137 needing a rebase.

Not done: the no-native leg was not rerun locally (CI's leg is green on `dd965cc`), and no
cross-RID build was attempted.
