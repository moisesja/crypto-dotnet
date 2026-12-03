# Reopened #62 — verification and follow-up

## Investigation

- [x] Read the reopening comment, current issue body and timeline, and the reviewer's committed verification record on `chore/verify-issue-62`. The issue is open in the 1.9.1 milestone. At initial triage, the reviewer had announced a second report. Its results are recorded below.
- [x] Compare the closing evidence with the original criteria. There was no post-fix scalar-residue measurement with a positive control and no completed independent adversarial report covering S2, S3 and P1–P3. The reviewer independently confirmed the releases, package checks and pre-fix 1.7.1 smoke comparison.
- [x] Inspect P3 in the released source. The provider key copy is wiped in a finally block. The existing behavioral test observes overlap and subsequent signing. It has no assertion on cleanup. The reviewer's revert of the wipe passed all 2,038 native-present tests.
- [x] Exercise the tagged release guard in a temporary metadata tree. With a pending bullet under [Unreleased] and the correct 1.9.0 heading, it exited 0.
- [x] Trace all store borrows. Both signing entry points and both shared-secret entry points pass stored key material to the injected ICryptoProvider. SignDigestAsync calls the static Secp256k1Recoverable.Sign. The consistency check uses the store's internal verification generator.
- [x] Check the PRD wording against the pre-#63 tree, the README measurement, and the four unchecked items in the original plan. All three discrepancies are present.

## Approved follow-up

- [x] Pin wiping the actual BBS provider buffer in the cleanup path. Prove that removing the wipe fails the assertion. Keep the existing overlap, exceptional-return and subsequent-signing tests.
- [x] Extend key-copy isolation to the four injected ICryptoProvider signing and shared-secret paths. Share cleanup with BBS. Bound temporary storage safely even on legacy entries and verify exceptional exits. Preserve the public KeyPair borrowing contract and document which calls stay inside the store's trust boundary.
- [x] Restore the pre-#63 general NFR-3 wording and retain the specific BLS initialization exception and the existing callback rule.
- [x] Require an empty [Unreleased] section ahead of the dated release heading. Check both release-ready and pending-entry fixtures. Reconcile the README's 0.42 ms measurement with the PRD and XML docs.
- [x] Reconcile the old plan and issue checkboxes against evidence for each applicable criterion. Annotate conditional alternatives and the N6 disposition. Attribute the independent review separately from the original implementation work.
- [x] Evaluate the second independent report when available. Record its commit, controls, six operation/group results, coverage and findings. Keep #62 open until the evidence and any findings are resolved.
- [x] Verify regressions against the original or reverted code, run both .NET configurations, check cleanup and input handling independently, and update the changelog for changes in behavior.

## Review

The owner approved the follow-up through a formal PR and explicitly included the three additional provider calls in InMemoryKeyStore and KeyPairSigner. All injected signing and agreement paths identified in F2 share the temporary key handling. The patch and changelog entry are unreleased. #62 stays open for review, merge and patch publication. F3 remains tracked by #61.

The independent [second report](https://github.com/moisesja/crypto-dotnet/issues/62#issuecomment-7392816759) compared f1dbd60 with 964d0a2 on macOS arm64. It reported zero exact scalar copies in the sampled per-thread heap and stack ranges after generation, restoration and signing for each of G1 and G2. The six older-code heap counts were 1, 2, 1, 2, 1 and 1 respectively. The secp256k1 positive control remained visible on both builds, and removing the BLS wipes left a stack copy. The scan excluded native memory, pinned and large-object heaps, registers and transformed representations. That report covers the 1.9.0 tree.

The follow-up fixes F1 by checking stored length before allocating the provider buffer from the algorithm's fixed size. It isolates the four capable-store ICryptoProvider call sites and documents F4. Its new behavioral cleanup test observes the actual buffer passed to the callback, on return and exception. With the wipe removed both cases observed the original test bytes and failed. On unchanged 1.9.0 code all three malformed-key cases reached the BBS provider once, and all four capable-store ICryptoProvider overlap checks failed. Four additional overlap cases for InMemoryKeyStore signing, its alias signer, its agreement path and KeyPairSigner also failed against the released code. These regressions use ordinary bounded inputs.

Release build passed with warnings as errors. Native-present tests passed (2,030 + 21). The no-native suite passed in an isolated source tree (1,643 + 21). All eleven samples and the public API sample-coverage check passed. The release guard accepted a release-ready fixture and rejected pending entries, a missing or misplaced Unreleased heading, and an intervening version. Independent defensive review ran 38 focused cases, including P-384 and P-521, and suggested checking the actual wiped buffer. That suggestion was incorporated. The independent adversarial results above predate this branch. The follow-up has defensive review and regression evidence and is submitted for PR review.

## Formal review of 3850a51

- [x] C1. Documented the exact raw-key sizes and exception parameter names across all three wrappers. A permissive Ed25519 provider regression passes on this branch and fails on 1.9.0, where direct signing accepted the expanded key.
- [x] C2. Checked that the compiled provider path calls the tested cleanup helper. Substituting a direct delegate call caused the new test to fail at the missing-helper assertion.
- [x] Verified Release with the native backend (2,032 library tests and 21 external-store tests) and without it (1,645 and 21). An independent code review checked the documented parameter names and suggested restricting the wiring assertion to actual call instructions.

C3 tracks version preparation in the release PR after merge. For C4, the external reviewer reported their independent pass on the PR head was running. Their earlier published measurements cover the 1.9.0 tree.

## Follow-up review of ed4646b

The external reviewer completed C4 on macOS arm64 and confirmed the provider isolation and allocation fixes. The three follow-ups are covered by the existing provider and release-guard work.

- [x] A1. The stack buffer has a fixed capacity of 66 bytes. The compiled allocation check failed with a local-variable operand on ed4646b and now finds the constant. The provider still receives the exact raw-key length for the algorithm.
- [x] A2. Malformed pairs retain their unsupported-operation diagnostics, including the parameter name on legacy agreement through either store. Supported operations still reject a wrong-length key before calling the provider. The DI registration docs cover HSM handles.
- [x] A3. Twelve tagged-checkout fixtures cover release content, misplaced entries, headings and Markdown metadata. The old guard failed five of the initial nine cases. The final fixtures pass and run in PR CI.
- [x] Release build completed with zero warnings. The native-present suite passed (2,037 + 21). Independent defensive review checked A1 and A2 and identified additional documentation and changelog edge cases incorporated in this revision.

The [external review](https://github.com/moisesja/crypto-dotnet/pull/64#pullrequestreview-6179752873) covers the head before A1–A3. Hosted checks on the updated commit are recorded on PR #64.
