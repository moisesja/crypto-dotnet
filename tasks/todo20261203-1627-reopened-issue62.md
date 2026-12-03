# Reopened #62 — verification and follow-up

## Investigation

- [x] Read the reopening comment, current issue body and timeline, and the reviewer's committed verification record on `chore/verify-issue-62`. The issue is open in the 1.9.1 milestone. The latest comment announces that a second report will follow. The review record still lists that work as running.
- [x] Compare the closing evidence with the original criteria. There was no post-fix scalar-residue measurement with a positive control and no completed independent adversarial report covering S2, S3 and P1–P3. The reviewer independently confirmed the releases, package checks and pre-fix 1.7.1 smoke comparison.
- [x] Inspect P3 in the released source. The provider key copy is wiped in a finally block. The existing behavioral test observes overlap and subsequent signing. It has no assertion on cleanup. The reviewer's revert of the wipe passed all 2,038 native-present tests.
- [x] Exercise the tagged release guard in a temporary metadata tree. With a pending bullet under [Unreleased] and the correct 1.9.0 heading, it exited 0.
- [x] Trace all store borrows. Both signing entry points and both shared-secret entry points pass stored key material to the injected ICryptoProvider. SignDigestAsync calls the static Secp256k1Recoverable.Sign. The consistency check uses the store's internal verification generator.
- [x] Check the PRD wording against the pre-#63 tree, the README measurement, and the four unchecked items in the original plan. All three discrepancies are present.

## Proposed follow-up

- [ ] Pin wiping the actual BBS provider buffer in the cleanup path. Prove that removing the wipe fails the assertion. Keep the existing overlap, exceptional-return and subsequent-signing tests.
- [ ] Extend key-copy isolation to the four injected ICryptoProvider signing and shared-secret paths. Share cleanup with BBS. Bound temporary storage safely even on legacy entries and verify exceptional exits. Preserve the public KeyPair borrowing contract and document which calls stay inside the store's trust boundary.
- [ ] Restore the pre-#63 general NFR-3 wording and retain the specific BLS initialization exception and the existing callback rule.
- [ ] Require an empty [Unreleased] section ahead of the dated release heading. Check both release-ready and pending-entry fixtures. Reconcile the README's 0.42 ms measurement with the PRD and XML docs.
- [ ] Reconcile the old plan and issue checkboxes against evidence for each applicable criterion. Annotate conditional alternatives and the N6 disposition. Attribute the independent review separately from the original implementation work.
- [ ] Evaluate the second independent report when available. Record its commit, controls, six operation/group results, coverage and findings. Keep #62 open until the evidence and any findings are resolved.
- [ ] Verify regressions against the original or reverted code, run both .NET configurations, check cleanup and input handling independently, and update the changelog for changes in behavior.

## Review

The reopening is justified. The review identified missing acceptance evidence and additional coverage, guard and documentation work. The released BBS copy has a wipe. No released BLS key leak was established by this review. The proposed expansion to the injected ICryptoProvider paths requires a new scope decision. The 1.9.1 milestone identifies a tracking target. Publication needs its own approved plan.
