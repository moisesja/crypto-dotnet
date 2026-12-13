# Address the review of PR #136

Review: <https://github.com/moisesja/crypto-dotnet/pull/136#pullrequestreview-6316703824>.
The existing PR branch, `feat/blind-bbs-holder-binding-issue-35`, was clean at
`5c5d15700302d511af51727eb8882405a4c22b8c`. It targets `main` at `40b1232`.
PR #137 uses the same branch as its base.

## Plan

- [x] Apply the shared nonzero signature-scalar decoder at both holder-binding FFI entry
  points. Cover the signature encoding and verification/proof-generation contracts using
  published inputs, malformed input rejection, and a valid positive control.
- [x] Before signing, derive the BBS public key from the stored private key inside the
  store's normal entry lifetime guard. Compare it to the advertised public key. Fail
  closed with `KeyStoreError.Unavailable` on a mismatch. Keep the fixed-size output
  check and correct the blind request's alias and input-budget diagnostics. Exercise
  identity mismatch and blind-signing capability and request checks through the store.
- [x] Pin the published W3C issuance signature on both production issuance boundaries.
  Vary the holder secret and issuance blind independently. Seek a compatible published
  presentation vector and record its provenance and profile. Cover wrong state at
  presentation and the 4,096-message bound through managed and native entry points.
  Treat the generic draft-05 fixtures as dependency conformance checks.
- [x] Extend the subprocess stderr test to all twelve exports. Automate loading a
  baseline-only native binary in a separate process and verify that ordinary BBS is
  available while holder binding is unavailable. Wire the check into CI.
- [x] Make the optional holder-binding capability discoverable through DI with tests
  for the default and configured provider paths.
- [x] Keep opaque holder state process-local for this PR. Document that a restart makes
  existing credentials unusable with the built-in holder API. Track durable storage
  for both the holder secret and per-issuance blind in a follow-up issue. Link it from
  the README, PRD, and PR description. Inspect the GitHub closing reference for #35.
- [x] Run the locked Rust suite, native stderr check, managed Release build and suites
  with and without the native library, and the baseline-only control. Sweep input
  validation and request an independent defensive review of the changes.
- [x] Record the review lessons and commit the native/provider and store fixes separately.
- [x] Update PR #136 with the verified results and check the effect of its new head on PR #137.
  GitHub tracks the new hosted checks on the PR.

## Review

- Confirmed that the linked review is the only review submission in its PR discussion.
- Confirmed that PR #136 targets `main` and that open PR #137 targets PR #136's branch.
- GitHub search returned no existing holder-state persistence issue in this repository.
- At the reviewed head, all 10 locked Rust tests passed, and the baseline stderr check
  passed. The existing native-enabled Release build passed 2,906 core and 49 external-store
  tests when run with `--no-build`.
- The owner approved the plan. [Issue #141](https://github.com/moisesja/crypto-dotnet/issues/141)
  tracks durable custody of both holder inputs. GitHub confirmed #35 is open and PR #136
  has no closing issue reference after removing the manual link.
- The W3C vector exercises the exported issuance routes. Its published presentation is
  draft-02. The published draft-05 vector exercises the general zkryptium primitive
  with five committed messages and mixed HASH/RAW inputs. The single-holder export
  tests use the published issuance input and check presentations against direct zkryptium
  calls in both directions.
- The source review confirmed both signature-taking exports call the shared reader.
  The tests use published signatures, including a valid control, and malformed scalar
  rejection. They do not construct an issuer-made zero-scalar signature or run exploit
  reproductions. The signature-verification rejection alone does not isolate the decode rule.
- The independent defensive review ran all 13 Rust tests and the twelve-export stderr
  check. It checked the shared signature reader and the key-store snapshot and lock,
  reported a DI ownership issue, and prompted literal message-count limits and
  parameter-named rejection of invalid issuer scalars. DI aliases the default singleton
  and compatible externally supplied instances. Custom type/factory registrations can
  supply the optional holder service explicitly.
- NFR-3 coverage exercises absent, wrong-width, and semantically invalid inputs:
  absent handles and lists, short keys/signatures/commitments and proof framing, out-of-range
  issuer scalars and indices, invalid commitment proofs, and oversized counts. The
  store tests cover stale references, algorithm mismatches, a wrong stored key identity,
  cancellation, and request accounting.
- Final local verification on macOS arm64: 13 locked Rust tests, the twelve-export stderr
  check, and the warnings-as-errors Release build passed. The managed suite passed 2,914
  core and 49 external-store tests with native BBS, and 2,423 core and 49 external-store
  tests without it. The BBS sample, the API coverage check, and nine release-policy tests
  passed.
- The isolated sample loaded a baseline-only binary built from `40b1232`. Ordinary BBS
  completed, the holder capability reported unavailable, and a holder call reported the
  missing-export cause. The Ubuntu CI leg now exercises the same case.
- The native/provider changes are in `be4a46c` and the store identity check and tests
  are in `4d32c81`. Both commits were pushed to PR #136, and its description reflects
  the verified results and the process-local scope.
- PR #137 still has head `d1600c7`. GitHub marks it as conflicting with the updated
  base. A local merge simulation identified conflicts in the changelog, PRD, store,
  and capability tests. This task updated PR #136.
