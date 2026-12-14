# PR #137 review fixes for issue #36

[Review 6320386877](https://github.com/moisesja/crypto-dotnet/pull/137#pullrequestreview-6320386877)
covers `753add1` on `feat/bbs-per-verifier-pseudonyms-issue-36`. Work in that
existing PR worktree. Keep draft-05 SHA-256, both supported profiles, the public
API, and the #35 signing contract. FR-5, FR-17, FR-20, NFR-3 and NFR-6 govern
the changes. No merge, issue closure, or release. GitHub lists #36 as a closing
reference despite the description's “Refs #36”. Retain the link for a future
approved merge, subject to external review and required checks.

## Plan

- [x] Confirm the reviewed revision, issue scope, PR branch and closing reference.
- [x] Obtain plan approval before implementation.
- [x] **1, 2, 4** Extend the quiet-stderr suite to all 18 exports and both
  pseudonym profiles. Exercise capacity errors with fully allocated backing
  buffers and reduced advertised capacity. Assert failure and unchanged output.
  Add native contract cases for commitment shape and validity, context bounds,
  zero finalized nym, disclosure counts and issuer limits. Consolidate duplicate
  count checks only if the shared check enforces the same bound before use.
  Follow #35's test-only verifier observation to distinguish decoder rejection
  in finalize from a later verification failure, with a valid control.
- [x] **2, 10** Split the long managed theory into named properties. Cover the
  signing and receipt entropy lengths, receipt signature and verification nym
  widths, context endpoints, configured disclosure and total proof limits, and
  invalid commitments. Assert named exceptions or null at the public boundary.
  Verify store validation before dispatch, exact input limit including entropy,
  one byte over, and cleanup of the owned copy on success and failure.
- [x] **3** Reproduce nymSignature003 via public SignPseudonym from the vendored
  fixture. Cross-check holder-binding issuance and presentation against the
  direct zkryptium primitive in both directions, comparing pseudonyms for
  identical nym and context. Identify nymProof004 as primitive-only in FR-5.
- [x] **5, 9** Exercise direct issuer signing in the sample alongside the store.
  Keep the baseline compatibility check and add a Linux blind-only run pinned
  to 61b5e8f797ab3d71e1b5e707cae344317b72a62a. Verify #35 remains usable.
  Assert unavailability for all seven provider methods and Unsupported from
  the store when pseudonym exports are missing, including the no-library run.
- [x] **6, 7** Align nym signing with #35 on -2 for invalid commitment and -3
  for invalid issuer scalar. Use -4 for invalid entropy. Change the managed
  mapping and tests together. Document success, generic failure and specific
  statuses in native docs, crate header and FR-5. Correct provider limit and
  store failure descriptions for pseudonyms while preserving #35 diagnostics.
- [x] **8** Update the task history, lessons, contract docs and changelog.
  Preserve dated results and distinguish superseded counts from new results.
  Record independent defensive verification separately from any outstanding
  review gates. Do not claim an exploit pass from contract testing.
- [x] Commit on the PR branch and push the reviewed fixes without force.
  Verify remote head and CI. Keep external approval separate from local checks.

## Acceptance evidence

- [x] Demonstrate intended regression failures against the prior behavior or
  with isolated test controls, then rerun with the fix. Use safe buffers for
  all FFI tests. Record which assertions distinguish the failure paths.
- [x] Run locked Rust tests and Release build, quiet-stderr diagnostic, Release
  solution build with warnings as errors, full native and no-native managed
  suites, both older-library modes, BBS sample, API coverage and CI policy tests.
  Isolate native payloads to prevent stale runtime copies overriding each build.
- [x] Have an independent reviewer check the changed contracts and run focused
  functional tests. Record commands and outcomes, hosted checks and limitations.

## Review

### Regression evidence

The extended stderr check on the prior release build expected -3 for the issuer
key and got -4. With the new library and old managed mapping and diagnostics,
four of the 27 pseudonym cases failed. The failures identified the swapped
issuer arguments, blind signing label and holder-binding limit label. After the
managed changes the same cases passed.

In a scratch crate I moved only the test observation points ahead of the two
validation checks. The two affected tests failed specifically on zero-scalar
admission and mismatched disclosure count. With the observation points directly
before backend calls, the negative cases stop earlier and valid controls reach
the backend. The shared disclosure count check runs before allocation, so the
second issuer-count check was redundant. The managed width cases include an
unreadable message element to distinguish early rejection from later failure.

### Local results on macOS arm64

- `cargo build --release --locked`, `cargo test --release --locked` (17 passed),
  and `python3 tests/test_quiet_errors.py` (18 exports, empty stderr).
- `dotnet build NetCrypto.sln -c Release --no-restore -warnaserror` passed with
  a single MSBuild worker, zero warnings and zero errors.
- `dotnet test` with `Category!=BbsAbsent` passed 2,946 core and 49 external-store
  cases. With `Category!=NativeFFI` and no native library, 2,430 core and 49
  external-store cases passed. Each isolated directory contained only its intended
  payload. An initial source-based AES test could not locate the checkout from
  scratch. Linking the solution and source tree there fixed the test setup.
- Both unavailability tests passed with the pinned #35 library. The BBS sample
  passed with the current, absent, baseline-only and blind-only libraries.
  ApiCoverageCheck passed, as did all nine release-policy tests.

### Independent review and outstanding gates

An independent agent ran the focused pseudonym and holder-binding tests,
native suite, stderr diagnostic, both unavailability modes and all four sample
modes. The reviewer confirmed the decoder observations, two-way interoperability,
fixed-width validation order, error mapping, store accounting and cleanup.
I adopted the reviewer's recommendation to compare the entropy snapshot with the
caller contribution before checking that it was cleared on both return paths.

The independent review covered functional contracts. Session safety constraints
precluded writing or executing exploits, so the repository's exploit-based
adversarial gate remains open. The prior review covers `753add1` only. External
approval for the new revision is pending. See [PR #137 checks](https://github.com/moisesja/crypto-dotnet/pull/137/checks)
for the current hosted results.

## Follow-up to the [re-review of 3ab4d38](https://github.com/moisesja/crypto-dotnet/pull/137#pullrequestreview-6321312041)

The re-review confirmed the ten original findings. Continue the approved
validation, compatibility and evidence work on the same branch. No production
changes are expected.

- [x] Exercise absent, wrong-width and semantically invalid inputs across the
  pseudonym operations. Pin the three key widths, disclosure cardinality and
  store profile error through the public methods.
- [x] Replace the helper-only issuer limit check with export-level observations
  at 4,096 and 4,097 messages, accounting for the optional holder message.
- [x] Require holder binding in the pinned CI test process and its absence in
  the no-library process. Check the distinction with a negative control.
- [x] Run the native and managed suites, independent contract review and CI.
  Record the outside review and its scope, explain the previous changes in a
  follow-up commit without rewriting history, and refresh the PR description.

### Follow-up review

The public checks cover empty, short and long issuer keys on signing, receipt
and verification. A null message element distinguishes each early width error
from a later encoding failure. Both profiles accept the matching disclosure
and reject missing, surplus or incorrect messages. The store reports exactly
`ArgumentException("request")` for an unknown profile. Additional cases cover
null lists and requests, foreign and disposed handles, and invalid indices.
Secret and entropy generation take no caller inputs.

On macOS arm64, the warnings-as-errors Release build, 17 locked Release Rust
tests, 18-export quiet-stderr diagnostic, BBS sample in all four modes, API
coverage and nine release-policy tests passed. The verifier export admitted
proof buffers representing 4,096 issuer messages and stopped 4,097 before
backend verification in each profile. The synthetic proof bytes are invalid
in both cases. The observation tests admission, independently of proof validity.

The full managed runs passed 2,955 core and 49 external-store cases with the
current library, and 2,430 core and 49 external-store cases without it.
The two availability tests passed with the pinned library and the blind-only
expectation. With that expectation but no library, the holder-binding assertion
failed as intended. An independent reviewer repeated the 17 native tests,
40 focused managed cases, stderr check, both availability modes and the
negative control. No contract discrepancies remained.

The [outside re-review](https://github.com/moisesja/crypto-dotnet/pull/137#pullrequestreview-6321312041)
reports about 12,000 calls across both profiles and six native exports on
`3ab4d38`, with no unexpected acceptance, panic or stderr. I accept that
evidence for the unchanged native implementation. It does not establish
coverage of the full managed delegation checklist, so I am leaving the overall
adversarial gate open. This follow-up changes tests, CI and records only.
External approval of the final revision remains separate from that evidence.
