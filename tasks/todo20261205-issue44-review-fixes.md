# Issue #44 follow-up for the PR #103 review

The [linked review](https://github.com/moisesja/crypto-dotnet/pull/103#pullrequestreview-6203410790)
covers an existing merge on `main`. Use `fix/bbs-draft10-review-issue-44`, based on
`61723a5`, for the follow-up. The acceptance criteria live under FR-5 in `netcrypto-prd.md`.

## Plan

- [x] Read the review and issue #44, locate the existing fixture consumers, and create the branch.
- [x] Obtain plan approval before editing the tests or documentation.
- [x] Pin all nine additional BLS12-381-SHA-256 vectors in
  [draft-10 Appendix D.2](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-bbs-signatures-10#appendix-D.2).
  Assert byte-for-byte signing and successful verification for the no-header signature,
  `false` for each of the six published signature negatives, and successful verification
  for the no-header and no-presentation-header proofs. Exercise omitted and explicit empty
  header inputs where the public API permits both. Reuse the published shared inputs where
  they match and compare every new fixture and input against the IETF text independently.
- [x] Preserve public API coverage of §8.4.4 and §8.4.5. Keep the overlapping signing and
  verification assertions in the draft-vector tests, and retain the cross-implementation
  tests' distinct proof and negative coverage. Tie their two shared signatures together in
  the C# suite and keep the Node tool compatible with the shared fixture file.
- [x] Assert the fixture ciphersuite, exact section inventories and signature counts. Bind
  each proof's message count to its encoded length and validate disclosed-index bounds.
  Pin rejection of malformed point encodings alongside the existing scalar alterations.
- [x] Update the README conformance and BBS shapes tables, FR-5 and the PRD vector table,
  the original issue plan's fixture inventory, and the Unreleased changelog.
- [x] Run the locked native build, warnings-as-errors Release build, native-present and
  no-native suites, and the Node cross-check. In a disposable copy, demonstrate that the
  new assertions catch the targeted fixture and test regressions. Have an independent
  reviewer check the follow-up and run the fixture assertions. Record results here.
- [x] Commit only the follow-up changes and open a PR against `main` referencing #44 and
  the linked review. Verify hosted results on the PR's test commit.
- [ ] Keep #44 open until the follow-up has a review independent of the implementation
  session and its hosted verification is complete.

## Review

- The changes cover tests and documentation. The two original shared signatures stay pinned
  to the IETF bytes in the draft-vector tests. The cross-implementation suite compares its
  key pair, ordered messages, header and signature against those fixtures and still exercises
  extra-message, altered-header and proof cases.
- Independently compared 55 data points across the nine Appendix D.2 fixtures with IETF
  Datatracker HTML, including ordered messages, keys, headers, signatures, proofs,
  disclosed indices and the source signatures used to derive the proofs.
- Fixture mutations exercised the asserted suite, section inventories, signature counts,
  proof lengths and index bounds, published positive bytes, empty presentation-header
  cases, and the shared signature and message ordering across the two fixture files.
  Two mutations of rejection inputs initially stayed green. The four message-list cases
  now declare their published inputs and source signatures directly in the tests. The
  wrong-key case imports the published alternate public key before verification.
- In a disposable source copy, restoring the original signing inputs caused all six
  Appendix D.2 negative cases to fail at their rejection assertions. Leaving the point's
  compression flag set caused all eight point-encoding assertions to fail.
- Independently rechecked the six revised cases against the IETF text. A same-length all-zero
  alternate key failed at public-key import. All six cases passed with the published
  rejection inputs.
- The locked native Release build and all three Rust unit tests passed. The .NET Release build
  passed with warnings as errors. On macOS arm64, 122 focused tests passed. The native-present
  suite passed 2,096 library tests and 21 external-store tests. The no-native run passed
  1,668 library tests from a copy with the native library removed, plus 21 external-store
  tests with the no-native filter.
- `npm ci --ignore-scripts --offline`, `npm test`, the release metadata test and
  `git diff --check` passed.
- [PR #109](https://github.com/moisesja/crypto-dotnet/pull/109) targets `main`. The hosted
  [build and test jobs](https://github.com/moisesja/crypto-dotnet/actions/runs/47531529512)
  passed on the native macOS, Ubuntu and Windows legs and the no-native leg for test commit
  `7576043`. Both reported Rust audit checks passed. Issue #44 is open for a follow-up review.
