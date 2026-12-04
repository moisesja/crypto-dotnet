# Issue #38 external review follow-up

This branch starts at GitHub main `db855c4` and responds to the
[external review](https://github.com/moisesja/crypto-dotnet/pull/101)
of the landed #38 disposal fix. The milestone plan already covers review
follow-up on this issue. The review-only PR remains the external record.

## Plan

- [x] Create an isolated named branch from verified main and read the findings.
- [x] Check the four current production acquisition paths and pinned backend
  source. Describe the known backend-owned buffer limitation in FR-18, the
  changelog, and the original verification record.
- [x] Use the existing compiled-code inventory to cover direct backend
  private-key acquisitions across the production assembly. Include recoverable
  signing and fail explicitly when a new path escapes the cleanup check.
- [x] Establish what is measured by the known fixture and what is asserted
  by instruction inspection. Exercise removal of recoverable disposal and an
  added uncovered acquisition in a scratch copy. Run focused and full
  applicable verification.
- [x] Draft a separate backend cleanup-tracking issue for the maintainer.
- [x] Prepare the linked follow-up PR against main for external review.

## Review

- During verification, Debug emitted a different conditional form for the
  same cleanup guard. The revised scope check follows both of the compiler's
  null-guard forms and preserves typed coverage for hashing and result
  construction inside the protected region.

- Inspected NBitcoin.Secp256k1 4.0.0 at package commit `edc94b6`. Both
  signing paths reach the same RFC6979 implementation. The backend owns the
  uncleared managed hash buffers that retain two complete private-key copies
  after every successful ordinary or recoverable signing operation. FR-18,
  the changelog, and the original issue plan distinguish these buffers from
  the scalar in the temporary key object.
  [Ordinary signing](https://github.com/MetacoSA/NBitcoin/blob/edc94b6360ff736f7e0b92d23f18fcae9924c09d/NBitcoin/Secp256k1/ECPrivKey.cs),
  [recoverable signing](https://github.com/MetacoSA/NBitcoin/blob/edc94b6360ff736f7e0b92d23f18fcae9924c09d/NBitcoin/Secp256k1/Recovery/ECPrivKey.cs),
  [hash ownership](https://github.com/MetacoSA/NBitcoin/blob/edc94b6360ff736f7e0b92d23f18fcae9924c09d/NBitcoin/Secp256k1/HMACSHA256.cs).
- The inventory finds generation, restoration, ordinary signing, and
  recoverable signing. It recognizes constructors, backend calls returning
  a private key, and backend calls with an out private key. The test pairs
  one direct acquisition per method with its key local or using alias and
  finally handler. If a method adds a second acquisition, the diagnostic
  calls for expanding the coverage for that method.
- The separate fixture observes the owned scalar becoming zero after
  disposal. The assembly test checks the emitted cleanup instructions and
  scope. The remaining backend-owned hash buffers need separate cleanup
  evidence. Backend buffer cleanup is tracked in [#107](https://github.com/moisesja/crypto-dotnet/issues/107).
- All eight isolated Release controls failed at the intended assertions.
  These remove cleanup from each of the four paths, add an uncovered
  direct acquisition, dispose a clone, move hashing before the protected
  scope, and add an unreachable cleanup condition.
- The focused Debug filter passed 22 tests. Run the same filter in Release
  by changing the build configuration in the command below.

  ```bash
  dotnet test tests/NetCrypto.Tests/NetCrypto.Tests.csproj --configuration Debug -warnaserror \
    --filter 'FullyQualifiedName~ZeroizationTests.Secp256k1|FullyQualifiedName~RandomSourceWiringTests|FullyQualifiedName~Secp256k1RecoverableTests'
  ```

- The independent review ran 167 focused tests in each of Debug and Release
  from a separate clone with warnings as errors. It checked the compiler's
  disposal guards and typed scope operations. The reviewed test files
  match the hashes in the submitted patch.

  ```bash
  dotnet test tests/NetCrypto.Tests/NetCrypto.Tests.csproj --configuration Release -warnaserror \
    --filter 'FullyQualifiedName~ZeroizationTests|FullyQualifiedName~RandomSourceWiringTests|FullyQualifiedName~Secp256k1RecoverableTests|FullyQualifiedName~DefaultKeyGeneratorTests|FullyQualifiedName~DefaultCryptoProviderTests'
  ```

- The macOS ARM64 Release builds succeeded with zero warnings. The full
  native-absent solution filter passed 1,668 managed and 21 external-store
  tests. The native-present filter passed 2,082 managed and 21 external-store
  tests. The absent BBS sample, API coverage, and release metadata test passed.
- An initial native-present rerun reported an allocation assertion failure in
  the existing `RandomSourceTests.GetBytes_AllocatesTheArrayItReturnsAndNothingElse`
  test. Both cases passed in isolation, and the full serial native-present
  rerun passed. The follow-up changes only the disposal tests and documentation.

## Re-review at 449ad16

- [x] Confirm the re-review concerns and the exact affected versions cited.
- [x] Assert that the assembly inventory includes all four known acquisition
  sites and check calls between acquisition and the cleanup scope.
- [x] Record the complete-key cleanup gap in both signing paths and add an
  unchecked FR-18 criterion for backend buffer cleanup.
- [x] Link the published tracking issue from FR-18, its unchecked criterion,
  and the changelog. Prepare the same link for the pull request evidence.
- [x] Verify the inventory and scope assertions with isolated controls in
  Release and Debug and rerun the applicable tests.

[External re-review](https://github.com/moisesja/crypto-dotnet/pull/101#pullrequestreview-6190931087)

- The scanner must find generation, restoration, ordinary signing, and
  recoverable signing by name. Every discovered method is then checked, so
  the assertion also preserves coverage for new methods. The cleanup test
  now rejects direct or indirect method calls between acquisition and the
  start of the protected region.
- All eleven controls failed at their intended assertions in Release.
  The three re-review controls also failed in Debug. These restrict the
  inventory to the recoverable path or place an argument check after
  acquiring a key in one of the two signing paths. The intact focused
  suite passed 22 tests in each configuration.
- Independent rereview passed 167 tests in both configurations with
  warnings as errors using the focused related filter above. The staged
  cleanup test matches the rereview's source hash.
- The current release pin is 4.0.0. The external review also reported the
  same retention with 4.0.1 and 4.0.5. The release notes and FR-18 refer to
  successful ordinary and recoverable operations. Backend buffer cleanup
  remains an unchecked criterion and is tracked in [#107](https://github.com/moisesja/crypto-dotnet/issues/107).
- Final macOS ARM64 Release builds completed with warnings as errors. The
  native-present run passed 2,082 managed and 21 external-store tests.
  The native-absent run passed 1,668 managed and 21 external-store tests.
  The public API coverage check and release metadata test passed.
