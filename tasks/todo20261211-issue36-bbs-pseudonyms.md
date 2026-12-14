# Issue #36 · BBS per-verifier pseudonyms

- [x] Start from #35 at `1a13421` on a separate branch and worktree. Confirm the owner-approved SHA-256 draft -05 profile and read the FR-5 holder-binding contract.
- [x] Wrap the pinned zkryptium commitment, blind issuance, receipt finalization and presentation operations. Use one nym and optional single hidden hashed holder message. Bound native framing, counts and managed output sizing.
- [x] Add an optional managed provider surface with separate native availability, opaque holder and issuance handles, and verified finalized state. Reuse the holder-binding key lifetime and request patterns and add issuer signing by reference. Expose the issuer contribution to the holder along with the signature.
- [x] Verify published draft -05 SHA-256 proof and pseudonym bytes at the primitive boundary and exercise both profiles through the public provider and store. Pin stable pseudonyms for one finalized credential and context, separation for other contexts and holder secrets, verifier context mismatch, and lifetime behavior.
- [x] Update FR-5, public XML, README, native docs, changelog, API ledger, sample and packaged smoke. Specify the profile differences and ephemeral default custody.
- [x] Obtain independent defensive review and verify builds and tests.
- [x] Rebase PR #137 onto main after #35 landed. CI passed at `753add1` and the
  [review](https://github.com/moisesja/crypto-dotnet/pull/137#pullrequestreview-6320386877)
  requested changes. [Review fixes and current evidence](todo20261213-pr137-review-fixes.md)
  track the next revision. External approval remains pending.

## Original pre-rebase verification (superseded)

The SHA-256 fixtures come from [BBS Per Verifier Linkability draft-05](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-per-verifier-linkability-05.html#section-13.1) as distributed with zkryptium 0.9.0. The production one-nym issuance ABI reproduces the exact `nymSignature003` signature and final scalar. A proof derived by that ABI reproduces the pseudonym from `nymProof004` for the same scalar and context. The zkryptium primitive verifies the unchanged published proof through a private helper. It includes committed messages outside the two narrowed NetCrypto profiles. Both narrowed profiles are exercised end to end through the managed provider and issuer key-store reference.

The independent defensive reviewer checked all declarations, sizes, proof admission, state custody, and issuer routes. The review identified an unnamed native scalar rejection and an uncovered holder-binding disposal boundary. The implementation now maps ordinary invalid issuer scalars to the named argument and checks disposal through the managed flow. The reference store wipes its own issuer-contribution copy for success and failure. The caller controls the wire copy.

Local locked native tests passed all nine cases. The macOS arm64 Release solution built with zero warnings and errors using `-p:NuGetAudit=false` because local audit metadata was unavailable during the preceding branch's verification. The default CI audit configuration remains in force. The native-enabled managed suite passed 2,840 core and 49 external-store tests. Thirteen managed no-native tests passed in a separate output copy. The BBS and API-coverage samples passed. A blind-only native artifact ran baseline and holder-binding operations with the new managed assembly and reported pseudonyms unavailable.

A local macOS arm64 package was restored into an isolated consumer and passed the release smoke program, including both pseudonym profiles. The macOS x64 target linked locally. Linux x64, Linux arm64 and Windows x64 passed locked cross-target compiler checks. Hosted CI owns linking on those targets and runs the platform tests. The local package contained only the host native artifact.
