# PR #104 follow-up for issue #46

[External review](https://github.com/moisesja/crypto-dotnet/pull/104#pullrequestreview-6203840642)

- [x] Confirm the open PR head and check out `review/external-issue-46-landed` at `1420962` in an isolated worktree.
- [x] Approve this implementation plan under AGENTS.md and the `issue-kickoff` skill.
- [x] Classify stored private-key length and value failures as `KeyStoreException(Unavailable)` on request-based signing, BBS signing, and agreement. Keep the original exception as the inner exception. Preserve caller attribution for provider faults naming the agreement peer and retain legacy alias-overload behavior.
- [x] Route provider faults naming signing `data` to `Unavailable`, the same as faults naming BBS messages or headers. Continue wrapping provider-thrown `KeyStoreException` with no outer retry hint. Keep cancellation and disposal behavior intact.
- [x] Add regressions for short stored keys, correctly sized out-of-range stored keys with the default providers on all three operations, and BBS `CryptographicException` from a provider. Give the boundary theory rows readable names. Run the new regressions against the original source to verify the behavior changes, and check that the BBS test rejects the mutation identified in the review.
- [x] Update the changelog, reference-store remarks, README, FR-7b, and NFR-6. Restore the portable `KeyStoreException` invariant. Document `Unavailable` as potentially permanent, and use the outer error and retry hint for policy and the inner exception for diagnosis.
- [x] Track the residual agreement ambiguity from finding 6 separately. A provider's unqualified `CryptographicException` during agreement currently maps to `ArgumentException(request)` even when the provider rejected its own stored key. Record that distinction in FR-7b and link the follow-up to #46.
- [x] Run the Release build with warnings as errors and the full native-present and native-absent test suites. Request an independent defensive review of the error boundary and run the relevant NFR-3 input checks. Record exact results and any gaps.
- Publish the commit to the existing PR #104 head. See [PR checks](https://github.com/moisesja/crypto-dotnet/pull/104/checks) and [issue #46](https://github.com/moisesja/crypto-dotnet/issues/46) for hosted verification and the classification decision.

## Review

- On the pre-fix source at `1420962`, the focused run had six intended failures and 84 passes.
  Four signing/BBS length cases, one agreement length case, and the signing `data` row got
  `ArgumentException` where the updated contract requires `KeyStoreException`. The stock-provider
  scalar tests pin the existing `Unavailable` behavior for correctly sized invalid values.
- In an isolated copy of the fix, setting `callerSuppliedKeyMaterial: true` for BBS failed both the
  injected `CryptographicException` row and the real out-of-range BBS key test. The other 19 selected
  rows passed.
- The macOS arm64 Release build passed with warnings as errors. CI-equivalent filters passed
  2,095 library + 21 external-store tests with native BBS and 1,680 library + 21 external-store
  tests in BBS-absent mode. The no-native run includes the BBS unavailability tests and excludes
  the BBS boundary theories, which require the real capability gate. The native library used for
  local tests came from the workspace with identical tracked native source.
- The NFR-3 checks covered absent requests and BBS lists, oversized and malformed request shapes,
  and valid-length off-curve or low-order peer keys. The provider tests cover all six portable
  error codes, caller peer attribution, and the diagnostic exception identity.
- An independent defensive review passed 220 focused Release tests and inspected the argument and
  exception boundary, key-copy cleanup, output checks, and legacy alias paths. Its suggestion to
  cover provider-thrown `OutcomeUnknown` was added and verified in both final suites.
- All eleven samples, the BBS-absent sample, and the public API coverage check passed.
- [#110](https://github.com/moisesja/crypto-dotnet/issues/110) tracks the broader agreement
  `CryptographicException` ambiguity from finding 6.
