# Address the second review of PR #136

[Review of `dd965cc`](https://github.com/moisesja/crypto-dotnet/pull/136#pullrequestreview-6316919550).
The existing PR branch was clean at `dd965cc680301bef22754eceafbb1634390a70a6`.
PR #136 targets `main`. PR #137 uses PR #136 as its base.

## Plan

- [x] Add a regression through `bbs_holder_binding_verify_signature` that distinguishes
  decode rejection from a later verification failure. Add a test-only observation at the
  backend handoff. Assert that the published valid signature reaches verification and
  that the ordinary malformed zero-scalar encoding returns `-1` without reaching it.
  Exercise the assertion against a temporary decoder-bypass change using the same
  malformed fixture so rejection later in the backend cannot make the test pass.
  Keep the observation out of the release binary and use the published valid control.
- [x] Resolve `IBbsHolderBindingProvider` from the final `IBbsCryptoProvider` in the
  current DI scope. A compatible non-disposable provider can be returned directly.
  A non-owning adapter preserves the configured provider and its disposal ownership
  when literal aliasing would cause a second disposal. For a provider that offers plain
  BBS only, holder capability reports unavailable and inherited BBS operations still
  use that provider. Preserve an explicitly registered holder service.
- [x] Test the default registration, overrides before and after `AddNetCrypto()`,
  `AddSingleton` and `Replace`, the configured proof limit, and disposal of caller-
  and container-owned providers. Update README, XML docs, and FR-9 for the DI contract.
- [x] Move the issuer key-identity check behind the built-in BBS provider. Keep the
  check and signing in the same guarded store snapshot. Add per-file provenance for
  the W3C fixture at the pinned revision, including the holder-secret source.
- [x] Update the review lessons, distinguishing an observable conformance boundary
  from a boolean that could come from a later check. Request an independent defensive
  review and run the locked native suite, twelve-export diagnostic, warnings-as-errors
  Release build, managed suites with and without native BBS, and baseline-only control.
- [x] Commit the regression, DI change, and issuer-check refactor separately with
  descriptive subjects and bodies. Use the existing PR #136 branch and preserve
  published history. The PR description records hosted verification for the new head.
- [x] Review the effect on stacked PR #137. The approved scope covers PR #136.

## Review

- Confirmed GitHub still reports PR #136 open at `dd965cc` and PR #137 open
  and conflicting at `d1600c7`.
- At the reviewed head, all 13 locked Rust tests and the twelve-export diagnostic
  passed on macOS arm64.
- The proposed receipt test asserts the decode boundary with ordinary malformed data.
  The reviewer's issuer-made case has already been independently confirmed in the
  linked review.
- The owner approved the PR #136 fixes. PR #137 was outside the approved work.
- The verifier test passed on the fixed source. In an isolated copy with only the
  verify-side scalar reader bypassed, the malformed fixture still returned `-1`.
  The new assertion failed because the backend verifier was reached. The valid
  published signature reached the same observation point and verified successfully.
- The W3C fields match their pinned sources, including the ordered 23 issuer
  messages and the holder secret. A rebuilt release dylib matches the prior
  release binary byte for byte on macOS arm64.
- Both new late-registration tests failed at provider identity against the prior
  managed assembly. The fixed assembly passed both cases and tests for explicit overrides,
  plain providers, caller-owned disposable providers, and a container-owned async
  disposable provider resolved in scope.
- Independent defensive review checked the backend handoff, DI scope and lifetime,
  and issuer key snapshot. The reviewer passed 13 Rust tests, the twelve-export
  stderr check, and 29 focused managed tests. The issuer matcher checks both ABI
  widths and uses the same guarded key snapshot as signing.
- Local verification on macOS arm64 passed the warnings-as-errors Release build,
  13 locked Rust tests, the full stderr check, 2,919 core and 49 external-store
  tests with BBS, and 2,428 core and 49 external-store tests without it. The DI and
  BBS samples, baseline-only subprocess, API coverage, and 9 release-policy tests
  passed.
- Native regression `c6e7390` and DI change `60192bb` are followed by the provider
  refactor and this verification record.
- PR #137 remains open at `d1600c7` with conflicts against its PR #136 base.
