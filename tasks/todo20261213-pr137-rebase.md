# Rebase PR #137 onto main

- [x] Verify GitHub's base, the old PR head, the landed PR #136 commit, and the clean PR worktree.
- [x] Fetch main and replay only the pseudonym feature commit above its original holder-binding base.
- [x] Resolve conflicts while preserving the landed holder-binding changes and the pseudonym feature.
- [x] Review the rebased diff and run the native, managed, and sample verification. Independently review any security-relevant conflict resolution.
- [x] Confirm the remote lease expectation and prepare current verification evidence.
  The PR description and check rollup record the pushed head and hosted results.

## Review

Before rebasing, GitHub reported PR #137 open against main at `61b5e8f`, with
a conflicting head `d1600c7`. The old feature commit is directly above the
original holder-binding commit `5c5d157`.

The replay resolved overlaps in the changelog, PRD, reference store, and
capability test. Both blind issuance routes now use main's advertised-issuer
check under the same guarded key read, while pseudonym signing retains its
profile and entropy accounting. Both pseudonym readers use main's shared
signature decoder. The added tests cover a mismatched advertised key and
ordinary malformed signature rejection.

Local macOS arm64 verification passed 15 locked Rust tests, the baseline and
holder-binding stderr diagnostic, and the warnings-as-errors Release build.
The native-enabled suite passed 2,924 core and 49 external-store tests in an
isolated output with the new dylib. The no-native suite passed 2,428 core and
49 external-store tests. Both pseudonym profiles passed the BBS sample.
The baseline-only and blind-only compatibility checks, API coverage, and
nine release-policy tests also passed.

A previously built copy under `runtimes/osx-arm64/native/` initially took
precedence over the fresh local dylib. The final managed and sample runs used
isolated outputs with every native library set to the intended build.

An independent defensive review checked the conflict resolutions, including
request accounting, entropy cleanup, signature decoding, and the store's
guarded key snapshot. It passed 65 focused managed tests, the Rust suite,
and the existing stderr diagnostic. The malformed finalization fixture also
fails backend verification, so its rejection test does not by itself isolate
the decoder guard.
