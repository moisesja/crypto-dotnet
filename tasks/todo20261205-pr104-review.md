# PR #104 review — external review of the #46 change (`5fc42a3..1420962`)

Read-and-report task: no approval gate (AGENTS.md, Task Management 2; lessons L8).

PR #104 is a review vehicle: its base is the commit before the #99 merge and its head is the
merge commit. The change is already on `main`; the three reviewed source/test files are unchanged
between `1420962` and `origin/main` (`7d8a0ba`).

- [x] Read the PR description, the diff, issue #46, PR #99 and its internal review.
- [x] Read `RouteToProvider`, `WithProviderKey` and the three call sites at the head; list every
      exception each catch arm can see and where it originates (store guard vs provider).
- [x] Check out `1420962` in a scratch worktree; Release build with warnings as errors; run the
      boundary tests and the full suite.
- [x] Revert `src/` to `5fc42a3` under the new tests; confirm the claimed 19 failures and where.
- [x] Probe what the tests do not bind: other provider-thrown types and `ParamName`s per
      operation, `ArgumentException` subclasses, `OperationCanceledException` variants, the
      `callerSuppliedKeyMaterial` arm, a `KeyStoreException` carrying `OutcomeUnknown`/`Unsupported`,
      and the default provider with right-length but out-of-range stored keys.
- [x] Mutate the fix (17 variants) and see which tests notice.
- [x] Check each "Done when" item of #46 against evidence, per operation.
- [x] Check FR-7b, the `KeyStoreException` remarks, README rule 10 and the changelog against the
      behavior observed.
- [x] Post the review on PR #104.

## Review

Posted as a comment review on PR #104 at 2026-12-05T15:13Z, against head `1420962` (PR open):
https://github.com/moisesja/crypto-dotnet/pull/104#pullrequestreview-6203840642

- **Verdict:** keep the landed code; do not close #46 on it.
- **Verified (macOS arm64, native library from `main`, `native/` identical at the head):**
  warnings-as-errors Release build; 2,081 + 21 locally with the CI filter; hosted push run for
  `1420962` reports 2,081 + 21 on three OSes and 1,670 + 21 on no-native. With the two `src/` files
  at `5fc42a3` under the head's tests, 19 rows fail (6 signing, 6 agreement, 7 BBS), as claimed.
- **Mutations:** 15 of 17 killed. Survivors: any pre-provider `ArgumentException` blamed on the
  request (unreachable after `RequireKeyMatchesAlgorithm`), and `callerSuppliedKeyMaterial: true`
  on the BBS call site (passes all 2,102 tests).
- **Findings:**
  1. A stored key the store cannot use is classified by which layer notices it. One byte short:
     `ArgumentException(request)` before and after — #46's defect 1, kept for the #62 wording, so
     criterion 1 is unmet as written and no decision is recorded on the issue. Right length but
     all-zero or all-`0xFF` with `DefaultCryptoProvider` (P-256, P-384, P-521, secp256k1,
     BLS12-381; sign and agreement): `ArgumentException(request)` at `5fc42a3`,
     `KeyStoreException(Unavailable)` at the head. No test pins it; `Unavailable` is documented
     as retryable.
  2. Provider `AccessDenied`, `Unsupported`, `IdempotencyConflict` and `Throttled` now surface as
     retryable `Unavailable` with no `RetryAfter`; FR-7b advertises the inner code without saying
     it is diagnostic only.
  3. `SignAsync` re-blames a provider fault naming `data`; `SignBbsAsync` treats `messages` as a
     backend failure for a reason that applies equally to `data`. The stock provider never names
     `data`.
  4. Changelog omits the old exception type, the effect on the stock provider and the dropped
     `RetryAfter`; `KeyStoreException` remarks lost "No backend exception type escapes…";
     README rule 10 mixes a description of the reference store into the adapter contract.
  5. No test pins a provider `CryptographicException` on the BBS path (the surviving mutation).
  6. Pre-existing: every provider `CryptographicException` during key agreement is reported as
     the caller's key material being invalid, including one about the stored key. Untracked.
  7. Empty commit body; stale test names; theory rows identified only by lambda index.
- **Process notes recorded in the review:** #99 merged 9 minutes after opening on an internal
  review; its PR checks finished before #93 and #98 landed, so the merged tree was first tested by
  the push run; the plan's last box is unchecked on `main`.
- **Not run:** Windows and Linux locally (hosted logs only), the no-native leg locally, the
  samples. No independent adversarial subagent was used. The already-cancelled-token behavior seen
  in the probe is #48 and was not reviewed.
- **Not done:** nothing in the repository was changed and no issue was opened or edited. The
  scratch worktree was removed. This file is uncommitted.
