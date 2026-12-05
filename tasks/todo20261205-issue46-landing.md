# Issue #46 — land the #104 follow-up on `main`

The fix for the external review's findings (`81fa1f4`) was pushed to PR #104's head branch. #104's
base is `review/external-issue-46-base`, so it could not reach `main`. The owner asked for a pull
request against `main`, merged once open, and the leftovers cleaned up.

Scope decisions:

- Cherry-pick `81fa1f4` unchanged, then apply only what the re-review asked for. No routing code
  changes; `src/` differs from `81fa1f4` in two XML documentation comments.
- Merging the two routing parameters is left for #110, which reshapes that code.
- The `review/external-issue-46-*` branches stay, as they did for #101, #102 and #103.

- [x] Branch `fix/stored-key-classification-issue-46` from `main` (`7d8a0ba`) in its own worktree;
      cherry-pick `81fa1f4`.
- [x] Changelog: one `### Changed` section under `[Unreleased]`; label the entry a breaking change
      and name the 1.9.1 contract it replaces.
- [x] `OutOfRangeStoredBbsKey_IsUnavailable`: stop asserting the inner `CryptographicException`
      that #47 will change.
- [x] Restore the `RetryAfter` caution and "A read operation is always safe to retry".
- [x] Add all-zero rows to the three out-of-range stored-key tests and an `ObjectDisposed` row to
      the provider-failure theories.
- [x] `tasks/lessons.md` L39; check the last box of `tasks/todo20261203-issue46.md`; commit the
      two review plan files for #104.
- [x] Release build with warnings as errors; native-absent and native-present suites.
- [x] Show the new rows fail when the behavior they pin is broken.
- [ ] Open the pull request against `main`, wait for the hosted checks, merge, close #104.

## Acceptance evidence for #46

| "Done when" | Evidence |
|---|---|
| A fault naming `privateKey` is `Unavailable` on all three paths; call sites pass what they forward | `ProviderFailure.PrivateKey` rows in the three theories; wrong-length and out-of-range stored-key tests with the default providers; `AProviderFaultNamingThePeerPublicKey_IsReportedAgainstTheRequest` for the one input that still re-blames |
| A provider `KeyStoreException` is re-surfaced as `Unavailable` with the original inside | Six error-code rows in each theory, asserting identity of the inner exception and a null outer `RetryAfter` |
| Regression tests on all three operations, proven by revert | 19 rows fail against `5fc42a3`; 6 more fail against `1420962`; mutations below |
| Remarks and FR-7b state the rule as implemented | `KeyStoreException.cs`, `CapableInMemoryKeyStore.cs` remarks, FR-7b rule 10, the reference-store paragraph, NFR-6 |

## Review

- macOS arm64, Release, warnings as errors: 0 warnings, 0 errors in both modes.
- `--filter "Category!=NativeFFI"` with no native library present: 1,686 + 21 passed.
- `--filter "Category!=BbsAbsent"` with the native library from the workspace (`native/` identical
  to `main`): 2,120 + 21 passed. That is the 2,110 of the plain merge plus ten new rows.
- New rows are genuine. With the edit applied to `CapableInMemoryKeyStore.cs` and the whole suite run:
  - `ObjectDisposedException` arm without its filter: 3 rows fail (0 before this branch).
  - Store's length check re-blamed on the request: 20 rows fail, including all 12 signing and
    agreement out-of-range rows.
  - `callerSuppliedKeyMaterial: true` on BBS signing: 3 rows fail, including both out-of-range BBS
    rows, without the inner-type assertion.
- Adversarial pass: not re-run for this branch. The routing code is byte-identical to `81fa1f4`,
  which had the author's independent defensive review and two external review passes with a
  probe and 34 mutations. This branch adds documentation comments and tests only.
- Input-validation sweep: not re-run; no public surface was added or changed here.
- Not run locally: Windows, Linux, the samples. Hosted checks cover the first two.
