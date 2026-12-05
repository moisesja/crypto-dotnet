# PR #104 re-review — follow-up commit `81fa1f4` for issue #46

Read-and-report task: no approval gate (AGENTS.md, Task Management 2; lessons L8).

The first pass is recorded in `tasks/todo20261205-pr104-review.md`. It left six findings and five
requests. This pass checks `1420962..81fa1f4` against each of them and against its own claims.

- [x] Read the new commit, its message, the fix plan file, the #46 comment and #110.
- [x] Check out `81fa1f4` in a scratch worktree; Release build with warnings as errors; suite
      with the native-present CI filter; hosted checks for this head.
- [x] Put `src/` back to `1420962` under the new tests; confirm the claimed six failures.
- [x] Re-run the first review's probe at the new head (stored-key length and value cases through
      all three operations with the default providers; provider-thrown types).
- [x] Mutate the new routing (17 variants, whole suite), including the BBS
      `callerSuppliedKeyMaterial` mutation that survived last time.
- [x] Findings 1–6 and requests 1–5: resolved, partly resolved, or not.
- [x] Changelog, `KeyStoreError`/`KeyStoreException` remarks, README, FR-7b and NFR-6 against the
      behavior observed; search for statements the change left stale.
- [x] How does this commit reach `main`? Base branch of the PR, merge against current `main`.
- [x] Post the review on PR #104.

## Review

Posted as a comment review on PR #104 at 2026-12-05T16:27Z, against head `81fa1f4` (PR open):
https://github.com/moisesja/crypto-dotnet/pull/104#pullrequestreview-6204367455

- **Verdict:** the code is right and all six first-review findings are resolved. #46 cannot close
  on it yet because `81fa1f4` is not on `main` and #104 cannot put it there.
- **Verified (macOS arm64, native library from `main`, `native/` identical):** warnings-as-errors
  Release build; 2,095 + 21 locally; hosted legs for this head report 2,095 + 21 on three OSes and
  1,680 + 21 on no-native. With `src/` at `1420962` under the new tests, six rows fail as claimed.
  The probe now reports `KeyStoreException(Unavailable)` for a short stored key and for an
  all-zero or all-`0xFF` one on all three request operations.
- **Mutations:** 16 of 17 killed. The BBS `callerSuppliedKeyMaterial: true` edit now fails two
  tests. Survivor: dropping the filter on the `ObjectDisposedException` arm (not part of this
  change; passes all 2,116).
- **Still to do:**
  1. #104's base is `review/external-issue-46-base`; `81fa1f4` is on no other branch and `main` has
     18 commits it lacks. Merged onto `7d8a0ba` in a scratch worktree: no conflicts, clean build,
     2,110 + 21. The merge leaves two `### Changed` sections under `[Unreleased]`, and the entry is
     not labelled breaking although it changes an exception 1.9.1's notes document. Asked for a
     pull request against `main`.
  2. `OutOfRangeStoredBbsKey_IsUnavailable` asserts the inner `CryptographicException` that open
     issue #47 calls a defect.
  3. Deleted without a reason: the `RetryAfter` caution that `null` does not mean retrying is
     immediately safe, and "A read operation is always safe to retry" on `Unavailable`.
  4. Smaller: no `tasks/lessons.md` entry; no zero-scalar rows; the two routing parameters now
     always move together; `tasks/todo20261203-issue46.md:9` unchecked; no pin for a
     provider-thrown `ObjectDisposedException`.
- **Noted, no change requested:** `Unavailable` now covers both an outage and a permanently
  unusable key with nothing a caller can branch on.
- **Not run:** Windows and Linux locally (hosted logs only), the no-native leg locally, the
  samples. No independent adversarial subagent was used.
- **Not done:** nothing in the repository was changed; the merge onto `main` was never committed.
  Both scratch worktrees were removed. This file is uncommitted.
