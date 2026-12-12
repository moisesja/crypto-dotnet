# PR #134 merge conflict

- [x] Confirm the clean PR branch and inspect the conflict against main.
- [x] Merge main into the existing branch, retaining the receipt-verification
  documentation and the merged FFI framing and diagnostics documentation.
- [x] Check the resulting PR diff, build the native library and Release
  solution, and run the native-enabled tests.
- [ ] Commit and push the resolution, correct the stale stacking reference,
  and verify GitHub mergeability and CI.

## Review

The conflict joins adjacent FR-5 edits from #134 and main. Preserve main's
native ABI framing and diagnostics text alongside #134's receipt check.

Merged main at `95077bf`. The conflict was confined to FR-5 in the PRD.
The resolution retains main's native ABI framing and panic-diagnostics
documentation and the PR's receipt-verification explanation.

The locked native build passed. After restoring missing NuGet assets, the
Release solution build passed with zero warnings and errors. All 2,900 core
tests and 49 external-store tests passed with the native library present.
The diff against main contains the original BBS documentation changes and
this verification record. Git's conflict and whitespace checks passed.
