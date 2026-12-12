# PR #135 review follow-up for issue #66

Review [6314254489](https://github.com/moisesja/crypto-dotnet/pull/135#pullrequestreview-6314254489) covers `8e92772`. Work continued on `fix/protect-nuget-release-issue-66`, the existing PR branch, after the owner approved the plan.

## Plan

- [x] Read the review, the existing PR and issue #66. GitHub shows issue #66 reopened.
- [x] Confirm the tag ruleset and environment reviewer settings. Run the existing release tests as a baseline.
- [x] Recover the three original scratch Actions runs and collect shareable admission-job excerpts, including the ref available to the tag checkout and the downstream job result.
- [x] Integrate current `main` into the PR branch in merge commit `e656dc4`. Preserve both sides of the `CHANGELOG.md` conflict and check the PR diff against `main`.
- [x] Add a clear failure for unavailable Git ancestry and verify a missing `origin/main` blocks the Actions API query. Test the release workflow's admission step, checkout history, native prerequisites and publishing environment.
- [x] Authenticate with NuGet and push the package before creating the GitHub release. Keep duplicate-package handling on reruns and test the order. Require an existing remote tag and document how to handle an existing release or draft.
- [x] Update README, FR-21, CHANGELOG and the issue #66 task record with the scope and limits of the checks, the GitHub settings, the NuGet enforcement point, and the reviewer checks.
- [x] Record the owner's confirmation that no legacy API keys remain active for publishing `NetCrypto`.
- [ ] Verify that the package-scoped NuGet policy requires `nuget-release` and collect evidence of live deployment approval and enforcement.
- [x] Run the release tests, workflow validation and independent defensive verification.
- [x] Prepare the revision and sanitized evidence for PR #135. The PR's checks and merge status track the pushed revision. Issue #66 remains open for external review and live verification.

## Review

- The five existing release test methods passed on `8e92772`. The follow-up passes all nine with `python3 -B -m unittest discover -s .github -p 'test_check_release*.py' -v`. Ruby/Psych parsed `build.yml` and `release.yml`.
- Eight isolated controls failed at the expected assertions. They covered removing the Git error guard, admission step, full checkout history, release-metadata prerequisite, publish environment, duplicate handling and remote-tag verification, and reverting the publish order. The edited scratch copies were used for local assertions only.
- The independent defensive review re-ran the release tests and walked the parsed job graph and step conditions. `natives` requires successful admission and Rust audit, and publish is downstream of pack and smoke. The reviewer confirmed that the missing-ref check fails before the API call and recommended adding `--verify-tag` and explaining manual reconciliation for an existing release. Both were incorporated and rechecked locally.
- The native release build passed, along with six Rust tests and the native FFI diagnostic test. The .NET solution built in Release with warnings treated as errors.
- GitHub API reads confirmed that [ruleset 29287578](https://github.com/moisesja/crypto-dotnet/rules/29287578) is active for creation, updates and deletion of `v*` tags, with user `moisesja` as its sole bypass actor. The `nuget-release` environment applies to `v*` tags, lists `moisesja` as reviewer, allows self-approval and admin bypass, and has no wait timer. `main` has no branch protection.
- The scratch workflow had no publishing job or NuGet credentials. The owner confirmed that no legacy API keys remain active for `NetCrypto`. The owner has yet to verify whether the package-scoped Trusted Publishing policy requires `nuget-release`. Live deployment approval and NuGet enforcement need separate evidence.

### Hosted scratch Actions evidence

Each tag checkout logged `* [new branch] main -> origin/main`. The excerpts below come from the admission job. The original run links require access to the private scratch repository.

| Tag and original run | Admission-job output | Downstream job |
| --- | --- | --- |
| `v-scratch-good` ([48802271840](https://github.com/moisesja/netcrypto-release-admission-check-20261211/actions/runs/48802271840)) | `Release commit b9575fde541b3746331f7202fa6bfd5279c7afe7 passed main build CI (run 48802211983).` | Succeeded and logged `Admission passed` |
| `v-scratch-no-build` ([48802240929](https://github.com/moisesja/netcrypto-release-admission-check-20261211/actions/runs/48802240929)) | `Release commit 6f564fd8a622d0c385fd9bf4df426491b9ce7832 has no successful build.yml push run on main` | Skipped |
| `v-scratch-off-main` ([48802241623](https://github.com/moisesja/netcrypto-release-admission-check-20261211/actions/runs/48802241623)) | `Release commit 5ae55b0816a440c3e3d1364a64318c3779b82873 is not on origin/main` | Skipped |
