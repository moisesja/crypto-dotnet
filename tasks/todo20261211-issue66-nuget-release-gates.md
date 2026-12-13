# Issue #66 · Protect NuGet publishing

The owner approved the milestone plan and selected GitHub account `moisesja` for required environment review, with self-approval enabled. Work starts on `fix/protect-nuget-release-issue-66` at `5bb2968`, stacked on #134.

- [x] Read issue #66 and the linked FR-21 release contract.
- [x] Gate the native release build on actual tagged checkout ancestry under `origin/main` and a successful `build.yml` main push for the exact checkout commit. Keep the existing metadata and native audit gates. Use the GitHub Actions read permission only in the admission job.
- [x] Bind the publish job to `nuget-release`. Document the required GitHub environment and tag rules, package-scoped NuGet Trusted Publishing policy, ownership and reviewer decision.
- [x] Test the admission command on local Git history and simulated GitHub workflow results. Cover accepted main ancestry and the exact successful CI result, an off-main checkout, missing or nonqualifying CI, and API errors. Make native-build ordering and publish environment visible in the workflow.
- [x] Record the milestone orchestrator's internal verification.
- [x] Commit to the named branch and open [PR #135](https://github.com/moisesja/crypto-dotnet/pull/135), initially stacked on #134.
- [x] Verify the GitHub environment, tag ruleset and scratch Actions runs.
- [x] Record the owner's confirmation that no legacy API keys remain active for publishing `NetCrypto`.
- [ ] Record evidence of the NuGet policy, deployment approval, and external review of the final revision. Keep #66 open until that evidence is recorded.

## Review

- `python3 -B -m unittest discover -s .github -p 'test_check_release*.py' -v` passed five test methods covering 12 metadata cases and nine release commit admission cases. The local fixture exercised the real Git ancestry command and a simulated Actions response.
- A scratch copy of the guard with its exact-SHA response check relaxed admitted the fixture's unrelated CI result. The test failed at that row's expected rejection. The branch guard passed afterward.
- Both workflows parsed with Ruby's YAML library. The release tag trigger, native dependencies, admission permissions, full Git history, publish environment and smoke prerequisite matched FR-21.
- A read-only GitHub API query with the release script's filters returned successful main push run [48789495865](https://github.com/moisesja/crypto-dotnet/actions/runs/48789495865) for `0cb8b59b1c73e07b4808187455a216b22d7c0421`.
- The milestone orchestrator reviewed the checkout SHA, ancestry check, scoped Actions API query, failure paths, permissions and downstream job dependencies as part of the original implementation run.
- The GitHub environment and tag rules are live. The three scratch runs demonstrated admission with hosted tag checkouts. The [PR review follow-up](todo20261212-pr135-followup.md) records sanitized logs, confirmed settings and the outstanding live NuGet checks.
