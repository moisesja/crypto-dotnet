# Issue #66 · Protect NuGet publishing

The owner approved the milestone plan and selected GitHub account `moisesja` for required environment review, with self-approval enabled. Work starts on `fix/protect-nuget-release-issue-66` at `5bb2968`, stacked on #134.

- [x] Read issue #66 and the linked FR-21 release contract.
- [x] Gate the native release build on actual tagged checkout ancestry under `origin/main` and a successful `build.yml` main push for the exact checkout commit. Keep the existing metadata and native audit gates. Use the GitHub Actions read permission only in the admission job.
- [x] Bind the publish job to `nuget-release`. Document the required GitHub environment and tag rules, package-scoped NuGet Trusted Publishing policy, ownership and reviewer decision.
- [x] Test the admission command on local Git history and simulated GitHub workflow results. Cover accepted main ancestry and the exact successful CI result, an off-main checkout, missing or nonqualifying CI, and API errors. Make native-build ordering and publish environment visible in the workflow.
- [x] Obtain independent defensive review.
- [ ] Commit to the named branch and open a stacked PR referring to #66.
- [ ] Coordinate repository and NuGet account settings, historical API key verification, and the scratch repository workflow demonstration with the milestone owner. Keep #66 open until those checks and external review are recorded.

## Review

- `python3 -B -m unittest discover -s .github -p 'test_check_release*.py' -v` passed five test methods covering 12 metadata cases and nine release commit admission cases. The local fixture exercised the real Git ancestry command and a simulated Actions response.
- A scratch copy of the guard with its exact-SHA response check relaxed admitted the fixture's unrelated CI result. The test failed at that row's expected rejection. The branch guard passed afterward.
- Both workflows parsed with Ruby's YAML library. The release tag trigger, native dependencies, admission permissions, full Git history, publish environment and smoke prerequisite matched FR-21.
- A read-only GitHub API query with the release script's filters returned successful main push run [48789495865](https://github.com/moisesja/crypto-dotnet/actions/runs/48789495865) for `0cb8b59b1c73e07b4808187455a216b22d7c0421`.
- The milestone orchestrator independently reviewed the checkout SHA, ancestry check, scoped Actions API query, failure paths, permissions and downstream job dependencies. The README now records the GitHub and NuGet settings as prerequisites and states who can approve a deployment.
- GitHub environment and tag rules, NuGet package policy and historical keys, and an external scratch workflow remain pending. No remote tag or release workflow was triggered by verification.
