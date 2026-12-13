# PR #135 re-review – NuGet release protection (issue #66)

Read-and-report task: no approval gate. Head under review: `d50c998`. Previous review:
[6314254489](https://github.com/moisesja/crypto-dotnet/pull/135#pullrequestreview-6314254489)
on `8e92772`; record in [todo20261212-pr135-review.md](todo20261212-pr135-review.md).

## Plan

- [x] Read the new PR body, the commits since `8e92772`, and issue #66's state.
- [x] Check each finding of the first review against the revision.
- [x] Run the release tests from the new head; mutate the guard and the workflow to see what
      the new tests pin.
- [x] Check the scratch-repository evidence the PR cites.
- [x] Check the merge of `main`, the CI run at the new head and the live settings.
- [x] Look for problems the revision introduced (publish order, retry behaviour, docs).
- [x] Post the re-review on the PR.

## Review

Posted as a comment review (GitHub refuses an approving review on the author's own PR):
https://github.com/moisesja/crypto-dotnet/pull/135#pullrequestreview-6316120833

Verdict: approved at `d50c998`. Nothing in the repository or the PR branch was modified by this
re-review. Issue #66 is open (reopened 2026-12-12 17:06 UTC) and stays open for the live NuGet
policy, deployment approval and enforcement checks.

What was run (macOS arm64, Python 3, from a `git archive` extract of the PR head outside the
repository):

- `python3 -B -m unittest discover -s .github -p 'test_check_release*.py' -v`: 9 tests pass.
- 19 single edits to `check-release-commit.py` and `release.yml`: 12 fail a test, including all
  eight controls the PR body names. Seven survive: `continue-on-error: true` and `if: false` on
  the admission step, `if: always()` on `natives`, removal of `persist-credentials: false`,
  removal of `actions: read`, `smoke` dropped from `publish.needs`, and the redundant
  `status == "completed"` check.
- CI run 49032852991 at `d50c998` read: `Ran 9 tests` in `no-native`; 2,903 + 49 managed tests
  passed on each of the three OS legs.
- The three scratch runs (48802271840, 48802240929, 48802241623) read through the API: tag-push
  events, `fetch-depth: 0`, `* [new branch] main -> origin/main`, result lines identical to the
  PR body, downstream job run once and skipped twice. The scratch guard is byte-identical to the
  guard at `8e92772`.
- `git diff origin/main d50c998 --stat`: the 11 PR files only; `CHANGELOG.md` adds one entry.

Not run: any hosted workflow, any tag push, the .NET suite locally, a rebuild to test whether
release artifacts are byte-reproducible. The nuget.org policy and API keys cannot be read from
here; live GitHub settings were read during the first review and not re-read.

Findings:

1. All six findings of the first review are resolved at this revision.
2. New, from the publish reorder: after NuGet accepts the package, "Re-run all jobs" rebuilds,
   the push is skipped as a duplicate, and the GitHub release gets a `.nupkg` and
   `SHA256SUMS.txt` from a build nuget.org is not serving. Same for a tag re-pushed on another
   commit for a version NuGet already has. Requested: one sentence in README and FR-21 before
   the 2.0.0 tag. Does not block the merge.
3. Minor: the workflow test pins text, not effect (the three surviving gate-disabling edits);
   `actions/checkout@v\d+` in the test will break when #68 pins by SHA.
4. For closing #66: do not test NuGet enforcement by tagging an older commit, whose workflow
   creates a release before login and would publish for real if the policy does not enforce.
