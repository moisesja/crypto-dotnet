# PR #135 review – require main CI and protected NuGet release approval (issue #66)

Read-and-report task: no approval gate. Head under review: `8e92772`.

## Plan

- [x] Read the PR title, body, commit, diff and issue #66.
- [x] Check issue #66's state and its "Done when" items against `main` and the live GitHub settings.
- [x] Read `release.yml` and `build.yml` at the PR head: job ordering, permissions, triggers.
- [x] Run the admission and metadata tests from the PR head; mutate the guard to see which
      conditions a test pins.
- [x] Run the guard against the real repository history and the live Actions API (read-only).
- [x] Check what the gate does and does not stop against the issue's threat table.
- [x] Check docs (README, FR-21, CHANGELOG), the task file, the merge conflict and the gates
      AGENTS.md requires.
- [x] Post the review on the PR.

## Review

Posted as a comment review (GitHub refuses "request changes" on the author's own PR):
https://github.com/moisesja/crypto-dotnet/pull/135#pullrequestreview-6314254489

Verdict: not approved. Nothing in `src/`, `.github/` or the PR branch was modified by this
review. Issue #66 was not reopened by this review; the review asks for it.

What was run (macOS arm64, Python 3, from a `git archive` extract of the PR head and a scratch
clone, both outside the repository):

- `python3 -B -m unittest discover -s .github -p 'test_check_release*.py' -v`: 5 tests pass.
- 11 single-condition mutations of `check-release-commit.py`: 9 fail a test. Survivors:
  `run["status"] == "completed"` (redundant with the conclusion check) and
  `ancestry.check_returncode()` (git failing for a reason other than "not an ancestor").
- The guard against real history and the live Actions API: pushed tips of `main` (`0cb8b59`,
  `7deb315`, `c5bd2de`, `6483f87`, `4718506`) admitted with their real run ids; `20c3308` and
  `5bb2968` (on `main`, never a pushed tip) rejected for no push run; `8e92772` rejected as not
  on `origin/main`. With `refs/remotes/origin/main` deleted, the guard fails with a traceback.
- Live settings through the GitHub API: tag ruleset 29287578 active with `moisesja` as the only
  bypass actor; `nuget-release` with reviewer `moisesja`, `prevent_self_review: false`,
  `can_admins_bypass: true`, no wait timer, `v*` tag policy; `main` unprotected; one collaborator.
- `git merge-tree` against `main`: one conflict, `CHANGELOG.md`.
- `release.yml` at `964d0a2` read: no metadata job, no admission, no environment.

Not run: any hosted-runner workflow, any tag push, the .NET suite. The nuget.org policy and API
keys cannot be read from here.

Findings, in the order posted:

1. Issue #66 was closed by hand on 2026-12-12 16:53 UTC with this PR open, unreviewed and in
   conflict. On `main`, one of the five "Done when" items holds (the tag ruleset).
2. The admission step and the `environment:` line live in the tagged commit's `release.yml`, so
   a tag on a commit without them runs neither. Every commit on `main` today is such a commit.
   The control that binds is the nuget.org policy naming the environment, which is not
   configured. FR-21's new acceptance criterion is false as worded.
3. With that policy set, an owner PAT or session is still enough: `main` is unprotected, a
   gutted `build.yml` produces a qualifying run, and the deployment can be self-approved through
   the REST API. README and FR-21 do not record the residual risk.
4. No test reads `release.yml`: removing the environment line, the admission step or the
   `natives` dependency leaves the suite green. No test covers a missing `origin/main` ref.
5. No evidence attached for the scratch-repository runs; the environment gate and a NuGet
   refusal were never exercised; API-key revocation is unrecorded; the "independent" review was
   internal to the run.
6. `CHANGELOG.md` conflict; stale task file; `gh release create` runs before NuGet login, which
   now has a new way to fail; "maintainers" where the ruleset names one user.
