# NetCrypto 2.0.0 release

Worktree `/private/tmp/netcrypto-release-2.0.0`, branch `chore/release-2.0.0`, from merged `main`
at `2c002af` (PR #148).

## State on 2026-12-15

- Milestone 2.0.0: 64 closed, 0 open. #141 merged in PR #148 and is closed.
- Not yet released: the latest tag, GitHub release and NuGet package are all `1.9.1`.
- `Directory.Build.props` still says `1.9.1`. The changelog holds every 2.0.0 change under
  `[Unreleased]`. `PublicAPI.Unshipped.txt` has 234 lines: 45 `*REMOVED*` entries, 187 added
  entries, the header and one blank line.
- PRD "Per-release hygiene" classifies 2.0.0 as a major release and lists its breaking changes.
- Publishing: pushing a `v*` tag starts `release.yml`, which runs these jobs in order:
  - `release-metadata`: the commit must be on `origin/main` with a green `build.yml` push run, and
    the tag must match the version, the promoted API and a dated changelog;
  - `rust-audit`;
  - 5 native builds;
  - pack and checksums;
  - 3 smoke runs;
  - `publish`, which waits for approval in the `nuget-release` environment (reviewer `moisesja`),
    then pushes to NuGet and creates the GitHub release.
- The tag ruleset lets only `moisesja` create `v*` tags. `gh` here is authenticated as `moisesja`.

## Precondition only the owner can meet (nuget.org sign-in)

This is the first release since the move to OpaqAI. Steps 6–8 of
`tasks/todo20261214-opaqai-migration.md` are still unchecked, and nuget.org's public search still
lists `NetCrypto` owners as `['moisesja']` only.

- [ ] P1. Add the `OpaqAI` organization as a co-owner of `NetCrypto`.
- [ ] P2. Create the OpaqAI-owned Trusted Publishing policy: owner `OpaqAI`, repository
  `crypto-dotnet`, workflow `release.yml`, environment `nuget-release`, package `NetCrypto`.
- [ ] P3. Delete the old `moisesja`-owned policy, and make sure no long-lived API key for the
  package remains (README §Releasing).

Without P2, `publish` fails at the NuGet login step. That failure is safe because nothing is
pushed, but by then the tag exists. Recovery: create the policy, then re-run the failed job.

## Phase 1: release PR (me)

- [x] 1. `Directory.Build.props`: change `NetCryptoVersion` from `1.9.1` to `2.0.0`.
- [x] 2. `CHANGELOG.md`:
  - leave `[Unreleased]` empty, and move its contents under `## [2.0.0] - 2026-12-15`;
  - change the `[Unreleased]` link to `compare/v2.0.0...HEAD`;
  - add `[2.0.0]: compare/v1.9.1...v2.0.0`.
  If the tag is pushed on a later day, re-date the heading before merge, together with the
  `SECURITY.md` anchor `#200---2026-12-15`.
- [x] 3. Promote the public API:
  - delete each `*REMOVED*` entry from `PublicAPI.Shipped.txt`, first checking that each one
    exists there exactly once;
  - add the 187 new entries, in the file's existing order. That order is ordinal except for 6
    `override` lines an earlier promotion appended after the `static` block; one ordinal sort
    merges the new entries and moves those 6 into place;
  - reset `PublicAPI.Unshipped.txt` to `#nullable enable`.
  The analyzer build with `-warnaserror` and `PublicApiHygieneTests` must both stay green.
- [x] 4. Grep the docs and samples for stale `1.9.1` install or version strings, and fix any found.
  The only hit outside `tasks/` and the changelog was `SECURITY.md`, which names 1.9.1 as the
  minimum version with every fix. 2.0.0 has its own Security section, so it now names 2.0.0, links
  the 2.0.0 heading, and says 2.0.0 is a major release whose changelog maps each removed member.
  This follows the existing policy (only the latest stable release gets fixes); it adds none.
- [x] 5. Verify locally:
  - `python3 .github/check-release.py v2.0.0` passes, and the three release-guard test files pass;
  - rebuild the native library (`cargo build --release --locked`) so the BBS suite runs;
  - Release build with `-warnaserror` has 0 warnings;
  - the full test suite passes; all 11 samples exit 0; the API coverage check passes;
  - a local pack gives `NetCrypto.2.0.0.nupkg`, whose nuspec shows version 2.0.0 and the OpaqAI URLs;
  - the diff touches only the files above and this plan.
- [ ] 6. Commit, push `chore/release-2.0.0`, and open the PR "Prepare NetCrypto 2.0.0 release"
  against `main`. Wait for all 6 checks to pass.
- [ ] 7. **The owner reviews and merges the PR.** I do not merge.

No `src/` code changes, so neither the adversarial gate nor the input-validation gate applies. The
only API-file change is the promotion, and the analyzer checks it against the compiled surface.

## Phase 2: tag and publish (after the merge)

- [ ] 8. Confirm the merge commit `M` is on `origin/main` and its `build.yml` push run succeeded.
- [ ] 9. **Wait for the owner to confirm P1–P3 are done.** That confirmation is the go-ahead for
  step 10; I re-check the public owners list first.
- [ ] 10. `git tag -a v2.0.0 -m "NetCrypto 2.0.0" M` and `git push origin v2.0.0`. This starts
  the release, but nothing reaches NuGet until the approval in step 11.
- [ ] 11. Monitor the run through `smoke`. When `publish` is waiting, report the run's head SHA
  (it must equal `M`) and that `release-metadata` passed. **The owner approves the `nuget-release`
  deployment in the Actions UI.** I never approve it or bypass it. That approval is the last
  reversible point: NuGet versions can be unlisted but never deleted or reused.
- [ ] 12. Verify the publication:
  - the remote tag `v2.0.0` points at `M`;
  - the GitHub release "NetCrypto v2.0.0" has `SHA256SUMS.txt` (6 lines), the `.nupkg` and the
    `.snupkg`;
  - nuget.org flatcontainer lists `2.0.0`;
  - the `.nupkg` downloaded from nuget.org matches its SHA-256 in `SHA256SUMS.txt`, and contains
    all 5 `runtimes/{rid}/native/` payloads, version 2.0.0 and the OpaqAI repository URL.
- [ ] 13. Close milestone 2.0.0. Comment the verification on the release PR. Remove this worktree.

## Failure handling

| Where it fails | What has happened | What to do |
|---|---|---|
| `release-metadata` or the build jobs | Nothing is published | Fix the cause on `main` through a PR. Re-tagging needs the owner's OK. |
| `publish`, at NuGet login | Nothing is pushed (P2 is missing) | Fix the policy, then re-run the failed job |
| GitHub release creation, after the NuGet push | The package is live | Check the tag and assets, then complete the release by hand (README §Releasing) |

## Review

### Phase 1: release PR (2026-12-15, macOS, Release, from `2c002af`)

- Promotion check, by script:
  - each of the 45 `*REMOVED*` entries was in `PublicAPI.Shipped.txt` exactly once;
  - none of the 187 added entries was already there, and none was also removed;
  - the shipped diff is exactly those 45 removals, those 187 additions and the 6 reordered
    `override` lines;
  - the shipped list goes from 430 to 572 entries.
- `python3 .github/check-release.py v2.0.0` passes. Before the promotion it failed with "Promote
  the unshipped public API entries". It refuses `v1.9.1` and `v2.0.1`.
- `python3 -m unittest discover -s .github -p 'test_check_release*.py'`: 9 OK.
- `cargo build --release --locked` in this worktree: the library has 12
  holder-binding/pseudonym exports, so the BBS suite runs against a current native library.
- `dotnet build NetCrypto.sln -c Release -warnaserror`: 0 warnings, 0 errors. The PublicAPI
  analyzer accepts the promoted baseline.
- `dotnet test NetCrypto.sln -c Release --no-build --filter "Category!=BbsAbsent"`: 3,686 + 49
  passed, 0 failed, 0 skipped.
- All 11 samples exit 0 with no `FAIL`. API coverage OK.
- `dotnet pack` (source only): `NetCrypto.2.0.0.nupkg` and `.snupkg`. The nuspec has version
  `2.0.0`, and its `projectUrl` and `repository url` are `https://github.com/OpaqAI/crypto-dotnet`.
  The five native payloads are assembled only by `release.yml`, and step 12 checks them.
