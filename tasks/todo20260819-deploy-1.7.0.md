# Deploy NetCrypto 1.7.0

Requested: "everything has been merged. help me deploy."

## Pre-flight verification (all done, on `main` @ `6042c3b`)

| Check | Result |
|---|---|
| PR #29 merged into `main` | yes — merge commit `6042c3b`, 2026-08-19T10:02Z |
| Local `main` == `origin/main` | yes, both `6042c3b`; tree clean |
| CI `build` on `6042c3b` | **completed/success** (all 3 OS legs + no-native leg) |
| Post-merge commits reviewed (`816bcca`, `1074eb5`) | docs/comments only in `src/` — **zero logic change** (verified by filtering the diff) |
| `NetCryptoVersion` | `1.7.0` |
| CHANGELOG | dated `## [1.7.0] - 2026-08-18` heading + `[1.7.0]`/`[Unreleased]` compare links present |
| `PublicAPI.Unshipped.txt` | baseline only (promoted) |
| `PublicAPI.Shipped.txt` | carries all 3 of the #28 members |
| Clean `dotnet build -warnaserror` | 0 warnings, 0 errors |
| Full suite (`--filter "Category!=BbsAbsent"`, the CI filter) | **1231 + 21 = 1252 passed, 0 failed** |
| All 11 samples | exit 0 |
| FR-17 `ApiCoverageCheck` | OK |
| Dry-run `dotnet pack` | `NetCrypto.1.7.0.nupkg` (`<version>1.7.0</version>`) |
| `v1.7.0` tag | does **not** exist locally or on origin |
| NuGet published versions | up to `1.6.0` — `1.7.0` is free |

## What the deploy actually does (`.github/workflows/release.yml`)
Pushing the `v1.7.0` tag triggers: `natives` (build the Rust FFI for all 5 RIDs) →
`pack` (assemble `runtimes/`, pack, verify all 5 RID payloads present, emit 6 SHA-256 sums) →
`smoke` (install the packed nupkg on ubuntu/macos/windows, run a BBS round-trip, must exit 0) →
`publish` (create the GitHub release with checksums, then **push to nuget.org** via Trusted
Publishing OIDC). The publish job is gated on `pack` **and** `smoke`.

**Irreversible:** once `publish` runs, NuGet version 1.7.0 is permanent — it cannot be reused
or truly unpublished (only delisted). Everything before `publish` is safe and re-runnable.

## Prerequisite outside this repo (cannot verify from here)
NuGet **Trusted Publishing** policy must exist on nuget.org for
`owner=moisesja, repo=crypto-dotnet, workflow=release.yml`, and the `NuGet/login@v1` `user:`
is `moisesja`. If that policy is missing/expired, `natives`→`pack`→`smoke` still pass and only
the final push fails — recoverable by fixing the policy and re-running the job, no version burned.

## Optional pre-tag fix
- **O1 — CHANGELOG release date.** Heading reads `2026-08-18`; the tag is being cut `2026-08-19`.
  One-day cosmetic drift in a Keep-a-Changelog date. Fixing means one commit to `main`
  (`chore: date 1.7.0 release heading`) and re-waiting for CI before tagging.

## Deploy steps (STOP for approval before D2 — irreversible)
- [ ] D1 (only if O1 chosen) commit the date fix to `main`, push, wait for CI green.
- [ ] D2 `git tag -a v1.7.0 -m "NetCrypto 1.7.0"` at the release commit, matching the annotated
      style of `v1.5.0`/`v1.6.0`.
- [ ] D3 `git push origin v1.7.0` — **this starts the irreversible publish pipeline.**
- [ ] D4 Watch the run to completion (`natives` → `pack` → `smoke` → `publish`).
- [ ] D5 Verify after: GitHub release exists with `SHA256SUMS.txt` (6 entries) + `.nupkg`/`.snupkg`;
      `NetCrypto 1.7.0` listed on nuget.org; the packed nupkg carries all 5 `runtimes/{rid}/native/`
      payloads.
- [ ] D6 Record results in the Review section below.

## Rollback reality
No true rollback after `publish`. If a defect is found post-publish the path is delist on
nuget.org + ship 1.7.1. Before `publish`, aborting is free: delete the tag
(`git push --delete origin v1.7.0`) and nothing was released.

## Review
_(to be filled in)_
