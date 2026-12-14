# Migrate crypto-dotnet to the OpaqAI organization

Branch: `chore/opaqai-migration` (from `main` at `d74ee24`). No GitHub issue; the owner asked for
this directly on 2026-12-14.

## Goal

Move `moisesja/crypto-dotnet` to `OpaqAI/crypto-dotnet`, the same way `net-cid` moved, before the
2.0.0 release. The project stays open source under Apache-2.0. OpaqAI is the corporate sponsor.
The package ID, namespaces, public API, license and copyright do not change.

## What the net-cid migration did (the precedent)

- The owner transferred the repository to `OpaqAI`. Old URLs redirect.
- net-cid PR #66 (`cf59630`):
  - `RepositoryUrl` and `PackageProjectUrl` now point to the new home, so the nuspec and SourceLink
    of the next package carry it.
  - Every `moisesja/net-cid` link in `CHANGELOG.md` was rewritten. Links to repos that had not
    moved (`net-did`) were left alone.
  - A changelog note under the pending release.
  - A README line: "NetCid is open source under the Apache License 2.0 and is sponsored by OpaqAI."
  - `SECURITY.md` points at GitHub private vulnerability reporting, which was enabled on the moved
    repo.
- net-cid PR #67: Trusted Publishing is controlled by an **OpaqAI-owned** nuget.org policy
  (`OpaqAI/net-cid`, `release.yml`, environment `nuget`). `NuGet/login` keeps `user: moisesja`,
  the nuget.org profile of the OpaqAI member who created the policy.
- nuget.org: `NetCid` is owned by both `moisesja` and `OpaqAI`. `NetCrypto` is owned by `moisesja`
  only today.

## Facts checked (read-only, 2026-12-14)

- `OpaqAI/crypto-dotnet` does not exist. moisesja is an active **admin** of `OpaqAI`.
- The `OpaqAI` org allows all actions, and its default workflow token is read-only. All three
  workflows set explicit `permissions:`, so nothing depends on a write default. There are no
  org-level rulesets.
- The repo has no Actions secrets and no environment secrets. Nothing secret has to move.
- The `nuget-release` environment has reviewer `moisesja` and a tag-only `v*` deployment policy.
- Tag ruleset 29287578 ("NetCrypto release tags") is active. Its bypass actor is `User` 6315778
  (moisesja). Whether a user bypass actor survives a transfer into an org must be checked after the
  move.
- Private vulnerability reporting is **off** on crypto-dotnet; it is on for net-cid. `SECURITY.md`
  sends reporters to NuGet's "Contact owners".
- References to `moisesja/crypto-dotnet` in shipped files: README 7, CHANGELOG 16, PRD 11,
  `Directory.Build.props` 2, and the `release.yml` comments.
  - README §Release and PRD FR-21 describe the policy as owner `moisesja` / `moisesja/crypto-dotnet`.
  - Links to other `moisesja/*` repos (`dataproofs-dotnet`, `credentials-dotnet`, `didcomm-dotnet`,
    `net-wallet-sdk`) stay as they are. Those repos have not moved.
- `net-did` links to `moisesja/crypto-dotnet` in four docs. Redirects cover those. Updating them
  is a follow-up in net-did, not part of this change.

## Why the order matters

After the transfer, the GitHub OIDC token says `repository_owner: OpaqAI`. The current nuget.org
policy (owner `moisesja`) will no longer match, so the 2.0.0 publish would fail at the NuGet
login step. That failure is safe, because nothing is pushed. The new policy must still exist
before the 2.0.0 tag. The 2.0.0 package should also be the first one packed with the OpaqAI URLs,
because a published `.nupkg` permanently records its repository URL.

## Plan

### Phase 1: owner actions on GitHub (outward-facing, needs your go-ahead)
- [x] 1. Transfer the repository to `OpaqAI`, keeping the name `crypto-dotnet`. Either:
  - you do it in Settings → General → Danger Zone → Transfer, or
  - I run `gh api -X POST repos/moisesja/crypto-dotnet/transfer -f new_owner=OpaqAI` once you
    approve.
  Never create a new `moisesja/crypto-dotnet` afterwards: that would break the redirect.
- [x] 2. Enable private vulnerability reporting on `OpaqAI/crypto-dotnet`, as on net-cid. I can do
  this with `gh api -X PUT repos/OpaqAI/crypto-dotnet/private-vulnerability-reporting` once you
  approve.

### Phase 2: read-only verification after the transfer (me)
- [x] 3. Point the local `origin` at `https://github.com/OpaqAI/crypto-dotnet.git`. All worktrees
  share it.
- [x] 4. Confirm the following moved intact:
  - issues and milestones (2.0.1 with its open issues);
  - topics, secret scanning and push protection;
  - the `nuget-release` environment (reviewer `moisesja`, `v*` tag policy);
  - ruleset 29287578, enforcement active, and that its bypass actor is still moisesja.
  If the user bypass actor was dropped, stop and ask. The README and PRD both promise
  "`moisesja` is the sole account allowed to create, update or delete `v*` tags".
- [x] 5. Confirm the old URL redirects (`gh api repos/moisesja/crypto-dotnet` → `OpaqAI/crypto-dotnet`).

### Phase 3: owner actions on nuget.org (only you can sign in)
- [ ] 6. Add the `OpaqAI` nuget.org organization as a co-owner of `NetCrypto`, as for NetCid:
  NetCrypto → Manage package → Owners. A policy can only be owned by an account that owns the
  package.
- [ ] 7. Create a Trusted Publishing policy owned by `OpaqAI`:
  - Repository Owner `OpaqAI`, Repository `crypto-dotnet`, Workflow File `release.yml`,
    Environment `nuget-release`;
  - scoped to exactly `NetCrypto`.
- [ ] 8. Delete the old `moisesja`-owned policy. It can no longer match, and leaving it only
  widens what someone has to audit.

### Phase 4: repository PR (me, on this branch, pushed to OpaqAI)
- [x] 9. `Directory.Build.props`: `PackageProjectUrl` and `RepositoryUrl` →
  `https://github.com/OpaqAI/crypto-dotnet`. `Authors` stays as is.
- [x] 10. `CHANGELOG.md`:
  - rewrite every `moisesja/crypto-dotnet` link, compare links included;
  - add an `[Unreleased]` note modeled on net-cid's: the move, the sponsorship, the new
    nuspec/SourceLink URLs, the OpaqAI-owned policy, and "nothing else changes".
- [x] 11. `README.md`:
  - rewrite the links;
  - add "NetCrypto is open source under the Apache License 2.0 and is sponsored by OpaqAI" to
    `## License`;
  - in §Release: the policy is owned by `OpaqAI` and must match `OpaqAI/crypto-dotnet`. moisesja
    stays tag-ruleset bypass and environment reviewer, as verified in step 4.
- [x] 12. `netcrypto-prd.md`: rewrite the links, and update FR-21's policy text to
  `OpaqAI/crypto-dotnet` with an OpaqAI-owned policy.
- [x] 13. `.github/workflows/release.yml`: comments only. Policy owner `OpaqAI`; `user: moisesja`
  is the nuget.org profile of the OpaqAI member who created the policy. No functional change.
- [x] 14. `SECURITY.md`: report through GitHub private vulnerability reporting at
  `https://github.com/OpaqAI/crypto-dotnet/security/advisories/new`, as net-cid does. Keep NuGet
  "Contact owners" as a fallback. This depends on step 2.
- [x] 15. Leave `tasks/*.md` alone. They are dated historical records, and the old links redirect.

### Phase 5: verification and review
- [x] 16. Warnings-as-errors build, full tests, samples, the API check, and the release-guard
  Python tests (`.github/test_check_release*.py`).
- [x] 17. `dotnet pack`, then confirm the nuspec has `<projectUrl>` and `<repository url>` at
  `OpaqAI/crypto-dotnet`.
- [x] 18. `git grep moisesja/crypto-dotnet` outside `tasks/` finds only the changelog's "moved
  from" sentence.
- [ ] 19. Open the PR on `OpaqAI/crypto-dotnet`. It is the first PR in the new home, so it is the
  first time `build` and `rust-audit` run there; macOS capacity re-runs as before. Then external
  review, and you merge.
- [x] 20. Independent check: one agent compares the README/PRD release claims against the live
  settings after the transfer (environment, ruleset, PVR). Only you can see the nuget.org policy,
  so for that part it reports what to check.

### After merge
- The 2.0.0 release prep (D7) continues from `OpaqAI/crypto-dotnet`. The release PR's `[2.0.0]`
  section picks up the move note. The 2.0.0 tag push still needs your separate instruction.
- Follow-up, not in this PR: update net-did's four docs that link to `moisesja/crypto-dotnet`.

## Review

### Execution log
- 2026-12-14: owner approved the plan and asked me to do the transfer and enable reporting.
- Pre-transfer snapshot taken (scratch `migration/pre-transfer.txt`).
- `POST repos/moisesja/crypto-dotnet/transfer new_owner=OpaqAI`: done. Now `OpaqAI/crypto-dotnet`,
  repo id 1265053402 unchanged, public. `repos/moisesja/crypto-dotnet` redirects.
- Private vulnerability reporting enabled (`enabled=true`). Local `origin` → OpaqAI; worktrees share it.
- Post-transfer diff against the snapshot (owner normalized). Everything matches except two items:
  - **Secret scanning and push protection were turned off by the transfer.** Restored to `enabled`,
    the pre-transfer state, which also matches net-cid and the org's "GitHub recommended" config.
  - **Tag ruleset 29287578 lost its only bypass actor** (`User` 6315778, moisesja). It is still
    active, so right now **nobody can create, update or delete `v*` tags**. The 2.0.0 tag push
    would be refused. Stopped and asked the owner how to restore it.
- Unchanged: description, topics, environment `nuget-release` (reviewer moisesja, `v*` tag policy,
  self-review allowed), 28 open issues, all milestones, 11 labels, 0 hooks, 0 deploy keys,
  Actions enabled, the 3 workflows active, 27 tags, no branch protection on `main`.
- New fact: the org has two admins, `moisesja` and `joshkrag`, and both are repo admins. The
  environment has `can_admins_bypass: true`, so either admin can deploy without the required
  reviewer. README and PRD say moisesja is the sole release account. Asked the owner.
- Owner decisions (2026-12-14):
  - **Tag bypass: only moisesja.** `PUT rulesets/29287578` with `User` 6315778 was accepted. The
    ruleset again matches the pre-transfer snapshot: active; `refs/tags/v*`;
    creation/update/deletion; sole bypass moisesja; `current_user_can_bypass: always`. No team was
    needed.
  - **Environment admin bypass: keep it on.** `can_admins_bypass: true` stays. README and PRD
    must now say that either OpaqAI admin (moisesja, joshkrag) can deploy without the review step.
    They must also say that org admins can change the ruleset and environment themselves.
- Phase 4 edits made:
  - links rewritten in README, CHANGELOG, PRD and `Directory.Build.props`;
  - CHANGELOG move note at the end of `[Unreleased]` → `### Changed`;
  - README `## License` sponsorship line;
  - README §Release and PRD FR-21 ownership/policy text, with admin bypass described as "any OpaqAI
    organization admin". No second account is named, because neither OpaqAI membership is public;
  - `release.yml` comments only;
  - `SECURITY.md` → PVR, with NuGet "Contact owners" as fallback.
- Verification (2026-12-14, macOS, Release):
  - `-warnaserror` build: 0 warnings, 0 errors.
  - Release-guard Python tests: 9 OK.
  - First test run: 40 BBS pseudonym/holder-binding failures, all `EntryPointNotFoundException`
    for `bbs_holder_binding_secret_gen`. The cause was a stale local
    `native/zkryptium-ffi/target/release/libzkryptium_ffi.dylib` (2026-12-03, 0 holder-binding
    exports), not this diff. After `cargo build --release --locked` (6 exports): 3,604 + 49 pass.
  - 11/11 samples exit 0. API coverage OK.
  - The packed nuspec has `projectUrl` and `repository url` `https://github.com/OpaqAI/crypto-dotnet`.
    The snupkg PDB's SourceLink points to `raw.githubusercontent.com/OpaqAI/crypto-dotnet`.
  - `git grep moisesja/crypto-dotnet` outside `tasks/` finds only the CHANGELOG "moved from" sentence.
- Independent check (one read-only agent, against live GitHub state):
  - 18 claims TRUE: org ownership; the tag ruleset (sole bypass moisesja); `nuget-release` (`v*`,
    reviewer moisesja, self-review, `can_admins_bypass`); repo admins = org admins; `main`
    unprotected; `release.yml` env and `id-token`; PVR on; nuspec URLs; all rewritten
    issue/PR/compare links resolve; no secrets or deploy keys.
  - nuget.org claims are unverifiable from here; owner checklist below.
  - Problems found, all applied:
    1. CHANGELOG overclaimed "old GitHub URLs redirect". I reproduced it: signed out, old
       `/issues/<n>` returns 404, while root, `/pull`, `/compare` and releases return 301. Also,
       nuget.org links change only from this release on. Reworded.
    2. Admin-bypass wording → "any repository admin (today, the OpaqAI organization admins) can skip
       that review for a run that reaches the environment" (README, PRD).
    3. The Trusted Publishing checklist now covers policies of both owners, the pre-transfer policy,
       and "active" status. PRD adds that the policy goes inactive if its creator leaves the
       OpaqAI nuget.org org.
    4. `SECURITY.md` now says reporters use **Report a vulnerability** (sign-in required).
    5. Reflowed the wrapping that my edits broke.
    6. Removed the untracked `.github/__pycache__/` from my own unittest run.
- After the wording fixes: release-guard tests OK. The five test classes that cite the docs (in
  comments only) pass with CI's `Category!=BbsAbsent` filter (55/55).
- nuget.org owner checklist (before the PR merges and before the 2.0.0 tag):
  - NetCrypto owners = `moisesja` + `OpaqAI`, with the OpaqAI request accepted.
  - An OpaqAI-owned policy for `OpaqAI`/`crypto-dotnet`/`release.yml`/`nuget-release`, exact
    `NetCrypto`, status Active.
  - moisesja is an active member of the OpaqAI nuget.org org and created that policy.
  - The pre-transfer moisesja policy is deleted, no other policy of either owner covers NetCrypto,
    and no long-lived key can push it.
