# PR #105 follow-up for issue #53 — close the Rust audit gate's fail-open paths

[External review](https://github.com/moisesja/crypto-dotnet/pull/105#pullrequestreview-6253777013)
of #94 (FR-20, FR-21). The reviewer asked for the fix to land against `main` ([[L39]]); the owner
decided on 2026-12-08 that it lands on this PR: commits go on #105's head
`review/external-issue-53-landed` (at `97d8cce`, the #94 merge), worked in its own worktree.
Landing on `main` is a separate step the owner will call for.

## What the pinned scanner does (verified locally, cargo-audit 0.23.0, rustsec 0.34.0)

| Case | Exit | What the run shows |
|---|---|---|
| Lockfile with only `personnummer 0.1.0`, `--deny warnings` | 0 | `warning: 1 allowed warning found`; JSON lists `notice: RUSTSEC-2020-0166` |
| Current lockfile, RustSec DB present, empty registry index, `--no-fetch` | 0 | 69 × `error: couldn't check if the package is yanked`; JSON report clean |
| Current lockfile (yanked serde 1.0.229), index cannot be opened, `--json` | 0 | **empty report, zero bytes on stderr**: the yanked check is skipped silently |
| Same, human output | 0 | one `warning: couldn't update crates.io index` |
| Current lockfile, index available | 1 | yanked `serde`, `serde_core`, `serde_derive` 1.0.229 |

Source: `DenyOption::Warnings` → `[Unmaintained, Unsound, Yanked]` (no `Notice`, and no deny option
for it); `Auditor::check_for_yanked_crates` drops lookup errors after `status_err!`; `Auditor::new`
sets `registry_index = None` when the index cannot be opened, and that warning is behind
`is_quiet()`, which JSON output implies.

## Scope decisions

- **The gate needs positive evidence, not absence of error text.** Row 3 shows that grepping the
  scanner's stderr cannot detect an incomplete yanked check. The gate checks every crates.io package
  against the sparse index itself and passes only when each package returns a definite "not yanked".
- **One source of truth for each question.** The scanner answers the advisory question
  (`--deny warnings --no-yanked --json`), and the gate reads its structured report. The gate owns
  yanked status, with retries, so a transient index error cannot fail one checker while the other passes.
- **The scanner runs from the crate directory** so a documented exception in
  `native/zkryptium-ffi/.cargo/audit.toml` keeps working (the scanner removes ignored IDs from the report).
- Python stdlib only (`tomllib`, `urllib`), next to `check-release.py`, following its test pattern.
- Lockfile: update the yanked serde family (1.0.229 → 1.0.230) so `main` passes the audit again.

## Plan

- [x] `.github/rust-audit-gate.py LOCKFILE [--index-url URL] [--scanner CMD]`. Fail, listing every
  reason, when:
  - the scanner exits non-zero (status preserved), prints an `error` line, or emits no parseable report;
  - the report has any vulnerability, or any warning of **any** kind (notice, unmaintained, unsound,
    yanked, or a kind added later);
  - any crates.io package's yanked status is not confirmed: HTTP error after retries, crate or version
    absent, malformed entry or missing `yanked` flag, a non-crates.io registry or git source, or an
    invalid crate name.
  Local path packages (no `source`) are counted and skipped.
- [x] `.github/test_rust_audit_gate.py`
  - Unit tests: a fake scanner and a local HTTP index cover every rule above, plus retry-then-success,
    sparse-index paths for 1-, 2-, 3- and 4-character names, and an `audit.toml`
    exception (the scanner's working directory).
  - Live tests (`RUST_AUDIT_GATE_LIVE=1`, which errors instead of skipping when the scanner is
    missing): run the real pinned scanner on (a) the notice-only lockfile, where the only failure
    must be `notice RUSTSEC-2020-0166`, and (b) the real lockfile with live RustSec data and an index
    that answers 503. That run must report "yanked status unknown" for every crates.io package and
    no advisory failures.
- [x] `rust-audit.yml`: unit tests → install pinned scanner → live regressions → gate on
  `native/zkryptium-ffi/Cargo.lock`. Release still `needs: rust-audit`, so tags run all four.
- [x] `cargo update -p serde -p serde_core -p serde_derive`; confirm the lockfile diff touches only
  those three. Rebuild the native library `--locked`; run the native-present .NET suite.
- [x] Docs: FR-20 text and two new acceptance criteria (notice-only fails; registry unavailable
  fails); native README "run the same audit" commands; CHANGELOG `[Unreleased]` (#53).
- [x] Verification: run the gate on the pre-update lockfile (must fail on the three yanked serde
  crates through the gate's own check) and the updated lockfile (must pass); run the full test file;
  shellcheck/actionlint where available.
- [x] Prove the regressions: remove the any-kind warning rule, and separately make the yanked
  lookup a no-op. In both cases the matching unit and live tests must fail at the intended assertion.
  Then restore.
- [x] `adversarial-pass`: an independent agent tries to make the gate pass when it should fail.
  Areas include source spoofing, case and name tricks, index redirects and partial bodies, report
  shape, stderr, exit codes and the timeout path.
  `input-validation-sweep`: not applicable (no .NET public surface changes); record why.
- [x] `tasks/lessons.md` L40 (a scanner flag's name is not its contract; exit 0 is not completeness).
- [x] Landing target: #105's head branch (owner, 2026-12-08), not `main`.
- [x] Commit, push to `review/external-issue-53-landed`, wait for the hosted checks on #105, then
  reply on #105 point by point with the commit and evidence.

## Acceptance evidence

| Review request | Evidence |
|---|---|
| Unignored notice fails; status preserved; notice-only regression | Unit + live notice tests; mutation removing the rule fails them |
| Incomplete registry check fails; test with RustSec data but no registry data | Unit 404/503/unreachable/missing-version tests; live 503 test; no-op mutation fails them |
| Yanked serde entries updated; audit rerun | Lockfile diff; gate PASS on new lock, FAIL on old; hosted run link |

## Review

- **Reproduced with the pinned scanner (0.23.0):** both findings (table above), plus a third route.
  When the index cannot be opened, `--json` exits 0 with an empty report and no stderr, even though
  the lockfile contains yanked serde 1.0.229.
- **The gate on the real index:**
  - The pre-update lockfile fails on exactly `serde`, `serde_core` and `serde_derive` 1.0.229, through the gate's own check.
  - After `cargo update -p serde -p serde_core -p serde_derive`, only those three entries change
    (1.0.230). The gate reports PASS: 69 of 69 crates.io packages confirmed, advisory DB at 1,630 entries.
- **Native and .NET:**
  - `cargo build --release --locked` and `cargo test --release --locked`: 3 passed.
  - macOS arm64 Release build with warnings as errors: 0 warnings.
  - `--filter "Category!=BbsAbsent"`: 2,037 + 21 passed. The test output's dylib is byte-identical to the rebuilt one.
- **Gate tests:** 28 unit tests and 2 live tests pass. (First recorded as 30 unit tests: unittest's "Ran 30" included
  the 2 live tests, which skip without `RUST_AUDIT_GATE_LIVE`.) The live tests run the real 0.23.0 binary with
  live RustSec data: the notice-only lockfile and the registry-unavailable case.
- **Adversarial pass:** an independent agent wrote and ran exploits. It found four fail-open routes in the
  first version, each reproduced independently before fixing:
  - a cargo `[alias] audit` replacing the scanner;
  - `.cargo/audit.toml` keys other than `ignore` (`severity_threshold`, `[target]`, `[database]`)
    silently weakening the verdict, also from `$CARGO_HOME/audit.toml`;
  - a `sparse+` source string the scanner skips but the gate accepted;
  - Python equality accepting `"yanked": 0`, and duplicate JSON keys.

  It also found hangs (index timeout per socket read, not per request; no scanner timeout), three
  tracebacks and ten mutations the suite missed.

  The rewrite fixes all of these:
  - runs `cargo-audit audit` directly at a pinned version, from a temp directory whose empty
    `.cargo/audit.toml` shadows the home config;
  - honors only `[advisories] ignore`;
  - requires the report to show the gate's settings and a loaded database;
  - checks fields strictly and rejects duplicate keys;
  - refuses redirects and non-200 responses;
  - puts a whole-request deadline and a size cap on index reads, a timeout on the scanner, and
    `timeout-minutes: 30` on the job.

  Each fix was re-verified against the real scanner. A home-level `audit.toml` that ignores the notice is
  shadowed; a crate-level exception round-trips; the local 0.22.1 is refused.
- **Accepted by design:**
  - Path and `[patch]`-vendored crates are not audited by either tool. The gate now names them in its
    output (`unpublished local packages: ...`).
  - A source-less crates.io package is skipped by both, but every build uses `--locked`, which rejects
    such a lockfile (agent-verified, exit 101).
- **Regressions are genuine:** each of 30 mutations is killed by at least one test, including the
  agent's ten survivors and one per new defense. Reverting to the scanner's deny set fails the live
  notice test; a no-op yanked lookup fails the live registry test.
- **Input-validation sweep:** not applicable. No .NET public surface changed.
- **actionlint:** clean on `rust-audit.yml`. The two `release.yml` ShellCheck notes predate #53.
- **Not run locally:** Linux and Windows legs and the BBS-absent leg; the hosted checks cover them.
- **Hosted, on `7c063fd`:**
  - The [PR audit](https://github.com/moisesja/crypto-dotnet/actions/runs/48297655040) ran 28 unit
    tests, then both live tests (ran, not skipped), then the audit, which reported `PASS`: 69 of 69, DB at 1,630.
  - The [push audit](https://github.com/moisesja/crypto-dotnet/actions/runs/48297647254) passed.
  - The [build](https://github.com/moisesja/crypto-dotnet/actions/runs/48297655104) passed on macOS,
    Ubuntu, Windows and BBS-absent.
- [Reply on #105](https://github.com/moisesja/crypto-dotnet/pull/105#issuecomment-7550479668).
  The fix is on #105's head, not on `main`. Landing on `main` is the owner's next call ([[L39]]).
