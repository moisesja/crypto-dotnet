# PR #130 review – quiet BBS FFI errors (issue #42)

Read-and-report task: no approval gate. Head under review: `7628ecb`.

## Plan

- [x] Read the PR title, body, commit, diff, issue #42 and its two owner comments.
- [x] Check the PR against the issue's four "Done when" items.
- [x] Build the release library from the PR head in a scratch worktree and run the new Python test.
- [x] Probe the six exports beyond the PR's cases (original repro lengths, lying counts, out-of-range indices, oversize inputs) with stderr and exit status captured per case.
- [x] Check the test's ABI declarations against `lib.rs`, the CI step, the `panic = "unwind"` pin, and the panic-hook rationale.
- [x] Post the review on the PR.

## Review

Posted as a comment review (GitHub refuses "request changes" on the author's own PR):
https://github.com/moisesja/crypto-dotnet/pull/130#pullrequestreview-6300000406

Verdict: changes needed. Nothing in `src/` or the PR branch was modified by this review.

What was run:

- PR head `7628ecb`, zkryptium 0.9.0, macOS arm64 and Linux arm64 (`rust:1.95` container): the PR's
  test passes; about 400 further hostile inputs, one child per case, wrote nothing to stderr.
- `f72aec3` (zkryptium 0.6.1, last commit before #51), macOS arm64: the PR's test fails only at the
  273-byte return code (#51's bug). With that tuple removed it passes. With lengths 0, 1, 100 and 239
  added it fails at the stderr assertion with the `proof.rs:88:46`, `:92:43`, `:99:50` panics.
- PR head with `RUSTFLAGS="-C panic=abort"`: builds. With a `#[cfg(not(panic = "unwind"))]
  compile_error!` guard appended: build error; normal build still passes.
- PR head, Linux container, `ulimit -v 8000000`, messages buffer `ff ff ff ff`: `bbs_verify` and
  `bbs_proof_verify` exit 134 with `memory allocation of 103079215080 bytes failed`. Without the
  limit (overcommit mode 1) and on macOS: `-1`, quiet. Stock GitHub runners and Windows not run.

Findings, in the order posted:

1. The stderr assertion passes on the library that had the bug; only short length tested is 271.
2. Four of six exports' error cases are rejected by the wrapper or not at all, never by zkryptium.
3. The recorded reason for keeping the panic hook is false: a `cdylib` has a private `std` and hook.
4. `panic = "unwind"` is the default and does not stop a `panic=abort` build.
5. The `ffi_call` comment rewrite dropped the soundness and `AssertUnwindSafe` rationale.
6. Pre-existing: `Vec::with_capacity(count)` at `lib.rs:45` aborts the host when the OS refuses the
   reservation. Not reachable through `IBbsCryptoProvider`.
7. The test hardcodes `target/release/`; `release.yml` builds per-target and never runs it.
8. Hygiene: commit subject and scope, CHANGELOG placement, plan-file claims, stale issue body,
   macOS CI leg still queued at posting time.

Confirmed fine: the six `argtypes` declarations match `lib.rs`; success controls are real; the CI
step runs under `shell: bash`, so `-e` applies.

## Re-review at `42d6050`

Posted as a comment review:
https://github.com/moisesja/crypto-dotnet/pull/130#pullrequestreview-6300196586

Verdict: no blocking findings left. The approval covers `42d6050` plus, at most, the tuple addition
requested inline. `build-test (macos-latest)` was still queued at posting time.

- [x] Read the new head, the incremental diff `7628ecb..42d6050`, the revised PR body and plan file.
- [x] Rebuild and re-run the Rust tests (5 pass), the Python test, and the ~400-input probe on macOS
      arm64 and Linux arm64. Return codes identical to the first head; stderr empty throughout.
- [x] Abort-strategy build now stops at the `compile_error!`.
- [x] Linux container, `ulimit -v 8000000`, messages buffer `ff ff ff ff`: all four message-taking
      exports return `-1` quietly (was exit 134).
- [x] Mutation: count check removed from `counted_items` fails the new unit test.
- [x] Mutation: `as_proof_slice` swapped for `as_slice` at the call site leaves every committed test
      green on zkryptium 0.9.0.
- [x] This wrapper on zkryptium 0.6.1 with that call-site bypass: the committed test minus `(273, -1)`
      exits 0; with lengths 0, 1, 100, 239 added it fails on stderr (`proof.rs:88:46`).

Still open on the PR:

1. Requested: add `(0, -1), (1, -1), (100, -1), (239, -1)` to the proof-length list; the revision
   added `(240, -1)`, one of the two short lengths #42 records as silent on 0.6.1.
2. Nit: the new `release.yml` step first executes on the next `v*` tag.
3. Nit: `BbsProofLengthTests.cs` class comment cites an FR-5 sentence this revision removed.
4. Nit: no `ff ff ff ff` case in the Python test (unit test covers the helper).
5. Noted, pre-existing: both decoders accept trailing bytes after the declared items.

## Re-review at `12486d6`

Posted as a comment review:
https://github.com/moisesja/crypto-dotnet/pull/130#pullrequestreview-6300273981

Verdict: approved at `12486d6`, subject to its checks finishing green. Nothing further requested.

- [x] Incremental diff `42d6050..12486d6`: one Python test line, the `BbsProofLengthTests.cs` class
      comment, one FR-5 sentence, the plan file. No change under `src/`, `Cargo.*` or the workflows.
- [x] macOS arm64 at this head: five Rust tests pass, the Python test passes, the 24-case probe
      writes nothing to stderr.
- [x] This wrapper on zkryptium 0.6.1, guard bypassed at the call site, `(273, -1)` removed: the
      child exits 0 and the parent fails on stderr (`proof.rs:88:46`). With the guard intact: exit 0,
      stderr empty. The added absent-proof case closes the item left open at `42d6050`.

Not blocking: lengths 100 and 239 would cover the other two 0.6.1 slice sites; the PR body's last
line still names `42d6050`; first commit subject (squash on merge); the `release.yml` step first
runs on the next `v*` tag.

CI at posting time: all four build legs green on `42d6050`; on `12486d6` no-native green, the rest
still running.
