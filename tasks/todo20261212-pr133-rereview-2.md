# PR #133 — second re-review (head `37a19ee`)

Read-and-report task: no approval gate. Reviewer does not modify the PR branch.

Previous rounds: [first review](https://github.com/moisesja/crypto-dotnet/pull/133#pullrequestreview-6304963414)
at `3f8bbee`, [re-review](https://github.com/moisesja/crypto-dotnet/pull/133#pullrequestreview-6309701208)
at `61f8d04` (open items A–D).

New since `61f8d04`: `ef8f639` (tests + docs + record) and `37a19ee` (merge of `main` at `8575c38`).

## Plan

- [x] Read the incremental diff `61f8d04..ef8f639` and the merge `37a19ee`.
- [x] Merge integrity: redo the merge mechanically, diff against `37a19ee`; confirm the
      PR-vs-main diff contains only PR changes; check lessons numbering and CHANGELOG placement.
- [x] Confirm signing `src/` is unchanged since the exploit pass at `61f8d04` and that nothing
      merged from `main` alters what the signing paths depend on.
- [x] Build and run the suite at `37a19ee`; record the baseline (BBS native absent locally).
- [x] Finding A: weaken the private-length guard (`KeyPair.CopyRecoverableSigningKey`) to
      "reject only what does not fit" — must now fail tests. Try neighbouring mutations
      (drop the guard, long-side truncation, off-by-one).
- [x] Finding B: swap public/private length checks — must now fail.
- [x] Re-run the earlier lock-boundary mutations against the merged head.
- [x] Findings C and D: check the record, the XML restorations, the commit body.
- [x] Check CI ran on `37a19ee`.
- [x] Post the review; fill in the Review section below.

## Review

Posted as a comment review (GitHub refuses approve on the account's own PR):
https://github.com/moisesja/crypto-dotnet/pull/133#pullrequestreview-6310637039

**Verdict: nothing blocks the merge at `37a19ee`.**

### Evidence

Baseline at `37a19ee`, Release, no BBS native library: 2,912 run, 480 failed — the same 480
test names as both earlier rounds (all BBS). Mutations are single-site edits in a scratch
worktree; a mutation "fails" when it adds failures to that baseline.

| Mutation | Result at `37a19ee` |
|---|---|
| Private-length guard weakened to "fits in the buffer" (finding A) | fails `"31 bytes"`, `"1 byte"` rows |
| Private-length guard deleted | fails `"31 bytes"`, `"1 byte"`, `"33 bytes"` |
| Guard accepts exactly 31 bytes | fails `"31 bytes"` |
| Private check moved ahead of public check (finding B) | fails `…IsReportedBeforePrivateKeyErrors(34, 31)` |
| Nine lock-boundary / wipe mutations from round 2 (m1 m3 m5 m6 d1 d2 d3 d5 d9) | all fail ≥ 1 test |
| Long key truncated to 32 bytes instead of refused | **survives**, full suite, 0 new failures |
| Guard accepts only the empty key | survives focused run (contrived; not reported as a finding) |

- Merge: mechanical re-merge of `8575c38` into `ef8f639` conflicts only in `tasks/lessons.md`;
  resolved keeping both sides, lesson renumbered L52, no duplicate numbers. Only other
  difference from the mechanical result is six record lines added to
  `tasks/todo20261211-pr133-follow-up.md` in the merge commit.
- Signing sources `61f8d04..37a19ee`: `KeyPair.cs` and `KeyPairSigner.cs` differ only in XML
  comments; `Secp256k1Recoverable.cs`, `ICryptoProvider.cs`, key-store sources identical.
  Main's `KeyTypeExtensions` change does not touch `PrivateKeyLength()`. Dispose-race and
  latency probes from round 2 therefore not repeated.
- CI on `37a19ee`: six checks green; 2,900 core + 49 external-store on Linux/macOS/Windows,
  2,418 core in the no-native job. Matches the author's record.
- D: "pre-1.2.0 behavior" sentence and "Idempotent" restored in both XML docs; `ef8f639` has a body.

### Left over (non-blocking)

1. `RecoverableDigestSignerTests.cs:208` — the `"33 bytes"` row is still all zeros, the long-side
   twin of the mask L52 describes. With `Enumerable.Repeat((byte)1, 33).ToArray()` the row
   passes at head and fails under the truncating guard (`CryptographicException` instead of
   `ArgumentException`). Low impact: under that mutation the recovery check refuses the
   signature, so only the exception type is wrong. Asserting the length message on the four
   length rows would also pin `"empty"`.
2. The record now names why the author's session skipped the exploit step (a session safety
   boundary on exploit code against the signing implementation) and cites the reviewer's pass.
   Accepted for this PR; the open process question is who owns the adversarial gate
   (`AGENTS.md` §4) for signing changes when the authoring setup cannot run it.

### Not run

Native build, BBS tests behind it, and external-store tests locally (CI covers them); samples;
the round-2 dispose-race and latency probes.

Scratch worktrees and the temporary `pr-133` branch were removed. Nothing on the PR branch was touched.
