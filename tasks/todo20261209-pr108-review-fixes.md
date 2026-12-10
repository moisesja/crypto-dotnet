# PR #108 review fixes for issue #43

[External review of `1941916`](https://github.com/moisesja/crypto-dotnet/pull/108#pullrequestreview-6271192990)
asks for changes and keeps #43 open. PR #108's base is `main`, so commits pushed to its head
`fix/bbs-encoder-review-issue-43` reach `main` when it merges (unlike the review-only PRs in L39).
Work happens in the worktree `/private/tmp/netcrypto-pr108-review-fixes`.

## Findings, checked against the code at `1941916`

1. **The index size fault is unreachable (confirmed).** `DeriveProof` reads the message count,
   then the indices, then the messages, and calls `EncodeIndices` last. Valid indices are
   ascending and in range, so there are no more of them than messages. Each message encodes
   to at least four bytes, the same as an index. An index list too large to encode therefore
   comes with a message list too large to encode, and `ReadMessages` throws for `messages`
   before `EncodeIndices` can throw for `revealedIndices`. `VerifyProof` reads messages first.
   With equal counts the message check fires first. With fewer messages, the whole index list
   is snapshotted (up to `int.MaxValue` ints, 8 GiB) before the count mismatch returns `false`.
   The XML docs for both methods still promise the `revealedIndices` fault.
2. **The five checked-in tests do not test attribution (confirmed).** Each test passes a name
   to `ZkryptiumNative.GetEncodedSize` and asserts that the same name comes back. A wrong name
   at a provider call site, or a bypassed guard, leaves them green. The four public-call
   checks in the PR description ran only in a scratch copy.
3. **Merge blocker: yanked serde (confirmed locally).** `cargo audit --file Cargo.lock --deny warnings`
   exits with "3 denied warnings": `serde`, `serde_core` and `serde_derive` 1.0.229 are yanked.
   `cargo update --dry-run -p serde -p serde_core -p serde_derive` moves only those three
   entries to 1.0.230. serde-rs published 1.0.230 on 2026-12-08. Its release notes are
   "Remove `#[automatically_derived]` on inherent impls" and "Synchronize serde's
   rust-version with serde_derive's". 1.0.229 was the "Update to syn 3" release.

## Design decisions (for approval)

- **D1. Check the index encoding during the index read.** Both index readers check the encoded
  length, `4 × (1 + n)`, after each index is read. The check fails at the first read that
  pushes the length past the limit, before the snapshot grows. For each element, the order is:
  the caller's indexer (its exception propagates unchanged), then range (`DeriveProof` only),
  then order, then size. A list that was already invalid at or before the crossing element
  behaves exactly as before. `EncodeIndices` drops its `paramName` and its own check, because
  the readers now guarantee the size. The provider owns the limit check. `ZkryptiumNative.GetEncodedSize`
  becomes a private provider method, `CheckEncodedLength`, which both readers share.
- **D2. Pin what each proof method reports.** In `DeriveProof`, an oversized index list throws
  `ArgumentException(revealedIndices)` at its first crossing read, before any message is read.
  `VerifyProof` throws the same exception at that read, as its XML docs already promise. It does
  not snapshot the rest of the list and return `false`. With equal counts, `VerifyProof` still
  reports `revealedMessages`, because messages are read first and are at least as large. A
  non-ascending index at the crossing read still returns `false`. The docs, FR-5 and the
  changelog will say this.
- **D3. Add a test-only internal ceiling for the index tests.** At the real limit, an index list
  reaches the crossing read only after 536,870,896 elements, a 2 GiB `int[]` snapshot. No
  small-allocation test can reach it through a public method. I will add
  `internal int MaxEncodedLength { get; init; }` to `DefaultBbsCryptoProvider`. It defaults to
  `Array.MaxLength`, is validated in its accessor to `[4, Array.MaxLength]` (L11), and is
  visible only to `NetCrypto.Tests`, the one `InternalsVisibleTo` target. Lowering it can only
  make the provider reject more, and the validation stops it from being raised. One test pins
  the default value. *Alternative:* test indices at the real limit, at about 2 GiB per case,
  which goes against the review's request for small allocations.
- **D4. Test messages at the real limit, without the seam.** A single 1 MiB array is reused 2,047
  times, followed by a tail array sized so that the encoding is exactly `Array.MaxLength`
  (accepted) or one byte over (rejected). The list then throws a sentinel exception on the next
  read. Each test allocates about 2 MiB plus references, and no encoded buffer is allocated.
- **D5. Refresh only the three serde entries to 1.0.230** in a separate commit. Rebuild and test
  the native library against the refreshed lockfile. *Alternative:* pin 1.0.228, which is older
  and well established, but nothing requires a downgrade.

## Plan

- [x] Read the review, issues #43 and #50, FR-5, the provider, the encoder, and the tests. Reproduce
  the audit failure. Create the worktree on the PR head.
- [x] Get approval for this plan (AGENTS.md Task Management §2, L7). Approved by the owner on 2026-12-09, including D3 and D5.
- [x] D1 and D2: move the size check into the provider, check index representability in both index
  readers, simplify `EncodeIndices`, and update the reader comment block.
- [x] D3: add `MaxEncodedLength`, validated in its accessor.
- [x] Replace `BbsEncodingSizeTests` (`NativeFFI`) with public-call tests:
  - Messages at the real limit, for `Sign`, `Verify`, `DeriveProof` and `VerifyProof`. Each test
    asserts the exact `ArgumentException`, its public parameter (`messages` or
    `revealedMessages`), the crossing read's position by read count, and that nothing after it
    is read. Two crossing rows: one byte over the limit, and past `int.MaxValue` (the widening
    case). The adjacent accepted boundary is shown by the sentinel at the next read. Each test
    allocates less than 1 MiB.
  - Indices at a lowered limit of 164 bytes (40 indices), on both proof paths. Tests cover the
    crossing at read 41 with zero message reads in `DeriveProof`, and the accepted boundary at 40.
    At the crossing read, the caller's indexer exception, a range fault (`DeriveProof`) and an
    order fault (`ArgumentException` in `DeriveProof`, `false` in `VerifyProof`) each take
    precedence over the size fault. Another test pins that `VerifyProof` with equal counts
    reports `revealedMessages` and reads no index.
  - A test pins the default limit, and the accessor rejects values outside its range.
- [x] Disconnect each guard and show that the intended assertion fails, in a scratch copy, not in
  the branch. Cover: the message guard, each index guard, a wrong name at each call site, `>=`
  in place of `>`, the dropped `long` widening, the size check moved ahead of the indexer or the
  order check, and a changed default. Record each failing assertion.
- [x] D5: run `cargo update -p serde -p serde_core -p serde_derive`. Run the CI audit with
  cargo-audit 0.23.0 installed in scratch: `cargo audit --file Cargo.lock --deny warnings`. Run
  `cargo build --release --locked` and `cargo test --release --locked`.
- [x] Update the `IBbsCryptoProvider` XML docs (the `DeriveProof` and `VerifyProof` exception
  text and the `VerifyProof` unequal-counts remark), FR-5 "Representable BBS list encodings",
  the `[Unreleased]` changelog (Fixed, plus Security for the lockfile), and the #43 follow-up plan.
- [x] Add lesson L41: a guard placed after a check that implies it cannot fire, and a helper test
  given the name it asserts proves nothing. Promote the rule to the `input-validation-sweep`
  procedure: reach every documented fault through the public method.
- [x] Verify with a warnings-as-errors Release build, the full suite with the native library
  present (`Category!=BbsAbsent`) and absent (`Category!=NativeFFI`), the samples, and the API
  coverage check.
- [x] Run the `input-validation-sweep` and the `adversarial-pass` (bounded brief, L23) on the local
  commits before pushing. Put every fix for a finding back through the pass (L19). The pass
  finished after the push. Its test-gap findings were closed with tests only, each proven by
  mutation.
- [x] Commit (the code, tests and docs, then the lockfile separately), push to the PR #108 head,
  update the PR description, and reply on the review. Keep #43 open for external re-review.
  The owner asked for the push before the adversarial pass finished.

## Out of scope

- The derived-proof output buffer arithmetic (`DeriveProof` `proofBufSize`), tracked in #50.
- Memory for an oversized index list at the real limit stays bounded only by that limit, a
  2 GiB snapshot at most, down from 8 GiB. A tighter bound would change caller-indexer
  precedence, which the review asks us to preserve.

## Review

Commits: `0f038a3` (code, tests, docs) and `1e1564c` (lockfile), on top of `1941916`. All runs
on macOS arm64 with .NET 10. The native library was built from the refreshed lockfile.

- **Native.** `cargo build --release --locked` and `cargo test --release --locked`: 3 of 3
  passed. cargo-audit 0.23.0, the CI pin, installed into scratch: `cargo audit --file Cargo.lock
  --deny warnings` exits 0 on the refreshed lockfile and 1 on the `1941916` lockfile, with
  "3 denied warnings found!". The lockfile diff changes only the three serde versions and
  checksums.
- **Build.** `dotnet build NetCrypto.sln -c Release -warnaserror`: 0 warnings, 0 errors.
- **Native present.** `dotnet test NetCrypto.sln -c Release --no-build --filter "Category!=BbsAbsent"`:
  2,145 library and 21 external-store tests passed, 0 failed. `BbsEncodingSizeTests` alone:
  25 passed in 26 ms.
- **Native absent.** In a scratch copy with no native library, and with a local git repo so that
  SourceLink builds under `-warnaserror`: 0 warnings. `--filter "Category!=NativeFFI"` passed
  1,686 library and 21 external-store tests, and the BBS sample exited 0 through its
  unavailable-mode path.
- **Samples and API coverage.** All 11 samples exited 0. The API coverage check passed.
- **Guard disconnection.** In a scratch copy, a script applied each mutation to the provider and
  ran `BbsEncodingSizeTests`. Every mutation failed at its intended assertion:

  | Mutation | Fails |
  |---|---|
  | M1 message check removed | all 8 crossing rows ("expected `ArgumentException`, found `InvalidOperationException`"), and equal counts (`revealedIndices` reported) |
  | M2–M5 wrong message name at the `Sign`, `Verify`, `DeriveProof` or `VerifyProof` call site | that operation's crossing rows, at `ParamName` |
  | M6 derivation index check removed | `DeriveProof` crossing (the message sentinel thrown instead) |
  | M7 verification index check removed | `VerifyProof` crossing ("no exception was thrown") |
  | M8 both removed (the `1941916` behavior) | both crossing tests |
  | M9–M10 wrong index name at a call site | crossing `ParamName`; for `DeriveProof`, also the range and order rows |
  | M11 `>=` for `>` | all accepted-boundary tests, the crossing read counts (40, not 41), and the precedence rows |
  | M12 message sum computed in `int` | the 4 rows past `int.MaxValue` |
  | M13 index length off by one element | both crossing read counts (42, not 41) |
  | M14–M15 derivation size check moved before the indexer, or before range and order | the precedence rows; before the indexer, also the crossing read count |
  | M16–M17 verification size check moved before the indexer, or before the order check | the indexer row and the out-of-order row; before the indexer, also the crossing read count |
  | M18 default limit `Array.MaxLength - 1` | default pin and the 4 accepted message rows |
  | M19–M20 accessor bound removed | the accessor range test |

- **Second external review.** The [review of `e1f4b8f`](https://github.com/moisesja/crypto-dotnet/pull/108#pullrequestreview-6272498194)
  approved the implementation. It asked for two wording fixes, and both suggestions were applied.
  The `VerifyProof` remark had said an oversized index list throws "whatever the counts". In fact
  equal counts report `revealedMessages`, and an index out of order at the crossing returns `false`.
  The FR-5 sentence about which test fails when a guard is removed was also corrected. The same
  overstatement was also removed from the `ReadAscendingIndices` summary and the changelog. The
  Release build with `-warnaserror` passed, and the BBS subset passed 501 tests.
- **Adversarial pass and NFR-3 sweep.** An independent agent attacked `1e1564c` in a scratch
  copy. It wrote and ran 43 exploit tests and reached all seven attacks in about 15 minutes. It
  found **no defect in the new code**: no bypass to the encoders or native call, no leaked
  exception type, no wrong parameter name, no extra read, no second `Count` read, and no
  enumeration.
  - **Inputs tried.** Lying, changing and `int.MaxValue` counts; a null element at the crossing;
    negative counts; and the indexer exceptions, range faults and order faults at positions 39,
    40 and 41 for both proof methods.
  - **Real-key round trips.** These passed at exact limits of 16, 17 and 19, where the next byte,
    message or index is rejected under the right name.
  - **The seam.** It is assembly-only and validated, and nothing in `src/` sets it. NetCrypto is
    not strong-named, so an assembly named `NetCrypto.Tests` can reach every internal member,
    including this one. Such code already runs in-process, and it can only lower the limit on
    instances it creates. No action.
  - **The lockfile.** Only the three serde entries differ, and nothing else resolves differently.
  - **Docs.** The `1e1564c` `VerifyProof` remark and changelog overstated "whatever the counts".
    `7a58d5d` fixed both, and the pass confirmed the new text matches behavior.
  - **Pre-existing leak, out of scope.** The int-computed `proofBufSize` in `DeriveProof`
    (`DefaultBbsCryptoProvider.cs:457`) leaks `OverflowException` at 67,108,852 messages. At
    67,108,851 it requests 2,147,483,632 bytes, above `Array.MaxLength`, and leaks
    `OutOfMemoryException`. I checked the arithmetic myself. This is the derived-proof sizing
    that [#50](https://github.com/moisesja/crypto-dotnet/issues/50) tracks, and the details were
    added there.
  - **Test gaps, now closed.** Four of the agent's five mutations survived `BbsEncodingSizeTests`.
    MC, Count read twice, was already killed elsewhere in the suite. They were addressed in the
    test commit after `7a58d5d`, with no production change:
    - MD, an index length one byte short: index crossing and acceptance tests now also run at 167
      bytes, which leaves the same remainder modulo 4 as `Array.MaxLength`.
    - ME, no check at position 0: new crossings at the smallest limit, four bytes, for all four
      message parameters and both index parameters.
    - MB, a size check after the snapshot grows: an allocation comparison of a crossing at a
      snapshot growth step with one just before it, for each reader.
    - MA, encoder trailing bytes: a byte-for-byte pin of both encoders.

    `BbsEncodingSizeTests` now has 39 tests. In a fresh scratch copy, all 29 mutations, the
    original 20 plus nine placements of MA, MB, MD and ME, fail at their intended assertion:
    - MD fails only on the new 167-byte rows, with 42 reads instead of 41.
    - MB adds 16,408 bytes for messages and 8,216 for indices, against a limit of 1,024.
    - ME reads 2 elements instead of 1.
    - MA writes 4 extra bytes.

    The Release build with `-warnaserror` was clean. With the native library present, 2,159
    library and 21 external-store tests passed.
