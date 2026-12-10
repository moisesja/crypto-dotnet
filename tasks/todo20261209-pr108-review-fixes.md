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
- [ ] D1 and D2: move the size check into the provider, check index representability in both index
  readers, simplify `EncodeIndices`, and update the reader comment block.
- [ ] D3: add `MaxEncodedLength`, validated in its accessor.
- [ ] Replace `BbsEncodingSizeTests` (`NativeFFI`) with public-call tests:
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
- [ ] Disconnect each guard and show that the intended assertion fails, in a scratch copy, not in
  the branch. Cover: the message guard, each index guard, a wrong name at each call site, `>=`
  in place of `>`, the dropped `long` widening, the size check moved ahead of the indexer or the
  order check, and a changed default. Record each failing assertion.
- [ ] D5: run `cargo update -p serde -p serde_core -p serde_derive`. Run the CI audit with
  cargo-audit 0.23.0 installed in scratch: `cargo audit --file Cargo.lock --deny warnings`. Run
  `cargo build --release --locked` and `cargo test --release --locked`.
- [ ] Update the `IBbsCryptoProvider` XML docs (the `DeriveProof` and `VerifyProof` exception
  text and the `VerifyProof` unequal-counts remark), FR-5 "Representable BBS list encodings",
  the `[Unreleased]` changelog (Fixed, plus Security for the lockfile), and the #43 follow-up plan.
- [ ] Add lesson L41: a guard placed after a check that implies it cannot fire, and a helper test
  given the name it asserts proves nothing. Promote the rule to the `input-validation-sweep`
  procedure: reach every documented fault through the public method.
- [ ] Verify with a warnings-as-errors Release build, the full suite with the native library
  present (`Category!=BbsAbsent`) and absent (`Category!=NativeFFI`), the samples, and the API
  coverage check.
- [ ] Run the `input-validation-sweep` and the `adversarial-pass` (bounded brief, L23) on the local
  commits before pushing. Put every fix for a finding back through the pass (L19).
- [ ] Commit (the code, tests and docs, then the lockfile separately), push to the PR #108 head,
  update the PR description, and reply on the review. Keep #43 open for external re-review.

## Out of scope

- The derived-proof output buffer arithmetic (`DeriveProof` `proofBufSize`), tracked in #50.
- Memory for an oversized index list at the real limit stays bounded only by that limit, a
  2 GiB snapshot at most, down from 8 GiB. A tighter bound would change caller-indexer
  precedence, which the review asks us to preserve.

## Review

_To be filled in with commands and results._
