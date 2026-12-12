# Issue #52 · BBS signature verification on receipt

- [x] Start the issue branch from #133 at `3f8bbee` and read the issue, its follow-up and FR-5.
- [x] Choose holder verification on receipt. Record the decision and its measured cost in FR-5.
- [x] Check how dataproofs-dotnet uses the primitive and record the downstream receipt gap.
- [x] Align FR-5, the public XML documentation and the README with the draft-15 receipt and
      storage guidance. The follow-up also covers signature decode and the zero-scalar case.
- [x] Open [PR #134](https://github.com/moisesja/crypto-dotnet/pull/134), now targeting `main`.
- [ ] Record final external approval and CI before landing and closing issue #52.

## Review

The initial revision documented the receipt requirement. The external review at `e152fae`
found that the zero-scalar description applied only to an altered signature and that the
cited downstream derivation check used an embedded key. The decision and corrected contract
are in FR-5. The [follow-up plan](todo20261212-pr134-findings.md) records implementation and
verification. [Review of `e152fae`](https://github.com/moisesja/crypto-dotnet/pull/134#pullrequestreview-6313374022)
