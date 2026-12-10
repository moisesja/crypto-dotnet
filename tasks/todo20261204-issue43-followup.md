# PR #102 follow-up for issue #43

The approved 1.10.0 plan covers BBS argument attribution and representable
encoding sizes. This follow-up starts from `61723a5` in an isolated worktree.
[External review](https://github.com/moisesja/crypto-dotnet/pull/102#pullrequestreview-6197485813)

- [x] Verify the review, the open #43 and #50 acceptance criteria, and FR-5/NFR-3.
- [x] Carry the public parameter name through the message and index size checks.
  Bound the encoded byte arrays by `Array.MaxLength`. Preserve the single-read
  snapshots and the proof verification work limit. The proof output buffer is
  tracked in #50.
- [x] Complete BBS XML exception documentation, update FR-5 and the changelog,
  and correct the original #43 verification record.
- [x] Verify the size boundary by testing arithmetic without allocating encoded
  buffers. Run the existing BBS validation cases and both native test modes.
  Obtain an independent defensive source review and record its scope.
- [x] Record the follow-up in a named branch and clarify #50's criterion.
- [ ] Record the follow-up PR and hosted checks in the milestone plan.
- [ ] Obtain external review on the final implementation PR before merge
  and issue closure.

## Review

- The message reader validates the aggregate size as it reads the snapshot.
  In signing, message validation now precedes native public-key derivation.
  In proof verification, an oversized encoding is a message argument fault
  discovered during the existing message-first read. Index ordering and the
  verification work limit still govern the native call.
- Release build passed with warnings treated as errors. Restore used cached
  packages with NuGet audit disabled for the local offline run.
- `FullyQualifiedName~Bbs&Category!=BbsAbsent` passed 461 tests, covering
  absent and malformed arguments, public argument names, inconsistent lists,
  index ordering, proof-size and work-limit cases, and published vectors.
  Full Release with `Category!=BbsAbsent` passed 2,108 tests (2,087 library and
  21 external-store). Full Release with `Category!=NativeFFI` passed 1,694
  tests (1,673 library and 21 external-store). The BBS absence-mode sample
  exited successfully. All 11 native-present samples and the API coverage
  check passed. The locked offline Rust build and all three Rust tests passed.
- All five pure arithmetic tests passed. In a scratch copy, rejecting the
  maximum itself failed the exact-boundary test. Four public-call routing
  tests passed with a reduced test-only encoding ceiling and ordinary short
  inputs. All four failed at the expected exception assertion with the real
  encoding ceiling restored because the short inputs fit.
- An independent defensive source review checked parameter routing, validation
  precedence, integer narrowing, wire compatibility and documentation. It
  found no blocking defects and identified the signing fault precedence and
  the need to cover a value above `int.MaxValue`. The review was static.
- [Issue #50](https://github.com/moisesja/crypto-dotnet/issues/50) now requires
  the public method's own parameter name. Derived proof-output sizing remains
  part of #50.
- The [external review of PR #108](https://github.com/moisesja/crypto-dotnet/pull/108#pullrequestreview-6271192990)
  found that no caller could reach the index size check in `EncodeIndices`. It also found
  that the five committed tests could not detect wrong attribution. The scratch-only
  public-call checks above are replaced by committed tests. See
  [the PR #108 follow-up](todo20261209-pr108-review-fixes.md).
