# Issue #42 – Quiet BBS FFI errors

Branch `fix/quiet-ffi-errors-issue-42` starts at `0cb8b59`. The owner narrowed the original report on GitHub after the zkryptium 0.9.0 upgrade. At kickoff, FR-5 assigned proof-length validation to the native decoder. The existing managed coverage checks proof-verification results. The remaining deliverables are a repeatable stderr check for the six current exports and a documented unwind and panic-hook policy.

## Plan

- [x] Check the issue discussion, current native boundary, Cargo profile, FR-5, existing tests, CI, and earlier local investigation.
- [x] Obtain milestone plan approval before implementation.
- [x] Add isolated regression coverage to the existing native-enabled CI path. Capture the child process's actual stderr and exit status. Check each export's documented result for representative empty, short, and oversized inputs within its ABI contract. Include successful controls so a missing or incorrect library cannot silently satisfy the assertions.
- [x] Document the decision to retain the native library's diagnostics for unexpected internal panics. Configure the release crate for unwinding and document the difference between ordinary rejected input and an unexpected internal panic. Keep FR-5 and native boundary documentation consistent.
- [x] Prove the capture can fail using a harmless diagnostic in a throwaway build, restore, and rerun. For changes to production validation, separately prove the relevant regression assertions fail with the change reverted.
- [x] Run the locked release native build and tests and native-enabled managed suite. Record library revision, platform, export coverage, and individual assertion outcomes. Obtain independent defensive review and resolve findings.
- [x] Commit the implementation and open PR #130.
- [ ] Record final external approval and the required checks before merging and closing.

## Initial verification at 7628ecb

On macOS arm64, the locked release build of zkryptium 0.9.0 passed all three Rust tests. The new Python test loaded the host release library by absolute path. Its child exited successfully with empty stderr.

| Export | Success control | Quiet error cases |
| --- | --- | --- |
| `bbs_keygen` | 32-byte IKM | Empty and 31-byte IKM |
| `bbs_sk_to_pk` | Derived key equals keygen output | Missing required key |
| `bbs_sign` | Signature over the zero-message encoding | Missing message count |
| `bbs_verify` | Signature verifies | Incomplete message count |
| `bbs_proof_gen` | Generated proof occupies 272 bytes | 271-byte output capacity |
| `bbs_proof_verify` | Generated 272-byte proof verifies | 271- and 273-byte lengths |

A throwaway build emitted a harmless diagnostic at the common FFI entry. Return codes still passed and the parent failed precisely at the empty-stderr assertion. The unchanged branch passed again. This verifies stderr capture on the current library.

The Release solution build passed with zero warnings and zero errors. The native-enabled managed suite passed 2,793 core tests and 49 external-store tests. The independent defensive reviewer checked all ABI declarations, lengths, positive controls, process isolation and policy wording. The native README now limits the catch guarantee to unwinding panics. The external review then identified missing backend rejection coverage, the unsupported shared-hook rationale, and gaps in build and input admission.


## External review revision

The [external review on 7628ecb](https://github.com/moisesja/crypto-dotnet/pull/130#pullrequestreview-6300000406) requested changes. The revision adds an FFI proof minimum and validates the encoded item count against the available length prefixes before reserving storage. The release crate rejects builds with the abort strategy. The README and FR-5 now distinguish quiet validation errors from diagnostics for unexpected library panics and explain the decision to retain those diagnostics. The changelog records the consumer-visible guards under Fixed.

The subprocess exercises backend rejection in each export. Additional fixtures cover an invalidly encoded scalar, an undecodable signature, and mismatched signature and proof headers. The wrapper also rejects a two-message encoding missing its final length-prefix byte. A result assertion reports through the child's stdout so the parent can report the actual stderr independently. Fixed-width pointer arguments always have their full ABI backing storage.

On macOS arm64, five locked Rust tests and 2,842 native-enabled managed tests passed, and the Release solution build emitted zero warnings. The six-export check passed using the default host build and the explicit `target/aarch64-apple-darwin/release/libzkryptium_ffi.dylib` path. A separate abort-configured build stopped at the crate's unwind requirement.

For each admission guard, a throwaway current-dependency build independently verified both the threshold and the call site.

| Boundary | Direct admission assertion | Export call-order control |
| --- | --- | --- |
| Proof minimum | Admitting one byte below the minimum failed the slice test | A harmless marker at decoder entry for a 271-byte fixture stayed silent with the guard. Bypassing the guard preserved the return code and failed the stderr assertion. |
| Count fits length prefixes | Removing the budget check failed on two declared entries with seven available prefix bytes | A harmless marker immediately before reservation stayed silent with the guard. Bypassing that check preserved the return code and failed the stderr assertion. |

These checks used zkryptium 0.9.0. Historical decoder behavior was established by the external review. The second independent defensive review inspected ABI lengths, admission order, unwind handling and release-matrix selection. Its finding that helper tests alone miss caller bypasses led to the two export-level controls above.

The release workflow checks its explicit target artifact before uploading it on linux-x64, osx-arm64 and win-x64. The linux-arm64 and osx-x64 jobs cross-compile, and retain their existing packaging and checksum checks. The matching macOS arm64 command ran locally. Final-revision GitHub checks and external approval are pending.

## External re-review of 42d6050

The reviewer found no blocking production defects and requested stronger coverage of short inputs at the export. The subprocess now checks an absent proof with a valid public key and valid message and index encodings. The check observed the documented error code and empty stderr on both macOS arm64 release library paths. All five locked Rust tests and all 186 managed proof-length tests passed. The managed test commentary describes the wrapper's minimum and the decoder's scalar-length check. FR-5 distinguishes the managed encoder from callers that supply their own native message buffers. This follow-up changes tests and documentation only.
