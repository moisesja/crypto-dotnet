# Issue #42 – Quiet BBS FFI errors

Branch `fix/quiet-ffi-errors-issue-42` starts at `0cb8b59`. The owner narrowed the original report on GitHub after the zkryptium 0.9.0 upgrade. FR-5 assigns proof-length validation to the native decoder. The existing managed coverage checks proof-verification results. The remaining deliverables are a repeatable stderr check for the six current exports and a documented unwind and panic-hook policy.

## Plan

- [x] Check the issue discussion, current native boundary, Cargo profile, FR-5, existing tests, CI, and earlier local investigation.
- [x] Obtain milestone plan approval before implementation.
- [x] Add isolated regression coverage to the existing native-enabled CI path. Capture the child process's actual stderr and exit status. Check each export's documented result for representative empty, short, and oversized inputs within its ABI contract. Include successful controls so a missing or incorrect library cannot silently satisfy the assertions.
- [x] Document the decision to preserve the host's panic hook. Configure the release crate for unwinding and document the difference between ordinary rejected input and an unexpected internal panic. Keep FR-5 and native boundary documentation consistent.
- [x] Prove the capture can fail using a harmless diagnostic in a throwaway build, restore, and rerun. For changes to production validation, separately prove the relevant regression assertions fail with the change reverted.
- [x] Run the locked release native build and tests and native-enabled managed suite. Record library revision, platform, export coverage, and individual assertion outcomes. Obtain independent defensive review and resolve findings.
- [ ] Commit, open the issue PR, and record the final externally approved revision, review link, and required checks before merging and closing.

## Acceptance evidence and review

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

The Release solution build passed with zero warnings and zero errors. The native-enabled managed suite passed 2,793 core tests and 49 external-store tests. The independent defensive reviewer checked all ABI declarations, lengths, positive controls, process isolation and policy wording. The native README now limits the catch guarantee to unwinding panics. Cross-platform CI and external approval are pending.
