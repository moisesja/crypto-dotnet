# Review PR #136 — draft-05 Blind BBS holder binding (#35)

Read-and-report task. Head under review: `5c5d157`, base `main` at `40b1232`.

- [x] Read the PR title, description, commit message and issue #35's done-when list.
- [x] Read the full diff: Rust FFI, managed provider, key store, P/Invoke, tests, docs, CI.
- [x] Check the FFI boundary: buffer lengths, handle lifetime, zeroization, error mapping.
- [x] Check the managed surface: input validation (NFR-3), NFR-1 type leakage, capability honesty.
- [x] Check test evidence: published vectors vs round-trip parity, the negative tests #35 names.
- [x] Reproduce what the description claims where it is cheap to do so locally.
- [x] Post the review on the PR.

## Review

Posted as a comment review (the `gh` account is the PR author, so GitHub does not allow a
formal change request): <https://github.com/moisesja/crypto-dotnet/pull/136#pullrequestreview-6316703824>,
against `5c5d157`. Verdict: changes requested.

Probes ran in a detached scratch worktree at `5c5d157`, removed afterwards. Nothing was
pushed to the PR branch and the PR's own worktree was only read.

| # | Finding | How it was established |
| --- | --- | --- |
| 1 | `bbs_holder_binding_verify_signature` and `bbs_holder_binding_proof_gen` accept a signature with `e = 0`; the #134 rule is not applied (`holder_binding.rs:210`, `:253`) | Issuer-made `e = 0` blind signature: verify `true`, derive returns a proof, proof verifies. Control `e = 1` accepted. Baseline rejects the same construction. |
| 2 | The store's blind route skips NFR-6.2 (`CapableInMemoryKeyStore.cs:903-918`) | Planted pair with a swapped advertised public key: `SignBbsAsync` throws `Unavailable`, `SignBbsBlindAsync` returns a signature valid only under the real key. |
| 3 | Holder secret and blinding factor are in-memory only, with no import or key-store reference | Read of the interface and PRD text. Raised as a scope question. |
| 4 | Draft-05 vectors pin zkryptium helpers, not the exports; published W3C holder-side check exists but is uncommitted; no wrong-holder presentation test; 4096 cap and most store cases untested | Source read. The W3C holder-side check passed through the export in the scratch worktree (0 / -1 / -1). Wrong-holder presentation returns a proof that fails verification. |
| 5 | Description says seven Rust tests and "stacked on #134"; the head runs 10 and targets `main` | `cargo test --release --locked` at `5c5d157`. |
| 6 | Wrong type name in store errors; quiet-stderr guarantee narrowed instead of tested; no DI registration; #35 is a closing reference; single large commit | Probe output and source read. 15 invalid inputs to the new exports wrote nothing to stderr. |

Not done: the full managed suite was not rerun locally (CI is green on all six checks for
`5c5d157`), and no cross-RID build was attempted.
