# Issue #51 — Upgrade zkryptium to 0.9.0: forged BBS proofs verify (identity Abar/Bbar)

- Branch: `fix/zkryptium-090-issue-51` (worktree `.claude/worktrees/issue-51`, from `origin/main` @ `f72aec3`)
- Status: **Phase 2 — implemented, verified locally and adversarially; PR opened from the final head.**
  Plan approved by the owner with OD1 = (a) guard, OD2 = docs only, OD3 = leave to #47, OD4 as
  written, OD5 = README truthful (the CI audit job and the DeriveProof follow-up are the owner's to
  file).
- Governing requirements: FR-5 (BBS provider), NFR-3 (input validation), NFR-6 (the FFI is a trust
  boundary), FR-20/21/22 (native build and packaging), `netcrypto-prd.md` §8 per-release hygiene,
  lessons L12, L16, L18–L20, L24, L28.
- Phase 1 probes (scratch, not in the repository), under
  `/private/tmp/claude-501/-Users-moises-Projects-crypto-dotnet/02692e24-c025-475d-b8f9-26345564ef9d/scratchpad/`:
  `issue51-forge/` (C# forger + behaviour probe against NetCrypto), `issue51-ffi090/` (copy of the
  FFI crate with only the dependency line changed to 0.9), `issue51-dbcheck/` (second
  implementation), `issue51-fixtures-061.txt` / `-090.txt`, `issue51-behavior-061.*` / `-090.*`.

## Phase 1 findings

1. **The forgery works against NetCrypto's own build.** A C# forger that sees only the public key
   builds a proof with `Abar = Bbar = Identity_G1` (choose `D = k·Bv`, `T1 = r1^·D`,
   `T2 = s·Bv + Σ m^_j·H_j`, hash for `c`, solve `r3^ = (s − c)/k`). Through the public
   `DefaultBbsCryptoProvider.VerifyProof` on `main` (zkryptium 0.6.1) it returns **true** for
   attacker-chosen disclosed messages over 0, 1, 3, 4, 5 and 10 signed messages, with and without
   header and presentation header, under a freshly generated key and under the draft-10 §8.4.1
   key. Against the 0.9.0 build every one returns **false**. Every forger building block matches
   published bytes: `create_generators` = §8.4.3, `map_to_scalar` = §8.4.2, `calculate_domain` and
   `ProofChallengeCalculate` = the domain and challenge of three published proofs' traces.
2. **Every published version is affected.** All 11 tags (`v1.0.0-preview.1` … `v1.7.1`) lock
   zkryptium 0.6.1, and `bbs_proof_verify` in `lib.rs` is byte-identical at
   `v1.0.0-preview.1`, `v1.7.1` and `main`.
3. **No output byte changes.** Same inputs to both builds give byte-identical output: a digest
   over 300 random keygen / sk→pk / sign cases (0–11 messages, empty and non-empty headers)
   matches. Proofs cross-verify in both directions (0, 1, 2, 3, 10, 64 messages, including
   reveal-nothing). Both builds give the expected result for all 25 CFRG BLS12-381-SHA-256
   fixtures (signature001–010, proof001–015), and the three valid signatures are byte-equal to the
   fixture on both. zkryptium's bundled plain-BBS fixture data (61 files) is byte-identical between
   0.6.1 and 0.9.0. **The whole existing suite (1,515 tests, including the #33 empty-shape
   vectors and the §8.4.1 KeyGen fixture) passes against the 0.9.0 library.** The test host was
   proven to load that exact file: removing it made the BBS tests fail.
4. **The FFI compiles unchanged against 0.9.0** with no warnings, and its three crate tests pass.
   It uses only `KeyPair::generate`, `BBSplusSecretKey/PublicKey::from_bytes`, `Signature::sign/
   from_bytes/verify` and `PoKSignature::proof_gen/from_bytes/proof_verify`, none of which changed
   signature. Error mapping (`.ok()?` → `-1`) and `catch_unwind` are untouched. The 0.6.1 stdout
   prints (`serialize` on an empty slice) were never reachable on this path: its only plain-BBS
   call always has ≥ 2 elements.
5. **The 0.9.0 tree compiles for all five release targets on toolchain 1.95.0** (MSRV 1.88).
   aarch64-apple-darwin: build and test. x86_64-apple-darwin: cdylib linked, crate tests pass under
   Rosetta. x86_64/aarch64-unknown-linux-gnu and x86_64-pc-windows-msvc: full codegen as a
   staticlib exporting all six `bbs_*` symbols (no foreign linker locally). The crate has no C
   build scripts.
6. **`cargo audit`.** The 0.6.1 lock carries RUSTSEC-2026-0387 (`crypto-bigint 0.5.5`, timing
   variability; reachability not checked) and RUSTSEC-2026-0097 (`rand 0.8.5`). The 0.9.0 lock
   (70 crates) audits clean. **The FFI README says `cargo audit` runs in CI with
   `--ignore RUSTSEC-2026-0097`. No workflow runs `cargo audit`**, so that claim was false before
   this change.
7. **0.9.0 behaviour changes visible through the public API** (measured; probe output in the
   scratchpad):

   | Input | 0.6.1 (≤ 1.7.1, `main`) | 0.9.0 | digitalbazaar 3.1.0 |
   |---|---|---|---|
   | Forged proof, `Abar = Bbar = identity` | **true** | false | throws "Invalid point" |
   | Honest proof with `Abar`, `Bbar` or `D` = identity | false | false | — |
   | `VerifyProof` idx `[2,0]`, msgs `[m2,m0]` (pairs, unsorted) **A** | false | **true** | false |
   | `VerifyProof` idx `[2,0]`, msgs `[m0,m2]` (msgs ascending) **B** | **true** | false | false |
   | idx `[0,0]` with one message `[m0]` | **true** | false | throws |
   | idx `[0,2,2]`, msgs `[m0,m2]` | **true** | false | — |
   | proof + 1 or 31 trailing bytes (#41) | **true** | false | — |
   | proof cut to 0 / 1 / 100 / 239 bytes (#42) | false, Rust panic text on stderr | false, stderr silent | — |
   | `Sign` with secret key 0 | 80-byte signature | `CryptographicException` | — |
   | `Verify` / `VerifyProof` under the identity public key (zero-key artifacts) | **true** / **true** | false / false | — |
   | `DeriveProof` under the identity public key | 336-byte proof | `CryptographicException` | — |
   | Signature with `A` = identity: `Verify` / `DeriveProof` | false / 368-byte proof | false / `CryptographicException` | — |
   | `DeriveProof` idx `[2,0]` | 336 B (same as `[0,2]`) | same | — |
   | `FromPrivateKey(Bls12381G2, 0)` | `ArgumentException(privateKey)` (blst) | same | — |
   | `FromPublicKey(Bls12381G2, identity)` | accepted (length check only) | same | — |

   0.6.1's `proof_verify` sorts and de-duplicates the **indices** but not the **messages**. That is
   why B and the repeat rows verified. #49's table does not show this: it tested only A. 0.9.0
   sorts index/message **pairs** and rejects repeats. digitalbazaar uses the indices as given, so it
   accepts only ascending input, and so does the draft (§3.5.4, unchanged in draft-15).
8. **Related issues under 0.9.0** (reported, not closed): #41's symptom (trailing bytes) and #42's
   `VerifyProof` symptom (panic text on stderr) are fixed at the source: `from_bytes` requires
   exactly `144 + 32·k` bytes with `k ≥ 4`. Each still has its own Done-when (tests by revert,
   parser audit, the other five exports, panic-hook decision). #47 gains the zero key: it now
   throws `CryptographicException` as `r` and above already do. #49 is discussed under OD1.
9. **Draft-15 and proof generation.** §3.6.3: "when the prover receives a BBS signature from the
   issuer, it MUST run the signature verification algorithm"; re-validating before every
   presentation is RECOMMENDED. Document history -15: "Elevation of signature verification prior
   to proof generation to a MUST from RECOMMENDED to insure unlinkability". zkryptium 0.9.0 leaves
   it to the caller. dataproofs-dotnet already calls `Verify` before `DeriveProof`.
10. **Downstream.** dataproofs-dotnet pins NetCrypto **1.7.1** (vulnerable until it moves to
    1.8.0). Its bbs-2023 verifier passes the holder's `SelectiveIndexes` with messages it rebuilt
    in ascending order (shape B). Honest derivation builds the indexes ascending, so honest flows
    are unchanged. A proof whose selective indexes were permuted or repeated used to verify and now
    does not. Proofs with appended bytes no longer verify either.

## Decisions made (alternative rejected, and why)

- **`Cargo.toml`: `zkryptium = "0.9"`, lock pinned to 0.9.0 by `cargo update -p zkryptium`.**
  Rejected `"=0.9.0"`: the lock plus `--locked` in `build.yml` and `release.yml` already pins the
  build, the caret already excludes every vulnerable release, and an exact pin would block 0.9.x
  security patches. Rejected a full `cargo update`: it would move crates this fix does not need.
- **Keep zkryptium's default features** (`bbsplus`, `bbsplus_blind`, `bbsplus_nym`, as with
  0.6.1). Rejected `default-features = false`: the blind and nym features add code, not crates,
  LTO drops what the six exports do not reach, and #35/#36 will need them.
- **No change to `lib.rs`.** It compiles unchanged and its error mapping holds. A silent panic
  hook is #42's decision.
- **No managed identity check in addition to 0.9.0.** Rejected: it duplicates a check the
  backend now runs on every path. It would only defend against a different native binary than
  the one built from the lock, which is outside the threat model. It would also make the
  regression test's genuineness two-dimensional, since the test would pass under 0.6.1 unless both
  layers were reverted. Future backend regressions are caught by the forgery test, which CI runs
  on three OS legs against the binary built from the lock. (The owner can override: it is three
  48-byte comparisons in `VerifyProof` plus one 96-byte comparison per public key, and the test
  layout would gain an FFI-level test.)
- **The forgery is built per test run from the public key, in C#, not pinned as a vector.** A
  pinned forged proof shows one forgery against one key. Building it per run covers fresh keys
  and attacker-chosen messages. Nethermind.Crypto.Bls, already a transitive test dependency,
  provides `HashTo`, `Mult`, `Add`, `Compress` and decoding. **Non-vacuity is proven on every run,
  not only at revert time:** the test checks the forgery against a managed implementation of the
  draft-10 ProofVerify equations without the identity check (`T1'`, `T2'`, `c' == c`, with
  `Abar`/`Bbar` the identity encoding, so the pairing holds trivially). The forger's building
  blocks are pinned to draft-10 published bytes.
- **No Rust-level forgery test.** One forger, not two; the C# test exercises the native path on
  all three CI legs.
- **#41, #42, #47 and #49 stay open.** The report and the CHANGELOG say what 0.9.0 changes for
  each.
- **CFRG signature/proof fixtures are not added to the suite** (#44's scope). They are re-run as
  Phase 2 evidence through the scratch probe.
- **PRD:** the PRD names no zkryptium version today. FR-5 gains the pin (zkryptium ≥ 0.9.0, and
  why) and the identity-rejection contract with its acceptance criteria. `netcrypto-concept.md`'s
  "zkryptium 0.6" becomes 0.9.

## Owner decisions (with recommendation)

- **OD1 — Index order in `VerifyProof`.** 0.9.0 flips both A and B (table above), so no choice
  keeps every 1.7.x result short of copying 0.6.1's bug. **Recommended: (a)** a managed check in
  `VerifyProof` that returns `false` unless `revealedIndices` is strictly ascending. It is checked
  as each index is read, with no extra read and no allocation (L28). It keeps A at `false` as in
  1.7.x, matches the draft and digitalbazaar on every input measured, and leaves #49 to decide
  `DeriveProof` and false-versus-throw. The B and repeat changes are forced by 0.9.0 either way.
  (b) Adopt 0.9.0 (A becomes `true`): no code, but it diverges from the draft and the second
  implementation and in effect settles #49 as "normalize". (c) Leave it to #49: for 1.8.0 that
  is (b).
- **OD2 — `DeriveProof` verifying the signature first (draft-15 MUST).** **Recommended: no code
  change in this PR.** Update the XML docs, README and PRD to cite the draft-15 requirement: the
  holder must `Verify` on receipt, for unlinkability. Also note that 0.9.0 now refuses an
  identity-`A` signature in `DeriveProof`. A verify-first `DeriveProof` costs a pairing per
  derivation. It also reverses FR-5's documented and pinned "Success ≠ validity" behaviour
  (`DeriveProof` returns a proof that fails `VerifyProof`): that is a documented-behaviour change
  better made in its own issue. The pinned draft-10 says RECOMMENDED. If you want it, I suggest a
  follow-up issue.
- **OD3 — `Sign` with the zero secret key** now throws `CryptographicException` instead of
  returning a signature that only the identity key verified. **Recommended: leave it to #47**,
  which already owns the zero key and the `≥ r` range, so one guard ships with one exception type.
  The CHANGELOG states the new behaviour plainly. Alternative: add the zero-key
  `ArgumentException(privateKey)` here. That is NFR-3-correct now, but it splits #47's guard
  across two PRs.
- **OD4 — Release prep for 1.8.0** (owner-decided version; checked against PRD §8 and L16).
  SemVer: minor is right because of #32 (new public `IRandomSource` surface) and #33 (newly
  accepted inputs). #51 by itself is patch-class: it restores `VerifyProof`'s documented meaning,
  and every row that changes in the table is input outside the draft's contract. This PR will:
  1. set `NetCryptoVersion` to `1.8.0` in `Directory.Build.props`;
  2. turn `## [Unreleased]` into `## [1.8.0] - <date of the final pre-merge commit>`, with
     `### Security` **first**, followed by the existing #32/#33 Added/Changed/Fixed entries
     (plus the #51 behaviour-change entries), and leave an empty `## [Unreleased]` above it;
  3. set the footer links to `[Unreleased]: …/compare/v1.8.0...HEAD` and
     `[1.8.0]: …/compare/v1.7.1...v1.8.0`;
  4. **promote `PublicAPI.Unshipped.txt` into `PublicAPI.Shipped.txt`** (#32's seven lines; §8
     requires it for a tagged release, and the owner tags right after the merge), leaving
     Unshipped as `#nullable enable` only.

  No tag, release or publish. Anything merged after this PR and before the tag would land inside
  1.8.0's code but outside its CHANGELOG section, so the tag should follow this merge directly
  (#41's agent is already paused).
- **OD5 — `cargo audit` in CI.** I will rewrite the FFI README's audit section truthfully: the
  0.9.0 tree audits clean, and audit is run by hand when `Cargo.lock` changes. Whether to add a CI
  audit job is yours; I suggest its own issue, since a live advisory database can fail a build
  without any change in the repo.

## Plan

### A. Native
- [x] A1 `native/zkryptium-ffi/Cargo.toml`: `zkryptium = "0.9"`; `cargo update -p zkryptium`. The
      lock diff should match the scratch copy (zkryptium 0.6.1→0.9.0, bls12_381_plus
      0.8.18→0.10.0, rand 0.8.5→0.10.4, sha2 0.10→0.11, elliptic-curve 0.13→0.14, crypto-bigint
      0.5.5→0.7.11, sha3→shake; normal tree 60→74 crates).
- [x] A2 `cargo build --release --locked` + `cargo test --release --locked`; `cargo audit` clean.

### B. Managed (only if OD1 = a)
- [x] B1 `DefaultBbsCryptoProvider.VerifyProof`: strictly-ascending check on `revealedIndices`,
      made as each index is read (in `ReadIndices`' verification mode). Return `false` on a
      violation. Messages are still read first, so the order of faults is unchanged and a `null`
      message still throws.
- [x] B2 XML docs on `IBbsCryptoProvider.VerifyProof` / `DeriveProof`: the order rule (OD1),
      what is rejected (identity points, identity key), the draft-15 note (OD2), and that
      `DeriveProof` throws `CryptographicException` for an identity-`A` signature or the identity
      key.

### C. Tests — new `tests/NetCrypto.Tests/Crypto/BbsIdentityForgeryTests.cs` (+ test-only forger)
- [x] C1 Forger pins against draft-10 published bytes (managed only, no `NativeFFI` trait, so
      they run on all four legs): `create_generators(11)` = §8.4.3; `map_to_scalar` = §8.4.2;
      `calculate_domain` = §8.4.4.1; `ProofChallengeCalculate` over §8.4.5.3's `Abar/Bbar/D` and
      trace `T1/T2/domain` = the proof's last 32 bytes.
- [x] C2 Non-vacuity: each forged proof satisfies the draft-10 ProofVerify equations, checked by
      a test-side implementation without the identity check, and its `Abar`/`Bbar` are the
      identity encoding.
- [x] C3 **Regression:** `VerifyProof` returns `false` for forged proofs over (L, revealed) ∈
      {(3,{0,2}), (1,{0}), (0,∅), (5,∅), (10,{3,7})}, with header/ph and with both empty, under a
      freshly generated key (the forger receives only `PublicKey`) and under the §8.4.1 key.
- [x] C4 Identity public key: a signature under the identity key built by hand from public data
      (`A = B·e⁻¹`), since 0.9.0 refuses to sign with key 0. `Verify` → false;
      `DeriveProof` → `CryptographicException`; `VerifyProof` of a forged proof under the identity
      key → false.
- [x] C5 Identity `A` in an honest signature: `Verify` → false, `DeriveProof` →
      `CryptographicException`. Identity `D` in an honest proof: `VerifyProof` → false. These are
      coverage, not regressions; the identity-`A` `DeriveProof` row is the one that changes.
- [x] C6 (if OD1 = a) Order tests at `VerifyProof`: canonical true; A, B, a descending triple
      and repeats false.
- [x] C7 **Prove each regression test genuine:** restore `Cargo.toml` and `Cargo.lock` from
      `origin/main` (0.6.1), rebuild, check the test output's dylib hash, and run. C3, C4 and the
      identity-`A` `DeriveProof` case should fail at the intended assertion, because the forgery
      verifies; C1/C2 should stay green. Restore and confirm green. For C6: remove B1 on 0.9.0,
      and the A-shape test should fail. Record names and messages.

### D. Docs
- [x] D1 README: conformance table and terminology note → zkryptium 0.9. A short note that
      verification rejects identity points, with a pointer to the CHANGELOG Security entry. The
      order rule (OD1) and the draft-15 note (OD2) go in the BBS section.
- [x] D2 `native/zkryptium-ffi/README.md`: rewrite the security-audit section (OD5).
- [x] D3 `netcrypto-prd.md` FR-5: change item 8 (zkryptium ≥ 0.9.0; identity-rejection
      contract; order rule if OD1 = a); new ACs for C1–C7; draft-15 note in the
      "Success ≠ validity" bullet; test-vector index row.
- [x] D4 `netcrypto-concept.md` risk row: "zkryptium 0.6" → "zkryptium 0.9".
- [x] D5 CHANGELOG `### Security`: the forgery (all versions ≤ 1.7.1, who can exploit it: anyone
      with only the issuer public key; impact; upgrade). Also identity key and identity `A`, and the
      dependency advisories cleared. Plus the behaviour-change entries from the table: order (per
      OD1), repeats, trailing bytes (#41), stderr (#42), zero-key `Sign` (#47), `DeriveProof`
      identity cases.

### E. Release prep — OD4 items 1–4

### F. Verification (definition of done, AGENTS.md §4, protocol Phase 2)
- [x] F1 Everything `build.yml` runs, locally: native build + `cargo test`; `dotnet build
      -warnaserror`; the suite native-present (`Category!=BbsAbsent`) and BBS-absent
      (`Category!=NativeFFI`, no native library); all samples; the API coverage check.
- [x] F2 Five RIDs: osx-arm64 natively; osx-x64 cdylib + `cargo test` under Rosetta;
      **linux-arm64 in the cached arm64 `mcr.microsoft.com/dotnet/sdk:10.0` container**
      (install rustup 1.95.0, `cargo build/test --locked`, then the full managed suite); linux-x64
      and win-x64 build + test + suite on the CI legs. Staticlib codegen for the two non-host
      targets as already done.
- [x] F3 Byte-equality evidence on the final build: the scratch probe's CFRG fixture set,
      digest and cross-version proofs; `tools/bbs-cross-check` check mode (`npm ci
      --ignore-scripts`), with `bbs-empty-shapes.json` unchanged.
- [x] F4 `adversarial-pass` as a fresh blocking subagent, time-boxed (about 45 min, 60 max) with
      ordered attacks: the forgery class at `VerifyProof`/`Verify`/`DeriveProof` (identity `Abar`,
      `Bbar`, `D`, identity `A`, identity key, alone and combined); non-canonical identity
      encodings (infinity flag with stray bits, uncompressed flag); off-subgroup points; zero
      `e^`/`r^`/`c`; bypasses of B1; stderr capture on malformed input to the four methods;
      `catch_unwind` still reached. Fix or argue down; re-run on fixes (L19).
- [x] F5 `input-validation-sweep` over the four BBS methods' changed behaviour (B1; zero key
      noted as #47).
- [x] F6 Downstream: pack 1.8.0 locally (osx-arm64 native) into a local feed; in a **scratch copy**
      of dataproofs-dotnet, point `NetCrypto` at it and run `DataProofsDotnet.Rdfc.Tests`.
- [ ] F7 Fill in the Review section below; commit by name on the branch; open the PR only after
      the adversarial rounds are committed (L21); `Closes #51`; CI green on all four jobs.

## Acceptance evidence mapped to the issue's "Done when"

| Done when | Evidence |
|---|---|
| Depends on 0.9.0, `Cargo.lock` pins it; builds for all five targets | A1/A2; F2 (osx-arm64 and osx-x64 locally, linux-arm64 in Docker, linux-x64 and win-x64 on CI) |
| Regression test builds a forged proof and `VerifyProof` rejects it; proven against 0.6.1 | C2, C3, C7 (Phase 1 probe: true on 0.6.1, false on 0.9.0) |
| Every pinned BBS vector passes byte for byte | full suite (§8.4.1 KeyGen, `bbs-empty-shapes.json`); `tools/bbs-cross-check`; plus the CFRG set and the 300-case digest (F3) |
| Each visible 0.9.0 change kept out of the API or documented | table above → B1/C6 (OD1), D5, D3, D1 |
| Adversarial pass covers the forgery class at the three methods | F4 |
| CHANGELOG Security entry; version 1.8.0 ready to tag | D5, OD4 |
| PRD and README name the zkryptium version | D1, D3 (the PRD names none today; FR-5 gains it), D4 |

## Risks and what is not verified

- linux-arm64 was linked and run in Phase 2 (Docker, see Review). linux-x64 and win-x64 are only
  compiled locally; they link and run on CI.
- osx-x64 managed tests cannot run here (no x64 .NET runtime); FR-22 already covers that RID by
  binary presence and checksum.
- `release.yml` is not exercised before the owner's tag.
- zkryptium 0.9.0 is two days old. Its BBS-equivalence claim is checked (finding 3), not trusted.
- Whether RUSTSEC-2026-0387 was reachable from the 0.6.1 build is not checked; the CHANGELOG
  will say only that the advisory is gone.
- `FromPublicKey(Bls12381G2, …)` accepts any 96 bytes, including the identity. Unchanged here; a
  G2 point check at import would be its own issue.
- An identity-key proof that satisfies the equations must have `Bbar` = identity (with `W = 0`,
  the pairing forces it), so 0.9.0's public-key check is never the only thing rejecting one at
  `VerifyProof`. The tests cannot isolate it, and the docs will not claim they do.

## Review

All on macOS arm64 unless stated. Scratch paths are under
`/private/tmp/claude-501/-Users-moises-Projects-crypto-dotnet/02692e24-c025-475d-b8f9-26345564ef9d/scratchpad/`.

### Deviations from the approved plan
- **C4/C5, `DeriveProof` under the identity key or with identity `A`:** the plan said "→
  `CryptographicException`". The tests instead assert "the same exception type as for a key (or
  signature) that does not decode". That exception type may itself be an NFR-3 question (#41,
  #47), and AGENTS.md forbids pinning a contract violation. The relative assertion still fails
  on 0.6.1, where a proof was returned. The XML docs, README and PRD use the same wording.
- **Lessons:** L29 was added (the adversarial finding F1 below).
- No change to public API, scope or any owner decision.

### Native (A1, A2)
- `zkryptium = "0.9"`; `cargo update -p zkryptium`. The lock is byte-identical to the Phase 1
  scratch lock.
- `cargo build --release --locked`: no warnings. `cargo test --release --locked`: 3/3.
- `cargo audit`: 70 crates, nothing reported.

### Managed (B1, B2)
- `ReadAscendingIndices` is used by `VerifyProof`; `ReadIndices` (used by `DeriveProof`) lost
  its nullable parameter and is otherwise unchanged.
- The interface XML docs are updated.

### Build and suites (F1)
- `dotnet build NetCrypto.sln -c Release -warnaserror`: clean.
- Native present (`Category!=BbsAbsent`): NetCrypto.Tests **1534/1534**, NetCrypto.ExternalStore.Tests **21/21**. That is the 1494 existing tests plus the 40 new ones.
- BBS-absent: run from a fresh clone of the head with no native library built (`issue51-absent/`). The clone's `origin` was set to the GitHub URL, because SourceLink rejects a local path.
  - Build clean; `Category!=NativeFFI`: **1351 + 21** pass, including the 12 managed-only forger pins.
  - The BBS sample exits 0 through its unavailable-mode path.
- All 11 samples exit 0 with native present.
- API coverage check: OK.

### Genuineness (C7)
Each revert was checked by hashing the test output's dylib.

| Build | Hash | Result |
|---|---|---|
| zkryptium 0.6.1 (`Cargo.toml`/`Cargo.lock` from `origin/main`) | `7a5afcce…` | **11 fail, 29 pass** |
| 0.6.1 with the order guard removed | | 5 fail |
| 0.9.0 with the order guard removed | `7ff2f5c1…` | 5 fail |
| Guard and 0.9.0 restored | `7ff2f5c1…` | 1534/1534 |

- **0.6.1 failures:** each fails at its own assertion, either "expected False, found True" or "expected an exception, a proof was returned". The 11 are:
  - the 6 `VerifyProof_RejectsAProofForgedFromThePublicKeyAlone` shapes;
  - `…UnderTheDraft10PublicKey`;
  - `Verify_RejectsASignatureUnderTheIdentityPublicKey`;
  - `VerifyProof_RejectsAProofForgedUnderTheIdentityPublicKey`;
  - the two relative `DeriveProof_Refuses…` tests.

  All 12 pins and non-vacuity checks pass on 0.6.1.
- **0.6.1 without the guard:** the two "messages in ascending order" cases, two repeat cases, and `AnIndexOutOfOrder_StopsTheReadAtThatIndex` fail.
- **0.9.0 without the guard:** the four "messages in the same order" cases fail with "found True", and the read-count test fails with 4 reads instead of 2.

### Five RIDs (F2)
- **osx-arm64:** full (above).
- **osx-x64:** `cargo build --release --locked --target x86_64-apple-darwin` gives an x86_64 Mach-O cdylib exporting 6 `bbs_*` symbols. `cargo test` passes 3/3 under Rosetta.
- **linux-arm64:** run in `mcr.microsoft.com/dotnet/sdk:10.0`, `uname -m` aarch64, on a fresh clone; log at `issue51-linux-arm64.log`.
  - rustup 1.95.0 from `rust-toolchain.toml`.
  - `cargo build/test --release --locked`: 3/3.
  - `dotnet build -warnaserror`: clean.
  - Native present: 1534 + 21; the 40 new tests pass.
  - BBS sample: `IsAvailable: True`, exit 0.
- **linux-x64 and win-x64:** full codegen as a staticlib locally in Phase 1 (same lock). Linking and running are done by CI's `ubuntu-latest` and `windows-latest` legs.

### Byte equality (F3)
Final library `7ff2f5c1…`, through the Phase 1 probe (`issue51-final-*.txt`):
- the 300-case keygen/sk→pk/sign digest is `B43D5584…`, the same as 0.6.1;
- all 25 CFRG fixtures give the expected result, 0 mismatches;
- the forgeries are rejected;
- the 6 proofs made by 0.6.1 verify.

`tools/bbs-cross-check`: `npm ci --ignore-scripts && npm test`, exit 0.
- Qualification: the second implementation reproduces draft-10 §8.4.1 and §8.4.4.1–2, and verifies §8.4.5.1–3.
- The 4 pinned vectors agree, and `bbs-empty-shapes.json` is unchanged.
- NetCrypto's fresh zero-message and reveal-nothing outputs verify in the second implementation, and alterations are rejected.

### Downstream (F6)
- Packed 1.8.0 from the clean clone, with the final osx-arm64 dylib in `runtimes/osx-arm64/native/` (checked by hash inside the `.nupkg`), into `issue51-feed/`.
- In a copy of dataproofs-dotnet (`issue51-dataproofs/`, no `.git`/`bin`/`obj`), with `NetCrypto` set to 1.8.0 and the local feed added: `DataProofsDotnet.Rdfc.Tests` **1270/1270**, with the 0.9.0 dylib loaded. Baseline on 1.7.1: 1270/1270.
- `NUGET_PACKAGES` pointed at `issue51-nugetcache/`, so the locally built `NetCrypto 1.8.0` never entered the global cache, where it would shadow the published package. The global `~/.nuget/packages/netcrypto/` has no 1.8.0.

### Adversarial pass (F4)
One round, as a fresh subagent, against a clone of `0147024`, with a 0.6.1 build alongside. It ran about 2 hours against a 45-minute box; attacks 1–6 were completed and 7 partly. The `REPORT.md` signal file was refused by the harness, so the report came back in the hand-back.

**Findings:**

- **F1 — fixed (docs).** On ≤1.7.1, `VerifyProof` returned `true` for unsorted indices next to messages in ascending order, and for a repeated index. Read with the API's pairing, a valid proof thus "showed" a disclosed message at another message's index. It predates this change, and the guard closes it.
  - It was classified under CHANGELOG "Changed"; it is now a **Security** entry.
  - The stop-gap now also requires strictly ascending indices, and rejects the identity public key.
  - The README and the advisory draft are updated.
  - Lesson L29.
- **F2 — out of scope, reported.** `VerifyProof`'s cost grows linearly with an attacker-chosen proof length: a 320 KB proof claiming 10,000 hidden messages takes about 4.2 s to reject on both builds. The time goes to hash-to-curve in `Generators::create` before any cheap check. It predates this change; the provider has no length limit (documented); `CapableInMemoryKeyStore` has one for messages.
- **F3 — known.** #47 (`Sign` exception type, including the zero key) and #43 (parameter name).

**Attacks that found nothing:**

- **Forgery class.** On 0.9.0, all of these are false (20/20 fresh-key forgeries verify on 0.6.1):
  - identity `Abar`/`Bbar`/`D` in all 7 combinations;
  - forgeries under a random key, the draft key and the identity key;
  - the second shortcut (identity key, non-identity `Abar`, `Bbar = I`);
  - order-3 and off-subgroup points;
  - an off-subgroup G2 key.
- **Identity encodings.** There is no other encoding of the identity, or of an off-subgroup or off-curve point, that decodes on either curve-library version. Tried: every flag-byte value, every single-bit flip of the G1 and G2 identity, x ≥ p, non-residues, and 200,000 fuzzed encodings. So the stop-gap is complete for the identity.
- **Signature `A` and key.** On 0.9.0, `Verify` returns false for all of them. `DeriveProof` refuses them with exactly the exception it gives for any non-decoding key or signature.
- **Scalars.** Zero, r, r+1 and 2^256−1 in `e^`, `r1^`, `r3^`, `m^` and `c` all return false, with no stderr output.
- **The guard.**
  - Only NFR-3-allowed exceptions escape; each index is read at most once and the list is never enumerated.
  - A list claiming `int.MaxValue` and out of order at its first pair is rejected after 2 reads and about 1.5 KB.
  - A null message is still reported first; BBS-absent mode still throws `BbsUnavailableException` first.
  - A racing writer caused no exceptions.
- **Native robustness.** On 0.9.0, stderr stayed silent across short, empty, oversized and garbage input to all four methods. On 0.6.1 there were 892 panic lines, all from proofs under 240 bytes.
- **Byte equality.** 40/40 signatures are identical, and proofs and signatures cross-verify.

The fix for F1 is documentation only: no code changed after the pass, so no second round was needed for `src/`. Its claims rest on the Phase 1 behaviour table and the pass's own reproduction.

### Input-validation sweep (F5)
Changed surface: `VerifyProof` (index order, identity encodings), `Verify` (identity key and `A`), `DeriveProof` (identity key and `A`), and `Sign` (zero key, #47).

- **Family (a):** null lists are covered by the existing `ReviewRegressionTests`.
- **Family (b):** a negative `Count` is covered by #33's per-parameter tests, which include `VerifyProof`'s `revealedIndices`.
- **Family (c):** unsorted and repeated indices, and identity encodings at all three methods, are covered by the new tests and by the adversarial pass's hostile-list matrix (A5).
- No forbidden exception escapes. The only non-NFR-3 outcomes are #47's `CryptographicException` from `Sign` and #43's parameter name, both already tracked.

### Release prep (E)
- `NetCryptoVersion` 1.8.0.
- `## [1.8.0] - 2026-11-28`, with Security first, under an empty `[Unreleased]`; the compare links are updated.
- `PublicAPI.Unshipped.txt` is promoted: 7 lines, each placed beside its neighbours.
- No tag, release or publish.

### Out-of-scope findings for the owner
- F2 above (proof-length DoS).
- `FromPublicKey(Bls12381G2)` accepts any 96 bytes, including the identity.
- The FFI README's false `cargo audit` claim (now corrected).
- #49's table understated 0.6.1 (shape B).
