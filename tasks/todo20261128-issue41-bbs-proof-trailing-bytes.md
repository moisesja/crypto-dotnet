# Issue #41 — BBS: `VerifyProof` accepts a proof with 1 to 31 trailing bytes

- **Branch:** `fix/bbs-proof-trailing-bytes-issue-41` (worktree `.claude/worktrees/issue-41`),
  rebased onto `origin/main` @ `f844b37` (merge of PR #55, issue #51: zkryptium 0.9.0, CHANGELOG
  `## [1.8.0] - 2026-11-28`, not yet tagged).
- **Governing requirements:** FR-5 (BBS provider; change 8 from #51), NFR-3 (verify-style methods
  return a documented `false`), AGENTS.md §2a (encoding canonicalization) and §4 (prove a
  regression test genuine), PRD §8, lessons L16, L23, L28, L29.
- **Pinned specification:** draft-irtf-cfrg-bbs-signatures-10, §4.2.4.3, §4.2.4.5, §4.2.4.6, §3.4.2.

## Status

Phase 1 was revised after #51 merged; the first version (written against zkryptium 0.6.1, commit
`66ef1e0`) is replaced by this one. **The owner approved this plan as recommended** (D1–D6 as
written; D4: record the findings, FR-5 says the `DeriveProof` exception type stays with #47 only;
the owner comments on #47 and #52 personally, so this PR posts nothing there). Phase 2 is in
progress: see the checklist and the Review section.

Phase 4: merge under the normal rules once the reviewer approves the current head and CI is green.
The owner later dropped the earlier "do not merge until `v1.8.0` is tagged" precondition (the
owner tags `v1.8.0` on `f844b37`; `release.yml` builds the tagged commit, so later merges do not
affect 1.8.0). Never create a tag, release or package.

---

## 1. What changed under this issue

- `native/zkryptium-ffi` now builds against **zkryptium 0.9.0** (`zkryptium = "0.9"`, pinned by
  `Cargo.lock`); `lib.rs` is unchanged.
- 0.9.0's `BBSplusPoKSignature::from_bytes` checks the length first
  (`src/bbsplus/proof.rs:91-98`): `bytes.len() < 272 || (bytes.len() − 144) % 32 != 0` → error.
  That is draft-10 §4.2.4.5 steps 1–2 and 17 exactly.
- The 1.8.0 CHANGELOG already records both symptoms as fixed by the upgrade: "A proof with
  trailing bytes no longer verifies … (#41)" and "A short proof no longer writes to the host's
  standard error … (#42 covers the rest of the native surface)". No test in the suite pins the
  first: the only length tests (#33) cut or extend a proof by whole 32-byte scalars.
- `VerifyProof` now reads the messages (a `null` throws), then the indices (anything but strictly
  ascending returns `false`), then calls the native library. #51 states that order: "a null
  message is still reported whatever the indices are".
- PRD FR-5 change 8 (#51, owner-approved) sets the precedent for checks the backend now makes:
  "The check lives in the native library (zkryptium 0.9.0 runs it on every verification path);
  NetCrypto adds no managed duplicate. A regression in a future zkryptium is caught by the forgery
  tests below". #51 proved its tests genuine by rebuilding against 0.6.1.

## 2. Findings on `f844b37` (executed)

Build: `cargo build --release --locked` (the binary's strings name `zkryptium-0.9.0`; SHA-256
`48db33bb53abca10…`, the same bytes in the test output and in the scratch harness);
`cargo test --release --locked` 3/3; `dotnet build NetCrypto.sln -c Release -warnaserror`
0 warnings; the BBS tests (`Category!=BbsAbsent&FullyQualifiedName~Bbs`) 215/215 pass. The
scratch harness (outside the repository, session scratchpad `issue41/harness`; results in
`issue41/harness/run-f844b37/`) drives the public API and, separately, `bbs_proof_verify` by direct
P/Invoke (what a different wrapper over the shipped native library would see).

### 2.1 Trailing bytes: fixed at the source

| Proof | Length | Accepted with r bytes appended (random non-zero, `0x00`, `0xFF`) | On `f72aec3` (0.6.1) |
|---|---|---|---|
| 3 messages, reveal {0,2} | 304 | none of 1..64 | 1..31 |
| 3 messages, reveal none | 368 | none of 1..64 | 1..31 |
| 0 messages, reveal none | 272 | none of 1..64 | 1..31 |
| 10 messages, reveal {3} | 560 | none of 1..64 | 1..31 |
| draft-10 §8.4.5.1 / .2 / .3 published proofs | 272 / 272 / 464 | none of +1, +7, +31, +32, +33 | +1, +7, +31 |

Untouched proofs verify; truncation by 1..32 bytes never verifies. A direct native call returns
`0` for the untouched proof and `-1` for +1, +31, +32.

### 2.2 Short proofs: `false`, and nothing on stderr

`VerifyProof` returns `false` for lengths 0, 1, 100, 239, 240, 271, and the process's stderr is
empty (it carried four panic messages on `f72aec3`). The same through a direct native call. No
probe in any mode made the native library write to stderr. (The secret-key probe printed a .NET
stack trace from the harness itself: it tried to sign with the zero key, which now throws.)

### 2.3 Cost, and how this relates to #56

| Proof | `VerifyProof` | Time |
|---|---|---|
| valid, 336 B | `true` | 4.8 ms |
| valid length, 32,336 B (1,000 extra scalars) | `false` | 427 ms |
| valid length, 320,336 B (10,000 extra scalars) | `false` | 4,151 ms |
| each of the three with 1 byte appended | `false` | 0.17–0.18 ms |

An invalid length is rejected at decoding, before any generator is created, in constant time.
A valid but oversized length is the attacker-chosen work #56 describes. #41 is length
**validity** (is this a proof length at all?) and is now enforced by the backend in O(1); #56 is a
length **bound** (how many scalars will this verifier accept?) and needs a managed check. They do
not overlap in what they reject: no #41 input is expensive, and no #56 input has an invalid
length.

### 2.4 Parser audit (the issue's third "Done when" item), re-run on 0.9.0

| Parser | Length | Draft-10 semantic rules | Observed through the public API |
|---|---|---|---|
| **Proof** (`VerifyProof`) | **Strict** (0.9.0 `from_bytes`; §2.1–2.2) | Identity `Abar`/`Bbar`/`D` → INVALID (step 7): rejected by 0.9.0 (#51's tests). Zero scalar → INVALID (step 14): **still accepted at decoding** (0.9.0 `ScalarExt::from_bytes_be` rejects only ≥ r; source, `src/utils/util.rs:234-244`). | Zeroing or setting to r any of `e^`, `r1^`, `r3^`, `m^`, `c` in an honest proof → `false`. The zero-scalar leniency is **not observable**. |
| **Signature** (`Verify`, `DeriveProof`) | **Strict.** Managed code requires 80 bytes (`Verify` → `false`, `DeriveProof` → `ArgumentException("signature")`; 79, 81, 112 tried); the export reads a fixed 80 | Identity `A` (step 6): rejected by 0.9.0. `e = 0` (step 11): **still accepted at decoding** (same `from_bytes_be`). | `Verify` → `false` for both. `DeriveProof` → `CryptographicException` for identity `A` (was: a proof), but **still returns a proof for `e = 0`** (draft: ProofGen INVALID). That proof does not verify; this is the documented "success ≠ validity", which #52 covers. |
| **Public key** (all four) | **Strict.** Managed code requires 96 bytes (`ArgumentException("publicKey")`; 95, 97 tried); the export reads a fixed 96 | Identity (§4.2.4.6 step 4): rejected by 0.9.0. | Identity, `0xFF·96`, random and flag-cleared keys: `Verify` and `VerifyProof` → `false`; `DeriveProof` → `CryptographicException` for all of them. The zero-key round trip from the first plan can no longer be built (`Sign` refuses the zero key); #51's tests make an identity-key signature without a secret and show `Verify` rejects it. Import (`FromPublicKey`) is #54. |
| **Secret key** (`Sign`) | **Strict.** Managed code requires 32 bytes (`ArgumentException("privateKey")`; 31, 33 tried) | §3.4.2: `0 < SK < r`. | SK = 0 → `CryptographicException("BBS+ signing failed.")` (was: signed). SK = r and 2²⁵⁶−1 → `CryptographicException("Failed to derive BBS+ public key …")`. SK = 1 and r−1 sign. #47 owns the exception type, and its "Done when" leaves the zero key to this audit. |

**Result for the issue:** the proof is the only variable-length encoding behind the FFI, and the
only parser that had the trailing-byte leniency; 0.9.0 removes it. Signature, public key and
secret key are fixed-length at the managed boundary and fixed-size at the native one, so the same
leniency cannot occur there. What remains of the draft's decoding rules is the zero scalar (unobservable
in `VerifyProof`; reaches the caller only as `DeriveProof` making a proof from a signature with
`e = 0`), and the exception type for malformed values (NFR-3). Both are recorded, not fixed here
(D4).

**Pre-existing, recorded:** the FFI's internal `decode_messages` / `decode_indices`
(`native/zkryptium-ffi/src/lib.rs:38-81`) ignore bytes after the declared count (source). That is
NetCrypto's private wire format, written at exact size by `ZkryptiumNative`, so it cannot be reached
through the public API.

### 2.5 L29: what did the old `true` claim?

Each input that flips from `true` (≤ 1.7.1) to `false` is a valid proof plus 1–31 bytes that were
never read. The old `true` claimed what the proof showed, and that claim was true, so this is not a
forgery and the 1.8.0 entry rightly sits under Changed. The consequence was malleability: a
verifier that keyed a replay or de-duplication cache on the proof's bytes would see a captured
proof as new once bytes were appended. The README sentence (§5) says so, so verifiers on 1.7.1
know.

## 3. "Done when", re-checked against 0.9.0

| Issue #41 "Done when" | State on `f844b37` | Left for this PR |
|---|---|---|
| `VerifyProof` rejects any length other than 272 + 32k; the plan decides `false` vs `ArgumentException`, and where the check lives | **Met at the source** (§2.1–2.2): `false`, enforced by zkryptium 0.9.0 | Record the decision in FR-5 (D1, D2) |
| Regression tests for 1 and 31 trailing bytes, ordinary and reveal-nothing, proven by revert | **Not met**: no test pins it | The tests in §6, proven against 0.6.1 (D3) |
| Other byte parsers checked for the same leniency, result recorded | Done in Phase 1, re-run here (§2.4) | Record it in the PR description and FR-5 |
| README's BBS section states proof encodings are checked strictly | **Not met** | One paragraph, worded per §5 |

---

## 4. Decisions that are the owner's (recommendations)

**D1 — Add a managed length check as well? Recommendation: no.** The backend's check is exact,
and the new tests guard it.

- *For adding it:* defence in depth if a future zkryptium regresses; a `false` without a native
  call; a starting point for #56.
- *Against, and why it wins:*
  - It would duplicate 0.9.0's exact rule (§1), and the owner already chose "no managed duplicate"
    for the identity check in #51 (FR-5 change 8), on the same reasoning.
  - A regression in a later zkryptium is caught by the tests in §6. CI runs them on the three
    native legs against the binary built from the lock, and the caret requirement `"0.9"` already
    excludes the lenient releases.
  - "No native call" buys nothing: the native rejection takes 0.2 ms even for a 320 KB proof (§2.3).
    The `false` is already consistent.
  - With both layers, removing the managed check leaves every test green, so it is a survivor
    that only more test machinery would kill (L23). #51 rejected its identity duplicate for the
    same reason.
  - #56 has to design its own managed bound. One of its options, an exact expected length
    (`272 + 32·(total − R)`), would reject invalid lengths as a side effect. A check added here
    would pre-empt that design, and #41's tests stay valid whatever #56 chooses.
- A different wrapper over the shipped native library now gets `-1` and no stderr output (§2.1–2.2),
  so the first plan's argument for a native-crate guard is moot as well.
- Since no code changes, there is no change in which fault is reported first: a `null` message
  still throws before anything about the proof is checked.

**D2 — What a malformed-length proof returns.** `false`, as it already does. Keep it: it matches
`Verify` for a wrong-length signature and every other malformed proof, and draft-10's INVALID. An
`ArgumentException` would need the managed check D1 rejects.

**D3 — How each regression test is proven genuine.** There is no managed check to remove. The fix
is the dependency, so the revert is the dependency:

1. Restore `native/zkryptium-ffi/Cargo.toml` and `Cargo.lock` from `f72aec3` (zkryptium 0.6.1),
   `cargo build --release --locked`, and check the binary's strings name `zkryptium-0.6.1`.
2. Rebuild the test project and check the dylib in the test output has the 0.6.1 build's hash.
3. Run the new tests: every trailing-byte case must fail at `.Should().BeFalse()` ("expected
   False, found True"), as the first plan's harness showed on `f72aec3` (1..31 accepted on every
   shape). The non-vacuity assertion (the untouched proof verifies) must pass.
4. `git checkout` both files, rebuild, and confirm the hash is back to `48db33bb…` and all tests pass.

Inputs whose result is the same on 0.6.1 and 0.9.0 are **not** added as regression tests: lengths
below 272 (`false` on both; the stderr difference is #42's), and a whole extra scalar (`false` on
both, already in #33's tests).

**D4 — The audit's other findings: record here, hand to the issues that own them.**
- The zero secret key: recorded (§2.4). It now throws `CryptographicException`, like SK ≥ r.
  Recommend #47 reject it with the same parameter-named `ArgumentException` (`0 < SK < r` is one
  range check).
- `DeriveProof` throws `CryptographicException` for any signature or public key that does not decode
  (NFR-3 asks for a parameter-named `ArgumentException`). FR-5 change 8 currently says "which
  exception that is stays with issues #41 and #47". Recommend widening #47 to cover `DeriveProof`'s
  `signature` and `publicKey`, and this PR changing that sentence to point at #47 only.
- A signature with `e = 0` still yields a proof from `DeriveProof`. That belongs with #52
  (verify before derive); otherwise record it.
- Zero scalars in a proof: unobservable through the API; record only.

**D5 — Issue #42.** The PR says `Refs #42`, not `Closes #42`, and adds nothing for it. `VerifyProof`'s
short-proof stderr is fixed at the source (§2.2). #42 keeps: all six exports driven with stderr
captured, a stderr-asserting regression test, the `panic = "unwind"` pin, and the panic-hook
decision.

**D6 — Version and CHANGELOG.** No version bump. Recommend **no CHANGELOG entry**: the behaviour
change shipped in 1.8.0 and is already recorded there, citing #41, and this PR changes no
behaviour (tests, one interface XML-doc sentence, README, PRD). Alternative: a one-line
`### Documentation` entry under `[Unreleased]` for the README statement. A test-and-docs PR is
not a release reason.

## 5. Decisions I made (alternative rejected)

1. **Tests use derived proofs over three shapes, every remainder 1..31.** The shapes are: ordinary
   (3 messages, reveal {0,2}), revealing nothing over messages (3 messages), and the 272-byte floor
   (0 messages). The README sentence says "any other length", so the tests cover every remainder,
   not just 1 and 31. One proof per shape, about 93 verifications. Appended bytes are a fixed
   non-zero pattern (L3). Rejected: only 1 and 31 (that proves the issue's examples, not the
   sentence).
2. **No tests of the published fixtures.** Pinning §8.4.5 through the public API is #44, which can
   carry a trailing-byte negative case. The fixture results stay plan evidence (§2.1).
3. **No Rust-level test.** One test layer, as #51 chose for the forgery. The C# test runs the native
   path on three OS legs.
4. **README wording, narrowed.** The issue asks for "proof encodings are checked strictly". After
   §2.4 that would overclaim, because a zero scalar is not refused at decoding. Proposed text, in
   the "BBS verification" section: *Proof length is checked strictly. A BLS12-381-SHA-256 proof is
   exactly 272 bytes plus 32 for each undisclosed message (draft-10 §4.2.4.5), and `VerifyProof`
   returns `false` for any other length, including a valid proof with bytes appended. Through 1.7.1
   (zkryptium 0.6.1), 1 to 31 appended bytes were ignored and the proof still verified. A verifier
   on those versions that compares, de-duplicates or caches proofs by their bytes, for example to
   detect replay, would see the same proof under many encodings.* Rejected: the issue's wording
   verbatim.
5. **The interface contract.** One sentence on `IBbsCryptoProvider.VerifyProof`'s `proof`
   parameter: any other length does not verify. The remarks already give the size formula.
   Doc-only.
6. **PRD:** an FR-5 acceptance criterion for the tests and the revert method, a note under change 8
   that the length rule is also the backend's, and the #41/#47 sentence fix (D4).

## 6. Tests (Phase 2)

New `tests/NetCrypto.Tests/Crypto/BbsProofLengthTests.cs`, category `NativeFFI`:

- `VerifyProof_ReturnsFalse_ForAValidProofWithBytesAppendedAfterItsLastScalar(shape, tail, appended)`:
  `[Theory]` with `MemberData` over the three shapes × tail ∈ {non-zero, zero} × r ∈ 1..31
  (186 cases; the zero tail was added after adversarial round 1, finding F1). Each case asserts
  the untouched proof's length and that it verifies (`true`), then that the proof with r bytes
  appended returns `false`. Shapes are plain data and the provider and proofs are `Lazy`, so test
  discovery does not call the native library (shown with an instrumented library after round 2);
  proofs are derived once per shape, on first use.
- Not added: below-272 lengths and whole-scalar extensions (same result on both versions, D3).
- The no-native leg runs none of these (category `NativeFFI`). Nothing about BBS-absent mode
  changes, because no code changes.

## 7. Implementation checklist (Phase 2, after approval)

- [x] `git branch --show-current` = `fix/bbs-proof-trailing-bytes-issue-41`, in the worktree.
- [x] Tests (§6).
- [x] Genuineness against 0.6.1 (D3), with dylib hashes and the failing assertion recorded.
- [x] `IBbsCryptoProvider.VerifyProof` `proof` parameter: one sentence (§5.5).
- [x] README "BBS verification": the paragraph in §5.4.
- [x] PRD FR-5: acceptance criterion; note under change 8; the #41/#47 sentence (D4).
- [x] CHANGELOG: none (D6, as the owner decided).
- [x] Local CI parity: `cargo build/test --release --locked`; `dotnet build -warnaserror`; suite with
      native (`Category!=BbsAbsent`) and BBS-absent (`Category!=NativeFFI`, native copies moved
      aside by explicit path only, L22); all eleven samples; API coverage check.
- [x] `input-validation-sweep` over `VerifyProof`'s `proof` (families a/b/c); record it.
- [x] `adversarial-pass`: a fresh, blocking subagent, about 30 minutes and at most 45 (L23), on
      the claims: every remainder on more shapes; boundaries 271/272/273 and 303/304/305; very large
      invalid lengths; BBS-absent; each new doc sentence true as written; the tests fail on 0.6.1.
      Out of scope, stated in the brief: #56 (bound), #52, #54, #47, #42, and the zero scalar (recorded).
- [x] Review section filled in; lessons added if a round teaches one (L30).
- [ ] Commit, push, PR (`Closes #41`, `Refs #42`), CI green on all four jobs.
- [ ] Phase 4: merge under the normal rules (no tag precondition; see Status).

## 8. Acceptance evidence, mapped to issue #41 "Done when"

| Done when | Evidence |
|---|---|
| Rejects any length but 272 + 32k; `false` vs exception; where the check lives | §2.1–2.2 (executed on `f844b37`); D1, D2; FR-5 note |
| Tests for 1 and 31 bytes, ordinary and reveals-nothing, proven by revert | §6 (all of 1..31, three shapes, non-zero and zero tails); D3 against 0.6.1; round-1 mutant check |
| Other parsers checked, result recorded | §2.4; PR description; FR-5 |
| README states the encoding check | §5.4 paragraph |

## 9. Risks and things not verified

- Linux and Windows not run in Phase 1. Nothing platform-specific changes, and CI covers both in
  Phase 2.
- The timings in §2.3 are one run each on one macOS arm64 machine. They show the scale, not a
  bound.
- The identity-key rejection is cited from #51's tests, not re-executed here: building such a
  signature without a secret is #51's test forger.
- The 0.6.1 rebuild for D3 uses crates already in the local cargo cache (they built on `f72aec3`
  in Phase 1).

## Review

All runs on macOS arm64 (Darwin 25.6), .NET SDK 10.0.404, cargo 1.95.0, in the worktree on
`f844b37` plus this branch's changes.

### What changed
- `tests/NetCrypto.Tests/Crypto/BbsProofLengthTests.cs` (new, `NativeFFI`): 186 cases — three
  shapes × {non-zero, zero} tail × 1..31 appended bytes; each asserts the untouched proof's length
  and that it verifies, then that the extended proof returns `false`. (93 non-zero-tail cases at
  `b11fe7c`; the zero tail was added after round 1.)
- `src/NetCrypto/ICryptoProvider.cs`: one sentence on `VerifyProof`'s `proof` parameter (doc only).
- `README.md` "BBS verification": the paragraph of §5.4.
- `netcrypto-prd.md` FR-5: a change-8 bullet (strict length, the audit's result, #56/#52/#47
  pointers), the "#47 only" sentence, and an acceptance criterion.
- No change to `src/` code, the native crate, `PublicAPI.*.txt` or `CHANGELOG.md` (D6).

### Genuineness against zkryptium 0.6.1 (D3)
| Build | Library SHA-256 (test output) | Strings | `BbsProofLengthTests` |
|---|---|---|---|
| 0.9.0 (branch) | `48db33bb53abca10…` | `zkryptium-0.9.0` | 186 pass |
| 0.6.1 (`Cargo.toml` + `Cargo.lock` from `f72aec3`, `cargo build --release --locked --offline`) | `2c5960e3ed9b7db1…` | `zkryptium-0.6.1` | **186 fail**, 31 per shape and tail |
| 0.9.0 restored (`git checkout` both files, rebuild) | `48db33bb53abca10…` | `zkryptium-0.9.0` | 186 pass |

Run twice: for the 93-case set at `b11fe7c` (93 fail on 0.6.1) and for the final 186-case set
(186 fail). Every 0.6.1 failure is at the final assertion: "Expected Bbs.VerifyProof(…, extended,
…) to be False because a proof of N bytes is not 272 + 32·k bytes … but found True". None failed
at the length or "the untouched proof is valid" preconditions (0 matches). The hash shows which
file the tests loaded; the strings show which zkryptium it was built from (a build in another
directory hashes differently, as round 1's did).

**Mutants (round 1's crate, run against the final tests):** `zero_tail` (drops a 1..31-byte
remainder only when it is all zero) → exactly the 93 zero-tail cases fail, at the `false`
assertion; `drop_tail` (0.6.1's behaviour on 0.9.0) → 186 fail; unmutated → 186 pass. Round 1
also ran the 93-case set against every shipped osx-arm64 library from 1.0.0-preview.1 to 1.7.1
(all zkryptium 0.6.1): 93 of 93 fail on each.

### Local CI parity
| Step | Result |
|---|---|
| `cargo build --release --locked`; `cargo test --release --locked` | ok; 3 passed |
| `dotnet build NetCrypto.sln -c Release -warnaserror` | 0 warnings, 0 errors |
| `dotnet test … --filter "Category!=BbsAbsent"` (native present) | 1,627 + 21 passed at `b11fe7c`; 1,720 + 21 passed on the final head (93 zero-tail cases added) |
| All samples, `dotnet run --no-build` | 11 of 11 exit 0 (both runs) |
| `tools/ApiCoverageCheck -- samples` | "API coverage OK" |
| BBS-absent: the three `libzkryptium_ffi.dylib` copies in `bin/Release` moved aside by explicit path, then `dotnet test … --filter "Category!=NativeFFI"` | 1,351 + 21 passed, both runs (the new class is `NativeFFI`) |
| BBS-absent BBS sample | exit 0; `IsAvailable: False`, `BbsUnavailableException` caught |
| Copies restored | all three hash `48db33bb…` |

### Input-validation sweep (`VerifyProof`'s `proof`)
Scratch harness on the 0.9.0 build, 304-byte base proof (3 messages, reveal {0,2}); stderr empty.

| Family | Inputs | Result |
|---|---|---|
| (a) | `null` | `ArgumentNullException("proof")` |
| (a) | empty | `false` |
| (b) | random bytes, every length 1..1024 | 1,024 × `false` |
| (b) | every prefix of the valid proof (0..303 bytes) | 304 × `false` |
| (b) | the valid proof + 1..100 random bytes | 100 × `false` |
| (b) | 1 MiB + 1 byte (invalid length) | `false` |
| (c) | each byte of the valid proof with one bit flipped | 304 × `false` |
| (c) | 304 × `0xFF`; `Abar = Bbar = identity`; `D = identity` | `false` each |

No exception other than the `null` case; the contract (verify-style `false`, NFR-3) holds. No new
public surface.

### Adversarial pass, round 1 (against `b11fe7c`, before any push)
Fresh blocking subagent, 45-minute box, five attacks in order; it took about 12 minutes and
reached all five. Work and logs: session scratchpad `issue41/adversarial-r1/`. Worktree untouched.

| # | Finding | Severity | Verified by me | Outcome |
|---|---|---|---|---|
| F1 | The tests appended only non-zero bytes; a decoder that drops an **all-zero** remainder passed all 93 (mutant `zero_tail`) | should-fix | Read the mutant (`ffimut/src/lib.rs:339-344`) and its log (93/93 pass) | **Fixed**: a zero-tail axis (186 cases). The mutant now fails 93, at the `false` assertion. PRD criterion says both tails |
| F2 | PRD "before any other work" is literally wrong: managed list reads and the native public-key decode come first | note | Timings and code order agree | **Fixed**: "the first thing `from_bytes` does" |
| F3 | The audit sentence omitted the FFI's message/index decoders, which ignore trailing bytes (unreachable through the API) | note | Recorded in §2.4 since Phase 1 | **Fixed**: the PRD bullet now says it |
| F4 | README cited §4.2.4.5 for "32 per undisclosed message"; §4.2.4.5 fixes 272 + 32·k, and U = length(commitments) is §3.7.3 step 2 | note | Checked in the draft-10 text | **Fixed**: README cites both |
| F5 | Test remark conflated appended bytes with remainder ("32 or more is a whole extra scalar") | nit | — | **Fixed**: "appending exactly 32 bytes …" |
| F6 | `AppendedBytes()` repeated the shape names instead of enumerating the shapes | nit | — | **Fixed**: one pure-data shape list drives both; proofs derived lazily, so discovery needs no native library |
| F7 | 0.6.1 hashes differ between builds | note | Expected | Review text says the strings identify the version |

Attacks that found nothing: (1) 2,821 appended-byte calls over 13 proofs (incl. the three draft
§8.4.5 proofs, 64 messages revealing none, all revealed, header/PH variants) × 31 remainders × 7
fills — 0 accepted on 0.9.0, all accepted on 0.6.1; boundaries 271/273, 303/305, 335/337 false and
272/304/336 true; scalar + r, G1 flag flips, x + p encodings all rejected. (2) 12,806 calls over
random, zero and 0xFF bytes of every length 0..2048, prefixes and extensions: only `false`, and
`ArgumentNullException("proof")` for null; stderr 0 bytes (0.6.1 control: 480 panics); absent
mode throws `BbsUnavailableException` for malformed proofs. (3) Tests genuine on 0.6.1; the
`always_false` mutant fails at the "untouched proof is valid" precondition. (4) Every other new
sentence true as written. (5) No cross-platform or ordering hazard found; five repeated runs green.
Not run by the pass: Linux, Windows.

### Adversarial pass, round 2 (against `7384ab8`, the round-1 fixes, before any push)
Fresh blocking subagent, 25-minute box, three attacks; about 10 minutes, all reached. Work and
logs: session scratchpad `issue41/adversarial-r2/`. Worktree untouched.

| # | Finding | Severity | Verified by me | Outcome |
|---|---|---|---|---|
| R2-F1 | The test file and this plan said discovery calls no native code; reading `ShapeSpecs` ran the class's type initializer, whose `new DefaultBbsCryptoProvider()` ran the library probe (`bbs_sk_to_pk`). One call during `--list-tests`; none at `b11fe7c` | should-fix | Reproduced with round 2's instrumented library: 1 probe line during discovery | **Fixed**: the provider is `Lazy` too. Discovery of the whole assembly now makes **0** native calls (186 cases listed); running the class fires the probe (positive control); 186 pass |
| R2-F2 | L30's rule ("caught either way") claimed more than two fixed fills deliver: all-`0xFF`, length-valued and last-byte-repeat tails pass | should-fix (wording) | Mutant logs | **Fixed**: L30 narrowed; survivors named |
| R2-F3 | Surviving mutants: `u_ge4` (tail dropped only when U ≥ 4; shapes have U ∈ {0,1,3}), `ph_empty` (only with an empty presentation header), `ff_tail`, `pkcs7`, `last_byte` | note | — | **Listed, not chased** (contrived; L23): the tests show the rule for the shapes, headers and two fills they use, and the test remarks say which |
| R2-F4 | Remark: "exactly 32 bytes … fails at the challenge" holds only for bytes below r | nit | Source | **Fixed**: the remark now describes `BbsEmptyShapesTests`' case (the proof's own challenge appended) |
| R2-F5 | README line not reflowed; L30's `[[L23]]` link tangential | nit | — | **Fixed**: reflowed; L30 now cites L23 for the survivor decision |

Found nothing: `zero_tail` → the 93 zero-tail cases fail at the `false` assertion; `drop_tail` →
186 fail; `always_false` → 186 fail at the precondition; `rem_2_30` → 174 fail (remainders 1 and 31
pass, as designed); 0.6.1 (round 1's build) → 186 fail at the `false` assertion. Discovery without
the library lists 186 distinct cases, exit 0; five repeated runs and a full parallel run green
(xUnit runs one class's cases serially, so the `Lazy` is not contended). Every changed sentence
checked true: "the first thing `from_bytes` does" (0.9.0 `proof.rs:87-98`, reached at once from
`PoKSignature::from_bytes`); the FFI decoder sentence, executed (`bbs_verify` and
`bbs_proof_verify` accept junk after the message and index buffers; `ZkryptiumNative` is internal
and its encoders write exact buffers); the acceptance criterion; the README citations (§4.2.4.5
steps 1–2 and 11–17, §3.7.3 steps 2, 7, 10).

**After the round-2 fixes** (no third round: the change is the provider's laziness in the test
and wording, and the claim it fixes was re-checked by the same probe that found it): discovery
0 native calls; 186 pass on 0.9.0 (`48db33bb…`); on a scratch copy, 186 fail on round 1's 0.6.1
build (strings `zkryptium-0.6.1`) at the `false` assertion, `zero_tail` fails the 93 zero-tail
cases, `drop_tail` all 186.
