# Issue #54 — `FromPublicKey` accepts any 48/96 bytes as a BLS12-381 public key

- **Branch:** `fix/bls-public-key-validation-issue-54` (worktree `.claude/worktrees/issue-54`), from
  `origin/main` @ `46308e8` (merge of PR #58, issue #56).
- **Governing requirements:** FR-6 (`DefaultKeyGenerator.FromPublicKey`), FR-8 (`JwkConverter`),
  FR-1 (`KeyTypeExtensions`, `PublicKeyReference`), NFR-1 (no Nethermind type in a public
  signature), NFR-3 (parameter-named `ArgumentException`, three input families), NFR-4 (thread
  safety), FR-17 (samples), PRD §8 (SemVer), AGENTS.md §4 (prove tests genuine), lessons L3, L16,
  L20, L26, L29, L30, L31.
- **Specifications:** draft-irtf-cfrg-bbs-signatures-10 §4.2.4.6 `octets_to_pubkey`, §6.1, §6.2,
  Appendix B.2.2 (point de-serialization); draft-irtf-cfrg-bls-signature-05 §2.5 `KeyValidate`,
  §1.3 (`octets_to_point` returns INVALID for anything that is not a valid output of
  `point_to_octets`), Appendix A (ZCash compressed format).
- **Probe:** `scratchpad/issue54-probe/` (output in `issue54-probe-output.txt`); references this
  worktree's `NetCrypto.csproj`, Nethermind.Crypto.Bls 1.0.5 directly, and the native library built
  here from the lock (zkryptium 0.9.0). Timings: macOS arm64, Apple M3 Max, Release.

## Status

**The owner approved this plan as recommended** (relayed 2026-11-29): O1 `IsValidEcPoint`
validates BLS keys and its "non-EC types always return true" wording changes; O2
`ExtractPublicKey` throws `ArgumentException("jwk")`; O3 `ToPublicJwk` stays unvalidated; O4 data
carriers stay unvalidated, with a `PublicKeyReference` remark pointing to `FromPublicKey`; O5 the
`IKeyGenerator.FromPublicKey` doc states the BLS rule; O6 `NetCryptoVersion` stays 1.8.0, a
narrowly worded Security bullet and a Changed bullet go under `[Unreleased]`. The design decisions
in §3 are approved as stated. The owner files the §8 out-of-scope items (one NetCrypto issue, one
each in dataproofs-dotnet and net-did); they are not fixed here. Phase 2: implemented, verified locally, PR opened.

---

## 1. Findings (each run, not read)

1. **The issue reproduces.** At `46308e8`, every case below returns a `PublicKeyReference` from
   `FromPublicKey`, `true` from `IsValidEcPoint`, and a `(KeyType, bytes)` tuple from
   `JwkConverter.ExtractPublicKey` (OKP JWK), for both groups: the identity (`0xC0‖0…`), an
   off-curve point, an on-curve point outside the subgroup, the all-zero buffer, a `0x5A` fill, the
   compression flag cleared, the infinity flag with a non-zero byte, `0xE0‖0`, `x = p`, `x + p`.
2. **What Nethermind.Crypto.Bls 1.0.5 (`P1Affine`/`P2Affine.TryDecode`, i.e. blst) checks**, by
   running it:

   | Input | G1 (48 B) | G2 (96 B) | draft-10 B.2.2 says |
   |---|---|---|---|
   | §8.4.1 PK / BP2 / BP1 / §7.2.2 P1 | SUCCESS, in group | SUCCESS, in group | valid |
   | Identity `0xC0‖0…` | **SUCCESS**, `IsInf`, `InGroup` = true | **SUCCESS**, `IsInf`, `InGroup` = true | decodes; `octets_to_pubkey` step 4 rejects |
   | Compression flag clear (`m` = 0x00/0x40) | BADENCODING | BADENCODING | INVALID (C_bit 0) |
   | `m` = 0x20 / 0x60 / 0xE0 | BADENCODING | BADENCODING (0xE0) | INVALID |
   | Infinity flag, any non-zero bit after | BADENCODING | BADENCODING (also in x_0's top byte) | INVALID |
   | `x = p`; `x + p` for a valid key's x | BADENCODING | BADENCODING (on x_1 and on x_0) | INVALID (not a valid `point_to_octets` output) |
   | Off-curve: G1 x = 1; G2 x = 0 (`0x80‖0…`) | POINTNOTONCURVE | POINTNOTONCURVE | INVALID |
   | G1 x = 0 (`0x80‖0…`, the order-3 points (0, ±2)) | **POINTNOTINGROUP** (blst special-cases x = 0) | — | decodes; subgroup check rejects |
   | On-curve, outside subgroup: G1 x = 4; G1 `0x8A` fill; G2 x = (2, 0) | **SUCCESS**, `InGroup` = false, `[r]P ≠ O` | **SUCCESS**, `InGroup` = false, `[r]P ≠ O` | decodes; subgroup check rejects |
   | Sign bit flipped on a valid key | SUCCESS, in group (−P) | — | valid (a different key) |
   | Wrong length 0/1/47/49/95/97/144/192/193 | BADENCODING | BADENCODING | INVALID |

   So decoding alone already enforces the canonical-encoding rules, the range check and the
   curve equation; **the identity and the subgroup are not checked by decoding** and need
   `IsInf()` and `InGroup()`. Every successful decode re-encoded to the input bytes, so no
   non-canonical form I tried decodes. **No over-read:** `TryDecode` on the first 48 bytes of a
   96-byte uncompressed G1 point (no compression flag) returns BADENCODING rather than reading
   past the span; same for G2 at 96/192. `TryDecode` never threw; `Decode` throws `BlsException`.
3. **NetCrypto's own verifiers already reject these keys today** (so this is an import-contract
   fix, not a known forgery at 1.8.0): `DefaultCryptoProvider.Verify` (BLS basic) returns `false`
   for the identity key with an identity signature and for an off-subgroup key, both groups;
   `DefaultBbsCryptoProvider` (zkryptium 0.9.0) returns `false` from `Verify` and `VerifyProof`
   and throws `CryptographicException` from `DeriveProof` for identity, off-curve and off-subgroup
   G2 keys. Through 1.7.1 (zkryptium 0.6.1) BBS `Verify` accepted the identity key (1.8.0
   CHANGELOG), so an import check would have stood between a did:key/JWK and that forgery.
4. **Capable key-store import is already safe; the legacy one is not (pre-existing, all types).**
   `CapableInMemoryKeyStore.ImportAsync(KeyImportRequest)` derives the public key from the secret
   and rejects identity, off-curve and off-subgroup BLS public keys with
   `ArgumentException("request")`. `InMemoryKeyStore.ImportAsync(alias, KeyPair)` stored a
   `KeyPair` whose public key is the identity and published it in `StoredKeyInfo`.
5. **Cost** (single thread, µs per call): G1 decode 9.3, **G1 full check 36**; G2 decode 18,
   **G2 full check 49** (blst's endomorphism subgroup check; a naive `[r]P` is 184). For scale:
   `FromPublicKey(P256)` today 53, `FromPublicKey(Secp256k1)` 9, BLS basic `Verify(G2)` 663, BBS
   `Verify` over 2 messages 2,925. The input is a fixed 48/96 bytes and a rejected key costs no more
   than a valid one, so this bounds **one call** at about 50 µs on this machine; aggregate cost is
   one such check per call (L31). Parallel smoke: 16 threads × 500 decodes, 0 failures.
6. **Real keys pass:** the JWK acceptance tests' golden G1/G2 keys and the W3C vc-di-bbs example
   Multikey in dataproofs-dotnet's fixtures (`zUC7EK3Z…`) decode, are in the subgroup and are not
   the identity.

## 2. Every public path that turns caller bytes into a BLS public key

| # | Path | Today | Plan |
|---|---|---|---|
| 1 | `IKeyGenerator`/`DefaultKeyGenerator.FromPublicKey` | length only | **validate** → `ArgumentException("publicKey")` |
| 2 | `KeyTypeExtensions.IsValidEcPoint` (public; FromPublicKey's only src caller; net-did's did:key and both did:peer decoders call it directly) | `true` for BLS | **validate** → `false` (owner decision O1) |
| 3 | `JwkConverter.ExtractPublicKey` (OKP `BLS12381G1/G2`) | no check at all, not even length | **validate** → `ArgumentException("jwk")` (O2) |
| 4 | Multikey / multibase decoding | not in NetCrypto (NetCid's `Multibase`/`Multicodec`/`Multikey`) | covered for consumers that call #1 or #2 |
| 5 | `KeyTypeExtensions.FromMulticodec`, `IsValidKeyLength`, `GetMulticodec` | codec / length only | unchanged (not an import) |
| 6 | `KeyTypeExtensions.NormalizeToCompressed` (BLS) | returns input as-is | unchanged (documented pass-through, vouches for nothing) |
| 7 | `KeyTypeExtensions.ToUncompressed` (BLS) | `ArgumentException("keyType")` | unchanged |
| 8 | `PublicKeyReference` object initializer (only constructor is the parameterless one) | no validation, any type | doc remark only (O4) |
| 9 | `KeyPair`, `StoredKeyInfo` initializers; `KeyStoreSigner` ctor | no validation, any type | unchanged, reported (O4) |
| 10 | `TransferableKeyMaterial.FromRawKey` → `CapableInMemoryKeyStore.ImportAsync` | length at entry; store re-derives and rejects (finding 4) | unchanged |
| 11 | `InMemoryKeyStore`/`CapableInMemoryKeyStore.ImportAsync(alias, KeyPair)` | stores as given | unchanged, reported |
| 12 | `JwkConverter.ToPublicJwk(KeyType, byte[])` (output, OKP branch) | no check, not even length | unchanged (O3) |
| 13 | `EcPointValidator.EnsureOnCurve` | no-op for BLS (takes x, y) | unchanged |
| 14 | `DefaultCryptoProvider.Verify`, BBS `Verify`/`DeriveProof`/`VerifyProof` | verify-style; already reject (finding 3) | unchanged |

`IsValidEcPoint`'s callers: in `src/`, only `FromPublicKey`; in tests,
`KeyTypeExtensionsToUncompressedTests` (EC only); the Keys sample (P-256, Ed25519); downstream,
net-did `DidKeyMethod.ResolveCoreAsync`, `Numalgo0Handler.Resolve`, `Numalgo2Handler.DecodeKeySegment`
— all "length, then point" gates that would start rejecting invalid BLS keys on upgrade.

## 3. Design

**One internal validator, three callers.** New `internal static class BlsPublicKeyValidator`
(`src/NetCrypto/BlsPublicKeyValidator.cs`, beside `EcPointValidator`) with
`internal static string? Problem(KeyType keyType, ReadOnlySpan<byte> publicKey)` returning `null`
for a valid key and otherwise a short reason. Steps, in `KeyValidate` order:

1. exact length (48 / 96) — "must be N bytes";
2. `TryDecode` (Nethermind / blst): BADENCODING → "not a canonical compressed point encoding";
   POINTNOTONCURVE → "not a point on the curve"; POINTNOTINGROUP (blst's G1 x = 0) → "not in the
   prime-order subgroup";
3. `IsInf()` → "the identity point";
4. `!InGroup()` → "not in the prime-order subgroup".

- `FromPublicKey`: after the existing length check, BLS types throw
  `ArgumentException($"Invalid {keyType} public key: {problem}.", "publicKey")`; EC types unchanged.
- `IsValidEcPoint`: BLS cases return `rawKey is not null && Problem(...) is null`, **outside** the
  existing `catch { return false; }`, so a missing native `blst` on an unsupported RID surfaces as
  itself rather than as "invalid key".
- `ExtractPublicKey`: after decoding `x`, BLS curves throw
  `ArgumentException($"JWK 'x' is not a valid {crv} public key: {problem}.", "jwk")`.
- No public API is added or changed; `PublicAPI.*.txt` untouched; Nethermind stays internal
  (NFR-1). New `P*Affine` values per call: thread-safe (NFR-4).

**Same behaviour with and without the BBS library.** The check uses Nethermind.Crypto.Bls, whose
`blst` ships inside its NuGet package for the same five RIDs and is already loaded by the
`no-native` CI leg (BLS sign/verify tests run there). It never touches the zkryptium FFI. The new
tests carry no `NativeFFI` category, so both legs run them.

**Rejected alternatives.**
- *zkryptium FFI* — exists only with the native library; import would differ between modes, and it
  would need a new FFI export.
- *Managed BigInteger implementation* (like `EcPointValidator`) — a G2 subgroup check needs Fp2
  arithmetic and a scalar multiplication: new crypto code, slower, when the audited backend is
  already a dependency.
- *A re-encode round-trip check* — every successful decode already re-encoded to its input; the
  tests pin each non-canonical class instead, so a backend regression fails a test.
- *Check only inside `FromPublicKey`* (leave `IsValidEcPoint` returning `true`) — keeps the method
  net-did uses as its point gate wrong for BLS; see O1.
- *A new public `IsValidPublicKey`* — new surface to sample and document while the existing method
  keeps the trap.

## 4. Owner decisions (recommendation first)

- **O1 — `IsValidEcPoint` validates BLS.** Recommend yes. Its summary promises "a point on the
  expected curve"; BLS12-381 keys are points on E1/E2, and for them it returned `true` for points
  that are not. Its second sentence ("for non-EC key types, always returns true") is what changes,
  re-worded to name Ed25519 and X25519. Effect: net-did's did:key / did:peer resolution rejects
  invalid BLS keys once it upgrades. Alternative: internal check only, `IsValidEcPoint` unchanged.
- **O2 — `ExtractPublicKey` throws `ArgumentException("jwk")` for an invalid BLS key.** Recommend
  `ArgumentException`: NFR-3; consistent with the method's other malformed-input refusals and with
  `FromPublicKey`/`ToUncompressed`; dataproofs-dotnet's `JwkConversion.ToMultikey` catches only
  `ArgumentException` around this call. Alternative: `CryptographicException`, matching the EC
  branch's FR-8 on-curve contract.
- **O3 — `ToPublicJwk(KeyType, byte[])` stays unvalidated** (an output path; its OKP branch checks
  no length for any type — reported). Alternative: validate BLS there too (≈ 50 µs per export).
- **O4 — data carriers stay unvalidated** (`PublicKeyReference`, `KeyPair`, `StoredKeyInfo`
  initializers, `KeyStoreSigner` ctor): same as for EC types today; `init` order cannot be relied
  on to see `KeyType` (L11). A doc remark on `PublicKeyReference` points to `FromPublicKey`.
- **O5 — the `IKeyGenerator.FromPublicKey` doc** gains the BLS rule ("…and, for BLS12-381,
  subgroup membership and not the identity"), which tightens what third-party implementations are
  documented to do. Recommend yes.
- **O6 — version and CHANGELOG.** `NetCryptoVersion` stays 1.8.0; entries go under `[Unreleased]`
  beside #56's. On its own this change would be a **patch** under §8/L16: no API added, and the
  rejected inputs are invalid under the specifications NetCrypto implements and under
  `FromPublicKey`'s own stated rule; no valid key is affected. It does not move the next number:
  `[Unreleased]` already has #56's Added entry, so the next release is ≥ 1.9.0. Recommend a
  **Security** bullet, worded narrowly per L29/L31 (at 1.8.0 NetCrypto's verifiers already reject
  these keys; through 1.7.1 the identity key verified BBS forgeries; the gap matters to code that
  treats a reference or `IsValidEcPoint == true` as a vetted key, e.g. did:key resolution, or hands
  the bytes to another library), plus a **Changed** bullet listing the three methods' new
  rejections. Alternative: Changed/Fixed only.

## 5. Checklist (Phase 2)

- [x] `BlsPublicKeyValidator` (internal) as in §3.
- [x] `DefaultKeyGenerator.FromPublicKey` BLS branch; comment updated.
- [x] `KeyTypeExtensions.IsValidEcPoint` BLS branch outside the catch-all; XML doc (O1).
- [x] `JwkConverter.ExtractPublicKey` BLS branch; XML doc `<exception>` and OKP remark (O2).
- [x] `IKeyGenerator.FromPublicKey` doc (O5); `PublicKeyReference` remark (O4).
- [x] Tests — new `tests/NetCrypto.Tests/Crypto/BlsPublicKeyValidationTests.cs`, no `NativeFFI`
      category, each case through `FromPublicKey` (`ParamName "publicKey"`), `IsValidEcPoint`
      (`false`) and `ExtractPublicKey` (`ParamName "jwk"`), both groups:
  - [x] valid, published bytes: §8.4.1 PK, Appendix B BP2 (G2); Appendix B BP1, §7.2.2 P1 (G1);
        plus 32 freshly generated keys per group and the sign-flipped (negated) published key;
        JWK round-trip unchanged;
  - [x] identity `0xC0‖0…`;
  - [x] off-curve: the smallest x (G1 x = 1; G2 x = 0, i.e. `0x80‖0…`, the zero fill) and one
        varied non-zero x per group; the test re-checks "off-curve" independently of blst with
        `BigInteger` (Legendre symbol of x³ + 4 for G1; for G2 x = 0, 2 is a non-residue because
        p ≡ 3 mod 8, asserted);
  - [x] on-curve outside the subgroup: G1 x = 4 and the `0x8A` fill, G2 x = (2, 0) and one varied
        x; the test asserts decode succeeds and `[r]·P ≠ O` using blst's generic scalar
        multiplication (a different code path from the `InGroup` the validator uses), plus G1
        x = 0 (order 3, refused during decoding);
  - [x] non-canonical: compression flag cleared; infinity flag with a non-zero byte (last byte;
        G2 also x_0's first byte); `0xE0‖0`; `0x40‖0`; `m` = 0x20/0x60/0xE0; `x = p`; `x + p` for a
        pinned valid key with small x (G2 on x_1 and on x_0);
  - [x] wrong lengths 0, 1, 47, 49, 95, 97, 10 000, and each group's length for the other;
        `IsValidEcPoint(null)` → `false`; JWK `x` empty.
- [x] Update `JwkAcceptanceTests`' "no native dependencies" remark (the BLS rows now call blst).
- [x] Keys sample: BLS identity rejected by `IsValidEcPoint` and `FromPublicKey`; re-word "non-EC
      types skip point validation" to Ed25519/X25519.
- [x] README: architecture "EC point validation" bullet and the BLS12-381 conformance row.
- [x] PRD: FR-6 AC (BLS import rule, vectors, both modes), FR-8 AC (BLS JWK → `ArgumentException("jwk")`),
      test-vector source index row.
- [x] CHANGELOG `[Unreleased]` per O6.
- [x] **Proven by revert:** (a) whole fix reverted → every rejection test fails at its assertion
      (reference / `true` / tuple returned); (b) per-check mutants — drop the `IsInf` step
      (identity tests fail, others pass), drop the `InGroup` step (off-subgroup tests fail except
      G1 x = 0), map POINTNOTONCURVE to valid (off-curve tests fail). Record which tests fail.
- [x] `dotnet build -warnaserror`; suite with native present and BBS-absent (`Category!=NativeFFI`,
      library removed from this worktree's outputs by explicit path); every sample; API coverage
      check.
- [x] `input-validation-sweep` over the BLS import surface (rows 1–3, plus 8/10/12 for evidence).
- [x] `adversarial-pass`, fresh blocking subagent, time-boxed, aimed at the new validator and the
      three call sites.
- [x] Review section below filled in.

## 6. Acceptance evidence mapped to the issue's "Done when"

| Done when | Evidence planned |
|---|---|
| `FromPublicKey` rejects off-curve, wrong-subgroup and identity for G1 and G2 with `ArgumentException(ParamName: "publicKey")`, using Nethermind.Crypto.Bls | §5 test classes through `FromPublicKey`; validator uses only Nethermind |
| Every other public path that imports a BLS key applies the same check or is shown to go through `FromPublicKey` | §2 table; `IsValidEcPoint` and `ExtractPublicKey` tests; capable-store import shown safe by re-derivation (finding 4) with a test if not already covered |
| Tests cover all three classes for both groups plus a §8.4.1 valid key, each proven by revert | §5 tests; revert and mutant runs recorded below |
| `input-validation-sweep` run over the BLS import surface | sweep result recorded below |

## 7. Downstream (read-only; all three pin NetCrypto 1.7.1, so nothing changes until they upgrade)

- **net-did:** did:key and did:peer (numalgo 0 and 2) resolution would return `invalidDid` for an
  invalid BLS key instead of a document; `DefaultVerificationMethodResolver`'s JWK path would throw
  `ArgumentException` for an invalid BLS JWK instead of returning bytes; its Multikey path does no
  validation and is unaffected. Its tests use freshly generated BLS keys only; no BLS DID fixture
  string exists in the repository. No test is expected to change result.
- **dataproofs-dotnet:** `PublicKeyMaterial.FromJsonWebKey` would throw `ArgumentException`
  (documented there) for an invalid BLS JWK; `JwkConversion.ToMultikey` turns it into
  `MalformedJoseException`. `FromMultikey` (no validation) and `FromRaw` (length only) are
  unaffected and stay unvalidated. Its W3C BLS fixtures are valid keys (finding 6); no BLS JWK test.
- **credentials-dotnet:** only generates BLS keys; its `HolderBindingKey.FromPublicKey` is its own
  method. Unaffected.

## 8. Out of scope, reported

- `ExtractPublicKey` accepts an Ed25519/X25519 `x` of any length.
- `ToPublicJwk(KeyType, byte[])` OKP branch checks no length for any type.
- `InMemoryKeyStore`/`CapableInMemoryKeyStore.ImportAsync(alias, KeyPair)` store a pair whose public
  key does not match its secret (shown with an identity BLS key).
- `TransferableKeyMaterial.FromRawKey` checks length only (for EC types too); third-party stores
  that do not re-derive inherit that.
- `KeyStoreSigner` public constructor accepts any public-key bytes for any type.
- `IsValidEcPoint(Ed25519 or X25519, null)` returns `true`.
- Downstream follow-ups: dataproofs `PublicKeyMaterial.FromMultikey`/`FromRaw` and net-did's
  Multikey VM resolution could call `FromPublicKey` to inherit the check.

## 9. Risks and limits

- A platform without Nethermind's `blst` (an RID outside its five) now fails `FromPublicKey(BLS)`,
  where it used to return a reference; every other BLS operation already fails there.
- Behaviour verified on macOS arm64 only so far; CI's Linux and Windows legs run the same tests.
  Timings are one machine.
- Nethermind's source was not read; its behaviour (including the no-over-read result) was
  established by running it. A future Nethermind upgrade that loosens decoding would fail the
  pinned tests.

## Review

### What was built (commits `ce0d727`, `f1f7bc1`, and the round-2 follow-up)
- `src/NetCrypto/BlsPublicKeyValidator.cs` (internal): length → blst `TryDecode` on a private
  48/96-byte stack copy → not `IsInf` → `InGroup`; returns a reason or `null`.
- `DefaultKeyGenerator.FromPublicKey` → `ArgumentException("publicKey")` naming the failed step;
  `KeyTypeExtensions.IsValidEcPoint` → `false` (BLS branch outside the catch-all);
  `JwkConverter.ExtractPublicKey` → `ArgumentException("jwk")`. No public API change.
- Docs per O1–O6: `IsValidEcPoint`, `IKeyGenerator.FromPublicKey`, `ExtractPublicKey`,
  `PublicKeyReference`; README (architecture bullet, conformance row); samples README and the
  Keys sample; PRD FR-6, FR-8 and the test-vector index (out-of-scope items cited as #59,
  dataproofs-dotnet#76, net-did#152 — in FR-6, the FR that governs this import rule, rather
  than FR-5 as the relay suggested); CHANGELOG `[Unreleased]` Security and Changed bullets.
- Tests: `tests/NetCrypto.Tests/Crypto/BlsPublicKeyValidationTests.cs`, 266 cases, no `NativeFFI`
  category. `JwkAcceptanceTests` remark updated.

### Proven genuine
- **Callers reverted to `origin/main`** (validator kept): 132 of 247 failed at their assertions —
  every invalid case (35) through each of `FromPublicKey`, `IsValidEcPoint`, `ExtractPublicKey`;
  `IsValidEcPoint` null and wrong length; the identity-message test. Passing under revert, as
  expected: the published/generated valid keys, `FromPublicKey`'s pre-existing length check, the
  two empty-`x` JWK cases (the old base64url decoder already refused them), the capable-store
  import (already safe), and the validator/vector tests. The seeded fuzz test, added later, also
  fails under revert (512 accepted instead of 8).
- **One check removed at a time** (each killed):

  | Mutant | Failed |
  |---|---|
  | drop `IsInf` | 9 (identity, both groups, all paths + message) |
  | drop `InGroup` | 16 (outside-subgroup except G1 x = 0, which blst refuses while decoding) |
  | POINTNOTONCURVE → valid | 16 (off-curve) |
  | BADENCODING → valid | 92 (23 non-canonical cases × 4) |
  | POINTNOTINGROUP → encoding reason / → valid | 2 / 8 (G1 x = 0) |
  | drop the validator's G1 / G2 length guard | 6 / 7 (after adding `Validator_WrongLength_IsRefusedBeforeDecoding`; survived before) |
  | `ExtractPublicKey` validates only G2 / only G1 | 24 / 22 |
  | `FromPublicKey` BLS branch only G1 / only G2 | 1 / 1 (after making `SaysWhy` cover both groups; the fall-through to `IsValidEcPoint` still refuses, so only the message differs) |
  | `IsValidEcPoint` validates only G2 | 26 |
  | decode the caller's span instead of the copy | 2 (the race test; 5 of 5 reruns fail in 30 ms) |

- **Survivors, listed rather than chased:** removing `rawKey is not null &&` in `IsValidEcPoint`
  (equivalent: a `null` array becomes an empty span, refused by the length check); moving the BLS
  branch inside the catch-all (observable only when blst cannot load; verified by hand in round 1,
  not by a test); the race test on a single CPU (documented in its remarks).

### Verification (final head, see the PR for CI)
- `cargo build --release --locked`, `cargo test --release --locked` (3 passed).
- `dotnet build NetCrypto.sln -c Release -warnaserror`: succeeded.
- Native present, `--filter "Category!=BbsAbsent"`: NetCrypto.Tests 2,007 passed,
  ExternalStore.Tests 21 passed (the 266 BLS import tests among them).
- BBS-absent (library moved out of `native/…/target/release`, the three copies in test/sample
  outputs removed by explicit path), `--filter "Category!=NativeFFI"`: 1,627 and 21 passed, the
  266 BLS import tests included; BBS sample exits 0 via the unavailable path.
- All 11 samples exit 0; API coverage check OK.

### Input-validation sweep (NFR-3) over the BLS import surface
- (a) absent: `FromPublicKey` empty span → `ArgumentException("publicKey")`; `IsValidEcPoint(null)`
  → `false`; `ExtractPublicKey(null)` → `ArgumentNullException("jwk")` (existing), empty / missing
  `x` → `ArgumentException("jwk")`.
- (b) wrong shape: 0, 1, 47, 49, 95, 97, 192, 10 000 bytes and the other group's length, through all
  three paths (13 cases × 3, plus the validator's own reason).
- (c) semantic: identity, off-curve, outside-subgroup, non-canonical (23 encodings), zero fill and
  varied fill for each where both apply; seeded fuzz (512 per group, all flag combinations) asserting
  only contract outcomes and that the three paths agree.
- No backend exception escapes: `TryDecode` never threw in round 1's 12,952-input corpus, 64 MiB
  inputs, or 256 first-byte values × 3 fills. Pre-existing, untouched: `ExtractPublicKey`'s curve
  dispatch (`Unsupported OKP curve` for `bls12381g1`, `kty: "EC"` with a BLS `crv`) throws
  `ArgumentException` with `ParamName == null` — reported.

### Adversarial pass
- **Round 1** (`ce0d727`, 33 min, all 8 attacks): accept set sound (12,952 inputs, 420 accepted, all
  valid by an independent BigInteger and `[r]P` oracle); no false rejections (published, derived,
  generated, negated, JWK round trips); paths agree; BBS-absent identical; blst unavailable →
  `TypeInitializationException`, never `false`/`ArgumentException`; concurrency 0 mismatches.
  **F1 (fixed):** `IsValidEcPoint` handed the caller's live array to `TryDecode`; Nethermind reads
  the flag byte in managed code to choose the length and blst re-reads it, so a racing writer made
  blst read 48/96 bytes past the key — SIGBUS at a guard page, both groups, reproduced here.
  Fixed by decoding a private stack copy; regression test added. **D1–D3 (fixed):** "a rejected key
  costs no more" (the throwing paths add ~2–3 µs); the old `IsValidEcPoint` returned `true` for any
  length and `null`; `IsValidEcPoint` can throw when blst cannot load.
- **Round 2** (`f1f7bc1`, 15 min, aimed at the fix): over-read closed on all three paths (guard-page
  races 20 s each, both groups, up to 1.41 M calls; the reverted build crashes); the copy changes no
  answer (6,830 inputs × 2 types × 3 paths, byte-identical to `ce0d727`). **F1 (narrowed):** the
  race test cannot hit the race on one CPU; remark says so, deadline moved to `Stopwatch`.
  **F2 (fixed):** what the BLS check can throw — a wrapped `TypeInitializationException`, also
  when the host set its own resolver or blst is missing on a supported platform.

### Out of scope, reported (not fixed)
- **Pre-existing memory-safety defect:** `DefaultCryptoProvider.Verify` for BLS decodes the caller's
  public-key and signature spans in place, so the same race makes blst read past them (round 1
  reproduced SIGBUS). Same fix applies (decode private copies). For the owner to file.
- `ExtractPublicKey` curve-dispatch `ArgumentException`s have no `ParamName` (pre-existing).
- Already filed by the owner: #59, dataproofs-dotnet#76, net-did#152.
