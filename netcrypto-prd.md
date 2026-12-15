# NetCrypto — Product Requirements Document (PRD)

**Repository:** `crypto-dotnet` · **Package / root namespace:** `NetCrypto`
**Status:** Draft for approval · **Date:** 2026-06-09
**Precedes:** implementation. **Preceded by:** `netcrypto-concept.md` (approved 2026-06-09).
**Source of migrated code:** `github.com/moisesja/net-did`, branch `main` (paths below are relative to that repo).

---

## 0. How to use this document (instructions to implementing agents)

1. Requirements are numbered `FR-*` (functional) and `NFR-*` (non-functional). Each has **Acceptance criteria** that are binary — they pass or fail with no judgment call. Do not consider an FR complete until every criterion passes.
2. Where an FR says **migrate**, the source of truth is the existing file in `net-did`. Behavior parity is mandatory: do not "improve" migrated logic, rename members, change exception types, or alter wire formats unless the FR explicitly says so. The migrated unit tests are the parity oracle.
3. Where an FR says **new**, implement strictly against the cited specification and its test vectors. Never invent test vectors; use the ones cited.
4. Work in phases (§8). Do not begin a phase before the previous phase's gate passes.
5. Anything in §7 (out of scope) must not appear in the deliverable, even as "helpful extras."

---

## 1. Deliverable inventory

| Artifact | Requirement |
|---|---|
| Git repository `crypto-dotnet` | Source-only; no compiled binaries committed (enforced: FR-20) |
| NuGet package `NetCrypto` | Single package; contains managed assembly + native BBS libraries for 5 RIDs |
| Projects | `src/NetCrypto/NetCrypto.csproj`, `tests/NetCrypto.Tests/NetCrypto.Tests.csproj`, `native/zkryptium-ffi/` (Rust crate, moved from net-did) |
| CI | `build.yml` (PR/push), `release.yml` (tag-triggered pack & publish) |
| Docs | `README.md` with spec-conformance appendix; XML doc comments on all public members |
| Examples | `samples/` — standalone runnable console programs covering 100% of the public API (FR-17); the learning path for developers, separate from tests |

### 1.1 Repository layout (exact)

```
crypto-dotnet/
├── src/NetCrypto/
│   ├── NetCrypto.csproj
│   ├── (public types — single root namespace NetCrypto)
│   ├── Native/            (internal FFI layer — namespace NetCrypto.Native)
│   └── runtimes/          (EMPTY in git; populated by CI at pack time; .gitignore'd)
├── tests/NetCrypto.Tests/
├── samples/               (FR-17 — one console project per API area; see layout there)
│   ├── NetCrypto.Samples.Keys/
│   ├── NetCrypto.Samples.Signing/
│   ├── NetCrypto.Samples.Signers/
│   ├── NetCrypto.Samples.CapableKeyStore/
│   ├── NetCrypto.Samples.Bbs/
│   ├── NetCrypto.Samples.KeyAgreement/
│   ├── NetCrypto.Samples.Hashing/
│   ├── NetCrypto.Samples.EvmSigning/
│   ├── NetCrypto.Samples.Encryption/
│   ├── NetCrypto.Samples.Jwk/
│   └── NetCrypto.Samples.DependencyInjection/
├── native/zkryptium-ffi/  (Cargo.toml, src/lib.rs, README.md — moved verbatim from net-did/native/zkryptium-ffi; target/ gitignored)
├── tools/bbs-cross-check/ (development-only Node tool, FR-5: package.json, package-lock.json, cross-check.mjs, README.md; node_modules/ gitignored; not built, run or required by the solution, CI or the package)
├── .github/workflows/build.yml
├── .github/workflows/release.yml
├── Directory.Build.props  (central versioning: $(NetCryptoVersion); nullable enable; TFM net10.0)
├── README.md
├── LICENSE                (copy the license used by net-did/net-cid)
└── .gitignore             (must cover: **/runtimes/**/native/*, native/zkryptium-ffi/target/)
```

### 1.2 Package metadata

- `PackageId`: `NetCrypto`. Root namespace and assembly name: `NetCrypto`.
- TFM: `net10.0`. `Nullable`: enable. `AllowUnsafeBlocks`: only if the FFI layer requires it (it currently does not — `LibraryImport` with spans suffices).
- Description: "Unified cryptographic primitives for the NetCid/NetDid library stack: EdDSA, ECDSA (NIST + secp256k1, incl. recoverable), BLS12-381, BBS selective-disclosure signatures, X25519/ECDH, KDFs, AEADs, hashing (incl. Keccak-256), key model, signing and key-store abstractions, and JWK conversion."

### 1.3 NuGet dependencies (closed list)

`NetCid`, `NSec.Cryptography`, `NBitcoin.Secp256k1`, `Nethermind.Crypto.Bls`, `Microsoft.IdentityModel.Tokens`, `Microsoft.Extensions.DependencyInjection.Abstractions`, `Microsoft.SourceLink.GitHub` (PrivateAssets=All).

**Ruling on `Microsoft.IdentityModel.Tokens`:** retained for v1. `JwkConverter` and `KeyPair.ToPublicJwk()/ToPrivateJwk()` return `Microsoft.IdentityModel.Tokens.JsonWebKey` today; parity wins. Modern versions (8.x) use `System.Text.Json`, so NFR-2 is not violated. Replacing it with a native JWK model is a possible v2 item, not v1.

**Acceptance criteria (AC-1):**
- [ ] `dotnet list src/NetCrypto package` shows exactly the packages above (plus transitive).
- [ ] No reference to `Newtonsoft.Json` appears in the dependency graph (`dotnet list package --include-transitive | grep -i newtonsoft` is empty).
- [ ] `git ls-files | grep -E '\.(dll|so|dylib)$'` returns empty (source-only repo).

### 1.4 Reference implementations (read before implementing)

Two sibling repositories by the same author (same licensing) already implement much of this PRD. Consult them before writing code; for migration FRs they are the source of truth, and for new-primitive FRs they are proven starting points whose core logic and test vectors may be ported.

| Concern | Reference | How to use it |
|---|---|---|
| All Phase-A migrations (FR-1…FR-9) | `github.com/moisesja/net-did` — `src/NetDid.Core/Crypto/`, `Jwk/`, interface files, `native/zkryptium-ffi/`, and `tests/NetDid.Core.Tests/` | **Source of truth.** Move verbatim per the FR rules; tests are the parity oracle |
| A256GCM (FR-13) | `github.com/moisesja/didcomm-dotnet` — `src/DidComm.Core/Crypto/Aead/AesGcmAead.cs` + `tests/.../Aead/AesGcmAeadTests.cs` | Proven BCL-backed wrapper; port logic and IO-contract tests |
| A256CBC-HS512 (FR-14) | same repo — `Crypto/Aead/AesCbcHmacSha512.cs` + tests | Implements RFC 7518 §5.2.2 exactly: key split, AL block, 32-byte truncated tag, `FixedTimeEquals`, tag-before-decrypt. Its test file carries the Appendix B.3 vector verbatim — port both |
| A256KW (FR-15) | same repo — `Crypto/KeyWrap/AesKeyWrap.cs` + tests | RFC 3394 §2.2 implementation with the §4.6 vector in tests; PRD additionally requires the §4.3 vector |
| XC20P (FR-16) | same repo — `Crypto/Aead/XChaCha20Poly1305Aead.cs` + tests | Thin pass-through to NSec `AeadAlgorithm.XChaCha20Poly1305` (handles NSec's combined `ciphertext‖tag` buffer split) |
| Boundary illustration (do NOT port) | same repo — `Crypto/Kdf/Ecdh1PuKdf.cs`, `EcdhEsKdf.cs` | Shows the consumer side: DIDComm composes ECDH-ES/1PU from `ConcatKdf` + raw shared secrets. This stays in didcomm-dotnet (§7); it is the usage NetCrypto's KDF/`DeriveSharedSecret` surface must serve |

**Porting caveats for agents:** the didcomm-dotnet types are `internal` and shaped to its `IAead` interface (instance classes with `Name`/`KeySizeBytes` metadata for JWE-header dispatch). NetCrypto's public API shape is defined by FR-13…FR-16, not by `IAead` — port the algorithm core and the test vectors, not the interface. Keep didcomm-dotnet's input-validation messages' *rigor*, not necessarily their text.

---

## 2. Functional requirements — migration (Phase A)

> Global rule for FR-1 … FR-9: **namespace mapping** is `NetDid.Core` → `NetCrypto`, `NetDid.Core.Crypto` → `NetCrypto`, `NetDid.Core.Crypto.Kdf` → `NetCrypto`, `NetDid.Core.Crypto.Native` → `NetCrypto.Native` (internal), `NetDid.Core.Jwk` → `NetCrypto`. Type names, member names, signatures, exception types, and XML docs are otherwise preserved verbatim except where an FR states a change.

### FR-1 — Key model

Migrate `KeyType` (enum: Ed25519, X25519, P256, P384, Secp256k1, Bls12381G1, Bls12381G2, P521 — preserve member order/values), `KeyTypeExtensions` (`GetMulticodec`, `FromMulticodec`, full 8-entry map to `NetCid.Multicodec` constants), `KeyPair`, `PublicKeyReference`, `StoredKeyInfo`, `EcdsaSignatureFormat` (Der=0, IeeeP1363=1, docs preserved).

**Acceptance criteria:**
- [ ] All six types compile in namespace `NetCrypto` with public surface byte-identical to source (verified by API-surface diff, NFR-1).
- [ ] `MultibasePublicKey` on `KeyPair`/`PublicKeyReference`/`StoredKeyInfo` produces output identical to net-did for the same inputs (parity test: fixed Ed25519 key → expected `z6Mk…` string captured from net-did before migration).
- [ ] Round-trip test per key type: `GetMulticodec` → `FromMulticodec` is identity for all 8 members; `FromMulticodec(unknown)` throws `ArgumentException` naming `codec` (issue #113).
- [ ] **Reading a `MultibasePublicKey` back (issue #83, owner decision D4).** NetCrypto adds no
  decoder: `NetCid.Multikey.TryDecode` is the strict inverse of `MultibasePublicKey`. For every
  member of `Enum.GetValues<KeyType>()`, a generated key's `MultibasePublicKey` on `KeyPair`,
  `KeyPairSigner`, `PublicKeyReference` and `StoredKeyInfo` decodes to `GetMulticodec()` and
  `PublicKey`. For one fixed Ed25519 key, the same bytes in base32 (`b`, `B`), base36 (`k`, `K`) and
  base64url (`u`) are read by `NetCid.Multibase.Decode` (control) and refused by
  `Multikey.TryDecode`, as are mixed-case base32/base36 bodies, a non-minimal multicodec varint,
  surrounding whitespace or a byte-order mark, a `Z` prefix and a leading zero byte. An uncompressed
  EC key held by a `KeyPair`, `PublicKeyReference`, `StoredKeyInfo` or `KeyInstanceSigner` is
  encoded as given and refused by `Multikey.TryDecode`. `Multikey.TryDecode` does not check the
  point: a P-256 or secp256k1 `x` with no curve point and the BLS12-381 identity decode, and
  `IKeyGenerator.FromPublicKey` refuses them, naming `publicKey`. The XML docs of every
  `MultibasePublicKey` say to decode with `Multikey.TryDecode` or `Decode`, to follow it with
  `FromPublicKey`, and not to read keys with `Multibase.Decode`. These tests pin NetCid 1.6.0's
  behavior.

**Key-type dispatch (issue #78, 2.0.0).** A switch over `KeyType` in `src/` gives each member it can
receive an explicit arm, and its default arm throws: an `ArgumentException` naming the parameter that
carries the key type (NFR-3). The reference store's internal per-algorithm lookups
(`KeyStoreAlgorithmTable.SignatureLengthOf` and `SharedSecretLengthOf`, the store's capability bound
per operation) throw `ArgumentOutOfRangeException` for an entry they do not know. No default arm
answers "valid", "nothing to check" or a key length for a value it does not know, so a member appended
to the enum (ML-KEM and ML-DSA, #72) is refused until each switch handles it, instead of passing as a
curve-less 32-byte key. `CapableInMemoryKeyStore` advertises Generate and Import for an
explicit list of members, not for every value of the enum. Every member keeps the answers it had
before #78: only the answers for values outside the enum changed, and each arm made explicit
answers what the default arm answered for its members.

**The enum is not renumbered (owner decision D5, 2026-12-13).** No `Unspecified = 0` member is
reserved, as #78 item 5 suggested, because renumbering would silently change the meaning of every
persisted or serialized integer key type downstream. `default(KeyType)` stays `Ed25519`, so a record
cannot tell an unset key type from Ed25519; a caller that needs that distinction carries it itself.

- [ ] One test, driven by `Enum.GetValues<KeyType>()` and three values outside the enum (−1, one past
  the largest member, `int.MaxValue`), runs every dispatcher. Each member gets the answers its
  expectation row states, cross-checked against `DefaultKeyGenerator` output; each value outside the
  enum is refused with the contracted parameter name; and a member with no row fails the test, listing
  what every dispatcher did with it (shown by appending a temporary member, issue #78).

### FR-2 — Core crypto interfaces

Migrate `ICryptoProvider` (both `Sign`/`Verify` overload pairs, `KeyAgreement`, `DeriveSharedSecret`) and `IKeyGenerator`, with XML docs intact.

**Acceptance criteria:**
- [ ] Interfaces exist in `NetCrypto` with identical member signatures (API-surface diff).
- [ ] XML doc comments preserved (spot-check: `DeriveSharedSecret` remarks still cite RFC 7518 §4.6).

### FR-3 — `DefaultCryptoProvider`

Migrate verbatim, including: Ed25519 (NSec, 32-byte seed private keys), NIST ECDSA P-256/384/521 with DER↔IEEE-P1363 handling (`DSASignatureFormat` mapping), secp256k1 (SHA-256 prehash, 64-byte compact R‖S), BLS12-381 G1/G2 with the existing DSTs (`BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_` and G1 counterpart), X25519 `KeyAgreement` (HKDF-SHA256 wrapper) and `DeriveSharedSecret` (X25519 and **all three** NIST curves P-256/P-384/P-521 — per the source switch in `DefaultCryptoProvider.DeriveSharedSecret`; P-521 is in active use by didcomm-dotnet's ECDH paths), SEC1 point validation/decompression (`EcPointValidator`, BigInteger curve constants). For secp256k1, signing remains deterministic and low-S; general verification normalizes a valid high-S signature to its low-S equivalent before the Bitcoin-oriented backend check so RFC 8812 ES256K signatures interoperate (issue #23). Canonicality-sensitive Bitcoin/EVM callers must enforce low-S at their own protocol boundary.

**Acceptance criteria:**
- [ ] All net-did tests under `tests/NetDid.Core.Tests/Crypto/` covering this class migrate (namespaces re-pointed only) and pass unmodified in assertion content.
- [ ] Both BLS `Verify` overloads require compressed keys and signatures. G1 keys take a 48-byte public key and 96-byte signature, G2 keys a 96-byte public key and 48-byte signature. Uncompressed inputs return `false`. Decode private snapshots so both the managed length and flag checks and the native decoder see the same bytes.
- [ ] Cross-format test: P-256 signature produced as DER verifies as DER and fails (returns `false`, no throw) when verified as IeeeP1363, and vice versa.
- [ ] Two-party agreement test per ECDH-capable type (X25519, P-256, P-384, P-521): independently generated pairs derive byte-identical shared secrets from both sides; a non-ECDH key type (e.g. Ed25519) throws `ArgumentException` naming `keyType`.
- [ ] A key type that cannot sign, X25519 or a value outside the enum, makes both `Sign` overloads and both `Verify` overloads throw `ArgumentException` naming `keyType`. The overloads that take a format check it first, so an undefined format is named `format` whatever else is wrong. `KeyPairSigner.SignAsync` over this provider reports the same exception for such a key pair, whatever the length of its private key (issue #113). For a value outside the enum it does so before invoking any provider, since such a value has no key length (issue #78); a 32-byte X25519 key still reaches the provider, which refuses it.
- [ ] Ed25519 sign/verify validated against RFC 8032 §7.1 test vectors (TEST 1–3 minimum: secret key, public key, message, expected signature).
- [ ] secp256k1 signing emits low-S; verification accepts both a valid low-S compact signature and its high-S `(R, n-S)` equivalent through both overloads. Zero/out-of-range scalars, malformed lengths, wrong data, and wrong keys still return `false` without leaking backend exceptions (issue #23).
- [ ] secp256k1 `Verify`, through both overloads, accepts a public key only in FR-19's SEC1
  grammar: compressed (33 bytes, `0x02`/`0x03`) or uncompressed (65 bytes, `0x04`). The hybrid
  encoding (`0x06`/`0x07` ‖ X ‖ Y) of the signing key's own point, with the prefix parity matching
  Y and a signature valid for that point, returns `false`, while the compressed and uncompressed
  forms of the point verify the same signature. Tests cover both prefixes deterministically (G,
  private scalar 1, and −G, private scalar n − 1). The key is checked and parsed on one private
  copy through FR-19's shared gate (issue #83).
- [ ] **Strict DER (issue #83, owner decision D3).** NIST-curve ECDSA verification with
  `EcdsaSignatureFormat.Der`, and the four-argument `Verify`, accepts a signature only if it is the
  DER encoding of `SEQUENCE { INTEGER r, INTEGER s }` with `r > 0` and `s > 0`, byte for byte, so
  each `(r, s)` has one accepted spelling. The check runs after the public-key import, so a
  malformed key is still `ArgumentException(publicKey)`, and before the platform verifier, on a
  private copy of the signature, so the answer does not depend on the operating system. Each of the
  following returns `false` and never throws, on P-256, P-384 and P-521 where the property exists:
  the sign byte removed from `r` or `s`; an extra leading zero on `r` or `s`; a long-form `SEQUENCE`
  or `INTEGER` length where the short form applies, and a two-octet length; trailing bytes (1, 2
  and 16 bytes, all-zero and non-zero fills, and a 1 MiB tail); a third `INTEGER`. These rows are
  built from the RFC 6979 A.2.5–A.2.7 published signatures, so their decoded `(r, s)` is the valid
  pair and only the strictness rule can refuse them. Also refused: a single `INTEGER`, a negative
  value, `r = 0`, `s = 0`, empty and one-byte input, 1 MiB of zeros. The canonical published
  signature and its `(R, n − S)` twin verify. The strict reader agrees with a
  `System.Formats.Asn1` oracle (decode in DER mode, require positive values, re-encode, compare
  bytes). Signatures from `Sign` with `Der` verify, including sign-padded values and, on P-521,
  values shorter than the field. The tests have no OS-specific skip or branch. IEEE P1363 is
  unchanged.
- [ ] No type from NSec/NBitcoin/Nethermind appears in any public signature (NFR-1).

### FR-4 — KDFs

Migrate `ConcatKdf.DeriveKey` (NIST SP 800-56A Concat KDF) verbatim. Additionally (**new, small**): expose `Hkdf` static helper wrapping BCL `System.Security.Cryptography.HKDF` for `Extract`/`Expand`/`DeriveKey` with SHA-256/384/512, so consumers don't reach into the BCL with inconsistent parameter conventions.

**Acceptance criteria:**
- [ ] `ConcatKdf` parity tests migrate and pass.
- [ ] `Hkdf` validated against RFC 5869 Appendix A test case 1 (SHA-256: IKM `0x0b`×22, salt `0x00..0x0c`, info `0xf0..0xf9`, L=42 → expected OKM per RFC) and test case 3 (zero-length salt/info).
- [ ] `Extract`, `Expand` and `DeriveKey` throw `ArgumentException(hashAlgorithm)` for a
  `HashAlgorithmName` other than `SHA256`, `SHA384` or `SHA512` (compared by `Name`, ordinally). The
  message names those three and does not repeat the caller's name (issue #139, NFR-3).

### FR-5 — BBS provider with ciphersuite parameter

Migrate `IBbsCryptoProvider`, `DefaultBbsCryptoProvider`, `ZkryptiumNative` (internal), and the Rust crate. Apply exactly these changes (decisions 6 and 8 of the concept doc):

1. Rename user-facing terminology "BBS+" → "BBS" in XML docs, README, and the FFI README (type and member names unchanged).
2. Add `public enum BbsCiphersuite { Bls12381Sha256 = 0 }`.
3. Add to `IBbsCryptoProvider`: `BbsCiphersuite Ciphersuite { get; }` and `bool IsAvailable { get; }`.
4. `DefaultBbsCryptoProvider` gains constructor parameter `BbsCiphersuite ciphersuite = BbsCiphersuite.Bls12381Sha256`; any other value throws `NotSupportedException` naming the unsupported suite.
5. Define `public sealed class BbsUnavailableException : System.Security.Cryptography.CryptographicException`, carrying the original native-load error as `InnerException`. All five BBS operations throw it (instead of the current generic throw) when the native library failed to load. `IsAvailable` returns the probe result and never throws.
6. Expose the BBS signature **`header`** on `IBbsCryptoProvider`/`DefaultBbsCryptoProvider` (issue #2). Add an optional `ReadOnlySpan<byte> header = default` (last parameter) to `Sign`, `Verify`, `DeriveProof`, and `VerifyProof`, threaded into the already-present FFI header arguments (the native `zkryptium-ffi` layer already accepts and consumes it; **no Rust change**). The header is fixed by the signer at sign time and committed by both verification and any derived proof — it lets a consumer bind application data the holder cannot drop or alter (the W3C `bbs-2023` cryptosuite binds its mandatory-disclosure group here). Rename the existing `nonce` parameter on `DeriveProof`/`VerifyProof` to `presentationHeader`: it is the BBS presentation header (`ph`), a value distinct from `header` and chosen by the holder at derive time. Default empty preserves the prior behavior for callers that omit it.
7. **Accept the empty shapes** (issue #33). The scheme makes both lists optional
   (draft-10 §3.5.1–§3.5.4: `messages` and `disclosed_indexes` default to the empty array), and the
   W3C `bbs-2023` cryptosuite needs both: it signs only the non-mandatory statements as messages
   and binds the mandatory ones through the header, so a credential whose every statement is
   mandatory signs **no message**, and a holder who shows only the mandatory group reveals
   **none**. Therefore:
   - `Sign` and `Verify` accept an empty message list — an 80-byte signature over the header
     alone. Zero messages is not one empty message; the two do not verify as each other. Signing
     no message with an empty header is allowed too: it is a valid signature that carries no
     application data.
   - `DeriveProof` and `VerifyProof` accept an empty revealed set, over one or more messages and
     over zero messages. Such a proof is `272 + 32·L` bytes for `L` signed messages — the
     largest proof for that count, since every message is undisclosed.
   - The empty shapes retain checks for null lists and elements and wrong key or signature
     lengths in every operation that accepts those inputs (NFR-3). Derivation still rejects
     out-of-range and repeated indices with parameter-named faults. With zero signed messages,
     only the empty index set passes.
   - **No signature changes and the Rust crate does not change.** The native layer already
     encodes an empty list as a zero count. `VerifyProof` needs no total-count argument: the
     draft derives the count from the proof's length (§3.5.4).
   - This is part of the **interface contract**: every `IBbsCryptoProvider` implementation must
     accept both shapes.
   - **Every caller list is read once** — `Count` once, then each element once, by index; the
     enumerator is never used. The removed guards were incidentally the only thing between the
     encoder and a list that reports `Count == 0` while its enumerator says otherwise (the BCL's
     own `default(ArraySegment<T>)` is one: zero elements, and an enumerator that throws). Such a
     list is now simply empty, in all four operations, as it already was for
     `CapableInMemoryKeyStore`; a negative `Count` is a parameter-named `ArgumentException`; and
     `DeriveProof` encodes exactly the indices it checked for range and order. **Each element is
     checked as it is read.** An input with an invalid element is rejected before the next element
     read. In `DeriveProof`, the provider checks the indices before reading the message elements,
     so an invalid index is still reported ahead of a null message. An exception from the
     caller's own `Count` or indexer propagates unchanged. `Count` bounds the read but does not
     size any allocation without an independent bound. The initial snapshot has at most
     sixteen slots and grows as elements arrive, so a list claiming an absurd count and
     delivering no elements incurs only that initial allocation. Derivation checks ordering
     against the previous index in that snapshot. (`Sign`, `Verify` and `DeriveProof` on the raw provider
     still have no message-count limit of their own; `CapableInMemoryKeyStore` has one for signing.
     `VerifyProof` bounds the messages a proof covers, after these reads — change 9.)
   - **What a proof that reveals nothing shows — and the docs must say exactly this.** `true`
     from `VerifyProof` means the prover knew a valid signature under that public key over
     **that header** and some list of `L` messages, made for **that presentation header**. It
     shows nothing about the messages' content (the header is then the only signed content the
     verifier checks; with an empty header too, only that the key signed some `L` messages),
     nothing about who presents it (no holder binding; replay protection is a verifier-chosen
     presentation header), and it does not hide `L` (draft-10 §5.2). Whether a disclosure that
     reveals nothing is acceptable is the caller's policy; the provider no longer refuses one.
   - **Holder verification on receipt** (issue #52). Before storing or using a signature
     received from the issuer, the holder must call `Verify` with the independently trusted
     issuer public key, the full ordered signed messages and the signature header. A failed
     check means the holder must reject the signature. The draft requires receipt verification
     for unlinkability and recommends reverifying before every presentation when the holder
     does not trust credential storage. [BBS Signature Scheme draft-15 §3.6.3](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-15.html#section-3.6.3)
   - **Derivation decision for #52.** Adopt option (a) for full signature verification. Callers
     verify on receipt, and `DeriveProof` performs decode checks and generates a proof without
     verifying the issuer's signature. Given a decodable signature and otherwise valid derivation
     inputs, a mismatch with the supplied key, messages or header still produces a proof.
     `VerifyProof` rejects that proof for those inputs. With nothing revealed, no disclosed
     message exposes the mismatch.
     The zero signature scalar is rejected at decode as described in change 8.
     - Option (b), always verifying in `DeriveProof`, would change the documented behavior and
       add a pairing check to every derivation. The macOS arm64 Release review of `e152fae`
       measured `Verify` at 3.4, 15.1 and 44.0 ms and `DeriveProof` at 4.0, 20.2 and 63.1 ms
       for 3, 30 and 100 messages, respectively, over 200 iterations after warm-up. Adding
       the measured verification time would increase raw derivation time by about 70–85%.
       [PR #134 review and timings](https://github.com/OpaqAI/crypto-dotnet/pull/134#pullrequestreview-6313374022)
     - Option (c), adding an opt-in verification parameter or options type, would expand the
       public API. It would still require the holder to resolve a trusted issuer key and call
       verification separately on receipt. The existing `Verify` API already supports either
       receipt-time verification or an explicit recheck before presentation.
   - **Downstream at dataproofs-dotnet `51316072`.** `VerifyBaseProof` accepts an independently
     trusted verification-method key and is the entry point a holder can call on receipt.
     The current derivation path verifies against the public key extracted from the base
     `proofValue` during each derivation. A holder that also verifies on receipt through
     `VerifyBaseProof` pays both verification costs along that path. The stack's missing
     receipt integration is tracked in credentials-dotnet #64. The wallet's receipt check is
     tracked in net-wallet-sdk #24.
     [Trusted-key API](https://github.com/moisesja/dataproofs-dotnet/blob/51316072a9823271d2c2349bff6d439a37313bba/src/DataProofsDotnet.Rdfc/DataIntegrity/Bbs2023Cryptosuite.cs#L517-L538)
     [Derivation path](https://github.com/moisesja/dataproofs-dotnet/blob/51316072a9823271d2c2349bff6d439a37313bba/src/DataProofsDotnet.Rdfc/DataIntegrity/Bbs2023Cryptosuite.cs#L1353-L1377)
     [credentials-dotnet #64](https://github.com/moisesja/credentials-dotnet/issues/64)
     [net-wallet-sdk #24](https://github.com/moisesja/net-wallet-sdk/issues/24)
8. **Reject the identity point, and take revealed indices in ascending order** (issue #51,
   1.8.0). The native crate depends on **zkryptium ≥ 0.9.0** (`zkryptium = "0.9"`, pinned by
   `Cargo.lock`). zkryptium up to 0.8.2 decodes the identity point where draft-10 requires
   INVALID (§4.2.4.3 step 6, §4.2.4.5 step 7, §4.2.4.6 step 4); a proof with
   `Abar = Bbar = Identity_G1` then passes the pairing check for every public key, and the rest of
   it can be solved from the public key alone. NetCrypto 1.0.0-preview.1 through 1.7.1 shipped
   0.6.1 and accepted such forgeries. Therefore:
   - `VerifyProof` returns `false` for a proof whose `Abar`, `Bbar` or `D` is the identity, and
     for any proof under the identity public key. `Verify` returns `false` under the identity
     public key and for a signature whose `A` is the identity. `DeriveProof` returns no proof for
     either: it refuses them as it refuses any signature or public key that does not decode (which
     exception that is stays with issue #47). This is part of the **interface contract**.
   - The check lives in the native library (zkryptium 0.9.0 runs it on every verification path);
     NetCrypto adds no managed duplicate. A regression in a future zkryptium is caught by the
     forgery tests below, which CI runs on all three native legs against the binary built from the
     lock.
   - `VerifyProof` takes `revealedIndices` in **strictly ascending** order, each message at the
     same position in `revealedMessages` as its index (draft-10 §3.5.4), and returns `false` for any
     other order or a repeated index, checked as each index is read (after the messages, so a
     `null` message is still reported first), without calling the native library. zkryptium 0.6.1
     sorted the indices but not the messages; 0.9.0 sorts index/message pairs; the draft and the
     second implementation require ascending indices for verification.
   - `DeriveProof` also requires strictly ascending `revealedIndices` (draft-10 §3.5.3, #49).
     The provider range-checks each index before comparing it with its predecessor and throws
     `ArgumentException` naming `revealedIndices` on the first descent or repeat. A range
     fault remains `ArgumentOutOfRangeException` naming the same parameter. This changes
     documented valid behavior. Earlier versions accepted descending indices and derived a
     proof for the sorted set. The [release policy](#8-phases-and-gates) classifies the change
     as breaking. Callers migrating from the earlier behavior must sort the indices before
     derivation while preserving the order of the full signed message list.
   - Every pinned BBS output is unchanged by the upgrade: keygen, sk→pk and signatures are
     byte-identical, and proofs from either version verify under the other.
   - **Proof length is checked strictly** (issue #41). A proof is exactly `272 + 32·k` bytes
     (draft-10 §4.2.4.5 steps 1–2 and 17), and `VerifyProof` returns `false` for any other length,
     including a valid proof with 1 to 31 bytes appended, which zkryptium 0.6.1 dropped
     (`chunks_exact(32)`) and accepted. The FFI rejects proofs shorter than the
     272-byte fixed part before calling zkryptium. On admitted inputs, zkryptium
     0.9.0 checks the full length formula at the start of `from_bytes`. How long a valid-length proof
     a verifier accepts is change 9 (issue #56). The other parsers of caller bytes
     behind the FFI were audited for the same leniency: signature, public key and secret key have
     exact lengths at the managed boundary and fixed sizes at the native one, so it cannot occur
     there. The FFI's own decoders of the message and index buffers stop at the declared count and
     ignore any bytes after it; those buffers are NetCrypto's private wire format, written at exact
     size by the managed encoder. Direct callers of the native ABI supply their
     own buffers and can observe that trailing bytes are ignored.
   - **Reject a zero signature scalar** (issue #52). `bbs_verify` and `bbs_proof_gen` reject
     `e = 0` when reading a signature, as required by draft-10 §4.2.4.3 step 11 and draft-15
     §4.2.5.3 step 11. This applies even to an issuer-generated signature that satisfies the
     verification equation. `Verify` returns `false` and `DeriveProof` fails with the existing
     `CryptographicException` for an undecodable signature. The check compares the scalar
     bytes with zero, so it depends on zkryptium refusing a scalar field of `r` or more. A
     test pins that refusal for `r`. Every export that reads a signature uses
     `read_signature_bytes`, including the holder-binding and pseudonym operations.
     The zero secret key is issue #47.
   - **Proof-scalar parser observation** (issue #41). zkryptium 0.9.0 still decodes zero proof
     scalars excluded by draft-10 §4.2.4.5 step 14. The audit zeroed each scalar position in
     an otherwise valid proof and `VerifyProof` returned `false` each time. The proof parser
     is unchanged by #52. [Issue #41 audit](tasks/todo20261128-issue41-bbs-proof-trailing-bytes.md)
   - With ABI-valid buffers, all 18 BBS exports report input-validation errors
     without writing to stderr (#42). Success returns `0` and general failure returns `-1`.
     Both holder-binding and pseudonym signing return `-2` for an invalid commitment or its
     proof and `-3` for an invalid issuer secret scalar. Pseudonym signing returns `-4`
     for invalid issuer entropy. The wrapper checks
     that the input buffer can hold the declared item prefixes before reserving
     storage. The crate requires the unwind panic strategy and retains its own
     panic diagnostics so unexpected internal faults can be investigated. The
     default hook may write to stderr before the wrapper catches such an unwind.
9. **Bound the work of `VerifyProof`** (issue #56). Verification costs work in proportion to the
   number of messages the proof covers, `L = R + U` (draft-10 §3.5.4): `R`, the revealed indices,
   and `U`, the hidden messages the proof's length implies (`272 + 32·U` bytes). zkryptium creates
   one generator (a hash-to-curve) per message and does one scalar multiplication per message,
   about 0.42 ms per message on an Apple M3 Max, for a valid proof and a rejected one alike. The
   sender chooses both counts — in bbs-2023, `R` comes from the holder's reveal document — so
   through 1.8.0 a 960 KB proof cost 12.6 s, and a 272-byte proof with 30,000 revealed messages
   12.6 s, before `false`. The draft, zkryptium and `@digitalbazaar/bbs-signatures` set no limit.
   Therefore:
   - `DefaultBbsCryptoProvider.MaxProofMessageCount` (`int`, `get; init;`, default **4096**) is the
     largest `L` that `VerifyProof` accepts. A proof with `R > MaxProofMessageCount`, or longer than
     `272 + 32·(MaxProofMessageCount − R)` bytes, returns `false` without calling the native
     library and without allocating anything sized from the proof. `R` is the count of
     `revealedIndices`, as in the draft. If the revealed message count differs, the managed verifier
     returns `false` before encoding either list or calling the native verifier.
   - It caps the length; it does not check it. A proof of invalid length under the cap still
     reaches zkryptium's own first check (change 8). The arithmetic is in `long`, so `int.MaxValue`
     means no limit — the behavior through 1.8.0 — and cannot overflow.
   - The check runs after every existing check, in the existing order: null checks, availability,
     public-key length, each message read and null-checked, each index read and checked for
     ascending order. It runs before either list is encoded. Every argument fault is reported as
     before.
   - The `init` accessor rejects a negative value with `ArgumentOutOfRangeException`
     (`ParamName` `value`). `0` accepts only the 272-byte proof over no message.
   - The default equals `CapableInMemoryKeyStore`'s cap on BBS signing (`MaxBbsMessageCount`), so
     every proof derived from a signature that store can make verifies by default. The largest
     W3C bbs-2023 test vector signs 23 messages; draft-10's fixtures sign 10. The cap bounds one
     call, not the cost per byte: at 4096 one proof of about 131 KB still costs about 1.7 s of CPU,
     the same per byte as before. So a verifier that accepts proofs from the network sets the cap
     to the largest message count its credentials have, and limits request sizes and rates. A consumer that constructs the provider
     itself — `bbs-2023` in dataproofs-dotnet does
     ([moisesja/dataproofs-dotnet#75](https://github.com/moisesja/dataproofs-dotnet/issues/75)) —
     gets the default.
   - An over-limit proof returns `false` like a forged one (NFR-3: a verify-style method returns a
     documented `false`), not an exception.
   - **Not bounded: `Sign`, `Verify`, `DeriveProof`.** They cost the same per message, but there
     the count is the `Count` of a list the caller built and can bound itself; in `VerifyProof`,
     `U` is hidden in an opaque byte string. A general limit on the raw provider is issue #50's
     question.
   - **No interface member and no overload.** `IBbsCryptoProvider.VerifyProof` documents that an
     implementation verifying proofs from untrusted senders should bound `L`. An overload taking
     the expected total count was rejected: a bbs-2023 verifier does not know it, and change 7
     records that `VerifyProof` needs no total-count argument.
10. **Blind BBS draft-05 holder binding** (issue #35). `IBbsHolderBindingProvider` exposes
    commitment creation, blind issuance, signature verification on receipt, and proof derivation and
    verification. The profile uses BLS12-381-SHA-256, hashes all messages, and commits exactly one
    undisclosed holder message. A presentation may reveal issuer messages in strictly increasing
    order. The pinned backend is zkryptium 0.9.0. Its draft-05 proof framing and challenge differ
    from the W3C September 2026 candidate draft's published draft-02 HolderBinding proof.
    - The public commitment and proof are 144 bytes and the blind signature is 80 bytes. An
      issuer-proof header and a verifier presentation header are distinct inputs. The header and
      an empty issuer-message list are supported independently.
    - An opaque holder handle stores a generated 32-byte secret. Each issuance has a separate
      disposable opaque handle for its blinding factor. The built-in handles expose only the
      public commitment. The provider's own handles live for a single process; item 12 makes both
      durable by reference, so a credential can still be presented after a restart. The built-in
      implementation wipes its pinned and temporary secret buffers. The Rust backend manages
      copies in its operations.
    - The profile caps issuer messages at 4096, including verification before native generator
      work. The built-in verifier also accepts a lower `MaxProofMessageCount`. It infers the
      issuer count from the disclosed indexes and framed proof length, with both the holder
      message and the blinding factor always hidden.
    - `IsHolderBindingAvailable` probes all six holder-binding exports. An older binary can
      still provide ordinary BBS through `IsAvailable`. Cross-target builds verify every package RID.
    - `ICapableKeyStore.SignBbsBlindAsync` uses a stored BLS12-381 G2 key reference under the
      `bbs-blind-bls12381-sha256-draft05` algorithm. The reference store counts issuer messages,
      the header and the commitment against its advertised input limit. It advertises blind signing
      with its built-in producer. The store derives the public key from the stored private key
      before signing and returns `KeyStoreError.Unavailable` if it cannot confirm the advertised
      identity (NFR-6.2). The holder uses its private state to verify the signature on receipt.
11. **BBS per-verifier pseudonyms** (issue #36). `IBbsPseudonymProvider` exposes commitment,
    issuer signing, receipt verification and finalization, and presentation operations using
    BLS12-381 SHA-256 and the pinned zkryptium 0.9.0 implementation of
    [Per Verifier Linkability draft-05](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-per-verifier-linkability-05.html).
    Both profiles use one nym. Holder-binding pseudonyms also commit one hidden hashed holder message.
    - A finalized credential retains the verified issuer inputs and its own pinned nym and
      blinding state. The provider's handles live in memory and wipe their owned private buffers
      on disposal; item 12 makes the nym secret and each issuance's commitment state durable. Issuer inputs remain ordinary managed snapshots. Both
      presentations and verification use a verifier-specific context of 1 byte through 1 MiB.
    - A pseudonym is stable for the same finalized nym and context and differs across contexts.
      Reissuing with new issuer entropy changes the effective nym. Deliberate reuse of entropy
      for the same prover can preserve it. Issuers share their contribution with the holder
      in the issuance response. Presentation verification returns a copy of the verified
      pseudonym and returns null on verification failure.
    - The issuer uses `SignBbsPseudonymAsync` with a stored BLS12-381 G2 issuer key. The
      `bbs-nym-bls12381-sha256-draft05` capability covers both profiles and counts messages,
      header, commitment and issuer entropy against its advertised bound. The reference store
      checks the advertised issuer key before signing. The built-in producer enables this
      operation when `IsPseudonymAvailable` resolves its six exports.
      With the blind-only native library, #35 remains usable. With that library or no
      native library, `IsPseudonymAvailable` is false, all seven operations on well-shaped
      inputs throw `BbsUnavailableException` with an inner exception, and the store omits
      the capability and reports `KeyStoreError.Unsupported` for pseudonym signing.
12. **Durable holder state** (issue #141). `IBbsHolderBindingCustody` and
    `IBbsPseudonymCustody : IBbsHolderBindingCustody` create, reopen and delete holder state by
    opaque reference. The built-in `BbsHolderStateCustody` persists it through an
    `IBbsHolderStateStore` that the application or an external key store supplies, by
    constructor or through DI (FR-9). A library above NetCrypto keeps only reference strings and
    public credential data. It never handles secret bytes and never calls a Blind BBS primitive
    for custody.
    - **State.** Four kinds, each with its own reference type: the holder-binding secret
      (`hbs-`), a holder-binding issuance (`hbi-`), the pseudonym nym secret (`pns-`) and a
      pseudonym issuance (`pni-`). Each value is the prefix followed by 32 lowercase hexadecimal
      digits, a new GUID's 16 bytes. The constructor and `init` accept only that form, and a
      message never repeats the caller's value (NFR-3). Every member rejects a `default` reference
      with an `ArgumentException` naming its parameter. NetCrypto does not persist a finalized
      pseudonym credential. After a restart the caller reopens the issuance and calls
      `VerifyAndFinalizePseudonym` again with the public data and issuer entropy it kept. Opening
      checks the records but not the issuer's signature. That call verifies it, and the caller
      uses the credential only if it returns one; `null` means it did not verify. For the
      holder-binding profile the caller keeps the handle, created or reopened, undisposed until it
      has derived its presentations, because the credential uses the handle's holder-secret copy.
      Finalization is deterministic, so the pseudonym for a context does not change across a
      restart.
    - **Association.** An issuance record names the secrets it was created under. Reopening needs
      exactly those references. A different secret, a holder-binding reference on the plain
      pseudonym profile, or a missing one on the holder-binding profile is
      `KeyNotFoundException`, the key-store rule for an alias that holds a different instance.
      Another issuance under the right secret opens, and then fails receipt verification and
      proof verification. Each create and open reads the secret records it names on that call, so a
      deleted secret stops it. The checks on read cover each record's shape, identity and scalar
      ranges. They do not prove that an issuance's secrets, blinding factor and stored commitment
      belong together, and proof generation does not check the signature. So a caller verifies the
      stored credential with the reopened handle before deriving: with `VerifyHolderBindingSignature`
      for a holder-binding issuance, as on receipt, and for a pseudonym issuance with the
      `VerifyAndFinalizePseudonym` call it already makes, checking the result for `null`. Both
      checks cover the secrets and the blinding factor. Neither reads the stored commitment, which
      `CommitmentWithProof` returns as stored and no presentation uses.
    - **Disposal and deletion.** Reopened handles are ordinary built-in
      `IBbsHolderBindingCommitment` and `IBbsPseudonymCommitment` instances. Each owns copies of
      its secrets and wipes them on disposal. A holder-binding pseudonym credential finalized from
      a stored commitment uses that owned holder copy. Deleting removes the record. A handle
      opened earlier keeps working until it is disposed, so deletion is not revocation. Once a secret is deleted, no issuance
      under it can be created or opened. Issuance records are deleted by their own reference;
      there is no cascade and no listing. Deletes need no native library.
    - **Records** (format v1, private to NetCrypto, stable). A record is the magic `NCHB`, version
      `1`, a kind byte `1`–`4` and the record's own 16-byte id. Then come the secret (54 bytes in
      all), or for an issuance the ids of its secrets (with a profile byte for a pseudonym
      issuance), the public commitment and the 32-byte blinding factor. A holder-binding issuance is 214 bytes; a
      pseudonym issuance is 215 bytes (profile 0) or 263 bytes (profile 1). Records are plaintext,
      and protecting them at rest is the store's job (owner decision, 2026-12-14). A store can seal
      each record itself; the BBS sample shows AES-256-GCM with the id as associated data.
    - **Store contract.** Ids are 36 ASCII characters, safe as file names. `CreateAsync` never
      overwrites and copies the record before its task completes. NetCrypto reads nothing back
      from that buffer, so a store may seal it in place. `ReadAsync` returns a fresh array,
      preferably pinned, which NetCrypto then owns, copies and wipes at once, or `null`. `DeleteAsync` destroys the record and
      reports whether it existed. `InMemoryBbsHolderStateStore` is the reference store for tests
      and development. It copies into pinned buffers and wipes them on delete and disposal.
    - **Checks on read** (NFR-6.1). Every record read back is checked before use: the exact
      length for its kind and profile, the magic, the version, the kind the reference names, the
      embedded id, and that every scalar the native decoders read as a scalar is canonical
      (below the BLS12-381 order `r`) and nonzero. Those scalars are both blinding factors and the
      nym secret; the holder-binding secret is hashed, so any 32 bytes are valid. A failure is
      `KeyStoreException(Unavailable)` with a fixed message naming the failed check.
    - **Errors and order.** Arguments, then native availability (create and open only), then
      the token, then the store. Store faults follow the `KeyInstanceSigner` classification:
      `KeyStoreException` passes through as the same instance, `OperationCanceledException`
      passes through only when the caller's token is cancelled, and anything else becomes
      `KeyStoreException(Unavailable)` with the store's exception as `InnerException`. Once the
      store accepts a create, the call returns its result and reports no cancellation. A create
      that fails ambiguously may leave a record the caller never received a reference for.
      Without the native holder-binding or pseudonym exports, create and open throw
      `BbsUnavailableException` with the load error as `InnerException`. A native generation
      failure is `CryptographicException`, as on the provider.

**Acceptance criteria:**
- [ ] BBS round-trip test passes on a platform with the native library: keygen → sign(3 messages) → verify(true) → DeriveProof(reveal indices {0,2}) → VerifyProof(true); tamper any revealed message → VerifyProof(false).
- [ ] Blind BBS issuance validates the exact commitment and reproduces the signature in draft-05
  §10.1.4.4. The native primitive verifies the published §10.1.5.4 proof. The narrower one-secret
  holder profile passes issuer-by-reference and presentation tests through the public API.
- [ ] Per Verifier Linkability draft-05 SHA-256 fixture nymSignature003 reproduces the issuer
  signature through public `SignPseudonym` and the signature and finalized scalar through the
  deployed ABI. Presentation derives the published pseudonym for the same nym and context.
  The zkryptium primitive verifies nymProof004, whose five committed messages and three
  committed disclosures are outside both exported profiles. Both supported profiles exercise
  public provider and key-store round trips. For the single hidden holder message, each of the
  ABI and primitive verifies the other's presentation and derives the same pseudonym for
  matching contributions and context.
- [ ] **Durable holder state (issue #141).** In one process a holder creates both secrets and the
  issuances through the custody service over a store on disk. The issuer signs by key-store
  reference, and the holder verifies on receipt. A second `dotnet` process reopens the state from
  the references and public data alone, derives a holder-binding presentation and both pseudonym
  presentations, and verifies them. The pseudonyms equal those from the first process. The second
  process rejects another holder secret, another holder's issuance, a missing or wrong
  holder-binding reference on a pseudonym issuance, and, after deletion, the deleted state. A
  sibling issuance under the right secret fails receipt and proof verification. A control run
  with the public data but no records fails. Committed v1 records (`bbs-holder-state-v1.json`,
  this implementation's own bytes, not published ones) still open, verify and present the
  recorded pseudonyms. Each read check rejects exactly its own corruption, and every buffer
  handed to or returned by the store is wiped.
- [ ] Keygen fixture test: deterministic IKM from draft-irtf-cfrg-bbs-signatures-10 BLS12-381-SHA-256 test fixtures produces the fixture's expected SK/PK through the FFI (proves the wrapped zkryptium build matches draft-10; cite the fixture used in the test).
- [ ] **Published signing and proof fixtures (issue #44).** For BLS12-381-SHA-256, public `Sign` reproduces and `Verify` accepts the exact draft-10 §8.4.4.1–2 and Appendix D.2.1.1 signatures, including the empty signature header in D.2.1.1. `Verify` returns `false` for all six negative verification cases in D.2.1.2–7. `VerifyProof` accepts the proof bytes in §8.4.5.1–3 and D.2.2.1–2 with their disclosed messages, indices and headers, including the empty signature header in D.2.2.1 and the empty presentation header in D.2.2.2. For each valid fixture, its verifier returns `false` for a malformed point encoding and for a separate one-byte scalar change. The API tests and `tools/bbs-cross-check` share the published octets in `tests/NetCrypto.Tests/Crypto/Vectors/bbs-draft10-sha256.json`.
- [ ] Size invariants asserted: SK 32, PK 96, signature 80 bytes.
- [ ] **Proof buffer sizing.** `DeriveProof` sizes its managed output buffer from an **upper bound derived from the total message count**, not a hand-derived formula, and takes the true length from the FFI's written-back `proof_out_len`. A formula transcribed from a comment is not acceptable: the BLS12-381-SHA-256 proof is `272 + 32·undisclosed`, and an earlier `144 + 32·(undisclosed+1)` under a 512-byte floor stayed green for small reveals while throwing `CryptographicException` at ≥8 undisclosed messages. Sizing off an upper bound is also robust to spec and library drift.
- [ ] **Large-end regression.** A test at the *large* end of the parameter space — ≥10 messages revealing 1 — proves the buffer holds. Happy-path small cases (3 messages, reveal 2) cannot detect a shortfall masked by a floor.
- [ ] With the native library absent (test by running the managed test assembly with no `runtimes/` payload — CI job, FR-22): `IsAvailable == false`; each of the five operations throws `BbsUnavailableException` with non-null `InnerException`; every non-BBS test in the suite still passes.
- [ ] `new DefaultBbsCryptoProvider((BbsCiphersuite)1)` throws `NotSupportedException`.
- [ ] **Empty shapes (issue #33).** With the native library present: `Sign(sk, [])` returns 80 bytes that `Verify(pk, sig, [])` accepts, with and without a header, and rejects for one empty message, another header, another key; `DeriveProof(…, revealedIndices: [])` over L ∈ {0, 1, 2, 10, 64, 256} messages returns exactly `272 + 32·L` bytes that `VerifyProof(pk, proof, [], [])` accepts, and rejects for another presentation header, another header, another key, an altered byte, a claimed message, and a proof cut or extended by whole scalars. The L-sweep is the **large-end regression for the maximum proof**: the reveal-one case below leaves one scalar of slack, so a buffer of `272 + 32·(L − 1)` passes it and must fail here.
- [ ] **Empty shapes are checked against a second implementation, because the draft has no fixture for them** — every draft-10 signature fixture has ≥ 1 message and every proof fixture ≥ 1 disclosed index (§8.4.4, §8.4.5, Appendix D.2), as does the fixture set the draft is generated from. `tests/NetCrypto.Tests/Crypto/Vectors/bbs-empty-shapes.json` holds the output of `@digitalbazaar/bbs-signatures` (version and command in the file's `provenance`) for the draft-10 §8.4.1 key pair: zero-message signatures with and without a header, and proofs revealing nothing over 0, 1 and 10 messages. The suite asserts, on all three OS legs: `Sign` is **byte-equal** to that implementation's signature; `Verify` and `VerifyProof` accept its signatures and proofs and reject them once altered; `DeriveProof` over its signature verifies. These vectors are cross-implementation bytes, **not** published IETF bytes, and test names say so. The reverse direction — the second implementation verifying what NetCrypto signs and derives — is run by `tools/bbs-cross-check` (below), not by CI.
- [ ] **`tools/bbs-cross-check`** is a development-only Node tool: dependencies pinned by a committed `package-lock.json` with integrity hashes and installed with `npm ci --ignore-scripts`; `node_modules/` is git-ignored. It (1) qualifies the second implementation against draft-10 published bytes (§8.4.1 public key, §8.4.4.1 and §8.4.4.2 signatures, §8.4.5.1–3 proofs), (2) regenerates or checks the vector file, and (3) runs the BBS sample with `--interop-output` and verifies NetCrypto's fresh signatures and proofs. **Nothing in `NetCrypto.sln`, `build.yml`, the samples loop, the API coverage check or the package depends on it or on Node.** Re-run it when the zkryptium version or the FFI crate's sign/proof path changes.
- [ ] **Null message elements (issue #43).** At the first null element, the provider throws
  `ArgumentException` naming `revealedMessages` in `VerifyProof` and `messages` in
  `Sign`, `Verify`, and `DeriveProof`. Tests assert the public name and the existing
  validation order for both proof operations.
- [ ] **Representable BBS list encodings (issues #43 and #50).** The default provider bounds
  the encoded messages and indices by `Array.MaxLength`, including the count and length fields.
  It rejects an oversized message or index list at the read of the first element that crosses
  that limit. Nothing after that element is read, and no encoded buffer is allocated. Earlier
  faults at that element keep their precedence: an exception from the caller's indexer, an
  index out of range, and an index out of order are reported as before. The size is
  checked last. An oversized encoding throws `ArgumentException` naming `revealedMessages` in
  `VerifyProof`, `messages` in the other operations, or `revealedIndices` for the index list.
  `DeriveProof` reports an oversized index list before reading any message. `VerifyProof`
  reports it even when the counts differ, instead of returning `false`. With equal counts, the
  message list is reported, because it is read first and is at least as long. Tests call
  `Sign`, `Verify`, `DeriveProof` and `VerifyProof` and assert the exact exception type, the
  public parameter, the read that crosses the limit, and acceptance of a list that ends exactly
  at the limit. Message tests use the real limit, with one reused 1 MiB array. Index tests use
  a lowered limit set through the test-only internal `MaxEncodedLength`, because at the real
  limit an index list crosses only after a 2 GiB snapshot. A separate test pins the default to
  `Array.MaxLength`. The index tests run at two limits: 164 bytes, and 167 bytes, which leaves
  the same remainder modulo 4 as `Array.MaxLength`. Further tests cover a crossing at the first
  element and show that the snapshot does not grow for the element that crosses. They also pin
  the encoders' wire format byte for byte. Removing each guard fails a public crossing test.
  Rejecting the exact limit fails the corresponding acceptance test. The separate
  `MaxProofMessageCount` verification limit still applies.
- [ ] **Lists are read once.** `default(ArraySegment<T>)` is an empty list for `Sign`, `Verify`, `DeriveProof` and `VerifyProof`; a list reporting `Count == 0` is empty whatever its enumerator would yield, and its enumerator and elements are never read; a list whose `Count` changes between reads is read at its first answer; `DeriveProof` discloses the index it validated when the list would answer differently on a second read; a negative `Count` throws `ArgumentException` naming `messages`, `revealedMessages` or `revealedIndices` as the case may be. For **each of the six list parameters** the suite counts one read of `Count`, one indexed read per element and no enumeration, and a list that shrinks after its first read is used as first read (with eight messages, so a proof buffer sized from a second read would be too small). A list claiming `int.MaxValue` elements and delivering none surfaces its own exception after allocating less than 1 MiB, in all six positions. Each fails with the single read reverted.
- [ ] **A bad element stops the read.** Over consistent 100,000-element lists, a null message
  at position *k* is rejected after exactly *k* + 1 element reads in `Sign`, `Verify`,
  `DeriveProof` and `VerifyProof`. In `DeriveProof`, an out-of-range, repeated or descending
  index at position *k* is rejected after *k* + 1 index reads and zero message-element reads.
  These early rejections allocate less than 32 KiB. The claimed message count never sizes a
  duplicate tracker. Tests exercise ascending and repeated indices through `int.MaxValue`
  without allocating a message list of that size.
- [ ] **Order is consistent across proof operations (#49).** A descending pair and an unsorted
  triple throw `ArgumentException(revealedIndices)` during derivation and return `false` during
  verification. The derivation diagnostic names the first invalid index, its position, and its
  predecessor. Ascending inputs round-trip. The .NET test suite checks NetCrypto's behavior.
  The development-only `tools/bbs-cross-check` run checks the same input shapes with Digital
  Bazaar 3.1.0. It rejects an unsorted presentation of a valid proof and returns a proof from
  unsorted derivation that fails verification in either order. The comparison between the two
  implementations is recorded from those separate runs.
- [ ] **Success ≠ validity is pinned for the empty shapes:** `DeriveProof` revealing nothing returns a proof for messages that were not signed, for the wrong message count, and under the wrong header or public key, and each such proof fails `VerifyProof`.
- [ ] **Receipt and derivation checks (issue #52).** A decodable signature used with a changed
  hidden message returns `false` from `Verify` and still derives a proof revealing two
  messages. That proof fails `VerifyProof`. A normally issued signature whose scalar is set to
  zero returns `false` from `Verify` and `DeriveProof` refuses to return a proof. So does a
  signature the issuer makes with `e = 0`, which satisfies the verification equation, and so
  does that signature's point with the scalar field set to `r`. The same construction with
  `e = 1` verifies and derives a proof. With the check removed from `bbs_verify` alone, the
  issuer-made case fails at its `Verify` assertion.
- [ ] With the native library absent, the empty shapes behave as every other BBS call: `BbsUnavailableException` from all four operations (the removed argument checks ran after the availability check), `ArgumentNullException` for a null list.
- [ ] Header binding (issue #2): `Sign(sk, msgs, header)` + `Verify(pk, sig, msgs, header)` round-trips for a non-empty header, and `Verify` returns `false` for a different header or the default empty header; `DeriveProof(..., presentationHeader, header)` + `VerifyProof(..., presentationHeader, header)` round-trips, and `VerifyProof` returns `false` when the `header` differs from the one bound at derive time (the header is committed by the proof); the `presentationHeader` and `header` are independently committed. The default empty-header behavior is unchanged for callers that omit it.
- [ ] **Forged proofs are rejected (issue #51).** A test-only forger (`BbsProofForger`) builds, from the public key alone, proofs with `Abar = Bbar = Identity_G1` over (L, revealed) ∈ {(3, {0,2}), (1, {0}), (0, ∅), (5, ∅), (10, {3,7}), (4, {1})}, with and without header and presentation header, under a freshly generated key, the draft-10 §8.4.1 key and the identity key; `VerifyProof` returns `false` for each. The forger is pinned to draft-10 published bytes — `create_generators` = §8.4.3, `map_to_scalar` = §8.4.2, `calculate_domain` and `ProofChallengeCalculate` = §8.4.5.3 (recomputed from the published proof and trace) — and each forgery is shown, in the same run, to satisfy the draft-10 verification equations with the identity check left out, so a rejection is the identity check and not a broken forger. These pins run without the native library, on all four CI legs.
- [ ] **Identity key and identity `A` (issue #51).** A signature under the identity public key, made without any secret (`A = B·e⁻¹`, shown to satisfy `A·e = B`), does not `Verify`; `DeriveProof` returns no proof for the identity key or for a signature whose `A` is the identity, failing exactly as it does for a key or signature that does not decode; an honest proof with `Abar`, `Bbar` or `D` replaced by the identity does not verify.
- [ ] **Proven genuine against zkryptium 0.6.1.** With `Cargo.toml` and `Cargo.lock` restored to 0.6.1, the forged-proof, identity-key and identity-`A` `DeriveProof` tests fail at their assertions (the forgery verifies, a proof is returned) while the forger pins stay green.
- [ ] **Revealed-index order (issue #51).** `VerifyProof` returns `true` for ascending indices and `false` for unsorted indices with messages in the same order (regression against zkryptium 0.9.0's pair sorting), for unsorted indices with messages in ascending order and for a repeated index (regressions against 0.6.1), and stops reading at the first index that is not above the previous one (two reads for a list out of order at its first pair); a `null` message is still reported as `ArgumentException` naming `revealedMessages` when the indices are out of order. Each fails with the check removed, on the zkryptium version it names.
- [ ] **Proof length (issue #41).** For an ordinary proof (3 messages, reveal {0,2}), one revealing nothing over 3 messages, and the 272-byte proof over no message, the untouched proof verifies and the same proof with each of 1 to 31 bytes appended returns `false`, for a non-zero tail and for an all-zero one (a decoder that dropped only a zero remainder passes the non-zero cases). Proven genuine against zkryptium 0.6.1: with `Cargo.toml` and `Cargo.lock` restored to 0.6.1 (the loaded library's strings checked, and its hash to show which file the tests loaded), all 186 cases fail at the `false` assertion, and none at the check that the untouched proof verifies.
- [ ] **Bounded proof verification (issue #56).** A valid proof verifies with `MaxProofMessageCount` equal to its message count and returns `false` one below it, for (L, revealed) ∈ {(3, {0,2}), (3, ∅), (3, {0,1,2}), (10, {3,7}), (1, {0})} — so a bound counting only `U`, or only `R`, fails one of them; the 272-byte proof over no message verifies at `0`; `int.MaxValue` and `int.MaxValue − 1` accept an ordinary proof. With the default limit, a proof padded to `U` = 10,002 (320 KB) and a 272-byte proof with 10,000 revealed messages each return `false` in under 250 ms, best of three after a warm-up (about 4.2 s each with the check removed); an over-limit proof of 32 KB or 320 KB allocates under 4 KiB of managed memory; beside an over-limit proof a `null` revealed message is still `ArgumentException` and a 95-byte key `ArgumentException(publicKey)`; with the native library absent an over-limit proof still throws `BbsUnavailableException`. The default is 4096 and equals `CapableInMemoryKeyStore.MaxBbsMessageCount`; negative values throw `ArgumentOutOfRangeException(value)`; a configured instance registered before `AddNetCrypto()` keeps its limit. Proven genuine: with the check removed the boundary and timing tests fail at their assertions; computed in `int`, the `int.MaxValue` test fails; checked before the list reads, the `null`-message test fails.
- [ ] **Five release targets build against zkryptium 0.9.0** on the pinned toolchain (FR-21's targets), and the upgrade changes no pinned output: the §8.4.1 KeyGen fixture, `bbs-empty-shapes.json` and `tools/bbs-cross-check` all pass unchanged.

### FR-6 — Key generation

Migrate `DefaultKeyGenerator` verbatim: `Generate`/`FromPrivateKey`/`FromPublicKey` for all 8 key types (incl. secp256k1 33-byte compressed public keys, BLS G1 48-byte / G2 96-byte compressed), `DeriveX25519FromEd25519`, `DeriveX25519PublicKeyFromEd25519` (birational map, 32-byte input validation with the existing `ArgumentException` message).

**Acceptance criteria:**
- [ ] Migrated tests pass unmodified.
- [ ] Per key type: `Generate(t)` → sign/verify round-trip via `DefaultCryptoProvider` succeeds (BBS types via BLS sign/verify).
- [ ] Ed25519→X25519 derivation: key-pair path and public-only path produce the same X25519 public key for the same Ed25519 input; derived pair performs successful `KeyAgreement` against an independently generated X25519 pair.
- [ ] `Generate` and `FromPrivateKey` throw `ArgumentException` naming `keyType` for a value outside the enum (issue #113). `FromPublicKey` names `publicKey` for every invalid input, an undefined key type included, as `IKeyGenerator` documents.
- [ ] NIST EC public-key import through `FromPublicKey` requires compressed SEC1. An
  uncompressed input can be converted with `NormalizeToCompressed`, which checks both
  coordinates before encoding the validated point (FR-19, issue #129).
- [ ] **BLS12-381 public-key import (issue #54).** `FromPublicKey(Bls12381G1 | Bls12381G2, …)` returns a
  reference only for the canonical compressed encoding (48 / 96 bytes, draft-10 Appendix B.2) of a point
  in the prime-order subgroup other than the identity — draft-irtf-cfrg-bbs-signatures-10 §4.2.4.6
  `octets_to_pubkey` and `KeyValidate` in draft-irtf-cfrg-bls-signature-05 §2.5. Anything else is
  `ArgumentException(publicKey)`, naming the failed step. `KeyTypeExtensions.IsValidEcPoint` applies the same
  rule to the BLS types (`false`; `null` is `false`), and FR-8's `ExtractPublicKey` applies it to BLS JWKs.
  The check runs in blst through Nethermind.Crypto.Bls — never the zkryptium FFI — so it behaves the same in
  the BBS-absent mode, and its tests run on all four CI legs. All three entry points require
  a working blst once a BLS key reaches native validation (see NFR-3). Covered: the §8.4.1 public key, BP1, BP2 and the
  §7.2.2 P1 accepted; the identity; off-curve, outside-the-subgroup and non-canonical encodings (compression
  flag clear; flags 0x20/0x60/0xE0; infinity flag with any other bit set; a coordinate ≥ p) refused, each with
  a zero fill and a varied fill where both apply. "Off the curve" and "outside the subgroup" are re-checked
  without the validator: `BigInteger` arithmetic for whether x³ + b is a square, and `[r]·P ≠ O` with blst's
  generic scalar multiplication. blst decodes a private copy of the key, never the caller's memory: a caller
  buffer that changes during the call cannot make it read past the key (regression test races the
  compression flag). Object initializers of `PublicKeyReference`, `KeyPair` and `StoredKeyInfo`
  remain unvalidated data carriers; other unvalidated import and conversion paths are #59 (NetCrypto),
  dataproofs-dotnet#76 and net-did#152.

### FR-7 — Signing and key-store abstractions

Migrate `ISigner` and `KeyPairSigner` verbatim, including null-argument guards and the HSM-first
doc language. The key store is FR-7b's `ICapableKeyStore`, and the store-backed signer is its
`KeyInstanceSigner`.

**2.0.0 removed the alias-only key-store layer (issue #118).** `IKeyStore`, its reference
implementation `InMemoryKeyStore`, and `KeyStoreSigner` were migrated from net-did in Phase A and are
gone. So are the alias-only members `CapableInMemoryKeyStore` implemented for `IKeyStore`. Each has
a request-based replacement on `ICapableKeyStore` that names the key instance (FR-7b). The one
alias-only member that survives is `GetInfoAsync(alias)`, which moved onto `ICapableKeyStore`,
because it is how a caller first learns the instance an alias holds. The CHANGELOG's 2.0.0 entry
maps every removed member to its replacement. Store-held key agreement, added to `IKeyStore` by
issue #11 (1.1.0), is `DeriveSharedSecretAsync(KeyAgreementRequest)`: raw Z, no KDF, and the
private scalar never leaves the store.

**Cancellation (issue #48, 2.0.0):** `KeyPairSigner` honors its token on both signing methods. It
checks the token after the signer's disposal check, and for `SignDigestAsync` after the
digest-length and key-type checks too. The key type comes from the key pair's public metadata.
The check comes before the key snapshot or signing begins. A token cancelled by then throws
`OperationCanceledException`, and nothing is signed. A cancelled token takes precedence over a
fault revealed while taking the snapshot. One example is a key pair its owner
disposed elsewhere. `KeyInstanceSigner` adds no check of its own. It passes its token to the store
on both signing paths, so the store's order applies, including the store's disposal reported
before the cancellation (FR-7b).

**Disposal during signing (issue #127, 2.0.0).** Both `KeyPairSigner` signing methods validate
and snapshot the private key into fixed-size stack storage under the pair's lock, then release
the lock before signing. `KeyPair.Dispose` can complete once the snapshot is taken, while
signing or digest recovery is still in progress. An in-flight call may still return a valid
signature. Each method wipes its private scratch buffer on every exit from signing. An injected
`ICryptoProvider` can see overlapping calls from ordinary signers sharing one pair. Either
signing method can throw `ThreadInterruptedException` while waiting to take the pair's lock.
FR-12b covers the digest path's public-half snapshot and result verification. The in-memory
key-store backend gate continues to serialize operations on its stored pairs.

**Acceptance criteria:**
- [ ] Migrated tests (incl. `tests/NetDid.Core.Tests/KeyStore/`) pass unmodified, except those
  for the members 2.0.0 removed, which are deleted or ported to their request-based replacements
  (issue #118).
- [ ] `KeyPairSigner.SignAsync` output verifies via `ICryptoProvider.Verify` for Ed25519 and P-256.
- [ ] `KeyPair.Dispose` completes while an ordinary signing call is blocked inside its provider.
  On release, the signature verifies against the original public key. A later signing attempt
  throws `ObjectDisposedException` (issue #127).
- [ ] A recording `ICapableKeyStore` double proves `KeyInstanceSigner` never reads private key
  material: reading its metadata calls nothing, and one signature is exactly one request naming the
  signer's alias, instance id and algorithm, on both signing paths.
- [ ] `DeriveSharedSecretAsync(KeyAgreementRequest)` returns a Z byte-for-byte identical to
  `ICryptoProvider.DeriveSharedSecret` for the extractable equivalent, from either side, across
  **X25519, P-256, P-384, P-521**, without exposing the private scalar; a key that cannot do ECDH
  is `KeyStoreException(Unsupported)` under every agreement id, and an unknown alias
  `KeyNotFoundException`, both before the provider is called; a peer key of the wrong length is an
  `ArgumentException` naming `request` on every curve.
- [ ] A token cancelled before the call makes `KeyPairSigner.SignAsync` and `SignDigestAsync` throw `OperationCanceledException` carrying that token, before the private key is taken out of the key pair (so `SignAsync` never invokes the provider): a key pair the signer does not own, which its owner disposed elsewhere, still reports the cancellation rather than the pair's disposal. A disposed signer is still reported first, and for `SignDigestAsync` so are a digest that is not 32 bytes and a key that is not secp256k1. A token cancelled while the provider runs does not stop a successful call. `KeyInstanceSigner` with a cancelled token reaches neither the provider nor the digest producer, and over a disposed store reports the store's `ObjectDisposedException` rather than the cancellation. Each test fails with its check reverted or moved (issue #48).

### FR-7b — Capability-bearing key-custody surface (`ICapableKeyStore`, 1.6.0, issue #26)

The contract a **production custody backend** — cloud KMS, HSM partition, encrypted software
keystore — needs in order to sit behind one key-store interface without its consumer inventing a
parallel signer surface downstream. Driver: the OpaqAI wallet platform's custody port, whose
dependency gate audited 1.4.0 and 1.5.0 and found the alias-only `IKeyStore` unable to back a
production custody boundary. Since 2.0.0 (issue #118) `ICapableKeyStore` is NetCrypto's only
key-store interface.
Every item below is a **generic property of key-custody backends**, not wallet-domain semantics.

Sibling of FR-12b, and subject to the same **NFR-6** obligations: this is a delegating surface,
so backend *output* is validated as strictly as backend input on every routed member.

**Shape** (1.6.0 shipped it as a derived interface of `IKeyStore`; 2.0.0 added three members
(issue #117), removed `IKeyStore` and moved its alias-only `GetInfoAsync` here (issue #118), so an
implementation written against 1.x must add the three #117 members; its `GetInfoAsync(alias)` now
implements this interface's, and its other alias-only members belong to no interface any more):

- `IKeyStoreCapabilityProvider` — `GetCapabilitiesAsync(ct)`.
- `KeyStoreCapabilitySet(Revision, Capabilities)` + `KeyStoreCapability(KeyType, Operation,
  Algorithm?, MaxInputBytes)` + `enum KeyStoreOperation { Generate, Import, Sign, KeyAgreement,
  BbsSign, SignDigest }` (`SignDigest` appended in 2.0.0, issue #117, so the earlier values keep
  their numbers). `KeyStoreCapabilitySet.Find(keyType, operation, algorithm)` is the
  validate-then-act lookup.
- Identity value types, each a validating `readonly record struct` over a string:
  `KeyStoreNamespaceId`, `KeyInstanceId`, `KeyOperationId`, `KeyStoreAlgorithmId`.
- `KeyStoreAlgorithms` — the identifier table below.
- Requests: `KeyGenerateRequest`, `KeyImportRequest`, `KeyDeleteRequest`, `KeySignRequest`,
  `KeyBbsSignRequest`, `KeyAgreementRequest`, and (2.0.0, issue #117)
  `KeySignDigestRequest(Alias, InstanceId, Digest32)`. Like `KeySignRequest`, it validates nothing
  itself; the store validates every field at entry and names `request`. Two request records check
  their enum property themselves (2.0.0, issue #78): `KeyGenerateRequest.KeyType` and
  `KeyBbsPseudonymSignRequest.Profile` refuse a value outside their enum in the constructor and on the
  `init` accessor, so the constructor, an object initializer and a `with` expression that sets the
  property each throw an `ArgumentException`
  naming the property, and a refused `with` leaves its source unchanged. System.Text.Json builds
  them through the constructor, so deserializing such a value throws that `ArgumentException`, not a
  `JsonException`. They validate no other field, and keep their positional member order for
  `ToString` and serialization. The reference store still checks both values at entry, naming
  `request`, for a request built around the accessor.
- Results and receipts: `KeyMutationResult(Info, Replayed)`, `KeyDeleteResult`, `enum KeyMutationKind`, abstract
  `KeyMutationOutcome` with the closed set `KeyGeneratedOutcome` / `KeyImportedOutcome` /
  `KeyDeletionOutcome`. Closed means closed to other assemblies except a friend assembly named in
  `InternalsVisibleTo` (today only `NetCrypto.Tests`, keyed on the name alone because NetCrypto is
  not strong-named) (2.0.0, issue #118): the base has a
  `private protected abstract` member that only NetCrypto can implement, because an unsealed
  record's synthesized copy constructor must stay `protected` (CS8878) and would otherwise let
  another assembly derive. A generate or import result, and its receipt, carry the instance id once:
  as `Info.InstanceId`. Until 2.0.0 they also had an `InstanceId` of their own, which nothing
  checked against the info's; issue #118 removed it (owner decision). The delete receipt has no
  info, so its `InstanceId` stays. Every receipt's constructor refuses a `default`
  `OperationId`, and the delete receipt's a `default` `InstanceId`, as an `ArgumentException`
  naming the parameter; the result and the generate and import receipts refuse an info whose
  instance id is `default`; their id properties have no setter, so a `with` expression only copies
  the checked values. With System.Text.Json's defaults the result and the generate and import
  receipts therefore no longer write a top-level `InstanceId` (a wire-format change from 1.x; a
  1.x reader gets `default(KeyInstanceId)` for it); the delete receipt's shape is unchanged.
- `TransferableKeyMaterial` — one-way, single-use import owner with **no** private-key getter,
  format, or export surface. Its one sanctioned read is the store-side `Consume<T>` accessor
  (with the `KeyMaterialReader<T>` delegate and `Discard()`), **public since 1.7.0** — while it
  was internal the only import-capable store that could exist was the in-assembly
  `CapableInMemoryKeyStore`, so no third party could implement the contract's import half at
  all (issue #28).
- `KeyStoreException` + `enum KeyStoreError { Unsupported, IdempotencyConflict, AccessDenied,
  Throttled, Unavailable, OutcomeUnknown }`, with `RetryAfter`.
- `ICapableKeyStore : IKeyStoreCapabilityProvider` — `NamespaceId`, the three
  request-bearing mutations, `GetMutationOutcomeAsync`, `GetInfoAsync(alias, instanceId)`,
  `SignAsync(KeySignRequest)`, `SignBbsAsync`, `DeriveSharedSecretAsync(KeyAgreementRequest)`,
  (2.0.0, issue #117) `SignDigestAsync(KeySignDigestRequest)`,
  `CreateSignerAsync(alias, instanceId, algorithm)` and `ListKeysAsync()`, and (2.0.0, issue #118)
  the alias-only `GetInfoAsync(alias)`. None has a default implementation.
  - `GetInfoAsync(alias)` returns the info of whatever instance the alias holds, always with that
    instance's id, or `null` when the alias holds no key in the namespace; invalid alias →
    `ArgumentException(alias)`. It cannot detect a rebinding by itself; a caller compares the
    returned id with the one it holds, or uses `GetInfoAsync(alias, instanceId)`. Both overloads
    default their token, so RS0026 is suppressed on the interface: `GetInfoAsync(alias, default)`
    binds to the alias-only overload (with `default` as the token no default argument is filled
    in), while any expression typed as `KeyInstanceId` binds to the checked one and is validated.
    Through `ICapableKeyStore` this changes recompiled 1.x source: there the interface declared only
    the checked overload, so `GetInfoAsync(alias, default)` bound to it and threw
    `ArgumentException(instanceId)`. The CHANGELOG documents it; callers write `GetInfoAsync(alias)`
    for discovery and `GetInfoAsync(alias, instanceId: id)` for the check.
- `KeyInstanceSigner : ISigner, IRecoverableDigestSigner` (2.0.0, issue #117) — the signer
  `CreateSignerAsync(alias, instanceId, algorithm)` returns, bound to one key instance and one
  `Sign` algorithm. Its constructor `(ICapableKeyStore store, StoredKeyInfo info,
  KeyStoreCapability capability)` is public so a third-party store can return it too, passing the
  `Sign` capability it advertises for the key type and algorithm. It does not call the store. It
  checks a non-null instance id, a well-formed alias, a defined key type, a public key it can
  verify against, and a `Sign` capability for that key type whose id is one of the table's `Sign`
  ids for that key type. For P-256, P-384, P-521 and secp256k1 the public key must be a valid SEC1
  point on the curve, compressed or uncompressed (a hybrid encoding is refused), and the signer
  keeps the form it is given, so its `PublicKey` and `MultibasePublicKey` match the info. Its
  `MultibasePublicKey` encodes those bytes as given, as `StoredKeyInfo.MultibasePublicKey` does,
  so for an uncompressed key it is not the compressed-key multikey the multicodec table defines,
  and not an interoperable Multikey or did:key value. For Ed25519 (32 bytes) and BLS12-381 G1/G2
  (48/96 bytes) the length is all it checks. It snapshots all of it, the capability's
  `MaxInputBytes` included. See rule 11 for what it verifies.
- `StoredKeyInfo` carries the key's `KeyInstanceId InstanceId`; value equality and hash include it.
  1.6.0 added it as an optional `KeyInstanceId?`, because infos from the alias-only members had no
  instance. Since 2.0.0 (issue #118) it is `required` and non-nullable, and its `init` accessor
  refuses `default` with an `ArgumentException` naming `InstanceId`, so neither an initializer nor
  a `with` expression can produce an info without an instance.

**Algorithm identifier table.** The identifier binds curve, hash, **and observable encoding** —
this is what makes `EcdsaSignatureFormat` (FR-3) reachable for a key that never leaves its store.

| Id | KeyType | Operation | Observable encoding |
|---|---|---|---|
| `ed25519` | Ed25519 | Sign | 64-byte EdDSA (RFC 8032) |
| `es256-der` / `es256-p1363` | P256 | Sign | DER / 64-byte `R‖S` |
| `es384-der` / `es384-p1363` | P384 | Sign | DER / 96-byte `R‖S` |
| `es512-der` / `es512-p1363` | P521 | Sign | DER / 132-byte `R‖S` |
| `es256k` | Secp256k1 | Sign | 64-byte compact `R‖S` — **no DER variant exists** |
| `bls12381g1-basic` / `bls12381g2-basic` | Bls12381G1 / G2 | Sign | 96- / 48-byte BLS basic |
| `ecdh-x25519`, `ecdh-p256`, `ecdh-p384`, `ecdh-p521` | resp. | KeyAgreement | raw Z (32/32/48/66) |
| `bbs-bls12381-sha256` | Bls12381G2 | BbsSign | 80-byte BBS (draft-10) |

A third-party store may advertise identifiers of its own — `KeyStoreAlgorithmId` is a string
precisely so that it can — but must never reuse one of these for different observable bytes.

**Semantics (normative — the contract, not just the shape):**

1. **Discovery honesty is bidirectional.** Every advertised `(KeyType, Operation, Algorithm,
   MaxInputBytes)` tuple must actually work; every unadvertised combination fails with
   `KeyStoreException(Unsupported)` **before** key creation, signing, or agreement — never a
   silent downgrade of algorithm, curve, hash, or encoding. Discovery is side-effect-free, safe
   to call repeatedly, and returns a deeply immutable snapshot whose `Revision` is stable for the
   instance lifetime; capability changes require a new instance. A temporary backend outage is
   `Unavailable`, **never** an empty set. `SignDigest` (issue #117) selects no algorithm id: the
   key type fixes the curve, the digest is signed as-is, and the encoding is
   `RecoverableSignature`'s, so its capability carries `Algorithm = null`, like Generate and
   Import. A key of a type the store does not advertise `SignDigest` for (in the reference store,
   every type but secp256k1) is `Unsupported` before anything is signed.
2. **Algorithm ids bind the observable encoding.** `SignAsync(KeySignRequest)` signs the exact
   supplied bytes under exactly the requested advertised algorithm; a mismatch between the
   request's algorithm and the addressed key fails before backend work.
3. **Instance identity is immutable and never reused.** Generate and import mint a fresh
   `KeyInstanceId`; delete makes it permanently unusable; re-creating the alias yields a
   different one. This generalizes to the whole surface the alias-rebinding defense FR-12b first
   applied to recoverable signatures, where it was possible without an id only because a
   recoverable signature encodes its own signer.
4. **Namespace scoping is least-privilege.** An instance sees only its `NamespaceId`, on every
   member; the namespace is part of mutation identity.
5. **Mutations are durably idempotent.** Identity is `(NamespaceId, KeyMutationKind,
   KeyOperationId)`. The store atomically commits mutation + collision-resistant **canonical**
   request fingerprint + outcome receipt. Same id and same request → the original logical result
   with `Replayed = true`; same id and a different request → `IdempotencyConflict`. The
   fingerprint encoding must be unambiguous across field boundaries (length-prefixed, not
   delimiter-joined) so no two distinct requests can collide. Receipts survive restart and
   multiple nodes for ≥ 24 h, and never less than the configured retry horizon.
   `GetMutationOutcomeAsync` is side-effect-free and returns `null` **only** when the backend can
   definitively prove no acceptance was retained; "I cannot tell" is `Unavailable`.
6. **Cancellation never lies.** Before irreversible acceptance, cancellation has no effect on
   state (`OperationCanceledException`). After acceptance begins, the call returns success,
   definite failure, or `OutcomeUnknown` — never cancellation as an implied rollback. An
   `OutcomeUnknown` generate or delete may be reconciled by exact replay or by the outcome
   reader; an `OutcomeUnknown` **import** is reconciled through the outcome reader **only** —
   private material is never resubmitted.
7. **Import transfers ownership exactly once.** `TransferableKeyMaterial` is a dedicated,
   exclusive, disposable owner with no getter/format/export surface, holding the secret in a
   pinned buffer per FR-18. The store's acceptance path is `Consume<T>`, which reads the material
   at most once and destroys it on the way out — it is public (1.7.0) because an out-of-assembly
   `ICapableKeyStore` must be able to perform the read that transfers ownership. Publishing it
   adds no export format and no second read, but it does make a live instance a **bearer
   secret**: the read is available to whoever holds the instance, including anything a
   `KeyImportRequest` is routed through. Callers construct it as late as possible and hand it
   straight to the store they mean to trust. Before acceptance, failure leaves the still-usable
   owner with the caller (exactly one retry); at acceptance — including accepted-but-ack-lost — the caller's object
   becomes permanently unreadable and the buffer is zeroized, leaving no extra plaintext copy. A
   recognized **replay destroys the material without reading it**, so the "never resubmit private
   material" rule holds even on the retry path. Import support is optional: a store that does not
   advertise `Import` never sees material.
8. **BBS by reference.** `SignBbsAsync` performs draft-pinned BBS multi-message signing over
   `(Messages, Header)` with the store-held BLS12-381 G2 key, composing `IBbsCryptoProvider`
   internally and adding no protocol semantics. Advertised only where the backend can actually do
   it (for the reference store, exactly when `IBbsCryptoProvider.IsAvailable`); basic BLS signing
   is never advertised or accepted as BBS, and vice versa. An **empty `Messages` list is valid
   input** (issue #33, FR-5 change 7): the signature covers `Header` alone, and every store that
   advertises `BbsSign` must accept it rather than report an argument fault. With BBS not
   advertised it gets the same `Unsupported` as any other BBS request. A provider that refuses
   the empty list is out of contract; refusing it the way `DefaultBbsCryptoProvider` used to — an
   `ArgumentException` naming its own `messages` parameter — surfaces as `Unavailable` with the
   exception preserved, not as a fault of the caller, whose request was valid. (The general
   mapping of rule 10 is unchanged: an argument fault naming `privateKey`, `data` or `publicKey`
   is still reported against the request, and a `KeyStoreException` the provider throws itself
   still passes through.)
9. **Bounds are finite.** Every capability carries a positive finite `MaxInputBytes` — `null` and
   `0` are not available to mean "unbounded". What it measures is per operation: alias UTF-8
   length for Generate/Import, `Data` for Sign, `PeerPublicKey` for KeyAgreement, total
   `Messages` + `Header` for BbsSign, and `Digest32` for SignDigest. A digest is always exactly
   32 bytes, so the reference store advertises 32, and a digest of any other length is a
   parameter-named `ArgumentException` naming `request`. `KeyStoreCapability` refuses a SignDigest
   capability no store can honor (PR #125 review): one for a key type other than secp256k1 names
   `KeyType`, and one whose `MaxInputBytes` is not 32 names `MaxInputBytes`, at construction (key
   type first) and on the `init` accessors of `Operation`, `KeyType` and `MaxInputBytes`, where
   the exception names the property being set. BBS additionally bounds the **message count** (the
   reference store: 4096), because `Messages` is a caller-supplied list whose `Count` is
   untrusted and a byte bound cannot limit a count of zero-byte messages — an absurd count must
   fail as an argument fault, never as an `OutOfMemoryException` at the snapshot allocation. Zero
   is not absurd (rule 8); a negative count is.
   Oversize input fails **before** backend work, as a parameter-named `ArgumentException` (NFR-3
   governs shape faults; the taxonomy governs backend conditions).
10. **Errors are portable.** Routed operations surface `KeyStoreException` with the taxonomy
    above (plus `RetryAfter` where the backend communicated one); **no vendor SDK, native, or
    platform exception type leaks**, and the original is preserved as `InnerException`. Argument
    faults remain parameter-named `ArgumentException`/`ArgumentNullException` per NFR-3 — a
    caller's own mistake must not be retried as a backend condition, so a `CryptographicException`
    raised over **caller-supplied key material** (an off-curve or low-order peer point) is a
    parameter fault, not `Unavailable`; on a path whose only caller input is opaque bytes the same
    exception really is a backend failure. A cancellation claim is honored only when the caller's
    token was actually cancelled. `Unavailable` may describe a permanent failure. Apply retry
    policy to the outer error code and retry hint. Treat the inner exception as diagnostic only.

**Integrity obligations the FR-7b gates added** (each is NFR-6 applied to this surface; all four
were found by the adversarial pass or the NFR-3 sweep against a first implementation that looked
correct):

11. **Produced output must speak for the advertised key.** Length is not identity. Before any
    signature reaches the caller, the store verifies it under the public key it itself advertises
    for that key instance, through a verifier **independent of the injected provider** — otherwise
    a provider that forged the signature would also bless it. Failure is `Unavailable`. This
    covers BBS too: the reference store advertises BBS only when both the configured producer and
    its independent in-repo `DefaultBbsCryptoProvider` verifier are available. There is no
    same-provider fallback: in the supported no-native mode, a third-party producer alone is not
    enough for this integrity-promising surface to advertise BBS. The producing provider receives
    a separate deep copy of every BBS message: `IReadOnlyList<byte[]>` protects only the outer
    collection, so sharing its mutable elements would let the producer rewrite the verifier's
    evidence. It receives a separate copy of the **header** too (issue #33): a read-only span
    does not stop a provider writing to the array behind it, and over an empty message list the
    header is the whole signed statement. The provider also gets its own temporary private-key
    copy as specified by NFR-6.3. **What this covers is a provider that writes to the
    buffers it was handed, and nothing more.** It does not cover a provider that computes its
    way to memory it was not handed: the adversarial pass reached the store's own verification
    snapshot from the handed header span with `Unsafe.Subtract` — no `unsafe` keyword, no
    reflection — because the two arrays are allocated next to each other, and got a wrong
    signature returned every time. No managed library can stop code that does address
    arithmetic outside the buffers it was given; an injected provider is trusted not to.
    Pairs generated through `GenerateAsync(KeyGenerateRequest)` and imported through
    `ImportAsync(KeyImportRequest)` are likewise independently re-derived from their private half
    before commit; matching `KeyType` and public-key length alone cannot prove the halves belong
    together. (Key agreement has no verifier at all and is length-checked only.)
    **Recoverable output is covered too (issue #117).** Before `SignDigestAsync(KeySignDigestRequest)`
    returns, the store checks the result: a 64-byte `R‖S`, a recovery id in 0–3, `S ≤ n/2`, and
    recovery, through `Secp256k1Recoverable.RecoverPublicKey`, to the public key the store
    advertises for the instance. A result that fails is `Unavailable`. In the reference store the
    producer is the library's own `Secp256k1Recoverable.Sign` (RFC 6979, low-S), not the injected
    `ICryptoProvider`, and the check still runs: against the store's own copy of the digest, with a
    separate copy handed to the producer, and on a copy of the produced signature. Every pair the
    store holds was checked before it was stored, so the check guards the producer and the store's
    own state; tests reach it through an internal producer seam and by planting a malformed entry
    in the backend. A failure inside the producer (such as a stored scalar that is not valid)
    is `Unavailable` too, with the original as `InnerException`; its `OperationCanceledException`
    passes only when the caller's token is cancelled, and its `ObjectDisposedException` only when
    the store or backend is disposed (rule 10).
    `KeyInstanceSigner` treats its store as untrusted, since the store may be a third-party KMS or
    HSM adapter. It re-checks against its own construction-time snapshot of the public key and
    never re-reads the key from the store. `SignDigestAsync` applies the same four checks against
    the signer's own copy of the digest; `SignAsync` verifies the store's signature with the
    algorithm's encoding through a private `DefaultCryptoProvider`, never through the store, so a
    store that lies in both its signature and its info still fails. Both check the length of the
    store's result before copying it (PR #125 review: a 16 MiB response used to cost a 16 MiB
    copy): on `SignAsync` the exact length the algorithm fixes or, for a DER id, an upper bound of
    72, 104 or 141 bytes (`SEQUENCE { INTEGER r, INTEGER s }` with a leading zero on each; for
    P-521 the longest real signature is 139 bytes), and on `SignDigestAsync` 64 bytes. They then
    verify the copy, and a failure is `CryptographicException` (FR-12b parity). The reference
    store applies the same table, held once in the library, to its provider's signature before
    copying it, and reports a DER result over the bound as `Unavailable`. Because it
    verifies, the signer accepts only the `Sign` ids in the table above, each for its own key
    type; a store with ids of its own supplies its own `ISigner` for them. On the ordinary path a
    valid high-S secp256k1 signature verifies (FR-3, RFC 8812 interoperability) and is returned as
    the store produced it; low-S is required on the recoverable path only. The signer returns
    whatever valid signature the store produced, so it is deterministic exactly when the store is
    (FR-12b). The signer refuses
    `SignAsync` data over its capability's `MaxInputBytes` itself, naming `data`, before it copies
    anything or calls the store, and on `SignDigestAsync` it checks the digest length and key type
    itself. Those faults, and its `CryptographicException` for a `null` task or a signature that
    fails its checks, are its own and are never reclassified. What the store throws,
    synchronously or through its task, is classified by origin, as rule 10 classifies a
    provider's exceptions (owner decisions Q4 and Q5, PR #125 review). `KeyNotFoundException` (the
    stale-instance outcome) and `KeyStoreException` (the taxonomy, `RetryAfter` included) pass
    through as the same instance. `OperationCanceledException` passes only when the caller's token
    is cancelled, whatever token it carries. `ObjectDisposedException` passes only when the signer
    can see that the store is disposed, which it can for a `CapableInMemoryKeyStore` only (that
    store or its backend is disposed); from any other store, including one that wraps a disposed
    `CapableInMemoryKeyStore`, it is a claim the signer cannot check, so neither it nor a
    cancellation reaches the caller when such a store reports a disposal, even with the caller's
    token cancelled. Everything else — an `ArgumentException` of any subtype (every part of a request the caller supplies has already
    passed the signer's checks, so the store is refusing something the signer was built with, or
    misreports), an `AggregateException` (never unwrapped, even when it holds only a cancellation
    of the caller's cancelled token), any other exception, and a cancellation or disposal that did
    not pass — is `KeyStoreException(Unavailable)` with the store's exception as `InnerException`
    and a null `RetryAfter`.
12. **Identifiers and aliases must be well-formed UTF-16.** `Encoding.UTF8` uses replacement
    fallback, so every unpaired surrogate — and U+FFFD itself — encodes to the same three bytes.
    Any identifier that reaches a UTF-8 encoding (the mutation fingerprint, a backend's wire
    format) would then be indistinguishable from a different identifier, and one caller's mutation
    would silently *replay* another's rather than conflicting. Rejected at the boundary with a
    parameter name; well-formed surrogate pairs stay legal.
13. **Import must prove the public key belongs to the private key.** `StoredKeyInfo.PublicKey` is
    the verification identity downstream DID/VC code publishes. The store derives the public key
    from the transferred secret and rejects a mismatch before commit; the transfer is spent either
    way, because the store has already seen the secret. Both `TransferableKeyMaterial.FromRawKey`
    and `FromKeyPair` refuse undefined key types and wrong-length material at construction, before
    it ever crosses the boundary. The transfer factories check the type and lengths. The transfer's
    public key is caller-supplied metadata. The reference store verifies correspondence to the
    derived public key before committing a fresh import (#59).
14. **A callback must not re-enter what invoked it, and untrusted callback code must not run
    under a private lock.** `Monitor` is reentrant, so a provider callback would otherwise pass
    straight through the backend lock — and a nested delete zeroizes the pinned buffer an
    in-flight private-key borrow is still reading. Re-entry on the same thread is refused. The
    same rule governs the import reader that 1.7.0 published (`KeyMaterialReader<T>` via
    `Consume`): a reader that calls `Consume` again on the material it is reading — or a
    concurrent `Consume` from another thread while a read is live — is refused, because the second
    read would both break read-exactly-once (the read counter reaches 2) and zeroize the buffers
    the live read is borrowing, leaving the accepting store to commit an **all-zero key**.
    Beyond re-entry, `Consume` runs the reader with the material's own lock **released**: the
    reader is now arbitrary out-of-assembly code that will take the store's lock, so holding the
    material lock across the call would splice it into the application's lock order, and an
    ordinary two-lock cycle (a read under the store lock racing a `Dispose` under the store lock)
    would deadlock — stranding the secret un-wiped in the pinned buffer. The lock guards only the
    state transitions and the wipe. Where it guards the latch and the wipe (the cleanup after a
    read, `Dispose` and `Discard`), `Thread.Interrupt` cannot end the wait for it (FR-18 item 6,
    2.0.0, issue #122). Before that, an interrupt in the cleanup left a finished read with
    `_reading` set and the material neither latched nor wiped, so a retry was refused as re-entry
    and `Dispose` deferred to a wipe that never came. The claim before the read stays interruptible, and an
    interrupt there leaves the material unread. Both hazards became reachable only when 1.7.0 published
    `Consume`; while it was internal the sole caller was the reference store, whose reader neither
    re-enters nor takes a conflicting lock.

**Reference implementation.** `CapableInMemoryKeyStore` implements all of it end to end, over a
shared `InMemoryKeyStoreBackend` (keys keyed by `(namespace, alias)`, mutation ledger keyed by
`(namespace, kind, operationId)`). Since 2.0.0 it is NetCrypto's only key store: the alias-only
`InMemoryKeyStore` it was built beside in 1.6.0 was removed (issue #118). Sharing the backend across instances is what makes namespace isolation and
receipt durability testable at all — over separate dictionaries both claims are vacuous. Of the
taxonomy it produces `Unsupported`, `IdempotencyConflict`, and `Unavailable`; it never produces
`AccessDenied`, `Throttled`, or `OutcomeUnknown`, because it has no remote call to be denied,
throttled, or lost and its commit is a single locked write. It advertises Generate and Import for
an explicit list of the eight key types, not for every value of the enum, so a member appended to
`KeyType` is `Unsupported` there until it is listed (issue #78, FR-1).

Request-based digest signing (issue #117) reports every failure inside its producer as
`Unavailable` (rule 11), and the key-type refusal as `Unsupported`. A stored public key whose
length its key type does not allow makes `CreateSignerAsync(alias, instanceId, algorithm)` report
`Unavailable` rather than an argument fault, because no argument of the call is wrong. Generate and
import check that length before they store a key, so this guards the store's own state.

For request-based signing, BBS signing, and key agreement, the reference store reports
stored-key length failures, provider argument faults naming `privateKey`, and provider-thrown
`KeyStoreException` instances as `KeyStoreException(Unavailable)` with the original as
`InnerException` and a null outer `RetryAfter`. Signing data, BBS messages, and BBS headers
are bounded by the store before delegation. Provider argument faults naming these inputs also
surface as `Unavailable`. A provider argument fault naming the agreement peer (`publicKey`)
surfaces as `ArgumentException(request)`. The reference store currently applies that same
classification to any provider `CryptographicException` during agreement, since providers also
use that exception for off-curve and low-order peer points. The ambiguity when the provider fails
internally with a valid peer is tracked in [#110](https://github.com/OpaqAI/crypto-dotnet/issues/110).

**Generator output in the reference store (issue #39, 2.0.0).** The request-based
`GenerateAsync(KeyGenerateRequest)` and `ImportAsync(KeyImportRequest)` never keep the instance
the key generator returned, whether it was generated or derived from the imported material. As
soon as the generator returns a pair, the store copies it, in one borrow, into a pair that only
the store references, and validates the copy. What it validates is what it stores. In that borrow,
before it allocates anything, it checks the pair's key type, and the lengths of both halves
against the algorithm table for the requested type. A pair of another type or shape is refused
as `Unavailable` without a copy, so generator output cannot choose the size of the pinned copy
the store makes under its backend lock. Before the call returns, it disposes the generator's
instance on every path, the successful one included (FR-18). It does so before it validates the
copy, while the copy is still under cleanup: disposing waits for the instance's lock, which the
generator can hold, and an interrupt does not end that wait (FR-18 item 6). A generator may keep its instance and
dispose it, write to it, or return it again, and none of that reaches a key these members
stored. An
instance returned again after the store disposed it cannot be copied and is refused as
`Unavailable`. Request calls on one backend run the generator under that backend's lock, so a
second call can get the instance only after the first has disposed it, and is refused. Two stores
over different backends can each copy one instance before either disposes it, and each keep a copy
of the same key. The store does not track instance identity across backends, and no store can
detect equal bytes in two different instances. The store's copy is disposed on every path on which the backend does
not end up holding it, including:
- a copy that fails validation, or an import whose transferred public key does not match;
- the store or backend disposed by the generator before the commit.

An interrupt while the store waits to retire the generator's instance, or, on import, while
`TransferableKeyMaterial.Consume` waits to latch and wipe the material, does not end that wait, and
the instance or the material is still wiped; the interrupt stays pending on the thread (FR-18
item 6).

The injected `TimeProvider` is read before the generator runs (#114, next paragraphs), so no copy
exists yet when it throws or disposes the store.

Both members run the generator under the backend lock. It can dispose the store or its backend
there, because the re-entry guard does not refuse `Dispose`. So both re-check disposal after the
generator has returned and before they commit: a call whose generator disposed the store or
backend and returned reports `ObjectDisposedException` and commits nothing. On an import this comes after acceptance, so
the material is spent and no receipt is written, as for any failure after acceptance (rule 7).
The time provider runs under the same lock, before the generator; "Clock reads in the reference
store" below covers it.

**Clock reads in the reference store (issue #114, 2.0.0).** Rule 5 records an outcome for every
mutation that takes effect, and the receipt's `RecordedAt` comes from the injected
`TimeProvider`. So each request-based mutation reads the clock before it changes anything. A call
reads it at most once, under the backend lock, after its replay lookup, its token check and, on
generate and import, its duplicate-alias check. A replay, an already-cancelled call and a
duplicate alias do not read it.
- generate reads it before the generator runs;
- import reads it before acceptance, that is before the store reads the secret (it reads the
  public metadata earlier, before the lock);
- delete reads it before it removes or wipes the key.

Then it checks store disposal, backend disposal and the caller's token again, in the order every
entry point uses. The clock is injected code that can dispose either under the lock, and it may run
long enough for the caller to cancel. Nothing has changed yet, so a token cancelled while the clock
ran is honored with `OperationCanceledException` (rule 6), if the store and backend are still live;
a clock that also disposed either one gets `ObjectDisposedException`. Whatever the clock does, the mutation
itself changes nothing and records nothing unless the clock returns a time, the store and backend
are still live, and the caller's token is not cancelled.

A clock that throws without disposing anything leaves the mutation with no effect. No key is
generated. Import material is unread and still the caller's, so the caller can retry with it
(rule 7). The key a delete addressed is still stored, unwiped and usable. A retry under the same
operation id is then a fresh attempt, not a replay.

A clock that disposes the store or its backend and then returns, or throws
`ObjectDisposedException`, gets `ObjectDisposedException`. One that disposes and then throws
something else gets what the table below gives for that exception. Disposal has its own effects:
the disposed store answers no retry, and a disposed backend has already wiped every key it held,
the delete's target included.

Before 2.0.0, delete read the clock after it had removed and wiped
the key. A throwing clock left that delete with no receipt, and a retry reported
`Deleted = false` for an operation that did delete. Import read the clock after acceptance, so a
throwing clock spent the material of a call that stored nothing.

The clock's exceptions are classified the way the request-based signing, BBS signing and
agreement paths classify a provider's (#46):

| What the clock throws | Reported as |
|---|---|
| `OperationCanceledException`, with the caller's token cancelled | passes through; the mutation has changed nothing, so the cancellation is honest |
| `OperationCanceledException`, with the token not cancelled | `Unavailable` |
| `ObjectDisposedException`, with the store or its backend disposed | passes through; the disposal re-check reports the same |
| `ObjectDisposedException`, with both live | `Unavailable` |
| `KeyStoreException` | a new `Unavailable`; the clock's error code and `RetryAfter` describe the clock, not the store |
| the re-entry refusal, for a clock that calls back into the store | `Unavailable` |
| anything else | `Unavailable` |

The two pass-through conditions are checked by exception filters. Every `Unavailable` keeps the
original as `InnerException` and has a null `RetryAfter`. The clock takes no caller input, so
nothing it throws is an argument fault. The key-generator wrappers on
the generate and import paths (#39) differ on the two pass-through rows: they report a
generator's `OperationCanceledException` or `ObjectDisposedException` as `Unavailable` in every
case. No other member reads the clock. `GetMutationOutcomeAsync` returns stored receipts.

**Cancellation in the reference store (issue #48, 2.0.0).** Rule 6 governs the three mutations:
they check the token after the replay lookup and before they change anything, so a recognized
replay is still answered. Since #114 they read the injected clock after that check, so they check
the token again once the clock returns, at the last point before acceptance (see "Clock reads in
the reference store"). Every other member checks the token after the checks
the store makes on the call itself. That covers discovery, `GetMutationOutcomeAsync`, both
`GetInfoAsync` overloads, `ListKeysAsync`, `SignAsync`, `SignDigestAsync(KeySignDigestRequest)`,
`SignBbsAsync`, `DeriveSharedSecretAsync` and `CreateSignerAsync(alias, instanceId, algorithm)`.
The store's own checks are arguments, store disposal, algorithm,
capability, and `MaxInputBytes`, which for BBS means the whole message list. The token check
comes before the store copies the input for the provider, reads a stored key, generates a key
or invokes a provider. So an already-cancelled call returns without waiting for the backend
lock. At that check a disposed backend is reported before the cancellation, as on the mutation
paths. Discovery is the exception, because it never touches the backend: it checks only the
store's own disposal before the token.

Every path that takes the backend lock, the three request-based mutations included, checks
disposal first thing under it: store disposal, then backend disposal. Every lock-taking member
except those three mutations made the same checks before the lock, so this repeats them. The
request-based mutations check only store disposal before the lock. A store or backend disposed
while the call waited is therefore reported before anything is read or changed, and on a
mutation before the replay lookup. Most lock-taking members then check the token immediately,
so a token cancelled while the call waited is honored. The three request-based mutations take
that token check differently: after the replay lookup. A cancelled token throws
`OperationCanceledException`, and the call has no effect. Transferred import material stays
unread. So the store's own checks take precedence over cancellation. Faults that only the stored key or the provider can
reveal are not reached: an unknown alias or stale instance, a stored key that cannot perform
the operation (for `SignDigestAsync`, a key that is not secp256k1; for `CreateSignerAsync`, a key
whose type does not match an advertised algorithm), or a peer key that is not a valid point. An
algorithm `CreateSignerAsync` does not advertise at all is the store's own check and is reported
ahead of the cancellation. Providers, and the digest producer, take no token. Once one is
invoked, the store does not stop the call for cancellation. On the request-based members,
rule 10 also applies (to the digest producer too): a provider's own `OperationCanceledException` passes through only when
the caller's token really was cancelled.

**Boundary — what this deliberately does not add:** no export operation anywhere; no KDF and no
protocol semantics (`DeriveSharedSecretAsync` still returns raw Z; BBS keeps its draft-pinned
meaning); no router/profile/policy machinery — which store handles which key is downstream
composition. A paged `ListKeysAsync` is out of scope and tracked separately.

**Acceptance criteria:**
- [ ] Every advertised sign tuple round-trips against the `ICryptoProvider` oracle, and every
  advertised agreement tuple produces a Z byte-for-byte equal to the extractable equivalent.
- [ ] A curated set of unadvertised tuples (wrong curve for the id, an id from another operation,
  case variants, an encoding variant that does not exist) each throws `Unsupported` **before**
  mutation, with store contents asserted unchanged.
- [ ] `es256-p1363` output verifies under `IeeeP1363` and **fails** under DER, and the converse;
  P-384/P-521 widths are 96/132; `es256k` is always 64-byte compact.
- [ ] Delete → recreate alias → the stale `KeyInstanceId` fails sign and agreement
  (`KeyNotFoundException`), returns `null` from `GetInfoAsync`, and deletes nothing; the current
  instance still works; ids never repeat across the backend lifetime.
- [ ] Two instances over one backend with disjoint namespaces: cross-namespace get/list/sign/
  agree/delete/`CreateSignerAsync` **and the alias-only `GetInfoAsync`** all fail; the same
  `KeyOperationId` in two namespaces does not collide.
- [ ] Same id + same request → same logical result with `Replayed = true` and exactly one key;
  same id + different request → `IdempotencyConflict`; the fingerprint is unambiguous across
  field boundaries (an alias containing a plausible delimiter cannot collide); the ledger
  survives a store "restart" over the same backend; receipts read back per kind.
- [ ] Accepted import latches the material unreadable and zeroizes its buffer (FR-18 probe
  pattern); a failure before acceptance leaves it usable for exactly one retry; a replayed import
  never **reads** the material (asserted with a counting accessor); no member exposes private
  bytes (reflection assertion over the public surface).
- [ ] Cancellation before acceptance → `OperationCanceledException` with **no key and no
  receipt**; an import cancelled before acceptance leaves the material usable.
- [ ] A token cancelled before the call makes `SignAsync`, `SignBbsAsync`,
  `DeriveSharedSecretAsync`, both `GetInfoAsync` overloads and `GetMutationOutcomeAsync` throw
  `OperationCanceledException`, and makes each request-based mutation throw the caller's
  cancellation with no effect: nothing generated, import material unread, no key removed or
  wiped, no receipt. The provider and key generator are not invoked, as counting doubles assert.
  A token cancelled while the call waits for the backend lock is honored the
  same way, on every member that re-checks it. In both cases an unknown alias reports the
  cancellation, not `KeyNotFoundException`, `null` or `false`. These members return an
  already-cancelled call while another call holds the lock instead of queueing behind it. The
  request-based mutations do queue, because they answer a replay under the lock.
- [ ] The store's own faults still take precedence over cancellation: an over-bound input, an
  unadvertised algorithm, an invalid alias, instance id, digest or key type, null import
  material, and a disposed store or shared backend. Disposal counts whether it happened before the call or
  while the call waits for the lock. That second case is checked on every path that takes the
  lock, the mutations included, and the call stores no key, writes no receipt and reads no
  import material. A store disposed while a replay waits answers no replay. A request generate
  or import of an alias that already exists reports the disposal, not the duplicate alias, and
  the generator does not run. A request generate interrupted while it waits for the lock
  generates nothing and has no effect. A
  store that owns its backend is marked disposed before its `Dispose` waits for the lock to
  dispose that backend. So a call waiting for the lock reports the disposal whichever of the two
  gets the lock first.
- [ ] A token cancelled while the provider runs does not stop a successful call. On the
  request-based paths, a provider's own cancellation surfaces only when the caller's token was
  cancelled. Each test above fails with its check reverted or moved (issue #48).
- [ ] Request-based generate and import (issue #39):
  - A pair of the wrong type or the wrong shape (a public or private half of another length,
    including a 1 MiB one) is refused as `Unavailable` before any store-owned copy is allocated,
    and the generator's instance is wiped. A copy that fails validation (mismatched halves) is
    wiped. When the thread is interrupted while it waits to retire the generator's instance,
    whose lock the generator holds, the wait continues: the instance is wiped once the generator
    lets go, the call stores its copy, and the interrupt is still pending afterwards (#122). On
    import the same holds when the thread is interrupted in the material's cleanup, whose lock
    another thread holds, and the material is consumed and wiped. A 1 MiB half
    costs the refusing call's thread far less than 1 MiB of allocation.
  - After a successful generate or import, the generator's instance is wiped, and the stored key
    is the store's copy and still signs.
  - A generator that returns an instance again after the store has disposed it gets
    `Unavailable`, and cannot wipe or share the stored key.
  - When the generator disposes the store or the backend and returns, the call gets
    `ObjectDisposedException`, nothing is committed, and the copy is wiped.
  - A request-based generate of an existing alias never runs the generator.
  - Each test fails with its fix reverted or under an isolating mutant.
- [ ] Clock reads in the request-based mutations (issue #114):
  - A throwing clock on generate, import or delete gives `Unavailable`, with the clock's exception
    as `InnerException` and a null `RetryAfter`. The generator is not run, import material is
    unread, the addressed key is still stored, unwiped and signing, and no receipt is written.
  - A retry under the same operation id after the clock recovers takes effect, records its outcome
    with the clock's time and reports `Replayed = false`. An import retry uses the same material
    object. A further call with the same request replays the outcome; for import that call carries
    new material holding the same key, because the retry spent the first.
  - A successful mutation reads the clock exactly once: a clock that fails from its second read on
    does not disturb it. Two successive mutations on one store record their own readings. A
    replay, an already-cancelled token and, on generate and import, an existing alias are answered
    without reading the clock, and with their own result or exception.
  - A clock that throws `OperationCanceledException` after the caller's token was cancelled, or
    `ObjectDisposedException` after it disposed the store or backend, has that exception pass
    through. The cancellation passes whichever token it carries: the caller's, none, or another
    cancelled one. A cancellation the caller did not request (no token, a cancelled token that is
    not the caller's, or the caller's token while it is live), the clock's own disposal, a
    `KeyStoreException` from the clock and a clock that calls back into the store give
    `Unavailable`. So does any other exception the clock throws after it cancelled the caller's
    token or disposed the store or backend. An `ArgumentException` from the clock, and a
    `KeyStoreException(Unavailable)` with a retry hint, give a new `Unavailable` with a null
    `RetryAfter`. In none of these cases does the mutation
    itself change anything or record a receipt. When the clock disposed the backend, the delete's
    target stays wiped and the backend holds no key.
  - A generator's `OperationCanceledException` after it cancelled the caller's token, and its
    `ObjectDisposedException` after it disposed the store or backend, give `Unavailable`, on
    generate and on import.
  - A clock that cancels the caller's token and returns gets `OperationCanceledException`
    carrying that token, with no effect and no receipt: the generator is not run, the material is
    unread, and the delete target is still stored and signs. A clock that also disposes the store
    or backend gets `ObjectDisposedException`, because disposal is reported first. A recognized
    replay is still answered with a cancelled token, without reading the clock.
  - A clock that disposes the store or backend and returns gets `ObjectDisposedException` before
    the generator runs, the material is read or the delete removes the key.
  - Each test fails with its fix reverted or under an isolating mutant.
- [ ] Request-based replacements (issue #117):
  - `SignDigestAsync(KeySignDigestRequest)` recovers to the instance's public key, is low-S and,
    in the reference store, deterministic (same digest twice gives the same bytes and recovery
    id), signs an all-zero
    digest, and reproduces the published EIP-155 example (r, s, raw recid 0) for a key imported
    through `ImportAsync(KeyImportRequest)`. `Find(Secp256k1, SignDigest)` is non-null with
    `Algorithm == null` and `MaxInputBytes == 32`; no other key type advertises it; a capability
    for it with an algorithm is an `ArgumentException`. A SignDigest capability for Ed25519, P-256
    or X25519 names `KeyType` (also when its bound is wrong too, including a bound of 0 or -1), and
    one for secp256k1 with a bound of -1, 0, 1, 31, 33 or `int.MaxValue` names `MaxInputBytes`;
    through `with` on the store's capability a bound of 0 or -1 names `MaxInputBytes` too, as do
    1 and 33, and `KeyType = P256` names `KeyType`; with both set, the first one written is named
    (`KeyType` first names `KeyType`); `Operation = SignDigest` on a secp256k1
    Generate capability with a bound of 512, or on a P-256 one with a bound of 32, names
    `Operation`, while setting `MaxInputBytes = 32` first gives the store's capability. An object
    initializer is checked the same way: `Operation = SignDigest` on a secp256k1 Generate
    capability with a bound of 64 names `Operation`, `KeyType = P256` on a SignDigest capability
    names `KeyType`, and `MaxInputBytes = 64` names `MaxInputBytes`; an initializer cannot repair
    a SignDigest capability its constructor refuses (a bound of 64, or P-256). A
    capability set cannot be built or rewritten to hold a SignDigest entry for P-256. A P-256, Ed25519 or X25519 instance is
    `Unsupported` and the producer is not invoked. Unknown alias, stale instance (delete and
    recreate) and another namespace over a shared backend are `KeyNotFoundException`.
  - Through the internal producer seam: a signature under another key, a `null`, 0-, 63- or
    65-byte signature, recovery id −1, 4 or 27, the high-S twin that still recovers to the right
    key, and a zero `R` or `S` are each `Unavailable`. A producer that keeps its result and writes
    to it later cannot change what was returned. A producer that writes to the digest it was
    handed and signs its rewrite is `Unavailable`, and the caller's digest is unchanged. A
    producer's `ArgumentException("privateKey")`, `CryptographicException`,
    `KeyStoreException(Throttled)`, invented cancellation, own disposal or other exception is
    `Unavailable` with the original as `InnerException` and a null `RetryAfter`; its cancellation
    after the caller's token was cancelled, and its disposal after the store was disposed, pass
    through. A producer that calls back into the store is refused and reported as `Unavailable`,
    and the nested delete does not happen. A stored pair whose halves do not match, and one whose
    scalar is zero, are `Unavailable`; no public path stores either, so the tests plant them in the
    backend.
  - `CreateSignerAsync(alias, instanceId, algorithm)` returns a `KeyInstanceSigner` whose
    `KeyType`, `PublicKey` and `MultibasePublicKey` equal the instance info and whose signature,
    for every `Sign` id in the table, verifies under the public key in that id's encoding (and,
    for the NIST curves, not in the other). A secp256k1 signer is an `IRecoverableDigestSigner`
    whose `SignDigestAsync` equals the request path's result. A non-secp256k1 signer's
    `SignDigestAsync` is `NotSupportedException`, and a 0-, 31- or 33-byte digest is
    `ArgumentException("digest32")`, without touching the store. Data over the capability's
    `MaxInputBytes` is `ArgumentException("data")` before the store is called and before any
    copy (a refused 16 MiB input allocates under 64 KiB), including a capability whose bound is
    smaller than the store's own. An `ArgumentException` from the store, whatever parameter it
    names (an info alias over the store's bound, or a store that blames a valid input), is
    `KeyStoreException(Unavailable)` with that exception inside, on both paths. A high-S secp256k1
    twin on the ordinary path verifies and is returned unchanged.
  - What the store throws, on both paths, whether it throws from the call, returns a faulted task,
    or throws after yielding: `ArgumentException`, `ArgumentNullException`,
    `ArgumentOutOfRangeException`, `DuplicateWaitObjectException`, `OperationCanceledException`
    and `TaskCanceledException` with the caller's token live (also one carrying another, cancelled
    token), `ObjectDisposedException` from a live double, `NullReferenceException`,
    `NotSupportedException`, `InvalidOperationException` and an `AggregateException` wrapping a
    `KeyStoreException` are each `KeyStoreException(Unavailable)` with that same exception as
    `InnerException` and a null `RetryAfter`; so is a task in the Canceled state with the caller's
    token live. `KeyStoreException(Throttled)` with a 3-second `RetryAfter`, and
    `KeyNotFoundException`, pass through as the same instance, `RetryAfter` kept. A store that
    cancels the caller's token and then throws `OperationCanceledException` (carrying no token,
    the caller's, or another cancelled one) has that same exception pass through, and a Canceled
    task after the caller cancelled gives `TaskCanceledException` with the caller's token. A double
    that wraps a disposed `CapableInMemoryKeyStore` gives `Unavailable` with its
    `ObjectDisposedException` inside, also with the caller's token cancelled. With the caller's
    token live, a cancellation on a token linked to the caller's, however delivered, is
    `Unavailable` with it inside, and so is a task cancelled through
    `TaskCompletionSource.SetCanceled`, with the `TaskCanceledException` for that task inside. A `KeyNotFoundException` subclass passes through as the same instance. An
    `AggregateException` holding the caller's own cancellation, after the caller cancelled, is
    `Unavailable` with it inside: it is not unwrapped. Through a `CapableInMemoryKeyStore` signer,
    a provider (ordinary path) or recoverable producer that disposes the store and throws
    `ObjectDisposedException` has that exception pass through, while one that throws it with the
    store live gives the store's own `Unavailable`, with it inside.
  - After a request delete and recreate, a signer for the old instance gets `KeyNotFoundException`
    on both paths, and a signer for the new instance
    works. A disposed store, and a live store whose shared backend is disposed, give
    `ObjectDisposedException` through the signer, with or without a cancelled token; a live store
    with a cancelled token gives `OperationCanceledException`.
  - `CreateSignerAsync` faults: a null, empty, control-character, unpaired-surrogate or over-long
    alias names `alias`; `default` ids name `instanceId` and `algorithm`; an ECDH, BBS, unknown or
    wrong-case id, and an id for another key type, are `Unsupported`; an unknown alias, stale
    instance or other namespace is `KeyNotFoundException`; a stored key whose public key is not a
    valid point (`0x04` and 64 zero bytes) is `Unavailable`, with the
    signer constructor's `ArgumentException` inside. A secp256k1 key stored in uncompressed form
    gives a signer whose `PublicKey` is the stored 65 bytes and whose
    `MultibasePublicKey` is the info's, and whose `SignAsync` verifies and `SignDigestAsync`
    recovers (uncompressed) to that key; uncompressed P-256, P-384 and P-521 keys sign likewise
    under both their P1363 and DER ids. (Since 2.0.0 no public path stores either key, because
    generate and import store only the compressed key they derived, so these tests plant them in
    the backend.) Argument faults come before store disposal, store
    disposal before an unadvertised algorithm, an unadvertised algorithm before backend disposal
    and cancellation, and cancellation before a missing key or a key-type mismatch.
  - The `KeyInstanceSigner` constructor names `store` and `info` for `null`, and `info` for a
    missing or `default` instance id, an empty, null, control-character or unpaired-surrogate
    alias, an undefined key type, a public key of the wrong length, an off-curve compressed
    secp256k1 or P-256 key, a secp256k1 hybrid encoding (`0x06`/`0x07`) of a valid point, 65 bytes
    behind a `0x02` prefix, and `0x04` with 64 zero bytes; X + p for a point on secp256k1 (X = 1,
    so p + 1), P-256 and P-521 (top byte `0x02`), compressed or uncompressed, while the canonical
    encodings of the same point are accepted; and for P-384 and P-521 a hybrid encoding of either
    parity, Y off the curve, a compressed X with no point, the point at infinity `0x00`, `0x04`
    with zero coordinates, and a compressed or uncompressed key with a trailing byte. It names
    `capability` for `null`, a `Sign` capability whose id is for another key type, an ECDH or BBS id presented as
    `Sign`, an unknown or wrong-case id, a capability for another key type, a non-`Sign`
    capability, and a `Sign` id under another operation. It does not call the store. It accepts
    the uncompressed form of the key the store holds, and signs on both paths. An info naming a
    valid point of another key is accepted and fails closed on use, on both paths.
  - Over a hostile store double: on the recoverable path a signature under another key, a
    malformed length or recovery id, and the high-S twin are `CryptographicException`; on the
    ordinary path a signature under another key, a `null` or empty signature, and meaningless
    bytes (DER for `R = S = 1`, one byte, 63 bytes of P1363, 64 zero Ed25519 bytes, an es256k
    `R‖S` above `n`) are `CryptographicException`. On both paths a store that keeps and later
    rewrites its result cannot change what was returned, and a store that writes to the input it
    was handed and signs its rewrite is `CryptographicException` with the caller's buffer
    unchanged. A store that signs with key B and reports key B in `GetInfoAsync` and
    `ListKeysAsync` is still rejected, and writing to the array behind the signer's `PublicKey`
    cannot change its identity. A store that returns a `null` task is `CryptographicException` on
    both paths, not a `NullReferenceException`. A well-behaved double round-trips on both paths.
    A 16 MiB signature for an `ed25519` or `es256-der` signer, and a 16 MiB recoverable
    signature, are `CryptographicException` and the call allocates under 64 KiB; a DER signature
    one byte over 72, 104 or 141 bytes is refused by its length before verification, and one of
    exactly that length reaches verification; the longest real DER signature (72 bytes for P-256,
    104 for P-384) round-trips. A 139-byte `es512-der` signature (`r = s = 2^520`, the length of
    the longest real P-521 one) reaches verification and fails there, and 200 real ES512 DER
    signatures, the longest 139 bytes, each pass the store's and the signer's length checks and
    verify. A store whose recoverable signatures use a fresh random nonce on every call is accepted: two calls over the
    same digest give different bytes, each low-S and recovering to `PublicKey`.
  - The reference store refuses a 16 MiB `es256-der` provider result as `Unavailable` while
    allocating under 64 KiB, and a DER result one byte over each bound before verification, and
    returns the longest real DER signature a provider produces (72 and 104 bytes); a 139-byte
    `es512-der` provider result reaches verification. The length table is pinned for every `Sign`
    id.
  - `ListKeysAsync` lists each key once, ordered by alias (ordinal), with its alias, key type,
    public key and an instance id (never `default`) equal to the id the request-based generate or
    import returned. Each entry equals `GetInfoAsync(alias, instanceId)` and `GetInfoAsync(alias)`.
    A request delete removes a key; delete and recreate lists only the new id; another namespace over the same backend lists only its own keys; an empty
    namespace lists none; changing the returned array changes neither the store nor a second
    listing. An out-of-assembly store can list its keys and build a `KeyInstanceSigner`.
  - The three members join the cancellation and disposal suites above: a token cancelled before
    the call or while it waits for the lock, a store or shared backend disposed before the call or
    while it waits, and an already-cancelled call that does not queue behind the lock.
  - Each test fails with its guard reverted or under an isolating mutant.
- [ ] The alias-only layer is gone (issue #118):
  - The built assembly has no type named `IKeyStore`, `InMemoryKeyStore` or `KeyStoreSigner`;
    `ICapableKeyStore` extends only `IKeyStoreCapabilityProvider`; `CapableInMemoryKeyStore` has
    no `ListAsync`, every remaining key operation takes a request or an instance id, and no
    public signature names a removed type (reflection over the compiled assembly).
  - `GetInfoAsync(alias)`, called through `ICapableKeyStore`, finds a generated or imported key
    with the instance id its mutation returned, equal to the instance-checked lookup; gives `null`
    for an alias that holds no key and after a request delete; after delete and recreate reports
    the new id while the old id no longer resolves; and `GetInfoAsync(alias, default)` binds to it.
    Null, empty, control-character and over-long aliases name `alias`; a disposed store or shared
    backend is `ObjectDisposedException`, ahead of a cancelled token; a cancelled token, before
    the call or while waiting for the lock, is `OperationCanceledException`. An out-of-assembly
    store implements it.
  - `StoredKeyInfo.InstanceId` is a `required` `KeyInstanceId`, and a `default` id is refused in an
    initializer and a `with` expression, naming `InstanceId`.
  - `KeyMutationResult`, `KeyGeneratedOutcome` and `KeyImportedOutcome` have no `InstanceId` of
    their own. For generate and import, fresh and replayed, `Info.InstanceId` is the stored
    instance and equals the receipt's; a replay after the key was deleted and recreated still
    reports the original instance; the delete receipt names the instance the delete addressed,
    whether or not it deleted anything. The receipt constructors refuse a `default` operation id
    (`operationId`) and the delete receipt a `default` instance id (`instanceId`); the result (on
    construction and on `init`) and the generate and import receipts refuse an info whose instance
    id is `default` (`Info`, `info`), which a serializer that ignores `required` members can
    produce; no id property of a receipt has a setter.
  - A concrete record in another assembly that derives from `KeyMutationOutcome`, through its copy
    constructor and with or without an attempted `private protected` or `protected` override of the
    closing member, does not compile (CS0534), and neither does one deriving from any of the three
    receipts (CS0509, they are sealed); checked by compiling against `NetCrypto.dll` from the non-IVT
    ExternalStore test project, which also pins the closing member as `private protected abstract`.
    An ordinary use of the receipts and an ordinary record derivation compile there. The default
    System.Text.Json shape has no top-level `InstanceId` on the result or the generate and import
    receipts, `Info.InstanceId` present, and the delete receipt's own `InstanceId`.
  - Defenses only the removed import could reach (a wrong-length or out-of-range stored key, a
    mismatched or zero-scalar pair, a malformed stored public key) keep their tests by planting
    the entry in the backend.
  - Each test fails under an isolating mutant.
- [ ] `MaxInputBytes + 1` on sign, agreement, and BBS fails before the provider is called
  (asserted with a counting provider); exactly `MaxInputBytes` is accepted.
- [ ] BBS: store-held signature verifies under `IBbsCryptoProvider.Verify` with the same header
  and fails with a different one; `BbsSign` advertised iff `IsAvailable`; the BBS-absent path
  refuses with `Unsupported` without calling the provider.
- [ ] BBS with an empty message list (issue #33): the store-held signature is 80 bytes and
  verifies over no messages with the same header, with and without a header; the provider is
  handed an empty list exactly once and the list's elements are never read; the header alone
  still counts against `MaxInputBytes`; with BBS not advertised the request is `Unsupported`,
  not a parameter fault. The return path holds for the empty shape: a provider that refuses the
  empty list, returns `null` or a length other than 80, signs some other list, or returns a
  genuine zero-message signature under another key or over another header is rejected as
  `Unavailable` — and a provider that signs nothing in answer to a request that had messages is
  rejected the same way. So is a provider that **writes to the header buffer it was handed** and
  signs its rewrite, with or without messages (it verified, and was returned, before the provider
  got a header copy of its own). A header of exactly `MaxInputBytes` with no messages is signed;
  a `Count` of `-1` is a parameter fault.
- [ ] Adversarial wrap: no `NBitcoin`/NSec/Nethermind/native/platform exception type escapes any
  `ICapableKeyStore` member; a wrongly-sized or retained-and-later-mutated provider result cannot
  reach the caller (NFR-6).
- [ ] NFR-3 across the new surface in all three families, including the `default(T)` hole and
  `with`-expression mutation of every request record and identifier struct, asserting the
  parameter name. A `with` expression must not be able to install a value the constructor would
  have rejected — validation lives on the `init` accessor, not in a property initializer, because
  `with` skips the latter.
- [ ] A signature made under a *different* key, and a well-formed-but-meaningless DER or BBS
  signature, are rejected; a provider that also lies in `Verify` cannot bless its own forgery.
- [ ] An unpaired-surrogate alias or identifier is refused with a parameter name, and cannot
  replay a mutation issued under a different one; a well-formed surrogate pair still works.
- [ ] A `Messages` list whose enumerator and indexer disagree cannot sign past `MaxInputBytes`
  (asserted with a counting provider); one reporting an absurd `Count` (negative or
  `int.MaxValue`) fails as a parameter fault before any allocation.
- [ ] A BBS provider lying in **both** `Sign` and `Verify` cannot bless its own forgery (native
  suite present); an import whose key generator fails with a backend type surfaces as
  `Unavailable`, never the raw type; `with { Operation = … }` cannot produce an inconsistent
  operation–algorithm pair.
- [ ] An import whose public key does not belong to its private key is rejected before commit, and
  wrong-length material is refused at construction; an honest import still round-trips.
- [ ] A provider that calls back into the store on the same thread is refused rather than allowed
  through the backend lock, and the nested mutation does not happen.
- [ ] Each of the above fails with its guard reverted (the regression tests are proven genuine).
- [ ] `samples/NetCrypto.Samples.CapableKeyStore` exits 0 both with and without the native BBS
  library, and the FR-17 API coverage check passes.

### FR-8 — JWK conversion

Migrate `JwkConverter` verbatim (`ToPublicJwk(KeyType, byte[])`, `ToPublicJwk(KeyPair)`, `ToPrivateJwk(KeyPair)`, `ExtractPublicKey(JsonWebKey)`), including base64url handling via `NetCid.Multibase` and SEC1 compressed-point reconstruction. `KeyPair.ToPublicJwk()/ToPrivateJwk()` convenience methods migrate with `KeyPair` (FR-1).

**Acceptance criteria:**
- [ ] Migrated tests under `tests/NetDid.Core.Tests/Jwk/` pass unmodified.
- [ ] Round-trip per supported key type: raw key → JWK → `ExtractPublicKey` → identical bytes + `KeyType`.
- [ ] `ToPrivateJwk` includes `d`; `ToPublicJwk` output contains no private material (assert `D == null`).
- [ ] **OKP encoding lengths (#59).** Ed25519 and X25519 require exactly 32 public-key bytes,
  BLS12-381 G1 requires 48, and G2 requires 96. `ExtractPublicKey` throws
  `ArgumentException(jwk)` for an `x` coordinate that decodes to the wrong length, including
  zero bytes. Raw and key-pair JWK conversions throw `ArgumentException(publicKey)` for a
  wrong length. OKP conversion to JWK checks the length. BLS extraction also applies the point
  checks below.
- [ ] **Private encoding lengths (#59).** `ToPrivateJwk` and its `KeyPair` convenience method
  require the raw private-key width for the pair's type. P-384 requires 48 bytes, P-521 requires
  66, and each other supported type requires 32. A wrong length throws
  `ArgumentException(privateKey)` after public conversion succeeds. The transient private
  copy is wiped even when the length check fails. Source review verifies this by construction.
  The length check and encoding share the `try` whose `finally` wipes the copy.
- [ ] **On-curve guarantee (invalid-curve defense, RFC 7518 §6.2.2):** `ExtractPublicKey` validates every
  EC point against the stated curve via `EcPointValidator.EnsureOnCurve` **before** returning, throwing
  `CryptographicException` for an off-curve / out-of-range / identity point whose coordinates pass the
  exact-width check in the next criterion. The guarantee is stated in the
  method's XML doc and covered by a regression test using a *fabricated, self-consistent* (valid-length but
  off-curve) JWK — so consumers doing `ExtractPublicKey → DeriveSharedSecret` on an untrusted `epk` inherit
  the defense by default.
- [ ] **EC coordinate encoding (issues #140, #83).** `ExtractPublicKey` checks the decoded length of
  `x`, then `y`, before the on-curve check. Each must be exactly the curve's coordinate width: 32
  bytes for P-256 and secp256k1, 48 for P-384, 66 for P-521 (RFC 7518 §6.2.1.2–3: "MUST be the full
  size of a coordinate for the curve"). A coordinate of any other length, empty, shorter or longer,
  throws `ArgumentException(jwk)`: it is a malformed encoding. An empty coordinate is never read as
  the integer zero, and a shorter one is never read as a value with its leading zero bytes left out,
  even when that value is a point on the curve. Neither is reported as the invalid-curve
  `CryptographicException`, which stays the answer for full-width coordinates that are out of
  range, off the curve or the identity. Until #83 (2.0.0), a short non-empty coordinate was read as
  such a value: accepted when it was a point on the curve, with `x` restored to full width, and
  otherwise refused with `CryptographicException`. Tests drop the leading zero byte of a real key's
  coordinate on all four curves, so the trimmed value is on the curve and only the width rule can
  refuse it.
- [ ] **Full-width export (issue #83).** `ToPublicJwk(KeyType, byte[])` (compressed or uncompressed
  input), `ToPublicJwk(KeyPair)`, `ToPrivateJwk(KeyPair)` and the `KeyPair` convenience methods
  write `x` and `y` at the curve's full coordinate width, including a coordinate whose first byte is
  `0x00`, so `ExtractPublicKey` accepts every JWK they write. Tests with fixed keys whose `x` or `y`
  starts with `0x00` cover all four curves and all six writers.
- [ ] **BLS12-381 JWKs (issue #54):** for an OKP JWK with `crv` `BLS12381G1` or `BLS12381G2`, `ExtractPublicKey`
  applies FR-6's BLS import rule to `x` and throws `ArgumentException(jwk)` for a wrong length, the identity, an
  off-curve or outside-the-subgroup point, or a non-canonical encoding. (`ArgumentException`, not the EC
  branch's `CryptographicException`, per NFR-3.)
- [ ] **Parameter names for unsupported input (issue #113).** `ExtractPublicKey` throws
  `ArgumentException(jwk)` for a `kty` other than `OKP` or `EC` (case-sensitive, `null` included) and for a
  `crv` its `kty` does not support. The message names the supported values and does not repeat the JWK's `kty` or
  `crv` (issue #139, NFR-3). `ExtractPublicKey` reads `kty` and `crv` once each, so a later message that
  names the curve, such as a coordinate-width refusal, names the supported curve that `crv` matched. `ToPublicJwk(KeyType, byte[])` names `keyType` for a value outside the
  enum. `ToPublicJwk(KeyPair)`, `ToPrivateJwk(KeyPair)` and the `KeyPair` instance methods name `keyType`
  for a pair whose key type is outside the enum. Like `TransferableKeyMaterial.FromKeyPair`, these four name
  the component at fault rather than the containing pair. They read the key type before the disposed pair's
  public key, so a disposed pair whose key type is outside the enum gets `ArgumentException(keyType)` and
  any other disposed pair `ObjectDisposedException`. On all five conversion methods, a 33-byte compressed
  secp256k1 point whose `x` is not the x-coordinate of a curve point is `ArgumentException(publicKey)`, the
  name their wrong-length check uses.

### FR-9 — Dependency-injection registration

New thin extension (modeled on `NetDid.Extensions.DependencyInjection`): `public static class ServiceCollectionExtensions { public static IServiceCollection AddNetCrypto(this IServiceCollection services); }` registering `ICryptoProvider → DefaultCryptoProvider`, `IBbsCryptoProvider → DefaultBbsCryptoProvider`, `IKeyGenerator → DefaultKeyGenerator` and (issue #32) `IRandomSource → DefaultRandomSource` as singletons, all via `TryAdd` so consumer registrations win (this is the Posture-1 swap seam — concept §5). The
`IBbsHolderBindingProvider` service uses the final `IBbsCryptoProvider` resolved in the
current scope unless the application registers a holder-binding service explicitly.
Holder binding reports unavailable when the configured provider offers only plain BBS. `IRandomSource` is registered for the libraries built on NetCrypto; no NetCrypto type consumes it (FR-23 rule 1).
`IBbsPseudonymCustody → BbsHolderStateCustody` is registered as transient over the `IBbsHolderStateStore`
resolved in the current scope, and `IBbsHolderBindingCustody` resolves through the final
`IBbsPseudonymCustody` registration (issue #141), through a non-owning view when that registration is
disposable, so the container disposes it only by its own lifetime. NetCrypto registers no store, for the same reason it
registers no key store. Without one, resolving custody throws the container's
`InvalidOperationException`.

**Acceptance criteria:**
- [ ] `AddNetCrypto()` then resolve: the provider interfaces yield their defaults.
  Both BBS interfaces use the configured BBS provider, including a registration added
  after `AddNetCrypto()` or a replacement. Its proof limit applies through both interfaces.
  The holder-binding service preserves the BBS provider's lifetime and disposal ownership.
  A plain BBS provider remains usable through the inherited methods and reports holder
  binding unavailable.
- [ ] For each provider interface, register a consumer instance before `AddNetCrypto()`. Resolving that interface returns the consumer instance, and the consumer instance is the sole registration for that interface. Overriding a provider preserves the other defaults.
- [ ] No key store is registered: neither `ICapableKeyStore` nor `CapableInMemoryKeyStore`
  resolves. Where private keys live is the application's decision, and the reference store is for
  tests and development; a silently registered in-memory default would lose every key at process
  exit. (Before 2.0.0 the same rule was stated for `IKeyStore`.)
- [ ] Holder-state custody (issue #141) resolves over a store registered before or after
  `AddNetCrypto()`, follows a scoped store, and never disposes it. An explicit registration of either
  custody interface wins, and `IBbsHolderBindingCustody` resolves through an explicit `IBbsPseudonymCustody`:
  to that instance, or for a disposable one to a non-owning view that is not itself an `IBbsPseudonymCustody`.
  Without a store, resolution throws. No `IBbsHolderStateStore` and no `InMemoryBbsHolderStateStore`
  is registered.

---

## 3. Functional requirements — new primitives (Phase B)

### FR-10 — Hashing helpers (SHA-2)

`public static class Hash` exposing `Sha256`, `Sha384`, `Sha512` — each with `byte[] (ReadOnlySpan<byte>)` and a `TryHash`-style span overload — thin wrappers over BCL statics. Driver: SD-JWT disclosure hashing in `credentials-dotnet`.

**Acceptance criteria:**
- [ ] NIST FIPS 180-4 known-answer tests: SHA-256("abc") = `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`; SHA-512("abc") = the FIPS 180-4 documented digest; empty-input digests asserted for all three.

### FR-11 — Keccak-256

`public static class Keccak256` with `byte[] Hash(ReadOnlySpan<byte>)` and a span overload. **This is original Keccak (pre-NIST padding `0x01`), not SHA3-256 (`0x06`).** Implementation: vendored internal Keccak-f[1600] sponge (no new package dependency); cross-validated in tests against a reference implementation added as a **test-only** dependency (e.g. BouncyCastle `KeccakDigest`), which must not appear in `src/`.

**Acceptance criteria:**
- [ ] `Keccak256.Hash("")` = `c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470`.
- [ ] `Keccak256.Hash("abc")` = `4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45`.
- [ ] Differential test: 1,000 random inputs (lengths 0–1024, incl. exact multiples of rate 136 and ±1) match the test-only reference implementation.
- [ ] Negative control: output for "" differs from SHA3-256("") (`a7ffc6f8…`), proving correct padding.
- [ ] Ethereum address test: Keccak-256 of an uncompressed secp256k1 public key (64 bytes, no 0x04 prefix), last 20 bytes, matches a documented known key→address pair cited in the test.

### FR-12 — Recoverable secp256k1 ECDSA

`public static class Secp256k1Recoverable` (backed by NBitcoin.Secp256k1's recoverable API):
- `(byte[] Signature64, int RecoveryId) Sign(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> digest32)` — signs a **caller-supplied 32-byte digest** (no internal hashing; did:ethr digests are Keccak-256, computed by the caller). Compact R‖S, low-S normalized; `RecoveryId` ∈ {0,1,2,3}.
- `byte[] RecoverPublicKey(ReadOnlySpan<byte> digest32, ReadOnlySpan<byte> signature64, int recoveryId, bool compressed = false)` — returns 33-byte compressed or 65-byte uncompressed (0x04-prefixed) key.

**Boundary ruling (closes concept open question 2):** NetCrypto returns the raw recovery id. EVM `v`-encoding (`27 + recid`, or EIP-155 `35 + recid + 2·chainId`) is the wallet layer's job and must NOT appear in NetCrypto.

For a key held in a store, `ICapableKeyStore.SignDigestAsync(KeySignDigestRequest)` (FR-7b, 2.0.0,
issue #117) is the by-reference counterpart to `Sign`, with the same output and the same boundary
ruling. It replaced the alias-only `IKeyStore.SignDigestAsync`, removed in 2.0.0 (issue #118).

**Acceptance criteria:**
- [ ] Round-trip: random key → `Sign(digest)` → `RecoverPublicKey` equals the true public key (both encodings), 100 random iterations.
- [ ] Recovered-key signature verifies via existing `ICryptoProvider.Verify(KeyType.Secp256k1, …)` path (note: that path hashes internally with SHA-256 — verify against the preimage used to produce the digest accordingly, or assert via NBitcoin directly on the digest; the test must document which).
- [ ] Low-S: for every produced signature, S ≤ n/2 (assert against the curve order constant).
- [ ] Known-vector test: at least one published Ethereum-ecosystem recoverable-signature vector (cite source in test).
- [ ] Wrong recoveryId recovers a different key or throws — never silently the right key.

### FR-12b — Recoverable digest-signer abstraction (`IRecoverableDigestSigner`, 1.4.0, issue #21)

The abstraction over FR-12, so secp256k1 keys held behind `ISigner`/`ICapableKeyStore`
(HSM-first, non-extractable) can produce recoverable digest signatures. Driver: net-did's did:ethr
on-chain write path (EIP-155 transactions, ERC-1056 meta-transaction payloads), where the
caller computes a Keccak-256 digest and needs it signed **as-is** with a recovery id by a key
that may never leave its store.

- `public readonly record struct RecoverableSignature(byte[] Signature64, int RecoveryId)` —
  the 64-byte compact `R‖S` paired with the raw recovery id (0–3).
- `public interface IRecoverableDigestSigner` — `KeyType`, `PublicKey`, and
  `Task<RecoverableSignature> SignDigestAsync(ReadOnlyMemory<byte> digest32, CancellationToken ct = default)`.
  The digest is signed as-is (no internal hashing). The interface promises a **valid**
  recoverable signature — a 64-byte `R‖S`, low-S (`S ≤ n/2`), and a raw recovery id 0–3 that
  recovers to `PublicKey` over the given digest — and not identical bytes for a repeated digest,
  because a conforming HSM- or KMS-backed implementation may choose a random nonce on every call
  (PR #125 review; a breaking change to the 1.x wording, which promised RFC 6979 determinism).
  Both implementations check the recovery before returning: `KeyInstanceSigner` against its
  snapshot of the public key, and `KeyPairSigner` (PR #125 re-review) against its `KeyPair`'s public half byte for byte (compressed SEC1 at 33 bytes,
  uncompressed at 65). The pair's lock protects the length checks and copying of both
  halves into fixed-size stack buffers. Signing and recovery verification run after unlocking
  and can return the signature after `KeyPair.Dispose` completes. The signer wipes the 32-byte
  private snapshot when signing returns or throws, before recovery verification. A public half
  with a different length is refused before signing and copying. A pair assembled from mismatched halves or holding the right key in
  another encoding gets
  `CryptographicException` instead of a signature that does not recover to `PublicKey`. `KeyPairSigner.SignAsync` does not check the halves: `ISigner` promises no such
  check. To validate a result, a caller checks the shape (64 bytes, recovery id 0–3) and
  `S ≤ n/2`, since recovery alone also accepts the high-S twin, then recovers the public key over
  the digest it asked to have signed, in the SEC1 form of the key it expects (compressed when that
  key is 33 bytes), and compares the two byte for byte; a recovery that throws means the result is
  invalid. Recovery cannot tell a retry from a second
  signing of the same digest, since both recover to the same key, so a caller that needs to
  recognize or deduplicate an operation uses its own application request id. Determinism is a property
  of the in-repo implementations: `KeyPairSigner` signs through FR-12's
  `Secp256k1Recoverable.Sign` (RFC 6979), and `KeyInstanceSigner` returns what its store
  produced, so it is deterministic exactly when the store is, as `CapableInMemoryKeyStore` is.
  secp256k1-only in this library
  (Ed25519/BLS have no recovery-id concept).
- Implementations: `KeyPairSigner` (via a bounded stack snapshot, per FR-18) and
  `KeyInstanceSigner` (the `ISigner` that
  `ICapableKeyStore.CreateSignerAsync(alias, instanceId, algorithm)` returns pattern-matches to
  `IRecoverableDigestSigner`; it signs through `ICapableKeyStore.SignDigestAsync(KeySignDigestRequest)`,
  FR-7b). 1.4.0 shipped this through the alias-only `IKeyStore.SignDigestAsync` (a default
  interface implementation throwing `NotSupportedException`) and `KeyStoreSigner`; 2.0.0 removed
  both (issues #117, #118).
- **Boundary verification (external-store defense).** Because the backing store may be an
  arbitrary provider (HSM, cloud KMS), `KeyInstanceSigner.SignDigestAsync` verifies the store's
  returned signature before handing it back: it must be structurally valid (64-byte `R‖S`,
  recovery id 0–3), low-S normalized, **and** must recover to the signer's advertised `PublicKey`,
  else `CryptographicException`. The store-owned byte array is cloned before validation and
  only the verified clone is returned. The advertised public key is held as a private defensive
  snapshot taken at construction, and signing uses two digest snapshots: a verification copy
  retained by the signer and a separate copy handed to the store. The signer also rejects a
  non-secp256k1 key type before touching the store. These checks prevent malformed, malleable,
  mutable, or wrong-key store results from propagating through the abstraction, and prevent store
  mutation of caller/verification buffers. Every request names the key instance, so a delete and
  recreate under the same alias makes the stale signer fail with `KeyNotFoundException` before
  anything is signed; the recovery check stands behind that for a store that ignores the instance
  id. `KeyInstanceSigner` applies the same identity check on the ordinary path (FR-7b rule 11).
- `RecoverableSignature` equality is reference-based on `Signature64` (documented; consistent with
  the `Secp256k1Recoverable.Sign` tuple) — value comparison is the caller's responsibility.
- **Boundary:** FR-12's ruling is inherited verbatim — the raw recovery id only. Keccak-256
  digest computation and EVM `v`-encoding (`27 + recid`, EIP-155 `35 + recid + 2·chainId`)
  stay in the wallet layer and must NOT appear in NetCrypto.
- Input contract (NFR-3): digest length ≠ 32 → parameter-named `ArgumentException` **before**
  any crypto operation, at every entry point. Digest content is opaque — no semantic validation
  (an all-zero digest is a valid ECDSA input). On the signers (`KeyPairSigner`,
  `KeyInstanceSigner`) the parameter is `digest32` and a non-secp256k1 key is
  `NotSupportedException` naming the key type; a disposed `KeyPairSigner` is
  `ObjectDisposedException`. On the store, `ICapableKeyStore.SignDigestAsync(KeySignDigestRequest)`
  follows the request family (issue #117): a digest that is not 32 bytes is an `ArgumentException`
  naming `request`, a key that is not secp256k1 is `KeyStoreException(Unsupported)` (FR-7b rule
  1), an unknown alias or stale instance is `KeyNotFoundException`, and a disposed store is
  `ObjectDisposedException`. `KeyInstanceSigner` holds nothing to dispose; what its store throws
  is classified by FR-7b rule 11: a stale instance is the store's `KeyNotFoundException`, and a
  disposed store is `ObjectDisposedException` only when the store is a `CapableInMemoryKeyStore`
  the signer can see is disposed.

**Acceptance criteria:**
- [ ] Round-trip: `SignDigestAsync` output recovers via `Secp256k1Recoverable.RecoverPublicKey`
  to the signer's `PublicKey`, on the `KeyPairSigner`, store request
  (`SignDigestAsync(KeySignDigestRequest)`), and `CreateSignerAsync` → pattern-match paths
  (in-repo oracle).
- [ ] Low-S (S ≤ n/2) asserted through the abstraction. RFC 6979 determinism (same digest twice
  → identical signature and recovery id) asserted for the in-repo implementations that promise
  it, `KeyPairSigner` and `CapableInMemoryKeyStore.SignDigestAsync(KeySignDigestRequest)`; the
  abstraction promises validity only, so a `KeyInstanceSigner` over a store that chooses a fresh
  random nonce on every call is accepted, returning different bytes for the same digest, each
  low-S and recovering to `PublicKey`.
- [ ] Through `IRecoverableDigestSigner`, a `KeyPairSigner` over a `KeyPair` whose public half
  belongs to another key throws `CryptographicException` instead of returning a signature; one
  over a consistent pair, compressed or uncompressed public half, returns a signature that
  recovers to `PublicKey` in that form (PR #125 re-review). A `KeyPairSigner` whose public half
  is the negated point (either form), or the right key in another encoding (hybrid
  `0x06`/`0x07`, raw `x‖y`, a trailing byte), also throws `CryptographicException` and returns
  no signature; a public half that is neither 33 nor 65 bytes is refused before signing, so with
  a zero private scalar the caller gets that `CryptographicException`, not the scalar's
  `ArgumentException`, and a 16 MiB public half costs no copy of it (under 64 KiB allocated per
  call). Both signing and the recovery check run after the snapshot releases the pair's lock.
  The private stack span is wiped before recovery (issue #127). Through
  `KeyInstanceSigner` over `CapableInMemoryKeyStore`, a recoverable signature the store's own
  check refuses reaches the caller as `KeyStoreException(Unavailable)` with the
  `CryptographicException` inside, and an ordinary one as `KeyStoreException(Unavailable)`;
  one the signer's check refuses is `CryptographicException`. An invalid private scalar (zero, `n`, `n + 1`, all `0xFF`, 31, 33 or 0 bytes) with a
  valid public half is `ArgumentException` naming `privateKey`. A cancelled token still stops the
  call before signing with mismatched halves, and a digest the caller rewrites during the call is
  signed and checked as one snapshot.
- [ ] External known-good vector: the EIP-155 example (private key `0x4646…46`, published
  signing hash → published r/s and raw recid 0) reproduced through both the `KeyPairSigner`
  and key-store paths — pinned against published bytes, not writer/reader parity.
- [ ] Negative matrix: on the signers, a 0/31/33-byte digest → `ArgumentException("digest32")`,
  an Ed25519/P-256 signer → `NotSupportedException` without touching the store, a disposed
  signer → `ObjectDisposedException`; on the store, a wrong-length digest →
  `ArgumentException("request")`, an unknown alias or stale instance → `KeyNotFoundException`, a
  non-secp256k1 key → `KeyStoreException(Unsupported)`, a disposed store →
  `ObjectDisposedException`.
- [ ] Boundary verification: after a delete and recreate under the same alias, a stale
  `KeyInstanceSigner` fails with `KeyNotFoundException` and never signs under the new key; a
  signer whose info advertises another key refuses the honest store's signature
  (`CryptographicException`); a store returning a structurally invalid signature (wrong length /
  out-of-range recid), one under another key, or a high-S signature with adjusted recovery parity
  is rejected with `CryptographicException`; a non-secp256k1 signer fails before touching the
  store; a store-retained result buffer cannot mutate the caller's returned signature; a store
  cannot change the signed request by mutating its digest input; and writing to the buffers the
  signer was built from, or to its exposed public key, cannot change its identity; a well-behaved
  store's valid output still round-trips.

### FR-13 — AES-256-GCM (A256GCM)

`public static class AesGcmCipher`: `Encrypt(key32, nonce12, plaintext, aad) → (ciphertext, tag16)` and `Decrypt(...)` throwing `CryptographicException` (BCL `AuthenticationTagMismatchException` acceptable) on tag failure. BCL-backed.

**Acceptance criteria:**
- [ ] NIST GCM known-answer vectors pass (cite the CAVP/NIST source per vector; minimum: one 256-bit-key vector with AAD, one without).
- [ ] Tamper tests: flipping any single bit of ciphertext, tag, or AAD → decrypt throws.
- [ ] Key length ≠ 32 or nonce length ≠ 12 → `ArgumentException`.

### FR-14 — AES-256-CBC + HMAC-SHA-512 (A256CBC-HS512)

`public static class AesCbcHmacCipher` implementing the composite AEAD exactly per RFC 7518 §5.2.2 with the 512-bit key split (MAC_KEY = first 32 bytes, ENC_KEY = last 32 bytes), 16-byte IV, AL block = 64-bit big-endian bit-length of AAD, tag = first 32 bytes of HMAC-SHA-512(MAC_KEY, AAD ‖ IV ‖ ciphertext ‖ AL). Constant-time tag comparison (`CryptographicOperations.FixedTimeEquals`). Decrypt: verify tag **before** CBC decryption; tag failure throws without attempting decryption (no padding-oracle path).

**Acceptance criteria:**
- [ ] RFC 7518 **Appendix B.3** test vector reproduced exactly (key K, plaintext P, IV, AAD A → expected E and T as printed in the RFC).
- [ ] Tamper tests as in FR-13.
- [ ] Code-level assertion (test or analyzer) that tag verification precedes decryption and uses `FixedTimeEquals`.

### FR-15 — AES Key Wrap (A256KW)

`public static class AesKeyWrap`: `Wrap(kek32, keyData)` / `Unwrap(kek32, wrapped)` per RFC 3394 (default IV `0xA6A6A6A6A6A6A6A6`, 6·n rounds). Key data must be a multiple of 8 bytes, ≥ 16; violations → `ArgumentException`. Unwrap integrity failure → `CryptographicException`.

**Acceptance criteria:**
- [ ] RFC 3394 §4 vectors: at minimum §4.3 (wrap 128-bit key data with 256-bit KEK) and §4.6 (wrap 256-bit key data with 256-bit KEK) reproduce the RFC's printed outputs exactly.
- [ ] Round-trip with random KEK/key-data (sizes 16/24/32) is identity.
- [ ] Any single-bit corruption of wrapped output → `Unwrap` throws.

### FR-16 — XChaCha20-Poly1305 (XC20P)

**Revised from "deferred" (closes concept open question 1 the other way):** inspection of `didcomm-dotnet` proved NSec — already a NetCrypto dependency — exposes `AeadAlgorithm.XChaCha20Poly1305`, so no new dependency is required and didcomm-dotnet already relies on XC20P in production paths. In scope for v1.

`public static class XChaCha20Poly1305Cipher`: `Encrypt(key32, nonce24, plaintext, aad) → (ciphertext, tag16)` / `Decrypt(...)` — same shape as FR-13. NSec-backed (reference: §1.4); the implementation splits NSec's combined `ciphertext‖tag` output to keep the (ciphertext, tag) contract uniform with the other AEADs. Spec: draft-irtf-cfrg-xchacha-03 (XChaCha20-Poly1305 as used by libsodium/JOSE `XC20P`).

**Acceptance criteria:**
- [ ] draft-irtf-cfrg-xchacha-03 Appendix A AEAD test vector reproduced exactly (plaintext, AAD, key, nonce → expected ciphertext and tag as printed in the draft).
- [ ] Tamper tests as in FR-13 (ciphertext, tag, and AAD bit-flips each throw on decrypt).
- [ ] Key length ≠ 32 or nonce length ≠ 24 → `ArgumentException`.
- [ ] Round-trip property test (random key/nonce/AAD, plaintext lengths 0–4096) is identity.

### FR-16b — AEAD size metadata & base64url codec (1.1.0 ergonomics, issue #12)

Two shared-primitive ergonomics gaps every JOSE/DIDComm consumer otherwise re-implements locally.

**G5 — unified AEAD size metadata.** Each content-encryption cipher type exposes its key/nonce/tag
sizes as `public const int` so a JOSE builder can allocate the CEK and IV/nonce **before** calling
`Encrypt` and validate against the source of truth instead of a hard-coded table:
`AesGcmCipher` (`KeySizeBytes` 32, `NonceSizeBytes` 12, `TagSizeBytes` 16), `AesCbcHmacCipher`
(`KeySizeBytes` 64, `IvSizeBytes` 16, `TagSizeBytes` 32), `XChaCha20Poly1305Cipher`
(`KeySizeBytes` 32, `NonceSizeBytes` 24, `TagSizeBytes` 16). The IV/nonce name follows each cipher's
own parameter (CBC has an IV; GCM/XChaCha have a nonce).

**G4 — base64url codec.** `public static class Base64Url` provides `Encode(ReadOnlySpan<byte>) → string`
(RFC 4648 §5, no `=` padding) and `Decode(ReadOnlySpan<char>) → byte[]` (tolerates optional padding),
a thin wrapper over the BCL `System.Buffers.Text.Base64Url`. This is the single source of truth for the
JOSE/JWK byte boundary (headers, signatures, JWE `iv`/`ciphertext`/`tag`/`encrypted_key`, JWK
`x`/`y`/`d`, `apu`/`apv`). Placement note: base64url arguably belongs in a future JOSE-enveloping module;
it lands in the foundation package because that module does not exist yet.

**Acceptance criteria:**
- [ ] Each AEAD cipher type exposes its key/nonce/tag sizes as public constants, asserted against the
  bytes the cipher actually accepts and produces (a key one byte short of `KeySizeBytes` is rejected).
- [ ] `Base64Url` round-trips the RFC 7515 Appendix A.1 JOSE vector, emits no `=` padding, uses the
  URL-safe alphabet (`-`/`_`), tolerates padded input on decode, and throws `FormatException` on invalid
  input — including **whitespace** and any non-alphabet character (strict; the bare BCL decoder would
  silently strip whitespace, which a canonical JOSE primitive must not).

### FR-17 — Developer examples (`samples/`)

Every public API is exemplified by simple, runnable programs under `samples/`, following the `net-did` `samples/` convention. This is the developer learning path: a developer must be able to learn correct usage of any public API by reading samples alone, **never** by reading unit or integration tests.

**Structure and content rules:**

1. Eleven standalone console projects, one per API area, named as in §1.1 (`NetCrypto.Samples.{Area}`). Mapping:
   | Project | Demonstrates |
   |---|---|
   | `Keys` | `KeyType`, `IKeyGenerator`/`DefaultKeyGenerator` (generate, from-private, from-public), `KeyPair`, `PublicKeyReference`, `MultibasePublicKey`, Ed25519→X25519 derivation (both forms), EC point validation and rejection of the BLS identity key |
   | `Signing` | `ICryptoProvider`/`DefaultCryptoProvider` sign/verify per key type; `EcdsaSignatureFormat` — same P-256 key producing DER and IEEE-P1363, and why JOSE needs the latter |
   | `Signers` | `ISigner`, `KeyPairSigner`; `CapableInMemoryKeyStore` as an `ICapableKeyStore`, `StoredKeyInfo` and its `InstanceId`, `GetInfoAsync(alias)`, `CreateSignerAsync(alias, instanceId, algorithm)` and a `KeyInstanceSigner` built directly, as a third-party store would — illustrating the "private key never leaves the store" pattern |
   | `CapableKeyStore` | Capability discovery, namespace and key-instance identity, idempotent mutations, import, BBS signing by reference and portable errors |
   | `Bbs` | Multi-message and header-only signatures, proofs with selective or empty disclosure, matching revealed messages to strictly ascending indices, bounding verification with `MaxProofMessageCount`, and handling an unavailable BBS library |
   | `KeyAgreement` | X25519 `KeyAgreement`, raw `DeriveSharedSecret` (X25519 + P-256), feeding `ConcatKdf` and `Hkdf` — two parties deriving the same key |
   | `Hashing` | `Hash` (SHA-256/384/512), `Keccak256`, including a comment-level warning that Keccak-256 ≠ SHA3-256 |
   | `EvmSigning` | `Secp256k1Recoverable` sign over a Keccak-256 digest, `RecoverPublicKey`, deriving an Ethereum address from the recovered key (usage illustration only — the `v`-encoding boundary note from FR-12 repeated in comments); the `IRecoverableDigestSigner`/`RecoverableSignature` abstraction over key-store-held keys (FR-12b) |
   | `Encryption` | `AesGcmCipher`, `AesCbcHmacCipher`, `XChaCha20Poly1305Cipher`, `AesKeyWrap` — encrypt/decrypt round-trips with AAD, plus a deliberate tamper showing the authentication failure; every key, nonce and IV drawn from `DefaultRandomSource` (`GetBytes`, and `Fill` into a caller-owned buffer) rather than from the BCL (FR-23) |
   | `Jwk` | `JwkConverter` and `KeyPair.ToPublicJwk()/ToPrivateJwk()` round-trips; printing the JWK JSON |
   | `DependencyInjection` | `AddNetCrypto()`, resolving the interfaces, and overriding a default registration (the Posture-1 swap seam); resolving and replacing `IRandomSource`, and showing that key generation does not draw from the replacement (FR-23) |
2. Each sample: a single `Program.cs` (top-level statements), target ≤ ~150 lines, every step commented in plain language explaining *why*, not just *what*; `Console.WriteLine` output showing the result of each step; exit code 0 on success and non-zero on any failed expectation.
3. Samples reference the `NetCrypto` project (ProjectReference in the solution) and **no** test framework (`xunit`, `NUnit`, `MSTest`, `FluentAssertions` are forbidden in `samples/`).
4. `samples/README.md` indexes the eleven projects with a one-line description and a "start here" order.
5. Samples are part of the solution and CI: built with `-warnaserror` and **executed** (each must exit 0) in `build.yml`; the BBS sample must exit 0 both with the native library present (full demo) and absent (prints the `IsAvailable == false` path and skips gracefully) — it demonstrates the supported BBS-absent mode rather than failing in it.

**Acceptance criteria:**
- [ ] All eleven projects exist, build with `-warnaserror`, and run to exit 0 in CI on all three OS legs.
- [ ] **Coverage check (mechanical):** a CI script reflects over the `NetCrypto` public API surface and verifies every public type name and every public method/property name appears in at least one `samples/**/*.cs` file; the script's exemption list is empty (or each entry carries a written justification in the script, reviewed by the maintainer). CI fails on uncovered members — this is what makes "every public API is exemplified" agent-verifiable.
- [ ] `grep -rE "xunit|NUnit|MSTest|FluentAssertions" samples/` returns empty.
- [ ] `samples/README.md` exists and indexes exactly the eleven projects.
- [ ] The BBS sample run in the no-native CI leg (FR-20) exits 0 and prints the unavailable-mode path.

### FR-18 — Memory hygiene: deterministic zeroization of asymmetric key material (1.2.0, issue #17)

Private key bytes and seed-derived intermediates loaded into managed memory are wiped
deterministically when their owner is done with them, not left for the GC. Additive and
backward-compatible: callers that never dispose keep the pre-1.2.0 behavior exactly. This FR
extends the FR-1/FR-7 surface of `KeyPair`, the reference key store, and `KeyPairSigner` (the
"byte-identical to net-did" parity statements in those FRs predate it). The reference store was
`InMemoryKeyStore` until 2.0.0 and is `CapableInMemoryKeyStore` since (issue #118).

1. **`KeyPair : IDisposable`.** `Dispose()` zeroizes the private and public backing arrays via
   `CryptographicOperations.ZeroMemory`; it is idempotent; subsequent key-material access
   (`PrivateKey`, `PublicKey`, `MultibasePublicKey`, `ToPublicJwk`, `ToPrivateJwk`,
   `WithPrivateKey`) throws `ObjectDisposedException` (`KeyType` stays readable). The canonical
   private-key copy lives in a **pinned** allocation (`GC.AllocateArray(pinned: true)`) so a
   compacting GC cannot duplicate the secret before the wipe. Disposal waits for a borrow or
   for a signing snapshot to finish reading the backing arrays. Once captured, private signing
   snapshots may outlive disposal and are wiped by the signing method as specified below.
2. **Borrow API.** `T KeyPair.WithPrivateKey<T>(Func<ReadOnlySpan<byte>, T> use)` lends the
   canonical copy as a span — no heap copy escapes, so repeated use does not multiply unzeroed
   clones. The `PrivateKey` clone getter remains for compatibility; its XML docs point at the
   borrow API as the preferred path.
3. **The reference store owns what it stores.** Disposing a `CapableInMemoryKeyStore` that owns
   its backend, or disposing an `InMemoryKeyStoreBackend`, zeroizes every stored pair; the
   request-based `DeleteAsync` disposes the evicted pair (delete destroys the key, not just the
   directory entry); signing and agreement isolate the provider key as required by NFR-6.3. The
   store keeps only pairs it copied itself (FR-7b, issue #39), so a caller's pair is never the one
   it wipes. (1.2.0 specified this for `InMemoryKeyStore`, removed in 2.0.0.)
4. **`KeyPairSigner : IDisposable`.** Owns-and-disposes the wrapped pair by default; a
   three-argument constructor overload (`ownsKeyPair: false`) makes it non-owning. Both signing
   methods snapshot the private key in bounded stack storage and release the pair's lock before
   signing. `SignAsync` gives the provider the snapshot under NFR-6.3 and wipes it when the
   provider returns or throws. `SignDigestAsync` wipes its private snapshot when secp256k1
   signing returns or throws, before checking recovery against the captured public half.
5. **Generator/provider intermediates wiped in `finally`:** the Ed25519 expanded scalar and
   clamped X25519 scalar in `DeriveX25519FromEd25519` (stack-allocated and cleared), exported
   NSec private blobs, `ECParameters.D` after every platform import (`DefaultCryptoProvider`
   sign/ECDH and generator restore paths), secp256k1 stack buffers, the BLS IKM and `ToBendian()`
   scalar copies, and `JwkConverter.ToPrivateJwk`'s transient clone. secp256k1 generation,
   restoration, and both signing paths dispose the temporary NBitcoin `ECPrivKey` on exit
   to wipe the scalar it owns. The pinned NBitcoin.Secp256k1 4.0.0 leaves two complete
   copies of the private key in uncleared backend-owned managed hash buffers after every
   successful ordinary or recoverable signing operation. The external review also observed
   this in 4.0.1 and 4.0.5. Backend buffer cleanup is tracked in [#107](https://github.com/OpaqAI/crypto-dotnet/issues/107).
   BLS generation, restoration and signing also wipe the caller-backed, stack-allocated
   storage of the Nethermind `SecretKey`.
   Both groups derive the public point directly from that secret key using blst. The EC scalar range check
   compares fixed-length big-endian bytes instead of materializing the scalar in an unwipeable
   `BigInteger`.
6. **Interrupt-safe wipes (2.0.0, issue #122).** `Monitor.Enter` throws
   `ThreadInterruptedException` before it takes the lock, so an interrupt used to skip a wipe
   performed under a lock. `KeyPair.Dispose`, `TransferableKeyMaterial.Dispose` and `Discard`,
   the cleanup in `TransferableKeyMaterial.Consume`, and `InMemoryKeyStoreBackend.Dispose` (and so
   `CapableInMemoryKeyStore.Dispose` of a backend it owns) take their lock without letting an
   interrupt end the wait. They then do what they would have done without the interrupt (a
   `Dispose` during a live `Consume` read still latches at once and leaves the wipe to that read,
   per FR-7b rule 14), and re-raise the interrupt on the thread, so it stays pending as if it had
   arrived just after the call returned. The
   reference store's delete path, its cleanups and `KeyPairSigner.Dispose` wipe through
   `KeyPair.Dispose`, so an interrupt cannot skip their wipe either. A disposed backend keeps no
   reference to the pairs it wiped, so a signer that keeps a disposed store reachable does not keep
   its keys alive. The cost: an
   interrupt no longer frees a thread from these waits. A thread disposing a pair while another
   thread holds the pair's lock and does not return (for example in a `WithPrivateKey` callback),
   or disposing a backend while another thread holds the
   backend's lock and does not release it (for example while it runs an injected generator,
   provider or clock that does not return), waits for it even when interrupted. That includes a
   store's generate or import retiring a pair its key generator returned and still holds. A
   backend disposed on the thread that already holds its lock, by injected code a store runs under
   it, does not wait for that lock.
7. **Durable holder state (2.0.0, issue #141).** `BbsHolderStateCustody` writes each record into a
   pinned buffer and wipes it once the store's call completes, on success and on failure. It copies
   each array the store returns into a pinned buffer of its own, wipes the store's array at once,
   and wipes its own copy on every path. A stored commitment owns pinned copies of its secrets and
   wipes them on disposal, including a handle the store refused before the caller received it.
   `InMemoryBbsHolderStateStore` keeps pinned copies, wipes a record on delete, and wipes all of
   them on disposal without letting an interrupt skip it (rule 6). Copies a store makes of its own
   are outside NetCrypto's control.

**Honesty rule (docs):** managed-memory zeroization is best-effort — JIT spills, caller-held
clones, and strings (JWK `d`) are outside the library's control; the XML docs of `KeyPair`,
`WithPrivateKey`, and `ToPrivateJwk` state this explicitly.

**Acceptance criteria:**
- [ ] Disposing a `KeyPair` zeroizes the backing store (asserted via reflection) and makes
  key-material access throw `ObjectDisposedException`; double-dispose is a no-op; a
  never-disposed pair behaves exactly as before (clone-per-read).
- [ ] `WithPrivateKey` lends the canonical pinned copy by reference (no clone — asserted by
  reference identity), returns the callback result, and throws `ArgumentNullException(nameof(use))`
  for a null callback.
- [ ] The request-based `CapableInMemoryKeyStore.DeleteAsync` zeroizes the evicted pair and leaves
  the caller's source pair of an import intact; disposing a store that owns its backend zeroizes
  all pairs and subsequent operations throw `ObjectDisposedException`; a refused generate or import
  of an existing alias leaves the stored pair intact.
- [ ] `KeyPairSigner` disposal destroys the wrapped pair by default and leaves it alive with
  `ownsKeyPair: false`; post-dispose members throw.
- [ ] No internal NetCrypto code path reads `KeyPair.PrivateKey` without a matching wipe
  (`JwkConverter.ToPrivateJwk` is the only remaining reader and wipes its clone).
- [ ] The pinned backing array is not relocated by a forced compacting GC (fixed-pointer
  stability test).
- [ ] Every `Generate`/`FromPrivateKey` key type round-trips and its backing store zeroes on
  dispose (all 8 key types).
- [ ] Every direct acquisition of an NBitcoin `ECPrivKey` in the production assembly
  has a compiled cleanup scope that disposes the acquired key. A test fixture verifies
  that the pinned backend clears its key object's scalar on disposal.
- [ ] With another thread holding the lock, a thread interrupted while it waits in
  `KeyPair.Dispose`, `TransferableKeyMaterial.Dispose` or `Discard`, `Consume`'s cleanup,
  `InMemoryKeyStoreBackend.Dispose`, or `CapableInMemoryKeyStore.Dispose` of an owned backend is
  still waiting after the interrupt, and once the lock is free: the backing arrays are zero (or
  the stored pairs are disposed), the terminal state holds, the call has not thrown, and the
  interrupt is still pending on the thread. For `KeyPair.Dispose` and the material's `Dispose`
  and `Discard`, the same holds for an interrupt already pending when the call starts, and for
  a thread interrupted again each time it goes back to waiting. After an
  interrupted `Consume` cleanup, the reader's result or exception
  is what the call produced, and a later `Consume` throws exactly `ObjectDisposedException`. A
  request-based delete interrupted while another thread holds the stored pair's lock wipes the
  pair and records the delete. A store that owns its backend, disposed while another thread holds
  the backend lock with an interrupt pending, delivered during the wait, or repeated, finishes with
  every key wiped; afterwards none of its 64 pairs survives a full collection while a signer it
  created is kept alive. Each test fails with its fix
  reverted (issue #122).
- [ ] Ordinary and recoverable secp256k1 signing wipe private key material from
  backend-owned buffers on return and exception. Tracked in [#107](https://github.com/OpaqAI/crypto-dotnet/issues/107).
- [ ] Public surface changes are additive only (PublicAPI.Unshipped.txt; semver minor).

### FR-19 — Public EC point decompression (1.3.0, issue #19)

`net-did`'s did:ethr resolver derives an Ethereum address (`keccak256(X ‖ Y)[-20:]`) from a
**bare 33-byte compressed secp256k1 public key** — no signature exists at that site, so
`Secp256k1Recoverable.RecoverPublicKey` is not a substitute. The decompression logic already
exists internally (`DefaultCryptoProvider.DecompressEcPoint` / the NBitcoin secp256k1 path) but
had no public entry point, forcing the consumer into a direct `NBitcoin.Secp256k1` call.

`public static byte[] ToUncompressed(this KeyType keyType, byte[] publicKey)` on
`KeyTypeExtensions` — the inverse of `NormalizeToCompressed`:

- Compressed SEC1 input (0x02/0x03 prefix; 33/49/67 bytes) → uncompressed `0x04 ‖ X ‖ Y`
  (65/97/133 bytes) for secp256k1, P-256, P-384, and P-521.
- Uncompressed input of the correct length is a **validated** pass-through returned as a
  defensive copy. Validate the returned point at the SEC1 boundary to prevent downstream
  operations from using invalid curve points.
- Key types without a SEC1 point encoding throw `ArgumentException(nameof(keyType))`.

**Acceptance criteria:**
- [ ] For each of the four EC key types: `ToUncompressed(Generate(t).PublicKey)` yields
  `0x04`-prefixed output of 1 + 2·coordLen bytes, and `NormalizeToCompressed` of that output
  round-trips to the original compressed key.
- [ ] secp256k1 decompression reproduces the SEC 2 base-point vector (`02‖Gx` → `04‖Gx‖Gy`), and
  equals `RecoverPublicKey(digest, sig, recid, compressed: false)` for the same key.
- [ ] NIST decompression matches BCL `ECDsa` explicit (X, Y) export for P-256/P-384/P-521.
- [ ] NFR-3 negatives: null → `ArgumentNullException(publicKey)`; non-EC key type →
  `ArgumentException(keyType)`; wrong length/prefix, compressed X with no curve solution,
  off-curve uncompressed point, and the identity encoding → `ArgumentException(publicKey)` —
  never a leaked `CryptographicException` or backend exception. In the other direction,
  `NormalizeToCompressed(Secp256k1, …)` throws `ArgumentException(publicKey)` for a 65-byte `0x04`
  point that is not on the curve (issue #113).
- [ ] For P-256, P-384 and P-521, `NormalizeToCompressed` checks both coordinates of a
  fixed-width uncompressed point before compressing it, so an invalid point cannot change
  the identity of a public key. Invalid coordinates fail with `ArgumentException(publicKey)`.
  Other encodings, including compressed input and the one-byte SEC1 infinity encoding, pass
  through as the caller's original array. Strict import and decompression reject the infinity
  encoding (issue #129).
- [ ] For Ed25519, X25519, BLS12-381 G1 and G2, which have no SEC1 point, `NormalizeToCompressed`
  returns the caller's array and `EcPointValidator.EnsureOnCurve` does nothing, as before. For a key
  type outside the enum, both throw `ArgumentException(keyType)`, as `ToUncompressed` does;
  `NormalizeToCompressed` checks `publicKey` for `null` first (issue #78, FR-1).
- [ ] For the four EC key types, `ToUncompressed` and `IsValidEcPoint` accept one SEC1 grammar:
  compressed (`0x02`/`0x03`; 33, 49 or 67 bytes for P-256, P-384 or P-521, and 33 for secp256k1)
  or uncompressed (`0x04`; 65, 97 or 133 bytes, and 65 for secp256k1). They
  refuse a hybrid encoding (`0x06`/`0x07`) even when it is a point on the curve with matching
  parity: `ToUncompressed` throws `ArgumentException(publicKey)` and `IsValidEcPoint` returns
  `false`. For secp256k1 both, and `DefaultCryptoProvider.Verify` (issue #83, FR-3), apply one
  shared internal gate before parsing, because NBitcoin's parser also accepts hybrid encodings
  (issue #138). `NormalizeToCompressed` does not recognize a
  hybrid input and passes it through unchanged, like any other encoding it does not convert.
  These three methods never decode a prefix byte outside this grammar, even when the caller's
  array changes during the call: the NIST decompressor refuses any prefix but `0x02`/`0x03`, and
  the secp256k1 gate checks and parses one copy of the key. Tests cover both prefixes with
  matching parity on all four types. Race tests run a writer against byte 0 of the caller's array
  during `ToUncompressed` (all four types), `JwkConverter.ToPublicJwk` (secp256k1 and P-256),
  `NormalizeToCompressed` (secp256k1) and `DefaultCryptoProvider.Verify` (secp256k1, issue #83).
  Deterministic tests cover the NIST decompressor and which buffer the secp256k1 gate hands to its
  parse step. Tests of the compiled code check that NBitcoin's public-key parser is called only
  from that step, and that the overload production code calls hands the caller's span only to the
  gate.
- [ ] No NBitcoin type in the public signature (NFR-1); declared in `PublicAPI.Unshipped.txt`
  (additive; semver minor → 1.3.0).
- [ ] The `Keys` sample demonstrates the API (FR-17 coverage check), including the
  Ethereum-address derivation from a bare compressed key.

### FR-23 — Random-byte source (`IRandomSource`, issue #32)

**New.** Libraries built on NetCrypto draw random values of their own — SD-JWT salts, JWE
IVs, BBS presentation headers, challenges. Before this FR each of them bound to the BCL
`RandomNumberGenerator` behind a seam of its own, against concept §1 ("no domain library ever
binds directly to … the .NET base class library") and, for credentials-dotnet, as a recorded
deviation from its own PRD. This FR gives them one abstraction in the foundation and the stack
one place to replace the generator. (Numbered 23 because FR-20…FR-22 are the CI requirements of
§5; it is a new primitive and is specified here with the others.)

"The platform CSPRNG" below means the generator behind the BCL `RandomNumberGenerator`: CNG on
Windows, OpenSSL on Linux, CommonCrypto on macOS.

**Surface** (namespace `NetCrypto`):

- `public interface IRandomSource { void Fill(Span<byte> destination); }`
- `public sealed class DefaultRandomSource : IRandomSource` — the platform CSPRNG. Stateless and
  thread-safe. It is the **only** place NetCrypto's own code calls `RandomNumberGenerator`.
- `public static class RandomSourceExtensions { public static byte[] GetBytes(this IRandomSource source, int count); }`
- `AddNetCrypto()` registers `IRandomSource → DefaultRandomSource` (FR-9). Code without a
  container constructs `DefaultRandomSource` directly.

**Rules:**

1. **Key generation always draws from the platform CSPRNG, never from an injectable source.**
   Apart from the `GetBytes` helper, no NetCrypto member takes or holds an `IRandomSource`.
   `DefaultKeyGenerator`'s two managed draws (the secp256k1 scalar and the BLS12-381 IKM) go
   through a `DefaultRandomSource` fixed in the class; the other five key types are generated
   inside the backends (NSec draws the Ed25519/X25519 seed from the BCL generator itself; the
   platform's elliptic-curve implementation generates P-256/P-384/P-521 keys). Replacing the
   `IRandomSource` registration therefore changes nothing about NetCrypto's key generation,
   ECDSA signing nonces, or BBS proof randomness. Reasons: an injectable generator on a
   key-generation path can weaken every key silently and its output cannot be validated
   (rule 3); and it would govern three of the eight key types while appearing to govern all of
   them. The supported ways to get a chosen key are `IKeyGenerator.FromPrivateKey` (a specific
   key) and `ICapableKeyStore.GenerateAsync` (a key generated inside a custody boundary).
   As shipped: `DefaultKeyGenerator` has no field that can be reassigned and a single
   parameterless constructor; none of the code its `Generate*` methods run inside NetCrypto
   invokes a delegate, calls through `IRandomSource`, or reads a static field that can be
   reassigned; its two draw methods reference only members on a closed list; and `AddNetCrypto()`
   registers every provider by implementation type. Tests read the compiled code and the
   registrations to hold these (acceptance criteria below). **They are tripwires, not a proof.**
   Each one sees a kind of change — a new parameter, a hook, a call to another source — and each
   has known blind spots, stated in the criteria and listed with the mutants that survive them in
   the issue's plan file. What they cannot replace is review of any change to
   `DefaultKeyGenerator`. Adding an `IRandomSource` parameter, property or field — or any other
   way to supply randomness — to a NetCrypto type is a threat-model change that must be made in
   this FR first.

   **secp256k1 rejection is bounded.** A 32-byte value is a valid secp256k1 scalar unless it is
   zero or not below the group order (probability about 2^-127.65). `Generate(Secp256k1)` draws
   sixteen candidates in a single call, uses the first valid one, and throws
   `CryptographicException` if none is valid (probability about 2^-2042 with a working
   generator). The method is straight-line code — no retry loop, and no catch that could turn
   that failure into another draw or into a key — and it clears the candidates in a `finally`,
   so they are cleared even when the generator fails after writing some of them. The choice among
   candidates is a deterministic internal function over bytes
   (`CreateSecp256k1FromCandidates`), which is what makes it testable without any way to
   substitute the generator. This bounds rejection and nothing more: it does **not** detect a
   generator that has lost its entropy. One that repeats a valid value yields the same key every
   time, for secp256k1 and for every other key type, with no error.
2. **`GetBytes` belongs to NetCrypto, not to the implementation.** It is an extension method
   over the one-method interface, so it is the method that runs whenever the receiver is typed
   as `IRandomSource` — which is what a container hands out. (A class that declares an instance
   method of the same name, called through a variable of its own type, runs its own method; that
   is outside this contract.) It rejects a null source (`ArgumentNullException`, `source`) and a
   `count` that is negative or greater than `Array.MaxLength` (`ArgumentOutOfRangeException`,
   `count`) before allocating or calling the source (NFR-3: an oversized length parameter is
   input, and unguarded it leaks `OverflowException` / `OutOfMemoryException`). It then
   allocates a zero-initialised array itself and has the source fill it in a single `Fill` call
   over the whole length.
3. **NFR-6, as it applies to an injected source.**
   - *Trust boundary.* An `IRandomSource` is trusted, in-process code. The guarantees below hold
     for an implementation that stays within memory safety. One that uses the runtime's
     unverifiable facilities — for example `unsafe` code, platform invoke, runtime code
     generation, or the unsafe helper APIs (`Unsafe`, `MemoryMarshal`, `Marshal`, `GCHandle`);
     the list is not exhaustive — can read and write any memory in the process, the result array
     and every key included, and nothing a managed library does can prevent that. A copy through a scratch buffer does not move that boundary
     and is deliberately not made: it was built and attacked during this FR's adversarial pass,
     and such a source found the result array next to the scratch buffer at every size tried —
     in all but one of 3,200 draws on the small-object heap and in most draws on the
     large-object heap. It would have cost a second allocation and left a second copy of the
     drawn bytes to clear, for assurance that does not exist.
   - *Shape* is NetCrypto's: the result is never null and never the wrong length, and a byte the
     source leaves unwritten is zero, never leftover memory.
   - *Retained buffers* (NFR-6.3): the source sees the result only as a `Span<byte>`, for the
     duration of one call. Memory-safe code cannot store a span, so such a source cannot keep the
     array or change it after `GetBytes` returns — the compiler enforces what a defensive copy
     would.
   - *Identity* (NFR-6.2) does not apply: random bytes carry none.
   - *Content* **cannot be verified** — nothing distinguishes a CSPRNG's output from a
     counter's. NetCrypto applies no heuristic (an all-zero or unchanged-buffer check passes a
     source that writes `0x01` forever, and reports assurance that does not exist) and does not
     mix platform randomness into an injected source's output (that would defeat reproducing a
     published test vector, one of the seam's two purposes). This limit is the reason for rule 1.
   - An exception thrown by a source's `Fill` propagates unchanged — the same instance, whatever
     its type — under NFR-3's caller-supplied-code boundary, and no array is returned.
4. **No deterministic implementation and no global default ship.** A fixed-bytes source is a few
   lines in a consumer's test project; shipped in `src/` it is one registration away from
   production. `DefaultRandomSource` is the only implementation in the assembly and nothing
   extends the interface. There is no static, settable default: a process-wide hook could be
   replaced by any code, invisibly at the call site.
5. **Implementer contract** (stated in the interface's XML doc): write every byte of the
   destination or throw — never a partial fill; be safe for concurrent calls, because the source
   is a singleton; be a class, because a struct is copied each time it is converted to the
   interface and its state then does not advance from one `GetBytes` call to the next; be a
   CSPRNG outside test code.
6. **Synchronous only.** Both known consumers draw synchronously and a span cannot cross an
   `await`. A remote generator buffers or seeds a local one. An asynchronous member, if ever
   needed, goes on a derived interface so existing implementations stay source-compatible — and
   is a change to rule 4's "nothing extends the interface" to be made here first.
7. **Not covered:** uniform integers in a range, and the randomness the backends draw internally
   (rule 1).

**Acceptance criteria:**
- [ ] `DefaultRandomSource.Fill` overwrites every byte of destinations of 1, 7, 16, 32, 33, 4096,
  4097 and 100,000 bytes (asserted over repeated draws, with the false-failure probability
  stated in the test), leaves the bytes outside a slice untouched, and accepts an empty span.
- [ ] `GetBytes` returns exactly `count` bytes for 0, 1, 16, 32, 1024 and 4 MiB, and a different
  array instance on every call (checked at 1, 32, 2048 and 100,000 bytes).
- [ ] `GetBytes` negatives pin the parameter: null source → `ArgumentNullException` (`source`);
  `-1`, `int.MinValue`, `Array.MaxLength + 1` and `int.MaxValue` → `ArgumentOutOfRangeException`
  (`count`), with the source never called.
- [ ] With test-double sources: the source is asked once, for the whole length; a scripted
  source's bytes come back unaltered across two draws of different lengths; a source that writes
  nothing yields exactly `count` zero bytes even after freed memory has been filled with
  garbage; a source's exception — including `OperationCanceledException`,
  `ObjectDisposedException`, `ArgumentOutOfRangeException`, `CryptographicException`,
  `TimeoutException`, `OutOfMemoryException` and a type of the source's own — propagates as the
  same instance, with its stack trace still starting in the source, and nothing is returned.
- [ ] `GetBytes` allocates the array it returns and nothing else (measured on the calling
  thread's allocation counter at 4096 bytes and 1 MiB): no scratch buffer, so no second copy of
  the drawn bytes exists to be cleared.
- [ ] **Retained buffers (NFR-6.3):** `IRandomSource.Fill` takes a `Span<byte>` and nothing in the
  surface hands a source a `Memory<byte>`, an array or any other storable reference to the
  result (the public-API baseline is the check). No runtime test is claimed for this: that a
  span cannot be stored is a compile-time property of the language.
- [ ] NFR-4: eight dedicated threads released together, 100 operations each on one shared
  `DefaultRandomSource`, complete with correct lengths and pairwise-distinct output.
- [ ] **Isolation, behavioral:** with a constant-writing, call-counting `IRandomSource` registered
  before `AddNetCrypto()`: two keys of every `KeyType` generated through the resolved
  `IKeyGenerator` differ; every signing-capable key signs; key agreement runs; a
  `CapableInMemoryKeyStore` built from the resolved services generates two different keys of every
  type;
  BBS signs and derives two different proofs (native library present) — and the source records
  zero calls.
- [ ] **Isolation, structural** (tripwires for the direct routes, not a proof — a source carried
  in an `object` field or a delegate is invisible to a signature scan):
  - over every type and member of the assembly, public or not, the only constructor or method
    parameter, return type, property, field or type parameter that is `IRandomSource`, derived
    from it, or constrained to it is the `source` parameter of `RandomSourceExtensions.GetBytes`
    (the sealed `DefaultRandomSource` type is exempt: nothing can be substituted for it);
  - `DefaultRandomSource` is the only type in the assembly assignable to `IRandomSource`, and it
    is sealed, field-less and parameterless;
  - every field of `DefaultKeyGenerator` is `readonly` or `const`, it has one constructor with
    no parameters, and its one random-source field is a `static readonly DefaultRandomSource`.
    (A `readonly` field holding an array or other mutable object is not seen.)
- [ ] **Wiring** (read from the compiled IL): `DefaultRandomSource.Fill` is the only method in
  the assembly that calls `RandomNumberGenerator`, and it calls `RandomNumberGenerator.Fill` and
  nothing else; the only callers of `DefaultRandomSource.Fill` are in `DefaultKeyGenerator`; the
  only caller of `IRandomSource.Fill` is `RandomSourceExtensions.GetBytes`, and nothing in the
  assembly calls `GetBytes`; no method calls `System.Random`.
- [ ] **The two draw methods, what they reference** (IL): `GenerateSecp256k1` and `GenerateBls`,
  the callers of `DefaultRandomSource.Fill`, each call it from exactly one place and reference
  only: three named members of `DefaultKeyGenerator` (the fixed source and the helpers
  `BuildBlsKeyPair` and `CreateSecp256k1FromCandidates`), `DefaultRandomSource.Fill`, members of
  the NBitcoin secp256k1 and Nethermind BLS namespaces, and span construction, conversion and
  `Clear`. This catches a draw method that reaches for another source of bytes (a GUID, a
  timestamp, a hash code, reflection, `dynamic`). It does **not** constrain the helpers those
  methods call, which backend members are used, arithmetic, or whether any of it is used
  correctly.
- [ ] **The two draw methods, their shape** (IL): neither contains a backward branch (no loop), an
  exception clause other than `finally` (no catch or filter), or an array instruction. In
  `GenerateSecp256k1` there is exactly one draw and one call to `CreateSecp256k1FromCandidates`,
  and both lie inside the `try` of the `finally` that clears the candidates. This is what holds
  "one draw, no retry, a failure is never turned into a key" at the level of `Generate`; the
  helpers are not held to a shape.
- [ ] **secp256k1 candidates** (deterministic, through `CreateSecp256k1FromCandidates` with chosen
  bytes): a rejected scalar — zero, the group order `n`, `n + 1`, `2^256 − 1` — followed by a
  valid one yields the valid one's key; the first valid candidate is used, not a later one; `1`
  and `n − 1` are accepted; fifteen rejected candidates followed by a valid sixteenth succeed;
  sixteen rejected candidates throw exactly `CryptographicException`, whose message, `Data` and
  inner exception carry no candidate bytes; a buffer of 0, 1, 15, 17 or 32 candidates, or one
  byte short or long, is refused with `ArgumentException` (`candidates`) — with more than
  sixteen, the only valid scalars are the extra ones; the candidates are cleared on success, on
  failure, and when a too-short or too-long buffer is refused; eight threads calling it at once
  each get the key for their own candidates. The tests write sixteen as a literal, so a changed
  candidate count or a changed loop over the candidates fails them. They do not show how many of
  the sixteen candidates `Generate` fills with random bytes: that rests on its single whole-buffer
  call to the source.
- [ ] `AddNetCrypto()` on an empty collection registers the default providers by
  implementation type as singletons. The holder-binding service resolves the configured
  BBS provider in the current scope. See FR-9 for the consumer registration acceptance criteria.
- [ ] No file under `samples/` references `RandomNumberGenerator` (a review-time `grep`; no test).
- [ ] **No swappable code on the key-generation path** (IL, following every call the
  generator's `Generate*` methods make inside the assembly): none of the code reached invokes a
  delegate, calls through `IRandomSource`, dispatches to an overridable NetCrypto method, or
  reads a static field that can be reassigned. This is what catches a hook that lives in another
  class, or one that only takes effect after some number of draws.
- [ ] **Key space:** for every `KeyType`, every byte position of the private key varies across
  128 generated keys; 1,500 generated keys are all distinct for each of secp256k1, BLS12-381 G1
  and BLS12-381 G2. (This shows a missing draw or one of 16 bits or fewer. No test here shows a
  larger shortfall: a key drawn from 24 or 32 bits passes.)
- [ ] No NSec/NBitcoin/Nethermind type in the new signatures (NFR-1); declared in
  `PublicAPI.Unshipped.txt` (additive; semver minor).
- [ ] The `Encryption` and `DependencyInjection` samples call the API on an `IRandomSource`-typed
  value (FR-17). The coverage script's substring match is satisfied by unrelated text for `Fill`
  and `GetBytes`, so this criterion is checked by reading the samples, not by the script alone.

---

## 4. Non-functional requirements

### NFR-1 — Public API hygiene (backend isolation)

No type from `NSec.*`, `NBitcoin.*`, `Nethermind.*`, or `NetCrypto.Native` in any public signature. (`Microsoft.IdentityModel.Tokens.JsonWebKey` and `NetCid` types are the sanctioned exceptions.)

**Acceptance criteria:**
- [ ] Public API surface is captured with `Microsoft.CodeAnalysis.PublicApiAnalyzers` (`PublicAPI.Shipped.txt` committed); CI fails on undeclared surface changes.
- [ ] A test reflects over the public surface and asserts no parameter/return/property type originates from the forbidden assemblies.

### NFR-2 — Serialization
Any JSON handling uses `System.Text.Json` (or `Microsoft.IdentityModel.Tokens` 8.x). **AC:** dependency-graph check from AC-1.

### NFR-3 — Input validation
Every public method validates lengths/nulls and throws `ArgumentException`/`ArgumentNullException` with the parameter name before any crypto operation. An `ArgumentException` for a value the method does not support, such as a key type the operation cannot use, a JWK `kty` or `crv`, or an unknown multicodec, also names a parameter; its `ParamName` is never `null` (issue #113). A wrong-length raw key/scalar handed to a backend (NSec, Nethermind BLS, platform EC import) must surface as a **parameter-named `ArgumentException`**, never a leaked backend type; the fuzz-lite suite carries **no** "known deviation" allow-list, and any non-contract exception fails it rather than being pinned.

**Caller text in exception messages (issue #139).** A message NetCrypto builds never repeats
caller-supplied text that the method has not matched against a supported name or validated. An
unsupported JWK `kty` or `crv`, or an unsupported HKDF `HashAlgorithmName`, is reported by naming
the supported values, never by repeating it, and there is no truncate-and-escape sanitizer. Such
text often comes from another party (a JWE `epk`, a DID document, a JWKS): repeated, it would let
the sender choose the length of every log entry that records the exception and put CR, LF, NUL or
ESC into it. A message may carry fixed text, a name the input matched, lengths, counts, and enum
or codec values. Key-store identifiers (aliases, instance, operation and algorithm ids) may appear
in messages, including an algorithm id the store does not support, because they are validated
before any message repeats them: at most 512 characters (an alias in `CapableInMemoryKeyStore`: 512
UTF-8 bytes), with no control characters and no unpaired surrogates (FR-7b rule 12 gives the reason
for the surrogate rule). An exception raised by caller-supplied code, such as an injected store or
provider, keeps that code's own message when NetCrypto passes it on or wraps it as
`InnerException`.

**NIST point normalization.** Before compressing a fixed-width uncompressed P-256, P-384
or P-521 key, validate its complete affine point against the stated curve. An invalid
uncompressed point fails with `ArgumentException(publicKey)` (FR-19, issue #129).

**Ed25519 and X25519 point predicate.** `IsValidEcPoint` throws
`ArgumentNullException(rawKey)` for these key types and tests the encoding length of non-null
inputs. The result is `true` for 32 bytes and `false` for other lengths. The SEC1 and BLS
branches treat null as a failed point check, preserving their existing predicate contract
(FR-6, FR-19 and issues #54 and #59). For the SEC1 types the predicate accepts only FR-19's
grammar, so a hybrid encoding is `false` (issue #138). A key type outside the enum is a fault in
the call, not an answer about the bytes: `IsValidEcPoint` and `IsValidKeyLength` throw
`ArgumentException(keyType)` for it, never `false` or `true`. `IsValidEcPoint` checks the key type
before it reads `rawKey`, so this holds for a `null` key too (issue #78, FR-1).

**One accepted encoding, and what is still not unique (issue #83).** Code that compares keys or
signatures as bytes or text (deny lists, key pinning, replay caches, deduplication, RFC 7638 JWK
thumbprints) needs to know which spellings NetCrypto accepts. Since 2.0.0 it accepts one spelling
of each of these:

- An EC JWK's `x` and `y` must be the curve's full coordinate width (FR-8), in unpadded base64url
  whose unused bits are zero, so two EC JWKs that `ExtractPublicKey` accepts for the same point
  carry the same `x` and `y` strings. `ToPublicJwk` writes that form.
- A NIST-curve DER signature is accepted by `Verify` only as the DER encoding of its `(r, s)`
  (FR-3).
- `NetCid.Multikey.TryDecode` reads one string per key: the one `MultibasePublicKey` writes for a
  key in the compressed form the key model stores (FR-1).

It also no longer accepts the hybrid spelling (`0x06`/`0x07`) of a secp256k1 public key in
`Verify`, `ToUncompressed` and `IsValidEcPoint` (FR-3, FR-19), which leaves the compressed and
uncompressed spellings listed below.

Still more than one accepted spelling, by specification or by design:

- Every ECDSA key type (P-256, P-384, P-521 and secp256k1) accepts `(R, S)` and `(R, n − S)`
  (FR-3): P-256, P-384 and P-521 in both signature formats (DER and IEEE P1363), and secp256k1 in
  its only format, 64-byte compact `R‖S`, under either `EcdsaSignatureFormat`.
- A P-256, P-384, P-521 or secp256k1 public key is accepted both compressed and uncompressed by
  `Verify`, `ToUncompressed` and `IsValidEcPoint`, and the NIST curves also by `DeriveSharedSecret`.
- Ed25519 and X25519 public keys are checked for length only (above), and RFC 7748 masks bit 255 of
  an X25519 public key, so two 32-byte strings give the same shared secret.
- `NetCid.Multibase.Decode` reads one key from four bases under six prefixes (`z`, `b`, `B`, `k`,
  `K`, `u`), with base32 and base36 bodies in any case, mixed case included.

So replay protection binds to the signed message (a nonce, `jti` or digest), never to signature
or key bytes, and keys are compared only after decoding to one canonical form: for an EC key,
`NormalizeToCompressed` and then `IKeyGenerator.FromPublicKey`, which accepts only a valid
compressed SEC1 point; for a multibase key, `Multikey.TryDecode` and then `FromPublicKey`; for a
JWK, `ExtractPublicKey`, which returns the compressed point.

**BLS native dependency.** Failure to load blst is an environment fault with a specific
exception contract. With blst missing, the default BLS `Generate`, `FromPrivateKey` and
`Sign` throw `DllNotFoundException` when they reach native key generation or scalar import.
`FromPublicKey`, `IsValidEcPoint` and `ExtractPublicKey` propagate `TypeInitializationException`
if Nethermind.Crypto.Bls cannot initialize during native point validation. Both `Verify`
overloads reject a wrong length or a clear compression bit on either input with `false`
before native decoding. Inputs that pass both checks reach the decoder and propagate
`TypeInitializationException` if initialization fails.

**Caller-callback exception boundary.** A higher-order public method does not translate an
exception that escapes execution of a caller-supplied delegate unless that method explicitly
says otherwise. This includes exceptions raised by code or dependencies the delegate itself
invokes: the API cannot and must not guess which internal call inside caller code was intended.
The same exception instance propagates. This is a narrow execution-boundary carveout, not a type
allow-list: exceptions raised by NetCrypto or its dependencies outside the delegate call still
follow the rules below, and security postconditions such as single-use latching and zeroization
must hold even when the callback throws.

**Negative coverage spans three input families**, not one. Every public method that parses caller bytes carries at least one test from each applicable family:

- **(a) Absent** — null, empty.
- **(b) Wrong-shape** — wrong length, oversized, non-multiple-of-block.
- **(c) Structurally-valid-but-semantically-wrong** — a structurally valid base64 string that is not valid base64url; an off-curve point that still parses; a coordinate that is on-curve by value but left-zero-trimmed in length; a high-S signature; an index past the message count; an oversized length *parameter*. **This is where the defects hide**, because (a) and (b) usually fail fast in obvious ways. All-zero buffers are a specific blind spot: for P-256, `x = 0` decompresses to a *valid* point, so a zero-filled "bad key" silently takes the happy path.

**Forbidden leaked exception types** originating in NetCrypto or one of its dependencies outside a caller-supplied delegate call, from any public method on any input: `IndexOutOfRangeException`, `NullReferenceException`, `System.FormatException`, `OverflowException`, `KeyNotFoundException` (where not the documented contract), and any backend or platform type (`Nethermind.Crypto.Bls+BlsException`, a platform `CryptographicException` from EC import). All must become `ArgumentException`/`ArgumentNullException` with the parameter name — or a documented `false` for verify-style methods. `CryptographicException` is reserved for genuine crypto failures and must **not** double as the catch-all for malformed input. The caller-callback boundary above is the only general exception: anything escaping delegate execution is propagated, not "leaked" by NetCrypto.

**Acceptance criteria:**
- [ ] Per-primitive negative tests exist (each FR above includes them).
- [ ] A shared fuzz-lite test drives all three families across the public surface — including non-zero random and "valid-encoding-of-invalid-value" buffers, not only nulls and zeros — with no allow-list.
- [ ] Assertions pin the parameter (`WithParameterName(...)`), not merely "threw something in a set". A broad pass condition certifies far less than it appears.
- [ ] The suite runs on **all three OS legs** of FR-20. Backend failure types are platform-specific (the macOS EC import exception differs from Windows and Linux), so "in contract on one platform" is not acceptance.

### NFR-4 — Determinism and thread safety
All `Default*` providers and static classes are stateless/thread-safe. **AC:** a parallel test (≥ 8 threads × 100 ops on one shared provider instance, mixed key types) completes without error and with valid outputs.

### NFR-5 — XML documentation
`GenerateDocumentationFile=true`; CS1591 (missing XML doc) treated as error. **AC:** build passes with that setting.

### NFR-6 — Trust-boundary integrity

Applies to every type that **delegates across a trust boundary** — a key store, an HSM or cloud KMS, an injected `ICryptoProvider`, the native FFI — and especially to one that caches metadata about the delegated-to entity behind a long-lived handle. FR-12b and FR-7b rule 11 specify this concretely for `KeyInstanceSigner` (and, until 2.0.0, `KeyStoreSigner`); the requirement is general, and any new delegating type inherits it.

Validating *input* certifies input handling, not boundary integrity. A delegating type must additionally:

1. **Validate backend output as strictly as backend input.** A backend may return a structurally invalid or wrong-but-well-formed result for a perfectly valid request. Check shape, length, and range on the return path before handing the value to the caller — a non-nullable, contractually-sized API must not become a passthrough for whatever the provider produced.
2. **Assert advertised identity matches produced output.** For any type that both advertises an identity and produces identity-bearing output (a recoverable signature literally encodes its signer), recover the identity from the output and compare it to the advertised one before returning; mismatch is a `CryptographicException`. This is what makes **state mutation under a live handle** — deleting an alias and recreating it with a different key — detectable rather than silent identity confusion.
3. **Hold defensive copies in both directions.** A wrapper that caches identity bytes clones its constructor input and keeps that snapshot separate from any memory it exposes. A wrapper that must verify the original request after the backend returns needs *two* copies — a private verification snapshot and a separate copy handed to the backend — because a backend can recover and mutate the backing array of a `ReadOnlyMemory<byte>` it was given.
   `CapableInMemoryKeyStore` gives its injected providers a call-scoped private-key copy for
   signing, BBS signing and key agreement, and `KeyPairSigner` applies the same rule to signing.
   Signers created by a store delegate through its protected signing path. Each wrapper wipes the
   copy on return or exception. Providers are trusted with the secret's
   contents. Before copying or invoking a provider, both wrappers require the raw private-key
   length for the declared type (P-384: 48 bytes, P-521: 66 bytes, every other supported type: 32).
   For a supported operation, a length mismatch raises `KeyStoreException(Unavailable)` on the
   store and `ArgumentException(privateKey)` on `KeyPairSigner.SignAsync`.
   This applies to custom providers as well. On a malformed caller-constructed pair, an unsupported
   signing algorithm keeps its operation-specific diagnostic. The temporary buffer has a fixed
   capacity of 66 bytes; the provider receives only the validated key length.
   Recoverable signing uses the library's own `Secp256k1Recoverable.Sign` and borrows
   the stored key within that boundary. The request-based `SignDigestAsync(KeySignDigestRequest)`
   (issue #117) also keeps two digest copies, one it checks against and one it hands the
   producer, and copies the produced signature before it checks low-S and recovery.
   `KeyInstanceSigner` copies its caller's input twice before calling the store on both
   `SignAsync` and `SignDigestAsync`, one copy it verifies against and one it hands the store, and
   copies the store's signature before verifying it, once its length passes the algorithm's
   fixed length or DER bound (FR-7b rule 11). It refuses `SignAsync` data over its
   capability's `MaxInputBytes` before making either copy.
   `BbsHolderStateCustody` (issue #141) treats every record an `IBbsHolderStateStore` returns as
   untrusted output under rule 1, with the checks FR-5 item 12 lists. Under rule 3 it holds its own
   copies in both directions. It refuses a returned record longer than any record kind before
   copying it. It copies the returned array and wipes the store's array before checking or using
   anything. Whatever the copy captures is what gets checked and used, so a store that keeps writing to
   that array afterwards changes nothing. It builds each new handle
   from its own buffers before the store sees the record, so a store that seals the record in place
   cannot change the handle.

**Acceptance criteria:**
- [ ] For each delegating type, a test-double backend proves: a malformed result for a valid input is rejected; a wrong-but-well-formed result (correct shape, different key) is rejected; a well-behaved backend's output still round-trips.
- [ ] Backing-state mutation under a live handle (delete + recreate the entity under the same alias) makes the stale handle throw rather than emit output attributable to a different identity.
- [ ] Neither a backend retaining its returned buffer nor one mutating a buffer it was handed can change what the caller observes — asserted by a double that writes to both after returning.

---

## 5. CI, native build, and packaging (Phase C)

### FR-20 — `build.yml` (every PR and push to main)

Matrix: `ubuntu-latest`, `macos-latest`, `windows-latest`. Steps per leg: install Rust (pinned toolchain version, committed in `rust-toolchain.toml`); `cargo build --release` for the **host** target; copy the binary to the test output's native path; `dotnet build -warnaserror`; `dotnet test`.

The separate `rust-audit.yml` workflow audits the committed
`native/zkryptium-ffi/Cargo.lock` with a pinned `cargo-audit` on every push and
pull request and weekly. Each run refreshes RustSec data and fails on every
vulnerability or warning without a documented exception. Each ignored advisory,
if one is needed, has a reachability note in the crate's `.cargo/audit.toml`.

**Acceptance criteria:**
- [ ] The Rust audit succeeds on the current lockfile and fails on the pre-#51
  lockfile in branch workflow runs.
- [ ] All three legs green, including BBS tests (proving the FFI works on all three OS families).
- [ ] Linux also checks compatibility with the baseline-only library at `40b1232` and
  the holder-binding library at `61b5e8f`. The latter runs blind issuance and presentation
  plus the FR-5 pseudonym unavailability tests.
- [ ] All eleven `samples/` projects are built and executed in each leg; each exits 0 (FR-17).
- [ ] A fourth leg runs `dotnet test` **without** building the native library, filtered to exclude BBS-required tests but **including** the FR-5 unavailability tests — proving supported BBS-absent mode (concept decision 8). The same leg runs the BBS sample, which must exit 0 via its unavailable-mode path.

### FR-21 — `release.yml` (on tag `v*`)

GitHub loads `release.yml` from the tagged commit. When that workflow includes release admission,
it checks that the tagged commit is reachable from `origin/main` and has a successful `build.yml`
push run on `main` for its exact SHA before any native build. The check catches mistakes on tags
whose commits carry it. The metadata check then verifies that the tag matches `NetCryptoVersion`,
the changelog has an empty `[Unreleased]` section followed by dated release notes for the version,
and `PublicAPI.Unshipped.txt` contains no API entries. Change lists and category headings belong
inside release sections. HTML comments and link references do not count as notes.

The release workflow calls the FR-20 Rust audit before building native artifacts.
The package step runs `dotnet pack -warnaserror` so that NuGet audit warnings
during the release restore fail the package step.

The repository belongs to the `OpaqAI` GitHub organization, which sponsors the project. `NetCrypto`
on nuget.org is owned by `moisesja` and the `OpaqAI` organization. The publish job runs in
`nuget-release`. The environment admits `v*` tags and names `moisesja`, who runs releases, as its
reviewer. The reviewer can approve deployments they start. Administrator bypass is enabled, so
any repository admin (today, the OpaqAI organization admins) can skip that review for a run that
reaches the environment. The GitHub tag ruleset names `moisesja` as the sole bypass actor for
creating, updating and deleting `v*` tags. Admins can change the ruleset, the environment and the
workflows. The reviewer verifies that the run's head SHA is the intended release commit on `main`
and that `release-metadata` succeeded. `main` currently has no branch protection. The CI result is
for the `build.yml` at the tagged commit. A compromised organization admin credential can still
publish.

NuGet's package-scoped Trusted Publishing policy enforces the environment requirement even when
the tagged workflow lacks it. The policy is owned by the `OpaqAI` nuget.org organization and must
match `OpaqAI/crypto-dotnet`, `release.yml` and `nuget-release`, with the exact pattern
`NetCrypto` for updates to the existing package. The workflow exchanges OIDC for a short-lived
NuGet API key. `NetCrypto` has two owners, and a policy covers every package its owner holds, so
any other policy owned by `moisesja` or `OpaqAI` that covers `NetCrypto`, the pre-transfer policy
for `moisesja/crypto-dotnet`, and legacy long-lived keys for `NetCrypto` must be removed for that
policy to govern all publishing. The policy goes inactive if its creator, the `user` named in
`release.yml`, leaves the OpaqAI nuget.org organization.

The publish job authenticates and pushes to NuGet before creating the GitHub release and
attaching assets. A failed NuGet step leaves GitHub release creation pending. The NuGet push
skips duplicate package versions on retry. GitHub release creation requires the tag to already
exist. An existing release or draft requires a manual check of its tag and assets before completion.

Builds all five RIDs: `linux-x64` and `linux-arm64` on ubuntu (arm64 via `cross` or an arm64 runner); `osx-arm64` and `osx-x64` on a macOS runner (`x86_64-apple-darwin` target added); `win-x64` natively on windows. Artifacts are assembled into `src/NetCrypto/runtimes/{rid}/native/` with the exact filenames .NET probes for (`libzkryptium_ffi.dylib` / `libzkryptium_ffi.so` / `zkryptium_ffi.dll`); then `dotnet pack`; SHA-256 checksums of all five binaries and the `.nupkg` are published as release assets; push to NuGet gated on all prior jobs.

**Acceptance criteria:**
- [ ] For tagged commits whose workflow includes release admission, a tag outside `main` or
  without a successful `build.yml` push run on `main` for its exact SHA is rejected before any
  native build. Verify both cases and a successful case using scratch tags.
- [ ] GitHub shows an active `v*` tag ruleset and the `nuget-release` environment's tag and
  reviewer rules. NuGet shows the matching Trusted Publishing policy scoped to `NetCrypto`.
  Verify deployment approval and NuGet's environment requirement without publishing a package.
  Record the disposition of legacy API keys for `NetCrypto`.
- [ ] A dry-run tag produces a `.nupkg`; `unzip -l` shows all five `runtimes/{rid}/native/` entries with correct filenames.
- [ ] Checksum file lists six entries (5 binaries + nupkg).
- [ ] Repo after release contains no new binaries (`git status` clean; `.gitignore` rule verified).

### FR-22 — Per-RID smoke test

Post-pack jobs on `ubuntu-latest`, `macos-latest` (arm64), `windows-latest` install the freshly packed `.nupkg` from a local feed into a minimal console project. It prints `IsAvailable`, signs and verifies messages, derives and verifies a selective-disclosure proof, and rejects the same proof with one byte appended. Any failed check gives a nonzero exit code.

**Acceptance criteria:**
- [ ] Smoke test exits 0 with `IsAvailable == true` on all three runner platforms (covers linux-x64, osx-arm64, win-x64 natively).
- [ ] If GitHub-hosted arm64 Linux runners (`ubuntu-*-arm`) and/or Intel macOS runners are available to the repository, the smoke matrix extends to linux-arm64 / osx-x64 on them; any RID not smoke-executed is covered by the FR-21 binary-presence + checksum check, with the limitation documented in the workflow file.

---

## 6. Downstream adoption — explicitly out of scope, tracked separately

Changes to any other repository are **not** part of this PRD and must not be made by agents implementing it. Specifically:

- **`net-did`** consuming NetCrypto (deleting its `Crypto/`, `Jwk/`, interfaces, FFI, and `runtimes/`; re-pointing namespaces) is a separate, future work item with its own tracking.
- **`didcomm-dotnet`** adopting NetCrypto (deleting its internal A256GCM / A256CBC-HS512 / A256KW / XC20P copies and re-pointing its `ConcatKdf` imports) is likewise separate, planned after net-did's adoption.

This PRD's scope ends at a published, fully verified `NetCrypto` package. Both sibling repos serve here only as **read-only references** (§1.4): migration sources, parity-test sources, and proven implementations to port from. Copying their code and tests *into* `crypto-dotnet` is in scope; modifying them is not.

## 7. Out of scope (must NOT appear)

CBOR APIs; Data Integrity / `eddsa-jcs-2022` proof engine; JCS canonicalizer; JOSE/JWS/JWE/SD-JWT envelope construction; ECDH-1PU assembly helpers; EVM `v`-encoding, RLP, or transaction types; concrete HSM/KMS key stores; any per-`KeyType` provider registry (Posture 1 — registry is a documented future path only); **any change to the `net-did` or `didcomm-dotnet` repositories** (§6 — tracked separately); any project/product branding in code, docs, or package metadata.

---

## 8. Phases and gates

| Phase | Contents | Gate |
|---|---|---|
| A — Scaffold + migration | §1, FR-1…FR-9 | All Phase-A ACs + NFR suite green on host platform |
| B — New primitives + examples | FR-10…FR-17 | All spec-vector tests green; all eleven samples run to exit 0; API coverage script passes |
| C — CI + packaging | FR-20…FR-22, NFR-1 analyzer wiring | Dry-run release produces verified 5-RID package; samples executed in all CI legs; NFR-3 suite green on **all three** OS legs |

Definition of done = every checkbox in this document checked, plus: README written with the algorithm/spec conformance table (mirroring concept §2, marking BBS as draft-10-pinned) and linking to `samples/README.md` as the primary usage documentation, `PublicAPI.Shipped.txt` reviewed by the maintainer, and the concept-to-FR traceability table verified (every row implemented; no unmapped capability).

**Per-release hygiene.** Before describing a version as published, verify its remote tag and its exact package on NuGet. Every tagged release additionally: promotes `PublicAPI.Unshipped.txt` into `PublicAPI.Shipped.txt` (an API published to NuGet is by definition shipped — leaving it "unshipped" erases the baseline's ability to distinguish frozen surface from surface added since the last release), bumps `NetCryptoVersion` in `Directory.Build.props`, and closes the CHANGELOG's `[Unreleased]` section into a dated version heading with its compare link. SemVer classification follows the documented contract: restoring promised behavior for inputs already outside that contract is a patch; adding backward-compatible functionality is minor; breaking documented valid callers is major.

`2.0.0` is a major release, so its breaking changes need no exception. The BBS derivation change
below was first approved as a one-release exception to the SemVer rule, when the release was
planned as a minor one; the maintainer then made it `2.0.0` to remove the alias-only key-store
layer in it, and the derivation change is now simply one of a major release's breaking changes.
They are:

The removal of the alias-only key-store layer. `IKeyStore`, `InMemoryKeyStore`,
`KeyStoreSigner`, and the alias-only members of `CapableInMemoryKeyStore` are gone;
`ICapableKeyStore` no longer extends `IKeyStore`, gains `GetInfoAsync(alias)`, and (issue #117)
three request-based members an implementer must add; `StoredKeyInfo.InstanceId` is required and
non-nullable. The CHANGELOG maps every removed member to its replacement. ([#118](https://github.com/OpaqAI/crypto-dotnet/issues/118), [#117](https://github.com/OpaqAI/crypto-dotnet/issues/117))

The BBS derivation change, which aligns proof derivation with the strictly ascending disclosure
indices required by draft-10 and the existing verifier. ([#49](https://github.com/OpaqAI/crypto-dotnet/issues/49))

One consequence of honoring the documented cancellation token, which the maintainer chose to
label a breaking change. Members that used to ignore their token now throw
`OperationCanceledException` for a token that is already cancelled, instead of completing. These
are:
- the capable store's signing, BBS, agreement and both `GetInfoAsync` members;
- `KeyPairSigner`'s signing methods.

A replay of a request-based mutation is still answered. The request-based mutations already
honored their token, so code migrating from the removed alias-only `DeleteAsync` to
`DeleteAsync(KeyDeleteRequest)` meets this in cleanup code: a delete in a `finally` block that
passes an already-cancelled token deletes nothing, unless it replays a recorded delete. ([#48](https://github.com/OpaqAI/crypto-dotnet/issues/48))

The maintainer's label rule makes one #39 change breaking as well, because a custom key generator
can observe it. The capable store's request-based `GenerateAsync` and `ImportAsync` now check the
shape of the key pair an `IKeyGenerator` returns, copy it, and dispose the generator's instance before the call returns.
They refuse the instance as `Unavailable` if the generator returns it again after that.
([#39](https://github.com/OpaqAI/crypto-dotnet/issues/39))

The label rule makes #114 breaking too, because a caller whose valid `TimeProvider` can fail, such
as one backed by a time service, observes it. The capable store's request-based mutations report
a failure of the injected `TimeProvider` as `KeyStoreException(Unavailable)`, with the clock's
exception inside, instead of letting it escape. They read the clock before they change anything,
so a clock that throws without disposing anything leaves no effect: import material stays unread,
and a delete leaves the key in place. ([#114](https://github.com/OpaqAI/crypto-dotnet/issues/114))

The label rule makes #122 breaking as well, because a caller that interrupts a thread observes it.
`Thread.Interrupt` no longer skips the wipe in `KeyPair.Dispose`, `TransferableKeyMaterial.Dispose`
and `Discard`, the cleanup of `TransferableKeyMaterial.Consume`, or `InMemoryKeyStoreBackend.Dispose`
(FR-18 item 6). An interrupted thread waiting in one of them keeps waiting, completes the call, and
has the interrupt still pending afterwards, where it used to get `ThreadInterruptedException` with
the material unwiped. ([#122](https://github.com/OpaqAI/crypto-dotnet/issues/122))

---

## Appendix — Concept-to-FR traceability

Normative completeness check for concept §8 package-level criterion 6 ("surface complete for downstream needs"): every concept capability row maps to at least one FR. An unmapped row, or an FR-less driver, is a PRD defect.

| Concept ref | Capability | Driver / consumer | FR(s) |
|---|---|---|---|
| §2.1 | Signatures — EdDSA, NIST ECDSA (both formats), secp256k1, BLS12-381 | net-did, dataproofs-dotnet, credentials-dotnet | FR-2, FR-3 |
| §2.1 | BBS sign / verify / proof-gen / proof-verify | credentials-dotnet (`bbs-2023`) | FR-5 |
| §2.2 | Recoverable secp256k1 over caller digest | did:ethr, EVM payments (wallet layer) | FR-12, FR-12b |
| §2.3 | X25519 agreement; raw ECDH Z (X25519, P-256, P-384, P-521); Concat KDF; HKDF | didcomm-dotnet (ECDH-ES / ECDH-1PU composition) | FR-3, FR-4 |
| §2.4 | SHA-2 helpers; Keccak-256 | credentials-dotnet (SD-JWT); did:ethr | FR-10, FR-11 |
| §2.5 | A256GCM; A256CBC-HS512; A256KW; XC20P | didcomm-dotnet (DIDComm v2.1 suites) | FR-13, FR-14, FR-15, FR-16 |
| §2.6 | Key model, `KeyType`⇄multicodec, generation, Ed25519→X25519 | all consumers | FR-1, FR-6 |
| §2.6 | `ISigner` / `KeyPairSigner` / `KeyInstanceSigner` / `ICapableKeyStore` | all signing consumers | FR-7, FR-7b |
| §2.6 | Capability discovery, namespace + key-instance identity, idempotent mutations, algorithm/encoding-bearing sign & agreement, one-way import, BBS-by-reference, portable error taxonomy | production custody backends (cloud KMS, HSM, encrypted keystore) | FR-7b |
| §2.7 | JWK ⇄ raw key conversion | net-did, dataproofs-dotnet, didcomm-dotnet | FR-8 |
| §2.8 | DI registration (`AddNetCrypto`, TryAdd seam) | all consumers | FR-9 |
| §2.9 | Random bytes for consumer-drawn values; one replaceable source for the stack | credentials-dotnet (salts, BBS presentation headers), dataproofs-dotnet (SD-JWT salts, JWE IVs) | FR-23, FR-9 |
| §5 | Ciphersuite parameterization; Posture-1 swap seam; API hygiene | architecture decisions 6, 10 | FR-5, FR-9, NFR-1 |
| §6 | 5-RID native distribution; BBS-absent supported mode | concept decisions 7, 8 | FR-20, FR-21, FR-22, FR-5 |
| §2 (cross-cutting) | Developer examples for the entire public surface | maintainer requirement | FR-17 |
| §2.6 (cross-cutting) | HSM-first delegation — a private key that never leaves its store | all key-store consumers | FR-7, FR-7b, FR-12b, **NFR-6** |

## Appendix — Test-vector source index

| Primitive | Vector source |
|---|---|
| Ed25519 | RFC 8032 §7.1 (TEST 1–3) |
| NIST ECDSA strict DER (P-256, P-384, P-521) | RFC 6979 Appendix A.2.5 (P-256, SHA-256), A.2.6 (P-384, SHA-384), A.2.7 (P-521, SHA-512), messages "sample" and "test": published public keys and `(r, s)`. The canonical DER is written by hand from the published hex and checked against the published numbers with `System.Formats.Asn1`; every non-canonical row is derived from it. Rows no published vector supports (P-521 `s` with a sign byte) use bounded signing loops (issue #83) |
| HKDF | RFC 5869 Appendix A (cases 1, 3) |
| SHA-2 | FIPS 180-4 known answers ("abc", "") |
| Keccak-256 | Known answers in FR-11 + differential vs. test-only reference |
| A256CBC-HS512 | RFC 7518 Appendix B.3 |
| AES Key Wrap | RFC 3394 §4.3, §4.6 |
| AES-GCM | NIST CAVP GCM vectors (cite file/index per test) |
| XChaCha20-Poly1305 | draft-irtf-cfrg-xchacha-03 Appendix A AEAD vector |
| BBS | Published draft-10 BLS12-381-SHA-256 fixtures for key generation (§8.4.1), signatures (§8.4.4.1–2, D.2.1.1–7) and proof verification (§8.4.5.1–3, D.2.2.1–2). Cross-implementation vectors from `@digitalbazaar/bbs-signatures` cover zero messages and proofs that reveal nothing (`Crypto/Vectors/bbs-empty-shapes.json`, regenerated and reverse-checked by `tools/bbs-cross-check`). The identity-point forgery tests (issue #51) pin their test-only forger to §8.4.2 (map to scalar), §8.4.3 (generators) and §8.4.5.3 (domain and challenge, recomputed from the published proof and trace). |
| BLS12-381 public-key import | Valid keys: draft-10 §8.4.1 public key, Appendix B.1 BP1 and BP2, §7.2.2 P1 (published bytes). Invalid keys are constructed (identity, smallest and varied off-curve and outside-the-subgroup x, non-canonical encodings, x + p of a key whose scalar is pinned), each re-checked independently of the validator (issue #54) |
| Recoverable secp256k1 | Published Ethereum-ecosystem vector (cited in test) + 100× round-trip property |
| Multibase/Multikey parity | Captured net-did outputs (pre-migration golden values) |
