# NetCrypto

Unified cryptographic primitives for the NetCid/NetDid library stack: EdDSA, ECDSA
(NIST curves and secp256k1, including recoverable), BLS12-381, BBS selective-disclosure
signatures, X25519/ECDH, KDFs, AEADs, hashing (including Keccak-256), a key model with
multibase/multicodec encoding, signing and key-store abstractions, and JWK conversion.

NetCrypto is the single home for every cryptographic primitive in the stack, behind
stable interfaces, so that no domain library (`net-did`, `dataproofs-dotnet`,
`credentials-dotnet`, `didcomm-dotnet`) binds directly to a specific crypto backend.

```
dotnet add package NetCrypto
```

> **Stable release.** NetCrypto has been generally available since `1.0.0` and ships as a stable
> package — no `--prerelease` flag is required. `PublicAPI.Shipped.txt` is the authoritative
> contract for every published API; `PublicAPI.Unshipped.txt` holds only surface added since the
> last release and is empty on a tagged release. Semantic versioning applies — additive changes
> bump the minor version, breaking changes the major; any pre-GA `1.0.0-preview.*` packages are
> superseded. See [CHANGELOG.md](CHANGELOG.md) for the release history and the current version.
> See [SECURITY.md](SECURITY.md) for security updates and private vulnerability reporting.

Target framework: **net10.0**. Depends on [`NetCid`](https://www.nuget.org/packages/NetCid)
for multibase/multicodec encoding.

## Quick start

```csharp
using NetCrypto;

var keyGen = new DefaultKeyGenerator();
var crypto = new DefaultCryptoProvider();

using var keyPair = keyGen.Generate(KeyType.Ed25519); // Dispose zeroizes the key material
byte[] signature = keyPair.WithPrivateKey(            // borrow the secret — no heap copy escapes
    privateKey => crypto.Sign(keyPair.KeyType, privateKey, data));
bool valid = crypto.Verify(keyPair.KeyType, keyPair.PublicKey, data, signature);

Console.WriteLine(keyPair.MultibasePublicKey); // z6Mk... (multicodec + base58btc)
```

To read a `MultibasePublicKey` back, use `NetCid.Multikey.TryDecode(value, out var codec, out var key)`.
It is the strict inverse, so one key has one string: it refuses any other base, a non-minimal varint,
a non-key multicodec, a wrong length and an EC key that is not compressed. It does not check the
point, so pass `KeyTypeExtensions.FromMulticodec(codec)` and `key` to `IKeyGenerator.FromPublicKey`,
which checks the point for the EC and BLS key types and the length only for Ed25519 and X25519.
Do not read keys with `NetCid.Multibase.Decode`: it also reads base32 and base36 (each in any case,
mixed case included) and base64url, so several strings decode to the same key.

With dependency injection (`Microsoft.Extensions.DependencyInjection`):

```csharp
services.AddNetCrypto(); // TryAdd: your own ICryptoProvider/IBbsCryptoProvider/IKeyGenerator/
                         // IRandomSource registrations made BEFORE this call win (the swap seam).
```

Keys held in a store — the private key never leaves it, and every operation names the key
instance, so a stale reference fails instead of using a key re-created under the same alias:

```csharp
using var store = new CapableInMemoryKeyStore(keyGen, crypto); // an ICapableKeyStore; tests and dev only

var created = await store.GenerateAsync(new KeyGenerateRequest(
    new KeyOperationId(Guid.NewGuid().ToString("N")), "issuer-key", KeyType.Ed25519));

var info = await store.GetInfoAsync("issuer-key");   // how a caller learns the instance id
byte[] storeSignature = await store.SignAsync(new KeySignRequest(
    "issuer-key", info!.InstanceId, KeyStoreAlgorithms.Ed25519, data));

ISigner signer = await store.CreateSignerAsync(       // a signer bound to that instance
    "issuer-key", created.Info.InstanceId, KeyStoreAlgorithms.Ed25519);
```

2.0.0 removed the alias-only `IKeyStore`, `InMemoryKeyStore` and `KeyStoreSigner`. The
[CHANGELOG](CHANGELOG.md) maps every removed member to its replacement.

Random bytes for the values you draw yourself — salts, nonces, IVs, challenges:

```csharp
IRandomSource random = new DefaultRandomSource(); // or resolve IRandomSource from the container

byte[] salt = random.GetBytes(16);                // a new array of exactly 16 bytes

Span<byte> nonce = stackalloc byte[AesGcmCipher.NonceSizeBytes];
random.Fill(nonce);                               // into a buffer you already have
```

`DefaultRandomSource` draws from the platform CSPRNG, the generator behind .NET's
`RandomNumberGenerator`. See [Architecture notes](#architecture-notes) for what replacing
`IRandomSource` does and does not change.

## Learning the API: samples

The **primary usage documentation** is [`samples/README.md`](samples/README.md) — eleven
standalone, runnable console programs covering 100% of the public API surface
(enforced in CI by `tools/ApiCoverageCheck`). Start with `NetCrypto.Samples.Keys` and
follow the reading order in the samples index.

## Implementing a capable key store

"Sign with the key behind this alias" is enough for an in-memory store and not enough for a
custody backend — a cloud KMS, an HSM partition, an encrypted software keystore — where the
consumer additionally needs to know what the backend can do *before* first use, which tenant it
may touch, which **key instance** an alias currently holds, how to retry a mutation that may or
may not have been applied, and which encoding a signature comes back in.

`ICapableKeyStore : IKeyStoreCapabilityProvider` is that contract, and since 2.0.0 it is
NetCrypto's only key-store interface: the alias-only `IKeyStore` it extended from 1.6.0 to 1.x was
removed (issue #118). It adds no export operation anywhere, no KDF, and no protocol semantics.

An adapter written against 1.x adds the three members issue #117 introduced, none with a default
implementation. Its `GetInfoAsync(alias)`, which it implemented for `IKeyStore`, now implements
`ICapableKeyStore`'s (an explicit `IKeyStore.GetInfoAsync` implementation becomes a public or
explicit `ICapableKeyStore` one), and its other alias-only members belong to no interface any more
and can be deleted. `GetInfoAsync(alias)` returns the info of whatever instance the alias holds,
with that instance's id, or `null` — it is how a caller first learns the id every other request
names. The three new members replace alias-only `IKeyStore` members:

- `SignDigestAsync(KeySignDigestRequest)` signs a 32-byte digest as-is with a stored secp256k1
  key and returns a `RecoverableSignature` (64-byte low-S `R‖S`, raw recovery id 0–3). Advertise
  it as `KeyStoreOperation.SignDigest` with no algorithm id and `MaxInputBytes` 32. A key of
  another type is `Unsupported` before signing; a digest of another length is an argument fault
  naming `request`. Rule 11 below covers its output. The contract is a valid signature that
  recovers to the instance's public key, not the same bytes for a repeated digest, so your
  backend may choose a random nonce on every call; `CapableInMemoryKeyStore` is deterministic
  (RFC 6979). `KeyStoreCapability` refuses a `SignDigest` capability for any key type but
  secp256k1, or with a bound other than 32.
- `CreateSignerAsync(alias, instanceId, algorithm)` returns a signer bound to one instance and one
  `Sign` algorithm. Return `new KeyInstanceSigner(this, info, capability)`, passing the `Sign`
  capability you advertise for the key type and algorithm: the signer refuses data over its
  `MaxInputBytes` before calling you, signs through your request-based members (so a stale
  instance gets `KeyNotFoundException` from you), and checks every signature you return against
  its own snapshot of the public key, after checking its length and before copying it. An EC
  public key may be compressed or uncompressed SEC1; the signer keeps the form you give it, and
  its `MultibasePublicKey` encodes those bytes as given, as `StoredKeyInfo.MultibasePublicKey`
  does, so for an uncompressed key it is not the compressed-key multikey the multicodec table
  defines (not an interoperable Multikey or did:key value).
  Report failures through the taxonomy: the signer passes your `KeyNotFoundException` and
  `KeyStoreException` through unchanged, an `OperationCanceledException` only when the caller's
  token is cancelled, and an `ObjectDisposedException` only from a disposed
  `CapableInMemoryKeyStore`. Anything else you throw, an `ArgumentException` included, reaches
  the caller as `KeyStoreException(Unavailable)` with your exception inside. Throw an
  `OperationCanceledException` itself, never wrapped in an `AggregateException` (as `.Wait()` and
  `.Result` wrap it): the signer passes a cancellation only when it is an
  `OperationCanceledException` and the caller's token is cancelled, so a wrapped one reaches the
  caller as `Unavailable`.
- `ListKeysAsync()` lists every key in the namespace with its alias, key type, public key and a
  `KeyInstanceId` (never `default`). It is how a caller learns the instance an alias holds.

`CapableInMemoryKeyStore` is the reference implementation and the contract oracle;
`samples/NetCrypto.Samples.CapableKeyStore` is the worked example.

If you are writing a backend adapter, these fourteen rules are the contract — the shape alone is not:

1. **Discovery honesty is bidirectional.** Everything you advertise must work; everything you do
   not advertise must fail with `KeyStoreError.Unsupported` *before* any key creation, signing,
   or agreement. Never silently downgrade the algorithm, curve, hash, or encoding. Discovery is
   side-effect-free and returns a deeply immutable snapshot whose `Revision` is stable for the
   instance lifetime. **A temporary outage is `Unavailable`, never an empty capability set** — an
   empty set is indistinguishable from "this backend can do nothing" and makes callers reroute
   permanently around a backend that is merely down.
2. **Algorithm ids bind the observable encoding.** `es256-der` and `es256-p1363` are the same
   curve and hash but different wire bytes; JOSE/JWS/COSE/WebAuthn mandate the latter, X.509/CMS
   the former. Use the identifiers on `KeyStoreAlgorithms`, and never reuse one of them for
   different bytes. You may advertise identifiers of your own — that is why
   `KeyStoreAlgorithmId` is a string rather than a closed enum.
3. **Instance identity is immutable and never reused.** Mint a fresh `KeyInstanceId` on generate
   and import; make it permanently unusable on delete; yield a *different* one when the alias is
   re-created. This is what makes alias rebinding detectable rather than silent.
4. **Namespace scoping is least-privilege**, on every member. Naming is not authorization.
5. **Mutations are durably idempotent** under `(NamespaceId, KeyMutationKind, KeyOperationId)`.
   Commit the mutation, a canonical request fingerprint, and the receipt atomically. Same id and
   same request replays; same id and a different request is `IdempotencyConflict`. Make the
   fingerprint encoding unambiguous across field boundaries — length-prefix it; a
   delimiter-joined encoding lets an alias containing the delimiter collide with another request.
6. **Cancellation never lies.** Before irreversible acceptance it changes nothing and throws
   `OperationCanceledException`. After acceptance, return success, definite failure, or
   `OutcomeUnknown` — never cancellation as an implied rollback.
7. **Import transfers ownership exactly once,** through `TransferableKeyMaterial`. Your
   acceptance path is `material.Consume(reader)` — you supply a `KeyMaterialReader<T>`, get the
   raw bytes as spans valid only for that call, and the material latches unreadable and zeroizes
   on the way out whether or not your reader succeeded. Copy what you need and own wiping your
   copy; do not let the spans escape, and do not call back into the material from inside the
   reader (a nested `Consume` is refused). A failure before acceptance leaves it usable for
   exactly one retry; a recognized replay must destroy it *without reading it* — that is
   `material.Discard()` — because an `OutcomeUnknown` import is reconciled through
   `GetMutationOutcomeAsync` only, and private material is never resubmitted.
8. **BBS is advertised only where you can really do it,** and plain BLS signing is never
   advertised or accepted as BBS.
9. **Bounds are finite.** Every capability carries a positive `MaxInputBytes`; `null` and `0` are
   not available to mean "unbounded".
10. **Errors are portable.** Surface `KeyStoreException` with the taxonomy (`Unsupported`,
    `IdempotencyConflict`, `AccessDenied`, `Throttled`, `Unavailable`, `OutcomeUnknown`) plus
    `RetryAfter` where the backend gives one, and let no vendor SDK exception type escape. Keep
    argument faults as parameter-named `ArgumentException` — a caller's own mistake must not be
    retried as a backend condition. Use the outer `Error` and `RetryAfter` for retry policy.
    `Unavailable` can represent a permanent condition, such as an unusable stored key.

The last four are integrity obligations rather than shape rules. Each was found by an
adversarial pass against an implementation that already looked correct, so none of them is
optional (PRD FR-7b, obligations 11-14):

11. **Produced output must speak for the advertised key.** Length is not identity. Before any
    signature reaches the caller, verify it under the public key you yourself advertise for that
    instance, using a verifier *independent of* the provider that produced it — otherwise a
    provider that forged the signature also blesses it. Failure is `Unavailable`. This covers
    recoverable signatures from `SignDigestAsync(KeySignDigestRequest)` too: check that the
    signature is 64 bytes, the recovery id is 0–3, `S ≤ n/2`, and that it recovers to the
    instance's public key. Check against your own copy of the digest, not the one you handed the
    signer, and copy the signature before you check low-S and recovery. Check a signature's
    length before you copy it: the length its algorithm fixes or, for DER, an upper bound (72,
    104 and 141 bytes for P-256, P-384 and P-521), so an oversized result costs no copy.
12. **Identifiers and aliases must be well-formed UTF-16.** `Encoding.UTF8` uses replacement
    fallback, so every unpaired surrogate — and U+FFFD itself — encodes to the same three bytes.
    Two distinct identifiers would then share a mutation fingerprint and one caller's mutation
    would silently *replay* another's. Reject at the boundary, with a parameter name.
13. **Import must prove the public key belongs to the private key.** `StoredKeyInfo.PublicKey` is
    the verification identity downstream DID/VC code publishes. Derive the public key from the
    material you just consumed and reject a mismatch before commit; matching `KeyType` and length
    prove nothing. The transfer is spent either way — you have already seen the secret.
14. **A callback must not re-enter what invoked it.** `Monitor` is reentrant, so a provider
    callback would otherwise walk straight through your backend lock. Refuse same-thread
    re-entry. The same applies to your `KeyMaterialReader<T>`: do not call back into the material
    you are reading (NetCrypto refuses a nested `Consume` for you).

For request-based signing, BBS signing, and key agreement, `CapableInMemoryKeyStore`
reports stored-key length failures, provider argument faults naming `privateKey`, and
provider-thrown `KeyStoreException` instances as `Unavailable`. The outer exception
has no retry hint. Its inner exception is for diagnosis. Its request-based digest signing uses the
library's own `Secp256k1Recoverable.Sign` (RFC 6979, so deterministic) and still checks the result
as rule 11 requires.

### Algorithm identifiers

| Id | KeyType | Operation | Observable encoding |
|---|---|---|---|
| `ed25519` | Ed25519 | Sign | 64-byte EdDSA (RFC 8032) |
| `es256-der` / `es256-p1363` | P-256 | Sign | DER / 64-byte `R‖S` |
| `es384-der` / `es384-p1363` | P-384 | Sign | DER / 96-byte `R‖S` |
| `es512-der` / `es512-p1363` | P-521 | Sign | DER / 132-byte `R‖S` |
| `es256k` | secp256k1 | Sign | 64-byte compact `R‖S` (no DER variant exists) |
| `bls12381g1-basic` / `bls12381g2-basic` | BLS12-381 G1 / G2 | Sign | 96- / 48-byte BLS basic |
| `ecdh-x25519` / `ecdh-p256` / `ecdh-p384` / `ecdh-p521` | resp. | KeyAgreement | raw Z: 32 / 32 / 48 / 66 bytes |
| `bbs-bls12381-sha256` | BLS12-381 G2 | BbsSign | 80-byte BBS (draft-10) |

## Algorithm and specification conformance

Every primitive is tested against the test vectors of its governing specification.

| Capability | Algorithm(s) | Backend | Specification | Vectors in test suite |
|---|---|---|---|---|
| Signatures | EdDSA (Ed25519) | NSec (libsodium) | RFC 8032 | §7.1 TEST 1–3 |
| Signatures | ECDSA P-256 / P-384 / P-521, DER and IEEE P1363 | .NET BCL | FIPS 186-5 | cross-format + round-trip; strict DER against RFC 6979 A.2.5–A.2.7 published signatures (one accepted spelling per `(r, s)`, checked before the platform verifier) |
| Signatures | ECDSA secp256k1 (SHA-256 prehash, 64-byte compact; low-S signing, low/high-S verification) | NBitcoin.Secp256k1 | SEC 2 / RFC 8812 ES256K | round-trip + high-S interop |
| Signatures | Recoverable secp256k1 over a caller-supplied digest | NBitcoin.Secp256k1 | SEC 2; raw recovery id (no EVM `v`-encoding) | EIP-155 example vector |
| Signatures | BLS12-381 (G1 and G2 variants, hash-to-curve) | Nethermind.Crypto.Bls | RFC 9380 DSTs; public-key import per draft-10 §4.2.4.6 / `KeyValidate` | round-trip + parity; import accepts the draft-10 §8.4.1 public key, BP1, BP2 and §7.2.2 P1, and refuses the identity, off-curve, outside-the-subgroup and non-canonical encodings |
| Signatures | **BBS** (multi-message, selective disclosure) | zkryptium 0.9 via Rust FFI | **draft-irtf-cfrg-bbs-signatures-10 (pinned)** | BLS12-381-SHA-256 KeyGen (§8.4.1), signatures (§8.4.4.1–2) and proof verification (§8.4.5.1–3) against [published bytes](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-10.html#section-8.4). [Appendix D.2](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-10.html#appendix-D.2) adds empty-header cases and six signature verification failures. A second implementation covers zero-message and nothing-revealed cases ([BBS shapes](#bbs-shapes)). Identity-point proof rejection is tested with a forger pinned to §8.4.2, §8.4.3 and §8.4.5.3 ([BBS verification](#bbs-verification)). |
| Key agreement | X25519 (+ HKDF-SHA256 convenience) | NSec | RFC 7748 / RFC 5869 | two-party equality |
| Key agreement | Raw ECDH Z: X25519, P-256, P-384, P-521 | BCL | RFC 7518 §4.6 usage | two-party equality |
| KDF | Concat KDF | managed | NIST SP 800-56A §5.8.1 | parity tests |
| KDF | HKDF (SHA-256/384/512) | BCL | RFC 5869 | Appendix A cases 1, 3 |
| Hashing | SHA-256 / SHA-384 / SHA-512 | BCL | FIPS 180-4 | known answers ("abc", "") |
| Hashing | **Keccak-256** (original padding `0x01` — *not* SHA3-256) | vendored sponge | Keccak submission / Ethereum | KATs, 1000-input differential vs reference, SHA3 negative control, address KAT |
| AEAD | AES-256-GCM (`A256GCM`) | BCL `AesGcm` | NIST SP 800-38D | NIST CAVP vectors |
| AEAD | AES-256-CBC + HMAC-SHA-512 (`A256CBC-HS512`) | composed from BCL | RFC 7518 §5.2.2 | Appendix B.3 |
| AEAD | XChaCha20-Poly1305 (`XC20P`) | NSec | draft-irtf-cfrg-xchacha-03 | Appendix A.3 |
| Key wrap | AES Key Wrap (`A256KW`) | managed | RFC 3394 | §4.3, §4.6 |
| Random bytes | CSPRNG output for salts, nonces and IVs (`IRandomSource`) | BCL `RandomNumberGenerator` (CNG on Windows, OpenSSL on Linux, CommonCrypto on macOS) | — | none (the output is random): length, argument, isolation and wiring tests |
| Key model | `KeyType` ⇄ multicodec, `MultibasePublicKey` | NetCid | multiformats | golden parity values; `Multikey.TryDecode` round-trip per key type and refusal of other spellings |
| Key repr. | JWK ⇄ raw key bytes (all key types) | Microsoft.IdentityModel.Tokens | RFC 7517 | round-trips |

**ECDSA signatures are not unique per message.** For every ECDSA key type above — P-256, P-384,
P-521 and secp256k1 — both `(R, S)` and `(R, n − S)` are valid signatures over the same key and
message, and `Verify` accepts both. Neither FIPS 186-5 nor RFC 8812 imposes a low-S rule; that is
a Bitcoin/BIP-62 convention. Two consequences worth designing around:

- **Never key a replay cache, dedup set, or idempotency check on signature bytes.** Re-submitting
  the other encoding defeats it. Bind replay protection to the message — a nonce, `jti`, or digest.
  DER verification is strict, so each `(R, S)` has exactly one accepted DER spelling (#83), but that
  fixes how a pair is written, not which pair: `(R, n − S)` still verifies.
- **If your protocol requires BIP-62/EIP-2 canonical signatures, enforce `S ≤ n/2` yourself** at
  your boundary. NetCrypto's own `KeyInstanceSigner` does exactly this for recoverable EVM output.

secp256k1 signing remains deterministic and low-S; only verification is permissive, normalizing a
valid high-S signature to its equivalent low-S form before the Bitcoin-oriented backend check so
RFC 8812 ES256K peers interoperate ([#23](https://github.com/OpaqAI/crypto-dotnet/issues/23)).
This aligned secp256k1 with the NIST curves' long-standing behavior rather than introducing a new
one. `Secp256k1Recoverable` is likewise high-S tolerant and documents that recovery hands the
canonicality decision to the caller.

**Compare decoded values, not spellings.** Deny lists, key pinning, replay caches, deduplication and
RFC 7638 JWK thumbprints all compare bytes or text, so they need to know which inputs have one
accepted spelling. Since 2.0.0 ([#83](https://github.com/OpaqAI/crypto-dotnet/issues/83)), NetCrypto
accepts only one spelling of:

- an EC JWK's `x` and `y`: exactly the curve's coordinate width, in unpadded base64url;
- a NIST-curve DER signature in `Verify`: the DER encoding of its `(r, s)`;
- a multibase key read with `NetCid.Multikey.TryDecode`: the one base58btc string
  `MultibasePublicKey` writes for a key in the compressed form the key model stores.

It also no longer accepts the hybrid spelling (`0x06`/`0x07`) of a secp256k1 public key in `Verify`,
`ToUncompressed` and `IsValidEcPoint`. These still have more than one accepted spelling: `(R, S)` and `(R, n − S)` on every ECDSA key type;
a SEC1 key compressed and uncompressed; Ed25519 and X25519 keys, which are checked for length only
(RFC 7748 masks bit 255 of an X25519 key); and anything read with `NetCid.Multibase.Decode`. So bind
replay protection to the signed message, never to signature or key bytes, and compare keys only after
decoding them to one canonical form: for an EC key, `NormalizeToCompressed` and then
`IKeyGenerator.FromPublicKey`, which accepts only a valid compressed point.
[NFR-3](netcrypto-prd.md#nfr-3--input-validation) has the full list.

> **BBS terminology.** "BBS" is the CFRG name for the scheme historically called BBS+.
> Conformance is pinned to draft-10 via zkryptium 0.9; the `BbsCiphersuite` parameter
> (only `Bls12381Sha256` in v1) and the FFI isolation contain future draft churn.
>
> **BBS header vs presentation header.** `Sign`/`Verify`/`DeriveProof`/`VerifyProof` take an
> optional `header` (default empty): data the *signer* binds at sign time and that every
> derived proof commits — the holder cannot drop or alter it (e.g. the W3C `bbs-2023`
> cryptosuite binds its mandatory-disclosure group here). It is distinct from the
> `presentationHeader` (`ph`) on `DeriveProof`/`VerifyProof`, which the *holder* chooses at
> derive time (typically the verifier's challenge).

### BBS shapes

Both the message list and the revealed-index list may be empty — the scheme makes them optional,
and the W3C `bbs-2023` cryptosuite needs both: it signs only the *non-mandatory* statements as
BBS messages and binds the mandatory ones through the `header`, so a credential whose every
statement is mandatory signs no message, and a holder who shows only the mandatory group reveals
none.

| Signed messages | Revealed | `Sign` / `Verify` | `DeriveProof` / `VerifyProof` | Checked against |
|---|---|---|---|---|
| one or more | one or more (or all) | ✅ 80-byte signature | ✅ proof of `272 + 32·hidden` bytes | published BLS12-381-SHA-256 bytes for signing and verification (§8.4.4, §8.4.5, Appendix D.2), plus proof derivation round-trips |
| one or more | **none** | ✅ | ✅ proof of `272 + 32·L` bytes for `L` messages — the largest proof for that count | a second implementation, both directions |
| **none** (header only) | none — there is nothing to reveal, and any index is out of range | ✅ 80-byte signature | ✅ 272-byte proof | a second implementation, both directions; signature bytes equal |

`ICapableKeyStore.SignBbsAsync` accepts an empty message list too. Zero messages is not one
empty message: the two are signed differently and do not verify as each other. Signing no message
with an empty header is allowed; such a signature carries no application data at all.

**What a proof that reveals nothing shows.** When
`VerifyProof(publicKey, proof, [], [], presentationHeader, header)` returns `true`, the prover
knew a valid signature by that key over **that `header`** and some list of messages, and made the
proof for **that `presentationHeader`**. That is all:

- **It says nothing about what the messages are.** The header is the only signed content the
  verifier has checked. With an empty header as well, `true` means only that this key signed
  *some* list of that many messages — put what a verifier must be able to rely on into the
  header, as `bbs-2023` does.
- **It does not say who is presenting.** BBS proofs carry no holder binding, and a captured proof
  can be replayed unless the presentation header is a value the verifier chose.
- **It does not hide how many messages were signed.** A proof is 272 bytes plus 32 for each
  message that is not revealed, so its length gives the count.
- **Whether a disclosure that reveals nothing is acceptable is your decision.** The provider used
  to refuse one; it no longer does, so a caller that must reject it has to check for it.

**Verify the BBS signature on receipt.** The holder must call `Verify` with the issuer's
independently trusted public key, the full ordered signed messages and the signature header.
Reject the signature before storing or using it if the check fails. The recommendation to
reverify before every presentation when the holder does not trust credential storage comes
from [BBS Signature Scheme draft-15 §3.6.3](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-15.html#section-3.6.3).

`DeriveProof` generates a proof without verifying the signature. Given a decodable signature
and otherwise valid derivation inputs, a mismatch with the supplied key, messages or header
still produces a proof. `VerifyProof` rejects it for those inputs. With nothing revealed, no
disclosed message exposes the mismatch. A signature with a zero scalar is rejected by both
`Verify` and `DeriveProof` as an invalid encoding.

**How the empty shapes are checked.** draft-10 publishes no fixture for them: every signature
fixture has at least one message and every proof fixture discloses at least one. They are
checked against a second implementation instead, [`@digitalbazaar/bbs-signatures`](https://github.com/digitalbazaar/bbs-signatures)
— the BBS library under Digital Bazaar's `bbs-2023` cryptosuite — which first has to reproduce
the draft's published signature bytes and verify its published proofs. Its output for these shapes
is pinned in [`tests/NetCrypto.Tests/Crypto/Vectors/bbs-empty-shapes.json`](tests/NetCrypto.Tests/Crypto/Vectors/bbs-empty-shapes.json)
and asserted by the test suite on each of the three CI legs that build the native library (the
fourth leg has no BBS to run): NetCrypto's zero-message signature is byte-equal to it, and
NetCrypto verifies the pinned proofs. Those vectors are another implementation's bytes, not
published IETF bytes. A signature is deterministic, so the pinned bytes can be re-derived and
compared; a proof is randomized, so that the second implementation made the pinned proofs rests
on the file's provenance record and on regenerating them with the tool. The reverse direction — that implementation verifying what NetCrypto signs
and derives — is run by the development tool in [`tools/bbs-cross-check`](tools/bbs-cross-check),
which is not part of the build, the tests, CI or the package and is the only thing in this
repository that needs Node.

### BBS verification

**Versions through 1.7.1 accept forged proofs — upgrade to 1.8.0** ([#51](https://github.com/OpaqAI/crypto-dotnet/issues/51)).
They built the native library against zkryptium 0.6.1, which did not reject the identity point of
G1 where the draft requires it. A proof whose `Abar` and `Bbar` are the identity passes the
pairing check for every public key, and the rest of it can be solved from the public key alone,
so anyone who knows an issuer's public key could make a presentation that `VerifyProof` accepted
for disclosed messages of their choosing, with no signature. 1.8.0 builds against zkryptium 0.9.0,
and:

- `VerifyProof` returns `false` for a proof whose `Abar`, `Bbar` or `D` is the identity, and for
  any proof under the identity public key (the public key of the zero secret key, under which
  anyone can sign).
- `Verify` returns `false` under the identity public key and for a signature whose `A` is the
  identity.
- `DeriveProof` refuses a signature whose `A` is the identity, and the identity public key, as it
  refuses any signature or key that does not decode.

The test suite builds these forgeries from the public key alone, checks them against the draft's
verification equations with the identity check left out, and asserts that NetCrypto rejects them.
The forger's building blocks are pinned to draft-10 published bytes (§8.4.2, §8.4.3, §8.4.5.3).

**Revealed indices are strictly ascending.** Both `DeriveProof` and `VerifyProof`
require this order (draft-10 §3.5.3–§3.5.4). A descending or repeated index raises
`ArgumentException` for `revealedIndices` in `DeriveProof` and yields `false` in
`VerifyProof`. Earlier versions allowed unsorted indices at derivation and
produced a proof for the sorted set. Sort the indices before deriving, keep the
full signed message list in its original order, and supply the revealed messages
for verification in the order of their matching indices. (#49)

Through 1.7.1, `VerifyProof` sorted the indices independently of the message
order, so a holder could present a disclosed message under another message's
index and still get `true`.

**Proof length is checked strictly.** A BLS12-381-SHA-256 proof is 272 bytes plus a whole number
of 32-byte scalars (draft-10 §4.2.4.5), one for each undisclosed message (§3.7.3), and
`VerifyProof` returns `false` for any other length, including a valid proof with bytes appended.
Through 1.7.1 (zkryptium 0.6.1), 1 to 31 appended bytes were ignored and the proof still verified,
so a verifier on those versions that compares, de-duplicates or caches proofs by their bytes — for
example to detect replay — would see one proof under many encodings
([#41](https://github.com/OpaqAI/crypto-dotnet/issues/41)).

**Proofs from the network: bound the work they can cost.** Verifying a proof costs work for every
message it covers — about 0.42 ms of CPU per message on an Apple M3 Max core, whether the proof is
valid or not. That count is the revealed messages plus the hidden ones the proof's length implies,
and the sender chooses both. Through 1.8.0 a 960 KB proof cost 12.6 s before `VerifyProof`
returned `false`, and needed no key, signature or credential to send
([#56](https://github.com/OpaqAI/crypto-dotnet/issues/56)).
`DefaultBbsCryptoProvider.MaxProofMessageCount` caps it. A proof that covers more messages returns
`false` at once, without the native work. The default is **4096**, the cap `CapableInMemoryKeyStore`
puts on BBS signing, so every proof derived from a signature that store can make still verifies.
The cap bounds one call, not the cost per byte: at the default, a proof of about 131 KB still costs
about 1.7 s, the same per byte as before. So a verifier that accepts proofs from the network
should set the cap to the largest message count its credentials have:

```csharp
var bbs = new DefaultBbsCryptoProvider { MaxProofMessageCount = 64 };

// With dependency injection, register it before AddNetCrypto(), which only adds defaults:
services.AddSingleton<IBbsCryptoProvider>(new DefaultBbsCryptoProvider { MaxProofMessageCount = 64 });
services.AddNetCrypto();
```

- A proof over the cap returns `false`, as a forged one does. If a large legitimate proof fails,
  check the cap. `int.MaxValue` removes it, which is the behavior through 1.8.0.
- The cap limits the work per proof; it is not a rate limit. Bound request sizes and rates as well.
- A library that constructs the provider itself gets the default. `bbs-2023` in dataproofs-dotnet
  does today ([moisesja/dataproofs-dotnet#75](https://github.com/moisesja/dataproofs-dotnet/issues/75)
  tracks letting its verifiers configure it).
- `Sign`, `Verify` and `DeriveProof` are not capped. They cost the same per message, but there the
  count is that of a list you built, so bound it yourself where the list comes from untrusted
  input — for example a holder verifying a credential it received. Whether the raw provider gets a
  general message limit is [#50](https://github.com/OpaqAI/crypto-dotnet/issues/50).

## Blind BBS holder binding

`IBbsHolderBindingProvider` implements the Blind BBS draft-05 BLS12-381-SHA-256 holder-binding
profile using zkryptium 0.9.0. It hashes all issuer messages and commits one hashed holder message that
stays hidden in every presentation. The profile supports disclosing issuer messages and limits
each operation to 4096 issuer messages. The verifier also applies a lower configured
`MaxProofMessageCount`. [Blind BBS draft-05](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-blind-signatures-05.html)

By default, `AddNetCrypto()` resolves `IBbsHolderBindingProvider` through the configured
`IBbsCryptoProvider` in the current scope. This includes a custom BBS registration made
before or after `AddNetCrypto()`, so both interfaces use the configured proof limit.
Check `IsHolderBindingAvailable` before using holder operations. A provider that offers
only plain BBS reports holder binding as unavailable. Applications can register a separate
holder-binding provider explicitly.

The provider's own holder secret and issuance handles live only in the current process. Keep both
live for verification and presentation, and dispose them when finished. To present a credential
after a restart, create and reopen the state through
[durable holder state](#durable-holder-state) instead.

The issuer receives the public commitment and can blind-sign it using
`ICapableKeyStore.SignBbsBlindAsync` and the `bbs-blind-bls12381-sha256-draft05` algorithm.
The reference store confirms the stored private key matches the advertised issuer key before
signing. Verify the blind signature on receipt before storing or deriving a proof. The BBS
sample shows the exchange with issuer signing by key reference.

Draft-05 proofs have different framing and challenge computation from the published draft-02
HolderBinding presentation in the September 2026 W3C bbs-2023 candidate draft. The published
W3C commitment and issuer signature also verify against the draft-05 issuance routines.
[W3C draft-02 reference](https://www.w3.org/TR/2026/CRD-vc-di-bbs-20260910/#normative-references)

## BBS per-verifier pseudonyms

`IBbsPseudonymProvider` supports the BLS12-381 SHA-256 draft-05 pseudonym and holder-binding
pseudonym profiles with zkryptium 0.9.0. Both use one nym secret. The holder-binding profile
adds one hashed holder message that stays hidden. Consumers select the draft-05 profile
explicitly when verifying. [BBS Per Verifier Linkability draft-05](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-per-verifier-linkability-05.html)

Cast the configured BBS provider to `IBbsPseudonymProvider` and check `IsPseudonymAvailable`.
The holder creates a reusable secret handle and a separate commitment for each issuance.
The issuer generates a scalar contribution with `CreatePseudonymIssuerEntropy`, signs the
commitment with `SignBbsPseudonymAsync` by key reference, and sends the contribution and
signature to the holder. The holder verifies on receipt with `VerifyAndFinalizePseudonym`.
The finalized credential retains the verified inputs for derivation. The provider's handles
live in memory. Dispose them to wipe their owned scalar and blinding buffers. For state that
survives a restart, see [durable holder state](#durable-holder-state).

Select a verifier-specific context under the application's control. The same finalized
credential gives the same pseudonym for that context across challenges. A fresh issuer
contribution changes the pseudonym on reissue. The issuer can deliberately reuse the
contribution for the same prover to preserve its pseudonymous identity. Keep the issuer
contribution in the issuance exchange. The presentation includes the proof and pseudonym.
The verifier uses the expected context and uses the pseudonym returned by successful
`VerifyPseudonymProof`. A separate presentation header can carry a fresh challenge.

## Durable holder state

`BbsHolderStateCustody` keeps holder secrets and issuance state in a persistence backend that the
application or an external key store supplies, and hands back opaque references (issue #141). It
implements `IBbsHolderBindingCustody` and `IBbsPseudonymCustody`. A wallet or credential library
stores reference strings next to its credentials, one per secret and one per issuance. It never handles a secret byte and
calls no Blind BBS primitive for custody.

```csharp
var custody = new BbsHolderStateCustody(myStore);          // or resolve IBbsPseudonymCustody from DI

// Once per wallet, then once per issuance.
BbsHolderBindingSecretReference holder = await custody.CreateHolderBindingSecretAsync();
using (var issuance = await custody.CreateHolderBindingCommitmentAsync(holder))
{
    // Send issuance.CommitmentWithProof to the issuer. Verify the signature on receipt, then save
    // holder.Value and issuance.Reference.Value with the credential.
}

// After a restart: reopen, verify the stored credential again, and present.
using var reopened = await custody.OpenHolderBindingCommitmentAsync(
    new BbsHolderBindingSecretReference(savedHolder), new BbsHolderBindingIssuanceReference(savedIssuance));
if (!bbs.VerifyHolderBindingSignature(issuerKey, signature, reopened, messages, header))
    throw new InvalidOperationException("The stored state does not match the credential.");
var proof = bbs.DeriveHolderBindingProof(issuerKey, signature, reopened, messages, revealed, challenge, header);
```

- **Association.** An issuance belongs to the secrets it was created under. Opening it with any
  other secret reference throws `KeyNotFoundException`. Another issuance of the same holder opens,
  but it does not verify or present this credential. NetCrypto checks each record's shape and
  identity, not that its secret and blinding factor match the credential. Proof generation does not
  check the signature either, so verify with the reopened handle before deriving, as on receipt.
  That verification, like pseudonym finalization, never reads a reopened handle's
  `CommitmentWithProof`, which returns the stored commitment as stored.
- **Pseudonyms.** NetCrypto stores the nym secret and each issuance's commitment state, not the
  finalized credential. After a restart, reopen the issuance with `OpenPseudonymCommitmentAsync`.
  Opening checks the records but not the issuer's signature. Call `VerifyAndFinalizePseudonym`
  again with the public credential data and the issuer entropy you kept, and use the credential
  only if it is not `null`. The pseudonym for each verifier context is unchanged. For
  `HolderBindingPseudonym`, keep the commitment handle, created or reopened, undisposed until you
  have derived every presentation: the credential uses its holder-secret copy, and
  `DerivePseudonymProof` throws `ObjectDisposedException` once it is disposed.
- **Disposal and deletion.** Disposing a handle wipes its in-memory secret copies. Deleting removes
  the stored record but revokes nothing: a handle opened earlier still presents until disposed.
  Once a secret is deleted, no issuance under it can be created or opened. Delete each issuance by
  its own reference. Deletes work without the native library.
- **Errors.** A `default` reference is an `ArgumentException`. A missing or unrelated record is
  `KeyNotFoundException`. A record that fails NetCrypto's checks is `KeyStoreException(Unavailable)`.
  Store faults pass through as `KeyStoreException`, or as `OperationCanceledException` when your token
  was cancelled; anything else becomes `KeyStoreException(Unavailable)`. Without the native exports,
  create and open throw `BbsUnavailableException`; a native generation failure is
  `CryptographicException`.

**Implementing a store.** `IBbsHolderStateStore` has three members: create a record under a new id,
read it back, and delete it. **The records contain the secrets in plaintext, so protecting them at
rest is the store's job**, for example with an OS keychain, DPAPI, an encrypted database, or a data
key from a KMS. The contract:

- Never overwrite an id.
- Copy the bytes before `CreateAsync` completes. NetCrypto reads nothing back from that buffer, so
  sealing it in place is safe.
- Return a fresh array from `ReadAsync`, or `null`. Make it pinned (`GC.AllocateArray<byte>(n, pinned: true)`)
  so the garbage collector cannot leave copies of it before NetCrypto wipes it.
- Destroy the record on `DeleteAsync`.

NetCrypto wipes every buffer it hands over or receives. It checks every record it reads: length,
magic, version, kind, id, the secrets it names, and canonical nonzero scalars. Records use a versioned
format that later versions keep opening. The BBS sample's `SealedHolderStateStore` seals each record
with AES-256-GCM and binds its id as associated data. `InMemoryBbsHolderStateStore` is a reference
store for tests and development; it loses everything at process exit. `AddNetCrypto()` registers
custody over whatever `IBbsHolderStateStore` the application registers, and registers no store itself.

## Native BBS library and the supported "BBS-absent" mode

The `zkryptium-ffi` Rust crate implements BBS ([source](native/zkryptium-ffi/)). It is compiled per platform and shipped
**inside this single NuGet package** under `runtimes/{rid}/native/`. A consumer that restores
NetCrypto gets the BBS native payload transitively — no per-consumer native assets are needed.

### Supported native platform matrix

| RID | Library file | BBS at runtime |
|---|---|---|
| `osx-arm64`  | `libzkryptium_ffi.dylib` | ✅ built + smoke-executed in CI |
| `osx-x64`    | `libzkryptium_ffi.dylib` | ✅ shipped (cross-compiled; Rosetta-capable hosts load it) |
| `linux-x64`  | `libzkryptium_ffi.so`    | ✅ built + smoke-executed in CI |
| `linux-arm64`| `libzkryptium_ffi.so`    | ✅ shipped (cross-compiled) |
| `win-x64`    | `zkryptium_ffi.dll`      | ✅ built + smoke-executed in CI |

On any of these RIDs `IBbsCryptoProvider.IsAvailable` returns `true` after a plain
`dotnet restore`. The tag-triggered release workflow **fails the build** if any RID's native
payload is missing from the produced `.nupkg` (the "Verify nupkg contains all five RIDs" step),
publishes a SHA-256 checksum per binary, and then **smoke-tests** the packed package — installing
it into a clean console app on each of the three smoke runners. The app signs and verifies
messages, derives and verifies a selective-disclosure proof, then checks that the verifier
rejects the proof with one trailing byte.

**BBS-absent mode** supports running without `zkryptium-ffi`. BLS uses a separate native
library, blst, supplied by Nethermind.Crypto.Bls for the five RIDs above. The default BLS
implementations behave as follows when blst is missing.

| Operation | Result without blst |
|---|---|
| `Generate`, `FromPrivateKey`, `Sign` | Reaching native key generation or scalar import throws `DllNotFoundException`. `FromPrivateKey` and `Sign` first reject a private key of the wrong length with `ArgumentException`. |
| `Verify` | Returns `false` before native decoding if the key or signature has the wrong length or lacks the compression bit. Inputs passing both checks reach the native decoder and throw `TypeInitializationException`. |
| `FromPublicKey`, `IsValidEcPoint`, `JwkConverter.ExtractPublicKey` | A BLS key that reaches native point validation throws `TypeInitializationException`. |

Check BBS availability with `IBbsCryptoProvider.IsAvailable`.

```csharp
var bbs = new DefaultBbsCryptoProvider();
if (!bbs.IsAvailable)
{
    // Probe never throws. Any BBS operation would throw BbsUnavailableException
    // (InnerException carries the original native load error).
}
```

### BBS key generation

The supported way to mint a BBS keypair is the **standard key generator** — the same one used
for every other key type:

```csharp
var keyPair = new DefaultKeyGenerator().Generate(KeyType.Bls12381G2); // or Bls12381G1
// keyPair.PrivateKey (32-byte BLS12-381 scalar), keyPair.PublicKey (96-byte G2 / 48-byte G1)
byte[] sig = new DefaultBbsCryptoProvider().Sign(keyPair.PrivateKey, messages);
```

`Bls12381G2` (96-byte public key) is the variant the BBS provider signs/verifies with. Raw FFI
keygen (`bbs_keygen`) is **intentionally internal** — there is no public raw-keygen helper, by
design, to keep the public surface minimal and backend-agnostic. See
[`samples/NetCrypto.Samples.Bbs`](samples/NetCrypto.Samples.Bbs) for an end-to-end example.

The repository itself is source-only — every shipped binary is cross-compiled by the
tag-triggered release workflow from pinned sources, with SHA-256 checksums published
as release assets.

### Releasing NetCrypto

Wait for the `build.yml` push run on `main` to succeed for the commit you intend to release, then
tag that commit. GitHub loads `release.yml` from the tagged commit. When that version includes
the admission check, it blocks native builds unless the exact tagged commit is on `origin/main`
and has a successful `build.yml` push run on `main`. The metadata check also runs before the
native build. These checks catch tagging mistakes only on commits that carry them.

The repository belongs to the `OpaqAI` GitHub organization. `NetCrypto` on nuget.org is owned by
`moisesja` and the `OpaqAI` organization, and `moisesja` runs the publishing process. The GitHub
`v*` tag ruleset names `moisesja` as the sole account allowed to create, update or delete those
tags. The `nuget-release` environment admits `v*` tags and names `moisesja` as its reviewer, who
can approve deployments they start. Administrator bypass is enabled, so any repository admin
(today, the OpaqAI organization admins) can skip that review for a run that reaches the
environment. Admins can also change the ruleset, the environment and the workflows. `main`
currently has no branch protection, and the CI result comes from the `build.yml` at the release
commit. A compromised organization admin credential can therefore still publish.

The NuGet Trusted Publishing policy is what enforces the environment requirement across tagged
commits. Before releasing, confirm the OpaqAI-owned policy matches repository owner `OpaqAI`,
repository `crypto-dotnet`, workflow `release.yml` and environment `nuget-release`, with the exact
package pattern `NetCrypto` for updates to the existing package, and that it is active. Confirm
that no other policy owned by `moisesja` or `OpaqAI` covers `NetCrypto`, that the pre-transfer
policy for `moisesja/crypto-dotnet` is deleted, and that no long-lived API key for the package
remains.
[NuGet Trusted Publishing](https://learn.microsoft.com/en-us/nuget/nuget-org/trusted-publishing)

Before approving the deployment, verify that the run's head SHA is the intended release commit
on `main` and that `release-metadata` succeeded. The workflow pushes to NuGet before creating the
GitHub release and attaching its checksums. If a retry finds an existing GitHub release or draft,
verify its tag and assets before completing it manually.
[GitHub deployment environments](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments)

## Architecture notes

- **Single provider, swappable via DI (Posture 1).** `DefaultCryptoProvider` implements
  `ICryptoProvider` for all key types; consumers with special requirements (e.g. a
  FIPS 140-3-validated module) replace the registration — `AddNetCrypto()` uses `TryAdd`,
  so a registration made before it wins. The designated evolution path is a per-`KeyType`
  provider registry behind the unchanged `ICryptoProvider` facade; no registry exists in v1.
- **Random bytes, and where a replacement stops.** `IRandomSource` is for the values a consumer
  draws itself; `AddNetCrypto()` registers `DefaultRandomSource` with `TryAdd`, so one earlier
  registration replaces the source for every library that resolves it. That is the place to
  inject known bytes when a *test* reproduces a published vector, or to plug in a hardware
  generator. Two limits:
  - **Key generation always draws from the platform CSPRNG.** Nothing in NetCrypto except the
    `GetBytes` helper takes an `IRandomSource`, so a replaced registration never reaches
    `DefaultKeyGenerator`, ECDSA signing nonces, or BBS proof generation. For a specific key use
    `IKeyGenerator.FromPrivateKey`; for a key generated by hardware, generate it inside an
    `ICapableKeyStore`.
  - **NetCrypto cannot check what a replacement returns.** Nothing distinguishes a good
    generator's output from a counter's. `GetBytes` guarantees the shape of what you get back —
    exactly the length you asked for, with zeros (not leftover memory) wherever the source wrote
    nothing — and never its quality. NetCrypto ships no deterministic source. A source that
    repeats itself repeats every salt and nonce drawn from it; keep one out of production
    registrations.
  - **A source is trusted code.** It sees the buffer it fills only as a span, which memory-safe
    code cannot keep. A source that uses unverifiable facilities (for example `unsafe` code,
    platform invoke, runtime code generation, or the unsafe helper APIs such as `Unsafe`,
    `MemoryMarshal`, `Marshal` and `GCHandle`) can reach that buffer later and any other memory in
    the process; nothing in a managed library defends against that, and none of the guarantees
    above survive it.
  - **Write a replacement as a class.** A struct is copied each time it is converted to the
    interface, so its state does not advance between `GetBytes` calls.
- **Backend isolation.** No type from NSec, NBitcoin, Nethermind, or the FFI appears in
  any public signature (enforced by `Microsoft.CodeAnalysis.PublicApiAnalyzers` with a
  committed `PublicAPI.Shipped.txt`, plus a reflection test). Sanctioned exceptions:
  `NetCid` types and `Microsoft.IdentityModel.Tokens.JsonWebKey`.
- **EC point validation.** `EcPointValidator.EnsureOnCurve(KeyType, x, y)` is the public
  on-curve validation entry point — the invalid-curve-attack defense (RFC 7518 §6.2.2). Point
  *decompression* (`DecompressEcPoint` / `DecompressSecp256k1Point`) is an internal implementation
  detail and is **not** part of the public surface; validating a key never requires it.
- **Key-type dispatch.** Where NetCrypto picks an algorithm, a key length or a point check from a
  `KeyType`, a value outside the enum is refused rather than answered for as if it were a known key
  type. So `IsValidEcPoint((KeyType)99, key)` throws `ArgumentException` instead of returning `true`
  or `false`, and a member added to the enum later is refused until each method handles it. The enum is not renumbered
  (there is no `Unspecified = 0` member), so stored integer key types keep their meaning.
- **BLS12-381 public-key validation.** `IKeyGenerator.FromPublicKey`,
  `KeyTypeExtensions.IsValidEcPoint` and `JwkConverter.ExtractPublicKey` accept a G1 (48-byte) or
  G2 (96-byte) public key only if it is the canonical compressed encoding of a point in the
  prime-order subgroup other than the identity (draft-irtf-cfrg-bbs-signatures-10 §4.2.4.6
  `octets_to_pubkey`; `KeyValidate` in draft-irtf-cfrg-bls-signature). The check runs in blst
  through Nethermind.Crypto.Bls, so it is the same with or without the native BBS library. It
  costs about 36 µs (G1) or 49 µs (G2) per key on an Apple M3 Max core; checking a rejected key
  costs no more than checking a valid one, and the two methods that throw add about 2–3 µs to do
  so. A `PublicKeyReference` built with an object initializer is not checked; import through
  `FromPublicKey`.
- **Boundaries.** EVM `v`-encoding/RLP/transactions, JOSE/JWE/SD-JWT envelopes,
  Data Integrity proofs, ECDH-ES/1PU assembly, and concrete HSM/KMS stores are
  deliberately out of scope — they belong to the consumer layers. `ICapableKeyStore` gives a
  store the *self-description* that makes routing possible; it does not add the routing, and no
  router, profile, or policy machinery ships here.
- **Security posture.** None of the wrapped backends is independently audited or
  FIPS-validated; this is documented openly rather than implied otherwise.

## Building from source

```bash
# Managed code + tests (BBS tests require the native library, see below)
dotnet build NetCrypto.sln
dotnet test NetCrypto.sln --filter "Category!=BbsAbsent"

# Native BBS library for your host platform (Rust toolchain pinned in rust-toolchain.toml)
cd native/zkryptium-ffi && cargo build --release
# Rebuild so the test/sample projects pick up the binary, then run everything:
cd ../.. && dotnet build NetCrypto.sln && dotnet test NetCrypto.sln --filter "Category!=BbsAbsent"

# Without the native library (supported BBS-absent mode):
dotnet test NetCrypto.sln --filter "Category!=NativeFFI"
```

## License

NetCrypto is open source under the [Apache License 2.0](LICENSE) and is sponsored by
[OpaqAI](https://github.com/OpaqAI).
