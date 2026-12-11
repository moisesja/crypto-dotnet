# NetCrypto Samples

Small, self-contained console programs that demonstrate every public surface of
NetCrypto. Each sample is heavily commented, prints what it is doing, and
**exits with code 0 on success** (any assertion failure exits non-zero), so they
double as smoke tests:

```bash
dotnet run --project samples/<Name>
```

e.g. `dotnet run --project samples/NetCrypto.Samples.Keys`.

## Projects

| Project | What it demonstrates |
| --- | --- |
| `NetCrypto.Samples.Keys` | Key generation and restoration via `IKeyGenerator`, public-key references, multibase encoding, Ed25519 → X25519 derivation, and public-key validation (EC points on the curve; BLS12-381 keys in the subgroup and not the identity). |
| `NetCrypto.Samples.Signing` | `ICryptoProvider` Sign/Verify for every signing-capable `KeyType`, plus `EcdsaSignatureFormat` (DER vs. IEEE P1363). |
| `NetCrypto.Samples.Signers` | The `ISigner` abstraction: `KeyPairSigner`, a key held inside `CapableInMemoryKeyStore` (`ICapableKeyStore`), its `StoredKeyInfo` and instance id, and `KeyInstanceSigner` — from `CreateSignerAsync(alias, instanceId, algorithm)` and constructed directly, as a store author would — signing without ever touching private key bytes. |
| `NetCrypto.Samples.Hashing` | SHA-2 family hashing (`Hash`) and Ethereum's original `Keccak256`, checked against published test vectors. |
| `NetCrypto.Samples.KeyAgreement` | ECDH key agreement (X25519 and NIST curves) plus HKDF key derivation — Alice and Bob land on the same shared key — including ECDH against a key that never leaves its store (`DeriveSharedSecretAsync` with a `KeyAgreementRequest`). |
| `NetCrypto.Samples.Encryption` | AEAD symmetric encryption (ciphertext + tag + associated data) and AES key wrap, including tamper-detection failure paths. Every key, nonce and IV is drawn from `DefaultRandomSource`. |
| `NetCrypto.Samples.Jwk` | `JwkConverter`: mapping NetCrypto's raw key model to and from RFC 7517 `JsonWebKey`. |
| `NetCrypto.Samples.EvmSigning` | Recoverable secp256k1 signatures for Ethereum: signing a digest, recovering the public key/address, the raw recovery-id boundary (PRD FR-12), and recoverable digest signing for key-store/HSM-held keys (`SignDigestAsync` with a `KeySignDigestRequest`, and the `IRecoverableDigestSigner` a store's signer implements). |
| `NetCrypto.Samples.Bbs` | BBS signatures (BLS12-381) for selective disclosure: multi-message signing, proof derivation, and proof verification with strictly ascending indices paired with the revealed messages. It includes the empty shapes, a signature over no message (the header alone) and a proof that reveals nothing, with what such a proof does and does not show; and how a verifier bounds the work a proof from the network can cost (`MaxProofMessageCount`). |
| `NetCrypto.Samples.CapableKeyStore` | `ICapableKeyStore` — the custody-boundary contract: capability discovery, namespace scoping, immutable `KeyInstanceId`s, idempotent mutations with durable receipts, algorithm/encoding-bearing signing, one-way import via `TransferableKeyMaterial` (both halves: the caller's transfer and the store's `Consume`/`Discard` acceptance path), BBS by reference, alias-to-instance discovery (`GetInfoAsync(alias)` and `ListKeysAsync`), recoverable digest signing through `KeySignDigestRequest`, `CreateSignerAsync(alias, instanceId, algorithm)` returning an instance-bound `KeyInstanceSigner`, and the portable `KeyStoreException` taxonomy. |
| `NetCrypto.Samples.DependencyInjection` | `AddNetCrypto()` wiring all default providers into `Microsoft.Extensions.DependencyInjection`, with application code depending only on interfaces; resolving and replacing the random-byte source `IRandomSource`, and why a replacement never reaches key generation; and why no `ICapableKeyStore` is registered. |

## Start here — suggested reading order

1. **Keys** — every other sample starts by generating a key.
2. **Signing** — the core Sign/Verify provider.
3. **Signers** — the signing abstraction the rest of the stack uses.
4. **Hashing** — digests used by signing and EVM samples.
5. **KeyAgreement** — ECDH + HKDF.
6. **Encryption** — AEAD ciphers and key wrap.
7. **Jwk** — moving keys across the JOSE wire format.
8. **EvmSigning** — recoverable secp256k1 / Ethereum.
9. **Bbs** — selective-disclosure BBS signatures.
10. **CapableKeyStore** — what a production custody backend must promise, and how a caller
    discovers it before first use. Read **Signers** first; this is its production-grade sibling.
11. **DependencyInjection** — putting it all together in a DI container.

## A note on the BBS sample

BBS is the only NetCrypto primitive backed by a native library (zkryptium-ffi),
so `NetCrypto.Samples.Bbs` has **two supported modes**:

- **Native library present** — runs the full sign → derive proof → verify flow. With
  `--interop-output <file>` it additionally writes the public artifacts of section 9 (the empty
  shapes; no private key) as JSON; only the development cross-check in `tools/bbs-cross-check` uses
  that switch. Run with no arguments, as CI does, it writes nothing.
- **Native library absent** — `IBbsCryptoProvider.IsAvailable` reports `false`,
  the sample demonstrates the `BbsUnavailableException` an unguarded call
  produces, and still **exits 0**: BBS-absent is a supported configuration,
  not an error.
