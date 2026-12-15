# Changelog

All notable changes to **NetCrypto** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.0.0] - 2026-12-15

### Added

- Blind BBS draft-05 holder binding with opaque in-process holder and issuance handles,
  issuer signing by key-store reference, and selective disclosure of issuer messages.
  The built-in store checks issuer key identity before signing. (#35)
- BBS Per Verifier Linkability draft-05 pseudonyms, with optional anonymous holder binding,
  opaque holder state, and issuer signing by key-store reference. Issuance reports invalid
  issuer keys and entropy separately. Older native libraries retain their supported BBS
  operations when pseudonym exports are absent. (#36)
- **Durable holder state** for Blind BBS holder binding and BBS pseudonyms. `BbsHolderStateCustody`
  (behind `IBbsHolderBindingCustody` and `IBbsPseudonymCustody`) creates, reopens and deletes
  holder-binding secrets, nym secrets and each issuance's commitment state. It works through
  `IBbsHolderStateStore`, a three-member persistence interface the application or an external key
  store implements, and references (`BbsHolderBindingSecretReference`,
  `BbsHolderBindingIssuanceReference`, `BbsPseudonymSecretReference`, `BbsPseudonymIssuanceReference`)
  that the caller keeps as strings. Reopened handles (`IBbsStoredHolderBindingCommitment`,
  `IBbsStoredPseudonymCommitment`) work with the existing provider methods. A credential issued in
  one process can be verified and presented in another. A pseudonym credential is finalized again
  from the reopened commitment and keeps its pseudonym. Opening an issuance with secrets other than
  the ones it was created under throws `KeyNotFoundException`. Records are a versioned format checked
  on every read; one that fails a check is `KeyStoreException(Unavailable)`. They hold secrets in
  plaintext, so the store must protect them at rest; the BBS sample includes an AES-256-GCM sealing
  store. `InMemoryBbsHolderStateStore` is a reference store for tests. `AddNetCrypto()` registers both
  custody interfaces over an application-registered store and registers no store itself. (#141)
- **`ICapableKeyStore.SignDigestAsync(KeySignDigestRequest)`** and
  **`KeyStoreOperation.SignDigest`**: the request-based replacement for the alias-only
  `IKeyStore.SignDigestAsync`, which this release removes. `KeySignDigestRequest(Alias, InstanceId, Digest32)` names the key
  instance, so a stale instance is `KeyNotFoundException` instead of a signature under whatever
  key the alias now holds. The digest is signed as-is and must be exactly 32 bytes; the result is
  a 64-byte low-S `R‖S` and the raw recovery id. The store checks the result (shape, low-S, and
  recovery to the instance's public key) before returning it, and reports a failure as
  `KeyStoreException(Unavailable)`. A key that is not secp256k1 is
  `KeyStoreException(Unsupported)`. The contract is a valid signature, not the same bytes for a
  repeated digest: a backend may choose a random nonce on every call. `CapableInMemoryKeyStore`
  signs with `Secp256k1Recoverable.Sign` (RFC 6979, so deterministically) and advertises
  `KeyStoreCapability(Secp256k1, SignDigest, null, 32)`. `KeyStoreCapability` refuses a
  `SignDigest` capability no store can honor, with an `ArgumentException`: one for a key type
  other than secp256k1 names `KeyType`, and one whose `MaxInputBytes` is not 32 names
  `MaxInputBytes`. A `with` expression that sets `Operation`, `KeyType` or `MaxInputBytes` is
  checked the same way, naming the property it sets. (#117)
- **`ICapableKeyStore.CreateSignerAsync(alias, instanceId, algorithm)`** and
  **`KeyInstanceSigner`**, the request-based replacement for the alias-only
  `IKeyStore.CreateSignerAsync` and `KeyStoreSigner`, which this release removes. The signer is bound to
  one key instance and one `Sign` algorithm. After the alias is deleted and re-created it fails
  with `KeyNotFoundException` instead of signing with the new key. It verifies every signature the
  store returns against its own snapshot of the public key, through a private
  `DefaultCryptoProvider` on `SignAsync` and by recovery on `SignDigestAsync`, and throws
  `CryptographicException` for one that does not match. It checks a signature's length before
  copying it: the length the algorithm fixes or, for a DER algorithm, an upper bound (72, 104
  and 141 bytes). It returns whatever valid signature the store produced, so it is deterministic
  exactly when the store is. Its constructor,
  `(ICapableKeyStore store, StoredKeyInfo info, KeyStoreCapability capability)`, is public so a
  third-party store can return it; the signer refuses data over the capability's `MaxInputBytes`
  before copying it or calling the store. An EC public key in the info may be compressed or
  uncompressed SEC1, and must be a point on the curve; the signer keeps the form it is given.
  Its `MultibasePublicKey` encodes those bytes as given, as `StoredKeyInfo.MultibasePublicKey`
  does for the same info, so for an uncompressed key it is not the compressed-key multikey the
  multicodec table defines, and not an interoperable Multikey or did:key value.
  What the store throws is classified by origin: `KeyNotFoundException` and `KeyStoreException`
  pass through as the same instance, `OperationCanceledException` only when the caller's token is
  cancelled, and `ObjectDisposedException` only from a `CapableInMemoryKeyStore` that is
  disposed or whose backend is. Anything else, an `ArgumentException` of any subtype included, is
  `KeyStoreException(Unavailable)` with the store's exception as `InnerException` and no retry
  hint. (#117)
- **`ICapableKeyStore.ListKeysAsync()`**, the request-based replacement for the alias-only
  `IKeyStore.ListAsync`, which this release removes: every key in the namespace with its alias, key type, public key and a
  `KeyInstanceId` (never `default`). It is how a caller discovers the instance an alias holds.
  `CapableInMemoryKeyStore` orders the keys by alias, ordinal. (#117)

### Changed

- **Breaking change.** The alias-only key-store layer is removed. `IKeyStore`, `InMemoryKeyStore`
  and `KeyStoreSigner` are gone, and so are the eight alias-only members of
  `CapableInMemoryKeyStore`. `ICapableKeyStore` no longer extends `IKeyStore`; it is NetCrypto's
  only key-store interface and `CapableInMemoryKeyStore` its only store. Every operation that uses
  a key now names the key instance, so after a delete and recreate under the same alias a stale
  sign, digest-sign, agreement, BBS or signer call fails with `KeyNotFoundException` instead of
  using the new key, a stale delete deletes nothing, and a stale instance-checked
  `GetInfoAsync(alias, id)` returns `null`. (#118, supersedes #115)
  - `GetInfoAsync(string alias, CancellationToken)` moved onto `ICapableKeyStore`. It returns the
    info of whatever instance the alias holds, always with that instance's id, or `null`. It is how
    a caller first learns the `KeyInstanceId` every other request names; `ListKeysAsync()` and the
    `Info.InstanceId` of a generate or import result are the others.
  - **Source that recompiles can change behavior:** through `ICapableKeyStore`,
    `store.GetInfoAsync(alias, default)` now binds to the alias-only overload and returns whatever
    the alias holds. In 1.x that interface declared only the instance-checked overload, so the same
    call bound to it and threw `ArgumentException` naming `instanceId`. (Through
    `CapableInMemoryKeyStore`, which declared both, it already bound to the alias-only one.) Write
    `GetInfoAsync(alias)` for discovery, and `GetInfoAsync(alias, instanceId: id)` when you rely on
    the identity check.
  - `KeyMutationResult.InstanceId`, `KeyGeneratedOutcome.InstanceId` and
    `KeyImportedOutcome.InstanceId` are removed: each duplicated `Info.InstanceId`, and nothing
    checked that the two agreed. Read `Info.InstanceId`. `KeyMutationResult`'s constructor is now
    `(Info, Replayed)`, and the two outcome constructors drop their `instanceId` parameter. The
    receipt constructors refuse a `default` operation id, and `KeyDeletionOutcome`'s a `default`
    instance id; the result and the generate and import receipts refuse an `Info` whose
    `InstanceId` is `default` (possible only for an info built without its initializer, for example
    by a serializer that ignores `required` members). Each is an `ArgumentException` naming the
    parameter; a third-party store that built a result or receipt from an unchecked id now gets it.
  - **Wire format:** with System.Text.Json's defaults, `KeyMutationResult`, `KeyGeneratedOutcome`
    and `KeyImportedOutcome` no longer write a top-level `"InstanceId"`; the id is written once, as
    `"Info"."InstanceId"`. A 1.x reader of a 2.0 payload does not fail: it silently gets
    `default(KeyInstanceId)` for the top-level property, so update readers to `Info.InstanceId`
    before mixing versions. `KeyDeletionOutcome`'s shape is unchanged.
  - The receipt family is now closed, as `KeyMutationOutcome`'s remarks always said: no type in
    another assembly can be a receipt, except in a friend assembly named in NetCrypto's
    `InternalsVisibleTo` (today only the test assembly, `NetCrypto.Tests`; the grant is keyed on
    the assembly name alone, because NetCrypto is not strong-named). Before, any assembly could
    derive one through the record's protected copy constructor and build a receipt whose `Kind` was
    `Generate` without being a `KeyGeneratedOutcome`. A concrete record deriving from
    `KeyMutationOutcome` elsewhere no longer compiles (CS0534); an abstract one still does, but
    nothing can complete it. The three receipts still copy with `with` and compare as before; their
    JSON shape is described above.
  - `StoredKeyInfo.InstanceId` is now a `required`, non-nullable `KeyInstanceId`, and its `init`
    accessor refuses `default` with `ArgumentException` naming `InstanceId`. Drop `!`, `.Value` and
    `null` checks on it, and set it in any `StoredKeyInfo` initializer.
  - An `ICapableKeyStore` implementation adds the three members #117 introduced (below). Its
    `GetInfoAsync(alias)`, which it implemented for `IKeyStore`, now implements
    `ICapableKeyStore`'s (an explicit `IKeyStore.GetInfoAsync` implementation becomes a public or
    explicit `ICapableKeyStore` one), and its other alias-only members belong to no interface any
    more and can be deleted.
  - `AddNetCrypto()` still registers no key store: resolve your own `ICapableKeyStore`.
    `CapableInMemoryKeyStore` is for tests and development.

  Migration, one row per removed member. `id` is the key's `KeyInstanceId`; `opId` a fresh
  `KeyOperationId`, which makes a mutation safely retryable.

  | Removed | Replacement |
  |---|---|
  | `new InMemoryKeyStore(generator, provider)` | `new CapableInMemoryKeyStore(generator, provider)` (optionally with an `IBbsCryptoProvider`). It accepts fewer aliases: besides null and empty, it refuses control characters, unpaired surrogates and more than 512 UTF-8 bytes, as `ArgumentException` naming `alias` or, inside a request, `request`. |
  | `IKeyStore` (implementing it) | `ICapableKeyStore`: the contract in the README's "Implementing a capable key store" |
  | `GenerateAsync(alias, keyType)` → `StoredKeyInfo` | `GenerateAsync(new KeyGenerateRequest(opId, alias, keyType))` → `KeyMutationResult` (`.Info`, whose `.InstanceId` is the new key's id, and `.Replayed`) |
  | `ImportAsync(alias, keyPair)` | `using var material = TransferableKeyMaterial.FromKeyPair(keyPair);` then `await store.ImportAsync(new KeyImportRequest(opId, alias, material));`. Keep the `using`: the material is the only handle to its copy of the secret and has no finalizer, so one the store never accepts (a duplicate alias, a call cancelled before acceptance) is wiped only by `Dispose`. The store keeps its own copy, so `keyPair` stays yours to dispose too. `FromKeyPair` refuses a public key that does not have the canonical length for its type (for the EC types, that of compressed SEC1; `KeyTypeExtensions.NormalizeToCompressed` converts an uncompressed key), and the store refuses any pair whose public key is not the one it derives from the private key, which covers every other non-canonical encoding. The removed member stored the pair as given. |
  | `GetInfoAsync(alias)` | `GetInfoAsync(alias)`, now declared on `ICapableKeyStore` (with `InMemoryKeyStore`'s callers getting the alias rules above). Through the interface, `GetInfoAsync(alias, default)` now binds here and returns the current key; in 1.x it bound to the instance-checked overload and threw `ArgumentException(instanceId)`. Use `GetInfoAsync(alias, instanceId: id)` to confirm the alias still holds `id`. |
  | `SignAsync(alias, data)` | `SignAsync(new KeySignRequest(alias, id, algorithm, data))`, where the algorithm that gives the removed member's encoding is `KeyStoreAlgorithms.Ed25519` (`ed25519`) for Ed25519, `Es256Der` (`es256-der`) for P-256, `Es384Der` (`es384-der`) for P-384, `Es512Der` (`es512-der`) for P-521, `Es256K` (`es256k`) for secp256k1, `Bls12381G1Basic` / `Bls12381G2Basic` (`bls12381g1-basic` / `bls12381g2-basic`) for BLS12-381 G1 / G2. The `-p1363` ids give JOSE's fixed-width ECDSA instead. |
  | `CreateSignerAsync(alias)` → `KeyStoreSigner` | `CreateSignerAsync(alias, id, algorithm)` → `KeyInstanceSigner`, with the algorithm as for `SignAsync`; a secp256k1 signer is still an `IRecoverableDigestSigner` |
  | `new KeyStoreSigner(store, alias, keyType, publicKey)` | `CreateSignerAsync(alias, id, algorithm)`, or, inside a third-party store, `new KeyInstanceSigner(store, info, capability)` with the `Sign` capability it advertises |
  | `DeriveSharedSecretAsync(alias, peerPublicKey)` | `DeriveSharedSecretAsync(new KeyAgreementRequest(alias, id, algorithm, peerPublicKey))` with `EcdhX25519`, `EcdhP256`, `EcdhP384` or `EcdhP521`. A key that cannot do ECDH is `KeyStoreException(Unsupported)` (was `ArgumentException`); a malformed peer key is `ArgumentException` naming `request` (was `peerPublicKey`). |
  | `SignDigestAsync(alias, digest32)` | `SignDigestAsync(new KeySignDigestRequest(alias, id, digest32))`. A key that is not secp256k1 is `KeyStoreException(Unsupported)` (was `NotSupportedException`); a digest that is not 32 bytes is `ArgumentException` naming `request` (was `digest32`). |
  | `ListAsync()` → aliases | `ListKeysAsync()` → `StoredKeyInfo`s, each with its alias and instance id |
  | `KeyMutationResult.InstanceId` | `KeyMutationResult.Info.InstanceId` |
  | `new KeyMutationResult(info, instanceId, replayed)` | `new KeyMutationResult(info, replayed)` |
  | `KeyGeneratedOutcome.InstanceId`, `KeyImportedOutcome.InstanceId` | `.Info.InstanceId` |
  | `new KeyGeneratedOutcome(opId, at, info, instanceId)`, `new KeyImportedOutcome(opId, at, info, instanceId)` | the same without `instanceId` |
  | `DeleteAsync(alias)` → `bool` | `DeleteAsync(new KeyDeleteRequest(opId, alias, id))` → `KeyDeleteResult.Deleted`; it deletes only the instance named, so it cannot destroy a key that replaced the one you meant |

  Errors on the replacements follow `ICapableKeyStore`'s taxonomy: a backend or stored-key
  failure is `KeyStoreException`, and an argument fault names the request. A request-based
  mutation checks its token after its replay lookup, so cleanup code that passes an
  already-cancelled token, such as `DeleteAsync(request, HttpContext.RequestAborted)` in a
  `finally` block, deletes nothing unless it replays a recorded delete: pass
  `CancellationToken.None` where the cleanup must run.
- **Breaking change.** Members that used to ignore their cancellation token now throw
  `OperationCanceledException` for a token that is already cancelled, instead of completing:
  - the signing, BBS, agreement and both `GetInfoAsync` members of `CapableInMemoryKeyStore`;
  - `KeyPairSigner`'s signing methods.

  This follows from honoring the documented token (see Fixed). A replay of a request-based
  mutation is still answered. (#48)
- **Breaking change.** BBS `DeriveProof` now requires strictly ascending
  `revealedIndices` and throws `ArgumentException` naming that parameter for
  descending or repeated indices. Earlier versions accepted descending indices
  and derived a proof for the sorted set.
  Sort the disclosure indices before derivation, keep the original signed-message
  order, and supply each revealed message next to its matching index to
  `VerifyProof`. (#49)
- **Breaking change.** `CapableInMemoryKeyStore.GenerateAsync(KeyGenerateRequest)` and
  `ImportAsync(KeyImportRequest)` no longer keep the key pair the `IKeyGenerator` returns. As soon
  as the generator returns a pair, the store checks its key type and both lengths against the
  requested algorithm, copies it into one that only the store references, and validates and
  stores the copy. A pair of another type or shape is refused as `KeyStoreException(Unavailable)`
  without a copy. It disposes the generator's instance before the call returns,
  whether or not the call succeeds. A custom generator must not use, or return again, a pair it has returned. A pair returned again after the store disposed it is refused as
  `KeyStoreException(Unavailable)`, whose inner exception is the `ObjectDisposedException`. Earlier versions stored the generator's own instance. A generator
  that kept it could dispose it and leave the store holding a wiped key. It could also return it
  again, making two aliases share one key and letting a later refused call wipe the stored key.
  (#39)
- **Breaking change.** `CapableInMemoryKeyStore` reports an unusable stored private key as
  `KeyStoreException(Unavailable)` during request-based signing, BBS signing, and key
  agreement. This replaces `ArgumentException` naming `request` when the store rejects
  the key's length or a provider, including the default cryptographic provider, reports
  an argument fault naming `privateKey`. 1.9.1 documented the `ArgumentException` for a
  wrong-length key in `SignBbsAsync`; code that catches it for this case must catch
  `KeyStoreException` instead. Provider argument faults naming signing `data`
  receive the same treatment. A provider-thrown `KeyStoreException` is wrapped in a new
  `Unavailable` exception whose `RetryAfter` is null. The original exception is retained
  for diagnosis. An unusable stored key requires repair or replacement. (#46, #104)
- **Breaking change.** `CapableInMemoryKeyStore.GenerateAsync(KeyGenerateRequest)`,
  `ImportAsync(KeyImportRequest)` and `DeleteAsync(KeyDeleteRequest)` report an exception from the
  injected `TimeProvider` as `KeyStoreException(Unavailable)`, with the clock's exception as
  `InnerException` and a null `RetryAfter`. Earlier versions let it escape unchanged. Code that
  catches the clock's own exception type must catch `KeyStoreException` instead. Two exceptions
  still pass through, checked by exception filters: `OperationCanceledException` when the
  caller's token is cancelled, and `ObjectDisposedException` when the store or its backend is
  disposed. Each mutation now reads the clock before it changes anything, and checks the
  caller's token again once the clock returns, so a token cancelled while a clock runs and returns
  gives `OperationCanceledException` and no change, if the store and backend are still live. If
  the clock also disposed either one, the call reports `ObjectDisposedException`. A clock that throws without disposing anything
  leaves the mutation with no effect and no receipt, and a retry under the same operation id is a
  fresh attempt:
  - import leaves the material unread, so the caller can retry with it. Before, the material was
    spent on a call that stored nothing.
  - delete leaves the key stored. Before, it deleted and wiped the key, wrote no receipt, and a
    retry under the same operation id reported `Deleted: false` for a delete that had happened.
  - generate does not run the generator. (#114)
- **Breaking change.** `Thread.Interrupt` no longer skips a secret wipe. A thread interrupted
  while it waits for the object's lock in `KeyPair.Dispose`, `TransferableKeyMaterial.Dispose` or
  `Discard`, the cleanup at the end of `TransferableKeyMaterial.Consume`, or
  `InMemoryKeyStoreBackend.Dispose` keeps waiting. Once it has the lock, the call does what it
  would have done without the interrupt, and the interrupt stays pending on the thread, as if it
  had arrived just after the call returned. Earlier versions threw
  `ThreadInterruptedException` from the wait and skipped the wipe:
  - a `KeyPair` stayed readable;
  - transferable material stayed readable and unconsumed. After an interrupted `Consume` cleanup,
    a retry was refused as a read already in progress, and `Dispose` left the wipe to a cleanup
    that never ran. `Consume` also threw the interrupt in place of the reader's result;
  - a `CapableInMemoryKeyStore` disposing the backend it owns had already marked itself
    disposed, so none of its keys were ever wiped;
  - `CapableInMemoryKeyStore.DeleteAsync(KeyDeleteRequest)` of a pair whose lock another thread
    held removed the key without wiping it and wrote no receipt, and a retry reported
    `Deleted: false`. Only a pair stored by the alias-only generate or import, which this release
    removes, could be held that way.

  The store's delete and dispose paths and `KeyPairSigner.Dispose` wipe through `KeyPair.Dispose`,
  so an interrupt cannot skip their wipe either. An interrupt no longer frees a thread from these waits: a thread disposing a pair while another
  thread holds the pair's lock and does not return (a `WithPrivateKey` callback, or a store's
  call into its crypto provider), or disposing a backend while another thread holds its lock and
  does not release it, now waits for it. That includes a store's generate or import retiring a
  pair its key generator returned and still holds. (#122)
- **Breaking change** for `ICapableKeyStore` implementers: the interface gains
  `SignDigestAsync(KeySignDigestRequest)`, `CreateSignerAsync(alias, instanceId, algorithm)` and
  `ListKeysAsync()`, three members with no default implementation, so an implementation written
  against 1.x no longer compiles until it adds them. `CapableInMemoryKeyStore` advertises one
  more capability, so its `Revision` value changes. (#117)
- **Breaking change.** `IRecoverableDigestSigner.SignDigestAsync` no longer promises RFC 6979
  determinism, that is, identical bytes when the same digest is signed again. It promises a
  valid signature: a 64-byte low-S `R‖S` and a raw recovery id 0–3 that recover to `PublicKey`
  over the digest. `KeyInstanceSigner` and `KeyPairSigner` check that recovery before returning (for `KeyPairSigner` see the next entry). An implementation backed
  by an HSM or KMS may choose a random nonce on every call. The library's own implementations keep their determinism:
  `KeyPairSigner` is deterministic, and `KeyInstanceSigner` over `CapableInMemoryKeyStore` returns
  that store's deterministic signatures. To validate a
  result, check that it is 64 bytes with a recovery id of 0–3 and `S ≤ n/2` (recovery alone also
  accepts the high-S twin), then recover the public key from it over the digest you asked to have
  signed, in the SEC1 form of the key you expect (compressed when it is 33 bytes), and compare the
  two byte for byte; a recovery that throws means the result is invalid. That cannot tell a retry
  from a second signing of the same digest, since
  both recover to the same key: code that compared signature bytes to recognize or deduplicate an
  operation must use its own application request id instead. (#117)
- **Breaking change.** `KeyPairSigner.SignDigestAsync` checks that its signature recovers to the
  key pair's public half byte for byte, as compressed SEC1 when that half is 33 bytes and as
  uncompressed SEC1 when it is 65, and throws `CryptographicException` when it does not. A public
  half of any other length is refused the same way before anything is signed. That refuses a
  public half that belongs to another key, and also one of the right key in any other encoding
  (hybrid `0x06`/`0x07`, raw `x‖y`, a stray prefix or trailing byte). Before, both got a signature:
  the first one that recovered to another key, the second one whose recovered key did not equal
  the `PublicKey` bytes the signer advertised. (#117)
- **Breaking change.** `KeyPairSigner.SignAsync` and `SignDigestAsync` sign outside the key
  pair's lock using bounded stack snapshots. `KeyPair.Dispose` wipes the pair's backing arrays
  and can return while signing is in flight. An existing signing snapshot can outlive disposal
  and is wiped when signing returns or throws. Recoverable digest signing wipes the private
  snapshot before recovery verification. Custom `ICryptoProvider` implementations can now receive
  overlapping ordinary signing calls for one key pair. The in-memory store still serializes
  provider calls under its backend gate. (#127)
- BBS `DeriveProof` deliberately leaves full signature verification to the holder. Use
  `Verify` with the trusted issuer key on receipt and reverify before presentation if
  credential storage is untrusted. (#52)
- **Breaking change.** `JwkConverter.ExtractPublicKey` requires each EC JWK coordinate to be
  exactly the curve's coordinate width: 32 bytes for P-256 and secp256k1, 48 for P-384 and 66 for
  P-521. RFC 7518 §6.2.1.2–3 says `x` and `y` "MUST be the full size of a coordinate for the curve".
  A shorter coordinate now throws `ArgumentException(jwk)` before the on-curve check. Before, a
  shorter, non-empty coordinate was read as a big-endian value with its leading zero bytes left out:
  accepted when that value was a point on the curve (a trimmed `x` was padded back to full width),
  and otherwise refused by the on-curve check with `CryptographicException`. A JWK from an encoder
  that drops a coordinate's leading zero bytes is now refused; re-encode it with full-width
  coordinates. That encoder affects about 1 key in 128 on P-256, P-384 and secp256k1, and about 3
  P-521 keys in 4, whose coordinates often start with `0x00`. `ToPublicJwk`, `ToPrivateJwk` and the
  `KeyPair` methods already write full-width `x` and `y`, including a coordinate whose first byte is
  `0x00`, so their JWKs round-trip unchanged. (#83)
- **Breaking change.** `DefaultCryptoProvider.Verify` returns `false`, through both overloads, for
  a secp256k1 public key in SEC1 hybrid encoding (`0x06`/`0x07` ‖ X ‖ Y). Before, NBitcoin's parser
  accepted a hybrid key whose prefix parity matched Y, and a signature verified under it as under
  the compressed or uncompressed form of the same point. `Verify` now applies the grammar that
  `ToUncompressed` and `IsValidEcPoint` apply (#138): 33 bytes with `0x02`/`0x03`, or 65 bytes with
  `0x04`. A key outside it is one `Verify` cannot decode, which already returned `false`. The old
  `true` was not a forgery, since it needed a signature valid for that point, but it gave one key a
  second byte string, so code that compares public-key bytes (a deny list, a cache key) could treat
  it as another key. A caller that receives hybrid keys converts them itself: check that the prefix
  parity matches Y, then replace the prefix with `0x04`. The same change closes a race; see
  Security. (#83)
- **Breaking change.** NIST-curve ECDSA verification accepts only strict DER (owner decision D3).
  `Verify` for P-256, P-384 and P-521 with `EcdsaSignatureFormat.Der`, and the four-argument
  `Verify`, whose format is DER, accept a signature only if it is the DER encoding of
  `SEQUENCE { INTEGER r, INTEGER s }` with `r` and `s` positive, byte for byte: one accepted
  spelling per `(r, s)`. Any other spelling returns `false`, never an exception: an `INTEGER` whose
  `0x00` sign byte was removed (which makes it negative), an extra leading `0x00`, a negative or
  zero value, a length in long form where the short form applies or in more octets than needed
  (P-521's `0x81` form for 128 content bytes or more is still required), a third `INTEGER` or a
  single one, and any byte after the `SEQUENCE`. The check runs in NetCrypto after the public key
  is imported and before the platform verifier, so a malformed public key is still
  `ArgumentException(publicKey)` and the answer no longer depends on the operating system. Before,
  macOS accepted `r` or `s` with its sign byte removed; Linux and Windows were not checked. Every
  other spelling above was already refused on macOS. That `true` was not a forgery either: it
  needed a valid signature, and gave it a second accepted byte string. The IEEE P1363 path is
  unchanged, and signatures from `DefaultCryptoProvider.Sign` with `Der` are canonical and still
  verify. `(R, n − S)` is still accepted, so signature bytes are still not a unique identifier.
  `KeyInstanceSigner` and `CapableInMemoryKeyStore` verify the DER signature a store or injected
  provider returns through a private `DefaultCryptoProvider`, so a non-canonical one is now refused:
  `KeyInstanceSigner.SignAsync` throws `CryptographicException`, and `CapableInMemoryKeyStore.SignAsync`
  (and a signer it creates) throws `KeyStoreException` with `KeyStoreError.Unavailable`. (#83)
- The repository moved from `github.com/moisesja/crypto-dotnet` to
  [`github.com/OpaqAI/crypto-dotnet`](https://github.com/OpaqAI/crypto-dotnet), sponsored by
  OpaqAI. The package's `RepositoryUrl` and `PackageProjectUrl` now point to the new location, so
  its SourceLink and nuget.org project links do too, starting with this release; earlier versions
  keep their old links. Changelog links were updated. Old repository, pull request, compare and
  release URLs redirect, but old issue links may return 404 for signed-out visitors. Releases
  publish through an OpaqAI-owned nuget.org Trusted Publishing policy for `OpaqAI/crypto-dotnet`.
  Vulnerabilities are now reported through GitHub private vulnerability reporting (see
  `SECURITY.md`). Nothing else changes: the package ID, namespaces, public API and Apache-2.0
  license are unchanged, and copyright stays with the project's authors.

### Security

- BBS `Verify` and `DeriveProof` reject a signature whose scalar `e` is zero. `Verify` returns
  `false` and `DeriveProof` throws `CryptographicException`. zkryptium 0.9.0 accepted such a
  signature when the issuer made it to satisfy the verification equation. (#52)
- NIST point compression could turn an invalid P-256, P-384 or P-521 encoding into a
  different public key. `NormalizeToCompressed` now checks the complete affine point before
  compression and reports invalid uncompressed input as `ArgumentException(publicKey)`.
  `ToUncompressed` validates the same NIST point bytes it returns. (#129)
- The release workflow checks main ancestry and CI for the exact tagged commit before native
  builds. The publish job uses `nuget-release` and pushes to NuGet before creating the GitHub
  release. The NuGet policy must require that environment. (#66)
- The alias-only `CapableInMemoryKeyStore.GenerateAsync(alias, keyType)` and
  `InMemoryKeyStore.GenerateAsync`, which could leave a generated private key unwiped in memory
  when they failed after generating it, are removed (see Changed). The request-based generate runs
  the generator under the backend lock, after its disposal, duplicate-alias and token checks, and
  wipes the store's copy on every path that does not store it. (#48, #118)
- NetCrypto now depends directly on `Microsoft.Bcl.Cryptography` 10.0.16, so the package
  requires `>= 10.0.16`. Advisory [GHSA-jhxf-6qff-p2jg](https://github.com/advisories/GHSA-jhxf-6qff-p2jg)
  (CVE-2026-128145, high, denial of service) covers 10.0.0 through 10.0.15 and 11.0.0.
  `Microsoft.IdentityModel.Tokens` 8.19.1 asks only for `>= 10.0.2`, as does 8.25.0, the latest
  release. NuGet therefore resolved 10.0.2 for NetCrypto and for its consumers, and NuGet
  audit failed the warnings-as-errors build.
  The floor clears the audit but changes no code that runs. Neither NetCrypto nor
  `Microsoft.IdentityModel.Tokens` references that assembly on `net10.0`, and its `net10.0`
  method bodies are identical in 10.0.2 and 10.0.16. Framework-dependent applications need
  a patched runtime on the host (10.0.16 or later in .NET 10, 11.0.1 or later in .NET 11).
  For self-contained applications, update any `RuntimeFrameworkVersion` pin, republish with
  the patched runtime for the target platform, and redeploy. For a standard self-contained
  publish, verify the `Microsoft.NETCore.App` version under `runtimeOptions.includedFrameworks`
  in the application's published `.runtimeconfig.json`. (#119)
- CI audits the native zkryptium lockfile on pushes, pull requests and a weekly
  schedule. Releases require the same Rust dependency audit and promote NuGet
  audit warnings to errors during packaging. (#53)
- The native lockfile moves `serde`, `serde_core` and `serde_derive` from 1.0.229, which
  crates.io yanked, to 1.0.230, so that audit passes with warnings denied. No other
  locked crate changes. (#108)
- secp256k1 key generation, restoration and ordinary signing now dispose the temporary
  backend key on exit, clearing the scalar it owns. Recoverable signing already uses this
  cleanup. With the pinned NBitcoin.Secp256k1 4.0.0, every successful ordinary or recoverable
  signing operation leaves two complete copies of the private key in uncleared backend-owned
  managed hash buffers. The external review also observed this in 4.0.1 and 4.0.5.
  Backend buffer cleanup is tracked in [#107](https://github.com/OpaqAI/crypto-dotnet/issues/107). (#38, #101)
- `CapableInMemoryKeyStore.GenerateAsync(KeyGenerateRequest)` and `ImportAsync(KeyImportRequest)`
  no longer leave a key pair unwiped when they do not store it. They left the generated or
  derived pair unwiped when an injected `TimeProvider` threw before the commit. When the
  generator or the `TimeProvider` disposed the store or its backend during the call and returned,
  the call still committed the key and reported success. With the backend disposed, the key went into a backend whose
  `Dispose` had already run, and nothing ever wiped it. They now throw `ObjectDisposedException`
  and commit nothing. An import refused because the generator disposed the store has already
  consumed its material. One refused because the clock disposed it has not, because the clock is
  now read before acceptance (#114). (#39)
- `JwkConverter.ExtractPublicKey` no longer repeats an unsupported `kty` or `crv` in its exception
  messages. An unsupported key type or curve was reported with the JWK's own text, so the message
  was as long as the sender's string and carried its CR, LF, NUL and ESC into any log or console
  that printed it. A JWK usually comes from another party: a JWE `epk`, a DID document, a JWKS. The
  three messages now name the supported values, for example
  `Unsupported EC curve; expected one of P-256, P-384, P-521, secp256k1.`, and the exception is
  still `ArgumentException` naming `jwk`. `kty` and `crv` are read once each, so a later message
  that names the curve, such as a coordinate-width refusal, names the supported curve the JWK
  matched even if another thread rewrites the JWK during the call. `Hkdf.Extract`, `Expand` and
  `DeriveKey` no longer repeat an unsupported `HashAlgorithmName` either; their message names the
  accepted names, `SHA256`, `SHA384` and `SHA512`. NFR-3 now states the
  rule: a message never repeats caller-supplied text the method has not matched or validated.
  (#139)
- secp256k1 `DefaultCryptoProvider.Verify` could return `true` for a public key the caller's array
  never held. It parsed the caller's array with NBitcoin, which can read the prefix byte more than
  once, so with the array holding `0x03 ‖ X` (the odd-Y point) while another thread wrote `0x06` or
  `0x07` to byte 0, a signature by the even-Y point with the same X could verify. `Verify` now checks
  and parses one private copy of the key through the gate `ToUncompressed` uses (#138), which
  refuses hybrid prefixes. Only a caller whose array changes during the call was affected. (#83)

### Internal

- Cover consumer registration precedence for every `AddNetCrypto()` provider interface (#40).
- Pin published BBS draft-10 SHA-256 signatures and proofs through the public API. Coverage
  includes the Appendix D.2 empty-header cases and six published verification failures. (#44, #103)

### Fixed

- The BBS native library checks the available message framing before reserving
  storage and rejects undersized proofs before decoding them. (#42)

- JWK conversion rejects wrong-length OKP public keys with
  `ArgumentException(publicKey)` and wrong-length private keys of any supported
  type with `ArgumentException(privateKey)`. Previously it serialized those bytes.
  Extraction rejects wrong-length Ed25519 and X25519 `x` coordinates, including
  an empty string, with `ArgumentException(jwk)`. Previously it returned the
  decoded bytes at any length. For these two key types, `IsValidEcPoint` used to
  return `true` for null or wrong-length inputs. It now throws
  `ArgumentNullException(rawKey)` for null and returns `false` for the wrong
  length. (#59)

- `ArgumentException`s for unsupported input now name the parameter that carries it, as NFR-3
  requires. Before, `ParamName` was `null`. The exception type and message text are unchanged,
  except that the runtime now appends the parameter to `Message`, as in `(Parameter 'keyType')`,
  and that `JwkConverter.ExtractPublicKey`'s three messages for an unsupported `kty` or `crv` now
  name the supported values instead (#139, see Security).
  (#113)
  - `DefaultCryptoProvider.Sign` and `Verify`, all four overloads, name `keyType` for X25519 or a
    key type outside the enum. So does `KeyPairSigner.SignAsync` over `DefaultCryptoProvider`, for
    such a key pair: `keyType` is the key pair's key type, not a parameter of `SignAsync`. The
    `Sign` and `Verify` overloads that take a format check it first, and name `format` when it is
    undefined. `DeriveSharedSecret` already named `keyType`.
  - `DefaultKeyGenerator.Generate` and `FromPrivateKey` name `keyType` for a value outside the enum.
  - `JwkConverter.ExtractPublicKey` names `jwk` for an unsupported `kty` or `crv`. Its message for
    them no longer repeats the JWK's text; see Security (#139).
  - `JwkConverter.ToPublicJwk(KeyType, byte[])` names `keyType` for a value outside the enum.
    `ToPublicJwk(KeyPair)`, `ToPrivateJwk(KeyPair)`, `KeyPair.ToPublicJwk()` and
    `KeyPair.ToPrivateJwk()` name `keyType` too, the pair's: like
    `TransferableKeyMaterial.FromKeyPair`, they name the component at fault, not the containing
    pair. These five name `publicKey` for a compressed secp256k1 point that is not on the curve,
    the name their wrong-length check already used. Their XML docs now list these exceptions.
  - `KeyTypeExtensions.FromMulticodec` names `codec` for an unknown code. `NormalizeToCompressed`
    names `publicKey` for an uncompressed secp256k1 point that is not on the curve.

  The capable store and `KeyInstanceSigner` never pass these key types to the provider: they
  refuse them first under their own contracts, as before. One store seam can see the change. On
  `DeriveSharedSecretAsync`, `CapableInMemoryKeyStore` already reports a provider
  `ArgumentException` naming `publicKey` as the caller's `ArgumentException(request)`. An injected
  provider whose `DeriveSharedSecret` lets one of the secp256k1 exceptions above escape is now
  reported that way, where its unnamed exception was `KeyStoreException(Unavailable)` before. The
  default provider never reaches them.

- `CapableInMemoryKeyStore.DeleteAsync(KeyDeleteRequest)` removes and records nothing when its
  `TimeProvider` disposes the store or its backend during the call. It reports
  `ObjectDisposedException` when the clock then returns or throws `ObjectDisposedException`, and
  classifies any other exception the clock throws as in the breaking change above. Before, a
  matching key was already removed and wiped when the clock ran, and a clock that returned got a
  result from the disposed store. A disposed backend has still wiped every key it held, as any backend
  disposal does. (#114)

- `CapableInMemoryKeyStore.SignAsync(KeySignRequest)` checks a DER signature from its crypto
  provider against an upper bound (72, 104 and 141 bytes for `es256-der`, `es384-der` and
  `es512-der`) before copying it, and reports a longer one as `KeyStoreException(Unavailable)`.
  Before, it copied a DER result of any size before verifying it. The fixed-length encodings were
  already checked before the copy. (#117)

- BBS operations reject message and disclosure-index lists whose encoding would exceed the
  managed byte array limit. They throw `ArgumentException` naming the public argument at the
  first element that crosses the limit, before the encoded buffer is allocated.
  `VerifyProof` names `revealedMessages` for a null element or an oversized message list.
  It now throws `ArgumentException` naming `revealedIndices` when an otherwise ascending index
  list is too long to encode and there are fewer messages. Previously it read the whole list
  and returned `false`. With equal counts it reports `revealedMessages`, which it reads
  first, and an index out of order at the crossing still returns `false`. (#43, #50)
- `CapableInMemoryKeyStore.SignAsync(KeySignRequest)`, `SignBbsAsync` and
  `DeriveSharedSecretAsync(KeyAgreementRequest)` now honor a token that is already cancelled.
  They throw `OperationCanceledException` before reading the stored key or invoking a provider.
  Earlier versions ignored the token and completed the signing or key agreement. The same fix
  applies to both `GetInfoAsync` overloads. `KeyPairSigner.SignAsync` and `SignDigestAsync` also
  honor an already-cancelled token, after their disposal and argument checks and before signing.
  `CapableInMemoryKeyStore` checks the token again once it holds its backend lock, so a token
  cancelled while a call waited for the lock is also honored. The store's own argument, disposal, capability and
  input-bound checks still run first, so an invalid request still reports its own fault. A
  provider call that has started is not interrupted. Cleanup code that passed an
  already-cancelled token changes too; see the breaking change under Changed. (#48)
- `CapableInMemoryKeyStore` now reports a store disposed while a call waited for its backend
  lock. Before, such a call went ahead once it got the lock, and a signature, a stored key or an
  executed mutation could come back from a store that `Dispose` had already returned on. Every
  path that takes the lock, the request-based mutations included, now checks store disposal and
  then backend disposal first thing under it, ahead of the token. On the mutations this comes
  before the replay lookup, so the refused call answers no replay and leaves no key, receipt or
  consumed import material behind. This applies to calls still waiting for the lock. A call that
  already holds the lock when `Dispose` runs still completes. (#48)

- `KeyTypeExtensions.IsValidEcPoint(Secp256k1, …)` returns `false` for a SEC1 hybrid encoding
  (`0x06`/`0x07` ‖ X ‖ Y). Before, it returned `true` when the prefix parity matched Y, while
  `ToUncompressed`, `FromPublicKey`, `JwkConverter.ToPublicJwk` and the P-256, P-384 and P-521
  arms of the same predicate refused it. The secp256k1 arm now applies `ToUncompressed`'s
  grammar — 33 bytes with `0x02`/`0x03`, or 65 bytes with `0x04` — before parsing.
  `DefaultCryptoProvider.Verify` applies the same grammar since #83; see the breaking change under
  Changed. (#138)

- A prefix byte written to the caller's array during the call could be decoded although it is
  outside the SEC1 grammar. `ToUncompressed` and `JwkConverter.ToPublicJwk` checked a compressed
  key's prefix and then decoded it again, so they could return the negated point: the NIST
  decompressor read any byte other than `0x02` as odd Y, and NBitcoin's parser can read the
  secp256k1 prefix more than once. `NormalizeToCompressed(Secp256k1, …)` checked for `0x04` and
  then parsed the caller's array, so it could convert coordinates stored behind a hybrid prefix,
  or refuse a valid key. The NIST decompressor now refuses a prefix other than `0x02`/`0x03`, and
  the secp256k1 paths check and parse one copy of the key. This affects only a caller whose array
  changes during the call. (#138)

- Methods that dispatch on `KeyType` no longer answer for a value outside the enum from a default
  arm. Each member now has an explicit arm, and a value outside the enum is refused with an
  `ArgumentException`; the methods below name `keyType` unless stated. Every member keeps its
  previous answers. Before, some of these methods treated
  `(KeyType)99`, and would have treated a member appended later such as ML-KEM or ML-DSA, as a valid
  key with no curve to check and a 32-byte private key. (#78)
  - `KeyTypeExtensions.IsValidEcPoint` returned `true` for such a value. It now throws, whatever
    `rawKey` is, `null` included. `IsValidKeyLength` returned `false` and now throws too.
  - `NormalizeToCompressed` returned its input and `EcPointValidator.EnsureOnCurve` did nothing. Both
    now throw. For Ed25519, X25519 and the BLS12-381 types they still return the input and do
    nothing. `ToUncompressed` already threw, and its message for such a value is now
    `Unsupported key type`.
  - `KeyPairSigner.SignAsync` over a `KeyPair` of such a type, with a 32-byte private key, used to
    pass the key to the provider. It now throws the same `ArgumentException(keyType)` before invoking
    the provider, whatever the key length.
  - `KeyGenerateRequest.KeyType` and `KeyBbsPseudonymSignRequest.Profile` refuse a value outside
    their enum when the request is constructed, or when an object initializer or a `with` expression
    sets the property. The exception is
    an `ArgumentException` naming the property. Before, only `CapableInMemoryKeyStore` refused it, on
    arrival, naming `request`, and it still does. System.Text.Json builds both records through their
    constructor, so deserializing such a value now throws that `ArgumentException` from
    `JsonSerializer.Deserialize`, not a `JsonException`. Before, it produced a request.
  - `CapableInMemoryKeyStore` advertises Generate and Import for the eight key types by name instead
    of for every value of the enum. The advertised set is unchanged.
  - `KeyType` is not renumbered, and no `Unspecified = 0` member is reserved. Renumbering would
    change the meaning of every persisted or serialized integer key type. `default(KeyType)` is
    still `Ed25519`.

- `JwkConverter.ExtractPublicKey` checks the length of an EC JWK's `x` and `y` before the on-curve
  check. An empty coordinate, or one longer than the curve's coordinate width, now throws
  `ArgumentException(jwk)`. Before, an empty coordinate was read as the integer zero and reached the
  on-curve check. Next to the other coordinate of a real key it got `CryptographicException` ("not
  on the stated curve", or "identity" when both were empty). On P-256, P-384 and P-521 an empty `x`
  whose `y` is a square root of the curve's `b` was accepted as the point with x = 0. A coordinate
  one byte too long got
  `CryptographicException` ("out of range") when its first byte was not zero, and a zero-extended
  `y` was accepted. `CryptographicException` is still the answer for coordinates of an accepted
  length that are out of range, off the curve or the identity. A shorter, non-empty coordinate is
  refused the same way since #83; see the breaking change under Changed. (#140)

### Documentation

- **Reading a `MultibasePublicKey` back.** The XML docs of `MultibasePublicKey` on `KeyPair`,
  `PublicKeyReference`, `StoredKeyInfo`, `ISigner`, `KeyPairSigner` and `KeyInstanceSigner`, the
  README and the Keys sample now say how. `NetCid.Multikey.TryDecode` (or `Decode`) is the strict
  inverse of NetCrypto's output: it refuses any other base, a non-minimal multicodec varint, a codec
  that is not a public-key type, a wrong length and an EC key that is not compressed, so one key has
  one string. It does not check the point, so follow it with `IKeyGenerator.FromPublicKey`.
  Do not read keys with `NetCid.Multibase.Decode`: it reads the same key from base32 and base36
  (each in any case, mixed case included) and base64url as well as base58btc. An uncompressed EC key held by
  a `KeyPair`, `PublicKeyReference`, `StoredKeyInfo` or `KeyInstanceSigner` is encoded as given, and
  `Multikey.TryDecode` refuses it. Tests pin this NetCid 1.6.0 behavior for every `KeyType`. No API
  or behavior changed. (#83)
- **Comparing keys and signatures.** The README and NFR-3 now say what NetCrypto accepts in one
  encoding only after 2.0.0, and what it still accepts in more than one: bind replay protection to
  the signed message (a nonce, `jti` or digest), never to signature or key bytes, and compare keys
  after decoding them to one canonical form: for an EC key, `KeyTypeExtensions.NormalizeToCompressed`
  and then `IKeyGenerator.FromPublicKey`, which accepts only a valid compressed SEC1 point. (#83)

## [1.9.1] - 2026-12-03

### Security

- Fixed a regression in 1.9.0 where BBS signing could exhaust the process stack if the legacy
  `CapableInMemoryKeyStore.ImportAsync(alias, KeyPair)` had stored an oversized private key.
  `SignBbsAsync` now rejects a stored key of any length other than 32 bytes with
  `ArgumentException` naming `request` before copying it or calling the BBS provider. (#62)
- `CapableInMemoryKeyStore` now gives its injected `ICryptoProvider` a temporary private-key
  copy for signing and key agreement through both the request and legacy overloads. The store
  wipes the copy on success or failure. `InMemoryKeyStore` applies the same protection to
  signing and key agreement, and `KeyPairSigner` applies it to provider-backed signing. (#62)

### Changed

- Provider-backed signing and key agreement through `KeyPairSigner`, `InMemoryKeyStore` and
  `CapableInMemoryKeyStore` now require the raw private-key length for the algorithm:
  48 bytes for P-384, 66 for P-521 and 32 for all other supported key types. This includes
  BBS signing and signers obtained from either store. In 1.9.0 a custom provider could accept
  other lengths through these wrappers, such as a 64-byte Ed25519 seed plus public key.
  Now the wrapper rejects that input before invoking the provider. The `ArgumentException`
  names `request` on supported request-based operations and `privateKey` on supported alias-based
  operations and direct signing with `KeyPairSigner`. Unsupported signing and key agreement
  retain their algorithm-specific diagnostics on malformed pairs. Keys generated by NetCrypto already have the required
  lengths. (#62)

## [1.9.0] - 2026-12-03

### Security

- BLS signature verification now requires compressed encodings for both inputs. A G1 public key
  is 48 bytes and its G2 signature is 96 bytes. A G2 key is 96 bytes and its G1 signature is 48
  bytes. Both verification overloads return `false` for an uncompressed key or signature.
  The verifier decodes private copies of the two inputs. (#61, #62)
- BLS key generation, restoration and signing now wipe the storage used by the backend's
  secret key when the operation finishes, including on failure. G2 key derivation uses that
  scalar directly. (#62)
- When `CapableInMemoryKeyStore` delegates BBS signing, it gives the provider a temporary copy
  of the private key and wipes it on return or exception. The stored key stays isolated from
  provider writes. (#62)
- **BBS: how long one `VerifyProof` call can work is now capped.** Verifying a proof
  costs one generator (a hash-to-curve) and one scalar multiplication per message it covers. That
  is the revealed messages plus the hidden ones its length implies, about 0.42 ms per message on
  an Apple M3 Max core, and the sender chooses both. Through 1.8.0, `DefaultBbsCryptoProvider`
  set no limit: a 960 KB proof took 12.6 s to reject, and so did a 272-byte proof presented with
  30,000 revealed messages. Neither needed a key, signature or credential, so one network request
  could tie up a verifier for seconds — for example a W3C `bbs-2023` verifier. `VerifyProof` now
  returns `false` at once, without the native work, for a proof that covers more than
  `MaxProofMessageCount` messages (4096 by default; see Added and Changed). The cap bounds one
  call, not the cost per byte. At the default, one proof of about 131 KB still costs about 1.7 s,
  the same per byte as before, and several such proofs cost several times that. So a verifier that
  accepts proofs from the network should lower the cap to the largest message count its
  credentials have, and limit request sizes and rates. (#56)
- **BLS12-381: an imported public key is now checked to be one.** Through 1.8.0,
  `IKeyGenerator.FromPublicKey` returned a reference for any 48 bytes given as a `Bls12381G1` key
  or 96 bytes as a `Bls12381G2` key. `KeyTypeExtensions.IsValidEcPoint` returned `true` for any
  bytes given as either type, of any length, and for `null`. `JwkConverter.ExtractPublicKey`
  returned the `x` of a BLS JWK whatever its length or content.
  That included the identity (`0xC0` followed by zeros), which is the public key of the zero secret
  key, under which anyone can sign, as well as points off the curve or outside the prime-order
  subgroup. All three now accept only what draft-10 §4.2.4.6 (`octets_to_pubkey`) and
  `KeyValidate` accept (see Changed). In 1.8.0, NetCrypto's own verifiers already return `false`
  for such keys: BLS `Verify`, and BBS `Verify` and `VerifyProof`. BBS `DeriveProof` refuses them.
  So within NetCrypto 1.8.0 this closes an import gap, not a known forgery. Through 1.7.1, BBS
  `Verify` accepted the identity key (see 1.8.0). The fix matters to code that treats an imported
  reference, or `IsValidEcPoint` returning `true`, as a vetted key — for example did:key
  resolution — or that hands the bytes to another library. (#54)

### Added

- **`DefaultBbsCryptoProvider.MaxProofMessageCount`** (`int`, `init`-only, default 4096): the
  largest number of signed messages, revealed plus hidden, that a proof passed to `VerifyProof`
  may cover. A negative value throws `ArgumentOutOfRangeException`. Set it when constructing the
  provider, e.g. `new DefaultBbsCryptoProvider { MaxProofMessageCount = 64 }`, or register such an
  instance before `AddNetCrypto()`. It bounds `VerifyProof` only: `Sign`, `Verify` and
  `DeriveProof` work on lists the caller built and can bound itself. `IBbsCryptoProvider` is
  unchanged. (#56)

### Changed

- `DefaultBbsCryptoProvider.VerifyProof` returns `false` when the revealed message and index
  counts differ. It checks the counts before encoding either list or calling the native verifier.
  (#62)
- The native BBS lockfile pins `sha2` 0.11.3. crates.io yanked 0.11.2 on 2026-11-30. (#62)
- Before building a release, CI checks the tag against the package version, the dated changelog
  heading and the shipped API baseline. The packaged smoke test verifies a derived proof and
  requires rejection after one byte is appended. (#62)
- **BBS: by default, `VerifyProof` returns `false` for a proof over more than 4096 messages,**
  valid or not. Through 1.8.0 such a proof verified. 4096 is the cap `CapableInMemoryKeyStore`
  already puts on BBS signing, so every proof derived from a signature that store can make still
  verifies; draft-10's fixtures sign 10 messages and the largest W3C `bbs-2023` test vector signs
  23. To restore the old behavior, construct the provider with
  `MaxProofMessageCount = int.MaxValue`. Every argument fault is reported as before: the limit is
  checked after the existing checks, in their existing order. (#56)
- **BLS12-381 public keys are validated on import.** A `Bls12381G1` (48-byte) or `Bls12381G2`
  (96-byte) public key must be the canonical compressed encoding of a point in the prime-order
  subgroup other than the identity. Anything else is refused:
  - `FromPublicKey` throws `ArgumentException` with `ParamName` `"publicKey"`, and the message
    names the failed check;
  - `IsValidEcPoint` returns `false` (also for `null`), and its documentation now says so in
    place of "non-EC types always return true" — Ed25519 and X25519 still return `true`;
  - `ExtractPublicKey` throws `ArgumentException` with `ParamName` `"jwk"` for a BLS JWK.

  Refused: the identity; a point off the curve; a point outside the subgroup; and a
  non-canonical encoding (compression flag clear, flag bits 0x20, 0x60 or 0xE0, an infinity flag
  with any other bit set, a coordinate ≥ p). For `IsValidEcPoint` and `ExtractPublicKey`, a wrong
  length is refused too. Every key NetCrypto generates or derives, and every published key tried,
  is accepted unchanged. The check runs in blst (Nethermind.Crypto.Bls), with or without the
  native BBS library, and costs about 36 µs (G1) or 49 µs (G2) per key on an Apple M3 Max core.
  If Nethermind.Crypto.Bls cannot initialize (for example, blst cannot load), all three entry
  points propagate `TypeInitializationException` when a BLS key reaches native validation.
  Checking a rejected key costs no more than checking a valid one, and `FromPublicKey` and
  `ExtractPublicKey` add about 2–3 µs to throw. A `PublicKeyReference` built with an object
  initializer is still not checked. (#54)

## [1.8.0] - 2026-11-28

### Security

- **BBS: forged proofs no longer verify. Every earlier version accepts them — upgrade.**
  `IBbsCryptoProvider.VerifyProof` (`DefaultBbsCryptoProvider`) accepted a proof whose `Abar` and
  `Bbar` are the identity point of G1. Such a proof passes the pairing check for every public key,
  and the rest of it can be solved from the public key alone. So anyone who knew an issuer's
  public key could make a presentation that verified for disclosed messages of their choosing,
  without any signature. NetCrypto 1.0.0-preview.1 through 1.7.1 built the native library against
  zkryptium 0.6.1, which decoded the identity where draft-10 requires it to be refused (§4.2.4.5
  step 7); the forgery was confirmed through 1.7.1's public API over 0 to 10 signed messages, with
  and without headers. The native library now builds against **zkryptium 0.9.0**, which rejects
  the identity in every verification (its CHANGELOG, Security: "Forged BBS presentations"). Code
  that verifies BBS proofs through NetCrypto — for example a W3C `bbs-2023` verifier — is affected
  until it moves to this version. A stop-gap for a verifier that cannot upgrade at once, before
  calling `VerifyProof` or `Verify`: reject a proof whose bytes 0–47 or 48–95 are `0xC0` followed by
  47 zero bytes, a public key that is `0xC0` followed by 95 zero bytes, and `revealedIndices` that
  are not strictly ascending (next entry). The identity has no other encoding that decodes. (#51)
- **BBS: a holder could present a disclosed message under another message's index.** Through
  1.7.1, `VerifyProof` sorted the revealed indices but not the messages before checking the
  proof, so a proof that disclosed message *a* at index 0 and *b* at index 2 also verified as
  `revealedIndices = [2, 0]`, `revealedMessages = [a, b]` — a `true` that, read the way the API
  pairs the two lists, says *a* is at index 2. A repeated index verified too (`[0, 0]` with one
  message). This needs a valid proof, not a forgery, and matters wherever a message's position
  carries meaning. `VerifyProof` now returns `false` unless the indices are strictly ascending
  (see Changed). (#51)
- **BBS: the identity public key and an identity signature point are rejected.** The identity
  public key — the public key of the zero secret key, under which anyone can sign — verified
  signatures and proofs; it no longer does (`Verify` and `VerifyProof` return `false`), and
  `DeriveProof` refuses it. A signature whose `A` is the identity no longer yields a proof from
  `DeriveProof` (draft-10 §4.2.4.3, §4.2.4.6). `DeriveProof` refuses both the way it refuses any
  signature or key that does not decode. (#51)
- **The native dependency upgrade removed two advisories.** The zkryptium 0.6.1 tree
  carried RUSTSEC-2026-0387 (`crypto-bigint` 0.5.5, timing variability) and RUSTSEC-2026-0097
  (`rand` 0.8.5). The 0.9.0 tree removed both. Its 2026-11-28 audit reported no warnings.
  crates.io subsequently yanked the version of `sha2` in that lockfile (see 1.9.0). Whether
  the first was reachable from NetCrypto's BBS calls was not established. (#51)

### Added

- **A public source of cryptographically secure random bytes: `IRandomSource`, with
  `DefaultRandomSource` over the platform CSPRNG** (the generator behind the BCL
  `RandomNumberGenerator`). Libraries built on NetCrypto draw values of their own — SD-JWT
  salts, JWE IVs, BBS presentation headers — and until now each bound to the BCL behind a seam
  of its own. `IRandomSource.Fill(Span<byte>)` fills a buffer the caller already has;
  `GetBytes(int)`, an extension method on `IRandomSource`, returns a new array of exactly the
  requested length. `AddNetCrypto()` registers `DefaultRandomSource` with `TryAdd`, so a
  registration made before it replaces the source for everything that resolves `IRandomSource`
  from the container: the place to inject known bytes when a test reproduces a published vector,
  or to plug in a hardware generator. (#32)

  **Key generation is not affected by a replacement, by design.** `DefaultKeyGenerator` key
  generation, ECDSA signing nonces and BBS proof generation keep drawing from the platform
  CSPRNG or from inside the cryptographic backends, and nothing in NetCrypto except the
  `GetBytes` helper takes an `IRandomSource`. NetCrypto cannot check the quality of the bytes a
  replaced source returns, so such a source must not be able to weaken a key.
  `DefaultKeyGenerator`'s own two draws (secp256k1 and BLS12-381) now go through
  `DefaultRandomSource`, which is the single place the library's own code calls
  `RandomNumberGenerator`; the bytes come from the same generator as before.

  **What `GetBytes` guarantees.** NetCrypto allocates the array and the source only fills it, so
  the result is never null, never the wrong length, and a byte the source leaves unwritten is
  zero rather than leftover memory. What it cannot guarantee is the quality of the bytes: that
  is the source's. A source is trusted code — it sees the array only as a span, which
  memory-safe code cannot keep, and a source that uses unverifiable facilities (for example
  `unsafe` code, platform invoke, runtime code generation, or the unsafe helper APIs such as
  `Unsafe`, `MemoryMarshal`, `Marshal` and `GCHandle`) is outside every guarantee this library
  makes.

### Changed

- **BBS: what else changes with zkryptium 0.9.0.** No signature, key or proof byte changes:
  keygen, sk→pk and signing are byte-identical to 0.6.1, proofs from either version verify under
  the other, and the .NET suite checks the draft-10 KeyGen fixture and the empty-shape
  vectors. The development tool `tools/bbs-cross-check` separately checks its reference
  implementation against the draft's signature and proof fixtures. What changes
  is input outside the draft's contract (#51):
  - **`VerifyProof` takes `revealedIndices` in strictly ascending order** — each message at the
    same position in `revealedMessages` as its index (draft-10 §3.5.4) — and returns `false` for
    any other order or a repeated index, without calling the native library. Before, zkryptium
    0.6.1 sorted and de-duplicated the indices but not the messages, so a proof verified with
    unsorted indices next to messages in ascending order (the Security entry above), or with a
    repeated index next to a single message; with unsorted indices next to messages in the same
    order it did not. 0.9.0 alone would have reversed both. The check keeps the second `false`
    and makes the first `false` too, as the draft and the second implementation NetCrypto is
    checked against do.
    `DeriveProof` still accepts indices in any order and makes the proof for the sorted set;
    present it with the indices sorted (#49).
  - **A proof with trailing bytes no longer verifies.** 0.6.1 ignored 1 to 31 bytes after the last
    whole scalar; 0.9.0 requires exactly `272 + 32·k` bytes (#41).
  - **A short proof no longer writes to the host's standard error.** A proof shorter than 240
    bytes made 0.6.1 panic inside the native library; the panic was caught and `VerifyProof`
    returned `false`, but Rust's panic message reached stderr. 0.9.0 returns an error instead
    (#42 covers the rest of the native surface).
  - **`Sign` with the all-zero secret key now throws `CryptographicException`**, the way a secret
    key at or above the group order already did, instead of returning a signature that only the
    identity public key verified. #47 tracks making both a parameter-named `ArgumentException`.
  - **draft-15 on proof generation.** draft-irtf-cfrg-bbs-signatures-15 (§3.6.3) requires the
    holder to verify a signature when receiving it, because the unlinkability of presentations is
    guaranteed only for proofs made from a valid signature. `DeriveProof` still does not verify
    the signature (it is documented, and the pinned draft-10 only recommends it); call `Verify`
    first, as the XML docs and README now say with the citation.

- **BBS accepts an empty message list and an empty revealed set.** `IBbsCryptoProvider.Sign`
  refused an empty message list and `DeriveProof` refused an empty revealed-index list, each with
  an `ArgumentException`; `CapableInMemoryKeyStore.SignBbsAsync` refused an empty `Messages` list
  with a guard of its own. The BBS scheme defines all three (draft-10 marks both lists optional,
  defaulting to empty), and the W3C `bbs-2023` cryptosuite needs them: it signs only the
  non-mandatory statements as messages and binds the mandatory ones through the header, so a
  credential whose every statement is mandatory signs no message, and a holder who shows only the
  mandatory group reveals none. Now: (#33)
  - `Sign` and `SignBbsAsync` sign zero messages — an 80-byte signature over the header alone —
    and `Verify` accepts it. Zero messages is not one empty message. Signing no message with an
    empty header is allowed; it carries no application data.
  - `DeriveProof` derives a proof that reveals nothing, over one or more messages or over none,
    and `VerifyProof` verifies it with empty `revealedMessages` and `revealedIndices`. Such a
    proof is `272 + 32·L` bytes for `L` signed messages.
  - `Verify` and `VerifyProof` already accepted these shapes; they are now documented and
    tested. The empty-list support in #45 required only managed changes and added no public API.
    It preserved the existing checks for null lists and elements, key and signature
    lengths, index range and uniqueness, and `BbsUnavailableException` when the native library
    is absent.

  **This is now part of the interface contract.** Every `IBbsCryptoProvider` implementation, and
  every `ICapableKeyStore` that advertises `BbsSign`, must accept the empty shapes. An injected
  provider that still refuses an empty list the way `DefaultBbsCryptoProvider` did — an
  `ArgumentException` naming its `messages` parameter — surfaces from `CapableInMemoryKeyStore`
  as `KeyStoreException` (`Unavailable`) with the provider's exception inside, because the
  caller's request was valid. With BBS not advertised, an empty-list `SignBbsAsync` is
  `Unsupported` like any other BBS request, where it used to be an `ArgumentException`.

  **What a proof that reveals nothing shows.** `VerifyProof` returning `true` means the prover
  knew a valid signature by that key over that header and some list of messages, and made the
  proof for that presentation header. It says nothing about what the messages are — the header
  is the only signed content the verifier has checked — nothing about who is presenting, and it
  does not hide how many messages were signed (the proof's length gives the count).
  `DeriveProof` succeeding does not mean the signature is valid: it does not check the signature,
  and with nothing revealed no disclosed message exposes a mismatch, so call `Verify` first.

  **If you relied on the old refusals:** nothing in NetCrypto now stops an empty message list
  from being signed or a disclosure that reveals nothing from being derived and verified. A
  caller whose policy forbids either has to check for it.

  **How it is checked.** The draft publishes no fixture for these shapes, so they are checked
  against a second implementation, `@digitalbazaar/bbs-signatures` 3.1.0, which first reproduces
  the draft's published signature bytes and verifies its published proofs. Its zero-message
  signatures and nothing-revealed proofs are pinned in the test suite (NetCrypto's signature is
  byte-equal; NetCrypto verifies its proofs), and the development tool `tools/bbs-cross-check`
  runs the other direction. The tool needs Node; the build, the tests, CI and the package do not.

- **The BBS provider reads each list it is given once.** `Sign`, `Verify`, `DeriveProof` and
  `VerifyProof` read `Count` once and then each element once, by index, and never use the
  enumerator. A list that reports no elements is empty whatever its enumerator would yield —
  including `default(ArraySegment<T>)`, whose enumerator throws — a negative `Count` is an
  `ArgumentException` naming the parameter, and `DeriveProof` encodes exactly the indices it
  range-checked. Each element is checked as it is read, so a list that is invalid at its first
  element is still rejected after one read. Memory is allocated as elements arrive, not from
  the `Count` a list claims.
  Lists whose `Count`, indexer and enumerator agree, which is every ordinary collection, give
  the same results and the same exceptions as before, at the cost of one transient copy of the
  list's references per call; a list whose indexer and enumerator disagree is now read through
  its indexer. Without this, removing the two guards above would have let a
  list reporting `Count == 0` reach the encoder and leak `InvalidOperationException` or
  `NullReferenceException`. (#33)

- **secp256k1 key generation no longer retries without bound.** `Generate(KeyType.Secp256k1)`
  used to redraw 32 bytes until they formed a valid scalar. It now draws sixteen 32-byte
  candidates in one call, uses the first valid one, and throws `CryptographicException` if none
  is valid. A random value is rejected with probability about 2^-127.65, so the first candidate
  is used in practice and all sixteen are rejected with probability about 2^-2042. This bounds
  rejection; it does not detect a generator that has lost its entropy — one that repeats a valid
  value repeats the key, for every key type. (#32)

### Fixed

- **`CapableInMemoryKeyStore.SignBbsAsync` no longer verifies a signature against a header the
  provider could have rewritten.** The store deep-copied the messages for the injected provider
  but handed it the same header array it later verified against. A provider that wrote to that
  buffer signed its own header, the store's independent check passed against the rewritten bytes,
  and the caller received a signature that did not cover the header it asked for. The provider
  now gets a copy of the header, as it already did of the messages, so such a signature is
  rejected as `Unavailable`. This was reachable with any message count since 1.6.0; with the
  empty message list above, the header is the whole signed statement. The defense covers a
  provider that writes to the buffers it is handed, and nothing more: one that does address
  arithmetic to reach memory it was not handed (`Unsafe.Subtract` from that buffer is enough —
  no `unsafe` keyword) can still reach the store's own copy, and no managed library can stop
  that. An injected provider is trusted not to. (#33)

## [1.7.1] - 2026-08-20

### Fixed

- **`TransferableKeyMaterial.FromKeyPair` now validates key type and both key lengths before
  creating the one-way transfer owner**, matching `FromRawKey`. A malformed `KeyPair`—including
  the common 64-byte libsodium Ed25519 secret-key representation where NetCrypto requires the
  32-byte seed—previously crossed the custody boundary and was discoverable only after the
  receiving store spent the transfer's single `Consume`. Undefined key types and malformed
  public/private lengths now fail immediately with parameter-named `ArgumentException`; valid
  callers are unchanged. (#30)

## [1.7.0] - 2026-08-18

### Changed

- **`TransferableKeyMaterial` consumption is now public** — `Consume<T>`, the
  `KeyMaterialReader<T>` delegate, and `Discard()` are public so key stores implemented
  outside this assembly (an HSM-, KMS-, or Vault-backed `ICapableKeyStore`) can accept
  routed imports at all. Previously the owner's only read path was `internal` with
  `InternalsVisibleTo` limited to `NetCrypto.Tests`, so the only import-capable store
  that could exist was the in-assembly `CapableInMemoryKeyStore`. The once-only latch,
  zeroization in `finally`, the `IsConsumed` signal, and the replay-path `Discard` all
  hold for every caller, and no export format or second read is added. What the widening
  does change is the threat model, now stated in the type's own docs and PRD FR-7b rule
  7: a live instance is a **bearer secret**, readable by whoever holds it — including
  anything a `KeyImportRequest` is routed through, such as a DI decorator or logging
  wrapper. Construct it late and hand it straight to the store you mean to trust. (#28)

### Fixed

- **A key material reader no longer runs while the material's lock is held**, so it can take
  its own locks without deadlocking. Because publishing `Consume` (above) makes the reader
  arbitrary out-of-assembly code, and a real store's reader takes the store's own mutex, holding
  the instance lock across that call spliced the instance into the application's lock order: an
  ordinary two-lock cycle (thread A reads while holding the store mutex; thread B disposes the
  material while holding that mutex) deadlocked both threads and left the secret **stranded
  un-wiped in the pinned buffer** for the process lifetime. The reader now runs with the lock
  released — the lock guards only the state transitions and the zeroization — which also keeps
  `IsConsumed` and `Dispose` responsive while a read is in flight and turns a cross-thread
  re-entry into the same refusal as a same-thread one. Surfaced by the adversarial pass; the
  path became reachable only by publishing `Consume` in this release, so no shipped version was
  exposed. (#28)
- **A key material reader can no longer re-enter `Consume`.** `Monitor` is reentrant and
  the consumption latch only closes on the way out, so a reader that called `Consume`
  again on the material it was reading took a *second* read (the internal read counter
  reached 2, against a contract of "never exceeds one") and zeroized the pinned buffers
  the outer read was still borrowing — leaving the accepting store to commit an
  **all-zero key**. The nested call is now refused with `InvalidOperationException`, and
  a `Dispose()`/`Discard()` that arrives during a read latches the instance disposed
  immediately (`IsConsumed` reports `true`, every other member throws
  `ObjectDisposedException`) while only the physical wipe defers to the in-flight
  `Consume`'s completion — idempotent and non-throwing throughout. Reading `KeyType` or
  `PublicKey` from inside a reader (before any dispose) is unaffected. This is PRD FR-7b rule 14 applied to
  the import reader; the path became reachable only by publishing `Consume` in this
  release, so no shipped version was exposed. (#28)

## [1.6.0] - 2026-08-13

### Added

- **`ICapableKeyStore`** — the contract a production custody backend (cloud KMS, HSM partition,
  encrypted software keystore) needs in order to sit behind `IKeyStore` without its consumer
  inventing a parallel signer surface downstream. Ships as a **derived** interface plus new
  types: `IKeyStore` gains no member, so every existing store implementation, `ISigner`,
  `KeyStoreSigner`, and `InMemoryKeyStore` caller stays source- and binary-compatible. It adds no
  export operation anywhere, no KDF, and no protocol semantics. (#26)
  - **Capability discovery** — `IKeyStoreCapabilityProvider.GetCapabilitiesAsync` returning a
    deeply immutable `KeyStoreCapabilitySet` of `(KeyType, KeyStoreOperation, algorithm,
    MaxInputBytes)` tuples, with a `Revision` stable for the store instance's lifetime. Backends
    differ by configuration — an HSM partition without BLS, a KMS without X25519 — and without
    discovery the first real operation is the probe. This generalizes the one capability probe
    NetCrypto already had, `IBbsCryptoProvider.IsAvailable`. Honesty is bidirectional: every
    advertised tuple works, and every unadvertised one fails with `Unsupported` *before* key
    creation or signing, never as a silent downgrade.
  - **`KeyInstanceId`** — immutable, never-reused identity for a key instance, carried on
    `StoredKeyInfo` (optional, `null` on legacy paths) and on every capable result. Aliases are
    reusable and KMS aliases can be rebound; a stale reference now fails instead of silently
    signing under whatever key answers to the name. This generalizes to the whole surface the
    alias-rebinding defense `KeyStoreSigner` could only apply on the recoverable path (#21),
    where a signature happens to encode its own signer.
  - **`KeyStoreNamespaceId`** — least-privilege scoping enforced on every member, including the
    inherited `IKeyStore` ones, so multi-tenant scoping is a contract property rather than an
    alias-prefix convention. Naming is not authorization.
  - **Durably idempotent mutations** — `GenerateAsync`/`ImportAsync`/`DeleteAsync` over
    `KeyGenerateRequest`/`KeyImportRequest`/`KeyDeleteRequest`, identified by
    `(NamespaceId, KeyMutationKind, KeyOperationId)`, plus `GetMutationOutcomeAsync` returning a
    durable `KeyMutationOutcome` receipt. A retry after a lost acknowledgement replays instead of
    double-creating; the same id with a different request is `IdempotencyConflict` rather than a
    silent overwrite. The canonical request fingerprint is length-prefixed, so no two distinct
    requests can collide.
  - **Algorithm- and encoding-bearing operations** — `SignAsync(KeySignRequest)` and
    `DeriveSharedSecretAsync(KeyAgreementRequest)` select a `KeyStoreAlgorithmId` from the
    `KeyStoreAlgorithms` table (`ed25519`, `es256-der`/`es256-p1363`, `es384-*`, `es512-*`,
    `es256k`, `bls12381g{1,2}-basic`, `ecdh-*`, `bbs-bls12381-sha256`). The identifier binds the
    observable encoding, which is what finally makes the existing `EcdsaSignatureFormat`
    distinction reachable for a key that never leaves its store — JOSE/JWS/COSE/WebAuthn mandate
    IEEE P1363, X.509/CMS use DER, and the by-reference path previously could not ask for either.
  - **`SignBbsAsync`** — BBS multi-message signing with a store-held BLS12-381 G2 key. The same
    shape #21 fixed for recoverable ECDSA: the primitive takes a raw private scalar, which
    excludes exactly the keys a custody store exists to hold. Advertised only where the platform
    can really do it; plain BLS signing is never advertised or accepted as BBS.
  - **`TransferableKeyMaterial`** — a one-way, single-use import owner with **no** private-key
    read, format, or export surface, holding the secret in a pinned buffer (the #17 zeroization
    infrastructure). Handing a `KeyPair` to a store leaves the caller with a live export surface,
    since `KeyPair.PrivateKey` clones the secret on every read; this closes that. Read exactly
    once at acceptance, then zeroized and latched permanently unreadable; a failure *before*
    acceptance leaves it usable for exactly one retry; a recognized replay destroys it without
    reading it, so an `OutcomeUnknown` import is reconciled through the receipt rather than by
    resubmitting key material.
  - **`KeyStoreException` / `KeyStoreError`** — the portable taxonomy (`Unsupported`,
    `IdempotencyConflict`, `AccessDenied`, `Throttled`, `Unavailable`, `OutcomeUnknown`) with an
    optional `RetryAfter`, so callers can back off, fail over, page an operator, or reconcile
    without catching vendor SDK exception types. No backend, native, or platform exception type
    escapes a capable-store member; the original is preserved as `InnerException`. Argument
    faults stay parameter-named `ArgumentException` (NFR-3), and the legacy `IKeyStore` members
    keep their documented BCL exceptions unchanged.
- **`CapableInMemoryKeyStore` + `InMemoryKeyStoreBackend`** — the reference implementation and
  contract oracle, a **sibling** of `InMemoryKeyStore` (which is untouched). The backend is
  separate because the two properties it underwrites are only meaningful across instances:
  namespace isolation is a claim about two stores over *one* backend, and receipt durability is a
  claim about a receipt outliving the store instance that wrote it.

### Fixed

- **`InMemoryKeyStore.DeriveSharedSecretAsync` no longer leaks a platform
  `CryptographicException`** for a peer public key that is the right length but unusable — an
  off-curve point, a low-order X25519 point, a compressed point with no solution on the curve.
  These now surface as the parameter-named `ArgumentException("peerPublicKey")` the method's
  contract already promised, with the platform exception preserved as `InnerException`. NFR-3
  reserves `CryptographicException` for genuine crypto failures and forbids it doubling as the
  catch-all for malformed input; the wrong-*length* case was already correct, so only invalid
  input behavior changes and no valid-input behavior is affected. Found by the issue #26
  input-validation sweep while auditing the new store's inherited surface.

### Security hardening

Four integrity gaps in the new surface, found by the issue #26 adversarial pass and NFR-3 sweep
before release. Each is recorded here because the shape looked correct without them, and a
downstream backend author would inherit the same mistakes:

- **Provider output is verified against the key it claims to speak for**, not merely
  length-checked. A hostile or buggy `ICryptoProvider` could otherwise return a well-formed
  signature made under a *different* key — or, for DER, any bytes at all — and the store would
  hand it to the caller. Verification runs through an internal `DefaultCryptoProvider` rather than
  the injected one, so a provider cannot both forge a signature and bless it. This is NFR-6.2
  applied to the whole capable surface, generalizing what `KeyStoreSigner` already does on the
  recoverable path.
- **Identifiers and aliases must be well-formed UTF-16.** `Encoding.UTF8` uses replacement
  fallback, so every unpaired surrogate — and U+FFFD itself — encodes to the same three bytes. Two
  distinct mutation requests could therefore share one fingerprint, and the second would silently
  *replay* the first, returning a success receipt naming an alias the caller never asked for.
  Well-formed surrogate pairs remain legal.
- **Import proves the transferred public key belongs to the transferred private key**, and
  `TransferableKeyMaterial.FromRawKey` rejects wrong-length material at construction. Without
  this, `StoredKeyInfo.PublicKey` — the verification identity downstream DID/VC code publishes —
  was attacker-chosen, and a 1-byte "P-256 key pair" could cross the custody boundary and be
  published as real, failing only at first use.
- **A provider cannot re-enter the store.** `Monitor` is reentrant, so a provider callback
  previously walked straight through the backend lock; a nested delete then zeroized the pinned
  buffer that the in-flight private-key borrow was still reading, and the store returned a
  signature for a key it had just destroyed.
- Also: a caller-supplied `Messages` list whose enumerator and indexer disagree can no longer sign
  past `MaxInputBytes`; a `with` expression can no longer install a value a constructor would have
  reject (validation moved onto the `init` accessors, which `with` does call); a
  `CryptographicException` over caller-supplied key material is reported as a parameter fault
  rather than a retryable `Unavailable`; a provider cannot fabricate a cancellation the caller
  never requested; and a provider-internal argument fault is no longer blamed on the caller.

Further gaps found by PR #27 review, fixed before release with regression tests proven
genuine by reverting each guard:

- **BBS output no longer self-certifies.** The return-path check previously asked the injected
  provider to verify its own signature, so a provider lying in both `Sign` and `Verify` passed 80
  bytes of noise. The reference store now advertises BBS only when both its configured producer
  and the independent in-repo `DefaultBbsCryptoProvider` verifier are available; there is no
  same-provider fallback in the supported no-native mode. The producer also receives a separate
  deep copy of the messages, so it cannot rewrite the mutable `byte[]` elements that the
  independent verifier uses as evidence.
- **Generate/import no longer leak backend exceptions by type.** Generator-originated
  `ObjectDisposedException`, fabricated `OperationCanceledException`, internal
  `ArgumentException`, native load failures, and other backend faults now surface as
  `KeyStoreException(Unavailable)` with the original as `InnerException`. Only a private-key
  rejection explicitly naming the forwarded `privateKey` remains a caller argument fault.
- **Generator output is checked before commit.** A same-type `KeyPair` can still pair key A's
  public bytes with key B's private bytes. Generate and import now independently re-derive the
  public half from the returned private half and reject a mismatch as `Unavailable`, before any
  key or mutation receipt is stored.
- **`KeyStoreCapability` preserves its cross-field invariant under `with`.** Mutating `Operation`
  alone could keep an algorithm on a Generate capability (or strip the one Sign requires); the
  `Operation` accessor now re-validates the pairing. Changing operation and algorithm across that
  divide requires constructing a new capability.
- **BBS bounds the message count (4096 in the reference store) and byte total before copying.**
  `Messages.Count` is untrusted and `MaxInputBytes` cannot limit a count of zero-byte messages, so
  a list reporting `int.MaxValue` produced `OutOfMemoryException` at the snapshot allocation.
  Absurd counts — negative included — now fail as parameter-named argument faults. Oversized
  headers/messages stop before copying, and a list whose indexer cannot honor its own `Count`
  becomes `ArgumentException("request")` rather than leaking `IndexOutOfRangeException`.

Plus the two notes from the approving review: the legacy `SignAsync` overload's XML docs now state
it carries no return-path identity check and point at `SignAsync(KeySignRequest)`, and the legacy
`GenerateAsync` enters the reentrancy scope before invoking the key generator, matching the
request-based path.

### Documentation

- **README gains an "Implementing a capable key store" section** — the ten contract rules and the
  algorithm-identifier table, written for authors of downstream backend adapters, since the shape
  alone does not communicate the contract.
- **New sample** `NetCrypto.Samples.CapableKeyStore` (discovery → validate → sign, plus namespace
  scoping, idempotent retry, instance-id rebind rejection, import ownership, and BBS by
  reference), added to the samples index. It exits 0 with and without the native BBS library.
- **PRD `FR-7b`** records the full normative contract and its acceptance criteria, alongside the
  concept-to-FR traceability row; `netcrypto-concept.md` §2.6 notes the custody boundary.

## [1.5.0] - 2026-08-05

### Fixed

- **RFC 8812 ES256K high-S interoperability:** `DefaultCryptoProvider.Verify` now accepts a
  mathematically valid high-S secp256k1 signature by normalizing it to the equivalent low-S form
  before the NBitcoin verification call. Signing remains deterministic and low-S; malformed or
  out-of-range compact scalars still return `false`. This removes an inherited Bitcoin/BIP-62
  policy from the general-purpose verification path — neither RFC 8812 nor FIPS 186-5 requires
  low-S — and brings secp256k1 in line with how the NIST curves in this provider have always
  behaved. Protocols requiring low-S canonicality must enforce `S ≤ n/2` themselves;
  `KeyStoreSigner`'s recoverable-output guard and `Secp256k1Recoverable` are unchanged. (#23)

### Documentation

- **ECDSA signature non-uniqueness is now stated on the API surface.** `ICryptoProvider.Verify`,
  the README, `RecoverableSignature`, and the signing sample now record that `(R, S)` and
  `(R, n-S)` are both valid for _every_ ECDSA key type here — P-256/384/521 included, where this
  was already true and undocumented — and that replay caches, dedup sets, and idempotency checks
  must therefore key on the message (nonce/`jti`/digest) rather than on signature bytes. Issue #23
  asked that whichever way the policy landed be documented; the caveat is deliberately written
  against ECDSA in general rather than secp256k1 alone, since scoping it to one curve is what made
  the property undiscoverable in the first place.

### Internal

- **Public API baseline promoted.** `PublicAPI.Shipped.txt` had not been updated since GA 1.0.0,
  so every API added in 1.1.0, 1.2.0, 1.3.0 and 1.4.0 — `Base64Url`, the AEAD size constants,
  `IKeyStore.DeriveSharedSecretAsync`, `IRecoverableDigestSigner`, `RecoverableSignature`,
  `KeyPair.WithPrivateKey`, the `IDisposable` members, `KeyTypeExtensions.ToUncompressed` — was
  still recorded as _unshipped_ despite being published to NuGet. All 35 entries are now in the
  shipped baseline and `PublicAPI.Unshipped.txt` is empty again, restoring the analyzer's ability
  to distinguish frozen surface from surface added since the last release. No public API changed.

## [1.4.0] - 2026-07-26

### Added

- **`IRecoverableDigestSigner`** — the abstraction over the FR-12 recoverable-secp256k1
  primitive, so keys held behind `ISigner`/`IKeyStore` (HSM-first, non-extractable) can produce
  recoverable digest signatures for EVM flows (did:ethr EIP-155 transactions, ERC-1056
  meta-transactions). `SignDigestAsync(digest32, ct)` signs a caller-supplied 32-byte digest
  **as-is** (no internal hashing) and returns a **`RecoverableSignature`** — a new
  `readonly record struct` pairing the 64-byte compact `R‖S` with the **raw** recovery id
  (0–3). The FR-12 boundary is inherited verbatim: no Keccak and no EVM `v`-encoding anywhere
  in NetCrypto; both remain the wallet layer's job. (#21)
- **Implementations:** `KeyPairSigner` and `KeyStoreSigner` now implement
  `IRecoverableDigestSigner` (the signer returned by `IKeyStore.CreateSignerAsync`
  pattern-matches to it), and `InMemoryKeyStore` implements the new
  **`IKeyStore.SignDigestAsync(alias, digest32, ct)`** member. On `IKeyStore` the member ships
  as a **default interface implementation that throws `NotSupportedException`**, so every
  external store implementation stays source- and binary-compatible and opts in explicitly.
  `KeyPairSigner`/`InMemoryKeyStore` sign via the `KeyPair.WithPrivateKey` borrow (no
  private-key heap copy, consistent with the #17 zeroization work). (#21)
- Input contract (NFR-3): a digest that is not exactly 32 bytes throws a parameter-named
  `ArgumentException` before any crypto operation at every entry point; a non-secp256k1 key
  throws `NotSupportedException` naming the key type (recoverable ECDSA is a secp256k1
  capability — Ed25519/BLS have no recovery-id concept); unknown alias throws
  `KeyNotFoundException` and disposed signer/store throws `ObjectDisposedException`, matching
  the existing `SignAsync` semantics. The digest content is opaque — no semantic validation
  (an all-zero digest is a valid ECDSA input). (#21)

### Security

- **`KeyStoreSigner.SignDigestAsync` verifies the store's output at the boundary.** Because the
  backing `IKeyStore` may be an arbitrary external provider (HSM, cloud KMS), the returned
  signature is now checked before being handed back: it must be a structurally valid recoverable
  signature (64-byte `R‖S`, recovery id 0–3), must be low-S normalized, **and** must recover to
  the signer's advertised `PublicKey`, otherwise a `CryptographicException` is thrown. The
  provider-owned signature array is cloned before validation and only the verified clone is
  returned; the advertised public key is held as a private snapshot; and separate digest copies
  are retained for verification and passed to the provider. A cached non-secp256k1 key type is
  rejected before the provider is called. This closes review findings covering malformed and
  high-S provider results, mutable provider/caller buffers, and alias rebinding (delete + recreate
  a key under the same alias) letting an old signer emit a signature that recovers to a
  _different_ key than it advertises. (#21)
- **The `IKeyStore.SignDigestAsync` default implementation now validates the digest length** (bad
  length → parameter-named `ArgumentException("digest32")`) before signalling `NotSupportedException`,
  so the "parameter-named `ArgumentException` at every entry point" contract holds for stores that
  rely on the default. (#21)
- **`RecoverableSignature` equality is documented as reference-based** on `Signature64` (matching the
  raw-tuple return of `Secp256k1Recoverable.Sign`): RFC 6979 determinism makes two signings of the
  same key+digest byte-identical, but the values are not `Equals`/`==`-equal, so callers building
  deduplication or replay caches must compare `Signature64` by content. (#21)

## [1.3.0] - 2026-07-24

### Added

- **`KeyTypeExtensions.ToUncompressed(this KeyType, byte[])`** — public, validated EC point
  decompression (33/49/67-byte compressed SEC1 → 65/97/133-byte `0x04‖X‖Y`), the inverse of
  `NormalizeToCompressed`, for secp256k1, P-256, P-384, and P-521. Already-uncompressed input is
  accepted as a validated pass-through (returned as a defensive copy); an off-curve point never
  passes through unchecked. Null → `ArgumentNullException`; everything else invalid (wrong
  length/prefix, X with no curve solution, off-curve point, identity encoding, non-EC key type)
  → parameter-named `ArgumentException`. Unblocks net-did's did:ethr resolver, which derives
  Ethereum addresses (`keccak256(X‖Y)[-20:]`) from bare compressed secp256k1 keys and previously
  had to call `NBitcoin.Secp256k1` directly for this one operation. (#19)

## [1.2.0] - 2026-07-10

### Added

- **`KeyPair : IDisposable`** — `Dispose()` deterministically zeroizes the key material (via
  `CryptographicOperations.ZeroMemory`) instead of leaving it on the heap until garbage
  collection; afterwards any key-material access throws `ObjectDisposedException` (`KeyType`
  stays readable) and disposal is idempotent. The canonical private-key copy now lives in a
  **pinned** allocation, so a compacting GC cannot duplicate the secret before the wipe. (#17)
- **`KeyPair.WithPrivateKey<T>(Func<ReadOnlySpan<byte>, T>)`** — a borrow API that lends the
  private key as a span over the canonical pinned copy. Unlike the `PrivateKey` getter (which
  clones the secret onto the heap on every read), borrowing creates no copy, so there is nothing
  new to zeroize. All internal NetCrypto consumers (`InMemoryKeyStore`, `KeyPairSigner`,
  `DeriveX25519FromEd25519`) switched to it. (#17)
- **`InMemoryKeyStore : IDisposable`** — disposing the store zeroizes every stored key pair, and
  further operations throw `ObjectDisposedException`. (#17)
- **`KeyPairSigner : IDisposable`** — the signer owns the wrapped `KeyPair` by default (disposing
  the signer destroys the key); a new `KeyPairSigner(keyPair, crypto, ownsKeyPair)` overload opts
  out for externally managed pairs. (#17)

### Changed

- **`InMemoryKeyStore.DeleteAsync` now destroys the evicted key** — the removed `KeyPair` is
  disposed (zeroized), so delete is a destruction operation, not just a directory removal. A
  caller that imported a pair and kept using the same instance after deleting its alias will now
  observe `ObjectDisposedException`; the store documents that it takes ownership of imported
  pairs. (#17)
- **Key-generation intermediates are wiped** — the Ed25519 expanded scalar and clamped X25519
  scalar in `DeriveX25519FromEd25519` (now stack-allocated and cleared), exported NSec private
  blobs, `ECParameters.D` after every platform key import (ECDSA sign, NIST ECDH, and generator
  restore paths), secp256k1 scalar buffers, the BLS IKM and `ToBendian()` scalar copies, and the
  transient private-key clone inside `JwkConverter.ToPrivateJwk` are all zeroized in `finally`
  blocks. The EC private-scalar range check now compares fixed-length big-endian bytes instead of
  materializing the scalar in an unwipeable `BigInteger`. (#17)

### Docs

- XML docs on `KeyPair`, `WithPrivateKey`, and `ToPrivateJwk` state the managed-memory
  best-effort caveat explicitly: zeroization shrinks the exposure window (JIT spills,
  caller-held clones, and JWK `d` strings remain outside the library's control). (#17)

## [1.1.0] - 2026-06-14

Targeting **1.1.0** — additive changes from the didcomm-dotnet → NetCrypto integration (#10, #11, #12).

### Added

- **`IKeyStore.DeriveSharedSecretAsync(alias, peerPublicKey, ct)`** — a key-agreement (ECDH) operation
  on the key-store abstraction, the encryption-side counterpart to `SignAsync`. It performs ECDH against
  a stored key-agreement private key and returns the **raw shared secret Z** (no KDF applied — the caller
  still owns the Concat-KDF/HKDF step, matching `ICryptoProvider.DeriveSharedSecret`). This lets a
  non-extractable / HSM-bound key participate in ECDH-based decryption (JOSE `ECDH-ES`/`ECDH-1PU`, DIDComm
  anoncrypt/authcrypt) without the private scalar ever leaving the store. Implemented by `InMemoryKeyStore`
  for X25519, P-256, P-384, and P-521; demonstrated in the `KeyAgreement` sample. (#11)
- **`Base64Url` codec** — `Base64Url.Encode(ReadOnlySpan<byte>) → string` (RFC 4648 §5, no `=` padding)
  and `Base64Url.Decode(ReadOnlySpan<char>) → byte[]` (tolerates optional padding but otherwise strict —
  rejects whitespace and any non-alphabet character rather than silently stripping it, so each byte string
  has exactly one accepted textual form), a thin wrapper over the BCL `System.Buffers.Text.Base64Url`.
  A single source of truth for the JOSE/JWK byte boundary so consumers stop re-implementing it. (#12)
- **Unified AEAD size metadata** — each content-encryption cipher now exposes its key/nonce/tag sizes as
  `public const int`: `AesGcmCipher` (32/12/16), `AesCbcHmacCipher` (`KeySizeBytes` 64 / `IvSizeBytes` 16 /
  `TagSizeBytes` 32), `XChaCha20Poly1305Cipher` (32/24/16). A JOSE builder can size the CEK and IV/nonce
  from the source of truth instead of a hard-coded table. (#12)

### Security

- **Wrong-length EC public keys now throw a parameter-named `ArgumentException`.** An adversarial
  review of the new `IKeyStore.DeriveSharedSecretAsync` receive path found that a wrong-length NIST EC
  public/peer key surfaced as an opaque platform `CryptographicException` (or, for an in-range short
  coordinate, could be silently accepted as a different point) instead of the parameter-named
  `ArgumentException` the NFR-3 contract requires. `DefaultCryptoProvider.ImportEcPublicKey` now validates
  the SEC1 length against the curve up front (compressed `1+coordLen`, uncompressed `1+2·coordLen`),
  closing the gap for `DeriveSharedSecret` / `IKeyStore.DeriveSharedSecretAsync` and the ECDSA `Verify`
  import path. No invalid-curve weakness was found — off-curve points of the correct length were already
  rejected with `CryptographicException`; this only tightens the _malformed-length_ exception type.
- **`JwkConverter.ExtractPublicKey` now documents its on-curve guarantee.** The method already
  validated EC `(x, y)` coordinates against the stated curve (via `EcPointValidator.EnsureOnCurve`)
  before returning; that invalid-curve defense (RFC 7518 §6.2.2) is now stated explicitly in the
  public XML contract and pinned by a regression test using a _fabricated, self-consistent_
  (valid-length but off-curve) JWK. Consumers doing `ExtractPublicKey → DeriveSharedSecret` on an
  untrusted `epk` inherit the protection by default rather than relying on undocumented behavior. (#10)

## [1.0.0] - 2026-06-13

First stable (GA) release. The public API is frozen: `PublicAPI.Shipped.txt` is the
authoritative contract and `PublicAPI.Unshipped.txt` is empty. From here, additive changes
bump the minor version and breaking changes the major. No `--prerelease` flag is required.

This release also includes the malformed-input security hardening developed as `1.0.0-preview.3`,
which was never published as a standalone release.

### Security

- Malformed key inputs now surface as a **parameter-named `ArgumentException`** instead of leaking
  a backend exception type (`System.FormatException` from NSec, `Nethermind.Crypto.Bls+BlsException`,
  or a platform `CryptographicException`). Up-front validation was added at every backend hand-off:
  Ed25519 / X25519 (32-byte length), NIST EC private keys (per-curve scalar length **and**
  `0 < D < n` range), and BLS12-381 (32-byte length + invalid-scalar mapping).
- `DefaultKeyGenerator.DeriveX25519PublicKeyFromEd25519` now rejects inputs that map to a
  **low-order Curve25519 point** (e.g. the all-zero Ed25519 key), instead of minting a degenerate,
  small-subgroup X25519 `PublicKeyReference`.
- The NFR-3 fuzz suite no longer carries a "known backend deviations" allow-list; any non-contract
  exception fails the suite.

### Changed

- Stabilized to GA `1.0.0` — the package is now a non-prerelease NuGet release.

### Documentation

- Documented the supported **native platform RID matrix** (`osx-arm64`, `osx-x64`, `linux-x64`,
  `linux-arm64`, `win-x64`) and that the published `.nupkg` ships `runtimes/{rid}/native/`
  transitively, verified by release CI against the packed artifact and a BBS smoke test. (#4)
- Documented that the supported BBS keygen path is `DefaultKeyGenerator.Generate(KeyType.Bls12381G2)`
  / `Bls12381G1`, and that raw FFI keygen is intentionally internal. (#6)
- Confirmed `EcPointValidator.EnsureOnCurve` as the public EC on-curve validation entry point, with
  point decompression intentionally internal. (#7)

## [1.0.0-preview.2] - 2026-06-13

### Added

- Exposed the BBS signature **`header`** parameter on `IBbsCryptoProvider` /
  `DefaultBbsCryptoProvider` (`Sign`, `Verify`, `DeriveProof`, `VerifyProof`) as an optional
  `ReadOnlySpan<byte>` (default empty). The header is fixed by the signer and committed by both
  verification and any derived proof — letting a consumer bind application data (e.g. the W3C
  `bbs-2023` mandatory-disclosure group) that a holder cannot drop or alter. (#2)

### Changed

- **Breaking (pre-GA):** renamed the `nonce` parameter on `DeriveProof` / `VerifyProof` to
  `presentationHeader` — it is the BBS presentation header (`ph`), distinct from the new signature
  `header`. Positional callers are unaffected; named-argument (`nonce:`) callers must update.

## [1.0.0-preview.1] - 2026-06-11

Initial preview. NetCrypto consolidates every cryptographic primitive for the NetCid/NetDid
library stack behind stable interfaces, so no domain library binds directly to a specific backend.

### Added

- **Key model:** `KeyType` (Ed25519, X25519, P-256/384/521, secp256k1, BLS12-381 G1/G2), `KeyPair`,
  `PublicKeyReference`, and multibase/multicodec encoding (`MultibasePublicKey`) via NetCid.
- **Signing & verification** (`ICryptoProvider` / `DefaultCryptoProvider`): EdDSA (Ed25519), ECDSA
  on the NIST curves (DER and IEEE P1363), secp256k1 (64-byte compact, low-S signing), and BLS12-381
  (G1/G2 variants, hash-to-curve).
- **Recoverable secp256k1 ECDSA** (`Secp256k1Recoverable`) over a caller-supplied 32-byte digest,
  returning the raw recovery id (no EVM `v`-encoding).
- **BBS selective-disclosure signatures** (`IBbsCryptoProvider` / `DefaultBbsCryptoProvider`,
  BLS12-381-SHA-256, draft-irtf-cfrg-bbs-signatures-10): sign, verify, derive-proof, verify-proof;
  `BbsCiphersuite`; `BbsUnavailableException`; and the supported **BBS-absent mode** (`IsAvailable`).
- **Key generation** (`IKeyGenerator` / `DefaultKeyGenerator`) for all key types, including
  Ed25519→X25519 derivation.
- **Key agreement:** X25519 (with an HKDF-SHA256 convenience) and raw ECDH "Z" for X25519 and
  P-256/384/521.
- **KDFs:** HKDF (SHA-256/384/512) and Concat KDF (NIST SP 800-56A).
- **AEADs:** AES-256-GCM (`A256GCM`), AES-256-CBC + HMAC-SHA-512 (`A256CBC-HS512`),
  XChaCha20-Poly1305 (`XC20P`); and AES Key Wrap (`A256KW`).
- **Hashing:** SHA-256/384/512 and Keccak-256 (original padding, not SHA3-256).
- **JWK conversion** (`JwkConverter`) for all key types.
- **Signing & key-store abstractions:** `ISigner`, `KeyPairSigner`, `KeyStoreSigner`, `IKeyStore`,
  `InMemoryKeyStore`.
- **EC point validation** (`EcPointValidator.EnsureOnCurve`) — the invalid-curve-attack defense.
- **Dependency injection:** `AddNetCrypto()` (swap-seam via `TryAdd`).
- **Native BBS distribution** for five RIDs (`osx-arm64`, `osx-x64`, `linux-x64`, `linux-arm64`,
  `win-x64`), packed into the single NuGet package; the repository stays source-only.

[Unreleased]: https://github.com/OpaqAI/crypto-dotnet/compare/v2.0.0...HEAD
[2.0.0]: https://github.com/OpaqAI/crypto-dotnet/compare/v1.9.1...v2.0.0
[1.9.1]: https://github.com/OpaqAI/crypto-dotnet/compare/v1.9.0...v1.9.1
[1.9.0]: https://github.com/OpaqAI/crypto-dotnet/compare/v1.8.0...v1.9.0
[1.8.0]: https://github.com/OpaqAI/crypto-dotnet/compare/v1.7.1...v1.8.0
[1.7.1]: https://github.com/OpaqAI/crypto-dotnet/compare/v1.7.0...v1.7.1
[1.7.0]: https://github.com/OpaqAI/crypto-dotnet/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/OpaqAI/crypto-dotnet/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/OpaqAI/crypto-dotnet/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/OpaqAI/crypto-dotnet/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/OpaqAI/crypto-dotnet/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/OpaqAI/crypto-dotnet/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/OpaqAI/crypto-dotnet/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/OpaqAI/crypto-dotnet/compare/v1.0.0-preview.2...v1.0.0
[1.0.0-preview.2]: https://github.com/OpaqAI/crypto-dotnet/compare/v1.0.0-preview.1...v1.0.0-preview.2
[1.0.0-preview.1]: https://github.com/OpaqAI/crypto-dotnet/releases/tag/v1.0.0-preview.1
