# Issue #141: durable custody of Blind BBS holder state

Issue: [OpaqAI/crypto-dotnet#141](https://github.com/OpaqAI/crypto-dotnet/issues/141), milestone 2.0.0.
Branch: `feat/durable-blind-bbs-holder-custody-issue-141`, cut from `origin/main` at `8e6b2b2`, in the
worktree `/private/tmp/netcrypto-2.0.0-issue-141` (the main checkout stays on `main`).
Governing requirement: FR-5 item 10 (Blind BBS draft-05 holder binding, #35), plus FR-9 (DI), FR-17
(samples), FR-18 (zeroization), NFR-3 (input validation) and NFR-6 (trust boundary).

**Status: approved by the owner on 2026-12-14. Decisions:**

- **Q1:** plaintext records, as recommended. The store protects them at rest.
- **Q2:** pseudonym state durability is **in scope for this PR**, not a follow-up. §2.9 extends the
  design, and the earlier out-of-scope bullet is withdrawn. Lesson L63 records why.
- **Q3:** the plan was approved as written, so the branch is pushed and a PR is opened to `main`.
  The owner merges.

## 1. Problem

PR #136 shipped holder binding with two in-process handles: `IBbsHolderBindingSecret` (the 32-byte
holder secret) and `IBbsHolderBindingCommitment` (one issuance's 32-byte blinding factor and its public
144-byte commitment). Both are needed to verify a credential on receipt and to derive a presentation.
Neither can be saved, so after a restart every credential issued under them can no longer be presented.

The issue asks for:

- a supported way to persist and reopen both through NetCrypto, with opaque custody references;
- no raw secret bytes in credentials-dotnet, and no Blind BBS in credentials-dotnet;
- a defined association between issuance state and its holder secret;
- defined disposal and deletion;
- a persistence backend supplied by the application or an external key store.

Acceptance: issue and verify in one process, reopen and derive in a fresh process, verify the proof,
and reject a different holder secret or a different issuance reference.

## 2. Proposed design

### 2.1 Shape

NetCrypto owns the record format and all Blind BBS work. The backend only stores opaque records by id.

```csharp
// Persistence SPI. The application or an external key store implements it.
public interface IBbsHolderStateStore
{
    // Stores a new record. Must not overwrite an existing id. Copy `record` before the task completes;
    // NetCrypto wipes its buffer afterwards.
    Task CreateAsync(string id, ReadOnlyMemory<byte> record, CancellationToken ct = default);

    // Returns the record, or null when the store holds none under `id`. NetCrypto takes ownership of
    // the returned array and wipes it.
    Task<byte[]?> ReadAsync(string id, CancellationToken ct = default);

    // Deletes and destroys the record. Returns whether one existed.
    Task<bool> DeleteAsync(string id, CancellationToken ct = default);
}

// Opaque, durable references. The application stores them next to its credentials.
public readonly record struct BbsHolderSecretReference(string Value);    // "hbs-" + 32 lowercase hex
public readonly record struct BbsHolderIssuanceReference(string Value);  // "hbi-" + 32 lowercase hex

// Custody service. Built-in implementation: BbsHolderBindingCustody(IBbsHolderStateStore store).
public interface IBbsHolderBindingCustody
{
    bool IsAvailable { get; }
    Task<BbsHolderSecretReference> CreateSecretAsync(CancellationToken ct = default);
    Task<IBbsStoredHolderBindingCommitment> CreateCommitmentAsync(
        BbsHolderSecretReference secret, CancellationToken ct = default);
    Task<IBbsStoredHolderBindingCommitment> OpenCommitmentAsync(
        BbsHolderSecretReference secret, BbsHolderIssuanceReference issuance, CancellationToken ct = default);
    Task<bool> DeleteCommitmentAsync(BbsHolderIssuanceReference issuance, CancellationToken ct = default);
    Task<bool> DeleteSecretAsync(BbsHolderSecretReference secret, CancellationToken ct = default);
}

// A live issuance handle that also names its durable state. It is an IBbsHolderBindingCommitment, so
// the existing VerifyHolderBindingSignature and DeriveHolderBindingProof accept it unchanged.
public interface IBbsStoredHolderBindingCommitment : IBbsHolderBindingCommitment
{
    BbsHolderSecretReference Secret { get; }
    BbsHolderIssuanceReference Reference { get; }
}

// Reference store for tests and development. Not for production; lost at process exit.
public sealed class InMemoryBbsHolderStateStore : IBbsHolderStateStore, IDisposable;
```

The holder flow then becomes:

1. Once per wallet: `CreateSecretAsync()`, and save the returned reference.
2. Per issuance: `CreateCommitmentAsync(secret)`, send `CommitmentWithProof` to the issuer, verify the
   blind signature on receipt with `VerifyHolderBindingSignature`, and save `commitment.Reference` with
   the credential.
3. After a restart: `OpenCommitmentAsync(secret, issuance)`, re-verify, then `DeriveHolderBindingProof`.

credentials-dotnet holds only the two reference strings and the public credential data. It never sees
the secret, the blinding factor or the record bytes, and it calls no Blind BBS primitive directly.

### 2.2 Association

- An issuance record carries the id of the holder secret it was created under.
- `OpenCommitmentAsync` reads both records. If the issuance names a different secret, the call throws
  `KeyNotFoundException`. This is the existing key-store rule for an alias that holds a different key
  instance.
- `CreateCommitmentAsync` and `OpenCommitmentAsync` read the secret record on every call. Deleting the
  secret therefore stops any further issuance from being created or opened under it.
- A different issuance under the right secret opens, because it is a real issuance of that holder. It
  is then rejected cryptographically: `VerifyHolderBindingSignature` returns `false` for the other
  credential, and a proof derived from it fails `VerifyHolderBindingProof`. Tests cover both.
- Reference prefixes keep the two id spaces apart. A secret id can never be passed where an issuance id
  is expected, so `DeleteCommitmentAsync` cannot delete a holder secret.

### 2.3 Disposal and deletion

- **Dispose** wipes the in-memory copies a handle holds. A stored commitment owns its own copy of the
  holder secret and wipes it too. Persisted records are unaffected.
- **Delete** removes the persisted record through the store. A handle that is already open keeps
  working until it is disposed. This is documented, not hidden.
- **Deleting the secret** ends custody for every issuance under it: none can be created or opened.
  Issuance records are not cascaded, because the store has no listing operation. The application
  deletes them by reference. On their own they cannot be used to present.
- Deletes need no native library, so state can still be cleaned up on a machine without BBS.

### 2.4 Record format v1 (private to NetCrypto, stable across versions)

| Field | Secret record | Issuance record |
|---|---|---|
| Magic `NCHB` | 4 | 4 |
| Version `1` | 1 | 1 |
| Kind (`1` secret, `2` issuance) | 1 | 1 |
| Own id (16 random bytes) | 16 | 16 |
| Holder secret id | — | 16 |
| Commitment with proof (public) | — | 144 |
| Secret material | 32 (holder secret) | 32 (blinding factor) |
| **Total** | **54** | **214** |

On every read, NetCrypto treats the record as untrusted input (NFR-6). It checks the exact length for
the kind, the magic, the version, the kind, the embedded id against the requested id (this catches a
swapped record), and for an issuance the embedded secret id. A record that fails any check is
`KeyStoreException(Unavailable)`. Committed golden v1 records pin the format, so a later version that
cannot open today's records fails CI.

Records hold the secret in plaintext. **Protecting them at rest is the store's job**, and the store
contract says so: OS keychain, DPAPI, an encrypted database, or a KMS-wrapped secret store. A store
can add envelope encryption as a decorator without any NetCrypto change.

### 2.5 Errors (portable, mirrors `KeyInstanceSigner`)

| Case | Result |
|---|---|
| `default` or malformed reference | `ArgumentException` naming the parameter; no caller text echoed |
| No record, deleted record, or issuance under another secret | `KeyNotFoundException` |
| Record fails a v1 check | `KeyStoreException(Unavailable)` |
| Store throws `KeyStoreException` | passes through, same instance |
| Store throws `OperationCanceledException` while the caller's token is cancelled | passes through |
| Store throws anything else | `KeyStoreException(Unavailable)` with the store's exception as `InnerException` |
| Native holder binding absent (create and open) | `BbsUnavailableException` with an inner exception |

Order of checks: arguments, then availability, then the token, then the store. Once the store accepts
a create, the call returns its result and does not report cancellation. A create that fails
ambiguously may leave a record under an id the caller never received. This is documented; the store
can find such records because they describe themselves.

### 2.6 Memory hygiene (FR-18)

- The record passed to `CreateAsync` is a pinned buffer, wiped once the store's task completes,
  whether it succeeds or fails.
- The array returned by `ReadAsync` is wiped after parsing, on success and on every rejection path.
- Live handles keep using the existing pinned `BbsSecretBuffer`. The in-memory store keeps pinned
  copies and wipes them on delete and on dispose.

### 2.7 DI (FR-9)

`AddNetCrypto()` adds `TryAddTransient<IBbsHolderBindingCustody>`, resolving `IBbsHolderStateStore`
from the container. The application supplies the backend by registering its store, before or after
`AddNetCrypto()`. Without a store, resolving custody throws the container's `InvalidOperationException`.
An explicit custody registration takes precedence, and custody never disposes the store.

### 2.8 Rejected alternatives

- **NetCrypto seals records with an X25519 key held in an `ICapableKeyStore`** (an HPKE-style envelope;
  the open path is `DeriveSharedSecretAsync`). The backend would then hold only ciphertext, and the
  custody root would stay in the HSM or KMS. That is a new composed construction, and it would need its
  own FR, its own published vectors (RFC 9180) and its own adversarial pass. It also makes every open
  depend on a key store. It can be added later as a sealing `IBbsHolderStateStore` decorator without
  changing this API. **This is the decision most worth your review.** See Q1.
- **Add holder-state members to `ICapableKeyStore`.** That interface's defining property is that it has
  no export path, and a holder-state read returns secret material. A third-party key store can still
  implement `IBbsHolderStateStore` on the same class.
- **Export and import of handle bytes.** This would hand raw secrets to credentials-dotnet, which the
  issue rules out.
- **Durable custody as new members on `IBbsHolderBindingProvider`.** Every custom provider would have to
  implement persistence. A separate service keeps the crypto interface unchanged.

### 2.9 Pseudonym state (#36), added at approval

The pseudonym profile has three pieces of private state:

- the long-lived prover nym secret (`IBbsPseudonymSecret`);
- each issuance's commitment, with its blinding factor and an optional holder-binding secret
  (`IBbsPseudonymCommitment`);
- the finalized credential (`IBbsPseudonymCredential`). Its finalized nym is derived from the prover nym
  and the issuer's entropy, and it also carries public snapshots of the key, signature, header and
  messages.

NetCrypto persists the first two, exactly as for holder binding. It does **not** persist the finalized
credential. After a restart the caller reopens the commitment and calls the existing
`VerifyAndFinalizePseudonym` again with the public credential data and the issuer entropy it already
received and kept. Finalization is deterministic, so the pseudonym for a given verifier context is the
same across restarts (a test pins this). Every reopen also re-verifies the signature, which is the
receipt check the PRD recommends before presentation from untrusted storage. Storing the finalized nym
would instead put the issuer messages (up to 4096) and the header (up to 1 MiB) into a secret record,
and skip that check.

```csharp
public readonly record struct BbsPseudonymSecretReference(string Value);    // "pns-" + 32 lowercase hex
public readonly record struct BbsPseudonymIssuanceReference(string Value);  // "pni-" + 32 lowercase hex

public interface IBbsPseudonymCustody : IBbsHolderBindingCustody          // mirrors IBbsPseudonymProvider
{
    bool IsPseudonymAvailable { get; }
    Task<BbsPseudonymSecretReference> CreatePseudonymSecretAsync(CancellationToken ct = default);
    Task<IBbsStoredPseudonymCommitment> CreatePseudonymCommitmentAsync(BbsPseudonymSecretReference secret,
        BbsHolderBindingSecretReference? holderBinding = null, CancellationToken ct = default);
    Task<IBbsStoredPseudonymCommitment> OpenPseudonymCommitmentAsync(BbsPseudonymSecretReference secret,
        BbsPseudonymIssuanceReference issuance, BbsHolderBindingSecretReference? holderBinding = null,
        CancellationToken ct = default);
    Task<bool> DeletePseudonymCommitmentAsync(BbsPseudonymIssuanceReference issuance, CancellationToken ct = default);
    Task<bool> DeletePseudonymSecretAsync(BbsPseudonymSecretReference secret, CancellationToken ct = default);
}

public interface IBbsStoredPseudonymCommitment : IBbsPseudonymCommitment
{
    BbsPseudonymSecretReference Secret { get; }
    BbsHolderBindingSecretReference? HolderBinding { get; }
    BbsPseudonymIssuanceReference Reference { get; }
}
```

The built-in `BbsHolderStateCustody(IBbsHolderStateStore)` implements both interfaces, and DI registers
both. To keep the existing type names, the holder-binding references are renamed
`BbsHolderBindingSecretReference` and `BbsHolderBindingIssuanceReference`. The holder-binding
interfaces gain `IsHolderBindingAvailable`, matching the provider, in place of `IsAvailable`.

Association: the pseudonym issuance record names its nym secret and, for the holder-binding profile,
its holder secret. Reopening needs exactly those references. A wrong nym secret, a wrong holder secret,
a holder reference supplied for the plain profile, or one omitted for the holder-binding profile is
`KeyNotFoundException`. Every secret record the issuance names must still exist.

Lifetime: a stored commitment owns its copies of the secrets and wipes them on disposal. A
holder-binding credential finalized from it uses that owned holder copy, which is the provider's
existing rule that the holder secret must stay live. So keep the stored commitment live while you
derive from such a credential. This is documented.

Records v1 add two kinds:

| Field | Pseudonym secret (kind 3) | Pseudonym issuance (kind 4) |
|---|---|---|
| Header (magic, version, kind) | 6 | 6 |
| Own id | 16 | 16 |
| Nym secret id | — | 16 |
| Profile (`0` or `1`) | — | 1 |
| Holder secret id (profile `1` only) | — | 16 |
| Commitment with proof | — | 144 (profile 0) / 176 (profile 1) |
| Secret material | 32 (nym) | 32 (blinding factor) |
| **Total** | **54** | **215 / 263** |

On read, scalars follow the native decoders (L56). The nym secret and both blinding factors must be
canonical (below the BLS12-381 group order `r`) and nonzero, or the record is
`KeyStoreException(Unavailable)`. The holder-binding secret is a hashed message, so any 32 bytes are
valid.

## 3. Scope

In scope: everything in §2, the sample, the docs, the PRD and the CHANGELOG.

Out of scope, stated so the owner can object:

- ~~Pseudonym (#36) state durability~~: moved into scope by the owner. See §2.9 and L63.
- Idempotent create with receipts, record listing, cascade delete, and a production store.
- Custody handles for custom `IBbsHolderBindingProvider` implementations. The handles are built-in
  handles, as the existing ones are.

No native (Rust) change: every export the design needs already exists.

## 4. Work items

- [x] Branch and worktree created before the first edit.
- [x] Read #141, #35, PR #136, FR-5 item 10, the handle classes, the provider, the DI wiring, and
      L35, L38, L42, L47, L56, L57 and L59 to L62.
- [x] **Approval gate**: approved on 2026-12-14 (Q1 plaintext, Q2 pseudonym in scope, Q3 as planned).
- [ ] `src/`: the two reference types (validated on `init`, as in L11); `IBbsHolderStateStore`;
      `IBbsHolderBindingCustody`; `IBbsStoredHolderBindingCommitment`; `BbsHolderBindingCustody`; the
      internal v1 record codec; `InMemoryBbsHolderStateStore`; the handle refactor so a stored
      commitment owns and wipes its secret copy; the DI registration; and `PublicAPI.Unshipped.txt`.
- [ ] Tests, in-process: a round trip through a new custody instance over the same store (the
      existing "restart" stand-in), the association rules, the deletion rules, the full v1 integrity
      matrix with one case per check, the hygiene observations on both buffers, cancellation and the
      order of checks, the store-fault classification, a sweep of the three NFR-3 input families on
      both references, the DI matrix (both registration orders, override, missing store, ownership),
      BBS-absent behavior (create and open throw, deletes work), and the golden v1 records.
- [ ] Test, fresh process (the issue's acceptance): the test assembly gets a small entry point
      (`GenerateProgramFile=false`) that runs `issue` or `present` against a test-only directory store.
      The xunit test starts it twice as separate `dotnet` processes. `issue` creates secrets A and B and
      issuances 1 and 2 under A, has a `CapableInMemoryKeyStore` issuer blind-sign issuance 1, verifies
      on receipt, and writes only public data to disk. `present` reopens (A, 1), re-verifies, derives and
      verifies the proof. It then shows that (B, 1) is `KeyNotFoundException`, that (A, 2) fails both
      receipt verification and proof verification, and that deletion is enforced. A control run of
      `present` against an empty directory must fail, so the test cannot pass vacuously. Fallback if
      the entry point clashes with VSTest: a separate probe project under `tests/`.
- [ ] Sample (FR-17): a new section in `NetCrypto.Samples.Bbs` for durable custody over
      `InMemoryBbsHolderStateStore`, with a restart stand-in, and its unavailable path for
      `--expect-baseline-only`. The API coverage check passes.
- [ ] Docs: PRD FR-5 item 10 and its acceptance criterion, FR-9, FR-18 and NFR-6; the README
      "Blind BBS holder binding" section, replacing the single-process paragraph and adding the
      store-implementer contract; the CHANGELOG `[Unreleased]` entry.
- [ ] Gates: `dotnet build -warnaserror`; the full suite with native present; the suite with
      `Category!=NativeFFI` and no native library; every sample; the API coverage check; the
      `input-validation-sweep` skill; the `adversarial-pass` skill run by an independent agent; each
      integrity and association check proven genuine by mutating it and watching its test fail at the
      intended assertion; plan links checked against the branch tree (L60).
- [ ] Commit on the branch, push, and open a PR to `main` with `Refs #141`. Check
      `closingIssuesReferences` (L47). The owner merges.

## 5. Questions for the owner

- **Q1, persistence model.** Recommended: §2 as written. The store receives opaque records that contain
  the secrets, and protecting them at rest is the store's responsibility. The alternative is for
  NetCrypto to seal records under a key-store X25519 key (§2.8). That is stronger at rest, but it is a
  new construction with its own FR and vectors, and it would roughly double the change.
- **Q2, pseudonym durability.** Can pseudonym state durability go to a follow-up issue, or should it
  join this PR?
- **Q3, finish line.** Push and open the PR to `main`, with the owner merging. Is that right?

## 6. Acceptance evidence (filled in during implementation)

_Pending._

## 7. Review

_Pending._
