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
- [x] `src/`: four validated reference types (L11 `init` validation), `IBbsHolderStateStore`,
      `IBbsHolderBindingCustody`, `IBbsPseudonymCustody`, the two stored-commitment interfaces,
      `BbsHolderStateCustody`, the internal v1 record codec, `InMemoryBbsHolderStateStore`, handle
      ownership in `BbsHolderBindingCommitment` and `BbsPseudonymCommitment`, the DI registration, and
      `PublicAPI.Unshipped.txt`. Ids come from `Guid.NewGuid()`, because FR-23 keeps the platform
      generator behind `DefaultRandomSource` (the wiring test caught a `RandomNumberGenerator` call).
- [x] Tests, in-process: `BbsHolderBindingCustodyTests`, `BbsPseudonymCustodyTests`,
      `BbsHolderStateRecordTests` (the integrity matrix), `BbsHolderStateReferenceTests` (the
      references and the in-memory store, no native library needed), the DI tests in
      `ServiceCollectionExtensionsTests`, BBS-absent and blind-only tests in `BbsUnavailableTests`, and
      `BbsHolderStateGoldenTests` over the committed `Crypto/Vectors/bbs-holder-state-v1.json`.
- [x] Test, fresh process: `BbsHolderStateProcessTests` runs `dotnet exec NetCrypto.Tests.dll
      holder-state-probe issue|present <dir>` through `Program.cs`, with `GenerateProgramFile=false`.
      VSTest was unaffected, so the fallback probe project was not needed. The control run against the
      public data without records exits 1 with `KeyNotFoundException`.
- [x] Sample (FR-17): section 13 of `NetCrypto.Samples.Bbs`, over a `SealedHolderStateStore`
      (AES-256-GCM, id as associated data) wrapping `InMemoryBbsHolderStateStore`. It covers holder
      binding, pseudonyms, association and deletion, plus the baseline-only and blind-only paths.
- [x] Docs: PRD FR-5 item 10 and 11 wording, new item 12 and its acceptance criterion, FR-9 text and
      criterion, FR-18 rule 7, and an NFR-6 paragraph; the README "Durable holder state" section and
      its cross-links; the CHANGELOG `[Unreleased]` entry.
- [x] Gates: see §6. The adversarial pass is recorded in §7.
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

## 6. Acceptance evidence

All runs on macOS arm64, .NET 10 SDK, worktree `/private/tmp/netcrypto-2.0.0-issue-141`, at `e24b4be`
unless noted.

- **Build:** `dotnet build NetCrypto.sln -c Release -warnaserror`, with 0 warnings and 0 errors.
- **Full suite, native present (CI filter `Category!=BbsAbsent`):** NetCrypto.Tests 3,679 passed,
  NetCrypto.ExternalStore.Tests 49 passed, 0 failed.
- **Fresh process (the issue's acceptance):** `BbsHolderStateProcessTests` passed. A manual run of both
  phases printed `issued pid=68848`, then 20 PASS lines and `presented pid=68849 issuer-pid=68848`.
  The PASS lines cover: the reopened issuance verifies the stored credential; the presentation
  verifies; another holder secret is refused; another holder's issuance is refused; a sibling
  issuance fails receipt and proof verification; both pseudonym profiles finalize again with
  unchanged pseudonyms and verify; a missing or wrong holder reference on a bound pseudonym is
  refused; deleted state stays deleted.
- **No-native leg** (test and sample outputs copied to a scratch directory without the dylib,
  `--filter Category!=NativeFFI`): 3,100 passed, 1 failed. The failure is
  `AesCbcHmacCipherTests.DecryptSource_…`, which walks up from its output directory to find the
  repository's `src/`; the scratch copy has none, and the test passed in-tree. The BBS sample exits 0
  through its BBS-absent path.
- **Blind-only leg** (native library built from `61b5e8f`): the sample with `--expect-blind-only`
  exits 0, and section 13 runs holder-binding custody and reports pseudonyms unavailable.
  `BbsPseudonymUnavailableTests` with `NETCRYPTO_EXPECT_BLIND_ONLY=1`: 3 passed.
- **Baseline-only leg** (native library from `40b1232`): the sample with `--expect-baseline-only` exits
  0, and section 13 reports `BbsUnavailableException` caused by `EntryPointNotFoundException`.
- **Every sample** exits 0. **API coverage check:** OK.
- **Mutation proof** (script `mutate.py` in the session scratchpad; each mutant removes or weakens one
  check, rebuilds, and runs the custody, record, process and DI tests): 37 of 37 killed. The first
  run left one survivor, "a stored commitment disposes its owned secret": the test observed the
  already-disposed blinding factor, not the secret. The test now reads the owned secret through an
  internal accessor, and that mutant is killed. The three NFR-6.3 fixes and the refused-handle
  disposal each have a test that fails with the fix reverted. The first try at the returned-array
  mutant was killed for the wrong reason, because it also wiped the array it then used. It was
  re-run as "return the store's array without copying or wiping", which fails exactly the two
  intended tests.
- **Input-validation sweep:** every public member that takes a reference, an id or a store has a
  parameter-named test for absent, wrong-shape and structurally-valid-but-wrong input. The sweep added
  `WithParameterName("id")` to the in-memory store's null-id tests. No allow-list.

## 7. Review

### Adversarial pass, round 1 (independent agent, worktree at `317dc1b`)

The agent wrote 28 exploit tests and a memory-scanning harness and ran them. The record codec held:
6,802 crafted records, every bit flip, 9,000 random records and every cross-kind forgery produced
only the documented exceptions, and no bad header, id or scalar was accepted. Findings and outcomes:

| # | Finding | Outcome |
|---|---|---|
| F1 | Store-returned arrays were validated, and then copied after a later `await`, so a store could swap validated bytes (TOCTOU). | Fixed in `e24b4be`: custody copies into its own pinned buffer and wipes the store's array at once. The agent's exploits pass at the fix. |
| F2 | The live handle was built from the buffer already lent to `CreateAsync`, so an in-place sealer changed the handle. | Fixed in `e24b4be`: the handle is built before the store call and disposed if the store refuses. |
| F3 | `CryptographicException` from a native generation failure was not documented on the create members. | Documented in `fd84114`. |
| F4 | `InMemoryBbsHolderStateStore.CreateAsync` dropped an unwiped pinned copy when interrupted on its lock. | Fixed in `fd84114` with `UninterruptibleLock`. Regression test proven by mutation. |
| F5 | Unpinned arrays from `ReadAsync` can leave GC-relocated copies. | The window shrank with F1. The contract now asks for pinned arrays, and the sample returns one. Copies a store makes itself stay outside NetCrypto's control (FR-18 rule 7). |
| F6 | DI let a scope dispose a disposable singleton custody override, and disposed a transient one twice. | Fixed in `fd84114` with a non-owning `BbsHolderBindingCustodyView`. Regression tests proven by mutation. |
| F7 | Open does not prove that secret, blinding factor and commitment belong together. Proof generation does not check the signature. | Documented: verify the stored credential with the reopened handle before deriving. No consistency export exists, and pseudonym finalization already re-verifies. A bad state still fails closed at the verifier. |
| F8 | PRD and README still described single-process state, and there was no CHANGELOG entry. | Already fixed in `e24b4be` (the pass ran on `317dc1b`). |

Wording notes applied: provider docs now list `ObjectDisposedException`, and the sample says it gives
no rollback protection. Not changed: the `ObjectDisposedException` message names the internal
`BbsSecretBuffer` owner type. That behavior predates this change (#35) and is shared with the
in-process handles.

Attacks that found nothing: association and kind confusion, including references smuggled through
`Unsafe.As`; use-after-delete and use-after-dispose; 120 exception-classification cases; wipes on
every path; reference parsing (non-ASCII digits, surrogates, NUL, 1 MB); 400 parallel operations and
`Dispose` races; DI ordering and scoping; the sealing sample against moved, truncated and extended
blobs.

### Adversarial pass, round 2 (same agent, `fd84114`, bounded to the fixes)

No new `src/` defect. Every round-1 exploit now gets the documented outcome:

- 0 of 10,039 racing opens got an unvalidated blind.
- A live handle equals what was persisted under in-place sealing.
- An interrupted in-memory create adds the record and leaves the interrupt pending.
- DI disposes each override exactly once across 9 lifetime combinations.
- Owned-copy memory scans find 0 stray secrets on every path, against 1 in the control.

The attacks on the new code found nothing: `Own` at 263 and 264 bytes and 64 MiB; `CommitAsync`
across 24 fault cases; view forwarding; the uninterruptible lock against interrupts and `Dispose`.
Two shipped sentences were false for specific inputs, and both were corrected in docs only:

- The README Errors bullet left out OCE passing through on the caller's cancellation and
  `CryptographicException`.
- The FR-9 criterion said `IBbsHolderBindingCustody` "resolves to" an explicit pseudonym custody.
  A disposable one resolves to a non-owning view.

Wording notes applied: "resolves through"; the `Own` summary; "one per secret and one per issuance";
the magic in the README's check list; the profile byte only for pseudonym issuances; "reads the secret
records it names on that call"; NFR-6 "whatever the copy captures". Under L43 the pass stops here:
round 2 found no `src/` defect and no false claim that needed a code change.

### Outcome

The issue's acceptance is met by `BbsHolderStateProcessTests`:

- one process issues and verifies;
- a fresh process reopens the state from references and public data alone, presents and verifies;
- that process rejects a different holder secret and a different issuance reference;
- it shows deletion holds.

Pseudonym durability, added at approval, is covered the same way, and its pseudonyms stay stable
across processes. credentials-dotnet needs only `IBbsPseudonymCustody` or `IBbsHolderBindingCustody`
and the reference strings. It never handles raw secret bytes or calls a Blind BBS primitive for custody.

Left as is, with reasons:

- No native consistency check between secret, blinding factor and commitment: no export exists, and
  the documented re-verification closes the gap.
- The `ObjectDisposedException` message naming an internal type: pre-existing since #35.
- Rollback of sealed records: the store's concern, documented in the sample.

## 8. External review 1 (PR #148, moisesja, COMMENTED on `375b83c`)

[Review 6352388154](https://github.com/OpaqAI/crypto-dotnet/pull/148#pullrequestreview-6352388154): two
public API claims to fix and one missing round-trip assertion. No inline comments, all six checks green on
`375b83c`. I checked each finding against `375b83c` before changing anything, and none was refuted.

| # | Finding | Verdict | Evidence on `375b83c` |
|---|---|---|---|
| R1 | `DeleteHolderBindingCommitmentAsync` says "The credential can then no longer be presented", but a live handle still presents | **Valid** (false claim) | `IBbsHolderStateCustody.cs:83`. The interface remarks, PRD FR-5 item 12 and the README already say a handle opened earlier keeps working. `BbsHolderBindingCustodyTests.cs:100` checks only the signature after deletion. |
| R2 | Pseudonym docs say each reopen verifies the signature, but `OpenPseudonymCommitmentAsync` takes none | **Valid** (false claim) | `IBbsHolderStateCustody.cs:108` "Each reopen therefore also verifies the signature again"; `netcrypto-prd.md:472` "every reopen re-verifies"; `:484` "pseudonym finalization re-verifies by itself"; F7 in §7 repeated it. The caller's `VerifyAndFinalizePseudonym` call verifies, and only if its `null` is checked (`BbsPseudonymCustodyTests.cs:87`). The README never says to keep a reopened `HolderBindingPseudonym` commitment live through derivation (`:138–142` shows derivation throws once it is disposed). |
| R3 | The pseudonym round trip never compares `CommitmentWithProof` | **Valid** (test gap) | `BbsPseudonymCustodyTests.cs:36–52` captures no commitment. Finalization does not read it, so no pseudonym test reaches `BbsHolderStateCustody.cs:258`. The v1 fixture and process tests do not compare either kind's reopened commitment with the stored bytes. |

Work items (all done):

- [x] R1: correct the summary of `DeleteHolderBindingCommitmentAsync`. Check every other delete summary,
  the remarks, the PRD, the README and the sample for the same claim (L42). Say that deletion is not
  revocation. (`dc225ae`)
- [x] R1 test: after both records are gone, derive with the live handle and verify the proof. (`dc225ae`)
- [x] R2: say that opening does not verify the signature, and that the caller verifies by calling
  `VerifyAndFinalizePseudonym` and using the credential only when it is not `null`. Done in the
  `IBbsPseudonymCustody` remarks, in `OpenPseudonymCommitmentAsync` and in PRD FR-5 item 12.
  (`dc225ae`, corrected in `989bdea`)
- [x] R2: in the README, say to keep a `HolderBindingPseudonym` commitment handle undisposed through
  derivation. (`dc225ae`; `989bdea` adds created handles)
- [x] R3 test: compare the commitment before and after reopening, byte for byte, for both profiles.
  (`5d15c6c`)
- [x] R3, beyond the review: a v1 fixture test compares each reopened issuance's commitment with the
  documented offsets. (`5d15c6c`)
- [x] Revert proofs (below).
- [x] L62 gate: two rounds (below).
- [x] Verify (below), push to the PR head, and reply on the PR.

**Fixes**

- **R1.** All four delete summaries now say what deletion stops and that handles already in memory are
  unaffected. The two issuance deletes also say "deletion does not revoke the credential". The interface
  remarks, the FR-5 bullet on disposal and deletion, the README and the sample comment say the same.
- **R2.** Opening checks the records but not the issuer's signature, and `VerifyAndFinalizePseudonym`
  is the verification. `null` means the signature did not verify, and the credential is used only when
  the call returns one. A `HolderBindingPseudonym` handle, created or reopened, stays undisposed through
  derivation. F7 in §7 said "pseudonym finalization already re-verifies". That holds only when the
  caller makes the call and checks its result.
- **R3.** The round trip captures `CommitmentWithProof` before disposal and compares it after reopening.
  The new v1 fixture test fixes the reader to the documented offsets (38/144, 39/144, 55/176). It is
  the only test that kills a mutant that masks the commitment the same way on write and read.

**Revert proofs** (each restored; `git status` clean afterwards):

| Fix | Mutant | Result |
|---|---|---|
| R3 | The reviewer's: `ReadOnlySpan<byte>.Empty` for the pseudonym commitment at `BbsHolderStateCustody.cs:258` | 3 fail: both round-trip rows and the v1 fixture test, at `Expected reopened/plain.CommitmentWithProof to be equal to …` |
| R3 | The pseudonym commitment read one byte late | the same 3 fail at the same assertions |
| R3 | The holder-binding commitment read at offset 39 | 2 fail: the holder-binding round trip and the v1 fixture test |
| R1 | No `src/` fix to revert, so the new expectation is flipped | fails at `Expected …VerifyHolderBindingProof(…) to be False because M4, but found True`, so the assertion is reached and holds |

**Gate, round 1** (independent agent, worktree `/private/tmp/netcrypto-148-r1-gate` at `5d15c6c`, a
19-test harness): no `src/` defect.

| # | Finding | Class | Outcome |
|---|---|---|---|
| G1 | FR-5 item 12 said the pseudonym finalize call closes the read-check gap. It covers the secrets and the blinding factor; neither verification reads the stored commitment (a sibling's, zero or random commitment opens, finalizes and presents) | false claim | Fixed in `989bdea`: PRD, README and `OpenPseudonymCommitmentAsync` say the commitment is returned as stored and no presentation uses it. No native consistency export exists (F7). |
| G2 | "Opening verifies nothing": opening checks the records | false claim | Fixed in `989bdea`: "checks the records but not the issuer's signature". |
| G3 | Pseudonym create and open were never tested against a store that rewrites buffers. Mutants A (handle rebuilt from the lent buffer), B2 (the store's issuance array kept) and K2 (the store's nym array kept) survived the full suite | test gap | Fixed in `d0d157f`. A is killed by both rows of the scrambling-store theory, at the commitment comparison. B2 is killed by the returned-array test at the commitment comparison. K2 is killed by the same test at `credential not to be <null>`. |
| G4 | A stale test reason ("reopening re-verifies") | wording | Fixed in `d0d157f`. |
| G5 | The README lifetime rule named only reopened handles | wording | Fixed in `989bdea`. |

Attacks that found nothing:
- Deletion through a second custody instance and through a second directory store.
- Every delete order, for created and opened handles and their credentials, in both profiles.
- 33 finalize mismatches per profile. All give `null`; only shape errors throw, as documented.
- 40 fresh reopen and finalize runs per profile, never `null`.
- Handle lifetime in both profiles.
- The doc-consistency `git grep`.

**Gate, round 2** (same agent, at `d0d157f`, bounded to `989bdea` and `d0d157f`): **no `src/` defect
and no false claim.** Every new sentence held on every path:
- A replaced secret or blind fails both verifications.
- A replaced commitment opens, verifies and presents, and is returned as stored.
- Every mutation of every record the pseudonym open reads is refused.

Under L43 the gate stops here. The test gaps it found were applied directly in `b09ffe3`:

| Mutant | Outcome |
|---|---|
| m1, m2: the bound pseudonym open or create skips the holder-record checks | The integrity matrix now pairs every secret record with all four readers; each mutant fails 9 header rows |
| m3: the pseudonym create skips the nym-record checks | 12 rows fail, including the nym scalar rows (`CryptographicException` instead of `KeyStoreException`) |
| m4: pseudonym deletes re-wrap a portable `KeyStoreException` | `StoreFaultsAreClassifiedAtEveryMember` now covers the five pseudonym members, and fails at `to refer to … slow down` |
| m6: `CommitmentWithProof` returns the handle's own array | Both round trips write to a returned commitment and read it again; both pseudonym rows fail |
| m5, m7: custody's own copy of the issuance or holder record not wiped on pseudonym open | Not tested. The buffer is private to custody, and no test can observe it without a seam that exposes custody's copies. The wipes are in `finally` blocks. The holder-binding open has the same limit. |

The FR-5 lifetime sentence also names created handles (wording, `b09ffe3`).

**Verification on `b09ffe3`:**
- Build with `-warnaserror`: 0 warnings, 0 errors.
- `dotnet test NetCrypto.sln -c Release --no-build --filter "Category!=BbsAbsent"`: NetCrypto.Tests
  3,686 passed (3,682 + 4: one fixture test, two theory rows and one fact), ExternalStore.Tests 49 passed.
- All eleven samples exit 0 with no `FAIL`.
- `ApiCoverageCheck`: "API coverage OK".
- Logs: `/private/tmp/claude-501/s/100742295781/scratchpad/pr148-final3/`. Mutant logs:
  `/private/tmp/claude-501/s/100742295781/scratchpad/pr148-r1/`.
