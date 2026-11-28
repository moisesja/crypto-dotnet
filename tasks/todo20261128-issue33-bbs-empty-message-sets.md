# Issue #33 — BBS: accept an empty message list at signing and an empty revealed set at proof generation

- **Issue:** https://github.com/moisesja/crypto-dotnet/issues/33 (no comments at kickoff)
- **Branch:** `feat/bbs-empty-message-sets-issue-33`, created with its worktree
  (`.claude/worktrees/issue-33`) from `origin/main` @ `3d17470`, before any edit
- **Status:** IMPLEMENTED. The owner approved the plan as recommended on 2026-11-28 (relayed by
  the orchestrator; I did not see the owner's message myself): O1 = option (a) with
  `@digitalbazaar/bbs-signatures` 3.1.0; O2 = no version bump; O3 = empty shapes are valid input
  every implementation must accept; O5 = signing nothing with an empty header is allowed; O4 =
  the pre-existing findings stay out of this PR (the orchestrator files them), except the stale
  comment. Sections 1–9 are the plan as approved and are kept as written; where the
  implementation differs, the **Review** section at the end says so and is authoritative.
- **Governing requirements:** PRD FR-5 (BBS provider), FR-7b rules 8, 9, 11 (BBS by reference,
  bounds, output speaks for the advertised key), FR-17 (samples), NFR-3 (input validation),
  NFR-6 (trust boundary), §8 per-release hygiene; lessons L2 (buffer formulas), L4 (success ≠
  validity), L12 (a claimed limitation is a checkable fact), L16 (SemVer axis).

---

## 1. What the change is, in one paragraph

Three managed guards refuse shapes the IETF BBS scheme defines. Remove them, keep every other
guard, and prove the result. **No public signature changes and the Rust crate does not change**:
the native library already accepts every shape (verified by running it, §2.2), and two of the four
provider operations (`Verify`, `VerifyProof`) already accept the empty shapes today and only lack
tests and documentation. The work is therefore mostly evidence and wording: tests against a second
implementation (the draft has no fixture for these shapes, §2.4), a far-end buffer test (§2.5),
and README / XML-doc text that says what a proof revealing nothing does and does not prove (§2.6).

## 2. Evidence gathered (verified against code and by execution, not taken from the issue)

All line numbers are at `3d17470`. Local baseline in this worktree before any change:
`cargo build --release --locked` ok; `dotnet build NetCrypto.sln -c Release -warnaserror` 0
warnings / 0 errors; `dotnet test --filter "Category!=BbsAbsent"` 1375 + 21 passed, 0 failed.

### 2.1 The refusals — the issue is right about two and incomplete about the third

| Where | Guard | Issue's claim |
|---|---|---|
| `src/NetCrypto/DefaultBbsCryptoProvider.cs:105-106` | `Sign`: `messages.Count == 0` → `ArgumentException("At least one message is required.", "messages")` | correct (was `:106`) |
| `src/NetCrypto/DefaultBbsCryptoProvider.cs:170-171` | `DeriveProof`: `revealedIndices.Count == 0` → `ArgumentException("At least one revealed index is required.", "revealedIndices")` | correct (was `:171`) |
| `src/NetCrypto/CapableInMemoryKeyStore.cs:460-461` | `SignBbsAsync`: `count <= 0` → `ArgumentException("A BBS signature requires at least one message.", "request")` | **incomplete** — the issue says the store "goes through the same provider". It does, but it has its **own** guard that fires first; lifting the provider's guard alone would leave the store refusing. |

Nothing else rejects an empty list or an empty revealed set:

- `Verify` (`:130-150`) and `VerifyProof` (`:214-242`) have no such guard. Run against the
  unmodified build they already return `true` for a zero-message signature and for proofs with
  an empty disclosed set (including ones made by the second implementation, §2.4).
- `DeriveProof` over zero messages has no guard of its own; it was unreachable only because a
  non-empty index list can never be in range of an empty message list.
- `ZkryptiumNative.EncodeMessages` / `EncodeIndices` encode an empty list as the 4-byte count `0`;
  `native/zkryptium-ffi/src/lib.rs` `decode_*` accept it and map it to `None` (`:201`, `:235`,
  `:290-291`, `:347-348`); zkryptium 0.6.1 turns `None` into `&[]` (`signature.rs:115,150`,
  `proof.rs:165-166,315-316`).
- Request types and capability metadata: `KeyBbsSignRequest` validates nothing itself; its XML doc
  says "Must contain at least one message" (`KeyStoreRequests.cs:89`) and
  `ICapableKeyStore.SignBbsAsync` documents "the message set is empty" as an `ArgumentException`
  (`ICapableKeyStore.cs:230`). `KeyStoreCapability` carries no minimum message count — only
  `MaxInputBytes`, plus the store's internal 4096-message cap.
- Tests that pin the old refusals and must flip: `DefaultBbsCryptoProviderTests.cs:241-247`
  (`Sign_EmptyMessages_ThrowsArgumentException`) and `BbsByReferenceTests.cs:178-188`
  (`AnEmptyMessageSet_IsAParameterFault`). No test pins `DeriveProof`'s empty-reveal refusal.

### 2.2 The native side accepts all four operations in both shapes (executed, not read)

A scratch harness (Python `ctypes`, outside the repository) loaded the `libzkryptium_ffi.dylib`
built from this worktree and called the C ABI directly with the draft-10 §8.4.1 key pair. It
first reproduced the draft's §8.4.4.1 single-message signature bytes, then:

| Shape | `bbs_sign` | `bbs_verify` | `bbs_proof_gen` | `bbs_proof_verify` |
|---|---|---|---|---|
| zero messages, with and without header | rc 0, 80 bytes, deterministic | rc 0; −1 for an extra message, for `[""]`, for another header | rc 0, 272 bytes (L=0, R=0), with and without `ph` | rc 0; −1 for another `ph`, another header, another key, or a claimed message |
| L ∈ {1, 2, 3, 10} messages, nothing revealed | (ordinary) | (ordinary) | rc 0, exactly `272 + 32·L` bytes | rc 0; −1 for another `ph`, a claimed message, or a truncated proof |

Zero messages is not one message of zero length: `Verify(sig over [], [""])` is false.

### 2.3 Relaxed guard, not an API change

No public signature has to change. `VerifyProof` does not need the total message count as an
argument: draft-10 §3.5.4 derives it from the proof itself — `U = (len(proof) − 272) / 32`
undisclosed messages plus `R = len(disclosed_indexes)` — and zkryptium does the same
(`proof.rs:320-321`). With nothing revealed, `L = (len(proof) − 272) / 32`. `PublicAPI.Shipped.txt`
and `PublicAPI.Unshipped.txt` are untouched. What does change is the **documented contract** of
two public interfaces other people may implement (`IBbsCryptoProvider`, `ICapableKeyStore`) —
owner decision O3.

### 2.4 What the results can be checked against — the draft has no fixture for either shape

The README pins `draft-irtf-cfrg-bbs-signatures-10`. I read that revision
(`https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-10.txt`, SHA-256
`8a343b4b…cf41`). Its BLS12-381-SHA-256 fixtures are:

| Section | Fixture | Messages | Disclosed |
|---|---|---|---|
| §8.4.4.1 / §8.4.4.2 | valid single / multi-message signature | 1 / 10 | — |
| §8.4.5.1 | valid single message proof | 1 | `[0]` |
| §8.4.5.2 | all messages disclosed | 10 | `[0..9]` |
| §8.4.5.3 | some messages disclosed | 10 | `[0,2,4,6]` |
| D.2.1.1–D.2.1.7 | no header; modified / extra / missing / reordered message; wrong key; wrong header | 1–10 | — |
| D.2.2.1 / D.2.2.2 | no header proof / no presentation header proof | 10 | `[0,2,4,6]` |

**None signs zero messages and none discloses an empty set** (same for the SHAKE-256 suite). The
machine-readable fixture set the draft is generated from (`decentralized-identity/bbs-signature`,
`tooling/fixtures/fixture_data/bls12-381-sha-256/`: `signature001–010`, `proof001–015`) has the
same gap: every signature has ≥ 1 message and every proof ≥ 1 disclosed index. (The copy zkryptium
0.6.1 bundles is byte-identical to that repository's `main` — all 25 git blob hashes match.) The
W3C `vc-di-bbs` vectors the consumer carries have no empty selective set either (6 selective
indexes in every derived vector).

So **every newly accepted shape needs a second implementation.** Candidates:

| Implementation | Version | Verdict |
|---|---|---|
| **`@digitalbazaar/bbs-signatures`** (JavaScript on `@noble/curves`; the BBS engine of `@digitalbazaar/bbs-2023-cryptosuite`, which dataproofs-dotnet already pins as its reference verifier in `tasks/check-bbs-interop`) | **3.1.0** (the version dataproofs' lockfile resolves) | **Qualified and already run** — see below. |
| MATTR `pairing_crypto` (Rust, the draft editors' library) | v0.4.5 (git tag; not on crates.io) | **Ruled out without running it:** its README says draft-03, none of its 25 bundled SHA-256 fixture files is byte-identical to the draft repository's, and its "valid single message signature" is `88c0eb3b…` where draft-10 §8.4.4.1 is `84773160…`. |

Scratch cross-check, Node 24.18.0, `@noble/curves` 2.4.0 / `@noble/hashes` 2.4.0, macOS arm64:

1. *Qualification against published bytes.* The second implementation derives the §8.4.1 public
   key, reproduces the §8.4.4.1 and §8.4.4.2 signature bytes, and verifies the upstream
   `proof003` fixture. It is an independent implementation of the same draft-10 wire format.
2. *Zero-message signatures are byte-equal* between zkryptium 0.6.1 and the second implementation
   (BBS signing is deterministic), for the §8.4.1 key:
   - header `11223344556677889900aabbccddeeff`:
     `b2400767ba587b79d61fb09630ce03a2e8b3970efad84daca2e8776eab369b47a2a07a97ea066a25257e351fbcc0e16b3ecb1bc9fefd4ef3e7dc9e5921f5e7f2a032d0adb034b8b78e49b5c518c1f89a`
   - no header:
     `933b67aa14d25672fcc081be8524285a5236380b9e39d44a0422b82cbc054acb600dcfc8d3e74796b129908326f293792f786cbf62e561836b2eff5cb38fb2ab7c75409df88d7456e0e521910564fc82`
3. *Both directions, 16 cases* (L ∈ {0, 1, 3, 10} × header / none × `ph` / none): the second
   implementation verifies zkryptium's signature and empty-reveal proof and rejects the proof
   under another presentation header; zkryptium verifies the second implementation's signature
   and empty-reveal proof and rejects another `ph` and a claimed message. 0 failures.
4. The unmodified **managed** `Verify` / `VerifyProof` return `true` for the second
   implementation's zero-message signature and its L=0 and L=10 empty-reveal proofs.

### 2.5 Buffer sizes (lesson L2)

- **Signature:** 80 bytes for any message count including zero (measured at L = 0, 1, 10, 1000).
  `Sign` stack-allocates 80; nothing to change.
- **Proof:** `272 + 32·U`, `U = L − R`. An empty reveal is the **largest** proof for a given `L`
  (`U = L`): measured natively at L = 0, 1, 2, 10, 64, 100, 1000, 4096 → 272, 304, 336, 592, 2320,
  3472, 32272, 131344 bytes, each exactly `272 + 32·L`.
- **Managed buffer:** `144 + 32·(L + 8) = 400 + 32·L` (`DefaultBbsCryptoProvider.cs:194`) — sized
  from the total message count, 128 bytes above the largest possible proof at every `L`,
  including `L = 0` (400 ≥ 272). No floor, so nothing is masked. The FFI refuses a short buffer
  (`lib.rs:299-301`) instead of overrunning it.
- The existing large-end regression reveals one message (`U = L − 1`), so it never exercises the
  maximum. **The plan adds the `U = L` case** and proves it genuine by mutation: shrink the slack
  so the buffer is `272 + 32·(L − 1)`; the existing reveal-one test still passes and the new
  empty-reveal test must fail.

### 2.6 What an empty-reveal proof does and does not prove

`VerifyProof(pk, proof, [], [], ph, header) == true` proves that whoever made the proof knew a
valid BBS signature under `pk` over **that header** and **some list of exactly L messages**, and
made the proof for **that presentation header**. It reveals `L` (draft-10 §5.2: the total is
inferable from the proof size) and the header (§3.3.6: the header is always shown to the verifier).

It does **not** prove:

- anything about message content — no message is disclosed, so the header is the only signed
  content the verifier checks. With an empty header too, a true result means only "this key signed
  some list of L messages". With L = 0, everything attested is in the header;
- who is presenting — BBS has no holder binding. Replay protection comes only from a
  verifier-chosen presentation header (§6.4);
- that two proofs come from the same signature — proofs are unlinkable (§3.3.7); `header`, `ph`
  and `L` are the correlatable values.

**Success ≠ validity** (adversarial-pass checklist; lesson L4). `DeriveProof` does not check the
signature. Executed for the new shapes: `bbs_proof_gen` with `R = 0` returns rc 0 and a
well-formed proof for the wrong messages, for a 3-message signature presented with zero messages,
and for a zero-message signature presented with two messages; each of those proofs then fails
`bbs_proof_verify`. With nothing revealed there is no visible mismatch at all until `VerifyProof`
runs, so the docs must say: call `Verify` before `DeriveProof` (dataproofs-dotnet already does).

One consequence for consumers: the provider used to reject a proof that reveals nothing, which
accidentally backstopped "this disclosure reveals no statement at all". After this change that
policy belongs wholly to the caller. dataproofs-dotnet already enforces it before calling the
provider ("The selective disclosure reveals no statements.").

### 2.7 BBS-absent mode (executed against the unmodified build with no native library)

| Call | Today | After this change |
|---|---|---|
| any provider op with a `null` list | `ArgumentNullException` (null checks run first) | same |
| `Sign(sk, [])`, `Verify(pk, sig, [])`, `DeriveProof(…, [])` over 0 or 3 messages, `VerifyProof(pk, proof, [], [])` | `BbsUnavailableException`, inner `DllNotFoundException` — the availability check runs before every non-null argument check (even a 31-byte key gets `BbsUnavailableException`) | same — the removed guards sat *after* the availability check, so absent mode never reached them |
| `CapableInMemoryKeyStore.SignBbsAsync` with an empty list | `ArgumentException("request")` — the count check precedes the capability lookup | `KeyStoreException(Unsupported)`, exactly like a one-message request today: an empty list is no longer an argument fault, and BBS is not advertised |

Order is unchanged: null → availability → other validation in the provider; argument faults →
capability → provider in the store. A negative or > 4096 `Count` stays an argument fault before
the capability lookup (`CapableKeyStoreHardeningTests.cs:369-388` pins `−5`).

### 2.8 The Rust crate does not change

No source, manifest or lockfile under `native/` is touched, so the shipped binaries are
bit-for-bit what `main` would build and neither CI's host-target build nor the release workflow's
five-RID build is affected. CI still runs `cargo test` and then exercises the new shapes through
P/Invoke on all three OS legs via the managed tests.

### 2.9 The consumer (read-only: `/Users/moises/Projects/dataproofs-dotnet` @ `3e35209`, NetCrypto 1.7.1)

`src/DataProofsDotnet.Rdfc/DataIntegrity/Bbs2023Cryptosuite.cs`:

- `:435-441` — base proof with no non-mandatory statement → its own `ProofGenerationException`
  ("bbs-2023 needs at least one non-mandatory statement: the BBS provider cannot sign an empty
  message list."). Lifting it needs `Sign(sk, [], header)` (`:197`), `SignBbsAsync` with empty
  `Messages` (`:349`, key-store overload) and `Verify(pk, sig, [], header)` (`:466`).
- `:846-851` — empty selective set with mandatory statements → "A mandatory-only disclosure is not
  supported…". Lifting it needs `Verify` over the non-mandatory messages (`:873`, zero or more) and
  `DeriveProof(pk, sig, messages, [], ph, header)` (`:878`).
- `:661` — verification already passes whatever the derived proof carries to `VerifyProof` with no
  guard of its own, so a mandatory-only proof from another implementation reaches
  `VerifyProof(pk, proof, [], [], ph, header)`.

The planned behavior is exactly that set. dataproofs cannot adopt it until a NetCrypto **release**
contains it (it restores 1.7.1 from NuGet) — see §6.

### 2.10 Found on the way, predating this change (not planned here — owner triage, O4)

1. **`VerifyProof` accepts a proof with 1–31 trailing bytes.** zkryptium's `from_bytes` uses
   `chunks_exact(32)` and drops the remainder (`proof.rs:104`); draft-10 §4.2.4.5 step 17 says
   INVALID. Executed: `+1` and `+31` bytes verify, `+32` does not — on ordinary and empty-reveal
   proofs alike. A non-canonical encoding is accepted (the encoding-canonicalization risk dimension).
2. **A proof shorter than 240 bytes makes zkryptium panic** (`proof.rs:88-99`, slice index).
   `catch_unwind` in the FFI turns it into `false`, which is in contract, but Rust's default panic
   hook writes the message and the build machine's source path to the host process's stderr on
   every such call.
3. **`VerifyProof` blames a parameter it does not have.** A `null` element in `revealedMessages`
   throws `ArgumentException` with `ParamName == "messages"` (`ZkryptiumNative.EncodeMessages`),
   an NFR-3 parameter-name defect.
4. The suite pins only the draft's §8.4.1 keygen fixture; the §8.4.4 signature and §8.4.5 proof
   fixtures are not pinned through the public `Sign` / `VerifyProof`.
5. `BbsUnavailableTests.cs:29` carries the pre-L2 proof-size formula in a comment (`176`); I will
   correct the comment when I add tests to that file.

---

## 3. Design

### 3.1 Public API

**No addition, removal or signature change.** Behavior of existing members:

```csharp
// IBbsCryptoProvider / DefaultBbsCryptoProvider — signatures unchanged
byte[] Sign(ReadOnlySpan<byte> privateKey, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default);
//   messages may now be empty: an 80-byte signature over the header alone.
bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default);
//   already accepts an empty list; now documented and tested.
byte[] DeriveProof(ReadOnlySpan<byte> publicKey, byte[] signature, IReadOnlyList<byte[]> messages,
    IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader, ReadOnlySpan<byte> header = default);
//   revealedIndices may now be empty, over zero or more messages: a proof of 272 + 32·messages.Count bytes.
bool VerifyProof(ReadOnlySpan<byte> publicKey, byte[] proof, IReadOnlyList<byte[]> revealedMessages,
    IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader, ReadOnlySpan<byte> header = default);
//   already accepts empty lists; now documented and tested.

// ICapableKeyStore / CapableInMemoryKeyStore — signature unchanged
Task<byte[]> SignBbsAsync(KeyBbsSignRequest request, CancellationToken ct = default);
//   request.Messages may now be empty.
```

### 3.2 Source changes (three guards, nothing else in `src/` logic)

- `DefaultBbsCryptoProvider.Sign`: delete the `Count == 0` guard.
- `DefaultBbsCryptoProvider.DeriveProof`: delete the `revealedIndices.Count == 0` guard. Range and
  duplicate checks stay; the buffer formula stays (§2.5).
- `CapableInMemoryKeyStore.SignBbsAsync`: `count <= 0` → `count < 0`, with a message that says a
  negative count is malformed. Everything after it already handles zero (two empty snapshots; the
  independent `DefaultBbsCryptoProvider.Verify` over the store's own empty snapshot).
- XML docs: `IBbsCryptoProvider` (all four members — the shapes, what an empty-reveal proof proves,
  "`DeriveProof` does not check the signature"), `KeyBbsSignRequest.Messages`,
  `ICapableKeyStore.SignBbsAsync` exceptions, the comment block in the store.

### 3.3 Contract after the change

| Input | Result |
|---|---|
| `Sign(sk, [])`, any header including empty | 80-byte signature; deterministic |
| `Verify(pk, sig, [])` | `true` only for a signature over zero messages and the same header |
| `DeriveProof(pk, sig, msgs, [])`, `msgs.Count ≥ 0` | proof of `272 + 32·msgs.Count` bytes; **not** a statement that `sig` is valid |
| `VerifyProof(pk, proof, [], [])` | `true` only if the proof is valid for that key, header and presentation header |
| `SignBbsAsync` with `Messages.Count == 0` | 80-byte signature, independently verified before it is returned (rule 11) |
| `null` list, `null` element, out-of-range or duplicate index, wrong key / signature length, `Count < 0` or `> 4096` | unchanged parameter-named exceptions |
| BBS absent | unchanged (§2.7) |
| An injected `IBbsCryptoProvider` that still refuses an empty list | `KeyStoreException(Unavailable)` from the store, provider exception as `InnerException` — `RouteToProvider` re-blames the caller only for `publicKey` / `data` / `privateKey` |

---

## 4. Decisions

### Owner's to make (each with my recommendation)

- **O1 — Which second implementation, and how it is run.**
  *Recommendation:* `@digitalbazaar/bbs-signatures` 3.1.0, as **pinned vectors plus a committed
  development tool** (option a):
  - **(a)** Commit a small vector file produced by the second implementation (the two
    zero-message signatures; empty-reveal proofs for L = 0, 1, 10, and one with no header and no
    `ph`) and assert it in the .NET suite on all three OS legs: `Sign` is byte-equal, `Verify` and
    `VerifyProof` accept, mutations are rejected. Commit the generator under
    `tools/bbs-cross-check/` (`package.json`, `package-lock.json`, one script, README) so the
    vectors are reproducible; the same script runs the reverse direction live (it runs the BBS
    sample with an `--interop-output <file>` switch — the pattern dataproofs' `check-bbs-interop`
    uses — and has the second implementation verify what NetCrypto just signed and derived). The
    tool is a **development dependency only**: Node ≥ 18 and three lockfile-pinned npm packages,
    installed with `npm ci --ignore-scripts`. `dotnet build`, `dotnet test`, the package and CI
    need nothing new.
  - **(b)** (a) plus a CI step on the ubuntu leg (`actions/setup-node`, `npm ci`, `npm test`), as
    dataproofs does. Proves the reverse direction on every PR; costs a Node toolchain and an npm
    registry fetch in a CI that is pure .NET + cargo today.
  - **(c)** Vectors only, with provenance in the test file and the generator script quoted in
    this plan; no tool in the repository. Smallest diff; the vectors cannot be regenerated without
    rewriting the script.
- **O2 — Version and CHANGELOG.** *Recommendation:* same handling as PR #37 — entries under
  `## [Unreleased]`, **no version bump** (`NetCryptoVersion` stays 1.7.1), no `PublicAPI.*.txt`
  change (there is no API change). See §6.
- **O3 — The interface contract widens.** `IBbsCryptoProvider.Sign` / `DeriveProof` and
  `ICapableKeyStore.SignBbsAsync` are public interfaces others may implement. *Recommendation:*
  document an empty message list and an empty revealed set as **valid input every implementation
  must accept** (draft-10 marks both OPTIONAL with an empty default; FR-7b rule 8 says the store
  adds no protocol semantics). The alternative — "an implementation MAY refuse" plus a capability
  flag such as a minimum message count — adds public API and leaves callers unable to rely on the
  shape the consumer needs.
- **O4 — The five pre-existing findings in §2.10.** *Recommendation:* triage separately; do not
  fold into this PR. Items 1–3 change `VerifyProof` behavior for every proof, not only the new
  shapes, and each deserves its own regression proof. (Item 5 is a one-line comment fix in a file
  this PR edits anyway.)
- **O5 — Signing nothing at all.** `Sign(sk, [])` with an empty header is a valid draft-10
  signature that attests only "this key signed the empty statement". *Recommendation:* allow it
  and say so in the docs. Requiring a non-empty header when there are no messages would be a
  NetCrypto-only rule the draft and the second implementation do not have.

### Made by me (alternative rejected, and why)

- **M1 — No new parameter or overload on `VerifyProof`.** Rejected: passing the total message
  count. The draft derives it from the proof length (§2.3); a second source could only disagree.
- **M2 — No Rust change.** Rejected: adding `#[cfg(test)]` cases to `lib.rs`. The managed tests
  reach the same C ABI on the same three OS legs, and #34–#36 will be editing that crate.
- **M3 — `DeriveProof` keeps not verifying the signature.** Rejected: verify-then-derive inside
  the provider. It would double the cost for every caller and depart from the draft; the docs say
  to call `Verify` first.
- **M4 — Keep the proof-buffer formula.** It is an upper bound from the total count with constant
  slack, measured exact to L = 4096 (§2.5). Add the missing far-end test instead of touching it.
- **M5 — Absent-mode order unchanged** (§2.7). Rejected: validating arguments before the
  availability check — a behavior change outside this issue.
- **M6 — A legacy provider that refuses an empty list surfaces as `Unavailable`**, not as a caller
  fault: under O3 the caller's request is valid and the provider is the one out of contract.
- **M7 — No draft §8.4.4 / §8.4.5 fixtures added for the shapes that already work** (§2.10 item 4):
  the issue's acceptance is about the new shapes. Reported for triage.
- **M8 — Branch type `feat/`**: the issue is labelled `enhancement` and widens accepted input.

---

## 5. Checklist

### Phase 2a — source
- [x] `DefaultBbsCryptoProvider.Sign`: remove the empty-list guard
- [x] `DefaultBbsCryptoProvider.DeriveProof`: remove the empty-reveal guard
- [x] `CapableInMemoryKeyStore.SignBbsAsync`: `count <= 0` → `count < 0`; update the comment
- [x] XML docs: `IBbsCryptoProvider` (4 members), `KeyBbsSignRequest.Messages`,
      `ICapableKeyStore.SignBbsAsync`

### Phase 2b — tests (`tests/NetCrypto.Tests`)
- [x] Flip `Sign_EmptyMessages_ThrowsArgumentException` → signs, 80 bytes, verifies; `[]` ≠ `[""]`;
      wrong header and extra message are rejected
- [x] Second-implementation vectors (O1): `Sign` byte-equal for both zero-message vectors; `Verify`
      true; `VerifyProof` true for the pinned empty-reveal proofs (L = 0, 1, 10; no header / no
      `ph`); each rejected after a one-byte flip, another `ph`, another header, a claimed message
- [x] Empty reveal round-trip and size theory, L ∈ {0, 1, 2, 10, 64, 256}:
      `proof.Length == 272 + 32·L`, `VerifyProof` true
- [x] Success ≠ validity: `DeriveProof(…, [])` over mismatched messages returns a proof that
      `VerifyProof` rejects (the documented semantic, pinned)
- [x] Cross-shape negatives: a zero-message signature shown with messages, and the reverse
- [x] Retained guards: `null` lists, `null` element, out-of-range index over an empty message
      list, duplicate index — parameter-named
- [x] `BbsUnavailableTests` (BbsAbsent): the four operations with the empty shapes →
      `BbsUnavailableException` with inner; fix the stale size comment
- [x] Store: flip `AnEmptyMessageSet_IsAParameterFault` → signs and verifies under the provider
      oracle with and without a header (NativeFFI); empty list with BBS absent → `Unsupported`
      (runs on the no-native leg); provider double that refuses an empty list → `Unavailable`;
      provider double that signs a different list → `Unavailable`; negative `Count` still a
      parameter fault
- [x] **Prove each regression test genuine:** restore each of the three guards in turn and watch
      the matching test fail at its intended assertion; apply the buffer mutant of §2.5

### Phase 2c — samples and docs
- [x] `samples/NetCrypto.Samples.Bbs`: a section for a header-only signature and a proof that
      reveals nothing (and `--interop-output` if O1 = a or b); still exits 0 in both modes
- [x] `samples/NetCrypto.Samples.CapableKeyStore`: an empty-list `SignBbsAsync` call
- [x] README BBS section: a "supported shapes" table and what an empty-reveal proof proves and
      does not prove; conformance-table "vectors" cell
- [x] PRD: FR-5 (new numbered change + acceptance criteria), FR-7b rules 8–9 and its BBS AC,
      test-vector source index row
- [x] CHANGELOG `[Unreleased]` → `### Changed`
- [x] `tools/bbs-cross-check/` and `.gitignore` entry for its `node_modules/` (O1 = a or b)

### Phase 2d — gates (AGENTS.md §4) and CI parity
- [x] `adversarial-pass` skill — independent subagent that writes and runs exploit code, aimed at
      what this change adds: the three relaxed guards, the store's return-path check on an empty
      list, proof confusion across L and across shapes, and the doc claims in §2.6
- [x] `input-validation-sweep` skill over the five changed members, all three families
- [x] `dotnet build -warnaserror`; suite with native present; suite with BBS absent; all ten
      samples in both modes where applicable; API coverage check; `cargo build`/`cargo test`
      unchanged but re-run for parity with `build.yml`
- [x] Review section below filled in with commands and results

---

## 6. Version and CHANGELOG handling (PRD §8) — owner decision O2

- **Classification:** adding backward-compatible functionality — previously rejected input is now
  accepted, nothing that was valid changes — so **minor** under §8's rule (lesson L16). The pending
  release is already at least 1.8.0 because of #32's public API.
- **This PR:** entries under `## [Unreleased]` → `### Changed`; **no** `NetCryptoVersion` bump; no
  `PublicAPI.*.txt` edit; no tag, no release.
- **The change does imply a release before the consumer can use it:** dataproofs-dotnet restores
  NetCrypto 1.7.1 from NuGet and cannot lift its two refusals (or credentials-dotnet#25) until a
  version containing this is published. Cutting it is the owner's call.
- **Behavior note for the changelog:** a caller that relied on the `ArgumentException` to keep
  empty lists out no longer gets it, and the provider no longer backstops "a proof that reveals
  nothing" (§2.6).

## 7. Acceptance evidence — mapped to the issue's "Done when"

| "Done when" | Evidence the PR will carry |
|---|---|
| `Sign` and `Verify` accept an empty message list (header only) | flipped provider test; zero-message vectors byte-equal to the second implementation; negatives |
| `DeriveProof` and `VerifyProof` accept an empty revealed set, over one or more messages and over zero messages | round-trip + size theory over L ∈ {0, 1, 2, 10, 64, 256}; `VerifyProof` over second-implementation proofs for L = 0, 1, 10 |
| `CapableInMemoryKeyStore.SignBbsAsync` accepts an empty message list | flipped store test, verified under the provider oracle; hostile-provider and absent-mode cases |
| Checked against an IETF fixture where the draft has one, otherwise a second implementation | §2.4: the draft has none for either shape; `@digitalbazaar/bbs-signatures` 3.1.0, qualified against draft-10 §8.4.4.1 / §8.4.4.2 bytes, both directions |
| The README's BBS section states the supported shapes | README table + "what it proves" paragraph; PRD FR-5 |

## 8. Risks and what is not verified yet

- Everything executed so far ran on **macOS arm64 only**. Linux and Windows are proven by CI.
- The cross-check ran with `@noble/curves` 2.4.0 resolved without a lockfile; the committed
  lockfile will pin exact versions and the check will be re-run against it.
- `pairing_crypto` was ruled out from its README and fixture files; it was not built or run.
- The BBS-absent **suite** has not been run in this phase (only a scratch console app without the
  native library); it runs in Phase 2.
- The consumer's needs were confirmed by reading its call sites; dataproofs-dotnet with its
  refusals lifted was not run (the sibling repository is read-only).
- Baseline: the `build` workflow run for `3d17470` on `main` finished with conclusion `success`
  (checked with `gh run list` at the end of this phase), and my local run with the native library
  is green.
- The second implementation also ships blind-signature and pseudonym modules, so #35 / #36 may be
  able to reuse the tool. Whether its draft versions match zkryptium's for those is **unverified**.

## 9. Discrepancies with the brief (for the orchestrator)

- The protocol and `AGENTS.md` do not disagree on anything this phase touched.
- The issue's statement that `SignBbsAsync` "goes through the same provider" is incomplete (§2.1).
- The plan file is left uncommitted in the worktree; it is committed with the implementation in
  Phase 2.

---

## Review

Written at the end of Phase 2, before the pull request was opened. Authoritative where it
differs from sections 1–9.

### What was built

| Commit | Content |
|---|---|
| `db6d37f` | Cherry-pick of `97c33b2` (lessons L18–L23 from issue #32), unchanged. Not part of #33; it rides on this branch at the orchestrator's instruction. |
| `bceaee0` | The three guards removed; XML docs; the two tests that pinned the old refusals flipped in the same commit; `BbsEmptyShapesTests`; store and absent-mode tests; the vector file; `tools/bbs-cross-check`; both samples. |
| `881e0cc` | README "BBS shapes", PRD FR-5 change 7 and FR-7b, CHANGELOG. |
| `ef66fca` | Fixes for round 1 of the adversarial pass (below), their tests, and the wording they narrowed. |
| `4759421` | Fixes for round 2: allocation in the single read follows the elements delivered; "read once" pinned for all six list parameters; the header copy's boundary stated exactly. |
| (the last commit) | Wording after round 3 (no behavior change), this Review, lessons L24–L27. |

Source changes, all of them:

- `DefaultBbsCryptoProvider.Sign` / `DeriveProof`: the two `Count == 0` guards are gone.
- `CapableInMemoryKeyStore.SignBbsAsync`: `count <= 0` → `count < 0`; **the provider now gets its
  own copy of the header** (adversarial finding F1).
- `DefaultBbsCryptoProvider`: **every caller list is read once** — `Count` once, each element
  once by index, never the enumerator — in all four operations (adversarial finding F2),
  allocating as elements arrive rather than from the claimed `Count` (round 2, R2-1), and
  **checking each element as it is read** (PR #45 review; see "Phase 3" below). The helper
  `ReadOnce<T>` of the first version became `ReadCount`, `ReadMessages`, `ReadIndices`, `Append`.
- XML docs on `IBbsCryptoProvider`, `ICapableKeyStore.SignBbsAsync`, `KeyBbsSignRequest.Messages`.

Not changed, checked with `git diff 3d17470 HEAD`: anything under `native/` (0 lines),
`PublicAPI.Shipped.txt`, `PublicAPI.Unshipped.txt`, `Directory.Build.props` (version stays
1.7.1), `NetCrypto.sln`, `.github/`.

### Deviations from the approved plan

1. **Two source changes the plan did not contain**, both made because the adversarial pass
   showed the plan's "three guards, nothing else" was not enough:
   - *The header copy (F1).* A defect that predates this change (present since 1.6.0) and that
     the protocol would normally have me report rather than fix. I fixed it here because the
     change makes it materially worse — over an empty message list the header is the whole
     signed statement — and because the PRD acceptance criterion this PR adds ("a zero-message
     signature over another header is rejected") was false without it. One line of `src/`, one
     regression theory. **Flagged for the owner as a scope decision I made.**
   - *Reading lists once (F2).* The removed guards were incidentally the only thing between the
     encoder and a list reporting `Count == 0` whose enumerator disagrees — including the BCL's
     `default(ArraySegment<T>)`. Removing them without this would have *introduced*
     `InvalidOperationException` / `NullReferenceException` leaks (NFR-3). The fix also makes
     lists with `Count ≥ 1` whose members disagree behave consistently, which is a change for
     inputs that were already broken before.
2. **The proof-size theory uses L ∈ {0, 1, 2, 10, 64, 256}** as planned, and additionally
   compares each size against reveal-one and reveal-all.
3. **`BbsUnavailableTests.WellFormedProof` is now 272 bytes** (was 176) so the array agrees with
   the corrected comment; absent mode never reads it.
4. **The sample rejects unknown arguments with exit code 2.** Run with no arguments, as CI and
   the samples loop do, it is unchanged.
5. **The tool requires Node ≥ 20.19**, not ≥ 18 as the plan said: the pinned `@noble/curves` and
   `@noble/hashes` 2.4.0 declare it.
6. Test names say "the pinned proof", not "the second implementation's proof" (F5).

### Gates

All on macOS arm64, on the final head (the commit that carries this Review), .NET SDK 10.0.404,
cargo 1.95.0, Node 24.18.0.

| Gate (what `build.yml` runs) | Command | Result |
|---|---|---|
| Native build and tests (unchanged crate, run for parity) | `cargo build --release --locked && cargo test --release --locked` | ok; 3 passed |
| Build, warnings as errors | `dotnet build NetCrypto.sln -c Release -warnaserror` | 0 warnings, 0 errors |
| Suite, native present | `dotnet test NetCrypto.sln -c Release --no-build --filter "Category!=BbsAbsent"` | 1466 + 21 passed at the Phase 2 head, 1494 + 21 after Phase 3 (baseline 1375 + 21) |
| Suite, BBS absent (native library moved out of the test output, in place) | `… --filter "Category!=NativeFFI"` | 1339 + 21 passed |
| Every sample, native present | the workflow's loop, no arguments | 11 of 11 exit 0 |
| BBS sample and CapableKeyStore sample, BBS absent | no arguments | both exit 0 |
| API coverage | `dotnet run --project tools/ApiCoverageCheck … -- samples` | OK |
| Cross-check (development only, not CI) | `npm ci --ignore-scripts && npm test` in `tools/bbs-cross-check` | qualification ok; 4 pinned cases agree; 3 live NetCrypto shapes verify in the second implementation |

**Regression tests proven genuine.** Each line is a mutation of `src/` (at `ef66fca` for the
first eight rows, at `4759421` for the rest), the suite run against it, and the sources restored
(`git checkout -- <the two files>`):

| Mutation | Tests failing | Fails at |
|---|---|---|
| `Sign` guard restored | 33 | `ArgumentException: At least one message is required. (Parameter 'messages')` |
| `DeriveProof` guard restored | 26 | `ArgumentException: At least one revealed index is required.` |
| Store guard back to `count <= 0` | 17 | `ArgumentException … (Parameter 'request')` |
| Store guard `count < -1` | 1 | the `-1` datum of the absurd-count theory |
| **Proof buffer `272 + 32·(L − 1)`** (`ProofScalarSlack = 3`) | 26, all in `BbsEmptyShapesTests` | `CryptographicException: BBS+ proof generation failed.` — and the existing reveal-one regression `BbsDeriveProof_ManyUndisclosedMessages_RoundTrips` **still passes**, which is the point of the new test |
| Provider handed the store's own header again | 2 | "Expected a KeyStoreException … no exception was thrown" |
| `ReadOnce` removed at each of its six call sites, one at a time | 1–4 each | `InvalidOperationException` / wrong exception type or name |
| `ReadOnce` treating a negative `Count` as empty | 1 | the negative-count test |
| Round 2's five survivors: `DeriveProof` buffer sized from `messages.Count`; `Verify` reading its list twice; `VerifyProof` reading either list twice; `DeriveProof` encoding a second read of `messages` | 2 each | the counting test (`CountReads` is 2) and the shrinking-list test |
| `ReadOnce` allocating `new T[count]` again | 1 | `OutOfMemoryException` where the list's own exception is expected |
| `ReadOnce` growing past `Count` | 7 | a null element beyond the list |
| `ReadOnce` starting at 16 slots regardless of `Count` | 67 | lists shorter than 16 gain trailing elements |
| *Equivalent, survive by construction:* growing by `2·len − 1`; resizing one element early | 0 | same snapshot either way |

The F1 and F2 tests were also written before their fixes and failed against the unfixed head at
the assertion they name.

**Input-validation sweep (NFR-3)** over the five members whose behavior changed:

| Family | Covered by |
|---|---|
| (a) absent | `null` lists → `ArgumentNullException` naming the parameter, with and without the native library; empty lists are now valid and tested as such |
| (b) wrong shape | key and signature lengths with empty lists; `Count` −1, −5, `int.MinValue`, 4097, `int.MaxValue` in the store; header one over and exactly at `MaxInputBytes` with no messages |
| (c) valid-looking, semantically wrong | every index over zero messages; a signature that decodes but does not match (messages, count, header, key); a proof cut, extended or spliced to another message count; zero messages vs one empty message; a list whose `Count`, indexer and enumerator disagree; `default(ArraySegment<T>)`; a provider answering an empty request with the wrong length, list, key or header, or rewriting its header |

No allow-list was added. No forbidden exception type is reachable through the removed guards.

### Adversarial pass, round 1 — independent subagent, exploit code executed (23 minutes)

Brief: about 40 minutes, hard stop at 60, eight numbered attacks in order. It worked in its own
`git archive` copies of `881e0cc` and of base `3d17470`, compiled one harness against both, and
diffed the outputs to separate new behavior from old. All eight attacks were reached.

**Findings, each reproduced by me before acting:**

| # | Finding | Disposition |
|---|---|---|
| F1 | A provider that writes to the header buffer it was handed (`MemoryMarshal` over the read-only span) signs its own header; the store's independent check passed against the rewritten bytes and returned the signature. Predates the change; over zero messages the header is the whole statement. | **Fixed in `src/`**: the provider gets its own header copy. Regression theory for 0 and 3 messages. |
| F2 | With the guards gone, a list reporting `Count == 0` reached the encoder: `default(ArraySegment<T>)` → `InvalidOperationException`; hostile lists → `NullReferenceException`, `OverflowException` (negative `Count`), `ArgumentException("destinationArray")`, and a `Count`-changing list signed `[]` instead of `["x"]`. | **Fixed in `src/`**: `ReadOnce`. Five tests. |
| F3 | "A provider that refuses the empty list is never the caller's fault" is false when its `ArgumentException` names `privateKey`, `data` or `publicKey`, or when it throws its own `KeyStoreException`. The mapping predates the change; the sentence was mine. | **Claim narrowed** in the PRD and CHANGELOG to the refusal that maps to `Unavailable`. The mapping itself is reported, not changed. |
| F4 | README and tool README said the vectors run "on every CI leg"; the no-native leg runs none. | **Wording fixed.** |
| F5 | Replacing the four pinned proofs with proofs NetCrypto made itself leaves every test and the tool's vector check green: nothing shows from a randomized proof's bytes who made it. | **Claim narrowed**, per the protocol's convergence rule: tests renamed to "the pinned proof"; the test class, README and tool README say what is and is not shown and how to regenerate. No machinery added. |
| F6 | Mutants that survived: store guard `count < -1`; store rejecting a header exactly at the bound when the list is empty; store re-reading `Count`; provider refusing an empty list over a large header. Two tests weaker than their names. | **Tests added** for each; the "largest proof" test now compares against reveal-one and reveal-all; the proof-count test also removes and inserts hidden-message scalars with the challenge kept. |
| F8 | The tool's `engines` said Node ≥ 18. | **Fixed** to ≥ 20.19. |

**Attacks that found nothing** (the subagent's counts):

- Proof confusion: 608 must-be-false checks for L = 0..5, none accepted — tail cuts, dropped
  hidden scalars with the challenge kept, appended and inserted scalars, splices between proofs
  and across L, a zero-message proof against claims with messages, a nothing-revealed proof
  presented with messages, ordinary proofs presented with empty lists, header and presentation
  header swapped or with bytes moved across the boundary, other keys including −sk, 2sk, sk+1.
- Signature confusion: 20 shapes, 380 ordered pairs, no cross-verification; 640 single-bit flips
  of a zero-message signature, none accepted; signing deterministic.
- Store bounds and hostile providers for an empty request (null; 0, 1, 79, 81, 160 bytes; 80
  bytes of zeros, 0xFF, random, identity; genuine signatures over other lists, under another
  key, over another header; a provider lying in `Verify`; leaked exception types): always
  `Unavailable` or `ArgumentException("request")`; the provider's `Verify` is never called.
- BBS-absent mode: nothing succeeded or reached native code; differences from base are the
  documented ones.
- Written claims that held: proof size for all 255 reveal patterns at L = 0..7; `DeriveProof`
  returned a proof for 21 mismatched cases and every one failed `VerifyProof`; the reflected
  public surface is identical to base.
- Tool and sample: nothing in the solution, the workflows or the coverage check references the
  tool or Node; the lockfile pins all three packages with sha512 integrity; `--interop-output`
  writes no secret and nothing in absent mode.
- Large inputs: nothing revealed over 4,096 messages (131,344 bytes) and 20,000 messages
  (640,272 bytes) verifies; a 1 MiB header with zero messages works.

### Adversarial pass, round 2 — the fixes (lesson L19)

A second round, by the same subagent, attacked `ef66fca`: about 10 minutes, five ordered
attacks, all reached, against `git archive` copies of base, `881e0cc` and `ef66fca`.

**Both fixes held.** The header-rewriting provider is `Unavailable` for 0, 1 and 3 messages;
eight provider behaviors across three message counts each give a signature that verifies over
the request or `Unavailable`, with the caller's buffers intact in every row; `Count` is read
once, each element once by index and the enumerator never, for all six list parameters;
signatures over nine container kinds are byte-identical across the three builds and proofs
verify both ways between base and head; the 168-line output for honest inputs and the existing
negative cases diffs empty. The 608 proof-confusion checks, 380 signature pairs and 255 proof
sizes were re-run with no change. "Since 1.6.0" was confirmed against the tags.

| # | Finding | Disposition |
|---|---|---|
| R2-1 | `ReadOnce` allocated `new T[count]` before reading any element: a list claiming `int.MaxValue` elements threw `OutOfMemoryException`, and one claiming two billion reserved 15 GiB, in calls that allocated nothing at base. New with my fix. | **Fixed in `src/`** (`4759421`): the snapshot starts at 16 slots and doubles as elements arrive, up to exactly `Count`. Test over all six list positions (own exception, under 1 MiB). |
| R2-2 | "Read once" was pinned only for `Sign`'s messages and `DeriveProof`'s indices; five mutants that read a list twice survived, and the PRD criterion "each fails with the single read reverted" was false for them. | **Tests added**: a counting test over all six parameters and a shrinking-list test; all five mutants now fail two tests each. |

*For the record, and now in the docs:* the subagent reached the store's own header snapshot
from the handed span with `Unsafe.Subtract` — no `unsafe` keyword — because the two arrays are
allocated back to back, and got a wrong signature returned 25 times out of 25. That is outside
what the header copy claims; PRD rule 11, the CHANGELOG and the code comment now say so in
those terms instead of "unverifiable code".

### Adversarial pass, round 3 — the round-2 fix (fresh subagent, 15 minutes)

Scoped to `4759421`'s growth loop, with five ordered attacks; it stopped at its hard stop.
**It could not break the fix's claims**: 3,972 checks at the growth boundaries (0 … 1025
elements, index lists past 16 and 32) with no lost, duplicated or defaulted element; 168 rows of
"claims N, throws at read k" over all six positions, the caller's own exception every time and
at most 1,072 bytes allocated when 17 or fewer elements were delivered; exact length and content
for every count 0 … 70,000 and around each power of two to 2^27 (by reflection on the private
method); old and new outputs byte-identical for six container kinds and the existing fault
cases; all four requested mutants killed.

| # | Observation | Disposition |
|---|---|---|
| R3-1 | A `Count` above `Array.MaxLength` that is honored for a billion reads ends in `OutOfMemoryException` at the last growth, after 8.6 GB of cumulative allocation; the previous code failed the same way at once. | **Not fixed; stated.** It needs a list that really delivers 2^30 elements. A pre-check would be new code after the last round ([[L19]]) for an input only a hostile caller's own list produces; the limit is written into `ReadOnce`'s comment, and the PRD already says the raw provider has no count limit and the store does. |
| R3-2 | Lists longer than 16 elements now cost about twice the snapshot in transient allocation (a 4,096-element `VerifyProof` call allocates 188 KB instead of 138 KB). | **Claim narrowed**: the CHANGELOG said ordinary collections "behave as before"; it now says same results and exceptions, at the cost of one transient copy. |
| R3-3 | `OverflowException` still escapes the encoders for more than 2 GiB of messages or 2^29 indices, as at base. | **Not new; reported below.** `ReadOnce`'s comment named `OverflowException` without saying which case it closes; it now says "a negative `Count` sizing an array". |

Not reached in round 3: 4,096 elements through the public API (its harness was still running at
the hard stop; my own Phase 1 probe covers that size natively), and `byte[]` lists near the top
of the `int` range.

### Mutants known to survive, and claims narrowed instead of pinned

- **The origin of the four pinned proofs** cannot be shown by any test (F5). Stated in the test
  class, the README and the tool README; the record is the file's `provenance` block and the
  generator.
- **The raw provider has no message-count limit.** A list that claims more than
  `Array.MaxLength` elements *and delivers them* ends in `OutOfMemoryException` after a billion
  reads (R3-1). Stated in `ReadOnce`'s comment and the PRD; the store bounds the count at 4096.
- **Two equivalent mutants of `ReadOnce`'s growth** (grow by `2·len − 1`; resize one element
  early) survive because they produce the same snapshot.
- **Transient allocation** of the single read is not pinned by any test (R3-2); the CHANGELOG
  states the cost.

### Out of scope, for the owner (found by the pass or on the way; none fixed here)

Beyond the five items of §2.10, which the orchestrator is filing:

1. **The identity public key is accepted.** `Sign` with an all-zero secret key succeeds, and
   `Verify` / `VerifyProof` return `true` under the identity key (`0xC0 ‖ 0…`), at base and at
   head (I reproduced it against the native library). draft-10 §4.2.4.6 (`octets_to_pubkey`)
   makes the identity INVALID and §6.1 says verification performs that check.
   `DefaultKeyGenerator.FromPrivateKey` rejects a zero scalar, so a store cannot hold such a
   key; a verifier handed that public key accepts signatures anyone can make.
2. `RouteToProvider` blames the caller (`ArgumentException("request")`) when a BBS provider's
   argument fault names `privateKey` — a key the caller never supplied — and lets a provider's
   own `KeyStoreException` choose the error code (F3).
3. `DeriveProof` over ≥ 67,108,857 messages throws `OverflowException` from the `int` arithmetic
   in `proofBufSize`.
4. `Sign` with a 32-byte secret at or above the group order throws `CryptographicException`
   rather than a parameter-named fault.
5. `SignBbsAsync` ignores a token that is already cancelled, and signs.
6. A provider can zero the stored private key through the span it is given; the next call is
   `Unavailable`.
7. A `null` element or a negative `Count` in `VerifyProof`'s `revealedMessages`: the negative
   `Count` now names `revealedMessages` correctly; the `null` element still names `messages`
   (item 3 of §2.10, unchanged).
8. With item 1 of §2.10 (trailing bytes) open, "the proof's length gives the count" is exact
   only as `floor((length − 272) / 32)`.
9. `OverflowException` from the encoders' `int` arithmetic for more than 2 GiB of messages in one
   call, or 2^29 or more indices (R3-3) — ordinary arrays, at base and at head.

Item 1 I reproduced myself against the native library. Item 9 was executed by the round-3
subagent against both builds. Items 2–6 are as the round-1 subagent reported them from its
harness; I did not re-run them.

### Phase 3, round 1 — external review `6099192006` of `b87ab83` (PR #45)

One change requested, one non-blocking note. No inline or issue comments.

**[P2] "Preserve fail-fast validation while taking the snapshot" — reproduced, real, fixed.**
The single read copied a list in full and validated afterwards. Measured with one harness built
against base `3d17470`, the reviewed head and the fix, consistent 100,000-element counting lists
(element reads / bytes allocated on the calling thread, after a warm-up call):

| Input | Base `3d17470` | Reviewed `b87ab83` | Fix |
|---|---|---|---|
| `Sign`: first message `null` | 1 read / 1,016 B | 100,000 / 1,849,800 B | 1 / 1,168 B |
| `Verify`: first message `null` | 1 / 1,104 B | 100,000 / 1,849,888 B | 1 / 1,256 B |
| `Sign`: sixth message `null` | 6 / 1,016 B | 100,000 / 1,849,800 B | 6 / 1,168 B |
| `VerifyProof`: first revealed message `null` | 1 / 1,168 B | 100,000 / 1,849,952 B | 1 / 1,320 B |
| `DeriveProof`: 1 message, 100,000 indices, first is −1 | 0 messages, 1 index / 984 B | 1, 100,000 / 925,528 B | 0, 1 / 1,288 B |
| `DeriveProof`: same, every index 0 (repeat at the second) | 0, 2 / 920 B | 1, 100,000 / 928,200 B | 0, 2 / 1,256 B |
| `DeriveProof`: 100,000 messages, indices `[-1]` | 0, 1 / 101,016 B | 100,000, 1 / 1,949,784 B | 0, 1 / 1,272 B |
| `DeriveProof`: 100,000 messages (first `null`), indices `[0]` | 1, 1 / 101,216 B | 100,000, 1 / 1,949,984 B | 1, 1 / 101,352 B |
| `DeriveProof`: 100,000 messages (first `null`), 100,000 valid indices | 1, 100,000 / 101,184 B | 100,000, 100,000 / 2,874,480 B | 1, 100,000 / 1,025,848 B |
| Valid: `Sign` 100 messages | 1,008 B | 2,784 B | 2,784 B |
| Valid: `DeriveProof` 100 messages, reveal 50 | 7,296 B | 9,472 B | 9,472 B |

My numbers for the review's two rows differ from its (552 B and 744 B at base) by harness
overhead; the shape is the same. Reads before rejection now equal base in every row. What
remains above base is the snapshot itself: elements that were read and passed must be kept
(last row of the invalid group: 100,000 valid indices read before the message fault), and valid
input pays one copy of each list, as at the reviewed head.

The fix (`ReadMessages`, `ReadIndices`): each element is checked at the read that delivers it,
before the snapshot grows for the next. `DeriveProof` reads the message *count*, then the
indices, then the messages, so a bad index is still reported before any message is read, as at
base. Fifteen new test cases failed against `b87ab83` with "found 100000".

Checking indices first means checking them against a message count that is still only a claim,
which reopened round 2's question for the structure that spots repeats. It took two tries:

1. *A `HashSet<int>` above 1,024 messages.* Round 4 (below) made it quadratic with indices
   chosen to collide (0.5–0.7 s per call when the message list claims 2^31 elements) and
   measured about 57 bytes per index.
2. *What shipped:* one flag per message — what `DeriveProof` always allocated — while that is
   harmless if the claim is false (up to 1,048,576 messages, 1 MiB, allocated when the first
   index passes its range check), and a `SortedSet<int>` above, which grows with the indices
   delivered and has no hash. The colliding input now takes 28 ms, the same as ascending input.

**Kept, and re-proven:** the three guards stay removed; single read; allocation follows
delivery; the header copy. 31 mutants of `src/` at the final code were each killed by at least
one test — the guard, buffer, header-copy, single-read and allocation mutants of Phase 2 again,
plus: validation moved after the read (messages; indices), index validation skipped, messages
read before indices, flags never set, the set's answer ignored or inverted, the flags' answer
inverted, both range checks off by one, flags sized from any claimed count, the flag threshold
doubled. Behaviorally equivalent and surviving: always using the
set; threshold `<` for `<=`; the null check placed after the store; growing by `2·len − 1`.

**Adversarial round 4** (fresh blocking subagent, 11 minutes, against the first try `a196445`;
attacks 1–4 of 5 reached): one harness built against the fix, the reviewed head and base.
Nothing broke single read, fail-fast, equivalence or exception pass-through: 3,720 output lines
per build over five container kinds differ from base only in the 151 intended empty-list rows;
110 read-count rows at 100,000 elements never exceed base; 94 inconsistent-list rows show Count
read once and no element read twice; proofs verify across all three builds. Its findings were
the two about the hash set above (fixed by try 2), plus two notes: with the newly accepted
empty `revealedIndices`, a `null` message is found by reading up to it where base refused the
empty list outright (intended); and a `null` found late costs the snapshot built so far, about
16 bytes per element already read (inherent to reading once).

**Adversarial round 5** (fresh blocking subagent, against try 2 at `32d4909`; it overran its
box on a bug in its own harness): 4,358 lines of the round-4 harness re-run with 0 differing
outcomes; 39,000 random index lists against an independent oracle, 0 mismatches; the switch
between flags and set observed at exactly 1,048,576 / 1,048,577; the round-4 colliding inputs
down from ~480–700 ms to ~3 ms. No claim falsified. It pointed out that two tests' allocation
ceilings no longer separated constant from per-message cost and that no test pinned "small
above the threshold": the ceilings are now 32 KiB plus the flags a test names, per side of the
threshold, with a warm-up call before each measurement, and doubling the threshold fails a
test. Not reached in round 5: insertion orders other than those of round 4 against the sorted
set (a balanced tree; not measured), and real proofs above 1,048,576 messages.

**Non-blocking note — the unrelated commit `db6d37f` and the size of the notes: declined, with
the reason, and left to the owner.** `db6d37f` (lessons L18–L23 from #32) is on this branch at
the instruction of the session coordinating this run: it could not go into #37 after that head
was approved. L24–L28 here are numbered after it and cite L19, L21 and L23, so taking it out
means rewriting the history of a reviewed branch. It touches only `tasks/lessons.md` and is its
own commit. The plan file and lessons are what `AGENTS.md` (Task Management 5–6) asks every
change to carry. If the owner wants `db6d37f` split out, it is one rebase before merge.

Gates on the final head (macOS arm64): build 0 warnings; 1,494 + 21 with the native library;
1,339 + 21 with BBS absent; 11 of 11 samples exit 0, and the BBS and CapableKeyStore samples
with BBS absent; API coverage OK; `cargo test` ok; `npm test` in `tools/bbs-cross-check`
passes in both directions.

### Not verified

- Linux and Windows: by CI only.
- Node versions other than 24.18.0.
- dataproofs-dotnet with its two refusals lifted (read-only sibling; it needs a release first).
- The owner's approval reached me as the orchestrator's relay.
