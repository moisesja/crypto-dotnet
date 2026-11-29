# Issue #56 — BBS `VerifyProof`: work grows with attacker-chosen proof length

- **Branch:** `fix/bbs-proof-length-bound-issue-56` (worktree `.claude/worktrees/issue-56`), from
  `origin/main` @ `6359d7e` (merge of PR #57, issue #41).
- **Governing requirements:** FR-5 (BBS provider; changes 7 and 8), NFR-3 (verify-style methods
  return a documented `false`), NFR-4 (thread-safe providers), FR-17 (every public member in a
  sample), PRD §8 (SemVer), AGENTS.md §4 (prove regression tests genuine), lessons L16, L18, L23,
  L28, L29.
- **Pinned specification:** draft-irtf-cfrg-bbs-signatures-10 §3.5.4 (ProofVerify:
  `U = floor((length(proof) − proof_len_floor) / octet_scalar_length)`, `R = length(disclosed_indexes)`,
  `create_generators(U + R + 1)`). The draft sets no limit.

## Status

**The owner approved this plan as recommended** (relayed 2026-11-29): O1 `MaxProofMessageCount`,
`init`-only, U + R in `VerifyProof` only, no overload and no interface member; O2 default 4096;
O3 minor (next release ≥ 1.9.0), recorded under Security and Changed with the way back
(`MaxProofMessageCount = int.MaxValue`); O4 `NetCryptoVersion` stays 1.8.0, entries under
`[Unreleased]` only. D1–D8 approved as stated. The owner files the dataproofs-dotnet gap in that
repository; the README may say such consumers get NetCrypto's default, without an issue number.
Phase 2 in progress.

---

## 1. Findings (each re-verified in this worktree)

All timings: macOS arm64, Apple M3 Max, Release build of `6359d7e`, native library built here from
the lock (zkryptium 0.9.0, `libzkryptium_ffi.dylib` sha256 `5e0422d5…2036a`). Harness:
`scratchpad/issue56-repro/` (a copy of `repro-dos/`, repointed at this worktree).

1. **The orchestrator's reproduction holds.** Padding a valid 336-byte proof (3 messages, reveal 1)
   with copies of an undisclosed scalar:

   | U | proof | `VerifyProof` | time | per message |
   |---:|---:|---|---:|---:|
   | 2 | 336 B | true | 6.9 ms | — |
   | 102 | 3.5 KB | false | 55 ms | 536 µs |
   | 1,002 | 32 KB | false | 452 ms | 451 µs |
   | 10,002 | 320 KB | false | 4.19 s | 419 µs |
   | 30,002 | 960 KB | false | 12.56 s | 419 µs |

2. **The revealed messages cost exactly the same — the bound must be on `L = U + R`, not on the
   proof's length.** A 272-byte proof (U = 0) with R one-byte revealed messages at indices 0…R−1:

   | R | `VerifyProof` | time | per message |
   |---:|---|---:|---:|
   | 1,000 | false | 420 ms | 420 µs |
   | 10,000 | false | 4.17 s | 417 µs |
   | 30,000 | false | 12.60 s | 420 µs |

   zkryptium 0.9.0 `PoKSignature::proof_verify` (`src/bbsplus/proof.rs:1298-1348`) compares the
   two counts, hashes the revealed messages, rejects a repeated index, and then creates `U + R + 1`
   generators (`:1336`). Every later check comes after that, including the index range
   (`proof_verify_init`, `:1934-1940`). `proof_verify_init` then compresses all of them for the
   domain and runs two MSMs over them. In
   bbs-2023 the verifier takes R from the holder's reveal document, so R is as attacker-chosen as U.
   A proof length cap alone would leave this second door open.
3. **Where the time goes** (Rust micro-benchmark against zkryptium 0.9.0 / bls12_381_plus 0.10.0,
   `scratchpad/issue56-rustbench/`): per message, `create_generators` (one hash-to-curve)
   **202 µs**, G1 scalar multiplication in the MSM **216 µs** (`multi_exponentiation_g1`,
   `src/utils/util.rs:337`, is a naive sum of single multiplications), point compression for the
   domain **20 µs**. Total ≈ 438 µs, matching the 420 µs measured end to end. Caching generators
   would remove about half the cost and a Pippenger MSM much of the rest, but both are inside
   zkryptium (`core_proof_verify` is private), and neither changes the linearity: only a bound does.
4. **Nothing else is an amplifier.** Inputs that grow by bytes cost under 1 ns/byte: a 10 MiB
   header, presentation header or revealed message adds about 3 ms. Mismatched counts (30,000
   revealed messages, 1 index) are rejected in 1–3 ms, because zkryptium compares the counts before
   hashing any message (`proof.rs:1311-1315`). So the bound can count R by `revealedIndices`, as the
   draft does.
5. **Honest operations are linear at the same rate** (32-byte messages):

   | L | Sign | Verify | DeriveProof (reveal none) | VerifyProof (reveal none) | VerifyProof (reveal all) |
   |---:|---:|---:|---:|---:|---:|
   | 10 | 5.8 ms | 6.3 ms | 8.7 ms | 7.3 ms | 7.3 ms |
   | 100 | 45 ms | 44 ms | 64 ms | 45 ms | 45 ms |
   | 1,000 | 416 ms | 417 ms | 627 ms | 419 ms | 417 ms |
   | 4,096 | 1.70 s | 1.70 s | 2.54 s | 1.72 s | 1.70 s |
   | 10,000 | 4.14 s | 4.18 s | 6.22 s | 4.14 s | 4.17 s |

6. **No implementation or specification bounds it.** draft-10: none. zkryptium 0.9.0: none.
   `@digitalbazaar/bbs-signatures` (commit `1d4c173`, `lib/bbs/interface.js` ProofVerify): U from
   the length, `create_generators(U + R + 1)`, no limit. `@digitalbazaar/bbs-2023-cryptosuite`
   (`aedc3c4`, `lib/verify.js`): no limit. W3C vc-di-bbs: no resource-limit or DoS text.
7. **Real message counts are small.** draft-10's fixtures sign 10 messages. The W3C vc-di-bbs test
   vectors sign 14 non-mandatory statements (`TestVectors/addBaseTransform.json`) and 23
   (`HolderBinding/` and `Pseudonym/addBaseTransform.json`), counted from the repository. The
   spec's A.1.1 example signs 20, counted from the published page. NetCrypto's own
   `CapableInMemoryKeyStore` already caps BBS signing at **4,096** messages
   (`MaxBbsMessageCount`, FR-7b).
8. **The bbs-2023 verifier does not know L.** dataproofs-dotnet `Bbs2023Cryptosuite.VerifyProof`
   (`src/DataProofsDotnet.Rdfc/DataIntegrity/Bbs2023Cryptosuite.cs:571-685`) passes the reveal
   document's non-mandatory N-Quads and the proof value's `selectiveIndexes`. The proof value does
   not carry the issuer's total message count, and neither does digitalbazaar's verifier. So an
   "expected total count" overload has no caller in the main consumer.
9. **dataproofs-dotnet cannot pass a configured provider.** Its only public constructor builds
   `new DefaultBbsCryptoProvider(BbsCiphersuite.Bls12381Sha256)` (`:110-113`); the constructor that
   takes an `IBbsCryptoProvider` is internal. Whatever the **default** is, every bbs-2023 verifier
   gets it on upgrade, with no way to change it short of a dataproofs change.
10. **Wrappers.** `CapableInMemoryKeyStore` never calls `VerifyProof` (it has `SignBbsAsync` only,
    and checks its signatures with a private static `DefaultBbsCryptoProvider.Verify`).
    `AddNetCrypto` registers `TryAddSingleton<IBbsCryptoProvider, DefaultBbsCryptoProvider>()`, so a
    caller who registers its own instance first keeps it. No other `IBbsCryptoProvider` wrapper
    exists in `src/`.
11. **Relation to #50.** #50 is unchecked `int` arithmetic in `EncodeMessages`, `EncodeIndices` and
    `DeriveProof`'s buffer. This change touches none of it. With the bound checked before encoding,
    `VerifyProof`'s `EncodeIndices` is only reached with R ≤ the limit, so its overflow (from 2²⁹
    indices) is unreachable under the default, but not if a caller sets the limit to
    `int.MaxValue`. `EncodeMessages` overflows on total message bytes, which the bound does not
    limit. #50 also asks whether the raw provider gets a general message-count limit. That question
    stays #50's; nothing here decides it.

## 2. Approach

Add one immutable setting to `DefaultBbsCryptoProvider`:

```csharp
/// The largest number of signed messages, revealed plus hidden, that a proof passed to
/// VerifyProof may cover. Default 4096. VerifyProof returns false for a larger proof
/// without calling the native library.
public int MaxProofMessageCount { get; init; }   // validated in the init accessor: >= 0
```

`VerifyProof` keeps every existing check in its current order: null checks, availability, public
key length, messages read and null-checked one at a time, indices read and checked for ascending
order. Then, before anything is encoded and before the native call:

```csharp
// L = U + R (draft-10 §3.5.4): R from the indices; U from the proof's length.
if (indices.Length > MaxProofMessageCount
    || proof.Length > ProofFixedLength + (long)ProofScalarSize * (MaxProofMessageCount - indices.Length))
    return false;
```

`ProofFixedLength = 272`. The arithmetic is in `long`, so `int.MaxValue` means "no limit" and
cannot overflow. This is a cap, not a second length check. A proof of invalid length under the cap
still goes to zkryptium, which rejects it in its first statement (#41, FR-5 change 8). A proof of
any length over the cap, valid or not, is `false` in constant time, and nothing has been allocated
from the proof. `EncodeMessages` moves below the check, next to `EncodeIndices`, so a rejected input
is not encoded.

`Sign`, `Verify` and `DeriveProof` are unchanged. `IBbsCryptoProvider` gains no member, only a
remark on `VerifyProof`: the proof's length and the revealed count set the verifier's work, and an
implementation that verifies proofs from untrusted senders should bound them.

Network verifiers configure it like this:

```csharp
var bbs = new DefaultBbsCryptoProvider { MaxProofMessageCount = 64 };
// or with DI, before AddNetCrypto() (which uses TryAdd):
services.AddSingleton<IBbsCryptoProvider>(new DefaultBbsCryptoProvider { MaxProofMessageCount = 64 });
```

## 3. Decisions (mine), each with the rejected alternative

- **D1. Bound `L = U + R`, not the proof length or U.** Finding 2: R costs the same 420 µs per
  message, and bbs-2023 takes R from the holder. *Rejected:* a maximum proof length or maximum U
  (the issue's first option as worded), which leaves R unbounded at 12.6 s for 30,000 revealed
  messages.
- **D2. Return `false`.** That is what `VerifyProof` does for every other malformed proof (wrong
  length, identity points, unsorted indices) and what NFR-3 prescribes for verify-style methods.
  Bbs-2023 maps any exception to a failed result anyway. *Rejected:* throwing, which turns
  attacker bytes into exceptions and gives the caller nothing to act on. The cost: an over-limit
  legitimate proof and a forged one look the same. The XML docs and README say to check the limit
  when a large legitimate proof fails.
- **D3. Check after the existing reads, before encoding and the native call.** Every existing fault
  keeps its order (L28): a `null` message is still `ArgumentException`, and unsorted indices are
  still `false`. Reading the lists costs what the caller already holds (one read per element, no
  hashing), and no allocation grows with the proof. *Rejected:* checking U before reading the lists,
  which turns a `null` message beside an oversized proof from `ArgumentException` into `false`.
  Also rejected: leaving `EncodeMessages` above the check, so a rejected input would be encoded.
- **D4. No bound on `Sign`, `Verify` or `DeriveProof`.** In all three the work is set by
  `messages.Count`: a list the caller built, can see, and can bound in one comparison. In
  `VerifyProof`, U is hidden in an opaque byte string that only the ciphersuite's format can
  decode, which is why the provider has to bound it. A default limit on `Sign` or `DeriveProof`
  would reject callers whose documented behaviour is valid today (a major change under §8), with no
  attacker to stop. Whether the raw provider needs a general message limit is #50's question.
  *Rejected:* one limit for all four operations.
- **D5. A property on the implementation, not an interface member.** Adding to `IBbsCryptoProvider`
  breaks every implementer outside the assembly, and the bound is a policy of this implementation.
  `init`-only keeps the provider immutable after construction (NFR-4), and the constructor and DI
  activation are untouched. *Rejected:* a second constructor or an optional constructor parameter.
  Adding an optional parameter to the shipped constructor is binary-breaking; a second constructor
  adds surface and a DI constructor-selection question for no gain.
- **D6. `init` validation:** a negative value throws `ArgumentOutOfRangeException` with
  `ParamName == "value"` (BCL setter convention). `0` is accepted: only the 272-byte proof over no
  message passes, which is strict but coherent, and it fails closed.
- **D7. The test of "constant time" uses a large margin, not native-call counting.** Counting calls
  would need a seam in `ZkryptiumNative` used only by tests (L18: reshape or don't). With the bound,
  the rejection is microseconds; without it, the same call takes over 4 s. The test asserts under
  250 ms, best of three, which is a ×16 margin on the failing side (more on slower CI machines) and
  over ×10³ on the passing side (corrected from ×10⁴ after the adversarial pass measured 82–88 µs for
  10,000 revealed messages). Determinism comes from a second test that needs no clock (T1).
- **D8. The default is a literal 4096 with a comment tying it to the store's cap, and a test
  asserts the two are equal.** *Rejected:* referencing `CapableInMemoryKeyStore.MaxBbsMessageCount`
  from the provider, which couples the raw provider to the store.

## 4. Owner decisions

- **O1. Mechanism and name.** *Recommended:* `DefaultBbsCryptoProvider.MaxProofMessageCount`
  (`int`, `get; init;`), bounding U + R in `VerifyProof` only. *Alternatives rejected:*
  (a) a `VerifyProof` overload taking the expected total message count. The main consumer cannot
  call it (finding 8); it changes the interface or needs a default interface method; and FR-5
  change 7 records that `VerifyProof` "needs no total-count argument". A caller with a fixed schema
  is served by setting the property to its count. (b) Both mechanisms: more surface, for no caller
  today. The name is open: `MaxProofMessageCount` is my pick over `MaxMessageCount`, which reads as
  if it also bounded `Sign`/`Verify`.
- **O2. The default.** *Recommended: 4096.* That is the cap `CapableInMemoryKeyStore` already puts on
  BBS signing, so every proof derivable from a store signature verifies by default. It is about 180
  times the largest W3C bbs-2023 test vector. It bounds one proof to **1.7 s** of CPU on an M3 Max
  core (likely 2–4 s on CI-class x64; not measured), against 12.6 s for a 960 KB proof today. That
  is a cap, not a cure, and the README says so and tells network verifiers to lower it.
  *Alternatives:* **1024** (0.42 s worst case, 4× better) would reject proofs of store-signed
  credentials with 1,025–4,096 messages, a contradiction inside the library, and bbs-2023 users
  could not raise it (finding 9). **No default limit** (opt-in, `int.MaxValue`) leaves every
  dataproofs and DI verifier exposed until it acts.
- **O3. SemVer.** The property is new public API: minor at least. The default changes documented
  behaviour. FR-5 change 7 says "the raw provider still has no message-count limit of its own",
  and a valid proof over more than 4096 messages that verifies on 1.8.0 returns `false` by
  default. Read strictly, §8 ("breaking documented valid callers is major") makes the next release
  **2.0.0**. *Recommended:* classify it as **minor (1.9.0)**, recording the default under
  "Security"/"Changed" with how to restore the old behaviour (`MaxProofMessageCount =
  int.MaxValue`). Reasons: it is a denial-of-service fix; no known credential is near 4096; the
  library already refuses to sign more than 4096 messages through its store. The owner may instead
  hold to the strict reading (2.0.0), or amend §8 with a sentence on default resource limits. I am
  not deciding §8 for the owner.
- **O4. Version and CHANGELOG handling in this PR.** `NetCryptoVersion` stays 1.8.0. 1.8.0 is
  tagged by the owner on `f844b37`, and `release.yml` builds the tagged commit, so this merge
  cannot change it. Entries go under `## [Unreleased]` only: **Security** (the bound), **Added**
  (`MaxProofMessageCount`) and **Changed** (the default rejects proofs over 4096 messages). The PR
  adds the first line of `PublicAPI.Unshipped.txt`. Several issues merge in this run with no release
  between them, so the next release number is chosen when `[Unreleased]` is closed, from everything
  it holds. With this PR in it, that is at least a minor release. *Recommended:* no version bump in
  this PR; the release PR bumps once.

## 5. Implementation checklist (Phase 2, after approval)

- [x] `src/NetCrypto/DefaultBbsCryptoProvider.cs`: `MaxProofMessageCount` (`get; init;`, default
      4096, `init` validates ≥ 0) with XML docs; `ProofFixedLength` constant; the check in
      `VerifyProof` after `ReadAscendingIndices` and before both encodings; `VerifyProof` gets its
      own `<remarks>` on top of `<inheritdoc/>` stating the bound; rewrite the "This provider has no
      message-count limit" sentence in the list-reading comment block.
- [x] `src/NetCrypto/ICryptoProvider.cs`: `IBbsCryptoProvider.VerifyProof` remark ("the proof's
      length and the revealed count set the verifier's work; bound them for untrusted senders;
      `DefaultBbsCryptoProvider` does with `MaxProofMessageCount`").
- [x] `src/NetCrypto/PublicAPI.Unshipped.txt`: `MaxProofMessageCount.get` and `.init`.
- [x] Tests (new `tests/NetCrypto.Tests/Crypto/BbsVerifyProofWorkBoundTests.cs`, `NativeFFI`
      unless noted):
  - [x] **T1 Boundary, no clock.** For three valid proofs over L = 3 (reveal {0,2}: U=1, R=2;
        reveal none: U=3, R=0; reveal all: U=0, R=3), `MaxProofMessageCount = 3` verifies and
        `= 2` returns `false`. The reveal-all case kills a check that counts U only; reveal-none
        kills one that counts R only. Plus the 272-byte proof over 0 messages: `= 0` verifies.
  - [x] **T2 No overflow at the top.** `MaxProofMessageCount = int.MaxValue`: the ordinary proof
        verifies (an `int` product `32 * (int.MaxValue − R)` would wrap and reject it).
  - [x] **T3 Constant time, default provider.** (a) A 320 KB proof (the 336-byte proof padded to
        U = 10,002, R = 1) and (b) a 272-byte proof with R = 10,000 revealed messages are each
        rejected (`false`) in under 250 ms, best of three, after one unmeasured warm-up call.
        Without the check each takes about 4.2 s here.
  - [x] **T4 Allocation does not follow the proof.** With `MaxProofMessageCount = 10`, rejecting an
        over-limit proof of 33 KB and one of 320 KB allocates the same managed bytes (within 1 KiB),
        and under 4 KiB. This pins the claim against a managed copy or parse of the proof. It is
        not the revert proof: without the check, managed allocation is also small, because
        zkryptium's allocations are native.
  - [x] **T5 Fault order kept.** Beside an over-limit proof, a `null` revealed message is still
        `ArgumentException` (`ParamName` `messages`, as today; #43 owns the name), a 95-byte public
        key is still `ArgumentException("publicKey")`, and unsorted indices are still `false`.
  - [x] **T6 Default and relation.** `new DefaultBbsCryptoProvider().MaxProofMessageCount == 4096`
        `== CapableInMemoryKeyStore.MaxBbsMessageCount`. A negative value throws
        `ArgumentOutOfRangeException` naming `value`. 0 and `int.MaxValue` are accepted. This test
        runs on all legs; it makes no native call.
  - [x] **T7 BBS-absent (`BbsAbsent` category, in `BbsUnavailableTests`).** A provider with
        `MaxProofMessageCount = 1` is constructible, and `VerifyProof` with an over-limit proof
        throws `BbsUnavailableException`: availability is still checked first.
  - [x] Existing DI tests still resolve `DefaultBbsCryptoProvider`; add one asserting a
        pre-registered configured instance survives `AddNetCrypto()` with its limit.
- [x] **Revert proof:** delete the check → T1 (the `= 2` cases) fails at the `false` assertion and
      T3 at the elapsed-time assertion; T2 fails with the `long` cast removed; T5 fails with the
      check moved above the list reads. Restore; record each in the Review.
- [x] `samples/NetCrypto.Samples.Bbs/Program.cs`: a short step that sets `MaxProofMessageCount` and
      shows a proof over more messages returning `false` (FR-17 coverage, BBS-absent path intact).
- [x] `netcrypto-prd.md` FR-5: new **change 9 "Bound the work of `VerifyProof`" (issue #56)**,
      with an AC for T1–T7; edit change 7's "(The raw provider still has no message-count limit of
      its own; `CapableInMemoryKeyStore` does.)" to scope it to `Sign`/`Verify`/`DeriveProof`;
      replace change 8's "How long a valid-length proof a verifier should accept is a separate
      question, issue #56" with a pointer to change 9.
- [x] `README.md` "BBS verification": a paragraph "**Proofs from the network: bound the work**"
      covering the cost per message, the default and what it costs, how to lower or raise it
      (including the DI line), that `false` is also returned for an over-limit legitimate proof,
      and that request size and rate limits are still needed.
- [x] `CHANGELOG.md` `[Unreleased]`: Security, Added, Changed (per O3/O4 as decided).
- [x] Gates: `adversarial-pass` (fresh blocking subagent, time-boxed, attacks below);
      `input-validation-sweep` over the new `init` accessor and `VerifyProof`; native build and
      `cargo test`; `dotnet build -warnaserror`; suite with native present and BBS-absent; all
      samples; API coverage check.
- [x] Review section filled in.

**Adversarial attacks to brief (in order, about 40 minutes, no more than 60):** (1) get the native
call to run past the bound: lengths around `272 + 32·(Max − R)`, unaligned lengths, R = Max,
R > Max, a messages/indices count mismatch, `Max ∈ {0, 1, int.MaxValue}`; (2) any remaining input
whose verify cost grows faster than its byte size (header, ph, message bytes, list `Count` lies);
(3) a list whose `Count` changes between reads, to make the bound and the encoder see different R;
(4) the `init` accessor through `with`-like paths, reflection and default construction; (5) fault
order and exception types against `main`; (6) timing-test flakiness under load.

## 6. Acceptance evidence (maps to the issue's "Done when")

| Issue "Done when" | Evidence |
|---|---|
| The plan chooses the bounding mechanism and records why | §2, D1–D5, O1, O2 |
| The check runs before any native call and allocates nothing that grows with the proof's length | D3; T3 (time), T4 (allocation), T7 (order relative to availability); code review of the placement |
| A test shows an oversized proof is rejected in constant time, proven by revert | T3, plus the clock-free T1; revert record in Review |
| XML docs and FR-5 state the bound; the README tells network verifiers what to configure | checklist items for `DefaultBbsCryptoProvider`, `IBbsCryptoProvider`, FR-5 change 9, README |
| The plan considers `DeriveProof` and `Verify` (and `Sign`) | D4 |

## 7. Out of scope — reported, not fixed

- zkryptium recreates all generators on every call and uses a naive MSM (finding 3). Generator
  caching and a Pippenger MSM would cut the per-message cost substantially, but upstream, and they
  do not make it constant.
- dataproofs-dotnet exposes no way to pass a configured `IBbsCryptoProvider` to
  `Bbs2023Cryptosuite` (finding 9), so its users get the default and cannot change it. That needs
  a dataproofs change. RDF canonicalization of an attacker's reveal document is dataproofs' own
  cost to bound.
- #50, #43, #49, #52, #47, #42, #54, #53: untouched (finding 11 for #50).

## Review

Phase 2, on macOS arm64 (Apple M3 Max), .NET 10, Release. Scratch files under
`/private/tmp/claude-501/-Users-moises-Projects-crypto-dotnet/02692e24-c025-475d-b8f9-26345564ef9d/scratchpad/`
(`issue56-*`).

### What was built (deviations from §5: none in scope)

- `DefaultBbsCryptoProvider.MaxProofMessageCount` (`get; init;`, default
  `DefaultMaxProofMessageCount = 4096`, `init` rejects negatives with
  `ArgumentOutOfRangeException(value)`; explicit `readonly` backing field, validated in the
  accessor, L11). `ProofFixedLength = 272`. In `VerifyProof`, after `ReadAscendingIndices` and
  before `EncodeMessages`/`EncodeIndices`:
  `indices.Length > Max || proof.Length > 272 + (long)32 * (Max − indices.Length)` → `false`.
  `EncodeMessages` moved below the check (D3).
- The `<remarks>` on the implementation's `VerifyProof` were **not** added: an explicit
  `<remarks>` beside `<inheritdoc/>` replaces the interface's remarks. The interface's
  `VerifyProof` remarks carry the paragraph instead, naming `DefaultBbsCryptoProvider.MaxProofMessageCount`.
- Tests: `tests/NetCrypto.Tests/Crypto/BbsVerifyProofWorkBoundTests.cs` (T1–T5; T6 in the
  category-free `BbsProofMessageLimitSettingTests` in the same file), T7 in `BbsUnavailableTests`,
  two DI tests in `ServiceCollectionExtensionsTests`.
- Sample section 10, samples README, README "Proofs from the network" paragraph, FR-5 change 9
  plus AC, rescoped sentences in changes 7 and 8, CHANGELOG `[Unreleased]` (Security, Added,
  Changed), `PublicAPI.Unshipped.txt`.

### Commands and results

| Step (as `build.yml`) | Result |
|---|---|
| `cargo build --release --locked`; `cargo test --release --locked` | ok; 3 passed |
| `dotnet build NetCrypto.sln -c Release -warnaserror` | 0 warnings, 0 errors |
| `dotnet test … --filter "Category!=BbsAbsent"` (native present) | 1741 + 21 passed, 0 failed |
| every `samples/*/` | all 11 exit 0; Bbs section 10 prints `[ok]` twice |
| `tools/ApiCoverageCheck -- samples` | "API coverage OK" |
| BBS-absent: `git archive HEAD` → scratch, `git init` + remote (SourceLink), no native build, `-warnaserror` build | 0/0; no `libzkryptium_ffi*` in any output |
| BBS-absent: `dotnet test … --filter "Category!=NativeFFI"` | 1361 + 21 passed, 0 failed (incl. T6, T7, both DI tests) |
| BBS-absent: Bbs sample | exit 0 via the unavailable path |

Bounded rejection on the built head (`issue56-repro`, section `bounded`): over-limit proofs of
320 KB and 960 KB return `false` in 0.4–0.5 µs with 184 B of managed allocation; a 272-byte proof
with 30,000 revealed messages in 301 µs (the list reads); an honest 336-byte proof still verifies
(4.7 ms).

### Regression tests proven genuine (revert, run, restore)

| Revert | Result |
|---|---|
| R1: delete the check | T1: all 5 boundary cases fail at `Verify(Limited(messageCount - 1), p) … to be False … but found True`; T3: both timing tests fail at the budget (4154 ms, 4158 ms vs 250). T2, T4, T5 pass (expected). |
| R2: drop the `(long)` cast | only `NoLimit_DoesNotOverflow` fails: `Verify(Limited(int.MaxValue), p) to be True, but found False` |
| R3: move the check above the list reads | only `BesideAnOversizedProof_ANullRevealedMessage_IsStillAnArgumentFault` fails: no exception thrown |
| R4 (extra, BBS-absent copy): a length cap before `EnsureNativeAvailable` | T7 fails: `Expected a BbsUnavailableException … but no exception was thrown` |

Each source file was restored from a saved copy and compared with `cmp`. T4 (allocation) is not
revert-proven and says so in its comment: zkryptium's allocations are native.

### Input-validation sweep (NFR-3)

- `MaxProofMessageCount.init`: (a) not applicable (value type); (b) `-1`, `int.MinValue` →
  `ArgumentOutOfRangeException` with `ParamName == "value"` (T6); (c) `0` (accepts only the
  272-byte proof over no message, T1), `int.MaxValue` and `int.MaxValue − 1` (no overflow, T2).
- `VerifyProof`, new path: (a) null proof/lists unchanged (`ArgumentNullException` first); empty
  proof → under any cap → zkryptium `false`; (b) oversized proof → `false`, no exception; (c) a
  valid proof one message over the cap → `false` (T1). `Max − indices.Length` cannot overflow (the
  first clause short-circuits when `indices.Length > Max`, both non-negative); the product is
  `long`. No new exception type can escape. The adversarial pass's 68-row matrix (below) shows every
  existing fault identical to `main`.

### Adversarial pass (fresh blocking subagent, ~75 min; `scratchpad/issue56-adv1/`)

No bypass. Every input over the bound returned `false` in ≤ 0.05 ms (Max ∈ {0, 1, 64, 4096} ×
R ∈ {0, 1, Max/2, Max, Max+1} × length offsets −all…+320000). Lying lists: `Count` and elements
read once, the bound and encoder see one snapshot (a `Count` that answers 1 then 100k returned in
2.9 ms). DI and a 14-thread shared instance (4,000 mixed calls): no wrong result. Faults: 68-row
matrix on `main` and the fix, byte-identical outputs. Timing class under 42 `yes` processes on 14
cores: 5/5 passes. Mutants: check removed (7 fail), `int` arithmetic (1), check before reads (1),
`>=` for `>` (6).

Findings and what was done:

- **F1 (medium, claim).** At the default, an at-cap proof (R = 1, U = 4095, 131 KB) costs 1,709 ms,
  13 µs per proof byte, the same rate as before; several such proofs cost several times that. The
  cap bounds one call, not the cost per byte. *Done:* the CHANGELOG Security headline ("a proof's
  sender no longer chooses how long `VerifyProof` works") was false at the default and now reads
  "how long one `VerifyProof` call can work is now capped"; the CHANGELOG, README and FR-5 say
  "bounds one call, not the cost per byte" with the 131 KB / 1.7 s figure, and tell network
  verifiers to lower the cap and limit request size and rate. The default (4096) is the owner's O2
  and is unchanged; the pass's suggestion of a lower verify default is reported to the owner.
- **F2 (low, scope).** `Verify` is uncapped (20,000 empty messages: 8.3 s). Approved scope (D4).
  *Done:* the README bullet now names a holder verifying a received credential as untrusted input
  and points to #50.
- **F3 (nit, false test remark).** "over ×10⁴ on the passing side": the revealed-messages test
  measures 82–88 µs. *Done:* now "over ×10³", with the figure.
- **F4 (survivors, listed, not chased).** M4 drop the `indices.Length > Max` clause: same cost (the
  length clause then admits at most 240 bytes, which zkryptium rejects in ~0.17 ms). M5 count R
  from `revealedMessages`: same cost (zkryptium compares the counts before hashing). M6 encode
  messages before the check: harmless (sized from messages, not the proof); FR-5's "before either
  list is encoded" is a description of the code that no test pins.
- **F5 (contrived).** `MaxProofMessageCount` read twice in the condition; only a reflection write to
  a live instance's `readonly` field could differ between reads, and every interleaving fails
  closed. Not changed.
- **F6 (pre-existing, #50).** `EncodeMessages`'s unchecked sum (> 2 GiB of messages): with an
  over-limit proof the call now returns `false` before encoding instead of throwing. Not reached at
  runtime.

Not reached by the pass: the full suite under load, the absent leg (run here instead, above), the
2 GiB overflow.
