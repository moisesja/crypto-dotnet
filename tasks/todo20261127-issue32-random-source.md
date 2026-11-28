# Issue #32 — Expose a public CSPRNG seam for consumers (salts, nonces)

- **Issue:** https://github.com/moisesja/crypto-dotnet/issues/32 (no comments at kickoff)
- **Branch:** `feat/random-source-issue-32` (created from `main` @ `388cff1`, before any edit)
- **Status:** IMPLEMENTED — plan approved by the owner on 2026-11-27 (relayed by the
  orchestrator: "D1. Add it. D2. Always from the O.S."; decisions O3–O5 proceed on the
  recommendations as working defaults). Sections 1–9 below are the plan as approved and are kept
  as written; where the implementation differs, the **Review** section at the end says so and is
  authoritative.
- **Governing requirements:** concept §1 (purpose), PRD FR-9 (DI), FR-17 (samples + coverage
  check), NFR-1, NFR-3, NFR-4, NFR-5, NFR-6, §8 per-release hygiene. No FR covers randomness
  today — this issue adds one (proposed **FR-23**).

---

## 1. Recommendation: ship it, in a deliberately narrow form

The issue offers two outcomes. **Which one is the owner's call.** My recommendation is to ship.

**Why ship**

1. *The concept already says so.* Concept §1: "no domain library ever binds directly to a specific
   crypto implementation (NSec, NBitcoin.Secp256k1, Nethermind.Crypto.Bls, the zkryptium FFI, **or
   the .NET base class library**)". `Hash` (FR-10), `Hkdf` (FR-4) and `Base64Url` (FR-16b) are thin
   BCL wrappers that exist for exactly this reason. Randomness is the one BCL crypto access point
   consumers still have to reach around NetCrypto for.
2. *The demand is real and already costs the stack two documented exceptions.*
   - credentials-dotnet: public `IRandomSource` + `BclRandomSource`
     (`src/Credentials.Core/Cryptography/`), a recorded PRD deviation (FR-052), open issue #48.
   - dataproofs-dotnet: public `IJoseCryptoProvider.Fill(Span<byte>)` → `RandomNumberGenerator.Fill`
     in `JoseCryptoProvider.cs:113`, carried on its banned-symbol allow-list with a note "if
     NetCrypto grows a SecureRandom API, reroute here".
   - didcomm-dotnet: two direct BCL draws (`PickupIds.cs:23`, `ForwardProcessor.cs:570`).
3. *It is small.* Three public types (three methods and one constructor between them), one DI
   line, no new dependency, no native change, no behavior change to any existing API.
4. *The real risk — an injectable generator reaching key generation — is avoidable by
   construction* (§3 below), so shipping does not have to weaken anything.

**The honest case against** (so the owner can weigh it): the seam adds no cryptography —
`RandomNumberGenerator.Fill` is already the canonical platform CSPRNG call; an injectable RNG
is a classic way to break a system by accident (a test double left registered); and NetCrypto
cannot verify the quality of an injected source's output at all. Closing is defensible.

**What closing would involve instead** (not planned in detail): no code. A docs-only PR that
(a) adds "Randomness" to concept §3 and PRD §7 as out of scope with the rationale "the CSPRNG is a
platform service, not an algorithm; NetCrypto can add nothing to it and an injectable generator is
a liability", (b) amends concept §1 so "the .NET base class library" carries an explicit carve-out
for `RandomNumberGenerator` (otherwise the purpose statement contradicts the decision), and (c) a
closing comment on #32. Downstream then amends credentials-dotnet FR-052 (its #48) and dataproofs
keeps its allow-list entry. The two `RandomNumberGenerator.Fill` calls in `DefaultKeyGenerator`
stay as they are.

---

## 2. Evidence gathered (verified against code, not taken from the issue)

**Every randomness source under `src/`**

| Site | What it draws | Managed draw? | Plan |
|---|---|---|---|
| `DefaultKeyGenerator.cs:310` `GenerateSecp256k1` | 32-byte candidate private scalar (`RandomNumberGenerator.Fill`, retried until valid) | yes | move to `DefaultRandomSource` (hard-wired) |
| `DefaultKeyGenerator.cs:353` `GenerateBls` | 32-byte IKM for blst keygen (`RandomNumberGenerator.Fill`) | yes | move to `DefaultRandomSource` (hard-wired) |
| `DefaultKeyGenerator.cs:198/229` Ed25519 / X25519 | key generated inside libsodium (`NSec Key.Create`) | no — inside backend | unchanged, documented |
| `DefaultKeyGenerator.cs:258` P-256/384/521 | key generated inside the platform (`ECDsa.Create(curve)`) | no — inside platform | unchanged, documented |
| `DefaultCryptoProvider.cs` `SignEcDsa` | per-signature ECDSA nonce, inside the platform | no | unchanged, documented |
| `native/zkryptium-ffi` `bbs_proof_gen` | proof blinding scalars, inside zkryptium (`rand` 0.8 / `getrandom`) | no — inside Rust | unchanged, documented |
| `CapableInMemoryKeyStore.cs:941` `NewInstanceId` | `Guid.NewGuid()` — an opaque uniqueness token, not a secret or nonce | n/a | unchanged (see D6) |

secp256k1 and BLS signing are deterministic (RFC 6979 / BLS) and draw nothing.
So only **two call sites, covering 3 of the 8 key types** (secp256k1; BLS G1 and G2 share one
path), draw bytes in managed code at all. The other 5 key types (Ed25519, X25519, P-256, P-384,
P-521) are generated inside libsodium or the platform. That fact drives decision O2.

**The issue's factual claims**

- "NetCrypto uses `RandomNumberGenerator` internally and exposes no public random seam" — true
  (two sites above; `PublicAPI.Shipped.txt` contains no random type).
- "credentials-dotnet … `IRandomSource` / `BclRandomSource` … deviation from its PRD (FR-052)" —
  true. Shape: `void Fill(Span<byte> destination)`, `byte[] GetBytes(int count)`; DI
  `TryAddSingleton<IRandomSource, BclRandomSource>` + `CredentialsBuilder.UseRandomSource`.
  Only production caller: `Bbs2023Deriver` (`_random.GetBytes(32)` for the BBS presentation header).
- "DataProofsDotnet.Jose has its own `SaltSource`" — true but understated. `SaltSource` is an
  internal static formatter; the seam is the **public** `IJoseCryptoProvider.Fill(Span<byte>)`,
  whose callers are SD-JWT salts, SD-JWT decoy digests **and JWE content-encryption keys and IVs**
  (`JweBuilder.cs:378/425/471`). `SdJwtIssuer.IssueAsync` is static and does
  `new JoseCryptoProvider()` — there is no DI on that path.

**What both consumers need to adopt as-is**

- credentials-dotnet: something its default `IRandomSource` can delegate to, offering fill-a-span
  and get-N-bytes; resolvable from DI.
- dataproofs-dotnet: a `Fill(Span<byte>)` it can call from a parameterless-constructed provider
  (no DI available).

**PRD / concept on randomness and public surface**

- PRD and concept say nothing about a random API today. Concept §1 is the only relevant statement.
- New public surface goes in `PublicAPI.Unshipped.txt` (promoted at release, PRD §8).
- FR-17 coverage check (`tools/ApiCoverageCheck`) is a **substring** check over `samples/**/*.cs`.
  `Fill` and `GetBytes` already occur there (`Array.Fill`, `RandomNumberGenerator.GetBytes`,
  `Encoding.UTF8.GetBytes`), so the check would pass **vacuously** for the new members (the L14
  trap). Genuine sample usage is therefore a checklist item with its own evidence, not something
  the tool can prove.

**Baseline on this branch (before any change)**

- `dotnet build NetCrypto.sln -c Release` → 0 errors; `dotnet test … --filter "Category!=BbsAbsent"`
  → 1275 + 21 passed, 0 failed (native library present).
- **`dotnet build … -warnaserror` FAILS on untouched `main`** — see §7.

---

## 3. Design

### 3.1 Public API (namespace `NetCrypto`)

```csharp
public interface IRandomSource
{
    void Fill(Span<byte> destination);
}

public sealed class DefaultRandomSource : IRandomSource
{
    public DefaultRandomSource();
    public void Fill(Span<byte> destination);
}

public static class RandomSourceExtensions
{
    public static byte[] GetBytes(this IRandomSource source, int count);
}
```

DI: `AddNetCrypto()` gains `services.TryAddSingleton<IRandomSource, DefaultRandomSource>();`
(same Posture-1 swap seam as the three existing registrations).

`PublicAPI.Unshipped.txt` entries (7):

```
NetCrypto.DefaultRandomSource
NetCrypto.DefaultRandomSource.DefaultRandomSource() -> void
NetCrypto.DefaultRandomSource.Fill(System.Span<byte> destination) -> void
NetCrypto.IRandomSource
NetCrypto.IRandomSource.Fill(System.Span<byte> destination) -> void
NetCrypto.RandomSourceExtensions
static NetCrypto.RandomSourceExtensions.GetBytes(this NetCrypto.IRandomSource! source, int count) -> byte[]!
```

### 3.2 Contract

- **`DefaultRandomSource.Fill`** — fills every byte of `destination` from the platform CSPRNG
  (`System.Security.Cryptography.RandomNumberGenerator`), or throws; never a partial fill. An empty
  span is a no-op. Stateless, thread-safe, safe as a singleton.
- **`RandomSourceExtensions.GetBytes`** — NetCrypto-owned, not overridable:
  - `source` null → `ArgumentNullException("source")`;
  - `count < 0` or `count > Array.MaxLength` → `ArgumentOutOfRangeException("count")` *before*
    any allocation (NFR-3 names "an oversized length parameter" explicitly; unguarded,
    `new byte[-1]` leaks `OverflowException` and `new byte[int.MaxValue]` an `OutOfMemoryException`);
  - allocates a fresh `byte[count]` itself, calls `source.Fill(array)`, returns it. `count == 0`
    returns an empty array.
- **`IRandomSource` (implementer contract, stated in XML docs):** MUST write every byte of
  `destination` or throw; MUST be safe for concurrent calls (it is registered as a singleton);
  output MUST be unpredictable (a CSPRNG) in production. Synchronous by design (D4).

### 3.3 Positions on the questions a crypto reviewer will ask

**(a) Is key generation routed through an injectable source? — No. Deliberately.**
`DefaultKeyGenerator` draws its two managed byte draws from a *hard-wired*
`private static readonly DefaultRandomSource` (the same pattern `CapableInMemoryKeyStore` already
uses for its non-injected `KeyVerificationGenerator`, lesson L12: "verify through an internal
provider, not the injected one"). No NetCrypto type accepts an `IRandomSource`. Reasons:

1. An injectable generator on a key-generation path is a way to weaken every key silently, and
   NetCrypto cannot detect it (see (c)).
2. It would be a *half-seam*. Only secp256k1 and BLS draw in managed code; Ed25519/X25519 draw
   inside libsodium and P-256/384/521 inside the platform. An injected source would govern 3 of 8
   key types and silently not the other 5 — worse than governing none, because "I plugged in my
   HSM generator" would be believed and false. Closing that gap means hand-rolling scalar
   generation for five key types in place of libsodium/platform keygen — a far larger and riskier
   change than this issue, and contrary to FR-6 ("migrate verbatim").
3. Both things an injectable keygen source would be used for already have a correct API:
   deterministic keys for tests → `IKeyGenerator.FromPrivateKey`; hardware-generated keys →
   `IKeyStore` / `ICapableKeyStore.GenerateAsync`, where the key is born inside the custody
   boundary and never leaves.

The issue's "the internal call sites use it" is met in the sense that they use **the default
implementation** — after the change `RandomNumberGenerator` is referenced in exactly one file under
`src/`. They do not use an *injected* source. This reading is flagged as owner decision **O2**.

**(b) How is a caller-supplied or deterministic source kept from being mistaken for a secure one?**

1. *Structurally:* NetCrypto's own secret-producing paths cannot receive one (a) — pinned by tests
   (T5, T6).
2. *NetCrypto ships no deterministic or test implementation* in `src/`. A test double is five
   lines in the consumer's test project; a shipped `DeterministicRandomSource` is one
   `AddSingleton` away from production.
3. *No process-global mutable default* (no `RandomSource.Default = …` setter): a global hook can be
   swapped by any code in the process, invisibly at the call site, and races.
4. *Docs say what the seam is and is not:* the interface XML doc, README and FR-23 state that
   NetCrypto does not and cannot verify an injected source, that registering one does **not**
   change NetCrypto's key generation, signing nonces or BBS proof randomness, and that a
   deterministic source belongs in test code only.
5. The samples teach the swap with a *decorator over the default* (metering), not with a
   fixed-bytes source (D5).

The DI composition root is trusted exactly as it already is: whoever can register an
`IRandomSource` can already register an `IKeyGenerator` or `ICryptoProvider`. The seam adds no
adversarial capability there; what it adds is an *accidental* failure mode, which the five points
above are aimed at.

**(c) What is guaranteed and validated at the boundary (NFR-3, NFR-6)?**

- NFR-3: `GetBytes` argument guards as in 3.2, parameter-named, before any work. `Fill` takes a
  span — it cannot be null, and every length is valid.
- NFR-6, stated honestly per sub-requirement:
  1. *Validate backend output shape:* guaranteed **by construction**. The single-method interface
     means an injected source never chooses a length and never returns a buffer; NetCrypto
     allocates the array, so a wrong-length, null, shared or retained result is unrepresentable.
     (This is why `GetBytes` is an extension method and not a second interface member — D1.)
  2. *Advertised identity vs produced output:* not applicable — random bytes carry no identity.
  3. *Defensive copies:* the array is freshly allocated per call and referenced by nobody else;
     a `Span<byte>` cannot be retained by the source past the call.
  - **Not verifiable, and said so:** the *content*. No test distinguishes a good CSPRNG from a
    counter; a source that writes nothing yields zeros. NetCrypto does not pretend otherwise with
    a heuristic (an "all-zero" or "unchanged buffer" check passes a source that writes `0x01`
    forever and gives false assurance). This limit is the reason for (a).
  - Exceptions thrown by an injected `Fill` propagate unchanged (same instance), consistent with
    NFR-3's caller-supplied-code boundary; a partially filled array is never returned.
  - Mixing injected output with platform randomness (which would make a bad source harmless) was
    considered and rejected: it defeats the issue's stated test-vector purpose.

**(d) Thread safety.** `DefaultRandomSource` is stateless over the BCL's thread-safe static;
covered by an NFR-4 parallel test (8 threads × 100 ops, one shared instance). The interface doc
requires implementations to be thread-safe; NetCrypto cannot enforce that on injected code.

**(e) Wiring.** Identical to the existing providers: interface + sealed `Default*` class with a
public parameterless constructor + `TryAddSingleton` in `AddNetCrypto()`. Consumers take
`IRandomSource` by constructor injection in *their* types, or `new DefaultRandomSource()` where
they have no container (as dataproofs already does with `new DefaultCryptoProvider()`).
NetCrypto's own types take no `IRandomSource` and there is no static default.

### 3.4 Downstream adoption (read-only check; no edits to sibling repos)

- credentials-dotnet (#48): `BclRandomSource` becomes a two-line adapter over
  `NetCrypto.IRandomSource` (`Fill` → `Fill`, `GetBytes` → the extension), or its interface is
  retired in favor of NetCrypto's. Its call site `_random.GetBytes(32)` compiles unchanged against
  the extension.
- dataproofs-dotnet: `JoseCryptoProvider.Fill` becomes `_random.Fill(destination)` with
  `_random = new DefaultRandomSource()` (or an added constructor overload).
- **Name collision to expect (see O3):** `Credentials.Rdfc/Internal/Bbs2023Deriver.cs` imports both
  `Credentials.Cryptography` and `NetCrypto` and names `IRandomSource` unqualified. Upgrading
  credentials-dotnet to the NetCrypto release that contains this type produces CS0104 in that one
  file until it is qualified. Compile-time, one file, in the file #48 edits anyway.
- Not covered by this seam: uniform integers (didcomm `RandomNumberGenerator.GetInt32`). Out of
  scope — the issue asks for bytes; reported as an out-of-scope finding.

---

## 4. Decisions

### Owner's to make (each with my recommendation)

- **O1 — Ship or close.** Recommend **ship** (§1).
- **O2 — Key generation stays on the platform CSPRNG, not on an injectable source.** Recommend
  **yes, hard-wired** (§3.3a). Alternative: `DefaultKeyGenerator(IRandomSource)` — rejected as a
  half-seam that can weaken keys and cannot be validated.
- **O3 — Type name `IRandomSource` / `DefaultRandomSource`.** Recommend **these names**: they match
  the consumer type the request was modelled on (making "one seam for the stack" a `using` change
  if credentials-dotnet later retires its own) and the library's `IX` / `DefaultX` convention.
  Cost: the one-file CS0104 in credentials-dotnet on upgrade. Alternative: a distinct name
  (`ISecureRandom` / `DefaultSecureRandom`) — no collision, but two differently named seams for
  the same thing, and "Secure" in the name of an interface a test double may implement.
- **O4 — Version and CHANGELOG** (§6): entries under `[Unreleased]`, API in
  `PublicAPI.Unshipped.txt`, **no** `NetCryptoVersion` bump in this PR. Next release ≥ 1.8.0.
- **O5 — The red `main` build (NU1902)** (§7): recommend fixing it as a separate first commit on
  this branch. Alternative: its own `chore/` PR merged first.

### Made by me (alternative rejected, and why)

- **D1 — `GetBytes` is a NetCrypto-owned extension over a one-method interface.** Rejected: two
  interface members mirroring credentials-dotnet exactly — then every implementation writes its
  own `GetBytes` and NetCrypto can guarantee nothing about length, nullness or aliasing of what an
  injected source returns. Rejected: a default interface method — overridable, so same problem.
- **D2 — Interface + default class, not a static helper only.** A static `SecureRandom.Fill/GetBytes`
  (the `Hash` idiom) would satisfy credentials-dotnet FR-052 literally but give the stack no
  shared injection point, which is the issue's stated purpose. It is the natural fallback if the
  owner wants the BCL wrapped but no injectability at all.
- **D3 — Register `IRandomSource` in `AddNetCrypto()`** although no NetCrypto type consumes it:
  the registration *is* the stack-wide swap point; without it each consumer library would `TryAdd`
  its own default.
- **D4 — Synchronous only.** Both consumers call it synchronously and a span cannot cross an
  `await`. A remote (KMS/HSM) generator should buffer or seed a local DRBG. An async member can be
  added later on a derived interface, as `ICapableKeyStore` did for `IKeyStore`.
- **D5 — No new sample project.** Randomness is folded into `Samples.Encryption` (which today
  teaches `RandomNumberGenerator.GetBytes` for keys and nonces — the reach-around this issue
  removes) and `Samples.DependencyInjection` (resolve, override with a metering decorator, and
  show that key generation ignores the registered source). Rejected: a twelfth project for three
  members.
- **D6 — `CapableInMemoryKeyStore.NewInstanceId` keeps `Guid.NewGuid()`.** It is an opaque
  uniqueness token for the reference store, not a byte draw, and nothing depends on its
  unpredictability. Rejected: routing it through the source — changes the id's bit layout for no
  security gain.
- **D7 — No deterministic / test `IRandomSource` ships in `src/`** (§3.3b).
- **D8 — Nothing is added that issues #33–#36 would have to undo.** `DefaultBbsCryptoProvider`
  gains no constructor parameter. The pin in T6 means a later issue that wants a NetCrypto type to
  accept an `IRandomSource` must change one test and FR-23 deliberately.

---

## 5. Checklist

### Phase 2a — pre-existing blocker (only if O5 = fold in)

- [x] `Directory.Packages.props`: `Microsoft.SourceLink.GitHub` 10.0.300 → 10.0.303, as its own commit.
- [x] `dotnet build NetCrypto.sln -c Release -warnaserror` → 0 warnings, 0 errors.

### Phase 2b — implementation

- [x] `src/NetCrypto/IRandomSource.cs` — interface + XML docs (contract, what it does not govern).
- [x] `src/NetCrypto/DefaultRandomSource.cs` — sealed, the only file in `src/` that references
      `RandomNumberGenerator`.
- [x] `src/NetCrypto/RandomSourceExtensions.cs` — `GetBytes` with the three guards.
- [x] `src/NetCrypto/DefaultKeyGenerator.cs` — the two `RandomNumberGenerator.Fill` calls go through
      a hard-wired `private static readonly DefaultRandomSource`; comment says why it is not injected.
- [x] `src/NetCrypto/ServiceCollectionExtensions.cs` — fourth `TryAddSingleton`; XML doc updated.
- [x] `src/NetCrypto/PublicAPI.Unshipped.txt` — the 7 entries.

### Phase 2c — tests (`tests/NetCrypto.Tests`)

- [x] **T1** `DefaultRandomSource.Fill`: lengths 0, 1, 16, 32, 4096; every position written (first
      and last byte included), using repeated draws so the assertion's false-failure probability is
      ≤ 2⁻²⁵⁶ and stated in a comment (L17: no assertion on random bytes that can flake).
- [x] **T2** `GetBytes`: exact length for 0, 1, 16, 32, 1024; a fresh array per call; guards —
      null source → `ArgumentNullException("source")`; `-1`, `int.MinValue`, `int.MaxValue`,
      `Array.MaxLength + 1` → `ArgumentOutOfRangeException("count")`, each `.WithParameterName(...)`.
- [x] **T3** Injected-source doubles (NFR-6): the double receives a span of exactly `count`;
      a fixed-bytes double's bytes come back exactly (the test-vector use case); a throwing double's
      exception propagates as the same instance and nothing is returned.
- [x] **T4** NFR-4: 8 threads × 100 ops on one shared `DefaultRandomSource`; lengths correct; all
      800 32-byte outputs pairwise distinct (bound stated).
- [x] **T5** Threat-model pin (behavioral): with a counting, constant-writing `IRandomSource`
      registered before `AddNetCrypto()`, generate every `KeyType` twice through the resolved
      `IKeyGenerator` → the double saw zero calls and each pair of private keys differs.
- [x] **T6** Threat-model pin (structural, in `NonFunctional/`): no exported NetCrypto type other
      than `RandomSourceExtensions` has a public constructor, method or property whose signature
      mentions `IRandomSource`.
- [x] **T7** DI (`ServiceCollectionExtensionsTests`): resolves `DefaultRandomSource`; singleton;
      a fake registered first wins; the other three defaults still register.
- [x] **T8** Add `GetBytes` to the NFR-3 fuzz-lite suite's contract assertion.
- [x] **Prove each regression test genuine** (revert → fails at the intended assertion → restore):
      T2 guards (expect leaked `OverflowException` / `OutOfMemoryException` / `NullReferenceException`
      with the guard removed), T5/T6 (temporary `IRandomSource` constructor on `DefaultKeyGenerator`),
      T7 (remove the `TryAdd` line). Record each in Review.

### Phase 2d — samples and docs

- [x] `samples/NetCrypto.Samples.Encryption/Program.cs` — keys, nonces, IVs from
      `new DefaultRandomSource()` (`GetBytes` and one `Fill` into a caller buffer); no
      `RandomNumberGenerator` left in `samples/`.
- [x] `samples/NetCrypto.Samples.DependencyInjection/Program.cs` — resolve `IRandomSource`; override
      with a metering decorator; show key generation does not touch it; name `RandomSourceExtensions`.
- [x] Evidence that coverage is genuine, not substring luck: grep showing real `IRandomSource` call
      sites in both samples (the tool alone cannot show this).
- [x] `samples/README.md` rows; PRD FR-17 mapping rows.
- [x] `netcrypto-prd.md` — new **FR-23** (API, contract, the §3.3 positions as normative text,
      binary ACs); FR-9 (four registrations + AC); traceability appendix row.
- [x] `netcrypto-concept.md` — §2 capability entry, §2.8 DI list, §9 decision-record row.
- [x] `README.md` — DI snippet comment, conformance-table row, architecture note (what the seam
      governs and does not).
- [x] `CHANGELOG.md` — `## [Unreleased]` / `### Added`.

### Phase 2e — gates (AGENTS.md §4) and CI parity

- [x] `adversarial-pass` skill — independent subagent that writes and runs exploit code. Attack
      list: hostile sources (throwing, no-op, constant, re-entrant, slow), count boundaries, DI
      registration orderings and late registration, any path by which a registered source reaches
      key generation / signing / BBS, vacuity of the FR-17 check, stale `RandomNumberGenerator`
      references. Findings fixed in `src/` or argued down with evidence.
- [x] `input-validation-sweep` skill over the new surface (families a/b/c).
- [x] `dotnet build NetCrypto.sln -c Release -warnaserror`.
- [x] `dotnet test … --filter "Category!=BbsAbsent"` (native present).
- [x] BBS-absent mode: build with the (gitignored) native binary moved aside,
      `dotnet test … --filter "Category!=NativeFFI"`, BBS sample exits 0; restore the binary.
- [x] Every sample exits 0; `tools/ApiCoverageCheck` passes.
- [x] `native/` is not touched → no cargo build/test needed (stated, not skipped silently).
- [x] Commit on the branch (files staged by name), push, open PR with `Closes #32`, CI green on
      all four jobs.

---

## 6. Version and CHANGELOG handling (PRD §8) — owner decision O4

PRD §8 ties the version bump, the `Unshipped → Shipped` promotion and the dated changelog heading
to a **tagged release**, and no release happens between the five issues of this run. So this PR:

- adds its API to `PublicAPI.Unshipped.txt` (not `Shipped`);
- opens `## [Unreleased]` in `CHANGELOG.md` with an `### Added` entry (the `[Unreleased]` compare
  link already exists at the bottom of the file); later PRs in the run append to it;
- leaves `NetCryptoVersion` at `1.7.1`.

SemVer: new backward-compatible public API → **minor**. The next release is at least **1.8.0**;
the release-prep step (bump, promote, date the heading) is the owner's, once, after the run.
Alternative: bump to 1.8.0 here — rejected because it would leave `main` claiming a version whose
changelog section is still open and whose API baseline is unpromoted.

---

## 7. Pre-existing blocker found during kickoff — `main` is red (not caused by #32)

- `dotnet build NetCrypto.sln -c Release -warnaserror` fails on untouched `main` with
  `NU1902: Package 'Microsoft.Build.Tasks.Git' 10.0.300 has a known moderate severity
  vulnerability` (GHSA-23fw-v26w-5fgq / CVE-2026-62900, published 2026-09-08). It is a transitive,
  build-time-only dependency of `Microsoft.SourceLink.GitHub` 10.0.300 (`PrivateAssets=All`).
- The `build` workflow run for `main` @ `388cff1` (run 46094140058, 2026-11-28 UTC) failed on
  **all four jobs** at the build step with this error. The last green run was 2026-08-21.
- Verified fix (in a scratch copy, not in the repo): bumping `Microsoft.SourceLink.GitHub` to
  **10.0.303** (first patched version per the advisory) gives 0 warnings, 0 errors under
  `-warnaserror`.
- No PR in this run can go green until this lands. Not shipped to package consumers.

---

## 8. Acceptance evidence — mapped to the issue's "Done when"

> Either the abstraction ships with a default implementation and the internal call sites use it,
> or this is closed as out of scope with that rationale.

| Clause | Evidence to be recorded in Review |
|---|---|
| The abstraction ships | `PublicAPI.Unshipped.txt` diff (7 entries); T2, T3 green; PublicApiAnalyzers clean under `-warnaserror` |
| …with a default implementation over the platform CSPRNG | `DefaultRandomSource`; T1, T4 green |
| …and the internal call sites use it | `grep -rn RandomNumberGenerator src/` → only `DefaultRandomSource.cs`; `DefaultKeyGenerator` diff; existing keygen suite still green |
| Issue "Why": one place to inject | T7 (fake registered first wins); DI sample output |
| Issue "Why": deterministic bytes for test vectors | T3 fixed-bytes double |
| Issue "Why": consumers can adopt it | throwaway compile, in the scratchpad, of the two downstream adapter shapes (credentials `IRandomSource` adapter; dataproofs `Fill` reroute) against the built `NetCrypto.dll` — command and output |
| Keys cannot be weakened through the seam | T5, T6 green and proven genuine by revert |
| FR-17 | all samples exit 0; coverage tool passes; grep proof of genuine usage |
| NFR-3 / NFR-6 | `input-validation-sweep` and `adversarial-pass` reports |

---

## 9. Risks and what is not verified yet

- **Not verified by experiment:** the CS0104 collision in credentials-dotnet (derived from C# name
  lookup rules and the file's `using` lines; no build was run against that repo) and the two
  adapter shapes (planned as Phase 2 evidence).
- **Other OS legs:** baseline was run on macOS arm64 only; Linux/Windows come from CI.
- **The ACs "the internal call sites use it" and O2 can be read as in tension.** If the owner wants
  an injected source to drive key generation, the plan changes materially (public constructor on
  `DefaultKeyGenerator`, hand-rolled scalar generation for five key types, a much larger
  adversarial surface) and should be re-planned, not improvised.
- **Residual, by design:** a consumer that registers a bad `IRandomSource` gets bad salts and
  nonces in *its own* code paths. NetCrypto documents this and cannot prevent it.
- **Release implied:** this adds public API; it reaches consumers only when the owner tags ≥ 1.8.0.

---

## 10. Discrepancies with the brief (for the orchestrator)

- The protocol lists `tasks/todo20260818-223236.md`, `tasks/todo20260818-225320.md` and
  `tasks/todo20260819-deploy-1.7.0.md` as untracked. They are **tracked** as of `388cff1`
  ("Review plans"); the tree is clean. They are still not mine and will not be touched.
- The brief says `main` equals `origin/main` with no open PRs (true) but not that `main`'s `build`
  run is red (§7).
- No conflict found between the protocol and `AGENTS.md`.

---

## Review

Everything below was run on macOS arm64 (.NET SDK 10.0.404, cargo 1.95.0). Linux and Windows
come from CI.

### What was built

- `src/NetCrypto/IRandomSource.cs`, `DefaultRandomSource.cs`, `RandomSourceExtensions.cs` (new);
  `DefaultKeyGenerator.cs` (two draws moved to a fixed `DefaultRandomSource`);
  `ServiceCollectionExtensions.cs` (fourth `TryAddSingleton`); `PublicAPI.Unshipped.txt` (7 entries).
- Tests: `Crypto/RandomSourceTests.cs`, `NonFunctional/RandomSourceIsolationTests.cs`,
  `NonFunctional/RandomSourceWiringTests.cs` (new); additions to `DefaultKeyGeneratorTests.cs`,
  `ServiceCollectionExtensionsTests.cs`, `InputValidationFuzzTests.cs`. Suite: 1275 → 1375.
- Samples: `Samples.Encryption` and `Samples.DependencyInjection`. Docs: PRD (FR-23, FR-9, FR-17
  rows, traceability), concept (§2.8, §2.9, decision 12), README, `samples/README.md`, CHANGELOG
  `[Unreleased]`.
- Separate first commit `a17b7dd`: `Microsoft.SourceLink.GitHub` 10.0.300 → 10.0.303 (NU1902).

### Deviations from the approved plan

1. **None in the shipped `GetBytes`: it fills the array it returns, as planned in §3.2.** For the
   record: commit `4b57d37` changed it to fill a scratch buffer and return a copy, in response to
   adversarial finding F1 (a source using `System.Runtime.CompilerServices.Unsafe` can recover
   and keep the array behind the span it is handed). Round 2 of the adversarial pass attacked
   that fix and defeated it: the same kind of source walked from the scratch array to the
   adjacent result array and obtained a reference to the **returned** array in 3,199 of 3,200
   draws on the small-object heap (sixteen sizes from 1 to 84,000 bytes: fifteen at 200 of 200,
   4096 at 199 of 200), and in 32–48 of 50 draws at four sizes on the large-object heap. Its
   follow-up measurements (on the same tree) showed that allocating the result after the call,
   or putting the scratch buffer in native memory, does not help either. The copy also allocated twice the bytes and left a second copy of them to
   clear. It was removed in the following commit. The guarantee is now stated at its real
   boundary: a memory-safe implementation cannot keep a span; one that leaves memory safety can
   reach any memory in the process, and no managed API prevents that (FR-23 rule 3).
2. **"Operating system" became "platform CSPRNG" in every document.** On Linux the generator
   behind `RandomNumberGenerator` is OpenSSL's, in process, not a kernel call. The owner's ruling
   ("always from the O.S.") is implemented as: always the platform generator, never an injectable
   one.
3. **A factual claim in the plan was wrong and is corrected in the docs:** Ed25519/X25519 keys are
   not "generated inside libsodium". NSec 26.4.0 draws the seed with `RandomNumberGenerator.Fill`
   in managed code and hands it to libsodium (checked: the NSec assembly references
   `RandomNumberGenerator` and no `randombytes` import). The decision it supported is unaffected —
   five key types are still drawn inside the backends, where NetCrypto's own call does not reach.
4. **More tests than planned** (T1–T8 grew): IL-level wiring tests, three structural tests instead
   of one, two key-space tests, a BBS isolation test, an allocation test, a registration test.
   Each exists because a mutation survived an earlier test set.
6. **One change to key generation that the plan did not contain.** `Generate(Secp256k1)` used to
   redraw 32 bytes until they formed a valid scalar, without bound. It now draws sixteen 32-byte
   candidates in one call, passes them to an internal deterministic function
   (`CreateSecp256k1FromCandidates`) that uses the first valid one, and throws
   `CryptographicException` if none is valid; the candidates are cleared in a `finally`.
   How it got here: both early adversarial rounds reported that a default source which writes
   nothing hangs the whole test run in the old loop. `ef8979d` added a limit of 16 to the loop;
   the external review (P2) and round 3 then showed that limit had no regression test — changing
   16 to 1 passed all 1,356 tests — and it could not be given one without a way to substitute
   the generator, which key generation must not have. Splitting the draw (one call, not
   testable, four lines) from the selection (bytes in, key out, fully testable) removes the loop
   and puts everything that decides the key under deterministic tests. A random value is
   rejected with probability about 2^-127.65; all sixteen with about 2^-2042. This bounds
   rejection only. It does not detect a generator that has lost its entropy (P3): one that
   repeats a valid value repeats the key, for every key type.

### Gates

**Build fix (O5), in the real repo.** Before: `dotnet build NetCrypto.sln -c Release -warnaserror`
→ `error NU1902 … Microsoft.Build.Tasks.Git 10.0.300` (and run 46094140058 on `main`: 4/4 jobs
failed on it). After the bump: 0 warnings, 0 errors. `dotnet list NetCrypto.sln package
--vulnerable --include-transitive` → "no vulnerable packages" for all 15 projects. 10.0.303 is on
nuget.org; the advisory's affected range is 10.0.300–10.0.301 and 10.0.302 does not exist, so it
is the lowest fixed version of that line. Its nuspec pins `Microsoft.Build.Tasks.Git` 10.0.303.

**CI parity, local.**

| Step | Result |
|---|---|
| `dotnet build NetCrypto.sln -c Release -warnaserror` | 0 warnings, 0 errors |
| `dotnet test … --filter "Category!=BbsAbsent"` (native present) | 1375 + 21 passed, 0 failed (final tree, in the issue worktree) |
| BBS-absent: native binary moved aside, its four copies removed from the outputs by explicit path, rebuilt; `dotnet test … --filter "Category!=NativeFFI"` | 1331 + 21 passed, 0 failed (final tree) |
| BBS sample in BBS-absent mode | exit 0 via the unavailable path |
| all 11 samples | exit 0 |
| `tools/ApiCoverageCheck` | OK |
| cargo build/test | not run — `native/` is untouched |

**FR-17 genuineness** (the tool is a substring check and cannot show this): real call sites on an
`IRandomSource`-typed value — DI sample lines 78 (`random.GetBytes(16)`), 80 (`random.Fill(challenge)`),
86 (the static call `RandomSourceExtensions.GetBytes(random, 16)`), 159, 241; Encryption sample
lines 24, 38–39, 59–60, 83, 85, 104–105. `grep -rn RandomNumberGenerator
src/NetCrypto/*.cs samples` → only `DefaultRandomSource.cs`.

**Regression tests proven genuine** (mutate `src/`, run, watch the named test fail, restore and
`diff` against a backup):

| Mutation | Fails at |
|---|---|
| negative-count guard removed | `GetBytes_NegativeCount…` and fuzz-lite: got `OverflowException` |
| oversized-count guard removed | `GetBytes_CountAboveTheLargestArray…` and fuzz-lite: got `OutOfMemoryException` |
| null-source guard removed | `GetBytes_NullSource…`: got `NullReferenceException` |
| result allocated uninitialised | `…WritesNothing_ReturnsZeros…` at 4096 and 100,000 bytes (small arrays are zeroed by the runtime either way, so this one is probabilistic by nature) |
| result cached above 1024 bytes | `GetBytes_ReturnsANewArrayOnEveryCall` (2048, 100,000) |
| cap lowered to 1 MiB | `GetBytes_ReturnsExactlyCountBytes(4 MiB)` |
| `OperationCanceledException` swallowed | `GetBytes_SourceThrows…` |
| `GetBytes` one byte short | `…AsksTheSourceOnce…`, `…ExactlyWhatTheSourceWrote` |
| `DefaultRandomSource.Fill` skips last byte / first 8192 only | `Fill_WritesEveryPosition`; wiring test |
| `DefaultRandomSource.Fill` → `Random.Shared` | three wiring tests |
| key generator back on `RandomNumberGenerator` / on `Random.Shared` | wiring tests |
| `TryAddSingleton` removed / `AddSingleton` / `TryAddScoped` | DI tests (three different ones) |
| injectable constructor on `DefaultKeyGenerator` | behavioral test (two identical secp256k1 keys of `0x42`) and two structural tests |
| generic `Generate<T>(…, T) where T : IRandomSource`; derived interface; static delegate hook | structural tests |
| a deterministic source shipped in `src/` | `TheOnlyRandomSourceNetCryptoShips…` |
| secp256k1 scalar drawn in 4 bytes | `Generate_EveryPrivateKeyByteVariesAcrossKeys` |
| BLS IKM drawn in 2 bytes | `…ManyKeysAreAllDistinct` (1488 of 1500 distinct) |
| BBS provider wired to an injected source | BBS isolation test |
| scratch-and-copy reintroduced in `GetBytes` | `GetBytes_AllocatesTheArrayItReturnsAndNothingElse` |
| `catch … throw e;` / swallow `TimeoutException` / replace the source's `OutOfMemoryException` | `GetBytes_SourceThrows…` (stack trace, type, instance) |
| uninitialised only for 2048–4095 bytes / only above 100,000 | `…WritesNothing_ReturnsZeros…` at 2048 / 250,000 |
| settable static hook in a separate class, consulted by both draws | `KeyGeneration_RunsNoCodeThatCouldBeSwappedIn` (delegate invoke) |
| a source parked in a `readonly` box, used only after 16 draws | same test (call through `IRandomSource`) |
| generator method taking a source typed `object`, used through the interface / through `GetBytes` | `TheInterface_IsCalledOnlyByGetBytes…` |
| `IKeyGenerator` registered through a factory / as scoped | `AddNetCrypto_RegistersEachProviderOnce_ByImplementationType_AsASingleton` |
| secp256k1 scalar overwritten from two GUIDs after an honest draw | `TheManagedDraws_UseNothingButTheSourceTheBackendAndTheKeyModel` |
| BLS IKM drawn in 4 bytes; G2 IKM cut to 3 bytes through a helper method | same test (slice; unlisted helper) |
| G2 IKM cut to 2 bytes through a helper (before the pin was tightened to member names) | `…ManyKeysAreAllDistinct(Bls12381G2)`: 1485 of 1500 distinct |
| `DefaultRandomSource.Fill` passes an empty span to the platform call | not a single test: the run **terminates** — 109 failures in 9 s, `CryptographicException` from `GenerateSecp256k1` — where it used to hang |

**Input-validation sweep (NFR-3).** Surface: `IRandomSource.Fill(Span<byte>)`,
`RandomSourceExtensions.GetBytes(IRandomSource, int)`. (a) absent — empty span is a no-op; null
source → `ArgumentNullException("source")`; count 0 → empty array. (b) wrong shape — `-1`,
`int.MinValue` → `ArgumentOutOfRangeException("count")`. (c) valid-looking but wrong — an oversized
length parameter (`Array.MaxLength + 1`, `int.MaxValue`) → `ArgumentOutOfRangeException("count")`;
a structurally valid source that misbehaves (silent, throwing, re-entrant) is covered under
NFR-6. Guards run before any allocation and before the source is called (asserted). Every negative
pins the parameter name. No allow-list was added. Caller-supplied-code boundary: the source's
exception propagates as the same instance with its stack trace intact, and no array is returned.

**Adversarial pass, round 1** (independent subagent; exploit code written and executed against a
built snapshot; harness under the session scratchpad, `issue32-adversarial/harness`).

Findings and what was done:

| # | Finding | Disposition |
|---|---|---|
| F1 | A source can keep the array `GetBytes` returns and rewrite it later (reproduced by me: `ReferenceEquals` true, caller's bytes zeroed after return). It needs one of the runtime's unverifiable facilities — round 2 showed `Unsafe`, `Marshal` + `GCHandle`, platform invoke and `Reflection.Emit` all work, none needing the `unsafe` keyword; 35 compile probes of memory-safe C# all fail to store a span | **Argued down, with evidence, after a fix was tried and broken** — see deviation 1. The doc claim that was false ("never a buffer the source keeps… whatever the source") is replaced by the real boundary, in the XML doc, FR-23 rule 3, README and CHANGELOG |
| F2 | A struct implementation returns the same bytes on every `GetBytes` (boxed copy per call) | Documented in the implementer contract (XML doc, FR-23 rule 5, README, sample); no code change — the interface cannot prevent a struct implementation |
| F3 | "No implementation can replace `GetBytes`" is true only for `IRandomSource`-typed receivers | Doc claim scoped (XML doc, FR-23 rule 2); samples now use interface-typed receivers |
| F4 | "inside libsodium" false; "operating system's CSPRNG" imprecise on Linux | Verified and corrected — deviations 2 and 3 |
| F5 | Structural test caught 14 of 27 smuggling routes; three public-API mutants survived the suite | Structural tests rewritten (derived types, constraints, function pointers, no replaceable state on the generator); behavioral test extended to key agreement, both stores and BBS; the test's own claims now say it is a tripwire, not a proof |
| F6 | FR-23 rule 4 and the "single place" AC had no test | `TheOnlyRandomSourceNetCryptoShips…`; IL wiring tests |
| F7 | "unwritten bytes are zero" unpinned (uninitialised-allocation mutant survived) | Test added; guarantee stated in docs |
| F8 | NFR-4 test did not guarantee eight threads on small machines | Rewritten with dedicated threads and a barrier |
| F9 | A zero-filling platform generator makes secp256k1 key generation loop forever (suite hangs instead of failing) | First argued down as pre-existing; **fixed after round 2** raised it again with a mutant of the new class (deviation 6). No injection hook was needed: the bound is proven by mutating `DefaultRandomSource.Fill` and watching the run terminate |
| F10 | Accepted counts can still exhaust memory | `OutOfMemoryException` documented on `GetBytes` (the array is allocated before the source is called) |
| F11 | Smaller doc/sample points ("no type accepts", "prefer Fill for secrets", present-tense claim about consumers, "private seam", "Phase-B", type name only in comments) | All reworded; DI sample now calls `RandomSourceExtensions.GetBytes` statically |

Surviving mutations from round 1 (18) and the test that now kills each: uninitialised allocation,
cached array, 1 MiB cap, swallowed cancellation, `Random.Shared` / counter / partial fills in
`DefaultRandomSource`, scoped registration, the three smuggling routes, shipped deterministic
source, direct `RandomNumberGenerator` calls in the generator, generator on `Random.Shared`,
32-bit secp256k1 and 16-bit BLS draws — see the table above. One is deliberately not killed: a
shared empty array for `count == 0` (harmless; and no longer what the code does).

Attacks that found nothing in round 1 (the subagent's list, abridged): every count boundary and
24 sizes up to `Array.MaxLength`; null source three ways; `Fill` on empty, sliced, stack, native,
pinned and 2 GiB spans; statistical sanity over 64 MiB; 32 threads × 40,000 draws; 14 exception
types; silent, constant, half-filling, blocking, recursive and decorated sources; 12 container
set-ups (before/after/twice/scoped/transient/factory/keyed/Replace/RemoveAll) each driving all 8
key types, signing, ECDH, both key stores and BBS — the tripwire source saw 0 calls in every one;
`ActivatorUtilities`; reflection write to the generator's static field (`FieldAccessException`);
public surface vs `PublicAPI.*.txt`; 400–3000 generated keys per type; all 11 samples; the README
snippet compiled verbatim; the new tests looped 240 times with 0 failures.

**Adversarial pass, round 2** (same subagent, on a snapshot of the fixed tree): see the end of
this section.

**Downstream adoption, compiled and run in the scratchpad against this build** (sibling repos
not modified; their `git status` unchanged):

- credentials-dotnet's `IRandomSource` (copied verbatim) implemented by a two-line adapter over
  `NetCrypto.IRandomSource` — compiles, runs.
- `Bbs2023Deriver`'s field/constructor/`_random.GetBytes(32)` with the type taken from NetCrypto
  — compiles against the extension, runs.
- dataproofs-dotnet's `JoseCryptoProvider.Fill` rerouted to `new DefaultRandomSource()` with
  `SaltSource.Generate` unchanged above it — compiles, runs (22-char base64url salt).
- **CS0104 observed:** a file with `Bbs2023Deriver.cs`'s `using Credentials.Cryptography;` and
  `using NetCrypto;`, in namespace `Credentials.Rdfc`, naming `IRandomSource` unqualified →
  `error CS0104: 'IRandomSource' is an ambiguous reference between
  'Credentials.Cryptography.IRandomSource' and 'NetCrypto.IRandomSource'` (twice: field and
  constructor). One alias line fixes it. This reproduces the file's shape; credentials-dotnet
  itself was not built against the new package.

### A mistake made during verification

Preparing the BBS-absent run, `find . -name libzkryptium_ffi.dylib | xargs rm` was meant for the
build outputs of this checkout and also removed two cargo outputs in an older session's worktree,
`.claude/worktrees/adoring-brown-ca4ac2/native/zkryptium-ffi/target/release/` (gitignored build
artefacts). I rebuilt them in place with `cargo build --release --locked --offline`; that
worktree's native sources, lock file and toolchain pin are identical to this checkout's, the two
files exist again at the same size, and its `git status` is clean. I cannot show the rebuilt
files are byte-identical to the removed ones.

### Out of scope, for the owner

- The existing `ThreadSafetyTests` uses the same `Parallel.For` shape that F8 found in my test: it
  does not guarantee eight concurrent threads on a small runner.
- Uniform integers (didcomm-dotnet's `RandomNumberGenerator.GetInt32`) are not covered by the seam.
- Downstream adoption: credentials-dotnet #48 (one alias line needed in `Bbs2023Deriver.cs`),
  dataproofs-dotnet's `JoseCryptoProvider.Fill`.

### Adversarial pass, round 2

Same subagent, exploit code executed against snapshots of the fixed tree (`4b57d37`, then
`ea3d227`); 98 mutants run against the whole suite; harness in the same scratchpad directory.

**Findings and dispositions**

| Finding | Disposition |
|---|---|
| The scratch-buffer copy does not stop a source that leaves memory safety (deviation 1) | Copy removed (`ea3d227`); boundary stated in the XML doc, FR-23 rule 3, README, CHANGELOG |
| A (doc): the list of what "leaves memory safety" was too narrow — `Marshal` + `GCHandle`, platform invoke and `Reflection.Emit` also recover the array, and unchecked vector stores can corrupt its length | Wording now names the kind (the runtime's unverifiable facilities) with the fuller list; every `GetBytes` guarantee is stated as conditional on a memory-safe source |
| B (tests, medium): a registered source could be made to decide generated keys by mutants that survived the whole suite — a factory handing the source over as a delegate with a delayed trigger (R04, R04c), a static hook in another class (R01, R01b), overloads taking a delegate or an `IServiceProvider` (R02b, R03b) | Four IL/registration tests added: reachability from `Generate*`, the interface's only call site, providers registered by implementation type, and a closed list of what the two managed draws may reference. All six mutants are killed when the subagent's own driver is run against the current tree |
| Weak-draw mutants on the two edited lines survived: keys from `Guid`, a Stopwatch-seeded PRNG, `HashCode`, `System.Random` via reflection or `dynamic`, 24- and 32-bit BLS draws, G2-only 16- and 24-bit draws | Killed by the managed-draws test (and G2 added to the distinctness test) |
| D01: a default source that passes an empty span hangs the run | Deviation 6 |
| Claims audit: five false or stale sentences in docs and tests, and four in this file | All corrected: FR-23 rule 1 no longer says "so no hook of any type can stand in"; the isolation tests' remarks no longer say "by whatever route"; the wiring test that only checked callers is renamed to say so; the key-space AC names G1 and G2; the samples `grep` AC says it is a review-time check; the numbers above are the measured ones |
| Mutants that remain alive | The subagent's 35 round-2 survivors and its one hang were re-run with its own driver against the tree of the last commit: 30 killed, 0 hang, **6 alive** — the `GetBytes` cap lowered to 16 MiB or to `Array.MaxLength - 1` (killing them needs a multi-GiB allocation in CI; the reject side is pinned at `Array.MaxLength + 1`, the accept side up to 4 MiB); a shared empty array for `count == 0` (harmless); and three "a route exists but is not used for a key" mutants (two delegate-typed fields, a `dynamic` parameter) — a signature scan cannot see those and the test says so; the same routes are killed once they are used on a key path |

**What held in round 2:** "memory-safe code cannot keep a span" — 35 attempts compiled without
`AllowUnsafeBlocks`, all rejected (fields, capture, boxing, `Memory<T>`, async/iterator state,
generics, ref fields, `GCHandle.Alloc`, `TypedReference`, `InlineArray`, function pointers and
more), and the runtime rejects the same shapes built with `Reflection.Emit`; the backend
statements (CNG / OpenSSL / CommonCrypto; NSec drawing the seed from the BCL generator; platform
EC key generation); every probability quoted in a test comment; zero for unwritten bytes at
8 sizes × 20 draws; `OutOfMemoryException` with the source not called; 12 container set-ups with
0 tripwire calls; 480 runs of the 99 related tests under 14 runtime configurations (processor
counts 1/2/4, tiering and GC settings) with 0 failures; all 11 samples.

**Not run by the subagent:** Linux and Windows (IL evidence from the runtime packs only),
ReadyToRun and trimmed builds, BBS-absent mode.

**Not re-attacked in round 2:** `ef8979d` was made after it. Rounds 3 and 4 below are the
independent passes on what it added and on what replaced it.

### External review of `ef8979d` (PR comment 7239984887) — two changes requested

| Finding | Reproduced | Disposition |
|---|---|---|
| P2: the bounded retry has no effective regression coverage; limit 16 → 1 passes all 1,356 tests | Yes — in the worktree at `ef8979d`: 1356 + 21 pass with the limit at 1 (round 3 found the same, and nine more surviving mutations of that loop) | **Fixed** by deviation 6. The reviewer asked for deterministic tests "without … a production-replaceable RNG": the selection is now a function over bytes, driven by tests with chosen scalars — zero, `n`, `n + 1`, `2^256 − 1` followed by a valid one; first valid wins; `1` and `n − 1` accepted; fifteen rejected then valid; sixteen rejected → exactly `CryptographicException`; 0/1/15/17/32 candidates refused. "Without a 17th draw": there is one draw of exactly sixteen candidates, the function refuses any other count, and an IL shape test holds that `Generate` has no loop and no catch around it |
| P3: "fails closed on a generator that is not producing random bytes" is false — a generator repeating a valid scalar yields identical keys | Yes — round 3's interposer on the unmodified artifact: all-zero, all-0xFF and write-nothing generators make secp256k1 throw but give the **same key twice, with no error**, for BLS G1/G2, Ed25519 and X25519 | **Fixed**: the sentence is gone. PRD rule 1, the `Generate` XML doc and the CHANGELOG now say it bounds rejection and does not detect loss of entropy |

The earlier automated comment (7234280539) reviewed `4b57d37`. Its gate 1 (CI) is met on every
head since. Its gate 2 (post the adversarial results) is answered in the PR comment for this
round. Its approval text describes the scratch-buffer `GetBytes`, which `ea3d227` removed.

### Adversarial pass, round 3 — what `ef8979d` added (independent subagent, 29 mutants)

It reached the throw path on the unmodified artifact with a DYLD interposer under
`RandomNumberGenerator.Fill`. No defect in the `src/` hunk: the count was exactly 16, the stack
buffers were wiped on the throw path (validated against a no-wipe mutant), no object leaked, 2,000
broken/honest alternations and 12 threads × 3,000 calls behaved, `ECPrivKey.TryCreate` rejects
exactly 0 and `[n, 2^256)`, and 20,000 + 180,000 honest keys were valid.

| Finding | Disposition |
|---|---|
| The bounded loop had no behavioural test: 10 of 13 mutations of it survived the suite | Same as P2; fixed by deviation 6 |
| The draw-method IL test did not enforce what its name and FR-23 claimed: five weak-key mutants passed it (state or slicing in the helper `BuildBlsKeyPair`, the slicing `Span` constructor, array indexing, backend arithmetic) | **Claim narrowed**, per the instruction to prefer that over more machinery: the test is renamed, its comment and the PRD criterion say what it sees (a draw method reaching for another member) and what it does not (helpers, backend usage, arithmetic). One addition was made because the same blind spot defeated the P2 fix itself — see round 4, T1 |
| "Fails closed on a generator that is not producing random bytes" is broader than the code | Same as P3; fixed |
| A generator failure escapes the legacy `CapableInMemoryKeyStore.GenerateAsync(alias, keyType)` raw, but is wrapped as `KeyStoreException` by the request overload | **Pre-existing, out of scope** — true of any generator exception before this PR (shown with `DllNotFoundException`). Reported to the owner |
| The registration test reads only an empty collection, and its comment was wrong: a type-registered provider can still be given constructor arguments by the container (`DefaultBbsCryptoProvider` takes a `BbsCiphersuite`) | Comment and name corrected; the PRD criterion says "empty collection". The surviving mutant behind it — `AddSingleton` instead of `TryAdd` for `IKeyGenerator` / `IBbsCryptoProvider` — is a **pre-existing** FR-9 test gap (only `ICryptoProvider` had a "registered first wins" test before this PR); reported to the owner |
| Wording: "at most 16 times" read as 17 draws; "2^-2048" should be 2^-2042; the memory-safety list differed between files and read as closed | Fixed: exact figures (2^-127.65, 2^-2042), one open-ended list in the XML doc, PRD, README and CHANGELOG |

### Adversarial pass, round 4 — the single draw and the selector (independent subagent, 78 mutants)

Run against the local commit `63e1645`, before anything was pushed. It wrote its own interposer
(the 512-byte draw passes through round 3's untouched) and a process-memory scanner.

**Held:** 36 scripted cases through the public `Generate` — one draw of exactly 512 bytes, private
key equal to the first valid candidate, public key equal to BouncyCastle's and `FromPrivateKey`'s;
all sixteen invalid → exactly `CryptographicException`, one draw, no candidate bytes in it; 5,000
honest keys valid, distinct and unbiased; the 15 unused candidates found nowhere in process memory
after success or failure (scanner validated on a no-wipe mutant); the selector fuzzed with 200,000
buffers against an independent model with 0 disagreements and 0 uncleared buffers; 320,000
concurrent calls; store behaviour after a failed generate unchanged from before.

| Finding | Disposition |
|---|---|
| S1 (`src/`, low, a regression in `63e1645`): the draw sat outside the `try`, so 512 drawn bytes stayed on the stack if the platform generator failed after writing | **Fixed** with the `try/finally` the subagent built and re-ran its scanner against (0 hits). Held by the shape test: the draw and the selection must lie inside the `try` of the clearing `finally` |
| T1 (tests, medium): four mutants of `Generate` passed the suite — an unbounded retry loop around the one call site, a 4× loop, a catch that returns a fixed key, a catch that returns null | **Fixed**: `TheTwoDrawMethods_AreStraightLineCode_WithNoLoopNoCatchAndNoArray` (no backward branch, no clause but `finally`, no array instruction; one draw and one selection). This is more IL machinery, added deliberately: without it the P2 fix did not hold at the level the reviewer asked for |
| T2 (tests): a selector using a shared static scratch buffer passed the suite | **Fixed**: an eight-thread test over the selector with per-call candidates |
| T3 (tests, low): longer buffers, clearing of an over-long refused buffer, and exception content were unpinned | **Fixed**: 32 candidates refused; a too-long buffer cleared; message, `Data` and inner exception carry no candidate bytes |
| Wording D1–D10 | Fixed: this file now lists the survivors the PRD and test remarks point to; "draws once" claims are made only where the shape test backs them; the `Generate` XML doc names both failure causes; test names say what they test |

**Revert proofs for this round** (worktree; mutate `src/`, watch the named test fail, restore): candidate
count 1, 2, 15, 17; only the first candidate tried; the last skipped; last valid wins; no throw
(fallback to scalar 1); wrong exception type; length check removed; candidates not cleared;
`Generate` drawing 32 bytes; `Generate` drawing twice; an unbounded loop; a swallowed failure
returning a fixed key, and returning null; the draw outside the `try`; no `finally`; a shared
static scratch; a 1024-byte buffer accepted; only 512 bytes cleared; candidates quoted in the
message, and in `Data`. All 23 fail a committed test. (The commit message of `69c2b63` says 24;
23 is the count.)

### Mutants known to survive the final suite

**Round 4's 25 survivors, re-run against the final tree** (in a scratch copy; each mutant
re-applied on top of the final `DefaultKeyGenerator.cs`, so that it differs from the final tree
only by its mutation — the 12 that rewrite `GenerateSecp256k1` were re-applied by hand inside the
final `try`/`finally`): **20 killed, 5 alive.**

| Alive | Why | Judgement |
|---|---|---|
| The selector copies all sixteen candidates, the key included, into a `static readonly` array and leaves them there | No test looks at what a `readonly` field's array holds, and the selector is not held to a shape | Security-relevant; needs review of any change to `DefaultKeyGenerator` |
| The selector copies the candidates to a heap array and selects from the copy; or copies the unused ones to an unreferenced heap array | Unit tests cannot see memory nobody references | Hygiene; inherent |
| `privateKeyBytes.Clear()` removed from the selector's `finally` | Same; and the line predates this PR | Hygiene; inherent |
| The failure message replaced by an empty string | Nothing pins the wording | Cosmetic |

Killed, with the test that fails: an unbounded or 4× retry loop, a failure swallowed into a fixed
key or `null`, the selector called twice, a heap buffer for the draw, a 544-byte draw, a 28-byte,
one-candidate or half-buffer draw, sixteen separate draws in a loop, 32 bits expanded by array
indexing, a second uncleared buffer, the top bit of every candidate masked — all by
`TheTwoDrawMethods_AreStraightLineCode_WithNoLoopNoCatchAndNoArray`; a shared static scratch — by
the eight-thread test; candidates in the message or in `Data`, a 1024-byte buffer accepted by
either of two length checks, only 512 bytes cleared — by the selector tests. A stack-only variant
that randomises one candidate through a slice is killed by the closed list.

**Round 3's survivors that were answered by narrowing a claim, not by a test** (not re-run against
the final tree; the reasons they survived still apply):

| Alive | Why | Judgement |
|---|---|---|
| BLS keys taken from state added to the helper `BuildBlsKeyPair` (a stream hook, a counter in a `static readonly` array) | The closed list and the shape rule cover the two draw methods, not the helpers they call; a `readonly` field's contents are not seen | Security-relevant; review |
| A secp256k1 key built from 32 bits of the draw with backend `Scalar` arithmetic | The backend namespaces are allowed wholesale; 1,500 keys cannot show a 32-bit draw. (Its original form sat in `GenerateSecp256k1`; whether it can be written within the shape rule was not tried) | Security-relevant; review |
| `AddSingleton` instead of `TryAdd` for `IKeyGenerator` / `IBbsCryptoProvider`; a factory or another lifetime when the collection is not empty | Pre-existing FR-9 test gap: only `ICryptoProvider` had a "registered first wins" test before this PR | Out of scope; reported |

**Earlier rounds, unchanged:** a `GetBytes` cap at 16 MiB or at `Array.MaxLength − 1` (needs a
multi-GiB allocation to kill); a shared empty array for `count == 0` (harmless); an uninitialised
array only above 250,000 bytes (inherent to a finite size list); a route for a source that exists
but is not used for a key — a delegate-typed field, a `dynamic` parameter (a signature scan
cannot see it; caught once used on a key path).

### The shared checkout

The external reviewer's session switched the main checkout to its own branch while round 3 was
running. My uncommitted round-3 edits there were saved to a patch, the four files restored, and
that checkout left clean on the reviewer's branch at the reviewer's commit. All work from the
review round on was done in the worktree `.claude/worktrees/issue-32`.
