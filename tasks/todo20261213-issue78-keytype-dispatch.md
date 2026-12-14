# Issue #78 — `KeyType` default arms answer for undefined values

Branch `fix/keytype-exhaustive-dispatch-issue-78`, worktree `/private/tmp/netcrypto-2.0.0-issue-78`,
first stacked on PR #142 (issue #138) at `12a6535`; #142's later head `b10c5bc` was forward-merged (`15440c3`),
and after #142 merged, `origin/main` at `7977c59` (`e1b6e16`, no content change). Second of
five stacked issues in the milestone plan `tasks/todo20261213-milestone-2.0.0-round-2.md` (not in the
repository; owner approved it on 2026-12-13, so this issue has no separate plan gate). PR targets `main`
(builds on #142, merged at `7977c59`).

## Contract

- Every switch, `is`/`==` chain or lookup that dispatches on a `KeyType` in `src/` handles each enum
  member in an explicit arm. Its default arm throws: `ArgumentException` naming the public parameter
  that carries the key type (`$"Unsupported key type: {keyType}"`, `nameof(keyType)`, the existing
  dispatchers' convention), or `ArgumentOutOfRangeException(spec)` in `KeyStoreAlgorithmTable`'s
  internal per-id lookups, whose local convention that already is (`SignatureLengthOf`).
- Every defined `KeyType` keeps every answer it has at `12a6535`. Only values outside the enum, and
  arms that become explicit, change.
- **`IsValidEcPoint` on an undefined key type throws `ArgumentException(keyType)`, whatever `rawKey`
  is** (decision below). `IsValidKeyLength` does the same.
- `KeyGenerateRequest.KeyType` and `KeyBbsPseudonymSignRequest.Profile` refuse a value outside their
  enum on the `init` accessor (L11), so the constructor, an object initializer and a `with`
  expression all check it. `ArgumentException` naming the property (`KeyType` / `Profile`), as
  `KeyStoreCapability.KeyType` does.
- **D5 (owner decision, fixed): `KeyType` is not renumbered and gains no `Unspecified = 0` member.**
  Renumbering would silently change the meaning of every persisted or serialized integer key type
  downstream. `default(KeyType)` stays `Ed25519`; a request record cannot tell "unset" from
  "Ed25519", and callers who need that distinction carry it themselves.

### Decision: `IsValidEcPoint((KeyType)99, …)` throws `ArgumentException(keyType)`

Throw, not `false`:
1. The predicate already separates "these bytes are not a valid key" (`false`) from faults in the
   call: `ArgumentNullException(rawKey)` for Ed25519/X25519 (#59) and `TypeInitializationException`
   for a BLS environment fault (#54). An undefined key type is a fault in the other argument. There
   is no point check to run, so `false` would assert something about the bytes that the method
   cannot know.
2. It matches every other `KeyType` dispatcher (`ToUncompressed`, `GetMulticodec`, `Generate`,
   `Sign`, `Verify`, `ToPublicJwk`) and NFR-3's "an `ArgumentException` for a value the method does
   not support … names a parameter".
3. `false` would still hide an appended member's missing arm: every ML-DSA key would be reported
   invalid instead of the omission surfacing.

The key type is checked first, so `rawKey` (including `null`) is not read for an undefined type.
`IsValidKeyLength` follows, because `IsValidEcPoint`'s Ed25519/X25519 arm is `IsValidKeyLength`, and a
public predicate that answered `false` for an undefined value while its sibling threw would be the
inconsistency this issue removes.

## Inventory of `KeyType` dispatch in `src/` (base `12a6535`)

Found by grep for `switch`, `case KeyType`, `KeyType.X =>`, `is KeyType`, `== KeyType.`,
`!= KeyType.`, `Dictionary<KeyType`, `Enum.GetValues/IsDefined`, `(KeyType)` and every caller of
the `KeyTypeExtensions` helpers. The adversarial pass and sweep are asked to find any site missed.

**Changed (default arm returned a value, or an arm becomes explicit):**

| # | Site | Base behavior for a value outside the enum | Change |
|---|---|---|---|
| S1 | `KeyTypeExtensions.PrivateKeyLength` (internal) | `_ => 32` | 8 explicit arms; default throws `ArgumentException(keyType)` |
| S2 | `KeyTypeExtensions.IsValidKeyLength` (public) | `_ => false` | default throws `ArgumentException(keyType)` |
| S3 | `KeyTypeExtensions.IsValidEcPoint` (public) | `default: return true` inside a catch-all | one switch, 8 arms, outside the catch-all; the catch-all wraps only the NIST import and the secp256k1 parse, as before; default throws `ArgumentException(keyType)` before `rawKey` is read |
| S4 | `KeyTypeExtensions.NormalizeToCompressed` (public) | `default: return publicKey` | EC arms test the length inside the arm; Ed25519/X25519/G1/G2 explicit pass-through; default throws `ArgumentException(keyType)` (after the existing null check) |
| S5 | `KeyTypeExtensions.ToUncompressed` (public) | throws `ArgumentException(keyType)` via the default, shared with the four non-SEC1 members | explicit arm for Ed25519/X25519/G1/G2 (same message); default `Unsupported key type` |
| S6 | `EcPointValidator.EnsureOnCurve` (public) | falls out of the switch: no-op | explicit no-op arms for Ed25519/X25519/G1/G2 (unchanged); default throws `ArgumentException(keyType)` |
| S7 | `DefaultCryptoProvider.Sign` / `DeriveSharedSecret` | default throws `RawKeyGuard.UnsupportedOperation` (also serving X25519 / Ed25519, secp256k1, BLS) | explicit arms for those members throwing the same exception; default unchanged (#113 messages pinned) |
| S8 | `KeyPair.InvokeWithKeyCopy` (via `WithProviderKey`: `KeyPairSigner.SignAsync`, store routes) | `PrivateKeyLength` said 32, so a 32-byte key reached the provider | refuses a value outside the enum with `RawKeyGuard.UnsupportedOperation(KeyType, operation)` (same exception, message and `keyType` name as `DefaultCryptoProvider` gives) before reading the key; the provider is not called |
| S9 | `DefaultKeyGenerator.FromPublicKey` | `IsValidKeyLength` → `false` → `ArgumentException(publicKey)` | explicit `Enum.IsDefined` before `IsValidKeyLength`, same exception and message (FR-6 AC: names `publicKey` for an undefined key type) |
| S10 | `CapableInMemoryKeyStore.BuildCapabilities`, Generate/Import loop | `Enum.GetValues<KeyType>()`: an appended member is advertised | explicit list of the eight types |
| S11 | `CapableInMemoryKeyStore.BuildCapabilities`, bound by operation | `_ => MaxAliasBytes` | explicit arms for the five algorithm-selecting operations; default `ArgumentOutOfRangeException`. Extracted as an internal helper so a test reaches the default |
| S12 | `CapableInMemoryKeyStore.ExpectedSharedSecretLength` | `_ => null`: no length check on Z | moved to `KeyStoreAlgorithmTable.SharedSecretLengthOf(spec)` beside `SignatureLengthOf`; returns `int`; default `ArgumentOutOfRangeException(spec)`; resolved before the provider runs |
| S13 | `JwkConverter.CreateEcJwk` uncompressed branch | `crv switch { …, _ => KeyType.Secp256k1 }` | explicit `"secp256k1"` arm; default throws `ArgumentException(crv)` like the method's other `crv` switch (unreachable: `crv` comes from `ToPublicJwk`'s own arms) |
| S14 | `JwkConverter.DecompressToCoordinates` | default throws `ArgumentException` with **no** `ParamName` | names `crv` (unreachable, as S13) |
| S15 | `KeyInstanceSigner.RequireVerifiablePublicKey` | `is` EC chain, else `IsValidKeyLength` | switch with explicit arms; default throws `ArgumentException(info)` (unreachable for undefined values, which the constructor refuses first; reachable for an appended member) |
| S16 | `KeyGenerateRequest` | validates nothing; the store refuses at entry with `ArgumentException(request)` | `init`-accessor validation, `ArgumentException("KeyType")`; the store's entry check stays for a request built without the accessor (reflection), as `KeyInstanceSigner` re-checks a `StoredKeyInfo` |
| S17 | `KeyBbsPseudonymSignRequest.Profile` | as S16; store refuses `ArgumentException(request)` | as S16, `ArgumentException("Profile")` (sibling under the same request-record contract, L42) |

**Checked, already exhaustive or not dispatch — no change:**

- `DefaultCryptoProvider.Verify`, `DefaultKeyGenerator.Generate`/`FromPrivateKey`,
  `JwkConverter.ToPublicJwk(KeyType, …)`: every member explicit, default throws `ArgumentException(keyType)`.
  `ToPublicJwk(KeyPair)` / `ToPrivateJwk` check `Enum.IsDefined` first.
- `GetMulticodec` / `FromMulticodec`: dictionary lookups that throw on a miss.
- `BlsPublicKeyValidator.Problem`, `JwkConverter.CoordinateLength`: helpers over a sub-domain
  (BLS / EC) whose default throws.
- `DefaultCryptoProvider.SignBls`/`VerifyBls`, `DefaultKeyGenerator.BuildBlsKeyPair`:
  `keyType == Bls12381G1 ? … : …` inside helpers reached only from an arm that matched exactly G1 or G2.
- `JwkConverter.ExtractPublicKey`: `crv` → `KeyType` maps throw on a miss; its `is G1 or G2`
  branch covers the four OKP outputs, the else-branch is `IsValidKeyLength` (exhaustive after S2).
- `DefaultKeyGenerator.FromPublicKey`'s `is G1 or G2 … else IsValidEcPoint` (exhaustive after S3, and
  only defined values reach it after S9).
- `KeyPairSigner.SignDigestAsync`, `KeyInstanceSigner.SignDigestAsync`: `!= Secp256k1` refusals.
- `RawKeyGuard.InvalidProviderKey` / `UnsupportedOperation`: exception factories.
- `KeyStoreCapabilitySet.Find`: equality lookup; a value outside the enum matches nothing and gets
  `null`, "not advertised", which is the contract (discovery honesty).
- `TransferableKeyMaterial.FromRawKey`/`FromKeyPair`, `KeyStoreCapability`, `KeyInstanceSigner`'s
  constructor, the store's `GenerateAsync`: already `Enum.IsDefined`.
- `KeyPair`, `PublicKeyReference`, `StoredKeyInfo` initializers: unvalidated data carriers by contract
  (FR-6). Their dispatching members (`MultibasePublicKey` → `GetMulticodec`, `ToPublicJwk`) throw.
- Legacy entry points: `IKeyStore`, `InMemoryKeyStore`, `KeyStoreSigner` and the store's alias-only
  `GenerateAsync(alias, keyType)` were removed in 2.0.0 (#118); none remain.

## Steps

- [x] Read AGENTS.md, lessons L1–L59, the three skills, PRD FR-1/FR-3/FR-6/FR-7b/FR-19/NFR-3/NFR-6,
      issue #78, the #138 plan and the milestone plan.
- [x] Inventory (above). Baseline on `12a6535`: native library built in this worktree
      (`cargo build --release --locked`), Release `-warnaserror` 0 warnings, NetCrypto.Tests 3070
      passed, ExternalStore.Tests 49 passed.
- [x] Implement S1–S17 with XML docs (subagent). Committed `75b0a5c`.
- [x] Tests (subagent), all through public methods except where noted (L41):
  - **Enumeration test** `KeyTypeDispatchTests`: one theory over `Enum.GetValues<KeyType>()` plus
    values outside the enum (−1, max+1, `int.MaxValue`). For a defined member it runs every
    dispatcher above against a test-side expectation row (with a generated key of that type) and
    cross-checks the row against `DefaultKeyGenerator` output; a defined member with no row fails
    and the message lists what every dispatcher did. For an undefined value every dispatcher must
    refuse it with the parameter name in the contract. Failures are collected so one run reports
    every dispatcher that disagrees.
  - Targeted: `IsValidEcPoint(undefined, null)` names `keyType`; `NormalizeToCompressed(undefined,
    null)` names `publicKey`; `FromPublicKey(undefined, …)` names `publicKey`; `KeyPairSigner` with an
    undefined pair never calls a recording provider (S8); `SharedSecretLengthOf` / the bound helper on
    an unknown spec or operation (S11, S12); `KeyGenerateRequest` and `KeyBbsPseudonymSignRequest`
    refuse through constructor, initializer and `with`, and the original instance is unchanged.
  - Existing tests that passed an undefined value through a request constructor to reach the store's
    entry check build the request with its field set by reflection, so the store's check stays tested.
- [x] Temporary-member proof: on a scratch copy (never pushed) append `KeyType.MlDsa65`, run the
      enumeration test, record the failing output, discard. (Review, below.)
- [x] Revert proofs for each new test (scratch copy), and for S10–S12 on the temporary-member copy.
- [x] Differential check against `12a6535`: every touched public dispatcher × every defined
      `KeyType` × an input set; only undefined values may differ. (Done by both round-1 gates.)
- [x] Docs: XML docs; PRD FR-1 (D5 + exhaustive dispatch), NFR-3 (predicates), FR-6, FR-7b
      (request records validate their enums; capabilities list), FR-19 (`NormalizeToCompressed`,
      `EnsureOnCurve`); CHANGELOG `[Unreleased]` → `### Fixed` `(#78)`; README design bullet; Keys
      sample shows an undefined key type refused.
- [x] Build Release `-warnaserror`; full native-enabled suite; samples; `ApiCoverageCheck`.
- [x] Gate: `adversarial-pass` (fresh blocking agent), two rounds.
- [x] Gate: `input-validation-sweep` (fresh blocking agent), two rounds.
- [x] Coordinator item: docs-only fix to the #138 plan's R1 row (`9a4b913`).
- [x] Commit, push, open PR against `main` (no closing keywords), confirm `closingIssuesReferences` empty:
      [PR #143](https://github.com/moisesja/crypto-dotnet/pull/143), opened at head `dd158e9`, base `main` @ `7977c59`;
      `gh pr view 143 --json closingIssuesReferences` → `[]`.

## Gate round 1 (on `dac08b2`) and decisions

Adversarial pass (`scratchpad/78-adv1/`, ~41 min, all six attacks reached) and input-validation sweep
(`scratchpad/78-sweep1/`, ~42 min, all six steps) ran in parallel as fresh blocking agents on exported
copies of `dac08b2`, each with a base `12a6535` copy for the differential. Differential: adversarial
105,314 probe lines per revision, sweep 19,955 calls per side. Apart from finding R1-1, the only
differences for defined members were ECDSA DER length jitter (a base-vs-base rerun differs the same
way). The capability set's `Revision`, count and order are identical with and without BBS. No
forbidden exception type and no `null` `ParamName` anywhere.

| # | Finding | Class | Verdict |
|---|---|---|---|
| R1-1 (both gates) | `KeyBbsPseudonymSignRequest`: declaring `Profile` in the body moved it after the synthesized positional members, so `ToString()` and System.Text.Json output list it last for every valid request (equality, deconstruction and deserialization unchanged). `KeyGenerateRequest` unaffected (`KeyType` is its last parameter). | `src` defect | Accept. Fixed in `e061b1e`: `CommitmentWithProof` and `IssuerEntropy` are declared after `Profile`. Base and fixed `ToString`, JSON, property and field order measured byte-identical. |
| R1-2 | Keys sample comment "Every KeyType dispatcher refuses it the same way": `FromPublicKey` names `publicKey`, `KeyInstanceSigner` names `info`, `SignDigestAsync` throws `NotSupportedException`. | false claim | Accept; sentence deleted (`87093f9`). |
| R1-3 | README "a method that branches on its `KeyType` argument" covers `KeyStoreCapabilitySet.Find`, which returns `null`. | wording | Accept; reworded to "where NetCrypto picks an algorithm, a key length or a point check from a `KeyType`". |
| R1-4 | Deserializing an undefined `KeyType`/`Profile` with System.Text.Json now throws `ArgumentException` out of `Deserialize` (not `JsonException`); before, it produced a request. | wording | Accept; CHANGELOG and FR-7b say so. |
| R1-5 | Tests: exact `ToString`/JSON order not pinned; `ToUncompressed(undefined, null)` and its new message not pinned; theory missed `FromKeyPair`, the `KeyPair` JWK paths, `MultibasePublicKey`, store `ImportAsync`. | test gap | Accept; added in `e061b1e`. |
| R1-6 | `FromPublicKey` with an appended member that lacks an `IsValidKeyLength` arm names `keyType`, not `publicKey`. | wording | Not taken: only reachable in a state the enumeration test refuses. |
| — | `keyType == Bls12381G1 ? … : …` in the BLS helpers answers "G2" for any other value. | hypothesis | Not taken: reached only from arms that matched G1 or G2 (inventory). |

Not taken, recorded: tests in `UnsupportedInputParameterNameTests` and `CapableKeyStoreHardeningTests`
use `(KeyType)8` as "undefined". When a member 8 is appended they test a defined member until that
member is handled, then fail; `KeyTypeDispatchTests` computes its values from the enum.

R1-1 fix revert proof (`scratchpad/78-fix1/`): with the two declarations removed (the `dac08b2` shape),
`KeyBbsPseudonymSignRequest_ToStringAndJson_KeepThePositionalMemberOrder` fails at the `ToString`
assertion ("differs near "Com" (index 205)"), then at JSON (index 152), then at property order, each
with the earlier assertion disabled; `KeyGenerateRequest`'s twin passes. `ToUncompressed`'s null row
fails with the null check moved after the switch; its message row fails with the base message.

Round 1 found a `src` defect and a false claim, so round 2 runs (L43).

## Gate round 2 (on `15440c3`, the merge with #142's `b10c5bc`; reference `b10c5bc`)

Fresh blocking agents again (`scratchpad/78-adv2/`, ~17 min, all five attacks; `scratchpad/78-sweep2/`,
~22 min, all five steps). Differential: adversarial 23,069 cases per side (14,544 for defined members
or no key type), sweep 19,415 calls per side. **Zero differences for defined members and valid
records** (`ToString`, JSON in five option sets, property and field order, equality, deconstruction,
`with` on every property, capability `Revision` with and without BBS). The appended-member check
failed the theory as specified. Mutating `IsValidEcPoint`'s secp256k1 arm to call NBitcoin directly is
caught by #138's IL tripwire, so the IL tests read the merged code.

| # | Finding | Class | Verdict |
|---|---|---|---|
| R2-1 (adv F1) | A mutant of `IsValidEcPoint`'s secp256k1 arm that reads the `NBitcoinParser` delegate and calls it on the caller's array (grammar check kept) passes every test. | test gap | Accept (`ea329cb`): only the two-argument overload may read the field, only the type initializer may write it, and it is the only field of that delegate type. Revert proof: the mutant fails it, naming `IsValidEcPoint`. |
| R2-2 (sweep 1) | The deserialization promise (CHANGELOG, FR-7b) is not pinned. | test gap | Accept (`ea329cb`): both records, three values each, exact `ParamName`, message and null `InnerException`; controls deserialize. Revert proof: constructor validation removed → the rows fail at the throw assertion. |
| R2-3 (sweep 2) | `NormalizeToCompressed` outside the enum is pinned only for 65 bytes; the base length gate put back passes the suite. | test gap | Accept (`ea329cb`): 7 inputs × 3 values (33-byte point, empty, `[0x00]`, 32 zero, 32 varied, 97 and 133 bytes). Revert proof: the length-gate mutant fails 15 rows; a 65-only throwing default fails all 21. |
| R2-4 (adv F2) | Explicit properties changed the private backing-field names (`_keyType` vs `<KeyType>k__BackingField`) and dropped `[CompilerGenerated]` from the getters. | claimed `src` defect | Not taken: no contract covers private field names, no supported serializer reads private fields (STJ `IncludeFields` covers public fields only; the adversarial pass found every public shape identical), and the explicit-field pattern is the codebase's (`KeyStoreCapability`, `StoredKeyInfo`). |
| R2-5 (adv F3) | CHANGELOG entry not labelled a breaking change. | wording | Not taken: L16 / PRD §8, only values outside the enum change; rejecting already-invalid input is a fix. |
| R2-6 (adv F4, sweep 4) | README "refused with `ArgumentException`": `KeyPairSigner.SignDigestAsync` keeps `NotSupportedException` (documented, unchanged). | wording | Accept: the mechanism sentence drew a counterexample in both rounds, so the type claim is deleted; the example keeps `ArgumentException` (`3cf5f69`). |
| R2-7 (adv F5) | PRD "only values outside the enum, and arms that became explicit, changed" reads as if members changed. | wording | Accept (`3cf5f69`). |
| R2-8 (adv F6) | "a `with` expression all throw": only one that sets the property. | wording | Accept: docs, PRD and CHANGELOG say "a `with` expression that sets it" (`3cf5f69`). |
| R2-9 (sweep 3, adv F7) | Mechanism: the constructor runs the field initializer, not the accessor; test comment "the only way past the accessor". | wording | Accept (`3cf5f69`). |

Convergence (L43): round 2 found no `src` defect taken and no false claim; R2-1..R2-3 are tests only
and R2-6..R2-9 wording, applied directly. No third round.

## External review 1 (PR #143, review `PRR_kwDOS2cu2s8AAAABeVZ-sQ`, COMMENTED, on `9b6dc2f`)

The reviewer found no production regression, appended a temporary member (only its row failed, with
the missing-row diagnostic), and accepted the scope. Two items:

| # | Finding | Verdict | Evidence and fix |
|---|---|---|---|
| X1-1 | `KeyTypeDispatchTests` `WithKeyType` formats an integer in the current culture; under sv-SE −1 is written with U+2212, not JSON, so `Deserialize` throws `JsonException` before `KeyGenerateRequest` runs and the test never examines the record's `ArgumentException`. | **Valid**, reproduced before changing anything: the reviewer's command failed 1/85 on `9b6dc2f`; the full suite under `sv_SE` failed only that row (3193/3194), and passed under `de_DE` and `tr_TR`. | `eed2da3`: every number in `WithKeyType` and `WithProfile` (search token and replacement) goes through `JsonSerializer.Serialize`. Exception assertions unchanged. Revert proof under the sv-SE command, in `scratchpad/78-culture-verify/`: fix reverted → the −1 row fails with `JsonException`; fix applied and the record's constructor validation removed → all three rows, −1 included, fail at `ThrowExactly<ArgumentException>()` ("no exception was thrown"), so the JSON parses and the record is what the test examines; fix applied, original `src/` → 3/3. A sweep agent saw the same −1 failure with the fix reverted under `nb_NO`, `fi_FI`, `fa_IR`, `ar_EG` and `he_IL`. |
| X1-2 | The plan linked the milestone plan, which is not in the repository. | **Valid**. | Plain text now; no other tracked file links it (the #138 plan already used plain text). |

**Sweep for the same pattern** (numbers formatted in the current culture into JSON, wire or canonical
text, or text that is then parsed), all of `tests/` and `src/` (`scratchpad/78-culture/`): one real
instance, X1-1, plus its sibling `WithProfile` and the two search tokens in the same helpers (fixed
with it). The other sites cannot produce different text today and were not changed:
- tests: BBS message text `$"…{i}"` in 7 files and key-store aliases in 3, all from non-negative
  counters; 24 `BigInteger.Parse` calls on unsigned literal constants;
- `src/`: the capability `Revision`'s canonical text (`CapableInMemoryKeyStore.ComputeRevision`,
  `MaxInputBytes` is always positive, the enums are defined members printed by name) and 10
  `BigInteger.Parse` calls on unsigned literal constants (`RecoverableSignatureCheck`,
  `DefaultCryptoProvider`, `EcPointValidator`, `DefaultKeyGenerator`).

A probe over all 1063 .NET cultures showed non-negative integers always format as ASCII digits with no
grouping, and unsigned ASCII decimal or hex text parses the same in every culture; only negative
numbers (99 cultures) and fractions differ. Every other interpolation in `src/` is an exception
message. An edit that cannot change behavior would only add review surface, and changing the tests'
`BigInteger.Parse` calls but not `src/`'s would be inconsistent, so they are recorded, not edited.
The pattern did not recur as a defect, so no lesson is added.

## Review

All results: macOS arm64, .NET SDK 10.0.404, Release, native `libzkryptium_ffi.dylib` built in this
worktree with `cargo build --release --locked`.

**Baseline on `12a6535`:** build 0 warnings / 0 errors; NetCrypto.Tests 3070 passed, ExternalStore.Tests 49.

**On the working tree committed as `dac08b2`** (before round 1): build 0 warnings / 0 errors;
`dotnet test NetCrypto.sln -c Release --no-build --filter "Category!=BbsAbsent"`: NetCrypto.Tests 3123
passed, ExternalStore.Tests 49 passed. Samples Keys (35 `[ok]`, prints the `(KeyType)99` refusal), Jwk
(12 `[ok]`), KeyAgreement, CapableKeyStore, Signing, Signers, EvmSigning exit 0. `ApiCoverageCheck`: OK.

**Temporary member** (`scratchpad/78-proofs/`, copy of `dac08b2` with `MlDsa65 = 8` appended and its
PublicAPI line; no native library): `KeyTypeDispatchTests` 50 passed, 1 failed — the `MlDsa65` row:

```
KeyType MlDsa65 (8) has no expectation row in KeyTypeDispatchTests.ExpectationFor. Add a row there and an arm in every dispatcher (issue #78's inventory), and list it in CapableInMemoryKeyStore.BuildCapabilities. Observed:
  PrivateKeyLength: threw ArgumentException(keyType): Unsupported key type: MlDsa65 (Parameter 'keyType')
  IsValidKeyLength(32): threw ArgumentException(keyType): Unsupported key type: MlDsa65 (Parameter 'keyType')
  IsValidEcPoint(33-byte P-256 point): threw ArgumentException(keyType): Unsupported key type: MlDsa65 (Parameter 'keyType')
  NormalizeToCompressed(65-byte P-256 point): threw ArgumentException(keyType): Unsupported key type: MlDsa65 (Parameter 'keyType')
  ToUncompressed(33-byte P-256 point): threw ArgumentException(keyType): Unsupported key type: MlDsa65 (Parameter 'keyType')
  EcPointValidator.EnsureOnCurve(P-256 coordinates): threw ArgumentException(keyType): Unsupported key type: MlDsa65 (Parameter 'keyType')
  GetMulticodec: threw ArgumentException(keyType): Unsupported key type: MlDsa65 (Parameter 'keyType')
  DefaultKeyGenerator.Generate: threw ArgumentException(keyType): Unsupported key type: MlDsa65 (Parameter 'keyType')
  DefaultKeyGenerator.FromPrivateKey(32 bytes): threw ArgumentException(keyType): Unsupported key type: MlDsa65 (Parameter 'keyType')
  DefaultKeyGenerator.FromPublicKey(33-byte P-256 point): threw ArgumentException(keyType): Unsupported key type: MlDsa65 (Parameter 'keyType')
  DefaultCryptoProvider.Sign(32-byte key): threw ArgumentException(keyType): Unsupported key type for signing: MlDsa65 (Parameter 'keyType')
  DefaultCryptoProvider.Verify(32-byte key): threw ArgumentException(keyType): Unsupported key type for verification: MlDsa65 (Parameter 'keyType')
  DefaultCryptoProvider.DeriveSharedSecret(32-byte keys): threw ArgumentException(keyType): Key type MlDsa65 is not ECDH-capable. Supported: X25519, P-256, P-384, P-521. (Parameter 'keyType')
  JwkConverter.ToPublicJwk(32 bytes): threw ArgumentException(keyType): Unsupported key type: MlDsa65 (Parameter 'keyType')
  TransferableKeyMaterial.FromRawKey(32, 32): threw ArgumentException(keyType): Unsupported key type: MlDsa65 (Parameter 'keyType')
  new KeyGenerateRequest: returned MlDsa65
  new KeyStoreCapability(Generate): returned MlDsa65
  KeyStoreAlgorithmTable entries: returned (none)
  CapableInMemoryKeyStore Find(Generate): returned null
  CapableInMemoryKeyStore Find(Import): returned null
  CapableInMemoryKeyStore.GenerateAsync: threw KeyStoreException(): This store does not advertise Generate for MlDsa65.
  KeyPairSigner.SignAsync(32-byte key): threw ArgumentException(keyType): Unsupported key type: MlDsa65 (Parameter 'keyType')
```

With the temporary member, the full non-native suite had 39 failures, all caused by the new member
(`InputValidationFuzzTests`' initializer generates every member; `KeyModelParityTests` expects eight;
two capability tests). With it and `BuildCapabilities` reverted to `Enum.GetValues` (S10 revert),
discovery advertises Generate/Import for `MlDsa65` and `GenerateAsync` fails as
`KeyStoreException(Unavailable)` "The key generator failed to create a MlDsa65 key", and
`CapabilityHonestyTests.EveryAdvertisedCapability_GenuinelyWorks` fails; with the explicit list it is
`Unsupported` and that test passes. S10's revert is not observable without an appended member.

**Final, on `3cf5f69`** (the PR head before this plan commit; the plan commit changes only this
file): build 0 warnings / 0 errors; NetCrypto.Tests 3194 passed, ExternalStore.Tests 49 passed
(`Category!=BbsAbsent`, native library present). Samples Keys (35 `[ok]`), Jwk (12 `[ok]`),
KeyAgreement, CapableKeyStore, Signing, Signers, EvmSigning exit 0. `ApiCoverageCheck`: OK. On the
merge `15440c3` before round-2 fixes: 3166 + 49 passed. Not run locally: the no-native leg on the final
revision (the theory passed without the native library on `dac08b2` in `scratchpad/78-proofs/`, 53/53)
and Windows/Linux; CI covers them.

**After external review 1, on `eed2da3`** (run on the working tree committed as `eed2da3`): build
0 warnings / 0 errors; under both `LANG`/`LC_ALL=en_US.UTF-8` and `sv_SE.UTF-8`, NetCrypto.Tests 3194
passed (`Category!=BbsAbsent`) and ExternalStore.Tests 49 passed; the reviewer's sv-SE command on
`KeyTypeDispatchTests` 85/85.

**Revert proofs** (`scratchpad/78-proofs/`, one base-code revert per copy of `dac08b2`, filter F4 =
`KeyTypeDispatchTests|CapableKeyStoreBoundaryTests|UnsupportedInputParameterName|CapableKeyStoreHardening`;
the pristine copy's 35 NativeFFI failures there come from the absent native library and are the same
in every row):

| Revert | Caught by (failure line names the dispatcher) |
|---|---|
| a `PrivateKeyLength` `_ => 32` | theory rows −1, 8, `int.MaxValue`: "PrivateKeyLength: Expected System.ArgumentException, but no exception was thrown" |
| b `IsValidKeyLength` `_ => false` | theory, "IsValidKeyLength: …" |
| c `IsValidEcPoint` default `return true` | theory (both `IsValidEcPoint` rows) and `IsValidEcPoint_KeyTypeOutsideTheEnum_NullKey_NamesKeyType` at its assertion |
| d whole switch back in a catch-all | theory at the intended rows; the targeted test fails at its Ed25519 control line, since that wrap also swallows Ed25519's null check. The base shape (only the default caught) fails the targeted test at its assertion. |
| e `NormalizeToCompressed` `_ => publicKey` | theory, "NormalizeToCompressed: …" |
| f `EnsureOnCurve` default no-op | theory, "EcPointValidator.EnsureOnCurve: …" |
| g `KeyPair` `Enum.IsDefined` check removed | `KeyPairSigner_KeyTypeOutsideTheEnum_IsRefusedBeforeTheProvider_…` (6 rows) and `MalformedSigningPair_PreservesUnsupportedAlgorithmDiagnostic((KeyType)8)` at the message; `PrivateKeyLength`'s throw still keeps the provider out. With a and g reverted together, the provider-call assertion fails (`SignCalls` 1). |
| h `FromPublicKey` `IsDefined` removed | theory ("found keyType") and `FromPublicKey_KeyTypeOutsideTheEnum_…` |
| i `KeyGenerateRequest` init unvalidated (L11 hole) | theory "KeyGenerateRequest with" and the record test at its object-initializer line |
| j `KeyGenerateRequest` unvalidated | theory and the record test at its constructor line |
| k `KeyBbsPseudonymSignRequest` init unvalidated | the record test at its `with` line |
| l `SharedSecretLengthOf` `_ => 0`; `"ecdh-p384" => 49` | `SharedSecretLengthOf_…_IsOutOfRange` (internal seam); P-384 row of `ASharedSecretOneByteOff…` through the public method, theory and a hardening test |
| m `CapabilityBoundOf` `_ => MaxAliasBytes` | `CapabilityBoundOf_AnOperationThatSelectsNoAlgorithm_IsOutOfRange` (4 rows, internal seam) |
| n `ToUncompressed` default message | survived at `dac08b2`; pinned since `e061b1e` (fails with the base message) |
| o JWK `crv` default `_ => Secp256k1` | survives: unreachable, the earlier `coordLen` switch refuses the same `crv` values even by reflection |
| p `KeyInstanceSigner` default arm removed | survives without an appended member; with `MlDsa65` it decides the parameter named (`info` with the arm, `capability` without it, `keyType` with the base body) |
| store entry checks removed (tests built by reflection) | the four reflection-built tests and three theory rows fail (`KeyStoreException` / `ArgumentOutOfRangeException(profile)` where `ArgumentException(request)` was expected) |
