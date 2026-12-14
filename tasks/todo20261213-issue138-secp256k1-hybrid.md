# Issue #138 — `IsValidEcPoint` accepts SEC1 hybrid secp256k1 keys

Branch `fix/secp256k1-hybrid-predicate-issue-138`, worktree `/private/tmp/netcrypto-2.0.0-issue-138`,
base `main` @ `196d19d`. First of five stacked issues in
the milestone plan `tasks/todo20261213-milestone-2.0.0-round-2.md` (not yet in the repository; owner approved
that plan on 2026-12-13, so this issue has no separate plan gate). PR targets `main`.

## Contract

- **Grammar (FR-19, the one place it is stated after this change).** For P-256, P-384, P-521 and
  secp256k1 a public key is a SEC1 point on the curve, compressed (`0x02`/`0x03`, 1 + coordLen
  bytes) or uncompressed (`0x04`, 1 + 2·coordLen bytes). A hybrid encoding (`0x06`/`0x07` ‖ X ‖ Y)
  is refused even when it is a point on the curve and the prefix parity matches Y.
- `IsValidEcPoint` answers `false` for anything outside that grammar (NFR-3 predicate paragraph
  cites FR-19). `ToUncompressed` throws `ArgumentException(publicKey)`.
- `NormalizeToCompressed` recognizes only `0x04` at the uncompressed length and passes every
  other input through unchanged (FR-19, #129). That is unchanged.
- `DefaultCryptoProvider.VerifySecp256k1` still parses ungated. It belongs to #83(c), which
  reuses the helper added here. Not touched in this PR.

## Root cause

NBitcoin.Secp256k1 4.0.0's `ECPubKey.TryCreate` accepts 33-byte compressed, 65-byte uncompressed
**and** 65-byte hybrid encodings. Each call site has to gate the grammar itself.
`ToUncompressedSecp256k1` did; `IsValidEcPoint`'s secp256k1 arm did not.

## Design

One internal helper in `KeyTypeExtensions`, used by both methods and by #83 later:

```csharp
internal static bool TryParseSecp256k1PublicKey(ReadOnlySpan<byte> publicKey, out ECPubKey? pubKey)
```

- Length 33 or 65, else `false`.
- Copy the input to a 65-byte stack buffer and check and parse that copy, so the prefix that was
  checked is the prefix that is parsed even if the caller's array changes during the call (L32).
- 33 bytes needs `0x02`/`0x03`; 65 bytes needs `0x04`; then `ECPubKey.TryCreate` on the copy.
- `IsValidEcPoint` secp256k1 arm: `return TryParseSecp256k1PublicKey(rawKey, out _);` (a `null`
  array converts to an empty span → `false`, as documented).
- `ToUncompressedSecp256k1`: replace its inline gate and `TryCreate` with the helper. Same
  exception type, parameter name and message.

## Call sites of `ECPubKey.TryCreate` on a public key (base `196d19d`)

| Site | Gate before the parse | Hybrid input | Decision |
|---|---|---|---|
| `KeyTypeExtensions.IsValidEcPoint` (`:184`) | none | `true` with matching parity | **fix** (this issue) |
| `KeyTypeExtensions.ToUncompressedSecp256k1` (`:237`) | inline length/prefix gate | `ArgumentException(publicKey)` | route through the helper |
| `KeyTypeExtensions.NormalizeToCompressed` (`:95`) | `case Secp256k1 when Length == 65 && [0] == 0x04` | single-threaded: falls to `default:` → caller's array returned unchanged, the documented FR-19 pass-through, same as the NIST arms. **With a writer on byte 0** the check and NBitcoin's parse read different bytes: it converted coordinates stored only behind `0x06` (16,471/200,000) or refused a valid key | **fixed** (A-F3): snapshot first, parse the copy through the helper |
| `DefaultCryptoProvider.DecompressSecp256k1Point` (`:420`) | its only caller, `JwkConverter.DecompressToCoordinates` ← `CreateEcJwk`, enters only for `Length == 33 && [0] is 0x02 or 0x03` | single-threaded: unreachable for a 65-byte hybrid; `CreateEcJwk` throws `ArgumentException(publicKey)`. **With a writer** toggling `0x03`↔`0x07`, NBitcoin's second read of the prefix gave −G's JWK (2,128/100,000) | **fixed** (A-F3): parse through the helper |
| `DefaultCryptoProvider.VerifySecp256k1` (`:462`) | none | accepted | #83(c), out of scope |

To verify (not assume) before deciding: run each public path with matching-parity hybrid bytes on
the built assembly, and check the concurrent-mutation case on `NormalizeToCompressed` (byte 0
flipped between the `when` check and the parse).

## Steps

- [x] Read AGENTS.md, lessons (L1–L59), the three skills, PRD FR-6/FR-8/FR-19/NFR-3/NFR-6, the
      issue and the milestone plan.
- [x] Locate every `ECPubKey.TryCreate` on a public key and its gate (table above).
- [x] Implement (subagent): helper, both call sites, XML docs.
- [x] Tests (subagent), all through the public methods (L41):
  - `IsValidEcPoint` with a hybrid encoding of matching parity, **both** prefixes, deterministic
    (`0x06` from the even-Y point, `0x07` from the odd-Y point with the same X), on all four EC
    types → `false`. Each row first shows the input passes every other check (L52/L54): the
    `0x04` form of the same point is `true`, the parity matches, and for secp256k1 NBitcoin's
    own parser accepts the hybrid bytes.
  - Compressed and uncompressed forms of the same points → `true`.
  - Wrong-parity hybrid → `false` (secondary; proves nothing alone).
  - `ToUncompressed(Secp256k1, hybrid)` with both prefixes deterministic (the existing test picks
    one prefix at random per run).
  - `NormalizeToCompressed(Secp256k1, hybrid)` returns the caller's array (pass-through pin).
- [x] Revert proof: remove the gate from the helper, confirm the new secp256k1 tests fail at the
      intended assertion; restore. Record commands and output.
- [x] Docs: `IsValidEcPoint` XML doc; FR-19 AC; NFR-3 predicate paragraph cites FR-19; CHANGELOG
      `[Unreleased]` → `### Fixed` with `(#138)`; Keys sample shows a hybrid key refused.
- [x] Build: Release `-warnaserror`; full suite (native-enabled if the native library builds);
      samples that touch keys. Record counts and revision.
- [x] Gate: `adversarial-pass` (fresh blocking agent), two rounds.
- [x] Gate: `input-validation-sweep` (fresh blocking agent), two rounds.
- [x] Commit, push, open PR (no closing keywords), confirm `closingIssuesReferences` is empty: PR #142, `[]`.

## Hand-off note for #83

`KeyTypeExtensions.TryParseSecp256k1PublicKey` is the gate for #83(c): replace
`ECPubKey.TryCreate(publicKey, …)` in `VerifySecp256k1` with it. After that, the helper is the
only place a caller's secp256k1 public key reaches `ECPubKey.TryCreate`, except the two sites
recorded above whose callers gate first. #83 should also update the CHANGELOG sentence that says
`Verify` still accepts hybrid keys.

## Gate round 1 (on `09b6899`) and decisions

Adversarial pass (fresh blocking agent, `scratchpad/138-adv1/`, ~32 min, all 7 attacks reached) and
input-validation sweep (fresh blocking agent, `scratchpad/138-sweep1/`, all of the 4 EC types × 7
public entry points, 2,522 oracle-checked calls, base vs head diff) ran in parallel on exported
copies of `09b6899`. Neither found a false claim; the sweep found no `src/` defect and nothing
relaxed (only the 4 secp256k1 matching-parity hybrid rows of `IsValidEcPoint` changed, true → false).
The adversarial pass found the following. My verdict on each:

| # | Finding | Class | Verdict |
|---|---|---|---|
| A-F1 / S-F1 | Mutant "length check `< 33`" survives the suite; a >65-byte secp256k1 key then leaks `ArgumentOutOfRangeException` (null `ParamName`) from `ToUncompressed`. No test passes >65 bytes to secp256k1. | test gap | Accept: add 66, 97 and 1 MiB secp256k1 rows. |
| S-F2 | No committed test of `IsValidEcPoint` with a wrong length or a prefix/length mismatch on the EC types, although the new XML doc names the lengths. | test gap | Accept: add rows built from the generator inputs. |
| A-F2 | Mutant "helper parses the caller's span, not the copy" survives; under a racing writer `ToUncompressed(Secp256k1)` then decodes `0x03‖X` as the even-Y point (573/100,000). | test gap | Accept: race regression test. |
| A-F3 | `NormalizeToCompressed(Secp256k1)` checks `[0] == 0x04` on the caller's array and NBitcoin re-reads the prefix; under a racing writer it converted coordinates only ever stored behind `0x06` (16,471/200,000). `ToPublicJwk(Secp256k1, 03‖Gx)` with byte 0 toggled to `0x07` returned −G's JWK (2,128/100,000) because NBitcoin re-reads the prefix for parity. | `src/` defect (pre-existing, in the two sites the issue asks to check) | Accept, fix here (L42): both sites go through the helper, which checks and parses one copy. `NormalizeToCompressed`'s secp256k1 arm snapshots first, as `NormalizeNistPoint` does. |
| A-F4 | NIST compressed paths: callers check `[0]` on the caller's array, then `DecompressEcPoint` reads it again and decodes any byte other than `0x02` as odd Y. `ToUncompressed` (all three NIST curves) and `ToPublicJwk` returned the negated point while byte 0 toggled `0x02`↔`0x06`/`0x00`. | `src/` defect (pre-existing) | Accept, fix here: same contract (a byte outside the grammar decoded as one inside it), and the one-place root-cause fix covers every caller (`ToUncompressedNist`, `ImportEcPublicKey` → `IsValidEcPoint`/`Verify`/`DeriveSharedSecret`, `JwkConverter`). `DecompressEcPoint` reads the prefix once and rejects anything but `0x02`/`0x03` with the `CryptographicException` its callers already map. |
| A-F5 | Helper `<summary>` says hybrids are something "NetCrypto refuses"; `Verify` still accepts them (#83). | wording | Accept: narrow to the grammar this gate applies. |
| A-F6 | Sample comment "one point, one wire form, so only the compressed and uncompressed forms" contradicts itself; same phrase in an older test comment. | wording | Accept: reword both. |

Not taken (recorded so the next round does not re-open them):
- **Coordinate tearing in the uncompressed branches** (`CreateEcJwk`, `ImportEcPublicKey`): the
  prefix is read once and each coordinate once, so no byte is checked and then re-read; a writer
  racing the coordinates can still produce a mix of two states, as any non-atomic copy can. No
  method promises an atomic read of a buffer the caller mutates during the call, and a snapshot
  would only narrow the window, so there is no certain property to test. Not a defect.
- `IsValidEcPoint` on an undefined `KeyType` returns `true` (#78, next in the stack).
- `ToPublicJwk` uses `CryptographicException` for some malformed NIST input: documented,
  pre-existing, outside #138.

Race tests follow `BlsPublicKeyValidationTests.Validator_CallerBufferChangingDuringDecode_…`:
a background writer toggles **only byte 0** while X and Y stay fixed, so the fixed code can never
produce the forbidden result (no spurious failure); a 2-second budget stops at the first forbidden
result.

## Gate round 2 (on `bb2e399`)

Both gates ran again as fresh blocking agents on exported copies (`scratchpad/138-adv2/`, 60-minute
hard stop reached; `scratchpad/138-sweep2/`, ~25 min), because round 1 produced `src/` fixes (L43).
**No `src/` defect and no false claim.** Single-threaded, the only change from `196d19d` on any
input (adversarial: 20,152 fuzzed inputs per side; sweep: 29,775 calls per side) is
`IsValidEcPoint(Secp256k1, matching-parity hybrid)` true → false. With the new decoder refusal
removed, the sweep's 29,775 outcomes are identical, so the new `CryptographicException` is not
reachable single-threaded. Race harness at head: 166 scenarios, 0 forbidden results; the same
harness reproduced every round-1 defect at base.

Applied directly (wording and test-scope items, L43):
- `ToPublicJwk`'s `CryptographicException` doc now covers a NIST compressed prefix that changes
  during the call (A-W2, S-1). `ToUncompressedNist`'s catch comment and message cover the
  decoder's prefix refusal (A-W1, S-3). `DecompressSecp256k1Point`'s summary (A-W3). FR-19 gives
  secp256k1's lengths (A-W3) and names exactly which methods the race tests cover (A-T1).
- Shape-test comment no longer claims "a false here is the shape check" (A-T2).
- Race test class runs in a non-parallel collection (S-4). Measured afterwards: removing the
  helper's copy (M3) is still **not** caught in a full run with default runtime settings (0 of 4
  runs), but is caught when the class runs alone (3/3, also with `DOTNET_TieredPGO=0` alone) and
  in a full run with `DOTNET_TieredPGO=0` (1/1). Whether NBitcoin re-reads the prefix depends on how
  the JIT compiled it. Per L23 the claim is narrowed: the test remarks say exactly this, and the
  CHANGELOG/test summary say NBitcoin "can" read the prefix twice. M3 is listed as a survivor.
- Not taken: `DeriveSharedSecret` under a race now throws the documented "key agreement fails"
  `CryptographicException` where base returned the same Z (S-2; fits the doc). `ICryptoProvider.DeriveSharedSecret`
  does not document `ArgumentException(publicKey)` (S-5, pre-existing, base and head identical).
  `TransferableKeyMaterial.FromRawKey` checks length only (documented). `DecompressEcPoint` re-reading
  the prefix for parity (adversarial M10) survives but can only mix `0x02`/`0x03`: unobservable.

Convergence: round 2 found no `src/` defect or false claim, so no third round.

## Review

All results below are macOS arm64, .NET SDK 10.0.404, Release, native `libzkryptium_ffi.dylib`
built in this worktree with `cargo build --release --locked`.

**Build and tests on the tree committed as `94cc710`** (run on the working tree immediately before
that commit; the commit contains exactly that tree):
- `dotnet build NetCrypto.sln -c Release -warnaserror`: 0 warnings, 0 errors.
- `dotnet test NetCrypto.sln -c Release --no-build --filter "Category!=BbsAbsent"`:
  NetCrypto.Tests 3070 passed, 0 failed, 0 skipped; NetCrypto.ExternalStore.Tests 49 passed.
  (At `09b6899`, before round 2: 2991 and 49.)
- Samples Keys (34 `[ok]`, prints `Hybrid (0x07) secp256k1: False`), Jwk (12 `[ok]`), Signing,
  Signers, EvmSigning, KeyAgreement, CapableKeyStore: all exit 0.
  `dotnet run --project tools/ApiCoverageCheck -c Release --no-build -- samples`: "API coverage OK".
- Not run locally: the no-native (`Category!=NativeFFI`) leg and Windows/Linux; CI covers them.

**Before/after probe** (scratch console app, `scratchpad/138-impl/`): at `196d19d`,
`IsValidEcPoint(Secp256k1, hybrid)` was `True` for both prefixes with matching parity while
`ToUncompressed`, `ToPublicJwk`, `FromPublicKey` (on length) refused and `NormalizeToCompressed`
returned the caller's array; after the fix only those two predicate lines changed, to `False`.

**Revert proofs** (each restored and checked with `cmp`/`git diff` afterwards):

| Revert | Run | Result |
|---|---|---|
| Helper prefix gate removed (`wellFormed = true`) | focused `FullyQualifiedName~KeyTypeExtensions`, `a5369dd` tree, repeated independently by me | 4 failed / 94: `IsValidEcPoint_HybridEncodingWithMatchingYParity_ReturnsFalse` secp256k1 6 and 7 ("…but found True"), `ToUncompressed_HybridEncodingWithMatchingYParity_ThrowsArgumentException` secp256k1 6 and 7 ("…but no exception was thrown"); NIST rows pass |
| `IsValidEcPoint` arm back to `ECPubKey.TryCreate(rawKey, …)` | same | 2 failed: the predicate's secp256k1 rows only (call-site wiring, L41) |
| R1 `DecompressEcPoint` refusal removed, old parity line | focused 3/3; **full suite** on `94cc710` src | full: 24 failed: 21 `DecompressEcPoint_PrefixOutsideCompressedGrammar_…` rows, NIST race rows P-256/0x00 and P-384/0x06, `ToPublicJwk_P256…` (P-256/0x06 and P-521/0x06 race rows not caught in that run; the deterministic rows are) |
| R2 `DecompressSecp256k1Point` back to `ECPubKey.TryCreate` | focused 3/3; full suite | full: 1 failed, `ToPublicJwk_Secp256k1PrefixChangingDuringCall_…` |
| R3 original `NormalizeToCompressed` secp256k1 arm | focused 3/3; full suite | full: 1 failed, `NormalizeToCompressed_Secp256k1PrefixChangingDuringCall_…` |
| R4/M3 helper parses the caller's span, not its copy | race class alone 3/3 (default and `TieredCompilation=0`); full suite default 0/4; full suite `DOTNET_TieredPGO=0` 1/1 | survivor in default full runs; see gate round 2 |
| R5 helper length check weakened to `< 33` | focused 3/3 | 3 failed: `ToUncompressed_WrongLength` secp256k1 66, 97, 1048576 ("…but found System.ArgumentOutOfRangeException") |

Race tests on fixed code: 5/5 runs green (implementer), 10/10 (round-2 adversarial agent), plus
every full run above.

**Grep:** `ECPubKey.TryCreate` on a public key remains only in
`KeyTypeExtensions.TryParseSecp256k1PublicKey` (on its copy) and `DefaultCryptoProvider.VerifySecp256k1` (#83).

**Gates:** adversarial pass 2 rounds, input-validation sweep 2 rounds, all fresh blocking agents
on exported copies. Fixed from round 1: two pre-existing `src/` defects (A-F3, A-F4), two test gaps
(A-F1/S-F1, A-F2), S-F2, two wording items. Round 2: wording and test-scope items only.

**For #83:** `VerifySecp256k1` still parses the caller's span. Besides accepting hybrids, NBitcoin
can re-read the prefix there: the round-2 adversarial agent saw secp256k1 `Verify` verify the
other point under a byte-0 writer at base (5,964/58,836) and not at head (0/60,496), which it could
not explain because `VerifySecp256k1` did not change (likely the same JIT dependence as M3).
Routing it through the helper fixes both. Update the CHANGELOG sentence that `Verify` still
accepts hybrid keys.

## External review 1 (PR #142, `PRR_kwDOS2cu2s8AAAABePRLDg`, moisesja, COMMENTED on `12a6535`)

The reviewer confirmed the fix: they reran the matching-parity test against `196d19d` and exactly
the two secp256k1 rows failed; all six GitHub checks passed; the NIST change was accepted as in
scope. Two items:

| # | Finding | Verdict | Evidence |
|---|---|---|---|
| R1 | The copy bypass (gate parses the caller's span) is caught only by race tests, which missed it in default full runs; CI runs the full suite with default JIT settings. Run the two secp256k1 race tests with `DOTNET_TieredPGO=0` on one runner, or add a deterministic check of which buffer reaches the parser. | **Valid**, reproduced before changing anything. | With the copy bypassed at `12a6535` the reviewer's command failed 3/3 (both race rows, 1–34 ms); a default full run passed 3070/3070, so default runs caught it 0/5 times (missed it 5/5). |
| R2 | Line 5 links to the milestone plan, which is not in this commit. | **Valid.** | The file exists only in the main checkout, untracked. |

**R1 fix: the deterministic route, not a CI step.**
- `d278899`: `TryParseSecp256k1PublicKey`'s parse step became an internal delegate parameter. The
  two-argument overload, which every caller uses, forwards with NBitcoin's parser. Nothing public
  changed (PublicAPI files unchanged).
- New `Secp256k1PublicKeyGateTests` checks the following:
  - T1: the parser gets a span that does not overlap the caller's array, and the caller's bytes as
    they were before the call, even when the parser writes a refused prefix into the caller's
    array before parsing.
  - T2: input outside the grammar never reaches the parser.
  - T3: both overloads agree on input that does not change.
- A scoped adversarial check of `d278899` (fresh blocking agent, `scratchpad/138-review1-adv/`,
  ~13 min) found no `src/` defect. It ran 371,097 inputs through 5 public methods: outputs
  byte-identical to `12a6535`, no new public surface, the same bytes per call. Its findings:
  - Main test gap: the tests drove only the three-argument overload, so a forwarder regressed to
    the original bug (mutant E) was seen only by the race rows.
  - Two mutants not visible through the public API.
  - The compiler's cached delegate is a writable static. It is not a trust boundary, since private
    reflection can already rewrite `CodeByKeyType`.
  - Four wording items.
- `0785011` applies them:
  - Two IL tripwires, built on `RandomSourceWiringTests`' reader:
    - NBitcoin's seven public-key parse entry points are called only from `ParseWithNBitcoin` and
      `VerifySecp256k1` (#83 removes the latter).
    - The two-argument overload references only the parse-step field and the three-argument gate,
      and only the field initializer refers to `ParseWithNBitcoin`.
  - The parse step moved to a `static readonly` field.
  - Doc and test wording now say what each assertion shows.

**Revert proofs.** Each mutant was restored and checked with `cmp`. CI's command is
`dotnet test NetCrypto.sln --configuration Release --no-build --filter "Category!=BbsAbsent"`,
default settings.

| Mutant | Run | Result |
|---|---|---|
| M3: gate parses `publicKey`, not its copy | CI's command, final tree | 5 failed / 3104: the three T1 rows ("Expected overlapped to be False … but found True") plus both secp256k1 race rows. The subagent saw the same at `d278899` in 4 of 4 runs. |
| M3 | the reviewer's `--environment DOTNET_TieredPGO=0` command, at `d278899` | both tests failed |
| E: forwarder checks and calls `ECPubKey.TryCreate(publicKey)` | gate tests | both IL tests failed |
| E | full suite, CI's command (subagent, before the second IL test) | the parse-site IL test failed; the race rows did not |
| E2: forwarder checks, then `ParseWithNBitcoin(publicKey)` | gate tests | the wiring test failed, naming `KeyTypeExtensions.ParseWithNBitcoin(2 parameters)` |
| E3: forwarder checks, then `NBitcoinParser(publicKey)` | gate tests | the wiring test failed, naming the field and `Secp256k1PublicKeyParser.Invoke` |
| D: extra `ECPubKey.TryCreate` in `DecompressSecp256k1Point` | (subagent) | the parse-site IL test failed, naming the method |
| G: `wellFormed = true` | (subagent, at `d278899`) | all 7 T2 grammar rows failed on the call counter, plus the existing hybrid tests |

Survivors listed (L23):
- Checking the grammar on the caller's span while parsing the copy, and re-reading byte 0 from
  the caller after the check. Neither is visible through the public API, because NBitcoin then
  refuses or decodes the same point.
- The IL tests pin call edges, not what the code computes.

**Final tree `0785011`:**
- `dotnet build NetCrypto.sln -c Release -warnaserror`: 0 warnings, 0 errors.
- CI's command: NetCrypto.Tests 3104 passed, NetCrypto.ExternalStore.Tests 49 passed, 0 failed.
  The PRD sentence was edited after this run; it is documentation only.
- `ApiCoverageCheck`: OK.

**Convergence (L43):** R1 was a test gap with a behaviour-identical internal refactor, not a
`src/` defect or a false claim, so there was no new full round. The scoped adversarial check on
the refactor ran because the seam sits on every secp256k1 parse.
