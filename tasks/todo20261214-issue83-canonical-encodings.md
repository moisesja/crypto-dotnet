# Issue #83 — Several encodings resolve to one key or signature

Branch `fix/canonical-encodings-issue-83`, worktree `/private/tmp/netcrypto-2.0.0-issue-83`. Started
stacked on PR #145 (issue #139, `fix/jwk-message-echo-issue-139`) at `1a27a85`; fast-forwarded to #145's
later head `a635632`; after #145 merged into `main` at `5d004c0`, merged `origin/main` (`db6099d`, no
content change). Last of five stacked issues in the milestone 2.0.0 round-2 plan, which lives only in the
main checkout and is not committed on any branch. The owner approved that plan on 2026-12-13, including
decisions D3 (strict DER: reject) and D4 (revised: multibase is documentation plus pinning tests, no new
NetCrypto API), so this issue has no separate plan gate. The PR targets `main`.

The issue cites the 1.9.1 tag (`4718506`). Everything it names was located again on `1a27a85`.

## Contract, per part

### (a)(b) JWK EC coordinates: exact width on import, full width on export (FR-8)

- `JwkConverter.ExtractPublicKey`, EC branch: each decoded coordinate must be exactly the curve's
  coordinate width (32 bytes for P-256 and secp256k1, 48 for P-384, 66 for P-521). Any other length,
  empty, short or long, is `ArgumentException(jwk)` before the on-curve check (RFC 7518 §6.2.1.2–3).
  This is #140's guard widened from `length == 0 || length > width` to `length != width`, per #140's
  hand-off. A base64url string that drops leading zero bytes of a real coordinate is refused even
  though its value is on the curve. The left-padding of `x` was dead and is removed.
- Export: every JWK writer already emitted full width. The uncompressed branch slices fixed widths;
  the NIST compressed branch takes `x` as the bytes after the prefix and pads `y` in
  `DecompressEcPoint`; secp256k1 slices NBitcoin's 65-byte form. Now pinned, and stated in
  `ToPublicJwk`'s XML doc and FR-8.
- Breaking for JWKs from lenient producers → CHANGELOG `### Changed`, **Breaking change.**

### (c) Hybrid secp256k1 keys in `Verify` (FR-3, FR-19)

- `DefaultCryptoProvider.VerifySecp256k1` parses through `KeyTypeExtensions.TryParseSecp256k1PublicKey`
  (#138's gate: 33 bytes `0x02`/`0x03` or 65 bytes `0x04`, checked and parsed on one private copy). A
  hybrid key returns `false` through both overloads. The IL tripwire is renamed
  `OnlyTheGateParseStep_CallsNBitcoinsPublicKeyParser` and allows only the gate's parse step.
- L29: the old `true` for a matching-parity hybrid key named the same point, so it was a second
  spelling (`### Changed`). The base also parsed the caller's span directly, and under a byte-0 writer
  it verified a key the array never held (gate round 1: 193 of 44k and 143 of 62k calls at base, 0 at
  head). That old `true` was false, so it is a `### Security` entry.

### (d) Strict DER for NIST ECDSA (FR-3, owner decision D3)

- `Verify(P-256/P-384/P-521, …, Der)` and the four-argument `Verify` accept only the DER encoding of
  `SEQUENCE { INTEGER r, INTEGER s }` with `r, s > 0`, byte for byte. Anything else returns `false`.
- Implementation: a hand-written strict reader (`IsCanonicalDerEcdsaSignature`) rather than
  `System.Formats.Asn1`. `AsnDecoder` in DER mode leaves the sign and zero rules to the caller, and
  after those checks a re-encode-and-compare step could refuse nothing more (a dead guard, L41). The
  reader neither throws nor allocates; the tests use `System.Formats.Asn1` as an independent oracle.
- The check runs after the public-key import (a malformed key is still `ArgumentException(publicKey)`)
  and before the platform verifier, on a private stack copy of at most 258 bytes (orchestrator's
  integration change: the agent's version checked the caller's span and then handed the same span to
  the platform). Any longer input is refused without being read.
- `KeyInstanceSigner` and `CapableInMemoryKeyStore` verify a store's or provider's DER through a private
  `DefaultCryptoProvider`, so a non-canonical result from a third party is now refused
  (`CryptographicException` / `KeyStoreException(Unavailable)`).
- No OS-conditional skips; the RFC 6979 A.2.5–A.2.7 published signatures are the base vectors.

### (e) Multibase (owner decision D4, revised)

- No new API. `NetCid.Multikey.TryDecode` is documented as the strict inverse of `MultibasePublicKey`
  on `KeyPair`, `PublicKeyReference`, `StoredKeyInfo`, `ISigner`, `KeyPairSigner` and
  `KeyInstanceSigner` (XML docs, FR-1, README, Keys sample), with the warning against
  `NetCid.Multibase.Decode` for keys and the advice to follow `TryDecode` with `FromPublicKey`, because
  it does not check the point.
- Every `KeyType`'s generated `MultibasePublicKey` round-trips; no type failed. An uncompressed EC
  key held by an initializer-built `KeyPair`/`PublicKeyReference`, a `StoredKeyInfo` or a
  `KeyInstanceSigner` is encoded as given and refused by `TryDecode`, as the existing docs say.

### Docs (proposed fix 5)

NFR-3's new paragraph "One accepted encoding, and what is still not unique (issue #83)" and the README's
"Compare decoded values, not spellings": bind replay protection to the signed message, compare keys
after decoding to one canonical form, and list what has one accepted spelling and what still has more.

## Residual multibase check (NetCid 1.6.0, run, not read)

- `Multibase.Decode` reads one Ed25519 key from `z`, `b`, `B`, `k`, `K` and `u` (four bases under six
  prefixes), and still reads **mixed-case** base32 and base36 bodies (`b` with upper-case letters, `B`
  with lower-case, same for `k`/`K`). It refuses non-zero pad bits and `=` padding.
- That follows the multibase table ("case-insensitive" for `b`/`B`/`k`/`K`) and RFC 4648 §6, so it is
  not a spec violation. `Multikey.TryDecode` refuses all of it and accepted no second spelling of 31+
  tried (non-minimal varints, whitespace, BOM, NUL, `Z` prefix, leading zero bytes, Unicode digits,
  non-key codecs, wrong lengths, uncompressed or hybrid keys). It never throws. It does not check the
  point (P-256/P-384/P-521/secp256k1 `x` with no point, the BLS identity), except that P-521 refuses an
  `x` of 2^521 or more.
- Recommendation: no NetCid issue for `Multikey`. The draft below asks only for documentation of
  `Multibase.Decode`'s non-canonical behaviour. The owner decides whether to file it; it is not filed.

## Draft upstream issue

**Title:** `Multibase.Decode`: document that it is not canonical (four bases under six prefixes;
base32/base36 read case-insensitively, mixed case included)

**NetCid version:** 1.6.0 (net10.0). **Kind:** documentation (optionally: enhancement).

**Repro:**

```csharp
using NetCid;

byte[] key = Convert.FromHexString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
byte[] prefixed = Multicodec.Prefix(Multicodec.Ed25519Pub, key);

string z = Multibase.Encode(prefixed, MultibaseEncoding.Base58Btc);   // z6Mktwupdm…
string b = Multibase.Encode(prefixed, MultibaseEncoding.Base32Lower); // b5ua5owuyagbl…
string mixed = "b5UA5OWU" + b[8..];                                   // b5UA5OWUyagbl…
string wrongPrefixCase = "B" + b[1..];                                 // B5ua5owuyagbl…

foreach (var s in new[] { z, b, mixed, wrongPrefixCase })
    Console.WriteLine($"{s[..10]}… -> {Multibase.Decode(s).AsSpan().SequenceEqual(prefixed)}");
// All four print True. Multikey.TryDecode accepts only `z`.
```

**Observed:** `Multibase.Decode` returns the same bytes for the base58btc, base32 (`b`/`B`), base36
(`k`/`K`) and base64url (`u`) encodings, and for base32/base36 bodies in any mix of upper and lower case
under either prefix. Pad bits and `=` padding are rejected.

**Expected / requested:** Nothing in the spec requires a change: the multibase table and
draft-multiformats-multibase-08 Appendix D.1 call base32 and base36 "case-insensitive", and RFC 4648 §6
says base32 "needs to be case insensitive". The request is that the `Multibase.Decode` / `TryDecode` XML
docs say the decode is not canonical: several strings decode to the same bytes, so callers that compare
identities, deduplicate, or key a cache by string must compare decoded bytes or use a canonical decoder
(`Multikey.TryDecode` for keys). Optional enhancement: a strict mode that accepts a body only in the case
its prefix names (lower case for `b`/`k`, upper for `B`/`K`).

**Spec references:** multiformats/multibase `multibase.csv` rows `b`, `B`, `k`, `K`;
draft-multiformats-multibase-08 Appendix D.1 Table 1; RFC 4648 §6 and §3.5; multiformats/unsigned-varint.

## Steps

- [x] Read AGENTS.md, lessons L1–L61, the three skills, PRD FR-1/FR-3/FR-8/FR-12/FR-19/NFR-3/NFR-6, the
      issue, the four predecessor plans and the milestone plan's #83 entry, D3 and D4.
- [x] Locate every cited site on `1a27a85`. Build the native library in the worktree.
- [x] Baseline on `1a27a85`: Release `-warnaserror` 0 warnings / 0 errors; NetCrypto.Tests 3,281,
      ExternalStore.Tests 49.
- [x] Implement in parallel, each subagent in its own scratch copy (`scratchpad/83-jwk`, `83-hybrid`,
      `83-der`, `83-multibase`), returning a patch; integrated on `a635632` after the forward-merge.
- [x] Docs: PRD, README, CHANGELOG, samples (Signing, Keys), XML docs.
- [x] Revert proof per part on the integrated revision (`scratchpad/83-proofs`), plus the DER race row.
- [x] Gates: two adversarial passes ((a)(b)(c), (d)(e)) and the input-validation sweep, fresh blocking
      agents in parallel on `0ba09a9`.
- [x] Round-1 wording and test-gap items applied (`9b60fae`, `605c10d`). No second round (L43).
- [x] Merge `origin/main` after #145 merged (`db6099d`).
- [x] Final build, full suite, samples, `ApiCoverageCheck`, sv-SE run on the head.
- [x] Push, open the PR against `main`, no closing keywords: PR #146, opened at head `c073733`, base
      `main` @ `5d004c0`; `gh pr view 146 --json closingIssuesReferences` → `[]`.

## Revert proofs

Run by `scratchpad/83-proofs` on `90ad9a4` plus the race row (the same `src/` as the head before the
round-1 wording). Each mutant was restored and checked with `git diff --quiet` / `cmp`, and its filter
went green again.

| Part | Mutant | Failing | First failure line |
|---|---|---|---|
| (a)(b) | width check back to `== 0 \|\| > coordLen`, left-pad restored | 13 of 203 | `…LeadingZeroByteDropped_NamesJwk` (8) and `ReviewRegressionTests…LeftTrimmed…`: "Expected System.ArgumentException, but no exception was thrown."; `EcShortNonEmptyCoordinate_NamesJwk` (4): "Expected type to be System.ArgumentException, but found System.Security.Cryptography.CryptographicException." |
| (c) | `VerifySecp256k1` back to `ECPubKey.TryCreate` | 8 of 115 (3/3 runs) | hybrid rows (6): "Expected VerifyWith(hybrid) to be False … but found True."; IL tripwire lists the extra caller; the race row: "… but found "verified under G"." |
| (d) | DER check removed from `VerifyEcDsa` | 13 of 578 | 8 sign-byte rows: "Expected Act() to be False because sign-byte-removed-r … is a Regression row, but found True."; 3 generated-signature rows; the signer and store seam rows ("no exception was thrown") |
| (d) copy | check and platform both read the caller's span | the DER race row, 42 of 42 runs (alone, in class, in the Crypto namespace; default JIT and `TieredPGO=0`) | "Expected forbidden to be <null> because the encoding the check read must be the encoding the platform verifies, but found "verified"." |
| (e) | `KeyPair.MultibasePublicKey` emits base32 | 29 of 34 | "Expected Multikey.TryDecode(…) to be True, but found False." |
| (e) | refusal helper reads through `Multibase.Decode` + `Multicodec.Decode` | 14 of 34 | "Expected accepted to be False, but found True." (other bases, mixed case, uncompressed keys, `z1…`) |
| F1 (round 1) | `DecodeBase64UrlCoordinate` trims `=`/whitespace, maps `+`/`/`, clears unused bits | 56 of 56 | "Expected System.ArgumentException, but no exception was thrown." |
| S1 (round 1) | DER check removed; Signing sample | sample exits 1 (3/3) | "FAILED: r or s without its sign byte does not verify" |

On macOS the platform already refused every non-canonical DER spelling except a removed sign byte, so
only the sign-byte rows are regression evidence there; the reader-level rule mutants (trailing bytes,
redundant zero, third INTEGER) are caught by `Reader_AgreesWithTheAsn1Oracle`. The (c) race row can miss
depending on the JIT tier; the hybrid rows and the IL tripwire catch the revert every time.

## Gate round 1 (on `0ba09a9`, base `5d004c0`)

All three ran as fresh blocking agents in parallel, each with its own head and base builds and executed
harnesses.

- **Adversarial (a)(b)(c)** (`scratchpad/83-adv-abc`, ~60 min, 8/8 attacks): 3,576 JWK width rows per
  build, every changed outcome at length < width, nothing newly accepted; 151 base64url respellings per
  member per curve, 0 accepted; 3,000 random keys per curve through 8 writers, 0 failures; 0 bad keys
  under a JWK writer thread; 4,096 secp256k1 prefix rows per build, only the 12 matching-parity hybrid
  rows changed (true → false); 0 head `true` in the byte-0 race against tens of millions of calls. No
  `src/` defect, no false claim.
- **Adversarial (d)(e)** (`scratchpad/83-adv-de`, 8/8 attacks, attack 8 partial): 8.6M reader-vs-
  BouncyCastle-oracle checks, 0 disagreements; 64,808 `Verify` inputs, head accepts a subset of base and
  every changed outcome is a removed sign byte; 900 `Sign` outputs pass; 0 exceptions on boundary
  values and inputs up to 64 MiB, less work than base; the no-copy mutant gave `true` 134,287 times in
  the race, head 0; NFR-6 seams refuse every non-canonical DER; 31 multikey second spellings refused.
  No `src/` defect, no false claim.
- **Input-validation sweep** (`scratchpad/83-sweep`, ~30 min): ~11,900 calls per revision plus 10,000
  fuzz mutants; nothing newly accepted, every newly refused input in #83's three classes, no forbidden
  exception type, every documented fault reached except the environment-only `TypeInitializationException`,
  no dead guard, no more work before rejection than base, every rule pinned at its call site.

| # | Finding | Class | Verdict |
|---|---|---|---|
| W1 | `IsCanonicalDerEcdsaSignature` summary says it accepts every canonical encoding; it refuses INTEGERs of ≥ 128 content bytes (all above every order) | wording (internal) | Fixed (`9b60fae`). |
| S-1 | Internal remark calls 141 bytes P-521's longest DER; it is 139 (141 is `KeyInstanceSigner`'s bound) | wording (internal) | Fixed (`9b60fae`). |
| W2/F2 | README/NFR-3 list secp256k1 keys under "one spelling", then list compressed and uncompressed as two | wording | Fixed: the hybrid refusal is stated separately (`9b60fae`). |
| W3 | "six bases" is four bases under six prefixes; base32 is case-insensitive too | wording | Fixed in NFR-3, README, CHANGELOG (`9b60fae`). |
| W4 | "`MultibasePublicKey` writes one string per key" ignores initializer-built uncompressed keys | wording | Fixed: "`Multikey.TryDecode` reads one string per key … in the compressed form" (`9b60fae`). |
| S-2 | Non-canonical DER from a store is reported as "may have signed with a different key"; `KeyInstanceSigner.SignAsync` docs silent | wording | Fixed: docs and both messages mention a non-canonical DER encoding (`9b60fae`). |
| F3 | Base's byte-0 race in secp256k1 `Verify` returned `true` for a key the array never held: per L29 a false `true` | wording (classification) | Fixed: `### Security` entry (`9b60fae`). |
| F1 | NFR-3's EC JWK one-spelling sentence rests on NetCid's decoder and no test pins it | test gap | Fixed: 56-row theory (`605c10d`). |
| S1 | Signing sample's strict-DER demo used spellings macOS already refused | test gap (sample) | Fixed: sign-byte-removed row (`605c10d`). |
| S-3 | Three reader rules are caught on macOS only by reader-level tests | informational | Recorded; `Verify`-level call site pinned by the sign-byte rows. |

Convergence (L43): round 1 found no `src/` defect and no false claim; every item was wording or a test
gap, applied directly. The `src/` edits since are XML docs, two exception messages and internal comments.
No second round.

## External review 1 (PR #146, moisesja, COMMENTED on `683037c`)

[Review 6338468474](https://github.com/moisesja/crypto-dotnet/pull/146#pullrequestreview-6338468474): four
required fixes, no inline comments, all six checks green on `683037c`. Each finding was checked
against `683037c` before any change; none was refuted.

| # | Finding | Verdict | Evidence on `683037c` | Fix |
|---|---|---|---|---|
| R1 | NFR-3 says every ECDSA key type accepts both S variants "in both signature formats"; secp256k1 has only compact `R‖S` | **Valid** (false claim) | `netcrypto-prd.md:2245`; `DefaultCryptoProvider.cs:54` ignores the format for secp256k1. README makes no format claim. The `ICryptoProvider` `Sign`/`Verify` summaries called secp256k1 DER or "non-ECDSA" (same contract, L42). | `f7c2b78` |
| R2 | The DER test oracle bounds each INTEGER, not the 255-byte SEQUENCE | **Valid** (test gap) | Reproduced by `scratchpad/83-r1-oracle`: 125+126 content bytes → Oracle true, reader true (258 bytes); 126+126 → Oracle **true**, reader false (260 bytes, `30 82 01 00`). | `b4a0186` |
| R3 | The signer and store "does not verify" messages blame non-canonical DER for every algorithm | **Valid** (false diagnostic) | `KeyInstanceSigner.cs:392–395`, `CapableInMemoryKeyStore.cs:1589–1594`; the algorithm table sets `Format = Der` for Ed25519, BLS and ECDH too. I added that clause in round 1 as "wording" and did not re-gate it (L62). | `f859734` |
| R4 | The Keys sample imports the original key, not the decoded multikey | **Valid** | `samples/NetCrypto.Samples.Keys/Program.cs:86` used `FromPublicKey(KeyType.Ed25519, ed25519.PublicKey)`. | `1fb2b79` |

- **R1:** the bullet keeps both S variants for all four curves and both formats for P-256, P-384 and
  P-521 only; secp256k1 is "its only format, 64-byte compact `R‖S`, under either
  `EcdsaSignatureFormat`". The `ICryptoProvider` summaries say the same. No CHANGELOG sentence
  attributed DER to secp256k1.
- **R2:** the oracle reads the SEQUENCE content length from its own `AsnReader` and refuses more than
  255 bytes; two rows pin each side (125+126 accepted, 126+126 refused), and the agreement sweep
  covers INTEGER contents 123–128 (which also reaches the oracle's INTEGER bound for the first time).
- **R3 (decision: restrict, by identifier):** `KeyStoreAlgorithmTable.IsNistDerSignature` matches
  `KeyStoreAlgorithms.Es256Der`/`Es384Der`/`Es512Der`, and both paths use it. For every other
  algorithm the message ends "…may have signed with a different key." No caller value is added; the
  store message still names only the validated alias. `KeyInstanceSigner.SignAsync`'s exception doc is
  scoped the same way (L42). Tests: a signature under another key for all ten sign ids, in both paths
  (20 rows), Ed25519 included.
- **R4:** section 3 passes the decoded codec and key to `FromPublicKey(KeyTypeExtensions.FromMulticodec(…), …)`
  and says Ed25519 is checked for length only; a P-256 multikey with x = 1 shows `TryDecode` accepting
  and `FromPublicKey` refusing it (`ArgumentException`, `publicKey`). The README read-back paragraph
  matches.

**Revert proofs** (each restored and re-run green):

| Fix | Mutant | Result |
|---|---|---|
| R2 | oracle's new SEQUENCE check removed | 2 of 166 fail: the 126+126 row ("Expected Oracle(signature) to be False … but found True") and `Reader_AgreesWithTheAsn1Oracle` |
| R3 (a) | predicate always true (the shipped bug) | 14 of 20 fail, every non-DER row in both paths, at `NotContain("DER")`: "Did not expect message … to contain "DER" because 'es256k' signatures are not DER." Copied onto `683037c`, the new tests fail the same 14. |
| R3 (b) | predicate always false | 6 of 20 fail, the DER rows, at `Contain("non-canonical DER encoding")` |
| F1/F2 | reader mutants B (`>= 0x7F`) and E (`> 0x80`) | B: 5 fail; E: 4 fail; both at "Expected IsCanonical(signature) to be False because the reader refuses …, as the oracle does, but found True." |

**Gate on the fix diff** (`683037c..1fb2b79`, fresh blocking adversarial agent, `scratchpad/83-r1-adv`,
~50 min, 5/5 attacks): all ten sign ids through both paths with other-key, non-canonical, random and
malformed signatures; the DER clause appears for exactly the three DER ids; exception type,
`ParamName`, inner type and `KeyStoreError` identical to `683037c` on all 248 rows; no caller value in
any message; no sibling message or doc names an encoding it does not cover; 126,252 oracle inputs, 0
disagreements with the reader. **No `src/` defect and no false claim.**

| # | Finding | Class | Verdict |
|---|---|---|---|
| F1 | Reader mutant B (`signature[2] >= 0x7F`, a 127-byte SEQUENCE in `81 7F` form) survives | test gap | Fixed (`9ebfe8e`): 22-row theory and a 6,372-input sweep of non-minimal headers. |
| F2 | Reader mutant E (INTEGER length `> 0x80`, reads the `0x80` octet as 128) survives | test gap | Fixed (`9ebfe8e`). |
| F3 | The non-DER message names only "a different key"; malformed signatures reach it too | wording | Not applied: both messages say "may", so they are true; the review asked for exactly this restriction; enumerating every cause is the mechanism-sentence pattern L43 warns about. |
| F4 | Sample: "never the point", but `TryDecode` range-checks a P-521 x | wording | Fixed (`9ebfe8e`): "never whether the point is on the curve". |
| F5 | `ICryptoProvider`: "ignore format", while an undefined format throws | wording (nit) | Not applied: the `<exception>` doc states it. |
| F6 | The alias filter admits U+2028/2029/202E/FEFF/200B into store messages | pre-existing, NFR-3 compliant | Not in this diff; already a follow-up candidate from #139. |

Convergence (L43): the gate found no `src/` defect or false claim; the later commit changes tests and
one sample comment. No further round.

**Verification on `9ebfe8e`:** build `-warnaserror` 0 warnings / 0 errors; `dotnet test NetCrypto.sln -c Release
--no-build --filter "Category!=BbsAbsent"`: NetCrypto.Tests 3,604 passed (3,559 + 45: 20 message rows, 2
oracle rows, 23 header rows), ExternalStore.Tests 49 passed; all eleven samples exit 0 with no `FAILED`
(Keys 39 `[ok]`); `ApiCoverageCheck` "API coverage OK"; `DerSignatureCanonicality`,
`KeyInstanceSignerTests` and `CapableKeyStoreBoundaryTests` under sv-SE: 482 passed ("Total time:
10,0927 Seconds"). Logs: `scratchpad/83-final4/`.

Lesson L62 records the pattern behind R1 and R3.

## Follow-up candidates (not filed)

- `ICryptoProvider.DeriveSharedSecret` docs are stale: the `keyType` list says "P-521 added in issue #61"
  and the returns line omits P-521's 66-byte output.
- `IKeyGenerator.FromPublicKey(Ed25519, …)` checks length only, so it accepts the non-canonical
  encodings `y ≥ p` of the 19 lowest `y` values (the identity among them); `Verify` refuses the forged
  signatures tried, and no real key has a second encoding. Different contract (OKP import).
- `MultibasePublicKey` on a caller-built `KeyPair`/`PublicKeyReference`/`StoredKeyInfo` holding a 1 MiB
  key did not finish in 10 minutes: NetCid's base58 encoder is quadratic. Same on base.
- `DefaultCryptoProvider.Sign` on NIST curves costs 60–160 ms per call on this macOS machine.

## Review

All results macOS arm64, .NET SDK 10.0.404, Release, native `libzkryptium_ffi.dylib` built in this
worktree with `cargo build --release --locked`.

**Baseline on `1a27a85`:** build 0 warnings / 0 errors; NetCrypto.Tests 3,281, ExternalStore.Tests 49.

**On `90ad9a4`** (the same tree as the merge `db6099d`): build 0 / 0; NetCrypto.Tests 3,502,
ExternalStore.Tests 49; eleven samples exit 0; `ApiCoverageCheck` OK; 515 #83 tests under sv-SE.

**Final, on `605c10d`** (clean tree apart from this plan file; `605c10d` contains `origin/main` at
`5d004c0`):
- `dotnet build NetCrypto.sln -c Release -warnaserror`: 0 warnings, 0 errors.
- `dotnet test NetCrypto.sln -c Release --no-build --filter "Category!=BbsAbsent"`: NetCrypto.Tests 3,559
  passed (3,281 + 278 for #83), ExternalStore.Tests 49 passed.
- All eleven samples exit 0, with no `FAILED` line: Jwk 15 `[ok]`, Keys 37, Hashing 14, Bbs 28,
  DependencyInjection 16; Signing, Signers, EvmSigning, KeyAgreement, CapableKeyStore and Encryption
  print no `[ok]` lines.
- `dotnet run --project tools/ApiCoverageCheck -c Release --no-build -- samples`: "API coverage OK".
- The #83 classes (`DerSignatureCanonicality`, `MultikeyRoundTrip`, `Secp256k1PublicKeyGate`,
  `Sec1PrefixChanging`, `DefaultCryptoProviderTests`, `NetCrypto.Tests.Jwk`, `ReviewRegression`) with
  `--environment LANG=sv_SE.UTF-8 --environment LC_ALL=sv_SE.UTF-8`: 572 passed; a normal-verbosity
  run printed "Total time: 1,0177 Seconds", so the locale reached the run.
- Logs: `scratchpad/83-final2/`.

Not run locally: the Linux and Windows legs and the no-native leg; CI covers them. The DER tests have no
OS-conditional code, so CI's three legs are the evidence that the answer is the same everywhere.
