# Issue #139 — `ExtractPublicKey` echoes caller-supplied `kty` and `crv` into exception messages

Branch `fix/jwk-message-echo-issue-139`, worktree `/private/tmp/netcrypto-2.0.0-issue-139`. Started
stacked on PR #144 (issue #140, `fix/jwk-empty-ec-coordinate-issue-140`) at `7ddb6fb`, which was stacked
on PR #143 (issue #78). Forward-merged #144's later heads `f8fa89f` (`54a992c`) and `3012449`
(`4691541`); after #143 merged at `8959450` and #144 merged at `ba6809b`, merged `origin/main` at `ba6809b`
(`6ce0b10`). Fourth of five stacked issues in the milestone 2.0.0 round-2 plan, which lives only in the
main checkout and is not committed on any branch. The owner approved that plan on 2026-12-13, so this
issue has no separate plan gate. The PR targets `main`.

## Contract

- **D2 (owner decision, fixed).** `JwkConverter.ExtractPublicKey` does not echo the JWK's `kty` or
  `crv` in the three "unsupported" messages. Each names the supported values instead:
  - unsupported OKP curve: `Unsupported OKP curve; expected one of Ed25519, X25519, BLS12381G1, BLS12381G2.`
  - unsupported EC curve: `Unsupported EC curve; expected one of P-256, P-384, P-521, secp256k1.`
  - unsupported key type: `Unsupported JWK key type; expected one of OKP, EC.`

  No truncate-and-escape sanitizer. `ParamName` stays `jwk` (#113). Exception type stays
  `ArgumentException`.
- **General rule, stated in NFR-3:** a message NetCrypto builds never repeats caller-supplied text the
  method has not matched against a supported name or validated. A message may carry fixed text, a name
  the input matched, lengths, counts, and enum or codec values. Key-store identifiers appear in messages
  only after validation (≤ 512 characters, an alias in `CapableInMemoryKeyStore` ≤ 512 UTF-8 bytes, no
  control characters, no unpaired surrogates). Exceptions from caller-supplied code keep their own
  messages.
- **HKDF (sibling found by the sweep, L42).** `Hkdf.Extract`/`Expand`/`DeriveKey` refuse an unsupported
  `HashAlgorithmName` with `Unsupported hash algorithm; expected one of SHA256, SHA384, SHA512.` — the
  `Name` values the method matches, since `HashAlgorithmName` compares `Name` ordinally and a caller's
  `"SHA-256"` is refused.
- **Sibling sites in the same method (L42).** The BLS point message and the EC coordinate-width
  message interpolate `jwk.Crv` after it matched a supported name. On the base they read
  `jwk.Crv` again, so a writer that rewrites the JWK during the call could put any text there.
  `ExtractPublicKey` reads `kty` and `crv` once each, and those later messages use the matched
  value. (#140 established the read-once rule for `x` and `y`.)
- Message bound used by the tests: **256 characters**, `(Parameter 'jwk')` suffix included. The
  longest of the three fixed messages is under 120 characters; the issue's inputs are 1 MiB.

## Findings at the base (`7ddb6fb`), before the fix

- `JwkConverter.cs:154` `$"Unsupported OKP curve: {jwk.Crv}"`, `:179` `$"Unsupported EC curve: {jwk.Crv}"`,
  `:209` `$"Unsupported JWK key type: {jwk.Kty}"`. (The issue's lines 144/165/192 at `379dba1` moved with
  #59, #54 and #140.)
- `:161` (BLS `x` invalid) and `:187`/`:189` (EC width, via `RequireEcCoordinateWidth`) interpolate
  `jwk.Crv` by re-reading the property after the switch matched. Single-threaded the value equals a
  supported literal, so the issue's "bounded" holds; with a concurrent writer it does not.
- Existing tests (`JwkConverterTests.ExtractPublicKey_Unsupported*`, `UnsupportedInputParameterNameTests.
  ExtractPublicKey_UnsupportedKtyOrCrv_NamesJwk`) check type and `ParamName` only, never the message.
  The Jwk sample does not show these three messages.

## Sweep: other public methods that parse a caller's string (issue "Done when" item 3)

Run at `7ddb6fb` by a research subagent: every public entry point that parses caller text or a caller
document's string fields was enumerated from `PublicAPI.Shipped.txt`/`PublicAPI.Unshipped.txt` (entries
marked `*REMOVED*` skipped) and a grep of every interpolated `throw` in `src/NetCrypto`, then driven by a
probe program (163 calls, Release, osx-arm64, BBS library loaded) with a 1 MiB value and with
CR/LF/NUL/ESC/NEL plus a marker. For each exception the probe checked `Message`, every `InnerException`,
`ToString()` and every public string property and `Data` entry. Probe source and output:
`scratchpad/139-sweep-research/probe/Program.cs`, `scratchpad/139-sweep-research/probe-output.txt`.
I re-read each cited site.

| Public entry point | Caller text parsed | Message sites (at `7ddb6fb`) | Probe result | Verdict |
| --- | --- | --- | --- | --- |
| `JwkConverter.ExtractPublicKey`, unsupported `kty`/`crv` | `Kty`, `Crv` | `JwkConverter.cs:154`, `:179`, `:209` | 1 MiB `kty` → 1,048,632-char message; CR, LF, NUL, ESC and marker present | **the issue** — fixed (`408fd44`) |
| same, `crv` re-read after the match | `Crv` | `:161` (BLS), `:187`/`:189` → `:227` (EC width) | writer thread flipping `Crv` for 3 s: 120,322 of 990,914 BLS messages and 123,280 of 1,008,066 width messages carried the payload | **sibling, same contract (L42)** — fixed (`408fd44`): read once |
| same, malformed `x`/`y` | `X`, `Y` | `:245`; inner NetCid `CidFormatException` | outer 60 chars fixed; inner `Input is not a valid supported multibase string.` (48 chars) — NetCid 1.6.0 does not echo the input, nor does `ToString()` | compliant |
| same, missing coordinate / width / BLS problem / on-curve | — | `:238`; `:227` (ints); `:161` + `BlsPublicKeyValidator` (ints or fixed text); `EcPointValidator` (fixed) | max 113 chars, fixed text and ints | compliant (bounded derived values) |
| same, other JWK members | `d`, `kid`, `alg`, `use`, `k`, `n`, `e`, `x5*`, `key_ops`, `AdditionalData` | none: only `Kty`, `Crv`, `X`, `Y` are read | never in any message | compliant |
| `Base64Url.Decode(ReadOnlySpan<char>)` | the text | `Base64Url.cs:44`; BCL decoder | max 167 chars; no control character; no marker; no inner exception | compliant |
| `Hkdf.Extract` / `Expand` / `DeriveKey` | `HashAlgorithmName.Name` | `Hkdf.cs:107` | 1 MiB name → 1,048,684-char message; CR, LF, NUL, ESC present | **sibling, same contract (L42)** — fixed (`edd47a6`) |
| `KeyTypeExtensions.FromMulticodec(ulong)` | a number | `KeyTypeExtensions.cs:52` | max 58 chars (`0x{codec:X}`, invariant hex) | compliant (bounded derived value) |
| Multibase / multicodec / multikey text | — | NetCrypto's only `Multibase.Decode` is the JWK coordinate decoder; `MultibasePublicKey` is output only | no public method takes one back | not applicable |
| `KeyInstanceId`, `KeyOperationId`, `KeyStoreAlgorithmId`, `KeyStoreNamespaceId`, `KeyStoreCapabilitySet.Revision` (constructor, `init`, System.Text.Json) | `Value` / `Revision` | `KeyStoreIdentifiers.cs:192`–`:254` | max 100 chars, fixed text plus ints; 513 chars refused, control characters and lone surrogates refused | compliant |
| `CapableInMemoryKeyStore` request methods, `GetInfoAsync(alias)`, `GetInfoAsync(alias, id)`, `CreateSignerAsync(alias, id, alg)`, mutations | alias, ids | validation: `KeyStoreIdentifiers.cs`; echoes of validated ids: `CapableInMemoryKeyStore.cs:290`, `:371`, `:1437`, `:1445`, `:1452`, `:1474`; stored alias: `:1465` and integrity paths | validation failures fixed text (max 92 chars); echoes only after `RequireAlias`/`Validate` (alias ≤ 512 UTF-8 bytes, ids ≤ 512 chars, no control characters); max 626 chars seen | compliant (validated identifiers; NFR-3 now says so) |
| `KeyInstanceSigner` constructor / `SignAsync`; `KeyStoreCapability`/`KeyStoreCapabilitySet` | capability algorithm id | `KeyInstanceSigner.cs:213`; `KeyStoreCapabilities.cs:369-370` | echoes a validated `KeyStoreAlgorithmId` | compliant (validated identifier) |
| `KeyStoreException(error, message)`, `BbsUnavailableException(message)` | the caller's own message | — | repeated verbatim by design | out of scope: NetCrypto never builds one from caller text |
| System.Text.Json construction of requests, identifiers, `StoredKeyInfo` | JSON fields | the same validators | NetCrypto's `ArgumentException` not wrapped; messages clean | compliant |
| Messages with lengths, counts, indices, enum or codec values | derived values | every interpolated `throw` in `src/NetCrypto` | all `int`, `ulong` or enum | compliant (bounded) |

Observations recorded as follow-up candidates (outside this issue's contract, not filed):
- U+2028, U+2029 and U+202E (bidi override) are not control characters, so `KeyStoreIdentifier` accepts
  them and store messages repeat them (for example `Key alias '…' not found.`).
- Under sv-SE, a negative number in a message is formatted with U+2212 (`Unsupported key type: −1`), at
  `KeyStoreCapabilities.cs:184/189/194`, `KeyStoreRequests.cs:47/247`, `KeyStoreException.cs:111`,
  `CapableInMemoryKeyStore.cs:820`, `DefaultBbsCryptoProvider.cs:212/282` and every
  `Unsupported key type: {keyType}` site. Cosmetic; no caller text.
- `StoredKeyInfo.Alias` has no validation; the record's generated `ToString()` prints it. No NetCrypto
  exception message repeats it.
- `KeyInstanceSigner` checks `info.Alias` with no length bound (`RequireAlias(…, int.MaxValue, …)`); an
  over-long alias is then refused by the store and reported as `KeyStoreException(Unavailable)`, a caller
  fault classified as unavailability.
- Exceptions from injected stores, generators or providers are passed on or wrapped as `InnerException`
  with their own messages (caller-supplied code; NFR-3 now says so).
- IdentityModel's `JsonWebKey(string json)` constructor hides the JSON in its outer IDX10805 message but
  its inner `JsonException` repeats the raw JSON. That is IdentityModel's code; NetCrypto never parses JWK
  JSON.

## Steps

- [x] Read AGENTS.md, lessons L1–L59, the three skills, PRD FR-8/FR-16b/NFR-3/NFR-6, issue #139, the
      #138, #78 and #140 plans and the milestone 2.0.0 round-2 plan.
- [x] Built the native library in this worktree (`cargo build --release --locked`).
- [x] Baseline on `7ddb6fb`: Release `-warnaserror` 0 warnings / 0 errors; NetCrypto.Tests 3238 passed,
      NetCrypto.ExternalStore.Tests 49 passed (`Category!=BbsAbsent`, native library present).
- [x] Sweep research (subagent, own scratch copy): enumerate and probe every public method that parses a
      caller's string or a caller-supplied document's string fields; record message echo, bound and
      control characters, including inner exceptions.
- [x] Implement (subagent): D2 messages at the three sites; read `kty`/`crv` once; XML doc.
- [x] Tests (subagent), one per site, through `ExtractPublicKey`:
  - 1 MiB value → message ≤ 256 characters and does not contain the value;
  - CR, LF, NUL, ESC in the value → absent from the message;
  - the issue's JSON-escaped variant, with a precondition that the parsed member really holds CR LF;
  - `ParamName == "jwk"` in each;
  - the names each message lists are exactly the values the method accepts (drift guard);
  - IL tripwire: `ExtractPublicKey` reads `Kty` and `Crv` once each, and no other `JwkConverter` member reads them.
  - Test strings built culture-invariantly.
- [x] Fix siblings the sweep finds under the same contract (L42): the `crv` re-read (`408fd44`) and
      `Hkdf`'s hash-name message (`edd47a6`, subagent, with tests and revert proofs).
- [x] Forward-merged `origin/fix/jwk-empty-ec-coordinate-issue-140` at `f8fa89f` (`54a992c`; test and plan
      files only, no conflicts).
- [x] Revert proofs (below).
- [x] Docs (`490941b`): NFR-3 rule; FR-8 #113 criterion; `ExtractPublicKey` XML doc; CHANGELOG `[Unreleased]`
      `### Security` (#139) and the #113 bullet's "message text unchanged" sentence; Jwk sample
      section 6 shows the unsupported-curve message.
- [x] Gate: `adversarial-pass`, two rounds (fresh blocking agents).
- [x] Gate: `input-validation-sweep`, two rounds (fresh blocking agents).
- [x] Applied the gates' wording and test-gap items (`a45d04a`, `24e93a1`, `c411d34`, `ad78cd3`), each new
      test with its own revert proof.
- [x] Merged `origin/main` at `ba6809b` (`6ce0b10`); docs-only correction of the #140 plan's empty-x /
      missing-y precedence note (`0d201a6`), as the orchestrator asked after #144's review.
- [x] Build Release `-warnaserror`; full native-enabled suite; all eleven samples; `ApiCoverageCheck`; new
      tests under sv-SE — on `ad78cd3` (Review).
- [x] Commit, push, open the PR against `main` (no closing keywords); confirm `closingIssuesReferences`
      is empty: PR #145, opened at head `66a447c`, base `main` @ `ba6809b`;
      `gh pr view 145 --json closingIssuesReferences` → `[]`.

## Revert proofs

Each run in a private copy of the worktree with the native library copied in, built `-warnaserror`
(0 warnings), the file restored and checked with `cmp` afterwards.

**`JwkConverter.cs`** (`scratchpad/139-impl/copy/`, driver `scratchpad/139-impl/tools/mutate.py`; filter: the
new `JwkConverterMessageTests`, `JwkConverterTests` and the #113 `ExtractPublicKey` theory, 106 tests):

| Mutation | Failing tests | First failure line |
| --- | --- | --- |
| R1: all three original `{jwk.Crv}`/`{jwk.Kty}` messages | all 13 new | 1 MiB rows: "Expected message.Length to be less than or equal to 256 … but found 1048617" (EC 1048616, kty 1048620). Control-character and JSON rows: "Expected message.Where(c => c is '\r' or '\n' or '\0' or '\u001b') to be empty … but found at least one item". Drift rows: "Expected start to be greater than or equal to 0" (no list). Tripwire: "… to be equal to {"get_Kty", "get_Crv"} … but {"get_Kty", "get_Crv", "get_Crv", "get_Crv", "get_Kty"} contains 3 item(s) too many." |
| R2a / R2b / R2c: one site reverted alone (OKP / EC / kty) | that site's 4 rows + the tripwire | as R1, that site's rows only |
| R1L: messages echo the new locals `{crv}`/`{kty}` | 12 (all but the tripwire) | as R1's message lines; shows the message tests catch an echo without the tripwire |
| R3a: BLS message re-reads `jwk.Crv` | tripwire only | "… but {"get_Kty", "get_Crv", "get_Crv"} contains 1 item(s) too many." |
| R3b: EC width call passes `jwk.Crv` | tripwire only (#140's coordinate tripwire passes) | as R3a |
| R4a: `X25519` removed from the OKP list | drift (OKP) only | "Expected listed to be a collection with 4 item(s) … but {"Ed25519", "BLS12381G1", "BLS12381G2"}" |
| R4b: `P-192` added to the EC list | drift (EC) only | "Expected listed to be a collection with 4 item(s) … but {"P-256", "P-384", "P-521", "secp256k1", "P-192"}" |
| R5: OKP echoes the value with control characters stripped, cut to 64 | the 4 OKP rows | "Did not expect message … to contain "ZZZZZZZZ"" / "… to contain "login ok"" / "… to contain "forged line"" |

**`Hkdf.cs`** (`scratchpad/139-hkdf/copy/`; filter `HkdfTests`, 22 tests):

| Mutation | Failing tests | First failure line |
| --- | --- | --- |
| M1: the original `$"Unsupported hash algorithm '{hashAlgorithm.Name}'. …"` | all 9 new | "Expected message.Length to be less than or equal to 256 … but found 1048672"; "Expected message.Where(c => c is '\r' or …) to be empty … but found at least one item {\r}"; drift: "Expected start to be greater than or equal to 0" |
| M2: echo the name with control characters stripped, cut to 64 | the 6 length/control rows (drift rows pass) | "Did not expect message … to contain "ZZZZZZZZ""; "… to contain "login ok"" |
| M3: message lists only `SHA-256, SHA-384` | the 3 drift rows | "Expected listed to be a collection with 3 item(s) … but {"SHA-256", "SHA-384"}" |

Every failure is at the intended assertion line, not at the setup checks (the unmodified JWK is
accepted; SHA-256 with the same arguments succeeds; `ThrowExactly`/`WithParameterName`).

**Tests added after gate round 1** (`a45d04a`; `scratchpad/139-r1fix/copy/`; filter the two classes, 35
tests):

| Mutation | Failing tests | First failure line |
| --- | --- | --- |
| V1: OKP refusal appends 7 printable characters of `crv` | the 3 OKP message rows | the new value-independence `Be(...)` line; the older assertions passed (7 `Z`s, no control characters, no marker) |
| V2: same for HKDF | 6 (1 MiB and control rows × 3) | the value-independence line |
| V3: unsupported-`kty` refusal gets an inner exception carrying the value | the 4 `kty` rows | `InnerException.Should().BeNull` in `Refusal` |
| V4: a second `crv` read through a new internal helper class in NetCrypto | the tripwire | "… `JwkCurveNames.Of.get_Crv` …" |
| V5: HKDF message back to `SHA-256, SHA-384, SHA-512` | the 3 drift rows | "Expected listed[0] to be "SHA256" … but "SHA-256"" |
| extra: HKDF refusal puts the name in `Data` | all 9 HKDF refusal rows | `Data.Count.Should().Be(0)` |

**Tests added after gate round 2** (`c411d34`; `scratchpad/139-r2fix/copy/`; the two classes plus
`JwkConverterTests`, 138 tests). The previous test files survive P1, P2 and P3 (117/117 pass):

| Mutation | Failing tests | First failure line |
| --- | --- | --- |
| P1: OKP/EC/`kty` echo a value of ≤ 10 characters of `[A-Za-z0-9-]` | 9 | value independence: "Expected message to be "Unsupported EC curve 'P-192'; …"" |
| P2: HKDF echoes a name of 4–10 alphanumeric characters | 15 | value independence: "Expected message to be "Unsupported hash algorithm 'SHA1'; …"" |
| P3: unsupported-EC-curve refusal appends `jwk.Kid` | 2 | "Expected message.Where(c => c is '\r' or …) to be empty" (the `kid` plant) |
| P4: coordinate refusal appends the coordinate | 6 | coordinate theory, value independence; without that line, length 1048637 > 256 and CR/LF |
| P4b: inner `FormatException(value)` | 6 | inner-chain checks: "FormatException message … found 1048576"; CR/LF/NUL/ESC |
| P5a / P5b: width refusal passes `"EC"` / BLS message uses `"BLS"` | 4 / 2 | ""…a EC coordinate is 48 bytes…" to contain "a P-384 coordinate"" / "…valid BLS public key…" |
| P6: `GetHashLength` accepts `"SHA-256"` | 3 | "Expected type to be System.ArgumentException, but found System.ArgumentOutOfRangeException" |

The JWK sample's check (two different unsupported curves get the same message) fails by construction for
any echo of the value; that is source-reviewed, not run as a mutant.

## Gates

Every gate agent was a fresh, blocking call with its own scratch directory and private archive copies of
the revisions it compared, given the code and the contract (NFR-3, FR-8, FR-4), not my conclusions.

**Round 1, on `f8d07f4`.** Adversarial pass (`scratchpad/139-adv1/`, about 15 min): 3,405 echo calls over
every JWK member and 46 HKDF names, checking `Message`, the inner chain, `ToString()`, `Data` and every
public string property — no hits; 31.5 million calls under 3 writer threads for 150 s — 0 echoes, 0
forbidden types, 0 inconsistent keys (the same probe found 382,596 echoes on base in 60 s); a 2,904-case
base/head differential — identical outcomes, only the four refusal messages differ; sv-SE and tr-TR
confirmed in the test host. Input-validation sweep (`scratchpad/139-ivs1/`, about 10 min): three families
on both methods, every documented fault reached except `TypeInitializationException` (needs blst
unloadable), the whole public surface against the new rule, work before rejection (1 MiB `kty`: 784 B and
3 µs on head against 2.1 MB on base).

| # | Finding | Class | Action |
| --- | --- | --- | --- |
| A1 | CHANGELOG said `ExtractPublicKey` "no longer repeats the JWK's `kty` or `crv`"; the width message still names the matched curve | false claim (doc) | `24e93a1`: "an unsupported `kty` or `crv`" |
| A2 | NFR-3 "a value the method does not support … is never repeated" read as universal; `FromMulticodec` and enum refusals print the number | wording | `24e93a1`: scoped to caller text |
| A3 | FR-4 and the HKDF message said `SHA-256`, but a caller's `"SHA-256"` is refused | wording, message text in `src` | `a45d04a`: message lists `SHA256, SHA384, SHA512`; FR-4 says compared by `Name` |
| A4 | sample section 6 said "two ways" then added a third | wording | `24e93a1` |
| A5 | code comment: a rewriting caller "cannot change what a later message says" — too broad | wording | `a45d04a` |
| A6 | drift tests' comments/`because` claimed accepted ⊆ listed, which they cannot check | test claim | `a45d04a`: narrowed |
| A7 | mutants echoing a short or sanitized prefix survived (M2/M3/M12/M13) | test gap | `a45d04a`: value independence |
| A8 | echo through `InnerException` or `Data` survived (M9/M10) | test gap | `a45d04a`: both asserted empty |
| A9 | a second `crv` read through a helper class outside `JwkConverter` survived the tripwire (M5b) | test gap | `a45d04a`: tripwire scans the whole assembly |
| A10 | accepting an unlisted alias (`secp256r1`, `"SHA-256"`) survives | test gap needing every string | claim narrowed (A6); listed survivor |
| A11 | sample check passed under an echo of a short raw prefix | test gap | `24e93a1`, then `ad78cd3` (same message for two curves) |
| S1 | NFR-3 cited FR-7b rule 12 for the whole identifier list | wording | `24e93a1` |
| S2 | `Hkdf.Expand`'s short-`prk` fault and `ExtractPublicKey`'s `TypeInitializationException` have no committed test | pre-existing test gaps, other contract | follow-up candidates |
| S3 | NetCid refuses valid base64url over 4,096 characters as "not valid base64url"; `"u" + value` costs 2 MB per 1 MiB coordinate before refusal | pre-existing | follow-up candidate (already raised by #140) |

**Round 2, on `0d201a6`** (run because of A1 and the `src` message change A3). Adversarial pass
(`scratchpad/139-adv2/`, about 18 min): every sentence the issue added checked for counterexamples; echo
channels and 4 million concurrent-writer calls — 0 leaks (positive control on base: 1.1 million); 3,245-case
differential identical apart from the four messages; mutants: prefix and sanitized echoes, inner/`Data`
echoes, second reads via another type, a local function, a lambda or an expression tree, list drift and
`ParamName` changes all killed. Input-validation sweep (`scratchpad/139-ivs2/`, about 7 min): 136 cases
identical in type and `ParamName` on base and head; every documented fault reached (except
`TypeInitializationException`); NFR-3 paragraph checked sentence by sentence against the public surface.
No `src` defect and no false claim in either agent's report.

| # | Finding | Class | Action |
| --- | --- | --- | --- |
| B1 | NFR-3 "unsupported caller text … never repeated" vs the store repeating a validated, unsupported algorithm id | wording | `ad78cd3`: names the values it covers; identifiers, an unsupported algorithm id included, may appear once validated |
| B2 | "store messages" too narrow: `KeyInstanceSigner` and `KeyStoreCapabilitySet` also print validated identifiers | wording | `ad78cd3` |
| B3 | test comment said `ToString()` prints `Data` | wording | `c411d34` |
| B4 | sample "two ways" / "third refusal" | wording | `ad78cd3` |
| B5 | tripwire name said "caller"; the helpers call the setters | wording | `c411d34`: `…OnlyNetCryptoReaderOfKtyAndCrv_OneReadEach` |
| B6 | `Hkdf` exception docs said "SHA-256" | wording | `ad78cd3`: name the `HashAlgorithmName` values, compared by `Name` |
| B7 | an echo only of values ≤ 10 characters survived (references were 11 and 3 characters long) | test gap | `c411d34`: references `Ed448`, `P-192`, `RSA`, `SHA1` |
| B8 | an echo of `x`, `y` or `kid`, or an inner exception carrying `x`, survived the whole suite | test gap | `c411d34`: `kid` plant; coordinate theory over the inner chain |
| B9 | the sample check passed under `Unsupported EC curve 'P-19'` | test gap | `ad78cd3` |
| B10 | no test that a later message names the matched curve; none that other spellings of SHA256 are refused | test gap | `c411d34` |
| B11 | survivors needing more machinery: a second `crv` read by reflection; `jwk.ToString()` in a message; echo through `HelpLink`/`Source` (not printed by `ToString()`) | listed survivors | not chased (L23) |

Convergence (L43): round 2 found no `src` defect and no false claim, so its wording and test-gap items
were applied directly and no third round was run. The only `src` changes after round 2 are XML docs in
`Hkdf.cs` and a test name in a `JwkConverter.cs` comment.

Not run: the blst-missing `TypeInitializationException` path; Windows and Linux (CI covers them).

## Review

All results macOS arm64, .NET SDK 10.0.404, Release, native `libzkryptium_ffi.dylib` built in this
worktree with `cargo build --release --locked`.

**Baseline on `7ddb6fb`:** build 0 warnings / 0 errors; NetCrypto.Tests 3238 passed, ExternalStore.Tests 49.

**Final, on `ad78cd3`** (after the merge of `origin/main` at `ba6809b`; clean tree):
- `dotnet build NetCrypto.sln -c Release -warnaserror`: 0 warnings, 0 errors.
- `dotnet test NetCrypto.sln -c Release --no-build --filter "Category!=BbsAbsent"`: NetCrypto.Tests 3281
  passed (3238 + 43: 25 in `JwkConverterMessageTests`, 18 in `HkdfTests`), ExternalStore.Tests 49 passed.
- `JwkConverterMessageTests` and `HkdfTests` with `--environment LANG=sv_SE.UTF-8 --environment
  LC_ALL=sv_SE.UTF-8`: 56 passed. Earlier probes in the test host showed the culture as sv-SE.
- All eleven samples exit 0: Jwk 15 `[ok]`, Keys 35, Hashing 14, Bbs 28, DependencyInjection 16; Signing,
  Signers, EvmSigning, KeyAgreement, CapableKeyStore and Encryption print no `[ok]` lines. No `[FAIL]`.
- `dotnet run --project tools/ApiCoverageCheck -c Release --no-build -- samples`: "API coverage OK".
- Logs: `scratchpad/139-final/`.

Not run locally: the no-native leg and Windows/Linux; CI covers them.

Follow-up candidates (not filed): U+2028/U+2029/U+202E pass `KeyStoreIdentifier` and appear in store
messages; negative numbers in messages use U+2212 under sv-SE; `StoredKeyInfo.Alias` is unvalidated (its
record `ToString()` prints it); `KeyInstanceSigner` checks `info.Alias` with no length bound and reports
the store's refusal as `Unavailable`; `Hkdf.Expand`'s short-`prk` `ArgumentException(prk)` and
`ExtractPublicKey`'s `TypeInitializationException` have no committed test; NetCid's 4,096-character cap
gives a misleading "not valid base64url" and costs 2 MB per 1 MiB coordinate before refusal.

## External review 1 (PR #145, review `PRR_kwDOS2cu2s8AAAABeZaDZA`, on `1a27a85`)

The reviewer found no blocking production issue: the three JWK refusals and the HKDF refusal list
supported names, keep type and parameter, and the later EC and BLS messages use the matched curve. CI
(Windows, macOS, Ubuntu, no-native, Rust audit) was green. Two non-blocking corrections, both reproduced
and accepted:

| # | Finding | Verdict | Fix |
| --- | --- | --- | --- |
| R1 | The coordinate theory compared only the outer message with the one for another malformed coordinate; a short printable piece of the coordinate in the inner message passed, yet the PR body said NetCid's fixed message was "pinned" | valid | `f1cc822`: the theory compares the two exception chains' `(type, Message)` sequences, count and order included, keeping the per-message bound, control-character and marker checks; NetCid's wording is not fixed by the test. PR body sentence corrected. |
| R2 | The `#113` changelog sentence said message text was unchanged apart from the parameter suffix, while its JWK bullet says #139 changed it | valid | `8b313bb`: the parent sentence excludes `ExtractPublicKey`'s three messages |

Reproduction and revert proof for R1 (`scratchpad/139-review1/`, private copy, `JwkConverterMessageTests`,
25 tests):

| Mutant of `DecodeBase64UrlCoordinate` | Previous test (`1a27a85`) | New test |
| --- | --- | --- |
| inner exception becomes `FormatException(ex.Message + " " + value[..5], ex)` | 25/25 pass (the finding) | the 6 coordinate rows fail at the chain comparison: "… differs at index 1" (`"… multibase string. *zz13"`) |
| inner exception dropped only for values over 1,024 characters | 25/25 pass | the 3 one-mebibyte rows fail: "… contains 1 item(s) less" |

Restored copy matches the worktree (`cmp`); the new test passes on the unmutated code.

Verification on `8b313bb`: `-warnaserror` build 0 warnings / 0 errors; NetCrypto.Tests 3281 passed,
ExternalStore.Tests 49; Jwk sample 15 `[ok]`; `ApiCoverageCheck` OK; `JwkConverterMessageTests` under sv-SE
25 passed. No `src/` change, so no new gate round (L43).
