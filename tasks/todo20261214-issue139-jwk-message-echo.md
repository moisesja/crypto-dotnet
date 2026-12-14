# Issue #139 — `ExtractPublicKey` echoes caller-supplied `kty` and `crv` into exception messages

Branch `fix/jwk-message-echo-issue-139`, worktree `/private/tmp/netcrypto-2.0.0-issue-139`, stacked on
PR #144 (issue #140, `fix/jwk-empty-ec-coordinate-issue-140`) at `7ddb6fb`, which is stacked on PR #143
(issue #78). Fourth of five stacked issues in the milestone 2.0.0 round-2 plan, which lives only in the
main checkout and is not committed on any branch. The owner approved that plan on 2026-12-13, so this
issue has no separate plan gate. The PR targets `fix/jwk-empty-ec-coordinate-issue-140`.

## Contract

- **D2 (owner decision, fixed).** `JwkConverter.ExtractPublicKey` does not echo the JWK's `kty` or
  `crv` in the three "unsupported" messages. Each names the supported values instead:
  - unsupported OKP curve: `Unsupported OKP curve; expected one of Ed25519, X25519, BLS12381G1, BLS12381G2.`
  - unsupported EC curve: `Unsupported EC curve; expected one of P-256, P-384, P-521, secp256k1.`
  - unsupported key type: `Unsupported JWK key type; expected one of OKP, EC.`

  No truncate-and-escape sanitizer. `ParamName` stays `jwk` (#113). Exception type stays
  `ArgumentException`.
- **General rule, stated in NFR-3:** an exception message never echoes untrusted caller text taken
  from a parsed document. A message may carry fixed text, names the method has matched the input
  against, lengths, counts and enum values.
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
- [ ] Build Release `-warnaserror`; full native-enabled suite; Jwk and Keys samples (and the other
      samples); `ApiCoverageCheck`; new tests under sv-SE.
- [ ] Gate: `adversarial-pass` (fresh blocking agent).
- [ ] Gate: `input-validation-sweep` (fresh blocking agent).
- [ ] Commit, push, open the PR against `fix/jwk-empty-ec-coordinate-issue-140` (no closing keywords);
      confirm `closingIssuesReferences` is empty.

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

## Gates

(Filled in as run.)

## Review

(Filled in at the end.)
