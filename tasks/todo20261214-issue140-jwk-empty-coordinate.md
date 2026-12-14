# Issue #140 — `ExtractPublicKey` reports an empty EC coordinate as `CryptographicException`

Branch `fix/jwk-empty-ec-coordinate-issue-140`, worktree `/private/tmp/netcrypto-2.0.0-issue-140`,
stacked on PR #143 (issue #78, `fix/keytype-exhaustive-dispatch-issue-78`) at `9b6dc2f`. Third of five
stacked issues in the milestone 2.0.0 round-2 plan, which lives only in the main checkout and is not
committed on any branch. The owner approved that plan on 2026-12-13, so this issue has no separate plan
gate. The PR targets `fix/keytype-exhaustive-dispatch-issue-78`.

## Contract

- `JwkConverter.ExtractPublicKey`, EC branch: after `crv` selects the curve, `x` is decoded and
  **width-checked**, then `y` is decoded and width-checked, all **before**
  `EcPointValidator.EnsureOnCurve`. A decoded coordinate of length 0, or longer than the curve's
  coordinate width (32 bytes for P-256 and secp256k1, 48 for P-384, 66 for P-521), throws
  `ArgumentException` with `ParamName == "jwk"`. It is a malformed encoding, not the integer zero,
  and never reaches the on-curve check.
- `CryptographicException` stays the invalid-curve defense (RFC 7518 §6.2.2) for coordinates that
  pass the width check: out of range, off the curve, or the identity.
- **Decision: short, non-empty coordinate** (for example a one-byte `y`). RFC 7518 §6.2.1.2–3 says
  the octet string "MUST be the full size of a coordinate for the curve". Issue #83, later in this
  stack, requires exactly that width, so any wrong-width coordinate, short or long, becomes
  `ArgumentException(jwk)`. This PR does not implement exact width. Until #83 lands a short
  non-empty coordinate is read as a big-endian value with its leading zero bytes trimmed: accepted
  when that value is a point on the curve (`x` is padded back to full width), otherwise refused by
  the on-curve check with `CryptographicException`. The guard's condition is
  `length == 0 || length > width`; #83 widens it to `length != width` and changes nothing else.
- Precedence (see S2): `JwkConverter.cs` checks the width of `x` before it decodes `y`. So with an
  empty `x` and a missing `y`, the base reported the missing `y` and this revision reports the empty
  `x`; the same holds when `x` is too long or `y` is not valid base64url. Both revisions throw
  `ArgumentException` naming `jwk`; only the diagnostic changes.

## Findings at the base (`9b6dc2f`), before the fix

- The issue's table reproduces (empty `x`, empty `y`, both empty → `CryptographicException`).
- **An empty `x` is not always refused.** P-256, P-384 and P-521 each have a point with x = 0:
  their `b` is a quadratic residue mod p (checked with Euler's criterion; p ≡ 3 mod 4, so
  √b = b^((p+1)/4)). A JWK with `x: ""` and `y` = √b (full width) therefore passes `EnsureOnCurve` by
  value and was **accepted**, returning `0x02/0x03 ‖ 0…0`. The issue's "refused either way" holds only
  for the `y` it used. secp256k1 has no point with x = 0 (7 is a non-residue), and no curve here has
  a point with y = 0 (prime order, so no 2-torsion), so an empty `y` was always refused.
- **Over-long coordinates (same contract, L42).** The base checks `x.Length > width` only *after*
  `EnsureOnCurve`, and never checks `y`'s length. So an `x` one byte too long with a non-zero
  leading byte got `CryptographicException` ("out of range"); a zero-extended `x` got
  `ArgumentException(jwk)`; a `y` one byte too long got `CryptographicException` with a non-zero
  leading byte and was **accepted** zero-extended (#83(b)). The single guard gives all four
  `ArgumentException(jwk)`. This closes the long half of #83(b) here; #83 keeps short coordinates
  ((a), exact width).

## Sibling EC JWK entry points (L42)

Recorded from source at `9b6dc2f`. Every row was then run on base and head by the round-1 sweep
(1,000 sibling calls; the sibling logs differ only in timing lines).

| Entry point | Decodes EC `x`/`y`? | Empty coordinate reachable? | Result |
|---|---|---|---|
| `ExtractPublicKey`, EC branch | yes (base64url) | yes | this fix |
| `ExtractPublicKey`, OKP branch | `x` only | yes | already `ArgumentException(jwk)` on all four OKP curves (#59, #54) |
| `ToPublicJwk(KeyType, byte[])` / `(KeyPair)` / `ToPrivateJwk` / `KeyPair.ToPublicJwk()`/`ToPrivateJwk()` → `CreateEcJwk` uncompressed branch (`EnsureOnCurve`, line 278) | slices of a SEC1 key whose total length is checked first | no: each slice is exactly the coordinate width | no change |
| `KeyTypeExtensions.NormalizeToCompressed` → `EnsureValidUncompressedNistPoint` (`EnsureOnCurve`, line 252) | fixed-width slices | no | no change |
| Private-JWK import | — | — | does not exist: no `src/` code reads `jwk.D` |
| `EcPointValidator.EnsureOnCurve` (public) | takes raw big-endian spans | yes | different contract: a value validator documented as "Zero-pads accepted" with `CryptographicException` for out-of-range/identity/off-curve; an empty span is the integer 0. Not changed; reported as a follow-up candidate for the owner. |

## Steps

- [x] Read AGENTS.md, lessons L1–L59, the three skills, PRD FR-8/NFR-3/NFR-6, issue #140 (and #83,
      #139 for scope), the #138 and #78 plans and the milestone 2.0.0 round-2 plan.
- [x] Built the native library in this worktree (`cargo build --release --locked`).
- [x] Baseline on `9b6dc2f`: Release `-warnaserror` 0 warnings / 0 errors; NetCrypto.Tests 3194 passed,
      NetCrypto.ExternalStore.Tests 49 passed (`Category!=BbsAbsent`, native library present).
- [x] Implement (subagent): the guard in `ExtractPublicKey`; XML doc (remarks, `ArgumentException`
      and `CryptographicException` entries). `de566d0`.
- [x] Tests (subagent), all through `ExtractPublicKey` (`JwkConverterTests`, section "EC coordinate width
      (issue #140)"), deterministic keys from fixed scalars:
  - `ExtractPublicKey_EcEmptyCoordinate_NamesJwk`: empty `x`, empty `y`, both × four curves (12). The
    other coordinate is the real key's, and the untampered JWK round-trips first as a control. Asserts
    `ThrowExactly<ArgumentException>`, `ParamName == "jwk"`, no inner exception, the member named, and no
    "not on the stated curve" / "identity" / "infinity" / "out of range" in the message.
  - `ExtractPublicKey_EmptyXWhoseZeroValueIsOnTheCurve_NamesJwk`: P-256/P-384/P-521 (3). `y` = √b from
    the published p and b; control: the full-width zero `x` is accepted. Only the width guard can refuse
    the empty `x` (L54).
  - `ExtractPublicKey_EcCoordinateOneByteTooLong_NamesJwk`: `x`/`y` × lead `0x00`/`0x01` × four curves (16).
  - `ExtractPublicKey_EcShortNonEmptyCoordinate_ReachesTheOnCurveCheck`: four curves (4); pins today's
    short-coordinate contract, which #83 inverts.
  - From the gates: `ExtractPublicKey_EcMissingCoordinate_NamesJwk` (8) and the "missing" message on the
    OKP missing-coordinate test (`92f2777`); `ExtractPublicKey_ReadsEachCoordinateOnce` IL tripwire (`8b47d48`).
- [x] Revert proofs (below).
- [x] Docs: FR-8 criteria; `ExtractPublicKey` XML doc; CHANGELOG `[Unreleased]` → `### Fixed` `(#140)`;
      Jwk sample section 6 shows the two refusals (`2dd9c10`). README has no sentence on JWK EC
      coordinate handling; unchanged.
- [x] Build Release `-warnaserror`; full native-enabled suite; seven samples; `ApiCoverageCheck`; JWK
      tests under sv-SE.
- [x] Gate: `adversarial-pass` (fresh blocking agents: round 1 plus a completion run for the two
      attacks round 1 did not reach).
- [x] Gate: `input-validation-sweep` (fresh blocking agent).
- [x] Commit, push, open the PR against `fix/keytype-exhaustive-dispatch-issue-78` (no closing
      keywords), confirm `closingIssuesReferences` is empty: PR #144, opened at head `e9ea00c`, base
      `fix/keytype-exhaustive-dispatch-issue-78` @ `9b6dc2f`; `gh pr view 144 --json closingIssuesReferences`
      → `[]`.

## Revert proofs

Each run in a private copy of the worktree (`scratchpad/140-impl/`, `140-okpproof/`, `140-readonce/`),
the file restored and checked with `cmp` afterwards. Filter `JwkConverterTests` unless stated.

| Mutation of `src/NetCrypto/JwkConverter.cs` | New rows that fail | First failure line |
|---|---|---|
| M1 the base file (`9b6dc2f`) | 27 of 73: all 12 empty, all 3 x = 0, and the over-long rows x/`0x01`, y/`0x00`, y/`0x01` on four curves. Over-long x/`0x00` (the base already refused it after the curve check) and the short-`y` pins pass. | "Expected type to be System.ArgumentException, but found System.Security.Cryptography.CryptographicException." / "Expected System.ArgumentException, but no exception was thrown." |
| M2 width checks after `EnsureOnCurve` | 20: the 12 empty rows and the `0x01` over-long rows | "...but found ...CryptographicException." |
| M3 guard on `x` only | 12: y-empty and both y over-long rows | "no exception was thrown" / "found CryptographicException" |
| M4 `Length == 0` only | 16: every over-long row. Without the upper bound a zero-extended `x` one byte long returns a 33-byte key with prefix `0x00` (the padding copy overwrites the prefix); two bytes too long gives `ArgumentOutOfRangeException`. | "no exception was thrown" / "found CryptographicException" |
| M5 `Length > coordLen` only | 15: the 12 empty and 3 x = 0 rows | as M1 |
| M6 exact width `!= coordLen` (#83's change) | the 4 short-`y` pins and `ReviewRegressionTests.ExtractPublicKey_LeftTrimmedEcCoordinate_PadsBackToFullWidth` | "Expected type to be ...CryptographicException, but found System.ArgumentException." |
| null check removed from `DecodeBase64UrlCoordinate` | all 8 EC missing rows and both OKP missing rows, at the message assertion | "Expected exception message to match the equivalent of \"*missing the required 'y' coordinate*\", but \"JWK 'y' coordinate is 0 bytes; a P-256 coordinate is 32 bytes. (Parameter 'jwk')\" does not." |
| extra `jwk.X` read in the EC branch; extra `jwk.Y` read; extra `jwk.X` read in a new helper | `ExtractPublicKey_ReadsEachCoordinateOnce` each time | "... to be equal to {\"get_X\", \"get_X\", \"get_Y\"} ... but {\"get_X\", \"get_X\", \"get_X\", \"get_Y\"} contains 1 item(s) too many." / "... to be empty ... but found at least one item {\"JwkConverter.RequireNonEmptyX.get_X\"}." |

The completion pass ran 34 further mutants (table in its report, `scratchpad/140-adv1b/logs/mutant-table.txt`):
32 killed. m03b (both width checks after both decodes) only changes which `ArgumentException(jwk)` message
wins when `x` is bad and `y` is missing; no sentence promises that order. m02a (string-length check) was
equivalent single-threaded and is killed by the tripwire added in `8b47d48`.

## Gate round 1 (on `2dd9c10`; completion on `92f2777`)

Adversarial pass (`scratchpad/140-adv1/`): base-vs-head differential of 14,363 JWKs over four curves,
every coordinate length 0..width+2 and on-curve constructions (x = 0, small x), encoding variants and a
480-row `kty`×`crv` seam set. 6,086 outcomes changed; none had both coordinates 1..width bytes, and the
head accepts nothing the base refused. No forbidden type, no `ParamName` other than `jwk`, and every
remaining `CryptographicException` (4,414) had both coordinates within the width. Non-canonical
base64url spellings are refused. It ran past its time box and did not reach attacks 6 and 7, so a
completion run (`scratchpad/140-adv1b/`) did: the mutant table above, and 12.8 million calls under three
writer threads rewriting `X`, `Y` and `Crv` with 0 bad outcomes on head.

Input-validation sweep (`scratchpad/140-sweep1/`): 1,389 `ExtractPublicKey` calls and 1,000 sibling calls
on each revision, the three families, every documented fault reached through the public method (only
`TypeInitializationException` not reached, as it needs blst unloadable), no dead guard, work before a
refusal no worse than base (NetCid refuses anything over 4,096 characters before either revision's checks;
at the 3,071-byte ceiling head refuses after the decode where base also ran the curve arithmetic).

| # | Finding | Class | Verdict |
|---|---|---|---|
| A1 | The width check on the base64url string length, rereading `jwk.X`/`jwk.Y`, survives the suite; equivalent single-threaded, but under a concurrent writer it returned off-curve keys and leaked `NullReferenceException`. Head reads each once. | test gap | Accept (`8b47d48`): IL tripwire (`JsonWebKey` properties are not virtual) and a comment at the decode for #83. |
| A2 | m03b, checks after both decodes: only the message wins differently. | equivalent | Not taken. |
| S1 | FR-8: `CryptographicException` "stays the answer for well-formed coordinates" — a one-byte coordinate is not RFC-width yet still gets it. | wording | Accept (`92f2777`): "coordinates that pass this length check". |
| S2 | `x: ""` with `y` missing or malformed now reports the empty `x` (the base reported `y`). | behaviour note | Recorded; same type and `ParamName`, no sentence promises the order; the test comments say `x` is checked first. |
| S7 | No EC test for a missing `x`/`y`; the OKP one checked only type and parameter, so a removed null check stayed green. | test gap | Accept (`92f2777`). |
| S4 | `EcPointValidator.EnsureOnCurve` reads an empty span as 0 and accepts (empty, √b) and zero-padded spans. | pre-existing, different contract | Not changed: documented value validator ("Zero-pads accepted"). Follow-up candidate: its doc could say an empty span is the integer 0. |
| S5 | Over 4,096 characters, NetCid refuses valid base64url and the message says "not valid base64url". | pre-existing | Follow-up candidate (message accuracy only; still `ArgumentException(jwk)`). |
| S6 | `ToPublicJwk(KeyType, byte[])` doc lists only "an uncompressed point not on the curve" for `CryptographicException`; identity and x = p also get it. | pre-existing wording, different method | Follow-up candidate. |
| S3 | Short non-empty coordinate still accepted when on the curve. | out of scope | #83 (decision above). |

Convergence (L43): round 1 found no `src` defect and no false claim. S1 was wording and A1/S7 were test
gaps, applied directly; the only `src` edit since is a comment. No second round.

## Review

All results macOS arm64, .NET SDK 10.0.404, Release, native `libzkryptium_ffi.dylib` built in this worktree.

**Baseline on `9b6dc2f`:** build 0 warnings / 0 errors; NetCrypto.Tests 3194 passed, ExternalStore.Tests 49.

**On `2dd9c10`** (before the gates): build 0 / 0; NetCrypto.Tests 3229 passed, ExternalStore.Tests 49;
samples Jwk (14 `[ok]`), Keys (35 `[ok]`), Signing, Signers, EvmSigning, KeyAgreement, CapableKeyStore exit
0; `ApiCoverageCheck` OK.

**Final, on `8b47d48`** (the code head; the plan commit after it changes only this file): build
`dotnet build NetCrypto.sln -c Release -warnaserror` 0 warnings / 0 errors;
`dotnet test NetCrypto.sln -c Release --no-build --filter "Category!=BbsAbsent"`: NetCrypto.Tests 3238
passed (3194 + 44 new: 43 rows and the tripwire), ExternalStore.Tests 49 passed, in 53 s.
`JwkConverterTests` under `--environment LANG=sv_SE.UTF-8 --environment LC_ALL=sv_SE.UTF-8`: 82 passed
(an earlier run printed "Total time: 3,9575 Seconds", so the locale reached the test host). Samples Jwk
(14 `[ok]`), Keys (35 `[ok]`), Signing, Signers, EvmSigning, KeyAgreement, CapableKeyStore exit 0.
`dotnet run --project tools/ApiCoverageCheck -c Release --no-build -- samples`: "API coverage OK".

**After forward-merging #143 at `9e79f29` (merge `d0c5f4c`; #143 added a test-only sv-SE fix and its plan):** build 0 warnings / 0 errors; NetCrypto.Tests 3238 passed, ExternalStore.Tests 49 passed; `JwkConverterTests` and `KeyTypeDispatchTests` under sv-SE 167 passed ("Total time: 4,7588 Seconds"); Jwk sample 14 `[ok]`, exit 0.

**After forward-merging `main` at `8959450` (#143's merge; merge `a0b4658`, no content change; the PR now targets `main`):** build 0 warnings / 0 errors; NetCrypto.Tests 3238 passed, ExternalStore.Tests 49 passed.

Suite duration follows machine load, not this change: 42 s idle on the base, 6.5 min and 17 min on head
while gate agents were building and running in parallel. A TRX profile shows the JWK tests take about 2 s
in total, and the slowest tests are the existing thread-safety and concurrency ones.

Not run locally: the no-native leg and Windows/Linux; CI covers them.
