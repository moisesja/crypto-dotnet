# Issue #129 · NIST public-key normalization

- [x] Branch before the first edit. Started on #130 at `7628ecb`. The FFI changes landed in `main` in merge `1e7a840` at head `12486d6`. #131 was retargeted to `main` and received that base in `b200369`.
- [x] Use the approved plan for the [2.0.0 milestone](https://github.com/moisesja/crypto-dotnet/milestone/12).
- [x] Apply FR-19 and NFR-3 to NIST compression. Check the entire affine point before compressing it. Validate and serialize the same snapshots of the input. Preserve by-reference pass-through of other encodings and confirm strict import rejects SEC1 infinity.
- [x] Trace the existing independent boundaries. Check raw public-key import, JWK import/export, NetCid byte decoding followed by public-key import, and transfer factories followed by store import. Record the failure contract of each path.
- [x] Add deterministic tests for NIST validation and identity rejection on all three curves, and run existing BCL and generated-key round trips. Use a harmless parameter-name mutation to check the assertion independently. Run the relevant NFR-3 suite and the full native-enabled managed suite.
- [x] Run the published NIST ACVP ECDSA KeyVer FIPS 186-5 samples for P-256, P-384 and P-521 through the corrected public normalizer.
- [x] Update the PRD, XML comments and CHANGELOG, and obtain independent defensive review.
- [x] Open [PR #131](https://github.com/moisesja/crypto-dotnet/pull/131).
- [ ] Record external review and successful checks for the final revision.

## Review

The production fix validates the same bounded snapshot it encodes or returns. The
independent Codex reviewer `defensive_review` checked the initial snapshot, argument types and
names, and independent import boundaries. The reviewer requested out-of-range Y coverage for
JWK import, which the revised tests include. The check-copy ordering is verified by source review.
The methods expose no deterministic synchronization point for a test that races input mutation.

The [owner's external review at `b200369`](https://github.com/moisesja/crypto-dotnet/pull/131#pullrequestreview-6300457125)
confirmed the production validation and requested separate tests for each failure mode, a consistent
pass-through policy, clearer API and security documentation, and additional verification.
The independent Codex reviewer `defensive_review` checked the revised source and tests and
found the pass-through, strict import, conformance and exception contracts consistent.

### Defensive input-validation sweep

| Entry point | Absent or wrong shape | Invalid point | Valid control |
| --- | --- | --- | --- |
| `NormalizeToCompressed` | Null names `publicKey`. Empty, unrecognized length/prefix and one-byte SEC1 infinity pass through by reference. | Separate cases for the affine equation, X range, Y range and zero coordinates name `publicKey` on all three curves. | Generated and BCL-exported points round-trip. Published base points match their compressed SEC1 bytes. |
| `ToUncompressed` | Existing tests pin null, length and prefix errors. SEC1 infinity names `publicKey` on all four EC curves. | Separate cases reach the same affine and coordinate checks for uncompressed NIST input. | Returns an independent validated copy. Published compressed base points decode to the published coordinates. |
| `FromPublicKey` | Requires compressed SEC1 and names `publicKey` for a length fault. | Checks the compressed point before constructing a reference and names `publicKey`. | Accepts canonical output from the normalizer. |
| NetCid Multibase and Multicodec | Decode the transport and codec. | Public-key validation occurs at `FromPublicKey`. | The decoded input enters through the same public-key import. |
| JWK import and export | Existing tests pin required coordinates and shape errors. | Both paths check affine coordinates. Their public contract uses `CryptographicException` for an off-curve point. | Importing the exported JWK returns the canonical point. |
| Transfer factories and store import | Both factories require compressed SEC1 and name `publicKey` on wrong length. | The store re-derives and matches the public key at import. | Imports a canonical pair on every NIST curve. |
| `IsValidEcPoint`, verify, and agreement | Use the existing shape gates and EC import. | EC import validates both coordinates. `IsValidEcPoint` reports `false`. | Existing provider, predicate and boundary tests pass. |
| `KeyInstanceSigner` | Validates the supplied key when constructing the signer. | Uses `ToUncompressed` for SEC1 validation. | Existing constructor tests cover both SEC1 forms. |

The sweep covers the public entry points and three input families above. Its evidence comes from
ordinary public contract tests and tracing the shape checks, bounded copies, validation call sites
and exception mapping. JWK's documented off-curve exception predates this change. The tests pin
that boundary separately from the normalizer's parameter-named exception.

The initial native-enabled suite passed 2,808 core and 49 external-store tests on macOS arm64.
An isolated initial build with the validation exception naming `keyType` failed three
curve cases at the parameter-name assertion.

The revision after external review separates field-range, zero-coordinate and affine-equation
cases. The valid controls use the published base points from
[NIST SP 800-186 §§3.2.1.3–3.2.1.5](https://doi.org/10.6028/NIST.SP.800-186).
An isolated fail-closed probe makes the validator deliberately reject a valid base point only
when it receives both exact published coordinate byte sequences for that curve. This checks
validator wiring and failure propagation while the validation remains active. All three
published-point tests failed with the probe's diagnostic and passed in the unmodified build.

The locked Rust build and warning-free Release solution build passed on macOS arm64.
The focused suite passed 698 tests across normalization, strict SEC1 import, JWK conversion,
key input validation and key-instance signer boundaries. The Keys sample passed.

In the [external re-review of `465fcb0`](https://github.com/moisesja/crypto-dotnet/pull/131#pullrequestreview-6300737015),
the owner recorded six passing GitHub checks and independently verified the regression by
restoring `KeyTypeExtensions.cs` to `main`. Each of the 12 committed
`NormalizeToCompressed_RejectsInvalidUncompressedPoints` cases failed individually. The
12 companion `ToUncompressed` cases passed because that path already validated its input.

The structural regression asserts that the compiled normalizer's direct call chain reaches
`EcPointValidator.EnsureOnCurve`. It covers wiring, while the earlier fail-closed probe
confirmed which bytes reach the validator. The NIST and wiring suites passed 55 tests on
macOS arm64.

The published [NIST ACVP ECDSA KeyVer fixture](../tests/NetCrypto.Tests/Crypto/Vectors/nist-acvp-ecdsa-keyver-fips186-5.md)
adds public conformance coverage. Its original file matches the pinned SHA-256. All nine
P-256, P-384 and P-521 AFT cases ran against the corrected public normalizer using NIST's
outcome and category metadata. The three published valid points produced their compressed
SEC1 encoding. The fixed-width invalid points produced the documented argument exception.
The two overwidth inputs passed through by reference as required by the normalizer contract.
The NIST and wiring suites passed 65 tests on macOS arm64.

The reviewer needs to assess whether the published conformance and call-chain evidence covers
the remaining affine-relation finding. The exploit-oriented part of the adversarial skill
remains open, along with cross-platform checks and approval of the final revision.
