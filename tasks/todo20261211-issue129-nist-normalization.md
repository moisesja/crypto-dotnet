# Issue #129 · NIST public-key normalization

- [x] Branch before the first edit. Base is #130 at `7628ecb`.
- [x] Use the approved 2.0.0 milestone plan.
- [x] Apply FR-19 and NFR-3 to NIST compression. Check the entire affine point before reducing it to X and Y parity. Validate and serialize the same snapshots of the input. Reject the SEC1 infinity encoding with `ArgumentException(publicKey)`.
- [x] Trace the existing independent boundaries. Check raw public-key import, JWK import/export, NetCid byte decoding followed by public-key import, and transfer factories followed by store import. Record the failure contract of each path.
- [x] Add deterministic tests for NIST validation and identity rejection on all three curves, and run existing BCL and generated-key round trips. Use a harmless parameter-name mutation to check the assertion independently. Run the relevant NFR-3 suite and the full native-enabled managed suite.
- [x] Update the PRD, XML comments and CHANGELOG, and obtain independent defensive review.
- [ ] Open a stacked PR.
- [ ] Record external review and successful checks for the final revision.

## Review

The production fix validates the same bounded snapshot it encodes or returns. The
independent defensive review confirmed the snapshot and failure contracts. Its test
finding was addressed by adding a separate out-of-range Y check for JWK import.

| Entry point | Absent or wrong shape | Invalid point | Valid control |
| --- | --- | --- | --- |
| `NormalizeToCompressed` | Null names `publicKey`. Unrecognized length/prefix passes through under the normalizer contract. | Fixed-width invalid affine points and SEC1 infinity name `publicKey`. | Generated and BCL-exported points round-trip. |
| `ToUncompressed` | Existing tests pin null, length and prefix errors. | Uses the same validator for uncompressed NIST input. | Returns an independent validated copy. |
| `FromPublicKey` | Requires compressed SEC1 and names `publicKey` for a length fault. | Checks the compressed point before constructing a reference and names `publicKey`. | Accepts canonical output from the normalizer. |
| NetCid Multibase and Multicodec | Decode the transport and codec. | Public-key validation occurs at `FromPublicKey`. | The decoded input enters through the same public-key import. |
| JWK import and export | Existing tests pin required coordinates and shape errors. | Both paths check affine coordinates. Their public contract uses `CryptographicException` for an off-curve point. | Importing the exported JWK returns the canonical point. |
| Transfer factories and store import | Both factories require compressed SEC1 and name `publicKey` on wrong length. | The store re-derives and matches the public key at import. | Imports a canonical pair on every NIST curve. |
| `IsValidEcPoint`, verify, and agreement | Use the existing shape gates and EC import. | EC import validates both coordinates. `IsValidEcPoint` reports `false`. | Existing provider, predicate and boundary tests pass. |
| `KeyInstanceSigner` | Validates the supplied key when constructing the signer. | Uses `ToUncompressed` for SEC1 validation. | Existing constructor tests cover both SEC1 forms. |

The locked Rust library built on macOS arm64. The Release solution build passed
with zero warnings and errors. The focused NFR-3 and companion suite passed 570
tests. The full native-enabled managed suite passed 2,808 core tests and 49
external-store tests. The Keys sample completed successfully.

An isolated build with the validation exception deliberately naming `keyType`
failed all three curve cases at the parameter-name assertion. Validation stayed
enabled throughout. Verification uses the corrected boundary and an independent
defensive source review. Exploit-oriented steps from the adversarial skill and
full validation removal were outside this verification.
