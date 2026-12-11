# Issue #59 — Key import and conversion validation

Branch `fix/key-import-validation-issue-59` starts at `9e06be9` on PR #131. The owner approved the milestone plan on 2026-12-11.

## Plan

- [x] Read the issue, both comments, the current API, FR-6, FR-7b, FR-8 and NFR-3.
- [x] Require exactly 32 bytes for Ed25519 and X25519 JWK coordinates on import and conversion from either raw bytes or a key pair. Reuse the shared key-length rules. Cover truncated, extended, absent and malformed coordinates plus successful round trips.
- [x] Throw `ArgumentNullException(rawKey)` in the Ed25519 and X25519 point-predicate branches. Pin the documented predicate behavior for non-null inputs and for the SEC1 and BLS null cases.
- [x] Confirm that the legacy import and signer constructor were removed by #118 and document the relevant request-based contracts. Clarify the scope of checks in the transfer object, which owns bytes before the reference store verifies correspondence.
- [x] Verify the five exception-name sites against #113 and its tests. Retain its explicitly documented `keyType` result for an unsupported type in a key pair.
- [x] Record the input-validation sweep and acceptance evidence. Run the locked Rust build, Release solution build, targeted tests, full managed suite, and the relevant JWK sample.
- [x] Obtain independent defensive review.
- [ ] Open the stacked PR and await passing required checks and external review of its final revision.

## Disposition of the seven findings

| Item | Decision |
| --- | --- |
| 1. JWK OKP input | Require 32 bytes for Ed25519 and X25519. The JWK error names `jwk`. |
| 2. JWK OKP output | Require 32 bytes for Ed25519 and X25519. The raw and pair paths name `publicKey`. |
| 3. Legacy import | #118 removed the alias-only import and the legacy store. The request import derives from the transferred secret and checks correspondence before commit, under FR-7b. #39 dealt with legacy generation. |
| 4. Transferable material | The transfer factories validate key type and lengths and own the input bytes. `CapableInMemoryKeyStore` verifies the derived public key against the caller's metadata before committing a fresh import. |
| 5. Legacy signer | #118 removed `KeyStoreSigner`. The replacement `KeyInstanceSigner` checks key metadata and validates returned signatures against its public key snapshot. |
| 6. OKP predicate null | Require a non-null argument for Ed25519 and X25519. A non-null input to this predicate skips the SEC1-style point check. |
| 7. JWK exception names | Existing #113 coverage pins unsupported `kty` and both `crv` arms to `jwk`, and unsupported raw or pair key types to `keyType`. |

## Input-validation sweep and review

The audit traces the NetCrypto import, key conversion and key-loading entry points. The Release suite also covers the primitive consumers of raw key bytes.

| Public surface | Absent | Wrong shape | Structurally valid encoding with invalid contents |
| --- | --- | --- | --- |
| `JwkConverter.ExtractPublicKey` | Null JWK gives `ArgumentNullException(jwk)`. Missing or empty OKP coordinate gives `ArgumentException(jwk)`. | Ed25519/X25519 coordinates of 31 or 33 bytes, and wrong-size BLS coordinates, give `ArgumentException(jwk)`. | A 32-byte coordinate encoded with the standard Base64 alphabet gives `ArgumentException(jwk)`. An invalid BLS point gives `ArgumentException(jwk)`. An off-curve EC coordinate pair follows the FR-8 `CryptographicException` contract. |
| `JwkConverter.ToPublicJwk` overloads, `ToPrivateJwk`, and `KeyPair` JWK methods | Null raw bytes or converter pair names `publicKey` or `keyPair`. Disposed pairs follow #113's ordering. | Empty, 31-byte and 33-byte Ed25519/X25519 inputs name `publicKey`. The EC length and prefix guard names `publicKey`. | The existing EC point validation follows FR-8. BLS output serializes the supplied bytes. JWK extraction validates BLS encoding and subgroup membership. |
| `KeyTypeExtensions.IsValidEcPoint` | Null Ed25519/X25519 names `rawKey`. Null SEC1 or BLS returns `false`. | SEC1 and BLS reject invalid lengths with `false`. For Ed25519/X25519 this remains a non-null predicate. | SEC1 and BLS reject invalid points. Ed25519/X25519 apply the length rule in import and conversion paths. Undefined key types are tracked in #78. |
| `NormalizeToCompressed`, `ToUncompressed`, `EcPointValidator.EnsureOnCurve` | Array APIs name `publicKey` for null. The coordinate checker receives spans. | Normalization accepts recognized uncompressed encodings and passes other shapes through per FR-19. Strict SEC1 decompression names `publicKey`. | #129 checks the full NIST point before compression. The strict SEC1 converter also refuses an off-curve input. Direct coordinate checking uses its documented `CryptographicException`. |
| `DefaultKeyGenerator.FromPublicKey` and `FromPrivateKey` | Empty key spans are rejected by the public or private length check. | Exact supported lengths are checked before backend validation, with key parameter names covered by the input-validation tests. | SEC1 and BLS public points and restricted private scalars follow the generator contract. The 32-byte raw import for Ed25519/X25519 is an encoding length check. |
| `DeriveX25519FromEd25519`, `DeriveX25519PublicKeyFromEd25519` | The pair overload rejects null. The span overload rejects an empty public key. | Each requires 32 bytes and names the corresponding input argument. | The pair overload requires an Ed25519 pair; the span overload maps the encoded Edwards coordinate and checks the conversion denominator. |
| `TransferableKeyMaterial.FromRawKey`, `FromKeyPair` | Empty key spans fail their respective length checks. A null pair names `keyPair`. | Both factories validate the key type and name `publicKey` or `privateKey` for wrong lengths. | The two factories copy caller material. The reference store independently verifies correspondence on fresh import. |
| `CapableInMemoryKeyStore.ImportAsync(KeyImportRequest)` | Null request and null material name `request`. | Request metadata is checked before consuming, and material length is checked by its factories. | The store verifies the derived public key against the transfer before commit. The existing mismatch test checks that rejected material is consumed and the owned copy is wiped. |
| `KeyInstanceSigner` constructor and `CreateSignerAsync` | The signer rejects absent store and info, and the factory checks the request identifiers. | The constructor checks the info and its key length under the signature algorithm. | The constructor validates supported SEC1 public points and signer results are checked against the captured instance public key. |
| `KeyPair`, `PublicKeyReference`, `StoredKeyInfo` metadata | Initializers enforce their documented null/required-field checks. | Metadata containers can represent caller-supplied key bytes. `FromPublicKey`, request import and signer creation apply the relevant checks. | The multibase getters encode metadata. A client importing decoded bytes uses the matching key import or validation entry point. |
| `DefaultCryptoProvider.Sign`, `Verify`, `KeyAgreement`, `DeriveSharedSecret`, and `Secp256k1Recoverable.Sign` | Empty spans follow the required key-length checks. | Existing operation-specific tests cover key widths and exception parameter names for primitive consumers. | Existing SEC1 and scalar contract tests cover shape-compatible invalid inputs. Verification predicates use their documented false/exception split. |
| `DefaultBbsCryptoProvider.Sign`, `Verify`, `DeriveProof`, `VerifyProof` | Empty spans are covered by the key guards and native tests. | The provider checks fixed raw key sizes at the managed boundary. | Existing sign and verify tests cover scalar and compressed public-key validation at the native boundary. |
| `AesKeyWrap`, `AesGcmCipher`, `AesCbcHmacCipher`, `XChaCha20Poly1305Cipher`, `Hkdf`, `ConcatKdf` | Empty spans follow each primitive's specification and tests. | Existing cipher, wrap, and HKDF tests exercise key widths, and KDF tests cover invalid requested sizes. | Existing tests cover authentication, wrap integrity and supported hash selection. These consumers are exercised in the full suite. |

The independent defensive reviewer checked both JWK directions, the unsupported type and disposal order, the predicate branches, and the reference store's derivation and replay flow. The XML and FR-7b now attribute the fresh-import guarantee to the reference store.

The isolated diagnostic control changed only the three new parameter names. All 12 selected regression rows failed at the expected name assertion. The focused unmodified suite passed 1,168 cases.

Local verification on macOS arm64 passed the locked release native build, Release solution build with zero warnings and errors, 2,832 core managed tests, 49 external-store tests, and the JWK sample. The branch is based on #129 at `9e06be9`. Final external approval and required platform checks are pending.
