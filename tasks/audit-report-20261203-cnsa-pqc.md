# NetCrypto security audit against NSA PP-26-4956

| Evidence | Scope |
|---|---|
| Audit date | 3 December 2026. Revised the same day after the 1.9.1 release. |
| Released baseline | NetCrypto 1.9.1, tag `v1.9.1`, commit `4718506` (the head of `main`). Checked the live NuGet version index, the package served by the feed, the GitHub release assets and the release workflow run. |
| Earlier baselines | The first review read source at `964d0a2`. The follow-up compared it with public release 1.7.1 (`b38a6c1`). Both are kept in the audit trail. |
| Advisory | *Immediate Actions to Push Toward Post-Quantum*, December 2026, version 1.0. Pages 1–4 give the six actions. Pages 6–7 define the algorithm tables. [NSA publication](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) |
| Audit trail | [Original inventory and probe record](todo20261203-085430-cnsa-pqc-audit.md) · [Follow-up against 1.7.1](todo20261203-100245-cnsa-pqc-recheck.md) · [Revision against 1.9.1](todo20261203-181905-cnsa-pqc-v1.9.1-revision.md). All runtime checks ran on macOS arm64 with .NET SDK 10.0.404. |
| Links | This branch is based on `964d0a2`, so a relative source link shows a file that did not change between that commit and the release. Where the release differs, the link goes to the `v1.9.1` tag on GitHub. |

## 1. Decisions for maintainers and operators

1. **The BBS fix is now published. Move consumers to 1.9.1.** The feed serves 1.9.1, and all five native binaries in it identify zkryptium 0.9.0. The project's full test suite, including its forged-proof regression tests, passes against the published macOS binary. The remaining exposure is on the consuming side: the five sibling checkouts reviewed still pin 1.7.1, and nothing on the feed tells a consumer that 1.7.1 is affected (finding 33). [NuGet versions](https://api.nuget.org/v3-flatcontainer/netcrypto/index.json) · [Security changes](../CHANGELOG.md#180---2026-11-28)
2. **Mark the affected versions.** Versions through 1.7.1 accept forged BBS proofs. 1.9.0 has a regression that 1.9.1 fixed the same day. None is deprecated on the feed, no version carries an advisory, and the repository has no published security advisory. Until that changes, `dotnet list package --vulnerable`, `--deprecated` and restore-time auditing report nothing for a project on 1.7.1.
3. **The plain BLS crash is fixed in 1.9.0 and later.** Verification now decodes private copies of the key and signature and requires compressed encodings of the exact length. GitHub issue 61 is still open and can be closed. [Issue 61](https://github.com/moisesja/crypto-dotnet/issues/61)
4. **Post-quantum exposure is unchanged by this release.** NetCrypto still exposes only classical key establishment and signatures. A recorded DIDComm envelope can remain sensitive beyond the lifetime of its classical protection. [Provider dispatch](https://github.com/moisesja/crypto-dotnet/blob/v1.9.1/src/NetCrypto/DefaultCryptoProvider.cs) · [Key types](../src/NetCrypto/KeyType.cs)
5. **The release gate improved, and still rests on one credential.** The workflow now checks the tag against the package version, the changelog and the API baseline, and the packaged smoke test now verifies a derived proof. Each of the three releases cut today was built from a commit on `main` with a passing full CI run. Nothing enforces that: the repository has no rulesets and no environments, and the publish job names no protected environment. [Release workflow](https://github.com/moisesja/crypto-dotnet/blob/v1.9.1/.github/workflows/release.yml) · [Release metadata check](https://github.com/moisesja/crypto-dotnet/blob/v1.9.1/.github/check-release.py)

IDs 1–32 keep their numbers. Against 1.9.1, five are closed (1 in the package, 22, 28, 29, 30), four are narrowed (2, 20, 24, 32), and the rest are unchanged. One is new (33). Deployment counts and live production exposure remain unknown.

## 2. Applying the six advisory actions

| Action and PDF page | Evidence in this audit | Owner and outstanding work |
|---|---|---|
| 1. Inventory cryptography, p. 1 | §3 identifies algorithms, parameters, versions and call sites. §4 distinguishes confidentiality, authenticity and availability. | Library maintainers own the primitive inventory. Service owners must add deployed versions, owners, ingress, reliance by other systems, data retention and mission impact. |
| 2. Update TLS, p. 2 | NetCrypto implements no TLS endpoint. NuGet restore, CI and publication depend on external services. The first review observed TLS 1.2/1.3 and classical certificates on build endpoints. One observed handshake describes a negotiated connection, not all settings the service permits. | Owners of application ingress, internal endpoints and proxies should verify the TLS version, cipher suite, key-exchange group and certificate chain separately. Prefer TLS 1.3. Where needed, apply the advisory's TLS 1.2 interim profile or its RFC 10024 TLS hybrid guidance. [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024) |
| 3. Prepare CAs and trust anchors, p. 2 | The library operates no CA. The 1.9.1 package's NuGet repository signature verifies and chains through DigiCert, as 1.7.1's did. The original inventory records an RSA-3072 leaf and RSA-4096 CA keys. | NuGet, its CA and consumers' platform trust stores control this chain. Release and platform owners should record the provider's PQ roadmap and test acceptance of replacement roots. |
| 4. Update certificates and signing, p. 3 | Findings 2–5, 21, 25–26 cover who can publish, what is signed, and whether native binaries can be traced to source. | Release engineering owns the publisher process. Assign renewal contacts, track the repository-signing leaf's May 2027 expiry, and verify signed package and native manifests before retiring old trust. |
| 5. Upgrade and enforce a profile, pp. 3–4 | 1.9.1 carries the corrected native code on all five platforms. Consumers reviewed have not yet upgraded. The public API exposes neither ML-KEM nor ML-DSA. No common setting restricts all providers, imports, stores and direct helper calls. | Consumers should move to 1.9.1. Maintainers should mark affected versions, then qualify PQ-capable backends on each supported platform. Require an explicit failure when a deployment's required profile is unavailable. |
| 6. Contain exceptions and detect live use, p. 4 | The primitive library supplies no operation-level telemetry. DIDComm already records JOSE key-management and content-encryption identifiers at its service boundary. Those tags alone do not identify the ECDH curve. [DIDComm trace tags](https://github.com/moisesja/didcomm-dotnet/blob/667d1d3dccb703b973a598670a82eac3c9577deb/src/DidComm.Core/Facade/DidCommClient.cs#L333) | Service owners can restrict affected routes and issuers now. Collect algorithm, operation, curve, outcome and deployed version at a trusted boundary. Assign an expiry to each exception. |

The advisory sets its CNSA yardstick for US national security systems. An algorithm's presence in an appendix table establishes a match for that primitive and purpose. A production profile also depends on protocol parameters, implementation, configuration and key management. This review makes no certification determination.

## 3. What NetCrypto and its consumers use

The algorithm set is the same in 1.9.1 as at the first review. One behaviour changed: plain BLS verification now accepts compressed encodings only.

| Use | Inventory at 1.9.1 | Interpretation under the supplied appendix |
|---|---|---|
| Key establishment | Raw X25519, ECDH P-256/P-384/P-521. The convenience `KeyAgreement` method fixes X25519 and HKDF-SHA-256. Ed25519-to-X25519 conversion also exists. | All are quantum-vulnerable. Only P-384 ECDH appears in interim Table II. The inventory prompt on p. 1 also mentions P-521. Table II specifies P-384 alone. |
| Signatures and proofs | Ed25519, ECDSA P-256/SHA-256, P-384/SHA-384, P-521/SHA-512, secp256k1 including recoverable digest signatures, plain BLS12-381 G1/G2, and BBS BLS12-381/SHA-256 selective disclosure. | P-384/SHA-384 matches the classical ECDSA entry. Table I specifies ML-DSA-87 for general signatures and ML-KEM-1024 for establishing keys. There is no Table I selective-disclosure replacement for BBS. |
| Symmetric and hash | AES-GCM and AES-KW each take a 32-byte AES key. A256CBC-HS512 takes a **64-byte composite key** split into 32-byte MAC and AES keys. Also exposed are XChaCha20-Poly1305, SHA-256/384/512, Keccak-256, HKDF with three SHA-2 choices, and SHA-256 Concat KDF. | AES-256 is in both tables. SHA-384 is in both and SHA-512 in Table I. The approval of a component does not establish approval of an entire AEAD, KDF, JOSE suite or deployment. Keccak-256 differs from standardized SHA-3. [CBC-HMAC contract](../src/NetCrypto/AesCbcHmacCipher.cs) |
| Signing software and hardware | Release checksums and the NuGet repository signature use SHA-256. No publisher-controlled PQ signature appears in the workflow. | Table I also permits LMS/XMSS for software and firmware signing. Its SHA3-384/512 allowance is limited to internal hardware functionality. |
| Internal hashes | The capable store hashes mutation-request fingerprints and capability revisions with SHA-256. | The first supports idempotency and conflict detection. The second identifies a capability snapshot. Record both when defining what a profile covers. [Store implementation](../src/NetCrypto/CapableInMemoryKeyStore.cs) |

The managed pins are unchanged in 1.9.1: NSec 26.4.0 (resolved libsodium 1.0.22), NBitcoin.Secp256k1 4.0.0, Nethermind.Crypto.Bls 1.0.5, NetCid 1.6.0 and Microsoft.IdentityModel.Tokens 8.19.1. Native BBS uses zkryptium 0.9.0 in 1.8.0, 1.9.0 and 1.9.1, and 0.6.1 in 1.7.1 and earlier. The previous [component inventory](todo20261203-085430-cnsa-pqc-audit.md#products-at-patch-level) records additional dependencies. [Managed pins](../Directory.Packages.props) · [Native lockfile](https://github.com/moisesja/crypto-dotnet/blob/v1.9.1/native/zkryptium-ffi/Cargo.lock)

### Protocol and platform constraints

**DIDComm confidentiality.** In the local DidComm checkout `667d1d3`, `EnvelopeWriter` delegates to the DataProofs JOSE builder. DataProofs `3e35209` derives the raw ECDH secret and calls NetCrypto's SHA-256 Concat KDF. RFC 7518 §4.6.2 fixes SHA-256 for ECDH-ES. Switching either peer to HKDF-SHA-384, or changing the hash under that algorithm identifier, changes the wire protocol. Migrating an envelope needs a compatible, explicitly identified suite at both ends. [Downstream KDF](https://github.com/moisesja/dataproofs-dotnet/blob/v2.1.0/src/DataProofsDotnet.Jose/Encryption/EcdhEsKdf.cs#L170) · [RFC 7518 §4.6.2](https://www.rfc-editor.org/rfc/rfc7518#section-4.6.2) · [Concat KDF implementation](../src/NetCrypto/ConcatKdf.cs)

**Identities and credentials.** A `did:key` that embeds an old public key requires a new identifier and a trust transition. For rotatable identifiers, issuers and delegations, inventory validity periods, update-key algorithms and relying-party support. For `bbs-2023`, Ethereum and method-specific keys, a change of primitive can change the proof format or identifier. Continue those uses only under an explicit exception where required, with a replacement or retirement milestone.

**Backend and API readiness.** Microsoft's support matrix lists OpenSSL 3.5+ for Linux ML-KEM/ML-DSA, Windows 11 Insiders for CNG, and no Apple support through these .NET APIs. The earlier macOS probe reported both unsupported. No backend in the shipped default configuration covers the two required algorithms across all five RIDs. [Microsoft platform matrix](https://learn.microsoft.com/en-us/dotnet/standard/security/cross-platform-cryptography#ml-kem) · [Production references](../src/NetCrypto/NetCrypto.csproj)

The existing agreement request accepts a peer public key and returns one secret. A KEM also produces ciphertext at encapsulation and consumes it at decapsulation. ML-KEM-1024 ciphertexts are 1,568 bytes, which exceeds the capable store's 256-byte peer-input limit. ML-DSA-87 public keys and signatures are 2,592 and 4,627 bytes respectively. Releases 1.9.0 and 1.9.1 added two more assumptions about key size that a post-quantum key type would have to revisit: the wrappers now require a raw private key of 48, 66 or (for every other type) 32 bytes, and they copy it into a fixed 66-byte buffer sized for P-521. [Key-length rule](https://github.com/moisesja/crypto-dotnet/blob/v1.9.1/src/NetCrypto/KeyTypeExtensions.cs) · [Provider key copy](https://github.com/moisesja/crypto-dotnet/blob/v1.9.1/src/NetCrypto/KeyPair.cs) · [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)

## 4. Findings that change the priority of work

### 1, 30 and 33. The fix is published; consumers are not yet on it

**What was verified in the release.** The release run for `v1.9.1` logged a successful push to nuget.org at 23:14 UTC on 3 December. The feed's version index listed 1.9.1 a few minutes later. The package served by the feed carries a valid NuGet repository signature. Its twelve content files are byte-identical to the GitHub release asset; the only addition is the signature file. Each of the five native binaries contains the zkryptium 0.9.0 build marker, and each matches its line in the release checksum manifest. The package metadata names commit `4718506`, which is the tag target and the head of `main`. [GitHub release](https://github.com/moisesja/crypto-dotnet/releases/tag/v1.9.1) · [NuGet package](https://www.nuget.org/packages/NetCrypto/1.9.1)

**What was tested.** The project's full suite at the tag passed against the published macOS arm64 binary: 2,037 tests in `NetCrypto.Tests` and 21 in `NetCrypto.ExternalStore.Tests`, with none failed or skipped. That suite contains the forged-proof, index-order and trailing-byte regression tests. A consumer application built against the package from an isolated cache reported `MaxProofMessageCount = 4096`, the per-call bound that closes finding 30. Request-size, concurrency and rate limits remain the deployment's to set, as the changelog says.

**Finding 33, new: affected versions carry no warning.** Three facts together leave existing consumers exposed:

- The local checkouts of NetDid, DidComm, Zcap, DataProofs and Credentials all pin NetCrypto 1.7.1. DataProofs is the one that calls `VerifyProof`, and Credentials can register that verifier. Their remotes were not checked.
- On the feed, none of the thirteen versions through 1.9.0 is deprecated and none carries an advisory.
- The repository has no published security advisory.

A team on 1.7.1 therefore learns of the forgery only by reading the changelog. Version 1.9.0 is in the same position for the regression 1.9.1 fixed (BBS signing could exhaust the stack after a legacy import of an oversized key), and 1.8.0 lacks the BLS and proof-workload fixes. [DataProofs verifier](https://github.com/moisesja/dataproofs-dotnet/blob/v2.1.0/src/DataProofsDotnet.Rdfc/DataIntegrity/Bbs2023Cryptosuite.cs#L661) · [Credentials registration](https://github.com/moisesja/credentials-dotnet/blob/d90d0004b954fdcf977249268ab0db6b8ef98581/src/Credentials.Rdfc/CredentialsRdfcBuilderExtensions.cs#L61)

Deprecate versions through 1.9.0 on nuget.org with 1.9.1 as the alternative. Publish a GitHub security advisory for the BBS defects, affected through 1.7.1 and patched in 1.8.0, so that NuGet's audit reports it at restore. Then move the downstream pins, starting with DataProofs and Credentials.

### 28. Plain BLS verification no longer reads the caller's buffers

Release 1.9.0 changed `DefaultCryptoProvider.VerifyBls`. It now rejects a key or signature of the wrong length, copies both into private stack buffers, checks the compression bit on the copies, and only then decodes. The native decoder therefore reads bytes no other thread can change. Signing also wipes the storage the backend uses for the secret key. This is present at the tag and the BLS encoding tests pass. The original crash, which needed a second thread racing the verifier, was not re-run. GitHub issue 61 was still open at the time of this revision. [Verification source](https://github.com/moisesja/crypto-dotnet/blob/v1.9.1/src/NetCrypto/DefaultCryptoProvider.cs) · [Issue 61](https://github.com/moisesja/crypto-dotnet/issues/61)

One consequence for callers: an uncompressed BLS key or signature, which earlier versions decoded, now returns `false`.

### 2–5 and 25–26. What authenticates a release

- **Publication.** New in 1.9.0: a `release-metadata` job runs first and fails the release unless the tag equals the version in `Directory.Build.props`, the changelog has a dated heading for it with nothing left under `[Unreleased]`, and the unshipped API file is empty. This stops a mistaken or mislabelled tag. It does not stop a deliberate one, because whoever pushes the tag also controls the commit it points at. The publish job still names no protected environment, the workflow still requires no CI result for the tagged commit, and the GitHub API returned no rulesets and no environments. In practice all three tags pushed today point at commits on `main`, and full CI had passed on each before its release run started. [Release workflow](https://github.com/moisesja/crypto-dotnet/blob/v1.9.1/.github/workflows/release.yml) · [Metadata check](https://github.com/moisesja/crypto-dotnet/blob/v1.9.1/.github/check-release.py)
- **What was tested.** The packaged smoke test now derives a proof, verifies it, and requires rejection after one byte is appended, on three hosted OS legs. Its restore now maps NetCrypto to the freshly packed feed and uses an isolated package cache, so the copy exercised is the candidate. Linux arm64 and macOS x64 still receive presence checks only. The release workflow still does not run the test suite. [Smoke program](https://github.com/moisesja/crypto-dotnet/blob/v1.9.1/.github/smoke/Program.cs)
- **What a consumer can verify.** `dotnet nuget verify --all` verified 1.9.1's NuGet **repository** signature on this host. That authenticates the package as served by nuget.org. The workflow still supplies no publisher signature, source-to-binary attestation or SBOM. The macOS arm64 binary is ad hoc signed and the macOS x64 binary is unsigned, as in 1.7.1. [Build metadata](../Directory.Build.props)
- **Digests and signing.** The release manifest is still unsigned and still describes the archive before NuGet signs it: the feed copy's whole-file SHA-256 begins `7fe51b1e`, the manifest line begins `0e510d88`. The per-file comparison above shows the contents agree; a consumer has to unpack both to see that. All actions are still referenced by mutable tag, and the new job adds one more such reference. The `v1.9.1` tag object is unsigned. Its target merge commit carries a signature header. [Workflow](https://github.com/moisesja/crypto-dotnet/blob/v1.9.1/.github/workflows/release.yml)
- **Which native implementation runs.** Unchanged. The managed BBS provider requests a bare library name and tests one symbol. With the 1.9.1 package, removing the native payload from the application folder and running from two working directories again gave `IsAvailable = False` in one and `True` in the other, the second holding only a copy of the genuine library. Search order on Windows and Linux was not tested. [Probe](../src/NetCrypto/DefaultBbsCryptoProvider.cs) · [Native imports](../src/NetCrypto/Native/ZkryptiumNative.cs)

### 21–23 and 29. The released dependency graph now matches the checkout

`cargo audit` against the `v1.9.1` lockfile reported no vulnerabilities and no warnings across 70 crates. The yanked `sha2` 0.11.2 was replaced by 0.11.3 in 1.9.0, which closes finding 22. The two RustSec matches recorded for the 1.7.1 lockfile do not apply to 1.9.1, which closes finding 29 for the current release; they remain true of 1.7.1 and are part of the reason for finding 33. `dotnet list package --vulnerable --include-transitive` reported none.

Two items are unchanged. `Nethermind.Crypto.Bls` is still pinned at 1.0.5, which is unlisted on nuget.org and whose blst revision cannot be identified from the package (finding 21). And neither workflow runs a Rust advisory scan, while the pack step still does not turn NuGet advisory warnings into errors (finding 23). Today's clean result came from a manual scan.

### 31. Partial-block Concat KDF leaves an extra copy of the derived key

Unchanged: `ConcatKdf.cs` is byte-identical at `964d0a2` and `v1.9.1`. For a requested length that is not a multiple of 32 bytes, the function computes whole SHA-256 blocks into one array, copies the requested prefix into a second, and returns the second. The first still holds the complete key and is not cleared. The reviewed DIDComm A256KW paths request 32 bytes and avoid this branch. The impact is residual secret material for an observer who already has process-memory access. [KDF output handling](../src/NetCrypto/ConcatKdf.cs)

### 32. A stale BBS backend remains in one local test output

Narrowed. In the working checkout, the native build output and the Release test output now hold a zkryptium 0.9.0 binary. The Debug test output still holds the 0.6.1 copy recorded earlier (SHA-256 beginning `fc0f0b42`). The cause is unchanged: test and sample projects copy an existing native file without rebuilding it or checking its version, and the provider probes a symbol present in both. With the fix published and verified in the package, a stale local copy can no longer hide an unreleased fix. It can still give a developer running Debug tests results from the wrong backend. [Test project](../tests/NetCrypto.Tests/NetCrypto.Tests.csproj)

## 5. Finding register against 1.9.1

Severity reflects consequence and preconditions at the 1.9.1 baseline. **High strategic** denotes a migration priority. **Conditional** identifies a technical or operational precondition. "Reproduced" means the check was re-run against the published 1.9.1 package in this revision. Rows marked "not re-run" rest on unchanged source and the earlier observation.

| ID | Severity | Status at 1.9.1 | Evidence |
|---|---|---|---|
| 1 | High through 1.7.1 | **Closed in the package** | 1.8.0 and later ship zkryptium 0.9.0 on all five platforms. Full suite passes against the published macOS binary. Consumer exposure continues under 33. |
| 2 | High, conditional | **Narrowed** | New tag, version, changelog and API check; stronger smoke test. Still no protected environment, ruleset or required CI result. One credential that can push a tag can publish. |
| 3 | Medium, conditional | Open, reproduced | With the native payload missing from the application folder, the library was found through the working directory. Needs a missing payload and a writable search location. macOS only. |
| 4 | Medium | Open | Fourteen references to five actions by mutable tag in the release workflow, including the publish job. |
| 5 | Medium | Open | 1.9.1 carries a valid repository signature only. No publisher signature, attestation or SBOM. Feed copy and release asset agree file for file. |
| 6 | High strategic | Open | The eight key types are unchanged. Default signing and agreement are classical. Long-retained confidential traffic has the earliest exposure. |
| 7 | Medium, readiness | Open | Dependency pins unchanged. No shipped backend supplies both CNSA 2.0 algorithms across all five RIDs. |
| 8 | Medium, readiness | Open, extended | KEM operations, encodings and bounds still need design. 1.9.x adds a raw-length rule and a fixed 66-byte key buffer that assume classical sizes (§3). |
| 9 | Medium, conditional | Open, reproduced | A P-256 JWK declaring `alg: ES384` imports as P-256. No policy surface exists. Authorization belongs at a trusted protocol boundary. [Converter](../src/NetCrypto/JwkConverter.cs) |
| 10 | Medium, readiness | Open | No event source, activity source, meter or logger in `src/NetCrypto` at the tag. |
| 11 | Medium, readiness | Open | The three `SignDigestAsync` implementations still call the static recoverable signer directly. Providers now receive a temporary key copy, and the wrappers require raw key lengths before calling one. [Registrations](https://github.com/moisesja/crypto-dotnet/blob/v1.9.1/src/NetCrypto/ServiceCollectionExtensions.cs) |
| 12 | Low–medium, readiness | Open, reproduced | `KeyAgreement` output equals HKDF-SHA-256 of the X25519 secret. Concat KDF and BBS parameters are fixed. |
| 13 | Low | Open | Examples still lead with classical choices. The Concat KDF example still derives an A128GCM-sized key. [Example](../src/NetCrypto/ConcatKdf.cs) |
| 14 | Low | Open, reproduced | `IsValidEcPoint` returns `true` for an undefined key type. 1.9.x adds another default arm: an unlisted key type is assumed to have a 32-byte private key. [Key validation](https://github.com/moisesja/crypto-dotnet/blob/v1.9.1/src/NetCrypto/KeyTypeExtensions.cs) |
| 15 | Low | Open, reproduced | `SignDigestAsync` over `SHA-256(m)` yields a signature that verifies as ES256K over `m`. The operation is absent from the capability catalog. [Catalog](../src/NetCrypto/KeyStoreCapabilities.cs) |
| 16 | Low, conditional | Open, not re-run | A NIST key can both sign and agree; a G2 key can serve plain BLS and BBS. |
| 17 | Low, integrity | Open, reproduced | After its alias is re-created, a signer still advertises the old P-384 key and returns a signature that verifies under the replacement P-256 key. `KeyStoreSigner.cs` is unchanged. [Signer](../src/NetCrypto/KeyStoreSigner.cs) |
| 18 | Low, conditional | Open, not re-run | Legacy calls return provider output unchecked. 1.9.1 isolates the stored key from provider writes, which is the opposite direction. |
| 19 | Low, input validation | Open, reproduced | A 16-byte `x` is accepted as an Ed25519 key. The converter changed only in a documentation line. [Converter](../src/NetCrypto/JwkConverter.cs) |
| 20 | Low, conditional | **Narrowed** | BLS verification now accepts one encoding per key and signature. Multibase, JWK coordinate and ECDSA DER observations were not re-run. |
| 21 | Low, supply chain | Open | `Nethermind.Crypto.Bls` 1.0.5 still pinned; unlisted; native blst commit unresolved. |
| 22 | Low, maintenance | **Closed** | Lockfile pins `sha2` 0.11.3 from 1.9.0. `cargo audit` shows no yank warning. |
| 23 | Low, detection | Open | No Rust advisory scan in either workflow. The pack step does not elevate NuGet advisory warnings. |
| 24 | Low, provenance | **Narrowed** | README and native README now describe the smoke test and the Windows toolchain accurately. Runner images, SDK patch and NuGet resolution still float, and the README still says "pinned sources". |
| 25 | Low, provenance | Open, demonstrated | The feed copy's whole-file hash differs from the manifest line, as expected once NuGet signs. Manifest is unsigned. |
| 26 | Low, provenance | Open | `v1.9.1` tag object has no signature. Its target merge commit has a signature header. |
| 27 | Informational | Open | Callers supply nonces; KDF helpers accept empty secrets; the README's raw-X25519 backend row still says BCL. |
| 28 | Medium through 1.8.0 | **Closed** | Private copies, exact lengths and compression-bit check in `VerifyBls` since 1.9.0. Original crash not re-run. Issue 61 still open on GitHub. |
| 29 | Medium for 1.7.1 | **Closed for 1.9.1** | The released lockfile is now the scanned one: no vulnerabilities, no warnings. |
| 30 | Medium through 1.8.0 | **Closed per call** | Default cap of 4,096 messages present in the published package. Aggregate load is the deployment's to bound. |
| 31 | Low, key-material lifetime | Open | `ConcatKdf.cs` unchanged. |
| 32 | Low, local build assurance | **Narrowed** | One stale 0.6.1 binary remains in the Debug test output. Copy rules unchanged. Lowered from medium because the published artifact is now verified. |
| 33 | Medium | **New** | Affected versions are listed with no deprecation or advisory; no repository security advisory; five sibling checkouts pin 1.7.1 (§4). |

**Tracking.** Every open finding has a GitHub issue labelled `post-quantum-prep`: #66–#91 for
2–18, 20–21, 24–27 and 31–33, and the existing #59 (finding 19) and #53 (finding 23). The
finding-to-issue mapping is in [the issue-filing record](todo20261203-pqc-audit-issues.md#results).

## 6. Mitigation order and acceptance evidence

| Priority and owner | Action | Evidence to close |
|---|---|---|
| Immediate — NetCrypto maintainers | Deprecate versions through 1.9.0 on nuget.org in favour of 1.9.1. Publish a security advisory for the BBS defects. Close issue 61. | `dotnet list package --deprecated` and restore-time audit report a project pinned to 1.7.1. |
| Immediate — downstream maintainers and BBS verifier operators | Move DataProofs and Credentials to 1.9.1, then NetDid, DidComm and Zcap. Identify deployments using `bbs-2023` derived proofs and record the managed and native versions they load. Bound proof input, concurrency and rate. | Each consumer's lock or props file names 1.9.1. Valid and invalid proof fixtures give the intended verdict through the downstream pipeline. |
| Release gate — repository and registry owners | Restrict `v*` tags with a ruleset. Add a protected environment with a reviewer to the publish job and name it in the registry policy. Require a passing CI run for the tagged commit. Pin actions to commit IDs. Publish attestations connecting tag, build inputs and per-RID payload hashes. | A staged release demonstrates the gate and yields a manifest a consumer can check against the registry artifact without unpacking. |
| Next release — primitive maintainers | Resolve the native library from the application's base directory (3). Check OKP key length in the JWK converter (19). Make a stale signer fail (17). Clear the Concat KDF scratch array (31). Add a Rust advisory scan to CI (23). | Each has a regression test that fails with the fix reverted. The scan runs on every build and on the release path. |
| Confidentiality first — DIDComm and deployment owners | Rank classical envelope users by sensitivity, retention, exposure and traffic volume. Contain sensitive routes until a compatible end-to-end suite can be deployed. | Two independent endpoints interoperate on the new profile, reject unauthorized fallback, and report the negotiated algorithm. |
| Planned migration — crypto, identity and platform owners | Qualify ML-KEM-1024 and ML-DSA-87 by RID and key store, revisiting the fixed key-size assumptions. Plan credential reissuance, identifier replacement or key rotation where the protocol allows. Assign owners and dates to BBS and other protocol-bound exceptions. | Published vectors pass, unsupported combinations fail closed, and operators can compare residual algorithm use with the baseline. |

**Verification boundary.** This revision checked the live NuGet version index and registration metadata, downloaded 1.9.1 from the feed, verified its repository signature, compared it file by file with the GitHub release asset, and inspected all five native binaries for their backend version. It ran the full test suite at the tag against the published macOS arm64 binary, ran a consumer application against the package from an isolated cache to repeat the earlier probes, and ran `cargo audit` and the NuGet vulnerability scan. It read the source and workflow changes between `964d0a2` and `v1.9.1`, the release run's job results and push log, and the repository's rulesets, environments and advisories through the GitHub API. All runtime observations are on macOS arm64. The four other native binaries were inspected, not executed. Linux and Windows behavior, registry account policy, the remotes of the downstream repositories, production traffic, timing reachability and the original BLS race were not checked. The work changed audit documentation only.
