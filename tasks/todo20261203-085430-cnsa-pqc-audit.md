# Audit — NSA "Immediate Actions to Push Toward Post-Quantum" applied to NetCrypto

**Date:** 2026-12-03 · **Branch:** `docs/cnsa-pqc-readiness-audit` · **Audited commit:** `964d0a2`
**Type:** read-and-report (no `src/` change). Per AGENTS.md Task Management §2 the plan gate
does not apply; this file is written, then executed in the same run.

## Request

Perform a heavy audit of the system, following the instructions of the attached NSA
Cybersecurity Advisory PP-26-4956 (December 2026, v1.0), toward identifying vulnerabilities in
this library.

## Scope decisions

1. **"System" = the library, its dependencies, and its build and release chain.** The advisory
   addresses organizations and networks. Each of its six actions is mapped below to what it
   means for a cryptographic library. Where an action has no counterpart here (a library runs
   no TLS service and operates no certificate authority) the audit says so and checks the
   nearest real surface instead (transport and signing in CI and release).
2. **Yardstick = the advisory's own appendix.** CNSA 2.0 (Table I) and CNSA 1.0 (Table II) as
   printed there. An algorithm is labelled CNSA-2.0, CNSA-1.0 (interim), or NOT-APPROVED.
   This measures the library against the profile for national security systems. Whether that
   profile binds the library's consumers is the owner's call, not a finding.
3. **Findings are verified before they are reported.** AGENTS.md §2a: a plausible but wrong
   forgery or key-recovery claim is worse than none. Every finding at medium or above gets an
   independent attempt to refute it; inventory facts are re-checked against the source.
4. **No fixes in this task.** Findings that warrant a change are listed with a path forward
   for the owner to turn into issues. Nothing under `src/` is edited.
5. **Subagents, not a Workflow.** AGENTS.md §2a makes Workflow opt-in; the request did not ask
   for one. Six focused agents run in parallel, each in a private copy of HEAD, plus
   refutation agents for the findings.
6. **Shared checkout.** Two other worktrees exist (`.claude/worktrees/adoring-brown-ca4ac2`,
   `.claude/worktrees/issue-61`). Agents never write inside the repository (L22); they work on
   a snapshot of `964d0a2` under the session scratch directory.

## Mapping of the advisory to this library

| Advisory action | What it means here | Agent |
|---|---|---|
| 1. Inventory cryptography in use | Every primitive, parameter and default in `src/`; function (key establishment, signature, symmetric, hash, KDF); CNSA label; where exposed | A |
| 1. "make/model/patch level" | Every dependency and its version: NuGet, Cargo, bundled native libraries; known advisories | B |
| 2. TLS 1.3 with approved profiles | No TLS service in the library. Check transport used by restore, build, release and tools | C |
| 3. PQC CAs and roots of trust | Not operated by the library. Record which roots and signature algorithms the published package depends on | C |
| 4. Certificates, PKI, code signing | Package signing, release checksums, action and toolchain pinning, provenance of the native binaries, how the native library is located and loaded | C, F |
| 5. Update to enable PQC; no non-PQC defaults | What PQC the platform and dependencies already offer; what in the library's design blocks adopting it; which defaults are not approved | D |
| 6. Triage, mitigation plan, detection of residual weak cryptography | Ways a weaker algorithm gets selected (attacker-chosen key type, JWK, multicodec, key reuse across schemes); whether a consumer can restrict or observe algorithm use; mitigation table | E |
| 1 and 4, pairing-based cryptography | BLS12-381 and BBS: the Rust FFI, its randomness, memory handling, and native loading | F |

## Plan

- [x] Branch before the first edit; read AGENTS.md, the three skills, `tasks/lessons.md`
- [x] Snapshot `964d0a2` with a native library built from the committed `Cargo.lock`
- [x] Write shared criteria and ground rules for the agents (advisory actions, CNSA tables)
- [x] A — algorithm inventory and CNSA classification of `src/NetCrypto`, with probes for
      accepted parameters (reported; all seven steps reached)
- [x] B — dependency inventory at patch level, known advisories, upstream PQC availability
      (reported; all six items reached)
- [x] C — transport, signing, provenance and pinning in CI, release and tools
      (reported; all seven steps reached; GitHub and nuget.org settings not visible locally)
- [x] D — PQC enablement: platform support probe, design blockers, non-approved defaults
      (reported; all six items reached; no positive ML-KEM/ML-DSA run was possible on macOS)
- [x] E — algorithm selection, downgrade and confusion surfaces; restriction and detection
      (reported; all seven items reached)
- [x] F — pairing-based cryptography and the native FFI (reported; all seven items reached;
      native loading tested on macOS only)
- [x] Re-check every reported fact against the source; refute or confirm each finding
- [x] Consolidate: inventory, findings, mitigation plan (product, algorithm, criticality, path)
- [x] Fill in Results and Review below; commit on the branch

## Acceptance evidence (what "done" means for this audit)

- An inventory table covering every public cryptographic entry point in `src/NetCrypto`, each
  with function, parameters, backend, and CNSA label.
- A dependency table with exact versions and the result of the vulnerability scanners that
  could be run, with the commands.
- Each finding carries `path:line` evidence or probe output, a severity with its reason, the
  advisory action it falls under, and a confirmation status after the refutation step.
- A mitigation plan in the shape the advisory's action 6 asks for.
- What was not checked, and why, stated plainly.

## Results

An explanatory report of what these findings mean, written for the owner, is in
[`audit-report-20261203-cnsa-pqc.md`](audit-report-20261203-cnsa-pqc.md). Finding numbers
match.

### Summary

1. **The newest tagged release still carries the known BBS proof forgery.** The fix is on
   `main` and has a dated `[1.8.0]` changelog entry, but no `v1.8.0` tag exists locally or on
   the remote, and the release workflow publishes only from a tag. This is the one finding
   that is exploitable against a published artifact today (finding 1).
2. **Measured against the advisory's tables, nothing in the library is CNSA 2.0 for key
   establishment or signatures.** Every asymmetric primitive is quantum-vulnerable. A complete
   CNSA 1.0 interim chain exists today and was run end to end: P-384 ECDH, HKDF-SHA-384,
   AES-256 key wrap, AES-256-GCM, ECDSA P-384 with SHA-384.
3. **The library cannot be restricted to an approved profile and reports nothing about which
   algorithm ran.** The key type a verifier uses is decided by the other party's data (JWK
   `crv`, multicodec prefix). This is what the advisory's actions 5 and 6 ask to be able to
   control and detect.
4. **The release chain has one strong control and several missing ones.** Publishing uses
   short-lived OIDC credentials and least-privilege permissions. But one pushed `v*` tag
   publishes with no approval gate, actions are pinned by mutable tag, and nothing lets a
   consumer tie a shipped binary to a source commit.
5. **No classical break was found in the default provider.** No forgery, key recovery,
   predictable shared secret, memory-safety fault or process abort was reached in
   `DefaultCryptoProvider`, `DefaultBbsCryptoProvider` at this commit, or the Rust boundary.
   All symmetric entry points accept 256-bit keys only. RSA, DSA, finite-field DH, SHA-1, MD5
   and 3DES are not reachable through the library.

### Action 1 — Inventory

Labels follow the advisory's appendix. "QV" means quantum-vulnerable. "Conf" means the use
protects confidentiality and is exposed to record-now, decrypt-later. "Auth" means it protects
authenticity.

#### Key establishment (all QV, all Conf)

| Algorithm and parameters | Backend | Entry points | Label |
|---|---|---|---|
| X25519 raw ECDH, 32-byte secret | NSec 26.4.0 / libsodium 1.0.22 | `DeriveSharedSecret`, `IKeyStore.DeriveSharedSecretAsync`, id `ecdh-x25519` | NOT-APPROVED (curve) |
| X25519 then HKDF-SHA-256, empty salt and info | NSec | `ICryptoProvider.KeyAgreement` (`DefaultCryptoProvider.cs:67-88`) | NOT-APPROVED (curve, hash size) |
| ECDH P-256, raw 32-byte secret | .NET | `DeriveSharedSecret`, id `ecdh-p256` | NOT-APPROVED (curve) |
| ECDH P-384, raw 48-byte secret | .NET | `DeriveSharedSecret`, id `ecdh-p384` | CNSA-1.0 |
| ECDH P-521, raw 66-byte secret | .NET | `DeriveSharedSecret`, id `ecdh-p521` | Named as acceptable in the advisory's inventory bullet; not in the CNSA 1.0 table |
| Ed25519 to X25519 key conversion | NSec plus managed code | `IKeyGenerator.DeriveX25519FromEd25519`, `DeriveX25519PublicKeyFromEd25519` | NOT-APPROVED (curve) |

#### Signatures (all QV, all Auth)

| Algorithm and parameters | Backend | Entry points | Label |
|---|---|---|---|
| Ed25519 | NSec / libsodium | `Sign`/`Verify`, `ISigner`, id `ed25519` | NOT-APPROVED (EdDSA, named in the advisory) |
| ECDSA P-256 with SHA-256 | .NET | ids `es256-der`, `es256-p1363` | NOT-APPROVED (curve, hash size) |
| ECDSA P-384 with SHA-384 | .NET | ids `es384-der`, `es384-p1363` | CNSA-1.0 |
| ECDSA P-521 with SHA-512 | .NET | ids `es512-der`, `es512-p1363` | P-521 as above; SHA-512 is in Table I |
| ECDSA secp256k1 with SHA-256, RFC 6979 | NBitcoin.Secp256k1 4.0.0 | id `es256k` | NOT-APPROVED (curve, hash size) |
| Recoverable secp256k1 over a caller's 32-byte digest | NBitcoin.Secp256k1 | `Secp256k1Recoverable`, `SignDigestAsync` | NOT-APPROVED (curve) |
| BLS12-381 basic signatures, both variants, SHA-256 hash-to-curve | Nethermind.Crypto.Bls 1.0.5 (blst) | ids `bls12381g1-basic`, `bls12381g2-basic` | NOT-APPROVED (pairing-based) |
| BBS signatures and proofs, BLS12-381-SHA-256, draft-10 | zkryptium 0.9.0 through the Rust FFI | `IBbsCryptoProvider`, id `bbs-bls12381-sha256` | NOT-APPROVED (pairing-based) |

#### Symmetric, hash and KDF (none QV)

| Algorithm and parameters | Backend | Label |
|---|---|---|
| AES-256-GCM, 96-bit nonce, 128-bit tag | .NET | CNSA-2.0 and CNSA-1.0 |
| AES-256-CBC with HMAC-SHA-512 (A256CBC-HS512) | .NET | AES-256 approved; SHA-512 is CNSA 2.0 only |
| AES Key Wrap, 256-bit key-encryption key | Managed over .NET AES | CNSA-2.0 and CNSA-1.0 |
| XChaCha20-Poly1305 | NSec / libsodium | NOT-APPROVED (not listed) |
| SHA-256 | .NET | NOT-APPROVED (hash size) |
| SHA-384 | .NET | CNSA-2.0 and CNSA-1.0 |
| SHA-512 | .NET | CNSA-2.0 |
| Keccak-256 (original padding) | Vendored managed code | NOT-APPROVED (not listed) |
| HKDF with SHA-256, SHA-384 or SHA-512, chosen by the caller | .NET | Follows the hash |
| Concat KDF, SHA-256 only | Managed over .NET | NOT-APPROVED (hash size) |

Accepted parameters were established by probe. AES-128 and AES-192 keys, truncated tags, and
other nonce sizes are rejected everywhere. HKDF rejects MD5, SHA-1 and SHA-3. No certificate
handling exists: the assembly references no X.509 type.

#### Products at patch level

| Product | Version | Ships to consumers | Note |
|---|---|---|---|
| NSec.Cryptography | 26.4.0 | yes | current |
| libsodium (native, through NSec) | 1.0.22 | yes | current; offers ML-KEM-768 only, not bound by NSec |
| NBitcoin.Secp256k1 | 4.0.0 | yes | 4.0.5 available, no advisory |
| Nethermind.Crypto.Bls (carries blst) | 1.0.5 | yes | **unlisted on nuget.org**; blst revision not recorded (finding 21) |
| NetCid | 1.6.0 | yes | no multicodec entries for ML-KEM or ML-DSA |
| Microsoft.IdentityModel.Tokens | 8.19.1 | yes | 8.25.0 available |
| Microsoft.Extensions.DependencyInjection.Abstractions | 10.0.8 | yes | |
| zkryptium (Rust) | 0.9.0 at HEAD; **0.6.1 in published 1.7.1** | yes, inside the native library | finding 1 |
| bls12_381_plus (Rust) | 0.10.0 | yes | 0.10.1 available |
| sha2 (Rust) | 0.11.2 | yes | **yanked upstream** (finding 22) |
| Rust toolchain | 1.95.0 | build only | |
| BouncyCastle.Cryptography | 2.4.0 | no, tests only | lacks final ML-KEM and ML-DSA; 2.6.2 and later have them |

Scanner results: `dotnet list package --vulnerable --include-transitive` reports none on all
three projects; `cargo audit` reports 0 vulnerabilities and 1 warning (the yanked `sha2`);
`npm audit` on the development-only tool reports none.

#### Where the algorithms are used downstream (read-only grep of sibling `src/` trees)

All three pin NetCrypto 1.7.1.

| Repository | Use | Protects |
|---|---|---|
| net-did | did:key and did:peer accept all eight key types; did:webvh is Ed25519 only; did:ethr uses secp256k1 with Keccak-256 | Authenticity of long-lived identifiers |
| didcomm-dotnet | `IKeyStore.DeriveSharedSecretAsync` on X25519, P-256, P-384, P-521 for ECDH-ES and ECDH-1PU; signing through `ISigner` | **Confidentiality of messages**, which pass through third-party mediators; authenticity |
| zcap-dotnet | `ISigner` on Ed25519, P-256, P-384, secp256k1 | Authenticity of capability delegation chains |

The one confidentiality use is DIDComm key agreement. That is the path exposed to
record-now, decrypt-later.

### Actions 2 and 3 — Transport and roots of trust

The library runs no TLS service and operates no certificate authority. The nearest real
surfaces were checked instead.

- **Transport used by build and release.** Every endpoint negotiated TLS 1.2 or 1.3. None
  meets a CNSA profile: server keys are RSA-2048 or ECDSA P-256, and most default to X25519.
  Three already offer a hybrid with ML-KEM-768. The use is authenticity of downloads, so
  record-now, decrypt-later does not apply. One fetch is plain HTTP (the Ubuntu package for
  the arm64 cross-compiler) and is authenticated by apt's signed metadata.
- **Roots the published package depends on.** nuget.org's repository signature: RSA-3072
  leaf, RSA-4096 DigiCert intermediate and root with SHA-384, a SHA-256 content digest, and a
  SHA-256 timestamp chain. The leaf certificate expires 2027-05-18. All of it is chosen by
  nuget.org and DigiCert, not by the owner.

### Findings

Severity is my own, normalized across the six agents. "Verified" says how the claim was
checked independently of the agent that reported it. Source letters refer to the agents.

#### Exploitable today, or one step from it

| # | Severity | Finding | Action | Verified |
|---|---|---|---|---|
| 1 | High | The newest tag, `v1.7.1`, builds zkryptium 0.6.1, which accepts forged BBS proofs. `CHANGELOG.md:78-96` describes the fix under `[1.8.0] - 2026-11-28` and tells consumers to upgrade, but no `v1.8.0` tag exists locally or on the remote, and `release.yml:23-25` publishes only from a `v*` tag. 40 commits sit on `main` after the tag. net-did, didcomm-dotnet and zcap-dotnet pin 1.7.1. | 5, 1 | By me: tag lists, `git show v1.7.1:native/zkryptium-ffi/Cargo.lock`, `strings` on the five binaries in the cached 1.7.1 package, downstream pins. Not checked: the nuget.org listing. |
| 2 | High | One pushed `v*` tag publishes to nuget.org. The publish job has no `environment:` gate and no check of which commit the tag points at, and the release workflow runs no tests (`release.yml:220-262`). | 4 | By reading the workflow. Tag rulesets and the nuget.org policy are not visible from a checkout. (C-1) |
| 3 | Medium | The native BBS library is resolved by bare name with no search-path restriction and no integrity check (`ZkryptiumNative.cs:12-18`, `DefaultBbsCryptoProvider.cs:50-76`). When it is absent from the application folder, the working directory is searched and the provider then reports BBS as available. Whatever library loads decides the result of every BBS verification. The precondition is narrow: a deployment without the native payload (the supported BBS-absent mode, or a platform outside the five) and write access to the working directory. | 4 | By me on macOS, using the genuine library: `IsAvailable` changed from `False` to `True` on the working directory alone. Windows and Linux not tested. (F-1) |
| 4 | Medium | All five GitHub Actions are referenced by mutable tag, including in the job that holds publish rights. | 4 | By reading. (C-2) |
| 5 | Medium | A consumer cannot authenticate the package or tie a binary to a source commit. The only signature is nuget.org's repository signature. There is no publisher signature, provenance attestation or SBOM; the native binaries carry no commit id and are unsigned or ad hoc signed; a rebuild from the tag is the same size but not bit-identical. | 4, 3 | Signature type by me (`dotnet nuget verify` on 1.7.1). Rebuild comparison by agent C, osx-arm64 only. (C-3, C-4, C-9, F-2) |

#### Post-quantum posture

| # | Severity | Finding | Action | Verified |
|---|---|---|---|---|
| 6 | High, strategic | No CNSA 2.0 key establishment or signature algorithm exists in the library. Not exploitable classically. Key agreement output recorded today can be decrypted later, and that output protects DIDComm messages downstream. Signatures and long-lived keys become forgeable once a quantum computer exists. | 1, 5 | Three agents independently; `KeyType.cs` and `ICryptoProvider.cs` read by me. (A-1, D1) |
| 7 | Medium | No backend the library ships offers ML-KEM-1024 or ML-DSA-87 on all five target platforms. The .NET 10 types report unsupported on macOS (two of the five). libsodium stops at ML-KEM-768. BouncyCastle 2.6.2 and later cover all platforms but are barred from `src/` by `Directory.Packages.props:27`. | 5 | Probed on macOS by three agents. Windows and Linux are from Microsoft's documentation, which lists Windows as "Windows 11 Insiders (Latest)". (D2, B-5) |
| 8 | Medium | Nothing is shaped like a key encapsulation mechanism, and a consumer cannot add a key type through the documented seam. The reference store caps key-agreement input at 256 bytes (`CapableInMemoryKeyStore.cs:64`) and aliases at 512. No multicodec or JWK encoding exists for the two algorithms. All of this is additive: nothing in `PublicAPI.Shipped.txt` has to change. | 5 | Bounds read by me; the rest by agent probe. (D3, D4, D12, D13, B-7) |
| 9 | Medium | No algorithm policy exists anywhere. An application that intends to accept only P-384 has no way to enforce that inside the library, and `JwkConverter` ignores `alg`, `use` and `key_ops`. The advisory's "configure the product to exclusively use the approved profile" cannot be done. | 5, 6 | By me: a P-256 JWK declaring `alg: ES384` imports as P256. No policy-like member in the public API files. (E-1, D9, E-8) |
| 10 | Medium | The library emits no record of which algorithm ran. No logging, event source, activity source or meter exists. | 6 | Grep by me over `src/NetCrypto`: none. Agent E ran 53 operations under listeners: nothing. (E-2) |
| 11 | Medium | Replacing `ICryptoProvider` is the one restriction mechanism the design names, and it does not cover recoverable signing, BBS, key generation, or the static helpers. | 5 | By reading: the three `SignDigestAsync` implementations call static `Secp256k1Recoverable.Sign` directly. (E-3) |
| 12 | Low to medium | Three parameters are fixed to non-approved values. `KeyAgreement` is X25519 with HKDF-SHA-256 and empty salt and info. `ConcatKdf` is SHA-256 only, which RFC 7518 fixes for JOSE but which leaves no SHA-384 option on P-384. BBS has one ciphersuite, pairing-based, with no post-quantum counterpart in any backend. | 5 | Source read by me. (A-2, A-3, D5, D6, D8) |
| 13 | Low | README, samples and doc comments lead a reader to non-approved algorithms and never label approval status. The `ConcatKdf` doc example derives a 16-byte key for `"A128GCM"`, which no cipher in the library accepts. | 5 | Example read by me (`ConcatKdf.cs:15-25`). (A-4, D10) |
| 14 | Low | Latent. Several `switch` discard arms treat an unknown `KeyType` as valid or as a 32-byte key, so a new member would pass silently. `default(KeyType)` is Ed25519. | 5 | `KeyTypeExtensions.cs:160-161` read by me; the rest by agent probe. (D7, D11) |

#### Key-use hygiene and trust boundaries

| # | Severity | Finding | Action | Verified |
|---|---|---|---|---|
| 15 | Low | `SignDigestAsync` on a secp256k1 key is not an advertised capability, yet it works, and its output for `SHA-256(m)` is a valid `es256k` signature over `m`. This is inherent in signing a raw digest; the gap is that the capability contract (README rule 1, `KeyStoreCapabilities.cs:31-37`) says an unadvertised operation must fail. Agent E rated it medium. I lowered it because an in-process caller holding the store can call `SignAsync` anyway; it matters for a store that authorizes per operation, for which this store is the model. | 6 | Reproduced by me. (E-4) |
| 16 | Low | Nothing binds a key to one purpose. The same scalar signs and agrees on each NIST curve, and the store returns the raw shared secret for a caller-chosen point on a signing key. One `Bls12381G2` key works under plain BLS and BBS. No break was shown; the two signature kinds cannot be confused by a verifier. | 1, 6 | Agent probes (two agents agree on BLS). (E-5, F-3) |
| 17 | Low | `KeyStoreSigner.SignAsync` has no identity check. After an alias is deleted and re-created, a live signer still advertises the old key and emits signatures made with the new one. NFR-6's second acceptance criterion reads generally; PRD FR-7b rule 3 says the defense exists only on the recoverable path. `CapableInMemoryKeyStore.CreateSignerAsync` returns an alias-bound signer, so it does not benefit from `KeyInstanceId`. | 6 | Reproduced by me on `InMemoryKeyStore`. (E-6) |
| 18 | Low | On the legacy paths a substituted provider's output is returned unchecked, and the capable store accepts an all-zero ECDH result from a provider (length check only). The provider is in the trusted base. | 6 | Agent probe. (E-7) |
| 19 | Low | `JwkConverter` does not check the length of Ed25519 and X25519 keys on import or export, which NFR-3 requires. Its doc comment (`JwkConverter.cs:83`) says these curves carry no off-curve points, which is not true of Ed25519. Use of such a key fails closed. | 6 | Reproduced by me: a 16-byte `x` is accepted as Ed25519. (A-6, E-8, E-10) |
| 20 | Low | Several encodings resolve to one key or signature: six multibase bases, JWK coordinates with a trimmed or zero-extended value, hybrid secp256k1 keys in `Verify`, and ECDSA DER integers without sign padding. The `Verify` documentation names only S and n−S. | 6 | Agent probe, macOS only. (E-9) |

#### Dependencies and build hygiene

| # | Severity | Finding | Action | Verified |
|---|---|---|---|---|
| 21 | Low | The pinned Nethermind.Crypto.Bls 1.0.5 is unlisted on nuget.org; the only listed version is 0.3.17.15. Scanners say nothing about it, and the blst revision inside cannot be stated. | 1, 5 | By me from the public registry listing. (B-1) |
| 22 | Low | `Cargo.lock` pins `sha2` 0.11.2, yanked upstream on 2026-11-30. The defect behind the yank does not affect the five shipped targets. | 5 | `cargo audit` run by me. (B-2) |
| 23 | Low | No workflow runs `cargo audit`. The release pack step has no `-warnaserror`, so a known-vulnerable NuGet package would only warn at release time. | 5, 6 | Grep of the workflows by me. (B-3) |
| 24 | Low | Runner images, the SDK patch level and NuGet restore content float; there is no `global.json` or `packages.lock.json`. `README.md:402-404` says "pinned sources". Agent C lists six statements in README, PRD and the native README that the workflows do not bear out. | 2, 4 | By reading for the pins; the six statements by agent C. (B-4, C-7, C-11) |
| 25 | Low | `SHA256SUMS.txt` is unsigned, produced by the job it describes, uses SHA-256, and its package line cannot match the file nuget.org serves because nuget.org adds its signature afterwards. No digest is carried between jobs. | 4 | By reading the workflow; the hash mismatch by agent C. (C-5, C-6) |
| 26 | Low | Release tags and the owner's commits are unsigned. | 4 | `git tag -v v1.7.1` by me. (C-8) |
| 27 | Informational | AEAD nonces are caller-supplied with no generating overload and no documented per-key limit. Both KDFs accept an empty secret. `README.md:179` lists raw X25519 ECDH under the wrong backend. Issue #61 is still present at this commit and is tracked. | 5 | Agent probes. (A-5, A-7, A-8) |

### Mitigation plan (the shape the advisory's action 6 asks for)

| Product | Affected algorithm | Criticality | Path forward |
|---|---|---|---|
| Published package 1.7.1 | BBS proof verification (zkryptium 0.6.1) | Highest: forged credentials verify | Confirm whether 1.8.0 was published. If not, tag and release, then move the three downstream pins. |
| Release pipeline | Publishing credentials and build inputs | High: a substituted cryptography library | Environment with a required reviewer on the publish job, the same environment in the nuget.org policy, a `v*` tag ruleset, actions pinned by commit, a provenance attestation, digests carried between jobs. |
| Native BBS loading | Library resolution | Medium | Resolve by absolute path under the application base with an import resolver; consider a pinned hash; until then, document that BBS-absent deployments must not run from a writable working directory. |
| DIDComm key agreement (X25519, P-256, P-384, P-521) | ECDH | High: the confidentiality path | Interim: P-384 with HKDF-SHA-384 and AES-256, available now. Target: ML-KEM-1024, alone or hybrid with P-384. Needs a KEM interface, a store operation, and a backend decision for macOS. |
| Identity and credential signatures (Ed25519, P-256, secp256k1) | EdDSA, ECDSA | Medium: authenticity of long-lived identifiers | Interim: ECDSA P-384 with SHA-384. Target: ML-DSA-87. did:webvh (Ed25519 only) and did:ethr (secp256k1) are bound by their method specifications. |
| BBS and BLS12-381 | Pairing-based | Medium, no upgrade path | Record as not upgradable: no approved or post-quantum scheme offers the same selective disclosure. Make registration opt-in under an approved profile; label it in the README. |
| `KeyAgreement`, `ConcatKdf` | X25519, SHA-256 | Low | Mark `KeyAgreement` as legacy; add a `ConcatKdf` overload taking SHA-384 or SHA-512; correct the 128-bit example. |
| Whole library | Algorithm selection and detection | Medium | An algorithm policy honored by providers, importers and stores, with a P-384, SHA-384, AES-256 preset; an event source or meter tagged with operation, algorithm and outcome. |
| Dependencies | blst, `sha2` | Low | Evaluate Nethermind.Crypto.Bls 0.3.17.15; move `sha2` to 0.11.3; add `cargo audit` to both workflows. |

### Not checked

- Whether NetCrypto 1.8.0 is on nuget.org. Asking would put the package name in a request to
  an outside service; the owner can confirm directly.
- GitHub settings (tag and branch rulesets, environments, who has write access) and nuget.org
  settings (the Trusted Publishing policy's scope, leftover API keys).
- Linux and Windows. Every probe ran on macOS arm64. This matters most for native library
  loading (finding 3), ECDSA DER handling (finding 20), and platform post-quantum support
  (finding 7).
- A real ML-KEM-1024 or ML-DSA-87 run through the .NET types, which report unsupported here.
- `dataproofs-dotnet`, where the DIDComm encryption envelope is assembled.
- Timing behaviour, and the internals of blst and libsodium beyond version strings and exports.

## Review

### How the audit was run

- Branch `docs/cnsa-pqc-readiness-audit` created before the first edit. No file under `src/`,
  `tests/`, `samples/` or `.github/` was changed.
- Six agents ran in parallel, each on a private copy of commit `964d0a2` under the session
  scratch directory, with a native library built from the committed `Cargo.lock`
  (`cargo build --release --locked`, zkryptium 0.9.0). Each wrote and ran probes against the
  built assembly. Wall-clock time per agent was 11 to 21 minutes; all reached every item in
  their brief.
- No Workflow was launched (AGENTS.md §2a: opt-in only).

### Verification done independently of the reporting agent

| Claim | How it was re-checked | Result |
|---|---|---|
| Fix for the BBS forgery is unreleased (1) | `git tag -l`, `git ls-remote --tags origin`, lockfile at the tag, `strings` on the five published binaries, downstream `Directory.Packages.props` | Confirmed, except the nuget.org listing |
| Tag-triggered publish with no gate (2) | Read `release.yml`; grep for `environment:` and test steps | Confirmed |
| Native library found through the working directory (3) | Published a console app without the native payload; ran it from two working directories, one holding the genuine library | Confirmed on macOS |
| Repository signature only (5) | `dotnet nuget verify --all` on a copy of the cached 1.7.1 package | Confirmed |
| `KeyAgreement` and `ConcatKdf` fixed parameters (12) | Read `DefaultCryptoProvider.cs:67-88`, `ConcatKdf.cs:1-40` | Confirmed |
| JWK `alg` ignored (9); OKP length not checked (19) | Own probe through `JwkConverter` | Confirmed |
| Digest signing yields a valid `es256k` signature (15) | Own probe | Confirmed; severity lowered |
| Stale signer after alias re-creation (17) | Own probe; read `KeyStoreSigner.cs` and PRD FR-7b rule 3 | Confirmed; partly acknowledged by the PRD |
| Swap seam bypassed (11) | Read the three `SignDigestAsync` call sites | Confirmed |
| No telemetry, no policy surface (9, 10) | Grep of `src/NetCrypto` and the public API files | Confirmed |
| Yanked `sha2` (22); unlisted BLS package (21) | `cargo audit`; public registry listing | Confirmed |

Severity changes from the agents' ratings: finding 3 from high to medium (narrow
precondition); finding 15 from medium to low (reason in the table); the "no post-quantum
algorithm" fact was rated medium by one agent and high by another and is reported as high,
strategic.

### Attacks that found nothing

- **Weak parameters.** AES-128 and AES-192, truncated or oversized tags, other nonce and IV
  sizes, HKDF with MD5, SHA-1 or SHA-3: all rejected.
- **Legacy algorithms.** RSA, DSA, finite-field DH, SHA-1, MD5, 3DES and "oct" JWKs are not
  reachable; confirmed from the assembly's type references and by JWK probes.
- **Key establishment.** All seven small-order X25519 peer keys are refused, with no all-zero
  or predictable secret. On P-256, P-384 and P-521, off-curve points, twist points, infinity
  and out-of-range coordinates are refused.
- **Signatures.** 0 of 176 Ed25519 forgeries with small-order components accepted.
  Non-minimal, BER and trailing-byte ECDSA DER encodings rejected. An ECDSA hash downgrade by
  argument is not possible. Identity BLS keys and signatures do not verify.
- **Key store request API.** Unadvertised identifiers, case and whitespace variants, Unicode
  look-alikes, and identifiers for another key type are all refused as `Unsupported`.
- **Multicodec and JWK.** Unknown codes, non-minimal varints, points named under another
  curve, and non-canonical base64url are rejected.
- **Native boundary.** No out-of-bounds read, crash or process abort was reached through the
  public managed API. Panics are caught at the boundary. The Rust secret key is zeroized on
  drop. Randomness for BBS proofs is an OS-seeded generator.
- **Workflows.** No `pull_request_target`, stored secret, cache or script-injection path. All
  69 crates are hash-pinned and built with `--locked`.

### Limits of this audit

- The yardstick is the CNSA profile for national security systems, as printed in the
  advisory. Whether it binds this library's consumers is the owner's decision. Several
  non-approved algorithms are required by the specifications the library serves (did:key,
  DIDComm, JOSE, `bbs-2023`, EVM).
- Findings rest on one platform. See "Not checked".
- Nothing was fixed. Findings 1 to 5, 17 and 19 are the ones I would turn into issues first.

