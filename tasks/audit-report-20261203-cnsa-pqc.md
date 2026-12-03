# NetCrypto audit report: NSA advisory "Immediate Actions to Push Toward Post-Quantum"

| | |
|---|---|
| Date | 2026-12-03 |
| Audited commit | `964d0a2` on `main` (version 1.8.0 in `Directory.Build.props`) |
| Advisory | NSA Cybersecurity Advisory PP-26-4956, December 2026, version 1.0 |
| Platform the probes ran on | macOS arm64, .NET SDK 10.0.404 |
| Evidence, inventory tables and verification record | [`todo20261203-085430-cnsa-pqc-audit.md`](todo20261203-085430-cnsa-pqc-audit.md) |

This report explains what the audit found and what each finding means for the library and
the people who depend on it. The companion file above holds the full inventory, the 27
findings in table form, and how each was verified. Finding numbers are the same in both.

## 1. The short version

1. **A security fix you have already written has not reached your users.** The newest
   release tag is `v1.7.1`. It contains a version of the BBS library that accepts forged
   proofs. The fix is on `main`, but no `v1.8.0` tag exists, and the release workflow only
   publishes from a tag. This is the only finding that is exploitable against a published
   package today.
2. **The path from your repository to a consumer's machine depends on one credential and
   offers the consumer little to check.** One pushed tag publishes to nuget.org with no
   approval step, and nothing ties a shipped binary to the source it was built from.
3. **Nothing in the library resists a quantum computer, and that is not something a version
   bump can fix.** No algorithm here is broken today. The exposure is to the future, and for
   encrypted DIDComm messages it starts now, because ciphertext can be recorded today and
   decrypted later.
4. **The library gives an application no way to say "only these algorithms" and no record
   of which algorithm ran.** Those are the two things the advisory asks an organization to
   be able to do.
5. **The cryptographic code itself held up.** No forgery, key recovery, predictable shared
   secret, memory-safety fault or process crash was found at this commit.

## 2. How to read this report

### What the advisory asks, and how it applies to a library

The advisory is written for organizations that run networks. It lists six actions. A library
runs no network service, so each action was mapped to its nearest real counterpart here.

| Advisory action | What it means for NetCrypto |
|---|---|
| 1. Inventory where cryptography is used | List every algorithm the library offers, its parameters, and every dependency at its exact version |
| 2. Move TLS services to TLS 1.3 with approved profiles | The library has no TLS. The check was on the connections that restore, build and release rely on |
| 3. Stand up post-quantum certificate authorities | The library runs none. The check was on which certificates the published package depends on |
| 4. Replace certificates and code signing | What is signed in a release, by whom, and what a consumer can verify |
| 5. Update software to enable post-quantum algorithms, and leave no other defaults in place | What the platform already offers, what blocks the library from offering it, and which choices the library makes for the caller |
| 6. Triage what cannot be fixed, and detect weak cryptography still in use | Ways a weaker algorithm ends up being used, and whether an application can restrict or observe that |

### What "not approved" means in this report

The advisory measures against two lists published for United States national security
systems:

- **CNSA 2.0** is the target. For asymmetric cryptography it contains only post-quantum
  algorithms: ML-KEM-1024 for establishing keys and ML-DSA-87 for signatures. It also
  contains AES-256 and SHA-384 or SHA-512.
- **CNSA 1.0** is the older, classical list, accepted as an interim step: elliptic-curve
  cryptography on curve P-384, SHA-384, AES-256, and RSA or Diffie-Hellman at 3072 bits or
  more.

"Not approved" means "not on these lists". It does **not** mean broken. Ed25519, X25519,
P-256 and secp256k1 are sound against every attacker that exists today, and several of them
are required by the specifications this library serves (did:key, DIDComm, JOSE, the W3C
`bbs-2023` cryptosuite, Ethereum). Whether the national-security profile binds your consumers
is your decision. The audit reports the label; it does not treat the label as a defect.

### Two kinds of quantum exposure

Every elliptic-curve and pairing-based scheme, on any curve and at any size, can be broken
by a sufficiently large quantum computer. P-384 is no exception, which is why CNSA 1.0 is
only an interim list. The consequence depends on what the algorithm protects:

- **Confidentiality (key agreement).** An attacker can record encrypted traffic today and
  decrypt it once a quantum computer exists. The exposure therefore begins now, for any
  message that must stay secret for years.
- **Authenticity (signatures).** A signature can only be forged once the quantum computer
  exists. The exposure begins later, and it applies to signatures and keys that are still
  relied on at that time, such as long-lived identifiers.

### Severity and verification

- **High**: exploitable against a published artifact now, or one stolen credential away
  from a substituted package. One finding is marked "high, strategic": it cannot be
  exploited today but shapes everything else.
- **Medium**: a real weakness with a narrow precondition, or a missing control the advisory
  asks for.
- **Low**: a defect or gap with no demonstrated attack.

Every finding at medium or above was re-checked by a second, independent means: by reading
the cited code, by repeating the check with a separate program, or both. Section 7 says
which.

## 3. What the findings mean

### 3.1 The fix for forged BBS proofs has not been released (finding 1, high)

**What was found.** `CHANGELOG.md` has an entry `[1.8.0] - 2026-11-28` whose first line
reads "BBS: forged proofs no longer verify. Every earlier version accepts them — upgrade."
But:

- no `v1.8.0` tag exists locally or on the remote; the newest is `v1.7.1`, with 40 commits
  on `main` after it;
- `.github/workflows/release.yml` publishes only when a `v*` tag is pushed;
- all five native binaries inside the published 1.7.1 package contain zkryptium 0.6.1, the
  affected version;
- net-did, didcomm-dotnet and zcap-dotnet all pin NetCrypto 1.7.1.

**What it means.** By the project's own description, an application that verifies BBS
proofs with 1.7.1 or earlier can be shown a proof that passes verification with no genuine
signature behind it, for disclosed content of the presenter's choosing. A second entry in
the same section (a disclosed message presented under another message's index) is also
fixed only on `main`. The `[Unreleased]` section adds two more security changes that have
not shipped either: validation of BLS public keys on import, and a cap on the work one
proof verification can cause.

The changelog tells readers to upgrade to a version that, as far as the repository shows,
they cannot yet install. Anyone verifying BBS proofs through the published package remains
exposed until a release is cut.

**What limits it.** Only BBS proof verification is affected. Signing, and every other
algorithm, is not. I did not establish whether any of the three sibling repositories
verifies BBS proofs.

**What I could not confirm.** Whether 1.8.0 is on nuget.org. Checking would have put the
package name in a request to an outside service. If it was published some other way, this
finding falls away. You can confirm in seconds.

**What to do.** Confirm the nuget.org listing. If 1.8.0 is absent, tag and release, then
move the three downstream pins. The changelog already carries a stop-gap for verifiers that
cannot upgrade at once.

### 3.2 Who can publish, and what a consumer can check (findings 2, 4, 5, 25, 26)

**What was found.**

- **Publishing (finding 2, high).** The release workflow runs on any tag beginning with `v`,
  on any commit, using the workflow file from that commit. The job that publishes has no
  approval gate, and the release workflow does not run the test suite.
- **Actions (finding 4, medium).** All five GitHub Actions are referenced as
  `name@v4` or `name@v1`. Those are labels the action's owner can move.
- **Verification by consumers (finding 5, medium).** The package carries only nuget.org's
  own signature. There is no signature from you, no build-provenance attestation and no
  software bill of materials. The native binaries carry no commit identifier and are
  unsigned, or signed without an identity. A rebuild from the tag produced a file of the
  same size but different bytes.
- **Checksums (finding 25, low).** `SHA256SUMS.txt` is produced by the same job it
  describes, is not signed, and its package line cannot match the file nuget.org serves,
  because nuget.org adds its signature afterwards.
- **Tags and commits (finding 26, low).** Release tags and your own commits are unsigned.

**What it means.** Three separate things, each worth stating plainly:

1. *One credential is enough to publish.* Anyone holding a credential that can push a tag
   (your token or SSH key, a collaborator, an installed application) can publish a package
   under the NetCrypto name. No second person and no approval step stands in the way. For a
   cryptography library, a substituted package means leaked keys or accepted forgeries in
   everything built on it.
2. *Third-party code runs with your publish rights.* If the repository behind one of those
   five actions were compromised and its label moved, its code would run inside your publish
   job the next time you release, without anyone touching your repository.
3. *A substitution could not be detected afterwards.* nuget.org's signature says "this
   account uploaded these bytes". It does not say "these bytes were built from this commit".
   If a native binary were swapped during the build, nobody, including you, would have a
   way to tell.

**What is already right.** Publishing uses short-lived credentials obtained through OIDC, so
no long-lived secret sits in the repository. Workflow permissions are least-privilege. The
Rust dependencies are pinned by hash and built with `--locked`. Pull requests from forks
cannot reach any credential.

**What I could not see.** GitHub settings (rules restricting who may create `v*` tags,
environments) and nuget.org settings (the scope of the publishing policy). A tag rule may
already narrow finding 2.

**What to do.** These are configuration changes, not code:

- Add an `environment:` with a required reviewer to the publish job, and name the same
  environment in the nuget.org publishing policy.
- Restrict creation of `v*` tags with a ruleset.
- Pin each action to a full commit hash.
- Add a build-provenance attestation for the package and each native binary.
- Carry file digests from the job that builds to the jobs that pack and publish.

### 3.3 Which native library gets loaded (finding 3, medium)

**What was found.** The BBS native library is requested by bare name
(`src/NetCrypto/Native/ZkryptiumNative.cs:12`), with no restriction on where the operating
system may look for it and no check of the file that loads. When the library is not in the
application folder, the operating system looks elsewhere. On macOS that includes the
process's working directory. I confirmed the mechanism with the genuine library: the same
program reported BBS unavailable from one directory and available from another, with
nothing else changed.

**What it means.** The library deliberately supports running without the native payload:
BBS then reports itself unavailable, which is a safe failure. This finding turns that safe
failure into trust in whatever file with the right name is found first. Since the loaded
library answers every BBS verification, a file placed in the working directory would decide
which signatures and proofs are accepted.

**What limits it.** Two conditions must both hold. The deployment must lack the native
payload (the supported BBS-absent mode, or a platform outside the five the package ships
for), and someone must be able to write to the process's working directory. A normal
deployment on one of the five platforms, with the payload beside the application, is not
affected: the application folder is searched first. Windows and Linux were not tested. I
would expect Windows to behave similarly and Linux not to search the working directory, but
that is expectation, not evidence.

**What to do.** Load the library by absolute path under the application's base directory,
using an import resolver. Consider checking a pinned hash before reporting BBS as available.
Until then, document that a deployment without the native payload must not run from a
directory others can write to.

### 3.4 Quantum exposure (findings 6, 7, 8, 12)

**What was found.**

- **No post-quantum algorithm (finding 6, high, strategic).** Every key-agreement and
  signature algorithm in the library is elliptic-curve or pairing-based.
- **No single backend covers all platforms (finding 7, medium).** .NET 10 includes ML-KEM
  and ML-DSA, but they report "not supported" on macOS, which is two of the five platforms
  the package ships for. Microsoft's documentation lists Windows support as "Windows 11
  Insiders". libsodium stops at ML-KEM-768. BouncyCastle 2.6.2 and later covers every
  platform, but the repository currently forbids it under `src/`.
- **The interfaces assume Diffie-Hellman (finding 8, medium).** ML-KEM is a key
  encapsulation mechanism: the sender uses the recipient's public key to produce a
  ciphertext and a secret, and the recipient recovers the secret from the ciphertext.
  `DeriveSharedSecret` cannot express that, and neither can the key-store interfaces. The
  reference key store also caps key-agreement input at 256 bytes; an ML-KEM-1024 ciphertext
  is 1568.
- **Three fixed parameters (finding 12, low to medium).** `KeyAgreement` is always X25519
  with HKDF-SHA-256. `ConcatKdf` is always SHA-256. BBS has one ciphersuite.

**What it means.**

*For confidentiality, the exposure is current.* The one place the library's key agreement
protects secrecy downstream is DIDComm, and DIDComm messages travel through third-party
mediators, where they can be recorded. A message encrypted today that must stay secret for
ten years is at risk if a capable quantum computer appears within ten years.

*For signatures, the exposure is deferred but long.* A did:key identifier **is** a public
key, so it cannot be rotated to a new algorithm; the identifier itself would have to be
replaced. Capability delegation chains and did:webvh update keys have the same long life.

*Some of it cannot be fixed by you.* BBS has no post-quantum equivalent that offers the same
selective disclosure, in any library. did:webvh is Ed25519 by specification and did:ethr is
secp256k1 by specification. The advisory's sixth action is written for exactly this: record
these as not upgradable, with a plan, instead of treating them as failures.

*Nothing has to break to add post-quantum algorithms.* No shipped public signature needs to
change. The work is additive: new key types, a new interface for key encapsulation, a new
key-store operation, and encodings. The hard decision is the backend for macOS.

*Size will be felt.* An ML-DSA-87 public key is 2592 bytes and a signature 4627. A did:key
built from one is about 3,550 characters, which exceeds the reference store's 512-byte alias
limit.

**An interim step that works today.** With no code change, a consumer can already assemble a
chain that is entirely CNSA 1.0: P-384 key agreement, HKDF with SHA-384, AES-256 key wrap,
AES-256-GCM, and ECDSA P-384 with SHA-384. The audit ran it end to end. It does not resist a
quantum computer, but it is the interim profile the advisory names. Two things stand in its
way in practice: `ConcatKdf` cannot use SHA-384, so a JOSE-conformant ECDH-ES flow on P-384
still hashes with SHA-256; and nothing in the documentation shows this chain.

**What to do.** Publish the P-384, SHA-384, AES-256 profile as documentation and a sample
now. Add a `ConcatKdf` overload that takes SHA-384 or SHA-512. Then plan ML-KEM-1024 first,
because confidentiality is the exposure that has already started, and ML-DSA-87 second.

### 3.5 Control and visibility (findings 9, 10, 11, 13, 14)

**What was found.**

- **No policy (finding 9, medium).** No option, allow-list or configuration anywhere in the
  library restricts which algorithms are accepted. `JwkConverter` ignores a key's declared
  `alg`, `use` and `key_ops`: a P-256 key that declares `alg: ES384` is imported as P-256.
- **No telemetry (finding 10, medium).** The library emits no log, event, trace or metric.
- **The replacement seam has gaps (finding 11, medium).** The design's stated route to
  custom behaviour is to register your own `ICryptoProvider`. Recoverable secp256k1 signing,
  BBS, key generation and the static helpers do not go through it.
- **Documentation (finding 13, low).** The README quick start, most samples and several doc
  comments lead with Ed25519, P-256, X25519 and SHA-256 and never say which choices are on
  an approved list. One example derives a 128-bit key for `A128GCM`, which no cipher in the
  library accepts.
- **Unknown key types (finding 14, low).** A few `switch` statements treat a key type they
  do not recognize as valid, so a key type added later could pass through them unchecked.

**What it means.** The type of key a verifier ends up using is decided by data the other
party controls: the curve named in a JWK, or the prefix of a multibase key. If your
application means to accept only P-384 and is handed an Ed25519 key with a valid Ed25519
signature, the library verifies it and returns `true`. Nothing was forged; the application
simply has to check the key type itself, every time, at every entry point.

That is a common design for a library of primitives. It is also exactly what the advisory's
fifth action says not to leave in place ("configure the product to exclusively use the
approved cryptography profile"), and the sixth action's request for detection cannot be met
at all: an operator cannot learn from the library whether anything still uses P-256.

Finding 11 matters because it closes the obvious workaround. A team that writes a
"P-384 only" provider and registers it would reasonably believe the restriction holds
everywhere. It does not.

**What to do.** Add an algorithm policy that the providers, the import functions and the key
stores all honor, with a ready-made P-384, SHA-384, AES-256 preset. Add an event source or
meter that records operation, algorithm and outcome. Label approval status in the README
table.

### 3.6 Key-use and trust-boundary defects (findings 15 to 20, all low)

None of these gave an attacker a forgery or a key. Each is a place where the code does less
than its own contract says, or where a safe habit is left to the caller.

- **Digest signing is an unlisted capability (15).** `SignDigestAsync` signs any 32 bytes
  with a secp256k1 key. Because an ES256K signature is a signature over the SHA-256 of the
  message, whoever may request digest signatures can obtain a valid message signature. That
  is inherent in signing raw digests, which Ethereum requires. The gap is that the
  capability list does not mention the operation, while the contract says an unlisted
  operation must fail. Someone building a hardware-backed store from this model could
  expose it without realizing it grants full signing rights on that key.
- **Keys are not bound to one purpose (16).** The same private key can sign and perform key
  agreement on the NIST curves, and one BLS key works for plain BLS and for BBS. No attack
  was shown, and a verifier cannot confuse the two signature kinds. Using one key for two
  purposes is discouraged because a flaw in one use can then expose the other.
- **A signer can outlive its key (17).** If an alias is deleted and re-created with a
  different key, an existing `KeyStoreSigner` keeps announcing the old public key while
  signing with the new one. The signature will not verify under the announced key, so the
  result is a visible failure, not a forgery. But NFR-6 says a stale handle must throw, and
  on the ordinary signing path it does not.
- **Provider output is trusted on the older paths (18).** The older `IKeyStore` methods
  return whatever a replaced provider produced, unchecked, and the newer store accepts an
  all-zero key-agreement result from a provider. This only matters if the provider itself
  is faulty or hostile.
- **A JWK length check is missing (19).** `JwkConverter` accepts an Ed25519 or X25519 key of
  any length, which NFR-3 requires it to reject. Using such a key fails later, safely. A
  doc comment also claims these curves have no invalid points, which is not true of
  Ed25519.
- **One key, several spellings (20).** The same key or signature can be written several
  ways: six multibase encodings, JWK coordinates with a trimmed or padded value, and ECDSA
  signatures with an unusual integer encoding. This matters only to code that compares keys
  or signatures as text or bytes, for example a block-list or a replay cache.

Findings 17 and 19 are the two I would fix first: both are small, both contradict a written
requirement, and I reproduced both.

### 3.7 Dependencies and build hygiene (findings 21 to 24, 27)

- **The BLS package version is unlisted (21, low).** `Nethermind.Crypto.Bls` 1.0.5 has been
  hidden on nuget.org by its publisher; only `0.3.17.15` is listed. Restores still work,
  but the tools that report outdated packages stay silent, and the exact revision of the
  underlying blst library cannot be stated. It means your pairing backend sits on a line
  its publisher has withdrawn, without any tool telling you.
- **A yanked Rust crate (22, low).** `sha2` 0.11.2 was withdrawn by its authors two days
  after the lockfile last changed. The bug behind the withdrawal affects processor targets
  you do not ship. Builds still work. Moving to 0.11.3 is routine.
- **No advisory scan for Rust in CI (23, low).** Nothing runs `cargo audit`, and the release
  pack step would only warn about a known-vulnerable NuGet package.
- **Some inputs float (24, low).** Runner images and the SDK patch level are not pinned, and
  there is no NuGet lock file. The README says "pinned sources", and six statements across
  the README, the PRD and the native README claim more than the workflows do.
- **Smaller notes (27, informational).** The AEAD functions take a caller-supplied nonce
  and offer no variant that generates one. For AES-GCM, reusing a nonce under one key is
  catastrophic, so a generating overload would remove a sharp edge. Both KDFs accept an
  empty secret. One README row names the wrong backend.

No scanner reports a known vulnerability against any pinned version.

## 4. What is in good shape

- **Symmetric cryptography.** AES-GCM, AES key wrap and AES-CBC-HMAC accept 256-bit keys
  only. Shorter keys, truncated tags and other nonce sizes are rejected.
- **No legacy algorithms.** RSA, DSA, classic Diffie-Hellman, SHA-1, MD5 and 3DES cannot be
  reached through the library.
- **Key agreement.** Weak X25519 peer keys are refused, with no predictable secret. Invalid
  points on the NIST curves are refused.
- **Signature verification.** No forged Ed25519, ECDSA or BLS signature was accepted in any
  of the attempts.
- **The newer key-store interface.** It refused every algorithm it does not advertise,
  including look-alike and differently-cased identifiers.
- **The native boundary.** No out-of-bounds read or crash was reached. Errors in the Rust
  code are caught before they cross into .NET. Secret keys are wiped on the Rust side.
- **Publishing credentials.** Short-lived, with no stored secret.

## 5. Recommended order of work

1. **Release the fix (finding 1).** Confirm the nuget.org listing; if 1.8.0 is absent, tag,
   release, and move the downstream pins.
2. **Gate publishing (findings 2 and 4).** Environment with a reviewer, tag ruleset, actions
   pinned by commit. Configuration only.
3. **Fix native loading (finding 3).** A small, contained code change.
4. **Publish the interim profile (findings 12 and 13).** Documentation, one sample, and a
   `ConcatKdf` overload.
5. **Close the two small contract gaps (findings 17 and 19).**
6. **Add provenance (finding 5).** Attestation, digests between jobs, a commit identifier in
   the native library.
7. **Design the policy and telemetry surface (findings 9 to 11).** This needs a design
   decision before code, since it touches the "single provider" posture in the concept
   document.
8. **Plan post-quantum support (findings 6 to 8).** ML-KEM-1024 first. Decide the macOS
   backend; that choice drives the rest.
9. **Housekeeping (findings 21 to 24).**

## 6. What this audit did not cover

- **Other platforms.** Every probe ran on macOS arm64. Native library loading, ECDSA
  signature parsing and platform post-quantum support may differ on Linux and Windows.
- **The nuget.org listing** for NetCrypto 1.8.0.
- **GitHub and nuget.org settings**, which are not visible from a checkout.
- **A real ML-KEM or ML-DSA run** through the .NET types, which are unsupported on this
  machine.
- **`dataproofs-dotnet`**, where the DIDComm encryption envelope is assembled.
- **Timing side channels**, and the internals of blst and libsodium beyond their versions.
- **Fixes.** Nothing was changed. This is a report of what exists.

## 7. All findings at a glance

"Checked" says how the finding was confirmed independently of the agent that first reported
it. "Reproduced" means a separate program was written and run for this report.

| # | Severity | Finding | Checked |
|---|---|---|---|
| 1 | High | Fix for forged BBS proofs is not in any tagged release | Tags, lockfile at the tag, published binaries; nuget.org listing not checked |
| 2 | High | One pushed tag publishes, with no approval gate and no tests | Read the workflow |
| 3 | Medium | Native library found through the working directory, with no integrity check | Reproduced on macOS |
| 4 | Medium | Actions pinned by mutable tag | Read the workflows |
| 5 | Medium | No publisher signature, provenance or reproducible build | Signature type reproduced; rebuild by one agent |
| 6 | High, strategic | No post-quantum key agreement or signature | Three agents; source read |
| 7 | Medium | No backend covers all five platforms for ML-KEM-1024 and ML-DSA-87 | Probed on macOS by three agents; other platforms from documentation |
| 8 | Medium | No interface for key encapsulation; store limits below post-quantum sizes | Limits read; rest by agent probe |
| 9 | Medium | No algorithm policy; JWK `alg` ignored | Reproduced |
| 10 | Medium | No telemetry of algorithm use | Searched the source |
| 11 | Medium | Replacing the provider does not cover all cryptography | Read the call sites |
| 12 | Low to medium | `KeyAgreement`, `ConcatKdf` and BBS fixed to non-approved parameters | Read the source |
| 13 | Low | Documentation leads with non-approved algorithms, unlabelled | Example read |
| 14 | Low | Unknown key types treated as valid in some `switch` arms | One site read; rest by agent probe |
| 15 | Low | Digest signing is an unlisted capability equivalent to message signing | Reproduced |
| 16 | Low | Keys not bound to one purpose | Two agents |
| 17 | Low | A signer keeps its old identity after its alias is re-created | Reproduced |
| 18 | Low | Provider output trusted on the older paths | Agent probe |
| 19 | Low | JWK import and export skip the length check for Ed25519 and X25519 | Reproduced |
| 20 | Low | Several encodings resolve to one key or signature | Agent probe, macOS only |
| 21 | Low | BLS package version unlisted; blst revision unknown | Public registry listing |
| 22 | Low | Yanked `sha2` in the Rust lockfile | `cargo audit` re-run |
| 23 | Low | No Rust advisory scan in CI; pack step only warns | Searched the workflows |
| 24 | Low | Floating build inputs; six documentation claims not borne out | Read; claims by one agent |
| 25 | Low | Checksum file unsigned and self-produced; no digests between jobs | Read the workflow |
| 26 | Low | Release tags and owner commits unsigned | `git tag -v` |
| 27 | Informational | Caller-supplied nonces, empty KDF secrets, one README error | Agent probe |
