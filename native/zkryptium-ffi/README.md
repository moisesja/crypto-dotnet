# zkryptium-ffi

C-ABI wrapper around [zkryptium](https://github.com/Cybersecurity-LINKS/zkryptium)'s BBS signature implementation (BLS12-381-SHA-256 ciphersuite, IETF draft-irtf-cfrg-bbs-signatures-10).

This crate compiles to a native shared library (`cdylib`) consumed by NetCrypto via P/Invoke.

The separate `bbs_nym_*` exports wrap BLS12-381 SHA-256 Per Verifier Linkability draft-05.
They use one nym scalar, an optional always-hidden holder message, and ordered issuer
disclosures. The proof framing accounts for the hidden blinding factor and nym in both
profiles. Work is bounded before proof verification. The separate probe resolves all six
exports before managed callers advertise the pseudonym capability.

## Error reporting

With ABI-valid buffers, all 18 exports report input-validation errors without
writing to stderr. Discard all outputs on failure.

| Status | Meaning |
|---|---|
| `0` | Success |
| `-1` | General failure, including a commitment length inconsistent with the profile |
| `-2` | Invalid commitment or commitment proof in `bbs_holder_binding_sign` or `bbs_nym_sign` |
| `-3` | Invalid issuer secret scalar in either signing export above |
| `-4` | Invalid issuer entropy in `bbs_nym_sign` |

The crate requires the unwind panic strategy at compile time. It keeps its
default Rust panic hook to retain diagnostics for unexpected faults in the native
library. Such a panic can therefore print to the host's stderr before the FFI
wrapper catches the unwind.

After building, run `python3 tests/test_quiet_errors.py` in this directory.
Pass the path to a native library to check a specific release artifact on a
compatible host.

## Prerequisites

- [Rust](https://rustup.rs/) toolchain — pinned to the version in `rust-toolchain.toml`
  (rustup selects it automatically inside this directory)
- For cross-compilation: the appropriate target toolchain (see below)

## Building

### Current platform only

```bash
cargo build --release
```

Output: `target/release/libzkryptium_ffi.{dylib,so}` or `zkryptium_ffi.dll`

### Using the build script

```bash
# Build for the current platform and copy to the .NET runtimes directory
./build-all.sh

# Build for all supported platforms (requires cross-compilation toolchains)
./build-all.sh --all
```

The script places binaries into:
```
src/NetCrypto/runtimes/{rid}/native/
```

### Manual cross-compilation

```bash
# Add a target
rustup target add x86_64-unknown-linux-gnu

# Build for that target
cargo build --release --target x86_64-unknown-linux-gnu
```

## Supported platforms

> **Note:** No compiled binaries are committed to this repository. Release CI builds all
> five RIDs below and packs them into the NetCrypto NuGet package under
> `runtimes/{rid}/native/`. For local development, build with `./build-all.sh` or
> `cargo build --release --target <target>` and copy the output to
> `src/NetCrypto/runtimes/{rid}/native/`.
> If the native library is missing at runtime, `IBbsCryptoProvider.IsAvailable` reports
> `false` and the BBS operations throw `BbsUnavailableException` — running without BBS is
> a supported mode; every non-BBS primitive keeps working.

| RID | Release CI Rust target | Library name |
|-----|------------|--------------|
| `osx-arm64` | `aarch64-apple-darwin` | `libzkryptium_ffi.dylib` |
| `osx-x64` | `x86_64-apple-darwin` | `libzkryptium_ffi.dylib` |
| `linux-x64` | `x86_64-unknown-linux-gnu` | `libzkryptium_ffi.so` |
| `linux-arm64` | `aarch64-unknown-linux-gnu` | `libzkryptium_ffi.so` |
| `win-x64` | `x86_64-pc-windows-msvc` | `zkryptium_ffi.dll` |

The local `build-all.sh --all` uses the GNU Windows cross toolchain
(`x86_64-pc-windows-gnu`). Release CI builds on Windows with MSVC.

## Exported functions

See [Error reporting](#error-reporting) for the status codes.

| Function | Description |
|----------|-------------|
| `bbs_keygen` | Generate BBS keypair from IKM plus optional `key_info` (SK: 32 bytes, PK: 96 bytes). Pass null/0 for `key_info` to use the spec default (empty string); the key-generation DST is always the spec default. |
| `bbs_sk_to_pk` | Derive public key from secret key |
| `bbs_sign` | Sign an ordered set of messages, with an optional signer-bound `header` |
| `bbs_verify` | Verify a BBS signature against the full message set and the same `header`. Rejects a zero signature scalar. |
| `bbs_proof_gen` | Derive a selective-disclosure proof that binds `header` and presentation header `ph`. Rejects a zero signature scalar and leaves full signature verification to the caller. |
| `bbs_proof_verify` | Verify a selective-disclosure proof against the committed `header` and `ph` |
| `bbs_holder_binding_secret_gen` | Generate a private holder message with the backend CSPRNG |
| `bbs_holder_binding_commit` | Create a 144-byte holder commitment and a private 32-byte blinding factor |
| `bbs_holder_binding_sign` | Validate and sign a holder commitment alongside the ordered issuer messages |
| `bbs_holder_binding_verify_signature` | Verify issuance using the holder secret and blinding factor. Rejects a zero signature scalar. |
| `bbs_holder_binding_proof_gen` | Derive a draft-05 presentation proof that always hides the holder message. Rejects a zero signature scalar. |
| `bbs_holder_binding_proof_verify` | Verify a draft-05 presentation and the disclosed issuer messages |
| `bbs_nym_secret_gen` | Generate a nonzero 32-byte prover contribution or issuer entropy |
| `bbs_nym_commit` | Commit one nym, optionally with a hidden holder message, and return the private blind |
| `bbs_nym_sign` | Check the commitment and sign the issuer messages with the issuer contribution |
| `bbs_nym_finalize` | Verify issuance and return the nonzero finalized nym secret |
| `bbs_nym_proof_gen` | Produce a presentation proof and 48-byte pseudonym for a verifier context |
| `bbs_nym_proof_verify` | Check the proof, pseudonym, disclosures and context |

The pseudonym profile byte is 0 for a nym alone and 1 for a nym plus one
hidden holder message. The respective commitment sizes are 144 and 176 bytes.
Both profiles require 1 through 1,048,576 context bytes. The draft-05
`nymProof004` fixture has five committed messages, three disclosed. Only the
underlying primitive verifies this fixture. A separate interoperability test
checks profile 1 in both directions against the primitive.

Holder binding uses one HASH holder message and allows up to 4096 HASH issuer messages.
Presentation proofs use draft-05 framing and contain no committed disclosures. The native
wrapper checks encoded list counts before allocating or deriving generators and wipes its
temporary holder-message and blinding-factor buffers. Callers wipe their secret inputs and
outputs when finished. [Blind BBS draft-05](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-blind-signatures-05.html)

The signature `header` (passed as `header_ptr`/`header_len`) is fixed by the signer and committed
by both verification and any derived proof; the presentation header `ph` (`ph_ptr`/`ph_len`) is
chosen by the holder at proof-derivation time. Both are optional — pass null/0 for the spec default
of an empty octet string.

## Message encoding

Messages and indices are passed as flat byte buffers with a simple TLV-like encoding:

**Messages**: `[u32 count][u32 len_0][bytes_0][u32 len_1][bytes_1]...`

**Indices**: `[u32 count][u32 idx_0][u32 idx_1]...`

All `u32` values are **little-endian**.

## Running tests

```bash
cargo test
```

## Verifying exports

```bash
# macOS
nm -gU target/release/libzkryptium_ffi.dylib | grep bbs

# Linux
nm -D target/release/libzkryptium_ffi.so | grep bbs
```

## Security audit

This crate depends on `zkryptium = "0.9"`, and `Cargo.lock` pins 0.9.0. Every
CI and release build uses `--locked`, so it builds exactly the committed lock.

**zkryptium 0.9.0 is the minimum.** Releases up to 0.8.2 decode the identity
point where the BBS drafts require it to be refused, and accept forged proofs
built from the issuer's public key alone (zkryptium 0.9.0 CHANGELOG, Security;
NetCrypto issue #51). NetCrypto 1.0.0-preview.1 through 1.7.1 shipped 0.6.1.

The [Rust dependency audit](../../.github/workflows/rust-audit.yml) scans the
committed `Cargo.lock` on every push and pull request and every Monday at
06:23 UTC. The release workflow calls the same audit before building native
artifacts. Each run refreshes the RustSec advisory database and fails on
vulnerabilities or warnings. The project has no advisory exceptions. Any
future exception belongs in this crate's `.cargo/audit.toml` with a comment
explaining why the affected code is unreachable.

To run the same audit from this directory:

```bash
cargo install cargo-audit --version 0.23.0 --locked --no-default-features   # once
cargo audit --file Cargo.lock --deny warnings
```

The 2026-11-28 audit of the original 0.9.0 lock reported no advisories or
warnings. On 2026-11-30 crates.io yanked its `sha2` 0.11.2 dependency.
The 1.9.0 lock uses `sha2` 0.11.3. The older 0.6.1 lock carried RUSTSEC-2026-0387
(`crypto-bigint 0.5.5`, timing variability) and RUSTSEC-2026-0097
(`rand 0.8.5`, unsound with a custom logger); neither crate version is in the
tree any more.

The zkryptium fix behind #51 was announced in zkryptium's changelog and had
no RustSec advisory. Check upstream release notes for fixes outside the
advisory database.

When taking a zkryptium upgrade, re-run the BBS fixture tests and
`tools/bbs-cross-check`: the wrapped build must still produce the draft's bytes.

## Troubleshooting

### Linux cross-compilation from macOS

You'll need a Linux cross-compiler. Using [cross](https://github.com/cross-rs/cross):

```bash
cargo install cross
cross build --release --target x86_64-unknown-linux-gnu
```

### Windows cross-compilation from macOS/Linux

```bash
# Install MinGW toolchain (macOS)
brew install mingw-w64

# Build
cargo build --release --target x86_64-pc-windows-gnu
```
