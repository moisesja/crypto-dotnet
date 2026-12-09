# zkryptium-ffi

C-ABI wrapper around [zkryptium](https://github.com/Cybersecurity-LINKS/zkryptium)'s BBS signature implementation (BLS12-381-SHA-256 ciphersuite, IETF draft-irtf-cfrg-bbs-signatures-10).

This crate compiles to a native shared library (`cdylib`) consumed by NetCrypto via P/Invoke.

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

All functions return `0` on success, `-1` on error.

| Function | Description |
|----------|-------------|
| `bbs_keygen` | Generate BBS keypair from IKM plus optional `key_info` (SK: 32 bytes, PK: 96 bytes). Pass null/0 for `key_info` to use the spec default (empty string); the key-generation DST is always the spec default. |
| `bbs_sk_to_pk` | Derive public key from secret key |
| `bbs_sign` | Sign an ordered set of messages, with an optional signer-bound `header` |
| `bbs_verify` | Verify a BBS signature against the full message set and the same `header` |
| `bbs_proof_gen` | Derive a selective-disclosure zero-knowledge proof (binds both `header` and presentation header `ph`) |
| `bbs_proof_verify` | Verify a selective-disclosure proof against the committed `header` and `ph` |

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
vulnerabilities and on warnings of every kind, including notices. It also
fails unless the crates.io index confirms that no dependency is yanked. The
gate script, [`rust-audit-gate.py`](../../.github/rust-audit-gate.py), reads
the scanner's JSON report and checks the index itself. `cargo-audit` alone
exits 0 on a notice and when it cannot complete its yanked check. The project
has no advisory exceptions. Any future exception belongs in this crate's
`.cargo/audit.toml` under `[advisories] ignore`, with a comment explaining why
the affected code is unreachable. The gate fails on any other setting in that
file, such as a severity threshold or target filter.

To run the same audit from the repository root:

```bash
cargo install cargo-audit --version 0.23.0 --locked --no-default-features   # once
python3 .github/rust-audit-gate.py native/zkryptium-ffi/Cargo.lock
```

The gate needs direct HTTPS access to `https://index.crates.io/`. It does not use
`HTTPS_PROXY` or other proxy settings. On a network that allows only proxied
access, every package fails with "yanked status unknown" and the audit fails.

The 2026-11-28 audit of the original 0.9.0 lock reported no advisories or
warnings. On 2026-11-30 crates.io yanked its `sha2` 0.11.2 dependency.
The 1.9.0 lock uses `sha2` 0.11.3. On 2026-12-08 the lock moved from
`serde`, `serde_core` and `serde_derive` 1.0.229, which crates.io had yanked,
to 1.0.230. The older 0.6.1 lock carried RUSTSEC-2026-0387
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
