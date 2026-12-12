# Issue #127 · Signing lock and key-pair disposal

- [x] Create the isolated branch on #59 at `bc30a07`.
- [x] Use the approved milestone plan and read the issue and FR-7, FR-12b and FR-18.
- [x] Snapshot validated private-key bytes into fixed stack storage under the pair's lock. Run the provider after unlocking and wipe the scratch span on every exit. Preserve disposal, key-type, key-length and cancellation ordering.
- [x] Exercise ordinary signing with a coordinated provider, bounded background operations, and disposal before the provider returns. Verify the in-flight signature against the original public key and later signing fails after disposal.
- [x] Replace the digest timing threshold with a deterministic check of the recovery call's position relative to the borrow. Preserve digest signing and recovery semantics.
- [x] Align the PRD, XML and changelog with both lock scopes and document interruption while awaiting either borrow.
- [x] Obtain independent defensive source review and record build and test results.
- [x] Commit the initial fix and open PR #133. The [review follow-up](todo20261211-pr133-follow-up.md)
  supersedes the initial digest lock scope and verification below.

## Review

The milestone orchestrator independently checked the disposal and length guards, the fixed scratch
size, the copy under the monitor, the callback after unlock, and the `finally` wipe. The shared
store caller still holds its backend gate across provider use. The review identified that ordinary
signing can now invoke the injected provider concurrently for the same pair. The XML, PRD and
changelog record that behavior.

The new signing test coordinates four provider calls and a disposer on bounded background tasks.
Each provider waits until the pair has been disposed. Its signature then verifies against the
original public key. The key-copy test confirms that the callback sees 32 bytes and that the full
66-byte scratch buffer is wiped on success and on provider failure. The digest check inspects the
compiled calls for recovery after the borrow and checks the signer and its compiler-generated
callback for other direct recovery calls. This replaces the machine-dependent latency threshold.
Verification used the fixed implementation and defensive source review. It did not execute
the reported contention reproduction or run a source revert.

On macOS arm64, `cargo build --release --locked` passed. The Release solution built with warnings
as errors and reported zero warnings or errors. The native-enabled suite passed 2,833 core tests
and 49 external-store tests. The Signers and EvmSigning samples completed successfully.
