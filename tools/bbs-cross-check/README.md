# BBS cross-check against a second implementation

Development-only. **Nothing in `NetCrypto.sln`, the `build` workflow, the test suite, the samples
loop, the API coverage check or the NuGet package runs this or needs Node.**

## Why it exists

NetCrypto accepts two BBS shapes that `draft-irtf-cfrg-bbs-signatures-10` defines but publishes
no fixture for (issue #33, PRD FR-5 change 7):

- a signature over **zero messages** (the header alone), and
- a proof that **reveals no message**, over zero or more signed messages.

Every signature fixture in the draft has at least one message and every proof fixture discloses
at least one. With no published bytes to pin, the shapes are checked against a second
implementation: [`@digitalbazaar/bbs-signatures`](https://github.com/digitalbazaar/bbs-signatures)
3.1.0, the BBS library under Digital Bazaar's `bbs-2023` cryptosuite.

## What it does

`cross-check.mjs` has two modes.

`check` (`npm test`):

1. **Qualifies the second implementation against the draft's published bytes.** It must derive
   the §8.4.1 public key, reproduce the §8.4.4.1 and §8.4.4.2 signature bytes, and verify the
   published proofs of §8.4.5.1, §8.4.5.2 and §8.4.5.3. It uses the same
   [published fixtures](../../tests/NetCrypto.Tests/Crypto/Vectors/bbs-draft10-sha256.json) as the
   .NET tests. Qualification must pass before the interoperability checks run.
2. **Checks the committed vector file**,
   `tests/NetCrypto.Tests/Crypto/Vectors/bbs-empty-shapes.json`: each pinned signature is what
   the second implementation signs for those inputs, each pinned proof verifies, and each is
   rejected once altered, under another header or presentation header, or with a claimed
   message. The file must have been produced with the library versions the lockfile pins.
3. **Runs the reverse direction live.** It runs `samples/NetCrypto.Samples.Bbs` with
   `--interop-output <temporary file>`, which writes the public artifacts of that sample's last
   section (public key, headers, messages, signatures, proofs — no private key), and has the
   second implementation verify what NetCrypto signed and derived just now, and reject the same
   alterations. A host without the native BBS library **fails** this step; it does not pass with
   nothing checked. `npm run check:vectors` skips this step.

The check also exercises a descending disclosure pair and an unsorted triple
(issue #49). The pinned second implementation accepts both inputs at generation.
Those proofs fail verification with the supplied order and with the sorted order.
Proofs derived with ascending indices verify when presented with the same
ascending indices and matching messages.

`generate` (`npm run generate`) runs step 1 and rewrites the vector file. Signatures are
deterministic and come out the same; proofs are randomized, so every `proofRevealingNothing`
value changes. Commit the regenerated file only together with a passing `npm test`.

The .NET suite carries the forward direction (`BbsEmptyShapesTests`, on the three CI legs that
build the native library; the no-native leg has no BBS to run): NetCrypto's signatures are
byte-equal to the pinned ones, and NetCrypto verifies the pinned proofs. This tool carries the
reverse direction and the record of where the vectors came from.

**What can be shown about the vectors' origin.** Signatures are deterministic: step 2 re-signs
with the second implementation and compares bytes, so a pinned signature that it did not produce
fails. Proofs are randomized: step 2 shows that the second implementation *accepts* each pinned
proof, and nothing can show from a proof's bytes who made it. That it made them is recorded in
the file's `provenance` block. To see it again rather than trust the record, run
`npm run generate` — every proof is replaced by a fresh one from the second implementation —
and then the .NET vector tests (`dotnet test --filter FullyQualifiedName~BbsEmptyShapesTests`).

## Running it

Requires Node.js 20.19 or later (what the pinned `@noble/curves` and `@noble/hashes` declare),
the .NET SDK, and the native BBS library built for this host.

```sh
# from the repository root, once
(cd native/zkryptium-ffi && cargo build --release --locked)
dotnet build NetCrypto.sln --configuration Release

cd tools/bbs-cross-check
npm ci --ignore-scripts
npm test
```

`npm ci` installs exactly what `package-lock.json` pins and verifies each package against the
integrity hash recorded there; `--ignore-scripts` keeps any package's install scripts from
running. `node_modules/` is git-ignored.

## When to run it

- When the `zkryptium` version in `native/zkryptium-ffi/Cargo.lock` changes, or the FFI crate's
  sign or proof path changes.
- When the managed BBS provider's handling of message or index lists changes.
- Before regenerating the vector file, and after.

## What it is not

The vectors are another implementation's output, not published IETF bytes. Agreement between two
implementations is evidence that both read the draft the same way for these shapes; it is not a
substitute for a fixture, and should be replaced by one if the draft ever publishes it.
