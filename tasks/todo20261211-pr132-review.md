# PR #132 review – validate Ed25519 and X25519 JWK widths and predicate inputs (issue #59)

Read-and-report task: no approval gate. Head under review: `d46314d`.

## Plan

- [x] Read the PR title, body, commits, diff and issue #59.
- [x] Check the PR against the issue's acceptance items and FR-19 / NFR-3.
- [x] Check out the PR head in a scratch worktree, build, run the new tests.
- [x] Probe the changed surface beyond the PR's cases (null, empty, 31/33-byte `x`, private `d`
      width, non-canonical base64url, the other OKP and EC branches, the point predicates).
- [x] Prove the regression tests are genuine (revert the fix, confirm they fail at the intended assertion).
- [x] Post the review on the PR.

## Review

Posted as a comment review (GitHub refuses "request changes" on the author's own PR):
https://github.com/moisesja/crypto-dotnet/pull/132#pullrequestreview-6302096529

Verdict: not approved. The two fixes #59 names (items 1 and 6) are correct and pinned. Nothing in
`src/` or the PR branch was modified by this review.

What was run (macOS arm64, Release, BBS native library not built):

- PR head: the 24 new test rows pass.
- `src/NetCrypto` restored to `379dba1` (`main`): 14 of the 24 fail at "Expected
  System.Argument(Null)Exception, but no exception was thrown". 10 pass either way: 6
  `IsValidEcPoint_EcAndBlsNull_ReturnsFalse`, 2 null-`x` rows of
  `ExtractPublicKey_OkpAbsentCoordinate_NamesJwk`, 2
  `ExtractPublicKey_OkpStandardBase64AtTheExpectedLength_NamesJwk`.
- Whole core project: 2,406 pass and 480 fail at head (2,886 with the scratch probe). The same
  480 fail with `main`'s source, plus the 14 above. The 480 sit in 16 classes, 11 of them BBS.
- Single-site mutations against the JWK, key-type, unsupported-input and BLS classes (489 tests):
  X25519 dropped from the extract guard, 3 fail; X25519 dropped from the output guard, 3 fail;
  output guard loosened to `< 32`, 2 fail; BLS `crv` names swapped in `CreateOkpJwk`, 5 fail;
  `Enum.IsDefined` pre-check removed from `ToPublicJwk(KeyPair)`, 4 fail.
- Probe at head: `IsValidEcPoint(Ed25519 | X25519, x)` is `true` for `[]`, 5 and 200 bytes;
  `ToPrivateJwk` emits `d` for 0-, 5-, 31- and 64-byte private keys; `ToPublicJwk` emits a JWK
  for 0- and 5-byte BLS keys. A trailing `=`, non-zero trailing bits, whitespace and the standard
  alphabet in `x` are refused. Ed25519 `y = 2` and `y = 2^255 − 1` verify `false`; X25519 peers
  `u = 0` and `u = 1` throw `CryptographicException` at agreement.
- The three tightenings proposed in the review (predicate length, BLS output width, private `d`
  width) applied together, whole core project: the only results that change are the two rows of
  `IsValidEcPoint_OkpNull_ThrowsAndNonNullInputSkipsPointCheck`.
- CI at `d46314d`: all six checks pass.

Not run: the native build and the tests behind it, the external-store tests, the JWK sample,
anything on Linux or Windows locally.

Findings, in the order posted:

1. `IsValidEcPoint` returns `true` for any non-null Ed25519 or X25519 input; the PR pins that in a
   test and writes it into NFR-3.
2. `ToPrivateJwk` writes a `d` of any length; the sweep row covers the public half only.
3. BLS is the only family `ToPublicJwk` does not length-check; the guard filters it out and the
   disposition table is silent on it.
4. "Proven by revert" was replaced by a parameter-rename control; the genuine count is 14, not 12,
   and the `x = ""` regression is unrecorded.
5. The adversarial gate is recorded as one sentence about a source review; three sweep rows cite
   no test.
6. Stale record: "stacked on #131" text, test counts from before the merge commit, a closing link
   on a PR whose body says "Refs".
7. Docs: `FromRawKey` rationale deleted, changelog entry has no "before", `IsValidEcPoint` summary
   contradicts its own bullet.
8. Smaller: unreachable arm in `CreateOkpJwk`, duplicated guard, commit prefix and empty body.

## Re-review at `b963309`

Posted as a comment review:
https://github.com/moisesja/crypto-dotnet/pull/132#pullrequestreview-6303062692

Verdict: code approved at `b963309`; not to be merged until the adversarial gate, which the PR
itself declares open, is settled. All six checks pass at `b963309`.

- [x] Read the new head, the incremental diff `d46314d..b963309`, the revised PR body and plan file.
- [x] Map each of the eight posted findings to what the revision did.
- [x] Rebuild; run the revised tests; repeat the revert and per-site mutations on the new guards.
- [x] Probe the new surface (private-key width on every key type, wipe on the failure path,
      BLS output width, the predicate's length answer).
- [x] Post the re-review on the PR.

What was run (macOS arm64, Release, BBS native library not built):

- Whole core project at head: 2,907 tests, 2,427 pass, 480 fail. The 480 are the same list as at
  `d46314d` and with `main`'s source. No test fails only at head.
- Source at `d46314d`, tests at head: 20 more rows fail (8 `ToPrivateJwk_WrongLengthPrivateKey_NamesPrivateKey`,
  6 BLS rows of `ToPublicJwk_OkpWrongLength_NamesPublicKey`, 6 `false` rows of
  `IsValidEcPoint_OkpEncodingLength_ReturnsExpectedResult`). Source at `379dba1`: 34 fail.
- Single-site mutations against a 1,087-test subset (8 native-absent failures in the baseline):
  private-width guard removed, 8; accepts longer keys, 8; width fixed at 32, 2; guard moved above
  the `try`, 0; export width guard skips BLS, 6; extract width guard removed, 6; predicate returns
  `true` again, 6; predicate null check replaced by `false`, 2.
- Probe at head: every wrong-length public and private input on the conversion entry points and
  the predicate gives a parameter-named `ArgumentException` (0, 1, width - 1, width + 1, twice the
  width, 1 MiB private). 2,000 generated keys each for Ed25519, X25519 and secp256k1 and 150 each
  for the NIST and BLS types have the table's private width; ten of each convert and round-trip.
  `ToPublicJwk(Bls12381G1, identity)` succeeds and `ExtractPublicKey` refuses its output.
- The 43 test names cited in the PR's sweep table all exist under `tests/`.

Not run: the native build and the tests behind it, the external-store tests, the samples, the
body's 2,868 figure, anything on Linux or Windows locally.

Status of the eight findings: 1, 2, 3, 6, 7 and 8 fixed. 4 corrected for the old rows only. 5 is
declared open by the PR.

Left open, in the order posted:

1. The adversarial gate is open. The plan says the exploit harness "cannot run in this
   environment" without a reason, and the local run excluded `BbsForgerDraft10PinTests` and
   `BbsIdentityForgeryTests` without a reason. CI runs both.
2. No revert was recorded for the rows added in `83dd0ef`; the reviewer ran it.
3. FR-8's "wiped even when the length check fails" criterion has no test.
4. Small: the plan's first line still says the PR closes #59; the title omits the BLS and
   private-key checks; the extraction message lost the member name and expected width;
   `DefaultKeyGenerator.cs:89` still says "No-op".

## Second re-review at `545ea77`

Posted as a comment review:
https://github.com/moisesja/crypto-dotnet/pull/132#pullrequestreview-6303720464

Verdict: approved at `545ea77`. No blocker left from the reviewer. All six checks pass.

- [x] Read the incremental diff `b963309..545ea77`, the revised PR body and plan file.
- [x] Confirm the revision changes no code or tests, and that `main` has not moved under it.
- [x] Map the four items left open to what the revision did; check each new statement against the record.
- [x] Run the adversarial pass the authoring session cannot run (independent agent, own harness).
- [x] Verify the agent's findings before reporting them.
- [x] Post the re-review on the PR.

The revision touches `netcrypto-prd.md`, `tasks/lessons.md` and the issue plan only. `main` is
still `379dba1`. Items 2, 3 and 4 of the previous round are addressed in the record. Item 1: the
authoring session states that it is not permitted to write or run exploit harnesses.

### Adversarial pass (per the `adversarial-pass` skill)

Independent agent, briefed to break the change, given the code and the contract and none of the
reviewer's conclusions. macOS arm64, Release, BBS native library not built. Harness and per-probe
logs: `/private/tmp/claude-501/s/660467581117/scratchpad/advpass/` (scratch; not committed).

Result: nothing found against the change. Every weakness it reported behaves the same with
`src/` at `379dba1`.

Attacks that found nothing:

- `x` canonicalization for Ed25519 and X25519: 23 hand-picked variants, all 64 final characters,
  every UTF-16 code unit at five positions (327,680 strings per curve). BLS and EC coordinates:
  padding, whitespace, standard base64, trailing bits.
- `ExtractPublicKey` fuzz, 400,000 random JWKs: 1,695 accepted at the right length, 381,601
  `ArgumentException(jwk)`, 16,704 `CryptographicException`, nothing else.
- `ToPublicJwk(KeyType, byte[])` fuzz: 8 defined and 5 undefined key types, lengths 0 to 200, 1 MiB,
  16 MiB, three fills.
- 1,200 pairs (8 types x 10 private lengths x 15 public lengths) through the four JWK methods:
  converter and `KeyPair` methods agree; no key bytes in messages or `Exception.Data`.
- False rejection: 3,000 keys each Ed25519, X25519, secp256k1; 400 P-256; 250 P-384; 200 P-521;
  300 each BLS G1 and G2; boundary scalars 1, n - 1, n/2, n/2 + 1. 0 rejections.
- `ToPrivateJwk` against `Dispose` on another thread, 72,500 iterations over four key types:
  correct JWK or `ObjectDisposedException` every time.
- Wipe on the failure path: 0 hits at head in three runs; 78, 78 and 56 hits with `ZeroMemory`
  removed as a positive control.
- Second checklist: not applicable (static converter, no injected backend); the analogues that
  apply were run.

Pre-existing weaknesses reported (the first five reproduced by the reviewer at `545ea77`):

1. EC import accepts a zero-extended `y` and a left-trimmed `x` as the same key. Tracked in #83.
2. `Secp256k1.IsValidEcPoint` accepts a parity-consistent hybrid point. #83 lists hybrid keys for
   `Verify` only.
3. `IsValidEcPoint` returns `true` for an undefined `KeyType`, `null` included. Tracked in #78.
4. `ExtractPublicKey` echoes `kty` and `crv` into the exception message unbounded and unescaped.
   Not tracked.
5. An EC JWK with an empty coordinate is `CryptographicException`; the same shape on OKP is now
   `ArgumentException(jwk)`. Not tracked.
6. Export is length-only for BLS public keys and for private scalars. Documented by the PR.
7. Ed25519 and X25519 import is length-only. Documented by the PR.

Not run: other operating systems, the `TypeInitializationException` path, the native build. The
reviewer did not rerun the agent's fuzz and race counts.

Open for the owner: who runs the adversarial gate for the other milestone PRs, since the
authoring session cannot.

### Issues filed for the untracked items (owner's request)

Each was reproduced at `main` @ `379dba1` (macOS arm64, Release) before filing. Label `bug`, no
milestone set.

- Item 2: #138, `IsValidEcPoint` accepts SEC1 hybrid secp256k1 keys. Parity-matching hybrid is
  `true`; `ToUncompressed`, `ToPublicJwk` and `FromPublicKey` throw; P-256 and P-384 return `false`;
  `NormalizeToCompressed` returns the caller's 65-byte array.
- Item 4: #139, `ExtractPublicKey` echoes `kty` and `crv` into exception messages. A 1 MiB value
  gives a message of 1,048,616 to 1,048,620 characters at the three sites; CR, LF, NUL and ESC
  pass through, also when the JWK is parsed from JSON.
- Item 5: #140, an empty EC coordinate is `CryptographicException`. Same on all four curves for
  `x` empty, `y` empty, both empty and a one-byte `y`; an absent or non-base64url `y` and a
  zero-extended `x` are `ArgumentException(jwk)`.
