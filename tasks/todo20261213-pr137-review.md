# Review PR #137 — draft-05 BBS per-verifier pseudonyms (#36)

Read-and-report task: review head `753add1` against `main` at `61b5e8f` and post the result.

- [x] Read the PR title, description, commit, issue #36 acceptance criteria and the full diff.
- [x] Read the native layer (`pseudonym.rs`, `holder_binding.rs`, `lib.rs`) for FFI marshalling, length accounting, secret cleanup and panic containment.
- [x] Read the managed layer (`DefaultBbsCryptoProvider.Pseudonym.cs`, `BbsPseudonymState.cs`, key-store changes) for input validation (NFR-3), trust boundaries (NFR-6), key lifetime (FR-18) and public surface (NFR-1).
- [x] Check the vector file against the published draft-05 bytes and check which tests pin published bytes rather than round-trips.
- [x] Build the head in a separate worktree and run the native and managed tests; mutate guards to confirm the tests that claim to cover them fail.
- [x] Check docs (README, PRD FR-5, CHANGELOG, PublicAPI) against the code.
- [x] Post the review on the PR.

## Review

Posted as a blocking comment review on revision `753add1`:
<https://github.com/moisesja/crypto-dotnet/pull/137#pullrequestreview-6320386877>.
GitHub does not allow "request changes" from the PR author's account, so the state is `COMMENTED`.

**Outcome.** No exploitable defect found. Changes requested because the tests do not pin
most of the new guards, one test is known not to isolate its guard, and two contracts were
narrowed in the docs instead of tested.

### Reproduced from the PR description

- 15 locked Rust tests pass; the macOS arm64 release library exports 18 `bbs_` symbols.
- `dotnet build NetCrypto.sln -c Release -warnaserror`: 0 warnings, 0 errors.
- 2,924 core + 49 external-store tests pass with the freshly built library.
- The leading 16 bytes of nine fixture fields appear in the IETF draft-05 text at §13.1.4.1,
  §13.1.5.3, §13.1.5.4 and §13.1.6.4 (checked against the published HTML, not zkryptium's copy).

### Mutation results (one check removed per run)

Native removals ran 15 Rust + 544 managed BBS tests; managed removals ran 1,461 BBS,
capability and key-store tests. 19 of 25 survive. (The posted review's headline said 17; its table listed 19. Corrected in the re-review.)

| Removed check | Result |
| --- | --- |
| `pseudonym.rs:224` zero-scalar signature guard in `bbs_nym_finalize` | survives |
| `pseudonym.rs:287` same guard in `bbs_nym_proof_gen` | caught (Rust) |
| `pseudonym.rs:249` zero finalized nym | survives |
| `pseudonym.rs:54` zero nym/entropy scalar (shared helper) | caught (managed, via signing only) |
| `pseudonym.rs:61` native context bound | survives |
| `pseudonym.rs:370` revealed count equals index count | survives |
| `pseudonym.rs:357` `count > MAX_ISSUER_MESSAGES` | survives (redundant with `disclosures()`) |
| `pseudonym.rs:157` zero issuer key → `-4` | caught |
| `pseudonym.rs:149` `commitment_len` vs profile | survives |
| `pseudonym.rs:298` `proof_capacity` | survives |
| `pseudonym.rs:110` `commitment_capacity` | survives |
| `pseudonym.rs:182` invalid commitment → `-2` | survives |
| `pseudonym.rs:164` invalid entropy → `-3` | caught |
| store advertised-issuer-key check | caught (pseudonym and blind tests) |
| `Pseudonym.cs:197` pseudonym length | survives |
| `Pseudonym.cs:81` entropy length in `SignPseudonym` | survives |
| `Pseudonym.cs:230` context upper bound | survives |
| store `:833` entropy in byte accounting | survives |
| store `:771` entropy length, `:769` commitment length | survive (provider check behind them) |
| `Pseudonym.cs:197-198` `MaxProofMessageCount` bounds | survives |
| `Pseudonym.cs:111` signature length in finalize | survives |
| store `:873` entropy wipe | survives |
| `Pseudonym.cs:109` entropy length in finalize | survives |
| header / presentation-header order in `VerifyPseudonymProof` | caught |

The first mutation run executed the managed mutations against a library that still carried
the last native mutation. Those results were discarded and the twelve managed mutations
were re-run against the unmodified library; the table shows the re-run.

### Attacks that found nothing

- Native ctypes harness against the release library, both profiles, three seeds, about
  12,000 calls: identity, generator and garbage pseudonyms; wrong, empty and oversized
  context; wrong and swapped header / presentation header; wrong and invalid profile;
  altered, duplicate and out-of-range indices; framing-length edits; trailing bytes; every
  single-byte flip of proof and pseudonym; zero, `r` and `0xFF…` scalars for key, entropy
  and nym; cross-protocol commitments in both directions; a pseudonym proof given to the
  holder-binding verifier; 1,600 random input mutations per profile per seed. Nothing
  accepted, no panic, zero bytes on stderr.
- Managed probe, 139 boundary cases on the provider and the store: wrong lengths, null and
  lying lists, foreign handle implementations, disposed handles, non-canonical scalars,
  algorithm/operation cross-use, key-type mismatch, the exact 1 MiB bound, cancellation and
  disposal precedence, returned-buffer aliasing. All produced a parameter-named
  `ArgumentException`, `null`, or the documented `KeyStoreException`.
- Degraded modes run by hand: no native library, and a holder-binding-only library built
  from `61b5e8f`. Both report pseudonyms unavailable, throw `BbsUnavailableException`, and
  the store returns `Unsupported`; holder binding still works with the older library.
- A review-only Rust test of the holder-binding pseudonym profile against the zkryptium
  primitive (backend proves and export verifies; exports prove and backend verifies; equal
  pseudonym for the same nym secret and context) passes. The PR has no such test.
- Checked and dropped: a caller list whose indexer throws surfaces `IndexOutOfRangeException`
  from `SignPseudonym`. FR-5 (`netcrypto-prd.md:182`) documents that the caller's own indexer
  exception propagates unchanged, so this is the existing contract.

### Findings posted

1. `bbs_nym_finalize` zero-scalar test does not isolate the guard; the PR's rebase record says so (L54; #136 fixed the same in `c6e7390`).
2. 19 of 25 guard mutations survive (posted as 17; see above), including three sole length guards before fixed-width native reads and both output-capacity checks.
3. Holder-binding pseudonym profile has no published-vector pin and no backend cross-check; the published proof is verified only through a private helper; no managed test pins a published byte; PRD AC wording overstates.
4. The #42 quiet-stderr diagnostic was reworded to exclude the six new exports instead of extended.
5. The holder-binding-only native mode FR-5 now promises has no CI leg; BBS-absent mode has one new assertion.
6. `-3` means different faults in `bbs_holder_binding_sign` and `bbs_nym_sign`; the new codes are undocumented.
7. Pseudonym failures are reported as "blind BBS signing" and "holder-binding profile" limits.
8. The task record shows a defensive review, not the adversarial pass AGENTS.md §4 requires; stale numbers and a stale "stacked PR" checkbox.
9. `SignPseudonym` sample coverage is a comment.
10. One 90-line theory asserts about twenty properties.

Question raised: the body says "Refs #36" but GitHub lists #36 as a closing reference.

The temporary review worktrees under the session scratchpad were removed after posting.
