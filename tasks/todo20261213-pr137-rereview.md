# Re-review PR #137 at `3ab4d38` (follow-up to the review of `753add1`)

Read-and-report task. Prior review:
<https://github.com/moisesja/crypto-dotnet/pull/137#pullrequestreview-6320386877>.

- [x] Read the incremental diff `753add1..3ab4d38` and the fix record `tasks/todo20261213-pr137-review-fixes.md`.
- [x] Map each of the ten prior findings and the question to what changed; check claims in the record against the code.
- [x] Rebuild the head in a scratch worktree; run the Rust, stderr and managed suites.
- [x] Re-run the guard mutations that survived last time, plus mutations of any guard the new commit added or moved.
- [x] Check the new tests are genuine (fail at the intended assertion when the guard is removed) and the new CI leg does what it says.
- [x] Re-run the native fuzz harness against the new library (source changed).
- [x] Post the re-review on the PR.

## Review

Posted as a comment review on revision `3ab4d38`:
<https://github.com/moisesja/crypto-dotnet/pull/137#pullrequestreview-6321312041>.

**Outcome.** All ten prior findings are fixed and the fixes are genuine. Changes still
requested, narrowly: six guards have no test. No defect found in the implementation.

### Reproduced at `3ab4d38`

- 17 locked Rust tests; 18 `bbs_` exports; `tests/test_quiet_errors.py` exits 0.
- `dotnet build NetCrypto.sln -c Release -warnaserror`: 0 warnings, 0 errors.
- 2,946 core + 49 external-store tests with the fresh library.
- No library: 15 unavailability tests pass. Library built from `61b5e8f`: the 2
  `BbsPseudonymUnavailableTests` pass. Full library: both fail, as they should.
- Hosted Ubuntu job at `3ab4d38`: the step "Test holder binding without pseudonym exports"
  ran the sample with `--expect-blind-only` (both checks ok) and 2 tests passed.

### Mutation results (36 removals; 29 caught, 1 equivalent, 6 survive)

Native removals ran `cargo test --locked`, the stderr diagnostic and 566 managed BBS tests.
Managed removals ran 1,483 BBS, capability and key-store tests against the unmodified
library; three also ran the unavailability tests with no library.

Caught: finalize zero-scalar guard (Rust); zero finalized nym, context bound, commitment
length, proof capacity, commitment capacity (stderr diagnostic only); zero nym scalar; zero
issuer key; revealed/index count in the export (Rust); status codes `-2`, `-3`, `-4`; the
`disclosures()` helper bound (Rust); pseudonym length; entropy length in sign and finalize;
signature length; commitment length in `SignPseudonym`; context upper bound; store entropy
accounting, entropy length, commitment length and entropy wipe; hidden-message work bound;
`-2` managed mapping; entropy fault attribution in the store; capability gating;
availability checks in `VerifyPseudonymProof` and `DerivePseudonymProof` (no-library run).

Equivalent: `count > limit` at `DefaultBbsCryptoProvider.Pseudonym.cs:197` (implied by the
following clause).

Survive:

| Removed check | Note |
| --- | --- |
| `Pseudonym.cs:78` private-key length in `SignPseudonym` | sole guard before a 32-byte native read |
| `Pseudonym.cs:108` public-key length in `VerifyAndFinalizePseudonym` | sole guard before a 96-byte native read |
| `Pseudonym.cs:190` public-key length in `VerifyPseudonymProof` | same |
| `Pseudonym.cs:200` revealed-message count equals index count | confirmed by running it: an extra, unverified message is accepted and a pseudonym returned when the check is removed; `null` with it |
| `pseudonym.rs:359` message-count bound in `bbs_nym_proof_verify` | the new test calls the `disclosures()` helper, not the export (L41); an inlined unbounded list passes all suites |
| `CapableInMemoryKeyStore.cs:770` profile validity | changes the exception type and parameter name only |

None of the six was in the first review's mutation set. The `pseudonym.rs:359` one follows
from deleting the duplicate export check that review flagged as "delete it or test it".

### Exploit re-run

The ctypes harness from the first review, with the swapped status codes, against a clean
build of `3ab4d38`: three seeds, both profiles, about 12,000 calls. Nothing accepted, no
panic, zero bytes on stderr. The 139-case managed probe was not re-run; the managed delta is
label strings, the status-code mapping and a test hook, all read in the diff and covered by
the mutation run.

### Other points posted

- PR description still describes `753add1`.
- Commit `3ab4d38` has no body though it changes native status codes, deletes a native
  check, adds a CI leg and a production test hook.
- The fix record leaves the exploit-based adversarial gate open; the external harness run
  above is offered as evidence and the decision left to the owner.
- Nit: the two tests in the holder-binding-only CI step cannot tell that mode from no library.
- Correction: the first review's headline said 17 surviving removals; its table listed 19.

Scratch worktrees were removed after posting.
