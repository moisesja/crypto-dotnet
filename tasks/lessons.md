# Lessons

What went wrong, and why — the narrative that stops the mistake recurring. The **rules** these
produced now live where they are enforced: workflow policy in [`AGENTS.md`](../AGENTS.md),
product contract in [`netcrypto-prd.md`](../netcrypto-prd.md), and procedures as skills under
[`.claude/skills/`](../.claude/skills/). Each lesson below cites its destination. When a new
correction produces a durable rule, promote it and leave the story here — don't restate the
rule in two places, because two copies drift.

## L1 — Verbatim migration silently carries latent backend-crash bugs

FR-1…FR-9 were migrated from net-did under a strict behavior-parity rule. The adversarial
review then found that secp256k1 `Sign`/`FromPrivateKey` crashed with `IndexOutOfRangeException`
on sub-32-byte keys (NBitcoin indexes a 32-byte span), and the BBS provider threw
`NullReferenceException` on null lists — both direct NFR-3 violations. Worse, the fuzz test
author had *pinned* the secp256k1 crash in a `KnownBackendDeviations` list to keep the suite
green. A test that documents a contract violation as "tolerated" hides the bug instead of
failing on it.

The trap is that "migrate verbatim" reads like it covers everything, so nobody re-derives the
invalid-input contract.

→ Rule: [`input-validation-sweep`](../.claude/skills/input-validation-sweep/SKILL.md)
("When a parity rule and NFR-3 collide"), NFR-3.

## L2 — Verify size/buffer formulas empirically, not from a code comment

`DefaultBbsCryptoProvider.DeriveProof` allocated its proof buffer from a comment formula
`144 + 32·(undisclosed+1)`; the true BLS12-381-SHA-256 proof size is `272 + 32·undisclosed`. A
512-byte floor masked the 96-byte shortfall for small reveals, so the existing tests (3
messages, reveal 2) passed — while ≥8 undisclosed messages threw `CryptographicException`. The
defect rode along through migration because no test exercised a large undisclosed count.

The floor is what made this survive: it turned a systematic error into one that only appears at
the far end of the parameter space, which is exactly where nobody had a test.

→ Rule: FR-5 acceptance criteria (upper-bound sizing; ≥10-message regression).

## L3 — Fuzz-lite must use malformed-but-present inputs, not just null/zero

The 2026-06-11 security review found the same crash-class as L1 in three more public methods
the original fuzz pass had missed: `JwkConverter.ExtractPublicKey` leaked a raw
`FormatException` on bad base64url, `KeyTypeExtensions.NormalizeToCompressed(null)` threw
`NullReferenceException`, and `ConcatKdf.DeriveKey` threw `OverflowException` on a huge
`keyDataLen`. `InputValidationFuzzTests` only fired null and all-zero buffers.

The subtlest part: zero buffers *look* like thorough negative testing but are a blind spot. For
P-256, `x = 0` decompresses to a valid point, so a zero-filled "bad key" silently took the happy
path — the test was green because the input wasn't actually bad.

→ Rule: NFR-3's three input families and forbidden-exception list;
[`input-validation-sweep`](../.claude/skills/input-validation-sweep/SKILL.md).

## L4 — The adversarial pass is not optional, and skipping it is most tempting when tests are green

For issue #2 (expose the BBS `header`) I implemented, ran happy-path plus a few negative tests,
and reported the task complete — without launching the adversarial agent AGENTS.md requires. The
user had to ask. The agent I then ran executed 24 exploit attempts and found no exploit — but it
*did* surface that BBS `proof_gen` does not pre-validate the signature, so success ≠ valid proof
and the real gate is `VerifyProof`. A semantic the happy-path tests actively obscured.

The lesson isn't "I got lucky." It's that green unit tests are the condition under which
skipping feels most justified and is least justified.

→ Rule: [`adversarial-pass`](../.claude/skills/adversarial-pass/SKILL.md), AGENTS.md §4.

## L5 — A permissive test contract hides real gaps

A preview.3 security review flagged that wrong-length raw keys leaked `System.FormatException`
(NSec), `Nethermind.Crypto.Bls+BlsException`, and a macOS `AppleCommonCryptoCryptographicException`
instead of a parameter-named `ArgumentException`. Two things let it survive: the fuzz assertion
tolerated `CryptographicException` as "in contract", so a platform crypto exception on a
wrong-length key passed; and the NSec/BLS leaks were pinned in `KnownBackendDeviations` — the
exact red flag L1 named, still there.

Also worth keeping: the macOS EC exception type differs from Windows and Linux, so "in contract
on my machine" hid a leak on other platforms.

The fix was an up-front `RawKeyGuard.RequireLength` at every backend hand-off, BLS exception
mapping, and deleting the allow-list entirely.

→ Rule: NFR-3 (parameter-named assertion, no allow-list, all three OS legs).

## L6 — "It's just a thin wrapper" is the rationalization, not an exemption

Implementing the 1.1.0 issues (#10 on-curve doc, #11 IKeyStore ECDH, #12 base64url + AEAD
constants), I shipped all three and declared them done without the adversarial pass. For #11 I
explicitly rationalized it — "the new path delegates to the already-tested `DeriveSharedSecret`,
it adds no new crypto." The user caught it.

The three agents I then ran found two real contract defects in exactly the code I'd dismissed as
too trivial to attack: `Base64Url.Decode` silently stripped ASCII whitespace (multiple wire forms
→ same bytes, contradicting both its own docs and the canonical-codec goal), and wrong-length
NIST EC peer keys leaked a platform `CryptographicException` — a gap my own #11 XML doc had
claimed was closed.

Neither was exploitable. Both were real. "Thin wrapper" describes where the new *surface* is,
not where the *risk* is: a wrapper inherits the backend's exception and canonicalization
behavior, and the seam is where that's usually wrong.

→ Rule: [`adversarial-pass`](../.claude/skills/adversarial-pass/SKILL.md) ("Triviality is not a
waiver"); FR-16b AC (strict base64url).

## L7 — "Go" authorizes the goal, not skipping the plan-approval checkpoint

For issue #21 ("deploy this single issue as version 1.4.0 … Go") I wrote the plan file and
immediately started implementing on a branch without checking in. The user interrupted: "How
come you aren't giving me a plan to approve?" A release task is exactly where the checkpoint
matters most, because the tail end — merge, tag, NuGet publish — is irreversible.

→ Rule: AGENTS.md Task Management §2; [`issue-kickoff`](../.claude/skills/issue-kickoff/SKILL.md).
Paired with [[L8]] — the gate has two failure modes, and this is only one of them.

## L8 — A direct review command authorizes execution; do not turn it into a plan gate

The user asked me to inspect a newly opened PR and post either specific concerns or an approval.
I created the task plan, then stopped and asked them to approve *the plan*. The correction: the
request was already an instruction to perform the review and publish the result, not an
invitation to negotiate the workflow.

The pair [[L7]]/[[L8]] is the actual lesson. Over-gating costs as much credibility as
under-gating, and reading them separately produces exactly the wrong instinct — apply the gate
everywhere, or nowhere.

→ Rule: AGENTS.md Task Management §2 (both directions stated together);
[`issue-kickoff`](../.claude/skills/issue-kickoff/SKILL.md).

## L9 — "Zero findings" from an input-only pass certifies input handling, not boundary integrity

For issue #21 an adversarial pass reported "57 exploit tests, zero findings" and I declared the
code sound. Two human reviews and a second, deeper pass then found three real defects on the
`KeyStoreSigner`/`IKeyStore` seam: **alias rebinding** — delete an alias, recreate it with a new
key, and an old signer still signs with the new key while advertising the old public key; a
**malformed store output** (`RecoverableSignature([0x01], 27)`) passing straight through a
contractually-64-byte API; and the DIM default throwing `NotSupportedException` instead of the
documented `ArgumentException("digest32")`.

What made the first pass feel thorough: it tested input guards exhaustively — lengths, null,
wrong key type, disposed, even a bogus store. But it only ever checked that the *length guard
fires first*, never what happens to a garbage result for a *valid* digest; and it tested import
under two aliases but never delete-then-recreate. Fifty-seven tests, all on one side of the
boundary.

The second pass added the buffer dimension: a wrapper caching identity bytes must clone
constructor input, and one that verifies a request after the provider returns needs two copies,
because a provider can recover and mutate the backing array of a `ReadOnlyMemory<byte>`.

→ Rule: NFR-6 (Trust-boundary integrity), FR-12b;
[`adversarial-pass`](../.claude/skills/adversarial-pass/SKILL.md) ("delegating and wrapping
types"). See [[L4]], [[L6]].

## L10 — Issue work belongs on a branch from the first edit

Issue #23 was picked up by an earlier agent that implemented the fix, the tests, and all four
documentation surfaces — then stopped without ever committing. The entire change sat as unstaged
modifications on `main`: seven modified tracked files plus an untracked plan file. The work
itself was sound; the only thing wrong was where it lived.

Uncommitted work on `main` is the worst of both worlds — invisible to `git log`, lost to any
stray `checkout` or `stash`, unpushable, unreviewable, and it silently contaminates the next
task that starts from what looks like a clean tree. And leaving verified work uncommitted throws
away the verification itself: the next agent cannot tell completed work from an abandoned
half-edit without re-deriving all of it.

→ Rule: AGENTS.md Task Management §0;
[`issue-kickoff`](../.claude/skills/issue-kickoff/SKILL.md) (branch first; resume protocol).

## L11 — Validation in a record's property *initializer* is not validation

Building the issue #26 custody surface, I put every guard in a property initializer —
`public string Value { get; init; } = Validate(Value, …);` — and wrote a design note claiming
the `with`-expression hole "is not closable by the type itself". Both gates disagreed. A
property initializer runs in the primary constructor only; the record copy-constructor copies
backing fields and `with` calls the auto-implemented `init` setter, so every check is skipped.
The NFR-3 sweep confirmed it on 20 members across six types.

That would have been a footnote if the identifier structs were the only victims — the store
re-validates those at every entry point, by design. But `KeyStoreCapability` and
`KeyStoreCapabilitySet` were re-validated nowhere, so a `with` could produce a `Sign` capability
with no algorithm, a zero byte-bound, or a capability list containing `null` — and `Find`,
`Equals`, and `GetHashCode` then threw `NullReferenceException`, which is on NFR-3's forbidden
list. It also falsified the XML doc I had written promising the caller's list could not change
what a store advertised.

The fix was already in the codebase: `StoredKeyInfo.PublicKey` validates on its `init`
accessor, which is `with`-safe. I had the pattern in front of me and used the weaker one.

→ Rule: validate on the `init` accessor, never in a property initializer, for any record whose
invariants matter. `default(T)` on a `record struct` remains genuinely unclosable and is what
consumer-side re-validation is for — don't let the two blur together. FR-7b AC;
[`input-validation-sweep`](../.claude/skills/input-validation-sweep/SKILL.md) family (c).

## L12 — A length check on backend output is not an identity check

The same surface validated provider results by length and called that NFR-6 compliance — the
XML doc on the helper literally said it "validates a provider result before it reaches the
caller (NFR-6)". The adversarial pass returned a well-formed 64-byte P-256 signature made under
a *different key* and the store handed it to the caller; 80 bytes of `0xAB` passed as a BBS
signature; a single `0xDE` byte passed as DER, where no length check applies at all.

NFR-6.2 asks for `recover(output) == advertised identity`, and the repo already does exactly
that in `KeyStoreSigner.CopyAndVerify` — on the *recoverable* path, where it was easy because a
recoverable signature encodes its own signer. I generalized the alias-rebinding half of that
defense to the new surface and left the identity half behind, because on the ordinary signing
path it costs a verification. [[L9]] is the same shape one level up: that pass certified input
handling and missed the boundary; this one certified output *shape* and missed output *meaning*.

One further turn of the screw the pass forced: verify through an internal provider, not the
injected one. A provider that forged the signature will happily verify it too.

**Addendum (PR #27 review):** I then applied that rule to ECDSA and exempted BBS with a written
justification — "no independent in-repo verifier exists" — while `DefaultBbsCryptoProvider`,
the independent verifier, sat in the same file's imports. The review reproduced the resulting
self-certification with a provider lying in both `Sign` and `Verify`. A claimed limitation is a
checkable fact, not a doc sentence: before writing "X does not exist, so the weaker guarantee
is documented", search for X.

→ Rule: NFR-6, FR-7b rule 11; [`adversarial-pass`](../.claude/skills/adversarial-pass/SKILL.md)
("hostile or buggy backend output"). See [[L9]].

## L13 — A read-only outer collection does not make mutable elements trustworthy

During the PR #27 repair I separated BBS verification from the injected provider, but initially
passed the producer and independent verifier the same `IReadOnlyList<byte[]>`. The outer list
prevented replacement of an element; each `byte[]` element was still mutable. A hostile producer
rewrote one message, signed the rewrite, and the independent verifier then checked those same
rewritten bytes. The verification provider was independent, but its evidence was not.

The same review also exposed the exception analogue: filtering only familiar backend exception
types misses fabricated cancellation, disposed provider sessions, and internal argument faults.
At an injected-code boundary, classify an exception by where it originated and whether a narrow,
documented caller-input signal applies — not by a hopeful list of concrete exception types.

→ Rule: when an untrusted dependency receives mutable nested buffers, retain an independent deep
snapshot for validation and pass the dependency a separate copy. Treat every exception thrown
inside the dependency call as backend-originated except narrowly specified caller-input contracts.
NFR-6, NFR-3; [`adversarial-pass`](../.claude/skills/adversarial-pass/SKILL.md).

## L14 — Publishing an `internal` member is a threat-model change, not an accessibility tweak

PR #29 (issue #28) widened `TransferableKeyMaterial.Consume`/`Discard`/`KeyMaterialReader` from
`internal` to `public`. The inherited PR framed it as "additive, behavior unchanged" and shipped
it with no test, a red CI (FR-17 coverage: `KeyMaterialReader`/`Discard` appeared in no sample;
`Consume` passed only because `IsConsumed` contains the substring), and no adversarial pass —
"just an accessibility widening" was treated as a waiver.

It was not. Making the reader delegate public means the callback is now **arbitrary
out-of-assembly code**, so every assumption the type made about *who* runs the reader is void.
Two hazards that were unreachable while the sole caller was the in-assembly reference store
became reachable at once: (1) `Consume` invoked the reader while holding the instance's private
lock, so a store reader taking its own lock deadlocked against a concurrent `Dispose` under that
lock — and left the secret **un-wiped in the pinned buffer** for the process lifetime; (2) the
latch closed only in the `finally`, so a re-entrant reader took a second read and zeroized the
buffers the outer read was still borrowing. The adversarial pass found both; the deadlock was
reproduced as a standalone console program, and the fix (run the reader with the lock released)
verified by reverting `Consume` in place and watching the bounded-wait regression tests fail.

→ Rule: when a change widens accessibility on anything that invokes a caller callback, holds a
lock across a callback, latches state in a `finally`, or hands out spans/pointers, run the
`adversarial-pass` **and** the `input-validation-sweep` against the *new* caller population — the
untrusted third party — before declaring done. "Additive / behavior unchanged / thin wrapper" is
the trigger to run the gates, never a reason to skip them. Prove the acceptance criterion the way
the issue states it: issue #28 said "an external assembly **not on the IVT list**", so the proof
is a non-IVT test project that *compiles* against the surface — a reflection check inside
`NetCrypto.Tests` would pass even if the members were re-narrowed behind a wider IVT. Also flag
sibling instances of the same pattern (here: `KeyPair.WithPrivateKey<T>` holds its `_gate` across
its callback too) even when out of the current scope.
→ See [[L11]], [[L13]]; FR-7b rule 14, NFR-3, NFR-6.

## L15 — "Deferred" must not mean "observably not done"; and a regression test must fail, not hang

The PR #29 review found four blockers in work I had already run two adversarial passes over.
Each is a distinct pattern worth keeping:

1. **Latch state is part of the observable contract; only physics may defer.** My
   `Dispose`-during-a-live-read branch deferred *everything* to the reader's `finally` — so for
   the whole parked window the object claimed `IsConsumed == false`, served metadata, and threw
   the wrong exception type, directly contradicting its own docs ("by the time this call's
   effect can be observed, the state it promises already holds" — false, and I wrote it). The
   fix that respects both constraints: take the terminal *state* transition immediately; defer
   only the *physical* wipe that would corrupt the live borrow. When you defer an effect, split
   it into state and physics and ask which half callers can observe in between.
2. **A concurrency regression test must be built to fail on regression, not to hang.** Bounded
   joins are not enough: foreground worker threads that re-deadlock keep the testhost alive
   after the assertion fails. Background threads + captured worker exceptions re-asserted on the
   test thread.
3. **A test double must honor the same contract it demonstrates.** My external store keyed
   "replay" off duplicate alias, ignoring the `(Namespace, Kind, OperationId)` identity — the
   test passed while teaching implementors the wrong idempotency model. A reference-shaped test
   double is documentation; give it the real ledger/fingerprint shape or don't claim the term.
4. **A test's name and its `because` strings are claims — audit them like docs.** "Exposes no
   read path" survived a PR whose whole point was adding a read path (the name filter just
   didn't match "Consume"); "only contract exceptions escape" was certified by readers that only
   threw already-allowed types. When a change alters a premise, grep the tests for the premise's
   *words*, not just its members.

→ Adversarial passes probe what code *does*; reviews also probe what code *claims*. Both were
needed here. FR-7b rules 5/7/14; [`adversarial-pass`](../.claude/skills/adversarial-pass/SKILL.md).

## L16 — Earlier rejection of already-invalid input is a patch, not a minor feature

For issue #30 I followed the issue's compatibility note and prepared 1.8.0 because malformed
`KeyPair` input would start failing earlier. That was the wrong SemVer axis. The public contract
already required wrong-length material to be rejected before the custody boundary, the change
added no API or capability, and every documented valid input remained unchanged. Calling that a
minor release implied new backward-compatible functionality that the diff did not contain. The
fallback argument — "some previously accepted call now throws" — would, if applied without the
documented-contract distinction, point to a major break rather than justify minor.

The durable question is whether documented valid behavior changed, not whether buggy behavior
was observable. Restoring the promised behavior for inputs already outside the contract is a
patch; adding backward-compatible functionality is minor; breaking documented valid callers is
major.

→ Rule: `netcrypto-prd.md` §8, **Per-release hygiene** (SemVer classification).

## L17 — A probabilistic assertion on random-key output is a flake you must fix, not report

Reviewing PR #31, the Windows leg failed `Secp256k1_IsAlwaysFixedWidthCompact`: the test
asserted `signature[0] != 0x30` on a compact r‖s signature made with a freshly generated key.
r's first byte is uniform, so the assertion rejects a *valid* signature ~1 run in 256 — measured
at 18/5,000 in an executable probe, every one verifying. Two lessons:

1. **Never assert a property of cryptographically random bytes unless it holds with certainty.**
   "Not DER" was already proven by the deterministic facts: fixed 64-byte width and a compact
   verification round-trip. The first-byte check added nothing but a built-in failure rate. Its
   positive sibling (`DER starts with 0x30`) is fine — that one is a certainty of the encoding.
2. **When a review diagnoses a concrete defect, deliver the fix, not a recommendation.** I had
   root-caused the flake, named the line, and proposed the exact change — then told the author to
   file a follow-up. The user had to say "you fix it". A confirmed root cause plus a known
   minimal fix means the fix is the deliverable (workflow policy: AGENTS.md §Autonomous Bug
   Fixing).

## L18 — "Proven by mutation" is not a regression test; code that cannot be tested needs a different shape

Issue #32 (PR #37). Answering an adversarial finding — a default random source that wrote
nothing hung the whole test run in secp256k1 key generation's unbounded retry loop — I added a
limit of 16 draws to that loop and shipped it in `ef8979d` with no committed test. I had broken
the source by hand, watched the run fail in nine seconds instead of hanging, and wrote that
experiment into the plan file as the proof. I even recorded why there was no test: the
generator's source is deliberately not injectable. The external reviewer changed the limit from
16 to 1 in a copy of the assembly and all 1,356 tests still passed; an independent pass found
nine more mutations of the same loop that nothing noticed.

The experiment was real, so the change felt verified. But a one-off run shows that today's code
works; it leaves nothing behind that fails when the code regresses, which is the whole of what
AGENTS.md means by a regression test. And "it cannot be tested without an injection seam" was a
fact about the shape I had chosen, not about the requirement. The reviewer's request — tests,
with fault injection confined to testing — forced the right move: change the shape.
`Generate(Secp256k1)` now makes one draw of sixteen candidates and hands them to an internal
function over *bytes* that picks the first valid scalar. Bytes in, key out is testable with
chosen values and gives nobody a way to substitute the generator. Reverting the limit would
also have been an honest answer. Shipping it untested was not.

→ Rule: AGENTS.md §4 ("Prove the regression test is genuine"). It does not yet say that an
experiment recorded in a plan file is not a test, or that untestable production code is to be
reshaped or dropped — proposed for promotion.

## L19 — A fix made in answer to an adversarial finding is new code, written when you verify least

Three times in PR #37, each time in the code I had just been shown was wrong:

1. Round 1 showed that a source could keep the array `GetBytes` returns. I added a scratch
   buffer and a copy, and wrote "never memory the source can reach, whatever the source does"
   into the XML doc, PRD, README and CHANGELOG. An automated review approved that text. Round 2
   then reached the returned array in 3,199 of 3,200 draws by walking from the scratch array to
   the one allocated next to it. The copy was removed and the real boundary stated instead.
2. The bounded loop of [[L18]], added in answer to round 2.
3. The single-draw design that answered the review: I left the draw outside the `try/finally`,
   so 512 drawn bytes stayed on the stack if the generator failed after writing — a regression
   against the very loop I was replacing, found by round 4.

Having just had a problem demonstrated to me, I was at my most certain that I understood it,
and I checked the fix least. In the first case the fix also arrived with a *stronger* guarantee
than the code it replaced, written before anything had attacked it. What finally worked was
running round 4 against the local commit before pushing: the third defect never reached the
reviewer. A fix for a finding goes back through the pass, and the sentence that claims the hole
is closed is written after that, not with the patch.

→ Rule: [`adversarial-pass`](../.claude/skills/adversarial-pass/SKILL.md) ("Take the report
skeptically in both directions"). The skill does not yet say that the fix for a finding is
itself in scope for a pass before it is pushed or documented — proposed for promotion. See
[[L4]], [[L9]].

## L20 — A statement about a dependency's internals is a checkable fact

My Phase 1 report told the owner that Ed25519 and X25519 keys "are generated inside
libsodium", as part of the argument for keeping key generation off an injectable source. I
never looked. NSec 26.4.0 draws the seed with `RandomNumberGenerator.Fill` in managed code and
hands it to libsodium; `strings` on the assembly shows `RandomNumberGenerator` and no
`randombytes` import. That is a thirty-second check. The same report called the generator "the
operating system CSPRNG"; on Linux, .NET's is OpenSSL's, in process. An adversarial pass found
both, after the claims were in the plan, the XML docs, the PRD and the CHANGELOG.

The decision survived — five of the eight key types are still drawn inside the backends — but
the owner had ruled on an argument that contained a false statement, and the owner's own words
("always from the O.S.") then had to be reworded in every document. This is [[L12]] in a new
place: there the unchecked claim was "X does not exist"; here it was "X works like this". Any
sentence about what a backend does internally, if the argument leans on it, gets checked
against the assembly or the source before it goes into a report.

→ Rule: [[L12]]; AGENTS.md §4 (Verification Before Done). The wording there covers claimed
limitations, not claims about how a dependency behaves — proposed for widening.

## L21 — Do not open the pull request while a pass that can change the code is still running

I opened PR #37 after the first adversarial round and wrote in its description that the second
was still running. My reason was mechanical: as a subagent I could not sit idle waiting for it,
so I used the time to get the PR up. An automated review ran on open and approved head
`4b57d37`, praising the scratch-buffer `GetBytes` by name. Round 2 then broke that design, and
four later commits changed the code the approval described. A second reviewer had to state
that the earlier approval "no longer describes this head".

Opening a PR invites review; that is declaring the work done, and AGENTS.md makes the
adversarial pass part of done, not a follow-up. The honest options were to wait, to open it as
a draft, or to stop and say I could not wait. What I learned too late is that the wait was
avoidable: a subagent started with a fresh call blocks until it reports, while one resumed by
message runs in the background and leaves the caller with nothing to do.

→ Rule: AGENTS.md §4, Adversarial gate ("Run it BEFORE declaring completion"). It does not name
opening a pull request as declaring completion — proposed for promotion, with "or open it as a
draft".

## L22 — Act on a path or a branch you named and checked, not on one you assumed

Two incidents in the same issue, one cause.

**A cleanup command reached another session's worktree.** To run the BBS-absent mode I needed
the native library's copies out of this checkout's build outputs, and ran, from the repository
root, `find . -path ./native -prune -o -name "libzkryptium_ffi.dylib" -print | … | xargs rm -f`.
The prune covered `./native` only. `.claude/worktrees/adoring-brown-ca4ac2/native/…/target/release/`
matched too, and two of that worktree's cargo outputs were deleted. The command printed what
it was about to delete; I read the list after it had run. I rebuilt both files there from that
worktree's own sources, and cannot show they are byte-identical to what was removed.

**The shared checkout changed branch under me.** The external reviewer's session works in the
same main checkout and switched it to its own branch while one of my subagents ran for hours.
When I came back I ran `git checkout <sha> -- <file>` and edited four files without looking at
which branch I was on. A commit would have landed on the reviewer's branch. The orchestrator
caught it; I saved a patch, restored the files and moved to a dedicated worktree.

Both times I acted on a picture of the workspace that was hours old. The check is one command.
Delete by explicit path, or list first and read the list before deleting — never `find | xargs
rm` from the repository root, which contains other sessions' worktrees under
`.claude/worktrees/`. Run `git branch --show-current` before any git command that writes, and
always after a long wait. Where a checkout is shared, take a worktree of your own from the
first edit.

→ Rule: the issue-agent protocol's ground rules (own worktree; `git branch --show-current`
before every commit; cleanup scoped to an explicit path), added during this issue. They live
only in that session's protocol file — proposed for promotion to AGENTS.md Task Management §0
and [`issue-kickoff`](../.claude/skills/issue-kickoff/SKILL.md). See [[L10]].

## L23 — A "narrow" adversarial round ran eight hours: bound it in the brief, and know when to stop adding pins

The third adversarial round on PR #37 was scoped to one commit: a fourteen-line loop, three
tests and some wording. It ran for 7.9 hours and the orchestrator had to tell me to converge.
The fourth round, on a change of the same size, took 24 minutes and found a real regression and
a real test gap.

The difference was my brief. Round 3's had no time limit and no order of priority. It said
"attack at least these" and "ideas, not a limit", asked for mutants of every test with the
whole suite run against each, for hundred-run flakiness loops under several runtime settings,
and for every non-finding to be listed. It also let the scope spread from the loop to the
exception contracts of five entry points and a key store's idempotency ledger. And a blocking
subagent call cannot be watched or stopped: once it was out, the brief was the only control I
had. Round 4's brief said: about 40 minutes, no more than 60; work these six numbered attacks
in order; say which you did not reach.

The second thing that would not converge was the work itself. Every round found mutants that
survived the suite; I answered with another reflection or IL test; the next round found
mutants of that test. Four rounds in, the orchestrator's rule ended it: where a surviving
mutant can only be killed by more test machinery, narrow the claim — in the PRD, the XML docs
and the test names — to what the tests show, and list the survivors plainly. Tests that read
the compiled code are tripwires for a kind of change, not proofs that no change of that kind is
possible. Saying so, with the list, is the stopping point; "no surviving mutants" is not a
reachable one.

→ Rule: [`adversarial-pass`](../.claude/skills/adversarial-pass/SKILL.md). "How to run it" has
no guidance on a time box or an order of attacks, and "Definition of a completed pass" does not
say what to do with a survivor that only more machinery would kill — both proposed for
promotion. See [[L9]].

## L24 — A guard that refuses one shape was also refusing everything that looks like it

Issue #33 (BBS: accept an empty message list and an empty revealed set). My plan said the
change was "three guards, nothing else in `src/`", and its evidence was thorough about the shape
the issue named: I ran the native library with empty lists and showed it accepts them. What I
did not ask is what *else* `if (messages.Count == 0) throw` had been stopping. The answer was
every list that **reports** zero elements — and `IReadOnlyList<T>` is an interface the caller
implements. Behind the guard, the encoder sized a buffer from `Count` and filled it with
`foreach`. With the guard gone, the BCL's own `default(ArraySegment<T>)` (zero elements, an
enumerator that throws) leaked `InvalidOperationException` from `Sign` and `DeriveProof`, and a
hostile list leaked `NullReferenceException` and `OverflowException` — the exact types NFR-3
forbids, introduced by a change described as removing a refusal.

I had seen it coming. While writing tests I worked out that a `Count == 0` list with a live
enumerator would now reach the encoder, labelled it "the same class as lists with `Count ≥ 1`,
which already misbehave", and left it for the adversarial pass to judge. The orchestrator's
brief had asked for precisely this inventory ("what else each guard was incidentally
protecting"). The pass found it in twenty minutes; I could have fixed it before the pass ran.

Before removing a guard, list every input it rejects, not just the one the issue wants
accepted — for a count check, that is everything that can answer the count. And "it is the
same class as something already broken" is a reason to look at whether the change widens the
class, not a reason to move on.

→ Rule: [`input-validation-sweep`](../.claude/skills/input-validation-sweep/SKILL.md) (family
(c)). The skill has no step for *relaxing* validation — "enumerate what the removed check was
incidentally rejecting" — proposed for promotion. See [[L1]], [[L3]].

## L25 — When one input comes to carry the whole statement, re-run the boundary checklist for that input

Same issue. With no messages, a BBS signature covers the header and nothing else. The store's
return-path defense (NFR-6.3: verify against a private snapshot, hand the backend a separate
copy) was applied to the messages and not to the header: `SignBbsAsync` gave the injected
provider the same header array it later verified against. A provider that wrote to that buffer
signed its own header and the store returned the signature. The hole dates from 1.6.0 and my
change did not create it, but my change made the header the entire signed content, and I added
a PRD acceptance criterion — "a zero-message signature over another header is rejected" —
whose test used a provider that politely left the buffer alone. The asymmetry sat in ten lines
of a method I was editing, under a comment explaining why the *messages* are copied.

Two things to keep. First, a shape change can promote an input from "one of several things
covered" to "the only thing covered"; that input then deserves the full delegating-type
checklist on its own, even when the code path is old. Second, a test double that cooperates
proves the cooperative case: the test was named for rejection and exercised only a provider
that returned a stale signature, never one that tampered. [[L15]] said a test's name is a claim;
this is the same lesson at a trust boundary.

The fix has an edge worth stating as plainly as the fix: the pass then reached the store's own
snapshot from the handed span with `Unsafe.Subtract`, because the two arrays are allocated side
by side. The copy stops a provider that writes to what it was handed, and nothing more — the
docs say exactly that, as [[L19]] taught after the same thing happened to `GetBytes`.

→ Rule: NFR-6.3; [`adversarial-pass`](../.claude/skills/adversarial-pass/SKILL.md) ("Mutable
buffers, both directions"). Neither says to re-apply the checklist per input when a change
alters what an input is responsible for — proposed for promotion. See [[L9]], [[L13]].

## L26 — Bytes cannot prove who made a randomized artifact; say what the test shows instead

Same issue. The draft has no fixture for the new shapes, so the vectors come from a second
implementation. I named the tests `…AcceptsTheSecondImplementationsProof…` and wrote that the
tool "carries the provenance of the vectors". The pass replaced all four pinned proofs with
proofs NetCrypto had derived itself: every test and the tool's check stayed green. A BBS proof
is randomized, so nothing in its bytes says where it came from; only the deterministic
signatures can be re-derived and compared. The claim was unprovable by construction, and no
amount of test machinery would have changed that.

The honest version cost nothing: the tests say "the pinned proof", and the docs say what is
shown (NetCrypto verifies it; the second implementation verifies it too), what is recorded
rather than shown (who produced it), and how to see it again (regenerate, then run the tests).
When a vector is not published bytes, ask of each field whether its origin is checkable —
deterministic output is, randomized output is not — before naming a test after its source.

→ Rule: AGENTS.md §2a, spec-vector coverage sweep ("pinned against **published bytes**, not
writer/reader parity"). It does not cover cross-implementation vectors or randomized
artifacts — proposed for a sentence there. See [[L15]], [[L23]].

## L27 — [[L19]] and [[L21]] held again, an hour after I read them

Same issue; two recurrences, recorded because reading a lesson did not prevent either.

*A fix for a finding, least checked.* Answering the lists finding ([[L24]]) I wrote a helper
that reads each caller list once — and sized its snapshot with `new T[count]` before reading
any element. A list claiming `int.MaxValue` elements now threw `OutOfMemoryException` in calls
that had allocated nothing before. My own plan cites the store's rule against exactly this
(FR-7b rule 9: an absurd `Count` must never surface "as an `OutOfMemoryException` at the
snapshot allocation"). I held it as a rule about the store rather than about reading an
untrusted `Count`, and wrote the opposite into new code while fixing something else. Round 2,
run against the local commit before anything was pushed, caught it — which is the half of
[[L19]] that did work.

*Waiting, as a subagent.* [[L21]] notes that a subagent resumed by message runs in the
background while one started fresh blocks. I resumed the round-1 agent by message to reuse its
harness, then ended my turn to wait as the protocol says — and the harness required a
hand-back, so the orchestrator received a status report in place of a finished phase. For
round 3 I started a fresh agent and pointed it at the earlier agent's scratch files, and the
call simply returned when it was done. When I am the subagent and need the result before I can
continue, the fresh, blocking call is the one that lets me wait.

→ Rule: [[L19]], [[L21]]; the issue-agent protocol ("If you are waiting on a subagent, end your
turn") does not say that ending a turn hands back — proposed for a correction there.

## L28 — "Same results, same exceptions" is not "same behavior": compare the work done before a rejection

PR #45 review, issue #33. The single read of [[L24]] copied each caller list and validated it
afterwards. Three adversarial rounds compared it with the code before it — exception type,
`ParamName`, message text, signatures byte for byte across nine container kinds — and found the
outcomes identical. Round 3 even measured allocation, on *valid* input, and I answered by
narrowing a CHANGELOG sentence to "same results and exceptions, one transient copy". The
reviewer measured the other path: a 100,000-element list whose first message is `null` had cost
one read and 1 KB, and now cost 100,000 reads and 1.8 MB. Validation had moved from "as each
element is read" to "after all of them", and nothing I compared could see that, because every
comparison was of what came out, never of what was done to get there.

Two things went wrong, and the second is the one to keep. The first: an equivalence check has
axes — outcome, order of faults, reads, bytes, time — and I checked the first two and called
it "behaves as before". The second: when round 3 handed me a cost, I treated it as a claim to
narrow. The protocol's convergence rule says to narrow a claim when only more test machinery
could support it; it does not say to narrow a claim when a small change to `src/` would make
it true again. I applied the rule that ends rounds to a finding that deserved a fix.

The repair then took two tries, each instructive. Checking indices before the messages are
read means checking them against a message count that is still only a claim, so the flag array
`DeriveProof` had always used would be sized from a claim again ([[L27]]). I replaced it with
a hash set — and round 4 drove the set quadratic with indices chosen to collide, and showed it
costing fifty-odd bytes an index. The version that held keeps the flags while they are harmless
if the claim is false (1 MiB) and uses a sorted set beyond. What finally made the code stable
was writing its four rules down in one place — read once; check each element as it is read;
no allocation sized from a claim; the caller's own exceptions pass through — and deriving both
the code and the tests from that list, instead of adding each property as a patch on the last.

When replacing how input is read, write the invariants first, and when comparing with the old
code, measure reads and bytes on the *rejecting* inputs — first element bad, last element bad —
as well as outcomes on the accepted ones.

→ Rule: [`input-validation-sweep`](../.claude/skills/input-validation-sweep/SKILL.md) step 2
("validate … *before* the call"). It says nothing about preserving *when* a check fires
relative to reading the input — proposed for promotion, with "measure work before rejection
against the previous code". The issue-agent protocol's convergence rule could say that
narrowing is for claims, not for regressions a small fix removes. See [[L2]], [[L19]], [[L23]].

## L29 — A behaviour change in what a verifier *accepts* is a security question first, whatever the input's contract says

Issue #51 (zkryptium 0.6.1 → 0.9.0). My Phase 1 table showed that 0.6.1's `VerifyProof` returned
`true` for unsorted indices next to messages in ascending order (`[2, 0]` with `[a, b]`), and I
filed it under the CHANGELOG's "Changed" as input outside the draft's contract — the L16 axis.
The adversarial pass read the same row as an attack: the API pairs `revealedIndices[k]` with
`revealedMessages[k]`, so that `true` told the caller *a* was at index 2 when the proof disclosed
it at index 0. A holder with a valid proof could move a message to another position, on every
version through 1.7.1, and the stop-gap I had written for verifiers who cannot upgrade did not
mention it.

L16 decides how to *version* a change in behaviour on invalid input. It says nothing about
whether the old behaviour was exploitable. For a verify-style method those are separate
questions, and the second comes first: for each input whose result flips from `true` to
`false`, ask what the old `true` claimed, in the API's own terms, and whether that claim was
false. If it was, the old `true` is a security entry and belongs in any stop-gap, whatever the
SemVer classification.

A smaller pattern from the same issue, kept because it avoided pinning a contract violation:
when the identity key made `DeriveProof` throw the same `CryptographicException` as any key that
does not decode — a type that NFR-3 may itself call wrong (#41, #47) — the test asserts "same
exception type as for an undecodable key" instead of the type itself. It fails on the old build
(a proof was returned) and keeps working when the mapping is fixed uniformly.

→ Rule: [`adversarial-pass`](../.claude/skills/adversarial-pass/SKILL.md) ("Success ≠ validity"
covers proof generation, not what a verifier's `true` asserts) — proposed for promotion: "for a
verifier whose accept set changes, state what each formerly accepted input claimed". See
[[L16]], [[L12]].

## L30 — "Not only zeros" is not "no zeros": a test that avoids a value proves nothing about it

Issue #41. The regression tests append 1 to 31 bytes to a valid BBS proof and expect `false`.
Mindful of [[L3]] — zero buffers are a blind spot — I filled the tail with a non-zero pattern and
nothing else. The adversarial pass built a decoder that drops the remainder only when it is all
zero, and all 93 cases passed against it. A parser that treats zero padding specially is a
plausible bug, not a contrived one, and my test was blind to exactly that input.

L3 says a zero-filled input must not be the *only* negative case, because it can take the happy
path by accident. Read as "never use zeros", it creates the opposite gap. When the content of
an input is supposed not to matter, include an all-zero fill as well as a varied non-zero one.
That catches the plausible bug, special-casing zero padding. It does not catch a check keyed to
some other fixed value: the second round's mutants that dropped an all-`0xFF` tail, a tail whose
bytes equal its length, or a tail repeating the proof's last byte all passed the two fills. Those
are contrived, so they were listed as survivors rather than chased with a fill each ([[L23]]).
Two fills are not "any content", and the test's remarks say which two.

The same round found the fix's own claim false: I had written that test discovery calls no native
code, and the shape list I added was read during discovery, which ran the class's type
initializer and with it the BBS provider's library probe. [[L19]] again — the sentence that
explains a fix gets the same check as the fix.

→ Rule: [`input-validation-sweep`](../.claude/skills/input-validation-sweep/SKILL.md) ("Zero
buffers are a blind spot") — proposed for a sentence there: "and so is never using them; when the
bytes should not matter, test an all-zero fill and a varied non-zero one". See [[L3]], [[L19]],
[[L23]].

## L31 — A cap on one call is not a bound on cost: say which one the fix gives

Issue #56 capped the messages a BBS proof may cover, so one `VerifyProof` call costs at most about
1.7 s at the default instead of 12.6 s for a 960 KB proof. The CHANGELOG headline I wrote said "a
proof's sender no longer chooses how long `VerifyProof` works". The adversarial pass showed that
at the default, a 131 KB proof still costs 13 µs per byte, the same rate as before the fix, and
fourteen of them kept fourteen cores busy. The body of the entry already said one proof "can
still cost about 1.7 s"; the headline claimed more than the body. [[L19]] again: the sentence that
announces a fix was written with the patch, before anything had attacked it.

For a denial-of-service fix, a cap has three axes: the cost of one call, the cost per input byte,
and the cost in aggregate. Each sentence should say which one it bounds. This fix bounds the
first, leaves the second unchanged up to the cap, and leaves the third to rate limiting. The docs
now say "bounds one call, not the cost per byte", with the figure.

→ Rule: [`adversarial-pass`](../.claude/skills/adversarial-pass/SKILL.md) ("Take the report
skeptically in both directions") and [[L19]]. Neither says to state which axis a resource bound
covers. Proposed for promotion to the skill's checklist: "for a resource bound, state per call /
per byte / aggregate".

## L32 — A managed check on caller memory says nothing about what native code reads next

Issue #54 made `IsValidEcPoint` validate BLS keys. Before it, the BLS branch returned `true`
without reading the key; after it, the caller's live `byte[]` went straight to Nethermind's
`TryDecode`. Nethermind reads the flag byte in managed code to decide that 48 bytes are enough,
and blst then reads the same byte again to decide how many bytes to read. The adversarial pass put
the key at the end of a page and raced byte 0 from another thread: blst read 48 or 96 bytes past
the array, and the process died with SIGBUS. `FromPublicKey` and `ExtractPublicKey` were safe only
because each happened to copy its input first. The fix is to decode a private, exact-length copy,
so the byte that was checked is the byte that is read.

Two smaller things from the same issue:

1. **A pasted vector can be a different test.** I copied two G2 vectors from a finder's output with
   one byte too many, so the "off the curve" and "outside the subgroup" cases were really refused
   by the length check. The independent re-check of each vector (BigInteger arithmetic for
   "on the curve", `[r]·P` for "in the subgroup") caught it. Build vectors in code, and assert
   that every correct-length case really has the correct length.
2. **[[L19]] again.** I wrote "a BLS check never throws on any input" in the comment that
   explains why the branch sits outside a catch-all. The over-read disproved it, and so did
   round 2: a host-installed `DllImport` resolver also makes Nethermind's type initializer throw.

→ Rule: when a change routes caller-owned memory into native code that did not see it before,
pass a private copy, or prove that the callee reads each byte once. Proposed for the
[`adversarial-pass`](../.claude/skills/adversarial-pass/SKILL.md) checklist ("Mutable buffers,
both directions" covers injected providers, not native decoders that re-read their input). The
same pattern in `DefaultCryptoProvider.Verify` (BLS) predates #54 and is reported. See [[L9]],
[[L13]], [[L19]].

## L33 — A prepared release can still be unavailable to consumers

The #56 plan described 1.8.0 as tagged at the #55 merge. The BBS work-cap and BLS import
documentation then used 1.8.0 as a published baseline. On 2026-12-03 the remote tags still
ended at 1.7.1, and NuGet returned 404 for the recommended 1.8.0 package. The version in
the props file and the dated changelog heading had established release intent only.

See the [per-release hygiene rule](../netcrypto-prd.md#8-phases-and-gates).

## L34 — Closing #62 before its evidence was complete

I closed #62 after verifying both published packages. Its acceptance criteria also required a
post-fix measurement of BLS scalar residue with a positive control and an independent adversarial
pass. Our compiled-code tests established buffer ownership and cleanup instructions. They could
not establish the observed contents of memory after each operation. I disclosed those limits in
the closing comment and still marked the issue complete. The reviewer reopened it.

Apply the [verification gate](../AGENTS.md) to each acceptance item before closure. Record the
specific evidence beside the item and keep any outstanding measurement or review open until its
result arrives or the owner explicitly revises the criterion.

## L35 — Reviewing a shared provider boundary

The first changelog entry described the BBS case that prompted the size guard and omitted its
effect on custom providers in other wrappers. The wipe test exercised the helper directly and
stayed green when the production caller bypassed it. In this review we traced each public entry
point to the guard, documented its exception parameter, and verified that the production caller
uses the helper whose cleanup the behavioral test observes.

The follow-up review found a separate gap in the allocation check. Rejecting a small wrong-length
key before the provider callback does not establish how much stack the caller allocated. The
regression now checks the constant operand of the actual allocation, which can be verified without
constructing a large key or crashing a test process.

## L36 — An acceptance criterion that covers every case needs evidence for every case

The #40 tests used one inventory to check registration precedence for four providers, and the FR-9
criteria also promised to preserve the other defaults for every override. Two separate tests still
covered that second guarantee for only two providers. The owner demonstrated that the whole suite
passed when a custom BBS provider suppressed the key generator or a custom key generator suppressed
the crypto provider. Checking preservation within each theory row closes both gaps. Running each
temporary registration change against the entire DI class also showed that the BBS precedence change
fails the existing proof-limit test alongside the new case. The PR description now records both.

The re-review showed that resolving a provider of the expected type can still miss a change from a
singleton registered by implementation type to a transient or factory. Checking the descriptors in
the same rows makes both parts of the registration contract observable.

→ See the [verification gate](../AGENTS.md) and [FR-9](../netcrypto-prd.md#fr-9--dependency-injection-registration).

## L37 — Spec alignment can break a documented caller

The #49 change followed the draft’s disclosed-index order. Existing NetCrypto
documentation and tests promised that derivation accepted unsorted indices and
produced a proof for the sorted set. Checking only the draft missed that
compatibility contract. The external review confirmed that the stricter input
validation breaks a working call. The same review caught the removal of a
historical verification warning and allocation rationale that still applied.
Record the breaking impact and preserve unchanged contracts when updating the
affected documentation.

The maintainer subsequently corrected the planned release target. The PR and
issue plan needed the same correction, while the compatibility label continued
to describe the same contract change.

→ See the [per-release policy](../netcrypto-prd.md#8-phases-and-gates) and
[issue #49](https://github.com/moisesja/crypto-dotnet/issues/49).

## L38 — Key cleanup starts at acquisition

The #38 follow-up matched the compiled `finally` and selected operations
inside its protected region. A validation call could still move between
successful acquisition and the scope and throw while the key was live.
The assembly regression now checks for intervening calls. It also names
all four known paths so narrowing the scanner fails even if it still
finds recoverable signing.

The first explanation called the pinned backend's retained key bytes a
possibility. The re-review found the complete key in two backend buffers
after every successful signing call. Document the pinned version and distinguish
the observed versions and buffer residue from tests of individual object
disposal.

See [the verification gate](../AGENTS.md) and [the external re-review](https://github.com/moisesja/crypto-dotnet/pull/101#pullrequestreview-6190931087).

## L39 — A fix pushed to a review-only pull request does not reach `main`

PR #99 closed #46 while its first criterion was unmet: a wrong-length stored key was still
reported as the caller's invalid request. The external review on #104 found it, which is [[L34]] a
second time. The follow-up commit fixed the code and was pushed to #104's own head branch. #104
exists only to show a diff; its base is `review/external-issue-46-base`, so merging it would have
updated that branch and left `main` unchanged. The hosted checks ran against the same stale base.

The re-review then reported this as "`81fa1f4` is not on `main`, and this PR cannot put it there".
The owner could not tell from that sentence what was wrong or what to do. A verdict has to say, in
plain words, where the code is, where it needs to be, and the one action that gets it there.

A fix for a review finding goes on a `fix/` branch cut from current `main` and into a pull request
whose base is `main`, as #109 did for #103. Merging onto a moved `main` can also duplicate a
changelog heading without a conflict, so read the merged `[Unreleased]` section before pushing.

→ See [Task Management](../AGENTS.md) (Branch First) and
[the re-review](https://github.com/moisesja/crypto-dotnet/pull/104#pullrequestreview-6204367455).

## L40 — An encoder allocation can own a public argument fault

The #43 plan traced explicit throws and corrected null-element attribution.
The acceptance criterion also covered failures from size calculations,
allocation, and copying. The external review found size-related faults in
the shared encoder and showed that #50's wording still omitted
`revealedMessages`. The pre-merge review was internal, and its focused test
count lacked a reproducible filter. The external review arrived after merge
and #43 had to be reopened.

See the [verification gate](../AGENTS.md), the
[input-validation sweep](../.claude/skills/input-validation-sweep/SKILL.md), and
the [external review](https://github.com/moisesja/crypto-dotnet/pull/102#pullrequestreview-6197485813).

## L41 — A guard behind a check that implies it is dead, and a helper test cannot see a call site

PR #108 left the index size check in `EncodeIndices`, which runs after both lists are read.
Valid derivation indices are never more numerous than the messages, and every message encodes
to at least as many bytes as an index. So in `DeriveProof` the message check always fired
first. `VerifyProof` reads its messages first, so a longer index list was copied in full before
the count mismatch returned `false`. The XML docs, FR-5 and the changelog promised an exception
that no caller could receive. The five committed tests passed a name to the size helper and
asserted that the same name came back. The four public-call checks ran only in a scratch copy
with a lowered limit. Nothing committed would have noticed a wrong name at a call site or a
disconnected guard. The external review found both problems.

Each check was correct on its own, and each test passed. Neither showed that the documented
fault could be reached from the public method. For each documented fault, build the input that
reaches it through that method and ask which earlier checks it must pass first. If an earlier
check implies it, the guard is dead. The lowered limit belonged in the committed suite as an
internal seam, not in a scratch copy. A check that can regress needs a committed test that fails
when it does.

The adversarial pass on the fix found that the lowered limit had blind spots of its own. 164 is a
multiple of 4, but `Array.MaxLength` leaves a remainder of 3 when divided by 4. So an index length
computed one byte short passed every test, and at the real limit it would have accepted a list too
long to encode. No test crossed at the first element either. A seam is evidence only for the
arithmetic it shares with the real limit. A second limit of 167, with the same remainder, and a
crossing at the smallest limit, four bytes, closed both gaps.

→ Rule: [`input-validation-sweep`](../.claude/skills/input-validation-sweep/SKILL.md) step 4
("Reach every documented fault through the public method"). See [[L18]], [[L40]], and
[the external review](https://github.com/moisesja/crypto-dotnet/pull/108#pullrequestreview-6271192990).

## L42 — A sibling member under the same contract belongs in the issue's PR, not a follow-up

A defect found while fixing an issue, under the same contract on a sibling member, belongs in
that issue's PR, not a follow-up. Owner moved "store disposed during the lock wait" and
"KeyPairSigner ignores its token" into #48. A different contract (F7, key wipe) stays a
follow-up.

The #48 work had filed both as follow-ups. Each sat on the contract #48 was already fixing. The
first was the disposal half of the same in-lock check. The second was the same `ct` parameter on
a sibling signer. Filing them separately would have shipped a contract that was knowingly honored
on some members and not on others. The test for which list a finding goes on is the contract,
not the file or the issue title.

## L43 — "Converged" needs a definition, or adversarial rounds never end

On #48 the adversarial loop ran eight rounds over five hours. On #114 it ran five more after the
only `src/` fix, producing 12 commits of test pins and sentence narrowing ("state only what the
exception filters see", then "stop describing when the filters run"). The brief said to stop
once a round found no `src/` defect or false claim. Each agent treated every refinement of a
correct sentence as a "false claim", so the condition was never met.

A false claim is a shipped sentence that promises behavior the code does not have. Making a true
sentence more precise is a wording item. What ended the #114 loop was deleting the mechanism
sentence that kept attracting counterexamples, not refining it again.

→ Rule for orchestrator briefs: define "false claim" as above. Run a full round only after a
`src/` defect or a false claim. Cap at two full rounds after the last `src/` fix. Apply wording
and test-gap items directly. When a mechanism description keeps drawing counterexamples, delete
it. Proposed for promotion to `orchestrating-release-fixes` and `adversarial-pass`. See [[L19]].

## L44 — A test that pins "either outcome is allowed" pins the bug when the reading is wrong

#114's three `ATokenCancelledWhileTheClockRuns` tests *required* the mutations to succeed after
the caller's token was cancelled while the clock ran. Adversarial round 2 had concluded that FR-7b
rule 6 "allows either". The published interface did not allow it: it promises
`OperationCanceledException` with no state change before irreversible acceptance. Seven rounds
of passes never questioned the tests, because the tests encoded the agents' own reading. The
external reviewer read the contract literally, and the tests were the first thing that had to be
inverted.

→ Rule: assert what the published contract promises, or leave the case out and say why. Never
encode an ambiguity as a passing test. If the contract really is ambiguous, that is a question
for the owner, not a test. See [[L15]] (claims in test names).

## L45 — Parallel subagents need their own scratch directories

#118's brief gave its parallel test-porting subagents `<scratch>/repo` as a working copy. The
scratchpad is shared by every agent in the session. One subagent rsynced the worktree over
another's edits, and a third moved files it did not own into `scratchpad/removed`. No worktree
was damaged, but every count, mutant kill and ported diff produced in the shared copy had to be
re-derived before it could be trusted.

→ Rule for briefs: every subagent gets a uniquely named directory (`scratchpad/<issue>-<task>/`)
and must never move or delete files it did not create. Results from a shared copy are not
evidence. Proposed for promotion to `orchestrating-release-fixes`.

## L46 — A gate agent the parent must wait for has to be a blocking call

#48's sub-orchestrator resumed its round-2 adversarial agent through SendMessage. That runs the
child in the background, so the parent yielded to wait and the harness ended its run. Nobody was
reading the round's result, and the PR was stalled for about 20 minutes until the orchestrator
resumed the parent by hand.

→ Rule: every gate agent whose result decides whether to push (adversarial pass, sweep) is a
fresh, blocking Agent call. Never resume a child by message and then yield. Proposed for
promotion to `orchestrating-release-fixes`.

## L47 — "Refs" does not stop GitHub from closing a linked issue

#121's body said "Refs #39 #118", and #118 had to stay open until the legacy removal landed.
GitHub links an issue to a PR through the Development sidebar as well as through closing
keywords. Merging closes every issue in `closingIssuesReferences`, whatever the body says. #48,
#39, #114 and #118 were each closed by their merge in this run, not by a closing keyword. The
check before merging #121 showed only #39 linked, so #118 survived. Without the check, the merge
could have closed it.

→ Rule: before every merge, read `gh pr view <n> --json closingIssuesReferences` and confirm it
names only the issues the merge completes. After the merge, post the closing record as a
comment, because the issue may already be closed.

## L48 — A watcher that is not re-armed is a missed review

The orchestrator polls for new external reviews with a background watcher that exits on the
first new review. After #126's second review it was not re-armed. The first review on #128 then
sat unseen until the maintainer asked why nothing was happening.

→ Rule: re-arm the review watcher in the same turn that handles a review, every time. That is
part of handling the review, not a follow-up. Proposed for promotion to
`orchestrating-release-fixes`.

## L49 — Early pushes leave an in-flight round's findings without a home

At the maintainer's request, #125 was pushed twice while its adversarial round was still
running, and then merged. Round 7 finished after the merge and found a real `src/` defect: an
ordinary-path lock hold-off on `KeyPairSigner.SignAsync`. It also found a false doc claim and a
test that passed 22% of the time with the fix reverted. None of it could go in the merged PR.
Verified and filed as #127.

Pushing early on request was right; the owner owns the trade-off. The lesson is bookkeeping:
when a PR merges with a gate still running, the orchestrator owns that gate's result.

→ Rule: when a PR merges while its adversarial round or sweep is still running, wait for the
result. Verify any `src/` defect or false claim against `main`, and file it the same day. Do not
let it die with the sub-orchestrator.

## L50 — Affine validation and pass-through need distinct checks

The #131 external review found that a test grouped field-range, zero-coordinate and
affine-equation failures under one assertion. Each reaches a different validator branch, and
the first failure hid the remaining cases. The review also found that the normalizer treated the
one-byte SEC1 infinity encoding differently from other pass-through inputs.

The follow-up split the cases into named theory rows and checked exact supported SEC1
conversions against published points. The pass-through cases now pin whether the caller's
array is returned and check the stricter import behavior separately.

The re-review identified a gap in the affine-equation evidence. A test can reject an X
coordinate with no curve solution without showing that the caller checks Y against X.
An in-range X with a curve solution establishes only that some Y is valid for it. Field range,
the existence of a solution for X and the supplied affine relation are separate assertions.
Unit coverage of the underlying validator also leaves its caller's wiring
unverified. The follow-up pins that call chain separately and records the remaining
behavioral coverage in the issue plan.

→ Rule: [input-validation-sweep](../.claude/skills/input-validation-sweep/SKILL.md), step 4.
The normalizer and strict import contracts live in FR-19 and NFR-3.

## L51 — Evidence has the scope and revision of the check that produced it

The #132 review found that a parameter-name mutation had been recorded where the issue
requested evidence from reverting the guard. The mutation measured only whether the
assertions checked `ParamName`. The external reviewer found two additional regressions,
both for empty JWK coordinates. The same PR carried a local test count from before
retargeting to `main`, when the test suite was smaller.

The follow-up attributes the independent baseline result to its reviewer, records which
cases preserve established behavior, and reruns the build and the available conformance
suite against the reviewed base. The task record identifies the limits of the defensive
review and the scope of the test filter.

The next review found that the new guards' revert evidence had been left out again and
that the task plan still described the old automatic closing link. It also found that
the phrase "cannot run in this environment" obscured a safety boundary behind wording
that sounded like a tool failure. The updated record cites each review separately,
checks GitHub's current closing references, and identifies the reason for the local
filter. It records the JWK cleanup guarantee as source-reviewed control flow.

→ Rule: AGENTS.md §4 and [input-validation-sweep](../.claude/skills/input-validation-sweep/SKILL.md),
step 4. See [the external review](https://github.com/moisesja/crypto-dotnet/pull/132#pullrequestreview-6302096529).

## L52 — Test a width guard with inputs that pass later value checks

After #127 moved digest signing to a fixed-size snapshot, its short private-key
tests still used all-zero inputs. The external reviewer showed that weakening the
length guard left those tests green because the later zero-scalar check throws
the same parameter-named exception. The earlier precedence test also combined
an invalid public length with a correctly sized scalar, so it missed a change
in the relative order of the two length checks.

The follow-up uses non-zero short inputs and a row where both key lengths
are invalid. The review also showed that calling a verification step
"unavailable" left readers guessing whether the scratch environment was broken.
The record now names the session constraint, distinguishes the local contract
checks from the external pass, and cites the revision the reviewer exercised.

See the [verification gate](../AGENTS.md), the
[adversarial-pass procedure](../.claude/skills/adversarial-pass/SKILL.md), and the
[external re-review](https://github.com/moisesja/crypto-dotnet/pull/133#pullrequestreview-6309701208).

## L53 — Verify the trust source and timing before citing downstream code

In the #134 review, a derivation-time verification through a public key embedded in the
base proof was initially cited as evidence for a trusted-key receipt gate. The two checks
use different sources of trust and run at different points in the credential lifecycle.
The same review found that an altered signature failing the verification equation had
been used to characterize all inputs with the same invalid scalar encoding.

When changing a security contract, record the trust source, call site and check timing
for every downstream example. Distinguish decode validation from the cryptographic
equation and verify the acceptance criteria at the boundary where each check belongs.
See [the PR review](https://github.com/moisesja/crypto-dotnet/pull/134#pullrequestreview-6313374022).

## L54 — To test a decode rule in a verifier, the input must satisfy the equation

The first zero-scalar test for #52 took a valid signature and overwrote `e` with zero. That
input also fails the verification equation, so `Verify` returned `false` with or without the
new guard in `bbs_verify`. The Rust test called the helper and could not see whether
`bbs_verify` used it ([[L41]]). The re-review removed the guard from `bbs_verify` alone and
every test still passed. This is [[L52]] again, in a verifier: the input failed a later
check with the same result.

The follow-up test has the issuer make the signature for a chosen scalar from the secret
key, so the equation holds for `e = 0` and only the decode rule can return `false`. A
control with `e = 1`, built the same way, verifies. When a rule rejects an encoding, build
the input so that every other check passes, show a control that is accepted, and remove the
rule at each call site in turn to confirm the test fails there.
See [the re-review](https://github.com/moisesja/crypto-dotnet/pull/134#pullrequestreview-6313534660).

## L55 — Check release admission where publishing credentials are issued

The #135 review identified a gap between the tagged workflow's admission checks and
the NuGet policy that controls credential issuance. It also found that the tests
exercised the Python guard without checking that the workflow required it.

Document which repository and publisher settings enforce access across workflow
revisions. Verify the workflow wiring separately from the guard, and attach the
runner evidence used to claim each control works.
See [FR-21](../netcrypto-prd.md#fr-21--releaseyml-on-tag-v) and
[the PR review](https://github.com/moisesja/crypto-dotnet/pull/135#pullrequestreview-6314254489).


## L56 — Follow shared decode and identity rules into new operations

During the PR #136 review, the baseline BBS exports rejected a zero signature scalar
while new holder-binding exports read the same encoding without the shared reader.
The blind-signing store route also inferred that it needed private holder state
to check issuer identity, even though the issuer can derive its own public key
from the stored signing key.

Trace shared format rules through every consumer of that format, including new
exports. When reviewing a delegated signer, distinguish issuer key identity from
holder-side signature verification and identify where the store can validate each
trust boundary. See [the PR #136 review](https://github.com/moisesja/crypto-dotnet/pull/136#pullrequestreview-6316703824),
the [FR-5 rules and NFR-6](../netcrypto-prd.md), and [[L54]].

## L57 — Resolve capability interfaces from the final provider registration

PR #136's first fix selected the holder-binding source while adding the default
services. A caller who registered a BBS provider with a lower proof limit later
got the intended instance through the base service and a second provider through
holder binding. Treat a capability interface as a view of the provider selected by
the final container. Exercise registration in both orders, replacement, and scope
disposal. Aliasing a disposable object through a second service factory can change
its ownership, so the holder service forwards to the scoped instance without
claiming ownership.

The review also exposed a verify test whose result was the same at two rejection
points. When the decode rule is the subject of the test, observe the next boundary
and use a valid input to prove the observation works. A malformed input should
never reach the backend. See [the re-review](https://github.com/moisesja/crypto-dotnet/pull/136#pullrequestreview-6316919550),
[FR-9](../netcrypto-prd.md#fr-9--dependency-injection-registration), and [[L54]].

## L58 — Check which layer a fixture exercises

[PR #137's review](https://github.com/moisesja/crypto-dotnet/pull/137#pullrequestreview-6320386877)
found that the published proof ran through a private helper. Its disclosures
cannot be expressed by either exported profile. The exported round trips also
used the same implementation on both sides. Name the layer beside each vector
claim, and compare narrower profiles in both directions with the underlying
primitive when no published fixture matches. See [FR-5](../netcrypto-prd.md)
and [[L54]] for the separate decoder rule.

The older-library test also predated holder binding. When adding an optional
capability, exercise the last build with its immediate predecessor as well as
the build with no optional features. The compatibility checks are in
[FR-20](../netcrypto-prd.md#fr-20--buildyml-every-pr-and-push-to-main).

## L59 — Follow the validation contract through each caller

The [PR #137 re-review](https://github.com/moisesja/crypto-dotnet/pull/137#pullrequestreview-6321312041)
found that the first follow-up covered the reviewer's examples but missed
three issuer key widths. A direct test of the disclosure helper also failed to
show whether the verifier export used it. Follow the
[input-validation sweep](../.claude/skills/input-validation-sweep/SKILL.md) at
each caller, including repeated parameters on different operations. Observe
the handoff when the same return value can arise on either side. See [[L41]]
and [[L54]].

## L60 — A file outside the repository cannot be linked from inside it

Two consecutive PRs, #142 and #143, shipped a task plan whose opening lines linked the
milestone plan `todo20261213-milestone-2.0.0-round-2.md`. That file lived only in the
maintainer's main checkout, uncommitted, so the link was dead on every branch. Both external
reviews flagged it. The cause was upstream of either PR: the orchestrator's brief listed the
milestone plan's absolute path under "Read first", and each issue orchestrator cited what it
had read, in the form the repository's other plans use.

An orchestrator's brief is an input to every document its agents write. A path given only
so the agent can read a file becomes a link in the agent's output unless the brief says
otherwise.

→ Rule for orchestrator briefs: name every file that is not tracked on the working branch,
and say to refer to it in plain text, never as a link or path. Before opening a PR, check
the task plan's relative links against the branch tree. See [[L39]] and
[[L51]].

## L61 — "The message omits the input" needs a second input to compare with

#139 removed caller text from refusal messages. The first tests fed a 1 MiB value and a value with
control characters, then checked that the message was short, held no control character and did not
contain a run of eight `Z`s or the planted words. A mutant that echoed the first seven printable
characters passed every one of them. The fix was to assert that the message equals the message for
another unsupported value. The second round then showed the reference values ("unsupported", `MD5`)
sat outside a mutant that echoed only values of 4 to 10 characters, so the references became realistic
names (`P-192`, `RSA`, `SHA1`). An absence check covers only the marker it looks for; equality with
another input's message covers every echo that differs between the two.

The same change made one message misleading. `Hkdf` used to say "Unsupported hash algorithm 'SHA-256'.
Supported: SHA-256, …"; without the echo, a caller who passed "SHA-256" read "expected one of SHA-256".
`HashAlgorithmName` compares `Name` ordinally, so the message now lists `SHA256, SHA384, SHA512`. When a
message stops showing the caller's value, the names it lists must be spelled exactly as the method
matches them.

→ Rule: NFR-3 ("Caller text in exception messages"). The
[`input-validation-sweep`](../.claude/skills/input-validation-sweep/SKILL.md) has no step for message
content — proposed: "to show a message omits the input, compare it with the message for a different
input". See [[L30]], [[L41]].

## L62 — A sentence written for one case is read on every path that reaches it

PR #146's external review found three problems, and two had one cause. A gate had found that a
non-canonical DER signature from a store got a misleading message. I appended "or returned a
non-canonical DER encoding" to the two "does not verify" messages, called the edit wording, and
sent it past no gate. Those messages fire for all ten signing algorithms, and seven of them have
no DER. The same review found NFR-3's new bullet saying every ECDSA key type accepts both S
variants "in both signature formats". That holds for the three NIST curves; secp256k1 has one
format. I wrote both sentences with the NIST DER case in mind and put them where every case reads
them.

The third problem was the DER test oracle. It modelled the reader's limit on each INTEGER but not
its 255-byte limit on the SEQUENCE, and its sweep reached neither, so "the reader agrees with the
oracle" held only over inputs that could not tell them apart. The pass on the fix then found two
more header mutants at the same boundary.

Before adding a clause to a message or an item to a list, enumerate what reaches that sentence
(every algorithm id through the path, every key type the list covers) and check it for each one.
A change to a `src/` message made in answer to a finding is code, and it goes back through the
gate. An oracle that stands in for a reader models every limit the reader documents, and its
sweep crosses each one.

→ Rule: [[L19]] (a fix for a finding is new code), [[L41]]. NFR-3 ("Caller text in exception
messages") governs what a message may contain, not whether it is true on every path that reaches
it. Proposed for the [`adversarial-pass`](../.claude/skills/adversarial-pass/SKILL.md) checklist:
"for each message or doc sentence the change adds, list the inputs that reach it and check that it
holds for each". See [[L43]] and
[the review](https://github.com/moisesja/crypto-dotnet/pull/146#pullrequestreview-6338468474).

## L63 — A limitation two features share is one contract, even when the issue names one

The #141 plan left pseudonym state durability (#36) out of scope. The issue named the holder-binding
handles, the pseudonym state lives in different types, and I read [[L42]]'s "same contract" test as
"same type family". The owner moved it into the PR at approval. Both features shipped in 2.0.0 with
the same documented limitation, "private state lives for one process", and a holder-binding
pseudonym credential commits the same holder secret the issue makes durable. Fixing one and filing the
other would have shipped the durable holder secret alongside a pseudonym credential that still dies at
restart.

→ Rule: when an issue removes a documented limitation, search the PRD and README for every feature
that states the same limitation. Plan them together, or name each one you leave out and say why, so
the owner can decide at the approval gate. See [[L42]].

## L64 — A check covers only the values it reads

PR #148's review found two problems with one cause. The pseudonym docs said "each reopen verifies the
signature", but opening takes no signature; the caller's next call verifies it, and only if the caller
checks for `null`. The pseudonym round trip compared the pseudonym but not the reopened public commitment,
and finalization never reads that commitment, so a reopen that returned an empty commitment passed every
test. The gate on the fix then found the same assumption once more: the PRD said finalization closes the
read-check gap for pseudonym issuances, but it covers the secrets and the blinding factor, not the stored
commitment. Three more surviving mutants had the same shape. The record and buffer checks were tested on
the holder-binding paths only, and I had taken the pseudonym paths to share them.

Before writing "X verifies Y" or relying on a downstream verification in a test, name the values that
verification reads, and check Y is among them. Then name the operation that does it: if the caller must
make the call and check its result, say so. A round-trip test compares every value the handle returns.
A test of a shared helper reaches it through every caller that uses it.

→ Rule: extends [[L62]] (enumerate what reaches a sentence) to what a check reads. Related: the
`adversarial-pass` checklist's "Success ≠ validity". See
[the review](https://github.com/OpaqAI/crypto-dotnet/pull/148#pullrequestreview-6352388154).
