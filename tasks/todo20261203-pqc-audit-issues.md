# File GitHub issues for the open PQC audit findings

**Date:** 2026-12-03 · **Branch:** `docs/cnsa-pqc-readiness-audit`
**Type:** issue filing from a finished audit. No change under `src/`, `tests/`, `samples/` or
`.github/`. The request is a direct instruction to create the issues, so per AGENTS.md Task
Management §2 (and lessons L7/L8) this file is written and executed in the same run.

## Request

For every open item in the audit report, create a GitHub issue. First check existing issues
and see whether any already address the report's concerns. Label each issue
`post-quantom-prep`. Give as much detail as possible.

## Source

[`audit-report-20261203-cnsa-pqc.md`](audit-report-20261203-cnsa-pqc.md), register in §5,
as revised against the 1.9.1 release. Open items are every ID not marked closed: 2–21,
23–27, 31–33 (28 items). Closed and not filed: 1, 22, 28, 29, 30.

## Scope decisions

1. **One issue per open finding**, except where an existing open issue already tracks the
   same defect. Those get the label and a comment carrying the audit's 1.9.1 evidence instead
   of a duplicate.
2. **Label spelling.** The request spells it `post-quantom-prep`. No label of either spelling
   exists. The label is created as `post-quantum-prep`; renaming a label updates every issue
   that carries it, so this is reversible in one command.
3. **Self-contained bodies.** The audit report lives on an unpushed branch, so issue bodies
   do not link to it. Source links are permalinks to the `v1.9.1` tag. Finding numbers are
   written as "audit finding N", never `#N`, which GitHub would turn into an issue link.
4. **Evidence is current.** Every reproduction quoted in an issue was run against the
   published 1.9.1 package, or the issue says it was not.
5. **Cross-links** between the new issues are added in a second pass once their numbers are
   known, so nothing depends on predicting issue numbers.
6. **Nothing in another repository** is filed or changed. Downstream actions are listed as
   checklist items in the crypto-dotnet issue.

## Mapping to existing issues

| Finding | Existing issue | Decision |
|---|---|---|
| 19 JWK OKP length | #59 items 1–2 (open) | Label #59, comment with 1.9.1 evidence |
| 23 advisory scanning in CI | #53 (open), Cargo half | Label #53, comment adding the NuGet pack-step half |
| 14 unknown key types | #59 item 6 (null with OKP types) | New issue for undefined enum values and the new 32-byte default; cross-reference #59 |
| 17 stale signer | #59 item 5 (constructor accepts any key) | New issue for alias rebinding; cross-reference #59 |
| 18 provider output trusted | #39 (generator output), #46 (provider exceptions) | New issue for signature and agreement output; cross-reference both |
| 3 native loading | #34 (more RIDs) | New issue; cross-reference #34, since an unshipped RID meets the precondition |
| 11 provider seam | #40 (registration tests) | New issue; cross-reference #40 |
| 2, 32 release and local native checks | #62 S6 (closed, partly done) | New issues for what S6 did not cover |
| All others | none | New issue |

## Plan

- [x] Gather exact line references at `v1.9.1` for every cited location
- [x] Re-run findings 11, 16, 18 and 20 against the published 1.9.1 package
- [x] Create the label
- [x] Draft one body per new issue, with summary, severity, affected versions, evidence,
      reproduction, impact, limits, proposed fix, acceptance criteria, related items
- [x] Create the issues with an idempotent script that records each number
- [x] Second pass: add cross-links between the new issues
- [x] Label and comment on #59 and #53
- [x] Verify every issue (label, title, body renders, links) and record the mapping below
- [x] Commit this file on the branch

## Results

Label `post-quantum-prep` created (colour `#5319E7`). 28 open issues carry it: 26 new
(#66–#91) and 2 existing (#53, #59).

| Finding | Severity | Issue | Title (abridged) |
|---|---|---|---|
| 2 | High, conditional | #66 | Release: one pushed `v*` tag publishes, no environment, ruleset or required CI |
| 3 | Medium, conditional | #67 | BBS native library loaded by bare name; working-directory copy used when packaged one missing |
| 4 | Medium | #68 | Pin GitHub Actions to full commit SHAs |
| 5 | Medium | #69 | No publisher signature, build attestation or SBOM; natives not tied to a commit |
| 6 | High, strategic | #70 | Add ML-KEM-1024 and ML-DSA-87 (tracking) |
| 7 | Medium, readiness | #71 | Choose a PQC backend covering all five RIDs |
| 8 | Medium, readiness | #72 | Design KEM operations, encodings and size bounds |
| 9 | Medium, conditional | #73 | Algorithm policy; JWK `alg`/`use`/`key_ops` ignored |
| 10 | Medium, readiness | #74 | Metrics or traces for algorithm use |
| 11 | Medium, readiness | #75 | Provider swap seam bypassed by recoverable signing, BBS, keygen, statics |
| 12 | Low–medium | #76 | Fixed parameters: `KeyAgreement`, `ConcatKdf`, BBS ciphersuite |
| 13 | Low | #77 | Docs lead with non-approved algorithms; 128-bit `ConcatKdf` example |
| 14 | Low | #78 | `KeyType` default switch arms |
| 15 | Low | #79 | Digest signing not an advertised capability, yet an ES256K oracle |
| 16 | Low, conditional | #80 | No key-purpose binding |
| 17 | Low, integrity | #81 | Stale `KeyStoreSigner` after alias re-creation |
| 18 | Low, conditional | #82 | Provider output trusted on legacy paths; all-zero ECDH accepted |
| 19 | Low | #59 (existing) | JWK OKP length — labelled, 1.9.1 evidence commented |
| 20 | Low, conditional | #83 | Several encodings resolve to one key or signature |
| 21 | Low, supply chain | #84 | Nethermind.Crypto.Bls 1.0.5 unlisted; blst revision unknown |
| 23 | Low, detection | #53 (existing) | `cargo audit` in CI — labelled, NuGet pack-step half proposed in a comment |
| 24 | Low, provenance | #85 | Floating build inputs; "pinned sources" wording |
| 25 | Low, provenance | #86 | `SHA256SUMS.txt` unsigned, self-produced, pre-signature hash |
| 26 | Low, provenance | #87 | Release tags unsigned |
| 27 | Informational | #88 | AEAD nonces, empty KDF secrets, two doc errors |
| 31 | Low | #89 | `ConcatKdf` leaves an uncleared copy of the derived key |
| 32 | Low | #90 | Tests and BBS sample copy any native library without a version check |
| 33 | Medium | #91 | Deprecate ≤ 1.9.0, publish advisories, warn consumers on 1.7.1 |

Closed findings, not filed: 1, 22, 28, 29, 30.

## Review

### How the issues were built

- Every body has the same sections: summary, severity with advisory action, affected
  versions, evidence (permalinks to `4718506`), reproduction with output, what it means,
  limits, proposed fix, "Done when" checklist (regression tests proven by revert and the
  `adversarial-pass` / `input-validation-sweep` skills where the change is security-relevant),
  and related issues.
- Bodies are self-contained: no link to this unpushed branch. Each opens with a header naming
  the advisory, the finding number and the 1.9.1 baseline.
- Created with `tools/file_issues.py` (session scratch directory): pass 1 creates and records
  each number in `created.json`, refusing any title that already exists; pass 2 rewrites each
  body with the real cross-link numbers. Both passes ran once, cleanly.

### Checks

| Check | Result |
|---|---|
| Every cited line range at `4718506` | Printed the first and last line of all 55 ranges; 7 tightened before creation |
| `#N` text in drafts | Only intended existing issues (#34, #38, #39, #40, #46, #51, #54, #56, #59, #61, #62) |
| Placeholders after pass 2 | None; no unfilled "audit finding N" cross-link |
| Labelled open issues | 28: #53, #59, #66–#91 |
| Header present on #66–#91 | All 26 |
| Re-run on the 1.9.1 package before filing | Findings 9, 11, 12, 14, 15, 16, 17, 18, 19, 20 and 3 reproduced; output quoted in each issue |

### Decisions to surface to the owner

- **Label spelling.** The request said `post-quantom-prep`; the label was created as
  `post-quantum-prep`. `gh label edit post-quantum-prep --name post-quantom-prep` renames it
  on every issue if the original spelling was intended.
- **#61 left open.** Its fix shipped in 1.9.0, but #62 (comment F3) recorded that the private
  copy has no regression test, which may be why it is open. Not touched.
- **Downstream repositories.** No issues were filed in net-did, didcomm-dotnet, zcap-dotnet,
  dataproofs-dotnet or credentials-dotnet; #91 lists their upgrades as checklist items.
- **Public disclosure.** The repository is public, so #66 (release gate) and #67 (native
  loading) are now public. That matches the project's practice of filing security issues
  publicly (#51, #54, #56, #61).
