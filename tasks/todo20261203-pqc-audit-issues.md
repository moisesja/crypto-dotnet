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

- [ ] Gather exact line references at `v1.9.1` for every cited location
- [ ] Re-run findings 11, 16, 18 and 20 against the published 1.9.1 package
- [ ] Create the label
- [ ] Draft one body per new issue, with summary, severity, affected versions, evidence,
      reproduction, impact, limits, proposed fix, acceptance criteria, related items
- [ ] Create the issues with an idempotent script that records each number
- [ ] Second pass: add cross-links between the new issues
- [ ] Label and comment on #59 and #53
- [ ] Verify every issue (label, title, body renders, links) and record the mapping below
- [ ] Commit this file on the branch

## Results

_To be filled in._

## Review

_To be filled in._
