# NetCrypto follow-up audit against PP-26-4956

This is a read-and-report review on the existing `docs/cnsa-pqc-readiness-audit` branch. Starting HEAD `43a712e` differs from the original source baseline `964d0a2` only in the two original audit documents.

## Plan

- [x] Read the supplied advisory, including the appendix, and identify what each action asks of maintainers and operators.
- [x] Reconcile all 27 finding IDs with production code, repository history, release evidence, and the original verification record. Ask one independent reviewer to challenge the conclusions.
- [x] Trace omitted exposure through shipped entry points, check relevant primary sources and perform applicable defensive verification.
- [x] Update the requested report with priorities, evidence, ownership and remaining unknowns. Verify the report and commit the documentation changes on the audit branch.

## Review

- Read all seven pages of the supplied PP-26-4956 PDF and inspected the rendered appendix tables. The attachment's SHA-256 is `5a77407358a0a585ac3821895e3aeba12503cc3f55a0ee152f4c0d1ebbce786a`. Used the six actions as review criteria. Production deployment, publication, vendor outreach and changes to security settings are outside this report.
- Read the first audit and its evidence log. One independent reviewer checked the tagged and current BLS calls, prior crash evidence, downstream registration, JOSE KDF constraints, release controls, Concat KDF temporary ownership and local native artifact mismatch. The only edited files are the requested report and this task record.
- Kept IDs 1–27 traceable. Recorded three exposures separately (28–30) and two additional findings (31–32). The report identifies original runtime evidence separately from source, package, registry and test results obtained in this review.

### Checks on 3 December 2026

| Check | Observation |
|---|---|
| Release and registry | The [NuGet version index](https://api.nuget.org/v3-flatcontainer/netcrypto/index.json) ended at 1.7.1. GitHub's newest public release was `v1.7.1`. The tag points at `b38a6c1`. The source under review is 40 commits later. |
| Published native inputs | Inspected the 1.7.1 NuGet archive from the local cache. Each of the five `runtimes/*/native` members contained a zkryptium 0.6.1 marker. The tagged Cargo lockfile also reads 0.6.1. The audited lockfile reads 0.9.0. |
| Certificate and publishing authority | `dotnet nuget verify --all` on the 1.7.1 package succeeded using host trust services. Signature type was Repository, SHA-256. NU3028 reported unknown timestamp revocation status. `GET /repos/moisesja/crypto-dotnet/rulesets?includes_parents=true` returned an empty array. The NuGet account policy was outside this check. |
| BLS issue | GitHub issue 61 was open. The prior issue-54 review records a process crash. The public-key and signature decodes are present in both `v1.7.1` and `964d0a2`. The independent reviewer confirmed the scope of the caller-memory precondition. |
| Dependency scans | `dotnet list NetCrypto.sln package --vulnerable --include-transitive --no-restore` reported zero for the restored solution. Scanned both Rust lockfiles with cargo-audit 0.22.1 against local RustSec revision `9afcb877`. HEAD gave 0 vulnerabilities. The release gave RUSTSEC-2026-0387 and an unsoundness warning RUSTSEC-2026-0097. Verified the `sha2` yank separately in the live sparse index. |
| Binding package provenance | NuGet registration returned `listed: false` for Nethermind.Crypto.Bls 1.0.5. Read its cached .nuspec and the publisher workflow at the indicated revision. The workflow fetches a configurable native ref. The packaged Linux ELF headers identify the correct arm64 and x64 architectures. |
| Downstream scope | Confirmed the BBS provider call at the DataProofs `v2.1.0` tag as well as at checkout `3e35209`. Credentials `d90d000` opts into that verifier and pins those package versions. Checked the ECDH-ES KDF call and the DIDComm trace tags at the local snapshots. Other dependency references were inspected in NetDid `9683ea1`, DidComm `667d1d3` and Zcap `b261c0a`. |
| Key lifetime | The tagged and audited `ConcatKdf.cs` files had identical SHA-256 hashes. The 16-byte published vector takes the truncating branch. The reviewed DataProofs A256KW builder requests 32 bytes. No process memory was sampled. |
| Working checkout | `git check-ignore` confirms the local native target is ignored. The existing release dylib and managed Debug/Release test copies have SHA-256 `fc0f0b422c223beab92c2c4ca2a15f1c4db1fad2e591a517583c8c44233d2b3d` and a 0.6.1 build marker. The first selection of 146 managed tests passed here. |
| Independent native build | Exported `git archive 964d0a2` into an empty temporary directory. Built with the pinned Rust toolchain and `cargo build --release --locked --offline`. Restored managed projects from the local package cache. The freshly built dylib and the managed test and sample copies each had SHA-256 `d62a52bc76eef8ae2762f3f7d7ffb3b0a7708a43b19c1f71ba43d64a46ee07fb` and the 0.9.0 marker. This hash identifies this build only. |
| Functional verification | In that clean snapshot, `dotnet test --no-restore` passed **164/164** with zero skips. The filter selected `HashTests`, `HkdfTests`, `ConcatKdfTests`, `AesCbcHmacCipherTests`, `AesGcmCipherTests`, `AesKeyWrapTests`, `CapabilityHonestyTests`, `BbsAcceptanceTests` and `DefaultBbsCryptoProviderTests`. This count includes the earlier selection. `DYLD_PRINT_LIBRARIES` on the BBS sample confirmed its library path in the clean output directory. The sample exited 0, accepting the valid disclosure and rejecting a changed message. |
| Document checks | Verified all 32 register IDs appear once and in order, all six advisory actions are represented, table column counts are consistent, local links and heading fragments resolve, and `git diff --check` passes. |
