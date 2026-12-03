# NetCrypto 1.9.1 release

## Plan

- [x] Confirm #64 merged to main, the branch is clean, and v1.9.1 is not already released.
- [x] Prepare a release PR from main with version 1.9.1, an empty Unreleased section, dated release notes, and updated compare links. Check the public API baseline.
- [x] Verify the release metadata guard, warnings-as-errors build, tests, and local package version. The five native payloads are assembled by the tag-triggered release workflow and must be checked there before publication.
- [ ] Merge the release PR after review and tag the merged commit v1.9.1.
- [ ] Monitor the tag-triggered release workflow through package and asset publication. Verify the exact tag, GitHub release, NuGet package and five native assets.

## Release decision

The merged #64 changes the treatment of malformed or non-raw private keys in the in-memory wrappers and fixes a stack overflow in 1.9.0. The changelog documents the compatibility impact. Under the PRD's version rule this is a patch for the documented raw-key contract. The publication action is the v1.9.1 tag push, which triggers the release workflow.

## Review

The branch starts at merged main commit 13f5b1e. `v1.9.1` has no GitHub release or NuGet package. The public API files match v1.9.0, so no promotion is needed. `python3 .github/check-release.py v1.9.1` and the release guard fixtures pass. The Release build passes with zero warnings. The native-present test suite passes with 2,037 core and 21 external-store tests. A local source-only pack produces `NetCrypto.1.9.1.nupkg`; the five cross-platform native assets require the release workflow's build and assembly stage.
