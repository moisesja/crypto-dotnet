# Issue #52 · BBS signature verification on receipt

- [x] Start the issue branch from #133 at `3f8bbee` and read the issue, its follow-up, and FR-5.
- [x] Apply the approved milestone decision to put receipt verification in the holder flow. Receipt is the point at which the holder can reject a credential before storing it. Automatic verification in `DeriveProof` would add work to each derivation for holders that already verified their inputs. An opt-in at derivation would leave the receipt decision with the caller and expand the public API.
- [x] Check how the current downstream holder already uses the primitive. At dataproofs-dotnet `51316072a9823271d2c2349bff6d439a37313bba`, the derivation path checks the base signature and aborts before calling `DeriveProof` if verification fails. [Holder flow](https://github.com/moisesja/dataproofs-dotnet/blob/51316072a9823271d2c2349bff6d439a37313bba/src/DataProofsDotnet.Rdfc/DataIntegrity/Bbs2023Cryptosuite.cs#L1353-L1377)
- [x] Align FR-5, the public XML documentation, and the README with the draft-15 receipt requirement and the recommendation for storage the holder does not trust. Record how the receipt check covers the issue's zero-scalar case.
- [x] Verify the documentation against the draft and current call paths. Build the project, check the generated XML and diff, and have an independent reviewer confirm the contract.
- [ ] Commit and open a PR stacked on #133. Record final external approval and CI before landing.

## Acceptance evidence and review

Draft-15 places mandatory signature verification at receipt using the issuer's key, messages and header. The draft recommends reverification before each presentation if the holder does not trust credential storage. The provider's existing primitive admits decoding and then generates the proof. Receipt verification is a separate application step. [BBS Signature Scheme draft-15 §3.6.3](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-15.html#section-3.6.3)

The issue's parser-audit observation describes a zero signature scalar that `Verify` rejected but `DeriveProof` admitted. A holder that admits only signatures accepted by `Verify` rejects the recorded input at receipt. The chosen scope leaves parser behavior as recorded. The downstream derivation check is evidence that the holder can enforce the contract with the existing API. Receipt verification still belongs in the application that receives and stores the credential.

The locked native Release build passed. The Release solution built with warnings treated as errors and reported zero warnings and zero errors. The generated `NetCrypto.xml` contains the receipt requirement, full signed input requirements, conditional reverification, and derivation behavior. Eight existing BBS sign, verify, and proof round-trip cases passed with the native library present. `git diff --check` passed.

Independent defensive review confirmed that the documentation surfaces agree, that the downstream verification is specific to derivation, and that the zero-scalar note is scoped to the recorded signature case. The diff contains documentation changes only.
