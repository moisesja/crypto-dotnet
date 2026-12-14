use super::*;
use serde_json::Value;
use std::cell::Cell;

thread_local! {
    pub(super) static FINALIZE_REACHED: Cell<bool> = const { Cell::new(false) };
    pub(super) static VERIFY_REACHED: Cell<bool> = const { Cell::new(false) };
}

fn fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../tests/vectors/bbs-nym-draft05-sha256.json"
    ))
    .unwrap()
}

fn octets(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn draft_messages(entries: &Value) -> Vec<Message> {
    entries
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            let value = octets(&entry[1]);
            match entry[0].as_str().unwrap() {
                "HASH" => Message::hash(value),
                "RAW" => Message::raw(value),
                other => panic!("unexpected fixture message flag: {other}"),
            }
        })
        .collect()
}

fn encode_hash_messages(entries: &Value) -> Vec<u8> {
    let entries = entries.as_array().unwrap();
    let mut encoded = (entries.len() as u32).to_le_bytes().to_vec();
    for entry in entries {
        assert_eq!(entry[0], "HASH");
        let value = octets(&entry[1]);
        encoded.extend_from_slice(&(value.len() as u32).to_le_bytes());
        encoded.extend_from_slice(&value);
    }
    encoded
}

#[test]
fn published_draft05_proof_and_pseudonym_verify() {
    let vectors = fixture();
    let issuance = &vectors["publishedProofIssuance"];
    let presentation = &vectors["publishedProof"];
    let pk = BBSplusPublicKey::from_bytes(&octets(&presentation["signerPublicKey"])).unwrap();
    let issuer = draft_messages(&issuance["messages"]);
    let holder = draft_messages(&issuance["blindMessages"]);
    let disclosures: Vec<_> = presentation["messageDisclosures"]
        .as_array()
        .unwrap()
        .iter()
        .chain(presentation["blindMessageDisclosures"].as_array().unwrap())
        .map(|item| Disclosure::try_from(item.as_str().unwrap()).unwrap())
        .collect();
    let disclosed: Vec<_> = issuer
        .iter()
        .chain(&holder)
        .zip(&disclosures)
        .filter(|(_, disclosure)| **disclosure == Disclosure::Disclose)
        .map(|(message, _)| message.clone())
        .collect();
    verify(
        &pk,
        &octets(&presentation["proof"]),
        &octets(&presentation["pseudonym"]),
        &octets(&presentation["context_id"]),
        BlindProofVerifyInput {
            header: Some(&octets(&presentation["header"])),
            ph: Some(&octets(&presentation["presentationHeader"])),
            issuer_known_messages_no: issuer.len(),
            disclosed_messages: &disclosed,
            message_disclosures: &disclosures,
        },
    )
    .unwrap();
}

#[test]
fn profile_abi_reproduces_published_signature_finalized_secret_and_pseudonym() {
    let vectors = fixture();
    let input = &vectors["profileIssuance"];
    let reference = &vectors["publishedProof"];
    let sk = octets(&input["signerKeyPair"]["secretKey"]);
    let pk = octets(&input["signerKeyPair"]["publicKey"]);
    let commitment = octets(&input["commitmentWithProof"]);
    let header = octets(&input["header"]);
    let entropy = octets(&input["signer_nym_entropy"]);
    let prover = octets(&input["proverNyms"][0]);
    let blind = octets(&input["proverBlind"]);
    let context = octets(&reference["context_id"]);
    let ph = octets(&reference["presentationHeader"]);
    let issuer = encode_hash_messages(&input["messages"]);
    let empty_items = [0; 4];
    let none = ptr::null();
    let mut signature = [0; SIGNATURE_BYTES];
    let mut finalized = [0; SECRET_BYTES];
    let mut pseudonym = [0; PSEUDONYM_BYTES];
    let mut proof =
        vec![0; PROOF_MIN_BYTES + input["messages"].as_array().unwrap().len() * SECRET_BYTES];
    let mut written = 0;
    unsafe {
        assert_eq!(
            bbs_nym_sign(
                0,
                sk.as_ptr(),
                commitment.as_ptr(),
                commitment.len(),
                entropy.as_ptr(),
                header.as_ptr(),
                header.len(),
                issuer.as_ptr(),
                issuer.len(),
                signature.as_mut_ptr(),
            ),
            0
        );
        assert_eq!(signature.as_slice(), octets(&input["signature"]));
        let finalize = |signature: &[u8], finalized: &mut [u8]| {
            bbs_nym_finalize(
                0,
                pk.as_ptr(),
                signature.as_ptr(),
                prover.as_ptr(),
                none,
                blind.as_ptr(),
                entropy.as_ptr(),
                header.as_ptr(),
                header.len(),
                issuer.as_ptr(),
                issuer.len(),
                finalized.as_mut_ptr(),
            )
        };
        let mut zero_scalar = signature;
        zero_scalar[SIGNATURE_BYTES - SECRET_BYTES..].fill(0);
        // The equation also fails for this input. Observe admission separately.
        FINALIZE_REACHED.set(false);
        assert_eq!(finalize(&zero_scalar, &mut finalized), -1);
        assert!(!FINALIZE_REACHED.get(), "zero scalar reached verification");
        assert_eq!(finalize(&signature, &mut finalized), 0);
        assert!(FINALIZE_REACHED.get());
        assert_eq!(finalized.as_slice(), octets(&input["nym_secrets"][0]));

        let derive =
            |signature: &[u8], proof: &mut [u8], written: &mut usize, pseudonym: &mut [u8]| {
                bbs_nym_proof_gen(
                    0,
                    pk.as_ptr(),
                    signature.as_ptr(),
                    finalized.as_ptr(),
                    none,
                    blind.as_ptr(),
                    context.as_ptr(),
                    context.len(),
                    header.as_ptr(),
                    header.len(),
                    ph.as_ptr(),
                    ph.len(),
                    issuer.as_ptr(),
                    issuer.len(),
                    empty_items.as_ptr(),
                    empty_items.len(),
                    proof.as_mut_ptr(),
                    proof.len(),
                    written,
                    pseudonym.as_mut_ptr(),
                )
            };
        assert_eq!(
            derive(&zero_scalar, &mut proof, &mut written, &mut pseudonym),
            -1
        );
        assert_eq!(written, 0);
        assert_eq!(
            derive(&signature, &mut proof, &mut written, &mut pseudonym),
            0
        );
        assert_eq!(written, proof.len());
        assert_eq!(pseudonym.as_slice(), octets(&reference["pseudonym"]));
        assert_eq!(
            bbs_nym_proof_verify(
                0,
                pk.as_ptr(),
                proof.as_ptr(),
                proof.len(),
                pseudonym.as_ptr(),
                context.as_ptr(),
                context.len(),
                header.as_ptr(),
                header.len(),
                ph.as_ptr(),
                ph.len(),
                empty_items.as_ptr(),
                empty_items.len(),
                empty_items.as_ptr(),
                empty_items.len(),
            ),
            0
        );
    }
}

#[test]
fn ffi_verifier_admits_4096_issuer_messages_but_rejects_4097_before_verification() {
    let input = &fixture()["publishedProof"];
    let pk = octets(&input["signerPublicKey"]);
    let pseudonym = octets(&input["pseudonym"]);
    let context = octets(&input["context_id"]);
    // Reveal issuer message 0. The proof length accounts for the other issuer
    // messages and, in profile 1, one hidden holder message outside the limit.
    let indices = [1, 0, 0, 0, 0, 0, 0, 0];
    let revealed = [1, 0, 0, 0, 1, 0, 0, 0, b'a'];
    for profile in [0u8, 1] {
        for (count, admitted) in [(4096, true), (4097, false)] {
            // A correctly sized placeholder separates admission from proof validity.
            // Both calls fail, but only the in-budget input may reach the verifier.
            let hidden = count - 1 + usize::from(profile);
            let proof = vec![0; PROOF_MIN_BYTES + hidden * SECRET_BYTES];
            VERIFY_REACHED.set(false);
            let status = unsafe {
                bbs_nym_proof_verify(
                    profile,
                    pk.as_ptr(),
                    proof.as_ptr(),
                    proof.len(),
                    pseudonym.as_ptr(),
                    context.as_ptr(),
                    context.len(),
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    revealed.as_ptr(),
                    revealed.len(),
                    indices.as_ptr(),
                    indices.len(),
                )
            };
            assert_eq!(status, -1);
            assert_eq!(
                VERIFY_REACHED.get(),
                admitted,
                "profile {profile}, count {count}"
            );
        }
    }
}

#[test]
fn holder_binding_profile_interoperates_with_draft05_primitive() {
    // No published fixture has exactly one hidden holder message. Issue independently
    // with each implementation using the same contributions but fresh blinds.
    let input = &fixture()["profileIssuance"];
    let sk_bytes = octets(&input["signerKeyPair"]["secretKey"]);
    let sk = BBSplusSecretKey::from_bytes(&sk_bytes).unwrap();
    let pk = sk.public_key();
    let pk_bytes = pk.to_bytes();
    let prover = octets(&input["proverNyms"][0]);
    let entropy = octets(&input["signer_nym_entropy"]);
    let scalar = |bytes: &[u8]| PseudonymSecret::from_bytes(bytes.try_into().unwrap()).unwrap();
    let holder = [42u8; SECRET_BYTES];
    let hidden = [Message::hash(holder)];
    let issuer = [Message::hash(b"a"), Message::hash(b"b")];
    let header = b"issuer";
    let ph = b"challenge";
    let context = b"verifier";
    let disclosed = [Disclosure::Hide, Disclosure::Disclose, Disclosure::Hide];
    let (commitment, blind) =
        Commitment::<BbsBls12381Sha256>::commit_with_nym(Some(&hidden), vec![scalar(&prover)])
            .unwrap();
    let signature = NymSignature::blind_sign_with_nym(
        &sk,
        &pk,
        Some(&commitment.to_bytes()),
        1,
        Some(header),
        &scalar(&entropy),
        Some(&issuer),
    )
    .unwrap();
    let secrets = signature
        .verify_finalize_with_nym(
            &pk,
            vec![scalar(&prover)],
            VerifyFinalizeWithNymInput {
                header: Some(header),
                messages: &issuer,
                blind_messages: &hidden,
                signer_nym_entropy: Some(&scalar(&entropy)),
                secret_prover_blind: Some(&blind),
            },
        )
        .unwrap();
    let (proof, pseudonym, _) = NymProof::proof_gen_with_nym(
        &pk,
        &signature.to_bytes(),
        &secrets,
        context,
        BlindProofGenInput {
            header: Some(header),
            ph: Some(ph),
            issuer_messages: &issuer,
            blind_messages: &hidden,
            issuer_message_disclosures: &disclosed[..2],
            blind_message_disclosures: &disclosed[2..],
            secret_prover_blind: Some(&blind),
        },
    )
    .unwrap();
    let proof = proof.to_bytes();
    let pseudonym = pseudonym.to_bytes();
    let messages = b"\x02\0\0\0\x01\0\0\0a\x01\0\0\0b";
    let indices = b"\x01\0\0\0\x01\0\0\0";
    let revealed = b"\x01\0\0\0\x01\0\0\0b";
    let mut output = [0; PROOF_MIN_BYTES + 2 * SECRET_BYTES];
    let mut nym = [0; PSEUDONYM_BYTES];
    unsafe {
        let check = |messages: &[u8]| {
            bbs_nym_proof_verify(
                1,
                pk_bytes.as_ptr(),
                proof.as_ptr(),
                proof.len(),
                pseudonym.as_ptr(),
                context.as_ptr(),
                context.len(),
                header.as_ptr(),
                header.len(),
                ph.as_ptr(),
                ph.len(),
                messages.as_ptr(),
                messages.len(),
                indices.as_ptr(),
                indices.len(),
            )
        };
        VERIFY_REACHED.set(false);
        assert_eq!(check(&[0; 4]), -1);
        assert!(
            !VERIFY_REACHED.get(),
            "mismatched disclosure count reached verification"
        );
        assert_eq!(check(revealed), 0);
        assert!(VERIFY_REACHED.get());

        let mut commitment = [0; COMMITMENT_BYTES + SECRET_BYTES];
        let mut blind = [0; SECRET_BYTES];
        assert_eq!(
            bbs_nym_commit(
                1,
                prover.as_ptr(),
                holder.as_ptr(),
                commitment.as_mut_ptr(),
                commitment.len(),
                blind.as_mut_ptr()
            ),
            0
        );
        let mut signature = [0; SIGNATURE_BYTES];
        assert_eq!(
            bbs_nym_sign(
                1,
                sk_bytes.as_ptr(),
                commitment.as_ptr(),
                commitment.len(),
                entropy.as_ptr(),
                header.as_ptr(),
                header.len(),
                messages.as_ptr(),
                messages.len(),
                signature.as_mut_ptr()
            ),
            0
        );
        let mut finalized = [0; SECRET_BYTES];
        assert_eq!(
            bbs_nym_finalize(
                1,
                pk_bytes.as_ptr(),
                signature.as_ptr(),
                prover.as_ptr(),
                holder.as_ptr(),
                blind.as_ptr(),
                entropy.as_ptr(),
                header.as_ptr(),
                header.len(),
                messages.as_ptr(),
                messages.len(),
                finalized.as_mut_ptr()
            ),
            0
        );
        assert_eq!(finalized, secrets[0].to_bytes());
        let mut written = 0;
        assert_eq!(
            bbs_nym_proof_gen(
                1,
                pk_bytes.as_ptr(),
                signature.as_ptr(),
                finalized.as_ptr(),
                holder.as_ptr(),
                blind.as_ptr(),
                context.as_ptr(),
                context.len(),
                header.as_ptr(),
                header.len(),
                ph.as_ptr(),
                ph.len(),
                messages.as_ptr(),
                messages.len(),
                indices.as_ptr(),
                indices.len(),
                output.as_mut_ptr(),
                output.len(),
                &mut written,
                nym.as_mut_ptr()
            ),
            0
        );
        assert_eq!(written, output.len());
    }
    assert_eq!(nym.as_slice(), pseudonym);
    NymProof::from_bytes(&output, 0)
        .unwrap()
        .proof_verify_with_nym(
            &pk,
            &BBSplusPseudonym::from_bytes(&nym).unwrap(),
            context,
            1,
            BlindProofVerifyInput {
                header: Some(header),
                ph: Some(ph),
                issuer_known_messages_no: issuer.len(),
                disclosed_messages: &issuer[1..],
                message_disclosures: &disclosed,
            },
        )
        .unwrap();
}
