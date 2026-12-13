use super::*;
use serde_json::Value;
use std::cell::Cell;

thread_local! {
    static SIGNATURE_VERIFICATION_REACHED: Cell<bool> = const { Cell::new(false) };
}

pub(super) fn record_signature_verification() {
    SIGNATURE_VERIFICATION_REACHED.set(true);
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
            let message = octets(&entry[1]);
            match entry[0].as_str().unwrap() {
                "HASH" => Message::hash(message),
                "RAW" => Message::raw(message),
                other => panic!("unexpected fixture message flag: {other}"),
            }
        })
        .collect()
}

fn draft_vector() -> Value {
    serde_json::from_str(include_str!(
        "../../tests/vectors/blind-bbs-draft05-sha256.json"
    ))
    .unwrap()
}

#[test]
fn backend_conforms_to_published_draft05_issuance() {
    let fixture = draft_vector();
    let sk = BBSplusSecretKey::from_bytes(&octets(&fixture["secretKey"])).unwrap();
    let pk = BBSplusPublicKey::from_bytes(&octets(&fixture["publicKey"])).unwrap();
    let issuer = draft_messages(&fixture["issuerMessages"]);
    let holder = draft_messages(&fixture["committedMessages"]);
    let header = octets(&fixture["header"]);
    let commitment = octets(&fixture["commitmentWithProof"]);
    let blind =
        BlindFactor::from_bytes(&octets(&fixture["proverBlind"]).try_into().unwrap()).unwrap();

    let signature = sign(&sk, &commitment, &header, &issuer).unwrap();
    assert_eq!(
        signature.to_bytes().as_slice(),
        octets(&fixture["signature"])
    );
    assert!(signature
        .verify_blind_sign(
            &pk,
            Some(&header),
            Some(&issuer),
            Some(&holder),
            Some(&blind)
        )
        .is_ok());
}

#[test]
fn backend_conforms_to_published_draft05_presentation() {
    let fixture = draft_vector();
    let pk = BBSplusPublicKey::from_bytes(&octets(&fixture["publicKey"])).unwrap();
    let issuer = draft_messages(&fixture["issuerMessages"]);
    let holder = draft_messages(&fixture["committedMessages"]);
    let header = octets(&fixture["header"]);
    let ph = octets(&fixture["presentationHeader"]);
    let disclosures: Vec<_> = fixture["disclosures"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| Disclosure::try_from(entry.as_str().unwrap()).unwrap())
        .collect();
    let disclosed: Vec<_> = issuer
        .iter()
        .chain(&holder)
        .zip(&disclosures)
        .filter(|(_, disclosure)| **disclosure == Disclosure::Disclose)
        .map(|(message, _)| message.clone())
        .collect();

    let proof = octets(&fixture["proof"]);
    let input = BlindProofVerifyInput {
        header: Some(&header),
        ph: Some(&ph),
        issuer_known_messages_no: issuer.len(),
        disclosed_messages: &disclosed,
        message_disclosures: &disclosures,
    };
    assert!(verify_proof(&pk, &proof, input).is_ok());
    assert!(verify_proof(&pk, &proof[..proof.len() - 1], input).is_err());
}

#[test]
fn profile_counts_match_the_two_mandatory_hidden_scalars() {
    assert_eq!(issuer_count(PROOF_MIN_BYTES, 0), Some(0));
    assert_eq!(issuer_count(PROOF_MIN_BYTES + 32, 2), Some(3));
    assert_eq!(issuer_count(PROOF_MIN_BYTES - 32, 0), None);
    assert_eq!(issuer_count(PROOF_MIN_BYTES + 1, 0), None);
    assert_eq!(issuer_count(PROOF_MIN_BYTES, MAX_ISSUER_MESSAGES + 1), None);
    assert_eq!(bounded_count(&[1, 0, 0, 0]), None);
}

fn w3c_issuance() -> Value {
    serde_json::from_str(include_str!(
        "../../tests/vectors/w3c-holder-binding-issuance.json"
    ))
    .unwrap()
}

fn issuer_messages(fixture: &Value) -> Vec<&[u8]> {
    fixture["issuerMessagesUtf8"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap().as_bytes())
        .collect()
}

fn encode_messages(messages: &[&[u8]]) -> Vec<u8> {
    let mut encoded = (messages.len() as u32).to_le_bytes().to_vec();
    for message in messages {
        encoded.extend_from_slice(&(message.len() as u32).to_le_bytes());
        encoded.extend_from_slice(message);
    }
    encoded
}

#[test]
fn ffi_sign_and_verify_published_holder_binding_issuance() {
    // The W3C draft-02 issuance bytes are compatible with this draft-05 profile.
    let fixture = w3c_issuance();
    let sk = octets(&fixture["secretKey"]);
    let pk = octets(&fixture["publicKey"]);
    let header = octets(&fixture["header"]);
    let commitment = octets(&fixture["commitmentWithProof"]);
    let secret = octets(&fixture["holderSecret"]);
    let blind = octets(&fixture["proverBlind"]);
    let signature = octets(&fixture["signature"]);
    let encoded = encode_messages(&issuer_messages(&fixture));
    let mut produced = [0; SIGNATURE_BYTES];
    let result = unsafe {
        bbs_holder_binding_sign(
            sk.as_ptr(),
            commitment.as_ptr(),
            commitment.len(),
            header.as_ptr(),
            header.len(),
            encoded.as_ptr(),
            encoded.len(),
            produced.as_mut_ptr(),
        )
    };
    assert_eq!(result, 0);
    assert_eq!(produced.as_slice(), signature);

    let verify = |secret: &[u8], blind: &[u8], signature: &[u8]| unsafe {
        bbs_holder_binding_verify_signature(
            pk.as_ptr(),
            signature.as_ptr(),
            secret.as_ptr(),
            blind.as_ptr(),
            header.as_ptr(),
            header.len(),
            encoded.as_ptr(),
            encoded.len(),
        )
    };
    assert_eq!(verify(&secret, &blind, &signature), 0);
    assert!(SIGNATURE_VERIFICATION_REACHED.replace(false));

    // A malformed scalar also fails the pairing check. Verify that it never reaches that check.
    let mut invalid_signature = signature.clone();
    invalid_signature[SIGNATURE_BYTES - SECRET_BYTES..].fill(0);
    assert_eq!(verify(&secret, &blind, &invalid_signature), -1);
    assert!(
        !SIGNATURE_VERIFICATION_REACHED.replace(false),
        "a zero signature scalar must be rejected before invoking the backend verifier"
    );

    let mut wrong_secret = secret.clone();
    wrong_secret[SECRET_BYTES - 1] ^= 1;
    assert_eq!(verify(&wrong_secret, &blind, &signature), -1);
    let mut wrong_blind = blind.clone();
    wrong_blind[SECRET_BYTES - 1] ^= 1;
    assert_eq!(verify(&secret, &wrong_blind, &signature), -1);
}

#[test]
fn ffi_holder_binding_presentation_interoperates_with_draft05_primitive() {
    // Use published issuance inputs and check both directions against the backend API.
    // The published draft-02 presentation uses a different proof transcript.
    let fixture = w3c_issuance();
    let public_key = octets(&fixture["publicKey"]);
    let pk = BBSplusPublicKey::from_bytes(&public_key).unwrap();
    let signature: [u8; SIGNATURE_BYTES] = octets(&fixture["signature"]).try_into().unwrap();
    let secret = octets(&fixture["holderSecret"]);
    let blind_bytes: [u8; SECRET_BYTES] = octets(&fixture["proverBlind"]).try_into().unwrap();
    let blind = BlindFactor::from_bytes(&blind_bytes).unwrap();
    let header = octets(&fixture["header"]);
    let ph = b"holder-binding fixture challenge";
    let messages = issuer_messages(&fixture);
    let issuer: Vec<_> = messages
        .iter()
        .map(|message| Message::hash(*message))
        .collect();
    let holder = [Message::hash(secret.as_slice())];
    let mut disclosure = vec![Disclosure::Hide; issuer.len()];
    disclosure[1] = Disclosure::Disclose;
    disclosure[4] = Disclosure::Disclose;
    let disclosed = [issuer[1].clone(), issuer[4].clone()];

    let encoded_messages = encode_messages(&messages);
    let encoded_revealed = encode_messages(&[messages[1], messages[4]]);
    let encoded_indices: Vec<u8> = [2u32, 1, 4]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    let verify_export = |proof: &[u8]| unsafe {
        bbs_holder_binding_proof_verify(
            public_key.as_ptr(),
            proof.as_ptr(),
            proof.len(),
            header.as_ptr(),
            header.len(),
            ph.as_ptr(),
            ph.len(),
            encoded_revealed.as_ptr(),
            encoded_revealed.len(),
            encoded_indices.as_ptr(),
            encoded_indices.len(),
        )
    };
    let (backend_proof, _) = BlindPoKSignature::<BbsBls12381Sha256>::blind_proof_gen(
        &pk,
        &signature,
        BlindProofGenInput {
            header: Some(&header),
            ph: Some(ph),
            issuer_messages: &issuer,
            blind_messages: &holder,
            issuer_message_disclosures: &disclosure,
            blind_message_disclosures: &[Disclosure::Hide],
            secret_prover_blind: Some(&blind),
        },
    )
    .unwrap();
    assert_eq!(verify_export(&backend_proof.to_bytes()), 0);

    let mut proof = vec![0; PROOF_MIN_BYTES + (issuer.len() - disclosed.len()) * SECRET_BYTES];
    let derive_export = |signature: &[u8], proof: &mut [u8], length: &mut usize| unsafe {
        bbs_holder_binding_proof_gen(
            public_key.as_ptr(),
            signature.as_ptr(),
            secret.as_ptr(),
            blind_bytes.as_ptr(),
            header.as_ptr(),
            header.len(),
            ph.as_ptr(),
            ph.len(),
            encoded_messages.as_ptr(),
            encoded_messages.len(),
            encoded_indices.as_ptr(),
            encoded_indices.len(),
            proof.as_mut_ptr(),
            proof.len(),
            length,
        )
    };
    let mut length = 0;
    let mut invalid_signature = signature;
    invalid_signature[SIGNATURE_BYTES - SECRET_BYTES..].fill(0);
    assert_eq!(
        derive_export(&invalid_signature, &mut proof, &mut length),
        -1
    );
    assert_eq!(length, 0);
    assert_eq!(derive_export(&signature, &mut proof, &mut length), 0);
    assert_eq!(length, proof.len());
    disclosure.push(Disclosure::Hide);
    BlindPoKSignature::<BbsBls12381Sha256>::from_bytes(&proof, 0)
        .unwrap()
        .blind_proof_verify(
            &pk,
            BlindProofVerifyInput {
                header: Some(&header),
                ph: Some(ph),
                issuer_known_messages_no: issuer.len(),
                disclosed_messages: &disclosed,
                message_disclosures: &disclosure,
            },
        )
        .unwrap();
}

#[test]
fn ffi_issuer_message_limit_accepts_exact_boundary_and_rejects_one_more() {
    let fixture = w3c_issuance();
    let sk = octets(&fixture["secretKey"]);
    let commitment = octets(&fixture["commitmentWithProof"]);
    let mut signature = [0; SIGNATURE_BYTES];
    for (count, expected) in [(4096, 0), (4097, -1)] {
        let items = encode_messages(&vec![&b""[..]; count]);
        let result = unsafe {
            bbs_holder_binding_sign(
                sk.as_ptr(),
                commitment.as_ptr(),
                commitment.len(),
                ptr::null(),
                0,
                items.as_ptr(),
                items.len(),
                signature.as_mut_ptr(),
            )
        };
        assert_eq!(result, expected, "issuer message count {count}");
    }
}

#[test]
fn ffi_commitment_binds_the_published_holder_message_for_the_backend() {
    let fixture = w3c_issuance();
    let secret = octets(&fixture["holderSecret"]);
    let sk = BBSplusSecretKey::from_bytes(&octets(&fixture["secretKey"])).unwrap();
    let mut commitment = [0; COMMITMENT_BYTES];
    let mut blind_bytes = [0; SECRET_BYTES];
    let result = unsafe {
        bbs_holder_binding_commit(
            secret.as_ptr(),
            commitment.as_mut_ptr(),
            blind_bytes.as_mut_ptr(),
        )
    };
    assert_eq!(result, 0);
    let public_key = sk.public_key();
    let signature = BlindSignature::<BbsBls12381Sha256>::blind_sign(
        &sk,
        &public_key,
        Some(&commitment),
        None,
        None,
    )
    .unwrap();
    signature
        .verify_blind_sign(
            &public_key,
            None,
            None,
            Some(&[Message::hash(secret)]),
            Some(&BlindFactor::from_bytes(&blind_bytes).unwrap()),
        )
        .unwrap();
}
