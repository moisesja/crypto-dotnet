use super::*;
use serde_json::Value;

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
fn published_draft05_commitment_and_signature() {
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
fn published_draft05_presentation_proof() {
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

#[test]
fn single_holder_commitment_and_signature_preserve_published_issuance_bytes() {
    // Blind BBS -05 preserves these draft-02 issuance bytes. The W3C presentation vector
    // uses a different challenge and wire format, so it is not a draft-05 proof.
    let fixture: Value = serde_json::from_str(include_str!(
        "../../tests/vectors/w3c-holder-binding-issuance.json"
    ))
    .unwrap();
    let sk = octets(&fixture["secretKey"]);
    let header = octets(&fixture["header"]);
    let commitment = octets(&fixture["commitmentWithProof"]);
    let messages: Vec<_> = fixture["issuerMessagesUtf8"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap().as_bytes())
        .collect();
    let mut encoded = (messages.len() as u32).to_le_bytes().to_vec();
    for message in messages {
        encoded.extend_from_slice(&(message.len() as u32).to_le_bytes());
        encoded.extend_from_slice(message);
    }
    let mut signature = [0; SIGNATURE_BYTES];
    let result = unsafe {
        bbs_holder_binding_sign(
            sk.as_ptr(),
            commitment.as_ptr(),
            commitment.len(),
            header.as_ptr(),
            header.len(),
            encoded.as_ptr(),
            encoded.len(),
            signature.as_mut_ptr(),
        )
    };
    assert_eq!(result, 0);
    assert_eq!(signature.as_slice(), octets(&fixture["signature"]));
}
