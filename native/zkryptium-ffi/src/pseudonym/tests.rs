use super::*;
use serde_json::Value;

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
        assert_eq!(finalize(&zero_scalar, &mut finalized), -1);
        assert_eq!(finalize(&signature, &mut finalized), 0);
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
