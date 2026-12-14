//! BBS per Verifier Linkability draft-05, with one nym and optional hidden holder binding.

use super::{
    as_slice, ffi_call,
    holder_binding::{
        blind_factor, disclosures, indices, messages, HolderMessage, COMMITMENT_BYTES,
        PROOF_MIN_BYTES, PUBLIC_KEY_BYTES, SECRET_BYTES, SIGNATURE_BYTES,
    },
    read_signature_bytes,
};
use std::ptr;
use zeroize::Zeroizing;
use zkryptium::{
    bbsplus::{
        commitment::Message,
        keys::{BBSplusPublicKey, BBSplusSecretKey},
        proof::{BlindProofGenInput, BlindProofVerifyInput, Disclosure},
        pseudonym::{BBSplusPseudonym, PseudonymSecret, VerifyFinalizeWithNymInput},
    },
    errors::Error,
    schemes::{
        algorithms::BbsBls12381Sha256,
        generics::{BlindPoKSignature, BlindSignature, Commitment},
    },
};

const PSEUDONYM_BYTES: usize = 48;
const MAX_CONTEXT_BYTES: usize = 1024 * 1024; // The managed BBS input bound.
type NymProof = BlindPoKSignature<BbsBls12381Sha256>;
type NymSignature = BlindSignature<BbsBls12381Sha256>;

fn holder_count(profile: u8) -> Option<usize> {
    match profile {
        0 => Some(0),
        1 => Some(1),
        _ => None,
    }
}

unsafe fn optional_holder(profile: u8, holder: *const u8) -> Option<Option<HolderMessage>> {
    if holder_count(profile)? == 0 {
        Some(None)
    } else {
        Some(Some(unsafe { HolderMessage::read(holder)? }))
    }
}

fn holder_messages(holder: &Option<HolderMessage>) -> &[Message] {
    holder.as_ref().map_or(&[], |holder| &holder.0)
}

unsafe fn nym_secret(pointer: *const u8) -> Option<PseudonymSecret> {
    let bytes = unsafe { as_slice(pointer, SECRET_BYTES)? };
    if bytes.iter().all(|byte| *byte == 0) {
        return None;
    }
    PseudonymSecret::from_bytes(bytes.try_into().ok()?).ok()
}

unsafe fn verifier_context<'a>(pointer: *const u8, length: usize) -> Option<&'a [u8]> {
    if !(1..=MAX_CONTEXT_BYTES).contains(&length) {
        return None;
    }
    unsafe { as_slice(pointer, length) }
}

fn verify(
    public_key: &BBSplusPublicKey,
    proof: &[u8],
    pseudonym: &[u8],
    context: &[u8],
    input: BlindProofVerifyInput<'_>,
) -> Result<(), Error> {
    NymProof::from_bytes(proof, 0)?.proof_verify_with_nym(
        public_key,
        &BBSplusPseudonym::from_bytes(pseudonym)?,
        context,
        1,
        input,
    )
}

#[no_mangle]
pub unsafe extern "C" fn bbs_nym_secret_gen(secret_out: *mut u8) -> i32 {
    ffi_call(|| {
        if secret_out.is_null() {
            return None;
        }
        // A zero contribution is reserved for the draft's default value, not new issuance.
        let mut bytes = Zeroizing::new(PseudonymSecret::random().to_bytes());
        while bytes.iter().all(|byte| *byte == 0) {
            *bytes = PseudonymSecret::random().to_bytes();
        }
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), secret_out, SECRET_BYTES) };
        Some(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn bbs_nym_commit(
    profile: u8,
    prover_nym: *const u8,
    holder: *const u8,
    commitment_out: *mut u8,
    commitment_capacity: usize,
    blind_out: *mut u8,
) -> i32 {
    ffi_call(|| {
        let expected = COMMITMENT_BYTES + holder_count(profile)? * SECRET_BYTES;
        if commitment_out.is_null() || commitment_capacity < expected || blind_out.is_null() {
            return None;
        }
        let nym = unsafe { nym_secret(prover_nym)? };
        let holder = unsafe { optional_holder(profile, holder)? };
        let (commitment, blind) = Commitment::<BbsBls12381Sha256>::commit_with_nym(
            Some(holder_messages(&holder)),
            vec![nym],
        )
        .ok()?;
        let commitment = commitment.to_bytes();
        if commitment.len() != expected {
            return None;
        }
        let blind = Zeroizing::new(blind.to_bytes());
        unsafe {
            ptr::copy_nonoverlapping(commitment.as_ptr(), commitment_out, expected);
            ptr::copy_nonoverlapping(blind.as_ptr(), blind_out, SECRET_BYTES);
        }
        Some(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn bbs_nym_sign(
    profile: u8,
    sk: *const u8,
    commitment: *const u8,
    commitment_len: usize,
    signer_entropy: *const u8,
    header: *const u8,
    header_len: usize,
    issuer_messages: *const u8,
    issuer_messages_len: usize,
    signature_out: *mut u8,
) -> i32 {
    let mut invalid_input = -1;
    let status = ffi_call(|| {
        if signature_out.is_null()
            || commitment_len != COMMITMENT_BYTES + holder_count(profile)? * SECRET_BYTES
        {
            return None;
        }
        let sk = unsafe { as_slice(sk, SECRET_BYTES)? };
        let sk = match BBSplusSecretKey::from_bytes(sk) {
            Ok(key) if sk.iter().any(|byte| *byte != 0) => key,
            _ => {
                invalid_input = -3;
                return None;
            }
        };
        let entropy = match unsafe { nym_secret(signer_entropy) } {
            Some(value) => value,
            None => {
                invalid_input = -4;
                return None;
            }
        };
        let commitment = unsafe { as_slice(commitment, commitment_len)? };
        let header = unsafe { as_slice(header, header_len)? };
        let issuer = unsafe { messages(issuer_messages, issuer_messages_len)? };
        let signature = match NymSignature::blind_sign_with_nym(
            &sk,
            &sk.public_key(),
            Some(commitment),
            1,
            Some(header),
            &entropy,
            Some(&issuer),
        ) {
            Ok(signature) => signature,
            Err(Error::InvalidCommitment | Error::InvalidCommitmentProof) => {
                invalid_input = -2;
                return None;
            }
            Err(_) => return None,
        };
        unsafe {
            ptr::copy_nonoverlapping(
                signature.to_bytes().as_ptr(),
                signature_out,
                SIGNATURE_BYTES,
            )
        };
        Some(())
    });
    if status == 0 {
        status
    } else {
        invalid_input
    }
}

#[no_mangle]
pub unsafe extern "C" fn bbs_nym_finalize(
    profile: u8,
    public_key: *const u8,
    signature: *const u8,
    prover_nym: *const u8,
    holder: *const u8,
    prover_blind: *const u8,
    signer_entropy: *const u8,
    header: *const u8,
    header_len: usize,
    issuer_messages: *const u8,
    issuer_messages_len: usize,
    nym_out: *mut u8,
) -> i32 {
    ffi_call(|| {
        if nym_out.is_null() {
            return None;
        }
        let pk = BBSplusPublicKey::from_bytes(unsafe { as_slice(public_key, PUBLIC_KEY_BYTES)? })
            .ok()?;
        let signature = unsafe { read_signature_bytes(signature)? };
        let signature = NymSignature::from_bytes(&signature).ok()?;
        let nym = unsafe { nym_secret(prover_nym)? };
        let entropy = unsafe { nym_secret(signer_entropy)? };
        let holder = unsafe { optional_holder(profile, holder)? };
        let blind = unsafe { blind_factor(prover_blind)? };
        let header = unsafe { as_slice(header, header_len)? };
        let issuer = unsafe { messages(issuer_messages, issuer_messages_len)? };
        #[cfg(test)]
        tests::FINALIZE_REACHED.set(true);
        let finalized = signature
            .verify_finalize_with_nym(
                &pk,
                vec![nym],
                VerifyFinalizeWithNymInput {
                    header: Some(header),
                    messages: &issuer,
                    blind_messages: holder_messages(&holder),
                    signer_nym_entropy: Some(&entropy),
                    secret_prover_blind: Some(&blind),
                },
            )
            .ok()?;
        let [nym] = finalized.as_slice() else {
            return None;
        };
        let bytes = Zeroizing::new(nym.to_bytes());
        if bytes.iter().all(|byte| *byte == 0) {
            return None;
        }
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), nym_out, SECRET_BYTES) };
        Some(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn bbs_nym_proof_gen(
    profile: u8,
    public_key: *const u8,
    signature: *const u8,
    finalized_nym: *const u8,
    holder: *const u8,
    prover_blind: *const u8,
    context: *const u8,
    context_len: usize,
    header: *const u8,
    header_len: usize,
    ph: *const u8,
    ph_len: usize,
    issuer_messages: *const u8,
    issuer_messages_len: usize,
    revealed_indices: *const u8,
    revealed_indices_len: usize,
    proof_out: *mut u8,
    proof_capacity: usize,
    proof_len_out: *mut usize,
    pseudonym_out: *mut u8,
) -> i32 {
    ffi_call(|| {
        if proof_out.is_null() || proof_len_out.is_null() || pseudonym_out.is_null() {
            return None;
        }
        let count = holder_count(profile)?;
        let pk = BBSplusPublicKey::from_bytes(unsafe { as_slice(public_key, PUBLIC_KEY_BYTES)? })
            .ok()?;
        let signature = unsafe { read_signature_bytes(signature)? };
        let nym = unsafe { nym_secret(finalized_nym)? };
        let holder = unsafe { optional_holder(profile, holder)? };
        let blind = unsafe { blind_factor(prover_blind)? };
        let context = unsafe { verifier_context(context, context_len)? };
        let header = unsafe { as_slice(header, header_len)? };
        let ph = unsafe { as_slice(ph, ph_len)? };
        let messages = unsafe { messages(issuer_messages, issuer_messages_len)? };
        let indices = unsafe { indices(revealed_indices, revealed_indices_len)? };
        let disclosures = disclosures(messages.len(), &indices)?;
        let expected = PROOF_MIN_BYTES + (count + messages.len() - indices.len()) * SECRET_BYTES;
        if proof_capacity < expected {
            return None;
        }
        let (proof, pseudonym, _) = NymProof::proof_gen_with_nym(
            &pk,
            &signature,
            &[nym],
            context,
            BlindProofGenInput {
                header: Some(header),
                ph: Some(ph),
                issuer_messages: &messages,
                blind_messages: holder_messages(&holder),
                issuer_message_disclosures: &disclosures,
                blind_message_disclosures: &[Disclosure::Hide][..count],
                secret_prover_blind: Some(&blind),
            },
        )
        .ok()?;
        let proof = proof.to_bytes();
        let pseudonym = pseudonym.to_bytes();
        if proof.len() != expected || pseudonym.len() != PSEUDONYM_BYTES {
            return None;
        }
        unsafe {
            ptr::copy_nonoverlapping(proof.as_ptr(), proof_out, proof.len());
            ptr::copy_nonoverlapping(pseudonym.as_ptr(), pseudonym_out, PSEUDONYM_BYTES);
            *proof_len_out = proof.len();
        }
        Some(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn bbs_nym_proof_verify(
    profile: u8,
    public_key: *const u8,
    proof: *const u8,
    proof_len: usize,
    pseudonym: *const u8,
    context: *const u8,
    context_len: usize,
    header: *const u8,
    header_len: usize,
    ph: *const u8,
    ph_len: usize,
    revealed_messages: *const u8,
    revealed_messages_len: usize,
    revealed_indices: *const u8,
    revealed_indices_len: usize,
) -> i32 {
    ffi_call(|| {
        let holder_messages = holder_count(profile)?;
        let indices = unsafe { indices(revealed_indices, revealed_indices_len)? };
        let hidden = proof_len.checked_sub(PROOF_MIN_BYTES + holder_messages * SECRET_BYTES)?;
        if !hidden.is_multiple_of(SECRET_BYTES) {
            return None;
        }
        let count = indices.len().checked_add(hidden / SECRET_BYTES)?;
        let mut disclosures = disclosures(count, &indices)?;
        disclosures.extend_from_slice(&[Disclosure::Hide][..holder_messages]);
        let pk = BBSplusPublicKey::from_bytes(unsafe { as_slice(public_key, PUBLIC_KEY_BYTES)? })
            .ok()?;
        let proof = unsafe { as_slice(proof, proof_len)? };
        let pseudonym = unsafe { as_slice(pseudonym, PSEUDONYM_BYTES)? };
        let context = unsafe { verifier_context(context, context_len)? };
        let header = unsafe { as_slice(header, header_len)? };
        let ph = unsafe { as_slice(ph, ph_len)? };
        let revealed = unsafe { messages(revealed_messages, revealed_messages_len)? };
        if revealed.len() != indices.len() {
            return None;
        }
        #[cfg(test)]
        tests::VERIFY_REACHED.set(true);
        verify(
            &pk,
            proof,
            pseudonym,
            context,
            BlindProofVerifyInput {
                header: Some(header),
                ph: Some(ph),
                issuer_known_messages_no: count,
                disclosed_messages: &revealed,
                message_disclosures: &disclosures,
            },
        )
        .ok()
    })
}

#[cfg(test)]
mod tests;
