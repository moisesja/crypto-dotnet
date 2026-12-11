//! Blind BBS draft-05 holder binding: one hashed, undisclosed holder message.

use super::{as_slice, decode_indices, decode_messages, ffi_call, read_signature_bytes};
use std::ptr;
use zeroize::{Zeroize, Zeroizing};
use zkryptium::{
    bbsplus::{
        commitment::{BlindFactor, Message},
        keys::{BBSplusPublicKey, BBSplusSecretKey},
        proof::{BlindProofGenInput, BlindProofVerifyInput, Disclosure},
    },
    errors::Error,
    schemes::{
        algorithms::BbsBls12381Sha256,
        generics::{BlindPoKSignature, BlindSignature, Commitment},
    },
};

pub(super) const SECRET_BYTES: usize = 32;
pub(super) const PUBLIC_KEY_BYTES: usize = 96;
pub(super) const SIGNATURE_BYTES: usize = 80;
pub(super) const COMMITMENT_BYTES: usize = 48 + 3 * 32;
pub(super) const PROOF_MIN_BYTES: usize = 8 + 272 + 2 * 32; // Framing, core proof, blind, holder message.
pub(super) const MAX_ISSUER_MESSAGES: usize = 4096;

pub(super) struct HolderMessage(pub(super) [Message; 1]);

impl HolderMessage {
    pub(super) unsafe fn read(secret: *const u8) -> Option<Self> {
        let bytes = unsafe { as_slice(secret, SECRET_BYTES)? };
        Some(Self([Message::hash(bytes)]))
    }
}

impl Drop for HolderMessage {
    fn drop(&mut self) {
        if let Message::Hash(bytes) = &mut self.0[0] {
            bytes.zeroize();
        }
    }
}

fn bounded_count(encoded: &[u8]) -> Option<usize> {
    let (prefix, remaining) = encoded.split_first_chunk::<4>()?;
    let count = u32::from_le_bytes(*prefix) as usize;
    (count <= MAX_ISSUER_MESSAGES && count <= remaining.len() / 4).then_some(count)
}

pub(super) unsafe fn messages(pointer: *const u8, length: usize) -> Option<Vec<Message>> {
    bounded_count(unsafe { as_slice(pointer, length)? })?;
    let messages = unsafe { decode_messages(pointer, length)? };
    Some(messages.into_iter().map(Message::hash).collect())
}

pub(super) unsafe fn indices(pointer: *const u8, length: usize) -> Option<Vec<usize>> {
    bounded_count(unsafe { as_slice(pointer, length)? })?;
    unsafe { decode_indices(pointer, length) }
}

pub(super) unsafe fn blind_factor(pointer: *const u8) -> Option<BlindFactor> {
    let bytes = unsafe { as_slice(pointer, SECRET_BYTES)? };
    BlindFactor::from_bytes(bytes.try_into().ok()?).ok()
}

pub(super) fn disclosures(count: usize, indices: &[usize]) -> Option<Vec<Disclosure>> {
    if count > MAX_ISSUER_MESSAGES || indices.windows(2).any(|pair| pair[0] >= pair[1]) {
        return None;
    }
    let mut result = vec![Disclosure::Hide; count];
    for index in indices {
        *result.get_mut(*index)? = Disclosure::Disclose;
    }
    Some(result)
}

fn issuer_count(proof_len: usize, revealed_count: usize) -> Option<usize> {
    let undisclosed = proof_len.checked_sub(PROOF_MIN_BYTES)?;
    if !undisclosed.is_multiple_of(SECRET_BYTES) {
        return None;
    }
    let count = revealed_count.checked_add(undisclosed / SECRET_BYTES)?;
    (count <= MAX_ISSUER_MESSAGES).then_some(count)
}

fn sign(
    sk: &BBSplusSecretKey,
    commitment: &[u8],
    header: &[u8],
    issuer: &[Message],
) -> Result<BlindSignature<BbsBls12381Sha256>, Error> {
    BlindSignature::blind_sign(
        sk,
        &sk.public_key(),
        Some(commitment),
        Some(header),
        Some(issuer),
    )
}

fn verify_proof(
    pk: &BBSplusPublicKey,
    proof: &[u8],
    input: BlindProofVerifyInput<'_>,
) -> Result<(), Error> {
    BlindPoKSignature::<BbsBls12381Sha256>::from_bytes(proof, 0)?.blind_proof_verify(pk, input)
}

/// Sampling uses the backend's CSPRNG and writes a 32-byte private holder message.
#[no_mangle]
pub unsafe extern "C" fn bbs_holder_binding_secret_gen(secret_out: *mut u8) -> i32 {
    ffi_call(|| {
        if secret_out.is_null() {
            return None;
        }
        let secret = Zeroizing::new(BlindFactor::random().to_bytes());
        unsafe { ptr::copy_nonoverlapping(secret.as_ptr(), secret_out, SECRET_BYTES) };
        Some(())
    })
}

/// Write a 144-byte commitment and its 32-byte private blinding factor.
#[no_mangle]
pub unsafe extern "C" fn bbs_holder_binding_commit(
    holder_secret: *const u8,
    commitment_out: *mut u8,
    blind_out: *mut u8,
) -> i32 {
    ffi_call(|| {
        if commitment_out.is_null() || blind_out.is_null() {
            return None;
        }
        let holder = unsafe { HolderMessage::read(holder_secret)? };
        let (commitment, blind) = Commitment::<BbsBls12381Sha256>::commit(Some(&holder.0)).ok()?;
        let commitment = commitment.to_bytes();
        if commitment.len() != COMMITMENT_BYTES {
            return None;
        }
        let blind = Zeroizing::new(blind.to_bytes());
        unsafe {
            ptr::copy_nonoverlapping(commitment.as_ptr(), commitment_out, COMMITMENT_BYTES);
            ptr::copy_nonoverlapping(blind.as_ptr(), blind_out, SECRET_BYTES);
        }
        Some(())
    })
}

/// Validate and sign a single-message commitment together with the ordered issuer messages.
#[no_mangle]
pub unsafe extern "C" fn bbs_holder_binding_sign(
    sk: *const u8,
    commitment: *const u8,
    commitment_len: usize,
    header: *const u8,
    header_len: usize,
    issuer_messages: *const u8,
    issuer_messages_len: usize,
    signature_out: *mut u8,
) -> i32 {
    let mut error_code = -1;
    let result = ffi_call(|| {
        if signature_out.is_null() || commitment_len != COMMITMENT_BYTES {
            return None;
        }
        let secret = unsafe { as_slice(sk, SECRET_BYTES)? };
        let sk = match BBSplusSecretKey::from_bytes(secret) {
            Ok(key) if secret.iter().any(|byte| *byte != 0) => key,
            _ => {
                error_code = -3;
                return None;
            }
        };
        let commitment = unsafe { as_slice(commitment, commitment_len)? };
        let header = unsafe { as_slice(header, header_len)? };
        let issuer = unsafe { messages(issuer_messages, issuer_messages_len)? };
        let signature = match sign(&sk, commitment, header, &issuer) {
            Ok(signature) => signature,
            Err(Error::InvalidCommitment | Error::InvalidCommitmentProof) => {
                error_code = -2;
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
    if result == 0 {
        0
    } else {
        error_code
    }
}

/// Verify a blind signature using the private holder message and issuance blinding factor.
#[no_mangle]
pub unsafe extern "C" fn bbs_holder_binding_verify_signature(
    pk: *const u8,
    signature: *const u8,
    holder_secret: *const u8,
    prover_blind: *const u8,
    header: *const u8,
    header_len: usize,
    issuer_messages: *const u8,
    issuer_messages_len: usize,
) -> i32 {
    ffi_call(|| {
        let pk = BBSplusPublicKey::from_bytes(unsafe { as_slice(pk, PUBLIC_KEY_BYTES)? }).ok()?;
        let signature = unsafe { read_signature_bytes(signature)? };
        let signature = BlindSignature::<BbsBls12381Sha256>::from_bytes(&signature).ok()?;
        let holder = unsafe { HolderMessage::read(holder_secret)? };
        let blind = unsafe { blind_factor(prover_blind)? };
        let header = unsafe { as_slice(header, header_len)? };
        let issuer = unsafe { messages(issuer_messages, issuer_messages_len)? };
        #[cfg(test)]
        tests::record_signature_verification();
        signature
            .verify_blind_sign(
                &pk,
                Some(header),
                Some(&issuer),
                Some(&holder.0),
                Some(&blind),
            )
            .ok()
    })
}

/// Derive a proof that reveals selected issuer messages and always hides the holder message.
#[no_mangle]
pub unsafe extern "C" fn bbs_holder_binding_proof_gen(
    pk: *const u8,
    signature: *const u8,
    holder_secret: *const u8,
    prover_blind: *const u8,
    header: *const u8,
    header_len: usize,
    ph: *const u8,
    ph_len: usize,
    issuer_messages: *const u8,
    issuer_messages_len: usize,
    revealed_indices: *const u8,
    revealed_indices_len: usize,
    proof_out: *mut u8,
    proof_out_cap: usize,
    proof_out_len: *mut usize,
) -> i32 {
    ffi_call(|| {
        if proof_out.is_null() || proof_out_len.is_null() {
            return None;
        }
        let pk = BBSplusPublicKey::from_bytes(unsafe { as_slice(pk, PUBLIC_KEY_BYTES)? }).ok()?;
        let signature = unsafe { read_signature_bytes(signature)? };
        let holder = unsafe { HolderMessage::read(holder_secret)? };
        let blind = unsafe { blind_factor(prover_blind)? };
        let header = unsafe { as_slice(header, header_len)? };
        let ph = unsafe { as_slice(ph, ph_len)? };
        let issuer = unsafe { messages(issuer_messages, issuer_messages_len)? };
        let indices = unsafe { indices(revealed_indices, revealed_indices_len)? };
        let disclosures = disclosures(issuer.len(), &indices)?;
        let (proof, _) = BlindPoKSignature::<BbsBls12381Sha256>::blind_proof_gen(
            &pk,
            &signature,
            BlindProofGenInput {
                header: Some(header),
                ph: Some(ph),
                issuer_messages: &issuer,
                blind_messages: &holder.0,
                issuer_message_disclosures: &disclosures,
                blind_message_disclosures: &[Disclosure::Hide],
                secret_prover_blind: Some(&blind),
            },
        )
        .ok()?;
        let proof = proof.to_bytes();
        if proof.len() > proof_out_cap {
            return None;
        }
        unsafe {
            ptr::copy_nonoverlapping(proof.as_ptr(), proof_out, proof.len());
            *proof_out_len = proof.len();
        }
        Some(())
    })
}

/// Verify a proof with exactly one hidden holder message and no committed disclosures.
#[no_mangle]
pub unsafe extern "C" fn bbs_holder_binding_proof_verify(
    pk: *const u8,
    proof: *const u8,
    proof_len: usize,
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
        let indices = unsafe { indices(revealed_indices, revealed_indices_len)? };
        let issuer_count = issuer_count(proof_len, indices.len())?;
        let mut disclosures = disclosures(issuer_count, &indices)?;
        disclosures.push(Disclosure::Hide);

        let pk = BBSplusPublicKey::from_bytes(unsafe { as_slice(pk, PUBLIC_KEY_BYTES)? }).ok()?;
        let encoded_proof = unsafe { as_slice(proof, proof_len)? };
        let header = unsafe { as_slice(header, header_len)? };
        let ph = unsafe { as_slice(ph, ph_len)? };
        let revealed = unsafe { messages(revealed_messages, revealed_messages_len)? };
        if revealed.len() != indices.len() {
            return None;
        }
        verify_proof(
            &pk,
            encoded_proof,
            BlindProofVerifyInput {
                header: Some(header),
                ph: Some(ph),
                issuer_known_messages_no: issuer_count,
                disclosed_messages: &revealed,
                message_disclosures: &disclosures,
            },
        )
        .ok()
    })
}

#[cfg(test)]
mod tests;
