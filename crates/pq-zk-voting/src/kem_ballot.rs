//! Post-Quantum Authenticated Ballot Encryption using NIST FIPS 203 ML-KEM-768 + SHA3-256 EtM AEAD.
//!
//! Seals `(vote: u32, ballot_nonce: Digest8)` under the Election Tally Authority's ML-KEM-768
//! Encapsulation Key (`ek`, 1184 bytes), binding `(election_id, nullifier, ballot_commitment)`
//! as Associated Data (AAD) so ciphertext tampering or cross-ballot replay is detected immediately.

use crate::poseidon2::{
    ciphertext_hash_from_bytes, digest8_from_hex, digest8_to_hex, field4_to_hex,
    hash_ballot_commitment, CiphertextHash4, Digest8, ElectionId,
};
use kem::Decapsulate;
use ml_kem::{
    kem::{DecapsulationKey, EncapsulationKey},
    B32, EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem768, MlKem768Params,
};
use pq_zk_common::params;
use sha3::{Digest, Sha3_256};

/// ML-KEM-768 keypair belonging to the Election / Quest Tally Authority.
#[derive(Clone, Debug)]
pub struct TallyAuthorityKeypair {
    pub ek_bytes: Vec<u8>,
    pub dk_bytes: Vec<u8>,
}

/// Generates an ML-KEM-768 keypair from 64 bytes of seed entropy `(d_seed, z_seed)`.
pub fn generate_authority_keypair(d_seed: [u8; 32], z_seed: [u8; 32]) -> TallyAuthorityKeypair {
    let (dk, ek) = MlKem768::generate_deterministic(&B32::from(d_seed), &B32::from(z_seed));
    TallyAuthorityKeypair {
        ek_bytes: ek.as_bytes().to_vec(),
        dk_bytes: dk.as_bytes().to_vec(),
    }
}

/// Post-Quantum sealed ballot encrypted under ML-KEM-768.
#[derive(Clone, Debug)]
pub struct SealedBallot {
    pub ml_kem_ciphertext: Vec<u8>, // 1088 bytes (FIPS 203 ML-KEM-768)
    pub encrypted_payload: Vec<u8>, // 36 bytes = encrypted (vote_be_u32 || nonce_32B)
    pub mac_tag: [u8; 32],          // 32-byte SHA3-256 Encrypt-then-MAC tag with AAD
    pub ciphertext_hash: CiphertextHash4,
}

fn derive_symmetric_keys(shared_secret: &[u8], ml_kem_ct: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut enc_h = Sha3_256::new();
    enc_h.update(b"PQ-ZK-BALLOT::ENC-KEY::v1::");
    enc_h.update(shared_secret);
    enc_h.update(ml_kem_ct);
    let enc_key: [u8; 32] = enc_h.finalize().into();

    let mut mac_h = Sha3_256::new();
    mac_h.update(b"PQ-ZK-BALLOT::MAC-KEY::v1::");
    mac_h.update(shared_secret);
    mac_h.update(ml_kem_ct);
    let mac_key: [u8; 32] = mac_h.finalize().into();

    (enc_key, mac_key)
}

fn generate_keystream_64(enc_key: &[u8; 32]) -> [u8; 64] {
    let mut out = [0u8; 64];
    for ctr in 0u32..2u32 {
        let mut h = Sha3_256::new();
        h.update(b"PQ-ZK-BALLOT::STREAM::v1::");
        h.update(enc_key);
        h.update(ctr.to_be_bytes());
        let block: [u8; 32] = h.finalize().into();
        out[(ctr as usize) * 32..((ctr as usize) + 1) * 32].copy_from_slice(&block);
    }
    out
}

fn compute_mac_tag(
    mac_key: &[u8; 32],
    election_id: &ElectionId,
    nullifier: &Digest8,
    ballot_commitment: &Digest8,
    ml_kem_ct: &[u8],
    encrypted_payload: &[u8],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"PQ-ZK-BALLOT::MAC::v1::");
    h.update(mac_key);
    h.update(field4_to_hex(election_id).as_bytes());
    h.update(digest8_to_hex(nullifier).as_bytes());
    h.update(digest8_to_hex(ballot_commitment).as_bytes());
    h.update(ml_kem_ct);
    h.update(encrypted_payload);
    h.finalize().into()
}

/// Seals `(vote, ballot_nonce)` using ML-KEM-768 encapsulation + SHA3-256 Encrypt-then-MAC AEAD.
pub fn seal_ballot(
    authority_ek_bytes: &[u8],
    kem_randomness_m: [u8; 32],
    vote: u32,
    ballot_nonce: &Digest8,
    election_id: &ElectionId,
    nullifier: &Digest8,
    ballot_commitment: &Digest8,
) -> Result<SealedBallot, String> {
    if authority_ek_bytes.len() != params::EK_LEN {
        return Err(format!(
            "Invalid ML-KEM-768 EK length: got {}, expected {}",
            authority_ek_bytes.len(),
            params::EK_LEN
        ));
    }

    let ek_arr = ml_kem::Encoded::<EncapsulationKey<MlKem768Params>>::try_from(authority_ek_bytes)
        .map_err(|_| "Failed to decode ML-KEM-768 EncapsulationKey")?;
    let ek = EncapsulationKey::<MlKem768Params>::from_bytes(&ek_arr);

    let (ct, shared_secret) = ek
        .encapsulate_deterministic(&B32::from(kem_randomness_m))
        .map_err(|_| "ML-KEM-768 encapsulation failed")?;
    let ml_kem_ct = ct.as_slice().to_vec();

    // Plaintext = 4-byte vote (BE) || 32-byte canonical ballot nonce
    let nonce_bytes = hex::decode(digest8_to_hex(ballot_nonce))
        .map_err(|e| format!("Internal nonce hex error: {e}"))?;
    let mut plaintext = Vec::with_capacity(36);
    plaintext.extend_from_slice(&vote.to_be_bytes());
    plaintext.extend_from_slice(&nonce_bytes);

    let (enc_key, mac_key) = derive_symmetric_keys(shared_secret.as_slice(), &ml_kem_ct);
    let ks = generate_keystream_64(&enc_key);

    let mut encrypted_payload = vec![0u8; 36];
    for i in 0..36 {
        encrypted_payload[i] = plaintext[i] ^ ks[i];
    }

    let mac_tag = compute_mac_tag(
        &mac_key,
        election_id,
        nullifier,
        ballot_commitment,
        &ml_kem_ct,
        &encrypted_payload,
    );

    let ciphertext_hash = ciphertext_hash_from_bytes(&ml_kem_ct, &encrypted_payload, &mac_tag);

    Ok(SealedBallot {
        ml_kem_ciphertext: ml_kem_ct,
        encrypted_payload,
        mac_tag,
        ciphertext_hash,
    })
}

/// Decapsulates & decrypts a `SealedBallot` using the Tally Authority's ML-KEM-768 Decapsulation Key,
/// verifies the AEAD MAC tag in constant time, and verifies that the decrypted `(vote, ballot_nonce)`
/// hashes to the exact STARK-proven `ballot_commitment`.
pub fn open_and_audit_ballot(
    authority_dk_bytes: &[u8],
    ml_kem_ct: &[u8],
    encrypted_payload: &[u8],
    mac_tag: &[u8],
    election_id: &ElectionId,
    nullifier: &Digest8,
    expected_ballot_commitment: &Digest8,
    max_choice: u32,
) -> Result<(u32, Digest8), String> {
    if authority_dk_bytes.len() != params::DK_LEN {
        return Err(format!(
            "Invalid ML-KEM-768 DK length: got {}, expected {}",
            authority_dk_bytes.len(),
            params::DK_LEN
        ));
    }
    if ml_kem_ct.len() != params::CT_LEN {
        return Err(format!(
            "Invalid ML-KEM-768 ciphertext length: got {}, expected {}",
            ml_kem_ct.len(),
            params::CT_LEN
        ));
    }
    if encrypted_payload.len() != 36 {
        return Err(format!(
            "Invalid encrypted ballot payload length: got {}, expected 36",
            encrypted_payload.len()
        ));
    }
    if mac_tag.len() != 32 {
        return Err(format!(
            "Invalid MAC tag length: got {}, expected 32",
            mac_tag.len()
        ));
    }

    let dk_arr = ml_kem::Encoded::<DecapsulationKey<MlKem768Params>>::try_from(authority_dk_bytes)
        .map_err(|_| "Failed to decode ML-KEM-768 DecapsulationKey")?;
    let dk = DecapsulationKey::<MlKem768Params>::from_bytes(&dk_arr);

    let ct = ml_kem::Ciphertext::<MlKem768>::try_from(ml_kem_ct)
        .map_err(|_| "Failed to decode ML-KEM-768 Ciphertext")?;

    let shared_secret = dk
        .decapsulate(&ct)
        .map_err(|_| "ML-KEM-768 decapsulation failed")?;

    let (enc_key, mac_key) = derive_symmetric_keys(shared_secret.as_slice(), ml_kem_ct);
    let expected_mac = compute_mac_tag(
        &mac_key,
        election_id,
        nullifier,
        expected_ballot_commitment,
        ml_kem_ct,
        encrypted_payload,
    );

    // Constant-time MAC comparison
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= expected_mac[i] ^ mac_tag[i];
    }
    if diff != 0 {
        return Err("AEAD MAC verification failed (ballot ciphertext corrupted or wrong authority key)".to_string());
    }

    let ks = generate_keystream_64(&enc_key);
    let mut plaintext = [0u8; 36];
    for i in 0..36 {
        plaintext[i] = encrypted_payload[i] ^ ks[i];
    }

    let vote = u32::from_be_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]);
    if vote > max_choice {
        return Err(format!(
            "Decrypted vote {} exceeds election max_choice {}",
            vote, max_choice
        ));
    }

    let nonce_hex = hex::encode(&plaintext[4..36]);
    let ballot_nonce = digest8_from_hex(&nonce_hex)?;

    // Cryptographic Binding Audit: decrypted (vote, nonce) MUST match the STARK-proven ballot_commitment!
    let recomputed_commitment = hash_ballot_commitment(vote, election_id, &ballot_nonce);
    if recomputed_commitment != *expected_ballot_commitment {
        return Err(
            "Ballot commitment mismatch: ML-KEM plaintext does not match STARK-proven commitment!"
                .to_string(),
        );
    }

    Ok((vote, ballot_nonce))
}
