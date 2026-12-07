//! Official Plonky3 BabyBear Poseidon2-16 primitives and domain-separated hash helpers
//! shared bit-for-bit between off-circuit Merkle/ballot tools and the in-circuit STARK AIR.

use p3_baby_bear::{default_babybear_poseidon2_16, BabyBear};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_symmetric::Permutation;
use sha3::{Digest, Sha3_256};

/// BabyBear prime modulus p = 2^31 - 2^27 + 1 = 2,013,265,921.
pub const BABYBEAR_P: u32 = 0x7800_0001;

/// 8 BabyBear field elements (~248 bits; 124-bit post-quantum collision resistance).
pub type Digest8 = [BabyBear; 8];

/// 4 BabyBear field elements (~120 uniform bits) identifying a specific Git Quest / Election.
pub type ElectionId = [BabyBear; 4];

/// 4 BabyBear field elements (~120 uniform bits) binding the ML-KEM-768 ciphertext & AEAD payload.
pub type CiphertextHash4 = [BabyBear; 4];

/// Domain separators inside the Poseidon2-16 input state (prevents cross-protocol collisions).
pub const DOMAIN_IDENTITY_LEAF: u32 = 1;
pub const DOMAIN_NULLIFIER: u32 = 2;
pub const DOMAIN_BALLOT: u32 = 3;

/// Applies the official Plonky3 BabyBear Poseidon2-16 permutation (RF = 8, RP = 13, S-box x^7).
#[inline]
pub fn poseidon2_permute(state: &mut [BabyBear; 16]) {
    let perm = default_babybear_poseidon2_16();
    perm.permute_mut(state);
}

/// Computes a voter's public identity leaf commitment:
/// `leaf = Poseidon2(secret_key[0..8] || DOMAIN_IDENTITY_LEAF || 0^7)[0..8]`
pub fn hash_identity_leaf(secret_key: &Digest8) -> Digest8 {
    let mut state = [BabyBear::ZERO; 16];
    state[..8].copy_from_slice(secret_key);
    state[8] = BabyBear::from_u32(DOMAIN_IDENTITY_LEAF);
    poseidon2_permute(&mut state);
    let mut out = [BabyBear::ZERO; 8];
    out.copy_from_slice(&state[..8]);
    out
}

/// Computes an internal Merkle tree node hash:
/// `parent = Poseidon2(left[0..8] || right[0..8])[0..8]`
pub fn hash_merkle_pair(left: &Digest8, right: &Digest8) -> Digest8 {
    let mut state = [BabyBear::ZERO; 16];
    state[..8].copy_from_slice(left);
    state[8..16].copy_from_slice(right);
    poseidon2_permute(&mut state);
    let mut out = [BabyBear::ZERO; 8];
    out.copy_from_slice(&state[..8]);
    out
}

/// Computes the deterministic per-election anti-double-vote nullifier:
/// `nullifier = Poseidon2(secret_key[0..8] || election_id[0..4] || DOMAIN_NULLIFIER || 0^3)[0..8]`
pub fn hash_nullifier(secret_key: &Digest8, election_id: &ElectionId) -> Digest8 {
    let mut state = [BabyBear::ZERO; 16];
    state[..8].copy_from_slice(secret_key);
    state[8..12].copy_from_slice(election_id);
    state[12] = BabyBear::from_u32(DOMAIN_NULLIFIER);
    poseidon2_permute(&mut state);
    let mut out = [BabyBear::ZERO; 8];
    out.copy_from_slice(&state[..8]);
    out
}

/// Computes the hiding ballot commitment bound to vote choice, election ID, and 248-bit nonce:
/// `ballot_commit = Poseidon2(vote, b0, b1, DOMAIN_BALLOT, election_id[0..4], nonce[0..8])[0..8]`
pub fn hash_ballot_commitment(vote: u32, election_id: &ElectionId, nonce: &Digest8) -> Digest8 {
    let b0 = vote & 1;
    let b1 = (vote >> 1) & 1;
    let mut state = [BabyBear::ZERO; 16];
    state[0] = BabyBear::from_u32(vote);
    state[1] = BabyBear::from_u32(b0);
    state[2] = BabyBear::from_u32(b1);
    state[3] = BabyBear::from_u32(DOMAIN_BALLOT);
    state[4..8].copy_from_slice(election_id);
    state[8..16].copy_from_slice(nonce);
    poseidon2_permute(&mut state);
    let mut out = [BabyBear::ZERO; 8];
    out.copy_from_slice(&state[..8]);
    out
}

/// Computes the transcript receipt tag binding the STARK proof to the ML-KEM-768 ciphertext:
/// `receipt_tag = Poseidon2(nullifier[0..8] || ballot_commit[0..4] || ciphertext_hash[0..4])[0..8]`
pub fn hash_receipt_tag(
    nullifier: &Digest8,
    ballot_commitment: &Digest8,
    ct_hash: &CiphertextHash4,
) -> Digest8 {
    let mut state = [BabyBear::ZERO; 16];
    state[..8].copy_from_slice(nullifier);
    state[8..12].copy_from_slice(&ballot_commitment[..4]);
    state[12..16].copy_from_slice(ct_hash);
    poseidon2_permute(&mut state);
    let mut out = [BabyBear::ZERO; 8];
    out.copy_from_slice(&state[..8]);
    out
}

/// Maps 32 SHA3-256 bytes into 4 bias-free BabyBear elements (30 uniform bits each < 2^30 < p).
fn sha3_to_4_field_elems(digest: [u8; 32]) -> [BabyBear; 4] {
    let mut out = [BabyBear::ZERO; 4];
    for i in 0..4 {
        let raw = u32::from_be_bytes([
            digest[i * 4],
            digest[i * 4 + 1],
            digest[i * 4 + 2],
            digest[i * 4 + 3],
        ]);
        // Mask to 30 bits (< 2^30 < p = 2,013,265,921) for zero modulo bias.
        out[i] = BabyBear::from_u32(raw & 0x3FFF_FFFF);
    }
    out
}

/// Derives a deterministic 4-element `ElectionId` from a human-readable Quest/Election ID string.
pub fn election_id_from_str(id: &str) -> ElectionId {
    let mut hasher = Sha3_256::new();
    hasher.update(b"PQ-ZK-VOTING::ELECTION-ID::v1::");
    hasher.update(id.as_bytes());
    sha3_to_4_field_elems(hasher.finalize().into())
}

/// Derives a deterministic 4-element `CiphertextHash4` binding the ML-KEM ciphertext,
/// encrypted ballot payload, and authentication tag into the STARK proof.
pub fn ciphertext_hash_from_bytes(
    ml_kem_ct: &[u8],
    encrypted_payload: &[u8],
    mac_tag: &[u8],
) -> CiphertextHash4 {
    let mut hasher = Sha3_256::new();
    hasher.update(b"PQ-ZK-VOTING::CIPHERTEXT-BIND::v1::");
    hasher.update((ml_kem_ct.len() as u64).to_be_bytes());
    hasher.update(ml_kem_ct);
    hasher.update((encrypted_payload.len() as u64).to_be_bytes());
    hasher.update(encrypted_payload);
    hasher.update((mac_tag.len() as u64).to_be_bytes());
    hasher.update(mac_tag);
    sha3_to_4_field_elems(hasher.finalize().into())
}

/// Derives a 248-bit random/seeded `Digest8` (e.g., voter secret key or ballot blinding nonce)
/// from 32 bytes of entropy using SHA3-256 domain expansion.
pub fn digest8_from_seed(domain: &[u8], seed: &[u8]) -> Digest8 {
    let mut out = [BabyBear::ZERO; 8];
    for chunk_idx in 0..2 {
        let mut hasher = Sha3_256::new();
        hasher.update(domain);
        hasher.update([chunk_idx as u8]);
        hasher.update(seed);
        let h: [u8; 32] = hasher.finalize().into();
        for j in 0..4 {
            let raw = u32::from_be_bytes([h[j * 4], h[j * 4 + 1], h[j * 4 + 2], h[j * 4 + 3]]);
            out[chunk_idx * 4 + j] = BabyBear::from_u32(raw & 0x3FFF_FFFF);
        }
    }
    out
}

/// Serializes an 8-element `Digest8` to 64 hex chars (8 canonical big-endian u32s).
pub fn digest8_to_hex(d: &Digest8) -> String {
    let mut bytes = [0u8; 32];
    for (i, &f) in d.iter().enumerate() {
        bytes[i * 4..(i + 1) * 4].copy_from_slice(&f.as_canonical_u32().to_be_bytes());
    }
    hex::encode(bytes)
}

/// Parses a 64-hex-char string back into a validated canonical `Digest8`.
pub fn digest8_from_hex(s: &str) -> Result<Digest8, String> {
    let bytes = hex::decode(s).map_err(|e| format!("Invalid hex digest8: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!("Expected 32 bytes for Digest8, got {}", bytes.len()));
    }
    let mut out = [BabyBear::ZERO; 8];
    for i in 0..8 {
        let v = u32::from_be_bytes([
            bytes[i * 4],
            bytes[i * 4 + 1],
            bytes[i * 4 + 2],
            bytes[i * 4 + 3],
        ]);
        if v >= BABYBEAR_P {
            return Err(format!("Non-canonical BabyBear value {v} >= {BABYBEAR_P}"));
        }
        out[i] = BabyBear::from_u32(v);
    }
    Ok(out)
}

/// Serializes a 4-element field array to 32 hex chars.
pub fn field4_to_hex(arr: &[BabyBear; 4]) -> String {
    let mut bytes = [0u8; 16];
    for (i, &f) in arr.iter().enumerate() {
        bytes[i * 4..(i + 1) * 4].copy_from_slice(&f.as_canonical_u32().to_be_bytes());
    }
    hex::encode(bytes)
}

/// Parses a 32-hex-char string back into a validated canonical `[BabyBear; 4]`.
pub fn field4_from_hex(s: &str) -> Result<[BabyBear; 4], String> {
    let bytes = hex::decode(s).map_err(|e| format!("Invalid hex field4: {e}"))?;
    if bytes.len() != 16 {
        return Err(format!("Expected 16 bytes for field4, got {}", bytes.len()));
    }
    let mut out = [BabyBear::ZERO; 4];
    for i in 0..4 {
        let v = u32::from_be_bytes([
            bytes[i * 4],
            bytes[i * 4 + 1],
            bytes[i * 4 + 2],
            bytes[i * 4 + 3],
        ]);
        if v >= BABYBEAR_P {
            return Err(format!("Non-canonical BabyBear value {v} >= {BABYBEAR_P}"));
        }
        out[i] = BabyBear::from_u32(v);
    }
    Ok(out)
}
