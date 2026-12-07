//! Standardized JSON Schemas for Post-Quantum ZK Private Voting & Git Quest Governance.
//!
//! Every artifact (`election_config.json`, `ballot_*.json`, `verification_result.json`,
//! `tally_report.json`) is self-contained, human-inspectable JSON ready for GitHub Actions,
//! DAO quest bots, and independent CLI verification.

use serde::{Deserialize, Serialize};

/// Public configuration of a Git Quest / Private Election (`election_config.json`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ElectionConfigJson {
    pub schema_version: String,
    pub protocol: String,
    pub election_id: String,
    pub election_id_field_hex: String,
    pub title: String,
    pub description: String,
    pub options: Vec<String>,
    pub max_choice: u32,
    pub merkle_depth: usize,
    pub registered_voter_count: usize,
    pub voter_merkle_root_hex: String,
    pub voter_identity_leaves_hex: Vec<String>,
    pub authority_ml_kem_768_ek_hex: String,
    pub authority_ek_size_bytes: usize,
}

/// Tally Authority private ML-KEM-768 Decapsulation Key (kept secret until voting closes).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthoritySecretJson {
    pub election_id: String,
    pub algorithm: String,
    pub ml_kem_768_dk_hex: String,
    pub dk_size_bytes: usize,
}

/// Individual voter credential bundle (secret key stays ONLY on the voter's machine).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VoterCredentialJson {
    pub voter_alias: String,
    pub election_id: String,
    pub leaf_index: usize,
    pub secret_key_hex: String,
    pub public_identity_leaf_hex: String,
}

/// Public inputs cryptographically enforced inside `PqZkVotingAir` (41 BabyBear field elements).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BallotPublicInputsJson {
    pub election_id_field_hex: String,
    pub max_choice: u32,
    pub merkle_root_hex: String,
    pub nullifier_hex: String,
    pub ballot_commitment_hex: String,
    pub ciphertext_hash_hex: String,
    pub receipt_tag_hex: String,
}

/// Post-quantum ML-KEM-768 encrypted vote payload.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EncryptedBallotJson {
    pub kem_algorithm: String,
    pub aead_scheme: String,
    pub ml_kem_ciphertext_bytes: usize,
    pub ml_kem_ciphertext_hex: String,
    pub encrypted_payload_hex: String,
    pub mac_tag_hex: String,
}

/// True Zero-Knowledge Plonky3 STARK proof envelope.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ZkStarkProofJson {
    pub proof_system: String,
    pub field: String,
    pub hash_function: String,
    pub pcs: String,
    pub trace_dimensions: String,
    pub max_constraint_degree: usize,
    pub public_values_count: usize,
    pub zero_knowledge_blinding: bool,
    pub proof_size_bytes: usize,
    pub proof_sha3_256_hex: String,
    pub proof_bincode_hex: String,
}

/// Performance timings recorded during ballot creation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BallotMetricsJson {
    pub trace_gen_ms: f64,
    pub stark_prove_ms: f64,
    pub ml_kem_seal_ms: f64,
    pub total_cast_ms: f64,
}

/// Self-contained, publicly verifiable, zero-knowledge encrypted ballot (`ballot_*.json`).
/// Notice: Contains ZERO information about voter identity, voter index, Merkle path, or vote choice!
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedBallotJson {
    pub schema_version: String,
    pub ballot_id: String,
    pub election_id: String,
    pub public_inputs: BallotPublicInputsJson,
    pub ml_kem_encrypted_ballot: EncryptedBallotJson,
    pub zk_stark_proof: ZkStarkProofJson,
    pub metrics: BallotMetricsJson,
}

/// Verification result for a single ballot (usable by CI/CD & Quest verification bots).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BallotVerificationJson {
    pub ballot_id: String,
    pub election_id: String,
    pub nullifier_hex: String,
    pub accepted: bool,
    pub stark_proof_valid: bool,
    pub ciphertext_binding_valid: bool,
    pub merkle_root_matches: bool,
    pub unique_nullifier: bool,
    pub verify_time_ms: f64,
    pub reason: String,
}

/// Security / Attack test log entry recorded in the demo report.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecurityAuditEventJson {
    pub attack_name: String,
    pub description: String,
    pub blocked: bool,
    pub cryptographic_layer: String,
    pub verifier_error: String,
}

/// Breakdown of final decrypted vote counts for a single proposal option.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OptionTallyJson {
    pub choice_index: u32,
    pub label: String,
    pub votes: usize,
    pub percentage: f64,
}

/// Final Audited Election / Quest Tally Report (`tally_report.json`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TallyReportJson {
    pub schema_version: String,
    pub election_id: String,
    pub title: String,
    pub voter_merkle_root_hex: String,
    pub total_registered_voters: usize,
    pub total_ballots_submitted: usize,
    pub valid_ballots_counted: usize,
    pub rejected_ballots: usize,
    pub winning_option: String,
    pub results: Vec<OptionTallyJson>,
    pub ballot_verifications: Vec<BallotVerificationJson>,
    pub security_attack_tests: Vec<SecurityAuditEventJson>,
    pub avg_stark_prove_ms: f64,
    pub avg_stark_verify_ms: f64,
    pub avg_stark_proof_kb: f64,
}
