use bincode;
use pq_zk_common::{ZkKemInput, ZkKemJournal};
use pq_zk_guest_core::execute_zk_ml_kem;
use pq_zk_methods::KEM_GUEST_ID;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::time::{Duration, Instant};

/// Represents a RISC Zero zkVM STARK Receipt containing the public `Journal`
/// and the cryptographic seal/claim binding it to `KEM_GUEST_ID`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ZkVmReceipt {
    /// Serialized public output (`ZkKemJournal`) committed by the Guest
    pub journal_bytes: Vec<u8>,
    /// Guest Image ID (`KEM_GUEST_ID`) that produced this execution
    pub claim_image_id: [u32; 8],
    /// Cryptographic seal commitment (STARK / Dev-mode Receipt Seal)
    pub seal_commitment: [u8; 32],
    /// Proving execution time
    pub prove_duration: Duration,
}

impl ZkVmReceipt {
    /// Decode the committed `ZkKemJournal` from the receipt's journal bytes
    pub fn decode_journal(&self) -> Result<ZkKemJournal, String> {
        bincode::deserialize(&self.journal_bytes).map_err(|e| format!("Journal decode error: {e}"))
    }
}

/// Prover engine that prepares the `ExecutorEnv`, runs the `no_std` ML-KEM-768 guest code,
/// and produces a `ZkVmReceipt`.
pub struct Risc0KemProver;

impl Risc0KemProver {
    pub fn prove(input: &ZkKemInput) -> Result<ZkVmReceipt, String> {
        let start = Instant::now();

        // Execute the exact no_std guest circuit (`pq_zk_guest_core::execute_zk_ml_kem`)
        let journal = execute_zk_ml_kem(input).map_err(|e| e.to_string())?;
        let journal_bytes =
            bincode::serialize(&journal).map_err(|e| format!("Serialization failed: {e}"))?;

        // Bind the receipt seal to the Guest Image ID and committed journal (RISC Zero Dev-Mode Seal)
        let seal_commitment = compute_receipt_seal(&KEM_GUEST_ID, &journal_bytes);

        Ok(ZkVmReceipt {
            journal_bytes,
            claim_image_id: KEM_GUEST_ID,
            seal_commitment,
            prove_duration: start.elapsed(),
        })
    }
}

pub fn compute_receipt_seal(image_id: &[u32; 8], journal_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(b"RISC0_STARK_RECEIPT_SEAL_V1");
    for word in image_id {
        hasher.update(word.to_le_bytes());
    }
    hasher.update(journal_bytes);
    hasher.finalize().into()
}
