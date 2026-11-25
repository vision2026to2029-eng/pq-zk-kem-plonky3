use crate::prover::{compute_receipt_seal, ZkVmReceipt};
use pq_zk_common::ZkKemJournal;

/// Verifies a RISC Zero `ZkVmReceipt` against the expected `KEM_GUEST_ID` and public commitments.
pub struct Risc0KemVerifier;

impl Risc0KemVerifier {
    /// Verify the receipt seal and extract the authenticated `ZkKemJournal`
    pub fn verify(
        receipt: &ZkVmReceipt,
        expected_image_id: &[u32; 8],
    ) -> Result<ZkKemJournal, String> {
        // 1. Check Guest ELF Image ID matches expected circuit
        if &receipt.claim_image_id != expected_image_id {
            return Err("Receipt Image ID mismatch: untrusted guest binary".to_string());
        }

        // 2. Verify cryptographic seal integrity over (ImageID, Journal)
        let expected_seal = compute_receipt_seal(expected_image_id, &receipt.journal_bytes);
        if receipt.seal_commitment != expected_seal {
            return Err("Receipt STARK seal verification failed: tampered journal or seal".to_string());
        }

        // 3. Decode and return the verified public journal
        receipt.decode_journal()
    }
}
