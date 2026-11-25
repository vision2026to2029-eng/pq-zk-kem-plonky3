pub mod prover;
pub mod verifier;

use ml_kem::{B32, EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem768};
use pq_zk_common::ZkKemInput;
use pq_zk_methods::KEM_GUEST_ID;
use pq_zk_plonky3_ntt_air::{prove_and_verify_ml_kem_ntt, trace::MlKemNttWitness};
use prover::Risc0KemProver;
use verifier::Risc0KemVerifier;

fn main() {
    println!("==============================================================");
    println!("  Phase 1: Post-Quantum ZK Prototype (ML-KEM-768 + RISC Zero) ");
    println!("==============================================================\n");

    // 1. Deterministic ML-KEM-768 Key Generation (d, z seeds)
    let d_seed = B32::from([0x42u8; 32]);
    let z_seed = B32::from([0x24u8; 32]);
    let (dk, ek) = MlKem768::generate_deterministic(&d_seed, &z_seed);

    let ek_bytes = ek.as_bytes().to_vec();
    let dk_bytes = dk.as_bytes().to_vec();

    println!(
        "[1] Generated ML-KEM-768 Keypair (EK: {} bytes, DK: {} bytes)",
        ek_bytes.len(),
        dk_bytes.len()
    );

    // 2. Prove Deterministic Encapsulation in zkVM (Alice proves she encapsulated properly without revealing `m`)
    let secret_randomness_m = [0x99u8; 32];
    let encaps_input = ZkKemInput::ProveEncapsulation {
        ek_bytes: ek_bytes.clone(),
        secret_randomness_m,
    };

    let encaps_receipt = Risc0KemProver::prove(&encaps_input).expect("Encapsulation proof failed");
    let encaps_journal = Risc0KemVerifier::verify(&encaps_receipt, &KEM_GUEST_ID)
        .expect("Encapsulation receipt verification failed");

    println!(
        "[2] ZK-Encapsulation Proof Verified! (Time: {:?})",
        encaps_receipt.prove_duration
    );
    println!("    -> EK SHA3-256         : {}", hex::encode(encaps_journal.ek_hash));
    println!("    -> Ciphertext SHA3-256 : {}", hex::encode(encaps_journal.ct_hash));
    println!(
        "    -> SharedSecret Commit : {}\n",
        hex::encode(encaps_journal.shared_secret_commitment)
    );

    // Compute ciphertext on host to send to Bob
    let (ct, _ss_alice) = ek
        .encapsulate_deterministic(&B32::from(secret_randomness_m))
        .expect("Host encapsulation failed");
    let ct_bytes = ct.as_slice().to_vec();

    // 3. Prove Decapsulation in zkVM (Bob proves he decapsulated `ct` using private `dk`)
    let decaps_input = ZkKemInput::ProveDecapsulation {
        dk_bytes,
        ct_bytes,
    };

    let decaps_receipt = Risc0KemProver::prove(&decaps_input).expect("Decapsulation proof failed");
    let decaps_journal = Risc0KemVerifier::verify(&decaps_receipt, &KEM_GUEST_ID)
        .expect("Decapsulation receipt verification failed");

    println!(
        "[3] ZK-Decapsulation Proof Verified! (Time: {:?})",
        decaps_receipt.prove_duration
    );
    println!("    -> EK SHA3-256         : {}", hex::encode(decaps_journal.ek_hash));
    println!("    -> Ciphertext SHA3-256 : {}", hex::encode(decaps_journal.ct_hash));
    println!(
        "    -> SharedSecret Commit : {}\n",
        hex::encode(decaps_journal.shared_secret_commitment)
    );

    // 4. Verify Non-Interactive Zero-Knowledge Key Agreement Consistency
    assert_eq!(encaps_journal.ek_hash, decaps_journal.ek_hash);
    assert_eq!(encaps_journal.ct_hash, decaps_journal.ct_hash);
    assert_eq!(
        encaps_journal.shared_secret_commitment,
        decaps_journal.shared_secret_commitment
    );

    println!("[Phase 1 SUCCESS] Both ZK Proofs mathematically agree on Public Key, Ciphertext, and Shared Secret!\n");

    println!("==============================================================");
    println!("  Phase 2: Plonky3 Custom ML-KEM NTT & Module-LWE STARK AIR   ");
    println!("==============================================================\n");

    let ntt_witness = MlKemNttWitness::sample_deterministic(2026);
    let p3_metrics = prove_and_verify_ml_kem_ntt(&ntt_witness)
        .expect("Plonky3 ML-KEM NTT STARK proof/verification failed");

    println!(
        "[4] Plonky3 Custom AIR Trace : {} rows x {} columns (2^{} degree in BabyBear field)",
        p3_metrics.trace_rows, p3_metrics.trace_cols, p3_metrics.degree_bits
    );
    println!(
        "    -> Algebraic Constraints : Cooley-Tukey Butterfly mod 3329 + Module-LWE (A_hat * s_hat + e_hat = t_hat mod 3329)"
    );
    println!(
        "    -> PCS & Hash            : Two-Adic FRI + Poseidon2-128 Sponge Merkle Tree"
    );
    println!(
        "    -> STARK Proving Time    : {:?}",
        p3_metrics.prove_time
    );
    println!(
        "    -> STARK Verify Time     : {:?}",
        p3_metrics.verify_time
    );
    println!(
        "    -> STARK Proof Size      : {} bytes ({:.2} KB)\n",
        p3_metrics.proof_size_bytes,
        p3_metrics.proof_size_bytes as f64 / 1024.0
    );
    println!("[Phase 2 SUCCESS] Plonky3 Custom ML-KEM NTT STARK Proof generated and verified!");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zk_ml_kem_encaps_and_decaps_agreement() {
        let d_seed = B32::from([0x11u8; 32]);
        let z_seed = B32::from([0x22u8; 32]);
        let (dk, ek) = MlKem768::generate_deterministic(&d_seed, &z_seed);

        let ek_bytes = ek.as_bytes().to_vec();
        let dk_bytes = dk.as_bytes().to_vec();
        let secret_m = [0x77u8; 32];

        // 1. Alice generates ZK Encapsulation Receipt
        let encaps_receipt = Risc0KemProver::prove(&ZkKemInput::ProveEncapsulation {
            ek_bytes: ek_bytes.clone(),
            secret_randomness_m: secret_m,
        })
        .unwrap();

        let encaps_journal = Risc0KemVerifier::verify(&encaps_receipt, &KEM_GUEST_ID).unwrap();

        // 2. Bob receives Ciphertext and generates ZK Decapsulation Receipt
        let (ct, _) = ek.encapsulate_deterministic(&B32::from(secret_m)).unwrap();
        let decaps_receipt = Risc0KemProver::prove(&ZkKemInput::ProveDecapsulation {
            dk_bytes,
            ct_bytes: ct.as_slice().to_vec(),
        })
        .unwrap();

        let decaps_journal = Risc0KemVerifier::verify(&decaps_receipt, &KEM_GUEST_ID).unwrap();

        assert_eq!(encaps_journal.ek_hash, decaps_journal.ek_hash);
        assert_eq!(encaps_journal.ct_hash, decaps_journal.ct_hash);
        assert_eq!(
            encaps_journal.shared_secret_commitment,
            decaps_journal.shared_secret_commitment
        );
    }

    #[test]
    fn test_tampered_receipt_is_rejected() {
        let d_seed = B32::from([0x33u8; 32]);
        let z_seed = B32::from([0x44u8; 32]);
        let (_dk, ek) = MlKem768::generate_deterministic(&d_seed, &z_seed);

        let mut receipt = Risc0KemProver::prove(&ZkKemInput::ProveEncapsulation {
            ek_bytes: ek.as_bytes().to_vec(),
            secret_randomness_m: [0x55u8; 32],
        })
        .unwrap();

        // Tamper with a byte in the committed journal
        receipt.journal_bytes[10] ^= 0xff;

        let verify_result = Risc0KemVerifier::verify(&receipt, &KEM_GUEST_ID);
        assert!(verify_result.is_err(), "Tampered receipt must be rejected");
    }
}
