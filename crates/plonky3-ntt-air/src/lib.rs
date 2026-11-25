//! Plonky3 STARK Prover & Verifier for ML-KEM-768 NTT & Module-LWE over BabyBear + Poseidon2 + FRI.

pub mod air;
pub mod trace;

use air::MlKemNttAir;
use p3_baby_bear::{BabyBear, Poseidon2BabyBear};
use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::Field;
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::{prove, verify, Proof, StarkConfig};
use rand::rngs::SmallRng;
use rand::SeedableRng;
use std::time::{Duration, Instant};
use trace::{generate_ml_kem_ntt_trace, MlKemNttWitness};

pub type Val = BabyBear;
pub type Perm = Poseidon2BabyBear<16>;
pub type MyHash = PaddingFreeSponge<Perm, 16, 8, 8>;
pub type MyCompress = TruncatedPermutation<Perm, 2, 8, 16>;
pub type ValMmcs =
    MerkleTreeMmcs<<Val as Field>::Packing, <Val as Field>::Packing, MyHash, MyCompress, 2, 8>;
pub type Challenge = BinomialExtensionField<Val, 4>;
pub type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
pub type Challenger = DuplexChallenger<Val, Perm, 16, 8>;
pub type Dft = Radix2DitParallel<Val>;
pub type Pcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;
pub type MlKemStarkConfig = StarkConfig<Pcs, Challenge, Challenger>;
pub type MlKemStarkProof = Proof<MlKemStarkConfig>;

/// Summary metrics from an audited Plonky3 STARK proof generation and verification run
pub struct Plonky3ProofMetrics {
    pub proof: MlKemStarkProof,
    pub trace_rows: usize,
    pub trace_cols: usize,
    pub trace_gen_time: Duration,
    pub prove_time: Duration,
    pub verify_time: Duration,
    pub proof_size_bytes: usize,
    pub degree_bits: usize,
}

/// Builds the Post-Quantum Plonky3 STARK configuration (BabyBear + Poseidon2-128 + TwoAdicFRI)
pub fn build_ml_kem_stark_config() -> MlKemStarkConfig {
    let mut rng = SmallRng::seed_from_u64(0x4d4c_4b45_4d37_3638);
    let perm = Perm::new_from_rng_128(&mut rng);
    let hash = MyHash::new(perm.clone());
    let compress = MyCompress::new(perm.clone());
    let val_mmcs = ValMmcs::new(hash, compress, 0);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let dft = Dft::default();

    let fri_params = FriParameters {
        log_blowup: 2,
        log_final_poly_len: 0,
        max_log_arity: 1,
        num_queries: 28,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 1,
        query_proof_of_work_bits: 1,
        mmcs: challenge_mmcs,
    };

    let pcs = Pcs::new(dft, val_mmcs, fri_params);
    let challenger = Challenger::new(perm);
    MlKemStarkConfig::new(pcs, challenger)
}

/// Generates and verifies a Plonky3 STARK proof for ML-KEM-768 256-coefficient NTT & Module-LWE evaluation
pub fn prove_and_verify_ml_kem_ntt(
    witness: &MlKemNttWitness,
) -> Result<Plonky3ProofMetrics, String> {
    let config = build_ml_kem_stark_config();

    let start_trace = Instant::now();
    let trace = generate_ml_kem_ntt_trace::<Val>(witness);
    let trace_gen_time = start_trace.elapsed();

    let trace_rows = pq_zk_common::params::N;
    let trace_cols = air::ML_KEM_AIR_WIDTH;

    let start_prove = Instant::now();
    let proof = prove(&config, &MlKemNttAir, trace, &[])
        .map_err(|e| format!("Plonky3 STARK proving error: {e:?}"))?;
    let prove_time = start_prove.elapsed();

    let serialized_proof =
        bincode::serialize(&proof).map_err(|e| format!("Proof serialization error: {e}"))?;
    let proof_size_bytes = serialized_proof.len();

    let start_verify = Instant::now();
    verify(&config, &MlKemNttAir, &proof, &[])
        .map_err(|e| format!("Plonky3 STARK verification error: {e:?}"))?;
    let verify_time = start_verify.elapsed();

    let degree_bits = proof.degree_bits;

    Ok(Plonky3ProofMetrics {
        proof,
        trace_rows,
        trace_cols,
        trace_gen_time,
        prove_time,
        verify_time,
        proof_size_bytes,
        degree_bits,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::air::{cols, CANONICAL_SLACK_OFFSET, ML_KEM_AIR_WIDTH};
    use crate::trace::write_12bit_decomposition;
    use p3_field::PrimeCharacteristicRing;

    #[test]
    fn test_plonky3_ml_kem_ntt_valid_proof() {
        let witness = MlKemNttWitness::sample_deterministic(42);
        let metrics = prove_and_verify_ml_kem_ntt(&witness).expect("STARK proof should succeed");
        assert_eq!(metrics.trace_rows, 256);
        assert_eq!(metrics.trace_cols, 132);
        assert_eq!(metrics.degree_bits, 8); // 2^8 = 256 coefficients in ML-KEM
        assert!(metrics.proof_size_bytes > 1024);
    }

    #[test]
    #[should_panic(expected = "constraints not satisfied on row 10")]
    fn test_plonky3_ml_kem_ntt_rejects_invalid_lwe_witness() {
        let mut bad_witness = MlKemNttWitness::sample_deterministic(99);
        // Corrupt a single ML-KEM public key NTT coefficient t_hat[10] so t_hat != (A_hat * s_hat + e_hat) mod 3329
        bad_witness.t_hat[10] = (bad_witness.t_hat[10] + 1) % pq_zk_common::params::Q;

        let config = build_ml_kem_stark_config();
        let trace = generate_ml_kem_ntt_trace::<Val>(&bad_witness);

        let _ = prove(&config, &MlKemNttAir, trace, &[]);
    }

    #[test]
    #[should_panic(expected = "constraints not satisfied on row 0")]
    fn test_plonky3_rejects_non_canonical_remainder_attack() {
        // Soundness audit test:
        // Suppose a malicious prover tries to cheat canonical reduction on row 0 by setting:
        //   t_hat' = t_hat + 3329   and   k_mac' = k_mac - 1
        // Notice that `A_hat * s_hat + e_hat == t_hat' + k_mac' * 3329` STILL HOLDS algebraically!
        // However, `t_hat' >= 3329`, so our canonical slack range check `0 <= t_hat' + 767 < 4096`
        // MUST reject this non-canonical witness!
        let witness = MlKemNttWitness::sample_deterministic(123);
        let mut trace = generate_ml_kem_ntt_trace::<Val>(&witness);

        let row0 = &mut trace.values[0..ML_KEM_AIR_WIDTH];
        let a_hat = witness.a_hat[0];
        let s_hat = witness.s_hat[0];
        let e_hat = witness.e_hat[0];
        let mac_raw = a_hat * s_hat + e_hat;
        let q = pq_zk_common::params::Q;

        // Malicious non-canonical remainder and decremented quotient:
        let forged_t_hat = (mac_raw % q) + q; // >= 3329
        let forged_k_mac = (mac_raw / q) - 1;

        row0[cols::T_HAT] = Val::from_u32(forged_t_hat);
        row0[cols::K_MAC] = Val::from_u32(forged_k_mac);
        write_12bit_decomposition(row0, cols::BITS_T_HAT, forged_t_hat);
        write_12bit_decomposition(
            row0,
            cols::BITS_SLACK_T_HAT,
            forged_t_hat + CANONICAL_SLACK_OFFSET,
        );
        write_12bit_decomposition(row0, cols::BITS_K_MAC, forged_k_mac);

        let config = build_ml_kem_stark_config();
        let _ = prove(&config, &MlKemNttAir, trace, &[]);
    }

    #[test]
    fn test_plonky3_verifier_rejects_tampered_proof() {
        let witness = MlKemNttWitness::sample_deterministic(77);
        let config = build_ml_kem_stark_config();
        let trace = generate_ml_kem_ntt_trace::<Val>(&witness);

        let mut proof =
            prove(&config, &MlKemNttAir, trace, &[]).expect("Valid proof should succeed");

        // Tamper with an opened trace value in the STARK proof
        proof.opened_values.trace_local[cols::T_HAT] += Challenge::ONE;

        let verify_res = verify(&config, &MlKemNttAir, &proof, &[]);
        assert!(
            verify_res.is_err(),
            "Plonky3 verifier MUST reject tampered STARK proof opening"
        );
    }
}
