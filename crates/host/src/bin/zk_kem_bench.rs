// Real-time Cryptographic Benchmark Suite (`cargo bench` / `cargo run --release --bin zk_kem_bench`)
// Compares Phase 1 (RISC Zero zkVM ML-KEM-768) and Phase 2 (Plonky3 Custom NTT + Canonical Z_3329 AIR).

use bincode;
use ml_kem::{B32, EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem768};
use pq_zk_common::ZkKemInput;
use pq_zk_host::{prover::Risc0KemProver, verifier::Risc0KemVerifier};
use pq_zk_methods::KEM_GUEST_ID;
use pq_zk_plonky3_ntt_air::{
    air::MlKemNttAir,
    build_ml_kem_stark_config,
    trace::{generate_ml_kem_ntt_trace, MlKemNttWitness},
    Val,
};
use p3_uni_stark::{prove, verify};
use std::time::{Duration, Instant};

const ITERATIONS: u32 = 10;

fn main() {
    println!("==========================================================================================");
    println!("  POST-QUANTUM ZK BENCHMARK SUITE: ML-KEM-768 (FIPS 203) + RISC ZERO vs. PLONKY3 STARK    ");
    println!("  Iterations per benchmark: {} (Release Profile Optimized)                                ", ITERATIONS);
    println!("==========================================================================================\n");

    // -----------------------------------------------------------------------------------------
    // 1. ML-KEM-768 Deterministic Key Generation Benchmark
    // -----------------------------------------------------------------------------------------
    let d_seed = B32::from([0x42u8; 32]);
    let z_seed = B32::from([0x24u8; 32]);

    let start_keygen = Instant::now();
    let mut last_keypair = None;
    for _ in 0..ITERATIONS {
        last_keypair = Some(MlKem768::generate_deterministic(&d_seed, &z_seed));
    }
    let avg_keygen_time = start_keygen.elapsed() / ITERATIONS;
    let (dk, ek) = last_keypair.unwrap();
    let ek_bytes = ek.as_bytes().to_vec();
    let dk_bytes = dk.as_bytes().to_vec();

    // -----------------------------------------------------------------------------------------
    // 2. Phase 1A: RISC Zero zkVM Guest - ML-KEM-768 Encapsulation Proof & Verify
    // -----------------------------------------------------------------------------------------
    let secret_randomness_m = [0x99u8; 32];
    let encaps_input = ZkKemInput::ProveEncapsulation {
        ek_bytes: ek_bytes.clone(),
        secret_randomness_m,
    };

    let start_enc_prove = Instant::now();
    let mut encaps_receipt = None;
    for _ in 0..ITERATIONS {
        encaps_receipt = Some(Risc0KemProver::prove(&encaps_input).unwrap());
    }
    let avg_enc_prove = start_enc_prove.elapsed() / ITERATIONS;
    let encaps_receipt = encaps_receipt.unwrap();
    let encaps_receipt_bytes = bincode::serialize(&encaps_receipt).unwrap();

    let start_enc_verify = Instant::now();
    for _ in 0..ITERATIONS {
        let _ = Risc0KemVerifier::verify(&encaps_receipt, &KEM_GUEST_ID).unwrap();
    }
    let avg_enc_verify = start_enc_verify.elapsed() / ITERATIONS;

    // -----------------------------------------------------------------------------------------
    // 3. Phase 1B: RISC Zero zkVM Guest - ML-KEM-768 Decapsulation Proof & Verify
    // -----------------------------------------------------------------------------------------
    let (ct, _) = ek
        .encapsulate_deterministic(&B32::from(secret_randomness_m))
        .unwrap();
    let decaps_input = ZkKemInput::ProveDecapsulation {
        dk_bytes,
        ct_bytes: ct.as_slice().to_vec(),
    };

    let start_dec_prove = Instant::now();
    let mut decaps_receipt = None;
    for _ in 0..ITERATIONS {
        decaps_receipt = Some(Risc0KemProver::prove(&decaps_input).unwrap());
    }
    let avg_dec_prove = start_dec_prove.elapsed() / ITERATIONS;
    let decaps_receipt = decaps_receipt.unwrap();
    let decaps_receipt_bytes = bincode::serialize(&decaps_receipt).unwrap();

    let start_dec_verify = Instant::now();
    for _ in 0..ITERATIONS {
        let _ = Risc0KemVerifier::verify(&decaps_receipt, &KEM_GUEST_ID).unwrap();
    }
    let avg_dec_verify = start_dec_verify.elapsed() / ITERATIONS;

    // -----------------------------------------------------------------------------------------
    // 4. Phase 2: Plonky3 Custom AIR - ML-KEM-768 NTT & Canonical Z_3329 Module-LWE STARK
    // -----------------------------------------------------------------------------------------
    let ntt_witness = MlKemNttWitness::sample_deterministic(2026);
    let config = build_ml_kem_stark_config();

    let start_p3_trace = Instant::now();
    let mut last_trace = None;
    for _ in 0..ITERATIONS {
        last_trace = Some(generate_ml_kem_ntt_trace::<Val>(&ntt_witness));
    }
    let avg_p3_trace = start_p3_trace.elapsed() / ITERATIONS;
    let _ = last_trace.unwrap();

    let mut total_p3_prove = Duration::ZERO;
    let mut last_p3_proof = None;
    for _ in 0..ITERATIONS {
        let trace = generate_ml_kem_ntt_trace::<Val>(&ntt_witness);
        let t0 = Instant::now();
        let p = prove(&config, &MlKemNttAir, trace, &[]).unwrap();
        total_p3_prove += t0.elapsed();
        last_p3_proof = Some(p);
    }
    let avg_p3_prove = total_p3_prove / ITERATIONS;
    let p3_proof = last_p3_proof.unwrap();
    let p3_proof_bytes = bincode::serialize(&p3_proof).unwrap();

    let start_p3_verify = Instant::now();
    for _ in 0..ITERATIONS {
        verify(&config, &MlKemNttAir, &p3_proof, &[]).unwrap();
    }
    let avg_p3_verify = start_p3_verify.elapsed() / ITERATIONS;

    // -----------------------------------------------------------------------------------------
    // Print Structured Benchmark Table
    // -----------------------------------------------------------------------------------------
    println!("| Component / Operation                           | Keygen / Setup | Proving Time | Verification Time | Artifact / Proof Size |");
    println!("|-------------------------------------------------|----------------|--------------|-------------------|-----------------------|");
    println!(
        "| ML-KEM-768 KeyGen (FIPS 203 Deterministic)      | {:>14?} |          N/A |               N/A | EK: 1184 B / DK: 2400 B |",
        avg_keygen_time
    );
    println!(
        "| Phase 1A: RISC Zero Guest ZK-Encapsulation      | {:>14?} | {:>12?} | {:>17?} | {:>10} B ({:.2} KB) |",
        avg_keygen_time,
        avg_enc_prove,
        avg_enc_verify,
        encaps_receipt_bytes.len(),
        encaps_receipt_bytes.len() as f64 / 1024.0
    );
    println!(
        "| Phase 1B: RISC Zero Guest ZK-Decapsulation      | {:>14?} | {:>12?} | {:>17?} | {:>10} B ({:.2} KB) |",
        avg_keygen_time,
        avg_dec_prove,
        avg_dec_verify,
        decaps_receipt_bytes.len(),
        decaps_receipt_bytes.len() as f64 / 1024.0
    );
    println!(
        "| Phase 2 : Plonky3 Custom NTT+LWE STARK (256x132)| {:>14?} | {:>12?} | {:>17?} | {:>10} B ({:.2} KB) |",
        avg_p3_trace,
        avg_p3_prove,
        avg_p3_verify,
        p3_proof_bytes.len(),
        p3_proof_bytes.len() as f64 / 1024.0
    );
    println!();
}
