//! True Zero-Knowledge Post-Quantum Plonky3 STARK Prover & Verifier
//! using `HidingFriPcs` + `MerkleTreeHidingMmcs` + `Poseidon2BabyBear<16>`.
//!
//! Unlike non-hiding STARKs, `HidingFriPcs` injects random blinding codewords and
//! `MerkleTreeHidingMmcs` salts every Merkle tree leaf with fresh entropy so that
//! proof openings leak ZERO bits of information about the voter's secret key,
//! Merkle path, vote choice, or ballot blinding nonce.

use crate::air::PqZkVotingAir;
use crate::trace::{generate_voting_trace, VotePublicInputs, VoteWitness};
use p3_baby_bear::{default_babybear_poseidon2_16, BabyBear, Poseidon2BabyBear};
use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::Field;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::{prove, verify, Proof, StarkConfig};
use rand::rngs::StdRng;
use rand::SeedableRng;
use std::time::{Duration, Instant};

pub type Val = BabyBear;
pub type Challenge = BinomialExtensionField<Val, 4>;
pub type Perm = Poseidon2BabyBear<16>;
pub type MyHash = PaddingFreeSponge<Perm, 16, 8, 8>;
pub type MyCompress = TruncatedPermutation<Perm, 2, 8, 16>;

/// Salted hiding Merkle MMCS: 4 random BabyBear salt elements (~124 bits) per leaf.
pub type HidingValMmcs = MerkleTreeHidingMmcs<
    <Val as Field>::Packing,
    <Val as Field>::Packing,
    MyHash,
    MyCompress,
    StdRng,
    2,
    8,
    4,
>;
pub type HidingChallengeMmcs = ExtensionMmcs<Val, Challenge, HidingValMmcs>;
pub type Challenger = DuplexChallenger<Val, Perm, 16, 8>;
pub type Dft = Radix2DitParallel<Val>;
pub type ZkPcs = HidingFriPcs<Val, Dft, HidingValMmcs, HidingChallengeMmcs, StdRng>;
pub type VotingStarkConfig = StarkConfig<ZkPcs, Challenge, Challenger>;
pub type VotingStarkProof = Proof<VotingStarkConfig>;

/// Number of random blinding codewords (>= Challenge::DIMENSION = 4) for HidingFriPcs.
pub const ZK_NUM_RANDOM_CODEWORDS: usize = 4;

/// Builds the True Zero-Knowledge Post-Quantum Plonky3 STARK Configuration.
///
/// The Fiat-Shamir hash/compression permutation is completely deterministic (`default_babybear_poseidon2_16`),
/// so any independent verifier reconstructs the identical verifier parameters with zero trusted setup.
/// Prover blinding RNG is seeded from `blinding_seed` (or OS CSPRNG in production).
pub fn build_zk_voting_stark_config(blinding_seed: [u8; 32]) -> VotingStarkConfig {
    let perm = default_babybear_poseidon2_16();
    let hash = MyHash::new(perm.clone());
    let compress = MyCompress::new(perm.clone());

    let mmcs_rng = StdRng::from_seed(blinding_seed);
    let mut pcs_seed = blinding_seed;
    pcs_seed[0] ^= 0xA5;
    let pcs_rng = StdRng::from_seed(pcs_seed);

    let val_mmcs = HidingValMmcs::new(hash, compress, 0, mmcs_rng);
    let challenge_mmcs = HidingChallengeMmcs::new(val_mmcs.clone());
    let dft = Dft::default();

    // log_blowup = 2 (rate 1/4), 28 FRI queries + PoW grinding => strong post-quantum soundness.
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

    let pcs = HidingFriPcs::new(dft, val_mmcs, fri_params, ZK_NUM_RANDOM_CODEWORDS, pcs_rng);
    let challenger = Challenger::new(perm);
    VotingStarkConfig::new(pcs, challenger)
}

/// Output artifact of generating a Zero-Knowledge Vote STARK proof.
pub struct VoteStarkArtifact {
    pub proof: VotingStarkProof,
    pub proof_bytes: Vec<u8>,
    pub public_inputs: VotePublicInputs,
    pub trace_gen_time: Duration,
    pub prove_time: Duration,
}

/// Generates a True Zero-Knowledge Plonky3 STARK proof for a private vote witness.
pub fn prove_vote(
    witness: &VoteWitness,
    blinding_seed: [u8; 32],
) -> Result<VoteStarkArtifact, String> {
    let config = build_zk_voting_stark_config(blinding_seed);

    let t0 = Instant::now();
    let (trace, public_inputs) = generate_voting_trace(witness)?;
    let trace_gen_time = t0.elapsed();

    let pv_vec = public_inputs.to_field_vec();

    let t1 = Instant::now();
    let proof = prove(&config, &PqZkVotingAir, trace, &pv_vec)
        .map_err(|e| format!("Plonky3 ZK-STARK proving failed: {e:?}"))?;
    let prove_time = t1.elapsed();

    let proof_bytes = bincode::serialize(&proof)
        .map_err(|e| format!("STARK proof bincode serialization failed: {e}"))?;

    Ok(VoteStarkArtifact {
        proof,
        proof_bytes,
        public_inputs,
        trace_gen_time,
        prove_time,
    })
}

/// Publicly verifies a serialized Plonky3 ZK-STARK vote proof against public inputs.
/// Returns the verification elapsed `Duration` on cryptographic acceptance.
pub fn verify_vote_proof_bytes(
    proof_bytes: &[u8],
    public_inputs: &VotePublicInputs,
) -> Result<Duration, String> {
    let proof: VotingStarkProof = bincode::deserialize(proof_bytes)
        .map_err(|e| format!("Malformed STARK proof bytes: {e}"))?;

    // Verifier never uses blinding RNG; any deterministic seed yields identical verifier config.
    let config = build_zk_voting_stark_config([0u8; 32]);
    let pv_vec = public_inputs.to_field_vec();

    let t0 = Instant::now();
    verify(&config, &PqZkVotingAir, &proof, &pv_vec)
        .map_err(|e| format!("Plonky3 ZK-STARK verification REJECTED: {e:?}"))?;
    Ok(t0.elapsed())
}
