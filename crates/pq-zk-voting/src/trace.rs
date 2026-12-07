//! Execution trace generator for `PqZkVotingAir` (512 rows × 85 BabyBear columns).

use crate::air::{
    cols, pub_idx, BLOCK_ROWS, NUM_BLOCKS, POSEIDON_OUTPUT_OFFSET, TRACE_HEIGHT, VOTING_AIR_WIDTH,
};
use crate::merkle::{MerkleProof, MERKLE_DEPTH};
use crate::poseidon2::{
    hash_ballot_commitment, hash_nullifier, hash_receipt_tag, CiphertextHash4, Digest8, ElectionId,
    DOMAIN_BALLOT, DOMAIN_IDENTITY_LEAF, DOMAIN_NULLIFIER,
};
use p3_baby_bear::{
    BabyBear, GenericPoseidon2LinearLayersBabyBear, BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL, BABYBEAR_POSEIDON2_RC_16_INTERNAL,
};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2::GenericPoseidon2LinearLayers;

/// Private + public witness bundle required to generate a Zero-Knowledge Vote STARK proof.
#[derive(Clone, Debug)]
pub struct VoteWitness {
    pub election_id: ElectionId,
    pub max_choice: u32,
    pub secret_key: Digest8,
    pub merkle_proof: MerkleProof,
    pub vote: u32,
    pub ballot_nonce: Digest8,
    pub ciphertext_hash: CiphertextHash4,
}

/// Public inputs exposed alongside the STARK proof (41 BabyBear field elements).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VotePublicInputs {
    pub election_id: ElectionId,
    pub max_choice: u32,
    pub merkle_root: Digest8,
    pub nullifier: Digest8,
    pub ballot_commitment: Digest8,
    pub ciphertext_hash: CiphertextHash4,
    pub receipt_tag: Digest8,
}

impl VotePublicInputs {
    /// Packs the public inputs into the canonical 41-element BabyBear slice expected by `PqZkVotingAir`.
    pub fn to_field_vec(&self) -> Vec<BabyBear> {
        let mut pvs = Vec::with_capacity(pub_idx::NUM_PUBLIC_VALUES);
        pvs.extend_from_slice(&self.election_id);
        pvs.push(BabyBear::from_u32(self.max_choice));
        pvs.extend_from_slice(&self.merkle_root);
        pvs.extend_from_slice(&self.nullifier);
        pvs.extend_from_slice(&self.ballot_commitment);
        pvs.extend_from_slice(&self.ciphertext_hash);
        pvs.extend_from_slice(&self.receipt_tag);
        debug_assert_eq!(pvs.len(), pub_idx::NUM_PUBLIC_VALUES);
        pvs
    }
}

/// Returns the round constants vector for local row `r in 0..32` inside any Poseidon2-16 block.
fn round_constants_for_local_row(r: usize) -> [BabyBear; 16] {
    let mut rc = [BabyBear::ZERO; 16];
    if (1..=4).contains(&r) {
        rc = BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL[r - 1];
    } else if (5..=17).contains(&r) {
        rc[0] = BABYBEAR_POSEIDON2_RC_16_INTERNAL[r - 5];
    } else if (18..=21).contains(&r) {
        rc = BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL[r - 18];
    }
    rc
}

/// Populates one full 32-row Poseidon2-16 permutation block starting from `input_state`
/// and returns the 8-element output digest (from local row 22).
fn fill_poseidon2_block(
    values: &mut [BabyBear],
    block_idx: usize,
    input_state: [BabyBear; 16],
) -> Digest8 {
    let base_row = block_idx * BLOCK_ROWS;
    let mut state = input_state;

    for r in 0..BLOCK_ROWS {
        let row_start = (base_row + r) * VOTING_AIR_WIDTH;
        let row = &mut values[row_start..row_start + VOTING_AIR_WIDTH];

        // Write current state
        row[cols::STATE..cols::STATE + 16].copy_from_slice(&state);

        // Compute & write S-box auxiliary columns s3 = (state + rc)^3, s7 = (state + rc)^7
        let rc = round_constants_for_local_row(r);
        let mut s7_vals = [BabyBear::ZERO; 16];
        for i in 0..16 {
            let x = state[i] + rc[i];
            let x2 = x * x;
            let x3 = x2 * x;
            let x7 = x3 * x3 * x;
            row[cols::S3 + i] = x3;
            row[cols::S7 + i] = x7;
            s7_vals[i] = x7;
        }

        // Advance `state` according to the Poseidon2-16 schedule for next row (r + 1)
        if r == 0 {
            GenericPoseidon2LinearLayersBabyBear::external_linear_layer(&mut state);
        } else if (1..=4).contains(&r) || (18..=21).contains(&r) {
            state = s7_vals;
            GenericPoseidon2LinearLayersBabyBear::external_linear_layer(&mut state);
        } else if (5..=17).contains(&r) {
            state[0] = s7_vals[0];
            GenericPoseidon2LinearLayersBabyBear::internal_linear_layer(&mut state);
        }
        // For r in 22..31: `state` stays unchanged (carrying digest [0..8] to row 31)
    }

    let out_row = (base_row + POSEIDON_OUTPUT_OFFSET) * VOTING_AIR_WIDTH;
    let mut digest = [BabyBear::ZERO; 8];
    digest.copy_from_slice(&values[out_row + cols::STATE..out_row + cols::STATE + 8]);
    digest
}

/// Builds the 512 × 85 `RowMajorMatrix<BabyBear>` execution trace and corresponding `VotePublicInputs`.
pub fn generate_voting_trace(
    witness: &VoteWitness,
) -> Result<(RowMajorMatrix<BabyBear>, VotePublicInputs), String> {
    if witness.max_choice == 0 || witness.max_choice > 3 {
        return Err(format!(
            "Unsupported max_choice {}: must be in {{1, 2, 3}}",
            witness.max_choice
        ));
    }

    let mut values = vec![BabyBear::ZERO; TRACE_HEIGHT * VOTING_AIR_WIDTH];

    // Write constant secret key across ALL 512 rows
    for row_idx in 0..TRACE_HEIGHT {
        let row_start = row_idx * VOTING_AIR_WIDTH;
        values[row_start + cols::SECRET_KEY..row_start + cols::SECRET_KEY + 8]
            .copy_from_slice(&witness.secret_key);
    }

    // ---- Block 0: Identity Leaf = Poseidon2(secret_key || DOMAIN_IDENTITY_LEAF || 0^7) ----
    let mut leaf_in = [BabyBear::ZERO; 16];
    leaf_in[..8].copy_from_slice(&witness.secret_key);
    leaf_in[8] = BabyBear::from_u32(DOMAIN_IDENTITY_LEAF);
    let mut current_hash = fill_poseidon2_block(&mut values, 0, leaf_in);

    // ---- Blocks 1..=12: Depth-12 Merkle Tree Inclusion Proof ----
    for level in 0..MERKLE_DEPTH {
        let sib = witness.merkle_proof.siblings[level];
        let is_right_bool = witness.merkle_proof.is_right[level];
        let is_right_f = if is_right_bool {
            BabyBear::ONE
        } else {
            BabyBear::ZERO
        };

        // Write sibling & direction bit on transition row `32 * (level + 1) - 1`
        let trans_row = (level + 1) * BLOCK_ROWS - 1;
        let row_start = trans_row * VOTING_AIR_WIDTH;
        values[row_start + cols::SIBLING..row_start + cols::SIBLING + 8].copy_from_slice(&sib);
        values[row_start + cols::IS_RIGHT] = is_right_f;

        let (left, right) = if is_right_bool {
            (sib, current_hash)
        } else {
            (current_hash, sib)
        };

        let mut pair_in = [BabyBear::ZERO; 16];
        pair_in[..8].copy_from_slice(&left);
        pair_in[8..16].copy_from_slice(&right);

        current_hash = fill_poseidon2_block(&mut values, level + 1, pair_in);
    }

    // ---- Block 13: Nullifier = Poseidon2(secret_key || election_id || DOMAIN_NULLIFIER || 0^3) ----
    let mut nul_in = [BabyBear::ZERO; 16];
    nul_in[..8].copy_from_slice(&witness.secret_key);
    nul_in[8..12].copy_from_slice(&witness.election_id);
    nul_in[12] = BabyBear::from_u32(DOMAIN_NULLIFIER);
    let nullifier = fill_poseidon2_block(&mut values, 13, nul_in);
    debug_assert_eq!(nullifier, hash_nullifier(&witness.secret_key, &witness.election_id));

    // ---- Block 14: Vote Validity & Ballot Commitment ----
    let vote_b0 = witness.vote & 1;
    let vote_b1 = (witness.vote >> 1) & 1;
    let slack = witness.max_choice.saturating_sub(witness.vote);
    let slack_b0 = slack & 1;
    let slack_b1 = (slack >> 1) & 1;

    let ballot_row_start = 14 * BLOCK_ROWS * VOTING_AIR_WIDTH;
    values[ballot_row_start + cols::VOTE_B0] = BabyBear::from_u32(vote_b0);
    values[ballot_row_start + cols::VOTE_B1] = BabyBear::from_u32(vote_b1);
    values[ballot_row_start + cols::SLACK_B0] = BabyBear::from_u32(slack_b0);
    values[ballot_row_start + cols::SLACK_B1] = BabyBear::from_u32(slack_b1);

    let mut ballot_in = [BabyBear::ZERO; 16];
    ballot_in[0] = BabyBear::from_u32(witness.vote);
    ballot_in[1] = BabyBear::from_u32(vote_b0);
    ballot_in[2] = BabyBear::from_u32(vote_b1);
    ballot_in[3] = BabyBear::from_u32(DOMAIN_BALLOT);
    ballot_in[4..8].copy_from_slice(&witness.election_id);
    ballot_in[8..16].copy_from_slice(&witness.ballot_nonce);
    let ballot_commitment = fill_poseidon2_block(&mut values, 14, ballot_in);
    debug_assert_eq!(
        ballot_commitment,
        hash_ballot_commitment(witness.vote, &witness.election_id, &witness.ballot_nonce)
    );

    // ---- Block 15: ML-KEM Ciphertext Transcript Binding ----
    let mut bind_in = [BabyBear::ZERO; 16];
    bind_in[..8].copy_from_slice(&nullifier);
    bind_in[8..12].copy_from_slice(&ballot_commitment[..4]);
    bind_in[12..16].copy_from_slice(&witness.ciphertext_hash);
    let receipt_tag = fill_poseidon2_block(&mut values, 15, bind_in);
    debug_assert_eq!(
        receipt_tag,
        hash_receipt_tag(&nullifier, &ballot_commitment, &witness.ciphertext_hash)
    );

    // ---- Populate SEL_LEFT and SEL_RIGHT on EVERY row (satisfies unfiltered mux constraints) ----
    for row_idx in 0..TRACE_HEIGHT {
        let base = row_idx * VOTING_AIR_WIDTH;
        let is_r = values[base + cols::IS_RIGHT];
        for i in 0..8 {
            let st = values[base + cols::STATE + i];
            let sb = values[base + cols::SIBLING + i];
            values[base + cols::SEL_LEFT + i] = st + is_r * (sb - st);
            values[base + cols::SEL_RIGHT + i] = sb + is_r * (st - sb);
        }
    }

    debug_assert_eq!(NUM_BLOCKS, 16);

    let public_inputs = VotePublicInputs {
        election_id: witness.election_id,
        max_choice: witness.max_choice,
        // Always bind the caller's target Merkle root (so forged paths fail STARK constraints!)
        merkle_root: witness.merkle_proof.root,
        nullifier,
        ballot_commitment,
        ciphertext_hash: witness.ciphertext_hash,
        receipt_tag,
    };

    Ok((RowMajorMatrix::new(values, VOTING_AIR_WIDTH), public_inputs))
}
