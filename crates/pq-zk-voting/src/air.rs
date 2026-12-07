//! Audited Plonky3 STARK AIR (`PqZkVotingAir`) for Post-Quantum Anonymous Voting & Quest Governance.
//!
//! ### Mathematical Statement Proven in Zero-Knowledge (BabyBear Field, Poseidon2-16, Max Degree 3)
//! Given 41 public field elements:
//!   `P = (election_id[4], max_choice, merkle_root[8], nullifier[8], ballot_commitment[8], ciphertext_hash[4], receipt_tag[8])`
//! the prover convinces any verifier — without revealing `secret_key`, voter leaf index, Merkle siblings,
//! chosen `vote`, or `ballot_nonce` — that:
//!   1. **Membership**: `leaf = Poseidon2(secret_key || 1 || 0^7)[0..8]` lies in the Depth-12 Merkle tree
//!      whose root is `merkle_root` (supporting up to 4,096 eligible voters).
//!   2. **Double-Vote Prevention (Nullifier Binding)**: Using the *exact same* `secret_key` (enforced by
//!      unbroken transition equality across all 512 rows), `nullifier = Poseidon2(secret_key || election_id || 2 || 0^3)[0..8]`.
//!   3. **Vote Validity**: `vote` is decomposed into 2 boolean bits (`vote = b0 + 2*b1`) AND slack
//!      `max_choice - vote = sb0 + 2*sb1` with boolean bits, enforcing `0 <= vote <= max_choice <= 3`.
//!   4. **Hiding Ballot Commitment**: `ballot_commitment = Poseidon2(vote, b0, b1, 3, election_id, nonce)[0..8]`.
//!   5. **ML-KEM-768 Ciphertext Non-Malleability**: `receipt_tag = Poseidon2(nullifier || ballot_commitment[0..4] || ciphertext_hash[0..4])[0..8]`.
//!
//! ### Trace Geometry
//! - Height: `512` rows (`16` blocks × `32` rows/block).
//! - Main trace width: `85` columns (`main_next_row_columns`: only `24` columns opened at `zeta * g`).
//! - Periodic columns: `28` commitment-free columns (`20` of period 32, `8` of period 512).
//! - Maximum algebraic constraint degree: **3**.

use crate::merkle::MERKLE_DEPTH;
use crate::poseidon2::{DOMAIN_BALLOT, DOMAIN_IDENTITY_LEAF, DOMAIN_NULLIFIER};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::{
    GenericPoseidon2LinearLayersBabyBear, BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL, BABYBEAR_POSEIDON2_RC_16_INTERNAL,
};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_poseidon2::GenericPoseidon2LinearLayers;
use std::borrow::Cow;

pub const BLOCK_ROWS: usize = 32;
pub const NUM_BLOCKS: usize = 16;
pub const TRACE_HEIGHT: usize = BLOCK_ROWS * NUM_BLOCKS; // 512 rows (2^9)

/// Row offset inside each 32-row block where Poseidon2-16 permutation output lands:
/// 1 initial linear layer + 4 initial ext + 13 internal + 4 final ext = 22 transitions.
pub const POSEIDON_OUTPUT_OFFSET: usize = 22;

/// Main trace column indices (85 columns total).
pub mod cols {
    pub const STATE: usize = 0; // 0..16   : Poseidon2-16 state
    pub const S3: usize = 16; // 16..32  : (state[i] + rc[i])^3
    pub const S7: usize = 32; // 32..48  : (state[i] + rc[i])^7 = s3[i]^2 * (state[i] + rc[i])
    pub const SECRET_KEY: usize = 48; // 48..56  : Voter 248-bit secret key (constant across all rows)
    pub const SIBLING: usize = 56; // 56..64  : Merkle sibling digest at current level
    pub const IS_RIGHT: usize = 64; // 64      : Boolean Merkle path direction bit
    pub const SEL_LEFT: usize = 65; // 65..73  : Routed left child for next Merkle hash
    pub const SEL_RIGHT: usize = 73; // 73..81  : Routed right child for next Merkle hash
    pub const VOTE_B0: usize = 81; // 81      : Bit 0 of vote
    pub const VOTE_B1: usize = 82; // 82      : Bit 1 of vote
    pub const SLACK_B0: usize = 83; // 83      : Bit 0 of (max_choice - vote)
    pub const SLACK_B1: usize = 84; // 84      : Bit 1 of (max_choice - vote)
    pub const TOTAL_WIDTH: usize = 85;
}

/// Periodic column indices (28 commitment-free public columns).
pub mod periodic_cols {
    // Period-32 columns (repeat identically across all 16 Poseidon2 blocks)
    pub const RC_START: usize = 0; // 0..16 : Round constants for lanes 0..16
    pub const IS_INIT_LIN: usize = 16; // 16    : 1 at block row 0
    pub const IS_EXT: usize = 17; // 17    : 1 at block rows 1..=4 and 18..=21
    pub const IS_INT: usize = 18; // 18    : 1 at block rows 5..=17
    pub const IS_HOLD: usize = 19; // 19    : 1 at block rows 22..=30

    // Period-512 sparse selector columns (exact block boundaries)
    pub const IS_MERKLE_LOAD: usize = 20; // 20    : 1 at rows 31, 63, ..., 383
    pub const IS_MERKLE_ROOT_OUT: usize = 21; // 21    : 1 at row 12*32 + 22 = 406
    pub const IS_NULLIFIER_LOAD: usize = 22; // 22    : 1 at row 13*32 = 416
    pub const IS_NULLIFIER_OUT: usize = 23; // 23    : 1 at row 13*32 + 22 = 438
    pub const IS_BALLOT_LOAD: usize = 24; // 24    : 1 at row 14*32 = 448
    pub const IS_BALLOT_OUT: usize = 25; // 25    : 1 at row 14*32 + 22 = 470
    pub const IS_BINDING_LOAD: usize = 26; // 26    : 1 at row 15*32 = 480
    pub const IS_BINDING_OUT: usize = 27; // 27    : 1 at row 15*32 + 22 = 502

    pub const TOTAL_PERIODIC: usize = 28;
}

/// Public input indices (41 BabyBear field elements bound into the STARK proof & Fiat-Shamir transcript).
pub mod pub_idx {
    pub const ELECTION_ID: usize = 0; // 0..4   (4 elems)
    pub const MAX_CHOICE: usize = 4; // 4      (1 elem, in {1, 2, 3})
    pub const MERKLE_ROOT: usize = 5; // 5..13  (8 elems)
    pub const NULLIFIER: usize = 13; // 13..21 (8 elems)
    pub const BALLOT_COMMITMENT: usize = 21; // 21..29 (8 elems)
    pub const CIPHERTEXT_HASH: usize = 29; // 29..33 (4 elems)
    pub const RECEIPT_TAG: usize = 33; // 33..41 (8 elems)
    pub const NUM_PUBLIC_VALUES: usize = 41;
}

pub const VOTING_AIR_WIDTH: usize = cols::TOTAL_WIDTH;

/// Plonky3 AIR enforcing Post-Quantum Private Voting & Quest Governance.
#[derive(Clone, Copy, Debug, Default)]
pub struct PqZkVotingAir;

/// Builds the 28 periodic columns for `PqZkVotingAir` over any `PrimeCharacteristicRing`.
pub fn build_periodic_columns<F: PrimeCharacteristicRing + Clone>() -> Vec<Vec<F>> {
    let mut columns: Vec<Vec<F>> = Vec::with_capacity(periodic_cols::TOTAL_PERIODIC);

    // 1. Round constants RC[0..16] (period 32)
    for lane in 0..16 {
        let mut col = vec![F::ZERO; BLOCK_ROWS];
        // Initial external rounds at rows 1..=4
        for r in 0..4 {
            col[1 + r] = F::from_u32(BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL[r][lane].as_canonical_u32());
        }
        // Internal rounds at rows 5..=17 (round constant only on lane 0)
        if lane == 0 {
            for r in 0..13 {
                col[5 + r] = F::from_u32(BABYBEAR_POSEIDON2_RC_16_INTERNAL[r].as_canonical_u32());
            }
        }
        // Final external rounds at rows 18..=21
        for r in 0..4 {
            col[18 + r] = F::from_u32(BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL[r][lane].as_canonical_u32());
        }
        columns.push(col);
    }

    // 2. Period-32 Poseidon2 phase flags
    let mut is_init_lin = vec![F::ZERO; BLOCK_ROWS];
    is_init_lin[0] = F::ONE;
    columns.push(is_init_lin);

    let mut is_ext = vec![F::ZERO; BLOCK_ROWS];
    for r in 1..=4 {
        is_ext[r] = F::ONE;
    }
    for r in 18..=21 {
        is_ext[r] = F::ONE;
    }
    columns.push(is_ext);

    let mut is_int = vec![F::ZERO; BLOCK_ROWS];
    for r in 5..=17 {
        is_int[r] = F::ONE;
    }
    columns.push(is_int);

    let mut is_hold = vec![F::ZERO; BLOCK_ROWS];
    for r in POSEIDON_OUTPUT_OFFSET..(BLOCK_ROWS - 1) {
        is_hold[r] = F::ONE;
    }
    columns.push(is_hold);

    // 3. Period-512 block boundary selectors
    let mut is_merkle_load = vec![F::ZERO; TRACE_HEIGHT];
    for level in 0..MERKLE_DEPTH {
        is_merkle_load[(level + 1) * BLOCK_ROWS - 1] = F::ONE;
    }
    columns.push(is_merkle_load);

    let single_row_sel = |row_idx: usize| {
        let mut col = vec![F::ZERO; TRACE_HEIGHT];
        col[row_idx] = F::ONE;
        col
    };

    columns.push(single_row_sel(12 * BLOCK_ROWS + POSEIDON_OUTPUT_OFFSET)); // 406: IS_MERKLE_ROOT_OUT
    columns.push(single_row_sel(13 * BLOCK_ROWS)); // 416: IS_NULLIFIER_LOAD
    columns.push(single_row_sel(13 * BLOCK_ROWS + POSEIDON_OUTPUT_OFFSET)); // 438: IS_NULLIFIER_OUT
    columns.push(single_row_sel(14 * BLOCK_ROWS)); // 448: IS_BALLOT_LOAD
    columns.push(single_row_sel(14 * BLOCK_ROWS + POSEIDON_OUTPUT_OFFSET)); // 470: IS_BALLOT_OUT
    columns.push(single_row_sel(15 * BLOCK_ROWS)); // 480: IS_BINDING_LOAD
    columns.push(single_row_sel(15 * BLOCK_ROWS + POSEIDON_OUTPUT_OFFSET)); // 502: IS_BINDING_OUT

    debug_assert_eq!(columns.len(), periodic_cols::TOTAL_PERIODIC);
    columns
}

impl<F: PrimeCharacteristicRing> BaseAir<F> for PqZkVotingAir {
    fn width(&self) -> usize {
        VOTING_AIR_WIDTH
    }

    fn num_periodic_columns(&self) -> usize {
        periodic_cols::TOTAL_PERIODIC
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]>
    where
        F: Clone,
    {
        Cow::Owned(build_periodic_columns::<F>())
    }

    fn num_public_values(&self) -> usize {
        pub_idx::NUM_PUBLIC_VALUES
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        // Only STATE[0..16] and SECRET_KEY[48..56] are referenced on the next row.
        (cols::STATE..cols::STATE + 16)
            .chain(cols::SECRET_KEY..cols::SECRET_KEY + 8)
            .collect()
    }
}

impl<AB: AirBuilder> Air<AB> for PqZkVotingAir {
    fn eval(&self, builder: &mut AB) {
        // ---- Extract trace window, periodic values, and public values upfront ----
        let main = builder.main();

        let state: [AB::Expr; 16] =
            core::array::from_fn(|i| main.current(cols::STATE + i).unwrap().into());
        let state_next: [AB::Expr; 16] =
            core::array::from_fn(|i| main.next(cols::STATE + i).unwrap().into());

        let s3: [AB::Expr; 16] =
            core::array::from_fn(|i| main.current(cols::S3 + i).unwrap().into());
        let s7: [AB::Expr; 16] =
            core::array::from_fn(|i| main.current(cols::S7 + i).unwrap().into());

        let secret: [AB::Expr; 8] =
            core::array::from_fn(|i| main.current(cols::SECRET_KEY + i).unwrap().into());
        let secret_next: [AB::Expr; 8] =
            core::array::from_fn(|i| main.next(cols::SECRET_KEY + i).unwrap().into());

        let sibling: [AB::Expr; 8] =
            core::array::from_fn(|i| main.current(cols::SIBLING + i).unwrap().into());
        let is_right: AB::Expr = main.current(cols::IS_RIGHT).unwrap().into();
        let sel_left: [AB::Expr; 8] =
            core::array::from_fn(|i| main.current(cols::SEL_LEFT + i).unwrap().into());
        let sel_right: [AB::Expr; 8] =
            core::array::from_fn(|i| main.current(cols::SEL_RIGHT + i).unwrap().into());

        let vote_b0: AB::Expr = main.current(cols::VOTE_B0).unwrap().into();
        let vote_b1: AB::Expr = main.current(cols::VOTE_B1).unwrap().into();
        let slack_b0: AB::Expr = main.current(cols::SLACK_B0).unwrap().into();
        let slack_b1: AB::Expr = main.current(cols::SLACK_B1).unwrap().into();

        let periodic = builder.periodic_values();
        let rc: [AB::Expr; 16] =
            core::array::from_fn(|i| periodic[periodic_cols::RC_START + i].into());
        let is_init_lin: AB::Expr = periodic[periodic_cols::IS_INIT_LIN].into();
        let is_ext: AB::Expr = periodic[periodic_cols::IS_EXT].into();
        let is_int: AB::Expr = periodic[periodic_cols::IS_INT].into();
        let is_hold: AB::Expr = periodic[periodic_cols::IS_HOLD].into();
        let is_merkle_load: AB::Expr = periodic[periodic_cols::IS_MERKLE_LOAD].into();
        let is_merkle_root_out: AB::Expr = periodic[periodic_cols::IS_MERKLE_ROOT_OUT].into();
        let is_nullifier_load: AB::Expr = periodic[periodic_cols::IS_NULLIFIER_LOAD].into();
        let is_nullifier_out: AB::Expr = periodic[periodic_cols::IS_NULLIFIER_OUT].into();
        let is_ballot_load: AB::Expr = periodic[periodic_cols::IS_BALLOT_LOAD].into();
        let is_ballot_out: AB::Expr = periodic[periodic_cols::IS_BALLOT_OUT].into();
        let is_binding_load: AB::Expr = periodic[periodic_cols::IS_BINDING_LOAD].into();
        let is_binding_out: AB::Expr = periodic[periodic_cols::IS_BINDING_OUT].into();

        let pvs = builder.public_values();
        let pub_election_id: [AB::Expr; 4] =
            core::array::from_fn(|i| pvs[pub_idx::ELECTION_ID + i].into());
        let pub_max_choice: AB::Expr = pvs[pub_idx::MAX_CHOICE].into();
        let pub_merkle_root: [AB::Expr; 8] =
            core::array::from_fn(|i| pvs[pub_idx::MERKLE_ROOT + i].into());
        let pub_nullifier: [AB::Expr; 8] =
            core::array::from_fn(|i| pvs[pub_idx::NULLIFIER + i].into());
        let pub_ballot_commit: [AB::Expr; 8] =
            core::array::from_fn(|i| pvs[pub_idx::BALLOT_COMMITMENT + i].into());
        let pub_ct_hash: [AB::Expr; 4] =
            core::array::from_fn(|i| pvs[pub_idx::CIPHERTEXT_HASH + i].into());
        let pub_receipt_tag: [AB::Expr; 8] =
            core::array::from_fn(|i| pvs[pub_idx::RECEIPT_TAG + i].into());

        // =========================================================================
        // 1. Poseidon2 S-box Degree-3 Decomposition on EVERY Row: s7[i] = (state[i] + rc[i])^7
        // =========================================================================
        for i in 0..16 {
            let x = state[i].clone() + rc[i].clone();
            let x2 = x.clone() * x.clone();
            let x3 = x2 * x.clone();
            builder.assert_eq(s3[i].clone(), x3);

            let s3_sq = s3[i].clone() * s3[i].clone();
            builder.assert_eq(s7[i].clone(), s3_sq * x);
        }

        // =========================================================================
        // 2. Booleanity & Merkle Child Multiplexer on EVERY Row (Max Degree 2)
        // =========================================================================
        builder.assert_bool(is_right.clone());
        builder.assert_bool(vote_b0.clone());
        builder.assert_bool(vote_b1.clone());
        builder.assert_bool(slack_b0.clone());
        builder.assert_bool(slack_b1.clone());

        for i in 0..8 {
            // If is_right == 0: sel_left = state, sel_right = sibling
            // If is_right == 1: sel_left = sibling, sel_right = state
            let expected_left =
                state[i].clone() + is_right.clone() * (sibling[i].clone() - state[i].clone());
            let expected_right =
                sibling[i].clone() + is_right.clone() * (state[i].clone() - sibling[i].clone());
            builder.assert_eq(sel_left[i].clone(), expected_left);
            builder.assert_eq(sel_right[i].clone(), expected_right);
        }

        // =========================================================================
        // 3. Transition Constraints Across Consecutive Rows (Max Degree 3)
        // =========================================================================
        let mut init_lin_out = state.clone();
        GenericPoseidon2LinearLayersBabyBear::external_linear_layer(&mut init_lin_out);

        let mut ext_out = s7.clone();
        GenericPoseidon2LinearLayersBabyBear::external_linear_layer(&mut ext_out);

        let mut int_out: [AB::Expr; 16] = core::array::from_fn(|i| {
            if i == 0 {
                s7[0].clone()
            } else {
                state[i].clone()
            }
        });
        GenericPoseidon2LinearLayersBabyBear::internal_linear_layer(&mut int_out);

        {
            let mut trans = builder.when_transition();

            // 3A. Secret key immutability: locks Block 0 (Identity Leaf) to Block 13 (Nullifier)
            for i in 0..8 {
                trans.assert_eq(secret_next[i].clone(), secret[i].clone());
            }

            // 3B. Poseidon2-16 Initial External Linear Layer (row r = 0 of every block)
            for i in 0..16 {
                trans.assert_zero(
                    is_init_lin.clone() * (state_next[i].clone() - init_lin_out[i].clone()),
                );
            }

            // 3C. Poseidon2-16 Full External Rounds (rows r = 1..=4 and 18..=21 of every block)
            for i in 0..16 {
                trans.assert_zero(is_ext.clone() * (state_next[i].clone() - ext_out[i].clone()));
            }

            // 3D. Poseidon2-16 Partial Internal Rounds (rows r = 5..=17 of every block)
            for i in 0..16 {
                trans.assert_zero(is_int.clone() * (state_next[i].clone() - int_out[i].clone()));
            }

            // 3E. Digest Hold Rows (rows r = 22..=30 carry output digest [0..8] to block end)
            for i in 0..8 {
                trans.assert_zero(is_hold.clone() * (state_next[i].clone() - state[i].clone()));
            }

            // 3F. Merkle Tree Routing (rows 31, 63, ..., 383 load next Merkle level input)
            for i in 0..8 {
                trans.assert_zero(
                    is_merkle_load.clone() * (state_next[i].clone() - sel_left[i].clone()),
                );
                trans.assert_zero(
                    is_merkle_load.clone() * (state_next[8 + i].clone() - sel_right[i].clone()),
                );
            }
        }

        // =========================================================================
        // 4. Block 0 Boundary (Row 0): Voter Identity Leaf Derivation Input
        // =========================================================================
        {
            let mut first = builder.when_first_row();
            for i in 0..8 {
                first.assert_eq(state[i].clone(), secret[i].clone());
            }
            first.assert_eq(state[8].clone(), AB::Expr::from_u32(DOMAIN_IDENTITY_LEAF));
            for i in 9..16 {
                first.assert_zero(state[i].clone());
            }
        }

        // =========================================================================
        // 5. Block 12 Output (Row 406): Computed Merkle Root == Public MERKLE_ROOT
        // =========================================================================
        for i in 0..8 {
            builder.assert_zero(
                is_merkle_root_out.clone() * (state[i].clone() - pub_merkle_root[i].clone()),
            );
        }

        // =========================================================================
        // 6. Block 13 (Rows 416..438): Nullifier Derivation Bound to Same Secret Key
        // =========================================================================
        for i in 0..8 {
            builder.assert_zero(
                is_nullifier_load.clone() * (state[i].clone() - secret[i].clone()),
            );
        }
        for i in 0..4 {
            builder.assert_zero(
                is_nullifier_load.clone() * (state[8 + i].clone() - pub_election_id[i].clone()),
            );
        }
        builder.assert_zero(
            is_nullifier_load.clone()
                * (state[12].clone() - AB::Expr::from_u32(DOMAIN_NULLIFIER)),
        );
        for i in 13..16 {
            builder.assert_zero(is_nullifier_load.clone() * state[i].clone());
        }
        for i in 0..8 {
            builder.assert_zero(
                is_nullifier_out.clone() * (state[i].clone() - pub_nullifier[i].clone()),
            );
        }

        // =========================================================================
        // 7. Block 14 (Rows 448..470): Vote Range Proof (0 <= vote <= max_choice <= 3)
        //    & Hiding Ballot Commitment
        // =========================================================================
        let two = AB::Expr::from_u32(2);
        let vote_reconstructed = vote_b0.clone() + two.clone() * vote_b1.clone();
        let slack_reconstructed = slack_b0 + two * slack_b1;

        builder.assert_zero(is_ballot_load.clone() * (state[0].clone() - vote_reconstructed));
        builder.assert_zero(is_ballot_load.clone() * (state[1].clone() - vote_b0));
        builder.assert_zero(is_ballot_load.clone() * (state[2].clone() - vote_b1));
        builder.assert_zero(
            is_ballot_load.clone() * ((pub_max_choice - state[0].clone()) - slack_reconstructed),
        );
        builder.assert_zero(
            is_ballot_load.clone() * (state[3].clone() - AB::Expr::from_u32(DOMAIN_BALLOT)),
        );
        for i in 0..4 {
            builder.assert_zero(
                is_ballot_load.clone() * (state[4 + i].clone() - pub_election_id[i].clone()),
            );
        }
        // Lanes 8..16 on row 448 carry the voter's private 248-bit ballot blinding nonce.
        for i in 0..8 {
            builder.assert_zero(
                is_ballot_out.clone() * (state[i].clone() - pub_ballot_commit[i].clone()),
            );
        }

        // =========================================================================
        // 8. Block 15 (Rows 480..502): ML-KEM-768 Ciphertext Non-Malleability Binding
        // =========================================================================
        for i in 0..8 {
            builder.assert_zero(
                is_binding_load.clone() * (state[i].clone() - pub_nullifier[i].clone()),
            );
        }
        for i in 0..4 {
            builder.assert_zero(
                is_binding_load.clone() * (state[8 + i].clone() - pub_ballot_commit[i].clone()),
            );
            builder.assert_zero(
                is_binding_load.clone() * (state[12 + i].clone() - pub_ct_hash[i].clone()),
            );
        }
        for i in 0..8 {
            builder.assert_zero(
                is_binding_out.clone() * (state[i].clone() - pub_receipt_tag[i].clone()),
            );
        }
    }
}
