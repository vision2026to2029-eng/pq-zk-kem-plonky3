//! Depth-12 Poseidon2-16 Voter Registry Merkle Tree (supports up to 4,096 eligible voters per Quest/Election).

use crate::poseidon2::{hash_merkle_pair, Digest8};
use p3_baby_bear::BabyBear;
use p3_field::PrimeCharacteristicRing;

/// Fixed Merkle tree depth enforced by `PqZkVotingAir` (2^12 = 4,096 voters per election).
pub const MERKLE_DEPTH: usize = 12;

/// Maximum number of voters supported in a single election tree.
pub const MAX_VOTERS: usize = 1 << MERKLE_DEPTH;

/// Merkle inclusion path for a single voter leaf.
#[derive(Clone, Debug)]
pub struct MerkleProof {
    pub leaf: Digest8,
    pub leaf_index: usize,
    pub siblings: [Digest8; MERKLE_DEPTH],
    /// `is_right[level] == true` means the current hash sits on the RIGHT and `siblings[level]` sits on the LEFT.
    pub is_right: [bool; MERKLE_DEPTH],
    pub root: Digest8,
}

impl MerkleProof {
    /// Off-circuit verification helper for sanity checking Merkle proofs.
    pub fn verify_off_circuit(&self) -> bool {
        let mut cur = self.leaf;
        for level in 0..MERKLE_DEPTH {
            cur = if self.is_right[level] {
                hash_merkle_pair(&self.siblings[level], &cur)
            } else {
                hash_merkle_pair(&cur, &self.siblings[level])
            };
        }
        cur == self.root
    }
}

/// Sparse-padded Depth-12 Poseidon2-16 Merkle Tree for eligible voter identity commitments.
#[derive(Clone, Debug)]
pub struct VoterMerkleTree {
    /// Precomputed empty subtree hashes `zeros[level]` (level 0 = empty leaf).
    zeros: [Digest8; MERKLE_DEPTH + 1],
    /// Registered voter leaves.
    leaves: Vec<Digest8>,
    /// Layers[0] = padded/active leaves, Layers[MERKLE_DEPTH] = [root].
    layers: Vec<Vec<Digest8>>,
}

impl VoterMerkleTree {
    /// Builds a Depth-12 Poseidon2-16 Merkle tree from registered voter identity commitments.
    pub fn build(leaves: Vec<Digest8>) -> Result<Self, String> {
        if leaves.is_empty() {
            return Err("Voter registry cannot be empty".to_string());
        }
        if leaves.len() > MAX_VOTERS {
            return Err(format!(
                "Too many voters: {} exceeds MAX_VOTERS ({})",
                leaves.len(),
                MAX_VOTERS
            ));
        }

        // Compute canonical zero hashes for unused leaf slots
        let mut zeros = [[BabyBear::ZERO; 8]; MERKLE_DEPTH + 1];
        for level in 1..=MERKLE_DEPTH {
            zeros[level] = hash_merkle_pair(&zeros[level - 1], &zeros[level - 1]);
        }

        // Build tree bottom-up while storing only active prefixes (empty right subtrees use `zeros[level]`)
        let mut layers: Vec<Vec<Digest8>> = Vec::with_capacity(MERKLE_DEPTH + 1);
        layers.push(leaves.clone());

        for level in 0..MERKLE_DEPTH {
            let prev = &layers[level];
            let next_len = prev.len().div_ceil(2);
            let mut next = Vec::with_capacity(next_len);
            for i in 0..next_len {
                let left = prev[2 * i];
                let right = if 2 * i + 1 < prev.len() {
                    prev[2 * i + 1]
                } else {
                    zeros[level]
                };
                next.push(hash_merkle_pair(&left, &right));
            }
            layers.push(next);
        }

        Ok(Self {
            zeros,
            leaves,
            layers,
        })
    }

    /// Returns the 248-bit Poseidon2-16 Merkle root of the voter registry.
    pub fn root(&self) -> Digest8 {
        self.layers[MERKLE_DEPTH][0]
    }

    /// Returns the number of registered voters.
    pub fn num_voters(&self) -> usize {
        self.leaves.len()
    }

    /// Generates a Depth-12 Merkle inclusion proof for the voter at `leaf_index`.
    pub fn prove(&self, leaf_index: usize) -> Result<MerkleProof, String> {
        if leaf_index >= self.leaves.len() {
            return Err(format!(
                "Voter index {} out of range (registered: {})",
                leaf_index,
                self.leaves.len()
            ));
        }

        let mut siblings = [[BabyBear::ZERO; 8]; MERKLE_DEPTH];
        let mut is_right = [false; MERKLE_DEPTH];
        let mut idx = leaf_index;

        for level in 0..MERKLE_DEPTH {
            let sibling_idx = idx ^ 1;
            is_right[level] = (idx & 1) == 1;
            siblings[level] = if sibling_idx < self.layers[level].len() {
                self.layers[level][sibling_idx]
            } else {
                self.zeros[level]
            };
            idx >>= 1;
        }

        Ok(MerkleProof {
            leaf: self.leaves[leaf_index],
            leaf_index,
            siblings,
            is_right,
            root: self.root(),
        })
    }
}
