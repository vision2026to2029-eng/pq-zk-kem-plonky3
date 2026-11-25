#![no_std]
extern crate alloc;

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// ML-KEM-768 Constants (FIPS 203)
pub mod params {
    /// Polynomial degree N = 256
    pub const N: usize = 256;
    /// Prime modulus q = 3329
    pub const Q: u32 = 3329;
    /// Module rank k = 3 for ML-KEM-768
    pub const K: usize = 3;
    /// Encapsulation key (Public Key) byte length for ML-KEM-768
    pub const EK_LEN: usize = 1184;
    /// Decapsulation key (Secret Key) byte length for ML-KEM-768
    pub const DK_LEN: usize = 2400;
    /// Ciphertext byte length for ML-KEM-768
    pub const CT_LEN: usize = 1088;
    /// Shared Secret byte length
    pub const SS_LEN: usize = 32;
}

/// Private & Public Inputs passed into the zkVM Guest for ZK-Encapsulation or ZK-Decapsulation
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ZkKemInput {
    /// Prove deterministic ML-KEM-768 Encapsulation without revealing randomness `m`
    ProveEncapsulation {
        /// Public Encapsulation Key (1184 bytes)
        ek_bytes: Vec<u8>,
        /// Private 32-byte randomness seed `m` (Witness)
        secret_randomness_m: [u8; 32],
    },
    /// Prove valid ML-KEM-768 Decapsulation without revealing Decapsulation Key `dk`
    ProveDecapsulation {
        /// Private Decapsulation Key (2400 bytes) (Witness)
        dk_bytes: Vec<u8>,
        /// Public Ciphertext (1088 bytes)
        ct_bytes: Vec<u8>,
    },
}

/// Public Output (Journal) committed by the zkVM Guest
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkKemJournal {
    /// Mode: 0 = Encapsulation Proof, 1 = Decapsulation Proof
    pub proof_mode: u8,
    /// SHA3-256 commitment of the Encapsulation Key (Public Key)
    pub ek_hash: [u8; 32],
    /// SHA3-256 commitment of the ML-KEM-768 Ciphertext
    pub ct_hash: [u8; 32],
    /// SHA3-256 commitment of the derived 32-byte Shared Secret (K)
    /// Allows verifying key agreement without exposing the raw shared secret in public logs
    pub shared_secret_commitment: [u8; 32],
}
