#![no_std]
extern crate alloc;

use kem::Decapsulate;
use ml_kem::{
    kem::{DecapsulationKey, EncapsulationKey},
    B32, EncapsulateDeterministic, EncodedSizeUser, MlKem768, MlKem768Params,
};
use pq_zk_common::{params, ZkKemInput, ZkKemJournal};
use sha3::{Digest, Sha3_256};

/// Pure `no_std` state transition function that runs inside the RISC Zero zkVM Guest.
/// Takes private witnesses and public inputs, executes FIPS 203 ML-KEM-768,
/// and produces the verifiable public `ZkKemJournal`.
pub fn execute_zk_ml_kem(input: &ZkKemInput) -> Result<ZkKemJournal, &'static str> {
    match input {
        ZkKemInput::ProveEncapsulation {
            ek_bytes,
            secret_randomness_m,
        } => {
            if ek_bytes.len() != params::EK_LEN {
                return Err("Invalid ML-KEM-768 EncapsulationKey length");
            }

            let ek_array = ml_kem::Encoded::<EncapsulationKey<MlKem768Params>>::try_from(
                ek_bytes.as_slice(),
            )
            .map_err(|_| "Failed to convert ek_bytes to Encoded array")?;

            let ek = EncapsulationKey::<MlKem768Params>::from_bytes(&ek_array);
            let m = B32::from(*secret_randomness_m);

            // Deterministic encapsulation inside zkVM circuit
            let (ciphertext, shared_secret) = ek
                .encapsulate_deterministic(&m)
                .map_err(|_| "ML-KEM-768 deterministic encapsulation failed")?;

            let ek_hash: [u8; 32] = Sha3_256::digest(ek_bytes).into();
            let ct_hash: [u8; 32] = Sha3_256::digest(ciphertext.as_slice()).into();
            let shared_secret_commitment: [u8; 32] =
                Sha3_256::digest(shared_secret.as_slice()).into();

            Ok(ZkKemJournal {
                proof_mode: 0,
                ek_hash,
                ct_hash,
                shared_secret_commitment,
            })
        }
        ZkKemInput::ProveDecapsulation { dk_bytes, ct_bytes } => {
            if dk_bytes.len() != params::DK_LEN {
                return Err("Invalid ML-KEM-768 DecapsulationKey length");
            }
            if ct_bytes.len() != params::CT_LEN {
                return Err("Invalid ML-KEM-768 Ciphertext length");
            }

            let dk_array = ml_kem::Encoded::<DecapsulationKey<MlKem768Params>>::try_from(
                dk_bytes.as_slice(),
            )
            .map_err(|_| "Failed to convert dk_bytes to Encoded array")?;

            let dk = DecapsulationKey::<MlKem768Params>::from_bytes(&dk_array);

            // In FIPS 203, DecapsulationKey bytes [1152..2336] contain the embedded EncapsulationKey (1184 bytes)
            let embedded_ek_bytes = &dk_bytes[1152..1152 + params::EK_LEN];

            let ct = ml_kem::Ciphertext::<MlKem768>::try_from(ct_bytes.as_slice())
                .map_err(|_| "Failed to parse ML-KEM-768 Ciphertext")?;

            // Decapsulate inside zkVM circuit (includes implicit FO transform re-encryption check)
            let shared_secret = dk
                .decapsulate(&ct)
                .map_err(|_| "ML-KEM-768 decapsulation failed")?;

            let ek_hash: [u8; 32] = Sha3_256::digest(embedded_ek_bytes).into();
            let ct_hash: [u8; 32] = Sha3_256::digest(ct_bytes).into();
            let shared_secret_commitment: [u8; 32] =
                Sha3_256::digest(shared_secret.as_slice()).into();

            Ok(ZkKemJournal {
                proof_mode: 1,
                ek_hash,
                ct_hash,
                shared_secret_commitment,
            })
        }
    }
}
