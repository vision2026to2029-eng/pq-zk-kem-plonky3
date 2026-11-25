//! RISC Zero zkVM Guest Entrypoint (`crates/methods/guest/src/main.rs`)
//! This file is compiled to `riscv32im-risc0-zkvm-elf` when `risc0-build` runs.
#![no_main]
#![no_std]

use pq_zk_common::ZkKemInput;
use pq_zk_guest_core::execute_zk_ml_kem;
use risc0_zkvm::guest::env;

risc0_zkvm::guest::entry!(main);

fn main() {
    // 1. Read private witness & public inputs from the Host via zkVM environment
    let input: ZkKemInput = env::read();

    // 2. Execute FIPS 203 ML-KEM-768 inside the RISC-V guest circuit
    let journal = execute_zk_ml_kem(&input).expect("zkVM ML-KEM-768 execution failed");

    // 3. Commit public outputs (hashes & shared secret commitment) to the STARK Receipt Journal
    env::commit(&journal);
}
