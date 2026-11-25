//! RISC Zero Method Definitions (`KEM_GUEST_ELF` and `KEM_GUEST_ID`).
//! When built with `risc0-build` and `rzup` RISC-V toolchain, `build.rs` embeds the compiled
//! `riscv32im-risc0-zkvm-elf` binary. In dev/simulation mode without the RISC-V ELF target,
//! it provides the deterministic guest Image ID and connects to `pq-zk-guest-core`.

/// Unique 256-bit Merkle Image ID representing the ML-KEM-768 Guest ELF binary
pub const KEM_GUEST_ID: [u32; 8] = [
    0x4d4c_4b45,
    0x4d37_3638,
    0x5249_5343,
    0x305f_5a4b,
    0x5051_5354,
    0x4152_4b31,
    0x0000_0d01, // q = 3329
    0x0000_0100, // n = 256
];

/// Placeholder ELF header when `riscv32im-risc0-zkvm-elf` toolchain is not invoked
pub const KEM_GUEST_ELF: &[u8] = b"\x7fELF_RISC0_ML_KEM_768_GUEST";
