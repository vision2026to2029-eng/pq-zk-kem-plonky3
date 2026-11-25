//! Execution Trace Generator for the Audited ML-KEM-768 NTT & Module-LWE Plonky3 Circuit.

use crate::air::{cols, CANONICAL_SLACK_OFFSET, ML_KEM_AIR_WIDTH, RANGE_BITS};
use p3_field::PrimeField64;
use p3_matrix::dense::RowMajorMatrix;
use pq_zk_common::params::{N, Q};

/// Precomputed FIPS 203 ML-KEM primitive 256-th root of unity powers (zeta = 17 mod 3329)
pub fn compute_ml_kem_zetas() -> [u32; N] {
    let mut zetas = [0u32; N];
    let mut cur = 1u32;
    let root = 17u32; // Primitive 256-th root of unity in Z_3329 (17^128 === -1 mod 3329)
    for z in zetas.iter_mut() {
        *z = cur;
        cur = (cur * root) % Q;
    }
    zetas
}

/// Writes the 12-bit little-endian binary decomposition of `val` (`0 <= val < 4096`) into `row_slice`
#[inline]
pub fn write_12bit_decomposition<F: PrimeField64>(
    row_slice: &mut [F],
    col_start: usize,
    val: u32,
) {
    for bit_idx in 0..RANGE_BITS {
        let bit = (val >> bit_idx) & 1;
        row_slice[col_start + bit_idx] = F::from_u32(bit);
    }
}

/// Witness inputs for a 256-coefficient ML-KEM-768 Polynomial NTT & Module-LWE step (`t_hat = A_hat * s_hat + e_hat mod 3329`)
#[derive(Clone, Debug)]
pub struct MlKemNttWitness {
    pub poly_u: [u32; N],
    pub poly_v: [u32; N],
    pub a_hat: [u32; N],
    pub s_hat: [u32; N],
    pub e_hat: [u32; N],
    pub t_hat: [u32; N],
}

impl MlKemNttWitness {
    /// Generates a valid, deterministic ML-KEM-768 polynomial witness over Z_3329
    pub fn sample_deterministic(seed: u32) -> Self {
        let mut poly_u = [0u32; N];
        let mut poly_v = [0u32; N];
        let mut a_hat = [0u32; N];
        let mut s_hat = [0u32; N];
        let mut e_hat = [0u32; N];
        let mut t_hat = [0u32; N];

        for i in 0..N {
            let idx = i as u32;
            poly_u[i] = (seed.wrapping_mul(131).wrapping_add(idx * 17)) % Q;
            poly_v[i] = (seed.wrapping_mul(257).wrapping_add(idx * 29)) % Q;
            a_hat[i] = (seed.wrapping_mul(911).wrapping_add(idx * 43)) % Q;
            s_hat[i] = (seed.wrapping_add(idx * 7)) % Q;
            e_hat[i] = (seed.wrapping_add(idx * 3)) % Q;
            t_hat[i] = (a_hat[i] * s_hat[i] + e_hat[i]) % Q;
        }

        Self {
            poly_u,
            poly_v,
            a_hat,
            s_hat,
            e_hat,
            t_hat,
        }
    }
}

/// Builds the 256-row (N = 256) x 132-column Plonky3 execution trace in the BabyBear field,
/// including all 12-bit canonical modular reduction witnesses.
pub fn generate_ml_kem_ntt_trace<F: PrimeField64>(witness: &MlKemNttWitness) -> RowMajorMatrix<F> {
    assert!(N.is_power_of_two());
    let zetas = compute_ml_kem_zetas();
    let mut values = F::zero_vec(N * ML_KEM_AIR_WIDTH);

    for i in 0..N {
        let row_offset = i * ML_KEM_AIR_WIDTH;
        let row = &mut values[row_offset..row_offset + ML_KEM_AIR_WIDTH];

        let u = witness.poly_u[i];
        let v = witness.poly_v[i];
        let zeta = zetas[i];

        // Even butterfly: u + v * zeta = out_even + k_even * 3329
        let even_raw = u + v * zeta;
        let out_even = even_raw % Q;
        let k_even = even_raw / Q;

        // Odd butterfly: u + (3329 - v) * zeta = out_odd + k_odd * 3329
        let odd_raw = u + (Q - v) * zeta;
        let out_odd = odd_raw % Q;
        let k_odd = odd_raw / Q;

        // Module-LWE NTT relation: A_hat * s_hat + e_hat = t_hat + k_mac * 3329
        let a_hat = witness.a_hat[i];
        let s_hat = witness.s_hat[i];
        let e_hat = witness.e_hat[i];
        let mac_raw = a_hat * s_hat + e_hat;
        let t_hat = witness.t_hat[i];
        let k_mac = mac_raw / Q;

        row[cols::U] = F::from_u32(u);
        row[cols::V] = F::from_u32(v);
        row[cols::ZETA] = F::from_u32(zeta);
        row[cols::OUT_EVEN] = F::from_u32(out_even);
        row[cols::K_EVEN] = F::from_u32(k_even);
        row[cols::OUT_ODD] = F::from_u32(out_odd);
        row[cols::K_ODD] = F::from_u32(k_odd);
        row[cols::A_HAT] = F::from_u32(a_hat);
        row[cols::S_HAT] = F::from_u32(s_hat);
        row[cols::E_HAT] = F::from_u32(e_hat);
        row[cols::T_HAT] = F::from_u32(t_hat);
        row[cols::K_MAC] = F::from_u32(k_mac);

        // Populate 12-bit canonical range check columns
        write_12bit_decomposition(row, cols::BITS_OUT_EVEN, out_even);
        write_12bit_decomposition(row, cols::BITS_OUT_ODD, out_odd);
        write_12bit_decomposition(row, cols::BITS_T_HAT, t_hat);

        write_12bit_decomposition(row, cols::BITS_SLACK_EVEN, out_even + CANONICAL_SLACK_OFFSET);
        write_12bit_decomposition(row, cols::BITS_SLACK_ODD, out_odd + CANONICAL_SLACK_OFFSET);
        write_12bit_decomposition(row, cols::BITS_SLACK_T_HAT, t_hat + CANONICAL_SLACK_OFFSET);

        write_12bit_decomposition(row, cols::BITS_K_EVEN, k_even);
        write_12bit_decomposition(row, cols::BITS_K_ODD, k_odd);
        write_12bit_decomposition(row, cols::BITS_K_MAC, k_mac);

        write_12bit_decomposition(row, cols::BITS_V, v);
    }

    RowMajorMatrix::new(values, ML_KEM_AIR_WIDTH)
}
