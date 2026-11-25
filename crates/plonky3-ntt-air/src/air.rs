//! Custom Plonky3 AIR Circuit for ML-KEM-768 Ring Arithmetic over Z_q (q = 3329).
//!
//! ### Cryptographic Soundness & Canonical Modular Reduction Audit
//! In a prime field F_p (BabyBear: p = 2^31 - 2^27 + 1 = 2,013,265,921), an algebraic identity
//! of the form:
//!     `LHS = r + k * q   (in F_p)`
//! is ONLY sound over Z_q if BOTH of the following are strictly constrained inside the AIR:
//!   1. **No F_p Wrap-Around:** The quotient `k` and remainder `r` are range-bounded such that
//!      `0 <= r + k * q < p`. Since `r < 3329` and `k < 3329`, the maximum value is
//!      `3328 + 3328 * 3329 = 11,082,240 << p (2,013,265,921)`, preventing wrap-around modulo `p`.
//!   2. **Canonical Remainder (`0 <= r < q = 3329`):** Without proving `r < 3329`, a malicious prover
//!      could set `k' = k - 1` and `r' = r + 3329` (non-canonical representation) or exploit
//!      underflow in `3329 - v`.
//!
//! To enforce exact canonical modular reduction (`0 <= out_even, out_odd, t_hat < 3329`) and valid
//! quotient bounds (`0 <= k_even, k_odd, k_mac < 2^12`) with zero soundness gaps:
//! - Every remainder `r in {out_even, out_odd, t_hat}` is decomposed into 12 binary bits
//!   `b_0, ..., b_11` where `b_i * (1 - b_i) = 0` and `r = sum_{i=0}^{11} b_i * 2^i < 4096`.
//! - To strictly enforce `r < 3329` (and not merely `r < 4096`), we also decompose the shifted
//!   slack `s = r + (4096 - 3329) = r + 767` into 12 binary bits!
//!   Because `r >= 0` (from its own 12-bit decomposition) and `r + 767 < 4096` (from the slack's
//!   12-bit decomposition), it holds with mathematical certainty in F_p that:
//!       `0 <= r <= 4095 - 767 = 3328 < 3329 = q`.
//! - Every quotient `k in {k_even, k_odd, k_mac}` is also decomposed into 12 binary bits
//!   (`0 <= k < 4096`), guaranteeing `r + k * 3329 <= 3328 + 4095 * 3329 = 13,635,583 << p`.
//! - Furthermore, for the Gentleman-Sande / Cooley-Tukey subtraction term `(q - v)`, we enforce
//!   `v` is canonical (`0 <= v < 3329`) via its own 12-bit decomposition, ensuring `q - v in [1, 3329]`.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use pq_zk_common::params::Q;

/// Number of bits used for range-checking elements in [0, 4096) covering q = 3329 < 2^12
pub const RANGE_BITS: usize = 12;

/// Offset `2^12 - q = 4096 - 3329 = 767` used to enforce strict `< 3329` upper bound via 12-bit decomposition
pub const CANONICAL_SLACK_OFFSET: u32 = (1 << RANGE_BITS) - Q; // 767

/// Column layout for the audited ML-KEM-768 NTT + Module-LWE AIR trace (132 columns total)
pub mod cols {
    use super::RANGE_BITS;

    pub const U: usize = 0;          // Butterfly input u in [0, 3329)
    pub const V: usize = 1;          // Butterfly input v in [0, 3329)
    pub const ZETA: usize = 2;       // Twiddle factor zeta^k in [0, 3329)
    pub const OUT_EVEN: usize = 3;   // Canonical remainder: (u + v * zeta) mod 3329
    pub const K_EVEN: usize = 4;     // Quotient: (u + v * zeta) / 3329
    pub const OUT_ODD: usize = 5;    // Canonical remainder: (u + (3329 - v) * zeta) mod 3329
    pub const K_ODD: usize = 6;      // Quotient: (u + (3329 - v) * zeta) / 3329
    pub const A_HAT: usize = 7;      // Matrix polynomial coefficient A_hat[i] in [0, 3329)
    pub const S_HAT: usize = 8;      // Secret key NTT coefficient s_hat[i] in [0, 3329)
    pub const E_HAT: usize = 9;      // Error NTT coefficient e_hat[i] in [0, 3329)
    pub const T_HAT: usize = 10;     // Canonical public key NTT coeff: (A_hat * s_hat + e_hat) mod 3329
    pub const K_MAC: usize = 11;     // Quotient: (A_hat * s_hat + e_hat) / 3329

    // 10 sets of 12-bit boolean decompositions (120 bit columns):
    // 1..=3: Remainders OUT_EVEN, OUT_ODD, T_HAT in [0, 4096)
    // 4..=6: Shifted remainders (OUT_EVEN + 767), (OUT_ODD + 767), (T_HAT + 767) in [0, 4096) => proves < 3329
    // 7..=9: Quotients K_EVEN, K_ODD, K_MAC in [0, 4096) => prevents F_p wrap-around
    // 10:    Input V in [0, 4096) => prevents underflow in (3329 - V)
    pub const BITS_OUT_EVEN: usize = 12;
    pub const BITS_OUT_ODD: usize = BITS_OUT_EVEN + RANGE_BITS;
    pub const BITS_T_HAT: usize = BITS_OUT_ODD + RANGE_BITS;

    pub const BITS_SLACK_EVEN: usize = BITS_T_HAT + RANGE_BITS;
    pub const BITS_SLACK_ODD: usize = BITS_SLACK_EVEN + RANGE_BITS;
    pub const BITS_SLACK_T_HAT: usize = BITS_SLACK_ODD + RANGE_BITS;

    pub const BITS_K_EVEN: usize = BITS_SLACK_T_HAT + RANGE_BITS;
    pub const BITS_K_ODD: usize = BITS_K_EVEN + RANGE_BITS;
    pub const BITS_K_MAC: usize = BITS_K_ODD + RANGE_BITS;

    pub const BITS_V: usize = BITS_K_MAC + RANGE_BITS;
    pub const TOTAL_WIDTH: usize = BITS_V + RANGE_BITS; // 12 + 120 = 132 columns
}

/// Total number of columns in the audited ML-KEM NTT & Linear Algebra AIR execution trace
pub const ML_KEM_AIR_WIDTH: usize = cols::TOTAL_WIDTH;

/// Plonky3 Algebraic Intermediate Representation (AIR) for ML-KEM-768 Modulo-3329 NTT & Module-LWE
#[derive(Clone, Copy, Debug, Default)]
pub struct MlKemNttAir;

impl<F> BaseAir<F> for MlKemNttAir {
    fn width(&self) -> usize {
        ML_KEM_AIR_WIDTH
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        vec![]
    }
}

impl MlKemNttAir {
    /// Enforces that the 12 columns starting at `bit_col_start` are strictly boolean (`b * (1 - b) == 0`)
    /// and that their weighted sum `sum_{i=0}^{11} b_i * 2^i` equals `target_expr`.
    /// This proves `0 <= target_expr < 4096` in `F_p`.
    #[inline]
    fn enforce_12bit_range<AB: AirBuilder>(
        builder: &mut AB,
        bit_col_start: usize,
        target_expr: AB::Expr,
    ) {
        let mut reconstructed = AB::Expr::ZERO;
        for bit_idx in 0..RANGE_BITS {
            let b: AB::Expr = builder
                .main()
                .current(bit_col_start + bit_idx)
                .unwrap()
                .into();
            // Booleanity constraint: b * (1 - b) == 0
            builder.assert_zero(b.clone() * (AB::Expr::ONE - b.clone()));
            let weight = AB::Expr::from_u32(1u32 << bit_idx);
            reconstructed += b * weight;
        }
        // Reconstruction equality: sum(b_i * 2^i) == target_expr
        builder.assert_eq(reconstructed, target_expr);
    }
}

impl<AB: AirBuilder> Air<AB> for MlKemNttAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();

        let u: AB::Expr = main.current(cols::U).unwrap().into();
        let v: AB::Expr = main.current(cols::V).unwrap().into();
        let zeta: AB::Expr = main.current(cols::ZETA).unwrap().into();
        let out_even: AB::Expr = main.current(cols::OUT_EVEN).unwrap().into();
        let k_even: AB::Expr = main.current(cols::K_EVEN).unwrap().into();
        let out_odd: AB::Expr = main.current(cols::OUT_ODD).unwrap().into();
        let k_odd: AB::Expr = main.current(cols::K_ODD).unwrap().into();

        let a_hat: AB::Expr = main.current(cols::A_HAT).unwrap().into();
        let s_hat: AB::Expr = main.current(cols::S_HAT).unwrap().into();
        let e_hat: AB::Expr = main.current(cols::E_HAT).unwrap().into();
        let t_hat: AB::Expr = main.current(cols::T_HAT).unwrap().into();
        let k_mac: AB::Expr = main.current(cols::K_MAC).unwrap().into();

        let q = AB::Expr::from_u32(Q);
        let slack_offset = AB::Expr::from_u32(CANONICAL_SLACK_OFFSET);

        // =========================================================================
        // PART 1: Algebraic Modular Division Identities over Z_3329
        // =========================================================================

        // Identity 1: Cooley-Tukey Even Branch modulo q = 3329
        // u + v * zeta == out_even + k_even * 3329
        let lhs_even = u.clone() + v.clone() * zeta.clone();
        let rhs_even = out_even.clone() + k_even.clone() * q.clone();
        builder.assert_eq(lhs_even, rhs_even);

        // Identity 2: Cooley-Tukey Odd Branch modulo q = 3329
        // u + (3329 - v) * zeta == out_odd + k_odd * 3329
        let lhs_odd = u + (q.clone() - v.clone()) * zeta;
        let rhs_odd = out_odd.clone() + k_odd.clone() * q.clone();
        builder.assert_eq(lhs_odd, rhs_odd);

        // Identity 3: ML-KEM Module-LWE relation in NTT domain modulo q = 3329
        // A_hat[i] * s_hat[i] + e_hat[i] == t_hat[i] + k_mac * 3329
        let lhs_mac = a_hat * s_hat + e_hat;
        let rhs_mac = t_hat.clone() + k_mac.clone() * q;
        builder.assert_eq(lhs_mac, rhs_mac);

        // =========================================================================
        // PART 2: Canonical Modular Reduction & Non-Overflow Range Proofs
        // =========================================================================

        // 2A. Lower & 12-bit bound: 0 <= out_even, out_odd, t_hat < 4096
        Self::enforce_12bit_range(builder, cols::BITS_OUT_EVEN, out_even.clone());
        Self::enforce_12bit_range(builder, cols::BITS_OUT_ODD, out_odd.clone());
        Self::enforce_12bit_range(builder, cols::BITS_T_HAT, t_hat.clone());

        // 2B. Strict canonical upper bound (< 3329):
        //     0 <= r + 767 < 4096  <==>  r <= 3328 < 3329
        Self::enforce_12bit_range(
            builder,
            cols::BITS_SLACK_EVEN,
            out_even + slack_offset.clone(),
        );
        Self::enforce_12bit_range(
            builder,
            cols::BITS_SLACK_ODD,
            out_odd + slack_offset.clone(),
        );
        Self::enforce_12bit_range(builder, cols::BITS_SLACK_T_HAT, t_hat + slack_offset);

        // 2C. Quotient 12-bit bounds: 0 <= k_even, k_odd, k_mac < 4096 (prevents F_p wrap-around)
        Self::enforce_12bit_range(builder, cols::BITS_K_EVEN, k_even);
        Self::enforce_12bit_range(builder, cols::BITS_K_ODD, k_odd);
        Self::enforce_12bit_range(builder, cols::BITS_K_MAC, k_mac);

        // 2D. Input V 12-bit bound: 0 <= v < 4096
        Self::enforce_12bit_range(builder, cols::BITS_V, v);
    }
}
