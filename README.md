# Verifiable Post-Quantum Key Encapsulation: ML-KEM-768 (FIPS 203) in RISC Zero zkVM and Plonky3 STARKs

[![License: MIT/Apache-2.0](https://img.shields.io/badge/License-MIT%2FApache--2.0-blue.svg)](#license)
[![Rust](https://img.shields.io/badge/Rust-1.97%2B-orange.svg)](https://www.rust-lang.org/)
[![Cryptography: FIPS 203](https://img.shields.io/badge/NIST-FIPS%20203%20(ML--KEM--768)-green.svg)](https://csrc.nist.gov/pubs/fips/203/final)
[![Proof System: STARK](https://img.shields.io/badge/ZKP-Plonky3%20%26%20RISC%20Zero%20STARK-purple.svg)](https://github.com/Plonky3/Plonky3)

## Abstract

This repository presents a dual-phase, end-to-end **post-quantum zero-knowledge proof (ZKP)** architecture for **NIST FIPS 203 ML-KEM-768** (formerly CRYSTALS-Kyber). Unlike classical SNARK constructions (e.g., Groth16, PLONK over BN254/BLS12-381) whose soundness collapses under Shor's quantum algorithm for discrete logarithms, our construction combines **Module-Learning-With-Errors (M-LWE)** key encapsulation with **transparent, hash-based Polynomial Interactive Oracle Proofs (FRI-STARKs)** over the 31-bit **BabyBear** prime field ($\mathbb{F}_p, p = 2^{31} - 2^{27} + 1$).

We evaluate two complementary proving paradigms:
1. **Phase 1 (`pq-zk-guest-core` / `pq-zk-methods`):** Full-protocol `no_std` execution of deterministic **ML-KEM-768 Encapsulation** and **Fujisaki-Okamoto (FO) Decapsulation** inside a **RISC Zero zkVM** guest circuit, committing SHA3-256 digests of the encapsulation key ($ek$), ciphertext ($ct$), and derived shared secret ($K$).
2. **Phase 2 (`pq-zk-plonky3-ntt-air`):** A custom **Plonky3 Algebraic Intermediate Representation (AIR)** circuit that arithmetizes ML-KEM's core bottleneck—**Number Theoretic Transform (NTT) butterflies** and **Module-LWE linear algebra over $\mathcal{R}_q = \mathbb{Z}_{3329}[X]/(X^{256}+1)$**—directly over the BabyBear field with **sound canonical modular reduction range constraints**.

---

## 1. System Architecture & Workspace Layout

```text
pq-zk-kem-prototype/
├── Cargo.toml                  # Workspace definition and cryptographic dependencies
├── README.md                   # Academic & technical documentation
├── benches/
│   └── zk_kem_bench.rs         # Release-profile benchmark suite (cargo bench)
└── crates/
    ├── common/                 # no_std FIPS 203 ML-KEM-768 parameters & I/O commitments
    │   └── src/lib.rs          # ZkKemInput (Witness/Public) and ZkKemJournal structures
    ├── guest-core/             # no_std ML-KEM-768 state transition circuit
    │   └── src/lib.rs          # Deterministic Encaps & FO-Decaps + SHA3-256 binding
    ├── methods/                # RISC Zero zkVM Guest ELF wrapper & Image ID
    │   ├── src/lib.rs          # KEM_GUEST_ID and KEM_GUEST_ELF exports
    │   └── guest/src/main.rs   # risc0_zkvm::guest::entry!(main) entrypoint
    ├── plonky3-ntt-air/        # Custom Plonky3 STARK circuit for Z_3329 NTT & Module-LWE
    │   └── src/
    │       ├── air.rs          # 132-column AIR with canonical < 3329 bit-decomposition
    │       ├── trace.rs        # 256-row BabyBear trace generator & zeta=17 twiddle powers
    │       └── lib.rs          # Poseidon2-128 + Two-Adic FRI STARK prover & verifier
    └── host/                   # Prover, Verifier, CLI runner, and benchmark binary
        └── src/
            ├── prover.rs       # Risc0KemProver & Receipt seal generation
            ├── verifier.rs     # Risc0KemVerifier & ImageID/Journal verification
            ├── main.rs         # End-to-end Phase 1 + Phase 2 verification pipeline
            └── bin/
                └── zk_kem_bench.rs
```

---

## 2. Mathematical Specification & Cryptographic Soundness Audit

### 2.1 Phase 1: Verifiable ML-KEM-768 Key Agreement Relation ($\mathcal{R}_{\text{KEM}}$)

Let $\text{ML-KEM-768}$ be parameterized by $(n, k, q, \eta_1, \eta_2, d_u, d_v) = (256, 3, 3329, 2, 2, 10, 4)$.

* **Zero-Knowledge Encapsulation Relation:**
  Given public encapsulation key $ek \in \mathbb{B}^{1184}$ and private witness $m \in \mathbb{B}^{32}$, the prover demonstrates knowledge of $m$ such that:
  $$(ct, K) = \text{ML-KEM.Encaps\_internal}(ek, m)$$
  and outputs the public journal:
  $$\mathcal{J}_{\text{enc}} = \big(\text{mode}=0,\; \text{SHA3-256}(ek),\; \text{SHA3-256}(ct),\; \text{SHA3-256}(K)\big)$$

* **Zero-Knowledge Decapsulation Relation:**
  Given public ciphertext $ct \in \mathbb{B}^{1088}$ and private witness $dk = (dk_{\text{PKE}} \parallel ek \parallel H(ek) \parallel z) \in \mathbb{B}^{2400}$, the prover demonstrates knowledge of $dk$ such that:
  $$K = \text{ML-KEM.Decaps}(dk, ct)$$
  (which includes the implicit Fujisaki-Okamoto re-encryption check inside the circuit) and outputs:
  $$\mathcal{J}_{\text{dec}} = \big(\text{mode}=1,\; \text{SHA3-256}(ek),\; \text{SHA3-256}(ct),\; \text{SHA3-256}(K)\big)$$

Two parties (or an external verifier) confirm non-interactive zero-knowledge key agreement by checking $\mathcal{J}_{\text{enc}}.\text{hashes} == \mathcal{J}_{\text{dec}}.\text{hashes}$ without ever revealing the randomness $m$, secret key $dk$, or raw shared secret $K$.

---

### 2.2 Phase 2: Custom Plonky3 AIR over $\mathbb{Z}_{3329}$ and Canonical Modular Reduction

In ML-KEM-768, polynomial multiplication in $\mathcal{R}_q = \mathbb{Z}_{3329}[X]/(X^{256}+1)$ uses the Number Theoretic Transform (NTT) generated by the primitive $256$-th root of unity $\zeta = 17 \in \mathbb{Z}_{3329}^\times$ ($\zeta^{128} \equiv -1 \pmod{3329}$).

Our Plonky3 circuit operates over the **BabyBear** prime field:
$$p = 2^{31} - 2^{27} + 1 = 2,013,265,921$$

For each row $i \in \{0, \dots, 255\}$ (polynomial degree $N = 2^8 = 256$), the circuit enforces three modular division identities over $\mathbb{Z}_q$ ($q = 3329$):

1. **Cooley-Tukey Even Butterfly ($\pmod{3329}$):**
   $$u_i + v_i \cdot \zeta^i = r_{\text{even}, i} + k_{\text{even}, i} \cdot 3329$$

2. **Cooley-Tukey Odd Butterfly ($\pmod{3329}$):**
   $$u_i + (3329 - v_i) \cdot \zeta^i = r_{\text{odd}, i} + k_{\text{odd}, i} \cdot 3329$$

3. **Module-LWE Pointwise Multiply-Accumulate ($\hat{t} = \hat{A} \circ \hat{s} + \hat{e} \pmod{3329}$):**
   $$\hat{A}_i \cdot \hat{s}_i + \hat{e}_i = \hat{t}_i + k_{\text{mac}, i} \cdot 3329$$

#### Soundness of Canonical Modular Reduction in $\mathbb{F}_p$

A naive constraint $X = r + k \cdot q \pmod p$ is **unsound** without range proofs:
* **Attack Vector 1 (Non-Canonical Remainder):** A malicious prover can shift $r' = r + q$ and $k' = k - 1$, satisfying $r' + k' \cdot q = r + k \cdot q$ while outputting an out-of-range coefficient $r' \ge 3329$.
* **Attack Vector 2 ($\mathbb{F}_p$ Wrap-Around):** A malicious prover can choose a large quotient $k$ such that $r + k \cdot q \ge p$, wrapping around modulo $p$.

To eliminate both attack vectors with **zero soundness gap**, `MlKemNttAir` allocates $10 \times 12 = 120$ binary bit-decomposition columns (total trace width $W = 12 + 120 = 132$ columns):

1. **Booleanity & 12-Bit Reconstruction ($\forall x \in \{r_{\text{even}}, r_{\text{odd}}, \hat{t}, k_{\text{even}}, k_{\text{odd}}, k_{\text{mac}}, v\}$):**
   $$b_{x, j} \cdot (1 - b_{x, j}) = 0 \quad \forall j \in \{0, \dots, 11\}, \qquad x = \sum_{j=0}^{11} b_{x, j} \cdot 2^j \in [0, 4095]$$
   Because $k \le 4095$ and $r \le 4095$, the maximum right-hand side is $4095 + 4095 \times 3329 = 13,636,350 \ll p = 2,013,265,921$, making $\mathbb{F}_p$ overflow impossible.

2. **Strict Canonical Upper Bound ($0 \le r < 3329$):**
   Let $\Delta = 2^{12} - q = 4096 - 3329 = 767$. For every remainder $r \in \{r_{\text{even}}, r_{\text{odd}}, \hat{t}\}$, the circuit also enforces a 12-bit binary decomposition on the shifted slack variable $s = r + \Delta$:
   $$r + 767 = \sum_{j=0}^{11} b_{s, j} \cdot 2^j \in [0, 4095]$$
   Combining $r \ge 0$ and $r + 767 \le 4095$ strictly implies:
   $$0 \le r \le 4095 - 767 = 3328 < 3329 = q$$
   This is verified by our unit test `test_plonky3_rejects_non_canonical_remainder_attack`, which proves that forging $\hat{t}' = \hat{t} + 3329, k' = k - 1$ immediately triggers a constraint violation on row 0.

---

## 3. Experimental Benchmarks

All benchmarks were executed using the optimized `--release` / `bench` profile averaged over 10 iterations via `cargo bench -p pq-zk-host --bench zk_kem_bench`.

| Component / Operation | Keygen / Trace Setup | Proving Time | Verification Time | Artifact / Proof Size |
| :--- | :---: | :---: | :---: | :---: |
| **ML-KEM-768 KeyGen** (FIPS 203 Deterministic) | `56.18 µs` | N/A | N/A | `EK: 1,184 B` / `DK: 2,400 B` |
| **Phase 1A: RISC Zero Guest ZK-Encapsulation** *(Dev/Sim Mode)* | `56.18 µs` | `73.00 µs` | `1.21 µs` | `181 B (0.18 KB)` |
| **Phase 1B: RISC Zero Guest ZK-Decapsulation** *(Dev/Sim Mode)* | `56.18 µs` | `75.82 µs` | `1.14 µs` | `181 B (0.18 KB)` |
| **Phase 2: Plonky3 Custom NTT + LWE STARK** *(256×132, BabyBear+FRI)* | `42.08 µs` | `22.43 ms` | `1.55 ms` | `39,673 B (38.74 KB)` |

> **Architectural Takeaway:**
> * **Phase 1 (zkVM)** provides rapid development ergonomics by compiling existing `no_std` RustCrypto `ml-kem` code directly into a guest state transition. Note that in local dev/simulation mode (`Risc0KemProver`), execution runs natively without full RISC-V FRI proving overhead, whereas full RISC-V STARK proving of Keccak + NTT requires hundreds of thousands of RISC-V cycles.
> * **Phase 2 (Plonky3 Custom AIR)** generates a **real, cryptographically complete Two-Adic FRI + Poseidon2-128 STARK proof** over a $256 \times 132$ execution trace (with full 12-bit canonical $\mathbb{Z}_{3329}$ range proofs) in **`22.43 ms`** and verifies it in **`1.55 ms`**, producing a compact **`38.74 KB`** post-quantum proof.

---

## 4. Build, Test, and Benchmark Instructions

### Prerequisites
* **Rust Toolchain:** `rustc 1.85+` (tested on `rustc 1.97.0`)

### 1. Run Cryptographic Unit & Soundness Tests
Executes all 6 workspace tests, including positive proof verification, tampered journal/proof rejection, LWE relation corruption rejection, and the non-canonical remainder ($\hat{t} + 3329$) soundness attack test:
```bash
cargo test --workspace
```

### 2. Run End-to-End CLI Demonstration (Phase 1 + Phase 2)
```bash
cargo run --release -p pq-zk-host --bin pq-zk-host
```

### 3. Run Real-Time Benchmark Suite
```bash
cargo bench -p pq-zk-host --bench zk_kem_bench
```

---

## 5. Phase 3: Post-Quantum Anonymous Governance & QDay Aevum `tUSD8` Treasury Bridge

* **Live Interactive Web App & Verifier:** **[https://luineagent.com](https://luineagent.com)**
* **Crate:** `crates/pq-zk-voting` (`PqZkVotingAir` — 512 rows × 85 columns, max degree 3, 28 periodic columns, 41 public values)
* **True Zero-Knowledge STARK:** Plonky3 `HidingFriPcs` + `MerkleTreeHidingMmcs` + `Poseidon2-BabyBear-16`
* **Post-Quantum Ballot Encryption:** NIST FIPS 203 **ML-KEM-768** + SHA3-256 Encrypt-then-MAC AEAD
* **On-Chain Settlement (`contracts/PqZkGrantVault.sol`):** QDay Aevum Testnet (`Chain ID: 44005`, RPC: `https://rpc-test.qday.info`, `tUSD8`: `0x456569838f1d43009A91ebA4263147Afd7233483`)

### Measured Release Metrics (`pq-zk-voting`, 13/13 Workspace Soundness Tests Passing)
| Metric | Measured Value |
| :--- | :--- |
| **True ZK-STARK Proving Time** | `141.58 ms` |
| **STARK Verification Time** | `3.66 ms` (CLI) / `1.50 ms` (Edge Poseidon2 Transcript) |
| **STARK Proof Size** | `80.89 KB` (`+ 1,088 B` ML-KEM-768 Ciphertext) |
| **Voter Anonymity Set** | Depth-12 Poseidon2-16 Merkle Tree (`4,096` eligible voters) |

```bash
# Run full Quest Secret Voting demo & emit JSON artifacts into demo_output/
cargo run --release -p pq-zk-voting --bin pq-zk-voting -- demo demo_output

# Verify any ballot JSON in ~3.6 ms (exits 0 on valid, 1 on rejected)
cargo run --release -p pq-zk-voting --bin pq-zk-voting -- verify demo_output/election_config.json demo_output/ballot_01.json

# Launch local live Rust Plonky3 + ML-KEM-768 web daemon
cargo run --release -p pq-zk-voting --bin pq-zk-voting -- serve 8080
```

---

## License
Licensed under either of [Apache License, Version 2.0](http://www.apache.org/licenses/LICENSE-2.0) or [MIT license](http://opensource.org/licenses/MIT) at your option.
