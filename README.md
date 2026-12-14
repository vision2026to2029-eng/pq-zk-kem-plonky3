# Web3 Security & Smart Contract Exploit Sandbox

[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e.svg)](./LICENSE)
[![Live Sandbox](https://img.shields.io/badge/Live%20Sandbox-luineagent.com-38bdf8.svg)](https://luineagent.com)
[![Rust Tests](https://img.shields.io/badge/Rust%20Soundness%20Tests-13%2F13%20PASS-22c55e.svg)](#rust-cryptographic-verification)

An open-source, interactive **Smart Contract Security & Post-Quantum Zero-Knowledge Exploit Sandbox** built for Web3 developers, auditors, and researchers.

Test real-world EVM smart contract vulnerabilities and cryptographic proof attacks directly in the browser — with **zero wallets, zero real funds, zero paywalls, and full Foundry-style call stack traces**.

---

## Public Good Vision

Smart contract exploits continue to cost the Web3 ecosystem billions of dollars, yet most security tooling assumes developers already know how to configure local Foundry/Hardhat forks, fund testnets, or read dense PDF audit reports.

**Web3 Security & Smart Contract Exploit Sandbox** is designed as a **100% open-source (MIT) Public Good**:
- **Zero-Barrier Hands-On Learning:** Any developer can reproduce Reentrancy (`SWC-107`), Signature/Nullifier Replay, Access Control Escalation (`SWC-105`), and DeFi Precision Loss in seconds — directly in the browser without connecting a wallet or risking funds.
- **Side-by-Side Vulnerable vs. Patched Code:** Every module highlights vulnerable lines in red and patched lines in green, paired with a live parameter console, Foundry `-vvvv` style **Transaction & Call Stack Trace**, and concise **Root Cause Analysis**.
- **Post-Quantum & Zero-Knowledge Readiness:** Includes a live bit-for-bit Rust-compatible **Plonky3 BabyBear `Poseidon2-16` + NIST FIPS 203 `ML-KEM-768`** verifier (`/api/zk`) so developers can practice mutating STARK transcripts, nullifiers, Merkle roots, and ciphertexts.
- **Community-Extensible Registry:** New vulnerability scenarios can be added via a single modular JSON/Solidity file (`web/scenarios/registry.json`) with zero JavaScript boilerplate.

---

## Interactive Modules Included

| # | Module | Category | What Developers Test |
| :-: | :--- | :--- | :--- |
| **01** | **Reentrancy Attack** | `SWC-107` | Recursive `receive()` drain before state zeroing vs. `nonReentrant` + Checks-Effects-Interactions (CEI) |
| **02** | **Double Voting / Replay** | `ZK BLK-13` | Replaying a valid ZK proof/signature vs. deterministic `spentNullifiers` + live `/api/zk` verification |
| **03** | **Access Control Escalation** | `SWC-105` | Unprotected `initialize()` & `emergencyWithdraw()` hijack vs. `initializer` + `onlyOwner` |
| **04** | **Integer Precision Loss** | `DeFi Math` | Division-before-multiplication truncation (`99 / 100 = 0`) vs. `1e18 (WAD)` multiply-before-divide |
| **05** | **ZK Proof Tamper Lab** | `Plonky3 + ML-KEM` | 1-bit ML-KEM ciphertext flip, forged FRI opening, unregistered Depth-12 Merkle root, custom JSON verifier |
| **06** | **Auditor Security Checklist** | `Pre-Audit` | Interactive categorized pre-deployment checklist with persistent progress & JSON export |

---

## Quick Start & Local Setup

### 1. Clone the Repository
```bash
git clone https://github.com/vision2026to2029-eng/pq-zk-kem-plonky3.git
cd pq-zk-kem-plonky3
```

### 2. Run the Web Sandbox Locally
You can serve `web/` with Vercel CLI (recommended so `/api/zk` runs locally) or any static server:
```bash
# With Vercel CLI (runs both frontend and /api/zk serverless verifier)
cd web
npx vercel dev
```

### 3. Rust Cryptographic Verification
All Post-Quantum Zero-Knowledge circuits (`Plonky3` `512×85` BabyBear AIR + `NIST FIPS 203 ML-KEM-768`) are implemented in Rust with zero mocks:
```bash
# Run all 13 cryptographic soundness & adversarial rejection unit tests
cargo test --workspace

# Generate fresh True ZK-STARK + ML-KEM-768 proof artifacts
cargo run --release -p pq-zk-voting --bin pq-zk-voting -- demo demo_output

# Independently verify a proof artifact (~3.66 ms)
cargo run --release -p pq-zk-voting --bin pq-zk-voting -- verify demo_output/election_config.json demo_output/ballot_01.json
```

---

## How to Contribute a New Vulnerability Scenario

Adding a new exploit module requires **zero JavaScript edits**. Scenarios are loaded dynamically from [`web/scenarios/registry.json`](web/scenarios/registry.json).

### Option A — Use the In-Browser Scenario Builder
1. Open **[luineagent.com](https://luineagent.com)** and click **`+ Contribute`** in the top menu.
2. Fill in the title, vulnerable Solidity code (add `// !` at the end of lines to highlight them **red**), patched Solidity code (add `// +` to highlight **green**), expected `REVERT` message, and Root Cause Analysis.
3. Click **`▶ Live Preview in Sandbox`** to test your scenario immediately, then **`↓ Download Scenario JSON`** and add it to `web/scenarios/registry.json` via Pull Request!

### Option B — Edit `web/scenarios/registry.json` Directly
Copy [`web/scenarios/template.json`](web/scenarios/template.json) and append a new entry to the `scenarios` array in `web/scenarios/registry.json`:

```json
{
  "id": "tx-origin-phishing",
  "num": "05 · SWC-115",
  "shortName": "tx.origin Phishing",
  "title": "tx.origin Authentication Phishing",
  "subtitle": "How intermediate malicious contracts bypass tx.origin checks.",
  "simulatorType": "custom",
  "revertReason": "AuthError: msg.sender != owner",
  "rootCauseVuln": "tx.origin checks the original EOA instead of the immediate caller.",
  "rootCauseFix": "Replacing tx.origin with msg.sender immediately reverts intermediary calls.",
  "vulnSolidity": "contract Vulnerable { ... }",
  "safeSolidity": "contract Patched { ... }"
}
```

### Pull Request Checklist
- [ ] Scenario reproduces a real Web3 / Smart Contract / ZK vulnerability without requiring real funds or external wallets.
- [ ] Both Vulnerable (`// !` red) and Patched (`// +` green) Solidity blocks compile cleanly under `^0.8.20`.
- [ ] Root Cause Analysis clearly explains the vulnerability and fix in 2–3 sentences.

---

## License

This project is open-source software licensed under the **[MIT License](./LICENSE)**.
