//! End-to-End Post-Quantum Zero-Knowledge Private Voting & Quest Governance Engine.
//!
//! Combines:
//! - **Plonky3 True ZK-STARK** (`HidingFriPcs` + `MerkleTreeHidingMmcs` + `Poseidon2BabyBear<16>`)
//!   proving voter eligibility (Depth-12 Merkle membership), double-vote prevention (nullifier),
//!   vote range validity (`0 <= vote <= max_choice`), hiding ballot commitment, and ciphertext
//!   non-malleability binding over 41 public values.
//! - **NIST FIPS 203 ML-KEM-768** post-quantum ballot encryption with SHA3-256 Encrypt-then-MAC AEAD
//!   and tally-time commitment auditing.

pub mod air;
pub mod kem_ballot;
pub mod merkle;
pub mod poseidon2;
pub mod schema;
pub mod stark;
pub mod trace;

use air::{pub_idx, TRACE_HEIGHT, VOTING_AIR_WIDTH};
use kem_ballot::{generate_authority_keypair, open_and_audit_ballot, seal_ballot};
use merkle::{VoterMerkleTree, MERKLE_DEPTH};
use poseidon2::{
    ciphertext_hash_from_bytes, digest8_from_hex, digest8_from_seed, digest8_to_hex,
    election_id_from_str, field4_from_hex, field4_to_hex, hash_ballot_commitment,
    hash_identity_leaf, hash_nullifier, hash_receipt_tag,
};
use schema::{
    AuthoritySecretJson, BallotMetricsJson, BallotPublicInputsJson, BallotVerificationJson,
    ElectionConfigJson, EncryptedBallotJson, OptionTallyJson, SecurityAuditEventJson,
    SignedBallotJson, TallyReportJson, VoterCredentialJson, ZkStarkProofJson,
};
use sha3::{Digest, Sha3_256};
use stark::{prove_vote, verify_vote_proof_bytes};
use std::collections::HashSet;
use std::time::Instant;
use trace::{VotePublicInputs, VoteWitness};

pub const SCHEMA_VERSION: &str = "pq-zk-voting/v1.0";

/// Creates a new Post-Quantum Quest / Election with an ML-KEM-768 Tally Authority keypair
/// and a Depth-12 Poseidon2-16 Voter Registry Merkle Tree.
pub fn create_election(
    election_id: &str,
    title: &str,
    description: &str,
    options: Vec<String>,
    voter_aliases: &[&str],
    master_seed: [u8; 32],
) -> Result<(ElectionConfigJson, AuthoritySecretJson, Vec<VoterCredentialJson>), String> {
    if options.len() < 2 || options.len() > 4 {
        return Err("Election must have between 2 and 4 options (max_choice in 1..=3)".to_string());
    }
    if voter_aliases.is_empty() {
        return Err("At least one eligible voter is required".to_string());
    }

    let max_choice = (options.len() - 1) as u32;
    let election_id_field = election_id_from_str(election_id);

    // Derive ML-KEM-768 Tally Authority keypair
    let d_seed: [u8; 32] = Sha3_256::digest([&b"AUTH-D::"[..], &master_seed].concat()).into();
    let z_seed: [u8; 32] = Sha3_256::digest([&b"AUTH-Z::"[..], &master_seed].concat()).into();
    let auth_kp = generate_authority_keypair(d_seed, z_seed);

    // Register eligible voters and derive their 248-bit Poseidon2 secret keys & identity leaves
    let mut credentials = Vec::with_capacity(voter_aliases.len());
    let mut leaves = Vec::with_capacity(voter_aliases.len());

    for (idx, alias) in voter_aliases.iter().enumerate() {
        let mut seed_buf = Vec::new();
        seed_buf.extend_from_slice(&master_seed);
        seed_buf.extend_from_slice(election_id.as_bytes());
        seed_buf.extend_from_slice(alias.as_bytes());
        seed_buf.extend_from_slice(&(idx as u64).to_be_bytes());

        let secret_key = digest8_from_seed(b"PQ-ZK-VOTING::VOTER-SECRET::v1::", &seed_buf);
        let leaf = hash_identity_leaf(&secret_key);
        leaves.push(leaf);

        credentials.push(VoterCredentialJson {
            voter_alias: (*alias).to_string(),
            election_id: election_id.to_string(),
            leaf_index: idx,
            secret_key_hex: digest8_to_hex(&secret_key),
            public_identity_leaf_hex: digest8_to_hex(&leaf),
        });
    }

    let tree = VoterMerkleTree::build(leaves.clone())?;

    let config = ElectionConfigJson {
        schema_version: SCHEMA_VERSION.to_string(),
        protocol: "Plonky3-ZK-STARK (BabyBear + Poseidon2-16 + HidingFriPcs) + NIST FIPS 203 ML-KEM-768"
            .to_string(),
        election_id: election_id.to_string(),
        election_id_field_hex: field4_to_hex(&election_id_field),
        title: title.to_string(),
        description: description.to_string(),
        options,
        max_choice,
        merkle_depth: MERKLE_DEPTH,
        registered_voter_count: credentials.len(),
        voter_merkle_root_hex: digest8_to_hex(&tree.root()),
        voter_identity_leaves_hex: leaves.iter().map(digest8_to_hex).collect(),
        authority_ml_kem_768_ek_hex: hex::encode(&auth_kp.ek_bytes),
        authority_ek_size_bytes: auth_kp.ek_bytes.len(),
    };

    let authority_secret = AuthoritySecretJson {
        election_id: election_id.to_string(),
        algorithm: "ML-KEM-768 (NIST FIPS 203)".to_string(),
        ml_kem_768_dk_hex: hex::encode(&auth_kp.dk_bytes),
        dk_size_bytes: auth_kp.dk_bytes.len(),
    };

    Ok((config, authority_secret, credentials))
}

/// Casts an anonymous, post-quantum encrypted, Plonky3 ZK-STARK proven ballot as JSON.
pub fn cast_private_ballot(
    config: &ElectionConfigJson,
    credential: &VoterCredentialJson,
    vote_choice: u32,
    entropy_seed: [u8; 32],
    ballot_id: &str,
) -> Result<SignedBallotJson, String> {
    let total_t0 = Instant::now();

    if vote_choice > config.max_choice {
        return Err(format!(
            "Invalid vote choice {}: must be in 0..={}",
            vote_choice, config.max_choice
        ));
    }

    let election_id = field4_from_hex(&config.election_id_field_hex)?;
    let secret_key = digest8_from_hex(&credential.secret_key_hex)?;

    // Reconstruct the public voter Merkle tree and build inclusion proof for `credential.leaf_index`
    let leaves: Result<Vec<_>, _> = config
        .voter_identity_leaves_hex
        .iter()
        .map(|h| digest8_from_hex(h))
        .collect();
    let tree = VoterMerkleTree::build(leaves?)?;
    let merkle_proof = tree.prove(credential.leaf_index)?;

    // Derive fresh 248-bit ballot blinding nonce & ML-KEM-768 encapsulation randomness
    let ballot_nonce = digest8_from_seed(b"PQ-ZK-VOTING::BALLOT-NONCE::v1::", &entropy_seed);
    let kem_m: [u8; 32] =
        Sha3_256::digest([&b"PQ-ZK-VOTING::ML-KEM-M::v1::"[..], &entropy_seed].concat()).into();
    let blinding_seed: [u8; 32] =
        Sha3_256::digest([&b"PQ-ZK-VOTING::STARK-BLIND::v1::"[..], &entropy_seed].concat()).into();

    let nullifier = hash_nullifier(&secret_key, &election_id);
    let ballot_commitment = hash_ballot_commitment(vote_choice, &election_id, &ballot_nonce);

    // 1. Seal `(vote_choice, ballot_nonce)` using Post-Quantum ML-KEM-768 + SHA3-256 AEAD
    let ek_bytes = hex::decode(&config.authority_ml_kem_768_ek_hex)
        .map_err(|e| format!("Invalid authority EK hex: {e}"))?;
    let t_kem = Instant::now();
    let sealed = seal_ballot(
        &ek_bytes,
        kem_m,
        vote_choice,
        &ballot_nonce,
        &election_id,
        &nullifier,
        &ballot_commitment,
    )?;
    let ml_kem_seal_ms = t_kem.elapsed().as_secs_f64() * 1000.0;

    // 2. Generate True Zero-Knowledge Plonky3 STARK proof binding membership, nullifier,
    //    vote range validity, ballot commitment, AND ML-KEM ciphertext hash!
    let witness = VoteWitness {
        election_id,
        max_choice: config.max_choice,
        secret_key,
        merkle_proof,
        vote: vote_choice,
        ballot_nonce,
        ciphertext_hash: sealed.ciphertext_hash,
    };

    let artifact = prove_vote(&witness, blinding_seed)?;
    let proof_sha3: [u8; 32] = Sha3_256::digest(&artifact.proof_bytes).into();
    let total_cast_ms = total_t0.elapsed().as_secs_f64() * 1000.0;

    Ok(SignedBallotJson {
        schema_version: SCHEMA_VERSION.to_string(),
        ballot_id: ballot_id.to_string(),
        election_id: config.election_id.clone(),
        public_inputs: BallotPublicInputsJson {
            election_id_field_hex: field4_to_hex(&artifact.public_inputs.election_id),
            max_choice: artifact.public_inputs.max_choice,
            merkle_root_hex: digest8_to_hex(&artifact.public_inputs.merkle_root),
            nullifier_hex: digest8_to_hex(&artifact.public_inputs.nullifier),
            ballot_commitment_hex: digest8_to_hex(&artifact.public_inputs.ballot_commitment),
            ciphertext_hash_hex: field4_to_hex(&artifact.public_inputs.ciphertext_hash),
            receipt_tag_hex: digest8_to_hex(&artifact.public_inputs.receipt_tag),
        },
        ml_kem_encrypted_ballot: EncryptedBallotJson {
            kem_algorithm: "ML-KEM-768 (NIST FIPS 203)".to_string(),
            aead_scheme: "SHA3-256 CTR + Encrypt-then-MAC (AAD: election_id || nullifier || ballot_commitment)"
                .to_string(),
            ml_kem_ciphertext_bytes: sealed.ml_kem_ciphertext.len(),
            ml_kem_ciphertext_hex: hex::encode(&sealed.ml_kem_ciphertext),
            encrypted_payload_hex: hex::encode(&sealed.encrypted_payload),
            mac_tag_hex: hex::encode(sealed.mac_tag),
        },
        zk_stark_proof: ZkStarkProofJson {
            proof_system: "Plonky3 Uni-STARK (True Zero-Knowledge)".to_string(),
            field: "BabyBear (p = 2^31 - 2^27 + 1, Quartic Extension EF4)".to_string(),
            hash_function: "Poseidon2-BabyBear-16 (RF=8, RP=13, S-box x^7)".to_string(),
            pcs: "HidingFriPcs + MerkleTreeHidingMmcs (4 random codewords, 28 FRI queries)"
                .to_string(),
            trace_dimensions: format!("{} rows x {} cols", TRACE_HEIGHT, VOTING_AIR_WIDTH),
            max_constraint_degree: 3,
            public_values_count: pub_idx::NUM_PUBLIC_VALUES,
            zero_knowledge_blinding: true,
            proof_size_bytes: artifact.proof_bytes.len(),
            proof_sha3_256_hex: hex::encode(proof_sha3),
            proof_bincode_hex: hex::encode(&artifact.proof_bytes),
        },
        metrics: BallotMetricsJson {
            trace_gen_ms: artifact.trace_gen_time.as_secs_f64() * 1000.0,
            stark_prove_ms: artifact.prove_time.as_secs_f64() * 1000.0,
            ml_kem_seal_ms,
            total_cast_ms,
        },
    })
}

/// Publicly verifies a `SignedBallotJson` against `ElectionConfigJson` and an optional set of
/// previously seen nullifiers. Requires ZERO secret keys and reveals ZERO private data.
pub fn verify_ballot_json(
    config: &ElectionConfigJson,
    ballot: &SignedBallotJson,
    seen_nullifiers: Option<&HashSet<String>>,
) -> BallotVerificationJson {
    let mut res = BallotVerificationJson {
        ballot_id: ballot.ballot_id.clone(),
        election_id: ballot.election_id.clone(),
        nullifier_hex: ballot.public_inputs.nullifier_hex.clone(),
        accepted: false,
        stark_proof_valid: false,
        ciphertext_binding_valid: false,
        merkle_root_matches: false,
        unique_nullifier: true,
        verify_time_ms: 0.0,
        reason: String::new(),
    };

    // 1. Check election metadata & Merkle root binding
    if ballot.election_id != config.election_id
        || ballot.public_inputs.election_id_field_hex != config.election_id_field_hex
        || ballot.public_inputs.max_choice != config.max_choice
    {
        res.reason = "Election ID or max_choice mismatch with election_config.json".to_string();
        return res;
    }

    res.merkle_root_matches =
        ballot.public_inputs.merkle_root_hex == config.voter_merkle_root_hex;
    if !res.merkle_root_matches {
        res.reason = "Voter Merkle root mismatch".to_string();
        return res;
    }

    // 2. Check double-vote registry (nullifier uniqueness)
    if let Some(seen) = seen_nullifiers {
        if seen.contains(&ballot.public_inputs.nullifier_hex) {
            res.unique_nullifier = false;
            res.reason = "DOUBLE-VOTE REJECTED: Nullifier already spent in this election".to_string();
            return res;
        }
    }

    // 3. Recompute ciphertext binding hash from the ML-KEM-768 encrypted payload
    let ml_kem_ct = match hex::decode(&ballot.ml_kem_encrypted_ballot.ml_kem_ciphertext_hex) {
        Ok(b) => b,
        Err(e) => {
            res.reason = format!("Invalid ML-KEM ciphertext hex: {e}");
            return res;
        }
    };
    let enc_payload = match hex::decode(&ballot.ml_kem_encrypted_ballot.encrypted_payload_hex) {
        Ok(b) => b,
        Err(e) => {
            res.reason = format!("Invalid encrypted payload hex: {e}");
            return res;
        }
    };
    let mac_tag = match hex::decode(&ballot.ml_kem_encrypted_ballot.mac_tag_hex) {
        Ok(b) => b,
        Err(e) => {
            res.reason = format!("Invalid MAC tag hex: {e}");
            return res;
        }
    };

    let recomputed_ct_hash = ciphertext_hash_from_bytes(&ml_kem_ct, &enc_payload, &mac_tag);
    let recomputed_ct_hex = field4_to_hex(&recomputed_ct_hash);
    res.ciphertext_binding_valid = recomputed_ct_hex == ballot.public_inputs.ciphertext_hash_hex;
    if !res.ciphertext_binding_valid {
        res.reason = "CIPHERTEXT TAMPERED: ML-KEM ciphertext hash does not match STARK public input"
            .to_string();
        return res;
    }

    // 4. Parse all 41 BabyBear public values & verify receipt_tag consistency
    let parsed_pvs = (|| -> Result<VotePublicInputs, String> {
        let election_id = field4_from_hex(&ballot.public_inputs.election_id_field_hex)?;
        let merkle_root = digest8_from_hex(&ballot.public_inputs.merkle_root_hex)?;
        let nullifier = digest8_from_hex(&ballot.public_inputs.nullifier_hex)?;
        let ballot_commitment = digest8_from_hex(&ballot.public_inputs.ballot_commitment_hex)?;
        let ciphertext_hash = field4_from_hex(&ballot.public_inputs.ciphertext_hash_hex)?;
        let receipt_tag = digest8_from_hex(&ballot.public_inputs.receipt_tag_hex)?;

        let expected_tag = hash_receipt_tag(&nullifier, &ballot_commitment, &ciphertext_hash);
        if receipt_tag != expected_tag {
            return Err("Receipt tag does not match Poseidon2(nullifier || commitment || ct_hash)"
                .to_string());
        }

        Ok(VotePublicInputs {
            election_id,
            max_choice: ballot.public_inputs.max_choice,
            merkle_root,
            nullifier,
            ballot_commitment,
            ciphertext_hash,
            receipt_tag,
        })
    })();

    let public_inputs = match parsed_pvs {
        Ok(p) => p,
        Err(e) => {
            res.reason = format!("Invalid public inputs: {e}");
            return res;
        }
    };

    // 5. Cryptographically verify the Plonky3 Zero-Knowledge STARK Proof
    let proof_bytes = match hex::decode(&ballot.zk_stark_proof.proof_bincode_hex) {
        Ok(b) => b,
        Err(e) => {
            res.reason = format!("Invalid STARK proof hex: {e}");
            return res;
        }
    };

    match verify_vote_proof_bytes(&proof_bytes, &public_inputs) {
        Ok(dur) => {
            res.verify_time_ms = dur.as_secs_f64() * 1000.0;
            res.stark_proof_valid = true;
            res.accepted = true;
            res.reason = "VALID: Plonky3 ZK-STARK verified + Unique Nullifier + ML-KEM Ciphertext Bound"
                .to_string();
        }
        Err(e) => {
            res.stark_proof_valid = false;
            res.reason = e;
        }
    }

    res
}

/// Runs the full Public Verification + ML-KEM-768 Decryption + Commitment-Audited Tally Phase
/// and builds the final `TallyReportJson`.
pub fn tally_election(
    config: &ElectionConfigJson,
    authority_secret: &AuthoritySecretJson,
    submitted_ballots: &[SignedBallotJson],
    security_attack_tests: Vec<SecurityAuditEventJson>,
) -> Result<TallyReportJson, String> {
    let dk_bytes = hex::decode(&authority_secret.ml_kem_768_dk_hex)
        .map_err(|e| format!("Invalid authority DK hex: {e}"))?;
    let election_id = field4_from_hex(&config.election_id_field_hex)?;

    let mut seen_nullifiers: HashSet<String> = HashSet::new();
    let mut verifications = Vec::with_capacity(submitted_ballots.len());
    let mut counts = vec![0usize; config.options.len()];

    let mut valid_count = 0usize;
    let mut rejected_count = 0usize;
    let mut sum_prove_ms = 0.0f64;
    let mut sum_verify_ms = 0.0f64;
    let mut sum_proof_bytes = 0usize;

    for ballot in submitted_ballots {
        let mut ver = verify_ballot_json(config, ballot, Some(&seen_nullifiers));
        if ver.accepted {
            // Decrypt ML-KEM-768 ballot & verify commitment matches STARK-proven ballot_commitment
            let ml_kem_ct = hex::decode(&ballot.ml_kem_encrypted_ballot.ml_kem_ciphertext_hex)
                .map_err(|e| format!("CT hex error: {e}"))?;
            let enc_payload = hex::decode(&ballot.ml_kem_encrypted_ballot.encrypted_payload_hex)
                .map_err(|e| format!("Payload hex error: {e}"))?;
            let mac_tag = hex::decode(&ballot.ml_kem_encrypted_ballot.mac_tag_hex)
                .map_err(|e| format!("MAC hex error: {e}"))?;
            let nullifier = digest8_from_hex(&ballot.public_inputs.nullifier_hex)?;
            let ballot_commit = digest8_from_hex(&ballot.public_inputs.ballot_commitment_hex)?;

            match open_and_audit_ballot(
                &dk_bytes,
                &ml_kem_ct,
                &enc_payload,
                &mac_tag,
                &election_id,
                &nullifier,
                &ballot_commit,
                config.max_choice,
            ) {
                Ok((vote, _nonce)) => {
                    seen_nullifiers.insert(ballot.public_inputs.nullifier_hex.clone());
                    counts[vote as usize] += 1;
                    valid_count += 1;
                    sum_prove_ms += ballot.metrics.stark_prove_ms;
                    sum_verify_ms += ver.verify_time_ms;
                    sum_proof_bytes += ballot.zk_stark_proof.proof_size_bytes;
                }
                Err(e) => {
                    ver.accepted = false;
                    ver.reason = format!("TALLY OPENING REJECTED: {e}");
                    rejected_count += 1;
                }
            }
        } else {
            rejected_count += 1;
        }
        verifications.push(ver);
    }

    let results: Vec<OptionTallyJson> = config
        .options
        .iter()
        .enumerate()
        .map(|(i, label)| {
            let v = counts[i];
            let pct = if valid_count > 0 {
                (v as f64 / valid_count as f64) * 100.0
            } else {
                0.0
            };
            OptionTallyJson {
                choice_index: i as u32,
                label: label.clone(),
                votes: v,
                percentage: (pct * 100.0).round() / 100.0,
            }
        })
        .collect();

    let winning_option = results
        .iter()
        .max_by_key(|r| r.votes)
        .map(|r| format!("{} ({} votes / {:.1}%)", r.label, r.votes, r.percentage))
        .unwrap_or_else(|| "None".to_string());

    let denom = valid_count.max(1) as f64;
    Ok(TallyReportJson {
        schema_version: SCHEMA_VERSION.to_string(),
        election_id: config.election_id.clone(),
        title: config.title.clone(),
        voter_merkle_root_hex: config.voter_merkle_root_hex.clone(),
        total_registered_voters: config.registered_voter_count,
        total_ballots_submitted: submitted_ballots.len(),
        valid_ballots_counted: valid_count,
        rejected_ballots: rejected_count,
        winning_option,
        results,
        ballot_verifications: verifications,
        security_attack_tests,
        avg_stark_prove_ms: ((sum_prove_ms / denom) * 100.0).round() / 100.0,
        avg_stark_verify_ms: ((sum_verify_ms / denom) * 100.0).round() / 100.0,
        avg_stark_proof_kb: (((sum_proof_bytes as f64 / denom) / 1024.0) * 100.0).round() / 100.0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::air::{cols, BLOCK_ROWS, VOTING_AIR_WIDTH};
    use p3_baby_bear::BabyBear;
    use p3_field::PrimeCharacteristicRing;
    use p3_uni_stark::prove;

    #[test]
    fn test_poseidon2_in_circuit_matches_official_babybear_poseidon2() {
        let secret = digest8_from_seed(b"TEST-SEC", b"alice");
        let expected_leaf = hash_identity_leaf(&secret);

        let tree = VoterMerkleTree::build(vec![expected_leaf]).unwrap();
        let proof = tree.prove(0).unwrap();
        assert!(proof.verify_off_circuit());

        let election_id = election_id_from_str("TEST-QUEST-01");
        let nonce = digest8_from_seed(b"TEST-NONCE", b"nonce-1");
        let ct_hash = ciphertext_hash_from_bytes(b"ct", b"payload", b"tag");

        let witness = VoteWitness {
            election_id,
            max_choice: 3,
            secret_key: secret,
            merkle_proof: proof,
            vote: 2,
            ballot_nonce: nonce,
            ciphertext_hash: ct_hash,
        };

        let (trace, pvs) = trace::generate_voting_trace(&witness).unwrap();
        // Check Block 0 output at row 22 equals official `hash_identity_leaf`
        let row22 = &trace.values[22 * VOTING_AIR_WIDTH..22 * VOTING_AIR_WIDTH + 8];
        assert_eq!(row22, &expected_leaf);

        // Check Block 12 output at row 406 equals official Merkle root
        let row406 = &trace.values[406 * VOTING_AIR_WIDTH..406 * VOTING_AIR_WIDTH + 8];
        assert_eq!(row406, &tree.root());
        assert_eq!(pvs.merkle_root, tree.root());
    }

    #[test]
    fn test_end_to_end_private_voting_stark_and_ml_kem() {
        let (config, auth_secret, creds) = create_election(
            "QUEST-TEST-2026",
            "Should we merge PQ-ZK Verifier?",
            "Test proposal",
            vec![
                "Reject".into(),
                "Approve".into(),
                "Abstain".into(),
            ],
            &["alice", "bob", "charlie"],
            [0x11u8; 32],
        )
        .unwrap();

        let b1 = cast_private_ballot(&config, &creds[0], 1, [0xA1u8; 32], "ballot-1").unwrap();
        let b2 = cast_private_ballot(&config, &creds[1], 1, [0xB2u8; 32], "ballot-2").unwrap();
        let b3 = cast_private_ballot(&config, &creds[2], 0, [0xC3u8; 32], "ballot-3").unwrap();

        // Simulate double-vote by Alice (same secret key, different nonce)
        let b1_dup =
            cast_private_ballot(&config, &creds[0], 0, [0xD4u8; 32], "ballot-1-double-vote")
                .unwrap();
        assert_eq!(
            b1.public_inputs.nullifier_hex, b1_dup.public_inputs.nullifier_hex,
            "Same voter in same election MUST produce identical nullifier!"
        );

        let report =
            tally_election(&config, &auth_secret, &[b1, b2, b3, b1_dup], vec![]).unwrap();
        assert_eq!(report.valid_ballots_counted, 3);
        assert_eq!(report.rejected_ballots, 1);
        assert_eq!(report.results[0].votes, 1); // Reject
        assert_eq!(report.results[1].votes, 2); // Approve
        assert_eq!(report.results[2].votes, 0); // Abstain
    }

    #[test]
    fn test_zero_knowledge_blinding_produces_distinct_proofs() {
        let (config, _auth, creds) = create_election(
            "QUEST-ZK-TEST",
            "ZK Blinding Check",
            "Verify HidingFriPcs randomness",
            vec!["No".into(), "Yes".into()],
            &["alice", "bob"],
            [0x22u8; 32],
        )
        .unwrap();

        let b_a = cast_private_ballot(&config, &creds[0], 1, [0x01u8; 32], "zk-a").unwrap();
        let b_b = cast_private_ballot(&config, &creds[0], 1, [0x02u8; 32], "zk-b").unwrap();

        assert_ne!(
            b_a.zk_stark_proof.proof_sha3_256_hex, b_b.zk_stark_proof.proof_sha3_256_hex,
            "Two proofs with distinct blinding seeds must produce distinct STARK bytes"
        );
        assert!(verify_ballot_json(&config, &b_a, None).accepted);
        assert!(verify_ballot_json(&config, &b_b, None).accepted);
    }

    #[test]
    fn test_soundness_rejects_tampered_ciphertext_and_proof() {
        let (config, _auth, creds) = create_election(
            "QUEST-TAMPER",
            "Tamper Audit",
            "Verify non-malleability",
            vec!["No".into(), "Yes".into()],
            &["alice"],
            [0x33u8; 32],
        )
        .unwrap();

        let valid = cast_private_ballot(&config, &creds[0], 1, [0x55u8; 32], "valid-1").unwrap();
        assert!(verify_ballot_json(&config, &valid, None).accepted);

        // Attack 1: Flip 1 byte in ML-KEM encrypted payload -> rejected by ciphertext binding
        let mut ct_tampered = valid.clone();
        let mut payload_bytes =
            hex::decode(&ct_tampered.ml_kem_encrypted_ballot.encrypted_payload_hex).unwrap();
        payload_bytes[0] ^= 0xFF;
        ct_tampered.ml_kem_encrypted_ballot.encrypted_payload_hex = hex::encode(payload_bytes);
        let ver_ct = verify_ballot_json(&config, &ct_tampered, None);
        assert!(!ver_ct.accepted);
        assert!(!ver_ct.ciphertext_binding_valid);

        // Attack 2: Tamper with a STARK proof byte -> rejected by Plonky3 verifier
        let mut proof_tampered = valid.clone();
        let mut p_bytes = hex::decode(&proof_tampered.zk_stark_proof.proof_bincode_hex).unwrap();
        let mid = p_bytes.len() / 2;
        p_bytes[mid] ^= 0x01;
        proof_tampered.zk_stark_proof.proof_bincode_hex = hex::encode(p_bytes);
        let ver_proof = verify_ballot_json(&config, &proof_tampered, None);
        assert!(!ver_proof.accepted);
        assert!(!ver_proof.stark_proof_valid);
    }

    #[test]
    #[should_panic(expected = "constraints not satisfied")]
    fn test_soundness_rejects_unregistered_forged_voter_merkle_proof() {
        let alice_sk = digest8_from_seed(b"SEC", b"alice");
        let mallory_sk = digest8_from_seed(b"SEC", b"mallory-attacker");
        let tree = VoterMerkleTree::build(vec![hash_identity_leaf(&alice_sk)]).unwrap();
        let alice_proof = tree.prove(0).unwrap();

        // Mallory tries to prove using Alice's Merkle path with Mallory's own secret key!
        let witness = VoteWitness {
            election_id: election_id_from_str("QUEST-FORGE"),
            max_choice: 1,
            secret_key: mallory_sk,
            merkle_proof: alice_proof,
            vote: 1,
            ballot_nonce: digest8_from_seed(b"N", b"1"),
            ciphertext_hash: ciphertext_hash_from_bytes(b"a", b"b", b"c"),
        };

        let (trace, pvs) = trace::generate_voting_trace(&witness).unwrap();
        let cfg = stark::build_zk_voting_stark_config([9u8; 32]);
        let _ = prove(&cfg, &air::PqZkVotingAir, trace, &pvs.to_field_vec());
    }

    #[test]
    #[should_panic(expected = "constraints not satisfied")]
    fn test_soundness_rejects_out_of_range_vote_choice() {
        let alice_sk = digest8_from_seed(b"SEC", b"alice");
        let tree = VoterMerkleTree::build(vec![hash_identity_leaf(&alice_sk)]).unwrap();
        let proof = tree.prove(0).unwrap();

        // Election is binary (max_choice = 1), attacker tries to inject vote = 3!
        let witness = VoteWitness {
            election_id: election_id_from_str("QUEST-RANGE"),
            max_choice: 1,
            secret_key: alice_sk,
            merkle_proof: proof,
            vote: 3, // ILLEGAL (> max_choice = 1)
            ballot_nonce: digest8_from_seed(b"N", b"2"),
            ciphertext_hash: ciphertext_hash_from_bytes(b"a", b"b", b"c"),
        };

        let (trace, pvs) = trace::generate_voting_trace(&witness).unwrap();
        let cfg = stark::build_zk_voting_stark_config([8u8; 32]);
        let _ = prove(&cfg, &air::PqZkVotingAir, trace, &pvs.to_field_vec());
    }

    #[test]
    #[should_panic(expected = "constraints not satisfied")]
    fn test_soundness_rejects_forged_nullifier_secret_swap_attack() {
        let alice_sk = digest8_from_seed(b"SEC", b"alice");
        let fake_sk = digest8_from_seed(b"SEC", b"fake-nullifier-sk");
        let tree = VoterMerkleTree::build(vec![hash_identity_leaf(&alice_sk)]).unwrap();
        let proof = tree.prove(0).unwrap();

        let witness = VoteWitness {
            election_id: election_id_from_str("QUEST-NUL-SWAP"),
            max_choice: 1,
            secret_key: alice_sk,
            merkle_proof: proof,
            vote: 1,
            ballot_nonce: digest8_from_seed(b"N", b"3"),
            ciphertext_hash: ciphertext_hash_from_bytes(b"a", b"b", b"c"),
        };

        let (mut trace, pvs) = trace::generate_voting_trace(&witness).unwrap();
        // Attacker tries to swap SECRET_KEY starting at Block 13 (row 416) to forge a new nullifier!
        let row416 = 13 * BLOCK_ROWS * VOTING_AIR_WIDTH;
        trace.values[row416 + cols::SECRET_KEY] = fake_sk[0] + BabyBear::ONE;

        let cfg = stark::build_zk_voting_stark_config([7u8; 32]);
        let _ = prove(&cfg, &air::PqZkVotingAir, trace, &pvs.to_field_vec());
    }
}
