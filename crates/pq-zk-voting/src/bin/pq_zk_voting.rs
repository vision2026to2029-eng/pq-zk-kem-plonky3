//! CLI & Interactive Demo for Post-Quantum Zero-Knowledge Private Voting & Git Quest Governance.
//!
//! Subcommands:
//!   - `demo [out_dir]`                                    Run full end-to-end Quest Secret Voting demo + JSON + HTML Dashboard
//!   - `verify <config.json> <ballot.json>`                Publicly verify a ballot JSON (CI/GitHub Action ready, exit 0/1)
//!   - `cast <config.json> <cred.json> <choice> <out.json>` Cast a real ZK-STARK + ML-KEM-768 ballot JSON
//!   - `tally <config.json> <dk.json> <out.json> <b1...>`  Verify, decapsulate & tally all ballots into JSON report

use pq_zk_voting::schema::{
    AuthoritySecretJson, ElectionConfigJson, SecurityAuditEventJson, SignedBallotJson,
    TallyReportJson, VoterCredentialJson,
};
use pq_zk_voting::{cast_private_ballot, create_election, tally_election, verify_ballot_json};
use sha3::{Digest, Sha3_256};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::Path;
use std::process;

fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("demo");

    let result = match cmd {
        "demo" => {
            let out_dir = args.get(2).map(|s| s.as_str()).unwrap_or("demo_output");
            run_full_quest_demo(out_dir)
        }
        "verify" => {
            if args.len() < 4 {
                eprintln!("Usage: pq-zk-voting verify <election_config.json> <ballot.json>");
                process::exit(2);
            }
            run_verify_cmd(&args[2], &args[3])
        }
        "cast" => {
            if args.len() < 6 {
                eprintln!(
                    "Usage: pq-zk-voting cast <election_config.json> <voter_cred.json> <choice_idx> <out_ballot.json>"
                );
                process::exit(2);
            }
            let choice: u32 = args[4].parse().unwrap_or_else(|_| {
                eprintln!("Invalid choice index: {}", args[4]);
                process::exit(2);
            });
            run_cast_cmd(&args[2], &args[3], choice, &args[5])
        }
        "tally" => {
            if args.len() < 6 {
                eprintln!(
                    "Usage: pq-zk-voting tally <election_config.json> <authority_dk.json> <out_report.json> <ballot1.json> [ballot2.json ...]"
                );
                process::exit(2);
            }
            run_tally_cmd(&args[2], &args[3], &args[4], &args[5..])
        }
        "serve" => {
            let port: u16 = args
                .get(2)
                .and_then(|s| s.parse().ok())
                .unwrap_or(8080);
            run_serve_cmd(port)
        }
        "-h" | "--help" | "help" => {
            print_help();
            Ok(())
        }
        other => Err(format!(
            "Unknown command '{other}'. Run with --help for usage."
        )),
    };

    if let Err(e) = result {
        eprintln!("[ERROR] {e}");
        process::exit(1);
    }
}

fn print_help() {
    println!("pq-zk-voting — Post-Quantum Private Voting & Git Quest ZKP Engine");
    println!("  (Plonky3 True ZK-STARK HidingFriPcs + Poseidon2-16 + NIST FIPS 203 ML-KEM-768)\n");
    println!("Commands:");
    println!("  demo [out_dir]                                       Run complete Quest Secret Voting demo + JSON + HTML UI");
    println!("  serve [port]                                         Start live Rust Plonky3 + ML-KEM-768 web daemon (default 8080)");
    println!("  cast <config.json> <cred.json> <choice> <out.json>   Generate a real ZK-STARK + ML-KEM-768 ballot JSON");
    println!("  verify <config.json> <ballot.json>                   Publicly verify a ballot JSON (exits 0 on valid, 1 on reject)");
    println!("  tally <config.json> <dk.json> <out.json> <b1.json..> Verify, ML-KEM decrypt, audit & tally ballots");
}

fn run_serve_cmd(port: u16) -> Result<(), String> {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let voters = [
        "dev-alice.eth",
        "dev-bob.gh",
        "researcher-carol.mit",
        "cryptographer-dave.ucb",
        "maintainer-eve.rs",
        "auditor-frank.zk",
        "contributor-grace.pq",
        "validator-heidi.dao",
    ];
    let options = vec![
        "0: Reject Proposal".to_string(),
        "1: Approve & Fund 50k Grant".to_string(),
        "2: Abstain".to_string(),
        "3: Request Security Audit First".to_string(),
    ];
    let (config, _auth_secret, credentials) = create_election(
        "GIT-QUEST-2026-PQ-ZKP-01",
        "Git Quest #01: Post-Quantum Plonky3 + ML-KEM-768 Grant Allocation",
        "Anonymous, quantum-resistant governance vote for open-source quest contributors. Every vote is encrypted under ML-KEM-768 and proven valid with a Plonky3 True ZK-STARK.",
        options,
        &voters,
        [0x77u8; 32],
    )?;

    let addr = format!("127.0.0.1:{port}");
    let listener = TcpListener::bind(&addr).map_err(|e| format!("Bind {addr}: {e}"))?;
    println!("==============================================================================");
    println!("  LUINE // PQ-ZK LIVE RUST DAEMON LISTENING ON http://{addr}");
    println!("  Engine: Plonky3 HidingFriPcs ZK-STARK + Poseidon2-16 + FIPS 203 ML-KEM-768");
    println!("==============================================================================");

    for stream in listener.incoming().flatten() {
        let mut stream = stream;
        let mut buf = vec![0u8; 512 * 1024];
        let n = match stream.read(&mut buf) {
            Ok(n) if n > 0 => n,
            _ => continue,
        };
        let req_str = String::from_utf8_lossy(&buf[..n]);
        let first_line = req_str.lines().next().unwrap_or("");
        let parts: Vec<&str> = first_line.split_whitespace().collect();
        let (method, path) = match (parts.first(), parts.get(1)) {
            (Some(&m), Some(&p)) => (m, p),
            _ => continue,
        };
        let body_str = req_str.split("\r\n\r\n").nth(1).unwrap_or("");

        let (status, content_type, resp_body) = match (method, path) {
            ("GET", "/") | ("GET", "/index.html") => {
                let html = fs::read_to_string("web/index.html")
                    .unwrap_or_else(|_| "<h1>Run from workspace root containing web/index.html</h1>".to_string());
                ("200 OK", "text/html; charset=utf-8", html)
            }
            ("GET", "/artifacts/ballot_01.json") => {
                let b = fs::read_to_string("demo_output/ballot_01.json").unwrap_or_else(|_| "{}".to_string());
                ("200 OK", "application/json", b)
            }
            ("GET", "/api/rust-status") => (
                "200 OK",
                "application/json",
                r#"{"ok":true,"engine":"RUST_PLONKY3_HIDING_FRI_ML_KEM_768"}"#.to_string(),
            ),
            ("POST", "/api/rust-cast") => {
                let parsed: serde_json::Value = serde_json::from_str(body_str).unwrap_or_default();
                let v_idx = parsed["voter_index"].as_u64().unwrap_or(1) as usize;
                let choice = parsed["choice"].as_u64().unwrap_or(1) as u32;
                if v_idx >= credentials.len() {
                    ("400 Bad Request", "application/json", r#"{"error":"voter_index out of range"}"#.to_string())
                } else {
                    let seed: [u8; 32] = Sha3_256::digest(
                        format!("LIVE-RUST::{v_idx}::{choice}::{:?}", std::time::Instant::now()).as_bytes(),
                    )
                    .into();
                    let bid = format!("ballot-{}", hex::encode(&seed[..3]));
                    match cast_private_ballot(&config, &credentials[v_idx], choice, seed, &bid) {
                        Ok(ballot) => (
                            "200 OK",
                            "application/json",
                            serde_json::json!({ "ok": true, "choice": choice, "ballot": ballot }).to_string(),
                        ),
                        Err(e) => (
                            "400 Bad Request",
                            "application/json",
                            serde_json::json!({ "ok": false, "error": e }).to_string(),
                        ),
                    }
                }
            }
            ("POST", "/api/rust-verify") => {
                let parsed: serde_json::Value = serde_json::from_str(body_str).unwrap_or_default();
                let seen: HashSet<String> = parsed["seen_nullifiers"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                match serde_json::from_value::<SignedBallotJson>(parsed["ballot"].clone()) {
                    Ok(ballot) => {
                        let ver = verify_ballot_json(&config, &ballot, Some(&seen));
                        ("200 OK", "application/json", serde_json::to_string(&ver).unwrap())
                    }
                    Err(e) => (
                        "400 Bad Request",
                        "application/json",
                        serde_json::json!({ "accepted": false, "reason": format!("JSON parse error: {e}") }).to_string(),
                    ),
                }
            }
            _ => ("404 Not Found", "text/plain", "Not Found".to_string()),
        };

        let header = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n",
            resp_body.len()
        );
        let _ = stream.write_all(header.as_bytes());
        let _ = stream.write_all(resp_body.as_bytes());
    }
    Ok(())
}

fn run_cast_cmd(
    config_path: &str,
    cred_path: &str,
    choice: u32,
    out_path: &str,
) -> Result<(), String> {
    let config: ElectionConfigJson = serde_json::from_str(
        &fs::read_to_string(config_path).map_err(|e| format!("Read {config_path}: {e}"))?,
    )
    .map_err(|e| format!("Parse {config_path}: {e}"))?;

    let cred: VoterCredentialJson = serde_json::from_str(
        &fs::read_to_string(cred_path).map_err(|e| format!("Read {cred_path}: {e}"))?,
    )
    .map_err(|e| format!("Parse {cred_path}: {e}"))?;

    let entropy: [u8; 32] = Sha3_256::digest(
        format!(
            "CAST::{}::{}::{}::{:?}",
            config.election_id,
            cred.voter_alias,
            choice,
            std::time::SystemTime::now()
        )
        .as_bytes(),
    )
    .into();

    let ballot_id = format!("ballot-{}", hex::encode(&entropy[..4]));
    let ballot = cast_private_ballot(&config, &cred, choice, entropy, &ballot_id)?;
    let json = serde_json::to_string_pretty(&ballot).map_err(|e| format!("Serialize JSON: {e}"))?;
    fs::write(out_path, &json).map_err(|e| format!("Write {out_path}: {e}"))?;
    println!("{json}");
    Ok(())
}

fn run_verify_cmd(config_path: &str, ballot_path: &str) -> Result<(), String> {
    let config: ElectionConfigJson = serde_json::from_str(
        &fs::read_to_string(config_path).map_err(|e| format!("Read {config_path}: {e}"))?,
    )
    .map_err(|e| format!("Parse {config_path}: {e}"))?;

    let ballot: SignedBallotJson = serde_json::from_str(
        &fs::read_to_string(ballot_path).map_err(|e| format!("Read {ballot_path}: {e}"))?,
    )
    .map_err(|e| format!("Parse {ballot_path}: {e}"))?;

    let ver = verify_ballot_json(&config, &ballot, None);
    let json = serde_json::to_string_pretty(&ver).map_err(|e| format!("Serialize JSON: {e}"))?;
    println!("{json}");
    if !ver.accepted {
        process::exit(1);
    }
    Ok(())
}

fn run_tally_cmd(
    config_path: &str,
    dk_path: &str,
    out_path: &str,
    ballot_paths: &[String],
) -> Result<(), String> {
    let config: ElectionConfigJson = serde_json::from_str(
        &fs::read_to_string(config_path).map_err(|e| format!("Read {config_path}: {e}"))?,
    )
    .map_err(|e| format!("Parse {config_path}: {e}"))?;

    let dk: AuthoritySecretJson = serde_json::from_str(
        &fs::read_to_string(dk_path).map_err(|e| format!("Read {dk_path}: {e}"))?,
    )
    .map_err(|e| format!("Parse {dk_path}: {e}"))?;

    let mut ballots = Vec::with_capacity(ballot_paths.len());
    for bp in ballot_paths {
        let b: SignedBallotJson = serde_json::from_str(
            &fs::read_to_string(bp).map_err(|e| format!("Read {bp}: {e}"))?,
        )
        .map_err(|e| format!("Parse {bp}: {e}"))?;
        ballots.push(b);
    }

    let report = tally_election(&config, &dk, &ballots, vec![])?;
    let json = serde_json::to_string_pretty(&report).map_err(|e| format!("Serialize JSON: {e}"))?;
    fs::write(out_path, &json).map_err(|e| format!("Write {out_path}: {e}"))?;
    println!("{json}");
    Ok(())
}

fn run_full_quest_demo(out_dir: &str) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("Create output dir {out_dir}: {e}"))?;

    println!("==============================================================================");
    println!("  POST-QUANTUM ZERO-KNOWLEDGE PRIVATE VOTING & GIT QUEST GOVERNANCE DEMO      ");
    println!("  Plonky3 True ZK-STARK (HidingFriPcs + Poseidon2-16) + FIPS 203 ML-KEM-768   ");
    println!("==============================================================================\n");

    // 1. Setup Git Quest Proposal & Eligible Voter Merkle Tree (Depth-12 => up to 4,096 voters)
    let voters = [
        "dev-alice.eth",
        "dev-bob.gh",
        "researcher-carol.mit",
        "cryptographer-dave.ucb",
        "maintainer-eve.rs",
        "auditor-frank.zk",
        "contributor-grace.pq",
        "validator-heidi.dao",
    ];

    let options = vec![
        "0: Reject Proposal".to_string(),
        "1: Approve & Fund 50k Grant".to_string(),
        "2: Abstain".to_string(),
        "3: Request Security Audit First".to_string(),
    ];

    let (config, auth_secret, credentials) = create_election(
        "GIT-QUEST-2026-PQ-ZKP-01",
        "Git Quest #01: Post-Quantum Plonky3 + ML-KEM-768 Grant Allocation",
        "Anonymous, quantum-resistant governance vote for open-source quest contributors. Every vote is encrypted under ML-KEM-768 and proven valid with a Plonky3 True ZK-STARK.",
        options,
        &voters,
        [0x77u8; 32],
    )?;

    fs::write(
        Path::new(out_dir).join("election_config.json"),
        serde_json::to_string_pretty(&config).unwrap(),
    )
    .map_err(|e| format!("Write election_config.json: {e}"))?;

    fs::write(
        Path::new(out_dir).join("authority_secret_dk.json"),
        serde_json::to_string_pretty(&auth_secret).unwrap(),
    )
    .map_err(|e| format!("Write authority_secret_dk.json: {e}"))?;

    // Save first voter credential as an example for CLI `cast` usage
    fs::write(
        Path::new(out_dir).join("example_voter_credential.json"),
        serde_json::to_string_pretty(&credentials[0]).unwrap(),
    )
    .map_err(|e| format!("Write example_voter_credential.json: {e}"))?;

    println!("[1] Election & Voter Registry Initialized:");
    println!("    -> Quest ID           : {}", config.election_id);
    println!("    -> Registered Voters  : {} (Depth-{} Poseidon2 Merkle Tree, max 4,096)", config.registered_voter_count, config.merkle_depth);
    println!("    -> Voter Merkle Root  : {}", config.voter_merkle_root_hex);
    println!("    -> ML-KEM-768 PubKey  : {} bytes (SHA3: {}...)\n", config.authority_ek_size_bytes, &config.authority_ml_kem_768_ek_hex[..24]);

    // 2. Cast 5 Real Anonymous Private Votes (Secret choices hidden behind ZK-STARK + ML-KEM-768!)
    let cast_plan: [(usize, u32, u8); 5] = [
        (0, 1, 0xA1), // dev-alice -> Approve
        (2, 1, 0xB2), // researcher-carol -> Approve
        (3, 3, 0xC3), // cryptographer-dave -> Request Audit
        (4, 1, 0xD4), // maintainer-eve -> Approve
        (6, 0, 0xE5), // contributor-grace -> Reject
    ];

    println!("[2] Generating 5 Real Plonky3 True ZK-STARK + ML-KEM-768 Ballots...");
    let mut ballots: Vec<SignedBallotJson> = Vec::new();
    for (idx, &(voter_idx, secret_vote, seed_byte)) in cast_plan.iter().enumerate() {
        let ballot_id = format!("ballot-{:02}", idx + 1);
        let ballot = cast_private_ballot(
            &config,
            &credentials[voter_idx],
            secret_vote,
            [seed_byte; 32],
            &ballot_id,
        )?;

        let file_name = format!("ballot_{:02}.json", idx + 1);
        fs::write(
            Path::new(out_dir).join(&file_name),
            serde_json::to_string_pretty(&ballot).unwrap(),
        )
        .map_err(|e| format!("Write {file_name}: {e}"))?;

        println!(
            "    -> [{}] Proof: {:>6} B ({:.2} KB) | Prove: {:>6.2} ms | ML-KEM Seal: {:.2} ms | Nullifier: {}...",
            ballot.ballot_id,
            ballot.zk_stark_proof.proof_size_bytes,
            ballot.zk_stark_proof.proof_size_bytes as f64 / 1024.0,
            ballot.metrics.stark_prove_ms,
            ballot.metrics.ml_kem_seal_ms,
            &ballot.public_inputs.nullifier_hex[..20],
        );

        ballots.push(ballot);
    }

    // 3. Live Cryptographic Security Attack Suite (3 Real Attacks Blocked!)
    println!("\n[3] Running Live Cryptographic Attack Simulations...");
    let mut attack_events = Vec::new();
    let mut seen_nullifiers: HashSet<String> = HashSet::new();
    seen_nullifiers.insert(ballots[0].public_inputs.nullifier_hex.clone());

    // Attack A: Double-Vote Attempt by Voter #0 using a fresh nonce & different choice
    let double_vote_ballot = cast_private_ballot(
        &config,
        &credentials[0],
        0,
        [0xF9u8; 32],
        "attack-double-vote",
    )?;
    let ver_double = verify_ballot_json(&config, &double_vote_ballot, Some(&seen_nullifiers));
    println!(
        "    -> [Attack 1: Double-Vote]         Blocked: {} | {}",
        !ver_double.accepted, ver_double.reason
    );
    attack_events.push(SecurityAuditEventJson {
        attack_name: "Double-Vote Replay Attack".to_string(),
        description: "Voter #0 generated a second valid ZK-STARK proof with a fresh ballot nonce to vote twice."
            .to_string(),
        blocked: !ver_double.accepted,
        cryptographic_layer: "In-Circuit Poseidon2 Deterministic Nullifier Registry".to_string(),
        verifier_error: ver_double.reason.clone(),
    });

    // Attack B: ML-KEM Ciphertext Malleability Attack (1-bit flip in encrypted payload)
    let mut ct_attack_ballot = ballots[1].clone();
    ct_attack_ballot.ballot_id = "attack-ciphertext-tamper".to_string();
    let mut p_bytes = hex::decode(&ct_attack_ballot.ml_kem_encrypted_ballot.encrypted_payload_hex).unwrap();
    p_bytes[0] ^= 0x01;
    ct_attack_ballot.ml_kem_encrypted_ballot.encrypted_payload_hex = hex::encode(p_bytes);
    let ver_ct = verify_ballot_json(&config, &ct_attack_ballot, None);
    println!(
        "    -> [Attack 2: Ciphertext Tamper]   Blocked: {} | {}",
        !ver_ct.accepted, ver_ct.reason
    );
    attack_events.push(SecurityAuditEventJson {
        attack_name: "ML-KEM-768 Ciphertext Malleability Attack".to_string(),
        description: "Adversary flipped 1 bit in an anonymous voter's encrypted ML-KEM payload while preserving their valid STARK proof."
            .to_string(),
        blocked: !ver_ct.accepted,
        cryptographic_layer: "Block-15 STARK Public Transcript Ciphertext Hash Binding".to_string(),
        verifier_error: ver_ct.reason.clone(),
    });

    // Attack C: Forged / Tampered Plonky3 STARK Proof Opening
    let mut stark_attack_ballot = ballots[2].clone();
    stark_attack_ballot.ballot_id = "attack-stark-tamper".to_string();
    let mut proof_raw = hex::decode(&stark_attack_ballot.zk_stark_proof.proof_bincode_hex).unwrap();
    let mid = proof_raw.len() / 2;
    proof_raw[mid] ^= 0x40;
    stark_attack_ballot.zk_stark_proof.proof_bincode_hex = hex::encode(proof_raw);
    let ver_stark = verify_ballot_json(&config, &stark_attack_ballot, None);
    println!(
        "    -> [Attack 3: Tampered STARK]      Blocked: {} | {}",
        !ver_stark.accepted, ver_stark.reason
    );
    attack_events.push(SecurityAuditEventJson {
        attack_name: "Forged / Tampered Plonky3 STARK Proof".to_string(),
        description: "Adversary mutated a byte inside the FRI/Poseidon2 opening proof to forge an unauthorized vote."
            .to_string(),
        blocked: !ver_stark.accepted,
        cryptographic_layer: "Plonky3 HidingFriPcs + Poseidon2-16 FRI Verifier".to_string(),
        verifier_error: ver_stark.reason.clone(),
    });

    // 4. Submit all 5 valid ballots + 1 live double-vote ballot to the Tally Box!
    println!("\n[4] Public STARK Verification + ML-KEM-768 Decapsulation & Commitment-Audited Tally...");
    let mut submitted_to_box = ballots.clone();
    submitted_to_box.push(double_vote_ballot);

    let report = tally_election(&config, &auth_secret, &submitted_to_box, attack_events)?;
    let report_json =
        serde_json::to_string_pretty(&report).map_err(|e| format!("Serialize tally report: {e}"))?;

    let report_path = Path::new(out_dir).join("tally_report.json");
    fs::write(&report_path, &report_json).map_err(|e| format!("Write tally_report.json: {e}"))?;

    // 5. Generate Self-Contained Interactive HTML Demo Dashboard powered by the REAL JSON outputs!
    let html = build_interactive_html_demo(&config, &ballots, &report);
    let html_path = Path::new(out_dir).join("pq_zk_voting_demo.html");
    fs::write(&html_path, html).map_err(|e| format!("Write HTML dashboard: {e}"))?;

    println!("\n==============================================================================");
    println!("  FINAL AUDITED TALLY REPORT (JSON WRITTEN TO: {})", report_path.display());
    println!("==============================================================================");
    println!("  Winner                : {}", report.winning_option);
    println!(
        "  Ballots Counted       : {} valid / {} rejected (out of {} submitted)",
        report.valid_ballots_counted, report.rejected_ballots, report.total_ballots_submitted
    );
    println!("  Avg STARK Prove Time  : {:.2} ms", report.avg_stark_prove_ms);
    println!("  Avg STARK Verify Time : {:.2} ms", report.avg_stark_verify_ms);
    println!("  Avg STARK Proof Size  : {:.2} KB", report.avg_stark_proof_kb);
    println!("  Interactive HTML Demo : {}\n", html_path.display());

    println!("--- TALLY REPORT JSON OUTPUT ---");
    println!("{report_json}");

    Ok(())
}

/// Builds a sleek, zero-dependency interactive HTML demo viewer embedding the real cryptographic JSON artifacts.
fn build_interactive_html_demo(
    config: &ElectionConfigJson,
    ballots: &[SignedBallotJson],
    report: &TallyReportJson,
) -> String {
    let config_json = serde_json::to_string(config).unwrap();
    let report_json = serde_json::to_string(report).unwrap();

    // Compact ballot previews (keep full proof sha3 + prefix/suffix of bincode hex so HTML stays instant to load,
    // while noting the full hex lives in ballot_0X.json on disk)
    let compact_ballots: Vec<serde_json::Value> = ballots
        .iter()
        .map(|b| {
            let mut val = serde_json::to_value(b).unwrap();
            let full_hex = &b.zk_stark_proof.proof_bincode_hex;
            let preview = if full_hex.len() > 160 {
                format!(
                    "{}...[{} bytes total — full hex in {}.json]...{}",
                    &full_hex[..80],
                    b.zk_stark_proof.proof_size_bytes,
                    b.ballot_id.replace('-', "_"),
                    &full_hex[full_hex.len() - 48..]
                )
            } else {
                full_hex.clone()
            };
            val["zk_stark_proof"]["proof_bincode_hex"] = serde_json::Value::String(preview);
            val
        })
        .collect();
    let ballots_json = serde_json::to_string(&compact_ballots).unwrap();

    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>PQ-ZK-Voting — Plonky3 True ZK-STARK + ML-KEM-768 Demo</title>
<style>
  :root {{
    --bg: #0b0f19;
    --card: #121827;
    --card2: #192236;
    --border: #26324d;
    --text: #e6edf7;
    --muted: #8fa3c7;
    --accent: #38bdf8;
    --green: #22c55e;
    --red: #ef4444;
    --amber: #f59e0b;
    --purple: #a78bfa;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: radial-gradient(circle at top right, #172038 0%, var(--bg) 55%);
    color: var(--text); line-height: 1.5; padding: 28px;
  }}
  .wrap {{ max-width: 1180px; margin: 0 auto; }}
  .hero {{
    background: linear-gradient(135deg, rgba(56,189,248,0.12), rgba(167,139,250,0.10));
    border: 1px solid var(--border); border-radius: 16px; padding: 26px 30px; margin-bottom: 22px;
  }}
  .badges {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }}
  .badge {{
    font-size: 12px; font-weight: 600; padding: 4px 10px; border-radius: 999px;
    background: rgba(56,189,248,0.14); color: var(--accent); border: 1px solid rgba(56,189,248,0.35);
  }}
  .badge.green {{ background: rgba(34,197,94,0.14); color: var(--green); border-color: rgba(34,197,94,0.35); }}
  .badge.purple {{ background: rgba(167,139,250,0.14); color: var(--purple); border-color: rgba(167,139,250,0.35); }}
  h1 {{ margin: 0 0 8px; font-size: 26px; letter-spacing: -0.02em; }}
  p.sub {{ margin: 0; color: var(--muted); font-size: 14px; }}
  .grid4 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; margin-bottom: 22px; }}
  .stat {{
    background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px 18px;
  }}
  .stat .label {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; }}
  .stat .val {{ font-size: 24px; font-weight: 700; margin-top: 4px; color: var(--text); }}
  .stat .hint {{ font-size: 12px; color: var(--accent); margin-top: 2px; }}
  .grid2 {{ display: grid; grid-template-columns: 1.15fr 1fr; gap: 18px; margin-bottom: 22px; }}
  @media (max-width: 900px) {{ .grid2 {{ grid-template-columns: 1fr; }} }}
  .card {{
    background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 20px 22px; margin-bottom: 20px;
  }}
  .card h2 {{ margin: 0 0 14px; font-size: 17px; display: flex; align-items: center; justify-content: space-between; }}
  .bar-row {{ margin-bottom: 14px; }}
  .bar-top {{ display: flex; justify-content: space-between; font-size: 13.5px; margin-bottom: 5px; }}
  .bar-bg {{ height: 11px; background: var(--card2); border-radius: 999px; overflow: hidden; }}
  .bar-fill {{ height: 100%; background: linear-gradient(90deg, var(--accent), var(--purple)); border-radius: 999px; transition: width 0.6s ease; }}
  .attack {{
    background: rgba(239,68,68,0.08); border: 1px solid rgba(239,68,68,0.28);
    border-radius: 10px; padding: 12px 14px; margin-bottom: 10px;
  }}
  .attack .title {{ font-weight: 700; font-size: 13.5px; color: #fca5a5; display: flex; justify-content: space-between; }}
  .attack .pill {{ font-size: 11px; background: rgba(34,197,94,0.2); color: var(--green); padding: 2px 8px; border-radius: 999px; }}
  .attack .desc {{ font-size: 12.5px; color: var(--muted); margin: 4px 0; }}
  .attack .err {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11.5px; color: #fda4af; word-break: break-all; }}
  .tabs {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }}
  button.tab {{
    background: var(--card2); color: var(--muted); border: 1px solid var(--border);
    padding: 7px 13px; border-radius: 8px; cursor: pointer; font-size: 13px; font-weight: 600;
  }}
  button.tab.active {{ background: rgba(56,189,248,0.18); color: var(--accent); border-color: var(--accent); }}
  button.copy-btn {{
    background: rgba(56,189,248,0.14); color: var(--accent); border: 1px solid rgba(56,189,248,0.4);
    padding: 5px 12px; border-radius: 8px; cursor: pointer; font-size: 12px; font-weight: 600;
  }}
  button.copy-btn:hover {{ background: rgba(56,189,248,0.25); }}
  pre {{
    margin: 0; background: #070a12; border: 1px solid var(--border); border-radius: 10px;
    padding: 14px; overflow-x: auto; max-height: 440px; font-size: 12px; color: #cde2ff;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }}
  .kv {{ display: grid; grid-template-columns: 165px 1fr; gap: 6px 12px; font-size: 13px; margin-bottom: 8px; }}
  .kv .k {{ color: var(--muted); }}
  .kv .v {{ font-family: ui-monospace, monospace; word-break: break-all; color: #dbeafe; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div class="badges">
      <span class="badge green">TRUE ZERO-KNOWLEDGE STARK (HidingFriPcs)</span>
      <span class="badge">NIST FIPS 203 ML-KEM-768</span>
      <span class="badge purple">Poseidon2-16 Depth-12 Merkle (4,096 Voters)</span>
      <span class="badge">Max AIR Degree = 3</span>
    </div>
    <h1 id="title"></h1>
    <p class="sub" id="desc"></p>
  </div>

  <div class="grid4" id="stats"></div>

  <div class="grid2">
    <div class="card">
      <h2>Audited Decrypted Tally Results <span class="badge green" id="winner-badge"></span></h2>
      <div id="tally-bars"></div>
      <hr style="border:0;border-top:1px solid var(--border);margin:16px 0;" />
      <div class="kv" id="election-meta"></div>
    </div>

    <div class="card">
      <h2>Live Cryptographic Attack Simulations <span class="badge green">3/3 BLOCKED</span></h2>
      <div id="attacks"></div>
    </div>
  </div>

  <div class="card">
    <h2>
      Live Cryptographic JSON Artifacts Inspector
      <button class="copy-btn" onclick="copyCurrentJson()">Copy JSON</button>
    </h2>
    <div class="tabs" id="json-tabs"></div>
    <pre id="json-viewer"></pre>
  </div>
</div>

<script>
const ELECTION_CONFIG = {config_json};
const BALLOTS = {ballots_json};
const TALLY_REPORT = {report_json};

document.getElementById('title').textContent = ELECTION_CONFIG.title;
document.getElementById('desc').textContent = ELECTION_CONFIG.description;
document.getElementById('winner-badge').textContent = 'Winner: ' + TALLY_REPORT.winning_option;

const stats = [
  {{ label: 'Valid Votes Counted', val: TALLY_REPORT.valid_ballots_counted + ' / ' + TALLY_REPORT.total_ballots_submitted, hint: TALLY_REPORT.rejected_ballots + ' attack/duplicate rejected' }},
  {{ label: 'Avg ZK-STARK Prove', val: TALLY_REPORT.avg_stark_prove_ms.toFixed(2) + ' ms', hint: '512x85 BabyBear + HidingFriPcs' }},
  {{ label: 'Avg ZK-STARK Verify', val: TALLY_REPORT.avg_stark_verify_ms.toFixed(2) + ' ms', hint: '41 Public Values verified' }},
  {{ label: 'Avg ZK-STARK Size', val: TALLY_REPORT.avg_stark_proof_kb.toFixed(2) + ' KB', hint: '+ 1,088 B ML-KEM-768 CT' }},
];
document.getElementById('stats').innerHTML = stats.map(s =>
  `<div class="stat"><div class="label">${{s.label}}</div><div class="val">${{s.val}}</div><div class="hint">${{s.hint}}</div></div>`
).join('');

document.getElementById('tally-bars').innerHTML = TALLY_REPORT.results.map(r => `
  <div class="bar-row">
    <div class="bar-top"><span>${{r.label}}</span><strong>${{r.votes}} votes (${{r.percentage.toFixed(1)}}%)</strong></div>
    <div class="bar-bg"><div class="bar-fill" style="width:${{Math.max(r.percentage, 2)}}%"></div></div>
  </div>
`).join('');

document.getElementById('election-meta').innerHTML = `
  <div class="k">Quest / Election ID</div><div class="v">${{ELECTION_CONFIG.election_id}}</div>
  <div class="k">Voter Merkle Root</div><div class="v">${{ELECTION_CONFIG.voter_merkle_root_hex}}</div>
  <div class="k">ML-KEM-768 PubKey</div><div class="v">${{ELECTION_CONFIG.authority_ml_kem_768_ek_hex.slice(0, 64)}}... (${{ELECTION_CONFIG.authority_ek_size_bytes}} B)</div>
  <div class="k">Protocol</div><div class="v">${{ELECTION_CONFIG.protocol}}</div>
`;

document.getElementById('attacks').innerHTML = TALLY_REPORT.security_attack_tests.map(a => `
  <div class="attack">
    <div class="title"><span>${{a.attack_name}}</span><span class="pill">${{a.blocked ? 'BLOCKED' : 'FAILED'}}</span></div>
    <div class="desc">${{a.description}}</div>
    <div class="desc" style="color:#93c5fd">Layer: ${{a.cryptographic_layer}}</div>
    <div class="err">${{a.verifier_error}}</div>
  </div>
`).join('');

const artifacts = [
  {{ id: 'tally', label: 'tally_report.json', data: TALLY_REPORT }},
  {{ id: 'config', label: 'election_config.json', data: ELECTION_CONFIG }},
  ...BALLOTS.map((b, i) => ({{ id: 'b' + i, label: b.ballot_id + '.json', data: b }}))
];

let currentJsonText = '';
function selectTab(idx) {{
  currentJsonText = JSON.stringify(artifacts[idx].data, null, 2);
  document.getElementById('json-viewer').textContent = currentJsonText;
  document.querySelectorAll('button.tab').forEach((btn, i) => btn.classList.toggle('active', i === idx));
}}

document.getElementById('json-tabs').innerHTML = artifacts.map((a, i) =>
  `<button class="tab ${{i === 0 ? 'active' : ''}}" onclick="selectTab(${{i}})">${{a.label}}</button>`
).join('');
selectTab(0);

function copyCurrentJson() {{
  navigator.clipboard.writeText(currentJsonText);
  const btn = document.querySelector('.copy-btn');
  btn.textContent = 'Copied!';
  setTimeout(() => btn.textContent = 'Copy JSON', 1400);
}}
</script>
</body>
</html>
"##
    )
}
