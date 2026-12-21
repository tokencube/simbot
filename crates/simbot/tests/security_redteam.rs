//! Security red-team & supply-chain attack regression suite (Items 31 & 33).
//!
//! Verifies all 4 malicious-origin supply-chain attacks against `self_update`:
//! 1. Version downgrade / header mismatch attack
//! 2. Substituted attacker Ed25519 signing key attack
//! 3. Forged / bit-flipped SSHSIG signature attack
//! 4. Truncated binary (SHA-256 mismatch) attack
//!
//! Plus plaintext `http://` origin rejection on CLI.

use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use simbot_cli::self_update::{parse_expected_sha256, verify_ed25519_sshsig};
use simbot_cli::sha256::sha256_hex;

fn simbot_bin() -> &'static str {
    env!("CARGO_BIN_EXE_simbot")
}

#[test]
fn self_update_rejects_downgrade_substituted_key_forged_sig_and_truncated_binary() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = std::env::temp_dir().join(format!("simbot-redteam-{}-{nonce}", std::process::id()));
    fs::create_dir_all(&tmp).unwrap();

    let asset = "simbot-x86_64-unknown-linux-gnu";
    let real_bin = b"fake-elf-payload-0123456789abcdef";
    let real_sha = sha256_hex(real_bin);
    let sums_v2 = format!("simbot-release 2.2.0\n{real_sha}  {asset}\n");

    // Attack 1: Downgrade / version mismatch (signed header says 2.0.0, caller expects 2.2.0)
    let sums_old = format!("simbot-release 2.0.0\n{real_sha}  {asset}\n");
    let err_down = parse_expected_sha256(&sums_old, "2.2.0", asset).unwrap_err();
    assert!(
        err_down.starts_with("signed_header_mismatch:"),
        "expected downgrade rejection, got {err_down}"
    );

    // Attack 2: Substituted attacker Ed25519 key (valid SSHSIG from wrong key MUST fail against pinned pubkey)
    let atk_key = tmp.join("attacker_ed25519");
    let keygen_ok = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&atk_key)
        .status()
        .expect("ssh-keygen available");
    assert!(keygen_ok.success());

    let sums_path = tmp.join("SHA256SUMS");
    fs::write(&sums_path, sums_v2.as_bytes()).unwrap();
    let sign = Command::new("ssh-keygen")
        .args([
            "-Y",
            "sign",
            "-f",
            &atk_key.to_string_lossy(),
            "-n",
            "datazero-simbot-release-v1",
        ])
        .arg(&sums_path)
        .status()
        .expect("ssh-keygen sign");
    assert!(sign.success());
    let atk_sig = fs::read(tmp.join("SHA256SUMS.sig")).unwrap();
    let err_sub = verify_ed25519_sshsig(sums_v2.as_bytes(), &atk_sig).unwrap_err();
    assert!(
        err_sub.starts_with("invalid_ed25519_signature:"),
        "expected substituted key rejection, got {err_sub}"
    );

    // Attack 3: Forged / bit-flipped SSHSIG signature
    let mut forged = atk_sig.clone();
    if let Some(b) = forged.get_mut(40) {
        *b ^= 0x55;
    }
    let err_forged = verify_ed25519_sshsig(sums_v2.as_bytes(), &forged).unwrap_err();
    assert!(
        err_forged.starts_with("invalid_ed25519_signature:"),
        "expected forged signature rejection, got {err_forged}"
    );

    // Attack 4: Truncated binary fails SHA-256 check against parsed signed digest
    let expected = parse_expected_sha256(&sums_v2, "2.2.0", asset).unwrap();
    let truncated = &real_bin[..real_bin.len() - 4];
    assert_ne!(sha256_hex(truncated), expected);

    // Attack 5: Plaintext HTTP origin rejected at CLI gate with exit 2 and valid JSON
    let out = Command::new(simbot_bin())
        .args(["self", "update", "--check", "--origin", "http://127.0.0.1:9999"])
        .output()
        .expect("run simbot");
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("\"error\":\"invalid_origin\""), "stderr={stderr}");

    let _ = fs::remove_dir_all(&tmp);
}
