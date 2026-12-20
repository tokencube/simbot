//! `simbot self update [--check] [--origin https://HOST]`:
//! Ed25519 + SHA-256 verified atomic single-binary self-updater.
//!
//! Security model:
//! - Pins the offline release signing public key (fingerprint SHA256:VvMjuLrkYvDSy+IZ700ZPFm0md9kBwqg4IdR07Es7aM).
//! - Verifies `SHA256SUMS` against `SHA256SUMS.sig` in namespace `datazero-simbot-release-v1`.
//! - Computes pure-Rust SHA-256 of the downloaded platform binary and rejects any mismatch before touching disk.
//! - With `--check`, performs read-only verification only and never modifies the executable.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::{self, Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json_mini::parse_json;
use crate::sha256::sha256_hex;

pub const PINNED_RELEASE_PUBKEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIACefnZ4T5zm947LRQe0+IbrxMOef+4kv4YN/k7vh3sv";
pub const PINNED_RELEASE_FINGERPRINT: &str =
    "SHA256:VvMjuLrkYvDSy+IZ700ZPFm0md9kBwqg4IdR07Es7aM";
pub const RELEASE_NAMESPACE: &str = "datazero-simbot-release-v1";
pub const RELEASE_PRINCIPAL: &str = "simbot-release";

fn parse_flag(args: &[String], name: &str) -> Option<String> {
    let mut i = 0usize;
    while i + 1 < args.len() {
        if args[i] == name {
            return Some(args[i + 1].clone());
        }
        i += 1;
    }
    None
}

fn is_safe_origin(u: &str) -> bool {
    (u.starts_with("https://") || u.starts_with("http://127.0.0.1"))
        && u.len() <= 200
        && u.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'/' | b'.' | b'-' | b'_'))
}

fn is_valid_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

pub fn platform_asset_name() -> Option<&'static str> {
    match (env::consts::OS, env::consts::ARCH) {
        ("macos", "aarch64") => Some("simbot-aarch64-apple-darwin"),
        ("macos", "x86_64") => Some("simbot-x86_64-apple-darwin"),
        ("linux", "x86_64") => Some("simbot-x86_64-unknown-linux-gnu"),
        ("linux", "aarch64") => Some("simbot-aarch64-unknown-linux-gnu"),
        ("linux", "riscv64") => Some("simbot-riscv64-unknown-linux-musl"),
        _ => None,
    }
}

fn curl_bytes(url: &str, max_time_s: &str) -> Result<Vec<u8>, String> {
    let out = Command::new("curl")
        .args([
            "-q",
            "--proto",
            "=https",
            "--tlsv1.2",
            "-fsS",
            "--connect-timeout",
            "5",
            "--max-time",
            max_time_s,
            url,
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("curl_exec_failed:{e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("curl_failed:{err}"));
    }
    Ok(out.stdout)
}

/// Non-blocking, read-only latest version check used by `simbot ui` to show a gentle hint.
pub fn fetch_latest_version_hint(origin: &str) -> Option<String> {
    if !is_safe_origin(origin) {
        return None;
    }
    let url = format!("{}/download/manifest.json", origin.trim_end_matches('/'));
    let raw = curl_bytes(&url, "2").ok()?;
    let txt = String::from_utf8(raw).ok()?;
    let parsed = parse_json(&txt).ok()?;
    let ver = parsed.get("latest_version")?.as_str()?;
    if is_valid_version(ver) {
        Some(ver.to_string())
    } else {
        None
    }
}

fn verify_ed25519_sshsig(sums_bytes: &[u8], sig_bytes: &[u8]) -> Result<(), String> {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let stage = env::temp_dir().join(format!("simbot-verify-{}-{nonce}", process::id()));
    fs::create_dir_all(&stage).map_err(|e| format!("mkdir_stage:{e}"))?;
    let pub_path = stage.join("allowed_signers");
    let sig_path = stage.join("SHA256SUMS.sig");
    let sums_path = stage.join("SHA256SUMS");
    let res = (|| -> Result<(), String> {
        fs::write(&pub_path, format!("{RELEASE_PRINCIPAL} {PINNED_RELEASE_PUBKEY}\n"))
            .map_err(|e| format!("write_pub:{e}"))?;
        fs::write(&sig_path, sig_bytes).map_err(|e| format!("write_sig:{e}"))?;
        fs::write(&sums_path, sums_bytes).map_err(|e| format!("write_sums:{e}"))?;
        let file = fs::File::open(&sums_path).map_err(|e| format!("open_sums:{e}"))?;
        let out = Command::new("ssh-keygen")
            .args([
                "-Y",
                "verify",
                "-f",
                &pub_path.to_string_lossy(),
                "-I",
                RELEASE_PRINCIPAL,
                "-n",
                RELEASE_NAMESPACE,
                "-s",
                &sig_path.to_string_lossy(),
            ])
            .stdin(Stdio::from(file))
            .output()
            .map_err(|e| format!("ssh_keygen_exec:{e}"))?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("invalid_ed25519_signature:{msg}"));
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&stage);
    res
}

fn parse_expected_sha256(sums_text: &str, version: &str, asset: &str) -> Result<String, String> {
    let mut lines = sums_text.lines();
    let first = lines.next().unwrap_or("").trim();
    if first != format!("{RELEASE_PRINCIPAL} {version}") {
        return Err(format!("signed_header_mismatch:{first}"));
    }
    let mut found: Option<String> = None;
    for line in lines {
        let mut parts = line.split_whitespace();
        let Some(hash) = parts.next() else { continue };
        let Some(name) = parts.next() else { continue };
        if parts.next().is_none() && name == asset {
            if hash.len() != 64 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return Err("malformed_sha256_in_sums".to_string());
            }
            if found.is_some() {
                return Err("duplicate_asset_in_sums".to_string());
            }
            found = Some(hash.to_string());
        }
    }
    found.ok_or_else(|| format!("asset_not_in_signed_sums:{asset}"))
}

pub fn cmd_self(args: &[String]) {
    let sub = args.first().map(String::as_str).unwrap_or("");
    if sub != "update" {
        eprintln!(
            "{{\"ok\":false,\"error\":\"unknown_self_subcommand\",\"usage\":\"simbot self update [--check] [--origin https://simbot.io]\"}}"
        );
        process::exit(2);
    }
    let rest = &args[1..];
    let check_only = rest.iter().any(|a| a == "--check");
    let origin = parse_flag(rest, "--origin")
        .or_else(|| env::var("SIMBOT_ORIGIN").ok())
        .unwrap_or_else(|| "https://simbot.io".to_string())
        .trim_end_matches('/')
        .to_string();
    if !is_safe_origin(&origin) {
        eprintln!("{{\"ok\":false,\"error\":\"invalid_origin\",\"hint\":\"use https://<host>\"}}");
        process::exit(2);
    }
    let Some(asset) = platform_asset_name() else {
        eprintln!(
            "{{\"ok\":false,\"error\":\"unsupported_platform\",\"os\":\"{}\",\"arch\":\"{}\"}}",
            env::consts::OS,
            env::consts::ARCH
        );
        process::exit(1);
    };

    let manifest_url = format!("{origin}/download/manifest.json");
    let manifest_bytes = match curl_bytes(&manifest_url, "10") {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{{\"ok\":false,\"error\":\"{e}\",\"url\":\"{manifest_url}\"}}");
            process::exit(1);
        }
    };
    let manifest_txt = String::from_utf8_lossy(&manifest_bytes);
    let parsed = match parse_json(&manifest_txt) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{{\"ok\":false,\"error\":\"manifest_parse_failed:{e}\"}}");
            process::exit(1);
        }
    };
    let latest_version = parsed
        .get("latest_version")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if !is_valid_version(&latest_version) {
        eprintln!("{{\"ok\":false,\"error\":\"invalid_latest_version\"}}");
        process::exit(1);
    }

    let sums_url = format!("{origin}/install/simbot/{latest_version}/SHA256SUMS");
    let sig_url = format!("{origin}/install/simbot/{latest_version}/SHA256SUMS.sig");
    let sums_bytes = match curl_bytes(&sums_url, "10") {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{{\"ok\":false,\"error\":\"{e}\",\"url\":\"{sums_url}\"}}");
            process::exit(1);
        }
    };
    let sig_bytes = match curl_bytes(&sig_url, "10") {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{{\"ok\":false,\"error\":\"{e}\",\"url\":\"{sig_url}\"}}");
            process::exit(1);
        }
    };
    if let Err(e) = verify_ed25519_sshsig(&sums_bytes, &sig_bytes) {
        eprintln!("{{\"ok\":false,\"error\":\"{e}\",\"pubkey\":\"{PINNED_RELEASE_FINGERPRINT}\"}}");
        process::exit(1);
    }
    let sums_text = String::from_utf8_lossy(&sums_bytes);
    let expected_sha = match parse_expected_sha256(&sums_text, &latest_version, asset) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("{{\"ok\":false,\"error\":\"{e}\"}}");
            process::exit(1);
        }
    };

    let current_ver = env!("CARGO_PKG_VERSION");
    if check_only {
        println!(
            "{{\"ok\":true,\"mode\":\"check_only\",\"current_version\":\"{current_ver}\",\"latest_version\":\"{latest_version}\",\"asset\":\"{asset}\",\"expected_sha256\":\"{expected_sha}\",\"signature_verified\":true,\"pubkey_fingerprint\":\"{PINNED_RELEASE_FINGERPRINT}\",\"update_available\":{}}}",
            current_ver != latest_version
        );
        return;
    }

    let bin_url = format!("{origin}/install/simbot/{latest_version}/{asset}");
    let bin_bytes = match curl_bytes(&bin_url, "60") {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{{\"ok\":false,\"error\":\"{e}\",\"url\":\"{bin_url}\"}}");
            process::exit(1);
        }
    };
    let actual_sha = sha256_hex(&bin_bytes);
    if actual_sha != expected_sha {
        eprintln!(
            "{{\"ok\":false,\"error\":\"sha256_mismatch\",\"expected\":\"{expected_sha}\",\"actual\":\"{actual_sha}\"}}"
        );
        process::exit(1);
    }

    let exe_path: PathBuf = match env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{{\"ok\":false,\"error\":\"current_exe_failed:{e}\"}}");
            process::exit(1);
        }
    };
    let Some(parent) = exe_path.parent() else {
        eprintln!("{{\"ok\":false,\"error\":\"exe_parent_missing\"}}");
        process::exit(1);
    };
    let tmp_path = parent.join(format!(".simbot-update-{}.tmp", process::id()));
    if let Err(e) = fs::write(&tmp_path, &bin_bytes) {
        eprintln!("{{\"ok\":false,\"error\":\"write_tmp_failed:{e}\"}}");
        process::exit(1);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755));
    }
    if let Err(e) = fs::rename(&tmp_path, &exe_path) {
        let _ = fs::remove_file(&tmp_path);
        eprintln!("{{\"ok\":false,\"error\":\"atomic_replace_failed:{e}\"}}");
        process::exit(1);
    }
    println!(
        "{{\"ok\":true,\"mode\":\"updated\",\"latest_version\":\"{latest_version}\",\"asset\":\"{asset}\",\"sha256\":\"{actual_sha}\",\"signature_verified\":true,\"pubkey_fingerprint\":\"{PINNED_RELEASE_FINGERPRINT}\",\"path\":\"{}\"}}",
        exe_path.display()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_signed_sha256sums_parser() {
        let sample = "simbot-release 2.0.0\n\
a1a621d24c315ecf244be46a6a121add69e4b0921fdd0270cbdd5246f527895a  simbot-aarch64-apple-darwin\n\
aa7de020482b33f6975282895aca9933c9362a77efa13a7b5aa78077a338167a  simbot-x86_64-unknown-linux-gnu\n";
        let h = parse_expected_sha256(sample, "2.0.0", "simbot-aarch64-apple-darwin").unwrap();
        assert_eq!(h, "a1a621d24c315ecf244be46a6a121add69e4b0921fdd0270cbdd5246f527895a");
        assert!(parse_expected_sha256(sample, "9.9.9", "simbot-aarch64-apple-darwin").is_err());
        assert!(parse_expected_sha256(sample, "2.0.0", "missing-bin").is_err());
        assert!(is_valid_version("2.0.0"));
        assert!(!is_valid_version("2.0"));
        assert!(is_safe_origin("https://simbot.io"));
        assert!(!is_safe_origin("http://evil.example"));
    }
}
