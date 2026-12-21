//! `simbot self update [--check] [--origin https://HOST]`:
//! Ed25519 + SHA-256 verified atomic single-binary self-updater.
//!
//! Security model:
//! - Pins the offline release signing public key (fingerprint SHA256:VvMjuLrkYvDSy+IZ700ZPFm0md9kBwqg4IdR07Es7aM).
//! - Verifies `SHA256SUMS` against `SHA256SUMS.sig` in namespace `datazero-simbot-release-v1`.
//! - Compares SHA-256 of the running binary against signed `expected_sha256` for exact convergence.
//! - Computes pure-Rust SHA-256 of the downloaded platform binary and rejects any mismatch before touching disk.
//! - With `--check`, performs read-only verification only and never modifies the executable.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::{self, Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json_mini::{JsonVal, parse_json};
use crate::sha256::sha256_hex;

pub const PINNED_RELEASE_PUBKEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIACefnZ4T5zm947LRQe0+IbrxMOef+4kv4YN/k7vh3sv";
pub const PINNED_RELEASE_FINGERPRINT: &str =
    "SHA256:VvMjuLrkYvDSy+IZ700ZPFm0md9kBwqg4IdR07Es7aM";
pub const RELEASE_NAMESPACE: &str = "datazero-simbot-release-v1";
pub const RELEASE_PRINCIPAL: &str = "simbot-release";

fn emit_error(code: usize, err: &str, extra: &[(&str, &str)]) -> ! {
    let mut fields = vec![
        ("ok".into(), JsonVal::Bool(false)),
        ("error".into(), JsonVal::Str(err.into())),
    ];
    for &(k, v) in extra {
        fields.push((k.into(), JsonVal::Str(v.into())));
    }
    eprintln!("{}", JsonVal::Obj(fields).to_json_string());
    process::exit(code as i32);
}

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
    let Some(rest) = u.strip_prefix("https://") else {
        return false;
    };
    !rest.is_empty()
        && !rest.contains('/')
        && u.len() <= 200
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'-'))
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

fn current_binary_sha256() -> Option<String> {
    let exe = env::current_exe().ok()?;
    let bytes = fs::read(exe).ok()?;
    Some(sha256_hex(&bytes))
}

fn curl_bytes(url: &str, max_time_s: &str) -> Result<Vec<u8>, String> {
    let out = Command::new("curl")
        .args([
            "-q",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--max-redirs",
            "0",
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
pub fn fetch_latest_version_hint(origin: &str) -> Option<(String, bool)> {
    if !is_safe_origin(origin) {
        return None;
    }
    let url = format!("{}/download/manifest.json", origin.trim_end_matches('/'));
    let raw = curl_bytes(&url, "2").ok()?;
    let txt = String::from_utf8(raw).ok()?;
    let parsed = parse_json(&txt).ok()?;
    let ver = parsed.get("latest_version")?.as_str()?;
    if !is_valid_version(ver) {
        return None;
    }
    let asset = platform_asset_name()?;
    let mut expected_sha: Option<String> = None;
    if let Some(items) = parsed
        .get("releases")
        .and_then(|r| r.get(ver))
        .and_then(JsonVal::as_arr)
    {
        for item in items {
            if item.get("name").and_then(JsonVal::as_str) == Some(asset) {
                expected_sha = item.get("sha256").and_then(JsonVal::as_str).map(String::from);
                break;
            }
        }
    }
    let update_available = match (current_binary_sha256(), expected_sha) {
        (Some(cur), Some(exp)) if exp.len() == 64 => cur != exp,
        _ => ver != env!("CARGO_PKG_VERSION"),
    };
    Some((ver.to_string(), update_available))
}

pub fn verify_ed25519_sshsig(sums_bytes: &[u8], sig_bytes: &[u8]) -> Result<(), String> {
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

pub fn parse_expected_sha256(sums_text: &str, version: &str, asset: &str) -> Result<String, String> {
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

pub fn print_self_help() {
    println!(
        "Usage: simbot self update [--check] [--origin https://HOST]\n\
         \n\
         Verifies Ed25519 SSHSIG against pinned pubkey ({PINNED_RELEASE_FINGERPRINT})\n\
         and compares current executable SHA-256 against signed SHA256SUMS.\n\
         Exit codes: 0 = verified/up-to-date/updated, 1 = network or signature failure, 2 = invalid args."
    );
}

pub fn cmd_self(args: &[String]) {
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        print_self_help();
        return;
    }
    let sub = args.first().map(String::as_str).unwrap_or("");
    if sub != "update" {
        emit_error(
            2,
            "unknown_self_subcommand",
            &[("usage", "simbot self update [--check] [--origin https://simbot.io]")],
        );
    }
    let rest = &args[1..];
    let check_only = rest.iter().any(|a| a == "--check");
    let origin = parse_flag(rest, "--origin")
        .or_else(|| env::var("SIMBOT_ORIGIN").ok())
        .unwrap_or_else(|| "https://simbot.io".to_string())
        .trim_end_matches('/')
        .to_string();
    if !is_safe_origin(&origin) {
        emit_error(2, "invalid_origin", &[("hint", "use https://<host> without path")]);
    }
    let Some(asset) = platform_asset_name() else {
        emit_error(
            1,
            "unsupported_platform",
            &[("os", env::consts::OS), ("arch", env::consts::ARCH)],
        );
    };

    let manifest_url = format!("{origin}/download/manifest.json");
    let manifest_bytes = match curl_bytes(&manifest_url, "10") {
        Ok(b) => b,
        Err(e) => emit_error(1, &e, &[("url", &manifest_url)]),
    };
    let manifest_txt = String::from_utf8_lossy(&manifest_bytes);
    let parsed = match parse_json(&manifest_txt) {
        Ok(v) => v,
        Err(e) => emit_error(1, &format!("manifest_parse_failed:{e}"), &[]),
    };
    let latest_version = parsed
        .get("latest_version")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if !is_valid_version(&latest_version) {
        emit_error(1, "invalid_latest_version", &[]);
    }

    let sums_url = format!("{origin}/install/simbot/{latest_version}/SHA256SUMS");
    let sig_url = format!("{origin}/install/simbot/{latest_version}/SHA256SUMS.sig");
    let sums_bytes = match curl_bytes(&sums_url, "10") {
        Ok(b) => b,
        Err(e) => emit_error(1, &e, &[("url", &sums_url)]),
    };
    let sig_bytes = match curl_bytes(&sig_url, "10") {
        Ok(b) => b,
        Err(e) => emit_error(1, &e, &[("url", &sig_url)]),
    };
    if let Err(e) = verify_ed25519_sshsig(&sums_bytes, &sig_bytes) {
        emit_error(1, &e, &[("pubkey", PINNED_RELEASE_FINGERPRINT)]);
    }
    let sums_text = String::from_utf8_lossy(&sums_bytes);
    let expected_sha = match parse_expected_sha256(&sums_text, &latest_version, asset) {
        Ok(h) => h,
        Err(e) => emit_error(1, &e, &[]),
    };

    let current_sha = current_binary_sha256().unwrap_or_default();
    let up_to_date = !current_sha.is_empty() && current_sha == expected_sha;
    let current_ver = option_env!("SIMBOT_RELEASE_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"));

    if check_only {
        let out = JsonVal::Obj(vec![
            ("ok".into(), JsonVal::Bool(true)),
            ("schema".into(), JsonVal::Str("simbot-self-update/1".into())),
            ("mode".into(), JsonVal::Str("check_only".into())),
            ("current_version".into(), JsonVal::Str(current_ver.into())),
            ("latest_version".into(), JsonVal::Str(latest_version)),
            ("asset".into(), JsonVal::Str(asset.into())),
            ("current_sha256".into(), JsonVal::Str(current_sha)),
            ("expected_sha256".into(), JsonVal::Str(expected_sha)),
            ("signature_verified".into(), JsonVal::Bool(true)),
            ("pubkey_fingerprint".into(), JsonVal::Str(PINNED_RELEASE_FINGERPRINT.into())),
            ("update_available".into(), JsonVal::Bool(!up_to_date)),
        ]);
        println!("{}", out.to_json_string());
        return;
    }

    if up_to_date {
        let out = JsonVal::Obj(vec![
            ("ok".into(), JsonVal::Bool(true)),
            ("schema".into(), JsonVal::Str("simbot-self-update/1".into())),
            ("mode".into(), JsonVal::Str("up_to_date".into())),
            ("latest_version".into(), JsonVal::Str(latest_version)),
            ("asset".into(), JsonVal::Str(asset.into())),
            ("sha256".into(), JsonVal::Str(current_sha)),
            ("signature_verified".into(), JsonVal::Bool(true)),
            ("pubkey_fingerprint".into(), JsonVal::Str(PINNED_RELEASE_FINGERPRINT.into())),
        ]);
        println!("{}", out.to_json_string());
        return;
    }

    let bin_url = format!("{origin}/install/simbot/{latest_version}/{asset}");
    let bin_bytes = match curl_bytes(&bin_url, "60") {
        Ok(b) => b,
        Err(e) => emit_error(1, &e, &[("url", &bin_url)]),
    };
    let actual_sha = sha256_hex(&bin_bytes);
    if actual_sha != expected_sha {
        emit_error(1, "sha256_mismatch", &[("expected", &expected_sha), ("actual", &actual_sha)]);
    }

    let exe_path: PathBuf = match env::current_exe() {
        Ok(p) => p,
        Err(e) => emit_error(1, &format!("current_exe_failed:{e}"), &[]),
    };
    let Some(parent) = exe_path.parent() else {
        emit_error(1, "exe_parent_missing", &[]);
    };
    let tmp_path = parent.join(format!(".simbot-update-{}.tmp", process::id()));
    if let Err(e) = fs::write(&tmp_path, &bin_bytes) {
        emit_error(1, &format!("write_tmp_failed:{e}"), &[]);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755));
    }

    // If installed via install.sh symlink (`~/.local/bin/simbot -> .datazero-simbot/simbot-<ver>-<sha>`),
    // stage into a freshly versioned target filename and atomically re-point the symlink so filenames stay honest.
    let mut final_path = exe_path.clone();
    let in_store = parent
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n == ".datazero-simbot")
        .unwrap_or(false);
    if in_store {
        let versioned_name = format!("simbot-{latest_version}-{actual_sha}");
        let versioned_path = parent.join(&versioned_name);
        if let Err(e) = fs::rename(&tmp_path, &versioned_path) {
            let _ = fs::remove_file(&tmp_path);
            emit_error(1, &format!("atomic_replace_failed:{e}"), &[]);
        }
        #[cfg(unix)]
        if let Some(bin_dir) = parent.parent() {
            let link_path = bin_dir.join("simbot");
            let tmp_link = bin_dir.join(format!(".simbot-link-{}.tmp", process::id()));
            let rel_target = PathBuf::from(".datazero-simbot").join(&versioned_name);
            let _ = fs::remove_file(&tmp_link);
            if std::os::unix::fs::symlink(&rel_target, &tmp_link).is_ok()
                && fs::rename(&tmp_link, &link_path).is_ok()
            {
                final_path = versioned_path;
            } else {
                let _ = fs::remove_file(&tmp_link);
                final_path = versioned_path;
            }
        } else {
            final_path = versioned_path;
        }
    } else if let Err(e) = fs::rename(&tmp_path, &exe_path) {
        let _ = fs::remove_file(&tmp_path);
        emit_error(1, &format!("atomic_replace_failed:{e}"), &[]);
    }

    let out = JsonVal::Obj(vec![
        ("ok".into(), JsonVal::Bool(true)),
        ("schema".into(), JsonVal::Str("simbot-self-update/1".into())),
        ("mode".into(), JsonVal::Str("updated".into())),
        ("latest_version".into(), JsonVal::Str(latest_version)),
        ("asset".into(), JsonVal::Str(asset.into())),
        ("sha256".into(), JsonVal::Str(actual_sha)),
        ("signature_verified".into(), JsonVal::Bool(true)),
        ("pubkey_fingerprint".into(), JsonVal::Str(PINNED_RELEASE_FINGERPRINT.into())),
        ("path".into(), JsonVal::Str(final_path.display().to_string())),
    ]);
    println!("{}", out.to_json_string());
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
        assert!(is_valid_version("2.1.0"));
        assert!(!is_valid_version("2.0"));
        assert!(is_safe_origin("https://simbot.io"));
        assert!(!is_safe_origin("https://simbot.io/bad-path"));
        assert!(!is_safe_origin("http://evil.example"));
    }
}
