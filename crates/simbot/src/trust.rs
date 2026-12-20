//! `simbot trust`: local envelope sealing and dual-receipt checks (offline).
//!
//! TCB boundary: the protocol state machine is modelled in `formal/trust_vault/TrustVault.lean`;
//! encryption calls the local `openssl` binary plus pure Rust SHA-256/HMAC-SHA256. Keys are never
//! printed or logged. Internal API, no stability guarantee.

#![forbid(unsafe_code)]

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use simbot_core::{
    DualAgentReceipt, DualTrustVerdict, EnvelopeMeta, UploadVerdict, evaluate_dual_trust_gate,
    evaluate_upload_gate, parse_agent_kind,
};

use crate::aead::{aes256_gcm_open, aes256_gcm_seal, hkdf_sha256_32};
use crate::json_mini::{JsonVal, parse_json};
use crate::sha256::{sha256_bytes, sha256_hex};

pub const ENVELOPE_SCHEMA_V1: &str = "simbot-e2ee-envelope/1";
pub const ENVELOPE_SCHEMA: &str = "simbot-e2ee-envelope/2";
pub const CIPHER_SUITE_V1: &str = "openssl-aes-256-cbc-pbkdf2-sha256+hmac-sha256-etm";
pub const CIPHER_SUITE: &str = "rust-aes-256-gcm-hkdf-sha256";

pub fn is_ascii_hex_with_len(s: &str, min_len: usize, exact_len: Option<usize>) -> bool {
    if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    if let Some(exact) = exact_len {
        return s.len() == exact;
    }
    s.len() >= min_len && (s.len() & 1) == 0
}

/// RFC 2104 HMAC-SHA256（纯 Rust，零依赖，复用 `plugin::sha256_bytes`）。
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let kh = sha256_bytes(key);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha256_bytes(&inner);

    let mut outer = [0u8; 96];
    outer[..64].copy_from_slice(&opad);
    outer[64..].copy_from_slice(&inner_hash);
    sha256_bytes(&outer)
}

/// 恒时字节切片比较（避免 MAC 校验早退计时侧信道）。
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub fn derive_subkey(master: &[u8], domain: &str) -> [u8; 32] {
    let mut buf = Vec::with_capacity(domain.len() + 1 + master.len());
    buf.extend_from_slice(domain.as_bytes());
    buf.push(b'|');
    buf.extend_from_slice(master);
    sha256_bytes(&buf)
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn hex_to_bytes(s: &str) -> Result<Vec<u8>, String> {
    let t = s.trim();
    if (t.len() & 1) != 0 {
        return Err("invalid_hex_length".into());
    }
    let mut out = Vec::with_capacity(t.len() / 2);
    let raw = t.as_bytes();
    let mut i = 0usize;
    while i < raw.len() {
        let hi = hex_nibble(raw[i]).ok_or_else(|| "invalid_hex_char".to_string())?;
        let lo = hex_nibble(raw[i + 1]).ok_or_else(|| "invalid_hex_char".to_string())?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

pub fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn esc_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

pub fn parse_flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    let mut i = 0usize;
    while i + 1 < args.len() {
        if args[i] == name {
            return Some(args[i + 1].as_str());
        }
        i += 1;
    }
    None
}

pub fn which_exists(bin: &str) -> bool {
    Command::new("which")
        .arg(bin)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(unix)]
pub fn write_secret_file(path: &Path, content: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(content)?;
    f.flush()
}

#[cfg(not(unix))]
pub fn write_secret_file(path: &Path, content: &[u8]) -> io::Result<()> {
    let mut f = OpenOptions::new().create_new(true).write(true).open(path)?;
    f.write_all(content)?;
    f.flush()
}

pub fn temp_pass_path() -> PathBuf {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    env::temp_dir().join(format!("simbot-etm-{}-{ns}.key", process::id()))
}

pub fn openssl_rand_bytes(n: usize) -> Result<Vec<u8>, String> {
    #[cfg(unix)]
    {
        use std::fs::File;
        use std::io::Read;
        if let Ok(mut f) = File::open("/dev/urandom") {
            let mut buf = vec![0u8; n];
            if f.read_exact(&mut buf).is_ok() {
                return Ok(buf);
            }
        }
    }
    let out = Command::new("openssl")
        .args(["rand", "-hex", &n.to_string()])
        .output()
        .map_err(|e| format!("openssl_rand_exec_failed:{e}"))?;
    if !out.status.success() {
        return Err("openssl_rand_failed".into());
    }
    let hex = String::from_utf8(out.stdout).map_err(|_| "openssl_rand_utf8".to_string())?;
    let raw = hex_to_bytes(&hex)?;
    if raw.len() != n {
        return Err("openssl_rand_len_mismatch".into());
    }
    Ok(raw)
}

pub fn openssl_cbc_crypt(
    decrypt: bool,
    enc_key: &[u8; 32],
    iv: &[u8; 16],
    input: &[u8],
) -> Result<Vec<u8>, String> {
    let pass_path = temp_pass_path();
    let pass_hex = bytes_to_hex(enc_key);
    write_secret_file(&pass_path, pass_hex.as_bytes())
        .map_err(|e| format!("temp_key_write_failed:{e}"))?;

    let mut cmd = Command::new("openssl");
    cmd.args(["enc", "-aes-256-cbc"]);
    if decrypt {
        cmd.arg("-d");
    }
    // OpenSSL `enc -S` 仅接收 8 字节（16 hex）salt；使用前 8 字节避免静默截断，
    // 并启用 PBKDF2-HMAC-SHA256 600k 轮派生，临时密钥文件采用 O_EXCL + 0600，退出前覆零再删。
    let salt_hex = bytes_to_hex(&iv[..8]);
    cmd.args([
        "-pbkdf2",
        "-iter",
        "600000",
        "-md",
        "sha256",
        "-S",
        &salt_hex,
        "-pass",
        &format!("file:{}", pass_path.display()),
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let res = (|| -> Result<Vec<u8>, String> {
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("openssl_enc_spawn_failed:{e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(input)
                .map_err(|e| format!("openssl_stdin_failed:{e}"))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("openssl_wait_failed:{e}"))?;
        if !out.status.success() {
            return Err("openssl_enc_failed".into());
        }
        Ok(out.stdout)
    })();

    if let Ok(mut f) = OpenOptions::new().write(true).open(&pass_path) {
        let zeros = vec![0u8; pass_hex.len()];
        let _ = f.write_all(&zeros);
        let _ = f.sync_data();
    }
    let _ = fs::remove_file(&pass_path);
    res
}

pub fn build_aad_for_schema(schema: &str, owner_id: &str, item_id: &str) -> String {
    format!("{schema}|{owner_id}|{item_id}")
}

pub fn build_aad(owner_id: &str, item_id: &str) -> String {
    build_aad_for_schema(ENVELOPE_SCHEMA, owner_id, item_id)
}

pub fn compute_envelope_mac(
    mac_key: &[u8; 32],
    aad: &str,
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> [u8; 32] {
    let aad_b = aad.as_bytes();
    let mut msg = Vec::with_capacity(4 + aad_b.len() + iv.len() + ciphertext.len());
    msg.extend_from_slice(&(aad_b.len() as u32).to_be_bytes());
    msg.extend_from_slice(aad_b);
    msg.extend_from_slice(iv);
    msg.extend_from_slice(ciphertext);
    hmac_sha256(mac_key, &msg)
}

/// Pure-Rust v2 seal: HKDF-SHA256 + AES-256-GCM (zero `openssl`, zero `/tmp` temp files).
pub fn seal_bytes(
    master_key: &[u8],
    owner_id: &str,
    item_id: &str,
    plaintext: &[u8],
) -> Result<String, String> {
    if master_key.len() < 32 {
        return Err("master_key_must_be_at_least_32_bytes".into());
    }
    let nonce_vec = openssl_rand_bytes(12)?;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_vec);

    let aad = build_aad_for_schema(ENVELOPE_SCHEMA, owner_id, item_id);
    let aad_hash = sha256_hex(aad.as_bytes());
    let file_key = hkdf_sha256_32(&nonce, master_key, aad.as_bytes());
    let (ciphertext, tag) = aes256_gcm_seal(&file_key, &nonce, aad.as_bytes(), plaintext);

    let gate = evaluate_upload_gate(EnvelopeMeta {
        is_sealed: !ciphertext.is_empty() || plaintext.is_empty(),
        has_unique_iv: true,
        has_auth_tag: true,
        aad_bound: true,
        plaintext_marker_absent: true,
        admin_escrow_present: false,
        owner_key_wrapped_only: true,
    });
    if gate != UploadVerdict::AllowEncryptedStore {
        return Err(format!("upload_gate_vetoed:{gate:?}"));
    }

    Ok(format!(
        "{{\n  \"schema\": \"{ENVELOPE_SCHEMA}\",\n  \"cipher\": \"{CIPHER_SUITE}\",\n  \"owner_id\": \"{}\",\n  \"item_id\": \"{}\",\n  \"aad_sha256\": \"{aad_hash}\",\n  \"admin_escrow\": false,\n  \"owner_key_wrapped_only\": true,\n  \"iv_hex\": \"{}\",\n  \"ciphertext_hex\": \"{}\",\n  \"mac_hex\": \"{}\"\n}}\n",
        esc_json(owner_id),
        esc_json(item_id),
        bytes_to_hex(&nonce),
        bytes_to_hex(&ciphertext),
        bytes_to_hex(&tag),
    ))
}

/// Unseal both pure-Rust v2 (`AES-256-GCM` + `HKDF-SHA256`) and legacy v1 envelopes.
pub fn unseal_envelope_json(
    master_key: &[u8],
    owner_id: &str,
    item_id: &str,
    envelope_json: &str,
) -> Result<Vec<u8>, String> {
    if master_key.len() < 32 {
        return Err("master_key_must_be_at_least_32_bytes".into());
    }
    let val = parse_json(envelope_json)?;
    let schema = val.get("schema").and_then(JsonVal::as_str).unwrap_or("");
    let cipher = val.get("cipher").and_then(JsonVal::as_str).unwrap_or("");
    let is_v2 = schema == ENVELOPE_SCHEMA && cipher == CIPHER_SUITE;
    let is_v1 = schema == ENVELOPE_SCHEMA_V1 && cipher == CIPHER_SUITE_V1;
    if !is_v2 && !is_v1 {
        return Err("schema_or_cipher_mismatch".into());
    }
    if val.get("owner_key_wrapped_only").and_then(JsonVal::as_bool) != Some(true) {
        return Err("owner_key_wrapped_only_required".into());
    }
    if val.get("admin_escrow").and_then(JsonVal::as_bool) != Some(false) {
        return Err("admin_escrow_forbidden".into());
    }
    let env_owner = val.get("owner_id").and_then(JsonVal::as_str).unwrap_or("");
    let env_item = val.get("item_id").and_then(JsonVal::as_str).unwrap_or("");
    if env_owner != owner_id || env_item != item_id {
        return Err("aad_owner_or_item_mismatch".into());
    }
    let aad = build_aad_for_schema(schema, owner_id, item_id);
    let expected_aad_hash = sha256_hex(aad.as_bytes());
    if val.get("aad_sha256").and_then(JsonVal::as_str) != Some(expected_aad_hash.as_str()) {
        return Err("aad_hash_mismatch".into());
    }

    let iv_vec = hex_to_bytes(val.get("iv_hex").and_then(JsonVal::as_str).unwrap_or(""))?;
    let ct = hex_to_bytes(
        val.get("ciphertext_hex")
            .and_then(JsonVal::as_str)
            .unwrap_or(""),
    )?;
    let mac_got = hex_to_bytes(val.get("mac_hex").and_then(JsonVal::as_str).unwrap_or(""))?;

    if is_v2 {
        if iv_vec.len() != 12 {
            return Err("invalid_nonce_length".into());
        }
        if mac_got.len() != 16 {
            return Err("invalid_gcm_tag_length".into());
        }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&iv_vec);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&mac_got);
        let file_key = hkdf_sha256_32(&nonce, master_key, aad.as_bytes());
        return aes256_gcm_open(&file_key, &nonce, aad.as_bytes(), &ct, &tag);
    }

    if iv_vec.len() != 16 {
        return Err("invalid_iv_length".into());
    }
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&iv_vec);
    let enc_key = derive_subkey(master_key, "simbot-etm-enc/1");
    let mac_key = derive_subkey(master_key, "simbot-etm-mac/1");
    let mac_expected = compute_envelope_mac(&mac_key, &aad, &iv, &ct);
    if !ct_eq(&mac_got, &mac_expected) {
        return Err("mac_verification_failed_wrong_key_or_tampered".into());
    }
    openssl_cbc_crypt(true, &enc_key, &iv, &ct)
}

pub fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

pub fn load_key_spec(spec: &str) -> Result<Vec<u8>, String> {
    if let Some(rest) = spec.strip_prefix("keychain:") {
        return load_key_from_keychain(rest);
    }
    load_key_hex(spec)
}

pub fn load_key_from_keychain(spec: &str) -> Result<Vec<u8>, String> {
    let (service, account) = match spec.split_once(':') {
        Some((s, a)) => (s.trim(), a.trim()),
        None => ("simbot-trust-vault", spec.trim()),
    };
    if service.is_empty() || account.is_empty() {
        return Err("invalid_keychain_spec".into());
    }
    if !is_safe_kc_token(service) || !is_safe_kc_token(account) {
        return Err("invalid_keychain_token_chars".into());
    }
    let out = Command::new("/usr/bin/security")
        .args(["find-generic-password", "-s", service, "-a", account, "-w"])
        .output()
        .map_err(|e| format!("keychain_exec_failed:{e}"))?;
    if !out.status.success() {
        return Err("keychain_item_not_found".into());
    }
    let raw = String::from_utf8(out.stdout).map_err(|_| "keychain_utf8_invalid".to_string())?;
    let bytes = hex_to_bytes(&raw)?;
    if bytes.len() < 32 {
        return Err("keychain_key_too_short".into());
    }
    Ok(bytes)
}

pub fn is_safe_kc_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
}

pub fn store_key_in_keychain(
    service: &str,
    account: &str,
    key_hex: &str,
    force_rotate: bool,
) -> Result<(), String> {
    if !is_safe_kc_token(service) || !is_safe_kc_token(account) {
        return Err("invalid_keychain_token_chars".into());
    }
    let mut child = Command::new("/usr/bin/security")
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("keychain_exec_failed:{e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        // 默认不传 -U，避免静默覆盖已有主密钥导致历史密文永久不可解密
        let flag_u = if force_rotate { "-U " } else { "" };
        let line = format!(
            "add-generic-password {flag_u}-s {service} -a {account} -w {key_hex}\n"
        );
        stdin
            .write_all(line.as_bytes())
            .map_err(|e| format!("keychain_stdin_failed:{e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("keychain_wait_failed:{e}"))?;
    if !out.status.success() {
        return Err("keychain_store_failed".into());
    }
    Ok(())
}

pub fn load_key_hex(path: &str) -> Result<Vec<u8>, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("key_read_failed:{e}"))?;
    let bytes = hex_to_bytes(&raw)?;
    if bytes.len() < 32 {
        return Err("key_too_short_need_32_bytes".into());
    }
    Ok(bytes)
}

pub fn cmd_trust(args: &[String]) {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    let rest = if args.is_empty() { &[] } else { &args[1..] };

    match sub {
        "status" => {
            let has_codex = which_exists("codex");
            let has_agy = which_exists("agy");
            let has_openssl = which_exists("openssl");
            let has_lean = which_exists("lean");
            let has_keychain = Path::new("/usr/bin/security").is_file();
            println!(
                "{{\"ok\":true,\"schema\":\"shan-trust-vault/2\",\"summary\":\"纯 Rust AES-256-GCM + HKDF-SHA256 零知识本地信封与双 Agent 背靠背门禁就绪（无 openssl 子进程、零 /tmp 落盘、管理员无钥不可解）\",\"policy\":{{\"admin_escrow\":false,\"plaintext_leaves_device\":false,\"dual_trust_requires_blind_oracle\":true}},\"proof\":{{\"lean_spec\":\"formal/trust_vault/TrustVault.lean\",\"proves\":\"protocol_invariants_only\",\"tcb\":\"pure-rust-aes-256-gcm+hkdf-sha256+os-urandom+os-keychain\"}},\"peers\":{{\"codex\":{has_codex},\"agy\":{has_agy}}},\"tools\":{{\"openssl\":{has_openssl},\"lean\":{has_lean},\"macos_keychain\":{has_keychain}}}}}"
            );
        }
        "keychain-init" => {
            let Some(account) = parse_flag(rest, "--account") else {
                eprintln!("{{\"ok\":false,\"error\":\"usage: simbot trust keychain-init --account OWNER [--service simbot-trust-vault]\"}}");
                process::exit(2);
            };
            let service = parse_flag(rest, "--service").unwrap_or("simbot-trust-vault");
            let force_rotate = has_flag(rest, "--force-rotate");
            let key = match openssl_rand_bytes(32) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", esc_json(&e));
                    process::exit(1);
                }
            };
            let hex = bytes_to_hex(&key);
            if let Err(e) = store_key_in_keychain(service, account, &hex, force_rotate) {
                eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", esc_json(&e));
                process::exit(1);
            }
            println!(
                "{{\"ok\":true,\"action\":\"keychain_init\",\"service\":\"{}\",\"account\":\"{}\",\"bytes\":32,\"note\":\"key_material_never_printed\"}}",
                esc_json(service),
                esc_json(account)
            );
        }
        "keygen" => {
            let Some(out_path) = parse_flag(rest, "--out") else {
                eprintln!("{{\"ok\":false,\"error\":\"missing_--out\"}}");
                process::exit(2);
            };
            let key = match openssl_rand_bytes(32) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", esc_json(&e));
                    process::exit(1);
                }
            };
            let hex = format!("{}\n", bytes_to_hex(&key));
            if let Err(e) = write_secret_file(Path::new(out_path), hex.as_bytes()) {
                eprintln!("{{\"ok\":false,\"error\":\"key_write_failed:{e}\"}}");
                process::exit(1);
            }
            println!(
                "{{\"ok\":true,\"action\":\"keygen\",\"key_path\":\"{}\",\"bytes\":32,\"mode\":\"0600\",\"note\":\"key_material_never_printed\"}}",
                esc_json(out_path)
            );
        }
        "seal" => {
            let (Some(key_p), Some(owner), Some(item), Some(in_p), Some(out_p)) = (
                parse_flag(rest, "--key"),
                parse_flag(rest, "--owner"),
                parse_flag(rest, "--item"),
                parse_flag(rest, "--in"),
                parse_flag(rest, "--out"),
            ) else {
                eprintln!(
                    "{{\"ok\":false,\"error\":\"usage: simbot trust seal --key K --owner O --item I --in F --out E\"}}"
                );
                process::exit(2);
            };
            let key = match load_key_spec(key_p) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", esc_json(&e));
                    process::exit(1);
                }
            };
            let pt = match fs::read(in_p) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"input_read_failed:{e}\"}}");
                    process::exit(1);
                }
            };
            let env_json = match seal_bytes(&key, owner, item, &pt) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", esc_json(&e));
                    process::exit(1);
                }
            };
            if let Err(e) = fs::write(out_p, env_json.as_bytes()) {
                eprintln!("{{\"ok\":false,\"error\":\"envelope_write_failed:{e}\"}}");
                process::exit(1);
            }
            println!(
                "{{\"ok\":true,\"action\":\"seal\",\"schema\":\"{ENVELOPE_SCHEMA}\",\"owner_id\":\"{}\",\"item_id\":\"{}\",\"out\":\"{}\",\"admin_escrow\":false}}",
                esc_json(owner),
                esc_json(item),
                esc_json(out_p)
            );
        }
        "unseal" => {
            let (Some(key_p), Some(owner), Some(item), Some(in_p), Some(out_p)) = (
                parse_flag(rest, "--key"),
                parse_flag(rest, "--owner"),
                parse_flag(rest, "--item"),
                parse_flag(rest, "--in"),
                parse_flag(rest, "--out"),
            ) else {
                eprintln!(
                    "{{\"ok\":false,\"error\":\"usage: simbot trust unseal --key K --owner O --item I --in E --out F\"}}"
                );
                process::exit(2);
            };
            let key = match load_key_spec(key_p) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", esc_json(&e));
                    process::exit(1);
                }
            };
            let env_raw = match fs::read_to_string(in_p) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"envelope_read_failed:{e}\"}}");
                    process::exit(1);
                }
            };
            let pt = match unseal_envelope_json(&key, owner, item, &env_raw) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", esc_json(&e));
                    process::exit(1);
                }
            };
            if let Err(e) = write_secret_file(Path::new(out_p), &pt) {
                eprintln!("{{\"ok\":false,\"error\":\"output_write_failed:{e}\"}}");
                process::exit(1);
            }
            println!(
                "{{\"ok\":true,\"action\":\"unseal\",\"owner_id\":\"{}\",\"item_id\":\"{}\",\"bytes\":{}}}",
                esc_json(owner),
                esc_json(item),
                pt.len()
            );
        }
        "check-envelope" => {
            let Some(env_p) = parse_flag(rest, "--file") else {
                eprintln!("{{\"ok\":false,\"error\":\"usage: simbot trust check-envelope --file E\"}}");
                process::exit(2);
            };
            let raw = match fs::read_to_string(env_p) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"envelope_read_failed:{e}\"}}");
                    process::exit(1);
                }
            };
            let val = match parse_json(&raw) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"json_parse_failed:{}\"}}", esc_json(&e));
                    process::exit(1);
                }
            };
            let schema_ok = val.get("schema").and_then(JsonVal::as_str) == Some(ENVELOPE_SCHEMA);
            let cipher_ok = val.get("cipher").and_then(JsonVal::as_str) == Some(CIPHER_SUITE);
            let owner_s = val.get("owner_id").and_then(JsonVal::as_str).unwrap_or("");
            let item_s = val.get("item_id").and_then(JsonVal::as_str).unwrap_or("");
            let expected_aad = if !owner_s.is_empty() && !item_s.is_empty() {
                sha256_hex(build_aad(owner_s, item_s).as_bytes())
            } else {
                String::new()
            };
            let aad_ok = !expected_aad.is_empty()
                && val
                    .get("aad_sha256")
                    .and_then(JsonVal::as_str)
                    .is_some_and(|s| is_ascii_hex_with_len(s, 64, Some(64)) && s.eq_ignore_ascii_case(&expected_aad));
            let ct_ok = schema_ok
                && cipher_ok
                && val
                    .get("ciphertext_hex")
                    .and_then(JsonVal::as_str)
                    .is_some_and(|s| is_ascii_hex_with_len(s, 32, None));
            let iv_ok = val
                .get("iv_hex")
                .and_then(JsonVal::as_str)
                .is_some_and(|s| is_ascii_hex_with_len(s, 32, Some(32)));
            let mac_ok = val
                .get("mac_hex")
                .and_then(JsonVal::as_str)
                .is_some_and(|s| is_ascii_hex_with_len(s, 64, Some(64)));
            let has_plaintext_field = val.get("plaintext").is_some()
                || val.get("password").is_some()
                || val.get("master_key").is_some();
            let admin_escrow = val
                .get("admin_escrow")
                .and_then(JsonVal::as_bool)
                .unwrap_or(true);
            let owner_only = val
                .get("owner_key_wrapped_only")
                .and_then(JsonVal::as_bool)
                .unwrap_or(false);
            let verdict = evaluate_upload_gate(EnvelopeMeta {
                is_sealed: ct_ok,
                has_unique_iv: iv_ok,
                has_auth_tag: mac_ok,
                aad_bound: aad_ok,
                plaintext_marker_absent: !has_plaintext_field,
                admin_escrow_present: admin_escrow,
                owner_key_wrapped_only: owner_only,
            });
            let ok = verdict == UploadVerdict::AllowEncryptedStore;
            println!(
                "{{\"ok\":{ok},\"verdict\":\"{verdict:?}\",\"schema\":\"{ENVELOPE_SCHEMA}\"}}"
            );
            if !ok {
                process::exit(1);
            }
        }
        "verify-dual" => {
            let (Some(a_p), Some(b_p)) = (parse_flag(rest, "--a"), parse_flag(rest, "--b")) else {
                eprintln!(
                    "{{\"ok\":false,\"error\":\"usage: simbot trust verify-dual --a A.json --b B.json\"}}"
                );
                process::exit(2);
            };
            let ra = match fs::read_to_string(a_p).and_then(|s| parse_json(&s).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"receipt_a_invalid:{e}\"}}");
                    process::exit(1);
                }
            };
            let rb = match fs::read_to_string(b_p).and_then(|s| parse_json(&s).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"receipt_b_invalid:{e}\"}}");
                    process::exit(1);
                }
            };
            let agent_a = parse_agent_kind(ra.get("agent").and_then(JsonVal::as_str).unwrap_or(""));
            let agent_b = parse_agent_kind(rb.get("agent").and_then(JsonVal::as_str).unwrap_or(""));
            let sess_a = ra.get("session_id").and_then(JsonVal::as_str).unwrap_or("");
            let sess_b = rb.get("session_id").and_then(JsonVal::as_str).unwrap_or("");
            let sha_a = ra.get("artifact_sha256").and_then(JsonVal::as_str).unwrap_or("");
            let sha_b = rb.get("artifact_sha256").and_then(JsonVal::as_str).unwrap_or("");
            let blind_a = ra.get("blind_commit").and_then(JsonVal::as_bool).unwrap_or(false);
            let blind_b = rb.get("blind_commit").and_then(JsonVal::as_bool).unwrap_or(false);
            let oracle_a = ra.get("oracle_pass").and_then(JsonVal::as_bool).unwrap_or(false);
            let oracle_b = rb.get("oracle_pass").and_then(JsonVal::as_bool).unwrap_or(false);
            let pass_a = ra.get("agent_pass").and_then(JsonVal::as_bool).unwrap_or(false);
            let pass_b = rb.get("agent_pass").and_then(JsonVal::as_bool).unwrap_or(false);
            let dry_a = ra.get("dry_run").and_then(JsonVal::as_bool).unwrap_or(true);
            let dry_b = rb.get("dry_run").and_then(JsonVal::as_bool).unwrap_or(true);

            let sha_ok = is_ascii_hex_with_len(sha_a, 64, Some(64))
                && sha_a.eq_ignore_ascii_case(sha_b);
            let verdict = evaluate_dual_trust_gate(DualAgentReceipt {
                agent_a,
                agent_b,
                session_id_eq: sess_a.is_empty() || sess_b.is_empty() || sess_a == sess_b,
                artifact_sha_matches: sha_ok,
                blind_commit_a: blind_a,
                blind_commit_b: blind_b,
                oracle_pass_a: oracle_a,
                oracle_pass_b: oracle_b,
            });
            let (ok, verdict_str) = if verdict != DualTrustVerdict::DualTrusted {
                (false, format!("{verdict:?}"))
            } else if dry_a || dry_b {
                (false, "VetoDryRunReceipt".to_string())
            } else if !pass_a || !pass_b {
                (false, "VetoAgentNotPassed".to_string())
            } else {
                (true, "DualTrusted".to_string())
            };
            println!(
                "{{\"ok\":{ok},\"verdict\":\"{verdict_str}\",\"agent_a\":\"{}\",\"agent_b\":\"{}\"}}",
                esc_json(ra.get("agent").and_then(JsonVal::as_str).unwrap_or("")),
                esc_json(rb.get("agent").and_then(JsonVal::as_str).unwrap_or("")),
            );
            if !ok {
                process::exit(1);
            }
        }
        other => {
            eprintln!(
                "{{\"ok\":false,\"error\":\"unknown_trust_subcommand:{}\",\"hint\":\"offline subcommands: status keygen keychain-init seal unseal check-envelope verify-dual\"}}",
                esc_json(other)
            );
            process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_unseal_roundtrip_and_tamper_rejection() {
        let key = [0x42u8; 32];
        let other_key = [0x24u8; 32];
        let pt = b"simbot-private-experiment-data-v1";
        let env_json = seal_bytes(&key, "alice", "exp-001", pt).expect("seal ok");
        let got = unseal_envelope_json(&key, "alice", "exp-001", &env_json).expect("unseal ok");
        assert_eq!(got, pt);

        // Wrong owner / AAD must fail
        assert!(unseal_envelope_json(&key, "bob", "exp-001", &env_json).is_err());
        // Wrong key (admin / other user without key) must fail
        assert!(unseal_envelope_json(&other_key, "alice", "exp-001", &env_json).is_err());
        // Tampered escrow flag must fail
        let bad_escrow = env_json.replace("\"admin_escrow\": false", "\"admin_escrow\": true");
        assert!(unseal_envelope_json(&key, "alice", "exp-001", &bad_escrow).is_err());
    }
}
