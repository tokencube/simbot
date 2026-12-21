//! Network helpers for the `simbot` CLI: HTTPS through the system `curl`, credential file
//! lookup, `doctor` and `version`. Internal API, no stability guarantee.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::{self, Command, Stdio};

use crate::json_mini::{JsonVal, parse_json};

pub const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_ORIGIN: &str = "https://simbot.io";

#[derive(Clone, Copy)]
pub struct Palette {
    pub color: bool,
}

impl Palette {
    pub fn detect() -> Self {
        if env::var_os("NO_COLOR").is_some()
            || env::var("TERM")
                .map(|t| t.eq_ignore_ascii_case("dumb"))
                .unwrap_or(false)
        {
            return Self { color: false };
        }
        if env::var_os("FORCE_COLOR").is_some() || env::var_os("CLICOLOR_FORCE").is_some() {
            return Self { color: true };
        }
        Self {
            color: io::stdout().is_terminal(),
        }
    }

    fn wrap(&self, code: &str, s: &str) -> String {
        if !self.color {
            return s.to_string();
        }
        format!("\x1b[{code}m{s}\x1b[0m")
    }

    pub fn bold(&self, s: &str) -> String {
        self.wrap("1", s)
    }
    pub fn dim(&self, s: &str) -> String {
        self.wrap("2", s)
    }
    pub fn green(&self, s: &str) -> String {
        self.wrap("32", s)
    }
    pub fn yellow(&self, s: &str) -> String {
        self.wrap("33", s)
    }
    pub fn red(&self, s: &str) -> String {
        self.wrap("31", s)
    }
    pub fn cyan(&self, s: &str) -> String {
        self.wrap("36", s)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Credential {
    pub api_key: String,
    pub project_id: String,
}

pub fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

pub fn flag_opt(args: &[String], keys: &[&str]) -> Option<String> {
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        for &k in keys {
            if a == k && i + 1 < args.len() {
                return Some(args[i + 1].clone());
            }
            if let Some(v) = a.strip_prefix(&format!("{k}=")) {
                return Some(v.to_string());
            }
        }
        i += 1;
    }
    None
}

pub fn resolve_origin(args: &[String]) -> String {
    let raw = flag_opt(args, &["--origin", "--server", "--base-url"])
        .or_else(|| env::var("SIMBOT_ORIGIN").ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_ORIGIN.to_string());
    raw.trim_end_matches('/').to_string()
}

fn default_credentials_path() -> Option<PathBuf> {
    if let Ok(ov) = env::var("SIMBOT_CREDENTIALS_FILE")
        && !ov.trim().is_empty()
    {
        return Some(PathBuf::from(ov));
    }
    let home = env::var_os("HOME").map(PathBuf::from)?;
    let primary = home.join(".simbot").join("credentials.json");
    if primary.exists() {
        return Some(primary);
    }
    let legacy = home.join(".config").join("simbot").join("credentials.json");
    if legacy.exists() {
        return Some(legacy);
    }
    Some(primary)
}

pub fn load_credential(origin: &str, cred_override: Option<&str>) -> Result<Credential, String> {
    if let Ok(env_key) = env::var("SIMBOT_API_KEY") {
        let key = env_key.trim().to_string();
        if !key.is_empty() {
            let linked = env::var("SIMBOT_ORIGIN")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_ORIGIN.to_string());
            if linked.trim_end_matches('/') != origin {
                return Err("credentials_origin_mismatch".into());
            }
            return Ok(Credential {
                api_key: key,
                project_id: env::var("SIMBOT_PROJECT_ID").unwrap_or_default(),
            });
        }
    }
    let path = cred_override
        .map(PathBuf::from)
        .or_else(default_credentials_path)
        .ok_or_else(|| "login_required".to_string())?;
    if !path.exists() {
        return Err("login_required".into());
    }
    let raw = fs::read_to_string(&path).map_err(|_| "credentials_unreadable".to_string())?;
    let val = parse_json(&raw).map_err(|_| "invalid_credentials_json".to_string())?;
    let file_origin = val
        .get("origin")
        .and_then(JsonVal::as_str)
        .unwrap_or(DEFAULT_ORIGIN)
        .trim_end_matches('/')
        .to_string();
    if file_origin != origin {
        return Err("credentials_origin_mismatch".into());
    }
    let api_key = val
        .get("api_key")
        .and_then(JsonVal::as_str)
        .unwrap_or("")
        .to_string();
    if api_key.len() < 16 {
        return Err("invalid_credentials".into());
    }
    Ok(Credential {
        api_key,
        project_id: val
            .get("project_id")
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string(),
    })
}

fn is_safe_https_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && !h.starts_with('-')
        && !h.starts_with('.')
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn is_safe_header_token(s: &str) -> bool {
    !s.is_empty() && !s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn parse_https_host_port(origin: &str) -> Result<(String, u16), String> {
    let stripped = origin
        .trim()
        .strip_prefix("https://")
        .ok_or_else(|| "https_origin_required".to_string())?;
    let trimmed = stripped.trim_end_matches('/');
    if trimmed.contains('/') {
        return Err("origin_must_not_contain_path".into());
    }
    let host_port = trimmed;
    if host_port.is_empty() {
        return Err("empty_origin_host".into());
    }
    let (h, port) = if let Some((h, p)) = host_port.split_once(':') {
        let port = p.parse::<u16>().map_err(|_| "invalid_port".to_string())?;
        if port == 0 {
            return Err("invalid_port".into());
        }
        (h, port)
    } else {
        (host_port, 443)
    };
    if !is_safe_https_host(h) {
        return Err("invalid_origin_host".into());
    }
    Ok((h.to_string(), port))
}

pub fn https_call(
    origin: &str,
    method: &str,
    path: &str,
    auth: Option<&Credential>,
    json_body: Option<&str>,
) -> Result<(u16, String), String> {
    let (host, port) = parse_https_host_port(origin)?;
    if !path.starts_with('/') || !is_safe_header_token(path) {
        return Err("invalid_request_path".into());
    }
    if !matches!(method, "GET" | "POST" | "PUT" | "DELETE" | "HEAD") {
        return Err("invalid_http_method".into());
    }
    let url = if port == 443 {
        format!("https://{host}{path}")
    } else {
        format!("https://{host}:{port}{path}")
    };
    let ua = format!("simbot-cli/{CLI_VERSION}");
    let mut cmd = Command::new("curl");
    // 原生 curl 在 macOS LibreSSL、Linux OpenSSL 与 Windows Schannel 上均强制校验 SAN 主机名与超时
    cmd.args([
        "--proto",
        "=https",
        "--tlsv1.2",
        "-sS",
        "--max-time",
        "15",
        "-o",
        "-",
        "-w",
        "\n__SIMBOT_HTTP_STATUS__:%{http_code}",
        "-X",
        method,
        "-A",
        &ua,
        "-H",
        "Accept: application/json, text/markdown;q=0.9, */*;q=0.5",
    ]);
    // 敏感 Bearer 头通过 stdin config 传递，避免出现在进程 argv（ps）中
    let mut curl_cfg = String::new();
    if let Some(c) = auth {
        if !is_safe_header_token(&c.api_key) {
            return Err("invalid_api_key_chars".into());
        }
        let escaped_key = c.api_key.replace('\\', "\\\\").replace('"', "\\\"");
        curl_cfg.push_str(&format!("header = \"Authorization: Bearer {escaped_key}\"\n"));
        if json_body.is_some() && !c.api_key.starts_with("sosa_") {
            let safe_orig = if port == 443 {
                format!("https://{host}")
            } else {
                format!("https://{host}:{port}")
            };
            curl_cfg.push_str(&format!("header = \"Origin: {safe_orig}\"\n"));
        }
    }
    if let Some(body) = json_body {
        cmd.args(["-H", "Content-Type: application/json"]);
        curl_cfg.push_str(&format!(
            "data-binary = \"{}\"\n",
            body.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\r', "")
                .replace('\n', "\\n")
        ));
    }
    cmd.args(["--config", "-", "--", &url])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| format!("spawn_curl:{e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(curl_cfg.as_bytes())
            .map_err(|e| format!("write_curl_cfg:{e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait_curl:{e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "https_failed:{}",
            err.lines().last().unwrap_or("nonzero_exit")
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let marker = "\n__SIMBOT_HTTP_STATUS__:";
    let Some(pos) = text.rfind(marker) else {
        return Err("malformed_http_response".into());
    };
    let code_s = text[pos + marker.len()..].trim();
    let status = code_s
        .parse::<u16>()
        .map_err(|_| "invalid_http_status".to_string())?;
    let body_str = text[..pos].to_string();
    Ok((status, body_str))
}

pub fn cmd_version(args: &[String]) {
    let release = option_env!("SIMBOT_RELEASE_VERSION");
    let exe_sha = env::current_exe()
        .ok()
        .and_then(|p| fs::read(p).ok())
        .map(|b| crate::sha256::sha256_hex(&b));
    if has_flag(args, "--json") {
        let mut fields = vec![
            ("version".into(), JsonVal::Str(release.unwrap_or(CLI_VERSION).into())),
            ("crate_version".into(), JsonVal::Str(CLI_VERSION.into())),
            ("engine".into(), JsonVal::Str("rust".into())),
            ("arch".into(), JsonVal::Str(host_arch().into())),
            ("unsafe_forbidden".into(), JsonVal::Bool(true)),
        ];
        if let Some(rel) = release {
            fields.push(("release".into(), JsonVal::Str(rel.into())));
        }
        if let Some(sha) = exe_sha {
            fields.push(("sha256".into(), JsonVal::Str(sha)));
        }
        let out = JsonVal::Obj(fields);
        println!("{}", out.to_json_string());
    } else {
        let p = Palette::detect();
        let display_ver = release.unwrap_or(CLI_VERSION);
        println!(
            "{} {} {}",
            p.bold("simbot"),
            p.cyan(display_ver),
            p.dim(&format!("(Rust unified · {})", host_arch()))
        );
    }
}

pub fn print_doctor_help() {
    println!(
        "Usage: simbot doctor [--origin https://HOST] [--json]\n\
         \n\
         Checks public endpoints (/api/v3/time/ntp-sync, /llms.txt, /skills/index.md, /download/manifest.json, /skills/catalog.json).\n\
         Exit codes: 0 = all checks passed, 1 = one or more checks failed, 2 = invalid origin."
    );
}

pub fn cmd_doctor(args: &[String]) {
    if has_flag(args, "--help") || has_flag(args, "-h") {
        print_doctor_help();
        return;
    }
    let origin = resolve_origin(args);
    let json_mode = has_flag(args, "--json");
    let cred_override = flag_opt(args, &["--credentials"]);
    let p = Palette::detect();

    let endpoints = [
        ("/api/v3/time/ntp-sync", "UTC clock sync"),
        ("/llms.txt", "Agent entry"),
        ("/skills/index.md", "Skills index"),
        ("/download/manifest.json", "Release manifest"),
    ];
    let mut checks: Vec<JsonVal> = Vec::new();
    let mut all_ok = true;
    let mut passed = 0usize;
    let mut total = 0usize;
    let mut human_rows: Vec<(bool, String, String)> = Vec::new();

    for (path, label) in endpoints {
        total += 1;
        let ok = matches!(https_call(&origin, "GET", path, None, None), Ok((200, _)));
        if ok {
            passed += 1;
        }
        all_ok &= ok;
        checks.push(JsonVal::Obj(vec![
            ("path".into(), JsonVal::Str(path.into())),
            ("ok".into(), JsonVal::Bool(ok)),
        ]));
        human_rows.push((ok, path.into(), label.into()));
    }

    total += 1;
    let (cat_ok, cat_count) = match https_call(&origin, "GET", "/skills/catalog.json", None, None) {
        Ok((200, body)) => match parse_json(&body) {
            Ok(v) => {
                let n = v
                    .get("skills")
                    .or_else(|| v.get("items"))
                    .and_then(JsonVal::as_arr)
                    .map(|a| a.len())
                    .or_else(|| v.as_arr().map(|a| a.len()))
                    .unwrap_or(0);
                (n > 0, n)
            }
            Err(_) => (false, 0),
        },
        _ => (false, 0),
    };
    if cat_ok {
        passed += 1;
    }
    all_ok &= cat_ok;
    checks.push(JsonVal::Obj(vec![
        ("id".into(), JsonVal::Str("skills_catalog".into())),
        ("ok".into(), JsonVal::Bool(cat_ok)),
        ("count".into(), JsonVal::Num(cat_count as f64)),
    ]));
    human_rows.push((
        cat_ok,
        "skills_catalog".into(),
        format!("{cat_count} public skills"),
    ));

    let mut bound = false;
    match load_credential(&origin, cred_override.as_deref()) {
        Ok(cred) => {
            total += 1;
            let me_ok = match https_call(&origin, "GET", "/api/v3/auth/whoami", Some(&cred), None) {
                Ok((200, body)) => parse_json(&body)
                    .ok()
                    .map(|v| {
                        v.get("authenticated").and_then(JsonVal::as_bool).unwrap_or(false)
                            || v.get("id")
                                .and_then(JsonVal::as_str)
                                .map(|s| !s.is_empty())
                                .unwrap_or(false)
                    })
                    .unwrap_or(false),
                _ => false,
            };
            bound = me_ok;
            if me_ok {
                passed += 1;
            }
            all_ok &= me_ok;
            checks.push(JsonVal::Obj(vec![
                ("id".into(), JsonVal::Str("whoami".into())),
                ("ok".into(), JsonVal::Bool(me_ok)),
            ]));
            human_rows.push((me_ok, "whoami".into(), "Identity binding".into()));
        }
        Err(e) if e == "login_required" => {}
        Err(e) => {
            total += 1;
            all_ok = false;
            checks.push(JsonVal::Obj(vec![
                ("id".into(), JsonVal::Str("binding".into())),
                ("ok".into(), JsonVal::Bool(false)),
                ("error".into(), JsonVal::Str(e.clone())),
            ]));
            human_rows.push((false, "binding".into(), e));
        }
    }

    if json_mode {
        let out = JsonVal::Obj(vec![
            ("ok".into(), JsonVal::Bool(all_ok)),
            ("origin".into(), JsonVal::Str(origin)),
            ("version".into(), JsonVal::Str(CLI_VERSION.into())),
            ("bound".into(), JsonVal::Bool(bound)),
            ("checks".into(), JsonVal::Arr(checks)),
        ]);
        println!("{}", out.to_json_string());
    } else {
        println!(
            "{} {} {}",
            p.bold("simbot"),
            p.cyan(CLI_VERSION),
            p.dim(&format!("· {origin}"))
        );
        for (ok, key, detail) in &human_rows {
            let mark = if *ok { p.green("✓") } else { p.red("✗") };
            println!("  {mark} {key:<26} {}", p.dim(detail));
        }
        if !bound {
            println!(
                "  {} {:<26} {}",
                p.yellow("○"),
                "identity",
                p.dim("not bound (optional; offline checks need no account)")
            );
        }
        println!();
        if all_ok {
            println!(
                "{} {}",
                p.green(&format!("Checked {passed}/{total} endpoints")),
                p.dim("· pass --json for machine output")
            );
        } else {
            println!(
                "{} {}",
                p.red(&format!("Doctor found issues ({passed}/{total} passed)")),
                p.dim("· pass --json for details")
            );
        }
    }
    if !all_ok {
        process::exit(1);
    }
}

pub fn host_arch() -> &'static str {
    if cfg!(all(target_os = "linux", target_arch = "arm")) {
        "armv7-musl"
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "linux-amd64"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        "linux-arm64"
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "darwin-arm64"
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        "darwin-amd64"
    } else {
        "unknown"
    }
}
