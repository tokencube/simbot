//! `simbot ui`: zero-dependency, offline-first loopback `/connect` workbench + token-protected
//! local USB serial proxy (`simbot-io/1`, `simbot-connect/1`, English default, `--lang zh` optional).
//!
//! Security & design rules:
//! - Embeds the exact open-source `/connect` UI bundle via `include_str!` (0 network dependency).
//! - Binds strictly to `127.0.0.1:<port>` (never `0.0.0.0`).
//! - All `/api/local/serial/*` endpoints enforce a per-launch 256-bit `X-Simbot-Token` AND strict
//!   loopback `Origin` validation (anti-CSRF / anti-DNS-rebinding; no `Access-Control-Allow-Origin: *`).
//! - Never auto-downloads or executes remote UI/JS bundles; optional read-only version hint only
//!   (disabled by `--offline`) pointing users to `simbot self update`.

#![forbid(unsafe_code)]

use std::env;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json_mini::{JsonVal, parse_json};
use crate::self_update::fetch_latest_version_hint;
use crate::sha256::sha256_hex;

const DEFAULT_PORT: u16 = 18420;
const MAX_HTTP_REQ: usize = 16384;
const CONNECT_HTML: &str = include_str!("../assets/connect/index.html");
const CONNECT_LLMS: &str = include_str!("../assets/connect/llms.txt");
const CONNECT_CAPS: &str = include_str!("../assets/connect/capabilities.json");
const TWIN_HTML: &str = include_str!("../assets/xiao-c5-3d-viewer.html");

static SERIAL_LOCK: Mutex<()> = Mutex::new(());

struct UiConfig {
    port: u16,
    device_url: Option<String>,
    iface: Option<String>,
    cloud_origin: String,
    lang_zh: bool,
    once_json: bool,
    offline: bool,
    rpc_verb: Option<String>,
    serial_port: Option<String>,
    session_token: String,
    latest_version_hint: Option<(String, bool)>,
}

fn generate_session_token() -> String {
    #[cfg(unix)]
    {
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            let mut buf = [0u8; 32];
            if f.read_exact(&mut buf).is_ok() {
                return sha256_hex(&buf);
            }
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seed = format!("simbot-ui-{}-{nanos}", std::process::id());
    sha256_hex(seed.as_bytes())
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

fn is_safe_url(u: &str) -> bool {
    (u.starts_with("http://") || u.starts_with("https://"))
        && u.len() <= 200
        && u.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'/' | b'.' | b'-' | b'_' | b'[' | b']'))
}

fn is_safe_iface(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn is_safe_rpc_verb(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn parse_config(args: &[String]) -> UiConfig {
    let port = parse_flag(args, "--port")
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&p| p >= 1024)
        .unwrap_or(DEFAULT_PORT);
    let device_url = parse_flag(args, "--device-url")
        .or_else(|| env::var("SIMBOT_DEVICE_URL").ok())
        .map(|s| s.trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty() && is_safe_url(s));
    let iface = parse_flag(args, "--iface")
        .or_else(|| env::var("SIMBOT_IFACE").ok())
        .filter(|s| is_safe_iface(s));
    let cloud_origin = parse_flag(args, "--origin")
        .or_else(|| env::var("SIMBOT_ORIGIN").ok())
        .unwrap_or_else(|| "https://simbot.io".to_string())
        .trim_end_matches('/')
        .to_string();
    let lang_zh = parse_flag(args, "--lang").is_some_and(|l| l.to_ascii_lowercase().starts_with("zh"));
    let once_json = args.iter().any(|a| a == "--once-json");
    let offline = args.iter().any(|a| a == "--offline");
    let rpc_verb = parse_flag(args, "--rpc");
    let serial_port = parse_flag(args, "--serial");
    let latest_version_hint = if offline || once_json || rpc_verb.is_some() {
        None
    } else {
        fetch_latest_version_hint(&cloud_origin)
    };
    UiConfig {
        port,
        device_url,
        iface,
        cloud_origin,
        lang_zh,
        once_json,
        offline,
        rpc_verb,
        serial_port,
        session_token: generate_session_token(),
        latest_version_hint,
    }
}

fn esc_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn run_short(bin: &str, args: &[&str]) -> String {
    Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn list_serial_ports() -> Vec<String> {
    let Ok(rd) = std::fs::read_dir("/dev") else {
        return Vec::new();
    };
    let mut ports = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("cu.usbmodem")
            || name.starts_with("cu.usbserial")
            || name.starts_with("ttyUSB")
            || name.starts_with("ttyACM")
        {
            ports.push(format!("/dev/{name}"));
        }
    }
    ports.sort();
    ports
}

fn extract_host(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))?;
    let host_port = rest.split('/').next()?;
    Some(host_port.split(':').next().unwrap_or(host_port))
}

fn probe_device_caps(device_url: Option<&str>, iface: Option<&str>) -> (bool, String, String, bool) {
    let Some(base) = device_url else {
        return (false, "{}".to_string(), "not_configured".to_string(), false);
    };
    let mut route_if = "unknown".to_string();
    let mut route_mismatch = false;
    if let (Some(host), Some(want_if)) = (extract_host(base), iface) {
        let route_raw = run_short("route", &["-n", "get", host]);
        for line in route_raw.lines() {
            if let Some(rest) = line.trim().strip_prefix("interface:") {
                route_if = rest.trim().to_string();
                break;
            }
        }
        route_mismatch = route_if != "unknown" && route_if != want_if;
    }
    let target = format!("{base}/api/capabilities");
    let out = if let Some(ifname) = iface {
        run_short("curl", &["-fsS", "-m", "2", "--interface", ifname, &target])
    } else {
        run_short("curl", &["-fsS", "-m", "2", &target])
    };
    if out.starts_with('{') {
        if let Ok(val) = parse_json(&out) {
            return (true, val.to_json_string(), route_if, route_mismatch);
        }
    }
    (false, "{}".to_string(), route_if, route_mismatch)
}

fn probe_ble_status(lang_zh: bool) -> (Option<bool>, String) {
    if Path::new("/usr/sbin/system_profiler").is_file() {
        let raw = run_short("/usr/sbin/system_profiler", &["SPBluetoothDataType"]);
        let powered = raw.contains("State: On") || raw.contains("Bluetooth Power: On");
        let note = if lang_zh {
            if powered {
                "本机蓝牙控制器已开启（LE 主动广播扫描需授权原生助手）"
            } else {
                "未检测到开启的蓝牙控制器"
            }
        } else if powered {
            "Host Bluetooth controller is powered on (active LE scan requires a native permissioned helper)"
        } else {
            "No powered Bluetooth controller detected"
        };
        (Some(powered), note.to_string())
    } else {
        let note = if lang_zh {
            "当前系统未内置只读蓝牙探针（状态保持 unknown）"
        } else {
            "No built-in read-only Bluetooth probe on this OS (reported as unknown)"
        };
        (None, note.to_string())
    }
}

fn probe_cloud_public_caps(origin: &str) -> (bool, String) {
    let url = format!("{origin}/api/v3/public/capabilities");
    let out = run_short("curl", &["-fsS", "-m", "3", &url]);
    if out.starts_with('{') {
        if let Ok(val) = parse_json(&out) {
            return (true, val.to_json_string());
        }
    }
    (false, "{}".to_string())
}

fn json_str_field(json: &str, key: &str) -> String {
    if let Ok(val) = parse_json(json) {
        if let Some(s) = val.get(key).and_then(|v| v.as_str()) {
            return s.to_string();
        }
    }
    "unknown".to_string()
}

fn json_bool_field(json: &str, key: &str) -> String {
    if let Ok(val) = parse_json(json) {
        if let Some(b) = val.get(key).and_then(|v| v.as_bool()) {
            return if b { "true" } else { "false" }.to_string();
        }
    }
    "unknown".to_string()
}

fn build_capabilities_json(cfg: &UiConfig, include_session_token: bool) -> String {
    let ports = list_serial_ports();
    let (dev_online, dev_caps, route_if, route_mismatch) =
        probe_device_caps(cfg.device_url.as_deref(), cfg.iface.as_deref());
    let (ble_on, ble_note) = probe_ble_status(cfg.lang_zh);
    let has_codex = !run_short("which", &["codex"]).is_empty();
    let has_agy = !run_short("which", &["agy"]).is_empty();
    let has_lean = !run_short("which", &["lean"]).is_empty();

    let mut attention = Vec::new();
    if route_mismatch {
        let want = cfg.iface.as_deref().unwrap_or("expected");
        attention.push(format!(
            "\"{}\"",
            esc_json(&if cfg.lang_zh {
                format!("路由偏移：目标设备当前走 {route_if} 而非 {want}")
            } else {
                format!("Route drift: target host routes via {route_if} instead of {want}")
            })
        ));
    }
    if cfg.device_url.is_some() && !dev_online {
        attention.push(format!(
            "\"{}\"",
            esc_json(if cfg.lang_zh {
                "已配置设备 URL 暂未响应"
            } else {
                "Configured device URL did not respond"
            })
        ));
    }

    let summary = if cfg.lang_zh {
        if dev_online {
            format!("一切正常：设备在线，发现 {} 个 USB 串口", ports.len())
        } else if !ports.is_empty() {
            format!("已发现 {} 个 USB 串口（本机代理就绪）", ports.len())
        } else {
            "本机 simbot ui 就绪（离线内嵌），暂未连接设备".to_string()
        }
    } else if dev_online {
        format!("Ready: device online, {} USB serial port(s) detected", ports.len())
    } else if !ports.is_empty() {
        format!("Local proxy ready: {} USB serial port(s) detected", ports.len())
    } else {
        "Offline-ready workbench: no external USB device attached".to_string()
    };

    let ports_json = ports
        .iter()
        .map(|p| format!("\"{}\"", esc_json(p)))
        .collect::<Vec<_>>()
        .join(",");
    let ble_val = match ble_on {
        Some(true) => "true",
        Some(false) => "false",
        None => "null",
    };
    let dev_url_json = cfg
        .device_url
        .as_deref()
        .map(|u| format!("\"{}\"", esc_json(u)))
        .unwrap_or_else(|| "null".to_string());
    let latest_ver_json = cfg
        .latest_version_hint
        .as_ref()
        .map(|(v, _)| format!("\"{}\"", esc_json(v)))
        .unwrap_or_else(|| "null".to_string());
    let current_ver = crate::style::display_version();
    let update_available = cfg
        .latest_version_hint
        .as_ref()
        .is_some_and(|(_, avail)| *avail);
    let token_field = if include_session_token {
        format!(",\"session_token\":\"{}\"", esc_json(&cfg.session_token))
    } else {
        String::new()
    };

    format!(
        "{{\"ok\":true,\"schema\":\"simbot-io/1\",\"connect_schema\":\"simbot-connect/1\",\"service\":\"simbot-ui\",\"version\":\"{current_ver}\",\"offline\":{},\"read_only_default\":true,\"lang\":\"{}\",\"summary\":\"{}\",\"latest_version\":{latest_ver_json},\"update_available\":{update_available}{token_field},\"device\":{{\"url\":{dev_url_json},\"online\":{dev_online},\"route_iface\":\"{}\",\"route_mismatch\":{route_mismatch},\"capabilities\":{dev_caps}}},\"serial_ports\":[{ports_json}],\"ble\":{{\"controller_on\":{ble_val},\"note\":\"{}\"}},\"trust\":{{\"admin_escrow\":false,\"codex\":{has_codex},\"agy\":{has_agy},\"lean\":{has_lean}}},\"attention\":[{}]}}",
        cfg.offline,
        if cfg.lang_zh { "zh-CN" } else { "en" },
        esc_json(&summary),
        esc_json(&route_if),
        esc_json(&ble_note),
        attention.join(","),
    )
}

fn build_drift_json(cfg: &UiConfig) -> String {
    let ports = list_serial_ports();
    let (dev_online, dev_caps, route_if, route_mismatch) =
        probe_device_caps(cfg.device_url.as_deref(), cfg.iface.as_deref());
    let (cloud_ok, cloud_caps) = if cfg.offline {
        (false, "{}".to_string())
    } else {
        probe_cloud_public_caps(&cfg.cloud_origin)
    };

    let fw_local = if dev_online { json_str_field(&dev_caps, "firmware") } else { "unknown".to_string() };
    let rev_local = if dev_online { json_str_field(&dev_caps, "board_rev") } else { "unknown".to_string() };
    let active_local = if dev_online { json_str_field(&dev_caps, "active") } else { "unknown".to_string() };
    let ble_local = if dev_online { json_bool_field(&dev_caps, "ble_running") } else { "unknown".to_string() };
    let zb_local = if dev_online { json_bool_field(&dev_caps, "ieee154_running") } else { "unknown".to_string() };
    let schema_local = if dev_online { json_str_field(&dev_caps, "schema") } else { "unknown".to_string() };
    let schema_cloud = if cloud_ok { json_str_field(&cloud_caps, "schema") } else { "unknown".to_string() };

    let row = |field: &str, local: &str, cloud: &str, status: &str| -> String {
        format!(
            "{{\"field\":\"{}\",\"local\":\"{}\",\"cloud\":\"{}\",\"status\":\"{}\"}}",
            esc_json(field),
            esc_json(local),
            esc_json(cloud),
            esc_json(status)
        )
    };

    let schema_status = if schema_local == "unknown" || schema_cloud == "unknown" {
        "unknown"
    } else if schema_local == schema_cloud {
        "matched"
    } else {
        "drift"
    };
    let route_status = if route_mismatch {
        "drift"
    } else if cfg.iface.is_some() && route_if != "unknown" {
        "matched"
    } else {
        "unknown"
    };

    let rows = [
        row("api_schema", &schema_local, &schema_cloud, schema_status),
        row("firmware", &fw_local, "unknown (auth required)", "unknown"),
        row("board_rev", &rev_local, "unknown (auth required)", "unknown"),
        row("radio_mode", &active_local, "unknown (local runtime)", "unknown"),
        row("ble_running", &ble_local, "unknown", "unknown"),
        row("ieee154_running", &zb_local, "unknown", "unknown"),
        row("device_route", &route_if, cfg.iface.as_deref().unwrap_or("unspecified"), route_status),
        row(
            "usb_serial",
            &if ports.is_empty() { "none".to_string() } else { ports.join(",") },
            "local-only",
            if ports.is_empty() { "unknown" } else { "matched" },
        ),
    ]
    .join(",");

    let note = if cfg.device_url.is_none() {
        "No --device-url configured; pass --device-url http://<host> (and optional --iface <ifname>) for live board-vs-cloud comparison."
    } else if !dev_online {
        "Device URL did not respond; unmeasured fields remain unknown (never faked as matched)."
    } else {
        "Compared live device /api/capabilities against public cloud metadata; private device records require login."
    };

    format!(
        "{{\"ok\":true,\"schema\":\"simbot-board-cloud-drift/1\",\"board_online\":{dev_online},\"cloud_online\":{cloud_ok},\"board_firmware\":\"{}\",\"checked_at\":\"live\",\"rows\":[{rows}],\"note\":\"{}\"}}",
        esc_json(&fw_local),
        esc_json(note),
    )
}

#[cfg(unix)]
fn run_local_serial_rpc(port: &str, verb: &str) -> Result<String, String> {
    let _guard = SERIAL_LOCK.lock().map_err(|_| "serial_lock_poisoned".to_string())?;
    let script = r#"
import os, sys, time, select, json, termios
port, verb = sys.argv[1], sys.argv[2]
fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
try:
    attrs = termios.tcgetattr(fd)
    attrs[0] = 0; attrs[1] = 0; attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL; attrs[3] = 0
    attrs[4] = attrs[5] = termios.B115200
    termios.tcsetattr(fd, termios.TCSANOW, attrs)
    drain_end = time.time() + 0.15
    while time.time() < drain_end:
        r, _, _ = select.select([fd], [], [], 0.05)
        if not r: break
        try: os.read(fd, 4096)
        except BlockingIOError: break
    os.write(fd, f"RPC {verb}\n".encode("ascii"))
    buf = b""
    deadline = time.time() + 3.2
    while time.time() < deadline:
        r, _, _ = select.select([fd], [], [], 0.15)
        if r:
            try: buf += os.read(fd, 8192)
            except BlockingIOError: pass
            while b"\n" in buf:
                raw_line, buf = buf.split(b"\n", 1)
                line = raw_line.decode("utf-8", "replace").strip()
                if line.startswith("{") and line.endswith("}") and '"simbot-c5-rpc/1"' in line:
                    obj = json.loads(line)
                    print(json.dumps(obj, separators=(",", ":")))
                    sys.exit(0)
    sys.stderr.write("rpc_timeout")
    sys.exit(1)
finally:
    os.close(fd)
"#;
    let out = Command::new("python3")
        .args(["-c", script, port, verb])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("serial_helper_exec_failed:{e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() { "serial_rpc_failed".to_string() } else { err });
    }
    let body = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if body.starts_with('{') && parse_json(&body).is_ok() {
        Ok(body)
    } else {
        Err("invalid_device_json".to_string())
    }
}

#[cfg(not(unix))]
fn run_local_serial_rpc(_port: &str, _verb: &str) -> Result<String, String> {
    let _guard = SERIAL_LOCK.lock().map_err(|_| "serial_lock_poisoned".to_string())?;
    Err("local_serial_proxy_unix_only_use_web_serial".to_string())
}

struct ParsedHttp<'a> {
    method: &'a str,
    path: &'a str,
    headers: &'a str,
    body: &'a str,
}

fn parse_http_request(req: &str) -> ParsedHttp<'_> {
    let (head, body) = req
        .split_once("\r\n\r\n")
        .or_else(|| req.split_once("\n\n"))
        .unwrap_or((req, ""));
    let first = head.lines().next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");
    let path = target.split('?').next().unwrap_or("/");
    ParsedHttp {
        method,
        path,
        headers: head,
        body,
    }
}

fn header_value<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    for line in headers.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim());
            }
        }
    }
    None
}

fn is_allowed_loopback_origin(origin: Option<&str>, port: u16) -> bool {
    let Some(orig) = origin else {
        return true;
    };
    orig == format!("http://127.0.0.1:{port}") || orig == format!("http://localhost:{port}")
}

fn is_allowed_loopback_host(host: Option<&str>, port: u16) -> bool {
    let Some(h) = host else {
        return true;
    };
    let h_lc = h.trim().to_ascii_lowercase();
    h_lc == format!("127.0.0.1:{port}")
        || h_lc == format!("localhost:{port}")
        || h_lc == "127.0.0.1"
        || h_lc == "localhost"
}

fn is_authorized_local_api(req: &ParsedHttp<'_>, cfg: &UiConfig) -> bool {
    if !is_allowed_loopback_host(header_value(req.headers, "Host"), cfg.port) {
        return false;
    }
    if !is_allowed_loopback_origin(header_value(req.headers, "Origin"), cfg.port) {
        return false;
    }
    header_value(req.headers, "X-Simbot-Token") == Some(cfg.session_token.as_str())
}

fn write_http(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let csp = if content_type.starts_with("text/html") {
        "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' http://127.0.0.1:* http://localhost:* http://*.local; object-src 'none'; base-uri 'none'; frame-ancestors 'self'\r\n"
    } else {
        ""
    };
    let hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{csp}Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(hdr.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn read_http_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut data = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let mut expected_total: Option<usize> = None;
    while data.len() < MAX_HTTP_REQ {
        let Ok(n) = stream.read(&mut chunk) else {
            break;
        };
        if n == 0 {
            break;
        }
        let take = n.min(MAX_HTTP_REQ - data.len());
        data.extend_from_slice(&chunk[..take]);
        if expected_total.is_none() {
            if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                let hdr_end = pos + 4;
                let hdr_str = String::from_utf8_lossy(&data[..pos]);
                let cl = header_value(&hdr_str, "Content-Length")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                expected_total = Some((hdr_end + cl).min(MAX_HTTP_REQ));
            }
        }
        if let Some(total) = expected_total {
            if data.len() >= total {
                break;
            }
        }
    }
    data
}

fn handle_client(mut stream: TcpStream, cfg: &UiConfig) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(3)));
    let raw_bytes = read_http_request(&mut stream);
    if raw_bytes.is_empty() {
        return;
    }
    let raw = String::from_utf8_lossy(&raw_bytes);
    let req = parse_http_request(&raw);
    if !is_allowed_loopback_host(header_value(req.headers, "Host"), cfg.port) {
        write_http(
            &mut stream,
            "403 Forbidden",
            "application/json; charset=utf-8",
            b"{\"ok\":false,\"error\":\"forbidden_non_loopback_host_header\"}",
        );
        return;
    }
    let wants_md = header_value(req.headers, "Accept")
        .is_some_and(|a| a.contains("text/markdown"));

    match (req.method, req.path) {
        ("GET", "/" | "/index.html" | "/connect" | "/connect/") => {
            if wants_md {
                write_http(&mut stream, "200 OK", "text/markdown; charset=utf-8", CONNECT_LLMS.as_bytes());
            } else {
                write_http(&mut stream, "200 OK", "text/html; charset=utf-8", CONNECT_HTML.as_bytes());
            }
        }
        ("GET", "/connect/llms.txt" | "/llms.txt") => {
            write_http(&mut stream, "200 OK", "text/markdown; charset=utf-8", CONNECT_LLMS.as_bytes());
        }
        ("GET", "/connect/capabilities.json") => {
            write_http(&mut stream, "200 OK", "application/json; charset=utf-8", CONNECT_CAPS.as_bytes());
        }
        ("GET", "/api/capabilities" | "/api/health") => {
            let same_origin_ok = is_allowed_loopback_origin(header_value(req.headers, "Origin"), cfg.port);
            let json = build_capabilities_json(cfg, same_origin_ok);
            write_http(&mut stream, "200 OK", "application/json; charset=utf-8", json.as_bytes());
        }
        ("GET", "/api/local/serial/ports") => {
            if !is_authorized_local_api(&req, cfg) {
                write_http(
                    &mut stream,
                    "403 Forbidden",
                    "application/json; charset=utf-8",
                    b"{\"ok\":false,\"error\":\"forbidden_missing_or_invalid_session_token_or_origin\"}",
                );
                return;
            }
            let ports = list_serial_ports();
            let arr = ports
                .iter()
                .map(|p| format!("\"{}\"", esc_json(p)))
                .collect::<Vec<_>>()
                .join(",");
            let body = format!("{{\"ok\":true,\"ports\":[{arr}]}}");
            write_http(&mut stream, "200 OK", "application/json; charset=utf-8", body.as_bytes());
        }
        ("GET", "/api/local/usb/tree") => {
            if !is_authorized_local_api(&req, cfg) {
                write_http(
                    &mut stream,
                    "403 Forbidden",
                    "application/json; charset=utf-8",
                    b"{\"ok\":false,\"error\":\"forbidden_missing_or_invalid_session_token_or_origin\"}",
                );
                return;
            }
            match crate::usb::collect_host_usb_snapshot() {
                Ok(snap) => {
                    let body = snap.to_json().to_json_string();
                    write_http(&mut stream, "200 OK", "application/json; charset=utf-8", body.as_bytes());
                }
                Err(e) => {
                    let body = format!("{{\"ok\":false,\"error\":\"{}\"}}", esc_json(&e));
                    write_http(&mut stream, "500 Internal Server Error", "application/json; charset=utf-8", body.as_bytes());
                }
            }
        }
        ("GET", "/api/local/adb/devices") => {
            if !is_authorized_local_api(&req, cfg) {
                write_http(
                    &mut stream,
                    "403 Forbidden",
                    "application/json; charset=utf-8",
                    b"{\"ok\":false,\"error\":\"forbidden_missing_or_invalid_session_token_or_origin\"}",
                );
                return;
            }
            match crate::adb::server_list_devices("127.0.0.1:5037") {
                Ok(devs) => {
                    let body = JsonVal::Obj(vec![
                        ("ok".into(), JsonVal::Bool(true)),
                        ("schema".into(), JsonVal::Str("simbot-adb/1".into())),
                        ("device_count".into(), JsonVal::Num(devs.len() as f64)),
                        (
                            "devices".into(),
                            JsonVal::Arr(devs.iter().map(|d| d.to_json()).collect()),
                        ),
                    ])
                    .to_json_string();
                    write_http(&mut stream, "200 OK", "application/json; charset=utf-8", body.as_bytes());
                }
                Err(e) => {
                    let body = format!("{{\"ok\":false,\"error\":\"{}\"}}", esc_json(&e));
                    write_http(&mut stream, "200 OK", "application/json; charset=utf-8", body.as_bytes());
                }
            }
        }
        ("GET", "/api/local/tqk") => {
            if !is_authorized_local_api(&req, cfg) {
                write_http(
                    &mut stream,
                    "403 Forbidden",
                    "application/json; charset=utf-8",
                    b"{\"ok\":false,\"error\":\"forbidden_missing_or_invalid_session_token_or_origin\"}",
                );
                return;
            }
            let (_ok, j) = crate::tqk::build_tqk_json();
            let body = j.to_json_string();
            write_http(&mut stream, "200 OK", "application/json; charset=utf-8", body.as_bytes());
        }
        ("POST", "/api/local/serial/rpc") => {
            if !is_authorized_local_api(&req, cfg) {
                write_http(
                    &mut stream,
                    "403 Forbidden",
                    "application/json; charset=utf-8",
                    b"{\"ok\":false,\"error\":\"forbidden_missing_or_invalid_session_token_or_origin\"}",
                );
                return;
            }
            let Ok(parsed) = parse_json(req.body.trim()) else {
                write_http(
                    &mut stream,
                    "400 Bad Request",
                    "application/json; charset=utf-8",
                    b"{\"ok\":false,\"error\":\"invalid_json_body\"}",
                );
                return;
            };
            let port = parsed.get("port").and_then(|v| v.as_str()).unwrap_or("");
            let verb = parsed.get("verb").and_then(|v| v.as_str()).unwrap_or("");
            let live_ports = list_serial_ports();
            if !live_ports.iter().any(|p| p == port) {
                write_http(
                    &mut stream,
                    "400 Bad Request",
                    "application/json; charset=utf-8",
                    b"{\"ok\":false,\"error\":\"port_not_in_detected_usb_serial_allowlist\"}",
                );
                return;
            }
            if !is_safe_rpc_verb(verb) {
                write_http(
                    &mut stream,
                    "400 Bad Request",
                    "application/json; charset=utf-8",
                    b"{\"ok\":false,\"error\":\"invalid_rpc_verb\"}",
                );
                return;
            }
            match run_local_serial_rpc(port, verb) {
                Ok(dev_json) => {
                    let body = format!(
                        "{{\"ok\":true,\"port\":\"{}\",\"verb\":\"{}\",\"response\":{dev_json}}}",
                        esc_json(port),
                        esc_json(verb)
                    );
                    write_http(&mut stream, "200 OK", "application/json; charset=utf-8", body.as_bytes());
                }
                Err(e) => {
                    let body = format!(
                        "{{\"ok\":false,\"port\":\"{}\",\"verb\":\"{}\",\"error\":\"{}\"}}",
                        esc_json(port),
                        esc_json(verb),
                        esc_json(&e)
                    );
                    write_http(&mut stream, "502 Bad Gateway", "application/json; charset=utf-8", body.as_bytes());
                }
            }
        }
        ("GET", "/twin") => {
            write_http(&mut stream, "200 OK", "text/html; charset=utf-8", TWIN_HTML.as_bytes());
        }
        ("GET", "/api/drift") => {
            let json = build_drift_json(cfg);
            write_http(&mut stream, "200 OK", "application/json; charset=utf-8", json.as_bytes());
        }
        _ => {
            write_http(
                &mut stream,
                "404 Not Found",
                "application/json; charset=utf-8",
                b"{\"ok\":false,\"error\":\"not_found\",\"hint\":\"GET /, /connect/llms.txt, /connect/capabilities.json, /api/capabilities\"}",
            );
        }
    }
}

pub fn print_ui_help() {
    println!(
        "Usage: simbot ui [--port 18420] [--offline] [--once-json] [--rpc VERB] [--serial DEV]\n\
         \n\
         Serves the offline embedded /connect workbench + token-protected 127.0.0.1 USB serial proxy.\n\
         Use `--rpc <verb>` for one-shot headless hardware RPC (e.g. `simbot ui --rpc board.inspect`)."
    );
}

pub fn cmd_ui(args: &[String]) {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_ui_help();
        return;
    }
    let cfg = parse_config(args);
    if let Some(verb) = cfg.rpc_verb.as_deref() {
        if !is_safe_rpc_verb(verb) {
            eprintln!("{{\"ok\":false,\"error\":\"invalid_rpc_verb\"}}");
            std::process::exit(2);
        }
        let ports = list_serial_ports();
        let chosen = match cfg.serial_port.as_deref() {
            Some(p) if ports.iter().any(|x| x == p) => p.to_string(),
            Some(_) => {
                eprintln!("{{\"ok\":false,\"error\":\"serial_port_not_detected\"}}");
                std::process::exit(2);
            }
            None => match ports.first() {
                Some(p) => p.clone(),
                None => {
                    eprintln!("{{\"ok\":false,\"error\":\"no_usb_serial_device_detected\"}}");
                    std::process::exit(1);
                }
            },
        };
        match run_local_serial_rpc(&chosen, verb) {
            Ok(json) => {
                println!("{json}");
                return;
            }
            Err(e) => {
                eprintln!("{{\"ok\":false,\"port\":\"{}\",\"verb\":\"{}\",\"error\":\"{}\"}}", esc_json(&chosen), esc_json(verb), esc_json(&e));
                std::process::exit(1);
            }
        }
    }
    if cfg.once_json {
        println!("{}", build_capabilities_json(&cfg, false));
        return;
    }
    let addr = format!("127.0.0.1:{}", cfg.port);
    let listener = match TcpListener::bind(&addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "{{\"ok\":false,\"error\":\"bind_failed:{e}\",\"addr\":\"{addr}\",\"hint\":\"pass --port <free-port>\"}}"
            );
            std::process::exit(1);
        }
    };
    println!(
        "{{\"ok\":true,\"schema\":\"simbot-io/1\",\"connect_schema\":\"simbot-connect/1\",\"url\":\"http://{addr}/\",\"llms_txt\":\"http://{addr}/connect/llms.txt\",\"capabilities\":\"http://{addr}/api/capabilities\",\"offline\":{},\"bind\":\"127.0.0.1\"}}",
        cfg.offline
    );
    let shared_cfg = Arc::new(cfg);
    for stream in listener.incoming().flatten() {
        let cfg_ref = Arc::clone(&shared_cfg);
        thread::spawn(move || {
            handle_client(stream, &cfg_ref);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_http_parsing_origin_and_csrf_guards() {
        let raw = "POST /api/local/serial/rpc HTTP/1.1\r\nHost: 127.0.0.1:18420\r\nOrigin: https://evil.example\r\nX-Simbot-Token: abc\r\n\r\n{\"port\":\"/dev/cu.usbmodem1\",\"verb\":\"status\"}";
        let req = parse_http_request(raw);
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/api/local/serial/rpc");
        assert!(!is_allowed_loopback_origin(header_value(req.headers, "Origin"), 18420));
        assert!(is_allowed_loopback_origin(Some("http://127.0.0.1:18420"), 18420));
        assert!(is_allowed_loopback_origin(Some("http://localhost:18420"), 18420));
        assert!(is_allowed_loopback_host(Some("127.0.0.1:18420"), 18420));
        assert!(is_allowed_loopback_host(Some("localhost:18420"), 18420));
        assert!(!is_allowed_loopback_host(Some("attacker.example:18420"), 18420));

        assert!(is_safe_rpc_verb("board.inspect"));
        assert!(is_safe_rpc_verb("probe.vcd"));
        assert!(!is_safe_rpc_verb("status\nrm -rf /"));
        assert!(!is_safe_rpc_verb(""));
    }

    #[test]
    fn embedded_connect_assets_are_self_contained_and_clean() {
        assert!(CONNECT_HTML.contains("window.__simbotConnect"));
        assert!(CONNECT_HTML.contains("simbot-c5-rpc/1"));
        assert!(!CONNECT_HTML.contains("cdn."));
        assert!(!CONNECT_HTML.contains("unpkg.com"));
        assert!(CONNECT_LLMS.contains("schema: simbot-connect/1"));
        assert!(parse_json(CONNECT_CAPS).is_ok());
        let cfg = parse_config(&["--port".into(), "19001".into(), "--offline".into()]);
        assert_eq!(cfg.port, 19001);
        assert!(cfg.offline);
        assert_eq!(cfg.session_token.len(), 64);
    }
}
