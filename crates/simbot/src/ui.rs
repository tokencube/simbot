//! `simbot ui`: zero-dependency, read-only loopback UI (`simbot-io/1`, English default, `--lang zh` optional).
//!
//! Design rules:
//! - Default view shows 1 real status sentence, 1 health indicator, and 1 command input.
//! - Diagnostics (device URL/route, USB serial, BLE controller, XIAO-C5 2D/3D twin, drift diff)
//!   stay folded inside `<details>` until needed.
//! - No hardcoded personal IPs or interfaces; pass `--device-url http://<host>` (or `SIMBOT_DEVICE_URL`).
//! - Missing or unauthenticated data stays `unknown` (never faked as passing).

#![forbid(unsafe_code)]

use std::env;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};

const DEFAULT_PORT: u16 = 18420;
const MAX_HTTP_REQ: usize = 8192;
const TWIN_HTML: &str = include_str!("../assets/xiao-c5-3d-viewer.html");

struct UiConfig {
    port: u16,
    device_url: Option<String>,
    iface: Option<String>,
    cloud_origin: String,
    lang_zh: bool,
    once_json: bool,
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
    UiConfig {
        port,
        device_url,
        iface,
        cloud_origin,
        lang_zh,
        once_json,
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
        if let Ok(val) = crate::json_mini::parse_json(&out) {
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
        if let Ok(val) = crate::json_mini::parse_json(&out) {
            return (true, val.to_json_string());
        }
    }
    (false, "{}".to_string())
}

fn json_str_field(json: &str, key: &str) -> String {
    if let Ok(val) = crate::json_mini::parse_json(json) {
        if let Some(s) = val.get(key).and_then(|v| v.as_str()) {
            return s.to_string();
        }
    }
    "unknown".to_string()
}

fn json_bool_field(json: &str, key: &str) -> String {
    if let Ok(val) = crate::json_mini::parse_json(json) {
        if let Some(b) = val.get(key).and_then(|v| v.as_bool()) {
            return if b { "true" } else { "false" }.to_string();
        }
    }
    "unknown".to_string()
}

fn build_capabilities_json(cfg: &UiConfig) -> String {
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
            format!("已发现 {} 个 USB 串口（默认只读）", ports.len())
        } else {
            "本机 simbot ui 就绪（只读），暂未连接设备".to_string()
        }
    } else if dev_online {
        format!("Ready: device online, {} USB serial port(s) detected", ports.len())
    } else if !ports.is_empty() {
        format!("Read-only ready: {} USB serial port(s) detected", ports.len())
    } else {
        "Read-only ready: no external device attached".to_string()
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

    format!(
        "{{\"ok\":true,\"schema\":\"simbot-io/1\",\"service\":\"simbot-ui\",\"read_only_default\":true,\"lang\":\"{}\",\"summary\":\"{}\",\"device\":{{\"url\":{dev_url_json},\"online\":{dev_online},\"route_iface\":\"{}\",\"route_mismatch\":{route_mismatch},\"capabilities\":{dev_caps}}},\"serial_ports\":[{ports_json}],\"ble\":{{\"controller_on\":{ble_val},\"note\":\"{}\"}},\"trust\":{{\"admin_escrow\":false,\"codex\":{has_codex},\"agy\":{has_agy},\"lean\":{has_lean}}},\"attention\":[{}]}}",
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
    let (cloud_ok, cloud_caps) = probe_cloud_public_caps(&cfg.cloud_origin);

    let fw_local = if dev_online {
        json_str_field(&dev_caps, "firmware")
    } else {
        "unknown".to_string()
    };
    let rev_local = if dev_online {
        json_str_field(&dev_caps, "board_rev")
    } else {
        "unknown".to_string()
    };
    let active_local = if dev_online {
        json_str_field(&dev_caps, "active")
    } else {
        "unknown".to_string()
    };
    let ble_local = if dev_online {
        json_bool_field(&dev_caps, "ble_running")
    } else {
        "unknown".to_string()
    };
    let zb_local = if dev_online {
        json_bool_field(&dev_caps, "ieee154_running")
    } else {
        "unknown".to_string()
    };
    let schema_local = if dev_online {
        json_str_field(&dev_caps, "schema")
    } else {
        "unknown".to_string()
    };
    let schema_cloud = if cloud_ok {
        json_str_field(&cloud_caps, "schema")
    } else {
        "unknown".to_string()
    };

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
        row(
            "device_route",
            &route_if,
            cfg.iface.as_deref().unwrap_or("unspecified"),
            route_status,
        ),
        row(
            "usb_serial",
            &if ports.is_empty() {
                "none".to_string()
            } else {
                ports.join(",")
            },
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

const SHAN_UI_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>simbot ui</title>
<style>
:root{color-scheme:light;--bg:#f6f2ea;--fg:#1f2428;--muted:#666c72;--line:#ddd5c7;--ok:#1d7a4f;--warn:#a65c14;--card:#fffdf8}
*{box-sizing:border-box}
body{margin:0;padding:24px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;background:var(--bg);color:var(--fg)}
main{max-width:680px;margin:8vh auto 0}
.status{display:flex;align-items:center;gap:10px;font-size:1.15rem;font-weight:600}
.dot{width:10px;height:10px;border-radius:50%;background:var(--ok);flex:none}
.dot.warn{background:var(--warn)}
.hint{margin:10px 0 18px;color:var(--muted);font-size:.92rem}
.cmd{display:flex;gap:8px}
.cmd input{flex:1;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--fg);font:inherit}
.cmd button{padding:10px 14px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--fg);cursor:pointer}
.attn{margin-top:14px;padding:10px 12px;border:1px solid #e3c39f;border-radius:8px;background:#fff7ec;color:var(--warn);font-size:.9rem;display:none}
details{margin-top:20px;border-top:1px solid var(--line);padding-top:14px}
summary{cursor:pointer;color:var(--muted);font-size:.92rem}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;margin-top:12px}
.card{padding:12px;border:1px solid var(--line);border-radius:8px;background:var(--card);font-size:.88rem;overflow-wrap:anywhere}
.card h3{margin:0 0 6px;font-size:.9rem}
pre{margin:0;white-space:pre-wrap;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.8rem;color:var(--muted)}
</style>
</head>
<body>
<main>
  <div class="status"><span id="dot" class="dot"></span><span id="summary">Loading status...</span></div>
  <div class="hint">Read-only loopback UI &middot; Agents read <code>/api/capabilities</code></div>
  <form id="cmdForm" class="cmd">
    <input id="q" placeholder="status / device / ble / serial / trust" autocomplete="off">
    <button type="submit">Inspect</button>
  </form>
  <div id="attn" class="attn"></div>
  <details id="drawer">
    <summary>Diagnostics (Device / BLE / Serial / Trust / 2D·3D Twin)</summary>
    <div class="grid">
      <div class="card"><h3>Device &amp; Route</h3><pre id="device">-</pre></div>
      <div class="card"><h3>Bluetooth</h3><pre id="ble">-</pre></div>
      <div class="card"><h3>USB Serial</h3><pre id="serial">-</pre></div>
      <div class="card"><h3>Trust Vault</h3><pre id="trust">-</pre></div>
      <div class="card"><h3>2D / 3D Twin</h3><pre><a href="/twin">Open XIAO-C5 Twin &amp; Drift (/twin)</a></pre></div>
    </div>
  </details>
</main>
<script>
async function refresh(){
  try{
    const r = await fetch('/api/capabilities');
    const d = await r.json();
    document.getElementById('summary').textContent = d.summary || 'Ready';
    const dot = document.getElementById('dot');
    const attn = document.getElementById('attn');
    if (d.attention && d.attention.length){
      dot.classList.add('warn');
      attn.style.display = 'block';
      attn.textContent = d.attention.join(' · ');
    } else {
      dot.classList.remove('warn');
      attn.style.display = 'none';
    }
    document.getElementById('device').textContent = JSON.stringify(d.device, null, 2);
    document.getElementById('ble').textContent = JSON.stringify(d.ble, null, 2);
    document.getElementById('serial').textContent = (d.serial_ports && d.serial_ports.length) ? d.serial_ports.join('\n') : 'none';
    document.getElementById('trust').textContent = JSON.stringify(d.trust, null, 2);
  }catch(e){
    document.getElementById('summary').textContent = 'Failed to read status: ' + e;
  }
}
document.getElementById('cmdForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const q = (document.getElementById('q').value || '').trim().toLowerCase();
  document.getElementById('drawer').open = true;
  await refresh();
  ['device', 'ble', 'serial', 'trust'].forEach((id) => {
    const el = document.getElementById(id);
    if (!el || !el.parentElement) return;
    el.parentElement.style.display = (!q || q === 'status' || id.includes(q)) ? '' : 'none';
  });
});
refresh();
</script>
</body>
</html>
"#;

fn parse_request_path(req: &str) -> &str {
    let first = req.lines().next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let _method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");
    target.split('?').next().unwrap_or("/")
}

fn write_http(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(hdr.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn handle_client(mut stream: TcpStream, cfg: &UiConfig) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(2)));
    let mut buf = [0u8; MAX_HTTP_REQ];
    let n = stream.read(&mut buf).unwrap_or(0);
    if n == 0 {
        return;
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    match parse_request_path(&req) {
        "/" | "/index.html" => {
            write_http(&mut stream, "200 OK", "text/html; charset=utf-8", SHAN_UI_HTML.as_bytes());
        }
        "/api/capabilities" | "/api/health" => {
            let json = build_capabilities_json(cfg);
            write_http(&mut stream, "200 OK", "application/json; charset=utf-8", json.as_bytes());
        }
        "/twin" => {
            write_http(&mut stream, "200 OK", "text/html; charset=utf-8", TWIN_HTML.as_bytes());
        }
        "/api/drift" => {
            let json = build_drift_json(cfg);
            write_http(&mut stream, "200 OK", "application/json; charset=utf-8", json.as_bytes());
        }
        _ => {
            write_http(
                &mut stream,
                "404 Not Found",
                "application/json; charset=utf-8",
                b"{\"ok\":false,\"error\":\"not_found\",\"hint\":\"GET /api/capabilities or /twin\"}",
            );
        }
    }
}

pub fn cmd_ui(args: &[String]) {
    let cfg = parse_config(args);
    if cfg.once_json {
        println!("{}", build_capabilities_json(&cfg));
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
        "{{\"ok\":true,\"schema\":\"simbot-io/1\",\"url\":\"http://{addr}/\",\"capabilities\":\"http://{addr}/api/capabilities\",\"twin\":\"http://{addr}/twin\",\"read_only\":true,\"bind\":\"127.0.0.1\"}}"
    );
    for stream in listener.incoming().flatten() {
        handle_client(stream, &cfg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_request_path_port_and_device_url_safely() {
        assert_eq!(parse_request_path("GET /api/capabilities?x=1 HTTP/1.1\r\n"), "/api/capabilities");
        assert_eq!(parse_request_path("GET / HTTP/1.1\r\n"), "/");
        assert!(is_safe_url("http://192.0.2.10:8080"));
        assert!(!is_safe_url("javascript:alert(1)"));
        let cfg = parse_config(&[
            "--port".into(),
            "19001".into(),
            "--device-url".into(),
            "http://192.0.2.10/".into(),
        ]);
        assert_eq!(cfg.port, 19001);
        assert_eq!(cfg.device_url.as_deref(), Some("http://192.0.2.10"));
        assert!(!cfg.lang_zh);
        assert!(!SHAN_UI_HTML.contains("cdn."));
        assert!(!SHAN_UI_HTML.contains("en0"));
        assert!(!SHAN_UI_HTML.contains("utun"));
    }
}
