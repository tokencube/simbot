//! `simbot adb`: zero-dependency, `#![forbid(unsafe_code)]`, pure-Rust ADB client supporting:
//! - ADB Smart-Socket Server (`127.0.0.1:5037` or SSH-tunneled `host:5037`): covers USB, Wi-Fi,
//!   and tunneled devices without spawning external `adb` binaries;
//! - Direct TCP/IP ADB (`--tcp host:5555`): speaks native 24-byte `CNXN/OPEN/OKAY/WRTE/CLSE`
//!   frames directly to `adbd` with zero local daemon required;
//! - Shan IO read-only-by-default safety gate (`VETO_ADB_WRITE_REQUIRES_FLAG`).

#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process;
use std::time::Duration;

use simbot_core::{
    A_AUTH, A_CLSE, A_CNXN, A_OKAY, A_OPEN, A_WRTE, ADB_HEADER_LEN, ADB_MAX_PAYLOAD_DEFAULT,
    ADB_PROTOCOL_VERSION, AdbHeader, AdbShellSafety, classify_adb_shell_command, decode_smart_len,
    encode_smart_len,
};

use crate::json_mini::JsonVal;
use crate::sha256::sha256_hex;

const DEFAULT_ADB_SERVER: &str = "127.0.0.1:5037";
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PULL_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdbDeviceEntry {
    pub serial: String,
    pub state: String,
    pub transport: String,
    pub usb: String,
    pub product: String,
    pub model: String,
    pub device: String,
    pub transport_id: String,
    pub suggested_board: Option<&'static str>,
}

impl AdbDeviceEntry {
    pub fn to_json(&self) -> JsonVal {
        JsonVal::Obj(vec![
            ("serial".into(), JsonVal::Str(self.serial.clone())),
            ("state".into(), JsonVal::Str(self.state.clone())),
            ("transport".into(), JsonVal::Str(self.transport.clone())),
            ("usb".into(), JsonVal::Str(self.usb.clone())),
            ("product".into(), JsonVal::Str(self.product.clone())),
            ("model".into(), JsonVal::Str(self.model.clone())),
            ("device".into(), JsonVal::Str(self.device.clone())),
            ("transport_id".into(), JsonVal::Str(self.transport_id.clone())),
            (
                "suggested_board".into(),
                self.suggested_board
                    .map(|b| JsonVal::Str(b.into()))
                    .unwrap_or(JsonVal::Null),
            ),
        ])
    }
}

fn connect_tcp(addr: &str) -> Result<TcpStream, String> {
    let sock = addr
        .to_socket_addrs()
        .map_err(|e| format!("adb_resolve_failed:{addr}:{e}"))?
        .next()
        .ok_or_else(|| format!("adb_no_addr:{addr}"))?;
    let stream = TcpStream::connect_timeout(&sock, IO_TIMEOUT)
        .map_err(|e| format!("adb_connect_failed:{addr}:{e}"))?;
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    Ok(stream)
}

fn smart_send(stream: &mut TcpStream, cmd: &str) -> Result<(), String> {
    let len_hdr = encode_smart_len(cmd.len()).ok_or("adb_cmd_too_long")?;
    stream
        .write_all(&len_hdr)
        .and_then(|_| stream.write_all(cmd.as_bytes()))
        .map_err(|e| format!("adb_write_failed:{e}"))?;
    let mut status = [0u8; 4];
    stream
        .read_exact(&mut status)
        .map_err(|e| format!("adb_status_read_failed:{e}"))?;
    if &status == b"OKAY" {
        Ok(())
    } else if &status == b"FAIL" {
        let mut lbuf = [0u8; 4];
        stream
            .read_exact(&mut lbuf)
            .map_err(|e| format!("adb_fail_len_read_failed:{e}"))?;
        let n = decode_smart_len(&lbuf).unwrap_or(0).min(4096);
        let mut msg = vec![0u8; n];
        let _ = stream.read_exact(&mut msg);
        Err(format!("adb_server_fail:{}", String::from_utf8_lossy(&msg)))
    } else {
        Err(format!(
            "adb_unexpected_status:{}",
            String::from_utf8_lossy(&status)
        ))
    }
}

fn smart_read_framed(stream: &mut TcpStream) -> Result<String, String> {
    let mut lbuf = [0u8; 4];
    stream
        .read_exact(&mut lbuf)
        .map_err(|e| format!("adb_frame_len_read_failed:{e}"))?;
    let n = decode_smart_len(&lbuf).map_err(|_| "adb_bad_frame_len".to_string())?;
    let mut buf = vec![0u8; n];
    stream
        .read_exact(&mut buf)
        .map_err(|e| format!("adb_frame_body_read_failed:{e}"))?;
    Ok(String::from_utf8_lossy(&buf).to_string())
}

fn smart_read_all_to_eof(stream: &mut TcpStream, limit: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() + n > limit {
                    return Err("adb_response_exceeds_limit".into());
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
                break;
            }
            Err(e) => return Err(format!("adb_read_failed:{e}")),
        }
    }
    Ok(out)
}

pub fn parse_devices_long(raw: &str) -> Vec<AdbDeviceEntry> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let mut parts = t.split_whitespace();
        let Some(serial) = parts.next() else { continue };
        let Some(state) = parts.next() else { continue };
        let mut usb = String::new();
        let mut product = String::new();
        let mut model = String::new();
        let mut device = String::new();
        let mut transport_id = String::new();
        for kv in parts {
            if let Some(v) = kv.strip_prefix("usb:") {
                usb = v.to_string();
            } else if let Some(v) = kv.strip_prefix("product:") {
                product = v.to_string();
            } else if let Some(v) = kv.strip_prefix("model:") {
                model = v.to_string();
            } else if let Some(v) = kv.strip_prefix("device:") {
                device = v.to_string();
            } else if let Some(v) = kv.strip_prefix("transport_id:") {
                transport_id = v.to_string();
            }
        }
        let transport = if !usb.is_empty() {
            "usb".to_string()
        } else if serial.contains(':') {
            "tcp".to_string()
        } else {
            "server".to_string()
        };
        let lower_meta = format!("{product} {model} {device}").to_ascii_lowercase();
        let suggested_board = if lower_meta.contains("rk3506") || serial == "97cf69104b690f80" {
            Some("hd-rk3506-evb")
        } else {
            None
        };
        out.push(AdbDeviceEntry {
            serial: serial.to_string(),
            state: state.to_string(),
            transport,
            usb,
            product,
            model,
            device,
            transport_id,
            suggested_board,
        });
    }
    out
}

/// Query ADB server (`127.0.0.1:5037` or SSH-tunneled `host:5037`) for protocol version.
pub fn server_version(server_addr: &str) -> Result<u32, String> {
    let mut s = connect_tcp(server_addr)?;
    smart_send(&mut s, "host:version")?;
    let hex = smart_read_framed(&mut s)?;
    u32::from_str_radix(hex.trim(), 16).map_err(|_| format!("adb_bad_version:{hex}"))
}

/// List all attached USB / TCP / tunneled ADB devices from an ADB server.
pub fn server_list_devices(server_addr: &str) -> Result<Vec<AdbDeviceEntry>, String> {
    let mut s = connect_tcp(server_addr)?;
    smart_send(&mut s, "host:devices-l")?;
    let body = smart_read_framed(&mut s)?;
    Ok(parse_devices_long(&body))
}

fn select_server_transport(stream: &mut TcpStream, serial: Option<&str>) -> Result<(), String> {
    match serial {
        Some(sn) => smart_send(stream, &format!("host:transport:{sn}")),
        None => smart_send(stream, "host:transport-any"),
    }
}

/// Execute a shell command via ADB Smart-Socket Server (`5037`).
pub fn server_shell(server_addr: &str, serial: Option<&str>, cmd: &str) -> Result<String, String> {
    let mut s = connect_tcp(server_addr)?;
    select_server_transport(&mut s, serial)?;
    smart_send(&mut s, &format!("shell:{cmd}"))?;
    let bytes = smart_read_all_to_eof(&mut s, 4 * 1024 * 1024)?;
    Ok(String::from_utf8_lossy(&bytes).to_string())
}

/// Read-only pull of a single remote file via native ADB `sync:` + `RECV` protocol.
pub fn server_pull(server_addr: &str, serial: Option<&str>, remote_path: &str) -> Result<Vec<u8>, String> {
    let mut s = connect_tcp(server_addr)?;
    select_server_transport(&mut s, serial)?;
    smart_send(&mut s, "sync:")?;
    let path_bytes = remote_path.as_bytes();
    let plen = u32::try_from(path_bytes.len()).map_err(|_| "adb_path_too_long")?;
    s.write_all(b"RECV")
        .and_then(|_| s.write_all(&plen.to_le_bytes()))
        .and_then(|_| s.write_all(path_bytes))
        .map_err(|e| format!("adb_sync_send_failed:{e}"))?;

    let mut out = Vec::new();
    let mut hdr = [0u8; 8];
    loop {
        s.read_exact(&mut hdr)
            .map_err(|e| format!("adb_sync_read_hdr_failed:{e}"))?;
        let tag = &hdr[0..4];
        let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        if tag == b"DATA" {
            if out.len() + len > MAX_PULL_BYTES {
                return Err("adb_pull_exceeds_32mib_limit".into());
            }
            let start = out.len();
            out.resize(start + len, 0);
            s.read_exact(&mut out[start..])
                .map_err(|e| format!("adb_sync_read_data_failed:{e}"))?;
        } else if tag == b"DONE" {
            break;
        } else if tag == b"FAIL" {
            let mut msg = vec![0u8; len.min(1024)];
            let _ = s.read_exact(&mut msg);
            return Err(format!("adb_sync_fail:{}", String::from_utf8_lossy(&msg)));
        } else {
            return Err(format!("adb_sync_unknown_tag:{}", String::from_utf8_lossy(tag)));
        }
    }
    let _ = s.write_all(b"QUIT\0\0\0\0");
    Ok(out)
}

fn direct_write_packet(stream: &mut TcpStream, cmd: u32, arg0: u32, arg1: u32, payload: &[u8]) -> Result<(), String> {
    let hdr = AdbHeader::new(cmd, arg0, arg1, payload);
    stream
        .write_all(&hdr.encode())
        .and_then(|_| stream.write_all(payload))
        .map_err(|e| format!("adb_tcp_write_failed:{e}"))
}

fn direct_read_packet(stream: &mut TcpStream) -> Result<(AdbHeader, Vec<u8>), String> {
    let mut raw = [0u8; ADB_HEADER_LEN];
    stream
        .read_exact(&mut raw)
        .map_err(|e| format!("adb_tcp_read_hdr_failed:{e}"))?;
    let hdr = AdbHeader::decode(&raw).map_err(|e| format!("adb_tcp_bad_hdr:{e:?}"))?;
    if hdr.data_length > 4 * 1024 * 1024 {
        return Err("adb_tcp_payload_too_large".into());
    }
    let mut payload = vec![0u8; hdr.data_length as usize];
    if !payload.is_empty() {
        stream
            .read_exact(&mut payload)
            .map_err(|e| format!("adb_tcp_read_body_failed:{e}"))?;
    }
    hdr.verify_payload(&payload)
        .map_err(|e| format!("adb_tcp_payload_verify_failed:{e:?}"))?;
    Ok((hdr, payload))
}

/// Direct TCP/IP ADB handshake (`CNXN`) straight to `adbd` (e.g. `192.0.2.50:5555`) with zero local daemon.
pub fn direct_tcp_connect(tcp_addr: &str) -> Result<(TcpStream, String), String> {
    let mut s = connect_tcp(tcp_addr)?;
    let banner = b"host::simbot-0.1\0";
    direct_write_packet(&mut s, A_CNXN, ADB_PROTOCOL_VERSION, ADB_MAX_PAYLOAD_DEFAULT, banner)?;
    let (hdr, payload) = direct_read_packet(&mut s)?;
    if hdr.command == A_CNXN {
        let info = String::from_utf8_lossy(&payload)
            .trim_end_matches('\0')
            .to_string();
        Ok((s, info))
    } else if hdr.command == A_AUTH {
        Err("adb_tcp_auth_required (device requires RSA AUTH; use --server 127.0.0.1:5037 or Phase 2 RSA key)".into())
    } else {
        Err(format!("adb_tcp_unexpected_handshake:{:#x}", hdr.command))
    }
}

/// Execute a shell command over direct TCP/IP ADB (`--tcp host:5555`) using native 24-byte frames.
pub fn direct_tcp_shell(tcp_addr: &str, cmd: &str) -> Result<String, String> {
    let (mut s, _banner) = direct_tcp_connect(tcp_addr)?;
    let local_id: u32 = 1;
    let mut dest = format!("shell:{cmd}").into_bytes();
    dest.push(0);
    direct_write_packet(&mut s, A_OPEN, local_id, 0, &dest)?;

    let mut remote_id: u32 = 0;
    let mut output = Vec::new();
    loop {
        let (hdr, payload) = direct_read_packet(&mut s)?;
        match hdr.command {
            A_OKAY => {
                if remote_id == 0 {
                    remote_id = hdr.arg0;
                }
            }
            A_WRTE => {
                if remote_id == 0 {
                    remote_id = hdr.arg0;
                }
                output.extend_from_slice(&payload);
                direct_write_packet(&mut s, A_OKAY, local_id, remote_id, &[])?;
            }
            A_CLSE => {
                let _ = direct_write_packet(&mut s, A_CLSE, local_id, hdr.arg0, &[]);
                break;
            }
            _ => {}
        }
    }
    Ok(String::from_utf8_lossy(&output).to_string())
}

fn run_readonly_cmd(server: &str, serial: Option<&str>, tcp: Option<&str>, cmd: &str) -> String {
    let res = if let Some(t) = tcp {
        direct_tcp_shell(t, cmd)
    } else {
        server_shell(server, serial, cmd)
    };
    res.unwrap_or_default().trim().to_string()
}

pub fn print_adb_help() {
    println!(
        "Usage:\n\
         \x20 simbot adb devices [--server HOST:PORT] [--json]\n\
         \x20 simbot adb ping [--server HOST:PORT | --tcp HOST:PORT]\n\
         \x20 simbot adb inspect [--serial SERIAL | --tcp HOST:PORT] [--server HOST:PORT] [--json]\n\
         \x20 simbot adb shell [--serial SERIAL | --tcp HOST:PORT] [--server HOST:PORT] [--allow-write] -- <cmd>\n\
         \x20 simbot adb pull [--serial SERIAL] [--server HOST:PORT] <remote_path> <local_path>\n\
         \n\
         Pure-Rust zero-dependency ADB client over Smart-Socket (USB/LAN/SSH-tunnel :5037)\n\
         and Direct TCP/IP (:5555). Read-only by default; mutating shell commands are vetoed\n\
         unless --allow-write is explicitly passed."
    );
}

fn flag_val<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

pub fn cmd_adb(args: &[String]) {
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        print_adb_help();
        return;
    }
    let sub = args[0].as_str();
    let rest = &args[1..];
    let server = flag_val(rest, "--server").unwrap_or(DEFAULT_ADB_SERVER);
    let serial = flag_val(rest, "--serial");
    let tcp = flag_val(rest, "--tcp");
    let want_json = rest.iter().any(|a| a == "--json");

    match sub {
        "devices" => match server_list_devices(server) {
            Ok(devs) => {
                if want_json {
                    let j = JsonVal::Obj(vec![
                        ("ok".into(), JsonVal::Bool(true)),
                        ("schema".into(), JsonVal::Str("simbot-adb/1".into())),
                        ("server".into(), JsonVal::Str(server.into())),
                        ("device_count".into(), JsonVal::Num(devs.len() as f64)),
                        (
                            "devices".into(),
                            JsonVal::Arr(devs.iter().map(AdbDeviceEntry::to_json).collect()),
                        ),
                        ("physical_acceptance".into(), JsonVal::Str("not_evaluated".into())),
                    ]);
                    println!("{}", j.to_json_string());
                } else {
                    println!("simbot adb devices (server={server}) · {} device(s)", devs.len());
                    for d in &devs {
                        let board = d
                            .suggested_board
                            .map(|b| format!("  board={b}"))
                            .unwrap_or_default();
                        println!(
                            "  {:<20} {:<10} transport={:<6} usb={:<12} tid={}{}",
                            d.serial, d.state, d.transport, d.usb, d.transport_id, board
                        );
                    }
                }
            }
            Err(e) => {
                eprintln!("{{\"ok\":false,\"schema\":\"simbot-adb/1\",\"error\":\"{}\"}}", e.replace('"', "'"));
                process::exit(1);
            }
        },
        "ping" => {
            if let Some(t) = tcp {
                match direct_tcp_connect(t) {
                    Ok((_s, banner)) => {
                        let j = JsonVal::Obj(vec![
                            ("ok".into(), JsonVal::Bool(true)),
                            ("schema".into(), JsonVal::Str("simbot-adb/1".into())),
                            ("transport".into(), JsonVal::Str("direct_tcp".into())),
                            ("target".into(), JsonVal::Str(t.into())),
                            ("banner".into(), JsonVal::Str(banner)),
                        ]);
                        println!("{}", j.to_json_string());
                    }
                    Err(e) => {
                        eprintln!("{{\"ok\":false,\"schema\":\"simbot-adb/1\",\"error\":\"{}\"}}", e.replace('"', "'"));
                        process::exit(1);
                    }
                }
            } else {
                match server_version(server) {
                    Ok(ver) => {
                        let j = JsonVal::Obj(vec![
                            ("ok".into(), JsonVal::Bool(true)),
                            ("schema".into(), JsonVal::Str("simbot-adb/1".into())),
                            ("transport".into(), JsonVal::Str("smart_socket".into())),
                            ("server".into(), JsonVal::Str(server.into())),
                            ("adb_server_version".into(), JsonVal::Num(f64::from(ver))),
                        ]);
                        println!("{}", j.to_json_string());
                    }
                    Err(e) => {
                        eprintln!("{{\"ok\":false,\"schema\":\"simbot-adb/1\",\"error\":\"{}\"}}", e.replace('"', "'"));
                        process::exit(1);
                    }
                }
            }
        }
        "inspect" => {
            let uname = run_readonly_cmd(server, serial, tcp, "uname -a");
            if uname.is_empty() {
                eprintln!("{{\"ok\":false,\"schema\":\"simbot-adb-inspect/1\",\"error\":\"adb_inspect_unreachable\"}}");
                process::exit(1);
            }
            let uptime = run_readonly_cmd(server, serial, tcp, "cat /proc/uptime");
            let temp_mdeg = run_readonly_cmd(server, serial, tcp, "cat /sys/class/thermal/thermal_zone0/temp");
            let saradc_scale = run_readonly_cmd(server, serial, tcp, "cat /sys/bus/iio/devices/iio:device0/in_voltage_scale");
            let model = run_readonly_cmd(server, serial, tcp, "cat /proc/device-tree/model");
            let meminfo_head = run_readonly_cmd(server, serial, tcp, "head -n 3 /proc/meminfo");
            let digest = sha256_hex(format!("{uname}\n{model}\n{saradc_scale}").as_bytes());
            let j = JsonVal::Obj(vec![
                ("ok".into(), JsonVal::Bool(true)),
                ("schema".into(), JsonVal::Str("simbot-adb-inspect/1".into())),
                (
                    "transport".into(),
                    JsonVal::Str(if tcp.is_some() { "direct_tcp" } else { "smart_socket" }.into()),
                ),
                (
                    "target".into(),
                    JsonVal::Str(tcp.or(serial).unwrap_or("default-any").into()),
                ),
                ("read_only".into(), JsonVal::Bool(true)),
                ("uname".into(), JsonVal::Str(uname.clone())),
                ("board_model".into(), JsonVal::Str(model.trim_matches('\0').into())),
                ("uptime".into(), JsonVal::Str(uptime)),
                ("thermal_zone0_millic".into(), JsonVal::Str(temp_mdeg)),
                ("iio0_voltage_scale_mv".into(), JsonVal::Str(saradc_scale)),
                ("meminfo_head".into(), JsonVal::Str(meminfo_head)),
                ("receipt_sha256".into(), JsonVal::Str(digest)),
                ("evidence_tier".into(), JsonVal::Str("adb_readonly_probe".into())),
                ("physical_acceptance".into(), JsonVal::Str("not_evaluated".into())),
            ]);
            if want_json {
                println!("{}", j.to_json_string());
            } else {
                println!("simbot adb inspect (read-only)");
                println!("  model  : {}", model.trim_matches('\0'));
                println!("  uname  : {uname}");
                println!("  temp   : {}", j.get("thermal_zone0_millic").and_then(JsonVal::as_str).unwrap_or("n/a"));
                println!("  adc_mv : {}", j.get("iio0_voltage_scale_mv").and_then(JsonVal::as_str).unwrap_or("n/a"));
                println!("  sha256 : {}", j.get("receipt_sha256").and_then(JsonVal::as_str).unwrap_or(""));
            }
        }
        "shell" => {
            let allow_write = rest.iter().any(|a| a == "--allow-write");
            let cmd = if let Some(pos) = rest.iter().position(|a| a == "--") {
                rest[pos + 1..].join(" ")
            } else {
                eprintln!("{{\"ok\":false,\"error\":\"adb_shell_requires_double_dash_command\"}}");
                process::exit(2);
            };
            let safety = classify_adb_shell_command(&cmd);
            if safety != AdbShellSafety::ReadOnlyAllowed && !allow_write {
                let veto = JsonVal::Obj(vec![
                    ("ok".into(), JsonVal::Bool(false)),
                    ("schema".into(), JsonVal::Str("simbot-adb/1".into())),
                    ("verdict".into(), JsonVal::Str(safety.code().into())),
                    ("command".into(), JsonVal::Str(cmd)),
                    (
                        "hint".into(),
                        JsonVal::Str("Pass --allow-write explicitly to run non-readonly ADB shell commands".into()),
                    ),
                ]);
                eprintln!("{}", veto.to_json_string());
                process::exit(1);
            }
            let res = if let Some(t) = tcp {
                direct_tcp_shell(t, &cmd)
            } else {
                server_shell(server, serial, &cmd)
            };
            match res {
                Ok(out) => {
                    if want_json {
                        let j = JsonVal::Obj(vec![
                            ("ok".into(), JsonVal::Bool(true)),
                            ("schema".into(), JsonVal::Str("simbot-adb/1".into())),
                            ("safety".into(), JsonVal::Str(safety.code().into())),
                            ("stdout".into(), JsonVal::Str(out.clone())),
                            ("stdout_sha256".into(), JsonVal::Str(sha256_hex(out.as_bytes()))),
                        ]);
                        println!("{}", j.to_json_string());
                    } else {
                        print!("{out}");
                    }
                }
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e.replace('"', "'"));
                    process::exit(1);
                }
            }
        }
        "pull" => {
            let mut pos_args = Vec::new();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--server" | "--serial" => {
                        i += 2;
                        continue;
                    }
                    "--json" => i += 1,
                    a => {
                        pos_args.push(a);
                        i += 1;
                    }
                }
            }
            if pos_args.len() != 2 {
                eprintln!("{{\"ok\":false,\"error\":\"usage: simbot adb pull <remote_path> <local_path>\"}}");
                process::exit(2);
            }
            match server_pull(server, serial, pos_args[0]) {
                Ok(data) => {
                    if let Err(e) = fs::write(pos_args[1], &data) {
                        eprintln!("{{\"ok\":false,\"error\":\"write_local_failed:{e}\"}}");
                        process::exit(1);
                    }
                    let j = JsonVal::Obj(vec![
                        ("ok".into(), JsonVal::Bool(true)),
                        ("schema".into(), JsonVal::Str("simbot-adb/1".into())),
                        ("remote".into(), JsonVal::Str(pos_args[0].into())),
                        ("local".into(), JsonVal::Str(pos_args[1].into())),
                        ("bytes".into(), JsonVal::Num(data.len() as f64)),
                        ("sha256".into(), JsonVal::Str(sha256_hex(&data))),
                    ]);
                    println!("{}", j.to_json_string());
                }
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e.replace('"', "'"));
                    process::exit(1);
                }
            }
        }
        other => {
            eprintln!(
                "{{\"ok\":false,\"error\":\"unknown_adb_subcommand:{}\"}}",
                other.replace(['"', '\\'], "")
            );
            process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn parses_adb_devices_long_usb_and_tcp_entries() {
        let raw = "97cf69104b690f80       device usb:338690048X transport_id:24\n\
                   192.0.2.50:5555      device product:rk3506 model:EVB device:rk3506 transport_id:25\n";
        let devs = parse_devices_long(raw);
        assert_eq!(devs.len(), 2);
        assert_eq!(devs[0].transport, "usb");
        assert_eq!(devs[0].suggested_board, Some("hd-rk3506-evb"));
        assert_eq!(devs[1].transport, "tcp");
        assert_eq!(devs[1].suggested_board, Some("hd-rk3506-evb"));
    }

    #[test]
    fn direct_tcp_adb_24_byte_protocol_roundtrip_against_mock_adbd() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let (cnxn, _) = direct_read_packet(&mut s).unwrap();
            assert_eq!(cnxn.command, A_CNXN);
            direct_write_packet(
                &mut s,
                A_CNXN,
                ADB_PROTOCOL_VERSION,
                ADB_MAX_PAYLOAD_DEFAULT,
                b"device::ro.product.model=simbot-mock\0",
            )
            .unwrap();
            let (open, payload) = direct_read_packet(&mut s).unwrap();
            assert_eq!(open.command, A_OPEN);
            assert!(String::from_utf8_lossy(&payload).starts_with("shell:uname -a"));
            direct_write_packet(&mut s, A_OKAY, 77, open.arg0, &[]).unwrap();
            direct_write_packet(&mut s, A_WRTE, 77, open.arg0, b"Linux simbot-mock 6.1\n").unwrap();
            let (okay, _) = direct_read_packet(&mut s).unwrap();
            assert_eq!(okay.command, A_OKAY);
            direct_write_packet(&mut s, A_CLSE, 77, open.arg0, &[]).unwrap();
        });
        let out = direct_tcp_shell(&addr, "uname -a").unwrap();
        assert_eq!(out, "Linux simbot-mock 6.1\n");
        srv.join().unwrap();
    }
}
