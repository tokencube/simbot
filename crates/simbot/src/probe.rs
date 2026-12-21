//! `simbot probe`: zero-dependency, `#![forbid(unsafe_code)]`, pure-Rust debug probe scanner,
//! GDB Remote Serial Protocol (RSP) TCP client (OpenOCD / `probe-rs gdb` / JLinkGDBServer /
//! `st-util` / Black Magic Probe), and STM32 `TIM1->BDTR`/`CCER` silicon safety verifier.

#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process;
use std::time::Duration;

use simbot_core::{
    UsbDeviceKind, decode_stm32_dev_id, evaluate_stm32_tim1_registers, gdb_rsp_checksum,
    lookup_stm32_tim1_map, parse_gdb_le_u32_hex, parse_gdb_rsp_packet,
};

use crate::json_mini::JsonVal;
use crate::usb;

const GDB_TIMEOUT: Duration = Duration::from_secs(4);

fn gdb_connect(addr: &str) -> Result<TcpStream, String> {
    let sock = addr
        .to_socket_addrs()
        .map_err(|e| format!("gdb_resolve_failed:{addr}:{e}"))?
        .next()
        .ok_or_else(|| format!("gdb_no_addr:{addr}"))?;
    let stream = TcpStream::connect_timeout(&sock, GDB_TIMEOUT)
        .map_err(|e| format!("gdb_connect_failed:{addr}:{e}"))?;
    let _ = stream.set_read_timeout(Some(GDB_TIMEOUT));
    let _ = stream.set_write_timeout(Some(GDB_TIMEOUT));
    Ok(stream)
}

/// Send one GDB RSP packet (`$payload#cc`) and read one verified `$resp#cc` reply.
pub fn gdb_rsp_exchange(stream: &mut TcpStream, payload: &str) -> Result<String, String> {
    let csum = gdb_rsp_checksum(payload.as_bytes());
    let pkt = format!("${payload}#{csum:02x}");
    stream
        .write_all(pkt.as_bytes())
        .map_err(|e| format!("gdb_write_failed:{e}"))?;

    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    let mut hash_seen = false;
    let mut tail_left = 0usize;
    for _ in 0..8192 {
        stream
            .read_exact(&mut byte)
            .map_err(|e| format!("gdb_read_failed:{e}"))?;
        buf.push(byte[0]);
        if hash_seen {
            tail_left -= 1;
            if tail_left == 0 {
                break;
            }
        } else if byte[0] == b'#' {
            hash_seen = true;
            tail_left = 2;
        }
    }
    let inner = parse_gdb_rsp_packet(&buf).ok_or_else(|| {
        format!(
            "gdb_bad_packet:{}",
            String::from_utf8_lossy(&buf).replace('"', "'")
        )
    })?;
    let _ = stream.write_all(b"+");
    Ok(String::from_utf8_lossy(inner).to_string())
}

/// Read one 32-bit little-endian word from target memory via GDB RSP (`m<addr>,4`).
pub fn gdb_read_u32(stream: &mut TcpStream, addr: u32) -> Result<u32, String> {
    let resp = gdb_rsp_exchange(stream, &format!("m{addr:x},4"))?;
    if resp.starts_with('E') {
        return Err(format!("gdb_mem_read_error:{resp}@0x{addr:08x}"));
    }
    parse_gdb_le_u32_hex(resp.as_bytes())
        .ok_or_else(|| format!("gdb_bad_u32_hex:{resp}@0x{addr:08x}"))
}

fn parse_u32_hex_or_dec(raw: &str) -> Result<u32, String> {
    let s = raw.trim();
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(h, 16).map_err(|_| format!("invalid_hex_u32:{raw}"))
    } else {
        s.parse::<u32>().map_err(|_| format!("invalid_u32:{raw}"))
    }
}

fn flag_val<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

pub fn print_probe_help() {
    println!(
        "Usage:\n\
         \x20 simbot probe scan [--json]\n\
         \x20 simbot probe gdb-ping --gdb HOST:PORT\n\
         \x20 simbot probe read-mem --gdb HOST:PORT --addr 0x40012C44\n\
         \x20 simbot probe inspect-tim1 --chip stm32f103c8 --timclk-mhz 72 --min-deadband-ns 500 (--gdb HOST:PORT | --bdtr 0x1036 --ccer 0x0DDD)\n\
         \n\
         Read-only debug probe scanner (ST-Link/J-Link/CMSIS-DAP/ESP-JTAG/BMP/DFU) and\n\
         GDB RSP TCP client (OpenOCD :3333 / probe-rs gdb :1337 / JLinkGDBServer :2331).\n\
         Decodes live STM32 TIM1 BDTR/CCER silicon registers against Shan IO BKE/AOE/deadtime laws."
    );
}

pub fn cmd_probe(args: &[String]) {
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        print_probe_help();
        return;
    }
    let sub = args[0].as_str();
    let rest = &args[1..];
    let want_json = rest.iter().any(|a| a == "--json");

    match sub {
        "scan" => match usb::collect_host_usb_snapshot() {
            Ok(snap) => {
                let probes: Vec<&usb::UsbDeviceNode> = snap
                    .flatten_devices()
                    .into_iter()
                    .filter(|d| {
                        matches!(
                            d.kind(),
                            UsbDeviceKind::DebuggerProbe | UsbDeviceKind::DevBoard
                        )
                    })
                    .collect();
                if want_json {
                    let j = JsonVal::Obj(vec![
                        ("ok".into(), JsonVal::Bool(true)),
                        ("schema".into(), JsonVal::Str("simbot-probe/1".into())),
                        ("probe_or_board_count".into(), JsonVal::Num(probes.len() as f64)),
                        (
                            "targets".into(),
                            JsonVal::Arr(probes.iter().map(|d| d.to_json()).collect()),
                        ),
                        (
                            "note".into(),
                            JsonVal::Str(
                                "Connect OpenOCD/probe-rs gdb/JLinkGDBServer and run `simbot probe inspect-tim1 --gdb 127.0.0.1:3333 ...` (or build --features full-lab for direct probe-rs SWD/JTAG/RTT)".into(),
                            ),
                        ),
                    ]);
                    println!("{}", j.to_json_string());
                } else {
                    println!("simbot probe scan · {} debug-capable target(s)", probes.len());
                    for p in &probes {
                        let board = p
                            .fingerprint()
                            .and_then(|f| f.suggested_board)
                            .unwrap_or("generic");
                        println!(
                            "  {:04x}:{:04x}  {:<32} kind={:<14} board={:<14} sn={}",
                            p.vid,
                            p.pid,
                            p.name,
                            p.kind().as_str(),
                            board,
                            p.serial
                        );
                    }
                }
            }
            Err(e) => {
                eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e.replace('"', "'"));
                process::exit(1);
            }
        },
        "gdb-ping" => {
            let Some(addr) = flag_val(rest, "--gdb") else {
                eprintln!("{{\"ok\":false,\"error\":\"missing_required_flag:--gdb\"}}");
                process::exit(2);
            };
            let mut s = match gdb_connect(addr) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e.replace('"', "'"));
                    process::exit(1);
                }
            };
            match gdb_rsp_exchange(&mut s, "qSupported") {
                Ok(resp) => {
                    let j = JsonVal::Obj(vec![
                        ("ok".into(), JsonVal::Bool(true)),
                        ("schema".into(), JsonVal::Str("simbot-probe/1".into())),
                        ("gdb".into(), JsonVal::Str(addr.into())),
                        ("supported".into(), JsonVal::Str(resp)),
                    ]);
                    println!("{}", j.to_json_string());
                }
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e.replace('"', "'"));
                    process::exit(1);
                }
            }
        }
        "read-mem" => {
            let (Some(addr_str), Some(gdb_addr)) = (flag_val(rest, "--addr"), flag_val(rest, "--gdb")) else {
                eprintln!("{{\"ok\":false,\"error\":\"usage: simbot probe read-mem --gdb HOST:PORT --addr 0x...\"}}");
                process::exit(2);
            };
            let mem_addr = match parse_u32_hex_or_dec(addr_str) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"{e}\"}}");
                    process::exit(2);
                }
            };
            let mut s = match gdb_connect(gdb_addr) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e.replace('"', "'"));
                    process::exit(1);
                }
            };
            match gdb_read_u32(&mut s, mem_addr) {
                Ok(val) => {
                    let j = JsonVal::Obj(vec![
                        ("ok".into(), JsonVal::Bool(true)),
                        ("schema".into(), JsonVal::Str("simbot-probe/1".into())),
                        ("addr".into(), JsonVal::Str(format!("0x{mem_addr:08x}"))),
                        ("value_u32".into(), JsonVal::Num(f64::from(val))),
                        ("value_hex".into(), JsonVal::Str(format!("0x{val:08x}"))),
                    ]);
                    println!("{}", j.to_json_string());
                }
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e.replace('"', "'"));
                    process::exit(1);
                }
            }
        }
        "inspect-tim1" => {
            let chip = flag_val(rest, "--chip").unwrap_or("stm32f103c8");
            let Some(map) = lookup_stm32_tim1_map(chip) else {
                eprintln!("{{\"ok\":false,\"error\":\"unknown_stm32_chip:{chip}\"}}");
                process::exit(2);
            };
            let timclk_mhz = flag_val(rest, "--timclk-mhz")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(72);
            let min_db_ns = flag_val(rest, "--min-deadband-ns")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(500);

            let (source, idcode, bdtr_raw, ccer_raw) = if let Some(gdb_addr) = flag_val(rest, "--gdb") {
                let mut s = match gdb_connect(gdb_addr) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e.replace('"', "'"));
                        process::exit(1);
                    }
                };
                let idc = gdb_read_u32(&mut s, map.dbgmcu_idcode_addr).unwrap_or(0);
                let bdtr = match gdb_read_u32(&mut s, map.tim1_bdtr_addr) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e.replace('"', "'"));
                        process::exit(1);
                    }
                };
                let ccer = match gdb_read_u32(&mut s, map.tim1_ccer_addr) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e.replace('"', "'"));
                        process::exit(1);
                    }
                };
                (format!("gdb_rsp:{gdb_addr}"), Some(idc), bdtr, ccer)
            } else {
                let Some(bdtr_s) = flag_val(rest, "--bdtr") else {
                    eprintln!("{{\"ok\":false,\"error\":\"provide --gdb HOST:PORT or --bdtr 0x... --ccer 0x...\"}}");
                    process::exit(2);
                };
                let bdtr = match parse_u32_hex_or_dec(bdtr_s) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("{{\"ok\":false,\"error\":\"{e}\"}}");
                        process::exit(2);
                    }
                };
                let ccer = flag_val(rest, "--ccer")
                    .and_then(|s| parse_u32_hex_or_dec(s).ok())
                    .unwrap_or(0x0DDD);
                ("offline_register_decode".into(), None, bdtr, ccer)
            };

            let rep = evaluate_stm32_tim1_registers(bdtr_raw, ccer_raw, timclk_mhz, min_db_ns, true, true);
            let j = JsonVal::Obj(vec![
                ("ok".into(), JsonVal::Bool(rep.verdict.is_pass())),
                ("schema".into(), JsonVal::Str("simbot-probe-tim1/1".into())),
                ("verdict".into(), JsonVal::Str(rep.verdict.code().into())),
                ("chip_family".into(), JsonVal::Str(map.chip_family.into())),
                ("source".into(), JsonVal::Str(source)),
                (
                    "dbgmcu_idcode".into(),
                    idcode
                        .map(|id| JsonVal::Str(format!("0x{id:08x} ({})", decode_stm32_dev_id(id))))
                        .unwrap_or(JsonVal::Null),
                ),
                ("bdtr_hex".into(), JsonVal::Str(format!("0x{:08x}", rep.bdtr_raw))),
                ("ccer_hex".into(), JsonVal::Str(format!("0x{:08x}", rep.ccer_raw))),
                ("dtg".into(), JsonVal::Num(f64::from(rep.dtg))),
                ("hw_deadtime_ns".into(), JsonVal::Num(f64::from(rep.hw_deadtime_ns))),
                ("required_min_deadband_ns".into(), JsonVal::Num(f64::from(min_db_ns))),
                ("bke_enabled".into(), JsonVal::Bool(rep.bke_enabled)),
                ("moe_enabled".into(), JsonVal::Bool(rep.moe_enabled)),
                ("aoe_auto_output".into(), JsonVal::Bool(rep.aoe_auto_output)),
                (
                    "low_side_ch1_3_active_low".into(),
                    JsonVal::Bool(rep.low_side_ch1_3_active_low),
                ),
                ("physical_acceptance".into(), JsonVal::Str("not_evaluated".into())),
            ]);
            println!("{}", j.to_json_string());
            if !rep.verdict.is_pass() {
                process::exit(1);
            }
        }
        other => {
            eprintln!(
                "{{\"ok\":false,\"error\":\"unknown_probe_subcommand:{}\"}}",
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
    fn gdb_rsp_reads_live_stm32_bdtr_register_from_mock_openocd() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = [0u8; 64];
            let n = s.read(&mut req).unwrap();
            let req_s = String::from_utf8_lossy(&req[..n]);
            assert!(req_s.contains("m40012c44,4"), "unexpected req: {req_s}");
            // 0x00001036 little-endian = "36100000" (BKE=1, DTG=0x36=54 -> 750 ns @ 72 MHz)
            let payload = "36100000";
            let csum = gdb_rsp_checksum(payload.as_bytes());
            let resp = format!("+${payload}#{csum:02x}");
            s.write_all(resp.as_bytes()).unwrap();
        });
        let mut client = gdb_connect(&addr).unwrap();
        let bdtr = gdb_read_u32(&mut client, 0x4001_2C44).unwrap();
        assert_eq!(bdtr, 0x0000_1036);
        let rep = evaluate_stm32_tim1_registers(bdtr, 0x0DDD, 72, 500, true, true);
        assert!(rep.verdict.is_pass());
        assert_eq!(rep.hw_deadtime_ns, 750);
        srv.join().unwrap();
    }
}
