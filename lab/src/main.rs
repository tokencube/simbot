//! `simbot-lab`: Tier 2 batteries-included pure-Rust Simbot binary (`MIT OR Apache-2.0`, zero C `libusb`).
//!
//! Inherits every zero-dep `simbot` command via `simbot_cli::dispatch(&args, LAB_COMMANDS)` and adds
//! progressive, lazy-initialized native hardware backends:
//! - `usb-native`: pure-Rust `nusb` enumeration with interface class/subclass/protocol detection
//!   (ADB `ff/42/01`, CDC-ACM `02/02`, DFU `fe/01`, HID, JTAG) mapped to `simbot_core::usb_atlas`.
//! - `probe-native`: pure-Rust `probe-rs` (over `nusb`) discovery for ST-Link, J-Link, CMSIS-DAP,
//!   ESP-USB-JTAG, FTDI, and Black Magic Probe + live read-only STM32 `TIM1 BDTR/CCER` SWD audit.

#![forbid(unsafe_code)]

use std::process;

use probe_rs::MemoryInterface;
use probe_rs::Permissions;
use probe_rs::probe::list::Lister;
use simbot_cli::commands::Cmd;
use simbot_cli::json_mini::JsonVal;
use simbot_core::{
    decode_stm32_dev_id, evaluate_stm32_tim1_registers, lookup_stm32_tim1_map,
    lookup_usb_fingerprint,
};

const LAB_COMMANDS: &[Cmd] = &[
    Cmd {
        name: "usb-native",
        usage: "simbot-lab usb-native [--json] [--only-boards]",
        summary: "Pure-Rust nusb enumeration with USB interface class detection (ADB ff/42/01, CDC, DFU, JTAG)",
    },
    Cmd {
        name: "probe-native",
        usage: "simbot-lab probe-native list|inspect-tim1 [--chip STM32F103C8] [--probe 0] [--json]",
        summary: "Pure-Rust probe-rs (ST-Link/J-Link/CMSIS-DAP/ESP-JTAG) SWD/JTAG discovery & live TIM1 audit",
    },
];

fn flag_val<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

fn cmd_usb_native(args: &[String]) {
    let want_json = args.iter().any(|a| a == "--json");
    let only_boards = args.iter().any(|a| a == "--only-boards");
    let devs = match nusb::list_devices() {
        Ok(it) => it.collect::<Vec<_>>(),
        Err(e) => {
            eprintln!("{{\"ok\":false,\"error\":\"nusb_list_failed:{e}\"}}");
            process::exit(1);
        }
    };

    let mut rows = Vec::new();
    for d in &devs {
        let vid = d.vendor_id();
        let pid = d.product_id();
        let fp = lookup_usb_fingerprint(vid, pid);
        let mut has_adb_iface = false;
        let mut has_cdc_iface = false;
        let mut has_dfu_iface = false;
        let mut ifaces = Vec::new();
        for iface in d.interfaces() {
            let (c, sc, p) = (iface.class(), iface.subclass(), iface.protocol());
            if c == 0xff && sc == 0x42 && p == 0x01 {
                has_adb_iface = true;
            }
            if c == 0x02 && sc == 0x02 {
                has_cdc_iface = true;
            }
            if c == 0xfe && sc == 0x01 {
                has_dfu_iface = true;
            }
            ifaces.push(format!("{c:02x}/{sc:02x}/{p:02x}"));
        }
        let is_lab = fp.is_some_and(|f| !matches!(f.kind, simbot_core::UsbDeviceKind::HostOrHub))
            || has_adb_iface
            || has_dfu_iface;
        if only_boards && !is_lab {
            continue;
        }
        rows.push(JsonVal::Obj(vec![
            ("vid_pid".into(), JsonVal::Str(format!("{vid:04x}:{pid:04x}"))),
            ("bus_id".into(), JsonVal::Str(d.bus_id().to_string())),
            ("device_address".into(), JsonVal::Num(f64::from(d.device_address()))),
            (
                "product".into(),
                JsonVal::Str(d.product_string().unwrap_or("").to_string()),
            ),
            (
                "manufacturer".into(),
                JsonVal::Str(d.manufacturer_string().unwrap_or("").to_string()),
            ),
            (
                "serial".into(),
                JsonVal::Str(d.serial_number().unwrap_or("").to_string()),
            ),
            ("has_adb_interface".into(), JsonVal::Bool(has_adb_iface)),
            ("has_cdc_serial".into(), JsonVal::Bool(has_cdc_iface)),
            ("has_usb_dfu".into(), JsonVal::Bool(has_dfu_iface)),
            (
                "interfaces".into(),
                JsonVal::Arr(ifaces.into_iter().map(JsonVal::Str).collect()),
            ),
            (
                "suggested_board".into(),
                fp.and_then(|f| f.suggested_board)
                    .map(|b| JsonVal::Str(b.into()))
                    .unwrap_or(JsonVal::Null),
            ),
        ]));
    }

    if want_json {
        let j = JsonVal::Obj(vec![
            ("ok".into(), JsonVal::Bool(true)),
            ("schema".into(), JsonVal::Str("simbot-usb-native/1".into())),
            ("backend".into(), JsonVal::Str("nusb".into())),
            ("device_count".into(), JsonVal::Num(rows.len() as f64)),
            ("devices".into(), JsonVal::Arr(rows)),
        ]);
        println!("{}", j.to_json_string());
    } else {
        println!("simbot-lab usb-native (pure-Rust nusb) · {} device(s)", rows.len());
        for r in &rows {
            let vp = r.get("vid_pid").and_then(JsonVal::as_str).unwrap_or("");
            let prod = r.get("product").and_then(JsonVal::as_str).unwrap_or("");
            let sn = r.get("serial").and_then(JsonVal::as_str).unwrap_or("");
            let board = r
                .get("suggested_board")
                .and_then(JsonVal::as_str)
                .map(|b| format!("  board={b}"))
                .unwrap_or_default();
            let mut tags = Vec::new();
            if r.get("has_adb_interface").and_then(JsonVal::as_bool) == Some(true) {
                tags.push("ADB(ff/42/01)");
            }
            if r.get("has_cdc_serial").and_then(JsonVal::as_bool) == Some(true) {
                tags.push("CDC-ACM");
            }
            if r.get("has_usb_dfu").and_then(JsonVal::as_bool) == Some(true) {
                tags.push("USB-DFU");
            }
            let tag_s = if tags.is_empty() {
                String::new()
            } else {
                format!("  [{}]", tags.join(","))
            };
            println!("  {vp}  {prod:<32}{board}{tag_s}  sn={sn}");
        }
    }
}

fn cmd_probe_native(args: &[String]) {
    let sub = args.first().map(String::as_str).unwrap_or("list");
    let rest = if args.len() > 1 { &args[1..] } else { &[] };
    let want_json = rest.iter().any(|a| a == "--json");
    let lister = Lister::new();
    let probes = lister.list_all();

    match sub {
        "list" => {
            if want_json {
                let items: Vec<JsonVal> = probes
                    .iter()
                    .enumerate()
                    .map(|(idx, p)| {
                        let fp = lookup_usb_fingerprint(p.vendor_id, p.product_id);
                        JsonVal::Obj(vec![
                            ("index".into(), JsonVal::Num(idx as f64)),
                            ("identifier".into(), JsonVal::Str(p.identifier.clone())),
                            (
                                "vid_pid".into(),
                                JsonVal::Str(format!("{:04x}:{:04x}", p.vendor_id, p.product_id)),
                            ),
                            (
                                "serial".into(),
                                p.serial_number
                                    .clone()
                                    .map(JsonVal::Str)
                                    .unwrap_or(JsonVal::Null),
                            ),
                            ("probe_type".into(), JsonVal::Str(format!("{:?}", p.probe_type()))),
                            (
                                "suggested_board".into(),
                                fp.and_then(|f| f.suggested_board)
                                    .map(|b| JsonVal::Str(b.into()))
                                    .unwrap_or(JsonVal::Null),
                            ),
                        ])
                    })
                    .collect();
                let j = JsonVal::Obj(vec![
                    ("ok".into(), JsonVal::Bool(true)),
                    ("schema".into(), JsonVal::Str("simbot-probe-native/1".into())),
                    ("backend".into(), JsonVal::Str("probe-rs".into())),
                    ("probe_count".into(), JsonVal::Num(items.len() as f64)),
                    ("probes".into(), JsonVal::Arr(items)),
                ]);
                println!("{}", j.to_json_string());
            } else {
                println!(
                    "simbot-lab probe-native list (pure-Rust probe-rs/nusb) · {} probe(s)",
                    probes.len()
                );
                for (idx, p) in probes.iter().enumerate() {
                    println!(
                        "  [{idx}] {:04x}:{:04x}  {:<32} type={:?}  sn={}",
                        p.vendor_id,
                        p.product_id,
                        p.identifier,
                        p.probe_type(),
                        p.serial_number.as_deref().unwrap_or("-")
                    );
                }
            }
        }
        "inspect-tim1" => {
            let idx: usize = flag_val(rest, "--probe")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let chip = flag_val(rest, "--chip").unwrap_or("STM32F103C8");
            let map_key = flag_val(rest, "--family").unwrap_or("stm32f103c8");
            let Some(map) = lookup_stm32_tim1_map(map_key) else {
                eprintln!("{{\"ok\":false,\"error\":\"unknown_stm32_family:{map_key}\"}}");
                process::exit(2);
            };
            let timclk_mhz = flag_val(rest, "--timclk-mhz")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(72);
            let min_db_ns = flag_val(rest, "--min-deadband-ns")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(500);
            let Some(info) = probes.get(idx) else {
                eprintln!("{{\"ok\":false,\"error\":\"probe_index_not_found:{idx}\"}}");
                process::exit(1);
            };
            let probe = match info.open() {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"probe_open_failed:{e}\"}}");
                    process::exit(1);
                }
            };
            let mut session = match probe.attach(chip, Permissions::default()) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"probe_attach_failed:{e}\"}}");
                    process::exit(1);
                }
            };
            let mut core = match session.core(0) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"core0_failed:{e}\"}}");
                    process::exit(1);
                }
            };
            let idcode = core.read_word_32(u64::from(map.dbgmcu_idcode_addr)).unwrap_or(0);
            let bdtr = match core.read_word_32(u64::from(map.tim1_bdtr_addr)) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"read_bdtr_failed:{e}\"}}");
                    process::exit(1);
                }
            };
            let ccer = match core.read_word_32(u64::from(map.tim1_ccer_addr)) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"read_ccer_failed:{e}\"}}");
                    process::exit(1);
                }
            };
            let rep = evaluate_stm32_tim1_registers(bdtr, ccer, timclk_mhz, min_db_ns, true, true);
            let j = JsonVal::Obj(vec![
                ("ok".into(), JsonVal::Bool(rep.verdict.is_pass())),
                ("schema".into(), JsonVal::Str("simbot-probe-tim1/1".into())),
                ("backend".into(), JsonVal::Str("probe-rs-swd".into())),
                ("verdict".into(), JsonVal::Str(rep.verdict.code().into())),
                (
                    "dbgmcu_idcode".into(),
                    JsonVal::Str(format!("0x{idcode:08x} ({})", decode_stm32_dev_id(idcode))),
                ),
                ("bdtr_hex".into(), JsonVal::Str(format!("0x{:08x}", rep.bdtr_raw))),
                ("ccer_hex".into(), JsonVal::Str(format!("0x{:08x}", rep.ccer_raw))),
                ("hw_deadtime_ns".into(), JsonVal::Num(f64::from(rep.hw_deadtime_ns))),
                ("bke_enabled".into(), JsonVal::Bool(rep.bke_enabled)),
                ("moe_enabled".into(), JsonVal::Bool(rep.moe_enabled)),
                ("physical_acceptance".into(), JsonVal::Str("not_evaluated".into())),
            ]);
            println!("{}", j.to_json_string());
            if !rep.verdict.is_pass() {
                process::exit(1);
            }
        }
        other => {
            eprintln!("{{\"ok\":false,\"error\":\"unknown_probe_native_subcommand:{other}\"}}");
            process::exit(2);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("usb-native") => cmd_usb_native(&args[2..]),
        Some("probe-native") => cmd_probe_native(&args[2..]),
        _ => {
            if !simbot_cli::dispatch(&args, LAB_COMMANDS) {
                let sub = args.get(1).map(String::as_str).unwrap_or("");
                eprintln!(
                    "{{\"ok\":false,\"error\":\"unknown_command:{}\"}}",
                    sub.replace(['"', '\\'], "")
                );
                process::exit(2);
            }
        }
    }
}
