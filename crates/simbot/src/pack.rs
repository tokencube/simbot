//! `simbot pack`: progressive, lazy-loaded hardware & chip-pack asset manager (Skill / MCP pattern).
//!
//! Keeps `simbot`'s resident memory tiny while allowing on-demand installation and SHA-256
//! integrity verification of large chip CMSIS-Packs, 3D board twins, and Tier-2 lab plugins
//! under `$SIMBOT_PACK_DIR` (default `~/.simbot/packs`). Zero external deps, `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

use crate::json_mini::{JsonVal, parse_json};
use crate::sha256::sha256_hex;

#[derive(Debug, Clone, Copy)]
pub struct CatalogPack {
    pub id: &'static str,
    pub layer: &'static str,
    pub license: &'static str,
    pub est_disk_mb: u32,
    pub summary: &'static str,
}

pub const PACK_CATALOG: &[CatalogPack] = &[
    CatalogPack {
        id: "chip-packs-stm32",
        layer: "L1/L2",
        license: "MIT OR Apache-2.0",
        est_disk_mb: 12,
        summary: "STM32F1/F4/G4/H7 CMSIS-Pack register maps, TIM1/TIM8 interlock tables & flash algorithms",
    },
    CatalogPack {
        id: "chip-packs-nrf54",
        layer: "L1/L2",
        license: "MIT OR Apache-2.0",
        est_disk_mb: 4,
        summary: "Nordic nRF54L15 / nRF5340 1.8V VDDIO board specs & SWD descriptors",
    },
    CatalogPack {
        id: "chip-packs-esp32",
        layer: "L1/L2",
        license: "MIT OR Apache-2.0",
        est_disk_mb: 5,
        summary: "Espressif ESP32-C5 / ESP32-S3 strapping, pinmux, partition & USB-JTAG descriptors",
    },
    CatalogPack {
        id: "lab-nusb-probe-rs",
        layer: "L1",
        license: "MIT OR Apache-2.0",
        est_disk_mb: 16,
        summary: "Tier-2 pure-Rust nusb + probe-rs native ST-Link/J-Link/CMSIS-DAP/ESP-JTAG/RTT plugin",
    },
    CatalogPack {
        id: "mesh-boringtun-iroh",
        layer: "L1.5",
        license: "BSD-3-Clause / MIT OR Apache-2.0",
        est_disk_mb: 8,
        summary: "Embedded userspace WireGuard (BoringTun) + QUIC P2P mesh (Iroh) zero-root tunnel pack",
    },
    CatalogPack {
        id: "viz-rerun-mcap",
        layer: "L3",
        license: "MIT OR Apache-2.0",
        est_disk_mb: 22,
        summary: "Multimodal 3D + waveform + MCAP/VCD trajectory replay pack (Rerun integration)",
    },
];

pub fn pack_root_dir() -> PathBuf {
    if let Ok(custom) = env::var("SIMBOT_PACK_DIR") {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom);
        }
    }
    if let Ok(home) = env::var("HOME") {
        return PathBuf::from(home).join(".simbot").join("packs");
    }
    env::temp_dir().join("simbot-packs")
}

pub fn is_safe_pack_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn install_local_pack(
    root: &Path,
    pack_id: &str,
    src_file: &Path,
    expected_sha256: &str,
) -> Result<JsonVal, String> {
    if !is_safe_pack_id(pack_id) {
        return Err(format!("VETO_INVALID_PACK_ID:{pack_id}"));
    }
    let data = fs::read(src_file).map_err(|e| format!("pack_read_failed:{e}"))?;
    let actual_sha = sha256_hex(&data);
    if !actual_sha.eq_ignore_ascii_case(expected_sha256.trim()) {
        return Err(format!(
            "VETO_PACK_SHA256_MISMATCH:expected={} actual={}",
            expected_sha256.trim(),
            actual_sha
        ));
    }
    let dest_dir = root.join(pack_id);
    fs::create_dir_all(&dest_dir).map_err(|e| format!("pack_mkdir_failed:{e}"))?;
    let payload_path = dest_dir.join("payload.bin");
    fs::write(&payload_path, &data).map_err(|e| format!("pack_write_failed:{e}"))?;
    let manifest = JsonVal::Obj(vec![
        ("schema".into(), JsonVal::Str("simbot-pack-manifest/1".into())),
        ("id".into(), JsonVal::Str(pack_id.into())),
        ("bytes".into(), JsonVal::Num(data.len() as f64)),
        ("sha256".into(), JsonVal::Str(actual_sha.clone())),
    ]);
    fs::write(dest_dir.join("manifest.json"), manifest.to_json_string())
        .map_err(|e| format!("pack_manifest_write_failed:{e}"))?;
    Ok(JsonVal::Obj(vec![
        ("ok".into(), JsonVal::Bool(true)),
        ("schema".into(), JsonVal::Str("simbot-pack/1".into())),
        ("id".into(), JsonVal::Str(pack_id.into())),
        ("bytes".into(), JsonVal::Num(data.len() as f64)),
        ("sha256".into(), JsonVal::Str(actual_sha)),
        ("installed_dir".into(), JsonVal::Str(dest_dir.to_string_lossy().to_string())),
    ]))
}

pub fn verify_installed_packs(root: &Path) -> (bool, Vec<JsonVal>) {
    let mut results = Vec::new();
    let mut all_ok = true;
    let Ok(rd) = fs::read_dir(root) else {
        return (true, results);
    };
    let mut dirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
    dirs.sort();
    for dir in dirs {
        let id = dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string();
        let mtxt = fs::read_to_string(dir.join("manifest.json")).unwrap_or_default();
        let parsed = parse_json(&mtxt).ok();
        let expected = parsed
            .as_ref()
            .and_then(|j| j.get("sha256"))
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        let payload = fs::read(dir.join("payload.bin"));
        let (ok, verdict) = match payload {
            Ok(bytes) if !expected.is_empty() => {
                let got = sha256_hex(&bytes);
                if got.eq_ignore_ascii_case(&expected) {
                    (true, "PASS_PACK_VERIFIED")
                } else {
                    (false, "VETO_PACK_TAMPERED")
                }
            }
            _ => (false, "VETO_PACK_CORRUPT_OR_MISSING_MANIFEST"),
        };
        if !ok {
            all_ok = false;
        }
        results.push(JsonVal::Obj(vec![
            ("id".into(), JsonVal::Str(id)),
            ("ok".into(), JsonVal::Bool(ok)),
            ("verdict".into(), JsonVal::Str(verdict.into())),
            ("sha256".into(), JsonVal::Str(expected)),
        ]));
    }
    (all_ok, results)
}

pub fn installed_pack_count() -> usize {
    let (_, items) = verify_installed_packs(&pack_root_dir());
    items.len()
}

pub fn print_pack_help() {
    println!(
        "Usage:\n\
         \x20 simbot pack list [--json]\n\
         \x20 simbot pack install-local <file> --id <pack_id> --sha256 <hex>\n\
         \x20 simbot pack verify [--json]\n\
         \x20 simbot pack remove <pack_id>\n\
         \n\
         Progressive lazy-loaded hardware & chip-pack manager (Skill/MCP pattern).\n\
         Packs remain dormant on disk (0 B RAM) until requested and are verified by SHA-256.\n\
         Override pack root via SIMBOT_PACK_DIR (default: ~/.simbot/packs)."
    );
}

fn flag_val<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

pub fn cmd_pack(args: &[String]) {
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        print_pack_help();
        return;
    }
    let sub = args[0].as_str();
    let rest = &args[1..];
    let want_json = rest.iter().any(|a| a == "--json");
    let root = pack_root_dir();

    match sub {
        "list" => {
            let (_, installed) = verify_installed_packs(&root);
            let catalog_json: Vec<JsonVal> = PACK_CATALOG
                .iter()
                .map(|c| {
                    let inst = installed
                        .iter()
                        .find(|x| x.get("id").and_then(JsonVal::as_str) == Some(c.id));
                    let status = match inst {
                        Some(v) if v.get("ok").and_then(JsonVal::as_bool) == Some(true) => {
                            "installed_verified"
                        }
                        Some(_) => "installed_tampered",
                        None => "available_lazy",
                    };
                    JsonVal::Obj(vec![
                        ("id".into(), JsonVal::Str(c.id.into())),
                        ("layer".into(), JsonVal::Str(c.layer.into())),
                        ("license".into(), JsonVal::Str(c.license.into())),
                        ("est_disk_mb".into(), JsonVal::Num(f64::from(c.est_disk_mb))),
                        ("status".into(), JsonVal::Str(status.into())),
                        ("summary".into(), JsonVal::Str(c.summary.into())),
                    ])
                })
                .collect();
            let out = JsonVal::Obj(vec![
                ("ok".into(), JsonVal::Bool(true)),
                ("schema".into(), JsonVal::Str("simbot-pack/1".into())),
                ("pack_dir".into(), JsonVal::Str(root.to_string_lossy().to_string())),
                ("installed_count".into(), JsonVal::Num(installed.len() as f64)),
                ("catalog".into(), JsonVal::Arr(catalog_json.clone())),
            ]);
            if want_json {
                println!("{}", out.to_json_string());
            } else {
                println!(
                    "simbot pack list (dir={}, {} installed)",
                    root.to_string_lossy(),
                    installed.len()
                );
                for c in PACK_CATALOG {
                    let st = catalog_json
                        .iter()
                        .find(|j| j.get("id").and_then(JsonVal::as_str) == Some(c.id))
                        .and_then(|j| j.get("status"))
                        .and_then(JsonVal::as_str)
                        .unwrap_or("available_lazy");
                    println!(
                        "  {:<22} {:<6} {:<18} ~{:>2} MB  {}",
                        c.id, c.layer, st, c.est_disk_mb, c.summary
                    );
                }
            }
        }
        "install-local" => {
            let Some(file_arg) = rest.first() else {
                eprintln!("{{\"ok\":false,\"error\":\"usage: simbot pack install-local <file> --id <id> --sha256 <hex>\"}}");
                process::exit(2);
            };
            let (Some(id), Some(sha)) = (flag_val(rest, "--id"), flag_val(rest, "--sha256")) else {
                eprintln!("{{\"ok\":false,\"error\":\"missing_required_flags:--id_and_--sha256\"}}");
                process::exit(2);
            };
            match install_local_pack(&root, id, Path::new(file_arg), sha) {
                Ok(j) => println!("{}", j.to_json_string()),
                Err(e) => {
                    eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e.replace('"', "'"));
                    process::exit(1);
                }
            }
        }
        "verify" => {
            let (all_ok, items) = verify_installed_packs(&root);
            let out = JsonVal::Obj(vec![
                ("ok".into(), JsonVal::Bool(all_ok)),
                ("schema".into(), JsonVal::Str("simbot-pack/1".into())),
                ("pack_dir".into(), JsonVal::Str(root.to_string_lossy().to_string())),
                ("verified_count".into(), JsonVal::Num(items.len() as f64)),
                ("packs".into(), JsonVal::Arr(items)),
            ]);
            println!("{}", out.to_json_string());
            if !all_ok {
                process::exit(1);
            }
        }
        "remove" => {
            let Some(id) = rest.first() else {
                eprintln!("{{\"ok\":false,\"error\":\"usage: simbot pack remove <pack_id>\"}}");
                process::exit(2);
            };
            if !is_safe_pack_id(id) {
                eprintln!("{{\"ok\":false,\"error\":\"VETO_INVALID_PACK_ID:{id}\"}}");
                process::exit(1);
            }
            let target = root.join(id);
            if !target.exists() {
                eprintln!("{{\"ok\":false,\"error\":\"pack_not_installed:{id}\"}}");
                process::exit(1);
            }
            if let Err(e) = fs::remove_dir_all(&target) {
                eprintln!("{{\"ok\":false,\"error\":\"pack_remove_failed:{e}\"}}");
                process::exit(1);
            }
            println!("{{\"ok\":true,\"removed\":\"{id}\"}}");
        }
        other => {
            eprintln!(
                "{{\"ok\":false,\"error\":\"unknown_pack_subcommand:{}\"}}",
                other.replace(['"', '\\'], "")
            );
            process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_install_verify_tamper_detection_and_path_traversal_veto() {
        let tmp = env::temp_dir().join(format!("simbot-pack-test-{}", process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let src = tmp.join("chip.pack");
        let payload = b"simbot-cmsis-stm32-pack-v1";
        fs::write(&src, payload).unwrap();
        let good_sha = sha256_hex(payload);

        // Path traversal rejected
        assert!(!is_safe_pack_id("../evil"));
        assert!(install_local_pack(&tmp, "../evil", &src, &good_sha).is_err());

        // Wrong SHA-256 rejected
        let bad = install_local_pack(&tmp, "chip-packs-stm32", &src, &"0".repeat(64)).unwrap_err();
        assert!(bad.starts_with("VETO_PACK_SHA256_MISMATCH"));

        // Exact SHA-256 installs and verifies
        let ok = install_local_pack(&tmp, "chip-packs-stm32", &src, &good_sha).unwrap();
        assert_eq!(ok.get("ok").and_then(JsonVal::as_bool), Some(true));
        let (all_ok, items) = verify_installed_packs(&tmp);
        assert!(all_ok);
        assert_eq!(items.len(), 1);

        // Tampering payload is detected immediately
        fs::write(tmp.join("chip-packs-stm32/payload.bin"), b"tampered").unwrap();
        let (tamper_ok, items2) = verify_installed_packs(&tmp);
        assert!(!tamper_ok);
        assert_eq!(
            items2[0].get("verdict").and_then(JsonVal::as_str),
            Some("VETO_PACK_TAMPERED")
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
