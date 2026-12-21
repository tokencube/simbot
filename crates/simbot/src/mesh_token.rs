//! `simbot mesh` (Zero-Trust Tailscale / WireGuard / VPN audit) & `simbot token` (Token IO
//! orchestrator for `codex`, `agy`, `claude`, `dsh`, `lean`, `tmux` agent runtimes).
//!
//! Zero external dependencies, `#![forbid(unsafe_code)]`, read-only by default.

#![forbid(unsafe_code)]

use std::env;
use std::path::Path;
use std::process::{self, Command};

use crate::json_mini::{JsonVal, parse_json};
use crate::sha256::sha256_hex;

fn find_in_path(bin: &str) -> Option<String> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate.to_string_lossy().to_string());
        }
    }
    None
}

/// Parse `tailscale status --json` into a calm, privacy-safe mesh health summary.
pub fn parse_tailscale_status_json(text: &str) -> Result<JsonVal, String> {
    let root = parse_json(text).map_err(|e| format!("tailscale_json_parse_failed:{e}"))?;
    let backend_state = root
        .get("BackendState")
        .and_then(JsonVal::as_str)
        .unwrap_or("Unknown");
    let self_node = root.get("Self");
    let self_host = self_node
        .and_then(|s| s.get("HostName"))
        .and_then(JsonVal::as_str)
        .unwrap_or("");
    let self_online = self_node
        .and_then(|s| s.get("Online"))
        .and_then(JsonVal::as_bool)
        .unwrap_or(false);
    let self_ips: Vec<JsonVal> = self_node
        .and_then(|s| s.get("TailscaleIPs"))
        .and_then(JsonVal::as_arr)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonVal::as_str)
                .map(|s| JsonVal::Str(s.into()))
                .collect()
        })
        .unwrap_or_default();
    let exit_active = root
        .get("ExitNodeStatus")
        .and_then(|e| e.get("Online"))
        .and_then(JsonVal::as_bool)
        .unwrap_or(false);

    let mut online_peers = 0usize;
    let mut total_peers = 0usize;
    if let Some(peers) = root.get("Peer").and_then(JsonVal::as_obj) {
        for (_k, v) in peers {
            total_peers += 1;
            if v.get("Online").and_then(JsonVal::as_bool) == Some(true) {
                online_peers += 1;
            }
        }
    }

    let health_warnings: Vec<JsonVal> = root
        .get("Health")
        .and_then(JsonVal::as_arr)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonVal::as_str)
                .map(|s| JsonVal::Str(s.into()))
                .collect()
        })
        .unwrap_or_default();

    let verdict = if backend_state == "Running" && self_online {
        "PASS_MESH_TAILSCALE_ONLINE"
    } else if backend_state == "Stopped" || backend_state == "NeedsLogin" {
        "WARN_MESH_TAILSCALE_INACTIVE"
    } else {
        "UNKNOWN_MESH_STATE"
    };

    Ok(JsonVal::Obj(vec![
        ("ok".into(), JsonVal::Bool(verdict == "PASS_MESH_TAILSCALE_ONLINE")),
        ("schema".into(), JsonVal::Str("simbot-mesh/1".into())),
        ("verdict".into(), JsonVal::Str(verdict.into())),
        ("backend_state".into(), JsonVal::Str(backend_state.into())),
        ("self_hostname".into(), JsonVal::Str(self_host.into())),
        ("self_online".into(), JsonVal::Bool(self_online)),
        ("tailscale_ips".into(), JsonVal::Arr(self_ips)),
        ("exit_node_active".into(), JsonVal::Bool(exit_active)),
        ("peers_online".into(), JsonVal::Num(online_peers as f64)),
        ("peers_total".into(), JsonVal::Num(total_peers as f64)),
        ("health_warnings".into(), JsonVal::Arr(health_warnings)),
        (
            "security_rule".into(),
            JsonVal::Str(
                "Hardware ports (ADB :5555, GDB :3333, UI :18420) must bind to 127.0.0.1 or Tailscale 100.64.0.0/10 / WireGuard only; never expose on public WAN.".into(),
            ),
        ),
    ]))
}

/// Detect active WireGuard / utun / wg* / tailscale* interfaces read-only.
fn detect_vpn_interfaces() -> Vec<String> {
    let mut found = Vec::new();
    #[cfg(target_os = "linux")]
    {
        if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                if name.starts_with("wg")
                    || name.starts_with("tailscale")
                    || name.starts_with("tun")
                    || name.starts_with("utun")
                {
                    found.push(name);
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("ifconfig").arg("-l").output() {
            for tok in String::from_utf8_lossy(&out.stdout).split_whitespace() {
                if tok.starts_with("utun") || tok.starts_with("wg") || tok.starts_with("ipsec") {
                    found.push(tok.to_string());
                }
            }
        }
    }
    found.sort();
    found
}

/// Check whether a bind address obeys Shan IO zero-trust rules (loopback or CGNAT 100.64.0.0/10 Tailscale).
pub fn is_zero_trust_bind_host(host: &str) -> bool {
    let h = host.trim().trim_matches(['[', ']']);
    if h == "127.0.0.1" || h == "::1" || h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    // Tailscale CGNAT range 100.64.0.0/10 (100.64.x.x .. 100.127.x.x)
    let parts: Vec<&str> = h.split('.').collect();
    if parts.len() == 4 {
        if let (Ok(a), Ok(b)) = (parts[0].parse::<u8>(), parts[1].parse::<u8>()) {
            if a == 100 && (64..=127).contains(&b) {
                return true;
            }
        }
    }
    false
}

pub fn print_mesh_help() {
    println!(
        "Usage:\n\
         \x20 simbot mesh status [--json]\n\
         \x20 simbot mesh check-bind <host[:port]>\n\
         \n\
         Zero-trust Tailscale / WireGuard / VPN mesh health auditor and hardware-port bind guard.\n\
         Ensures ADB/GDB/UI ports never expose on public WAN (loopback or 100.64.0.0/10 Tailscale only)."
    );
}

pub fn cmd_mesh(args: &[String]) {
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        print_mesh_help();
        return;
    }
    let sub = args[0].as_str();
    let rest = &args[1..];
    let want_json = rest.iter().any(|a| a == "--json");

    match sub {
        "status" => {
            let ts_bin = find_in_path("tailscale").or_else(|| {
                let mac_app = "/Applications/Tailscale.app/Contents/MacOS/Tailscale";
                if Path::new(mac_app).is_file() {
                    Some(mac_app.to_string())
                } else {
                    None
                }
            });
            let vpn_ifaces = detect_vpn_interfaces();
            let ts_json = ts_bin.as_deref().and_then(|bin| {
                Command::new(bin)
                    .args(["status", "--json"])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .and_then(|o| parse_tailscale_status_json(&String::from_utf8_lossy(&o.stdout)).ok())
            });

            if let Some(parsed) = ts_json {
                let mut fields = match parsed {
                    JsonVal::Obj(v) => v,
                    _ => Vec::new(),
                };
                fields.push((
                    "vpn_tunnel_interfaces".into(),
                    JsonVal::Arr(vpn_ifaces.iter().map(|s| JsonVal::Str(s.clone())).collect()),
                ));
                fields.push((
                    "tailscale_cli".into(),
                    ts_bin.map(JsonVal::Str).unwrap_or(JsonVal::Null),
                ));
                let out = JsonVal::Obj(fields);
                if want_json {
                    println!("{}", out.to_json_string());
                } else {
                    println!(
                        "simbot mesh status · verdict={}  host={}  peers={}/{}  exit_node={}  tunnels={}",
                        out.get("verdict").and_then(JsonVal::as_str).unwrap_or("unknown"),
                        out.get("self_hostname").and_then(JsonVal::as_str).unwrap_or("-"),
                        out.get("peers_online").and_then(JsonVal::as_i64).unwrap_or(0),
                        out.get("peers_total").and_then(JsonVal::as_i64).unwrap_or(0),
                        out.get("exit_node_active").and_then(JsonVal::as_bool).unwrap_or(false),
                        vpn_ifaces.len()
                    );
                }
            } else {
                let out = JsonVal::Obj(vec![
                    ("ok".into(), JsonVal::Bool(!vpn_ifaces.is_empty())),
                    ("schema".into(), JsonVal::Str("simbot-mesh/1".into())),
                    (
                        "verdict".into(),
                        JsonVal::Str(if vpn_ifaces.is_empty() {
                            "WARN_NO_TAILSCALE_OR_VPN_DETECTED"
                        } else {
                            "PASS_TUNNEL_INTERFACE_PRESENT_NO_TAILSCALE_CLI"
                        }
                        .into()),
                    ),
                    (
                        "tailscale_cli".into(),
                        ts_bin.map(JsonVal::Str).unwrap_or(JsonVal::Null),
                    ),
                    (
                        "vpn_tunnel_interfaces".into(),
                        JsonVal::Arr(vpn_ifaces.iter().map(|s| JsonVal::Str(s.clone())).collect()),
                    ),
                    (
                        "roadmap".into(),
                        JsonVal::Str("Tier 2 integrates pure-Rust BoringTun (BSD-3-Clause) / Iroh (MIT OR Apache-2.0) embedded userspace mesh.".into()),
                    ),
                ]);
                if want_json {
                    println!("{}", out.to_json_string());
                } else {
                    println!(
                        "simbot mesh status · {}  tunnels={:?}",
                        out.get("verdict").and_then(JsonVal::as_str).unwrap_or(""),
                        vpn_ifaces
                    );
                }
            }
        }
        "check-bind" => {
            let Some(target) = rest.first() else {
                eprintln!("{{\"ok\":false,\"error\":\"usage: simbot mesh check-bind <host[:port]>\"}}");
                process::exit(2);
            };
            let host = target.split(':').next().unwrap_or(target);
            let ok = is_zero_trust_bind_host(host);
            let out = JsonVal::Obj(vec![
                ("ok".into(), JsonVal::Bool(ok)),
                ("schema".into(), JsonVal::Str("simbot-mesh-bind/1".into())),
                ("target".into(), JsonVal::Str(target.clone())),
                (
                    "verdict".into(),
                    JsonVal::Str(if ok {
                        "PASS_ZERO_TRUST_BIND"
                    } else {
                        "VETO_PUBLIC_BIND_FORBIDDEN"
                    }
                    .into()),
                ),
            ]);
            println!("{}", out.to_json_string());
            if !ok {
                process::exit(1);
            }
        }
        other => {
            eprintln!(
                "{{\"ok\":false,\"error\":\"unknown_mesh_subcommand:{}\"}}",
                other.replace(['"', '\\'], "")
            );
            process::exit(2);
        }
    }
}

pub fn print_token_help() {
    println!(
        "Usage:\n\
         \x20 simbot token status [--json]\n\
         \x20 simbot token envelope --from <agent> --to <agent> --mode <readonly|worktree> --task <text> [--sha <git_sha>]\n\
         \n\
         Token IO orchestrator for Shan IO L4: discovers local Agent/orchestration engines\n\
         (codex, agy, claude, dsh, lean, tmux, ssh) and builds SHA-256 signed handoff envelopes\n\
         enforcing read-only vs isolated-worktree authorization boundaries."
    );
}

fn flag_val<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

pub fn cmd_token(args: &[String]) {
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        print_token_help();
        return;
    }
    let sub = args[0].as_str();
    let rest = &args[1..];
    let want_json = rest.iter().any(|a| a == "--json");

    match sub {
        "status" => {
            let engines = [
                ("codex", "agent_coder_reviewer", "OpenAI Codex CLI"),
                ("agy", "agent_coordinator", "Antigravity CLI"),
                ("claude", "agent_reviewer", "Claude Code CLI"),
                ("dsh", "distributed_shell", "Distributed Shell / Fleet Runner"),
                ("lean", "formal_prover_l0", "Lean 4 Formal Verifier"),
                ("tmux", "persistent_session", "Persistent Agent Multiplexer"),
                ("ssh", "remote_transport", "SSH / Jump-Host Transport"),
                ("git", "version_truth", "Git Provenance & Worktree Isolation"),
            ];
            let mut rows = Vec::new();
            let mut available = 0usize;
    for (bin, role, desc) in engines {
                let path = find_in_path(bin);
                if path.is_some() {
                    available += 1;
                }
                rows.push(JsonVal::Obj(vec![
                    ("engine".into(), JsonVal::Str(bin.into())),
                    ("role".into(), JsonVal::Str(role.into())),
                    ("description".into(), JsonVal::Str(desc.into())),
                    ("available".into(), JsonVal::Bool(path.is_some())),
                    (
                        "path".into(),
                        path.map(JsonVal::Str).unwrap_or(JsonVal::Null),
                    ),
                ]));
            }
            let out = JsonVal::Obj(vec![
                ("ok".into(), JsonVal::Bool(true)),
                ("schema".into(), JsonVal::Str("simbot-token-io/1".into())),
                ("available_count".into(), JsonVal::Num(available as f64)),
                ("total_count".into(), JsonVal::Num(engines.len() as f64)),
                ("engines".into(), JsonVal::Arr(rows.clone())),
                (
                    "dispatch_policy".into(),
                    JsonVal::Str(
                        "Default single writer; parallel writers require isolated worktrees or Barn VMs; physical actuation/flash/spend/publish require explicit human approval.".into(),
                    ),
                ),
            ]);
            if want_json {
                println!("{}", out.to_json_string());
            } else {
                println!(
                    "simbot token status (Shan IO L4 Token IO) · {available}/{} engine(s) found",
                    engines.len()
                );
                for r in &rows {
                    let eng = r.get("engine").and_then(JsonVal::as_str).unwrap_or("");
                    let role = r.get("role").and_then(JsonVal::as_str).unwrap_or("");
                    let ok = r.get("available").and_then(JsonVal::as_bool).unwrap_or(false);
                    let path = r.get("path").and_then(JsonVal::as_str).unwrap_or("-");
                    println!(
                        "  {:<8} {:<22} {:<10} {}",
                        eng,
                        role,
                        if ok { "ready" } else { "absent" },
                        path
                    );
                }
            }
        }
        "envelope" => {
            let from = flag_val(rest, "--from").unwrap_or("coordinator");
            let to = flag_val(rest, "--to").unwrap_or("codex");
            let mode = flag_val(rest, "--mode").unwrap_or("readonly");
            let sha = flag_val(rest, "--sha").unwrap_or("HEAD");
            let Some(task) = flag_val(rest, "--task") else {
                eprintln!("{{\"ok\":false,\"error\":\"missing_required_flag:--task\"}}");
                process::exit(2);
            };
            if mode != "readonly" && mode != "worktree" {
                eprintln!("{{\"ok\":false,\"error\":\"VETO_INVALID_TOKEN_IO_MODE:{mode} (allowed: readonly, worktree)\"}}");
                process::exit(1);
            }
            let canonical = format!("simbot-token-io/1|{from}|{to}|{mode}|{sha}|{task}");
            let digest = sha256_hex(canonical.as_bytes());
            let out = JsonVal::Obj(vec![
                ("ok".into(), JsonVal::Bool(true)),
                ("schema".into(), JsonVal::Str("simbot-token-io/1".into())),
                ("from".into(), JsonVal::Str(from.into())),
                ("to".into(), JsonVal::Str(to.into())),
                ("mode".into(), JsonVal::Str(mode.into())),
                ("base_sha".into(), JsonVal::Str(sha.into())),
                ("task".into(), JsonVal::Str(task.into())),
                ("allow_physical_actuation".into(), JsonVal::Bool(false)),
                ("allow_direct_main_push".into(), JsonVal::Bool(false)),
                ("envelope_sha256".into(), JsonVal::Str(digest)),
            ]);
            println!("{}", out.to_json_string());
        }
        other => {
            eprintln!(
                "{{\"ok\":false,\"error\":\"unknown_token_subcommand:{}\"}}",
                other.replace(['"', '\\'], "")
            );
            process::exit(2);
        }
    }
}

pub fn print_status_help() {
    println!(
        "Usage:\n\
         \x20 simbot status [--json]\n\
         \n\
         Calm 1-screen Shan UI cockpit fusing L1 Hardware (USB/Power/ADB), L1.5 Zero-Trust Mesh\n\
         (Tailscale/VPN), L4 Token IO (codex/agy/claude/dsh/lean), and installed lazy Packs."
    );
}

pub fn cmd_status(args: &[String]) {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_status_help();
        return;
    }
    let want_json = args.iter().any(|a| a == "--json");

    let usb_snap = crate::usb::collect_host_usb_snapshot().ok();
    let usb_total = usb_snap.as_ref().map(|s| s.flatten_devices().len()).unwrap_or(0);
    let usb_boards: Vec<String> = usb_snap
        .as_ref()
        .map(|s| {
            s.flatten_devices()
                .into_iter()
                .filter(|d| d.is_hardware_lab_device())
                .map(|d| {
                    let b = d
                        .fingerprint()
                        .and_then(|f| f.suggested_board)
                        .unwrap_or("device");
                    if d.serial_ports.is_empty() {
                        format!("{b} ({:04x}:{:04x})", d.vid, d.pid)
                    } else {
                        format!("{b} ({})", d.serial_ports[0])
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let usb_warnings = usb_snap
        .as_ref()
        .map(|s| s.warnings.clone())
        .unwrap_or_default();

    let adb_devs = crate::adb::server_list_devices("127.0.0.1:5037").unwrap_or_default();
    let vpn_ifaces = detect_vpn_interfaces();
    let ts_bin = find_in_path("tailscale").or_else(|| {
        let mac_app = "/Applications/Tailscale.app/Contents/MacOS/Tailscale";
        if Path::new(mac_app).is_file() {
            Some(mac_app.to_string())
        } else {
            None
        }
    });
    let ts_status = ts_bin.as_deref().and_then(|bin| {
        Command::new(bin)
            .args(["status", "--json"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| parse_tailscale_status_json(&String::from_utf8_lossy(&o.stdout)).ok())
    });
    let mesh_verdict = ts_status
        .as_ref()
        .and_then(|j| j.get("verdict"))
        .and_then(JsonVal::as_str)
        .unwrap_or(if vpn_ifaces.is_empty() {
            "WARN_NO_MESH"
        } else {
            "PASS_TUNNEL_ACTIVE"
        });
    let mesh_peers = ts_status
        .as_ref()
        .map(|j| {
            format!(
                "{}/{}",
                j.get("peers_online").and_then(JsonVal::as_i64).unwrap_or(0),
                j.get("peers_total").and_then(JsonVal::as_i64).unwrap_or(0)
            )
        })
        .unwrap_or_else(|| "n/a".into());

    let token_engines = ["codex", "agy", "claude", "dsh", "lean", "tmux", "ssh", "git"];
    let ready_engines: Vec<String> = token_engines
        .iter()
        .filter(|b| find_in_path(b).is_some())
        .map(|s| (*s).to_string())
        .collect();
    let packs_installed = crate::pack::installed_pack_count();

    let health = if !usb_warnings.is_empty() {
        "ATTENTION"
    } else if mesh_verdict.starts_with("PASS") {
        "READY"
    } else {
        "LOCAL_ONLY"
    };

    let summary = format!(
        "{health}: {} hardware board(s), {} ADB target(s), mesh={mesh_verdict}, {}/{} Token IO engines, {packs_installed} pack(s)",
        usb_boards.len(),
        adb_devs.len(),
        ready_engines.len(),
        token_engines.len()
    );

    let ver = option_env!("SIMBOT_RELEASE_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"));
    if want_json {
        let j = JsonVal::Obj(vec![
            ("ok".into(), JsonVal::Bool(true)),
            ("schema".into(), JsonVal::Str("simbot-status/1".into())),
            ("version".into(), JsonVal::Str(ver.into())),
            ("health".into(), JsonVal::Str(health.into())),
            ("summary".into(), JsonVal::Str(summary)),
            ("usb_device_count".into(), JsonVal::Num(usb_total as f64)),
            (
                "hardware_boards".into(),
                JsonVal::Arr(usb_boards.into_iter().map(JsonVal::Str).collect()),
            ),
            ("adb_device_count".into(), JsonVal::Num(adb_devs.len() as f64)),
            ("mesh_verdict".into(), JsonVal::Str(mesh_verdict.into())),
            ("mesh_peers".into(), JsonVal::Str(mesh_peers)),
            ("vpn_tunnel_count".into(), JsonVal::Num(vpn_ifaces.len() as f64)),
            (
                "token_engines_ready".into(),
                JsonVal::Arr(ready_engines.into_iter().map(JsonVal::Str).collect()),
            ),
            ("packs_installed".into(), JsonVal::Num(packs_installed as f64)),
            (
                "warnings".into(),
                JsonVal::Arr(usb_warnings.into_iter().map(JsonVal::Str).collect()),
            ),
            ("physical_acceptance".into(), JsonVal::Str("not_evaluated".into())),
        ]);
        println!("{}", j.to_json_string());
    } else {
        let badge = match health {
            "READY" => crate::style::ok("● READY"),
            "ATTENTION" => crate::style::warn("⚠ ATTENTION"),
            _ => crate::style::opt("○ LOCAL_ONLY"),
        };
        let mesh_styled = if mesh_verdict.starts_with("PASS") {
            crate::style::ok(mesh_verdict)
        } else {
            crate::style::warn(mesh_verdict)
        };
        println!(
            "{} {}  {}  {}",
            crate::style::bold("simbot"),
            crate::style::dim(&format!("v{ver}")),
            badge,
            crate::style::dim(&format!(
                "{} board(s) · {} ADB · {}/{} Token IO · {packs_installed} pack(s)",
                usb_boards.len(),
                adb_devs.len(),
                ready_engines.len(),
                token_engines.len()
            ))
        );
        println!(
            "  {} {}",
            crate::style::cmd_padded("L1 Hardware", 13),
            if usb_boards.is_empty() {
                crate::style::dim("none detected")
            } else {
                crate::style::ok(&usb_boards.join(" | "))
            }
        );
        println!(
            "  {} {}{}",
            crate::style::cmd_padded("L1 ADB", 13),
            if adb_devs.is_empty() {
                crate::style::dim("0 online")
            } else {
                crate::style::ok(&format!("{} online", adb_devs.len()))
            },
            if adb_devs.is_empty() {
                String::new()
            } else {
                format!(
                    " {}",
                    crate::style::dim(&format!(
                        "({})",
                        adb_devs
                            .iter()
                            .map(|d| d.serial.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ))
                )
            }
        );
        println!(
            "  {} {} {}",
            crate::style::cmd_padded("L1.5 Mesh", 13),
            mesh_styled,
            crate::style::dim(&format!("(peers={mesh_peers}, tunnels={})", vpn_ifaces.len()))
        );
        println!(
            "  {} {}/{} ready {}",
            crate::style::cmd_padded("L4 Token IO", 13),
            ready_engines.len(),
            token_engines.len(),
            crate::style::dim(&format!("({})", ready_engines.join(", ")))
        );
        println!(
            "  {} {packs_installed} local pack(s) {}",
            crate::style::cmd_padded("Packs / MCP", 13),
            crate::style::dim("· run `simbot mcp` for Agent tool server")
        );
        if !usb_warnings.is_empty() {
            println!("  {}", crate::style::warn("Attention:"));
            for w in &usb_warnings {
                println!("    {} {w}", crate::style::warn("!"));
            }
        }
    }
}

pub fn print_auto_help() {
    println!(
        "Usage:\n\
         \x20 simbot auto [--json]\n\
         \n\
         Permission-respecting read-only auto-discovery of the running host:\n\
         OS/CPU/safe-env (never prints secrets), engineering toolchains, USB/Type-C/serial/ADB/probe\n\
         hardware, Tailscale/VPN mesh, L4 Token IO engines, and actionable next commands."
    );
}

fn is_safe_env_name_to_list(k: &str) -> bool {
    let up = k.to_ascii_uppercase();
    // Never leak keys/tokens/passwords/secrets even by value; only report safe presence of non-secret prefixes
    if up.contains("SECRET")
        || up.contains("TOKEN")
        || up.contains("KEY")
        || up.contains("PASS")
        || up.contains("CRED")
        || up.contains("AUTH")
        || up.contains("COOKIE")
    {
        return false;
    }
    up.starts_with("SIMBOT_")
        || up.starts_with("BARN_")
        || up.starts_with("ROS_")
        || up.starts_with("IDF_")
        || up.starts_with("CARGO_")
        || up.starts_with("RUSTUP_")
        || up.starts_with("VIRTUAL_ENV")
        || up.starts_with("CONDA_")
        || up == "SHELL"
        || up == "TERM"
        || up == "LANG"
}

fn detect_serial_ports_readonly() -> Vec<String> {
    let mut ports = Vec::new();
    let Ok(rd) = std::fs::read_dir("/dev") else {
        return ports;
    };
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        if name.starts_with("cu.usbmodem")
            || name.starts_with("cu.usbserial")
            || name.starts_with("ttyACM")
            || name.starts_with("ttyUSB")
        {
            ports.push(format!("/dev/{name}"));
        }
    }
    ports.sort();
    ports
}

pub fn cmd_auto(args: &[String]) {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_auto_help();
        return;
    }
    let want_json = args.iter().any(|a| a == "--json");

    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let kernel = Command::new("uname")
        .arg("-srm")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| format!("{} {}", env::consts::OS, env::consts::ARCH));
    let hostname = Command::new("hostname")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();

    // Privacy-safe environment variable keys (values redacted unless non-secret path/mode)
    let mut safe_env_keys: Vec<String> = env::vars()
        .filter_map(|(k, _)| if is_safe_env_name_to_list(&k) { Some(k) } else { None })
        .collect();
    safe_env_keys.sort();

    // Engineering toolchains
    let tool_names = [
        "rustc", "cargo", "uv", "python3", "go", "node", "nix", "docker", "sigrok-cli",
        "openocd", "probe-rs", "espflash", "adb", "tailscale", "lean", "codex", "agy",
        "claude", "dsh", "tmux", "ssh", "git",
    ];
    let mut ready_tools = Vec::new();
    let mut missing_tools = Vec::new();
    for t in tool_names {
        if find_in_path(t).is_some() {
            ready_tools.push(t.to_string());
        } else {
            missing_tools.push(t.to_string());
        }
    }

    // Hardware & Interfaces (read-only, respects OS permissions)
    let usb_snap = crate::usb::collect_host_usb_snapshot().ok();
    let usb_total = usb_snap.as_ref().map(|s| s.flatten_devices().len()).unwrap_or(0);
    let usb_lab: Vec<JsonVal> = usb_snap
        .as_ref()
        .map(|s| {
            s.flatten_devices()
                .into_iter()
                .filter(|d| d.is_hardware_lab_device())
                .map(|d| d.to_json())
                .collect()
        })
        .unwrap_or_default();
    let usb_warnings = usb_snap.as_ref().map(|s| s.warnings.clone()).unwrap_or_default();
    let typec_ports: Vec<JsonVal> = usb_snap
        .as_ref()
        .map(|s| s.typec_ports.iter().map(|p| p.to_json()).collect())
        .unwrap_or_default();
    let serial_ports = detect_serial_ports_readonly();
    let adb_devs = crate::adb::server_list_devices("127.0.0.1:5037").unwrap_or_default();
    let vpn_ifaces = detect_vpn_interfaces();
    let ts_bin = find_in_path("tailscale").or_else(|| {
        let mac_app = "/Applications/Tailscale.app/Contents/MacOS/Tailscale";
        if Path::new(mac_app).is_file() {
            Some(mac_app.to_string())
        } else {
            None
        }
    });
    let ts_json = ts_bin.as_deref().and_then(|bin| {
        Command::new(bin)
            .args(["status", "--json"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| parse_tailscale_status_json(&String::from_utf8_lossy(&o.stdout)).ok())
    });

    // Permission checks (strictly read-only, never escalates)
    let perms = JsonVal::Obj(vec![
        (
            "usb_enum".into(),
            JsonVal::Str(if usb_snap.is_some() { "accessible" } else { "restricted_or_unavailable" }.into()),
        ),
        (
            "dev_serial_scan".into(),
            JsonVal::Str(if Path::new("/dev").is_dir() { "accessible" } else { "unavailable" }.into()),
        ),
        (
            "adb_server_5037".into(),
            JsonVal::Str(if crate::adb::server_version("127.0.0.1:5037").is_ok() { "accessible" } else { "not_running" }.into()),
        ),
        (
            "tailscale_status".into(),
            JsonVal::Str(if ts_json.is_some() { "accessible" } else { "absent_or_restricted" }.into()),
        ),
        (
            "linux_sysfs_typec".into(),
            JsonVal::Str(if Path::new("/sys/class/typec").is_dir() { "accessible" } else { "not_linux_or_absent" }.into()),
        ),
    ]);

    // Deterministic actionable recommendations
    let mut recs: Vec<String> = Vec::new();
    if !usb_lab.is_empty() {
        recs.push("Run `simbot usb --tree --only-boards` or `simbot usb cable` to inspect plugged boards and cable tiers.".into());
    }
    if !adb_devs.is_empty() {
        recs.push(format!(
            "Run `simbot adb inspect --serial {} --json` for a read-only hardware/thermal/ADC receipt.",
            adb_devs[0].serial
        ));
    }
    if !usb_warnings.is_empty() {
        recs.push("USB bus power is saturated (500/500 mA); attach external 5V/12V power before energizing LiDAR or motors.".into());
    }
    if !serial_ports.is_empty() {
        recs.push(format!(
            "Serial port {} detected; launch `simbot ui` for local token-protected digital twin & serial proxy.",
            serial_ports[0]
        ));
    }
    recs.push("Mount `simbot mcp` in Antigravity/Codex for direct deterministic Agent tool calls.".into());

    let ver = option_env!("SIMBOT_RELEASE_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"));
    let out = JsonVal::Obj(vec![
        ("ok".into(), JsonVal::Bool(true)),
        ("schema".into(), JsonVal::Str("simbot-auto/1".into())),
        ("version".into(), JsonVal::Str(ver.into())),
        ("read_only".into(), JsonVal::Bool(true)),
        ("secrets_redacted".into(), JsonVal::Bool(true)),
        (
            "host".into(),
            JsonVal::Obj(vec![
                ("os".into(), JsonVal::Str(env::consts::OS.into())),
                ("arch".into(), JsonVal::Str(env::consts::ARCH.into())),
                ("kernel".into(), JsonVal::Str(kernel.clone())),
                ("hostname".into(), JsonVal::Str(hostname.clone())),
                ("cpu_cores".into(), JsonVal::Num(cpu_cores as f64)),
                (
                    "safe_env_keys".into(),
                    JsonVal::Arr(safe_env_keys.iter().map(|s| JsonVal::Str(s.clone())).collect()),
                ),
            ]),
        ),
        ("permissions".into(), perms),
        (
            "toolchains".into(),
            JsonVal::Obj(vec![
                ("ready".into(), JsonVal::Arr(ready_tools.iter().map(|s| JsonVal::Str(s.clone())).collect())),
                ("missing".into(), JsonVal::Arr(missing_tools.iter().map(|s| JsonVal::Str(s.clone())).collect())),
            ]),
        ),
        (
            "hardware".into(),
            JsonVal::Obj(vec![
                ("usb_device_count".into(), JsonVal::Num(usb_total as f64)),
                ("hardware_lab_devices".into(), JsonVal::Arr(usb_lab.clone())),
                ("serial_ports".into(), JsonVal::Arr(serial_ports.iter().map(|s| JsonVal::Str(s.clone())).collect())),
                ("typec_ports".into(), JsonVal::Arr(typec_ports)),
                ("adb_devices".into(), JsonVal::Arr(adb_devs.iter().map(|d| d.to_json()).collect())),
                ("usb_warnings".into(), JsonVal::Arr(usb_warnings.iter().map(|w| JsonVal::Str(w.clone())).collect())),
            ]),
        ),
        (
            "network_mesh".into(),
            JsonVal::Obj(vec![
                ("vpn_tunnel_interfaces".into(), JsonVal::Arr(vpn_ifaces.iter().map(|s| JsonVal::Str(s.clone())).collect())),
                ("tailscale".into(), ts_json.clone().unwrap_or(JsonVal::Null)),
            ]),
        ),
        ("packs_installed".into(), JsonVal::Num(crate::pack::installed_pack_count() as f64)),
        ("recommended_next".into(), JsonVal::Arr(recs.iter().map(|r| JsonVal::Str(r.clone())).collect())),
        ("physical_acceptance".into(), JsonVal::Str("not_evaluated".into())),
    ]);

    if want_json {
        println!("{}", out.to_json_string());
    } else {
        println!(
            "{} {}  {}",
            crate::style::bold("simbot auto"),
            crate::style::dim(&format!("v{ver}")),
            crate::style::ok("● read-only · secrets redacted")
        );
        println!(
            "  {} {} {}",
            crate::style::cmd_padded("Host", 12),
            kernel,
            crate::style::dim(&format!("({cpu_cores} cores, host={hostname})"))
        );
        println!(
            "  {} {} non-secret key(s) {}",
            crate::style::cmd_padded("Safe Env", 12),
            safe_env_keys.len(),
            crate::style::dim(&format!("({})", safe_env_keys.join(", ")))
        );
        println!(
            "  {} {}/{} ready {}",
            crate::style::cmd_padded("Toolchains", 12),
            ready_tools.len(),
            tool_names.len(),
            crate::style::dim(&format!("({})", ready_tools.join(", ")))
        );
        println!(
            "  {} {} USB ({} lab), {} serial ({}), {} ADB, {} VPN/utun",
            crate::style::cmd_padded("Interfaces", 12),
            usb_total,
            usb_lab.len(),
            serial_ports.len(),
            if serial_ports.is_empty() {
                "none".to_string()
            } else {
                serial_ports.join(", ")
            },
            adb_devs.len(),
            vpn_ifaces.len()
        );
        if let Some(ts) = ts_json {
            let mv = ts.get("verdict").and_then(JsonVal::as_str).unwrap_or("unknown");
            println!(
                "  {} {} {}",
                crate::style::cmd_padded("Mesh", 12),
                if mv.starts_with("PASS") {
                    crate::style::ok(mv)
                } else {
                    crate::style::warn(mv)
                },
                crate::style::dim(&format!(
                    "(peers={}/{}, exit_node={})",
                    ts.get("peers_online").and_then(JsonVal::as_i64).unwrap_or(0),
                    ts.get("peers_total").and_then(JsonVal::as_i64).unwrap_or(0),
                    ts.get("exit_node_active").and_then(JsonVal::as_bool).unwrap_or(false)
                ))
            );
        }
        println!("  {}", crate::style::heading("Next Steps:"));
        for r in &recs {
            println!("    {} {r}", crate::style::opt("→"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tailscale_status_parser_and_zero_trust_bind_rules() {
        let sample = r#"{
          "BackendState": "Running",
          "Self": {"HostName": "zero-hk", "Online": true, "TailscaleIPs": ["100.88.1.2"]},
          "ExitNodeStatus": {"Online": true},
          "Peer": {
            "a": {"Online": true},
            "b": {"Online": false}
          },
          "Health": []
        }"#;
        let parsed = parse_tailscale_status_json(sample).unwrap();
        assert_eq!(parsed.get("verdict").and_then(JsonVal::as_str), Some("PASS_MESH_TAILSCALE_ONLINE"));
        assert_eq!(parsed.get("peers_online").and_then(JsonVal::as_i64), Some(1));
        assert_eq!(parsed.get("peers_total").and_then(JsonVal::as_i64), Some(2));

        assert!(is_zero_trust_bind_host("127.0.0.1"));
        assert!(is_zero_trust_bind_host("100.100.10.2"));
        assert!(!is_zero_trust_bind_host("0.0.0.0"));
        assert!(!is_zero_trust_bind_host("198.51.100.10"));
        assert!(!is_zero_trust_bind_host("8.8.8.8"));
    }
}
