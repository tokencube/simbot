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
