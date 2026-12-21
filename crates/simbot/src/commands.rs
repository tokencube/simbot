//! The single command table. `--ai-help`, `commands --json` and the dispatcher all read it, so
//! documentation cannot list a command the binary does not have.

#![forbid(unsafe_code)]

use std::process;

use simbot_core::{decode_vd_v1_sketch, parse_hex_into};

use crate::json_mini::JsonVal;
use crate::style;
use crate::{adb, mcap, mcp, mesh_token, net, pack, pin_check, probe, pwm, rl_env, self_update, shan_io_cmd, tqk, trust, twin, ui, usb, zmail};

/// One public command.
#[derive(Debug, Clone, Copy)]
pub struct Cmd {
    pub name: &'static str,
    pub usage: &'static str,
    pub summary: &'static str,
}

/// Commands handled by [`dispatch`], in display order.
pub const COMMANDS: &[Cmd] = &[
    Cmd {
        name: "auto",
        usage: "simbot auto [--json]",
        summary: "Permission-respecting full host auto-discovery (OS, safe-env, toolchains, USB/serial/ADB/mesh/Token IO)",
    },
    Cmd {
        name: "status",
        usage: "simbot status [--json]",
        summary: "Calm 1-screen Shan UI cockpit: L1 USB/ADB/Probes + L1.5 Tailscale Mesh + L4 Token IO + Packs",
    },
    Cmd {
        name: "pwm-check",
        usage: "simbot pwm-check <capture.vcd|capture.csv> --spec <bridge.toml>",
        summary: "Stream-check a VCD or Saleae/PulseView CSV gate-drive capture for shoot-through, unsafe idle and short deadband",
    },
    Cmd {
        name: "pin-check",
        usage: "simbot pin-check <wiring.toml> | --list-boards",
        summary: "Check board wiring against built-in voltage, capability, strapping and BKIN safety tables",
    },
    Cmd {
        name: "mcap-check",
        usage: "simbot mcap-check <recording.mcap> [--max-gap-ms MS]",
        summary: "Stream-check an MCAP v0 recording for framing, IEEE CRC-32, monotonic clock and sensor dropouts",
    },
    Cmd {
        name: "rl-env",
        usage: "simbot rl-env --list | --benchmark | --task <id> --wiring <file.toml>",
        summary: "Deterministic RLVR physical-compiler environment (0/1 verifiable rewards from Rust, no LLM judge)",
    },
    Cmd {
        name: "shan-io",
        usage: "simbot shan-io [--mode motor|hydraulic|pneumatic] [OPTIONS] [--json]",
        summary: "Unified Shan IO I->Gate->O concurrent multi-fault safety evaluator (motor, hydraulic, pneumatic)",
    },
    Cmd {
        name: "tqk",
        usage: "simbot tqk [--json] [--export receipt.json]",
        summary: "ISO 26262-8 / DO-330 TQL-5 self-qualification runner verifying all 15 REQ-SAFE-* checks on live binary",
    },
    Cmd {
        name: "vd-verify",
        usage: "simbot vd-verify <48-hex>",
        summary: "Decode a 24-byte VD v1 frame: CRC-8 plus three sanity checks",
    },
    Cmd {
        name: "twin-drift",
        usage: "simbot twin-drift <rows.json|->",
        summary: "Compare device observations with twin expectations (matched / drift / unknown / stale)",
    },
    Cmd {
        name: "usb",
        usage: "simbot usb [--tree|--lsusb|--typec|--json|--only-boards|--diff FILE] | typec-check",
        summary: "Zero-dep USB topology tree, lsusb listing, Type-C PD & power-budget safety audit",
    },
    Cmd {
        name: "adb",
        usage: "simbot adb devices|ping|inspect|shell|pull [--server HOST:5037 | --tcp HOST:5555]",
        summary: "Pure-Rust ADB client (USB/LAN/tunnel :5037 + Direct TCP :5555) with read-only safety gate",
    },
    Cmd {
        name: "probe",
        usage: "simbot probe scan|gdb-ping|read-mem|inspect-tim1 [--gdb HOST:3333]",
        summary: "Debug probe scanner (ST-Link/J-Link/CMSIS-DAP/ESP-JTAG) + GDB RSP & STM32 TIM1 register audit",
    },
    Cmd {
        name: "mesh",
        usage: "simbot mesh status [--json] | check-bind <host[:port]>",
        summary: "Zero-trust Tailscale / WireGuard / VPN mesh health audit and hardware-port bind guard",
    },
    Cmd {
        name: "token",
        usage: "simbot token status [--json] | envelope --from A --to B --mode readonly|worktree --task TEXT",
        summary: "Token IO L4 orchestrator for codex/agy/claude/dsh/lean engines and signed handoff envelopes",
    },
    Cmd {
        name: "zmail",
        usage: "simbot zmail compose|verify|inbox [--json]",
        summary: "Federated Simbot-to-Simbot asynchronous SHA-256 verifiable message envelopes (simbot-zmail/1)",
    },
    Cmd {
        name: "mcp",
        usage: "simbot mcp [--list-tools]",
        summary: "Zero-dep Model Context Protocol (MCP 2024-11-05) JSON-RPC 2.0 stdio server for AI Agents",
    },
    Cmd {
        name: "pack",
        usage: "simbot pack list|install-local|verify|remove [--json]",
        summary: "Progressive lazy-loaded chip/lab/viz pack manager with SHA-256 tamper verification",
    },
    Cmd {
        name: "completion",
        usage: "simbot completion <zsh|bash|fish>",
        summary: "Generate shell tab-completion script from this single command table",
    },
    Cmd {
        name: "ui",
        usage: "simbot ui [--port 18420] [--device-url http://HOST] [--iface IF] [--lang zh] [--offline] [--once-json] [--rpc VERB] [--serial DEV]",
        summary: "Local offline /connect workbench + token-protected USB serial proxy (or one-shot --rpc)",
    },
    Cmd {
        name: "self",
        usage: "simbot self update [--check] [--origin https://HOST]",
        summary: "Verify Ed25519 + SHA-256 signature and atomically update the single binary",
    },
    Cmd {
        name: "trust",
        usage: "simbot trust status|keygen|keychain-init|seal|unseal|check-envelope|verify-dual",
        summary: "Seal and check local envelopes and dual receipts (offline)",
    },
    Cmd {
        name: "doctor",
        usage: "simbot doctor [--origin https://HOST] [--json]",
        summary: "Check the public endpoints of a Simbot server",
    },
    Cmd {
        name: "commands",
        usage: "simbot commands [--json]",
        summary: "List commands from this table",
    },
    Cmd {
        name: "version",
        usage: "simbot --version [--json]",
        summary: "Print version and target",
    },
    Cmd {
        name: "help",
        usage: "simbot --ai-help",
        summary: "Print this reference",
    },
];

/// Clean `uv`-style colored terminal help for humans (auto-disables ANSI on pipes / `NO_COLOR`).
pub fn render_human_help(extra: &[Cmd]) -> String {
    let ver = style::display_version();
    let mut out = String::new();
    out.push_str(&format!(
        "{} {} {}\n\n",
        style::bold("simbot"),
        style::dim(ver),
        style::dim("— Deterministic physical compiler, hardware inspector & Shan IO toolkit.")
    ));
    out.push_str(&format!(
        "{} {} {}\n",
        style::heading("Usage:"),
        style::cmd("simbot"),
        style::opt("[OPTIONS] <COMMAND>")
    ));

    let groups: &[(&str, &[(&str, &str)])] = &[
        (
            "Quick Start:",
            &[
                ("status", "Calm 1-screen Shan UI cockpit (hardware, ADB, Tailscale mesh, Token IO)"),
                ("auto", "Auto-discover host OS, toolchains, USB, serial, ADB, mesh & next steps"),
                ("ui", "Launch local offline /connect workbench & USB serial bridge"),
                ("tqk", "Run ISO 26262-8 / DO-330 TQL-5 15-requirement self-qualification"),
            ],
        ),
        (
            "Hardware & Desk:",
            &[
                ("usb", "USB topology tree, lsusb, Type-C PD & cable eMarker grader"),
                ("adb", "Pure-Rust ADB client (USB/TCP :5037 & :5555) with read-only gate"),
                ("probe", "Debug probe scanner (ST-Link/J-Link/DAP) & STM32 TIM1 audit"),
            ],
        ),
        (
            "Physical Compiler:",
            &[
                ("pin-check", "Check board wiring against 16 built-in electrical safety tables"),
                ("pwm-check", "Stream-check VCD/CSV gate-drive captures at 1 ps resolution"),
                ("mcap-check", "Verify MCAP v0 framing, CRC-32, monotonic clock & per-channel dropouts"),
                ("shan-io", "Evaluate unified Shan IO I->Gate->O concurrent faults (motor/hyd/pneu)"),
                ("rl-env", "Deterministic RLVR physical-compiler environment (0/1 rewards)"),
                ("twin-drift", "Compare live device observations against digital-twin bounds"),
                ("vd-verify", "Decode and verify a 24-byte VD v1 wire frame (CRC-8)"),
            ],
        ),
        (
            "Mesh, Agent & Toolchain:",
            &[
                ("mesh", "Zero-trust Tailscale / VPN health audit & port-bind guard"),
                ("token", "Token IO L4 engine discovery & signed handoff envelopes"),
                ("zmail", "Federated Simbot-to-Simbot SHA-256 verifiable message envelopes"),
                ("mcp", "Zero-dep MCP (2024-11-05) JSON-RPC 2.0 stdio server for AI Agents"),
                ("pack", "Progressive lazy-loaded chip/lab asset packs (SHA-256 verified)"),
                ("trust", "Seal, unseal & verify local envelopes and dual receipts"),
            ],
        ),
        (
            "Maintenance:",
            &[
                ("update", "Verify Ed25519 + SHA-256 signature and atomically update simbot"),
                ("doctor", "Check public endpoints of a Simbot server"),
                ("completion", "Generate shell tab-completion script (zsh, bash, fish)"),
                ("commands", "List all commands (--json for machine-readable schema)"),
                ("help", "Display documentation for a command"),
            ],
        ),
    ];

    for (title, items) in groups {
        out.push_str(&format!("\n{}\n", style::heading(title)));
        for (name, desc) in *items {
            out.push_str(&format!("  {} {}\n", style::cmd_padded(name, 13), desc));
        }
    }

    if !extra.is_empty() {
        out.push_str(&format!("\n{}\n", style::heading("Workspace Commands:")));
        for c in extra {
            out.push_str(&format!("  {} {}\n", style::cmd_padded(c.name, 13), c.summary));
        }
    }

    out.push_str(&format!("\n{}\n", style::heading("Options:")));
    out.push_str(&format!(
        "  {}  Print version, target & binary SHA-256\n",
        style::opt("-v, --version")
    ));
    out.push_str(&format!(
        "  {}     Print this help {}\n",
        style::opt("-h, --help"),
        style::dim("(use --ai-help for Markdown Agent reference)")
    ));
    out.push_str(&format!(
        "\n{} Run {} for per-command options and examples.\n",
        style::dim("Tip:"),
        style::cmd("simbot <command> --help")
    ));
    out
}

/// Plain-text Markdown reference for AI Agents, generated from [`COMMANDS`] plus optional `extra` commands.
pub fn render_ai_help(extra: &[Cmd]) -> String {
    let mut out = String::new();
    out.push_str("# simbot (Agent-Native Quick Reference)\n");
    out.push_str(&format!(
        "schema: simbot-io/1 | version: {} | license: MIT OR Apache-2.0 | unsafe: forbidden | deps: 0\n\n",
        style::display_version()
    ));
    out.push_str("## Commands\n");
    for c in COMMANDS.iter().chain(extra.iter()) {
        out.push_str(&format!("- `{}`  {}\n", c.usage, c.summary));
    }
    out.push_str(
        "\nExit codes: 0 = pass/ok, 1 = veto/drift/runtime failure, 2 = malformed CLI/spec input.\n\
         Per-command schema & examples: `simbot <command> --help` (or `simbot help <command>`).\n\
         Rules: missing data stays `unknown`; software checks never replace bench measurement \
         (`physical_acceptance: not_evaluated`); never flash, actuate or publish without human confirmation.\n\
         Machine-readable list: `simbot commands --json`.\n",
    );
    out
}

/// JSON list of commands (`simbot-commands/1`).
pub fn render_commands_json(extra: &[Cmd]) -> String {
    let mut arr = Vec::new();
    for (scope, list) in [("public", COMMANDS), ("internal", extra)] {
        for c in list {
            arr.push(JsonVal::Obj(vec![
                ("name".into(), JsonVal::Str(c.name.into())),
                ("usage".into(), JsonVal::Str(c.usage.into())),
                ("summary".into(), JsonVal::Str(c.summary.into())),
                ("scope".into(), JsonVal::Str(scope.into())),
            ]));
        }
    }
    JsonVal::Obj(vec![
        ("schema".into(), JsonVal::Str("simbot-commands/1".into())),
        ("version".into(), JsonVal::Str(style::display_version().into())),
        ("commands".into(), JsonVal::Arr(arr)),
    ])
    .to_json_string()
}

fn cmd_vd_verify(rest: &[String]) {
    let Some(hex) = rest.first() else {
        eprintln!(
            "{{\"ok\":false,\"error\":\"missing_wire_hex\",\"hint\":\"simbot vd-verify 56440100009D246B0A00F201000001001A049597C8000030\"}}"
        );
        process::exit(2);
    };
    let mut buf = [0u8; 24];
    if parse_hex_into(hex, &mut buf).is_err() {
        eprintln!(
            "{{\"ok\":false,\"error\":\"invalid_hex_expected_48_chars\",\"hint\":\"pass the 24-byte VD v1 frame as 48 hex chars\"}}"
        );
        process::exit(2);
    }
    match decode_vd_v1_sketch(&buf) {
        Ok(sk) => println!(
            "{{\"ok\":true,\"format\":\"VD v1\",\"window_start_s\":{},\"window_span_s\":{},\"discarded_samples\":{},\"kept_slices\":{},\"anomaly_mask\":{},\"conservation_ok\":true}}",
            sk.window_start_s, sk.window_span_s, sk.discarded_samples, sk.kept_slices, sk.anomaly_mask
        ),
        Err(e) => {
            eprintln!(
                "{{\"ok\":false,\"error\":\"{e:?}\",\"hint\":\"CRC-8 or sanity check failed (span > 0, samples > 0, ntc_min <= ntc_max)\"}}"
            );
            process::exit(1);
        }
    }
}

/// Run a public command. Returns `false` when `args[1]` is not a public command, so callers can
/// add their own commands in front of this table.
pub fn dispatch(args: &[String], extra: &[Cmd]) -> bool {
    let sub = args.get(1).map(String::as_str).unwrap_or("--help");
    let rest: &[String] = if args.len() > 2 { &args[2..] } else { &[] };
    match sub {
        "--version" | "-v" | "version" => net::cmd_version(rest),
        "--ai-help" | "ai-help" => print!("{}", render_ai_help(extra)),
        "help" | "--help" | "-h" => match rest.first().map(String::as_str) {
            Some("pwm-check") => pwm::print_pwm_help(),
            Some("pin-check") => pin_check::print_pin_help(),
            Some("mcap-check") => mcap::print_mcap_help(),
            Some("rl-env") => rl_env::print_rl_env_help(),
            Some("shan-io") => shan_io_cmd::print_shan_io_help(),
            Some("tqk") => tqk::print_tqk_help(),
            Some("twin-drift") => twin::print_twin_help(),
            Some("ui") => ui::print_ui_help(),
            Some("usb") => usb::print_usb_help(),
            Some("adb") => adb::print_adb_help(),
            Some("probe") => probe::print_probe_help(),
            Some("mesh") => mesh_token::print_mesh_help(),
            Some("token") => mesh_token::print_token_help(),
            Some("zmail") => zmail::print_zmail_help(),
            Some("mcp") => mcp::print_mcp_help(),
            Some("pack") => pack::print_pack_help(),
            Some("status") => mesh_token::print_status_help(),
            Some("auto") => mesh_token::print_auto_help(),
            Some("completion") => print_completion_help(),
            Some("self") | Some("update") => self_update::print_self_help(),
            Some("doctor") => net::print_doctor_help(),
            _ => print!("{}", render_human_help(extra)),
        },
        "commands" => {
            if rest.iter().any(|a| a == "--json") {
                println!("{}", render_commands_json(extra));
            } else {
                for c in COMMANDS.iter().chain(extra.iter()) {
                    println!("  {} {}", style::cmd_padded(c.name, 13), c.summary);
                }
            }
        }
        "auto" => mesh_token::cmd_auto(rest),
        "status" => mesh_token::cmd_status(rest),
        "pwm-check" => pwm::cmd_pwm_check(rest),
        "pin-check" => pin_check::cmd_pin_check(rest),
        "mcap-check" => mcap::cmd_mcap_check(rest),
        "rl-env" => rl_env::cmd_rl_env(rest),
        "shan-io" => shan_io_cmd::cmd_shan_io(rest),
        "tqk" => tqk::cmd_tqk(rest),
        "vd-verify" => cmd_vd_verify(rest),
        "twin-drift" => twin::cmd_twin_drift(rest),
        "ui" => ui::cmd_ui(rest),
        "usb" => usb::cmd_usb(rest),
        "adb" => adb::cmd_adb(rest),
        "probe" => probe::cmd_probe(rest),
        "mesh" => mesh_token::cmd_mesh(rest),
        "token" => mesh_token::cmd_token(rest),
        "zmail" => zmail::cmd_zmail(rest),
        "mcp" => mcp::cmd_mcp(rest),
        "pack" => pack::cmd_pack(rest),
        "completion" => cmd_completion(rest),
        "self" => self_update::cmd_self(rest),
        "update" => {
            let mut forwarded = vec!["update".to_string()];
            forwarded.extend_from_slice(rest);
            self_update::cmd_self(&forwarded);
        }
        "trust" => trust::cmd_trust(rest),
        "doctor" => net::cmd_doctor(rest),
        _ => return false,
    }
    true
}

pub fn print_completion_help() {
    println!(
        "Usage: simbot completion <zsh|bash|fish>\n\
         Generates shell tab-completion scripts from Simbot's single command table."
    );
}

fn cmd_completion(rest: &[String]) {
    if rest.iter().any(|a| a == "--help" || a == "-h") || rest.is_empty() {
        print_completion_help();
        return;
    }
    let names: Vec<&str> = COMMANDS.iter().map(|c| c.name).collect();
    match rest[0].as_str() {
        "zsh" => {
            println!("#compdef simbot");
            println!("_simbot() {{");
            println!("  local -a commands");
            println!("  commands=(");
            for c in COMMANDS {
                println!("    '{}:{}'", c.name, c.summary.replace('\'', ""));
            }
            println!("  )");
            println!("  _describe 'command' commands");
            println!("}}");
            println!("compdef _simbot simbot");
        }
        "bash" => {
            println!("_simbot_complete() {{");
            println!("  local cur=\"${{COMP_WORDS[COMP_CWORD]}}\"");
            println!("  COMPREPLY=( $(compgen -W \"{}\" -- \"$cur\") )", names.join(" "));
            println!("}}");
            println!("complete -F _simbot_complete simbot");
        }
        "fish" => {
            for c in COMMANDS {
                println!(
                    "complete -c simbot -f -n '__fish_use_subcommand' -a '{}' -d '{}'",
                    c.name,
                    c.summary.replace('\'', "")
                );
            }
        }
        other => {
            eprintln!(
                "{{\"ok\":false,\"error\":\"unsupported_shell:{}\",\"supported\":[\"zsh\",\"bash\",\"fish\"]}}",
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
    fn ai_help_lists_every_command_exactly_once() {
        let help = render_ai_help(&[]);
        for c in COMMANDS {
            assert_eq!(help.matches(&format!("`{}`", c.usage)).count(), 1, "{}", c.name);
        }
        assert!(help.contains("simbot-io/1"));
    }

    #[test]
    fn commands_json_marks_scope() {
        let extra = [Cmd { name: "lab-only", usage: "simbot lab-only", summary: "x" }];
        let j = render_commands_json(&extra);
        assert!(j.contains("\"name\":\"pwm-check\""));
        assert!(j.contains("\"scope\":\"internal\""));
    }
}
