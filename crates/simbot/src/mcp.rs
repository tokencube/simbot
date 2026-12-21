//! `simbot mcp`: zero-dependency, `#![forbid(unsafe_code)]` Model Context Protocol (MCP)
//! JSON-RPC 2.0 `stdio` server exposing Simbot's read-only hardware verifiers and physical-compiler
//! tools directly to any MCP-native AI Agent (`Codex`, `Antigravity`, `Claude Code`, `Cursor`).
//!
//! Supported MCP methods (`protocolVersion: "2024-11-05"`):
//! - `initialize`, `notifications/initialized`, `ping`
//! - `tools/list`, `tools/call`
//! - `resources/list`, `resources/read`

#![forbid(unsafe_code)]

use std::io::{self, BufRead, Write};

use simbot_core::{
    BoardProfile, RL_TASKS, decode_typec_cable_vdo, evaluate_builtin_rl_pair,
    evaluate_stm32_tim1_registers, lookup_stm32_tim1_map,
};

use crate::adb;
use crate::commands;
use crate::json_mini::{JsonVal, parse_json};
use crate::mesh_token;
use crate::pin_check;
use crate::usb;

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

fn tool_def(name: &str, desc: &str, props: Vec<(&str, &str, &str)>, required: &[&str]) -> JsonVal {
    let mut prop_entries = Vec::new();
    for (k, ty, pdesc) in props {
        prop_entries.push((
            k.to_string(),
            JsonVal::Obj(vec![
                ("type".into(), JsonVal::Str(ty.into())),
                ("description".into(), JsonVal::Str(pdesc.into())),
            ]),
        ));
    }
    JsonVal::Obj(vec![
        ("name".into(), JsonVal::Str(name.into())),
        ("description".into(), JsonVal::Str(desc.into())),
        (
            "inputSchema".into(),
            JsonVal::Obj(vec![
                ("type".into(), JsonVal::Str("object".into())),
                ("properties".into(), JsonVal::Obj(prop_entries)),
                (
                    "required".into(),
                    JsonVal::Arr(required.iter().map(|r| JsonVal::Str((*r).into())).collect()),
                ),
            ]),
        ),
    ])
}

pub fn list_mcp_tools() -> JsonVal {
    JsonVal::Obj(vec![(
        "tools".into(),
        JsonVal::Arr(vec![
            tool_def(
                "simbot_pin_check",
                "Validate a board wiring TOML against Simbot's 16 built-in board voltage, capability, strapping, and BKIN safety tables (deterministic, read-only).",
                vec![(
                    "wiring_toml",
                    "string",
                    "TOML wiring specification (board = \"xiao-esp32c5\", [[wire]] entries).",
                )],
                &["wiring_toml"],
            ),
            tool_def(
                "simbot_list_boards",
                "Return all 16 built-in public board profiles with pin counts and logic voltage domains.",
                vec![],
                &[],
            ),
            tool_def(
                "simbot_usb_tree",
                "Read-only host USB topology tree, hardware devboard/probe fingerprinting, and bus power-budget audit.",
                vec![(
                    "only_boards",
                    "boolean",
                    "When true, filter to hardware devboards, probes, analyzers, and serial bridges.",
                )],
                &[],
            ),
            tool_def(
                "simbot_usb_cable_vdo",
                "Decode USB PD 3.1 eMarker cable VDOs (id_header_hex, cable_vdo1_hex) into speed, 60W/100W/240W EPR power, DP Alt, Thunderbolt/USB4, and 5-tier cable grade.",
                vec![
                    ("id_header_hex", "string", "32-bit hex ID Header VDO, e.g. 0x240005ac"),
                    ("cable_vdo1_hex", "string", "32-bit hex Passive/Active Cable VDO 1, e.g. 0x00000643"),
                ],
                &["id_header_hex", "cable_vdo1_hex"],
            ),
            tool_def(
                "simbot_adb_devices",
                "List attached USB/TCP ADB devices from local ADB Smart-Socket server (read-only).",
                vec![(
                    "server",
                    "string",
                    "Optional ADB server host:port (defaults to 127.0.0.1:5037).",
                )],
                &[],
            ),
            tool_def(
                "simbot_probe_tim1",
                "Decode STM32 TIM1 BDTR & CCER registers against hardware deadtime, BKE brake interlock, and AOE safety laws.",
                vec![
                    ("chip", "string", "STM32 chip/board slug, e.g. stm32f103c8 or nucleo-f446re"),
                    ("bdtr_hex", "string", "TIM1->BDTR 32-bit hex value, e.g. 0x1036"),
                    ("ccer_hex", "string", "TIM1->CCER 32-bit hex value, e.g. 0x0DDD"),
                    ("timclk_mhz", "number", "Timer clock frequency in MHz (default 72)"),
                    ("min_deadband_ns", "number", "Required minimum deadband in ns (default 500)"),
                ],
                &["bdtr_hex"],
            ),
            tool_def(
                "simbot_rl_env_benchmark",
                "Run Simbot's 8-task deterministic Rust RLVR benchmark (naive 0/8 vs calibrated 8/8, zero LLM judge).",
                vec![],
                &[],
            ),
            tool_def(
                "simbot_mesh_check_bind",
                "Verify whether a bind host:port obeys Shan IO zero-trust rules (127.0.0.1 or Tailscale 100.64.0.0/10 only).",
                vec![("target", "string", "Bind target such as 127.0.0.1:18420 or 0.0.0.0:5555")],
                &["target"],
            ),
            tool_def(
                "simbot_tqk_run",
                "Run Simbot's 15-requirement ISO 26262-8 / DO-330 TQL-5 self-qualification suite on the live binary and return a SHA-256 bound receipt.",
                vec![],
                &[],
            ),
            tool_def(
                "simbot_shan_io_check",
                "Evaluate unified Shan IO I->Gate->O concurrent faults across motor, hydraulic, or pneumatic actuators without hiding secondary hazards.",
                vec![
                    ("mode", "string", "Actuator mode: motor, hydraulic, or pneumatic (default motor)"),
                    ("stale_count", "number", "Stale sensor count (default 0)"),
                    ("divergent_count", "number", "Divergent sensor pair count (default 0)"),
                    ("supply_bar", "number", "Hydraulic/pneumatic supply pressure in bar (default 180 or 6)"),
                    ("max_bar", "number", "Maximum safe pressure in bar (default 210 or 8)"),
                    ("residual_pressure_known", "boolean", "Pneumatic residual chamber pressure verified (default true)"),
                ],
                &[],
            ),
        ]),
    )])
}

fn parse_u32_hex_loose(raw: &str) -> u32 {
    let s = raw.trim();
    let cleaned = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    u32::from_str_radix(cleaned, 16).unwrap_or(0)
}

fn call_mcp_tool(name: &str, args: &JsonVal) -> (bool, String) {
    match name {
        "simbot_pin_check" => {
            let toml_txt = args.get("wiring_toml").and_then(JsonVal::as_str).unwrap_or("");
            match pin_check::parse_wiring_spec(toml_txt) {
                Ok(spec) => {
                    let rep = pin_check::check_wiring(&spec);
                    let j = JsonVal::Obj(vec![
                        ("ok".into(), JsonVal::Bool(rep.verdict.is_pass())),
                        ("verdict".into(), JsonVal::Str(rep.verdict.code().into())),
                        ("board".into(), JsonVal::Str(spec.board.slug().into())),
                        ("wire_count".into(), JsonVal::Num(spec.wires.len() as f64)),
                        (
                            "first_violation_pin_max_mv".into(),
                            rep.first_violation_pin_max_mv
                                .map(|m| JsonVal::Num(f64::from(m)))
                                .unwrap_or(JsonVal::Null),
                        ),
                        ("physical_acceptance".into(), JsonVal::Str("not_evaluated".into())),
                    ]);
                    (false, j.to_json_string())
                }
                Err(e) => (true, format!("{{\"ok\":false,\"error\":\"{e}\"}}")),
            }
        }
        "simbot_list_boards" => {
            let arr: Vec<JsonVal> = BoardProfile::all()
                .iter()
                .map(|b| {
                    JsonVal::Obj(vec![
                        ("slug".into(), JsonVal::Str(b.slug().into())),
                        ("pin_count".into(), JsonVal::Num(b.pins().len() as f64)),
                    ])
                })
                .collect();
            (
                false,
                JsonVal::Obj(vec![
                    ("ok".into(), JsonVal::Bool(true)),
                    ("count".into(), JsonVal::Num(arr.len() as f64)),
                    ("boards".into(), JsonVal::Arr(arr)),
                ])
                .to_json_string(),
            )
        }
        "simbot_usb_tree" => match usb::collect_host_usb_snapshot() {
            Ok(snap) => (false, snap.to_json().to_json_string()),
            Err(e) => (true, format!("{{\"ok\":false,\"error\":\"{e}\"}}")),
        },
        "simbot_usb_cable_vdo" => {
            let id_hdr = parse_u32_hex_loose(
                args.get("id_header_hex").and_then(JsonVal::as_str).unwrap_or("0"),
            );
            let vdo1 = parse_u32_hex_loose(
                args.get("cable_vdo1_hex").and_then(JsonVal::as_str).unwrap_or("0"),
            );
            let r = decode_typec_cable_vdo(id_hdr, vdo1);
            let j = JsonVal::Obj(vec![
                ("ok".into(), JsonVal::Bool(true)),
                ("vendor_name".into(), JsonVal::Str(r.vendor_name.into())),
                ("active_cable".into(), JsonVal::Bool(r.is_active_cable)),
                ("speed_label".into(), JsonVal::Str(r.speed_label.into())),
                ("max_power_w".into(), JsonVal::Num(f64::from(r.max_power_w))),
                ("epr_capable".into(), JsonVal::Bool(r.epr_capable)),
                ("dp_alt_capable".into(), JsonVal::Bool(r.dp_alt_capable)),
                ("thunderbolt_usb4_capable".into(), JsonVal::Bool(r.thunderbolt_usb4_capable)),
                ("tier".into(), JsonVal::Str(r.tier.code().into())),
                ("summary".into(), JsonVal::Str(r.tier.summary().into())),
            ]);
            (false, j.to_json_string())
        }
        "simbot_adb_devices" => {
            let srv = args
                .get("server")
                .and_then(JsonVal::as_str)
                .unwrap_or("127.0.0.1:5037");
            match adb::server_list_devices(srv) {
                Ok(devs) => {
                    let j = JsonVal::Obj(vec![
                        ("ok".into(), JsonVal::Bool(true)),
                        ("device_count".into(), JsonVal::Num(devs.len() as f64)),
                        (
                            "devices".into(),
                            JsonVal::Arr(devs.iter().map(adb::AdbDeviceEntry::to_json).collect()),
                        ),
                    ]);
                    (false, j.to_json_string())
                }
                Err(e) => (true, format!("{{\"ok\":false,\"error\":\"{e}\"}}")),
            }
        }
        "simbot_probe_tim1" => {
            let chip = args.get("chip").and_then(JsonVal::as_str).unwrap_or("stm32f103c8");
            let Some(map) = lookup_stm32_tim1_map(chip) else {
                return (true, format!("{{\"ok\":false,\"error\":\"unknown_stm32_chip:{chip}\"}}"));
            };
            let bdtr = parse_u32_hex_loose(args.get("bdtr_hex").and_then(JsonVal::as_str).unwrap_or("0"));
            let ccer = parse_u32_hex_loose(args.get("ccer_hex").and_then(JsonVal::as_str).unwrap_or("0x0DDD"));
            let clk = args.get("timclk_mhz").and_then(JsonVal::as_i64).unwrap_or(72).max(0) as u32;
            let min_db = args.get("min_deadband_ns").and_then(JsonVal::as_i64).unwrap_or(500).max(0) as u32;
            let rep = evaluate_stm32_tim1_registers(bdtr, ccer, clk, min_db, true, true);
            let j = JsonVal::Obj(vec![
                ("ok".into(), JsonVal::Bool(rep.verdict.is_pass())),
                ("verdict".into(), JsonVal::Str(rep.verdict.code().into())),
                ("chip_family".into(), JsonVal::Str(map.chip_family.into())),
                ("hw_deadtime_ns".into(), JsonVal::Num(f64::from(rep.hw_deadtime_ns))),
                ("bke_enabled".into(), JsonVal::Bool(rep.bke_enabled)),
                ("aoe_auto_output".into(), JsonVal::Bool(rep.aoe_auto_output)),
                ("low_side_ch1_3_active_low".into(), JsonVal::Bool(rep.low_side_ch1_3_active_low)),
            ]);
            (false, j.to_json_string())
        }
        "simbot_rl_env_benchmark" => {
            let mut naive_sum = 0u32;
            let mut cal_sum = 0u32;
            for t in RL_TASKS {
                if let Some(p) = evaluate_builtin_rl_pair(t.id) {
                    naive_sum += u32::from(p.naive_reward);
                    cal_sum += u32::from(p.calibrated_reward);
                }
            }
            let j = JsonVal::Obj(vec![
                ("ok".into(), JsonVal::Bool(naive_sum == 0 && cal_sum as usize == RL_TASKS.len())),
                ("task_count".into(), JsonVal::Num(RL_TASKS.len() as f64)),
                ("naive_score".into(), JsonVal::Num(f64::from(naive_sum))),
                ("calibrated_score".into(), JsonVal::Num(f64::from(cal_sum))),
            ]);
            (false, j.to_json_string())
        }
        "simbot_mesh_check_bind" => {
            let target = args.get("target").and_then(JsonVal::as_str).unwrap_or("");
            let host = target.split(':').next().unwrap_or(target);
            let ok = mesh_token::is_zero_trust_bind_host(host);
            let j = JsonVal::Obj(vec![
                ("ok".into(), JsonVal::Bool(ok)),
                ("target".into(), JsonVal::Str(target.into())),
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
            (false, j.to_json_string())
        }
        "simbot_tqk_run" => {
            let (ok, j) = crate::tqk::build_tqk_json();
            (!ok, j.to_json_string())
        }
        "simbot_shan_io_check" => {
            let mode = args.get("mode").and_then(JsonVal::as_str).unwrap_or("motor");
            let input = simbot_core::InputFusionState {
                required_sensor_count: 2,
                sensor_count: 2,
                stale_count: args.get("stale_count").and_then(JsonVal::as_i64).unwrap_or(0).max(0) as u8,
                divergent_count: args.get("divergent_count").and_then(JsonVal::as_i64).unwrap_or(0).max(0) as u8,
                all_calibrated: true,
                cmd_age_ms: 5,
                max_cmd_age_ms: 20,
            };
            let act = match mode {
                "hydraulic" => simbot_core::ActuatorSpec::HydraulicActuator {
                    supply_bar: args.get("supply_bar").and_then(JsonVal::as_i64).unwrap_or(180).max(0) as u16,
                    max_bar: args.get("max_bar").and_then(JsonVal::as_i64).unwrap_or(210).max(0) as u16,
                    oil_temp_c: 42,
                    min_oil_temp_c: 10,
                    max_oil_temp_c: 75,
                    relief_valve_ok: true,
                    estop_ok: true,
                    neutral_at_boot: true,
                },
                "pneumatic" => simbot_core::ActuatorSpec::PneumaticActuator {
                    supply_bar: args.get("supply_bar").and_then(JsonVal::as_i64).unwrap_or(6).max(0) as u16,
                    max_bar: args.get("max_bar").and_then(JsonVal::as_i64).unwrap_or(8).max(0) as u16,
                    chamber_a_bar: 5,
                    chamber_b_bar: 2,
                    residual_pressure_known: args
                        .get("residual_pressure_known")
                        .and_then(JsonVal::as_bool)
                        .unwrap_or(true),
                    holding_device_ok: true,
                    isolation_feedback_ok: true,
                    repressurize_interlock_ok: true,
                },
                _ => simbot_core::ActuatorSpec::ElectricMotor {
                    bus_mv: 24_000,
                    max_bus_mv: 36_000,
                    phase_ma: 8_000,
                    max_phase_ma: 20_000,
                    temp_c: 45,
                    max_temp_c: 85,
                    bkin_ok: true,
                    deadband_ok: true,
                    neutral_at_boot: true,
                },
            };
            let rep = simbot_core::evaluate_shan_io_full(input, act);
            (false, crate::shan_io_cmd::report_to_json(mode, rep).to_json_string())
        }
        other => (true, format!("{{\"ok\":false,\"error\":\"unknown_mcp_tool:{other}\"}}")),
    }
}

/// Process a single JSON-RPC 2.0 MCP line. Returns `None` for notifications (no response required).
pub fn handle_mcp_request_line(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let req = match parse_json(trimmed) {
        Ok(v) => v,
        Err(_) => {
            return Some(
                JsonVal::Obj(vec![
                    ("jsonrpc".into(), JsonVal::Str("2.0".into())),
                    ("id".into(), JsonVal::Null),
                    (
                        "error".into(),
                        JsonVal::Obj(vec![
                            ("code".into(), JsonVal::Num(-32700.0)),
                            ("message".into(), JsonVal::Str("Parse error".into())),
                        ]),
                    ),
                ])
                .to_json_string(),
            );
        }
    };

    let id = req.get("id").cloned();
    let method = req.get("method").and_then(JsonVal::as_str).unwrap_or("");
    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }
    let id = id.unwrap_or(JsonVal::Null);
    let params = req.get("params").cloned().unwrap_or(JsonVal::Obj(vec![]));

    let result = match method {
        "initialize" => Ok(JsonVal::Obj(vec![
            ("protocolVersion".into(), JsonVal::Str(MCP_PROTOCOL_VERSION.into())),
            (
                "capabilities".into(),
                JsonVal::Obj(vec![
                    ("tools".into(), JsonVal::Obj(vec![])),
                    ("resources".into(), JsonVal::Obj(vec![])),
                ]),
            ),
            (
                "serverInfo".into(),
                JsonVal::Obj(vec![
                    ("name".into(), JsonVal::Str("simbot".into())),
                    ("version".into(), JsonVal::Str(crate::style::display_version().into())),
                ]),
            ),
        ])),
        "ping" => Ok(JsonVal::Obj(vec![])),
        "tools/list" => Ok(list_mcp_tools()),
        "tools/call" => {
            let tname = params.get("name").and_then(JsonVal::as_str).unwrap_or("");
            let targs = params.get("arguments").cloned().unwrap_or(JsonVal::Obj(vec![]));
            let (is_err, text) = call_mcp_tool(tname, &targs);
            Ok(JsonVal::Obj(vec![
                (
                    "content".into(),
                    JsonVal::Arr(vec![JsonVal::Obj(vec![
                        ("type".into(), JsonVal::Str("text".into())),
                        ("text".into(), JsonVal::Str(text)),
                    ])]),
                ),
                ("isError".into(), JsonVal::Bool(is_err)),
            ]))
        }
        "resources/list" => Ok(JsonVal::Obj(vec![(
            "resources".into(),
            JsonVal::Arr(vec![JsonVal::Obj(vec![
                ("uri".into(), JsonVal::Str("simbot://ai-help".into())),
                ("name".into(), JsonVal::Str("Simbot Agent Quick Reference".into())),
                ("mimeType".into(), JsonVal::Str("text/markdown".into())),
            ])]),
        )])),
        "resources/read" => {
            let uri = params.get("uri").and_then(JsonVal::as_str).unwrap_or("");
            if uri == "simbot://ai-help" {
                Ok(JsonVal::Obj(vec![(
                    "contents".into(),
                    JsonVal::Arr(vec![JsonVal::Obj(vec![
                        ("uri".into(), JsonVal::Str(uri.into())),
                        ("mimeType".into(), JsonVal::Str("text/markdown".into())),
                        ("text".into(), JsonVal::Str(commands::render_ai_help(&[]))),
                    ])]),
                )]))
            } else {
                Err((-32602, format!("Unknown resource URI: {uri}")))
            }
        }
        other => Err((-32601, format!("Method not found: {other}"))),
    };

    let resp = match result {
        Ok(res) => JsonVal::Obj(vec![
            ("jsonrpc".into(), JsonVal::Str("2.0".into())),
            ("id".into(), id),
            ("result".into(), res),
        ]),
        Err((code, msg)) => JsonVal::Obj(vec![
            ("jsonrpc".into(), JsonVal::Str("2.0".into())),
            ("id".into(), id),
            (
                "error".into(),
                JsonVal::Obj(vec![
                    ("code".into(), JsonVal::Num(f64::from(code))),
                    ("message".into(), JsonVal::Str(msg)),
                ]),
            ),
        ]),
    };
    Some(resp.to_json_string())
}

pub fn print_mcp_help() {
    println!(
        "Usage:\n\
         \x20 simbot mcp [--list-tools]\n\
         \n\
         Zero-dependency Model Context Protocol (MCP 2024-11-05) JSON-RPC 2.0 stdio server.\n\
         Mount in Claude Code / Codex / Antigravity / Cursor with: {{\"command\":\"simbot\",\"args\":[\"mcp\"]}}.\n\
         All exposed MCP tools are deterministic and read-only by default."
    );
}

pub fn cmd_mcp(args: &[String]) {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_mcp_help();
        return;
    }
    if args.iter().any(|a| a == "--list-tools") {
        println!("{}", list_mcp_tools().to_json_string());
        return;
    }
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let Ok(l) = line else { break };
        if let Some(resp) = handle_mcp_request_line(&l) {
            if writeln!(out, "{resp}").is_err() || out.flush().is_err() {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_initialize_list_and_tool_calls_work_end_to_end() {
        let init = handle_mcp_request_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        )
        .unwrap();
        assert!(init.contains("\"protocolVersion\":\"2024-11-05\""));
        assert!(init.contains("\"name\":\"simbot\""));

        // Notification yields no response
        assert!(handle_mcp_request_line(
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
        )
        .is_none());

        let list = handle_mcp_request_line(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        )
        .unwrap();
        assert!(list.contains("simbot_pin_check"));
        assert!(list.contains("simbot_usb_cable_vdo"));
        assert!(list.contains("simbot_probe_tim1"));

        let call_rl = handle_mcp_request_line(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"simbot_rl_env_benchmark","arguments":{}}}"#,
        )
        .unwrap();
        assert!(call_rl.contains("\\\"calibrated_score\\\":8"));
        assert!(call_rl.contains("\"isError\":false"));

        let call_cable = handle_mcp_request_line(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"simbot_usb_cable_vdo","arguments":{"id_header_hex":"0x240005ac","cable_vdo1_hex":"0x00000643"}}}"#,
        )
        .unwrap();
        assert!(call_cable.contains("TIER_4_USB4_THUNDERBOLT_PRO"));
    }
}
