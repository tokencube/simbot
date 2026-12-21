//! `simbot pin-check`: verify board wiring TOML against `#![no_std]` Benevolent IO pin safety tables.

#![forbid(unsafe_code)]

use std::fs;
use std::process;

use simbot_core::{
    BoardProfile, PinCheckReport, WireDecl, WireRole, evaluate_board_wiring,
};

use crate::json_mini::JsonVal;
use crate::sha256::sha256_hex;

const MAX_WIRING_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedWire {
    pub signal: String,
    pub pin: String,
    pub role: WireRole,
    pub voltage_mv: u16,
    pub pulls_at_boot: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WiringSpec {
    pub board: BoardProfile,
    pub power_stage: bool,
    pub wires: Vec<OwnedWire>,
}

fn strip_comment(line: &str) -> &str {
    let mut in_str = false;
    for (i, ch) in line.char_indices() {
        match ch {
            '"' => in_str = !in_str,
            '#' if !in_str => return &line[..i],
            _ => {}
        }
    }
    line
}

fn unquote(v: &str) -> Result<&str, String> {
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        Ok(&v[1..v.len() - 1])
    } else {
        Err(format!("wiring_value_must_be_quoted:{v}"))
    }
}

fn parse_bool(v: &str) -> Result<bool, String> {
    match v {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(format!("wiring_invalid_bool:{other}")),
    }
}

/// Parse a `wiring.toml` file (supports top-level `board`, `power_stage`, and `[[wire]]` blocks).
pub fn parse_wiring_spec(text: &str) -> Result<WiringSpec, String> {
    let mut board: Option<BoardProfile> = None;
    let mut power_stage = false;
    let mut wires: Vec<OwnedWire> = Vec::new();

    let mut in_wire = false;
    let mut cur_signal: Option<String> = None;
    let mut cur_pin: Option<String> = None;
    let mut cur_role: Option<WireRole> = None;
    let mut cur_voltage_mv: Option<u16> = None;
    let mut cur_pulls_at_boot = false;

    let flush_wire = |wires: &mut Vec<OwnedWire>,
                      sig: &mut Option<String>,
                      pin: &mut Option<String>,
                      role: &mut Option<WireRole>,
                      mv: &mut Option<u16>,
                      pulls: &mut bool|
     -> Result<(), String> {
        let signal = sig.take().ok_or("wire_missing_signal")?;
        let pin_name = pin.take().ok_or_else(|| format!("wire_missing_pin:{signal}"))?;
        let wire_role = role.take().ok_or_else(|| format!("wire_missing_role:{signal}"))?;
        let voltage_mv = mv.take().ok_or_else(|| format!("wire_missing_voltage_mv:{signal}"))?;
        let pulls_at_boot = *pulls;
        *pulls = false;
        wires.push(OwnedWire {
            signal,
            pin: pin_name,
            role: wire_role,
            voltage_mv,
            pulls_at_boot,
        });
        Ok(())
    };

    for (idx, raw) in text.lines().enumerate() {
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[wire]]" {
            if in_wire {
                flush_wire(
                    &mut wires,
                    &mut cur_signal,
                    &mut cur_pin,
                    &mut cur_role,
                    &mut cur_voltage_mv,
                    &mut cur_pulls_at_boot,
                )?;
            }
            in_wire = true;
            continue;
        }
        if line.starts_with('[') {
            return Err(format!("wiring_unknown_section:{line}@line_{}", idx + 1));
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format!("wiring_syntax_error:line_{}", idx + 1))?;
        let (k, v) = (k.trim(), v.trim());
        if !in_wire {
            match k {
                "board" => {
                    let b = unquote(v)?;
                    board = Some(
                        BoardProfile::parse(b)
                            .ok_or_else(|| format!("wiring_unknown_board:{b}"))?,
                    );
                }
                "power_stage" => power_stage = parse_bool(v)?,
                other => return Err(format!("wiring_unknown_key:{other}")),
            }
        } else {
            match k {
                "signal" => cur_signal = Some(unquote(v)?.to_string()),
                "pin" => cur_pin = Some(unquote(v)?.to_string()),
                "role" => {
                    let r = unquote(v)?;
                    cur_role = Some(
                        WireRole::parse(r).ok_or_else(|| format!("wiring_unknown_role:{r}"))?,
                    );
                }
                "voltage_mv" => {
                    cur_voltage_mv = Some(
                        v.parse::<u16>()
                            .map_err(|_| format!("wiring_invalid_voltage_mv:{v}"))?,
                    );
                }
                "pulls_at_boot" => cur_pulls_at_boot = parse_bool(v)?,
                other => return Err(format!("wire_unknown_key:{other}")),
            }
        }
    }
    if in_wire {
        flush_wire(
            &mut wires,
            &mut cur_signal,
            &mut cur_pin,
            &mut cur_role,
            &mut cur_voltage_mv,
            &mut cur_pulls_at_boot,
        )?;
    }

    let board = board.ok_or("wiring_missing_board")?;
    Ok(WiringSpec {
        board,
        power_stage,
        wires,
    })
}

pub fn check_wiring(spec: &WiringSpec) -> PinCheckReport {
    let decls: Vec<WireDecl<'_>> = spec
        .wires
        .iter()
        .map(|w| WireDecl {
            signal: &w.signal,
            pin: &w.pin,
            role: w.role,
            voltage_mv: w.voltage_mv,
            pulls_at_boot: w.pulls_at_boot,
        })
        .collect();
    evaluate_board_wiring(spec.board, spec.power_stage, &decls)
}

pub fn report_json(report: &PinCheckReport, spec: &WiringSpec, spec_sha256: &str) -> JsonVal {
    let first_violation = report.first_violation_index.and_then(|idx| spec.wires.get(idx)).map(|w| {
        let mut fields = vec![
            ("index".into(), JsonVal::Num(report.first_violation_index.unwrap_or(0) as f64)),
            ("signal".into(), JsonVal::Str(w.signal.clone())),
            ("pin".into(), JsonVal::Str(w.pin.clone())),
            ("voltage_mv".into(), JsonVal::Num(f64::from(w.voltage_mv))),
        ];
        if let Some(max_mv) = report.first_violation_pin_max_mv {
            fields.push(("pin_max_mv".into(), JsonVal::Num(f64::from(max_mv))));
        }
        JsonVal::Obj(fields)
    });

    JsonVal::Obj(vec![
        ("ok".into(), JsonVal::Bool(report.verdict.is_pass())),
        ("schema".into(), JsonVal::Str("simbot-pin-check/1".into())),
        ("verdict".into(), JsonVal::Str(report.verdict.code().into())),
        ("board".into(), JsonVal::Str(report.board.slug().into())),
        ("logic_mv".into(), JsonVal::Num(f64::from(report.board.logic_mv()))),
        ("power_stage".into(), JsonVal::Bool(spec.power_stage)),
        ("wire_count".into(), JsonVal::Num(f64::from(report.wire_count))),
        ("unknown_count".into(), JsonVal::Num(f64::from(report.unknown_count))),
        ("duplicate_count".into(), JsonVal::Num(f64::from(report.duplicate_count))),
        ("overvoltage_count".into(), JsonVal::Num(f64::from(report.overvoltage_count))),
        (
            "capability_mismatch_count".into(),
            JsonVal::Num(f64::from(report.capability_mismatch_count)),
        ),
        (
            "strapping_conflict_count".into(),
            JsonVal::Num(f64::from(report.strapping_conflict_count)),
        ),
        ("has_bridge_pwm".into(), JsonVal::Bool(report.has_bridge_pwm)),
        ("has_bkin".into(), JsonVal::Bool(report.has_bkin)),
        (
            "first_violation".into(),
            first_violation.unwrap_or(JsonVal::Null),
        ),
        (
            "spec".into(),
            JsonVal::Obj(vec![("sha256".into(), JsonVal::Str(spec_sha256.into()))]),
        ),
        ("evidence_tier".into(), JsonVal::Str("bench_preflight".into())),
        ("physical_acceptance".into(), JsonVal::Str("not_evaluated".into())),
    ])
}

fn fail_input(err: &str) -> ! {
    let j = JsonVal::Obj(vec![
        ("ok".into(), JsonVal::Bool(false)),
        ("schema".into(), JsonVal::Str("simbot-pin-check/1".into())),
        ("error".into(), JsonVal::Str(err.into())),
    ]);
    eprintln!("{}", j.to_json_string());
    process::exit(2);
}

fn print_boards() {
    let boards = [
        BoardProfile::XiaoEsp32C5,
        BoardProfile::XiaoEsp32S3,
        BoardProfile::Stm32F103C8,
        BoardProfile::Stm32F405,
        BoardProfile::HdRk3506Evb,
    ];
    let arr: Vec<JsonVal> = boards
        .iter()
        .map(|b| {
            let pins = b
                .pins()
                .iter()
                .map(|p| {
                    JsonVal::Obj(vec![
                        ("name".into(), JsonVal::Str(p.name.into())),
                        ("alias".into(), JsonVal::Str(p.alias.into())),
                        ("max_mv".into(), JsonVal::Num(f64::from(p.max_mv))),
                        ("strapping".into(), JsonVal::Bool(p.is_strapping())),
                        ("reserved_bus".into(), JsonVal::Bool(p.is_reserved_bus())),
                    ])
                })
                .collect();
            JsonVal::Obj(vec![
                ("board".into(), JsonVal::Str(b.slug().into())),
                ("logic_mv".into(), JsonVal::Num(f64::from(b.logic_mv()))),
                ("pin_count".into(), JsonVal::Num(b.pins().len() as f64)),
                ("pins".into(), JsonVal::Arr(pins)),
            ])
        })
        .collect();
    let roles = [
        "digital_in", "digital_out", "adc", "pwm", "bridge_high", "bridge_low", "bkin", "i2c", "uart", "spi",
    ]
    .iter()
    .map(|r| JsonVal::Str((*r).into()))
    .collect();
    let example = "board = \"xiao-esp32c5\"\npower_stage = false\n\n[[wire]]\nsignal = \"PWM_UH\"\npin = \"D0\"\nrole = \"digital_in\"\nvoltage_mv = 3300\n";
    let j = JsonVal::Obj(vec![
        ("ok".into(), JsonVal::Bool(true)),
        ("schema".into(), JsonVal::Str("simbot-pin-boards/1".into())),
        ("accepted_roles".into(), JsonVal::Arr(roles)),
        ("example_toml".into(), JsonVal::Str(example.into())),
        ("boards".into(), JsonVal::Arr(arr)),
    ]);
    println!("{}", j.to_json_string());
}

pub fn print_pin_help() {
    println!(
        "Usage: simbot pin-check <wiring.toml> | simbot pin-check --list-boards\n\
         \n\
         Exit codes: 0 = PASS, 1 = VETO or HOLD, 2 = invalid CLI/wiring input.\n\
         Accepted roles: digital_in (in/input/gpio_in/probe_in), digital_out (out/output/gpio_out),\n\
                         adc (adc_in), pwm (pwm_out), bridge_high, bridge_low, bkin, i2c, uart, spi.\n\
         \n\
         Minimal wiring.toml example:\n\
           board = \"xiao-esp32c5\"\n\
           power_stage = false\n\
         \n\
           [[wire]]\n\
           signal = \"PWM_UH\"\n\
           pin = \"D0\"\n\
           role = \"digital_in\"\n\
           voltage_mv = 3300\n\
           pulls_at_boot = false"
    );
}

/// `simbot pin-check <wiring.toml>` or `simbot pin-check --list-boards`.
/// Exit 0 = pass, 1 = veto or hold, 2 = input error.
pub fn cmd_pin_check(args: &[String]) {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_pin_help();
        return;
    }
    let mut path: Option<&str> = None;
    for a in args {
        match a.as_str() {
            "--list-boards" => {
                print_boards();
                return;
            }
            "--json" => {}
            f if f.starts_with("--") => fail_input(&format!("unknown_flag:{f}")),
            p => {
                if path.is_some() {
                    fail_input("more_than_one_wiring_file");
                }
                path = Some(p);
            }
        }
    }
    let Some(path) = path else {
        fail_input("usage: simbot pin-check <wiring.toml> | simbot pin-check --list-boards");
    };
    let meta = fs::metadata(path).unwrap_or_else(|e| fail_input(&format!("read_failed:{path}:{e}")));
    if meta.len() > MAX_WIRING_BYTES {
        fail_input(&format!("wiring_too_large:{path}"));
    }
    let raw = fs::read(path).unwrap_or_else(|e| fail_input(&format!("read_failed:{path}:{e}")));
    let text = String::from_utf8(raw.clone()).unwrap_or_else(|_| fail_input("wiring_not_utf8"));
    let spec = parse_wiring_spec(&text).unwrap_or_else(|e| fail_input(&e));
    let report = check_wiring(&spec);
    let out = report_json(&report, &spec, &sha256_hex(&raw));
    println!("{}", out.to_json_string());
    if !report.verdict.is_pass() {
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use simbot_core::PinCheckVerdict;

    #[test]
    fn parses_valid_and_veto_wiring_specs() {
        let ok_toml = r#"
board = "xiao-esp32c5"
power_stage = false

[[wire]]
signal = "UH_PROBE"
pin = "D0"
role = "digital_in"
voltage_mv = 3300

[[wire]]
signal = "OLED_SDA"
pin = "D4"
role = "i2c"
voltage_mv = 3300
"#;
        let spec = parse_wiring_spec(ok_toml).unwrap();
        let rep = check_wiring(&spec);
        assert_eq!(rep.verdict, PinCheckVerdict::PassSafeWiring);

        let bad_toml = r#"
board = "xiao-esp32c5"
[[wire]]
signal = "UART_5V"
pin = "D6"
role = "uart"
voltage_mv = 5000
"#;
        let bad_spec = parse_wiring_spec(bad_toml).unwrap();
        let bad_rep = check_wiring(&bad_spec);
        assert_eq!(bad_rep.verdict, PinCheckVerdict::VetoOvervoltage);
        let j = report_json(&bad_rep, &bad_spec, "deadbeef").to_json_string();
        assert!(j.contains("\"verdict\":\"VETO_OVERVOLTAGE\""));
        assert!(j.contains("\"pin_max_mv\":3300"));
    }
}
