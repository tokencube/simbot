//! `simbot shan-io`: Unified `I (4-Layer Sensors & Fusion) -> Gate -> O (Motor / Hydraulic / Pneumatic)`
//! concurrent multi-fault safety evaluator (`simbot-shan-io/1`).
//!
//! Preserves BOTH the highest-priority `primary_verdict` AND every simultaneous active fault
//! bit in `active_faults` (closing single-verdict masking on concurrent dual-fault hazards).

#![forbid(unsafe_code)]

use std::process;

use simbot_core::{
    ActuatorSpec, InputFusionState, SHAN_FAULT_TABLE, ShanIoFullReport, evaluate_shan_io_full,
};

use crate::json_mini::JsonVal;
use crate::style;

pub fn print_shan_io_help() {
    println!(
        "{} {} {}\n\
         \n\
         Evaluate unified Shan IO I->Gate->O safety across Electric Motor, Hydraulic, or Pneumatic\n\
         actuators, reporting BOTH primary_verdict and ALL concurrent active faults.\n\
         \n\
         {}\n\
         \x20 --mode <motor|hydraulic|pneumatic>  Actuator domain (default: motor)\n\
         \x20 --required-sensors N                Minimum independent sensors (default: 2)\n\
         \x20 --sensors N                         Observed active sensors (default: 2)\n\
         \x20 --stale N                           Stale sensor count (default: 0)\n\
         \x20 --divergent N                       Divergent sensor pair count (default: 0)\n\
         \x20 --uncalibrated                      Mark sensor provenance uncalibrated\n\
         \x20 --cmd-age-ms N / --max-cmd-age-ms N Command freshness check (default: 5 / 20)\n\
         \x20 --bus-mv N / --max-bus-mv N         Motor bus voltage (default: 24000 / 36000)\n\
         \x20 --phase-ma N / --max-phase-ma N     Motor phase current (default: 8000 / 20000)\n\
         \x20 --temp-c N / --max-temp-c N         Motor/oil temperature C (default: 45 / 85)\n\
         \x20 --no-bkin / --bad-deadband / --not-neutral\n\
         \x20 --supply-bar N / --max-bar N        Hydraulic/pneumatic supply bar (default: 180/210 or 6/8)\n\
         \x20 --no-relief / --no-estop            Hydraulic relief valve / E-stop fault\n\
         \x20 --residual-unknown / --no-holding / --no-isolation / --no-repressurize\n\
         \x20 --json                              Emit machine-readable simbot-shan-io/1 JSON\n\
         \n\
         Exit codes: 0 = PASS_SHAN_IO_SAFE (0 faults), 1 = VETO/HOLD, 2 = invalid arguments.",
        style::heading("Usage:"),
        style::cmd("simbot shan-io"),
        style::opt("[--mode motor|hydraulic|pneumatic] [OPTIONS] [--json]"),
        style::heading("Options:")
    );
}

pub fn fault_codes_from_mask(mask: u32) -> Vec<&'static str> {
    SHAN_FAULT_TABLE
        .iter()
        .filter(|(bit, _)| (mask & bit) != 0)
        .map(|(_, code)| *code)
        .collect()
}

pub fn report_to_json(mode: &str, rep: ShanIoFullReport) -> JsonVal {
    let active: Vec<JsonVal> = fault_codes_from_mask(rep.fault_mask)
        .into_iter()
        .map(|c| JsonVal::Str(c.into()))
        .collect();
    JsonVal::Obj(vec![
        ("ok".into(), JsonVal::Bool(rep.is_pass())),
        ("schema".into(), JsonVal::Str("simbot-shan-io/1".into())),
        ("actuator_mode".into(), JsonVal::Str(mode.into())),
        (
            "primary_verdict".into(),
            JsonVal::Str(rep.primary_verdict.code().into()),
        ),
        ("fault_mask".into(), JsonVal::U64(u64::from(rep.fault_mask))),
        ("fault_count".into(), JsonVal::Num(f64::from(rep.fault_count))),
        ("active_faults".into(), JsonVal::Arr(active)),
        (
            "requires_manual_reset".into(),
            JsonVal::Bool(rep.requires_manual_reset),
        ),
        (
            "physical_acceptance".into(),
            JsonVal::Str("not_evaluated".into()),
        ),
    ])
}

fn parse_u32_flag(args: &[String], flag: &str, default: u32) -> Result<u32, String> {
    for w in args.windows(2) {
        if w[0] == flag {
            return w[1]
                .parse::<u32>()
                .map_err(|_| format!("invalid_{flag}:{}", w[1]));
        }
    }
    Ok(default)
}

fn parse_i16_flag(args: &[String], flag: &str, default: i16) -> Result<i16, String> {
    for w in args.windows(2) {
        if w[0] == flag {
            return w[1]
                .parse::<i16>()
                .map_err(|_| format!("invalid_{flag}:{}", w[1]));
        }
    }
    Ok(default)
}

pub fn cmd_shan_io(args: &[String]) {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_shan_io_help();
        return;
    }
    let want_json = args.iter().any(|a| a == "--json");
    let mode = args
        .windows(2)
        .find(|w| w[0] == "--mode")
        .map(|w| w[1].to_ascii_lowercase())
        .unwrap_or_else(|| "motor".into());

    let fail = |msg: String| -> ! {
        eprintln!(
            "{{\"ok\":false,\"schema\":\"simbot-shan-io/1\",\"error\":\"{}\"}}",
            msg.replace(['"', '\\'], "")
        );
        process::exit(2);
    };

    let input = InputFusionState {
        required_sensor_count: parse_u32_flag(args, "--required-sensors", 2).unwrap_or_else(|e| fail(e))
            as u8,
        sensor_count: parse_u32_flag(args, "--sensors", 2).unwrap_or_else(|e| fail(e)) as u8,
        stale_count: parse_u32_flag(args, "--stale", 0).unwrap_or_else(|e| fail(e)) as u8,
        divergent_count: parse_u32_flag(args, "--divergent", 0).unwrap_or_else(|e| fail(e)) as u8,
        all_calibrated: !args.iter().any(|a| a == "--uncalibrated"),
        cmd_age_ms: parse_u32_flag(args, "--cmd-age-ms", 5).unwrap_or_else(|e| fail(e)),
        max_cmd_age_ms: parse_u32_flag(args, "--max-cmd-age-ms", 20).unwrap_or_else(|e| fail(e)),
    };

    let actuator = match mode.as_str() {
        "motor" | "electric" => ActuatorSpec::ElectricMotor {
            bus_mv: parse_u32_flag(args, "--bus-mv", 24_000).unwrap_or_else(|e| fail(e)),
            max_bus_mv: parse_u32_flag(args, "--max-bus-mv", 36_000).unwrap_or_else(|e| fail(e)),
            phase_ma: parse_u32_flag(args, "--phase-ma", 8_000).unwrap_or_else(|e| fail(e)),
            max_phase_ma: parse_u32_flag(args, "--max-phase-ma", 20_000).unwrap_or_else(|e| fail(e)),
            temp_c: parse_i16_flag(args, "--temp-c", 45).unwrap_or_else(|e| fail(e)),
            max_temp_c: parse_i16_flag(args, "--max-temp-c", 85).unwrap_or_else(|e| fail(e)),
            bkin_ok: !args.iter().any(|a| a == "--no-bkin"),
            deadband_ok: !args.iter().any(|a| a == "--bad-deadband"),
            neutral_at_boot: !args.iter().any(|a| a == "--not-neutral"),
        },
        "hydraulic" => ActuatorSpec::HydraulicActuator {
            supply_bar: parse_u32_flag(args, "--supply-bar", 180).unwrap_or_else(|e| fail(e)) as u16,
            max_bar: parse_u32_flag(args, "--max-bar", 210).unwrap_or_else(|e| fail(e)) as u16,
            oil_temp_c: parse_i16_flag(args, "--temp-c", 42).unwrap_or_else(|e| fail(e)),
            min_oil_temp_c: parse_i16_flag(args, "--min-temp-c", 10).unwrap_or_else(|e| fail(e)),
            max_oil_temp_c: parse_i16_flag(args, "--max-temp-c", 75).unwrap_or_else(|e| fail(e)),
            relief_valve_ok: !args.iter().any(|a| a == "--no-relief"),
            estop_ok: !args.iter().any(|a| a == "--no-estop"),
            neutral_at_boot: !args.iter().any(|a| a == "--not-neutral"),
        },
        "pneumatic" => ActuatorSpec::PneumaticActuator {
            supply_bar: parse_u32_flag(args, "--supply-bar", 6).unwrap_or_else(|e| fail(e)) as u16,
            max_bar: parse_u32_flag(args, "--max-bar", 8).unwrap_or_else(|e| fail(e)) as u16,
            chamber_a_bar: parse_u32_flag(args, "--chamber-a-bar", 5).unwrap_or_else(|e| fail(e)) as u16,
            chamber_b_bar: parse_u32_flag(args, "--chamber-b-bar", 2).unwrap_or_else(|e| fail(e)) as u16,
            residual_pressure_known: !args.iter().any(|a| a == "--residual-unknown"),
            holding_device_ok: !args.iter().any(|a| a == "--no-holding"),
            isolation_feedback_ok: !args.iter().any(|a| a == "--no-isolation"),
            repressurize_interlock_ok: !args.iter().any(|a| a == "--no-repressurize"),
        },
        other => fail(format!("unknown_mode:{other} (expected motor|hydraulic|pneumatic)")),
    };

    let rep = evaluate_shan_io_full(input, actuator);
    if want_json {
        println!("{}", report_to_json(&mode, rep).to_json_string());
    } else {
        let badge = if rep.is_pass() {
            style::ok("✓ PASS_SHAN_IO_SAFE")
        } else {
            style::err(&format!("✗ {} ({} active fault(s))", rep.primary_verdict.code(), rep.fault_count))
        };
        println!(
            "{} {}  {}",
            style::bold("simbot shan-io"),
            style::dim(&format!("mode={mode}")),
            badge
        );
        let faults = fault_codes_from_mask(rep.fault_mask);
        if faults.is_empty() {
            println!("  {} 0 active faults · requires_manual_reset=false", style::ok("●"));
        } else {
            println!("  {} requires_manual_reset=true", style::warn("!"));
            for f in faults {
                println!("    {} {f}", style::err("✗"));
            }
        }
        println!("  {}", style::dim("note: physical_acceptance=not_evaluated (offline gate never replaces field safety PLC/MCU interlock)"));
    }
    if !rep.is_pass() {
        process::exit(1);
    }
}
