//! `simbot pwm-check`: read a logic-analyzer VCD capture of gate-drive signals and check it.
//!
//! Checks, in order (first match wins, same order as `formal/pio_probe/PioProbe.lean`):
//! 1. shoot-through: high side and low side of one phase conducting at the same time;
//! 2. unsafe idle: a switch conducting while `moe_en` is low or `bkin_ok` is low;
//! 3. no deadband edge seen: capture too short or switches never toggled (never a pass);
//! 4. deadband shorter than `min_deadband_ns`.
//!
//! Signal levels: a value of `1` means "on" for high-side pins, `bkin_ok` and `moe_en`. Low-side
//! pins follow `low_side_polarity`. Pins not listed in the spec are held off, and an unlisted
//! `bkin_ok` / `moe_en` is assumed asserted and reported in `assumed`.

#![forbid(unsafe_code)]

use std::fs;
use std::process;

use simbot_core::{
    LowSidePolarity, PIN_BKIN_OK, PIN_MOE_EN, PIN_UH, PIN_UL, PIN_VH, PIN_VL, PIN_WH, PIN_WL,
    PioEdgeSample, PioProbeReport, PioProbeVerdict, analyze_pio_gate_capture,
};

use crate::json_mini::JsonVal;
use crate::sha256::sha256_hex;

/// Ticks are nanoseconds: the analyzer is called with a 1000 MHz "sample rate".
const NS_TICK_RATE_MHZ: u32 = 1_000;
const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;

const SIGNALS: [(&str, u8); 8] = [
    ("uh", PIN_UH),
    ("ul", PIN_UL),
    ("vh", PIN_VH),
    ("vl", PIN_VL),
    ("wh", PIN_WH),
    ("wl", PIN_WL),
    ("bkin_ok", PIN_BKIN_OK),
    ("moe_en", PIN_MOE_EN),
];
const PHASES: [(u8, u8, &str); 3] = [(PIN_UH, PIN_UL, "U"), (PIN_VH, PIN_VL, "V"), (PIN_WH, PIN_WL, "W")];

/// Parsed `bridge.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeSpec {
    pub low_side: LowSidePolarity,
    pub min_deadband_ns: u32,
    /// `(pin bit, VCD signal name)`.
    pub pins: Vec<(u8, String)>,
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
        Err(format!("spec_value_must_be_quoted:{v}"))
    }
}

/// Parse the small TOML subset used by `bridge.toml`.
pub fn parse_bridge_spec(text: &str) -> Result<BridgeSpec, String> {
    let mut section = String::new();
    let mut low_side = None;
    let mut min_db = None;
    let mut pins: Vec<(u8, String)> = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            if !line.ends_with(']') {
                return Err(format!("spec_syntax_error:line_{}", idx + 1));
            }
            section = line[1..line.len() - 1].trim().to_string();
            if section != "pins" {
                return Err(format!("spec_unknown_section:{section}"));
            }
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format!("spec_syntax_error:line_{}", idx + 1))?;
        let (k, v) = (k.trim(), v.trim());
        if section.is_empty() {
            match k {
                "low_side_polarity" => {
                    low_side = Some(match unquote(v)? {
                        "active_low" => LowSidePolarity::ActiveLow,
                        "active_high" => LowSidePolarity::ActiveHigh,
                        other => return Err(format!("spec_invalid_low_side_polarity:{other}")),
                    })
                }
                "min_deadband_ns" => {
                    min_db = Some(
                        v.parse::<u32>()
                            .map_err(|_| format!("spec_invalid_min_deadband_ns:{v}"))?,
                    )
                }
                other => return Err(format!("spec_unknown_key:{other}")),
            }
        } else {
            let bit = SIGNALS
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, b)| *b)
                .ok_or_else(|| format!("spec_unknown_pin:{k}"))?;
            let name = unquote(v)?;
            if name.is_empty() || name.chars().any(char::is_whitespace) {
                return Err(format!("spec_invalid_signal_name:{k}"));
            }
            if pins.iter().any(|(b, _)| *b == bit) {
                return Err(format!("spec_duplicate_pin:{k}"));
            }
            pins.push((bit, name.to_string()));
        }
    }
    let low_side = low_side.ok_or("spec_missing_low_side_polarity")?;
    let min_deadband_ns = min_db.ok_or("spec_missing_min_deadband_ns")?;
    let has = |b: u8| pins.iter().any(|(x, _)| *x == b);
    let mut phases = 0;
    for (h, l, name) in PHASES {
        match (has(h), has(l)) {
            (true, true) => phases += 1,
            (false, false) => {}
            _ => return Err(format!("spec_phase_needs_high_and_low:{name}")),
        }
    }
    if phases == 0 {
        return Err("spec_needs_at_least_one_phase".into());
    }
    Ok(BridgeSpec {
        low_side,
        min_deadband_ns,
        pins,
    })
}

/// Edges ready for the analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capture {
    /// `tick` = nanoseconds since the first emitted sample.
    pub samples: Vec<PioEdgeSample>,
    pub timescale_ps: u64,
    /// VCD timestamp (in timescale units) of the first emitted sample.
    pub start_vcd_time: u64,
    /// Inputs that were not captured and were assumed asserted.
    pub assumed: Vec<&'static str>,
}

fn parse_timescale(s: &str) -> Result<u64, String> {
    let digits: String = s.chars().take_while(char::is_ascii_digit).collect();
    let unit = &s[digits.len()..];
    let n: u64 = match digits.as_str() {
        "1" => 1,
        "10" => 10,
        "100" => 100,
        _ => return Err(format!("vcd_bad_timescale:{s}")),
    };
    let ps = match unit {
        "s" => 1_000_000_000_000,
        "ms" => 1_000_000_000,
        "us" => 1_000_000,
        "ns" => 1_000,
        "ps" => 1,
        "fs" => return Err("vcd_timescale_below_1ps_unsupported".into()),
        _ => return Err(format!("vcd_bad_timescale:{s}")),
    };
    Ok(n * ps)
}

fn skip_to_end<'a>(toks: &mut impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut out = Vec::new();
    for t in toks.by_ref() {
        if t == "$end" {
            break;
        }
        out.push(t);
    }
    out
}

/// Parse a VCD file and turn changes on the spec's signals into edge samples.
pub fn parse_vcd(text: &str, spec: &BridgeSpec) -> Result<Capture, String> {
    let mut toks = text.split_whitespace();
    let mut timescale_ps: Option<u64> = None;
    let mut ids: Vec<(String, u8)> = Vec::new();

    // Header
    loop {
        let Some(t) = toks.next() else {
            return Err("vcd_missing_enddefinitions".into());
        };
        match t {
            "$timescale" => timescale_ps = Some(parse_timescale(&skip_to_end(&mut toks).concat())?),
            "$var" => {
                let parts = skip_to_end(&mut toks);
                if parts.len() < 4 {
                    return Err("vcd_bad_var".into());
                }
                let (size, id, reference) = (parts[1], parts[2], parts[3]);
                if let Some((bit, _)) = spec.pins.iter().find(|(_, n)| n == reference) {
                    if size != "1" {
                        return Err(format!("vcd_signal_not_1bit:{reference}"));
                    }
                    if let Some((other_id, _)) = ids.iter().find(|(_, b)| b == bit) {
                        if other_id != id {
                            return Err(format!("vcd_ambiguous_signal:{reference}"));
                        }
                    } else {
                        ids.push((id.to_string(), *bit));
                    }
                }
            }
            "$enddefinitions" => {
                skip_to_end(&mut toks);
                break;
            }
            _ if t.starts_with('$') => {
                skip_to_end(&mut toks);
            }
            other => return Err(format!("vcd_unexpected_header_token:{other}")),
        }
    }
    let timescale_ps = timescale_ps.ok_or("vcd_missing_timescale")?;
    for (bit, name) in &spec.pins {
        if !ids.iter().any(|(_, b)| b == bit) {
            return Err(format!("vcd_signal_not_found:{name}"));
        }
    }
    let name_of = |bit: u8| {
        spec.pins
            .iter()
            .find(|(b, _)| *b == bit)
            .map(|(_, n)| n.as_str())
            .unwrap_or("?")
    };

    // Unlisted inputs: phases held off, enables assumed asserted.
    let mapped: u8 = spec.pins.iter().fold(0, |m, (b, _)| m | b);
    let mut mask: u8 = 0;
    let mut assumed = Vec::new();
    for (h, l, _) in PHASES {
        if mapped & h == 0 && mapped & l == 0 && spec.low_side == LowSidePolarity::ActiveLow {
            mask |= l;
        }
    }
    if mapped & PIN_BKIN_OK == 0 {
        mask |= PIN_BKIN_OK;
        assumed.push("bkin_ok=1 (not captured)");
    }
    if mapped & PIN_MOE_EN == 0 {
        mask |= PIN_MOE_EN;
        assumed.push("moe_en=1 (not captured)");
    }

    let mut initialized: u8 = 0;
    let mut cur_time: u64 = 0;
    let mut start_time: Option<u64> = None;
    let mut dirty = false;
    let mut samples: Vec<PioEdgeSample> = Vec::new();

    let emit = |time: u64,
                    mask: u8,
                    initialized: u8,
                    samples: &mut Vec<PioEdgeSample>,
                    start_time: &mut Option<u64>|
     -> Result<(), String> {
        if initialized != mapped {
            let missing = spec
                .pins
                .iter()
                .find(|(b, _)| initialized & b == 0)
                .map(|(_, n)| n.as_str())
                .unwrap_or("?");
            return Err(format!("vcd_signal_uninitialized:{missing}@{time}"));
        }
        let t0 = *start_time.get_or_insert(time);
        let ns = u128::from(time - t0) * u128::from(timescale_ps) / 1_000;
        let tick = u32::try_from(ns).map_err(|_| "capture_span_exceeds_u32_ns".to_string())?;
        match samples.last_mut() {
            Some(last) if last.tick == tick => last.pins = mask,
            _ => samples.push(PioEdgeSample { tick, pins: mask }),
        }
        Ok(())
    };

    while let Some(t) = toks.next() {
        let first = t.as_bytes()[0];
        match first {
            b'#' => {
                let nt: u64 = t[1..]
                    .parse()
                    .map_err(|_| format!("vcd_bad_timestamp:{t}"))?;
                if nt < cur_time {
                    return Err(format!("vcd_time_not_monotonic:{t}"));
                }
                if dirty {
                    emit(cur_time, mask, initialized, &mut samples, &mut start_time)?;
                    dirty = false;
                }
                cur_time = nt;
            }
            b'$' => {
                if t == "$comment" {
                    skip_to_end(&mut toks);
                }
            }
            b'b' | b'B' | b'r' | b'R' => {
                let id = toks.next().ok_or("vcd_truncated_vector_change")?;
                if ids.iter().any(|(i, _)| i == id) {
                    return Err(format!("vcd_vector_change_on_1bit_signal:{id}"));
                }
            }
            b'0' | b'1' | b'x' | b'X' | b'z' | b'Z' => {
                let id = &t[1..];
                if let Some((_, bit)) = ids.iter().find(|(i, _)| i == id) {
                    match first {
                        b'1' => mask |= bit,
                        b'0' => mask &= !bit,
                        _ => {
                            return Err(format!(
                                "vcd_undefined_level:{}@{cur_time}",
                                name_of(*bit)
                            ));
                        }
                    }
                    initialized |= bit;
                    dirty = true;
                }
            }
            _ => return Err(format!("vcd_bad_value_token:{t}")),
        }
    }
    if dirty {
        emit(cur_time, mask, initialized, &mut samples, &mut start_time)?;
    }
    Ok(Capture {
        samples,
        timescale_ps,
        start_vcd_time: start_time.unwrap_or(0),
        assumed,
    })
}

/// Run the analyzer on a parsed capture.
pub fn check_capture(capture: &Capture, spec: &BridgeSpec) -> PioProbeReport {
    analyze_pio_gate_capture(
        &capture.samples,
        NS_TICK_RATE_MHZ,
        spec.low_side,
        spec.min_deadband_ns,
    )
}

fn phases_in_mask(pin_mask: u8) -> Vec<JsonVal> {
    PHASES
        .iter()
        .enumerate()
        .filter(|(i, _)| pin_mask & (1 << i) != 0)
        .map(|(_, (_, _, n))| JsonVal::Str((*n).into()))
        .collect()
}

fn num(v: impl Into<f64>) -> JsonVal {
    JsonVal::Num(v.into())
}

/// Build the `simbot-pwm-check/1` JSON report.
pub fn report_json(
    report: &PioProbeReport,
    capture: &Capture,
    spec: &BridgeSpec,
    capture_sha256: &str,
    spec_sha256: &str,
) -> JsonVal {
    let pass = report.verdict.is_pass();
    let phases = match report.verdict {
        PioProbeVerdict::VetoShootThrough { phase, .. } => PHASES
            .get(usize::from(phase))
            .map(|(_, _, n)| vec![JsonVal::Str((*n).into())])
            .unwrap_or_default(),
        PioProbeVerdict::VetoIdleNotSafe { pin_mask } => phases_in_mask(pin_mask),
        _ => Vec::new(),
    };
    JsonVal::Obj(vec![
        ("ok".into(), JsonVal::Bool(pass)),
        ("schema".into(), JsonVal::Str("simbot-pwm-check/1".into())),
        ("verdict".into(), JsonVal::Str(report.verdict.code().into())),
        (
            "first_violation_ns".into(),
            report.first_violation_tick.map(num).unwrap_or(JsonVal::Null),
        ),
        ("violating_phases".into(), JsonVal::Arr(phases)),
        ("min_deadband_ns".into(), num(report.min_deadband_ns)),
        ("max_deadband_ns".into(), num(report.max_deadband_ns)),
        ("required_min_deadband_ns".into(), num(spec.min_deadband_ns)),
        ("overlap_events".into(), num(report.overlap_events)),
        ("edges".into(), num(report.transition_count)),
        ("span_ns".into(), JsonVal::Num(report.total_span_ns as f64)),
        ("est_switching_hz".into(), num(report.est_switching_hz)),
        (
            "low_side_polarity".into(),
            JsonVal::Str(
                match spec.low_side {
                    LowSidePolarity::ActiveLow => "active_low",
                    LowSidePolarity::ActiveHigh => "active_high",
                }
                .into(),
            ),
        ),
        (
            "capture".into(),
            JsonVal::Obj(vec![
                ("sha256".into(), JsonVal::Str(capture_sha256.into())),
                ("timescale_ps".into(), JsonVal::Num(capture.timescale_ps as f64)),
                ("start_vcd_time".into(), JsonVal::Num(capture.start_vcd_time as f64)),
                ("samples".into(), JsonVal::Num(capture.samples.len() as f64)),
            ]),
        ),
        (
            "spec".into(),
            JsonVal::Obj(vec![("sha256".into(), JsonVal::Str(spec_sha256.into()))]),
        ),
        (
            "assumed".into(),
            JsonVal::Arr(
                capture
                    .assumed
                    .iter()
                    .map(|a| JsonVal::Str((*a).into()))
                    .collect(),
            ),
        ),
        ("evidence_tier".into(), JsonVal::Str("bench_preflight".into())),
        ("physical_acceptance".into(), JsonVal::Str("not_evaluated".into())),
    ])
}

fn fail_input(err: &str) -> ! {
    let j = JsonVal::Obj(vec![
        ("ok".into(), JsonVal::Bool(false)),
        ("schema".into(), JsonVal::Str("simbot-pwm-check/1".into())),
        ("error".into(), JsonVal::Str(err.into())),
    ]);
    eprintln!("{}", j.to_json_string());
    process::exit(2);
}

fn read_limited(path: &str) -> Result<Vec<u8>, String> {
    let meta = fs::metadata(path).map_err(|e| format!("read_failed:{path}:{e}"))?;
    if meta.len() > MAX_INPUT_BYTES {
        return Err(format!("input_too_large:{path}"));
    }
    fs::read(path).map_err(|e| format!("read_failed:{path}:{e}"))
}

/// `simbot pwm-check <capture.vcd> --spec <bridge.toml>`. Exit 0 = pass, 1 = veto or hold,
/// 2 = input error.
pub fn cmd_pwm_check(args: &[String]) {
    let mut capture_path: Option<&str> = None;
    let mut spec_path: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--spec" => {
                spec_path = args.get(i + 1).map(String::as_str);
                i += 2;
                continue;
            }
            "--json" => {}
            a if a.starts_with("--") => fail_input(&format!("unknown_flag:{a}")),
            a => {
                if capture_path.is_some() {
                    fail_input("more_than_one_capture");
                }
                capture_path = Some(a);
            }
        }
        i += 1;
    }
    let (Some(capture_path), Some(spec_path)) = (capture_path, spec_path) else {
        fail_input("usage: simbot pwm-check <capture.vcd> --spec <bridge.toml>");
    };
    let spec_raw = read_limited(spec_path).unwrap_or_else(|e| fail_input(&e));
    let cap_raw = read_limited(capture_path).unwrap_or_else(|e| fail_input(&e));
    let spec_text = String::from_utf8(spec_raw.clone()).unwrap_or_else(|_| fail_input("spec_not_utf8"));
    let cap_text = String::from_utf8(cap_raw.clone()).unwrap_or_else(|_| fail_input("vcd_not_utf8"));
    let spec = parse_bridge_spec(&spec_text).unwrap_or_else(|e| fail_input(&e));
    let capture = parse_vcd(&cap_text, &spec).unwrap_or_else(|e| fail_input(&e));
    let report = check_capture(&capture, &spec);
    let out = report_json(
        &report,
        &capture,
        &spec,
        &sha256_hex(&cap_raw),
        &sha256_hex(&spec_raw),
    );
    println!("{}", out.to_json_string());
    if !report.verdict.is_pass() {
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &str = "low_side_polarity = \"active_low\" # 0 = on\nmin_deadband_ns = 500\n\n[pins]\nuh = \"UH\"\nul = \"UL\"\n";

    fn vcd(body: &str) -> String {
        format!(
            "$timescale 1ns $end\n$scope module top $end\n$var wire 1 ! UH $end\n$var wire 1 \" UL $end\n$upscope $end\n$enddefinitions $end\n{body}"
        )
    }

    #[test]
    fn spec_parser_accepts_minimal_and_rejects_half_phase() {
        let s = parse_bridge_spec(SPEC).unwrap();
        assert_eq!(s.low_side, LowSidePolarity::ActiveLow);
        assert_eq!(s.min_deadband_ns, 500);
        assert_eq!(s.pins.len(), 2);
        let half = "low_side_polarity = \"active_low\"\nmin_deadband_ns = 500\n[pins]\nuh = \"UH\"\n";
        assert_eq!(parse_bridge_spec(half).unwrap_err(), "spec_phase_needs_high_and_low:U");
        assert!(parse_bridge_spec("min_deadband_ns = 1\n[pins]\nuh=\"a\"\nul=\"b\"\n").is_err());
    }

    #[test]
    fn deadband_and_first_violation_from_vcd() {
        let spec = parse_bridge_spec(SPEC).unwrap();
        // low on (UL=0) -> both off at 1000 -> high on at 1300 (300 ns < 500 ns)
        let cap = parse_vcd(&vcd("#0\n0!\n0\"\n#1000\n1\"\n#1300\n1!\n#5000\n0!\n#5800\n0\"\n"), &spec).unwrap();
        assert_eq!(cap.samples.len(), 5);
        assert_eq!(cap.assumed.len(), 2);
        let rep = check_capture(&cap, &spec);
        assert!(matches!(rep.verdict, PioProbeVerdict::VetoDeadbandTooShort { min_deadband_ns: 300 }));
        assert_eq!(rep.first_violation_tick, Some(1300));
    }

    #[test]
    fn undefined_level_and_missing_signal_fail_closed() {
        let spec = parse_bridge_spec(SPEC).unwrap();
        assert!(parse_vcd(&vcd("#0\nx!\n0\"\n"), &spec).unwrap_err().starts_with("vcd_undefined_level:UH"));
        assert!(parse_vcd(&vcd("#0\n0!\n#10\n1!\n"), &spec).unwrap_err().starts_with("vcd_signal_uninitialized:UL"));
        let other = "low_side_polarity = \"active_low\"\nmin_deadband_ns = 500\n[pins]\nuh = \"AH\"\nul = \"AL\"\n";
        let spec2 = parse_bridge_spec(other).unwrap();
        assert_eq!(parse_vcd(&vcd("#0\n0!\n0\"\n"), &spec2).unwrap_err(), "vcd_signal_not_found:AH");
    }

    #[test]
    fn timescale_and_span_limits() {
        assert_eq!(parse_timescale("10ps").unwrap(), 10);
        assert_eq!(parse_timescale("1us").unwrap(), 1_000_000);
        assert!(parse_timescale("3ns").is_err());
        assert!(parse_timescale("1fs").is_err());
    }
}
