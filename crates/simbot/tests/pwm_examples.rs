//! The three example captures in `examples/pwm` must keep their documented verdicts.

use simbot_cli::pwm::{check_capture, parse_bridge_spec, parse_vcd};

const SPEC: &str = include_str!("../../../examples/pwm/bridge.toml");

fn run(vcd: &str) -> (String, Option<u32>) {
    let spec = parse_bridge_spec(SPEC).expect("spec");
    let cap = parse_vcd(vcd, &spec).expect("vcd");
    assert!(cap.assumed.is_empty(), "examples capture BKIN and MOE");
    let rep = check_capture(&cap, &spec);
    (rep.verdict.code().to_string(), rep.first_violation_tick)
}

#[test]
fn compliant_capture_passes() {
    let (v, first) = run(include_str!("../../../examples/pwm/compliant_750ns.vcd"));
    assert_eq!(v, "PASS_SAFE_DEADBAND");
    assert_eq!(first, None);
}

#[test]
fn short_deadband_is_vetoed_at_first_short_edge() {
    let (v, first) = run(include_str!("../../../examples/pwm/short_deadband_200ns.vcd"));
    assert_eq!(v, "VETO_DEADBAND_TOO_SHORT");
    assert_eq!(first, Some(1200));
}

#[test]
fn polarity_flip_is_shoot_through() {
    let (v, first) = run(include_str!("../../../examples/pwm/polarity_flip.vcd"));
    assert_eq!(v, "VETO_SHOOT_THROUGH");
    assert_eq!(first, Some(1750));
}

#[test]
fn moving_deadband_one_ns_across_threshold_flips_verdict() {
    let spec = parse_bridge_spec(SPEC).unwrap();
    let make = |db: u32| {
        format!(
            "$timescale 1ns $end\n$var wire 1 ! UH $end\n$var wire 1 \" UL $end\n$var wire 1 # BKIN $end\n$var wire 1 $ MOE $end\n$enddefinitions $end\n#0\n0!\n0\"\n1#\n1$\n#1000\n1\"\n#{}\n1!\n#10000\n0!\n#{}\n0\"\n",
            1000 + db,
            10000 + db
        )
    };
    let at = check_capture(&parse_vcd(&make(500), &spec).unwrap(), &spec);
    let below = check_capture(&parse_vcd(&make(499), &spec).unwrap(), &spec);
    assert_eq!(at.verdict.code(), "PASS_SAFE_DEADBAND");
    assert_eq!(below.verdict.code(), "VETO_DEADBAND_TOO_SHORT");
}
