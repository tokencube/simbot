//! The three example captures in `examples/pwm` must keep their documented verdicts.

use simbot_cli::mcap::stream_check_mcap;
use simbot_cli::pin_check::{check_wiring, parse_wiring_spec};
use simbot_cli::pwm::{
    check_capture, parse_bridge_spec, parse_vcd, stream_check_csv, stream_check_vcd,
    stream_report_json,
};

const SPEC: &str = include_str!("../../../examples/pwm/bridge.toml");

fn run(vcd: &str) -> (String, Option<u64>) {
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
    let spec = parse_bridge_spec(SPEC).unwrap();
    let outcome = stream_check_vcd(include_bytes!("../../../examples/pwm/short_deadband_200ns.vcd").as_slice(), &spec).unwrap();
    let j = stream_report_json(&outcome, &spec, "0".repeat(64).as_str());
    let s = j.to_json_string();
    assert!(s.contains("\"violating_phases\":[\"U\"]"), "expected U in violating_phases: {s}");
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

#[test]
fn streaming_vcd_matches_in_memory_and_csv_passes() {
    let spec = parse_bridge_spec(SPEC).unwrap();
    for vcd in [
        include_str!("../../../examples/pwm/compliant_750ns.vcd"),
        include_str!("../../../examples/pwm/short_deadband_200ns.vcd"),
        include_str!("../../../examples/pwm/polarity_flip.vcd"),
    ] {
        let mem = check_capture(&parse_vcd(vcd, &spec).unwrap(), &spec);
        let st = stream_check_vcd(vcd.as_bytes(), &spec).unwrap();
        assert_eq!(mem.verdict.code(), st.report.verdict.code());
        assert_eq!(mem.total_span_ns, st.report.total_span_ns);
        assert_eq!(mem.min_deadband_ns, st.report.min_deadband_ns);
        assert_eq!(mem.max_deadband_ns, st.report.max_deadband_ns);
        assert_eq!(mem.overlap_events, st.report.overlap_events);
        assert_eq!(mem.est_switching_hz, st.report.est_switching_hz);
        assert_eq!(
            simbot_cli::pwm::first_violation_ns(&mem),
            simbot_cli::pwm::first_violation_ns(&st.report)
        );
        assert_eq!(st.format, "vcd");
        assert_eq!(st.bytes_processed, vcd.len() as u64);
    }

    let csv = include_str!("../../../examples/pwm/saleae_pass.csv");
    let st_csv = stream_check_csv(csv.as_bytes(), &spec).unwrap();
    assert_eq!(st_csv.format, "csv");
    assert_eq!(st_csv.report.verdict.code(), "PASS_SAFE_DEADBAND");
    assert_eq!(st_csv.report.min_deadband_ns, 750);
    assert_eq!(st_csv.report.overlap_events, 0);
}

#[test]
fn pin_check_examples_keep_documented_verdicts() {
    let pass_spec =
        parse_wiring_spec(include_str!("../../../examples/pins/xiao_c5_probe_pass.toml")).unwrap();
    assert_eq!(check_wiring(&pass_spec).verdict.code(), "PASS_SAFE_WIRING");

    let ov_spec =
        parse_wiring_spec(include_str!("../../../examples/pins/xiao_c5_5v_veto.toml")).unwrap();
    let ov_rep = check_wiring(&ov_spec);
    assert_eq!(ov_rep.verdict.code(), "VETO_OVERVOLTAGE");
    assert_eq!(ov_rep.first_violation_pin_max_mv, Some(3300));

    let bkin_spec = parse_wiring_spec(include_str!(
        "../../../examples/pins/stm32_tim1_missing_bkin_veto.toml"
    ))
    .unwrap();
    assert_eq!(
        check_wiring(&bkin_spec).verdict.code(),
        "VETO_POWER_STAGE_MISSING_BKIN"
    );
}

#[test]
fn mcap_examples_keep_documented_verdicts() {
    let ok = stream_check_mcap(
        include_bytes!("../../../examples/mcap/compliant_imu_100hz.mcap").as_slice(),
        50,
    )
    .unwrap();
    assert_eq!(ok.report.verdict.code(), "PASS_VALID_MCAP");
    assert_eq!(ok.report.message_count, 5);
    assert_eq!(ok.report.crc_checks_passed, 1);

    let rb = stream_check_mcap(
        include_bytes!("../../../examples/mcap/clock_rollback_veto.mcap").as_slice(),
        50,
    )
    .unwrap();
    assert_eq!(rb.report.verdict.code(), "VETO_CLOCK_ROLLBACK");
    assert_eq!(rb.report.first_violation_index, Some(2));

    let gap = stream_check_mcap(
        include_bytes!("../../../examples/mcap/sensor_gap_veto.mcap").as_slice(),
        50,
    )
    .unwrap();
    assert_eq!(gap.report.verdict.code(), "VETO_FRAME_GAP_EXCEEDED");
    assert_eq!(gap.report.first_violation_index, Some(2));
}
