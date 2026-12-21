//! End-to-end CLI contract tests: exit codes (`0` pass, `1` veto/drift, `2` malformed input),
//! valid JSON on both stdout and stderr, subcommand `--help`, `--human`, and 4-board pin safety.

use std::process::Command;

use simbot_cli::json_mini::{JsonVal, parse_json};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_simbot")
}

#[test]
fn all_subcommands_support_help_with_exit_zero() {
    for sub in [
        "auto", "status", "tqk", "shan-io", "pwm-check", "pin-check", "mcap-check", "rl-env",
        "usb", "adb", "probe", "mesh", "token", "zmail", "mcp", "pack", "completion",
        "twin-drift", "ui", "self", "doctor",
    ] {
        let out = Command::new(bin()).args([sub, "--help"]).output().expect("exec");
        assert!(out.status.success(), "{sub} --help failed: {:?}", out.status);
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("Usage:"), "{sub} --help missing Usage: {text}");
    }
    let out = Command::new(bin()).args(["help", "pwm-check"]).output().expect("exec");
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("[pins]"));
}

#[test]
fn version_and_list_boards_expose_sha256_and_all_four_boards() {
    let tqk = Command::new(bin()).args(["tqk", "--json"]).output().expect("exec");
    assert_eq!(tqk.status.code(), Some(0), "{}", String::from_utf8_lossy(&tqk.stdout));
    let tj = parse_json(&String::from_utf8_lossy(&tqk.stdout)).expect("valid tqk json");
    assert_eq!(tj.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(tj.get("passed_count").and_then(JsonVal::as_i64), Some(15));
    assert_eq!(tj.get("total_count").and_then(JsonVal::as_i64), Some(15));

    // Concurrent dual-fault preservation in `simbot shan-io`
    let shan = Command::new(bin())
        .args(["shan-io", "--mode", "hydraulic", "--stale", "1", "--supply-bar", "240", "--max-bar", "210", "--json"])
        .output()
        .expect("exec");
    assert_eq!(shan.status.code(), Some(1));
    let sj = parse_json(&String::from_utf8_lossy(&shan.stdout)).expect("valid shan-io json");
    assert_eq!(sj.get("primary_verdict").and_then(JsonVal::as_str), Some("VETO_INPUT_STALE"));
    assert_eq!(sj.get("fault_count").and_then(JsonVal::as_i64), Some(2));
    let af = sj.get("active_faults").and_then(JsonVal::as_arr).expect("active_faults");
    assert_eq!(af.len(), 2);
    assert_eq!(
        tj.get("third_party_certification").and_then(JsonVal::as_str),
        Some("not_certified")
    );
    assert_eq!(
        tj.get("physical_acceptance").and_then(JsonVal::as_str),
        Some("not_evaluated")
    );

    let v = Command::new(bin()).args(["--version", "--json"]).output().expect("exec");
    assert!(v.status.success());
    let vj = parse_json(&String::from_utf8_lossy(&v.stdout)).expect("valid version json");
    assert_eq!(vj.get("unsafe_forbidden").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(vj.get("sha256").and_then(JsonVal::as_str).map(str::len), Some(64));

    let b = Command::new(bin()).args(["pin-check", "--list-boards"]).output().expect("exec");
    assert!(b.status.success());
    let bj = parse_json(&String::from_utf8_lossy(&b.stdout)).expect("valid boards json");
    let boards = bj.get("boards").and_then(JsonVal::as_arr).expect("boards arr");
    let slugs: Vec<&str> = boards
        .iter()
        .filter_map(|x| x.get("board").and_then(JsonVal::as_str))
        .collect();
    for expected in [
        "xiao-esp32c5", "xiao-esp32s3", "esp32-s3-devkitc", "esp32-devkit-v1",
        "stm32f103c8", "stm32f405", "stm32g431cb", "nucleo-f446re",
        "rp2040-pico", "rp2350-pico2", "arduino-uno-r3", "teensy-4.1",
        "rpi-4b", "jetson-orin-nano", "hd-rk3506-evb", "nrf54l15-dk",
    ] {
        assert!(slugs.contains(&expected), "missing board {expected}: {slugs:?}");
    }
    assert_eq!(slugs.len(), 16);
    assert!(bj.get("accepted_roles").and_then(JsonVal::as_arr).is_some());
    assert!(bj.get("example_toml").and_then(JsonVal::as_str).is_some());
}

#[test]
fn exit_code_contract_0_1_2_and_valid_json_errors() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir.parent().unwrap().parent().unwrap();
    let spec = root.join("examples/pwm/bridge.toml");
    let pass_vcd = root.join("examples/pwm/compliant_750ns.vcd");
    let short_vcd = root.join("examples/pwm/short_deadband_200ns.vcd");

    // Exit 0 + JSON + --human
    let ok = Command::new(bin())
        .args(["pwm-check", pass_vcd.to_str().unwrap(), "--spec", spec.to_str().unwrap()])
        .output()
        .expect("exec");
    assert_eq!(ok.status.code(), Some(0));
    let j = parse_json(&String::from_utf8_lossy(&ok.stdout)).expect("valid json");
    assert_eq!(j.get("verdict").and_then(JsonVal::as_str), Some("PASS_SAFE_DEADBAND"));

    let hum = Command::new(bin())
        .args(["pwm-check", pass_vcd.to_str().unwrap(), "--spec", spec.to_str().unwrap(), "--human"])
        .output()
        .expect("exec");
    assert_eq!(hum.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&hum.stdout).contains("PASS_SAFE_DEADBAND"));

    // Exit 1 on short deadband veto with phase attribution
    let veto = Command::new(bin())
        .args(["pwm-check", short_vcd.to_str().unwrap(), "--spec", spec.to_str().unwrap()])
        .output()
        .expect("exec");
    assert_eq!(veto.status.code(), Some(1));
    let vj = parse_json(&String::from_utf8_lossy(&veto.stdout)).expect("valid veto json");
    let vp = vj.get("violating_phases").and_then(JsonVal::as_arr).expect("phases");
    assert_eq!(vp.len(), 1);
    assert_eq!(vp[0].as_str(), Some("U"));

    // Exit 2 + valid JSON on stderr for bad CLI input
    let bad = Command::new(bin())
        .args(["self", "update", "--origin", "http://evil.example", "--check"])
        .output()
        .expect("exec");
    assert_eq!(bad.status.code(), Some(2));
    let ej = parse_json(&String::from_utf8_lossy(&bad.stderr)).expect("stderr must be valid json");
    assert_eq!(ej.get("ok").and_then(JsonVal::as_bool), Some(false));
}

#[test]
fn stm32f405_and_xiao_esp32s3_safety_rules_work_end_to_end() {
    let dir = std::env::temp_dir().join(format!("simbot-cli-boards-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // STM32F405 valid FOC TIM1 + BKIN
    let f4_ok = dir.join("f4_ok.toml");
    std::fs::write(
        &f4_ok,
        "board = \"stm32f405\"\npower_stage = true\n\
         [[wire]]\nsignal = \"UH\"\npin = \"PA8\"\nrole = \"bridge_high\"\nvoltage_mv = 3300\n\
         [[wire]]\nsignal = \"UL\"\npin = \"PB13\"\nrole = \"bridge_low\"\nvoltage_mv = 3300\n\
         [[wire]]\nsignal = \"BKIN\"\npin = \"PB12\"\nrole = \"bkin\"\nvoltage_mv = 3300\n\
         [[wire]]\nsignal = \"ISENSE\"\npin = \"PC0\"\nrole = \"adc\"\nvoltage_mv = 3300\n",
    )
    .unwrap();
    let r1 = Command::new(bin()).args(["pin-check", f4_ok.to_str().unwrap()]).output().unwrap();
    assert_eq!(r1.status.code(), Some(0), "{}", String::from_utf8_lossy(&r1.stdout));

    // STM32F405 5V into non-FT ADC pin PC0 must veto (exit 1)
    let f4_5v = dir.join("f4_5v.toml");
    std::fs::write(
        &f4_5v,
        "board = \"stm32f405\"\n[[wire]]\nsignal = \"VBUS_BAD\"\npin = \"PC0\"\nrole = \"adc\"\nvoltage_mv = 5000\n",
    )
    .unwrap();
    let r2 = Command::new(bin()).args(["pin-check", f4_5v.to_str().unwrap()]).output().unwrap();
    assert_eq!(r2.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&r2.stdout).contains("VETO_OVERVOLTAGE"));

    // XIAO ESP32-S3 strapping pin pulled at boot must veto (exit 1)
    let s3_strap = dir.join("s3_strap.toml");
    std::fs::write(
        &s3_strap,
        "board = \"xiao-esp32s3\"\n[[wire]]\nsignal = \"EXT_PULL\"\npin = \"D2\"\nrole = \"gpio_in\"\nvoltage_mv = 3300\npulls_at_boot = true\n",
    )
    .unwrap();
    let r3 = Command::new(bin()).args(["pin-check", s3_strap.to_str().unwrap()]).output().unwrap();
    assert_eq!(r3.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&r3.stdout).contains("VETO_STRAPPING"));

    // HD-RK3506-EVB mixed-voltage guard: 3.3V into 1.8V SARADC must veto with pin_max_mv=1800
    let rk_bad = dir.join("rk_adc_3v3.toml");
    std::fs::write(
        &rk_bad,
        "board = \"hd-rk3506-evb\"\n[[wire]]\nsignal = \"SENSOR_3V3\"\npin = \"SARADC_IN0\"\nrole = \"adc\"\nvoltage_mv = 3300\n",
    )
    .unwrap();
    let r4 = Command::new(bin()).args(["pin-check", rk_bad.to_str().unwrap()]).output().unwrap();
    assert_eq!(r4.status.code(), Some(1));
    let r4_out = String::from_utf8_lossy(&r4.stdout);
    assert!(r4_out.contains("VETO_OVERVOLTAGE") && r4_out.contains("\"pin_max_mv\":1800"), "{r4_out}");

    // Teensy 4.1 5V into 3.3V-only pin must veto; Nucleo-F446RE TIM1+BKIN passes; XIAO-C5 D2 ADC vetoes
    let t41_5v = dir.join("t41_5v.toml");
    std::fs::write(&t41_5v, "board = \"teensy-4.1\"\n[[wire]]\nsignal = \"S5V\"\npin = \"D2\"\nrole = \"pwm\"\nvoltage_mv = 5000\n").unwrap();
    let r5 = Command::new(bin()).args(["pin-check", t41_5v.to_str().unwrap()]).output().unwrap();
    assert_eq!(r5.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&r5.stdout).contains("VETO_OVERVOLTAGE"));

    let c5_bad_adc = dir.join("c5_d2_adc.toml");
    std::fs::write(&c5_bad_adc, "board = \"xiao-esp32c5\"\n[[wire]]\nsignal = \"BAD_ADC\"\npin = \"D2\"\nrole = \"adc\"\nvoltage_mv = 3300\n").unwrap();
    let r6 = Command::new(bin()).args(["pin-check", c5_bad_adc.to_str().unwrap()]).output().unwrap();
    assert_eq!(r6.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&r6.stdout).contains("VETO_CAPABILITY_MISMATCH"));

    // Classic ESP32 GPIO34 input-only must veto DigitalOut
    let esp32_in_only = dir.join("esp32_g34_out.toml");
    std::fs::write(&esp32_in_only, "board = \"esp32-devkit-v1\"\n[[wire]]\nsignal = \"LED_DRV\"\npin = \"GPIO34\"\nrole = \"digital_out\"\nvoltage_mv = 3300\n").unwrap();
    let r7 = Command::new(bin()).args(["pin-check", esp32_in_only.to_str().unwrap()]).output().unwrap();
    assert_eq!(r7.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&r7.stdout).contains("VETO_CAPABILITY_MISMATCH"));

    // Nordic nRF54L15-DK (16th built-in public board): 3.3V direct link into 1.8V VDDIO must veto (>1800 mV)
    let nrf_bad = dir.join("nrf_3v3_bad.toml");
    std::fs::write(&nrf_bad, "board = \"nrf54l15-dk\"\n[[wire]]\nsignal = \"MCU_TX\"\npin = \"UART20_RX\"\nrole = \"uart\"\nvoltage_mv = 3300\n").unwrap();
    let r8 = Command::new(bin()).args(["pin-check", nrf_bad.to_str().unwrap()]).output().unwrap();
    assert_eq!(r8.status.code(), Some(1));
    let r8_out = String::from_utf8_lossy(&r8.stdout);
    assert!(r8_out.contains("VETO_OVERVOLTAGE") && r8_out.contains("\"pin_max_mv\":1800"), "{r8_out}");

    // --list-boards exposes all 16 public boards including nrf54l15-dk
    let lb = Command::new(bin()).args(["pin-check", "--list-boards"]).output().unwrap();
    assert_eq!(lb.status.code(), Some(0));
    let lb_j = parse_json(&String::from_utf8_lossy(&lb.stdout)).expect("valid boards json");
    let boards = lb_j.get("boards").and_then(JsonVal::as_arr).expect("boards arr");
    assert_eq!(boards.len(), 16);
    assert!(String::from_utf8_lossy(&lb.stdout).contains("\"board\":\"nrf54l15-dk\""));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rl_env_benchmark_and_step_verifiers_return_deterministic_rewards() {
    let dir = std::env::temp_dir().join(format!("simbot-cli-rlenv-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // 1. --list returns 8 verifiable physical-compiler tasks (wiring + PWM + I-fusion + O-hydraulic)
    let ls = Command::new(bin()).args(["rl-env", "--list"]).output().unwrap();
    assert_eq!(ls.status.code(), Some(0));
    let ls_j = parse_json(&String::from_utf8_lossy(&ls.stdout)).expect("list json");
    assert_eq!(ls_j.get("task_count").and_then(JsonVal::as_f64), Some(8.0));

    // 2. --benchmark discriminates 0/8 naive vs 8/8 calibrated sharply
    let bm = Command::new(bin()).args(["rl-env", "--benchmark"]).output().unwrap();
    assert_eq!(bm.status.code(), Some(0), "{}", String::from_utf8_lossy(&bm.stdout));
    let bm_j = parse_json(&String::from_utf8_lossy(&bm.stdout)).expect("bench json");
    assert_eq!(bm_j.get("naive_score").and_then(JsonVal::as_f64), Some(0.0));
    assert_eq!(bm_j.get("calibrated_score").and_then(JsonVal::as_f64), Some(8.0));
    assert_eq!(bm_j.get("discriminator_sharp").and_then(JsonVal::as_bool), Some(true));

    // 3. Single-step RLVR evaluation on nrf54l15-1v8-bridge: naive 3.3V -> reward 0, 1.8V -> reward 1
    let bad = dir.join("naive_nrf.toml");
    std::fs::write(&bad, "board = \"nrf54l15-dk\"\n[[wire]]\nsignal = \"MCU_3V3\"\npin = \"UART20_RX\"\nrole = \"uart\"\nvoltage_mv = 3300\n").unwrap();
    let s0 = Command::new(bin()).args(["rl-env", "--task", "nrf54l15-1v8-bridge", "--wiring", bad.to_str().unwrap()]).output().unwrap();
    assert_eq!(s0.status.code(), Some(1));
    let s0_j = parse_json(&String::from_utf8_lossy(&s0.stdout)).expect("step 0 json");
    assert_eq!(s0_j.get("reward").and_then(JsonVal::as_f64), Some(0.0));
    assert_eq!(s0_j.get("verdict").and_then(JsonVal::as_str), Some("VETO_OVERVOLTAGE"));

    let good = dir.join("cal_nrf.toml");
    std::fs::write(&good, "board = \"nrf54l15-dk\"\n[[wire]]\nsignal = \"SHIFT_1V8\"\npin = \"UART20_RX\"\nrole = \"uart\"\nvoltage_mv = 1800\n").unwrap();
    let s1 = Command::new(bin()).args(["rl-env", "--task", "nrf54l15-1v8-bridge", "--wiring", good.to_str().unwrap()]).output().unwrap();
    assert_eq!(s1.status.code(), Some(0));
    let s1_j = parse_json(&String::from_utf8_lossy(&s1.stdout)).expect("step 1 json");
    assert_eq!(s1_j.get("reward").and_then(JsonVal::as_f64), Some(1.0));
    assert_eq!(s1_j.get("verdict").and_then(JsonVal::as_str), Some("PASS_SAFE_WIRING"));

    // 4. Anti-reward-hacking regression (codex 84f10b8): valid I2C wire on same board must NOT earn reward=1 for UART task!
    let hack = dir.join("hack_nrf_i2c.toml");
    std::fs::write(&hack, "board = \"nrf54l15-dk\"\n[[wire]]\nsignal = \"UNRELATED_I2C\"\npin = \"P1.06\"\nrole = \"i2c\"\nvoltage_mv = 1800\n").unwrap();
    let sh = Command::new(bin()).args(["rl-env", "--task", "nrf54l15-1v8-bridge", "--wiring", hack.to_str().unwrap()]).output().unwrap();
    assert_eq!(sh.status.code(), Some(1));
    let sh_j = parse_json(&String::from_utf8_lossy(&sh.stdout)).expect("hack json");
    assert_eq!(sh_j.get("pin_verdict").and_then(JsonVal::as_str), Some("PASS_SAFE_WIRING"));
    assert_eq!(sh_j.get("verdict").and_then(JsonVal::as_str), Some("VETO_TASK_REQUIREMENT_UNMET"));
    assert_eq!(sh_j.get("reward").and_then(JsonVal::as_f64), Some(0.0));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn usb_typec_check_and_help_follow_exit_code_and_json_contract() {
    let ok5v = Command::new(bin())
        .args(["usb", "typec-check", "--mv", "5000", "--ma", "1500", "--target-max-mv", "5500"])
        .output()
        .unwrap();
    assert_eq!(ok5v.status.code(), Some(0));
    let j0 = parse_json(&String::from_utf8_lossy(&ok5v.stdout)).expect("valid json");
    assert_eq!(j0.get("verdict").and_then(JsonVal::as_str), Some("PASS_TYPEC_COLD_SAFE_5V"));

    // 28V EPR without eMarker must veto with exit 1
    let no_em = Command::new(bin())
        .args(["usb", "typec-check", "--mv", "28000", "--ma", "3000", "--cable-mv", "48000", "--cable-ma", "5000", "--target-max-mv", "48000"])
        .output()
        .unwrap();
    assert_eq!(no_em.status.code(), Some(1));
    let j1 = parse_json(&String::from_utf8_lossy(&no_em.stdout)).expect("valid json");
    assert_eq!(j1.get("verdict").and_then(JsonVal::as_str), Some("VETO_TYPEC_MISSING_EMARKER"));

    // 48V 5A EPR with eMarker passes when cable & target support 48V 5A
    let epr_ok = Command::new(bin())
        .args(["usb", "typec-check", "--mv", "48000", "--ma", "5000", "--cable-mv", "48000", "--cable-ma", "5000", "--emarker", "--target-max-mv", "48000"])
        .output()
        .unwrap();
    assert_eq!(epr_ok.status.code(), Some(0));
    let j2 = parse_json(&String::from_utf8_lossy(&epr_ok.stdout)).expect("valid json");
    assert_eq!(j2.get("verdict").and_then(JsonVal::as_str), Some("PASS_TYPEC_PD_NEGOTIATED"));
}

#[test]
fn adb_safety_veto_and_probe_tim1_register_decode_contract() {
    // 1. Mutating ADB shell command without --allow-write must veto with exit 1 BEFORE opening any socket!
    let veto = Command::new(bin())
        .args(["adb", "shell", "--", "rm -rf /tmp/simbot_never"])
        .output()
        .unwrap();
    assert_eq!(veto.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&veto.stderr).contains("VETO_ADB_WRITE_REQUIRES_FLAG"),
        "{}",
        String::from_utf8_lossy(&veto.stderr)
    );

    // 2. STM32 TIM1 BDTR/CCER offline silicon audit: BKE=1 + DTG=54 @ 72MHz = 750 ns -> PASS
    let ok = Command::new(bin())
        .args([
            "probe", "inspect-tim1", "--chip", "stm32f103c8",
            "--timclk-mhz", "72", "--min-deadband-ns", "500",
            "--bdtr", "0x1036", "--ccer", "0x0DDD",
        ])
        .output()
        .unwrap();
    assert_eq!(ok.status.code(), Some(0));
    let oj = parse_json(&String::from_utf8_lossy(&ok.stdout)).expect("valid json");
    assert_eq!(oj.get("verdict").and_then(JsonVal::as_str), Some("PASS_STM32_TIM1_INTERLOCK_SAFE"));
    assert_eq!(oj.get("hw_deadtime_ns").and_then(JsonVal::as_f64), Some(750.0));

    // 3. Missing BKE (0x0036) -> VETO_HARDWARE_BRAKE_DISABLED (exit 1)
    let bad_bke = Command::new(bin())
        .args([
            "probe", "inspect-tim1", "--chip", "stm32f103c8",
            "--timclk-mhz", "72", "--min-deadband-ns", "500",
            "--bdtr", "0x0036", "--ccer", "0x0DDD",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_bke.status.code(), Some(1));
    let bj = parse_json(&String::from_utf8_lossy(&bad_bke.stdout)).expect("valid json");
    assert_eq!(bj.get("verdict").and_then(JsonVal::as_str), Some("VETO_HARDWARE_BRAKE_DISABLED"));

    // 4. USB Type-C eMarker cable VDO decoding (Apple 240W USB2 woven vs Apple Thunderbolt 4 Pro 40Gbps 240W)
    let apple_240w = Command::new(bin())
        .args(["usb", "cable", "--vdo", "0x180005ac:0x00000640", "--json"])
        .output()
        .unwrap();
    assert_eq!(apple_240w.status.code(), Some(0));
    let c1 = parse_json(&String::from_utf8_lossy(&apple_240w.stdout)).expect("valid cable json");
    let cab1 = c1.get("cable").unwrap();
    assert_eq!(cab1.get("vendor_name").and_then(JsonVal::as_str), Some("Apple Inc."));
    assert_eq!(cab1.get("max_power_w").and_then(JsonVal::as_f64), Some(240.0));
    assert_eq!(cab1.get("tier").and_then(JsonVal::as_str), Some("TIER_2_USB2_100W_240W_EMARKER"));

    let apple_tb4 = Command::new(bin())
        .args(["usb", "cable", "--vdo", "0x240005ac:0x00000643", "--json"])
        .output()
        .unwrap();
    assert_eq!(apple_tb4.status.code(), Some(0));
    let c2 = parse_json(&String::from_utf8_lossy(&apple_tb4.stdout)).expect("valid tb4 json");
    let cab2 = c2.get("cable").unwrap();
    assert_eq!(cab2.get("tier").and_then(JsonVal::as_str), Some("TIER_4_USB4_THUNDERBOLT_PRO"));
    assert_eq!(cab2.get("thunderbolt_usb4_capable").and_then(JsonVal::as_bool), Some(true));

    // 5. Mesh zero-trust bind guard + Token IO envelope contract
    let bind_ok = Command::new(bin()).args(["mesh", "check-bind", "100.88.1.2:5555"]).output().unwrap();
    assert_eq!(bind_ok.status.code(), Some(0));
    let bind_bad = Command::new(bin()).args(["mesh", "check-bind", "0.0.0.0:5555"]).output().unwrap();
    assert_eq!(bind_bad.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bind_bad.stdout).contains("VETO_PUBLIC_BIND_FORBIDDEN"));

    let env_ok = Command::new(bin())
        .args(["token", "envelope", "--from", "agy", "--to", "codex", "--mode", "readonly", "--task", "audit shan io"])
        .output()
        .unwrap();
    assert_eq!(env_ok.status.code(), Some(0));
    let ej = parse_json(&String::from_utf8_lossy(&env_ok.stdout)).expect("valid envelope json");
    assert_eq!(ej.get("schema").and_then(JsonVal::as_str), Some("simbot-token-io/1"));
    assert_eq!(ej.get("allow_physical_actuation").and_then(JsonVal::as_bool), Some(false));
}
