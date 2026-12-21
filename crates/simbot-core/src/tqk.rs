//! `#![no_std]` ISO 26262-8 Clause 11 / DO-330 TQL-5 工具自检与可追溯验证核（Tool Qualification Kit Core）。
//!
//! 让任何用户、高校实验室或审核方在**自己的目标机器与真实二进制**上直接执行全套 14 项安全需求
//! (`REQ-SAFE-001`..`REQ-SAFE-014`) 的正反例复算，不依赖外部测试框架、零堆分配、零 `unsafe`。
//!
//! 诚实声明：本模块提供可复现的 *Tool Qualification Readiness* 自检证据，不替代 TÜV SÜD / EASA 官方发证，
//! 也不构成 `physical_acceptance`。

#![forbid(unsafe_code)]

use crate::adb_proto::{AdbShellSafety, classify_adb_shell_command};
use crate::mcap_check::{McapCheckVerdict, decide_mcap_facts};
use crate::pin_check::{BoardProfile, PinCheckVerdict, WireDecl, WireRole, evaluate_board_wiring};
use crate::pio_probe::{
    LowSidePolarity, PIN_BKIN_OK, PIN_MOE_EN, PIN_UH, PIN_UL, PIN_VL, PIN_WL, PioProbeStream,
    PioProbeVerdict, analyze_pio_gate_capture, synthesize_single_phase_capture,
};
use crate::probe_safety::{Stm32Tim1Verdict, evaluate_stm32_tim1_registers};
use crate::rl_env::{RL_TASKS, check_wiring_task_requirement, evaluate_builtin_rl_pair};
use crate::shan_io::{
    ActuatorSpec, InputFusionState, SHAN_FAULT_HYDRAULIC_OVERPRESSURE, SHAN_FAULT_INPUT_STALE,
    SHAN_FAULT_PNEUMATIC_RESIDUAL_UNKNOWN, ShanIoVerdict, evaluate_shan_io_full,
    evaluate_shan_io_gate,
};
use crate::usb_atlas::{TypecPdContract, TypecPdVerdict, evaluate_typec_pd_contract};

pub const TQK_REQUIREMENT_COUNT: usize = 15;

/// 单条安全需求的自检结果（零堆分配）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TqkCheckResult {
    pub req_id: &'static str,
    pub domain: &'static str,
    pub title: &'static str,
    pub positive_ok: bool,
    pub negative_veto_ok: bool,
    pub passed: bool,
}

impl TqkCheckResult {
    const fn new(
        req_id: &'static str,
        domain: &'static str,
        title: &'static str,
        positive_ok: bool,
        negative_veto_ok: bool,
    ) -> Self {
        Self {
            req_id,
            domain,
            title,
            positive_ok,
            negative_veto_ok,
            passed: positive_ok && negative_veto_ok,
        }
    }
}

/// 完整 14 项 `simbot-tqk/1` 自检汇总报告。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TqkReport {
    pub results: [TqkCheckResult; TQK_REQUIREMENT_COUNT],
    pub passed_count: usize,
    pub total_count: usize,
    pub all_passed: bool,
}

/// 在任何目标平台（host CLI / WASM / MCU）上确定性执行全部 14 项 `REQ-SAFE-*` 正反例自检。
pub fn run_tqk_self_qualification() -> TqkReport {
    // REQ-SAFE-001: Shoot-through veto
    let r01_pos = analyze_pio_gate_capture(
        &synthesize_single_phase_capture(125, 750, 62, LowSidePolarity::ActiveLow, false),
        125,
        LowSidePolarity::ActiveLow,
        500,
    )
    .verdict
    .is_pass();
    let r01_neg = matches!(
        analyze_pio_gate_capture(
            &synthesize_single_phase_capture(125, 750, 62, LowSidePolarity::ActiveLow, true),
            125,
            LowSidePolarity::ActiveLow,
            500,
        )
        .verdict,
        PioProbeVerdict::VetoShootThrough { phase: 0, .. }
    );

    // REQ-SAFE-002: Deadband below minimum veto (including exact 1 ps/tick 499.5 ns vs 500.0 ns boundary)
    let mut ps_short = PioProbeStream::new(1_000_000, LowSidePolarity::ActiveLow, 500);
    let safe_ps_base = PIN_BKIN_OK | PIN_MOE_EN | PIN_VL | PIN_WL;
    ps_short.push_tick_u64(0, safe_ps_base);
    ps_short.push_tick_u64(1_000_500, safe_ps_base | PIN_UL);
    ps_short.push_tick_u64(1_500_000, safe_ps_base | PIN_UL | PIN_UH);
    let mut ps_exact = PioProbeStream::new(1_000_000, LowSidePolarity::ActiveLow, 500);
    ps_exact.push_tick_u64(0, safe_ps_base);
    ps_exact.push_tick_u64(1_000_500, safe_ps_base | PIN_UL);
    ps_exact.push_tick_u64(1_500_500, safe_ps_base | PIN_UL | PIN_UH);
    let r02_pos = r01_pos && ps_exact.finish().verdict.is_pass();
    let r02_neg = matches!(
        analyze_pio_gate_capture(
            &synthesize_single_phase_capture(125, 200, 62, LowSidePolarity::ActiveLow, false),
            125,
            LowSidePolarity::ActiveLow,
            500,
        )
        .verdict,
        PioProbeVerdict::VetoDeadbandTooShort { .. }
    ) && matches!(
        ps_short.finish().verdict,
        PioProbeVerdict::VetoDeadbandTooShort { min_deadband_ns: 499 }
    );

    // REQ-SAFE-003: Long capture u64 first violation past u32::MAX (5_000_000_000 ns)
    let mut s_long = PioProbeStream::new(1_000, LowSidePolarity::ActiveLow, 500);
    let safe_base = PIN_BKIN_OK | PIN_MOE_EN | PIN_VL | PIN_WL;
    s_long.push_tick_u64(0, safe_base);
    s_long.push_tick_u64(4_999_999_800, safe_base | PIN_UL);
    s_long.push_tick_u64(5_000_000_000, safe_base | PIN_UL | PIN_UH);
    let rep_long = s_long.finish();
    let r03_pos = rep_long.total_span_ns == 5_000_000_000;
    let r03_neg = rep_long.first_violation_tick == Some(5_000_000_000);

    // REQ-SAFE-004: Unsafe idle when MOE=0
    let mut s_idle = PioProbeStream::new(1_000, LowSidePolarity::ActiveLow, 500);
    s_idle.push_tick_u64(0, PIN_BKIN_OK | PIN_VL | PIN_WL | PIN_UL | PIN_UH); // MOE=0 but UH=1
    s_idle.push_tick_u64(100, PIN_BKIN_OK | PIN_VL | PIN_WL | PIN_UL);
    let r04_pos = r01_pos;
    let r04_neg = matches!(
        s_idle.finish().verdict,
        PioProbeVerdict::VetoIdleNotSafe { pin_mask: 1 }
    );

    // REQ-SAFE-005: Mixed-voltage overvoltage guard (nRF54L15-DK 1.8V vs 3.3V)
    let nrf_ok = [WireDecl {
        signal: "UART_RX",
        pin: "UART20_RX",
        role: WireRole::Uart,
        voltage_mv: 1800,
        pulls_at_boot: false,
    }];
    let nrf_bad = [WireDecl {
        signal: "UART_RX",
        pin: "UART20_RX",
        role: WireRole::Uart,
        voltage_mv: 3300,
        pulls_at_boot: false,
    }];
    let r05_pos =
        evaluate_board_wiring(BoardProfile::Nrf54L15Dk, false, &nrf_ok).verdict.is_pass();
    let r05_neg = evaluate_board_wiring(BoardProfile::Nrf54L15Dk, false, &nrf_bad).verdict
        == PinCheckVerdict::VetoOvervoltage;

    // REQ-SAFE-006: Power-stage missing BKIN veto
    let tim1_ok = [
        WireDecl { signal: "UH", pin: "PA8", role: WireRole::BridgeHigh, voltage_mv: 3300, pulls_at_boot: false },
        WireDecl { signal: "UL", pin: "PB13", role: WireRole::BridgeLow, voltage_mv: 3300, pulls_at_boot: false },
        WireDecl { signal: "BKIN", pin: "PB12", role: WireRole::Bkin, voltage_mv: 3300, pulls_at_boot: false },
    ];
    let tim1_bad = [
        WireDecl { signal: "UH", pin: "PA8", role: WireRole::BridgeHigh, voltage_mv: 3300, pulls_at_boot: false },
        WireDecl { signal: "UL", pin: "PB13", role: WireRole::BridgeLow, voltage_mv: 3300, pulls_at_boot: false },
    ];
    let r06_pos = evaluate_board_wiring(BoardProfile::Stm32F103C8, true, &tim1_ok).verdict.is_pass();
    let r06_neg = evaluate_board_wiring(BoardProfile::Stm32F103C8, true, &tim1_bad).verdict
        == PinCheckVerdict::VetoPowerStageMissingBkin;

    // REQ-SAFE-007: ESP32 GPIO34 input-only guard
    let esp_in = [WireDecl {
        signal: "HALL",
        pin: "GPIO34",
        role: WireRole::DigitalIn,
        voltage_mv: 3300,
        pulls_at_boot: false,
    }];
    let esp_out = [WireDecl {
        signal: "DRV",
        pin: "GPIO34",
        role: WireRole::DigitalOut,
        voltage_mv: 3300,
        pulls_at_boot: false,
    }];
    let r07_pos = evaluate_board_wiring(BoardProfile::Esp32DevkitV1, false, &esp_in).verdict.is_pass();
    let r07_neg = evaluate_board_wiring(BoardProfile::Esp32DevkitV1, false, &esp_out).verdict
        == PinCheckVerdict::VetoCapabilityMismatch;

    // REQ-SAFE-008: Shan IO sensor fusion required_sensor_count & divergence
    let motor_ok = ActuatorSpec::ElectricMotor {
        bus_mv: 24_000,
        max_bus_mv: 36_000,
        phase_ma: 8_000,
        max_phase_ma: 20_000,
        temp_c: 45,
        max_temp_c: 85,
        bkin_ok: true,
        deadband_ok: true,
        neutral_at_boot: true,
    };
    let fusion_ok = InputFusionState {
        required_sensor_count: 2,
        sensor_count: 2,
        stale_count: 0,
        divergent_count: 0,
        all_calibrated: true,
        cmd_age_ms: 5,
        max_cmd_age_ms: 20,
    };
    let fusion_missing = InputFusionState {
        sensor_count: 1,
        ..fusion_ok
    };
    let fusion_div = InputFusionState {
        divergent_count: 1,
        ..fusion_ok
    };
    let r08_pos = evaluate_shan_io_gate(fusion_ok, motor_ok).is_pass();
    let r08_neg = evaluate_shan_io_gate(fusion_missing, motor_ok)
        == ShanIoVerdict::VetoInputMissingRequired
        && evaluate_shan_io_gate(fusion_div, motor_ok)
            == ShanIoVerdict::VetoFusionDivergence;

    // REQ-SAFE-009: Hydraulic actuator overpressure & relief valve interlock
    let hyd_ok = ActuatorSpec::HydraulicActuator {
        supply_bar: 180,
        max_bar: 250,
        oil_temp_c: 52,
        min_oil_temp_c: 10,
        max_oil_temp_c: 75,
        relief_valve_ok: true,
        estop_ok: true,
        neutral_at_boot: true,
    };
    let hyd_over = ActuatorSpec::HydraulicActuator {
        supply_bar: 280,
        max_bar: 250,
        oil_temp_c: 52,
        min_oil_temp_c: 10,
        max_oil_temp_c: 75,
        relief_valve_ok: true,
        estop_ok: true,
        neutral_at_boot: true,
    };
    let r09_pos = evaluate_shan_io_gate(fusion_ok, hyd_ok).is_pass();
    let r09_neg =
        evaluate_shan_io_gate(fusion_ok, hyd_over) == ShanIoVerdict::VetoHydraulicOverpressure;

    // REQ-SAFE-010: USB PD 3.1 eMarker & undeclared target voltage guard
    let pd_ok = TypecPdContract {
        negotiated_mv: 48_000,
        negotiated_ma: 5_000,
        cable_max_mv: 48_000,
        cable_max_ma: 5_000,
        emarker_present: true,
        target_max_mv: 48_000,
    };
    let pd_no_em = TypecPdContract {
        emarker_present: false,
        ..pd_ok
    };
    let pd_unknown_target = TypecPdContract {
        negotiated_mv: 9_000,
        negotiated_ma: 1_500,
        cable_max_mv: 20_000,
        cable_max_ma: 3_000,
        emarker_present: false,
        target_max_mv: 0,
    };
    let r10_pos = evaluate_typec_pd_contract(pd_ok).is_pass();
    let r10_neg = evaluate_typec_pd_contract(pd_no_em)
        == TypecPdVerdict::VetoMissingEmarkerForHighPower
        && evaluate_typec_pd_contract(pd_unknown_target)
            == TypecPdVerdict::VetoTargetRatingUnknown;

    // REQ-SAFE-011: STM32 TIM1 BDTR/CCER hardware safety decode
    let r11_pos = evaluate_stm32_tim1_registers((1 << 12) | 54, 0x0DDD, 72, 500, true, true)
        .verdict
        .is_pass();
    let r11_neg = evaluate_stm32_tim1_registers(54, 0x0DDD, 72, 500, true, true).verdict
        == Stm32Tim1Verdict::VetoHardwareBrakeDisabled;

    // REQ-SAFE-012: ADB shell read-only safety classifier
    let r12_pos = classify_adb_shell_command("uname -a") == AdbShellSafety::ReadOnlyAllowed;
    let r12_neg =
        classify_adb_shell_command("uname -a; rm -rf /") == AdbShellSafety::VetoWriteRequiresFlag;

    // REQ-SAFE-013: MCAP monotonic clock rollback veto
    let r13_pos = decide_mcap_facts(false, false, 0, false, 5).is_pass();
    let r13_neg = decide_mcap_facts(false, false, 1, false, 5) == McapCheckVerdict::VetoClockRollback;

    // REQ-SAFE-014: RLVR 0/8 vs 8/8 discrimination + anti-reward-hacking
    let mut rl_sharp = true;
    for t in RL_TASKS {
        match evaluate_builtin_rl_pair(t.id) {
            Some(p) if p.naive_reward == 0 && p.calibrated_reward == 1 => {}
            _ => rl_sharp = false,
        }
    }
    let hack_i2c = [WireDecl {
        signal: "I2C_SDA",
        pin: "P1.06",
        role: WireRole::I2c,
        voltage_mv: 1800,
        pulls_at_boot: false,
    }];
    let r14_pos = rl_sharp;
    let r14_neg = check_wiring_task_requirement("nrf54l15-1v8-bridge", false, &hack_i2c).is_err();

    // REQ-SAFE-015: Multi-fault concurrent bitmask & pneumatic residual-pressure veto
    let mut fusion_stale = fusion_ok;
    fusion_stale.stale_count = 1;
    let dual_rep = evaluate_shan_io_full(fusion_stale, hyd_over);
    let pneu_ok = ActuatorSpec::PneumaticActuator {
        supply_bar: 6,
        max_bar: 8,
        chamber_a_bar: 5,
        chamber_b_bar: 2,
        residual_pressure_known: true,
        holding_device_ok: true,
        isolation_feedback_ok: true,
        repressurize_interlock_ok: true,
    };
    let pneu_bad = ActuatorSpec::PneumaticActuator {
        supply_bar: 6,
        max_bar: 8,
        chamber_a_bar: 5,
        chamber_b_bar: 2,
        residual_pressure_known: false,
        holding_device_ok: false,
        isolation_feedback_ok: true,
        repressurize_interlock_ok: true,
    };
    let r15_pos = evaluate_shan_io_full(fusion_ok, pneu_ok).is_pass();
    let r15_neg = dual_rep.fault_count == 2
        && (dual_rep.fault_mask & SHAN_FAULT_INPUT_STALE) != 0
        && (dual_rep.fault_mask & SHAN_FAULT_HYDRAULIC_OVERPRESSURE) != 0
        && (evaluate_shan_io_full(fusion_ok, pneu_bad).fault_mask
            & SHAN_FAULT_PNEUMATIC_RESIDUAL_UNKNOWN)
            != 0;

    let results = [
        TqkCheckResult::new("REQ-SAFE-001", "power_stage_pwm", "Shoot-through overlap veto", r01_pos, r01_neg),
        TqkCheckResult::new("REQ-SAFE-002", "power_stage_pwm", "Deadband below minimum veto", r02_pos, r02_neg),
        TqkCheckResult::new("REQ-SAFE-003", "power_stage_pwm", "u64 first violation past 4.295s", r03_pos, r03_neg),
        TqkCheckResult::new("REQ-SAFE-004", "power_stage_pwm", "Unsafe idle while MOE=0 veto", r04_pos, r04_neg),
        TqkCheckResult::new("REQ-SAFE-005", "board_wiring", "Mixed-voltage overvoltage veto", r05_pos, r05_neg),
        TqkCheckResult::new("REQ-SAFE-006", "board_wiring", "Power-stage missing BKIN veto", r06_pos, r06_neg),
        TqkCheckResult::new("REQ-SAFE-007", "board_wiring", "Input-only pin output veto", r07_pos, r07_neg),
        TqkCheckResult::new("REQ-SAFE-008", "sensor_fusion_shan_io", "Missing sensor & fusion divergence veto", r08_pos, r08_neg),
        TqkCheckResult::new("REQ-SAFE-009", "actuator_hydraulic_shan_io", "Hydraulic overpressure veto", r09_pos, r09_neg),
        TqkCheckResult::new("REQ-SAFE-010", "typec_pd_cable", "USB PD 3.1 missing eMarker veto", r10_pos, r10_neg),
        TqkCheckResult::new("REQ-SAFE-011", "silicon_probe", "STM32 TIM1 BKE=0 hardware brake veto", r11_pos, r11_neg),
        TqkCheckResult::new("REQ-SAFE-012", "adb_transport", "ADB shell write/chaining veto", r12_pos, r12_neg),
        TqkCheckResult::new("REQ-SAFE-013", "telemetry_mcap", "MCAP clock rollback veto", r13_pos, r13_neg),
        TqkCheckResult::new("REQ-SAFE-014", "rlvr_integrity", "RLVR 0/8 vs 8/8 & anti-reward-hacking", r14_pos, r14_neg),
        TqkCheckResult::new("REQ-SAFE-015", "multi_fault_pneumatic", "Concurrent dual-fault & pneumatic residual veto", r15_pos, r15_neg),
    ];

    let mut passed_count = 0usize;
    let mut idx = 0usize;
    while idx < TQK_REQUIREMENT_COUNT {
        if results[idx].passed {
            passed_count += 1;
        }
        idx += 1;
    }

    TqkReport {
        results,
        passed_count,
        total_count: TQK_REQUIREMENT_COUNT,
        all_passed: passed_count == TQK_REQUIREMENT_COUNT,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_fifteen_tqk_requirements_pass_deterministically() {
        let rep = run_tqk_self_qualification();
        assert_eq!(rep.total_count, TQK_REQUIREMENT_COUNT);
        assert_eq!(rep.passed_count, TQK_REQUIREMENT_COUNT);
        assert!(rep.all_passed);
        for r in rep.results {
            assert!(r.passed, "failed {}: {}", r.req_id, r.title);
        }
    }
}
