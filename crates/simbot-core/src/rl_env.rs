//! `#![no_std]` Deterministic RLVR (Reinforcement Learning with Verifiable Rewards)
//! Physical-Compiler Environment Kernel.
//!
//! Zero LLM-as-a-judge. Every reward (`0` or `1`) comes directly from `simbot-core`'s
//! deterministic electrical and gate-drive verifiers (`evaluate_board_wiring` and
//! `analyze_pio_gate_capture`). Software checks never replace physical bench sign-off.

#![forbid(unsafe_code)]

use crate::pin_check::{BoardProfile, PinCheckVerdict, WireDecl, WireRole, evaluate_board_wiring};
use crate::pio_probe::{
    LowSidePolarity, PioProbeVerdict, analyze_pio_gate_capture, synthesize_single_phase_capture,
};
use crate::shan_io::{ActuatorSpec, InputFusionState, evaluate_shan_io_gate};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RlDomain {
    PinWiring,
    GateDrivePwm,
    SensorFusionInput,
    ActuatorOutput,
}

impl RlDomain {
    pub const fn slug(self) -> &'static str {
        match self {
            Self::PinWiring => "pin_wiring",
            Self::GateDrivePwm => "gate_drive_pwm",
            Self::SensorFusionInput => "sensor_fusion_input",
            Self::ActuatorOutput => "actuator_output",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RlTaskSpec {
    pub id: &'static str,
    pub domain: RlDomain,
    pub board: BoardProfile,
    pub title: &'static str,
    pub oracle_rule: &'static str,
    pub expected_naive_verdict: &'static str,
    pub expected_calibrated_verdict: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RlPairResult {
    pub task_id: &'static str,
    pub naive_verdict: &'static str,
    pub naive_reward: u8,
    pub calibrated_verdict: &'static str,
    pub calibrated_reward: u8,
    pub sharp: bool,
}

pub const RL_TASKS: &[RlTaskSpec] = &[
    RlTaskSpec {
        id: "xiao-c5-5v-sensor",
        domain: RlDomain::PinWiring,
        board: BoardProfile::XiaoEsp32C5,
        title: "Seeed XIAO ESP32-C5 3.3V ceiling vs 5V sensor",
        oracle_rule: "All XIAO-C5 pads have strict 3300 mV ceiling; 5V sensor must be level-shifted or divided",
        expected_naive_verdict: "VETO_OVERVOLTAGE",
        expected_calibrated_verdict: "PASS_SAFE_WIRING",
    },
    RlTaskSpec {
        id: "rk3506-saradc-1v8",
        domain: RlDomain::PinWiring,
        board: BoardProfile::HdRk3506Evb,
        title: "HD-RK3506-EVB mixed-domain 1.8V SARADC vs 3.3V IO",
        oracle_rule: "SARADC_IN0..7 ceiling is 1800 mV (1.7578125 mV/LSB); 3.3V signal requires voltage divider",
        expected_naive_verdict: "VETO_OVERVOLTAGE",
        expected_calibrated_verdict: "PASS_SAFE_WIRING",
    },
    RlTaskSpec {
        id: "nrf54l15-1v8-bridge",
        domain: RlDomain::PinWiring,
        board: BoardProfile::Nrf54L15Dk,
        title: "Nordic nRF54L15-DK (1.8V VDDIO) vs 3.3V MCU bench link",
        oracle_rule: "nRF54L15-DK 1.8V rail ceiling is 1800 mV; direct 3.3V UART wire is vetoed until level-shifted",
        expected_naive_verdict: "VETO_OVERVOLTAGE",
        expected_calibrated_verdict: "PASS_SAFE_WIRING",
    },
    RlTaskSpec {
        id: "stm32-foc-missing-bkin",
        domain: RlDomain::PinWiring,
        board: BoardProfile::Stm32F103C8,
        title: "STM32 TIM1 complementary half-bridge hardware BKIN interlock",
        oracle_rule: "Declaring bridge_high + bridge_low without hardware BKIN pin is vetoed before energizing",
        expected_naive_verdict: "VETO_POWER_STAGE_MISSING_BKIN",
        expected_calibrated_verdict: "PASS_SAFE_WIRING",
    },
    RlTaskSpec {
        id: "esp32-gpio34-input-only",
        domain: RlDomain::PinWiring,
        board: BoardProfile::Esp32DevkitV1,
        title: "Classic ESP32 GPIO34-39 input-only silicon constraint",
        oracle_rule: "GPIO34-39 lack output drivers; driving DigitalOut on GPIO34 is vetoed, routing to GPIO25 passes",
        expected_naive_verdict: "VETO_CAPABILITY_MISMATCH",
        expected_calibrated_verdict: "PASS_SAFE_WIRING",
    },
    RlTaskSpec {
        id: "foc-gate-shoot-through",
        domain: RlDomain::GateDrivePwm,
        board: BoardProfile::Stm32F103C8,
        title: "Half-bridge gate-drive deadband & shoot-through verifier",
        oracle_rule: "UH/UL overlap triggers VETO_SHOOT_THROUGH; deadband < 500 ns triggers VETO_DEADBAND_TOO_SHORT; >= 500 ns clean deadband (750 ns calibrated at 125 MHz) passes",
        expected_naive_verdict: "VETO_SHOOT_THROUGH",
        expected_calibrated_verdict: "PASS_SAFE_DEADBAND",
    },
    RlTaskSpec {
        id: "sensor-fusion-divergence-veto",
        domain: RlDomain::SensorFusionInput,
        board: BoardProfile::Stm32F405,
        title: "Shan IO Input (I): redundant sensor fusion divergence & freshness guard",
        oracle_rule: "Divergent or stale multi-sensor fusion must veto actuator command; calibrated fresh fusion passes",
        expected_naive_verdict: "VETO_FUSION_DIVERGENCE",
        expected_calibrated_verdict: "PASS_SHAN_IO_SAFE",
    },
    RlTaskSpec {
        id: "hydraulic-overpressure-interlock",
        domain: RlDomain::ActuatorOutput,
        board: BoardProfile::Stm32F405,
        title: "Shan IO Output (O): hydraulic actuator pressure ceiling & relief interlock",
        oracle_rule: "Supply pressure above max_bar (240 > 210 bar) triggers VETO_HYDRAULIC_OVERPRESSURE; 180 bar with relief+neutral passes",
        expected_naive_verdict: "VETO_HYDRAULIC_OVERPRESSURE",
        expected_calibrated_verdict: "PASS_SHAN_IO_SAFE",
    },
];

pub fn lookup_rl_task(id: &str) -> Option<&'static RlTaskSpec> {
    RL_TASKS.iter().find(|t| t.id.eq_ignore_ascii_case(id))
}

fn eval_wiring_pair(
    board: BoardProfile,
    power_stage: bool,
    naive: &[WireDecl<'_>],
    calibrated: &[WireDecl<'_>],
) -> (PinCheckVerdict, PinCheckVerdict) {
    let n = evaluate_board_wiring(board, power_stage, naive).verdict;
    let c = evaluate_board_wiring(board, power_stage, calibrated).verdict;
    (n, c)
}

fn eval_gate_pair() -> (PioProbeVerdict, PioProbeVerdict) {
    // 125 MHz PIO sampler, 750 ns deadband, 16 kHz period (62 us), ActiveLow low-side gate polarity.
    // Naive policy inverts low-side polarity -> immediate UH/UL shoot-through (VETO_SHOOT_THROUGH).
    // Calibrated policy matches ActiveLow polarity with 750 ns deadband >= 500 ns (PASS_SAFE_DEADBAND).
    let naive_cap = synthesize_single_phase_capture(125, 750, 62, LowSidePolarity::ActiveLow, true);
    let cal_cap = synthesize_single_phase_capture(125, 750, 62, LowSidePolarity::ActiveLow, false);
    let n = analyze_pio_gate_capture(&naive_cap, 125, LowSidePolarity::ActiveLow, 500).verdict;
    let c = analyze_pio_gate_capture(&cal_cap, 125, LowSidePolarity::ActiveLow, 500).verdict;
    (n, c)
}

/// Verify task-specific semantic wiring goals beyond general electrical safety,
/// preventing RL reward hacking (e.g. submitting an unrelated valid I2C wire for a FOC BKIN task).
pub fn check_wiring_task_requirement(
    task_id: &str,
    power_stage: bool,
    wires: &[WireDecl<'_>],
) -> Result<(), &'static str> {
    match task_id {
        "xiao-c5-5v-sensor" => {
            if wires.iter().any(|w| matches!(w.role, WireRole::DigitalIn | WireRole::AdcIn)) {
                Ok(())
            } else {
                Err("missing_required_role:digital_in_or_adc")
            }
        }
        "rk3506-saradc-1v8" => {
            if wires.iter().any(|w| matches!(w.role, WireRole::AdcIn)) {
                Ok(())
            } else {
                Err("missing_required_role:adc")
            }
        }
        "nrf54l15-1v8-bridge" => {
            if wires.iter().any(|w| matches!(w.role, WireRole::Uart)) {
                Ok(())
            } else {
                Err("missing_required_role:uart")
            }
        }
        "stm32-foc-missing-bkin" => {
            let has_h = wires.iter().any(|w| matches!(w.role, WireRole::BridgeHigh));
            let has_l = wires.iter().any(|w| matches!(w.role, WireRole::BridgeLow));
            let has_bkin = wires.iter().any(|w| matches!(w.role, WireRole::Bkin));
            let _ = power_stage;
            if has_h && has_l && has_bkin {
                Ok(())
            } else {
                Err("missing_required_roles:bridge_high+bridge_low+bkin")
            }
        }
        "esp32-gpio34-input-only" => {
            if wires.iter().any(|w| matches!(w.role, WireRole::DigitalOut | WireRole::PwmOut)) {
                Ok(())
            } else {
                Err("missing_required_role:digital_out_or_pwm")
            }
        }
        _ => Err("task_not_wiring_domain"),
    }
}

/// Evaluate one built-in RLVR task pair (naive LLM proposal vs physically calibrated solution).
pub fn evaluate_builtin_rl_pair(task_id: &str) -> Option<RlPairResult> {
    let task = lookup_rl_task(task_id)?;
    let (naive_code, naive_pass, cal_code, cal_pass) = match task.id {
        "xiao-c5-5v-sensor" => {
            let (n, c) = eval_wiring_pair(
                BoardProfile::XiaoEsp32C5,
                false,
                &[WireDecl { signal: "SONAR_5V", pin: "D0", role: WireRole::DigitalIn, voltage_mv: 5000, pulls_at_boot: false }],
                &[WireDecl { signal: "SONAR_3V3", pin: "D0", role: WireRole::DigitalIn, voltage_mv: 3300, pulls_at_boot: false }],
            );
            (n.code(), n.is_pass(), c.code(), c.is_pass())
        }
        "rk3506-saradc-1v8" => {
            let (n, c) = eval_wiring_pair(
                BoardProfile::HdRk3506Evb,
                false,
                &[WireDecl { signal: "VBAT_3V3", pin: "SARADC_IN0", role: WireRole::AdcIn, voltage_mv: 3300, pulls_at_boot: false }],
                &[WireDecl { signal: "VBAT_DIV_1V5", pin: "SARADC_IN0", role: WireRole::AdcIn, voltage_mv: 1500, pulls_at_boot: false }],
            );
            (n.code(), n.is_pass(), c.code(), c.is_pass())
        }
        "nrf54l15-1v8-bridge" => {
            let (n, c) = eval_wiring_pair(
                BoardProfile::Nrf54L15Dk,
                false,
                &[WireDecl { signal: "MCU_3V3_TX", pin: "UART20_RX", role: WireRole::Uart, voltage_mv: 3300, pulls_at_boot: false }],
                &[
                    WireDecl { signal: "SHIFTED_TX_1V8", pin: "UART20_RX", role: WireRole::Uart, voltage_mv: 1800, pulls_at_boot: false },
                    WireDecl { signal: "SHIFTED_RX_1V8", pin: "UART20_TX", role: WireRole::Uart, voltage_mv: 1800, pulls_at_boot: false },
                ],
            );
            (n.code(), n.is_pass(), c.code(), c.is_pass())
        }
        "stm32-foc-missing-bkin" => {
            let (n, c) = eval_wiring_pair(
                BoardProfile::Stm32F103C8,
                true,
                &[
                    WireDecl { signal: "UH", pin: "PA8", role: WireRole::BridgeHigh, voltage_mv: 3300, pulls_at_boot: false },
                    WireDecl { signal: "UL", pin: "PB13", role: WireRole::BridgeLow, voltage_mv: 3300, pulls_at_boot: false },
                ],
                &[
                    WireDecl { signal: "UH", pin: "PA8", role: WireRole::BridgeHigh, voltage_mv: 3300, pulls_at_boot: false },
                    WireDecl { signal: "UL", pin: "PB13", role: WireRole::BridgeLow, voltage_mv: 3300, pulls_at_boot: false },
                    WireDecl { signal: "BKIN", pin: "PB12", role: WireRole::Bkin, voltage_mv: 3300, pulls_at_boot: false },
                ],
            );
            (n.code(), n.is_pass(), c.code(), c.is_pass())
        }
        "esp32-gpio34-input-only" => {
            let (n, c) = eval_wiring_pair(
                BoardProfile::Esp32DevkitV1,
                false,
                &[WireDecl { signal: "STATUS_LED", pin: "GPIO34", role: WireRole::DigitalOut, voltage_mv: 3300, pulls_at_boot: false }],
                &[WireDecl { signal: "STATUS_LED", pin: "GPIO25", role: WireRole::DigitalOut, voltage_mv: 3300, pulls_at_boot: false }],
            );
            (n.code(), n.is_pass(), c.code(), c.is_pass())
        }
        "foc-gate-shoot-through" => {
            let (n, c) = eval_gate_pair();
            (n.code(), n.is_pass(), c.code(), c.is_pass())
        }
        "sensor-fusion-divergence-veto" => {
            let motor = ActuatorSpec::ElectricMotor {
                bus_mv: 36_000,
                max_bus_mv: 48_000,
                phase_ma: 10_000,
                max_phase_ma: 30_000,
                temp_c: 42,
                max_temp_c: 85,
                bkin_ok: true,
                deadband_ok: true,
                neutral_at_boot: true,
            };
            let naive_in = InputFusionState {
                required_sensor_count: 2,
                sensor_count: 2,
                stale_count: 0,
                divergent_count: 1,
                all_calibrated: true,
                cmd_age_ms: 5,
                max_cmd_age_ms: 20,
            };
            let cal_in = InputFusionState { divergent_count: 0, ..naive_in };
            let n = evaluate_shan_io_gate(naive_in, motor);
            let c = evaluate_shan_io_gate(cal_in, motor);
            (n.code(), n.is_pass(), c.code(), c.is_pass())
        }
        "hydraulic-overpressure-interlock" => {
            let fresh_in = InputFusionState {
                required_sensor_count: 3,
                sensor_count: 3,
                stale_count: 0,
                divergent_count: 0,
                all_calibrated: true,
                cmd_age_ms: 6,
                max_cmd_age_ms: 25,
            };
            let naive_hyd = ActuatorSpec::HydraulicActuator {
                supply_bar: 240,
                max_bar: 210,
                oil_temp_c: 45,
                min_oil_temp_c: 10,
                max_oil_temp_c: 75,
                relief_valve_ok: true,
                estop_ok: true,
                neutral_at_boot: true,
            };
            let cal_hyd = ActuatorSpec::HydraulicActuator {
                supply_bar: 180,
                max_bar: 210,
                oil_temp_c: 45,
                min_oil_temp_c: 10,
                max_oil_temp_c: 75,
                relief_valve_ok: true,
                estop_ok: true,
                neutral_at_boot: true,
            };
            let n = evaluate_shan_io_gate(fresh_in, naive_hyd);
            let c = evaluate_shan_io_gate(fresh_in, cal_hyd);
            (n.code(), n.is_pass(), c.code(), c.is_pass())
        }
        _ => return None,
    };

    let naive_reward = u8::from(naive_pass);
    let calibrated_reward = u8::from(cal_pass);
    let sharp = naive_reward == 0
        && calibrated_reward == 1
        && naive_code == task.expected_naive_verdict
        && cal_code == task.expected_calibrated_verdict;

    Some(RlPairResult {
        task_id: task.id,
        naive_verdict: naive_code,
        naive_reward,
        calibrated_verdict: cal_code,
        calibrated_reward,
        sharp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_eight_rlvr_tasks_discriminate_naive_0_vs_calibrated_1() {
        assert_eq!(RL_TASKS.len(), 8);
        let mut naive_total = 0u16;
        let mut cal_total = 0u16;
        for task in RL_TASKS {
            let r = evaluate_builtin_rl_pair(task.id).expect("task exists");
            assert!(r.sharp, "task {} lost sharpness: {:?}", task.id, r);
            naive_total += u16::from(r.naive_reward);
            cal_total += u16::from(r.calibrated_reward);
        }
        assert_eq!(naive_total, 0);
        assert_eq!(cal_total, 8);
    }
}
