//! `#![no_std]` Shan IO (善 IO) Unified `I -> Compiler/Safety Gate -> O` Kernel.
//!
//! - `I` (Input — 4-Layer Generalized Sensors & Multi-Sensor Fusion):
//!   - L0 Physical, Chemical, Mechanical Laws & Lean Formal Invariants
//!   - L1 Physical Silicon & Environmental Sensors (IMU, encoders, shunts, pressure, LiDAR, scope traces)
//!   - L2 Executable Code, Netlists, CAD/BOM & Build Artifacts (firmware pin maps, KiCad netlists, `wiring.toml`)
//!   - L3 Datasheets, Regulatory Clauses, Environment & Human Preferences (`hardware.md`, GB/EU machinery rules)
//!
//! Cross-modal disagreement between docs, code, and silicon is treated as sensor-fusion divergence.
//! - `O` (Output): Irreversible physical actuators — electric motors (FOC/BLDC/stepper)
//!   and fluid-power actuators (hydraulics / pneumatics).
//!
//! Single-veto rule: missing required channels, stale readings, or cross-modal divergence
//! NEVER average out and always veto physical actuation. Software checks never replace
//! physical bench sign-off (`physical_acceptance: not_evaluated`).

#![forbid(unsafe_code)]

/// Input (`I`) generalized sensor & multi-sensor fusion health summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputFusionState {
    /// Minimum number of independent sensor channels required by the task/spec.
    pub required_sensor_count: u8,
    /// Number of active physical/abstract sensors actually observed.
    pub sensor_count: u8,
    /// Number of sensors whose latest sample exceeded freshness budget.
    pub stale_count: u8,
    /// Number of redundant sensor pairs (or doc/code/silicon modalities) diverging beyond tolerance.
    pub divergent_count: u8,
    /// True only when all contributing sensors carry valid calibration/spec provenance.
    pub all_calibrated: bool,
    /// Age of the controlling command in milliseconds (must stay within deadline).
    pub cmd_age_ms: u32,
    /// Maximum permissible command age in milliseconds.
    pub max_cmd_age_ms: u32,
}

/// Output (`O`) actuator domain specification and live interlock state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActuatorSpec {
    /// Electric motor power stage (BLDC / PMSM FOC / servo).
    ElectricMotor {
        bus_mv: u32,
        max_bus_mv: u32,
        phase_ma: u32,
        max_phase_ma: u32,
        temp_c: i16,
        max_temp_c: i16,
        bkin_ok: bool,
        deadband_ok: bool,
        neutral_at_boot: bool,
    },
    /// Hydraulic / fluid-power actuator (proportional valve / pump / cylinder).
    HydraulicActuator {
        supply_bar: u16,
        max_bar: u16,
        oil_temp_c: i16,
        min_oil_temp_c: i16,
        max_oil_temp_c: i16,
        relief_valve_ok: bool,
        estop_ok: bool,
        neutral_at_boot: bool,
    },
    /// Pneumatic actuator (cylinder / valve island with stored energy & holding interlock).
    /// Explicitly rejects blind "depressurize = safe" assumptions when load holding or residual
    /// chamber pressure is unknown.
    PneumaticActuator {
        supply_bar: u16,
        max_bar: u16,
        chamber_a_bar: u16,
        chamber_b_bar: u16,
        residual_pressure_known: bool,
        holding_device_ok: bool,
        isolation_feedback_ok: bool,
        repressurize_interlock_ok: bool,
    },
}

/// Concurrent fault bitmask flags (`#![no_std]`) so dual/multi-fault snapshots never hide
/// secondary hazards behind the highest-priority primary verdict.
pub const SHAN_FAULT_NO_SENSORS: u32 = 1 << 0;
pub const SHAN_FAULT_MISSING_REQUIRED: u32 = 1 << 1;
pub const SHAN_FAULT_UNCALIBRATED: u32 = 1 << 2;
pub const SHAN_FAULT_INPUT_STALE: u32 = 1 << 3;
pub const SHAN_FAULT_FUSION_DIVERGENCE: u32 = 1 << 4;
pub const SHAN_FAULT_COMMAND_STALE: u32 = 1 << 5;
pub const SHAN_FAULT_ACTUATOR_NOT_NEUTRAL: u32 = 1 << 6;
pub const SHAN_FAULT_MOTOR_MISSING_BKIN: u32 = 1 << 7;
pub const SHAN_FAULT_MOTOR_DEADBAND_UNSAFE: u32 = 1 << 8;
pub const SHAN_FAULT_HYDRAULIC_NO_RELIEF_OR_ESTOP: u32 = 1 << 9;
pub const SHAN_FAULT_HYDRAULIC_OVERPRESSURE: u32 = 1 << 10;
pub const SHAN_FAULT_ACTUATOR_OVERLOAD: u32 = 1 << 11;
pub const SHAN_FAULT_THERMAL_LIMIT: u32 = 1 << 12;
pub const SHAN_FAULT_PNEUMATIC_RESIDUAL_UNKNOWN: u32 = 1 << 13;
pub const SHAN_FAULT_PNEUMATIC_INTERLOCK_UNSAFE: u32 = 1 << 14;
pub const SHAN_FAULT_PNEUMATIC_OVERPRESSURE: u32 = 1 << 15;

/// Ordered lookup table mapping each fault bit to its canonical verdict code.
pub const SHAN_FAULT_TABLE: &[(u32, &str)] = &[
    (SHAN_FAULT_NO_SENSORS, "HOLD_NO_SENSORS"),
    (SHAN_FAULT_MISSING_REQUIRED, "VETO_INPUT_MISSING_REQUIRED"),
    (SHAN_FAULT_UNCALIBRATED, "VETO_INPUT_UNCALIBRATED"),
    (SHAN_FAULT_INPUT_STALE, "VETO_INPUT_STALE"),
    (SHAN_FAULT_FUSION_DIVERGENCE, "VETO_FUSION_DIVERGENCE"),
    (SHAN_FAULT_COMMAND_STALE, "VETO_COMMAND_STALE"),
    (SHAN_FAULT_ACTUATOR_NOT_NEUTRAL, "VETO_ACTUATOR_NOT_NEUTRAL"),
    (SHAN_FAULT_MOTOR_MISSING_BKIN, "VETO_MOTOR_MISSING_BKIN"),
    (SHAN_FAULT_MOTOR_DEADBAND_UNSAFE, "VETO_MOTOR_DEADBAND_UNSAFE"),
    (SHAN_FAULT_HYDRAULIC_NO_RELIEF_OR_ESTOP, "VETO_HYDRAULIC_NO_RELIEF_OR_ESTOP"),
    (SHAN_FAULT_HYDRAULIC_OVERPRESSURE, "VETO_HYDRAULIC_OVERPRESSURE"),
    (SHAN_FAULT_ACTUATOR_OVERLOAD, "VETO_ACTUATOR_OVERLOAD"),
    (SHAN_FAULT_THERMAL_LIMIT, "VETO_THERMAL_LIMIT"),
    (SHAN_FAULT_PNEUMATIC_RESIDUAL_UNKNOWN, "VETO_PNEUMATIC_RESIDUAL_UNKNOWN"),
    (SHAN_FAULT_PNEUMATIC_INTERLOCK_UNSAFE, "VETO_PNEUMATIC_INTERLOCK_UNSAFE"),
    (SHAN_FAULT_PNEUMATIC_OVERPRESSURE, "VETO_PNEUMATIC_OVERPRESSURE"),
];

/// Full concurrent evaluation report preserving primary verdict + ALL active fault bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShanIoFullReport {
    pub primary_verdict: ShanIoVerdict,
    pub fault_mask: u32,
    pub fault_count: u8,
    /// True whenever any fault bit is active (reminds downstream controllers that a subsequent
    /// clean snapshot alone never authorizes silent automatic re-energization).
    pub requires_manual_reset: bool,
}

impl ShanIoFullReport {
    pub const fn is_pass(self) -> bool {
        self.fault_mask == 0 && self.primary_verdict.is_pass()
    }
}

/// Pure single-veto verdict for the unified `I -> Gate -> O` Shan IO loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShanIoVerdict {
    PassShanIoSafe,
    HoldNoSensors,
    VetoInputMissingRequired,
    VetoInputUncalibrated,
    VetoInputStale,
    VetoFusionDivergence,
    VetoCommandStale,
    VetoActuatorNotNeutral,
    VetoMotorMissingBkin,
    VetoMotorDeadbandUnsafe,
    VetoHydraulicNoReliefOrEstop,
    VetoHydraulicOverpressure,
    VetoActuatorOverload,
    VetoThermalLimit,
    VetoPneumaticResidualUnknown,
    VetoPneumaticInterlockUnsafe,
    VetoPneumaticOverpressure,
}

impl ShanIoVerdict {
    pub const fn code(self) -> &'static str {
        match self {
            Self::PassShanIoSafe => "PASS_SHAN_IO_SAFE",
            Self::HoldNoSensors => "HOLD_NO_SENSORS",
            Self::VetoInputMissingRequired => "VETO_INPUT_MISSING_REQUIRED",
            Self::VetoInputUncalibrated => "VETO_INPUT_UNCALIBRATED",
            Self::VetoInputStale => "VETO_INPUT_STALE",
            Self::VetoFusionDivergence => "VETO_FUSION_DIVERGENCE",
            Self::VetoCommandStale => "VETO_COMMAND_STALE",
            Self::VetoActuatorNotNeutral => "VETO_ACTUATOR_NOT_NEUTRAL",
            Self::VetoMotorMissingBkin => "VETO_MOTOR_MISSING_BKIN",
            Self::VetoMotorDeadbandUnsafe => "VETO_MOTOR_DEADBAND_UNSAFE",
            Self::VetoHydraulicNoReliefOrEstop => "VETO_HYDRAULIC_NO_RELIEF_OR_ESTOP",
            Self::VetoHydraulicOverpressure => "VETO_HYDRAULIC_OVERPRESSURE",
            Self::VetoActuatorOverload => "VETO_ACTUATOR_OVERLOAD",
            Self::VetoThermalLimit => "VETO_THERMAL_LIMIT",
            Self::VetoPneumaticResidualUnknown => "VETO_PNEUMATIC_RESIDUAL_UNKNOWN",
            Self::VetoPneumaticInterlockUnsafe => "VETO_PNEUMATIC_INTERLOCK_UNSAFE",
            Self::VetoPneumaticOverpressure => "VETO_PNEUMATIC_OVERPRESSURE",
        }
    }

    pub const fn is_pass(self) -> bool {
        matches!(self, Self::PassShanIoSafe)
    }
}

/// Evaluate ALL Input (`I`) and Output (`O`) invariants concurrently without masking secondary
/// faults. `primary_verdict` matches [`evaluate_shan_io_gate`] bit-for-bit.
pub const fn evaluate_shan_io_full(
    input: InputFusionState,
    actuator: ActuatorSpec,
) -> ShanIoFullReport {
    let mut mask: u32 = 0;

    // 1. Input (I) checks (all evaluated concurrently)
    if input.sensor_count == 0 {
        mask |= SHAN_FAULT_NO_SENSORS;
    }
    if input.sensor_count < input.required_sensor_count {
        mask |= SHAN_FAULT_MISSING_REQUIRED;
    }
    if !input.all_calibrated {
        mask |= SHAN_FAULT_UNCALIBRATED;
    }
    if input.stale_count > 0 {
        mask |= SHAN_FAULT_INPUT_STALE;
    }
    if input.divergent_count > 0 {
        mask |= SHAN_FAULT_FUSION_DIVERGENCE;
    }
    if input.cmd_age_ms > input.max_cmd_age_ms {
        mask |= SHAN_FAULT_COMMAND_STALE;
    }

    // 2. Output (O) actuator checks (all evaluated concurrently even if input already faulted)
    match actuator {
        ActuatorSpec::ElectricMotor {
            bus_mv,
            max_bus_mv,
            phase_ma,
            max_phase_ma,
            temp_c,
            max_temp_c,
            bkin_ok,
            deadband_ok,
            neutral_at_boot,
        } => {
            if !neutral_at_boot {
                mask |= SHAN_FAULT_ACTUATOR_NOT_NEUTRAL;
            }
            if !bkin_ok {
                mask |= SHAN_FAULT_MOTOR_MISSING_BKIN;
            }
            if !deadband_ok {
                mask |= SHAN_FAULT_MOTOR_DEADBAND_UNSAFE;
            }
            if bus_mv > max_bus_mv || phase_ma > max_phase_ma {
                mask |= SHAN_FAULT_ACTUATOR_OVERLOAD;
            }
            if temp_c > max_temp_c {
                mask |= SHAN_FAULT_THERMAL_LIMIT;
            }
        }
        ActuatorSpec::HydraulicActuator {
            supply_bar,
            max_bar,
            oil_temp_c,
            min_oil_temp_c,
            max_oil_temp_c,
            relief_valve_ok,
            estop_ok,
            neutral_at_boot,
        } => {
            if !neutral_at_boot {
                mask |= SHAN_FAULT_ACTUATOR_NOT_NEUTRAL;
            }
            if !relief_valve_ok || !estop_ok {
                mask |= SHAN_FAULT_HYDRAULIC_NO_RELIEF_OR_ESTOP;
            }
            if supply_bar > max_bar {
                mask |= SHAN_FAULT_HYDRAULIC_OVERPRESSURE;
            }
            if oil_temp_c < min_oil_temp_c || oil_temp_c > max_oil_temp_c {
                mask |= SHAN_FAULT_THERMAL_LIMIT;
            }
        }
        ActuatorSpec::PneumaticActuator {
            supply_bar,
            max_bar,
            chamber_a_bar,
            chamber_b_bar,
            residual_pressure_known,
            holding_device_ok,
            isolation_feedback_ok,
            repressurize_interlock_ok,
        } => {
            if !residual_pressure_known {
                mask |= SHAN_FAULT_PNEUMATIC_RESIDUAL_UNKNOWN;
            }
            if !holding_device_ok || !isolation_feedback_ok || !repressurize_interlock_ok {
                mask |= SHAN_FAULT_PNEUMATIC_INTERLOCK_UNSAFE;
            }
            if supply_bar > max_bar || chamber_a_bar > max_bar || chamber_b_bar > max_bar {
                mask |= SHAN_FAULT_PNEUMATIC_OVERPRESSURE;
            }
        }
    }

    let primary_verdict = if (mask & SHAN_FAULT_NO_SENSORS) != 0 {
        ShanIoVerdict::HoldNoSensors
    } else if (mask & SHAN_FAULT_MISSING_REQUIRED) != 0 {
        ShanIoVerdict::VetoInputMissingRequired
    } else if (mask & SHAN_FAULT_UNCALIBRATED) != 0 {
        ShanIoVerdict::VetoInputUncalibrated
    } else if (mask & SHAN_FAULT_INPUT_STALE) != 0 {
        ShanIoVerdict::VetoInputStale
    } else if (mask & SHAN_FAULT_FUSION_DIVERGENCE) != 0 {
        ShanIoVerdict::VetoFusionDivergence
    } else if (mask & SHAN_FAULT_COMMAND_STALE) != 0 {
        ShanIoVerdict::VetoCommandStale
    } else if (mask & SHAN_FAULT_ACTUATOR_NOT_NEUTRAL) != 0 {
        ShanIoVerdict::VetoActuatorNotNeutral
    } else if (mask & SHAN_FAULT_MOTOR_MISSING_BKIN) != 0 {
        ShanIoVerdict::VetoMotorMissingBkin
    } else if (mask & SHAN_FAULT_MOTOR_DEADBAND_UNSAFE) != 0 {
        ShanIoVerdict::VetoMotorDeadbandUnsafe
    } else if (mask & SHAN_FAULT_HYDRAULIC_NO_RELIEF_OR_ESTOP) != 0 {
        ShanIoVerdict::VetoHydraulicNoReliefOrEstop
    } else if (mask & SHAN_FAULT_HYDRAULIC_OVERPRESSURE) != 0 {
        ShanIoVerdict::VetoHydraulicOverpressure
    } else if (mask & SHAN_FAULT_ACTUATOR_OVERLOAD) != 0 {
        ShanIoVerdict::VetoActuatorOverload
    } else if (mask & SHAN_FAULT_THERMAL_LIMIT) != 0 {
        ShanIoVerdict::VetoThermalLimit
    } else if (mask & SHAN_FAULT_PNEUMATIC_RESIDUAL_UNKNOWN) != 0 {
        ShanIoVerdict::VetoPneumaticResidualUnknown
    } else if (mask & SHAN_FAULT_PNEUMATIC_INTERLOCK_UNSAFE) != 0 {
        ShanIoVerdict::VetoPneumaticInterlockUnsafe
    } else if (mask & SHAN_FAULT_PNEUMATIC_OVERPRESSURE) != 0 {
        ShanIoVerdict::VetoPneumaticOverpressure
    } else {
        ShanIoVerdict::PassShanIoSafe
    };

    ShanIoFullReport {
        primary_verdict,
        fault_mask: mask,
        fault_count: mask.count_ones() as u8,
        requires_manual_reset: mask != 0,
    }
}

/// Evaluate the closed-loop `I (Sensors & Fusion) -> O (Electric / Hydraulic / Pneumatic Actuator)` gate.
pub const fn evaluate_shan_io_gate(
    input: InputFusionState,
    actuator: ActuatorSpec,
) -> ShanIoVerdict {
    evaluate_shan_io_full(input, actuator).primary_verdict
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy_input() -> InputFusionState {
        InputFusionState {
            required_sensor_count: 3,
            sensor_count: 3,
            stale_count: 0,
            divergent_count: 0,
            all_calibrated: true,
            cmd_age_ms: 8,
            max_cmd_age_ms: 25,
        }
    }

    #[test]
    fn sensor_fusion_divergence_missing_required_and_stale_veto_actuation() {
        let motor = ActuatorSpec::ElectricMotor {
            bus_mv: 36_000,
            max_bus_mv: 48_000,
            phase_ma: 12_000,
            max_phase_ma: 30_000,
            temp_c: 45,
            max_temp_c: 85,
            bkin_ok: true,
            deadband_ok: true,
            neutral_at_boot: true,
        };
        assert_eq!(evaluate_shan_io_gate(healthy_input(), motor), ShanIoVerdict::PassShanIoSafe);

        // Regression guard (from codex 84f10b8 audit): 2 required channels but only 1 observed must veto
        let mut dropped = healthy_input();
        dropped.required_sensor_count = 2;
        dropped.sensor_count = 1;
        assert_eq!(evaluate_shan_io_gate(dropped, motor), ShanIoVerdict::VetoInputMissingRequired);

        let mut div = healthy_input();
        div.divergent_count = 1;
        assert_eq!(evaluate_shan_io_gate(div, motor), ShanIoVerdict::VetoFusionDivergence);

        let mut stale = healthy_input();
        stale.stale_count = 1;
        assert_eq!(evaluate_shan_io_gate(stale, motor), ShanIoVerdict::VetoInputStale);
    }

    #[test]
    fn hydraulic_overpressure_relief_neutral_and_thermal_guards_enforced() {
        let mk_hyd = |supply_bar: u16, relief_valve_ok: bool, oil_temp_c: i16| {
            ActuatorSpec::HydraulicActuator {
                supply_bar,
                max_bar: 210,
                oil_temp_c,
                min_oil_temp_c: 10,
                max_oil_temp_c: 75,
                relief_valve_ok,
                estop_ok: true,
                neutral_at_boot: true,
            }
        };
        assert_eq!(evaluate_shan_io_gate(healthy_input(), mk_hyd(180, true, 42)), ShanIoVerdict::PassShanIoSafe);
        assert_eq!(evaluate_shan_io_gate(healthy_input(), mk_hyd(240, true, 42)), ShanIoVerdict::VetoHydraulicOverpressure);
        assert_eq!(evaluate_shan_io_gate(healthy_input(), mk_hyd(180, false, 42)), ShanIoVerdict::VetoHydraulicNoReliefOrEstop);
        assert_eq!(evaluate_shan_io_gate(healthy_input(), mk_hyd(180, true, 2)), ShanIoVerdict::VetoThermalLimit);
    }

    #[test]
    fn concurrent_dual_faults_and_pneumatic_stored_energy_are_reported_simultaneously() {
        // Regression from 424db58: stale input + 240 bar hydraulic overpressure MUST report BOTH faults.
        let mut stale = healthy_input();
        stale.stale_count = 1;
        let hyd_over = ActuatorSpec::HydraulicActuator {
            supply_bar: 240,
            max_bar: 210,
            oil_temp_c: 42,
            min_oil_temp_c: 10,
            max_oil_temp_c: 75,
            relief_valve_ok: true,
            estop_ok: true,
            neutral_at_boot: true,
        };
        let rep = evaluate_shan_io_full(stale, hyd_over);
        assert_eq!(rep.primary_verdict, ShanIoVerdict::VetoInputStale);
        assert_eq!(rep.fault_count, 2);
        assert_ne!(rep.fault_mask & SHAN_FAULT_INPUT_STALE, 0);
        assert_ne!(rep.fault_mask & SHAN_FAULT_HYDRAULIC_OVERPRESSURE, 0);
        assert!(rep.requires_manual_reset);

        // Clearing stale input MUST still retain the hydraulic overpressure fault.
        let rep2 = evaluate_shan_io_full(healthy_input(), hyd_over);
        assert_eq!(rep2.primary_verdict, ShanIoVerdict::VetoHydraulicOverpressure);
        assert_eq!(rep2.fault_count, 1);

        // Pneumatic stored-energy & holding interlock checks (424db58).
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
        assert!(evaluate_shan_io_full(healthy_input(), pneu_ok).is_pass());

        let pneu_unknown = ActuatorSpec::PneumaticActuator {
            supply_bar: 6,
            max_bar: 8,
            chamber_a_bar: 5,
            chamber_b_bar: 2,
            residual_pressure_known: false,
            holding_device_ok: false,
            isolation_feedback_ok: true,
            repressurize_interlock_ok: true,
        };
        let rp = evaluate_shan_io_full(healthy_input(), pneu_unknown);
        assert_eq!(rp.primary_verdict, ShanIoVerdict::VetoPneumaticResidualUnknown);
        assert_eq!(rp.fault_count, 2);
        assert_ne!(rp.fault_mask & SHAN_FAULT_PNEUMATIC_RESIDUAL_UNKNOWN, 0);
        assert_ne!(rp.fault_mask & SHAN_FAULT_PNEUMATIC_INTERLOCK_UNSAFE, 0);
    }
}
