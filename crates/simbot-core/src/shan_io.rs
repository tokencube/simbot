//! `#![no_std]` Shan IO (善 IO) Unified `I -> Compiler/Safety Gate -> O` Kernel.
//!
//! - `I` (Input): Heterogeneous physical sensors and multi-sensor fusion health
//!   (calibration, freshness, monotonic alignment, redundancy divergence).
//! - `O` (Output): Irreversible physical actuators — electric motors (FOC/BLDC/stepper)
//!   and fluid-power actuators (hydraulics / pneumatics).
//!
//! Single-veto rule: missing, stale, or divergent sensor fusion NEVER averages out
//! and always vetoes physical actuation. Software checks never replace physical bench
//! sign-off (`physical_acceptance: not_evaluated`).

#![forbid(unsafe_code)]

/// Input (`I`) sensor & multi-sensor fusion health summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputFusionState {
    /// Number of active physical sensors contributing to the state estimate.
    pub sensor_count: u8,
    /// Number of sensors whose latest sample exceeded freshness budget.
    pub stale_count: u8,
    /// Number of redundant sensor pairs diverging beyond physical tolerance.
    pub divergent_count: u8,
    /// True only when all contributing sensors carry valid calibration provenance.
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
}

/// Pure single-veto verdict for the unified `I -> Gate -> O` Shan IO loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShanIoVerdict {
    PassShanIoSafe,
    HoldNoSensors,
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
}

impl ShanIoVerdict {
    pub const fn code(self) -> &'static str {
        match self {
            Self::PassShanIoSafe => "PASS_SHAN_IO_SAFE",
            Self::HoldNoSensors => "HOLD_NO_SENSORS",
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
        }
    }

    pub const fn is_pass(self) -> bool {
        matches!(self, Self::PassShanIoSafe)
    }
}

/// Evaluate the closed-loop `I (Sensors & Fusion) -> O (Electric / Hydraulic Actuator)` gate.
pub const fn evaluate_shan_io_gate(
    input: InputFusionState,
    actuator: ActuatorSpec,
) -> ShanIoVerdict {
    // 1. Input (I) sensor & fusion integrity checks (fail-closed)
    if input.sensor_count == 0 {
        return ShanIoVerdict::HoldNoSensors;
    }
    if !input.all_calibrated {
        return ShanIoVerdict::VetoInputUncalibrated;
    }
    if input.stale_count > 0 {
        return ShanIoVerdict::VetoInputStale;
    }
    if input.divergent_count > 0 {
        return ShanIoVerdict::VetoFusionDivergence;
    }
    if input.cmd_age_ms > input.max_cmd_age_ms {
        return ShanIoVerdict::VetoCommandStale;
    }

    // 2. Output (O) actuator domain safety checks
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
                ShanIoVerdict::VetoActuatorNotNeutral
            } else if !bkin_ok {
                ShanIoVerdict::VetoMotorMissingBkin
            } else if !deadband_ok {
                ShanIoVerdict::VetoMotorDeadbandUnsafe
            } else if bus_mv > max_bus_mv || phase_ma > max_phase_ma {
                ShanIoVerdict::VetoActuatorOverload
            } else if temp_c > max_temp_c {
                ShanIoVerdict::VetoThermalLimit
            } else {
                ShanIoVerdict::PassShanIoSafe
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
                ShanIoVerdict::VetoActuatorNotNeutral
            } else if !relief_valve_ok || !estop_ok {
                ShanIoVerdict::VetoHydraulicNoReliefOrEstop
            } else if supply_bar > max_bar {
                ShanIoVerdict::VetoHydraulicOverpressure
            } else if oil_temp_c < min_oil_temp_c || oil_temp_c > max_oil_temp_c {
                ShanIoVerdict::VetoThermalLimit
            } else {
                ShanIoVerdict::PassShanIoSafe
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy_input() -> InputFusionState {
        InputFusionState {
            sensor_count: 3,
            stale_count: 0,
            divergent_count: 0,
            all_calibrated: true,
            cmd_age_ms: 8,
            max_cmd_age_ms: 25,
        }
    }

    #[test]
    fn sensor_fusion_divergence_and_stale_veto_actuation() {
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
}
