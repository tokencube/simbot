//! `simbot-core`: zero-dependency `#![no_std]` checks for physical hardware.
//!
//! The headline check is [`analyze_pio_gate_capture`]: given gate-drive edges from a
//! logic analyzer or PIO sampler, it reports shoot-through, unsafe brake idle and
//! deadband below a required minimum, with the tick of the first violating edge.
//! Its decision step [`decide_probe_facts`] is cross-checked row by row against
//! vectors exported from `formal/pio_probe/PioProbe.lean`.
//!
//! Software checks never replace bench measurement (`physical_acceptance: not_evaluated`).

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

mod adb_proto;
mod benevolent_io;
mod c5_rpc;
mod mcap_check;
mod ota_gate;
mod pin_check;
mod pio_probe;
mod probe_safety;
mod rl_env;
mod shan_io;
mod tqk;
mod trust_vault;
mod twin;
mod usb_atlas;
mod vd_v1;

pub use adb_proto::{
    A_AUTH, A_CLSE, A_CNXN, A_OKAY, A_OPEN, A_SYNC, A_WRTE, ADB_AUTH_RSAPUBLICKEY,
    ADB_AUTH_SIGNATURE, ADB_AUTH_TOKEN, ADB_HEADER_LEN, ADB_MAX_PAYLOAD_DEFAULT,
    ADB_PROTOCOL_VERSION, AdbHeader, AdbProtoError, AdbShellSafety, adb_payload_checksum,
    classify_adb_shell_command, decode_smart_len, encode_smart_len,
};
pub use c5_rpc::{
    C5_RPC_PROTOCOL, C5Effect, C5Event, C5OledView, C5RpcReject, C5RpcVerb, C5State, C5Transport,
    reduce_c5,
};
pub use mcap_check::{
    MCAP_MAGIC, MCAP_OP_CHANNEL, MCAP_OP_CHUNK, MCAP_OP_DATA_END, MCAP_OP_FOOTER, MCAP_OP_HEADER,
    MCAP_OP_MESSAGE, MCAP_OP_SCHEMA, McapCheckReport, McapCheckStream, McapCheckVerdict,
    decide_mcap_facts,
};

pub use benevolent_io::{
    BoardClass, MON_BKIN, MON_HALL, MON_IBUS, MON_ID_READ, MON_IMU_INT, MON_IPH, MON_TJ,
    MON_VBUS, PortNegotiationInput, PortPowerVerdict, ROLE_CAN_FD, ROLE_DUAL_IMU,
    ROLE_HW_BKIN_PRESENT, ROLE_LOW_SIDE_INVERTING, ROLE_POWER_SINK, ROLE_POWER_SRC,
    ROLE_SHUNT_INDEPENDENT, ROLE_UART_DEBUG, SIMBOT_LINK_DESC_LEN, SIMBOT_LINK_MAGIC,
    SIMBOT_LINK_SCHEMA_V1, SimbotLinkDescriptorV1, SimbotLinkError, TAIL_BOOT_LOCKED,
    TAIL_READ_ONLY, decode_simbot_link_v1, encode_simbot_link_v1, evaluate_port_power_gate,
};
pub use ota_gate::{
    DEFAULT_TRIAL_BOOT_TIMEOUT_MS, DeviceOtaPrecheckState, ESP32_C5_MIN_FLASH_MV,
    FlashPartitionLayout, FlashRegion, LayoutError, ManifestError, OTA_FLAG_DUAL_BANK_AB_REQUIRED,
    OTA_FLAG_PRESERVE_NVS_CONFIG, OTA_FLAG_REQUIRES_MOTOR_SAFE_LOCK, OtaPrecheckVerdict,
    OtaPrecheckVeto, OtaSlot, OtaTargetProfile, SIMBOT_OTA_MANIFEST_MAGIC,
    SIMBOT_OTA_MANIFEST_V1_LEN, SIMBOT_OTA_MANIFEST_VERSION, STM32_FOC_MIN_FLASH_MV,
    SimbotOtaManifestV1, TrialBootCheckInput, TrialBootFault, TrialBootVerdict, crc32_ieee,
    decode_manifest_v1, encode_manifest_v1, evaluate_ota_pre_flash_gate, evaluate_trial_boot,
};
pub use pin_check::{
    BoardProfile, CAP_ADC, CAP_BKIN, CAP_BRIDGE_H, CAP_BRIDGE_L, CAP_GPIO, CAP_I2C, CAP_INPUT_ONLY,
    CAP_LP_IO, CAP_PWM, CAP_RESERVED_BUS, CAP_SPI, CAP_STRAPPING, CAP_UART, NRF54L15_DK_PINS,
    PinCheckReport, PinCheckVerdict, PinSpec, STM32F103C8_PINS, WireDecl, WireRole,
    XIAO_ESP32_C5_PINS, decide_pin_facts, evaluate_board_wiring,
};
pub use pio_probe::{
    BridgeSafetySpec, LowSidePolarity, PIN_BKIN_OK, PIN_MOE_EN, PIN_UH, PIN_UL, PIN_VH, PIN_VL,
    PIN_WH, PIN_WL, PioEdgeSample, PioProbeReport, PioProbeStream, PioProbeVerdict, ProbeDecision,
    analyze_pio_gate_capture, decide_probe_facts, synthesize_single_phase_capture,
};
pub use probe_safety::{
    STM32F1_TIM1_MAP, STM32F4_G4_TIM1_MAP, Stm32Tim1Map, Stm32Tim1SafetyReport, Stm32Tim1Verdict,
    decode_stm32_dev_id, decode_stm32_dtg_ns, evaluate_stm32_tim1_registers, gdb_rsp_checksum,
    lookup_stm32_tim1_map, parse_gdb_le_u32_hex, parse_gdb_rsp_packet,
};
pub use rl_env::{
    RL_TASKS, RlDomain, RlPairResult, RlTaskSpec, check_wiring_task_requirement,
    evaluate_builtin_rl_pair, lookup_rl_task,
};
pub use shan_io::{
    ActuatorSpec, InputFusionState, SHAN_FAULT_ACTUATOR_NOT_NEUTRAL, SHAN_FAULT_ACTUATOR_OVERLOAD,
    SHAN_FAULT_COMMAND_STALE, SHAN_FAULT_FUSION_DIVERGENCE,
    SHAN_FAULT_HYDRAULIC_NO_RELIEF_OR_ESTOP, SHAN_FAULT_HYDRAULIC_OVERPRESSURE,
    SHAN_FAULT_INPUT_STALE, SHAN_FAULT_MISSING_REQUIRED, SHAN_FAULT_MOTOR_DEADBAND_UNSAFE,
    SHAN_FAULT_MOTOR_MISSING_BKIN, SHAN_FAULT_NO_SENSORS, SHAN_FAULT_PNEUMATIC_INTERLOCK_UNSAFE,
    SHAN_FAULT_PNEUMATIC_OVERPRESSURE, SHAN_FAULT_PNEUMATIC_RESIDUAL_UNKNOWN,
    SHAN_FAULT_TABLE, SHAN_FAULT_THERMAL_LIMIT, SHAN_FAULT_UNCALIBRATED, ShanIoFullReport,
    ShanIoVerdict, evaluate_shan_io_full, evaluate_shan_io_gate,
};
pub use tqk::{TQK_REQUIREMENT_COUNT, TqkCheckResult, TqkReport, run_tqk_self_qualification};
pub use trust_vault::{
    AGENT_AGY, AGENT_CLAUDE, AGENT_CODEX, AGENT_OTHER, AGENT_UNKNOWN, DecryptRequest,
    DecryptVerdict, DualAgentReceipt, DualTrustVerdict, EnvelopeMeta, TrustRole, UploadVerdict,
    evaluate_decrypt_gate, evaluate_dual_trust_gate, evaluate_upload_gate, parse_agent_kind,
};
pub use twin::{Band, DriftState, Observation, TWIN_MAX_FUTURE_SKEW_MS, compare_drift};
pub use usb_atlas::{
    TypecCableTier, TypecCableVdoReport, TypecPdContract, TypecPdVerdict, USB_FINGERPRINTS,
    UsbDeviceKind, UsbHardwareFingerprint, UsbPowerVerdict, decode_typec_cable_vdo,
    evaluate_typec_pd_contract, evaluate_usb_power_budget, lookup_cable_vendor,
    lookup_usb_fingerprint,
};
pub use vd_v1::{
    VD_V1_MAGIC, VD_V1_VERSION, VdV1Error, VdV1Sketch, crc8_atm, decode_vd_v1_sketch,
    encode_vd_v1_sketch, parse_hex_into,
};
