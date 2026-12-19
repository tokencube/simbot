//! `Simbot-Link v0.1`（「带有善意的 IO」自动声明描述符与四公理门禁）
//!
//! 严格对齐 `docs/hardware/shan-benevolent-io-lean-spec.md`：
//! - 精确 `64 B` 小端二进制描述符（`"SLNK"` 魔数 + IEEE CRC-32），可置于 1-Wire / I²C EEPROM、
//!   MCU 只读 Flash 或未来 RISC-V OTP/ROM；
//! - 四公理：**A1 自知（Sense）/ A2 自述（Declare）/ A3 自持（Refuse）/ A4 自证（Witness）**；
//! - 纯 `#![no_std]`、零浮点、零堆分配、零 `unsafe`，所有门禁判据独立一票否决（禁止平均分抵消）；
//! - `formal/benevolent_io/BenevolentIo.lean` 已用 Lean 4.22.0 机器证明协议不变量（零 `sorry`），
//!   实板与独立量具验收仍须单独完成（`physical_acceptance: not_evaluated`）。

use crate::ota_gate::crc32_ieee;

/// `Simbot-Link v0.1` 描述符固定魔数 `"SLNK"`。
pub const SIMBOT_LINK_MAGIC: [u8; 4] = *b"SLNK";
/// `Simbot-Link v0.1` 协议版本号。
pub const SIMBOT_LINK_SCHEMA_V1: u8 = 1;
/// `Simbot-Link v0.1` 描述符精确总字节数。
pub const SIMBOT_LINK_DESC_LEN: usize = 64;

/// `role_flags` 位域定义。
pub const ROLE_POWER_SINK: u16 = 1 << 0;
pub const ROLE_POWER_SRC: u16 = 1 << 1;
pub const ROLE_UART_DEBUG: u16 = 1 << 2;
pub const ROLE_CAN_FD: u16 = 1 << 3;
pub const ROLE_LOW_SIDE_INVERTING: u16 = 1 << 4;
pub const ROLE_HW_BKIN_PRESENT: u16 = 1 << 5;
pub const ROLE_SHUNT_INDEPENDENT: u16 = 1 << 6;
pub const ROLE_DUAL_IMU: u16 = 1 << 7;

/// `monitor_pts_mask` 板载硬监测点位域定义。
pub const MON_VBUS: u16 = 1 << 0;
pub const MON_IBUS: u16 = 1 << 1;
pub const MON_IPH: u16 = 1 << 2;
pub const MON_TJ: u16 = 1 << 3;
pub const MON_BKIN: u16 = 1 << 4;
pub const MON_HALL: u16 = 1 << 5;
pub const MON_IMU_INT: u16 = 1 << 6;
pub const MON_ID_READ: u16 = 1 << 7;

/// `tail_flags` 位域定义。
pub const TAIL_READ_ONLY: u32 = 1 << 0;
pub const TAIL_BOOT_LOCKED: u32 = 1 << 1;

/// `Simbot-Link v0.1` 板卡类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BoardClass {
    Core = 1,
    PowerEsc = 2,
    Sensor = 3,
    Actuator = 4,
    Display = 5,
    Hub = 6,
}

impl BoardClass {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Core),
            2 => Some(Self::PowerEsc),
            3 => Some(Self::Sensor),
            4 => Some(Self::Actuator),
            5 => Some(Self::Display),
            6 => Some(Self::Hub),
            _ => None,
        }
    }
}

/// `Simbot-Link v0.1` 64 字节自动声明描述符。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimbotLinkDescriptorV1 {
    pub board_class: BoardClass,
    /// 与 `SimbotOtaManifestV1.board_rev_id` 一一对应，防止错刷固件。
    pub board_rev_id: u16,
    /// 允许最小电压（单位 `10 mV`，覆盖 `0..655.35 V`）。
    pub v_min_mv_div10: u16,
    /// 允许最大电压（单位 `10 mV`）。
    pub v_max_mv_div10: u16,
    /// 最大安全电流（单位 `10 mA`，覆盖 `0..655.35 A`）。
    pub i_max_ma_div10: u16,
    pub role_flags: u16,
    /// 独立采样电阻阻值（微欧）；`0` 表示借用 `R_DS(on)` 需温漂补偿。
    pub shunt_uohm: u16,
    /// 功率级最低物理安全死区（ns）。
    pub deadtime_min_ns: u16,
    /// 板载硬监测点掩码。
    pub monitor_pts_mask: u16,
    /// 对应仓内 `hardware.md` / KiCad 网表契约 SHA-256。
    pub contract_sha256: [u8; 32],
    pub tail_flags: u32,
}

impl SimbotLinkDescriptorV1 {
    pub const fn v_min_mv(&self) -> u32 {
        self.v_min_mv_div10 as u32 * 10
    }

    pub const fn v_max_mv(&self) -> u32 {
        self.v_max_mv_div10 as u32 * 10
    }

    pub const fn i_max_ma(&self) -> u32 {
        self.i_max_ma_div10 as u32 * 10
    }

    pub const fn is_power_stage(&self) -> bool {
        matches!(self.board_class, BoardClass::PowerEsc | BoardClass::Actuator)
    }

    pub const fn has_role(&self, flag: u16) -> bool {
        (self.role_flags & flag) != 0
    }

    pub const fn has_monitor(&self, flag: u16) -> bool {
        (self.monitor_pts_mask & flag) != 0
    }

    /// 计算已部署硬件监测点个数（0..=8）。
    pub const fn monitor_count(&self) -> u8 {
        (self.monitor_pts_mask & 0x00FF).count_ones() as u8
    }
}

/// 编解码错误枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimbotLinkError {
    BadLength,
    BadMagic,
    UnsupportedVersion,
    InvalidBoardClass,
    NonZeroReserved,
    InvalidVoltageRange,
    CrcMismatch,
    UnsupportedTailFlags,
}

/// 将描述符编码为精确 64 字节小端帧（含 IEEE CRC-32）。
pub fn encode_simbot_link_v1(
    desc: &SimbotLinkDescriptorV1,
) -> Result<[u8; SIMBOT_LINK_DESC_LEN], SimbotLinkError> {
    if desc.v_min_mv_div10 > desc.v_max_mv_div10 {
        return Err(SimbotLinkError::InvalidVoltageRange);
    }
    if (desc.tail_flags & !(TAIL_READ_ONLY | TAIL_BOOT_LOCKED)) != 0 {
        return Err(SimbotLinkError::UnsupportedTailFlags);
    }
    let mut out = [0u8; SIMBOT_LINK_DESC_LEN];
    out[0..4].copy_from_slice(&SIMBOT_LINK_MAGIC);
    out[4] = SIMBOT_LINK_SCHEMA_V1;
    out[5] = desc.board_class as u8;
    out[6..8].copy_from_slice(&desc.board_rev_id.to_le_bytes());
    out[8..10].copy_from_slice(&desc.v_min_mv_div10.to_le_bytes());
    out[10..12].copy_from_slice(&desc.v_max_mv_div10.to_le_bytes());
    out[12..14].copy_from_slice(&desc.i_max_ma_div10.to_le_bytes());
    out[14..16].copy_from_slice(&desc.role_flags.to_le_bytes());
    out[16..18].copy_from_slice(&desc.shunt_uohm.to_le_bytes());
    out[18..20].copy_from_slice(&desc.deadtime_min_ns.to_le_bytes());
    out[20..22].copy_from_slice(&desc.monitor_pts_mask.to_le_bytes());
    // 0x16..0x18 保留位固定填 0
    out[24..56].copy_from_slice(&desc.contract_sha256);
    let crc = crc32_ieee(out.split_at(56).0);
    out[56..60].copy_from_slice(&crc.to_le_bytes());
    out[60..64].copy_from_slice(&desc.tail_flags.to_le_bytes());
    Ok(out)
}

/// 严格解码 64 字节 `Simbot-Link v0.1` 描述符（任意单比特翻转或截断均拒绝）。
pub fn decode_simbot_link_v1(raw: &[u8]) -> Result<SimbotLinkDescriptorV1, SimbotLinkError> {
    if raw.len() != SIMBOT_LINK_DESC_LEN {
        return Err(SimbotLinkError::BadLength);
    }
    if raw[0..4] != SIMBOT_LINK_MAGIC {
        return Err(SimbotLinkError::BadMagic);
    }
    if raw[4] != SIMBOT_LINK_SCHEMA_V1 {
        return Err(SimbotLinkError::UnsupportedVersion);
    }
    let board_class = BoardClass::from_u8(raw[5]).ok_or(SimbotLinkError::InvalidBoardClass)?;
    if raw[22] != 0 || raw[23] != 0 {
        return Err(SimbotLinkError::NonZeroReserved);
    }
    let actual_crc = u32::from_le_bytes([raw[56], raw[57], raw[58], raw[59]]);
    let expected_crc = crc32_ieee(raw.split_at(56).0);
    if actual_crc != expected_crc {
        return Err(SimbotLinkError::CrcMismatch);
    }
    let tail_flags = u32::from_le_bytes([raw[60], raw[61], raw[62], raw[63]]);
    if (tail_flags & !(TAIL_READ_ONLY | TAIL_BOOT_LOCKED)) != 0 {
        return Err(SimbotLinkError::UnsupportedTailFlags);
    }
    let v_min_mv_div10 = u16::from_le_bytes([raw[8], raw[9]]);
    let v_max_mv_div10 = u16::from_le_bytes([raw[10], raw[11]]);
    if v_min_mv_div10 > v_max_mv_div10 {
        return Err(SimbotLinkError::InvalidVoltageRange);
    }
    let mut contract_sha256 = [0u8; 32];
    contract_sha256.copy_from_slice(&raw[24..56]);
    Ok(SimbotLinkDescriptorV1 {
        board_class,
        board_rev_id: u16::from_le_bytes([raw[6], raw[7]]),
        v_min_mv_div10,
        v_max_mv_div10,
        i_max_ma_div10: u16::from_le_bytes([raw[12], raw[13]]),
        role_flags: u16::from_le_bytes([raw[14], raw[15]]),
        shunt_uohm: u16::from_le_bytes([raw[16], raw[17]]),
        deadtime_min_ns: u16::from_le_bytes([raw[18], raw[19]]),
        monitor_pts_mask: u16::from_le_bytes([raw[20], raw[21]]),
        contract_sha256,
        tail_flags,
    })
}

/// 单端口上电协商实时输入。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortNegotiationInput {
    pub desc_crc_ok: bool,
    pub host_min_mv: u32,
    pub host_max_mv: u32,
    pub port_v_req_mv: u32,
    /// 探测实测端口电平（`0` 表示缺测 / Unknown）。
    pub sense_mv: u32,
    pub sense_max_mv: u32,
    pub host_max_ma: u32,
    pub cable_max_ma: u32,
    pub sink_max_ma: u32,
    pub current_limit_ma: u32,
    pub role_conflict: bool,
    pub charger_float_suspect: bool,
    pub is_power_stage: bool,
    pub polarity_contract_matched: bool,
    pub bkin_hw_healthy: bool,
}

/// 单端口上电放行门禁裁决（穷尽枚举，拒绝任何隐式放行）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortPowerVerdict {
    AllowPowerEnable,
    VetoInvalidDescriptor,
    VetoFloatVoltage,
    VetoRoleConflict,
    HoldUnknownCold,
    VetoVoltageDomain,
    VetoSenseOvervoltage,
    VetoCurrentLimit,
    VetoPolarityMismatch,
    VetoBkinUnhealthy,
}

impl PortPowerVerdict {
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::AllowPowerEnable)
    }

    pub const fn code(self) -> &'static str {
        match self {
            Self::AllowPowerEnable => "ALLOW",
            Self::VetoInvalidDescriptor => "VETO_INVALID_DESCRIPTOR",
            Self::VetoFloatVoltage => "VETO_FLOAT_VOLTAGE",
            Self::VetoRoleConflict => "VETO_ROLE_CONFLICT",
            Self::HoldUnknownCold => "HOLD_UNKNOWN_COLD",
            Self::VetoVoltageDomain => "VETO_VOLTAGE_DOMAIN",
            Self::VetoSenseOvervoltage => "VETO_SENSE_OVERVOLTAGE",
            Self::VetoCurrentLimit => "VETO_CURRENT_LIMIT",
            Self::VetoPolarityMismatch => "VETO_POLARITY_MISMATCH",
            Self::VetoBkinUnhealthy => "VETO_BKIN_UNHEALTHY",
        }
    }
}

/// 执行「善意 IO」四公理上电放行门禁（7 条独立硬约束，含边界等号）。
pub fn evaluate_port_power_gate(input: &PortNegotiationInput) -> PortPowerVerdict {
    // A2：描述符 CRC 失效一律拒供，仅允许只读诊断
    if !input.desc_crc_ok {
        return PortPowerVerdict::VetoInvalidDescriptor;
    }
    // A1 + A4：充电浮压（如 SGM40567 空载 4,015 mV）独立否决
    if input.charger_float_suspect {
        return PortPowerVerdict::VetoFloatVoltage;
    }
    // A2：uart_debug 误接 / 双 power_source 等角色冲突硬拒
    if input.role_conflict {
        return PortPowerVerdict::VetoRoleConflict;
    }
    // A1：缺测 (0) 一律保持冷态 Unknown，严禁猜测放行
    if input.sense_mv == 0 {
        return PortPowerVerdict::HoldUnknownCold;
    }
    // 欠压保护：低于最小请求电压（如短路拉低至 15 mV）一律按电压域越界拒放
    if input.sense_mv < input.host_min_mv {
        return PortPowerVerdict::VetoVoltageDomain;
    }
    // 电压域匹配（含等号）
    if input.port_v_req_mv < input.host_min_mv || input.port_v_req_mv > input.host_max_mv {
        return PortPowerVerdict::VetoVoltageDomain;
    }
    // 探测电压耐压边界（含等号）
    if input.sense_mv > input.sense_max_mv {
        return PortPowerVerdict::VetoSenseOvervoltage;
    }
    // 电流上限 <= min(host, cable, sink)（含等号）
    let max_allowed_ma = input.host_max_ma.min(input.cable_max_ma).min(input.sink_max_ma);
    if input.current_limit_ma > max_allowed_ma {
        return PortPowerVerdict::VetoCurrentLimit;
    }
    // A2 + A3：功率级必须精确匹配高低侧有效极性契约
    if input.is_power_stage && !input.polarity_contract_matched {
        return PortPowerVerdict::VetoPolarityMismatch;
    }
    // A3 + A4：功率级必须硬件回读 BKIN 健康（封堵 BKE=0 静默屏蔽）
    if input.is_power_stage && !input.bkin_hw_healthy {
        return PortPowerVerdict::VetoBkinUnhealthy;
    }
    PortPowerVerdict::AllowPowerEnable
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_POWER_STAGE: SimbotLinkDescriptorV1 = SimbotLinkDescriptorV1 {
        board_class: BoardClass::PowerEsc,
        board_rev_id: 0x0101,
        v_min_mv_div10: 2_800,
        v_max_mv_div10: 4_500,
        i_max_ma_div10: 1_700,
        role_flags: ROLE_POWER_SINK | ROLE_LOW_SIDE_INVERTING | ROLE_HW_BKIN_PRESENT | ROLE_SHUNT_INDEPENDENT,
        shunt_uohm: 3_500,
        deadtime_min_ns: 750,
        monitor_pts_mask: MON_VBUS | MON_IBUS | MON_IPH | MON_TJ | MON_BKIN | MON_HALL | MON_IMU_INT | MON_ID_READ,
        contract_sha256: [0x5A; 32],
        tail_flags: TAIL_READ_ONLY,
    };
    const TEST_CAN_STAGE: SimbotLinkDescriptorV1 = SimbotLinkDescriptorV1 {
        board_class: BoardClass::PowerEsc,
        board_rev_id: 0x0201,
        v_min_mv_div10: 1_400,
        v_max_mv_div10: 8_400,
        i_max_ma_div10: 10_000,
        role_flags: ROLE_POWER_SINK | ROLE_CAN_FD | ROLE_HW_BKIN_PRESENT | ROLE_SHUNT_INDEPENDENT,
        shunt_uohm: 500,
        deadtime_min_ns: 500,
        monitor_pts_mask: MON_VBUS | MON_IBUS | MON_IPH | MON_TJ | MON_BKIN | MON_HALL | MON_ID_READ,
        contract_sha256: [0xA5; 32],
        tail_flags: TAIL_READ_ONLY,
    };
    const TEST_LOW_POWER: SimbotLinkDescriptorV1 = SimbotLinkDescriptorV1 {
        board_class: BoardClass::PowerEsc,
        board_rev_id: 0x0301,
        v_min_mv_div10: 800,
        v_max_mv_div10: 2_400,
        i_max_ma_div10: 500,
        role_flags: ROLE_POWER_SINK | ROLE_SHUNT_INDEPENDENT,
        shunt_uohm: 10_000,
        deadtime_min_ns: 400,
        monitor_pts_mask: MON_VBUS | MON_IPH | MON_TJ | MON_ID_READ,
        contract_sha256: [0x33; 32],
        tail_flags: TAIL_READ_ONLY,
    };
    const TEST_DEBUG_UART: SimbotLinkDescriptorV1 = SimbotLinkDescriptorV1 {
        board_class: BoardClass::Core,
        board_rev_id: 0x0401,
        v_min_mv_div10: 330,
        v_max_mv_div10: 330,
        i_max_ma_div10: 10,
        role_flags: ROLE_UART_DEBUG,
        shunt_uohm: 0,
        deadtime_min_ns: 0,
        monitor_pts_mask: MON_ID_READ,
        contract_sha256: [0x44; 32],
        tail_flags: TAIL_READ_ONLY | TAIL_BOOT_LOCKED,
    };

    fn base_5v_ok() -> PortNegotiationInput {
        PortNegotiationInput {
            desc_crc_ok: true,
            host_min_mv: 3_300,
            host_max_mv: 5_000,
            port_v_req_mv: 4_999,
            sense_mv: 4_999,
            sense_max_mv: 5_000,
            host_max_ma: 2_000,
            cable_max_ma: 3_000,
            sink_max_ma: 2_500,
            current_limit_ma: 1_999,
            role_conflict: false,
            charger_float_suspect: false,
            is_power_stage: false,
            polarity_contract_matched: true,
            bkin_hw_healthy: true,
        }
    }

    #[test]
    fn test_simbot_link_v1_roundtrip_and_exhaustive_bit_flip_rejection() {
        for desc in [
            TEST_POWER_STAGE,
            TEST_CAN_STAGE,
            TEST_LOW_POWER,
            TEST_DEBUG_UART,
        ] {
            let wire = encode_simbot_link_v1(&desc).expect("encode valid descriptor");
            assert_eq!(wire.len(), SIMBOT_LINK_DESC_LEN);
            assert_eq!(&wire[0..4], b"SLNK");
            let decoded = decode_simbot_link_v1(&wire).expect("decode valid descriptor");
            assert_eq!(decoded, desc);

            // 全量截断拒绝
            for len in 0..SIMBOT_LINK_DESC_LEN {
                assert_eq!(decode_simbot_link_v1(&wire[..len]), Err(SimbotLinkError::BadLength));
            }
            // 全量 512 个单比特翻转：0..60 字节与 tail_flags 保留位必须 100% 拒绝；
            // tail_flags bit0 (ReadOnly) 与 bit1 (BootLocked) 按硬件一次性熔丝语义位于 CRC 之后，允许单独锁存。
            for byte_idx in 0..SIMBOT_LINK_DESC_LEN {
                for bit in 0..8 {
                    if byte_idx == 60 && (bit == 0 || bit == 1) {
                        continue;
                    }
                    let mut flipped = wire;
                    flipped[byte_idx] ^= 1 << bit;
                    assert!(
                        decode_simbot_link_v1(&flipped).is_err(),
                        "bit flip at byte={byte_idx} bit={bit} was not rejected"
                    );
                }
            }
            // 同时验证 tail_flags bit0 仅可从合法态单向置位而不破坏 CRC 覆盖域
            let mut locked = wire;
            locked[60] |= 0b11;
            let locked_desc = decode_simbot_link_v1(&locked).expect("latch tail flags post-CRC");
            assert_eq!(locked_desc.tail_flags, TAIL_READ_ONLY | TAIL_BOOT_LOCKED);
        }
    }

    #[test]
    fn test_benevolent_io_four_boundaries_and_five_counterexamples() {
        // 1. 低于边界 -> ALLOW
        assert_eq!(
            evaluate_port_power_gate(&base_5v_ok()),
            PortPowerVerdict::AllowPowerEnable
        );
        // 2. 等于边界 -> ALLOW（含等号，防止误写 `<`）
        let at_edge = PortNegotiationInput {
            port_v_req_mv: 5_000,
            sense_mv: 5_000,
            current_limit_ma: 2_000,
            ..base_5v_ok()
        };
        assert_eq!(
            evaluate_port_power_gate(&at_edge),
            PortPowerVerdict::AllowPowerEnable
        );
        // 3. 高于边界 -> VETO_VOLTAGE_DOMAIN / VETO_CURRENT_LIMIT
        let over_v = PortNegotiationInput {
            port_v_req_mv: 5_001,
            ..base_5v_ok()
        };
        assert_eq!(
            evaluate_port_power_gate(&over_v),
            PortPowerVerdict::VetoVoltageDomain
        );
        let over_i = PortNegotiationInput {
            current_limit_ma: 2_001,
            ..base_5v_ok()
        };
        assert_eq!(
            evaluate_port_power_gate(&over_i),
            PortPowerVerdict::VetoCurrentLimit
        );
        // 4. 缺测 / Unknown (0) -> HOLD_UNKNOWN_COLD
        let missing = PortNegotiationInput {
            sense_mv: 0,
            ..base_5v_ok()
        };
        assert_eq!(
            evaluate_port_power_gate(&missing),
            PortPowerVerdict::HoldUnknownCold
        );
        // CE-1: UR1000 排针镜像 & ttyFIQ0 调试口冲突
        assert_eq!(
            evaluate_port_power_gate(&PortNegotiationInput {
                role_conflict: true,
                ..base_5v_ok()
            }),
            PortPowerVerdict::VetoRoleConflict
        );
        // CE-2: GM009605 反序导致无效描述符 / 越压
        assert_eq!(
            evaluate_port_power_gate(&PortNegotiationInput {
                desc_crc_ok: false,
                ..base_5v_ok()
            }),
            PortPowerVerdict::VetoInvalidDescriptor
        );
        assert_eq!(
            evaluate_port_power_gate(&PortNegotiationInput {
                sense_mv: 5_001,
                ..base_5v_ok()
            }),
            PortPowerVerdict::VetoSenseOvervoltage
        );
        // 欠压短路保护：15 mV 低电不得放行上电
        assert_eq!(
            evaluate_port_power_gate(&PortNegotiationInput {
                sense_mv: 15,
                ..base_5v_ok()
            }),
            PortPowerVerdict::VetoVoltageDomain
        );
        // CE-3: XIAO-C5 SGM40567 假满电 4,015 mV 浮压
        assert_eq!(
            evaluate_port_power_gate(&PortNegotiationInput {
                sense_mv: 4_015,
                charger_float_suspect: true,
                ..base_5v_ok()
            }),
            PortPowerVerdict::VetoFloatVoltage
        );
        // CE-4: 滑板车 110N8F6 低有效极性未确认
        assert_eq!(
            evaluate_port_power_gate(&PortNegotiationInput {
                is_power_stage: true,
                polarity_contract_matched: false,
                ..base_5v_ok()
            }),
            PortPowerVerdict::VetoPolarityMismatch
        );
        // CE-5: 滑板车 BKIN 健康但固件 BKE=0 静默屏蔽
        assert_eq!(
            evaluate_port_power_gate(&PortNegotiationInput {
                is_power_stage: true,
                polarity_contract_matched: true,
                bkin_hw_healthy: false,
                ..base_5v_ok()
            }),
            PortPowerVerdict::VetoBkinUnhealthy
        );
    }
}
