//! `#![no_std]` 调试探针（SWD/JTAG/ST-Link/J-Link/CMSIS-DAP/GDB RSP）硅片寄存器物理安全核。
//!
//! 将传统调试器吐出的原始十六进制寄存器值（如 STM32 `TIM1->BDTR` / `TIM1->CCER`）
//! 直接提升为 `Shan IO` L1 物理硅片传感器，并与 L0/L2 死区与硬件刹车规约交叉核验：
//! - 精确解码 STM32 Advanced-Control Timer `TIM1/TIM8 BDTR.DTG[7:0]` 四段硬件死区公式（RM0008 / RM0390 / RM0440）；
//! - 检查 `BKE`（硬件 BKIN 刹车使能）、`MOE`（主输出使能）、`OSSI`/`OSSR` 空闲安全与 `CCER` 下管极性；
//! - 实现零依赖 GDB Remote Serial Protocol (RSP) 校验和与包解析。
//!
//! 纯 `#![no_std]`、`#![forbid(unsafe_code)]`、零堆分配、零外部依赖。

#![forbid(unsafe_code)]

/// STM32 Advanced-Control Timer (`TIM1`/`TIM8`) 关键安全寄存器地址预设。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stm32Tim1Map {
    pub chip_family: &'static str,
    pub dbgmcu_idcode_addr: u32,
    pub tim1_ccer_addr: u32,
    pub tim1_bdtr_addr: u32,
    pub tim1_arr_addr: u32,
}

pub const STM32F1_TIM1_MAP: Stm32Tim1Map = Stm32Tim1Map {
    chip_family: "stm32f1",
    dbgmcu_idcode_addr: 0xE004_2000,
    tim1_ccer_addr: 0x4001_2C20,
    tim1_bdtr_addr: 0x4001_2C44,
    tim1_arr_addr: 0x4001_2C2C,
};

pub const STM32F4_G4_TIM1_MAP: Stm32Tim1Map = Stm32Tim1Map {
    chip_family: "stm32f4/g4",
    dbgmcu_idcode_addr: 0xE004_2000,
    tim1_ccer_addr: 0x4001_0020,
    tim1_bdtr_addr: 0x4001_0044,
    tim1_arr_addr: 0x4001_002C,
};

pub fn lookup_stm32_tim1_map(chip: &str) -> Option<Stm32Tim1Map> {
    if chip.eq_ignore_ascii_case("stm32f103c8")
        || chip.eq_ignore_ascii_case("stm32f103")
        || chip.eq_ignore_ascii_case("stm32f1")
        || chip.eq_ignore_ascii_case("bluepill")
    {
        Some(STM32F1_TIM1_MAP)
    } else if chip.eq_ignore_ascii_case("stm32f405")
        || chip.eq_ignore_ascii_case("nucleo-f446re")
        || chip.eq_ignore_ascii_case("stm32f446re")
        || chip.eq_ignore_ascii_case("stm32g431cb")
        || chip.eq_ignore_ascii_case("stm32f4")
        || chip.eq_ignore_ascii_case("stm32g4")
    {
        Some(STM32F4_G4_TIM1_MAP)
    } else {
        None
    }
}

/// 按 STM32 官方参考手册四段分段公式精确计算 `BDTR.DTG[7:0]` 对应的硬件死区时间（ns）。
///
/// - `0xxx_xxxx`: `DT = DTG[6:0] * t_DTS`
/// - `10xx_xxxx`: `DT = (64 + DTG[5:0]) * 2 * t_DTS`
/// - `110x_xxxx`: `DT = (32 + DTG[4:0]) * 8 * t_DTS`
/// - `111x_xxxx`: `DT = (32 + DTG[4:0]) * 16 * t_DTS`
///
/// 其中 `t_DTS = 1000 / tim_clk_mhz` ns（默认 `CKD=00` 即 `t_DTS = t_CK_INT`）。
pub const fn decode_stm32_dtg_ns(dtg: u8, tim_clk_mhz: u32) -> u32 {
    if tim_clk_mhz == 0 {
        return 0;
    }
    let ticks: u64 = if (dtg & 0x80) == 0 {
        (dtg & 0x7F) as u64
    } else if (dtg & 0xC0) == 0x80 {
        (64 + (dtg & 0x3F) as u64) * 2
    } else if (dtg & 0xE0) == 0xC0 {
        (32 + (dtg & 0x1F) as u64) * 8
    } else {
        (32 + (dtg & 0x1F) as u64) * 16
    };
    let ns = ticks.saturating_mul(1_000) / (tim_clk_mhz as u64);
    if ns > u32::MAX as u64 {
        u32::MAX
    } else {
        ns as u32
    }
}

/// 从真实 STM32 硅片读取的 `TIM1->BDTR` 与 `TIM1->CCER` 解码摘要。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stm32Tim1SafetyReport {
    pub bdtr_raw: u32,
    pub ccer_raw: u32,
    pub dtg: u8,
    pub hw_deadtime_ns: u32,
    pub bke_enabled: bool,
    pub bkp_active_high: bool,
    pub moe_enabled: bool,
    pub aoe_auto_output: bool,
    pub ossi_enabled: bool,
    pub ossr_enabled: bool,
    pub low_side_ch1_3_active_low: bool,
    pub verdict: Stm32Tim1Verdict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stm32Tim1Verdict {
    PassHardwareInterlockSafe,
    VetoInvalidClock,
    VetoHardwareBrakeDisabled,
    VetoAutoOutputEnabledWithPowerStage,
    VetoDeadtimeBelowMinimum,
}

impl Stm32Tim1Verdict {
    pub const fn code(self) -> &'static str {
        match self {
            Self::PassHardwareInterlockSafe => "PASS_STM32_TIM1_INTERLOCK_SAFE",
            Self::VetoInvalidClock => "VETO_INVALID_TIMER_CLOCK",
            Self::VetoHardwareBrakeDisabled => "VETO_HARDWARE_BRAKE_DISABLED",
            Self::VetoAutoOutputEnabledWithPowerStage => "VETO_AOE_AUTO_RESTART_UNSAFE",
            Self::VetoDeadtimeBelowMinimum => "VETO_HW_DEADTIME_TOO_SHORT",
        }
    }

    pub const fn is_pass(self) -> bool {
        matches!(self, Self::PassHardwareInterlockSafe)
    }
}

/// 对实时读取（或离线传入）的 STM32 `TIM1->BDTR` / `CCER` 执行物理安全一票否决核验。
pub const fn evaluate_stm32_tim1_registers(
    bdtr_raw: u32,
    ccer_raw: u32,
    tim_clk_mhz: u32,
    min_deadband_ns: u32,
    require_bke: bool,
    forbid_aoe: bool,
) -> Stm32Tim1SafetyReport {
    let dtg = (bdtr_raw & 0xFF) as u8;
    let ossi_enabled = (bdtr_raw & (1 << 10)) != 0;
    let ossr_enabled = (bdtr_raw & (1 << 11)) != 0;
    let bke_enabled = (bdtr_raw & (1 << 12)) != 0;
    let bkp_active_high = (bdtr_raw & (1 << 13)) != 0;
    let aoe_auto_output = (bdtr_raw & (1 << 14)) != 0;
    let moe_enabled = (bdtr_raw & (1 << 15)) != 0;
    // CC1NP (bit3), CC2NP (bit7), CC3NP (bit11): 1 = active low on complementary low-side channels
    let low_side_ch1_3_active_low =
        ((ccer_raw & (1 << 3)) != 0) && ((ccer_raw & (1 << 7)) != 0) && ((ccer_raw & (1 << 11)) != 0);
    let hw_deadtime_ns = decode_stm32_dtg_ns(dtg, tim_clk_mhz);

    let verdict = if tim_clk_mhz == 0 {
        Stm32Tim1Verdict::VetoInvalidClock
    } else if require_bke && !bke_enabled {
        Stm32Tim1Verdict::VetoHardwareBrakeDisabled
    } else if forbid_aoe && aoe_auto_output {
        Stm32Tim1Verdict::VetoAutoOutputEnabledWithPowerStage
    } else if hw_deadtime_ns < min_deadband_ns {
        Stm32Tim1Verdict::VetoDeadtimeBelowMinimum
    } else {
        Stm32Tim1Verdict::PassHardwareInterlockSafe
    };

    Stm32Tim1SafetyReport {
        bdtr_raw,
        ccer_raw,
        dtg,
        hw_deadtime_ns,
        bke_enabled,
        bkp_active_high,
        moe_enabled,
        aoe_auto_output,
        ossi_enabled,
        ossr_enabled,
        low_side_ch1_3_active_low,
        verdict,
    }
}

/// 解码 ARM Cortex-M `DBGMCU_IDCODE` 低 12 位 `DEV_ID` 常见 STM32 家族标识。
pub const fn decode_stm32_dev_id(idcode: u32) -> &'static str {
    match idcode & 0x0FFF {
        0x410 => "STM32F10x Medium-density (e.g. STM32F103C8)",
        0x412 => "STM32F10x Low-density",
        0x414 => "STM32F10x High-density",
        0x413 => "STM32F405/407/415/417 (VESC / ODrive class)",
        0x421 => "STM32F446 (NUCLEO-F446RE)",
        0x468 => "STM32G431/441 (B-G431B-ESC1)",
        0x469 => "STM32G47x/48x",
        0x450 => "STM32H74x/75x",
        _ => "unknown_stm32_dev_id",
    }
}

/// 计算 GDB Remote Serial Protocol (RSP) 载荷 8-bit 校验和。
pub fn gdb_rsp_checksum(payload: &[u8]) -> u8 {
    let mut sum: u8 = 0;
    for &b in payload {
        sum = sum.wrapping_add(b);
    }
    sum
}

/// 校验 GDB RSP 响应包（`$payload#cc`），通过时返回内部 `payload` 切片。
pub fn parse_gdb_rsp_packet(raw: &[u8]) -> Option<&[u8]> {
    let start = raw.iter().position(|&b| b == b'$')?;
    let hash = raw[start + 1..].iter().position(|&b| b == b'#')? + start + 1;
    if hash + 2 >= raw.len() {
        return None;
    }
    let payload = &raw[start + 1..hash];
    let hi = hex_nibble(raw[hash + 1])?;
    let lo = hex_nibble(raw[hash + 2])?;
    let got = (hi << 4) | lo;
    if got != gdb_rsp_checksum(payload) {
        return None;
    }
    Some(payload)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// 解析 GDB `m<addr>,4` 返回的 8 字符小端十六进制为 `u32`（例如 `442c0140` -> `0x4001_2c44`）。
pub fn parse_gdb_le_u32_hex(hex: &[u8]) -> Option<u32> {
    if hex.len() < 8 {
        return None;
    }
    let b0 = (hex_nibble(hex[0])? << 4) | hex_nibble(hex[1])?;
    let b1 = (hex_nibble(hex[2])? << 4) | hex_nibble(hex[3])?;
    let b2 = (hex_nibble(hex[4])? << 4) | hex_nibble(hex[5])?;
    let b3 = (hex_nibble(hex[6])? << 4) | hex_nibble(hex[7])?;
    Some(u32::from_le_bytes([b0, b1, b2, b3]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stm32_dtg_four_range_formula_matches_reference_manual() {
        // 72 MHz timer -> t_DTS = 13.888 ns
        // Range 0: DTG=36 -> 36 * 1000 / 72 = 500 ns
        assert_eq!(decode_stm32_dtg_ns(36, 72), 500);
        // Range 1: DTG=0x80 (64*2 = 128 ticks) -> 128000/72 = 1777 ns
        assert_eq!(decode_stm32_dtg_ns(0x80, 72), 1777);
        // Range 2: DTG=0xC0 (32*8 = 256 ticks) -> 256000/72 = 3555 ns
        assert_eq!(decode_stm32_dtg_ns(0xC0, 72), 3555);
        // Range 3: DTG=0xE0 (32*16 = 512 ticks) -> 512000/72 = 7111 ns
        assert_eq!(decode_stm32_dtg_ns(0xE0, 72), 7111);
    }

    #[test]
    fn stm32_tim1_interlock_vetoes_missing_bke_aoe_and_short_deadtime() {
        // Safe: BKE=1 (bit12), DTG=54 @ 72MHz (750 ns >= 500 ns), AOE=0, CCER=0x0DDD (active-low LS)
        let safe = evaluate_stm32_tim1_registers((1 << 12) | 54, 0x0DDD, 72, 500, true, true);
        assert_eq!(safe.verdict, Stm32Tim1Verdict::PassHardwareInterlockSafe);
        assert_eq!(safe.hw_deadtime_ns, 750);
        assert!(safe.low_side_ch1_3_active_low);

        // Missing BKE -> VETO
        let no_bke = evaluate_stm32_tim1_registers(54, 0x0DDD, 72, 500, true, true);
        assert_eq!(no_bke.verdict, Stm32Tim1Verdict::VetoHardwareBrakeDisabled);

        // AOE=1 (auto re-enable PWM after fault!) -> VETO
        let bad_aoe = evaluate_stm32_tim1_registers((1 << 12) | (1 << 14) | 54, 0x0DDD, 72, 500, true, true);
        assert_eq!(bad_aoe.verdict, Stm32Tim1Verdict::VetoAutoOutputEnabledWithPowerStage);

        // Short deadtime: DTG=14 @ 72MHz = 194 ns < 500 ns -> VETO
        let short_dt = evaluate_stm32_tim1_registers((1 << 12) | 14, 0x0DDD, 72, 500, true, true);
        assert_eq!(short_dt.verdict, Stm32Tim1Verdict::VetoDeadtimeBelowMinimum);
        assert_eq!(short_dt.hw_deadtime_ns, 194);
    }

    #[test]
    fn gdb_rsp_packet_and_le_u32_parsing() {
        // "$OK#9a" -> 'O'(0x4f) + 'K'(0x4b) = 0x9a
        assert_eq!(parse_gdb_rsp_packet(b"+$OK#9a"), Some(&b"OK"[..]));
        assert_eq!(parse_gdb_rsp_packet(b"$OK#00"), None);
        assert_eq!(parse_gdb_le_u32_hex(b"36100000"), Some(0x0000_1036));
        assert_eq!(decode_stm32_dev_id(0x2003_6410), "STM32F10x Medium-density (e.g. STM32F103C8)");
    }
}
