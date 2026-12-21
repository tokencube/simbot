//! 门极 PWM 死区、直通与刹车空闲判定核（输入可来自 RP2040/RP2350 PIO 采样或逻辑分析仪 VCD）。
//!
//! 专为「手边无台式示波器」场景设计：
//! - 纯 `#![no_std]`、`#![forbid(unsafe_code)]`、零堆分配，同一份代码可跑 RP2040 (`thumbv6m`) / STM32 / CLI；
//! - 读取 `TIM1/TIM8` 三相上下桥与 `BKIN/MOE` 的边沿快照 `(tick, pin_mask)`；
//! - 严格区分下管低有效（如 `CCER=0x0DDD`）与高有效极性，逐拍计算：
//!   - 物理直通重叠事件（`overlap_events`）与首个异常相位（`U/V/W`）；
//!   - 最小物理死区时间（`min_deadband_ns`）与开关频率（`switching_hz`）；
//!   - 缺边沿/空样本绝不误判通过（`HoldNoEdges`）。

#![forbid(unsafe_code)]

/// 单拍采样引脚位掩码（直接对应 RP2040 PIO 8-bit `in pins, 8` 输入字）。
pub const PIN_UH: u8 = 1 << 0;
pub const PIN_UL: u8 = 1 << 1;
pub const PIN_VH: u8 = 1 << 2;
pub const PIN_VL: u8 = 1 << 3;
pub const PIN_WH: u8 = 1 << 4;
pub const PIN_WL: u8 = 1 << 5;
pub const PIN_BKIN_OK: u8 = 1 << 6;
pub const PIN_MOE_EN: u8 = 1 << 7;

/// 单条边沿记录（`tick` 按 PIO 采样时钟计，例如 `125 MHz` 时 `1 tick = 8 ns`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PioEdgeSample {
    pub tick: u32,
    pub pins: u8,
}

/// 功率级下管驱动极性契约。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LowSidePolarity {
    /// 低有效（引脚 `0` 导通、`1` 关断，如 `CCER=0x0DDD`）
    ActiveLow,
    /// 高有效（引脚 `1` 导通、`0` 关断）
    ActiveHigh,
}

/// 统一半桥安全契约：由离线寄存器仿真（`simcore-foc`）、C5 实板抓波与 `simbot pwm-check` 共享。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeSafetySpec {
    pub low_side: LowSidePolarity,
    /// 最小允许物理死区时间（ns）
    pub min_deadband_ns: u32,
    /// 自举电容补电与相电流采样所需最短下管导通时间（ns，0 表示不限）
    pub min_bootstrap_ls_on_ns: u32,
    /// `MOE=0` 或 `BKIN` 触发时是否强制要求所有功率管完全关断
    pub require_bkin_idle_safe: bool,
}

impl BridgeSafetySpec {
    /// 香港小善 `20150722` 分立 BJT + `110N8F6` 经典 6 半桥（12 MOSFET）安全契约。
    pub const CLASSIC_110N8F6_ACTIVE_LOW: Self = Self {
        low_side: LowSidePolarity::ActiveLow,
        min_deadband_ns: 500,
        min_bootstrap_ls_on_ns: 2_500,
        require_bkin_idle_safe: true,
    };

    pub const fn new(low_side: LowSidePolarity, min_deadband_ns: u32) -> Self {
        Self {
            low_side,
            min_deadband_ns,
            min_bootstrap_ls_on_ns: 0,
            require_bkin_idle_safe: true,
        }
    }
}

/// 门极死区与直通分析裁决。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PioProbeVerdict {
    PassSafeDeadband,
    HoldNoEdges,
    VetoShootThrough { phase: u8, first_tick: u64 },
    VetoDeadbandTooShort { min_deadband_ns: u32 },
    VetoIdleNotSafe { pin_mask: u8 },
}

impl PioProbeVerdict {
    pub const fn code(self) -> &'static str {
        match self {
            Self::PassSafeDeadband => "PASS_SAFE_DEADBAND",
            Self::HoldNoEdges => "HOLD_NO_EDGES",
            Self::VetoShootThrough { .. } => "VETO_SHOOT_THROUGH",
            Self::VetoDeadbandTooShort { .. } => "VETO_DEADBAND_TOO_SHORT",
            Self::VetoIdleNotSafe { .. } => "VETO_IDLE_NOT_SAFE",
        }
    }

    pub const fn is_pass(self) -> bool {
        matches!(self, Self::PassSafeDeadband)
    }
}

/// 与 `formal/pio_probe/PioProbe.lean` 中 `Verdict` 一一对应的无载荷裁决标签。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeDecision {
    PassSafeDeadband,
    HoldNoEdges,
    VetoShootThrough,
    VetoDeadbandTooShort,
    VetoIdleNotSafe,
}

impl ProbeDecision {
    pub const fn code(self) -> &'static str {
        match self {
            Self::PassSafeDeadband => "PASS_SAFE_DEADBAND",
            Self::HoldNoEdges => "HOLD_NO_EDGES",
            Self::VetoShootThrough => "VETO_SHOOT_THROUGH",
            Self::VetoDeadbandTooShort => "VETO_DEADBAND_TOO_SHORT",
            Self::VetoIdleNotSafe => "VETO_IDLE_NOT_SAFE",
        }
    }
}

/// 纯裁决函数：分支顺序与 Lean `decide` 逐条一致，由 `spec/vectors/pio_probe_decide_v1.csv` 对拍。
pub const fn decide_probe_facts(
    overlap_events: u32,
    idle_unsafe_mask: u8,
    has_deadband_edge: bool,
    min_deadband_ns: u32,
    min_required_deadband_ns: u32,
) -> ProbeDecision {
    if overlap_events > 0 {
        ProbeDecision::VetoShootThrough
    } else if idle_unsafe_mask != 0 {
        ProbeDecision::VetoIdleNotSafe
    } else if !has_deadband_edge {
        ProbeDecision::HoldNoEdges
    } else if min_deadband_ns < min_required_deadband_ns {
        ProbeDecision::VetoDeadbandTooShort
    } else {
        ProbeDecision::PassSafeDeadband
    }
}

/// 完整分析报告（纯值，零堆分配）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PioProbeReport {
    pub sample_count: usize,
    pub sample_rate_mhz: u32,
    pub total_span_ns: u64,
    pub transition_count: u32,
    pub min_deadband_ns: u32,
    pub max_deadband_ns: u32,
    pub overlap_events: u32,
    pub first_overlap_phase: Option<u8>,
    pub u_hs_edges: u32,
    pub est_switching_hz: u32,
    /// 首个违规边沿的采样 tick（通过或无边沿时为 `None`，`u64` 避免 4.295s 处截断）。
    pub first_violation_tick: Option<u64>,
    /// 死区不足违规涉及的相位位掩码（bit0=U, bit1=V, bit2=W）。
    pub short_deadband_phase_mask: u8,
    pub verdict: PioProbeVerdict,
}

#[inline]
const fn phase_on_states(pins: u8, phase: usize, ls_pol: LowSidePolarity) -> (bool, bool) {
    let (h_bit, l_bit) = match phase {
        0 => (PIN_UH, PIN_UL),
        1 => (PIN_VH, PIN_VL),
        _ => (PIN_WH, PIN_WL),
    };
    let hs_on = (pins & h_bit) != 0;
    let ls_raw = (pins & l_bit) != 0;
    let ls_on = match ls_pol {
        LowSidePolarity::ActiveLow => !ls_raw,
        LowSidePolarity::ActiveHigh => ls_raw,
    };
    (hs_on, ls_on)
}

#[inline]
const fn ticks_to_ns_u64(ticks: u64, sample_rate_mhz: u32) -> u32 {
    if sample_rate_mhz == 0 {
        return 0;
    }
    let ns = (ticks as u128 * 1_000u128) / (sample_rate_mhz as u128);
    if ns > u32::MAX as u128 {
        u32::MAX
    } else {
        ns as u32
    }
}

/// 零堆分配流式门极抓波分析器（常数栈内存，支持 GB 级逻辑分析仪流式输入与 MCU 实时抓波）。
#[derive(Debug, Clone, Copy)]
pub struct PioProbeStream {
    sample_rate_mhz: u32,
    ls_pol: LowSidePolarity,
    min_required_deadband_ns: u32,
    sample_count: usize,
    first_tick: u64,
    last_tick: u64,
    min_db_ticks: u64,
    max_db_ticks: u64,
    overlap_events: u32,
    first_overlap_phase: Option<u8>,
    first_overlap_tick: u64,
    idle_unsafe_mask: u8,
    first_idle_tick: Option<u64>,
    first_short_db_tick: Option<u64>,
    short_db_phase_mask: u8,
    u_hs_edges: u32,
    first_u_rise_tick: Option<u64>,
    last_u_rise_tick: u64,
    last_both_off_tick: [Option<u64>; 3],
    prev_state: [(bool, bool); 3],
}

impl PioProbeStream {
    pub const fn new(
        sample_rate_mhz: u32,
        ls_pol: LowSidePolarity,
        min_required_deadband_ns: u32,
    ) -> Self {
        Self {
            sample_rate_mhz,
            ls_pol,
            min_required_deadband_ns,
            sample_count: 0,
            first_tick: 0,
            last_tick: 0,
            min_db_ticks: u64::MAX,
            max_db_ticks: 0,
            overlap_events: 0,
            first_overlap_phase: None,
            first_overlap_tick: 0,
            idle_unsafe_mask: 0,
            first_idle_tick: None,
            first_short_db_tick: None,
            short_db_phase_mask: 0,
            u_hs_edges: 0,
            first_u_rise_tick: None,
            last_u_rise_tick: 0,
            last_both_off_tick: [None; 3],
            prev_state: [(false, false); 3],
        }
    }

    pub const fn from_spec(sample_rate_mhz: u32, spec: BridgeSafetySpec) -> Self {
        Self::new(sample_rate_mhz, spec.low_side, spec.min_deadband_ns)
    }

    #[inline]
    pub fn push(&mut self, sample: PioEdgeSample) {
        self.push_tick_u64(u64::from(sample.tick), sample.pins);
    }

    /// 推送单条带 `u64` 采样刻度（如纳秒）的边沿样本，支持超长捕获而无 `u32` 4.29s 回绕。
    #[inline]
    pub fn push_tick_u64(&mut self, tick: u64, pins: u8) {
        if self.sample_rate_mhz == 0 {
            self.sample_count = self.sample_count.saturating_add(1);
            return;
        }
        let is_first = self.sample_count == 0;
        if is_first {
            self.first_tick = tick;
        }
        self.last_tick = tick;
        self.sample_count = self.sample_count.saturating_add(1);

        let moe_on = (pins & PIN_MOE_EN) != 0;
        let bkin_ok = (pins & PIN_BKIN_OK) != 0;

        for p in 0..3 {
            let (hs_on, ls_on) = phase_on_states(pins, p, self.ls_pol);
            let both_on = hs_on && ls_on;
            let both_off = !hs_on && !ls_on;

            if is_first {
                if both_off {
                    self.last_both_off_tick[p] = Some(tick);
                }
                if both_on {
                    self.overlap_events = self.overlap_events.saturating_add(1);
                    if self.first_overlap_phase.is_none() {
                        self.first_overlap_phase = Some(p as u8);
                        self.first_overlap_tick = tick;
                    }
                }
                if (!moe_on || !bkin_ok) && (hs_on || ls_on) {
                    self.idle_unsafe_mask |= 1 << p;
                    if self.first_idle_tick.is_none() {
                        self.first_idle_tick = Some(tick);
                    }
                }
                self.prev_state[p] = (hs_on, ls_on);
                continue;
            }

            let (ph, pl) = self.prev_state[p];
            if p == 0 && !ph && hs_on {
                self.u_hs_edges = self.u_hs_edges.saturating_add(1);
                if self.first_u_rise_tick.is_none() {
                    self.first_u_rise_tick = Some(tick);
                }
                self.last_u_rise_tick = tick;
            }
            if (!moe_on || !bkin_ok) && (hs_on || ls_on) {
                self.idle_unsafe_mask |= 1 << p;
                if self.first_idle_tick.is_none() {
                    self.first_idle_tick = Some(tick);
                }
            }
            if both_on && !(ph && pl) {
                self.overlap_events = self.overlap_events.saturating_add(1);
                if self.first_overlap_phase.is_none() {
                    self.first_overlap_phase = Some(p as u8);
                    self.first_overlap_tick = tick;
                }
            }
            if both_off && (ph || pl) {
                self.last_both_off_tick[p] = Some(tick);
            } else if !both_off && !ph && !pl {
                if let Some(off_t) = self.last_both_off_tick[p] {
                    let db_ticks = tick.saturating_sub(off_t);
                    if ticks_to_ns_u64(db_ticks, self.sample_rate_mhz)
                        < self.min_required_deadband_ns
                    {
                        self.short_db_phase_mask |= 1 << p;
                        if self.first_short_db_tick.is_none() {
                            self.first_short_db_tick = Some(tick);
                        }
                    }
                    if db_ticks < self.min_db_ticks {
                        self.min_db_ticks = db_ticks;
                    }
                    if db_ticks > self.max_db_ticks {
                        self.max_db_ticks = db_ticks;
                    }
                }
                self.last_both_off_tick[p] = None;
            }
            self.prev_state[p] = (hs_on, ls_on);
        }
    }

    pub const fn sample_count(&self) -> usize {
        self.sample_count
    }

    pub fn finish(self) -> PioProbeReport {
        if self.sample_count < 2 || self.sample_rate_mhz == 0 {
            return PioProbeReport {
                sample_count: self.sample_count,
                sample_rate_mhz: self.sample_rate_mhz,
                total_span_ns: 0,
                transition_count: 0,
                min_deadband_ns: 0,
                max_deadband_ns: 0,
                overlap_events: 0,
                first_overlap_phase: None,
                u_hs_edges: 0,
                est_switching_hz: 0,
                first_violation_tick: None,
                short_deadband_phase_mask: 0,
                verdict: PioProbeVerdict::HoldNoEdges,
            };
        }

        let span_ticks = self.last_tick.saturating_sub(self.first_tick);
        let total_span_ns_128 =
            (u128::from(span_ticks) * 1_000u128) / u128::from(self.sample_rate_mhz);
        let total_span_ns = if total_span_ns_128 > u128::from(u64::MAX) {
            u64::MAX
        } else {
            total_span_ns_128 as u64
        };
        let est_switching_hz = match self.first_u_rise_tick {
            Some(t0) if self.u_hs_edges >= 2 && self.last_u_rise_tick > t0 => {
                let rise_span_ns = (u128::from(self.last_u_rise_tick - t0) * 1_000u128)
                    / u128::from(self.sample_rate_mhz);
                (u128::from(self.u_hs_edges - 1) * 1_000_000_000u128)
                    .checked_div(rise_span_ns)
                    .unwrap_or(0)
                    .min(u128::from(u32::MAX)) as u32
            }
            _ => 0,
        };

        let min_deadband_ns = if self.min_db_ticks == u64::MAX {
            0
        } else {
            ticks_to_ns_u64(self.min_db_ticks, self.sample_rate_mhz)
        };
        let max_deadband_ns = ticks_to_ns_u64(self.max_db_ticks, self.sample_rate_mhz);

        let decision = decide_probe_facts(
            self.overlap_events,
            self.idle_unsafe_mask,
            self.min_db_ticks != u64::MAX,
            min_deadband_ns,
            self.min_required_deadband_ns,
        );
        let (verdict, first_violation_tick) = match decision {
            ProbeDecision::VetoShootThrough => {
                let ft = self.first_overlap_tick;
                (
                    PioProbeVerdict::VetoShootThrough {
                        phase: self.first_overlap_phase.unwrap_or(0),
                        first_tick: ft,
                    },
                    Some(ft),
                )
            }
            ProbeDecision::VetoIdleNotSafe => (
                PioProbeVerdict::VetoIdleNotSafe {
                    pin_mask: self.idle_unsafe_mask,
                },
                self.first_idle_tick,
            ),
            ProbeDecision::HoldNoEdges => (PioProbeVerdict::HoldNoEdges, None),
            ProbeDecision::VetoDeadbandTooShort => (
                PioProbeVerdict::VetoDeadbandTooShort { min_deadband_ns },
                self.first_short_db_tick,
            ),
            ProbeDecision::PassSafeDeadband => (PioProbeVerdict::PassSafeDeadband, None),
        };

        PioProbeReport {
            sample_count: self.sample_count,
            sample_rate_mhz: self.sample_rate_mhz,
            total_span_ns,
            transition_count: (self.sample_count - 1).min(u32::MAX as usize) as u32,
            min_deadband_ns,
            max_deadband_ns,
            overlap_events: self.overlap_events,
            first_overlap_phase: self.first_overlap_phase,
            u_hs_edges: self.u_hs_edges,
            est_switching_hz,
            first_violation_tick,
            short_deadband_phase_mask: self.short_db_phase_mask,
            verdict,
        }
    }
}

/// 对 RP2040/RP2350 PIO 抓获的边沿序列执行严格物理直通与最小死区判卷。
pub fn analyze_pio_gate_capture(
    samples: &[PioEdgeSample],
    sample_rate_mhz: u32,
    ls_pol: LowSidePolarity,
    min_required_deadband_ns: u32,
) -> PioProbeReport {
    let mut stream = PioProbeStream::new(sample_rate_mhz, ls_pol, min_required_deadband_ns);
    for &s in samples {
        stream.push(s);
    }
    stream.finish()
}

/// 生成一段标准 `125 MHz` (`8 ns/tick`) 合成三相门极抓波样本（供自检与无实物预演）。
pub fn synthesize_single_phase_capture(
    sample_rate_mhz: u32,
    deadband_ns: u32,
    period_us: u32,
    ls_pol: LowSidePolarity,
    inject_polarity_mismatch: bool,
) -> [PioEdgeSample; 6] {
    let db_ticks = ((deadband_ns as u64).saturating_mul(sample_rate_mhz as u64) / 1_000) as u32;
    let half_ticks = ((period_us as u64).saturating_mul(sample_rate_mhz as u64) / 2) as u32;
    let wire_ls_pol = if inject_polarity_mismatch {
        match ls_pol {
            LowSidePolarity::ActiveLow => LowSidePolarity::ActiveHigh,
            LowSidePolarity::ActiveHigh => LowSidePolarity::ActiveLow,
        }
    } else {
        ls_pol
    };
    let encode_u = |hs_on: bool, ls_on: bool| -> u8 {
        let mut p = PIN_BKIN_OK | PIN_MOE_EN;
        // V/W 相保持安全关断
        if matches!(wire_ls_pol, LowSidePolarity::ActiveLow) {
            p |= PIN_VL | PIN_WL;
            if hs_on {
                p |= PIN_UH;
            }
            if !ls_on {
                p |= PIN_UL;
            }
        } else {
            if hs_on {
                p |= PIN_UH;
            }
            if ls_on {
                p |= PIN_UL;
            }
        }
        p
    };

    [
        PioEdgeSample { tick: 0, pins: encode_u(false, false) },
        PioEdgeSample { tick: db_ticks, pins: encode_u(true, false) },
        PioEdgeSample { tick: half_ticks, pins: encode_u(false, false) },
        PioEdgeSample { tick: half_ticks + db_ticks, pins: encode_u(false, true) },
        PioEdgeSample { tick: half_ticks * 2, pins: encode_u(false, false) },
        PioEdgeSample { tick: half_ticks * 2 + db_ticks, pins: encode_u(true, false) },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn healthy_750ns_110n8f6_capture_passes() {
        let cap = synthesize_single_phase_capture(125, 750, 62, LowSidePolarity::ActiveLow, false);
        let rep = analyze_pio_gate_capture(&cap, 125, LowSidePolarity::ActiveLow, 500);
        assert_eq!(rep.verdict, PioProbeVerdict::PassSafeDeadband);
        assert_eq!(rep.overlap_events, 0);
        assert!(rep.min_deadband_ns >= 740 && rep.min_deadband_ns <= 752);
        assert!(rep.est_switching_hz >= 15_500 && rep.est_switching_hz <= 16_500);
    }

    #[test]
    fn short_deadband_and_polarity_mismatch_are_vetoed() {
        let short_cap = synthesize_single_phase_capture(125, 200, 62, LowSidePolarity::ActiveLow, false);
        let short_rep = analyze_pio_gate_capture(&short_cap, 125, LowSidePolarity::ActiveLow, 500);
        assert!(!short_rep.verdict.is_pass());
        assert!(matches!(short_rep.verdict, PioProbeVerdict::VetoDeadbandTooShort { .. }));

        let flip_cap = synthesize_single_phase_capture(125, 750, 62, LowSidePolarity::ActiveLow, true);
        let flip_rep = analyze_pio_gate_capture(&flip_cap, 125, LowSidePolarity::ActiveLow, 500);
        assert!(matches!(flip_rep.verdict, PioProbeVerdict::VetoShootThrough { phase: 0, .. }));
        assert!(flip_rep.overlap_events > 0);
        assert!(flip_rep.first_violation_tick.is_some());
        assert!(short_rep.first_violation_tick.is_some());
    }

    #[test]
    fn empty_capture_and_unsafe_idle_never_false_pass() {
        let empty = analyze_pio_gate_capture(&[], 125, LowSidePolarity::ActiveLow, 500);
        assert_eq!(empty.verdict, PioProbeVerdict::HoldNoEdges);

        // MOE=0 但 U 相上管仍为高 -> 必须拒绝
        let bad_idle = [
            PioEdgeSample { tick: 0, pins: PIN_BKIN_OK | PIN_VL | PIN_WL | PIN_UL | PIN_UH },
            PioEdgeSample { tick: 100, pins: PIN_BKIN_OK | PIN_VL | PIN_WL | PIN_UL },
        ];
        let rep = analyze_pio_gate_capture(&bad_idle, 125, LowSidePolarity::ActiveLow, 500);
        assert!(matches!(rep.verdict, PioProbeVerdict::VetoIdleNotSafe { pin_mask: 1 }));
    }

    #[test]
    fn long_capture_preserves_exact_u64_first_violation_past_u32_max() {
        let mut s = PioProbeStream::new(1_000, LowSidePolarity::ActiveLow, 500);
        // Idle safe at t=0, then switch at t=5_000_000_000 ns (> u32::MAX = 4_294_967_295) with 200 ns deadband.
        let safe_base = PIN_BKIN_OK | PIN_MOE_EN | PIN_VL | PIN_WL;
        s.push_tick_u64(0, safe_base);
        s.push_tick_u64(4_999_999_800, safe_base | PIN_UL);
        s.push_tick_u64(5_000_000_000, safe_base | PIN_UL | PIN_UH);
        let rep = s.finish();
        assert_eq!(
            rep.verdict,
            PioProbeVerdict::VetoDeadbandTooShort {
                min_deadband_ns: 200
            }
        );
        assert_eq!(rep.first_violation_tick, Some(5_000_000_000));
    }
}
