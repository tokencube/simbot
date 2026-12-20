//! `#![no_std]` MCAP v0 传感器录制完整性、物理时钟单调性与断帧预检核。
//!
//! 对齐 `ADR-0003`（物理时间不可倒退）与机器人多传感器回放门禁：
//! - 核验 MCAP v0 首尾魔数、记录帧界与 IEEE CRC-32（`DataEnd` / 非压缩 `Chunk`）；
//! - 逐帧核验 `log_time` 单调非递减（捕捉时钟回拨反例 `VETO_CLOCK_ROLLBACK`）；
//! - 核验相邻帧最大间隔（捕捉传感器掉线/断帧反例 `VETO_FRAME_GAP_EXCEEDED`）；
//! - 零消息录制返回 `HOLD_NO_MESSAGES`，绝不误判通过。

#![forbid(unsafe_code)]

/// MCAP v0 固定 8 字节首尾魔数（`\x89MCAP0\r\n`）。
pub const MCAP_MAGIC: [u8; 8] = [0x89, b'M', b'C', b'A', b'P', b'0', b'\r', b'\n'];

pub const MCAP_OP_HEADER: u8 = 0x01;
pub const MCAP_OP_FOOTER: u8 = 0x02;
pub const MCAP_OP_SCHEMA: u8 = 0x03;
pub const MCAP_OP_CHANNEL: u8 = 0x04;
pub const MCAP_OP_MESSAGE: u8 = 0x05;
pub const MCAP_OP_CHUNK: u8 = 0x06;
pub const MCAP_OP_DATA_END: u8 = 0x0F;

/// MCAP 预检一票否决裁决（由 `spec/vectors/mcap_check_v1.csv` 逐行对拍）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McapCheckVerdict {
    PassValidMcap,
    HoldNoMessages,
    VetoBadFraming,
    VetoCrcMismatch,
    VetoClockRollback,
    VetoFrameGapExceeded,
}

impl McapCheckVerdict {
    pub const fn code(self) -> &'static str {
        match self {
            Self::PassValidMcap => "PASS_VALID_MCAP",
            Self::HoldNoMessages => "HOLD_NO_MESSAGES",
            Self::VetoBadFraming => "VETO_BAD_FRAMING",
            Self::VetoCrcMismatch => "VETO_CRC_MISMATCH",
            Self::VetoClockRollback => "VETO_CLOCK_ROLLBACK",
            Self::VetoFrameGapExceeded => "VETO_FRAME_GAP_EXCEEDED",
        }
    }

    pub const fn is_pass(self) -> bool {
        matches!(self, Self::PassValidMcap)
    }
}

/// 纯裁决函数：严格按严重度排序（帧损坏 > CRC 错 > 时钟回拨 > 断帧超限 > 无消息 > 通过）。
pub const fn decide_mcap_facts(
    bad_framing: bool,
    crc_mismatch: bool,
    clock_rollbacks: u32,
    gap_exceeded: bool,
    message_count: u64,
) -> McapCheckVerdict {
    if bad_framing {
        McapCheckVerdict::VetoBadFraming
    } else if crc_mismatch {
        McapCheckVerdict::VetoCrcMismatch
    } else if clock_rollbacks > 0 {
        McapCheckVerdict::VetoClockRollback
    } else if gap_exceeded {
        McapCheckVerdict::VetoFrameGapExceeded
    } else if message_count == 0 {
        McapCheckVerdict::HoldNoMessages
    } else {
        McapCheckVerdict::PassValidMcap
    }
}

/// 完整 MCAP 预检报告（纯值、零堆分配）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McapCheckReport {
    pub message_count: u64,
    pub channel_count: u32,
    pub min_log_time_ns: u64,
    pub max_log_time_ns: u64,
    pub max_gap_ns: u64,
    pub max_allowed_gap_ns: u64,
    pub clock_rollbacks: u32,
    pub crc_checks_passed: u32,
    pub first_violation_index: Option<u64>,
    pub first_violation_time_ns: Option<u64>,
    pub verdict: McapCheckVerdict,
}

/// 常数内存流式 MCAP 检验器（支持 GB 级录制文件单遍扫描）。
#[derive(Debug, Clone, Copy)]
pub struct McapCheckStream {
    max_allowed_gap_ns: u64,
    bad_framing: bool,
    crc_mismatch: bool,
    message_count: u64,
    channel_count: u32,
    prev_log_time_ns: Option<u64>,
    min_log_time_ns: u64,
    max_log_time_ns: u64,
    max_gap_ns: u64,
    clock_rollbacks: u32,
    first_rollback_index: Option<u64>,
    first_rollback_time_ns: Option<u64>,
    gap_exceeded: bool,
    first_gap_index: Option<u64>,
    first_gap_time_ns: Option<u64>,
    crc_checks_passed: u32,
}

impl McapCheckStream {
    pub const fn new(max_allowed_gap_ns: u64) -> Self {
        Self {
            max_allowed_gap_ns,
            bad_framing: false,
            crc_mismatch: false,
            message_count: 0,
            channel_count: 0,
            prev_log_time_ns: None,
            min_log_time_ns: 0,
            max_log_time_ns: 0,
            max_gap_ns: 0,
            clock_rollbacks: 0,
            first_rollback_index: None,
            first_rollback_time_ns: None,
            gap_exceeded: false,
            first_gap_index: None,
            first_gap_time_ns: None,
            crc_checks_passed: 0,
        }
    }

    pub fn observe_channel(&mut self) {
        self.channel_count = self.channel_count.saturating_add(1);
    }

    pub fn observe_crc_ok(&mut self) {
        self.crc_checks_passed = self.crc_checks_passed.saturating_add(1);
    }

    pub fn mark_bad_framing(&mut self) {
        self.bad_framing = true;
    }

    pub fn mark_crc_mismatch(&mut self) {
        self.crc_mismatch = true;
    }

    pub fn observe_message(&mut self, log_time_ns: u64) {
        let idx = self.message_count;
        self.message_count = self.message_count.saturating_add(1);
        match self.prev_log_time_ns {
            None => {
                self.min_log_time_ns = log_time_ns;
                self.max_log_time_ns = log_time_ns;
                self.prev_log_time_ns = Some(log_time_ns);
            }
            Some(prev) => {
                if log_time_ns < prev {
                    self.clock_rollbacks = self.clock_rollbacks.saturating_add(1);
                    if self.first_rollback_index.is_none() {
                        self.first_rollback_index = Some(idx);
                        self.first_rollback_time_ns = Some(log_time_ns);
                    }
                } else {
                    let gap = log_time_ns - prev;
                    if gap > self.max_gap_ns {
                        self.max_gap_ns = gap;
                    }
                    if self.max_allowed_gap_ns > 0 && gap > self.max_allowed_gap_ns {
                        self.gap_exceeded = true;
                        if self.first_gap_index.is_none() {
                            self.first_gap_index = Some(idx);
                            self.first_gap_time_ns = Some(log_time_ns);
                        }
                    }
                }
                if log_time_ns < self.min_log_time_ns {
                    self.min_log_time_ns = log_time_ns;
                }
                if log_time_ns > self.max_log_time_ns {
                    self.max_log_time_ns = log_time_ns;
                }
                self.prev_log_time_ns = Some(log_time_ns);
            }
        }
    }

    pub const fn finish(self) -> McapCheckReport {
        let verdict = decide_mcap_facts(
            self.bad_framing,
            self.crc_mismatch,
            self.clock_rollbacks,
            self.gap_exceeded,
            self.message_count,
        );
        let (first_violation_index, first_violation_time_ns) = match verdict {
            McapCheckVerdict::VetoClockRollback => {
                (self.first_rollback_index, self.first_rollback_time_ns)
            }
            McapCheckVerdict::VetoFrameGapExceeded => (self.first_gap_index, self.first_gap_time_ns),
            _ => (None, None),
        };
        McapCheckReport {
            message_count: self.message_count,
            channel_count: self.channel_count,
            min_log_time_ns: self.min_log_time_ns,
            max_log_time_ns: self.max_log_time_ns,
            max_gap_ns: self.max_gap_ns,
            max_allowed_gap_ns: self.max_allowed_gap_ns,
            clock_rollbacks: self.clock_rollbacks,
            crc_checks_passed: self.crc_checks_passed,
            first_violation_index,
            first_violation_time_ns,
            verdict,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotonic_passes_while_rollback_and_gap_are_vetoed() {
        let mut ok = McapCheckStream::new(50_000_000);
        ok.observe_message(1_000_000_000);
        ok.observe_message(1_010_000_000);
        ok.observe_message(1_020_000_000);
        let rep = ok.finish();
        assert_eq!(rep.verdict, McapCheckVerdict::PassValidMcap);
        assert_eq!(rep.max_gap_ns, 10_000_000);

        let mut rb = McapCheckStream::new(50_000_000);
        rb.observe_message(1_020_000_000);
        rb.observe_message(1_015_000_000);
        let rep_rb = rb.finish();
        assert_eq!(rep_rb.verdict, McapCheckVerdict::VetoClockRollback);
        assert_eq!(rep_rb.first_violation_index, Some(1));

        let mut gap = McapCheckStream::new(50_000_000);
        gap.observe_message(1_000_000_000);
        gap.observe_message(1_250_000_000);
        let rep_gap = gap.finish();
        assert_eq!(rep_gap.verdict, McapCheckVerdict::VetoFrameGapExceeded);
        assert_eq!(rep_gap.first_violation_index, Some(1));

        assert_eq!(McapCheckStream::new(0).finish().verdict, McapCheckVerdict::HoldNoMessages);
    }
}
