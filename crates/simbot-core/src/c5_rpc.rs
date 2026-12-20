//! `#![no_std]` XIAO-C5 统一状态归约核与 `simbot-c5-rpc/1` 行协议。
//!
//! 同一份纯函数 `reduce_c5(state, event) -> (state, effect)` 零修改编译到：
//! 1. XIAO ESP32-C5 芯片（`riscv32imac-unknown-none-elf`）
//! 2. 浏览器数字孪生（`wasm32-unknown-unknown`）
//! 3. `simbot` CLI 与 Barn 离线回放
//!
//! 传输无关（一件事一个做法）：Wi-Fi HTTP/SSE、USB Web Serial、BLE NUS 三通道搬运同一组
//! `simbot-c5-rpc/1` 动词；OLED 默认只展示 1 屏安静状态，仅在认领、告警或抓波结果时浮现 1 张卡片。

#![forbid(unsafe_code)]

use crate::pio_probe::PioProbeVerdict;

/// 唯一行协议标识（Wi-Fi / USB Web Serial / BLE NUS 共用）。
pub const C5_RPC_PROTOCOL: &str = "simbot-c5-rpc/1";

/// 传输通道来源（仅用于观测与防冲突，不改变业务语义）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum C5Transport {
    WifiHttp = 1,
    UsbSerial = 2,
    BleNus = 3,
}

/// 6 类精简统一 RPC 动词（替代旧版 45 条散乱路由）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum C5RpcVerb {
    Ping,
    Status,
    WifiScan,
    WifiSet,
    ProbeRun,
    CardAck,
}

impl C5RpcVerb {
    pub fn parse(verb: &str) -> Option<Self> {
        if verb.eq_ignore_ascii_case("ping") {
            Some(Self::Ping)
        } else if verb.eq_ignore_ascii_case("status") || verb.eq_ignore_ascii_case("capabilities") {
            Some(Self::Status)
        } else if verb.eq_ignore_ascii_case("wifi.scan") {
            Some(Self::WifiScan)
        } else if verb.eq_ignore_ascii_case("wifi.set") {
            Some(Self::WifiSet)
        } else if verb.eq_ignore_ascii_case("probe.run") || verb.eq_ignore_ascii_case("probe.capture") {
            Some(Self::ProbeRun)
        } else if verb.eq_ignore_ascii_case("card.ack") || verb.eq_ignore_ascii_case("card.dismiss") {
            Some(Self::CardAck)
        } else {
            None
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Ping => "ping",
            Self::Status => "status",
            Self::WifiScan => "wifi.scan",
            Self::WifiSet => "wifi.set",
            Self::ProbeRun => "probe.run",
            Self::CardAck => "card.ack",
        }
    }
}

/// 善意 UI OLED 画面：默认安静 1 屏，按需浮现单卡（无多页轮播抢屏）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum C5OledView {
    /// 安静 1 行状态（正常待机 / 已连接）
    CalmHome = 0,
    /// 未配网或未认领：展示二维码认领卡
    ClaimQr = 1,
    /// 优先级告警卡（高危/巡检失败/低电浮压）
    AlertCard = 2,
    /// 口袋 PWM 抓波结论卡（PASS / VETO + 首错 ns）
    ProbeVerdictCard = 3,
}

/// RPC 明确拒绝原因（绝不静默吞错）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum C5RpcReject {
    UnknownVerb = 1,
    /// AP 已有手机连入时禁止阻塞扫描 Wi-Fi，避免踢掉配网客户端
    ApClientBusy = 2,
    ProbeAlreadyRunning = 3,
    NoActiveCard = 4,
}

impl C5RpcReject {
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownVerb => "unknown_verb",
            Self::ApClientBusy => "ap_client_busy_scan_deferred",
            Self::ProbeAlreadyRunning => "probe_already_running",
            Self::NoActiveCard => "no_active_card",
        }
    }
}

/// XIAO-C5 确定性全量状态（零堆分配、`Copy`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct C5State {
    pub wifi_connected: bool,
    pub claimed: bool,
    pub ap_clients: u8,
    pub vbat_mv: u16,
    pub rssi_dbm: i16,
    pub probe_busy: bool,
    pub active_alert_code: u16,
    pub last_probe_verdict: Option<PioProbeVerdict>,
    pub last_probe_first_violation_ns: Option<u32>,
    pub oled_view: C5OledView,
    pub seq: u32,
}

impl C5State {
    pub const fn boot_unclaimed() -> Self {
        Self {
            wifi_connected: false,
            claimed: false,
            ap_clients: 0,
            vbat_mv: 0,
            rssi_dbm: 0,
            probe_busy: false,
            active_alert_code: 0,
            last_probe_verdict: None,
            last_probe_first_violation_ns: None,
            oled_view: C5OledView::ClaimQr,
            seq: 0,
        }
    }

    pub const fn calm_connected(vbat_mv: u16, rssi_dbm: i16) -> Self {
        Self {
            wifi_connected: true,
            claimed: true,
            ap_clients: 0,
            vbat_mv,
            rssi_dbm,
            probe_busy: false,
            active_alert_code: 0,
            last_probe_verdict: None,
            last_probe_first_violation_ns: None,
            oled_view: C5OledView::CalmHome,
            seq: 0,
        }
    }
}

/// 驱动状态机的外部事件（来自任意传输通道、云端推送或硬件采样）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum C5Event {
    Rpc { transport: C5Transport, verb: C5RpcVerb },
    ApClientsChanged(u8),
    WifiLinkChanged { connected: bool, rssi_dbm: i16 },
    ClaimConfirmed,
    BatteryUpdated(u16),
    CloudAlertPushed { alert_code: u16 },
    ProbeCompleted { verdict: PioProbeVerdict, first_violation_ns: Option<u32> },
    ButtonShortPress,
}

/// 归约产生的纯副作用指令（由芯片 HAL、WASM 渲染器或测试桩执行）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum C5Effect {
    None,
    ReplyOk { transport: C5Transport, verb: C5RpcVerb },
    ReplyReject { transport: C5Transport, reason: C5RpcReject },
    StartAsyncWifiScan { transport: C5Transport },
    ApplyWifiCredentials { transport: C5Transport },
    StartPwmProbeCapture { transport: C5Transport },
    RedrawOled(C5OledView),
}

/// 唯一纯归约函数：`reduce_c5(state, event) -> (next_state, effect)`。
pub const fn reduce_c5(mut state: C5State, event: C5Event) -> (C5State, C5Effect) {
    state.seq = state.seq.wrapping_add(1);
    match event {
        C5Event::ApClientsChanged(n) => {
            state.ap_clients = n;
            (state, C5Effect::None)
        }
        C5Event::WifiLinkChanged { connected, rssi_dbm } => {
            state.wifi_connected = connected;
            state.rssi_dbm = rssi_dbm;
            let next_view = derive_idle_view(&state);
            let changed = next_view as u8 != state.oled_view as u8;
            state.oled_view = next_view;
            (
                state,
                if changed { C5Effect::RedrawOled(next_view) } else { C5Effect::None },
            )
        }
        C5Event::ClaimConfirmed => {
            state.claimed = true;
            let next_view = derive_idle_view(&state);
            state.oled_view = next_view;
            (state, C5Effect::RedrawOled(next_view))
        }
        C5Event::BatteryUpdated(mv) => {
            state.vbat_mv = mv;
            (state, C5Effect::None)
        }
        C5Event::CloudAlertPushed { alert_code } => {
            state.active_alert_code = alert_code;
            let next_view = if alert_code != 0 {
                C5OledView::AlertCard
            } else {
                derive_idle_view(&state)
            };
            state.oled_view = next_view;
            (state, C5Effect::RedrawOled(next_view))
        }
        C5Event::ProbeCompleted { verdict, first_violation_ns } => {
            state.probe_busy = false;
            state.last_probe_verdict = Some(verdict);
            state.last_probe_first_violation_ns = first_violation_ns;
            state.oled_view = C5OledView::ProbeVerdictCard;
            (state, C5Effect::RedrawOled(C5OledView::ProbeVerdictCard))
        }
        C5Event::ButtonShortPress => {
            if state.active_alert_code != 0 || matches!(state.oled_view, C5OledView::ProbeVerdictCard) {
                state.active_alert_code = 0;
                let next_view = derive_idle_view(&state);
                state.oled_view = next_view;
                (state, C5Effect::RedrawOled(next_view))
            } else {
                (state, C5Effect::None)
            }
        }
        C5Event::Rpc { transport, verb } => match verb {
            C5RpcVerb::Ping | C5RpcVerb::Status => {
                (state, C5Effect::ReplyOk { transport, verb })
            }
            C5RpcVerb::WifiScan => {
                if state.ap_clients > 0 {
                    (
                        state,
                        C5Effect::ReplyReject {
                            transport,
                            reason: C5RpcReject::ApClientBusy,
                        },
                    )
                } else {
                    (state, C5Effect::StartAsyncWifiScan { transport })
                }
            }
            C5RpcVerb::WifiSet => (state, C5Effect::ApplyWifiCredentials { transport }),
            C5RpcVerb::ProbeRun => {
                if state.probe_busy {
                    (
                        state,
                        C5Effect::ReplyReject {
                            transport,
                            reason: C5RpcReject::ProbeAlreadyRunning,
                        },
                    )
                } else {
                    state.probe_busy = true;
                    (state, C5Effect::StartPwmProbeCapture { transport })
                }
            }
            C5RpcVerb::CardAck => {
                if state.active_alert_code == 0 && !matches!(state.oled_view, C5OledView::ProbeVerdictCard) {
                    (
                        state,
                        C5Effect::ReplyReject {
                            transport,
                            reason: C5RpcReject::NoActiveCard,
                        },
                    )
                } else {
                    state.active_alert_code = 0;
                    state.oled_view = derive_idle_view(&state);
                    (state, C5Effect::ReplyOk { transport, verb })
                }
            }
        },
    }
}

const fn derive_idle_view(state: &C5State) -> C5OledView {
    if state.active_alert_code != 0 {
        C5OledView::AlertCard
    } else if !state.claimed || !state.wifi_connected {
        C5OledView::ClaimQr
    } else {
        C5OledView::CalmHome
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ap_client_blocks_wifi_scan_and_same_rpc_works_across_transports() {
        let s0 = C5State::boot_unclaimed();
        assert_eq!(s0.oled_view, C5OledView::ClaimQr);

        let (s1, _) = reduce_c5(s0, C5Event::ApClientsChanged(1));
        let (s2, eff) = reduce_c5(
            s1,
            C5Event::Rpc {
                transport: C5Transport::WifiHttp,
                verb: C5RpcVerb::WifiScan,
            },
        );
        assert_eq!(
            eff,
            C5Effect::ReplyReject {
                transport: C5Transport::WifiHttp,
                reason: C5RpcReject::ApClientBusy,
            }
        );

        let (s3, _) = reduce_c5(s2, C5Event::ApClientsChanged(0));
        let (_, eff_usb) = reduce_c5(
            s3,
            C5Event::Rpc {
                transport: C5Transport::UsbSerial,
                verb: C5RpcVerb::WifiScan,
            },
        );
        assert_eq!(
            eff_usb,
            C5Effect::StartAsyncWifiScan {
                transport: C5Transport::UsbSerial,
            }
        );
    }

    #[test]
    fn calm_home_only_interrupts_for_alert_or_probe_and_returns_on_ack() {
        let s0 = C5State::calm_connected(4100, -52);
        assert_eq!(s0.oled_view, C5OledView::CalmHome);

        let (s1, eff_run) = reduce_c5(
            s0,
            C5Event::Rpc {
                transport: C5Transport::BleNus,
                verb: C5RpcVerb::ProbeRun,
            },
        );
        assert_eq!(
            eff_run,
            C5Effect::StartPwmProbeCapture {
                transport: C5Transport::BleNus
            }
        );
        assert!(s1.probe_busy);

        let (s2, eff_done) = reduce_c5(
            s1,
            C5Event::ProbeCompleted {
                verdict: PioProbeVerdict::VetoDeadbandTooShort { min_deadband_ns: 200 },
                first_violation_ns: Some(1200),
            },
        );
        assert!(!s2.probe_busy);
        assert_eq!(eff_done, C5Effect::RedrawOled(C5OledView::ProbeVerdictCard));
        assert_eq!(s2.last_probe_first_violation_ns, Some(1200));

        let (s3, eff_ack) = reduce_c5(
            s2,
            C5Event::Rpc {
                transport: C5Transport::WifiHttp,
                verb: C5RpcVerb::CardAck,
            },
        );
        assert_eq!(
            eff_ack,
            C5Effect::ReplyOk {
                transport: C5Transport::WifiHttp,
                verb: C5RpcVerb::CardAck
            }
        );
        assert_eq!(s3.oled_view, C5OledView::CalmHome);
    }
}
