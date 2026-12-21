//! `#![no_std]` USB / Type-C 硬件指纹与物理供电安全核（`Shan IO` 兼容层）。
//!
//! 将 USB Type-C / PD 3.1 的核心安全原语纳入 `simbot-core`：
//! - 硬件开发板 / 调试器 / 逻辑分析仪 / 串口桥 / 安全钥指纹映射（按 `VID:PID` 直接关联 `pin-check` 板卡）；
//! - 逐端口与逐 Hub 的总线供电预算核验（提前拦截 500 mA 饱和导致的 `dwc2` / 雷达掉电反例）；
//! - Type-C PD 3.1 / eMarker 供电契约硬否决（超过 3A 或 20V EPR 必须有 eMarker 认证且不得超过目标板耐压上限）。
//!
//! 纯 `#![no_std]`、`#![forbid(unsafe_code)]`、零堆分配、零外部依赖。

#![forbid(unsafe_code)]

/// USB 硬件设备类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsbDeviceKind {
    DevBoard,
    DebuggerProbe,
    LogicAnalyzer,
    SerialBridge,
    SensorOrActuator,
    SecurityKey,
    HostOrHub,
    Unknown,
}

impl UsbDeviceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DevBoard => "dev_board",
            Self::DebuggerProbe => "debugger_probe",
            Self::LogicAnalyzer => "logic_analyzer",
            Self::SerialBridge => "serial_bridge",
            Self::SensorOrActuator => "sensor_or_actuator",
            Self::SecurityKey => "security_key",
            Self::HostOrHub => "host_or_hub",
            Self::Unknown => "unknown",
        }
    }
}

/// 静态 USB 硬件指纹条目（`pid == None` 表示按厂商回退识别）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbHardwareFingerprint {
    pub vid: u16,
    pub pid: Option<u16>,
    pub vendor: &'static str,
    pub product_hint: &'static str,
    pub kind: UsbDeviceKind,
    pub suggested_board: Option<&'static str>,
    pub logic_mv_note: &'static str,
}

/// 内置全球高频开发板、探针、逻辑分析仪、串口桥、总线适配器与硬件安全钥指纹表。
pub const USB_FINGERPRINTS: &[UsbHardwareFingerprint] = &[
    // Espressif (Seeed XIAO ESP32-C5 / ESP32-S3 / DevKitC)
    UsbHardwareFingerprint {
        vid: 0x303a,
        pid: Some(0x1001),
        vendor: "Espressif Systems",
        product_hint: "ESP32 USB JTAG/Serial (XIAO ESP32-C5 / S3 / C3 / C6)",
        kind: UsbDeviceKind::DevBoard,
        suggested_board: Some("xiao-esp32c5"),
        logic_mv_note: "3.3V logic only (5V not tolerant)",
    },
    UsbHardwareFingerprint {
        vid: 0x303a,
        pid: Some(0x0002),
        vendor: "Espressif Systems",
        product_hint: "ESP32-S2/S3 USB OTG CDC",
        kind: UsbDeviceKind::DevBoard,
        suggested_board: Some("esp32-s3-devkitc"),
        logic_mv_note: "3.3V logic only",
    },
    UsbHardwareFingerprint {
        vid: 0x303a,
        pid: Some(0x1002),
        vendor: "Espressif Systems",
        product_hint: "ESP-Prog / Espressif USB Bridge",
        kind: UsbDeviceKind::DebuggerProbe,
        suggested_board: Some("xiao-esp32c5"),
        logic_mv_note: "3.3V JTAG/UART",
    },
    // Rockchip (HD-RK3506-EVB V1.1 / RK3566 / RK3588)
    UsbHardwareFingerprint {
        vid: 0x2207,
        pid: Some(0x0006),
        vendor: "Fuzhou Rockchip Electronics",
        product_hint: "Rockchip ADB / Composite Gadget (HD-RK3506-EVB)",
        kind: UsbDeviceKind::DevBoard,
        suggested_board: Some("hd-rk3506-evb"),
        logic_mv_note: "1.8V SARADC max / 3.3V UART-I2C-PWM; use external 5V/12V for LiDAR",
    },
    UsbHardwareFingerprint {
        vid: 0x2207,
        pid: Some(0x350a),
        vendor: "Fuzhou Rockchip Electronics",
        product_hint: "Rockchip Maskrom / Loader",
        kind: UsbDeviceKind::DevBoard,
        suggested_board: Some("hd-rk3506-evb"),
        logic_mv_note: "1.8V/3.3V mixed domains",
    },
    // STMicroelectronics (ST-Link / NUCLEO / STM32 VCP / DFU / VESC)
    UsbHardwareFingerprint {
        vid: 0x0483,
        pid: Some(0x3748),
        vendor: "STMicroelectronics",
        product_hint: "ST-LINK/V2 Debugger",
        kind: UsbDeviceKind::DebuggerProbe,
        suggested_board: Some("stm32f103c8"),
        logic_mv_note: "3.3V SWD; verify FT vs non-FT pins",
    },
    UsbHardwareFingerprint {
        vid: 0x0483,
        pid: Some(0x374b),
        vendor: "STMicroelectronics",
        product_hint: "ST-LINK/V2-1 (NUCLEO-64 / F446RE)",
        kind: UsbDeviceKind::DevBoard,
        suggested_board: Some("nucleo-f446re"),
        logic_mv_note: "3.3V IO (FT pins 5V tolerant; ADC/NRST 3.3V max)",
    },
    UsbHardwareFingerprint {
        vid: 0x0483,
        pid: Some(0x374e),
        vendor: "STMicroelectronics",
        product_hint: "STLINK-V3 / B-G431B-ESC1",
        kind: UsbDeviceKind::DebuggerProbe,
        suggested_board: Some("stm32g431cb"),
        logic_mv_note: "3.3V SWD/VCP; TIM1 requires BKIN interlock",
    },
    UsbHardwareFingerprint {
        vid: 0x0483,
        pid: Some(0x374f),
        vendor: "STMicroelectronics",
        product_hint: "STLINK-V3E Bridge",
        kind: UsbDeviceKind::DebuggerProbe,
        suggested_board: Some("nucleo-f446re"),
        logic_mv_note: "3.3V SWD/VCP",
    },
    UsbHardwareFingerprint {
        vid: 0x0483,
        pid: Some(0x5740),
        vendor: "STMicroelectronics",
        product_hint: "STM32 Virtual COM Port (VESC / STM32F405 / FOC)",
        kind: UsbDeviceKind::DevBoard,
        suggested_board: Some("stm32f405"),
        logic_mv_note: "3.3V logic; power stage requires TIM1 BKIN",
    },
    UsbHardwareFingerprint {
        vid: 0x0483,
        pid: Some(0xdf11),
        vendor: "STMicroelectronics",
        product_hint: "STM32 Bootloader (DFU mode)",
        kind: UsbDeviceKind::DevBoard,
        suggested_board: Some("stm32f405"),
        logic_mv_note: "DFU bootloader active",
    },
    // Nordic Semiconductor & SEGGER J-Link (nRF54L15-DK / nRF52 / nRF53)
    UsbHardwareFingerprint {
        vid: 0x1366,
        pid: Some(0x1051),
        vendor: "SEGGER",
        product_hint: "J-Link OB (Nordic nRF54L15-DK / nRF5340-DK)",
        kind: UsbDeviceKind::DevBoard,
        suggested_board: Some("nrf54l15-dk"),
        logic_mv_note: "1.8V default VDDIO on nRF54L15-DK (do not drive 3.3V directly)",
    },
    UsbHardwareFingerprint {
        vid: 0x1366,
        pid: Some(0x1015),
        vendor: "SEGGER",
        product_hint: "J-Link OB-SAM3U128 (Nordic DK)",
        kind: UsbDeviceKind::DebuggerProbe,
        suggested_board: Some("nrf54l15-dk"),
        logic_mv_note: "Check DK VDDIO jumper (1.8V vs 3.0V)",
    },
    UsbHardwareFingerprint {
        vid: 0x1366,
        pid: None,
        vendor: "SEGGER",
        product_hint: "J-Link SWD/JTAG Probe",
        kind: UsbDeviceKind::DebuggerProbe,
        suggested_board: None,
        logic_mv_note: "VTref-tracked SWD/JTAG",
    },
    UsbHardwareFingerprint {
        vid: 0x1915,
        pid: None,
        vendor: "Nordic Semiconductor",
        product_hint: "nRF USB Device / Bootloader",
        kind: UsbDeviceKind::DevBoard,
        suggested_board: Some("nrf54l15-dk"),
        logic_mv_note: "Verify VDDIO domain (1.8V on nRF54L15-DK)",
    },
    // Raspberry Pi (RP2040 Pico / RP2350 Pico 2 / Picoprobe)
    UsbHardwareFingerprint {
        vid: 0x2e8a,
        pid: Some(0x0003),
        vendor: "Raspberry Pi",
        product_hint: "RP2040 Boot (BOOTSEL)",
        kind: UsbDeviceKind::DevBoard,
        suggested_board: Some("rp2040-pico"),
        logic_mv_note: "3.3V logic; 8ns PIO probe capable",
    },
    UsbHardwareFingerprint {
        vid: 0x2e8a,
        pid: Some(0x000a),
        vendor: "Raspberry Pi",
        product_hint: "RP2040 Pico CDC Serial",
        kind: UsbDeviceKind::DevBoard,
        suggested_board: Some("rp2040-pico"),
        logic_mv_note: "3.3V logic",
    },
    UsbHardwareFingerprint {
        vid: 0x2e8a,
        pid: Some(0x000c),
        vendor: "Raspberry Pi",
        product_hint: "Raspberry Pi Debug Probe (CMSIS-DAP)",
        kind: UsbDeviceKind::DebuggerProbe,
        suggested_board: Some("rp2040-pico"),
        logic_mv_note: "3.3V SWD/UART probe",
    },
    UsbHardwareFingerprint {
        vid: 0x2e8a,
        pid: Some(0x000f),
        vendor: "Raspberry Pi",
        product_hint: "RP2350 Pico 2 Boot",
        kind: UsbDeviceKind::DevBoard,
        suggested_board: Some("rp2350-pico2"),
        logic_mv_note: "3.3V logic",
    },
    // Seeed Studio / Arduino / PJRC Teensy
    UsbHardwareFingerprint {
        vid: 0x2886,
        pid: None,
        vendor: "Seeed Technology",
        product_hint: "Seeed XIAO / Grove USB Device",
        kind: UsbDeviceKind::DevBoard,
        suggested_board: Some("xiao-esp32c5"),
        logic_mv_note: "3.3V logic only",
    },
    UsbHardwareFingerprint {
        vid: 0x2341,
        pid: Some(0x0043),
        vendor: "Arduino SA",
        product_hint: "Arduino Uno R3",
        kind: UsbDeviceKind::DevBoard,
        suggested_board: Some("arduino-uno-r3"),
        logic_mv_note: "5.0V logic (needs level shifter to connect 3.3V/1.8V boards)",
    },
    UsbHardwareFingerprint {
        vid: 0x16c0,
        pid: Some(0x0483),
        vendor: "PJRC",
        product_hint: "Teensy USB Serial",
        kind: UsbDeviceKind::DevBoard,
        suggested_board: Some("teensy-4.1"),
        logic_mv_note: "Strict 3.3V only (5V kills i.MX RT1062)",
    },
    // Logic Analyzers (Saleae / sigrok fx2lafw)
    UsbHardwareFingerprint {
        vid: 0x0925,
        pid: Some(0x3881),
        vendor: "Saleae / Cypress FX2",
        product_hint: "24 MHz 8-ch Logic Analyzer (sigrok fx2lafw)",
        kind: UsbDeviceKind::LogicAnalyzer,
        suggested_board: None,
        logic_mv_note: "3.3V/5V digital input probe (always export explicit Time [ns]/[s] header)",
    },
    UsbHardwareFingerprint {
        vid: 0x21a9,
        pid: None,
        vendor: "Saleae",
        product_hint: "Saleae Logic / Logic Pro Analyzer",
        kind: UsbDeviceKind::LogicAnalyzer,
        suggested_board: None,
        logic_mv_note: "Digital/analog probe; export Saleae Logic 2 CSV with Time [s]",
    },
    // Robotics / CAN / Motor Controllers / Flight Controllers
    UsbHardwareFingerprint {
        vid: 0x1d50,
        pid: Some(0x606f),
        vendor: "OpenMoko / Geschwister Schneider",
        product_hint: "gs_usb CAN / CANable Adapter",
        kind: UsbDeviceKind::SensorOrActuator,
        suggested_board: None,
        logic_mv_note: "CAN-H/CAN-L differential bus; check 120-ohm termination",
    },
    UsbHardwareFingerprint {
        vid: 0x1d50,
        pid: Some(0x6018),
        vendor: "Black Sphere Technologies",
        product_hint: "Black Magic Probe (SWD/JTAG/UART)",
        kind: UsbDeviceKind::DebuggerProbe,
        suggested_board: None,
        logic_mv_note: "Target-voltage tracked SWD",
    },
    UsbHardwareFingerprint {
        vid: 0x1209,
        pid: Some(0x0d32),
        vendor: "ODrive Robotics",
        product_hint: "ODrive Motor Controller",
        kind: UsbDeviceKind::SensorOrActuator,
        suggested_board: Some("stm32f405"),
        logic_mv_note: "High-power FOC drive; verify E-stop & regen brake resistor",
    },
    UsbHardwareFingerprint {
        vid: 0x26ac,
        pid: None,
        vendor: "3D Robotics / PX4",
        product_hint: "Pixhawk / PX4 Autopilot",
        kind: UsbDeviceKind::SensorOrActuator,
        suggested_board: None,
        logic_mv_note: "3.3V FMU logic; remove propellers before bench power",
    },
    // USB-UART Serial Bridges (FTDI / Silicon Labs / WCH / Prolific)
    UsbHardwareFingerprint {
        vid: 0x0403,
        pid: Some(0x6001),
        vendor: "FTDI",
        product_hint: "FT232R USB-UART",
        kind: UsbDeviceKind::SerialBridge,
        suggested_board: None,
        logic_mv_note: "Check VCCIO jumper (3.3V vs 5V) before connecting",
    },
    UsbHardwareFingerprint {
        vid: 0x0403,
        pid: Some(0x6010),
        vendor: "FTDI",
        product_hint: "FT2232H Dual High-Speed USB-UART/JTAG",
        kind: UsbDeviceKind::DebuggerProbe,
        suggested_board: None,
        logic_mv_note: "3.3V MPSSE/JTAG/UART",
    },
    UsbHardwareFingerprint {
        vid: 0x0403,
        pid: None,
        vendor: "FTDI",
        product_hint: "FTDI USB Serial/JTAG Bridge",
        kind: UsbDeviceKind::SerialBridge,
        suggested_board: None,
        logic_mv_note: "Verify IO voltage level jumper",
    },
    UsbHardwareFingerprint {
        vid: 0x10c4,
        pid: Some(0xea60),
        vendor: "Silicon Labs",
        product_hint: "CP2102/CP2104 USB-UART (ESP32 DevKit / LiDAR)",
        kind: UsbDeviceKind::SerialBridge,
        suggested_board: Some("esp32-devkit-v1"),
        logic_mv_note: "3.3V UART logic; external 5V needed for spinning LiDAR motors",
    },
    UsbHardwareFingerprint {
        vid: 0x10c4,
        pid: None,
        vendor: "Silicon Labs",
        product_hint: "CP210x USB-UART Bridge",
        kind: UsbDeviceKind::SerialBridge,
        suggested_board: None,
        logic_mv_note: "3.3V UART logic",
    },
    UsbHardwareFingerprint {
        vid: 0x1a86,
        pid: Some(0x7523),
        vendor: "WCH (QinHeng)",
        product_hint: "CH340/CH341 USB-UART",
        kind: UsbDeviceKind::SerialBridge,
        suggested_board: Some("esp32-devkit-v1"),
        logic_mv_note: "Verify 3.3V vs 5V IO strap",
    },
    UsbHardwareFingerprint {
        vid: 0x1a86,
        pid: Some(0x55d3),
        vendor: "WCH (QinHeng)",
        product_hint: "CH343 High-Speed USB-UART",
        kind: UsbDeviceKind::SerialBridge,
        suggested_board: None,
        logic_mv_note: "3.3V/5V tolerant UART",
    },
    UsbHardwareFingerprint {
        vid: 0x1a86,
        pid: Some(0x55d4),
        vendor: "WCH (QinHeng)",
        product_hint: "CH9102 USB-UART",
        kind: UsbDeviceKind::SerialBridge,
        suggested_board: None,
        logic_mv_note: "3.3V UART",
    },
    UsbHardwareFingerprint {
        vid: 0x1a86,
        pid: None,
        vendor: "WCH (QinHeng)",
        product_hint: "WCH USB Serial/Debug Bridge",
        kind: UsbDeviceKind::SerialBridge,
        suggested_board: None,
        logic_mv_note: "Verify IO voltage level",
    },
    // Hardware Security Keys (YubiKey 5 NFC for offline Ed25519 / FIDO2 release signing)
    UsbHardwareFingerprint {
        vid: 0x1050,
        pid: Some(0x0407),
        vendor: "Yubico",
        product_hint: "YubiKey 5 OTP+FIDO+CCID (Hardware Signing Key)",
        kind: UsbDeviceKind::SecurityKey,
        suggested_board: None,
        logic_mv_note: "Hardware Ed25519 / PIV / FIDO2 token",
    },
    UsbHardwareFingerprint {
        vid: 0x1050,
        pid: None,
        vendor: "Yubico",
        product_hint: "YubiKey Security Token",
        kind: UsbDeviceKind::SecurityKey,
        suggested_board: None,
        logic_mv_note: "Hardware security key",
    },
    // Apple / Linux Root Hubs
    UsbHardwareFingerprint {
        vid: 0x1d6b,
        pid: None,
        vendor: "Linux Foundation",
        product_hint: "Linux Root Hub",
        kind: UsbDeviceKind::HostOrHub,
        suggested_board: None,
        logic_mv_note: "Host root controller",
    },
    UsbHardwareFingerprint {
        vid: 0x05ac,
        pid: None,
        vendor: "Apple Inc.",
        product_hint: "Apple Host/Internal USB Device",
        kind: UsbDeviceKind::HostOrHub,
        suggested_board: None,
        logic_mv_note: "Host internal controller",
    },
    // Vendor fallbacks for Espressif / Rockchip / STMicro / RPi
    UsbHardwareFingerprint {
        vid: 0x303a,
        pid: None,
        vendor: "Espressif Systems",
        product_hint: "Espressif ESP32 USB Device",
        kind: UsbDeviceKind::DevBoard,
        suggested_board: Some("xiao-esp32c5"),
        logic_mv_note: "3.3V logic only",
    },
    UsbHardwareFingerprint {
        vid: 0x2207,
        pid: None,
        vendor: "Fuzhou Rockchip Electronics",
        product_hint: "Rockchip USB Device",
        kind: UsbDeviceKind::DevBoard,
        suggested_board: Some("hd-rk3506-evb"),
        logic_mv_note: "Check 1.8V vs 3.3V IO domain",
    },
    UsbHardwareFingerprint {
        vid: 0x0483,
        pid: None,
        vendor: "STMicroelectronics",
        product_hint: "STM32 USB Device",
        kind: UsbDeviceKind::DevBoard,
        suggested_board: Some("nucleo-f446re"),
        logic_mv_note: "3.3V IO",
    },
    UsbHardwareFingerprint {
        vid: 0x2e8a,
        pid: None,
        vendor: "Raspberry Pi",
        product_hint: "Raspberry Pi Silicon USB Device",
        kind: UsbDeviceKind::DevBoard,
        suggested_board: Some("rp2040-pico"),
        logic_mv_note: "3.3V IO",
    },
];

/// 先查精确 `VID:PID`，未命中再按 `VID` 回退匹配。
pub fn lookup_usb_fingerprint(vid: u16, pid: u16) -> Option<&'static UsbHardwareFingerprint> {
    if let Some(exact) = USB_FINGERPRINTS
        .iter()
        .find(|f| f.vid == vid && f.pid == Some(pid))
    {
        return Some(exact);
    }
    USB_FINGERPRINTS
        .iter()
        .find(|f| f.vid == vid && f.pid.is_none())
}

/// 单端口 / 集线器总线供电预算裁决。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsbPowerVerdict {
    PassHeadroom,
    WarnSaturated,
    VetoOvercurrent,
    UnknownBudget,
}

impl UsbPowerVerdict {
    pub const fn code(self) -> &'static str {
        match self {
            Self::PassHeadroom => "PASS_USB_POWER_HEADROOM",
            Self::WarnSaturated => "WARN_USB_POWER_SATURATED",
            Self::VetoOvercurrent => "VETO_USB_OVERCURRENT",
            Self::UnknownBudget => "UNKNOWN_USB_POWER_BUDGET",
        }
    }
}

/// 核验单口或 Hub 下挂设备的总线供电余量（防 500 mA 饱和导致 OTG/雷达掉电）。
pub const fn evaluate_usb_power_budget(
    bus_available_ma: u32,
    requested_ma: u32,
    extra_ma: u32,
) -> UsbPowerVerdict {
    if bus_available_ma == 0 {
        return UsbPowerVerdict::UnknownBudget;
    }
    let total = requested_ma.saturating_add(extra_ma);
    if total > bus_available_ma {
        UsbPowerVerdict::VetoOvercurrent
    } else if total.saturating_mul(10) >= bus_available_ma.saturating_mul(9) {
        UsbPowerVerdict::WarnSaturated
    } else {
        UsbPowerVerdict::PassHeadroom
    }
}

/// USB Type-C / PD 3.1 供电协商契约核验输入。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypecPdContract {
    pub negotiated_mv: u32,
    pub negotiated_ma: u32,
    pub cable_max_mv: u32,
    pub cable_max_ma: u32,
    pub emarker_present: bool,
    pub target_max_mv: u32,
}

/// USB Type-C / PD 3.1 安全裁决（与 `Shan IO` 冷插协商与线缆传感器对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypecPdVerdict {
    PassColdSafe5v,
    PassNegotiatedPd,
    VetoTargetRatingUnknown,
    VetoTargetOvervoltage,
    VetoMissingEmarkerForHighPower,
    VetoCableCurrentExceeded,
    VetoCableVoltageExceeded,
}

impl TypecPdVerdict {
    pub const fn code(self) -> &'static str {
        match self {
            Self::PassColdSafe5v => "PASS_TYPEC_COLD_SAFE_5V",
            Self::PassNegotiatedPd => "PASS_TYPEC_PD_NEGOTIATED",
            Self::VetoTargetRatingUnknown => "VETO_TYPEC_TARGET_RATING_UNKNOWN",
            Self::VetoTargetOvervoltage => "VETO_TYPEC_TARGET_OVERVOLTAGE",
            Self::VetoMissingEmarkerForHighPower => "VETO_TYPEC_MISSING_EMARKER",
            Self::VetoCableCurrentExceeded => "VETO_TYPEC_CABLE_OVERCURRENT",
            Self::VetoCableVoltageExceeded => "VETO_TYPEC_CABLE_OVERVOLTAGE",
        }
    }

    pub const fn is_pass(self) -> bool {
        matches!(self, Self::PassColdSafe5v | Self::PassNegotiatedPd)
    }
}

/// USB PD 3.1 硬不变量核验：
/// 1. 协商电压 > 5.5V 时必须显式声明目标设备耐压上限（`target_max_mv > 0`），禁止缺省放行；
/// 2. 协商电压绝不可高于目标设备耐压上限；
/// 3. 电流 > 3A 或电压 > 20V (EPR) 必须检测到线缆 eMarker；
/// 4. 协商电流与电压绝不可超出线缆额定上限。
pub const fn evaluate_typec_pd_contract(c: TypecPdContract) -> TypecPdVerdict {
    if c.negotiated_mv > 5_500 && c.target_max_mv == 0 {
        return TypecPdVerdict::VetoTargetRatingUnknown;
    }
    if c.target_max_mv > 0 && c.negotiated_mv > c.target_max_mv {
        return TypecPdVerdict::VetoTargetOvervoltage;
    }
    if (c.negotiated_ma > 3_000 || c.negotiated_mv > 20_000) && !c.emarker_present {
        return TypecPdVerdict::VetoMissingEmarkerForHighPower;
    }
    if c.cable_max_mv > 0 && c.negotiated_mv > c.cable_max_mv {
        return TypecPdVerdict::VetoCableVoltageExceeded;
    }
    if c.cable_max_ma > 0 && c.negotiated_ma > c.cable_max_ma {
        return TypecPdVerdict::VetoCableCurrentExceeded;
    }
    if c.negotiated_mv <= 5_500 && c.negotiated_ma <= 3_000 {
        TypecPdVerdict::PassColdSafe5v
    } else {
        TypecPdVerdict::PassNegotiatedPd
    }
}

/// USB Type-C 线缆综合等级（一眼区分 1 元纯充电线 vs 10 元 USB2 60W vs Apple 240W 充电线 vs 100+ 元雷电 4 全功能线）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypecCableTier {
    Tier0ChargeOnly,
    Tier1Usb2Spr60w,
    Tier2Usb2HighPowerEmarker,
    Tier3Usb3DpFullFeature,
    Tier4Usb4ThunderboltPro,
}

impl TypecCableTier {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Tier0ChargeOnly => "TIER_0_CHARGE_ONLY",
            Self::Tier1Usb2Spr60w => "TIER_1_USB2_60W",
            Self::Tier2Usb2HighPowerEmarker => "TIER_2_USB2_100W_240W_EMARKER",
            Self::Tier3Usb3DpFullFeature => "TIER_3_USB3_DP_FULL_FEATURE",
            Self::Tier4Usb4ThunderboltPro => "TIER_4_USB4_THUNDERBOLT_PRO",
        }
    }

    pub const fn summary(self) -> &'static str {
        match self {
            Self::Tier0ChargeOnly => "Charge-only cable (NO data lines; devboards will appear dead)",
            Self::Tier1Usb2Spr60w => "Basic USB 2.0 480 Mbps / 60W (3A) cable (OK for UART/flash, no DP/Thunderbolt)",
            Self::Tier2Usb2HighPowerEmarker => "High-power eMarker charge cable (100W/240W EPR, USB 2.0 480 Mbps only — e.g. Apple 240W woven charge cable)",
            Self::Tier3Usb3DpFullFeature => "Full-feature USB 3.2 (5-20 Gbps) + DisplayPort Alt Mode cable",
            Self::Tier4Usb4ThunderboltPro => "Flagship USB4 / Thunderbolt 4 (40-80 Gbps) + DP Alt Mode + high-power eMarker cable",
        }
    }
}

/// 按 USB PD 3.1 Rev 2.0（Table 6-32 / 6-38 / 6-42）解码出的 eMarker 线缆完整能力报告。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypecCableVdoReport {
    pub id_header_vdo: u32,
    pub cable_vdo1: u32,
    pub vendor_id: u16,
    pub vendor_name: &'static str,
    pub is_active_cable: bool,
    pub modal_operation_alt_mode: bool,
    pub max_speed_gbps_x10: u16,
    pub speed_label: &'static str,
    pub max_current_ma: u32,
    pub max_voltage_mv: u32,
    pub max_power_w: u32,
    pub epr_capable: bool,
    pub dp_alt_capable: bool,
    pub thunderbolt_usb4_capable: bool,
    pub tier: TypecCableTier,
}

pub const fn lookup_cable_vendor(vid: u16) -> &'static str {
    match vid {
        0x05ac => "Apple Inc.",
        0x291a => "Anker",
        0x050d => "Belkin",
        0x2084 => "Cable Matters",
        0x2230 => "Plugable",
        0x2188 => "CalDigit",
        0x8087 => "Intel (Thunderbolt)",
        0x04b4 => "Infineon / Cypress",
        0x18d1 => "Google",
        0x17ef => "Lenovo",
        0x413c => "Dell",
        0x2b89 => "UGREEN / eMarker",
        _ => "Unknown USB-IF Vendor",
    }
}

/// 精确解码 USB PD 3.1 线缆 eMarker `ID Header VDO` + `Passive/Active Cable VDO 1`。
pub const fn decode_typec_cable_vdo(id_header_vdo: u32, cable_vdo1: u32) -> TypecCableVdoReport {
    let vendor_id = (id_header_vdo & 0xFFFF) as u16;
    let prod_type = (id_header_vdo >> 27) & 0x7;
    let is_active_cable = prod_type == 4;
    let modal_operation_alt_mode = ((id_header_vdo >> 26) & 1) != 0;

    let speed_code = cable_vdo1 & 0x7;
    let (max_speed_gbps_x10, speed_label) = match speed_code {
        0 => (5, "USB 2.0 Only (480 Mbps)"),
        1 => (50, "USB 3.2 Gen1 (5 Gbps)"),
        2 => (200, "USB 3.2 / USB4 Gen2 (10-20 Gbps)"),
        3 => (400, "USB4 / Thunderbolt 4 Gen3 (40 Gbps)"),
        4 => (800, "USB4 Gen4 (80 Gbps)"),
        _ => (0, "Reserved / Unknown speed"),
    };

    let cur_code = (cable_vdo1 >> 5) & 0x3;
    let max_current_ma = match cur_code {
        2 => 5_000,
        _ => 3_000,
    };

    let volt_code = (cable_vdo1 >> 9) & 0x3;
    let (max_voltage_mv, nominal_v) = match volt_code {
        1 => (30_000, 28),
        2 => (40_000, 36),
        3 => (50_000, 48),
        _ => (20_000, 20),
    };
    let epr_capable = volt_code >= 1 || ((cable_vdo1 >> 13) & 1) != 0;
    let max_power_w = nominal_v * (max_current_ma / 1000);
    let dp_alt_capable = speed_code >= 1;
    let thunderbolt_usb4_capable = speed_code >= 3 || (speed_code >= 2 && modal_operation_alt_mode);

    let tier = if speed_code >= 3 {
        TypecCableTier::Tier4Usb4ThunderboltPro
    } else if speed_code >= 1 {
        TypecCableTier::Tier3Usb3DpFullFeature
    } else if max_current_ma >= 5_000 || epr_capable {
        TypecCableTier::Tier2Usb2HighPowerEmarker
    } else {
        TypecCableTier::Tier1Usb2Spr60w
    };

    TypecCableVdoReport {
        id_header_vdo,
        cable_vdo1,
        vendor_id,
        vendor_name: lookup_cable_vendor(vendor_id),
        is_active_cable,
        modal_operation_alt_mode,
        max_speed_gbps_x10,
        speed_label,
        max_current_ma,
        max_voltage_mv,
        max_power_w,
        epr_capable,
        dp_alt_capable,
        thunderbolt_usb4_capable,
        tier,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_identify_xiao_c5_rk3506_stlink_nrf_and_yubikey() {
        let c5 = lookup_usb_fingerprint(0x303a, 0x1001).unwrap();
        assert_eq!(c5.kind, UsbDeviceKind::DevBoard);
        assert_eq!(c5.suggested_board, Some("xiao-esp32c5"));

        let rk = lookup_usb_fingerprint(0x2207, 0x0006).unwrap();
        assert_eq!(rk.suggested_board, Some("hd-rk3506-evb"));

        let nrf = lookup_usb_fingerprint(0x1366, 0x1051).unwrap();
        assert_eq!(nrf.suggested_board, Some("nrf54l15-dk"));

        let yk = lookup_usb_fingerprint(0x1050, 0x0407).unwrap();
        assert_eq!(yk.kind, UsbDeviceKind::SecurityKey);

        assert!(lookup_usb_fingerprint(0xdead, 0xbeef).is_none());
    }

    #[test]
    fn usb_power_budget_catches_500ma_saturation_and_overcurrent() {
        assert_eq!(evaluate_usb_power_budget(500, 100, 0), UsbPowerVerdict::PassHeadroom);
        assert_eq!(evaluate_usb_power_budget(500, 500, 0), UsbPowerVerdict::WarnSaturated);
        assert_eq!(evaluate_usb_power_budget(500, 500, 100), UsbPowerVerdict::VetoOvercurrent);
        assert_eq!(evaluate_usb_power_budget(0, 500, 0), UsbPowerVerdict::UnknownBudget);
    }

    #[test]
    fn typec_pd_contract_enforces_emarker_and_target_voltage_ceiling() {
        let cold = TypecPdContract {
            negotiated_mv: 5_000,
            negotiated_ma: 1_500,
            cable_max_mv: 20_000,
            cable_max_ma: 3_000,
            emarker_present: false,
            target_max_mv: 5_500,
        };
        assert_eq!(evaluate_typec_pd_contract(cold), TypecPdVerdict::PassColdSafe5v);

        let missing_emarker_5a = TypecPdContract {
            negotiated_mv: 20_000,
            negotiated_ma: 5_000,
            cable_max_mv: 20_000,
            cable_max_ma: 5_000,
            emarker_present: false,
            target_max_mv: 24_000,
        };
        assert_eq!(
            evaluate_typec_pd_contract(missing_emarker_5a),
            TypecPdVerdict::VetoMissingEmarkerForHighPower
        );

        let missing_emarker_epr = TypecPdContract {
            negotiated_mv: 28_000,
            negotiated_ma: 3_000,
            cable_max_mv: 48_000,
            cable_max_ma: 5_000,
            emarker_present: false,
            target_max_mv: 48_000,
        };
        assert_eq!(
            evaluate_typec_pd_contract(missing_emarker_epr),
            TypecPdVerdict::VetoMissingEmarkerForHighPower
        );

        let over_target = TypecPdContract {
            negotiated_mv: 20_000,
            negotiated_ma: 2_000,
            cable_max_mv: 20_000,
            cable_max_ma: 3_000,
            emarker_present: true,
            target_max_mv: 5_500,
        };
        assert_eq!(
            evaluate_typec_pd_contract(over_target),
            TypecPdVerdict::VetoTargetOvervoltage
        );

        let epr_ok = TypecPdContract {
            negotiated_mv: 48_000,
            negotiated_ma: 5_000,
            cable_max_mv: 48_000,
            cable_max_ma: 5_000,
            emarker_present: true,
            target_max_mv: 48_000,
        };
        assert_eq!(evaluate_typec_pd_contract(epr_ok), TypecPdVerdict::PassNegotiatedPd);
    }

    #[test]
    fn decodes_apple_240w_usb2_charge_cable_vs_thunderbolt4_pro_cable_vdos() {
        // Apple 240W Woven Charge Cable: Passive (prod_type=3), VID=0x05ac, speed=0 (USB2), 5A (cur=2), 50V EPR (volt=3)
        let id_hdr = (3u32 << 27) | 0x05ac;
        let vdo_240w_usb2 = (3u32 << 9) | (2u32 << 5);
        let r1 = decode_typec_cable_vdo(id_hdr, vdo_240w_usb2);
        assert_eq!(r1.vendor_name, "Apple Inc.");
        assert_eq!(r1.max_power_w, 240);
        assert!(r1.epr_capable);
        assert!(!r1.dp_alt_capable);
        assert_eq!(r1.tier, TypecCableTier::Tier2Usb2HighPowerEmarker);

        // Apple Thunderbolt 4 Pro Cable: Active (prod_type=4), Modal=1, VID=0x05ac, speed=3 (40Gbps), 5A, 50V EPR
        let id_hdr_tb4 = (4u32 << 27) | (1u32 << 26) | 0x05ac;
        let vdo_tb4 = (3u32 << 9) | (2u32 << 5) | 3u32;
        let r2 = decode_typec_cable_vdo(id_hdr_tb4, vdo_tb4);
        assert!(r2.is_active_cable);
        assert!(r2.dp_alt_capable);
        assert!(r2.thunderbolt_usb4_capable);
        assert_eq!(r2.max_power_w, 240);
        assert_eq!(r2.tier, TypecCableTier::Tier4Usb4ThunderboltPro);
    }
}
