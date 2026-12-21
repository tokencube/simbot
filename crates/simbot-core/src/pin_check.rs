//! `#![no_std]` 板级引脚防烧与接线安全核（Benevolent IO A3 自持门禁的板级实例化）。
//!
//! 解决硬件工程师与 Agent 最常见的烧板事故：
//! - 5V 信号灌入 3.3V-only 引脚（如 Seeed XIAO ESP32-C5 全脚 3.3V 上限、STM32F103 ADC 脚非 FT）
//! - 同一物理引脚重复接线冲突
//! - 模拟 ADC / 互补半桥 PWM / 硬件刹车 `BKIN` 接到不支持该能力的引脚
//! - ESP32-C5 启动 Strapping 脚被外部强上下拉导致启动锁死
//! - 功率半桥声明了互补 PWM 却缺失硬件 `BKIN` 刹断引脚
//!
//! 纯 `#![no_std]`、`#![forbid(unsafe_code)]`、零堆分配、独立一票否决（禁止平均分抵消）。

#![forbid(unsafe_code)]

/// 引脚能力位掩码。
pub const CAP_GPIO: u16 = 1 << 0;
pub const CAP_ADC: u16 = 1 << 1;
pub const CAP_PWM: u16 = 1 << 2;
pub const CAP_I2C: u16 = 1 << 3;
pub const CAP_UART: u16 = 1 << 4;
pub const CAP_SPI: u16 = 1 << 5;
pub const CAP_BRIDGE_H: u16 = 1 << 6;
pub const CAP_BRIDGE_L: u16 = 1 << 7;
pub const CAP_BKIN: u16 = 1 << 8;
pub const CAP_LP_IO: u16 = 1 << 9;
pub const CAP_STRAPPING: u16 = 1 << 10;
pub const CAP_RESERVED_BUS: u16 = 1 << 11;
/// 引脚仅支持输入（如经典 ESP32 GPIO34–39、低功耗传感中断/检测输入脚），拒绝任何输出/PWM/桥臂角色。
pub const CAP_INPUT_ONLY: u16 = 1 << 12;

/// 支持的内置开发板安全表（16 块全球公开经典开发板，覆盖 1.8V / 3.3V / 5V 混压与电机控制）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoardProfile {
    XiaoEsp32C5,
    XiaoEsp32S3,
    Esp32S3DevkitC,
    Esp32DevkitV1,
    Stm32F103C8,
    Stm32F405,
    Stm32G431Cb,
    NucleoF446Re,
    Rp2040Pico,
    Rp2350Pico2,
    ArduinoUnoR3,
    Teensy41,
    Rpi4B,
    JetsonOrinNano,
    HdRk3506Evb,
    Nrf54L15Dk,
}

impl BoardProfile {
    /// 返回全部内置开发板清单（供 `--list-boards` 与跨端枚举统一消费）。
    pub const fn all() -> &'static [Self] {
        &[
            Self::XiaoEsp32C5,
            Self::XiaoEsp32S3,
            Self::Esp32S3DevkitC,
            Self::Esp32DevkitV1,
            Self::Stm32F103C8,
            Self::Stm32F405,
            Self::Stm32G431Cb,
            Self::NucleoF446Re,
            Self::Rp2040Pico,
            Self::Rp2350Pico2,
            Self::ArduinoUnoR3,
            Self::Teensy41,
            Self::Rpi4B,
            Self::JetsonOrinNano,
            Self::HdRk3506Evb,
            Self::Nrf54L15Dk,
        ]
    }

    pub fn parse(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("xiao-esp32c5")
            || name.eq_ignore_ascii_case("xiao_esp32c5")
            || name.eq_ignore_ascii_case("xiao-esp32-c5")
            || name.eq_ignore_ascii_case("xiao_esp32_c5")
        {
            Some(Self::XiaoEsp32C5)
        } else if name.eq_ignore_ascii_case("xiao-esp32s3")
            || name.eq_ignore_ascii_case("xiao_esp32s3")
            || name.eq_ignore_ascii_case("xiao-esp32-s3")
            || name.eq_ignore_ascii_case("xiao_esp32_s3")
        {
            Some(Self::XiaoEsp32S3)
        } else if name.eq_ignore_ascii_case("esp32-s3-devkitc")
            || name.eq_ignore_ascii_case("esp32-s3-devkitc-1")
            || name.eq_ignore_ascii_case("esp32s3")
        {
            Some(Self::Esp32S3DevkitC)
        } else if name.eq_ignore_ascii_case("esp32-devkit-v1")
            || name.eq_ignore_ascii_case("esp32-wroom-32")
            || name.eq_ignore_ascii_case("esp32")
        {
            Some(Self::Esp32DevkitV1)
        } else if name.eq_ignore_ascii_case("stm32f103c8")
            || name.eq_ignore_ascii_case("stm32f103")
            || name.eq_ignore_ascii_case("bluepill")
            || name.eq_ignore_ascii_case("hoverboard-stm32f103")
        {
            Some(Self::Stm32F103C8)
        } else if name.eq_ignore_ascii_case("stm32f405")
            || name.eq_ignore_ascii_case("stm32f405rg")
            || name.eq_ignore_ascii_case("vesc-stm32f405")
            || name.eq_ignore_ascii_case("odrive-stm32f405")
        {
            Some(Self::Stm32F405)
        } else if name.eq_ignore_ascii_case("stm32g431cb")
            || name.eq_ignore_ascii_case("stm32g431")
            || name.eq_ignore_ascii_case("b-g431b-esc1")
        {
            Some(Self::Stm32G431Cb)
        } else if name.eq_ignore_ascii_case("nucleo-f446re")
            || name.eq_ignore_ascii_case("stm32f446re")
            || name.eq_ignore_ascii_case("nucleo-64")
        {
            Some(Self::NucleoF446Re)
        } else if name.eq_ignore_ascii_case("rp2040-pico")
            || name.eq_ignore_ascii_case("pico")
            || name.eq_ignore_ascii_case("rp2040")
        {
            Some(Self::Rp2040Pico)
        } else if name.eq_ignore_ascii_case("rp2350-pico2")
            || name.eq_ignore_ascii_case("pico2")
            || name.eq_ignore_ascii_case("pico-2")
            || name.eq_ignore_ascii_case("rp2350")
        {
            Some(Self::Rp2350Pico2)
        } else if name.eq_ignore_ascii_case("arduino-uno-r3")
            || name.eq_ignore_ascii_case("uno-r3")
            || name.eq_ignore_ascii_case("arduino-uno")
        {
            Some(Self::ArduinoUnoR3)
        } else if name.eq_ignore_ascii_case("teensy-4.1")
            || name.eq_ignore_ascii_case("teensy41")
            || name.eq_ignore_ascii_case("teensy-4.0")
        {
            Some(Self::Teensy41)
        } else if name.eq_ignore_ascii_case("rpi-4b")
            || name.eq_ignore_ascii_case("pi-4b")
            || name.eq_ignore_ascii_case("raspberry-pi-4b")
            || name.eq_ignore_ascii_case("rpi-5")
        {
            Some(Self::Rpi4B)
        } else if name.eq_ignore_ascii_case("jetson-orin-nano")
            || name.eq_ignore_ascii_case("orin-nano")
        {
            Some(Self::JetsonOrinNano)
        } else if name.eq_ignore_ascii_case("hd-rk3506-evb")
            || name.eq_ignore_ascii_case("hd-rk3506-evb-v1")
            || name.eq_ignore_ascii_case("hd-rk3506-evb-v1.1")
            || name.eq_ignore_ascii_case("rk3506-evb")
            || name.eq_ignore_ascii_case("hd-rk3506")
        {
            Some(Self::HdRk3506Evb)
        } else if name.eq_ignore_ascii_case("nrf54l15-dk")
            || name.eq_ignore_ascii_case("nrf54l15")
            || name.eq_ignore_ascii_case("nrf54l15_dk")
            || name.eq_ignore_ascii_case("nordic-nrf54l15-dk")
        {
            Some(Self::Nrf54L15Dk)
        } else {
            None
        }
    }

    pub const fn slug(self) -> &'static str {
        match self {
            Self::XiaoEsp32C5 => "xiao-esp32c5",
            Self::XiaoEsp32S3 => "xiao-esp32s3",
            Self::Esp32S3DevkitC => "esp32-s3-devkitc",
            Self::Esp32DevkitV1 => "esp32-devkit-v1",
            Self::Stm32F103C8 => "stm32f103c8",
            Self::Stm32F405 => "stm32f405",
            Self::Stm32G431Cb => "stm32g431cb",
            Self::NucleoF446Re => "nucleo-f446re",
            Self::Rp2040Pico => "rp2040-pico",
            Self::Rp2350Pico2 => "rp2350-pico2",
            Self::ArduinoUnoR3 => "arduino-uno-r3",
            Self::Teensy41 => "teensy-4.1",
            Self::Rpi4B => "rpi-4b",
            Self::JetsonOrinNano => "jetson-orin-nano",
            Self::HdRk3506Evb => "hd-rk3506-evb",
            Self::Nrf54L15Dk => "nrf54l15-dk",
        }
    }

    pub const fn logic_mv(self) -> u16 {
        match self {
            Self::ArduinoUnoR3 => 5000,
            Self::Nrf54L15Dk => 1800,
            _ => 3300,
        }
    }

    pub const fn pins(self) -> &'static [PinSpec] {
        match self {
            Self::XiaoEsp32C5 => XIAO_ESP32_C5_PINS,
            Self::XiaoEsp32S3 => XIAO_ESP32_S3_PINS,
            Self::Esp32S3DevkitC => ESP32_S3_DEVKITC_PINS,
            Self::Esp32DevkitV1 => ESP32_DEVKIT_V1_PINS,
            Self::Stm32F103C8 => STM32F103C8_PINS,
            Self::Stm32F405 => STM32F405_PINS,
            Self::Stm32G431Cb => STM32G431CB_PINS,
            Self::NucleoF446Re => NUCLEO_F446RE_PINS,
            Self::Rp2040Pico => RP2040_PICO_PINS,
            Self::Rp2350Pico2 => RP2350_PICO2_PINS,
            Self::ArduinoUnoR3 => ARDUINO_UNO_R3_PINS,
            Self::Teensy41 => TEENSY_41_PINS,
            Self::Rpi4B => RPI_4B_PINS,
            Self::JetsonOrinNano => JETSON_ORIN_NANO_PINS,
            Self::HdRk3506Evb => HD_RK3506_EVB_PINS,
            Self::Nrf54L15Dk => NRF54L15_DK_PINS,
        }
    }

    pub fn lookup_pin(self, name: &str) -> Option<&'static PinSpec> {
        self.pins().iter().find(|p| {
            p.name.eq_ignore_ascii_case(name)
                || (!p.alias.is_empty() && p.alias.eq_ignore_ascii_case(name))
        })
    }
}

/// 单个物理引脚的电气与功能规格。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinSpec {
    pub name: &'static str,
    pub alias: &'static str,
    /// 绝对最大耐压（mV），超压即硬拒。
    pub max_mv: u16,
    pub caps: u16,
}

impl PinSpec {
    pub const fn is_strapping(&self) -> bool {
        (self.caps & CAP_STRAPPING) != 0
    }

    pub const fn is_reserved_bus(&self) -> bool {
        (self.caps & CAP_RESERVED_BUS) != 0
    }

    pub const fn is_input_only(&self) -> bool {
        (self.caps & CAP_INPUT_ONLY) != 0
    }
}

/// Seeed Studio XIAO ESP32-C5 引脚电气表（全脚 3.3V 耐压上限，仅 D0/GPIO1 对外开放 ADC1，D2/GPIO25 与 D3/GPIO7 为复位采样 Strapping 脚，GPIO26 为片内电池分压开关 BAT_EN 保留不可外接）。
pub const XIAO_ESP32_C5_PINS: &[PinSpec] = &[
    PinSpec { name: "D0", alias: "GPIO1", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_LP_IO },
    PinSpec { name: "D1", alias: "GPIO0", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_LP_IO },
    PinSpec { name: "D2", alias: "GPIO25", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_I2C | CAP_STRAPPING },
    PinSpec { name: "D3", alias: "GPIO7", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_I2C | CAP_SPI | CAP_STRAPPING },
    PinSpec { name: "D4", alias: "GPIO23", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_I2C },
    PinSpec { name: "D5", alias: "GPIO24", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_I2C },
    PinSpec { name: "D6", alias: "GPIO11", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_UART },
    PinSpec { name: "D7", alias: "GPIO12", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_UART },
    PinSpec { name: "D8", alias: "GPIO8", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_SPI },
    PinSpec { name: "D9", alias: "GPIO9", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_SPI },
    PinSpec { name: "D10", alias: "GPIO10", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_SPI },
    PinSpec { name: "GPIO2", alias: "LP_IO2", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_LP_IO | CAP_STRAPPING },
    PinSpec { name: "BAT_EN", alias: "GPIO26", max_mv: 3300, caps: CAP_GPIO | CAP_RESERVED_BUS },
    PinSpec { name: "GPIO27", alias: "", max_mv: 3300, caps: CAP_GPIO | CAP_STRAPPING },
    PinSpec { name: "GPIO28", alias: "", max_mv: 3300, caps: CAP_GPIO | CAP_STRAPPING },
    PinSpec { name: "USB_DN", alias: "GPIO13", max_mv: 3300, caps: CAP_GPIO | CAP_RESERVED_BUS },
    PinSpec { name: "USB_DP", alias: "GPIO14", max_mv: 3300, caps: CAP_GPIO | CAP_RESERVED_BUS },
];

/// STM32F103C8T6（含经典 Hoverboard TIM1 互补半桥与 BKIN）引脚电气表。
pub const STM32F103C8_PINS: &[PinSpec] = &[
    PinSpec { name: "PA0", alias: "ADC_IN0", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM },
    PinSpec { name: "PA1", alias: "ADC_IN1", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM },
    PinSpec { name: "PA2", alias: "USART2_TX", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_UART },
    PinSpec { name: "PA3", alias: "USART2_RX", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_UART },
    PinSpec { name: "PA4", alias: "SPI1_NSS", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_SPI },
    PinSpec { name: "PA5", alias: "SPI1_SCK", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_SPI },
    PinSpec { name: "PA6", alias: "SPI1_MISO", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_SPI },
    PinSpec { name: "PA7", alias: "SPI1_MOSI", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_SPI },
    PinSpec { name: "PA8", alias: "TIM1_CH1", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_H },
    PinSpec { name: "PA9", alias: "TIM1_CH2", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_H | CAP_UART },
    PinSpec { name: "PA10", alias: "TIM1_CH3", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_H | CAP_UART },
    PinSpec { name: "PB6", alias: "I2C1_SCL", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_I2C },
    PinSpec { name: "PB7", alias: "I2C1_SDA", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_I2C },
    PinSpec { name: "PB10", alias: "USART3_TX", max_mv: 5000, caps: CAP_GPIO | CAP_I2C | CAP_UART },
    PinSpec { name: "PB11", alias: "USART3_RX", max_mv: 5000, caps: CAP_GPIO | CAP_I2C | CAP_UART },
    PinSpec { name: "PB12", alias: "TIM1_BKIN", max_mv: 5000, caps: CAP_GPIO | CAP_BKIN | CAP_SPI },
    PinSpec { name: "PB13", alias: "TIM1_CH1N", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_L | CAP_SPI },
    PinSpec { name: "PB14", alias: "TIM1_CH2N", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_L | CAP_SPI },
    PinSpec { name: "PB15", alias: "TIM1_CH3N", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_L | CAP_SPI },
    PinSpec { name: "PA13", alias: "SWDIO", max_mv: 5000, caps: CAP_GPIO | CAP_RESERVED_BUS },
    PinSpec { name: "PA14", alias: "SWCLK", max_mv: 5000, caps: CAP_GPIO | CAP_RESERVED_BUS },
    PinSpec { name: "PC13", alias: "LED", max_mv: 3300, caps: CAP_GPIO },
];

/// Seeed Studio XIAO ESP32-S3 引脚电气表（全脚 3.3V 耐压上限，含 Strapping 与原生 USB 保护）。
pub const XIAO_ESP32_S3_PINS: &[PinSpec] = &[
    PinSpec { name: "D0", alias: "GPIO1", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM },
    PinSpec { name: "D1", alias: "GPIO2", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM },
    PinSpec { name: "D2", alias: "GPIO3", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_STRAPPING },
    PinSpec { name: "D3", alias: "GPIO4", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM },
    PinSpec { name: "D4", alias: "GPIO5", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_I2C },
    PinSpec { name: "D5", alias: "GPIO6", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_I2C },
    PinSpec { name: "D6", alias: "GPIO43", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_UART },
    PinSpec { name: "D7", alias: "GPIO44", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_UART },
    PinSpec { name: "D8", alias: "GPIO7", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_SPI },
    PinSpec { name: "D9", alias: "GPIO8", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_SPI },
    PinSpec { name: "D10", alias: "GPIO9", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_SPI },
    PinSpec { name: "GPIO0", alias: "BOOT", max_mv: 3300, caps: CAP_GPIO | CAP_STRAPPING },
    PinSpec { name: "GPIO45", alias: "VDD_SPI", max_mv: 3300, caps: CAP_GPIO | CAP_STRAPPING },
    PinSpec { name: "GPIO46", alias: "LOG", max_mv: 3300, caps: CAP_GPIO | CAP_STRAPPING },
    PinSpec { name: "USB_DN", alias: "GPIO19", max_mv: 3300, caps: CAP_GPIO | CAP_RESERVED_BUS },
    PinSpec { name: "USB_DP", alias: "GPIO20", max_mv: 3300, caps: CAP_GPIO | CAP_RESERVED_BUS },
];

/// STM32F405RGT6（VESC / ODrive / 英国高校 FOC 常用主力 MCU，含 TIM1 互补半桥、BKIN 与非 FT ADC 护栏）。
pub const STM32F405_PINS: &[PinSpec] = &[
    PinSpec { name: "PA0", alias: "ADC1_IN0", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM },
    PinSpec { name: "PA1", alias: "ADC1_IN1", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM },
    PinSpec { name: "PA2", alias: "USART2_TX", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_UART },
    PinSpec { name: "PA3", alias: "USART2_RX", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_UART },
    PinSpec { name: "PA4", alias: "SPI1_NSS", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_SPI },
    PinSpec { name: "PA5", alias: "SPI1_SCK", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_SPI },
    PinSpec { name: "PA6", alias: "TIM1_BKIN_ALT", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_SPI | CAP_BKIN },
    PinSpec { name: "PA7", alias: "SPI1_MOSI", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_SPI },
    PinSpec { name: "PC0", alias: "ADC123_IN10", max_mv: 3300, caps: CAP_GPIO | CAP_ADC },
    PinSpec { name: "PC1", alias: "ADC123_IN11", max_mv: 3300, caps: CAP_GPIO | CAP_ADC },
    PinSpec { name: "PC2", alias: "ADC123_IN12", max_mv: 3300, caps: CAP_GPIO | CAP_ADC },
    PinSpec { name: "PC3", alias: "ADC123_IN13", max_mv: 3300, caps: CAP_GPIO | CAP_ADC },
    PinSpec { name: "PA8", alias: "TIM1_CH1", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_H },
    PinSpec { name: "PA9", alias: "TIM1_CH2", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_H | CAP_UART },
    PinSpec { name: "PA10", alias: "TIM1_CH3", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_H | CAP_UART },
    PinSpec { name: "PB6", alias: "I2C1_SCL", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_I2C },
    PinSpec { name: "PB7", alias: "I2C1_SDA", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_I2C },
    PinSpec { name: "PB10", alias: "USART3_TX", max_mv: 5000, caps: CAP_GPIO | CAP_I2C | CAP_UART },
    PinSpec { name: "PB11", alias: "USART3_RX", max_mv: 5000, caps: CAP_GPIO | CAP_I2C | CAP_UART },
    PinSpec { name: "PB12", alias: "TIM1_BKIN", max_mv: 5000, caps: CAP_GPIO | CAP_BKIN | CAP_SPI },
    PinSpec { name: "PB13", alias: "TIM1_CH1N", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_L | CAP_SPI },
    PinSpec { name: "PB14", alias: "TIM1_CH2N", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_L | CAP_SPI },
    PinSpec { name: "PB15", alias: "TIM1_CH3N", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_L | CAP_SPI },
    PinSpec { name: "PA13", alias: "SWDIO", max_mv: 5000, caps: CAP_GPIO | CAP_RESERVED_BUS },
    PinSpec { name: "PA14", alias: "SWCLK", max_mv: 5000, caps: CAP_GPIO | CAP_RESERVED_BUS },
];

/// Vanxoak HD-RK3506-EVB V1 (`rockchip,rk3506-evb-v1`) 实板电气表。
/// 关键混压护栏：SARADC 8 通道严格为 1.8V 满量程（实测 `1.7578125 mV/LSB × 1024 = 1800 mV`），
/// 3.3V UART/I2C/PWM 信号严禁灌入 SARADC，5V 信号严禁直连任何 3.3V IO。
pub const HD_RK3506_EVB_PINS: &[PinSpec] = &[
    PinSpec { name: "SARADC_IN0", alias: "IIO_CH0", max_mv: 1800, caps: CAP_ADC },
    PinSpec { name: "SARADC_IN1", alias: "IIO_CH1", max_mv: 1800, caps: CAP_ADC },
    PinSpec { name: "SARADC_IN2", alias: "IIO_CH2", max_mv: 1800, caps: CAP_ADC },
    PinSpec { name: "SARADC_IN3", alias: "IIO_CH3", max_mv: 1800, caps: CAP_ADC },
    PinSpec { name: "SARADC_IN4", alias: "IIO_CH4", max_mv: 1800, caps: CAP_ADC },
    PinSpec { name: "SARADC_IN5", alias: "IIO_CH5", max_mv: 1800, caps: CAP_ADC },
    PinSpec { name: "SARADC_IN6", alias: "IIO_CH6", max_mv: 1800, caps: CAP_ADC },
    PinSpec { name: "SARADC_IN7", alias: "IIO_CH7", max_mv: 1800, caps: CAP_ADC },
    PinSpec { name: "UART1_TX", alias: "TTYS1_TX", max_mv: 3300, caps: CAP_GPIO | CAP_UART },
    PinSpec { name: "UART1_RX", alias: "TTYS1_RX", max_mv: 3300, caps: CAP_GPIO | CAP_UART },
    PinSpec { name: "UART2_TX", alias: "TTYS2_TX", max_mv: 3300, caps: CAP_GPIO | CAP_UART },
    PinSpec { name: "UART2_RX", alias: "TTYS2_RX", max_mv: 3300, caps: CAP_GPIO | CAP_UART },
    PinSpec { name: "UART3_TX", alias: "TTYS3_TX", max_mv: 3300, caps: CAP_GPIO | CAP_UART },
    PinSpec { name: "UART3_RX", alias: "TTYS3_RX", max_mv: 3300, caps: CAP_GPIO | CAP_UART },
    PinSpec { name: "I2C0_SCL", alias: "", max_mv: 3300, caps: CAP_GPIO | CAP_I2C },
    PinSpec { name: "I2C0_SDA", alias: "", max_mv: 3300, caps: CAP_GPIO | CAP_I2C },
    PinSpec { name: "I2C2_SCL", alias: "", max_mv: 3300, caps: CAP_GPIO | CAP_I2C },
    PinSpec { name: "I2C2_SDA", alias: "", max_mv: 3300, caps: CAP_GPIO | CAP_I2C },
    PinSpec { name: "PWM0", alias: "PWMCHIP0_0", max_mv: 3300, caps: CAP_GPIO | CAP_PWM },
    PinSpec { name: "RMIO_0", alias: "GPIO0_A0", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_UART | CAP_I2C | CAP_SPI },
    PinSpec { name: "RMIO_1", alias: "GPIO0_A1", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_UART | CAP_I2C | CAP_SPI },
    PinSpec { name: "RMIO_2", alias: "GPIO0_A2", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_UART | CAP_I2C | CAP_SPI },
    PinSpec { name: "RMIO_3", alias: "GPIO0_A3", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_UART | CAP_I2C | CAP_SPI },
    PinSpec { name: "TTYFIQ0_TX", alias: "DEBUG_TX", max_mv: 3300, caps: CAP_GPIO | CAP_RESERVED_BUS },
    PinSpec { name: "TTYFIQ0_RX", alias: "DEBUG_RX", max_mv: 3300, caps: CAP_GPIO | CAP_RESERVED_BUS },
    PinSpec { name: "USB_OTG_DN", alias: "", max_mv: 3300, caps: CAP_GPIO | CAP_RESERVED_BUS },
    PinSpec { name: "USB_OTG_DP", alias: "", max_mv: 3300, caps: CAP_GPIO | CAP_RESERVED_BUS },
];

/// Espressif ESP32-S3-DevKitC-1（3.3V-only；原生 USB GPIO19/20 保留，GPIO0/3/45/46 启动脚保护）。
pub const ESP32_S3_DEVKITC_PINS: &[PinSpec] = &[
    PinSpec { name: "GPIO1", alias: "ADC1_CH0", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_I2C },
    PinSpec { name: "GPIO2", alias: "ADC1_CH1", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_I2C },
    PinSpec { name: "GPIO4", alias: "ADC1_CH3", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_I2C },
    PinSpec { name: "GPIO5", alias: "ADC1_CH4", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_I2C },
    PinSpec { name: "GPIO6", alias: "ADC1_CH5", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_SPI },
    PinSpec { name: "GPIO7", alias: "ADC1_CH6", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_SPI },
    PinSpec { name: "GPIO10", alias: "FSPICS0", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_SPI },
    PinSpec { name: "GPIO11", alias: "FSPID", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_SPI },
    PinSpec { name: "GPIO12", alias: "FSPICLK", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_SPI },
    PinSpec { name: "GPIO13", alias: "FSPIQ", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_SPI },
    PinSpec { name: "GPIO17", alias: "U1TXD", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_UART },
    PinSpec { name: "GPIO18", alias: "U1RXD", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_UART },
    PinSpec { name: "GPIO0", alias: "BOOT", max_mv: 3300, caps: CAP_GPIO | CAP_STRAPPING },
    PinSpec { name: "GPIO3", alias: "JTAG_STRAP", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_STRAPPING },
    PinSpec { name: "GPIO45", alias: "VDD_SPI", max_mv: 3300, caps: CAP_GPIO | CAP_STRAPPING },
    PinSpec { name: "GPIO46", alias: "LOG_STRAP", max_mv: 3300, caps: CAP_GPIO | CAP_STRAPPING },
    PinSpec { name: "GPIO19", alias: "USB_DN", max_mv: 3300, caps: CAP_GPIO | CAP_RESERVED_BUS },
    PinSpec { name: "GPIO20", alias: "USB_DP", max_mv: 3300, caps: CAP_GPIO | CAP_RESERVED_BUS },
];

/// 经典 ESP32-WROOM-32 DevKit v1（3.3V-only；GPIO6-11 接内部 SPI Flash 严禁复用，GPIO34/35/36/39 仅输入）。
pub const ESP32_DEVKIT_V1_PINS: &[PinSpec] = &[
    PinSpec { name: "GPIO4", alias: "D4", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_I2C },
    PinSpec { name: "GPIO16", alias: "RX2", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_UART },
    PinSpec { name: "GPIO17", alias: "TX2", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_UART },
    PinSpec { name: "GPIO18", alias: "VSPI_SCK", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_SPI },
    PinSpec { name: "GPIO19", alias: "VSPI_MISO", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_SPI },
    PinSpec { name: "GPIO21", alias: "I2C_SDA", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_I2C },
    PinSpec { name: "GPIO22", alias: "I2C_SCL", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_I2C },
    PinSpec { name: "GPIO23", alias: "VSPI_MOSI", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_SPI },
    PinSpec { name: "GPIO25", alias: "DAC1", max_mv: 3300, caps: CAP_GPIO | CAP_PWM },
    PinSpec { name: "GPIO26", alias: "DAC2", max_mv: 3300, caps: CAP_GPIO | CAP_PWM },
    PinSpec { name: "GPIO32", alias: "ADC1_CH4", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM },
    PinSpec { name: "GPIO33", alias: "ADC1_CH5", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM },
    PinSpec { name: "GPIO34", alias: "ADC1_CH6_IN", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_INPUT_ONLY },
    PinSpec { name: "GPIO35", alias: "ADC1_CH7_IN", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_INPUT_ONLY },
    PinSpec { name: "GPIO36", alias: "VP_IN", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_INPUT_ONLY },
    PinSpec { name: "GPIO39", alias: "VN_IN", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_INPUT_ONLY },
    PinSpec { name: "GPIO0", alias: "BOOT", max_mv: 3300, caps: CAP_GPIO | CAP_STRAPPING },
    PinSpec { name: "GPIO2", alias: "LED_STRAP", max_mv: 3300, caps: CAP_GPIO | CAP_STRAPPING },
    PinSpec { name: "GPIO12", alias: "MTDI_STRAP", max_mv: 3300, caps: CAP_GPIO | CAP_STRAPPING },
    PinSpec { name: "GPIO15", alias: "MTDO_STRAP", max_mv: 3300, caps: CAP_GPIO | CAP_STRAPPING },
    PinSpec { name: "GPIO6", alias: "FLASH_CLK", max_mv: 3300, caps: CAP_RESERVED_BUS },
    PinSpec { name: "GPIO11", alias: "FLASH_CMD", max_mv: 3300, caps: CAP_RESERVED_BUS },
];

/// STM32G431CBU6（B-G431B-ESC1 / SimpleFOC 现代电机控制主力，TIM1 互补半桥 + BKIN + 3.3V ADC）。
pub const STM32G431CB_PINS: &[PinSpec] = &[
    PinSpec { name: "PA0", alias: "ADC12_IN1", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM },
    PinSpec { name: "PA1", alias: "ADC12_IN2", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM },
    PinSpec { name: "PA2", alias: "USART2_TX", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_UART },
    PinSpec { name: "PA3", alias: "USART2_RX", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_UART },
    PinSpec { name: "PB0", alias: "ADC1_IN15", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM },
    PinSpec { name: "PA8", alias: "TIM1_CH1", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_H },
    PinSpec { name: "PA9", alias: "TIM1_CH2", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_H },
    PinSpec { name: "PA10", alias: "TIM1_CH3", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_H },
    PinSpec { name: "PB12", alias: "TIM1_BKIN", max_mv: 5000, caps: CAP_GPIO | CAP_BKIN | CAP_SPI },
    PinSpec { name: "PB13", alias: "TIM1_CH1N", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_L },
    PinSpec { name: "PB14", alias: "TIM1_CH2N", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_L },
    PinSpec { name: "PB15", alias: "TIM1_CH3N", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_L },
    PinSpec { name: "PB6", alias: "I2C1_SCL", max_mv: 5000, caps: CAP_GPIO | CAP_I2C | CAP_UART },
    PinSpec { name: "PB7", alias: "I2C1_SDA", max_mv: 5000, caps: CAP_GPIO | CAP_I2C | CAP_UART },
    PinSpec { name: "PA13", alias: "SWDIO", max_mv: 5000, caps: CAP_GPIO | CAP_RESERVED_BUS },
    PinSpec { name: "PA14", alias: "SWCLK", max_mv: 5000, caps: CAP_GPIO | CAP_RESERVED_BUS },
];

/// ST NUCLEO-F446RE（英国高校与剑桥工程系高频教学板，含 Arduino 排母、TIM1 互补半桥 + BKIN + 3.3V ADC）。
pub const NUCLEO_F446RE_PINS: &[PinSpec] = &[
    PinSpec { name: "A0", alias: "PA0", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM },
    PinSpec { name: "A1", alias: "PA1", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM },
    PinSpec { name: "A2", alias: "PA4", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_SPI },
    PinSpec { name: "A3", alias: "PB0", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM },
    PinSpec { name: "A4", alias: "PC1", max_mv: 3300, caps: CAP_GPIO | CAP_ADC },
    PinSpec { name: "A5", alias: "PC0", max_mv: 3300, caps: CAP_GPIO | CAP_ADC },
    PinSpec { name: "D7", alias: "PA8", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_H },
    PinSpec { name: "D8", alias: "PA9", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_H | CAP_UART },
    PinSpec { name: "D2", alias: "PA10", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_H | CAP_UART },
    PinSpec { name: "PB12", alias: "TIM1_BKIN", max_mv: 5000, caps: CAP_GPIO | CAP_BKIN | CAP_SPI },
    PinSpec { name: "PB13", alias: "TIM1_CH1N", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_L },
    PinSpec { name: "PB14", alias: "TIM1_CH2N", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_L },
    PinSpec { name: "PB15", alias: "TIM1_CH3N", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_BRIDGE_L },
    PinSpec { name: "D14", alias: "PB9", max_mv: 5000, caps: CAP_GPIO | CAP_I2C | CAP_PWM },
    PinSpec { name: "D15", alias: "PB8", max_mv: 5000, caps: CAP_GPIO | CAP_I2C | CAP_PWM },
    PinSpec { name: "PA2", alias: "STLINK_TX", max_mv: 3300, caps: CAP_GPIO | CAP_UART | CAP_RESERVED_BUS },
    PinSpec { name: "PA3", alias: "STLINK_RX", max_mv: 3300, caps: CAP_GPIO | CAP_UART | CAP_RESERVED_BUS },
    PinSpec { name: "PA13", alias: "SWDIO", max_mv: 5000, caps: CAP_GPIO | CAP_RESERVED_BUS },
    PinSpec { name: "PA14", alias: "SWCLK", max_mv: 5000, caps: CAP_GPIO | CAP_RESERVED_BUS },
];

/// Raspberry Pi Pico (RP2040 · 8 ns PIO 抓波主力；全脚严格 3.3V 上限，仅 GP26/27/28 支持 ADC)。
pub const RP2040_PICO_PINS: &[PinSpec] = &[
    PinSpec { name: "GP0", alias: "UART0_TX", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_UART | CAP_I2C | CAP_SPI },
    PinSpec { name: "GP1", alias: "UART0_RX", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_UART | CAP_I2C | CAP_SPI },
    PinSpec { name: "GP2", alias: "PIO_UH", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_I2C | CAP_SPI },
    PinSpec { name: "GP3", alias: "PIO_UL", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_I2C | CAP_SPI },
    PinSpec { name: "GP4", alias: "PIO_VH", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_UART | CAP_I2C | CAP_SPI },
    PinSpec { name: "GP5", alias: "PIO_VL", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_UART | CAP_I2C | CAP_SPI },
    PinSpec { name: "GP6", alias: "PIO_WH", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_I2C | CAP_SPI },
    PinSpec { name: "GP7", alias: "PIO_WL", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_I2C | CAP_SPI },
    PinSpec { name: "GP8", alias: "PIO_BKIN", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_UART | CAP_I2C | CAP_SPI | CAP_BKIN },
    PinSpec { name: "GP16", alias: "SPI0_RX", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_UART | CAP_I2C | CAP_SPI },
    PinSpec { name: "GP17", alias: "SPI0_CS", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_UART | CAP_I2C | CAP_SPI },
    PinSpec { name: "GP18", alias: "SPI0_SCK", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_I2C | CAP_SPI },
    PinSpec { name: "GP19", alias: "SPI0_TX", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_I2C | CAP_SPI },
    PinSpec { name: "GP26", alias: "ADC0", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_I2C },
    PinSpec { name: "GP27", alias: "ADC1", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_I2C },
    PinSpec { name: "GP28", alias: "ADC2", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM },
];

/// Raspberry Pi Pico 2 (RP2350 · 3.3V IO，仅 GP26/27/28 支持 ADC，断电时禁止 5V 灌入)。
pub const RP2350_PICO2_PINS: &[PinSpec] = RP2040_PICO_PINS;

/// Arduino Uno R3 (ATmega328P · 经典 5V 逻辑；D0/D1 接 USB-UART 保留，D3/5/6/9/10/11 支持 PWM)。
pub const ARDUINO_UNO_R3_PINS: &[PinSpec] = &[
    PinSpec { name: "D0", alias: "RX0", max_mv: 5000, caps: CAP_GPIO | CAP_UART | CAP_RESERVED_BUS },
    PinSpec { name: "D1", alias: "TX0", max_mv: 5000, caps: CAP_GPIO | CAP_UART | CAP_RESERVED_BUS },
    PinSpec { name: "D2", alias: "INT0", max_mv: 5000, caps: CAP_GPIO },
    PinSpec { name: "D3", alias: "PWM3", max_mv: 5000, caps: CAP_GPIO | CAP_PWM },
    PinSpec { name: "D4", alias: "IO4", max_mv: 5000, caps: CAP_GPIO },
    PinSpec { name: "D5", alias: "PWM5", max_mv: 5000, caps: CAP_GPIO | CAP_PWM },
    PinSpec { name: "D6", alias: "PWM6", max_mv: 5000, caps: CAP_GPIO | CAP_PWM },
    PinSpec { name: "D9", alias: "PWM9", max_mv: 5000, caps: CAP_GPIO | CAP_PWM },
    PinSpec { name: "D10", alias: "SPI_SS", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_SPI },
    PinSpec { name: "D11", alias: "SPI_MOSI", max_mv: 5000, caps: CAP_GPIO | CAP_PWM | CAP_SPI },
    PinSpec { name: "D12", alias: "SPI_MISO", max_mv: 5000, caps: CAP_GPIO | CAP_SPI },
    PinSpec { name: "D13", alias: "SPI_SCK", max_mv: 5000, caps: CAP_GPIO | CAP_SPI },
    PinSpec { name: "A0", alias: "PC0", max_mv: 5000, caps: CAP_GPIO | CAP_ADC },
    PinSpec { name: "A1", alias: "PC1", max_mv: 5000, caps: CAP_GPIO | CAP_ADC },
    PinSpec { name: "A4", alias: "I2C_SDA", max_mv: 5000, caps: CAP_GPIO | CAP_ADC | CAP_I2C },
    PinSpec { name: "A5", alias: "I2C_SCL", max_mv: 5000, caps: CAP_GPIO | CAP_ADC | CAP_I2C },
];

/// PJRC Teensy 4.1 (i.MX RT1062 600MHz · 机器人高频控制板，严格 3.3V-only，5V 灌入即烧芯片)。
pub const TEENSY_41_PINS: &[PinSpec] = &[
    PinSpec { name: "D0", alias: "RX1", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_UART },
    PinSpec { name: "D1", alias: "TX1", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_UART },
    PinSpec { name: "D2", alias: "PWM2", max_mv: 3300, caps: CAP_GPIO | CAP_PWM },
    PinSpec { name: "D3", alias: "PWM3", max_mv: 3300, caps: CAP_GPIO | CAP_PWM },
    PinSpec { name: "D10", alias: "CS0", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_SPI },
    PinSpec { name: "D11", alias: "MOSI0", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_SPI },
    PinSpec { name: "D12", alias: "MISO0", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_SPI },
    PinSpec { name: "D13", alias: "SCK0", max_mv: 3300, caps: CAP_GPIO | CAP_PWM | CAP_SPI },
    PinSpec { name: "A0", alias: "D14", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM },
    PinSpec { name: "A1", alias: "D15", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM },
    PinSpec { name: "A4", alias: "SDA0", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_I2C },
    PinSpec { name: "A5", alias: "SCL0", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM | CAP_I2C },
    PinSpec { name: "D22", alias: "CAN1_TX", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM },
    PinSpec { name: "D23", alias: "CAN1_RX", max_mv: 3300, caps: CAP_GPIO | CAP_ADC | CAP_PWM },
];

/// Raspberry Pi 4B / 5 40-pin GPIO 排母（全脚严格 3.3V-only，无内置 ADC，GPIO0/1 ID_EEPROM 保留）。
pub const RPI_4B_PINS: &[PinSpec] = &[
    PinSpec { name: "GPIO2", alias: "I2C1_SDA", max_mv: 3300, caps: CAP_GPIO | CAP_I2C },
    PinSpec { name: "GPIO3", alias: "I2C1_SCL", max_mv: 3300, caps: CAP_GPIO | CAP_I2C },
    PinSpec { name: "GPIO4", alias: "GPCLK0", max_mv: 3300, caps: CAP_GPIO },
    PinSpec { name: "GPIO14", alias: "UART0_TX", max_mv: 3300, caps: CAP_GPIO | CAP_UART },
    PinSpec { name: "GPIO15", alias: "UART0_RX", max_mv: 3300, caps: CAP_GPIO | CAP_UART },
    PinSpec { name: "GPIO17", alias: "PIN11", max_mv: 3300, caps: CAP_GPIO },
    PinSpec { name: "GPIO18", alias: "PWM0", max_mv: 3300, caps: CAP_GPIO | CAP_PWM },
    PinSpec { name: "GPIO12", alias: "PWM0_ALT", max_mv: 3300, caps: CAP_GPIO | CAP_PWM },
    PinSpec { name: "GPIO13", alias: "PWM1", max_mv: 3300, caps: CAP_GPIO | CAP_PWM },
    PinSpec { name: "GPIO10", alias: "SPI0_MOSI", max_mv: 3300, caps: CAP_GPIO | CAP_SPI },
    PinSpec { name: "GPIO9", alias: "SPI0_MISO", max_mv: 3300, caps: CAP_GPIO | CAP_SPI },
    PinSpec { name: "GPIO11", alias: "SPI0_SCLK", max_mv: 3300, caps: CAP_GPIO | CAP_SPI },
    PinSpec { name: "GPIO8", alias: "SPI0_CE0", max_mv: 3300, caps: CAP_GPIO | CAP_SPI },
    PinSpec { name: "GPIO0", alias: "ID_SD", max_mv: 3300, caps: CAP_I2C | CAP_RESERVED_BUS },
    PinSpec { name: "GPIO1", alias: "ID_SC", max_mv: 3300, caps: CAP_I2C | CAP_RESERVED_BUS },
];

/// NVIDIA Jetson Orin Nano 40-pin J12 排母（外口经电平转换 3.3V，无原生 ADC，高阻负载优先）。
pub const JETSON_ORIN_NANO_PINS: &[PinSpec] = &[
    PinSpec { name: "PIN3", alias: "I2C1_SDA", max_mv: 3300, caps: CAP_GPIO | CAP_I2C },
    PinSpec { name: "PIN5", alias: "I2C1_SCL", max_mv: 3300, caps: CAP_GPIO | CAP_I2C },
    PinSpec { name: "PIN8", alias: "UART1_TX", max_mv: 3300, caps: CAP_GPIO | CAP_UART },
    PinSpec { name: "PIN10", alias: "UART1_RX", max_mv: 3300, caps: CAP_GPIO | CAP_UART },
    PinSpec { name: "PIN15", alias: "PWM0", max_mv: 3300, caps: CAP_GPIO | CAP_PWM },
    PinSpec { name: "PIN19", alias: "SPI0_MOSI", max_mv: 3300, caps: CAP_GPIO | CAP_SPI },
    PinSpec { name: "PIN21", alias: "SPI0_MISO", max_mv: 3300, caps: CAP_GPIO | CAP_SPI },
    PinSpec { name: "PIN23", alias: "SPI0_SCK", max_mv: 3300, caps: CAP_GPIO | CAP_SPI },
    PinSpec { name: "PIN24", alias: "SPI0_CS0", max_mv: 3300, caps: CAP_GPIO | CAP_SPI },
    PinSpec { name: "PIN27", alias: "I2C0_SDA", max_mv: 3300, caps: CAP_GPIO | CAP_I2C },
    PinSpec { name: "PIN28", alias: "I2C0_SCL", max_mv: 3300, caps: CAP_GPIO | CAP_I2C },
    PinSpec { name: "PIN32", alias: "PWM1", max_mv: 3300, caps: CAP_GPIO | CAP_PWM },
    PinSpec { name: "PIN33", alias: "PWM2", max_mv: 3300, caps: CAP_GPIO | CAP_PWM },
];

/// 单条接线声明的信号用途。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireRole {
    DigitalIn,
    DigitalOut,
    AdcIn,
    PwmOut,
    BridgeHigh,
    BridgeLow,
    Bkin,
    I2c,
    Uart,
    Spi,
}

impl WireRole {
    pub fn parse(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("digital_in")
            || s.eq_ignore_ascii_case("in")
            || s.eq_ignore_ascii_case("input")
            || s.eq_ignore_ascii_case("gpio_in")
            || s.eq_ignore_ascii_case("probe_in")
        {
            Some(Self::DigitalIn)
        } else if s.eq_ignore_ascii_case("digital_out")
            || s.eq_ignore_ascii_case("out")
            || s.eq_ignore_ascii_case("output")
            || s.eq_ignore_ascii_case("gpio_out")
        {
            Some(Self::DigitalOut)
        } else if s.eq_ignore_ascii_case("adc") || s.eq_ignore_ascii_case("adc_in") {
            Some(Self::AdcIn)
        } else if s.eq_ignore_ascii_case("pwm") || s.eq_ignore_ascii_case("pwm_out") {
            Some(Self::PwmOut)
        } else if s.eq_ignore_ascii_case("bridge_high") || s.eq_ignore_ascii_case("tim_ch_h") {
            Some(Self::BridgeHigh)
        } else if s.eq_ignore_ascii_case("bridge_low") || s.eq_ignore_ascii_case("tim_ch_l") {
            Some(Self::BridgeLow)
        } else if s.eq_ignore_ascii_case("bkin") || s.eq_ignore_ascii_case("hw_bkin") {
            Some(Self::Bkin)
        } else if s.eq_ignore_ascii_case("i2c") {
            Some(Self::I2c)
        } else if s.eq_ignore_ascii_case("uart") {
            Some(Self::Uart)
        } else if s.eq_ignore_ascii_case("spi") {
            Some(Self::Spi)
        } else {
            None
        }
    }

    pub const fn required_cap(self) -> u16 {
        match self {
            Self::DigitalIn | Self::DigitalOut => CAP_GPIO,
            Self::AdcIn => CAP_ADC,
            Self::PwmOut => CAP_PWM,
            Self::BridgeHigh => CAP_BRIDGE_H,
            Self::BridgeLow => CAP_BRIDGE_L,
            Self::Bkin => CAP_BKIN,
            Self::I2c => CAP_I2C,
            Self::Uart => CAP_UART,
            Self::Spi => CAP_SPI,
        }
    }

    pub const fn is_bridge(self) -> bool {
        matches!(self, Self::BridgeHigh | Self::BridgeLow)
    }

    pub const fn requires_output(self) -> bool {
        matches!(
            self,
            Self::DigitalOut | Self::PwmOut | Self::BridgeHigh | Self::BridgeLow
        )
    }
}

/// Nordic Semiconductor nRF54L15-DK 公开评估板（默认 1.8V VDDIO 域，上限 1800 mV）。
/// 关键混压护栏：默认 1.8V 供电配置下严禁直连 3.3V 或 5V 外部串口/传感器，须经 1.8V-3.3V 电平转换器。
pub const NRF54L15_DK_PINS: &[PinSpec] = &[
    PinSpec { name: "P1.04", alias: "UART20_TX", max_mv: 1800, caps: CAP_GPIO | CAP_PWM | CAP_UART },
    PinSpec { name: "P1.05", alias: "UART20_RX", max_mv: 1800, caps: CAP_GPIO | CAP_PWM | CAP_UART },
    PinSpec { name: "P1.06", alias: "I2C20_SDA", max_mv: 1800, caps: CAP_GPIO | CAP_I2C },
    PinSpec { name: "P1.07", alias: "I2C20_SCL", max_mv: 1800, caps: CAP_GPIO | CAP_I2C },
    PinSpec { name: "P1.08", alias: "SPI20_SCK", max_mv: 1800, caps: CAP_GPIO | CAP_PWM | CAP_SPI },
    PinSpec { name: "P1.09", alias: "SPI20_MOSI", max_mv: 1800, caps: CAP_GPIO | CAP_PWM | CAP_SPI },
    PinSpec { name: "P1.10", alias: "SPI20_MISO", max_mv: 1800, caps: CAP_GPIO | CAP_SPI },
    PinSpec { name: "P1.11", alias: "AIN0", max_mv: 1800, caps: CAP_GPIO | CAP_ADC },
    PinSpec { name: "P1.12", alias: "AIN1", max_mv: 1800, caps: CAP_GPIO | CAP_ADC },
    PinSpec { name: "P1.13", alias: "BTN0", max_mv: 1800, caps: CAP_GPIO | CAP_INPUT_ONLY },
    PinSpec { name: "P2.09", alias: "LED0", max_mv: 1800, caps: CAP_GPIO | CAP_PWM },
    PinSpec { name: "NFC1", alias: "P1.02", max_mv: 1800, caps: CAP_RESERVED_BUS },
    PinSpec { name: "NFC2", alias: "P1.03", max_mv: 1800, caps: CAP_RESERVED_BUS },
    PinSpec { name: "SWDIO", alias: "DBG_SWDIO", max_mv: 1800, caps: CAP_RESERVED_BUS },
    PinSpec { name: "SWCLK", alias: "DBG_SWCLK", max_mv: 1800, caps: CAP_RESERVED_BUS },
];

/// 接线检查纯裁决（优先级固定、一票否决，由 `spec/vectors/pin_check_v1.csv` 逐行对拍）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinCheckVerdict {
    PassSafeWiring,
    HoldNoWires,
    VetoUnknownPin,
    VetoDuplicatePin,
    VetoOvervoltage,
    VetoCapabilityMismatch,
    VetoStrappingConflict,
    VetoPowerStageMissingBkin,
}

impl PinCheckVerdict {
    pub const fn code(self) -> &'static str {
        match self {
            Self::PassSafeWiring => "PASS_SAFE_WIRING",
            Self::HoldNoWires => "HOLD_NO_WIRES",
            Self::VetoUnknownPin => "VETO_UNKNOWN_PIN",
            Self::VetoDuplicatePin => "VETO_DUPLICATE_PIN",
            Self::VetoOvervoltage => "VETO_OVERVOLTAGE",
            Self::VetoCapabilityMismatch => "VETO_CAPABILITY_MISMATCH",
            Self::VetoStrappingConflict => "VETO_STRAPPING_CONFLICT",
            Self::VetoPowerStageMissingBkin => "VETO_POWER_STAGE_MISSING_BKIN",
        }
    }

    pub const fn is_pass(self) -> bool {
        matches!(self, Self::PassSafeWiring)
    }
}

/// 汇总布尔事实 -> 严格按安全严重度排序的纯裁决函数。
#[allow(clippy::too_many_arguments)]
pub const fn decide_pin_facts(
    wire_count: u16,
    unknown_pin: bool,
    duplicate_pin: bool,
    overvoltage: bool,
    capability_mismatch: bool,
    strapping_conflict: bool,
    missing_bkin: bool,
) -> PinCheckVerdict {
    if unknown_pin {
        PinCheckVerdict::VetoUnknownPin
    } else if duplicate_pin {
        PinCheckVerdict::VetoDuplicatePin
    } else if overvoltage {
        PinCheckVerdict::VetoOvervoltage
    } else if capability_mismatch {
        PinCheckVerdict::VetoCapabilityMismatch
    } else if strapping_conflict {
        PinCheckVerdict::VetoStrappingConflict
    } else if missing_bkin {
        PinCheckVerdict::VetoPowerStageMissingBkin
    } else if wire_count == 0 {
        PinCheckVerdict::HoldNoWires
    } else {
        PinCheckVerdict::PassSafeWiring
    }
}

/// 单条待检验接线输入（无堆分配）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireDecl<'a> {
    pub signal: &'a str,
    pub pin: &'a str,
    pub role: WireRole,
    pub voltage_mv: u16,
    pub pulls_at_boot: bool,
}

/// 接线检查报告（首个违规索引 + 各单项计数）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinCheckReport {
    pub board: BoardProfile,
    pub wire_count: u16,
    pub unknown_count: u16,
    pub duplicate_count: u16,
    pub overvoltage_count: u16,
    pub capability_mismatch_count: u16,
    pub strapping_conflict_count: u16,
    pub has_bridge_pwm: bool,
    pub has_bkin: bool,
    pub first_violation_index: Option<usize>,
    pub first_violation_pin_max_mv: Option<u16>,
    pub verdict: PinCheckVerdict,
}

/// 对一整张板卡接线表执行 `#![no_std]` 一票否决安全预检。
pub fn evaluate_board_wiring(
    board: BoardProfile,
    power_stage: bool,
    wires: &[WireDecl<'_>],
) -> PinCheckReport {
    let mut unknown_count = 0u16;
    let mut duplicate_count = 0u16;
    let mut overvoltage_count = 0u16;
    let mut capability_mismatch_count = 0u16;
    let mut strapping_conflict_count = 0u16;
    let mut has_bridge_pwm = false;
    let mut has_bkin = false;

    let mut first_unknown: Option<usize> = None;
    let mut first_dup: Option<usize> = None;
    let mut first_ov: Option<(usize, u16)> = None;
    let mut first_cap: Option<usize> = None;
    let mut first_strap: Option<usize> = None;

    // 位图追踪已占用的板载引脚索引（支持最多 64 脚，无堆分配）
    let mut seen_mask: u64 = 0;
    let table = board.pins();

    for (idx, w) in wires.iter().enumerate() {
        if w.role.is_bridge() {
            has_bridge_pwm = true;
        }
        if matches!(w.role, WireRole::Bkin) {
            has_bkin = true;
        }

        let found = table.iter().enumerate().find(|(_, p)| {
            p.name.eq_ignore_ascii_case(w.pin)
                || (!p.alias.is_empty() && p.alias.eq_ignore_ascii_case(w.pin))
        });

        let Some((pin_idx, spec)) = found else {
            unknown_count = unknown_count.saturating_add(1);
            if first_unknown.is_none() {
                first_unknown = Some(idx);
            }
            continue;
        };

        if pin_idx < 64 {
            let bit = 1u64 << pin_idx;
            if (seen_mask & bit) != 0 {
                duplicate_count = duplicate_count.saturating_add(1);
                if first_dup.is_none() {
                    first_dup = Some(idx);
                }
            }
            seen_mask |= bit;
        }

        if w.voltage_mv > spec.max_mv {
            overvoltage_count = overvoltage_count.saturating_add(1);
            if first_ov.is_none() {
                first_ov = Some((idx, spec.max_mv));
            }
        }

        let req = w.role.required_cap();
        if spec.is_reserved_bus()
            || (spec.caps & req) != req
            || (spec.is_input_only() && w.role.requires_output())
        {
            capability_mismatch_count = capability_mismatch_count.saturating_add(1);
            if first_cap.is_none() {
                first_cap = Some(idx);
            }
        }

        if spec.is_strapping() && w.pulls_at_boot {
            strapping_conflict_count = strapping_conflict_count.saturating_add(1);
            if first_strap.is_none() {
                first_strap = Some(idx);
            }
        }
    }

    let missing_bkin = (power_stage || has_bridge_pwm) && !has_bkin;
    let verdict = decide_pin_facts(
        wires.len().min(u16::MAX as usize) as u16,
        unknown_count > 0,
        duplicate_count > 0,
        overvoltage_count > 0,
        capability_mismatch_count > 0,
        strapping_conflict_count > 0,
        missing_bkin,
    );

    let (first_violation_index, first_violation_pin_max_mv) = match verdict {
        PinCheckVerdict::VetoUnknownPin => (first_unknown, None),
        PinCheckVerdict::VetoDuplicatePin => (first_dup, None),
        PinCheckVerdict::VetoOvervoltage => match first_ov {
            Some((i, mv)) => (Some(i), Some(mv)),
            None => (None, None),
        },
        PinCheckVerdict::VetoCapabilityMismatch => (first_cap, None),
        PinCheckVerdict::VetoStrappingConflict => (first_strap, None),
        _ => (None, None),
    };

    PinCheckReport {
        board,
        wire_count: wires.len().min(u16::MAX as usize) as u16,
        unknown_count,
        duplicate_count,
        overvoltage_count,
        capability_mismatch_count,
        strapping_conflict_count,
        has_bridge_pwm,
        has_bkin,
        first_violation_index,
        first_violation_pin_max_mv,
        verdict,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xiao_c5_3v3_probe_passes_and_5v_is_vetoed() {
        let ok_wires = [
            WireDecl { signal: "UH_PROBE", pin: "D0", role: WireRole::DigitalIn, voltage_mv: 3300, pulls_at_boot: false },
            WireDecl { signal: "UL_PROBE", pin: "D1", role: WireRole::DigitalIn, voltage_mv: 3300, pulls_at_boot: false },
            WireDecl { signal: "OLED_SDA", pin: "D4", role: WireRole::I2c, voltage_mv: 3300, pulls_at_boot: false },
            WireDecl { signal: "OLED_SCL", pin: "D5", role: WireRole::I2c, voltage_mv: 3300, pulls_at_boot: false },
        ];
        let rep = evaluate_board_wiring(BoardProfile::XiaoEsp32C5, false, &ok_wires);
        assert_eq!(rep.verdict, PinCheckVerdict::PassSafeWiring);

        let bad_5v = [
            WireDecl { signal: "UART_5V_TX", pin: "D6", role: WireRole::Uart, voltage_mv: 5000, pulls_at_boot: false },
        ];
        let rep_ov = evaluate_board_wiring(BoardProfile::XiaoEsp32C5, false, &bad_5v);
        assert_eq!(rep_ov.verdict, PinCheckVerdict::VetoOvervoltage);
        assert_eq!(rep_ov.first_violation_index, Some(0));
        assert_eq!(rep_ov.first_violation_pin_max_mv, Some(3300));
    }

    #[test]
    fn stm32_tim1_requires_bkin_and_rejects_5v_on_non_ft_adc() {
        let no_bkin = [
            WireDecl { signal: "UH", pin: "PA8", role: WireRole::BridgeHigh, voltage_mv: 3300, pulls_at_boot: false },
            WireDecl { signal: "UL", pin: "PB13", role: WireRole::BridgeLow, voltage_mv: 3300, pulls_at_boot: false },
        ];
        let rep = evaluate_board_wiring(BoardProfile::Stm32F103C8, true, &no_bkin);
        assert_eq!(rep.verdict, PinCheckVerdict::VetoPowerStageMissingBkin);

        let with_bkin = [
            WireDecl { signal: "UH", pin: "PA8", role: WireRole::BridgeHigh, voltage_mv: 3300, pulls_at_boot: false },
            WireDecl { signal: "UL", pin: "PB13", role: WireRole::BridgeLow, voltage_mv: 3300, pulls_at_boot: false },
            WireDecl { signal: "BKIN", pin: "PB12", role: WireRole::Bkin, voltage_mv: 5000, pulls_at_boot: false },
        ];
        assert_eq!(
            evaluate_board_wiring(BoardProfile::Stm32F103C8, true, &with_bkin).verdict,
            PinCheckVerdict::PassSafeWiring
        );

        let adc_5v = [
            WireDecl { signal: "VBUS_SENSE", pin: "PA0", role: WireRole::AdcIn, voltage_mv: 5000, pulls_at_boot: false },
        ];
        assert_eq!(
            evaluate_board_wiring(BoardProfile::Stm32F103C8, false, &adc_5v).verdict,
            PinCheckVerdict::VetoOvervoltage
        );
    }

    #[test]
    fn strapping_and_duplicate_pin_are_vetoed() {
        let strap = [
            WireDecl { signal: "MOTOR_EN", pin: "GPIO2", role: WireRole::DigitalOut, voltage_mv: 3300, pulls_at_boot: true },
        ];
        assert_eq!(
            evaluate_board_wiring(BoardProfile::XiaoEsp32C5, false, &strap).verdict,
            PinCheckVerdict::VetoStrappingConflict
        );

        let dup = [
            WireDecl { signal: "SIG_A", pin: "D0", role: WireRole::DigitalIn, voltage_mv: 3300, pulls_at_boot: false },
            WireDecl { signal: "SIG_B", pin: "GPIO1", role: WireRole::AdcIn, voltage_mv: 3300, pulls_at_boot: false },
        ];
        assert_eq!(
            evaluate_board_wiring(BoardProfile::XiaoEsp32C5, false, &dup).verdict,
            PinCheckVerdict::VetoDuplicatePin
        );

        // Regression guard: D3 maps to GPIO7 (strapping), while GPIO26 is reserved internal BAT_EN
        let d3_gpio7_dup = [
            WireDecl { signal: "VL", pin: "D3", role: WireRole::DigitalIn, voltage_mv: 3300, pulls_at_boot: false },
            WireDecl { signal: "OTHER", pin: "GPIO7", role: WireRole::DigitalIn, voltage_mv: 3300, pulls_at_boot: false },
        ];
        assert_eq!(
            evaluate_board_wiring(BoardProfile::XiaoEsp32C5, false, &d3_gpio7_dup).verdict,
            PinCheckVerdict::VetoDuplicatePin
        );
        let bat_en_use = [
            WireDecl { signal: "BAD_PROBE", pin: "GPIO26", role: WireRole::DigitalIn, voltage_mv: 3300, pulls_at_boot: false },
        ];
        assert_eq!(
            evaluate_board_wiring(BoardProfile::XiaoEsp32C5, false, &bat_en_use).verdict,
            PinCheckVerdict::VetoCapabilityMismatch
        );
    }

    #[test]
    fn hd_rk3506_evb_enforces_1v8_saradc_and_3v3_uart_bounds() {
        let ok = [
            WireDecl { signal: "ADC_SENSE", pin: "SARADC_IN0", role: WireRole::AdcIn, voltage_mv: 1800, pulls_at_boot: false },
            WireDecl { signal: "CRSF_RX", pin: "UART1_RX", role: WireRole::Uart, voltage_mv: 3300, pulls_at_boot: false },
            WireDecl { signal: "FOC_TX", pin: "UART2_TX", role: WireRole::Uart, voltage_mv: 3300, pulls_at_boot: false },
            WireDecl { signal: "MCU_RX", pin: "UART3_RX", role: WireRole::Uart, voltage_mv: 3300, pulls_at_boot: false },
        ];
        assert_eq!(
            evaluate_board_wiring(BoardProfile::HdRk3506Evb, false, &ok).verdict,
            PinCheckVerdict::PassSafeWiring
        );

        let adc_3v3 = [
            WireDecl { signal: "SENSOR_3V3_INTO_1V8_ADC", pin: "IIO_CH0", role: WireRole::AdcIn, voltage_mv: 3300, pulls_at_boot: false },
        ];
        let rep = evaluate_board_wiring(BoardProfile::HdRk3506Evb, false, &adc_3v3);
        assert_eq!(rep.verdict, PinCheckVerdict::VetoOvervoltage);
        assert_eq!(rep.first_violation_pin_max_mv, Some(1800));

        let dbg_bus = [
            WireDecl { signal: "HIJACK_FIQ", pin: "TTYFIQ0_TX", role: WireRole::Uart, voltage_mv: 3300, pulls_at_boot: false },
        ];
        assert_eq!(
            evaluate_board_wiring(BoardProfile::HdRk3506Evb, false, &dbg_bus).verdict,
            PinCheckVerdict::VetoCapabilityMismatch
        );
    }

    #[test]
    fn esp32_input_only_pins_allow_input_and_veto_output() {
        let ok_in = [
            WireDecl { signal: "HALL_IN", pin: "GPIO34", role: WireRole::DigitalIn, voltage_mv: 3300, pulls_at_boot: false },
            WireDecl { signal: "ADC_IN", pin: "GPIO36", role: WireRole::AdcIn, voltage_mv: 3300, pulls_at_boot: false },
        ];
        assert_eq!(
            evaluate_board_wiring(BoardProfile::Esp32DevkitV1, false, &ok_in).verdict,
            PinCheckVerdict::PassSafeWiring
        );

        let bad_out = [
            WireDecl { signal: "LED_DRV", pin: "GPIO34", role: WireRole::DigitalOut, voltage_mv: 3300, pulls_at_boot: false },
        ];
        assert_eq!(
            evaluate_board_wiring(BoardProfile::Esp32DevkitV1, false, &bad_out).verdict,
            PinCheckVerdict::VetoCapabilityMismatch
        );
    }

    #[test]
    fn nrf54l15_dk_enforces_1v8_logic_ceiling_and_blocks_3v3_direct_link() {
        let ok_1v8 = [
            WireDecl { signal: "HIL_UART_TX", pin: "P1.04", role: WireRole::Uart, voltage_mv: 1800, pulls_at_boot: false },
            WireDecl { signal: "HIL_UART_RX", pin: "P1.05", role: WireRole::Uart, voltage_mv: 1800, pulls_at_boot: false },
            WireDecl { signal: "LED_PWM", pin: "P2.09", role: WireRole::PwmOut, voltage_mv: 1800, pulls_at_boot: false },
            WireDecl { signal: "BTN_IN", pin: "P1.13", role: WireRole::DigitalIn, voltage_mv: 1800, pulls_at_boot: false },
        ];
        assert_eq!(
            evaluate_board_wiring(BoardProfile::Nrf54L15Dk, false, &ok_1v8).verdict,
            PinCheckVerdict::PassSafeWiring
        );

        let bad_3v3 = [
            WireDecl { signal: "MCU_3V3_TX", pin: "UART20_RX", role: WireRole::Uart, voltage_mv: 3300, pulls_at_boot: false },
        ];
        let rep = evaluate_board_wiring(BoardProfile::Nrf54L15Dk, false, &bad_3v3);
        assert_eq!(rep.verdict, PinCheckVerdict::VetoOvervoltage);
        assert_eq!(rep.first_violation_pin_max_mv, Some(1800));
    }

    #[test]
    fn board_profile_parse_accepts_manifest_aliases() {
        assert_eq!(BoardProfile::parse("xiao-esp32-c5"), Some(BoardProfile::XiaoEsp32C5));
        assert_eq!(BoardProfile::parse("xiao-esp32c5"), Some(BoardProfile::XiaoEsp32C5));
        assert_eq!(BoardProfile::parse("xiao-esp32-s3"), Some(BoardProfile::XiaoEsp32S3));
        assert_eq!(BoardProfile::parse("nordic-nrf54l15-dk"), Some(BoardProfile::Nrf54L15Dk));
        assert_eq!(BoardProfile::parse("hd-rk3506"), Some(BoardProfile::HdRk3506Evb));
        assert_eq!(BoardProfile::parse("nonexistent-board-42"), None);
    }
}
