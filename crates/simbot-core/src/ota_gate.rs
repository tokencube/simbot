//! 纯 `#![no_std]` 双分区签名防降级 OTA 契约、Flash 分区不变量与 10 秒试启动自动回滚状态机。
//!
//! 统一覆盖：
//! - `STM32F103RCT6`（`256 KB` Flash，`embassy-boot-stm32` 真 A/B 双 96 KB 槽 + `IWDG` 回滚 + `MOE=0` 互锁）
//! - `Seeed XIAO ESP32-C5`（`4 MB` Flash，`ota_0/ota_1` 双 1.75 MB 槽 + 保护 NVS 身份 + `SGM40567` 电量门禁）
//! - `贝壳 UR1000 ESP32-C3` 与 `RK3506G M0 AMP`
//!
//! 对齐技能 `simbot-pcb-mcu-ota-cloud-stack` 与 `spec/spec/SPEC-001-simbot-client-node-discover-fuse-ota.md`。

#![forbid(unsafe_code)]

/// 紧凑二进制 OTA 清单魔数（`"SOTA"`）与固定长度（64 字节，零堆分配）。
pub const SIMBOT_OTA_MANIFEST_MAGIC: [u8; 4] = *b"SOTA";
pub const SIMBOT_OTA_MANIFEST_VERSION: u8 = 1;
pub const SIMBOT_OTA_MANIFEST_V1_LEN: usize = 64;

/// 清单标志位。
pub const OTA_FLAG_REQUIRES_MOTOR_SAFE_LOCK: u16 = 1 << 0;
pub const OTA_FLAG_DUAL_BANK_AB_REQUIRED: u16 = 1 << 1;
pub const OTA_FLAG_PRESERVE_NVS_CONFIG: u16 = 1 << 2;

/// 默认 10 秒试启动确认超时窗口（毫秒）。
pub const DEFAULT_TRIAL_BOOT_TIMEOUT_MS: u32 = 10_000;
/// STM32F103 动力底盘刷写前最低母线电压（36.0 V，防 10S/12S 亏电擦写 Flash）。
pub const STM32_FOC_MIN_FLASH_MV: u32 = 36_000;
/// XIAO ESP32-C5 刷写前最低安全电压（3.75 V，防 1S 电池 + 5 GHz 下载掉电）。
pub const ESP32_C5_MIN_FLASH_MV: u32 = 3_750;

/// 受管 MCU 目标架构档案。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OtaTargetProfile {
    Stm32F103FocAb = 1,
    Esp32C5DualOta = 2,
    Esp32C3ElrsDualOta = 3,
    Rk3506gM0Amp = 4,
}

impl OtaTargetProfile {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Stm32F103FocAb),
            2 => Some(Self::Esp32C5DualOta),
            3 => Some(Self::Esp32C3ElrsDualOta),
            4 => Some(Self::Rk3506gM0Amp),
            _ => None,
        }
    }

    pub const fn default_layout(self) -> FlashPartitionLayout {
        match self {
            Self::Stm32F103FocAb => FlashPartitionLayout::STM32F103RCT6_RUST_AB_256K,
            Self::Esp32C5DualOta | Self::Esp32C3ElrsDualOta => {
                FlashPartitionLayout::XIAO_ESP32C5_RUST_DUAL_4M
            }
            // RK3506G 布局须由板级显式传入，禁止静默借用 STM32 256K 布局
            Self::Rk3506gM0Amp => FlashPartitionLayout {
                flash_base: 0,
                flash_total_bytes: 0,
                page_size_bytes: 0,
                bootloader: FlashRegion { offset: 0, size_bytes: 0 },
                boot_state: FlashRegion { offset: 0, size_bytes: 0 },
                slot_a: FlashRegion { offset: 0, size_bytes: 0 },
                slot_b: FlashRegion { offset: 0, size_bytes: 0 },
                nvs_or_config: FlashRegion { offset: 0, size_bytes: 0 },
                scratch_or_reserved: FlashRegion { offset: 0, size_bytes: 0 },
            },
        }
    }
}

/// 逻辑分区槽位标识（对应 STM32 Active/DFU 或 ESP32 `ota_0`/`ota_1`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtaSlot {
    SlotA,
    SlotB,
}

impl OtaSlot {
    pub const fn opposite(self) -> Self {
        match self {
            Self::SlotA => Self::SlotB,
            Self::SlotB => Self::SlotA,
        }
    }
}

/// 单个 Flash 分区区间描述。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlashRegion {
    pub offset: u32,
    pub size_bytes: u32,
}

impl FlashRegion {
    pub const fn end(self) -> Option<u32> {
        self.offset.checked_add(self.size_bytes)
    }

    pub const fn overlaps(self, other: Self) -> bool {
        let (Some(a_end), Some(b_end)) = (self.end(), other.end()) else {
            return true;
        };
        self.offset < b_end && other.offset < a_end
    }
}

/// 分区布局校验错误。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutError {
    ZeroPageSize,
    RegionOutOfBounds,
    RegionUnaligned,
    RegionsOverlap,
    AsymmetricAbSlots,
    NvsNotDisjointFromOtaSlots,
}

/// 完整片内 Flash 双分区布局（编译期可证明无重叠、页对齐、NVS 与 OTA 槽完全隔离）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlashPartitionLayout {
    pub flash_base: u32,
    pub flash_total_bytes: u32,
    pub page_size_bytes: u32,
    pub bootloader: FlashRegion,
    pub boot_state: FlashRegion,
    pub slot_a: FlashRegion,
    pub slot_b: FlashRegion,
    pub nvs_or_config: FlashRegion,
    pub scratch_or_reserved: FlashRegion,
}

impl FlashPartitionLayout {
    /// `STM32F103RCT6`（256 KB，2 KB 页）全 Rust `embassy-boot-stm32` 真 A/B 双 96 KB 分区方案：
    /// `32 KB boot + 4 KB state + 96 KB Slot A + 96 KB Slot B + 24 KB scratch + 4 KB dual-page config = 256 KB`。
    pub const STM32F103RCT6_RUST_AB_256K: Self = Self {
        flash_base: 0x0800_0000,
        flash_total_bytes: 256 * 1024,
        page_size_bytes: 2 * 1024,
        bootloader: FlashRegion {
            offset: 0x0800_0000,
            size_bytes: 32 * 1024,
        },
        boot_state: FlashRegion {
            offset: 0x0800_8000,
            size_bytes: 4 * 1024,
        },
        slot_a: FlashRegion {
            offset: 0x0800_9000,
            size_bytes: 96 * 1024,
        },
        slot_b: FlashRegion {
            offset: 0x0802_1000,
            size_bytes: 96 * 1024,
        },
        scratch_or_reserved: FlashRegion {
            offset: 0x0803_9000,
            size_bytes: 24 * 1024,
        },
        nvs_or_config: FlashRegion {
            offset: 0x0803_F000,
            size_bytes: 4 * 1024,
        },
    };

    /// `Seeed XIAO ESP32-C5`（4 MB，4 KB 擦除扇区，MMU 64 KB 映射对齐）原生 `ota_0/ota_1` 双 1.75 MB 分区方案：
    /// `64 KB boot/ptable + 24 KB NVS(私钥与sosd_) + 8 KB otadata + (32 KB 对齐空隙) + 1792 KB ota_0 + 1792 KB ota_1 + 384 KB ring/coredump`。
    pub const XIAO_ESP32C5_RUST_DUAL_4M: Self = Self {
        flash_base: 0x0000_0000,
        flash_total_bytes: 4 * 1024 * 1024,
        page_size_bytes: 4 * 1024,
        bootloader: FlashRegion {
            offset: 0x0000_0000,
            size_bytes: 64 * 1024,
        },
        nvs_or_config: FlashRegion {
            offset: 0x0001_0000,
            size_bytes: 24 * 1024,
        },
        boot_state: FlashRegion {
            offset: 0x0001_6000,
            size_bytes: 8 * 1024,
        },
        slot_a: FlashRegion {
            offset: 0x0002_0000,
            size_bytes: 1_792 * 1024,
        },
        slot_b: FlashRegion {
            offset: 0x001E_0000,
            size_bytes: 1_792 * 1024,
        },
        scratch_or_reserved: FlashRegion {
            offset: 0x003A_0000,
            size_bytes: 384 * 1024,
        },
    };

    /// 穷尽校核边界、擦除页对齐、互不重叠、A/B 对称且 NVS 与 OTA 槽严格隔离。
    pub const fn validate(self) -> Result<(), LayoutError> {
        if self.page_size_bytes == 0 {
            return Err(LayoutError::ZeroPageSize);
        }
        let Some(flash_end) = self.flash_base.checked_add(self.flash_total_bytes) else {
            return Err(LayoutError::RegionOutOfBounds);
        };
        if self.slot_a.size_bytes == 0 || self.slot_a.size_bytes != self.slot_b.size_bytes {
            return Err(LayoutError::AsymmetricAbSlots);
        }
        if self.nvs_or_config.overlaps(self.slot_a) || self.nvs_or_config.overlaps(self.slot_b) {
            return Err(LayoutError::NvsNotDisjointFromOtaSlots);
        }

        let regions = [
            self.bootloader,
            self.boot_state,
            self.slot_a,
            self.slot_b,
            self.nvs_or_config,
            self.scratch_or_reserved,
        ];
        let mut i = 0;
        while i < regions.len() {
            let r = regions[i];
            if r.size_bytes == 0 {
                return Err(LayoutError::RegionOutOfBounds);
            }
            let Some(end) = r.end() else {
                return Err(LayoutError::RegionOutOfBounds);
            };
            if r.offset < self.flash_base || end > flash_end {
                return Err(LayoutError::RegionOutOfBounds);
            }
            if (r.offset - self.flash_base) % self.page_size_bytes != 0
                || r.size_bytes % self.page_size_bytes != 0
            {
                return Err(LayoutError::RegionUnaligned);
            }
            let mut j = i + 1;
            while j < regions.len() {
                if r.overlaps(regions[j]) {
                    return Err(LayoutError::RegionsOverlap);
                }
                j += 1;
            }
            i += 1;
        }
        Ok(())
    }
}

/// 64 字节紧凑二进制 OTA 候选清单（`SimbotOtaManifestV1`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimbotOtaManifestV1 {
    pub target_profile: OtaTargetProfile,
    pub board_rev_id: u16,
    pub version_code: u32,
    pub security_version: u32,
    pub min_boot_version: u16,
    pub flags: u16,
    pub image_size_bytes: u32,
    pub load_addr: u32,
    pub image_sha256: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestError {
    BadLength,
    BadMagic,
    UnsupportedVersion(u8),
    UnknownTargetProfile(u8),
    HeaderCrc32Mismatch { expected: u32, actual: u32 },
}

/// 标准 IEEE 802.3 CRC-32（多项式 `0xEDB88320` 反射形式，零查表堆分配）。
pub const fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    let mut i = 0;
    while i < data.len() {
        crc ^= data[i] as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        i += 1;
    }
    !crc
}

/// 将 `SimbotOtaManifestV1` 确定性编码为 64 字节小端线缆格式（末尾 4 字节为 IEEE CRC-32）。
pub const fn encode_manifest_v1(m: &SimbotOtaManifestV1) -> [u8; SIMBOT_OTA_MANIFEST_V1_LEN] {
    let mut out = [0u8; SIMBOT_OTA_MANIFEST_V1_LEN];
    out[0] = SIMBOT_OTA_MANIFEST_MAGIC[0];
    out[1] = SIMBOT_OTA_MANIFEST_MAGIC[1];
    out[2] = SIMBOT_OTA_MANIFEST_MAGIC[2];
    out[3] = SIMBOT_OTA_MANIFEST_MAGIC[3];
    out[4] = SIMBOT_OTA_MANIFEST_VERSION;
    out[5] = m.target_profile as u8;

    let rev = m.board_rev_id.to_le_bytes();
    out[6] = rev[0];
    out[7] = rev[1];

    let vc = m.version_code.to_le_bytes();
    out[8] = vc[0];
    out[9] = vc[1];
    out[10] = vc[2];
    out[11] = vc[3];

    let sv = m.security_version.to_le_bytes();
    out[12] = sv[0];
    out[13] = sv[1];
    out[14] = sv[2];
    out[15] = sv[3];

    let mb = m.min_boot_version.to_le_bytes();
    out[16] = mb[0];
    out[17] = mb[1];

    let fl = m.flags.to_le_bytes();
    out[18] = fl[0];
    out[19] = fl[1];

    let sz = m.image_size_bytes.to_le_bytes();
    out[20] = sz[0];
    out[21] = sz[1];
    out[22] = sz[2];
    out[23] = sz[3];

    let addr = m.load_addr.to_le_bytes();
    out[24] = addr[0];
    out[25] = addr[1];
    out[26] = addr[2];
    out[27] = addr[3];

    let mut i = 0;
    while i < 32 {
        out[28 + i] = m.image_sha256[i];
        i += 1;
    }

    let crc = crc32_ieee(out.split_at(60).0).to_le_bytes();
    out[60] = crc[0];
    out[61] = crc[1];
    out[62] = crc[2];
    out[63] = crc[3];
    out
}

/// 解码并核验 64 字节 `SimbotOtaManifestV1`（魔数、版本、目标枚举与 IEEE CRC-32）。
pub const fn decode_manifest_v1(raw: &[u8]) -> Result<SimbotOtaManifestV1, ManifestError> {
    if raw.len() != SIMBOT_OTA_MANIFEST_V1_LEN {
        return Err(ManifestError::BadLength);
    }
    if raw[0] != SIMBOT_OTA_MANIFEST_MAGIC[0]
        || raw[1] != SIMBOT_OTA_MANIFEST_MAGIC[1]
        || raw[2] != SIMBOT_OTA_MANIFEST_MAGIC[2]
        || raw[3] != SIMBOT_OTA_MANIFEST_MAGIC[3]
    {
        return Err(ManifestError::BadMagic);
    }
    if raw[4] != SIMBOT_OTA_MANIFEST_VERSION {
        return Err(ManifestError::UnsupportedVersion(raw[4]));
    }
    let Some(target_profile) = OtaTargetProfile::from_u8(raw[5]) else {
        return Err(ManifestError::UnknownTargetProfile(raw[5]));
    };

    let actual_crc = u32::from_le_bytes([raw[60], raw[61], raw[62], raw[63]]);
    let expected_crc = crc32_ieee(raw.split_at(60).0);
    if actual_crc != expected_crc {
        return Err(ManifestError::HeaderCrc32Mismatch {
            expected: expected_crc,
            actual: actual_crc,
        });
    }

    let mut sha = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        sha[i] = raw[28 + i];
        i += 1;
    }

    Ok(SimbotOtaManifestV1 {
        target_profile,
        board_rev_id: u16::from_le_bytes([raw[6], raw[7]]),
        version_code: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
        security_version: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        min_boot_version: u16::from_le_bytes([raw[16], raw[17]]),
        flags: u16::from_le_bytes([raw[18], raw[19]]),
        image_size_bytes: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        load_addr: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
        image_sha256: sha,
    })
}

/// 刷写前设备侧实测状态（由本地 Bootloader / MCU 运行态与边缘网关共同提供）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceOtaPrecheckState {
    pub profile: OtaTargetProfile,
    pub board_rev_id: u16,
    pub bootloader_version: u16,
    pub running_version_code: u32,
    pub min_security_version: u32,
    pub active_slot: OtaSlot,
    pub signature_verified: bool,
    pub tim1_moe_active: bool,
    pub tim8_moe_active: bool,
    pub wheel_rpm_abs: u32,
    pub bus_mv: u32,
    pub charger_float_suspect: bool,
    pub human_confirmed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtaPrecheckVeto {
    InvalidSignature,
    TargetProfileMismatch,
    BoardRevisionMismatch { expected: u16, manifest: u16 },
    BootloaderTooOld { current: u16, required: u16 },
    SecurityVersionRollback { floor: u32, candidate: u32 },
    VersionNotMonotonic { running: u32, candidate: u32 },
    InvalidPartitionLayout(LayoutError),
    ImageExceedsSlotCapacity { image_bytes: u32, slot_bytes: u32 },
    MotorOutputEnabledMoeNonZero,
    WheelsNotStopped,
    MotorBusUnderVoltage { bus_mv: u32, min_mv: u32 },
    HumanConfirmationRequired,
    ChargerFloatSuspectSgm40567,
    BatteryUnderVoltageForWirelessFlash { bus_mv: u32, min_mv: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtaPrecheckVerdict {
    AllowWriteInactiveSlot {
        write_slot: OtaSlot,
        write_offset: u32,
        slot_capacity_bytes: u32,
    },
    Veto(OtaPrecheckVeto),
}

/// 执行不可绕过的刷写前全链门禁（验签、板版匹配、引导版本、防降级、分区容量与物理安全互锁）。
pub const fn evaluate_ota_pre_flash_gate(
    manifest: &SimbotOtaManifestV1,
    state: &DeviceOtaPrecheckState,
) -> OtaPrecheckVerdict {
    if !state.signature_verified {
        return OtaPrecheckVerdict::Veto(OtaPrecheckVeto::InvalidSignature);
    }
    if (manifest.target_profile as u8) != (state.profile as u8) {
        return OtaPrecheckVerdict::Veto(OtaPrecheckVeto::TargetProfileMismatch);
    }
    if manifest.board_rev_id != state.board_rev_id {
        return OtaPrecheckVerdict::Veto(OtaPrecheckVeto::BoardRevisionMismatch {
            expected: state.board_rev_id,
            manifest: manifest.board_rev_id,
        });
    }
    if state.bootloader_version < manifest.min_boot_version {
        return OtaPrecheckVerdict::Veto(OtaPrecheckVeto::BootloaderTooOld {
            current: state.bootloader_version,
            required: manifest.min_boot_version,
        });
    }
    if manifest.security_version < state.min_security_version {
        return OtaPrecheckVerdict::Veto(OtaPrecheckVeto::SecurityVersionRollback {
            floor: state.min_security_version,
            candidate: manifest.security_version,
        });
    }
    if manifest.version_code <= state.running_version_code {
        return OtaPrecheckVerdict::Veto(OtaPrecheckVeto::VersionNotMonotonic {
            running: state.running_version_code,
            candidate: manifest.version_code,
        });
    }

    let layout = state.profile.default_layout();
    if let Err(err) = layout.validate() {
        return OtaPrecheckVerdict::Veto(OtaPrecheckVeto::InvalidPartitionLayout(err));
    }

    let write_slot = state.active_slot.opposite();
    let target_region = match write_slot {
        OtaSlot::SlotA => layout.slot_a,
        OtaSlot::SlotB => layout.slot_b,
    };
    if manifest.image_size_bytes == 0 || manifest.image_size_bytes > target_region.size_bytes {
        return OtaPrecheckVerdict::Veto(OtaPrecheckVeto::ImageExceedsSlotCapacity {
            image_bytes: manifest.image_size_bytes,
            slot_bytes: target_region.size_bytes,
        });
    }

    let motor_locked = (manifest.flags & OTA_FLAG_REQUIRES_MOTOR_SAFE_LOCK) != 0
        || matches!(state.profile, OtaTargetProfile::Stm32F103FocAb);
    if motor_locked {
        if state.tim1_moe_active || state.tim8_moe_active {
            return OtaPrecheckVerdict::Veto(OtaPrecheckVeto::MotorOutputEnabledMoeNonZero);
        }
        if state.wheel_rpm_abs > 0 {
            return OtaPrecheckVerdict::Veto(OtaPrecheckVeto::WheelsNotStopped);
        }
        if state.bus_mv < STM32_FOC_MIN_FLASH_MV {
            return OtaPrecheckVerdict::Veto(OtaPrecheckVeto::MotorBusUnderVoltage {
                bus_mv: state.bus_mv,
                min_mv: STM32_FOC_MIN_FLASH_MV,
            });
        }
        if !state.human_confirmed {
            return OtaPrecheckVerdict::Veto(OtaPrecheckVeto::HumanConfirmationRequired);
        }
    } else {
        // 无线低功耗 MCU（XIAO ESP32-C5 / UR1000）防低电与 SGM40567 浮置假满电断电写坏
        if state.charger_float_suspect {
            return OtaPrecheckVerdict::Veto(OtaPrecheckVeto::ChargerFloatSuspectSgm40567);
        }
        if state.bus_mv < ESP32_C5_MIN_FLASH_MV {
            return OtaPrecheckVerdict::Veto(
                OtaPrecheckVeto::BatteryUnderVoltageForWirelessFlash {
                    bus_mv: state.bus_mv,
                    min_mv: ESP32_C5_MIN_FLASH_MV,
                },
            );
        }
        // 物理安全红线：全部 MCU 目标刷写均需明确人工确认
        if !state.human_confirmed {
            return OtaPrecheckVerdict::Veto(OtaPrecheckVeto::HumanConfirmationRequired);
        }
    }

    OtaPrecheckVerdict::AllowWriteInactiveSlot {
        write_slot,
        write_offset: target_region.offset,
        slot_capacity_bytes: target_region.size_bytes,
    }
}

/// 试启动（Trial Boot）10 秒健康自检输入。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrialBootCheckInput {
    pub profile: OtaTargetProfile,
    pub candidate_slot: OtaSlot,
    pub candidate_version_code: u32,
    pub fallback_version_code: u32,
    pub fallback_security_version: u32,
    pub min_security_version: u32,
    pub elapsed_ms: u32,
    pub timeout_ms: u32,
    // STM32 FOC 底盘自检项
    pub moe_confirmed_zero: bool,
    pub adc_offset_calib_2000_ok: bool,
    pub imu_i2c_ok: bool,
    pub gateway_heartbeat_ok: bool,
    // XIAO ESP32-C5 无线节点自检项
    pub wifi_connected: bool,
    pub first_vd_v1_cloud_200_ok: bool,
    pub charger_float_suspect: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrialBootFault {
    WatchdogTimeout,
    MotorMoeNotZeroDuringBoot,
    AdcOffsetCalibrationFailed,
    ImuBusInitFailed,
    GatewayHeartbeatMissing,
    WifiLinkFailed,
    CloudVdV1ReceiptMissing,
    ChargerFloatAnomaly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrialBootVerdict {
    CommitMarkBooted {
        confirmed_slot: OtaSlot,
        confirmed_version_code: u32,
    },
    AutoRollbackToPreviousSlot {
        restore_slot: OtaSlot,
        restore_version_code: u32,
        fault: TrialBootFault,
    },
    /// 当备用旧槽安全版本已低于设备允许最低安全水位时，禁止违规降级并要求现场恢复评审。
    HoldSafeRecoveryRequired {
        fault: TrialBootFault,
    },
}

/// 评估新槽试启动窗口：全部物理与通信自检通过方允许 `mark_booted()`，否则看门狗自动回滚至安全旧槽。
pub const fn evaluate_trial_boot(inp: &TrialBootCheckInput) -> TrialBootVerdict {
    let fault = if inp.timeout_ms == 0 || inp.elapsed_ms > inp.timeout_ms {
        Some(TrialBootFault::WatchdogTimeout)
    } else {
        match inp.profile {
            OtaTargetProfile::Stm32F103FocAb | OtaTargetProfile::Rk3506gM0Amp => {
                if !inp.moe_confirmed_zero {
                    Some(TrialBootFault::MotorMoeNotZeroDuringBoot)
                } else if !inp.adc_offset_calib_2000_ok {
                    Some(TrialBootFault::AdcOffsetCalibrationFailed)
                } else if !inp.imu_i2c_ok {
                    Some(TrialBootFault::ImuBusInitFailed)
                } else if !inp.gateway_heartbeat_ok {
                    Some(TrialBootFault::GatewayHeartbeatMissing)
                } else {
                    None
                }
            }
            OtaTargetProfile::Esp32C5DualOta | OtaTargetProfile::Esp32C3ElrsDualOta => {
                if inp.charger_float_suspect {
                    Some(TrialBootFault::ChargerFloatAnomaly)
                } else if !inp.wifi_connected {
                    Some(TrialBootFault::WifiLinkFailed)
                } else if !inp.first_vd_v1_cloud_200_ok {
                    Some(TrialBootFault::CloudVdV1ReceiptMissing)
                } else {
                    None
                }
            }
        }
    };

    match fault {
        None => TrialBootVerdict::CommitMarkBooted {
            confirmed_slot: inp.candidate_slot,
            confirmed_version_code: inp.candidate_version_code,
        },
        Some(f) => {
            if inp.fallback_security_version < inp.min_security_version {
                TrialBootVerdict::HoldSafeRecoveryRequired { fault: f }
            } else {
                TrialBootVerdict::AutoRollbackToPreviousSlot {
                    restore_slot: inp.candidate_slot.opposite(),
                    restore_version_code: inp.fallback_version_code,
                    fault: f,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_stm32_manifest() -> SimbotOtaManifestV1 {
        SimbotOtaManifestV1 {
            target_profile: OtaTargetProfile::Stm32F103FocAb,
            board_rev_id: 0x0101,
            version_code: 10_184,
            security_version: 2,
            min_boot_version: 1,
            flags: OTA_FLAG_REQUIRES_MOTOR_SAFE_LOCK
                | OTA_FLAG_DUAL_BANK_AB_REQUIRED
                | OTA_FLAG_PRESERVE_NVS_CONFIG,
            image_size_bytes: 52_000,
            load_addr: 0x0800_9000,
            image_sha256: [0xA5; 32],
        }
    }

    fn sample_stm32_state() -> DeviceOtaPrecheckState {
        DeviceOtaPrecheckState {
            profile: OtaTargetProfile::Stm32F103FocAb,
            board_rev_id: 0x0101,
            bootloader_version: 1,
            running_version_code: 10_183,
            min_security_version: 2,
            active_slot: OtaSlot::SlotA,
            signature_verified: true,
            tim1_moe_active: false,
            tim8_moe_active: false,
            wheel_rpm_abs: 0,
            bus_mv: 48_660,
            charger_float_suspect: false,
            human_confirmed: true,
        }
    }

    #[test]
    fn test_ota_manifest_v1_roundtrip_crc32_and_dual_layouts() {
        assert_eq!(FlashPartitionLayout::STM32F103RCT6_RUST_AB_256K.validate(), Ok(()));
        assert_eq!(FlashPartitionLayout::XIAO_ESP32C5_RUST_DUAL_4M.validate(), Ok(()));

        let m = sample_stm32_manifest();
        let wire = encode_manifest_v1(&m);
        assert_eq!(wire.len(), SIMBOT_OTA_MANIFEST_V1_LEN);
        assert_eq!(decode_manifest_v1(&wire), Ok(m));

        // 单比特翻转全 64 字节任意位置必须被拒绝
        for idx in 0..wire.len() {
            let mut bad = wire;
            bad[idx] ^= 0x01;
            assert!(decode_manifest_v1(&bad).is_err(), "bit flip not rejected at byte {idx}");
        }
    }

    #[test]
    fn test_ota_precheck_stm32_board_rev_moe_and_esp32c5_sgm40567_gates() {
        let m = sample_stm32_manifest();
        let st = sample_stm32_state();
        assert_eq!(
            evaluate_ota_pre_flash_gate(&m, &st),
            OtaPrecheckVerdict::AllowWriteInactiveSlot {
                write_slot: OtaSlot::SlotB,
                write_offset: 0x0802_1000,
                slot_capacity_bytes: 96 * 1024,
            }
        );

        // 反例 1：签名合法但目标板修订号不符（板版 A 清单刷板版 B）必须拒签
        let mut wrong_rev = m;
        wrong_rev.board_rev_id = 0x0102;
        assert_eq!(
            evaluate_ota_pre_flash_gate(&wrong_rev, &st),
            OtaPrecheckVerdict::Veto(OtaPrecheckVeto::BoardRevisionMismatch {
                expected: 0x0101,
                manifest: 0x0102,
            })
        );

        // 反例 2：TIM1 MOE 使能中或轮速非零严禁进刷写
        let mut moe_on = st;
        moe_on.tim1_moe_active = true;
        assert_eq!(
            evaluate_ota_pre_flash_gate(&m, &moe_on),
            OtaPrecheckVerdict::Veto(OtaPrecheckVeto::MotorOutputEnabledMoeNonZero)
        );

        // 反例 3：超过 96 KB 槽容量的 STM32 镜像必须拒签
        let mut too_big = m;
        too_big.image_size_bytes = 96 * 1024 + 4;
        assert!(matches!(
            evaluate_ota_pre_flash_gate(&too_big, &st),
            OtaPrecheckVerdict::Veto(OtaPrecheckVeto::ImageExceedsSlotCapacity { .. })
        ));

        // 反例 4：XIAO ESP32-C5 存在 SGM40567 1.7V 浮置疑点或低电 (<3.75V) 严禁擦写 Flash
        let c5_manifest = SimbotOtaManifestV1 {
            target_profile: OtaTargetProfile::Esp32C5DualOta,
            board_rev_id: 0x0501,
            version_code: 30_100,
            security_version: 1,
            min_boot_version: 1,
            flags: OTA_FLAG_DUAL_BANK_AB_REQUIRED | OTA_FLAG_PRESERVE_NVS_CONFIG,
            image_size_bytes: 420_000,
            load_addr: 0x0002_0000,
            image_sha256: [0x5A; 32],
        };
        let mut c5_state = DeviceOtaPrecheckState {
            profile: OtaTargetProfile::Esp32C5DualOta,
            board_rev_id: 0x0501,
            bootloader_version: 1,
            running_version_code: 30_000,
            min_security_version: 1,
            active_slot: OtaSlot::SlotA,
            signature_verified: true,
            tim1_moe_active: false,
            tim8_moe_active: false,
            wheel_rpm_abs: 0,
            bus_mv: 4_102,
            charger_float_suspect: false,
            human_confirmed: false,
        };
        assert_eq!(
            evaluate_ota_pre_flash_gate(&c5_manifest, &c5_state),
            OtaPrecheckVerdict::Veto(OtaPrecheckVeto::HumanConfirmationRequired)
        );
        c5_state.human_confirmed = true;
        assert_eq!(
            evaluate_ota_pre_flash_gate(&c5_manifest, &c5_state),
            OtaPrecheckVerdict::AllowWriteInactiveSlot {
                write_slot: OtaSlot::SlotB,
                write_offset: 0x001E_0000,
                slot_capacity_bytes: 1_792 * 1024,
            }
        );
        c5_state.charger_float_suspect = true;
        assert_eq!(
            evaluate_ota_pre_flash_gate(&c5_manifest, &c5_state),
            OtaPrecheckVerdict::Veto(OtaPrecheckVeto::ChargerFloatSuspectSgm40567)
        );
        c5_state.charger_float_suspect = false;
        c5_state.bus_mv = 3_620;
        assert_eq!(
            evaluate_ota_pre_flash_gate(&c5_manifest, &c5_state),
            OtaPrecheckVerdict::Veto(OtaPrecheckVeto::BatteryUnderVoltageForWirelessFlash {
                bus_mv: 3_620,
                min_mv: ESP32_C5_MIN_FLASH_MV,
            })
        );
    }

    #[test]
    fn test_ota_trial_boot_commit_auto_rollback_and_anti_rollback_recovery_hold() {
        let mut ok_stm32 = TrialBootCheckInput {
            profile: OtaTargetProfile::Stm32F103FocAb,
            candidate_slot: OtaSlot::SlotB,
            candidate_version_code: 10_184,
            fallback_version_code: 10_183,
            fallback_security_version: 2,
            min_security_version: 2,
            elapsed_ms: 2_400,
            timeout_ms: DEFAULT_TRIAL_BOOT_TIMEOUT_MS,
            moe_confirmed_zero: true,
            adc_offset_calib_2000_ok: true,
            imu_i2c_ok: true,
            gateway_heartbeat_ok: true,
            wifi_connected: false,
            first_vd_v1_cloud_200_ok: false,
            charger_float_suspect: false,
        };
        assert_eq!(
            evaluate_trial_boot(&ok_stm32),
            TrialBootVerdict::CommitMarkBooted {
                confirmed_slot: OtaSlot::SlotB,
                confirmed_version_code: 10_184,
            }
        );

        // ADC 2000 拍零偏失败 -> 自动回滚至 Slot A (10183)
        ok_stm32.adc_offset_calib_2000_ok = false;
        assert_eq!(
            evaluate_trial_boot(&ok_stm32),
            TrialBootVerdict::AutoRollbackToPreviousSlot {
                restore_slot: OtaSlot::SlotA,
                restore_version_code: 10_183,
                fault: TrialBootFault::AdcOffsetCalibrationFailed,
            }
        );

        // 若唯一旧槽安全版本已低于最低安全水位 -> 禁止静默降级，进入现场恢复态
        ok_stm32.fallback_security_version = 1;
        assert_eq!(
            evaluate_trial_boot(&ok_stm32),
            TrialBootVerdict::HoldSafeRecoveryRequired {
                fault: TrialBootFault::AdcOffsetCalibrationFailed,
            }
        );

        // XIAO-C5 未收到云端第一帧 24B VD v1 200 OK -> 自动回滚至 ota_0
        let c5_fail = TrialBootCheckInput {
            profile: OtaTargetProfile::Esp32C5DualOta,
            candidate_slot: OtaSlot::SlotB,
            candidate_version_code: 30_100,
            fallback_version_code: 30_000,
            fallback_security_version: 1,
            min_security_version: 1,
            elapsed_ms: 9_800,
            timeout_ms: DEFAULT_TRIAL_BOOT_TIMEOUT_MS,
            moe_confirmed_zero: true,
            adc_offset_calib_2000_ok: true,
            imu_i2c_ok: true,
            gateway_heartbeat_ok: true,
            wifi_connected: true,
            first_vd_v1_cloud_200_ok: false,
            charger_float_suspect: false,
        };
        assert_eq!(
            evaluate_trial_boot(&c5_fail),
            TrialBootVerdict::AutoRollbackToPreviousSlot {
                restore_slot: OtaSlot::SlotA,
                restore_version_code: 30_000,
                fault: TrialBootFault::CloudVdV1ReceiptMissing,
            }
        );
    }
}
