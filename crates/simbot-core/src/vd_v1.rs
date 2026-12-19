//! `24B VD v1` 线帧编解码：CRC-8-ATM 校验与三条合理性检查（窗口非零、样本非零、温度上下界有序）。
//!
//! CRC-8 只检出传输错误，不防有意篡改；`#![forbid(unsafe_code)]`、零堆分配。

#![forbid(unsafe_code)]

pub const VD_V1_MAGIC: [u8; 2] = [0x56, 0x44]; // 'V', 'D'
pub const VD_V1_VERSION: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum VdV1Error {
    InvalidLength,
    InvalidMagic,
    UnsupportedVersion,
    CrcMismatch { expected: u8, actual: u8 },
    InvalidHex,
    ConservationViolation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VdV1Sketch {
    pub anomaly_mask: u8,
    pub window_start_s: u32,
    pub window_span_s: u16,
    pub discarded_samples: u32,
    pub kept_slices: u16,
    pub min_halo_ua: u16,
    pub ntc_min_plus40: u8,
    pub ntc_max_plus40: u8,
    pub max_dt_mdeg_per_s: u16,
    pub prev_crc8: u8,
    pub sketch_crc8: u8,
}

/// 标准 CRC-8-ATM（多项式 `0x07`，初值 `0x00`），与 C / Python / Go / WASM 全端逐比特一致。
pub fn crc8_atm(data: &[u8]) -> u8 {
    let mut crc: u8 = 0x00;
    for &byte in data {
        crc ^= byte;
        for _ in 0..8 {
            if (crc & 0x80) != 0 {
                crc = (crc << 1) ^ 0x07;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// 编码并加盖 CRC-8-ATM 封签，返回 24 字节小端 `VD v1` 帧。
pub fn encode_vd_v1_sketch(sk: &VdV1Sketch) -> [u8; 24] {
    let mut out = [0u8; 24];
    out[0] = VD_V1_MAGIC[0];
    out[1] = VD_V1_MAGIC[1];
    out[2] = VD_V1_VERSION;
    out[3] = sk.anomaly_mask;
    out[4..8].copy_from_slice(&sk.window_start_s.to_le_bytes());
    out[8..10].copy_from_slice(&sk.window_span_s.to_le_bytes());
    out[10..14].copy_from_slice(&sk.discarded_samples.to_le_bytes());
    out[14..16].copy_from_slice(&sk.kept_slices.to_le_bytes());
    out[16..18].copy_from_slice(&sk.min_halo_ua.to_le_bytes());
    out[18] = sk.ntc_min_plus40;
    out[19] = sk.ntc_max_plus40;
    out[20..22].copy_from_slice(&sk.max_dt_mdeg_per_s.to_le_bytes());
    out[22] = sk.prev_crc8;
    out[23] = crc8_atm(&out[..23]);
    out
}

/// 核验 24 字节 `VD v1` 帧头、版本与 CRC-8-ATM，零拷贝解析为强类型结构。
pub fn decode_vd_v1_sketch(raw: &[u8]) -> Result<VdV1Sketch, VdV1Error> {
    if raw.len() != 24 {
        return Err(VdV1Error::InvalidLength);
    }
    if raw[0] != VD_V1_MAGIC[0] || raw[1] != VD_V1_MAGIC[1] {
        return Err(VdV1Error::InvalidMagic);
    }
    if raw[2] != VD_V1_VERSION {
        return Err(VdV1Error::UnsupportedVersion);
    }
    let expected = crc8_atm(&raw[..23]);
    if raw[23] != expected {
        return Err(VdV1Error::CrcMismatch {
            expected,
            actual: raw[23],
        });
    }
    let sk = VdV1Sketch {
        anomaly_mask: raw[3],
        window_start_s: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        window_span_s: u16::from_le_bytes([raw[8], raw[9]]),
        discarded_samples: u32::from_le_bytes([raw[10], raw[11], raw[12], raw[13]]),
        kept_slices: u16::from_le_bytes([raw[14], raw[15]]),
        min_halo_ua: u16::from_le_bytes([raw[16], raw[17]]),
        ntc_min_plus40: raw[18],
        ntc_max_plus40: raw[19],
        max_dt_mdeg_per_s: u16::from_le_bytes([raw[20], raw[21]]),
        prev_crc8: raw[22],
        sketch_crc8: raw[23],
    };
    let total_samples = sk.discarded_samples.saturating_add(sk.kept_slices as u32);
    if sk.window_span_s == 0 || total_samples == 0 || sk.ntc_min_plus40 > sk.ntc_max_plus40 {
        return Err(VdV1Error::ConservationViolation);
    }
    Ok(sk)
}

/// 解析定长十六进制字符串到输出切片（纯算子，不依赖第三方 hex crate）。
pub fn parse_hex_into(hex_str: &str, out: &mut [u8]) -> Result<(), VdV1Error> {
    let trimmed = hex_str.trim();
    if trimmed.len() != out.len() * 2 {
        return Err(VdV1Error::InvalidLength);
    }
    let bytes = trimmed.as_bytes();
    for i in 0..out.len() {
        let hi = decode_nibble(bytes[i * 2]).ok_or(VdV1Error::InvalidHex)?;
        let lo = decode_nibble(bytes[i * 2 + 1]).ok_or(VdV1Error::InvalidHex)?;
        out[i] = (hi << 4) | lo;
    }
    Ok(())
}

fn decode_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vd_v1_roundtrip_and_bit_flip_rejection() {
        let sk = VdV1Sketch {
            anomaly_mask: 0x02,
            window_start_s: 1_797_465_600,
            window_span_s: 600,
            discarded_samples: 595_988,
            kept_slices: 2,
            min_halo_ua: 1150,
            ntc_min_plus40: 129,
            ntc_max_plus40: 151,
            max_dt_mdeg_per_s: 180,
            prev_crc8: 0x4D,
            sketch_crc8: 0,
        };
        let wire = encode_vd_v1_sketch(&sk);
        let decoded = decode_vd_v1_sketch(&wire).expect("valid 24B VD v1");
        assert_eq!(decoded.discarded_samples, 595_988);
        assert_eq!(decoded.min_halo_ua, 1150);
        assert_eq!(decoded.prev_crc8, 0x4D);

        let mut tampered = wire;
        tampered[10] ^= 0x01;
        assert!(matches!(
            decode_vd_v1_sketch(&tampered),
            Err(VdV1Error::CrcMismatch { .. })
        ));
    }
}
