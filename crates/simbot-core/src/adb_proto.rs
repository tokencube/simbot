//! `#![no_std]` ADB 24 字节传输帧编解码、Smart-Socket 长度帧与只读安全门禁。
//!
//! 兼容 Android Debug Bridge 协议的两种标准层：
//! - 设备直连传输层（USB Bulk / Direct TCP `5555`）：固定 24 字节头 (`CNXN`/`AUTH`/`OPEN`/`OKAY`/`WRTE`/`CLSE`)；
//! - 主机代理层（ADB Smart-Socket `127.0.0.1:5037` 或 SSH 隧道）：4 位十六进制长度前缀 ASCII 帧。
//!
//! 纯 `#![no_std]`、`#![forbid(unsafe_code)]`、零堆分配、零外部依赖。

#![forbid(unsafe_code)]

pub const ADB_HEADER_LEN: usize = 24;
pub const ADB_PROTOCOL_VERSION: u32 = 0x0100_0001;
pub const ADB_MAX_PAYLOAD_DEFAULT: u32 = 1024 * 1024;

pub const A_SYNC: u32 = 0x434e_5953; // "SYNC"
pub const A_CNXN: u32 = 0x4e58_4e43; // "CNXN"
pub const A_OPEN: u32 = 0x4e45_504f; // "OPEN"
pub const A_OKAY: u32 = 0x5941_4b4f; // "OKAY"
pub const A_CLSE: u32 = 0x4553_4c43; // "CLSE"
pub const A_WRTE: u32 = 0x4554_5257; // "WRTE"
pub const A_AUTH: u32 = 0x4854_5541; // "AUTH"

pub const ADB_AUTH_TOKEN: u32 = 1;
pub const ADB_AUTH_SIGNATURE: u32 = 2;
pub const ADB_AUTH_RSAPUBLICKEY: u32 = 3;

/// ADB 24 字节消息头（小端序）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdbHeader {
    pub command: u32,
    pub arg0: u32,
    pub arg1: u32,
    pub data_length: u32,
    pub data_crc32: u32,
    pub magic: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdbProtoError {
    BadMagic,
    UnknownCommand,
    PayloadChecksumMismatch,
    BadHexLength,
}

/// 计算 ADB 载荷校验和（ADB 协议定义为字节无符号累加和 mod 2^32）。
pub fn adb_payload_checksum(data: &[u8]) -> u32 {
    let mut sum: u32 = 0;
    for &b in data {
        sum = sum.wrapping_add(u32::from(b));
    }
    sum
}

impl AdbHeader {
    pub fn new(command: u32, arg0: u32, arg1: u32, payload: &[u8]) -> Self {
        Self {
            command,
            arg0,
            arg1,
            data_length: payload.len() as u32,
            data_crc32: adb_payload_checksum(payload),
            magic: command ^ 0xffff_ffff,
        }
    }

    pub const fn encode(self) -> [u8; ADB_HEADER_LEN] {
        let mut out = [0u8; ADB_HEADER_LEN];
        let c = self.command.to_le_bytes();
        let a0 = self.arg0.to_le_bytes();
        let a1 = self.arg1.to_le_bytes();
        let dl = self.data_length.to_le_bytes();
        let dc = self.data_crc32.to_le_bytes();
        let m = self.magic.to_le_bytes();
        out[0] = c[0]; out[1] = c[1]; out[2] = c[2]; out[3] = c[3];
        out[4] = a0[0]; out[5] = a0[1]; out[6] = a0[2]; out[7] = a0[3];
        out[8] = a1[0]; out[9] = a1[1]; out[10] = a1[2]; out[11] = a1[3];
        out[12] = dl[0]; out[13] = dl[1]; out[14] = dl[2]; out[15] = dl[3];
        out[16] = dc[0]; out[17] = dc[1]; out[18] = dc[2]; out[19] = dc[3];
        out[20] = m[0]; out[21] = m[1]; out[22] = m[2]; out[23] = m[3];
        out
    }

    pub fn decode(raw: &[u8; ADB_HEADER_LEN]) -> Result<Self, AdbProtoError> {
        let command = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let arg0 = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let arg1 = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let data_length = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let data_crc32 = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
        let magic = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
        if magic != (command ^ 0xffff_ffff) {
            return Err(AdbProtoError::BadMagic);
        }
        match command {
            A_SYNC | A_CNXN | A_OPEN | A_OKAY | A_CLSE | A_WRTE | A_AUTH => {}
            _ => return Err(AdbProtoError::UnknownCommand),
        }
        Ok(Self {
            command,
            arg0,
            arg1,
            data_length,
            data_crc32,
            magic,
        })
    }

    pub fn verify_payload(&self, payload: &[u8]) -> Result<(), AdbProtoError> {
        if payload.len() as u32 != self.data_length {
            return Err(AdbProtoError::PayloadChecksumMismatch);
        }
        // ADB v1.0.0.1 skips checksum validation on newer daemons when crc==0,
        // otherwise verify exact sum.
        if self.data_crc32 != 0 && adb_payload_checksum(payload) != self.data_crc32 {
            return Err(AdbProtoError::PayloadChecksumMismatch);
        }
        Ok(())
    }
}

/// 编码 ADB Smart-Socket 4 字节小写十六进制长度前缀（如 `000c`）。
pub fn encode_smart_len(len: usize) -> Option<[u8; 4]> {
    if len > 0xffff {
        return None;
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    Some([
        HEX[(len >> 12) & 0xf],
        HEX[(len >> 8) & 0xf],
        HEX[(len >> 4) & 0xf],
        HEX[len & 0xf],
    ])
}

/// 解码 ADB Smart-Socket 4 字节十六进制长度前缀。
pub fn decode_smart_len(raw: &[u8; 4]) -> Result<usize, AdbProtoError> {
    let mut val: usize = 0;
    for &b in raw {
        let nibble = match b {
            b'0'..=b'9' => (b - b'0') as usize,
            b'a'..=b'f' => (b - b'a' + 10) as usize,
            b'A'..=b'F' => (b - b'A' + 10) as usize,
            _ => return Err(AdbProtoError::BadHexLength),
        };
        val = (val << 4) | nibble;
    }
    Ok(val)
}

/// ADB shell 只读安全分级（遵循 `Shan IO` 默认只读原则）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdbShellSafety {
    ReadOnlyAllowed,
    VetoWriteRequiresFlag,
}

impl AdbShellSafety {
    pub const fn code(self) -> &'static str {
        match self {
            Self::ReadOnlyAllowed => "PASS_ADB_READONLY",
            Self::VetoWriteRequiresFlag => "VETO_ADB_WRITE_REQUIRES_FLAG",
        }
    }
}

/// 严格保守的只读命令判定：禁止任何重定向/管道写入/多命令拼接/危险二进制。
pub fn classify_adb_shell_command(cmd: &str) -> AdbShellSafety {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return AdbShellSafety::VetoWriteRequiresFlag;
    }
    // 禁止任何 shell 控制连接符或重定向（防 `uname; rm -rf /` 注入）
    for ch in trimmed.chars() {
        if matches!(ch, ';' | '&' | '|' | '>' | '<' | '`' | '$' | '\n' | '\r') {
            return AdbShellSafety::VetoWriteRequiresFlag;
        }
    }
    let first = trimmed.split_whitespace().next().unwrap_or("");
    let bin = first.rsplit('/').next().unwrap_or(first);
    match bin {
        "uname" | "uptime" | "id" | "whoami" | "pwd" | "date" | "hostname" | "ls" | "df"
        | "free" | "ps" | "lsusb" | "lspci" | "lsmod" | "ip" | "ifconfig" | "dmesg" | "getprop"
        | "cat" | "head" | "tail" | "wc" | "stat" | "sha256sum" | "md5sum" | "readlink"
        | "simbot" | "simbot-oss" => AdbShellSafety::ReadOnlyAllowed,
        _ => AdbShellSafety::VetoWriteRequiresFlag,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adb_24_byte_header_roundtrip_and_magic_veto() {
        let payload = b"host::simbot-0.1\0";
        let hdr = AdbHeader::new(A_CNXN, ADB_PROTOCOL_VERSION, ADB_MAX_PAYLOAD_DEFAULT, payload);
        let raw = hdr.encode();
        let dec = AdbHeader::decode(&raw).unwrap();
        assert_eq!(dec, hdr);
        dec.verify_payload(payload).unwrap();

        let mut bad = raw;
        bad[20] ^= 0x01;
        assert_eq!(AdbHeader::decode(&bad), Err(AdbProtoError::BadMagic));
    }

    #[test]
    fn smart_socket_hex_len_roundtrip() {
        let enc = encode_smart_len(0x001a).unwrap();
        assert_eq!(&enc, b"001a");
        assert_eq!(decode_smart_len(&enc).unwrap(), 26);
        assert!(encode_smart_len(0x1_0000).is_none());
    }

    #[test]
    fn adb_shell_safety_blocks_chaining_redirection_and_mutating_cmds() {
        assert_eq!(
            classify_adb_shell_command("uname -a"),
            AdbShellSafety::ReadOnlyAllowed
        );
        assert_eq!(
            classify_adb_shell_command("cat /sys/bus/iio/devices/iio:device0/in_voltage_scale"),
            AdbShellSafety::ReadOnlyAllowed
        );
        assert_eq!(
            classify_adb_shell_command("uname -a; rm -rf /tmp/x"),
            AdbShellSafety::VetoWriteRequiresFlag
        );
        assert_eq!(
            classify_adb_shell_command("cat /proc/uptime > /tmp/out"),
            AdbShellSafety::VetoWriteRequiresFlag
        );
        assert_eq!(
            classify_adb_shell_command("chmod -x /etc/init.d/demo"),
            AdbShellSafety::VetoWriteRequiresFlag
        );
        assert_eq!(
            classify_adb_shell_command("dd if=/dev/zero of=/dev/mmcblk0"),
            AdbShellSafety::VetoWriteRequiresFlag
        );
    }
}
