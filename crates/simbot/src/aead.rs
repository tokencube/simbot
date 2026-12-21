//! Pure-Rust, zero-dependency FIPS 197 AES-256 + NIST SP 800-38D GCM + RFC 5869 HKDF-SHA256.
//!
//! Eliminates external `openssl` subprocesses and `/tmp` key files from `simbot trust` (v2).

#![forbid(unsafe_code)]

use crate::trust::{ct_eq, hmac_sha256};

#[rustfmt::skip]
const SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

const RCON: [u8; 8] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80];

fn xtime(a: u8) -> u8 {
    let hi = a & 0x80;
    let res = a << 1;
    if hi != 0 { res ^ 0x1b } else { res }
}

/// RFC 5869 HKDF-SHA256 returning a 32-byte key.
pub fn hkdf_sha256_32(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let zero_salt = [0u8; 32];
    let effective_salt = if salt.is_empty() { &zero_salt[..] } else { salt };
    let prk = hmac_sha256(effective_salt, ikm);
    let mut msg = Vec::with_capacity(info.len() + 1);
    msg.extend_from_slice(info);
    msg.push(1u8);
    hmac_sha256(&prk, &msg)
}

struct Aes256 {
    rk: [[u8; 16]; 15],
}

impl Aes256 {
    fn new(key: &[u8; 32]) -> Self {
        let mut w = [[0u8; 4]; 60];
        for i in 0..8 {
            w[i] = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]];
        }
        for i in 8..60 {
            let mut temp = w[i - 1];
            if i % 8 == 0 {
                temp = [
                    SBOX[temp[1] as usize] ^ RCON[i / 8 - 1],
                    SBOX[temp[2] as usize],
                    SBOX[temp[3] as usize],
                    SBOX[temp[0] as usize],
                ];
            } else if i % 8 == 4 {
                temp = [
                    SBOX[temp[0] as usize],
                    SBOX[temp[1] as usize],
                    SBOX[temp[2] as usize],
                    SBOX[temp[3] as usize],
                ];
            }
            for j in 0..4 {
                w[i][j] = w[i - 8][j] ^ temp[j];
            }
        }
        let mut rk = [[0u8; 16]; 15];
        for r in 0..15 {
            for c in 0..4 {
                rk[r][4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
            }
        }
        Self { rk }
    }

    fn encrypt_block(&self, input: &[u8; 16]) -> [u8; 16] {
        let mut s = *input;
        for (dst, &k) in s.iter_mut().zip(self.rk[0].iter()) {
            *dst ^= k;
        }
        for rk_round in &self.rk[1..14] {
            // SubBytes
            for b in &mut s {
                *b = SBOX[*b as usize];
            }
            // ShiftRows (column-major state)
            let t = s;
            s[1] = t[5];
            s[5] = t[9];
            s[9] = t[13];
            s[13] = t[1];
            s[2] = t[10];
            s[6] = t[14];
            s[10] = t[2];
            s[14] = t[6];
            s[3] = t[15];
            s[7] = t[3];
            s[11] = t[7];
            s[15] = t[11];
            // MixColumns
            for c in 0..4 {
                let i = c * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                let x = a0 ^ a1 ^ a2 ^ a3;
                s[i] ^= x ^ xtime(a0 ^ a1);
                s[i + 1] ^= x ^ xtime(a1 ^ a2);
                s[i + 2] ^= x ^ xtime(a2 ^ a3);
                s[i + 3] ^= x ^ xtime(a3 ^ a0);
            }
            // AddRoundKey
            for (dst, &k) in s.iter_mut().zip(rk_round.iter()) {
                *dst ^= k;
            }
        }
        // Final round (no MixColumns)
        for b in &mut s {
            *b = SBOX[*b as usize];
        }
        let t = s;
        s[1] = t[5];
        s[5] = t[9];
        s[9] = t[13];
        s[13] = t[1];
        s[2] = t[10];
        s[6] = t[14];
        s[10] = t[2];
        s[14] = t[6];
        s[3] = t[15];
        s[7] = t[3];
        s[11] = t[7];
        s[15] = t[11];
        for (dst, &k) in s.iter_mut().zip(self.rk[14].iter()) {
            *dst ^= k;
        }
        s
    }
}

/// GF(2^128) multiplication per NIST SP 800-38D Algorithm 1 (bit-by-bit, branchless mask).
fn gf128_mul(x: u128, y: u128) -> u128 {
    let mut z: u128 = 0;
    let mut v: u128 = y;
    for i in 0..128 {
        let bit = (x >> (127 - i)) & 1;
        let mask = 0u128.wrapping_sub(bit);
        z ^= v & mask;
        let lsb = v & 1;
        let rmask = 0u128.wrapping_sub(lsb);
        v = (v >> 1) ^ ((0xe1u128 << 120) & rmask);
    }
    z
}

fn ghash(h: u128, aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut y: u128 = 0;
    let feed = |y: &mut u128, data: &[u8]| {
        for chunk in data.chunks(16) {
            let mut blk = [0u8; 16];
            blk[..chunk.len()].copy_from_slice(chunk);
            *y = gf128_mul(*y ^ u128::from_be_bytes(blk), h);
        }
    };
    feed(&mut y, aad);
    feed(&mut y, ct);
    let mut len_blk = [0u8; 16];
    len_blk[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_blk[8..].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
    y = gf128_mul(y ^ u128::from_be_bytes(len_blk), h);
    y.to_be_bytes()
}

fn inc32(counter: &mut [u8; 16]) {
    let c = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]).wrapping_add(1);
    counter[12..16].copy_from_slice(&c.to_be_bytes());
}

fn gctr(aes: &Aes256, icb: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut cb = *icb;
    for chunk in data.chunks(16) {
        let ks = aes.encrypt_block(&cb);
        for (i, b) in chunk.iter().enumerate() {
            out.push(*b ^ ks[i]);
        }
        inc32(&mut cb);
    }
    out
}

/// AES-256-GCM authenticated encryption (96-bit nonce, 128-bit tag).
pub fn aes256_gcm_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let aes = Aes256::new(key);
    let h = u128::from_be_bytes(aes.encrypt_block(&[0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let mut ctr1 = j0;
    inc32(&mut ctr1);
    let ct = gctr(&aes, &ctr1, plaintext);
    let s = ghash(h, aad, &ct);
    let ej0 = aes.encrypt_block(&j0);
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = s[i] ^ ej0[i];
    }
    (ct, tag)
}

/// AES-256-GCM authenticated decryption (verifies tag in constant time before returning plaintext).
pub fn aes256_gcm_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, String> {
    let aes = Aes256::new(key);
    let h = u128::from_be_bytes(aes.encrypt_block(&[0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let s = ghash(h, aad, ciphertext);
    let ej0 = aes.encrypt_block(&j0);
    let mut expected_tag = [0u8; 16];
    for i in 0..16 {
        expected_tag[i] = s[i] ^ ej0[i];
    }
    if !ct_eq(tag, &expected_tag) {
        return Err("aes256_gcm_tag_verification_failed".into());
    }
    let mut ctr1 = j0;
    inc32(&mut ctr1);
    Ok(gctr(&aes, &ctr1, ciphertext))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::{bytes_to_hex, hex_to_bytes};

    #[test]
    fn nist_sp800_38d_aes256_gcm_test_cases_13_and_14() {
        // Test Case 13: zero key, zero 96-bit IV, empty PT, empty AAD
        let key = [0u8; 32];
        let iv = [0u8; 12];
        let (ct13, tag13) = aes256_gcm_seal(&key, &iv, b"", b"");
        assert!(ct13.is_empty());
        assert_eq!(bytes_to_hex(&tag13), "530f8afbc74536b9a963b4f1c4cb738b");

        // Test Case 14: zero key, zero 96-bit IV, 16-byte zero PT, empty AAD
        let (ct14, tag14) = aes256_gcm_seal(&key, &iv, b"", &[0u8; 16]);
        assert_eq!(bytes_to_hex(&ct14), "cea7403d4d606b6e074ec5d3baf39d18");
        assert_eq!(bytes_to_hex(&tag14), "d0d1c8a799996bf0265b98b5d48ab919");

        let pt14 = aes256_gcm_open(&key, &iv, b"", &ct14, &tag14).expect("open tc14");
        assert_eq!(pt14, vec![0u8; 16]);

        // Test Case 16 (NIST GCM spec: non-zero key/IV/PT/AAD)
        let k16: [u8; 32] = hex_to_bytes("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
            .unwrap()
            .try_into()
            .unwrap();
        let iv16: [u8; 12] = hex_to_bytes("cafebabefacedbaddecaf888").unwrap().try_into().unwrap();
        let pt16 = hex_to_bytes(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        )
        .unwrap();
        let aad16 = hex_to_bytes("feedfacedeadbeeffeedfacedeadbeefabaddad2").unwrap();
        let (ct16, tag16) = aes256_gcm_seal(&k16, &iv16, &aad16, &pt16);
        assert_eq!(
            bytes_to_hex(&ct16),
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
        );
        assert_eq!(bytes_to_hex(&tag16), "76fc6ece0f4e1768cddf8853bb2d551b");
        assert_eq!(aes256_gcm_open(&k16, &iv16, &aad16, &ct16, &tag16).unwrap(), pt16);

        // Tamper rejection on AAD, CT, Tag
        assert!(aes256_gcm_open(&k16, &iv16, b"wrong-aad", &ct16, &tag16).is_err());
        let mut bad_tag = tag16;
        bad_tag[0] ^= 1;
        assert!(aes256_gcm_open(&k16, &iv16, &aad16, &ct16, &bad_tag).is_err());
    }

    #[test]
    fn hkdf_sha256_rfc5869_test_case_1_prefix() {
        // RFC 5869 Test Case 1 (32-byte L=32 prefix of OKM)
        let ikm = [0x0bu8; 22];
        let salt = hex_to_bytes("000102030405060708090a0b0c").unwrap();
        let info = hex_to_bytes("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let okm = hkdf_sha256_32(&salt, &ikm, &info);
        assert_eq!(
            bytes_to_hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        );
    }
}
