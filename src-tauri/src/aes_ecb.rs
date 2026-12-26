//! AES-128-ECB + PKCS7 + Base64（与 Dr.COM 门户 a41.js `util.aes_en` 及 Python 版逐字节等价）。

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

pub const DEFAULT_KEY: &str = "5c1d5ad4dea0e8dd";

pub fn pkcs7_pad(data: &[u8]) -> Vec<u8> {
    let pad = 16 - (data.len() % 16);
    let mut out = Vec::with_capacity(data.len() + pad);
    out.extend_from_slice(data);
    out.resize(data.len() + pad, pad as u8);
    out
}

pub fn pkcs7_unpad(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.is_empty() || data.len() % 16 != 0 {
        return Err("密文长度不是 16 的整数倍".into());
    }
    let pad = *data.last().unwrap() as usize;
    if !(1..=16).contains(&pad) || !data[data.len() - pad..].iter().all(|&b| b as usize == pad) {
        return Err("PKCS7 填充不合法".into());
    }
    Ok(data[..data.len() - pad].to_vec())
}

pub fn encrypt_ecb(plaintext: &[u8], key: &str) -> Result<Vec<u8>, String> {
    let key_bytes = key.as_bytes();
    if key_bytes.len() != 16 {
        return Err("AES-128 密钥必须为 16 字节".into());
    }
    let cipher = Aes128::new_from_slice(key_bytes).map_err(|e| e.to_string())?;
    let mut buf = pkcs7_pad(plaintext);
    for chunk in buf.as_chunks_mut::<16>().0 {
        cipher.encrypt_block(chunk.into());
    }
    Ok(buf)
}

pub fn decrypt_ecb(ciphertext: &[u8], key: &str) -> Result<Vec<u8>, String> {
    let key_bytes = key.as_bytes();
    if key_bytes.len() != 16 {
        return Err("AES-128 密钥必须为 16 字节".into());
    }
    if ciphertext.len() % 16 != 0 {
        return Err("密文长度不是 16 的整数倍".into());
    }
    let cipher = Aes128::new_from_slice(key_bytes).map_err(|e| e.to_string())?;
    let mut buf = ciphertext.to_vec();
    for chunk in buf.as_chunks_mut::<16>().0 {
        cipher.decrypt_block(chunk.into());
    }
    pkcs7_unpad(&buf)
}

pub fn encrypt_b64(text: &str) -> Result<String, String> {
    Ok(B64.encode(encrypt_ecb(text.as_bytes(), DEFAULT_KEY)?))
}

#[allow(dead_code)]
pub fn decrypt_b64(token: &str) -> Result<String, String> {
    let raw = B64.decode(token).map_err(|e| e.to_string())?;
    let plain = decrypt_ecb(&raw, DEFAULT_KEY)?;
    String::from_utf8(plain).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fips_197_roundtrip() {
        let samples = [
            "",
            "a",
            "hello world",
            "13800000000@cmcc",
            "哆点 ePortal 认证",
        ];
        for s in samples {
            let enc = encrypt_b64(s).unwrap();
            let dec = decrypt_b64(&enc).unwrap();
            assert_eq!(dec, s);
        }
    }

    #[test]
    fn fips_197_single_block_vector() {
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let mut block = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        let expected = [
            0x3a, 0xd7, 0x7b, 0xb4, 0x0d, 0x7a, 0x36, 0x60, 0xa8, 0x9e, 0xca, 0xf3, 0x24, 0x66,
            0xef, 0x97,
        ];
        let cipher = Aes128::new_from_slice(&key).unwrap();
        cipher.encrypt_block((&mut block).into());
        assert_eq!(block, expected);
    }
}
