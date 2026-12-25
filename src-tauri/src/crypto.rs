//! Windows DPAPI 凭据加密（与 Python 3.x 完全互通：同一熵值 `campus-net-login/v1`、强制 `CRYPTPROTECT_UI_FORBIDDEN`）
//! 以及基于 Win32 命名互斥体的单实例锁。明文密码用 `Zeroizing<String>` 持有，离开作用域自动清零。

#[cfg(windows)]
use base64::engine::general_purpose::STANDARD as B64;
#[cfg(windows)]
use base64::Engine;
use zeroize::{Zeroize, Zeroizing};

#[cfg(windows)]
const ENTROPY: &[u8] = b"campus-net-login/v1";

/// 通过 `zeroize`（内部使用 volatile 写入 + compiler fence）安全清零敏感字节切片，
/// 避免在 release / LTO 编译下被 dead-store elimination 优化移除。
#[cfg_attr(not(windows), allow(dead_code))]
#[inline]
fn zeroize_bytes(buf: &mut [u8]) {
    buf.zeroize();
}

#[cfg(windows)]
pub fn protect(plaintext: &str) -> Result<String, String> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    // 使用 Zeroizing 持有明文输入，并在调用完 DPAPI 后立即显式 zeroize()
    let mut input = Zeroizing::new(plaintext.as_bytes().to_vec());
    let mut entropy = ENTROPY.to_vec();
    let desc: Vec<u16> = "campus-net-login\0".encode_utf16().collect();

    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: input.len() as u32,
        pbData: input.as_mut_ptr(),
    };
    let ent_blob = CRYPT_INTEGER_BLOB {
        cbData: entropy.len() as u32,
        pbData: entropy.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            desc.as_ptr(),
            &ent_blob,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    // 立即使用 zeroize 清零输入缓冲区（防止 release/LTO 消除，同时离开作用域也会再次清零）
    input.zeroize();

    if ok == 0 {
        return Err("CryptProtectData 调用失败".into());
    }

    let encoded = unsafe {
        let s = if !out_blob.pbData.is_null() && out_blob.cbData > 0 {
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            B64.encode(slice)
        } else {
            String::new()
        };
        if !out_blob.pbData.is_null() {
            LocalFree(out_blob.pbData as _);
        }
        s
    };
    Ok(encoded)
}

#[cfg(windows)]
pub fn unprotect(ciphertext_b64: &str) -> Result<Zeroizing<String>, String> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let mut raw = B64
        .decode(ciphertext_b64.trim())
        .map_err(|_| "密文不是合法的 Base64".to_string())?;
    let mut entropy = ENTROPY.to_vec();

    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: raw.len() as u32,
        pbData: raw.as_mut_ptr(),
    };
    let ent_blob = CRYPT_INTEGER_BLOB {
        cbData: entropy.len() as u32,
        pbData: entropy.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    let mut desc_ptr: *mut u16 = ptr::null_mut();

    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            &mut desc_ptr,
            &ent_blob,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };

    if ok == 0 {
        return Err("已保存的密码无法在本机解密（通常是换了 Windows 用户或换了电脑）".into());
    }

    let result = unsafe {
        let mut owned = if !out_blob.pbData.is_null() && out_blob.cbData > 0 {
            let slice = std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
            let copied = Zeroizing::new(slice.to_vec());
            // 统一使用 zeroize 清零 DPAPI 输出缓冲（volatile 写 + 内存屏障），避免被编译器优化掉
            zeroize_bytes(slice);
            copied
        } else {
            Zeroizing::new(Vec::new())
        };
        if !out_blob.pbData.is_null() {
            LocalFree(out_blob.pbData as _);
        }
        if !desc_ptr.is_null() {
            LocalFree(desc_ptr as _);
        }
        let bytes = std::mem::take(&mut *owned);
        String::from_utf8(bytes)
            .map(Zeroizing::new)
            .map_err(|err| {
                let mut invalid = err.into_bytes();
                invalid.zeroize();
                "解密结果不是合法 UTF-8".to_string()
            })
    };
    result
}

#[cfg(not(windows))]
pub fn protect(_plaintext: &str) -> Result<String, String> {
    Err("非 Windows 平台暂未启用系统密钥环，已拒绝以非加密方式保存密码".into())
}

#[cfg(not(windows))]
pub fn unprotect(_ciphertext_b64: &str) -> Result<Zeroizing<String>, String> {
    Err("非 Windows 平台暂未启用系统密钥环，无法解密凭据".into())
}

#[cfg(windows)]
pub struct SingleInstanceGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
unsafe impl Send for SingleInstanceGuard {}
#[cfg(windows)]
unsafe impl Sync for SingleInstanceGuard {}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(windows)]
pub fn try_acquire_mutex(name: &str) -> Option<SingleInstanceGuard> {
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;

    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let handle = unsafe { CreateMutexW(ptr::null(), 0, wide.as_ptr()) };
    if handle.is_null() {
        return None;
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe { CloseHandle(handle) };
        return None;
    }
    Some(SingleInstanceGuard { handle })
}

#[cfg(windows)]
pub fn is_mutex_held(name: &str) -> bool {
    try_acquire_mutex(name).is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeroize_bytes_clears_plaintext_buffer() {
        let mut buf = b"Campus@Pass 2026!".to_vec();
        zeroize_bytes(&mut buf);
        assert!(buf.iter().all(|&b| b == 0));

        let mut z = Zeroizing::new(b"secret-token".to_vec());
        z.zeroize();
        assert!(z.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_roundtrip() {
        let secret = "Campus@Pass 2026!";
        let enc = protect(secret).expect("DPAPI protect");
        let dec = unprotect(&enc).expect("DPAPI unprotect");
        assert_eq!(&*dec, secret);
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_refuses_plaintext_storage() {
        assert!(protect("secret").is_err());
        assert!(unprotect("c2VjcmV0").is_err());
    }
}
