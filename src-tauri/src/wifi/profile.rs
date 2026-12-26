//! WLAN Profile 构造/读写、纯原生直连、断开与忽略网络管理。

use super::adapter::snapshot;
use super::xml_escape;

const PROFILE_NOT_SAVED_MARKER: &str = "但 Windows 未保存新配置";

#[cfg(windows)]
fn format_profile_not_saved_error(target: &str, rc: u32) -> String {
    format!("已连接 {target}，{PROFILE_NOT_SAVED_MARKER}（错误码 {rc}），原有配置未覆盖")
}

/// 判断连接错误是否属于“已关联目标 Wi-Fi，但 Windows 拒绝保存临时配置（不覆盖已有档案）”。
pub fn is_connected_profile_not_saved(err: &str) -> bool {
    err.starts_with("已连接 ") && err.contains(PROFILE_NOT_SAVED_MARKER)
}

/// 构造 Windows WLANProfile v1 XML（支持 Open / WPAPSK / WPA2PSK / WPA3SAE，自动适配中文 SSID 十六进制编码）。
pub fn build_wlan_profile_xml(
    ssid: &[u8],
    auth_type: &str,
    cipher_type: &str,
    passphrase: Option<&str>,
) -> String {
    let hex: String = ssid.iter().map(|b| format!("{b:02X}")).collect();
    let escaped_ssid = xml_escape(&super::decode_ssid(ssid));
    let key = passphrase.unwrap_or("");

    if key.is_empty() || auth_type.eq_ignore_ascii_case("open") {
        return format!(
            r#"<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>{escaped_ssid}</name>
  <SSIDConfig>
    <SSID>
      <hex>{hex}</hex>
      <name>{escaped_ssid}</name>
    </SSID>
    <nonBroadcast>true</nonBroadcast>
  </SSIDConfig>
  <connectionType>ESS</connectionType>
  <connectionMode>manual</connectionMode>
  <MSM>
    <security>
      <authEncryption>
        <authentication>open</authentication>
        <encryption>none</encryption>
        <useOneX>false</useOneX>
      </authEncryption>
    </security>
  </MSM>
</WLANProfile>"#
        );
    }

    let auth = match auth_type {
        "WPA3SAE" => "WPA3SAE",
        "WPAPSK" => "WPAPSK",
        _ => "WPA2PSK",
    };
    let cipher = match cipher_type {
        "TKIP" => "TKIP",
        _ => "AES",
    };
    let escaped_key = xml_escape(key);

    format!(
        r#"<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>{escaped_ssid}</name>
  <SSIDConfig>
    <SSID>
      <hex>{hex}</hex>
      <name>{escaped_ssid}</name>
    </SSID>
    <nonBroadcast>true</nonBroadcast>
  </SSIDConfig>
  <connectionType>ESS</connectionType>
  <connectionMode>manual</connectionMode>
  <MSM>
    <security>
      <authEncryption>
        <authentication>{auth}</authentication>
        <encryption>{cipher}</encryption>
        <useOneX>false</useOneX>
      </authEncryption>
      <sharedKey>
        <keyType>passPhrase</keyType>
        <protected>false</protected>
        <keyMaterial>{escaped_key}</keyMaterial>
      </sharedKey>
    </security>
  </MSM>
</WLANProfile>"#
    )
}

/// 切换 WLAN Profile XML 中的 `<connectionMode>`（`auto` ↔ `manual`）。
pub fn rewrite_profile_connection_mode(xml: &str, auto_connect: bool) -> String {
    let target = if auto_connect {
        "<connectionMode>auto</connectionMode>"
    } else {
        "<connectionMode>manual</connectionMode>"
    };
    if xml.contains("<connectionMode>auto</connectionMode>") {
        xml.replacen("<connectionMode>auto</connectionMode>", target, 1)
    } else if xml.contains("<connectionMode>manual</connectionMode>") {
        xml.replacen("<connectionMode>manual</connectionMode>", target, 1)
    } else if let Some(idx) = xml.find("</connectionType>") {
        let insert_at = idx + "</connectionType>".len();
        format!("{}\n  {target}{}", &xml[..insert_at], &xml[insert_at..])
    } else {
        xml.to_string()
    }
}

#[cfg(windows)]
pub(super) unsafe fn read_profile_xml(
    handle: windows_sys::Win32::Foundation::HANDLE,
    guid: &windows_sys::core::GUID,
    profile_name: &str,
    include_key: bool,
) -> Option<String> {
    use std::ptr;
    use windows_sys::Win32::NetworkManagement::WiFi::{WlanFreeMemory, WlanGetProfile};
    const WLAN_PROFILE_GET_PLAINTEXT_KEY: u32 = 4;

    let wide: Vec<u16> = profile_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut xml_ptr: windows_sys::core::PWSTR = ptr::null_mut();
    let mut flags: u32 = if include_key {
        WLAN_PROFILE_GET_PLAINTEXT_KEY
    } else {
        0
    };
    let mut access: u32 = 0;
    let rc = WlanGetProfile(
        handle,
        guid,
        wide.as_ptr(),
        ptr::null(),
        &mut xml_ptr,
        &mut flags,
        &mut access,
    );
    if rc != 0 || xml_ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while *xml_ptr.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(xml_ptr, len);
    let xml = String::from_utf16_lossy(slice);
    WlanFreeMemory(xml_ptr as _);
    Some(xml)
}

/// 已有档案按名称连接，新密钥仅在确认关联后保存，失败时不改动任何已有档案。
#[cfg(windows)]
fn native_wlan_connect_profile(
    target: &str,
    profile_name: &str,
    temporary_xml: Option<&str>,
    ssid_bytes: Option<&[u8]>,
) -> Result<bool, String> {
    use std::ptr;
    use windows_sys::Win32::NetworkManagement::WiFi::{
        dot11_BSS_type_infrastructure, wlan_connection_mode_profile,
        wlan_connection_mode_temporary_profile, wlan_interface_state_connected, WlanCloseHandle,
        WlanConnect, WlanEnumInterfaces, WlanFreeMemory, WlanOpenHandle, WlanSaveTemporaryProfile,
        WLAN_CONNECTION_PARAMETERS, WLAN_INTERFACE_INFO_LIST,
        WLAN_PROFILE_CONNECTION_MODE_SET_BY_CLIENT,
    };

    unsafe {
        let mut negotiated: u32 = 0;
        let mut handle = ptr::null_mut();
        let rc = WlanOpenHandle(2, ptr::null(), &mut negotiated, &mut handle);
        if rc != 0 {
            return Err(format!("无法访问无线服务（错误码 {rc}）"));
        }

        let mut list_ptr: *mut WLAN_INTERFACE_INFO_LIST = ptr::null_mut();
        let rc = WlanEnumInterfaces(handle, ptr::null(), &mut list_ptr);
        if rc != 0 || list_ptr.is_null() {
            WlanCloseHandle(handle, ptr::null());
            return Err("未检测到无线网卡".into());
        }

        let count = (*list_ptr).dwNumberOfItems as usize;
        let infos = std::slice::from_raw_parts((*list_ptr).InterfaceInfo.as_ptr(), count);
        let wide_prof = zeroize::Zeroizing::new(
            temporary_xml
                .unwrap_or(profile_name)
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect::<Vec<u16>>(),
        );
        let params = WLAN_CONNECTION_PARAMETERS {
            wlanConnectionMode: if temporary_xml.is_some() {
                wlan_connection_mode_temporary_profile
            } else {
                wlan_connection_mode_profile
            },
            strProfile: wide_prof.as_ptr(),
            pDot11Ssid: ptr::null_mut(),
            pDesiredBssidList: ptr::null_mut(),
            dot11BssType: dot11_BSS_type_infrastructure,
            dwFlags: 0,
        };

        let accepted = infos
            .iter()
            .find(|info| WlanConnect(handle, &info.InterfaceGuid, &params, ptr::null()) == 0)
            .map(|info| info.InterfaceGuid);
        WlanFreeMemory(list_ptr as _);

        let Some(guid) = accepted else {
            WlanCloseHandle(handle, ptr::null());
            return Ok(false);
        };

        // WlanConnect 返回成功只表示已受理。只检查刚才那张网卡，以免保存另一张卡的配置。
        let polls = if temporary_xml.is_some() { 16 } else { 10 };
        let mut result = Err(format!("连接 {target} 超时，请检查网络后重试"));
        for _ in 0..polls {
            std::thread::sleep(std::time::Duration::from_millis(400));
            let Some(attr) = super::adapter::current_connection(handle, &guid) else {
                continue;
            };
            let ssid = attr.wlanAssociationAttributes.dot11Ssid;
            let raw = &ssid.ucSSID[..(ssid.uSSIDLength as usize).min(ssid.ucSSID.len())];
            if attr.isState != wlan_interface_state_connected
                || !ssid_bytes.map_or_else(
                    || super::decode_ssid(raw) == target,
                    |expected| raw == expected,
                )
            {
                continue;
            }
            if temporary_xml.is_some() {
                if attr.wlanConnectionMode != wlan_connection_mode_temporary_profile {
                    continue;
                }
                let name: Vec<u16> = target.encode_utf16().chain([0]).collect();
                let rc = WlanSaveTemporaryProfile(
                    handle,
                    &guid,
                    name.as_ptr(),
                    ptr::null(),
                    WLAN_PROFILE_CONNECTION_MODE_SET_BY_CLIENT,
                    0,
                    ptr::null(),
                );
                if rc != 0 {
                    result = Err(format_profile_not_saved_error(target, rc));
                    break;
                }
            }
            result = Ok(true);
            break;
        }
        WlanCloseHandle(handle, ptr::null());
        result
    }
}

/// 切换 Windows 已保存 Wi-Fi 的「自动连接」标记（保留原密码，内存更新）。
pub fn set_profile_auto_connect(
    ssid: &str,
    profile_name: Option<&str>,
    auto_connect: bool,
) -> Result<String, String> {
    let name = profile_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| ssid.trim());
    if name.is_empty() {
        return Err("无效的网络名称".into());
    }

    #[cfg(windows)]
    {
        use std::ptr;
        use windows_sys::Win32::NetworkManagement::WiFi::{
            WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory, WlanOpenHandle, WlanSetProfile,
            WLAN_INTERFACE_INFO_LIST,
        };

        unsafe {
            let mut negotiated: u32 = 0;
            let mut handle = ptr::null_mut();
            let rc = WlanOpenHandle(2, ptr::null(), &mut negotiated, &mut handle);
            if rc != 0 {
                return Err(format!("无法访问无线服务（错误码 {rc}）"));
            }
            let mut list_ptr: *mut WLAN_INTERFACE_INFO_LIST = ptr::null_mut();
            let rc = WlanEnumInterfaces(handle, ptr::null(), &mut list_ptr);
            if rc != 0 || list_ptr.is_null() {
                WlanCloseHandle(handle, ptr::null());
                return Err("未检测到无线网卡".into());
            }
            let count = (*list_ptr).dwNumberOfItems as usize;
            let infos = std::slice::from_raw_parts((*list_ptr).InterfaceInfo.as_ptr(), count);

            let mut updated = false;
            for info in infos {
                // 优先尝试无明文标志（Windows 允许保留加密 keyMaterial）；若失败则尝试带明文键
                let xml_opt = read_profile_xml(handle, &info.InterfaceGuid, name, false)
                    .or_else(|| read_profile_xml(handle, &info.InterfaceGuid, name, true));
                if let Some(xml) = xml_opt {
                    let patched = rewrite_profile_connection_mode(&xml, auto_connect);
                    let wide: Vec<u16> = patched.encode_utf16().chain(std::iter::once(0)).collect();
                    let mut reason: u32 = 0;
                    if WlanSetProfile(
                        handle,
                        &info.InterfaceGuid,
                        0,
                        wide.as_ptr(),
                        ptr::null(),
                        1,
                        ptr::null(),
                        &mut reason,
                    ) == 0
                    {
                        updated = true;
                        break;
                    }
                }
            }
            WlanFreeMemory(list_ptr as _);
            WlanCloseHandle(handle, ptr::null());

            if updated {
                Ok(if auto_connect {
                    format!("{name} 已开启自动连接")
                } else {
                    format!("{name} 已关闭自动连接")
                })
            } else {
                Err(format!("未能更新 {name} 的自动连接设置"))
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = auto_connect;
        Err("仅支持 Windows".into())
    }
}

/// 断开当前所有无线网卡连接（原生 `WlanDisconnect`）。
pub fn disconnect_wifi() -> Result<String, String> {
    #[cfg(windows)]
    {
        use std::ptr;
        use windows_sys::Win32::NetworkManagement::WiFi::{
            WlanCloseHandle, WlanDisconnect, WlanEnumInterfaces, WlanFreeMemory, WlanOpenHandle,
            WLAN_INTERFACE_INFO_LIST,
        };

        unsafe {
            let mut negotiated: u32 = 0;
            let mut handle = ptr::null_mut();
            let rc = WlanOpenHandle(2, ptr::null(), &mut negotiated, &mut handle);
            if rc != 0 {
                return Err(format!("无法访问无线服务（错误码 {rc}）"));
            }
            let mut list_ptr: *mut WLAN_INTERFACE_INFO_LIST = ptr::null_mut();
            let rc = WlanEnumInterfaces(handle, ptr::null(), &mut list_ptr);
            if rc != 0 || list_ptr.is_null() {
                WlanCloseHandle(handle, ptr::null());
                return Err("未检测到无线网卡".into());
            }
            let count = (*list_ptr).dwNumberOfItems as usize;
            let infos = std::slice::from_raw_parts((*list_ptr).InterfaceInfo.as_ptr(), count);
            for info in infos {
                let _ = WlanDisconnect(handle, &info.InterfaceGuid, ptr::null());
            }
            WlanFreeMemory(list_ptr as _);
            WlanCloseHandle(handle, ptr::null());
            Ok("已断开 Wi-Fi".into())
        }
    }
    #[cfg(not(windows))]
    {
        Err("仅支持 Windows".into())
    }
}

/// 忽略指定 Wi-Fi（从 Windows 删除已保存配置文件，原生 `WlanDeleteProfile`）。
pub fn forget_wifi(ssid: &str, profile_name: Option<&str>) -> Result<String, String> {
    let name = profile_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| ssid.trim());
    if name.is_empty() {
        return Err("无效的网络名称".into());
    }

    #[cfg(windows)]
    {
        use std::ptr;
        use windows_sys::Win32::NetworkManagement::WiFi::{
            WlanCloseHandle, WlanDeleteProfile, WlanEnumInterfaces, WlanFreeMemory, WlanOpenHandle,
            WLAN_INTERFACE_INFO_LIST,
        };

        unsafe {
            let mut negotiated: u32 = 0;
            let mut handle = ptr::null_mut();
            let rc = WlanOpenHandle(2, ptr::null(), &mut negotiated, &mut handle);
            if rc != 0 {
                return Err(format!("无法访问无线服务（错误码 {rc}）"));
            }
            let mut list_ptr: *mut WLAN_INTERFACE_INFO_LIST = ptr::null_mut();
            let rc = WlanEnumInterfaces(handle, ptr::null(), &mut list_ptr);
            if rc != 0 || list_ptr.is_null() {
                WlanCloseHandle(handle, ptr::null());
                return Err("未检测到无线网卡".into());
            }
            let count = (*list_ptr).dwNumberOfItems as usize;
            let infos = std::slice::from_raw_parts((*list_ptr).InterfaceInfo.as_ptr(), count);
            let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            let mut deleted = false;
            for info in infos {
                if WlanDeleteProfile(handle, &info.InterfaceGuid, wide.as_ptr(), ptr::null()) == 0 {
                    deleted = true;
                }
            }
            WlanFreeMemory(list_ptr as _);
            WlanCloseHandle(handle, ptr::null());
            if deleted {
                Ok(format!("已忽略 {name}"))
            } else {
                Err(format!("未找到已保存的 {name} 配置"))
            }
        }
    }
    #[cfg(not(windows))]
    {
        Err("仅支持 Windows".into())
    }
}

/// 原生连接指定 SSID。手输的隐藏网络没有扫描字节，按 UTF-8 处理。
pub fn connect_wifi_with_key(
    ssid: &str,
    ssid_bytes: Option<&[u8]>,
    auth_type: &str,
    cipher_type: &str,
    passphrase: Option<&str>,
    profile_name: Option<&str>,
) -> Result<String, String> {
    let target = ssid.trim();
    if target.is_empty() {
        return Err("未指定目标 Wi-Fi".into());
    }
    let raw = ssid_bytes.unwrap_or(target.as_bytes());
    if raw.len() > 32 {
        return Err("Wi-Fi 名称不能超过 32 字节".into());
    }
    if ssid_bytes.is_some() && super::decode_ssid(raw) != target {
        return Err("Wi-Fi 扫描结果已变化，请刷新列表".into());
    }
    if passphrase.is_none() && snapshot().is_connected_to(target) {
        return Ok(format!("已连接 {target}"));
    }

    #[cfg(windows)]
    {
        if passphrase.is_none() {
            let prof = profile_name.filter(|s| !s.is_empty()).unwrap_or(target);
            if native_wlan_connect_profile(target, prof, None, ssid_bytes)? {
                return Ok(format!("已连接 {target}"));
            }
            if auth_type != "open" {
                return Err(format!("未能连接到 {target}"));
            }
        }

        let connect = |auth, cipher| {
            let xml =
                zeroize::Zeroizing::new(build_wlan_profile_xml(raw, auth, cipher, passphrase));
            native_wlan_connect_profile(target, target, Some(&xml), Some(raw))
        };
        if connect(auth_type, cipher_type)?
            || (auth_type == "WPA3SAE" && connect("WPA2PSK", "AES")?)
        {
            return Ok(format!("已连接 {target}"));
        }
        Err(format!("未能连接到 {target}"))
    }
    #[cfg(not(windows))]
    {
        let _ = (auth_type, cipher_type, passphrase, profile_name);
        Err("仅支持 Windows".into())
    }
}

/// 按档案模式连接，优先使用扫描到的原始 SSID 和系统配置名称。
pub fn connect_wifi(
    ssid: &str,
    mode: &str,
    network: Option<&super::WifiNetwork>,
) -> Result<String, String> {
    let auth = if mode == "open" { "open" } else { "WPA2PSK" };
    let cipher = if mode == "open" { "none" } else { "AES" };
    connect_wifi_with_key(
        ssid,
        network.map(|n| n.ssid_bytes.as_slice()),
        auth,
        cipher,
        None,
        network.map(|n| n.profile_name.as_str()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wlan_profile_xml_escapes_special_chars_and_chinese_ssid() {
        let xml = build_wlan_profile_xml(
            "咖啡馆 & WiFi".as_bytes(),
            "WPA2PSK",
            "AES",
            Some("a<b&c>1234"),
        );
        assert!(xml.contains("<name>咖啡馆 &amp; WiFi</name>"));
        assert!(xml.contains("<authentication>WPA2PSK</authentication>"));
        assert!(xml.contains("<encryption>AES</encryption>"));
        assert!(xml.contains("<keyMaterial>a&lt;b&amp;c&gt;1234</keyMaterial>"));
        assert!(xml.contains("<nonBroadcast>true</nonBroadcast>"));

        let open_xml = build_wlan_profile_xml(b"FreeAirport", "open", "none", None);
        assert!(open_xml.contains("<authentication>open</authentication>"));
        assert!(!open_xml.contains("sharedKey"));
    }

    #[test]
    fn profile_uses_original_gb18030_ssid_bytes() {
        let ssid = [0xD0, 0xA3, 0xD4, 0xB0, 0xCD, 0xF8];
        let xml = build_wlan_profile_xml(&ssid, "open", "none", None);
        assert!(xml.contains("<name>校园网</name>"));
        assert!(xml.contains("<hex>D0A3D4B0CDF8</hex>"));
    }

    #[test]
    fn profile_connection_mode_toggle() {
        let xml = build_wlan_profile_xml(b"HomeWiFi", "WPA2PSK", "AES", Some("12345678"));
        assert!(xml.contains("<connectionMode>manual</connectionMode>"));
        let auto_xml = rewrite_profile_connection_mode(&xml, true);
        assert!(auto_xml.contains("<connectionMode>auto</connectionMode>"));
        let manual_xml = rewrite_profile_connection_mode(&auto_xml, false);
        assert!(manual_xml.contains("<connectionMode>manual</connectionMode>"));
    }

    #[test]
    fn recognizes_connected_profile_not_saved_error() {
        assert!(is_connected_profile_not_saved(
            "已连接 Campus，但 Windows 未保存新配置（错误码 183），原有配置未覆盖"
        ));
        assert!(!is_connected_profile_not_saved(
            "连接 Campus 超时，请检查网络后重试"
        ));
        assert!(!is_connected_profile_not_saved("未检测到无线网卡"));
    }
}
