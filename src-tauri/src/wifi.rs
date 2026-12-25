//! Windows 原生 Wi-Fi 完整管理（`wlanapi.dll`）：
//! - 硬件级 `WlanScan` 主动扫描 + GB18030 中文 SSID 解码
//! - 精确识别每个热点的加密协议（Open / WPA / WPA2 / WPA3 / Enterprise）与 Windows 已保存配置状态
//! - 内存级 `WlanSetProfile` 直写配置（Wi-Fi 密码绝不落盘明文临时文件），支持加入陌生加密网络与隐藏网络
//! - 原生 `WlanDisconnect` 断开与 `WlanDeleteProfile` 忽略网络

use encoding_rs::GB18030;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize)]
pub struct WifiSnapshot {
    pub available: bool,
    pub connected: bool,
    pub ssid: String,
    pub signal: u32,
    pub interface_name: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WifiNetwork {
    pub ssid: String,
    pub signal: u32,
    pub secured: bool,
    pub connected: bool,
    pub has_profile: bool,
    pub profile_name: String,
    pub auth_type: String,
    pub cipher_type: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanResult {
    pub networks: Vec<WifiNetwork>,
    pub error: String,
}

fn decode_ssid(raw: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.trim().to_string();
    }
    let (cow, _, _) = GB18030.decode(raw);
    cow.trim().to_string()
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// 构造 Windows WLANProfile v1 XML（支持 Open / WPAPSK / WPA2PSK / WPA3SAE，自动适配中文 SSID 十六进制编码）。
pub fn build_wlan_profile_xml(
    ssid: &str,
    auth_type: &str,
    cipher_type: &str,
    passphrase: Option<&str>,
) -> String {
    let hex: String = ssid.as_bytes().iter().map(|b| format!("{b:02X}")).collect();
    let escaped_ssid = xml_escape(ssid);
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

#[cfg(windows)]
fn map_auth_cipher(auth_algo: i32, cipher_algo: i32, secured: bool) -> (String, String) {
    use windows_sys::Win32::NetworkManagement::WiFi::{
        DOT11_AUTH_ALGO_80211_OPEN, DOT11_AUTH_ALGO_OWE, DOT11_AUTH_ALGO_RSNA,
        DOT11_AUTH_ALGO_RSNA_PSK, DOT11_AUTH_ALGO_WPA, DOT11_AUTH_ALGO_WPA3,
        DOT11_AUTH_ALGO_WPA3_ENT, DOT11_AUTH_ALGO_WPA3_SAE, DOT11_AUTH_ALGO_WPA_PSK,
        DOT11_CIPHER_ALGO_NONE, DOT11_CIPHER_ALGO_TKIP,
    };

    let auth = if !secured || auth_algo == DOT11_AUTH_ALGO_80211_OPEN {
        "open"
    } else if auth_algo == DOT11_AUTH_ALGO_OWE {
        "OWE"
    } else if auth_algo == DOT11_AUTH_ALGO_WPA3_SAE {
        "WPA3SAE"
    } else if auth_algo == DOT11_AUTH_ALGO_RSNA_PSK {
        "WPA2PSK"
    } else if auth_algo == DOT11_AUTH_ALGO_WPA_PSK {
        "WPAPSK"
    } else if auth_algo == DOT11_AUTH_ALGO_WPA
        || auth_algo == DOT11_AUTH_ALGO_RSNA
        || auth_algo == DOT11_AUTH_ALGO_WPA3
        || auth_algo == DOT11_AUTH_ALGO_WPA3_ENT
    {
        "enterprise"
    } else {
        "WPA2PSK"
    };

    let cipher = if !secured || cipher_algo == DOT11_CIPHER_ALGO_NONE {
        "none"
    } else if cipher_algo == DOT11_CIPHER_ALGO_TKIP {
        "TKIP"
    } else {
        "AES"
    };

    (auth.to_string(), cipher.to_string())
}

#[cfg(windows)]
fn native_wlan_snapshot() -> Result<WifiSnapshot, String> {
    use std::ptr;
    use windows_sys::Win32::NetworkManagement::WiFi::{
        wlan_interface_state_connected, wlan_intf_opcode_current_connection, WlanCloseHandle,
        WlanEnumInterfaces, WlanFreeMemory, WlanOpenHandle, WlanQueryInterface,
        WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO_LIST,
    };

    unsafe {
        let mut negotiated: u32 = 0;
        let mut handle = ptr::null_mut();
        let rc = WlanOpenHandle(2, ptr::null(), &mut negotiated, &mut handle);
        if rc != 0 {
            return Err(format!("WlanOpenHandle 返回错误码 {rc}"));
        }

        let mut list_ptr: *mut WLAN_INTERFACE_INFO_LIST = ptr::null_mut();
        let rc = WlanEnumInterfaces(handle, ptr::null(), &mut list_ptr);
        if rc != 0 || list_ptr.is_null() {
            WlanCloseHandle(handle, ptr::null());
            return Err(format!("WlanEnumInterfaces 返回错误码 {rc}"));
        }

        let count = (*list_ptr).dwNumberOfItems as usize;
        if count == 0 {
            WlanFreeMemory(list_ptr as _);
            WlanCloseHandle(handle, ptr::null());
            return Ok(WifiSnapshot {
                available: false,
                connected: false,
                ssid: String::new(),
                signal: 0,
                interface_name: String::new(),
                reason: "未检测到无线网卡".into(),
            });
        }

        let infos = std::slice::from_raw_parts((*list_ptr).InterfaceInfo.as_ptr(), count);
        let mut fallback_iface = String::new();

        for info in infos {
            let desc_len = info
                .strInterfaceDescription
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(info.strInterfaceDescription.len());
            let iface_name = String::from_utf16_lossy(&info.strInterfaceDescription[..desc_len]);
            if fallback_iface.is_empty() {
                fallback_iface = iface_name.clone();
            }

            if info.isState == wlan_interface_state_connected {
                let mut data_size: u32 = 0;
                let mut data_ptr = ptr::null_mut();
                let mut opcode_val = 0i32;
                let qrc = WlanQueryInterface(
                    handle,
                    &info.InterfaceGuid,
                    wlan_intf_opcode_current_connection,
                    ptr::null(),
                    &mut data_size,
                    &mut data_ptr,
                    &mut opcode_val,
                );
                if qrc == 0 && !data_ptr.is_null() {
                    let attr = &*(data_ptr as *const WLAN_CONNECTION_ATTRIBUTES);
                    let ssid_len = (attr.wlanAssociationAttributes.dot11Ssid.uSSIDLength as usize)
                        .min(attr.wlanAssociationAttributes.dot11Ssid.ucSSID.len());
                    let ssid = decode_ssid(
                        &attr.wlanAssociationAttributes.dot11Ssid.ucSSID[..ssid_len],
                    );
                    let signal = attr.wlanAssociationAttributes.wlanSignalQuality;
                    WlanFreeMemory(data_ptr);
                    WlanFreeMemory(list_ptr as _);
                    WlanCloseHandle(handle, ptr::null());
                    return Ok(WifiSnapshot {
                        available: true,
                        connected: true,
                        ssid,
                        signal,
                        interface_name: iface_name,
                        reason: String::new(),
                    });
                }
            }
        }

        WlanFreeMemory(list_ptr as _);
        WlanCloseHandle(handle, ptr::null());
        Ok(WifiSnapshot {
            available: true,
            connected: false,
            ssid: String::new(),
            signal: 0,
            interface_name: fallback_iface,
            reason: "无线网络未连接".into(),
        })
    }
}

#[cfg(windows)]
fn collect_available(
    handle: windows_sys::Win32::Foundation::HANDLE,
    infos: &[windows_sys::Win32::NetworkManagement::WiFi::WLAN_INTERFACE_INFO],
    current_ssid: &str,
) -> (BTreeMap<String, WifiNetwork>, String) {
    use std::ptr;
    use windows_sys::Win32::NetworkManagement::WiFi::{
        WlanFreeMemory, WlanGetAvailableNetworkList, WLAN_AVAILABLE_NETWORK_HAS_PROFILE,
        WLAN_AVAILABLE_NETWORK_LIST,
    };

    let mut best: BTreeMap<String, WifiNetwork> = BTreeMap::new();
    let mut last_err = String::new();

    unsafe {
        for info in infos {
            let mut net_list: *mut WLAN_AVAILABLE_NETWORK_LIST = ptr::null_mut();
            let nrc = WlanGetAvailableNetworkList(
                handle,
                &info.InterfaceGuid,
                0,
                ptr::null(),
                &mut net_list,
            );
            if nrc != 0 || net_list.is_null() {
                if nrc == 5 {
                    last_err = "Windows 位置权限未开启，无法读取附近 Wi-Fi 列表".into();
                }
                continue;
            }
            let n_count = (*net_list).dwNumberOfItems as usize;
            let items = std::slice::from_raw_parts((*net_list).Network.as_ptr(), n_count);
            for item in items {
                let len = (item.dot11Ssid.uSSIDLength as usize)
                    .min(item.dot11Ssid.ucSSID.len());
                if len == 0 {
                    continue;
                }
                let ssid = decode_ssid(&item.dot11Ssid.ucSSID[..len]);
                if ssid.is_empty() {
                    continue;
                }
                let signal = item.wlanSignalQuality;
                let secured = item.bSecurityEnabled != 0;
                let connected = !current_ssid.is_empty() && ssid == current_ssid;
                let has_profile = (item.dwFlags & WLAN_AVAILABLE_NETWORK_HAS_PROFILE) != 0;
                let prof_len = item
                    .strProfileName
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(item.strProfileName.len());
                let profile_name = String::from_utf16_lossy(&item.strProfileName[..prof_len]);
                let (auth_type, cipher_type) = map_auth_cipher(
                    item.dot11DefaultAuthAlgorithm,
                    item.dot11DefaultCipherAlgorithm,
                    secured,
                );
                let label = format!(
                    "信号 {}% · {}",
                    signal,
                    if secured { "加密网络" } else { "开放网络" }
                );

                if let Some(existing) = best.get_mut(&ssid) {
                    // 合并多频段 BSSID 的已保存配置状态，并保留更强信号
                    if has_profile && !existing.has_profile {
                        existing.has_profile = true;
                        if !profile_name.is_empty() {
                            existing.profile_name = profile_name;
                        }
                    }
                    if signal > existing.signal {
                        existing.signal = signal;
                        existing.secured = secured;
                        existing.auth_type = auth_type;
                        existing.cipher_type = cipher_type;
                        existing.label = label;
                    }
                } else {
                    best.insert(
                        ssid.clone(),
                        WifiNetwork {
                            ssid,
                            signal,
                            secured,
                            connected,
                            has_profile,
                            profile_name,
                            auth_type,
                            cipher_type,
                            label,
                        },
                    );
                }
            }
            WlanFreeMemory(net_list as _);
        }
    }
    (best, last_err)
}

#[cfg(windows)]
fn native_wlan_scan(current_ssid: &str, active_scan: bool) -> Result<Vec<WifiNetwork>, String> {
    use std::ptr;
    use std::time::Duration;
    use windows_sys::Win32::NetworkManagement::WiFi::{
        WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory, WlanOpenHandle, WlanScan,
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

        let (mut best, mut last_err) = collect_available(handle, infos, current_ssid);
        let should_scan = active_scan || best.len() <= 1;
        if should_scan && last_err.is_empty() {
            let mut triggered = false;
            for info in infos {
                if WlanScan(handle, &info.InterfaceGuid, ptr::null(), ptr::null(), ptr::null()) == 0 {
                    triggered = true;
                }
            }
            if triggered {
                std::thread::sleep(Duration::from_millis(2200));
                let (fresh, err2) = collect_available(handle, infos, current_ssid);
                if !fresh.is_empty() {
                    best = fresh;
                }
                if !err2.is_empty() {
                    last_err = err2;
                }
            }
        }

        WlanFreeMemory(list_ptr as _);
        WlanCloseHandle(handle, ptr::null());

        if best.is_empty() && !last_err.is_empty() {
            return Err(last_err);
        }
        let mut list: Vec<WifiNetwork> = best.into_values().collect();
        list.sort_by(|a, b| b.connected.cmp(&a.connected).then(b.signal.cmp(&a.signal)));
        Ok(list)
    }
}

/// 内存直写 Windows WLAN 配置（`WlanSetProfile`，密码不落盘）。
#[cfg(windows)]
pub fn set_wlan_profile(
    ssid: &str,
    auth_type: &str,
    cipher_type: &str,
    passphrase: Option<&str>,
) -> Result<(), String> {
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
        if count == 0 {
            WlanFreeMemory(list_ptr as _);
            WlanCloseHandle(handle, ptr::null());
            return Err("未检测到无线网卡".into());
        }
        let infos = std::slice::from_raw_parts((*list_ptr).InterfaceInfo.as_ptr(), count);

        // 对 WPA3SAE 兼容回退至 WPA2PSK，避免旧驱动拒绝过渡模式 XML
        let attempts: Vec<(&str, &str)> = if auth_type == "WPA3SAE" {
            vec![("WPA3SAE", "AES"), ("WPA2PSK", "AES")]
        } else {
            vec![(auth_type, cipher_type)]
        };

        let mut last_rc = 0u32;
        let mut last_reason = 0u32;
        let mut ok_any = false;

        'outer: for (a, c) in attempts {
            let xml = build_wlan_profile_xml(ssid, a, c, passphrase);
            let wide: Vec<u16> = xml.encode_utf16().chain(std::iter::once(0)).collect();
            for info in infos {
                let mut reason: u32 = 0;
                let res = WlanSetProfile(
                    handle,
                    &info.InterfaceGuid,
                    0,
                    wide.as_ptr(),
                    ptr::null(),
                    1, // bOverwrite = TRUE
                    ptr::null(),
                    &mut reason,
                );
                if res == 0 {
                    ok_any = true;
                    break 'outer;
                }
                last_rc = res;
                last_reason = reason;
            }
        }

        WlanFreeMemory(list_ptr as _);
        WlanCloseHandle(handle, ptr::null());

        if ok_any {
            Ok(())
        } else {
            Err(format!("写入 Wi-Fi 配置失败（错误码 {last_rc} / {last_reason}）"))
        }
    }
}

#[cfg(not(windows))]
pub fn set_wlan_profile(
    _ssid: &str,
    _auth_type: &str,
    _cipher_type: &str,
    _passphrase: Option<&str>,
) -> Result<(), String> {
    Err("仅支持 Windows".into())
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

pub fn snapshot() -> WifiSnapshot {
    #[cfg(windows)]
    {
        match native_wlan_snapshot() {
            Ok(s) => s,
            Err(reason) => WifiSnapshot {
                available: false,
                connected: false,
                ssid: String::new(),
                signal: 0,
                interface_name: String::new(),
                reason,
            },
        }
    }
    #[cfg(not(windows))]
    {
        WifiSnapshot {
            available: false,
            connected: false,
            ssid: String::new(),
            signal: 0,
            interface_name: String::new(),
            reason: "仅支持 Windows".into(),
        }
    }
}

pub fn scan_networks() -> ScanResult {
    scan_networks_with_mode(false)
}

pub fn scan_networks_with_mode(active_scan: bool) -> ScanResult {
    let snap = snapshot();
    #[cfg(windows)]
    {
        match native_wlan_scan(&snap.ssid, active_scan) {
            Ok(networks) => ScanResult {
                networks,
                error: String::new(),
            },
            Err(error) => ScanResult {
                networks: Vec::new(),
                error,
            },
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (snap, active_scan);
        ScanResult {
            networks: Vec::new(),
            error: "仅支持 Windows".into(),
        }
    }
}

#[cfg(windows)]
fn run_netsh_connect(profile_name: &str, ssid: &str) -> Result<bool, String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let out = Command::new("netsh")
        .args([
            "wlan",
            "connect",
            &format!("name={profile_name}"),
            &format!("ssid={ssid}"),
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("调用连接命令失败：{e}"))?;
    Ok(out.status.success())
}

/// 连接指定 SSID（支持传入陌生加密网络密码，内存写入配置后直连）。
pub fn connect_wifi_with_key(
    ssid: &str,
    auth_type: &str,
    cipher_type: &str,
    passphrase: Option<&str>,
    profile_name: Option<&str>,
) -> Result<String, String> {
    let target = ssid.trim();
    if target.is_empty() {
        return Ok("未指定目标 Wi-Fi，使用当前网络".into());
    }
    let snap = snapshot();
    if snap.connected && snap.ssid == target && passphrase.map(str::is_empty).unwrap_or(true) {
        return Ok(format!("已连接 {target}"));
    }

    #[cfg(windows)]
    {
        let has_key = passphrase.is_some_and(|k| !k.is_empty());
        if has_key {
            set_wlan_profile(target, auth_type, cipher_type, passphrase)?;
            if run_netsh_connect(target, target)? {
                return Ok(format!("已发起连接 {target}"));
            }
            return Err(format!("无法连接到 {target}"));
        }

        let prof = profile_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(target);
        if run_netsh_connect(prof, target)? {
            return Ok(format!("已发起连接 {target}"));
        }

        if auth_type.eq_ignore_ascii_case("open") {
            set_wlan_profile(target, "open", "none", None)?;
            if run_netsh_connect(target, target)? {
                return Ok(format!("已创建开放配置并连接 {target}"));
            }
        }
        Err(format!("未能连接到 {target}"))
    }
    #[cfg(not(windows))]
    {
        let _ = (auth_type, cipher_type, passphrase, profile_name);
        Err("仅支持 Windows".into())
    }
}

/// 兼容旧签名：按 `open` / `saved` 模式连接指定 SSID。
pub fn connect_wifi(ssid: &str, mode: &str) -> Result<String, String> {
    let auth = if mode == "open" { "open" } else { "WPA2PSK" };
    let cipher = if mode == "open" { "none" } else { "AES" };
    connect_wifi_with_key(ssid, auth, cipher, None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wlan_profile_xml_escapes_special_chars_and_chinese_ssid() {
        let xml = build_wlan_profile_xml("咖啡馆 & WiFi", "WPA2PSK", "AES", Some("a<b&c>1234"));
        assert!(xml.contains("<name>咖啡馆 &amp; WiFi</name>"));
        assert!(xml.contains("<authentication>WPA2PSK</authentication>"));
        assert!(xml.contains("<encryption>AES</encryption>"));
        assert!(xml.contains("<keyMaterial>a&lt;b&amp;c&gt;1234</keyMaterial>"));
        assert!(xml.contains("<nonBroadcast>true</nonBroadcast>"));

        let open_xml = build_wlan_profile_xml("FreeAirport", "open", "none", None);
        assert!(open_xml.contains("<authentication>open</authentication>"));
        assert!(!open_xml.contains("sharedKey"));
    }

    #[test]
    fn active_scan_returns_without_panic() {
        let res = scan_networks_with_mode(true);
        println!(
            "Live Wi-Fi scan count={} error={:?} sample={:?}",
            res.networks.len(),
            res.error,
            res.networks
                .iter()
                .take(5)
                .map(|n| (&n.ssid, n.signal, n.has_profile, &n.auth_type))
                .collect::<Vec<_>>()
        );
    }
}
