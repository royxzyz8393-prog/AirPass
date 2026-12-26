//! 附近 Wi-Fi 列表扫描（Win32 `WlanScan` + `WlanGetAvailableNetworkList`）。

use super::adapter::snapshot;
use super::ScanResult;

#[cfg(windows)]
use super::{decode_ssid, map_auth_cipher, profile::read_profile_xml, WifiNetwork};
#[cfg(windows)]
use std::collections::BTreeMap;

#[cfg(windows)]
fn collect_available(
    handle: windows_sys::Win32::Foundation::HANDLE,
    infos: &[windows_sys::Win32::NetworkManagement::WiFi::WLAN_INTERFACE_INFO],
    current_ssid: &str,
) -> (BTreeMap<Vec<u8>, WifiNetwork>, String) {
    use std::ptr;
    use windows_sys::Win32::NetworkManagement::WiFi::{
        WlanFreeMemory, WlanGetAvailableNetworkList, WLAN_AVAILABLE_NETWORK_HAS_PROFILE,
        WLAN_AVAILABLE_NETWORK_LIST,
    };

    let mut best: BTreeMap<Vec<u8>, WifiNetwork> = BTreeMap::new();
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
                let len = (item.dot11Ssid.uSSIDLength as usize).min(item.dot11Ssid.ucSSID.len());
                if len == 0 {
                    continue;
                }
                let ssid_bytes = &item.dot11Ssid.ucSSID[..len];
                let ssid = decode_ssid(ssid_bytes);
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
                let auto_connect = if has_profile {
                    let pname = if profile_name.is_empty() {
                        ssid.as_str()
                    } else {
                        profile_name.as_str()
                    };
                    read_profile_xml(handle, &info.InterfaceGuid, pname, false)
                        .map(|xml| xml.contains("<connectionMode>auto</connectionMode>"))
                        .unwrap_or(false)
                } else {
                    false
                };
                let (auth_type, cipher_type) = map_auth_cipher(
                    item.dot11DefaultAuthAlgorithm,
                    item.dot11DefaultCipherAlgorithm,
                    secured,
                );
                let label = format!(
                    "信号 {}% · {}",
                    signal,
                    if secured {
                        "加密网络"
                    } else {
                        "开放网络"
                    }
                );

                if let Some(existing) = best.get_mut(ssid_bytes) {
                    if has_profile && !existing.has_profile {
                        existing.has_profile = true;
                        existing.auto_connect = auto_connect;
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
                        ssid_bytes.to_vec(),
                        WifiNetwork {
                            ssid,
                            ssid_bytes: ssid_bytes.to_vec(),
                            signal,
                            secured,
                            connected,
                            has_profile,
                            auto_connect,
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
                if WlanScan(
                    handle,
                    &info.InterfaceGuid,
                    ptr::null(),
                    ptr::null(),
                    ptr::null(),
                ) == 0
                {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_scan_and_ip_lookup_return_without_panic() {
        let snap = snapshot();
        println!(
            "Live snapshot: connected={} ssid={:?} ip={:?} gw={:?}",
            snap.connected, snap.ssid, snap.ip_address, snap.gateway
        );
        let res = scan_networks_with_mode(true);
        println!(
            "Live Wi-Fi scan count={} error={:?} sample={:?}",
            res.networks.len(),
            res.error,
            res.networks
                .iter()
                .take(5)
                .map(|n| (
                    &n.ssid,
                    n.signal,
                    n.has_profile,
                    n.auto_connect,
                    &n.auth_type
                ))
                .collect::<Vec<_>>()
        );
    }
}
