//! 无线网卡状态快照与 IPv4 / 默认网关读取（Win32 `WlanQueryInterface` + `GetAdaptersInfo`）。

use super::WifiSnapshot;

#[cfg(windows)]
use super::decode_ssid;

#[cfg(windows)]
fn format_guid_braced(g: &windows_sys::core::GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7],
    )
}

#[cfg(windows)]
fn c_char_array_to_string(arr: &[u8]) -> String {
    let len = arr.iter().position(|&c| c == 0).unwrap_or(arr.len());
    String::from_utf8_lossy(&arr[..len]).trim().to_string()
}

/// 使用 Win32 `GetAdaptersInfo` 按无线接口 GUID 精确读取当前 IPv4 地址与默认网关（<0.2 ms）。
#[cfg(windows)]
fn lookup_ip_and_gateway(iface_guid: &windows_sys::core::GUID) -> (String, String) {
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetAdaptersInfo, IP_ADAPTER_INFO};

    let want = format_guid_braced(iface_guid).to_uppercase();
    unsafe {
        let mut size: u32 = 0;
        let rc = GetAdaptersInfo(std::ptr::null_mut(), &mut size);
        if rc != ERROR_BUFFER_OVERFLOW && rc != 0 {
            return (String::new(), String::new());
        }
        if size == 0 {
            return (String::new(), String::new());
        }
        let mut buf = vec![0u8; size as usize];
        let ptr = buf.as_mut_ptr() as *mut IP_ADAPTER_INFO;
        if GetAdaptersInfo(ptr, &mut size) != 0 {
            return (String::new(), String::new());
        }
        let mut cur = ptr;
        while !cur.is_null() {
            let info = &*cur;
            let name_bytes: &[u8] = std::slice::from_raw_parts(
                info.AdapterName.as_ptr() as *const u8,
                info.AdapterName.len(),
            );
            let adapter_name = c_char_array_to_string(name_bytes).to_uppercase();
            if adapter_name == want {
                let ip_bytes: &[u8] = std::slice::from_raw_parts(
                    info.IpAddressList.IpAddress.String.as_ptr() as *const u8,
                    info.IpAddressList.IpAddress.String.len(),
                );
                let gw_bytes: &[u8] = std::slice::from_raw_parts(
                    info.GatewayList.IpAddress.String.as_ptr() as *const u8,
                    info.GatewayList.IpAddress.String.len(),
                );
                let ip = c_char_array_to_string(ip_bytes);
                let gw = c_char_array_to_string(gw_bytes);
                let clean_ip = if ip == "0.0.0.0" { String::new() } else { ip };
                let clean_gw = if gw == "0.0.0.0" { String::new() } else { gw };
                return (clean_ip, clean_gw);
            }
            cur = info.Next;
        }
    }
    (String::new(), String::new())
}

#[cfg(windows)]
pub(super) unsafe fn current_connection(
    handle: windows_sys::Win32::Foundation::HANDLE,
    guid: &windows_sys::core::GUID,
) -> Option<windows_sys::Win32::NetworkManagement::WiFi::WLAN_CONNECTION_ATTRIBUTES> {
    use std::ptr;
    use windows_sys::Win32::NetworkManagement::WiFi::{
        wlan_intf_opcode_current_connection, WlanFreeMemory, WlanQueryInterface,
        WLAN_CONNECTION_ATTRIBUTES,
    };

    let mut size = 0;
    let mut data = ptr::null_mut();
    let rc = WlanQueryInterface(
        handle,
        guid,
        wlan_intf_opcode_current_connection,
        ptr::null(),
        &mut size,
        &mut data,
        ptr::null_mut(),
    );
    if rc != 0 || data.is_null() {
        return None;
    }
    let attr = *data.cast::<WLAN_CONNECTION_ATTRIBUTES>();
    WlanFreeMemory(data);
    Some(attr)
}

#[cfg(windows)]
fn native_wlan_snapshot() -> Result<WifiSnapshot, String> {
    use std::ptr;
    use windows_sys::Win32::NetworkManagement::WiFi::{
        wlan_interface_state_connected, WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory,
        WlanOpenHandle, WLAN_INTERFACE_INFO_LIST,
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
                ip_address: String::new(),
                gateway: String::new(),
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
                if let Some(attr) = current_connection(handle, &info.InterfaceGuid) {
                    let ssid_len = (attr.wlanAssociationAttributes.dot11Ssid.uSSIDLength as usize)
                        .min(attr.wlanAssociationAttributes.dot11Ssid.ucSSID.len());
                    let ssid =
                        decode_ssid(&attr.wlanAssociationAttributes.dot11Ssid.ucSSID[..ssid_len]);
                    let signal = attr.wlanAssociationAttributes.wlanSignalQuality;
                    let guid = info.InterfaceGuid;
                    WlanFreeMemory(list_ptr as _);
                    WlanCloseHandle(handle, ptr::null());
                    let (ip_address, gateway) = lookup_ip_and_gateway(&guid);
                    return Ok(WifiSnapshot {
                        available: true,
                        connected: true,
                        ssid,
                        signal,
                        interface_name: iface_name,
                        ip_address,
                        gateway,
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
            ip_address: String::new(),
            gateway: String::new(),
            reason: "无线网络未连接".into(),
        })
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
                ip_address: String::new(),
                gateway: String::new(),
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
            ip_address: String::new(),
            gateway: String::new(),
            reason: "仅支持 Windows".into(),
        }
    }
}
