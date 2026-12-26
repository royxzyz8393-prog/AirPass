//! Windows 原生 Wi-Fi 完整管理（纯 Win32 `wlanapi.dll` + `iphlpapi.dll`，零子进程）：
//! - `adapter`：无线网卡连接快照 + `GetAdaptersInfo` IPv4 / 默认网关读取
//! - `scan`：硬件级 `WlanScan` 主动扫描 + GB18030 中文 SSID 解码
//! - `profile`：`WlanSetProfile` / `WlanGetProfile` / `WlanConnect` / `WlanDisconnect` / `WlanDeleteProfile`
//! - `events`：`WlanRegisterNotification` 系统事件实时监听（0 ms 唤醒，零轮询功耗）

mod adapter;
mod events;
mod profile;
mod scan;

pub use adapter::snapshot;
pub use events::spawn_wlan_watcher;
pub use profile::{
    build_wlan_profile_xml, connect_wifi, connect_wifi_with_key, disconnect_wifi, forget_wifi,
    rewrite_profile_connection_mode, set_profile_auto_connect, set_wlan_profile,
};
pub use scan::{scan_networks, scan_networks_with_mode};

#[cfg(windows)]
use encoding_rs::GB18030;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct WifiSnapshot {
    pub available: bool,
    pub connected: bool,
    pub ssid: String,
    pub signal: u32,
    pub interface_name: String,
    pub ip_address: String,
    pub gateway: String,
    pub reason: String,
}

impl WifiSnapshot {
    pub fn is_connected_to(&self, ssid: &str) -> bool {
        self.connected && !ssid.is_empty() && self.ssid == ssid
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WifiNetwork {
    pub ssid: String,
    pub signal: u32,
    pub secured: bool,
    pub connected: bool,
    pub has_profile: bool,
    pub auto_connect: bool,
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

#[cfg(windows)]
pub(super) fn decode_ssid(raw: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.trim().to_string();
    }
    let (cow, _, _) = GB18030.decode(raw);
    cow.trim().to_string()
}

pub(super) fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(windows)]
pub(super) fn map_auth_cipher(auth_algo: i32, cipher_algo: i32, secured: bool) -> (String, String) {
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
