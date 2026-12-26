//! 配置读写与路径管理：与 CampusNet 3.x 共用 `%LOCALAPPDATA%\CampusNet\config.json`（v3 schema），
//! 支持未知字段原样保留、原子写入 + `.bak` 备份、以及状态/心跳持久化。

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

static CONFIG_LOCK: Mutex<()> = Mutex::new(());

/// 串行化配置文件的“读取-修改-保存”周期，避免并发命令用旧副本覆盖新目标。
pub fn with_config_lock<T>(f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    let _guard = CONFIG_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    f()
}

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const CONFIG_SCHEMA_VERSION: u32 = 3;

pub const DEFAULT_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

pub fn data_dir() -> PathBuf {
    for env_key in ["AIRPASS_DATA_DIR", "CAMPUSNET_DATA_DIR"] {
        if let Ok(custom) = std::env::var(env_key) {
            let trimmed = custom.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local).join("CampusNet");
    }
    PathBuf::from(".").join("CampusNetData")
}

pub fn config_path() -> PathBuf {
    data_dir().join("config.json")
}

pub fn state_path() -> PathBuf {
    data_dir().join("state.json")
}

pub fn heartbeat_path() -> PathBuf {
    data_dir().join("heartbeat.json")
}

pub fn log_dir() -> PathBuf {
    data_dir().join("logs")
}

pub fn log_file() -> PathBuf {
    log_dir().join("campusnet.log")
}

pub fn daemon_mutex_name() -> String {
    let dir = data_dir().to_string_lossy().to_lowercase();
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in dir.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!(r"Local\CampusNetDaemonV3-{:010x}", hash & 0xFF_FFFF_FFFF)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckTarget {
    pub url: String,
    #[serde(default)]
    pub expect_text: String,
    #[serde(default)]
    pub expect_status: u16,
}

pub fn default_check_urls() -> Vec<CheckTarget> {
    vec![
        CheckTarget {
            url: "http://www.msftconnecttest.com/connecttest.txt".into(),
            expect_text: "Microsoft Connect Test".into(),
            expect_status: 0,
        },
        CheckTarget {
            url: "http://connect.rom.miui.com/generate_204".into(),
            expect_text: String::new(),
            expect_status: 204,
        },
        CheckTarget {
            url: "http://captive.apple.com/hotspot-detect.html".into(),
            expect_text: "Success".into(),
            expect_status: 0,
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomLogin {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub url: String,
    #[serde(default = "default_post")]
    pub method: String,
    #[serde(default)]
    pub username_field: String,
    #[serde(default)]
    pub password_field: String,
    #[serde(default)]
    pub extra_fields: HashMap<String, String>,
    #[serde(default)]
    pub encoding: String,
    #[serde(default = "default_form")]
    pub content_type: String,
}

/// 单个 Wi-Fi（按 SSID 隔离）的独立认证配置，防止将某网络的账号密码误发至其它 Wi-Fi。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkProfile {
    #[serde(default)]
    pub portal_url: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password_enc: String,
    #[serde(default)]
    pub service_option: String,
    #[serde(default = "default_mode")]
    pub connect_mode: String,
    #[serde(default = "default_true")]
    pub portal_auth_enabled: bool,
    #[serde(default)]
    pub detected_protocol: String,
    #[serde(default)]
    pub custom: CustomLogin,
}

impl Default for NetworkProfile {
    fn default() -> Self {
        Self {
            portal_url: String::new(),
            username: String::new(),
            password_enc: String::new(),
            service_option: String::new(),
            connect_mode: default_mode(),
            portal_auth_enabled: true,
            detected_protocol: String::new(),
            custom: CustomLogin::default(),
        }
    }
}

impl NetworkProfile {
    pub fn is_configured(&self) -> bool {
        !self.username.is_empty() && !self.password_enc.is_empty()
    }
}

fn default_post() -> String {
    "POST".into()
}
fn default_form() -> String {
    "form".into()
}

impl Default for CustomLogin {
    fn default() -> Self {
        Self {
            enabled: false,
            url: String::new(),
            method: default_post(),
            username_field: String::new(),
            password_field: String::new(),
            extra_fields: HashMap::new(),
            encoding: String::new(),
            content_type: default_form(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrcomConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_801")]
    pub port: u16,
    #[serde(default)]
    pub account_suffix: String,
    #[serde(default)]
    pub wlan_user_ip: String,
    #[serde(default)]
    pub wlan_ac_ip: String,
    #[serde(default)]
    pub wlan_ac_name: String,
    #[serde(default = "default_mac")]
    pub wlan_user_mac: String,
    #[serde(default)]
    pub js_version: String,
    #[serde(default = "default_neg_one")]
    pub login_method: i32,
    #[serde(default = "default_one")]
    pub terminal_type: u8,
}

fn default_true() -> bool {
    true
}
fn default_801() -> u16 {
    801
}
fn default_mac() -> String {
    "000000000000".into()
}
fn default_neg_one() -> i32 {
    -1
}
fn default_one() -> u8 {
    1
}
fn default_mode() -> String {
    "open".into()
}
fn default_schema() -> u32 {
    CONFIG_SCHEMA_VERSION
}
fn default_ua() -> String {
    DEFAULT_USER_AGENT.into()
}
fn default_60() -> u64 {
    60
}
fn default_8() -> u64 {
    8
}
fn default_120() -> u64 {
    120
}
fn default_online_kw() -> Vec<String> {
    vec![
        "注销".into(),
        "退出登录".into(),
        "已登录".into(),
        "logout".into(),
        "you are online".into(),
        "上网时长".into(),
    ]
}
fn default_bad_cred_kw() -> Vec<String> {
    vec![
        "密码错误".into(),
        "用户名或密码".into(),
        "账号或密码".into(),
        "认证失败".into(),
        "invalid password".into(),
        "user not found".into(),
    ]
}

impl Default for DrcomConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            host: String::new(),
            port: 801,
            account_suffix: String::new(),
            wlan_user_ip: String::new(),
            wlan_ac_ip: String::new(),
            wlan_ac_name: String::new(),
            wlan_user_mac: default_mac(),
            js_version: String::new(),
            login_method: -1,
            terminal_type: 1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_schema")]
    pub config_version: u32,
    #[serde(default)]
    pub wifi_ssid: String,
    #[serde(default = "default_mode")]
    pub wifi_connect_mode: String,
    #[serde(default)]
    pub auto_enabled: bool,
    #[serde(default = "default_true")]
    pub portal_auth_enabled: bool,
    #[serde(default = "default_true")]
    pub autofill_click: bool,
    #[serde(default)]
    pub service_option: String,
    #[serde(default)]
    pub user_selector: String,
    #[serde(default)]
    pub password_selector: String,
    #[serde(default)]
    pub submit_selector: String,
    #[serde(default)]
    pub browser_fallback: bool,
    #[serde(default)]
    pub portal_url: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password_enc: String,
    #[serde(default = "default_check_urls")]
    pub check_urls: Vec<CheckTarget>,
    #[serde(default = "default_60")]
    pub interval_online: u64,
    #[serde(default = "default_8")]
    pub interval_offline: u64,
    #[serde(default = "default_120")]
    pub interval_max: u64,
    #[serde(default = "default_8")]
    pub request_timeout: u64,
    #[serde(default)]
    pub tls_insecure_hosts: Vec<String>,
    #[serde(default)]
    pub use_system_proxy: bool,
    #[serde(default)]
    pub trusted_auth_hosts: Vec<String>,
    #[serde(default = "default_online_kw")]
    pub already_online_keywords: Vec<String>,
    #[serde(default = "default_bad_cred_kw")]
    pub bad_credential_keywords: Vec<String>,
    #[serde(default = "default_ua")]
    pub user_agent: String,
    #[serde(default)]
    pub custom: CustomLogin,
    #[serde(default)]
    pub drcom: DrcomConfig,
    /// 按 SSID 隔离的多网络认证档案（v4 通用网络助手特性）
    #[serde(default)]
    pub profiles: HashMap<String, NetworkProfile>,
    /// 原样保留 3.x 其它配置字段，避免来回切换版本丢数据
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            config_version: CONFIG_SCHEMA_VERSION,
            wifi_ssid: String::new(),
            wifi_connect_mode: default_mode(),
            auto_enabled: false,
            portal_auth_enabled: true,
            autofill_click: true,
            service_option: String::new(),
            user_selector: String::new(),
            password_selector: String::new(),
            submit_selector: String::new(),
            browser_fallback: false,
            portal_url: String::new(),
            username: String::new(),
            password_enc: String::new(),
            check_urls: default_check_urls(),
            interval_online: 60,
            interval_offline: 8,
            interval_max: 120,
            request_timeout: 8,
            tls_insecure_hosts: Vec::new(),
            use_system_proxy: false,
            trusted_auth_hosts: Vec::new(),
            already_online_keywords: default_online_kw(),
            bad_credential_keywords: default_bad_cred_kw(),
            user_agent: default_ua(),
            custom: CustomLogin::default(),
            drcom: DrcomConfig::default(),
            profiles: HashMap::new(),
            extra: Map::new(),
        }
    }
}

impl Config {
    pub fn load() -> Result<Self, String> {
        Self::load_from(&config_path())
    }

    pub fn load_from(path: &Path) -> Result<Self, String> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(format!("读取配置失败：{e}")),
        };
        let mut cfg: Config =
            serde_json::from_str(&text).map_err(|e| format!("配置文件不是合法 JSON：{e}"))?;
        cfg.normalize();
        Ok(cfg)
    }

    pub fn normalize(&mut self) {
        self.wifi_ssid = self.wifi_ssid.trim().to_string();
        self.username = self.username.trim().to_string();
        self.portal_url = self.portal_url.trim().to_string();
        self.service_option = self.service_option.trim().to_string();
        if self.wifi_connect_mode != "open" && self.wifi_connect_mode != "saved" {
            self.wifi_connect_mode = "saved".into();
        }
        self.request_timeout = self.request_timeout.clamp(3, 60);
        self.interval_online = self.interval_online.clamp(10, 3600);
        self.interval_offline = self.interval_offline.clamp(3, 600);
        if self.check_urls.is_empty() {
            self.check_urls = default_check_urls();
        }
        self.config_version = CONFIG_SCHEMA_VERSION;
    }

    pub fn save(&self) -> Result<PathBuf, String> {
        self.save_to(&config_path())
    }

    pub fn save_to(&self, path: &Path) -> Result<PathBuf, String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建数据目录失败：{e}"))?;
        }
        if path
            .try_exists()
            .map_err(|e| format!("检查配置失败：{e}"))?
        {
            // 配置可能在打开设置后被其他进程改坏，不要用损坏的文件覆盖备份。
            Self::load_from(path)?;
            fs::copy(path, path.with_extension("json.bak"))
                .map_err(|e| format!("备份配置失败：{e}"))?;
        }
        let json = serde_json::to_string_pretty(self).map_err(|e| e.to_string())? + "\n";
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, json).map_err(|e| format!("写入临时配置失败：{e}"))?;
        fs::rename(&tmp, path).map_err(|e| format!("替换配置文件失败：{e}"))?;
        Ok(path.to_path_buf())
    }

    pub fn is_configured(&self) -> bool {
        self.profile_for(&self.wifi_ssid)
            .is_some_and(|p| !p.portal_auth_enabled || p.is_configured())
    }

    /// 旧配置中的顶层凭据只属于明确绑定的 SSID。
    pub fn profile_for(&self, ssid: &str) -> Option<NetworkProfile> {
        let key = ssid.trim();
        if key.is_empty() {
            return None;
        }
        if let Some(p) = self.profiles.get(key) {
            return Some(p.clone());
        }
        if key == self.wifi_ssid
            && (!self.username.is_empty()
                || !self.password_enc.is_empty()
                || !self.portal_url.is_empty()
                || self.custom.enabled
                || !self.portal_auth_enabled)
        {
            return Some(NetworkProfile {
                portal_url: self.portal_url.clone(),
                username: self.username.clone(),
                password_enc: self.password_enc.clone(),
                service_option: self.service_option.clone(),
                connect_mode: self.wifi_connect_mode.clone(),
                portal_auth_enabled: self.portal_auth_enabled,
                detected_protocol: String::new(),
                custom: self.custom.clone(),
            });
        }
        None
    }

    pub fn select_target(&mut self, ssid: &str) -> Result<(), String> {
        let profile = self.profile_for(ssid).ok_or("请先保存该网络的设置。")?;
        if self.auto_enabled && profile.portal_auth_enabled && !profile.is_configured() {
            return Err("请先为后台目标配置账号与密码。".into());
        }
        // 切换目标前保留仅有顶层字段的旧版档案。
        if let Some(previous) = self.profile_for(&self.wifi_ssid) {
            self.profiles
                .entry(self.wifi_ssid.clone())
                .or_insert(previous);
        }
        self.wifi_ssid = ssid.into();
        self.wifi_connect_mode = profile.connect_mode;
        self.portal_auth_enabled = profile.portal_auth_enabled;
        self.portal_url = profile.portal_url;
        self.username = profile.username;
        self.password_enc = profile.password_enc;
        self.service_option = profile.service_option;
        self.custom = profile.custom;
        Ok(())
    }

    pub fn upsert_profile(&mut self, ssid: &str, mut profile: NetworkProfile) {
        let key = ssid.trim().to_string();
        if key.is_empty() {
            return;
        }
        profile.portal_url = profile.portal_url.trim().to_string();
        profile.username = profile.username.trim().to_string();
        profile.service_option = profile.service_option.trim().to_string();
        if profile.connect_mode != "open" && profile.connect_mode != "saved" {
            profile.connect_mode = "open".into();
        }
        self.profiles.insert(key, profile);
    }

    pub fn saved_ssids(&self) -> Vec<String> {
        let mut list: Vec<String> = self.profiles.keys().cloned().collect();
        if !self.wifi_ssid.is_empty()
            && !list.iter().any(|s| s == &self.wifi_ssid)
            && self.profile_for(&self.wifi_ssid).is_some()
        {
            list.push(self.wifi_ssid.clone());
        }
        list.sort();
        list
    }

    pub fn cached_protocol_for(&self, ssid: &str) -> String {
        let key = ssid.trim();
        if !key.is_empty() {
            if let Some(p) = self.profiles.get(key) {
                if !p.detected_protocol.is_empty() {
                    return p.detected_protocol.clone();
                }
            }
        }
        String::new()
    }

    pub fn save_detected_protocol(&mut self, ssid: &str, protocol: &str) {
        let key = ssid.trim();
        if key.is_empty() || protocol.is_empty() {
            return;
        }
        if let Some(p) = self.profiles.get_mut(key) {
            if p.detected_protocol != protocol {
                p.detected_protocol = protocol.to_string();
                let _ = self.save();
            }
        }
    }

    /// 仅对显式列入 `tls_insecure_hosts` 的特定门户主机放宽证书校验，绝不提供全局关闭开关。
    pub fn tls_insecure_for(&self, target_url: &str) -> bool {
        if let Ok(parsed) = url::Url::parse(target_url) {
            if let Some(host) = parsed.host_str() {
                let h = host.to_lowercase();
                return self.tls_insecure_hosts.iter().any(|item| {
                    let t = item.trim().to_lowercase();
                    !t.is_empty()
                        && (t == h || parsed.port().is_some_and(|p| t == format!("{h}:{p}")))
                });
            }
        }
        false
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn load_state() -> Value {
    fs::read_to_string(state_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| Value::Object(Map::new()))
}

pub fn save_state(val: &Value) {
    let p = state_path();
    if let Some(parent) = p.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(s) = serde_json::to_string_pretty(val) {
        let _ = fs::write(p, s + "\n");
    }
}

pub fn save_heartbeat(state: &str, detail: &str) {
    let p = heartbeat_path();
    if let Some(parent) = p.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let payload = serde_json::json!({
        "state": state,
        "detail": detail,
        "pid": std::process::id(),
        "version": APP_VERSION,
        "updated_at": now_unix(),
    });
    if let Ok(s) = serde_json::to_string_pretty(&payload) {
        let _ = fs::write(p, s + "\n");
    }
}

pub fn load_heartbeat() -> Option<Value> {
    fs::read_to_string(heartbeat_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
}

#[cfg(windows)]
#[repr(C)]
struct WinSystemTime {
    year: u16,
    month: u16,
    day_of_week: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
    milliseconds: u16,
}

#[cfg(windows)]
extern "system" {
    fn GetLocalTime(lp_system_time: *mut WinSystemTime);
}

/// 零第三方依赖格式化本地时间（替代已停止维护的 `chrono` 依赖）。
pub fn local_datetime_string() -> String {
    #[cfg(windows)]
    unsafe {
        let mut st = WinSystemTime {
            year: 0,
            month: 0,
            day_of_week: 0,
            day: 0,
            hour: 0,
            minute: 0,
            second: 0,
            milliseconds: 0,
        };
        GetLocalTime(&mut st);
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            st.year, st.month, st.day, st.hour, st.minute, st.second
        )
    }
    #[cfg(not(windows))]
    {
        format!("unix:{}", now_unix())
    }
}

pub fn local_hms_string() -> String {
    #[cfg(windows)]
    unsafe {
        let mut st = WinSystemTime {
            year: 0,
            month: 0,
            day_of_week: 0,
            day: 0,
            hour: 0,
            minute: 0,
            second: 0,
            milliseconds: 0,
        };
        GetLocalTime(&mut st);
        format!("{:02}:{:02}:{:02}", st.hour, st.minute, st.second)
    }
    #[cfg(not(windows))]
    {
        let secs = now_unix() % 86400;
        format!(
            "{:02}:{:02}:{:02}",
            secs / 3600,
            (secs % 3600) / 60,
            secs % 60
        )
    }
}

pub fn append_log(level: &str, msg: &str) {
    let dir = log_dir();
    let _ = fs::create_dir_all(&dir);
    let ts = local_datetime_string();
    let line = format!("{ts} [{level}] {msg}\n");
    if let Ok(mut file) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_file())
    {
        use std::io::Write;
        let _ = file.write_all(line.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_global_insecure_tls_is_ignored() {
        let cfg: Config =
            serde_json::from_str(r#"{"insecure_tls": true, "tls_insecure_hosts": ["10.0.0.1"]}"#)
                .unwrap();
        assert!(!cfg.tls_insecure_for("https://example.com"));
        assert!(cfg.tls_insecure_for("https://10.0.0.1/login"));
    }

    #[test]
    fn switching_target_preserves_legacy_profile_and_rejects_unknown_networks() {
        let mut cfg = Config {
            wifi_ssid: "Classroom".into(),
            username: "student".into(),
            password_enc: "stored".into(),
            ..Default::default()
        };
        cfg.upsert_profile(
            "Library",
            NetworkProfile {
                username: "reader".into(),
                password_enc: "other".into(),
                connect_mode: "saved".into(),
                ..Default::default()
            },
        );
        cfg.select_target("Library").unwrap();
        assert_eq!(cfg.wifi_ssid, "Library");
        assert_eq!(cfg.username, "reader");
        assert_eq!(cfg.password_enc, "other");
        assert_eq!(cfg.wifi_connect_mode, "saved");
        assert!(cfg.select_target("Cafe").is_err());
        assert_eq!(cfg.wifi_ssid, "Library");
        cfg.select_target("Classroom").unwrap();
        assert_eq!(cfg.username, "student");
        assert_eq!(cfg.password_enc, "stored");
        cfg.auto_enabled = true;
        cfg.upsert_profile("Guest", NetworkProfile::default());
        assert!(cfg.select_target("Guest").is_err());
        assert_eq!(cfg.wifi_ssid, "Classroom");
        cfg.upsert_profile(
            "Guest",
            NetworkProfile {
                portal_auth_enabled: false,
                ..Default::default()
            },
        );
        cfg.select_target("Guest").unwrap();
        assert!(cfg.is_configured());
        assert!(cfg.username.is_empty());
    }

    #[test]
    fn corrupt_config_cannot_replace_a_valid_backup() {
        let dir = std::env::temp_dir().join(format!(
            "airpass-test-{}-{}",
            std::process::id(),
            now_unix()
        ));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("config.json");
        let backup = path.with_extension("json.bak");
        let cfg = Config::load_from(&path).unwrap();
        cfg.save_to(&path).unwrap();
        cfg.save_to(&path).unwrap();
        let original = fs::read(&backup).unwrap();
        fs::write(&path, b"{").unwrap();
        assert!(Config::load_from(&path).is_err());
        assert!(cfg.save_to(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"{");
        assert_eq!(fs::read(&backup).unwrap(), original);
        fs::remove_file(path).unwrap();
        fs::remove_file(backup).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn with_config_lock_preserves_target_and_both_profiles() {
        let dir = std::env::temp_dir().join(format!(
            "airpass-lock-test-{}-{}",
            std::process::id(),
            now_unix()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        let mut initial = Config {
            wifi_ssid: "Classroom".into(),
            username: "student".into(),
            password_enc: "old".into(),
            ..Default::default()
        };
        initial.upsert_profile(
            "Library",
            NetworkProfile {
                username: "reader".into(),
                password_enc: "lib".into(),
                ..Default::default()
            },
        );
        initial.save_to(&path).unwrap();

        let p1 = path.clone();
        let p2 = path.clone();
        let h1 = std::thread::spawn(move || {
            // 模拟异步加密先完成，再持锁读取最新配置更新 Classroom 密码
            std::thread::sleep(std::time::Duration::from_millis(20));
            with_config_lock(|| {
                let mut cfg = Config::load_from(&p1)?;
                let mut prof = cfg.profile_for("Classroom").unwrap();
                prof.password_enc = "new".into();
                cfg.upsert_profile("Classroom", prof);
                if cfg.wifi_ssid == "Classroom" {
                    cfg.select_target("Classroom")?;
                }
                cfg.save_to(&p1)?;
                Ok(())
            })
            .unwrap();
        });
        let h2 = std::thread::spawn(move || {
            with_config_lock(|| {
                let mut cfg = Config::load_from(&p2)?;
                cfg.select_target("Library")?;
                cfg.save_to(&p2)?;
                Ok(())
            })
            .unwrap();
        });
        h1.join().unwrap();
        h2.join().unwrap();

        let final_cfg = Config::load_from(&path).unwrap();
        assert_eq!(final_cfg.wifi_ssid, "Library");
        assert_eq!(
            final_cfg.profile_for("Classroom").unwrap().password_enc,
            "new"
        );
        assert_eq!(final_cfg.profile_for("Library").unwrap().username, "reader");
        let _ = fs::remove_file(path.with_extension("json.bak"));
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn local_time_formatters_work_without_chrono() {
        let dt = local_datetime_string();
        let hms = local_hms_string();
        #[cfg(windows)]
        assert_eq!(dt.len(), 19);
        #[cfg(not(windows))]
        assert!(dt.starts_with("unix:"));
        assert_eq!(hms.len(), 8);
    }
}
