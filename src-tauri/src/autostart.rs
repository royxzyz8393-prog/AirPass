//! Windows 开机自启动（HKCU\...\Run 唯一机制）与极速原生后台守护（< 5 MB 常驻内存）。
//!
//! 两条核心体验保障：
//! 1. **连接其它网络时立即静默待机，绝不抢网、绝不反复重试**：
//!    若已设置目标校园网 SSID，当电脑连着手机热点 / 家里 Wi-Fi 等其它网络，
//!    或附近根本不存在目标校园网时，守护直接进入 `standby`（零网络请求）。
//! 2. **全程静默无弹窗**：
//!    后台守护仅执行纯 HTTP 静默认证，绝不自动弹出浏览器窗口；并通过低开销本地
//!    WlanAPI 状态检测在连上目标校园网的瞬间抢先完成认证，避免触发系统门户弹窗。

use crate::auth;
use crate::checker;
use crate::config::{self, Config};
#[cfg(windows)]
use crate::crypto;
use crate::wifi;
use serde::Serialize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

#[cfg(windows)]
const RUN_VALUE_NAME: &str = "CampusNetAutoLogin";
const MAX_CONSECUTIVE_FAILS: u32 = 3;

#[derive(Debug, Clone, Serialize)]
pub struct AutostartStatus {
    pub enabled: bool,
    pub stale: bool,
    pub command: String,
    pub error: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DaemonHealth {
    pub running: bool,
    pub healthy: bool,
    pub state: String,
    pub label: String,
    pub detail: String,
    pub pid: u64,
}

#[cfg(windows)]
fn desired_command() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径：{e}"))?;
    Ok(format!("\"{}\" --daemon", exe.display()))
}

#[cfg(windows)]
pub fn status() -> AutostartStatus {
    use std::ptr;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY_CURRENT_USER, KEY_READ, REG_SZ,
    };

    let subkey: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Run\0"
        .encode_utf16()
        .collect();
    let val_name: Vec<u16> = format!("{RUN_VALUE_NAME}\0").encode_utf16().collect();

    unsafe {
        let mut hkey = ptr::null_mut();
        let rc = RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey);
        if rc != 0 {
            return AutostartStatus {
                enabled: false,
                stale: false,
                command: String::new(),
                error: format!("打开注册表失败（{rc}）"),
            };
        }
        let mut typ: u32 = 0;
        let mut size: u32 = 0;
        let qrc = RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            ptr::null(),
            &mut typ,
            ptr::null_mut(),
            &mut size,
        );
        if qrc != 0 || size == 0 || typ != REG_SZ {
            RegCloseKey(hkey);
            return AutostartStatus {
                enabled: false,
                stale: false,
                command: String::new(),
                error: String::new(),
            };
        }
        let mut buf: Vec<u16> = vec![0; (size as usize / 2) + 1];
        let mut out_size = size;
        let qrc2 = RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            ptr::null(),
            &mut typ,
            buf.as_mut_ptr() as *mut u8,
            &mut out_size,
        );
        RegCloseKey(hkey);
        if qrc2 != 0 {
            return AutostartStatus {
                enabled: false,
                stale: false,
                command: String::new(),
                error: String::new(),
            };
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let cmd = String::from_utf16_lossy(&buf[..len]);
        let expected = desired_command().unwrap_or_default();
        let stale = !expected.is_empty() && !cmd.eq_ignore_ascii_case(&expected);
        AutostartStatus {
            enabled: true,
            stale,
            command: cmd,
            error: String::new(),
        }
    }
}

#[cfg(windows)]
pub fn set_enabled(enable: bool) -> Result<String, String> {
    use std::ptr;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY_CURRENT_USER, KEY_WRITE,
        REG_SZ,
    };

    let subkey: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Run\0"
        .encode_utf16()
        .collect();
    let val_name: Vec<u16> = format!("{RUN_VALUE_NAME}\0").encode_utf16().collect();

    unsafe {
        let mut hkey = ptr::null_mut();
        let rc = RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_WRITE, &mut hkey);
        if rc != 0 {
            return Err(format!("无法写入自启动注册表项（错误码 {rc}）"));
        }
        if enable {
            let cmd = desired_command()?;
            let wide: Vec<u16> = cmd.encode_utf16().chain(std::iter::once(0)).collect();
            let src = RegSetValueExW(
                hkey,
                val_name.as_ptr(),
                0,
                REG_SZ,
                wide.as_ptr() as *const u8,
                (wide.len() * 2) as u32,
            );
            RegCloseKey(hkey);
            if src != 0 {
                return Err(format!("写入自启动项失败（错误码 {src}）"));
            }
            Ok("已开启开机自动启动。".into())
        } else {
            let _ = RegDeleteValueW(hkey, val_name.as_ptr());
            RegCloseKey(hkey);
            Ok("已关闭开机自动启动。".into())
        }
    }
}

#[cfg(not(windows))]
pub fn status() -> AutostartStatus {
    AutostartStatus {
        enabled: false,
        stale: false,
        command: String::new(),
        error: String::new(),
    }
}

#[cfg(not(windows))]
pub fn set_enabled(_enable: bool) -> Result<String, String> {
    Ok("非 Windows 环境跳过".into())
}

pub fn daemon_health() -> DaemonHealth {
    #[cfg(windows)]
    let running = crypto::is_mutex_held(&config::daemon_mutex_name());
    #[cfg(not(windows))]
    let running = false;

    let beat = config::load_heartbeat();
    let now = config::now_unix();

    if !running {
        return DaemonHealth {
            running: false,
            healthy: false,
            state: "manual".into(),
            label: "手动模式 · 待命".into(),
            detail: "未启用后台自动连接".into(),
            pid: 0,
        };
    }

    if let Some(b) = beat {
        let updated = b.get("updated_at").and_then(|v| v.as_u64()).unwrap_or(0);
        let state = b
            .get("state")
            .and_then(|v| v.as_str())
            .unwrap_or("online")
            .to_string();
        let detail = b
            .get("detail")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let pid = b.get("pid").and_then(|v| v.as_u64()).unwrap_or(0);
        let fresh = now.saturating_sub(updated) <= 180;
        let label = match state.as_str() {
            "online" => "运行中 · 网络正常",
            "standby" => "静默待机 · 非目标网络",
            "checking" => "运行中 · 正在检测",
            "auth" => "运行中 · 静默认证中",
            "wifi" => "运行中 · 连接 Wi-Fi",
            "paused" => "运行中 · 已暂停重试",
            "need-user" => "运行中 · 需要核对配置",
            "cooldown" => "运行中 · 等待重试",
            _ => "运行中",
        };
        return DaemonHealth {
            running: true,
            healthy: fresh,
            state,
            label: if fresh {
                label.into()
            } else {
                "运行中但心跳超时".into()
            },
            detail,
            pid,
        };
    }

    DaemonHealth {
        running: true,
        healthy: true,
        state: "starting".into(),
        label: "运行中".into(),
        detail: String::new(),
        pid: 0,
    }
}

pub fn start_daemon() -> Result<String, String> {
    if daemon_health().running {
        return Ok("后台守护已在运行中。".into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        let exe = std::env::current_exe().map_err(|e| format!("无法定位程序路径：{e}"))?;
        Command::new(exe)
            .arg("--daemon")
            .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
            .spawn()
            .map_err(|e| format!("启动后台守护失败：{e}"))?;
    }
    Ok("后台守护已启动。".into())
}

/// 判断当前网络状态是否属于"正在使用别的 Wi-Fi 网络"（此时必须完全静默待机，不抢网也不重试）。
pub fn is_on_other_wifi(target_ssid: &str, snap: &wifi::WifiSnapshot) -> bool {
    let target = target_ssid.trim();
    !target.is_empty() && snap.connected && snap.ssid != target
}

/// 对目标网络认证相关字段计算摘要，避免在守护循环中长期保留密文或明文，并在凭据更新时触发单次重试。
pub(crate) fn target_credential_revision(cfg: &Config) -> String {
    let mut payload = String::new();
    let push_field = |buf: &mut String, val: &str| {
        buf.push_str(&val.len().to_string());
        buf.push(':');
        buf.push_str(val);
        buf.push('|');
    };
    if let Some(p) = cfg.profile_for(&cfg.wifi_ssid) {
        push_field(&mut payload, "1");
        push_field(&mut payload, &p.username);
        push_field(&mut payload, &p.password_enc);
        push_field(&mut payload, &p.portal_url);
        push_field(&mut payload, &p.service_option);
        push_field(&mut payload, &p.custom.url);
        push_field(&mut payload, &p.custom.method);
        push_field(&mut payload, &p.custom.username_field);
        push_field(&mut payload, &p.custom.password_field);
        push_field(&mut payload, if p.portal_auth_enabled { "1" } else { "0" });
    } else {
        push_field(&mut payload, "0");
    }
    crate::protocols::sha1_hex(payload.as_bytes())
}

#[derive(Debug, Default)]
pub(crate) struct DaemonRetryState {
    pub last_ssid: String,
    pub last_target: String,
    pub last_auth_revision: String,
    pub consecutive_fails: u32,
}

impl DaemonRetryState {
    /// 当网络/目标切换时清零失败计数；当同一网络凭据确实更新且已处于暂停状态时，仅放行一次新尝试并保留失败上限。
    pub(crate) fn observe(&mut self, current_ssid: &str, cfg: &Config) -> bool {
        let auth_revision = target_credential_revision(cfg);
        let ssid_changed = current_ssid != self.last_ssid || cfg.wifi_ssid != self.last_target;
        let creds_changed =
            !self.last_auth_revision.is_empty() && auth_revision != self.last_auth_revision;
        if ssid_changed || creds_changed {
            self.last_target.clone_from(&cfg.wifi_ssid);
            self.last_ssid = current_ssid.to_string();
            self.last_auth_revision = auth_revision;
            if ssid_changed {
                self.consecutive_fails = 0;
            } else if self.consecutive_fails >= MAX_CONSECUTIVE_FAILS {
                self.consecutive_fails = MAX_CONSECUTIVE_FAILS.saturating_sub(1);
            }
            return true;
        }
        false
    }
}

/// 极速轻量原生后台守护循环（`AirPass.exe --daemon`）
///
/// 监听 WLAN 事件并定时检查连接状态：
/// - 切到其它 Wi-Fi 时：立刻进入 `standby`，不发任何网络探测、不抢连、不重试；
/// - 刚连上目标校园网瞬间：零等待立即执行纯 HTTP 静默认证，抢在 Windows 弹出门户窗口之前打通外网；
/// - 同一网络会话连续失败达到上限后自动暂停重试，避免死循环。
pub async fn run_daemon_loop() -> i32 {
    #[cfg(windows)]
    let _guard = match crypto::try_acquire_mutex(&config::daemon_mutex_name()) {
        Some(g) => g,
        None => return 0,
    };

    config::append_log(
        "INFO",
        "AirPass 原生后台守护已启动（事件驱动 · 静默无弹窗模式）",
    );
    config::save_heartbeat("starting", "正在初始化");

    // 绑定 Win32 WlanRegisterNotification，Wi-Fi 切换时提前唤醒。
    let wlan_notify = Arc::new(Notify::new());
    let watcher_notify = Arc::clone(&wlan_notify);
    wifi::spawn_wlan_watcher(move |kind| {
        if kind == "connected" || kind == "disconnected" || kind == "profile" {
            watcher_notify.notify_one();
        }
    });

    let wait_or_event = |dur: Duration| {
        let n = Arc::clone(&wlan_notify);
        async move {
            tokio::select! {
                _ = n.notified() => {}
                _ = tokio::time::sleep(dur) => {}
            }
        }
    };

    let mut retry = DaemonRetryState::default();
    let mut next_probe_at = Instant::now();
    let mut last_heartbeat_at = Instant::now();
    let mut backoff = 8u64;

    loop {
        #[cfg(windows)]
        if crypto::is_mutex_held(&crate::updates::update_mutex()) {
            return 0;
        }
        let cfg = match Config::load() {
            Ok(c) => c,
            Err(e) => {
                config::save_heartbeat("need-user", &e);
                tokio::time::sleep(Duration::from_secs(15)).await;
                continue;
            }
        };

        if !cfg.auto_enabled {
            config::save_heartbeat("paused", "自动连接开关已关闭");
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }

        if !cfg.is_configured() {
            config::save_heartbeat("need-user", "请设置后台目标网络及其认证信息");
            tokio::time::sleep(Duration::from_secs(15)).await;
            continue;
        }

        // 本地 WlanAPI 毫秒级检查当前 Wi-Fi（零网络开销）
        let snap = wifi::snapshot();
        let current_ssid = if snap.connected {
            snap.ssid.clone()
        } else {
            String::new()
        };

        // 检测到 Wi-Fi 切换，或同一网络的凭据确实更新：重置退避并立即允许重试！
        let state_changed = retry.observe(&current_ssid, &cfg);
        if state_changed {
            backoff = cfg.interval_offline;
            next_probe_at = Instant::now();
        }

        // 规则 1：连接到其它 Wi-Fi（如手机热点 / 家庭 Wi-Fi）→ 立即静默待机，不抢网、不探测、不重试！
        if is_on_other_wifi(&cfg.wifi_ssid, &snap) {
            if state_changed || last_heartbeat_at.elapsed() >= Duration::from_secs(30) {
                config::save_heartbeat(
                    "standby",
                    &format!("当前已连接其它网络（{}），不执行重试", snap.ssid),
                );
                last_heartbeat_at = Instant::now();
            }
            wait_or_event(Duration::from_secs(30)).await;
            continue;
        }

        // 规则 2：未连接 Wi-Fi 且设置了目标网络 → 仅当目标网络在附近时才尝试连接
        if !snap.is_connected_to(&cfg.wifi_ssid) {
            if Instant::now() < next_probe_at {
                wait_or_event(
                    next_probe_at
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_secs(20)),
                )
                .await;
                continue;
            }
            let scan = wifi::scan_networks();
            let Some(network) = scan.networks.iter().find(|n| n.ssid == cfg.wifi_ssid) else {
                config::save_heartbeat(
                    "standby",
                    &format!("附近未发现 {}，已暂停重试", cfg.wifi_ssid),
                );
                last_heartbeat_at = Instant::now();
                next_probe_at = Instant::now() + Duration::from_secs(20);
                wait_or_event(Duration::from_secs(20)).await;
                continue;
            };
            if retry.consecutive_fails >= MAX_CONSECUTIVE_FAILS {
                config::save_heartbeat(
                    "paused",
                    "多次连接未成功，已暂停重试（切换网络后自动恢复）",
                );
                next_probe_at = Instant::now() + Duration::from_secs(cfg.interval_max);
                wait_or_event(Duration::from_secs(30)).await;
                continue;
            }
            config::save_heartbeat("wifi", &format!("发现 {}，正在静默连接", cfg.wifi_ssid));
            let result = wifi::connect_wifi(&cfg.wifi_ssid, &cfg.wifi_connect_mode, Some(network));
            next_probe_at = Instant::now() + Duration::from_secs(backoff);
            if let Err(err) = result {
                retry.consecutive_fails += 1;
                config::save_heartbeat("cooldown", &err);
                backoff = (backoff * 2).min(cfg.interval_max);
            }
            // 即使连接请求成功，也要用下一轮新快照确认目标网络后才能认证。
            continue;
        }

        // 同一网络会话失败达到上限：不再无休止重试，等网络切换或配置更新再试
        if retry.consecutive_fails >= MAX_CONSECUTIVE_FAILS {
            if last_heartbeat_at.elapsed() >= Duration::from_secs(30) {
                config::save_heartbeat("paused", "当前网络连续认证未通过，已停止重试");
                last_heartbeat_at = Instant::now();
            }
            wait_or_event(Duration::from_secs(30)).await;
            continue;
        }

        // 未到下次巡检时间时，零轮询休眠直到到期或系统推送 Wi-Fi 事件
        if Instant::now() < next_probe_at {
            let sleep_for = next_probe_at
                .saturating_duration_since(Instant::now())
                .min(Duration::from_secs(45));
            wait_or_event(sleep_for).await;
            continue;
        }

        // 并发检测外网连通性
        config::save_heartbeat("checking", "并发检测外网连通性");
        let check = checker::check_online(&cfg, Some(4)).await;
        if check.online {
            retry.consecutive_fails = 0;
            backoff = cfg.interval_offline;
            config::save_heartbeat("online", &format!("外网正常（{} ms）", check.latency_ms));
            last_heartbeat_at = Instant::now();
            next_probe_at = Instant::now() + Duration::from_secs(cfg.interval_online);
            tokio::time::sleep(Duration::from_millis(1500)).await;
            continue;
        }

        // 仅在纯 HTTP 模式下静默认证（绝不弹出任何浏览器/认证弹窗！）
        let target_portal_auth = cfg
            .profile_for(&cfg.wifi_ssid)
            .map(|p| p.portal_auth_enabled)
            .unwrap_or(true);
        if target_portal_auth {
            config::save_heartbeat("auth", "正在静默认证（无弹窗）");
            let res = auth::run_login_for_ssid(&cfg, &current_ssid, &|_, _| {}).await;
            if res.ok {
                retry.consecutive_fails = 0;
                backoff = cfg.interval_offline;
                config::save_heartbeat("online", &res.reason);
                last_heartbeat_at = Instant::now();
                next_probe_at = Instant::now() + Duration::from_secs(cfg.interval_online);
                continue;
            }
            if res.bad_credentials {
                retry.consecutive_fails = MAX_CONSECUTIVE_FAILS;
                config::save_heartbeat("need-user", &res.reason);
                last_heartbeat_at = Instant::now();
                next_probe_at = Instant::now() + Duration::from_secs(cfg.interval_max);
                continue;
            }
            retry.consecutive_fails += 1;
            let note = if retry.consecutive_fails >= MAX_CONSECUTIVE_FAILS {
                format!("{}（已达重试上限，暂停重试）", res.reason)
            } else {
                res.reason
            };
            config::save_heartbeat(
                if retry.consecutive_fails >= MAX_CONSECUTIVE_FAILS {
                    "paused"
                } else {
                    "cooldown"
                },
                &note,
            );
            last_heartbeat_at = Instant::now();
        } else {
            config::save_heartbeat("cooldown", &check.detail);
            last_heartbeat_at = Instant::now();
        }

        next_probe_at = Instant::now() + Duration::from_secs(backoff);
        backoff = (backoff * 2).min(cfg.interval_max);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standby_when_connected_to_other_wifi() {
        let snap = wifi::WifiSnapshot {
            available: true,
            connected: true,
            ssid: "iPhone".into(),
            signal: 95,
            interface_name: "Wi-Fi".into(),
            ip_address: String::new(),
            gateway: String::new(),
            reason: String::new(),
        };
        assert!(is_on_other_wifi("Campus-5G", &snap));
        assert!(!is_on_other_wifi("iPhone", &snap));
        assert!(!is_on_other_wifi("", &snap));
        let unknown = wifi::WifiSnapshot {
            ssid: String::new(),
            ..snap
        };
        assert!(is_on_other_wifi("Campus-5G", &unknown));
        assert!(!unknown.is_connected_to(""));
    }

    #[test]
    fn credential_update_allows_one_retry_after_pause() {
        let mut cfg = Config {
            wifi_ssid: "Classroom".into(),
            ..Default::default()
        };
        cfg.upsert_profile(
            "Classroom",
            config::NetworkProfile {
                username: "initial".into(),
                password_enc: "enc-1".into(),
                ..Default::default()
            },
        );
        let mut retry = DaemonRetryState::default();
        assert!(retry.observe("Classroom", &cfg));
        assert_eq!(retry.consecutive_fails, 0);

        // 凭据错误后暂停
        retry.consecutive_fails = MAX_CONSECUTIVE_FAILS;
        // 凭据未更新时保留暂停保护
        assert!(!retry.observe("Classroom", &cfg));
        assert_eq!(retry.consecutive_fails, MAX_CONSECUTIVE_FAILS);

        // 同一网络凭据确实更新后仅放行一次尝试
        cfg.upsert_profile(
            "Classroom",
            config::NetworkProfile {
                username: "updated".into(),
                password_enc: "enc-2".into(),
                ..Default::default()
            },
        );
        assert!(retry.observe("Classroom", &cfg));
        assert_eq!(retry.consecutive_fails, MAX_CONSECUTIVE_FAILS - 1);

        // 再次失败则重新暂停，继续不改凭据不会再试
        retry.consecutive_fails += 1;
        assert_eq!(retry.consecutive_fails, MAX_CONSECUTIVE_FAILS);
        assert!(!retry.observe("Classroom", &cfg));

        // 切换网络后清零失败计数
        assert!(retry.observe("Office", &cfg));
        assert_eq!(retry.consecutive_fails, 0);
    }
}
