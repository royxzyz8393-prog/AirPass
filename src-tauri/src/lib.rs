//! AirPass V4 Tauri v2 命令与事件桥接层（通用多协议网络助手）。

pub mod aes_ecb;
pub mod auth;
pub mod autostart;
pub mod checker;
pub mod config;
pub mod crypto;
pub mod diagnostics;
pub mod drcom;
pub mod protocols;
mod updates;
pub mod wifi;

use config::{Config, NetworkProfile};
use serde::{Deserialize, Serialize};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager};

#[derive(Debug, Clone, Serialize)]
pub struct UiConfig {
    pub version: String,
    pub wifi_ssid: String,
    pub wifi_connect_mode: String,
    pub auto_enabled: bool,
    pub portal_auth_enabled: bool,
    pub autofill_click: bool,
    pub browser_fallback: bool,
    pub portal_url: String,
    pub username: String,
    pub service_option: String,
    pub has_password: bool,
    pub password_valid: bool,
    pub configured: bool,
    pub user_selector: String,
    pub password_selector: String,
    pub submit_selector: String,
    pub custom_url: String,
    pub custom_user: String,
    pub custom_password: String,
    pub data_dir: String,
    pub saved_ssids: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiProfile {
    pub ssid: String,
    pub exists: bool,
    pub portal_url: String,
    pub username: String,
    pub service_option: String,
    pub connect_mode: String,
    pub portal_auth_enabled: bool,
    pub has_password: bool,
    pub password_valid: bool,
    pub custom_url: String,
    pub custom_user: String,
    pub custom_password: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SaveSettingsPayload {
    pub wifi_ssid: String,
    pub wifi_connect_mode: String,
    pub portal_auth_enabled: bool,
    pub browser_fallback: bool,
    pub portal_url: String,
    pub username: String,
    pub service_option: String,
    pub password: String,
    pub autofill_click: bool,
    pub user_selector: String,
    pub password_selector: String,
    pub submit_selector: String,
    pub custom_url: String,
    pub custom_user: String,
    pub custom_password: String,
    #[serde(default)]
    pub enable_auto: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DashboardSnapshot {
    pub wifi: wifi::WifiSnapshot,
    pub check: checker::CheckResult,
    pub daemon: autostart::DaemonHealth,
    pub autostart: autostart::AutostartStatus,
    pub last_result_summary: String,
    pub last_result_ts: u64,
    pub last_protocol: String,
    pub config: UiConfig,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthLogEvent {
    pub time: String,
    pub text: String,
    pub level: String,
}

fn to_ui_config(cfg: &Config) -> UiConfig {
    let NetworkProfile {
        portal_url,
        username,
        password_enc,
        service_option,
        connect_mode,
        portal_auth_enabled,
        custom,
        ..
    } = cfg.profile_for(&cfg.wifi_ssid).unwrap_or_default();

    let has_password = !password_enc.is_empty();
    let password_valid = has_password && crypto::unprotect(&password_enc).is_ok();
    UiConfig {
        version: config::APP_VERSION.into(),
        wifi_ssid: cfg.wifi_ssid.clone(),
        wifi_connect_mode: connect_mode,
        auto_enabled: cfg.auto_enabled,
        portal_auth_enabled,
        autofill_click: cfg.autofill_click,
        browser_fallback: cfg.browser_fallback,
        portal_url,
        username,
        service_option,
        has_password,
        password_valid,
        configured: cfg.is_configured(),
        user_selector: cfg.user_selector.clone(),
        password_selector: cfg.password_selector.clone(),
        submit_selector: cfg.submit_selector.clone(),
        custom_url: custom.url,
        custom_user: custom.username_field,
        custom_password: custom.password_field,
        data_dir: config::data_dir().to_string_lossy().to_string(),
        saved_ssids: cfg.saved_ssids(),
    }
}

fn emit_log(app: &AppHandle, text: &str, level: &str) {
    let ev = AuthLogEvent {
        time: config::local_hms_string(),
        text: text.to_string(),
        level: level.to_string(),
    };
    let _ = app.emit("auth-log", ev);
}

#[tauri::command]
async fn get_dashboard(app: AppHandle) -> Result<DashboardSnapshot, String> {
    let cfg = Config::load()?;
    let cfg_for_check = cfg.clone();
    let (wifi_res, check_res, daemon_res, auto_res) = tokio::join!(
        tokio::task::spawn_blocking(wifi::snapshot),
        checker::check_online(&cfg_for_check, Some(4)),
        tokio::task::spawn_blocking(autostart::daemon_health),
        tokio::task::spawn_blocking(autostart::status),
    );
    let wifi_snap = wifi_res.map_err(|e| e.to_string())?;
    if let Some(tray) = app.tray_by_id("main-tray") {
        let tip = if wifi_snap.connected && !wifi_snap.ssid.is_empty() {
            format!("AirPass · {}", wifi_snap.ssid)
        } else {
            "AirPass · 未连接".to_string()
        };
        let _ = tray.set_tooltip(Some(&tip));
    }
    let state = config::load_state();
    let last_summary = state
        .get("last_result_summary")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let last_ts = state
        .get("last_result_ts")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let proto_ssid = state
        .get("last_protocol_ssid")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let last_protocol = if proto_ssid.is_empty() || proto_ssid == wifi_snap.ssid {
        state
            .get("last_protocol")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    } else {
        String::new()
    };

    Ok(DashboardSnapshot {
        wifi: wifi_snap,
        check: check_res,
        daemon: daemon_res.map_err(|e| e.to_string())?,
        autostart: auto_res.map_err(|e| e.to_string())?,
        last_result_summary: last_summary,
        last_result_ts: last_ts,
        last_protocol,
        config: to_ui_config(&cfg),
    })
}

#[tauri::command]
async fn get_profile(ssid: String) -> Result<UiProfile, String> {
    let cfg = Config::load()?;
    let key = ssid.trim().to_string();
    if let Some(p) = cfg.profile_for(&key) {
        let has_password = !p.password_enc.is_empty();
        let password_valid = has_password && crypto::unprotect(&p.password_enc).is_ok();
        Ok(UiProfile {
            ssid: key,
            exists: true,
            portal_url: p.portal_url,
            username: p.username,
            service_option: p.service_option,
            connect_mode: p.connect_mode,
            portal_auth_enabled: p.portal_auth_enabled,
            has_password,
            password_valid,
            custom_url: p.custom.url,
            custom_user: p.custom.username_field,
            custom_password: p.custom.password_field,
        })
    } else {
        Ok(UiProfile {
            ssid: key,
            exists: false,
            portal_url: String::new(),
            username: String::new(),
            service_option: String::new(),
            connect_mode: "open".into(),
            portal_auth_enabled: true,
            has_password: false,
            password_valid: false,
            custom_url: String::new(),
            custom_user: String::new(),
            custom_password: String::new(),
        })
    }
}

#[tauri::command]
async fn scan_wifi(active: Option<bool>) -> Result<wifi::ScanResult, String> {
    let force_active = active.unwrap_or(false);
    tokio::task::spawn_blocking(move || wifi::scan_networks_with_mode(force_active))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn check_network() -> Result<checker::CheckResult, String> {
    let cfg = Config::load()?;
    Ok(checker::check_online(&cfg, Some(5)).await)
}

#[tauri::command]
async fn probe_portal_cmd(
    app: AppHandle,
    ssid: Option<String>,
) -> Result<auth::ProbeResult, String> {
    emit_log(&app, "正在探测认证门户…", "muted");
    let cfg = Config::load()?;
    let snap = wifi::snapshot();
    let target_ssid = ssid.unwrap_or_else(|| snap.ssid.clone());
    if !snap.is_connected_to(&target_ssid) {
        return Err("请先连接要探测的 Wi-Fi".into());
    }
    let res = auth::probe_portal_for_ssid(&cfg, &target_ssid).await;
    if res.ok && !res.url.is_empty() {
        emit_log(
            &app,
            &format!("已发现 {}：{}", res.portal_type, res.url),
            "good",
        );
    } else {
        emit_log(
            &app,
            &format!("{}：{}", res.label, res.detail),
            &res.severity,
        );
    }
    Ok(res)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WifiJoin {
    ssid: String,
    ssid_bytes: Option<Vec<u8>>,
    secured: bool,
    has_profile: bool,
    profile_name: Option<String>,
    auth_type: String,
    cipher_type: String,
    passphrase: Option<String>,
}

/// 直接连接附近 Wi-Fi 列表中的任意网络。
#[tauri::command]
async fn connect_wifi_network(
    app: AppHandle,
    request: WifiJoin,
) -> Result<auth::AuthResult, String> {
    let target = request.ssid.trim().to_string();
    if target.is_empty() {
        return Err("请输入网络名称".into());
    }
    let key = request.passphrase.as_deref().unwrap_or("");

    if request.auth_type == "enterprise" && !request.has_profile {
        return Ok(auth::AuthResult {
            ok: false,
            status: "enterprise-unsupported".into(),
            label: "企业 802.1X 网络".into(),
            severity: "warn".into(),
            reason: "该网络需要企业证书 / 802.1X 认证，请先在系统 Wi-Fi 中完成首次连接。".into(),
            advice: String::new(),
            strategy: String::new(),
            protocol: String::new(),
            portal_url: String::new(),
            bad_credentials: false,
        });
    }

    // 陌生加密网络未传密码时，要求前端弹出原生密码输入框
    if request.secured && !request.has_profile && key.is_empty() {
        return Ok(auth::AuthResult {
            ok: false,
            status: "need-wifi-password".into(),
            label: "需要 Wi-Fi 密码".into(),
            severity: "warn".into(),
            reason: format!("请输入 {target} 的密码"),
            advice: String::new(),
            strategy: String::new(),
            protocol: String::new(),
            portal_url: String::new(),
            bad_credentials: false,
        });
    }

    if !key.is_empty() && key.len() < 8 {
        return Ok(auth::AuthResult {
            ok: false,
            status: "wifi-bad-key".into(),
            label: "密码格式不正确".into(),
            severity: "bad".into(),
            reason: "Wi-Fi 密码至少需要 8 位字符".into(),
            advice: String::new(),
            strategy: String::new(),
            protocol: String::new(),
            portal_url: String::new(),
            bad_credentials: true,
        });
    }

    let cfg = Config::load()?;
    emit_log(&app, &format!("正在连接 {target}…"), "muted");

    let target_for_join = target.clone();
    let connect_warning = match tokio::task::spawn_blocking(move || {
        let passphrase = request.passphrase.map(zeroize::Zeroizing::new);
        wifi::connect_wifi_with_key(
            &request.ssid,
            request.ssid_bytes.as_deref(),
            &request.auth_type,
            &request.cipher_type,
            passphrase.as_ref().map(|s| s.as_str()),
            request.profile_name.as_deref(),
        )
    })
    .await
    .map_err(|e| e.to_string())?
    {
        Ok(_) => None,
        Err(err) if wifi::is_connected_profile_not_saved(&err) => {
            let snap = tokio::task::spawn_blocking(wifi::snapshot)
                .await
                .map_err(|e| e.to_string())?;
            if snap.is_connected_to(&target_for_join) {
                emit_log(&app, &err, "warn");
                Some(err)
            } else {
                return Err(err);
            }
        }
        Err(err) => return Err(err),
    };

    let check = checker::check_online(&cfg, Some(4)).await;
    if check.online {
        let (severity, reason) = match connect_warning {
            Some(warn) => (
                "warn".into(),
                format!("{warn}；当前已在线（{} ms）", check.latency_ms),
            ),
            None => (
                "good".into(),
                format!("已连接 {target}（{} ms）", check.latency_ms),
            ),
        };
        return Ok(auth::AuthResult {
            ok: true,
            status: "already-online".into(),
            label: if severity == "warn" {
                "已连接（未保存配置）".into()
            } else {
                "已连接".into()
            },
            severity,
            reason,
            advice: String::new(),
            strategy: "wifi-direct".into(),
            protocol: String::new(),
            portal_url: String::new(),
            bad_credentials: false,
        });
    }

    if check.kind == "redirect" || check.kind == "hijack" || cfg.profile_for(&target).is_some() {
        let mut res =
            auth::run_login_for_ssid(&cfg, &target, &|text, lvl| emit_log(&app, text, lvl)).await;
        if let Some(warn) = connect_warning {
            if !res.reason.contains(&warn) {
                res.reason = if res.reason.is_empty() {
                    warn
                } else {
                    format!("{}；{warn}", res.reason)
                };
            }
            if res.severity == "good" {
                res.severity = "warn".into();
            }
        }
        return Ok(res);
    }

    let (label, reason) = match connect_warning {
        Some(warn) => ("已连接（未保存配置）".into(), warn),
        None => ("已连接 Wi-Fi".into(), format!("已连接 {target}")),
    };
    Ok(auth::AuthResult {
        ok: true,
        status: "wifi-connected".into(),
        label,
        severity: "warn".into(),
        reason,
        advice: String::new(),
        strategy: "wifi-direct".into(),
        protocol: String::new(),
        portal_url: String::new(),
        bad_credentials: false,
    })
}

#[tauri::command]
async fn disconnect_wifi() -> Result<String, String> {
    tokio::task::spawn_blocking(wifi::disconnect_wifi)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn forget_wifi(ssid: String, profile_name: Option<String>) -> Result<String, String> {
    tokio::task::spawn_blocking(move || wifi::forget_wifi(&ssid, profile_name.as_deref()))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn set_wifi_auto_connect(
    ssid: String,
    profile_name: Option<String>,
    enabled: bool,
) -> Result<String, String> {
    tokio::task::spawn_blocking(move || {
        wifi::set_profile_auto_connect(&ssid, profile_name.as_deref(), enabled)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn connect_and_login(app: AppHandle, ssid: String) -> Result<auth::AuthResult, String> {
    let cfg = Config::load()?;
    let snap = tokio::task::spawn_blocking(wifi::snapshot)
        .await
        .map_err(|e| e.to_string())?;

    if !snap.is_connected_to(&ssid) {
        if snap.connected || ssid.is_empty() || ssid != cfg.wifi_ssid {
            return Err("Wi-Fi 已切换或未连接，请刷新后重试".into());
        }
        let target = ssid.clone();
        let mode = cfg.wifi_connect_mode.clone();
        emit_log(&app, &format!("正在连接 {ssid}…"), "muted");
        tokio::task::spawn_blocking(move || {
            let scan = wifi::scan_networks();
            wifi::connect_wifi(
                &target,
                &mode,
                scan.networks.iter().find(|n| n.ssid == target),
            )
        })
        .await
        .map_err(|e| e.to_string())??;
    }

    let res = auth::run_login_for_ssid(&cfg, &ssid, &|text, lvl| emit_log(&app, text, lvl)).await;
    emit_log(
        &app,
        &format!("{}：{}", res.label, res.reason),
        if res.ok { "good" } else { &res.severity },
    );
    Ok(res)
}

#[tauri::command]
async fn set_target_ssid(ssid: String) -> Result<UiConfig, String> {
    config::with_config_lock(|| {
        let mut cfg = Config::load()?;
        cfg.select_target(ssid.trim())?;
        cfg.save()?;
        Ok(to_ui_config(&cfg))
    })
}

#[tauri::command]
async fn toggle_auto_connect(enabled: bool) -> Result<UiConfig, String> {
    let (ui, should_start) = config::with_config_lock(|| {
        let mut cfg = Config::load()?;
        if enabled && !cfg.is_configured() {
            return Err("请先为后台目标网络配置账号与密码。".into());
        }
        cfg.auto_enabled = enabled;
        cfg.save()?;
        Ok((to_ui_config(&cfg), enabled))
    })?;
    if should_start {
        let _ = autostart::start_daemon();
    }
    Ok(ui)
}

#[tauri::command]
async fn save_settings(payload: SaveSettingsPayload) -> Result<UiConfig, String> {
    let ssid = payload.wifi_ssid.trim().to_string();
    if ssid.is_empty() {
        return Err("请先选择或输入网络名称。".into());
    }
    let password_enc = if !payload.password.is_empty() {
        let pw = zeroize::Zeroizing::new(payload.password);
        Some(
            tokio::task::spawn_blocking(move || crypto::protect(&pw))
                .await
                .map_err(|e| e.to_string())??,
        )
    } else {
        None
    };

    config::with_config_lock(|| {
        let mut cfg = Config::load()?;
        let connect_mode = if payload.wifi_connect_mode == "saved" {
            "saved".to_string()
        } else {
            "open".to_string()
        };

        let mut profile = cfg.profile_for(&ssid).unwrap_or_default();
        if let Some(enc) = password_enc {
            profile.password_enc = enc;
        }
        profile.portal_url = payload.portal_url;
        profile.username = payload.username;
        profile.service_option = payload.service_option;
        profile.connect_mode = connect_mode;
        profile.portal_auth_enabled = payload.portal_auth_enabled;
        profile.custom.url = payload.custom_url.trim().to_string();
        profile.custom.username_field = payload.custom_user.trim().to_string();
        profile.custom.password_field = payload.custom_password.trim().to_string();
        profile.custom.enabled = !profile.custom.url.is_empty();
        cfg.upsert_profile(&ssid, profile);

        if cfg.wifi_ssid.is_empty() || ssid == cfg.wifi_ssid {
            cfg.select_target(&ssid)?;
            cfg.browser_fallback = payload.browser_fallback;
            cfg.autofill_click = payload.autofill_click;
            cfg.user_selector = payload.user_selector.trim().to_string();
            cfg.password_selector = payload.password_selector.trim().to_string();
            cfg.submit_selector = payload.submit_selector.trim().to_string();
        }

        if payload.enable_auto {
            cfg.auto_enabled = true;
        }
        cfg.normalize();
        cfg.save()?;

        Ok(to_ui_config(&cfg))
    })
}

#[tauri::command]
async fn set_autostart(enabled: bool) -> Result<String, String> {
    tokio::task::spawn_blocking(move || autostart::set_enabled(enabled))
        .await
        .map_err(|e| e.to_string())?
}

fn open_target_externally(target: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::ptr;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let op: Vec<u16> = "open\0".encode_utf16().collect();
        let path: Vec<u16> = target.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            ShellExecuteW(
                ptr::null_mut(),
                op.as_ptr(),
                path.as_ptr(),
                ptr::null(),
                ptr::null(),
                SW_SHOWNORMAL,
            );
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(target)
            .spawn()
            .map_err(|e| format!("打开外部目标失败：{e}"))?;
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(target)
            .spawn()
            .map_err(|e| format!("打开外部目标失败：{e}"))?;
        Ok(())
    }
}

fn validate_http_url(raw: &str) -> Result<url::Url, String> {
    let parsed = url::Url::parse(raw.trim()).map_err(|_| "无效的认证页面地址".to_string())?;
    match parsed.scheme() {
        "http" | "https" if parsed.host_str().is_some_and(|h| !h.is_empty()) => Ok(parsed),
        _ => Err("仅允许打开 http:// 或 https:// 认证地址".into()),
    }
}

async fn resolve_portal_target_url(
    explicit: Option<&str>,
    ssid: Option<&str>,
) -> Result<url::Url, String> {
    let snap = tokio::task::spawn_blocking(wifi::snapshot)
        .await
        .map_err(|e| e.to_string())?;
    if let Some(raw) = explicit.filter(|_| ssid.is_some_and(|s| snap.is_connected_to(s))) {
        return validate_http_url(raw);
    }
    let cfg = Config::load()?;
    if let Some(prof_url) = cfg
        .profile_for(&snap.ssid)
        .map(|p| p.portal_url)
        .filter(|u| !u.is_empty())
    {
        if let Ok(parsed) = validate_http_url(&prof_url) {
            return Ok(parsed);
        }
    }
    let c = checker::check_online(&cfg, Some(4)).await;
    if !c.portal_url.is_empty() {
        return validate_http_url(&c.portal_url);
    }
    Err("未发现认证地址，请先点击「探测」或确认已连接需要认证的网络。".into())
}

#[tauri::command]
async fn open_portal_fallback(
    app: AppHandle,
    url: Option<String>,
    ssid: Option<String>,
    mode: Option<String>,
) -> Result<String, String> {
    let parsed = resolve_portal_target_url(url.as_deref(), ssid.as_deref()).await?;
    let use_webview = mode
        .as_deref()
        .is_some_and(|m| m.eq_ignore_ascii_case("webview"));

    if use_webview {
        if let Some(win) = app.get_webview_window("portal-auth") {
            let _ = win.navigate(parsed);
            let _ = win.unminimize();
            let _ = win.show();
            let _ = win.set_focus();
        } else {
            tauri::WebviewWindowBuilder::new(
                &app,
                "portal-auth",
                tauri::WebviewUrl::External(parsed),
            )
            .title("AirPass · 网页认证")
            .inner_size(960.0, 680.0)
            .center()
            .resizable(true)
            .build()
            .map_err(|e| format!("打开内置认证窗口失败：{e}"))?;
        }
        Ok("已在内置窗口打开认证页".into())
    } else {
        open_target_externally(parsed.as_str())?;
        Ok("已在系统浏览器打开认证页".into())
    }
}

#[tauri::command]
async fn export_diagnostics() -> Result<diagnostics::DiagnosticExportResult, String> {
    let cfg = Config::load()?;
    diagnostics::export_diagnostics_file(&cfg).await
}

#[tauri::command]
async fn open_external(target: String) -> Result<(), String> {
    let resolved = match target.as_str() {
        "wifi-settings" => "ms-settings:network-wifi".to_string(),
        "data-dir" => {
            let dir = config::data_dir();
            let _ = std::fs::create_dir_all(&dir);
            dir.to_string_lossy().to_string()
        }
        "diagnostics-dir" => {
            let dir = diagnostics::diagnostics_dir();
            let _ = std::fs::create_dir_all(&dir);
            dir.to_string_lossy().to_string()
        }
        "log-file" => {
            let file = config::log_file();
            if let Some(p) = file.parent() {
                let _ = std::fs::create_dir_all(p);
            }
            if !file.exists() {
                let _ = std::fs::write(&file, "");
            }
            file.to_string_lossy().to_string()
        }
        "portal" => resolve_portal_target_url(None, None).await?.to_string(),
        other => validate_http_url(other)?.to_string(),
    };

    open_target_externally(&resolved)
}

#[tauri::command]
fn window_action(window: tauri::WebviewWindow, action: String) -> Result<(), String> {
    match action.as_str() {
        "close" => window.close().map_err(|e| e.to_string()),
        "minimize" => window.minimize().map_err(|e| e.to_string()),
        "toggle-maximize" => {
            if window.is_maximized().unwrap_or(false) {
                window.unmaximize().map_err(|e| e.to_string())
            } else {
                window.maximize().map_err(|e| e.to_string())
            }
        }
        _ => Ok(()),
    }
}

#[tauri::command]
fn set_window_material(
    window: tauri::WebviewWindow,
    material: String,
    dark: bool,
) -> Result<(), String> {
    use tauri::window::{Color, Effect, EffectState, EffectsBuilder};

    match material.as_str() {
        "mica" => {
            let eff = if dark {
                Effect::MicaDark
            } else {
                Effect::MicaLight
            };
            window
                .set_effects(
                    EffectsBuilder::new()
                        .effect(eff)
                        .state(EffectState::Active)
                        .build(),
                )
                .map_err(|e| e.to_string())
        }
        "glass" => {
            let tint = if dark {
                Color(20, 22, 32, 195)
            } else {
                Color(246, 248, 252, 185)
            };
            window
                .set_effects(
                    EffectsBuilder::new()
                        .effect(Effect::Acrylic)
                        .state(EffectState::Active)
                        .color(tint)
                        .build(),
                )
                .map_err(|e| e.to_string())
        }
        _ => window.set_effects(None).map_err(|e| e.to_string()),
    }
}

fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

pub fn run_gui() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            show_main_window(app);
        }))
        .plugin(tauri_plugin_updater::Builder::new().build())
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                if window.label() == "main" {
                    api.prevent_close();
                    if let Err(err) = window.hide() {
                        eprintln!("隐藏主窗口失败：{err}");
                    }
                }
            }
        })
        .setup(|app| {
            let show_i = MenuItem::with_id(app, "show", "显示 AirPass", true, None::<&str>)?;
            let disc_i = MenuItem::with_id(app, "disconnect", "断开 Wi-Fi", true, None::<&str>)?;
            let quit_i = MenuItem::with_id(app, "quit", "退出 AirPass", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_i, &disc_i, &quit_i])?;

            let mut builder = TrayIconBuilder::with_id("main-tray")
                .menu(&menu)
                .tooltip("AirPass")
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => show_main_window(app),
                    "disconnect" => {
                        let app_clone = app.clone();
                        std::thread::spawn(move || {
                            let _ = wifi::disconnect_wifi();
                            let _ = app_clone.emit("wifi-changed", "disconnected");
                        });
                    }
                    "quit" => {
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        if let Some(win) = app.get_webview_window("main") {
                            let visible = win.is_visible().unwrap_or(false);
                            let minimized = win.is_minimized().unwrap_or(false);
                            if visible && !minimized {
                                let _ = win.hide();
                            } else {
                                show_main_window(app);
                            }
                        }
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                builder = builder.icon(icon.clone());
            }
            let _tray = builder.build(app)?;
            if let Err(err) = updates::resume_daemon() {
                config::append_log("ERROR", &err);
            }

            // 原生 WlanRegisterNotification：Wi-Fi 切换时推送到前端并同步托盘提示
            let app_handle = app.handle().clone();
            wifi::spawn_wlan_watcher(move |kind| {
                let _ = app_handle.emit("wifi-changed", kind);
                if let Some(tray) = app_handle.tray_by_id("main-tray") {
                    let snap = wifi::snapshot();
                    let tip = if snap.connected && !snap.ssid.is_empty() {
                        format!("AirPass · {}", snap.ssid)
                    } else {
                        "AirPass · 未连接".to_string()
                    };
                    let _ = tray.set_tooltip(Some(&tip));
                }
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            updates::update_status,
            updates::check_update,
            updates::install_update,
            window_action,
            set_window_material,
            get_dashboard,
            get_profile,
            scan_wifi,
            check_network,
            probe_portal_cmd,
            connect_wifi_network,
            disconnect_wifi,
            forget_wifi,
            set_wifi_auto_connect,
            connect_and_login,
            set_target_ssid,
            toggle_auto_connect,
            save_settings,
            set_autostart,
            open_portal_fallback,
            export_diagnostics,
            open_external,
        ])
        .run(tauri::generate_context!())
        .expect("启动 AirPass 桌面窗口失败");
}
