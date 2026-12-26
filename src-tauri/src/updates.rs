use crate::{autostart, config};
use config::APP_VERSION;
use semver::Version;
use serde::Serialize;
use std::{fs, path::PathBuf, time::Duration};
use tauri::{AppHandle, Emitter};
use tauri_plugin_updater::{Update, UpdaterExt};
use url::Url;

const RELEASE_API: &str = "https://api.github.com/repos/royxzyz8393-prog/AirPass/releases/latest";
const UNAVAILABLE: &str = "无法检查更新，请确认能访问 GitHub 后重试。";
const INVALID: &str = "安装包或版本签名校验失败，已取消安装。";
const NO_BACKUP: &str = "无法保存当前版本的回退包，已取消更新。";

#[derive(Serialize)]
pub struct Status {
    version: &'static str,
    installed: bool,
    previous: Option<String>,
    damaged: bool,
}

fn installed(app: &AppHandle) -> bool {
    app.config().bundle.active
}

fn cache() -> PathBuf {
    config::data_dir().join("updates")
}

fn endpoint(app: &AppHandle) -> Result<Url, String> {
    let settings = &app.config().plugins.0["updater"];
    settings["endpoints"][0]
        .as_str()
        .and_then(|url| Url::parse(url).ok())
        .ok_or_else(|| "未配置更新地址".into())
}

fn stable_newer(current: &Version, remote: &Version) -> bool {
    remote.pre.is_empty() && remote > current
}

async fn latest(app: &AppHandle) -> Result<Option<Update>, String> {
    app.updater_builder()
        .version_comparator(|current, remote| stable_newer(&current, &remote.version))
        .timeout(Duration::from_secs(12))
        .build()
        .map_err(|_| UNAVAILABLE)?
        .check()
        .await
        .map_err(|_| UNAVAILABLE.into())
}

#[tauri::command]
pub async fn check_update(app: AppHandle) -> Result<Option<String>, String> {
    if installed(&app) {
        return Ok(latest(&app).await?.map(|u| u.version));
    }
    let release = reqwest::Client::new()
        .get(RELEASE_API)
        .header("User-Agent", "AirPass")
        .timeout(Duration::from_secs(12))
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|_| UNAVAILABLE)?
        .text()
        .await
        .map_err(|_| UNAVAILABLE)?;
    let json: serde_json::Value = serde_json::from_str(&release).map_err(|_| UNAVAILABLE)?;
    let tag = json["tag_name"].as_str().ok_or(UNAVAILABLE)?;
    let remote = Version::parse(tag.trim_start_matches('v')).map_err(|_| UNAVAILABLE)?;
    Ok(stable_newer(&app.package_info().version, &remote).then(|| remote.to_string()))
}

fn rollback(app: &AppHandle) -> Result<(Update, Vec<u8>), String> {
    let dir = cache().join(APP_VERSION);
    let manifest = fs::read(dir.join("previous.json")).map_err(|_| "没有可用的回退记录")?;
    let release = serde_json::from_slice(&manifest).map_err(|_| INVALID)?;
    let update = app
        .updater_builder()
        .version_comparator(|current, remote| {
            remote.version.pre.is_empty() && remote.version < current
        })
        .build()
        .map_err(|_| INVALID)?
        .restore_update(release)
        .map_err(|_| INVALID)?
        .ok_or(INVALID)?;
    let bytes = fs::read(dir.join("previous-setup.exe")).map_err(|_| "找不到回退安装包")?;
    update.verify(&bytes).map_err(|_| INVALID)?;
    Ok((update, bytes))
}

#[tauri::command]
pub async fn update_status(app: AppHandle) -> Status {
    let installed = installed(&app);
    let saved = installed && cache().join(APP_VERSION).join("previous.json").exists();
    let (previous, damaged) = match saved.then(|| rollback(&app)) {
        Some(Ok((update, _))) => (Some(update.version), false),
        Some(Err(_)) => (None, true),
        None => (None, false),
    };
    Status {
        version: APP_VERSION,
        installed,
        damaged,
        previous,
    }
}

async fn download(app: &AppHandle, update: &mut Update, phase: &str) -> Result<Vec<u8>, String> {
    let expected = endpoint(app)?
        .join(&format!(
            "../../download/v{0}/AirPass-{0}-setup.exe",
            update.version
        ))
        .map_err(|_| INVALID)?;
    if update.download_url != expected {
        return Err("安装包来源与发布地址不符".into());
    }
    let _ = app.emit_to("main", "update-phase", phase);
    update.timeout = Some(Duration::from_secs(120));
    update
        .download(|_, _| {}, || {})
        .await
        .map_err(|_| "下载或签名校验失败，未安装。请检查网络后重试。".into())
}

async fn backup(app: &AppHandle, next: &str) -> Result<(), String> {
    // 首次安装也要能回退。按当前版本取包，不能将待升级的包当作备份。
    let url = endpoint(app)?
        .join(&format!("../../download/v{APP_VERSION}/latest.json"))
        .map_err(|_| NO_BACKUP)?;
    let mut current = app
        .updater_builder()
        .endpoints(vec![url])
        .map_err(|_| NO_BACKUP)?
        .version_comparator(|current, remote| current == remote.version)
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|_| NO_BACKUP)?
        .check()
        .await
        .map_err(|_| NO_BACKUP)?
        .ok_or(NO_BACKUP)?;
    let bytes = download(app, &mut current, "正在保存当前版本的回退包…").await?;
    let dir = cache().join(next);
    fs::create_dir_all(&dir).map_err(|_| NO_BACKUP)?;
    fs::write(dir.join("previous-setup.exe"), bytes).map_err(|_| NO_BACKUP)?;
    fs::write(dir.join("previous.json"), current.raw_json.to_string()).map_err(|_| NO_BACKUP)?;
    Ok(())
}

pub fn update_mutex() -> String {
    format!("{}-update", config::daemon_mutex_name())
}

pub fn resume_daemon() -> Result<(), String> {
    let marker = cache().join("resume-daemon");
    if marker.exists() {
        autostart::start_daemon()?;
        fs::remove_file(marker).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
pub async fn install_update(
    app: AppHandle,
    window: tauri::WebviewWindow,
    version: String,
    revert: bool,
) -> Result<(), String> {
    static BUSY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _busy = BUSY.try_lock().map_err(|_| "正在处理另一个更新请求")?;
    if window.label() != "main" || !installed(&app) {
        return Err("仅安装版主窗口支持此操作".into());
    }
    let changed = "版本信息已变化，请重新检查。";
    let (update, bytes) = if revert {
        let pair = rollback(&app)?;
        if pair.0.version != version {
            return Err(changed.into());
        }
        pair
    } else {
        let mut update = latest(&app)
            .await?
            .filter(|u| u.version == version)
            .ok_or(changed)?;
        let bytes = download(&app, &mut update, "正在下载并验证新版本…").await?;
        backup(&app, &update.version).await?;
        (update, bytes)
    };

    let running = autostart::daemon_health().running;
    let marker = cache().join("resume-daemon");
    #[cfg(windows)]
    let guard = crate::crypto::try_acquire_mutex(&update_mutex()).ok_or("更新锁被占用")?;
    if running {
        fs::write(&marker, []).map_err(|e| e.to_string())?;
        let _ = app.emit_to("main", "update-phase", "正在等待后台守护完成当前任务…");
        for _ in 0..120 {
            if !autostart::daemon_health().running {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        if autostart::daemon_health().running {
            fs::remove_file(marker).map_err(|e| e.to_string())?;
            return Err("后台守护尚未退出，已取消安装。".into());
        }
    }
    let _ = app.emit_to("main", "update-phase", "正在启动安装程序…");
    let result = update.install(bytes);
    #[cfg(windows)]
    drop(guard);
    if result.is_err() {
        resume_daemon()?;
        return Err("无法启动安装程序，请重试。".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_update_only_offers_newer_stable_versions() {
        let current = Version::new(4, 2, 0);
        for v in ["4.1.2", "4.2.0", "4.3.0-beta.1"] {
            assert!(!stable_newer(&current, &Version::parse(v).unwrap()));
        }
        assert!(stable_newer(&current, &Version::new(4, 10, 0)));
    }
}
