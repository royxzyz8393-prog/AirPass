//! 协议命中缓存快路径与认证结果状态/日志记录。

use super::AuthResult;
use crate::config::{self, Config, NetworkProfile};
use crate::crypto;
use crate::protocols;

/// 若该 SSID 已保存凭据且上次命中的是直连 API 协议，直接发起认证，省去一次拉页面 RTT。
pub(super) async fn try_cached_protocol(
    cfg: &Config,
    ssid: &str,
    portal_url: &str,
    profile: Option<&NetworkProfile>,
    emit: &(dyn Fn(&str, &str) + Send + Sync),
) -> Option<AuthResult> {
    let cached_proto = cfg.cached_protocol_for(ssid);
    let p = profile?;
    if !p.is_configured() || cached_proto.is_empty() {
        return None;
    }
    let pw = crypto::unprotect(&p.password_enc).ok()?;
    let fast_out = match cached_proto.as_str() {
        "深澜 Srun" => {
            Some(protocols::srun::authenticate(cfg, portal_url, "", &p.username, &pw, emit).await)
        }
        "锐捷 ePortal" => Some(
            protocols::ruijie::authenticate(
                cfg,
                portal_url,
                &p.username,
                &pw,
                &p.service_option,
                emit,
            )
            .await,
        ),
        "华为 Portal" => {
            Some(protocols::huawei::authenticate(cfg, portal_url, &p.username, &pw, emit).await)
        }
        "H3C Portal" => {
            Some(protocols::h3c::authenticate(cfg, portal_url, &p.username, &pw, emit).await)
        }
        "爱快 iKuai" => {
            Some(protocols::ikuai::authenticate(cfg, portal_url, &p.username, &pw, emit).await)
        }
        _ => None,
    }?;

    if fast_out.ok {
        record_result(
            true,
            &fast_out.reason,
            &fast_out.strategy,
            &fast_out.protocol,
            ssid,
        );
        return Some(AuthResult {
            ok: true,
            status: "success".into(),
            label: "连接成功".into(),
            severity: "good".into(),
            reason: fast_out.reason,
            advice: String::new(),
            strategy: fast_out.strategy,
            protocol: fast_out.protocol,
            portal_url: portal_url.to_string(),
            bad_credentials: false,
        });
    }
    if fast_out.bad_credentials {
        record_result(
            false,
            &fast_out.reason,
            &fast_out.strategy,
            &fast_out.protocol,
            ssid,
        );
        return Some(AuthResult {
            ok: false,
            status: "bad-credentials".into(),
            label: "账号或密码不正确".into(),
            severity: "bad".into(),
            reason: fast_out.reason,
            advice: "请在「设置」中核对账号与密码。".into(),
            strategy: fast_out.strategy,
            protocol: fast_out.protocol,
            portal_url: portal_url.to_string(),
            bad_credentials: true,
        });
    }
    None
}

pub fn record_result(ok: bool, summary: &str, strategy: &str, protocol: &str, ssid: &str) {
    let mut state = config::load_state();
    if let Some(obj) = state.as_object_mut() {
        let now = config::now_unix();
        obj.insert("last_result_ok".into(), serde_json::json!(ok));
        obj.insert("last_result_summary".into(), serde_json::json!(summary));
        obj.insert("last_result_ts".into(), serde_json::json!(now));
        if ok {
            obj.insert("last_success_ts".into(), serde_json::json!(now));
            if !strategy.is_empty() {
                obj.insert("last_strategy".into(), serde_json::json!(strategy));
            }
            if !protocol.is_empty() {
                obj.insert("last_protocol".into(), serde_json::json!(protocol));
                obj.insert("last_protocol_ssid".into(), serde_json::json!(ssid));
            }
        }
    }
    config::save_state(&state);
    if ok && !ssid.is_empty() && !protocol.is_empty() {
        let _ = config::with_config_lock(|| {
            let mut cfg = Config::load()?;
            cfg.save_detected_protocol(ssid, protocol);
            Ok(())
        });
    }
    config::append_log(
        if ok { "INFO" } else { "WARN" },
        &format!("[{protocol}] {summary}"),
    );
}
