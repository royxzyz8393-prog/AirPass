//! Captive Portal 探测与多协议认证调度器。

use super::cache::{record_result, try_cached_protocol};
use super::generic_form::try_generic_form;
use super::{
    detect_protocol_label, extract_title, fetch_portal, host_allowed, is_auth_http_status_error,
    AuthResult, PortalPage, ProbeResult,
};
use crate::checker::{build_http_client, check_online};
use crate::config::{self, Config, NetworkProfile};
use crate::crypto;
use crate::diagnostics;
use crate::drcom;
use crate::protocols::{self, ProtocolOutcome};
use crate::wifi;
use std::sync::Mutex;
use tokio::time::{sleep, sleep_until, Duration, Instant};

fn finish_protocol_outcome(
    out: ProtocolOutcome,
    protocol_label: &str,
    portal_url: &str,
    ssid: &str,
) -> Result<AuthResult, ProtocolOutcome> {
    record_result(out.ok, &out.reason, &out.strategy, protocol_label, ssid);
    if out.ok {
        return Ok(AuthResult {
            ok: true,
            status: "success".into(),
            label: "连接成功".into(),
            severity: "good".into(),
            reason: out.reason,
            advice: String::new(),
            strategy: out.strategy,
            protocol: protocol_label.into(),
            portal_url: portal_url.into(),
            bad_credentials: false,
        });
    }
    if out.bad_credentials {
        return Ok(AuthResult {
            ok: false,
            status: "bad-credentials".into(),
            label: "账号或密码不正确".into(),
            severity: "bad".into(),
            reason: out.reason,
            advice: "请在「设置」中核对账号与密码。".into(),
            strategy: out.strategy,
            protocol: protocol_label.into(),
            portal_url: portal_url.into(),
            bad_credentials: true,
        });
    }
    Err(out)
}

async fn try_custom_login(
    cfg: &Config,
    active_profile: &NetworkProfile,
    portal_url: &str,
    password: &str,
    ssid: &str,
    emit: &(dyn Fn(&str, &str) + Send + Sync),
) -> Option<AuthResult> {
    if !active_profile.custom.enabled || active_profile.custom.url.is_empty() {
        return None;
    }
    if !host_allowed(
        &active_profile.custom.url,
        portal_url,
        &cfg.trusted_auth_hosts,
    ) {
        return Some(AuthResult {
            ok: false,
            status: "refused-target".into(),
            label: "已拒绝提交凭据".into(),
            severity: "bad".into(),
            reason: "自定义认证接口域名不在受信白名单内。".into(),
            advice: String::new(),
            strategy: "custom".into(),
            protocol: "自定义接口".into(),
            portal_url: portal_url.into(),
            bad_credentials: false,
        });
    }
    emit("正在通过自定义接口提交…", "muted");
    if let Ok(c) = build_http_client(
        cfg,
        cfg.request_timeout,
        cfg.tls_insecure_for(&active_profile.custom.url),
    ) {
        let mut form = active_profile.custom.extra_fields.clone();
        if !active_profile.custom.username_field.is_empty() {
            form.insert(
                active_profile.custom.username_field.clone(),
                active_profile.username.clone(),
            );
        }
        if !active_profile.custom.password_field.is_empty() {
            form.insert(
                active_profile.custom.password_field.clone(),
                password.to_string(),
            );
        }
        let method = active_profile.custom.method.trim().to_ascii_uppercase();
        let req = match method.as_str() {
            "GET" => c.get(&active_profile.custom.url).query(&form),
            "" | "POST" => c.post(&active_profile.custom.url).form(&form),
            _ => {
                return Some(AuthResult {
                    ok: false,
                    status: "unsupported".into(),
                    label: "不支持的请求方式".into(),
                    severity: "warn".into(),
                    reason: format!("自定义认证接口仅支持 GET 或 POST（当前为 {method}）。"),
                    advice: "请在配置文件中将 custom.method 设为 POST 或 GET。".into(),
                    strategy: "custom".into(),
                    protocol: "自定义接口".into(),
                    portal_url: portal_url.into(),
                    bad_credentials: false,
                });
            }
        };
        if req.send().await.is_ok() && check_online(cfg, Some(4)).await.online {
            record_result(true, "自定义接口认证成功", "custom", "自定义接口", ssid);
            return Some(AuthResult {
                ok: true,
                status: "success".into(),
                label: "连接成功".into(),
                severity: "good".into(),
                reason: "自定义接口认证成功".into(),
                advice: String::new(),
                strategy: "custom".into(),
                protocol: "自定义接口".into(),
                portal_url: portal_url.into(),
                bad_credentials: false,
            });
        }
    }
    None
}

pub async fn probe_portal(cfg: &Config) -> ProbeResult {
    probe_portal_for_ssid(cfg, "").await
}

pub async fn probe_portal_for_ssid(cfg: &Config, ssid: &str) -> ProbeResult {
    let check = check_online(cfg, Some(4)).await;
    if check.online {
        return ProbeResult {
            ok: false,
            state: "online".into(),
            label: "当前已在线".into(),
            severity: "good".into(),
            detail: "外网连通正常，无需认证。".into(),
            advice: String::new(),
            url: String::new(),
            portal_type: String::new(),
            title: String::new(),
        };
    }

    let profile_portal = cfg
        .profile_for(ssid)
        .map(|p| p.portal_url)
        .unwrap_or_default();

    let candidate = if !check.portal_url.is_empty() {
        check.portal_url.clone()
    } else if !profile_portal.is_empty() {
        profile_portal
    } else {
        return ProbeResult {
            ok: false,
            state: "unknown".into(),
            label: "未发现认证门户".into(),
            severity: "warn".into(),
            detail: check.detail,
            advice: "确认已连接 Wi-Fi 后重试，或在「设置」中填写认证地址。".into(),
            url: String::new(),
            portal_type: String::new(),
            title: String::new(),
        };
    };

    match fetch_portal(cfg, &candidate, |_| {}).await {
        Ok(page) => {
            let title = extract_title(&page.html);
            let portal_type = detect_protocol_label(&page.url, &page.html);
            ProbeResult {
                ok: true,
                state: "portal-suspected".into(),
                label: format!("发现 {portal_type}"),
                severity: "good".into(),
                detail: page.url.clone(),
                advice: String::new(),
                url: page.url,
                portal_type: portal_type.into(),
                title,
            }
        }
        Err(e) if is_auth_http_status_error(&e) => ProbeResult {
            ok: false,
            state: "manual-required".into(),
            label: "需要手动认证".into(),
            severity: "warn".into(),
            detail: format!("{candidate}：{e}"),
            advice: "认证页返回特殊状态码，未自动提交账号；可打开认证页手动完成登录。".into(),
            url: candidate,
            portal_type: String::new(),
            title: String::new(),
        },
        Err(e) => ProbeResult {
            ok: false,
            state: "unknown".into(),
            label: "无法访问认证页".into(),
            severity: "warn".into(),
            detail: format!("{candidate}：{e}"),
            advice: String::new(),
            url: String::new(),
            portal_type: String::new(),
            title: String::new(),
        },
    }
}

pub async fn run_login(cfg: &Config, emit: &(dyn Fn(&str, &str) + Send + Sync)) -> AuthResult {
    let snap = wifi::snapshot();
    run_login_for_ssid(cfg, &snap.ssid, emit).await
}

pub async fn run_login_for_ssid(
    cfg: &Config,
    ssid: &str,
    emit: &(dyn Fn(&str, &str) + Send + Sync),
) -> AuthResult {
    let trace_steps: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let traced_emit = |msg: &str, level: &str| {
        if let Ok(mut steps) = trace_steps.lock() {
            steps.push(format!("[{level}] {msg}"));
        }
        emit(msg, level);
    };

    let result = run_login_inner(cfg, ssid, &traced_emit).await;

    let steps = trace_steps.into_inner().unwrap_or_default();
    diagnostics::record_auth_trace(cfg, &result, &steps);
    result
}

fn network_changed() -> AuthResult {
    AuthResult {
        ok: false,
        status: "wifi-connect-failed".into(),
        label: "未确认 Wi-Fi 连接".into(),
        severity: "warn".into(),
        reason: "Wi-Fi 尚未连接或已切换，请确认当前网络后重试。".into(),
        advice: String::new(),
        strategy: String::new(),
        protocol: String::new(),
        portal_url: String::new(),
        bad_credentials: false,
    }
}

async fn wait_for_ipv4(
    ssid: &str,
    deadline: Instant,
    mut snapshot: impl FnMut() -> wifi::WifiSnapshot,
    emit: &(dyn Fn(&str, &str) + Send + Sync),
) -> Result<(), Box<AuthResult>> {
    let mut waiting = false;
    loop {
        let snap = snapshot();
        if !snap.is_connected_to(ssid) {
            return Err(Box::new(network_changed()));
        }
        // Win32 快照已将 0.0.0.0 转为空串。自动分配的链路本地地址不能用于校园网认证。
        if !snap.ip_address.is_empty()
            && !snap.ip_address.starts_with("169.254.")
            && !snap.gateway.is_empty()
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(Box::new(AuthResult {
                label: "获取网络地址超时".into(),
                reason: "Wi-Fi 已连接，但未获取到可用的 IPv4 地址和网关，请重新连接后重试。".into(),
                ..network_changed()
            }));
        }
        if !waiting {
            emit("等待 Wi-Fi 获取 IPv4 地址和网关…", "muted");
            waiting = true;
        }
        sleep_until(deadline.min(Instant::now() + Duration::from_millis(500))).await;
    }
}

async fn run_login_inner(
    cfg: &Config,
    ssid: &str,
    emit: &(dyn Fn(&str, &str) + Send + Sync),
) -> AuthResult {
    if ssid.is_empty() {
        return network_changed();
    }
    let profile = cfg.profile_for(ssid);
    let portal_auth_enabled = profile
        .as_ref()
        .map(|p| p.portal_auth_enabled)
        .unwrap_or(true);

    if !portal_auth_enabled {
        return AuthResult {
            ok: false,
            status: "manual-required".into(),
            label: "网页认证已关闭".into(),
            severity: "warn".into(),
            reason: "当前网络的网页认证开关已关闭。".into(),
            advice: "请在「设置」中开启网页认证。".into(),
            strategy: String::new(),
            protocol: String::new(),
            portal_url: profile.map(|p| p.portal_url).unwrap_or_default(),
            bad_credentials: false,
        };
    }

    let deadline = Instant::now() + Duration::from_secs(25);
    let probe = async || {
        wait_for_ipv4(ssid, deadline, wifi::snapshot, emit).await?;
        emit("正在并发检测外网连通性与认证门户…", "muted");
        let check = check_online(cfg, Some(4)).await;
        // 探测可能耗时数秒，不能沿用探测前的连接状态发送凭据。
        if !wifi::snapshot().is_connected_to(ssid) {
            return Err(Box::new(network_changed()));
        }
        Ok(check)
    };
    let already_online = |latency_ms| {
        emit(&format!("网络已经在线（延迟 {latency_ms} ms）。"), "good");
        AuthResult {
            ok: true,
            status: "already-online".into(),
            label: "已在线".into(),
            severity: "good".into(),
            reason: format!("当前已在线（{latency_ms} ms）"),
            advice: String::new(),
            strategy: "already-online".into(),
            protocol: String::new(),
            portal_url: String::new(),
            bad_credentials: false,
        }
    };
    let check = match probe().await {
        Ok(check) => check,
        Err(result) => return *result,
    };
    if check.online {
        return already_online(check.latency_ms);
    }

    let profile_portal = profile
        .as_ref()
        .map(|p| p.portal_url.clone())
        .unwrap_or_default();

    let mut portal_url = if !check.portal_url.is_empty() {
        check.portal_url
    } else if !profile_portal.is_empty() {
        profile_portal
    } else {
        return AuthResult {
            ok: false,
            status: "network-error".into(),
            label: "未探测到认证门户".into(),
            severity: "warn".into(),
            reason: check.detail,
            advice: "确认已连接 Wi-Fi，或在「设置」中填写认证地址。".into(),
            strategy: String::new(),
            protocol: String::new(),
            portal_url: String::new(),
            bad_credentials: false,
        };
    };

    emit(&format!("目标认证门户：{portal_url}"), "muted");

    if let Some(res) = try_cached_protocol(cfg, ssid, &portal_url, profile.as_ref(), emit).await {
        return res;
    }

    // 1) 显式配置的自定义接口独立于页面预读，避免只接受 POST 的接口被 GET 405 拦截
    if let Some(active_profile) = profile
        .as_ref()
        .filter(|p| p.is_configured() && p.custom.enabled && !p.custom.url.is_empty())
    {
        if !wifi::snapshot().is_connected_to(ssid) {
            return network_changed();
        }
        let password = match crypto::unprotect(&active_profile.password_enc) {
            Ok(p) => p,
            Err(e) => {
                return AuthResult {
                    ok: false,
                    status: "unsupported".into(),
                    label: "密码无法解密".into(),
                    severity: "bad".into(),
                    reason: e,
                    advice: "请在「设置」中重新输入密码并保存。".into(),
                    strategy: String::new(),
                    protocol: "自定义接口".into(),
                    portal_url,
                    bad_credentials: false,
                };
            }
        };
        if let Some(res) =
            try_custom_login(cfg, active_profile, &portal_url, &password, ssid, emit).await
        {
            return res;
        }
    }

    // 只重试读取页面，不重放上面的协议或自定义登录请求。
    let mut page = fetch_portal(cfg, &portal_url, |_| {}).await;
    if matches!(&page, Err(reason) if reason == super::PORTAL_UNREACHABLE) {
        emit("认证页暂时不可达，正在重新探测…", "warn");
        sleep(Duration::from_secs(1)).await;
        let check = match probe().await {
            Ok(check) => check,
            Err(result) => return *result,
        };
        if check.online {
            return already_online(check.latency_ms);
        }
        if !check.portal_url.is_empty() {
            portal_url = check.portal_url;
        }
        page = fetch_portal(cfg, &portal_url, |_| {}).await;
    }
    let PortalPage {
        url: portal_url,
        html: page_html,
        client,
    } = match page {
        Ok(page) => page,
        Err(reason) if is_auth_http_status_error(&reason) => {
            return AuthResult {
                ok: false,
                status: "manual-required".into(),
                label: "需要手动认证".into(),
                severity: "warn".into(),
                reason: format!("{reason}，为安全起见未自动提交账号。"),
                advice: "请点击「打开认证页」在浏览器或内置窗口中手动登录。".into(),
                strategy: String::new(),
                protocol: String::new(),
                portal_url,
                bad_credentials: false,
            };
        }
        Err(reason) => {
            return AuthResult {
                ok: false,
                status: "network-error".into(),
                label: "无法访问认证页".into(),
                severity: "warn".into(),
                reason,
                advice: String::new(),
                strategy: String::new(),
                protocol: String::new(),
                portal_url,
                bad_credentials: false,
            };
        }
    };
    if !wifi::snapshot().is_connected_to(ssid) {
        return network_changed();
    }
    let detected = detect_protocol_label(&portal_url, &page_html);

    // 路径 A：当前 SSID 未配置账号密码 → 安全尝试公共 Wi-Fi 免密一键放行（绝不泄露其它 Wi-Fi 凭据！）
    let active_profile = match profile {
        Some(p) if p.is_configured() => p,
        _ => {
            if !page_html.is_empty() {
                if let Some(out) =
                    protocols::clickthrough::authenticate(cfg, &portal_url, &page_html, emit).await
                {
                    record_result(out.ok, &out.reason, &out.strategy, &out.protocol, ssid);
                    if out.ok {
                        return AuthResult {
                            ok: true,
                            status: "success".into(),
                            label: "已放行".into(),
                            severity: "good".into(),
                            reason: out.reason,
                            advice: String::new(),
                            strategy: out.strategy,
                            protocol: out.protocol,
                            portal_url,
                            bad_credentials: false,
                        };
                    }
                }
            }
            return AuthResult {
                ok: false,
                status: "need-credentials".into(),
                label: "需要配置账号".into(),
                severity: "warn".into(),
                reason: if ssid.is_empty() {
                    format!("检测到 {detected}，尚未配置账号密码")
                } else {
                    format!("{ssid} 需要 {detected} 认证，请在「设置」中配置账号")
                },
                advice: "前往「设置」填写该网络的账号与密码。".into(),
                strategy: String::new(),
                protocol: detected.into(),
                portal_url,
                bad_credentials: false,
            };
        }
    };

    let password = match crypto::unprotect(&active_profile.password_enc) {
        Ok(p) => p,
        Err(e) => {
            return AuthResult {
                ok: false,
                status: "unsupported".into(),
                label: "密码无法解密".into(),
                severity: "bad".into(),
                reason: e,
                advice: "请在「设置」中重新输入密码并保存。".into(),
                strategy: String::new(),
                protocol: detected.into(),
                portal_url,
                bad_credentials: false,
            };
        }
    };

    // 2) 深澜 Srun 3K/4K
    if protocols::srun::looks_like_srun(&portal_url, &page_html) {
        let out = protocols::srun::authenticate(
            cfg,
            &portal_url,
            &page_html,
            &active_profile.username,
            &password,
            emit,
        )
        .await;
        match finish_protocol_outcome(out, "深澜 Srun", &portal_url, ssid) {
            Ok(res) => return res,
            Err(out) => emit(
                &format!("深澜 Srun 未成功（{}），继续尝试其它适配器…", out.reason),
                "warn",
            ),
        }
    }

    // 3) 锐捷 Ruijie ePortal（必须在 Dr.COM 前匹配，因为二者 URL 均含 eportal）
    if protocols::ruijie::looks_like_ruijie(&portal_url, &page_html) {
        let out = protocols::ruijie::authenticate(
            cfg,
            &portal_url,
            &active_profile.username,
            &password,
            &active_profile.service_option,
            emit,
        )
        .await;
        match finish_protocol_outcome(out, "锐捷 ePortal", &portal_url, ssid) {
            Ok(res) => return res,
            Err(out) => emit(
                &format!("锐捷 ePortal 未成功（{}），继续尝试其它适配器…", out.reason),
                "warn",
            ),
        }
    }

    // 4) Dr.COM / 哆点
    if cfg.drcom.enabled && drcom::looks_like_drcom(&portal_url, &page_html) {
        let state = config::load_state();
        let preferred = state
            .get("last_strategy")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let out = drcom::authenticate(
            cfg,
            &portal_url,
            &page_html,
            &active_profile.username,
            &password,
            preferred,
            emit,
        )
        .await;
        let outcome = ProtocolOutcome {
            ok: out.ok,
            protocol: "Dr.COM".into(),
            strategy: out.strategy,
            reason: out.reason,
            bad_credentials: out.bad_credentials,
        };
        match finish_protocol_outcome(outcome, "Dr.COM", &portal_url, ssid) {
            Ok(res) => return res,
            Err(out) => emit(
                &format!("Dr.COM 未成功（{}），尝试其它适配器…", out.reason),
                "warn",
            ),
        }
    }

    // 4.5) 华为 Agile Controller / H3C iNode / 爱快 iKuai
    if protocols::huawei::looks_like_huawei(&portal_url, &page_html) {
        let out = protocols::huawei::authenticate(
            cfg,
            &portal_url,
            &active_profile.username,
            &password,
            emit,
        )
        .await;
        if let Ok(res) = finish_protocol_outcome(out, "华为 Portal", &portal_url, ssid) {
            return res;
        }
    }

    if protocols::h3c::looks_like_h3c(&portal_url, &page_html) {
        let out = protocols::h3c::authenticate(
            cfg,
            &portal_url,
            &active_profile.username,
            &password,
            emit,
        )
        .await;
        if let Ok(res) = finish_protocol_outcome(out, "H3C Portal", &portal_url, ssid) {
            return res;
        }
    }

    if protocols::ikuai::looks_like_ikuai(&portal_url, &page_html) {
        let out = protocols::ikuai::authenticate(
            cfg,
            &portal_url,
            &active_profile.username,
            &password,
            emit,
        )
        .await;
        if let Ok(res) = finish_protocol_outcome(out, "爱快 iKuai", &portal_url, ssid) {
            return res;
        }
    }

    // 5) 公共 Wi-Fi 免密一键放行
    if !page_html.is_empty() {
        if let Some(out) =
            protocols::clickthrough::authenticate(cfg, &portal_url, &page_html, emit).await
        {
            record_result(out.ok, &out.reason, &out.strategy, &out.protocol, ssid);
            if out.ok {
                return AuthResult {
                    ok: true,
                    status: "success".into(),
                    label: "连接成功".into(),
                    severity: "good".into(),
                    reason: out.reason,
                    advice: String::new(),
                    strategy: out.strategy,
                    protocol: out.protocol,
                    portal_url,
                    bad_credentials: false,
                };
            }
        }
    }

    // 6) 通用 HTML 表单提交（带同主机白名单守卫）
    if !page_html.is_empty() {
        if let Some(res) = try_generic_form(
            cfg,
            &client,
            &portal_url,
            &page_html,
            &active_profile.username,
            &password,
            emit,
        )
        .await
        {
            record_result(res.ok, &res.reason, &res.strategy, &res.protocol, ssid);
            return res;
        }
    }

    record_result(false, "未找到可用的自动提交策略", "none", detected, ssid);
    AuthResult {
        ok: false,
        status: "unsupported".into(),
        label: "需要手动认证".into(),
        severity: "warn".into(),
        reason: "当前认证页面暂未匹配自动直连策略，可一键打开认证页手动登录或导出脱敏诊断信息。"
            .into(),
        advice: String::new(),
        strategy: String::new(),
        protocol: detected.into(),
        portal_url,
        bad_credentials: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(ssid: &str, ip: &str, gateway: &str) -> wifi::WifiSnapshot {
        wifi::WifiSnapshot {
            available: true,
            connected: true,
            ssid: ssid.into(),
            signal: 90,
            interface_name: "WLAN".into(),
            ip_address: ip.into(),
            gateway: gateway.into(),
            reason: String::new(),
        }
    }

    #[tokio::test]
    async fn waits_for_dhcp_and_stops_when_wifi_changes() {
        for ssid in ["campus", "other"] {
            let mut samples = [
                snapshot("campus", "", ""),
                snapshot(ssid, "10.0.0.2", "10.0.0.1"),
            ]
            .into_iter();
            let result = wait_for_ipv4(
                "campus",
                Instant::now() + Duration::from_secs(2),
                || samples.next().unwrap(),
                &|_, _| {},
            )
            .await;
            assert_eq!(result.is_ok(), ssid == "campus");
            assert_eq!(samples.len(), 0);
        }
    }

    #[tokio::test]
    async fn requires_usable_ipv4_and_gateway_before_login() {
        for (ip, gateway) in [
            ("169.254.1.2", "10.0.0.1"),
            ("10.0.0.2", ""),
            ("", "10.0.0.1"),
        ] {
            let error = wait_for_ipv4(
                "campus",
                Instant::now(),
                || snapshot("campus", ip, gateway),
                &|_, _| {},
            )
            .await
            .unwrap_err();
            assert_eq!(error.label, "获取网络地址超时");
            assert!(!error.bad_credentials);
        }
    }
}
