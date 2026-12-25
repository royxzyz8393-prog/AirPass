//! 统一多协议 Captive Portal 认证引擎。
//!
//! 支持：
//! 1. **按 SSID 隔离凭据**：只向已配置该 SSID 的网络发送其专属账号密码，绝不将某 Wi-Fi 凭据误发至其它 Wi-Fi；
//! 2. **多协议自动指纹识别与分发**：深澜 Srun 3K/4K、锐捷 ePortal（含 RSA）、Dr.COM / 哆点（含双层 AES）、
//!    公共 Wi-Fi 免密一键放行（酒店 / 机场 / 咖啡厅）、通用 HTML 表单、以及自定义接口；
//! 3. **严格主机白名单校验**：防止表单 action 重定向将凭据外泄至非受信域名。

use crate::checker::{build_http_client, check_online};
use crate::config::{self, Config};
use crate::crypto;
use crate::drcom;
use crate::protocols;
use crate::wifi;
use encoding_rs::GB18030;
use regex::Regex;
use serde::Serialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize)]
pub struct AuthResult {
    pub ok: bool,
    pub status: String,
    pub label: String,
    pub severity: String,
    pub reason: String,
    pub advice: String,
    pub strategy: String,
    pub protocol: String,
    pub portal_url: String,
    pub bad_credentials: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeResult {
    pub ok: bool,
    pub state: String,
    pub label: String,
    pub severity: String,
    pub detail: String,
    pub advice: String,
    pub url: String,
    pub portal_type: String,
    pub title: String,
}

fn decode_html(bytes: &[u8], content_type: &str) -> String {
    let ct = content_type.to_lowercase();
    if ct.contains("gbk") || ct.contains("gb2312") || ct.contains("gb18030") {
        let (cow, _, _) = GB18030.decode(bytes);
        return cow.into_owned();
    }
    if let Ok(utf8) = std::str::from_utf8(bytes) {
        return utf8.to_string();
    }
    let (cow, _, _) = GB18030.decode(bytes);
    cow.into_owned()
}

pub fn detect_protocol_label(portal_url: &str, html: &str) -> &'static str {
    if protocols::srun::looks_like_srun(portal_url, html) {
        "深澜 Srun"
    } else if protocols::ruijie::looks_like_ruijie(portal_url, html) {
        "锐捷 ePortal"
    } else if drcom::looks_like_drcom(portal_url, html) {
        "Dr.COM"
    } else if protocols::huawei::looks_like_huawei(portal_url, html) {
        "华为 Portal"
    } else if protocols::h3c::looks_like_h3c(portal_url, html) {
        "H3C Portal"
    } else if protocols::ikuai::looks_like_ikuai(portal_url, html) {
        "爱快 iKuai"
    } else if protocols::clickthrough::looks_like_clickthrough(html) {
        "公共 Wi-Fi"
    } else if html.to_lowercase().contains("<form") {
        "通用表单"
    } else {
        "网页认证"
    }
}

fn host_allowed(target: &str, portal_url: &str, trusted_hosts: &[String]) -> bool {
    let target_host = match url::Url::parse(target) {
        Ok(u) if u.scheme() == "http" || u.scheme() == "https" => {
            u.host_str().unwrap_or("").to_lowercase()
        }
        _ => return false,
    };
    if target_host.is_empty() {
        return false;
    }
    if let Ok(pu) = url::Url::parse(portal_url) {
        if pu.host_str().unwrap_or("").to_lowercase() == target_host {
            return true;
        }
    }
    trusted_hosts.iter().any(|h| {
        let cleaned = h.trim().to_lowercase();
        if let Ok(u) = url::Url::parse(&cleaned) {
            u.host_str().unwrap_or("") == target_host
        } else {
            cleaned.split(':').next().unwrap_or("") == target_host
        }
    })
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
    } else if !cfg.portal_url.is_empty() {
        cfg.portal_url.clone()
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

    let client = match build_http_client(cfg, cfg.request_timeout, cfg.tls_insecure_for(&candidate)) {
        Ok(c) => c,
        Err(e) => {
            return ProbeResult {
                ok: false,
                state: "unknown".into(),
                label: "无法探测".into(),
                severity: "warn".into(),
                detail: e,
                advice: String::new(),
                url: String::new(),
                portal_type: String::new(),
                title: String::new(),
            };
        }
    };

    match client.get(&candidate).send().await {
        Ok(resp) => {
            let ct = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let bytes = resp.bytes().await.unwrap_or_default();
            let html = decode_html(&bytes, &ct);
            let title = Regex::new(r"(?is)<title[^>]*>(.*?)</title>")
                .ok()
                .and_then(|re| re.captures(&html))
                .map(|c| c[1].trim().to_string())
                .unwrap_or_default();
            let portal_type = detect_protocol_label(&candidate, &html);
            ProbeResult {
                ok: true,
                state: "portal-suspected".into(),
                label: format!("发现 {portal_type}"),
                severity: "good".into(),
                detail: candidate.clone(),
                advice: String::new(),
                url: candidate,
                portal_type: portal_type.into(),
                title,
            }
        }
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

pub async fn run_login(
    cfg: &Config,
    emit: &(dyn Fn(&str, &str) + Send + Sync),
) -> AuthResult {
    let snap = wifi::snapshot();
    let ssid = if snap.connected && !snap.ssid.is_empty() {
        snap.ssid
    } else {
        cfg.wifi_ssid.clone()
    };
    run_login_for_ssid(cfg, &ssid, emit).await
}

pub async fn run_login_for_ssid(
    cfg: &Config,
    ssid: &str,
    emit: &(dyn Fn(&str, &str) + Send + Sync),
) -> AuthResult {
    let profile = cfg.profile_for(ssid);
    let portal_auth_enabled = profile
        .as_ref()
        .map(|p| p.portal_auth_enabled)
        .unwrap_or(cfg.portal_auth_enabled);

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

    emit("正在并发检测外网连通性与认证门户…", "muted");
    let check = check_online(cfg, Some(4)).await;
    if check.online {
        emit(&format!("网络已经在线（延迟 {} ms）。", check.latency_ms), "good");
        return AuthResult {
            ok: true,
            status: "already-online".into(),
            label: "已在线".into(),
            severity: "good".into(),
            reason: format!("当前已在线（{} ms）", check.latency_ms),
            advice: String::new(),
            strategy: "already-online".into(),
            protocol: String::new(),
            portal_url: String::new(),
            bad_credentials: false,
        };
    }

    let profile_portal = profile
        .as_ref()
        .map(|p| p.portal_url.clone())
        .unwrap_or_default();

    let portal_url = if !check.portal_url.is_empty() {
        check.portal_url.clone()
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

    let client = match build_http_client(cfg, cfg.request_timeout, cfg.tls_insecure_for(&portal_url)) {
        Ok(c) => c,
        Err(e) => {
            return AuthResult {
                ok: false,
                status: "network-error".into(),
                label: "网络层错误".into(),
                severity: "bad".into(),
                reason: e,
                advice: String::new(),
                strategy: String::new(),
                protocol: String::new(),
                portal_url,
                bad_credentials: false,
            };
        }
    };

    // 协议命中缓存快路径：若该 SSID 已保存凭据且上次命中的是直连 API 协议，直接发起认证，省去一次拉页面 RTT
    let cached_proto = cfg.cached_protocol_for(ssid);
    if let Some(ref p) = profile {
        if p.is_configured() && !cached_proto.is_empty() {
            if let Ok(pw) = crypto::unprotect(&p.password_enc) {
                let fast_out = match cached_proto.as_str() {
                    "深澜 Srun" => Some(
                        protocols::srun::authenticate(cfg, &portal_url, "", &p.username, &pw, emit).await,
                    ),
                    "锐捷 ePortal" => Some(
                        protocols::ruijie::authenticate(cfg, &portal_url, &p.username, &pw, &p.service_option, emit).await,
                    ),
                    "华为 Portal" => Some(
                        protocols::huawei::authenticate(cfg, &portal_url, &p.username, &pw, emit).await,
                    ),
                    "H3C Portal" => Some(
                        protocols::h3c::authenticate(cfg, &portal_url, &p.username, &pw, emit).await,
                    ),
                    "爱快 iKuai" => Some(
                        protocols::ikuai::authenticate(cfg, &portal_url, &p.username, &pw, emit).await,
                    ),
                    _ => None,
                };
                if let Some(out) = fast_out {
                    if out.ok {
                        record_result(true, &out.reason, &out.strategy, &out.protocol, ssid);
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
                    if out.bad_credentials {
                        record_result(false, &out.reason, &out.strategy, &out.protocol, ssid);
                        return AuthResult {
                            ok: false,
                            status: "bad-credentials".into(),
                            label: "账号或密码不正确".into(),
                            severity: "bad".into(),
                            reason: out.reason,
                            advice: "请在「设置」中核对账号与密码。".into(),
                            strategy: out.strategy,
                            protocol: out.protocol,
                            portal_url,
                            bad_credentials: true,
                        };
                    }
                }
            }
        }
    }

    let page_html = match client.get(&portal_url).send().await {
        Ok(resp) => {
            let ct = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let bytes = resp.bytes().await.unwrap_or_default();
            decode_html(&bytes, &ct)
        }
        Err(e) => {
            emit(&format!("拉取门户页面失败：{e}"), "warn");
            String::new()
        }
    };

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

    // 1) 自定义接口
    if active_profile.custom.enabled && !active_profile.custom.url.is_empty() {
        if !host_allowed(&active_profile.custom.url, &portal_url, &cfg.trusted_auth_hosts) {
            return AuthResult {
                ok: false,
                status: "refused-target".into(),
                label: "已拒绝提交凭据".into(),
                severity: "bad".into(),
                reason: "自定义认证接口域名不在受信白名单内。".into(),
                advice: String::new(),
                strategy: "custom".into(),
                protocol: "自定义接口".into(),
                portal_url,
                bad_credentials: false,
            };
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
                form.insert(active_profile.custom.password_field.clone(), password.to_string());
            }
            let req = if active_profile.custom.method.eq_ignore_ascii_case("GET") {
                c.get(&active_profile.custom.url).query(&form)
            } else {
                c.post(&active_profile.custom.url).form(&form)
            };
            if req.send().await.is_ok() && check_online(cfg, Some(4)).await.online {
                record_result(true, "自定义接口认证成功", "custom", "自定义接口", ssid);
                return AuthResult {
                    ok: true,
                    status: "success".into(),
                    label: "连接成功".into(),
                    severity: "good".into(),
                    reason: "自定义接口认证成功".into(),
                    advice: String::new(),
                    strategy: "custom".into(),
                    protocol: "自定义接口".into(),
                    portal_url,
                    bad_credentials: false,
                };
            }
        }
    }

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
        record_result(out.ok, &out.reason, &out.strategy, "深澜 Srun", ssid);
        if out.ok {
            return AuthResult {
                ok: true,
                status: "success".into(),
                label: "连接成功".into(),
                severity: "good".into(),
                reason: out.reason,
                advice: String::new(),
                strategy: out.strategy,
                protocol: "深澜 Srun".into(),
                portal_url,
                bad_credentials: false,
            };
        }
        if out.bad_credentials {
            return AuthResult {
                ok: false,
                status: "bad-credentials".into(),
                label: "账号或密码不正确".into(),
                severity: "bad".into(),
                reason: out.reason,
                advice: "请在「设置」中核对账号与密码。".into(),
                strategy: out.strategy,
                protocol: "深澜 Srun".into(),
                portal_url,
                bad_credentials: true,
            };
        }
        emit(&format!("深澜 Srun 未成功（{}），继续尝试其它适配器…", out.reason), "warn");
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
        record_result(out.ok, &out.reason, &out.strategy, "锐捷 ePortal", ssid);
        if out.ok {
            return AuthResult {
                ok: true,
                status: "success".into(),
                label: "连接成功".into(),
                severity: "good".into(),
                reason: out.reason,
                advice: String::new(),
                strategy: out.strategy,
                protocol: "锐捷 ePortal".into(),
                portal_url,
                bad_credentials: false,
            };
        }
        if out.bad_credentials {
            return AuthResult {
                ok: false,
                status: "bad-credentials".into(),
                label: "账号或密码不正确".into(),
                severity: "bad".into(),
                reason: out.reason,
                advice: "请在「设置」中核对账号与密码。".into(),
                strategy: out.strategy,
                protocol: "锐捷 ePortal".into(),
                portal_url,
                bad_credentials: true,
            };
        }
        emit(&format!("锐捷 ePortal 未成功（{}），继续尝试其它适配器…", out.reason), "warn");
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
        record_result(out.ok, &out.reason, &out.strategy, "Dr.COM", ssid);
        if out.ok {
            return AuthResult {
                ok: true,
                status: "success".into(),
                label: "连接成功".into(),
                severity: "good".into(),
                reason: out.reason,
                advice: String::new(),
                strategy: out.strategy,
                protocol: "Dr.COM".into(),
                portal_url,
                bad_credentials: false,
            };
        }
        if out.bad_credentials {
            return AuthResult {
                ok: false,
                status: "bad-credentials".into(),
                label: "账号或密码不正确".into(),
                severity: "bad".into(),
                reason: out.reason,
                advice: "请在「设置」中核对账号与密码。".into(),
                strategy: out.strategy,
                protocol: "Dr.COM".into(),
                portal_url,
                bad_credentials: true,
            };
        }
        emit(&format!("Dr.COM 未成功（{}），尝试其它适配器…", out.reason), "warn");
    }

    // 4.5) 华为 Agile Controller / H3C iNode / 爱快 iKuai
    if protocols::huawei::looks_like_huawei(&portal_url, &page_html) {
        let out = protocols::huawei::authenticate(cfg, &portal_url, &active_profile.username, &password, emit).await;
        record_result(out.ok, &out.reason, &out.strategy, "华为 Portal", ssid);
        if out.ok {
            return AuthResult {
                ok: true,
                status: "success".into(),
                label: "连接成功".into(),
                severity: "good".into(),
                reason: out.reason,
                advice: String::new(),
                strategy: out.strategy,
                protocol: "华为 Portal".into(),
                portal_url,
                bad_credentials: false,
            };
        }
        if out.bad_credentials {
            return AuthResult {
                ok: false,
                status: "bad-credentials".into(),
                label: "账号或密码不正确".into(),
                severity: "bad".into(),
                reason: out.reason,
                advice: "请在「设置」中核对账号与密码。".into(),
                strategy: out.strategy,
                protocol: "华为 Portal".into(),
                portal_url,
                bad_credentials: true,
            };
        }
    }

    if protocols::h3c::looks_like_h3c(&portal_url, &page_html) {
        let out = protocols::h3c::authenticate(cfg, &portal_url, &active_profile.username, &password, emit).await;
        record_result(out.ok, &out.reason, &out.strategy, "H3C Portal", ssid);
        if out.ok {
            return AuthResult {
                ok: true,
                status: "success".into(),
                label: "连接成功".into(),
                severity: "good".into(),
                reason: out.reason,
                advice: String::new(),
                strategy: out.strategy,
                protocol: "H3C Portal".into(),
                portal_url,
                bad_credentials: false,
            };
        }
        if out.bad_credentials {
            return AuthResult {
                ok: false,
                status: "bad-credentials".into(),
                label: "账号或密码不正确".into(),
                severity: "bad".into(),
                reason: out.reason,
                advice: "请在「设置」中核对账号与密码。".into(),
                strategy: out.strategy,
                protocol: "H3C Portal".into(),
                portal_url,
                bad_credentials: true,
            };
        }
    }

    if protocols::ikuai::looks_like_ikuai(&portal_url, &page_html) {
        let out = protocols::ikuai::authenticate(cfg, &portal_url, &active_profile.username, &password, emit).await;
        record_result(out.ok, &out.reason, &out.strategy, "爱快 iKuai", ssid);
        if out.ok {
            return AuthResult {
                ok: true,
                status: "success".into(),
                label: "连接成功".into(),
                severity: "good".into(),
                reason: out.reason,
                advice: String::new(),
                strategy: out.strategy,
                protocol: "爱快 iKuai".into(),
                portal_url,
                bad_credentials: false,
            };
        }
        if out.bad_credentials {
            return AuthResult {
                ok: false,
                status: "bad-credentials".into(),
                label: "账号或密码不正确".into(),
                severity: "bad".into(),
                reason: out.reason,
                advice: "请在「设置」中核对账号与密码。".into(),
                strategy: out.strategy,
                protocol: "爱快 iKuai".into(),
                portal_url,
                bad_credentials: true,
            };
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
        reason: "当前认证页面暂未匹配自动直连策略，可在「设置 → 高级」中打开认证页。".into(),
        advice: String::new(),
        strategy: String::new(),
        protocol: detected.into(),
        portal_url,
        bad_credentials: false,
    }
}

async fn try_generic_form(
    cfg: &Config,
    client: &reqwest::Client,
    portal_url: &str,
    html: &str,
    username: &str,
    password: &str,
    emit: &(dyn Fn(&str, &str) + Send + Sync),
) -> Option<AuthResult> {
    let form_re = Regex::new(r"(?is)<form\b([^>]*)>(.*?)</form>").ok()?;
    let input_re = Regex::new(r"(?is)<input\b([^>]*)>").ok()?;
    let attr_re = Regex::new(r#"(?is)([a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#).ok()?;

    let parse_attrs = |raw: &str| -> HashMap<String, String> {
        let mut map = HashMap::new();
        for cap in attr_re.captures_iter(raw) {
            let k = cap[1].to_lowercase();
            let v = cap
                .get(2)
                .or_else(|| cap.get(3))
                .or_else(|| cap.get(4))
                .map(|m| m.as_str().to_string())
                .unwrap_or_default();
            map.insert(k, v);
        }
        map
    };

    for cap in form_re.captures_iter(html) {
        let f_attrs = parse_attrs(&cap[1]);
        let f_body = &cap[2];
        let mut fields: HashMap<String, String> = HashMap::new();
        let mut user_field = String::new();
        let mut pass_field = String::new();
        let mut has_captcha = false;

        for inp in input_re.captures_iter(f_body) {
            let attrs = parse_attrs(&inp[1]);
            let name = attrs.get("name").cloned().unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            let typ = attrs
                .get("type")
                .map(|s| s.to_lowercase())
                .unwrap_or_else(|| "text".into());
            let lower_name = name.to_lowercase();
            if lower_name.contains("code") || lower_name.contains("captcha") {
                has_captcha = true;
            }
            if typ == "password" && pass_field.is_empty() {
                pass_field = name.clone();
            } else if (typ == "text" || typ == "email" || typ == "tel")
                && user_field.is_empty()
                && !lower_name.contains("code")
            {
                user_field = name.clone();
            } else if typ == "hidden" {
                fields.insert(name, attrs.get("value").cloned().unwrap_or_default());
            }
        }

        if pass_field.is_empty() || user_field.is_empty() {
            continue;
        }
        if has_captcha {
            return Some(AuthResult {
                ok: false,
                status: "captcha-required".into(),
                label: "需要验证码".into(),
                severity: "warn".into(),
                reason: "认证页面要求输入验证码，请在浏览器中完成。".into(),
                advice: String::new(),
                strategy: "form".into(),
                protocol: "通用表单".into(),
                portal_url: portal_url.into(),
                bad_credentials: false,
            });
        }

        let action = f_attrs.get("action").map(|s| s.as_str()).unwrap_or("");
        let target_url = if action.is_empty() {
            portal_url.to_string()
        } else {
            url::Url::parse(portal_url)
                .ok()
                .and_then(|base| base.join(action).ok())
                .map(|u| u.to_string())
                .unwrap_or_default()
        };

        if !host_allowed(&target_url, portal_url, &cfg.trusted_auth_hosts) {
            return Some(AuthResult {
                ok: false,
                status: "refused-target".into(),
                label: "已拒绝提交凭据".into(),
                severity: "bad".into(),
                reason: format!("表单提交目标主机不在受信白名单中：{target_url}"),
                advice: String::new(),
                strategy: "form".into(),
                protocol: "通用表单".into(),
                portal_url: portal_url.into(),
                bad_credentials: false,
            });
        }

        fields.insert(user_field, username.to_string());
        fields.insert(pass_field, password.to_string());
        let method = f_attrs
            .get("method")
            .map(|s| s.to_uppercase())
            .unwrap_or_else(|| "POST".into());

        emit(&format!("正在提交通用 HTML 表单（{method} {target_url}）…"), "muted");
        let req = if method == "GET" {
            client.get(&target_url).query(&fields)
        } else {
            client.post(&target_url).form(&fields)
        };
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                return Some(AuthResult {
                    ok: false,
                    status: "network-error".into(),
                    label: "网络层错误".into(),
                    severity: "warn".into(),
                    reason: format!("表单提交失败：{e}"),
                    advice: String::new(),
                    strategy: "form".into(),
                    protocol: "通用表单".into(),
                    portal_url: portal_url.into(),
                    bad_credentials: false,
                });
            }
        };

        let ct = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let bytes = resp.bytes().await.unwrap_or_default();
        let resp_html = decode_html(&bytes, &ct).to_lowercase();

        let verify = check_online(cfg, Some(4)).await;
        if verify.online {
            return Some(AuthResult {
                ok: true,
                status: "success".into(),
                label: "连接成功".into(),
                severity: "good".into(),
                reason: "表单认证成功".into(),
                advice: String::new(),
                strategy: "form:standard".into(),
                protocol: "通用表单".into(),
                portal_url: portal_url.into(),
                bad_credentials: false,
            });
        }

        if cfg
            .bad_credential_keywords
            .iter()
            .any(|kw| resp_html.contains(&kw.to_lowercase()))
        {
            return Some(AuthResult {
                ok: false,
                status: "bad-credentials".into(),
                label: "账号或密码不正确".into(),
                severity: "bad".into(),
                reason: "认证页面提示账号或密码错误。".into(),
                advice: "请在「设置」中核对账号与密码。".into(),
                strategy: "form:standard".into(),
                protocol: "通用表单".into(),
                portal_url: portal_url.into(),
                bad_credentials: true,
            });
        }

        return Some(AuthResult {
            ok: false,
            status: "verify-failed".into(),
            label: "认证未通过".into(),
            severity: "bad".into(),
            reason: "已提交表单，但外网复核未通过。".into(),
            advice: String::new(),
            strategy: "form:standard".into(),
            protocol: "通用表单".into(),
            portal_url: portal_url.into(),
            bad_credentials: false,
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
        if let Ok(mut cfg) = Config::load() {
            cfg.save_detected_protocol(ssid, protocol);
        }
    }
    config::append_log(
        if ok { "INFO" } else { "WARN" },
        &format!("[{protocol}] {summary}"),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::NetworkProfile;

    #[test]
    fn protocol_fingerprint_disambiguation() {
        assert_eq!(
            detect_protocol_label("http://10.0.0.1/srun_portal_pc?ac_id=1", "<html></html>"),
            "深澜 Srun"
        );
        assert_eq!(
            detect_protocol_label(
                "http://10.0.0.1/eportal/index.jsp?wlanuserip=1.2.3.4",
                "<script>publicKeyModulus</script>"
            ),
            "锐捷 ePortal"
        );
        assert_eq!(
            detect_protocol_label(
                "http://10.0.0.1/eportal/portal/login",
                "<title>Dr.COMWebLoginID_0</title>"
            ),
            "Dr.COM"
        );
        assert_eq!(
            detect_protocol_label(
                "http://wifi.hotel.local/splash",
                "<form action='/agree' method='post'><button>免费上网</button></form>"
            ),
            "公共 Wi-Fi"
        );
        assert_eq!(
            detect_protocol_label(
                "http://10.1.1.1/portal/login.jsp?wlanuserip=10.1.1.9",
                "<html><title>Huawei Agile Controller</title></html>"
            ),
            "华为 Portal"
        );
        assert_eq!(
            detect_protocol_label(
                "http://10.1.1.1/portal/logon.cgi",
                "<html><input name='PtUser'></html>"
            ),
            "H3C Portal"
        );
        assert_eq!(
            detect_protocol_label(
                "http://10.1.1.1/Action/webauth-up",
                "<html><title>爱快认证</title></html>"
            ),
            "爱快 iKuai"
        );
    }

    #[test]
    fn per_ssid_profile_isolation_prevents_credential_leak() {
        let mut cfg = Config::default();
        cfg.wifi_ssid = "Campus-5G".into();
        cfg.username = "20240001".into();
        cfg.password_enc = "dpapi:secret".into();
        cfg.upsert_profile(
            "Office-WiFi",
            NetworkProfile {
                username: "alice".into(),
                password_enc: "dpapi:office".into(),
                ..Default::default()
            },
        );

        // 匹配各自专属档案
        assert_eq!(cfg.profile_for("Campus-5G").unwrap().username, "20240001");
        assert_eq!(cfg.profile_for("Office-WiFi").unwrap().username, "alice");
        // 连接到陌生公共 Wi-Fi 时绝不返回其它网络的凭据！
        assert!(cfg.profile_for("Starbucks Free WiFi").is_none());
    }
}
