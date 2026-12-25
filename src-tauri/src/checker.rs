//! 极速并发联网状态探测与 Captive Portal 识别。
//!
//! 相比旧版 Python 顺序轮询（断网时 3 × 8s = 24s），Rust 版使用 `tokio::task::JoinSet`
//! 并发探测全部目标，首个命中 `online` 立即短路返回（典型耗时 30~120ms），
//! 离线时也在单次超时窗口内给出精确分类（redirect / hijack / dns-error / timeout / refused / tls-error）。

use crate::config::{CheckTarget, Config};
use reqwest::redirect::Policy;
use serde::Serialize;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

#[derive(Debug, Clone, Serialize)]
pub struct CheckResult {
    pub online: bool,
    pub kind: String,
    pub label: String,
    pub severity: String,
    pub detail: String,
    pub advice: String,
    pub portal_url: String,
    pub latency_ms: u64,
    pub http_status: u16,
}

impl CheckResult {
    pub fn online(detail: String, latency_ms: u64, http_status: u16) -> Self {
        Self {
            online: true,
            kind: "online".into(),
            label: "连接成功".into(),
            severity: "good".into(),
            detail,
            advice: String::new(),
            portal_url: String::new(),
            latency_ms,
            http_status,
        }
    }

    pub fn needs_auth(kind: &str, portal_url: String, latency_ms: u64, http_status: u16) -> Self {
        Self {
            online: false,
            kind: kind.into(),
            label: "需要网络认证".into(),
            severity: "warn".into(),
            detail: if portal_url.is_empty() {
                "当前网络需要门户认证。".into()
            } else {
                format!("检测到认证门户：{portal_url}")
            },
            advice: "点击「认证上网」自动完成登录".into(),
            portal_url,
            latency_ms,
            http_status,
        }
    }

    pub fn unavailable(kind: &str, detail: String, latency_ms: u64) -> Self {
        let advice = match kind {
            "dns-error" => "DNS 暂不可达，确认已连接 Wi-Fi 后重试",
            "timeout" => "请求超时，若开启了代理或 VPN 请先检查",
            "refused" => "连接被拒绝，请稍后重试",
            "tls-error" => "TLS 证书校验失败",
            _ => "请检查 Wi-Fi 连接后重试",
        };
        Self {
            online: false,
            kind: kind.into(),
            label: "网络暂时不可用".into(),
            severity: "warn".into(),
            detail,
            advice: advice.into(),
            portal_url: String::new(),
            latency_ms,
            http_status: 0,
        }
    }
}

pub fn build_http_client(cfg: &Config, timeout_secs: u64, insecure: bool) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .redirect(Policy::none())
        .user_agent(&cfg.user_agent)
        .timeout(Duration::from_secs(timeout_secs.clamp(2, 30)))
        .connect_timeout(Duration::from_secs(timeout_secs.clamp(2, 10)))
        .danger_accept_invalid_certs(insecure);
    if !cfg.use_system_proxy {
        builder = builder.no_proxy();
    }
    builder.build().map_err(|e| format!("初始化 HTTP 客户端失败：{e}"))
}

enum ProbeOutcome {
    Online { detail: String, status: u16 },
    Redirect { portal: String, status: u16 },
    Hijack { portal: String, status: u16 },
    Error { kind: &'static str, detail: String },
}

fn classify_reqwest_error(err: &reqwest::Error) -> &'static str {
    let msg = err.to_string().to_lowercase();
    if err.is_timeout() {
        "timeout"
    } else if msg.contains("dns") || msg.contains("failed to lookup") || msg.contains("no such host") {
        "dns-error"
    } else if msg.contains("refused") {
        "refused"
    } else if msg.contains("tls") || msg.contains("certificate") || msg.contains("ssl") {
        "tls-error"
    } else {
        "unreachable"
    }
}

async fn probe_one(client: reqwest::Client, target: CheckTarget) -> ProbeOutcome {
    let resp = match client.get(&target.url).send().await {
        Ok(r) => r,
        Err(e) => {
            return ProbeOutcome::Error {
                kind: classify_reqwest_error(&e),
                detail: format!("{} -> {}", target.url, e),
            };
        }
    };

    let status = resp.status().as_u16();
    let final_url = resp.url().to_string();

    if (300..400).contains(&status) {
        if let Some(loc) = resp.headers().get(reqwest::header::LOCATION) {
            if let Ok(loc_str) = loc.to_str() {
                let resolved = url::Url::parse(&final_url)
                    .ok()
                    .and_then(|base| base.join(loc_str).ok())
                    .map(|u| u.to_string())
                    .unwrap_or_else(|| loc_str.to_string());
                return ProbeOutcome::Redirect {
                    portal: resolved,
                    status,
                };
            }
        }
    }

    let ctype = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();

    let bytes = resp.bytes().await.unwrap_or_default();
    let body = String::from_utf8_lossy(&bytes);

    let matched = if target.expect_status > 0 && status == target.expect_status {
        target.expect_text.is_empty()
            || body.to_lowercase().contains(&target.expect_text.to_lowercase())
    } else if !target.expect_text.is_empty() {
        status == 200 && body.to_lowercase().contains(&target.expect_text.to_lowercase())
    } else {
        status == 200
    };

    if matched {
        return ProbeOutcome::Online {
            detail: format!("{} 返回预期内容", target.url),
            status,
        };
    }

    let looks_html = ctype.contains("text/html")
        || body.to_lowercase().contains("<html")
        || body.to_lowercase().contains("<form")
        || body.to_lowercase().contains("<!doctype");

    if status == 200 && !bytes.is_empty() && looks_html {
        return ProbeOutcome::Hijack {
            portal: final_url,
            status,
        };
    }

    ProbeOutcome::Error {
        kind: "http-error",
        detail: format!("{} -> HTTP {}", target.url, status),
    }
}

/// 并发竞速探测所有目标，首个确认在线立刻短路返回。
pub async fn check_online(cfg: &Config, timeout_override: Option<u64>) -> CheckResult {
    let started = Instant::now();
    let targets = cfg.check_urls.clone();
    if targets.is_empty() {
        return CheckResult::unavailable("no-targets", "未配置联网探测地址".into(), 0);
    }

    let timeout = timeout_override.unwrap_or(cfg.request_timeout.min(5));
    let client = match build_http_client(cfg, timeout, false) {
        Ok(c) => c,
        Err(e) => return CheckResult::unavailable("unreachable", e, 0),
    };

    let mut set = JoinSet::new();
    for t in targets {
        let c = client.clone();
        set.spawn(async move { probe_one(c, t).await });
    }

    let mut redirect_portal: Option<(String, u16)> = None;
    let mut hijack_portal: Option<(String, u16)> = None;
    let mut first_err: Option<(&'static str, String)> = None;

    while let Some(res) = set.join_next().await {
        if let Ok(outcome) = res {
            match outcome {
                ProbeOutcome::Online { detail, status } => {
                    set.abort_all();
                    return CheckResult::online(detail, started.elapsed().as_millis() as u64, status);
                }
                ProbeOutcome::Redirect { portal, status } => {
                    if redirect_portal.is_none() {
                        redirect_portal = Some((portal, status));
                    }
                }
                ProbeOutcome::Hijack { portal, status } => {
                    if hijack_portal.is_none() {
                        hijack_portal = Some((portal, status));
                    }
                }
                ProbeOutcome::Error { kind, detail } => {
                    if first_err.is_none() || first_err.as_ref().is_some_and(|(k, _)| *k == "unreachable") {
                        first_err = Some((kind, detail));
                    }
                }
            }
        }
    }

    let elapsed = started.elapsed().as_millis() as u64;
    if let Some((portal, status)) = redirect_portal {
        return CheckResult::needs_auth("redirect", portal, elapsed, status);
    }
    if let Some((portal, status)) = hijack_portal {
        return CheckResult::needs_auth("hijack", portal, elapsed, status);
    }
    let (kind, detail) = first_err.unwrap_or(("unreachable", "所有探测目标均不可达".into()));
    CheckResult::unavailable(kind, detail, elapsed)
}
