//! 极速并发联网状态探测与 Captive Portal 识别。
//!
//! 相比旧版 Python 顺序轮询（断网时 3 × 8s = 24s），Rust 版使用 `tokio::task::JoinSet`
//! 并发探测全部目标，首个命中 `online` 立即短路返回（典型耗时 30~120ms），
//! 离线时也在单次超时窗口内给出精确分类（redirect / hijack / dns-error / timeout / refused / tls-error）。

use crate::config::{CheckTarget, Config};
use regex::Regex;
use reqwest::redirect::Policy;
use serde::Serialize;
use std::sync::OnceLock;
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

pub fn build_http_client(
    cfg: &Config,
    timeout_secs: u64,
    insecure: bool,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .redirect(Policy::none())
        .user_agent(&cfg.user_agent)
        .timeout(Duration::from_secs(timeout_secs.clamp(2, 30)))
        .connect_timeout(Duration::from_secs(timeout_secs.clamp(2, 10)))
        .danger_accept_invalid_certs(insecure);
    if !cfg.use_system_proxy {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|e| format!("初始化 HTTP 客户端失败：{e}"))
}

fn decode_basic_html_entities(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&#38;", "&")
        .replace("&#x26;", "&")
        .replace("&#X26;", "&")
        .trim()
        .to_string()
}

pub(crate) fn resolve_http_redirect(raw: &str, base_url: &str) -> Option<String> {
    let cleaned = decode_basic_html_entities(raw);
    if cleaned.is_empty()
        || cleaned.starts_with('#')
        || cleaned.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let lower = cleaned.to_ascii_lowercase();
    if lower.starts_with("javascript:")
        || lower.starts_with("about:")
        || lower.starts_with("data:")
        || lower.starts_with("mailto:")
    {
        return None;
    }

    let parsed = url::Url::parse(&cleaned)
        .or_else(|_| url::Url::parse(base_url).and_then(|base| base.join(&cleaned)))
        .ok()?;

    match parsed.scheme() {
        "http" | "https" if parsed.host_str().is_some_and(|h| !h.is_empty()) => {
            Some(parsed.to_string())
        }
        _ => None,
    }
}

fn parse_meta_refresh_delay(content: &str) -> Option<f64> {
    let trimmed = content.trim_start();
    let end = trimmed
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(trimmed.len());
    if end == 0 {
        return None;
    }
    let delay = trimmed[..end].parse::<f64>().ok()?;
    let rest = trimmed[end..].trim_start();
    if rest.is_empty() || rest.starts_with(';') {
        (delay.is_finite() && delay >= 0.0).then_some(delay)
    } else {
        None
    }
}

fn parse_html_attrs(raw: &str) -> std::collections::HashMap<String, String> {
    static ATTR_RE: OnceLock<Regex> = OnceLock::new();
    let attr_re = ATTR_RE.get_or_init(|| {
        Regex::new(r#"(?is)([a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))"#).unwrap()
    });
    let mut map = std::collections::HashMap::new();
    for cap in attr_re.captures_iter(raw) {
        let key = cap[1].to_ascii_lowercase();
        let val = cap
            .get(2)
            .or_else(|| cap.get(3))
            .or_else(|| cap.get(4))
            .map(|m| m.as_str().to_string())
            .unwrap_or_default();
        map.insert(key, val);
    }
    map
}

/// 判断 HTML 中是否已经包含可识别的登录表单（`<form>` 内含密码输入框）。
pub(crate) fn has_login_form(html: &str) -> bool {
    static FORM_RE: OnceLock<Regex> = OnceLock::new();
    static INPUT_RE: OnceLock<Regex> = OnceLock::new();

    let form_re = FORM_RE.get_or_init(|| Regex::new(r"(?is)<form\b[^>]*>(.*?)</form>").unwrap());
    let input_re = INPUT_RE.get_or_init(|| Regex::new(r"(?is)<input\b([^>]*)>").unwrap());

    for form in form_re.captures_iter(html) {
        for inp in input_re.captures_iter(&form[1]) {
            let attrs = parse_html_attrs(&inp[1]);
            if attrs
                .get("type")
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("password"))
            {
                return true;
            }
        }
    }
    false
}

/// 提取 `<script>` 中顶层语句代码，移除注释、模板字面量内容与 `{ ... }` 代码块体（避免匹配回调函数与事件处理器）。
fn strip_js_comments_and_blocks(script: &str) -> String {
    let mut out = String::with_capacity(script.len());
    let mut chars = script.chars().peekable();
    let mut brace_depth: usize = 0;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut in_string: Option<char> = None;

    while let Some(ch) = chars.next() {
        if in_line_comment {
            if ch == '\n' {
                in_line_comment = false;
                if brace_depth == 0 {
                    out.push('\n');
                }
            }
            continue;
        }
        if in_block_comment {
            if ch == '*' && chars.peek() == Some(&'/') {
                chars.next();
                in_block_comment = false;
                if brace_depth == 0 {
                    out.push(' ');
                }
            }
            continue;
        }
        if let Some(quote) = in_string {
            if ch == '\\' {
                if let Some(escaped) = chars.next() {
                    if brace_depth == 0 && quote != '`' {
                        out.push(ch);
                        out.push(escaped);
                    }
                }
                continue;
            }
            if ch == quote {
                in_string = None;
            }
            if brace_depth == 0 && (quote != '`' || ch == quote) {
                out.push(ch);
            } else if brace_depth == 0 && ch == '\n' {
                out.push(' ');
            }
            continue;
        }
        match ch {
            '/' if chars.peek() == Some(&'/') => {
                chars.next();
                in_line_comment = true;
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                in_block_comment = true;
            }
            '\'' | '"' | '`' => {
                in_string = Some(ch);
                if brace_depth == 0 {
                    out.push(ch);
                }
            }
            '{' => {
                brace_depth += 1;
                if brace_depth == 1 {
                    out.push(';');
                }
            }
            '}' => {
                if brace_depth > 0 {
                    brace_depth -= 1;
                    if brace_depth == 0 {
                        out.push(';');
                    }
                }
            }
            _ if brace_depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}

/// 从 HTTP 200 HTML 响应体中提取 `<meta http-equiv="refresh">`（仅限 5 秒内立即跳转）
/// 或 `<script>` 顶层立即执行的 JS 跳转目标，返回 `("meta-refresh" | "js-redirect", resolved_url)`。
pub fn extract_html_redirect(html: &str, base_url: &str) -> Option<(&'static str, String)> {
    const MAX_META_REFRESH_SECS: f64 = 5.0;
    static META_TAG_RE: OnceLock<Regex> = OnceLock::new();
    static META_URL_RE: OnceLock<Regex> = OnceLock::new();
    static SCRIPT_RE: OnceLock<Regex> = OnceLock::new();
    static JS_ASSIGN_RE: OnceLock<Regex> = OnceLock::new();
    static JS_CALL_RE: OnceLock<Regex> = OnceLock::new();

    let meta_tag_re = META_TAG_RE.get_or_init(|| Regex::new(r"(?is)<meta\b([^>]+)>").unwrap());
    let meta_url_re = META_URL_RE.get_or_init(|| {
        Regex::new(r#"(?i)\burl\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"']+))"#).unwrap()
    });

    for cap in meta_tag_re.captures_iter(html) {
        let attrs = parse_html_attrs(&cap[1]);
        let is_refresh = attrs
            .get("http-equiv")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("refresh"));
        let Some(content) = attrs.get("content") else {
            continue;
        };
        if !is_refresh || content.is_empty() {
            continue;
        }
        let Some(delay) = parse_meta_refresh_delay(content) else {
            continue;
        };
        if delay > MAX_META_REFRESH_SECS {
            continue;
        }
        if let Some((_, tail)) = content.split_once(';') {
            if let Some(ucap) = meta_url_re.captures(tail) {
                let raw = ucap
                    .get(1)
                    .or_else(|| ucap.get(2))
                    .or_else(|| ucap.get(3))
                    .map(|m| m.as_str())
                    .unwrap_or("");
                if let Some(resolved) = resolve_http_redirect(raw, base_url) {
                    return Some(("meta-refresh", resolved));
                }
            }
        }
    }

    let script_re =
        SCRIPT_RE.get_or_init(|| Regex::new(r"(?is)<script\b([^>]*)>(.*?)</script>").unwrap());
    let js_assign_re = JS_ASSIGN_RE.get_or_init(|| {
        Regex::new(
            r#"(?im)(?:^|[;\n])[ \t]*(?:(?:window|top|self|parent|document)\s*\.\s*)?location(?:\s*\.\s*href)?\s*=\s*(?:"([^"<>]+)"|'([^'<>]+)')"#,
        )
        .unwrap()
    });
    let js_call_re = JS_CALL_RE.get_or_init(|| {
        Regex::new(
            r#"(?im)(?:^|[;\n])[ \t]*(?:(?:window|top|self|parent|document)\s*\.\s*)?location\s*\.\s*(?:replace|assign)\s*\(\s*(?:"([^"<>]+)"|'([^'<>]+)')\s*\)"#,
        )
        .unwrap()
    });

    for cap in script_re.captures_iter(html) {
        let attrs = parse_html_attrs(&cap[1]);
        if attrs.contains_key("src") {
            continue;
        }
        if let Some(typ) = attrs.get("type") {
            let t = typ.trim().to_ascii_lowercase();
            if !t.is_empty() && !t.contains("javascript") && !t.contains("ecmascript") {
                continue;
            }
        }
        let top_level = strip_js_comments_and_blocks(&cap[2]);
        for cap in js_assign_re.captures_iter(&top_level) {
            let raw = cap
                .get(1)
                .or_else(|| cap.get(2))
                .map(|m| m.as_str())
                .unwrap_or("");
            if let Some(resolved) = resolve_http_redirect(raw, base_url) {
                return Some(("js-redirect", resolved));
            }
        }
        for cap in js_call_re.captures_iter(&top_level) {
            let raw = cap
                .get(1)
                .or_else(|| cap.get(2))
                .map(|m| m.as_str())
                .unwrap_or("");
            if let Some(resolved) = resolve_http_redirect(raw, base_url) {
                return Some(("js-redirect", resolved));
            }
        }
    }

    None
}

/// 从 HTTP 200 HTML 响应体中提取门户跳转链接（若未匹配则返回 `None`）。
pub fn extract_html_redirect_url(html: &str, base_url: &str) -> Option<String> {
    extract_html_redirect(html, base_url).map(|(_, url)| url)
}

pub(crate) enum ProbeOutcome {
    Online,
    Redirect(String),
    Hijack(&'static str, String),
    HttpError,
}

pub(crate) struct ProbeResponse {
    pub status: u16,
    pub location: String,
    pub outcome: ProbeOutcome,
}

pub(crate) fn classify_reqwest_error(err: &reqwest::Error) -> &'static str {
    let msg = err.to_string().to_lowercase();
    if err.is_timeout() {
        "timeout"
    } else if msg.contains("dns")
        || msg.contains("failed to lookup")
        || msg.contains("no such host")
    {
        "dns-error"
    } else if msg.contains("refused") {
        "refused"
    } else if msg.contains("tls") || msg.contains("certificate") || msg.contains("ssl") {
        "tls-error"
    } else {
        "unreachable"
    }
}

fn matches_target(target: &CheckTarget, status: u16, body: &str) -> bool {
    let expected = if target.expect_status == 0 {
        200
    } else {
        target.expect_status
    };
    status == expected
        && (target.expect_text.is_empty()
            || body
                .to_lowercase()
                .contains(&target.expect_text.to_lowercase()))
}

pub(crate) async fn probe_one(
    client: &reqwest::Client,
    target: &CheckTarget,
) -> Result<ProbeResponse, reqwest::Error> {
    let resp = client.get(&target.url).send().await?;
    let status = resp.status().as_u16();
    let final_url = resp.url().to_string();
    let location = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();

    let outcome = if resp.status().is_redirection() {
        resolve_http_redirect(&location, &final_url)
            .map(ProbeOutcome::Redirect)
            .unwrap_or(ProbeOutcome::HttpError)
    } else {
        let ctype = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_lowercase();
        let body = crate::auth::decode_html(&resp.bytes().await?, &ctype);
        if matches_target(target, status, &body) {
            ProbeOutcome::Online
        } else if status == 200 && !body.is_empty() {
            let lower = body.to_lowercase();
            if !has_login_form(&body) {
                if let Some((source, url)) = extract_html_redirect(&body, &final_url) {
                    return Ok(ProbeResponse {
                        status,
                        location,
                        outcome: ProbeOutcome::Hijack(source, url),
                    });
                }
            }
            if ctype.contains("text/html")
                || ["<html", "<form", "<!doctype", "<script", "<meta"]
                    .iter()
                    .any(|tag| lower.contains(tag))
            {
                ProbeOutcome::Hijack("html-body", final_url)
            } else {
                ProbeOutcome::HttpError
            }
        } else {
            ProbeOutcome::HttpError
        }
    };
    Ok(ProbeResponse {
        status,
        location,
        outcome,
    })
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
        set.spawn(async move { (probe_one(&c, &t).await, t.url) });
    }

    let mut redirect_portal: Option<(String, u16)> = None;
    let mut hijack_portal: Option<(String, u16)> = None;
    let mut first_err: Option<(&'static str, String)> = None;

    while let Some(res) = set.join_next().await {
        let Ok((probe, url)) = res else { continue };
        let error = match probe {
            Ok(probe) => match probe.outcome {
                ProbeOutcome::Online => {
                    set.abort_all();
                    return CheckResult::online(
                        format!("{url} 返回预期内容"),
                        started.elapsed().as_millis() as u64,
                        probe.status,
                    );
                }
                ProbeOutcome::Redirect(portal) => {
                    redirect_portal.get_or_insert((portal, probe.status));
                    continue;
                }
                ProbeOutcome::Hijack(_, portal) => {
                    hijack_portal.get_or_insert((portal, probe.status));
                    continue;
                }
                ProbeOutcome::HttpError => {
                    ("http-error", format!("{url} -> HTTP {}", probe.status))
                }
            },
            Err(err) => (classify_reqwest_error(&err), format!("{url} -> {err}")),
        };
        if first_err.is_none() || first_err.as_ref().is_some_and(|(k, _)| *k == "unreachable") {
            first_err = Some(error);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_requires_both_the_configured_status_and_text() {
        let mut target = CheckTarget {
            url: "http://localhost/generate_204".into(),
            expect_status: 204,
            expect_text: String::new(),
        };
        assert!(matches_target(&target, 204, ""));
        assert!(!matches_target(&target, 200, "<form>Login</form>"));
        target.expect_text = "OK".into();
        target.expect_status = 201;
        assert!(!matches_target(&target, 200, "OK"));
        assert!(!matches_target(&target, 201, "Login"));
        assert!(matches_target(&target, 201, "ok"));
        target.expect_status = 0;
        assert!(matches_target(&target, 200, "OK"));
    }

    #[test]
    fn extracts_meta_refresh_redirect_and_decodes_entities() {
        let html = r#"<html><head><meta http-equiv="refresh" content="0; url=http://10.0.0.1/eportal/index.jsp?wlanuserip=10.1.2.3&amp;wlanacname=AC1"></head></html>"#;
        let (kind, url) =
            extract_html_redirect(html, "http://www.msftconnecttest.com/connecttest.txt").unwrap();
        assert_eq!(kind, "meta-refresh");
        assert_eq!(
            url,
            "http://10.0.0.1/eportal/index.jsp?wlanuserip=10.1.2.3&wlanacname=AC1"
        );
    }

    #[test]
    fn extracts_meta_refresh_with_reversed_attributes_and_relative_url() {
        let html = r#"<META CONTENT="1;URL='/portal/login.html?ac_id=2'" HTTP-EQUIV="Refresh">"#;
        let url = extract_html_redirect_url(html, "http://172.16.0.1/check").unwrap();
        assert_eq!(url, "http://172.16.0.1/portal/login.html?ac_id=2");
    }

    #[test]
    fn extracts_js_location_redirects() {
        let cases = [
            (
                r#"<script>top.location.href='http://10.2.3.4/eportal/index.jsp?a=1&b=2';</script>"#,
                "http://10.2.3.4/eportal/index.jsp?a=1&b=2",
            ),
            (
                r#"<script>window.location = "http://portal.school.edu/srun_portal_pc?ac_id=1";</script>"#,
                "http://portal.school.edu/srun_portal_pc?ac_id=1",
            ),
            (
                r#"<script>location.replace('https://auth.campus.edu:8443/login');</script>"#,
                "https://auth.campus.edu:8443/login",
            ),
            (
                r#"<script>self.location.assign("/drcom/login");</script>"#,
                "http://10.0.0.1/drcom/login",
            ),
        ];

        for (html, expected) in cases {
            let (kind, url) = extract_html_redirect(html, "http://10.0.0.1/probe").unwrap();
            assert_eq!(kind, "js-redirect");
            assert_eq!(url, expected);
        }
    }

    #[test]
    fn rejects_non_http_and_invalid_redirects() {
        let html = r#"<script>window.location.href = "javascript:void(0)";</script>"#;
        assert!(extract_html_redirect_url(html, "http://10.0.0.1/probe").is_none());

        let html2 = r#"<script>if (location.href == "http://10.0.0.1/a") {}</script>"#;
        assert!(extract_html_redirect_url(html2, "http://10.0.0.1/probe").is_none());
    }

    #[test]
    fn ignores_delayed_meta_refresh_and_keeps_immediate_refresh() {
        let delayed =
            r#"<html><head><meta http-equiv="refresh" content="900; url=/portal"></head></html>"#;
        assert!(extract_html_redirect(delayed, "http://127.0.0.1/portal").is_none());

        let six_secs = r#"<meta http-equiv="refresh" content="6; url=/next">"#;
        assert!(extract_html_redirect(six_secs, "http://127.0.0.1/portal").is_none());

        let invalid = r#"<meta http-equiv="refresh" content="soon; url=/next">"#;
        assert!(extract_html_redirect(invalid, "http://127.0.0.1/portal").is_none());

        let five_secs = r#"<meta http-equiv="refresh" content="5; url=/next">"#;
        assert_eq!(
            extract_html_redirect(five_secs, "http://127.0.0.1/portal"),
            Some(("meta-refresh", "http://127.0.0.1/next".into()))
        );
    }

    #[test]
    fn ignores_js_redirects_in_callbacks_handlers_comments_and_strings() {
        let cases = [
            r#"<script>function onSuccess() { window.location.href = "/welcome"; }</script>"#,
            r#"<script>const onSuccess = () => location.href = "/welcome";</script>"#,
            r#"<script>setTimeout(function() { location.replace("/welcome"); }, 1000);</script>"#,
            r#"<script>window.onload = function() { location.assign("/welcome"); };</script>"#,
            r#"<button onclick="location.href='/help'">Help</button>"#,
            r#"<script>// location.href = "/welcome";</script>"#,
            r#"<script>/* location.href = "/welcome"; */</script>"#,
            r#"<script>var tip = "location.href='/welcome'";</script>"#,
            r#"<script type="application/json">location.href = "/welcome";</script>"#,
            r#"<script src="/app.js">location.href = "/welcome";</script>"#,
        ];
        for html in cases {
            assert!(
                extract_html_redirect(html, "http://127.0.0.1/portal").is_none(),
                "should ignore non-immediate redirect: {html}"
            );
        }

        let mixed = r#"<script>function onSuccess(){location.href='/welcome';}
// location.href='/fake';
location.href='/real';</script>"#;
        assert_eq!(
            extract_html_redirect(mixed, "http://127.0.0.1/portal"),
            Some(("js-redirect", "http://127.0.0.1/real".into()))
        );
    }

    #[test]
    fn detects_login_form_with_password_input() {
        assert!(has_login_form(
            r#"<form action="/login" method="post"><input name="user" type="text"><input name="pass" type="password"></form>"#
        ));
        assert!(has_login_form(
            r#"<form><input type=PASSWORD name="p"></form>"#
        ));
        assert!(!has_login_form(
            r#"<script>location.href='/real';</script>"#
        ));
        assert!(!has_login_form(
            r#"<form><input type="text" name="q"></form>"#
        ));
    }
}
