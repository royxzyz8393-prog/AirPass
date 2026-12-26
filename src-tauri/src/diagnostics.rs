//! 脱敏诊断信息采集与导出（自动抹除账号、密码、Cookie、Token 等敏感信息）。
//!
//! 仅保留协议探测流程、HTTP 状态码、重定向链、表单结构元数据与脱敏 HTML 片段，
//! 方便用户在遇到验证码、滑块或未适配校园网协议时安全地反馈与排查。

use crate::auth;
use crate::checker::{self, build_http_client, extract_html_redirect};
use crate::config::{self, Config};
use crate::crypto;
use crate::wifi;
use regex::{Captures, Regex};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;
use zeroize::Zeroizing;

const REDACTED: &str = "[REDACTED]";
const MAX_REDIRECT_HOPS: usize = 6;
const MAX_HTML_SNIPPET_CHARS: usize = 4000;

const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "user",
    "username",
    "user_name",
    "user_account",
    "userid",
    "user_id",
    "uid",
    "account",
    "login",
    "uname",
    "ddddd",
    "ptuser",
    "pass",
    "password",
    "passwd",
    "pwd",
    "upass",
    "user_password",
    "ptpwd",
    "token",
    "access_token",
    "auth_token",
    "id_token",
    "refresh_token",
    "csrf",
    "xsrf",
    "session",
    "sessionid",
    "jsessionid",
    "phpsessid",
    "sid",
    "cookie",
    "secret",
    "apikey",
    "api_key",
    "key",
    "sign",
    "signature",
    "chksum",
    "checksum",
    "ticket",
    "code",
    "captcha",
    "verifycode",
    "phone",
    "mobile",
    "tel",
    "email",
    "mac",
    "wlanusermac",
    "usermac",
];

const SAFE_RESPONSE_HEADERS: &[&str] = &[
    "server",
    "content-type",
    "location",
    "x-powered-by",
    "cache-control",
    "pragma",
];

#[derive(Debug, Clone, Serialize)]
pub struct RedactedWifiInfo {
    pub available: bool,
    pub connected: bool,
    pub signal: u32,
    pub has_ip: bool,
    pub has_gateway: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeTraceEntry {
    pub probe_url: String,
    pub http_status: u16,
    pub outcome: String,
    pub latency_ms: u64,
    pub location_header: String,
    pub extracted_portal_url: String,
    pub redirect_source: String,
    pub error: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedirectHop {
    pub step: usize,
    pub url: String,
    pub http_status: u16,
    pub content_type: String,
    pub redirect_kind: String,
    pub next_url: String,
    pub headers: BTreeMap<String, String>,
    pub error: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FormFieldMeta {
    pub name: String,
    pub input_type: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FormMeta {
    pub method: String,
    pub action: String,
    pub fields: Vec<FormFieldMeta>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PortalAnalysis {
    pub final_url: String,
    pub detected_protocol: String,
    pub title: String,
    pub forms: Vec<FormMeta>,
    pub redacted_html_snippet: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthTraceSnapshot {
    pub recorded_at: String,
    pub ok: bool,
    pub status: String,
    pub protocol: String,
    pub strategy: String,
    pub portal_url: String,
    pub reason: String,
    pub steps: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticReport {
    pub app_version: String,
    pub generated_at: String,
    pub os: String,
    pub wifi: RedactedWifiInfo,
    pub probes: Vec<ProbeTraceEntry>,
    pub redirect_chain: Vec<RedirectHop>,
    pub portal_analysis: Option<PortalAnalysis>,
    pub last_auth_trace: Option<AuthTraceSnapshot>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticExportResult {
    pub path: String,
    pub filename: String,
    pub content: String,
    pub summary: String,
}

static LAST_AUTH_TRACE: OnceLock<Mutex<Option<AuthTraceSnapshot>>> = OnceLock::new();

fn auth_trace_slot() -> &'static Mutex<Option<AuthTraceSnapshot>> {
    LAST_AUTH_TRACE.get_or_init(|| Mutex::new(None))
}

/// 记录最近一次静默认证的脱敏流程，便于失败后导出排障信息。
pub fn record_auth_trace(
    cfg: &Config,
    ok: bool,
    status: &str,
    protocol: &str,
    strategy: &str,
    portal_url: &str,
    reason: &str,
    steps: &[String],
) {
    let redactor = Redactor::from_config(cfg);
    let snapshot = AuthTraceSnapshot {
        recorded_at: config::local_datetime_string(),
        ok,
        status: status.to_string(),
        protocol: protocol.to_string(),
        strategy: strategy.to_string(),
        portal_url: redactor.redact_url(portal_url),
        reason: redactor.redact_text(reason),
        steps: steps.iter().map(|s| redactor.redact_text(s)).collect(),
    };
    if let Ok(mut guard) = auth_trace_slot().lock() {
        *guard = Some(snapshot);
    }
}

pub fn latest_auth_trace() -> Option<AuthTraceSnapshot> {
    auth_trace_slot().lock().ok().and_then(|g| g.clone())
}

/// 敏感信息脱敏器（持有的解密密码使用 `Zeroizing<String>`，离开作用域自动清零）。
pub struct Redactor {
    secrets: Vec<Zeroizing<String>>,
}

impl Redactor {
    pub fn from_config(cfg: &Config) -> Self {
        let mut raw_secrets: Vec<Zeroizing<String>> = Vec::new();
        let mut push_secret = |val: &str, min_len: usize| {
            let trimmed = val.trim();
            if trimmed.len() >= min_len {
                raw_secrets.push(Zeroizing::new(trimmed.to_string()));
                let encoded = percent_encode_simple(trimmed);
                if encoded != trimmed && encoded.len() >= min_len {
                    raw_secrets.push(Zeroizing::new(encoded));
                }
            }
        };

        push_secret(&cfg.username, 3);
        if !cfg.password_enc.is_empty() {
            if let Ok(pw) = crypto::unprotect(&cfg.password_enc) {
                push_secret(&pw, 2);
            }
        }
        for profile in cfg.profiles.values() {
            push_secret(&profile.username, 3);
            if !profile.password_enc.is_empty() {
                if let Ok(pw) = crypto::unprotect(&profile.password_enc) {
                    push_secret(&pw, 2);
                }
            }
        }

        // 按长度倒序替换，避免短子串抢先部分替换导致长凭据残留
        raw_secrets.sort_by(|a, b| b.len().cmp(&a.len()));
        Self {
            secrets: raw_secrets,
        }
    }

    #[cfg(test)]
    pub fn with_extra_secrets(extra: &[&str]) -> Self {
        let mut secrets: Vec<Zeroizing<String>> = extra
            .iter()
            .filter(|s| s.len() >= 2)
            .map(|s| Zeroizing::new((*s).to_string()))
            .collect();
        secrets.sort_by(|a, b| b.len().cmp(&a.len()));
        Self { secrets }
    }

    fn replace_known_secrets(&self, input: &str) -> String {
        let mut out = input.to_string();
        for s in &self.secrets {
            if !s.is_empty() && out.contains(s.as_str()) {
                out = out.replace(s.as_str(), REDACTED);
            }
        }
        out
    }

    pub fn redact_url(&self, raw_url: &str) -> String {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        let Ok(mut parsed) = url::Url::parse(trimmed) else {
            return self.redact_text(trimmed);
        };

        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);

        if parsed.query().is_some() {
            let pairs: Vec<(String, String)> = parsed
                .query_pairs()
                .map(|(k, v)| {
                    let k_str = k.into_owned();
                    let v_str = v.into_owned();
                    if is_sensitive_key(&k_str) || looks_like_token_value(&v_str) {
                        (k_str, REDACTED.to_string())
                    } else {
                        (k_str, self.replace_known_secrets(&v_str))
                    }
                })
                .collect();

            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            for (k, v) in pairs {
                ser.append_pair(&k, &v);
            }
            let encoded_query = ser.finish();
            parsed.set_query(if encoded_query.is_empty() {
                None
            } else {
                Some(&encoded_query)
            });
        }

        if let Some(frag) = parsed.fragment().map(str::to_string) {
            let clean_frag = self.redact_text(&frag);
            parsed.set_fragment(Some(&clean_frag));
        }

        self.replace_known_secrets(parsed.as_str())
    }

    pub fn redact_header(&self, name: &str, value: &str) -> String {
        if is_sensitive_header(name) {
            return REDACTED.to_string();
        }
        if name.eq_ignore_ascii_case("location") {
            return self.redact_url(value);
        }
        self.redact_text(value)
    }

    pub fn redact_text(&self, text: &str) -> String {
        static BEARER_RE: OnceLock<Regex> = OnceLock::new();
        static HEADER_LINE_RE: OnceLock<Regex> = OnceLock::new();
        static KV_RE: OnceLock<Regex> = OnceLock::new();
        static JSON_KV_RE: OnceLock<Regex> = OnceLock::new();

        let bearer_re = BEARER_RE
            .get_or_init(|| Regex::new(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{4,}").unwrap());
        let header_line_re = HEADER_LINE_RE.get_or_init(|| {
            Regex::new(r"(?im)^((?:set-)?cookie|authorization|proxy-authorization|x-[a-z0-9-]*token[a-z0-9-]*)\s*:\s*.*$")
                .unwrap()
        });
        let kv_re = KV_RE.get_or_init(|| {
            Regex::new(
                r#"(?i)\b(password|passwd|pwd|upass|user_password|ptpwd|username|user_account|ddddd|ptuser|access_token|auth_token|id_token|refresh_token|csrf_?token|xsrf_?token|token|cookie|sessionid|jsessionid|phpsessid|secret|api_?key|chksum|signature)\s*([=:])\s*(?:"([^"]*)"|'([^']*)'|([^\s&;,)"'<>]+))"#,
            )
            .unwrap()
        });
        let json_kv_re = JSON_KV_RE.get_or_init(|| {
            Regex::new(
                r#"(?i)(["'](?:password|passwd|pwd|upass|user_password|ptpwd|username|user_account|ddddd|ptuser|access_token|auth_token|id_token|refresh_token|csrf_?token|xsrf_?token|token|cookie|sessionid|jsessionid|secret|api_?key|authorization)["']\s*:\s*)(?:"([^"]*)"|'([^']*)')"#,
            )
            .unwrap()
        });

        let step1 = self.replace_known_secrets(text);
        let step2 = bearer_re.replace_all(&step1, |caps: &Captures| {
            format!("{} {}", &caps[1], REDACTED)
        });
        let step3 = header_line_re.replace_all(&step2, |caps: &Captures| {
            format!("{}: {}", &caps[1], REDACTED)
        });
        let step4 = json_kv_re.replace_all(&step3, |caps: &Captures| {
            format!("{}\"{}\"", &caps[1], REDACTED)
        });
        let step5 = kv_re.replace_all(&step4, |caps: &Captures| {
            let key = &caps[1];
            let sep = &caps[2];
            if caps.get(3).is_some() {
                format!("{key}{sep}\"{REDACTED}\"")
            } else if caps.get(4).is_some() {
                format!("{key}{sep}'{REDACTED}'")
            } else {
                format!("{key}{sep}{REDACTED}")
            }
        });
        step5.into_owned()
    }

    pub fn redact_html(&self, html: &str, max_chars: usize) -> String {
        static DATA_URI_RE: OnceLock<Regex> = OnceLock::new();
        static INPUT_TAG_RE: OnceLock<Regex> = OnceLock::new();
        static VALUE_ATTR_RE: OnceLock<Regex> = OnceLock::new();
        static URL_IN_HTML_RE: OnceLock<Regex> = OnceLock::new();

        let data_uri_re = DATA_URI_RE.get_or_init(|| {
            Regex::new(r"(?i)(data:[a-z0-9.+-]+/[a-z0-9.+-]+;base64,)[A-Za-z0-9+/=\s]{32,}")
                .unwrap()
        });
        let input_tag_re = INPUT_TAG_RE.get_or_init(|| Regex::new(r"(?is)<input\b[^>]*>").unwrap());
        let value_attr_re = VALUE_ATTR_RE.get_or_init(|| {
            Regex::new(r#"(?is)(\bvalue\s*=\s*)(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))"#).unwrap()
        });
        let url_in_html_re =
            URL_IN_HTML_RE.get_or_init(|| Regex::new(r#"https?://[^\s"'<>]+"#).unwrap());

        let no_b64 = data_uri_re.replace_all(html, "${1}[OMITTED]");

        // 对所有 <input> 标签内的非按钮 value 进行脱敏，防止泄露预填账号/隐藏 Token/CSRF
        let inputs_clean = input_tag_re.replace_all(&no_b64, |caps: &Captures| {
            let tag = &caps[0];
            let low = tag.to_ascii_lowercase();
            let is_button_like = low.contains("type=\"submit\"")
                || low.contains("type='submit'")
                || low.contains("type=\"button\"")
                || low.contains("type='button'")
                || low.contains("type=\"reset\"")
                || low.contains("type='reset'");
            if is_button_like {
                tag.to_string()
            } else {
                value_attr_re
                    .replace_all(tag, |vc: &Captures| format!("{}\"{}\"", &vc[1], REDACTED))
                    .into_owned()
            }
        });

        // 脱敏 HTML 中内嵌的 http(s) URL 查询参数
        let urls_clean =
            url_in_html_re.replace_all(&inputs_clean, |caps: &Captures| self.redact_url(&caps[0]));

        let fully_redacted = self.redact_text(&urls_clean);
        truncate_utf8(&fully_redacted, max_chars)
    }
}

fn percent_encode_simple(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn is_sensitive_key(key: &str) -> bool {
    let k = key.trim().to_ascii_lowercase();
    SENSITIVE_QUERY_KEYS.iter().any(|&s| {
        k == s
            || k.contains("pass")
            || k.contains("pwd")
            || k.contains("token")
            || k.contains("cookie")
            || k.contains("secret")
            || k.contains("session")
            || k.contains("csrf")
            || k.contains("xsrf")
            || k.contains("auth")
    })
}

fn is_sensitive_header(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    n == "cookie"
        || n == "set-cookie"
        || n == "authorization"
        || n == "proxy-authorization"
        || n.contains("token")
        || n.contains("secret")
        || n.contains("session")
        || n.contains("cookie")
        || n.contains("api-key")
        || n.contains("apikey")
}

fn looks_like_token_value(val: &str) -> bool {
    let v = val.trim();
    // JWT (header.payload.sig)
    let dot_parts: Vec<&str> = v.split('.').collect();
    if dot_parts.len() == 3
        && dot_parts.iter().all(|p| {
            p.len() >= 8
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
    {
        return true;
    }
    // 较长纯十六进制/Base64 令牌（>= 32 字符）
    v.len() >= 32
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+' | '/' | '='))
}

fn truncate_utf8(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut end = 0usize;
    for (idx, (byte_idx, _)) in s.char_indices().enumerate() {
        if idx == max_chars {
            end = byte_idx;
            break;
        }
    }
    format!("{}\n<!-- [TRUNCATED] -->", &s[..end])
}

fn extract_forms_meta(html: &str, base_url: &str, redactor: &Redactor) -> Vec<FormMeta> {
    static FORM_RE: OnceLock<Regex> = OnceLock::new();
    static INPUT_RE: OnceLock<Regex> = OnceLock::new();
    static ATTR_RE: OnceLock<Regex> = OnceLock::new();

    let form_re = FORM_RE.get_or_init(|| Regex::new(r"(?is)<form\b([^>]*)>(.*?)</form>").unwrap());
    let input_re = INPUT_RE.get_or_init(|| Regex::new(r"(?is)<input\b([^>]*)>").unwrap());
    let attr_re = ATTR_RE.get_or_init(|| {
        Regex::new(r#"(?is)([a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#).unwrap()
    });

    let parse_attrs = |raw: &str| -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        for cap in attr_re.captures_iter(raw) {
            let k = cap[1].to_ascii_lowercase();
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

    let mut out = Vec::new();
    for cap in form_re.captures_iter(html).take(8) {
        let f_attrs = parse_attrs(&cap[1]);
        let method = f_attrs
            .get("method")
            .map(|m| m.to_ascii_uppercase())
            .unwrap_or_else(|| "GET".into());
        let raw_action = f_attrs.get("action").map(String::as_str).unwrap_or("");
        let resolved_action = if raw_action.is_empty() {
            base_url.to_string()
        } else {
            url::Url::parse(base_url)
                .ok()
                .and_then(|b| b.join(raw_action).ok())
                .map(|u| u.to_string())
                .unwrap_or_else(|| raw_action.to_string())
        };

        let mut fields = Vec::new();
        for inp in input_re.captures_iter(&cap[2]).take(40) {
            let attrs = parse_attrs(&inp[1]);
            let name = attrs
                .get("name")
                .or_else(|| attrs.get("id"))
                .cloned()
                .unwrap_or_default();
            let input_type = attrs
                .get("type")
                .map(|t| t.to_ascii_lowercase())
                .unwrap_or_else(|| "text".into());
            if !name.is_empty() || input_type == "password" {
                fields.push(FormFieldMeta {
                    name: redactor.redact_text(&name),
                    input_type,
                });
            }
        }

        out.push(FormMeta {
            method,
            action: redactor.redact_url(&resolved_action),
            fields,
        });
    }
    out
}

fn extract_title(html: &str) -> String {
    static TITLE_RE: OnceLock<Regex> = OnceLock::new();
    let re = TITLE_RE.get_or_init(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());
    re.captures(html)
        .map(|c| c[1].trim().to_string())
        .unwrap_or_default()
}

/// 采集当前网络的脱敏诊断报告（探测目标、重定向链、协议识别与脱敏 HTML 片段）。
pub async fn collect_diagnostics(cfg: &Config) -> DiagnosticReport {
    let redactor = Redactor::from_config(cfg);
    let snap = tokio::task::spawn_blocking(wifi::snapshot)
        .await
        .unwrap_or(wifi::WifiSnapshot {
            available: false,
            connected: false,
            ssid: String::new(),
            signal: 0,
            interface_name: String::new(),
            ip_address: String::new(),
            gateway: String::new(),
            reason: String::new(),
        });

    let wifi_info = RedactedWifiInfo {
        available: snap.available,
        connected: snap.connected,
        signal: snap.signal,
        has_ip: !snap.ip_address.is_empty(),
        has_gateway: !snap.gateway.is_empty(),
    };

    let mut probes = Vec::new();
    let mut portal_seed: Option<String> = None;

    if let Ok(client) = build_http_client(cfg, cfg.request_timeout.min(5), false) {
        for target in &cfg.check_urls {
            let started = Instant::now();
            match client.get(&target.url).send().await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let final_url = resp.url().to_string();
                    let loc_raw = resp
                        .headers()
                        .get(reqwest::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let ct = resp
                        .headers()
                        .get(reqwest::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let bytes = resp.bytes().await.unwrap_or_default();
                    let latency_ms = started.elapsed().as_millis() as u64;

                    let (outcome, extracted_raw, redirect_source) = if (300..400).contains(&status)
                        && !loc_raw.is_empty()
                    {
                        let resolved = url::Url::parse(&final_url)
                            .ok()
                            .and_then(|b| b.join(&loc_raw).ok())
                            .map(|u| u.to_string())
                            .unwrap_or_else(|| loc_raw.clone());
                        if portal_seed.is_none() {
                            portal_seed = Some(resolved.clone());
                        }
                        ("redirect".to_string(), resolved, "http-3xx".to_string())
                    } else {
                        let body = auth::decode_html(&bytes, &ct);
                        let body_low = body.to_lowercase();
                        let matched = if target.expect_status > 0 && status == target.expect_status
                        {
                            target.expect_text.is_empty()
                                || body_low.contains(&target.expect_text.to_lowercase())
                        } else if !target.expect_text.is_empty() {
                            status == 200 && body_low.contains(&target.expect_text.to_lowercase())
                        } else {
                            status == 200
                        };

                        if matched {
                            ("online".to_string(), String::new(), String::new())
                        } else if status == 200 && !bytes.is_empty() {
                            if let Some((src, url)) = extract_html_redirect(&body, &final_url) {
                                if portal_seed.is_none() {
                                    portal_seed = Some(url.clone());
                                }
                                ("hijack".to_string(), url, src.to_string())
                            } else {
                                if portal_seed.is_none() {
                                    portal_seed = Some(final_url.clone());
                                }
                                ("hijack".to_string(), final_url, "html-body".to_string())
                            }
                        } else {
                            ("http-error".to_string(), String::new(), String::new())
                        }
                    };

                    probes.push(ProbeTraceEntry {
                        probe_url: redactor.redact_url(&target.url),
                        http_status: status,
                        outcome,
                        latency_ms,
                        location_header: redactor.redact_url(&loc_raw),
                        extracted_portal_url: redactor.redact_url(&extracted_raw),
                        redirect_source,
                        error: String::new(),
                    });
                }
                Err(e) => {
                    probes.push(ProbeTraceEntry {
                        probe_url: redactor.redact_url(&target.url),
                        http_status: 0,
                        outcome: checker::classify_reqwest_error(&e).to_string(),
                        latency_ms: started.elapsed().as_millis() as u64,
                        location_header: String::new(),
                        extracted_portal_url: String::new(),
                        redirect_source: String::new(),
                        error: redactor.redact_text(&e.to_string()),
                    });
                }
            }
        }
    }

    if portal_seed.is_none() {
        let prof_url = cfg
            .profile_for(&snap.ssid)
            .map(|p| p.portal_url)
            .filter(|u| !u.is_empty())
            .or_else(|| (!cfg.portal_url.is_empty()).then(|| cfg.portal_url.clone()));
        portal_seed = prof_url;
    }

    let mut redirect_chain = Vec::new();
    let mut final_portal_url = String::new();
    let mut final_portal_html = String::new();

    if let Some(start_url) = portal_seed {
        let mut current = start_url;
        let mut visited = HashSet::new();

        for step in 1..=MAX_REDIRECT_HOPS {
            if !visited.insert(current.clone()) {
                break;
            }
            let client = match build_http_client(
                cfg,
                cfg.request_timeout.min(6),
                cfg.tls_insecure_for(&current),
            ) {
                Ok(c) => c,
                Err(e) => {
                    redirect_chain.push(RedirectHop {
                        step,
                        url: redactor.redact_url(&current),
                        http_status: 0,
                        content_type: String::new(),
                        redirect_kind: "error".into(),
                        next_url: String::new(),
                        headers: BTreeMap::new(),
                        error: redactor.redact_text(&e),
                    });
                    break;
                }
            };

            match client.get(&current).send().await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let content_type = resp
                        .headers()
                        .get(reqwest::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();

                    let mut safe_headers = BTreeMap::new();
                    for (k, v) in resp.headers() {
                        let name = k.as_str().to_ascii_lowercase();
                        if SAFE_RESPONSE_HEADERS.contains(&name.as_str()) {
                            if let Ok(val_str) = v.to_str() {
                                safe_headers
                                    .insert(name.clone(), redactor.redact_header(&name, val_str));
                            }
                        }
                    }

                    let loc_raw = resp
                        .headers()
                        .get(reqwest::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);

                    let bytes = resp.bytes().await.unwrap_or_default();
                    let html = auth::decode_html(&bytes, &content_type);

                    let (redirect_kind, next_raw) = if (300..400).contains(&status) {
                        if let Some(loc) = loc_raw {
                            let resolved = url::Url::parse(&current)
                                .ok()
                                .and_then(|b| b.join(&loc).ok())
                                .map(|u| u.to_string())
                                .unwrap_or(loc);
                            ("http-3xx".to_string(), Some(resolved))
                        } else {
                            ("none".to_string(), None)
                        }
                    } else if let Some((kind, next)) = extract_html_redirect(&html, &current) {
                        (kind.to_string(), Some(next))
                    } else {
                        ("none".to_string(), None)
                    };

                    let next_redacted = next_raw
                        .as_deref()
                        .map(|u| redactor.redact_url(u))
                        .unwrap_or_default();

                    redirect_chain.push(RedirectHop {
                        step,
                        url: redactor.redact_url(&current),
                        http_status: status,
                        content_type,
                        redirect_kind,
                        next_url: next_redacted,
                        headers: safe_headers,
                        error: String::new(),
                    });

                    final_portal_url = current.clone();
                    if !html.is_empty() {
                        final_portal_html = html;
                    }

                    if let Some(next_url) = next_raw {
                        current = next_url;
                    } else {
                        break;
                    }
                }
                Err(e) => {
                    redirect_chain.push(RedirectHop {
                        step,
                        url: redactor.redact_url(&current),
                        http_status: 0,
                        content_type: String::new(),
                        redirect_kind: "error".into(),
                        next_url: String::new(),
                        headers: BTreeMap::new(),
                        error: redactor.redact_text(&e.to_string()),
                    });
                    break;
                }
            }
        }
    }

    let portal_analysis = if !final_portal_url.is_empty() || !final_portal_html.is_empty() {
        let detected =
            auth::detect_protocol_label(&final_portal_url, &final_portal_html).to_string();
        let title = redactor.redact_text(&extract_title(&final_portal_html));
        let forms = extract_forms_meta(&final_portal_html, &final_portal_url, &redactor);
        let snippet = redactor.redact_html(&final_portal_html, MAX_HTML_SNIPPET_CHARS);
        Some(PortalAnalysis {
            final_url: redactor.redact_url(&final_portal_url),
            detected_protocol: detected,
            title,
            forms,
            redacted_html_snippet: snippet,
        })
    } else {
        None
    };

    let last_auth_trace = latest_auth_trace().map(|mut trace| {
        trace.portal_url = redactor.redact_url(&trace.portal_url);
        trace.reason = redactor.redact_text(&trace.reason);
        trace.steps = trace
            .steps
            .iter()
            .map(|s| redactor.redact_text(s))
            .collect();
        trace
    });

    DiagnosticReport {
        app_version: config::APP_VERSION.to_string(),
        generated_at: config::local_datetime_string(),
        os: std::env::consts::OS.to_string(),
        wifi: wifi_info,
        probes,
        redirect_chain,
        portal_analysis,
        last_auth_trace,
    }
}

pub fn diagnostics_dir() -> PathBuf {
    config::data_dir().join("diagnostics")
}

/// 生成并保存脱敏诊断 JSON 文件到 `<data_dir>/diagnostics/`。
pub async fn export_diagnostics_file(cfg: &Config) -> Result<DiagnosticExportResult, String> {
    let report = collect_diagnostics(cfg).await;
    let content = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("序列化诊断信息失败：{e}"))?
        + "\n";

    let dir = diagnostics_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("创建诊断目录失败：{e}"))?;
    let filename = format!("airpass-diag-{}.json", config::now_unix());
    let path = dir.join(&filename);
    fs::write(&path, &content).map_err(|e| format!("写入诊断文件失败：{e}"))?;

    let proto = report
        .portal_analysis
        .as_ref()
        .map(|a| a.detected_protocol.as_str())
        .unwrap_or("未检测到门户");
    let summary = format!(
        "已导出脱敏诊断信息（{} 项探测 · {} 跳重定向 · {}）",
        report.probes.len(),
        report.redirect_chain.len(),
        proto
    );

    Ok(DiagnosticExportResult {
        path: path.to_string_lossy().to_string(),
        filename,
        content,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_urls_headers_tokens_cookies_and_credentials() {
        let redactor = Redactor::with_extra_secrets(&["20240001", "MyS3cr3t!Pass"]);

        let url = "http://20240001:MyS3cr3t!Pass@10.0.0.1/eportal/index.jsp?wlanuserip=10.1.2.3&username=20240001&password=MyS3cr3t!Pass&token=abcdef0123456789abcdef0123456789&ac_id=1";
        let clean_url = redactor.redact_url(url);
        assert!(!clean_url.contains("20240001"));
        assert!(!clean_url.contains("MyS3cr3t!Pass"));
        assert!(!clean_url.contains("abcdef0123456789"));
        assert!(clean_url.contains("wlanuserip=10.1.2.3"));
        assert!(clean_url.contains("ac_id=1"));
        assert!(clean_url.contains("%5BREDACTED%5D") || clean_url.contains("[REDACTED]"));

        assert_eq!(
            redactor.redact_header("Set-Cookie", "JSESSIONID=SECRET123; HttpOnly"),
            REDACTED
        );
        assert_eq!(redactor.redact_header("Cookie", "sid=abc"), REDACTED);
        assert_eq!(
            redactor.redact_header("Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"),
            REDACTED
        );
        assert_eq!(redactor.redact_header("Server", "nginx/1.24"), "nginx/1.24");
    }

    #[test]
    fn redacts_html_inputs_scripts_and_preserves_structure() {
        let redactor = Redactor::with_extra_secrets(&["alice2026", "TopSecret99"]);
        let html = r#"
        <html>
          <head><title>Campus Portal</title></head>
          <body>
            <form action="/eportal/login?token=secret_tok_999&amp;ac_id=3" method="POST">
              <input type="text" name="username" value="alice2026" />
              <input type="password" name="password" value="TopSecret99" />
              <input type="hidden" name="csrf_token" value="csrf_val_12345" />
              <input type="submit" value="登录" />
            </form>
            <script>
              const cfg = {"token": "tok_live_abc", "cookie": "sid=xyz"};
              document.cookie = "JSESSIONID=secret_session";
            </script>
          </body>
        </html>"#;

        let clean = redactor.redact_html(html, 4000);
        assert!(!clean.contains("alice2026"));
        assert!(!clean.contains("TopSecret99"));
        assert!(!clean.contains("csrf_val_12345"));
        assert!(!clean.contains("tok_live_abc"));
        assert!(!clean.contains("secret_tok_999"));
        assert!(!clean.contains("secret_session"));
        assert!(clean.contains("<form"));
        assert!(clean.contains("value=\"登录\""));
        assert!(clean.contains("ac_id=3"));

        let forms = extract_forms_meta(html, "http://10.0.0.1/index.jsp", &redactor);
        assert_eq!(forms.len(), 1);
        assert_eq!(forms[0].method, "POST");
        assert!(!forms[0].action.contains("secret_tok_999"));
        assert_eq!(forms[0].fields.len(), 3);
        assert_eq!(forms[0].fields[0].name, "username");
        assert_eq!(forms[0].fields[1].input_type, "password");
    }
}
