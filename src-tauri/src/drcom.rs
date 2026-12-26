//! Dr.COM / 哆点 ePortal 认证适配器（Rust 异步原生实现，覆盖 loadConfig / chkstatus / queryPageSet 双层 AES / 明文与 AES 策略集）。

use crate::aes_ecb;
use crate::checker::{build_http_client, check_online};
use crate::config::Config;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::Rng;
use regex::Regex;
use serde_json::Value;
use std::collections::HashMap;
use std::net::UdpSocket;

const DEFAULT_JS_VERSION: &str = "4.2.1";

const CREDENTIAL_HINTS: &[&str] = &[
    "密码错误",
    "账号或密码",
    "用户名或密码",
    "账号密码错误",
    "用户不存在",
    "账号不存在",
    "无此用户",
    "已被锁定",
    "停机",
    "余额不足",
    "已欠费",
    "未开通",
    "invalid password",
    "invalid user",
    "invalid account",
];

const ALREADY_ONLINE_HINTS: &[&str] =
    &["已经在线", "已在线", "当前在线", "无需重复登录", "已经登录"];

const DRCOM_MARKERS: &[&str] = &[
    "dr.comwebloginid",
    "eportal",
    "哆点",
    "dddd",
    "authuserfield",
    "0mkkey",
];

pub fn looks_like_drcom(portal_url: &str, html: &str) -> bool {
    let lower_url = portal_url.to_lowercase();
    if lower_url.contains("eportal") || lower_url.contains("/drcom/") {
        return true;
    }
    let lower_html = html.to_lowercase();
    DRCOM_MARKERS.iter().any(|m| lower_html.contains(m))
}

fn encode_qs(pairs: &[(&str, String)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| {
            format!(
                "{}={}",
                url::form_urlencoded::byte_serialize(k.as_bytes()).collect::<String>(),
                url::form_urlencoded::byte_serialize(v.as_bytes()).collect::<String>(),
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn parse_jsonp(text: &str) -> Value {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Value::Object(Default::default());
    }
    let body = if let (Some(open), Some(close)) = (trimmed.find('('), trimmed.rfind(')')) {
        if close > open {
            &trimmed[open + 1..close]
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    serde_json::from_str(body)
        .unwrap_or_else(|_| serde_json::json!({ "_raw": &trimmed[..trimmed.len().min(200)] }))
}

fn local_ip_for(host: &str) -> String {
    UdpSocket::bind("0.0.0.0:0")
        .and_then(|sock| {
            sock.connect((host, 80))?;
            sock.local_addr()
        })
        .map(|addr| addr.ip().to_string())
        .unwrap_or_default()
}

pub struct DrcomContext {
    pub host: String,
    pub port: u16,
    pub account: String,
    pub wlan_user_ip: String,
    pub wlan_ac_ip: String,
    pub wlan_ac_name: String,
    pub wlan_user_mac: String,
    pub suffix: String,
    pub login_method: i32,
    pub account_prefix: i32,
    pub server_suffix: String,
    pub js_version: String,
    pub terminal_type: u8,
    pub rcn: String,
}

impl DrcomContext {
    pub fn api(&self) -> String {
        format!("http://{}:{}/eportal/portal/", self.host, self.port)
    }

    pub fn api_login(&self) -> String {
        format!("{}login", self.api())
    }

    pub fn final_account(&self) -> String {
        let mut acct = self.account.trim().to_string();
        let suffix = if !self.suffix.is_empty() {
            self.suffix.trim()
        } else {
            self.server_suffix.trim()
        };
        if !suffix.is_empty() && !acct.contains('@') {
            if suffix.starts_with('@') {
                acct.push_str(suffix);
            } else {
                acct.push('@');
                acct.push_str(suffix);
            }
        }
        acct
    }

    pub fn prefixed_account(&self) -> String {
        let acct = self.final_account();
        if self.account_prefix == 0 {
            return acct;
        }
        let prefix = if self.terminal_type == 2 {
            ",1,"
        } else {
            ",0,"
        };
        format!("{prefix}{acct}")
    }

    fn login_t(&self) -> &'static str {
        if self.terminal_type == 2 {
            "4"
        } else {
            "0"
        }
    }
}

pub struct DrcomOutcome {
    pub ok: bool,
    pub reason: String,
    pub strategy: String,
    pub bad_credentials: bool,
}

pub async fn authenticate(
    cfg: &Config,
    portal_url: &str,
    page_html: &str,
    username: &str,
    password: &str,
    preferred: &str,
    emit: &(dyn Fn(&str, &str) + Send + Sync),
) -> DrcomOutcome {
    let parsed = url::Url::parse(portal_url).ok();
    let dc = &cfg.drcom;
    let host = if !dc.host.is_empty() {
        dc.host.clone()
    } else {
        parsed
            .as_ref()
            .and_then(|u| u.host_str())
            .unwrap_or("")
            .to_string()
    };
    if host.is_empty() {
        return DrcomOutcome {
            ok: false,
            reason: "无法解析 Dr.COM 门户主机地址".into(),
            strategy: String::new(),
            bad_credentials: false,
        };
    }

    let port = parsed
        .as_ref()
        .and_then(|u| u.port())
        .unwrap_or(if dc.port > 0 { dc.port } else { 801 });

    let mut ctx = DrcomContext {
        host,
        port,
        account: username.to_string(),
        wlan_user_ip: dc.wlan_user_ip.clone(),
        wlan_ac_ip: dc.wlan_ac_ip.clone(),
        wlan_ac_name: dc.wlan_ac_name.clone(),
        wlan_user_mac: if dc.wlan_user_mac.is_empty() {
            "000000000000".into()
        } else {
            dc.wlan_user_mac.clone()
        },
        suffix: dc.account_suffix.clone(),
        login_method: if dc.login_method >= 0 {
            dc.login_method
        } else {
            1
        },
        account_prefix: 1,
        server_suffix: String::new(),
        js_version: if dc.js_version.is_empty() {
            DEFAULT_JS_VERSION.into()
        } else {
            dc.js_version.clone()
        },
        terminal_type: if dc.terminal_type == 2 { 2 } else { 1 },
        rcn: String::new(),
    };

    // 1) 从页面内嵌 JS 提取现场 IP/MAC
    let mut page_ip = String::new();
    for pat in [
        r#"v46ip\s*=\s*['"]([\d.]+)['"]"#,
        r#"v4ip\s*=\s*['"]([\d.]+)['"]"#,
        r#"\bss5\s*=\s*['"]([\d.]+)['"]"#,
    ] {
        if let Ok(re) = Regex::new(pat) {
            if let Some(cap) = re.captures(page_html) {
                let v = cap[1].to_string();
                if v != "0.0.0.0" && !v.starts_with("000.") {
                    page_ip = v;
                    break;
                }
            }
        }
    }

    // 2) 从门户跳转 URL 提取 AC 参数
    let mut query_ip = String::new();
    if let Some(ref u) = parsed {
        let q: HashMap<String, String> = u
            .query_pairs()
            .map(|(k, v)| (k.to_lowercase(), v.to_string()))
            .collect();
        for k in ["wlanuserip", "wlan_user_ip", "userip", "client_ip", "ip"] {
            if let Some(v) = q.get(k) {
                if !v.is_empty() {
                    query_ip = v.clone();
                    break;
                }
            }
        }
        for k in ["wlanacip", "acip", "nasip"] {
            if ctx.wlan_ac_ip.is_empty() {
                if let Some(v) = q.get(k) {
                    ctx.wlan_ac_ip = v.clone();
                }
            }
        }
        for k in ["wlanacname", "acname", "nasname"] {
            if ctx.wlan_ac_name.is_empty() {
                if let Some(v) = q.get(k) {
                    ctx.wlan_ac_name = v.clone();
                }
            }
        }
        for k in ["mac", "wlanusermac", "wlan_user_mac"] {
            if ctx.wlan_user_mac == "000000000000" {
                if let Some(v) = q.get(k) {
                    ctx.wlan_user_mac = v.clone();
                }
            }
        }
    }

    if !page_ip.is_empty() {
        ctx.wlan_user_ip = page_ip;
    } else if !query_ip.is_empty() {
        ctx.wlan_user_ip = query_ip;
    }
    if ctx.wlan_user_ip.is_empty() {
        ctx.wlan_user_ip = local_ip_for(&ctx.host);
    }
    ctx.wlan_user_mac = ctx
        .wlan_user_mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_uppercase();
    if ctx.wlan_user_mac.is_empty() {
        ctx.wlan_user_mac = "000000000000".into();
    }

    let client = match build_http_client(cfg, cfg.request_timeout, cfg.tls_insecure_for(portal_url))
    {
        Ok(c) => c,
        Err(e) => {
            return DrcomOutcome {
                ok: false,
                reason: e,
                strategy: String::new(),
                bad_credentials: false,
            };
        }
    };

    // 3) 并发拉取 loadConfig 与 chkstatus（减少一次 RTT！）
    emit("正在同步 Dr.COM 门户配置与会话状态…", "muted");
    let load_cfg_url = format!(
        "{}page/loadConfig?{}",
        ctx.api(),
        encode_qs(&[
            ("callback", "dr1003".into()),
            ("program_index", String::new()),
            ("wlan_vlan_id", "1".into()),
            ("wlan_user_ip", B64.encode(ctx.wlan_user_ip.as_bytes())),
            ("wlan_user_ipv6", String::new()),
            ("wlan_user_ssid", String::new()),
            ("wlan_user_areaid", String::new()),
            ("wlan_ac_ip", B64.encode(ctx.wlan_ac_ip.as_bytes())),
            ("wlan_ap_mac", "000000000000".into()),
            ("gw_id", String::new()),
            ("jsVersion", ctx.js_version.clone()),
            ("lang", "zh".into()),
        ])
    );
    let chk_url = format!(
        "http://{}/drcom/chkstatus?{}",
        ctx.host,
        encode_qs(&[
            ("callback", "_ck".into()),
            ("jsVersion", "4.X".into()),
            ("v", rand::thread_rng().gen_range(500..10500).to_string()),
            ("lang", "zh".into()),
        ])
    );

    let referer = format!("http://{}/", ctx.host);
    let (cfg_resp, chk_resp) = tokio::join!(
        client.get(&load_cfg_url).header("Referer", &referer).send(),
        client.get(&chk_url).header("Referer", &referer).send(),
    );

    if let Ok(resp) = cfg_resp {
        if let Ok(txt) = resp.text().await {
            let data = parse_jsonp(&txt);
            if let Some(inner) = data.get("data").and_then(|v| v.as_object()) {
                if dc.login_method < 0 {
                    if let Some(lm) = inner.get("login_method").and_then(|v| v.as_i64()) {
                        ctx.login_method = lm as i32;
                    }
                }
                if let Some(ap) = inner.get("account_prefix").and_then(|v| v.as_i64()) {
                    ctx.account_prefix = ap as i32;
                }
                if let Some(s) = inner.get("account_suffix").and_then(|v| v.as_str()) {
                    ctx.server_suffix = s.trim().to_string();
                }
                if let Some(rcn) = inner.get("rcn").and_then(|v| v.as_str()) {
                    ctx.rcn = rcn.trim().to_string();
                }
            }
        }
    }

    if let Ok(resp) = chk_resp {
        if let Ok(txt) = resp.text().await {
            let data = parse_jsonp(&txt);
            for k in ["v4ip", "v46ip", "ss5"] {
                if let Some(ip) = data.get(k).and_then(|v| v.as_str()) {
                    if !ip.is_empty() && ip != "0.0.0.0" && !ip.starts_with("000.") {
                        ctx.wlan_user_ip = ip.to_string();
                        break;
                    }
                }
            }
            if let Some(mac) = data.get("ss4").and_then(|v| v.as_str()) {
                let cleaned: String = mac
                    .chars()
                    .filter(|c| c.is_ascii_hexdigit())
                    .collect::<String>()
                    .to_uppercase();
                if !cleaned.is_empty() {
                    ctx.wlan_user_mac = cleaned;
                }
            }
        }
    }

    // 4) 构造三套策略并按 preferred 优先排序
    let mut plan_names: Vec<&'static str> = vec!["drcom:plain-yau"];
    if !ctx.wlan_ac_ip.is_empty() || !ctx.wlan_ac_name.is_empty() {
        plan_names.push("drcom:plain-with-ac");
    }
    plan_names.push("drcom:eportal-aes");
    if !preferred.is_empty() {
        plan_names.sort_by_key(|&n| if n == preferred { 0 } else { 1 });
    }

    let mut errors: Vec<String> = Vec::new();
    let origin = format!("http://{}", ctx.host);

    for name in plan_names {
        emit(&format!("尝试 Dr.COM 策略：{name}"), "muted");
        let url = match name {
            "drcom:plain-yau" => build_plain_url(&ctx, password, "", ""),
            "drcom:plain-with-ac" => {
                build_plain_url(&ctx, password, &ctx.wlan_ac_ip, &ctx.wlan_ac_name)
            }
            "drcom:eportal-aes" => {
                // 先执行 queryPageSet 激活会话
                if let Ok(qps_url) = build_query_page_set_url(&ctx, &cfg.user_agent) {
                    let _ = client
                        .get(&qps_url)
                        .header("Referer", &referer)
                        .send()
                        .await;
                }
                match build_aes_url(&ctx, password) {
                    Ok(u) => u,
                    Err(e) => {
                        errors.push(format!("{name}: {e}"));
                        continue;
                    }
                }
            }
            _ => continue,
        };

        let resp = match client
            .get(&url)
            .header("Referer", &referer)
            .header("Origin", &origin)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                errors.push(format!("{name}: 请求异常 {e}"));
                continue;
            }
        };

        let status_code = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        let data = parse_jsonp(&text);
        let msg = data
            .get("msg")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let result_ok = matches!(
            data.get("result"),
            Some(Value::Number(n)) if n.as_i64() == Some(1)
        ) || matches!(
            data.get("result"),
            Some(Value::String(s)) if s == "1" || s.eq_ignore_ascii_case("ok")
        ) || matches!(data.get("result"), Some(Value::Bool(true)));

        let ret_code_2 = data
            .get("ret_code")
            .map(|v| v.to_string().trim_matches('"') == "2")
            .unwrap_or(false);
        let already = ret_code_2 || ALREADY_ONLINE_HINTS.iter().any(|h| msg.contains(h));

        if result_ok || already {
            emit(
                &format!("服务端返回成功（{name}），正在复核外网连通性…"),
                "muted",
            );
            let verify = check_online(cfg, Some(4)).await;
            if verify.online {
                return DrcomOutcome {
                    ok: true,
                    reason: if msg.is_empty() {
                        "认证成功，外网复核通过".into()
                    } else {
                        msg
                    },
                    strategy: name.into(),
                    bad_credentials: false,
                };
            }
            errors.push(format!("{name}: 服务端报成功但外网复核未通过"));
            continue;
        }

        let lowered = msg.to_lowercase();
        if CREDENTIAL_HINTS.iter().any(|h| lowered.contains(h)) {
            return DrcomOutcome {
                ok: false,
                reason: format!("账号或密码有问题：{msg}"),
                strategy: name.into(),
                bad_credentials: true,
            };
        }

        errors.push(format!(
            "{name}: {}",
            if msg.is_empty() {
                format!("HTTP {status_code}")
            } else {
                msg
            }
        ));
    }

    DrcomOutcome {
        ok: false,
        reason: if errors.is_empty() {
            "所有 Dr.COM 策略均未生效".into()
        } else {
            errors.join("；")
        },
        strategy: String::new(),
        bad_credentials: false,
    }
}

fn build_plain_url(ctx: &DrcomContext, password: &str, ac_ip: &str, ac_name: &str) -> String {
    let mut rng = rand::thread_rng();
    format!(
        "{}?{}",
        ctx.api_login(),
        encode_qs(&[
            ("callback", format!("dr{}", rng.gen_range(100..9999))),
            ("login_method", "1".into()),
            ("user_account", ctx.prefixed_account()),
            ("user_password", password.into()),
            ("wlan_user_ip", ctx.wlan_user_ip.clone()),
            ("wlan_user_ipv6", String::new()),
            ("wlan_user_mac", ctx.wlan_user_mac.clone()),
            ("wlan_ac_ip", ac_ip.into()),
            ("wlan_ac_name", ac_name.into()),
            ("jsVersion", ctx.js_version.clone()),
            ("terminal_type", ctx.terminal_type.to_string()),
            ("lang", "zh-cn".into()),
            ("v", rng.gen_range(500..10500).to_string()),
            ("rcn", ctx.rcn.clone()),
        ])
    )
}

fn build_query_page_set_url(ctx: &DrcomContext, ua: &str) -> Result<String, String> {
    let inner = serde_json::json!({
        "account": aes_ecb::encrypt_b64(&ctx.final_account())?,
        "wlan_user_ip": aes_ecb::encrypt_b64(&ctx.wlan_user_ip)?,
        "wlan_user_mac": aes_ecb::encrypt_b64(&ctx.wlan_user_mac)?,
        "user_agent": aes_ecb::encrypt_b64(&ua.to_lowercase())?,
        "login_t": aes_ecb::encrypt_b64(ctx.login_t())?,
    });
    let token = aes_ecb::encrypt_b64(&inner.to_string())?;
    let cb = format!("dr{}", rand::thread_rng().gen_range(100..9999));
    Ok(format!(
        "{}duodian/queryPageSet?{}",
        ctx.api(),
        encode_qs(&[
            ("callback", cb),
            ("params", token),
            ("jsVersion", ctx.js_version.clone()),
            ("lang", "zh".into()),
        ])
    ))
}

fn build_aes_url(ctx: &DrcomContext, password: &str) -> Result<String, String> {
    let mut rng = rand::thread_rng();
    let payload = serde_json::json!({
        "login_method": ctx.login_method,
        "user_account": ctx.prefixed_account(),
        "user_password": password,
        "wlan_user_ip": ctx.wlan_user_ip,
        "wlan_user_ipv6": "",
        "wlan_user_mac": ctx.wlan_user_mac,
        "wlan_ac_ip": ctx.wlan_ac_ip,
        "wlan_ac_name": ctx.wlan_ac_name,
        "jsVersion": ctx.js_version,
        "login_t": ctx.login_t(),
        "js_status": "0",
        "is_page": "1",
        "is_page_new": rng.gen_range(500..10499).to_string(),
        "terminal_type": ctx.terminal_type.to_string(),
        "lang": "zh",
        "rcn": ctx.rcn,
    });
    let token = aes_ecb::encrypt_b64(&payload.to_string())?;
    let cb = format!("dr{}", rng.gen_range(100..9999));
    Ok(format!(
        "{}?{}",
        ctx.api_login(),
        encode_qs(&[
            ("callback", cb),
            ("params", token),
            ("jsVersion", ctx.js_version.clone()),
            ("lang", "zh".into()),
        ])
    ))
}
