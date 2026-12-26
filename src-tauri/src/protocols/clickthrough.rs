//! 公共 Wi-Fi 免密一键通行适配器（酒店 / 机场 / 咖啡厅 / 商场「同意条款 / 免费上网」页）。
//!
//! 绝不提交任何用户密码，仅在同源门户页面无密码框、无验证码且存在一键放行表单时静默提交并复核外网。

use crate::checker::{build_http_client, check_online};
use crate::config::Config;
use crate::protocols::ProtocolOutcome;
use regex::Regex;
use std::collections::HashMap;

const CLICK_KEYWORDS: &[&str] = &[
    "免费上网",
    "一键上网",
    "立即上网",
    "同意",
    "继续访问",
    "connect",
    "accept",
    "continue",
    "agree",
    "free wi-fi",
    "get online",
];

pub fn looks_like_clickthrough(html: &str) -> bool {
    let low = html.to_lowercase();
    if low.contains("type=\"password\"") || low.contains("type='password'") {
        return false;
    }
    if low.contains("captcha") || low.contains("验证码") {
        return false;
    }
    low.contains("<form") && CLICK_KEYWORDS.iter().any(|kw| low.contains(kw))
}

fn same_host(a: &str, b: &str) -> bool {
    match (url::Url::parse(a), url::Url::parse(b)) {
        (Ok(ua), Ok(ub)) => {
            ua.host_str().map(|h| h.to_lowercase()) == ub.host_str().map(|h| h.to_lowercase())
        }
        _ => false,
    }
}

pub async fn authenticate(
    cfg: &Config,
    portal_url: &str,
    page_html: &str,
    emit: &(dyn Fn(&str, &str) + Send + Sync),
) -> Option<ProtocolOutcome> {
    if !looks_like_clickthrough(page_html) {
        return None;
    }

    let form_re = Regex::new(r"(?is)<form\b([^>]*)>(.*?)</form>").ok()?;
    let input_re = Regex::new(r"(?is)<input\b([^>]*)>").ok()?;
    let attr_re =
        Regex::new(r#"(?is)([a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#).ok()?;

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

    let client =
        build_http_client(cfg, cfg.request_timeout, cfg.tls_insecure_for(portal_url)).ok()?;

    for cap in form_re.captures_iter(page_html) {
        let f_attrs = parse_attrs(&cap[1]);
        let f_body = &cap[2];
        let mut fields: HashMap<String, String> = HashMap::new();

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
            if typ == "hidden" || typ == "submit" {
                fields.insert(name, attrs.get("value").cloned().unwrap_or_default());
            } else if typ == "checkbox" {
                fields.insert(
                    name,
                    attrs.get("value").cloned().unwrap_or_else(|| "on".into()),
                );
            }
        }

        let action = f_attrs.get("action").map(|s| s.as_str()).unwrap_or("");
        let target = if action.is_empty() {
            portal_url.to_string()
        } else {
            url::Url::parse(portal_url)
                .ok()
                .and_then(|base| base.join(action).ok())
                .map(|u| u.to_string())
                .unwrap_or_default()
        };
        if target.is_empty() || !same_host(&target, portal_url) {
            continue;
        }

        let method = f_attrs
            .get("method")
            .map(|s| s.to_uppercase())
            .unwrap_or_else(|| "POST".into());
        emit("公共 Wi-Fi：正在自动同意条款并放行…", "muted");
        let req = if method == "GET" {
            client.get(&target).query(&fields)
        } else {
            client.post(&target).form(&fields)
        };
        if req.send().await.is_ok() {
            let verify = check_online(cfg, Some(4)).await;
            if verify.online {
                return Some(ProtocolOutcome {
                    ok: true,
                    protocol: "公共 Wi-Fi".into(),
                    strategy: "public:clickthrough".into(),
                    reason: "公共网络免密放行成功".into(),
                    bad_credentials: false,
                });
            }
        }
    }
    None
}
