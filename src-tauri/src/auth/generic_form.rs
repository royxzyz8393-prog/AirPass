//! 通用 HTML 表单自动解析、同源白名单守卫与表单提交。

use super::{decode_html, host_allowed, AuthResult};
use crate::checker::check_online;
use crate::config::Config;
use regex::Regex;
use std::collections::HashMap;

pub(super) async fn try_generic_form(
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
                reason: "认证页面要求输入验证码，请点击下方按钮在浏览器或内置窗口中完成。".into(),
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

        emit(
            &format!("正在提交通用 HTML 表单（{method} {target_url}）…"),
            "muted",
        );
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
