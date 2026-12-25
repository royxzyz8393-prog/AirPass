//! 爱快 iKuai Portal 认证适配器（`/Action/webauth-up`，支持账号认证与免密一键放行）。

use crate::checker::{build_http_client, check_online};
use crate::config::Config;
use crate::protocols::ProtocolOutcome;
use std::collections::HashMap;

const IKUAI_MARKERS: &[&str] = &[
    "webauth-up",
    "ikuai",
    "ik_auth",
    "爱快",
];

pub fn looks_like_ikuai(portal_url: &str, html: &str) -> bool {
    let low_u = portal_url.to_lowercase();
    if low_u.contains("webauth-up") || low_u.contains("ikuai") {
        return true;
    }
    let low_h = html.to_lowercase();
    IKUAI_MARKERS.iter().any(|m| low_h.contains(m))
}

pub async fn authenticate(
    cfg: &Config,
    portal_url: &str,
    username: &str,
    password: &str,
    emit: &(dyn Fn(&str, &str) + Send + Sync),
) -> ProtocolOutcome {
    let parsed = match url::Url::parse(portal_url) {
        Ok(u) => u,
        Err(_) => {
            return ProtocolOutcome {
                ok: false,
                protocol: "爱快 iKuai".into(),
                strategy: String::new(),
                reason: "门户地址无效".into(),
                bad_credentials: false,
            };
        }
    };
    let origin = format!(
        "{}://{}{}",
        parsed.scheme(),
        parsed.host_str().unwrap_or(""),
        parsed.port().map(|p| format!(":{p}")).unwrap_or_default()
    );
    let client = match build_http_client(cfg, cfg.request_timeout, cfg.tls_insecure_for(portal_url)) {
        Ok(c) => c,
        Err(e) => {
            return ProtocolOutcome {
                ok: false,
                protocol: "爱快 iKuai".into(),
                strategy: String::new(),
                reason: e,
                bad_credentials: false,
            };
        }
    };

    let mut form: HashMap<String, String> = HashMap::new();
    for (k, v) in parsed.query_pairs() {
        form.insert(k.into_owned(), v.into_owned());
    }
    if username.is_empty() {
        form.insert("type".into(), "0".into());
    } else {
        form.insert("type".into(), "1".into());
        form.insert("username".into(), username.to_string());
        form.insert("password".into(), password.to_string());
    }

    let endpoint = format!("{origin}/Action/webauth-up");
    emit("爱快 iKuai：正在提交认证…", "muted");
    let resp = match client
        .post(&endpoint)
        .header("Referer", portal_url)
        .form(&form)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return ProtocolOutcome {
                ok: false,
                protocol: "爱快 iKuai".into(),
                strategy: "ikuai:webauth".into(),
                reason: format!("爱快认证请求失败：{e}"),
                bad_credentials: false,
            };
        }
    };

    let body = resp.text().await.unwrap_or_default();
    if check_online(cfg, Some(4)).await.online {
        return ProtocolOutcome {
            ok: true,
            protocol: "爱快 iKuai".into(),
            strategy: "ikuai:webauth".into(),
            reason: "爱快 iKuai 认证成功".into(),
            bad_credentials: false,
        };
    }

    let low = body.to_lowercase();
    let bad_cred = body.contains("密码错误")
        || body.contains("账号错误")
        || body.contains("用户不存在")
        || low.contains("invalid password");

    ProtocolOutcome {
        ok: false,
        protocol: "爱快 iKuai".into(),
        strategy: "ikuai:webauth".into(),
        reason: if bad_cred {
            "爱快提示账号或密码错误".into()
        } else {
            "爱快认证未通过".into()
        },
        bad_credentials: bad_cred,
    }
}
