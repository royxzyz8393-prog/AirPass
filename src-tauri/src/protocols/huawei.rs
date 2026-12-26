//! 华为 Agile Controller / iMaster NCE Portal 认证适配器。

use crate::checker::{build_http_client, check_online};
use crate::config::Config;
use crate::protocols::ProtocolOutcome;
use std::collections::HashMap;

const HUAWEI_MARKERS: &[&str] = &[
    "agilecontroller",
    "imaster",
    "huawei",
    "/portal/auth",
    "portal/login.jsp",
    "userpass",
];

pub fn looks_like_huawei(portal_url: &str, html: &str) -> bool {
    let low_u = portal_url.to_lowercase();
    if low_u.contains("/portal/auth") || low_u.contains("/portal/login") {
        return true;
    }
    let low_h = html.to_lowercase();
    HUAWEI_MARKERS.iter().any(|m| low_h.contains(m))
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
                protocol: "华为 Portal".into(),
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
    let client = match build_http_client(cfg, cfg.request_timeout, cfg.tls_insecure_for(portal_url))
    {
        Ok(c) => c,
        Err(e) => {
            return ProtocolOutcome {
                ok: false,
                protocol: "华为 Portal".into(),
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
    form.insert("userName".into(), username.to_string());
    form.insert("userPass".into(), password.to_string());
    form.insert("username".into(), username.to_string());
    form.insert("password".into(), password.to_string());

    let endpoints = [
        format!("{origin}/portal/login"),
        format!("{origin}/portal/auth"),
    ];

    emit("华为 Portal：正在提交认证…", "muted");
    let mut last_body = String::new();
    for ep in endpoints {
        let resp = match client
            .post(&ep)
            .header("Referer", portal_url)
            .form(&form)
            .send()
            .await
        {
            Ok(r) => r,
            Err(_) => continue,
        };
        last_body = resp.text().await.unwrap_or_default();
        if check_online(cfg, Some(4)).await.online {
            return ProtocolOutcome {
                ok: true,
                protocol: "华为 Portal".into(),
                strategy: "huawei:portal".into(),
                reason: "华为 Portal 认证成功".into(),
                bad_credentials: false,
            };
        }
    }

    let low = last_body.to_lowercase();
    let bad_cred = last_body.contains("密码错误")
        || last_body.contains("用户名或密码")
        || low.contains("invalid password")
        || low.contains("authentication failed");

    ProtocolOutcome {
        ok: false,
        protocol: "华为 Portal".into(),
        strategy: "huawei:portal".into(),
        reason: if bad_cred {
            "华为 Portal 提示账号或密码错误".into()
        } else {
            "华为 Portal 认证未通过".into()
        },
        bad_credentials: bad_cred,
    }
}
