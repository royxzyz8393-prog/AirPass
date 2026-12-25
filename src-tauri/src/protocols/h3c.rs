//! 华三 H3C iNode / IMC Portal 认证适配器（`/portal/logon.cgi`）。

use crate::checker::{build_http_client, check_online};
use crate::config::Config;
use crate::protocols::ProtocolOutcome;
use std::collections::HashMap;

const H3C_MARKERS: &[&str] = &[
    "logon.cgi",
    "ptuser",
    "ptpwd",
    "h3c",
    "inode",
];

pub fn looks_like_h3c(portal_url: &str, html: &str) -> bool {
    let low_u = portal_url.to_lowercase();
    if low_u.contains("logon.cgi") || low_u.contains("/portal/logon") {
        return true;
    }
    let low_h = html.to_lowercase();
    H3C_MARKERS.iter().any(|m| low_h.contains(m))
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
                protocol: "H3C Portal".into(),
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
                protocol: "H3C Portal".into(),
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
    form.insert("PtUser".into(), username.to_string());
    form.insert("PtPwd".into(), password.to_string());
    form.insert("PtButton".into(), "Logon".into());

    let endpoint = format!("{origin}/portal/logon.cgi");
    emit("H3C Portal：正在提交认证…", "muted");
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
                protocol: "H3C Portal".into(),
                strategy: "h3c:portal".into(),
                reason: format!("H3C 认证请求失败：{e}"),
                bad_credentials: false,
            };
        }
    };

    let body = resp.text().await.unwrap_or_default();
    if check_online(cfg, Some(4)).await.online {
        return ProtocolOutcome {
            ok: true,
            protocol: "H3C Portal".into(),
            strategy: "h3c:portal".into(),
            reason: "H3C Portal 认证成功".into(),
            bad_credentials: false,
        };
    }

    let low = body.to_lowercase();
    let bad_cred = body.contains("密码错误")
        || body.contains("用户不存在")
        || body.contains("认证失败")
        || low.contains("invalid password");

    ProtocolOutcome {
        ok: false,
        protocol: "H3C Portal".into(),
        strategy: "h3c:portal".into(),
        reason: if bad_cred {
            "H3C Portal 提示账号或密码错误".into()
        } else {
            "H3C Portal 认证未通过".into()
        },
        bad_credentials: bad_cred,
    }
}
