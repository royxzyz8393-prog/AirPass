//! 锐捷 Ruijie ePortal 认证适配器（`/eportal/InterFace.do?method=login`，支持 `pageInfo` 动态 RSA 加密）。

use crate::checker::{build_http_client, check_online};
use crate::config::Config;
use crate::protocols::{from_hex, modpow_bytes, to_hex, ProtocolOutcome};
use serde_json::Value;

const RUIJIE_MARKERS: &[&str] = &[
    "eportal/interface.do",
    "eportal/index.jsp",
    "ruijie",
    "publickeymodulus",
    "operatorpwd",
];

pub fn looks_like_ruijie(portal_url: &str, html: &str) -> bool {
    let low_u = portal_url.to_lowercase();
    if low_u.contains("/eportal/index.jsp") || low_u.contains("interface.do") {
        return true;
    }
    let low_h = html.to_lowercase();
    RUIJIE_MARKERS.iter().any(|m| low_h.contains(m))
}

/// 复刻锐捷前端 `RSAUtils.encryptedString`（按字节逆序打包 + 模幂转十六进制）
fn ruijie_rsa_encrypt(plain: &str, exp_hex: &str, mod_hex: &str) -> Option<String> {
    let exp = from_hex(exp_hex)?;
    let modulus = from_hex(mod_hex)?;
    let chunk_size = modulus.len().saturating_sub(2).max(1);
    let mut rev: Vec<u8> = plain.as_bytes().iter().rev().copied().collect();
    if rev.is_empty() {
        rev.push(0);
    }
    let mut parts = Vec::new();
    for chunk in rev.chunks(chunk_size) {
        let mut be = chunk.to_vec();
        be.reverse();
        let enc = modpow_bytes(&be, &exp, &modulus)?;
        parts.push(to_hex(&enc));
    }
    Some(parts.join(" "))
}

pub async fn authenticate(
    cfg: &Config,
    portal_url: &str,
    username: &str,
    password: &str,
    service: &str,
    emit: &(dyn Fn(&str, &str) + Send + Sync),
) -> ProtocolOutcome {
    let parsed = match url::Url::parse(portal_url) {
        Ok(u) => u,
        Err(_) => {
            return ProtocolOutcome {
                ok: false,
                protocol: "Ruijie".into(),
                strategy: String::new(),
                reason: "锐捷门户地址无效".into(),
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
    let query_string = parsed.query().unwrap_or("").to_string();
    let client = match build_http_client(cfg, cfg.request_timeout, cfg.tls_insecure_for(portal_url))
    {
        Ok(c) => c,
        Err(e) => {
            return ProtocolOutcome {
                ok: false,
                protocol: "Ruijie".into(),
                strategy: String::new(),
                reason: e,
                bad_credentials: false,
            };
        }
    };

    // 1) 询问 pageInfo 看是否启用 RSA 密码加密
    emit("锐捷 ePortal：正在获取门户参数…", "muted");
    let mut final_pwd = password.to_string();
    let mut pwd_encrypt = "false";
    let info_url = format!("{origin}/eportal/InterFace.do?method=pageInfo");
    if let Ok(resp) = client
        .post(&info_url)
        .form(&[("queryString", query_string.as_str())])
        .send()
        .await
    {
        if let Ok(txt) = resp.text().await {
            if let Ok(json) = serde_json::from_str::<Value>(&txt) {
                let need_enc = json
                    .get("passwordEncrypt")
                    .map(|v| v == "true" || v == true)
                    .unwrap_or(false);
                if need_enc {
                    let exp = json
                        .get("publicKeyExponent")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let modu = json
                        .get("publicKeyModulus")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if let Some(enc) = ruijie_rsa_encrypt(password, exp, modu) {
                        final_pwd = enc;
                        pwd_encrypt = "true";
                    }
                }
            }
        }
    }

    // 2) 提交登录
    emit("锐捷 ePortal：正在提交认证…", "muted");
    let login_url = format!("{origin}/eportal/InterFace.do?method=login");
    let resp = match client
        .post(&login_url)
        .header("Referer", portal_url)
        .form(&[
            ("userId", username),
            ("password", final_pwd.as_str()),
            ("service", service),
            ("queryString", query_string.as_str()),
            ("operatorPwd", ""),
            ("operatorUserId", ""),
            ("validcode", ""),
            ("passwordEncrypt", pwd_encrypt),
        ])
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return ProtocolOutcome {
                ok: false,
                protocol: "Ruijie".into(),
                strategy: "ruijie:eportal".into(),
                reason: format!("锐捷认证请求失败：{e}"),
                bad_credentials: false,
            };
        }
    };

    let text = resp.text().await.unwrap_or_default();
    let data: Value = serde_json::from_str(&text).unwrap_or_default();
    let result = data.get("result").and_then(|v| v.as_str()).unwrap_or("");
    let message = data
        .get("message")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    if result.eq_ignore_ascii_case("success") {
        let verify = check_online(cfg, Some(4)).await;
        if verify.online {
            return ProtocolOutcome {
                ok: true,
                protocol: "Ruijie".into(),
                strategy: "ruijie:eportal".into(),
                reason: "锐捷 ePortal 认证成功".into(),
                bad_credentials: false,
            };
        }
    }

    let low = message.to_lowercase();
    let bad_cred = message.contains("密码")
        || message.contains("账号")
        || message.contains("用户不存在")
        || low.contains("password")
        || low.contains("invalid");

    ProtocolOutcome {
        ok: false,
        protocol: "Ruijie".into(),
        strategy: "ruijie:eportal".into(),
        reason: if message.is_empty() {
            "锐捷认证未通过".into()
        } else {
            message
        },
        bad_credentials: bad_cred,
    }
}
