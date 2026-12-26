//! 深澜 Srun 4K / 3K 认证适配器（开源标准流程：`get_challenge` + `xencode` + 自定义 Base64 + HMAC-MD5 + SHA-1）。

use crate::checker::{build_http_client, check_online};
use crate::config::Config;
use crate::protocols::{hmac_md5_hex, sha1_hex, ProtocolOutcome};
use rand::Rng;
use regex::Regex;
use serde_json::Value;

const SRUN_ALPHA: &[u8; 64] = b"LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA";
const SRUN_MARKERS: &[&str] = &[
    "srun_portal",
    "srun3k",
    "srun4k",
    "srun_bx1",
    "get_challenge",
    "深澜",
];

pub fn looks_like_srun(portal_url: &str, html: &str) -> bool {
    let low_u = portal_url.to_lowercase();
    if low_u.contains("srun_portal") || low_u.contains("/srun/") {
        return true;
    }
    let low_h = html.to_lowercase();
    SRUN_MARKERS.iter().any(|m| low_h.contains(m))
}

fn srun_base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(SRUN_ALPHA[((n >> 18) & 63) as usize] as char);
        out.push(SRUN_ALPHA[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(SRUN_ALPHA[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(SRUN_ALPHA[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// 深澜 XXTEA 变体 `xencode(msg, key)`
pub fn xencode(msg: &str, key: &str) -> Vec<u8> {
    let msg_b = msg.as_bytes();
    if msg_b.is_empty() {
        return Vec::new();
    }
    let mut v = bytes_to_u32_le(msg_b, true);
    let mut k = bytes_to_u32_le(key.as_bytes(), false);
    if k.len() < 4 {
        k.resize(4, 0);
    }
    let n = v.len() - 1;
    let mut z = v[n];
    let mut y: u32;
    let c: u32 = 0x8601_4019 | 0x1836_39A0; // 0x9e3779b9
    let mut q = 6 + 52 / (n + 1);
    let mut d: u32 = 0;

    while q > 0 {
        d = d.wrapping_add(c);
        let e = (d >> 2) & 3;
        for p in 0..n {
            y = v[p + 1];
            let m = ((z >> 5) ^ (y << 2))
                .wrapping_add(((y >> 3) ^ (z << 4)) ^ (d ^ y))
                .wrapping_add(k[(p & 3) ^ (e as usize)] ^ z);
            v[p] = v[p].wrapping_add(m);
            z = v[p];
        }
        y = v[0];
        let m = ((z >> 5) ^ (y << 2))
            .wrapping_add(((y >> 3) ^ (z << 4)) ^ (d ^ y))
            .wrapping_add(k[(n & 3) ^ (e as usize)] ^ z);
        v[n] = v[n].wrapping_add(m);
        z = v[n];
        q -= 1;
    }

    let mut out = Vec::with_capacity(v.len() * 4);
    for w in v {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out
}

fn bytes_to_u32_le(data: &[u8], append_len: bool) -> Vec<u32> {
    let mut out = Vec::with_capacity(data.len().div_ceil(4) + usize::from(append_len));
    for chunk in data.chunks(4) {
        let mut w = 0u32;
        for (i, &b) in chunk.iter().enumerate() {
            w |= (b as u32) << (i * 8);
        }
        out.push(w);
    }
    if append_len {
        out.push(data.len() as u32);
    }
    out
}

fn parse_jsonp(text: &str) -> Value {
    let t = text.trim();
    let body = if let (Some(o), Some(c)) = (t.find('('), t.rfind(')')) {
        if c > o {
            &t[o + 1..c]
        } else {
            t
        }
    } else {
        t
    };
    serde_json::from_str(body).unwrap_or_default()
}

fn extract_ac_id(portal_url: &str, html: &str) -> String {
    if let Ok(u) = url::Url::parse(portal_url) {
        for (k, v) in u.query_pairs() {
            if k.eq_ignore_ascii_case("ac_id") && !v.is_empty() {
                return v.into_owned();
            }
        }
    }
    if let Ok(re) = Regex::new(r#"ac_id["']?\s*[:=]\s*["']?(\d+)"#) {
        if let Some(cap) = re.captures(html) {
            return cap[1].to_string();
        }
    }
    "1".into()
}

pub async fn authenticate(
    cfg: &Config,
    portal_url: &str,
    page_html: &str,
    username: &str,
    password: &str,
    emit: &(dyn Fn(&str, &str) + Send + Sync),
) -> ProtocolOutcome {
    let parsed = match url::Url::parse(portal_url) {
        Ok(u) => u,
        Err(_) => {
            return ProtocolOutcome {
                ok: false,
                protocol: "Srun".into(),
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
    let ac_id = extract_ac_id(portal_url, page_html);
    let client = match build_http_client(cfg, cfg.request_timeout, cfg.tls_insecure_for(portal_url))
    {
        Ok(c) => c,
        Err(e) => {
            return ProtocolOutcome {
                ok: false,
                protocol: "Srun".into(),
                strategy: String::new(),
                reason: e,
                bad_credentials: false,
            };
        }
    };

    let cb = format!(
        "jQuery11240{}",
        rand::thread_rng().gen_range(100000..999999)
    );
    let challenge_url = format!("{origin}/cgi-bin/get_challenge");
    emit("深澜 Srun：正在获取 challenge 令牌…", "muted");

    let ch_resp = match client
        .get(&challenge_url)
        .query(&[
            ("callback", cb.as_str()),
            ("username", username),
            ("ip", ""),
        ])
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return ProtocolOutcome {
                ok: false,
                protocol: "Srun".into(),
                strategy: "srun:4k".into(),
                reason: format!("获取深澜 challenge 失败：{e}"),
                bad_credentials: false,
            };
        }
    };

    let ch_json = parse_jsonp(&ch_resp.text().await.unwrap_or_default());
    let token = ch_json
        .get("challenge")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let ip = ch_json
        .get("client_ip")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    if token.is_empty() {
        return ProtocolOutcome {
            ok: false,
            protocol: "Srun".into(),
            strategy: "srun:4k".into(),
            reason: "未从深澜服务端拿到 challenge 令牌".into(),
            bad_credentials: false,
        };
    }

    let info_json = serde_json::json!({
        "username": username,
        "password": password,
        "ip": ip,
        "acid": ac_id,
        "enc_ver": "srun_bx1",
    })
    .to_string();
    let info_enc = format!("{{SRBX1}}{}", srun_base64(&xencode(&info_json, &token)));
    let hmd5 = hmac_md5_hex(token.as_bytes(), password.as_bytes());
    let chk_src = format!(
        "{token}{username}{token}{hmd5}{token}{ac_id}{token}{ip}{token}200{token}1{token}{info_enc}"
    );
    let chksum = sha1_hex(chk_src.as_bytes());
    let md5_pwd = format!("{{MD5}}{hmd5}");

    let login_url = format!("{origin}/cgi-bin/srun_portal");
    emit("深澜 Srun：正在提交加密认证…", "muted");
    let login_resp = match client
        .get(&login_url)
        .query(&[
            ("callback", cb.as_str()),
            ("action", "login"),
            ("username", username),
            ("password", md5_pwd.as_str()),
            ("ac_id", ac_id.as_str()),
            ("ip", ip.as_str()),
            ("chksum", chksum.as_str()),
            ("info", info_enc.as_str()),
            ("n", "200"),
            ("type", "1"),
            ("os", "Windows 10"),
            ("name", "Windows"),
            ("double_stack", "0"),
        ])
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return ProtocolOutcome {
                ok: false,
                protocol: "Srun".into(),
                strategy: "srun:4k".into(),
                reason: format!("提交深澜登录请求失败：{e}"),
                bad_credentials: false,
            };
        }
    };

    let data = parse_jsonp(&login_resp.text().await.unwrap_or_default());
    let res_flag = data.get("res").and_then(|v| v.as_str()).unwrap_or("");
    let err_msg = data
        .get("ploy_msg")
        .or_else(|| data.get("error_msg"))
        .or_else(|| data.get("suc_msg"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    if res_flag.eq_ignore_ascii_case("ok")
        || data.get("ecode").and_then(|v| v.as_i64()) == Some(0)
        || err_msg.contains("online")
    {
        let verify = check_online(cfg, Some(4)).await;
        if verify.online {
            return ProtocolOutcome {
                ok: true,
                protocol: "Srun".into(),
                strategy: "srun:4k".into(),
                reason: if err_msg.is_empty() {
                    "深澜认证成功".into()
                } else {
                    err_msg
                },
                bad_credentials: false,
            };
        }
    }

    let low = err_msg.to_lowercase();
    let bad_cred = low.contains("password")
        || low.contains("userid")
        || err_msg.contains("密码")
        || err_msg.contains("账号")
        || err_msg.contains("不存在");

    ProtocolOutcome {
        ok: false,
        protocol: "Srun".into(),
        strategy: "srun:4k".into(),
        reason: if err_msg.is_empty() {
            "深澜认证未通过".into()
        } else {
            err_msg
        },
        bad_credentials: bad_cred,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn srun_xencode_and_base64_deterministic() {
        let enc = xencode("hello", "token123");
        assert!(!enc.is_empty());
        let b64 = srun_base64(&enc);
        assert_eq!(b64.len() % 4, 0);
    }
}
