//! 统一多协议 Captive Portal 认证引擎：
//! - `dispatcher`：门户探测、SSID 凭据隔离、多协议指纹分发与自定义接口提交
//! - `cache`：按 SSID 协议命中缓存快路径与认证结果持久化
//! - `generic_form`：通用 HTML 表单自动解析、同源主机白名单校验与提交

mod cache;
mod dispatcher;
mod generic_form;

pub use cache::record_result;
pub use dispatcher::{probe_portal, probe_portal_for_ssid, run_login, run_login_for_ssid};

use crate::drcom;
use crate::protocols;
use encoding_rs::GB18030;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct AuthResult {
    pub ok: bool,
    pub status: String,
    pub label: String,
    pub severity: String,
    pub reason: String,
    pub advice: String,
    pub strategy: String,
    pub protocol: String,
    pub portal_url: String,
    pub bad_credentials: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeResult {
    pub ok: bool,
    pub state: String,
    pub label: String,
    pub severity: String,
    pub detail: String,
    pub advice: String,
    pub url: String,
    pub portal_type: String,
    pub title: String,
}

pub(crate) fn decode_html(bytes: &[u8], content_type: &str) -> String {
    let ct = content_type.to_lowercase();
    if ct.contains("gbk") || ct.contains("gb2312") || ct.contains("gb18030") {
        let (cow, _, _) = GB18030.decode(bytes);
        return cow.into_owned();
    }
    if let Ok(utf8) = std::str::from_utf8(bytes) {
        return utf8.to_string();
    }
    let (cow, _, _) = GB18030.decode(bytes);
    cow.into_owned()
}

pub fn detect_protocol_label(portal_url: &str, html: &str) -> &'static str {
    if protocols::srun::looks_like_srun(portal_url, html) {
        "深澜 Srun"
    } else if protocols::ruijie::looks_like_ruijie(portal_url, html) {
        "锐捷 ePortal"
    } else if drcom::looks_like_drcom(portal_url, html) {
        "Dr.COM"
    } else if protocols::huawei::looks_like_huawei(portal_url, html) {
        "华为 Portal"
    } else if protocols::h3c::looks_like_h3c(portal_url, html) {
        "H3C Portal"
    } else if protocols::ikuai::looks_like_ikuai(portal_url, html) {
        "爱快 iKuai"
    } else if protocols::clickthrough::looks_like_clickthrough(html) {
        "公共 Wi-Fi"
    } else if html.to_lowercase().contains("<form") {
        "通用表单"
    } else {
        "网页认证"
    }
}

pub(super) fn host_allowed(target: &str, portal_url: &str, trusted_hosts: &[String]) -> bool {
    let target_host = match url::Url::parse(target) {
        Ok(u) if u.scheme() == "http" || u.scheme() == "https" => {
            u.host_str().unwrap_or("").to_lowercase()
        }
        _ => return false,
    };
    if target_host.is_empty() {
        return false;
    }
    if let Ok(pu) = url::Url::parse(portal_url) {
        if pu.host_str().unwrap_or("").to_lowercase() == target_host {
            return true;
        }
    }
    trusted_hosts.iter().any(|h| {
        let cleaned = h.trim().to_lowercase();
        if let Ok(u) = url::Url::parse(&cleaned) {
            u.host_str().unwrap_or("") == target_host
        } else {
            cleaned.split(':').next().unwrap_or("") == target_host
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, NetworkProfile};

    #[test]
    fn protocol_fingerprint_disambiguation() {
        assert_eq!(
            detect_protocol_label("http://10.0.0.1/srun_portal_pc?ac_id=1", "<html></html>"),
            "深澜 Srun"
        );
        assert_eq!(
            detect_protocol_label(
                "http://10.0.0.1/eportal/index.jsp?wlanuserip=1.2.3.4",
                "<script>publicKeyModulus</script>"
            ),
            "锐捷 ePortal"
        );
        assert_eq!(
            detect_protocol_label(
                "http://10.0.0.1/eportal/portal/login",
                "<title>Dr.COMWebLoginID_0</title>"
            ),
            "Dr.COM"
        );
        assert_eq!(
            detect_protocol_label(
                "http://wifi.hotel.local/splash",
                "<form action='/agree' method='post'><button>免费上网</button></form>"
            ),
            "公共 Wi-Fi"
        );
        assert_eq!(
            detect_protocol_label(
                "http://10.1.1.1/portal/login.jsp?wlanuserip=10.1.1.9",
                "<html><title>Huawei Agile Controller</title></html>"
            ),
            "华为 Portal"
        );
        assert_eq!(
            detect_protocol_label(
                "http://10.1.1.1/portal/logon.cgi",
                "<html><input name='PtUser'></html>"
            ),
            "H3C Portal"
        );
        assert_eq!(
            detect_protocol_label(
                "http://10.1.1.1/Action/webauth-up",
                "<html><title>爱快认证</title></html>"
            ),
            "爱快 iKuai"
        );
    }

    #[test]
    fn per_ssid_profile_isolation_prevents_credential_leak() {
        let mut cfg = Config::default();
        cfg.wifi_ssid = "Campus-5G".into();
        cfg.username = "20240001".into();
        cfg.password_enc = "dpapi:secret".into();
        cfg.upsert_profile(
            "Office-WiFi",
            NetworkProfile {
                username: "alice".into(),
                password_enc: "dpapi:office".into(),
                ..Default::default()
            },
        );

        // 匹配各自专属档案
        assert_eq!(cfg.profile_for("Campus-5G").unwrap().username, "20240001");
        assert_eq!(cfg.profile_for("Office-WiFi").unwrap().username, "alice");
        // 连接到陌生公共 Wi-Fi 时绝不返回其它网络的凭据！
        assert!(cfg.profile_for("Starbucks Free WiFi").is_none());
    }
}
