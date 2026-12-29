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

pub(crate) struct PortalPage {
    pub url: String,
    pub html: String,
    pub client: reqwest::Client,
}

pub(crate) struct PortalHop<'a> {
    pub url: &'a str,
    pub status: u16,
    pub headers: &'a reqwest::header::HeaderMap,
    pub redirect: Option<(&'static str, &'a str)>,
}

/// 判断门户读取错误是否属于需要人工处理的 HTTP 认证状态码（401 / 511）。
pub(crate) fn is_auth_http_status_error(reason: &str) -> bool {
    reason.starts_with("认证页返回 HTTP 401") || reason.starts_with("认证页返回 HTTP 511")
}

const PORTAL_UNREACHABLE: &str = "暂时无法连接认证页，请检查 Wi-Fi 后重试。";

/// 只跟随页面读取的跳转。每一跳按实际目标重新应用 TLS 策略，不自动重发登录请求。
pub(crate) async fn fetch_portal(
    cfg: &crate::config::Config,
    start: &str,
    mut on_hop: impl FnMut(PortalHop<'_>),
) -> Result<PortalPage, String> {
    use crate::checker::{
        build_http_client, extract_html_redirect, has_login_form, resolve_http_redirect,
    };
    use reqwest::header::{CONTENT_TYPE, LOCATION};

    let mut url = start.to_owned();
    let mut visited = std::collections::HashSet::new();
    for _ in 0..6 {
        if !visited.insert(url.clone()) {
            return Err("认证页发生循环跳转".into());
        }
        let client = build_http_client(cfg, cfg.request_timeout, cfg.tls_insecure_for(&url))?;
        let mut response = client.get(&url).send().await.map_err(|e| {
            if e.is_connect() || e.is_timeout() {
                PORTAL_UNREACHABLE.to_owned()
            } else {
                e.to_string()
            }
        })?;
        let status = response.status();
        let headers = std::mem::take(response.headers_mut());
        let ct = headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let bytes = response.bytes().await.map_err(|e| e.to_string())?;
        let html = decode_html(&bytes, ct);
        let next = if status.is_redirection() {
            headers
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| resolve_http_redirect(v, &url))
                .map(|next| ("http-3xx", next))
        } else if status.is_success() && !has_login_form(&html) {
            extract_html_redirect(&html, &url)
        } else {
            None
        };
        on_hop(PortalHop {
            url: &url,
            status: status.as_u16(),
            headers: &headers,
            redirect: next.as_ref().map(|(kind, value)| (*kind, value.as_str())),
        });
        if let Some((_, target)) = next {
            url = target;
        } else if status.is_success() {
            return Ok(PortalPage { url, html, client });
        } else {
            return Err(format!("认证页返回 HTTP {status}"));
        }
    }
    Err("认证页跳转次数过多".into())
}

pub(crate) fn extract_title(html: &str) -> String {
    static TITLE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    TITLE
        .get_or_init(|| regex::Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap())
        .captures(html)
        .map(|c| c[1].trim().to_string())
        .unwrap_or_default()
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

    #[tokio::test]
    async fn follows_relative_portal_redirects_and_stops_on_loops() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            for (path, response) in [
                ("/start", "302 Found\r\nLocation: /bridge\r\n\r\n"),
                ("/bridge", "302 Found\r\nLocation: landing\r\n\r\n"),
                (
                    "/landing",
                    "200 OK\r\n\r\n<title>Campus</title><form></form>",
                ),
                ("/loop", "302 Found\r\nLocation: /loop\r\n\r\n"),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut lines = BufReader::new(&stream).lines().map(Result::unwrap);
                assert_eq!(lines.next().unwrap(), format!("GET {path} HTTP/1.1"));
                for line in lines {
                    if line.is_empty() {
                        break;
                    }
                }
                write!(stream, "HTTP/1.1 {response}").unwrap();
            }
        });
        let cfg = Config::default();
        let mut hops = Vec::new();
        let page = fetch_portal(&cfg, &format!("{origin}/start"), |hop| {
            hops.push(hop.status)
        })
        .await
        .unwrap();
        assert_eq!(hops, [302, 302, 200]);
        assert_eq!(page.url, format!("{origin}/landing"));
        assert_eq!(extract_title(&page.html), "Campus");
        let loop_result = fetch_portal(&cfg, &format!("{origin}/loop"), |_| {}).await;
        assert!(matches!(loop_result, Err(e) if e.contains("循环跳转")));
        server.join().unwrap();
    }

    #[tokio::test]
    async fn login_form_beats_callback_button_and_delayed_refresh_redirects() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            for (path, response) in [
                (
                    "/callback",
                    "200 OK\r\nContent-Type: text/html\r\n\r\n<title>Login</title><form action='/login'><input name='u'><input type='password' name='p'></form><script>function onOk(){location.href='/welcome';}</script>",
                ),
                (
                    "/click",
                    "200 OK\r\nContent-Type: text/html\r\n\r\n<title>Login</title><form action='/login'><input name='u'><input type='password' name='p'></form><button onclick=\"location.href='/help'\">Help</button>",
                ),
                (
                    "/delayed",
                    "200 OK\r\nContent-Type: text/html\r\n\r\n<meta http-equiv='refresh' content='900; url=/delayed'><title>Login</title><form action='/login'><input name='u'><input type='password' name='p'></form>",
                ),
                (
                    "/js-only",
                    "200 OK\r\nContent-Type: text/html\r\n\r\n<script>location.href='/real';</script>",
                ),
                (
                    "/real",
                    "200 OK\r\nContent-Type: text/html\r\n\r\n<title>Real</title><form action='/login'><input name='u'><input type='password' name='p'></form>",
                ),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut lines = BufReader::new(&stream).lines().map(Result::unwrap);
                assert_eq!(lines.next().unwrap(), format!("GET {path} HTTP/1.1"));
                for line in lines {
                    if line.is_empty() {
                        break;
                    }
                }
                write!(stream, "HTTP/1.1 {response}").unwrap();
            }
        });
        let cfg = Config::default();
        for path in ["/callback", "/click", "/delayed"] {
            let page = fetch_portal(&cfg, &format!("{origin}{path}"), |_| {})
                .await
                .unwrap();
            assert_eq!(page.url, format!("{origin}{path}"));
            assert_eq!(extract_title(&page.html), "Login");
        }
        let js_page = fetch_portal(&cfg, &format!("{origin}/js-only"), |_| {})
            .await
            .unwrap();
        assert_eq!(js_page.url, format!("{origin}/real"));
        assert_eq!(extract_title(&js_page.html), "Real");
        assert!(is_auth_http_status_error(
            "认证页返回 HTTP 401 Unauthorized"
        ));
        assert!(is_auth_http_status_error(
            "认证页返回 HTTP 511 Network Authentication Required"
        ));
        assert!(!is_auth_http_status_error(
            "认证页返回 HTTP 405 Method Not Allowed"
        ));
        server.join().unwrap();
    }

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
        let mut cfg = Config {
            wifi_ssid: "Campus-5G".into(),
            username: "20240001".into(),
            password_enc: "dpapi:secret".into(),
            ..Config::default()
        };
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
        assert!(cfg.profile_for("").is_none());
        cfg.wifi_ssid.clear();
        assert!(cfg.profile_for("Starbucks Free WiFi").is_none());
        assert!(cfg.profile_for("").is_none());
    }
}
