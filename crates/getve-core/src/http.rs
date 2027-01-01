use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use futures_util::StreamExt;
use reqwest::header::{
    CONTENT_DISPOSITION, ETAG, HeaderMap, HeaderName, HeaderValue, LAST_MODIFIED, LOCATION, RANGE,
    USER_AGENT,
};
use reqwest::{Client, Method, Response, StatusCode, redirect};
use tokio::io::AsyncWriteExt;
use url::Url;

use crate::error::{GetVeError, Result};

const DEFAULT_USER_AGENT: &str = concat!("getve/", env!("CARGO_PKG_VERSION"));
const MAX_REDIRECTS: usize = 10;

/// Maximum response size for HTML pages and JSON manifests/APIs (16 MiB).
pub const MAX_HTML_OR_JSON_BYTES: usize = 16 * 1024 * 1024;
/// Maximum response size for remote checksum manifests (1 MiB).
pub const MAX_CHECKSUM_BYTES: usize = 1024 * 1024;
/// Maximum response size for downloaded package artifacts (2 GiB).
pub const MAX_ARTIFACT_BYTES: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct HttpBytesResponse {
    pub final_url: Url,
    pub status: StatusCode,
    pub bytes: Vec<u8>,
    pub redirect_trace: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct HttpTextResponse {
    pub final_url: Url,
    pub status: StatusCode,
    pub body: String,
    pub redirect_trace: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct HttpJsonResponse {
    pub final_url: Url,
    pub status: StatusCode,
    pub value: serde_json::Value,
    pub redirect_trace: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ProbeResponse {
    pub final_url: Url,
    pub status: StatusCode,
    pub content_disposition: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub redirect_trace: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DownloadResponse {
    pub final_url: Url,
    pub bytes_written: u64,
    pub content_disposition: Option<String>,
    pub redirect_trace: Vec<String>,
}

/// HTTP client that strictly enforces HTTPS-only (by default), `allowed_domains`
/// across the initial URL and every redirect hop, and strips `custom_headers`
/// whenever a redirect crosses to a different origin.
#[derive(Debug, Clone)]
pub struct PinnedHttpClient {
    allowed_domains: Vec<String>,
    follow_redirects: bool,
    custom_headers: HeaderMap,
    connect_timeout: Duration,
    request_timeout: Duration,
    https_only: bool,
}

impl PinnedHttpClient {
    pub fn new(
        allowed_domains: &[String],
        follow_redirects: bool,
        custom_headers: &BTreeMap<String, String>,
    ) -> Result<Self> {
        Self::new_inner(allowed_domains, follow_redirects, custom_headers, true)
    }

    #[cfg(test)]
    pub(crate) fn new_insecure_for_tests(
        allowed_domains: &[String],
        follow_redirects: bool,
        custom_headers: &BTreeMap<String, String>,
    ) -> Result<Self> {
        Self::new_inner(allowed_domains, follow_redirects, custom_headers, false)
    }

    fn new_inner(
        allowed_domains: &[String],
        follow_redirects: bool,
        custom_headers: &BTreeMap<String, String>,
        https_only: bool,
    ) -> Result<Self> {
        let normalized_domains: Vec<String> = allowed_domains
            .iter()
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();

        if normalized_domains.is_empty() {
            return Err(GetVeError::ConfigInvalid(
                "allowed_domains must contain at least one host".to_string(),
            ));
        }

        let mut parsed_custom = HeaderMap::new();
        for (k, v) in custom_headers {
            let name =
                HeaderName::from_bytes(k.as_bytes()).map_err(|e| GetVeError::InvalidHeader {
                    name: k.clone(),
                    reason: e.to_string(),
                })?;
            let value = HeaderValue::from_str(v).map_err(|e| GetVeError::InvalidHeader {
                name: k.clone(),
                reason: e.to_string(),
            })?;
            parsed_custom.insert(name, value);
        }

        Ok(Self {
            allowed_domains: normalized_domains,
            follow_redirects,
            custom_headers: parsed_custom,
            connect_timeout: Duration::from_secs(20),
            request_timeout: Duration::from_secs(120),
            https_only,
        })
    }

    pub fn with_timeouts(mut self, connect_timeout: Duration, request_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self.request_timeout = request_timeout;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_https_only(mut self, https_only: bool) -> Self {
        self.https_only = https_only;
        self
    }

    pub fn allowed_domains(&self) -> &[String] {
        &self.allowed_domains
    }

    pub fn is_https_only(&self) -> bool {
        self.https_only
    }

    pub fn validate_url_host(&self, url: &Url) -> Result<()> {
        if self.https_only && url.scheme() != "https" {
            return Err(GetVeError::ConfigInvalid(format!(
                "HTTPS-only client refused non-HTTPS URL '{url}'"
            )));
        }
        let host = url
            .host_str()
            .ok_or_else(|| GetVeError::ConfigInvalid(format!("URL '{url}' has no host")))?
            .to_ascii_lowercase();

        if !self.allowed_domains.iter().any(|allowed| allowed == &host) {
            return Err(GetVeError::DomainPinViolation {
                host,
                allowed: self.allowed_domains.clone(),
            });
        }
        Ok(())
    }

    fn build_no_redirect_client(&self) -> Result<Client> {
        let mut default_headers = HeaderMap::new();
        default_headers.insert(USER_AGENT, HeaderValue::from_static(DEFAULT_USER_AGENT));
        #[allow(unused_mut)]
        let mut builder = Client::builder()
            .default_headers(default_headers)
            .redirect(redirect::Policy::none())
            .connect_timeout(self.connect_timeout)
            .timeout(self.request_timeout);

        // In unit tests against local loopback mock servers, bypass any inherited
        // HTTP_PROXY/HTTPS_PROXY environment variables so 127.0.0.1 traffic stays local.
        #[cfg(test)]
        if self.allowed_domains.iter().all(|d| is_loopback_host(d)) {
            builder = builder.no_proxy();
        }

        // Debug/test-only CA trust hook for loopback TLS integration tests.
        // Compiled out completely in release builds, and strictly restricted to
        // loopback-only `allowed_domains` so it can never trust a custom CA for
        // external hosts. Never disables certificate verification or HTTPS-only.
        #[cfg(debug_assertions)]
        if let Some(ca_path) = std::env::var_os("GETVE_TEST_CA_CERT")
            && !ca_path.is_empty()
            && self.allowed_domains.iter().all(|d| is_loopback_host(d))
        {
            let pem = std::fs::read(&ca_path).map_err(|e| {
                GetVeError::ConfigInvalid(format!(
                    "failed to read GETVE_TEST_CA_CERT '{}': {e}",
                    Path::new(&ca_path).display()
                ))
            })?;
            let cert = reqwest::Certificate::from_pem(&pem).map_err(|e| {
                GetVeError::ConfigInvalid(format!("invalid PEM in GETVE_TEST_CA_CERT: {e}"))
            })?;
            builder = builder.add_root_certificate(cert);
        }

        Ok(builder.build()?)
    }

    /// Sends a request while manually following redirects so that:
    /// - `https_only` and `allowed_domains` are checked on every hop,
    /// - `follow_redirects = false` rejects any redirect immediately, and
    /// - `custom_headers` are only attached when the hop matches the initial origin.
    async fn send_with_redirects(
        &self,
        mut method: Method,
        initial_url: &Url,
        range_bytes_zero: bool,
    ) -> Result<(Response, Url, Vec<String>)> {
        self.validate_url_host(initial_url)?;
        let client = self.build_no_redirect_client()?;
        let initial_host = origin_key(initial_url);
        let mut current_url = initial_url.clone();
        let mut redirect_trace = vec![current_url.to_string()];

        for hops in 0..=MAX_REDIRECTS {
            let mut req = client.request(method.clone(), current_url.clone());
            // F9: only forward custom_headers when the request origin matches the initial URL.
            if origin_key(&current_url) == initial_host {
                for (name, value) in &self.custom_headers {
                    req = req.header(name, value);
                }
            }
            if range_bytes_zero {
                req = req.header(RANGE, "bytes=0-0");
            }

            let resp = req.send().await?;
            let status = resp.status();
            if is_redirect_status(status) {
                let Some(loc_val) = resp.headers().get(LOCATION) else {
                    return Ok((resp, current_url, redirect_trace));
                };
                let loc_str = loc_val.to_str().map_err(|_| {
                    GetVeError::ConfigInvalid(format!(
                        "redirect from '{current_url}' contained non-UTF-8 Location header"
                    ))
                })?;
                let next_url = current_url.join(loc_str)?;
                redirect_trace.push(next_url.to_string());

                if !self.follow_redirects {
                    return Err(GetVeError::RedirectDisallowed {
                        target: next_url.to_string(),
                    });
                }
                if hops >= MAX_REDIRECTS {
                    return Err(GetVeError::ConfigInvalid(format!(
                        "too many redirects (exceeded {MAX_REDIRECTS}) starting from '{initial_url}'"
                    )));
                }
                // Enforce HTTPS-only and allowed_domains before following.
                self.validate_url_host(&next_url)?;

                if status == StatusCode::SEE_OTHER && method != Method::HEAD {
                    method = Method::GET;
                }
                current_url = next_url;
                continue;
            }

            self.validate_url_host(&current_url)?;
            return Ok((resp, current_url, redirect_trace));
        }

        Err(GetVeError::ConfigInvalid(format!(
            "too many redirects (exceeded {MAX_REDIRECTS}) starting from '{initial_url}'"
        )))
    }

    pub async fn get_text(&self, url: &Url) -> Result<HttpTextResponse> {
        self.get_text_limited(url, MAX_HTML_OR_JSON_BYTES).await
    }

    /// Fetches raw response bytes while enforcing an upper bound on response size in bytes.
    pub async fn get_bytes_limited(
        &self,
        url: &Url,
        max_bytes: usize,
    ) -> Result<HttpBytesResponse> {
        let (resp, final_url, redirect_trace) =
            self.send_with_redirects(Method::GET, url, false).await?;
        let status = resp.status();
        let resp = resp.error_for_status()?;

        if let Some(len) = resp.content_length()
            && len > max_bytes as u64
        {
            return Err(GetVeError::ConfigInvalid(format!(
                "response from '{final_url}' exceeds maximum allowed size of {max_bytes} bytes"
            )));
        }

        let mut stream = resp.bytes_stream();
        let mut buf = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(GetVeError::ConfigInvalid(format!(
                    "response from '{final_url}' exceeds maximum allowed size of {max_bytes} bytes"
                )));
            }
            buf.extend_from_slice(&chunk);
        }

        Ok(HttpBytesResponse {
            final_url,
            status,
            bytes: buf,
            redirect_trace,
        })
    }

    /// Fetches text content while enforcing an upper bound on response size in bytes.
    pub async fn get_text_limited(&self, url: &Url, max_bytes: usize) -> Result<HttpTextResponse> {
        let resp = self.get_bytes_limited(url, max_bytes).await?;
        let body = String::from_utf8(resp.bytes).map_err(|e| {
            GetVeError::ConfigInvalid(format!(
                "response from '{}' is not valid UTF-8: {e}",
                resp.final_url
            ))
        })?;

        Ok(HttpTextResponse {
            final_url: resp.final_url,
            status: resp.status,
            body,
            redirect_trace: resp.redirect_trace,
        })
    }

    pub async fn get_json(&self, url: &Url) -> Result<HttpJsonResponse> {
        let resp = self.get_text_limited(url, MAX_HTML_OR_JSON_BYTES).await?;
        let value: serde_json::Value = serde_json::from_str(&resp.body)?;
        Ok(HttpJsonResponse {
            final_url: resp.final_url,
            status: resp.status,
            value,
            redirect_trace: resp.redirect_trace,
        })
    }

    pub async fn probe_metadata(&self, url: &Url) -> Result<ProbeResponse> {
        let (head_resp, head_url, head_trace) =
            self.send_with_redirects(Method::HEAD, url, false).await?;

        let (resp, final_url, redirect_trace) = if head_resp.status()
            == StatusCode::METHOD_NOT_ALLOWED
            || head_resp.status() == StatusCode::NOT_IMPLEMENTED
        {
            self.send_with_redirects(Method::GET, url, true).await?
        } else {
            (head_resp, head_url, head_trace)
        };

        let status = resp.status();
        let resp = resp.error_for_status()?;
        let headers = resp.headers().clone();

        Ok(ProbeResponse {
            final_url,
            status,
            content_disposition: header_str(&headers, CONTENT_DISPOSITION),
            etag: header_str(&headers, ETAG),
            last_modified: header_str(&headers, LAST_MODIFIED),
            redirect_trace,
        })
    }

    pub async fn download_to_file(&self, url: &Url, dest: &Path) -> Result<DownloadResponse> {
        self.download_to_file_limited(url, dest, MAX_ARTIFACT_BYTES)
            .await
    }

    pub(crate) async fn download_to_file_limited(
        &self,
        url: &Url,
        dest: &Path,
        max_bytes: u64,
    ) -> Result<DownloadResponse> {
        let (resp, final_url, redirect_trace) =
            self.send_with_redirects(Method::GET, url, false).await?;
        let resp = resp.error_for_status()?;
        let content_disposition = header_str(resp.headers(), CONTENT_DISPOSITION);

        if let Some(len) = resp.content_length()
            && len > max_bytes
        {
            return Err(GetVeError::ConfigInvalid(format!(
                "download from '{final_url}' exceeds maximum allowed size of {max_bytes} bytes"
            )));
        }

        if let Some(parent) = dest.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let mut file = tokio::fs::File::create(dest).await?;
        let mut stream = resp.bytes_stream();
        let mut bytes_written = 0u64;

        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            let next_total = bytes_written.saturating_add(chunk.len() as u64);
            if next_total > max_bytes {
                drop(file);
                let _ = tokio::fs::remove_file(dest).await;
                return Err(GetVeError::ConfigInvalid(format!(
                    "download from '{final_url}' exceeds maximum allowed size of {max_bytes} bytes"
                )));
            }
            file.write_all(&chunk).await?;
            bytes_written = next_total;
        }
        file.flush().await?;

        Ok(DownloadResponse {
            final_url,
            bytes_written,
            content_disposition,
            redirect_trace,
        })
    }
}

#[cfg(any(test, debug_assertions))]
fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]")
}

fn origin_key(url: &Url) -> (String, String, Option<u16>) {
    (
        url.scheme().to_ascii_lowercase(),
        url.host_str().unwrap_or_default().to_ascii_lowercase(),
        url.port_or_known_default(),
    )
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn header_str(headers: &HeaderMap, name: HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

/// Extracts a filename from a `Content-Disposition` header if present.
pub fn filename_from_content_disposition(header: &str) -> Option<String> {
    for part in header.split(';') {
        let trimmed = part.trim();
        if let Some(rest) = trimmed
            .strip_prefix("filename*=")
            .or_else(|| trimmed.strip_prefix("FILENAME*="))
        {
            let value = rest.trim().trim_matches('"');
            let decoded = value
                .split("''")
                .nth(1)
                .unwrap_or(value)
                .replace("%20", " ");
            let clean = sanitize_filename(&decoded);
            if !clean.is_empty() {
                return Some(clean);
            }
        }
        if let Some(rest) = trimmed
            .strip_prefix("filename=")
            .or_else(|| trimmed.strip_prefix("FILENAME="))
        {
            let value = rest.trim().trim_matches('"');
            let clean = sanitize_filename(value);
            if !clean.is_empty() {
                return Some(clean);
            }
        }
    }
    None
}

/// Extracts a safe basename from a URL path.
pub fn filename_from_url(url: &Url) -> Option<String> {
    url.path_segments()
        .and_then(|mut segments| segments.next_back())
        .map(sanitize_filename)
        .filter(|s| !s.is_empty())
}

fn is_unsafe_filename_char(c: char) -> bool {
    c.is_control()
        || c == '/'
        || c == '\\'
        || matches!(
            c,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

pub fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw).trim();
    base.chars()
        .filter(|c| !is_unsafe_filename_char(*c))
        .collect::<String>()
        .trim_start_matches('.')
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::test_support::{MockResponse, MockServer};

    #[tokio::test]
    async fn follows_redirect_within_allowed_domains() {
        let server = MockServer::start(|req| match req.path.as_str() {
            "/start" => MockResponse::redirect("/final"),
            "/final" => MockResponse::text(200, "hello world"),
            _ => MockResponse::text(404, "not found"),
        })
        .await;

        let client = PinnedHttpClient::new_insecure_for_tests(
            &["127.0.0.1".to_string()],
            true,
            &BTreeMap::new(),
        )
        .unwrap();
        let resp = client
            .get_text(&Url::parse(&server.url("/start")).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.body, "hello world");
        assert_eq!(resp.final_url.path(), "/final");
        assert_eq!(resp.redirect_trace.len(), 2);
    }

    #[tokio::test]
    async fn blocks_redirect_to_unapproved_domain() {
        let evil = MockServer::start(|_| MockResponse::text(200, "evil payload")).await;
        let evil_url = format!("http://localhost:{}/payload", evil.port());
        let good = MockServer::start(move |_| MockResponse::redirect(&evil_url)).await;

        // Only 127.0.0.1 is allowed; redirecting to localhost must abort immediately.
        let client = PinnedHttpClient::new_insecure_for_tests(
            &["127.0.0.1".to_string()],
            true,
            &BTreeMap::new(),
        )
        .unwrap();
        let err = client
            .get_text(&Url::parse(&good.url("/download")).unwrap())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            GetVeError::DomainPinViolation { ref host, .. } if host == "localhost"
        ));
    }

    #[tokio::test]
    async fn enforces_follow_redirects_false() {
        let server = MockServer::start(|_| MockResponse::redirect("/next")).await;
        let client = PinnedHttpClient::new_insecure_for_tests(
            &["127.0.0.1".to_string()],
            false,
            &BTreeMap::new(),
        )
        .unwrap();
        let err = client
            .get_text(&Url::parse(&server.url("/start")).unwrap())
            .await
            .unwrap_err();
        assert!(matches!(err, GetVeError::RedirectDisallowed { .. }));
    }

    #[tokio::test]
    async fn sends_custom_headers_and_streams_download() {
        let server = MockServer::start(|req| {
            let token = req
                .headers
                .get("x-test-token")
                .map(String::as_str)
                .unwrap_or("");
            if token != "secret-123" {
                return MockResponse::text(403, "missing header");
            }
            MockResponse::bytes(200, b"binary-content".to_vec()).with_header(
                "Content-Disposition",
                "attachment; filename=\"demo-1.0.rpm\"",
            )
        })
        .await;

        let mut headers = BTreeMap::new();
        headers.insert("X-Test-Token".to_string(), "secret-123".to_string());
        let client =
            PinnedHttpClient::new_insecure_for_tests(&["127.0.0.1".to_string()], true, &headers)
                .unwrap();

        let tmp = TempDir::new().unwrap();
        let dest = tmp.path().join("file.bin");
        let dl = client
            .download_to_file(&Url::parse(&server.url("/pkg")).unwrap(), &dest)
            .await
            .unwrap();
        assert_eq!(dl.bytes_written, 14);
        assert_eq!(
            filename_from_content_disposition(dl.content_disposition.as_deref().unwrap()),
            Some("demo-1.0.rpm".to_string())
        );
        assert_eq!(std::fs::read(&dest).unwrap(), b"binary-content");
    }

    #[tokio::test]
    async fn get_text_limited_enforces_byte_cap() {
        let payload = "a".repeat(256);
        let payload_clone = payload.clone();
        let server =
            MockServer::start(move |_| MockResponse::text(200, payload_clone.clone())).await;

        let client = PinnedHttpClient::new_insecure_for_tests(
            &["127.0.0.1".to_string()],
            true,
            &BTreeMap::new(),
        )
        .unwrap();
        let url = Url::parse(&server.url("/data")).unwrap();

        let ok = client.get_text_limited(&url, 256).await.unwrap();
        assert_eq!(ok.body.len(), 256);

        let err = client.get_text_limited(&url, 255).await.unwrap_err();
        assert!(matches!(err, GetVeError::ConfigInvalid(ref msg) if msg.contains("255")));
    }

    #[test]
    fn defaults_to_https_only_and_rejects_http_urls() {
        let client =
            PinnedHttpClient::new(&["example.org".to_string()], true, &BTreeMap::new()).unwrap();
        assert!(client.is_https_only());
        assert!(
            client
                .validate_url_host(&Url::parse("https://example.org/file").unwrap())
                .is_ok()
        );
        let err = client
            .validate_url_host(&Url::parse("http://example.org/file").unwrap())
            .unwrap_err();
        assert!(matches!(err, GetVeError::ConfigInvalid(ref msg) if msg.contains("HTTPS-only")));
    }

    #[tokio::test]
    async fn strips_custom_headers_on_cross_host_redirect_and_keeps_on_same_origin() {
        use std::sync::{Arc, Mutex};

        let target_seen_token = Arc::new(Mutex::new(None::<String>));
        let target_slot = Arc::clone(&target_seen_token);
        let target = MockServer::start(move |req| {
            *target_slot.lock().unwrap() = req.headers.get("authorization").cloned();
            MockResponse::text(200, "target-ok")
        })
        .await;

        let initial_seen_token = Arc::new(Mutex::new(None::<String>));
        let init_slot = Arc::clone(&initial_seen_token);
        let cross_host_url = format!("http://localhost:{}/final", target.port());
        let origin = MockServer::start(move |req| {
            if req.path == "/same-a" {
                return MockResponse::redirect("/same-b");
            }
            if req.path == "/same-b" {
                *init_slot.lock().unwrap() = req.headers.get("authorization").cloned();
                return MockResponse::text(200, "same-ok");
            }
            MockResponse::redirect(&cross_host_url)
        })
        .await;

        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_string(), "Bearer top-secret".to_string());
        let client = PinnedHttpClient::new_insecure_for_tests(
            &["127.0.0.1".to_string(), "localhost".to_string()],
            true,
            &headers,
        )
        .unwrap();

        // Same-origin redirect preserves custom header.
        let same_resp = client
            .get_text(&Url::parse(&origin.url("/same-a")).unwrap())
            .await
            .unwrap();
        assert_eq!(same_resp.body, "same-ok");
        assert_eq!(
            initial_seen_token.lock().unwrap().as_deref(),
            Some("Bearer top-secret")
        );

        // Cross-host redirect (127.0.0.1 -> localhost) MUST strip custom header.
        let cross_resp = client
            .get_text(&Url::parse(&origin.url("/cross")).unwrap())
            .await
            .unwrap();
        assert_eq!(cross_resp.body, "target-ok");
        assert_eq!(target_seen_token.lock().unwrap().as_deref(), None);
    }

    #[tokio::test]
    async fn download_to_file_limited_enforces_byte_cap_and_cleans_up() {
        let payload = vec![b'x'; 512];
        let server = MockServer::start(move |_| MockResponse::bytes(200, payload.clone())).await;
        let client = PinnedHttpClient::new_insecure_for_tests(
            &["127.0.0.1".to_string()],
            true,
            &BTreeMap::new(),
        )
        .unwrap();
        let tmp = TempDir::new().unwrap();
        let dest = tmp.path().join("big.bin");
        let err = client
            .download_to_file_limited(&Url::parse(&server.url("/big")).unwrap(), &dest, 100)
            .await
            .unwrap_err();
        assert!(matches!(err, GetVeError::ConfigInvalid(ref msg) if msg.contains("100")));
        assert!(!dest.exists());
    }

    #[test]
    fn sanitize_filename_strips_unicode_bidi_and_format_chars() {
        let tricky = "app-\u{202E}gpj.AppImage\u{200E}\u{200F}\u{202A}\u{2066}\u{2069}\u{FEFF}";
        let clean = sanitize_filename(tricky);
        assert_eq!(clean, "app-gpj.AppImage");
        for ch in [
            '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
            '\u{2068}', '\u{2069}', '\u{200E}', '\u{200F}', '\u{FEFF}',
        ] {
            assert!(!clean.contains(ch));
        }
    }
}
