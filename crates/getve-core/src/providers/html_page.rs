use regex::Regex;
use scraper::{Html, Selector};
use url::Url;

use crate::config::AppConfig;
use crate::error::{GetVeError, Result};
use crate::http::{MAX_HTML_OR_JSON_BYTES, PinnedHttpClient, filename_from_url};
use crate::providers::{
    DiscoveryResult, ReleaseCandidate, extract_regex_capture, resolve_checksum_template,
};
use crate::version::sort_candidates;

pub async fn discover(app: &AppConfig, client: &PinnedHttpClient) -> Result<DiscoveryResult> {
    let source_url = Url::parse(&app.source_url)?;
    let resp = client
        .get_text_limited(&source_url, MAX_HTML_OR_JSON_BYTES)
        .await?;
    let document = Html::parse_document(&resp.body);

    let page_version = extract_page_version(app, &document)?;

    let link_selector_str = app
        .discovery
        .link_css_selector
        .as_deref()
        .unwrap_or("a[href]");
    let link_selector =
        Selector::parse(link_selector_str).map_err(|err| GetVeError::CssSelectorInvalid {
            selector: link_selector_str.to_string(),
            reason: format!("{err:?}"),
        })?;

    let link_regex = match app.discovery.link_regex.as_deref() {
        Some(pattern) => Some(
            Regex::new(pattern).map_err(|source| GetVeError::RegexInvalid {
                pattern: pattern.to_string(),
                source,
            })?,
        ),
        None => None,
    };

    let mut candidates = Vec::new();
    let mut notes = Vec::new();

    for element in document.select(&link_selector) {
        let Some(raw_href) = element.value().attr("href") else {
            continue;
        };
        let Ok(resolved_url) = resp.final_url.join(raw_href.trim()) else {
            continue;
        };
        if !matches!(resolved_url.scheme(), "http" | "https") {
            continue;
        }

        let mut link_capture_version = None;
        if let Some(re) = &link_regex {
            let caps = re
                .captures(resolved_url.as_str())
                .or_else(|| re.captures(raw_href.trim()));
            let Some(caps) = caps else {
                continue;
            };
            link_capture_version = caps
                .get(app.discovery.version_capture_group)
                .map(|m| m.as_str().trim().to_string())
                .filter(|s| !s.is_empty());
        }

        let link_text: String = element.text().collect::<Vec<_>>().join(" ");
        let version = if let Some(v) = &page_version {
            Some(v.clone())
        } else if let Some(v_pattern) = app.discovery.version_regex.as_deref() {
            extract_regex_capture(
                v_pattern,
                resolved_url.as_str(),
                app.discovery.version_capture_group,
            )?
            .or(extract_regex_capture(
                v_pattern,
                raw_href.trim(),
                app.discovery.version_capture_group,
            )?)
            .or(extract_regex_capture(
                v_pattern,
                link_text.trim(),
                app.discovery.version_capture_group,
            )?)
        } else {
            link_capture_version
        };

        let Some(version) = version else {
            notes.push(format!(
                "skipped link '{}' (could not extract version)",
                resolved_url
            ));
            continue;
        };

        let filename = filename_from_url(&resolved_url);
        let expected_checksum =
            resolve_checksum_template(app, &resolved_url, &version, filename.as_deref())?;

        candidates.push(ReleaseCandidate {
            version,
            download_url: resolved_url,
            filename,
            expected_checksum,
            release_notes: None,
        });
    }

    let candidates_evaluated = candidates.len();
    if candidates.is_empty() {
        return Err(GetVeError::ExtractionFailed {
            provider: "html_page",
            reason: format!(
                "no matching links found using selector '{}'{}",
                link_selector_str,
                app.discovery
                    .link_regex
                    .as_deref()
                    .map(|r| format!(" and link_regex '{r}'"))
                    .unwrap_or_default()
            ),
        });
    }

    sort_candidates(&mut candidates, app.discovery.sort_by, |c| &c.version);
    let selected = candidates.remove(0);

    Ok(DiscoveryResult {
        selected,
        candidates_evaluated,
        redirect_trace: resp.redirect_trace,
        notes,
    })
}

fn extract_page_version(app: &AppConfig, document: &Html) -> Result<Option<String>> {
    let Some(sel_str) = app.discovery.version_css_selector.as_deref() else {
        return Ok(None);
    };
    let selector = Selector::parse(sel_str).map_err(|err| GetVeError::CssSelectorInvalid {
        selector: sel_str.to_string(),
        reason: format!("{err:?}"),
    })?;

    for el in document.select(&selector) {
        let text = el.text().collect::<Vec<_>>().join(" ");
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(pattern) = app.discovery.version_regex.as_deref() {
            if let Some(v) =
                extract_regex_capture(pattern, trimmed, app.discovery.version_capture_group)?
            {
                return Ok(Some(v));
            }
        } else {
            return Ok(Some(trimmed.to_string()));
        }
    }

    Err(GetVeError::ExtractionFailed {
        provider: "html_page",
        reason: format!("version_css_selector '{sel_str}' matched no version text"),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::config::{
        CURRENT_SCHEMA_VERSION, ChecksumType, DiscoveryConfig, PackageConfig, PackageFormat,
        SortBy, SourceType, VerificationConfig,
    };
    use crate::providers::ExpectedChecksum;
    use crate::test_support::{MockResponse, MockServer};

    #[tokio::test]
    async fn extracts_highest_version_from_html_page() {
        let html = r#"
        <html><body>
          <a href="/files/example-app-1.2.0-x86_64.rpm">v1.2.0</a>
          <a href="/files/example-app-1.10.3-x86_64.rpm">v1.10.3</a>
          <a href="/files/example-app-1.9.1-x86_64.rpm">v1.9.1</a>
          <a href="/files/example-app-1.10.3-amd64.deb">deb</a>
        </body></html>
        "#;
        let server = MockServer::start(move |_| MockResponse::html(200, html)).await;

        let mut app = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: "example-app".to_string(),
            name: "Example App".to_string(),
            source_type: SourceType::HtmlPage,
            source_url: server.url("/downloads"),
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig {
                link_css_selector: Some("a[href$='.rpm']".to_string()),
                link_regex: Some(r"example-app-([0-9.]+)-x86_64\.rpm$".to_string()),
                version_capture_group: 1,
                sort_by: SortBy::SemverDesc,
                ..DiscoveryConfig::default()
            },
            verification: VerificationConfig {
                allowed_domains: vec!["127.0.0.1".to_string()],
                checksum_type: ChecksumType::Sha512,
                checksum_url_template: Some("{download_url}.sha512".to_string()),
                ..VerificationConfig::default()
            },
            package: PackageConfig {
                format: PackageFormat::Rpm,
                installed_package_name: Some("example-app".to_string()),
                track_only: false,
                download_dir: None,
            },
        };
        app.normalize_and_validate_allow_http_for_tests().unwrap();

        let client = PinnedHttpClient::new_insecure_for_tests(
            &app.verification.allowed_domains,
            app.follow_redirects,
            &app.custom_headers,
        )
        .unwrap();
        let result = discover(&app, &client).await.unwrap();
        assert_eq!(result.candidates_evaluated, 3);
        assert_eq!(result.selected.version, "1.10.3");
        assert_eq!(
            result.selected.download_url.as_str(),
            server.url("/files/example-app-1.10.3-x86_64.rpm")
        );
        assert_eq!(
            result.selected.expected_checksum,
            Some(ExpectedChecksum::Url(
                Url::parse(&server.url("/files/example-app-1.10.3-x86_64.rpm.sha512")).unwrap()
            ))
        );
    }

    #[tokio::test]
    async fn extracts_version_from_separate_css_selector() {
        let html = r#"
        <html><body>
          <span class="release-ver">Current Version: 3.4.5</span>
          <a class="dl" href="/latest.AppImage">Download</a>
        </body></html>
        "#;
        let server = MockServer::start(move |_| MockResponse::html(200, html)).await;

        let mut app = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: "separate-ver".to_string(),
            name: "Separate Ver".to_string(),
            source_type: SourceType::HtmlPage,
            source_url: server.url("/"),
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig {
                link_css_selector: Some("a.dl".to_string()),
                version_css_selector: Some("span.release-ver".to_string()),
                version_regex: Some(r"([0-9]+\.[0-9]+\.[0-9]+)".to_string()),
                version_capture_group: 1,
                ..DiscoveryConfig::default()
            },
            verification: VerificationConfig {
                allowed_domains: vec!["127.0.0.1".to_string()],
                ..VerificationConfig::default()
            },
            package: PackageConfig {
                format: PackageFormat::Appimage,
                installed_package_name: None,
                track_only: false,
                download_dir: None,
            },
        };
        app.normalize_and_validate_allow_http_for_tests().unwrap();
        let client = PinnedHttpClient::new_insecure_for_tests(
            &app.verification.allowed_domains,
            app.follow_redirects,
            &app.custom_headers,
        )
        .unwrap();
        let result = discover(&app, &client).await.unwrap();
        assert_eq!(result.selected.version, "3.4.5");
        assert_eq!(
            result.selected.download_url.as_str(),
            server.url("/latest.AppImage")
        );
    }
}
