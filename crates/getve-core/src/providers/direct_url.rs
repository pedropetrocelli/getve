use url::Url;

use crate::config::AppConfig;
use crate::error::{GetVeError, Result};
use crate::http::{PinnedHttpClient, filename_from_content_disposition, filename_from_url};
use crate::providers::{
    DiscoveryResult, ReleaseCandidate, extract_regex_capture, resolve_checksum_template,
};

pub async fn discover(app: &AppConfig, client: &PinnedHttpClient) -> Result<DiscoveryResult> {
    let source_url = Url::parse(&app.source_url)?;
    let probe = client.probe_metadata(&source_url).await?;

    let filename = probe
        .content_disposition
        .as_deref()
        .and_then(filename_from_content_disposition)
        .or_else(|| filename_from_url(&probe.final_url));

    let mut notes = Vec::new();
    let regex_pattern = app
        .discovery
        .version_regex
        .as_deref()
        .or(app.discovery.link_regex.as_deref());

    let version = if let Some(pattern) = regex_pattern {
        let mut extracted = extract_regex_capture(
            pattern,
            probe.final_url.as_str(),
            app.discovery.version_capture_group,
        )?;
        if extracted.is_none()
            && let Some(fname) = filename.as_deref()
        {
            extracted = extract_regex_capture(pattern, fname, app.discovery.version_capture_group)?;
        }
        extracted.ok_or_else(|| GetVeError::ExtractionFailed {
            provider: "direct_url",
            reason: format!(
                "version regex '{pattern}' did not match resolved URL '{}' or filename {:?}",
                probe.final_url, filename
            ),
        })?
    } else if let Some(etag) = probe.etag.as_deref() {
        notes.push("derived version token from HTTP ETag header".to_string());
        etag.trim()
            .trim_start_matches("W/")
            .trim_matches('"')
            .to_string()
    } else if let Some(lm) = probe.last_modified.as_deref() {
        notes.push("derived version token from HTTP Last-Modified header".to_string());
        lm.trim().to_string()
    } else {
        return Err(GetVeError::ExtractionFailed {
            provider: "direct_url",
            reason: "could not determine version: configure discovery.version_regex or ensure server returns ETag/Last-Modified".to_string(),
        });
    };

    let expected_checksum =
        resolve_checksum_template(app, &probe.final_url, &version, filename.as_deref())?;

    Ok(DiscoveryResult {
        selected: ReleaseCandidate {
            version,
            download_url: probe.final_url,
            filename,
            expected_checksum,
            release_notes: None,
        },
        candidates_evaluated: 1,
        redirect_trace: probe.redirect_trace,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::config::{
        CURRENT_SCHEMA_VERSION, DiscoveryConfig, PackageConfig, PackageFormat, SourceType,
        VerificationConfig,
    };
    use crate::test_support::{MockResponse, MockServer};

    #[tokio::test]
    async fn extracts_version_from_redirected_direct_url() {
        let server = MockServer::start(|req| match req.path.as_str() {
            "/latest.rpm" => MockResponse::redirect("/releases/mytool-4.2.1-x86_64.rpm"),
            "/releases/mytool-4.2.1-x86_64.rpm" => MockResponse::bytes(200, vec![1, 2, 3]),
            _ => MockResponse::text(404, "not found"),
        })
        .await;

        let mut app = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: "mytool".to_string(),
            name: "MyTool".to_string(),
            source_type: SourceType::DirectUrl,
            source_url: server.url("/latest.rpm"),
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig {
                version_regex: Some(r"mytool-([0-9.]+)-x86_64\.rpm$".to_string()),
                version_capture_group: 1,
                ..DiscoveryConfig::default()
            },
            verification: VerificationConfig {
                allowed_domains: vec!["127.0.0.1".to_string()],
                ..VerificationConfig::default()
            },
            package: PackageConfig {
                format: PackageFormat::Rpm,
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
        let res = discover(&app, &client).await.unwrap();
        assert_eq!(res.selected.version, "4.2.1");
        assert_eq!(
            res.selected.download_url.as_str(),
            server.url("/releases/mytool-4.2.1-x86_64.rpm")
        );
    }

    #[tokio::test]
    async fn falls_back_to_range_get_and_etag_when_head_is_405() {
        let server = MockServer::start(|req| {
            if req.method == "HEAD" {
                return MockResponse::text(405, "Method Not Allowed");
            }
            MockResponse::bytes(206, vec![0])
                .with_header("ETag", "\"abc123def\"")
                .with_header(
                    "Content-Disposition",
                    "attachment; filename=\"tool.AppImage\"",
                )
        })
        .await;

        let mut app = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: "etag-tool".to_string(),
            name: "ETag Tool".to_string(),
            source_type: SourceType::DirectUrl,
            source_url: server.url("/download"),
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig::default(),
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
        let res = discover(&app, &client).await.unwrap();
        assert_eq!(res.selected.version, "abc123def");
        assert_eq!(res.selected.filename.as_deref(), Some("tool.AppImage"));
    }
}
