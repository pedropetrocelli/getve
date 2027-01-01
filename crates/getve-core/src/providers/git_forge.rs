use regex::Regex;
use serde_json::Value;
use url::Url;

use crate::config::{AppConfig, ForgeKind, PackageFormat, detect_forge_kind};
use crate::error::{GetVeError, Result};
use crate::http::{PinnedHttpClient, filename_from_url};
use crate::presets::{
    asset_has_foreign_platform_or_arch, asset_matches_format_extension,
    default_asset_regex_for_format,
};
use crate::providers::{
    DiscoveryResult, ReleaseCandidate, extract_regex_capture, resolve_checksum_template,
    truncate_release_notes,
};
use crate::version::{sort_candidates, strip_version_prefix};

struct NormalizedRelease {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    release_notes: Option<String>,
    assets: Vec<(String, String)>,
}

pub async fn discover(app: &AppConfig, client: &PinnedHttpClient) -> Result<DiscoveryResult> {
    discover_for_arch(app, client, std::env::consts::ARCH).await
}

pub async fn discover_for_arch(
    app: &AppConfig,
    client: &PinnedHttpClient,
    host_arch: &str,
) -> Result<DiscoveryResult> {
    let source_url = Url::parse(&app.source_url)?;
    let host = source_url
        .host_str()
        .ok_or_else(|| GetVeError::ExtractionFailed {
            provider: "git_forge",
            reason: "source_url missing host".to_string(),
        })?
        .to_ascii_lowercase();

    let forge_kind = app
        .discovery
        .forge_kind
        .or_else(|| detect_forge_kind(&host))
        .ok_or_else(|| GetVeError::ExtractionFailed {
            provider: "git_forge",
            reason: format!(
                "could not auto-detect forge_kind for host '{host}'; set discovery.forge_kind explicitly"
            ),
        })?;

    let api_url = build_releases_api_url(&source_url, forge_kind)?;
    let resp = client.get_json(&api_url).await?;

    let releases_json = resp
        .value
        .as_array()
        .ok_or_else(|| GetVeError::ExtractionFailed {
            provider: "git_forge",
            reason: format!("expected JSON array from forge API '{api_url}'"),
        })?;

    let releases = parse_forge_releases(forge_kind, releases_json);

    let explicit_regex = match app
        .discovery
        .asset_regex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(pattern) => Some(
            Regex::new(pattern).map_err(|source| GetVeError::RegexInvalid {
                pattern: pattern.to_string(),
                source,
            })?,
        ),
        None => None,
    };

    let auto_arch_regex = if explicit_regex.is_none() {
        default_asset_regex_for_format(app.package.format, host_arch)
            .and_then(|pat| Regex::new(&pat).ok().map(|re| (pat, re)))
    } else {
        None
    };

    let mut notes = vec![format!("queried {forge_kind} API: {api_url}")];
    let mut candidates = Vec::new();
    let mut fallback_candidates = Vec::new();

    for release in releases {
        if release.draft {
            continue;
        }
        if release.prerelease && !app.discovery.include_prereleases {
            continue;
        }

        for (asset_name, asset_url_str) in release.assets {
            let mut is_fallback = false;
            if let Some(re) = &explicit_regex {
                if !re.is_match(&asset_name) && !re.is_match(&asset_url_str) {
                    continue;
                }
            } else {
                // Blank asset_regex: auto-filter by PackageFormat + host CPU architecture.
                if !asset_matches_format_extension(app.package.format, &asset_name) {
                    continue;
                }
                if asset_has_foreign_platform_or_arch(&asset_name, host_arch) {
                    continue;
                }
                let matches_arch = match &auto_arch_regex {
                    Some((_, re)) => re.is_match(&asset_name) || re.is_match(&asset_url_str),
                    None => true,
                };
                if !matches_arch {
                    // For Binary format without arch token, require an explicit arch or linux token
                    // to avoid matching unrelated files.
                    if app.package.format == PackageFormat::Binary
                        && !asset_name.to_ascii_lowercase().contains("linux")
                    {
                        continue;
                    }
                    is_fallback = true;
                }
            }

            let Ok(download_url) =
                Url::parse(&asset_url_str).or_else(|_| resp.final_url.join(&asset_url_str))
            else {
                continue;
            };

            let version = if let Some(v_pattern) = app.discovery.version_regex.as_deref() {
                extract_regex_capture(
                    v_pattern,
                    &release.tag_name,
                    app.discovery.version_capture_group,
                )?
                .or(extract_regex_capture(
                    v_pattern,
                    &asset_name,
                    app.discovery.version_capture_group,
                )?)
                .unwrap_or_else(|| strip_version_prefix(&release.tag_name).to_string())
            } else {
                strip_version_prefix(&release.tag_name).to_string()
            };

            let filename = if !asset_name.is_empty() {
                Some(asset_name)
            } else {
                filename_from_url(&download_url)
            };

            let expected_checksum =
                resolve_checksum_template(app, &download_url, &version, filename.as_deref())?;

            let candidate = ReleaseCandidate {
                version,
                download_url,
                filename,
                expected_checksum,
                release_notes: release.release_notes.clone(),
            };
            if is_fallback {
                fallback_candidates.push(candidate);
            } else {
                candidates.push(candidate);
            }
        }
    }

    if explicit_regex.is_none() {
        if !candidates.is_empty() {
            if let Some((pat, _)) = &auto_arch_regex {
                notes.push(format!(
                    "auto-matched {} asset for {host_arch} using pattern '{pat}'",
                    app.package.format
                ));
            }
        } else if !fallback_candidates.is_empty() {
            notes.push(format!(
                "auto-matched arch-neutral {} asset for {host_arch} (no explicit arch tag in asset filename)",
                app.package.format
            ));
            candidates = fallback_candidates;
        }
    }

    let candidates_evaluated = candidates.len();
    if candidates.is_empty() {
        notes.push(format!(
            "evaluated {} release(s) with no matching assets",
            releases_json.len()
        ));
        return Err(GetVeError::ExtractionFailed {
            provider: "git_forge",
            reason: format!(
                "no matching release assets found at '{api_url}'{}",
                app.discovery
                    .asset_regex
                    .as_deref()
                    .map(|r| format!(" for asset_regex '{r}'"))
                    .unwrap_or_else(|| format!(
                        " for package format '{}' ({host_arch})",
                        app.package.format
                    ))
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

fn build_releases_api_url(source_url: &Url, forge_kind: ForgeKind) -> Result<Url> {
    let raw_segments: Vec<&str> = source_url
        .path_segments()
        .map(|s| s.filter(|seg| !seg.is_empty()).collect())
        .unwrap_or_default();

    // Trim trailing /releases or /- /releases from pasted repo URLs.
    let mut segments = raw_segments;
    while matches!(segments.last().copied(), Some("releases" | "-" | "latest")) {
        segments.pop();
    }
    if segments.len() < 2 {
        return Err(GetVeError::ExtractionFailed {
            provider: "git_forge",
            reason: format!("repository URL '{source_url}' must contain at least '<owner>/<repo>'"),
        });
    }

    let last = segments.last().unwrap().trim_end_matches(".git");
    let last_idx = segments.len() - 1;
    segments[last_idx] = last;

    let origin = source_url.origin().ascii_serialization();
    let host = source_url
        .host_str()
        .unwrap_or_default()
        .to_ascii_lowercase();

    let url_str = match forge_kind {
        ForgeKind::Github => {
            let owner = segments[0];
            let repo = segments[1];
            if host == "github.com" || host == "www.github.com" {
                format!("https://api.github.com/repos/{owner}/{repo}/releases")
            } else {
                format!("{origin}/api/v3/repos/{owner}/{repo}/releases")
            }
        }
        ForgeKind::Gitlab => {
            let encoded = segments.join("%2F");
            format!("{origin}/api/v4/projects/{encoded}/releases")
        }
        ForgeKind::Gitea | ForgeKind::Forgejo | ForgeKind::Codeberg => {
            let owner = segments[0];
            let repo = segments[1];
            format!("{origin}/api/v1/repos/{owner}/{repo}/releases")
        }
    };

    Ok(Url::parse(&url_str)?)
}

fn parse_forge_releases(forge_kind: ForgeKind, items: &[Value]) -> Vec<NormalizedRelease> {
    items
        .iter()
        .filter_map(|item| {
            let tag_name = item.get("tag_name")?.as_str()?.trim().to_string();
            if tag_name.is_empty() {
                return None;
            }
            match forge_kind {
                ForgeKind::Github | ForgeKind::Gitea | ForgeKind::Forgejo | ForgeKind::Codeberg => {
                    let draft = item.get("draft").and_then(Value::as_bool).unwrap_or(false);
                    let prerelease = item
                        .get("prerelease")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let assets = item
                        .get("assets")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|a| {
                                    let name = a.get("name")?.as_str()?.to_string();
                                    let url = a
                                        .get("browser_download_url")
                                        .and_then(Value::as_str)?
                                        .to_string();
                                    Some((name, url))
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let release_notes = item
                        .get("body")
                        .and_then(Value::as_str)
                        .and_then(truncate_release_notes);
                    Some(NormalizedRelease {
                        tag_name,
                        draft,
                        prerelease,
                        release_notes,
                        assets,
                    })
                }
                ForgeKind::Gitlab => {
                    let upcoming = item
                        .get("upcoming_release")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let prerelease = upcoming || tag_looks_like_prerelease(&tag_name);
                    let assets = item
                        .get("assets")
                        .and_then(|a| a.get("links"))
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|a| {
                                    let name = a
                                        .get("name")
                                        .and_then(Value::as_str)
                                        .unwrap_or_default()
                                        .to_string();
                                    let url = a
                                        .get("direct_asset_url")
                                        .or_else(|| a.get("url"))
                                        .and_then(Value::as_str)?
                                        .to_string();
                                    Some((name, url))
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let release_notes = item
                        .get("description")
                        .and_then(Value::as_str)
                        .and_then(truncate_release_notes);
                    Some(NormalizedRelease {
                        tag_name,
                        draft: false,
                        prerelease,
                        release_notes,
                        assets,
                    })
                }
            }
        })
        .collect()
}

fn tag_looks_like_prerelease(tag: &str) -> bool {
    let lower = tag.to_ascii_lowercase();
    lower.contains("-alpha")
        || lower.contains("-beta")
        || lower.contains("-rc")
        || lower.contains("-pre")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::config::{
        CURRENT_SCHEMA_VERSION, DiscoveryConfig, PackageConfig, PackageFormat, SortBy, SourceType,
        VerificationConfig,
    };
    use crate::test_support::{MockResponse, MockServer};

    #[tokio::test]
    async fn github_filters_prereleases_and_matches_asset_regex() {
        let server = MockServer::start(|req| {
            assert_eq!(req.path, "/api/v3/repos/acme/tool/releases");
            MockResponse::json(
                200,
                r#"[
                  {
                    "tag_name": "v2.0.0-rc.1",
                    "draft": false,
                    "prerelease": true,
                    "assets": [
                      { "name": "tool-2.0.0-rc.1-x86_64.AppImage", "browser_download_url": "/dl/tool-2.0.0-rc.1.AppImage" }
                    ]
                  },
                  {
                    "tag_name": "v1.8.0",
                    "draft": false,
                    "prerelease": false,
                    "assets": [
                      { "name": "tool-1.8.0-x86_64.AppImage", "browser_download_url": "/dl/tool-1.8.0.AppImage" },
                      { "name": "tool-1.8.0-win64.exe", "browser_download_url": "/dl/tool-1.8.0.exe" }
                    ]
                  }
                ]"#,
            )
        })
        .await;

        let mut app = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: "acme-tool".to_string(),
            name: "Acme Tool".to_string(),
            source_type: SourceType::GitForge,
            source_url: server.url("/acme/tool"),
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig {
                forge_kind: Some(ForgeKind::Github),
                include_prereleases: false,
                asset_regex: Some(r"x86_64\.AppImage$".to_string()),
                sort_by: SortBy::SemverDesc,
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

        let stable = discover(&app, &client).await.unwrap();
        assert_eq!(stable.selected.version, "1.8.0");
        assert_eq!(
            stable.selected.download_url.as_str(),
            server.url("/dl/tool-1.8.0.AppImage")
        );

        app.discovery.include_prereleases = true;
        let pre = discover(&app, &client).await.unwrap();
        assert_eq!(pre.selected.version, "2.0.0-rc.1");
    }

    #[tokio::test]
    async fn gitlab_and_gitea_forges_extract_assets() {
        let server = MockServer::start(|req| match req.path.as_str() {
            "/api/v4/projects/group%2Fsub%2Fapp/releases" => MockResponse::json(
                200,
                r#"[
                  {
                    "tag_name": "v3.1.0",
                    "upcoming_release": false,
                    "assets": {
                      "links": [
                        { "name": "app-3.1.0.tar.gz", "direct_asset_url": "/files/app-3.1.0.tar.gz" }
                      ]
                    }
                  }
                ]"#,
            ),
            "/api/v1/repos/org/pkg/releases" => MockResponse::json(
                200,
                r#"[
                  {
                    "tag_name": "v0.9.4",
                    "draft": false,
                    "prerelease": false,
                    "assets": [
                      { "name": "pkg-0.9.4.rpm", "browser_download_url": "/files/pkg-0.9.4.rpm" }
                    ]
                  }
                ]"#,
            ),
            _ => MockResponse::text(404, "not found"),
        })
        .await;

        let client = PinnedHttpClient::new_insecure_for_tests(
            &["127.0.0.1".to_string()],
            true,
            &BTreeMap::new(),
        )
        .unwrap();

        let mut gl = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: "gl-app".to_string(),
            name: "GL App".to_string(),
            source_type: SourceType::GitForge,
            source_url: server.url("/group/sub/app"),
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig {
                forge_kind: Some(ForgeKind::Gitlab),
                asset_regex: Some(r"\.tar\.gz$".to_string()),
                ..DiscoveryConfig::default()
            },
            verification: VerificationConfig {
                allowed_domains: vec!["127.0.0.1".to_string()],
                ..VerificationConfig::default()
            },
            package: PackageConfig {
                format: PackageFormat::Tarball,
                installed_package_name: None,
                track_only: false,
                download_dir: None,
            },
        };
        gl.normalize_and_validate_allow_http_for_tests().unwrap();
        let gl_res = discover(&gl, &client).await.unwrap();
        assert_eq!(gl_res.selected.version, "3.1.0");

        let mut gt = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: "gt-pkg".to_string(),
            name: "GT Pkg".to_string(),
            source_type: SourceType::GitForge,
            source_url: server.url("/org/pkg"),
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig {
                forge_kind: Some(ForgeKind::Forgejo),
                asset_regex: Some(r"\.rpm$".to_string()),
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
        gt.normalize_and_validate_allow_http_for_tests().unwrap();
        let gt_res = discover(&gt, &client).await.unwrap();
        assert_eq!(gt_res.selected.version, "0.9.4");
    }

    #[tokio::test]
    async fn captures_and_caps_release_notes_from_github_and_gitlab() {
        use crate::providers::MAX_RELEASE_NOTES_BYTES;

        let oversized = "x".repeat(MAX_RELEASE_NOTES_BYTES + 2048);
        let gh_body = serde_json::json!([
            {
                "tag_name": "v2.0.0",
                "draft": false,
                "prerelease": false,
                "body": oversized,
                "assets": [
                    { "name": "app-2.0.0.AppImage", "browser_download_url": "/dl/app-2.0.0.AppImage" }
                ]
            }
        ])
        .to_string();

        let gl_body = serde_json::json!([
            {
                "tag_name": "v3.0.0",
                "upcoming_release": false,
                "description": "## Changelog\n- Fixed crash on startup",
                "assets": {
                    "links": [
                        { "name": "app-3.0.0.tar.gz", "direct_asset_url": "/dl/app-3.0.0.tar.gz" }
                    ]
                }
            }
        ])
        .to_string();

        let server = MockServer::start(move |req| match req.path.as_str() {
            "/api/v3/repos/acme/gh/releases" => MockResponse::json(200, gh_body.clone()),
            "/api/v4/projects/acme%2Fgl/releases" => MockResponse::json(200, gl_body.clone()),
            _ => MockResponse::text(404, "not found"),
        })
        .await;

        let client = PinnedHttpClient::new_insecure_for_tests(
            &["127.0.0.1".to_string()],
            true,
            &BTreeMap::new(),
        )
        .unwrap();

        let mut gh = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: "gh".to_string(),
            name: "GH".to_string(),
            source_type: SourceType::GitForge,
            source_url: server.url("/acme/gh"),
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig {
                forge_kind: Some(ForgeKind::Github),
                asset_regex: Some(r"\.AppImage$".to_string()),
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
        gh.normalize_and_validate_allow_http_for_tests().unwrap();
        let gh_res = discover(&gh, &client).await.unwrap();
        let gh_notes = gh_res.selected.release_notes.expect("github body captured");
        assert!(gh_notes.len() <= MAX_RELEASE_NOTES_BYTES);
        assert!(gh_notes.ends_with("… (truncated)"));

        let mut gl = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: "gl".to_string(),
            name: "GL".to_string(),
            source_type: SourceType::GitForge,
            source_url: server.url("/acme/gl"),
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig {
                forge_kind: Some(ForgeKind::Gitlab),
                asset_regex: Some(r"\.tar\.gz$".to_string()),
                ..DiscoveryConfig::default()
            },
            verification: VerificationConfig {
                allowed_domains: vec!["127.0.0.1".to_string()],
                ..VerificationConfig::default()
            },
            package: PackageConfig {
                format: PackageFormat::Tarball,
                installed_package_name: None,
                track_only: false,
                download_dir: None,
            },
        };
        gl.normalize_and_validate_allow_http_for_tests().unwrap();
        let gl_res = discover(&gl, &client).await.unwrap();
        assert_eq!(
            gl_res.selected.release_notes.as_deref(),
            Some("## Changelog\n- Fixed crash on startup")
        );
    }

    #[tokio::test]
    async fn blank_asset_regex_auto_matches_by_format_and_cpu_arch() {
        let server = MockServer::start(|req| match req.path.as_str() {
            "/api/v3/repos/acme/multi/releases" => MockResponse::json(
                200,
                r#"[
                  {
                    "tag_name": "v2.4.0",
                    "draft": false,
                    "prerelease": false,
                    "assets": [
                      { "name": "acme-2.4.0-win64.exe", "browser_download_url": "/dl/acme-win64.exe" },
                      { "name": "acme-2.4.0-arm64.AppImage", "browser_download_url": "/dl/acme-arm64.AppImage" },
                      { "name": "acme-2.4.0-x86_64.AppImage.sha256", "browser_download_url": "/dl/acme-x86_64.AppImage.sha256" },
                      { "name": "acme-2.4.0-x86_64.AppImage", "browser_download_url": "/dl/acme-x86_64.AppImage" },
                      { "name": "acme-2.4.0-x86_64.rpm", "browser_download_url": "/dl/acme-x86_64.rpm" },
                      { "name": "acme-2.4.0-aarch64.rpm", "browser_download_url": "/dl/acme-aarch64.rpm" }
                    ]
                  }
                ]"#,
            ),
            "/api/v3/repos/acme/unarched/releases" => MockResponse::json(
                200,
                r#"[
                  {
                    "tag_name": "v3.7.27",
                    "draft": false,
                    "prerelease": false,
                    "assets": [
                      { "name": "Joplin-Setup-3.7.27.exe", "browser_download_url": "/dl/Joplin.exe" },
                      { "name": "Joplin-3.7.27.dmg", "browser_download_url": "/dl/Joplin.dmg" },
                      { "name": "Joplin-3.7.27.AppImage.sha512", "browser_download_url": "/dl/Joplin.AppImage.sha512" },
                      { "name": "Joplin-3.7.27-arm64.AppImage", "browser_download_url": "/dl/Joplin-arm64.AppImage" },
                      { "name": "Joplin-3.7.27.AppImage", "browser_download_url": "/dl/Joplin-3.7.27.AppImage" }
                    ]
                  }
                ]"#,
            ),
            _ => MockResponse::text(404, "not found"),
        })
        .await;

        let client = PinnedHttpClient::new_insecure_for_tests(
            &["127.0.0.1".to_string()],
            true,
            &BTreeMap::new(),
        )
        .unwrap();

        let make_app = |path: &str, format: PackageFormat| {
            let mut app = AppConfig {
                schema_version: CURRENT_SCHEMA_VERSION,
                id: "auto-app".to_string(),
                name: "Auto App".to_string(),
                source_type: SourceType::GitForge,
                source_url: server.url(path),
                custom_headers: BTreeMap::new(),
                follow_redirects: true,
                discovery: DiscoveryConfig {
                    forge_kind: Some(ForgeKind::Github),
                    asset_regex: None,
                    ..DiscoveryConfig::default()
                },
                verification: VerificationConfig {
                    allowed_domains: vec!["127.0.0.1".to_string()],
                    ..VerificationConfig::default()
                },
                package: PackageConfig {
                    format,
                    installed_package_name: None,
                    track_only: false,
                    download_dir: None,
                },
            };
            app.normalize_and_validate_allow_http_for_tests().unwrap();
            app
        };

        // x86_64 AppImage picks x86_64.AppImage (skips .exe, arm64, .sha256)
        let ai_x64 = discover_for_arch(
            &make_app("/acme/multi", PackageFormat::Appimage),
            &client,
            "x86_64",
        )
        .await
        .unwrap();
        assert_eq!(
            ai_x64.selected.filename.as_deref(),
            Some("acme-2.4.0-x86_64.AppImage")
        );

        // aarch64 AppImage picks arm64.AppImage
        let ai_arm = discover_for_arch(
            &make_app("/acme/multi", PackageFormat::Appimage),
            &client,
            "aarch64",
        )
        .await
        .unwrap();
        assert_eq!(
            ai_arm.selected.filename.as_deref(),
            Some("acme-2.4.0-arm64.AppImage")
        );

        // aarch64 RPM picks aarch64.rpm
        let rpm_arm = discover_for_arch(
            &make_app("/acme/multi", PackageFormat::Rpm),
            &client,
            "aarch64",
        )
        .await
        .unwrap();
        assert_eq!(
            rpm_arm.selected.filename.as_deref(),
            Some("acme-2.4.0-aarch64.rpm")
        );

        // Un-arched AppImage (e.g. Joplin-3.7.27.AppImage) falls back cleanly on x86_64
        // while still rejecting .exe, .dmg, .sha512, and -arm64.AppImage.
        let unarched_x64 = discover_for_arch(
            &make_app("/acme/unarched", PackageFormat::Appimage),
            &client,
            "x86_64",
        )
        .await
        .unwrap();
        assert_eq!(
            unarched_x64.selected.filename.as_deref(),
            Some("Joplin-3.7.27.AppImage")
        );

        // On aarch64, it explicitly selects Joplin-3.7.27-arm64.AppImage.
        let unarched_arm = discover_for_arch(
            &make_app("/acme/unarched", PackageFormat::Appimage),
            &client,
            "aarch64",
        )
        .await
        .unwrap();
        assert_eq!(
            unarched_arm.selected.filename.as_deref(),
            Some("Joplin-3.7.27-arm64.AppImage")
        );
    }
}
