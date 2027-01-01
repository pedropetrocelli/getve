pub mod apt_repo;
pub mod direct_url;
pub mod git_forge;
pub mod html_page;
pub mod json_manifest;

use regex::Regex;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::config::{AppConfig, ChecksumType, SourceType};
use crate::error::{GetVeError, Result};
use crate::http::{PinnedHttpClient, filename_from_url};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ExpectedChecksum {
    Inline(String),
    Url(Url),
}

/// Maximum byte length stored for captured release notes (64 KiB).
pub const MAX_RELEASE_NOTES_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseCandidate {
    pub version: String,
    pub download_url: Url,
    pub filename: Option<String>,
    pub expected_checksum: Option<ExpectedChecksum>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryResult {
    pub selected: ReleaseCandidate,
    pub candidates_evaluated: usize,
    pub redirect_trace: Vec<String>,
    pub notes: Vec<String>,
}

/// Discovers the latest release candidate for `app` using its declarative `source_type`.
pub async fn discover_latest(
    app: &AppConfig,
    client: &PinnedHttpClient,
) -> Result<DiscoveryResult> {
    let result = match app.source_type {
        SourceType::HtmlPage => html_page::discover(app, client).await?,
        SourceType::JsonManifest => json_manifest::discover(app, client).await?,
        SourceType::GitForge => git_forge::discover(app, client).await?,
        SourceType::DirectUrl => direct_url::discover(app, client).await?,
        SourceType::AptRepo => apt_repo::discover(app, client).await?,
    };

    // Always validate that the final download URL is within allowed_domains.
    client.validate_url_host(&result.selected.download_url)?;
    if let Some(ExpectedChecksum::Url(checksum_url)) = &result.selected.expected_checksum {
        client.validate_url_host(checksum_url)?;
    }

    Ok(result)
}

pub(crate) fn extract_regex_capture(
    pattern: &str,
    haystack: &str,
    capture_group: usize,
) -> Result<Option<String>> {
    let re = Regex::new(pattern).map_err(|source| GetVeError::RegexInvalid {
        pattern: pattern.to_string(),
        source,
    })?;
    let Some(caps) = re.captures(haystack) else {
        return Ok(None);
    };
    let matched = caps
        .get(capture_group)
        .or_else(|| caps.get(0))
        .map(|m| m.as_str().trim().to_string())
        .filter(|s| !s.is_empty());
    Ok(matched)
}

pub(crate) fn resolve_checksum_template(
    app: &AppConfig,
    download_url: &Url,
    version: &str,
    filename: Option<&str>,
) -> Result<Option<ExpectedChecksum>> {
    if app.verification.checksum_type == ChecksumType::None {
        return Ok(None);
    }
    let Some(template) = app.verification.checksum_url_template.as_deref() else {
        return Ok(None);
    };
    let fname = filename
        .map(str::to_string)
        .or_else(|| filename_from_url(download_url))
        .unwrap_or_default();
    let expanded = template
        .replace("{download_url}", download_url.as_str())
        .replace("{version}", version)
        .replace("{filename}", &fname);
    let url = Url::parse(&expanded).or_else(|_| download_url.join(&expanded))?;
    Ok(Some(ExpectedChecksum::Url(url)))
}

/// Trims release notes text and caps it to `MAX_RELEASE_NOTES_BYTES` (64 KiB) on a valid UTF-8 boundary.
pub(crate) fn truncate_release_notes(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= MAX_RELEASE_NOTES_BYTES {
        return Some(trimmed.to_string());
    }
    const SUFFIX: &str = "\n… (truncated)";
    let max_prefix = MAX_RELEASE_NOTES_BYTES.saturating_sub(SUFFIX.len());
    let mut end = max_prefix.min(trimmed.len());
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + SUFFIX.len());
    out.push_str(trimmed[..end].trim_end());
    out.push_str(SUFFIX);
    Some(out)
}
