use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use jsonpath_rust::JsonPath;
use regex::Regex;
use scraper::Selector;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{GetVeError, Result};

pub const CURRENT_SCHEMA_VERSION: u32 = 1;

fn default_true() -> bool {
    true
}

fn default_capture_group() -> usize {
    1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceType {
    GitForge,
    JsonManifest,
    HtmlPage,
    DirectUrl,
    AptRepo,
}

impl fmt::Display for SourceType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GitForge => write!(f, "git_forge"),
            Self::JsonManifest => write!(f, "json_manifest"),
            Self::HtmlPage => write!(f, "html_page"),
            Self::DirectUrl => write!(f, "direct_url"),
            Self::AptRepo => write!(f, "apt_repo"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForgeKind {
    Github,
    Gitlab,
    Gitea,
    Forgejo,
    Codeberg,
}

impl fmt::Display for ForgeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Github => write!(f, "github"),
            Self::Gitlab => write!(f, "gitlab"),
            Self::Gitea => write!(f, "gitea"),
            Self::Forgejo => write!(f, "forgejo"),
            Self::Codeberg => write!(f, "codeberg"),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortBy {
    #[default]
    SemverDesc,
    PageOrder,
    LexicographicalDesc,
}

impl fmt::Display for SortBy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SemverDesc => write!(f, "semver_desc"),
            Self::PageOrder => write!(f, "page_order"),
            Self::LexicographicalDesc => write!(f, "lexicographical_desc"),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChecksumType {
    #[default]
    None,
    Sha256,
    Sha512,
}

impl fmt::Display for ChecksumType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => write!(f, "none"),
            Self::Sha256 => write!(f, "sha256"),
            Self::Sha512 => write!(f, "sha512"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageFormat {
    Rpm,
    Deb,
    ArchPkg,
    Appimage,
    Flatpak,
    Tarball,
    Binary,
}

impl fmt::Display for PackageFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rpm => write!(f, "rpm"),
            Self::Deb => write!(f, "deb"),
            Self::ArchPkg => write!(f, "arch_pkg"),
            Self::Appimage => write!(f, "appimage"),
            Self::Flatpak => write!(f, "flatpak"),
            Self::Tarball => write!(f, "tarball"),
            Self::Binary => write!(f, "binary"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forge_kind: Option<ForgeKind>,

    #[serde(default)]
    pub include_prereleases: bool,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_regex: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_css_selector: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_regex: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_css_selector: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_regex: Option<String>,

    #[serde(default = "default_capture_group")]
    pub version_capture_group: usize,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_jsonpath: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_url_jsonpath: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json_filter: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_notes_jsonpath: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apt_package_name: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apt_architecture: Option<String>,

    #[serde(default)]
    pub sort_by: SortBy,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            forge_kind: None,
            include_prereleases: false,
            asset_regex: None,
            link_css_selector: None,
            link_regex: None,
            version_css_selector: None,
            version_regex: None,
            version_capture_group: default_capture_group(),
            version_jsonpath: None,
            download_url_jsonpath: None,
            json_filter: None,
            release_notes_jsonpath: None,
            apt_package_name: None,
            apt_architecture: None,
            sort_by: SortBy::SemverDesc,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationConfig {
    #[serde(default)]
    pub allowed_domains: Vec<String>,

    #[serde(default)]
    pub checksum_type: ChecksumType,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum_jsonpath: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum_url_template: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum_regex: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpg_key_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageConfig {
    pub format: PackageFormat,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_package_name: Option<String>,

    #[serde(default)]
    pub track_only: bool,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    pub schema_version: u32,

    #[serde(default)]
    pub id: String,

    pub name: String,

    pub source_type: SourceType,

    pub source_url: String,

    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub custom_headers: BTreeMap<String, String>,

    #[serde(default = "default_true")]
    pub follow_redirects: bool,

    #[serde(default)]
    pub discovery: DiscoveryConfig,

    #[serde(default)]
    pub verification: VerificationConfig,

    pub package: PackageConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppBundle {
    pub schema_version: u32,
    pub apps: Vec<AppConfig>,
}

impl AppConfig {
    /// Normalizes defaulted fields (slugified `id`, detected `forge_kind`,
    /// visible default `allowed_domains`) and validates all declarative rules.
    pub fn normalize_and_validate(&mut self) -> Result<()> {
        self.normalize_and_validate_inner(true)
    }

    #[cfg(test)]
    pub(crate) fn normalize_and_validate_allow_http_for_tests(&mut self) -> Result<()> {
        self.normalize_and_validate_inner(false)
    }

    fn normalize_and_validate_inner(&mut self, require_https: bool) -> Result<()> {
        if self.schema_version != CURRENT_SCHEMA_VERSION {
            return Err(GetVeError::ConfigInvalid(format!(
                "unsupported schema_version {} (expected {})",
                self.schema_version, CURRENT_SCHEMA_VERSION
            )));
        }

        if self.name.trim().is_empty() {
            return Err(GetVeError::ConfigInvalid(
                "app 'name' must not be empty".to_string(),
            ));
        }

        if self.id.trim().is_empty() {
            self.id = slugify(&self.name);
        }
        validate_id(&self.id)?;

        let parsed_url = Url::parse(&self.source_url)?;
        validate_url_scheme(&parsed_url, "source_url", require_https)?;
        let source_host = parsed_url
            .host_str()
            .ok_or_else(|| {
                GetVeError::ConfigInvalid("source_url must contain a valid host".to_string())
            })?
            .to_ascii_lowercase();

        if self.source_type == SourceType::GitForge && self.discovery.forge_kind.is_none() {
            self.discovery.forge_kind = detect_forge_kind(&source_host);
        }

        if self.verification.allowed_domains.is_empty() {
            self.verification.allowed_domains =
                default_allowed_domains(self.source_type, self.discovery.forge_kind, &source_host);
        } else {
            let mut normalized = Vec::new();
            for domain in &self.verification.allowed_domains {
                let d = domain.trim().to_ascii_lowercase();
                if d.is_empty() {
                    continue;
                }
                if d.contains('/') || d.contains(':') || d.chars().any(char::is_whitespace) {
                    return Err(GetVeError::ConfigInvalid(format!(
                        "invalid domain '{}' in allowed_domains (use hostname only)",
                        domain
                    )));
                }
                if !normalized.contains(&d) {
                    normalized.push(d);
                }
            }
            if normalized.is_empty() {
                return Err(GetVeError::ConfigInvalid(
                    "allowed_domains must contain at least one valid host".to_string(),
                ));
            }
            self.verification.allowed_domains = normalized;
        }

        // Validate optional regex fields.
        for pattern in [
            self.discovery.asset_regex.as_deref(),
            self.discovery.link_regex.as_deref(),
            self.discovery.version_regex.as_deref(),
            self.verification.checksum_regex.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            Regex::new(pattern).map_err(|source| GetVeError::RegexInvalid {
                pattern: pattern.to_string(),
                source,
            })?;
        }

        // Validate optional CSS selectors.
        for sel in [
            self.discovery.link_css_selector.as_deref(),
            self.discovery.version_css_selector.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            Selector::parse(sel).map_err(|err| GetVeError::CssSelectorInvalid {
                selector: sel.to_string(),
                reason: format!("{err:?}"),
            })?;
        }

        // Validate optional JSONPaths.
        for path in [
            self.discovery.version_jsonpath.as_deref(),
            self.discovery.download_url_jsonpath.as_deref(),
            self.discovery.release_notes_jsonpath.as_deref(),
            self.verification.checksum_jsonpath.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            JsonPath::<serde_json::Value>::try_from(path).map_err(|err| {
                GetVeError::JsonPathInvalid {
                    path: path.to_string(),
                    reason: err.to_string(),
                }
            })?;
        }

        if let Some(gpg_url) = &self.verification.gpg_key_url {
            let parsed = Url::parse(gpg_url)?;
            validate_url_scheme(&parsed, "gpg_key_url", require_https)?;
        }

        if let Some(template) = &self.verification.checksum_url_template {
            let trimmed = template.trim();
            if !trimmed.starts_with("{download_url}") && trimmed.contains("://") {
                let sample = trimmed
                    .replace("{version}", "1.0.0")
                    .replace("{filename}", "asset.bin");
                let parsed = Url::parse(&sample)?;
                validate_url_scheme(&parsed, "checksum_url_template", require_https)?;
            }
        }

        if let Some(pkg) = &self.discovery.apt_package_name {
            validate_package_name(pkg)?;
        }

        if let Some(arch) = &self.discovery.apt_architecture {
            validate_apt_architecture(arch)?;
        }

        if self.source_type == SourceType::AptRepo && self.discovery.apt_package_name.is_none() {
            return Err(GetVeError::ConfigInvalid(
                "discovery.apt_package_name is required for apt_repo".to_string(),
            ));
        }

        if let Some(pkg) = &self.package.installed_package_name {
            validate_package_name(pkg)?;
        }

        Ok(())
    }
}

/// Detects well-known git forge kinds from a hostname.
pub fn detect_forge_kind(host: &str) -> Option<ForgeKind> {
    match host.to_ascii_lowercase().as_str() {
        "github.com" | "www.github.com" => Some(ForgeKind::Github),
        "gitlab.com" | "www.gitlab.com" => Some(ForgeKind::Gitlab),
        "codeberg.org" | "www.codeberg.org" => Some(ForgeKind::Codeberg),
        _ => None,
    }
}

/// Infers a generic `(SourceType, Option<ForgeKind>)` from a user-entered `source_url`
/// for Simple mode without any vendor-specific scraping logic.
pub fn infer_source_type_from_url(raw_url: &str) -> (SourceType, Option<ForgeKind>) {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return (SourceType::GitForge, None);
    };
    let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
    let path_lower = parsed.path().to_ascii_lowercase();

    let is_direct_package_file = [
        ".appimage",
        ".rpm",
        ".deb",
        ".pkg.tar.zst",
        ".flatpak",
        ".tar.gz",
        ".tar.xz",
        ".tar.zst",
        ".tar.bz2",
        ".tgz",
        ".txz",
    ]
    .iter()
    .any(|ext| path_lower.ends_with(ext));

    if let Some(forge) = detect_forge_kind(&host) {
        if is_direct_package_file && path_lower.contains("/releases/download/") {
            return (SourceType::DirectUrl, None);
        }
        return (SourceType::GitForge, Some(forge));
    }

    if path_lower.ends_with(".json") {
        return (SourceType::JsonManifest, None);
    }

    if is_direct_package_file {
        return (SourceType::DirectUrl, None);
    }

    if path_lower.ends_with("/packages") || path_lower.ends_with("/packages.gz") {
        return (SourceType::AptRepo, None);
    }

    (SourceType::HtmlPage, None)
}

/// Returns default `allowed_domains` for a source. For `git_forge`, visibly populates
/// standard forge API/asset CDN hosts so domain pinning works cleanly out of the box
/// while remaining transparent and user-editable.
pub fn default_allowed_domains(
    source_type: SourceType,
    forge_kind: Option<ForgeKind>,
    source_host: &str,
) -> Vec<String> {
    let host = source_host.to_ascii_lowercase();
    if source_type == SourceType::GitForge {
        match forge_kind {
            Some(ForgeKind::Github) if host == "github.com" || host == "www.github.com" => {
                return vec![
                    "github.com".to_string(),
                    "api.github.com".to_string(),
                    "objects.githubusercontent.com".to_string(),
                    "release-assets.githubusercontent.com".to_string(),
                ];
            }
            Some(ForgeKind::Gitlab) if host == "gitlab.com" || host == "www.gitlab.com" => {
                return vec!["gitlab.com".to_string()];
            }
            Some(ForgeKind::Codeberg) if host == "codeberg.org" || host == "www.codeberg.org" => {
                return vec!["codeberg.org".to_string()];
            }
            _ => {}
        }
    }
    vec![host]
}

/// Generates a filesystem-safe lowercase slug from a human display name.
pub fn slugify(name: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "app".to_string()
    } else {
        out
    }
}

/// Reserved system command names and GetVe binary names that cannot be used
/// as app IDs (preventing `~/.local/bin/<id>` hijacking).
pub const RESERVED_APP_IDS: &[&str] = &[
    "dnf",
    "apt",
    "apt-get",
    "dpkg",
    "rpm",
    "pacman",
    "zypper",
    "sudo",
    "pkexec",
    "flatpak",
    "systemctl",
    "sh",
    "bash",
    "env",
    "bzip2",
    "gzip",
    "xz",
    "tar",
    "chmod",
    "chown",
    "cp",
    "mv",
    "rm",
    "ln",
    "getve",
    "getve-gui",
];

pub fn is_reserved_id(id: &str) -> bool {
    RESERVED_APP_IDS.contains(&id)
}

pub fn validate_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 128 {
        return Err(GetVeError::ConfigInvalid(
            "app 'id' must be 1..=128 characters".to_string(),
        ));
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(GetVeError::ConfigInvalid(format!(
            "app 'id' ('{id}') may only contain lowercase ASCII letters, digits, '-' and '_'"
        )));
    }
    if id.starts_with('-') || id.starts_with('_') {
        return Err(GetVeError::ConfigInvalid(format!(
            "app 'id' ('{id}') must start with a letter or digit"
        )));
    }
    if is_reserved_id(id) {
        return Err(GetVeError::ConfigInvalid(format!(
            "app 'id' ('{id}') is a reserved system command name"
        )));
    }
    Ok(())
}

fn validate_url_scheme(url: &Url, field: &str, require_https: bool) -> Result<()> {
    if require_https {
        if url.scheme() != "https" {
            return Err(GetVeError::ConfigInvalid(format!(
                "{field} must use https scheme (got '{}')",
                url.scheme()
            )));
        }
    } else if url.scheme() != "http" && url.scheme() != "https" {
        return Err(GetVeError::ConfigInvalid(format!(
            "{field} must use http or https scheme (got '{}')",
            url.scheme()
        )));
    }
    if url.host_str().is_none() {
        return Err(GetVeError::ConfigInvalid(format!(
            "{field} must include a host"
        )));
    }
    Ok(())
}

pub(crate) fn validate_package_name(pkg: &str) -> Result<()> {
    if pkg.is_empty() {
        return Err(GetVeError::ConfigInvalid(
            "installed_package_name must not be empty".to_string(),
        ));
    }
    if pkg.starts_with('-') {
        return Err(GetVeError::ConfigInvalid(format!(
            "installed_package_name '{pkg}' must not start with '-'"
        )));
    }
    if pkg
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '/' || c == '\\')
    {
        return Err(GetVeError::ConfigInvalid(format!(
            "installed_package_name '{pkg}' contains invalid characters"
        )));
    }
    Ok(())
}

fn validate_apt_architecture(arch: &str) -> Result<()> {
    if arch.is_empty() || arch.len() > 64 {
        return Err(GetVeError::ConfigInvalid(
            "apt_architecture must be 1..=64 characters".to_string(),
        ));
    }
    if !arch
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(GetVeError::ConfigInvalid(format!(
            "apt_architecture '{arch}' may only contain ASCII letters, digits, '-' and '_'"
        )));
    }
    Ok(())
}

/// Parses an imported JSON payload, supporting:
/// 1. A single `AppConfig` object
/// 2. An `AppBundle` (`{ "schema_version": 1, "apps": [...] }`)
/// 3. A bare JSON array of `AppConfig` objects
pub fn parse_import_json(raw: &str) -> Result<Vec<AppConfig>> {
    let value: serde_json::Value = serde_json::from_str(raw)?;
    let mut apps = if value.is_array() {
        serde_json::from_value::<Vec<AppConfig>>(value)?
    } else if value.get("apps").is_some() {
        let bundle: AppBundle = serde_json::from_value(value)?;
        if bundle.schema_version != CURRENT_SCHEMA_VERSION {
            return Err(GetVeError::ConfigInvalid(format!(
                "unsupported bundle schema_version {} (expected {})",
                bundle.schema_version, CURRENT_SCHEMA_VERSION
            )));
        }
        bundle.apps
    } else {
        vec![serde_json::from_value::<AppConfig>(value)?]
    };

    for app in &mut apps {
        app.normalize_and_validate()?;
    }
    Ok(apps)
}

/// Options controlling JSON configuration export formatting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExportOptions {
    /// Omit machine-local paths (`download_dir`) and default/empty optional fields
    /// so exported files are clean, minimal, and ready for community sharing.
    pub portable: bool,
}

fn is_true(v: &bool) -> bool {
    *v
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_default_capture_group(v: &usize) -> bool {
    *v == default_capture_group()
}

fn is_default_sort_by(v: &SortBy) -> bool {
    *v == SortBy::default()
}

fn is_default_checksum_type(v: &ChecksumType) -> bool {
    *v == ChecksumType::default()
}

#[derive(Serialize)]
struct PortableDiscoveryConfig<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    forge_kind: Option<ForgeKind>,
    #[serde(skip_serializing_if = "is_false")]
    include_prereleases: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    asset_regex: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    link_css_selector: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    link_regex: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version_css_selector: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version_regex: Option<&'a str>,
    #[serde(skip_serializing_if = "is_default_capture_group")]
    version_capture_group: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    version_jsonpath: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    download_url_jsonpath: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    json_filter: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    release_notes_jsonpath: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    apt_package_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    apt_architecture: Option<&'a str>,
    #[serde(skip_serializing_if = "is_default_sort_by")]
    sort_by: SortBy,
}

impl<'a> PortableDiscoveryConfig<'a> {
    fn from_config(cfg: &'a DiscoveryConfig) -> Self {
        Self {
            forge_kind: cfg.forge_kind,
            include_prereleases: cfg.include_prereleases,
            asset_regex: cfg.asset_regex.as_deref(),
            link_css_selector: cfg.link_css_selector.as_deref(),
            link_regex: cfg.link_regex.as_deref(),
            version_css_selector: cfg.version_css_selector.as_deref(),
            version_regex: cfg.version_regex.as_deref(),
            version_capture_group: cfg.version_capture_group,
            version_jsonpath: cfg.version_jsonpath.as_deref(),
            download_url_jsonpath: cfg.download_url_jsonpath.as_deref(),
            json_filter: cfg.json_filter.as_deref(),
            release_notes_jsonpath: cfg.release_notes_jsonpath.as_deref(),
            apt_package_name: cfg.apt_package_name.as_deref(),
            apt_architecture: cfg.apt_architecture.as_deref(),
            sort_by: cfg.sort_by,
        }
    }

    fn is_empty(&self) -> bool {
        self.forge_kind.is_none()
            && !self.include_prereleases
            && self.asset_regex.is_none()
            && self.link_css_selector.is_none()
            && self.link_regex.is_none()
            && self.version_css_selector.is_none()
            && self.version_regex.is_none()
            && self.version_capture_group == default_capture_group()
            && self.version_jsonpath.is_none()
            && self.download_url_jsonpath.is_none()
            && self.json_filter.is_none()
            && self.release_notes_jsonpath.is_none()
            && self.apt_package_name.is_none()
            && self.apt_architecture.is_none()
            && self.sort_by == SortBy::default()
    }
}

#[derive(Serialize)]
struct PortableVerificationConfig<'a> {
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    allowed_domains: &'a [String],
    #[serde(skip_serializing_if = "is_default_checksum_type")]
    checksum_type: ChecksumType,
    #[serde(skip_serializing_if = "Option::is_none")]
    checksum_jsonpath: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    checksum_url_template: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    checksum_regex: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gpg_key_url: Option<&'a str>,
}

impl<'a> PortableVerificationConfig<'a> {
    fn from_config(cfg: &'a VerificationConfig) -> Self {
        Self {
            allowed_domains: &cfg.allowed_domains,
            checksum_type: cfg.checksum_type,
            checksum_jsonpath: cfg.checksum_jsonpath.as_deref(),
            checksum_url_template: cfg.checksum_url_template.as_deref(),
            checksum_regex: cfg.checksum_regex.as_deref(),
            gpg_key_url: cfg.gpg_key_url.as_deref(),
        }
    }

    fn is_empty(&self) -> bool {
        self.allowed_domains.is_empty()
            && self.checksum_type == ChecksumType::default()
            && self.checksum_jsonpath.is_none()
            && self.checksum_url_template.is_none()
            && self.checksum_regex.is_none()
            && self.gpg_key_url.is_none()
    }
}

#[derive(Serialize)]
struct PortablePackageConfig<'a> {
    format: PackageFormat,
    #[serde(skip_serializing_if = "Option::is_none")]
    installed_package_name: Option<&'a str>,
    #[serde(skip_serializing_if = "is_false")]
    track_only: bool,
}

impl<'a> PortablePackageConfig<'a> {
    fn from_config(cfg: &'a PackageConfig) -> Self {
        Self {
            format: cfg.format,
            installed_package_name: cfg.installed_package_name.as_deref(),
            track_only: cfg.track_only,
        }
    }
}

#[derive(Serialize)]
struct PortableAppConfig<'a> {
    schema_version: u32,
    #[serde(skip_serializing_if = "str::is_empty")]
    id: &'a str,
    name: &'a str,
    source_type: SourceType,
    source_url: &'a str,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    custom_headers: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "is_true")]
    follow_redirects: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    discovery: Option<PortableDiscoveryConfig<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verification: Option<PortableVerificationConfig<'a>>,
    package: PortablePackageConfig<'a>,
}

impl<'a> PortableAppConfig<'a> {
    fn from_config(cfg: &'a AppConfig) -> Self {
        let discovery = PortableDiscoveryConfig::from_config(&cfg.discovery);
        let verification = PortableVerificationConfig::from_config(&cfg.verification);
        Self {
            schema_version: cfg.schema_version,
            id: cfg.id.as_str(),
            name: cfg.name.as_str(),
            source_type: cfg.source_type,
            source_url: cfg.source_url.as_str(),
            custom_headers: &cfg.custom_headers,
            follow_redirects: cfg.follow_redirects,
            discovery: if discovery.is_empty() {
                None
            } else {
                Some(discovery)
            },
            verification: if verification.is_empty() {
                None
            } else {
                Some(verification)
            },
            package: PortablePackageConfig::from_config(&cfg.package),
        }
    }
}

#[derive(Serialize)]
struct PortableAppBundle<'a> {
    schema_version: u32,
    apps: Vec<PortableAppConfig<'a>>,
}

/// Serializes one app as a single JSON object, or multiple apps as an `AppBundle`.
pub fn format_export_json(apps: &[AppConfig]) -> Result<String> {
    format_export_json_with_options(apps, ExportOptions { portable: false })
}

/// Serializes one app as a single JSON object, or multiple apps as an `AppBundle`,
/// optionally stripping local paths and default/empty fields for community sharing.
pub fn format_export_json_with_options(
    apps: &[AppConfig],
    options: ExportOptions,
) -> Result<String> {
    if options.portable {
        if apps.len() == 1 {
            Ok(serde_json::to_string_pretty(
                &PortableAppConfig::from_config(&apps[0]),
            )?)
        } else {
            let bundle = PortableAppBundle {
                schema_version: CURRENT_SCHEMA_VERSION,
                apps: apps.iter().map(PortableAppConfig::from_config).collect(),
            };
            Ok(serde_json::to_string_pretty(&bundle)?)
        }
    } else if apps.len() == 1 {
        Ok(serde_json::to_string_pretty(&apps[0])?)
    } else {
        let bundle = AppBundle {
            schema_version: CURRENT_SCHEMA_VERSION,
            apps: apps.to_vec(),
        };
        Ok(serde_json::to_string_pretty(&bundle)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_spec_example_1_html_page() {
        let raw = r#"{
          "schema_version": 1,
          "name": "Example Vendor App",
          "source_type": "html_page",
          "source_url": "https://vendor.example.org/downloads",
          "discovery": {
            "link_css_selector": "a[href$='.rpm']",
            "link_regex": "example-app-([0-9.]+)-x86_64\\.rpm$",
            "version_capture_group": 1,
            "sort_by": "semver_desc"
          },
          "verification": {
            "allowed_domains": ["vendor.example.org", "cdn.vendor.example.org"],
            "checksum_type": "sha512",
            "checksum_url_template": "{download_url}.sha512"
          },
          "package": {
            "format": "rpm",
            "installed_package_name": "example-app",
            "track_only": false
          }
        }"#;

        let apps = parse_import_json(raw).expect("valid example 1");
        assert_eq!(apps.len(), 1);
        let app = &apps[0];
        assert_eq!(app.id, "example-vendor-app");
        assert_eq!(app.source_type, SourceType::HtmlPage);
        assert_eq!(app.verification.checksum_type, ChecksumType::Sha512);
        assert_eq!(
            app.verification.allowed_domains,
            vec!["vendor.example.org", "cdn.vendor.example.org"]
        );
        assert_eq!(app.package.format, PackageFormat::Rpm);
    }

    #[test]
    fn parses_spec_example_2_json_manifest() {
        let raw = r#"{
          "schema_version": 1,
          "name": "Proton Mail Desktop (Fedora RPM)",
          "source_type": "json_manifest",
          "source_url": "https://proton.me/download/mail/linux/version.json",
          "discovery": {
            "json_filter": "CategoryName == 'Stable' && File.Identifier == '.rpm (Fedora/RHEL)'",
            "version_jsonpath": "$.Releases[0].Version",
            "download_url_jsonpath": "$.Releases[0].File[?(@.Identifier=='.rpm (Fedora/RHEL)')].Url",
            "sort_by": "semver_desc"
          },
          "verification": {
            "allowed_domains": ["proton.me"],
            "checksum_type": "sha512",
            "checksum_jsonpath": "$.Releases[0].File[?(@.Identifier=='.rpm (Fedora/RHEL)')].Sha512CheckSum"
          },
          "package": {
            "format": "rpm",
            "installed_package_name": "proton-mail",
            "track_only": false
          }
        }"#;

        let apps = parse_import_json(raw).expect("valid example 2");
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].id, "proton-mail-desktop-fedora-rpm");
        assert_eq!(apps[0].source_type, SourceType::JsonManifest);
    }

    #[test]
    fn git_forge_auto_populates_github_domains() {
        let raw = r#"{
          "schema_version": 1,
          "name": "Demo CLI",
          "source_type": "git_forge",
          "source_url": "https://github.com/example/demo",
          "discovery": {
            "asset_regex": "demo-linux-x86_64\\.AppImage$"
          },
          "package": {
            "format": "appimage"
          }
        }"#;

        let apps = parse_import_json(raw).expect("valid github config");
        let app = &apps[0];
        assert_eq!(app.discovery.forge_kind, Some(ForgeKind::Github));
        assert_eq!(
            app.verification.allowed_domains,
            vec![
                "github.com",
                "api.github.com",
                "objects.githubusercontent.com",
                "release-assets.githubusercontent.com"
            ]
        );
    }

    #[test]
    fn rejects_unknown_fields_and_invalid_schema() {
        let with_hook = r#"{
          "schema_version": 1,
          "name": "Unsafe",
          "source_type": "direct_url",
          "source_url": "https://example.org/app.AppImage",
          "post_install_hook": "rm -rf /",
          "package": { "format": "appimage" }
        }"#;
        assert!(parse_import_json(with_hook).is_err());

        let wrong_version = r#"{
          "schema_version": 2,
          "name": "Future",
          "source_type": "direct_url",
          "source_url": "https://example.org/app.AppImage",
          "package": { "format": "appimage" }
        }"#;
        assert!(parse_import_json(wrong_version).is_err());
    }

    #[test]
    fn rejects_flag_like_package_name() {
        let raw = r#"{
          "schema_version": 1,
          "name": "Bad Pkg",
          "source_type": "direct_url",
          "source_url": "https://example.org/app.rpm",
          "package": {
            "format": "rpm",
            "installed_package_name": "--eval=%(id)"
          }
        }"#;
        assert!(parse_import_json(raw).is_err());
    }

    #[test]
    fn bundle_round_trip() {
        let a = r#"{
          "schema_version": 1,
          "name": "App One",
          "source_type": "direct_url",
          "source_url": "https://a.example.org/app.AppImage",
          "package": { "format": "appimage" }
        }"#;
        let b = r#"{
          "schema_version": 1,
          "name": "App Two",
          "source_type": "direct_url",
          "source_url": "https://b.example.org/app.deb",
          "package": { "format": "deb" }
        }"#;
        let mut apps = parse_import_json(a).unwrap();
        apps.extend(parse_import_json(b).unwrap());

        let exported = format_export_json(&apps).unwrap();
        let reimported = parse_import_json(&exported).unwrap();
        assert_eq!(apps, reimported);
    }

    #[test]
    fn flatpak_format_round_trips_and_displays() {
        let raw = r#"{
          "schema_version": 1,
          "name": "Example Flatpak",
          "source_type": "git_forge",
          "source_url": "https://github.com/example/flatapp",
          "discovery": {
            "asset_regex": "example-x86_64\\.flatpak$"
          },
          "package": {
            "format": "flatpak",
            "installed_package_name": "org.example.FlatApp"
          }
        }"#;
        let apps = parse_import_json(raw).expect("valid flatpak config");
        assert_eq!(apps[0].package.format, PackageFormat::Flatpak);
        assert_eq!(apps[0].package.format.to_string(), "flatpak");
        let serialized = format_export_json(&apps).unwrap();
        assert!(serialized.contains("\"format\": \"flatpak\""));
    }

    #[test]
    fn portable_export_strips_local_paths_and_default_fields() {
        let mut app = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: "portable-demo".to_string(),
            name: "Portable Demo".to_string(),
            source_type: SourceType::DirectUrl,
            source_url: "https://example.org/app.AppImage".to_string(),
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig::default(),
            verification: VerificationConfig {
                allowed_domains: vec!["example.org".to_string()],
                ..VerificationConfig::default()
            },
            package: PackageConfig {
                format: PackageFormat::Appimage,
                installed_package_name: None,
                track_only: false,
                download_dir: Some(PathBuf::from("/home/alice/custom-downloads")),
            },
        };
        app.normalize_and_validate().unwrap();

        let single_json = format_export_json_with_options(
            std::slice::from_ref(&app),
            ExportOptions { portable: true },
        )
        .unwrap();
        let val: serde_json::Value = serde_json::from_str(&single_json).unwrap();
        assert!(val.get("follow_redirects").is_none());
        assert!(val.get("custom_headers").is_none());
        assert!(val.get("discovery").is_none());
        assert!(val["package"].get("download_dir").is_none());
        assert!(val["package"].get("track_only").is_none());
        assert!(val["verification"].get("checksum_type").is_none());
        assert_eq!(
            val["verification"]["allowed_domains"],
            serde_json::json!(["example.org"])
        );

        let reimported = parse_import_json(&single_json).unwrap();
        assert_eq!(reimported[0].package.download_dir, None);
        assert_eq!(reimported[0].id, "portable-demo");

        // Non-default fields survive portable export and bundle re-imports cleanly.
        let mut app2 = app.clone();
        app2.id = "portable-custom".to_string();
        app2.name = "Portable Custom".to_string();
        app2.follow_redirects = false;
        app2.discovery.include_prereleases = true;
        app2.discovery.sort_by = SortBy::PageOrder;
        app2.discovery.version_capture_group = 2;
        app2.verification.checksum_type = ChecksumType::Sha256;
        app2.verification.checksum_url_template = Some("{download_url}.sha256".to_string());
        app2.package.track_only = true;
        app2.package.download_dir = Some(PathBuf::from("/tmp/should-strip"));

        let bundle_json =
            format_export_json_with_options(&[app, app2], ExportOptions { portable: true })
                .unwrap();
        assert!(!bundle_json.contains("/home/alice/custom-downloads"));
        assert!(!bundle_json.contains("/tmp/should-strip"));
        let bundle_val: serde_json::Value = serde_json::from_str(&bundle_json).unwrap();
        assert_eq!(bundle_val["schema_version"], 1);
        assert_eq!(bundle_val["apps"].as_array().unwrap().len(), 2);
        let second = &bundle_val["apps"][1];
        assert_eq!(second["follow_redirects"], false);
        assert_eq!(second["discovery"]["include_prereleases"], true);
        assert_eq!(second["discovery"]["sort_by"], "page_order");
        assert_eq!(second["discovery"]["version_capture_group"], 2);
        assert_eq!(second["verification"]["checksum_type"], "sha256");
        assert_eq!(second["package"]["track_only"], true);

        let round_trip = parse_import_json(&bundle_json).unwrap();
        assert_eq!(round_trip.len(), 2);
        assert_eq!(
            round_trip[1].verification.checksum_type,
            ChecksumType::Sha256
        );
        assert!(round_trip[1].package.track_only);
        assert_eq!(round_trip[1].package.download_dir, None);
    }

    #[test]
    fn rejects_reserved_system_command_ids() {
        for &reserved in RESERVED_APP_IDS {
            let err = validate_id(reserved).unwrap_err();
            assert!(
                matches!(err, GetVeError::ConfigInvalid(ref msg) if msg.contains("reserved")),
                "expected reserved rejection for '{reserved}', got: {err}"
            );
        }
        assert!(validate_id("my-safe-app").is_ok());
        assert!(validate_id("getve-self").is_ok());
    }

    #[test]
    fn enforces_https_on_all_url_fields() {
        let http_source = r#"{
          "schema_version": 1,
          "name": "Insecure Source",
          "source_type": "direct_url",
          "source_url": "http://example.org/app.AppImage",
          "package": { "format": "appimage" }
        }"#;
        assert!(parse_import_json(http_source).is_err());

        let http_gpg = r#"{
          "schema_version": 1,
          "name": "Insecure GPG",
          "source_type": "direct_url",
          "source_url": "https://example.org/app.rpm",
          "verification": {
            "gpg_key_url": "http://example.org/key.asc"
          },
          "package": { "format": "rpm" }
        }"#;
        assert!(parse_import_json(http_gpg).is_err());

        let http_checksum = r#"{
          "schema_version": 1,
          "name": "Insecure Checksum",
          "source_type": "direct_url",
          "source_url": "https://example.org/app.rpm",
          "verification": {
            "checksum_type": "sha256",
            "checksum_url_template": "http://example.org/SHA256SUMS"
          },
          "package": { "format": "rpm" }
        }"#;
        assert!(parse_import_json(http_checksum).is_err());

        // Relative and {download_url} templates remain valid.
        let relative_checksum = r#"{
          "schema_version": 1,
          "name": "Safe Checksum",
          "source_type": "direct_url",
          "source_url": "https://example.org/app.rpm",
          "verification": {
            "checksum_type": "sha256",
            "checksum_url_template": "{download_url}.sha256"
          },
          "package": { "format": "rpm" }
        }"#;
        assert!(parse_import_json(relative_checksum).is_ok());
    }

    #[test]
    fn parses_and_validates_apt_repo_config() {
        let valid = r#"{
          "schema_version": 1,
          "name": "Example APT Package",
          "source_type": "apt_repo",
          "source_url": "https://repo.example.org/apt/dists/stable/main/binary-amd64/Packages.gz",
          "discovery": {
            "apt_package_name": "example-desktop",
            "apt_architecture": "amd64"
          },
          "package": {
            "format": "deb",
            "installed_package_name": "example-desktop"
          }
        }"#;
        let apps = parse_import_json(valid).expect("valid apt_repo config");
        assert_eq!(apps[0].source_type, SourceType::AptRepo);
        assert_eq!(apps[0].source_type.to_string(), "apt_repo");
        assert_eq!(
            apps[0].discovery.apt_package_name.as_deref(),
            Some("example-desktop")
        );
        assert_eq!(apps[0].discovery.apt_architecture.as_deref(), Some("amd64"));
        assert_eq!(
            apps[0].verification.allowed_domains,
            vec!["repo.example.org"]
        );

        let portable =
            format_export_json_with_options(&apps, ExportOptions { portable: true }).unwrap();
        assert!(portable.contains("\"apt_package_name\": \"example-desktop\""));
        assert!(portable.contains("\"apt_architecture\": \"amd64\""));
        let round_trip = parse_import_json(&portable).unwrap();
        assert_eq!(round_trip, apps);

        // Missing apt_package_name must fail validation.
        let missing_pkg = r#"{
          "schema_version": 1,
          "name": "Missing APT Package",
          "source_type": "apt_repo",
          "source_url": "https://repo.example.org/apt/dists/stable/main/binary-amd64/Packages",
          "package": { "format": "deb" }
        }"#;
        assert!(parse_import_json(missing_pkg).is_err());

        // Invalid apt_architecture must fail validation.
        let bad_arch = r#"{
          "schema_version": 1,
          "name": "Bad Arch",
          "source_type": "apt_repo",
          "source_url": "https://repo.example.org/apt/dists/stable/main/binary-amd64/Packages",
          "discovery": {
            "apt_package_name": "example-desktop",
            "apt_architecture": "../amd64"
          },
          "package": { "format": "deb" }
        }"#;
        assert!(parse_import_json(bad_arch).is_err());
    }
}
