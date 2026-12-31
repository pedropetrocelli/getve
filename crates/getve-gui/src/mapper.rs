use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context, Result, bail};
use getve_core::config::parse_import_json;
use getve_core::{
    AppConfig, AppStatus, AppSummary, AutoDownloadMode, AutoInstallMode, CURRENT_SCHEMA_VERSION,
    CatalogFilter, CatalogRecipeEntry, CheckInterval, ChecksumType, DashboardGroupBy,
    DashboardSortOrder, DiscoveryConfig, ForgeKind, GitForgeAssetPreset, HostCapabilities,
    InstallCapability, InstallPlan, PackageConfig, PackageFormat, SortBy, SourceType, TestReport,
    ThemePreference, TimerStatus, UserSettings, VerificationConfig, VerificationStatus, XdgPaths,
    filter_catalog_recipes,
};

use crate::ui::{
    AppFormData, AppRowData, CatalogRecipeRowData, ImportPreviewItem, InstallModalData,
    SettingsData, TestPreviewData,
};

pub fn source_type_from_index(idx: i32) -> SourceType {
    match idx {
        0 => SourceType::GitForge,
        1 => SourceType::JsonManifest,
        2 => SourceType::HtmlPage,
        _ => SourceType::DirectUrl,
    }
}

pub fn source_type_to_index(st: SourceType) -> i32 {
    match st {
        SourceType::GitForge => 0,
        SourceType::JsonManifest => 1,
        SourceType::HtmlPage => 2,
        SourceType::DirectUrl => 3,
    }
}

pub fn forge_kind_from_index(idx: i32) -> Option<ForgeKind> {
    match idx {
        1 => Some(ForgeKind::Github),
        2 => Some(ForgeKind::Gitlab),
        3 => Some(ForgeKind::Gitea),
        4 => Some(ForgeKind::Forgejo),
        5 => Some(ForgeKind::Codeberg),
        _ => None,
    }
}

pub fn forge_kind_to_index(fk: Option<ForgeKind>) -> i32 {
    match fk {
        None => 0,
        Some(ForgeKind::Github) => 1,
        Some(ForgeKind::Gitlab) => 2,
        Some(ForgeKind::Gitea) => 3,
        Some(ForgeKind::Forgejo) => 4,
        Some(ForgeKind::Codeberg) => 5,
    }
}

pub fn sort_by_from_index(idx: i32) -> SortBy {
    match idx {
        1 => SortBy::PageOrder,
        2 => SortBy::LexicographicalDesc,
        _ => SortBy::SemverDesc,
    }
}

pub fn sort_by_to_index(sb: SortBy) -> i32 {
    match sb {
        SortBy::SemverDesc => 0,
        SortBy::PageOrder => 1,
        SortBy::LexicographicalDesc => 2,
    }
}

pub fn checksum_type_from_index(idx: i32) -> ChecksumType {
    match idx {
        1 => ChecksumType::Sha256,
        2 => ChecksumType::Sha512,
        _ => ChecksumType::None,
    }
}

pub fn checksum_type_to_index(ct: ChecksumType) -> i32 {
    match ct {
        ChecksumType::None => 0,
        ChecksumType::Sha256 => 1,
        ChecksumType::Sha512 => 2,
    }
}

pub fn package_format_from_index(idx: i32) -> PackageFormat {
    match idx {
        0 => PackageFormat::Rpm,
        1 => PackageFormat::Deb,
        2 => PackageFormat::ArchPkg,
        3 => PackageFormat::Appimage,
        4 => PackageFormat::Flatpak,
        5 => PackageFormat::Tarball,
        _ => PackageFormat::Binary,
    }
}

pub fn package_format_to_index(fmt: PackageFormat) -> i32 {
    match fmt {
        PackageFormat::Rpm => 0,
        PackageFormat::Deb => 1,
        PackageFormat::ArchPkg => 2,
        PackageFormat::Appimage => 3,
        PackageFormat::Flatpak => 4,
        PackageFormat::Tarball => 5,
        PackageFormat::Binary => 6,
    }
}

pub fn asset_preset_from_index(idx: i32) -> GitForgeAssetPreset {
    GitForgeAssetPreset::ALL
        .get(idx.max(0) as usize)
        .copied()
        .unwrap_or(GitForgeAssetPreset::Custom)
}

pub fn asset_preset_to_index(preset: GitForgeAssetPreset) -> i32 {
    GitForgeAssetPreset::ALL
        .iter()
        .position(|&item| item == preset)
        .unwrap_or(GitForgeAssetPreset::ALL.len() - 1) as i32
}

pub fn sort_order_from_index(idx: i32) -> DashboardSortOrder {
    match idx {
        1 => DashboardSortOrder::RecentlyUpdated,
        _ => DashboardSortOrder::Alphabetical,
    }
}

pub fn sort_order_to_index(order: DashboardSortOrder) -> i32 {
    match order {
        DashboardSortOrder::Alphabetical => 0,
        DashboardSortOrder::RecentlyUpdated => 1,
    }
}

pub fn group_by_from_index(idx: i32) -> DashboardGroupBy {
    match idx {
        1 => DashboardGroupBy::Installed,
        2 => DashboardGroupBy::Source,
        _ => DashboardGroupBy::None,
    }
}

pub fn group_by_to_index(group: DashboardGroupBy) -> i32 {
    match group {
        DashboardGroupBy::None => 0,
        DashboardGroupBy::Installed => 1,
        DashboardGroupBy::Source => 2,
    }
}

pub fn check_interval_from_index(idx: i32) -> CheckInterval {
    CheckInterval::ALL
        .get(idx.max(0) as usize)
        .copied()
        .unwrap_or(CheckInterval::Hours24)
}

pub fn check_interval_to_index(interval: CheckInterval) -> i32 {
    CheckInterval::ALL
        .iter()
        .position(|&item| item == interval)
        .unwrap_or(6) as i32
}

pub fn theme_from_index(idx: i32) -> ThemePreference {
    match idx {
        1 => ThemePreference::Dark,
        2 => ThemePreference::Light,
        _ => ThemePreference::System,
    }
}

pub fn theme_to_index(theme: ThemePreference) -> i32 {
    match theme {
        ThemePreference::System => 0,
        ThemePreference::Dark => 1,
        ThemePreference::Light => 2,
    }
}

pub fn auto_download_mode_from_index(idx: i32) -> AutoDownloadMode {
    match idx {
        1 => AutoDownloadMode::FlaggedOnly,
        2 => AutoDownloadMode::All,
        _ => AutoDownloadMode::None,
    }
}

pub fn auto_download_mode_to_index(mode: AutoDownloadMode) -> i32 {
    match mode {
        AutoDownloadMode::None => 0,
        AutoDownloadMode::FlaggedOnly => 1,
        AutoDownloadMode::All => 2,
    }
}

pub fn auto_install_mode_from_index(idx: i32) -> AutoInstallMode {
    match idx {
        1 => AutoInstallMode::NonAdminOnly,
        2 => AutoInstallMode::All,
        _ => AutoInstallMode::None,
    }
}

pub fn auto_install_mode_to_index(mode: AutoInstallMode) -> i32 {
    match mode {
        AutoInstallMode::None => 0,
        AutoInstallMode::NonAdminOnly => 1,
        AutoInstallMode::All => 2,
    }
}

pub fn status_key(status: &AppStatus) -> &'static str {
    match status {
        AppStatus::UpdateAvailable => "update_available",
        AppStatus::UpToDate => "up_to_date",
        AppStatus::NotInstalled => "not_installed",
        AppStatus::DownloadOnly => "download_only",
        AppStatus::Held => "paused",
        AppStatus::Unknown => "unknown",
        AppStatus::Error => "error",
    }
}

pub fn status_label(status: &AppStatus) -> String {
    match status {
        AppStatus::Held => "Paused".to_string(),
        other => other.to_string(),
    }
}

pub fn host_summary(host: &HostCapabilities) -> String {
    let mut parts = vec![host.distro_name.clone()];
    let mgrs = package_managers_list(host);
    if !mgrs.is_empty() {
        parts.push(mgrs.join("/"));
    }
    if host.has_pkexec {
        parts.push("pkexec".to_string());
    }
    parts.join(" · ")
}

fn package_managers_list(host: &HostCapabilities) -> Vec<&'static str> {
    let mut mgrs = Vec::new();
    if host.has_dnf {
        mgrs.push("dnf");
    }
    if host.has_zypper {
        mgrs.push("zypper");
    }
    if host.has_apt {
        mgrs.push("apt");
    }
    if host.has_pacman {
        mgrs.push("pacman");
    }
    if host.has_flatpak {
        mgrs.push("flatpak");
    }
    mgrs
}

/// Cached dashboard entry pairing core summary metadata with a pre-loaded Slint image.
#[derive(Clone)]
pub struct CachedAppEntry {
    pub summary: AppSummary,
    pub icon: slint::Image,
    pub has_icon: bool,
}

pub fn monogram_for_name(name: &str) -> String {
    name.chars()
        .find(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase().to_string())
        .unwrap_or_else(|| "?".to_string())
}

/// Cached icon entry tracking file metadata so unchanged icons are reused across refreshes.
#[derive(Clone)]
struct CachedIconEntry {
    fingerprint: Option<(SystemTime, u64)>,
    image: slint::Image,
    has_icon: bool,
}

/// Incremental UI icon cache that only evicts removed or changed icon paths.
#[derive(Default)]
pub struct UiIconCache {
    entries: HashMap<PathBuf, CachedIconEntry>,
}

impl UiIconCache {
    pub fn get_or_load(&mut self, path: Option<&Path>) -> (slint::Image, bool) {
        let Some(p) = path else {
            return (slint::Image::default(), false);
        };
        let current_fp = icon_file_fingerprint(p);
        if let Some(entry) = self.entries.get(p)
            && entry.fingerprint == current_fp
        {
            return (entry.image.clone(), entry.has_icon);
        }
        let (image, has_icon) = load_row_icon(Some(p));
        self.entries.insert(
            p.to_path_buf(),
            CachedIconEntry {
                fingerprint: current_fp,
                image: image.clone(),
                has_icon,
            },
        );
        (image, has_icon)
    }

    /// Retains unchanged active icon paths and evicts only removed or modified ones.
    pub fn retain_active_paths(&mut self, active_paths: &HashSet<PathBuf>) {
        self.entries.retain(|path, entry| {
            active_paths.contains(path) && entry.fingerprint == icon_file_fingerprint(path)
        });
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub fn contains(&self, path: &Path) -> bool {
        self.entries.contains_key(path)
    }
}

fn icon_file_fingerprint(path: &Path) -> Option<(SystemTime, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    let modified = meta.modified().ok()?;
    Some((modified, meta.len()))
}

pub fn load_row_icon(path: Option<&Path>) -> (slint::Image, bool) {
    let Some(p) = path else {
        return (slint::Image::default(), false);
    };
    match slint::Image::load_from_path(p) {
        Ok(img) => (img, true),
        Err(_) => (slint::Image::default(), false),
    }
}

#[cfg(test)]
pub fn summary_to_row(summary: &AppSummary) -> AppRowData {
    summary_to_row_with_icon(summary, slint::Image::default(), false, false, "")
}

pub fn summary_to_row_with_icon(
    summary: &AppSummary,
    icon: slint::Image,
    has_icon: bool,
    show_group_header: bool,
    group_header: &str,
) -> AppRowData {
    let (can_install, requires_elevation) = match &summary.capability {
        InstallCapability::InstallableRootless => (true, false),
        InstallCapability::InstallableRequiresElevation { .. } => (true, true),
        InstallCapability::DownloadOnly { .. } => (false, false),
    };

    AppRowData {
        id: summary.id.clone().into(),
        name: summary.name.clone().into(),
        source_type_label: summary.source_type.to_string().into(),
        format_label: summary.format.to_string().into(),
        capability_label: summary.capability.to_string().into(),
        installed_version: summary.installed_version.clone().unwrap_or_default().into(),
        latest_version: summary.latest_version.clone().unwrap_or_default().into(),
        status_key: status_key(&summary.status).into(),
        status_label: status_label(&summary.status).into(),
        last_error: summary.last_error.clone().unwrap_or_default().into(),
        can_install,
        requires_elevation,
        has_update: summary.status == AppStatus::UpdateAvailable,
        icon,
        has_icon,
        monogram: monogram_for_name(&summary.name).into(),
        show_group_header,
        group_header: group_header.into(),
        auto_download: summary.auto_download,
        has_release_notes: summary
            .latest_release_notes
            .as_deref()
            .is_some_and(|n| !n.trim().is_empty()),
        hold_updates: summary.hold_updates,
        skipped_version: summary.skipped_version.clone().unwrap_or_default().into(),
        has_restore_point: summary.has_restore_point,
        latest_restore_version: summary
            .latest_restore_version
            .clone()
            .unwrap_or_default()
            .into(),
    }
}

pub fn prepare_dashboard_rows(
    entries: &[CachedAppEntry],
    query: &str,
    status_filter: i32,
    sort_order: DashboardSortOrder,
    group_by: DashboardGroupBy,
) -> Vec<AppRowData> {
    let needle = query.trim().to_ascii_lowercase();
    let filtered: Vec<&CachedAppEntry> = entries
        .iter()
        .filter(|entry| {
            let s = &entry.summary;
            let matches_text = needle.is_empty()
                || s.name.to_ascii_lowercase().contains(&needle)
                || s.id.to_ascii_lowercase().contains(&needle);
            if !matches_text {
                return false;
            }
            match status_filter {
                1 => s.status == AppStatus::UpdateAvailable,
                2 => s.status == AppStatus::DownloadOnly,
                3 => s.status == AppStatus::Error,
                _ => true,
            }
        })
        .collect();

    let sort_slice = |items: &mut Vec<&CachedAppEntry>| {
        items.sort_by(|a, b| match sort_order {
            DashboardSortOrder::Alphabetical => a
                .summary
                .name
                .to_ascii_lowercase()
                .cmp(&b.summary.name.to_ascii_lowercase())
                .then_with(|| a.summary.id.cmp(&b.summary.id)),
            DashboardSortOrder::RecentlyUpdated => b
                .summary
                .last_updated_at
                .cmp(&a.summary.last_updated_at)
                .then_with(|| {
                    a.summary
                        .name
                        .to_ascii_lowercase()
                        .cmp(&b.summary.name.to_ascii_lowercase())
                })
                .then_with(|| a.summary.id.cmp(&b.summary.id)),
        });
    };

    let mut out = Vec::with_capacity(filtered.len());
    match group_by {
        DashboardGroupBy::None => {
            let mut items = filtered;
            sort_slice(&mut items);
            for entry in items {
                out.push(summary_to_row_with_icon(
                    &entry.summary,
                    entry.icon.clone(),
                    entry.has_icon,
                    false,
                    "",
                ));
            }
        }
        DashboardGroupBy::Installed => {
            let mut installed = Vec::new();
            let mut not_installed = Vec::new();
            for entry in filtered {
                if entry.summary.installed_version.is_some() {
                    installed.push(entry);
                } else {
                    not_installed.push(entry);
                }
            }
            for (label, mut items) in [("Installed", installed), ("Not Installed", not_installed)] {
                if items.is_empty() {
                    continue;
                }
                sort_slice(&mut items);
                let header = format!("{label} ({})", items.len());
                for (idx, entry) in items.into_iter().enumerate() {
                    out.push(summary_to_row_with_icon(
                        &entry.summary,
                        entry.icon.clone(),
                        entry.has_icon,
                        idx == 0,
                        if idx == 0 { &header } else { "" },
                    ));
                }
            }
        }
        DashboardGroupBy::Source => {
            let groups = [
                (SourceType::GitForge, "Git Forge"),
                (SourceType::JsonManifest, "JSON Manifest"),
                (SourceType::HtmlPage, "HTML Page"),
                (SourceType::DirectUrl, "Direct URL"),
            ];
            for (src, label) in groups {
                let mut items: Vec<&CachedAppEntry> = filtered
                    .iter()
                    .copied()
                    .filter(|e| e.summary.source_type == src)
                    .collect();
                if items.is_empty() {
                    continue;
                }
                sort_slice(&mut items);
                let header = format!("{label} ({})", items.len());
                for (idx, entry) in items.into_iter().enumerate() {
                    out.push(summary_to_row_with_icon(
                        &entry.summary,
                        entry.icon.clone(),
                        entry.has_icon,
                        idx == 0,
                        if idx == 0 { &header } else { "" },
                    ));
                }
            }
        }
    }

    out
}

pub fn empty_app_form() -> AppFormData {
    AppFormData {
        is_edit: false,
        id: "".into(),
        name: "".into(),
        source_type_index: source_type_to_index(SourceType::GitForge),
        source_url: "".into(),
        follow_redirects: true,
        custom_headers_text: "".into(),
        forge_kind_index: 0,
        include_prereleases: false,
        asset_preset_index: asset_preset_to_index(GitForgeAssetPreset::Custom),
        asset_regex: "".into(),
        link_css_selector: "".into(),
        link_regex: "".into(),
        version_css_selector: "".into(),
        version_regex: "".into(),
        version_capture_group: "1".into(),
        version_jsonpath: "".into(),
        download_url_jsonpath: "".into(),
        json_filter: "".into(),
        release_notes_jsonpath: "".into(),
        sort_by_index: sort_by_to_index(SortBy::SemverDesc),
        allowed_domains_text: "".into(),
        checksum_type_index: checksum_type_to_index(ChecksumType::None),
        checksum_jsonpath: "".into(),
        checksum_url_template: "".into(),
        checksum_regex: "".into(),
        gpg_key_url: "".into(),
        package_format_index: package_format_to_index(PackageFormat::Appimage),
        installed_package_name: "".into(),
        track_only: false,
        download_dir: "".into(),
        show_all_discovery_fields: false,
        auto_download: false,
    }
}

pub fn app_config_to_form(app: &AppConfig, is_edit: bool, auto_download: bool) -> AppFormData {
    let custom_headers_text = app
        .custom_headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n");

    let allowed_domains_text = app.verification.allowed_domains.join("\n");

    AppFormData {
        is_edit,
        id: app.id.clone().into(),
        name: app.name.clone().into(),
        source_type_index: source_type_to_index(app.source_type),
        source_url: app.source_url.clone().into(),
        follow_redirects: app.follow_redirects,
        custom_headers_text: custom_headers_text.into(),
        forge_kind_index: forge_kind_to_index(app.discovery.forge_kind),
        include_prereleases: app.discovery.include_prereleases,
        asset_preset_index: asset_preset_to_index(GitForgeAssetPreset::detect_for_host(
            app.discovery.asset_regex.as_deref(),
            app.package.format,
        )),
        asset_regex: app.discovery.asset_regex.clone().unwrap_or_default().into(),
        link_css_selector: app
            .discovery
            .link_css_selector
            .clone()
            .unwrap_or_default()
            .into(),
        link_regex: app.discovery.link_regex.clone().unwrap_or_default().into(),
        version_css_selector: app
            .discovery
            .version_css_selector
            .clone()
            .unwrap_or_default()
            .into(),
        version_regex: app
            .discovery
            .version_regex
            .clone()
            .unwrap_or_default()
            .into(),
        version_capture_group: app.discovery.version_capture_group.to_string().into(),
        version_jsonpath: app
            .discovery
            .version_jsonpath
            .clone()
            .unwrap_or_default()
            .into(),
        download_url_jsonpath: app
            .discovery
            .download_url_jsonpath
            .clone()
            .unwrap_or_default()
            .into(),
        json_filter: app.discovery.json_filter.clone().unwrap_or_default().into(),
        release_notes_jsonpath: app
            .discovery
            .release_notes_jsonpath
            .clone()
            .unwrap_or_default()
            .into(),
        sort_by_index: sort_by_to_index(app.discovery.sort_by),
        allowed_domains_text: allowed_domains_text.into(),
        checksum_type_index: checksum_type_to_index(app.verification.checksum_type),
        checksum_jsonpath: app
            .verification
            .checksum_jsonpath
            .clone()
            .unwrap_or_default()
            .into(),
        checksum_url_template: app
            .verification
            .checksum_url_template
            .clone()
            .unwrap_or_default()
            .into(),
        checksum_regex: app
            .verification
            .checksum_regex
            .clone()
            .unwrap_or_default()
            .into(),
        gpg_key_url: app
            .verification
            .gpg_key_url
            .clone()
            .unwrap_or_default()
            .into(),
        package_format_index: package_format_to_index(app.package.format),
        installed_package_name: app
            .package
            .installed_package_name
            .clone()
            .unwrap_or_default()
            .into(),
        track_only: app.package.track_only,
        download_dir: app
            .package
            .download_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default()
            .into(),
        show_all_discovery_fields: false,
        auto_download,
    }
}

pub fn form_to_app_config(form: &AppFormData) -> Result<AppConfig> {
    let custom_headers = parse_headers_text(form.custom_headers_text.as_str())?;
    let allowed_domains = parse_domains_text(form.allowed_domains_text.as_str());

    let group_str = form.version_capture_group.trim();
    let version_capture_group = if group_str.is_empty() {
        1usize
    } else {
        group_str
            .parse::<usize>()
            .with_context(|| format!("invalid version_capture_group '{group_str}'"))?
    };

    let mut cfg = AppConfig {
        schema_version: CURRENT_SCHEMA_VERSION,
        id: form.id.trim().to_string(),
        name: form.name.trim().to_string(),
        source_type: source_type_from_index(form.source_type_index),
        source_url: form.source_url.trim().to_string(),
        custom_headers,
        follow_redirects: form.follow_redirects,
        discovery: DiscoveryConfig {
            forge_kind: forge_kind_from_index(form.forge_kind_index),
            include_prereleases: form.include_prereleases,
            asset_regex: opt_trimmed(form.asset_regex.as_str()),
            link_css_selector: opt_trimmed(form.link_css_selector.as_str()),
            link_regex: opt_trimmed(form.link_regex.as_str()),
            version_css_selector: opt_trimmed(form.version_css_selector.as_str()),
            version_regex: opt_trimmed(form.version_regex.as_str()),
            version_capture_group,
            version_jsonpath: opt_trimmed(form.version_jsonpath.as_str()),
            download_url_jsonpath: opt_trimmed(form.download_url_jsonpath.as_str()),
            json_filter: opt_trimmed(form.json_filter.as_str()),
            release_notes_jsonpath: opt_trimmed(form.release_notes_jsonpath.as_str()),
            sort_by: sort_by_from_index(form.sort_by_index),
        },
        verification: VerificationConfig {
            allowed_domains,
            checksum_type: checksum_type_from_index(form.checksum_type_index),
            checksum_jsonpath: opt_trimmed(form.checksum_jsonpath.as_str()),
            checksum_url_template: opt_trimmed(form.checksum_url_template.as_str()),
            checksum_regex: opt_trimmed(form.checksum_regex.as_str()),
            gpg_key_url: opt_trimmed(form.gpg_key_url.as_str()),
        },
        package: PackageConfig {
            format: package_format_from_index(form.package_format_index),
            installed_package_name: opt_trimmed(form.installed_package_name.as_str()),
            track_only: form.track_only,
            download_dir: opt_trimmed(form.download_dir.as_str()).map(PathBuf::from),
        },
    };

    cfg.normalize_and_validate()?;
    Ok(cfg)
}

fn opt_trimmed(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn parse_headers_text(raw: &str) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            bail!(
                "invalid custom header on line {}: '{}' (expected 'Name: Value')",
                idx + 1,
                trimmed
            );
        };
        let key = k.trim();
        if key.is_empty() {
            bail!("empty header name on line {}", idx + 1);
        }
        map.insert(key.to_string(), v.trim().to_string());
    }
    Ok(map)
}

fn parse_domains_text(raw: &str) -> Vec<String> {
    raw.split([',', '\n', '\r', ';', ' ', '\t'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn empty_test_preview() -> TestPreviewData {
    TestPreviewData {
        has_result: false,
        is_running: false,
        is_error: false,
        error_message: "".into(),
        selected_version: "".into(),
        download_url: "".into(),
        filename: "".into(),
        candidates_evaluated: "".into(),
        capability_label: "".into(),
        installed_version: "".into(),
        update_available: false,
        checksum_summary: "".into(),
        checksum_is_warning: false,
        redirect_trace: "".into(),
        notes: "".into(),
    }
}

pub fn running_test_preview() -> TestPreviewData {
    TestPreviewData {
        is_running: true,
        ..empty_test_preview()
    }
}

pub fn test_report_to_preview(report: &TestReport) -> TestPreviewData {
    let (checksum_summary, checksum_is_warning) = match (
        &report.expected_checksum_digest,
        &report.checksum_preview_error,
    ) {
        (Some(digest), _) => (digest.clone(), false),
        (None, Some(err)) => (format!("Warning: {err}"), true),
        (None, None) => ("Not configured (checksum_type = none)".to_string(), true),
    };

    TestPreviewData {
        has_result: true,
        is_running: false,
        is_error: false,
        error_message: "".into(),
        selected_version: report.discovery.selected.version.clone().into(),
        download_url: report.discovery.selected.download_url.to_string().into(),
        filename: report
            .discovery
            .selected
            .filename
            .clone()
            .unwrap_or_default()
            .into(),
        candidates_evaluated: report.discovery.candidates_evaluated.to_string().into(),
        capability_label: report.capability.to_string().into(),
        installed_version: report
            .installed_version
            .clone()
            .unwrap_or_else(|| "(not installed)".to_string())
            .into(),
        update_available: report.update_available,
        checksum_summary: checksum_summary.into(),
        checksum_is_warning,
        redirect_trace: report.discovery.redirect_trace.join("\n").into(),
        notes: report.discovery.notes.join("\n").into(),
    }
}

pub fn test_error_to_preview(error: &str) -> TestPreviewData {
    TestPreviewData {
        has_result: true,
        is_running: false,
        is_error: true,
        error_message: error.into(),
        ..empty_test_preview()
    }
}

pub fn empty_install_modal() -> InstallModalData {
    InstallModalData {
        visible: false,
        is_running: false,
        requires_elevation: false,
        pkexec_available: false,
        app_id: "".into(),
        app_name: "".into(),
        format_label: "".into(),
        capability_label: "".into(),
        current_version: "".into(),
        new_version: "".into(),
        download_url: "".into(),
        local_file: "".into(),
        verification_summary: "".into(),
        verification_is_verified: false,
        elevation_command: "".into(),
        rootless_command: "".into(),
        target_paths_text: "".into(),
        error_message: "".into(),
    }
}

pub fn install_plan_to_modal(plan: &InstallPlan, pkexec_available: bool) -> InstallModalData {
    let requires_elevation = matches!(
        plan.capability,
        InstallCapability::InstallableRequiresElevation { .. }
    );
    let verification_is_verified = matches!(plan.verification, VerificationStatus::Verified { .. });
    let elevation_command = plan
        .elevation_command
        .as_ref()
        .map(|parts| parts.join(" "))
        .unwrap_or_default();
    let rootless_command = plan
        .rootless_command
        .as_ref()
        .map(|parts| parts.join(" "))
        .unwrap_or_default();
    let target_paths_text = plan
        .target_paths
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join("\n");

    InstallModalData {
        visible: true,
        is_running: false,
        requires_elevation,
        pkexec_available,
        app_id: plan.app_id.clone().into(),
        app_name: plan.app_name.clone().into(),
        format_label: plan.format.to_string().into(),
        capability_label: plan.capability.to_string().into(),
        current_version: plan
            .current_version
            .clone()
            .unwrap_or_else(|| "(not installed)".to_string())
            .into(),
        new_version: plan.new_version.clone().into(),
        download_url: plan.download_url.to_string().into(),
        local_file: plan.local_file.display().to_string().into(),
        verification_summary: plan.verification.to_string().into(),
        verification_is_verified,
        elevation_command: elevation_command.into(),
        rootless_command: rootless_command.into(),
        target_paths_text: target_paths_text.into(),
        error_message: "".into(),
    }
}

pub fn parse_import_preview(raw: &str) -> std::result::Result<Vec<ImportPreviewItem>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Paste JSON or open a .json file to validate.".to_string());
    }
    let apps = parse_import_json(trimmed).map_err(|e| e.to_string())?;
    if apps.is_empty() {
        return Err("The JSON payload contains zero apps.".to_string());
    }
    Ok(apps
        .into_iter()
        .map(|app| ImportPreviewItem {
            id: app.id.into(),
            name: app.name.into(),
            format_label: app.package.format.to_string().into(),
            source_type_label: app.source_type.to_string().into(),
            allowed_domains: app.verification.allowed_domains.join(", ").into(),
        })
        .collect())
}

pub fn catalog_format_filter_from_index(idx: i32) -> Option<PackageFormat> {
    match idx {
        1 => Some(PackageFormat::Rpm),
        2 => Some(PackageFormat::Deb),
        3 => Some(PackageFormat::ArchPkg),
        4 => Some(PackageFormat::Appimage),
        5 => Some(PackageFormat::Flatpak),
        6 => Some(PackageFormat::Tarball),
        7 => Some(PackageFormat::Binary),
        _ => None,
    }
}

pub fn prepare_catalog_rows(
    entries: &[CatalogRecipeEntry],
    query: &str,
    format_filter_index: i32,
    installable_only: bool,
    host: &HostCapabilities,
    tracked_ids: &HashSet<String>,
    selected_ids: &HashSet<String>,
) -> Vec<CatalogRecipeRowData> {
    let filter = CatalogFilter {
        query: query.to_string(),
        category: None,
        format: catalog_format_filter_from_index(format_filter_index),
    };
    let filtered = filter_catalog_recipes(entries, &filter);
    let mut rows = Vec::with_capacity(filtered.len());

    for entry in filtered {
        let capability = host.capability_for(&entry.app.package);
        let (is_installable, compatibility_key, compatibility_label) = match capability {
            InstallCapability::InstallableRootless => {
                (true, "up_to_date", "Installable (Rootless)")
            }
            InstallCapability::InstallableRequiresElevation { .. } => {
                (true, "up_to_date", "Installable (Root)")
            }
            InstallCapability::DownloadOnly { .. } => (false, "download_only", "Download Only"),
        };

        if installable_only && !is_installable {
            continue;
        }

        rows.push(CatalogRecipeRowData {
            id: entry.id.clone().into(),
            name: entry.name.clone().into(),
            description: entry.description.clone().into(),
            category: entry.category.clone().into(),
            tags_summary: entry.tags.join(", ").into(),
            source_url: entry.app.source_url.clone().into(),
            format_label: entry.app.package.format.to_string().into(),
            compatibility_key: compatibility_key.into(),
            compatibility_label: compatibility_label.into(),
            is_installable,
            already_tracked: tracked_ids.contains(&entry.id),
            selected: selected_ids.contains(&entry.id),
        });
    }

    rows
}

#[allow(clippy::too_many_arguments)]
pub fn settings_to_view_with_desktop(
    settings: &UserSettings,
    timer: Option<&TimerStatus>,
    host: &HostCapabilities,
    paths: &XdgPaths,
    status_message: &str,
    status_is_error: bool,
    tray_available: bool,
    desktop_status_message: &str,
    desktop_status_is_warning: bool,
) -> SettingsData {
    let mgrs = package_managers_list(host);
    let mgr_summary = if mgrs.is_empty() {
        "None detected (rootless formats only)".to_string()
    } else {
        mgrs.join(", ")
    };
    let pkexec_status = if host.has_pkexec {
        "Available".to_string()
    } else {
        "Not found (elevated GUI installs disabled)".to_string()
    };

    SettingsData {
        check_interval_index: check_interval_to_index(settings.check_interval),
        theme_index: theme_to_index(settings.theme),
        sort_order_index: sort_order_to_index(settings.sort_order),
        group_by_index: group_by_to_index(settings.group_by),
        recipe_catalog_url: settings.recipe_catalog_url.clone().into(),
        units_installed: timer.is_some_and(|t| t.units_installed),
        service_path: timer
            .map(|t| t.service_path.display().to_string())
            .unwrap_or_else(|| {
                paths
                    .systemd_user_dir()
                    .join(getve_core::SERVICE_UNIT_NAME)
                    .display()
                    .to_string()
            })
            .into(),
        timer_path: timer
            .map(|t| t.timer_path.display().to_string())
            .unwrap_or_else(|| {
                paths
                    .systemd_user_dir()
                    .join(getve_core::TIMER_UNIT_NAME)
                    .display()
                    .to_string()
            })
            .into(),
        exec_start: timer
            .and_then(|t| t.exec_start.clone())
            .unwrap_or_default()
            .into(),
        systemctl_available: timer.is_some_and(|t| t.systemctl_available),
        enabled_state: timer
            .and_then(|t| t.enabled_state.clone())
            .unwrap_or_else(|| "unknown".to_string())
            .into(),
        active_state: timer
            .and_then(|t| t.active_state.clone())
            .unwrap_or_else(|| "unknown".to_string())
            .into(),
        next_trigger: timer
            .and_then(|t| t.next_trigger.clone())
            .unwrap_or_else(|| "—".to_string())
            .into(),
        distro_name: host.distro_name.clone().into(),
        package_managers_summary: mgr_summary.into(),
        pkexec_status: pkexec_status.into(),
        config_dir: paths.config_dir.display().to_string().into(),
        settings_path: paths.settings_path().display().to_string().into(),
        data_dir: paths.data_dir.display().to_string().into(),
        cache_dir: paths.cache_dir.display().to_string().into(),
        status_message: status_message.into(),
        status_is_error,
        minimize_to_tray: settings.minimize_to_tray,
        start_at_login: settings.start_at_login,
        tray_available,
        desktop_status_message: desktop_status_message.into(),
        desktop_status_is_warning,
        auto_download_mode_index: auto_download_mode_to_index(settings.auto_download_mode),
        auto_install_mode_index: auto_install_mode_to_index(settings.effective_auto_install_mode()),
    }
}

#[cfg(test)]
mod tests {
    use getve_core::NativePackageManager;
    use url::Url;

    use super::*;

    #[test]
    fn app_config_round_trips_all_user_driven_fields() {
        let mut headers = BTreeMap::new();
        headers.insert("User-Agent".to_string(), "GetVeTest/1.0".to_string());
        headers.insert("Accept".to_string(), "application/json".to_string());

        let original = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: "demo-app".to_string(),
            name: "Demo App".to_string(),
            source_type: SourceType::JsonManifest,
            source_url: "https://example.org/releases.json".to_string(),
            custom_headers: headers,
            follow_redirects: false,
            discovery: DiscoveryConfig {
                forge_kind: Some(ForgeKind::Codeberg),
                include_prereleases: true,
                asset_regex: Some(r"demo\.rpm$".to_string()),
                link_css_selector: Some("a[href$='.rpm']".to_string()),
                link_regex: Some(r"demo-([0-9.]+)\.rpm".to_string()),
                version_css_selector: Some(".ver".to_string()),
                version_regex: Some(r"v?([0-9.]+)".to_string()),
                version_capture_group: 2,
                version_jsonpath: Some("$.version".to_string()),
                download_url_jsonpath: Some("$.url".to_string()),
                json_filter: Some("channel == 'stable'".to_string()),
                release_notes_jsonpath: Some("$.notes".to_string()),
                sort_by: SortBy::LexicographicalDesc,
            },
            verification: VerificationConfig {
                allowed_domains: vec!["example.org".to_string(), "cdn.example.org".to_string()],
                checksum_type: ChecksumType::Sha512,
                checksum_jsonpath: Some("$.sha512".to_string()),
                checksum_url_template: Some("{download_url}.sha512".to_string()),
                checksum_regex: Some(r"([0-9a-f]{128})".to_string()),
                gpg_key_url: Some("https://example.org/key.asc".to_string()),
            },
            package: PackageConfig {
                format: PackageFormat::Rpm,
                installed_package_name: Some("demo-app".to_string()),
                track_only: true,
                download_dir: Some(PathBuf::from("/tmp/getve-custom")),
            },
        };

        let form = app_config_to_form(&original, true, true);
        assert!(form.auto_download);
        let parsed = form_to_app_config(&form).expect("valid round-trip");
        assert_eq!(parsed, original);

        // Verify all SourceType indices round-trip cleanly.
        for st in [
            SourceType::GitForge,
            SourceType::JsonManifest,
            SourceType::HtmlPage,
            SourceType::DirectUrl,
        ] {
            assert_eq!(source_type_from_index(source_type_to_index(st)), st);
        }
    }

    #[test]
    fn summary_to_row_enforces_track_vs_install_decoupling() {
        let download_only = AppSummary {
            id: "deb-on-fedora".to_string(),
            name: "Deb App".to_string(),
            format: PackageFormat::Deb,
            source_type: SourceType::DirectUrl,
            capability: InstallCapability::DownloadOnly {
                reason: "no apt".to_string(),
            },
            installed_version: None,
            latest_version: Some("1.2.0".to_string()),
            status: AppStatus::DownloadOnly,
            last_error: None,
            last_updated_at: None,
            icon_path: None,
            auto_download: true,
            latest_release_notes: None,
            skipped_version: None,
            hold_updates: false,
            has_restore_point: false,
            latest_restore_version: None,
        };
        let row = summary_to_row(&download_only);
        assert!(!row.can_install);
        assert!(!row.requires_elevation);
        assert_eq!(row.status_key, "download_only");
        assert_eq!(row.monogram, "D");
        assert!(row.auto_download);

        let rpm_elevated = AppSummary {
            id: "rpm-on-fedora".to_string(),
            name: "RPM App".to_string(),
            format: PackageFormat::Rpm,
            source_type: SourceType::HtmlPage,
            capability: InstallCapability::InstallableRequiresElevation {
                manager: NativePackageManager::Dnf,
            },
            installed_version: Some("1.0.0".to_string()),
            latest_version: Some("1.2.0".to_string()),
            status: AppStatus::UpdateAvailable,
            last_error: None,
            last_updated_at: None,
            icon_path: None,
            auto_download: false,
            latest_release_notes: Some("Release highlights".to_string()),
            skipped_version: None,
            hold_updates: false,
            has_restore_point: false,
            latest_restore_version: None,
        };
        let row = summary_to_row(&rpm_elevated);
        assert!(row.can_install);
        assert!(row.requires_elevation);
        assert!(row.has_update);
        assert!(!row.auto_download);

        // Filtering checks via prepare_dashboard_rows.
        let entries = vec![
            CachedAppEntry {
                summary: download_only,
                icon: slint::Image::default(),
                has_icon: false,
            },
            CachedAppEntry {
                summary: rpm_elevated,
                icon: slint::Image::default(),
                has_icon: false,
            },
        ];
        let filtered = prepare_dashboard_rows(
            &entries,
            "rpm",
            1,
            DashboardSortOrder::Alphabetical,
            DashboardGroupBy::None,
        );
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, "rpm-on-fedora");

        let paused = AppSummary {
            id: "paused-app".to_string(),
            name: "Paused App".to_string(),
            format: PackageFormat::Appimage,
            source_type: SourceType::DirectUrl,
            capability: InstallCapability::InstallableRootless,
            installed_version: Some("1.0.0".to_string()),
            latest_version: Some("1.1.0".to_string()),
            status: AppStatus::Held,
            last_error: None,
            last_updated_at: None,
            icon_path: None,
            auto_download: false,
            latest_release_notes: None,
            skipped_version: None,
            hold_updates: true,
            has_restore_point: false,
            latest_restore_version: None,
        };
        let paused_row = summary_to_row(&paused);
        assert_eq!(paused_row.status_key, "paused");
        assert_eq!(paused_row.status_label, "Paused");
        assert!(paused_row.hold_updates);
    }

    #[test]
    fn dashboard_sort_group_presets_flatpak_and_icons() {
        // Package format indices including Flatpak
        for fmt in [
            PackageFormat::Rpm,
            PackageFormat::Deb,
            PackageFormat::ArchPkg,
            PackageFormat::Appimage,
            PackageFormat::Flatpak,
            PackageFormat::Tarball,
            PackageFormat::Binary,
        ] {
            assert_eq!(package_format_from_index(package_format_to_index(fmt)), fmt);
        }

        // Preset indices round-trip
        for &preset in GitForgeAssetPreset::ALL {
            assert_eq!(
                asset_preset_from_index(asset_preset_to_index(preset)),
                preset
            );
        }

        // Sort & group indices round-trip
        for &order in DashboardSortOrder::all() {
            assert_eq!(sort_order_from_index(sort_order_to_index(order)), order);
        }
        for &group in DashboardGroupBy::all() {
            assert_eq!(group_by_from_index(group_by_to_index(group)), group);
        }

        // Build entries with different timestamps, source types, and installed states
        let t_old = "2026-01-01T00:00:00Z".parse().ok();
        let t_new = "2026-06-01T00:00:00Z".parse().ok();
        let make = |id: &str, name: &str, src: SourceType, inst: Option<&str>, ts| CachedAppEntry {
            summary: AppSummary {
                id: id.to_string(),
                name: name.to_string(),
                format: PackageFormat::Appimage,
                source_type: src,
                capability: InstallCapability::InstallableRootless,
                installed_version: inst.map(str::to_string),
                latest_version: Some("1.0.0".to_string()),
                status: AppStatus::UpToDate,
                last_error: None,
                last_updated_at: ts,
                icon_path: None,
                auto_download: false,
                latest_release_notes: None,
                skipped_version: None,
                hold_updates: false,
                has_restore_point: false,
                latest_restore_version: None,
            },
            icon: slint::Image::default(),
            has_icon: false,
        };
        let entries = vec![
            make("z", "Zeta", SourceType::DirectUrl, None, t_new),
            make("a", "Alpha", SourceType::GitForge, Some("1.0.0"), t_old),
            make("m", "Middle", SourceType::GitForge, None, None),
        ];

        // Alphabetical, ungrouped
        let alpha = prepare_dashboard_rows(
            &entries,
            "",
            0,
            DashboardSortOrder::Alphabetical,
            DashboardGroupBy::None,
        );
        let ids: Vec<&str> = alpha.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, vec!["a", "m", "z"]);
        assert!(alpha.iter().all(|r| !r.show_group_header));

        // Recently updated, ungrouped (newest first, None last)
        let recent = prepare_dashboard_rows(
            &entries,
            "",
            0,
            DashboardSortOrder::RecentlyUpdated,
            DashboardGroupBy::None,
        );
        let recent_ids: Vec<&str> = recent.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(recent_ids, vec!["z", "a", "m"]);

        // Grouped by installed
        let by_inst = prepare_dashboard_rows(
            &entries,
            "",
            0,
            DashboardSortOrder::Alphabetical,
            DashboardGroupBy::Installed,
        );
        assert!(by_inst[0].show_group_header);
        assert_eq!(by_inst[0].group_header, "Installed (1)");
        assert!(by_inst[1].show_group_header);
        assert_eq!(by_inst[1].group_header, "Not Installed (2)");
        assert!(!by_inst[2].show_group_header);

        // Grouped by source
        let by_src = prepare_dashboard_rows(
            &entries,
            "",
            0,
            DashboardSortOrder::Alphabetical,
            DashboardGroupBy::Source,
        );
        assert!(by_src[0].show_group_header);
        assert_eq!(by_src[0].group_header, "Git Forge (2)");
        assert!(!by_src[1].show_group_header);
        assert!(by_src[2].show_group_header);
        assert_eq!(by_src[2].group_header, "Direct URL (1)");

        // Monogram edge cases
        assert_eq!(monogram_for_name("  getve"), "G");
        assert_eq!(monogram_for_name("!!!"), "?");

        // Icon loading check against repository SVG and PNG assets
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let svg = repo_root.join("packaging/desktop/getve.svg");
        let png = repo_root.join("packaging/desktop/getve-256.png");
        let (_, svg_ok) = load_row_icon(Some(&svg));
        let (_, png_ok) = load_row_icon(Some(&png));
        assert!(png_ok, "expected 256x256 PNG icon to load cleanly");
        assert!(svg_ok, "expected SVG icon to load cleanly via resvg");
        let (_, none_ok) = load_row_icon(None);
        assert!(!none_ok);
    }

    #[test]
    fn install_plan_to_modal_exposes_mandatory_security_fields() {
        let plan = InstallPlan {
            app_id: "sample".to_string(),
            app_name: "Sample RPM".to_string(),
            format: PackageFormat::Rpm,
            current_version: Some("1.0.0".to_string()),
            new_version: "1.1.0".to_string(),
            download_url: Url::parse("https://example.org/sample-1.1.0.rpm").unwrap(),
            local_file: PathBuf::from("/tmp/sample-1.1.0.rpm"),
            verification: VerificationStatus::Verified {
                algorithm: ChecksumType::Sha256,
                digest: "a".repeat(64),
            },
            artifact_sha256: Some("a".repeat(64)),
            capability: InstallCapability::InstallableRequiresElevation {
                manager: NativePackageManager::Dnf,
            },
            elevation_method: Some(getve_core::ElevationMethod::Pkexec),
            elevation_command: Some(vec![
                "pkexec".to_string(),
                "dnf".to_string(),
                "upgrade".to_string(),
                "-y".to_string(),
                "/tmp/sample-1.1.0.rpm".to_string(),
            ]),
            rootless_command: None,
            target_paths: Vec::new(),
        };

        let modal = install_plan_to_modal(&plan, true);
        assert!(modal.visible);
        assert!(modal.requires_elevation);
        assert!(modal.pkexec_available);
        assert!(modal.verification_is_verified);
        assert_eq!(modal.app_name, "Sample RPM");
        assert_eq!(modal.current_version, "1.0.0");
        assert_eq!(modal.new_version, "1.1.0");
        assert_eq!(modal.download_url, "https://example.org/sample-1.1.0.rpm");
        assert_eq!(
            modal.elevation_command,
            "pkexec dnf upgrade -y /tmp/sample-1.1.0.rpm"
        );

        let no_pkexec = install_plan_to_modal(&plan, false);
        assert!(!no_pkexec.pkexec_available);
    }

    #[test]
    fn settings_indices_round_trip_all_intervals_and_themes() {
        for (idx, &interval) in CheckInterval::ALL.iter().enumerate() {
            assert_eq!(check_interval_to_index(interval), idx as i32);
            assert_eq!(check_interval_from_index(idx as i32), interval);
        }
        for &theme in ThemePreference::all() {
            assert_eq!(theme_from_index(theme_to_index(theme)), theme);
        }
        for &mode in AutoDownloadMode::all() {
            assert_eq!(
                auto_download_mode_from_index(auto_download_mode_to_index(mode)),
                mode
            );
        }
        for &mode in AutoInstallMode::all() {
            assert_eq!(
                auto_install_mode_from_index(auto_install_mode_to_index(mode)),
                mode
            );
        }

        let host = HostCapabilities {
            distro_name: "Fedora Linux".to_string(),
            has_dnf: true,
            has_zypper: false,
            has_rpm: true,
            has_apt: false,
            has_dpkg_query: false,
            has_pacman: false,
            has_flatpak: true,
            has_sudo: true,
            has_pkexec: true,
        };
        let paths = XdgPaths::from_root("/tmp/getve-test");
        let settings = UserSettings {
            schema_version: CURRENT_SCHEMA_VERSION,
            check_interval: CheckInterval::Hours6,
            theme: ThemePreference::Light,
            sort_order: DashboardSortOrder::RecentlyUpdated,
            group_by: DashboardGroupBy::Source,
            recipe_catalog_url: "https://example.org/recipes/index.json".to_string(),
            minimize_to_tray: true,
            start_at_login: true,
            auto_download_mode: AutoDownloadMode::FlaggedOnly,
            auto_install_mode: AutoInstallMode::NonAdminOnly,
        };
        let view = settings_to_view_with_desktop(
            &settings,
            None,
            &host,
            &paths,
            "Saved",
            false,
            true,
            "Autostart enabled",
            false,
        );
        assert_eq!(view.auto_download_mode_index, 1);
        assert_eq!(view.auto_install_mode_index, 1);

        // When auto_download_mode is None, effective auto_install_mode_index must be 0.
        let disabled_settings = UserSettings {
            auto_download_mode: AutoDownloadMode::None,
            auto_install_mode: AutoInstallMode::All,
            ..settings
        };
        let disabled_view = settings_to_view_with_desktop(
            &disabled_settings,
            None,
            &host,
            &paths,
            "",
            false,
            false,
            "",
            false,
        );
        assert_eq!(disabled_view.auto_download_mode_index, 0);
        assert_eq!(disabled_view.auto_install_mode_index, 0);
        assert_eq!(view.check_interval_index, 4);
        assert_eq!(view.theme_index, 2);
        assert_eq!(view.sort_order_index, 1);
        assert_eq!(view.group_by_index, 2);
        assert_eq!(
            view.recipe_catalog_url,
            "https://example.org/recipes/index.json"
        );
        assert!(view.minimize_to_tray);
        assert!(view.start_at_login);
        assert!(view.tray_available);
        assert_eq!(view.desktop_status_message, "Autostart enabled");
        assert!(!view.desktop_status_is_warning);
        assert_eq!(view.distro_name, "Fedora Linux");
        assert_eq!(view.pkexec_status, "Available");
    }

    #[test]
    fn catalog_rows_map_compatibility_tracked_selection_and_filters() {
        let fedora = HostCapabilities {
            distro_name: "Fedora Linux".to_string(),
            has_dnf: true,
            has_zypper: false,
            has_rpm: true,
            has_apt: false,
            has_dpkg_query: false,
            has_pacman: false,
            has_flatpak: true,
            has_sudo: true,
            has_pkexec: true,
        };
        let make_entry = |id: &str, name: &str, fmt: PackageFormat, tags: &[&str]| {
            let mut app = AppConfig {
                schema_version: CURRENT_SCHEMA_VERSION,
                id: id.to_string(),
                name: name.to_string(),
                source_type: SourceType::DirectUrl,
                source_url: format!("https://example.org/{id}"),
                custom_headers: BTreeMap::new(),
                follow_redirects: true,
                discovery: DiscoveryConfig::default(),
                verification: VerificationConfig::default(),
                package: PackageConfig {
                    format: fmt,
                    installed_package_name: None,
                    track_only: false,
                    download_dir: None,
                },
            };
            app.normalize_and_validate().unwrap();
            CatalogRecipeEntry {
                id: id.to_string(),
                name: name.to_string(),
                description: format!("Desc for {name}"),
                category: "Tools".to_string(),
                tags: tags.iter().map(|t| (*t).to_string()).collect(),
                homepage: None,
                app,
            }
        };

        let entries = vec![
            make_entry("rpm-tool", "RPM Tool", PackageFormat::Rpm, &["fedora"]),
            make_entry("deb-tool", "DEB Tool", PackageFormat::Deb, &["debian"]),
            make_entry(
                "appimage-tool",
                "AppImage Tool",
                PackageFormat::Appimage,
                &["portable"],
            ),
        ];
        let tracked: HashSet<String> = ["rpm-tool".to_string()].into_iter().collect();
        let selected: HashSet<String> = ["appimage-tool".to_string()].into_iter().collect();

        let all = prepare_catalog_rows(&entries, "", 0, false, &fedora, &tracked, &selected);
        assert_eq!(all.len(), 3);
        assert!(all[0].is_installable);
        assert_eq!(all[0].compatibility_label, "Installable (Root)");
        assert!(all[0].already_tracked);
        assert!(!all[0].selected);

        assert!(!all[1].is_installable);
        assert_eq!(all[1].compatibility_label, "Download Only");
        assert_eq!(all[1].compatibility_key, "download_only");
        assert!(!all[1].already_tracked);

        assert!(all[2].is_installable);
        assert_eq!(all[2].compatibility_label, "Installable (Rootless)");
        assert!(all[2].selected);

        let installable_only =
            prepare_catalog_rows(&entries, "", 0, true, &fedora, &tracked, &selected);
        assert_eq!(installable_only.len(), 2);

        let by_format = prepare_catalog_rows(&entries, "", 2, false, &fedora, &tracked, &selected);
        assert_eq!(by_format.len(), 1);
        assert_eq!(by_format[0].id, "deb-tool");

        let by_query =
            prepare_catalog_rows(&entries, "portable", 0, false, &fedora, &tracked, &selected);
        assert_eq!(by_query.len(), 1);
        assert_eq!(by_query[0].id, "appimage-tool");
    }

    #[test]
    fn parse_import_preview_accepts_declarative_formats_and_rejects_hooks() {
        let single = r#"{
          "schema_version": 1,
          "name": "Example",
          "source_type": "direct_url",
          "source_url": "https://example.org/app.AppImage",
          "package": { "format": "appimage" }
        }"#;
        let items = parse_import_preview(single).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "example");
        assert_eq!(items[0].allowed_domains, "example.org");

        let bundle = r#"{
          "schema_version": 1,
          "apps": [
            {
              "schema_version": 1,
              "name": "One",
              "source_type": "direct_url",
              "source_url": "https://one.example.org/a.deb",
              "package": { "format": "deb" }
            },
            {
              "schema_version": 1,
              "name": "Two",
              "source_type": "direct_url",
              "source_url": "https://two.example.org/b.rpm",
              "package": { "format": "rpm" }
            }
          ]
        }"#;
        assert_eq!(parse_import_preview(bundle).unwrap().len(), 2);

        let unsafe_cfg = r#"{
          "schema_version": 1,
          "name": "Bad",
          "source_type": "direct_url",
          "source_url": "https://example.org/app.AppImage",
          "shell_hook": "id",
          "package": { "format": "appimage" }
        }"#;
        assert!(parse_import_preview(unsafe_cfg).is_err());
    }

    #[test]
    fn ui_icon_cache_retains_unchanged_and_evicts_removed_or_changed() {
        let tmp = tempfile::TempDir::new().unwrap();
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let sample_png = std::fs::read(repo_root.join("packaging/desktop/getve-256.png")).unwrap();

        let icon_a = tmp.path().join("a.png");
        let icon_b = tmp.path().join("b.png");
        std::fs::write(&icon_a, &sample_png).unwrap();
        std::fs::write(&icon_b, &sample_png).unwrap();

        let mut cache = UiIconCache::default();
        assert!(cache.get_or_load(Some(&icon_a)).1);
        assert!(cache.get_or_load(Some(&icon_b)).1);
        assert_eq!(cache.len(), 2);

        // Removing icon_b from active paths evicts only icon_b; icon_a stays cached.
        let mut active = HashSet::new();
        active.insert(icon_a.clone());
        cache.retain_active_paths(&active);
        assert_eq!(cache.len(), 1);
        assert!(cache.contains(&icon_a));
        assert!(!cache.contains(&icon_b));

        // Changing icon_a's file size evicts icon_a on next retain.
        std::fs::write(&icon_a, b"changed-content").unwrap();
        cache.retain_active_paths(&active);
        assert!(!cache.contains(&icon_a));
    }
}
