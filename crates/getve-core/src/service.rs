use std::collections::BTreeMap;
use std::env;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::backup::{
    BackupImportOptions, FullBackup, FullBackupImportReport, export_full_backup,
    export_full_backup_json, import_full_backup,
};
use crate::catalog::{
    CatalogRecipeEntry, RecipeCatalogIndex, detect_existing_known_appimage_excluding,
    match_scanned_apps_with_catalog,
};
use crate::config::{
    AppConfig, CURRENT_SCHEMA_VERSION, ChecksumType, DiscoveryConfig, ExportOptions, ForgeKind,
    PackageConfig, PackageFormat, SourceType, VerificationConfig, format_export_json_with_options,
    parse_import_json,
};
use crate::error::{GetVeError, Result};
use crate::host::{
    HostCapabilities, InstallCapability, ScannedApp, detect_appimage_version,
    is_regular_file_no_symlink,
};
use crate::http::PinnedHttpClient;
use crate::icons::resolve_app_icon_candidates_with_install_path;
use crate::installer::{
    DownloadArtifact, ElevationMethod, InstallOutcome, InstallPlan, RollbackOutcome,
    build_install_plan_with_paths, download_and_verify, execute_install, execute_rollback,
    expand_tilde_path, prune_restore_points, validate_restore_point_path, validate_safe_user_dir,
    validate_safe_user_install_path,
};
use crate::notify::{
    NotificationOutcome, Notifier, UpdateNotice, UpdateNoticeState, build_update_notification,
};
use crate::providers::{DiscoveryResult, discover_latest};
use crate::settings::{AutoDownloadMode, AutoInstallDecision, UserSettings};
use crate::storage::{AppState, Storage, XdgPaths};
use crate::verifier::{VerificationStatus, resolve_expected_digest};
use crate::version::is_newer;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppStatus {
    UpdateAvailable,
    UpToDate,
    NotInstalled,
    InstalledVersionUnknown,
    DownloadOnly,
    Held,
    Unknown,
    Error,
}

impl fmt::Display for AppStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UpdateAvailable => write!(f, "Update Available"),
            Self::UpToDate => write!(f, "Up to Date"),
            Self::NotInstalled => write!(f, "Not Installed"),
            Self::InstalledVersionUnknown => write!(f, "Installed (Version Unknown)"),
            Self::DownloadOnly => write!(f, "Download Only"),
            Self::Held => write!(f, "Held"),
            Self::Unknown => write!(f, "Not Checked"),
            Self::Error => write!(f, "Error"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSummary {
    pub id: String,
    pub name: String,
    pub format: crate::config::PackageFormat,
    pub source_type: crate::config::SourceType,
    pub capability: InstallCapability,
    pub installed_version: Option<String>,
    pub latest_version: Option<String>,
    pub status: AppStatus,
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_updated_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_path: Option<PathBuf>,
    #[serde(skip)]
    pub icon_candidates: Vec<PathBuf>,
    #[serde(default)]
    pub auto_download: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_release_notes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_version: Option<String>,
    #[serde(default)]
    pub hold_updates: bool,
    #[serde(default)]
    pub has_restore_point: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_restore_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestReport {
    pub app_id: String,
    pub app_name: String,
    pub discovery: DiscoveryResult,
    pub expected_checksum_digest: Option<String>,
    pub checksum_preview_error: Option<String>,
    pub installed_version: Option<String>,
    pub capability: InstallCapability,
    pub update_available: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckReport {
    pub app_id: String,
    pub app_name: String,
    pub installed_version: Option<String>,
    pub latest_version: Option<String>,
    pub download_url: Option<String>,
    pub capability: InstallCapability,
    pub status: AppStatus,
    pub error: Option<String>,
    #[serde(skip)]
    pub(crate) prev_latest_version: Option<String>,
    #[serde(skip)]
    pub(crate) prev_downloaded_version: Option<String>,
    #[serde(skip)]
    pub(crate) prev_notified_version: Option<String>,
    #[serde(skip)]
    pub(crate) is_held: bool,
    #[serde(skip)]
    pub(crate) is_skipped: bool,
}

/// Execution context for automated downloads and installs.
/// Headless runs (CLI / systemd timer) never invoke `sudo` or `pkexec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutomationExecutionContext {
    Gui,
    Headless,
}

/// Outcome of automated update processing for a single app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppAutomationAction {
    Downloaded {
        version: String,
        file_path: PathBuf,
        verification: VerificationStatus,
    },
    AutoInstalled {
        version: String,
        installed_path: Option<PathBuf>,
        notes: Vec<String>,
    },
    ReadyForElevatedInstall {
        version: String,
        file_path: PathBuf,
        verification: VerificationStatus,
    },
    Failed {
        stage: String,
        error: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppAutomationResult {
    pub app_id: String,
    pub app_name: String,
    pub action: AppAutomationAction,
}

/// Return tuple `(imported_apps, adopted_appimage_paths)` for catalog/scan imports.
pub type CatalogImportResult = (Vec<AppConfig>, Vec<(String, PathBuf)>);

/// Aggregate result of running update automation after a check pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutomationRunReport {
    pub results: Vec<AppAutomationResult>,
    pub pending_elevated_plans: Vec<InstallPlan>,
}

/// Returns `true` when `report` represents a newly detected actionable update
/// (either an installable `UpdateAvailable` or a newer `DownloadOnly` version).
pub fn report_has_detected_update(report: &CheckReport) -> bool {
    if report.error.is_some()
        || report.is_held
        || report.is_skipped
        || report.status == AppStatus::Held
    {
        return false;
    }
    let Some(latest) = report.latest_version.as_deref() else {
        return false;
    };
    match report.status {
        AppStatus::UpdateAvailable => true,
        AppStatus::DownloadOnly => {
            let baseline = report
                .prev_downloaded_version
                .as_deref()
                .or(report.prev_latest_version.as_deref());
            baseline.is_some_and(|b| is_newer(latest, b))
        }
        _ => false,
    }
}

/// High-level facade coordinating storage, source discovery, verification,
/// host detection, and installation.
#[derive(Debug, Clone)]
pub struct GetVeService {
    storage: Storage,
    host: HostCapabilities,
    #[cfg(test)]
    allow_insecure_http_for_tests: bool,
}

impl GetVeService {
    pub fn from_env() -> Result<Self> {
        let paths = XdgPaths::from_env()?;
        let host = HostCapabilities::detect();
        Ok(Self {
            storage: Storage::new(paths),
            host,
            #[cfg(test)]
            allow_insecure_http_for_tests: false,
        })
    }

    pub fn with_paths_and_host(paths: XdgPaths, host: HostCapabilities) -> Self {
        Self {
            storage: Storage::new(paths),
            host,
            #[cfg(test)]
            allow_insecure_http_for_tests: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_insecure_http_for_tests(mut self) -> Self {
        self.allow_insecure_http_for_tests = true;
        self
    }

    fn client_for_app(&self, app: &AppConfig) -> Result<PinnedHttpClient> {
        #[cfg(test)]
        if self.allow_insecure_http_for_tests {
            return PinnedHttpClient::new_insecure_for_tests(
                &app.verification.allowed_domains,
                app.follow_redirects,
                &app.custom_headers,
            );
        }
        build_client(app)
    }

    pub fn storage(&self) -> &Storage {
        &self.storage
    }

    pub fn host(&self) -> &HostCapabilities {
        &self.host
    }

    pub fn get_settings(&self) -> Result<UserSettings> {
        self.storage.load_settings()
    }

    pub fn save_settings(&self, settings: &UserSettings) -> Result<()> {
        self.storage.save_settings(settings)
    }

    pub fn add_app(&self, mut app: AppConfig, overwrite: bool) -> Result<AppConfig> {
        app.normalize_and_validate()?;
        self.storage.save_app(&app, overwrite)?;
        Ok(app)
    }

    pub fn get_app(&self, id: &str) -> Result<AppConfig> {
        self.storage.get_app(id)
    }

    pub fn get_app_auto_download(&self, id: &str) -> Result<bool> {
        let _ = self.get_app_internal(id)?;
        let state = self.storage.load_state()?;
        Ok(state.apps.get(id).is_some_and(|s| s.auto_download))
    }

    pub fn get_app_state(&self, id: &str) -> Result<Option<AppState>> {
        let _ = self.get_app_internal(id)?;
        let state = self.storage.load_state()?;
        Ok(state.apps.get(id).cloned())
    }

    pub fn get_app_install_path(&self, id: &str) -> Result<Option<PathBuf>> {
        let _ = self.get_app_internal(id)?;
        let state = self.storage.load_state()?;
        Ok(state.apps.get(id).and_then(|s| s.install_path.clone()))
    }

    /// Sets or clears the strictly local per-app `install_path` in `state.json`.
    /// Validates any custom path is under `$HOME`, user-owned, not a symlink,
    /// and neither world-writable nor sticky (`mode & 0o1002 == 0`).
    ///
    /// When pointing to an existing `.AppImage` file (adoption), also records
    /// `installed_path` and sets `installed_version` from `manual_installed_version`
    /// (if provided) or extracted from the filename when versioned.
    pub fn set_app_install_path(
        &self,
        id: &str,
        install_path: Option<&Path>,
        manual_installed_version: Option<&str>,
    ) -> Result<AppState> {
        let app = self.get_app_internal(id)?;
        let manual_ver = manual_installed_version
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string);

        let validated = match install_path {
            Some(raw) if !raw.to_string_lossy().trim().is_empty() => {
                Some(validate_safe_user_install_path(
                    raw,
                    &self.storage.paths().home_dir,
                    app.package.format,
                )?)
            }
            _ => None,
        };

        let detected_ver = match (&validated, &manual_ver) {
            (Some(path), None)
                if app.package.format == PackageFormat::Appimage
                    && is_regular_file_no_symlink(path) =>
            {
                let paths = self.storage.paths();
                detect_appimage_version(path, &paths.desktop_entries_dir(), &paths.home_dir)
            }
            _ => None,
        };

        self.storage.update_app_state(id, |s| match &validated {
            Some(path) => {
                let switched_path = s.install_path.as_deref() != Some(path.as_path());
                s.install_path = Some(path.clone());
                if app.package.format == PackageFormat::Appimage && is_regular_file_no_symlink(path)
                {
                    s.installed_path = Some(path.clone());
                    if let Some(ver) = &manual_ver {
                        s.installed_version = Some(ver.clone());
                    } else if let Some(extracted) = &detected_ver {
                        s.installed_version = Some(extracted.clone());
                    } else if switched_path {
                        s.installed_version = None;
                    }
                } else if let Some(ver) = &manual_ver {
                    s.installed_version = Some(ver.clone());
                }
            }
            None => {
                s.install_path = None;
            }
        })
    }

    pub fn set_app_auto_download(&self, id: &str, enabled: bool) -> Result<AppState> {
        let _ = self.get_app_internal(id)?;
        self.storage.update_app_state(id, |s| {
            s.auto_download = enabled;
        })
    }

    /// Marks `version` (or the app's current `latest_version` if `None`) as skipped
    /// until a newer version is published.
    pub fn skip_app_version(&self, id: &str, version: Option<&str>) -> Result<AppState> {
        let _ = self.get_app_internal(id)?;
        let target = match version.map(str::trim).filter(|v| !v.is_empty()) {
            Some(v) => v.to_string(),
            None => self
                .storage
                .load_state()?
                .apps
                .get(id)
                .and_then(|s| s.latest_version.clone())
                .ok_or_else(|| {
                    GetVeError::ConfigInvalid(format!(
                        "app '{id}' has no detected latest version to skip"
                    ))
                })?,
        };
        self.storage.update_app_state(id, |s| {
            s.skipped_version = Some(target);
        })
    }

    pub fn clear_skipped_version(&self, id: &str) -> Result<AppState> {
        let _ = self.get_app_internal(id)?;
        self.storage.update_app_state(id, |s| {
            s.skipped_version = None;
        })
    }

    /// Enables or disables `hold_updates` for an app. Held apps skip checks,
    /// notifications, auto-download, and auto-install.
    pub fn set_app_hold_updates(&self, id: &str, held: bool) -> Result<AppState> {
        let _ = self.get_app_internal(id)?;
        self.storage.update_app_state(id, |s| {
            s.hold_updates = held;
        })
    }

    /// Exports a full migration backup of settings, tracked apps, and local preferences.
    pub fn export_full_backup(&self) -> Result<FullBackup> {
        export_full_backup(&self.storage)
    }

    /// Serializes a full migration backup as pretty JSON.
    pub fn export_full_backup_json(&self) -> Result<String> {
        export_full_backup_json(&self.storage)
    }

    /// Validates and restores a full migration backup JSON payload cleanly.
    pub fn import_full_backup(
        &self,
        raw: &str,
        options: &BackupImportOptions<'_>,
    ) -> Result<FullBackupImportReport> {
        import_full_backup(&self.storage, raw, options)
    }

    /// Rolls back a user-space `.AppImage` or `.tar.*` app to its most recent valid restore point.
    /// Never touches root-managed `.rpm`, `.deb`, or `.pkg.tar.zst` packages.
    pub fn rollback_app(&self, id: &str) -> Result<RollbackOutcome> {
        let app = self.storage.get_app(id)?;
        if !matches!(
            app.package.format,
            PackageFormat::Appimage | PackageFormat::Tarball
        ) {
            return Err(GetVeError::UnsupportedInstallFormat {
                format: app.package.format.to_string(),
                host: "rollback is only supported for user-space AppImage and tarball apps"
                    .to_string(),
            });
        }

        let state = self.storage.load_state()?;
        let restore_points = state
            .apps
            .get(&app.id)
            .map(|s| s.restore_points.clone())
            .unwrap_or_default();

        let (rp_idx, rp) = restore_points
            .iter()
            .enumerate()
            .find(|(_, rp)| {
                rp.format == app.package.format
                    && validate_restore_point_path(self.storage.paths(), &app.id, &rp.backup_path)
                        .is_ok()
            })
            .map(|(i, rp)| (i, rp.clone()))
            .ok_or_else(|| {
                GetVeError::Storage(format!(
                    "no valid user-space restore point available for '{}'",
                    app.id
                ))
            })?;

        let (restored_path, notes) = execute_rollback(&app, &rp, self.storage.paths())?;
        let updated = self.storage.update_app_state(&app.id, |s| {
            if rp_idx < s.restore_points.len()
                && s.restore_points[rp_idx].backup_path == rp.backup_path
            {
                s.restore_points.remove(rp_idx);
            } else {
                s.restore_points
                    .retain(|entry| entry.backup_path != rp.backup_path);
            }
            s.installed_version = Some(rp.version.clone());
            s.installed_path = Some(restored_path.clone());
            s.last_updated_at = Some(Utc::now());
            s.last_error = None;
        })?;

        let remaining_restore_points = updated
            .restore_points
            .iter()
            .filter(|entry| {
                validate_restore_point_path(self.storage.paths(), &app.id, &entry.backup_path)
                    .is_ok()
            })
            .count();

        Ok(RollbackOutcome {
            app_id: app.id,
            restored_version: rp.version,
            restored_path,
            remaining_restore_points,
            notes,
        })
    }

    pub fn remove_app(&self, id: &str, purge_state: bool) -> Result<()> {
        self.storage.delete_app(id, purge_state)
    }

    pub fn import_json(&self, raw: &str, overwrite: bool) -> Result<Vec<AppConfig>> {
        let apps = parse_import_json(raw)?;
        for app in &apps {
            self.storage.save_app(app, overwrite)?;
        }
        Ok(apps)
    }

    /// Fetches and validates the configured community recipe catalog index strictly on demand.
    /// Never called automatically on startup, background checks, or `+ Add App`.
    pub async fn fetch_recipe_catalog(&self) -> Result<RecipeCatalogIndex> {
        let settings = self.get_settings()?;
        crate::catalog::fetch_catalog_url(&settings.recipe_catalog_url, true).await
    }

    /// Performs a read-only, strictly user-triggered local scan of installed native packages
    /// and user-space AppImages, then matches them 100% locally in memory against the
    /// optional `catalog` index and GetVe's currently tracked apps.
    ///
    /// Security & privacy invariants:
    /// - Never called on startup or during `check --notify`.
    /// - Never sends the scanned package list over the network.
    /// - Never modifies or locks host packages.
    pub fn scan_installed_apps(
        &self,
        catalog: Option<&RecipeCatalogIndex>,
    ) -> Result<Vec<ScannedApp>> {
        let paths = self.storage.paths();
        let mut extra_dirs = Vec::new();
        if let Ok(settings) = self.get_settings()
            && let Some(dir) = &settings.default_appimage_dir
            && let Ok(valid_dir) =
                validate_safe_user_dir(dir, &paths.home_dir, "default_appimage_dir")
        {
            extra_dirs.push(valid_dir);
        }

        let mut scanned = self
            .host
            .scan_installed_apps_with_extra_dirs(paths, &extra_dirs);

        // Strictly read-only detection of already-existing AppImages using validated
        // `known_appimage_paths` hints from the loaded catalog.
        if let Some(cat) = catalog {
            let mut seen_paths: std::collections::HashSet<PathBuf> = scanned
                .iter()
                .filter_map(|a| a.detected_path.as_ref())
                .map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
                .collect();

            for recipe in &cat.recipes {
                let claimed = self.claimed_install_paths_excluding(&recipe.id);
                if let Some((hint, found_path)) =
                    detect_existing_known_appimage_excluding(recipe, &paths.home_dir, &claimed)
                {
                    let key =
                        std::fs::canonicalize(&found_path).unwrap_or_else(|_| found_path.clone());
                    if seen_paths.insert(key) {
                        let filename = found_path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("app.AppImage")
                            .to_string();
                        let version = detect_appimage_version(
                            &found_path,
                            &paths.desktop_entries_dir(),
                            &paths.home_dir,
                        )
                        .unwrap_or_default();
                        scanned.push(ScannedApp {
                            name: recipe.name.clone(),
                            package_name: filename,
                            version,
                            format: PackageFormat::Appimage,
                            has_system_repo: false,
                            source_origin: hint,
                            detected_path: Some(found_path),
                            matched_recipe_id: None,
                            already_tracked: false,
                        });
                    }
                }
            }
            scanned.sort_by(|a, b| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
                    .then_with(|| {
                        a.package_name
                            .to_ascii_lowercase()
                            .cmp(&b.package_name.to_ascii_lowercase())
                    })
                    .then_with(|| a.format.to_string().cmp(&b.format.to_string()))
            });
        }

        let tracked = self.list_apps_internal()?;
        match_scanned_apps_with_catalog(&mut scanned, catalog, &tracked);
        Ok(scanned)
    }

    /// Collects canonicalized `install_path`s currently claimed by all tracked apps
    /// other than `exclude_app_id`.
    fn claimed_install_paths_excluding(
        &self,
        exclude_app_id: &str,
    ) -> std::collections::HashSet<PathBuf> {
        let mut claimed = std::collections::HashSet::new();
        let home_dir = &self.storage.paths().home_dir;
        let Ok(tracked_apps) = self.list_apps_internal() else {
            return claimed;
        };
        let tracked_ids: std::collections::HashSet<&str> =
            tracked_apps.iter().map(|a| a.id.as_str()).collect();
        let Ok(state_file) = self.storage.load_state() else {
            return claimed;
        };
        for (app_id, app_state) in &state_file.apps {
            if app_id == exclude_app_id || !tracked_ids.contains(app_id.as_str()) {
                continue;
            }
            if let Some(install_path) = &app_state.install_path {
                let expanded = expand_tilde_path(install_path, home_dir)
                    .unwrap_or_else(|_| install_path.clone());
                let canonical = std::fs::canonicalize(&expanded).unwrap_or(expanded);
                claimed.insert(canonical);
            }
        }
        claimed
    }

    /// Imports selected catalog entries and performs a strictly read-only check on
    /// `known_appimage_paths` to adopt any ALREADY-EXISTING `.AppImage` on disk,
    /// refusing to adopt any path already claimed by another tracked app's `install_path`.
    /// Fresh installs are never directed to a recipe's `known_appimage_paths`.
    pub fn import_catalog_entries(
        &self,
        entries: &[CatalogRecipeEntry],
        overwrite: bool,
    ) -> Result<CatalogImportResult> {
        let apps: Vec<AppConfig> = entries.iter().map(|e| e.app.clone()).collect();
        let imported = self.import_catalog_recipes(&apps, overwrite)?;
        let home_dir = &self.storage.paths().home_dir;
        let mut adopted = Vec::new();

        for entry in entries {
            if entry.app.package.format == PackageFormat::Appimage {
                let claimed = self.claimed_install_paths_excluding(&entry.id);
                if let Some((_hint, existing_path)) =
                    detect_existing_known_appimage_excluding(entry, home_dir, &claimed)
                    && self
                        .set_app_install_path(&entry.id, Some(&existing_path), None)
                        .is_ok()
                {
                    adopted.push((entry.id.clone(), existing_path));
                }
            }
        }

        Ok((imported, adopted))
    }

    /// Imports matched recipes selected from the Phase 11 Scan Installed Apps modal and
    /// automatically pre-links each matched `.AppImage`'s local `install_path` to the
    /// scanned `.AppImage` file on disk (when safely under `$HOME`, user-owned, and
    /// not already claimed by another tracked app's `install_path`).
    pub fn import_scanned_catalog_recipes(
        &self,
        entries: &[CatalogRecipeEntry],
        scanned: &[ScannedApp],
        overwrite: bool,
    ) -> Result<CatalogImportResult> {
        let apps: Vec<AppConfig> = entries.iter().map(|e| e.app.clone()).collect();
        let imported = self.import_catalog_recipes(&apps, overwrite)?;
        let home_dir = &self.storage.paths().home_dir;
        let mut adopted = Vec::new();

        for entry in entries {
            if entry.app.package.format != PackageFormat::Appimage {
                continue;
            }
            let claimed = self.claimed_install_paths_excluding(&entry.id);
            if let Some(matched_scan) = scanned.iter().find(|s| {
                s.format == PackageFormat::Appimage
                    && s.matched_recipe_id.as_deref() == Some(entry.id.as_str())
                    && s.detected_path.as_ref().is_some_and(|p| p.is_file())
            }) && let Some(detected_path) = matched_scan.detected_path.as_deref()
            {
                let canonical = std::fs::canonicalize(detected_path)
                    .unwrap_or_else(|_| detected_path.to_path_buf());
                if !claimed.contains(&canonical) {
                    let ver = (!matched_scan.version.trim().is_empty())
                        .then_some(matched_scan.version.as_str());
                    if self
                        .set_app_install_path(&entry.id, Some(detected_path), ver)
                        .is_ok()
                    {
                        adopted.push((entry.id.clone(), detected_path.to_path_buf()));
                        continue;
                    }
                }
            }

            // Fallback: strictly read-only check on `known_appimage_paths` if already on disk.
            if let Some((_hint, existing_path)) =
                detect_existing_known_appimage_excluding(entry, home_dir, &claimed)
                && self
                    .set_app_install_path(&entry.id, Some(&existing_path), None)
                    .is_ok()
            {
                adopted.push((entry.id.clone(), existing_path));
            }
        }

        Ok((imported, adopted))
    }

    /// Validates all selected catalog recipes upfront before saving any of them so
    /// a conflict or invalid entry cannot leave a partial import behind.
    pub fn import_catalog_recipes(
        &self,
        entries: &[AppConfig],
        overwrite: bool,
    ) -> Result<Vec<AppConfig>> {
        let mut validated = Vec::with_capacity(entries.len());
        let mut seen_ids = std::collections::HashSet::with_capacity(entries.len());

        for entry in entries {
            let mut cfg = entry.clone();
            if cfg.package.download_dir.is_some() {
                return Err(GetVeError::ConfigInvalid(format!(
                    "catalog recipe '{}' must not specify download_dir",
                    cfg.name
                )));
            }
            cfg.normalize_and_validate()?;
            if !seen_ids.insert(cfg.id.clone()) {
                return Err(GetVeError::ConfigInvalid(format!(
                    "duplicate recipe id '{}' in import selection",
                    cfg.id
                )));
            }
            if !overwrite && self.storage.paths().app_config_path(&cfg.id).exists() {
                return Err(GetVeError::DuplicateAppId(cfg.id));
            }
            validated.push(cfg);
        }

        for cfg in &validated {
            self.storage.save_app(cfg, overwrite)?;
        }
        Ok(validated)
    }

    pub fn export_json(&self, ids: &[String]) -> Result<String> {
        self.export_json_with_options(ids, ExportOptions { portable: false })
    }

    pub fn export_json_with_options(
        &self,
        ids: &[String],
        options: ExportOptions,
    ) -> Result<String> {
        let apps = if ids.is_empty() {
            self.storage.list_apps()?
        } else {
            let mut selected = Vec::with_capacity(ids.len());
            for id in ids {
                selected.push(self.storage.get_app(id)?);
            }
            selected
        };
        format_export_json_with_options(&apps, options)
    }

    /// On first run (when `bootstrapped_self` is false and no tracked apps exist),
    /// seeds a standard declarative `AppConfig` for GetVe itself matching how GetVe is running.
    /// Marks `bootstrapped_self = true` immediately so removing `getve` never re-adds it.
    pub fn ensure_self_bootstrapped(&self) -> Result<bool> {
        let appimage_env = env::var("APPIMAGE").ok();
        self.ensure_self_bootstrapped_with_appimage(appimage_env.as_deref())
    }

    pub fn ensure_self_bootstrapped_with_appimage(
        &self,
        appimage_env: Option<&str>,
    ) -> Result<bool> {
        let state = self.storage.load_state()?;
        if state.bootstrapped_self {
            return Ok(false);
        }

        let appimage_trimmed = appimage_env.map(str::trim).filter(|s| !s.is_empty());
        let seeded = if self.storage.list_apps()?.is_empty() {
            let cfg = build_self_bootstrap_config(&self.host, appimage_trimmed);
            self.storage.save_app(&cfg, false)?;
            true
        } else {
            false
        };

        self.storage.update_app_states(|sf| {
            sf.bootstrapped_self = true;
            if seeded && let Some(appimage_path) = appimage_trimmed {
                let entry = sf.apps.entry(SELF_BOOTSTRAP_ID.to_string()).or_default();
                if entry.installed_version.is_none() {
                    entry.installed_version = Some(env!("CARGO_PKG_VERSION").to_string());
                }
                entry.installed_path = Some(PathBuf::from(appimage_path));
                entry.last_updated_at = Some(Utc::now());
            }
        })?;

        Ok(seeded)
    }

    pub fn list_summaries(&self) -> Result<Vec<AppSummary>> {
        let apps = self.list_apps_internal()?;
        let state_file = self.storage.load_state()?;
        let mut summaries = Vec::with_capacity(apps.len());

        for app in apps {
            let state = state_file.apps.get(&app.id);
            let capability = self.host.capability_for(&app.package);
            let installed_version =
                self.host
                    .query_installed_version_with_paths(&app, state, self.storage.paths());
            let latest_version = state.and_then(|s| s.latest_version.clone());
            let last_error = state.and_then(|s| s.last_error.clone());
            let last_updated_at = state.and_then(|s| s.last_updated_at.or(s.last_checked_at));
            let has_linked_appimage = has_linked_appimage_file(&app, state);
            let is_installed = installed_version.is_some()
                || has_linked_appimage
                || state
                    .and_then(|s| s.installed_path.as_ref())
                    .is_some_and(|p| p.exists());
            let resolved_install_path = state
                .and_then(|s| s.install_path.as_deref().or(s.installed_path.as_deref()))
                .map(|p| {
                    expand_tilde_path(p, &self.storage.paths().home_dir)
                        .unwrap_or_else(|_| p.to_path_buf())
                });
            let icon_candidates = resolve_app_icon_candidates_with_install_path(
                &app,
                is_installed,
                resolved_install_path.as_deref(),
                self.storage.paths(),
            );
            let icon_path = icon_candidates.first().cloned();
            let status = compute_status(
                &capability,
                installed_version.as_deref(),
                latest_version.as_deref(),
                last_error.as_deref(),
                state,
                has_linked_appimage,
            );
            let auto_download = state.is_some_and(|s| s.auto_download);
            let latest_release_notes = state
                .and_then(|s| s.latest_release_notes.clone())
                .filter(|n| !n.trim().is_empty());
            let skipped_version = state.and_then(|s| s.skipped_version.clone());
            let hold_updates = state.is_some_and(|s| s.hold_updates);
            let latest_restore_version = if matches!(
                app.package.format,
                PackageFormat::Appimage | PackageFormat::Tarball
            ) {
                state.and_then(|s| {
                    s.restore_points
                        .iter()
                        .find(|rp| {
                            rp.format == app.package.format
                                && validate_restore_point_path(
                                    self.storage.paths(),
                                    &app.id,
                                    &rp.backup_path,
                                )
                                .is_ok()
                        })
                        .map(|rp| rp.version.clone())
                })
            } else {
                None
            };
            let has_restore_point = latest_restore_version.is_some();
            summaries.push(AppSummary {
                id: app.id,
                name: app.name,
                format: app.package.format,
                source_type: app.source_type,
                capability,
                installed_version,
                latest_version,
                status,
                last_error,
                last_updated_at,
                icon_path,
                icon_candidates,
                auto_download,
                latest_release_notes,
                skipped_version,
                hold_updates,
                has_restore_point,
                latest_restore_version,
            });
        }
        Ok(summaries)
    }

    /// Dry-run extraction and optional checksum preview for an already-saved app
    /// without mutating local state.
    pub async fn test_app(&self, id: &str) -> Result<TestReport> {
        let app = self.storage.get_app(id)?;
        self.test_app_config(app).await
    }

    /// Dry-run extraction and optional checksum preview for a draft `AppConfig`
    /// without writing any config or state files.
    pub async fn test_app_config(&self, mut app: AppConfig) -> Result<TestReport> {
        #[cfg(test)]
        if self.allow_insecure_http_for_tests {
            app.normalize_and_validate_allow_http_for_tests()?;
        } else {
            app.normalize_and_validate()?;
        }
        #[cfg(not(test))]
        app.normalize_and_validate()?;
        let client = self.client_for_app(&app)?;
        let discovery = discover_latest(&app, &client).await?;

        let (expected_checksum_digest, checksum_preview_error) =
            match resolve_expected_digest(&app, &discovery.selected, &client).await {
                Ok(digest) => (digest, None),
                Err(err) => (None, Some(err.to_string())),
            };

        let state_file = self.storage.load_state()?;
        let state = state_file.apps.get(&app.id);
        let installed_version =
            self.host
                .query_installed_version_with_paths(&app, state, self.storage.paths());
        let capability = self.host.capability_for(&app.package);
        let update_available = match installed_version.as_deref() {
            Some(inst) => is_newer(&discovery.selected.version, inst),
            None => true,
        };

        Ok(TestReport {
            app_id: app.id,
            app_name: app.name,
            discovery,
            expected_checksum_digest,
            checksum_preview_error,
            installed_version,
            capability,
            update_available,
        })
    }

    fn list_apps_internal(&self) -> Result<Vec<AppConfig>> {
        #[cfg(test)]
        if self.allow_insecure_http_for_tests {
            return self.storage.list_apps_allow_http_for_tests();
        }
        self.storage.list_apps()
    }

    fn get_app_internal(&self, id: &str) -> Result<AppConfig> {
        #[cfg(test)]
        if self.allow_insecure_http_for_tests {
            return self.storage.get_app_allow_http_for_tests(id);
        }
        self.storage.get_app(id)
    }

    pub async fn check_app(&self, id: &str) -> Result<CheckReport> {
        let app = self.get_app_internal(id)?;
        Ok(self.check_loaded_app(&app).await)
    }

    pub async fn check_all(&self) -> Result<Vec<CheckReport>> {
        let apps = self.list_apps_internal()?;
        let sem = Arc::new(Semaphore::new(6));
        let mut handles = Vec::with_capacity(apps.len());

        for app in apps {
            let service = self.clone();
            let permit = Arc::clone(&sem);
            handles.push(tokio::spawn(async move {
                let _guard = permit.acquire_owned().await.expect("semaphore open");
                service.check_loaded_app(&app).await
            }));
        }

        let mut reports = Vec::with_capacity(handles.len());
        for handle in handles {
            if let Ok(report) = handle.await {
                reports.push(report);
            }
        }
        reports.sort_by(|a, b| a.app_id.cmp(&b.app_id));
        Ok(reports)
    }

    pub async fn check_and_notify(
        &self,
        id: Option<&str>,
        force_notify: bool,
        notifier: &dyn Notifier,
    ) -> Result<(Vec<CheckReport>, NotificationOutcome)> {
        let reports = match id {
            Some(single) => vec![self.check_app(single).await?],
            None => self.check_all().await?,
        };
        let automation = self
            .run_update_automation(&reports, AutomationExecutionContext::Headless)
            .await?;
        let outcome = self
            .notify_updates_with_automation(&reports, Some(&automation), force_notify, notifier)
            .await;
        Ok((reports, outcome))
    }

    /// Returns `true` when at least one report would trigger an automated download
    /// under the current `UserSettings` and `state.json` flags.
    pub fn has_eligible_auto_downloads(
        &self,
        reports: &[CheckReport],
        context: AutomationExecutionContext,
    ) -> bool {
        let Ok(settings) = self.get_settings() else {
            return false;
        };
        if settings.auto_download_mode == AutoDownloadMode::None {
            return false;
        }
        let Ok(state_file) = self.storage.load_state() else {
            return false;
        };
        let headless = context == AutomationExecutionContext::Headless;

        reports.iter().any(|report| {
            if !report_has_detected_update(report) {
                return false;
            }
            let Some(latest) = report.latest_version.as_deref() else {
                return false;
            };
            let app_state = state_file.apps.get(&report.app_id);
            if app_state
                .is_some_and(|s| s.hold_updates || s.skipped_version.as_deref() == Some(latest))
            {
                return false;
            }
            if !settings.should_auto_download(app_state.is_some_and(|s| s.auto_download)) {
                return false;
            }
            let decision = settings.decide_auto_install(&report.capability, headless);
            !(matches!(
                decision,
                AutoInstallDecision::Skip | AutoInstallDecision::NotifyReadyForElevatedInstall
            ) && already_downloaded_path(app_state, latest).is_some())
        })
    }

    /// Executes automated download (and eligible non-admin installation) for detected
    /// updates according to `UserSettings` and per-app `auto_download` flags.
    ///
    /// Security invariant: NEVER executes silent/passwordless root installations.
    /// Elevated packages in GUI mode return verified `InstallPlan`s in
    /// `pending_elevated_plans` for explicit `pkexec` confirmation; in headless mode
    /// they are pre-downloaded and left ready for user-initiated installation.
    pub async fn run_update_automation(
        &self,
        reports: &[CheckReport],
        context: AutomationExecutionContext,
    ) -> Result<AutomationRunReport> {
        let settings = self.get_settings()?;
        if settings.auto_download_mode == AutoDownloadMode::None {
            return Ok(AutomationRunReport::default());
        }

        let state_file = self.storage.load_state()?;
        let headless = context == AutomationExecutionContext::Headless;
        let mut out = AutomationRunReport::default();

        for report in reports {
            if !report_has_detected_update(report) {
                continue;
            }
            let Some(latest) = report.latest_version.as_deref() else {
                continue;
            };
            let app_state = state_file.apps.get(&report.app_id);
            if app_state
                .is_some_and(|s| s.hold_updates || s.skipped_version.as_deref() == Some(latest))
            {
                continue;
            }
            if !settings.should_auto_download(app_state.is_some_and(|s| s.auto_download)) {
                continue;
            }

            let decision = settings.decide_auto_install(&report.capability, headless);
            if matches!(
                decision,
                AutoInstallDecision::Skip | AutoInstallDecision::NotifyReadyForElevatedInstall
            ) && already_downloaded_path(app_state, latest).is_some()
            {
                continue;
            }

            let artifact = match self.download_app(&report.app_id, None).await {
                Ok(artifact) => artifact,
                Err(err) => {
                    out.results.push(AppAutomationResult {
                        app_id: report.app_id.clone(),
                        app_name: report.app_name.clone(),
                        action: AppAutomationAction::Failed {
                            stage: "download".to_string(),
                            error: err.to_string(),
                        },
                    });
                    continue;
                }
            };

            // F6: downgrade unverified (Skipped) artifacts and Flatpak bundles to
            // download-only during automated runs so unverified payloads and Flatpak
            // permissions always require explicit user confirmation.
            let is_verified = matches!(artifact.verification, VerificationStatus::Verified { .. });
            let app_format = self
                .get_app_internal(&report.app_id)
                .ok()
                .map(|a| a.package.format);
            let effective_decision = if !is_verified || app_format == Some(PackageFormat::Flatpak) {
                AutoInstallDecision::Skip
            } else {
                decision
            };

            match effective_decision {
                AutoInstallDecision::Skip => {
                    out.results.push(AppAutomationResult {
                        app_id: report.app_id.clone(),
                        app_name: report.app_name.clone(),
                        action: AppAutomationAction::Downloaded {
                            version: artifact.version,
                            file_path: artifact.file_path,
                            verification: artifact.verification,
                        },
                    });
                }
                AutoInstallDecision::NotifyReadyForElevatedInstall => {
                    out.results.push(AppAutomationResult {
                        app_id: report.app_id.clone(),
                        app_name: report.app_name.clone(),
                        action: AppAutomationAction::ReadyForElevatedInstall {
                            version: artifact.version,
                            file_path: artifact.file_path,
                            verification: artifact.verification,
                        },
                    });
                }
                AutoInstallDecision::InstallRootless => {
                    let app = match self.get_app_internal(&report.app_id) {
                        Ok(app) => app,
                        Err(err) => {
                            out.results.push(AppAutomationResult {
                                app_id: report.app_id.clone(),
                                app_name: report.app_name.clone(),
                                action: AppAutomationAction::Failed {
                                    stage: "install".to_string(),
                                    error: err.to_string(),
                                },
                            });
                            continue;
                        }
                    };
                    let app_install_path = app_state.and_then(|s| s.install_path.as_deref());
                    let plan_res = build_install_plan_with_paths(
                        &app,
                        &artifact,
                        report.installed_version.clone(),
                        &self.host,
                        self.storage.paths(),
                        ElevationMethod::Pkexec,
                        app_install_path,
                        settings.default_appimage_dir.as_deref(),
                    );
                    let install_res = plan_res.and_then(|plan| self.commit_install(&plan));
                    match install_res {
                        Ok(outcome) => {
                            out.results.push(AppAutomationResult {
                                app_id: report.app_id.clone(),
                                app_name: report.app_name.clone(),
                                action: AppAutomationAction::AutoInstalled {
                                    version: outcome.installed_version,
                                    installed_path: outcome.installed_path,
                                    notes: outcome.notes,
                                },
                            });
                        }
                        Err(err) => {
                            out.results.push(AppAutomationResult {
                                app_id: report.app_id.clone(),
                                app_name: report.app_name.clone(),
                                action: AppAutomationAction::Failed {
                                    stage: "install".to_string(),
                                    error: err.to_string(),
                                },
                            });
                        }
                    }
                }
                AutoInstallDecision::PromptElevatedGui => {
                    let app = match self.get_app_internal(&report.app_id) {
                        Ok(app) => app,
                        Err(err) => {
                            out.results.push(AppAutomationResult {
                                app_id: report.app_id.clone(),
                                app_name: report.app_name.clone(),
                                action: AppAutomationAction::Failed {
                                    stage: "install_plan".to_string(),
                                    error: err.to_string(),
                                },
                            });
                            continue;
                        }
                    };
                    let app_install_path = app_state.and_then(|s| s.install_path.as_deref());
                    match build_install_plan_with_paths(
                        &app,
                        &artifact,
                        report.installed_version.clone(),
                        &self.host,
                        self.storage.paths(),
                        ElevationMethod::Pkexec,
                        app_install_path,
                        settings.default_appimage_dir.as_deref(),
                    ) {
                        Ok(plan) => {
                            out.pending_elevated_plans.push(plan);
                            out.results.push(AppAutomationResult {
                                app_id: report.app_id.clone(),
                                app_name: report.app_name.clone(),
                                action: AppAutomationAction::ReadyForElevatedInstall {
                                    version: artifact.version,
                                    file_path: artifact.file_path,
                                    verification: artifact.verification,
                                },
                            });
                        }
                        Err(err) => {
                            out.results.push(AppAutomationResult {
                                app_id: report.app_id.clone(),
                                app_name: report.app_name.clone(),
                                action: AppAutomationAction::Failed {
                                    stage: "install_plan".to_string(),
                                    error: err.to_string(),
                                },
                            });
                        }
                    }
                }
            }
        }

        Ok(out)
    }

    pub async fn notify_updates(
        &self,
        reports: &[CheckReport],
        force: bool,
        notifier: &dyn Notifier,
    ) -> NotificationOutcome {
        self.notify_updates_with_automation(reports, None, force, notifier)
            .await
    }

    pub async fn notify_updates_with_automation(
        &self,
        reports: &[CheckReport],
        automation: Option<&AutomationRunReport>,
        force: bool,
        notifier: &dyn Notifier,
    ) -> NotificationOutcome {
        let mut notices = Vec::new();
        let mut skipped_already_notified = 0usize;
        let state_file = self.storage.load_state().ok();
        let automation_map: BTreeMap<&str, &AppAutomationAction> = automation
            .map(|a| {
                a.results
                    .iter()
                    .map(|r| (r.app_id.as_str(), &r.action))
                    .collect()
            })
            .unwrap_or_default();

        for report in reports {
            if report.error.is_some()
                || report.is_held
                || report.is_skipped
                || report.status == AppStatus::Held
            {
                continue;
            }
            let Some(latest) = report.latest_version.as_deref() else {
                continue;
            };
            let persisted_state = state_file
                .as_ref()
                .and_then(|sf| sf.apps.get(&report.app_id));
            if persisted_state
                .is_some_and(|s| s.hold_updates || s.skipped_version.as_deref() == Some(latest))
            {
                continue;
            }

            let previous_version = match report.status {
                AppStatus::UpdateAvailable => report.installed_version.clone(),
                AppStatus::DownloadOnly => {
                    let baseline = report
                        .prev_downloaded_version
                        .as_deref()
                        .or(report.prev_latest_version.as_deref());
                    if baseline.is_some_and(|b| is_newer(latest, b)) {
                        baseline.map(str::to_string)
                    } else {
                        continue;
                    }
                }
                _ => continue,
            };

            let notice_state = match automation_map.get(report.app_id.as_str()) {
                Some(AppAutomationAction::AutoInstalled { .. }) => UpdateNoticeState::AutoInstalled,
                Some(AppAutomationAction::ReadyForElevatedInstall { .. }) => {
                    UpdateNoticeState::VerifiedReadyToInstall
                }
                Some(AppAutomationAction::Downloaded { .. }) => {
                    UpdateNoticeState::VerifiedDownloaded
                }
                Some(AppAutomationAction::Failed { .. }) => continue,
                None => {
                    let app_state = state_file
                        .as_ref()
                        .and_then(|sf| sf.apps.get(&report.app_id));
                    if matches!(
                        report.capability,
                        InstallCapability::InstallableRequiresElevation { .. }
                    ) && already_downloaded_path(app_state, latest).is_some()
                    {
                        UpdateNoticeState::VerifiedReadyToInstall
                    } else {
                        UpdateNoticeState::Available
                    }
                }
            };

            if !force && report.prev_notified_version.as_deref() == Some(latest) {
                skipped_already_notified += 1;
                continue;
            }

            notices.push(UpdateNotice {
                app_id: report.app_id.clone(),
                app_name: report.app_name.clone(),
                previous_version,
                latest_version: latest.to_string(),
                capability: report.capability.clone(),
                state: notice_state,
            });
        }

        let Some(notification) = build_update_notification(&notices) else {
            return NotificationOutcome::NothingToNotify {
                skipped_already_notified,
            };
        };

        let notified_apps: Vec<String> = notices.iter().map(|n| n.app_id.clone()).collect();
        match notifier.send(&notification).await {
            Ok(notification_id) => {
                let _ = self.storage.update_app_states(|state| {
                    for notice in &notices {
                        let entry = state.apps.entry(notice.app_id.clone()).or_default();
                        entry.last_notified_version = Some(notice.latest_version.clone());
                    }
                });
                NotificationOutcome::Sent {
                    notification_id,
                    notified_apps,
                }
            }
            Err(err) => NotificationOutcome::Failed {
                attempted_apps: notified_apps,
                error: err.to_string(),
            },
        }
    }

    async fn check_loaded_app(&self, app: &AppConfig) -> CheckReport {
        let capability = self.host.capability_for(&app.package);
        let prev_state = self
            .storage
            .load_state()
            .ok()
            .and_then(|sf| sf.apps.get(&app.id).cloned());
        let prev_latest_version = prev_state.as_ref().and_then(|s| s.latest_version.clone());
        let prev_downloaded_version = prev_state
            .as_ref()
            .and_then(|s| s.last_downloaded_version.clone());
        let prev_notified_version = prev_state
            .as_ref()
            .and_then(|s| s.last_notified_version.clone());
        let installed_version = self.host.query_installed_version_with_paths(
            app,
            prev_state.as_ref(),
            self.storage.paths(),
        );

        if prev_state.as_ref().is_some_and(|s| s.hold_updates) {
            return CheckReport {
                app_id: app.id.clone(),
                app_name: app.name.clone(),
                installed_version,
                latest_version: prev_latest_version.clone(),
                download_url: prev_state
                    .as_ref()
                    .and_then(|s| s.latest_download_url.clone()),
                capability,
                status: AppStatus::Held,
                error: None,
                prev_latest_version,
                prev_downloaded_version,
                prev_notified_version,
                is_held: true,
                is_skipped: false,
            };
        }

        let discovery = match self.client_for_app(app) {
            Ok(client) => discover_latest(app, &client).await,
            Err(err) => Err(err),
        };

        match discovery {
            Ok(res) => {
                let version = res.selected.version.clone();
                let url = res.selected.download_url.to_string();
                let release_notes = res.selected.release_notes.clone();
                let updated_state = self
                    .storage
                    .update_app_state(&app.id, |s| {
                        let now = Utc::now();
                        if s.latest_version.as_deref() != Some(version.as_str()) {
                            s.last_updated_at = Some(now);
                        }
                        s.last_checked_at = Some(now);
                        s.latest_version = Some(version.clone());
                        s.latest_download_url = Some(url.clone());
                        s.latest_release_notes = release_notes.clone();
                        s.last_error = None;
                    })
                    .ok();

                let is_skipped = updated_state
                    .as_ref()
                    .and_then(|s| s.skipped_version.as_deref())
                    == Some(version.as_str());

                let status = compute_status(
                    &capability,
                    installed_version.as_deref(),
                    Some(&version),
                    None,
                    updated_state.as_ref(),
                    has_linked_appimage_file(app, updated_state.as_ref()),
                );

                CheckReport {
                    app_id: app.id.clone(),
                    app_name: app.name.clone(),
                    installed_version,
                    latest_version: Some(version),
                    download_url: Some(url),
                    capability,
                    status,
                    error: None,
                    prev_latest_version,
                    prev_downloaded_version,
                    prev_notified_version,
                    is_held: false,
                    is_skipped,
                }
            }
            Err(err) => {
                let msg = err.to_string();
                let _ = self.storage.update_app_state(&app.id, |s| {
                    s.last_checked_at = Some(Utc::now());
                    s.last_error = Some(msg.clone());
                });
                CheckReport {
                    app_id: app.id.clone(),
                    app_name: app.name.clone(),
                    installed_version,
                    latest_version: prev_latest_version.clone(),
                    download_url: None,
                    capability,
                    status: AppStatus::Error,
                    error: Some(msg),
                    prev_latest_version,
                    prev_downloaded_version,
                    prev_notified_version,
                    is_held: false,
                    is_skipped: false,
                }
            }
        }
    }

    pub async fn download_app(
        &self,
        id: &str,
        output_dir_override: Option<&Path>,
    ) -> Result<DownloadArtifact> {
        let app = self.get_app_internal(id)?;
        let result = async {
            let client = self.client_for_app(&app)?;
            let discovery = discover_latest(&app, &client).await?;
            let notes = discovery.selected.release_notes.clone();
            let artifact = download_and_verify(
                &app,
                &discovery.selected,
                &client,
                self.storage.paths(),
                output_dir_override,
            )
            .await?;
            Ok::<_, GetVeError>((artifact, notes))
        }
        .await;

        let (artifact, release_notes) = match result {
            Ok(pair) => pair,
            Err(err) => {
                let msg = err.to_string();
                let _ = self.storage.update_app_state(&app.id, |s| {
                    s.last_checked_at = Some(Utc::now());
                    s.last_error = Some(msg);
                });
                return Err(err);
            }
        };

        self.storage.update_app_state(&app.id, |s| {
            let now = Utc::now();
            s.last_checked_at = Some(now);
            s.last_updated_at = Some(now);
            s.latest_version = Some(artifact.version.clone());
            s.latest_download_url = Some(artifact.download_url.to_string());
            s.latest_release_notes = release_notes;
            s.last_downloaded_version = Some(artifact.version.clone());
            s.last_downloaded_path = Some(artifact.file_path.clone());
            s.last_error = None;
        })?;

        Ok(artifact)
    }

    /// Prepares a verified `InstallPlan` for user review before calling `commit_install`.
    /// Checks installability first so `DownloadOnly` apps fail fast without downloading.
    pub async fn prepare_install(
        &self,
        id: &str,
        elevation: ElevationMethod,
    ) -> Result<InstallPlan> {
        let app = self.storage.get_app(id)?;
        let capability = self.host.capability_for(&app.package);
        if matches!(capability, InstallCapability::DownloadOnly { .. }) {
            return if app.package.track_only {
                Err(GetVeError::TrackOnlyApp(app.id))
            } else {
                Err(GetVeError::UnsupportedInstallFormat {
                    format: app.package.format.to_string(),
                    host: self.host.distro_name.clone(),
                })
            };
        }

        let state_file = self.storage.load_state()?;
        let app_state = state_file.apps.get(&app.id);
        let current_version =
            self.host
                .query_installed_version_with_paths(&app, app_state, self.storage.paths());
        let app_install_path = app_state.and_then(|s| s.install_path.as_deref());
        let default_appimage_dir = self
            .get_settings()
            .ok()
            .and_then(|s| s.default_appimage_dir);

        let artifact = self.download_app(id, None).await?;
        build_install_plan_with_paths(
            &app,
            &artifact,
            current_version,
            &self.host,
            self.storage.paths(),
            elevation,
            app_install_path,
            default_appimage_dir.as_deref(),
        )
    }

    /// Executes an already-confirmed `InstallPlan` and records installation state.
    pub fn commit_install(&self, plan: &InstallPlan) -> Result<InstallOutcome> {
        let outcome = match execute_install(plan, self.storage.paths()) {
            Ok(outcome) => outcome,
            Err(err) => {
                let user_cancelled = matches!(
                    &err,
                    GetVeError::InstallerFailed {
                        status: Some(126),
                        ..
                    }
                );
                if !user_cancelled {
                    let msg = err.to_string();
                    let _ = self.storage.update_app_state(&plan.app_id, |s| {
                        s.last_error = Some(msg);
                    });
                }
                return Err(err);
            }
        };
        let paths = self.storage.paths().clone();
        self.storage.update_app_state(&plan.app_id, |s| {
            s.installed_version = Some(outcome.installed_version.clone());
            if let Some(p) = &outcome.installed_path {
                s.installed_path = Some(p.clone());
            }
            if let Some(rp) = &outcome.restore_point {
                s.restore_points.insert(0, rp.clone());
                prune_restore_points(&paths, &plan.app_id, &mut s.restore_points);
            }
            s.last_updated_at = Some(Utc::now());
            s.last_error = None;
        })?;
        Ok(outcome)
    }
}

/// App ID used when GetVe seeds a self-tracking entry on first run
/// (avoids the reserved `getve` binary name).
pub const SELF_BOOTSTRAP_ID: &str = "getve-self";

/// Builds a standard declarative `AppConfig` for GetVe itself using the generic
/// `git_forge` provider (zero hardcoded vendor logic; 100% editable and removable).
pub fn build_self_bootstrap_config(
    host: &HostCapabilities,
    appimage_env: Option<&str>,
) -> AppConfig {
    let appimage_set = appimage_env.is_some_and(|v| !v.trim().is_empty());

    let (format, asset_regex, installed_package_name) = if appimage_set {
        (
            PackageFormat::Appimage,
            r"(?i)GetVe-.*x86_64\.AppImage$",
            None,
        )
    } else if host.has_dnf || host.has_zypper {
        (
            PackageFormat::Rpm,
            r"(?i)getve-.*x86_64\.rpm$",
            Some("getve".to_string()),
        )
    } else if host.has_apt {
        (
            PackageFormat::Deb,
            r"(?i)getve_.*amd64\.deb$",
            Some("getve".to_string()),
        )
    } else if host.has_pacman {
        (
            PackageFormat::ArchPkg,
            r"(?i)getve-.*x86_64\.pkg\.tar\.zst$",
            Some("getve".to_string()),
        )
    } else {
        (
            PackageFormat::Appimage,
            r"(?i)GetVe-.*x86_64\.AppImage$",
            None,
        )
    };

    let mut cfg = AppConfig {
        schema_version: CURRENT_SCHEMA_VERSION,
        id: SELF_BOOTSTRAP_ID.to_string(),
        name: "GetVe".to_string(),
        source_type: SourceType::GitForge,
        source_url: "https://github.com/pedropetrocelli/getve".to_string(),
        custom_headers: BTreeMap::new(),
        follow_redirects: true,
        discovery: DiscoveryConfig {
            forge_kind: Some(ForgeKind::Github),
            asset_regex: Some(asset_regex.to_string()),
            ..DiscoveryConfig::default()
        },
        verification: VerificationConfig {
            checksum_type: ChecksumType::Sha256,
            checksum_url_template: Some("SHA256SUMS".to_string()),
            ..VerificationConfig::default()
        },
        package: PackageConfig {
            format,
            installed_package_name,
            track_only: false,
            download_dir: None,
        },
    };
    let _ = cfg.normalize_and_validate();
    cfg
}

fn already_downloaded_path(state: Option<&AppState>, version: &str) -> Option<PathBuf> {
    let s = state?;
    if s.last_downloaded_version.as_deref() == Some(version) {
        s.last_downloaded_path
            .as_ref()
            .filter(|p| p.exists())
            .cloned()
    } else {
        None
    }
}

fn build_client(app: &AppConfig) -> Result<PinnedHttpClient> {
    PinnedHttpClient::new(
        &app.verification.allowed_domains,
        app.follow_redirects,
        &app.custom_headers,
    )
}

fn has_linked_appimage_file(app: &AppConfig, state: Option<&AppState>) -> bool {
    if app.package.format != PackageFormat::Appimage {
        return false;
    }
    let Some(path) = state.and_then(|s| s.install_path.as_ref()) else {
        return false;
    };
    is_regular_file_no_symlink(path)
}

fn compute_status(
    capability: &InstallCapability,
    installed_version: Option<&str>,
    latest_version: Option<&str>,
    last_error: Option<&str>,
    state: Option<&AppState>,
    has_linked_appimage_on_disk: bool,
) -> AppStatus {
    if state.is_some_and(|s| s.hold_updates) {
        return AppStatus::Held;
    }
    if last_error.is_some() {
        return AppStatus::Error;
    }
    let Some(latest) = latest_version else {
        if !matches!(capability, InstallCapability::DownloadOnly { .. })
            && installed_version.is_none()
            && has_linked_appimage_on_disk
        {
            return AppStatus::InstalledVersionUnknown;
        }
        return AppStatus::Unknown;
    };

    let is_skipped = state.and_then(|s| s.skipped_version.as_deref()) == Some(latest);

    if matches!(capability, InstallCapability::DownloadOnly { .. }) {
        if is_skipped {
            return AppStatus::UpToDate;
        }
        if let Some(last_dl) = state.and_then(|s| s.last_downloaded_version.as_deref())
            && !is_newer(latest, last_dl)
        {
            return AppStatus::UpToDate;
        }
        return AppStatus::DownloadOnly;
    }

    match installed_version {
        Some(installed) => {
            if is_newer(latest, installed) && !is_skipped {
                AppStatus::UpdateAvailable
            } else {
                AppStatus::UpToDate
            }
        }
        None if has_linked_appimage_on_disk => AppStatus::InstalledVersionUnknown,
        None => AppStatus::NotInstalled,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use tempfile::TempDir;

    use super::*;
    use crate::config::{
        CURRENT_SCHEMA_VERSION, DiscoveryConfig, PackageConfig, PackageFormat, SortBy, SourceType,
        VerificationConfig,
    };
    use crate::notify::{BoxFuture, DesktopNotification};
    use crate::test_support::{MockResponse, MockServer};

    struct MockNotifier {
        sent: Mutex<Vec<DesktopNotification>>,
        fail_with: Option<String>,
    }

    impl MockNotifier {
        fn recording() -> Self {
            Self {
                sent: Mutex::new(Vec::new()),
                fail_with: None,
            }
        }

        fn failing(msg: &str) -> Self {
            Self {
                sent: Mutex::new(Vec::new()),
                fail_with: Some(msg.to_string()),
            }
        }

        fn count(&self) -> usize {
            self.sent.lock().unwrap().len()
        }

        fn last(&self) -> Option<DesktopNotification> {
            self.sent.lock().unwrap().last().cloned()
        }
    }

    impl Notifier for MockNotifier {
        fn send<'a>(&'a self, notification: &'a DesktopNotification) -> BoxFuture<'a, Result<u32>> {
            let fail = self.fail_with.clone();
            if fail.is_none() {
                self.sent.lock().unwrap().push(notification.clone());
            }
            Box::pin(async move {
                if let Some(msg) = fail {
                    Err(GetVeError::Notification(msg))
                } else {
                    Ok(42)
                }
            })
        }
    }

    fn rootless_host() -> HostCapabilities {
        HostCapabilities {
            distro_name: "Test Linux".to_string(),
            has_dnf: false,
            has_zypper: false,
            has_rpm: false,
            has_apt: false,
            has_dpkg_query: false,
            has_pacman: false,
            has_flatpak: false,
            has_sudo: false,
            has_pkexec: false,
        }
    }

    fn html_app(id: &str, url: String, format: PackageFormat, track_only: bool) -> AppConfig {
        AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: id.to_string(),
            name: format!("App {id}"),
            source_type: SourceType::HtmlPage,
            source_url: url,
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig {
                link_css_selector: Some("a[href]".to_string()),
                link_regex: Some(r"demo-([0-9.]+)\.AppImage$".to_string()),
                version_capture_group: 1,
                sort_by: SortBy::SemverDesc,
                ..DiscoveryConfig::default()
            },
            verification: VerificationConfig::default(),
            package: PackageConfig {
                format,
                installed_package_name: None,
                track_only,
                download_dir: None,
            },
        }
    }

    #[tokio::test]
    async fn check_notify_deduplicates_forces_and_retries_after_failure() {
        let server = MockServer::start(|_| {
            MockResponse::html(
                200,
                r#"<html><body><a href="/files/demo-1.4.0.AppImage">1.4.0</a></body></html>"#,
            )
        })
        .await;

        let tmp = TempDir::new().unwrap();
        let service =
            GetVeService::with_paths_and_host(XdgPaths::from_root(tmp.path()), rootless_host())
                .with_insecure_http_for_tests();
        service
            .storage()
            .save_app_allow_http_for_tests(
                &html_app(
                    "demo",
                    server.url("/downloads"),
                    PackageFormat::Appimage,
                    false,
                ),
                false,
            )
            .unwrap();
        service
            .storage()
            .update_app_state("demo", |s| {
                s.installed_version = Some("1.0.0".to_string());
            })
            .unwrap();

        // Delivery failure does not persist last_notified_version.
        let failing = MockNotifier::failing("no dbus");
        let (_, outcome) = service
            .check_and_notify(Some("demo"), false, &failing)
            .await
            .unwrap();
        assert!(matches!(outcome, NotificationOutcome::Failed { .. }));
        assert_eq!(
            service
                .storage()
                .load_state()
                .unwrap()
                .apps
                .get("demo")
                .unwrap()
                .last_notified_version,
            None
        );

        // Retry succeeds and records last_notified_version.
        let ok_notifier = MockNotifier::recording();
        let (_, outcome) = service
            .check_and_notify(Some("demo"), false, &ok_notifier)
            .await
            .unwrap();
        assert_eq!(
            outcome,
            NotificationOutcome::Sent {
                notification_id: 42,
                notified_apps: vec!["demo".to_string()],
            }
        );
        assert_eq!(ok_notifier.count(), 1);
        assert!(ok_notifier.last().unwrap().body.contains("1.0.0 → 1.4.0"));
        assert_eq!(
            service
                .storage()
                .load_state()
                .unwrap()
                .apps
                .get("demo")
                .unwrap()
                .last_notified_version
                .as_deref(),
            Some("1.4.0")
        );

        // Subsequent check skips already-notified version.
        let (_, outcome) = service
            .check_and_notify(Some("demo"), false, &ok_notifier)
            .await
            .unwrap();
        assert_eq!(
            outcome,
            NotificationOutcome::NothingToNotify {
                skipped_already_notified: 1,
            }
        );
        assert_eq!(ok_notifier.count(), 1);

        // Force notify overrides deduplication.
        let (_, outcome) = service
            .check_and_notify(Some("demo"), true, &ok_notifier)
            .await
            .unwrap();
        assert!(matches!(outcome, NotificationOutcome::Sent { .. }));
        assert_eq!(ok_notifier.count(), 2);
    }

    #[tokio::test]
    async fn download_only_app_notifies_when_newer_than_last_downloaded() {
        let server = MockServer::start(|_| {
            MockResponse::html(
                200,
                r#"<html><body><a href="/files/demo-1.4.0.AppImage">1.4.0</a></body></html>"#,
            )
        })
        .await;

        let tmp = TempDir::new().unwrap();
        let service =
            GetVeService::with_paths_and_host(XdgPaths::from_root(tmp.path()), rootless_host())
                .with_insecure_http_for_tests();
        service
            .storage()
            .save_app_allow_http_for_tests(
                &html_app(
                    "tracked",
                    server.url("/downloads"),
                    PackageFormat::Deb,
                    true,
                ),
                false,
            )
            .unwrap();
        service
            .storage()
            .update_app_state("tracked", |s| {
                s.last_downloaded_version = Some("1.0.0".to_string());
            })
            .unwrap();

        let notifier = MockNotifier::recording();
        let (_, outcome) = service
            .check_and_notify(Some("tracked"), false, &notifier)
            .await
            .unwrap();
        assert!(matches!(outcome, NotificationOutcome::Sent { .. }));
        let notif = notifier.last().unwrap();
        assert!(notif.body.contains("Download Only"));
        assert!(notif.body.contains("getve download tracked"));
    }

    #[tokio::test]
    async fn test_app_config_runs_on_unsaved_draft_without_mutating_storage() {
        let server = MockServer::start(|_| {
            MockResponse::html(
                200,
                r#"<html><body><a href="/files/demo-2.1.0.AppImage">2.1.0</a></body></html>"#,
            )
        })
        .await;

        let tmp = TempDir::new().unwrap();
        let service =
            GetVeService::with_paths_and_host(XdgPaths::from_root(tmp.path()), rootless_host())
                .with_insecure_http_for_tests();

        let draft = html_app(
            "unsaved-draft",
            server.url("/downloads"),
            PackageFormat::Appimage,
            false,
        );
        let report = service.test_app_config(draft).await.unwrap();
        assert_eq!(report.app_id, "unsaved-draft");
        assert_eq!(report.discovery.selected.version, "2.1.0");
        assert!(report.update_available);
        assert!(
            !service
                .storage()
                .paths()
                .app_config_path("unsaved-draft")
                .exists()
        );
        assert!(!service.storage().paths().state_path().exists());
    }

    #[test]
    fn self_bootstrap_selects_matching_host_format_and_never_readds() {
        // 1. $APPIMAGE overrides native package manager detection
        let fedora = HostCapabilities {
            has_dnf: true,
            has_rpm: true,
            ..rootless_host()
        };
        let appimage_cfg = build_self_bootstrap_config(&fedora, Some("/opt/GetVe.AppImage"));
        assert_eq!(appimage_cfg.id, SELF_BOOTSTRAP_ID);
        assert_eq!(appimage_cfg.source_type, SourceType::GitForge);
        assert_eq!(appimage_cfg.package.format, PackageFormat::Appimage);
        assert_eq!(
            appimage_cfg.discovery.asset_regex.as_deref(),
            Some(r"(?i)GetVe-.*x86_64\.AppImage$")
        );
        assert_eq!(
            appimage_cfg.verification.checksum_type,
            ChecksumType::Sha256
        );
        assert_eq!(
            appimage_cfg.verification.checksum_url_template.as_deref(),
            Some("SHA256SUMS")
        );

        // 2. RPM host
        let rpm_cfg = build_self_bootstrap_config(&fedora, None);
        assert_eq!(rpm_cfg.package.format, PackageFormat::Rpm);
        assert_eq!(
            rpm_cfg.discovery.asset_regex.as_deref(),
            Some(r"(?i)getve-.*x86_64\.rpm$")
        );
        assert_eq!(
            rpm_cfg.package.installed_package_name.as_deref(),
            Some("getve")
        );

        // 3. DEB host
        let debian = HostCapabilities {
            has_apt: true,
            has_dpkg_query: true,
            ..rootless_host()
        };
        let deb_cfg = build_self_bootstrap_config(&debian, None);
        assert_eq!(deb_cfg.package.format, PackageFormat::Deb);
        assert_eq!(
            deb_cfg.discovery.asset_regex.as_deref(),
            Some(r"(?i)getve_.*amd64\.deb$")
        );
        assert_eq!(
            deb_cfg.package.installed_package_name.as_deref(),
            Some("getve")
        );

        // 4. Arch host
        let arch = HostCapabilities {
            has_pacman: true,
            ..rootless_host()
        };
        let arch_cfg = build_self_bootstrap_config(&arch, None);
        assert_eq!(arch_cfg.package.format, PackageFormat::ArchPkg);
        assert_eq!(
            arch_cfg.discovery.asset_regex.as_deref(),
            Some(r"(?i)getve-.*x86_64\.pkg\.tar\.zst$")
        );
        assert_eq!(
            arch_cfg.package.installed_package_name.as_deref(),
            Some("getve")
        );

        // 5. Fallback host -> appimage
        let fallback_cfg = build_self_bootstrap_config(&rootless_host(), None);
        assert_eq!(fallback_cfg.package.format, PackageFormat::Appimage);

        // Persistence, idempotency, and permanent removal
        let tmp = TempDir::new().unwrap();
        let svc = GetVeService::with_paths_and_host(XdgPaths::from_root(tmp.path()), fedora);
        assert!(
            svc.ensure_self_bootstrapped_with_appimage(Some("/opt/GetVe.AppImage"))
                .unwrap()
        );
        let state = svc.storage().load_state().unwrap();
        assert!(state.bootstrapped_self);
        assert_eq!(
            state
                .apps
                .get(SELF_BOOTSTRAP_ID)
                .unwrap()
                .installed_version
                .as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );

        // Running again is a no-op
        assert!(!svc.ensure_self_bootstrapped_with_appimage(None).unwrap());

        // Removing getve-self never re-adds it
        svc.remove_app(SELF_BOOTSTRAP_ID, true).unwrap();
        assert!(svc.storage().list_apps().unwrap().is_empty());
        assert!(!svc.ensure_self_bootstrapped_with_appimage(None).unwrap());
        assert!(svc.storage().list_apps().unwrap().is_empty());

        // Existing apps prevent seeding on upgrading installs
        let tmp2 = TempDir::new().unwrap();
        let svc2 =
            GetVeService::with_paths_and_host(XdgPaths::from_root(tmp2.path()), rootless_host());
        svc2.add_app(
            html_app(
                "existing",
                "https://example.org/downloads".to_string(),
                PackageFormat::Appimage,
                false,
            ),
            false,
        )
        .unwrap();
        assert!(!svc2.ensure_self_bootstrapped_with_appimage(None).unwrap());
        assert!(svc2.storage().load_state().unwrap().bootstrapped_self);
        assert!(svc2.get_app(SELF_BOOTSTRAP_ID).is_err());
    }

    #[tokio::test]
    async fn automation_flagged_only_non_admin_gui_headless_and_verification_failure() {
        use sha2::{Digest, Sha256};

        use crate::settings::AutoInstallMode;

        let payload = b"#!/bin/sh\necho auto-test\n".to_vec();
        let good_sha256 = hex::encode(Sha256::digest(&payload));
        let bad_sha256 = "0".repeat(64);
        let payload_dl = payload.clone();
        let good_sum_dl = good_sha256.clone();

        let server = MockServer::start(move |req| {
            let path = req.path.as_str();
            if path.ends_with("/good-appimage/page") {
                MockResponse::html(
                    200,
                    r#"<html><body><a href="/files/good-2.0.0.AppImage">2.0.0</a></body></html>"#,
                )
            } else if path.ends_with("/unflagged/page") {
                MockResponse::html(
                    200,
                    r#"<html><body><a href="/files/unflagged-2.0.0.AppImage">2.0.0</a></body></html>"#,
                )
            } else if path.ends_with("/rpm-app/page") {
                MockResponse::html(
                    200,
                    r#"<html><body><a href="/files/rpm-2.0.0.rpm">2.0.0</a></body></html>"#,
                )
            } else if path.ends_with("/bad-sha/page") {
                MockResponse::html(
                    200,
                    r#"<html><body><a href="/files/bad-2.0.0.AppImage">2.0.0</a></body></html>"#,
                )
            } else if path.ends_with(".sha256") {
                if path.contains("bad-2.0.0") {
                    MockResponse::text(200, format!("{bad_sha256}  bad-2.0.0.AppImage\n"))
                } else {
                    MockResponse::text(200, format!("{good_sum_dl}\n"))
                }
            } else if path.starts_with("/files/") {
                MockResponse::bytes(200, payload_dl.clone())
            } else {
                MockResponse::text(404, "not found")
            }
        })
        .await;

        let fedora = HostCapabilities {
            distro_name: "Fedora Test".to_string(),
            has_dnf: true,
            has_rpm: true,
            has_pkexec: true,
            ..rootless_host()
        };

        let make_app = |id: &str, path: &str, link_re: &str, fmt: PackageFormat| AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: id.to_string(),
            name: format!("App {id}"),
            source_type: SourceType::HtmlPage,
            source_url: server.url(path),
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig {
                link_css_selector: Some("a[href]".to_string()),
                link_regex: Some(link_re.to_string()),
                version_capture_group: 1,
                sort_by: SortBy::SemverDesc,
                ..DiscoveryConfig::default()
            },
            verification: VerificationConfig {
                checksum_type: ChecksumType::Sha256,
                checksum_url_template: Some("{download_url}.sha256".to_string()),
                ..VerificationConfig::default()
            },
            package: PackageConfig {
                format: fmt,
                installed_package_name: None,
                track_only: false,
                download_dir: None,
            },
        };

        // 1. FlaggedOnly + NonAdminOnly: installs flagged AppImage, skips unflagged,
        //    pre-downloads RPM and sends VerifiedReadyToInstall notification.
        let tmp = TempDir::new().unwrap();
        let svc =
            GetVeService::with_paths_and_host(XdgPaths::from_root(tmp.path()), fedora.clone())
                .with_insecure_http_for_tests();
        svc.storage()
            .save_app_allow_http_for_tests(
                &make_app(
                    "good-ai",
                    "/good-appimage/page",
                    r"good-([0-9.]+)\.AppImage$",
                    PackageFormat::Appimage,
                ),
                false,
            )
            .unwrap();
        svc.storage()
            .save_app_allow_http_for_tests(
                &make_app(
                    "unflagged-ai",
                    "/unflagged/page",
                    r"unflagged-([0-9.]+)\.AppImage$",
                    PackageFormat::Appimage,
                ),
                false,
            )
            .unwrap();
        svc.storage()
            .save_app_allow_http_for_tests(
                &make_app(
                    "rpm-app",
                    "/rpm-app/page",
                    r"rpm-([0-9.]+)\.rpm$",
                    PackageFormat::Rpm,
                ),
                false,
            )
            .unwrap();
        svc.storage()
            .update_app_states(|sf| {
                sf.apps
                    .entry("good-ai".to_string())
                    .or_default()
                    .installed_version = Some("1.0.0".to_string());
                sf.apps
                    .entry("good-ai".to_string())
                    .or_default()
                    .auto_download = true;
                sf.apps
                    .entry("unflagged-ai".to_string())
                    .or_default()
                    .installed_version = Some("1.0.0".to_string());
                sf.apps
                    .entry("rpm-app".to_string())
                    .or_default()
                    .installed_version = Some("1.0.0".to_string());
                sf.apps
                    .entry("rpm-app".to_string())
                    .or_default()
                    .auto_download = true;
            })
            .unwrap();
        svc.save_settings(&UserSettings {
            auto_download_mode: AutoDownloadMode::FlaggedOnly,
            auto_install_mode: AutoInstallMode::NonAdminOnly,
            ..UserSettings::default()
        })
        .unwrap();

        let reports = svc.check_all().await.unwrap();
        assert!(svc.has_eligible_auto_downloads(&reports, AutomationExecutionContext::Headless));
        let auto = svc
            .run_update_automation(&reports, AutomationExecutionContext::Headless)
            .await
            .unwrap();
        assert!(auto.pending_elevated_plans.is_empty());
        assert_eq!(auto.results.len(), 2);
        assert!(auto.results.iter().any(|r| {
            r.app_id == "good-ai" && matches!(r.action, AppAutomationAction::AutoInstalled { .. })
        }));
        assert!(auto.results.iter().any(|r| {
            r.app_id == "rpm-app"
                && matches!(
                    r.action,
                    AppAutomationAction::ReadyForElevatedInstall { .. }
                )
        }));
        assert!(!auto.results.iter().any(|r| r.app_id == "unflagged-ai"));

        let state = svc.storage().load_state().unwrap();
        assert_eq!(
            state
                .apps
                .get("good-ai")
                .unwrap()
                .installed_version
                .as_deref(),
            Some("2.0.0")
        );
        assert_eq!(
            state
                .apps
                .get("unflagged-ai")
                .unwrap()
                .last_downloaded_version,
            None
        );
        assert_eq!(
            state
                .apps
                .get("rpm-app")
                .unwrap()
                .last_downloaded_version
                .as_deref(),
            Some("2.0.0")
        );
        assert_eq!(
            state
                .apps
                .get("rpm-app")
                .unwrap()
                .installed_version
                .as_deref(),
            Some("1.0.0")
        );

        let notifier = MockNotifier::recording();
        let outcome = svc
            .notify_updates_with_automation(&reports, Some(&auto), false, &notifier)
            .await;
        assert!(matches!(outcome, NotificationOutcome::Sent { .. }));
        let notif_body = notifier.last().unwrap().body;
        assert!(notif_body.contains("Auto-installed"));
        assert!(notif_body.contains("Verified, ready to install"));

        // 2. All + All in GUI mode queues verified pkexec InstallPlan (never executes it).
        svc.save_settings(&UserSettings {
            auto_download_mode: AutoDownloadMode::All,
            auto_install_mode: AutoInstallMode::All,
            ..UserSettings::default()
        })
        .unwrap();
        let reports_gui = svc.check_all().await.unwrap();
        let gui_auto = svc
            .run_update_automation(&reports_gui, AutomationExecutionContext::Gui)
            .await
            .unwrap();
        assert_eq!(gui_auto.pending_elevated_plans.len(), 1);
        let plan = &gui_auto.pending_elevated_plans[0];
        assert_eq!(plan.app_id, "rpm-app");
        assert_eq!(
            plan.elevation_command
                .as_ref()
                .and_then(|c| c.first())
                .map(|s| s.rsplit('/').next().unwrap_or(s.as_str())),
            Some("pkexec")
        );
        assert!(matches!(
            plan.verification,
            VerificationStatus::Verified { .. }
        ));

        // 3. auto_download_mode = None overrides auto_install_mode = All (zero downloads).
        let tmp_none = TempDir::new().unwrap();
        let svc_none =
            GetVeService::with_paths_and_host(XdgPaths::from_root(tmp_none.path()), fedora.clone())
                .with_insecure_http_for_tests();
        svc_none
            .storage()
            .save_app_allow_http_for_tests(
                &make_app(
                    "good-ai",
                    "/good-appimage/page",
                    r"good-([0-9.]+)\.AppImage$",
                    PackageFormat::Appimage,
                ),
                false,
            )
            .unwrap();
        svc_none
            .storage()
            .update_app_state("good-ai", |s| {
                s.installed_version = Some("1.0.0".to_string());
                s.auto_download = true;
            })
            .unwrap();
        svc_none
            .save_settings(&UserSettings {
                auto_download_mode: AutoDownloadMode::None,
                auto_install_mode: AutoInstallMode::All,
                ..UserSettings::default()
            })
            .unwrap();
        let reports_none = svc_none.check_all().await.unwrap();
        let auto_none = svc_none
            .run_update_automation(&reports_none, AutomationExecutionContext::Gui)
            .await
            .unwrap();
        assert!(auto_none.results.is_empty());
        assert!(auto_none.pending_elevated_plans.is_empty());
        assert_eq!(
            svc_none
                .storage()
                .load_state()
                .unwrap()
                .apps
                .get("good-ai")
                .unwrap()
                .last_downloaded_version,
            None
        );

        // 4. Checksum mismatch during auto-download aborts install and records last_error.
        let tmp_bad = TempDir::new().unwrap();
        let svc_bad =
            GetVeService::with_paths_and_host(XdgPaths::from_root(tmp_bad.path()), fedora)
                .with_insecure_http_for_tests();
        svc_bad
            .storage()
            .save_app_allow_http_for_tests(
                &make_app(
                    "bad-sha",
                    "/bad-sha/page",
                    r"bad-([0-9.]+)\.AppImage$",
                    PackageFormat::Appimage,
                ),
                false,
            )
            .unwrap();
        svc_bad
            .storage()
            .update_app_state("bad-sha", |s| {
                s.installed_version = Some("1.0.0".to_string());
                s.auto_download = true;
            })
            .unwrap();
        svc_bad
            .save_settings(&UserSettings {
                auto_download_mode: AutoDownloadMode::All,
                auto_install_mode: AutoInstallMode::All,
                ..UserSettings::default()
            })
            .unwrap();
        let reports_bad = svc_bad.check_all().await.unwrap();
        let auto_bad = svc_bad
            .run_update_automation(&reports_bad, AutomationExecutionContext::Headless)
            .await
            .unwrap();
        assert_eq!(auto_bad.results.len(), 1);
        assert!(matches!(
            auto_bad.results[0].action,
            AppAutomationAction::Failed { .. }
        ));
        let bad_state = svc_bad.storage().load_state().unwrap();
        let bad_entry = bad_state.apps.get("bad-sha").unwrap();
        assert_eq!(bad_entry.installed_version.as_deref(), Some("1.0.0"));
        assert!(bad_entry.last_error.is_some());
    }

    #[tokio::test]
    async fn skip_and_hold_suppress_checks_badges_notifications_and_automation_until_newer_version()
    {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::settings::AutoInstallMode;

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let published_version = Arc::new(Mutex::new("2.0.0".to_string()));
        let ver_srv = Arc::clone(&published_version);

        let server = MockServer::start(move |req| {
            use sha2::{Digest, Sha256};

            hits_srv.fetch_add(1, Ordering::SeqCst);
            let ver = ver_srv.lock().unwrap().clone();
            let payload = format!("#!/bin/sh\necho {ver}\n").into_bytes();
            if req.path == "/downloads" {
                MockResponse::html(
                    200,
                    format!(
                        r#"<html><body><a href="/files/demo-{ver}.AppImage">{ver}</a></body></html>"#
                    ),
                )
            } else if req.path.ends_with(".sha256") {
                let digest = hex::encode(Sha256::digest(&payload));
                MockResponse::text(200, format!("{digest}  demo-{ver}.AppImage\n"))
            } else {
                MockResponse::bytes(200, payload)
            }
        })
        .await;

        let tmp = TempDir::new().unwrap();
        let svc =
            GetVeService::with_paths_and_host(XdgPaths::from_root(tmp.path()), rootless_host())
                .with_insecure_http_for_tests();
        let mut demo_app = html_app(
            "demo",
            server.url("/downloads"),
            PackageFormat::Appimage,
            false,
        );
        demo_app.verification.checksum_type = ChecksumType::Sha256;
        demo_app.verification.checksum_url_template = Some("{download_url}.sha256".to_string());
        svc.storage()
            .save_app_allow_http_for_tests(&demo_app, false)
            .unwrap();
        svc.storage()
            .update_app_state("demo", |s| {
                s.installed_version = Some("1.0.0".to_string());
                s.auto_download = true;
            })
            .unwrap();
        svc.save_settings(&UserSettings {
            auto_download_mode: AutoDownloadMode::All,
            auto_install_mode: AutoInstallMode::NonAdminOnly,
            ..UserSettings::default()
        })
        .unwrap();

        // 1. Hold updates: check makes zero HTTP requests, status is Held, no notifications/automation.
        svc.set_app_hold_updates("demo", true).unwrap();
        let notifier = MockNotifier::recording();
        let (reports, outcome) = svc
            .check_and_notify(Some("demo"), false, &notifier)
            .await
            .unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        assert_eq!(reports[0].status, AppStatus::Held);
        assert!(matches!(
            outcome,
            NotificationOutcome::NothingToNotify { .. }
        ));
        assert_eq!(notifier.count(), 0);
        assert!(!svc.has_eligible_auto_downloads(&reports, AutomationExecutionContext::Gui));
        let summary = svc.list_summaries().unwrap().remove(0);
        assert_eq!(summary.status, AppStatus::Held);
        assert!(summary.hold_updates);

        // 2. Unhold + skip 2.0.0: check runs, but 2.0.0 is suppressed across badge, notification, and automation.
        svc.set_app_hold_updates("demo", false).unwrap();
        svc.skip_app_version("demo", Some("2.0.0")).unwrap();
        let (reports, outcome) = svc
            .check_and_notify(Some("demo"), false, &notifier)
            .await
            .unwrap();
        assert!(hits.load(Ordering::SeqCst) >= 1);
        assert_eq!(reports[0].latest_version.as_deref(), Some("2.0.0"));
        assert_eq!(reports[0].status, AppStatus::UpToDate);
        assert!(matches!(
            outcome,
            NotificationOutcome::NothingToNotify { .. }
        ));
        assert_eq!(notifier.count(), 0);
        assert!(!svc.has_eligible_auto_downloads(&reports, AutomationExecutionContext::Gui));
        assert_eq!(
            svc.storage()
                .load_state()
                .unwrap()
                .apps
                .get("demo")
                .unwrap()
                .installed_version
                .as_deref(),
            Some("1.0.0")
        );

        // 3. Upstream publishes newer 2.1.0 -> suppression lifts automatically!
        *published_version.lock().unwrap() = "2.1.0".to_string();
        let (reports_new, outcome_new) = svc
            .check_and_notify(Some("demo"), false, &notifier)
            .await
            .unwrap();
        assert_eq!(reports_new[0].latest_version.as_deref(), Some("2.1.0"));
        assert_eq!(reports_new[0].status, AppStatus::UpdateAvailable);
        assert!(matches!(outcome_new, NotificationOutcome::Sent { .. }));
        assert_eq!(notifier.count(), 1);
        assert_eq!(
            svc.storage()
                .load_state()
                .unwrap()
                .apps
                .get("demo")
                .unwrap()
                .installed_version
                .as_deref(),
            Some("2.1.0")
        );
    }

    #[test]
    fn appimage_and_tarball_restore_points_prune_to_two_and_rollback_safely() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use url::Url;

        let tmp = TempDir::new().unwrap();
        let fedora = HostCapabilities {
            distro_name: "Fedora Test".to_string(),
            has_dnf: true,
            has_rpm: true,
            has_pkexec: true,
            ..rootless_host()
        };
        let svc = GetVeService::with_paths_and_host(XdgPaths::from_root(tmp.path()), fedora);

        // 1. AppImage: install v1 -> v2 -> v3 -> v4 (max 2 restore points kept: v3 & v2; v1 pruned).
        svc.add_app(
            html_app(
                "ai-app",
                "https://example.org/downloads".to_string(),
                PackageFormat::Appimage,
                false,
            ),
            false,
        )
        .unwrap();

        let install_ai_version = |ver: &str, prev: Option<&str>| {
            let src = tmp.path().join(format!("ai-{ver}.AppImage"));
            std::fs::write(&src, format!("#!/bin/sh\necho ai-{ver}\n")).unwrap();
            let plan = InstallPlan {
                app_id: "ai-app".to_string(),
                app_name: "App ai-app".to_string(),
                format: PackageFormat::Appimage,
                current_version: prev.map(str::to_string),
                new_version: ver.to_string(),
                download_url: Url::parse("https://example.org/ai.AppImage").unwrap(),
                local_file: src,
                verification: VerificationStatus::Skipped,
                artifact_sha256: None,
                capability: InstallCapability::InstallableRootless,
                elevation_method: None,
                elevation_command: None,
                rootless_command: None,
                target_paths: Vec::new(),
                preserved_desktop_entry: None,
            };
            svc.commit_install(&plan).unwrap()
        };

        install_ai_version("1.0.0", None);
        assert!(!svc.list_summaries().unwrap()[0].has_restore_point);

        install_ai_version("2.0.0", Some("1.0.0"));
        install_ai_version("3.0.0", Some("2.0.0"));
        install_ai_version("4.0.0", Some("3.0.0"));

        let st = svc.storage().load_state().unwrap();
        let rps = &st.apps.get("ai-app").unwrap().restore_points;
        assert_eq!(rps.len(), 2, "must retain at most 2 restore points");
        assert_eq!(rps[0].version, "3.0.0");
        assert_eq!(rps[1].version, "2.0.0");
        assert!(
            !svc.storage()
                .paths()
                .app_backups_dir("ai-app")
                .join("1.0.0")
                .exists(),
            "oldest restore point (1.0.0) must be pruned from disk"
        );

        let sum = svc
            .list_summaries()
            .unwrap()
            .into_iter()
            .find(|s| s.id == "ai-app")
            .unwrap();
        assert!(sum.has_restore_point);
        assert_eq!(sum.latest_restore_version.as_deref(), Some("3.0.0"));

        // Rollback 1: v4.0.0 -> v3.0.0
        let rb1 = svc.rollback_app("ai-app").unwrap();
        assert_eq!(rb1.restored_version, "3.0.0");
        assert_eq!(rb1.remaining_restore_points, 1);
        let content_v3 = std::fs::read_to_string(&rb1.restored_path).unwrap();
        assert!(content_v3.contains("ai-3.0.0"));

        // Rollback 2: v3.0.0 -> v2.0.0
        let rb2 = svc.rollback_app("ai-app").unwrap();
        assert_eq!(rb2.restored_version, "2.0.0");
        assert_eq!(rb2.remaining_restore_points, 0);
        let content_v2 = std::fs::read_to_string(&rb2.restored_path).unwrap();
        assert!(content_v2.contains("ai-2.0.0"));
        assert!(svc.rollback_app("ai-app").is_err());

        // 2. Tarball: install v1 -> v2 -> rollback to v1 and verify symlink & contents.
        svc.add_app(
            html_app(
                "tar-app",
                "https://example.org/tar".to_string(),
                PackageFormat::Tarball,
                false,
            ),
            false,
        )
        .unwrap();

        let make_tar = |ver: &str| {
            let path = tmp.path().join(format!("tar-app-{ver}.tar.gz"));
            let f = std::fs::File::create(&path).unwrap();
            let enc = GzEncoder::new(f, Compression::default());
            let mut builder = tar::Builder::new(enc);
            let data = format!("#!/bin/sh\necho tar-{ver}\n").into_bytes();
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, "bin/tar-app", &data[..])
                .unwrap();
            builder.into_inner().unwrap().finish().unwrap();
            path
        };

        let install_tar = |ver: &str, prev: Option<&str>| {
            let plan = InstallPlan {
                app_id: "tar-app".to_string(),
                app_name: "Tar App".to_string(),
                format: PackageFormat::Tarball,
                current_version: prev.map(str::to_string),
                new_version: ver.to_string(),
                download_url: Url::parse("https://example.org/tar.tar.gz").unwrap(),
                local_file: make_tar(ver),
                verification: VerificationStatus::Skipped,
                artifact_sha256: None,
                capability: InstallCapability::InstallableRootless,
                elevation_method: None,
                elevation_command: None,
                rootless_command: None,
                target_paths: Vec::new(),
                preserved_desktop_entry: None,
            };
            svc.commit_install(&plan).unwrap()
        };

        install_tar("1.0.0", None);
        install_tar("2.0.0", Some("1.0.0"));
        let rb_tar = svc.rollback_app("tar-app").unwrap();
        assert_eq!(rb_tar.restored_version, "1.0.0");
        let bin_content =
            std::fs::read_to_string(rb_tar.restored_path.join("bin/tar-app")).unwrap();
        assert!(bin_content.contains("tar-1.0.0"));
        assert!(
            svc.storage()
                .paths()
                .local_bin_dir()
                .join("tar-app")
                .symlink_metadata()
                .is_ok()
        );

        // 3. Root-managed packages (.rpm, .deb, .pkg.tar.zst) must NEVER be rolled back.
        for (id, fmt) in [
            ("rpm-pkg", PackageFormat::Rpm),
            ("deb-pkg", PackageFormat::Deb),
            ("arch-pkg", PackageFormat::ArchPkg),
        ] {
            svc.add_app(
                html_app(id, "https://example.org/pkg".to_string(), fmt, false),
                false,
            )
            .unwrap();
            let err = svc.rollback_app(id).unwrap_err();
            assert!(matches!(err, GetVeError::UnsupportedInstallFormat { .. }));
        }
    }

    #[tokio::test]
    async fn automation_excludes_unverified_and_flatpak_from_silent_install() {
        use sha2::{Digest, Sha256};

        use crate::settings::AutoInstallMode;

        let payload = b"#!/bin/sh\necho pkg\n".to_vec();
        let sha = hex::encode(Sha256::digest(&payload));
        let payload_dl = payload.clone();
        let sha_dl = sha.clone();

        let server = MockServer::start(move |req| match req.path.as_str() {
            "/unverified/page" => MockResponse::html(
                200,
                r#"<html><body><a href="/files/unv-2.0.0.AppImage">2.0.0</a></body></html>"#,
            ),
            "/flatpak/page" => MockResponse::html(
                200,
                r#"<html><body><a href="/files/app-2.0.0.flatpak">2.0.0</a></body></html>"#,
            ),
            "/files/app-2.0.0.flatpak.sha256" => {
                MockResponse::text(200, format!("{sha_dl}  app-2.0.0.flatpak\n"))
            }
            p if p.starts_with("/files/") => MockResponse::bytes(200, payload_dl.clone()),
            _ => MockResponse::text(404, "not found"),
        })
        .await;

        let host = HostCapabilities {
            has_flatpak: true,
            ..rootless_host()
        };
        let tmp = TempDir::new().unwrap();
        let svc = GetVeService::with_paths_and_host(XdgPaths::from_root(tmp.path()), host)
            .with_insecure_http_for_tests();

        let unverified = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: "unv-ai".to_string(),
            name: "Unverified AI".to_string(),
            source_type: SourceType::HtmlPage,
            source_url: server.url("/unverified/page"),
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig {
                link_css_selector: Some("a[href]".to_string()),
                link_regex: Some(r"unv-([0-9.]+)\.AppImage$".to_string()),
                version_capture_group: 1,
                sort_by: SortBy::SemverDesc,
                ..DiscoveryConfig::default()
            },
            verification: VerificationConfig::default(), // checksum_type: None (Skipped)
            package: PackageConfig {
                format: PackageFormat::Appimage,
                installed_package_name: None,
                track_only: false,
                download_dir: None,
            },
        };
        let flatpak = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: "flat-app".to_string(),
            name: "Flatpak App".to_string(),
            source_type: SourceType::HtmlPage,
            source_url: server.url("/flatpak/page"),
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig {
                link_css_selector: Some("a[href]".to_string()),
                link_regex: Some(r"app-([0-9.]+)\.flatpak$".to_string()),
                version_capture_group: 1,
                sort_by: SortBy::SemverDesc,
                ..DiscoveryConfig::default()
            },
            verification: VerificationConfig {
                checksum_type: ChecksumType::Sha256,
                checksum_url_template: Some("{download_url}.sha256".to_string()),
                ..VerificationConfig::default()
            },
            package: PackageConfig {
                format: PackageFormat::Flatpak,
                installed_package_name: None,
                track_only: false,
                download_dir: None,
            },
        };

        svc.storage()
            .save_app_allow_http_for_tests(&unverified, false)
            .unwrap();
        svc.storage()
            .save_app_allow_http_for_tests(&flatpak, false)
            .unwrap();
        svc.storage()
            .update_app_states(|sf| {
                for id in ["unv-ai", "flat-app"] {
                    let s = sf.apps.entry(id.to_string()).or_default();
                    s.installed_version = Some("1.0.0".to_string());
                    s.auto_download = true;
                }
            })
            .unwrap();
        svc.save_settings(&UserSettings {
            auto_download_mode: AutoDownloadMode::All,
            auto_install_mode: AutoInstallMode::All,
            ..UserSettings::default()
        })
        .unwrap();

        let reports = svc.check_all().await.unwrap();
        let auto = svc
            .run_update_automation(&reports, AutomationExecutionContext::Headless)
            .await
            .unwrap();
        assert_eq!(auto.results.len(), 2);

        // Both must be downgraded to Downloaded (never AutoInstalled).
        for res in &auto.results {
            assert!(
                matches!(res.action, AppAutomationAction::Downloaded { .. }),
                "expected Downloaded for {}, got {:?}",
                res.app_id,
                res.action
            );
        }
        let st = svc.storage().load_state().unwrap();
        assert_eq!(
            st.apps.get("unv-ai").unwrap().installed_version.as_deref(),
            Some("1.0.0")
        );
        assert_eq!(
            st.apps
                .get("flat-app")
                .unwrap()
                .installed_version
                .as_deref(),
            Some("1.0.0")
        );
    }

    #[test]
    fn adopts_versioned_and_unversioned_appimage_files_safely() {
        let tmp = TempDir::new().unwrap();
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
        let svc = GetVeService::with_paths_and_host(XdgPaths::from_root(tmp.path()), host);
        let home = svc.storage().paths().home_dir.clone();
        let joplin_dir = home.join(".joplin");
        std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o755)
            .create(&joplin_dir)
            .unwrap();

        let app = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: "joplin-appimage".to_string(),
            name: "Joplin".to_string(),
            source_type: SourceType::GitForge,
            source_url: "https://github.com/laurent22/joplin".to_string(),
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig::default(),
            verification: VerificationConfig::default(),
            package: PackageConfig {
                format: PackageFormat::Appimage,
                installed_package_name: None,
                track_only: false,
                download_dir: None,
            },
        };
        svc.add_app(app, false).unwrap();

        // 1. Versioned AppImage extracts version automatically from filename.
        let versioned = joplin_dir.join("Joplin-3.7.27.AppImage");
        std::fs::write(&versioned, b"appimage-bytes").unwrap();
        std::fs::set_permissions(
            &versioned,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        let st1 = svc
            .set_app_install_path("joplin-appimage", Some(&versioned), None)
            .unwrap();
        assert_eq!(st1.install_path.as_deref(), Some(versioned.as_path()));
        assert_eq!(st1.installed_path.as_deref(), Some(versioned.as_path()));
        assert_eq!(st1.installed_version.as_deref(), Some("3.7.27"));

        // 2. Unversioned AppImage accepts optional manual Installed Version.
        let unversioned = joplin_dir.join("Joplin.AppImage");
        std::fs::write(&unversioned, b"appimage-bytes").unwrap();
        std::fs::set_permissions(
            &unversioned,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        let st2 = svc
            .set_app_install_path("joplin-appimage", Some(&unversioned), Some("3.7.25"))
            .unwrap();
        assert_eq!(st2.install_path.as_deref(), Some(unversioned.as_path()));
        assert_eq!(st2.installed_path.as_deref(), Some(unversioned.as_path()));
        assert_eq!(st2.installed_version.as_deref(), Some("3.7.25"));

        // 3. Path outside $HOME is strictly rejected.
        let outside = tmp.path().join("outside.AppImage");
        std::fs::write(&outside, b"bad").unwrap();
        assert!(
            svc.set_app_install_path("joplin-appimage", Some(&outside), None)
                .is_err()
        );
    }

    #[tokio::test]
    async fn unversioned_adopted_appimage_detects_version_or_reports_installed_version_unknown() {
        let server = MockServer::start(|_| {
            MockResponse::html(
                200,
                r#"<html><body><a href="/files/demo-3.8.0.AppImage">3.8.0</a></body></html>"#,
            )
        })
        .await;

        let tmp = TempDir::new().unwrap();
        let svc =
            GetVeService::with_paths_and_host(XdgPaths::from_root(tmp.path()), rootless_host())
                .with_insecure_http_for_tests();
        let home = svc.storage().paths().home_dir.clone();
        let desktop_dir = svc.storage().paths().desktop_entries_dir();
        let joplin_dir = home.join(".joplin");
        std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o755)
            .create(&joplin_dir)
            .unwrap();
        std::fs::create_dir_all(&desktop_dir).unwrap();

        svc.storage()
            .save_app_allow_http_for_tests(
                &html_app(
                    "joplin",
                    server.url("/downloads"),
                    PackageFormat::Appimage,
                    false,
                ),
                false,
            )
            .unwrap();

        let unversioned = joplin_dir.join("Joplin.AppImage");
        std::fs::write(&unversioned, b"appimage-bytes").unwrap();
        std::fs::set_permissions(
            &unversioned,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();

        // 1. No version in filename, no .desktop, no VERSION file => Installed (Version Unknown)
        //    both before and after checking upstream.
        let st = svc
            .set_app_install_path("joplin", Some(&unversioned), None)
            .unwrap();
        assert_eq!(st.installed_version, None);

        let before_check = svc.list_summaries().unwrap();
        assert_eq!(before_check[0].status, AppStatus::InstalledVersionUnknown);
        assert_eq!(
            before_check[0].status.to_string(),
            "Installed (Version Unknown)"
        );

        let report = svc.check_app("joplin").await.unwrap();
        assert_eq!(report.status, AppStatus::InstalledVersionUnknown);
        assert_eq!(report.installed_version, None);
        assert_eq!(report.latest_version.as_deref(), Some("3.8.0"));

        let after_check = svc.list_summaries().unwrap();
        assert_eq!(after_check[0].status, AppStatus::InstalledVersionUnknown);

        // 2. Adding a sibling VERSION file lets read-only checks detect the version automatically.
        let version_file = joplin_dir.join("VERSION");
        std::fs::write(&version_file, b"3.7.27\n").unwrap();
        let with_sibling = svc.list_summaries().unwrap();
        assert_eq!(with_sibling[0].installed_version.as_deref(), Some("3.7.27"));
        assert_eq!(with_sibling[0].status, AppStatus::UpdateAvailable);

        // 3. Matching .desktop X-AppImage-Version= takes priority over sibling VERSION.
        let desktop_file = desktop_dir.join("appimagekit-joplin.desktop");
        std::fs::write(
            &desktop_file,
            format!(
                "[Desktop Entry]\nType=Application\nName=Joplin\nExec={} %U\nX-AppImage-Version=3.8.0\n",
                unversioned.display()
            ),
        )
        .unwrap();
        let with_desktop = svc.list_summaries().unwrap();
        assert_eq!(with_desktop[0].installed_version.as_deref(), Some("3.8.0"));
        assert_eq!(with_desktop[0].status, AppStatus::UpToDate);

        // 4. Removing both version sources and removing the AppImage file falls back to NotInstalled.
        std::fs::remove_file(&desktop_file).unwrap();
        std::fs::remove_file(&version_file).unwrap();
        std::fs::remove_file(&unversioned).unwrap();
        let missing = svc.list_summaries().unwrap();
        assert_eq!(missing[0].status, AppStatus::NotInstalled);
    }
}
