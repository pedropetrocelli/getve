use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::autostart::sync_autostart;
use crate::config::{AppConfig, CURRENT_SCHEMA_VERSION, validate_id};
use crate::error::{GetVeError, Result};
use crate::settings::{
    AutoDownloadMode, AutoInstallMode, CheckInterval, DEFAULT_RECIPE_CATALOG_URL, DashboardGroupBy,
    DashboardSortOrder, ThemePreference, UserSettings,
};
use crate::storage::Storage;
use crate::systemd::SystemctlRunner;

pub const FULL_BACKUP_SCHEMA_VERSION: u32 = CURRENT_SCHEMA_VERSION;

fn default_schema_version() -> u32 {
    CURRENT_SCHEMA_VERSION
}

fn default_recipe_catalog_url() -> String {
    DEFAULT_RECIPE_CATALOG_URL.to_string()
}

/// Strict settings schema used exclusively inside `FullBackup` imports/exports.
/// Rejects unknown fields while on-disk `settings.json` (`UserSettings`) stays
/// downgrade-tolerant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupSettings {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub check_interval: CheckInterval,
    #[serde(default)]
    pub theme: ThemePreference,
    #[serde(default)]
    pub sort_order: DashboardSortOrder,
    #[serde(default)]
    pub group_by: DashboardGroupBy,
    #[serde(default = "default_recipe_catalog_url")]
    pub recipe_catalog_url: String,
    #[serde(default)]
    pub minimize_to_tray: bool,
    #[serde(default)]
    pub start_at_login: bool,
    #[serde(default)]
    pub auto_download_mode: AutoDownloadMode,
    #[serde(default)]
    pub auto_install_mode: AutoInstallMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_appimage_dir: Option<PathBuf>,
}

impl From<UserSettings> for BackupSettings {
    fn from(s: UserSettings) -> Self {
        Self {
            schema_version: s.schema_version,
            check_interval: s.check_interval,
            theme: s.theme,
            sort_order: s.sort_order,
            group_by: s.group_by,
            recipe_catalog_url: s.recipe_catalog_url,
            minimize_to_tray: s.minimize_to_tray,
            start_at_login: s.start_at_login,
            auto_download_mode: s.auto_download_mode,
            auto_install_mode: s.auto_install_mode,
            default_appimage_dir: s.default_appimage_dir,
        }
    }
}

impl From<BackupSettings> for UserSettings {
    fn from(s: BackupSettings) -> Self {
        Self {
            schema_version: s.schema_version,
            check_interval: s.check_interval,
            theme: s.theme,
            sort_order: s.sort_order,
            group_by: s.group_by,
            recipe_catalog_url: s.recipe_catalog_url,
            minimize_to_tray: s.minimize_to_tray,
            start_at_login: s.start_at_login,
            auto_download_mode: s.auto_download_mode,
            auto_install_mode: s.auto_install_mode,
            default_appimage_dir: s.default_appimage_dir,
        }
    }
}

/// Per-app local user preferences stored in `state.json` and preserved across migrations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppLocalPreferences {
    #[serde(default)]
    pub auto_download: bool,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_version: Option<String>,

    #[serde(default)]
    pub hold_updates: bool,
}

/// Versioned full migration backup containing user settings, tracked apps, and local preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FullBackup {
    pub schema_version: u32,
    pub settings: BackupSettings,
    pub apps: Vec<AppConfig>,
    #[serde(default)]
    pub app_preferences: BTreeMap<String, AppLocalPreferences>,
}

/// Options controlling post-import systemd timer and desktop autostart synchronization.
pub struct BackupImportOptions<'a> {
    pub sync_systemd: bool,
    pub sync_autostart: bool,
    pub systemctl: Option<&'a dyn SystemctlRunner>,
    pub cli_exec_path: Option<&'a Path>,
    pub gui_exec_path: Option<&'a Path>,
}

impl Default for BackupImportOptions<'_> {
    fn default() -> Self {
        Self {
            sync_systemd: true,
            sync_autostart: true,
            systemctl: None,
            cli_exec_path: None,
            gui_exec_path: None,
        }
    }
}

/// Summary returned after importing a full migration backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FullBackupImportReport {
    pub apps_imported: usize,
    pub sanitized_download_dirs: Vec<String>,
    pub systemd_synced: bool,
    pub autostart_synced: bool,
    pub notes: Vec<String>,
}

/// Exports global settings, all tracked app configs, and per-app local preferences
/// into a versioned `FullBackup` snapshot.
pub fn export_full_backup(storage: &Storage) -> Result<FullBackup> {
    let settings = storage.load_settings()?;
    let apps = storage.list_apps()?;
    let state = storage.load_state()?;

    let mut app_preferences = BTreeMap::new();
    for app in &apps {
        let prefs = state
            .apps
            .get(&app.id)
            .map(|s| AppLocalPreferences {
                auto_download: s.auto_download,
                skipped_version: s.skipped_version.clone(),
                hold_updates: s.hold_updates,
            })
            .unwrap_or_default();
        app_preferences.insert(app.id.clone(), prefs);
    }

    Ok(FullBackup {
        schema_version: FULL_BACKUP_SCHEMA_VERSION,
        settings: BackupSettings::from(settings),
        apps,
        app_preferences,
    })
}

/// Serializes `export_full_backup` as pretty-printed JSON.
pub fn export_full_backup_json(storage: &Storage) -> Result<String> {
    let backup = export_full_backup(storage)?;
    Ok(serde_json::to_string_pretty(&backup)?)
}

/// Validates and restores a `FullBackup` JSON payload atomically:
/// 1. Strictly validates schema version, settings (`BackupSettings` with `deny_unknown_fields`
///    and HTTPS catalog URL), all app configs, and HTTPS URLs.
/// 2. Unconditionally strips `package.download_dir` from every imported app (same as catalog import).
/// 3. Resets `auto_download_mode = None`, `auto_install_mode = None`, `start_at_login = false`,
///    and `recipe_catalog_url = DEFAULT_RECIPE_CATALOG_URL`, and never enables the systemd timer
///    automatically during import.
/// 4. Atomically persists settings, app configs, and local preferences (`auto_download`,
///    `skipped_version`, `hold_updates`) without ever invoking root installs.
pub fn import_full_backup(
    storage: &Storage,
    raw: &str,
    options: &BackupImportOptions<'_>,
) -> Result<FullBackupImportReport> {
    let mut backup: FullBackup = serde_json::from_str(raw)?;

    if backup.schema_version != FULL_BACKUP_SCHEMA_VERSION {
        return Err(GetVeError::ConfigInvalid(format!(
            "unsupported backup schema_version {} (expected {FULL_BACKUP_SCHEMA_VERSION})",
            backup.schema_version
        )));
    }

    let mut settings: UserSettings = backup.settings.into();
    let mut notes = Vec::new();

    // Unconditionally strip/reset machine-local default_appimage_dir on cross-machine backup import.
    if let Some(dir) = settings.default_appimage_dir.take() {
        notes.push(format!(
            "Reset default_appimage_dir '{}' to default (~/Applications) for cross-machine safety.",
            dir.display()
        ));
    }
    settings.validate()?;

    let mut seen_ids = HashSet::with_capacity(backup.apps.len());
    let mut sanitized_download_dirs = Vec::new();

    for app in &mut backup.apps {
        app.normalize_and_validate()?;
        validate_backup_https_urls(app)?;

        if !seen_ids.insert(app.id.clone()) {
            return Err(GetVeError::ConfigInvalid(format!(
                "duplicate app id '{}' in full backup",
                app.id
            )));
        }

        // F3: unconditionally strip machine-local download_dir on backup import.
        if let Some(dir) = app.package.download_dir.take() {
            let note = format!(
                "Stripped download_dir '{}' for '{}' (fell back to default cache dir).",
                dir.display(),
                app.id
            );
            sanitized_download_dirs.push(app.id.clone());
            notes.push(note);
        }
    }

    for (pref_id, pref) in &backup.app_preferences {
        validate_id(pref_id)?;
        if let Some(ver) = &pref.skipped_version
            && ver.trim().is_empty()
        {
            return Err(GetVeError::ConfigInvalid(format!(
                "skipped_version for '{pref_id}' must not be empty"
            )));
        }
    }

    // F5 & F14: reset automation, autostart, and recipe_catalog_url to safe defaults on import.
    let had_automation_or_autostart = settings.auto_download_mode != AutoDownloadMode::None
        || settings.auto_install_mode != AutoInstallMode::None
        || settings.start_at_login
        || settings.check_interval != CheckInterval::Manual;
    let custom_catalog_url = (settings.recipe_catalog_url != DEFAULT_RECIPE_CATALOG_URL)
        .then(|| settings.recipe_catalog_url.clone());

    settings.auto_download_mode = AutoDownloadMode::None;
    settings.auto_install_mode = AutoInstallMode::None;
    settings.start_at_login = false;
    settings.recipe_catalog_url = DEFAULT_RECIPE_CATALOG_URL.to_string();

    if let Some(prev_url) = custom_catalog_url {
        notes.push(format!(
            "Reset recipe_catalog_url '{}' to default ({DEFAULT_RECIPE_CATALOG_URL}) for safety.",
            prev_url
        ));
    }

    if had_automation_or_autostart {
        notes.push(
            "Automation and autostart were reset to Off for safety (auto-download, auto-install, start-at-login disabled; systemd timer not enabled automatically; recipe_catalog_url reset to default). Re-enable them in Settings after reviewing imported apps."
                .to_string(),
        );
    } else {
        notes.push(
            "Automation and autostart remain Off and recipe_catalog_url is reset to default for safety; systemd timer was not enabled automatically."
                .to_string(),
        );
    }

    // All validation passed before mutating disk state.
    storage.save_settings(&settings)?;
    for app in &backup.apps {
        storage.save_app(app, true)?;
    }

    storage.update_app_states(|sf| {
        if !backup.apps.is_empty() {
            sf.bootstrapped_self = true;
        }
        for app in &backup.apps {
            let entry = sf.apps.entry(app.id.clone()).or_default();
            // Never carry foreign machine install_path across backup imports.
            entry.install_path = None;
            if let Some(pref) = backup.app_preferences.get(&app.id) {
                entry.auto_download = pref.auto_download;
                entry.skipped_version = pref
                    .skipped_version
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                entry.hold_updates = pref.hold_updates;
            } else {
                entry.auto_download = false;
                entry.skipped_version = None;
                entry.hold_updates = false;
            }
        }
    })?;

    // F5: never enable the systemd timer automatically during import.
    let systemd_synced = false;

    let mut autostart_synced = false;
    if options.sync_autostart {
        match sync_autostart(storage, false, false, options.gui_exec_path) {
            Ok(_) => {
                autostart_synced = true;
            }
            Err(err) => {
                notes.push(format!(
                    "Settings restored, but autostart cleanup reported: {err}"
                ));
            }
        }
    }

    Ok(FullBackupImportReport {
        apps_imported: backup.apps.len(),
        sanitized_download_dirs,
        systemd_synced,
        autostart_synced,
        notes,
    })
}

fn validate_backup_https_urls(app: &AppConfig) -> Result<()> {
    let source = Url::parse(&app.source_url)?;
    if source.scheme() != "https" || source.host_str().is_none() {
        return Err(GetVeError::ConfigInvalid(format!(
            "backup app '{}' source_url must use https scheme with a host (got '{}')",
            app.id, app.source_url
        )));
    }

    if let Some(gpg_url) = app.verification.gpg_key_url.as_deref() {
        let parsed = Url::parse(gpg_url)?;
        if parsed.scheme() != "https" || parsed.host_str().is_none() {
            return Err(GetVeError::ConfigInvalid(format!(
                "backup app '{}' gpg_key_url must use https scheme with a host (got '{gpg_url}')",
                app.id
            )));
        }
    }

    if let Some(template) = app.verification.checksum_url_template.as_deref() {
        let trimmed = template.trim();
        if !trimmed.starts_with("{download_url}") && trimmed.contains("://") {
            let sample = trimmed
                .replace("{version}", "1.0.0")
                .replace("{filename}", "asset.bin");
            let parsed = Url::parse(&sample)?;
            if parsed.scheme() != "https" || parsed.host_str().is_none() {
                return Err(GetVeError::ConfigInvalid(format!(
                    "backup app '{}' checksum_url_template must use https scheme (got '{template}')",
                    app.id
                )));
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::path::PathBuf;

    use tempfile::TempDir;

    use super::*;
    use crate::config::{
        DiscoveryConfig, PackageConfig, PackageFormat, SourceType, VerificationConfig,
    };
    use crate::settings::{AutoDownloadMode, AutoInstallMode, ThemePreference};
    use crate::storage::XdgPaths;
    use crate::systemd::CommandOutput;

    #[derive(Default)]
    struct MockSystemctl {
        calls: RefCell<Vec<Vec<String>>>,
    }

    impl SystemctlRunner for MockSystemctl {
        fn run(&self, args: &[&str]) -> Result<CommandOutput> {
            self.calls
                .borrow_mut()
                .push(args.iter().map(|s| s.to_string()).collect());
            Ok(CommandOutput {
                success: true,
                status_code: Some(0),
                stdout: String::new(),
                stderr: String::new(),
            })
        }
    }

    fn https_app(id: &str, download_dir: Option<PathBuf>) -> AppConfig {
        let mut app = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: id.to_string(),
            name: format!("App {id}"),
            source_type: SourceType::GitForge,
            source_url: format!("https://github.com/example/{id}"),
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig::default(),
            verification: VerificationConfig::default(),
            package: PackageConfig {
                format: PackageFormat::Appimage,
                installed_package_name: None,
                track_only: false,
                download_dir,
            },
        };
        app.normalize_and_validate().unwrap();
        app
    }

    #[test]
    fn full_backup_export_import_round_trips_sanitizes_and_syncs() {
        let src_tmp = TempDir::new().unwrap();
        let src_storage = Storage::new(XdgPaths::from_root(src_tmp.path()));

        let existing_dir = src_tmp.path().join("valid-downloads");
        std::fs::create_dir_all(&existing_dir).unwrap();
        let missing_dir = src_tmp.path().join("does-not-exist-on-target");

        let settings = UserSettings {
            schema_version: CURRENT_SCHEMA_VERSION,
            check_interval: CheckInterval::Hours6,
            theme: ThemePreference::Light,
            minimize_to_tray: true,
            start_at_login: true,
            auto_download_mode: AutoDownloadMode::FlaggedOnly,
            auto_install_mode: AutoInstallMode::NonAdminOnly,
            ..UserSettings::default()
        };
        src_storage.save_settings(&settings).unwrap();
        src_storage
            .save_app(&https_app("app-a", Some(missing_dir)), false)
            .unwrap();
        src_storage
            .save_app(&https_app("app-b", Some(existing_dir.clone())), false)
            .unwrap();
        src_storage
            .update_app_states(|sf| {
                let a = sf.apps.entry("app-a".to_string()).or_default();
                a.auto_download = true;
                a.skipped_version = Some("2.0.0".to_string());
                a.hold_updates = false;

                let b = sf.apps.entry("app-b".to_string()).or_default();
                b.auto_download = false;
                b.hold_updates = true;
            })
            .unwrap();

        let exported_json = export_full_backup_json(&src_storage).unwrap();

        let dst_tmp = TempDir::new().unwrap();
        let dst_storage = Storage::new(XdgPaths::from_root(dst_tmp.path()));
        let runner = MockSystemctl::default();
        let opts = BackupImportOptions {
            sync_systemd: true,
            sync_autostart: true,
            systemctl: Some(&runner),
            cli_exec_path: Some(Path::new("/usr/bin/getve")),
            gui_exec_path: Some(Path::new("/usr/bin/getve-gui")),
        };

        let report = import_full_backup(&dst_storage, &exported_json, &opts).unwrap();
        assert_eq!(report.apps_imported, 2);
        // F3: download_dir is unconditionally stripped for ALL imported apps (even existing dirs).
        assert_eq!(
            report.sanitized_download_dirs,
            vec!["app-a".to_string(), "app-b".to_string()]
        );
        // F5: systemd timer is never enabled automatically during import.
        assert!(!report.systemd_synced);
        assert!(report.autostart_synced);
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("Stripped download_dir"))
        );
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("reset to Off for safety"))
        );

        let restored_settings = dst_storage.load_settings().unwrap();
        // F5: automation and autostart reset to Off for safety.
        assert_eq!(restored_settings.auto_download_mode, AutoDownloadMode::None);
        assert_eq!(restored_settings.auto_install_mode, AutoInstallMode::None);
        assert!(!restored_settings.start_at_login);
        // Non-dangerous settings are preserved.
        assert_eq!(restored_settings.check_interval, CheckInterval::Hours6);
        assert_eq!(restored_settings.theme, ThemePreference::Light);
        assert!(restored_settings.minimize_to_tray);

        let imported_a = dst_storage.get_app("app-a").unwrap();
        assert_eq!(imported_a.package.download_dir, None);
        let imported_b = dst_storage.get_app("app-b").unwrap();
        assert_eq!(imported_b.package.download_dir, None);

        let dst_state = dst_storage.load_state().unwrap();
        let state_a = dst_state.apps.get("app-a").unwrap();
        assert!(state_a.auto_download);
        assert_eq!(state_a.skipped_version.as_deref(), Some("2.0.0"));
        assert!(!state_a.hold_updates);
        let state_b = dst_state.apps.get("app-b").unwrap();
        assert!(!state_b.auto_download);
        assert!(state_b.hold_updates);

        // Verify systemd timer and autostart entry were NOT created/enabled.
        assert!(!crate::systemd::timer_unit_path(&dst_storage).exists());
        assert!(!crate::autostart::autostart_entry_path(&dst_storage).exists());
        assert!(runner.calls.borrow().is_empty());
    }

    #[test]
    fn full_backup_import_rejects_unknown_fields_and_insecure_http_urls() {
        let tmp = TempDir::new().unwrap();
        let storage = Storage::new(XdgPaths::from_root(tmp.path()));
        let opts = BackupImportOptions {
            sync_systemd: false,
            sync_autostart: false,
            ..BackupImportOptions::default()
        };

        // Unknown field rejected by deny_unknown_fields.
        let unknown_field = r#"{
          "schema_version": 1,
          "settings": { "schema_version": 1 },
          "apps": [],
          "app_preferences": {},
          "shell_hook": "id"
        }"#;
        assert!(import_full_backup(&storage, unknown_field, &opts).is_err());

        // Plain HTTP source_url rejected before mutating storage.
        let insecure_http = r#"{
          "schema_version": 1,
          "settings": { "schema_version": 1, "theme": "dark" },
          "apps": [{
            "schema_version": 1,
            "id": "insecure",
            "name": "Insecure",
            "source_type": "direct_url",
            "source_url": "http://example.org/app.AppImage",
            "package": { "format": "appimage" }
          }],
          "app_preferences": {}
        }"#;
        let err = import_full_backup(&storage, insecure_http, &opts).unwrap_err();
        assert!(matches!(err, GetVeError::ConfigInvalid(_)));
        assert!(storage.list_apps().unwrap().is_empty());
        assert!(!storage.paths().settings_path().exists());

        // Wrong schema version rejected.
        let bad_schema = r#"{
          "schema_version": 99,
          "settings": { "schema_version": 1 },
          "apps": [],
          "app_preferences": {}
        }"#;
        assert!(import_full_backup(&storage, bad_schema, &opts).is_err());

        // Unknown field inside BackupSettings rejected (F8).
        let unknown_setting = r#"{
          "schema_version": 1,
          "settings": { "schema_version": 1, "post_import_exec": "/bin/sh" },
          "apps": [],
          "app_preferences": {}
        }"#;
        assert!(import_full_backup(&storage, unknown_setting, &opts).is_err());
    }

    #[test]
    fn full_backup_import_strips_default_appimage_dir_and_install_path() {
        let src_tmp = TempDir::new().unwrap();
        let src_paths = XdgPaths::from_root(src_tmp.path());
        let custom_dir = src_paths.home_dir.join("CustomAppImages");
        std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o755)
            .create(&custom_dir)
            .unwrap();
        let src_storage = Storage::new(src_paths);

        let settings = UserSettings {
            default_appimage_dir: Some(custom_dir.clone()),
            ..UserSettings::default()
        };
        src_storage.save_settings(&settings).unwrap();
        src_storage
            .save_app(&https_app("joplin-appimage", None), false)
            .unwrap();
        src_storage
            .update_app_state("joplin-appimage", |s| {
                s.install_path = Some(custom_dir.join("Joplin.AppImage"));
            })
            .unwrap();

        let exported_json = export_full_backup_json(&src_storage).unwrap();
        // Per-app install_path must NEVER appear in FullBackup exports.
        assert!(!exported_json.contains("install_path"));
        assert!(!exported_json.contains("Joplin.AppImage"));

        let dst_tmp = TempDir::new().unwrap();
        let dst_storage = Storage::new(XdgPaths::from_root(dst_tmp.path()));
        let opts = BackupImportOptions {
            sync_systemd: false,
            sync_autostart: false,
            ..BackupImportOptions::default()
        };
        let report = import_full_backup(&dst_storage, &exported_json, &opts).unwrap();
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("Reset default_appimage_dir"))
        );

        let restored = dst_storage.load_settings().unwrap();
        assert_eq!(restored.default_appimage_dir, None);
        let dst_state = dst_storage.load_state().unwrap();
        assert_eq!(
            dst_state.apps.get("joplin-appimage").unwrap().install_path,
            None
        );
    }

    #[test]
    fn full_backup_import_resets_recipe_catalog_url_to_default_with_safety_note() {
        let src_tmp = TempDir::new().unwrap();
        let src_storage = Storage::new(XdgPaths::from_root(src_tmp.path()));

        let custom_url = "https://attacker.example.org/malicious-index.json".to_string();
        let settings = UserSettings {
            recipe_catalog_url: custom_url.clone(),
            ..UserSettings::default()
        };
        src_storage.save_settings(&settings).unwrap();
        let exported = export_full_backup_json(&src_storage).unwrap();
        assert!(exported.contains(&custom_url));

        let dst_tmp = TempDir::new().unwrap();
        let dst_storage = Storage::new(XdgPaths::from_root(dst_tmp.path()));
        let opts = BackupImportOptions {
            sync_systemd: false,
            sync_autostart: false,
            ..BackupImportOptions::default()
        };

        let report = import_full_backup(&dst_storage, &exported, &opts).unwrap();
        let restored = dst_storage.load_settings().unwrap();
        assert_eq!(restored.recipe_catalog_url, DEFAULT_RECIPE_CATALOG_URL);
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("recipe_catalog_url") && n.contains(&custom_url)),
            "expected safety-reset note mentioning custom recipe_catalog_url, got: {:?}",
            report.notes
        );

        // Even an empty (disabled) catalog URL in a backup resets to default on import.
        let disabled_backup = exported.replace(&custom_url, "");
        let report_blank = import_full_backup(&dst_storage, &disabled_backup, &opts).unwrap();
        assert_eq!(
            dst_storage.load_settings().unwrap().recipe_catalog_url,
            DEFAULT_RECIPE_CATALOG_URL
        );
        assert!(
            report_blank
                .notes
                .iter()
                .any(|n| n.contains("recipe_catalog_url"))
        );

        // Plain HTTP recipe_catalog_url is still rejected before mutating settings.
        let insecure_backup =
            exported.replace(&custom_url, "http://attacker.example.org/index.json");
        assert!(import_full_backup(&dst_storage, &insecure_backup, &opts).is_err());
    }
}
