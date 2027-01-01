use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::config::{AppConfig, CURRENT_SCHEMA_VERSION, PackageFormat, validate_id};
use crate::error::{GetVeError, Result};
use crate::settings::UserSettings;

/// XDG-compliant directory layout for GetVe configs, state, downloads, and rootless installs.
#[derive(Debug, Clone)]
pub struct XdgPaths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub home_dir: PathBuf,
}

impl XdgPaths {
    pub fn from_env() -> Result<Self> {
        let home_dir = env::var_os("HOME").map(PathBuf::from).ok_or_else(|| {
            GetVeError::Storage("HOME environment variable is not set".to_string())
        })?;

        let config_base = env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir.join(".config"));

        let data_base = env::var_os("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir.join(".local/share"));

        let cache_base = env::var_os("XDG_CACHE_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir.join(".cache"));

        Ok(Self {
            config_dir: config_base.join("getve"),
            data_dir: data_base.join("getve"),
            cache_dir: cache_base.join("getve"),
            home_dir,
        })
    }

    /// Creates an isolated directory layout rooted under `root` (ideal for tests).
    pub fn from_root(root: impl AsRef<Path>) -> Self {
        let root = root.as_ref();
        Self {
            config_dir: root.join("config/getve"),
            data_dir: root.join("data/getve"),
            cache_dir: root.join("cache/getve"),
            home_dir: root.join("home"),
        }
    }

    pub fn apps_config_dir(&self) -> PathBuf {
        self.config_dir.join("apps")
    }

    pub fn app_config_path(&self, id: &str) -> PathBuf {
        self.apps_config_dir().join(format!("{id}.json"))
    }

    pub fn state_path(&self) -> PathBuf {
        self.data_dir.join("state.json")
    }

    pub fn downloads_dir(&self) -> PathBuf {
        self.cache_dir.join("downloads")
    }

    pub fn downloads_tmp_dir(&self) -> PathBuf {
        self.downloads_dir().join(".tmp")
    }

    pub fn rootless_apps_dir(&self) -> PathBuf {
        self.data_dir.join("apps")
    }

    pub fn backups_dir(&self) -> PathBuf {
        self.data_dir.join("backups")
    }

    pub fn app_backups_dir(&self, id: &str) -> PathBuf {
        self.backups_dir().join(id)
    }

    pub fn applications_dir(&self) -> PathBuf {
        self.home_dir.join("Applications")
    }

    pub fn desktop_entries_dir(&self) -> PathBuf {
        self.data_dir
            .parent()
            .map(|p| p.join("applications"))
            .unwrap_or_else(|| self.home_dir.join(".local/share/applications"))
    }

    pub fn local_bin_dir(&self) -> PathBuf {
        self.home_dir.join(".local/bin")
    }

    pub fn settings_path(&self) -> PathBuf {
        self.config_dir.join("settings.json")
    }

    pub fn systemd_user_dir(&self) -> PathBuf {
        self.config_dir
            .parent()
            .map(|p| p.join("systemd/user"))
            .unwrap_or_else(|| self.home_dir.join(".config/systemd/user"))
    }

    pub fn autostart_dir(&self) -> PathBuf {
        self.config_dir
            .parent()
            .map(|p| p.join("autostart"))
            .unwrap_or_else(|| self.home_dir.join(".config/autostart"))
    }
}

/// Metadata for a user-space restore point stored under `<data_dir>/backups/<app_id>/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePoint {
    pub version: String,
    pub format: PackageFormat,
    pub backup_path: PathBuf,
    pub installed_path: PathBuf,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<DateTime<Utc>>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_version: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_download_url: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_version: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_path: Option<PathBuf>,

    /// Strictly local per-app install target path (directory or adopted `.AppImage` file).
    /// Stored exclusively in local `state.json` — never exported in recipes or carried across backups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_path: Option<PathBuf>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_downloaded_version: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_downloaded_path: Option<PathBuf>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_notified_version: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_updated_at: Option<DateTime<Utc>>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,

    #[serde(default)]
    pub auto_download: bool,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_release_notes: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_version: Option<String>,

    #[serde(default)]
    pub hold_updates: bool,

    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restore_points: Vec<RestorePoint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateFile {
    pub schema_version: u32,
    #[serde(default)]
    pub bootstrapped_self: bool,
    #[serde(default)]
    pub apps: BTreeMap<String, AppState>,
}

impl Default for StateFile {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            bootstrapped_self: false,
            apps: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Storage {
    paths: XdgPaths,
    state_lock: Arc<Mutex<()>>,
}

impl Storage {
    pub fn new(paths: XdgPaths) -> Self {
        Self {
            paths,
            state_lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn paths(&self) -> &XdgPaths {
        &self.paths
    }

    pub fn list_apps(&self) -> Result<Vec<AppConfig>> {
        let dir = self.paths.apps_config_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut apps = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let raw = fs::read_to_string(&path)?;
            let mut app: AppConfig = serde_json::from_str(&raw)?;
            app.normalize_and_validate()?;
            apps.push(app);
        }
        apps.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(apps)
    }

    pub fn get_app(&self, id: &str) -> Result<AppConfig> {
        validate_id(id)?;
        let path = self.paths.app_config_path(id);
        if !path.exists() {
            return Err(GetVeError::AppNotFound(id.to_string()));
        }
        let raw = fs::read_to_string(&path)?;
        let mut app: AppConfig = serde_json::from_str(&raw)?;
        app.normalize_and_validate()?;
        Ok(app)
    }

    pub fn save_app(&self, app: &AppConfig, overwrite: bool) -> Result<()> {
        let mut normalized = app.clone();
        normalized.normalize_and_validate()?;
        let path = self.paths.app_config_path(&normalized.id);
        if path.exists() && !overwrite {
            return Err(GetVeError::DuplicateAppId(normalized.id));
        }
        let body = serde_json::to_string_pretty(&normalized)?;
        atomic_write(&path, body.as_bytes())
    }

    #[cfg(test)]
    pub(crate) fn save_app_allow_http_for_tests(
        &self,
        app: &AppConfig,
        overwrite: bool,
    ) -> Result<()> {
        let mut normalized = app.clone();
        normalized.normalize_and_validate_allow_http_for_tests()?;
        let path = self.paths.app_config_path(&normalized.id);
        if path.exists() && !overwrite {
            return Err(GetVeError::DuplicateAppId(normalized.id));
        }
        let body = serde_json::to_string_pretty(&normalized)?;
        atomic_write(&path, body.as_bytes())
    }

    #[cfg(test)]
    pub(crate) fn list_apps_allow_http_for_tests(&self) -> Result<Vec<AppConfig>> {
        let dir = self.paths.apps_config_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut apps = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let raw = fs::read_to_string(&path)?;
            let mut app: AppConfig = serde_json::from_str(&raw)?;
            app.normalize_and_validate_allow_http_for_tests()?;
            apps.push(app);
        }
        apps.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(apps)
    }

    #[cfg(test)]
    pub(crate) fn get_app_allow_http_for_tests(&self, id: &str) -> Result<AppConfig> {
        validate_id(id)?;
        let path = self.paths.app_config_path(id);
        if !path.exists() {
            return Err(GetVeError::AppNotFound(id.to_string()));
        }
        let raw = fs::read_to_string(&path)?;
        let mut app: AppConfig = serde_json::from_str(&raw)?;
        app.normalize_and_validate_allow_http_for_tests()?;
        Ok(app)
    }

    pub fn delete_app(&self, id: &str, purge_state: bool) -> Result<()> {
        validate_id(id)?;
        let path = self.paths.app_config_path(id);
        if !path.exists() {
            return Err(GetVeError::AppNotFound(id.to_string()));
        }
        fs::remove_file(&path)?;
        if purge_state {
            let mut state = self.load_state()?;
            state.apps.remove(id);
            self.save_state(&state)?;
        }
        Ok(())
    }

    pub fn load_state(&self) -> Result<StateFile> {
        let path = self.paths.state_path();
        if !path.exists() {
            return Ok(StateFile::default());
        }
        let raw = fs::read_to_string(&path)?;
        let state: StateFile = serde_json::from_str(&raw)?;
        Ok(state)
    }

    pub fn save_state(&self, state: &StateFile) -> Result<()> {
        let body = serde_json::to_string_pretty(state)?;
        atomic_write(&self.paths.state_path(), body.as_bytes())
    }

    pub fn update_app_state<F>(&self, id: &str, f: F) -> Result<AppState>
    where
        F: FnOnce(&mut AppState),
    {
        let _guard = self
            .state_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut state = self.load_state()?;
        let entry = state.apps.entry(id.to_string()).or_default();
        f(entry);
        let cloned = entry.clone();
        self.save_state(&state)?;
        Ok(cloned)
    }

    pub fn update_app_states<F>(&self, f: F) -> Result<()>
    where
        F: FnOnce(&mut StateFile),
    {
        let _guard = self
            .state_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut state = self.load_state()?;
        f(&mut state);
        self.save_state(&state)
    }

    pub fn load_settings(&self) -> Result<UserSettings> {
        let path = self.paths.settings_path();
        if !path.exists() {
            return Ok(UserSettings::default());
        }
        let raw = fs::read_to_string(&path)?;
        let settings: UserSettings = serde_json::from_str(&raw)?;
        settings.validate()?;
        Ok(settings)
    }

    pub fn save_settings(&self, settings: &UserSettings) -> Result<()> {
        settings.validate_with_home(&self.paths.home_dir)?;
        let mut normalized = settings.clone();
        if let Some(dir) = &normalized.default_appimage_dir {
            let expanded = crate::installer::validate_safe_user_dir(
                dir,
                &self.paths.home_dir,
                "default_appimage_dir",
            )?;
            normalized.default_appimage_dir = Some(expanded);
        }
        let body = serde_json::to_string_pretty(&normalized)?;
        atomic_write(&self.paths.settings_path(), body.as_bytes())
    }
}

pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or_else(|| {
        GetVeError::Storage(format!("path '{}' has no parent dir", path.display()))
    })?;
    fs::create_dir_all(parent)?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|err| err.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::config::{
        DiscoveryConfig, PackageConfig, PackageFormat, SourceType, VerificationConfig,
    };

    fn sample_app(id: &str) -> AppConfig {
        AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: id.to_string(),
            name: format!("App {id}"),
            source_type: SourceType::DirectUrl,
            source_url: "https://example.org/app.AppImage".to_string(),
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
        }
    }

    #[test]
    fn crud_and_atomic_state_persistence() {
        let tmp = TempDir::new().unwrap();
        let storage = Storage::new(XdgPaths::from_root(tmp.path()));

        let app = sample_app("demo");
        storage.save_app(&app, false).unwrap();
        assert!(matches!(
            storage.save_app(&app, false),
            Err(GetVeError::DuplicateAppId(_))
        ));

        let loaded = storage.get_app("demo").unwrap();
        assert_eq!(loaded.id, "demo");
        assert_eq!(loaded.verification.allowed_domains, vec!["example.org"]);

        storage
            .update_app_state("demo", |s| {
                s.latest_version = Some("1.2.3".to_string());
            })
            .unwrap();
        let state = storage.load_state().unwrap();
        assert_eq!(
            state.apps.get("demo").unwrap().latest_version.as_deref(),
            Some("1.2.3")
        );

        storage.delete_app("demo", true).unwrap();
        assert!(storage.list_apps().unwrap().is_empty());
        assert!(storage.load_state().unwrap().apps.is_empty());
    }

    #[test]
    fn settings_and_last_notified_version_persist() {
        use crate::settings::CheckInterval;

        let tmp = TempDir::new().unwrap();
        let storage = Storage::new(XdgPaths::from_root(tmp.path()));

        // Default when settings.json does not exist yet
        let default_settings = storage.load_settings().unwrap();
        assert_eq!(default_settings.check_interval, CheckInterval::Hours24);

        let updated = UserSettings {
            schema_version: CURRENT_SCHEMA_VERSION,
            check_interval: CheckInterval::Hours6,
            theme: crate::settings::ThemePreference::default(),
            sort_order: crate::settings::DashboardSortOrder::default(),
            group_by: crate::settings::DashboardGroupBy::default(),
            ..UserSettings::default()
        };
        storage.save_settings(&updated).unwrap();
        assert_eq!(storage.load_settings().unwrap(), updated);

        storage
            .update_app_states(|sf| {
                sf.apps
                    .entry("alpha".to_string())
                    .or_default()
                    .last_notified_version = Some("2.0.0".to_string());
                sf.apps
                    .entry("beta".to_string())
                    .or_default()
                    .last_notified_version = Some("3.1.0".to_string());
            })
            .unwrap();
        let state = storage.load_state().unwrap();
        assert_eq!(
            state
                .apps
                .get("alpha")
                .unwrap()
                .last_notified_version
                .as_deref(),
            Some("2.0.0")
        );
        assert_eq!(
            state
                .apps
                .get("beta")
                .unwrap()
                .last_notified_version
                .as_deref(),
            Some("3.1.0")
        );

        assert_eq!(
            storage.paths().systemd_user_dir(),
            tmp.path().join("config/systemd/user")
        );
    }

    #[test]
    fn legacy_state_file_defaults_bootstrapped_self_false() {
        let legacy: StateFile =
            serde_json::from_str(r#"{"schema_version": 1, "apps": {}}"#).unwrap();
        assert!(!legacy.bootstrapped_self);
        assert!(legacy.apps.is_empty());
    }

    #[test]
    fn app_state_auto_download_defaults_round_trips_and_stays_out_of_portable_export() {
        use crate::config::{ExportOptions, format_export_json_with_options};

        // Legacy AppState without auto_download deserializes as false.
        let legacy: AppState = serde_json::from_str(r#"{"latest_version": "1.2.3"}"#).unwrap();
        assert!(!legacy.auto_download);
        assert_eq!(legacy.latest_version.as_deref(), Some("1.2.3"));

        // Explicit true round-trips cleanly.
        let flagged = AppState {
            auto_download: true,
            latest_version: Some("2.0.0".to_string()),
            ..AppState::default()
        };
        let json = serde_json::to_string(&flagged).unwrap();
        let parsed: AppState = serde_json::from_str(&json).unwrap();
        assert!(parsed.auto_download);
        assert_eq!(parsed, flagged);

        // Storage persists auto_download in state.json only, never in app config or portable export.
        let tmp = TempDir::new().unwrap();
        let storage = Storage::new(XdgPaths::from_root(tmp.path()));
        let app = sample_app("flagged-app");
        storage.save_app(&app, false).unwrap();
        storage
            .update_app_state("flagged-app", |s| {
                s.auto_download = true;
            })
            .unwrap();

        let state = storage.load_state().unwrap();
        assert!(state.apps.get("flagged-app").unwrap().auto_download);

        let app_json = fs::read_to_string(storage.paths().app_config_path("flagged-app")).unwrap();
        assert!(!app_json.contains("auto_download"));

        let portable =
            format_export_json_with_options(&[app], ExportOptions { portable: true }).unwrap();
        assert!(!portable.contains("auto_download"));
        assert!(!portable.contains("latest_release_notes"));
        assert!(!portable.contains("skipped_version"));
        assert!(!portable.contains("hold_updates"));
        assert!(!portable.contains("restore_points"));
    }
}
