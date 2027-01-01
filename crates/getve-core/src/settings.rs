use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::config::CURRENT_SCHEMA_VERSION;
use crate::error::{GetVeError, Result};
use crate::host::InstallCapability;
use crate::installer::validate_safe_user_dir;
use crate::storage::XdgPaths;

/// Default static HTTPS index URL for the community recipe catalog.
/// Never fetched automatically — only on explicit user action.
pub const DEFAULT_RECIPE_CATALOG_URL: &str =
    "https://raw.githubusercontent.com/pedropetrocelli/getve-recipes/main/index.json";

fn default_recipe_catalog_url() -> String {
    DEFAULT_RECIPE_CATALOG_URL.to_string()
}

/// Validates a recipe catalog index URL. Blank/whitespace disables the catalog
/// and returns `Ok(None)`. Non-empty values must be valid `https://` URLs with a host.
pub fn validate_catalog_url(raw: &str) -> Result<Option<Url>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let parsed = Url::parse(trimmed)?;
    if parsed.scheme() != "https" {
        return Err(GetVeError::ConfigInvalid(format!(
            "recipe_catalog_url must use https scheme (got '{}')",
            parsed.scheme()
        )));
    }
    if parsed.host_str().is_none() {
        return Err(GetVeError::ConfigInvalid(
            "recipe_catalog_url must include a host".to_string(),
        ));
    }
    Ok(Some(parsed))
}

/// Validates a custom `default_appimage_dir` path against `$HOME`:
/// must be under `$HOME`, user-owned, not a symlink, and neither world-writable
/// nor sticky (`mode & 0o1002 == 0`).
pub fn validate_default_appimage_dir(dir: &Path, home_dir: &Path) -> Result<PathBuf> {
    validate_safe_user_dir(dir, home_dir, "default_appimage_dir")
}

fn validate_path_syntax(path: &Path, label: &str) -> Result<()> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() {
        return Err(GetVeError::ConfigInvalid(format!(
            "{label} must not be empty"
        )));
    }
    if raw.contains('\0') {
        return Err(GetVeError::ConfigInvalid(format!(
            "{label} must not contain null bytes"
        )));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(GetVeError::ConfigInvalid(format!(
                "{label} '{}' must not contain '..'",
                path.display()
            )));
        }
    }
    Ok(())
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum CheckInterval {
    #[serde(rename = "manual")]
    Manual,
    #[serde(rename = "1h")]
    Hours1,
    #[serde(rename = "2h")]
    Hours2,
    #[serde(rename = "3h")]
    Hours3,
    #[serde(rename = "6h")]
    Hours6,
    #[serde(rename = "12h")]
    Hours12,
    #[default]
    #[serde(rename = "24h")]
    Hours24,
    #[serde(rename = "48h")]
    Hours48,
    #[serde(rename = "72h")]
    Hours72,
}

impl CheckInterval {
    pub const ALL: &'static [Self] = &[
        Self::Manual,
        Self::Hours1,
        Self::Hours2,
        Self::Hours3,
        Self::Hours6,
        Self::Hours12,
        Self::Hours24,
        Self::Hours48,
        Self::Hours72,
    ];

    pub fn all() -> &'static [Self] {
        Self::ALL
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Hours1 => "1h",
            Self::Hours2 => "2h",
            Self::Hours3 => "3h",
            Self::Hours6 => "6h",
            Self::Hours12 => "12h",
            Self::Hours24 => "24h",
            Self::Hours48 => "48h",
            Self::Hours72 => "72h",
        }
    }

    /// Returns the systemd `OnUnitActiveSec` duration string, or `None` for `manual`.
    pub fn systemd_duration(&self) -> Option<&'static str> {
        match self {
            Self::Manual => None,
            other => Some(other.as_str()),
        }
    }
}

impl fmt::Display for CheckInterval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CheckInterval {
    type Err = GetVeError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "manual" => Ok(Self::Manual),
            "1h" => Ok(Self::Hours1),
            "2h" => Ok(Self::Hours2),
            "3h" => Ok(Self::Hours3),
            "6h" => Ok(Self::Hours6),
            "12h" => Ok(Self::Hours12),
            "24h" => Ok(Self::Hours24),
            "48h" => Ok(Self::Hours48),
            "72h" => Ok(Self::Hours72),
            other => Err(GetVeError::ConfigInvalid(format!(
                "unsupported check_interval '{other}'; expected one of: manual, 1h, 2h, 3h, 6h, 12h, 24h, 48h, 72h"
            ))),
        }
    }
}

/// Theme preference shared between CLI settings storage and the Slint GUI.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemePreference {
    #[default]
    System,
    Dark,
    Light,
}

impl ThemePreference {
    pub const ALL: &'static [Self] = &[Self::System, Self::Dark, Self::Light];

    pub fn all() -> &'static [Self] {
        Self::ALL
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }
}

impl fmt::Display for ThemePreference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ThemePreference {
    type Err = GetVeError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "system" => Ok(Self::System),
            "dark" => Ok(Self::Dark),
            "light" => Ok(Self::Light),
            other => Err(GetVeError::ConfigInvalid(format!(
                "unsupported theme '{other}'; expected one of: system, dark, light"
            ))),
        }
    }
}

/// Dashboard sorting preference persisted in `settings.json`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DashboardSortOrder {
    #[default]
    Alphabetical,
    RecentlyUpdated,
}

impl DashboardSortOrder {
    pub const ALL: &'static [Self] = &[Self::Alphabetical, Self::RecentlyUpdated];

    pub fn all() -> &'static [Self] {
        Self::ALL
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Alphabetical => "alphabetical",
            Self::RecentlyUpdated => "recently_updated",
        }
    }
}

impl fmt::Display for DashboardSortOrder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DashboardSortOrder {
    type Err = GetVeError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "alphabetical" => Ok(Self::Alphabetical),
            "recently_updated" => Ok(Self::RecentlyUpdated),
            other => Err(GetVeError::ConfigInvalid(format!(
                "unsupported sort_order '{other}'; expected one of: alphabetical, recently_updated"
            ))),
        }
    }
}

/// Dashboard grouping preference persisted in `settings.json`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DashboardGroupBy {
    #[default]
    None,
    Installed,
    Source,
}

impl DashboardGroupBy {
    pub const ALL: &'static [Self] = &[Self::None, Self::Installed, Self::Source];

    pub fn all() -> &'static [Self] {
        Self::ALL
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Installed => "installed",
            Self::Source => "source",
        }
    }
}

impl fmt::Display for DashboardGroupBy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DashboardGroupBy {
    type Err = GetVeError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "installed" => Ok(Self::Installed),
            "source" => Ok(Self::Source),
            other => Err(GetVeError::ConfigInvalid(format!(
                "unsupported group_by '{other}'; expected one of: none, installed, source"
            ))),
        }
    }
}

/// Automated download policy persisted in `settings.json`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoDownloadMode {
    #[default]
    None,
    FlaggedOnly,
    All,
}

impl AutoDownloadMode {
    pub const ALL: &'static [Self] = &[Self::None, Self::FlaggedOnly, Self::All];

    pub fn all() -> &'static [Self] {
        Self::ALL
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::FlaggedOnly => "flagged_only",
            Self::All => "all",
        }
    }
}

impl fmt::Display for AutoDownloadMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AutoDownloadMode {
    type Err = GetVeError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "flagged_only" => Ok(Self::FlaggedOnly),
            "all" => Ok(Self::All),
            other => Err(GetVeError::ConfigInvalid(format!(
                "unsupported auto_download_mode '{other}'; expected one of: none, flagged_only, all"
            ))),
        }
    }
}

/// Automated installation policy persisted in `settings.json`.
/// Silent/passwordless root installation is intentionally never supported.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoInstallMode {
    #[default]
    None,
    NonAdminOnly,
    All,
}

impl AutoInstallMode {
    pub const ALL: &'static [Self] = &[Self::None, Self::NonAdminOnly, Self::All];

    pub fn all() -> &'static [Self] {
        Self::ALL
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::NonAdminOnly => "non_admin_only",
            Self::All => "all",
        }
    }
}

impl fmt::Display for AutoInstallMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AutoInstallMode {
    type Err = GetVeError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "non_admin_only" => Ok(Self::NonAdminOnly),
            "all" => Ok(Self::All),
            other => Err(GetVeError::ConfigInvalid(format!(
                "unsupported auto_install_mode '{other}'; expected one of: none, non_admin_only, all"
            ))),
        }
    }
}

/// Action decision for a verified downloaded update based on automation settings,
/// package installability, and execution context (GUI vs. headless CLI/timer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoInstallDecision {
    Skip,
    InstallRootless,
    PromptElevatedGui,
    NotifyReadyForElevatedInstall,
}

fn default_schema_version() -> u32 {
    CURRENT_SCHEMA_VERSION
}

/// Global user preferences persisted at `<config_dir>/settings.json`.
/// Strictly declarative data shared between CLI and GUI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSettings {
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

impl Default for UserSettings {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            check_interval: CheckInterval::default(),
            theme: ThemePreference::default(),
            sort_order: DashboardSortOrder::default(),
            group_by: DashboardGroupBy::default(),
            recipe_catalog_url: default_recipe_catalog_url(),
            minimize_to_tray: false,
            start_at_login: false,
            auto_download_mode: AutoDownloadMode::default(),
            auto_install_mode: AutoInstallMode::default(),
            default_appimage_dir: None,
        }
    }
}

impl UserSettings {
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != CURRENT_SCHEMA_VERSION {
            return Err(GetVeError::ConfigInvalid(format!(
                "unsupported settings schema_version {} (expected {CURRENT_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        validate_catalog_url(&self.recipe_catalog_url)?;
        if let Some(dir) = &self.default_appimage_dir {
            validate_path_syntax(dir, "default_appimage_dir")?;
        }
        Ok(())
    }

    /// Validates all settings including filesystem containment, ownership, and
    /// permission checks for `default_appimage_dir` under `home_dir`.
    pub fn validate_with_home(&self, home_dir: &Path) -> Result<()> {
        self.validate()?;
        if let Some(dir) = &self.default_appimage_dir {
            validate_default_appimage_dir(dir, home_dir)?;
        }
        Ok(())
    }

    /// Resolves the global AppImage directory, validating any custom path under `$HOME`
    /// and defaulting to `~/Applications` when `default_appimage_dir` is `None`.
    pub fn effective_appimage_dir(&self, paths: &XdgPaths) -> Result<PathBuf> {
        match &self.default_appimage_dir {
            Some(dir) => validate_default_appimage_dir(dir, &paths.home_dir),
            None => Ok(paths.applications_dir()),
        }
    }

    /// Enforces the invariant that `auto_install_mode` effectively resolves to `None`
    /// whenever `auto_download_mode` is `None`.
    pub fn effective_auto_install_mode(&self) -> AutoInstallMode {
        if self.auto_download_mode == AutoDownloadMode::None {
            AutoInstallMode::None
        } else {
            self.auto_install_mode
        }
    }

    /// Returns whether an update for an app with `app_auto_download` should be
    /// automatically downloaded and verified.
    pub fn should_auto_download(&self, app_auto_download: bool) -> bool {
        match self.auto_download_mode {
            AutoDownloadMode::None => false,
            AutoDownloadMode::FlaggedOnly => app_auto_download,
            AutoDownloadMode::All => true,
        }
    }

    /// Decides how to handle a verified auto-downloaded update without ever
    /// performing silent/passwordless root installation.
    pub fn decide_auto_install(
        &self,
        capability: &InstallCapability,
        headless: bool,
    ) -> AutoInstallDecision {
        match (self.effective_auto_install_mode(), capability, headless) {
            (AutoInstallMode::None, _, _) => AutoInstallDecision::Skip,
            (_, InstallCapability::DownloadOnly { .. }, _) => AutoInstallDecision::Skip,
            (AutoInstallMode::NonAdminOnly, InstallCapability::InstallableRootless, _) => {
                AutoInstallDecision::InstallRootless
            }
            (
                AutoInstallMode::NonAdminOnly,
                InstallCapability::InstallableRequiresElevation { .. },
                _,
            ) => AutoInstallDecision::NotifyReadyForElevatedInstall,
            (AutoInstallMode::All, InstallCapability::InstallableRootless, _) => {
                AutoInstallDecision::InstallRootless
            }
            (
                AutoInstallMode::All,
                InstallCapability::InstallableRequiresElevation { .. },
                false,
            ) => AutoInstallDecision::PromptElevatedGui,
            (
                AutoInstallMode::All,
                InstallCapability::InstallableRequiresElevation { .. },
                true,
            ) => AutoInstallDecision::NotifyReadyForElevatedInstall,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_interval_is_24h() {
        let settings = UserSettings::default();
        assert_eq!(settings.schema_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(settings.check_interval, CheckInterval::Hours24);
        assert_eq!(settings.check_interval.as_str(), "24h");
        assert_eq!(settings.check_interval.systemd_duration(), Some("24h"));
    }

    #[test]
    fn serde_round_trip_all_intervals() {
        for &interval in CheckInterval::all() {
            let settings = UserSettings {
                schema_version: CURRENT_SCHEMA_VERSION,
                check_interval: interval,
                theme: ThemePreference::default(),
                sort_order: DashboardSortOrder::default(),
                group_by: DashboardGroupBy::default(),
                recipe_catalog_url: default_recipe_catalog_url(),
                minimize_to_tray: false,
                start_at_login: false,
                auto_download_mode: AutoDownloadMode::default(),
                auto_install_mode: AutoInstallMode::default(),
                default_appimage_dir: None,
            };
            let json = serde_json::to_string(&settings).unwrap();
            let parsed: UserSettings = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, settings);
            assert_eq!(
                interval.to_string().parse::<CheckInterval>().unwrap(),
                interval
            );
        }
        assert_eq!(CheckInterval::Manual.systemd_duration(), None);
    }

    #[test]
    fn from_str_parsing_and_validation() {
        assert_eq!(
            "  Manual ".parse::<CheckInterval>().unwrap(),
            CheckInterval::Manual
        );
        assert_eq!(
            "6H".parse::<CheckInterval>().unwrap(),
            CheckInterval::Hours6
        );
        assert!("5h".parse::<CheckInterval>().is_err());
        assert!("0h".parse::<CheckInterval>().is_err());
        assert!("daily".parse::<CheckInterval>().is_err());
    }

    #[test]
    fn missing_fields_default_cleanly() {
        let parsed: UserSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(parsed, UserSettings::default());
        assert!(parsed.validate().is_ok());

        // Existing Phase 2/3 settings.json files without newer fields deserialize cleanly.
        let legacy: UserSettings =
            serde_json::from_str(r#"{"schema_version": 1, "check_interval": "6h"}"#).unwrap();
        assert_eq!(legacy.check_interval, CheckInterval::Hours6);
        assert_eq!(legacy.theme, ThemePreference::System);
        assert_eq!(legacy.sort_order, DashboardSortOrder::Alphabetical);
        assert_eq!(legacy.group_by, DashboardGroupBy::None);
        assert_eq!(legacy.recipe_catalog_url, DEFAULT_RECIPE_CATALOG_URL);
        assert!(!legacy.minimize_to_tray);
        assert!(!legacy.start_at_login);
        assert_eq!(legacy.auto_download_mode, AutoDownloadMode::None);
        assert_eq!(legacy.auto_install_mode, AutoInstallMode::None);
        assert!(legacy.validate().is_ok());

        // Explicitly blank recipe_catalog_url disables the catalog and stays blank.
        let disabled: UserSettings = serde_json::from_str(r#"{"recipe_catalog_url": ""}"#).unwrap();
        assert_eq!(disabled.recipe_catalog_url, "");
        assert!(disabled.validate().is_ok());
    }

    #[test]
    fn recipe_catalog_url_validation_requires_https_when_non_empty() {
        let mut settings = UserSettings::default();
        assert_eq!(settings.recipe_catalog_url, DEFAULT_RECIPE_CATALOG_URL);
        assert!(settings.validate().is_ok());

        settings.recipe_catalog_url = "   ".to_string();
        assert!(settings.validate().is_ok());

        settings.recipe_catalog_url = "http://example.org/index.json".to_string();
        assert!(settings.validate().is_err());

        settings.recipe_catalog_url = "file:///tmp/index.json".to_string();
        assert!(settings.validate().is_err());

        settings.recipe_catalog_url = "not-a-url".to_string();
        assert!(settings.validate().is_err());

        settings.recipe_catalog_url = "https://example.org/recipes/index.json".to_string();
        assert!(settings.validate().is_ok());
    }

    #[test]
    fn theme_preference_round_trip_and_parsing() {
        for &theme in ThemePreference::all() {
            let settings = UserSettings {
                schema_version: CURRENT_SCHEMA_VERSION,
                check_interval: CheckInterval::Hours12,
                theme,
                sort_order: DashboardSortOrder::RecentlyUpdated,
                group_by: DashboardGroupBy::Source,
                recipe_catalog_url: default_recipe_catalog_url(),
                minimize_to_tray: false,
                start_at_login: false,
                auto_download_mode: AutoDownloadMode::default(),
                auto_install_mode: AutoInstallMode::default(),
                default_appimage_dir: None,
            };
            let json = serde_json::to_string(&settings).unwrap();
            let parsed: UserSettings = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, settings);
            assert_eq!(theme.to_string().parse::<ThemePreference>().unwrap(), theme);
        }
        assert_eq!(
            "  Light ".parse::<ThemePreference>().unwrap(),
            ThemePreference::Light
        );
        assert_eq!(
            "DARK".parse::<ThemePreference>().unwrap(),
            ThemePreference::Dark
        );
        assert!("solarized".parse::<ThemePreference>().is_err());

        for &sort in DashboardSortOrder::all() {
            assert_eq!(
                sort.to_string().parse::<DashboardSortOrder>().unwrap(),
                sort
            );
        }
        assert!("random".parse::<DashboardSortOrder>().is_err());

        for &group in DashboardGroupBy::all() {
            assert_eq!(
                group.to_string().parse::<DashboardGroupBy>().unwrap(),
                group
            );
        }
        assert!("vendor".parse::<DashboardGroupBy>().is_err());
    }

    #[test]
    fn desktop_behavior_toggles_default_false_and_round_trip() {
        let defaults = UserSettings::default();
        assert!(!defaults.minimize_to_tray);
        assert!(!defaults.start_at_login);

        for (minimize_to_tray, start_at_login) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let settings = UserSettings {
                minimize_to_tray,
                start_at_login,
                ..UserSettings::default()
            };
            let json = serde_json::to_string(&settings).unwrap();
            let parsed: UserSettings = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, settings);
            assert!(parsed.validate().is_ok());
        }

        let legacy: UserSettings = serde_json::from_str(
            r#"{"schema_version": 1, "check_interval": "24h", "theme": "dark"}"#,
        )
        .unwrap();
        assert!(!legacy.minimize_to_tray);
        assert!(!legacy.start_at_login);
    }

    #[test]
    fn automation_modes_serde_round_trip_and_legacy_defaults() {
        let defaults = UserSettings::default();
        assert_eq!(defaults.auto_download_mode, AutoDownloadMode::None);
        assert_eq!(defaults.auto_install_mode, AutoInstallMode::None);
        assert_eq!(
            defaults.effective_auto_install_mode(),
            AutoInstallMode::None
        );

        for &dl in AutoDownloadMode::all() {
            assert_eq!(dl.to_string().parse::<AutoDownloadMode>().unwrap(), dl);
            for &inst in AutoInstallMode::all() {
                assert_eq!(inst.to_string().parse::<AutoInstallMode>().unwrap(), inst);
                let settings = UserSettings {
                    auto_download_mode: dl,
                    auto_install_mode: inst,
                    ..UserSettings::default()
                };
                let json = serde_json::to_string(&settings).unwrap();
                let parsed: UserSettings = serde_json::from_str(&json).unwrap();
                assert_eq!(parsed, settings);
                assert!(parsed.validate().is_ok());

                if dl == AutoDownloadMode::None {
                    assert_eq!(parsed.effective_auto_install_mode(), AutoInstallMode::None);
                } else {
                    assert_eq!(parsed.effective_auto_install_mode(), inst);
                }
            }
        }

        // Exact snake_case serialization check.
        let sample = UserSettings {
            auto_download_mode: AutoDownloadMode::FlaggedOnly,
            auto_install_mode: AutoInstallMode::NonAdminOnly,
            ..UserSettings::default()
        };
        let value = serde_json::to_value(&sample).unwrap();
        assert_eq!(value["auto_download_mode"], "flagged_only");
        assert_eq!(value["auto_install_mode"], "non_admin_only");

        assert!("always".parse::<AutoDownloadMode>().is_err());
        assert!("silent_root".parse::<AutoInstallMode>().is_err());

        // Legacy settings.json without automation keys defaults both to None.
        let legacy: UserSettings = serde_json::from_str(
            r#"{"schema_version": 1, "check_interval": "24h", "minimize_to_tray": true}"#,
        )
        .unwrap();
        assert_eq!(legacy.auto_download_mode, AutoDownloadMode::None);
        assert_eq!(legacy.auto_install_mode, AutoInstallMode::None);
    }

    #[test]
    fn automation_eligibility_matrix() {
        use crate::host::NativePackageManager;

        let rootless = InstallCapability::InstallableRootless;
        let elevated = InstallCapability::InstallableRequiresElevation {
            manager: NativePackageManager::Dnf,
        };
        let download_only = InstallCapability::DownloadOnly {
            reason: "foreign".to_string(),
        };

        // Download eligibility across all AutoDownloadMode values and per-app flag.
        let none_dl = UserSettings {
            auto_download_mode: AutoDownloadMode::None,
            ..UserSettings::default()
        };
        assert!(!none_dl.should_auto_download(false));
        assert!(!none_dl.should_auto_download(true));

        let flagged_dl = UserSettings {
            auto_download_mode: AutoDownloadMode::FlaggedOnly,
            ..UserSettings::default()
        };
        assert!(!flagged_dl.should_auto_download(false));
        assert!(flagged_dl.should_auto_download(true));

        let all_dl = UserSettings {
            auto_download_mode: AutoDownloadMode::All,
            ..UserSettings::default()
        };
        assert!(all_dl.should_auto_download(false));
        assert!(all_dl.should_auto_download(true));

        // Auto-install MUST resolve to Skip when auto_download_mode is None.
        let disabled_dl_all_inst = UserSettings {
            auto_download_mode: AutoDownloadMode::None,
            auto_install_mode: AutoInstallMode::All,
            ..UserSettings::default()
        };
        assert_eq!(
            disabled_dl_all_inst.effective_auto_install_mode(),
            AutoInstallMode::None
        );
        for cap in [&rootless, &elevated, &download_only] {
            for headless in [false, true] {
                assert_eq!(
                    disabled_dl_all_inst.decide_auto_install(cap, headless),
                    AutoInstallDecision::Skip
                );
            }
        }

        // auto_install_mode = None -> always Skip.
        let inst_none = UserSettings {
            auto_download_mode: AutoDownloadMode::All,
            auto_install_mode: AutoInstallMode::None,
            ..UserSettings::default()
        };
        for cap in [&rootless, &elevated, &download_only] {
            for headless in [false, true] {
                assert_eq!(
                    inst_none.decide_auto_install(cap, headless),
                    AutoInstallDecision::Skip
                );
            }
        }

        // auto_install_mode = NonAdminOnly -> rootless installs, elevated notifies only.
        let non_admin = UserSettings {
            auto_download_mode: AutoDownloadMode::All,
            auto_install_mode: AutoInstallMode::NonAdminOnly,
            ..UserSettings::default()
        };
        assert_eq!(
            non_admin.decide_auto_install(&rootless, false),
            AutoInstallDecision::InstallRootless
        );
        assert_eq!(
            non_admin.decide_auto_install(&rootless, true),
            AutoInstallDecision::InstallRootless
        );
        assert_eq!(
            non_admin.decide_auto_install(&elevated, false),
            AutoInstallDecision::NotifyReadyForElevatedInstall
        );
        assert_eq!(
            non_admin.decide_auto_install(&elevated, true),
            AutoInstallDecision::NotifyReadyForElevatedInstall
        );
        assert_eq!(
            non_admin.decide_auto_install(&download_only, false),
            AutoInstallDecision::Skip
        );
        assert_eq!(
            non_admin.decide_auto_install(&download_only, true),
            AutoInstallDecision::Skip
        );

        // auto_install_mode = All -> rootless installs; elevated prompts in GUI, notifies headless.
        let inst_all = UserSettings {
            auto_download_mode: AutoDownloadMode::FlaggedOnly,
            auto_install_mode: AutoInstallMode::All,
            ..UserSettings::default()
        };
        assert_eq!(
            inst_all.decide_auto_install(&rootless, false),
            AutoInstallDecision::InstallRootless
        );
        assert_eq!(
            inst_all.decide_auto_install(&rootless, true),
            AutoInstallDecision::InstallRootless
        );
        assert_eq!(
            inst_all.decide_auto_install(&elevated, false),
            AutoInstallDecision::PromptElevatedGui
        );
        assert_eq!(
            inst_all.decide_auto_install(&elevated, true),
            AutoInstallDecision::NotifyReadyForElevatedInstall
        );
        assert_eq!(
            inst_all.decide_auto_install(&download_only, false),
            AutoInstallDecision::Skip
        );
        assert_eq!(
            inst_all.decide_auto_install(&download_only, true),
            AutoInstallDecision::Skip
        );
    }
}
