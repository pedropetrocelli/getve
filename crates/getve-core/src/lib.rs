//! GetVe core engine: declarative user-configured application tracking,
//! domain-pinned downloading, cryptographic verification, and host-aware installation.

pub mod autostart;
pub mod backup;
pub mod catalog;
pub mod config;
pub mod error;
pub mod host;
pub mod http;
pub mod icons;
pub mod installer;
pub mod notify;
pub mod presets;
pub mod providers;
pub mod service;
pub mod settings;
pub mod storage;
pub mod systemd;
pub mod verifier;
pub mod version;

#[cfg(test)]
pub(crate) mod test_support;

pub use autostart::{
    AUTOSTART_DESKTOP_FILENAME, AutostartSyncOutcome, autostart_entry_path,
    escape_desktop_exec_arg, render_autostart_desktop_entry, resolve_gui_exec_path, sync_autostart,
};
pub use backup::{
    AppLocalPreferences, BackupImportOptions, BackupSettings, FULL_BACKUP_SCHEMA_VERSION,
    FullBackup, FullBackupImportReport, export_full_backup, export_full_backup_json,
    import_full_backup,
};
pub use catalog::{
    CATALOG_SCHEMA_VERSION, CatalogFilter, CatalogRecipeEntry, RecipeCatalogIndex,
    catalog_categories, filter_catalog_recipes, parse_catalog_json,
};
pub use config::{
    AppBundle, AppConfig, CURRENT_SCHEMA_VERSION, ChecksumType, DiscoveryConfig, ExportOptions,
    ForgeKind, PackageConfig, PackageFormat, RESERVED_APP_IDS, SortBy, SourceType,
    VerificationConfig, is_reserved_id,
};
pub use error::{GetVeError, Result};
pub use host::{
    HostCapabilities, InstallCapability, NativePackageManager, TRUSTED_BIN_DIRS,
    resolve_trusted_binary,
};
pub use http::{MAX_ARTIFACT_BYTES, MAX_CHECKSUM_BYTES, MAX_HTML_OR_JSON_BYTES, PinnedHttpClient};
pub use icons::{IconSearchDirs, resolve_app_icon, resolve_app_icon_in};
pub use installer::{
    DownloadArtifact, ElevationMethod, InstallOutcome, InstallPlan, MAX_DECOMPRESSED_TAR_BYTES,
    MAX_RESTORE_POINTS_PER_APP, RollbackOutcome, flatpak_install_args, sanitize_backup_version,
    validate_restore_point_path, validate_safe_download_dir,
};
pub use notify::{
    DbusNotifier, DesktopNotification, NotificationOutcome, Notifier, UpdateNotice,
    UpdateNoticeState, build_update_notification, escape_markup,
};
pub use presets::GitForgeAssetPreset;
pub use providers::{DiscoveryResult, ExpectedChecksum, MAX_RELEASE_NOTES_BYTES, ReleaseCandidate};
pub use service::{
    AppAutomationAction, AppAutomationResult, AppStatus, AppSummary, AutomationExecutionContext,
    AutomationRunReport, CheckReport, GetVeService, TestReport, build_self_bootstrap_config,
    report_has_detected_update,
};
pub use settings::{
    AutoDownloadMode, AutoInstallDecision, AutoInstallMode, CheckInterval,
    DEFAULT_RECIPE_CATALOG_URL, DashboardGroupBy, DashboardSortOrder, ThemePreference,
    UserSettings, validate_catalog_url,
};
pub use storage::{AppState, RestorePoint, StateFile, Storage, XdgPaths};
pub use systemd::{
    CommandOutput, RealSystemctl, SERVICE_UNIT_NAME, SystemctlRunner, TIMER_UNIT_NAME,
    TimerApplyOutcome, TimerStatus, apply_check_interval, disable_timer, enable_timer,
    install_timer, resolve_cli_exec_path, resolve_exec_path, timer_status, uninstall_timer,
};
pub use verifier::VerificationStatus;
