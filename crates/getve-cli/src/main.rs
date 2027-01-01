use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use getve_core::{
    AppAutomationAction, AppConfig, AutomationExecutionContext, BackupImportOptions,
    CURRENT_SCHEMA_VERSION, CatalogFilter, CheckInterval, ChecksumType, DbusNotifier,
    DiscoveryConfig, ElevationMethod, ExportOptions, ForgeKind, GetVeService, InstallCapability,
    NotificationOutcome, PackageConfig, PackageFormat, RealSystemctl, ScanFilter, SortBy,
    SourceType, VerificationConfig, apply_check_interval, disable_timer, enable_timer,
    filter_catalog_recipes, filter_scanned_apps, install_timer, timer_status, uninstall_timer,
};

#[derive(Debug, Parser)]
#[command(
    name = "getve",
    version,
    about = "User-driven Linux application updater (GPL-3.0-or-later)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Add a new tracked application via flags, JSON file, or interactive prompts
    Add(Box<AddArgs>),

    /// Edit an existing tracked application via flags or $EDITOR
    Edit(Box<EditArgs>),

    /// Remove a tracked application configuration
    Remove {
        /// Application ID to remove
        id: String,
        /// Also remove stored check/install state for this app
        #[arg(long)]
        purge_state: bool,
    },

    /// List all tracked applications and their status
    List {
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },

    /// Dry-run source discovery and checksum resolution for an app
    Test {
        /// Application ID to test
        id: String,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },

    /// Check one or all tracked apps for updates
    Check {
        /// Optional single app ID (checks all tracked apps if omitted)
        id: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
        /// Send a desktop notification (org.freedesktop.Notifications) when updates are available
        #[arg(long)]
        notify: bool,
        /// Bypass last_notified_version deduplication and resend notifications (implies --notify)
        #[arg(long)]
        force_notify: bool,
    },

    /// Manage the optional systemd --user background check timer and global check_interval
    Timer {
        #[command(subcommand)]
        action: TimerAction,
    },

    /// Download and verify the latest package for an app without installing
    Download {
        /// Application ID to download
        id: String,
        /// Override destination directory for this download
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },

    /// Download, verify, and install/upgrade an app (always prompts before root elevation)
    Install {
        /// Application ID to install
        id: String,
        /// Download, verify, and display the install plan without executing installation
        #[arg(long)]
        dry_run: bool,
    },

    /// Export one or more app configurations as declarative JSON
    Export {
        /// App IDs to export (exports all tracked apps if omitted)
        ids: Vec<String>,
        /// Write exported JSON to a file instead of stdout
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Strip local paths (download_dir) and default/empty fields for community sharing
        #[arg(long)]
        portable: bool,
    },

    /// Import one or more app configurations from a JSON file (or '-' for stdin)
    Import {
        /// Path to JSON config or bundle file ('-' for stdin)
        file: String,
        /// Overwrite existing apps with matching IDs
        #[arg(long)]
        overwrite: bool,
    },

    /// Browse and import recipes from the configured community catalog (strictly on demand)
    Catalog {
        #[command(subcommand)]
        action: CatalogAction,
    },

    /// Scan installed native packages and user-space AppImages locally (read-only, user-triggered)
    Scan {
        /// Show only apps without a configured system repository (local/foreign/AppImage)
        #[arg(long)]
        unlinked_only: bool,
        /// Show only apps that match a recipe in the community catalog
        #[arg(long)]
        catalog_only: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },

    /// Export or import a full GetVe migration backup (settings, apps, and local preferences)
    Backup {
        #[command(subcommand)]
        action: BackupAction,
    },

    /// Roll back a user-space AppImage or tarball app to its most recent restore point
    Rollback {
        /// Application ID to roll back
        id: String,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum BackupAction {
    /// Export full GetVe backup (settings, apps, local preferences) to a JSON file
    Export {
        /// Destination backup JSON file path
        file: PathBuf,
    },

    /// Restore full GetVe backup from a JSON file (validates HTTPS URLs and sanitizes missing paths)
    Import {
        /// Source backup JSON file path
        file: PathBuf,
        /// Skip syncing systemd user timer and desktop autostart after restore
        #[arg(long)]
        no_sync: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum CatalogAction {
    /// Fetch the configured recipe catalog on demand and search/filter locally
    Search {
        /// Optional search query matching id, name, description, category, tags, or format
        query: Option<String>,
        /// Filter by package format
        #[arg(long, value_enum)]
        format: Option<CliPackageFormat>,
        /// Filter by category
        #[arg(long)]
        category: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },

    /// Fetch the configured recipe catalog on demand and import one or more recipes by ID
    Import {
        /// Recipe IDs to import from the catalog
        #[arg(required = true)]
        ids: Vec<String>,
        /// Overwrite existing apps with matching IDs
        #[arg(long)]
        overwrite: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliCheckInterval {
    #[value(name = "manual")]
    Manual,
    #[value(name = "1h")]
    Hours1,
    #[value(name = "2h")]
    Hours2,
    #[value(name = "3h")]
    Hours3,
    #[value(name = "6h")]
    Hours6,
    #[value(name = "12h")]
    Hours12,
    #[value(name = "24h")]
    Hours24,
    #[value(name = "48h")]
    Hours48,
    #[value(name = "72h")]
    Hours72,
}

impl From<CliCheckInterval> for CheckInterval {
    fn from(v: CliCheckInterval) -> Self {
        match v {
            CliCheckInterval::Manual => Self::Manual,
            CliCheckInterval::Hours1 => Self::Hours1,
            CliCheckInterval::Hours2 => Self::Hours2,
            CliCheckInterval::Hours3 => Self::Hours3,
            CliCheckInterval::Hours6 => Self::Hours6,
            CliCheckInterval::Hours12 => Self::Hours12,
            CliCheckInterval::Hours24 => Self::Hours24,
            CliCheckInterval::Hours48 => Self::Hours48,
            CliCheckInterval::Hours72 => Self::Hours72,
        }
    }
}

#[derive(Debug, Subcommand)]
enum TimerAction {
    /// Install getve-check.{service,timer} into $XDG_CONFIG_HOME/systemd/user
    Install {
        /// Check interval preset (defaults to settings.json or 24h)
        #[arg(long, value_enum)]
        interval: Option<CliCheckInterval>,
        /// Explicit path to the getve binary (defaults to $APPIMAGE, then current executable)
        #[arg(long)]
        exec_path: Option<PathBuf>,
        /// Enable and start the timer immediately after installing
        #[arg(long)]
        enable: bool,
        /// Write unit files and settings without calling systemctl --user
        #[arg(long)]
        no_reload: bool,
    },

    /// Update the global check_interval in settings.json and sync systemd --user timer
    SetInterval {
        /// Interval preset (manual disables/stops the timer)
        #[arg(value_enum)]
        interval: CliCheckInterval,
        /// Explicit path to the getve binary (defaults to $APPIMAGE, then current executable)
        #[arg(long)]
        exec_path: Option<PathBuf>,
        /// Write unit files and settings without calling systemctl --user
        #[arg(long)]
        no_reload: bool,
    },

    /// Enable and start the installed getve-check.timer unit
    Enable,

    /// Disable and stop getve-check.timer and set check_interval to manual
    Disable,

    /// Stop, disable, and remove getve-check.{service,timer} user units
    Uninstall {
        /// Remove unit files and update settings without calling systemctl --user
        #[arg(long)]
        no_reload: bool,
    },

    /// Show configured check_interval, unit paths, and systemd timer status
    Status {
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliSourceType {
    GitForge,
    JsonManifest,
    HtmlPage,
    DirectUrl,
    AptRepo,
}

impl From<CliSourceType> for SourceType {
    fn from(v: CliSourceType) -> Self {
        match v {
            CliSourceType::GitForge => Self::GitForge,
            CliSourceType::JsonManifest => Self::JsonManifest,
            CliSourceType::HtmlPage => Self::HtmlPage,
            CliSourceType::DirectUrl => Self::DirectUrl,
            CliSourceType::AptRepo => Self::AptRepo,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliForgeKind {
    Github,
    Gitlab,
    Gitea,
    Forgejo,
    Codeberg,
}

impl From<CliForgeKind> for ForgeKind {
    fn from(v: CliForgeKind) -> Self {
        match v {
            CliForgeKind::Github => Self::Github,
            CliForgeKind::Gitlab => Self::Gitlab,
            CliForgeKind::Gitea => Self::Gitea,
            CliForgeKind::Forgejo => Self::Forgejo,
            CliForgeKind::Codeberg => Self::Codeberg,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliSortBy {
    SemverDesc,
    PageOrder,
    LexicographicalDesc,
}

impl From<CliSortBy> for SortBy {
    fn from(v: CliSortBy) -> Self {
        match v {
            CliSortBy::SemverDesc => Self::SemverDesc,
            CliSortBy::PageOrder => Self::PageOrder,
            CliSortBy::LexicographicalDesc => Self::LexicographicalDesc,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliChecksumType {
    None,
    Sha256,
    Sha512,
}

impl From<CliChecksumType> for ChecksumType {
    fn from(v: CliChecksumType) -> Self {
        match v {
            CliChecksumType::None => Self::None,
            CliChecksumType::Sha256 => Self::Sha256,
            CliChecksumType::Sha512 => Self::Sha512,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliPackageFormat {
    Rpm,
    Deb,
    ArchPkg,
    Appimage,
    Flatpak,
    Tarball,
    Binary,
}

impl From<CliPackageFormat> for PackageFormat {
    fn from(v: CliPackageFormat) -> Self {
        match v {
            CliPackageFormat::Rpm => Self::Rpm,
            CliPackageFormat::Deb => Self::Deb,
            CliPackageFormat::ArchPkg => Self::ArchPkg,
            CliPackageFormat::Appimage => Self::Appimage,
            CliPackageFormat::Flatpak => Self::Flatpak,
            CliPackageFormat::Tarball => Self::Tarball,
            CliPackageFormat::Binary => Self::Binary,
        }
    }
}

#[derive(Debug, Args)]
struct AddArgs {
    /// Import directly from a JSON config file
    #[arg(long)]
    from_file: Option<PathBuf>,

    /// Unique slug ID (auto-generated from name if omitted)
    #[arg(long)]
    id: Option<String>,

    /// Display name
    #[arg(long)]
    name: Option<String>,

    /// Source provider type
    #[arg(long, value_enum)]
    source_type: Option<CliSourceType>,

    /// Upstream URL
    #[arg(long)]
    url: Option<String>,

    /// Package format
    #[arg(long, value_enum)]
    format: Option<CliPackageFormat>,

    /// Git forge kind (auto-detected when possible)
    #[arg(long, value_enum)]
    forge_kind: Option<CliForgeKind>,

    /// Include prereleases for git_forge
    #[arg(long)]
    include_prereleases: bool,

    /// Asset filename regex (git_forge)
    #[arg(long)]
    asset_regex: Option<String>,

    /// CSS selector for download links (html_page)
    #[arg(long)]
    link_css: Option<String>,

    /// Regex filtering matched hrefs (html_page / direct_url)
    #[arg(long)]
    link_regex: Option<String>,

    /// CSS selector for version text (html_page)
    #[arg(long)]
    version_css: Option<String>,

    /// Regex extracting version string
    #[arg(long)]
    version_regex: Option<String>,

    /// Capture group index for version extraction (default: 1)
    #[arg(long, default_value_t = 1)]
    version_capture_group: usize,

    /// JSONPath for version (json_manifest)
    #[arg(long)]
    version_jsonpath: Option<String>,

    /// JSONPath for download URL (json_manifest)
    #[arg(long)]
    download_url_jsonpath: Option<String>,

    /// Declarative filter expression for JSON arrays (json_manifest)
    #[arg(long)]
    json_filter: Option<String>,

    /// Optional JSONPath for release notes text (json_manifest)
    #[arg(long)]
    release_notes_jsonpath: Option<String>,

    /// Exact Debian Package: stanza name to match (apt_repo)
    #[arg(long)]
    apt_package_name: Option<String>,

    /// Optional Debian Architecture: filter (e.g. amd64, arm64, all) for apt_repo
    #[arg(long)]
    apt_architecture: Option<String>,

    /// Candidate sort order
    #[arg(long, value_enum, default_value_t = CliSortBy::SemverDesc)]
    sort_by: CliSortBy,

    /// Allowed hostname(s) for domain pinning (repeatable)
    #[arg(long = "allowed-domain")]
    allowed_domains: Vec<String>,

    /// Checksum algorithm
    #[arg(long, value_enum, default_value_t = CliChecksumType::None)]
    checksum_type: CliChecksumType,

    /// JSONPath for inline checksum (json_manifest)
    #[arg(long)]
    checksum_jsonpath: Option<String>,

    /// Checksum URL template (e.g. '{download_url}.sha256')
    #[arg(long)]
    checksum_url_template: Option<String>,

    /// Regex extracting checksum from payload
    #[arg(long)]
    checksum_regex: Option<String>,

    /// Optional OpenPGP public key URL (stored in schema for future GPG verification)
    #[arg(long)]
    gpg_key_url: Option<String>,

    /// Custom HTTP header in 'Name: Value' format (repeatable)
    #[arg(long = "header")]
    headers: Vec<String>,

    /// Disallow following HTTP redirects
    #[arg(long)]
    no_follow_redirects: bool,

    /// Optional native package name for querying installed version
    #[arg(long)]
    installed_pkg: Option<String>,

    /// Track and download only; never allow installation
    #[arg(long)]
    track_only: bool,

    /// Optional custom download directory
    #[arg(long)]
    download_dir: Option<PathBuf>,

    /// Overwrite an existing app with the same ID
    #[arg(long)]
    overwrite: bool,
}

#[derive(Debug, Args)]
struct EditArgs {
    /// Application ID to edit
    id: String,

    #[arg(long)]
    name: Option<String>,

    #[arg(long)]
    url: Option<String>,

    #[arg(long)]
    asset_regex: Option<String>,

    #[arg(long)]
    link_css: Option<String>,

    #[arg(long)]
    link_regex: Option<String>,

    #[arg(long)]
    version_regex: Option<String>,

    #[arg(long)]
    apt_package_name: Option<String>,

    #[arg(long)]
    apt_architecture: Option<String>,

    #[arg(long, value_enum)]
    checksum_type: Option<CliChecksumType>,

    #[arg(long)]
    checksum_url_template: Option<String>,

    #[arg(long = "allowed-domain")]
    allowed_domains: Vec<String>,

    #[arg(long)]
    installed_pkg: Option<String>,

    #[arg(long)]
    track_only: Option<bool>,
}

impl EditArgs {
    fn has_flag_updates(&self) -> bool {
        self.name.is_some()
            || self.url.is_some()
            || self.asset_regex.is_some()
            || self.link_css.is_some()
            || self.link_regex.is_some()
            || self.version_regex.is_some()
            || self.apt_package_name.is_some()
            || self.apt_architecture.is_some()
            || self.checksum_type.is_some()
            || self.checksum_url_template.is_some()
            || !self.allowed_domains.is_empty()
            || self.installed_pkg.is_some()
            || self.track_only.is_some()
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let service = GetVeService::from_env()?;

    match cli.command {
        Commands::Add(args) => cmd_add(&service, *args),
        Commands::Edit(args) => cmd_edit(&service, *args),
        Commands::Remove { id, purge_state } => {
            service.remove_app(&id, purge_state)?;
            println!("Removed app '{id}'.");
            Ok(())
        }
        Commands::List { json } => {
            let _ = service.ensure_self_bootstrapped();
            cmd_list(&service, json)
        }
        Commands::Test { id, json } => cmd_test(&service, &id, json).await,
        Commands::Check {
            id,
            json,
            notify,
            force_notify,
        } => cmd_check(&service, id.as_deref(), json, notify, force_notify).await,
        Commands::Timer { action } => cmd_timer(&service, action),
        Commands::Download { id, output, json } => {
            cmd_download(&service, &id, output.as_deref(), json).await
        }
        Commands::Install { id, dry_run } => cmd_install(&service, &id, dry_run).await,
        Commands::Export {
            ids,
            output,
            portable,
        } => cmd_export(&service, &ids, output.as_deref(), portable),
        Commands::Import { file, overwrite } => cmd_import(&service, &file, overwrite),
        Commands::Catalog { action } => cmd_catalog(&service, action).await,
        Commands::Scan {
            unlinked_only,
            catalog_only,
            json,
        } => cmd_scan(&service, unlinked_only, catalog_only, json).await,
        Commands::Backup { action } => cmd_backup(&service, action),
        Commands::Rollback { id, json } => cmd_rollback(&service, &id, json),
    }
}

fn cmd_add(service: &GetVeService, args: AddArgs) -> Result<()> {
    if let Some(path) = args.from_file {
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("failed to read '{}'", path.display()))?;
        let imported = service.import_json(&raw, args.overwrite)?;
        for app in imported {
            println!(
                "Added '{}' (id: {}, format: {}, allowed_domains: [{}])",
                app.name,
                app.id,
                app.package.format,
                app.verification.allowed_domains.join(", ")
            );
        }
        return Ok(());
    }

    let app = if args.name.is_none() && args.url.is_none() {
        prompt_new_app()?
    } else {
        let name = args.name.context(
            "--name is required (or run `getve add` without flags for interactive mode)",
        )?;
        let source_type: SourceType = args
            .source_type
            .context("--source-type is required")?
            .into();
        let source_url = args.url.context("--url is required")?;
        let format: PackageFormat = args.format.context("--format is required")?.into();
        let custom_headers = parse_headers(&args.headers)?;

        AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: args.id.unwrap_or_default(),
            name,
            source_type,
            source_url,
            custom_headers,
            follow_redirects: !args.no_follow_redirects,
            discovery: DiscoveryConfig {
                forge_kind: args.forge_kind.map(Into::into),
                include_prereleases: args.include_prereleases,
                asset_regex: args.asset_regex,
                link_css_selector: args.link_css,
                link_regex: args.link_regex,
                version_css_selector: args.version_css,
                version_regex: args.version_regex,
                version_capture_group: args.version_capture_group,
                version_jsonpath: args.version_jsonpath,
                download_url_jsonpath: args.download_url_jsonpath,
                json_filter: args.json_filter,
                release_notes_jsonpath: args.release_notes_jsonpath,
                apt_package_name: args.apt_package_name,
                apt_architecture: args.apt_architecture,
                sort_by: args.sort_by.into(),
            },
            verification: VerificationConfig {
                allowed_domains: args.allowed_domains,
                checksum_type: args.checksum_type.into(),
                checksum_jsonpath: args.checksum_jsonpath,
                checksum_url_template: args.checksum_url_template,
                checksum_regex: args.checksum_regex,
                gpg_key_url: args.gpg_key_url,
            },
            package: PackageConfig {
                format,
                installed_package_name: args.installed_pkg,
                track_only: args.track_only,
                download_dir: args.download_dir,
            },
        }
    };

    let saved = service.add_app(app, args.overwrite)?;
    let cap = service.host().capability_for(&saved.package);
    println!("Added '{}' (id: {})", saved.name, saved.id);
    println!("  Format:          {} ({})", saved.package.format, cap);
    println!(
        "  Allowed domains: {}",
        saved.verification.allowed_domains.join(", ")
    );
    println!("Run `getve test {}` to verify extraction.", saved.id);
    Ok(())
}

fn cmd_edit(service: &GetVeService, args: EditArgs) -> Result<()> {
    let mut app = service.get_app(&args.id)?;
    if args.has_flag_updates() {
        if let Some(name) = args.name {
            app.name = name;
        }
        if let Some(url) = args.url {
            app.source_url = url;
        }
        if let Some(v) = args.asset_regex {
            app.discovery.asset_regex = Some(v);
        }
        if let Some(v) = args.link_css {
            app.discovery.link_css_selector = Some(v);
        }
        if let Some(v) = args.link_regex {
            app.discovery.link_regex = Some(v);
        }
        if let Some(v) = args.version_regex {
            app.discovery.version_regex = Some(v);
        }
        if let Some(v) = args.apt_package_name {
            app.discovery.apt_package_name = Some(v);
        }
        if let Some(v) = args.apt_architecture {
            app.discovery.apt_architecture = Some(v);
        }
        if let Some(v) = args.checksum_type {
            app.verification.checksum_type = v.into();
        }
        if let Some(v) = args.checksum_url_template {
            app.verification.checksum_url_template = Some(v);
        }
        if !args.allowed_domains.is_empty() {
            app.verification.allowed_domains = args.allowed_domains;
        }
        if let Some(v) = args.installed_pkg {
            app.package.installed_package_name = Some(v);
        }
        if let Some(v) = args.track_only {
            app.package.track_only = v;
        }
        service.add_app(app, true)?;
        println!("Updated app '{}'.", args.id);
        return Ok(());
    }

    // Interactive $EDITOR workflow with validation before saving.
    let editor = env::var("VISUAL")
        .or_else(|_| env::var("EDITOR"))
        .unwrap_or_else(|_| "vi".to_string());
    let tmp_path = env::temp_dir().join(format!("getve-edit-{}.json", app.id));
    fs::write(&tmp_path, serde_json::to_string_pretty(&app)?)?;

    let status = Command::new(&editor)
        .arg(&tmp_path)
        .status()
        .with_context(|| format!("failed to launch editor '{editor}'"))?;
    if !status.success() {
        let _ = fs::remove_file(&tmp_path);
        bail!("editor exited with non-zero status; changes discarded");
    }

    let updated_raw = fs::read_to_string(&tmp_path)?;
    let _ = fs::remove_file(&tmp_path);
    let mut updated: AppConfig =
        serde_json::from_str(&updated_raw).context("edited JSON is invalid")?;
    if updated.id != args.id {
        bail!(
            "cannot change app id from '{}' to '{}' during edit",
            args.id,
            updated.id
        );
    }
    updated.normalize_and_validate()?;
    service.add_app(updated, true)?;
    println!("Updated app '{}'.", args.id);
    Ok(())
}

fn cmd_list(service: &GetVeService, json: bool) -> Result<()> {
    let summaries = service.list_summaries()?;
    if json {
        println!("{}", serde_json::to_string_pretty(&summaries)?);
        return Ok(());
    }
    if summaries.is_empty() {
        println!("No tracked apps yet. Use `getve add` or `getve import <file.json>`.");
        return Ok(());
    }

    println!("Host: {}", service.host().distro_name);
    println!(
        "{:<24} {:<24} {:<9} {:<22} {:<12} {:<12} STATUS",
        "ID", "NAME", "FORMAT", "CAPABILITY", "INSTALLED", "LATEST"
    );
    println!("{}", "-".repeat(120));
    for s in summaries {
        println!(
            "{:<24} {:<24} {:<9} {:<22} {:<12} {:<12} {}",
            truncate(&s.id, 24),
            truncate(&s.name, 24),
            s.format,
            truncate(&s.capability.to_string(), 22),
            truncate(s.installed_version.as_deref().unwrap_or("-"), 12),
            truncate(s.latest_version.as_deref().unwrap_or("-"), 12),
            s.status,
        );
    }
    Ok(())
}

async fn cmd_test(service: &GetVeService, id: &str, json: bool) -> Result<()> {
    let report = service.test_app(id).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!("Test Extraction: {} ({})", report.app_name, report.app_id);
    println!(
        "  Selected Version:   {}",
        report.discovery.selected.version
    );
    println!(
        "  Download URL:       {}",
        report.discovery.selected.download_url
    );
    if let Some(fname) = &report.discovery.selected.filename {
        println!("  Filename:           {fname}");
    }
    println!(
        "  Candidates Checked: {}",
        report.discovery.candidates_evaluated
    );
    println!("  Host Capability:    {}", report.capability);
    println!(
        "  Installed Version:  {}",
        report
            .installed_version
            .as_deref()
            .unwrap_or("(not installed)")
    );
    println!("  Update Available:   {}", report.update_available);

    if let Some(digest) = &report.expected_checksum_digest {
        println!("  Expected Checksum:  {digest}");
    } else if let Some(err) = &report.checksum_preview_error {
        println!("  Checksum Warning:   {err}");
    } else {
        println!("  Expected Checksum:  (not configured)");
    }

    if let Some(notes) = &report.discovery.selected.release_notes {
        println!("  Release Notes:      captured ({} bytes)", notes.len());
    }
    if !report.discovery.redirect_trace.is_empty() {
        println!("  Redirect Trace:");
        for hop in &report.discovery.redirect_trace {
            println!("    -> {hop}");
        }
    }
    for note in &report.discovery.notes {
        println!("  Note: {note}");
    }
    Ok(())
}

async fn cmd_check(
    service: &GetVeService,
    id: Option<&str>,
    json: bool,
    notify: bool,
    force_notify: bool,
) -> Result<()> {
    let should_notify = notify || force_notify;
    let reports = match id {
        Some(single) => vec![service.check_app(single).await?],
        None => service.check_all().await?,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&reports)?);
    } else if reports.is_empty() {
        println!("No tracked apps to check.");
    } else {
        println!(
            "{:<24} {:<14} {:<14} {:<22} STATUS",
            "ID", "INSTALLED", "LATEST", "CAPABILITY"
        );
        println!("{}", "-".repeat(96));
        for r in &reports {
            let status_col = match &r.error {
                Some(err) => format!("Error: {err}"),
                None => r.status.to_string(),
            };
            println!(
                "{:<24} {:<14} {:<14} {:<22} {}",
                truncate(&r.app_id, 24),
                truncate(r.installed_version.as_deref().unwrap_or("-"), 14),
                truncate(r.latest_version.as_deref().unwrap_or("-"), 14),
                truncate(&r.capability.to_string(), 22),
                status_col
            );
        }
    }

    let automation = service
        .run_update_automation(&reports, AutomationExecutionContext::Headless)
        .await?;

    if !json && !automation.results.is_empty() {
        println!("Automation:");
        for r in &automation.results {
            match &r.action {
                AppAutomationAction::Downloaded {
                    version,
                    file_path,
                    verification,
                } => {
                    println!(
                        "  - {} v{}: downloaded & verified ({}) -> {}",
                        r.app_id,
                        version,
                        verification,
                        file_path.display()
                    );
                }
                AppAutomationAction::AutoInstalled { version, .. } => {
                    println!("  - {} v{}: auto-installed (rootless)", r.app_id, version);
                }
                AppAutomationAction::ReadyForElevatedInstall {
                    version,
                    file_path,
                    verification,
                } => {
                    println!(
                        "  - {} v{}: verified update ready to install ({}) -> {} (run `getve install {}`)",
                        r.app_id,
                        version,
                        verification,
                        file_path.display(),
                        r.app_id
                    );
                }
                AppAutomationAction::Failed { stage, error } => {
                    eprintln!("  - {} ({stage} failed): {error}", r.app_id);
                }
            }
        }
    }

    if should_notify {
        match service
            .notify_updates_with_automation(
                &reports,
                Some(&automation),
                force_notify,
                &DbusNotifier,
            )
            .await
        {
            NotificationOutcome::Sent { notified_apps, .. } => {
                if !json {
                    println!(
                        "Sent desktop notification for {} update(s).",
                        notified_apps.len()
                    );
                }
            }
            NotificationOutcome::NothingToNotify {
                skipped_already_notified,
            } => {
                if !json && skipped_already_notified > 0 {
                    println!(
                        "No new updates to notify ({skipped_already_notified} already notified; use --force-notify to resend)."
                    );
                }
            }
            NotificationOutcome::Failed { error, .. } => {
                eprintln!("Warning: failed to send desktop notification: {error}");
            }
        }
    }

    Ok(())
}

fn cmd_timer(service: &GetVeService, action: TimerAction) -> Result<()> {
    let runner = RealSystemctl;
    match action {
        TimerAction::Install {
            interval,
            exec_path,
            enable,
            no_reload,
        } => {
            let chosen = match interval {
                Some(v) => v.into(),
                None => {
                    let configured = service.get_settings()?.check_interval;
                    if configured == CheckInterval::Manual {
                        CheckInterval::Hours24
                    } else {
                        configured
                    }
                }
            };
            let outcome = install_timer(
                service.storage(),
                chosen,
                exec_path.as_deref(),
                enable,
                !no_reload,
                &runner,
            )?;
            println!("Installed systemd user timer units:");
            println!("  Service:  {}", outcome.service_path.display());
            println!("  Timer:    {}", outcome.timer_path.display());
            if let Some(exec) = outcome.exec_path {
                println!("  ExecPath: {}", exec.display());
            }
            println!("  Interval: {}", outcome.interval);
            for note in outcome.notes {
                println!("  Note:     {note}");
            }
        }
        TimerAction::SetInterval {
            interval,
            exec_path,
            no_reload,
        } => {
            let outcome = apply_check_interval(
                service.storage(),
                interval.into(),
                exec_path.as_deref(),
                !no_reload,
                &runner,
            )?;
            println!("Updated check_interval to '{}'.", outcome.interval);
            for note in outcome.notes {
                println!("  Note: {note}");
            }
        }
        TimerAction::Enable => {
            enable_timer(service.storage(), &runner)?;
            println!("Enabled and started getve-check.timer.");
        }
        TimerAction::Disable => {
            disable_timer(service.storage(), &runner)?;
            println!("Disabled getve-check.timer and set check_interval to 'manual'.");
        }
        TimerAction::Uninstall { no_reload } => {
            uninstall_timer(service.storage(), !no_reload, &runner)?;
            println!("Uninstalled getve-check user units and set check_interval to 'manual'.");
        }
        TimerAction::Status { json } => {
            let status = timer_status(service.storage(), &runner)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                println!("Configured interval: {}", status.configured_interval);
                println!("Units installed:     {}", status.units_installed);
                println!("Service unit:        {}", status.service_path.display());
                println!("Timer unit:          {}", status.timer_path.display());
                if let Some(exec) = status.exec_start {
                    println!("ExecStart:           {exec}");
                }
                if status.systemctl_available {
                    println!(
                        "Enabled state:       {}",
                        status.enabled_state.as_deref().unwrap_or("unknown")
                    );
                    println!(
                        "Active state:        {}",
                        status.active_state.as_deref().unwrap_or("unknown")
                    );
                    if let Some(next) = status.next_trigger {
                        println!("Next trigger:        {next}");
                    }
                } else {
                    println!("systemctl --user:    unavailable");
                }
            }
        }
    }
    Ok(())
}

async fn cmd_download(
    service: &GetVeService,
    id: &str,
    output: Option<&std::path::Path>,
    json: bool,
) -> Result<()> {
    let artifact = service.download_app(id, output).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&artifact)?);
        return Ok(());
    }
    println!("Downloaded '{}' version {}", id, artifact.version);
    println!("  URL:          {}", artifact.download_url);
    println!("  Saved to:     {}", artifact.file_path.display());
    println!("  Size:         {} bytes", artifact.bytes_written);
    println!("  Verification: {}", artifact.verification);
    Ok(())
}

async fn cmd_install(service: &GetVeService, id: &str, dry_run: bool) -> Result<()> {
    let plan = match service.prepare_install(id, ElevationMethod::Sudo).await {
        Ok(plan) => plan,
        Err(err @ getve_core::GetVeError::UnsupportedInstallFormat { .. })
        | Err(err @ getve_core::GetVeError::TrackOnlyApp(_)) => {
            bail!("{err}. Use `getve download {id}` instead.");
        }
        Err(err) => return Err(err.into()),
    };

    println!("=== Installation Plan ===");
    println!("  App:          {} ({})", plan.app_name, plan.app_id);
    println!("  Format:       {} [{}]", plan.format, plan.capability);
    println!(
        "  Version:      {} -> {}",
        plan.current_version.as_deref().unwrap_or("(not installed)"),
        plan.new_version
    );
    println!("  Download URL: {}", plan.download_url);
    println!("  Local File:   {}", plan.local_file.display());
    println!("  Checksum:     {}", plan.verification);
    if let Some(cmd) = &plan.elevation_command {
        println!("  Command:      {}", cmd.join(" "));
    } else if let Some(cmd) = &plan.rootless_command {
        println!("  Command:      {}", cmd.join(" "));
    } else if !plan.target_paths.is_empty() {
        println!("  Targets:");
        for p in &plan.target_paths {
            println!("    - {}", p.display());
        }
        if let Some(preserved) = &plan.preserved_desktop_entry {
            println!(
                "  Desktop:      preserving existing entry {}",
                preserved.display()
            );
        }
    }

    if dry_run {
        println!("Dry run complete; no changes were made.");
        return Ok(());
    }

    // Mandatory interactive confirmation before any root elevation (Strict Invariant #4)
    // and before rootless .flatpak bundle installation.
    let requires_elevation = matches!(
        plan.capability,
        InstallCapability::InstallableRequiresElevation { .. }
    );
    if requires_elevation || plan.format == PackageFormat::Flatpak {
        let prompt = if requires_elevation {
            "Proceed with elevated installation? [y/N]: "
        } else {
            "Proceed with rootless Flatpak bundle installation? [y/N]: "
        };
        print!("{prompt}");
        io::stdout().flush()?;
        let mut answer = String::new();
        io::stdin().lock().read_line(&mut answer)?;
        let normalized = answer.trim().to_ascii_lowercase();
        if normalized != "y" && normalized != "yes" {
            println!("Installation cancelled by user.");
            return Ok(());
        }
    }

    let outcome = service.commit_install(&plan)?;
    println!(
        "Installed '{}' version {}.",
        plan.app_id, outcome.installed_version
    );
    for note in outcome.notes {
        println!("  - {note}");
    }
    Ok(())
}

fn cmd_export(
    service: &GetVeService,
    ids: &[String],
    output: Option<&std::path::Path>,
    portable: bool,
) -> Result<()> {
    let exported = service.export_json_with_options(ids, ExportOptions { portable })?;
    if let Some(path) = output {
        fs::write(path, &exported)
            .with_context(|| format!("failed to write '{}'", path.display()))?;
        println!("Exported configuration to {}", path.display());
    } else {
        println!("{exported}");
    }
    Ok(())
}

fn cmd_import(service: &GetVeService, file: &str, overwrite: bool) -> Result<()> {
    let raw = if file == "-" {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        buf
    } else {
        fs::read_to_string(file).with_context(|| format!("failed to read '{file}'"))?
    };

    let apps = service.import_json(&raw, overwrite)?;
    println!("Imported {} app(s):", apps.len());
    for app in apps {
        println!(
            "  - {} (id: {}, format: {}, allowed_domains: [{}])",
            app.name,
            app.id,
            app.package.format,
            app.verification.allowed_domains.join(", ")
        );
    }
    Ok(())
}

async fn cmd_catalog(service: &GetVeService, action: CatalogAction) -> Result<()> {
    match action {
        CatalogAction::Search {
            query,
            format,
            category,
            json,
        } => {
            let index = service.fetch_recipe_catalog().await?;
            let filter = CatalogFilter {
                query: query.unwrap_or_default(),
                category,
                format: format.map(Into::into),
            };
            let matches = filter_catalog_recipes(&index.recipes, &filter);
            let tracked_ids: std::collections::HashSet<String> = service
                .storage()
                .list_apps()?
                .into_iter()
                .map(|a| a.id)
                .collect();

            if json {
                let items: Vec<serde_json::Value> = matches
                    .iter()
                    .map(|entry| {
                        let cap = service.host().capability_for(&entry.app.package);
                        let installable = !matches!(cap, InstallCapability::DownloadOnly { .. });
                        serde_json::json!({
                            "id": entry.id,
                            "name": entry.name,
                            "description": entry.description,
                            "category": entry.category,
                            "tags": entry.tags,
                            "homepage": entry.homepage,
                            "source_url": entry.app.source_url,
                            "format": entry.app.package.format,
                            "capability": cap,
                            "installable": installable,
                            "already_tracked": tracked_ids.contains(&entry.id),
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&items)?);
                return Ok(());
            }

            if matches.is_empty() {
                println!("No recipes matched your search criteria.");
                return Ok(());
            }

            println!(
                "Catalog generated at: {} ({} match(es) of {})",
                index.generated_at,
                matches.len(),
                index.recipes.len()
            );
            println!(
                "{:<22} {:<24} {:<10} {:<16} {:<10} DESCRIPTION",
                "ID", "NAME", "FORMAT", "COMPATIBILITY", "TRACKED"
            );
            println!("{}", "-".repeat(118));
            for entry in matches {
                let cap = service.host().capability_for(&entry.app.package);
                let compat = match cap {
                    InstallCapability::InstallableRootless
                    | InstallCapability::InstallableRequiresElevation { .. } => "Installable",
                    InstallCapability::DownloadOnly { .. } => "Download Only",
                };
                let tracked = if tracked_ids.contains(&entry.id) {
                    "yes"
                } else {
                    "no"
                };
                println!(
                    "{:<22} {:<24} {:<10} {:<16} {:<10} {}",
                    truncate(&entry.id, 22),
                    truncate(&entry.name, 24),
                    entry.app.package.format,
                    compat,
                    tracked,
                    truncate(&entry.description, 44)
                );
            }
        }
        CatalogAction::Import {
            ids,
            overwrite,
            json,
        } => {
            let index = service.fetch_recipe_catalog().await?;
            let mut selected = Vec::with_capacity(ids.len());
            let mut missing = Vec::new();
            for req_id in &ids {
                if let Some(entry) = index.recipes.iter().find(|r| r.id == *req_id) {
                    selected.push(entry.app.clone());
                } else {
                    missing.push(req_id.clone());
                }
            }
            if !missing.is_empty() {
                bail!("recipe ID(s) not found in catalog: {}", missing.join(", "));
            }

            let imported = service.import_catalog_recipes(&selected, overwrite)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&imported)?);
                return Ok(());
            }
            println!("Imported {} recipe(s) from catalog:", imported.len());
            for app in imported {
                println!(
                    "  - {} (id: {}, format: {}, allowed_domains: [{}])",
                    app.name,
                    app.id,
                    app.package.format,
                    app.verification.allowed_domains.join(", ")
                );
                println!("    Run `getve test {}` to verify extraction.", app.id);
            }
        }
    }
    Ok(())
}

async fn cmd_scan(
    service: &GetVeService,
    unlinked_only: bool,
    catalog_only: bool,
    json: bool,
) -> Result<()> {
    let catalog = match service.fetch_recipe_catalog().await {
        Ok(index) => Some(index),
        Err(err) if catalog_only => return Err(err.into()),
        Err(err) => {
            if !json {
                eprintln!(
                    "Note: recipe catalog unavailable ({err}); showing local scan without catalog matches."
                );
            }
            None
        }
    };

    let scanned = service.scan_installed_apps(catalog.as_ref())?;
    let filtered = filter_scanned_apps(
        &scanned,
        &ScanFilter {
            unlinked_only,
            catalog_only,
        },
    );

    if json {
        println!("{}", serde_json::to_string_pretty(&filtered)?);
        return Ok(());
    }

    let matched_count = filtered
        .iter()
        .filter(|app| app.matched_recipe_id.is_some())
        .count();

    println!(
        "Host: {} · Scanned {} app(s), showing {} ({} catalog match(es))",
        service.host().distro_name,
        scanned.len(),
        filtered.len(),
        matched_count
    );

    if filtered.is_empty() {
        println!("No installed apps matched the requested filters.");
        return Ok(());
    }

    println!(
        "{:<24} {:<24} {:<14} {:<9} {:<26} CATALOG RECIPE",
        "NAME", "PACKAGE", "VERSION", "FORMAT", "REPO STATUS"
    );
    println!("{}", "-".repeat(126));
    for app in &filtered {
        let repo_status = if app.has_system_repo {
            format!("System ({})", app.source_origin)
        } else {
            format!("Local ({})", app.source_origin)
        };
        let recipe_col = match (&app.matched_recipe_id, app.already_tracked) {
            (Some(id), true) => format!("{id} [tracked]"),
            (Some(id), false) => id.clone(),
            (None, true) => "- [tracked]".to_string(),
            (None, false) => "-".to_string(),
        };
        let version = if app.version.is_empty() {
            "-"
        } else {
            app.version.as_str()
        };
        println!(
            "{:<24} {:<24} {:<14} {:<9} {:<26} {}",
            truncate(&app.name, 24),
            truncate(&app.package_name, 24),
            truncate(version, 14),
            app.format,
            truncate(&repo_status, 26),
            recipe_col
        );
    }

    let importable_count = filtered
        .iter()
        .filter(|app| app.matched_recipe_id.is_some() && !app.already_tracked)
        .count();
    if importable_count > 0 {
        println!(
            "\nTip: Run `getve catalog import <recipe-id>` to track any matched app ({importable_count} untracked match(es))."
        );
    }

    Ok(())
}

fn cmd_backup(service: &GetVeService, action: BackupAction) -> Result<()> {
    match action {
        BackupAction::Export { file } => {
            let json = service.export_full_backup_json()?;
            if let Some(parent) = file.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).with_context(|| {
                    format!("failed to create directory '{}'", parent.display())
                })?;
            }
            fs::write(&file, json.as_bytes())
                .with_context(|| format!("failed to write backup file '{}'", file.display()))?;
            println!("Exported full GetVe backup to {}", file.display());
        }
        BackupAction::Import {
            file,
            no_sync,
            json,
        } => {
            let raw = fs::read_to_string(&file)
                .with_context(|| format!("failed to read backup file '{}'", file.display()))?;
            let opts = BackupImportOptions {
                sync_systemd: !no_sync,
                sync_autostart: !no_sync,
                ..BackupImportOptions::default()
            };
            let report = service.import_full_backup(&raw, &opts)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(());
            }
            println!(
                "Restored full backup from {} ({} app(s) imported).",
                file.display(),
                report.apps_imported
            );
            if !report.sanitized_download_dirs.is_empty() {
                println!(
                    "  Sanitized download_dir for: {}",
                    report.sanitized_download_dirs.join(", ")
                );
            }
            for note in report.notes {
                println!("  - {note}");
            }
        }
    }
    Ok(())
}

fn cmd_rollback(service: &GetVeService, id: &str, json: bool) -> Result<()> {
    let outcome = service.rollback_app(id)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
        return Ok(());
    }
    println!(
        "Rolled back '{}' to version {} ({}).",
        outcome.app_id,
        outcome.restored_version,
        outcome.restored_path.display()
    );
    println!(
        "  Remaining restore points: {}",
        outcome.remaining_restore_points
    );
    for note in outcome.notes {
        println!("  - {note}");
    }
    Ok(())
}

fn parse_headers(raw_headers: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for h in raw_headers {
        let (k, v) = h
            .split_once(':')
            .with_context(|| format!("invalid --header '{h}' (expected 'Name: Value')"))?;
        map.insert(k.trim().to_string(), v.trim().to_string());
    }
    Ok(map)
}

fn prompt_line(prompt: &str) -> Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

fn prompt_optional(prompt: &str) -> Result<Option<String>> {
    let val = prompt_line(prompt)?;
    if val.is_empty() {
        Ok(None)
    } else {
        Ok(Some(val))
    }
}

fn prompt_new_app() -> Result<AppConfig> {
    println!("Add a new tracked app (leave optional fields blank):");
    let name = prompt_line("Display name: ")?;
    let source_type_str = prompt_line(
        "Source type [git_forge | json_manifest | html_page | direct_url | apt_repo]: ",
    )?;
    let source_type: SourceType =
        serde_json::from_value(serde_json::Value::String(source_type_str))
            .context("invalid source type")?;
    let source_url = prompt_line("Source URL: ")?;
    let format_str = prompt_line(
        "Package format [rpm | deb | arch_pkg | appimage | flatpak | tarball | binary]: ",
    )?;
    let format: PackageFormat = serde_json::from_value(serde_json::Value::String(format_str))
        .context("invalid package format")?;

    let mut discovery = DiscoveryConfig::default();
    match source_type {
        SourceType::GitForge => {
            discovery.asset_regex = prompt_optional("Asset filename regex (e.g. x86_64\\.rpm$): ")?;
        }
        SourceType::HtmlPage => {
            discovery.link_css_selector = prompt_optional("Link CSS selector (default a[href]): ")?;
            discovery.link_regex = prompt_optional("Link regex with version capture group: ")?;
        }
        SourceType::JsonManifest => {
            discovery.json_filter = prompt_optional("Optional JSON filter expression: ")?;
            discovery.version_jsonpath = prompt_optional("Version JSONPath: ")?;
            discovery.download_url_jsonpath = prompt_optional("Download URL JSONPath: ")?;
        }
        SourceType::DirectUrl => {
            discovery.version_regex = prompt_optional("Optional version regex: ")?;
        }
        SourceType::AptRepo => {
            discovery.apt_package_name = prompt_optional("APT Package name (required): ")?;
            discovery.apt_architecture =
                prompt_optional("Optional APT architecture (e.g. amd64, arm64, all): ")?;
        }
    }

    let cs_str = prompt_line("Checksum type [none | sha256 | sha512] (default none): ")?;
    let checksum_type = if cs_str.is_empty() {
        ChecksumType::None
    } else {
        serde_json::from_value(serde_json::Value::String(cs_str))
            .context("invalid checksum type")?
    };
    let checksum_url_template = if checksum_type != ChecksumType::None
        && !matches!(source_type, SourceType::JsonManifest | SourceType::AptRepo)
    {
        prompt_optional("Checksum URL template (e.g. {download_url}.sha256): ")?
    } else {
        None
    };
    let checksum_jsonpath =
        if checksum_type != ChecksumType::None && source_type == SourceType::JsonManifest {
            prompt_optional("Checksum JSONPath: ")?
        } else {
            None
        };
    let installed_package_name =
        prompt_optional("Native installed package name (optional, for rpm/deb/pacman query): ")?;

    Ok(AppConfig {
        schema_version: CURRENT_SCHEMA_VERSION,
        id: String::new(),
        name,
        source_type,
        source_url,
        custom_headers: BTreeMap::new(),
        follow_redirects: true,
        discovery,
        verification: VerificationConfig {
            allowed_domains: Vec::new(),
            checksum_type,
            checksum_jsonpath,
            checksum_url_template,
            checksum_regex: None,
            gpg_key_url: None,
        },
        package: PackageConfig {
            format,
            installed_package_name,
            track_only: false,
            download_dir: None,
        },
    })
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else if max > 1 {
        let mut out: String = s.chars().take(max - 1).collect();
        out.push('…');
        out
    } else {
        s.chars().take(max).collect()
    }
}
