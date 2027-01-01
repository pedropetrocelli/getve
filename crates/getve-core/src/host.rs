use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::config::{AppConfig, PackageConfig, PackageFormat};
use crate::storage::{AppState, XdgPaths};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativePackageManager {
    Dnf,
    Zypper,
    Apt,
    Pacman,
}

impl fmt::Display for NativePackageManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dnf => write!(f, "dnf"),
            Self::Zypper => write!(f, "zypper"),
            Self::Apt => write!(f, "apt"),
            Self::Pacman => write!(f, "pacman"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum InstallCapability {
    InstallableRootless,
    InstallableRequiresElevation { manager: NativePackageManager },
    DownloadOnly { reason: String },
}

impl fmt::Display for InstallCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InstallableRootless => write!(f, "Install (Rootless)"),
            Self::InstallableRequiresElevation { manager } => {
                write!(f, "Install (Root via {manager})")
            }
            Self::DownloadOnly { .. } => write!(f, "Download Only"),
        }
    }
}

/// Result of a strictly user-triggered, read-only local scan of an installed
/// native package or user-space AppImage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScannedApp {
    pub name: String,
    pub package_name: String,
    pub version: String,
    pub format: PackageFormat,
    pub has_system_repo: bool,
    pub source_origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_recipe_id: Option<String>,
    #[serde(default)]
    pub already_tracked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCapabilities {
    pub distro_name: String,
    pub has_dnf: bool,
    pub has_zypper: bool,
    pub has_rpm: bool,
    pub has_apt: bool,
    pub has_dpkg_query: bool,
    pub has_pacman: bool,
    #[serde(default)]
    pub has_flatpak: bool,
    pub has_sudo: bool,
    pub has_pkexec: bool,
}

/// Trusted absolute system directories searched when resolving privileged or
/// package-management executables. Never falls back to `$PATH`.
pub const TRUSTED_BIN_DIRS: &[&str] = &["/usr/bin", "/usr/sbin", "/bin", "/sbin"];

/// Resolves a system executable exclusively from `TRUSTED_BIN_DIRS`
/// (`/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`) rather than bare names from `$PATH`.
pub fn resolve_trusted_binary(name: &str) -> Option<std::path::PathBuf> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains('\0') {
        return None;
    }
    for dir in TRUSTED_BIN_DIRS {
        let candidate = Path::new(dir).join(name);
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

impl HostCapabilities {
    /// Detects available package managers and elevation helpers from trusted
    /// system directories (`/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`) and `/etc/os-release`.
    /// Never scans installed packages or trusts `$PATH`.
    pub fn detect() -> Self {
        Self {
            distro_name: read_os_pretty_name().unwrap_or_else(|| "Linux".to_string()),
            has_dnf: resolve_trusted_binary("dnf").is_some(),
            has_zypper: resolve_trusted_binary("zypper").is_some(),
            has_rpm: resolve_trusted_binary("rpm").is_some(),
            has_apt: resolve_trusted_binary("apt").is_some(),
            has_dpkg_query: resolve_trusted_binary("dpkg-query").is_some(),
            has_pacman: resolve_trusted_binary("pacman").is_some(),
            has_flatpak: resolve_trusted_binary("flatpak").is_some(),
            has_sudo: resolve_trusted_binary("sudo").is_some(),
            has_pkexec: resolve_trusted_binary("pkexec").is_some(),
        }
    }

    pub fn capability_for(&self, pkg: &PackageConfig) -> InstallCapability {
        if pkg.track_only {
            return InstallCapability::DownloadOnly {
                reason: "app is marked track_only".to_string(),
            };
        }

        match pkg.format {
            PackageFormat::Appimage | PackageFormat::Tarball | PackageFormat::Binary => {
                InstallCapability::InstallableRootless
            }
            PackageFormat::Flatpak => {
                if self.has_flatpak {
                    InstallCapability::InstallableRootless
                } else {
                    InstallCapability::DownloadOnly {
                        reason: format!(
                            "host '{}' does not have flatpak for .flatpak bundles",
                            self.distro_name
                        ),
                    }
                }
            }
            PackageFormat::Rpm => {
                if self.has_dnf {
                    InstallCapability::InstallableRequiresElevation {
                        manager: NativePackageManager::Dnf,
                    }
                } else if self.has_zypper {
                    InstallCapability::InstallableRequiresElevation {
                        manager: NativePackageManager::Zypper,
                    }
                } else {
                    InstallCapability::DownloadOnly {
                        reason: format!(
                            "host '{}' does not have dnf or zypper for .rpm packages",
                            self.distro_name
                        ),
                    }
                }
            }
            PackageFormat::Deb => {
                if self.has_apt {
                    InstallCapability::InstallableRequiresElevation {
                        manager: NativePackageManager::Apt,
                    }
                } else {
                    InstallCapability::DownloadOnly {
                        reason: format!(
                            "host '{}' does not have apt for .deb packages",
                            self.distro_name
                        ),
                    }
                }
            }
            PackageFormat::ArchPkg => {
                if self.has_pacman {
                    InstallCapability::InstallableRequiresElevation {
                        manager: NativePackageManager::Pacman,
                    }
                } else {
                    InstallCapability::DownloadOnly {
                        reason: format!(
                            "host '{}' does not have pacman for .pkg.tar.zst packages",
                            self.distro_name
                        ),
                    }
                }
            }
        }
    }

    /// Queries the installed version for a single explicitly configured `installed_package_name`
    /// if the host supports that native format; otherwise returns GetVe's internally tracked version.
    pub fn query_installed_version(
        &self,
        app: &AppConfig,
        state: Option<&AppState>,
    ) -> Option<String> {
        self.query_installed_version_inner(app, state, None)
    }

    /// Like `query_installed_version`, and for adopted `.AppImage` files at `state.install_path`
    /// whose stored `installed_version` is absent, performs strictly read-only detection via
    /// filename, matching `.desktop` `X-AppImage-Version=`, and sibling `VERSION` file.
    pub fn query_installed_version_with_paths(
        &self,
        app: &AppConfig,
        state: Option<&AppState>,
        paths: &XdgPaths,
    ) -> Option<String> {
        self.query_installed_version_inner(app, state, Some(paths))
    }

    fn query_installed_version_inner(
        &self,
        app: &AppConfig,
        state: Option<&AppState>,
        paths: Option<&XdgPaths>,
    ) -> Option<String> {
        if let Some(pkg_name) = app.package.installed_package_name.as_deref() {
            match app.package.format {
                PackageFormat::Rpm if self.has_rpm => {
                    return run_version_query("rpm", &["-q", "--qf", "%{VERSION}", "--", pkg_name]);
                }
                PackageFormat::Deb if self.has_dpkg_query => {
                    return run_version_query(
                        "dpkg-query",
                        &["-W", "-f=${Version}", "--", pkg_name],
                    );
                }
                PackageFormat::ArchPkg if self.has_pacman => {
                    return run_version_query("pacman", &["-Q", "--", pkg_name])
                        .and_then(|out| out.split_whitespace().nth(1).map(str::to_string));
                }
                PackageFormat::Flatpak if self.has_flatpak => {
                    return run_version_query(
                        "flatpak",
                        &["info", "--user", "--show-version", "--", pkg_name],
                    );
                }
                _ => {}
            }
        }

        if let Some(ver) = state.and_then(|s| s.installed_version.clone()) {
            return Some(ver);
        }

        if app.package.format == PackageFormat::Appimage
            && let Some(paths) = paths
            && let Some(raw_install_path) =
                state.and_then(|s| s.install_path.as_deref().or(s.installed_path.as_deref()))
        {
            let install_path = expand_home_prefix_path(raw_install_path, &paths.home_dir);
            if is_regular_file_no_symlink(&install_path) {
                return detect_appimage_version(
                    &install_path,
                    &paths.desktop_entries_dir(),
                    &paths.home_dir,
                );
            }
        }

        None
    }

    /// Performs a read-only, strictly user-triggered local scan of installed native packages
    /// for this host distro family plus user-space AppImages under `~/Applications` and
    /// `~/.local/share/applications/*.desktop`.
    ///
    /// Security invariants:
    /// - Strictly read-only (never modifies or locks host packages).
    /// - Never invokes bare `$PATH` binaries; every command is resolved via
    ///   `resolve_trusted_binary`.
    /// - Never called automatically on startup or during `check --notify`.
    pub fn scan_installed_apps(&self, paths: &XdgPaths) -> Vec<ScannedApp> {
        self.scan_installed_apps_with_extra_dirs(paths, &[])
    }

    pub fn scan_installed_apps_with_extra_dirs(
        &self,
        paths: &XdgPaths,
        extra_appimage_dirs: &[PathBuf],
    ) -> Vec<ScannedApp> {
        let mut apps = Vec::new();

        if self.has_dnf {
            if let Some(installed) = run_trusted_command(
                "dnf",
                &[
                    "repoquery",
                    "--installed",
                    "-C",
                    "--qf",
                    "%{name}\t%{version}\t%{from_repo}\n",
                ],
                &[],
            ) {
                let extras = run_trusted_command(
                    "dnf",
                    &["repoquery", "--extras", "-C", "--qf", "%{name}\n"],
                    &[],
                );
                apps.extend(parse_fedora_dnf_output(&installed, extras.as_deref()));
            } else if self.has_rpm
                && let Some(rpm_out) = run_trusted_command(
                    "rpm",
                    &["-qa", "--qf", "%{NAME}\t%{VERSION}\t%{VENDOR}\n"],
                    &[],
                )
            {
                apps.extend(parse_rpm_qa_output(&rpm_out));
            }
        } else if self.has_pacman {
            let all = run_trusted_command("pacman", &["-Q"], &[]);
            let foreign = run_trusted_command("pacman", &["-Qm"], &[]);
            if all.is_some() || foreign.is_some() {
                apps.extend(parse_pacman_output(
                    all.as_deref().unwrap_or(""),
                    foreign.as_deref().unwrap_or(""),
                ));
            }
        } else if self.has_dpkg_query || self.has_apt {
            let dpkg_out = if self.has_dpkg_query {
                run_trusted_command(
                    "dpkg-query",
                    &["-W", "-f=${Package}\t${Version}\t${Status}\n"],
                    &[],
                )
            } else {
                None
            };
            let apt_out = if self.has_apt {
                run_trusted_command("apt", &["list", "--installed"], &[("LC_ALL", "C")])
            } else {
                None
            };
            if dpkg_out.is_some() || apt_out.is_some() {
                apps.extend(parse_debian_output(dpkg_out.as_deref(), apt_out.as_deref()));
            }
        } else if self.has_rpm
            && let Some(rpm_out) = run_trusted_command(
                "rpm",
                &["-qa", "--qf", "%{NAME}\t%{VERSION}\t%{VENDOR}\n"],
                &[],
            )
        {
            apps.extend(parse_rpm_qa_output(&rpm_out));
        }

        // User-space AppImages (all distros).
        apps.extend(scan_user_appimages_in_dirs(
            &paths.applications_dir(),
            extra_appimage_dirs,
            &paths.desktop_entries_dir(),
            &paths.home_dir,
        ));

        apps.sort_by(|a, b| {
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
        apps
    }
}

fn run_trusted_command(bin: &str, args: &[&str], extra_env: &[(&str, &str)]) -> Option<String> {
    let resolved = resolve_trusted_binary(bin)?;
    let mut cmd = Command::new(resolved);
    cmd.args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn is_unlinked_dnf_repo(repo: &str) -> bool {
    let lower = repo.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "" | "@commandline" | "@@commandline" | "commandline" | "@system" | "(none)" | "local"
    )
}

/// Parses read-only `dnf repoquery --installed --qf '%{name}\t%{version}\t%{from_repo}\n'`
/// output alongside optional `dnf repoquery --extras --qf '%{name}\n'` output.
pub fn parse_fedora_dnf_output(
    installed_output: &str,
    extras_output: Option<&str>,
) -> Vec<ScannedApp> {
    let extras: HashSet<String> = extras_output
        .unwrap_or("")
        .lines()
        .filter_map(|line| {
            let pkg = line.split('\t').next()?.trim();
            if pkg.is_empty() {
                None
            } else {
                Some(pkg.to_string())
            }
        })
        .collect();

    let mut by_pkg: BTreeMap<String, ScannedApp> = BTreeMap::new();
    for line in installed_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split('\t');
        let Some(pkg_name) = parts.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let version = parts.next().map(str::trim).unwrap_or("").to_string();
        let from_repo = parts.next().map(str::trim).unwrap_or("");
        let in_extras = extras.contains(pkg_name);
        let unlinked_repo = is_unlinked_dnf_repo(from_repo);
        let has_system_repo = !unlinked_repo && !in_extras;

        let source_origin = if from_repo.is_empty() || from_repo == "<unknown>" {
            if in_extras {
                "unlinked (not in configured repos)".to_string()
            } else if unlinked_repo {
                "@commandline".to_string()
            } else {
                "system repo".to_string()
            }
        } else if in_extras && !unlinked_repo {
            format!("{from_repo} (unlinked)")
        } else {
            from_repo.to_string()
        };

        let entry = ScannedApp {
            name: pkg_name.to_string(),
            package_name: pkg_name.to_string(),
            version,
            format: PackageFormat::Rpm,
            has_system_repo,
            source_origin,
            detected_path: None,
            matched_recipe_id: None,
            already_tracked: false,
        };

        match by_pkg.get_mut(pkg_name) {
            Some(existing) => {
                // Prefer flagging unlinked if any arch/entry is unlinked.
                if existing.has_system_repo && !entry.has_system_repo {
                    *existing = entry;
                }
            }
            None => {
                by_pkg.insert(pkg_name.to_string(), entry);
            }
        }
    }

    by_pkg.into_values().collect()
}

/// Fallback parser for `rpm -qa --qf '%{NAME}\t%{VERSION}\t%{VENDOR}\n'` when `dnf` is unavailable.
pub fn parse_rpm_qa_output(output: &str) -> Vec<ScannedApp> {
    let mut by_pkg: BTreeMap<String, ScannedApp> = BTreeMap::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split('\t');
        let Some(pkg_name) = parts.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        if pkg_name == "gpg-pubkey" {
            continue;
        }
        let version = parts.next().map(str::trim).unwrap_or("").to_string();
        let vendor = parts.next().map(str::trim).unwrap_or("");
        let source_origin = if vendor.is_empty() || vendor == "(none)" {
            "rpm (local query)".to_string()
        } else {
            format!("rpm ({vendor})")
        };

        by_pkg.entry(pkg_name.to_string()).or_insert(ScannedApp {
            name: pkg_name.to_string(),
            package_name: pkg_name.to_string(),
            version,
            format: PackageFormat::Rpm,
            has_system_repo: false,
            source_origin,
            detected_path: None,
            matched_recipe_id: None,
            already_tracked: false,
        });
    }
    by_pkg.into_values().collect()
}

/// Parses read-only `pacman -Q` and `pacman -Qm` output for Arch Linux hosts.
/// Packages present in `pacman -Qm` (foreign/local) are marked `has_system_repo = false`.
pub fn parse_pacman_output(all_output: &str, foreign_output: &str) -> Vec<ScannedApp> {
    let mut foreign: HashMap<String, String> = HashMap::new();
    for line in foreign_output.lines() {
        let mut parts = line.split_whitespace();
        let Some(pkg) = parts.next() else { continue };
        let ver = parts.next().unwrap_or("").to_string();
        foreign.insert(pkg.to_string(), ver);
    }

    let mut by_pkg: BTreeMap<String, ScannedApp> = BTreeMap::new();
    for line in all_output.lines() {
        let mut parts = line.split_whitespace();
        let Some(pkg) = parts.next() else { continue };
        let version = parts.next().unwrap_or("").to_string();
        let is_foreign = foreign.contains_key(pkg);
        by_pkg.insert(
            pkg.to_string(),
            ScannedApp {
                name: pkg.to_string(),
                package_name: pkg.to_string(),
                version,
                format: PackageFormat::ArchPkg,
                has_system_repo: !is_foreign,
                source_origin: if is_foreign {
                    "foreign/local (pacman -Qm)".to_string()
                } else {
                    "pacman sync repo".to_string()
                },
                detected_path: None,
                matched_recipe_id: None,
                already_tracked: false,
            },
        );
    }

    for (pkg, version) in foreign {
        by_pkg.entry(pkg.clone()).or_insert(ScannedApp {
            name: pkg.clone(),
            package_name: pkg,
            version,
            format: PackageFormat::ArchPkg,
            has_system_repo: false,
            source_origin: "foreign/local (pacman -Qm)".to_string(),
            detected_path: None,
            matched_recipe_id: None,
            already_tracked: false,
        });
    }

    by_pkg.into_values().collect()
}

#[derive(Debug, Clone)]
struct AptListEntry {
    version: String,
    origin: String,
    is_local: bool,
}

fn parse_apt_list_line(line: &str) -> Option<(String, AptListEntry)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with("Listing") || trimmed.starts_with("WARNING:") {
        return None;
    }
    let bracket_start = trimmed.rfind('[')?;
    let bracket_end = trimmed.rfind(']')?;
    if bracket_end <= bracket_start {
        return None;
    }
    let flags_str = &trimmed[bracket_start + 1..bracket_end];
    let is_local = flags_str
        .split(',')
        .any(|flag| flag.trim().eq_ignore_ascii_case("local"));

    let head = trimmed[..bracket_start].trim();
    let mut tokens = head.split_whitespace();
    let name_and_origin = tokens.next()?;
    let version = tokens.next().unwrap_or("").to_string();
    let (raw_name, raw_origin) = name_and_origin.split_once('/')?;
    let pkg_name = raw_name.split(':').next().unwrap_or(raw_name).trim();
    if pkg_name.is_empty() {
        return None;
    }

    let cleaned_origins: Vec<&str> = raw_origin
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "now")
        .collect();
    let origin = if is_local {
        "local ([installed,local])".to_string()
    } else if cleaned_origins.is_empty() {
        raw_origin.trim().to_string()
    } else {
        cleaned_origins.join(",")
    };

    Some((
        pkg_name.to_string(),
        AptListEntry {
            version,
            origin,
            is_local,
        },
    ))
}

/// Parses read-only `dpkg-query -W -f='${Package}\t${Version}\t${Status}\n'` and/or
/// `apt list --installed` output for Debian/Ubuntu hosts.
/// Packages marked `[installed,local]` get `has_system_repo = false`.
pub fn parse_debian_output(
    dpkg_output: Option<&str>,
    apt_list_output: Option<&str>,
) -> Vec<ScannedApp> {
    let mut apt_map: HashMap<String, AptListEntry> = HashMap::new();
    let has_apt_data = apt_list_output.is_some();
    if let Some(apt_raw) = apt_list_output {
        for line in apt_raw.lines() {
            if let Some((pkg, entry)) = parse_apt_list_line(line) {
                match apt_map.get_mut(&pkg) {
                    Some(existing) => {
                        if !existing.is_local && entry.is_local {
                            *existing = entry;
                        }
                    }
                    None => {
                        apt_map.insert(pkg, entry);
                    }
                }
            }
        }
    }

    let mut by_pkg: BTreeMap<String, ScannedApp> = BTreeMap::new();
    if let Some(dpkg_raw) = dpkg_output {
        for line in dpkg_raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut parts = trimmed.split('\t');
            let Some(raw_pkg) = parts.next().map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            let version = parts.next().map(str::trim).unwrap_or("").to_string();
            let status = parts.next().map(str::trim).unwrap_or("");
            if !status.is_empty() && !status.eq_ignore_ascii_case("install ok installed") {
                continue;
            }
            let pkg_name = raw_pkg.split(':').next().unwrap_or(raw_pkg).trim();
            if pkg_name.is_empty() {
                continue;
            }

            let (has_system_repo, source_origin) = match apt_map.get(pkg_name) {
                Some(apt_entry) => (!apt_entry.is_local, apt_entry.origin.clone()),
                None if has_apt_data && !apt_map.is_empty() => (true, "dpkg/apt".to_string()),
                None => (false, "dpkg (repo unknown)".to_string()),
            };

            by_pkg.entry(pkg_name.to_string()).or_insert(ScannedApp {
                name: pkg_name.to_string(),
                package_name: pkg_name.to_string(),
                version,
                format: PackageFormat::Deb,
                has_system_repo,
                source_origin,
                detected_path: None,
                matched_recipe_id: None,
                already_tracked: false,
            });
        }
    } else {
        for (pkg, entry) in apt_map {
            by_pkg.insert(
                pkg.clone(),
                ScannedApp {
                    name: pkg.clone(),
                    package_name: pkg,
                    version: entry.version,
                    format: PackageFormat::Deb,
                    has_system_repo: !entry.is_local,
                    source_origin: entry.origin,
                    detected_path: None,
                    matched_recipe_id: None,
                    already_tracked: false,
                },
            );
        }
    }

    by_pkg.into_values().collect()
}

/// Extracts `(base_name, version)` from an AppImage filename such as
/// `Obsidian-1.7.4.AppImage`, `Cursor-0.45.2-x86_64.AppImage`, or
/// `BambuStudio_ubuntu24.04-v1.10.0.AppImage`.
pub(crate) fn strip_appimage_filename_metadata(filename: &str) -> (String, String) {
    let stem = if filename.len() >= 9
        && filename[filename.len() - 9..].eq_ignore_ascii_case(".appimage")
    {
        &filename[..filename.len() - 9]
    } else {
        filename
    };

    // Normalize common arch token with underscore before splitting so `x86_64` stays intact.
    let pre = stem.replace("x86_64", "x86-64").replace("X86_64", "x86-64");
    let raw_tokens: Vec<&str> = pre
        .split(['-', '_', ' '])
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .collect();

    if raw_tokens.is_empty() {
        return (stem.to_string(), String::new());
    }

    let is_version_token = |tok: &str| -> Option<String> {
        let stripped = tok
            .strip_prefix('v')
            .or_else(|| tok.strip_prefix('V'))
            .unwrap_or(tok);
        let first = stripped.chars().next()?;
        if !first.is_ascii_digit() || !stripped.contains('.') {
            return None;
        }
        if stripped
            .chars()
            .all(|c| c.is_ascii_digit() || c == '.' || c.is_ascii_alphabetic())
        {
            // Ensure at least the first dot-separated segment is purely numeric
            // and the second starts with a digit (e.g. 1.7.4, 2025.1.0, 1.2.3rc1).
            let mut segs = stripped.split('.');
            let s0 = segs.next()?;
            let s1 = segs.next()?;
            if !s0.is_empty()
                && s0.chars().all(|c| c.is_ascii_digit())
                && s1.chars().next().is_some_and(|c| c.is_ascii_digit())
            {
                return Some(stripped.to_string());
            }
        }
        None
    };

    let is_stop_token = |tok: &str| -> bool {
        let lower = tok.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "linux"
                | "x86"
                | "x64"
                | "amd64"
                | "arm64"
                | "aarch64"
                | "i386"
                | "i686"
                | "64bit"
                | "portable"
                | "appimage"
                | "gnu"
                | "musl"
                | "glibc"
                | "stable"
                | "release"
                | "latest"
        ) {
            return true;
        }
        for distro in ["ubuntu", "debian", "fedora", "rhel", "arch"] {
            if let Some(rest) = lower.strip_prefix(distro)
                && rest.chars().next().is_some_and(|c| c.is_ascii_digit())
            {
                return true;
            }
        }
        false
    };

    let mut base_tokens: Vec<&str> = Vec::new();
    let mut version = String::new();
    let mut hit_metadata = false;

    for (idx, tok) in raw_tokens.iter().enumerate() {
        if let Some(ver) = is_version_token(tok) {
            if version.is_empty() {
                version = ver;
            }
            hit_metadata = true;
            continue;
        }
        if idx > 0 && is_stop_token(tok) {
            hit_metadata = true;
            continue;
        }
        if !hit_metadata {
            base_tokens.push(tok);
        }
    }

    let base_name = if base_tokens.is_empty() {
        raw_tokens[0].to_string()
    } else {
        base_tokens.join("-")
    };

    (base_name, version)
}

fn is_control_or_bidi(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

fn sanitize_desktop_name(raw: &str) -> String {
    raw.chars()
        .filter(|&ch| !is_control_or_bidi(ch))
        .collect::<String>()
        .trim()
        .to_string()
}

/// Resolves a `.desktop` target path and returns `Some(resolved_path)` ONLY when
/// its resolved destination lies strictly inside `home_dir` (blocking paths
/// outside `$HOME`, `..` traversal, and symlinks escaping `$HOME`).
fn resolve_target_within_home(target: &Path, home_dir: &Path) -> Option<PathBuf> {
    if !target.is_absolute() {
        return None;
    }

    if home_dir.exists() {
        let canon_home = fs::canonicalize(home_dir).ok()?;
        if let Ok(canon_target) = fs::canonicalize(target) {
            return canon_target
                .starts_with(&canon_home)
                .then_some(canon_target);
        }
        if target
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return None;
        }
        let mut cursor = target.parent();
        while let Some(anc) = cursor {
            if let Ok(canon_anc) = fs::canonicalize(anc) {
                if !canon_anc.starts_with(&canon_home) {
                    return None;
                }
                let tail = target.strip_prefix(anc).ok()?;
                return Some(canon_anc.join(tail));
            }
            cursor = anc.parent();
        }
        None
    } else {
        if target
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return None;
        }
        target.starts_with(home_dir).then(|| target.to_path_buf())
    }
}

fn format_user_path_origin(path: &Path, home_dir: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(home_dir) {
        format!("~/{}", rel.display())
    } else {
        path.display().to_string()
    }
}

fn expand_home_prefix_path(path: &Path, home_dir: &Path) -> PathBuf {
    let Some(s) = path.to_str() else {
        return path.to_path_buf();
    };
    if let Some(rest) = s.strip_prefix("~/") {
        home_dir.join(rest)
    } else if let Some(rest) = s.strip_prefix("$HOME/") {
        home_dir.join(rest)
    } else if let Some(rest) = s.strip_prefix("${HOME}/") {
        home_dir.join(rest)
    } else {
        path.to_path_buf()
    }
}

fn is_appimage_token(tok: &str) -> bool {
    tok.len() >= 9 && tok[tok.len() - 9..].eq_ignore_ascii_case(".appimage")
}

fn extract_appimage_path_from_try_exec(value: &str) -> Option<PathBuf> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| {
            trimmed
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
        })
        .unwrap_or(trimmed);
    if is_appimage_token(unquoted) {
        return Some(PathBuf::from(unquoted));
    }
    extract_appimage_path_from_exec(trimmed)
}

fn extract_appimage_path_from_exec(value: &str) -> Option<PathBuf> {
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in value.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            continue;
        }
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => escaped = true,
                _ => current.push(ch),
            }
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '\'' => in_single = true,
            '"' => in_double = true,
            c if c.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(ch),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }

    for tok in tokens {
        if is_appimage_token(&tok) {
            return Some(PathBuf::from(tok));
        }
    }
    None
}

fn collect_appimage_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            if name.len() >= 9 && name[name.len() - 9..].eq_ignore_ascii_case(".appimage") {
                out.push(path);
            }
        } else if meta.is_dir() && depth > 0 {
            collect_appimage_files(&path, depth - 1, out);
        }
    }
}

/// Maximum byte size accepted when reading a plain-text sibling `VERSION` file
/// next to an adopted `.AppImage`.
pub const MAX_SIBLING_VERSION_FILE_BYTES: u64 = 64;

/// Returns `true` when `path` exists as a regular file and is NOT a symlink.
pub(crate) fn is_regular_file_no_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
}

/// Validates and normalizes a raw version string read from `X-AppImage-Version=` or a
/// sibling `VERSION` file. Strips an optional leading `v`/`V` before a digit and rejects
/// empty, oversized, multiline, or non-version strings.
pub fn validate_detected_version(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_SIBLING_VERSION_FILE_BYTES as usize {
        return None;
    }
    let normalized = crate::version::strip_version_prefix(trimmed);
    if normalized.is_empty() || !normalized.chars().next()?.is_ascii_digit() {
        return None;
    }
    if !normalized.contains('.') {
        return None;
    }
    if !normalized
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+' | '~'))
    {
        return None;
    }
    let mut parts = normalized.split('.');
    let first = parts.next()?;
    let second = parts.next()?;
    if first.is_empty()
        || !first.chars().all(|c| c.is_ascii_digit())
        || second.is_empty()
        || !second.chars().next()?.is_ascii_digit()
    {
        return None;
    }
    Some(normalized.to_string())
}

/// Extracts an optional version string from an AppImage file path's filename
/// (e.g., `Joplin-3.7.27.AppImage` -> `Some("3.7.27")`, `Joplin.AppImage` -> `None`).
pub fn extract_appimage_version_from_path(path: &Path) -> Option<String> {
    let filename = path.file_name()?.to_str()?;
    let (_, version) = strip_appimage_filename_metadata(filename);
    if version.is_empty() {
        None
    } else {
        Some(version)
    }
}

/// Read-only lookup of a matching `.desktop` entry in `desktop_entries_dir`
/// (`~/.local/share/applications/`) whose `Exec=` points to `appimage_path`,
/// returning its validated `X-AppImage-Version=` field if present.
pub fn read_desktop_appimage_version(
    appimage_path: &Path,
    desktop_entries_dir: &Path,
    home_dir: &Path,
) -> Option<String> {
    let target_key = resolve_target_within_home(appimage_path, home_dir)?;
    let entries = fs::read_dir(desktop_entries_dir).ok()?;
    let mut desktop_paths: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("desktop"))
        })
        .collect();
    desktop_paths.sort();

    for desktop_path in desktop_paths {
        let Ok(meta) = fs::metadata(&desktop_path) else {
            continue;
        };
        if !meta.is_file() || meta.len() > 256 * 1024 {
            continue;
        }
        let Ok(content) = fs::read_to_string(&desktop_path) else {
            continue;
        };

        let mut in_desktop_entry = false;
        let mut hidden = false;
        let mut exec_path: Option<PathBuf> = None;
        let mut appimage_version: Option<String> = None;

        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                in_desktop_entry = line == "[Desktop Entry]";
                continue;
            }
            if !in_desktop_entry {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                let val = v.trim();
                match key {
                    "Hidden" if val.eq_ignore_ascii_case("true") => {
                        hidden = true;
                    }
                    "Exec" if exec_path.is_none() => {
                        exec_path = extract_appimage_path_from_exec(val);
                    }
                    "TryExec" if exec_path.is_none() => {
                        exec_path = extract_appimage_path_from_try_exec(val);
                    }
                    "X-AppImage-Version" if !val.is_empty() => {
                        appimage_version = validate_detected_version(val);
                    }
                    _ => {}
                }
            }
        }

        if hidden {
            continue;
        }
        let (Some(raw_target), Some(ver)) = (exec_path, appimage_version) else {
            continue;
        };
        let expanded = expand_home_prefix_path(&raw_target, home_dir);
        let Some(candidate_key) = resolve_target_within_home(&expanded, home_dir) else {
            continue;
        };
        if candidate_key == target_key {
            return Some(ver);
        }
    }

    None
}

/// Strictly read-only lookup of a plain-text sibling `VERSION` / `version` / `Version`
/// file in the same directory as `appimage_path` (e.g. `~/.joplin/VERSION`).
///
/// Rejects symlinks, non-regular files, files larger than 64 bytes, and invalid
/// version strings.
pub fn read_sibling_version_file(appimage_path: &Path) -> Option<String> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;

    let parent = appimage_path.parent()?;
    for candidate_name in ["VERSION", "version", "Version"] {
        let version_path = parent.join(candidate_name);
        let Ok(sym_meta) = fs::symlink_metadata(&version_path) else {
            continue;
        };
        if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
            continue;
        }
        if sym_meta.len() == 0 || sym_meta.len() > MAX_SIBLING_VERSION_FILE_BYTES {
            continue;
        }

        let Ok(file) = fs::File::open(&version_path) else {
            continue;
        };
        let Ok(open_meta) = file.metadata() else {
            continue;
        };
        if !open_meta.is_file()
            || open_meta.dev() != sym_meta.dev()
            || open_meta.ino() != sym_meta.ino()
            || open_meta.len() > MAX_SIBLING_VERSION_FILE_BYTES
        {
            continue;
        }

        let mut buf = Vec::with_capacity(MAX_SIBLING_VERSION_FILE_BYTES as usize + 1);
        if file
            .take(MAX_SIBLING_VERSION_FILE_BYTES + 1)
            .read_to_end(&mut buf)
            .is_err()
        {
            continue;
        }
        if buf.is_empty() || buf.len() as u64 > MAX_SIBLING_VERSION_FILE_BYTES {
            continue;
        }
        let Ok(text) = std::str::from_utf8(&buf) else {
            continue;
        };
        if let Some(ver) = validate_detected_version(text) {
            return Some(ver);
        }
    }
    None
}

const MAX_SQUASHFS_METADATA_BLOCK: usize = 8192;
const MAX_SQUASHFS_METADATA_READ: usize = 64 * 1024;
const MAX_SQUASHFS_BLOCK_SIZE: usize = 1024 * 1024;
const MAX_SQUASHFS_LZMA_DICT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_XZ_STREAMS: usize = 1024;
const MAX_XZ_BLOCKS_TOTAL: usize = 65_536;
const MAX_EMBEDDED_DESKTOP_BYTES: u64 = 64 * 1024;
const MAX_SQUASHFS_ROOT_ENTRIES: usize = 2048;
const MAX_EMBEDDED_DESKTOP_FILES: usize = 8;
const SQUASHFS_NO_FRAGMENT: u32 = 0xFFFF_FFFF;
const XZ_HEADER_MAGIC: [u8; 6] = [0xFD, b'7', b'z', b'X', b'Z', 0x00];
const XZ_FOOTER_MAGIC: [u8; 2] = *b"YZ";

#[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
const LINUX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(not(any(target_arch = "arm", target_arch = "aarch64")))]
const LINUX_O_NOFOLLOW: i32 = 0o400000;

/// Pre-validates the 13-byte raw LZMA-Alone header before invoking `lzma_rs`,
/// rejecting malformed headers or dictionary sizes exceeding `max_dict_bytes`.
pub(crate) fn validate_lzma_dict_size(
    raw: &[u8],
    max_dict_bytes: u64,
) -> std::result::Result<(), String> {
    if raw.len() < 13 {
        return Err("raw LZMA stream shorter than 13-byte header".to_string());
    }
    if raw[0] >= 225 {
        return Err(format!("invalid LZMA properties byte {}", raw[0]));
    }
    let dict_bytes: [u8; 4] = raw[1..5]
        .try_into()
        .map_err(|_| "invalid LZMA dictionary header".to_string())?;
    let dict_size = u64::from(u32::from_le_bytes(dict_bytes));
    if dict_size > max_dict_bytes {
        return Err(format!(
            "LZMA dictionary size ({dict_size} bytes) exceeds maximum allowed ({max_dict_bytes} bytes)"
        ));
    }
    Ok(())
}

fn decode_xz_vli_slice(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    for i in 0..9usize {
        let b = *bytes.get(*pos)?;
        *pos += 1;
        val |= u64::from(b & 0x7F) << (7 * i);
        if (b & 0x80) == 0 {
            return Some(val);
        }
    }
    None
}

fn decode_xz_vli_reader<R: std::io::Read>(reader: &mut R) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut byte = [0u8; 1];
    for i in 0..9usize {
        reader.read_exact(&mut byte).ok()?;
        let b = byte[0];
        val |= u64::from(b & 0x7F) << (7 * i);
        if (b & 0x80) == 0 {
            return Some((val, i + 1));
        }
    }
    None
}

fn validate_xz_block_header_bytes(
    header: &[u8],
    max_dict_bytes: u64,
) -> std::result::Result<(), String> {
    if header.len() < 8 || header.len() > 1024 || !header.len().is_multiple_of(4) {
        return Err("invalid XZ block header length".to_string());
    }
    let flags = header[1];
    if (flags & 0x3C) != 0 {
        return Err("XZ block header has reserved flag bits set".to_string());
    }
    let num_filters = usize::from(flags & 0x03) + 1;
    let body_end = header.len() - 4;
    let body = &header[..body_end];
    let mut pos = 2usize;

    if (flags & 0x40) != 0 {
        decode_xz_vli_slice(body, &mut pos)
            .ok_or_else(|| "invalid XZ block compressed size VLI".to_string())?;
    }
    if (flags & 0x80) != 0 {
        decode_xz_vli_slice(body, &mut pos)
            .ok_or_else(|| "invalid XZ block uncompressed size VLI".to_string())?;
    }

    for _ in 0..num_filters {
        let filter_id = decode_xz_vli_slice(body, &mut pos)
            .ok_or_else(|| "invalid XZ filter ID VLI".to_string())?;
        let props_size = decode_xz_vli_slice(body, &mut pos)
            .ok_or_else(|| "invalid XZ filter properties size VLI".to_string())?;
        let props_len = usize::try_from(props_size)
            .map_err(|_| "XZ filter properties size overflow".to_string())?;
        let props_end = pos
            .checked_add(props_len)
            .ok_or_else(|| "XZ filter properties offset overflow".to_string())?;
        if props_end > body_end {
            return Err("XZ filter properties extend past block header".to_string());
        }
        let props = &body[pos..props_end];
        pos = props_end;

        // Filter ID 0x21 is LZMA2.
        if filter_id == 0x21 {
            if props.len() != 1 {
                return Err("invalid LZMA2 filter properties length".to_string());
            }
            let prop = props[0];
            if prop > 40 {
                return Err(format!("invalid LZMA2 dictionary property byte {prop}"));
            }
            let dict_size: u64 = if prop == 40 {
                u64::from(u32::MAX)
            } else {
                (2u64 | u64::from(prop & 1)) << (u32::from(prop / 2) + 11)
            };
            if dict_size > max_dict_bytes {
                return Err(format!(
                    "XZ LZMA2 dictionary size ({dict_size} bytes) exceeds maximum allowed ({max_dict_bytes} bytes)"
                ));
            }
        }
    }

    if body[pos..body_end].iter().any(|&b| b != 0) {
        return Err("non-zero padding in XZ block header".to_string());
    }
    Ok(())
}

fn read_and_validate_xz_block_header_at<R: std::io::Read + std::io::Seek>(
    reader: &mut R,
    offset: u64,
    max_dict_bytes: u64,
) -> std::result::Result<bool, String> {
    use std::io::SeekFrom;

    reader
        .seek(SeekFrom::Start(offset))
        .map_err(|e| format!("failed to seek to XZ block header: {e}"))?;
    let mut encoded_size = [0u8; 1];
    reader
        .read_exact(&mut encoded_size)
        .map_err(|e| format!("failed to read XZ block header size: {e}"))?;
    if encoded_size[0] == 0 {
        return Ok(false);
    }
    let header_size = (usize::from(encoded_size[0]) + 1) * 4;
    let mut buf = [0u8; 1024];
    buf[0] = encoded_size[0];
    reader
        .read_exact(&mut buf[1..header_size])
        .map_err(|e| format!("truncated XZ block header: {e}"))?;
    validate_xz_block_header_bytes(&buf[..header_size], max_dict_bytes)?;
    Ok(true)
}

/// Pre-validates every XZ stream and block header's LZMA2 dictionary size from a seekable
/// reader before invoking `lzma_rs::xz_decompress`, rewinding the reader back to offset 0.
pub(crate) fn validate_xz_dict_size_reader<R: std::io::Read + std::io::Seek>(
    reader: &mut R,
    max_dict_bytes: u64,
) -> std::result::Result<(), String> {
    use std::io::{BufReader, Read, SeekFrom};

    let len = reader
        .seek(SeekFrom::End(0))
        .map_err(|e| format!("failed to determine XZ stream length: {e}"))?;
    if len < 12 {
        return Err("XZ stream shorter than 12-byte stream header".to_string());
    }

    // 1. Always inspect the leading Stream Header and first Block Header immediately
    //    so oversized dictionaries are rejected even in truncated streams without a footer.
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|e| format!("failed to seek to XZ stream header: {e}"))?;
    let mut first_hdr = [0u8; 12];
    reader
        .read_exact(&mut first_hdr)
        .map_err(|e| format!("failed to read XZ stream header: {e}"))?;
    if first_hdr[0..6] != XZ_HEADER_MAGIC || first_hdr[6] != 0 || (first_hdr[7] & 0xF0) != 0 {
        return Err("invalid XZ stream header".to_string());
    }
    if len > 12 {
        let _ = read_and_validate_xz_block_header_at(reader, 12, max_dict_bytes)?;
    }

    if len < 24 || !len.is_multiple_of(4) {
        return Err("invalid or truncated XZ stream length".to_string());
    }

    // 2. Walk every concatenated XZ stream via its Stream Footer + Index so multi-block
    //    and multi-stream archives cannot hide an oversized dictionary past block 0.
    let mut cursor = len;
    let mut stream_count = 0usize;
    let mut total_blocks = 0usize;

    while cursor > 0 {
        // Skip optional 4-byte zero Stream Padding.
        while cursor >= 4 {
            reader
                .seek(SeekFrom::Start(cursor - 4))
                .map_err(|e| format!("failed to seek XZ stream padding: {e}"))?;
            let mut pad = [0u8; 4];
            reader
                .read_exact(&mut pad)
                .map_err(|e| format!("failed to read XZ stream padding: {e}"))?;
            if pad == [0u8; 4] {
                cursor -= 4;
            } else {
                break;
            }
        }
        if cursor == 0 {
            break;
        }
        stream_count += 1;
        if stream_count > MAX_XZ_STREAMS {
            return Err("XZ archive exceeds maximum supported stream count".to_string());
        }
        if cursor < 24 {
            return Err("truncated XZ stream footer".to_string());
        }

        let footer_pos = cursor - 12;
        reader
            .seek(SeekFrom::Start(footer_pos))
            .map_err(|e| format!("failed to seek to XZ stream footer: {e}"))?;
        let mut footer = [0u8; 12];
        reader
            .read_exact(&mut footer)
            .map_err(|e| format!("failed to read XZ stream footer: {e}"))?;
        if footer[10..12] != XZ_FOOTER_MAGIC || footer[8] != 0 || (footer[9] & 0xF0) != 0 {
            return Err("invalid XZ stream footer".to_string());
        }
        let backward_raw = u32::from_le_bytes([footer[4], footer[5], footer[6], footer[7]]);
        let backward_size = (u64::from(backward_raw) + 1)
            .checked_mul(4)
            .ok_or_else(|| "XZ backward size overflow".to_string())?;
        let index_start = footer_pos
            .checked_sub(backward_size)
            .ok_or_else(|| "XZ index starts before beginning of stream".to_string())?;

        reader
            .seek(SeekFrom::Start(index_start))
            .map_err(|e| format!("failed to seek to XZ index: {e}"))?;
        let mut rel_block_offsets: Vec<u64> = Vec::new();
        let mut blocks_total_size = 0u64;
        {
            let mut idx_reader = BufReader::new(reader.by_ref().take(backward_size));
            let mut indicator = [0u8; 1];
            idx_reader
                .read_exact(&mut indicator)
                .map_err(|e| format!("failed to read XZ index indicator: {e}"))?;
            if indicator[0] != 0 {
                return Err("invalid XZ index indicator".to_string());
            }
            let (num_records_u64, _) = decode_xz_vli_reader(&mut idx_reader)
                .ok_or_else(|| "invalid XZ index record count".to_string())?;
            let num_records = usize::try_from(num_records_u64)
                .map_err(|_| "XZ index record count overflow".to_string())?;
            total_blocks = total_blocks
                .checked_add(num_records)
                .filter(|&n| n <= MAX_XZ_BLOCKS_TOTAL)
                .ok_or_else(|| "XZ archive exceeds maximum supported block count".to_string())?;

            rel_block_offsets.reserve(num_records);
            for _ in 0..num_records {
                let (unpadded_size, _) = decode_xz_vli_reader(&mut idx_reader)
                    .ok_or_else(|| "invalid XZ index unpadded size".to_string())?;
                let (_uncompressed_size, _) = decode_xz_vli_reader(&mut idx_reader)
                    .ok_or_else(|| "invalid XZ index uncompressed size".to_string())?;
                if unpadded_size < 5 {
                    return Err("invalid XZ block unpadded size".to_string());
                }
                let padded_size = unpadded_size
                    .checked_add(3)
                    .ok_or_else(|| "XZ block size overflow".to_string())?
                    / 4
                    * 4;
                rel_block_offsets.push(blocks_total_size);
                blocks_total_size = blocks_total_size
                    .checked_add(padded_size)
                    .ok_or_else(|| "XZ blocks total size overflow".to_string())?;
            }
        }

        let stream_start = index_start
            .checked_sub(blocks_total_size)
            .and_then(|v| v.checked_sub(12))
            .ok_or_else(|| "XZ stream boundaries out of range".to_string())?;

        reader
            .seek(SeekFrom::Start(stream_start))
            .map_err(|e| format!("failed to seek to XZ stream header: {e}"))?;
        let mut hdr = [0u8; 12];
        reader
            .read_exact(&mut hdr)
            .map_err(|e| format!("failed to read XZ stream header: {e}"))?;
        if hdr[0..6] != XZ_HEADER_MAGIC || hdr[6..8] != footer[8..10] {
            return Err("XZ stream header/footer mismatch".to_string());
        }

        let blocks_base = stream_start
            .checked_add(12)
            .ok_or_else(|| "XZ blocks base overflow".to_string())?;
        for rel_off in rel_block_offsets {
            let block_pos = blocks_base
                .checked_add(rel_off)
                .ok_or_else(|| "XZ block offset overflow".to_string())?;
            let is_block = read_and_validate_xz_block_header_at(reader, block_pos, max_dict_bytes)?;
            if !is_block {
                return Err("expected XZ block header at indexed block offset".to_string());
            }
        }

        cursor = stream_start;
    }

    if stream_count == 0 {
        return Err("empty XZ stream".to_string());
    }

    reader
        .seek(SeekFrom::Start(0))
        .map_err(|e| format!("failed to rewind XZ stream: {e}"))?;
    Ok(())
}

pub(crate) fn validate_xz_dict_size_slice(
    raw: &[u8],
    max_dict_bytes: u64,
) -> std::result::Result<(), String> {
    let mut cursor = std::io::Cursor::new(raw);
    validate_xz_dict_size_reader(&mut cursor, max_dict_bytes)
}

struct BoundedVecWriter {
    buf: Vec<u8>,
    max: usize,
}

impl BoundedVecWriter {
    fn new(max: usize) -> Self {
        Self {
            buf: Vec::new(),
            max,
        }
    }
}

impl std::io::Write for BoundedVecWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.max {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "decompressed SquashFS block exceeds bound",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
struct SquashFsSuperblock {
    sq_offset: u64,
    bytes_used: u64,
    block_size: u32,
    fragments: u32,
    compression: u16,
    root_inode: u64,
    inode_table_start: u64,
    directory_table_start: u64,
    fragment_table_start: u64,
}

impl SquashFsSuperblock {
    fn sq_end(&self) -> Option<u64> {
        self.sq_offset.checked_add(self.bytes_used)
    }

    fn is_valid_sq_offset(&self, rel_offset: u64) -> bool {
        (96..self.bytes_used).contains(&rel_offset)
    }
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let slice: [u8; 2] = bytes.get(off..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let slice: [u8; 4] = bytes.get(off..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let slice: [u8; 8] = bytes.get(off..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(slice))
}

fn read_exact_at(file: &mut fs::File, offset: u64, buf: &mut [u8]) -> Option<()> {
    use std::io::{Read, Seek, SeekFrom};
    file.seek(SeekFrom::Start(offset)).ok()?;
    file.read_exact(buf).ok()
}

fn find_appimage_squashfs_offset(file: &mut fs::File, file_len: u64) -> Option<u64> {
    if file_len < 96 {
        return None;
    }
    let mut head = [0u8; 64];
    read_exact_at(file, 0, &mut head)?;

    if &head[0..4] == b"hsqs" {
        return Some(0);
    }
    if &head[0..4] != b"\x7fELF" {
        return None;
    }

    let ei_class = head[4];
    let ei_data = head[5];
    let (e_shoff, e_shentsize, e_shnum) = match (ei_class, ei_data) {
        (1, 1) => (
            u32::from_le_bytes(head[32..36].try_into().ok()?) as u64,
            u16::from_le_bytes(head[46..48].try_into().ok()?) as u64,
            u16::from_le_bytes(head[48..50].try_into().ok()?) as u64,
        ),
        (1, 2) => (
            u32::from_be_bytes(head[32..36].try_into().ok()?) as u64,
            u16::from_be_bytes(head[46..48].try_into().ok()?) as u64,
            u16::from_be_bytes(head[48..50].try_into().ok()?) as u64,
        ),
        (2, 1) => (
            u64::from_le_bytes(head[40..48].try_into().ok()?),
            u16::from_le_bytes(head[58..60].try_into().ok()?) as u64,
            u16::from_le_bytes(head[60..62].try_into().ok()?) as u64,
        ),
        (2, 2) => (
            u64::from_be_bytes(head[40..48].try_into().ok()?),
            u16::from_be_bytes(head[58..60].try_into().ok()?) as u64,
            u16::from_be_bytes(head[60..62].try_into().ok()?) as u64,
        ),
        _ => return None,
    };

    let sq_offset = e_shoff.checked_add(e_shentsize.checked_mul(e_shnum)?)?;
    if sq_offset.checked_add(96)? > file_len {
        return None;
    }
    let mut magic = [0u8; 4];
    read_exact_at(file, sq_offset, &mut magic)?;
    (&magic == b"hsqs").then_some(sq_offset)
}

fn read_squashfs_superblock(file: &mut fs::File, file_len: u64) -> Option<SquashFsSuperblock> {
    let sq_offset = find_appimage_squashfs_offset(file, file_len)?;
    let mut sb = [0u8; 96];
    read_exact_at(file, sq_offset, &mut sb)?;
    if &sb[0..4] != b"hsqs" {
        return None;
    }

    let block_size = read_u32_le(&sb, 12)?;
    let fragments = read_u32_le(&sb, 16)?;
    let compression = read_u16_le(&sb, 20)?;
    let block_log = read_u16_le(&sb, 22)?;
    let s_major = read_u16_le(&sb, 28)?;
    let s_minor = read_u16_le(&sb, 30)?;
    let root_inode = read_u64_le(&sb, 32)?;
    let bytes_used = read_u64_le(&sb, 40)?;
    let inode_table_start = read_u64_le(&sb, 64)?;
    let directory_table_start = read_u64_le(&sb, 72)?;
    let fragment_table_start = read_u64_le(&sb, 80)?;

    if s_major != 4 || s_minor != 0 {
        return None;
    }
    if !(4096..=MAX_SQUASHFS_BLOCK_SIZE as u32).contains(&block_size)
        || !block_size.is_power_of_two()
        || block_log > 20
        || (1u32 << block_log) != block_size
    {
        return None;
    }
    let sq_len = file_len.checked_sub(sq_offset)?;
    if !(96..=sq_len).contains(&bytes_used) {
        return None;
    }
    let in_bounds = |off: u64| (96..bytes_used).contains(&off);
    if !in_bounds(inode_table_start) || !in_bounds(directory_table_start) {
        return None;
    }
    if fragment_table_start != u64::MAX && !in_bounds(fragment_table_start) {
        return None;
    }

    Some(SquashFsSuperblock {
        sq_offset,
        bytes_used,
        block_size,
        fragments,
        compression,
        root_inode,
        inode_table_start,
        directory_table_start,
        fragment_table_start,
    })
}

fn decompress_squashfs_block(comp_id: u16, raw: &[u8], max_out: usize) -> Option<Vec<u8>> {
    use std::io::Read;

    match comp_id {
        1 => {
            let mut decoder = flate2::read::ZlibDecoder::new(raw).take(max_out as u64 + 1);
            let mut out = Vec::new();
            decoder.read_to_end(&mut out).ok()?;
            (out.len() <= max_out).then_some(out)
        }
        2 => {
            validate_lzma_dict_size(raw, MAX_SQUASHFS_LZMA_DICT_BYTES).ok()?;
            let mut reader = std::io::Cursor::new(raw);
            let mut writer = BoundedVecWriter::new(max_out);
            lzma_rs::lzma_decompress(&mut reader, &mut writer).ok()?;
            Some(writer.buf)
        }
        4 => {
            validate_xz_dict_size_slice(raw, MAX_SQUASHFS_LZMA_DICT_BYTES).ok()?;
            let mut reader = std::io::Cursor::new(raw);
            let mut writer = BoundedVecWriter::new(max_out);
            lzma_rs::xz_decompress(&mut reader, &mut writer).ok()?;
            Some(writer.buf)
        }
        6 => {
            let decoder = ruzstd::decoding::StreamingDecoder::new(raw).ok()?;
            let mut limited = decoder.take(max_out as u64 + 1);
            let mut out = Vec::new();
            limited.read_to_end(&mut out).ok()?;
            (out.len() <= max_out).then_some(out)
        }
        _ => None,
    }
}

fn read_squashfs_metadata_bytes(
    file: &mut fs::File,
    sb: &SquashFsSuperblock,
    table_start: u64,
    block_offset: u64,
    byte_offset: u16,
    len: usize,
) -> Option<Vec<u8>> {
    if len == 0 {
        return Some(Vec::new());
    }
    if len > MAX_SQUASHFS_METADATA_READ
        || usize::from(byte_offset) >= MAX_SQUASHFS_METADATA_BLOCK
        || !sb.is_valid_sq_offset(table_start)
    {
        return None;
    }

    let sq_end = sb.sq_end()?;
    let mut pos = sb
        .sq_offset
        .checked_add(table_start)?
        .checked_add(block_offset)?;
    let mut skip = usize::from(byte_offset);
    let mut out = Vec::with_capacity(len);
    let mut blocks_read = 0usize;

    while out.len() < len {
        blocks_read += 1;
        if blocks_read > 16 || pos.checked_add(2)? > sq_end {
            return None;
        }
        let mut hdr_bytes = [0u8; 2];
        read_exact_at(file, pos, &mut hdr_bytes)?;
        let hdr = u16::from_le_bytes(hdr_bytes);
        let uncompressed = (hdr & 0x8000) != 0;
        let disk_len = usize::from(hdr & 0x7FFF);
        if disk_len == 0 || disk_len > MAX_SQUASHFS_METADATA_BLOCK {
            return None;
        }
        let data_pos = pos.checked_add(2)?;
        if data_pos.checked_add(disk_len as u64)? > sq_end {
            return None;
        }
        let mut raw = vec![0u8; disk_len];
        read_exact_at(file, data_pos, &mut raw)?;
        pos = data_pos.checked_add(disk_len as u64)?;

        let decoded = if uncompressed {
            raw
        } else {
            decompress_squashfs_block(sb.compression, &raw, MAX_SQUASHFS_METADATA_BLOCK)?
        };
        if skip > decoded.len() {
            return None;
        }
        let available = &decoded[skip..];
        skip = 0;
        let take = available.len().min(len - out.len());
        out.extend_from_slice(&available[..take]);
    }

    Some(out)
}

#[derive(Debug)]
struct SquashFsDirEntry {
    name: String,
    entry_type: u16,
    inode_ref: u64,
}

fn read_squashfs_dir_entries(
    file: &mut fs::File,
    sb: &SquashFsSuperblock,
    dir_inode_ref: u64,
) -> Option<Vec<SquashFsDirEntry>> {
    let block_offset = dir_inode_ref >> 16;
    let byte_offset = (dir_inode_ref & 0xFFFF) as u16;

    let head = read_squashfs_metadata_bytes(
        file,
        sb,
        sb.inode_table_start,
        block_offset,
        byte_offset,
        16,
    )?;
    let inode_type = read_u16_le(&head, 0)?;

    let (dir_block_start, dir_byte_offset, entries_len) = match inode_type {
        1 => {
            let full = read_squashfs_metadata_bytes(
                file,
                sb,
                sb.inode_table_start,
                block_offset,
                byte_offset,
                32,
            )?;
            let dir_block_start = u64::from(read_u32_le(&full, 16)?);
            let file_size = usize::from(read_u16_le(&full, 24)?);
            let dir_byte_offset = read_u16_le(&full, 26)?;
            (
                dir_block_start,
                dir_byte_offset,
                file_size.saturating_sub(3),
            )
        }
        8 => {
            let full = read_squashfs_metadata_bytes(
                file,
                sb,
                sb.inode_table_start,
                block_offset,
                byte_offset,
                40,
            )?;
            let file_size = usize::try_from(read_u32_le(&full, 20)?).ok()?;
            let dir_block_start = u64::from(read_u32_le(&full, 24)?);
            let dir_byte_offset = read_u16_le(&full, 34)?;
            (
                dir_block_start,
                dir_byte_offset,
                file_size.saturating_sub(3),
            )
        }
        _ => return None,
    };

    if entries_len == 0 || entries_len > MAX_SQUASHFS_METADATA_READ {
        return None;
    }

    let raw_entries = read_squashfs_metadata_bytes(
        file,
        sb,
        sb.directory_table_start,
        dir_block_start,
        dir_byte_offset,
        entries_len,
    )?;

    let mut entries = Vec::new();
    let mut cursor = 0usize;
    while cursor < raw_entries.len() {
        if cursor.checked_add(12)? > raw_entries.len() {
            return None;
        }
        let count = usize::try_from(read_u32_le(&raw_entries, cursor)?).ok()?;
        let start_block = u64::from(read_u32_le(&raw_entries, cursor + 4)?);
        cursor += 12;

        if count >= 256 {
            return None;
        }
        for _ in 0..=count {
            if entries.len() >= MAX_SQUASHFS_ROOT_ENTRIES
                || cursor.checked_add(8)? > raw_entries.len()
            {
                return None;
            }
            let entry_offset = u64::from(read_u16_le(&raw_entries, cursor)?);
            let entry_type = read_u16_le(&raw_entries, cursor + 4)?;
            let name_len = usize::from(read_u16_le(&raw_entries, cursor + 6)?) + 1;
            cursor += 8;
            if name_len > 256 || cursor.checked_add(name_len)? > raw_entries.len() {
                return None;
            }
            let name_bytes = &raw_entries[cursor..cursor + name_len];
            cursor += name_len;
            if let Ok(name) = std::str::from_utf8(name_bytes) {
                if name.is_empty()
                    || name == "."
                    || name == ".."
                    || name.contains('/')
                    || name.contains('\0')
                {
                    return None;
                }
                entries.push(SquashFsDirEntry {
                    name: name.to_string(),
                    entry_type,
                    inode_ref: (start_block << 16) | entry_offset,
                });
            }
        }
    }

    Some(entries)
}

fn read_squashfs_symlink_target(
    file: &mut fs::File,
    sb: &SquashFsSuperblock,
    inode_ref: u64,
) -> Option<String> {
    let block_offset = inode_ref >> 16;
    let byte_offset = (inode_ref & 0xFFFF) as u16;
    let hdr = read_squashfs_metadata_bytes(
        file,
        sb,
        sb.inode_table_start,
        block_offset,
        byte_offset,
        24,
    )?;
    let inode_type = read_u16_le(&hdr, 0)?;
    if inode_type != 3 && inode_type != 10 {
        return None;
    }
    let target_size = usize::try_from(read_u32_le(&hdr, 20)?).ok()?;
    if target_size == 0 || target_size > 256 {
        return None;
    }
    let full = read_squashfs_metadata_bytes(
        file,
        sb,
        sb.inode_table_start,
        block_offset,
        byte_offset,
        24 + target_size,
    )?;
    let target = std::str::from_utf8(&full[24..24 + target_size]).ok()?;
    Some(target.to_string())
}

fn read_squashfs_data_block(
    file: &mut fs::File,
    sb: &SquashFsSuperblock,
    abs_offset: u64,
    raw_size: u32,
) -> Option<Vec<u8>> {
    let uncompressed = (raw_size & (1 << 24)) != 0;
    let disk_size = (raw_size & 0x00FF_FFFF) as usize;
    if disk_size == 0 {
        return Some(vec![0u8; sb.block_size as usize]);
    }
    let sq_data_start = sb.sq_offset.checked_add(96)?;
    let sq_end = sb.sq_end()?;
    let max_disk_size = if uncompressed {
        sb.block_size as usize
    } else {
        MAX_SQUASHFS_BLOCK_SIZE + 4096
    };
    if abs_offset < sq_data_start
        || disk_size > max_disk_size
        || abs_offset.checked_add(disk_size as u64)? > sq_end
    {
        return None;
    }
    let mut raw = vec![0u8; disk_size];
    read_exact_at(file, abs_offset, &mut raw)?;
    if uncompressed {
        Some(raw)
    } else {
        decompress_squashfs_block(sb.compression, &raw, sb.block_size as usize)
    }
}

fn read_squashfs_file_bytes(
    file: &mut fs::File,
    sb: &SquashFsSuperblock,
    inode_ref: u64,
) -> Option<Vec<u8>> {
    let block_offset = inode_ref >> 16;
    let byte_offset = (inode_ref & 0xFFFF) as u16;
    let head = read_squashfs_metadata_bytes(
        file,
        sb,
        sb.inode_table_start,
        block_offset,
        byte_offset,
        16,
    )?;
    let inode_type = read_u16_le(&head, 0)?;

    let (header_len, blocks_start, file_size, fragment_index, fragment_offset) = match inode_type {
        2 => {
            let full = read_squashfs_metadata_bytes(
                file,
                sb,
                sb.inode_table_start,
                block_offset,
                byte_offset,
                32,
            )?;
            (
                32usize,
                u64::from(read_u32_le(&full, 16)?),
                u64::from(read_u32_le(&full, 28)?),
                read_u32_le(&full, 20)?,
                read_u32_le(&full, 24)?,
            )
        }
        9 => {
            let full = read_squashfs_metadata_bytes(
                file,
                sb,
                sb.inode_table_start,
                block_offset,
                byte_offset,
                56,
            )?;
            (
                56usize,
                read_u64_le(&full, 16)?,
                read_u64_le(&full, 24)?,
                read_u32_le(&full, 44)?,
                read_u32_le(&full, 48)?,
            )
        }
        _ => return None,
    };

    if file_size == 0 || file_size > MAX_EMBEDDED_DESKTOP_BYTES {
        return None;
    }

    let bs = u64::from(sb.block_size);
    let num_full_blocks = if fragment_index == SQUASHFS_NO_FRAGMENT {
        file_size.div_ceil(bs)
    } else {
        file_size / bs
    };
    let num_full_blocks_usize = usize::try_from(num_full_blocks).ok()?;
    let inode_total_len = header_len.checked_add(num_full_blocks_usize.checked_mul(4)?)?;
    let inode_bytes = read_squashfs_metadata_bytes(
        file,
        sb,
        sb.inode_table_start,
        block_offset,
        byte_offset,
        inode_total_len,
    )?;

    let target_len = usize::try_from(file_size).ok()?;
    let mut out = Vec::with_capacity(target_len);

    if num_full_blocks_usize > 0 {
        if !sb.is_valid_sq_offset(blocks_start) {
            return None;
        }
        let mut data_pos = sb.sq_offset.checked_add(blocks_start)?;
        for i in 0..num_full_blocks_usize {
            let raw_size = read_u32_le(&inode_bytes, header_len + i * 4)?;
            let disk_size = u64::from(raw_size & 0x00FF_FFFF);
            let decoded = read_squashfs_data_block(file, sb, data_pos, raw_size)?;
            data_pos = data_pos.checked_add(disk_size)?;
            let want = (sb.block_size as usize).min(target_len.saturating_sub(out.len()));
            if decoded.len() < want {
                return None;
            }
            out.extend_from_slice(&decoded[..want]);
        }
    }

    if fragment_index != SQUASHFS_NO_FRAGMENT && out.len() < target_len {
        if fragment_index >= sb.fragments || sb.fragment_table_start == u64::MAX {
            return None;
        }
        let sq_end = sb.sq_end()?;
        let meta_idx = u64::from(fragment_index / 512);
        let entry_idx = usize::try_from(fragment_index % 512).ok()?;
        let ptr_pos = sb
            .sq_offset
            .checked_add(sb.fragment_table_start)?
            .checked_add(meta_idx.checked_mul(8)?)?;
        if ptr_pos.checked_add(8)? > sq_end {
            return None;
        }
        let mut ptr_bytes = [0u8; 8];
        read_exact_at(file, ptr_pos, &mut ptr_bytes)?;
        let frag_meta_start = u64::from_le_bytes(ptr_bytes);
        if !sb.is_valid_sq_offset(frag_meta_start) {
            return None;
        }

        let entry_bytes = read_squashfs_metadata_bytes(
            file,
            sb,
            frag_meta_start,
            0,
            u16::try_from(entry_idx * 16).ok()?,
            16,
        )?;
        let frag_start = read_u64_le(&entry_bytes, 0)?;
        if !sb.is_valid_sq_offset(frag_start) {
            return None;
        }
        let frag_raw_size = read_u32_le(&entry_bytes, 8)?;
        let frag_data = read_squashfs_data_block(
            file,
            sb,
            sb.sq_offset.checked_add(frag_start)?,
            frag_raw_size,
        )?;
        let frag_off = usize::try_from(fragment_offset).ok()?;
        let need = target_len - out.len();
        let frag_end = frag_off.checked_add(need)?;
        out.extend_from_slice(frag_data.get(frag_off..frag_end)?);
    }

    (out.len() == target_len).then_some(out)
}

fn resolve_squashfs_relative_file(
    file: &mut fs::File,
    sb: &SquashFsSuperblock,
    rel_path: &str,
) -> Option<Vec<u8>> {
    let trimmed = rel_path.trim().trim_start_matches("./");
    if trimmed.is_empty() || trimmed.starts_with('/') {
        return None;
    }
    let parts: Vec<&str> = trimmed.split('/').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() || parts.len() > 6 || parts.contains(&"..") || parts.contains(&".") {
        return None;
    }

    let mut current_dir = sb.root_inode;
    for (idx, part) in parts.iter().enumerate() {
        let entries = read_squashfs_dir_entries(file, sb, current_dir)?;
        let entry = entries.into_iter().find(|e| e.name == *part)?;
        if idx + 1 == parts.len() {
            if entry.entry_type == 2 || entry.entry_type == 9 {
                return read_squashfs_file_bytes(file, sb, entry.inode_ref);
            }
            return None;
        }
        if entry.entry_type != 1 && entry.entry_type != 8 {
            return None;
        }
        current_dir = entry.inode_ref;
    }
    None
}

fn parse_desktop_x_appimage_version(content: &str) -> Option<String> {
    let mut in_entry = false;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if in_entry {
                break;
            }
            in_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_entry {
            continue;
        }
        if let Some((key, val)) = line.split_once('=')
            && key.trim() == "X-AppImage-Version"
            && let Some(ver) = validate_detected_version(val)
        {
            return Some(ver);
        }
    }
    None
}

/// Purely read-only inspection of a Type 2 `.AppImage`'s embedded SquashFS v4.0
/// root `.desktop` metadata to extract a validated `X-AppImage-Version=`.
///
/// Security invariants:
/// - Never executes the AppImage binary or invokes external unpackers.
/// - Rejects symlinks and non-regular files.
/// - Strictly bounds all seeks, metadata reads, file sizes (<= 64 KiB), and block
///   decompression (<= 1 MiB) so malformed or adversarial archives cannot OOM or hang.
pub fn read_embedded_appimage_version(appimage_path: &Path) -> Option<String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let sym_meta = fs::symlink_metadata(appimage_path).ok()?;
    if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
        return None;
    }
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(LINUX_O_NOFOLLOW)
        .open(appimage_path)
        .ok()?;
    let open_meta = file.metadata().ok()?;
    if !open_meta.is_file()
        || open_meta.dev() != sym_meta.dev()
        || open_meta.ino() != sym_meta.ino()
    {
        return None;
    }

    let sb = read_squashfs_superblock(&mut file, open_meta.len())?;
    let mut root_entries = read_squashfs_dir_entries(&mut file, &sb, sb.root_inode)?;
    root_entries.sort_by(|a, b| a.name.cmp(&b.name));

    let mut inspected = 0usize;
    for entry in root_entries {
        if !entry.name.to_ascii_lowercase().ends_with(".desktop") {
            continue;
        }
        inspected += 1;
        if inspected > MAX_EMBEDDED_DESKTOP_FILES {
            break;
        }
        let bytes = match entry.entry_type {
            2 | 9 => read_squashfs_file_bytes(&mut file, &sb, entry.inode_ref),
            3 | 10 => read_squashfs_symlink_target(&mut file, &sb, entry.inode_ref)
                .and_then(|target| resolve_squashfs_relative_file(&mut file, &sb, &target)),
            _ => None,
        };
        if let Some(raw) = bytes
            && let Ok(text) = std::str::from_utf8(&raw)
            && let Some(ver) = parse_desktop_x_appimage_version(text)
        {
            return Some(ver);
        }
    }

    None
}

/// Strictly read-only version detection for an `.AppImage` at `appimage_path`:
/// 1. Extracts a version token from the filename (e.g. `Joplin-3.7.27.AppImage`).
/// 2. Checks `~/.local/share/applications/*.desktop` for an entry whose `Exec=` /
///    `TryExec=` points to `appimage_path` and reads its validated `X-AppImage-Version=`.
/// 3. Checks for a regular, non-symlink sibling `VERSION` / `version` / `Version`
///    file (<= 64 bytes) in the same directory as the AppImage.
/// 4. Inspects the AppImage's embedded SquashFS v4.0 root `.desktop` metadata
///    purely read-only (never executing the binary) for `X-AppImage-Version=`.
pub fn detect_appimage_version(
    appimage_path: &Path,
    desktop_entries_dir: &Path,
    home_dir: &Path,
) -> Option<String> {
    extract_appimage_version_from_path(appimage_path)
        .or_else(|| read_desktop_appimage_version(appimage_path, desktop_entries_dir, home_dir))
        .or_else(|| read_sibling_version_file(appimage_path))
        .or_else(|| read_embedded_appimage_version(appimage_path))
}

/// Read-only scan of `~/Applications` and `~/.local/share/applications/*.desktop`
/// for user-space `.AppImage` apps (`has_system_repo = false`).
pub fn scan_user_appimages_in(
    applications_dir: &Path,
    desktop_entries_dir: &Path,
    home_dir: &Path,
) -> Vec<ScannedApp> {
    scan_user_appimages_in_dirs(applications_dir, &[], desktop_entries_dir, home_dir)
}

/// Read-only scan of `~/Applications`, any additional user AppImage directories
/// (such as `default_appimage_dir`), and `~/.local/share/applications/*.desktop`.
pub fn scan_user_appimages_in_dirs(
    applications_dir: &Path,
    extra_dirs: &[PathBuf],
    desktop_entries_dir: &Path,
    home_dir: &Path,
) -> Vec<ScannedApp> {
    let mut by_path: BTreeMap<PathBuf, ScannedApp> = BTreeMap::new();

    // 1. Scan ~/Applications and optional extra directories (up to 1 subdirectory level deep).
    let mut appimage_files = Vec::new();
    collect_appimage_files(applications_dir, 1, &mut appimage_files);
    for extra in extra_dirs {
        collect_appimage_files(extra, 1, &mut appimage_files);
    }
    appimage_files.sort();

    for path in appimage_files {
        let Some(filename) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        let (name, mut version) = strip_appimage_filename_metadata(filename);
        if version.is_empty()
            && let Some(ver) =
                read_sibling_version_file(&path).or_else(|| read_embedded_appimage_version(&path))
        {
            version = ver;
        }
        let origin = format_user_path_origin(&path, home_dir);
        by_path.entry(key).or_insert(ScannedApp {
            name,
            package_name: filename.to_string(),
            version,
            format: PackageFormat::Appimage,
            has_system_repo: false,
            source_origin: origin,
            detected_path: Some(path),
            matched_recipe_id: None,
            already_tracked: false,
        });
    }

    // 2. Scan ~/.local/share/applications/*.desktop for .AppImage paths.
    if let Ok(entries) = fs::read_dir(desktop_entries_dir) {
        let mut desktop_paths: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("desktop"))
            })
            .collect();
        desktop_paths.sort();

        for desktop_path in desktop_paths {
            let Ok(meta) = fs::metadata(&desktop_path) else {
                continue;
            };
            if !meta.is_file() || meta.len() > 256 * 1024 {
                continue;
            }
            let Ok(content) = fs::read_to_string(&desktop_path) else {
                continue;
            };

            let mut in_desktop_entry = false;
            let mut hidden = false;
            let mut desktop_name: Option<String> = None;
            let mut appimage_path: Option<PathBuf> = None;
            let mut appimage_version: Option<String> = None;

            for raw_line in content.lines() {
                let line = raw_line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if line.starts_with('[') && line.ends_with(']') {
                    in_desktop_entry = line == "[Desktop Entry]";
                    continue;
                }
                if !in_desktop_entry {
                    continue;
                }
                if let Some((k, v)) = line.split_once('=') {
                    let key = k.trim();
                    let val = v.trim();
                    match key {
                        "Hidden" if val.eq_ignore_ascii_case("true") => {
                            hidden = true;
                        }
                        "Name" if desktop_name.is_none() && !val.is_empty() => {
                            let clean = sanitize_desktop_name(val);
                            if !clean.is_empty() {
                                desktop_name = Some(clean);
                            }
                        }
                        "Exec" if appimage_path.is_none() => {
                            appimage_path = extract_appimage_path_from_exec(val);
                        }
                        "TryExec" if appimage_path.is_none() => {
                            appimage_path = extract_appimage_path_from_try_exec(val);
                        }
                        "X-AppImage-Version" if !val.is_empty() => {
                            appimage_version = validate_detected_version(val);
                        }
                        _ => {}
                    }
                }
            }

            if hidden {
                continue;
            }
            let Some(raw_target) = appimage_path else {
                continue;
            };
            let target = expand_home_prefix_path(&raw_target, home_dir);
            let Some(key) = resolve_target_within_home(&target, home_dir) else {
                continue;
            };
            let Some(filename) = target
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string)
            else {
                continue;
            };
            let (fallback_name, fallback_ver) = strip_appimage_filename_metadata(&filename);
            let fallback_name = sanitize_desktop_name(&fallback_name);

            if let Some(existing) = by_path.get_mut(&key) {
                if let Some(dn) = desktop_name {
                    existing.name = dn;
                }
                if existing.version.is_empty()
                    && let Some(ver) = appimage_version
                {
                    existing.version = ver;
                }
            } else {
                let origin = format_user_path_origin(&target, home_dir);
                let detected_path = if is_regular_file_no_symlink(&key) {
                    Some(key.clone())
                } else {
                    None
                };
                let resolved_version = appimage_version
                    .or_else(|| (!fallback_ver.is_empty()).then_some(fallback_ver))
                    .or_else(|| detected_path.as_deref().and_then(read_sibling_version_file))
                    .or_else(|| {
                        detected_path
                            .as_deref()
                            .and_then(read_embedded_appimage_version)
                    })
                    .unwrap_or_default();
                by_path.insert(
                    key,
                    ScannedApp {
                        name: desktop_name.unwrap_or(fallback_name),
                        package_name: filename,
                        version: resolved_version,
                        format: PackageFormat::Appimage,
                        has_system_repo: false,
                        source_origin: origin,
                        detected_path,
                        matched_recipe_id: None,
                        already_tracked: false,
                    },
                );
            }
        }
    }

    by_path.into_values().collect()
}

fn run_version_query(bin: &str, args: &[&str]) -> Option<String> {
    let resolved = resolve_trusted_binary(bin)?;
    let output = Command::new(resolved).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() { None } else { Some(text) }
}

fn is_executable(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

fn read_os_pretty_name() -> Option<String> {
    let content = fs::read_to_string("/etc/os-release").ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
            return Some(rest.trim().trim_matches('"').to_string());
        }
    }
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("NAME=") {
            return Some(rest.trim().trim_matches('"').to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fedora_host() -> HostCapabilities {
        HostCapabilities {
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
        }
    }

    fn arch_host() -> HostCapabilities {
        HostCapabilities {
            distro_name: "Arch Linux".to_string(),
            has_dnf: false,
            has_zypper: false,
            has_rpm: false,
            has_apt: false,
            has_dpkg_query: false,
            has_pacman: true,
            has_flatpak: false,
            has_sudo: true,
            has_pkexec: true,
        }
    }

    fn debian_host() -> HostCapabilities {
        HostCapabilities {
            distro_name: "Debian".to_string(),
            has_dnf: false,
            has_zypper: false,
            has_rpm: false,
            has_apt: true,
            has_dpkg_query: true,
            has_pacman: false,
            has_flatpak: true,
            has_sudo: true,
            has_pkexec: true,
        }
    }

    fn pkg(format: PackageFormat, track_only: bool) -> PackageConfig {
        PackageConfig {
            format,
            installed_package_name: None,
            track_only,
            download_dir: None,
        }
    }

    #[test]
    fn capability_matrix_decouples_tracking_from_host_install() {
        let fedora = fedora_host();
        assert_eq!(
            fedora.capability_for(&pkg(PackageFormat::Rpm, false)),
            InstallCapability::InstallableRequiresElevation {
                manager: NativePackageManager::Dnf
            }
        );
        assert!(matches!(
            fedora.capability_for(&pkg(PackageFormat::Deb, false)),
            InstallCapability::DownloadOnly { .. }
        ));
        assert!(matches!(
            fedora.capability_for(&pkg(PackageFormat::ArchPkg, false)),
            InstallCapability::DownloadOnly { .. }
        ));
        assert_eq!(
            fedora.capability_for(&pkg(PackageFormat::Appimage, false)),
            InstallCapability::InstallableRootless
        );
        assert!(matches!(
            fedora.capability_for(&pkg(PackageFormat::Rpm, true)),
            InstallCapability::DownloadOnly { .. }
        ));

        let arch = arch_host();
        assert_eq!(
            arch.capability_for(&pkg(PackageFormat::ArchPkg, false)),
            InstallCapability::InstallableRequiresElevation {
                manager: NativePackageManager::Pacman
            }
        );
        assert!(matches!(
            arch.capability_for(&pkg(PackageFormat::Deb, false)),
            InstallCapability::DownloadOnly { .. }
        ));
        assert_eq!(
            arch.capability_for(&pkg(PackageFormat::Tarball, false)),
            InstallCapability::InstallableRootless
        );

        let debian = debian_host();
        assert_eq!(
            debian.capability_for(&pkg(PackageFormat::Deb, false)),
            InstallCapability::InstallableRequiresElevation {
                manager: NativePackageManager::Apt
            }
        );
        assert_eq!(
            debian.capability_for(&pkg(PackageFormat::Binary, false)),
            InstallCapability::InstallableRootless
        );
        assert_eq!(
            debian.capability_for(&pkg(PackageFormat::Flatpak, false)),
            InstallCapability::InstallableRootless
        );
        assert!(matches!(
            debian.capability_for(&pkg(PackageFormat::Flatpak, true)),
            InstallCapability::DownloadOnly { .. }
        ));
        assert!(matches!(
            arch.capability_for(&pkg(PackageFormat::Flatpak, false)),
            InstallCapability::DownloadOnly { .. }
        ));
    }

    #[test]
    fn resolve_trusted_binary_rejects_paths_and_resolves_from_trusted_dirs() {
        assert!(resolve_trusted_binary("").is_none());
        assert!(resolve_trusted_binary("../sh").is_none());
        assert!(resolve_trusted_binary("/bin/sh").is_none());
        assert!(resolve_trusted_binary("nonexistent-getve-test-binary").is_none());
        let sh = resolve_trusted_binary("sh").expect("sh should exist in trusted system dir");
        assert!(TRUSTED_BIN_DIRS.iter().any(|dir| sh.starts_with(dir)));
    }

    #[test]
    fn parses_fedora_dnf_and_rpm_fallback_outputs() {
        let dnf_installed = "\
bash\t5.2.37\tfedora
curl\t8.11.1\tupdates
legacy-base\t1.0.0\t<unknown>
proton-mail\t1.17.0\t@commandline
rustdesk\t1.5.5\t@@commandline
orphan-pkg\t2.3.4\tfedora
rpm-side-install\t0.9.0\t<unknown>
";
        let dnf_extras = "proton-mail\norphan-pkg\nrpm-side-install\n";

        let scanned = parse_fedora_dnf_output(dnf_installed, Some(dnf_extras));
        let by_name: HashMap<&str, &ScannedApp> = scanned
            .iter()
            .map(|a| (a.package_name.as_str(), a))
            .collect();

        assert!(by_name["bash"].has_system_repo);
        assert_eq!(by_name["bash"].source_origin, "fedora");
        assert_eq!(by_name["bash"].format, PackageFormat::Rpm);

        assert!(by_name["curl"].has_system_repo);
        assert!(by_name["legacy-base"].has_system_repo);

        assert!(!by_name["proton-mail"].has_system_repo);
        assert_eq!(by_name["proton-mail"].source_origin, "@commandline");

        assert!(!by_name["rustdesk"].has_system_repo);
        assert_eq!(by_name["rustdesk"].source_origin, "@@commandline");

        assert!(!by_name["orphan-pkg"].has_system_repo);
        assert!(by_name["orphan-pkg"].source_origin.contains("unlinked"));

        assert!(!by_name["rpm-side-install"].has_system_repo);
        assert!(
            by_name["rpm-side-install"]
                .source_origin
                .contains("unlinked")
        );

        let rpm_fallback = "\
gpg-pubkey\t1234abcd\t(none)
proton-mail\t1.17.0\tProton AG
custom-tool\t0.4.2\t(none)
";
        let fallback_apps = parse_rpm_qa_output(rpm_fallback);
        assert_eq!(fallback_apps.len(), 2);
        assert!(fallback_apps.iter().all(|a| !a.has_system_repo));
        assert!(
            fallback_apps
                .iter()
                .any(|a| a.package_name == "proton-mail" && a.source_origin == "rpm (Proton AG)")
        );
        assert!(
            fallback_apps
                .iter()
                .any(|a| a.package_name == "custom-tool" && a.source_origin == "rpm (local query)")
        );
    }

    #[test]
    fn parses_arch_pacman_sync_and_foreign_outputs() {
        let all = "\
linux 6.12.7.arch1-1
ripgrep 14.1.1-1
proton-mail-bin 1.17.0-1
anicraft 0.4.0-1
";
        let foreign = "\
proton-mail-bin 1.17.0-1
anicraft 0.4.0-1
";
        let scanned = parse_pacman_output(all, foreign);
        let by_name: HashMap<&str, &ScannedApp> = scanned
            .iter()
            .map(|a| (a.package_name.as_str(), a))
            .collect();

        assert_eq!(by_name.len(), 4);
        assert!(by_name["linux"].has_system_repo);
        assert!(by_name["ripgrep"].has_system_repo);
        assert!(!by_name["proton-mail-bin"].has_system_repo);
        assert!(!by_name["anicraft"].has_system_repo);
        assert_eq!(by_name["anicraft"].format, PackageFormat::ArchPkg);
        assert_eq!(by_name["anicraft"].version, "0.4.0-1");
        assert!(by_name["anicraft"].source_origin.contains("pacman -Qm"));
    }

    #[test]
    fn parses_debian_dpkg_and_apt_local_outputs() {
        let dpkg = "\
bash\t5.2.21-2ubuntu4\tinstall ok installed
curl:amd64\t8.5.0-2ubuntu10.6\tinstall ok installed
proton-mail\t1.17.0\tinstall ok installed
removed-pkg\t1.0.0\tdeinstall ok config-files
";
        let apt = "\
Listing...
bash/noble,now 5.2.21-2ubuntu4 amd64 [installed]
curl/noble-updates,noble-security,now 8.5.0-2ubuntu10.6 amd64 [installed,automatic]
proton-mail/now 1.17.0 amd64 [installed,local]
";
        let scanned = parse_debian_output(Some(dpkg), Some(apt));
        let by_name: HashMap<&str, &ScannedApp> = scanned
            .iter()
            .map(|a| (a.package_name.as_str(), a))
            .collect();

        assert_eq!(by_name.len(), 3);
        assert!(!by_name.contains_key("removed-pkg"));
        assert!(by_name["bash"].has_system_repo);
        assert_eq!(by_name["bash"].source_origin, "noble");
        assert!(by_name["curl"].has_system_repo);
        assert_eq!(
            by_name["curl"].source_origin,
            "noble-updates,noble-security"
        );
        assert!(!by_name["proton-mail"].has_system_repo);
        assert_eq!(by_name["proton-mail"].format, PackageFormat::Deb);
        assert!(by_name["proton-mail"].source_origin.contains("local"));

        // APT-only fallback works too.
        let apt_only = parse_debian_output(None, Some(apt));
        assert_eq!(apt_only.len(), 3);
        assert!(
            apt_only
                .iter()
                .any(|a| a.package_name == "proton-mail" && !a.has_system_repo)
        );
    }

    #[test]
    fn scans_user_space_appimages_and_desktop_entries_without_duplicates() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let apps_dir = home.join("Applications");
        let nested_dir = apps_dir.join("Cursor");
        let desktop_dir = home.join(".local/share/applications");
        fs::create_dir_all(&nested_dir).unwrap();
        fs::create_dir_all(&desktop_dir).unwrap();

        let obsidian_path = apps_dir.join("Obsidian-1.7.4.AppImage");
        let cursor_path = nested_dir.join("Cursor-0.45.2-x86_64.AppImage");
        fs::write(&obsidian_path, b"fake-appimage").unwrap();
        fs::write(&cursor_path, b"fake-appimage").unwrap();
        // Non-AppImage file should be ignored.
        fs::write(apps_dir.join("notes.txt"), b"ignore").unwrap();

        // Desktop entry pointing to the same Obsidian AppImage enriches name without duplicating.
        fs::write(
            desktop_dir.join("obsidian.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=Obsidian Notes\nExec=\"{}\" %U\n",
                obsidian_path.display()
            ),
        )
        .unwrap();

        // Desktop entry pointing to an AppImage inside $HOME (outside ~/Applications)
        // with control and bidi characters in Name= that must be stripped.
        let custom_home_dir = home.join("CustomApps");
        fs::create_dir_all(&custom_home_dir).unwrap();
        let bambu_path = custom_home_dir.join("BambuStudio_ubuntu24.04-v1.10.0.AppImage");
        fs::write(&bambu_path, b"fake-appimage").unwrap();
        fs::write(
            desktop_dir.join("bambu.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=Bambu\u{202E} Studio\x07\x1b\nExec=env WAYLAND=1 {} %f\nX-AppImage-Version=1.10.0\n",
                bambu_path.display()
            ),
        )
        .unwrap();

        // Desktop entry pointing outside $HOME MUST be ignored (F11).
        let outside_dir = tmp.path().join("outside-home");
        fs::create_dir_all(&outside_dir).unwrap();
        let outside_app = outside_dir.join("Outside-1.0.AppImage");
        fs::write(&outside_app, b"fake-appimage").unwrap();
        fs::write(
            desktop_dir.join("outside.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=Outside App\nExec={}\n",
                outside_app.display()
            ),
        )
        .unwrap();

        // Symlink inside $HOME escaping outside $HOME MUST also be ignored (F11).
        let escape_link = home.join("escape-dir");
        std::os::unix::fs::symlink(&outside_dir, &escape_link).unwrap();
        fs::write(
            desktop_dir.join("escaped.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=Escaped App\nExec={}\n",
                escape_link.join("Outside-1.0.AppImage").display()
            ),
        )
        .unwrap();

        // Hidden desktop entry should be ignored.
        fs::write(
            desktop_dir.join("hidden.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nHidden=true\nName=Hidden App\nExec={}\n",
                home.join("Hidden-1.0.AppImage").display()
            ),
        )
        .unwrap();

        let scanned = scan_user_appimages_in(&apps_dir, &desktop_dir, &home);
        assert_eq!(scanned.len(), 3);
        assert!(
            scanned
                .iter()
                .all(|a| a.format == PackageFormat::Appimage && !a.has_system_repo)
        );
        assert!(
            !scanned
                .iter()
                .any(|a| a.package_name == "Outside-1.0.AppImage")
        );

        let obsidian = scanned
            .iter()
            .find(|a| a.package_name == "Obsidian-1.7.4.AppImage")
            .expect("obsidian detected");
        assert_eq!(obsidian.name, "Obsidian Notes");
        assert_eq!(obsidian.version, "1.7.4");
        assert_eq!(
            obsidian.source_origin,
            "~/Applications/Obsidian-1.7.4.AppImage"
        );

        let cursor = scanned
            .iter()
            .find(|a| a.package_name == "Cursor-0.45.2-x86_64.AppImage")
            .expect("cursor detected");
        assert_eq!(cursor.name, "Cursor");
        assert_eq!(cursor.version, "0.45.2");

        let bambu = scanned
            .iter()
            .find(|a| a.package_name == "BambuStudio_ubuntu24.04-v1.10.0.AppImage")
            .expect("bambu detected via desktop entry");
        assert_eq!(bambu.name, "Bambu Studio");
        assert_eq!(bambu.version, "1.10.0");
    }

    #[test]
    fn detects_unversioned_appimage_version_from_desktop_entry_and_sibling_version_file() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let joplin_dir = home.join(".joplin");
        let desktop_dir = home.join(".local/share/applications");
        fs::create_dir_all(&joplin_dir).unwrap();
        fs::create_dir_all(&desktop_dir).unwrap();

        let appimage = joplin_dir.join("Joplin.AppImage");
        fs::write(&appimage, b"fake-appimage").unwrap();

        // No filename version, no desktop entry, no VERSION file => None.
        assert_eq!(
            detect_appimage_version(&appimage, &desktop_dir, &home),
            None
        );

        // 1. Sibling VERSION file works (trims whitespace and strips optional 'v' prefix).
        let version_file = joplin_dir.join("VERSION");
        fs::write(&version_file, b"  v3.5.12\n").unwrap();
        assert_eq!(
            read_sibling_version_file(&appimage).as_deref(),
            Some("3.5.12")
        );
        assert_eq!(
            detect_appimage_version(&appimage, &desktop_dir, &home).as_deref(),
            Some("3.5.12")
        );

        // 2. Matching .desktop entry X-AppImage-Version= takes precedence over sibling VERSION.
        let desktop_file = desktop_dir.join("appimagekit-joplin.desktop");
        fs::write(
            &desktop_file,
            format!(
                "[Desktop Entry]\nType=Application\nName=Joplin\nExec=\"{}\" %U\nX-AppImage-Version=3.7.27\n",
                appimage.display()
            ),
        )
        .unwrap();
        assert_eq!(
            read_desktop_appimage_version(&appimage, &desktop_dir, &home).as_deref(),
            Some("3.7.27")
        );
        assert_eq!(
            detect_appimage_version(&appimage, &desktop_dir, &home).as_deref(),
            Some("3.7.27")
        );

        // Invalid X-AppImage-Version= is rejected and falls back to sibling VERSION file.
        fs::write(
            &desktop_file,
            format!(
                "[Desktop Entry]\nType=Application\nName=Joplin\nExec={} --no-sandbox\nX-AppImage-Version=not a version!\n",
                appimage.display()
            ),
        )
        .unwrap();
        assert_eq!(
            read_desktop_appimage_version(&appimage, &desktop_dir, &home),
            None
        );
        assert_eq!(
            detect_appimage_version(&appimage, &desktop_dir, &home).as_deref(),
            Some("3.5.12")
        );

        // Hidden .desktop entry is ignored.
        fs::write(
            &desktop_file,
            format!(
                "[Desktop Entry]\nType=Application\nHidden=true\nExec={}\nX-AppImage-Version=9.9.9\n",
                appimage.display()
            ),
        )
        .unwrap();
        assert_eq!(
            read_desktop_appimage_version(&appimage, &desktop_dir, &home),
            None
        );
        fs::remove_file(&desktop_file).unwrap();

        // 3. Sibling VERSION file rejects oversized (> 64 bytes), invalid, and symlink files.
        fs::write(&version_file, "1.2.3".to_string() + &" ".repeat(64)).unwrap();
        assert_eq!(read_sibling_version_file(&appimage), None);

        fs::write(&version_file, b"3.5.12\n3.5.13\n").unwrap();
        assert_eq!(read_sibling_version_file(&appimage), None);

        fs::write(&version_file, b"not-a-version").unwrap();
        assert_eq!(read_sibling_version_file(&appimage), None);

        fs::remove_file(&version_file).unwrap();
        let target_ver = home.join("real_version.txt");
        fs::write(&target_ver, b"3.6.0\n").unwrap();
        std::os::unix::fs::symlink(&target_ver, &version_file).unwrap();
        assert_eq!(read_sibling_version_file(&appimage), None);
        assert_eq!(
            detect_appimage_version(&appimage, &desktop_dir, &home),
            None
        );

        // 4. Lowercase sibling `version` file is also accepted.
        fs::remove_file(&version_file).unwrap();
        let lower_version_file = joplin_dir.join("version");
        fs::write(&lower_version_file, b"3.7.21\n").unwrap();
        assert_eq!(
            read_sibling_version_file(&appimage).as_deref(),
            Some("3.7.21")
        );
    }

    /// Builds a minimal, valid AppImage Type 2 binary (ELF64 header + SquashFS v4.0
    /// image containing a single root `.desktop` file) for read-only metadata tests.
    fn build_synthetic_type2_appimage(
        desktop_filename: &str,
        desktop_content: &[u8],
        comp_id: u16,
        compress_blocks: bool,
        use_fragment: bool,
    ) -> Vec<u8> {
        use std::io::Write;

        let compress_payload = |data: &[u8]| -> (Vec<u8>, bool) {
            if !compress_blocks {
                return (data.to_vec(), true);
            }
            match comp_id {
                1 => {
                    let mut enc =
                        flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
                    enc.write_all(data).unwrap();
                    (enc.finish().unwrap(), false)
                }
                4 => {
                    let mut out = Vec::new();
                    let mut input = std::io::Cursor::new(data);
                    lzma_rs::xz_compress(&mut input, &mut out).unwrap();
                    (out, false)
                }
                _ => (data.to_vec(), true),
            }
        };

        let make_meta_block = |data: &[u8]| -> Vec<u8> {
            let (payload, uncompressed) = compress_payload(data);
            let mut hdr = u16::try_from(payload.len()).unwrap();
            if uncompressed {
                hdr |= 0x8000;
            }
            let mut out = Vec::with_capacity(2 + payload.len());
            out.extend_from_slice(&hdr.to_le_bytes());
            out.extend_from_slice(&payload);
            out
        };

        // ELF64 stub ending at offset 128 (e_shoff=64, e_shentsize=64, e_shnum=1).
        let mut img = vec![0u8; 128];
        img[0..4].copy_from_slice(b"\x7fELF");
        img[4] = 2; // ELF64
        img[5] = 1; // little-endian
        img[6] = 1;
        img[8..11].copy_from_slice(b"AI\x02");
        img[40..48].copy_from_slice(&64u64.to_le_bytes()); // e_shoff
        img[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        img[60..62].copy_from_slice(&1u16.to_le_bytes()); // e_shnum

        let sq_start = img.len();
        img.resize(sq_start + 96, 0);

        let block_size: u32 = 131_072;
        let block_log: u16 = 17;

        // Write file data right after superblock (offset 96 inside SquashFS).
        let (encoded_data, data_uncompressed) = compress_payload(desktop_content);
        let data_offset_in_sq = 96u64;
        let mut raw_data_size = u32::try_from(encoded_data.len()).unwrap();
        if data_uncompressed {
            raw_data_size |= 1 << 24;
        }
        img.extend_from_slice(&encoded_data);

        // Build file inode (type 2) at offset 0 of inode table.
        let mut inode_table_plain = Vec::new();
        // Common header (16 bytes)
        inode_table_plain.extend_from_slice(&2u16.to_le_bytes()); // basic file
        inode_table_plain.extend_from_slice(&0o644u16.to_le_bytes());
        inode_table_plain.extend_from_slice(&0u16.to_le_bytes());
        inode_table_plain.extend_from_slice(&0u16.to_le_bytes());
        inode_table_plain.extend_from_slice(&0u32.to_le_bytes());
        inode_table_plain.extend_from_slice(&1u32.to_le_bytes()); // inode_number = 1
        // Basic file fields (16 bytes)
        if use_fragment {
            inode_table_plain.extend_from_slice(&0u32.to_le_bytes()); // blocks_start unused
            inode_table_plain.extend_from_slice(&0u32.to_le_bytes()); // fragment_index = 0
            inode_table_plain.extend_from_slice(&0u32.to_le_bytes()); // fragment_offset = 0
            inode_table_plain
                .extend_from_slice(&u32::try_from(desktop_content.len()).unwrap().to_le_bytes());
        } else {
            inode_table_plain
                .extend_from_slice(&u32::try_from(data_offset_in_sq).unwrap().to_le_bytes());
            inode_table_plain.extend_from_slice(&SQUASHFS_NO_FRAGMENT.to_le_bytes());
            inode_table_plain.extend_from_slice(&0u32.to_le_bytes());
            inode_table_plain
                .extend_from_slice(&u32::try_from(desktop_content.len()).unwrap().to_le_bytes());
            inode_table_plain.extend_from_slice(&raw_data_size.to_le_bytes());
        }

        // Build directory entries (pointing to file inode at block=0, offset=0).
        let name_bytes = desktop_filename.as_bytes();
        let mut dir_table_plain = Vec::new();
        dir_table_plain.extend_from_slice(&0u32.to_le_bytes()); // count = 0 => 1 entry
        dir_table_plain.extend_from_slice(&0u32.to_le_bytes()); // start_block = 0
        dir_table_plain.extend_from_slice(&1u32.to_le_bytes()); // inode_number = 1
        dir_table_plain.extend_from_slice(&0u16.to_le_bytes()); // offset = 0
        dir_table_plain.extend_from_slice(&0i16.to_le_bytes()); // inode_delta
        dir_table_plain.extend_from_slice(&2u16.to_le_bytes()); // basic file
        dir_table_plain
            .extend_from_slice(&u16::try_from(name_bytes.len() - 1).unwrap().to_le_bytes());
        dir_table_plain.extend_from_slice(name_bytes);

        // Append root directory inode (type 1) to inode table.
        let root_inode_offset = u16::try_from(inode_table_plain.len()).unwrap();
        inode_table_plain.extend_from_slice(&1u16.to_le_bytes()); // basic dir
        inode_table_plain.extend_from_slice(&0o755u16.to_le_bytes());
        inode_table_plain.extend_from_slice(&0u16.to_le_bytes());
        inode_table_plain.extend_from_slice(&0u16.to_le_bytes());
        inode_table_plain.extend_from_slice(&0u32.to_le_bytes());
        inode_table_plain.extend_from_slice(&2u32.to_le_bytes()); // inode_number = 2
        inode_table_plain.extend_from_slice(&0u32.to_le_bytes()); // dir_block_start = 0
        inode_table_plain.extend_from_slice(&2u32.to_le_bytes()); // nlink
        inode_table_plain.extend_from_slice(
            &u16::try_from(dir_table_plain.len() + 3)
                .unwrap()
                .to_le_bytes(),
        );
        inode_table_plain.extend_from_slice(&0u16.to_le_bytes()); // dir_byte_offset = 0
        inode_table_plain.extend_from_slice(&2u32.to_le_bytes()); // parent_inode

        let inode_table_start = (img.len() - sq_start) as u64;
        img.extend_from_slice(&make_meta_block(&inode_table_plain));

        let directory_table_start = (img.len() - sq_start) as u64;
        img.extend_from_slice(&make_meta_block(&dir_table_plain));

        let (fragments, fragment_table_start) = if use_fragment {
            let mut frag_entry = Vec::new();
            frag_entry.extend_from_slice(&data_offset_in_sq.to_le_bytes());
            frag_entry.extend_from_slice(&raw_data_size.to_le_bytes());
            frag_entry.extend_from_slice(&0u32.to_le_bytes());
            let frag_meta_start = (img.len() - sq_start) as u64;
            img.extend_from_slice(&make_meta_block(&frag_entry));
            let frag_tbl_start = (img.len() - sq_start) as u64;
            img.extend_from_slice(&frag_meta_start.to_le_bytes());
            (1u32, frag_tbl_start)
        } else {
            (0u32, u64::MAX)
        };

        let bytes_used = (img.len() - sq_start) as u64;
        let sb = &mut img[sq_start..sq_start + 96];
        sb[0..4].copy_from_slice(b"hsqs");
        sb[4..8].copy_from_slice(&2u32.to_le_bytes());
        sb[12..16].copy_from_slice(&block_size.to_le_bytes());
        sb[16..20].copy_from_slice(&fragments.to_le_bytes());
        sb[20..22].copy_from_slice(&comp_id.to_le_bytes());
        sb[22..24].copy_from_slice(&block_log.to_le_bytes());
        sb[28..30].copy_from_slice(&4u16.to_le_bytes()); // major 4
        sb[30..32].copy_from_slice(&0u16.to_le_bytes()); // minor 0
        sb[32..40].copy_from_slice(&u64::from(root_inode_offset).to_le_bytes());
        sb[40..48].copy_from_slice(&bytes_used.to_le_bytes());
        sb[48..56].copy_from_slice(&u64::MAX.to_le_bytes());
        sb[56..64].copy_from_slice(&u64::MAX.to_le_bytes());
        sb[64..72].copy_from_slice(&inode_table_start.to_le_bytes());
        sb[72..80].copy_from_slice(&directory_table_start.to_le_bytes());
        sb[80..88].copy_from_slice(&fragment_table_start.to_le_bytes());
        sb[88..96].copy_from_slice(&u64::MAX.to_le_bytes());

        img
    }

    #[test]
    fn detects_unversioned_appimage_version_from_embedded_squashfs_metadata() {
        let tmp = tempfile::TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let app_dir = home.join(".notes");
        let desktop_dir = home.join(".local/share/applications");
        fs::create_dir_all(&app_dir).unwrap();
        fs::create_dir_all(&desktop_dir).unwrap();

        let appimage = app_dir.join("Notes.AppImage");
        let embedded_desktop = b"[Desktop Entry]\nName=Notes\nExec=AppRun %U\nType=Application\nIcon=notes\nX-AppImage-Version=3.7.22\n";
        let bytes = build_synthetic_type2_appimage(
            "appimagekit-notes.desktop",
            embedded_desktop,
            1, // zlib/gzip
            true,
            false,
        );
        fs::write(&appimage, &bytes).unwrap();

        // Host .desktop entry mirrors real-world layout: env-wrapped quoted Exec= with %u and NO X-AppImage-Version=.
        fs::write(
            desktop_dir.join("appimagekit-notes.desktop"),
            format!(
                "[Desktop Entry]\nEncoding=UTF-8\nName=Notes\nExec=env APPIMAGELAUNCHER_DISABLE=TRUE \"{}\" %u\nIcon=notes\nStartupWMClass=appimagekit-notes\nType=Application\n",
                appimage.display()
            ),
        )
        .unwrap();

        // No version in filename, no X-AppImage-Version in host .desktop, no sibling VERSION file:
        // must read X-AppImage-Version=3.7.22 purely read-only from embedded SquashFS metadata.
        assert_eq!(
            read_embedded_appimage_version(&appimage).as_deref(),
            Some("3.7.22")
        );
        assert_eq!(
            detect_appimage_version(&appimage, &desktop_dir, &home).as_deref(),
            Some("3.7.22")
        );

        // Also works with XZ compression + fragment-stored embedded .desktop and leading 'v' prefix.
        let embedded_v = b"[Desktop Entry]\nName=Notes\nX-AppImage-Version=v4.2.0\n";
        let xz_frag_bytes =
            build_synthetic_type2_appimage("notes.desktop", embedded_v, 4, true, true);
        fs::write(&appimage, &xz_frag_bytes).unwrap();
        assert_eq!(
            detect_appimage_version(&appimage, &desktop_dir, &home).as_deref(),
            Some("4.2.0")
        );

        // When embedded .desktop has no X-AppImage-Version=, returns None (Installed (Version Unknown) fallback).
        let no_ver_bytes = build_synthetic_type2_appimage(
            "notes.desktop",
            b"[Desktop Entry]\nName=Notes\nIcon=notes\n",
            1,
            false,
            false,
        );
        fs::write(&appimage, &no_ver_bytes).unwrap();
        assert_eq!(
            detect_appimage_version(&appimage, &desktop_dir, &home),
            None
        );

        // Symlink AppImage is rejected by embedded metadata reader.
        let real_app = app_dir.join("Real.AppImage");
        fs::write(&real_app, &bytes).unwrap();
        let sym_app = app_dir.join("Link.AppImage");
        std::os::unix::fs::symlink(&real_app, &sym_app).unwrap();
        assert_eq!(read_embedded_appimage_version(&sym_app), None);
    }

    fn build_minimal_xz_header_with_lzma2_prop(prop: u8) -> Vec<u8> {
        let mut out = Vec::new();
        // 12-byte XZ Stream Header (magic + flags [0x00, 0x01=CRC32] + dummy CRC32).
        out.extend_from_slice(&XZ_HEADER_MAGIC);
        out.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        // 12-byte XZ Block Header (encoded_size=2 => 12 bytes):
        // flags=0x00 (1 filter, no sizes), filter_id=0x21 (LZMA2), props_size=1, prop, 2 zero pad bytes, 4-byte CRC32.
        out.extend_from_slice(&[
            0x02, 0x00, 0x21, 0x01, prop, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        out
    }

    #[test]
    fn prevalidates_lzma_and_xz_dictionary_sizes_before_decompression() {
        // Raw LZMA header: prop=0x5D (lc=3, lp=0, pb=2), dict_size LE u32, uncompressed_size u64.
        let mut lzma_ok = vec![0x5D];
        lzma_ok.extend_from_slice(&(16 * 1024 * 1024u32).to_le_bytes());
        lzma_ok.extend_from_slice(&u64::MAX.to_le_bytes());
        assert!(validate_lzma_dict_size(&lzma_ok, MAX_SQUASHFS_LZMA_DICT_BYTES).is_ok());

        let mut lzma_oversized = vec![0x5D];
        lzma_oversized.extend_from_slice(&(32 * 1024 * 1024u32).to_le_bytes());
        lzma_oversized.extend_from_slice(&u64::MAX.to_le_bytes());
        assert!(validate_lzma_dict_size(&lzma_oversized, MAX_SQUASHFS_LZMA_DICT_BYTES).is_err());
        assert!(decompress_squashfs_block(2, &lzma_oversized, 8192).is_none());

        // XZ LZMA2 prop=25 => 24 MiB (> 16 MiB SquashFS cap), prop=40 => 4 GiB.
        let xz_24m = build_minimal_xz_header_with_lzma2_prop(25);
        let err_24m = validate_xz_dict_size_slice(&xz_24m, MAX_SQUASHFS_LZMA_DICT_BYTES)
            .expect_err("24 MiB XZ dict must be rejected for SquashFS");
        assert!(err_24m.contains("exceeds maximum allowed"));
        assert!(decompress_squashfs_block(4, &xz_24m, 8192).is_none());

        let xz_4g = build_minimal_xz_header_with_lzma2_prop(40);
        let err_4g = validate_xz_dict_size_slice(&xz_4g, 64 * 1024 * 1024)
            .expect_err("4 GiB XZ dict must be rejected");
        assert!(err_4g.contains("exceeds maximum allowed"));

        // Valid compressed XZ stream passes pre-validation and decompresses cleanly.
        let mut valid_xz = Vec::new();
        let mut input = std::io::Cursor::new(b"hello squashfs".as_slice());
        lzma_rs::xz_compress(&mut input, &mut valid_xz).unwrap();
        assert!(validate_xz_dict_size_slice(&valid_xz, MAX_SQUASHFS_LZMA_DICT_BYTES).is_ok());
        assert_eq!(
            decompress_squashfs_block(4, &valid_xz, 8192).as_deref(),
            Some(b"hello squashfs".as_slice())
        );
    }

    #[test]
    fn squashfs_rejects_out_of_bounds_bytes_used_fragment_table_and_unsafe_dir_names() {
        let tmp = tempfile::TempDir::new().unwrap();
        let appimage = tmp.path().join("Bad.AppImage");
        let base = build_synthetic_type2_appimage(
            "notes.desktop",
            b"[Desktop Entry]\nX-AppImage-Version=1.2.3\n",
            1,
            false,
            true,
        );
        let sq_start = 128usize;

        // 1. bytes_used > sq_len rejected.
        let mut bad_bytes_used = base.clone();
        let too_big = (bad_bytes_used.len() - sq_start) as u64 + 64;
        bad_bytes_used[sq_start + 40..sq_start + 48].copy_from_slice(&too_big.to_le_bytes());
        fs::write(&appimage, &bad_bytes_used).unwrap();
        assert_eq!(read_embedded_appimage_version(&appimage), None);

        // 2. bytes_used < 96 rejected.
        let mut tiny_bytes_used = base.clone();
        tiny_bytes_used[sq_start + 40..sq_start + 48].copy_from_slice(&48u64.to_le_bytes());
        fs::write(&appimage, &tiny_bytes_used).unwrap();
        assert_eq!(read_embedded_appimage_version(&appimage), None);

        // 3. fragment_table_start >= bytes_used (and != u64::MAX) rejected.
        let mut bad_frag_tbl = base.clone();
        let bytes_used = u64::from_le_bytes(
            bad_frag_tbl[sq_start + 40..sq_start + 48]
                .try_into()
                .unwrap(),
        );
        bad_frag_tbl[sq_start + 80..sq_start + 88].copy_from_slice(&bytes_used.to_le_bytes());
        fs::write(&appimage, &bad_frag_tbl).unwrap();
        assert_eq!(read_embedded_appimage_version(&appimage), None);

        // 4. Directory entry name containing '/' is rejected.
        let bad_dir_name = build_synthetic_type2_appimage(
            "../evil.desktop",
            b"[Desktop Entry]\nX-AppImage-Version=1.2.3\n",
            1,
            false,
            false,
        );
        fs::write(&appimage, &bad_dir_name).unwrap();
        assert_eq!(read_embedded_appimage_version(&appimage), None);
    }
}
