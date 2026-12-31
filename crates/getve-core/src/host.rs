use std::fmt;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::config::{AppConfig, PackageConfig, PackageFormat};
use crate::storage::AppState;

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

        state.and_then(|s| s.installed_version.clone())
    }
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
}
