use std::fmt;

use crate::config::PackageFormat;

/// Smart architecture-aware asset presets for `git_forge` release discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitForgeAssetPreset {
    AppImage,
    Rpm,
    Deb,
    ArchPkg,
    Flatpak,
    Tarball,
    Custom,
}

impl GitForgeAssetPreset {
    pub const ALL: &'static [Self] = &[
        Self::AppImage,
        Self::Rpm,
        Self::Deb,
        Self::ArchPkg,
        Self::Flatpak,
        Self::Tarball,
        Self::Custom,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            Self::AppImage => "AppImage (.AppImage)",
            Self::Rpm => "RPM (.rpm)",
            Self::Deb => "DEB (.deb)",
            Self::ArchPkg => "Arch Package (.pkg.tar.zst)",
            Self::Flatpak => "Flatpak Bundle (.flatpak)",
            Self::Tarball => "Tarball (.tar.*)",
            Self::Custom => "Custom Regex",
        }
    }

    pub fn package_format(&self) -> Option<PackageFormat> {
        match self {
            Self::AppImage => Some(PackageFormat::Appimage),
            Self::Rpm => Some(PackageFormat::Rpm),
            Self::Deb => Some(PackageFormat::Deb),
            Self::ArchPkg => Some(PackageFormat::ArchPkg),
            Self::Flatpak => Some(PackageFormat::Flatpak),
            Self::Tarball => Some(PackageFormat::Tarball),
            Self::Custom => None,
        }
    }

    pub fn host_arch() -> &'static str {
        std::env::consts::ARCH
    }

    pub fn asset_regex_for_host(&self) -> Option<String> {
        self.asset_regex_for_arch(Self::host_arch())
    }

    /// Generates an architecture-aware Rust-compatible regex (no lookarounds)
    /// anchored at `$` so `.sig`/`.asc`/`.sha256`/`.sha512`/`.zsync` sidecars are excluded.
    pub fn asset_regex_for_arch(&self, arch: &str) -> Option<String> {
        let arch_tok = arch_regex_token(arch);
        match self {
            Self::AppImage => Some(format!(r"(?i){arch_tok}.*\.AppImage$")),
            Self::Rpm => Some(format!(r"(?i){arch_tok}.*\.rpm$")),
            Self::Deb => Some(format!(r"(?i){arch_tok}.*\.deb$")),
            Self::ArchPkg => Some(format!(r"(?i){arch_tok}.*\.pkg\.tar\.zst$")),
            Self::Flatpak => Some(format!(r"(?i){arch_tok}.*\.flatpak$")),
            Self::Tarball => {
                if arch_tok.is_empty() {
                    Some(
                        r"(?i)(\.tar\.(gz|xz|bz2)|(^|[^g]|[^k]g|[^p]kg|[^.]pkg)\.tar\.zst)$"
                            .to_string(),
                    )
                } else {
                    Some(format!(
                        r"(?i){arch_tok}(.*(\.tar\.(gz|xz|bz2)|([^g]|[^k]g|[^p]kg|[^.]pkg)\.tar\.zst)|\.tar\.zst)$"
                    ))
                }
            }
            Self::Custom => None,
        }
    }

    pub fn detect_for_host(asset_regex: Option<&str>, format: PackageFormat) -> Self {
        Self::detect_for_arch(asset_regex, format, Self::host_arch())
    }

    pub fn detect_for_arch(asset_regex: Option<&str>, format: PackageFormat, arch: &str) -> Self {
        let Some(pattern) = asset_regex.map(str::trim).filter(|s| !s.is_empty()) else {
            return Self::Custom;
        };
        for &preset in Self::ALL {
            if preset == Self::Custom {
                continue;
            }
            if preset.package_format() == Some(format)
                && preset.asset_regex_for_arch(arch).as_deref() == Some(pattern)
            {
                return preset;
            }
        }
        Self::Custom
    }
}

impl fmt::Display for GitForgeAssetPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

fn arch_regex_token(arch: &str) -> String {
    match arch.trim().to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" | "x64" => "(x86_64|amd64|x64)".to_string(),
        "aarch64" | "arm64" => "(aarch64|arm64)".to_string(),
        "" => String::new(),
        other => format!("({})", regex::escape(other)),
    }
}

#[cfg(test)]
mod tests {
    use regex::Regex;

    use super::*;

    #[test]
    fn all_presets_compile_and_exclude_sidecars_for_x86_64_and_aarch64() {
        for arch in ["x86_64", "aarch64", "riscv64"] {
            for &preset in GitForgeAssetPreset::ALL {
                if preset == GitForgeAssetPreset::Custom {
                    assert!(preset.asset_regex_for_arch(arch).is_none());
                    assert!(preset.package_format().is_none());
                    continue;
                }
                let pattern = preset.asset_regex_for_arch(arch).expect("preset regex");
                let re = Regex::new(&pattern).expect("valid Rust regex");

                let suffix = match preset {
                    GitForgeAssetPreset::AppImage => ".AppImage",
                    GitForgeAssetPreset::Rpm => ".rpm",
                    GitForgeAssetPreset::Deb => ".deb",
                    GitForgeAssetPreset::ArchPkg => ".pkg.tar.zst",
                    GitForgeAssetPreset::Flatpak => ".flatpak",
                    GitForgeAssetPreset::Tarball => ".tar.gz",
                    GitForgeAssetPreset::Custom => unreachable!(),
                };
                let good = format!("acme-app-1.2.3-{arch}{suffix}");
                assert!(
                    re.is_match(&good),
                    "{preset:?} ({arch}) should match {good}"
                );

                for sidecar in [".sig", ".asc", ".sha256", ".sha512", ".zsync"] {
                    let bad = format!("{good}{sidecar}");
                    assert!(
                        !re.is_match(&bad),
                        "{preset:?} ({arch}) must reject sidecar {bad}"
                    );
                }
            }
        }
    }

    #[test]
    fn tarball_preset_matches_supported_archives_and_excludes_arch_pkg() {
        let re = Regex::new(
            &GitForgeAssetPreset::Tarball
                .asset_regex_for_arch("x86_64")
                .unwrap(),
        )
        .unwrap();

        for ok in [
            "app-1.0.0-x86_64.tar.gz",
            "app-1.0.0-amd64-linux.tar.xz",
            "app-1.0.0-x64.tar.bz2",
            "app-1.0.0-x86_64.tar.zst",
            "app-1.0.0-x86_64-linux.tar.zst",
            "app-1.0.0-x86_64-pkg.tar.zst",
        ] {
            assert!(re.is_match(ok), "tarball preset should match {ok}");
        }

        for nope in [
            "getve-0.1.0-1-x86_64.pkg.tar.zst",
            "app-1.0.0-x86_64.tar.gz.sha256",
            "app-1.0.0-x86_64.tar.zst.sig",
            "app-1.0.0-aarch64.tar.gz",
        ] {
            assert!(!re.is_match(nope), "tarball preset must reject {nope}");
        }

        let arm_re = Regex::new(
            &GitForgeAssetPreset::Deb
                .asset_regex_for_arch("aarch64")
                .unwrap(),
        )
        .unwrap();
        assert!(arm_re.is_match("tool_2.0.0_arm64.deb"));
        assert!(arm_re.is_match("tool_2.0.0_aarch64.deb"));
        assert!(!arm_re.is_match("tool_2.0.0_amd64.deb"));
    }

    #[test]
    fn detects_matching_preset_and_falls_back_to_custom() {
        let rpm_re = GitForgeAssetPreset::Rpm
            .asset_regex_for_arch("x86_64")
            .unwrap();
        assert_eq!(
            GitForgeAssetPreset::detect_for_arch(Some(&rpm_re), PackageFormat::Rpm, "x86_64"),
            GitForgeAssetPreset::Rpm
        );
        assert_eq!(
            GitForgeAssetPreset::detect_for_arch(Some(&rpm_re), PackageFormat::Deb, "x86_64"),
            GitForgeAssetPreset::Custom
        );
        assert_eq!(
            GitForgeAssetPreset::detect_for_arch(
                Some(r"custom-.*\.rpm$"),
                PackageFormat::Rpm,
                "x86_64"
            ),
            GitForgeAssetPreset::Custom
        );
        assert_eq!(
            GitForgeAssetPreset::detect_for_arch(None, PackageFormat::Appimage, "x86_64"),
            GitForgeAssetPreset::Custom
        );
    }
}
