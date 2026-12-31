use std::fs;
use std::path::{Path, PathBuf};

use crate::config::{AppConfig, slugify};
use crate::storage::XdgPaths;

const HICOLOR_SUBDIRS: &[&str] = &[
    "scalable/apps",
    "256x256/apps",
    "128x128/apps",
    "64x64/apps",
    "48x48/apps",
    "32x32/apps",
];

/// Configurable XDG application and icon search roots (injectable for tests).
#[derive(Debug, Clone)]
pub struct IconSearchDirs {
    pub application_dirs: Vec<PathBuf>,
    pub icon_theme_roots: Vec<PathBuf>,
    pub direct_icon_dirs: Vec<PathBuf>,
}

impl IconSearchDirs {
    pub fn from_xdg(paths: &XdgPaths) -> Self {
        let data_parent = paths
            .data_dir
            .parent()
            .map(PathBuf::from)
            .unwrap_or_else(|| paths.home_dir.join(".local/share"));

        let application_dirs = vec![
            paths.desktop_entries_dir(),
            data_parent.join("flatpak/exports/share/applications"),
            PathBuf::from("/var/lib/flatpak/exports/share/applications"),
            PathBuf::from("/usr/share/applications"),
            PathBuf::from("/usr/local/share/applications"),
        ];

        let icon_theme_roots = vec![
            data_parent.join("icons/hicolor"),
            data_parent.join("flatpak/exports/share/icons/hicolor"),
            PathBuf::from("/var/lib/flatpak/exports/share/icons/hicolor"),
            PathBuf::from("/usr/share/icons/hicolor"),
        ];

        let direct_icon_dirs = vec![
            data_parent.join("icons"),
            PathBuf::from("/usr/share/pixmaps"),
        ];

        Self {
            application_dirs,
            icon_theme_roots,
            direct_icon_dirs,
        }
    }
}

/// Lightweight, read-only icon resolver queried ONLY for explicitly tracked apps
/// that are installed. Never scans unrelated system apps.
pub fn resolve_app_icon(app: &AppConfig, is_installed: bool, paths: &XdgPaths) -> Option<PathBuf> {
    if !is_installed {
        return None;
    }
    let dirs = IconSearchDirs::from_xdg(paths);
    resolve_app_icon_in(app, is_installed, &dirs)
}

pub fn resolve_app_icon_in(
    app: &AppConfig,
    is_installed: bool,
    dirs: &IconSearchDirs,
) -> Option<PathBuf> {
    if !is_installed {
        return None;
    }

    let candidates = candidate_stems(app);

    // 1. Direct .desktop filename lookups (fast path for GetVe-installed AppImages & native packages).
    for dir in &dirs.application_dirs {
        if !dir.is_dir() {
            continue;
        }
        let getve_desktop = dir.join(format!("getve-{}.desktop", app.id));
        if let Some(icon_name) = read_desktop_icon(&getve_desktop)
            && let Some(resolved) = resolve_icon_value(&icon_name, dirs)
        {
            return Some(resolved);
        }
        for stem in &candidates {
            let desktop = dir.join(format!("{stem}.desktop"));
            if let Some(icon_name) = read_desktop_icon(&desktop)
                && let Some(resolved) = resolve_icon_value(&icon_name, dirs)
            {
                return Some(resolved);
            }
        }
    }

    // 2. Match reverse-DNS .desktop filenames (e.g. io.github.pedropetrocelli.getve.desktop),
    //    Name=, or StartupWMClass= strictly against this single tracked app's identifiers.
    let app_name_lower = app.name.trim().to_ascii_lowercase();
    for dir in &dirs.application_dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            let file_stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            let suffix_match = candidates
                .iter()
                .any(|c| file_stem == *c || file_stem.ends_with(&format!(".{c}")));

            let Some(meta) = read_desktop_entry(&path) else {
                continue;
            };
            let name_match = !app_name_lower.is_empty()
                && meta
                    .name
                    .as_deref()
                    .is_some_and(|n| n.trim().eq_ignore_ascii_case(&app_name_lower));
            let wm_match = meta.startup_wm_class.as_deref().is_some_and(|wm| {
                let wm_lower = wm.trim().to_ascii_lowercase();
                candidates
                    .iter()
                    .any(|c| wm_lower == *c || wm_lower.ends_with(&format!(".{c}")))
            });

            if (suffix_match || name_match || wm_match)
                && let Some(icon_val) = meta.icon
                && let Some(resolved) = resolve_icon_value(&icon_val, dirs)
            {
                return Some(resolved);
            }
        }
    }

    // 3. Fallback: check candidate icon names directly in hicolor / pixmaps.
    for stem in &candidates {
        if let Some(resolved) = resolve_icon_value(stem, dirs) {
            return Some(resolved);
        }
    }

    None
}

fn candidate_stems(app: &AppConfig) -> Vec<String> {
    let mut out = Vec::new();
    let mut push = |raw: &str| {
        let val = raw.trim().to_ascii_lowercase();
        if !val.is_empty() && !out.contains(&val) {
            out.push(val);
        }
    };
    if let Some(pkg) = app.package.installed_package_name.as_deref() {
        push(pkg);
    }
    push(&app.id);
    let slug = slugify(&app.name);
    if slug != "app" {
        push(&slug);
    }
    out
}

#[derive(Default)]
struct DesktopEntryMeta {
    name: Option<String>,
    icon: Option<String>,
    startup_wm_class: Option<String>,
}

fn read_desktop_icon(path: &Path) -> Option<String> {
    read_desktop_entry(path).and_then(|meta| meta.icon)
}

fn read_desktop_entry(path: &Path) -> Option<DesktopEntryMeta> {
    let content = fs::read_to_string(path).ok()?;
    let mut in_entry = false;
    let mut meta = DesktopEntryMeta::default();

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
        if let Some((key, value)) = line.split_once('=') {
            let val = value.trim();
            if val.is_empty() {
                continue;
            }
            match key.trim() {
                "Name" if meta.name.is_none() => meta.name = Some(val.to_string()),
                "Icon" if meta.icon.is_none() => meta.icon = Some(val.to_string()),
                "StartupWMClass" if meta.startup_wm_class.is_none() => {
                    meta.startup_wm_class = Some(val.to_string());
                }
                _ => {}
            }
        }
    }

    Some(meta)
}

fn has_supported_icon_ext(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("svg" | "png")
    )
}

fn resolve_icon_value(icon_value: &str, dirs: &IconSearchDirs) -> Option<PathBuf> {
    let trimmed = icon_value.trim();
    if trimmed.is_empty() {
        return None;
    }

    let as_path = Path::new(trimmed);
    if as_path.is_absolute() {
        if as_path.is_file() && has_supported_icon_ext(as_path) {
            return Some(as_path.to_path_buf());
        }
        return None;
    }

    let filenames: Vec<String> = if trimmed.to_ascii_lowercase().ends_with(".svg")
        || trimmed.to_ascii_lowercase().ends_with(".png")
    {
        vec![trimmed.to_string()]
    } else {
        vec![format!("{trimmed}.svg"), format!("{trimmed}.png")]
    };

    for root in &dirs.icon_theme_roots {
        for sub in HICOLOR_SUBDIRS {
            for fname in &filenames {
                let candidate = root.join(sub).join(fname);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }

    for dir in &dirs.direct_icon_dirs {
        for fname in &filenames {
            let candidate = dir.join(fname);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use tempfile::TempDir;

    use super::*;
    use crate::config::{
        CURRENT_SCHEMA_VERSION, DiscoveryConfig, PackageConfig, PackageFormat, SourceType,
        VerificationConfig,
    };

    fn sample_app(id: &str, name: &str, pkg: Option<&str>) -> AppConfig {
        AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: id.to_string(),
            name: name.to_string(),
            source_type: SourceType::GitForge,
            source_url: "https://github.com/example/app".to_string(),
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig::default(),
            verification: VerificationConfig::default(),
            package: PackageConfig {
                format: PackageFormat::Rpm,
                installed_package_name: pkg.map(str::to_string),
                track_only: false,
                download_dir: None,
            },
        }
    }

    fn test_dirs(root: &Path) -> IconSearchDirs {
        IconSearchDirs {
            application_dirs: vec![
                root.join("local/applications"),
                root.join("flatpak/applications"),
                root.join("usr/share/applications"),
            ],
            icon_theme_roots: vec![
                root.join("local/icons/hicolor"),
                root.join("flatpak/icons/hicolor"),
                root.join("usr/share/icons/hicolor"),
            ],
            direct_icon_dirs: vec![root.join("local/icons"), root.join("usr/share/pixmaps")],
        }
    }

    #[test]
    fn returns_none_when_app_is_not_installed() {
        let tmp = TempDir::new().unwrap();
        let dirs = test_dirs(tmp.path());
        let icon = tmp.path().join("usr/share/pixmaps/demo.png");
        fs::create_dir_all(icon.parent().unwrap()).unwrap();
        fs::write(&icon, b"png").unwrap();

        let app = sample_app("demo", "Demo", Some("demo"));
        assert_eq!(resolve_app_icon_in(&app, false, &dirs), None);
        assert_eq!(resolve_app_icon_in(&app, true, &dirs), Some(icon));
    }

    #[test]
    fn resolves_reverse_dns_desktop_and_prefers_svg_in_hicolor() {
        let tmp = TempDir::new().unwrap();
        let dirs = test_dirs(tmp.path());

        let desktop = tmp
            .path()
            .join("usr/share/applications/io.github.pedropetrocelli.getve.desktop");
        fs::create_dir_all(desktop.parent().unwrap()).unwrap();
        fs::write(
            &desktop,
            "[Desktop Entry]\nName=GetVe\nIcon=io.github.pedropetrocelli.getve\n[Desktop Action Check]\nIcon=wrong\n",
        )
        .unwrap();

        let png_icon = tmp
            .path()
            .join("usr/share/icons/hicolor/256x256/apps/io.github.pedropetrocelli.getve.png");
        fs::create_dir_all(png_icon.parent().unwrap()).unwrap();
        fs::write(&png_icon, b"png").unwrap();

        let svg_icon = tmp
            .path()
            .join("usr/share/icons/hicolor/scalable/apps/io.github.pedropetrocelli.getve.svg");
        fs::create_dir_all(svg_icon.parent().unwrap()).unwrap();
        fs::write(&svg_icon, b"<svg/>").unwrap();

        let app = sample_app("getve", "GetVe", Some("getve"));
        assert_eq!(resolve_app_icon_in(&app, true, &dirs), Some(svg_icon));
    }

    #[test]
    fn resolves_flatpak_export_and_absolute_icon_paths() {
        let tmp = TempDir::new().unwrap();
        let dirs = test_dirs(tmp.path());

        let flat_desktop = tmp
            .path()
            .join("flatpak/applications/org.example.Notes.desktop");
        fs::create_dir_all(flat_desktop.parent().unwrap()).unwrap();
        fs::write(
            &flat_desktop,
            "[Desktop Entry]\nName=Example Notes\nIcon=org.example.Notes\n",
        )
        .unwrap();

        let flat_icon = tmp
            .path()
            .join("flatpak/icons/hicolor/128x128/apps/org.example.Notes.png");
        fs::create_dir_all(flat_icon.parent().unwrap()).unwrap();
        fs::write(&flat_icon, b"png").unwrap();

        let notes = sample_app("notes", "Example Notes", Some("org.example.Notes"));
        assert_eq!(resolve_app_icon_in(&notes, true, &dirs), Some(flat_icon));

        let abs_icon = tmp.path().join("custom.png");
        fs::write(&abs_icon, b"png").unwrap();
        let abs_desktop = tmp.path().join("local/applications/getve-custom.desktop");
        fs::create_dir_all(abs_desktop.parent().unwrap()).unwrap();
        fs::write(
            &abs_desktop,
            format!(
                "[Desktop Entry]\nName=Custom\nIcon={}\n",
                abs_icon.display()
            ),
        )
        .unwrap();

        let custom = sample_app("custom", "Custom App", None);
        assert_eq!(resolve_app_icon_in(&custom, true, &dirs), Some(abs_icon));
    }
}
