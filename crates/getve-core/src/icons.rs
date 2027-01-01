use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::config::{AppConfig, slugify};
use crate::storage::XdgPaths;

const HICOLOR_SUBDIRS: &[&str] = &[
    "scalable/apps",
    "512x512/apps",
    "256x256/apps",
    "192x192/apps",
    "144x144/apps",
    "128x128/apps",
    "96x96/apps",
    "72x72/apps",
    "64x64/apps",
    "48x48/apps",
    "32x32/apps",
    "24x24/apps",
    "16x16/apps",
    "1024x1024/apps",
];

const PACKAGE_FORMAT_SUFFIXES: &[&str] = &["-appimage", "-rpm", "-deb", "-flatpak", "-tar"];

const MAX_DESKTOP_FILE_BYTES: u64 = 256 * 1024;

const SUPPORTED_ICON_EXTENSIONS: &[&str] =
    &["svg", "png", "webp", "jpg", "jpeg", "gif", "ico", "bmp"];

/// Configurable XDG application and icon search roots (injectable for tests).
#[derive(Debug, Clone)]
pub struct IconSearchDirs {
    pub application_dirs: Vec<PathBuf>,
    pub icon_theme_roots: Vec<PathBuf>,
    pub direct_icon_dirs: Vec<PathBuf>,
    pub home_dir: PathBuf,
    pub allowed_absolute_icon_roots: Vec<PathBuf>,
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
            PathBuf::from("/usr/share/icons"),
            PathBuf::from("/usr/share/pixmaps"),
        ];

        let allowed_absolute_icon_roots = vec![paths.home_dir.clone(), PathBuf::from("/usr/share")];

        Self {
            application_dirs,
            icon_theme_roots,
            direct_icon_dirs,
            home_dir: paths.home_dir.clone(),
            allowed_absolute_icon_roots,
        }
    }
}

/// Lightweight, read-only icon resolver queried ONLY for explicitly tracked apps
/// that are installed. Never scans unrelated system apps.
pub fn resolve_app_icon(app: &AppConfig, is_installed: bool, paths: &XdgPaths) -> Option<PathBuf> {
    resolve_app_icon_candidates(app, is_installed, paths)
        .into_iter()
        .next()
}

pub fn resolve_app_icon_in(
    app: &AppConfig,
    is_installed: bool,
    dirs: &IconSearchDirs,
) -> Option<PathBuf> {
    resolve_app_icon_candidates_in(app, is_installed, dirs)
        .into_iter()
        .next()
}

/// Returns all matching XDG icon candidate paths for a single explicitly tracked,
/// installed app in priority order so callers can continue to remaining candidates
/// if an earlier file cannot be decoded.
pub fn resolve_app_icon_candidates(
    app: &AppConfig,
    is_installed: bool,
    paths: &XdgPaths,
) -> Vec<PathBuf> {
    resolve_app_icon_candidates_with_install_path(app, is_installed, None, paths)
}

/// Like `resolve_app_icon_candidates`, and when `install_path` is provided, also
/// scans XDG application `.desktop` entries whose `Exec=` or `TryExec=` targets
/// `install_path` and prioritizes their `Icon=` value.
pub fn resolve_app_icon_candidates_with_install_path(
    app: &AppConfig,
    is_installed: bool,
    install_path: Option<&Path>,
    paths: &XdgPaths,
) -> Vec<PathBuf> {
    if !is_installed {
        return Vec::new();
    }
    let dirs = IconSearchDirs::from_xdg(paths);
    resolve_app_icon_candidates_in_with_install_path(app, is_installed, install_path, &dirs)
}

pub fn resolve_app_icon_candidates_in(
    app: &AppConfig,
    is_installed: bool,
    dirs: &IconSearchDirs,
) -> Vec<PathBuf> {
    resolve_app_icon_candidates_in_with_install_path(app, is_installed, None, dirs)
}

pub fn resolve_app_icon_candidates_in_with_install_path(
    app: &AppConfig,
    is_installed: bool,
    install_path: Option<&Path>,
    dirs: &IconSearchDirs,
) -> Vec<PathBuf> {
    if !is_installed {
        return Vec::new();
    }

    let candidates = candidate_stems(app);
    let mut results = Vec::new();
    let mut seen = HashSet::new();
    let mut push_icon_value = |icon_val: &str| {
        for path in resolve_icon_value_candidates(icon_val, dirs) {
            if seen.insert(path.clone()) {
                results.push(path);
            }
        }
    };

    // 0. Highest priority: match .desktop entries whose Exec= or TryExec= targets
    //    this app's local install_path (universal for adopted & GetVe-installed AppImages).
    if let Some(target_path) = install_path
        && !target_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        let target_canon = fs::canonicalize(target_path).ok();
        for dir in &dirs.application_dirs {
            for path in sorted_desktop_files(dir) {
                let Some(meta) = read_desktop_entry(&path) else {
                    continue;
                };
                if meta.hidden {
                    continue;
                }
                let exec_match = meta.exec.as_deref().is_some_and(|val| {
                    desktop_exec_matches_target(
                        val,
                        false,
                        target_path,
                        target_canon.as_deref(),
                        &dirs.home_dir,
                    )
                });
                let try_exec_match = meta.try_exec.as_deref().is_some_and(|val| {
                    desktop_exec_matches_target(
                        val,
                        true,
                        target_path,
                        target_canon.as_deref(),
                        &dirs.home_dir,
                    )
                });
                if (exec_match || try_exec_match)
                    && let Some(icon_val) = meta.icon
                {
                    push_icon_value(&icon_val);
                }
            }
        }
    }

    // 1. Direct .desktop filename lookups (fast path for GetVe-installed AppImages & native packages).
    for dir in &dirs.application_dirs {
        if !dir.is_dir() {
            continue;
        }
        let getve_desktop = dir.join(format!("getve-{}.desktop", app.id));
        if let Some(icon_name) = read_desktop_icon(&getve_desktop) {
            push_icon_value(&icon_name);
        }
        for stem in &candidates {
            let desktop = dir.join(format!("{stem}.desktop"));
            if let Some(icon_name) = read_desktop_icon(&desktop) {
                push_icon_value(&icon_name);
            }
        }
    }

    // 2. Match reverse-DNS .desktop filenames (e.g. io.github.pedropetrocelli.getve.desktop),
    //    Name=, or StartupWMClass= strictly against this single tracked app's identifiers.
    let app_name_lower = app.name.trim().to_ascii_lowercase();
    for dir in &dirs.application_dirs {
        for path in sorted_desktop_files(dir) {
            let file_stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            let suffix_match = candidates.iter().any(|c| {
                file_stem == *c
                    || file_stem.ends_with(&format!(".{c}"))
                    || file_stem.ends_with(&format!("-{c}"))
            });

            let Some(meta) = read_desktop_entry(&path) else {
                continue;
            };
            if meta.hidden {
                continue;
            }
            let name_match = !app_name_lower.is_empty()
                && meta
                    .name
                    .as_deref()
                    .is_some_and(|n| n.trim().eq_ignore_ascii_case(&app_name_lower));
            let wm_match = meta.startup_wm_class.as_deref().is_some_and(|wm| {
                let wm_lower = wm.trim().to_ascii_lowercase();
                candidates.iter().any(|c| {
                    wm_lower == *c
                        || wm_lower.ends_with(&format!(".{c}"))
                        || wm_lower.ends_with(&format!("-{c}"))
                })
            });

            if (suffix_match || name_match || wm_match)
                && let Some(icon_val) = meta.icon
            {
                push_icon_value(&icon_val);
            }
        }
    }

    // 3. Fallback: check candidate icon names directly in hicolor / icons / pixmaps.
    for stem in &candidates {
        push_icon_value(stem);
    }

    results
}

fn sorted_desktop_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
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
    desktop_paths
}

fn candidate_stems(app: &AppConfig) -> Vec<String> {
    let mut out = Vec::new();
    let mut push = |raw: &str, strip_format: bool| {
        let val = raw.trim().to_ascii_lowercase();
        if val.is_empty() {
            return;
        }
        if !out.contains(&val) {
            out.push(val.clone());
        }
        if strip_format {
            for suffix in PACKAGE_FORMAT_SUFFIXES {
                if let Some(stripped) = val.strip_suffix(suffix) {
                    let stripped = stripped.trim();
                    if !stripped.is_empty() && !out.iter().any(|existing| existing == stripped) {
                        out.push(stripped.to_string());
                    }
                }
            }
        }
    };

    if let Some(pkg) = app.package.installed_package_name.as_deref() {
        push(pkg, false);
    }
    push(&app.id, true);
    let slug = slugify(&app.name);
    if slug != "app" {
        push(&slug, true);
    }
    out
}

#[derive(Default)]
struct DesktopEntryMeta {
    name: Option<String>,
    icon: Option<String>,
    exec: Option<String>,
    try_exec: Option<String>,
    startup_wm_class: Option<String>,
    hidden: bool,
    no_display: bool,
}

fn read_desktop_icon(path: &Path) -> Option<String> {
    let meta = read_desktop_entry(path)?;
    if meta.hidden { None } else { meta.icon }
}

fn read_desktop_entry(path: &Path) -> Option<DesktopEntryMeta> {
    use std::io::Read;

    let file = fs::File::open(path).ok()?;
    let file_meta = file.metadata().ok()?;
    if !file_meta.is_file() || file_meta.len() > MAX_DESKTOP_FILE_BYTES {
        return None;
    }
    let mut raw =
        Vec::with_capacity((file_meta.len() as usize).min(MAX_DESKTOP_FILE_BYTES as usize));
    file.take(MAX_DESKTOP_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .ok()?;
    if raw.len() as u64 > MAX_DESKTOP_FILE_BYTES {
        return None;
    }
    let content = String::from_utf8(raw).ok()?;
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
                "Hidden" if val.eq_ignore_ascii_case("true") => meta.hidden = true,
                "NoDisplay" if val.eq_ignore_ascii_case("true") => meta.no_display = true,
                "Name" if meta.name.is_none() => meta.name = Some(val.to_string()),
                "Icon" if meta.icon.is_none() => meta.icon = Some(val.to_string()),
                "Exec" if meta.exec.is_none() => meta.exec = Some(val.to_string()),
                "TryExec" if meta.try_exec.is_none() => meta.try_exec = Some(val.to_string()),
                "StartupWMClass" if meta.startup_wm_class.is_none() => {
                    meta.startup_wm_class = Some(val.to_string());
                }
                _ => {}
            }
        }
    }

    Some(meta)
}

fn expand_home_prefix(raw: &str, home_dir: &Path) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        home_dir.join(rest)
    } else if let Some(rest) = raw.strip_prefix("$HOME/") {
        home_dir.join(rest)
    } else if let Some(rest) = raw.strip_prefix("${HOME}/") {
        home_dir.join(rest)
    } else {
        PathBuf::from(raw)
    }
}

fn tokenize_desktop_exec(value: &str) -> Vec<String> {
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
    tokens
}

fn is_env_assignment(token: &str) -> bool {
    let Some((name, _)) = token.split_once('=') else {
        return false;
    };
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_desktop_field_code(token: &str) -> bool {
    let bytes = token.as_bytes();
    bytes.len() == 2 && bytes[0] == b'%' && bytes[1].is_ascii_alphabetic()
}

fn extract_exec_target_path(value: &str, is_try_exec: bool, home_dir: &Path) -> Option<PathBuf> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }

    if is_try_exec {
        let unquoted = trimmed
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| {
                trimmed
                    .strip_prefix('\'')
                    .and_then(|s| s.strip_suffix('\''))
            })
            .unwrap_or(trimmed);
        if !unquoted.is_empty() {
            return Some(expand_home_prefix(unquoted, home_dir));
        }
    }

    let tokens = tokenize_desktop_exec(trimmed);
    let mut idx = 0;
    let mut after_env = false;

    while idx < tokens.len() {
        let tok = tokens[idx].as_str();
        if idx == 0 && matches!(tok, "env" | "/usr/bin/env" | "/bin/env") {
            after_env = true;
            idx += 1;
            continue;
        }
        if after_env {
            if tok == "--" {
                after_env = false;
                idx += 1;
                continue;
            }
            if matches!(tok, "-u" | "-C" | "--unset" | "--chdir") {
                idx += 2;
                continue;
            }
            if tok.starts_with('-') {
                idx += 1;
                continue;
            }
        }
        if is_env_assignment(tok) {
            idx += 1;
            continue;
        }
        if is_desktop_field_code(tok) {
            idx += 1;
            continue;
        }
        return Some(expand_home_prefix(tok, home_dir));
    }

    None
}

fn desktop_exec_matches_target(
    exec_val: &str,
    is_try_exec: bool,
    target_path: &Path,
    target_canon: Option<&Path>,
    home_dir: &Path,
) -> bool {
    let Some(candidate) = extract_exec_target_path(exec_val, is_try_exec, home_dir) else {
        return false;
    };
    if candidate
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return false;
    }
    if candidate == target_path {
        return true;
    }
    if let (Some(t_canon), Ok(c_canon)) = (target_canon, fs::canonicalize(&candidate)) {
        return c_canon == t_canon;
    }
    false
}

/// Read-only scan of `desktop_entries_dir` (e.g. `~/.local/share/applications`)
/// for an existing visible `.desktop` entry whose `Exec=` or `TryExec=` targets
/// `target_path`. Skips `Hidden=true`, `NoDisplay=true`, and any file whose
/// basename equals `skip_filename` (such as `getve-<id>.desktop`).
pub(crate) fn find_existing_desktop_entry_for_target(
    desktop_entries_dir: &Path,
    target_path: &Path,
    home_dir: &Path,
    skip_filename: Option<&str>,
) -> Option<PathBuf> {
    if target_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }
    let target_canon = fs::canonicalize(target_path).ok();
    for path in sorted_desktop_files(desktop_entries_dir) {
        if let Some(skip) = skip_filename
            && path.file_name().and_then(|n| n.to_str()) == Some(skip)
        {
            continue;
        }
        let Some(meta) = read_desktop_entry(&path) else {
            continue;
        };
        if meta.hidden || meta.no_display {
            continue;
        }
        let exec_match = meta.exec.as_deref().is_some_and(|val| {
            desktop_exec_matches_target(val, false, target_path, target_canon.as_deref(), home_dir)
        });
        let try_exec_match = meta.try_exec.as_deref().is_some_and(|val| {
            desktop_exec_matches_target(val, true, target_path, target_canon.as_deref(), home_dir)
        });
        if exec_match || try_exec_match {
            return Some(path);
        }
    }
    None
}

fn has_supported_icon_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .is_some_and(|ext| SUPPORTED_ICON_EXTENSIONS.contains(&ext.as_str()))
}

fn validate_absolute_icon_path(path: &Path, allowed_roots: &[PathBuf]) -> Option<PathBuf> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    if !has_supported_icon_ext(path) {
        return None;
    }
    let sym_meta = fs::symlink_metadata(path).ok()?;
    let canon = fs::canonicalize(path).ok()?;
    let canon_meta = fs::metadata(&canon).ok()?;
    if !canon_meta.is_file() || !has_supported_icon_ext(&canon) {
        return None;
    }
    let within_allowed = allowed_roots.iter().any(|root| {
        if let Ok(canon_root) = fs::canonicalize(root) {
            canon.starts_with(&canon_root)
        } else {
            canon.starts_with(root)
        }
    });
    if !within_allowed {
        return None;
    }
    if sym_meta.file_type().is_symlink() {
        Some(canon)
    } else {
        Some(path.to_path_buf())
    }
}

fn resolve_icon_value_candidates(icon_value: &str, dirs: &IconSearchDirs) -> Vec<PathBuf> {
    let trimmed = icon_value.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let expanded = expand_home_prefix(trimmed, &dirs.home_dir);
    if expanded.is_absolute() {
        return validate_absolute_icon_path(&expanded, &dirs.allowed_absolute_icon_roots)
            .into_iter()
            .collect();
    }

    // Reject relative paths with directory separators or traversal components.
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains("..") {
        return Vec::new();
    }

    let lower = trimmed.to_ascii_lowercase();
    let has_known_ext = SUPPORTED_ICON_EXTENSIONS
        .iter()
        .any(|ext| lower.ends_with(&format!(".{ext}")));

    let filenames: Vec<String> = if has_known_ext {
        vec![trimmed.to_string()]
    } else {
        SUPPORTED_ICON_EXTENSIONS
            .iter()
            .map(|ext| format!("{trimmed}.{ext}"))
            .collect()
    };

    let mut out = Vec::new();
    for root in &dirs.icon_theme_roots {
        for sub in HICOLOR_SUBDIRS {
            for fname in &filenames {
                let candidate = root.join(sub).join(fname);
                if let Some(validated) =
                    validate_absolute_icon_path(&candidate, &dirs.allowed_absolute_icon_roots)
                    && !out.contains(&validated)
                {
                    out.push(validated);
                }
            }
        }
    }

    for dir in &dirs.direct_icon_dirs {
        for fname in &filenames {
            let candidate = dir.join(fname);
            if let Some(validated) =
                validate_absolute_icon_path(&candidate, &dirs.allowed_absolute_icon_roots)
                && !out.contains(&validated)
            {
                out.push(validated);
            }
        }
    }

    out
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
            direct_icon_dirs: vec![
                root.join("local/icons"),
                root.join("usr/share/icons"),
                root.join("usr/share/pixmaps"),
            ],
            home_dir: root.to_path_buf(),
            allowed_absolute_icon_roots: vec![root.to_path_buf(), PathBuf::from("/usr/share")],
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

    #[test]
    fn collects_multiple_xdg_candidates_in_priority_order_for_fallback() {
        let tmp = TempDir::new().unwrap();
        let dirs = test_dirs(tmp.path());

        let broken_hicolor = tmp
            .path()
            .join("usr/share/icons/hicolor/256x256/apps/demo-app.png");
        fs::create_dir_all(broken_hicolor.parent().unwrap()).unwrap();
        fs::write(&broken_hicolor, b"corrupt").unwrap();

        let fallback_pixmap = tmp.path().join("usr/share/pixmaps/demo-app.png");
        fs::create_dir_all(fallback_pixmap.parent().unwrap()).unwrap();
        fs::write(&fallback_pixmap, b"<svg/>").unwrap();

        let app = sample_app("demo-app", "Demo App", Some("demo-app"));
        let candidates = resolve_app_icon_candidates_in(&app, true, &dirs);
        assert_eq!(candidates, vec![broken_hicolor, fallback_pixmap]);
    }

    #[test]
    fn resolves_appimage_icon_via_desktop_exec_theme_name_in_local_icons() {
        let tmp = TempDir::new().unwrap();
        let dirs = test_dirs(tmp.path());

        let appimage = tmp.path().join(".notes/Notes.AppImage");
        fs::create_dir_all(appimage.parent().unwrap()).unwrap();
        fs::write(&appimage, b"fake-appimage").unwrap();

        let desktop = tmp
            .path()
            .join("local/applications/appimagekit-notes.desktop");
        fs::create_dir_all(desktop.parent().unwrap()).unwrap();
        fs::write(
            &desktop,
            format!(
                "[Desktop Entry]\nEncoding=UTF-8\nName=Notes\nExec=env APPIMAGELAUNCHER_DISABLE=TRUE \"{}\" %u\nIcon=notes-theme-icon\nStartupWMClass=appimagekit-notes\nType=Application\n",
                appimage.display()
            ),
        )
        .unwrap();

        let icon_512 = tmp
            .path()
            .join("local/icons/hicolor/512x512/apps/notes-theme-icon.png");
        fs::create_dir_all(icon_512.parent().unwrap()).unwrap();
        fs::write(&icon_512, b"png").unwrap();

        // App ID & name intentionally differ from desktop Name= and Icon= so only Exec= links them.
        let mut app = sample_app("my-tracker-appimage", "My Notes Desktop (AppImage)", None);
        app.package.format = PackageFormat::Appimage;

        let candidates =
            resolve_app_icon_candidates_in_with_install_path(&app, true, Some(&appimage), &dirs);
        assert_eq!(candidates.first(), Some(&icon_512));

        // TryExec= also matches when Exec= is absent or wrapped differently.
        fs::write(
            &desktop,
            format!(
                "[Desktop Entry]\nName=Notes\nTryExec=\"{}\"\nIcon=notes-theme-icon\n",
                appimage.display()
            ),
        )
        .unwrap();
        let candidates_try =
            resolve_app_icon_candidates_in_with_install_path(&app, true, Some(&appimage), &dirs);
        assert_eq!(candidates_try.first(), Some(&icon_512));
    }

    #[test]
    fn resolves_appimage_icon_via_desktop_exec_absolute_home_path_and_blocks_escape() {
        let tmp = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let dirs = test_dirs(tmp.path());

        let appimage = tmp.path().join(".customapp/Custom.AppImage");
        fs::create_dir_all(appimage.parent().unwrap()).unwrap();
        fs::write(&appimage, b"fake-appimage").unwrap();

        let home_icon = tmp.path().join(".customapp/Custom.png");
        fs::write(&home_icon, b"png").unwrap();

        let desktop = tmp
            .path()
            .join("local/applications/custom-launcher.desktop");
        fs::create_dir_all(desktop.parent().unwrap()).unwrap();
        fs::write(
            &desktop,
            format!(
                "[Desktop Entry]\nName=Unrelated Display Name\nExec=WAYLAND=1 \"{}\" %F\nIcon={}\n",
                appimage.display(),
                home_icon.display()
            ),
        )
        .unwrap();

        let mut app = sample_app("tracked-entry-appimage", "Tracked Entry", None);
        app.package.format = PackageFormat::Appimage;

        let candidates =
            resolve_app_icon_candidates_in_with_install_path(&app, true, Some(&appimage), &dirs);
        assert_eq!(candidates, vec![home_icon]);

        // Absolute icon outside $HOME and /usr/share must be rejected.
        let outside_icon = outside.path().join("secret.png");
        fs::write(&outside_icon, b"png").unwrap();
        fs::write(
            &desktop,
            format!(
                "[Desktop Entry]\nName=Unrelated Display Name\nExec=\"{}\" %U\nIcon={}\n",
                appimage.display(),
                outside_icon.display()
            ),
        )
        .unwrap();
        assert!(
            resolve_app_icon_candidates_in_with_install_path(&app, true, Some(&appimage), &dirs)
                .is_empty()
        );

        // Path traversal in Icon= must be rejected.
        fs::write(
            &desktop,
            format!(
                "[Desktop Entry]\nName=Unrelated\nExec=\"{}\"\nIcon={}/.customapp/../.customapp/Custom.png\n",
                appimage.display(),
                tmp.path().display()
            ),
        )
        .unwrap();
        assert!(
            resolve_app_icon_candidates_in_with_install_path(&app, true, Some(&appimage), &dirs)
                .is_empty()
        );

        // Symlink inside $HOME escaping outside $HOME must be rejected.
        let escape_link = tmp.path().join(".customapp/escape.png");
        std::os::unix::fs::symlink(&outside_icon, &escape_link).unwrap();
        fs::write(
            &desktop,
            format!(
                "[Desktop Entry]\nName=Unrelated\nExec=\"{}\"\nIcon={}\n",
                appimage.display(),
                escape_link.display()
            ),
        )
        .unwrap();
        assert!(
            resolve_app_icon_candidates_in_with_install_path(&app, true, Some(&appimage), &dirs)
                .is_empty()
        );
    }

    #[test]
    fn strips_package_format_suffixes_for_fallback_icon_stems() {
        let tmp = TempDir::new().unwrap();
        let dirs = test_dirs(tmp.path());

        let appimage_icon = tmp
            .path()
            .join("local/icons/hicolor/512x512/apps/notebook.png");
        fs::create_dir_all(appimage_icon.parent().unwrap()).unwrap();
        fs::write(&appimage_icon, b"png").unwrap();

        let rpm_icon = tmp.path().join("usr/share/pixmaps/mailer.png");
        fs::create_dir_all(rpm_icon.parent().unwrap()).unwrap();
        fs::write(&rpm_icon, b"png").unwrap();

        let mut app1 = sample_app("notebook-appimage", "Notebook Desktop (AppImage)", None);
        app1.package.format = PackageFormat::Appimage;
        assert_eq!(resolve_app_icon_in(&app1, true, &dirs), Some(appimage_icon));

        let app2 = sample_app("mailer-rpm", "Mail Client", None);
        assert_eq!(resolve_app_icon_in(&app2, true, &dirs), Some(rpm_icon));

        let stems = candidate_stems(&sample_app("viewer-flatpak", "Viewer", None));
        assert!(stems.contains(&"viewer-flatpak".to_string()));
        assert!(stems.contains(&"viewer".to_string()));
        assert!(
            candidate_stems(&sample_app("tool-deb", "Other", None)).contains(&"tool".to_string())
        );
        assert!(
            candidate_stems(&sample_app("archive-tar", "Other", None))
                .contains(&"archive".to_string())
        );
    }

    #[test]
    fn rejects_escaping_theme_symlink_while_allowing_contained_theme_symlink() {
        let tmp = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let dirs = test_dirs(tmp.path());

        let outside_secret = outside.path().join("outside-secret.png");
        fs::write(&outside_secret, b"secret-png").unwrap();

        // Bare theme-name symlink inside hicolor pointing outside allowed roots must be rejected.
        let escaping_theme_link = tmp
            .path()
            .join("local/icons/hicolor/256x256/apps/escape-theme.png");
        fs::create_dir_all(escaping_theme_link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside_secret, &escaping_theme_link).unwrap();

        // Also place an escaping symlink in direct_icon_dirs (pixmaps).
        let escaping_pixmap_link = tmp.path().join("usr/share/pixmaps/escape-theme.png");
        fs::create_dir_all(escaping_pixmap_link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside_secret, &escaping_pixmap_link).unwrap();

        let escape_app = sample_app("escape-theme", "Escape Theme", Some("escape-theme"));
        assert!(resolve_app_icon_candidates_in(&escape_app, true, &dirs).is_empty());

        // Legitimate theme symlink pointing to another icon inside allowed roots continues to work.
        let real_icon = tmp.path().join("usr/share/pixmaps/legit-real.png");
        fs::create_dir_all(real_icon.parent().unwrap()).unwrap();
        fs::write(&real_icon, b"png").unwrap();
        let legit_theme_link = tmp
            .path()
            .join("usr/share/icons/hicolor/256x256/apps/legit-theme.png");
        fs::create_dir_all(legit_theme_link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&real_icon, &legit_theme_link).unwrap();

        let legit_app = sample_app("legit-theme", "Legit Theme", Some("legit-theme"));
        let resolved = resolve_app_icon_in(&legit_app, true, &dirs).expect("contained symlink");
        assert_eq!(resolved, fs::canonicalize(&real_icon).unwrap());
    }
}
