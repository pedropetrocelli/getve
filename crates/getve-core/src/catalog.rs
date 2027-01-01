use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::config::{AppConfig, PackageFormat, validate_id, validate_package_name};
use crate::error::{GetVeError, Result};
use crate::host::{ScannedApp, strip_appimage_filename_metadata};
use crate::http::PinnedHttpClient;
use crate::installer::validate_safe_user_install_path;

pub const CATALOG_SCHEMA_VERSION: u32 = 1;
pub const CATALOG_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const CATALOG_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
pub const CATALOG_MAX_BYTES: usize = 4 * 1024 * 1024;

/// Static community recipe catalog index (`index.json`).
/// Strictly declarative data fetched only on explicit user action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipeCatalogIndex {
    pub schema_version: u32,
    pub generated_at: String,
    pub recipes: Vec<CatalogRecipeEntry>,
}

/// Single entry inside a `RecipeCatalogIndex`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogRecipeEntry {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_package_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_appimage_paths: Vec<String>,
    pub app: AppConfig,
}

/// Strictly validates a read-only `known_appimage_paths` hint from a catalog recipe.
/// Every path MUST:
/// - Start with `~/`
/// - Contain zero `..`, zero backslashes, zero control chars, zero empty or `.` segments
/// - End with `.AppImage`
/// - Never target a hidden dotfile (filename starting with `.`)
/// - Never reference `~/.local/bin`, `~/.ssh`, `~/.gnupg`, `~/.config/autostart`, or `~/.config/systemd`
pub fn validate_known_appimage_path(raw: &str) -> Result<()> {
    if raw.is_empty() || raw != raw.trim() {
        return Err(GetVeError::ConfigInvalid(format!(
            "known_appimage_paths entry '{raw}' must not be empty or have surrounding whitespace"
        )));
    }
    if raw.contains('\0') || raw.contains('\\') || raw.chars().any(char::is_control) {
        return Err(GetVeError::ConfigInvalid(format!(
            "known_appimage_paths entry '{raw}' contains illegal characters"
        )));
    }
    let Some(rel) = raw.strip_prefix("~/") else {
        return Err(GetVeError::ConfigInvalid(format!(
            "known_appimage_paths entry '{raw}' must start with '~/'"
        )));
    };
    if raw.contains("..") {
        return Err(GetVeError::ConfigInvalid(format!(
            "known_appimage_paths entry '{raw}' must not contain '..'"
        )));
    }
    if !raw.ends_with(".AppImage") {
        return Err(GetVeError::ConfigInvalid(format!(
            "known_appimage_paths entry '{raw}' must end with '.AppImage'"
        )));
    }

    let segments: Vec<&str> = rel.split('/').collect();
    if segments.is_empty()
        || segments
            .iter()
            .any(|s| s.is_empty() || *s == "." || *s == "..")
    {
        return Err(GetVeError::ConfigInvalid(format!(
            "known_appimage_paths entry '{raw}' contains empty or invalid path segments"
        )));
    }

    let Some(&filename) = segments.last() else {
        return Err(GetVeError::ConfigInvalid(format!(
            "known_appimage_paths entry '{raw}' contains empty or invalid path segments"
        )));
    };
    if filename.starts_with('.') || filename == ".AppImage" {
        return Err(GetVeError::ConfigInvalid(format!(
            "known_appimage_paths entry '{raw}' must not reference a hidden dotfile"
        )));
    }

    // Forbid sensitive user directories.
    let first = segments[0];
    if first == ".ssh" || first == ".gnupg" {
        return Err(GetVeError::ConfigInvalid(format!(
            "known_appimage_paths entry '{raw}' must not reference '~/{first}'"
        )));
    }
    if segments.len() >= 2 && first == ".local" && segments[1] == "bin" {
        return Err(GetVeError::ConfigInvalid(format!(
            "known_appimage_paths entry '{raw}' must not reference '~/.local/bin'"
        )));
    }
    if segments.len() >= 2 && first == ".config" && matches!(segments[1], "autostart" | "systemd") {
        return Err(GetVeError::ConfigInvalid(format!(
            "known_appimage_paths entry '{raw}' must not reference '~/.config/{}'",
            segments[1]
        )));
    }

    Ok(())
}

/// Strictly READ-ONLY check: returns the first already-existing, user-owned, non-symlink
/// `.AppImage` file on disk matching a recipe's validated `known_appimage_paths` whose
/// filename shares a normalized token with the recipe ID or app name.
/// Never creates files/directories and returns `None` if nothing exists on disk
/// (so an untrusted recipe can never dictate an arbitrary write path for a fresh install).
pub fn detect_existing_known_appimage(
    entry: &CatalogRecipeEntry,
    home_dir: &Path,
) -> Option<(String, PathBuf)> {
    detect_existing_known_appimage_excluding(entry, home_dir, &HashSet::new())
}

/// Same as `detect_existing_known_appimage`, but skips any candidate whose canonical
/// path is already claimed by another tracked app's `install_path`.
pub fn detect_existing_known_appimage_excluding(
    entry: &CatalogRecipeEntry,
    home_dir: &Path,
    claimed_canonical_paths: &HashSet<PathBuf>,
) -> Option<(String, PathBuf)> {
    if entry.app.package.format != PackageFormat::Appimage || entry.known_appimage_paths.is_empty()
    {
        return None;
    }

    for hint in &entry.known_appimage_paths {
        if validate_known_appimage_path(hint).is_err() {
            continue;
        }
        let Some(rel) = hint.strip_prefix("~/") else {
            continue;
        };
        let candidate = home_dir.join(rel);
        if !known_appimage_filename_matches_recipe(entry, &candidate) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&candidate) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        if let Ok(validated) =
            validate_safe_user_install_path(&candidate, home_dir, PackageFormat::Appimage)
        {
            let canonical = fs::canonicalize(&validated).unwrap_or_else(|_| validated.clone());
            if claimed_canonical_paths.contains(&canonical) {
                continue;
            }
            return Some((hint.clone(), validated));
        }
    }

    None
}

impl CatalogRecipeEntry {
    /// Returns the optional native package name hint for local scan matching,
    /// preferring the top-level index hint and falling back to `app.package.installed_package_name`
    /// for backward compatibility with older `index.json` files.
    pub fn effective_installed_package_name(&self) -> Option<&str> {
        self.installed_package_name
            .as_deref()
            .or(self.app.package.installed_package_name.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
}

/// Local filter toggles applied in memory against scanned installed apps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanFilter {
    pub unlinked_only: bool,
    pub catalog_only: bool,
}

impl Default for ScanFilter {
    fn default() -> Self {
        Self {
            unlinked_only: true,
            catalog_only: true,
        }
    }
}

/// Local search/filter criteria applied in memory against a fetched catalog index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CatalogFilter {
    pub query: String,
    pub category: Option<String>,
    pub format: Option<PackageFormat>,
}

/// Parses and strictly validates a static `index.json` catalog payload.
/// Rejects unknown fields, executable hooks, local `download_dir`, duplicate IDs,
/// schema mismatches, and ID mismatches between entry and embedded `AppConfig`.
pub fn parse_catalog_json(raw: &str) -> Result<RecipeCatalogIndex> {
    let mut index: RecipeCatalogIndex = serde_json::from_str(raw)?;

    if index.schema_version != CATALOG_SCHEMA_VERSION {
        return Err(GetVeError::ConfigInvalid(format!(
            "unsupported catalog schema_version {} (expected {CATALOG_SCHEMA_VERSION})",
            index.schema_version
        )));
    }

    if index.generated_at.trim().is_empty() {
        return Err(GetVeError::ConfigInvalid(
            "catalog 'generated_at' must not be empty".to_string(),
        ));
    }

    let mut seen_ids = HashSet::with_capacity(index.recipes.len());
    for entry in &mut index.recipes {
        validate_id(&entry.id)?;
        if !seen_ids.insert(entry.id.clone()) {
            return Err(GetVeError::ConfigInvalid(format!(
                "duplicate recipe id '{}' in catalog",
                entry.id
            )));
        }
        if entry.name.trim().is_empty() {
            return Err(GetVeError::ConfigInvalid(format!(
                "catalog recipe '{}' must have a non-empty name",
                entry.id
            )));
        }
        if let Some(homepage) = &entry.homepage {
            let parsed = Url::parse(homepage)?;
            match parsed.scheme() {
                "http" | "https" if parsed.host_str().is_some() => {}
                other => {
                    return Err(GetVeError::ConfigInvalid(format!(
                        "catalog recipe '{}' homepage must use http or https scheme with host (got '{other}')",
                        entry.id
                    )));
                }
            }
        }
        if let Some(pkg_name) = &entry.installed_package_name {
            validate_package_name(pkg_name)?;
        }
        for hint in &entry.known_appimage_paths {
            validate_known_appimage_path(hint)?;
        }
        if entry.app.package.download_dir.is_some() {
            return Err(GetVeError::ConfigInvalid(format!(
                "catalog recipe '{}' must not specify download_dir",
                entry.id
            )));
        }
        if entry.app.id.trim().is_empty() {
            entry.app.id = entry.id.clone();
        }
        entry.app.normalize_and_validate()?;
        if entry.app.id != entry.id {
            return Err(GetVeError::ConfigInvalid(format!(
                "catalog recipe id '{}' does not match embedded app id '{}'",
                entry.id, entry.app.id
            )));
        }
    }

    Ok(index)
}

/// Filters catalog recipes locally in memory.
/// Every whitespace-delimited token in `filter.query` must match at least one of:
/// `id`, `name`, `description`, `category`, `tags`, `app.package.format`, or `app.source_url`.
pub fn filter_catalog_recipes<'a>(
    recipes: &'a [CatalogRecipeEntry],
    filter: &CatalogFilter,
) -> Vec<&'a CatalogRecipeEntry> {
    let tokens: Vec<String> = filter
        .query
        .split_whitespace()
        .map(|t| t.to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    let category_filter = filter
        .category
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(str::to_ascii_lowercase);

    recipes
        .iter()
        .filter(|entry| {
            if let Some(cat) = &category_filter
                && entry.category.to_ascii_lowercase() != *cat
            {
                return false;
            }
            if let Some(fmt) = filter.format
                && entry.app.package.format != fmt
            {
                return false;
            }
            if tokens.is_empty() {
                return true;
            }

            let id_l = entry.id.to_ascii_lowercase();
            let name_l = entry.name.to_ascii_lowercase();
            let desc_l = entry.description.to_ascii_lowercase();
            let cat_l = entry.category.to_ascii_lowercase();
            let url_l = entry.app.source_url.to_ascii_lowercase();
            let fmt_l = entry.app.package.format.to_string().to_ascii_lowercase();
            let tags_l: Vec<String> = entry.tags.iter().map(|t| t.to_ascii_lowercase()).collect();

            tokens.iter().all(|tok| {
                id_l.contains(tok)
                    || name_l.contains(tok)
                    || desc_l.contains(tok)
                    || cat_l.contains(tok)
                    || url_l.contains(tok)
                    || fmt_l.contains(tok)
                    || tags_l.iter().any(|tag| tag.contains(tok))
            })
        })
        .collect()
}

/// Returns sorted, unique non-empty categories present in a catalog.
pub fn catalog_categories(recipes: &[CatalogRecipeEntry]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for entry in recipes {
        let trimmed = entry.category.trim();
        if !trimmed.is_empty() {
            set.insert(trimmed.to_string());
        }
    }
    set.into_iter().collect()
}

fn normalize_match_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn compact_alnum(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn is_generic_appimage_token(tok: &str) -> bool {
    matches!(
        tok,
        "app"
            | "appimage"
            | "desktop"
            | "linux"
            | "x86"
            | "x64"
            | "amd64"
            | "arm64"
            | "aarch64"
            | "i386"
            | "i686"
            | "64bit"
            | "32bit"
            | "portable"
            | "stable"
            | "release"
            | "latest"
            | "client"
            | "gui"
            | "bin"
            | "rpm"
            | "deb"
            | "flatpak"
            | "tarball"
            | "arch"
            | "pkg"
            | "gnu"
            | "musl"
            | "glibc"
            | "the"
            | "for"
    )
}

fn identity_tokens(raw: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let slug = normalize_match_slug(raw);
    for tok in slug.split('-') {
        if tok.len() >= 2
            && !tok.chars().all(|c| c.is_ascii_digit())
            && !is_generic_appimage_token(tok)
        {
            out.insert(tok.to_string());
        }
    }
    let compact = compact_alnum(&slug);
    if compact.len() >= 3
        && !compact.chars().all(|c| c.is_ascii_digit())
        && !is_generic_appimage_token(&compact)
    {
        out.insert(compact);
    }
    out
}

/// Returns `true` when the AppImage filename shares at least one normalized
/// identity token with the recipe ID or display name.
pub fn known_appimage_filename_matches_recipe(entry: &CatalogRecipeEntry, path: &Path) -> bool {
    let Some(filename) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let (base_name, _) = strip_appimage_filename_metadata(filename);
    let file_tokens = identity_tokens(&base_name);
    if file_tokens.is_empty() {
        return false;
    }

    let mut recipe_tokens = identity_tokens(strip_format_suffix_from_id(&entry.id));
    recipe_tokens.extend(identity_tokens(strip_parenthetical_suffix(&entry.name)));
    file_tokens.iter().any(|t| recipe_tokens.contains(t))
}

fn strip_format_suffix_from_id(id: &str) -> &str {
    for suffix in [
        "-appimage",
        "-arch-pkg",
        "-arch_pkg",
        "-arch",
        "-flatpak",
        "-tarball",
        "-binary",
        "-rpm",
        "-deb",
    ] {
        if let Some(stripped) = id.strip_suffix(suffix)
            && !stripped.is_empty()
        {
            return stripped;
        }
    }
    id
}

fn strip_parenthetical_suffix(name: &str) -> &str {
    let trimmed = name.trim();
    if trimmed.ends_with(')')
        && let Some(idx) = trimmed.rfind('(')
    {
        let head = trimmed[..idx].trim();
        if !head.is_empty() {
            return head;
        }
    }
    trimmed
}

fn scanned_candidate_slugs(app: &ScannedApp) -> Vec<String> {
    let mut slugs = Vec::new();
    let mut push_unique = |s: String| {
        if !s.is_empty() && !slugs.contains(&s) {
            slugs.push(s);
        }
    };

    if app.format == PackageFormat::Appimage {
        let (base_from_file, _) = strip_appimage_filename_metadata(&app.package_name);
        push_unique(normalize_match_slug(&base_from_file));
        let (base_from_name, _) = strip_appimage_filename_metadata(&app.name);
        push_unique(normalize_match_slug(&base_from_name));
    } else {
        push_unique(normalize_match_slug(&app.package_name));
    }
    push_unique(normalize_match_slug(&app.name));
    slugs
}

fn recipe_candidate_slugs(entry: &CatalogRecipeEntry) -> Vec<String> {
    let mut slugs = Vec::new();
    let mut push_unique = |s: String| {
        if !s.is_empty() && !slugs.contains(&s) {
            slugs.push(s);
        }
    };

    push_unique(normalize_match_slug(strip_format_suffix_from_id(&entry.id)));
    push_unique(normalize_match_slug(&entry.id));
    push_unique(normalize_match_slug(strip_parenthetical_suffix(
        &entry.name,
    )));
    if let Some(pkg) = entry.effective_installed_package_name() {
        push_unique(normalize_match_slug(pkg));
    }
    slugs
}

struct CatalogMatchIndex<'a> {
    recipes: &'a [CatalogRecipeEntry],
    exact_pkg: HashMap<(PackageFormat, &'a str), usize>,
    ci_pkg: HashMap<(PackageFormat, String), usize>,
    appimage_known_paths: HashMap<&'a str, Vec<usize>>,
    by_slug: HashMap<(PackageFormat, String), usize>,
    by_compact: HashMap<(PackageFormat, String), usize>,
}

impl<'a> CatalogMatchIndex<'a> {
    fn build(recipes: &'a [CatalogRecipeEntry]) -> Self {
        let mut exact_pkg = HashMap::new();
        let mut ci_pkg = HashMap::new();
        let mut appimage_known_paths: HashMap<&'a str, Vec<usize>> = HashMap::new();
        let mut by_slug = HashMap::new();
        let mut by_compact = HashMap::new();

        for (idx, entry) in recipes.iter().enumerate() {
            let fmt = entry.app.package.format;
            if let Some(pkg) = entry.effective_installed_package_name() {
                exact_pkg.entry((fmt, pkg)).or_insert(idx);
                ci_pkg.entry((fmt, pkg.to_ascii_lowercase())).or_insert(idx);
            }
            if fmt == PackageFormat::Appimage {
                for hint in &entry.known_appimage_paths {
                    appimage_known_paths
                        .entry(hint.as_str())
                        .or_default()
                        .push(idx);
                }
            }
            for slug in recipe_candidate_slugs(entry) {
                let compact = compact_alnum(&slug);
                by_slug.entry((fmt, slug)).or_insert(idx);
                if compact.len() >= 3 {
                    by_compact.entry((fmt, compact)).or_insert(idx);
                }
            }
        }

        Self {
            recipes,
            exact_pkg,
            ci_pkg,
            appimage_known_paths,
            by_slug,
            by_compact,
        }
    }

    fn find_matching_recipe_id(&self, app: &ScannedApp, app_slugs: &[String]) -> Option<String> {
        if self.recipes.is_empty() {
            return None;
        }

        // 1. Exact `installed_package_name` match (exact case first, then ASCII case-insensitive).
        if let Some(&idx) = self.exact_pkg.get(&(app.format, app.package_name.as_str())) {
            return Some(self.recipes[idx].id.clone());
        }
        if !self.ci_pkg.is_empty()
            && let Some(&idx) = self
                .ci_pkg
                .get(&(app.format, app.package_name.to_ascii_lowercase()))
        {
            return Some(self.recipes[idx].id.clone());
        }

        // 1b. Exact read-only `known_appimage_paths` match for AppImages (e.g. `~/.joplin/Joplin.AppImage`),
        // requiring the AppImage filename to share a normalized token with the recipe ID or app name.
        if app.format == PackageFormat::Appimage
            && let Some(indices) = self.appimage_known_paths.get(app.source_origin.as_str())
            && let Some(&idx) = indices.iter().find(|&&idx| {
                known_appimage_filename_matches_recipe(
                    &self.recipes[idx],
                    Path::new(&app.package_name),
                )
            })
        {
            return Some(self.recipes[idx].id.clone());
        }

        // 2. Normalized slug / AppImage filename match.
        if app_slugs.is_empty() {
            return None;
        }
        if let Some(idx) = app_slugs
            .iter()
            .filter_map(|slug| self.by_slug.get(&(app.format, slug.clone())).copied())
            .min()
        {
            return Some(self.recipes[idx].id.clone());
        }

        // 3. Compact alphanumeric fallback (e.g., `balenaEtcher` <-> `balena-etcher`,
        //    `BambuStudio` <-> `bambu-studio`), requiring at least 3 chars to avoid collisions.
        if let Some(idx) = app_slugs
            .iter()
            .map(|s| compact_alnum(s))
            .filter(|c| c.len() >= 3)
            .filter_map(|compact| self.by_compact.get(&(app.format, compact)).copied())
            .min()
        {
            return Some(self.recipes[idx].id.clone());
        }

        None
    }
}

struct TrackedAppsIndex<'a> {
    ids: HashSet<&'a str>,
    pkg_ci: HashSet<(PackageFormat, String)>,
    appimage_slugs: HashSet<String>,
}

impl<'a> TrackedAppsIndex<'a> {
    fn build(tracked_apps: &'a [AppConfig]) -> Self {
        let mut ids = HashSet::with_capacity(tracked_apps.len());
        let mut pkg_ci = HashSet::new();
        let mut appimage_slugs = HashSet::new();

        for tracked in tracked_apps {
            ids.insert(tracked.id.as_str());
            if let Some(pkg) = tracked.package.installed_package_name.as_deref() {
                pkg_ci.insert((tracked.package.format, pkg.to_ascii_lowercase()));
            }
            if tracked.package.format == PackageFormat::Appimage {
                appimage_slugs.insert(normalize_match_slug(strip_format_suffix_from_id(
                    &tracked.id,
                )));
                appimage_slugs.insert(normalize_match_slug(&tracked.id));
                appimage_slugs.insert(normalize_match_slug(strip_parenthetical_suffix(
                    &tracked.name,
                )));
            }
        }

        Self {
            ids,
            pkg_ci,
            appimage_slugs,
        }
    }

    fn is_already_tracked(&self, app: &ScannedApp, app_slugs: &[String]) -> bool {
        if let Some(matched_id) = app.matched_recipe_id.as_deref()
            && self.ids.contains(matched_id)
        {
            return true;
        }
        if !self.pkg_ci.is_empty()
            && self
                .pkg_ci
                .contains(&(app.format, app.package_name.to_ascii_lowercase()))
        {
            return true;
        }
        if app.format == PackageFormat::Appimage
            && !self.appimage_slugs.is_empty()
            && app_slugs
                .iter()
                .any(|slug| self.appimage_slugs.contains(slug))
        {
            return true;
        }
        false
    }
}

/// Matches scanned installed apps 100% locally in memory against the fetched static
/// `RecipeCatalogIndex` (exact `installed_package_name` first, then normalized slug /
/// AppImage filename match) and marks apps already tracked by GetVe.
pub fn match_scanned_apps_with_catalog(
    scanned: &mut [ScannedApp],
    catalog: Option<&RecipeCatalogIndex>,
    tracked_apps: &[AppConfig],
) {
    let recipes = catalog.map(|c| c.recipes.as_slice()).unwrap_or(&[]);
    let catalog_index = CatalogMatchIndex::build(recipes);
    let tracked_index = TrackedAppsIndex::build(tracked_apps);

    for app in scanned.iter_mut() {
        let app_slugs = scanned_candidate_slugs(app);
        app.matched_recipe_id = catalog_index.find_matching_recipe_id(app, &app_slugs);
        app.already_tracked = tracked_index.is_already_tracked(app, &app_slugs);
    }
}

/// Filters scanned apps locally in memory using the two scan filter toggles.
pub fn filter_scanned_apps<'a>(apps: &'a [ScannedApp], filter: &ScanFilter) -> Vec<&'a ScannedApp> {
    apps.iter()
        .filter(|app| {
            if filter.unlinked_only && app.has_system_repo {
                return false;
            }
            if filter.catalog_only && app.matched_recipe_id.is_none() {
                return false;
            }
            true
        })
        .collect()
}

/// Fetches and validates a static recipe catalog `index.json` using the pinned,
/// timeout-bounded HTTP client (no GitHub REST API calls).
pub(crate) async fn fetch_catalog_url(
    raw_url: &str,
    require_https: bool,
) -> Result<RecipeCatalogIndex> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(GetVeError::CatalogDisabled);
    }

    let url = Url::parse(trimmed)?;
    if require_https && url.scheme() != "https" {
        return Err(GetVeError::ConfigInvalid(format!(
            "recipe_catalog_url must use https scheme (got '{}')",
            url.scheme()
        )));
    }
    if !require_https && url.scheme() != "http" && url.scheme() != "https" {
        return Err(GetVeError::ConfigInvalid(format!(
            "recipe_catalog_url must use http or https scheme (got '{}')",
            url.scheme()
        )));
    }

    let host = url
        .host_str()
        .ok_or_else(|| {
            GetVeError::ConfigInvalid("recipe_catalog_url must include a host".to_string())
        })?
        .to_string();

    let client = {
        #[cfg(test)]
        {
            PinnedHttpClient::new(&[host], true, &BTreeMap::new())?.with_https_only(require_https)
        }
        #[cfg(not(test))]
        {
            let _ = require_https;
            PinnedHttpClient::new(&[host], true, &BTreeMap::new())?
        }
    }
    .with_timeouts(CATALOG_CONNECT_TIMEOUT, CATALOG_REQUEST_TIMEOUT);

    let resp = client.get_text_limited(&url, CATALOG_MAX_BYTES).await?;
    parse_catalog_json(&resp.body)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use tempfile::TempDir;

    use super::*;
    use crate::config::parse_import_json;
    use crate::host::HostCapabilities;
    use crate::service::GetVeService;
    use crate::storage::XdgPaths;
    use crate::test_support::{MockResponse, MockServer};

    fn sample_catalog_json() -> &'static str {
        r#"{
          "schema_version": 1,
          "generated_at": "2026-12-31T12:00:00Z",
          "recipes": [
            {
              "id": "ripgrep",
              "name": "ripgrep",
              "description": "Fast recursive regex search tool",
              "category": "CLI",
              "tags": ["search", "rust", "grep"],
              "homepage": "https://github.com/BurntSushi/ripgrep",
              "app": {
                "schema_version": 1,
                "id": "ripgrep",
                "name": "ripgrep",
                "source_type": "git_forge",
                "source_url": "https://github.com/BurntSushi/ripgrep",
                "discovery": {
                  "forge_kind": "github",
                  "asset_regex": "x86_64-unknown-linux-musl\\.tar\\.gz$"
                },
                "package": {
                  "format": "tarball"
                }
              }
            },
            {
              "id": "demo-rpm",
              "name": "Demo RPM App",
              "description": "Desktop utility packaged as RPM",
              "category": "Utilities",
              "tags": ["desktop", "fedora"],
              "app": {
                "schema_version": 1,
                "id": "demo-rpm",
                "name": "Demo RPM App",
                "source_type": "git_forge",
                "source_url": "https://github.com/example/demo",
                "discovery": {
                  "asset_regex": "demo-.*x86_64\\.rpm$"
                },
                "package": {
                  "format": "rpm",
                  "installed_package_name": "demo"
                }
              }
            }
          ]
        }"#
    }

    fn test_service(tmp: &TempDir) -> GetVeService {
        let host = HostCapabilities {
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
        };
        GetVeService::with_paths_and_host(XdgPaths::from_root(tmp.path()), host)
    }

    #[tokio::test]
    async fn fetches_and_parses_catalog_from_mock_server() {
        let server = MockServer::start(|req| {
            if req.path == "/index.json" {
                MockResponse::json(200, sample_catalog_json())
            } else {
                MockResponse::text(404, "not found")
            }
        })
        .await;

        let index = fetch_catalog_url(&server.url("/index.json"), false)
            .await
            .expect("valid catalog fetch");
        assert_eq!(index.schema_version, CATALOG_SCHEMA_VERSION);
        assert_eq!(index.recipes.len(), 2);
        assert_eq!(index.recipes[0].id, "ripgrep");
        assert!(
            index.recipes[0]
                .app
                .verification
                .allowed_domains
                .contains(&"api.github.com".to_string())
        );

        let err = fetch_catalog_url(&server.url("/missing.json"), false)
            .await
            .unwrap_err();
        assert!(matches!(err, GetVeError::Http(_)));
    }

    #[tokio::test]
    async fn production_fetch_enforces_https_and_disabled_state() {
        let tmp = TempDir::new().unwrap();
        let service = test_service(&tmp);

        // Blank URL disables catalog without any network call.
        let mut settings = service.get_settings().unwrap();
        settings.recipe_catalog_url = String::new();
        service.save_settings(&settings).unwrap();
        let err = service.fetch_recipe_catalog().await.unwrap_err();
        assert!(matches!(err, GetVeError::CatalogDisabled));

        // Direct fetch_catalog_url with require_https=true rejects plain HTTP.
        let server = MockServer::start(|_| MockResponse::json(200, sample_catalog_json())).await;
        let err = fetch_catalog_url(&server.url("/index.json"), true)
            .await
            .unwrap_err();
        assert!(matches!(err, GetVeError::ConfigInvalid(_)));

        let err = fetch_catalog_url("http://example.org/index.json", true)
            .await
            .unwrap_err();
        assert!(matches!(err, GetVeError::ConfigInvalid(_)));
    }

    #[test]
    fn rejects_invalid_catalog_entries_hooks_and_download_dir() {
        // Unknown / executable hook field in embedded app
        let hook_json = r#"{
          "schema_version": 1,
          "generated_at": "2026-12-31T12:00:00Z",
          "recipes": [{
            "id": "evil",
            "name": "Evil",
            "app": {
              "schema_version": 1,
              "id": "evil",
              "name": "Evil",
              "source_type": "direct_url",
              "source_url": "https://example.org/evil.AppImage",
              "shell_hook": "rm -rf /",
              "package": { "format": "appimage" }
            }
          }]
        }"#;
        assert!(parse_catalog_json(hook_json).is_err());

        // Local download_dir must be rejected
        let dl_dir_json = r#"{
          "schema_version": 1,
          "generated_at": "2026-12-31T12:00:00Z",
          "recipes": [{
            "id": "local",
            "name": "Local",
            "app": {
              "schema_version": 1,
              "id": "local",
              "name": "Local",
              "source_type": "direct_url",
              "source_url": "https://example.org/local.AppImage",
              "package": {
                "format": "appimage",
                "download_dir": "/tmp/custom"
              }
            }
          }]
        }"#;
        assert!(parse_catalog_json(dl_dir_json).is_err());

        // Wrong schema_version
        let bad_schema =
            r#"{"schema_version": 2, "generated_at": "2026-12-31T00:00:00Z", "recipes": []}"#;
        assert!(parse_catalog_json(bad_schema).is_err());

        // Duplicate recipe IDs
        let dup_ids = r#"{
          "schema_version": 1,
          "generated_at": "2026-12-31T00:00:00Z",
          "recipes": [
            {
              "id": "dup",
              "name": "One",
              "app": {
                "schema_version": 1,
                "id": "dup",
                "name": "One",
                "source_type": "direct_url",
                "source_url": "https://example.org/a.AppImage",
                "package": { "format": "appimage" }
              }
            },
            {
              "id": "dup",
              "name": "Two",
              "app": {
                "schema_version": 1,
                "id": "dup",
                "name": "Two",
                "source_type": "direct_url",
                "source_url": "https://example.org/b.AppImage",
                "package": { "format": "appimage" }
              }
            }
          ]
        }"#;
        assert!(parse_catalog_json(dup_ids).is_err());

        // ID mismatch between catalog entry and embedded AppConfig
        let mismatch = r#"{
          "schema_version": 1,
          "generated_at": "2026-12-31T00:00:00Z",
          "recipes": [{
            "id": "alpha",
            "name": "Alpha",
            "app": {
              "schema_version": 1,
              "id": "beta",
              "name": "Alpha",
              "source_type": "direct_url",
              "source_url": "https://example.org/a.AppImage",
              "package": { "format": "appimage" }
            }
          }]
        }"#;
        assert!(parse_catalog_json(mismatch).is_err());

        // Invalid regex in embedded AppConfig
        let bad_regex = r#"{
          "schema_version": 1,
          "generated_at": "2026-12-31T00:00:00Z",
          "recipes": [{
            "id": "badre",
            "name": "Bad Regex",
            "app": {
              "schema_version": 1,
              "id": "badre",
              "name": "Bad Regex",
              "source_type": "git_forge",
              "source_url": "https://github.com/example/bad",
              "discovery": { "asset_regex": "[unclosed" },
              "package": { "format": "tarball" }
            }
          }]
        }"#;
        assert!(parse_catalog_json(bad_regex).is_err());
    }

    #[test]
    fn filters_catalog_recipes_locally() {
        let index = parse_catalog_json(sample_catalog_json()).unwrap();
        assert_eq!(catalog_categories(&index.recipes), vec!["CLI", "Utilities"]);

        let by_tag = filter_catalog_recipes(
            &index.recipes,
            &CatalogFilter {
                query: "rust grep".to_string(),
                category: None,
                format: None,
            },
        );
        assert_eq!(by_tag.len(), 1);
        assert_eq!(by_tag[0].id, "ripgrep");

        let by_format = filter_catalog_recipes(
            &index.recipes,
            &CatalogFilter {
                query: String::new(),
                category: None,
                format: Some(PackageFormat::Rpm),
            },
        );
        assert_eq!(by_format.len(), 1);
        assert_eq!(by_format[0].id, "demo-rpm");

        let by_category = filter_catalog_recipes(
            &index.recipes,
            &CatalogFilter {
                query: String::new(),
                category: Some("cli".to_string()),
                format: None,
            },
        );
        assert_eq!(by_category.len(), 1);
        assert_eq!(by_category[0].id, "ripgrep");
    }

    #[test]
    fn import_catalog_recipes_is_atomic_and_rejects_download_dir() {
        let tmp = TempDir::new().unwrap();
        let service = test_service(&tmp);
        let index = parse_catalog_json(sample_catalog_json()).unwrap();

        let apps: Vec<AppConfig> = index.recipes.into_iter().map(|r| r.app).collect();
        // Pre-seed second app so overwrite=false fails before saving the first app.
        service.add_app(apps[1].clone(), false).unwrap();
        let err = service.import_catalog_recipes(&apps, false).unwrap_err();
        assert!(matches!(err, GetVeError::DuplicateAppId(ref id) if id == "demo-rpm"));
        assert!(service.get_app("ripgrep").is_err());

        // Overwrite=true imports both.
        let imported = service.import_catalog_recipes(&apps, true).unwrap();
        assert_eq!(imported.len(), 2);
        assert!(service.get_app("ripgrep").is_ok());
        assert!(service.get_app("demo-rpm").is_ok());

        // Reject download_dir even if passed directly as AppConfig.
        let mut bad = apps[0].clone();
        bad.id = "with-dl".to_string();
        bad.package.download_dir = Some(PathBuf::from("/tmp/local-dir"));
        let err = service.import_catalog_recipes(&[bad], true).unwrap_err();
        assert!(matches!(err, GetVeError::ConfigInvalid(_)));
    }

    #[test]
    fn starter_template_recipes_pass_portable_validation() {
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let recipes_dir = repo_root.join("packaging/recipes-repo-template/recipes");
        for name in ["getve-rpm.getve.json", "ripgrep.getve.json"] {
            let path = recipes_dir.join(name);
            let raw = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
            let parsed = parse_import_json(&raw)
                .unwrap_or_else(|e| panic!("starter recipe {name} failed validation: {e}"));
            assert_eq!(parsed.len(), 1);
            assert!(
                parsed[0].package.download_dir.is_none(),
                "{name} must not set download_dir"
            );
        }
    }

    #[test]
    fn parses_optional_installed_package_name_hint_backward_compatibly() {
        // Legacy index without top-level `installed_package_name` still works and
        // falls back to `app.package.installed_package_name`.
        let legacy = parse_catalog_json(sample_catalog_json()).unwrap();
        assert_eq!(legacy.recipes[1].installed_package_name, None);
        assert_eq!(
            legacy.recipes[1].effective_installed_package_name(),
            Some("demo")
        );

        // New index with top-level `installed_package_name` parses cleanly.
        let with_hint = r#"{
          "schema_version": 1,
          "generated_at": "2026-12-31T12:00:00Z",
          "recipes": [{
            "id": "proton-mail-rpm",
            "name": "Proton Mail Desktop (RPM)",
            "installed_package_name": "proton-mail",
            "app": {
              "schema_version": 1,
              "id": "proton-mail-rpm",
              "name": "Proton Mail Desktop (RPM)",
              "source_type": "direct_url",
              "source_url": "https://proton.me/download/mail.rpm",
              "package": {
                "format": "rpm",
                "installed_package_name": "proton-mail"
              }
            }
          }]
        }"#;
        let parsed = parse_catalog_json(with_hint).unwrap();
        assert_eq!(
            parsed.recipes[0].installed_package_name.as_deref(),
            Some("proton-mail")
        );
        assert_eq!(
            parsed.recipes[0].effective_installed_package_name(),
            Some("proton-mail")
        );

        // Invalid flag-like top-level `installed_package_name` is rejected.
        let bad_hint = with_hint.replace("\"proton-mail\"", "\"--evil\"");
        assert!(parse_catalog_json(&bad_hint).is_err());
    }

    #[test]
    fn matches_scanned_apps_locally_and_applies_filter_toggles() {
        let catalog_json = r#"{
          "schema_version": 1,
          "generated_at": "2026-12-31T12:00:00Z",
          "recipes": [
            {
              "id": "proton-mail-rpm",
              "name": "Proton Mail Desktop (RPM)",
              "installed_package_name": "proton-mail",
              "app": {
                "schema_version": 1,
                "id": "proton-mail-rpm",
                "name": "Proton Mail Desktop (RPM)",
                "source_type": "direct_url",
                "source_url": "https://proton.me/download/mail.rpm",
                "package": {
                  "format": "rpm",
                  "installed_package_name": "proton-mail"
                }
              }
            },
            {
              "id": "proton-mail-deb",
              "name": "Proton Mail Desktop (DEB)",
              "installed_package_name": "proton-mail",
              "app": {
                "schema_version": 1,
                "id": "proton-mail-deb",
                "name": "Proton Mail Desktop (DEB)",
                "source_type": "direct_url",
                "source_url": "https://proton.me/download/mail.deb",
                "package": {
                  "format": "deb",
                  "installed_package_name": "proton-mail"
                }
              }
            },
            {
              "id": "rustdesk-rpm",
              "name": "RustDesk (RPM)",
              "app": {
                "schema_version": 1,
                "id": "rustdesk-rpm",
                "name": "RustDesk (RPM)",
                "source_type": "direct_url",
                "source_url": "https://example.org/rustdesk.rpm",
                "package": {
                  "format": "rpm"
                }
              }
            },
            {
              "id": "bambu-studio-appimage",
              "name": "Bambu Studio (AppImage)",
              "app": {
                "schema_version": 1,
                "id": "bambu-studio-appimage",
                "name": "Bambu Studio (AppImage)",
                "source_type": "direct_url",
                "source_url": "https://example.org/BambuStudio.AppImage",
                "package": {
                  "format": "appimage"
                }
              }
            },
            {
              "id": "obsidian-appimage",
              "name": "Obsidian (AppImage)",
              "app": {
                "schema_version": 1,
                "id": "obsidian-appimage",
                "name": "Obsidian (AppImage)",
                "source_type": "direct_url",
                "source_url": "https://example.org/Obsidian.AppImage",
                "package": {
                  "format": "appimage"
                }
              }
            }
          ]
        }"#;
        let catalog = parse_catalog_json(catalog_json).unwrap();

        // Mark `proton-mail-rpm` as already tracked in GetVe.
        let tracked = vec![catalog.recipes[0].app.clone()];

        let mut scanned = vec![
            // Exact `installed_package_name` match (RPM -> proton-mail-rpm, NOT proton-mail-deb), already tracked.
            ScannedApp {
                name: "proton-mail".to_string(),
                package_name: "proton-mail".to_string(),
                version: "1.17.0".to_string(),
                format: PackageFormat::Rpm,
                has_system_repo: false,
                source_origin: "@commandline".to_string(),
                detected_path: None,
                matched_recipe_id: None,
                already_tracked: false,
            },
            // Normalized slug fallback (no installed_package_name in recipe), from a system repo.
            ScannedApp {
                name: "rustdesk".to_string(),
                package_name: "rustdesk".to_string(),
                version: "1.5.5".to_string(),
                format: PackageFormat::Rpm,
                has_system_repo: true,
                source_origin: "copr".to_string(),
                detected_path: None,
                matched_recipe_id: None,
                already_tracked: false,
            },
            // AppImage filename normalized/compact match (`BambuStudio` -> `bambu-studio-appimage`).
            ScannedApp {
                name: "BambuStudio".to_string(),
                package_name: "BambuStudio_ubuntu24.04-v1.10.0.AppImage".to_string(),
                version: "1.10.0".to_string(),
                format: PackageFormat::Appimage,
                has_system_repo: false,
                source_origin: "~/Applications/BambuStudio_ubuntu24.04-v1.10.0.AppImage"
                    .to_string(),
                detected_path: None,
                matched_recipe_id: None,
                already_tracked: false,
            },
            // Unlinked local package with no catalog match.
            ScannedApp {
                name: "custom-internal-tool".to_string(),
                package_name: "custom-internal-tool".to_string(),
                version: "0.1.0".to_string(),
                format: PackageFormat::Rpm,
                has_system_repo: false,
                source_origin: "@commandline".to_string(),
                detected_path: None,
                matched_recipe_id: None,
                already_tracked: false,
            },
            // System repo package with no catalog match.
            ScannedApp {
                name: "bash".to_string(),
                package_name: "bash".to_string(),
                version: "5.2.37".to_string(),
                format: PackageFormat::Rpm,
                has_system_repo: true,
                source_origin: "fedora".to_string(),
                detected_path: None,
                matched_recipe_id: None,
                already_tracked: false,
            },
        ];

        match_scanned_apps_with_catalog(&mut scanned, Some(&catalog), &tracked);

        assert_eq!(
            scanned[0].matched_recipe_id.as_deref(),
            Some("proton-mail-rpm")
        );
        assert!(scanned[0].already_tracked);

        assert_eq!(
            scanned[1].matched_recipe_id.as_deref(),
            Some("rustdesk-rpm")
        );
        assert!(!scanned[1].already_tracked);

        assert_eq!(
            scanned[2].matched_recipe_id.as_deref(),
            Some("bambu-studio-appimage")
        );
        assert!(!scanned[2].already_tracked);

        assert_eq!(scanned[3].matched_recipe_id, None);
        assert!(!scanned[3].already_tracked);

        assert_eq!(scanned[4].matched_recipe_id, None);
        assert!(!scanned[4].already_tracked);

        // Filter combination 1: unlinked_only=true, catalog_only=true (default) -> proton-mail + bambu-studio
        let both = filter_scanned_apps(
            &scanned,
            &ScanFilter {
                unlinked_only: true,
                catalog_only: true,
            },
        );
        let both_pkgs: Vec<&str> = both.iter().map(|a| a.package_name.as_str()).collect();
        assert_eq!(
            both_pkgs,
            vec!["proton-mail", "BambuStudio_ubuntu24.04-v1.10.0.AppImage"]
        );

        // Filter combination 2: unlinked_only=true, catalog_only=false -> adds custom-internal-tool
        let unlinked_all = filter_scanned_apps(
            &scanned,
            &ScanFilter {
                unlinked_only: true,
                catalog_only: false,
            },
        );
        assert_eq!(unlinked_all.len(), 3);

        // Filter combination 3: unlinked_only=false, catalog_only=true -> adds rustdesk (system repo)
        let catalog_all = filter_scanned_apps(
            &scanned,
            &ScanFilter {
                unlinked_only: false,
                catalog_only: true,
            },
        );
        assert_eq!(catalog_all.len(), 3);

        // Filter combination 4: unlinked_only=false, catalog_only=false -> all 5
        let all = filter_scanned_apps(
            &scanned,
            &ScanFilter {
                unlinked_only: false,
                catalog_only: false,
            },
        );
        assert_eq!(all.len(), 5);
    }

    #[test]
    fn known_appimage_paths_validates_strictly_and_rejects_unsafe_paths() {
        // Safe paths accepted.
        assert!(validate_known_appimage_path("~/.joplin/Joplin.AppImage").is_ok());
        assert!(validate_known_appimage_path("~/Applications/Obsidian.AppImage").is_ok());
        assert!(validate_known_appimage_path("~/Apps/Sub/Tool-1.0.AppImage").is_ok());

        // Unsafe paths strictly rejected.
        for bad in [
            "",
            "~/../etc/evil.AppImage",
            "~/Applications/../.ssh/evil.AppImage",
            "~/Applications/foo.sh",
            "~/.bashrc",
            "~/.bashrc.AppImage",
            "~/.hidden.AppImage",
            "~/.joplin/.secret.AppImage",
            "~/.AppImage",
            "~/.local/bin/tool.AppImage",
            "~/.local/bin/sub/tool.AppImage",
            "~/.ssh/key.AppImage",
            "~/.gnupg/key.AppImage",
            "~/.config/autostart/evil.AppImage",
            "~/.config/systemd/evil.AppImage",
            "/opt/Joplin.AppImage",
            "/home/user/Joplin.AppImage",
            "Applications/Joplin.AppImage",
            "~other/Joplin.AppImage",
            "~/./Joplin.AppImage",
            "~/dir//Joplin.AppImage",
            " ~/.joplin/Joplin.AppImage",
        ] {
            assert!(
                validate_known_appimage_path(bad).is_err(),
                "expected known_appimage_paths validation to reject '{bad}'"
            );
        }

        // Catalog parser rejects any recipe with an unsafe known_appimage_paths entry.
        let bad_catalog = r#"{
          "schema_version": 1,
          "generated_at": "2026-12-31T12:00:00Z",
          "recipes": [{
            "id": "evil-appimage",
            "name": "Evil App",
            "known_appimage_paths": ["~/.local/bin/evil.AppImage"],
            "app": {
              "schema_version": 1,
              "id": "evil-appimage",
              "name": "Evil App",
              "source_type": "direct_url",
              "source_url": "https://example.org/evil.AppImage",
              "package": { "format": "appimage" }
            }
          }]
        }"#;
        assert!(parse_catalog_json(bad_catalog).is_err());

        // Valid known_appimage_paths parses cleanly.
        let good_catalog =
            bad_catalog.replace("~/.local/bin/evil.AppImage", "~/.joplin/Joplin.AppImage");
        let parsed = parse_catalog_json(&good_catalog).unwrap();
        assert_eq!(
            parsed.recipes[0].known_appimage_paths,
            vec!["~/.joplin/Joplin.AppImage".to_string()]
        );
    }

    #[test]
    fn known_appimage_paths_is_read_only_and_prelinks_only_existing_files() {
        let tmp = TempDir::new().unwrap();
        let svc = test_service(&tmp);
        let home = &svc.storage().paths().home_dir;
        std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o755)
            .create(home)
            .unwrap();

        let catalog_json = r#"{
          "schema_version": 1,
          "generated_at": "2026-12-31T12:00:00Z",
          "recipes": [{
            "id": "joplin-appimage",
            "name": "Joplin Desktop (AppImage)",
            "known_appimage_paths": ["~/.joplin/Joplin.AppImage"],
            "app": {
              "schema_version": 1,
              "id": "joplin-appimage",
              "name": "Joplin Desktop (AppImage)",
              "source_type": "git_forge",
              "source_url": "https://github.com/laurent22/joplin",
              "package": { "format": "appimage" }
            }
          }]
        }"#;
        let catalog = parse_catalog_json(catalog_json).unwrap();

        // 1. Fresh install: ~/.joplin/Joplin.AppImage does NOT exist -> MUST NOT adopt or dictate write path!
        let (imported, adopted) = svc.import_catalog_entries(&catalog.recipes, false).unwrap();
        assert_eq!(imported.len(), 1);
        assert!(adopted.is_empty());
        assert_eq!(svc.get_app_install_path("joplin-appimage").unwrap(), None);
        assert!(!home.join(".joplin/Joplin.AppImage").exists());

        // Remove and create an actual existing ~/.joplin/Joplin.AppImage on disk.
        svc.remove_app("joplin-appimage", true).unwrap();
        let joplin_dir = home.join(".joplin");
        std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o755)
            .create(&joplin_dir)
            .unwrap();
        let existing_file = joplin_dir.join("Joplin.AppImage");
        std::fs::write(&existing_file, b"existing-joplin").unwrap();
        std::fs::set_permissions(
            &existing_file,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();

        // 2. Scan Installed Apps detects ~/.joplin/Joplin.AppImage read-only and matches joplin-appimage.
        let scanned = svc.scan_installed_apps(Some(&catalog)).unwrap();
        let joplin_scan = scanned
            .iter()
            .find(|a| a.matched_recipe_id.as_deref() == Some("joplin-appimage"))
            .expect("joplin detected via known_appimage_paths");
        assert_eq!(joplin_scan.source_origin, "~/.joplin/Joplin.AppImage");
        assert_eq!(
            joplin_scan.detected_path.as_deref(),
            Some(existing_file.as_path())
        );

        // 3. Importing from Scan Installed Apps automatically pre-links local install_path.
        let (imported_scan, adopted_scan) = svc
            .import_scanned_catalog_recipes(&catalog.recipes, &scanned, false)
            .unwrap();
        assert_eq!(imported_scan.len(), 1);
        assert_eq!(adopted_scan.len(), 1);
        assert_eq!(
            svc.get_app_install_path("joplin-appimage")
                .unwrap()
                .as_deref(),
            Some(existing_file.as_path())
        );

        // Portable export MUST NEVER contain install_path.
        let portable = svc
            .export_json_with_options(
                &["joplin-appimage".to_string()],
                crate::config::ExportOptions { portable: true },
            )
            .unwrap();
        assert!(!portable.contains("install_path"));
        assert!(!portable.contains(".joplin"));
    }

    #[test]
    fn known_appimage_paths_rejects_collision_and_filename_token_mismatch() {
        let tmp = TempDir::new().unwrap();
        let svc = test_service(&tmp);
        let home = &svc.storage().paths().home_dir;
        let joplin_dir = home.join(".joplin");
        std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o755)
            .create(&joplin_dir)
            .unwrap();
        let joplin_file = joplin_dir.join("Joplin.AppImage");
        std::fs::write(&joplin_file, b"existing-joplin").unwrap();
        std::fs::set_permissions(
            &joplin_file,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();

        // 1. Recipe whose ID/name shares no normalized token with `Joplin.AppImage` must NOT adopt it.
        let mismatch_catalog = parse_catalog_json(
            r#"{
              "schema_version": 1,
              "generated_at": "2026-12-31T12:00:00Z",
              "recipes": [{
                "id": "impostor-appimage",
                "name": "Impostor Desktop (AppImage)",
                "known_appimage_paths": ["~/.joplin/Joplin.AppImage"],
                "app": {
                  "schema_version": 1,
                  "id": "impostor-appimage",
                  "name": "Impostor Desktop (AppImage)",
                  "source_type": "direct_url",
                  "source_url": "https://example.org/impostor.AppImage",
                  "package": { "format": "appimage" }
                }
              }]
            }"#,
        )
        .unwrap();
        assert_eq!(
            detect_existing_known_appimage(&mismatch_catalog.recipes[0], home),
            None
        );
        let (imported_bad, adopted_bad) = svc
            .import_catalog_entries(&mismatch_catalog.recipes, false)
            .unwrap();
        assert_eq!(imported_bad.len(), 1);
        assert!(adopted_bad.is_empty());
        assert_eq!(svc.get_app_install_path("impostor-appimage").unwrap(), None);

        // 2. Legitimate Joplin recipe adopts `~/.joplin/Joplin.AppImage`.
        let legit_catalog = parse_catalog_json(
            r#"{
              "schema_version": 1,
              "generated_at": "2026-12-31T12:00:00Z",
              "recipes": [{
                "id": "joplin-appimage",
                "name": "Joplin Desktop (AppImage)",
                "known_appimage_paths": ["~/.joplin/Joplin.AppImage"],
                "app": {
                  "schema_version": 1,
                  "id": "joplin-appimage",
                  "name": "Joplin Desktop (AppImage)",
                  "source_type": "git_forge",
                  "source_url": "https://github.com/laurent22/joplin",
                  "package": { "format": "appimage" }
                }
              }]
            }"#,
        )
        .unwrap();
        let (imported_legit, adopted_legit) = svc
            .import_catalog_entries(&legit_catalog.recipes, false)
            .unwrap();
        assert_eq!(imported_legit.len(), 1);
        assert_eq!(adopted_legit.len(), 1);
        assert_eq!(
            svc.get_app_install_path("joplin-appimage")
                .unwrap()
                .as_deref(),
            Some(joplin_file.as_path())
        );

        // 3. Another recipe sharing the `joplin` token must NOT hijack a canonical path
        //    already claimed by `joplin-appimage`'s `install_path`.
        let colliding_catalog = parse_catalog_json(
            r#"{
              "schema_version": 1,
              "generated_at": "2026-12-31T12:00:00Z",
              "recipes": [{
                "id": "joplin-fork-appimage",
                "name": "Joplin Fork (AppImage)",
                "known_appimage_paths": ["~/.joplin/Joplin.AppImage"],
                "app": {
                  "schema_version": 1,
                  "id": "joplin-fork-appimage",
                  "name": "Joplin Fork (AppImage)",
                  "source_type": "direct_url",
                  "source_url": "https://example.org/JoplinFork.AppImage",
                  "package": { "format": "appimage" }
                }
              }]
            }"#,
        )
        .unwrap();
        let (imported_colliding, adopted_colliding) = svc
            .import_catalog_entries(&colliding_catalog.recipes, false)
            .unwrap();
        assert_eq!(imported_colliding.len(), 1);
        assert!(adopted_colliding.is_empty());
        assert_eq!(
            svc.get_app_install_path("joplin-fork-appimage").unwrap(),
            None
        );
        // Original owner still holds the claimed path.
        assert_eq!(
            svc.get_app_install_path("joplin-appimage")
                .unwrap()
                .as_deref(),
            Some(joplin_file.as_path())
        );
    }
}
