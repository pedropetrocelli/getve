use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context, Result, bail};
use getve_core::config::parse_import_json;
use getve_core::{
    AppConfig, AppState, AppStatus, AppSummary, AutoDownloadMode, AutoInstallMode,
    CURRENT_SCHEMA_VERSION, CatalogFilter, CatalogRecipeEntry, CheckInterval, ChecksumType,
    DashboardGroupBy, DashboardSortOrder, DiscoveryConfig, ForgeKind, HostCapabilities,
    InstallCapability, InstallPlan, PackageConfig, PackageFormat, ScannedApp, SortBy, SourceType,
    TestReport, ThemePreference, TimerStatus, UserSettings, VerificationConfig, VerificationStatus,
    XdgPaths, detect_existing_known_appimage, filter_catalog_recipes, infer_source_type_from_url,
    is_appimage_path,
};

use crate::ui::{
    AppFormData, AppRowData, CatalogRecipeRowData, ImportPreviewItem, InstallModalData,
    ScannedAppRowData, SettingsData, TestPreviewData,
};

pub fn source_type_from_index(idx: i32) -> SourceType {
    match idx {
        0 => SourceType::GitForge,
        1 => SourceType::JsonManifest,
        2 => SourceType::HtmlPage,
        3 => SourceType::DirectUrl,
        4 => SourceType::AptRepo,
        _ => SourceType::DirectUrl,
    }
}

pub fn source_type_to_index(st: SourceType) -> i32 {
    match st {
        SourceType::GitForge => 0,
        SourceType::JsonManifest => 1,
        SourceType::HtmlPage => 2,
        SourceType::DirectUrl => 3,
        SourceType::AptRepo => 4,
    }
}

pub fn forge_kind_from_index(idx: i32) -> Option<ForgeKind> {
    match idx {
        1 => Some(ForgeKind::Github),
        2 => Some(ForgeKind::Gitlab),
        3 => Some(ForgeKind::Gitea),
        4 => Some(ForgeKind::Forgejo),
        5 => Some(ForgeKind::Codeberg),
        _ => None,
    }
}

pub fn forge_kind_to_index(fk: Option<ForgeKind>) -> i32 {
    match fk {
        None => 0,
        Some(ForgeKind::Github) => 1,
        Some(ForgeKind::Gitlab) => 2,
        Some(ForgeKind::Gitea) => 3,
        Some(ForgeKind::Forgejo) => 4,
        Some(ForgeKind::Codeberg) => 5,
    }
}

/// Human-readable labels displayed in the Add/Edit form `Sort By` dropdown,
/// aligned 1:1 with `sort_by_from_index` / `sort_by_to_index`.
#[cfg(test)]
pub const SORT_BY_LABELS: [&str; 3] = [
    "Newest Version (Recommended)",
    "Order Listed on Page",
    "Alphabetical (Z → A)",
];

pub fn sort_by_from_index(idx: i32) -> SortBy {
    match idx {
        1 => SortBy::PageOrder,
        2 => SortBy::LexicographicalDesc,
        _ => SortBy::SemverDesc,
    }
}

pub fn sort_by_to_index(sb: SortBy) -> i32 {
    match sb {
        SortBy::SemverDesc => 0,
        SortBy::PageOrder => 1,
        SortBy::LexicographicalDesc => 2,
    }
}

#[cfg(test)]
pub fn sort_by_label(sb: SortBy) -> &'static str {
    SORT_BY_LABELS[sort_by_to_index(sb) as usize]
}

#[cfg(test)]
pub fn sort_by_from_label(label: &str) -> Option<SortBy> {
    SORT_BY_LABELS
        .iter()
        .position(|&candidate| candidate == label)
        .map(|idx| sort_by_from_index(idx as i32))
}

pub fn checksum_type_from_index(idx: i32) -> ChecksumType {
    match idx {
        1 => ChecksumType::Sha256,
        2 => ChecksumType::Sha512,
        _ => ChecksumType::None,
    }
}

pub fn checksum_type_to_index(ct: ChecksumType) -> i32 {
    match ct {
        ChecksumType::None => 0,
        ChecksumType::Sha256 => 1,
        ChecksumType::Sha512 => 2,
    }
}

pub fn package_format_from_index(idx: i32) -> PackageFormat {
    match idx {
        0 => PackageFormat::Rpm,
        1 => PackageFormat::Deb,
        2 => PackageFormat::ArchPkg,
        3 => PackageFormat::Appimage,
        4 => PackageFormat::Flatpak,
        5 => PackageFormat::Tarball,
        _ => PackageFormat::Binary,
    }
}

pub fn package_format_to_index(fmt: PackageFormat) -> i32 {
    match fmt {
        PackageFormat::Rpm => 0,
        PackageFormat::Deb => 1,
        PackageFormat::ArchPkg => 2,
        PackageFormat::Appimage => 3,
        PackageFormat::Flatpak => 4,
        PackageFormat::Tarball => 5,
        PackageFormat::Binary => 6,
    }
}

pub fn sort_order_from_index(idx: i32) -> DashboardSortOrder {
    match idx {
        1 => DashboardSortOrder::RecentlyUpdated,
        _ => DashboardSortOrder::Alphabetical,
    }
}

pub fn sort_order_to_index(order: DashboardSortOrder) -> i32 {
    match order {
        DashboardSortOrder::Alphabetical => 0,
        DashboardSortOrder::RecentlyUpdated => 1,
    }
}

pub fn group_by_from_index(idx: i32) -> DashboardGroupBy {
    match idx {
        1 => DashboardGroupBy::Installed,
        2 => DashboardGroupBy::Source,
        _ => DashboardGroupBy::None,
    }
}

pub fn group_by_to_index(group: DashboardGroupBy) -> i32 {
    match group {
        DashboardGroupBy::None => 0,
        DashboardGroupBy::Installed => 1,
        DashboardGroupBy::Source => 2,
    }
}

pub fn check_interval_from_index(idx: i32) -> CheckInterval {
    CheckInterval::ALL
        .get(idx.max(0) as usize)
        .copied()
        .unwrap_or(CheckInterval::Hours24)
}

pub fn check_interval_to_index(interval: CheckInterval) -> i32 {
    CheckInterval::ALL
        .iter()
        .position(|&item| item == interval)
        .unwrap_or(6) as i32
}

pub fn theme_from_index(idx: i32) -> ThemePreference {
    match idx {
        1 => ThemePreference::Dark,
        2 => ThemePreference::Light,
        _ => ThemePreference::System,
    }
}

pub fn theme_to_index(theme: ThemePreference) -> i32 {
    match theme {
        ThemePreference::System => 0,
        ThemePreference::Dark => 1,
        ThemePreference::Light => 2,
    }
}

pub fn auto_download_mode_from_index(idx: i32) -> AutoDownloadMode {
    match idx {
        1 => AutoDownloadMode::FlaggedOnly,
        2 => AutoDownloadMode::All,
        _ => AutoDownloadMode::None,
    }
}

pub fn auto_download_mode_to_index(mode: AutoDownloadMode) -> i32 {
    match mode {
        AutoDownloadMode::None => 0,
        AutoDownloadMode::FlaggedOnly => 1,
        AutoDownloadMode::All => 2,
    }
}

pub fn auto_install_mode_from_index(idx: i32) -> AutoInstallMode {
    match idx {
        1 => AutoInstallMode::NonAdminOnly,
        2 => AutoInstallMode::All,
        _ => AutoInstallMode::None,
    }
}

pub fn auto_install_mode_to_index(mode: AutoInstallMode) -> i32 {
    match mode {
        AutoInstallMode::None => 0,
        AutoInstallMode::NonAdminOnly => 1,
        AutoInstallMode::All => 2,
    }
}

pub fn status_key(status: &AppStatus) -> &'static str {
    match status {
        AppStatus::UpdateAvailable => "update_available",
        AppStatus::UpToDate => "up_to_date",
        AppStatus::NotInstalled => "not_installed",
        AppStatus::InstalledVersionUnknown => "installed_version_unknown",
        AppStatus::DownloadOnly => "download_only",
        AppStatus::Held => "paused",
        AppStatus::Unknown => "unknown",
        AppStatus::Error => "error",
    }
}

pub fn status_label(status: &AppStatus) -> String {
    match status {
        AppStatus::Held => "Paused".to_string(),
        other => other.to_string(),
    }
}

pub fn host_summary(host: &HostCapabilities) -> String {
    let mut parts = vec![host.distro_name.clone()];
    let mgrs = package_managers_list(host);
    if !mgrs.is_empty() {
        parts.push(mgrs.join("/"));
    }
    if host.has_pkexec {
        parts.push("pkexec".to_string());
    }
    parts.join(" · ")
}

fn package_managers_list(host: &HostCapabilities) -> Vec<&'static str> {
    let mut mgrs = Vec::new();
    if host.has_dnf {
        mgrs.push("dnf");
    }
    if host.has_zypper {
        mgrs.push("zypper");
    }
    if host.has_apt {
        mgrs.push("apt");
    }
    if host.has_pacman {
        mgrs.push("pacman");
    }
    if host.has_flatpak {
        mgrs.push("flatpak");
    }
    mgrs
}

/// Cached dashboard entry pairing core summary metadata with a pre-loaded Slint image.
#[derive(Clone)]
pub struct CachedAppEntry {
    pub summary: AppSummary,
    pub icon: slint::Image,
    pub has_icon: bool,
}

pub fn monogram_for_name(name: &str) -> String {
    name.chars()
        .find(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase().to_string())
        .unwrap_or_else(|| "?".to_string())
}

/// File metadata fingerprint `(modified_time, byte_len)` for cached icons.
pub type IconFingerprint = (SystemTime, u64);

/// Map of cached icon paths to `(fingerprint, decoded_ok)`.
pub type IconFingerprintMap = HashMap<PathBuf, (IconFingerprint, bool)>;

/// Cached icon entry tracking file metadata so unchanged icons are reused across refreshes.
#[derive(Clone)]
struct CachedIconEntry {
    fingerprint: Option<IconFingerprint>,
    image: slint::Image,
    has_icon: bool,
    last_used: u64,
}

/// Pre-read and (for rasters) pre-decoded icon data safe to send from a background
/// thread to the Slint UI thread for `slint::Image` materialization.
#[derive(Clone)]
pub enum PreloadedIconData {
    Svg(Vec<u8>),
    Rgba {
        width: u32,
        height: u32,
        pixels: Vec<u8>,
    },
}

/// Incremental UI icon cache that only evicts removed or changed icon paths
/// and caps total resident entries to `MAX_UI_ICON_CACHE_ENTRIES`.
pub struct UiIconCache {
    entries: HashMap<PathBuf, CachedIconEntry>,
    allowed_roots: Vec<PathBuf>,
    access_seq: u64,
}

impl Default for UiIconCache {
    fn default() -> Self {
        Self::with_allowed_roots(default_allowed_icon_roots())
    }
}

/// Maximum file size read when loading a local raster XDG app icon (2 MiB).
const MAX_ICON_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum file size read when loading a local SVG XDG app icon (512 KiB).
const MAX_SVG_ICON_BYTES: u64 = 512 * 1024;
/// Maximum decoded pixel dimension accepted for raster icons.
const MAX_ICON_DIMENSION: u32 = 2048;
/// Maximum raster icon dimension kept in UI memory (larger rasters are downscaled).
const MAX_ICON_DISPLAY_DIMENSION: u32 = 128;
/// Maximum decoder allocation accepted for raster icons (32 MiB).
const MAX_ICON_DECODE_ALLOC_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum number of entries retained in `UiIconCache`.
pub const MAX_UI_ICON_CACHE_ENTRIES: usize = 256;

#[cfg(all(unix, any(target_arch = "arm", target_arch = "aarch64")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(unix, not(any(target_arch = "arm", target_arch = "aarch64"))))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;

/// Returns the default allowed icon roots (`$HOME` when set, plus `/usr/share`).
pub fn default_allowed_icon_roots() -> Vec<PathBuf> {
    let mut roots = Vec::with_capacity(2);
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        roots.push(PathBuf::from(home));
    }
    roots.push(PathBuf::from("/usr/share"));
    roots
}

/// Returns allowed icon roots for an explicit user `home_dir` plus `/usr/share`.
pub fn allowed_icon_roots_for_home(home_dir: &Path) -> Vec<PathBuf> {
    vec![home_dir.to_path_buf(), PathBuf::from("/usr/share")]
}

impl UiIconCache {
    pub fn with_allowed_roots(allowed_roots: Vec<PathBuf>) -> Self {
        Self {
            entries: HashMap::new(),
            allowed_roots,
            access_seq: 0,
        }
    }

    pub fn set_allowed_roots(&mut self, allowed_roots: Vec<PathBuf>) {
        self.allowed_roots = allowed_roots;
    }

    fn next_seq(&mut self) -> u64 {
        self.access_seq = self.access_seq.wrapping_add(1);
        self.access_seq
    }

    fn insert_entry(
        &mut self,
        path: PathBuf,
        fingerprint: (SystemTime, u64),
        image: slint::Image,
        has_icon: bool,
    ) {
        if !self.entries.contains_key(&path)
            && self.entries.len() >= MAX_UI_ICON_CACHE_ENTRIES
            && let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest_key);
        }
        let seq = self.next_seq();
        self.entries.insert(
            path,
            CachedIconEntry {
                fingerprint: Some(fingerprint),
                image,
                has_icon,
                last_used: seq,
            },
        );
    }

    /// Materializes a pre-read/pre-decoded icon on the Slint UI thread and stores it in the cache.
    pub fn insert_preloaded(
        &mut self,
        path: PathBuf,
        fingerprint: (SystemTime, u64),
        preloaded: Option<PreloadedIconData>,
    ) {
        let (image, has_icon) = match preloaded.as_ref().and_then(materialize_preloaded_icon) {
            Some(img) => (img, true),
            None => (slint::Image::default(), false),
        };
        self.insert_entry(path, fingerprint, image, has_icon);
    }

    pub fn get_or_load(&mut self, path: Option<&Path>) -> (slint::Image, bool) {
        let Some(p) = path else {
            return (slint::Image::default(), false);
        };
        let current_fp = icon_file_fingerprint(p);
        if current_fp.is_some()
            && let Some(entry) = self.entries.get(p)
            && entry.fingerprint == current_fp
        {
            let res = (entry.image.clone(), entry.has_icon);
            let seq = self.next_seq();
            if let Some(entry_mut) = self.entries.get_mut(p) {
                entry_mut.last_used = seq;
            }
            return res;
        }
        let Some(fp) = current_fp else {
            self.entries.remove(p);
            return (slint::Image::default(), false);
        };
        let (image, has_icon) = load_row_icon_in(Some(p), &self.allowed_roots);
        self.insert_entry(p.to_path_buf(), fp, image.clone(), has_icon);
        (image, has_icon)
    }

    /// Tries each candidate icon path in priority order, returning the first one
    /// that decodes cleanly. Falls back to `fallback` when `candidates` is empty.
    pub fn get_or_load_candidates(
        &mut self,
        candidates: &[PathBuf],
        fallback: Option<&Path>,
    ) -> (slint::Image, bool) {
        if candidates.is_empty() {
            return self.get_or_load(fallback);
        }
        for path in candidates {
            let (image, ok) = self.get_or_load(Some(path.as_path()));
            if ok {
                return (image, true);
            }
        }
        (slint::Image::default(), false)
    }

    /// Retains unchanged active icon paths and evicts only removed or modified ones.
    pub fn retain_active_paths(&mut self, active_paths: &HashSet<PathBuf>) {
        self.entries.retain(|path, entry| {
            if !active_paths.contains(path) {
                return false;
            }
            let current_fp = icon_file_fingerprint(path);
            current_fp.is_some() && entry.fingerprint == current_fp
        });
    }

    /// Returns a snapshot of currently cached valid file fingerprints and decode status
    /// so background refresh tasks can skip re-reading unchanged icons.
    pub fn live_fingerprints(&self) -> IconFingerprintMap {
        self.entries
            .iter()
            .filter_map(|(path, entry)| {
                entry
                    .fingerprint
                    .map(|fp| (path.clone(), (fp, entry.has_icon)))
            })
            .collect()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub fn contains(&self, path: &Path) -> bool {
        self.entries.contains_key(path)
    }
}

pub fn icon_file_fingerprint(path: &Path) -> Option<(SystemTime, u64)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let modified = meta.modified().ok()?;
    Some((modified, meta.len()))
}

fn path_has_svg_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("svg"))
}

fn read_icon_bytes_capped(path: &Path, allowed_roots: &[PathBuf]) -> Option<Vec<u8>> {
    use std::io::Read;
    use std::path::Component;

    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }

    let sym_meta = std::fs::symlink_metadata(path).ok()?;
    if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
        return None;
    }

    let canon = std::fs::canonicalize(path).ok()?;
    let within_allowed = allowed_roots.iter().any(|root| {
        if let Ok(canon_root) = std::fs::canonicalize(root) {
            canon.starts_with(&canon_root)
        } else {
            canon.starts_with(root)
        }
    });
    if !within_allowed {
        return None;
    }

    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(UNIX_O_NOFOLLOW)
            .open(&canon)
            .ok()?
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(&canon).ok()?;

    let open_meta = file.metadata().ok()?;
    if !open_meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if open_meta.dev() != sym_meta.dev() || open_meta.ino() != sym_meta.ino() {
            return None;
        }
    }

    let cap = if path_has_svg_extension(path) || path_has_svg_extension(&canon) {
        MAX_SVG_ICON_BYTES
    } else {
        MAX_ICON_FILE_BYTES
    };
    if open_meta.len() == 0 || open_meta.len() > cap {
        return None;
    }

    let mut bytes = Vec::with_capacity((open_meta.len() as usize).min(cap as usize));
    file.take(cap + 1).read_to_end(&mut bytes).ok()?;
    if bytes.is_empty() || bytes.len() as u64 > cap {
        return None;
    }
    Some(bytes)
}

fn strip_utf8_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes)
}

fn trim_leading_ascii_ws(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn starts_with_ignore_ascii_case(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn looks_like_svg(bytes: &[u8]) -> bool {
    let trimmed = trim_leading_ascii_ws(strip_utf8_bom(bytes));
    if starts_with_ignore_ascii_case(trimmed, b"<svg")
        || starts_with_ignore_ascii_case(trimmed, b"<?xml")
        || starts_with_ignore_ascii_case(trimmed, b"<!doctype svg")
    {
        return true;
    }
    if trimmed.starts_with(b"<!--") {
        let probe_len = trimmed.len().min(4096);
        let probe = &trimmed[..probe_len];
        return probe.windows(4).any(|w| w.eq_ignore_ascii_case(b"<svg"));
    }
    false
}

fn sniff_raster_format(bytes: &[u8]) -> Option<image::ImageFormat> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(image::ImageFormat::Png)
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(image::ImageFormat::Jpeg)
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some(image::ImageFormat::WebP)
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some(image::ImageFormat::Gif)
    } else if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        Some(image::ImageFormat::Ico)
    } else if bytes.starts_with(b"BM") {
        Some(image::ImageFormat::Bmp)
    } else {
        None
    }
}

fn decode_raster_downscaled(bytes: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let format = sniff_raster_format(bytes)?;
    let mut reader = image::ImageReader::with_format(std::io::Cursor::new(bytes), format);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_ICON_DIMENSION);
    limits.max_image_height = Some(MAX_ICON_DIMENSION);
    limits.max_alloc = Some(MAX_ICON_DECODE_ALLOC_BYTES);
    reader.limits(limits);

    let img = reader.decode().ok()?;
    let (orig_w, orig_h) = (img.width(), img.height());
    if orig_w == 0 || orig_h == 0 || orig_w > MAX_ICON_DIMENSION || orig_h > MAX_ICON_DIMENSION {
        return None;
    }

    let scaled = if orig_w > MAX_ICON_DISPLAY_DIMENSION || orig_h > MAX_ICON_DISPLAY_DIMENSION {
        img.resize(
            MAX_ICON_DISPLAY_DIMENSION,
            MAX_ICON_DISPLAY_DIMENSION,
            image::imageops::FilterType::Triangle,
        )
    } else {
        img
    };

    let rgba = scaled.to_rgba8();
    let (width, height) = rgba.dimensions();
    if width == 0 || height == 0 {
        return None;
    }
    Some((width, height, rgba.into_raw()))
}

/// Reads and pre-decodes (for rasters) an icon file off the Slint UI thread.
pub fn preload_icon_in(path: &Path, allowed_roots: &[PathBuf]) -> Option<PreloadedIconData> {
    let bytes = read_icon_bytes_capped(path, allowed_roots)?;
    if looks_like_svg(&bytes) {
        if bytes.len() as u64 <= MAX_SVG_ICON_BYTES {
            let svg_bytes = trim_leading_ascii_ws(strip_utf8_bom(&bytes));
            return Some(PreloadedIconData::Svg(svg_bytes.to_vec()));
        }
        return None;
    }

    let (width, height, pixels) = decode_raster_downscaled(&bytes)?;
    Some(PreloadedIconData::Rgba {
        width,
        height,
        pixels,
    })
}

/// Converts `PreloadedIconData` into a `slint::Image` on the Slint UI thread.
pub fn materialize_preloaded_icon(data: &PreloadedIconData) -> Option<slint::Image> {
    match data {
        PreloadedIconData::Svg(svg_bytes) => {
            if svg_bytes.len() as u64 > MAX_SVG_ICON_BYTES {
                return None;
            }
            let loaded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                slint::Image::load_from_svg_data(svg_bytes)
            }));
            match loaded {
                Ok(Ok(img)) => Some(img),
                _ => None,
            }
        }
        PreloadedIconData::Rgba {
            width,
            height,
            pixels,
        } => {
            let expected_len = (*width as usize)
                .checked_mul(*height as usize)?
                .checked_mul(4)?;
            if *width == 0 || *height == 0 || pixels.len() != expected_len {
                return None;
            }
            let buffer = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(
                pixels, *width, *height,
            );
            Some(slint::Image::from_rgba8(buffer))
        }
    }
}

fn decode_icon_bytes(bytes: &[u8]) -> Option<slint::Image> {
    if looks_like_svg(bytes) {
        if bytes.len() as u64 > MAX_SVG_ICON_BYTES {
            return None;
        }
        let svg_bytes = trim_leading_ascii_ws(strip_utf8_bom(bytes));
        let loaded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            slint::Image::load_from_svg_data(svg_bytes)
        }));
        if let Ok(Ok(img)) = loaded {
            return Some(img);
        }
    }

    let (width, height, pixels) = decode_raster_downscaled(bytes)?;
    let buffer =
        slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(&pixels, width, height);
    Some(slint::Image::from_rgba8(buffer))
}

/// Loads a single icon file by sniffing its magic bytes / content rather than
/// trusting its filename extension (handles e.g. SVG vendor icons saved as `.png`),
/// enforcing containment within `allowed_roots`.
pub fn load_row_icon_in(path: Option<&Path>, allowed_roots: &[PathBuf]) -> (slint::Image, bool) {
    let Some(p) = path else {
        return (slint::Image::default(), false);
    };
    let Some(bytes) = read_icon_bytes_capped(p, allowed_roots) else {
        return (slint::Image::default(), false);
    };
    match decode_icon_bytes(&bytes) {
        Some(img) => (img, true),
        None => (slint::Image::default(), false),
    }
}

#[cfg(test)]
pub fn load_row_icon_candidates_in(
    candidates: &[PathBuf],
    allowed_roots: &[PathBuf],
) -> (slint::Image, bool) {
    for path in candidates {
        let (img, ok) = load_row_icon_in(Some(path.as_path()), allowed_roots);
        if ok {
            return (img, true);
        }
    }
    (slint::Image::default(), false)
}

#[cfg(test)]
pub fn summary_to_row(summary: &AppSummary) -> AppRowData {
    summary_to_row_with_icon(summary, slint::Image::default(), false, false, "")
}

pub fn install_action_button(
    status: &AppStatus,
    capability: &InstallCapability,
    installed_version: Option<&str>,
) -> (String, bool) {
    let requires_elevation = match capability {
        InstallCapability::InstallableRootless => false,
        InstallCapability::InstallableRequiresElevation { .. } => true,
        InstallCapability::DownloadOnly { .. } => return (String::new(), false),
    };
    if matches!(status, AppStatus::DownloadOnly) {
        return (String::new(), false);
    }

    let suffix = if requires_elevation { " (Root)" } else { "" };
    let has_installed_version = installed_version.is_some_and(|v| !v.trim().is_empty());

    let (verb, is_primary) = match status {
        AppStatus::NotInstalled => ("Install", true),
        AppStatus::UpdateAvailable => ("Update", true),
        AppStatus::UpToDate | AppStatus::InstalledVersionUnknown => ("Reinstall", false),
        AppStatus::Held | AppStatus::Unknown | AppStatus::Error => {
            if has_installed_version {
                ("Reinstall", false)
            } else {
                ("Install", false)
            }
        }
        AppStatus::DownloadOnly => return (String::new(), false),
    };

    (format!("{verb}{suffix}"), is_primary)
}

pub fn summary_to_row_with_icon(
    summary: &AppSummary,
    icon: slint::Image,
    has_icon: bool,
    show_group_header: bool,
    group_header: &str,
) -> AppRowData {
    let (can_install, requires_elevation) = if summary.status == AppStatus::DownloadOnly {
        (false, false)
    } else {
        match &summary.capability {
            InstallCapability::InstallableRootless => (true, false),
            InstallCapability::InstallableRequiresElevation { .. } => (true, true),
            InstallCapability::DownloadOnly { .. } => (false, false),
        }
    };
    let (install_button_label, install_button_primary) = install_action_button(
        &summary.status,
        &summary.capability,
        summary.installed_version.as_deref(),
    );

    AppRowData {
        id: summary.id.clone().into(),
        name: summary.name.clone().into(),
        source_type_label: summary.source_type.to_string().into(),
        format_label: summary.format.to_string().into(),
        capability_label: summary.capability.to_string().into(),
        installed_version: summary.installed_version.clone().unwrap_or_default().into(),
        latest_version: summary.latest_version.clone().unwrap_or_default().into(),
        status_key: status_key(&summary.status).into(),
        status_label: status_label(&summary.status).into(),
        last_error: summary.last_error.clone().unwrap_or_default().into(),
        can_install,
        requires_elevation,
        has_update: summary.status == AppStatus::UpdateAvailable,
        install_button_label: install_button_label.into(),
        install_button_primary,
        icon,
        has_icon,
        monogram: monogram_for_name(&summary.name).into(),
        show_group_header,
        group_header: group_header.into(),
        auto_download: summary.auto_download,
        has_release_notes: summary
            .latest_release_notes
            .as_deref()
            .is_some_and(|n| !n.trim().is_empty()),
        hold_updates: summary.hold_updates,
        skipped_version: summary.skipped_version.clone().unwrap_or_default().into(),
        has_restore_point: summary.has_restore_point,
        latest_restore_version: summary
            .latest_restore_version
            .clone()
            .unwrap_or_default()
            .into(),
    }
}

pub fn prepare_dashboard_rows(
    entries: &[CachedAppEntry],
    query: &str,
    status_filter: i32,
    sort_order: DashboardSortOrder,
    group_by: DashboardGroupBy,
) -> Vec<AppRowData> {
    let needle = query.trim().to_ascii_lowercase();
    let filtered: Vec<&CachedAppEntry> = entries
        .iter()
        .filter(|entry| {
            let s = &entry.summary;
            let matches_text = needle.is_empty()
                || s.name.to_ascii_lowercase().contains(&needle)
                || s.id.to_ascii_lowercase().contains(&needle);
            if !matches_text {
                return false;
            }
            match status_filter {
                1 => s.status == AppStatus::UpdateAvailable,
                2 => s.status == AppStatus::DownloadOnly,
                3 => s.status == AppStatus::Error,
                _ => true,
            }
        })
        .collect();

    let sort_slice = |items: &mut Vec<&CachedAppEntry>| {
        items.sort_by(|a, b| match sort_order {
            DashboardSortOrder::Alphabetical => a
                .summary
                .name
                .to_ascii_lowercase()
                .cmp(&b.summary.name.to_ascii_lowercase())
                .then_with(|| a.summary.id.cmp(&b.summary.id)),
            DashboardSortOrder::RecentlyUpdated => b
                .summary
                .last_updated_at
                .cmp(&a.summary.last_updated_at)
                .then_with(|| {
                    a.summary
                        .name
                        .to_ascii_lowercase()
                        .cmp(&b.summary.name.to_ascii_lowercase())
                })
                .then_with(|| a.summary.id.cmp(&b.summary.id)),
        });
    };

    let mut out = Vec::with_capacity(filtered.len());
    match group_by {
        DashboardGroupBy::None => {
            let mut items = filtered;
            sort_slice(&mut items);
            for entry in items {
                out.push(summary_to_row_with_icon(
                    &entry.summary,
                    entry.icon.clone(),
                    entry.has_icon,
                    false,
                    "",
                ));
            }
        }
        DashboardGroupBy::Installed => {
            let mut installed = Vec::new();
            let mut not_installed = Vec::new();
            for entry in filtered {
                if entry.summary.installed_version.is_some()
                    || entry.summary.status == AppStatus::InstalledVersionUnknown
                {
                    installed.push(entry);
                } else {
                    not_installed.push(entry);
                }
            }
            for (label, mut items) in [("Installed", installed), ("Not Installed", not_installed)] {
                if items.is_empty() {
                    continue;
                }
                sort_slice(&mut items);
                let header = format!("{label} ({})", items.len());
                for (idx, entry) in items.into_iter().enumerate() {
                    out.push(summary_to_row_with_icon(
                        &entry.summary,
                        entry.icon.clone(),
                        entry.has_icon,
                        idx == 0,
                        if idx == 0 { &header } else { "" },
                    ));
                }
            }
        }
        DashboardGroupBy::Source => {
            let groups = [
                (SourceType::GitForge, "Git Forge"),
                (SourceType::JsonManifest, "JSON Manifest"),
                (SourceType::HtmlPage, "HTML Page"),
                (SourceType::DirectUrl, "Direct URL"),
                (SourceType::AptRepo, "APT Repository"),
            ];
            for (src, label) in groups {
                let mut items: Vec<&CachedAppEntry> = filtered
                    .iter()
                    .copied()
                    .filter(|e| e.summary.source_type == src)
                    .collect();
                if items.is_empty() {
                    continue;
                }
                sort_slice(&mut items);
                let header = format!("{label} ({})", items.len());
                for (idx, entry) in items.into_iter().enumerate() {
                    out.push(summary_to_row_with_icon(
                        &entry.summary,
                        entry.icon.clone(),
                        entry.has_icon,
                        idx == 0,
                        if idx == 0 { &header } else { "" },
                    ));
                }
            }
        }
    }

    out
}

/// Returns `true` when editing `app` should open in Advanced mode because the
/// entry uses custom discovery regex/selectors/JSONPaths, headers, verification,
/// non-default sort/redirect/domain settings, or a non-auto-inferred source type.
pub fn should_default_advanced_mode(app: &AppConfig) -> bool {
    let (inferred_source, inferred_forge) = infer_source_type_from_url(&app.source_url);
    if app.source_type != inferred_source {
        return true;
    }
    if app.source_type == SourceType::GitForge
        && app.discovery.forge_kind.is_some()
        && app.discovery.forge_kind != inferred_forge
    {
        return true;
    }
    if !app.follow_redirects || !app.custom_headers.is_empty() {
        return true;
    }
    let d = &app.discovery;
    if d.include_prereleases
        || d.asset_regex.is_some()
        || d.link_css_selector.is_some()
        || d.link_regex.is_some()
        || d.version_css_selector.is_some()
        || d.version_regex.is_some()
        || d.version_capture_group != 1
        || d.version_jsonpath.is_some()
        || d.download_url_jsonpath.is_some()
        || d.json_filter.is_some()
        || d.release_notes_jsonpath.is_some()
        || d.apt_package_name.is_some()
        || d.apt_architecture.is_some()
        || d.sort_by != SortBy::SemverDesc
    {
        return true;
    }
    let v = &app.verification;
    if v.checksum_type != ChecksumType::None
        || v.checksum_jsonpath.is_some()
        || v.checksum_url_template.is_some()
        || v.checksum_regex.is_some()
        || v.gpg_key_url.is_some()
    {
        return true;
    }
    if let Ok(parsed) = url::Url::parse(&app.source_url)
        && let Some(host) = parsed.host_str()
    {
        let defaults = getve_core::config::default_allowed_domains(
            app.source_type,
            app.discovery.forge_kind,
            host,
        );
        if !v.allowed_domains.is_empty() && v.allowed_domains != defaults {
            return true;
        }
    }
    app.package.installed_package_name.is_some()
        || app.package.track_only
        || app.package.download_dir.is_some()
}

pub fn empty_app_form() -> AppFormData {
    AppFormData {
        is_edit: false,
        advanced_mode: false,
        id: "".into(),
        name: "".into(),
        source_type_index: source_type_to_index(SourceType::GitForge),
        source_url: "".into(),
        follow_redirects: true,
        custom_headers_text: "".into(),
        forge_kind_index: 0,
        include_prereleases: false,
        asset_regex: "".into(),
        link_css_selector: "".into(),
        link_regex: "".into(),
        version_css_selector: "".into(),
        version_regex: "".into(),
        version_capture_group: "1".into(),
        version_jsonpath: "".into(),
        download_url_jsonpath: "".into(),
        json_filter: "".into(),
        release_notes_jsonpath: "".into(),
        apt_package_name: "".into(),
        apt_architecture: "".into(),
        sort_by_index: sort_by_to_index(SortBy::SemverDesc),
        allowed_domains_text: "".into(),
        checksum_type_index: checksum_type_to_index(ChecksumType::None),
        checksum_jsonpath: "".into(),
        checksum_url_template: "".into(),
        checksum_regex: "".into(),
        gpg_key_url: "".into(),
        package_format_index: package_format_to_index(PackageFormat::Appimage),
        installed_package_name: "".into(),
        track_only: false,
        download_dir: "".into(),
        install_path: "".into(),
        adopted_version: "".into(),
        show_adopted_version_input: false,
        show_all_discovery_fields: false,
        auto_download: false,
    }
}

#[cfg(test)]
pub fn app_config_to_form(app: &AppConfig, is_edit: bool, auto_download: bool) -> AppFormData {
    let stub = AppState {
        auto_download,
        ..AppState::default()
    };
    app_config_to_form_with_state(app, is_edit, Some(&stub))
}

pub fn app_config_to_form_with_state(
    app: &AppConfig,
    is_edit: bool,
    state: Option<&AppState>,
) -> AppFormData {
    let custom_headers_text = app
        .custom_headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n");

    let allowed_domains_text = app.verification.allowed_domains.join("\n");
    let install_path_buf = state.and_then(|s| s.install_path.as_ref());
    let install_path_str = install_path_buf
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let is_appimage_adoption = app.package.format == PackageFormat::Appimage
        && install_path_buf.is_some_and(|p| is_appimage_path(p) || p.is_file());
    let adopted_version = if is_appimage_adoption {
        state
            .and_then(|s| s.installed_version.clone())
            .unwrap_or_default()
    } else {
        String::new()
    };

    AppFormData {
        is_edit,
        advanced_mode: if is_edit {
            should_default_advanced_mode(app)
        } else {
            false
        },
        id: app.id.clone().into(),
        name: app.name.clone().into(),
        source_type_index: source_type_to_index(app.source_type),
        source_url: app.source_url.clone().into(),
        follow_redirects: app.follow_redirects,
        custom_headers_text: custom_headers_text.into(),
        forge_kind_index: forge_kind_to_index(app.discovery.forge_kind),
        include_prereleases: app.discovery.include_prereleases,
        asset_regex: app.discovery.asset_regex.clone().unwrap_or_default().into(),
        link_css_selector: app
            .discovery
            .link_css_selector
            .clone()
            .unwrap_or_default()
            .into(),
        link_regex: app.discovery.link_regex.clone().unwrap_or_default().into(),
        version_css_selector: app
            .discovery
            .version_css_selector
            .clone()
            .unwrap_or_default()
            .into(),
        version_regex: app
            .discovery
            .version_regex
            .clone()
            .unwrap_or_default()
            .into(),
        version_capture_group: app.discovery.version_capture_group.to_string().into(),
        version_jsonpath: app
            .discovery
            .version_jsonpath
            .clone()
            .unwrap_or_default()
            .into(),
        download_url_jsonpath: app
            .discovery
            .download_url_jsonpath
            .clone()
            .unwrap_or_default()
            .into(),
        json_filter: app.discovery.json_filter.clone().unwrap_or_default().into(),
        release_notes_jsonpath: app
            .discovery
            .release_notes_jsonpath
            .clone()
            .unwrap_or_default()
            .into(),
        apt_package_name: app
            .discovery
            .apt_package_name
            .clone()
            .unwrap_or_default()
            .into(),
        apt_architecture: app
            .discovery
            .apt_architecture
            .clone()
            .unwrap_or_default()
            .into(),
        sort_by_index: sort_by_to_index(app.discovery.sort_by),
        allowed_domains_text: allowed_domains_text.into(),
        checksum_type_index: checksum_type_to_index(app.verification.checksum_type),
        checksum_jsonpath: app
            .verification
            .checksum_jsonpath
            .clone()
            .unwrap_or_default()
            .into(),
        checksum_url_template: app
            .verification
            .checksum_url_template
            .clone()
            .unwrap_or_default()
            .into(),
        checksum_regex: app
            .verification
            .checksum_regex
            .clone()
            .unwrap_or_default()
            .into(),
        gpg_key_url: app
            .verification
            .gpg_key_url
            .clone()
            .unwrap_or_default()
            .into(),
        package_format_index: package_format_to_index(app.package.format),
        installed_package_name: app
            .package
            .installed_package_name
            .clone()
            .unwrap_or_default()
            .into(),
        track_only: app.package.track_only,
        download_dir: app
            .package
            .download_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default()
            .into(),
        install_path: install_path_str.into(),
        adopted_version: adopted_version.into(),
        show_adopted_version_input: is_appimage_adoption,
        show_all_discovery_fields: false,
        auto_download: state.is_some_and(|s| s.auto_download),
    }
}

pub fn form_to_app_config(form: &AppFormData) -> Result<AppConfig> {
    let custom_headers = parse_headers_text(form.custom_headers_text.as_str())?;
    let allowed_domains = parse_domains_text(form.allowed_domains_text.as_str());

    let group_str = form.version_capture_group.trim();
    let version_capture_group = if group_str.is_empty() {
        1usize
    } else {
        group_str
            .parse::<usize>()
            .with_context(|| format!("invalid version_capture_group '{group_str}'"))?
    };

    let source_url = form.source_url.trim().to_string();
    let (source_type, forge_kind) = if form.advanced_mode {
        (
            source_type_from_index(form.source_type_index),
            forge_kind_from_index(form.forge_kind_index),
        )
    } else {
        infer_source_type_from_url(&source_url)
    };

    let mut cfg = AppConfig {
        schema_version: CURRENT_SCHEMA_VERSION,
        id: form.id.trim().to_string(),
        name: form.name.trim().to_string(),
        source_type,
        source_url,
        custom_headers,
        follow_redirects: form.follow_redirects,
        discovery: DiscoveryConfig {
            forge_kind,
            include_prereleases: form.include_prereleases,
            asset_regex: opt_trimmed(form.asset_regex.as_str()),
            link_css_selector: opt_trimmed(form.link_css_selector.as_str()),
            link_regex: opt_trimmed(form.link_regex.as_str()),
            version_css_selector: opt_trimmed(form.version_css_selector.as_str()),
            version_regex: opt_trimmed(form.version_regex.as_str()),
            version_capture_group,
            version_jsonpath: opt_trimmed(form.version_jsonpath.as_str()),
            download_url_jsonpath: opt_trimmed(form.download_url_jsonpath.as_str()),
            json_filter: opt_trimmed(form.json_filter.as_str()),
            release_notes_jsonpath: opt_trimmed(form.release_notes_jsonpath.as_str()),
            apt_package_name: opt_trimmed(form.apt_package_name.as_str()),
            apt_architecture: opt_trimmed(form.apt_architecture.as_str()),
            sort_by: sort_by_from_index(form.sort_by_index),
        },
        verification: VerificationConfig {
            allowed_domains,
            checksum_type: checksum_type_from_index(form.checksum_type_index),
            checksum_jsonpath: opt_trimmed(form.checksum_jsonpath.as_str()),
            checksum_url_template: opt_trimmed(form.checksum_url_template.as_str()),
            checksum_regex: opt_trimmed(form.checksum_regex.as_str()),
            gpg_key_url: opt_trimmed(form.gpg_key_url.as_str()),
        },
        package: PackageConfig {
            format: package_format_from_index(form.package_format_index),
            installed_package_name: opt_trimmed(form.installed_package_name.as_str()),
            track_only: form.track_only,
            download_dir: opt_trimmed(form.download_dir.as_str()).map(PathBuf::from),
        },
    };

    cfg.normalize_and_validate()?;
    Ok(cfg)
}

fn opt_trimmed(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn parse_headers_text(raw: &str) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            bail!(
                "invalid custom header on line {}: '{}' (expected 'Name: Value')",
                idx + 1,
                trimmed
            );
        };
        let key = k.trim();
        if key.is_empty() {
            bail!("empty header name on line {}", idx + 1);
        }
        map.insert(key.to_string(), v.trim().to_string());
    }
    Ok(map)
}

fn parse_domains_text(raw: &str) -> Vec<String> {
    raw.split([',', '\n', '\r', ';', ' ', '\t'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn empty_test_preview() -> TestPreviewData {
    TestPreviewData {
        has_result: false,
        is_running: false,
        is_error: false,
        error_message: "".into(),
        selected_version: "".into(),
        download_url: "".into(),
        filename: "".into(),
        candidates_evaluated: "".into(),
        capability_label: "".into(),
        installed_version: "".into(),
        update_available: false,
        checksum_summary: "".into(),
        checksum_is_warning: false,
        redirect_trace: "".into(),
        notes: "".into(),
    }
}

pub fn running_test_preview() -> TestPreviewData {
    TestPreviewData {
        is_running: true,
        ..empty_test_preview()
    }
}

pub fn test_report_to_preview(report: &TestReport) -> TestPreviewData {
    let (checksum_summary, checksum_is_warning) = match (
        &report.expected_checksum_digest,
        &report.checksum_preview_error,
    ) {
        (Some(digest), _) => (digest.clone(), false),
        (None, Some(err)) => (format!("Warning: {err}"), true),
        (None, None) => ("Not configured (checksum_type = none)".to_string(), true),
    };

    TestPreviewData {
        has_result: true,
        is_running: false,
        is_error: false,
        error_message: "".into(),
        selected_version: report.discovery.selected.version.clone().into(),
        download_url: report.discovery.selected.download_url.to_string().into(),
        filename: report
            .discovery
            .selected
            .filename
            .clone()
            .unwrap_or_default()
            .into(),
        candidates_evaluated: report.discovery.candidates_evaluated.to_string().into(),
        capability_label: report.capability.to_string().into(),
        installed_version: report
            .installed_version
            .clone()
            .unwrap_or_else(|| "(not installed)".to_string())
            .into(),
        update_available: report.update_available,
        checksum_summary: checksum_summary.into(),
        checksum_is_warning,
        redirect_trace: report.discovery.redirect_trace.join("\n").into(),
        notes: report.discovery.notes.join("\n").into(),
    }
}

pub fn test_error_to_preview(error: &str) -> TestPreviewData {
    TestPreviewData {
        has_result: true,
        is_running: false,
        is_error: true,
        error_message: error.into(),
        ..empty_test_preview()
    }
}

pub fn empty_install_modal() -> InstallModalData {
    InstallModalData {
        visible: false,
        is_running: false,
        requires_elevation: false,
        pkexec_available: false,
        app_id: "".into(),
        app_name: "".into(),
        format_label: "".into(),
        capability_label: "".into(),
        current_version: "".into(),
        new_version: "".into(),
        download_url: "".into(),
        local_file: "".into(),
        verification_summary: "".into(),
        verification_is_verified: false,
        elevation_command: "".into(),
        rootless_command: "".into(),
        target_paths_text: "".into(),
        error_message: "".into(),
    }
}

pub fn install_plan_to_modal(plan: &InstallPlan, pkexec_available: bool) -> InstallModalData {
    let requires_elevation = matches!(
        plan.capability,
        InstallCapability::InstallableRequiresElevation { .. }
    );
    let verification_is_verified = matches!(plan.verification, VerificationStatus::Verified { .. });
    let elevation_command = plan
        .elevation_command
        .as_ref()
        .map(|parts| parts.join(" "))
        .unwrap_or_default();
    let rootless_command = plan
        .rootless_command
        .as_ref()
        .map(|parts| parts.join(" "))
        .unwrap_or_default();
    let mut target_lines: Vec<String> = plan
        .target_paths
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    if let Some(preserved) = &plan.preserved_desktop_entry {
        target_lines.push(format!(
            "(preserving existing desktop entry: {})",
            preserved.display()
        ));
    }
    let target_paths_text = target_lines.join("\n");

    InstallModalData {
        visible: true,
        is_running: false,
        requires_elevation,
        pkexec_available,
        app_id: plan.app_id.clone().into(),
        app_name: plan.app_name.clone().into(),
        format_label: plan.format.to_string().into(),
        capability_label: plan.capability.to_string().into(),
        current_version: plan
            .current_version
            .clone()
            .unwrap_or_else(|| "(not installed)".to_string())
            .into(),
        new_version: plan.new_version.clone().into(),
        download_url: plan.download_url.to_string().into(),
        local_file: plan.local_file.display().to_string().into(),
        verification_summary: plan.verification.to_string().into(),
        verification_is_verified,
        elevation_command: elevation_command.into(),
        rootless_command: rootless_command.into(),
        target_paths_text: target_paths_text.into(),
        error_message: "".into(),
    }
}

pub fn parse_import_preview(raw: &str) -> std::result::Result<Vec<ImportPreviewItem>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Paste JSON or open a .json file to validate.".to_string());
    }
    let apps = parse_import_json(trimmed).map_err(|e| e.to_string())?;
    if apps.is_empty() {
        return Err("The JSON payload contains zero apps.".to_string());
    }
    Ok(apps
        .into_iter()
        .map(|app| ImportPreviewItem {
            id: app.id.into(),
            name: app.name.into(),
            format_label: app.package.format.to_string().into(),
            source_type_label: app.source_type.to_string().into(),
            allowed_domains: app.verification.allowed_domains.join(", ").into(),
        })
        .collect())
}

pub fn catalog_format_filter_from_index(idx: i32) -> Option<PackageFormat> {
    match idx {
        1 => Some(PackageFormat::Rpm),
        2 => Some(PackageFormat::Deb),
        3 => Some(PackageFormat::ArchPkg),
        4 => Some(PackageFormat::Appimage),
        5 => Some(PackageFormat::Flatpak),
        6 => Some(PackageFormat::Tarball),
        7 => Some(PackageFormat::Binary),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_catalog_rows(
    entries: &[CatalogRecipeEntry],
    query: &str,
    format_filter_index: i32,
    installable_only: bool,
    host: &HostCapabilities,
    tracked_ids: &HashSet<String>,
    selected_ids: &HashSet<String>,
    home_dir: Option<&Path>,
) -> Vec<CatalogRecipeRowData> {
    let filter = CatalogFilter {
        query: query.to_string(),
        category: None,
        format: catalog_format_filter_from_index(format_filter_index),
    };
    let filtered = filter_catalog_recipes(entries, &filter);
    let mut rows = Vec::with_capacity(filtered.len());

    for entry in filtered {
        let capability = host.capability_for(&entry.app.package);
        let (is_installable, compatibility_key, compatibility_label) = match capability {
            InstallCapability::InstallableRootless => {
                (true, "up_to_date", "Installable (Rootless)")
            }
            InstallCapability::InstallableRequiresElevation { .. } => {
                (true, "up_to_date", "Installable (Root)")
            }
            InstallCapability::DownloadOnly { .. } => (false, "download_only", "Download Only"),
        };

        if installable_only && !is_installable {
            continue;
        }

        let detected_local_path = home_dir
            .and_then(|home| detect_existing_known_appimage(entry, home))
            .map(|(hint, _)| hint)
            .unwrap_or_default();

        rows.push(CatalogRecipeRowData {
            id: entry.id.clone().into(),
            name: entry.name.clone().into(),
            description: entry.description.clone().into(),
            category: entry.category.clone().into(),
            tags_summary: entry.tags.join(", ").into(),
            source_url: entry.app.source_url.clone().into(),
            format_label: entry.app.package.format.to_string().into(),
            compatibility_key: compatibility_key.into(),
            compatibility_label: compatibility_label.into(),
            is_installable,
            already_tracked: tracked_ids.contains(&entry.id),
            selected: selected_ids.contains(&entry.id),
            detected_local_path: detected_local_path.into(),
        });
    }

    rows
}

/// Default number of scanned app rows materialized into the Slint `ScrollView`
/// per page so distros with thousands of installed packages never stall the UI.
pub const SCAN_PAGE_SIZE: usize = 100;

/// Pre-computed scanned app entry with catalog match metadata and lowercase
/// search fields resolved once when the background scan completes.
#[derive(Debug, Clone)]
pub struct PreparedScannedApp {
    pub app: ScannedApp,
    pub format_label: String,
    pub matched_recipe_name: String,
    pub has_catalog_match: bool,
    pub can_select: bool,
    search_name: String,
    search_package_name: String,
    search_origin: String,
    search_format: String,
    search_matched_recipe_id: String,
    search_matched_recipe_name: String,
}

impl PreparedScannedApp {
    fn matches_tokens(&self, tokens: &[String]) -> bool {
        tokens.iter().all(|tok| {
            self.search_name.contains(tok)
                || self.search_package_name.contains(tok)
                || self.search_origin.contains(tok)
                || self.search_format.contains(tok)
                || (!self.search_matched_recipe_id.is_empty()
                    && self.search_matched_recipe_id.contains(tok))
                || (!self.search_matched_recipe_name.is_empty()
                    && self.search_matched_recipe_name.contains(tok))
        })
    }

    fn to_row(&self, selected_recipe_ids: &HashSet<String>) -> ScannedAppRowData {
        let (repo_status_key, repo_status_label) = if self.app.has_system_repo {
            ("up_to_date", "System Repo")
        } else {
            ("download_only", "No System Repo")
        };
        let matched_id = self.app.matched_recipe_id.as_deref().unwrap_or("");
        let selected = self.can_select && selected_recipe_ids.contains(matched_id);

        ScannedAppRowData {
            name: self.app.name.clone().into(),
            package_name: self.app.package_name.clone().into(),
            version: self.app.version.clone().into(),
            format_label: self.format_label.clone().into(),
            has_system_repo: self.app.has_system_repo,
            repo_status_key: repo_status_key.into(),
            repo_status_label: repo_status_label.into(),
            source_origin: self.app.source_origin.clone().into(),
            matched_recipe_id: matched_id.into(),
            matched_recipe_name: self.matched_recipe_name.clone().into(),
            has_catalog_match: self.has_catalog_match,
            already_tracked: self.app.already_tracked,
            can_select: self.can_select,
            selected,
        }
    }
}

/// Pre-computed scan results cached after a background scan completes so
/// toggling filters, typing in the search bar, or expanding the page limit
/// never re-runs catalog matching on the UI thread.
#[derive(Debug, Clone, Default)]
pub struct PreparedScanResults {
    pub entries: Vec<PreparedScannedApp>,
    pub total_detected: usize,
    pub catalog_matched_count: usize,
    pub selectable_recipe_ids: HashSet<String>,
}

/// Filtered and paginated slice of `PreparedScanResults` ready for the Slint model.
#[derive(Debug)]
pub struct ScannedAppPage {
    pub rows: Vec<ScannedAppRowData>,
    pub total_matching: usize,
    pub shown_count: usize,
    pub has_more: bool,
    pub total_detected: usize,
    pub catalog_matched_count: usize,
    pub selected_count: usize,
}

/// Formats an unsigned integer with ASCII comma thousands separators (e.g. `8055` -> `"8,055"`).
pub fn format_count(n: usize) -> String {
    let digits = n.to_string();
    let bytes = digits.as_bytes();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (idx, &b) in bytes.iter().enumerate() {
        if idx > 0 && (bytes.len() - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

pub fn format_scan_header_summary(
    shown_count: usize,
    total_matching: usize,
    total_detected: usize,
    catalog_matched_count: usize,
) -> String {
    let shown = format_count(shown_count);
    let matching = format_count(total_matching);
    let detected = format_count(total_detected);
    let catalog = format_count(catalog_matched_count);
    if total_matching > shown_count {
        format!(
            "{matching} of {detected} detected app(s) match (showing {shown}) · {catalog} catalog match(es)"
        )
    } else {
        format!("{matching} of {detected} detected app(s) shown · {catalog} catalog match(es)")
    }
}

pub fn format_scan_pagination_summary(shown_count: usize, total_matching: usize) -> String {
    format!(
        "Showing {} of {} matching apps — use search to narrow results",
        format_count(shown_count),
        format_count(total_matching),
    )
}

/// Pre-computes catalog match metadata and lowercase search fields once when a
/// background scan finishes.
pub fn prepare_scan_results(
    scanned: Vec<ScannedApp>,
    catalog_entries: &[CatalogRecipeEntry],
) -> PreparedScanResults {
    let recipe_names: HashMap<&str, &str> = catalog_entries
        .iter()
        .map(|entry| (entry.id.as_str(), entry.name.as_str()))
        .collect();

    let total_detected = scanned.len();
    let mut catalog_matched_count = 0usize;
    let mut selectable_recipe_ids = HashSet::new();
    let mut entries = Vec::with_capacity(total_detected);

    for app in scanned {
        let format_label = app.format.to_string();
        let matched_id = app.matched_recipe_id.as_deref().unwrap_or("");
        let has_catalog_match = !matched_id.is_empty();
        if has_catalog_match {
            catalog_matched_count += 1;
        }
        let matched_recipe_name = if has_catalog_match {
            recipe_names
                .get(matched_id)
                .copied()
                .unwrap_or("")
                .to_string()
        } else {
            String::new()
        };
        let can_select = has_catalog_match && !app.already_tracked;
        if can_select {
            selectable_recipe_ids.insert(matched_id.to_string());
        }

        let search_name = app.name.to_ascii_lowercase();
        let search_package_name = app.package_name.to_ascii_lowercase();
        let search_origin = app.source_origin.to_ascii_lowercase();
        let search_format = format_label.to_ascii_lowercase();
        let search_matched_recipe_id = matched_id.to_ascii_lowercase();
        let search_matched_recipe_name = matched_recipe_name.to_ascii_lowercase();

        entries.push(PreparedScannedApp {
            app,
            format_label,
            matched_recipe_name,
            has_catalog_match,
            can_select,
            search_name,
            search_package_name,
            search_origin,
            search_format,
            search_matched_recipe_id,
            search_matched_recipe_name,
        });
    }

    PreparedScanResults {
        entries,
        total_detected,
        catalog_matched_count,
        selectable_recipe_ids,
    }
}

/// Filters pre-computed scan results in a single pass and caps the materialized
/// Slint row vector at `visible_limit` while preserving accurate total match and
/// selection counts.
pub fn prepare_scanned_app_page(
    prepared: &PreparedScanResults,
    query: &str,
    unlinked_only: bool,
    catalog_only: bool,
    selected_recipe_ids: &HashSet<String>,
    visible_limit: usize,
) -> ScannedAppPage {
    let tokens: Vec<String> = query
        .split_whitespace()
        .map(|t| t.to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();

    let mut rows = Vec::with_capacity(visible_limit.min(prepared.entries.len()));
    let mut total_matching = 0usize;

    for entry in &prepared.entries {
        if unlinked_only && entry.app.has_system_repo {
            continue;
        }
        if catalog_only && !entry.has_catalog_match {
            continue;
        }
        if !tokens.is_empty() && !entry.matches_tokens(&tokens) {
            continue;
        }
        total_matching += 1;
        if rows.len() < visible_limit {
            rows.push(entry.to_row(selected_recipe_ids));
        }
    }

    let shown_count = rows.len();
    let has_more = total_matching > shown_count;
    let selected_count = selected_recipe_ids
        .iter()
        .filter(|id| prepared.selectable_recipe_ids.contains(*id))
        .count();

    ScannedAppPage {
        rows,
        total_matching,
        shown_count,
        has_more,
        total_detected: prepared.total_detected,
        catalog_matched_count: prepared.catalog_matched_count,
        selected_count,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn settings_to_view_with_desktop(
    settings: &UserSettings,
    timer: Option<&TimerStatus>,
    host: &HostCapabilities,
    paths: &XdgPaths,
    status_message: &str,
    status_is_error: bool,
    tray_available: bool,
    desktop_status_message: &str,
    desktop_status_is_warning: bool,
) -> SettingsData {
    let mgrs = package_managers_list(host);
    let mgr_summary = if mgrs.is_empty() {
        "None detected (rootless formats only)".to_string()
    } else {
        mgrs.join(", ")
    };
    let pkexec_status = if host.has_pkexec {
        "Available".to_string()
    } else {
        "Not found (elevated GUI installs disabled)".to_string()
    };

    SettingsData {
        check_interval_index: check_interval_to_index(settings.check_interval),
        theme_index: theme_to_index(settings.theme),
        sort_order_index: sort_order_to_index(settings.sort_order),
        group_by_index: group_by_to_index(settings.group_by),
        recipe_catalog_url: settings.recipe_catalog_url.clone().into(),
        units_installed: timer.is_some_and(|t| t.units_installed),
        service_path: timer
            .map(|t| t.service_path.display().to_string())
            .unwrap_or_else(|| {
                paths
                    .systemd_user_dir()
                    .join(getve_core::SERVICE_UNIT_NAME)
                    .display()
                    .to_string()
            })
            .into(),
        timer_path: timer
            .map(|t| t.timer_path.display().to_string())
            .unwrap_or_else(|| {
                paths
                    .systemd_user_dir()
                    .join(getve_core::TIMER_UNIT_NAME)
                    .display()
                    .to_string()
            })
            .into(),
        exec_start: timer
            .and_then(|t| t.exec_start.clone())
            .unwrap_or_default()
            .into(),
        systemctl_available: timer.is_some_and(|t| t.systemctl_available),
        enabled_state: timer
            .and_then(|t| t.enabled_state.clone())
            .unwrap_or_else(|| "unknown".to_string())
            .into(),
        active_state: timer
            .and_then(|t| t.active_state.clone())
            .unwrap_or_else(|| "unknown".to_string())
            .into(),
        next_trigger: timer
            .and_then(|t| t.next_trigger.clone())
            .unwrap_or_else(|| "—".to_string())
            .into(),
        distro_name: host.distro_name.clone().into(),
        package_managers_summary: mgr_summary.into(),
        pkexec_status: pkexec_status.into(),
        config_dir: paths.config_dir.display().to_string().into(),
        settings_path: paths.settings_path().display().to_string().into(),
        data_dir: paths.data_dir.display().to_string().into(),
        cache_dir: paths.cache_dir.display().to_string().into(),
        status_message: status_message.into(),
        status_is_error,
        minimize_to_tray: settings.minimize_to_tray,
        start_at_login: settings.start_at_login,
        tray_available,
        desktop_status_message: desktop_status_message.into(),
        desktop_status_is_warning,
        auto_download_mode_index: auto_download_mode_to_index(settings.auto_download_mode),
        auto_install_mode_index: auto_install_mode_to_index(settings.effective_auto_install_mode()),
        default_appimage_dir: settings
            .default_appimage_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default()
            .into(),
    }
}

#[cfg(test)]
mod tests {
    use getve_core::NativePackageManager;
    use url::Url;

    use super::*;

    #[test]
    fn app_config_round_trips_all_user_driven_fields() {
        let mut headers = BTreeMap::new();
        headers.insert("User-Agent".to_string(), "GetVeTest/1.0".to_string());
        headers.insert("Accept".to_string(), "application/json".to_string());

        let original = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: "demo-app".to_string(),
            name: "Demo App".to_string(),
            source_type: SourceType::JsonManifest,
            source_url: "https://example.org/releases.json".to_string(),
            custom_headers: headers,
            follow_redirects: false,
            discovery: DiscoveryConfig {
                forge_kind: Some(ForgeKind::Codeberg),
                include_prereleases: true,
                asset_regex: Some(r"demo\.rpm$".to_string()),
                link_css_selector: Some("a[href$='.rpm']".to_string()),
                link_regex: Some(r"demo-([0-9.]+)\.rpm".to_string()),
                version_css_selector: Some(".ver".to_string()),
                version_regex: Some(r"v?([0-9.]+)".to_string()),
                version_capture_group: 2,
                version_jsonpath: Some("$.version".to_string()),
                download_url_jsonpath: Some("$.url".to_string()),
                json_filter: Some("channel == 'stable'".to_string()),
                release_notes_jsonpath: Some("$.notes".to_string()),
                apt_package_name: Some("demo-app".to_string()),
                apt_architecture: Some("amd64".to_string()),
                sort_by: SortBy::LexicographicalDesc,
            },
            verification: VerificationConfig {
                allowed_domains: vec!["example.org".to_string(), "cdn.example.org".to_string()],
                checksum_type: ChecksumType::Sha512,
                checksum_jsonpath: Some("$.sha512".to_string()),
                checksum_url_template: Some("{download_url}.sha512".to_string()),
                checksum_regex: Some(r"([0-9a-f]{128})".to_string()),
                gpg_key_url: Some("https://example.org/key.asc".to_string()),
            },
            package: PackageConfig {
                format: PackageFormat::Rpm,
                installed_package_name: Some("demo-app".to_string()),
                track_only: true,
                download_dir: Some(PathBuf::from("/tmp/getve-custom")),
            },
        };

        let form = app_config_to_form(&original, true, true);
        assert!(form.auto_download);
        let parsed = form_to_app_config(&form).expect("valid round-trip");
        assert_eq!(parsed, original);

        // Verify all SourceType indices round-trip cleanly.
        for st in [
            SourceType::GitForge,
            SourceType::JsonManifest,
            SourceType::HtmlPage,
            SourceType::DirectUrl,
            SourceType::AptRepo,
        ] {
            assert_eq!(source_type_from_index(source_type_to_index(st)), st);
        }
    }

    #[test]
    fn summary_to_row_enforces_track_vs_install_decoupling() {
        let download_only = AppSummary {
            id: "deb-on-fedora".to_string(),
            name: "Deb App".to_string(),
            format: PackageFormat::Deb,
            source_type: SourceType::DirectUrl,
            capability: InstallCapability::DownloadOnly {
                reason: "no apt".to_string(),
            },
            installed_version: None,
            latest_version: Some("1.2.0".to_string()),
            status: AppStatus::DownloadOnly,
            last_error: None,
            last_updated_at: None,
            icon_path: None,
            icon_candidates: Vec::new(),
            auto_download: true,
            latest_release_notes: None,
            skipped_version: None,
            hold_updates: false,
            has_restore_point: false,
            latest_restore_version: None,
        };
        let row = summary_to_row(&download_only);
        assert!(!row.can_install);
        assert!(!row.requires_elevation);
        assert_eq!(row.status_key, "download_only");
        assert_eq!(row.monogram, "D");
        assert!(row.auto_download);

        let rpm_elevated = AppSummary {
            id: "rpm-on-fedora".to_string(),
            name: "RPM App".to_string(),
            format: PackageFormat::Rpm,
            source_type: SourceType::HtmlPage,
            capability: InstallCapability::InstallableRequiresElevation {
                manager: NativePackageManager::Dnf,
            },
            installed_version: Some("1.0.0".to_string()),
            latest_version: Some("1.2.0".to_string()),
            status: AppStatus::UpdateAvailable,
            last_error: None,
            last_updated_at: None,
            icon_path: None,
            icon_candidates: Vec::new(),
            auto_download: false,
            latest_release_notes: Some("Release highlights".to_string()),
            skipped_version: None,
            hold_updates: false,
            has_restore_point: false,
            latest_restore_version: None,
        };
        let row = summary_to_row(&rpm_elevated);
        assert!(row.can_install);
        assert!(row.requires_elevation);
        assert!(row.has_update);
        assert!(!row.auto_download);

        // Filtering checks via prepare_dashboard_rows.
        let entries = vec![
            CachedAppEntry {
                summary: download_only,
                icon: slint::Image::default(),
                has_icon: false,
            },
            CachedAppEntry {
                summary: rpm_elevated,
                icon: slint::Image::default(),
                has_icon: false,
            },
        ];
        let filtered = prepare_dashboard_rows(
            &entries,
            "rpm",
            1,
            DashboardSortOrder::Alphabetical,
            DashboardGroupBy::None,
        );
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, "rpm-on-fedora");

        let paused = AppSummary {
            id: "paused-app".to_string(),
            name: "Paused App".to_string(),
            format: PackageFormat::Appimage,
            source_type: SourceType::DirectUrl,
            capability: InstallCapability::InstallableRootless,
            installed_version: Some("1.0.0".to_string()),
            latest_version: Some("1.1.0".to_string()),
            status: AppStatus::Held,
            last_error: None,
            last_updated_at: None,
            icon_path: None,
            icon_candidates: Vec::new(),
            auto_download: false,
            latest_release_notes: None,
            skipped_version: None,
            hold_updates: true,
            has_restore_point: false,
            latest_restore_version: None,
        };
        let paused_row = summary_to_row(&paused);
        assert_eq!(paused_row.status_key, "paused");
        assert_eq!(paused_row.status_label, "Paused");
        assert!(paused_row.hold_updates);
    }

    #[test]
    fn dashboard_sort_group_presets_flatpak_and_icons() {
        // Package format indices including Flatpak
        for fmt in [
            PackageFormat::Rpm,
            PackageFormat::Deb,
            PackageFormat::ArchPkg,
            PackageFormat::Appimage,
            PackageFormat::Flatpak,
            PackageFormat::Tarball,
            PackageFormat::Binary,
        ] {
            assert_eq!(package_format_from_index(package_format_to_index(fmt)), fmt);
        }

        // Sort & group indices round-trip
        for &order in DashboardSortOrder::all() {
            assert_eq!(sort_order_from_index(sort_order_to_index(order)), order);
        }
        for &group in DashboardGroupBy::all() {
            assert_eq!(group_by_from_index(group_by_to_index(group)), group);
        }

        // Build entries with different timestamps, source types, and installed states
        let t_old = "2026-01-01T00:00:00Z".parse().ok();
        let t_new = "2026-06-01T00:00:00Z".parse().ok();
        let make = |id: &str, name: &str, src: SourceType, inst: Option<&str>, ts| CachedAppEntry {
            summary: AppSummary {
                id: id.to_string(),
                name: name.to_string(),
                format: PackageFormat::Appimage,
                source_type: src,
                capability: InstallCapability::InstallableRootless,
                installed_version: inst.map(str::to_string),
                latest_version: Some("1.0.0".to_string()),
                status: AppStatus::UpToDate,
                last_error: None,
                last_updated_at: ts,
                icon_path: None,
                icon_candidates: Vec::new(),
                auto_download: false,
                latest_release_notes: None,
                skipped_version: None,
                hold_updates: false,
                has_restore_point: false,
                latest_restore_version: None,
            },
            icon: slint::Image::default(),
            has_icon: false,
        };
        let entries = vec![
            make("z", "Zeta", SourceType::DirectUrl, None, t_new),
            make("a", "Alpha", SourceType::GitForge, Some("1.0.0"), t_old),
            make("m", "Middle", SourceType::GitForge, None, None),
        ];

        // Alphabetical, ungrouped
        let alpha = prepare_dashboard_rows(
            &entries,
            "",
            0,
            DashboardSortOrder::Alphabetical,
            DashboardGroupBy::None,
        );
        let ids: Vec<&str> = alpha.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, vec!["a", "m", "z"]);
        assert!(alpha.iter().all(|r| !r.show_group_header));

        // Recently updated, ungrouped (newest first, None last)
        let recent = prepare_dashboard_rows(
            &entries,
            "",
            0,
            DashboardSortOrder::RecentlyUpdated,
            DashboardGroupBy::None,
        );
        let recent_ids: Vec<&str> = recent.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(recent_ids, vec!["z", "a", "m"]);

        // Grouped by installed
        let by_inst = prepare_dashboard_rows(
            &entries,
            "",
            0,
            DashboardSortOrder::Alphabetical,
            DashboardGroupBy::Installed,
        );
        assert!(by_inst[0].show_group_header);
        assert_eq!(by_inst[0].group_header, "Installed (1)");
        assert!(by_inst[1].show_group_header);
        assert_eq!(by_inst[1].group_header, "Not Installed (2)");
        assert!(!by_inst[2].show_group_header);

        // Grouped by source
        let by_src = prepare_dashboard_rows(
            &entries,
            "",
            0,
            DashboardSortOrder::Alphabetical,
            DashboardGroupBy::Source,
        );
        assert!(by_src[0].show_group_header);
        assert_eq!(by_src[0].group_header, "Git Forge (2)");
        assert!(!by_src[1].show_group_header);
        assert!(by_src[2].show_group_header);
        assert_eq!(by_src[2].group_header, "Direct URL (1)");

        // Monogram edge cases
        assert_eq!(monogram_for_name("  getve"), "G");
        assert_eq!(monogram_for_name("!!!"), "?");

        // Icon loading check against repository SVG and PNG assets
        let repo_root =
            std::fs::canonicalize(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap();
        let allowed = vec![repo_root.clone()];
        let svg = repo_root.join("packaging/desktop/getve.svg");
        let png = repo_root.join("packaging/desktop/getve-256.png");
        let (_, svg_ok) = load_row_icon_in(Some(&svg), &allowed);
        let (_, png_ok) = load_row_icon_in(Some(&png), &allowed);
        assert!(png_ok, "expected 256x256 PNG icon to load cleanly");
        assert!(svg_ok, "expected SVG icon to load cleanly via resvg");
        let (_, none_ok) = load_row_icon_in(None, &allowed);
        assert!(!none_ok);
    }

    #[test]
    fn install_plan_to_modal_exposes_mandatory_security_fields() {
        let plan = InstallPlan {
            app_id: "sample".to_string(),
            app_name: "Sample RPM".to_string(),
            format: PackageFormat::Rpm,
            current_version: Some("1.0.0".to_string()),
            new_version: "1.1.0".to_string(),
            download_url: Url::parse("https://example.org/sample-1.1.0.rpm").unwrap(),
            local_file: PathBuf::from("/tmp/sample-1.1.0.rpm"),
            verification: VerificationStatus::Verified {
                algorithm: ChecksumType::Sha256,
                digest: "a".repeat(64),
            },
            artifact_sha256: Some("a".repeat(64)),
            capability: InstallCapability::InstallableRequiresElevation {
                manager: NativePackageManager::Dnf,
            },
            elevation_method: Some(getve_core::ElevationMethod::Pkexec),
            elevation_command: Some(vec![
                "pkexec".to_string(),
                "dnf".to_string(),
                "upgrade".to_string(),
                "-y".to_string(),
                "/tmp/sample-1.1.0.rpm".to_string(),
            ]),
            rootless_command: None,
            target_paths: Vec::new(),
            preserved_desktop_entry: None,
        };

        let modal = install_plan_to_modal(&plan, true);
        assert!(modal.visible);
        assert!(modal.requires_elevation);
        assert!(modal.pkexec_available);
        assert!(modal.verification_is_verified);
        assert_eq!(modal.app_name, "Sample RPM");
        assert_eq!(modal.current_version, "1.0.0");
        assert_eq!(modal.new_version, "1.1.0");
        assert_eq!(modal.download_url, "https://example.org/sample-1.1.0.rpm");
        assert_eq!(
            modal.elevation_command,
            "pkexec dnf upgrade -y /tmp/sample-1.1.0.rpm"
        );

        let no_pkexec = install_plan_to_modal(&plan, false);
        assert!(!no_pkexec.pkexec_available);
    }

    #[test]
    fn settings_indices_round_trip_all_intervals_and_themes() {
        for (idx, &interval) in CheckInterval::ALL.iter().enumerate() {
            assert_eq!(check_interval_to_index(interval), idx as i32);
            assert_eq!(check_interval_from_index(idx as i32), interval);
        }
        for &theme in ThemePreference::all() {
            assert_eq!(theme_from_index(theme_to_index(theme)), theme);
        }
        for &mode in AutoDownloadMode::all() {
            assert_eq!(
                auto_download_mode_from_index(auto_download_mode_to_index(mode)),
                mode
            );
        }
        for &mode in AutoInstallMode::all() {
            assert_eq!(
                auto_install_mode_from_index(auto_install_mode_to_index(mode)),
                mode
            );
        }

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
        let paths = XdgPaths::from_root("/tmp/getve-test");
        let settings = UserSettings {
            schema_version: CURRENT_SCHEMA_VERSION,
            check_interval: CheckInterval::Hours6,
            theme: ThemePreference::Light,
            sort_order: DashboardSortOrder::RecentlyUpdated,
            group_by: DashboardGroupBy::Source,
            recipe_catalog_url: "https://example.org/recipes/index.json".to_string(),
            minimize_to_tray: true,
            start_at_login: true,
            auto_download_mode: AutoDownloadMode::FlaggedOnly,
            auto_install_mode: AutoInstallMode::NonAdminOnly,
            default_appimage_dir: None,
        };
        let view = settings_to_view_with_desktop(
            &settings,
            None,
            &host,
            &paths,
            "Saved",
            false,
            true,
            "Autostart enabled",
            false,
        );
        assert_eq!(view.auto_download_mode_index, 1);
        assert_eq!(view.auto_install_mode_index, 1);

        // When auto_download_mode is None, effective auto_install_mode_index must be 0.
        let disabled_settings = UserSettings {
            auto_download_mode: AutoDownloadMode::None,
            auto_install_mode: AutoInstallMode::All,
            ..settings
        };
        let disabled_view = settings_to_view_with_desktop(
            &disabled_settings,
            None,
            &host,
            &paths,
            "",
            false,
            false,
            "",
            false,
        );
        assert_eq!(disabled_view.auto_download_mode_index, 0);
        assert_eq!(disabled_view.auto_install_mode_index, 0);
        assert_eq!(view.check_interval_index, 4);
        assert_eq!(view.theme_index, 2);
        assert_eq!(view.sort_order_index, 1);
        assert_eq!(view.group_by_index, 2);
        assert_eq!(
            view.recipe_catalog_url,
            "https://example.org/recipes/index.json"
        );
        assert!(view.minimize_to_tray);
        assert!(view.start_at_login);
        assert!(view.tray_available);
        assert_eq!(view.desktop_status_message, "Autostart enabled");
        assert!(!view.desktop_status_is_warning);
        assert_eq!(view.distro_name, "Fedora Linux");
        assert_eq!(view.pkexec_status, "Available");
    }

    #[test]
    fn catalog_rows_map_compatibility_tracked_selection_and_filters() {
        let fedora = HostCapabilities {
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
        let make_entry = |id: &str, name: &str, fmt: PackageFormat, tags: &[&str]| {
            let mut app = AppConfig {
                schema_version: CURRENT_SCHEMA_VERSION,
                id: id.to_string(),
                name: name.to_string(),
                source_type: SourceType::DirectUrl,
                source_url: format!("https://example.org/{id}"),
                custom_headers: BTreeMap::new(),
                follow_redirects: true,
                discovery: DiscoveryConfig::default(),
                verification: VerificationConfig::default(),
                package: PackageConfig {
                    format: fmt,
                    installed_package_name: None,
                    track_only: false,
                    download_dir: None,
                },
            };
            app.normalize_and_validate().unwrap();
            CatalogRecipeEntry {
                id: id.to_string(),
                name: name.to_string(),
                description: format!("Desc for {name}"),
                category: "Tools".to_string(),
                tags: tags.iter().map(|t| (*t).to_string()).collect(),
                homepage: None,
                installed_package_name: None,
                known_appimage_paths: Vec::new(),
                app,
            }
        };

        let entries = vec![
            make_entry("rpm-tool", "RPM Tool", PackageFormat::Rpm, &["fedora"]),
            make_entry("deb-tool", "DEB Tool", PackageFormat::Deb, &["debian"]),
            make_entry(
                "appimage-tool",
                "AppImage Tool",
                PackageFormat::Appimage,
                &["portable"],
            ),
        ];
        let tracked: HashSet<String> = ["rpm-tool".to_string()].into_iter().collect();
        let selected: HashSet<String> = ["appimage-tool".to_string()].into_iter().collect();

        let all = prepare_catalog_rows(&entries, "", 0, false, &fedora, &tracked, &selected, None);
        assert_eq!(all.len(), 3);
        assert!(all[0].is_installable);
        assert_eq!(all[0].compatibility_label, "Installable (Root)");
        assert!(all[0].already_tracked);
        assert!(!all[0].selected);

        assert!(!all[1].is_installable);
        assert_eq!(all[1].compatibility_label, "Download Only");
        assert_eq!(all[1].compatibility_key, "download_only");
        assert!(!all[1].already_tracked);

        assert!(all[2].is_installable);
        assert_eq!(all[2].compatibility_label, "Installable (Rootless)");
        assert!(all[2].selected);

        let installable_only =
            prepare_catalog_rows(&entries, "", 0, true, &fedora, &tracked, &selected, None);
        assert_eq!(installable_only.len(), 2);

        let by_format =
            prepare_catalog_rows(&entries, "", 2, false, &fedora, &tracked, &selected, None);
        assert_eq!(by_format.len(), 1);
        assert_eq!(by_format[0].id, "deb-tool");

        let by_query = prepare_catalog_rows(
            &entries, "portable", 0, false, &fedora, &tracked, &selected, None,
        );
        assert_eq!(by_query.len(), 1);
        assert_eq!(by_query[0].id, "appimage-tool");
    }

    #[test]
    fn parse_import_preview_accepts_declarative_formats_and_rejects_hooks() {
        let single = r#"{
          "schema_version": 1,
          "name": "Example",
          "source_type": "direct_url",
          "source_url": "https://example.org/app.AppImage",
          "package": { "format": "appimage" }
        }"#;
        let items = parse_import_preview(single).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "example");
        assert_eq!(items[0].allowed_domains, "example.org");

        let bundle = r#"{
          "schema_version": 1,
          "apps": [
            {
              "schema_version": 1,
              "name": "One",
              "source_type": "direct_url",
              "source_url": "https://one.example.org/a.deb",
              "package": { "format": "deb" }
            },
            {
              "schema_version": 1,
              "name": "Two",
              "source_type": "direct_url",
              "source_url": "https://two.example.org/b.rpm",
              "package": { "format": "rpm" }
            }
          ]
        }"#;
        assert_eq!(parse_import_preview(bundle).unwrap().len(), 2);

        let unsafe_cfg = r#"{
          "schema_version": 1,
          "name": "Bad",
          "source_type": "direct_url",
          "source_url": "https://example.org/app.AppImage",
          "shell_hook": "id",
          "package": { "format": "appimage" }
        }"#;
        assert!(parse_import_preview(unsafe_cfg).is_err());
    }

    #[test]
    fn ui_icon_cache_retains_unchanged_and_evicts_removed_or_changed() {
        let tmp = tempfile::TempDir::new().unwrap();
        let allowed = vec![tmp.path().to_path_buf()];
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let sample_png = std::fs::read(repo_root.join("packaging/desktop/getve-256.png")).unwrap();

        let icon_a = tmp.path().join("a.png");
        let icon_b = tmp.path().join("b.png");
        std::fs::write(&icon_a, &sample_png).unwrap();
        std::fs::write(&icon_b, &sample_png).unwrap();

        let mut cache = UiIconCache::with_allowed_roots(allowed);
        assert!(cache.get_or_load(Some(&icon_a)).1);
        assert!(cache.get_or_load(Some(&icon_b)).1);
        assert_eq!(cache.len(), 2);

        // Removing icon_b from active paths evicts only icon_b; icon_a stays cached.
        let mut active = HashSet::new();
        active.insert(icon_a.clone());
        cache.retain_active_paths(&active);
        assert_eq!(cache.len(), 1);
        assert!(cache.contains(&icon_a));
        assert!(!cache.contains(&icon_b));

        // Changing icon_a's file size evicts icon_a on next retain.
        std::fs::write(&icon_a, b"changed-content").unwrap();
        cache.retain_active_paths(&active);
        assert!(!cache.contains(&icon_a));

        // Negative cache stickiness: missing path must not stay stuck when created later.
        let delayed = tmp.path().join("delayed.png");
        assert!(!cache.get_or_load(Some(&delayed)).1);
        assert!(!cache.contains(&delayed));
        std::fs::write(&delayed, &sample_png).unwrap();
        assert!(cache.get_or_load(Some(&delayed)).1);
        assert!(cache.contains(&delayed));
    }

    #[test]
    fn scanned_app_rows_enforce_filters_and_selection_rules() {
        let mut app = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: "proton-mail-rpm".to_string(),
            name: "Proton Mail Desktop (RPM)".to_string(),
            source_type: SourceType::DirectUrl,
            source_url: "https://proton.me/mail.rpm".to_string(),
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig::default(),
            verification: VerificationConfig::default(),
            package: PackageConfig {
                format: PackageFormat::Rpm,
                installed_package_name: Some("proton-mail".to_string()),
                track_only: false,
                download_dir: None,
            },
        };
        app.normalize_and_validate().unwrap();
        let catalog = vec![CatalogRecipeEntry {
            id: "proton-mail-rpm".to_string(),
            name: "Proton Mail Desktop (RPM)".to_string(),
            description: String::new(),
            category: "Communication".to_string(),
            tags: Vec::new(),
            homepage: None,
            installed_package_name: Some("proton-mail".to_string()),
            known_appimage_paths: Vec::new(),
            app,
        }];

        let scanned = vec![
            ScannedApp {
                name: "proton-mail".to_string(),
                package_name: "proton-mail".to_string(),
                version: "1.17.0".to_string(),
                format: PackageFormat::Rpm,
                has_system_repo: false,
                source_origin: "@commandline".to_string(),
                detected_path: None,
                matched_recipe_id: Some("proton-mail-rpm".to_string()),
                already_tracked: false,
            },
            ScannedApp {
                name: "tracked-app".to_string(),
                package_name: "tracked-app".to_string(),
                version: "1.0.0".to_string(),
                format: PackageFormat::Appimage,
                has_system_repo: false,
                source_origin: "~/Applications/tracked-app.AppImage".to_string(),
                detected_path: None,
                matched_recipe_id: Some("tracked-appimage".to_string()),
                already_tracked: true,
            },
            ScannedApp {
                name: "local-unmatched".to_string(),
                package_name: "local-unmatched".to_string(),
                version: "0.2.0".to_string(),
                format: PackageFormat::Rpm,
                has_system_repo: false,
                source_origin: "@commandline".to_string(),
                detected_path: None,
                matched_recipe_id: None,
                already_tracked: false,
            },
            ScannedApp {
                name: "bash".to_string(),
                package_name: "bash".to_string(),
                version: "5.2".to_string(),
                format: PackageFormat::Rpm,
                has_system_repo: true,
                source_origin: "fedora".to_string(),
                detected_path: None,
                matched_recipe_id: None,
                already_tracked: false,
            },
        ];

        let prepared = prepare_scan_results(scanned, &catalog);
        let selected: HashSet<String> = ["proton-mail-rpm".to_string()].into_iter().collect();

        // Both filters on (default)
        let page = prepare_scanned_app_page(&prepared, "", true, true, &selected, SCAN_PAGE_SIZE);
        assert_eq!(page.total_detected, 4);
        assert_eq!(page.catalog_matched_count, 2);
        assert_eq!(page.total_matching, 2);
        assert_eq!(page.shown_count, 2);
        assert!(!page.has_more);
        assert_eq!(page.selected_count, 1);
        assert_eq!(page.rows.len(), 2);
        assert_eq!(page.rows[0].matched_recipe_id, "proton-mail-rpm");
        assert_eq!(
            page.rows[0].matched_recipe_name,
            "Proton Mail Desktop (RPM)"
        );
        assert!(page.rows[0].can_select);
        assert!(page.rows[0].selected);
        assert_eq!(page.rows[0].repo_status_label, "No System Repo");

        // Already-tracked app cannot be selected for import.
        assert!(!page.rows[1].can_select);
        assert!(!page.rows[1].selected);
        assert!(page.rows[1].already_tracked);

        // Unchecking both filters reveals unmatched and system-repo apps, none selectable.
        let all_page =
            prepare_scanned_app_page(&prepared, "", false, false, &selected, SCAN_PAGE_SIZE);
        assert_eq!(all_page.total_matching, 4);
        assert_eq!(all_page.rows.len(), 4);
        assert!(!all_page.rows[2].can_select);
        assert!(!all_page.rows[2].has_catalog_match);
        assert!(!all_page.rows[3].can_select);
        assert_eq!(all_page.rows[3].repo_status_label, "System Repo");

        // Local search narrows by name, origin, or format while preserving selection count.
        let by_origin = prepare_scanned_app_page(
            &prepared,
            "fedora rpm",
            false,
            false,
            &selected,
            SCAN_PAGE_SIZE,
        );
        assert_eq!(by_origin.total_matching, 1);
        assert_eq!(by_origin.rows[0].name, "bash");
        assert_eq!(by_origin.selected_count, 1);
    }

    #[test]
    fn scanned_app_pagination_caps_ten_thousand_packages_with_accurate_counts() {
        let mut catalog = Vec::new();
        for idx in 0..25usize {
            let id = format!("recipe-{idx:03}");
            let name = format!("Catalog App {idx:03}");
            let mut app = AppConfig {
                schema_version: CURRENT_SCHEMA_VERSION,
                id: id.clone(),
                name: name.clone(),
                source_type: SourceType::DirectUrl,
                source_url: format!("https://example.org/{id}.rpm"),
                custom_headers: BTreeMap::new(),
                follow_redirects: true,
                discovery: DiscoveryConfig::default(),
                verification: VerificationConfig::default(),
                package: PackageConfig {
                    format: PackageFormat::Rpm,
                    installed_package_name: Some(format!("pkg-{idx:05}")),
                    track_only: false,
                    download_dir: None,
                },
            };
            app.normalize_and_validate().unwrap();
            catalog.push(CatalogRecipeEntry {
                id,
                name,
                description: String::new(),
                category: "Utilities".to_string(),
                tags: Vec::new(),
                homepage: None,
                installed_package_name: Some(format!("pkg-{idx:05}")),
                known_appimage_paths: Vec::new(),
                app,
            });
        }

        let total_packages = 10_000usize;
        let mut scanned = Vec::with_capacity(total_packages);
        for i in 0..total_packages {
            // Place 25 catalog matches spread deep across the 10,000 items (e.g., indices 0, 400, 800, ...)
            // so selection preservation across pagination boundaries is thoroughly exercised.
            let matched_idx = (i % 400 == 0).then_some(i / 400).filter(|&m| m < 25);
            let is_appimage = i % 500 == 17;
            let has_system_repo = !is_appimage && matched_idx.is_none();
            let already_tracked = matched_idx.is_some_and(|m| m < 5);

            scanned.push(ScannedApp {
                name: format!("pkg-{i:05}"),
                package_name: format!("pkg-{i:05}"),
                version: format!("1.0.{i}"),
                format: if is_appimage {
                    PackageFormat::Appimage
                } else {
                    PackageFormat::Rpm
                },
                has_system_repo,
                source_origin: if is_appimage {
                    format!("~/Applications/pkg-{i:05}.AppImage")
                } else if has_system_repo {
                    "fedora".to_string()
                } else {
                    "@commandline".to_string()
                },
                detected_path: None,
                matched_recipe_id: matched_idx.map(|m| format!("recipe-{m:03}")),
                already_tracked,
            });
        }

        let prepared = prepare_scan_results(scanned, &catalog);
        assert_eq!(prepared.total_detected, total_packages);
        assert_eq!(prepared.catalog_matched_count, 25);
        assert_eq!(prepared.selectable_recipe_ids.len(), 20);

        // Select a matched recipe that lives far past the first page (index 400 * 10 = 4000).
        let selected: HashSet<String> = ["recipe-010".to_string()].into_iter().collect();

        // Uncheck both filters -> all 10,000 match, but rendered UI slice is capped at SCAN_PAGE_SIZE (100).
        let start = std::time::Instant::now();
        let first_page =
            prepare_scanned_app_page(&prepared, "", false, false, &selected, SCAN_PAGE_SIZE);
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "filtering and mapping 10,000 synthetic packages took unexpectedly long: {elapsed:?}"
        );
        assert_eq!(first_page.rows.len(), SCAN_PAGE_SIZE);
        assert_eq!(first_page.shown_count, SCAN_PAGE_SIZE);
        assert_eq!(first_page.total_matching, total_packages);
        assert_eq!(first_page.total_detected, total_packages);
        assert_eq!(first_page.catalog_matched_count, 25);
        assert_eq!(first_page.selected_count, 1);
        assert!(first_page.has_more);
        assert_eq!(
            format_scan_pagination_summary(first_page.shown_count, first_page.total_matching),
            "Showing 100 of 10,000 matching apps — use search to narrow results"
        );
        assert_eq!(
            format_scan_header_summary(
                first_page.shown_count,
                first_page.total_matching,
                first_page.total_detected,
                first_page.catalog_matched_count,
            ),
            "10,000 of 10,000 detected app(s) match (showing 100) · 25 catalog match(es)"
        );

        // "Show 100 More" expands the rendered slice to 200 while keeping totals & selection accurate.
        let second_page =
            prepare_scanned_app_page(&prepared, "", false, false, &selected, SCAN_PAGE_SIZE * 2);
        assert_eq!(second_page.rows.len(), SCAN_PAGE_SIZE * 2);
        assert_eq!(second_page.total_matching, total_packages);
        assert_eq!(second_page.selected_count, 1);
        assert!(second_page.has_more);

        // Searching by format narrows cleanly below the page limit.
        let appimage_page = prepare_scanned_app_page(
            &prepared,
            "appimage",
            false,
            false,
            &selected,
            SCAN_PAGE_SIZE,
        );
        assert_eq!(appimage_page.total_matching, 20);
        assert_eq!(appimage_page.rows.len(), 20);
        assert!(!appimage_page.has_more);
        assert_eq!(appimage_page.selected_count, 1);

        // Searching for the deep selected recipe preserves its checked state and resolved catalog name.
        let selected_page = prepare_scanned_app_page(
            &prepared,
            "pkg-04000 @commandline",
            false,
            false,
            &selected,
            SCAN_PAGE_SIZE,
        );
        assert_eq!(selected_page.total_matching, 1);
        assert_eq!(selected_page.rows.len(), 1);
        assert!(!selected_page.has_more);
        assert_eq!(selected_page.rows[0].matched_recipe_id, "recipe-010");
        assert_eq!(selected_page.rows[0].matched_recipe_name, "Catalog App 010");
        assert!(selected_page.rows[0].selected);
        assert_eq!(selected_page.selected_count, 1);
    }

    #[test]
    fn sort_by_human_labels_preserve_exact_json_enum_values() {
        let cases = [
            (
                SortBy::SemverDesc,
                0,
                "Newest Version (Recommended)",
                "\"semver_desc\"",
            ),
            (
                SortBy::PageOrder,
                1,
                "Order Listed on Page",
                "\"page_order\"",
            ),
            (
                SortBy::LexicographicalDesc,
                2,
                "Alphabetical (Z → A)",
                "\"lexicographical_desc\"",
            ),
        ];

        for (variant, expected_idx, expected_label, expected_json) in cases {
            assert_eq!(sort_by_to_index(variant), expected_idx);
            assert_eq!(sort_by_from_index(expected_idx), variant);
            assert_eq!(sort_by_label(variant), expected_label);
            assert_eq!(sort_by_from_label(expected_label), Some(variant));
            assert_eq!(serde_json::to_string(&variant).unwrap(), expected_json);
            assert_eq!(
                serde_json::from_str::<SortBy>(expected_json).unwrap(),
                variant
            );
        }
        assert_eq!(sort_by_from_label("Unknown"), None);
    }

    #[test]
    fn simple_and_advanced_form_defaults_and_url_auto_detection() {
        // Add New defaults to Simple mode.
        let mut form = empty_app_form();
        assert!(!form.advanced_mode);
        assert!(!form.is_edit);

        // Simple mode auto-detects GitForge + Github from Source URL and leaves asset_regex None.
        form.name = "Joplin".into();
        form.source_url = "https://github.com/laurent22/joplin".into();
        form.package_format_index = package_format_to_index(PackageFormat::Appimage);
        let cfg = form_to_app_config(&form).unwrap();
        assert_eq!(cfg.source_type, SourceType::GitForge);
        assert_eq!(cfg.discovery.forge_kind, Some(ForgeKind::Github));
        assert_eq!(cfg.discovery.asset_regex, None);
        assert_eq!(cfg.package.format, PackageFormat::Appimage);

        // Editing a simple GitHub app without custom regex/headers/verification stays in Simple mode.
        let edit_simple = app_config_to_form_with_state(&cfg, true, None);
        assert!(!edit_simple.advanced_mode);

        // Editing an entry with custom asset_regex opens in Advanced mode.
        let mut custom_cfg = cfg.clone();
        custom_cfg.discovery.asset_regex = Some(r"^Joplin-.*\.AppImage$".to_string());
        let edit_advanced = app_config_to_form_with_state(&custom_cfg, true, None);
        assert!(edit_advanced.advanced_mode);

        // Editing an adopted AppImage populates local install_path and adopted_version.
        let state = AppState {
            install_path: Some(PathBuf::from("/home/test/.joplin/Joplin.AppImage")),
            installed_version: Some("3.7.27".to_string()),
            ..AppState::default()
        };
        let edit_adopted = app_config_to_form_with_state(&cfg, true, Some(&state));
        assert_eq!(
            edit_adopted.install_path,
            "/home/test/.joplin/Joplin.AppImage"
        );
        assert_eq!(edit_adopted.adopted_version, "3.7.27");
        assert!(edit_adopted.show_adopted_version_input);
    }

    #[test]
    fn loads_misnamed_svg_saved_as_png_and_falls_back_across_candidates() {
        let tmp = tempfile::TempDir::new().unwrap();
        let allowed = vec![tmp.path().to_path_buf()];
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let svg_bytes = std::fs::read(repo_root.join("packaging/desktop/getve.svg")).unwrap();
        let png_bytes = std::fs::read(repo_root.join("packaging/desktop/getve-256.png")).unwrap();

        // 1. SVG saved with a .png extension (e.g. /usr/share/pixmaps/proton-mail.png) loads cleanly.
        let misnamed_svg = tmp.path().join("proton-mail.png");
        std::fs::write(&misnamed_svg, &svg_bytes).unwrap();
        let (_, misnamed_svg_ok) = load_row_icon_in(Some(&misnamed_svg), &allowed);
        assert!(
            misnamed_svg_ok,
            "expected SVG saved with .png extension to load cleanly via magic-byte sniffing"
        );

        // 2. UTF-8 BOM + <?xml header SVG saved with .png extension also loads cleanly.
        let mut bom_xml_svg = vec![0xEF, 0xBB, 0xBF];
        bom_xml_svg.extend_from_slice(b"  <?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        bom_xml_svg.extend_from_slice(&svg_bytes);
        let misnamed_xml_svg = tmp.path().join("proton-pass.png");
        std::fs::write(&misnamed_xml_svg, &bom_xml_svg).unwrap();
        let (_, xml_svg_ok) = load_row_icon_in(Some(&misnamed_xml_svg), &allowed);
        assert!(
            xml_svg_ok,
            "expected BOM+XML SVG with .png extension to load"
        );

        // 3. PNG saved with a mismatched .svg extension decodes via raster magic bytes.
        let misnamed_png = tmp.path().join("raster-as-svg.svg");
        std::fs::write(&misnamed_png, &png_bytes).unwrap();
        let (_, misnamed_png_ok) = load_row_icon_in(Some(&misnamed_png), &allowed);
        assert!(
            misnamed_png_ok,
            "expected PNG saved with .svg extension to decode via magic bytes"
        );

        // 4. Corrupt and oversized (> 2 MiB raster / > 512 KiB SVG) files fail cleanly.
        let corrupt = tmp.path().join("broken.png");
        std::fs::write(&corrupt, b"not an image at all").unwrap();
        assert!(!load_row_icon_in(Some(&corrupt), &allowed).1);

        let oversized = tmp.path().join("huge.png");
        std::fs::write(&oversized, vec![b'x'; (MAX_ICON_FILE_BYTES as usize) + 16]).unwrap();
        assert!(!load_row_icon_in(Some(&oversized), &allowed).1);

        let oversized_svg = tmp.path().join("huge.svg");
        let mut big_svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\">".to_vec();
        big_svg.resize((MAX_SVG_ICON_BYTES as usize) + 32, b' ');
        big_svg.extend_from_slice(b"</svg>");
        std::fs::write(&oversized_svg, &big_svg).unwrap();
        assert!(!load_row_icon_in(Some(&oversized_svg), &allowed).1);

        // Oversized SVG disguised with .png extension is also rejected at 512 KiB.
        let oversized_misnamed_svg = tmp.path().join("huge-svg.png");
        std::fs::write(&oversized_misnamed_svg, &big_svg).unwrap();
        assert!(!load_row_icon_in(Some(&oversized_misnamed_svg), &allowed).1);

        // 5. Candidate list continues past broken first candidate to valid remaining XDG candidate.
        let candidates = vec![corrupt.clone(), misnamed_svg.clone()];
        assert!(load_row_icon_candidates_in(&candidates, &allowed).1);

        let mut cache = UiIconCache::with_allowed_roots(allowed);
        assert!(cache.get_or_load_candidates(&candidates, None).1);
        assert!(cache.contains(&corrupt));
        assert!(cache.contains(&misnamed_svg));
    }

    #[test]
    fn icon_loader_enforces_containment_nofollow_downscaling_dimension_limit_and_cache_cap() {
        let tmp = tempfile::TempDir::new().unwrap();
        let outside = tempfile::TempDir::new().unwrap();
        let allowed = vec![tmp.path().to_path_buf()];

        // 1. Raster > 128x128 (256x128) is downscaled preserving aspect ratio to 128x64.
        let wide_img = image::RgbaImage::from_pixel(256, 128, image::Rgba([16, 185, 129, 255]));
        let wide_path = tmp.path().join("wide.png");
        wide_img.save(&wide_path).unwrap();
        let preloaded = preload_icon_in(&wide_path, &allowed).expect("wide icon preloaded");
        match preloaded {
            PreloadedIconData::Rgba { width, height, .. } => {
                assert_eq!((width, height), (128, 64));
            }
            _ => panic!("expected raster PreloadedIconData"),
        }

        // 2. Raster exceeding 2048x2048 is rejected.
        let too_wide_img = image::RgbaImage::from_pixel(2049, 4, image::Rgba([255, 0, 0, 255]));
        let too_wide_path = tmp.path().join("too-wide.png");
        too_wide_img.save(&too_wide_path).unwrap();
        assert!(preload_icon_in(&too_wide_path, &allowed).is_none());

        // 3. Path outside allowed roots is rejected.
        let outside_path = outside.path().join("outside.png");
        wide_img.save(&outside_path).unwrap();
        assert!(preload_icon_in(&outside_path, &allowed).is_none());

        // 4. Symlink is rejected by O_NOFOLLOW + symlink_metadata check.
        #[cfg(unix)]
        {
            let sym_path = tmp.path().join("sym.png");
            std::os::unix::fs::symlink(&wide_path, &sym_path).unwrap();
            assert!(preload_icon_in(&sym_path, &allowed).is_none());
        }

        // 5. UiIconCache caps entries at MAX_UI_ICON_CACHE_ENTRIES (256).
        let tiny_img = image::RgbaImage::from_pixel(16, 16, image::Rgba([16, 185, 129, 255]));
        let mut tiny_png = Vec::new();
        tiny_img
            .write_to(
                &mut std::io::Cursor::new(&mut tiny_png),
                image::ImageFormat::Png,
            )
            .unwrap();
        let mut cache = UiIconCache::with_allowed_roots(allowed);
        for i in 0..(MAX_UI_ICON_CACHE_ENTRIES + 12) {
            let p = tmp.path().join(format!("icon-{i:03}.png"));
            std::fs::write(&p, &tiny_png).unwrap();
            assert!(cache.get_or_load(Some(&p)).1);
            assert!(cache.len() <= MAX_UI_ICON_CACHE_ENTRIES);
        }
        assert_eq!(cache.len(), MAX_UI_ICON_CACHE_ENTRIES);
    }

    #[test]
    fn maps_installed_version_unknown_badge_and_installed_group() {
        let linked = AppSummary {
            id: "joplin".to_string(),
            name: "Joplin".to_string(),
            format: PackageFormat::Appimage,
            source_type: SourceType::GitForge,
            capability: InstallCapability::InstallableRootless,
            installed_version: None,
            latest_version: Some("3.7.27".to_string()),
            status: AppStatus::InstalledVersionUnknown,
            last_error: None,
            last_updated_at: None,
            icon_path: None,
            icon_candidates: Vec::new(),
            auto_download: false,
            latest_release_notes: None,
            skipped_version: None,
            hold_updates: false,
            has_restore_point: false,
            latest_restore_version: None,
        };
        let row = summary_to_row(&linked);
        assert_eq!(row.status_key, "installed_version_unknown");
        assert_eq!(row.status_label, "Installed (Version Unknown)");
        assert!(row.can_install);
        assert!(!row.has_update);
        assert_eq!(row.install_button_label, "Reinstall");
        assert!(!row.install_button_primary);

        let grouped = prepare_dashboard_rows(
            &[CachedAppEntry {
                summary: linked,
                icon: slint::Image::default(),
                has_icon: false,
            }],
            "",
            0,
            DashboardSortOrder::Alphabetical,
            DashboardGroupBy::Installed,
        );
        assert_eq!(grouped.len(), 1);
        assert!(grouped[0].show_group_header);
        assert_eq!(grouped[0].group_header, "Installed (1)");
    }

    #[test]
    fn summary_to_row_maps_state_aware_install_action_buttons() {
        let make_summary = |status: AppStatus,
                            capability: InstallCapability,
                            installed_version: Option<&str>| {
            AppSummary {
                id: "test-app".to_string(),
                name: "Test App".to_string(),
                format: match &capability {
                    InstallCapability::InstallableRootless => PackageFormat::Appimage,
                    InstallCapability::InstallableRequiresElevation { .. } => PackageFormat::Rpm,
                    InstallCapability::DownloadOnly { .. } => PackageFormat::Deb,
                },
                source_type: SourceType::GitForge,
                capability,
                installed_version: installed_version.map(str::to_string),
                latest_version: Some("2.0.0".to_string()),
                status,
                last_error: None,
                last_updated_at: None,
                icon_path: None,
                icon_candidates: Vec::new(),
                auto_download: false,
                latest_release_notes: None,
                skipped_version: None,
                hold_updates: false,
                has_restore_point: false,
                latest_restore_version: None,
            }
        };

        let rootless = || InstallCapability::InstallableRootless;
        let elevated = || InstallCapability::InstallableRequiresElevation {
            manager: NativePackageManager::Dnf,
        };
        let download_only = || InstallCapability::DownloadOnly {
            reason: "host lacks apt".to_string(),
        };

        let cases = [
            // NotInstalled: actionable primary emerald button
            (
                AppStatus::NotInstalled,
                rootless(),
                None,
                true,
                false,
                "Install",
                true,
            ),
            (
                AppStatus::NotInstalled,
                elevated(),
                None,
                true,
                true,
                "Install (Root)",
                true,
            ),
            // UpdateAvailable: actionable primary emerald button
            (
                AppStatus::UpdateAvailable,
                rootless(),
                Some("1.0.0"),
                true,
                false,
                "Update",
                true,
            ),
            (
                AppStatus::UpdateAvailable,
                elevated(),
                Some("1.0.0"),
                true,
                true,
                "Update (Root)",
                true,
            ),
            // UpToDate: muted secondary Reinstall button (still clickable)
            (
                AppStatus::UpToDate,
                rootless(),
                Some("2.0.0"),
                true,
                false,
                "Reinstall",
                false,
            ),
            (
                AppStatus::UpToDate,
                elevated(),
                Some("2.0.0"),
                true,
                true,
                "Reinstall (Root)",
                false,
            ),
            // InstalledVersionUnknown: muted secondary Reinstall button
            (
                AppStatus::InstalledVersionUnknown,
                rootless(),
                None,
                true,
                false,
                "Reinstall",
                false,
            ),
            (
                AppStatus::InstalledVersionUnknown,
                elevated(),
                None,
                true,
                true,
                "Reinstall (Root)",
                false,
            ),
            // Paused (Held): non-primary, Reinstall if installed else Install
            (
                AppStatus::Held,
                rootless(),
                Some("1.0.0"),
                true,
                false,
                "Reinstall",
                false,
            ),
            (
                AppStatus::Held,
                elevated(),
                Some("1.0.0"),
                true,
                true,
                "Reinstall (Root)",
                false,
            ),
            (
                AppStatus::Held,
                rootless(),
                None,
                true,
                false,
                "Install",
                false,
            ),
            (
                AppStatus::Held,
                elevated(),
                None,
                true,
                true,
                "Install (Root)",
                false,
            ),
            // NotChecked (Unknown): non-primary, Reinstall if installed else Install
            (
                AppStatus::Unknown,
                rootless(),
                None,
                true,
                false,
                "Install",
                false,
            ),
            (
                AppStatus::Unknown,
                elevated(),
                None,
                true,
                true,
                "Install (Root)",
                false,
            ),
            (
                AppStatus::Unknown,
                rootless(),
                Some("1.0.0"),
                true,
                false,
                "Reinstall",
                false,
            ),
            (
                AppStatus::Unknown,
                elevated(),
                Some("1.0.0"),
                true,
                true,
                "Reinstall (Root)",
                false,
            ),
            // Error: non-primary, Reinstall if installed else Install
            (
                AppStatus::Error,
                rootless(),
                None,
                true,
                false,
                "Install",
                false,
            ),
            (
                AppStatus::Error,
                elevated(),
                None,
                true,
                true,
                "Install (Root)",
                false,
            ),
            (
                AppStatus::Error,
                rootless(),
                Some("1.0.0"),
                true,
                false,
                "Reinstall",
                false,
            ),
            (
                AppStatus::Error,
                elevated(),
                Some("1.0.0"),
                true,
                true,
                "Reinstall (Root)",
                false,
            ),
            // DownloadOnly: install button hidden/disabled cleanly
            (
                AppStatus::DownloadOnly,
                download_only(),
                None,
                false,
                false,
                "",
                false,
            ),
            (
                AppStatus::UpToDate,
                download_only(),
                None,
                false,
                false,
                "",
                false,
            ),
            (
                AppStatus::DownloadOnly,
                rootless(),
                None,
                false,
                false,
                "",
                false,
            ),
        ];

        for (
            status,
            capability,
            installed_version,
            expected_can_install,
            expected_requires_elevation,
            expected_label,
            expected_primary,
        ) in cases
        {
            let summary = make_summary(status.clone(), capability.clone(), installed_version);
            let row = summary_to_row(&summary);
            assert_eq!(
                row.can_install, expected_can_install,
                "can_install mismatch for status={status:?} capability={capability:?} installed={installed_version:?}"
            );
            assert_eq!(
                row.requires_elevation, expected_requires_elevation,
                "requires_elevation mismatch for status={status:?} capability={capability:?} installed={installed_version:?}"
            );
            assert_eq!(
                row.install_button_label.as_str(),
                expected_label,
                "install_button_label mismatch for status={status:?} capability={capability:?} installed={installed_version:?}"
            );
            assert_eq!(
                row.install_button_primary, expected_primary,
                "install_button_primary mismatch for status={status:?} capability={capability:?} installed={installed_version:?}"
            );
        }
    }
}
