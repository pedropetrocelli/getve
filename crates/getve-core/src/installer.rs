use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use chrono::Utc;
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tar::Archive;
use tempfile::NamedTempFile;
use url::Url;

use crate::autostart::escape_desktop_exec_arg;
use crate::config::{AppConfig, ChecksumType, PackageFormat, validate_id};
use crate::error::{GetVeError, Result};
use crate::host::{
    HostCapabilities, InstallCapability, NativePackageManager, resolve_trusted_binary,
};
use crate::http::{
    PinnedHttpClient, filename_from_content_disposition, filename_from_url, sanitize_filename,
};
use crate::icons::find_existing_desktop_entry_for_target;
use crate::providers::ReleaseCandidate;
use crate::storage::{RestorePoint, XdgPaths, atomic_write};
use crate::verifier::{
    VerificationStatus, compute_file_digest, constant_time_eq_ascii, verify_downloaded_file,
};

/// Maximum number of user-space restore points retained per app.
pub const MAX_RESTORE_POINTS_PER_APP: usize = 2;

/// Maximum decompressed size allowed when extracting tarball archives (4 GiB).
pub const MAX_DECOMPRESSED_TAR_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Maximum LZMA2 dictionary size allowed for `.tar.xz` archives (64 MiB).
pub const MAX_XZ_TAR_DICT_BYTES: u64 = 64 * 1024 * 1024;

#[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
const LINUX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(not(any(target_arch = "arm", target_arch = "aarch64")))]
const LINUX_O_NOFOLLOW: i32 = 0o400000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElevationMethod {
    Sudo,
    Pkexec,
}

impl ElevationMethod {
    pub fn binary(&self) -> &'static str {
        match self {
            Self::Sudo => "sudo",
            Self::Pkexec => "pkexec",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadArtifact {
    pub file_path: PathBuf,
    pub version: String,
    pub download_url: Url,
    pub bytes_written: u64,
    pub verification: VerificationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallPlan {
    pub app_id: String,
    pub app_name: String,
    pub format: PackageFormat,
    pub current_version: Option<String>,
    pub new_version: String,
    pub download_url: Url,
    pub local_file: PathBuf,
    pub verification: VerificationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    pub capability: InstallCapability,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elevation_method: Option<ElevationMethod>,
    pub elevation_command: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootless_command: Option<Vec<String>>,
    pub target_paths: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preserved_desktop_entry: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallOutcome {
    pub installed_version: String,
    pub installed_path: Option<PathBuf>,
    pub notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_point: Option<RestorePoint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackOutcome {
    pub app_id: String,
    pub restored_version: String,
    pub restored_path: PathBuf,
    pub remaining_restore_points: usize,
    pub notes: Vec<String>,
}

/// Downloads `candidate` into a private `0700` temporary staging file, enforces
/// domain pinning, verifies the configured checksum before touching the destination
/// directory, always records the artifact SHA-256 digest, and moves the verified
/// artifact into place atomically.
pub async fn download_and_verify(
    app: &AppConfig,
    candidate: &ReleaseCandidate,
    client: &PinnedHttpClient,
    paths: &XdgPaths,
    output_dir_override: Option<&Path>,
) -> Result<DownloadArtifact> {
    let tmp_dir = paths.downloads_tmp_dir();
    ensure_private_staging_dir(&tmp_dir)?;
    let tmp_file = NamedTempFile::new_in(&tmp_dir)?;
    let tmp_path = tmp_file.into_temp_path();

    let dl = client
        .download_to_file(&candidate.download_url, &tmp_path)
        .await?;

    let mut verified_candidate = candidate.clone();
    let final_filename = verified_candidate
        .filename
        .clone()
        .or_else(|| {
            dl.content_disposition
                .as_deref()
                .and_then(filename_from_content_disposition)
        })
        .or_else(|| filename_from_url(&dl.final_url))
        .unwrap_or_else(|| default_filename(app, &candidate.version));
    verified_candidate.filename = Some(final_filename.clone());

    // Pre-install verification gate: aborts and deletes temp file on mismatch.
    let verification = verify_downloaded_file(app, &verified_candidate, &tmp_path, client).await?;

    // Always record SHA-256 for commit-time re-verification before elevation.
    let artifact_sha256 = match &verification {
        VerificationStatus::Verified {
            algorithm: ChecksumType::Sha256,
            digest,
        } => digest.clone(),
        _ => {
            let path_owned = tmp_path.to_path_buf();
            tokio::task::spawn_blocking(move || {
                compute_file_digest(&path_owned, ChecksumType::Sha256)
            })
            .await
            .map_err(|e| GetVeError::Io(io::Error::other(e.to_string())))??
        }
    };

    let dest_dir = output_dir_override
        .map(PathBuf::from)
        .or_else(|| app.package.download_dir.clone())
        .unwrap_or_else(|| paths.downloads_dir().join(&app.id));
    validate_and_ensure_download_dir(&dest_dir)?;

    let safe_name = sanitize_filename(&final_filename);
    let dest_path = dest_dir.join(if safe_name.is_empty() {
        default_filename(app, &candidate.version)
    } else {
        safe_name
    });

    if let Err(persist_err) = tmp_path.persist(&dest_path) {
        // Handle cross-filesystem move atomically via temp file in destination dir.
        let src_path: &Path = persist_err.path.as_ref();
        atomic_copy_file(src_path, &dest_dir, &dest_path)?;
        let _ = fs::remove_file(src_path);
    }

    Ok(DownloadArtifact {
        file_path: dest_path,
        version: candidate.version.clone(),
        download_url: dl.final_url,
        bytes_written: dl.bytes_written,
        verification,
        artifact_sha256: Some(artifact_sha256),
    })
}

fn current_uid() -> Result<u32> {
    Ok(fs::metadata("/proc/self")?.uid())
}

/// Ensures the download staging directory is a real directory owned by the current
/// UID with mode `0700` (never a symlink or group/world accessible).
fn ensure_private_staging_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(GetVeError::Storage(format!(
            "staging path '{}' must be a real directory, not a symlink",
            dir.display()
        )));
    }
    let uid = current_uid()?;
    if meta.uid() != uid {
        return Err(GetVeError::Storage(format!(
            "staging directory '{}' is not owned by the current user",
            dir.display()
        )));
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Expands a leading `~/` against `home_dir`. Rejects `~otheruser/...` and empty paths.
pub fn expand_tilde_path(path: &Path, home_dir: &Path) -> Result<PathBuf> {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(GetVeError::ConfigInvalid(
            "path must not be empty".to_string(),
        ));
    }
    if trimmed.contains('\0') {
        return Err(GetVeError::ConfigInvalid(
            "path must not contain null bytes".to_string(),
        ));
    }
    if trimmed == "~" {
        return Ok(home_dir.to_path_buf());
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        if rest.is_empty() {
            return Ok(home_dir.to_path_buf());
        }
        return Ok(home_dir.join(rest));
    }
    if trimmed.starts_with('~') {
        return Err(GetVeError::ConfigInvalid(format!(
            "unsupported tilde expansion in path '{trimmed}' (only '~/' is allowed)"
        )));
    }
    Ok(PathBuf::from(trimmed))
}

/// Returns `true` if `path` has a `.AppImage` extension (case-insensitive).
pub fn is_appimage_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| {
            name.len() > 9 && name[name.len() - 9..].eq_ignore_ascii_case(".appimage")
        })
}

fn check_forbidden_rel_subpath(rel_path: &Path, expanded: &Path, label: &str) -> Result<()> {
    let parts: Vec<&str> = rel_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    if let Some(&first) = parts.first() {
        if matches!(
            first,
            ".ssh" | ".gnupg" | ".bashrc" | ".zshrc" | ".profile" | ".bash_profile"
        ) {
            return Err(GetVeError::ConfigInvalid(format!(
                "{label} '{}' must not target sensitive path '~/{first}'",
                expanded.display()
            )));
        }
        if parts.len() >= 2 && first == ".local" && parts[1] == "bin" {
            return Err(GetVeError::ConfigInvalid(format!(
                "{label} '{}' must not target '~/.local/bin'",
                expanded.display()
            )));
        }
        if parts.len() >= 2 && first == ".config" && matches!(parts[1], "autostart" | "systemd") {
            return Err(GetVeError::ConfigInvalid(format!(
                "{label} '{}' must not target '~/.config/{}'",
                expanded.display(),
                parts[1]
            )));
        }
    }
    Ok(())
}

fn canonicalize_existing_prefix(path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = fs::canonicalize(path) {
        return Some(canon);
    }
    let mut cursor = path.parent();
    while let Some(anc) = cursor {
        if let Ok(canon_anc) = fs::canonicalize(anc) {
            let tail = path.strip_prefix(anc).ok()?;
            return Some(canon_anc.join(tail));
        }
        cursor = anc.parent();
    }
    None
}

fn check_forbidden_home_subpath(expanded: &Path, home_dir: &Path, label: &str) -> Result<()> {
    // 1. Check the lexical path under home_dir.
    if let Ok(rel_lex) = expanded.strip_prefix(home_dir) {
        check_forbidden_rel_subpath(rel_lex, expanded, label)?;
    }

    // 2. Always also check the canonicalized path (or deepest canonicalized existing
    //    ancestor + remaining suffix) so symlinked intermediate dirs like `~/x -> ~/.ssh`
    //    cannot bypass the check.
    if let Ok(canon_home) = fs::canonicalize(home_dir)
        && let Some(canon_exp) = canonicalize_existing_prefix(expanded)
        && let Ok(rel_canon) = canon_exp.strip_prefix(&canon_home)
    {
        check_forbidden_rel_subpath(rel_canon, expanded, label)?;
    }

    Ok(())
}

fn check_ancestors_within_home(
    start: Option<&Path>,
    canon_home: &Path,
    uid: u32,
    label: &str,
) -> Result<()> {
    let mut cursor = start;
    while let Some(anc) = cursor {
        if !anc.starts_with(canon_home) {
            break;
        }
        let anc_meta = fs::symlink_metadata(anc)?;
        if anc_meta.uid() != uid {
            return Err(GetVeError::ConfigInvalid(format!(
                "{label} ancestor '{}' must be owned by the current user",
                anc.display()
            )));
        }
        let anc_mode = anc_meta.permissions().mode();
        if anc_mode & 0o1002 != 0 {
            return Err(GetVeError::ConfigInvalid(format!(
                "{label} ancestor '{}' must not be world-writable or sticky (mode {:04o})",
                anc.display(),
                anc_mode & 0o7777
            )));
        }
        if anc == canon_home {
            break;
        }
        cursor = anc.parent();
    }
    Ok(())
}

/// Validates that a user-configured directory path is strictly inside `home_dir`,
/// owned by the current user, not a symlink, and neither world-writable nor sticky
/// (`mode & 0o1002 == 0`). Works for both existing directories and not-yet-created
/// subdirectories under an existing safe ancestor inside `home_dir`.
pub fn validate_safe_user_dir(dir: &Path, home_dir: &Path, label: &str) -> Result<PathBuf> {
    for comp in dir.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(GetVeError::ConfigInvalid(format!(
                "{label} '{}' must not contain '..'",
                dir.display()
            )));
        }
    }

    let expanded = expand_tilde_path(dir, home_dir)?;
    for comp in expanded.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(GetVeError::ConfigInvalid(format!(
                "{label} '{}' must not contain '..'",
                expanded.display()
            )));
        }
    }
    if !expanded.is_absolute() {
        return Err(GetVeError::ConfigInvalid(format!(
            "{label} '{}' must be an absolute path or start with '~/'",
            dir.display()
        )));
    }
    check_forbidden_home_subpath(&expanded, home_dir, label)?;

    let uid = current_uid()?;

    if let Ok(meta) = fs::symlink_metadata(&expanded) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(GetVeError::ConfigInvalid(format!(
                "{label} '{}' must be a real directory, not a symlink or file",
                expanded.display()
            )));
        }
        if meta.uid() != uid {
            return Err(GetVeError::ConfigInvalid(format!(
                "{label} '{}' must be owned by the current user",
                expanded.display()
            )));
        }
        let mode = meta.permissions().mode();
        if mode & 0o1002 != 0 {
            return Err(GetVeError::ConfigInvalid(format!(
                "{label} '{}' must not be world-writable or sticky (mode {:04o})",
                expanded.display(),
                mode & 0o7777
            )));
        }
        let canon_home = fs::canonicalize(home_dir).map_err(|e| {
            GetVeError::ConfigInvalid(format!(
                "cannot resolve home directory '{}': {e}",
                home_dir.display()
            ))
        })?;
        let canon_dir = fs::canonicalize(&expanded)?;
        if !canon_dir.starts_with(&canon_home) {
            return Err(GetVeError::ConfigInvalid(format!(
                "{label} '{}' must be inside HOME ('{}')",
                expanded.display(),
                canon_home.display()
            )));
        }
        // Check intermediate directories between canon_home and canon_dir.
        check_ancestors_within_home(canon_dir.parent(), &canon_home, uid, label)?;
        return Ok(expanded);
    }

    // Target directory does not exist yet: verify containment and deepest existing ancestor.
    if !home_dir.exists() {
        if !expanded.starts_with(home_dir) {
            return Err(GetVeError::ConfigInvalid(format!(
                "{label} '{}' must be inside HOME ('{}')",
                expanded.display(),
                home_dir.display()
            )));
        }
        return Ok(expanded);
    }

    let mut ancestor = expanded.parent();
    while let Some(cur) = ancestor {
        if fs::symlink_metadata(cur).is_ok() {
            break;
        }
        ancestor = cur.parent();
    }
    let existing_ancestor = ancestor.ok_or_else(|| {
        GetVeError::ConfigInvalid(format!(
            "{label} '{}' has no existing parent directory",
            expanded.display()
        ))
    })?;

    let anc_meta = fs::symlink_metadata(existing_ancestor)?;
    if anc_meta.file_type().is_symlink() || !anc_meta.is_dir() {
        return Err(GetVeError::ConfigInvalid(format!(
            "{label} parent '{}' must be a real directory, not a symlink",
            existing_ancestor.display()
        )));
    }
    if anc_meta.uid() != uid {
        return Err(GetVeError::ConfigInvalid(format!(
            "{label} parent '{}' must be owned by the current user",
            existing_ancestor.display()
        )));
    }
    let anc_mode = anc_meta.permissions().mode();
    if anc_mode & 0o1002 != 0 {
        return Err(GetVeError::ConfigInvalid(format!(
            "{label} parent '{}' must not be world-writable or sticky (mode {:04o})",
            existing_ancestor.display(),
            anc_mode & 0o7777
        )));
    }

    let canon_home = fs::canonicalize(home_dir)?;
    let canon_anc = fs::canonicalize(existing_ancestor)?;
    if !canon_anc.starts_with(&canon_home) {
        return Err(GetVeError::ConfigInvalid(format!(
            "{label} '{}' must be inside HOME ('{}')",
            expanded.display(),
            canon_home.display()
        )));
    }
    check_ancestors_within_home(Some(canon_anc.as_path()), &canon_home, uid, label)?;

    Ok(expanded)
}

/// Validates a strictly local per-app `install_path` (either a custom directory or,
/// for AppImage/Binary, an existing or target file path) under `home_dir`.
pub fn validate_safe_user_install_path(
    path: &Path,
    home_dir: &Path,
    format: PackageFormat,
) -> Result<PathBuf> {
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(GetVeError::ConfigInvalid(format!(
                "install_path '{}' must not contain '..'",
                path.display()
            )));
        }
    }

    let expanded = expand_tilde_path(path, home_dir)?;
    if !expanded.is_absolute() {
        return Err(GetVeError::ConfigInvalid(format!(
            "install_path '{}' must be an absolute path or start with '~/'",
            path.display()
        )));
    }
    check_forbidden_home_subpath(&expanded, home_dir, "install_path")?;

    let uid = current_uid()?;
    let existing_meta = fs::symlink_metadata(&expanded).ok();

    if let Some(meta) = &existing_meta
        && meta.file_type().is_symlink()
    {
        return Err(GetVeError::ConfigInvalid(format!(
            "install_path '{}' must not be a symlink",
            expanded.display()
        )));
    }

    let treat_as_file = match format {
        PackageFormat::Appimage => {
            is_appimage_path(&expanded) || existing_meta.as_ref().is_some_and(|m| m.is_file())
        }
        PackageFormat::Binary => existing_meta.as_ref().is_some_and(|m| m.is_file()),
        _ => false,
    };

    if treat_as_file {
        let filename = expanded
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                GetVeError::ConfigInvalid(format!(
                    "install_path '{}' must have a valid filename",
                    expanded.display()
                ))
            })?;
        if filename.is_empty() || filename.starts_with('.') {
            return Err(GetVeError::ConfigInvalid(format!(
                "install_path '{}' must not target a hidden dotfile",
                expanded.display()
            )));
        }
        let parent = expanded.parent().ok_or_else(|| {
            GetVeError::ConfigInvalid(format!(
                "install_path '{}' has no parent directory",
                expanded.display()
            ))
        })?;
        let validated_parent = validate_safe_user_dir(parent, home_dir, "install_path")?;

        if let Some(meta) = &existing_meta {
            if !meta.is_file() {
                return Err(GetVeError::ConfigInvalid(format!(
                    "install_path '{}' must be a regular file",
                    expanded.display()
                )));
            }
            if meta.uid() != uid {
                return Err(GetVeError::ConfigInvalid(format!(
                    "install_path '{}' must be owned by the current user",
                    expanded.display()
                )));
            }
            let mode = meta.permissions().mode();
            if mode & 0o1002 != 0 {
                return Err(GetVeError::ConfigInvalid(format!(
                    "install_path '{}' must not be world-writable or sticky (mode {:04o})",
                    expanded.display(),
                    mode & 0o7777
                )));
            }
            if home_dir.exists() {
                let canon_home = fs::canonicalize(home_dir)?;
                let canon_file = fs::canonicalize(&expanded)?;
                if !canon_file.starts_with(&canon_home) {
                    return Err(GetVeError::ConfigInvalid(format!(
                        "install_path '{}' must be inside HOME ('{}')",
                        expanded.display(),
                        canon_home.display()
                    )));
                }
            }
        }
        return Ok(validated_parent.join(filename));
    }

    validate_safe_user_dir(&expanded, home_dir, "install_path")
}

/// Resolves the target `.AppImage` file path in strict priority order:
/// 1. Per-app `install_path` (exact file path if `.AppImage` or existing file; else `<dir>/<id>.AppImage`)
/// 2. Global `default_appimage_dir` (`<dir>/<id>.AppImage`)
/// 3. Default `~/Applications/<id>.AppImage`
pub fn resolve_appimage_target_path(
    app_id: &str,
    app_install_path: Option<&Path>,
    default_appimage_dir: Option<&Path>,
    paths: &XdgPaths,
) -> Result<PathBuf> {
    validate_id(app_id)?;
    if let Some(custom) = app_install_path {
        let validated =
            validate_safe_user_install_path(custom, &paths.home_dir, PackageFormat::Appimage)?;
        if is_appimage_path(&validated) || validated.is_file() {
            return Ok(validated);
        }
        return Ok(validated.join(format!("{app_id}.AppImage")));
    }

    if let Some(global_dir) = default_appimage_dir {
        let validated =
            validate_safe_user_dir(global_dir, &paths.home_dir, "default_appimage_dir")?;
        return Ok(validated.join(format!("{app_id}.AppImage")));
    }

    Ok(paths.applications_dir().join(format!("{app_id}.AppImage")))
}

/// Validates that a download directory is a real directory owned by the current UID
/// and is neither world-writable nor sticky (`mode & 0o1002 == 0`).
pub fn validate_safe_download_dir(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(GetVeError::ConfigInvalid(format!(
            "download_dir '{}' must be a real directory, not a symlink",
            dir.display()
        )));
    }
    let uid = current_uid()?;
    if meta.uid() != uid {
        return Err(GetVeError::ConfigInvalid(format!(
            "download_dir '{}' must be owned by the current user",
            dir.display()
        )));
    }
    let mode = meta.permissions().mode();
    if mode & 0o1002 != 0 {
        return Err(GetVeError::ConfigInvalid(format!(
            "download_dir '{}' must not be world-writable or sticky (mode {:04o})",
            dir.display(),
            mode & 0o7777
        )));
    }
    Ok(())
}

fn validate_and_ensure_download_dir(dir: &Path) -> Result<()> {
    if dir.symlink_metadata().is_ok() {
        return validate_safe_download_dir(dir);
    }
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    validate_safe_download_dir(dir)
}

fn atomic_copy_file(src: &Path, dest_dir: &Path, dest_path: &Path) -> Result<()> {
    let mut reader = File::open(src)?;
    let mut tmp = NamedTempFile::new_in(dest_dir)?;
    io::copy(&mut reader, tmp.as_file_mut())?;
    tmp.as_file().sync_all()?;
    tmp.persist(dest_path).map_err(|err| err.error)?;
    Ok(())
}

/// Builds a transparent `InstallPlan` for display to the user BEFORE any installation
/// or privilege elevation is executed.
pub fn build_install_plan(
    app: &AppConfig,
    artifact: &DownloadArtifact,
    current_version: Option<String>,
    host: &HostCapabilities,
    paths: &XdgPaths,
    elevation: ElevationMethod,
) -> Result<InstallPlan> {
    build_install_plan_with_paths(
        app,
        artifact,
        current_version,
        host,
        paths,
        elevation,
        None,
        None,
    )
}

/// Builds a transparent `InstallPlan` taking optional local per-app `install_path`
/// and global `default_appimage_dir` into account.
#[allow(clippy::too_many_arguments)]
pub fn build_install_plan_with_paths(
    app: &AppConfig,
    artifact: &DownloadArtifact,
    current_version: Option<String>,
    host: &HostCapabilities,
    paths: &XdgPaths,
    elevation: ElevationMethod,
    app_install_path: Option<&Path>,
    default_appimage_dir: Option<&Path>,
) -> Result<InstallPlan> {
    let capability = host.capability_for(&app.package);
    match &capability {
        InstallCapability::DownloadOnly { .. } => {
            if app.package.track_only {
                return Err(GetVeError::TrackOnlyApp(app.id.clone()));
            }
            Err(GetVeError::UnsupportedInstallFormat {
                format: app.package.format.to_string(),
                host: host.distro_name.clone(),
            })
        }
        InstallCapability::InstallableRequiresElevation { manager } => {
            let canonical = fs::canonicalize(&artifact.file_path)
                .unwrap_or_else(|_| artifact.file_path.clone());
            let file_arg = canonical.to_string_lossy().to_string();
            let elev_bin = resolve_trusted_binary(elevation.binary())
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| elevation.binary().to_string());
            let mut cmd = vec![elev_bin];
            cmd.extend(native_install_args(
                *manager,
                current_version.is_some(),
                &file_arg,
            ));

            Ok(InstallPlan {
                app_id: app.id.clone(),
                app_name: app.name.clone(),
                format: app.package.format,
                current_version,
                new_version: artifact.version.clone(),
                download_url: artifact.download_url.clone(),
                local_file: canonical,
                verification: artifact.verification.clone(),
                artifact_sha256: artifact.artifact_sha256.clone(),
                capability,
                elevation_method: Some(elevation),
                elevation_command: Some(cmd),
                rootless_command: None,
                target_paths: Vec::new(),
                preserved_desktop_entry: None,
            })
        }
        InstallCapability::InstallableRootless => {
            let (rootless_command, target_paths, preserved_desktop_entry) = match app.package.format
            {
                PackageFormat::Appimage => {
                    let target = resolve_appimage_target_path(
                        &app.id,
                        app_install_path,
                        default_appimage_dir,
                        paths,
                    )?;
                    if let Some(existing_desktop) =
                        find_existing_appimage_desktop_entry(&app.id, &target, paths)
                    {
                        (None, vec![target], Some(existing_desktop))
                    } else {
                        (
                            None,
                            vec![
                                target,
                                paths
                                    .desktop_entries_dir()
                                    .join(format!("getve-{}.desktop", app.id)),
                            ],
                            None,
                        )
                    }
                }
                PackageFormat::Flatpak => {
                    let canonical = fs::canonicalize(&artifact.file_path)
                        .unwrap_or_else(|_| artifact.file_path.clone());
                    let file_arg = canonical.to_string_lossy().to_string();
                    (Some(flatpak_install_args(&file_arg)), Vec::new(), None)
                }
                PackageFormat::Binary => {
                    let target = if let Some(custom) = app_install_path {
                        let validated = validate_safe_user_install_path(
                            custom,
                            &paths.home_dir,
                            PackageFormat::Binary,
                        )?;
                        if validated.is_file() {
                            validated
                        } else {
                            validated.join(&app.id)
                        }
                    } else {
                        paths.rootless_apps_dir().join(&app.id).join(&app.id)
                    };
                    let link_path = paths.local_bin_dir().join(&app.id);
                    let mut targets = vec![target.clone()];
                    if link_path != target {
                        targets.push(link_path);
                    }
                    (None, targets, None)
                }
                PackageFormat::Tarball => {
                    let target_dir = if let Some(custom) = app_install_path {
                        let validated =
                            validate_safe_user_dir(custom, &paths.home_dir, "install_path")?;
                        validated.join(&app.id)
                    } else {
                        paths.rootless_apps_dir().join(&app.id)
                    };
                    (None, vec![target_dir], None)
                }
                _ => (None, Vec::new(), None),
            };

            Ok(InstallPlan {
                app_id: app.id.clone(),
                app_name: app.name.clone(),
                format: app.package.format,
                current_version,
                new_version: artifact.version.clone(),
                download_url: artifact.download_url.clone(),
                local_file: artifact.file_path.clone(),
                verification: artifact.verification.clone(),
                artifact_sha256: artifact.artifact_sha256.clone(),
                capability,
                elevation_method: None,
                elevation_command: None,
                rootless_command,
                target_paths,
                preserved_desktop_entry,
            })
        }
    }
}

/// Constructs rootless single-file `.flatpak` bundle installation arguments.
/// Never contacts Flathub or unrelated system Flatpaks.
pub fn flatpak_install_args(local_file_path: &str) -> Vec<String> {
    vec![
        "flatpak".to_string(),
        "install".to_string(),
        "--user".to_string(),
        "--noninteractive".to_string(),
        "--or-update".to_string(),
        "--bundle".to_string(),
        "--".to_string(),
        local_file_path.to_string(),
    ]
}

/// Constructs native package manager arguments.
/// On Fedora (`dnf`), uses `dnf upgrade -y` when an existing version is detected
/// and `dnf install -y` for fresh installs.
pub fn native_install_args(
    manager: NativePackageManager,
    already_installed: bool,
    local_file_path: &str,
) -> Vec<String> {
    match manager {
        NativePackageManager::Dnf => {
            let subcmd = if already_installed {
                "upgrade"
            } else {
                "install"
            };
            vec![
                "dnf".to_string(),
                subcmd.to_string(),
                "-y".to_string(),
                local_file_path.to_string(),
            ]
        }
        NativePackageManager::Zypper => vec![
            "zypper".to_string(),
            "--non-interactive".to_string(),
            "install".to_string(),
            local_file_path.to_string(),
        ],
        NativePackageManager::Apt => vec![
            "apt".to_string(),
            "install".to_string(),
            "-y".to_string(),
            local_file_path.to_string(),
        ],
        NativePackageManager::Pacman => vec![
            "pacman".to_string(),
            "-U".to_string(),
            "--noconfirm".to_string(),
            local_file_path.to_string(),
        ],
    }
}

/// Re-opens `local_file` with `O_NOFOLLOW`, verifies it is a regular file owned
/// by the current UID and not group/world-writable, and verifies its SHA-256 matches
/// `expected_sha256` immediately before invoking privilege elevation.
fn verify_artifact_before_elevation(
    local_file: &Path,
    expected_sha256: Option<&str>,
) -> Result<()> {
    let expected = expected_sha256
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            GetVeError::ConfigInvalid(
                "missing recorded artifact SHA-256 on InstallPlan; refusing privileged install"
                    .to_string(),
            )
        })?;

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(LINUX_O_NOFOLLOW)
        .open(local_file)
        .map_err(|e| {
            GetVeError::Storage(format!(
                "refusing to elevate artifact '{}' (O_NOFOLLOW open failed): {e}",
                local_file.display()
            ))
        })?;

    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(GetVeError::Storage(format!(
            "refusing to elevate '{}': not a regular file",
            local_file.display()
        )));
    }
    let uid = current_uid()?;
    if meta.uid() != uid {
        return Err(GetVeError::Storage(format!(
            "refusing to elevate '{}': file is not owned by the current user",
            local_file.display()
        )));
    }
    let mode = meta.permissions().mode();
    if mode & 0o022 != 0 {
        return Err(GetVeError::Storage(format!(
            "refusing to elevate '{}': file is group- or world-writable (mode {:04o})",
            local_file.display(),
            mode & 0o7777
        )));
    }

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual = hex::encode(hasher.finalize());
    if !constant_time_eq_ascii(expected, &actual) {
        return Err(GetVeError::ChecksumMismatch {
            algorithm: "sha256".to_string(),
            expected: expected.to_ascii_lowercase(),
            actual,
        });
    }
    Ok(())
}

/// Executes a previously inspected and user-confirmed `InstallPlan`.
pub fn execute_install(plan: &InstallPlan, paths: &XdgPaths) -> Result<InstallOutcome> {
    match &plan.capability {
        InstallCapability::DownloadOnly { reason } => Err(GetVeError::UnsupportedInstallFormat {
            format: plan.format.to_string(),
            host: reason.clone(),
        }),
        InstallCapability::InstallableRequiresElevation { manager } => {
            // F2: commit-time O_NOFOLLOW, ownership, mode, and SHA-256 verification.
            verify_artifact_before_elevation(&plan.local_file, plan.artifact_sha256.as_deref())?;

            // F1 + F15: rebuild elevation command from capability + local_file using
            // trusted absolute system binary paths; ignore any stored elevation_command.
            let method = plan.elevation_method.unwrap_or(ElevationMethod::Pkexec);
            let elev_bin = resolve_trusted_binary(method.binary()).ok_or_else(|| {
                GetVeError::Storage(format!(
                    "trusted elevation binary '{}' not found in /usr/bin, /usr/sbin, /bin, or /sbin",
                    method.binary()
                ))
            })?;
            let manager_name = manager.to_string();
            let manager_bin = resolve_trusted_binary(&manager_name).ok_or_else(|| {
                GetVeError::Storage(format!(
                    "trusted package manager '{}' not found in /usr/bin, /usr/sbin, /bin, or /sbin",
                    manager_name
                ))
            })?;
            let canonical = fs::canonicalize(&plan.local_file)?;
            let file_arg = canonical.to_string_lossy().to_string();
            let mut args = native_install_args(*manager, plan.current_version.is_some(), &file_arg);
            if !args.is_empty() {
                args[0] = manager_bin.to_string_lossy().to_string();
            }
            let display_cmd = format!("{} {}", elev_bin.display(), args.join(" "));

            if method == ElevationMethod::Pkexec {
                let output = Command::new(&elev_bin).args(&args).output()?;
                if !output.status.success() {
                    let stderr = format_pkexec_failure(
                        output.status.code(),
                        &String::from_utf8_lossy(&output.stdout),
                        &String::from_utf8_lossy(&output.stderr),
                    );
                    return Err(GetVeError::InstallerFailed {
                        command: display_cmd,
                        status: output.status.code(),
                        stderr,
                    });
                }
            } else {
                let status = Command::new(&elev_bin).args(&args).status()?;
                if !status.success() {
                    return Err(GetVeError::InstallerFailed {
                        command: display_cmd,
                        status: status.code(),
                        stderr: "elevated package manager exited with non-zero status".to_string(),
                    });
                }
            }

            Ok(InstallOutcome {
                installed_version: plan.new_version.clone(),
                installed_path: None,
                notes: vec![format!("executed: {display_cmd}")],
                restore_point: None,
            })
        }
        InstallCapability::InstallableRootless => match plan.format {
            PackageFormat::Appimage => install_appimage(plan, paths),
            PackageFormat::Flatpak => install_flatpak(plan),
            PackageFormat::Binary => install_binary(plan, paths),
            PackageFormat::Tarball => install_tarball(plan, paths),
            other => Err(GetVeError::UnsupportedInstallFormat {
                format: other.to_string(),
                host: "rootless backend".to_string(),
            }),
        },
    }
}

fn format_pkexec_failure(code: Option<i32>, stdout: &str, stderr: &str) -> String {
    if code == Some(126) {
        return "authentication dismissed or cancelled by user".to_string();
    }
    let err = stderr.trim();
    if !err.is_empty() {
        return err.to_string();
    }
    let out = stdout.trim();
    if !out.is_empty() {
        return out.to_string();
    }
    "elevated package manager exited with non-zero status".to_string()
}

fn install_flatpak(plan: &InstallPlan) -> Result<InstallOutcome> {
    let flatpak_bin = resolve_trusted_binary("flatpak").ok_or_else(|| {
        GetVeError::Storage(
            "trusted binary 'flatpak' not found in /usr/bin, /usr/sbin, /bin, or /sbin".to_string(),
        )
    })?;
    let canonical = fs::canonicalize(&plan.local_file).unwrap_or_else(|_| plan.local_file.clone());
    let cmd = flatpak_install_args(&canonical.to_string_lossy());
    let args = &cmd[1..];
    let display_cmd = format!("{} {}", flatpak_bin.display(), args.join(" "));

    let output = Command::new(&flatpak_bin).args(args).output()?;
    if !output.status.success() {
        let stderr_text = String::from_utf8_lossy(&output.stderr);
        let stdout_text = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr_text.trim().is_empty() {
            stderr_text.trim().to_string()
        } else if !stdout_text.trim().is_empty() {
            stdout_text.trim().to_string()
        } else {
            "flatpak exited with non-zero status".to_string()
        };
        return Err(GetVeError::InstallerFailed {
            command: display_cmd,
            status: output.status.code(),
            stderr: detail,
        });
    }

    Ok(InstallOutcome {
        installed_version: plan.new_version.clone(),
        installed_path: None,
        notes: vec![format!("executed: {display_cmd}")],
        restore_point: None,
    })
}

fn install_appimage(plan: &InstallPlan, paths: &XdgPaths) -> Result<InstallOutcome> {
    validate_id(&plan.app_id)?;
    let target = if let Some(planned) = plan.target_paths.first() {
        validate_safe_user_install_path(planned, &paths.home_dir, PackageFormat::Appimage)?
    } else {
        paths
            .applications_dir()
            .join(format!("{}.AppImage", plan.app_id))
    };
    let apps_dir = target.parent().ok_or_else(|| {
        GetVeError::Storage(format!(
            "AppImage target '{}' has no parent directory",
            target.display()
        ))
    })?;
    if !apps_dir.exists() {
        DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(apps_dir)?;
    }
    validate_safe_user_dir(apps_dir, &paths.home_dir, "AppImage target directory")?;

    let mut notes = Vec::new();
    let restore_point = if target.is_file() {
        let prev_version = plan
            .current_version
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or("previous");
        let rp = backup_appimage_before_replace(paths, &plan.app_id, prev_version, &target)?;
        notes.push(format!(
            "saved restore point for v{} at {}",
            rp.version,
            rp.backup_path.display()
        ));
        Some(rp)
    } else {
        None
    };

    atomic_copy_executable(&plan.local_file, apps_dir, &target)?;

    notes.push(format!("installed AppImage to {}", target.display()));
    if let Some(existing_desktop) =
        find_existing_appimage_desktop_entry(&plan.app_id, &target, paths)
    {
        notes.push(format!(
            "preserved existing desktop entry at {}",
            existing_desktop.display()
        ));
    } else {
        let desktop_path =
            write_appimage_desktop_entry(paths, &plan.app_id, &plan.app_name, &target)?;
        notes.push(format!("wrote desktop entry to {}", desktop_path.display()));
    }

    Ok(InstallOutcome {
        installed_version: plan.new_version.clone(),
        installed_path: Some(target),
        notes,
        restore_point,
    })
}

fn install_binary(plan: &InstallPlan, paths: &XdgPaths) -> Result<InstallOutcome> {
    validate_id(&plan.app_id)?;
    let target = if let Some(planned) = plan.target_paths.first() {
        let validated =
            validate_safe_user_install_path(planned, &paths.home_dir, PackageFormat::Binary)?;
        if validated.is_dir() {
            validated.join(&plan.app_id)
        } else {
            validated
        }
    } else {
        paths
            .rootless_apps_dir()
            .join(&plan.app_id)
            .join(&plan.app_id)
    };
    let app_dir = target.parent().ok_or_else(|| {
        GetVeError::Storage(format!(
            "binary target '{}' has no parent directory",
            target.display()
        ))
    })?;
    if !app_dir.exists() {
        DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(app_dir)?;
    }
    atomic_copy_executable(&plan.local_file, app_dir, &target)?;

    let mut notes = vec![format!("installed binary to {}", target.display())];
    let bin_dir = paths.local_bin_dir();
    fs::create_dir_all(&bin_dir)?;
    let link_path = bin_dir.join(&plan.app_id);
    if link_path != target {
        replace_symlink(&plan.app_id, &target, &link_path)?;
        notes.push(format!(
            "symlinked {} -> {}",
            link_path.display(),
            target.display()
        ));
    }

    Ok(InstallOutcome {
        installed_version: plan.new_version.clone(),
        installed_path: Some(target),
        notes,
        restore_point: None,
    })
}

fn install_tarball(plan: &InstallPlan, paths: &XdgPaths) -> Result<InstallOutcome> {
    validate_id(&plan.app_id)?;
    let default_final_dir = paths.rootless_apps_dir().join(&plan.app_id);
    let final_dir = if let Some(planned) = plan.target_paths.first() {
        if planned == &default_final_dir {
            default_final_dir
        } else {
            let parent = planned.parent().ok_or_else(|| {
                GetVeError::Storage(format!(
                    "tarball target '{}' has no parent directory",
                    planned.display()
                ))
            })?;
            let validated_parent = validate_safe_user_dir(parent, &paths.home_dir, "install_path")?;
            validated_parent.join(
                planned
                    .file_name()
                    .ok_or_else(|| GetVeError::Storage("invalid tarball target".to_string()))?,
            )
        }
    } else {
        default_final_dir
    };
    let rootless_dir = final_dir.parent().ok_or_else(|| {
        GetVeError::Storage(format!(
            "tarball target '{}' has no parent directory",
            final_dir.display()
        ))
    })?;
    if !rootless_dir.exists() {
        DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(rootless_dir)?;
    }

    let staging = tempfile::tempdir_in(rootless_dir)?;
    extract_tar_safely(&plan.local_file, staging.path())?;

    let mut notes = Vec::new();
    let restore_point = if final_dir.is_dir() {
        let prev_version = plan
            .current_version
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or("previous");
        let app_backups_dir = paths.app_backups_dir(&plan.app_id);
        fs::create_dir_all(&app_backups_dir)?;
        let backup_dir = allocate_backup_dir_path(&app_backups_dir, prev_version);
        move_dir_atomically(&final_dir, &backup_dir)?;

        let staged_path = staging.keep();
        if let Err(err) = fs::rename(&staged_path, &final_dir) {
            // Best-effort restore of previous directory if swap fails.
            let _ = move_dir_atomically(&backup_dir, &final_dir);
            let _ = fs::remove_dir_all(&staged_path);
            return Err(err.into());
        }

        let rp = RestorePoint {
            version: prev_version.to_string(),
            format: PackageFormat::Tarball,
            backup_path: backup_dir.clone(),
            installed_path: final_dir.clone(),
            created_at: Utc::now(),
        };
        notes.push(format!(
            "saved restore point for v{} at {}",
            rp.version,
            backup_dir.display()
        ));
        Some(rp)
    } else {
        if final_dir.exists() {
            fs::remove_file(&final_dir)?;
        }
        fs::rename(staging.keep(), &final_dir)?;
        None
    };

    notes.push(format!("extracted archive to {}", final_dir.display()));

    if let Some(exec_path) = find_primary_executable(&final_dir, &plan.app_id) {
        let bin_dir = paths.local_bin_dir();
        fs::create_dir_all(&bin_dir)?;
        let link_path = bin_dir.join(&plan.app_id);
        replace_symlink(&plan.app_id, &exec_path, &link_path)?;
        notes.push(format!(
            "symlinked {} -> {}",
            link_path.display(),
            exec_path.display()
        ));
    }

    Ok(InstallOutcome {
        installed_version: plan.new_version.clone(),
        installed_path: Some(final_dir),
        notes,
        restore_point,
    })
}

/// Sanitizes a version string into a single safe directory name under `backups/<app_id>/`.
pub fn sanitize_backup_version(raw: &str) -> String {
    let mut cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", "_");
    }
    let trimmed = cleaned
        .trim_start_matches(['.', '-', '_'])
        .trim_end_matches('.');
    let limited: String = trimmed.chars().take(80).collect();
    if limited.is_empty() || limited == "." || limited == ".." {
        "previous".to_string()
    } else {
        limited
    }
}

/// Strictly validates that `backup_path` exists and resolves strictly inside
/// `<data_dir>/backups/<app_id>/` with zero path traversal or symlink escape.
pub fn validate_restore_point_path(
    paths: &XdgPaths,
    app_id: &str,
    backup_path: &Path,
) -> Result<PathBuf> {
    validate_id(app_id)?;
    for comp in backup_path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(GetVeError::UnsafeArchivePath(
                backup_path.display().to_string(),
            ));
        }
    }

    let expected_root = paths.app_backups_dir(app_id);
    if !expected_root.is_dir() {
        return Err(GetVeError::Storage(format!(
            "backup root for '{app_id}' does not exist"
        )));
    }
    if !backup_path.exists() {
        return Err(GetVeError::Storage(format!(
            "restore point path '{}' does not exist",
            backup_path.display()
        )));
    }

    let canonical_root = fs::canonicalize(&expected_root)?;
    let canonical_backup = fs::canonicalize(backup_path)?;
    if !canonical_backup.starts_with(&canonical_root) || canonical_backup == canonical_root {
        return Err(GetVeError::UnsafeArchivePath(format!(
            "restore point '{}' escapes backup directory '{}'",
            backup_path.display(),
            canonical_root.display()
        )));
    }

    Ok(canonical_backup)
}

/// Prunes older restore points beyond `MAX_RESTORE_POINTS_PER_APP` (2) safely,
/// verifying each path stays inside `backups/<app_id>/` before deleting it.
pub fn prune_restore_points(
    paths: &XdgPaths,
    app_id: &str,
    restore_points: &mut Vec<RestorePoint>,
) {
    if restore_points.len() <= MAX_RESTORE_POINTS_PER_APP {
        return;
    }
    for old in restore_points.drain(MAX_RESTORE_POINTS_PER_APP..) {
        if let Ok(valid_path) = validate_restore_point_path(paths, app_id, &old.backup_path) {
            let _ = fs::remove_dir_all(valid_path);
        }
    }
}

/// Restores a previously backed-up user-space `.AppImage` or extracted `.tar.*` directory.
/// Strictly refuses native/elevated formats (`.rpm`, `.deb`, `.pkg.tar.zst`, `flatpak`, `binary`).
pub fn execute_rollback(
    app: &AppConfig,
    rp: &RestorePoint,
    paths: &XdgPaths,
) -> Result<(PathBuf, Vec<String>)> {
    if !matches!(
        app.package.format,
        PackageFormat::Appimage | PackageFormat::Tarball
    ) {
        return Err(GetVeError::UnsupportedInstallFormat {
            format: app.package.format.to_string(),
            host: "rollback is only supported for user-space AppImage and tarball apps".to_string(),
        });
    }
    if rp.format != app.package.format {
        return Err(GetVeError::Storage(format!(
            "restore point format '{}' does not match app format '{}'",
            rp.format, app.package.format
        )));
    }

    let canonical_backup = validate_restore_point_path(paths, &app.id, &rp.backup_path)?;
    let mut notes = Vec::new();

    match app.package.format {
        PackageFormat::Appimage => {
            let backup_file = canonical_backup.join(format!("{}.AppImage", app.id));
            if !backup_file.is_file() {
                return Err(GetVeError::Storage(format!(
                    "backed-up AppImage '{}' is missing",
                    backup_file.display()
                )));
            }
            let canonical_file = fs::canonicalize(&backup_file)?;
            if !canonical_file.starts_with(&canonical_backup) {
                return Err(GetVeError::UnsafeArchivePath(
                    backup_file.display().to_string(),
                ));
            }

            let target = if !rp.installed_path.as_os_str().is_empty() {
                validate_safe_user_install_path(
                    &rp.installed_path,
                    &paths.home_dir,
                    PackageFormat::Appimage,
                )?
            } else {
                paths
                    .applications_dir()
                    .join(format!("{}.AppImage", app.id))
            };
            let apps_dir = target.parent().ok_or_else(|| {
                GetVeError::Storage(format!(
                    "rollback target '{}' has no parent directory",
                    target.display()
                ))
            })?;
            if !apps_dir.exists() {
                DirBuilder::new()
                    .recursive(true)
                    .mode(0o755)
                    .create(apps_dir)?;
            }
            validate_safe_user_dir(apps_dir, &paths.home_dir, "rollback target directory")?;
            atomic_copy_executable(&canonical_file, apps_dir, &target)?;
            let existing_desktop = find_existing_appimage_desktop_entry(&app.id, &target, paths);
            let written_desktop = if existing_desktop.is_none() {
                Some(write_appimage_desktop_entry(
                    paths, &app.id, &app.name, &target,
                )?)
            } else {
                None
            };
            fs::remove_dir_all(&canonical_backup)?;

            notes.push(format!(
                "restored AppImage v{} to {}",
                rp.version,
                target.display()
            ));
            if let Some(existing) = existing_desktop {
                notes.push(format!(
                    "preserved existing desktop entry at {}",
                    existing.display()
                ));
            } else if let Some(desktop) = written_desktop {
                notes.push(format!("updated desktop entry at {}", desktop.display()));
            }
            Ok((target, notes))
        }
        PackageFormat::Tarball => {
            if !canonical_backup.is_dir() {
                return Err(GetVeError::Storage(format!(
                    "backed-up tarball directory '{}' is missing",
                    canonical_backup.display()
                )));
            }

            let rootless_dir = paths.rootless_apps_dir();
            fs::create_dir_all(&rootless_dir)?;
            let staging = tempfile::tempdir_in(&rootless_dir)?;
            copy_dir_recursive(&canonical_backup, staging.path())?;

            let final_dir = rootless_dir.join(&app.id);
            let old_swap = if final_dir.exists() {
                let trash = tempfile::tempdir_in(&rootless_dir)?;
                let trash_path = trash.keep().join("prev");
                fs::rename(&final_dir, &trash_path)?;
                Some(trash_path)
            } else {
                None
            };

            let staged_path = staging.keep();
            if let Err(err) = fs::rename(&staged_path, &final_dir) {
                if let Some(prev) = old_swap {
                    let _ = fs::rename(&prev, &final_dir);
                    if let Some(parent) = prev.parent() {
                        let _ = fs::remove_dir_all(parent);
                    }
                }
                let _ = fs::remove_dir_all(&staged_path);
                return Err(err.into());
            }

            if let Some(prev) = old_swap
                && let Some(parent) = prev.parent()
            {
                let _ = fs::remove_dir_all(parent);
            }
            fs::remove_dir_all(&canonical_backup)?;

            notes.push(format!(
                "restored tarball directory v{} to {}",
                rp.version,
                final_dir.display()
            ));
            if let Some(exec_path) = find_primary_executable(&final_dir, &app.id) {
                let bin_dir = paths.local_bin_dir();
                fs::create_dir_all(&bin_dir)?;
                let link_path = bin_dir.join(&app.id);
                replace_symlink(&app.id, &exec_path, &link_path)?;
                notes.push(format!(
                    "symlinked {} -> {}",
                    link_path.display(),
                    exec_path.display()
                ));
            }
            Ok((final_dir, notes))
        }
        _ => unreachable!(),
    }
}

fn allocate_backup_dir_path(app_backups_dir: &Path, version: &str) -> PathBuf {
    let base = sanitize_backup_version(version);
    let candidate = app_backups_dir.join(&base);
    if !candidate.exists() {
        return candidate;
    }
    for suffix in 2u32.. {
        let next = app_backups_dir.join(format!("{base}-{suffix}"));
        if !next.exists() {
            return next;
        }
    }
    app_backups_dir.join(format!("{base}-backup"))
}

fn backup_appimage_before_replace(
    paths: &XdgPaths,
    app_id: &str,
    prev_version: &str,
    current_target: &Path,
) -> Result<RestorePoint> {
    let app_backups_dir = paths.app_backups_dir(app_id);
    fs::create_dir_all(&app_backups_dir)?;

    let staging = tempfile::tempdir_in(&app_backups_dir)?;
    let staged_file = staging.path().join(format!("{app_id}.AppImage"));
    fs::copy(current_target, &staged_file)?;
    fs::set_permissions(&staged_file, fs::Permissions::from_mode(0o755))?;

    let backup_dir = allocate_backup_dir_path(&app_backups_dir, prev_version);
    fs::rename(staging.keep(), &backup_dir)?;

    Ok(RestorePoint {
        version: prev_version.to_string(),
        format: PackageFormat::Appimage,
        backup_path: backup_dir,
        installed_path: current_target.to_path_buf(),
        created_at: Utc::now(),
    })
}

fn atomic_copy_executable(src: &Path, parent_dir: &Path, target: &Path) -> Result<()> {
    let mut src_file = OpenOptions::new()
        .read(true)
        .custom_flags(LINUX_O_NOFOLLOW)
        .open(src)?;
    let src_meta = src_file.metadata()?;
    if !src_meta.is_file() {
        return Err(GetVeError::Storage(format!(
            "refusing to install '{}': not a regular file",
            src.display()
        )));
    }
    let mut tmp = NamedTempFile::new_in(parent_dir)?;
    io::copy(&mut src_file, tmp.as_file_mut())?;
    tmp.as_file().sync_all()?;
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755))?;
    tmp.persist(target).map_err(|err| err.error)?;
    Ok(())
}

fn find_existing_appimage_desktop_entry(
    app_id: &str,
    target: &Path,
    paths: &XdgPaths,
) -> Option<PathBuf> {
    let own_desktop_name = format!("getve-{app_id}.desktop");
    find_existing_desktop_entry_for_target(
        &paths.desktop_entries_dir(),
        target,
        &paths.home_dir,
        Some(own_desktop_name.as_str()),
    )
}

fn write_appimage_desktop_entry(
    paths: &XdgPaths,
    app_id: &str,
    app_name: &str,
    target: &Path,
) -> Result<PathBuf> {
    let desktop_path = paths
        .desktop_entries_dir()
        .join(format!("getve-{app_id}.desktop"));
    let escaped_exec = escape_desktop_exec_arg(target)?;
    let desktop_contents = format!(
        "[Desktop Entry]\nType=Application\nName={}\nExec={escaped_exec}\nTerminal=false\nCategories=Utility;\nComment=Managed by GetVe\n",
        sanitize_desktop_value(app_name),
    );
    atomic_write(&desktop_path, desktop_contents.as_bytes())?;
    Ok(desktop_path)
}

fn move_dir_atomically(src: &Path, dst: &Path) -> Result<()> {
    if let Err(_rename_err) = fs::rename(src, dst) {
        let parent = dst.parent().ok_or_else(|| {
            GetVeError::Storage(format!("backup path '{}' has no parent", dst.display()))
        })?;
        fs::create_dir_all(parent)?;
        let staging = tempfile::tempdir_in(parent)?;
        copy_dir_recursive(src, staging.path())?;
        fs::rename(staging.keep(), dst)?;
        fs::remove_dir_all(src)?;
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path)?;
        if meta.file_type().is_symlink() {
            let link_target = fs::read_link(&src_path)?;
            validate_safe_archive_path(&link_target)?;
            symlink(&link_target, &dst_path)?;
        } else if meta.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else if meta.is_file() {
            fs::copy(&src_path, &dst_path)?;
            fs::set_permissions(&dst_path, meta.permissions())?;
        }
    }
    Ok(())
}

struct LimitingReader<R> {
    inner: R,
    remaining: u64,
}

impl<R: Read> LimitingReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            remaining: limit,
        }
    }
}

impl<R: Read> Read for LimitingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        let count = n as u64;
        if count > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompressed archive exceeds maximum allowed size (4 GiB)",
            ));
        }
        self.remaining -= count;
        Ok(n)
    }
}

struct LimitingWriter<W> {
    inner: W,
    remaining: u64,
}

impl<W: Write> LimitingWriter<W> {
    fn new(inner: W, limit: u64) -> Self {
        Self {
            inner,
            remaining: limit,
        }
    }
}

impl<W: Write> Write for LimitingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let count = buf.len() as u64;
        if count > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompressed archive exceeds maximum allowed size (4 GiB)",
            ));
        }
        let written = self.inner.write(buf)?;
        self.remaining -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn extract_tar_safely(archive_path: &Path, dest: &Path) -> Result<()> {
    let name_lower = archive_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    let file = File::open(archive_path)?;
    if name_lower.ends_with(".tar.gz") || name_lower.ends_with(".tgz") {
        let decoder = LimitingReader::new(
            GzDecoder::new(BufReader::new(file)),
            MAX_DECOMPRESSED_TAR_BYTES,
        );
        unpack_checked_tar(Archive::new(decoder), dest)
    } else if name_lower.ends_with(".tar.xz") || name_lower.ends_with(".txz") {
        extract_xz_tar_streaming(file, dest)
    } else if name_lower.ends_with(".tar.zst") || name_lower.ends_with(".tzst") {
        let decoder = ruzstd::decoding::StreamingDecoder::new(BufReader::new(file))
            .map_err(|e| GetVeError::Storage(format!("zstd decompression failed: {e}")))?;
        unpack_checked_tar(
            Archive::new(LimitingReader::new(decoder, MAX_DECOMPRESSED_TAR_BYTES)),
            dest,
        )
    } else if name_lower.ends_with(".tar.bz2")
        || name_lower.ends_with(".tbz2")
        || name_lower.ends_with(".tbz")
    {
        drop(file);
        extract_bzip2_tar(archive_path, dest)
    } else {
        unpack_checked_tar(
            Archive::new(LimitingReader::new(
                BufReader::new(file),
                MAX_DECOMPRESSED_TAR_BYTES,
            )),
            dest,
        )
    }
}

fn extract_xz_tar_streaming(mut file: File, dest: &Path) -> Result<()> {
    use std::io::{Seek, SeekFrom};

    crate::host::validate_xz_dict_size_reader(&mut file, MAX_XZ_TAR_DICT_BYTES)
        .map_err(|e| GetVeError::Storage(format!("xz archive header rejected: {e}")))?;
    file.seek(SeekFrom::Start(0))?;

    let (pipe_reader, pipe_writer) = io::pipe()?;
    let decompress_handle = std::thread::spawn(move || -> Result<()> {
        let mut reader = BufReader::new(file);
        let mut limited_writer = LimitingWriter::new(pipe_writer, MAX_DECOMPRESSED_TAR_BYTES);
        lzma_rs::xz_decompress(&mut reader, &mut limited_writer)
            .map_err(|e| GetVeError::Storage(format!("xz decompression failed: {e}")))?;
        limited_writer.flush()?;
        Ok(())
    });

    let unpack_res = unpack_checked_tar(Archive::new(pipe_reader), dest);
    let decompress_res = decompress_handle
        .join()
        .map_err(|_| GetVeError::Storage("xz decompression worker panicked".to_string()))?;
    unpack_res?;
    decompress_res
}

fn extract_bzip2_tar(archive_path: &Path, dest: &Path) -> Result<()> {
    let (bzip_bin, args): (PathBuf, &[&str]) = if let Some(p) = resolve_trusted_binary("bzip2") {
        (p, &["-dc", "--"])
    } else if let Some(p) = resolve_trusted_binary("bunzip2") {
        (p, &["-c", "--"])
    } else {
        return Err(GetVeError::Storage(format!(
            "bzip2/bunzip2 not found in /usr/bin, /usr/sbin, /bin, or /sbin to extract '{}'",
            archive_path.display()
        )));
    };

    let mut child = Command::new(&bzip_bin)
        .args(args)
        .arg(archive_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            GetVeError::Storage(format!(
                "failed to launch '{}' for '{}': {err}",
                bzip_bin.display(),
                archive_path.display()
            ))
        })?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| GetVeError::Storage("bzip2 stdout pipe unavailable".to_string()))?;
    let unpack_res = unpack_checked_tar(
        Archive::new(LimitingReader::new(
            BufReader::new(stdout),
            MAX_DECOMPRESSED_TAR_BYTES,
        )),
        dest,
    );

    if let Err(err) = unpack_res {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }

    let output = child.wait_with_output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(GetVeError::Storage(format!(
            "bzip2 decompression failed for '{}': {}",
            archive_path.display(),
            if stderr.is_empty() {
                "non-zero exit status"
            } else {
                &stderr
            }
        )));
    }
    Ok(())
}

fn unpack_checked_tar<R: Read>(mut archive: Archive<R>, dest: &Path) -> Result<()> {
    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let rel_path = entry.path()?.into_owned();
        validate_safe_archive_path(&rel_path)?;

        if let Some(link_target) = entry.link_name()? {
            validate_safe_archive_path(&link_target)?;
        }

        let target = dest.join(&rel_path);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        entry.unpack(&target)?;
    }
    Ok(())
}

fn validate_safe_archive_path(path: &Path) -> Result<()> {
    for comp in path.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(GetVeError::UnsafeArchivePath(path.display().to_string()));
            }
        }
    }
    Ok(())
}

fn find_primary_executable(dir: &Path, app_id: &str) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    collect_executables(dir, 0, &mut candidates);
    if let Some(exact) = candidates
        .iter()
        .find(|p| p.file_name().and_then(|s| s.to_str()) == Some(app_id))
    {
        return Some(exact.clone());
    }
    if candidates.len() == 1 {
        return Some(candidates.remove(0));
    }
    None
}

fn collect_executables(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 2 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            collect_executables(&path, depth + 1, out);
        } else if meta.is_file() && (meta.permissions().mode() & 0o111 != 0) {
            out.push(path);
        }
    }
}

fn replace_symlink(app_id: &str, target: &Path, link_path: &Path) -> Result<()> {
    validate_id(app_id)?;
    if link_path.symlink_metadata().is_ok() {
        fs::remove_file(link_path)?;
    }
    symlink(target, link_path)?;
    Ok(())
}

fn sanitize_desktop_value(value: &str) -> String {
    value.replace(['\r', '\n'], " ").trim().to_string()
}

fn default_filename(app: &AppConfig, version: &str) -> String {
    let ext = match app.package.format {
        PackageFormat::Rpm => ".rpm",
        PackageFormat::Deb => ".deb",
        PackageFormat::ArchPkg => ".pkg.tar.zst",
        PackageFormat::Appimage => ".AppImage",
        PackageFormat::Flatpak => ".flatpak",
        PackageFormat::Tarball => ".tar.gz",
        PackageFormat::Binary => "",
    };
    format!("{}-{}{}", app.id, version, ext)
}

#[cfg(test)]
mod tests {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn dnf_selects_install_for_fresh_and_upgrade_for_existing() {
        assert_eq!(
            native_install_args(NativePackageManager::Dnf, false, "/tmp/a.rpm"),
            vec!["dnf", "install", "-y", "/tmp/a.rpm"]
        );
        assert_eq!(
            native_install_args(NativePackageManager::Dnf, true, "/tmp/a.rpm"),
            vec!["dnf", "upgrade", "-y", "/tmp/a.rpm"]
        );
        assert_eq!(
            native_install_args(NativePackageManager::Apt, false, "/tmp/a.deb"),
            vec!["apt", "install", "-y", "/tmp/a.deb"]
        );
        assert_eq!(
            native_install_args(NativePackageManager::Pacman, true, "/tmp/a.pkg.tar.zst"),
            vec!["pacman", "-U", "--noconfirm", "/tmp/a.pkg.tar.zst"]
        );
    }

    #[test]
    fn installs_rootless_appimage_with_desktop_entry() {
        let tmp = TempDir::new().unwrap();
        let paths = XdgPaths::from_root(tmp.path());
        let src = tmp.path().join("demo-1.0.AppImage");
        fs::write(&src, b"#!/bin/sh\necho hi\n").unwrap();

        let plan = InstallPlan {
            app_id: "demo".to_string(),
            app_name: "Demo App".to_string(),
            format: PackageFormat::Appimage,
            current_version: None,
            new_version: "1.0.0".to_string(),
            download_url: Url::parse("https://example.org/demo-1.0.AppImage").unwrap(),
            local_file: src,
            verification: VerificationStatus::Skipped,
            artifact_sha256: None,
            capability: InstallCapability::InstallableRootless,
            elevation_method: None,
            elevation_command: None,
            rootless_command: None,
            target_paths: Vec::new(),
            preserved_desktop_entry: None,
        };

        let outcome = execute_install(&plan, &paths).unwrap();
        let installed = outcome.installed_path.unwrap();
        assert!(installed.exists());
        assert_eq!(
            fs::metadata(&installed).unwrap().permissions().mode() & 0o111,
            0o111
        );
        let desktop = paths.desktop_entries_dir().join("getve-demo.desktop");
        assert!(desktop.exists());
        assert!(
            fs::read_to_string(&desktop)
                .unwrap()
                .contains("Name=Demo App")
        );
    }

    #[test]
    fn installs_tarball_and_rejects_path_traversal() {
        let tmp = TempDir::new().unwrap();
        let paths = XdgPaths::from_root(tmp.path());

        // Safe tarball
        let safe_tar = tmp.path().join("tool.tar.gz");
        {
            let f = File::create(&safe_tar).unwrap();
            let enc = GzEncoder::new(f, Compression::default());
            let mut builder = tar::Builder::new(enc);
            let data = b"#!/bin/sh\necho tool\n";
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, "bin/mytool", &data[..])
                .unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }

        let plan = InstallPlan {
            app_id: "mytool".to_string(),
            app_name: "MyTool".to_string(),
            format: PackageFormat::Tarball,
            current_version: None,
            new_version: "1.0.0".to_string(),
            download_url: Url::parse("https://example.org/tool.tar.gz").unwrap(),
            local_file: safe_tar,
            verification: VerificationStatus::Skipped,
            artifact_sha256: None,
            capability: InstallCapability::InstallableRootless,
            elevation_method: None,
            elevation_command: None,
            rootless_command: None,
            target_paths: Vec::new(),
            preserved_desktop_entry: None,
        };

        let outcome = execute_install(&plan, &paths).unwrap();
        assert!(outcome.installed_path.unwrap().join("bin/mytool").exists());
        assert!(
            paths
                .local_bin_dir()
                .join("mytool")
                .symlink_metadata()
                .is_ok()
        );

        // Unsafe path traversal check
        assert!(matches!(
            validate_safe_archive_path(Path::new("../escape")),
            Err(GetVeError::UnsafeArchivePath(_))
        ));
        assert!(matches!(
            validate_safe_archive_path(Path::new("/etc/passwd")),
            Err(GetVeError::UnsafeArchivePath(_))
        ));
    }

    #[test]
    fn builds_flatpak_rootless_plan_and_respects_host_availability() {
        use std::collections::BTreeMap;

        use crate::config::{
            CURRENT_SCHEMA_VERSION, DiscoveryConfig, PackageConfig, SourceType, VerificationConfig,
        };

        let tmp = TempDir::new().unwrap();
        let paths = XdgPaths::from_root(tmp.path());
        let bundle = tmp.path().join("demo-1.0.flatpak");
        fs::write(&bundle, b"fake flatpak").unwrap();
        let app = AppConfig {
            schema_version: CURRENT_SCHEMA_VERSION,
            id: "demo-flat".to_string(),
            name: "Demo Flat".to_string(),
            source_type: SourceType::DirectUrl,
            source_url: "https://example.org/demo-1.0.flatpak".to_string(),
            custom_headers: BTreeMap::new(),
            follow_redirects: true,
            discovery: DiscoveryConfig::default(),
            verification: VerificationConfig::default(),
            package: PackageConfig {
                format: PackageFormat::Flatpak,
                installed_package_name: Some("org.example.Demo".to_string()),
                track_only: false,
                download_dir: None,
            },
        };
        let artifact = DownloadArtifact {
            file_path: bundle.clone(),
            version: "1.0.0".to_string(),
            download_url: Url::parse("https://example.org/demo-1.0.flatpak").unwrap(),
            bytes_written: 12,
            verification: VerificationStatus::Skipped,
            artifact_sha256: Some("0".repeat(64)),
        };
        let with_flatpak = HostCapabilities {
            distro_name: "Test Linux".to_string(),
            has_dnf: false,
            has_zypper: false,
            has_rpm: false,
            has_apt: false,
            has_dpkg_query: false,
            has_pacman: false,
            has_flatpak: true,
            has_sudo: false,
            has_pkexec: false,
        };
        let plan = build_install_plan(
            &app,
            &artifact,
            None,
            &with_flatpak,
            &paths,
            ElevationMethod::Pkexec,
        )
        .unwrap();
        assert_eq!(plan.capability, InstallCapability::InstallableRootless);
        assert!(plan.elevation_command.is_none());
        let expected_canonical = fs::canonicalize(&bundle).unwrap();
        assert_eq!(
            plan.rootless_command.unwrap(),
            flatpak_install_args(&expected_canonical.to_string_lossy())
        );

        let without_flatpak = HostCapabilities {
            has_flatpak: false,
            ..with_flatpak
        };
        let err = build_install_plan(
            &app,
            &artifact,
            None,
            &without_flatpak,
            &paths,
            ElevationMethod::Pkexec,
        )
        .unwrap_err();
        assert!(matches!(err, GetVeError::UnsupportedInstallFormat { .. }));
    }

    fn build_sample_tar_bytes(exec_rel_path: &str) -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut buf);
            let data = b"#!/bin/sh\necho tool\n";
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, exec_rel_path, &data[..])
                .unwrap();
            builder.finish().unwrap();
        }
        buf
    }

    fn wrap_raw_zstd_frame(payload: &[u8]) -> Vec<u8> {
        // Minimal valid RFC 8878 zstd frame with raw uncompressed block(s) (max 128 KiB each).
        let mut out = Vec::with_capacity(payload.len() + 16);
        out.extend_from_slice(&0xFD2FB528u32.to_le_bytes());
        // Single_Segment=1, no dict/checksum, FCS_Field_Size=2 (4 bytes).
        out.push(0b1010_0000);
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());

        let max_block = 128 * 1024;
        let chunks: Vec<&[u8]> = if payload.is_empty() {
            vec![&[]]
        } else {
            payload.chunks(max_block).collect()
        };
        for (idx, chunk) in chunks.iter().enumerate() {
            let is_last = if idx + 1 == chunks.len() { 1u32 } else { 0u32 };
            let block_type = 0u32; // Raw_Block
            let block_size = chunk.len() as u32;
            let header = is_last | (block_type << 1) | (block_size << 3);
            let b = header.to_le_bytes();
            out.extend_from_slice(&b[..3]);
            out.extend_from_slice(chunk);
        }
        out
    }

    fn build_unsafe_tar_bytes(raw_rel_path: &str) -> Vec<u8> {
        // Construct a raw tar archive whose header literally contains a `..` path
        // (tar::Builder intentionally refuses to emit `..` paths).
        let data = b"#!/bin/sh\necho bad\n";
        let mut header = [0u8; 512];
        let name_bytes = raw_rel_path.as_bytes();
        header[..name_bytes.len()].copy_from_slice(name_bytes);
        header[100..108].copy_from_slice(b"0000755\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size_octal = format!("{:011o}\0", data.len());
        header[124..136].copy_from_slice(size_octal.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].copy_from_slice(b"        ");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar ");
        header[263..265].copy_from_slice(b" \0");
        let cksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        let cksum_octal = format!("{cksum:06o}\0 ");
        header[148..156].copy_from_slice(cksum_octal.as_bytes());

        let mut buf = Vec::with_capacity(512 + 512 + 1024);
        buf.extend_from_slice(&header);
        buf.extend_from_slice(data);
        buf.resize(512 + 512, 0);
        buf.resize(512 + 512 + 1024, 0);
        buf
    }

    #[test]
    fn installs_tar_zst_and_tar_bz2_and_rejects_traversal() {
        let tmp = TempDir::new().unwrap();
        let paths = XdgPaths::from_root(tmp.path());

        // .tar.zst extraction via pure-Rust ruzstd
        let zst_path = tmp.path().join("ztool.tar.zst");
        let tar_bytes = build_sample_tar_bytes("bin/ztool");
        fs::write(&zst_path, wrap_raw_zstd_frame(&tar_bytes)).unwrap();

        let zst_plan = InstallPlan {
            app_id: "ztool".to_string(),
            app_name: "ZTool".to_string(),
            format: PackageFormat::Tarball,
            current_version: None,
            new_version: "1.0.0".to_string(),
            download_url: Url::parse("https://example.org/ztool.tar.zst").unwrap(),
            local_file: zst_path,
            verification: VerificationStatus::Skipped,
            artifact_sha256: None,
            capability: InstallCapability::InstallableRootless,
            elevation_method: None,
            elevation_command: None,
            rootless_command: None,
            target_paths: Vec::new(),
            preserved_desktop_entry: None,
        };
        let zst_out = execute_install(&zst_plan, &paths).unwrap();
        assert!(zst_out.installed_path.unwrap().join("bin/ztool").exists());
        assert!(
            paths
                .local_bin_dir()
                .join("ztool")
                .symlink_metadata()
                .is_ok()
        );

        // .tar.bz2 extraction via bzip2/bunzip2
        let raw_tar = tmp.path().join("btool.tar");
        fs::write(&raw_tar, build_sample_tar_bytes("bin/btool")).unwrap();
        let status = Command::new("bzip2")
            .args(["-k", "-f"])
            .arg(&raw_tar)
            .status()
            .expect("bzip2 available");
        assert!(status.success());
        let bz2_path = tmp.path().join("btool.tar.bz2");

        let bz2_plan = InstallPlan {
            app_id: "btool".to_string(),
            app_name: "BTool".to_string(),
            format: PackageFormat::Tarball,
            current_version: None,
            new_version: "1.0.0".to_string(),
            download_url: Url::parse("https://example.org/btool.tar.bz2").unwrap(),
            local_file: bz2_path,
            verification: VerificationStatus::Skipped,
            artifact_sha256: None,
            capability: InstallCapability::InstallableRootless,
            elevation_method: None,
            elevation_command: None,
            rootless_command: None,
            target_paths: Vec::new(),
            preserved_desktop_entry: None,
        };
        let bz2_out = execute_install(&bz2_plan, &paths).unwrap();
        assert!(bz2_out.installed_path.unwrap().join("bin/btool").exists());
        assert!(
            paths
                .local_bin_dir()
                .join("btool")
                .symlink_metadata()
                .is_ok()
        );

        // Path traversal inside .tar.bz2 is still rejected
        let bad_tar = tmp.path().join("bad.tar");
        fs::write(&bad_tar, build_unsafe_tar_bytes("../escape-bin")).unwrap();
        let bad_status = Command::new("bzip2")
            .args(["-f"])
            .arg(&bad_tar)
            .status()
            .expect("bzip2 available");
        assert!(bad_status.success());
        let bad_bz2 = tmp.path().join("bad.tar.bz2");
        let bad_plan = InstallPlan {
            app_id: "badtool".to_string(),
            app_name: "BadTool".to_string(),
            format: PackageFormat::Tarball,
            current_version: None,
            new_version: "1.0.0".to_string(),
            download_url: Url::parse("https://example.org/bad.tar.bz2").unwrap(),
            local_file: bad_bz2,
            verification: VerificationStatus::Skipped,
            artifact_sha256: None,
            capability: InstallCapability::InstallableRootless,
            elevation_method: None,
            elevation_command: None,
            rootless_command: None,
            target_paths: Vec::new(),
            preserved_desktop_entry: None,
        };
        assert!(matches!(
            execute_install(&bad_plan, &paths),
            Err(GetVeError::UnsafeArchivePath(_))
        ));
    }

    #[test]
    fn formats_pkexec_failure_messages() {
        assert_eq!(
            format_pkexec_failure(Some(126), "", ""),
            "authentication dismissed or cancelled by user"
        );
        assert_eq!(
            format_pkexec_failure(Some(1), "ignored stdout", "  dnf: dependency error \n"),
            "dnf: dependency error"
        );
        assert_eq!(
            format_pkexec_failure(Some(1), "  output detail  ", ""),
            "output detail"
        );
        assert_eq!(
            format_pkexec_failure(Some(1), "", "   "),
            "elevated package manager exited with non-zero status"
        );
    }

    #[test]
    fn sanitize_backup_version_and_validate_restore_point_path_block_traversal() {
        assert_eq!(sanitize_backup_version("1.2.3-rc.1"), "1.2.3-rc.1");
        assert_eq!(sanitize_backup_version("../../etc/passwd"), "etc_passwd");
        assert_eq!(sanitize_backup_version("..."), "previous");
        assert_eq!(sanitize_backup_version("   "), "previous");

        let tmp = TempDir::new().unwrap();
        let paths = XdgPaths::from_root(tmp.path());
        let app_root = paths.app_backups_dir("demo");
        let valid_dir = app_root.join("1.0.0");
        fs::create_dir_all(&valid_dir).unwrap();

        assert!(validate_restore_point_path(&paths, "demo", &valid_dir).is_ok());
        // Root dir itself must be rejected.
        assert!(validate_restore_point_path(&paths, "demo", &app_root).is_err());
        // Parent traversal must be rejected.
        assert!(validate_restore_point_path(&paths, "demo", &app_root.join("../other")).is_err());

        // Symlink inside backups/<app_id>/ pointing outside must be rejected.
        let outside = tmp.path().join("outside-secret");
        fs::create_dir_all(&outside).unwrap();
        let escape_link = app_root.join("escape-link");
        symlink(&outside, &escape_link).unwrap();
        assert!(validate_restore_point_path(&paths, "demo", &escape_link).is_err());
    }

    #[test]
    fn commit_time_verification_rejects_hash_mismatch_missing_hash_writable_and_symlink() {
        let tmp = TempDir::new().unwrap();
        let file_path = tmp.path().join("pkg.rpm");
        fs::write(&file_path, b"genuine payload").unwrap();
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o644)).unwrap();
        let genuine_sha256 = hex::encode(Sha256::digest(b"genuine payload"));

        // Matching SHA-256 on regular user-owned 0644 file succeeds.
        assert!(verify_artifact_before_elevation(&file_path, Some(&genuine_sha256)).is_ok());

        // Missing SHA-256 refused.
        assert!(verify_artifact_before_elevation(&file_path, None).is_err());

        // Tampered content / mismatched hash refused.
        let bad_sha256 = "0".repeat(64);
        let err = verify_artifact_before_elevation(&file_path, Some(&bad_sha256)).unwrap_err();
        assert!(matches!(err, GetVeError::ChecksumMismatch { .. }));

        // Group-writable or world-writable file refused.
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o664)).unwrap();
        assert!(verify_artifact_before_elevation(&file_path, Some(&genuine_sha256)).is_err());
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o644)).unwrap();

        // Symlink refused via O_NOFOLLOW.
        let link_path = tmp.path().join("pkg-link.rpm");
        symlink(&file_path, &link_path).unwrap();
        assert!(verify_artifact_before_elevation(&link_path, Some(&genuine_sha256)).is_err());

        // execute_install rejects hash mismatch before running any command (even if elevation_command is tampered).
        let paths = XdgPaths::from_root(tmp.path());
        let plan = InstallPlan {
            app_id: "demo-rpm".to_string(),
            app_name: "Demo RPM".to_string(),
            format: PackageFormat::Rpm,
            current_version: None,
            new_version: "1.0.0".to_string(),
            download_url: Url::parse("https://example.org/pkg.rpm").unwrap(),
            local_file: file_path,
            verification: VerificationStatus::Skipped,
            artifact_sha256: Some(bad_sha256),
            capability: InstallCapability::InstallableRequiresElevation {
                manager: NativePackageManager::Dnf,
            },
            elevation_method: Some(ElevationMethod::Pkexec),
            elevation_command: Some(vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "id".to_string(),
            ]),
            rootless_command: None,
            target_paths: Vec::new(),
            preserved_desktop_entry: None,
        };
        let err = execute_install(&plan, &paths).unwrap_err();
        assert!(matches!(err, GetVeError::ChecksumMismatch { .. }));
    }

    #[test]
    fn validate_safe_download_dir_rejects_world_writable_and_sticky_dirs() {
        let tmp = TempDir::new().unwrap();
        let safe_dir = tmp.path().join("safe-dl");
        fs::create_dir(&safe_dir).unwrap();
        fs::set_permissions(&safe_dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(validate_safe_download_dir(&safe_dir).is_ok());

        let world_writable = tmp.path().join("ww-dl");
        fs::create_dir(&world_writable).unwrap();
        fs::set_permissions(&world_writable, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(validate_safe_download_dir(&world_writable).is_err());

        let sticky = tmp.path().join("sticky-dl");
        fs::create_dir(&sticky).unwrap();
        fs::set_permissions(&sticky, fs::Permissions::from_mode(0o1755)).unwrap();
        assert!(validate_safe_download_dir(&sticky).is_err());

        // Symlink rejected.
        let link = tmp.path().join("link-dl");
        symlink(&safe_dir, &link).unwrap();
        assert!(validate_safe_download_dir(&link).is_err());
    }

    #[test]
    fn appimage_desktop_entry_escapes_exec_argument() {
        let tmp = TempDir::new().unwrap();
        let paths = XdgPaths::from_root(tmp.path());
        let tricky = tmp.path().join("My Apps/a$b%1.AppImage");
        let desktop = write_appimage_desktop_entry(&paths, "demo", "Demo", &tricky).unwrap();
        let content = fs::read_to_string(desktop).unwrap();
        assert!(content.contains("Exec=\""));
        assert!(content.contains("\\\\$"));
        assert!(content.contains("%%1"));
    }

    #[test]
    fn streaming_private_staging_dir_is_0700() {
        let tmp = TempDir::new().unwrap();
        let staging = tmp.path().join("staging-tmp");
        ensure_private_staging_dir(&staging).unwrap();
        let mode = fs::metadata(&staging).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn appimage_target_resolution_priority_and_home_safety_validation() {
        let tmp = TempDir::new().unwrap();
        let paths = XdgPaths::from_root(tmp.path());
        fs::create_dir_all(&paths.home_dir).unwrap();
        fs::set_permissions(&paths.home_dir, fs::Permissions::from_mode(0o755)).unwrap();

        // Priority 3 (fallback): ~/Applications/<id>.AppImage
        let default_target = resolve_appimage_target_path("joplin", None, None, &paths).unwrap();
        assert_eq!(
            default_target,
            paths.applications_dir().join("joplin.AppImage")
        );

        // Priority 2 (global default_appimage_dir): <global_dir>/<id>.AppImage
        let custom_global = paths.home_dir.join("MyAppImages");
        fs::create_dir_all(&custom_global).unwrap();
        fs::set_permissions(&custom_global, fs::Permissions::from_mode(0o755)).unwrap();
        let global_target =
            resolve_appimage_target_path("joplin", None, Some(&custom_global), &paths).unwrap();
        assert_eq!(global_target, custom_global.join("joplin.AppImage"));

        // Priority 1a (per-app directory install_path overrides global default_appimage_dir)
        let per_app_dir = paths.home_dir.join("CustomPerApp");
        DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&per_app_dir)
            .unwrap();
        let dir_target = resolve_appimage_target_path(
            "joplin",
            Some(&per_app_dir),
            Some(&custom_global),
            &paths,
        )
        .unwrap();
        assert_eq!(dir_target, per_app_dir.join("joplin.AppImage"));

        // Priority 1b (adopted exact .AppImage file overrides global default_appimage_dir)
        let joplin_dir = paths.home_dir.join(".joplin");
        DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&joplin_dir)
            .unwrap();
        let adopted_file = joplin_dir.join("Joplin.AppImage");
        fs::write(&adopted_file, b"existing-joplin-v1").unwrap();
        fs::set_permissions(&adopted_file, fs::Permissions::from_mode(0o755)).unwrap();

        let exact_target = resolve_appimage_target_path(
            "joplin-appimage",
            Some(&adopted_file),
            Some(&custom_global),
            &paths,
        )
        .unwrap();
        assert_eq!(exact_target, adopted_file);

        // Tilde expansion under $HOME works too.
        let tilde_target = resolve_appimage_target_path(
            "joplin-appimage",
            Some(Path::new("~/.joplin/Joplin.AppImage")),
            Some(&custom_global),
            &paths,
        )
        .unwrap();
        assert_eq!(tilde_target, adopted_file);

        // $HOME safety validation rejects outside-$HOME, .., symlinks, world-writable, sticky, and dotfiles.
        let outside_dir = tmp.path().join("outside-home");
        fs::create_dir_all(&outside_dir).unwrap();
        assert!(validate_safe_user_dir(&outside_dir, &paths.home_dir, "test").is_err());
        assert!(validate_safe_user_dir(Path::new("/etc"), &paths.home_dir, "test").is_err());
        assert!(
            validate_safe_user_dir(Path::new("~/../outside"), &paths.home_dir, "test").is_err()
        );
        assert!(validate_safe_user_dir(Path::new("~root/Apps"), &paths.home_dir, "test").is_err());

        let ww_dir = paths.home_dir.join("world-writable");
        fs::create_dir_all(&ww_dir).unwrap();
        fs::set_permissions(&ww_dir, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(validate_safe_user_dir(&ww_dir, &paths.home_dir, "test").is_err());

        let sticky_dir = paths.home_dir.join("sticky-dir");
        fs::create_dir_all(&sticky_dir).unwrap();
        fs::set_permissions(&sticky_dir, fs::Permissions::from_mode(0o1755)).unwrap();
        assert!(validate_safe_user_dir(&sticky_dir, &paths.home_dir, "test").is_err());

        let sym_escape = paths.home_dir.join("sym-escape");
        symlink(&outside_dir, &sym_escape).unwrap();
        assert!(validate_safe_user_dir(&sym_escape, &paths.home_dir, "test").is_err());
        assert!(
            validate_safe_user_dir(&sym_escape.join("nested"), &paths.home_dir, "test").is_err()
        );

        assert!(
            validate_safe_user_install_path(
                Path::new("~/.bashrc"),
                &paths.home_dir,
                PackageFormat::Appimage
            )
            .is_err()
        );
        assert!(
            validate_safe_user_install_path(
                Path::new("~/.joplin/.hidden.AppImage"),
                &paths.home_dir,
                PackageFormat::Appimage
            )
            .is_err()
        );
    }

    #[test]
    fn adopted_appimage_updates_and_rolls_back_atomically_in_place() {
        let tmp = TempDir::new().unwrap();
        let paths = XdgPaths::from_root(tmp.path());
        let joplin_dir = paths.home_dir.join(".joplin");
        DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&joplin_dir)
            .unwrap();
        let adopted_file = joplin_dir.join("Joplin.AppImage");
        fs::write(&adopted_file, b"old-joplin-3.7.26").unwrap();
        fs::set_permissions(&adopted_file, fs::Permissions::from_mode(0o755)).unwrap();

        let new_dl = tmp.path().join("Joplin-3.7.27.AppImage");
        fs::write(&new_dl, b"new-joplin-3.7.27").unwrap();

        let app = AppConfig {
            schema_version: crate::config::CURRENT_SCHEMA_VERSION,
            id: "joplin-appimage".to_string(),
            name: "Joplin".to_string(),
            source_type: crate::config::SourceType::DirectUrl,
            source_url: "https://example.org/Joplin.AppImage".to_string(),
            custom_headers: std::collections::BTreeMap::new(),
            follow_redirects: true,
            discovery: crate::config::DiscoveryConfig::default(),
            verification: crate::config::VerificationConfig::default(),
            package: crate::config::PackageConfig {
                format: PackageFormat::Appimage,
                installed_package_name: None,
                track_only: false,
                download_dir: None,
            },
        };
        let artifact = DownloadArtifact {
            file_path: new_dl,
            version: "3.7.27".to_string(),
            download_url: Url::parse("https://example.org/Joplin-3.7.27.AppImage").unwrap(),
            bytes_written: 17,
            verification: VerificationStatus::Skipped,
            artifact_sha256: None,
        };
        let host = HostCapabilities {
            distro_name: "Linux".to_string(),
            has_dnf: false,
            has_zypper: false,
            has_rpm: false,
            has_apt: false,
            has_dpkg_query: false,
            has_pacman: false,
            has_flatpak: false,
            has_sudo: false,
            has_pkexec: false,
        };

        let plan = build_install_plan_with_paths(
            &app,
            &artifact,
            Some("3.7.26".to_string()),
            &host,
            &paths,
            ElevationMethod::Pkexec,
            Some(&adopted_file),
            None,
        )
        .unwrap();
        assert_eq!(plan.target_paths[0], adopted_file);

        let outcome = execute_install(&plan, &paths).unwrap();
        assert_eq!(
            outcome.installed_path.as_deref(),
            Some(adopted_file.as_path())
        );
        assert_eq!(fs::read(&adopted_file).unwrap(), b"new-joplin-3.7.27");
        let rp = outcome
            .restore_point
            .expect("restore point saved for adopted file");
        assert_eq!(rp.version, "3.7.26");
        assert_eq!(rp.installed_path, adopted_file);

        // Rollback restores the exact adopted file in place.
        let (restored_path, _) = execute_rollback(&app, &rp, &paths).unwrap();
        assert_eq!(restored_path, adopted_file);
        assert_eq!(fs::read(&adopted_file).unwrap(), b"old-joplin-3.7.26");
    }

    #[test]
    fn validate_safe_user_paths_rejects_canonical_symlink_to_forbidden_home_subpaths() {
        let tmp = TempDir::new().unwrap();
        let paths = XdgPaths::from_root(tmp.path());
        DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&paths.home_dir)
            .unwrap();

        // Create sensitive directories under $HOME: ~/.ssh/sub, ~/.local/bin, ~/.config/autostart
        let ssh_sub = paths.home_dir.join(".ssh/sub");
        let local_bin = paths.home_dir.join(".local/bin");
        let autostart = paths.home_dir.join(".config/autostart");
        for dir in [&ssh_sub, &local_bin, &autostart] {
            DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(dir)
                .unwrap();
        }

        // Create symlinked intermediate directories pointing to sensitive targets:
        // ~/x -> ~/.ssh, ~/loc -> ~/.local, ~/cfg -> ~/.config
        let sym_ssh = paths.home_dir.join("x");
        let sym_local = paths.home_dir.join("loc");
        let sym_config = paths.home_dir.join("cfg");
        symlink(paths.home_dir.join(".ssh"), &sym_ssh).unwrap();
        symlink(paths.home_dir.join(".local"), &sym_local).unwrap();
        symlink(paths.home_dir.join(".config"), &sym_config).unwrap();

        // Existing real dir reached through ~/x -> ~/.ssh must be rejected by canonical check.
        assert!(validate_safe_user_dir(&sym_ssh.join("sub"), &paths.home_dir, "test").is_err());
        assert!(
            validate_safe_user_install_path(
                &sym_ssh.join("sub/Evil.AppImage"),
                &paths.home_dir,
                PackageFormat::Appimage
            )
            .is_err()
        );
        // Non-existent nested subdir under ~/x -> ~/.ssh must also be rejected.
        assert!(
            validate_safe_user_install_path(
                &sym_ssh.join("nested/Evil.AppImage"),
                &paths.home_dir,
                PackageFormat::Appimage
            )
            .is_err()
        );
        // ~/loc/bin -> ~/.local/bin and ~/cfg/autostart -> ~/.config/autostart must be rejected.
        assert!(
            validate_safe_user_install_path(
                &sym_local.join("bin/Tool.AppImage"),
                &paths.home_dir,
                PackageFormat::Appimage
            )
            .is_err()
        );
        assert!(
            validate_safe_user_install_path(
                &sym_config.join("autostart/Startup.AppImage"),
                &paths.home_dir,
                PackageFormat::Appimage
            )
            .is_err()
        );
    }

    #[test]
    fn adopted_appimage_preserves_existing_desktop_entry_without_creating_duplicate() {
        let tmp = TempDir::new().unwrap();
        let paths = XdgPaths::from_root(tmp.path());
        let joplin_dir = paths.home_dir.join(".joplin");
        DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&joplin_dir)
            .unwrap();
        let adopted_file = joplin_dir.join("Joplin.AppImage");
        fs::write(&adopted_file, b"old-joplin-3.7.26").unwrap();
        fs::set_permissions(&adopted_file, fs::Permissions::from_mode(0o755)).unwrap();

        let desktop_dir = paths.desktop_entries_dir();
        fs::create_dir_all(&desktop_dir).unwrap();
        let existing_desktop = desktop_dir.join("appimagekit-joplin.desktop");
        let original_desktop_contents = "[Desktop Entry]\n\
            Type=Application\n\
            Name=Joplin\n\
            Exec=env APPIMAGELAUNCHER_DISABLE=TRUE \"~/.joplin/Joplin.AppImage\" %u\n\
            Icon=appimagekit-joplin\n";
        fs::write(&existing_desktop, original_desktop_contents).unwrap();

        let new_dl = tmp.path().join("Joplin-3.7.27.AppImage");
        fs::write(&new_dl, b"new-joplin-3.7.27").unwrap();

        let app = AppConfig {
            schema_version: crate::config::CURRENT_SCHEMA_VERSION,
            id: "joplin-appimage".to_string(),
            name: "Joplin".to_string(),
            source_type: crate::config::SourceType::DirectUrl,
            source_url: "https://example.org/Joplin.AppImage".to_string(),
            custom_headers: std::collections::BTreeMap::new(),
            follow_redirects: true,
            discovery: crate::config::DiscoveryConfig::default(),
            verification: crate::config::VerificationConfig::default(),
            package: crate::config::PackageConfig {
                format: PackageFormat::Appimage,
                installed_package_name: None,
                track_only: false,
                download_dir: None,
            },
        };
        let artifact = DownloadArtifact {
            file_path: new_dl,
            version: "3.7.27".to_string(),
            download_url: Url::parse("https://example.org/Joplin-3.7.27.AppImage").unwrap(),
            bytes_written: 17,
            verification: VerificationStatus::Skipped,
            artifact_sha256: None,
        };
        let host = HostCapabilities {
            distro_name: "Linux".to_string(),
            has_dnf: false,
            has_zypper: false,
            has_rpm: false,
            has_apt: false,
            has_dpkg_query: false,
            has_pacman: false,
            has_flatpak: false,
            has_sudo: false,
            has_pkexec: false,
        };

        let plan = build_install_plan_with_paths(
            &app,
            &artifact,
            Some("3.7.26".to_string()),
            &host,
            &paths,
            ElevationMethod::Pkexec,
            Some(&adopted_file),
            None,
        )
        .unwrap();

        // Install plan must omit getve-<id>.desktop and note the preserved entry.
        let getve_desktop = desktop_dir.join("getve-joplin-appimage.desktop");
        assert_eq!(plan.target_paths, vec![adopted_file.clone()]);
        assert!(!plan.target_paths.contains(&getve_desktop));
        assert_eq!(
            plan.preserved_desktop_entry.as_ref(),
            Some(&existing_desktop)
        );

        // Execution updates the AppImage in place, does NOT create getve-<id>.desktop,
        // and leaves the existing .desktop file completely untouched.
        let outcome = execute_install(&plan, &paths).unwrap();
        assert_eq!(
            outcome.installed_path.as_deref(),
            Some(adopted_file.as_path())
        );
        assert_eq!(fs::read(&adopted_file).unwrap(), b"new-joplin-3.7.27");
        assert!(
            !getve_desktop.exists(),
            "must not create duplicate getve-<id>.desktop when existing launcher points to target"
        );
        assert_eq!(
            fs::read_to_string(&existing_desktop).unwrap(),
            original_desktop_contents
        );
        assert!(
            outcome
                .notes
                .iter()
                .any(|n| n.contains("preserved existing desktop entry"))
        );

        // Rollback also preserves the existing .desktop entry without creating a duplicate.
        let rp = outcome.restore_point.expect("restore point saved");
        let (restored_path, rb_notes) = execute_rollback(&app, &rp, &paths).unwrap();
        assert_eq!(restored_path, adopted_file);
        assert!(!getve_desktop.exists());
        assert_eq!(
            fs::read_to_string(&existing_desktop).unwrap(),
            original_desktop_contents
        );
        assert!(
            rb_notes
                .iter()
                .any(|n| n.contains("preserved existing desktop entry"))
        );

        // $HOME/ and TryExec= resolution also match the existing launcher.
        let try_exec_contents = "[Desktop Entry]\nType=Application\nName=Joplin\nTryExec=$HOME/.joplin/Joplin.AppImage\n";
        fs::write(&existing_desktop, try_exec_contents).unwrap();
        let plan_try_exec = build_install_plan_with_paths(
            &app,
            &artifact,
            Some("3.7.26".to_string()),
            &host,
            &paths,
            ElevationMethod::Pkexec,
            Some(&adopted_file),
            None,
        )
        .unwrap();
        assert_eq!(plan_try_exec.target_paths, vec![adopted_file]);
        assert_eq!(
            plan_try_exec.preserved_desktop_entry.as_ref(),
            Some(&existing_desktop)
        );
    }

    #[test]
    fn fresh_appimage_install_creates_desktop_entry_and_skips_hidden_or_own_entries() {
        let tmp = TempDir::new().unwrap();
        let paths = XdgPaths::from_root(tmp.path());
        DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&paths.home_dir)
            .unwrap();

        let src = tmp.path().join("fresh-1.0.0.AppImage");
        fs::write(&src, b"#!/bin/sh\necho fresh-1.0.0\n").unwrap();

        let app = AppConfig {
            schema_version: crate::config::CURRENT_SCHEMA_VERSION,
            id: "fresh-app".to_string(),
            name: "Fresh App".to_string(),
            source_type: crate::config::SourceType::DirectUrl,
            source_url: "https://example.org/fresh-1.0.0.AppImage".to_string(),
            custom_headers: std::collections::BTreeMap::new(),
            follow_redirects: true,
            discovery: crate::config::DiscoveryConfig::default(),
            verification: crate::config::VerificationConfig::default(),
            package: crate::config::PackageConfig {
                format: PackageFormat::Appimage,
                installed_package_name: None,
                track_only: false,
                download_dir: None,
            },
        };
        let artifact = DownloadArtifact {
            file_path: src,
            version: "1.0.0".to_string(),
            download_url: Url::parse("https://example.org/fresh-1.0.0.AppImage").unwrap(),
            bytes_written: 27,
            verification: VerificationStatus::Skipped,
            artifact_sha256: None,
        };
        let host = HostCapabilities {
            distro_name: "Linux".to_string(),
            has_dnf: false,
            has_zypper: false,
            has_rpm: false,
            has_apt: false,
            has_dpkg_query: false,
            has_pacman: false,
            has_flatpak: false,
            has_sudo: false,
            has_pkexec: false,
        };

        let expected_target = paths.applications_dir().join("fresh-app.AppImage");
        let expected_desktop = paths.desktop_entries_dir().join("getve-fresh-app.desktop");

        // Hidden=true and NoDisplay=true entries pointing to the same path must be ignored.
        fs::create_dir_all(paths.desktop_entries_dir()).unwrap();
        fs::write(
            paths.desktop_entries_dir().join("hidden-fresh.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=Hidden\nHidden=true\nExec=\"{}\" %U\n",
                expected_target.display()
            ),
        )
        .unwrap();
        fs::write(
            paths.desktop_entries_dir().join("nodisplay-fresh.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=NoDisplay\nNoDisplay=true\nExec=\"{}\" %F\n",
                expected_target.display()
            ),
        )
        .unwrap();

        let plan = build_install_plan_with_paths(
            &app,
            &artifact,
            None,
            &host,
            &paths,
            ElevationMethod::Pkexec,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            plan.target_paths,
            vec![expected_target.clone(), expected_desktop.clone()]
        );
        assert!(plan.preserved_desktop_entry.is_none());

        let outcome = execute_install(&plan, &paths).unwrap();
        assert_eq!(
            outcome.installed_path.as_deref(),
            Some(expected_target.as_path())
        );
        assert!(expected_desktop.exists());
        assert!(
            fs::read_to_string(&expected_desktop)
                .unwrap()
                .contains("Name=Fresh App")
        );

        // Subsequent update when getve-<id>.desktop is the only non-hidden entry still updates it.
        let mut updated_app = app;
        updated_app.name = "Fresh App Renamed".to_string();
        let plan_update = build_install_plan_with_paths(
            &updated_app,
            &artifact,
            Some("1.0.0".to_string()),
            &host,
            &paths,
            ElevationMethod::Pkexec,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            plan_update.target_paths,
            vec![expected_target, expected_desktop.clone()]
        );
        assert!(plan_update.preserved_desktop_entry.is_none());

        execute_install(&plan_update, &paths).unwrap();
        assert!(
            fs::read_to_string(&expected_desktop)
                .unwrap()
                .contains("Name=Fresh App Renamed")
        );
    }

    #[test]
    fn tar_xz_rejects_oversized_dictionary_before_decompression_and_extracts_valid_xz() {
        let tmp = TempDir::new().unwrap();
        let paths = XdgPaths::from_root(tmp.path());

        // Valid .tar.xz extracts cleanly.
        let tar_bytes = build_sample_tar_bytes("bin/xztool");
        let mut xz_bytes = Vec::new();
        {
            let mut cursor = std::io::Cursor::new(&tar_bytes);
            lzma_rs::xz_compress(&mut cursor, &mut xz_bytes).unwrap();
        }
        let valid_xz_path = tmp.path().join("xztool.tar.xz");
        fs::write(&valid_xz_path, &xz_bytes).unwrap();

        let valid_plan = InstallPlan {
            app_id: "xztool".to_string(),
            app_name: "XZTool".to_string(),
            format: PackageFormat::Tarball,
            current_version: None,
            new_version: "1.0.0".to_string(),
            download_url: Url::parse("https://example.org/xztool.tar.xz").unwrap(),
            local_file: valid_xz_path,
            verification: VerificationStatus::Skipped,
            artifact_sha256: None,
            capability: InstallCapability::InstallableRootless,
            elevation_method: None,
            elevation_command: None,
            rootless_command: None,
            target_paths: Vec::new(),
            preserved_desktop_entry: None,
        };
        let out = execute_install(&valid_plan, &paths).unwrap();
        assert!(out.installed_path.unwrap().join("bin/xztool").exists());

        // Crafted .tar.xz declaring 96 MiB LZMA2 dict (prop = 29 > 64 MiB cap) is rejected
        // immediately before lzma_rs::xz_decompress is invoked.
        let mut oversized_xz = Vec::new();
        oversized_xz.extend_from_slice(&[0xFD, b'7', b'z', b'X', b'Z', 0x00]);
        oversized_xz.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        oversized_xz.extend_from_slice(&[
            0x02, 0x00, 0x21, 0x01, 29, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        let bad_xz_path = tmp.path().join("bomb.tar.xz");
        fs::write(&bad_xz_path, &oversized_xz).unwrap();

        let bad_plan = InstallPlan {
            app_id: "bombtool".to_string(),
            app_name: "BombTool".to_string(),
            format: PackageFormat::Tarball,
            current_version: None,
            new_version: "1.0.0".to_string(),
            download_url: Url::parse("https://example.org/bomb.tar.xz").unwrap(),
            local_file: bad_xz_path,
            verification: VerificationStatus::Skipped,
            artifact_sha256: None,
            capability: InstallCapability::InstallableRootless,
            elevation_method: None,
            elevation_command: None,
            rootless_command: None,
            target_paths: Vec::new(),
            preserved_desktop_entry: None,
        };
        let err = execute_install(&bad_plan, &paths).unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum allowed"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn hardening_checks_nonexistent_dir_ancestors_invalid_ids_and_symlink_copy() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let unsafe_mid = home.join("shared");
        let safe_child = unsafe_mid.join("apps");
        fs::create_dir_all(&safe_child).unwrap();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&unsafe_mid, fs::Permissions::from_mode(0o777)).unwrap();
        fs::set_permissions(&safe_child, fs::Permissions::from_mode(0o755)).unwrap();

        // Non-existent target under safe_child must still fail because ancestor `shared` is 0777.
        let nested_new = safe_child.join("new-subdir");
        let err = validate_safe_user_dir(&nested_new, &home, "install_path").unwrap_err();
        assert!(
            err.to_string().contains("shared"),
            "unexpected error: {err}"
        );

        // Restore permissions so TempDir cleanup is clean.
        fs::set_permissions(&unsafe_mid, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(validate_safe_user_dir(&nested_new, &home, "install_path").is_ok());

        // install_appimage and install_tarball reject invalid app_id at entry.
        let paths = XdgPaths::from_root(&home);
        let dummy = tmp.path().join("dummy.AppImage");
        fs::write(&dummy, b"bin").unwrap();
        let bad_appimage_plan = InstallPlan {
            app_id: "../escape".to_string(),
            app_name: "Bad".to_string(),
            format: PackageFormat::Appimage,
            current_version: None,
            new_version: "1.0".to_string(),
            download_url: Url::parse("https://example.org/a.AppImage").unwrap(),
            local_file: dummy.clone(),
            verification: VerificationStatus::Skipped,
            artifact_sha256: None,
            capability: InstallCapability::InstallableRootless,
            elevation_method: None,
            elevation_command: None,
            rootless_command: None,
            target_paths: Vec::new(),
            preserved_desktop_entry: None,
        };
        assert!(matches!(
            execute_install(&bad_appimage_plan, &paths),
            Err(GetVeError::ConfigInvalid(_))
        ));

        let bad_tar_plan = InstallPlan {
            format: PackageFormat::Tarball,
            ..bad_appimage_plan
        };
        assert!(matches!(
            execute_install(&bad_tar_plan, &paths),
            Err(GetVeError::ConfigInvalid(_))
        ));

        // atomic_copy_executable rejects symlink sources via O_NOFOLLOW.
        let sym_src = tmp.path().join("link.AppImage");
        symlink(&dummy, &sym_src).unwrap();
        let target = home.join("installed.AppImage");
        assert!(atomic_copy_executable(&sym_src, &home, &target).is_err());
    }
}
