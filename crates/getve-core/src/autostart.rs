use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{GetVeError, Result};
use crate::storage::{Storage, atomic_write};

pub const AUTOSTART_DESKTOP_FILENAME: &str = "io.github.pedropetrocelli.getve.desktop";

/// Result of enabling, updating, or disabling the user's XDG autostart `.desktop` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutostartSyncOutcome {
    pub enabled: bool,
    pub entry_path: PathBuf,
    pub exec_path: Option<PathBuf>,
    pub start_minimized: bool,
}

/// Returns the XDG autostart `.desktop` file path (`~/.config/autostart/io.github.pedropetrocelli.getve.desktop`).
pub fn autostart_entry_path(storage: &Storage) -> PathBuf {
    storage
        .paths()
        .autostart_dir()
        .join(AUTOSTART_DESKTOP_FILENAME)
}

/// Resolves the `getve-gui` executable path for the XDG autostart entry:
/// explicit path -> non-empty `APPIMAGE` -> `current_exe()` if `getve-gui` ->
/// sibling `getve-gui` next to `current_exe()` -> `getve-gui` on `PATH`.
pub fn resolve_gui_exec_path(explicit: Option<&Path>) -> Result<PathBuf> {
    resolve_gui_exec_path_with_env(
        explicit,
        env::current_exe().ok(),
        env::var_os("PATH"),
        env::var_os("APPIMAGE"),
    )
}

fn resolve_gui_exec_path_with_env(
    explicit: Option<&Path>,
    current_exe: Option<PathBuf>,
    path_env: Option<OsString>,
    appimage_env: Option<OsString>,
) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return canonicalize_exec_path(path);
    }

    if let Some(appimage) = appimage_env
        .as_deref()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let path = PathBuf::from(appimage);
        return canonicalize_exec_path(&path);
    }

    if let Some(exe) = current_exe {
        if exe.file_name().and_then(|n| n.to_str()) == Some("getve-gui") && is_executable_file(&exe)
        {
            return canonicalize_exec_path(&exe);
        }
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("getve-gui");
            if is_executable_file(&sibling) {
                return canonicalize_exec_path(&sibling);
            }
        }
    }

    if let Some(path_var) = path_env {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("getve-gui");
            if is_executable_file(&candidate) {
                return canonicalize_exec_path(&candidate);
            }
        }
    }

    Err(GetVeError::Autostart(
        "could not locate the 'getve-gui' binary via APPIMAGE, current executable, or PATH"
            .to_string(),
    ))
}

fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

fn validate_exec_path(path: &Path) -> Result<&str> {
    if !path.is_absolute() {
        return Err(GetVeError::Autostart(format!(
            "executable path must be absolute (got '{}')",
            path.display()
        )));
    }
    let s = path
        .to_str()
        .ok_or_else(|| GetVeError::Autostart("executable path is not valid UTF-8".to_string()))?;
    if s.trim().is_empty() {
        return Err(GetVeError::Autostart(
            "executable path must not be empty".to_string(),
        ));
    }
    if s.contains('\n') || s.contains('\r') || s.contains('\0') {
        return Err(GetVeError::Autostart(
            "executable path must not contain newlines or NUL bytes".to_string(),
        ));
    }
    Ok(s)
}

fn canonicalize_exec_path(path: &Path) -> Result<PathBuf> {
    validate_exec_path(path)?;
    if path.exists() {
        let canonical = fs::canonicalize(path).map_err(|err| {
            GetVeError::Autostart(format!(
                "failed to canonicalize executable path '{}': {err}",
                path.display()
            ))
        })?;
        validate_exec_path(&canonical)?;
        return Ok(canonical);
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(GetVeError::Autostart(format!(
            "executable path must not contain '..' components (got '{}')",
            path.display()
        )));
    }
    Ok(path.to_path_buf())
}

/// Escapes an executable path for a FreeDesktop `.desktop` `Exec=` key according to the
/// Desktop Entry Specification.
pub fn escape_desktop_exec_arg(path: &Path) -> Result<String> {
    let raw = validate_exec_path(path)?;
    // Desktop Entry Exec field codes expand `%` even inside double quotes.
    let spec_escaped = raw.replace('%', "%%");
    let needs_quoting = spec_escaped.chars().any(|c| {
        matches!(
            c,
            ' ' | '\t'
                | '"'
                | '\''
                | '\\'
                | '>'
                | '<'
                | '~'
                | '|'
                | '&'
                | ';'
                | '$'
                | '*'
                | '?'
                | '#'
                | '('
                | ')'
                | '`'
        )
    });

    if !needs_quoting {
        return Ok(spec_escaped);
    }

    // Per the Desktop Entry Specification, inside double quotes in Exec=:
    // `"`, `` ` ``, `$`, and `\` must be escaped with `\`, and because the
    // desktop file parser processes backslash escapes first, each literal `\`
    // requires doubling (`\\\\` for a literal backslash, `\\"` for `"`).
    let mut quoted = String::with_capacity(spec_escaped.len() + 2);
    quoted.push('"');
    for ch in spec_escaped.chars() {
        match ch {
            '\\' => quoted.push_str("\\\\\\\\"),
            '"' => quoted.push_str("\\\\\""),
            '`' => quoted.push_str("\\\\`"),
            '$' => quoted.push_str("\\\\$"),
            _ => quoted.push(ch),
        }
    }
    quoted.push('"');
    Ok(quoted)
}

/// Renders the XDG autostart `.desktop` entry for GetVe.
pub fn render_autostart_desktop_entry(exec_path: &Path, start_minimized: bool) -> Result<String> {
    let escaped = escape_desktop_exec_arg(exec_path)?;
    let exec_line = if start_minimized {
        format!("{escaped} --minimized")
    } else {
        escaped
    };

    Ok(format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Version=1.0\n\
         Name=GetVe\n\
         GenericName=Application Updater\n\
         Comment=User-driven Linux application updater\n\
         Exec={exec_line}\n\
         Icon=io.github.pedropetrocelli.getve\n\
         Terminal=false\n\
         Categories=System;\n\
         StartupNotify=false\n\
         X-GNOME-Autostart-enabled=true\n"
    ))
}

/// Creates/updates or removes `~/.config/autostart/io.github.pedropetrocelli.getve.desktop`.
pub fn sync_autostart(
    storage: &Storage,
    enabled: bool,
    start_minimized: bool,
    explicit_exec: Option<&Path>,
) -> Result<AutostartSyncOutcome> {
    let entry_path = autostart_entry_path(storage);
    if !enabled {
        if entry_path.exists() {
            fs::remove_file(&entry_path)?;
        }
        return Ok(AutostartSyncOutcome {
            enabled: false,
            entry_path,
            exec_path: None,
            start_minimized: false,
        });
    }

    let exec_path = resolve_gui_exec_path(explicit_exec)?;
    let contents = render_autostart_desktop_entry(&exec_path, start_minimized)?;
    atomic_write(&entry_path, contents.as_bytes())?;

    Ok(AutostartSyncOutcome {
        enabled: true,
        entry_path,
        exec_path: Some(exec_path),
        start_minimized,
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use tempfile::TempDir;

    use super::*;
    use crate::storage::XdgPaths;

    fn make_executable(path: &Path) {
        fs::write(path, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn resolve_gui_exec_path_priority() {
        let tmp = TempDir::new().unwrap();
        let bin_dir = tmp.path().join("bin");
        let path_dir = tmp.path().join("path-bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&path_dir).unwrap();

        let gui_exe = bin_dir.join("getve-gui");
        let cli_exe = bin_dir.join("getve");
        let path_gui = path_dir.join("getve-gui");
        make_executable(&gui_exe);
        make_executable(&cli_exe);
        make_executable(&path_gui);

        // Explicit wins over everything.
        let explicit = PathBuf::from("/custom/getve-gui");
        assert_eq!(
            resolve_gui_exec_path_with_env(
                Some(&explicit),
                Some(gui_exe.clone()),
                Some(path_dir.clone().into_os_string()),
                Some(OsString::from("/opt/GetVe.AppImage")),
            )
            .unwrap(),
            explicit
        );

        // Non-empty APPIMAGE wins over current_exe and PATH.
        assert_eq!(
            resolve_gui_exec_path_with_env(
                None,
                Some(gui_exe.clone()),
                Some(path_dir.clone().into_os_string()),
                Some(OsString::from("/opt/GetVe.AppImage")),
            )
            .unwrap(),
            PathBuf::from("/opt/GetVe.AppImage")
        );

        // Blank APPIMAGE falls through to current_exe when it is getve-gui.
        assert_eq!(
            resolve_gui_exec_path_with_env(
                None,
                Some(gui_exe.clone()),
                Some(path_dir.clone().into_os_string()),
                Some(OsString::from("   ")),
            )
            .unwrap(),
            gui_exe
        );

        // Non-GUI current_exe resolves sibling getve-gui.
        assert_eq!(
            resolve_gui_exec_path_with_env(
                None,
                Some(cli_exe),
                Some(path_dir.clone().into_os_string()),
                None,
            )
            .unwrap(),
            gui_exe
        );

        // Falls back to PATH when no sibling exists.
        let empty_dir = tmp.path().join("empty");
        fs::create_dir_all(&empty_dir).unwrap();
        assert_eq!(
            resolve_gui_exec_path_with_env(
                None,
                Some(empty_dir.join("other-bin")),
                Some(path_dir.into_os_string()),
                None,
            )
            .unwrap(),
            path_gui
        );

        // Fails cleanly when nothing matches.
        assert!(
            resolve_gui_exec_path_with_env(
                None,
                Some(empty_dir.join("other-bin")),
                Some(empty_dir.into_os_string()),
                None,
            )
            .is_err()
        );

        // Rejects control characters in explicit path.
        assert!(
            resolve_gui_exec_path_with_env(
                Some(Path::new("/bad\npath/getve-gui")),
                None,
                None,
                None
            )
            .is_err()
        );
    }

    #[test]
    fn escape_desktop_exec_arg_handles_special_chars() {
        assert_eq!(
            escape_desktop_exec_arg(Path::new("/usr/bin/getve-gui")).unwrap(),
            "/usr/bin/getve-gui"
        );
        assert_eq!(
            escape_desktop_exec_arg(Path::new("/opt/My Apps/GetVe-0.1.0.AppImage")).unwrap(),
            "\"/opt/My Apps/GetVe-0.1.0.AppImage\""
        );
        assert_eq!(
            escape_desktop_exec_arg(Path::new("/opt/100%/getve-gui")).unwrap(),
            "/opt/100%%/getve-gui"
        );
        assert_eq!(
            escape_desktop_exec_arg(Path::new("/opt/a$b\"c`d\\e/getve-gui")).unwrap(),
            "\"/opt/a\\\\$b\\\\\"c\\\\`d\\\\\\\\e/getve-gui\""
        );
        // F12: reject relative paths.
        assert!(escape_desktop_exec_arg(Path::new("bin/getve-gui")).is_err());
    }

    #[test]
    fn render_autostart_entry_with_and_without_minimized() {
        let normal =
            render_autostart_desktop_entry(Path::new("/usr/bin/getve-gui"), false).unwrap();
        assert!(normal.contains("[Desktop Entry]"));
        assert!(normal.contains("Exec=/usr/bin/getve-gui\n"));
        assert!(!normal.contains("--minimized"));
        assert!(normal.contains("Icon=io.github.pedropetrocelli.getve"));
        assert!(normal.contains("X-GNOME-Autostart-enabled=true"));

        let minimized =
            render_autostart_desktop_entry(Path::new("/opt/My Apps/GetVe.AppImage"), true).unwrap();
        assert!(minimized.contains("Exec=\"/opt/My Apps/GetVe.AppImage\" --minimized\n"));
    }

    #[test]
    fn sync_autostart_enable_update_and_disable_lifecycle() {
        let tmp = TempDir::new().unwrap();
        let storage = Storage::new(XdgPaths::from_root(tmp.path()));
        let expected_path = tmp
            .path()
            .join("config/autostart")
            .join(AUTOSTART_DESKTOP_FILENAME);

        // Enable without --minimized.
        let out =
            sync_autostart(&storage, true, false, Some(Path::new("/usr/bin/getve-gui"))).unwrap();
        assert!(out.enabled);
        assert!(!out.start_minimized);
        assert_eq!(out.entry_path, expected_path);
        assert!(expected_path.exists());
        let content = fs::read_to_string(&expected_path).unwrap();
        assert!(content.contains("Exec=/usr/bin/getve-gui\n"));

        // Re-sync with --minimized enabled (e.g. tray toggle turned on).
        let out_min =
            sync_autostart(&storage, true, true, Some(Path::new("/opt/GetVe.AppImage"))).unwrap();
        assert!(out_min.enabled);
        assert!(out_min.start_minimized);
        let content_min = fs::read_to_string(&expected_path).unwrap();
        assert!(content_min.contains("Exec=/opt/GetVe.AppImage --minimized\n"));

        // Disable removes file.
        let off = sync_autostart(&storage, false, false, None).unwrap();
        assert!(!off.enabled);
        assert!(off.exec_path.is_none());
        assert!(!expected_path.exists());

        // Second disable is idempotent.
        let off_again = sync_autostart(&storage, false, true, None).unwrap();
        assert!(!off_again.enabled);
        assert!(!expected_path.exists());
    }
}
