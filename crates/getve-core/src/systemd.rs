use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::error::{GetVeError, Result};
use crate::host::resolve_trusted_binary;
use crate::settings::{CheckInterval, UserSettings};
use crate::storage::{Storage, atomic_write};

pub const SERVICE_UNIT_NAME: &str = "getve-check.service";
pub const TIMER_UNIT_NAME: &str = "getve-check.timer";

/// Captured stdout/stderr/exit status from invoking `systemctl --user`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub success: bool,
    pub status_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Abstraction over `systemctl --user` execution so unit tests never touch the host manager.
pub trait SystemctlRunner {
    fn run(&self, args: &[&str]) -> Result<CommandOutput>;
}

/// Real runner invoking `systemctl --user <args...>`.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealSystemctl;

impl SystemctlRunner for RealSystemctl {
    fn run(&self, args: &[&str]) -> Result<CommandOutput> {
        let systemctl_bin = resolve_trusted_binary("systemctl").ok_or_else(|| {
            GetVeError::Systemd(
                "trusted binary 'systemctl' not found in /usr/bin, /usr/sbin, /bin, or /sbin"
                    .to_string(),
            )
        })?;
        let output = Command::new(systemctl_bin)
            .arg("--user")
            .args(args)
            .output()
            .map_err(|err| {
                GetVeError::Systemd(format!("failed to invoke systemctl --user: {err}"))
            })?;

        Ok(CommandOutput {
            success: output.status.success(),
            status_code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).trim().to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        })
    }
}

/// Summary of the user's background check timer configuration and systemd state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimerStatus {
    pub configured_interval: CheckInterval,
    pub service_path: PathBuf,
    pub timer_path: PathBuf,
    pub units_installed: bool,
    pub exec_start: Option<String>,
    pub systemctl_available: bool,
    pub enabled_state: Option<String>,
    pub active_state: Option<String>,
    pub next_trigger: Option<String>,
}

/// Outcome returned when installing or updating the background check timer/interval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimerApplyOutcome {
    pub interval: CheckInterval,
    pub service_path: PathBuf,
    pub timer_path: PathBuf,
    pub exec_path: Option<PathBuf>,
    pub timer_enabled: bool,
    pub notes: Vec<String>,
}

/// Resolves the `getve` executable path for `ExecStart`:
/// explicit `--exec-path` -> `APPIMAGE` env var -> `std::env::current_exe()`.
pub fn resolve_exec_path(explicit: Option<&Path>) -> Result<PathBuf> {
    resolve_exec_path_with_env(explicit, env::var_os("APPIMAGE"), env::current_exe)
}

/// Resolves the `getve` CLI executable path for `ExecStart` when invoked from
/// the GUI (`getve-gui`), avoiding writing `ExecStart=.../getve-gui check --notify`:
/// explicit path -> `APPIMAGE` -> sibling `getve` next to `current_exe()` -> `getve` on `PATH`.
pub fn resolve_cli_exec_path(explicit: Option<&Path>) -> Result<PathBuf> {
    resolve_cli_exec_path_with_env(
        explicit,
        env::current_exe().ok(),
        env::var_os("PATH"),
        env::var_os("APPIMAGE"),
    )
}

fn resolve_cli_exec_path_with_env(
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

    if let Some(exe) = current_exe
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("getve");
        if is_executable_file(&sibling) {
            return canonicalize_exec_path(&sibling);
        }
    }

    if let Some(path_var) = path_env {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("getve");
            if is_executable_file(&candidate) {
                return canonicalize_exec_path(&candidate);
            }
        }
    }

    Err(GetVeError::Systemd(
        "could not locate the 'getve' CLI binary via APPIMAGE, next to getve-gui, or on PATH"
            .to_string(),
    ))
}

fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

fn resolve_exec_path_with_env<F>(
    explicit: Option<&Path>,
    appimage_env: Option<OsString>,
    current_exe_fn: F,
) -> Result<PathBuf>
where
    F: FnOnce() -> std::io::Result<PathBuf>,
{
    let candidate = if let Some(path) = explicit {
        path.to_path_buf()
    } else if let Some(appimage) = appimage_env
        .as_deref()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        PathBuf::from(appimage)
    } else {
        current_exe_fn().map_err(|err| {
            GetVeError::Systemd(format!(
                "failed to determine current executable path: {err}"
            ))
        })?
    };

    canonicalize_exec_path(&candidate)
}

fn validate_exec_path(path: &Path) -> Result<&str> {
    if !path.is_absolute() {
        return Err(GetVeError::Systemd(format!(
            "executable path must be absolute (got '{}')",
            path.display()
        )));
    }
    let s = path
        .to_str()
        .ok_or_else(|| GetVeError::Systemd("executable path is not valid UTF-8".to_string()))?;
    if s.trim().is_empty() {
        return Err(GetVeError::Systemd(
            "executable path must not be empty".to_string(),
        ));
    }
    if s.contains('\n') || s.contains('\r') || s.contains('\0') {
        return Err(GetVeError::Systemd(
            "executable path must not contain newlines or NUL bytes".to_string(),
        ));
    }
    if matches!(s.as_bytes().first(), Some(b'-' | b'@' | b':' | b'+' | b'!')) {
        return Err(GetVeError::Systemd(format!(
            "executable path must not start with systemd prefix character (got '{s}')"
        )));
    }
    Ok(s)
}

fn canonicalize_exec_path(path: &Path) -> Result<PathBuf> {
    validate_exec_path(path)?;
    if path.exists() {
        let canonical = fs::canonicalize(path).map_err(|err| {
            GetVeError::Systemd(format!(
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
        return Err(GetVeError::Systemd(format!(
            "executable path must not contain '..' components (got '{}')",
            path.display()
        )));
    }
    Ok(path.to_path_buf())
}

/// Escapes an executable path for a systemd `ExecStart=` directive.
pub fn escape_systemd_exec_arg(path: &Path) -> Result<String> {
    let raw = path
        .to_str()
        .ok_or_else(|| GetVeError::Systemd("executable path is not valid UTF-8".to_string()))?;
    if matches!(
        raw.as_bytes().first(),
        Some(b'-' | b'@' | b':' | b'+' | b'!')
    ) {
        return Err(GetVeError::Systemd(format!(
            "executable path must not start with systemd prefix character (got '{raw}')"
        )));
    }
    validate_exec_path(path)?;
    // Systemd expands `%` specifiers and `$` environment variables.
    let spec_escaped = raw.replace('%', "%%").replace('$', "$$");
    let needs_quoting = spec_escaped
        .chars()
        .any(|c| c.is_whitespace() || c == '"' || c == '\\');
    if !needs_quoting {
        return Ok(spec_escaped);
    }

    let mut quoted = String::with_capacity(spec_escaped.len() + 2);
    quoted.push('"');
    for ch in spec_escaped.chars() {
        match ch {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            _ => quoted.push(ch),
        }
    }
    quoted.push('"');
    Ok(quoted)
}

pub fn render_service_unit(exec_path: &Path) -> Result<String> {
    let escaped = escape_systemd_exec_arg(exec_path)?;
    Ok(format!(
        "[Unit]\n\
         Description=GetVe background application update check\n\
         After=graphical-session.target\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart={escaped} check --notify\n\
         NoNewPrivileges=yes\n"
    ))
}

pub fn render_timer_unit(interval: CheckInterval) -> Result<String> {
    let duration = interval.systemd_duration().ok_or_else(|| {
        GetVeError::Systemd(
            "cannot render a systemd timer unit for check_interval 'manual'".to_string(),
        )
    })?;
    Ok(format!(
        "[Unit]\n\
         Description=Periodically check GetVe tracked applications for updates\n\
         \n\
         [Timer]\n\
         OnStartupSec=5m\n\
         OnUnitActiveSec={duration}\n\
         RandomizedDelaySec=15m\n\
         Persistent=true\n\
         \n\
         [Install]\n\
         WantedBy=timers.target\n"
    ))
}

pub fn service_unit_path(storage: &Storage) -> PathBuf {
    storage.paths().systemd_user_dir().join(SERVICE_UNIT_NAME)
}

pub fn timer_unit_path(storage: &Storage) -> PathBuf {
    storage.paths().systemd_user_dir().join(TIMER_UNIT_NAME)
}

/// Writes `getve-check.{service,timer}`, persists `check_interval`, and optionally reloads/enables.
pub fn install_timer(
    storage: &Storage,
    interval: CheckInterval,
    exec_path: Option<&Path>,
    enable: bool,
    reload: bool,
    runner: &dyn SystemctlRunner,
) -> Result<TimerApplyOutcome> {
    if interval == CheckInterval::Manual {
        return Err(GetVeError::Systemd(
            "cannot install timer with interval 'manual'; use `getve timer set-interval manual` or `getve timer disable` instead".to_string(),
        ));
    }

    let resolved_exec = resolve_exec_path(exec_path)?;
    let svc_path = service_unit_path(storage);
    let tmr_path = timer_unit_path(storage);
    let svc_content = render_service_unit(&resolved_exec)?;
    let tmr_content = render_timer_unit(interval)?;

    atomic_write(&svc_path, svc_content.as_bytes())?;
    atomic_write(&tmr_path, tmr_content.as_bytes())?;

    let mut settings = storage.load_settings()?;
    settings.check_interval = interval;
    storage.save_settings(&settings)?;

    let mut notes = Vec::new();
    let mut timer_enabled = false;
    if reload {
        run_checked(runner, &["daemon-reload"])?;
        if enable {
            run_checked(runner, &["enable", "--now", TIMER_UNIT_NAME])?;
            run_checked(runner, &["restart", TIMER_UNIT_NAME])?;
            timer_enabled = true;
            notes.push(format!(
                "Enabled and started {TIMER_UNIT_NAME} ({interval})."
            ));
        } else {
            notes.push("Reloaded systemd user daemon (timer not enabled).".to_string());
        }
    } else {
        notes.push("Skipped systemctl reload/enable (--no-reload).".to_string());
    }

    Ok(TimerApplyOutcome {
        interval,
        service_path: svc_path,
        timer_path: tmr_path,
        exec_path: Some(resolved_exec),
        timer_enabled,
        notes,
    })
}

/// Applies a global `check_interval` setting:
/// - `manual` saves `settings.json` and stops/disables `getve-check.timer`.
/// - any hour preset updates unit files (`OnUnitActiveSec`), saves `settings.json`,
///   and reloads/enables/restarts the timer when `reload` is `true`.
pub fn apply_check_interval(
    storage: &Storage,
    interval: CheckInterval,
    exec_path: Option<&Path>,
    reload: bool,
    runner: &dyn SystemctlRunner,
) -> Result<TimerApplyOutcome> {
    if interval == CheckInterval::Manual {
        let mut settings = storage.load_settings()?;
        settings.check_interval = CheckInterval::Manual;
        storage.save_settings(&settings)?;

        let mut notes = Vec::new();
        if reload {
            disable_timer_if_present(runner)?;
            notes.push(format!("Disabled and stopped {TIMER_UNIT_NAME}."));
        } else {
            notes.push("Skipped systemctl disable (--no-reload).".to_string());
        }

        return Ok(TimerApplyOutcome {
            interval,
            service_path: service_unit_path(storage),
            timer_path: timer_unit_path(storage),
            exec_path: None,
            timer_enabled: false,
            notes,
        });
    }

    install_timer(storage, interval, exec_path, true, reload, runner)
}

pub fn enable_timer(storage: &Storage, runner: &dyn SystemctlRunner) -> Result<()> {
    let tmr_path = timer_unit_path(storage);
    let svc_path = service_unit_path(storage);
    if !tmr_path.exists() || !svc_path.exists() {
        return Err(GetVeError::Systemd(
            "systemd user units are not installed; run `getve timer install --enable` first"
                .to_string(),
        ));
    }

    run_checked(runner, &["daemon-reload"])?;
    run_checked(runner, &["enable", "--now", TIMER_UNIT_NAME])?;

    let mut settings = storage.load_settings()?;
    if settings.check_interval == CheckInterval::Manual {
        let inferred = parse_on_unit_active_sec(&tmr_path).unwrap_or(CheckInterval::Hours24);
        settings.check_interval = inferred;
        storage.save_settings(&settings)?;
    }
    Ok(())
}

pub fn disable_timer(storage: &Storage, runner: &dyn SystemctlRunner) -> Result<()> {
    disable_timer_if_present(runner)?;
    let mut settings = storage.load_settings()?;
    settings.check_interval = CheckInterval::Manual;
    storage.save_settings(&settings)?;
    Ok(())
}

pub fn uninstall_timer(
    storage: &Storage,
    reload: bool,
    runner: &dyn SystemctlRunner,
) -> Result<()> {
    if reload {
        disable_timer_if_present(runner)?;
    }

    let svc_path = service_unit_path(storage);
    let tmr_path = timer_unit_path(storage);
    if svc_path.exists() {
        fs::remove_file(&svc_path)?;
    }
    if tmr_path.exists() {
        fs::remove_file(&tmr_path)?;
    }

    if reload {
        run_checked(runner, &["daemon-reload"])?;
    }

    let mut settings: UserSettings = storage.load_settings()?;
    settings.check_interval = CheckInterval::Manual;
    storage.save_settings(&settings)?;
    Ok(())
}

pub fn timer_status(storage: &Storage, runner: &dyn SystemctlRunner) -> Result<TimerStatus> {
    let settings = storage.load_settings()?;
    let svc_path = service_unit_path(storage);
    let tmr_path = timer_unit_path(storage);
    let units_installed = svc_path.exists() && tmr_path.exists();
    let exec_start = parse_unit_directive(&svc_path, "ExecStart=");

    let (systemctl_available, enabled_state, active_state, next_trigger) =
        match runner.run(&["is-enabled", TIMER_UNIT_NAME]) {
            Ok(out) => {
                let enabled = non_empty_opt(&out.stdout).or_else(|| non_empty_opt(&out.stderr));
                let active = runner
                    .run(&["is-active", TIMER_UNIT_NAME])
                    .ok()
                    .and_then(|o| non_empty_opt(&o.stdout));
                let next = runner
                    .run(&[
                        "show",
                        "--property=NextElapseUSecRealtime",
                        "--value",
                        TIMER_UNIT_NAME,
                    ])
                    .ok()
                    .filter(|o| o.success)
                    .and_then(|o| non_empty_opt(&o.stdout))
                    .filter(|s| s != "n/a");
                (true, enabled, active, next)
            }
            Err(_) => (false, None, None, None),
        };

    Ok(TimerStatus {
        configured_interval: settings.check_interval,
        service_path: svc_path,
        timer_path: tmr_path,
        units_installed,
        exec_start,
        systemctl_available,
        enabled_state,
        active_state,
        next_trigger,
    })
}

fn run_checked(runner: &dyn SystemctlRunner, args: &[&str]) -> Result<CommandOutput> {
    let out = runner.run(args)?;
    if !out.success {
        let detail = if !out.stderr.is_empty() {
            out.stderr
        } else {
            out.stdout
        };
        return Err(GetVeError::Systemd(format!(
            "`systemctl --user {}` failed (status {:?}): {detail}",
            args.join(" "),
            out.status_code
        )));
    }
    Ok(out)
}

fn disable_timer_if_present(runner: &dyn SystemctlRunner) -> Result<()> {
    let out = runner.run(&["disable", "--now", TIMER_UNIT_NAME])?;
    if out.success {
        return Ok(());
    }
    let msg = format!("{} {}", out.stdout, out.stderr).to_ascii_lowercase();
    if msg.contains("not loaded")
        || msg.contains("does not exist")
        || msg.contains("no such file")
        || msg.contains("not found")
    {
        return Ok(());
    }
    Err(GetVeError::Systemd(format!(
        "`systemctl --user disable --now {TIMER_UNIT_NAME}` failed (status {:?}): {}",
        out.status_code,
        if !out.stderr.is_empty() {
            out.stderr
        } else {
            out.stdout
        }
    )))
}

fn parse_unit_directive(path: &Path, prefix: &str) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    raw.lines()
        .find_map(|line| line.strip_prefix(prefix).map(|v| v.trim().to_string()))
}

fn parse_on_unit_active_sec(path: &Path) -> Option<CheckInterval> {
    parse_unit_directive(path, "OnUnitActiveSec=")?.parse().ok()
}

fn non_empty_opt(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::io;

    use tempfile::TempDir;

    use super::*;
    use crate::storage::XdgPaths;

    type Responder = Box<dyn Fn(&[&str]) -> Result<CommandOutput>>;

    #[derive(Default)]
    struct RecordingSystemctl {
        calls: RefCell<Vec<Vec<String>>>,
        responder: Option<Responder>,
    }

    impl RecordingSystemctl {
        fn with_responder<F>(f: F) -> Self
        where
            F: Fn(&[&str]) -> Result<CommandOutput> + 'static,
        {
            Self {
                calls: RefCell::new(Vec::new()),
                responder: Some(Box::new(f)),
            }
        }

        fn calls(&self) -> Vec<Vec<String>> {
            self.calls.borrow().clone()
        }
    }

    impl SystemctlRunner for RecordingSystemctl {
        fn run(&self, args: &[&str]) -> Result<CommandOutput> {
            self.calls
                .borrow_mut()
                .push(args.iter().map(|s| s.to_string()).collect());
            if let Some(f) = &self.responder {
                f(args)
            } else {
                Ok(CommandOutput {
                    success: true,
                    status_code: Some(0),
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
        }
    }

    #[test]
    fn resolve_exec_path_prefers_explicit_then_appimage_then_current_exe() {
        let explicit = PathBuf::from("/custom/getve");
        let resolved = resolve_exec_path_with_env(
            Some(&explicit),
            Some(OsString::from("/opt/GetVe.AppImage")),
            || Ok(PathBuf::from("/tmp/.mount_xyz/usr/bin/getve")),
        )
        .unwrap();
        assert_eq!(resolved, explicit);

        let from_appimage =
            resolve_exec_path_with_env(None, Some(OsString::from("/opt/GetVe.AppImage")), || {
                Ok(PathBuf::from("/tmp/.mount_xyz/usr/bin/getve"))
            })
            .unwrap();
        assert_eq!(from_appimage, PathBuf::from("/opt/GetVe.AppImage"));

        let fallback_empty = resolve_exec_path_with_env(None, Some(OsString::from("   ")), || {
            Ok(PathBuf::from("/usr/bin/getve"))
        })
        .unwrap();
        assert_eq!(fallback_empty, PathBuf::from("/usr/bin/getve"));

        let fallback_none =
            resolve_exec_path_with_env(None, None, || Ok(PathBuf::from("/usr/bin/getve"))).unwrap();
        assert_eq!(fallback_none, PathBuf::from("/usr/bin/getve"));

        assert!(
            resolve_exec_path_with_env(Some(Path::new("/bad\npath/getve")), None, || {
                Err(io::Error::other("unused"))
            })
            .is_err()
        );
    }

    #[test]
    fn resolve_cli_exec_path_prefers_explicit_then_appimage_then_sibling_then_path() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let sibling_dir = tmp.path().join("bin");
        let path_dir = tmp.path().join("path-bin");
        fs::create_dir_all(&sibling_dir).unwrap();
        fs::create_dir_all(&path_dir).unwrap();

        let gui_exe = sibling_dir.join("getve-gui");
        let sibling_cli = sibling_dir.join("getve");
        let path_cli = path_dir.join("getve");
        fs::write(&gui_exe, b"#!/bin/sh\n").unwrap();
        fs::write(&sibling_cli, b"#!/bin/sh\n").unwrap();
        fs::write(&path_cli, b"#!/bin/sh\n").unwrap();
        for p in [&gui_exe, &sibling_cli, &path_cli] {
            fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
        }

        // Explicit wins over APPIMAGE, sibling, and PATH.
        let explicit = PathBuf::from("/custom/getve");
        assert_eq!(
            resolve_cli_exec_path_with_env(
                Some(&explicit),
                Some(gui_exe.clone()),
                Some(path_dir.clone().into_os_string()),
                Some(OsString::from("/opt/GetVe.AppImage")),
            )
            .unwrap(),
            explicit
        );

        // Non-empty APPIMAGE wins over sibling and PATH.
        assert_eq!(
            resolve_cli_exec_path_with_env(
                None,
                Some(gui_exe.clone()),
                Some(path_dir.clone().into_os_string()),
                Some(OsString::from("/opt/GetVe.AppImage")),
            )
            .unwrap(),
            PathBuf::from("/opt/GetVe.AppImage")
        );

        // Empty/whitespace APPIMAGE falls through to sibling getve.
        assert_eq!(
            resolve_cli_exec_path_with_env(
                None,
                Some(gui_exe.clone()),
                Some(path_dir.clone().into_os_string()),
                Some(OsString::from("   ")),
            )
            .unwrap(),
            sibling_cli
        );

        // Sibling wins over PATH when APPIMAGE is None.
        assert_eq!(
            resolve_cli_exec_path_with_env(
                None,
                Some(gui_exe),
                Some(path_dir.clone().into_os_string()),
                None,
            )
            .unwrap(),
            sibling_cli
        );

        // PATH is used when sibling and APPIMAGE are missing.
        let empty_dir = tmp.path().join("empty");
        fs::create_dir_all(&empty_dir).unwrap();
        assert_eq!(
            resolve_cli_exec_path_with_env(
                None,
                Some(empty_dir.join("getve-gui")),
                Some(path_dir.into_os_string()),
                None,
            )
            .unwrap(),
            path_cli
        );

        // Error when none exists.
        assert!(
            resolve_cli_exec_path_with_env(
                None,
                Some(empty_dir.join("getve-gui")),
                Some(empty_dir.into_os_string()),
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn escape_and_render_service_unit() {
        assert_eq!(
            escape_systemd_exec_arg(Path::new("/usr/bin/getve")).unwrap(),
            "/usr/bin/getve"
        );
        assert_eq!(
            escape_systemd_exec_arg(Path::new("/opt/My Apps/getve%1")).unwrap(),
            "\"/opt/My Apps/getve%%1\""
        );
        assert_eq!(
            escape_systemd_exec_arg(Path::new("/opt/a\"b\\c/getve")).unwrap(),
            "\"/opt/a\\\"b\\\\c/getve\""
        );
        // F11: escape `$` as `$$` and reject leading `-@:+!`.
        assert_eq!(
            escape_systemd_exec_arg(Path::new("/opt/$HOME/getve")).unwrap(),
            "/opt/$$HOME/getve"
        );
        for bad in [
            "-getve",
            "@getve",
            ":getve",
            "+getve",
            "!getve",
            "rel/getve",
        ] {
            assert!(
                escape_systemd_exec_arg(Path::new(bad)).is_err(),
                "expected rejection for '{bad}'"
            );
        }

        let unit = render_service_unit(Path::new("/opt/My Apps/getve%1")).unwrap();
        assert!(unit.contains("ExecStart=\"/opt/My Apps/getve%%1\" check --notify"));
        assert!(unit.contains("After=graphical-session.target"));
        assert!(!unit.contains("network-online.target"));
        assert!(unit.contains("NoNewPrivileges=yes"));
        assert!(!unit.contains("PrivateTmp"));
    }

    #[test]
    fn render_timer_unit_all_presets_and_rejects_manual() {
        for &interval in CheckInterval::all() {
            if interval == CheckInterval::Manual {
                assert!(render_timer_unit(interval).is_err());
            } else {
                let unit = render_timer_unit(interval).unwrap();
                assert!(unit.contains(&format!("OnUnitActiveSec={}", interval.as_str())));
                assert!(unit.contains("WantedBy=timers.target"));
            }
        }
    }

    #[test]
    fn apply_interval_updates_units_settings_and_systemctl_calls() {
        let tmp = TempDir::new().unwrap();
        let storage = Storage::new(XdgPaths::from_root(tmp.path()));
        let runner = RecordingSystemctl::default();

        let outcome = apply_check_interval(
            &storage,
            CheckInterval::Hours6,
            Some(Path::new("/opt/getve/GetVe.AppImage")),
            true,
            &runner,
        )
        .unwrap();

        assert!(outcome.timer_enabled);
        assert_eq!(
            storage.load_settings().unwrap().check_interval,
            CheckInterval::Hours6
        );
        let svc = fs::read_to_string(&outcome.service_path).unwrap();
        let tmr = fs::read_to_string(&outcome.timer_path).unwrap();
        assert!(svc.contains("ExecStart=/opt/getve/GetVe.AppImage check --notify"));
        assert!(tmr.contains("OnUnitActiveSec=6h"));
        assert_eq!(
            runner.calls(),
            vec![
                vec!["daemon-reload"],
                vec!["enable", "--now", TIMER_UNIT_NAME],
                vec!["restart", TIMER_UNIT_NAME],
            ]
        );

        let manual_runner = RecordingSystemctl::default();
        let manual =
            apply_check_interval(&storage, CheckInterval::Manual, None, true, &manual_runner)
                .unwrap();
        assert!(!manual.timer_enabled);
        assert_eq!(
            storage.load_settings().unwrap().check_interval,
            CheckInterval::Manual
        );
        assert_eq!(
            manual_runner.calls(),
            vec![vec!["disable", "--now", TIMER_UNIT_NAME]]
        );
    }

    #[test]
    fn install_status_and_uninstall_lifecycle() {
        let tmp = TempDir::new().unwrap();
        let storage = Storage::new(XdgPaths::from_root(tmp.path()));
        let runner = RecordingSystemctl::with_responder(|args| match args {
            ["is-enabled", _] => Ok(CommandOutput {
                success: true,
                status_code: Some(0),
                stdout: "enabled".to_string(),
                stderr: String::new(),
            }),
            ["is-active", _] => Ok(CommandOutput {
                success: true,
                status_code: Some(0),
                stdout: "active".to_string(),
                stderr: String::new(),
            }),
            ["show", ..] => Ok(CommandOutput {
                success: true,
                status_code: Some(0),
                stdout: "2026-12-31 12:00:00".to_string(),
                stderr: String::new(),
            }),
            _ => Ok(CommandOutput {
                success: true,
                status_code: Some(0),
                stdout: String::new(),
                stderr: String::new(),
            }),
        });

        let out = install_timer(
            &storage,
            CheckInterval::Hours12,
            Some(Path::new("/usr/local/bin/getve")),
            false,
            false,
            &runner,
        )
        .unwrap();
        assert!(out.service_path.exists());
        assert!(out.timer_path.exists());
        assert!(!out.timer_enabled);

        let status = timer_status(&storage, &runner).unwrap();
        assert_eq!(status.configured_interval, CheckInterval::Hours12);
        assert!(status.units_installed);
        assert_eq!(
            status.exec_start.as_deref(),
            Some("/usr/local/bin/getve check --notify")
        );
        assert_eq!(status.enabled_state.as_deref(), Some("enabled"));
        assert_eq!(status.active_state.as_deref(), Some("active"));
        assert_eq!(status.next_trigger.as_deref(), Some("2026-12-31 12:00:00"));

        uninstall_timer(&storage, true, &runner).unwrap();
        assert!(!out.service_path.exists());
        assert!(!out.timer_path.exists());
        assert_eq!(
            storage.load_settings().unwrap().check_interval,
            CheckInterval::Manual
        );
    }
}
