use std::fs;
use std::process::Command;

use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_mock_server(
    payload: Vec<u8>,
    checksum: String,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let payload = payload.clone();
            let checksum = checksum.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let Ok(n) = socket.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");

                let (status, content_type, body): (u16, &str, Vec<u8>) = match path {
                    "/downloads" => (
                        200,
                        "text/html",
                        br#"<html><body>
                            <a href="/files/demo-1.0.0.AppImage">1.0.0</a>
                            <a href="/files/demo-1.4.0.AppImage">1.4.0</a>
                        </body></html>"#
                            .to_vec(),
                    ),
                    "/files/demo-1.4.0.AppImage" => (200, "application/octet-stream", payload),
                    "/files/demo-1.4.0.AppImage.sha256" => (
                        200,
                        "text/plain",
                        format!("{checksum}  demo-1.4.0.AppImage\n").into_bytes(),
                    ),
                    _ => (404, "text/plain", b"not found".to_vec()),
                };

                let header = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(header.as_bytes()).await;
                let _ = socket.write_all(&body).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (port, handle)
}

fn getve_cmd(root: &TempDir) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_getve"));
    cmd.env("HOME", root.path().join("home"))
        .env("XDG_CONFIG_HOME", root.path().join("config"))
        .env("XDG_DATA_HOME", root.path().join("data"))
        .env("XDG_CACHE_HOME", root.path().join("cache"));
    cmd
}

#[ignore = "requires TLS mock server; production enforces HTTPS-only (F4)"]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn end_to_end_import_test_check_download_install_export() {
    let payload = b"#!/bin/sh\necho getve-e2e-appimage\n".to_vec();
    let checksum = hex::encode(Sha256::digest(&payload));
    let (port, handle) = spawn_mock_server(payload, checksum).await;

    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("demo.json");
    let cfg = format!(
        r#"{{
          "schema_version": 1,
          "name": "Demo AppImage",
          "source_type": "html_page",
          "source_url": "http://127.0.0.1:{port}/downloads",
          "discovery": {{
            "link_css_selector": "a[href$='.AppImage']",
            "link_regex": "demo-([0-9.]+)\\.AppImage$",
            "version_capture_group": 1,
            "sort_by": "semver_desc"
          }},
          "verification": {{
            "allowed_domains": ["127.0.0.1"],
            "checksum_type": "sha256",
            "checksum_url_template": "{{download_url}}.sha256"
          }},
          "package": {{
            "format": "appimage",
            "track_only": false
          }}
        }}"#
    );
    fs::write(&cfg_path, cfg).unwrap();

    // 1. Import
    let out = getve_cmd(&tmp)
        .args(["import", cfg_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "import failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Test extraction
    let out = getve_cmd(&tmp)
        .args(["test", "demo-appimage", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "test failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let test_json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(test_json["discovery"]["selected"]["version"], "1.4.0");
    assert!(test_json["expected_checksum_digest"].is_string());

    // 3. Check
    let out = getve_cmd(&tmp).args(["check", "--json"]).output().unwrap();
    assert!(out.status.success());
    let check_json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(check_json[0]["latest_version"], "1.4.0");
    assert_eq!(check_json[0]["status"], "not_installed");

    // 4. Download & verify
    let dl_dir = tmp.path().join("custom-dl");
    let out = getve_cmd(&tmp)
        .args([
            "download",
            "demo-appimage",
            "--output",
            dl_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "download failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(dl_dir.join("demo-1.4.0.AppImage").exists());

    // 5. Rootless install
    let out = getve_cmd(&tmp)
        .args(["install", "demo-appimage"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        tmp.path()
            .join("home/Applications/demo-appimage.AppImage")
            .exists()
    );
    assert!(
        tmp.path()
            .join("data/applications/getve-demo-appimage.desktop")
            .exists()
    );

    // 6. List now reports Up to Date
    let out = getve_cmd(&tmp).args(["list", "--json"]).output().unwrap();
    assert!(out.status.success());
    let list_json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(list_json[0]["installed_version"], "1.4.0");
    assert_eq!(list_json[0]["status"], "up_to_date");

    // 7. Export round-trip
    let out = getve_cmd(&tmp)
        .args(["export", "demo-appimage"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let exported: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(exported["id"], "demo-appimage");

    handle.abort();
}

#[test]
fn refuses_install_for_track_only_app() {
    let tmp = TempDir::new().unwrap();
    let out = getve_cmd(&tmp)
        .args([
            "add",
            "--name",
            "Tracked Deb",
            "--source-type",
            "direct-url",
            "--url",
            "https://example.org/app.deb",
            "--format",
            "deb",
            "--track-only",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "add failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = getve_cmd(&tmp)
        .args(["install", "tracked-deb"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("track_only"), "unexpected stderr: {stderr}");
    assert!(stderr.contains("getve download tracked-deb"));
}

#[ignore = "requires TLS mock server; production enforces HTTPS-only (F4)"]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn download_fails_and_cleans_up_on_checksum_mismatch_and_edit_works() {
    let payload = b"actual-package-bytes".to_vec();
    let bad_checksum = "0".repeat(64);
    let (port, handle) = spawn_mock_server(payload, bad_checksum).await;

    let tmp = TempDir::new().unwrap();
    let out = getve_cmd(&tmp)
        .args([
            "add",
            "--name",
            "Bad Hash App",
            "--source-type",
            "html-page",
            "--url",
            &format!("http://127.0.0.1:{port}/downloads"),
            "--format",
            "appimage",
            "--link-css",
            "a[href$='.AppImage']",
            "--link-regex",
            r"demo-([0-9.]+)\.AppImage$",
            "--checksum-type",
            "sha256",
            "--checksum-url-template",
            "{download_url}.sha256",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "add failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Edit display name via flags
    let out = getve_cmd(&tmp)
        .args(["edit", "bad-hash-app", "--name", "Edited Bad Hash App"])
        .output()
        .unwrap();
    assert!(out.status.success());

    // Download must fail due to checksum mismatch and leave no file in target dir
    let dl_dir = tmp.path().join("dl-fail");
    let out = getve_cmd(&tmp)
        .args([
            "download",
            "bad-hash-app",
            "--output",
            dl_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("checksum mismatch"),
        "expected checksum mismatch error, got: {stderr}"
    );
    assert!(!dl_dir.join("demo-1.4.0.AppImage").exists());

    handle.abort();
}

#[ignore = "requires TLS mock server; production enforces HTTPS-only (F4)"]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_notify_warns_gracefully_without_dbus_and_does_not_mark_notified() {
    let payload = b"#!/bin/sh\necho ok\n".to_vec();
    let checksum = hex::encode(Sha256::digest(&payload));
    let (port, handle) = spawn_mock_server(payload, checksum).await;

    let tmp = TempDir::new().unwrap();
    let runtime_dir = tmp.path().join("empty-runtime");
    fs::create_dir_all(&runtime_dir).unwrap();

    // Add an app and seed an older installed_version so check triggers UpdateAvailable.
    let out = getve_cmd(&tmp)
        .args([
            "add",
            "--name",
            "Notify App",
            "--source-type",
            "html-page",
            "--url",
            &format!("http://127.0.0.1:{port}/downloads"),
            "--format",
            "appimage",
            "--link-css",
            "a[href$='.AppImage']",
            "--link-regex",
            r"demo-([0-9.]+)\.AppImage$",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    let state_path = tmp.path().join("data/getve/state.json");
    fs::create_dir_all(state_path.parent().unwrap()).unwrap();
    fs::write(
        &state_path,
        r#"{"schema_version":1,"apps":{"notify-app":{"installed_version":"1.0.0"}}}"#,
    )
    .unwrap();

    let out = getve_cmd(&tmp)
        .env("DBUS_SESSION_BUS_ADDRESS", "")
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        .args(["check", "--notify", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "check --notify failed unexpectedly: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report[0]["status"], "update_available");
    assert_eq!(report[0]["latest_version"], "1.4.0");

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Warning: failed to send desktop notification"),
        "expected graceful D-Bus warning, got: {stderr}"
    );

    let saved_state: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    assert!(saved_state["apps"]["notify-app"]["last_notified_version"].is_null());

    handle.abort();
}

#[test]
fn timer_install_prefers_appimage_and_syncs_settings_json() {
    let tmp = TempDir::new().unwrap();

    // 1. Install with APPIMAGE env var and no --exec-path
    let out = getve_cmd(&tmp)
        .env("APPIMAGE", "/opt/getve/GetVe.AppImage")
        .args(["timer", "install", "--no-reload"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "timer install failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let svc_path = tmp.path().join("config/systemd/user/getve-check.service");
    let tmr_path = tmp.path().join("config/systemd/user/getve-check.timer");
    let settings_path = tmp.path().join("config/getve/settings.json");

    let svc = fs::read_to_string(&svc_path).unwrap();
    assert!(svc.contains("ExecStart=/opt/getve/GetVe.AppImage check --notify"));
    assert!(svc.contains("NoNewPrivileges=yes"));
    assert!(!svc.contains("/tmp/.mount_"));

    let tmr = fs::read_to_string(&tmr_path).unwrap();
    assert!(tmr.contains("OnUnitActiveSec=24h"));

    let settings: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
    assert_eq!(settings["check_interval"], "24h");

    // 2. set-interval 6h updates both settings.json and timer unit
    let out = getve_cmd(&tmp)
        .env("APPIMAGE", "/opt/getve/GetVe.AppImage")
        .args(["timer", "set-interval", "6h", "--no-reload"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(
        fs::read_to_string(&tmr_path)
            .unwrap()
            .contains("OnUnitActiveSec=6h")
    );
    let settings: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
    assert_eq!(settings["check_interval"], "6h");

    // 3. status --json reports installed units and configured interval
    let out = getve_cmd(&tmp)
        .args(["timer", "status", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let status: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(status["configured_interval"], "6h");
    assert_eq!(status["units_installed"], true);
    assert_eq!(
        status["exec_start"],
        "/opt/getve/GetVe.AppImage check --notify"
    );

    // 4. set-interval manual updates settings.json
    let out = getve_cmd(&tmp)
        .args(["timer", "set-interval", "manual", "--no-reload"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let settings: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
    assert_eq!(settings["check_interval"], "manual");

    // 5. uninstall removes unit files
    let out = getve_cmd(&tmp)
        .args(["timer", "uninstall", "--no-reload"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(!svc_path.exists());
    assert!(!tmr_path.exists());
}

#[test]
fn self_bootstrap_runs_once_on_first_list_and_never_readds() {
    let tmp = TempDir::new().unwrap();

    // First `getve list --json` seeds the declarative `getve` self-entry.
    let out = getve_cmd(&tmp)
        .env("APPIMAGE", "/opt/getve/GetVe-0.1.0-x86_64.AppImage")
        .args(["list", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let apps: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let arr = apps.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["id"], "getve-self");
    assert_eq!(arr[0]["source_type"], "git_forge");
    assert_eq!(arr[0]["format"], "appimage");
    assert_eq!(arr[0]["installed_version"], env!("CARGO_PKG_VERSION"));

    // Remove the self-entry.
    let out = getve_cmd(&tmp)
        .args(["remove", "getve-self", "--purge-state"])
        .output()
        .unwrap();
    assert!(out.status.success());

    // Subsequent `getve list --json` must NOT re-add it.
    let out = getve_cmd(&tmp).args(["list", "--json"]).output().unwrap();
    assert!(out.status.success());
    let after: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(after.as_array().unwrap().len(), 0);
}

#[test]
fn portable_export_and_flatpak_round_trip() {
    let tmp = TempDir::new().unwrap();
    let custom_dl = tmp.path().join("my-local-downloads");

    let out = getve_cmd(&tmp)
        .args([
            "add",
            "--name",
            "Sample Flatpak",
            "--source-type",
            "git-forge",
            "--url",
            "https://github.com/example/flatapp",
            "--format",
            "flatpak",
            "--asset-regex",
            r"(?i)x86_64.*\.flatpak$",
            "--download-dir",
            custom_dl.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "add flatpak failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = getve_cmd(&tmp)
        .args([
            "add",
            "--name",
            "Second App",
            "--source-type",
            "direct-url",
            "--url",
            "https://example.org/second.AppImage",
            "--format",
            "appimage",
            "--download-dir",
            custom_dl.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    // Single-app portable export omits local download_dir and default fields.
    let single_path = tmp.path().join("sample-flatpak.getve.json");
    let out = getve_cmd(&tmp)
        .args([
            "export",
            "sample-flatpak",
            "--portable",
            "-o",
            single_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let single_raw = fs::read_to_string(&single_path).unwrap();
    assert!(!single_raw.contains("my-local-downloads"));
    let single_json: serde_json::Value = serde_json::from_str(&single_raw).unwrap();
    assert_eq!(single_json["package"]["format"], "flatpak");
    assert!(single_json["package"].get("download_dir").is_none());
    assert!(single_json.get("follow_redirects").is_none());

    // Bundle portable export omits download_dir and re-imports into a fresh XDG root.
    let bundle_path = tmp.path().join("bundle.json");
    let out = getve_cmd(&tmp)
        .args(["export", "--portable", "-o", bundle_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    let bundle_raw = fs::read_to_string(&bundle_path).unwrap();
    assert!(!bundle_raw.contains("my-local-downloads"));

    let fresh = TempDir::new().unwrap();
    let out = getve_cmd(&fresh)
        .args(["import", bundle_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    let out = getve_cmd(&fresh).args(["list", "--json"]).output().unwrap();
    assert!(out.status.success());
    let list_json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(list_json.as_array().unwrap().len(), 2);
}

#[test]
fn catalog_disabled_and_non_https_errors_and_no_auto_fetch_on_list_check() {
    let tmp = TempDir::new().unwrap();
    let settings_path = tmp.path().join("config/getve/settings.json");
    fs::create_dir_all(settings_path.parent().unwrap()).unwrap();

    // 1. Blank URL disables catalog cleanly.
    fs::write(
        &settings_path,
        r#"{"schema_version":1,"recipe_catalog_url":""}"#,
    )
    .unwrap();
    let out = getve_cmd(&tmp)
        .args(["catalog", "search"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("disabled"),
        "expected catalog disabled error, got: {stderr}"
    );

    // 2. Non-HTTPS URL is rejected by settings validation.
    fs::write(
        &settings_path,
        r#"{"schema_version":1,"recipe_catalog_url":"http://127.0.0.1:9/index.json"}"#,
    )
    .unwrap();
    let out = getve_cmd(&tmp)
        .args(["catalog", "search"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("https"),
        "expected HTTPS validation error, got: {stderr}"
    );

    let out = getve_cmd(&tmp)
        .args(["catalog", "import", "ripgrep"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("https"));

    // 3. `getve list` and `getve check` never read or fetch recipe_catalog_url.
    // Set an unreachable HTTPS URL (port 9 on loopback) and confirm both commands succeed.
    fs::write(
        &settings_path,
        r#"{"schema_version":1,"recipe_catalog_url":"https://127.0.0.1:9/never-fetch.json"}"#,
    )
    .unwrap();
    let out = getve_cmd(&tmp).args(["list", "--json"]).output().unwrap();
    assert!(
        out.status.success(),
        "list should never fetch catalog: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Remove bootstrapped self-entry so `getve check` runs with zero tracked apps and zero network.
    let out = getve_cmd(&tmp)
        .args(["remove", "getve-self", "--purge-state"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let out = getve_cmd(&tmp).args(["check", "--json"]).output().unwrap();
    assert!(
        out.status.success(),
        "check should never fetch catalog: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn cli_full_backup_export_import_and_rollback_refusal() {
    let src = TempDir::new().unwrap();
    let missing_dl = src.path().join("nonexistent-downloads");

    let out = getve_cmd(&src)
        .args([
            "add",
            "--name",
            "Backup App",
            "--source-type",
            "git-forge",
            "--url",
            "https://github.com/example/backup-app",
            "--format",
            "appimage",
            "--download-dir",
            missing_dl.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "add failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let backup_file = src.path().join("full-backup.json");
    let out = getve_cmd(&src)
        .args(["backup", "export", backup_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "backup export failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let dst = TempDir::new().unwrap();
    let out = getve_cmd(&dst)
        .args([
            "backup",
            "import",
            backup_file.to_str().unwrap(),
            "--no-sync",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "backup import failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["apps_imported"], 1);
    assert_eq!(report["sanitized_download_dirs"][0], "backup-app");

    // Rollback on an app without restore points exits cleanly with a clear error.
    let out = getve_cmd(&dst)
        .args(["rollback", "backup-app"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("restore point"),
        "unexpected rollback stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
