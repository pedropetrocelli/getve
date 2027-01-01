use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rfd::AsyncFileDialog;

/// Opens a JSON file picker via XDG Desktop Portal and returns its path and contents.
pub async fn pick_import_json_file() -> Result<Option<(PathBuf, String)>> {
    let handle = AsyncFileDialog::new()
        .set_title("Import GetVe JSON Configuration")
        .add_filter("JSON", &["json"])
        .pick_file()
        .await;

    let Some(file) = handle else {
        return Ok(None);
    };

    let path = file.path().to_path_buf();
    let content = tokio::fs::read_to_string(&path)
        .await
        .with_context(|| format!("failed to read '{}'", path.display()))?;
    Ok(Some((path, content)))
}

/// Opens a save dialog via XDG Desktop Portal and writes `json` to the chosen path.
pub async fn save_export_json_file(suggested_name: &str, json: &str) -> Result<Option<PathBuf>> {
    let handle = AsyncFileDialog::new()
        .set_title("Export GetVe JSON Configuration")
        .set_file_name(suggested_name)
        .add_filter("JSON", &["json"])
        .save_file()
        .await;

    let Some(file) = handle else {
        return Ok(None);
    };

    let path = file.path().to_path_buf();
    tokio::fs::write(&path, json.as_bytes())
        .await
        .with_context(|| format!("failed to write '{}'", path.display()))?;
    Ok(Some(path))
}

/// Opens a folder picker for `package.download_dir`.
pub async fn pick_download_directory(initial: Option<&Path>) -> Result<Option<PathBuf>> {
    let mut dialog = AsyncFileDialog::new().set_title("Select Download Directory");
    if let Some(dir) = initial
        && dir.exists()
    {
        dialog = dialog.set_directory(dir);
    }
    Ok(dialog.pick_folder().await.map(|f| f.path().to_path_buf()))
}

/// Opens a folder picker for the global Default AppImage Directory or per-app install folder.
pub async fn pick_install_directory(
    title: &str,
    initial: Option<&Path>,
) -> Result<Option<PathBuf>> {
    let mut dialog = AsyncFileDialog::new().set_title(title);
    if let Some(dir) = initial
        && dir.exists()
    {
        dialog = dialog.set_directory(dir);
    }
    Ok(dialog.pick_folder().await.map(|f| f.path().to_path_buf()))
}

/// Opens a file picker to adopt an existing local `.AppImage` file.
pub async fn pick_existing_appimage_file(initial: Option<&Path>) -> Result<Option<PathBuf>> {
    let mut dialog = AsyncFileDialog::new()
        .set_title("Select Existing AppImage to Adopt")
        .add_filter("AppImage", &["AppImage", "appimage"]);
    if let Some(path) = initial {
        let dir = if path.is_dir() {
            Some(path)
        } else {
            path.parent()
        };
        if let Some(d) = dir
            && d.exists()
        {
            dialog = dialog.set_directory(d);
        }
    }
    Ok(dialog.pick_file().await.map(|f| f.path().to_path_buf()))
}

/// Opens a save dialog via XDG Desktop Portal and writes a full GetVe backup JSON file.
pub async fn save_full_backup_file(suggested_name: &str, json: &str) -> Result<Option<PathBuf>> {
    let handle = AsyncFileDialog::new()
        .set_title("Export Full GetVe Backup")
        .set_file_name(suggested_name)
        .add_filter("JSON Backup", &["json"])
        .save_file()
        .await;

    let Some(file) = handle else {
        return Ok(None);
    };

    let path = file.path().to_path_buf();
    tokio::fs::write(&path, json.as_bytes())
        .await
        .with_context(|| format!("failed to write '{}'", path.display()))?;
    Ok(Some(path))
}

/// Opens a file picker via XDG Desktop Portal and reads a full GetVe backup JSON file.
pub async fn pick_full_backup_file() -> Result<Option<(PathBuf, String)>> {
    let handle = AsyncFileDialog::new()
        .set_title("Import Full GetVe Backup")
        .add_filter("JSON Backup", &["json"])
        .pick_file()
        .await;

    let Some(file) = handle else {
        return Ok(None);
    };

    let path = file.path().to_path_buf();
    let content = tokio::fs::read_to_string(&path)
        .await
        .with_context(|| format!("failed to read '{}'", path.display()))?;
    Ok(Some((path, content)))
}
