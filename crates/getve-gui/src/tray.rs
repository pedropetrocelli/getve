use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use getve_core::{AppStatus, AppSummary};
use ksni::TrayMethods;
use tokio::sync::mpsc::UnboundedSender;
use zbus::Connection;
use zbus::zvariant::OwnedValue;

const TRAY_ICON_SIZE: usize = 64;
const SUPERSAMPLE: usize = 4;

/// Polling cadence while waiting for a desktop `StatusNotifierWatcher` host during startup.
pub const TRAY_RETRY_INTERVAL: Duration = Duration::from_millis(250);

// Canonical GetVe mark geometry (design.md Sections 1 & 8, 128×128 viewBox).
const VIEWBOX_SIZE: f32 = 128.0;
const SQUIRCLE_RADIUS: f32 = 22.5; // rx="22.5"
const V_STROKE_RADIUS: f32 = 6.2; // stroke-width="12.4"
const V_ARC_CENTER_Y: f32 = 96.9;
const V_ARC_RADIUS: f32 = 3.6;
const V_TANGENT_LEFT: (f32, f32) = (60.84, 98.62);
const V_TANGENT_RIGHT: (f32, f32) = (67.16, 98.62);
const V_ARM_SLOPE: f32 = (60.84 - 26.6) / (98.62 - 35.6); // tan(V half-angle) ≈ 0.5433
const SHAFT_STROKE_RADIUS: f32 = 6.0; // stroke-width="12"
const HEAD_STROKE_RADIUS: f32 = 2.4; // stroke-width="4.8"

// Section 8 palette (RGB hex values).
const COLOR_ERROR_FILL: [u8; 3] = [0xEF, 0x44, 0x44]; // #EF4444 Red
const COLOR_DOWNLOAD_FILL: [u8; 3] = [0x25, 0x63, 0xEB]; // #2563EB Royal Blue
const COLOR_UPDATE_FILL: [u8; 3] = [0x38, 0xBD, 0xF8]; // #38BDF8 Light Blue
const COLOR_OK_FILL: [u8; 3] = [0x10, 0xB9, 0x81]; // #10B981 Brand Emerald
const COLOR_MARK_WHITE: [u8; 3] = [0xFF, 0xFF, 0xFF]; // #FFFFFF White
const COLOR_MARK_OBSIDIAN: [u8; 3] = [0x09, 0x13, 0x15]; // #091315 Deep Obsidian

/// Aggregate status displayed by the 4-state system tray icon.
/// Strict priority order: Error > Downloading > UpdateAvailable > UpToDate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TrayStatus {
    Error {
        failed_count: usize,
    },
    Downloading,
    UpdateAvailable {
        update_count: usize,
    },
    #[default]
    UpToDate,
}

impl TrayStatus {
    /// Returns `(container_fill_rgb, foreground_mark_rgb)` per design.md Section 8.
    pub fn palette(self) -> ([u8; 3], [u8; 3]) {
        match self {
            Self::Error { .. } => (COLOR_ERROR_FILL, COLOR_MARK_WHITE),
            Self::Downloading => (COLOR_DOWNLOAD_FILL, COLOR_MARK_WHITE),
            Self::UpdateAvailable { .. } => (COLOR_UPDATE_FILL, COLOR_MARK_OBSIDIAN),
            Self::UpToDate => (COLOR_OK_FILL, COLOR_MARK_OBSIDIAN),
        }
    }

    /// Returns the exact Section 8 tray tooltip string.
    pub fn tooltip(self) -> String {
        match self {
            Self::Error { failed_count } => {
                format!("GetVe — Update error ({} failed)", failed_count.max(1))
            }
            Self::Downloading => "GetVe — Downloading update(s)...".to_string(),
            Self::UpdateAvailable { update_count } => {
                format!("GetVe — {} update(s) available", update_count.max(1))
            }
            Self::UpToDate => "GetVe — All apps up to date".to_string(),
        }
    }
}

/// Computes the aggregate tray icon state using strict priority:
/// `Error` > `Downloading` > `Update Available` > `Up to Date`.
pub fn compute_tray_status(
    summaries: &[AppSummary],
    is_downloading: bool,
    global_error_count: usize,
) -> TrayStatus {
    let app_errors = summaries
        .iter()
        .filter(|s| {
            s.status == AppStatus::Error || (s.status != AppStatus::Held && s.last_error.is_some())
        })
        .count();
    let failed_count = app_errors.max(global_error_count);
    if failed_count > 0 {
        return TrayStatus::Error { failed_count };
    }
    if is_downloading {
        return TrayStatus::Downloading;
    }
    let update_count = summaries
        .iter()
        .filter(|s| s.status == AppStatus::UpdateAvailable)
        .count();
    if update_count > 0 {
        return TrayStatus::UpdateAvailable { update_count };
    }
    TrayStatus::UpToDate
}

/// Actions emitted from the FreeDesktop StatusNotifierItem tray icon and menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    OpenWindow,
    CheckForUpdates,
    Quit,
}

/// Result of attempting to register the GetVe system tray icon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayEnableOutcome {
    Active,
    AlreadyActive,
    Cancelled,
    Unavailable(String),
}

struct GetVeTray {
    status: TrayStatus,
    icon: ksni::Icon,
    tx: UnboundedSender<TrayAction>,
}

impl ksni::Tray for GetVeTray {
    fn id(&self) -> String {
        "io.github.pedropetrocelli.getve".to_string()
    }

    fn title(&self) -> String {
        self.status.tooltip()
    }

    fn category(&self) -> ksni::Category {
        ksni::Category::ApplicationStatus
    }

    fn icon_name(&self) -> String {
        // Leave empty so KDE Plasma / GNOME always display the dynamic ARGB32 icon_pixmap.
        String::new()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        vec![self.icon.clone()]
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            icon_name: String::new(),
            icon_pixmap: vec![self.icon.clone()],
            title: self.status.tooltip(),
            description: String::new(),
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = self.tx.send(TrayAction::OpenWindow);
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::{MenuItem, StandardItem};

        vec![
            MenuItem::Standard(StandardItem {
                label: "Open GetVe".to_string(),
                activate: Box::new(|this: &mut Self| {
                    let _ = this.tx.send(TrayAction::OpenWindow);
                }),
                ..Default::default()
            }),
            MenuItem::Standard(StandardItem {
                label: "Check for Updates Now".to_string(),
                activate: Box::new(|this: &mut Self| {
                    let _ = this.tx.send(TrayAction::CheckForUpdates);
                }),
                ..Default::default()
            }),
            MenuItem::Separator,
            MenuItem::Standard(StandardItem {
                label: "Quit".to_string(),
                activate: Box::new(|this: &mut Self| {
                    let _ = this.tx.send(TrayAction::Quit);
                }),
                ..Default::default()
            }),
        ]
    }
}

/// Manages the lifetime and live state updates of the optional `ksni` StatusNotifierItem service.
pub struct TrayController {
    handle: Mutex<Option<Arc<ksni::Handle<GetVeTray>>>>,
    active: AtomicBool,
    current_status: Mutex<TrayStatus>,
}

impl TrayController {
    pub fn new() -> Self {
        Self {
            handle: Mutex::new(None),
            active: AtomicBool::new(false),
            current_status: Mutex::new(TrayStatus::UpToDate),
        }
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    pub async fn enable(&self, tx: UnboundedSender<TrayAction>) -> TrayEnableOutcome {
        if self.is_active() {
            return TrayEnableOutcome::AlreadyActive;
        }

        if !is_tray_host_available().await {
            return TrayEnableOutcome::Unavailable(
                "No active system tray host (StatusNotifierWatcher) was found in this desktop session. Closing the window will exit GetVe normally."
                    .to_string(),
            );
        }

        let status = *self
            .current_status
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let icon = render_tray_icon_argb32(status);
        let tray = GetVeTray { status, icon, tx };
        match tray.spawn().await {
            Ok(handle) => {
                let duplicate = {
                    let mut guard = self.handle.lock().unwrap_or_else(|p| p.into_inner());
                    if guard.is_some() {
                        Some(handle)
                    } else {
                        *guard = Some(Arc::new(handle));
                        self.active.store(true, Ordering::SeqCst);
                        None
                    }
                };
                if let Some(extra) = duplicate {
                    extra.shutdown().await;
                    return TrayEnableOutcome::AlreadyActive;
                }
                TrayEnableOutcome::Active
            }
            Err(err) => TrayEnableOutcome::Unavailable(format!(
                "Failed to register system tray icon ({err}). Closing the window will exit GetVe normally."
            )),
        }
    }

    /// Attempts to register the system tray icon, polling until a `StatusNotifierWatcher`
    /// host becomes available (e.g. during KDE Plasma login), `should_continue` becomes
    /// `false`, or `timeout` elapses.
    ///
    /// Must be awaited inside a Tokio runtime with its time driver enabled.
    pub async fn enable_with_retry(
        &self,
        tx: UnboundedSender<TrayAction>,
        timeout: Duration,
        retry_interval: Duration,
        timeout_message: &str,
        should_continue: &AtomicBool,
    ) -> TrayEnableOutcome {
        if !should_continue.load(Ordering::SeqCst) {
            return TrayEnableOutcome::Cancelled;
        }
        if self.is_active() {
            return TrayEnableOutcome::AlreadyActive;
        }
        let outcome = retry_tray_enable(
            timeout,
            retry_interval,
            timeout_message,
            || should_continue.load(Ordering::SeqCst),
            || self.enable(tx.clone()),
        )
        .await;
        if !should_continue.load(Ordering::SeqCst) {
            if self.is_active() {
                self.disable().await;
            }
            return TrayEnableOutcome::Cancelled;
        }
        outcome
    }

    pub async fn update_status(&self, status: TrayStatus) {
        let changed = {
            let mut cur = self
                .current_status
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if *cur == status {
                false
            } else {
                *cur = status;
                true
            }
        };
        if !changed || !self.is_active() {
            return;
        }
        let handle = self
            .handle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(h) = handle {
            let icon = render_tray_icon_argb32(status);
            let _ = h
                .update(move |tray| {
                    tray.status = status;
                    tray.icon = icon;
                })
                .await;
        }
    }

    pub async fn disable(&self) {
        let handle = self.handle.lock().unwrap_or_else(|p| p.into_inner()).take();
        self.active.store(false, Ordering::SeqCst);
        if let Some(h) = handle {
            h.shutdown().await;
        }
    }
}

/// Retries `attempt` until the system tray becomes active, `should_continue` returns
/// `false`, or `timeout` elapses.
///
/// Must be awaited inside a Tokio runtime with its time driver enabled.
pub async fn retry_tray_enable<F, Fut, C>(
    timeout: Duration,
    retry_interval: Duration,
    timeout_message: &str,
    mut should_continue: C,
    mut attempt: F,
) -> TrayEnableOutcome
where
    F: FnMut() -> Fut,
    Fut: Future<Output = TrayEnableOutcome>,
    C: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_unavailable: Option<String> = None;

    loop {
        if !should_continue() {
            return TrayEnableOutcome::Cancelled;
        }
        match tokio::time::timeout_at(deadline, attempt()).await {
            Ok(outcome @ (TrayEnableOutcome::Active | TrayEnableOutcome::AlreadyActive)) => {
                if !should_continue() {
                    return TrayEnableOutcome::Cancelled;
                }
                return outcome;
            }
            Ok(TrayEnableOutcome::Cancelled) => {
                return TrayEnableOutcome::Cancelled;
            }
            Ok(TrayEnableOutcome::Unavailable(reason)) => {
                last_unavailable = Some(reason);
            }
            Err(_) => {
                if !should_continue() {
                    return TrayEnableOutcome::Cancelled;
                }
                return TrayEnableOutcome::Unavailable(
                    last_unavailable.unwrap_or_else(|| timeout_message.to_string()),
                );
            }
        }

        if !should_continue() {
            return TrayEnableOutcome::Cancelled;
        }

        let now = tokio::time::Instant::now();
        if now >= deadline {
            return TrayEnableOutcome::Unavailable(
                last_unavailable.unwrap_or_else(|| timeout_message.to_string()),
            );
        }

        let sleep_for = retry_interval.min(deadline.saturating_duration_since(now));
        tokio::time::sleep(sleep_for).await;
    }
}

/// Probes the session D-Bus for an active FreeDesktop/KDE StatusNotifierHost.
pub async fn is_tray_host_available() -> bool {
    let Ok(conn) = Connection::session().await else {
        return false;
    };

    for iface in [
        "org.kde.StatusNotifierWatcher",
        "org.freedesktop.StatusNotifierWatcher",
    ] {
        let reply = conn
            .call_method(
                Some(iface),
                "/StatusNotifierWatcher",
                Some("org.freedesktop.DBus.Properties"),
                "Get",
                &(iface, "IsStatusNotifierHostRegistered"),
            )
            .await;

        if let Ok(msg) = reply
            && let Ok(val) = msg.body().deserialize::<OwnedValue>()
            && let Ok(registered) = bool::try_from(val)
            && registered
        {
            return true;
        }
    }

    false
}

/// Renders an anti-aliased 64×64 ARGB32 (network byte order) `ksni::Icon`
/// using the canonical GetVe squircle + V + downward arrow geometry.
pub fn render_tray_icon_argb32(status: TrayStatus) -> ksni::Icon {
    let (fill, mark) = status.palette();
    let scale = VIEWBOX_SIZE / TRAY_ICON_SIZE as f32;
    let total_samples = (SUPERSAMPLE * SUPERSAMPLE) as f32;
    let mut argb = Vec::with_capacity(TRAY_ICON_SIZE * TRAY_ICON_SIZE * 4);

    for py in 0..TRAY_ICON_SIZE {
        for px in 0..TRAY_ICON_SIZE {
            let mut covered = 0.0f32;
            let mut r = 0.0f32;
            let mut g = 0.0f32;
            let mut b = 0.0f32;

            for sy_i in 0..SUPERSAMPLE {
                let sy = (py as f32 + (sy_i as f32 + 0.5) / SUPERSAMPLE as f32) * scale;
                for sx_i in 0..SUPERSAMPLE {
                    let sx = (px as f32 + (sx_i as f32 + 0.5) / SUPERSAMPLE as f32) * scale;
                    if !inside_squircle(sx, sy) {
                        continue;
                    }
                    covered += 1.0;
                    let rgb = if inside_mark(sx, sy) { mark } else { fill };
                    r += rgb[0] as f32;
                    g += rgb[1] as f32;
                    b += rgb[2] as f32;
                }
            }

            if covered > 0.0 {
                let a = ((covered / total_samples) * 255.0).round() as u8;
                argb.push(a);
                argb.push((r / covered).round() as u8);
                argb.push((g / covered).round() as u8);
                argb.push((b / covered).round() as u8);
            } else {
                argb.extend_from_slice(&[0, 0, 0, 0]);
            }
        }
    }

    ksni::Icon {
        width: TRAY_ICON_SIZE as i32,
        height: TRAY_ICON_SIZE as i32,
        data: argb,
    }
}

fn inside_squircle(x: f32, y: f32) -> bool {
    let half = VIEWBOX_SIZE * 0.5;
    let qx = (x - half).abs() - (half - SQUIRCLE_RADIUS);
    let qy = (y - half).abs() - (half - SQUIRCLE_RADIUS);
    let dist = qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - SQUIRCLE_RADIUS;
    dist <= 0.0
}

fn inside_mark(x: f32, y: f32) -> bool {
    // V: M 26.6 35.6 L 60.84 98.62 A 3.6 3.6 0 0 0 67.16 98.62 L 101.4 35.6
    // (stroke-width 12.4, round caps/joins).
    if dist_to_segment(x, y, 26.6, 35.6, V_TANGENT_LEFT.0, V_TANGENT_LEFT.1) <= V_STROKE_RADIUS
        || dist_to_segment(x, y, 101.4, 35.6, V_TANGENT_RIGHT.0, V_TANGENT_RIGHT.1)
            <= V_STROKE_RADIUS
    {
        return true;
    }
    // Lower circular bend Minkowski sum (restricted to the angular sector below the tangents
    // so the arc does not intrude into the inner V notch).
    let dx = (x - 64.0).abs();
    let dy = y - V_ARC_CENTER_Y;
    if dy >= V_ARM_SLOPE * dx && dx.hypot(dy) <= V_ARC_RADIUS + V_STROKE_RADIUS {
        return true;
    }
    // Arrow shaft: M 64 22.2 L 64 43 (stroke-width 12, round caps).
    if dist_to_segment(x, y, 64.0, 22.2, 64.0, 43.0) <= SHAFT_STROKE_RADIUS {
        return true;
    }
    // Compact solid rounded triangle arrowhead: (51,41), (77,41), (64,55.6) with stroke-width 4.8.
    if point_in_triangle(x, y, (51.0, 41.0), (77.0, 41.0), (64.0, 55.6))
        || dist_to_segment(x, y, 51.0, 41.0, 77.0, 41.0) <= HEAD_STROKE_RADIUS
        || dist_to_segment(x, y, 77.0, 41.0, 64.0, 55.6) <= HEAD_STROKE_RADIUS
        || dist_to_segment(x, y, 64.0, 55.6, 51.0, 41.0) <= HEAD_STROKE_RADIUS
    {
        return true;
    }
    false
}

fn dist_to_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let abx = bx - ax;
    let aby = by - ay;
    let len_sq = abx * abx + aby * aby;
    let t = if len_sq > 0.0 {
        (((px - ax) * abx + (py - ay) * aby) / len_sq).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let cx = ax + t * abx;
    let cy = ay + t * aby;
    (px - cx).hypot(py - cy)
}

fn point_in_triangle(px: f32, py: f32, a: (f32, f32), b: (f32, f32), c: (f32, f32)) -> bool {
    let sign = |p1: (f32, f32), p2: (f32, f32), p3: (f32, f32)| {
        (p1.0 - p3.0) * (p2.1 - p3.1) - (p2.0 - p3.0) * (p1.1 - p3.1)
    };
    let d1 = sign((px, py), a, b);
    let d2 = sign((px, py), b, c);
    let d3 = sign((px, py), c, a);
    let has_neg = d1 < 0.0 || d2 < 0.0 || d3 < 0.0;
    let has_pos = d1 > 0.0 || d2 > 0.0 || d3 > 0.0;
    !(has_neg && has_pos)
}

#[cfg(test)]
mod tests {
    use getve_core::{InstallCapability, PackageFormat, SourceType};

    use super::*;

    fn summary(id: &str, status: AppStatus, last_error: Option<&str>) -> AppSummary {
        let hold_updates = status == AppStatus::Held;
        AppSummary {
            id: id.to_string(),
            name: id.to_string(),
            format: PackageFormat::Appimage,
            source_type: SourceType::DirectUrl,
            capability: InstallCapability::InstallableRootless,
            installed_version: Some("1.0.0".to_string()),
            latest_version: Some("1.0.0".to_string()),
            status,
            last_error: last_error.map(str::to_string),
            last_updated_at: None,
            icon_path: None,
            icon_candidates: Vec::new(),
            auto_download: false,
            latest_release_notes: None,
            skipped_version: None,
            hold_updates,
            has_restore_point: false,
            latest_restore_version: None,
        }
    }

    fn pixel(icon: &ksni::Icon, x: usize, y: usize) -> [u8; 4] {
        let idx = (y * TRAY_ICON_SIZE + x) * 4;
        [
            icon.data[idx],
            icon.data[idx + 1],
            icon.data[idx + 2],
            icon.data[idx + 3],
        ]
    }

    #[test]
    fn compute_tray_status_enforces_strict_priority() {
        // Empty -> Up to Date
        assert_eq!(compute_tray_status(&[], false, 0), TrayStatus::UpToDate);

        let ok = summary("ok", AppStatus::UpToDate, None);
        let upd = summary("upd", AppStatus::UpdateAvailable, None);
        let upd2 = summary("upd2", AppStatus::UpdateAvailable, None);
        let err = summary("err", AppStatus::Error, Some("boom"));
        let err_flag_only = summary("err2", AppStatus::UpToDate, Some("dl failed"));

        // Up to Date
        assert_eq!(
            compute_tray_status(std::slice::from_ref(&ok), false, 0),
            TrayStatus::UpToDate
        );

        // Update Available beats Up to Date
        assert_eq!(
            compute_tray_status(&[ok.clone(), upd.clone(), upd2.clone()], false, 0),
            TrayStatus::UpdateAvailable { update_count: 2 }
        );

        // Downloading beats Update Available
        assert_eq!(
            compute_tray_status(std::slice::from_ref(&upd), true, 0),
            TrayStatus::Downloading
        );

        // Error beats Downloading and Update Available
        assert_eq!(
            compute_tray_status(&[upd.clone(), err.clone(), err_flag_only], true, 0),
            TrayStatus::Error { failed_count: 2 }
        );

        // Global error also triggers Error state even when app list is clean
        assert_eq!(
            compute_tray_status(&[ok], true, 1),
            TrayStatus::Error { failed_count: 1 }
        );

        // Held apps with prior errors stay calm (UpToDate) in the tray.
        let held_with_old_err = summary("held", AppStatus::Held, Some("old error"));
        assert_eq!(
            compute_tray_status(&[held_with_old_err], false, 0),
            TrayStatus::UpToDate
        );
    }

    #[test]
    fn tray_tooltips_match_section_8_exactly() {
        assert_eq!(
            TrayStatus::Error { failed_count: 3 }.tooltip(),
            "GetVe — Update error (3 failed)"
        );
        assert_eq!(
            TrayStatus::Downloading.tooltip(),
            "GetVe — Downloading update(s)..."
        );
        assert_eq!(
            TrayStatus::UpdateAvailable { update_count: 2 }.tooltip(),
            "GetVe — 2 update(s) available"
        );
        assert_eq!(
            TrayStatus::UpToDate.tooltip(),
            "GetVe — All apps up to date"
        );
    }

    #[test]
    fn renders_all_four_states_as_64x64_argb32_with_exact_palette() {
        let cases = [
            (
                TrayStatus::Error { failed_count: 1 },
                [0xEF, 0x44, 0x44],
                [0xFF, 0xFF, 0xFF],
            ),
            (
                TrayStatus::Downloading,
                [0x25, 0x63, 0xEB],
                [0xFF, 0xFF, 0xFF],
            ),
            (
                TrayStatus::UpdateAvailable { update_count: 1 },
                [0x38, 0xBD, 0xF8],
                [0x09, 0x13, 0x15],
            ),
            (TrayStatus::UpToDate, [0x10, 0xB9, 0x81], [0x09, 0x13, 0x15]),
        ];

        for (status, expected_fill, expected_mark) in cases {
            let icon = render_tray_icon_argb32(status);
            assert_eq!(icon.width, 64);
            assert_eq!(icon.height, 64);
            assert_eq!(icon.data.len(), 64 * 64 * 4);

            // Outer corner outside rx=22.5 squircle is transparent.
            assert_eq!(pixel(&icon, 0, 0), [0, 0, 0, 0]);

            // Tightened corner interior inside rx=22.5 squircle (viewBox [8..10, 8..10]).
            assert_eq!(
                pixel(&icon, 4, 4),
                [255, expected_fill[0], expected_fill[1], expected_fill[2]],
                "unexpected corner fill for {status:?}"
            );

            // Container background pixel (far from V and arrow).
            assert_eq!(
                pixel(&icon, 8, 40),
                [255, expected_fill[0], expected_fill[1], expected_fill[2]],
                "unexpected container fill for {status:?}"
            );

            // V bottom vertex (viewBox [64..66, 98..100]).
            assert_eq!(
                pixel(&icon, 32, 49),
                [255, expected_mark[0], expected_mark[1], expected_mark[2]],
                "unexpected V vertex color for {status:?}"
            );
            // Below V bottom (viewBox [64..66, 108..110], verifies V stops at y ≈ 106.7).
            assert_eq!(
                pixel(&icon, 32, 54),
                [255, expected_fill[0], expected_fill[1], expected_fill[2]],
                "unexpected fill below V bottom for {status:?}"
            );
            // V left arm (viewBox [38..40, 60..62]).
            assert_eq!(
                pixel(&icon, 19, 30),
                [255, expected_mark[0], expected_mark[1], expected_mark[2]],
                "unexpected V left arm color for {status:?}"
            );
            // Arrow shaft (viewBox [64..66, 30..32]).
            assert_eq!(
                pixel(&icon, 32, 15),
                [255, expected_mark[0], expected_mark[1], expected_mark[2]],
                "unexpected arrow shaft color for {status:?}"
            );
            // Arrowhead center (viewBox [64..66, 48..50]).
            assert_eq!(
                pixel(&icon, 32, 24),
                [255, expected_mark[0], expected_mark[1], expected_mark[2]],
                "unexpected arrowhead color for {status:?}"
            );
            // Compact arrowhead shoulder (viewBox [52..54, 40..42]).
            assert_eq!(
                pixel(&icon, 26, 20),
                [255, expected_mark[0], expected_mark[1], expected_mark[2]],
                "unexpected arrowhead shoulder color for {status:?}"
            );
            // Open side channel between arrowhead shoulder and V arm (viewBox [44..46, 44..46]).
            assert_eq!(
                pixel(&icon, 22, 22),
                [255, expected_fill[0], expected_fill[1], expected_fill[2]],
                "unexpected side channel fill between arrowhead and V for {status:?}"
            );
            // Clear vertical gap between arrowhead tip (y=58.0) and V inner vertex (y≈91.5).
            assert_eq!(
                pixel(&icon, 32, 36),
                [255, expected_fill[0], expected_fill[1], expected_fill[2]],
                "unexpected gap color between arrowhead and V for {status:?}"
            );
        }
    }

    #[tokio::test]
    async fn retry_tray_enable_recovers_after_delayed_watcher() {
        let attempts = std::sync::atomic::AtomicUsize::new(0);
        let outcome = retry_tray_enable(
            Duration::from_secs(1),
            Duration::from_millis(10),
            "timed out",
            || true,
            || {
                let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                async move {
                    if n < 3 {
                        TrayEnableOutcome::Unavailable("watcher starting".to_string())
                    } else {
                        TrayEnableOutcome::Active
                    }
                }
            },
        )
        .await;

        assert_eq!(outcome, TrayEnableOutcome::Active);
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn retry_tray_enable_respects_timeout_on_stalled_dbus() {
        let outcome = retry_tray_enable(
            Duration::from_millis(40),
            Duration::from_millis(10),
            "timed out waiting for watcher",
            || true,
            std::future::pending::<TrayEnableOutcome>,
        )
        .await;

        assert_eq!(
            outcome,
            TrayEnableOutcome::Unavailable("timed out waiting for watcher".to_string())
        );
    }

    #[tokio::test]
    async fn retry_tray_enable_aborts_when_cancelled_mid_startup() {
        let keep_enabled = Arc::new(AtomicBool::new(true));
        let keep_for_attempt = Arc::clone(&keep_enabled);
        let attempts = std::sync::atomic::AtomicUsize::new(0);

        let outcome = retry_tray_enable(
            Duration::from_secs(5),
            Duration::from_millis(10),
            "timed out",
            || keep_enabled.load(Ordering::SeqCst),
            || {
                let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                let flag = Arc::clone(&keep_for_attempt);
                async move {
                    if n == 2 {
                        // Simulate user disabling "Keep running in the tray" during startup window.
                        flag.store(false, Ordering::SeqCst);
                    }
                    TrayEnableOutcome::Unavailable("watcher starting".to_string())
                }
            },
        )
        .await;

        assert_eq!(outcome, TrayEnableOutcome::Cancelled);
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }
}
