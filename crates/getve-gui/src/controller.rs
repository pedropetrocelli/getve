use std::cell::RefCell;
use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use getve_core::{
    AppAutomationAction, AppSummary, AutomationExecutionContext, AutomationRunReport,
    BackupImportOptions, CATALOG_SCHEMA_VERSION, CatalogRecipeEntry, DEFAULT_RECIPE_CATALOG_URL,
    DashboardGroupBy, DashboardSortOrder, DbusNotifier, ElevationMethod, ExportOptions, GetVeError,
    GetVeService, InstallPlan, NotificationOutcome, RealSystemctl, RecipeCatalogIndex, ScannedApp,
    TimerStatus, UserSettings, apply_check_interval, detect_appimage_version,
    infer_source_type_from_url, is_appimage_path, resolve_cli_exec_path, sync_autostart,
    timer_status, uninstall_timer, validate_safe_user_install_path,
};
use slint::{CloseRequestResponse, ComponentHandle, Model, ModelRc, VecModel, Weak};
use tokio::runtime::{Handle, Runtime};
use tokio::sync::mpsc;

use crate::dialogs;
use crate::mapper::{
    CachedAppEntry, IconFingerprint, IconFingerprintMap, PreloadedIconData, PreparedScanResults,
    SCAN_PAGE_SIZE, UiIconCache, allowed_icon_roots_for_home, app_config_to_form_with_state,
    auto_download_mode_from_index, auto_install_mode_from_index, check_interval_from_index,
    empty_app_form, empty_install_modal, empty_test_preview, forge_kind_to_index,
    form_to_app_config, format_scan_header_summary, format_scan_pagination_summary,
    group_by_from_index, host_summary, icon_file_fingerprint, install_plan_to_modal,
    parse_import_preview, preload_icon_in, prepare_catalog_rows, prepare_dashboard_rows,
    prepare_scan_results, prepare_scanned_app_page, running_test_preview,
    settings_to_view_with_desktop, sort_order_from_index, source_type_to_index,
    test_error_to_preview, test_report_to_preview, theme_from_index, theme_to_index,
};
use crate::tray::{
    TRAY_RETRY_INTERVAL, TrayAction, TrayController, TrayEnableOutcome, compute_tray_status,
    retry_tray_enable,
};
use crate::ui::{CatalogRecipeRowData, ImportPreviewItem, MainWindow, ScannedAppRowData};

const TRAY_STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const TRAY_MINIMIZED_STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
const TRAY_TOGGLE_TIMEOUT: Duration = Duration::from_secs(3);

/// Runs tray attachment with retry and timeout strictly inside the owned Tokio runtime.
///
/// Safe to call from a non-Tokio thread (such as the Slint UI main thread): all `tokio::time::*`
/// and async D-Bus calls happen inside `handle.block_on(async move { ... })` so a Tokio reactor
/// and time driver are always active.
fn block_on_tray_enable<F, Fut>(
    handle: &Handle,
    timeout: Duration,
    retry_interval: Duration,
    timeout_message: &str,
    attempt: F,
) -> TrayEnableOutcome
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = TrayEnableOutcome>,
{
    handle.block_on(async move {
        retry_tray_enable(timeout, retry_interval, timeout_message, || true, attempt).await
    })
}

thread_local! {
    static UI_ICON_CACHE: RefCell<UiIconCache> = RefCell::new(UiIconCache::default());
}

fn cached_row_icon_candidates(
    candidates: &[PathBuf],
    fallback: Option<&std::path::Path>,
) -> (slint::Image, bool) {
    UI_ICON_CACHE.with(|cache| {
        cache
            .borrow_mut()
            .get_or_load_candidates(candidates, fallback)
    })
}

struct GuiState {
    service: Arc<GetVeService>,
    runtime: Arc<Runtime>,
    pending_plan: Mutex<Option<InstallPlan>>,
    queued_elevated_plans: Mutex<VecDeque<InstallPlan>>,
    cached_summaries: Mutex<Vec<AppSummary>>,
    icon_fingerprints: Mutex<IconFingerprintMap>,
    sort_order: Mutex<DashboardSortOrder>,
    group_by: Mutex<DashboardGroupBy>,
    export_target_ids: Mutex<Vec<String>>,
    cached_catalog: Mutex<Vec<CatalogRecipeEntry>>,
    selected_catalog_ids: Mutex<HashSet<String>>,
    cached_scan_results: Mutex<PreparedScanResults>,
    selected_scan_recipe_ids: Mutex<HashSet<String>>,
    scan_visible_limit: AtomicUsize,
    tray: Arc<TrayController>,
    tray_tx: mpsc::UnboundedSender<TrayAction>,
    minimize_to_tray: AtomicBool,
    quitting: AtomicBool,
    desktop_status: Mutex<(String, bool)>,
    active_downloads: AtomicUsize,
    global_error_count: AtomicUsize,
}

impl GuiState {
    fn new(
        service: Arc<GetVeService>,
        runtime: Arc<Runtime>,
        sort_order: DashboardSortOrder,
        group_by: DashboardGroupBy,
        minimize_to_tray: bool,
        tray: Arc<TrayController>,
        tray_tx: mpsc::UnboundedSender<TrayAction>,
    ) -> Self {
        Self {
            service,
            runtime,
            pending_plan: Mutex::new(None),
            queued_elevated_plans: Mutex::new(VecDeque::new()),
            cached_summaries: Mutex::new(Vec::new()),
            icon_fingerprints: Mutex::new(IconFingerprintMap::new()),
            sort_order: Mutex::new(sort_order),
            group_by: Mutex::new(group_by),
            export_target_ids: Mutex::new(Vec::new()),
            cached_catalog: Mutex::new(Vec::new()),
            selected_catalog_ids: Mutex::new(HashSet::new()),
            cached_scan_results: Mutex::new(PreparedScanResults::default()),
            selected_scan_recipe_ids: Mutex::new(HashSet::new()),
            scan_visible_limit: AtomicUsize::new(SCAN_PAGE_SIZE),
            tray,
            tray_tx,
            minimize_to_tray: AtomicBool::new(minimize_to_tray),
            quitting: AtomicBool::new(false),
            desktop_status: Mutex::new((String::new(), false)),
            active_downloads: AtomicUsize::new(0),
            global_error_count: AtomicUsize::new(0),
        }
    }

    fn sync_tray_status_async(&self) {
        let summaries = self
            .cached_summaries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let is_downloading = self.active_downloads.load(Ordering::SeqCst) > 0;
        let global_errors = self.global_error_count.load(Ordering::SeqCst);
        let status = compute_tray_status(&summaries, is_downloading, global_errors);
        let tray = Arc::clone(&self.tray);
        self.runtime.handle().spawn(async move {
            tray.update_status(status).await;
        });
    }

    fn begin_download(&self) {
        self.active_downloads.fetch_add(1, Ordering::SeqCst);
        self.sync_tray_status_async();
    }

    fn end_download(&self) {
        let _ = self
            .active_downloads
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
                Some(cur.saturating_sub(1))
            });
        self.sync_tray_status_async();
    }

    fn enqueue_elevated_plans(&self, window: &MainWindow, plans: Vec<InstallPlan>) {
        if plans.is_empty() {
            return;
        }
        {
            let mut queue = self
                .queued_elevated_plans
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            for plan in plans {
                queue.push_back(plan);
            }
        }
        let has_active = self
            .pending_plan
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some();
        if !has_active {
            self.present_next_elevated_modal(window);
        }
    }

    fn present_next_elevated_modal(&self, window: &MainWindow) {
        let next = self
            .queued_elevated_plans
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pop_front();
        if let Some(plan) = next {
            let modal = install_plan_to_modal(&plan, self.service.host().has_pkexec);
            *self.pending_plan.lock().unwrap_or_else(|p| p.into_inner()) = Some(plan);
            window.set_install_modal(modal);
            let _ = window.show();
        }
    }

    fn set_desktop_status(&self, msg: impl Into<String>, is_warning: bool) {
        *self
            .desktop_status
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = (msg.into(), is_warning);
    }

    fn apply_settings_data(
        &self,
        window: &MainWindow,
        settings: &UserSettings,
        timer: Option<&TimerStatus>,
        status_message: &str,
        status_is_error: bool,
    ) {
        let (desktop_msg, desktop_warn) = self
            .desktop_status
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        window.set_settings_data(settings_to_view_with_desktop(
            settings,
            timer,
            self.service.host(),
            self.service.storage().paths(),
            status_message,
            status_is_error,
            self.tray.is_active(),
            &desktop_msg,
            desktop_warn,
        ));
    }

    fn apply_catalog_rows(&self, window: &MainWindow) {
        let catalog = self
            .cached_catalog
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let tracked_ids: HashSet<String> = self
            .cached_summaries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|s| s.id.clone())
            .collect();
        let selected_ids = self
            .selected_catalog_ids
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let query = window.get_repo_catalog_search_query().to_string();
        let format_idx = window.get_repo_catalog_format_filter();
        let installable_only = window.get_repo_catalog_installable_only();
        let rows = prepare_catalog_rows(
            &catalog,
            &query,
            format_idx,
            installable_only,
            self.service.host(),
            &tracked_ids,
            &selected_ids,
            Some(&self.service.storage().paths().home_dir),
        );
        let selected_count = catalog
            .iter()
            .filter(|entry| selected_ids.contains(&entry.id))
            .count() as i32;
        window.set_repo_catalog_selected_count(selected_count);
        window.set_repo_catalog_rows(ModelRc::from(Rc::new(VecModel::from(rows))));
    }

    fn apply_scan_rows(&self, window: &MainWindow) {
        let query = window.get_repo_catalog_scan_search_query().to_string();
        let unlinked_only = window.get_repo_catalog_scan_unlinked_only();
        let catalog_only = window.get_repo_catalog_scan_catalog_only();
        self.apply_scan_rows_with(window, &query, unlinked_only, catalog_only);
    }

    fn apply_scan_rows_with(
        &self,
        window: &MainWindow,
        query: &str,
        unlinked_only: bool,
        catalog_only: bool,
    ) {
        let visible_limit = self
            .scan_visible_limit
            .load(Ordering::SeqCst)
            .max(SCAN_PAGE_SIZE);
        let page = {
            let prepared = self
                .cached_scan_results
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let selected_ids = self
                .selected_scan_recipe_ids
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            prepare_scanned_app_page(
                &prepared,
                query,
                unlinked_only,
                catalog_only,
                &selected_ids,
                visible_limit,
            )
        };

        let header_summary = format_scan_header_summary(
            page.shown_count,
            page.total_matching,
            page.total_detected,
            page.catalog_matched_count,
        );
        let pagination_summary = if page.has_more {
            format_scan_pagination_summary(page.shown_count, page.total_matching)
        } else {
            String::new()
        };

        window.set_repo_catalog_scan_total_count(page.total_detected as i32);
        window.set_repo_catalog_scan_matching_count(page.total_matching as i32);
        window.set_repo_catalog_scan_matched_count(page.catalog_matched_count as i32);
        window.set_repo_catalog_scan_header_summary(header_summary.into());
        window.set_repo_catalog_scan_has_more(page.has_more);
        window.set_repo_catalog_scan_pagination_summary(pagination_summary.into());
        window.set_repo_catalog_scan_selected_count(page.selected_count as i32);
        window.set_repo_catalog_scan_rows(ModelRc::from(Rc::new(VecModel::from(page.rows))));
    }

    fn apply_cached_rows(&self, window: &MainWindow) {
        let summaries = self
            .cached_summaries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let entries: Vec<CachedAppEntry> = summaries
            .into_iter()
            .map(|summary| {
                let (icon, has_icon) = cached_row_icon_candidates(
                    &summary.icon_candidates,
                    summary.icon_path.as_deref(),
                );
                CachedAppEntry {
                    summary,
                    icon,
                    has_icon,
                }
            })
            .collect();
        let sort_order = *self.sort_order.lock().unwrap_or_else(|p| p.into_inner());
        let group_by = *self.group_by.lock().unwrap_or_else(|p| p.into_inner());
        let query = window.get_search_query().to_string();
        let status_filter = window.get_status_filter();
        let rows = prepare_dashboard_rows(&entries, &query, status_filter, sort_order, group_by);
        window.set_total_app_count(entries.len() as i32);
        window.set_app_rows(ModelRc::from(Rc::new(VecModel::from(rows))));
    }
}

pub fn attach(
    window: &MainWindow,
    service: Arc<GetVeService>,
    runtime: Arc<Runtime>,
    start_minimized: bool,
) -> Result<bool> {
    // First-run Obtainium-style self-entry bootstrap (never re-adds once removed).
    let _ = service.ensure_self_bootstrapped();

    // Constrain UI icon cache reads to this user's home directory and /usr/share.
    let allowed_roots = allowed_icon_roots_for_home(&service.storage().paths().home_dir);
    UI_ICON_CACHE.with(|cache| cache.borrow_mut().set_allowed_roots(allowed_roots));

    // Capture the live OS scheme before any explicit Palette override, then apply persisted theme.
    // Leaving Palette.color-scheme untouched in System mode preserves live OS tracking and falls
    // back to Dark whenever the portal reports ColorScheme.unknown.
    let initial_settings = service.get_settings().unwrap_or_default();
    let (tray_tx, tray_rx) = mpsc::unbounded_channel();
    let tray = Arc::new(TrayController::new());
    let state = Arc::new(GuiState::new(
        Arc::clone(&service),
        Arc::clone(&runtime),
        initial_settings.sort_order,
        initial_settings.group_by,
        initial_settings.minimize_to_tray,
        Arc::clone(&tray),
        tray_tx.clone(),
    ));

    // Start the optional FreeDesktop StatusNotifierItem tray when enabled.
    // When launched with `--minimized` (e.g. KDE Plasma autostart), poll within the owned Tokio
    // runtime handle until StatusNotifierWatcher finishes starting or the timeout elapses.
    // When launched normally (without --minimized), register asynchronously in the background
    // so a slow or hung D-Bus StatusNotifierWatcher can never stall GUI launch.
    let mut should_show_window = true;
    if initial_settings.minimize_to_tray {
        if start_minimized {
            let outcome = block_on_tray_enable(
                runtime.handle(),
                TRAY_MINIMIZED_STARTUP_TIMEOUT,
                TRAY_RETRY_INTERVAL,
                "Timed out waiting for system tray host (StatusNotifierWatcher). Opened normally.",
                || state.tray.enable(tray_tx.clone()),
            );
            match outcome {
                TrayEnableOutcome::Active | TrayEnableOutcome::AlreadyActive => {
                    should_show_window = false;
                }
                TrayEnableOutcome::Cancelled => {}
                TrayEnableOutcome::Unavailable(reason) => {
                    state.set_desktop_status(reason, true);
                    window.set_toast_message(
                        "Opened normally because no system tray host was detected.".into(),
                    );
                    window.set_toast_is_error(false);
                }
            }
        } else {
            let weak_tray = window.as_weak();
            let st_tray = Arc::clone(&state);
            runtime.handle().spawn(async move {
                let outcome = st_tray
                    .tray
                    .enable_with_retry(
                        tray_tx,
                        TRAY_STARTUP_TIMEOUT,
                        TRAY_RETRY_INTERVAL,
                        "Timed out waiting for system tray host (StatusNotifierWatcher). Closing the window will exit GetVe normally.",
                        &st_tray.minimize_to_tray,
                    )
                    .await;
                match outcome {
                    TrayEnableOutcome::Active | TrayEnableOutcome::AlreadyActive => {
                        if st_tray.minimize_to_tray.load(Ordering::SeqCst) {
                            st_tray.sync_tray_status_async();
                            refresh_settings_async(weak_tray, st_tray, "", false);
                        } else {
                            st_tray.tray.disable().await;
                        }
                    }
                    TrayEnableOutcome::Cancelled => {}
                    TrayEnableOutcome::Unavailable(reason) => {
                        if st_tray.minimize_to_tray.load(Ordering::SeqCst) {
                            st_tray.set_desktop_status(reason, true);
                            refresh_settings_async(weak_tray, st_tray, "", false);
                        }
                    }
                }
            });
        }
    }

    let detected_system_is_light = window.global::<crate::ui::Theme>().get_system_is_light();
    window
        .global::<crate::ui::Theme>()
        .set_system_is_light(detected_system_is_light);
    if initial_settings.theme != getve_core::ThemePreference::System {
        window.invoke_apply_theme_mode(theme_to_index(initial_settings.theme));
    }
    window.set_app_version(env!("CARGO_PKG_VERSION").into());
    window.set_host_summary(host_summary(service.host()).into());
    window.set_app_form(empty_app_form());
    window.set_test_preview(empty_test_preview());
    window.set_install_modal(empty_install_modal());
    state.apply_settings_data(window, &initial_settings, None, "", false);

    // Process tray icon & menu actions on the Tokio runtime.
    spawn_tray_action_loop(window.as_weak(), Arc::clone(&state), tray_rx);

    // Intercept window close: hide to tray when enabled and active, otherwise quit cleanly.
    {
        let st = Arc::clone(&state);
        window.window().on_close_requested(move || {
            let keep_in_tray = !st.quitting.load(Ordering::SeqCst)
                && st.minimize_to_tray.load(Ordering::SeqCst)
                && st.tray.is_active();
            if keep_in_tray {
                CloseRequestResponse::HideWindow
            } else {
                let _ = slint::quit_event_loop();
                CloseRequestResponse::HideWindow
            }
        });
    }

    // Kick off initial data load asynchronously.
    refresh_apps_async(window.as_weak(), Arc::clone(&state));
    refresh_settings_async(window.as_weak(), Arc::clone(&state), "", false);

    // Filter
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_filter_changed(move |_, _| {
            if let Some(w) = weak.upgrade() {
                st.apply_cached_rows(&w);
            }
        });
    }

    // Check All
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_check_all_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            w.set_busy(true);
            w.set_toast_message("Checking all tracked apps for updates…".into());
            w.set_toast_is_error(false);
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let res = st_cb.service.check_all().await;
                let (automation, pending_plans) = match &res {
                    Ok(reports) => {
                        st_cb.global_error_count.store(0, Ordering::SeqCst);
                        run_gui_automation(&st_cb, reports).await
                    }
                    Err(_) => {
                        st_cb.global_error_count.store(1, Ordering::SeqCst);
                        st_cb.sync_tray_status_async();
                        (None, Vec::new())
                    }
                };
                let _ = weak_cb.upgrade_in_event_loop(move |w| {
                    w.set_busy(false);
                    match res {
                        Ok(reports) => {
                            let updates = reports
                                .iter()
                                .filter(|r| {
                                    matches!(r.status, getve_core::AppStatus::UpdateAvailable)
                                })
                                .count();
                            let errors = reports.iter().filter(|r| r.error.is_some()).count();
                            let auto_suffix = automation
                                .as_ref()
                                .map(format_automation_toast_suffix)
                                .unwrap_or_default();
                            let auto_failed = automation
                                .as_ref()
                                .is_some_and(automation_has_failures);
                            w.set_toast_message(
                                format!(
                                    "Checked {} app(s): {} update(s) available, {} error(s).{auto_suffix}",
                                    reports.len(),
                                    updates,
                                    errors
                                )
                                .into(),
                            );
                            w.set_toast_is_error(errors > 0 || auto_failed);
                        }
                        Err(err) => {
                            w.set_toast_message(format!("Check failed: {err}").into());
                            w.set_toast_is_error(true);
                        }
                    }
                    refresh_apps_async(w.as_weak(), Arc::clone(&st_cb));
                    st_cb.enqueue_elevated_plans(&w, pending_plans);
                });
            });
        });
    }

    // Check single app
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_check_app_clicked(move |id| {
            let id = id.to_string();
            let Some(w) = weak.upgrade() else { return };
            w.set_busy(true);
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let res = st_cb.service.check_app(&id).await;
                let (automation, pending_plans) = match &res {
                    Ok(report) => {
                        st_cb.global_error_count.store(0, Ordering::SeqCst);
                        run_gui_automation(&st_cb, std::slice::from_ref(report)).await
                    }
                    Err(_) => {
                        st_cb.global_error_count.store(1, Ordering::SeqCst);
                        st_cb.sync_tray_status_async();
                        (None, Vec::new())
                    }
                };
                let _ = weak_cb.upgrade_in_event_loop(move |w| {
                    w.set_busy(false);
                    match res {
                        Ok(report) => {
                            if let Some(err) = report.error {
                                w.set_toast_message(format!("Check '{id}' failed: {err}").into());
                                w.set_toast_is_error(true);
                            } else {
                                let ver = report.latest_version.as_deref().unwrap_or("unknown");
                                let auto_suffix = automation
                                    .as_ref()
                                    .map(format_automation_toast_suffix)
                                    .unwrap_or_default();
                                let auto_failed =
                                    automation.as_ref().is_some_and(automation_has_failures);
                                w.set_toast_message(
                                    format!(
                                        "Checked '{id}': latest version {ver} ({}).{auto_suffix}",
                                        report.status
                                    )
                                    .into(),
                                );
                                w.set_toast_is_error(auto_failed);
                            }
                        }
                        Err(err) => {
                            w.set_toast_message(format!("Check '{id}' failed: {err}").into());
                            w.set_toast_is_error(true);
                        }
                    }
                    refresh_apps_async(w.as_weak(), Arc::clone(&st_cb));
                    st_cb.enqueue_elevated_plans(&w, pending_plans);
                });
            });
        });
    }

    // Download single app
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_download_app_clicked(move |id| {
            let id = id.to_string();
            let Some(w) = weak.upgrade() else { return };
            w.set_busy(true);
            w.set_toast_message(format!("Downloading and verifying '{id}'…").into());
            w.set_toast_is_error(false);
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                st_cb.begin_download();
                let res = st_cb.service.download_app(&id, None).await;
                st_cb.end_download();
                let _ = weak_cb.upgrade_in_event_loop(move |w| {
                    w.set_busy(false);
                    match res {
                        Ok(artifact) => {
                            w.set_toast_message(
                                format!(
                                    "Downloaded '{id}' v{} to {} ({}).",
                                    artifact.version,
                                    artifact.file_path.display(),
                                    artifact.verification
                                )
                                .into(),
                            );
                            w.set_toast_is_error(false);
                        }
                        Err(err) => {
                            w.set_toast_message(format!("Download '{id}' failed: {err}").into());
                            w.set_toast_is_error(true);
                        }
                    }
                    refresh_apps_async(w.as_weak(), st_cb);
                });
            });
        });
    }

    // Prepare install (domain pinning + checksum verification happen BEFORE opening modal)
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_request_install_clicked(move |id| {
            let id = id.to_string();
            let Some(w) = weak.upgrade() else { return };
            w.set_busy(true);
            w.set_toast_message(
                format!("Downloading & verifying '{id}' before showing install confirmation…")
                    .into(),
            );
            w.set_toast_is_error(false);
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                st_cb.begin_download();
                let res = st_cb
                    .service
                    .prepare_install(&id, ElevationMethod::Pkexec)
                    .await;
                st_cb.end_download();
                let _ = weak_cb.upgrade_in_event_loop(move |w| {
                    w.set_busy(false);
                    match res {
                        Ok(plan) => {
                            let modal =
                                install_plan_to_modal(&plan, st_cb.service.host().has_pkexec);
                            *st_cb.pending_plan.lock().unwrap_or_else(|p| p.into_inner()) =
                                Some(plan);
                            w.set_toast_message("".into());
                            w.set_install_modal(modal);
                            refresh_apps_async(w.as_weak(), st_cb);
                        }
                        Err(err) => {
                            w.set_toast_message(
                                format!("Install preparation failed for '{id}': {err}").into(),
                            );
                            w.set_toast_is_error(true);
                            refresh_apps_async(w.as_weak(), st_cb);
                        }
                    }
                });
            });
        });
    }

    // Open Release Notes modal
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_open_release_notes_clicked(move |id| {
            let id = id.to_string();
            let found = st
                .cached_summaries
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .find(|s| s.id == id.as_str())
                .cloned();
            if let (Some(w), Some(summary)) = (weak.upgrade(), found)
                && let Some(notes) = summary.latest_release_notes
            {
                w.set_release_notes_app_name(summary.name.into());
                w.set_release_notes_version(summary.latest_version.unwrap_or_default().into());
                w.set_release_notes_body(notes.into());
                w.set_release_notes_modal_visible(true);
            }
        });
    }

    // Skip current latest version for an app
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_skip_app_version_clicked(move |id| {
            let id = id.to_string();
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let id_for_task = id.clone();
                let res =
                    tokio::task::spawn_blocking(move || svc.skip_app_version(&id_for_task, None))
                        .await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| match res {
                    Ok(Ok(updated)) => {
                        let ver = updated.skipped_version.as_deref().unwrap_or("current");
                        w.set_toast_message(
                            format!(
                                "Skipped version {ver} for '{id}'. Updates will resume on a newer release."
                            )
                            .into(),
                        );
                        w.set_toast_is_error(false);
                        refresh_apps_async(w.as_weak(), st_cb);
                    }
                    Ok(Err(err)) => {
                        w.set_toast_message(format!("Failed to skip '{id}': {err}").into());
                        w.set_toast_is_error(true);
                    }
                    Err(join_err) => {
                        w.set_toast_message(format!("Skip task failed: {join_err}").into());
                        w.set_toast_is_error(true);
                    }
                });
            });
        });
    }

    // Pause / Resume updates for an app
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_toggle_hold_app_clicked(move |id, held| {
            let id = id.to_string();
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let id_for_task = id.clone();
                let res = tokio::task::spawn_blocking(move || {
                    svc.set_app_hold_updates(&id_for_task, held)
                })
                .await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| match res {
                    Ok(Ok(_)) => {
                        let msg = if held {
                            format!(
                                "Paused updates for '{id}'. Checks, notifications, and automation are paused."
                            )
                        } else {
                            format!("Resumed update tracking for '{id}'.")
                        };
                        w.set_toast_message(msg.into());
                        w.set_toast_is_error(false);
                        refresh_apps_async(w.as_weak(), st_cb);
                    }
                    Ok(Err(err)) => {
                        w.set_toast_message(
                            format!("Failed to update pause state for '{id}': {err}").into(),
                        );
                        w.set_toast_is_error(true);
                    }
                    Err(join_err) => {
                        w.set_toast_message(format!("Pause task failed: {join_err}").into());
                        w.set_toast_is_error(true);
                    }
                });
            });
        });
    }

    // Roll back user-space AppImage or tarball to most recent restore point
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_rollback_app_clicked(move |id| {
            let id = id.to_string();
            let Some(w) = weak.upgrade() else { return };
            w.set_busy(true);
            w.set_toast_message(format!("Rolling back '{id}' to previous version…").into());
            w.set_toast_is_error(false);
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let id_for_task = id.clone();
                let res = tokio::task::spawn_blocking(move || svc.rollback_app(&id_for_task)).await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| {
                    w.set_busy(false);
                    match res {
                        Ok(Ok(outcome)) => {
                            w.set_toast_message(
                                format!(
                                    "Rolled back '{id}' to v{} ({}).",
                                    outcome.restored_version,
                                    outcome.restored_path.display()
                                )
                                .into(),
                            );
                            w.set_toast_is_error(false);
                            refresh_apps_async(w.as_weak(), st_cb);
                        }
                        Ok(Err(err)) => {
                            w.set_toast_message(
                                format!("Rollback failed for '{id}': {err}").into(),
                            );
                            w.set_toast_is_error(true);
                            refresh_apps_async(w.as_weak(), st_cb);
                        }
                        Err(join_err) => {
                            w.set_toast_message(format!("Rollback task failed: {join_err}").into());
                            w.set_toast_is_error(true);
                        }
                    }
                });
            });
        });
    }

    // Cancel install modal
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_cancel_install_modal_clicked(move || {
            *st.pending_plan.lock().unwrap_or_else(|p| p.into_inner()) = None;
            if let Some(w) = weak.upgrade() {
                w.set_install_modal(empty_install_modal());
                w.set_toast_message("Installation cancelled.".into());
                w.set_toast_is_error(false);
                st.present_next_elevated_modal(&w);
            }
        });
    }

    // Confirm install modal (runs pkexec/rootless install off the UI thread)
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_confirm_install_modal_clicked(move || {
            let plan = st
                .pending_plan
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let Some(plan) = plan else { return };
            let Some(w) = weak.upgrade() else { return };
            let mut modal = w.get_install_modal();
            modal.is_running = true;
            modal.error_message = "".into();
            w.set_install_modal(modal);
            w.set_busy(true);

            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            let app_id = plan.app_id.clone();
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let res = tokio::task::spawn_blocking(move || svc.commit_install(&plan)).await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| {
                    w.set_busy(false);
                    match res {
                        Ok(Ok(outcome)) => {
                            *st_cb.pending_plan.lock().unwrap_or_else(|p| p.into_inner()) = None;
                            w.set_install_modal(empty_install_modal());
                            let notes = if outcome.notes.is_empty() {
                                String::new()
                            } else {
                                format!(" ({})", outcome.notes.join("; "))
                            };
                            w.set_toast_message(
                                format!(
                                    "Installed '{app_id}' version {}{notes}.",
                                    outcome.installed_version
                                )
                                .into(),
                            );
                            w.set_toast_is_error(false);
                            refresh_apps_async(w.as_weak(), Arc::clone(&st_cb));
                            st_cb.present_next_elevated_modal(&w);
                        }
                        Ok(Err(err)) => {
                            let mut modal = w.get_install_modal();
                            modal.is_running = false;
                            modal.error_message = err.to_string().into();
                            w.set_install_modal(modal);
                            refresh_apps_async(w.as_weak(), st_cb);
                        }
                        Err(join_err) => {
                            let mut modal = w.get_install_modal();
                            modal.is_running = false;
                            modal.error_message =
                                format!("Installer task panicked: {join_err}").into();
                            w.set_install_modal(modal);
                        }
                    }
                });
            });
        });
    }

    // Open Add Form (full-page)
    {
        let weak = window.as_weak();
        window.on_open_add_form_clicked(move || {
            if let Some(w) = weak.upgrade() {
                w.set_app_form(empty_app_form());
                w.set_test_preview(empty_test_preview());
                w.set_form_error("".into());
                w.set_form_saving(false);
                w.set_active_view(1);
            }
        });
    }

    // Open Edit Form (full-page)
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_open_edit_form_clicked(move |id| {
            let id = id.to_string();
            let weak_cb = weak.clone();
            let svc = Arc::clone(&st.service);
            st.runtime.handle().spawn(async move {
                let res = tokio::task::spawn_blocking(move || {
                    let app = svc.get_app(&id)?;
                    let app_state = svc.get_app_state(&id).ok().flatten();
                    Ok::<_, anyhow::Error>((app, app_state))
                })
                .await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| match res {
                    Ok(Ok((app, app_state))) => {
                        w.set_app_form(app_config_to_form_with_state(
                            &app,
                            true,
                            app_state.as_ref(),
                        ));
                        w.set_test_preview(empty_test_preview());
                        w.set_form_error("".into());
                        w.set_form_saving(false);
                        w.set_active_view(1);
                    }
                    Ok(Err(err)) => {
                        w.set_toast_message(format!("Failed to load app: {err}").into());
                        w.set_toast_is_error(true);
                    }
                    Err(err) => {
                        w.set_toast_message(format!("Load task failed: {err}").into());
                        w.set_toast_is_error(true);
                    }
                });
            });
        });
    }

    // Auto-detect source type & forge kind in Simple mode as user enters Source URL
    {
        let weak = window.as_weak();
        window.on_source_url_edited(move |text| {
            let Some(w) = weak.upgrade() else { return };
            let mut form = w.get_app_form();
            if !form.advanced_mode {
                let (st_inferred, fk_inferred) = infer_source_type_from_url(text.as_str());
                form.source_type_index = source_type_to_index(st_inferred);
                form.forge_kind_index = forge_kind_to_index(fk_inferred);
                w.set_app_form(form);
            }
        });
    }

    // Track local install path edits to toggle optional Installed Version input for AppImage adoption
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_install_path_edited(move |text| {
            let Some(w) = weak.upgrade() else { return };
            let mut form = w.get_app_form();
            let trimmed = text.trim();
            if form.package_format_index == 3 && !trimmed.is_empty() {
                let p = PathBuf::from(trimmed);
                let is_file_like = is_appimage_path(&p) || p.is_file();
                form.show_adopted_version_input = is_file_like;
                let paths = st.service.storage().paths();
                if is_file_like
                    && form.adopted_version.trim().is_empty()
                    && let Some(ver) =
                        detect_appimage_version(&p, &paths.desktop_entries_dir(), &paths.home_dir)
                {
                    form.adopted_version = ver.into();
                }
            } else {
                form.show_adopted_version_input = false;
            }
            w.set_app_form(form);
        });
    }

    // Pick existing local .AppImage file to adopt in place
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_pick_install_file_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let current = w.get_app_form().install_path.to_string();
            let paths = st.service.storage().paths().clone();
            let initial = if current.trim().is_empty() {
                Some(paths.home_dir.clone())
            } else {
                Some(PathBuf::from(current.trim()))
            };
            let weak_cb = weak.clone();
            st.runtime.handle().spawn(async move {
                let res = dialogs::pick_existing_appimage_file(initial.as_deref()).await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| match res {
                    Ok(Some(path)) => {
                        let mut form = w.get_app_form();
                        form.install_path = path.display().to_string().into();
                        form.show_adopted_version_input = true;
                        if let Some(ver) = detect_appimage_version(
                            &path,
                            &paths.desktop_entries_dir(),
                            &paths.home_dir,
                        ) {
                            form.adopted_version = ver.into();
                        } else {
                            form.adopted_version = "".into();
                        }
                        w.set_app_form(form);
                    }
                    Ok(None) => {}
                    Err(err) => {
                        w.set_form_error(format!("File dialog failed: {err}").into());
                    }
                });
            });
        });
    }

    // Pick custom per-app install directory (under $HOME)
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_pick_install_dir_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let current = w.get_app_form().install_path.to_string();
            let initial = if current.trim().is_empty() {
                Some(st.service.storage().paths().applications_dir())
            } else {
                let p = PathBuf::from(current.trim());
                if p.is_dir() {
                    Some(p)
                } else {
                    p.parent().map(PathBuf::from)
                }
            };
            let weak_cb = weak.clone();
            st.runtime.handle().spawn(async move {
                let res =
                    dialogs::pick_install_directory("Select Install Directory", initial.as_deref())
                        .await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| match res {
                    Ok(Some(path)) => {
                        let mut form = w.get_app_form();
                        form.install_path = path.display().to_string().into();
                        form.show_adopted_version_input = false;
                        form.adopted_version = "".into();
                        w.set_app_form(form);
                    }
                    Ok(None) => {}
                    Err(err) => {
                        w.set_form_error(format!("Folder dialog failed: {err}").into());
                    }
                });
            });
        });
    }

    // Cancel full-page form
    {
        let weak = window.as_weak();
        window.on_cancel_form_clicked(move || {
            if let Some(w) = weak.upgrade() {
                w.set_form_error("".into());
                w.set_active_view(0);
            }
        });
    }

    // Live "Test Extraction" preview on unsaved draft (errors stay scoped to preview panel)
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_test_extraction_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let form = w.get_app_form();
            let draft = match form_to_app_config(&form) {
                Ok(cfg) => cfg,
                Err(err) => {
                    w.set_test_preview(test_error_to_preview(&err.to_string()));
                    return;
                }
            };
            w.set_test_preview(running_test_preview());

            let weak_cb = weak.clone();
            let svc = Arc::clone(&st.service);
            st.runtime.handle().spawn(async move {
                let res = svc.test_app_config(draft).await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| match res {
                    Ok(report) => w.set_test_preview(test_report_to_preview(&report)),
                    Err(err) => w.set_test_preview(test_error_to_preview(&err.to_string())),
                });
            });
        });
    }

    // Save App Form
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_save_form_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let form = w.get_app_form();
            let is_edit = form.is_edit;
            let auto_download = form.auto_download;
            let install_path_raw = form.install_path.trim().to_string();
            let adopted_version_raw = form.adopted_version.trim().to_string();
            let cfg = match form_to_app_config(&form) {
                Ok(c) => c,
                Err(err) => {
                    w.set_form_error(err.to_string().into());
                    return;
                }
            };
            let supports_local_install_path = matches!(
                cfg.package.format,
                getve_core::PackageFormat::Appimage
                    | getve_core::PackageFormat::Tarball
                    | getve_core::PackageFormat::Binary
            );
            let install_path_opt = if supports_local_install_path && !install_path_raw.is_empty() {
                let candidate = PathBuf::from(&install_path_raw);
                if let Err(err) = validate_safe_user_install_path(
                    &candidate,
                    &st.service.storage().paths().home_dir,
                    cfg.package.format,
                ) {
                    w.set_form_error(err.to_string().into());
                    return;
                }
                Some(candidate)
            } else {
                None
            };
            let adopted_version_opt = if cfg.package.format == getve_core::PackageFormat::Appimage
                && !adopted_version_raw.is_empty()
            {
                Some(adopted_version_raw)
            } else {
                None
            };
            w.set_form_error("".into());
            w.set_form_saving(true);

            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let res = tokio::task::spawn_blocking(move || {
                    let saved = svc.add_app(cfg, is_edit)?;
                    let _ = svc.set_app_auto_download(&saved.id, auto_download);
                    if supports_local_install_path {
                        svc.set_app_install_path(
                            &saved.id,
                            install_path_opt.as_deref(),
                            adopted_version_opt.as_deref(),
                        )?;
                    }
                    Ok::<_, anyhow::Error>(saved)
                })
                .await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| {
                    w.set_form_saving(false);
                    match res {
                        Ok(Ok(saved)) => {
                            w.set_active_view(0);
                            w.set_toast_message(
                                format!(
                                    "{} '{}' (id: {}, allowed_domains: [{}]).",
                                    if is_edit { "Updated" } else { "Added" },
                                    saved.name,
                                    saved.id,
                                    saved.verification.allowed_domains.join(", ")
                                )
                                .into(),
                            );
                            w.set_toast_is_error(false);
                            refresh_apps_async(w.as_weak(), st_cb);
                        }
                        Ok(Err(err)) => {
                            w.set_form_error(err.to_string().into());
                        }
                        Err(join_err) => {
                            w.set_form_error(format!("Save task failed: {join_err}").into());
                        }
                    }
                });
            });
        });
    }

    // Browse custom download directory
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_pick_download_dir_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let current = w.get_app_form().download_dir.to_string();
            let initial = if current.trim().is_empty() {
                None
            } else {
                Some(PathBuf::from(current.trim()))
            };
            let weak_cb = weak.clone();
            st.runtime.handle().spawn(async move {
                let res = dialogs::pick_download_directory(initial.as_deref()).await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| match res {
                    Ok(Some(path)) => {
                        let mut form = w.get_app_form();
                        form.download_dir = path.display().to_string().into();
                        w.set_app_form(form);
                    }
                    Ok(None) => {}
                    Err(err) => {
                        w.set_form_error(format!("Folder dialog failed: {err}").into());
                    }
                });
            });
        });
    }

    // Import Modal
    {
        let weak = window.as_weak();
        window.on_open_import_modal_clicked(move || {
            if let Some(w) = weak.upgrade() {
                w.set_import_json_text("".into());
                w.set_import_overwrite(false);
                w.set_import_preview_items(ModelRc::from(Rc::new(VecModel::from(Vec::<
                    ImportPreviewItem,
                >::new(
                )))));
                w.set_import_validation_error("".into());
                w.set_import_busy(false);
                w.set_import_modal_visible(true);
            }
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_browse_import_file_clicked(move || {
            let weak_cb = weak.clone();
            st.runtime.handle().spawn(async move {
                let res = dialogs::pick_import_json_file().await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| match res {
                    Ok(Some((_path, content))) => {
                        w.set_import_json_text(content.clone().into());
                        apply_import_preview(&w, &content);
                    }
                    Ok(None) => {}
                    Err(err) => {
                        w.set_import_validation_error(format!("File dialog failed: {err}").into());
                    }
                });
            });
        });
    }

    {
        let weak = window.as_weak();
        window.on_validate_import_clicked(move |raw| {
            if let Some(w) = weak.upgrade() {
                apply_import_preview(&w, raw.as_str());
            }
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_confirm_import_clicked(move |raw, overwrite| {
            let raw = raw.to_string();
            let Some(w) = weak.upgrade() else { return };
            if let Err(err) = parse_import_preview(&raw) {
                w.set_import_validation_error(err.into());
                return;
            }
            w.set_import_validation_error("".into());
            w.set_import_busy(true);

            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let res =
                    tokio::task::spawn_blocking(move || svc.import_json(&raw, overwrite)).await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| {
                    w.set_import_busy(false);
                    match res {
                        Ok(Ok(apps)) => {
                            w.set_import_modal_visible(false);
                            w.set_toast_message(format!("Imported {} app(s).", apps.len()).into());
                            w.set_toast_is_error(false);
                            refresh_apps_async(w.as_weak(), st_cb);
                        }
                        Ok(Err(err)) => {
                            w.set_import_validation_error(err.to_string().into());
                        }
                        Err(join_err) => {
                            w.set_import_validation_error(
                                format!("Import failed: {join_err}").into(),
                            );
                        }
                    }
                });
            });
        });
    }

    // Export All / Single
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_open_export_all_clicked(move || {
            open_export_modal(
                weak.clone(),
                Arc::clone(&st),
                Vec::new(),
                "Export All Tracked Apps",
                "getve-apps.json",
            );
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_open_export_single_clicked(move |id| {
            let id_str = id.to_string();
            open_export_modal(
                weak.clone(),
                Arc::clone(&st),
                vec![id_str.clone()],
                &format!("Export App: {id_str}"),
                &format!("{id_str}.getve.json"),
            );
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_export_portable_toggled(move |portable| {
            let ids = st
                .export_target_ids
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let res = tokio::task::spawn_blocking(move || {
                    svc.export_json_with_options(&ids, ExportOptions { portable })
                })
                .await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| match res {
                    Ok(Ok(json)) => w.set_export_json_text(json.into()),
                    Ok(Err(err)) => {
                        w.set_toast_message(format!("Export failed: {err}").into());
                        w.set_toast_is_error(true);
                    }
                    Err(join_err) => {
                        w.set_toast_message(format!("Export task failed: {join_err}").into());
                        w.set_toast_is_error(true);
                    }
                });
            });
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_save_export_file_clicked(move |suggested_name, json| {
            let suggested_name = suggested_name.to_string();
            let json = json.to_string();
            let Some(w) = weak.upgrade() else { return };
            w.set_export_busy(true);
            let weak_cb = weak.clone();
            st.runtime.handle().spawn(async move {
                let res = dialogs::save_export_json_file(&suggested_name, &json).await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| {
                    w.set_export_busy(false);
                    match res {
                        Ok(Some(path)) => {
                            w.set_export_modal_visible(false);
                            w.set_toast_message(
                                format!("Exported configuration to {}.", path.display()).into(),
                            );
                            w.set_toast_is_error(false);
                        }
                        Ok(None) => {}
                        Err(err) => {
                            w.set_toast_message(format!("Export failed: {err}").into());
                            w.set_toast_is_error(true);
                        }
                    }
                });
            });
        });
    }

    // Remove confirmation modal
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_request_remove_clicked(move |id| {
            let id = id.to_string();
            if let Some(w) = weak.upgrade() {
                let name = st
                    .cached_summaries
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .iter()
                    .find(|s| s.id == id.as_str())
                    .map(|s| s.name.clone())
                    .unwrap_or_else(|| id.clone());
                w.set_remove_app_id(id.into());
                w.set_remove_app_name(name.into());
                w.set_remove_purge_state(false);
                w.set_remove_modal_visible(true);
            }
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_confirm_remove_clicked(move |id, purge_state| {
            let id = id.to_string();
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let id_clone = id.clone();
                let res =
                    tokio::task::spawn_blocking(move || svc.remove_app(&id_clone, purge_state))
                        .await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| {
                    w.set_remove_modal_visible(false);
                    match res {
                        Ok(Ok(())) => {
                            w.set_toast_message(format!("Removed app '{id}'.").into());
                            w.set_toast_is_error(false);
                            refresh_apps_async(w.as_weak(), st_cb);
                        }
                        Ok(Err(err)) => {
                            w.set_toast_message(format!("Remove failed: {err}").into());
                            w.set_toast_is_error(true);
                        }
                        Err(join_err) => {
                            w.set_toast_message(format!("Remove task failed: {join_err}").into());
                            w.set_toast_is_error(true);
                        }
                    }
                });
            });
        });
    }

    // Settings view callbacks
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_open_settings_clicked(move || {
            refresh_settings_async(weak.clone(), Arc::clone(&st), "", false);
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_theme_changed(move |idx| {
            let theme = theme_from_index(idx);
            if let Some(w) = weak.upgrade() {
                w.invoke_apply_theme_mode(theme_to_index(theme));
            }
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let res = tokio::task::spawn_blocking(move || {
                    let mut settings = svc.get_settings().unwrap_or_default();
                    settings.theme = theme;
                    svc.save_settings(&settings)?;
                    Ok::<_, anyhow::Error>(settings)
                })
                .await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| match res {
                    Ok(Ok(_)) => {
                        w.set_toast_message(format!("Theme set to '{theme}'.").into());
                        w.set_toast_is_error(false);
                    }
                    Ok(Err(err)) => {
                        w.set_toast_message(format!("Failed to save theme: {err}").into());
                        w.set_toast_is_error(true);
                    }
                    Err(join_err) => {
                        w.set_toast_message(format!("Theme save failed: {join_err}").into());
                        w.set_toast_is_error(true);
                    }
                });
            });
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_sort_order_changed(move |idx| {
            let order = sort_order_from_index(idx);
            *st.sort_order.lock().unwrap_or_else(|p| p.into_inner()) = order;
            if let Some(w) = weak.upgrade() {
                st.apply_cached_rows(&w);
            }
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let res = tokio::task::spawn_blocking(move || {
                    let mut settings = svc.get_settings().unwrap_or_default();
                    settings.sort_order = order;
                    svc.save_settings(&settings)?;
                    Ok::<_, anyhow::Error>(settings)
                })
                .await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| match res {
                    Ok(Ok(_)) => {
                        w.set_toast_message(format!("Sort order set to '{order}'.").into());
                        w.set_toast_is_error(false);
                    }
                    Ok(Err(err)) => {
                        w.set_toast_message(format!("Failed to save sort order: {err}").into());
                        w.set_toast_is_error(true);
                    }
                    Err(join_err) => {
                        w.set_toast_message(format!("Sort order save failed: {join_err}").into());
                        w.set_toast_is_error(true);
                    }
                });
            });
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_group_by_changed(move |idx| {
            let group = group_by_from_index(idx);
            *st.group_by.lock().unwrap_or_else(|p| p.into_inner()) = group;
            if let Some(w) = weak.upgrade() {
                st.apply_cached_rows(&w);
            }
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let res = tokio::task::spawn_blocking(move || {
                    let mut settings = svc.get_settings().unwrap_or_default();
                    settings.group_by = group;
                    svc.save_settings(&settings)?;
                    Ok::<_, anyhow::Error>(settings)
                })
                .await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| match res {
                    Ok(Ok(_)) => {
                        w.set_toast_message(format!("Grouping set to '{group}'.").into());
                        w.set_toast_is_error(false);
                    }
                    Ok(Err(err)) => {
                        w.set_toast_message(format!("Failed to save grouping: {err}").into());
                        w.set_toast_is_error(true);
                    }
                    Err(join_err) => {
                        w.set_toast_message(format!("Grouping save failed: {join_err}").into());
                        w.set_toast_is_error(true);
                    }
                });
            });
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_save_check_interval_clicked(move |idx| {
            let interval = check_interval_from_index(idx);
            let Some(w) = weak.upgrade() else { return };
            w.set_busy(true);
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let outcome = tokio::task::spawn_blocking(move || {
                    let mut settings = svc.get_settings().unwrap_or_default();
                    settings.check_interval = interval;
                    svc.save_settings(&settings)?;

                    let sync_res = if interval == getve_core::CheckInterval::Manual {
                        apply_check_interval(svc.storage(), interval, None, true, &RealSystemctl)
                    } else {
                        resolve_cli_exec_path(None).and_then(|cli_path| {
                            apply_check_interval(
                                svc.storage(),
                                interval,
                                Some(&cli_path),
                                true,
                                &RealSystemctl,
                            )
                        })
                    };

                    let timer = timer_status(svc.storage(), &RealSystemctl).ok();
                    let (msg, is_warn) = match sync_res {
                        Ok(applied) => {
                            let notes = if applied.notes.is_empty() {
                                String::new()
                            } else {
                                format!(" {}", applied.notes.join(" "))
                            };
                            (
                                format!("Saved check_interval '{interval}' to settings.json.{notes}"),
                                false,
                            )
                        }
                        Err(err) => (
                            format!(
                                "Saved check_interval '{interval}' to settings.json, but systemd sync reported: {err}"
                            ),
                            true,
                        ),
                    };
                    Ok::<_, anyhow::Error>((settings, timer, msg, is_warn))
                })
                .await;

                let _ = weak_cb.upgrade_in_event_loop(move |w| {
                    w.set_busy(false);
                    match outcome {
                        Ok(Ok((settings, timer, msg, is_warn))) => {
                            st_cb.apply_settings_data(&w, &settings, timer.as_ref(), &msg, is_warn);
                        }
                        Ok(Err(err)) => {
                            w.set_toast_message(format!("Failed to save settings: {err}").into());
                            w.set_toast_is_error(true);
                        }
                        Err(join_err) => {
                            w.set_toast_message(format!("Settings task failed: {join_err}").into());
                            w.set_toast_is_error(true);
                        }
                    }
                });
            });
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_refresh_timer_status_clicked(move || {
            refresh_settings_async(
                weak.clone(),
                Arc::clone(&st),
                "Timer status refreshed.",
                false,
            );
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_uninstall_timer_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            w.set_busy(true);
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let res = tokio::task::spawn_blocking(move || {
                    uninstall_timer(svc.storage(), true, &RealSystemctl)
                })
                .await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| {
                    w.set_busy(false);
                    match res {
                        Ok(Ok(())) => refresh_settings_async(
                            w.as_weak(),
                            st_cb,
                            "Uninstalled systemd user units and set check_interval to 'manual'.",
                            false,
                        ),
                        Ok(Err(err)) => refresh_settings_async(
                            w.as_weak(),
                            st_cb,
                            &format!("Uninstall timer warning: {err}"),
                            true,
                        ),
                        Err(join_err) => refresh_settings_async(
                            w.as_weak(),
                            st_cb,
                            &format!("Uninstall task failed: {join_err}"),
                            true,
                        ),
                    }
                });
            });
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_run_check_notify_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            w.set_busy(true);
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let check_res = st_cb.service.check_all().await;
                let (automation, pending_plans, notify_outcome) = match &check_res {
                    Ok(reports) => {
                        st_cb.global_error_count.store(0, Ordering::SeqCst);
                        let (automation, pending_plans) = run_gui_automation(&st_cb, reports).await;
                        let outcome = st_cb
                            .service
                            .notify_updates_with_automation(
                                reports,
                                automation.as_ref(),
                                false,
                                &DbusNotifier,
                            )
                            .await;
                        (automation, pending_plans, Some(outcome))
                    }
                    Err(_) => {
                        st_cb.global_error_count.store(1, Ordering::SeqCst);
                        st_cb.sync_tray_status_async();
                        (None, Vec::new(), None)
                    }
                };
                let _ = weak_cb.upgrade_in_event_loop(move |w| {
                    w.set_busy(false);
                    match (check_res, notify_outcome) {
                        (Ok(reports), Some(outcome)) => {
                            let auto_suffix = automation
                                .as_ref()
                                .map(format_automation_toast_suffix)
                                .unwrap_or_default();
                            let auto_failed = automation
                                .as_ref()
                                .is_some_and(automation_has_failures);
                            let summary = match outcome {
                                NotificationOutcome::Sent { notified_apps, .. } => format!(
                                    "Checked {} app(s); sent notification for {} update(s).{auto_suffix}",
                                    reports.len(),
                                    notified_apps.len()
                                ),
                                NotificationOutcome::NothingToNotify {
                                    skipped_already_notified,
                                } => format!(
                                    "Checked {} app(s); no new updates to notify ({skipped_already_notified} already notified).{auto_suffix}",
                                    reports.len()
                                ),
                                NotificationOutcome::Failed { error, .. } => format!(
                                    "Checked {} app(s), but desktop notification failed: {error}{auto_suffix}",
                                    reports.len()
                                ),
                            };
                            w.set_toast_message(summary.into());
                            w.set_toast_is_error(auto_failed);
                        }
                        (Err(err), _) => {
                            w.set_toast_message(format!("Check & notify failed: {err}").into());
                            w.set_toast_is_error(true);
                        }
                        _ => {}
                    }
                    refresh_apps_async(w.as_weak(), Arc::clone(&st_cb));
                    st_cb.enqueue_elevated_plans(&w, pending_plans);
                });
            });
        });
    }

    // Update Automation dropdowns (settings.json)
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_auto_download_mode_changed(move |idx| {
            let mode = auto_download_mode_from_index(idx);
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let res = tokio::task::spawn_blocking(move || {
                    let mut settings = svc.get_settings().unwrap_or_default();
                    settings.auto_download_mode = mode;
                    svc.save_settings(&settings)?;
                    let timer = timer_status(svc.storage(), &RealSystemctl).ok();
                    Ok::<_, anyhow::Error>((settings, timer))
                })
                .await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| match res {
                    Ok(Ok((settings, timer))) => {
                        st_cb.apply_settings_data(&w, &settings, timer.as_ref(), "", false);
                        w.set_toast_message(format!("Auto-download set to '{mode}'.").into());
                        w.set_toast_is_error(false);
                    }
                    Ok(Err(err)) => {
                        w.set_toast_message(
                            format!("Failed to save auto-download mode: {err}").into(),
                        );
                        w.set_toast_is_error(true);
                    }
                    Err(join_err) => {
                        w.set_toast_message(
                            format!("Auto-download save failed: {join_err}").into(),
                        );
                        w.set_toast_is_error(true);
                    }
                });
            });
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_auto_install_mode_changed(move |idx| {
            let mode = auto_install_mode_from_index(idx);
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let res = tokio::task::spawn_blocking(move || {
                    let mut settings = svc.get_settings().unwrap_or_default();
                    settings.auto_install_mode = mode;
                    svc.save_settings(&settings)?;
                    let timer = timer_status(svc.storage(), &RealSystemctl).ok();
                    Ok::<_, anyhow::Error>((settings, timer))
                })
                .await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| match res {
                    Ok(Ok((settings, timer))) => {
                        let effective = settings.effective_auto_install_mode();
                        st_cb.apply_settings_data(&w, &settings, timer.as_ref(), "", false);
                        w.set_toast_message(format!("Auto-install set to '{effective}'.").into());
                        w.set_toast_is_error(false);
                    }
                    Ok(Err(err)) => {
                        w.set_toast_message(
                            format!("Failed to save auto-install mode: {err}").into(),
                        );
                        w.set_toast_is_error(true);
                    }
                    Err(join_err) => {
                        w.set_toast_message(format!("Auto-install save failed: {join_err}").into());
                        w.set_toast_is_error(true);
                    }
                });
            });
        });
    }

    // Desktop behavior toggles: Keep running in the tray & Start at login
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_minimize_to_tray_toggled(move |enabled| {
            st.minimize_to_tray.store(enabled, Ordering::SeqCst);
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let save_res = tokio::task::spawn_blocking(move || {
                    let mut settings = svc.get_settings().unwrap_or_default();
                    settings.minimize_to_tray = enabled;
                    svc.save_settings(&settings)?;
                    let autostart_note = if settings.start_at_login {
                        match sync_autostart(svc.storage(), true, enabled, None) {
                            Ok(_) => Some((
                                format!(
                                    "Updated autostart entry ({}).",
                                    if enabled {
                                        "will start minimized"
                                    } else {
                                        "will open window on login"
                                    }
                                ),
                                false,
                            )),
                            Err(err) => {
                                Some((format!("Failed to update autostart entry: {err}"), true))
                            }
                        }
                    } else {
                        None
                    };
                    let timer = timer_status(svc.storage(), &RealSystemctl).ok();
                    Ok::<_, anyhow::Error>((settings, timer, autostart_note))
                })
                .await;

                let tray_note = if enabled {
                    match tokio::time::timeout(
                        TRAY_TOGGLE_TIMEOUT,
                        st_cb.tray.enable(st_cb.tray_tx.clone()),
                    )
                    .await
                    {
                        Ok(TrayEnableOutcome::Active | TrayEnableOutcome::AlreadyActive) => {
                            if st_cb.minimize_to_tray.load(Ordering::SeqCst) {
                                st_cb.sync_tray_status_async();
                            } else {
                                st_cb.tray.disable().await;
                            }
                            None
                        }
                        Ok(TrayEnableOutcome::Cancelled) => None,
                        Ok(TrayEnableOutcome::Unavailable(reason)) => Some((reason, true)),
                        Err(_) => Some((
                            "Timed out waiting for system tray host (StatusNotifierWatcher). Closing the window will exit GetVe normally."
                                .to_string(),
                            true,
                        )),
                    }
                } else {
                    st_cb.tray.disable().await;
                    None
                };

                let _ = weak_cb.upgrade_in_event_loop(move |w| match save_res {
                    Ok(Ok((settings, timer, autostart_note))) => {
                        match (tray_note, autostart_note) {
                            (Some((msg, warn)), _) | (None, Some((msg, warn))) => {
                                st_cb.set_desktop_status(msg, warn);
                            }
                            (None, None) => {
                                if enabled {
                                    st_cb.set_desktop_status(
                                        "System tray icon active. Closing the window will hide GetVe to the tray.",
                                        false,
                                    );
                                } else {
                                    st_cb.set_desktop_status("", false);
                                }
                            }
                        }
                        st_cb.apply_settings_data(&w, &settings, timer.as_ref(), "", false);
                    }
                    Ok(Err(err)) => {
                        let msg = format!("Failed to save tray setting: {err}");
                        st_cb.set_desktop_status(msg.clone(), true);
                        w.set_toast_message(msg.into());
                        w.set_toast_is_error(true);
                    }
                    Err(join_err) => {
                        let msg = format!("Tray setting task failed: {join_err}");
                        st_cb.set_desktop_status(msg.clone(), true);
                        w.set_toast_message(msg.into());
                        w.set_toast_is_error(true);
                    }
                });
            });
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_start_at_login_toggled(move |enabled| {
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let res = tokio::task::spawn_blocking(move || {
                    let mut settings = svc.get_settings().unwrap_or_default();
                    settings.start_at_login = enabled;
                    svc.save_settings(&settings)?;
                    let sync_res =
                        sync_autostart(svc.storage(), enabled, settings.minimize_to_tray, None);
                    let timer = timer_status(svc.storage(), &RealSystemctl).ok();
                    Ok::<_, anyhow::Error>((settings, timer, sync_res))
                })
                .await;

                let _ = weak_cb.upgrade_in_event_loop(move |w| match res {
                    Ok(Ok((settings, timer, sync_res))) => {
                        match sync_res {
                            Ok(outcome) => {
                                let msg = if outcome.enabled {
                                    if outcome.start_minimized {
                                        "Autostart enabled (will launch minimized to the tray at login)."
                                    } else {
                                        "Autostart enabled (will open GetVe at login)."
                                    }
                                } else {
                                    "Autostart disabled."
                                };
                                st_cb.set_desktop_status(msg, false);
                            }
                            Err(err) => {
                                st_cb.set_desktop_status(
                                    format!("Saved preference, but autostart sync failed: {err}"),
                                    true,
                                );
                            }
                        }
                        st_cb.apply_settings_data(&w, &settings, timer.as_ref(), "", false);
                    }
                    Ok(Err(err)) => {
                        let msg = format!("Failed to save autostart setting: {err}");
                        st_cb.set_desktop_status(msg.clone(), true);
                        w.set_toast_message(msg.into());
                        w.set_toast_is_error(true);
                    }
                    Err(join_err) => {
                        let msg = format!("Autostart task failed: {join_err}");
                        st_cb.set_desktop_status(msg.clone(), true);
                        w.set_toast_message(msg.into());
                        w.set_toast_is_error(true);
                    }
                });
            });
        });
    }

    // Safe external HTTPS link opening (About view)
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_open_external_url(move |raw| {
            let raw = raw.trim().to_string();
            let parsed = match url::Url::parse(&raw) {
                Ok(u) if u.scheme() == "https" && u.host_str().is_some() => u,
                _ => {
                    if let Some(w) = weak.upgrade() {
                        w.set_toast_message(
                            format!("Blocked unsafe or invalid external URL: {raw}").into(),
                        );
                        w.set_toast_is_error(true);
                    }
                    return;
                }
            };
            let weak_cb = weak.clone();
            st.runtime.handle().spawn(async move {
                let target = parsed.to_string();
                let res = tokio::task::spawn_blocking(move || {
                    std::process::Command::new("xdg-open").arg(&target).spawn()
                })
                .await;
                if let Err(err_msg) = match res {
                    Ok(Ok(_)) => Ok(()),
                    Ok(Err(err)) => Err(format!("Failed to launch xdg-open: {err}")),
                    Err(join_err) => Err(format!("External link task failed: {join_err}")),
                } {
                    let _ = weak_cb.upgrade_in_event_loop(move |w| {
                        w.set_toast_message(err_msg.into());
                        w.set_toast_is_error(true);
                    });
                }
            });
        });
    }

    // Global Default AppImage Directory settings (strictly validated under $HOME)
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_browse_default_appimage_dir_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let current = w.get_settings_data().default_appimage_dir.to_string();
            let initial = if current.trim().is_empty() {
                let apps_dir = st.service.storage().paths().applications_dir();
                if apps_dir.exists() {
                    Some(apps_dir)
                } else {
                    Some(st.service.storage().paths().home_dir.clone())
                }
            } else {
                Some(PathBuf::from(current.trim()))
            };
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let picked = dialogs::pick_install_directory(
                    "Select Default AppImage Directory",
                    initial.as_deref(),
                )
                .await;
                let Some(path) = (match picked {
                    Ok(Some(p)) => Some(p),
                    Ok(None) => return,
                    Err(err) => {
                        let _ = weak_cb.upgrade_in_event_loop(move |w| {
                            w.set_toast_message(format!("Folder dialog failed: {err}").into());
                            w.set_toast_is_error(true);
                        });
                        return;
                    }
                }) else {
                    return;
                };
                let svc = Arc::clone(&st_cb.service);
                let save_path = path.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let mut settings = svc.get_settings().unwrap_or_default();
                    settings.default_appimage_dir = Some(save_path);
                    svc.save_settings(&settings)?;
                    let reloaded = svc.get_settings()?;
                    let timer = timer_status(svc.storage(), &RealSystemctl).ok();
                    Ok::<_, anyhow::Error>((reloaded, timer))
                })
                .await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| match res {
                    Ok(Ok((settings, timer))) => {
                        let msg = format!(
                            "Default AppImage directory set to {}.",
                            settings
                                .default_appimage_dir
                                .as_ref()
                                .map(|p| p.display().to_string())
                                .unwrap_or_else(|| "~/Applications".to_string())
                        );
                        st_cb.apply_settings_data(&w, &settings, timer.as_ref(), &msg, false);
                        w.set_toast_message(msg.into());
                        w.set_toast_is_error(false);
                    }
                    Ok(Err(err)) => {
                        let msg = format!("Invalid AppImage directory: {err}");
                        w.set_toast_message(msg.into());
                        w.set_toast_is_error(true);
                    }
                    Err(join_err) => {
                        w.set_toast_message(
                            format!("Failed to save AppImage directory: {join_err}").into(),
                        );
                        w.set_toast_is_error(true);
                    }
                });
            });
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_save_default_appimage_dir_clicked(move |raw| {
            let trimmed = raw.trim().to_string();
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let dir_opt = if trimmed.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(&trimmed))
                };
                let res = tokio::task::spawn_blocking(move || {
                    let mut settings = svc.get_settings().unwrap_or_default();
                    settings.default_appimage_dir = dir_opt;
                    svc.save_settings(&settings)?;
                    let reloaded = svc.get_settings()?;
                    let timer = timer_status(svc.storage(), &RealSystemctl).ok();
                    Ok::<_, anyhow::Error>((reloaded, timer))
                })
                .await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| match res {
                    Ok(Ok((settings, timer))) => {
                        let msg = match &settings.default_appimage_dir {
                            Some(p) => {
                                format!("Default AppImage directory set to {}.", p.display())
                            }
                            None => {
                                "Default AppImage directory reset to ~/Applications.".to_string()
                            }
                        };
                        st_cb.apply_settings_data(&w, &settings, timer.as_ref(), &msg, false);
                        w.set_toast_message(msg.into());
                        w.set_toast_is_error(false);
                    }
                    Ok(Err(err)) => {
                        let msg = format!("Invalid AppImage directory: {err}");
                        w.set_toast_message(msg.into());
                        w.set_toast_is_error(true);
                    }
                    Err(join_err) => {
                        w.set_toast_message(
                            format!("Failed to save AppImage directory: {join_err}").into(),
                        );
                        w.set_toast_is_error(true);
                    }
                });
            });
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_reset_default_appimage_dir_clicked(move || {
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let res = tokio::task::spawn_blocking(move || {
                    let mut settings = svc.get_settings().unwrap_or_default();
                    settings.default_appimage_dir = None;
                    svc.save_settings(&settings)?;
                    let timer = timer_status(svc.storage(), &RealSystemctl).ok();
                    Ok::<_, anyhow::Error>((settings, timer))
                })
                .await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| match res {
                    Ok(Ok((settings, timer))) => {
                        let msg = "Default AppImage directory reset to ~/Applications.";
                        st_cb.apply_settings_data(&w, &settings, timer.as_ref(), msg, false);
                        w.set_toast_message(msg.into());
                        w.set_toast_is_error(false);
                    }
                    Ok(Err(err)) => {
                        w.set_toast_message(
                            format!("Failed to reset AppImage directory: {err}").into(),
                        );
                        w.set_toast_is_error(true);
                    }
                    Err(join_err) => {
                        w.set_toast_message(
                            format!("Failed to reset AppImage directory: {join_err}").into(),
                        );
                        w.set_toast_is_error(true);
                    }
                });
            });
        });
    }

    // Community recipe catalog URL settings (saved strictly locally; zero network fetch)
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_save_catalog_url_clicked(move |url| {
            let trimmed = url.trim().to_string();
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let url_for_save = trimmed.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let mut settings = svc.get_settings().unwrap_or_default();
                    settings.recipe_catalog_url = url_for_save;
                    svc.save_settings(&settings)?;
                    let timer = timer_status(svc.storage(), &RealSystemctl).ok();
                    Ok::<_, anyhow::Error>((settings, timer))
                })
                .await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| match res {
                    Ok(Ok((settings, timer))) => {
                        let msg = if trimmed.is_empty() {
                            "Recipe catalog disabled (blank URL saved to settings.json)."
                        } else {
                            "Saved recipe catalog URL to settings.json."
                        };
                        st_cb.apply_settings_data(&w, &settings, timer.as_ref(), msg, false);
                        w.set_toast_message(msg.into());
                        w.set_toast_is_error(false);
                    }
                    Ok(Err(err)) => {
                        let msg = format!("Invalid recipe catalog URL: {err}");
                        w.set_toast_message(msg.into());
                        w.set_toast_is_error(true);
                    }
                    Err(join_err) => {
                        w.set_toast_message(format!("Catalog URL save failed: {join_err}").into());
                        w.set_toast_is_error(true);
                    }
                });
            });
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_reset_catalog_url_clicked(move || {
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let res = tokio::task::spawn_blocking(move || {
                    let mut settings = svc.get_settings().unwrap_or_default();
                    settings.recipe_catalog_url = DEFAULT_RECIPE_CATALOG_URL.to_string();
                    svc.save_settings(&settings)?;
                    let timer = timer_status(svc.storage(), &RealSystemctl).ok();
                    Ok::<_, anyhow::Error>((settings, timer))
                })
                .await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| match res {
                    Ok(Ok((settings, timer))) => {
                        let msg = "Reset recipe catalog URL to default.";
                        st_cb.apply_settings_data(&w, &settings, timer.as_ref(), msg, false);
                        w.set_toast_message(msg.into());
                        w.set_toast_is_error(false);
                    }
                    Ok(Err(err)) => {
                        w.set_toast_message(format!("Failed to reset catalog URL: {err}").into());
                        w.set_toast_is_error(true);
                    }
                    Err(join_err) => {
                        w.set_toast_message(format!("Catalog URL reset failed: {join_err}").into());
                        w.set_toast_is_error(true);
                    }
                });
            });
        });
    }

    // Full Migration Backup & Restore (Phase 9 — async file dialogs off the UI thread)
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_export_full_backup_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            w.set_busy(true);
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let json_res =
                    tokio::task::spawn_blocking(move || svc.export_full_backup_json()).await;
                let save_res = match json_res {
                    Ok(Ok(json)) => {
                        dialogs::save_full_backup_file("getve-backup.json", &json).await
                    }
                    Ok(Err(err)) => Err(err.into()),
                    Err(join_err) => Err(anyhow::anyhow!("backup export task failed: {join_err}")),
                };
                let _ = weak_cb.upgrade_in_event_loop(move |w| {
                    w.set_busy(false);
                    match save_res {
                        Ok(Some(path)) => {
                            w.set_toast_message(
                                format!("Exported full backup to {}.", path.display()).into(),
                            );
                            w.set_toast_is_error(false);
                        }
                        Ok(None) => {}
                        Err(err) => {
                            w.set_toast_message(format!("Full backup export failed: {err}").into());
                            w.set_toast_is_error(true);
                        }
                    }
                });
            });
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_import_full_backup_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            w.set_busy(true);
            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let picked = dialogs::pick_full_backup_file().await;
                let Some((path, content)) = (match picked {
                    Ok(Some(pair)) => Some(pair),
                    Ok(None) => {
                        let _ = weak_cb.upgrade_in_event_loop(|w| w.set_busy(false));
                        return;
                    }
                    Err(err) => {
                        let _ = weak_cb.upgrade_in_event_loop(move |w| {
                            w.set_busy(false);
                            w.set_toast_message(
                                format!("Failed to open backup file: {err}").into(),
                            );
                            w.set_toast_is_error(true);
                        });
                        return;
                    }
                }) else {
                    return;
                };

                let svc = Arc::clone(&st_cb.service);
                let import_res = tokio::task::spawn_blocking(move || {
                    let report =
                        svc.import_full_backup(&content, &BackupImportOptions::default())?;
                    let settings = svc.get_settings().unwrap_or_default();
                    let timer = timer_status(svc.storage(), &RealSystemctl).ok();
                    Ok::<_, anyhow::Error>((report, settings, timer))
                })
                .await;

                let tray_sync_note = match &import_res {
                    Ok(Ok((_, settings, _))) => {
                        st_cb
                            .minimize_to_tray
                            .store(settings.minimize_to_tray, Ordering::SeqCst);
                        if settings.minimize_to_tray {
                            match tokio::time::timeout(
                                TRAY_TOGGLE_TIMEOUT,
                                st_cb.tray.enable(st_cb.tray_tx.clone()),
                            )
                            .await
                            {
                                Ok(
                                    TrayEnableOutcome::Active | TrayEnableOutcome::AlreadyActive,
                                ) => {
                                    if !st_cb.minimize_to_tray.load(Ordering::SeqCst) {
                                        st_cb.tray.disable().await;
                                    }
                                    None
                                }
                                Ok(TrayEnableOutcome::Cancelled) => None,
                                Ok(TrayEnableOutcome::Unavailable(reason)) => Some((reason, true)),
                                Err(_) => Some((
                                    "Timed out waiting for system tray host after restore."
                                        .to_string(),
                                    true,
                                )),
                            }
                        } else {
                            st_cb.tray.disable().await;
                            None
                        }
                    }
                    _ => None,
                };

                let _ = weak_cb.upgrade_in_event_loop(move |w| {
                    w.set_busy(false);
                    match import_res {
                        Ok(Ok((report, settings, timer))) => {
                            *st_cb.sort_order.lock().unwrap_or_else(|p| p.into_inner()) =
                                settings.sort_order;
                            *st_cb.group_by.lock().unwrap_or_else(|p| p.into_inner()) =
                                settings.group_by;
                            w.invoke_apply_theme_mode(theme_to_index(settings.theme));
                            if let Some((msg, warn)) = tray_sync_note {
                                st_cb.set_desktop_status(msg, warn);
                            }
                            let mut toast = format!(
                                "Restored backup from {} ({} app(s)).",
                                path.display(),
                                report.apps_imported
                            );
                            if !report.sanitized_download_dirs.is_empty() {
                                toast.push_str(&format!(
                                    " Stripped download_dir for: {}.",
                                    report.sanitized_download_dirs.join(", ")
                                ));
                            }
                            toast.push_str(
                                " Automation and autostart were reset to Off for safety; systemd timer was not enabled automatically.",
                            );
                            st_cb.apply_settings_data(&w, &settings, timer.as_ref(), &toast, false);
                            w.set_toast_message(toast.into());
                            w.set_toast_is_error(false);
                            refresh_apps_async(w.as_weak(), st_cb);
                        }
                        Ok(Err(err)) => {
                            w.set_toast_message(format!("Full backup import failed: {err}").into());
                            w.set_toast_is_error(true);
                        }
                        Err(join_err) => {
                            w.set_toast_message(
                                format!("Backup import task failed: {join_err}").into(),
                            );
                            w.set_toast_is_error(true);
                        }
                    }
                });
            });
        });
    }

    // On-Demand Community Recipe Catalog Browser ("Add from Repo")
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_open_repo_catalog_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            st.cached_catalog
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clear();
            st.selected_catalog_ids
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clear();
            *st.cached_scan_results
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = PreparedScanResults::default();
            st.selected_scan_recipe_ids
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clear();
            st.scan_visible_limit
                .store(SCAN_PAGE_SIZE, Ordering::SeqCst);
            w.set_repo_catalog_search_query("".into());
            w.set_repo_catalog_format_filter(0);
            w.set_repo_catalog_installable_only(false);
            w.set_repo_catalog_overwrite(false);
            w.set_repo_catalog_generated_at("".into());
            w.set_repo_catalog_total_count(0);
            w.set_repo_catalog_selected_count(0);
            w.set_repo_catalog_error("".into());
            w.set_repo_catalog_disabled(false);
            w.set_repo_catalog_importing(false);
            w.set_repo_catalog_rows(ModelRc::from(Rc::new(VecModel::from(Vec::<
                CatalogRecipeRowData,
            >::new()))));
            w.set_repo_catalog_scan_mode(false);
            w.set_repo_catalog_scan_running(false);
            w.set_repo_catalog_scan_total_count(0);
            w.set_repo_catalog_scan_matching_count(0);
            w.set_repo_catalog_scan_matched_count(0);
            w.set_repo_catalog_scan_header_summary("".into());
            w.set_repo_catalog_scan_has_more(false);
            w.set_repo_catalog_scan_pagination_summary("".into());
            w.set_repo_catalog_scan_search_query("".into());
            w.set_repo_catalog_scan_unlinked_only(true);
            w.set_repo_catalog_scan_catalog_only(true);
            w.set_repo_catalog_scan_error("".into());
            w.set_repo_catalog_scan_selected_count(0);
            w.set_repo_catalog_scan_rows(ModelRc::from(Rc::new(VecModel::from(Vec::<
                ScannedAppRowData,
            >::new(
            )))));
            w.set_repo_catalog_visible(true);
            fetch_catalog_async(w.as_weak(), Arc::clone(&st));
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_refresh_repo_catalog_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            st.selected_catalog_ids
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clear();
            w.set_repo_catalog_selected_count(0);
            fetch_catalog_async(w.as_weak(), Arc::clone(&st));
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_repo_catalog_open_settings_clicked(move || {
            if let Some(w) = weak.upgrade() {
                w.set_repo_catalog_visible(false);
                w.set_active_view(2);
                refresh_settings_async(w.as_weak(), Arc::clone(&st), "", false);
            }
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_repo_catalog_filter_changed(move |_, _, _| {
            if let Some(w) = weak.upgrade() {
                st.apply_catalog_rows(&w);
            }
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_repo_catalog_toggle_select(move |id| {
            let id = id.to_string();
            {
                let mut selected = st
                    .selected_catalog_ids
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                if !selected.remove(&id) {
                    selected.insert(id);
                }
            }
            if let Some(w) = weak.upgrade() {
                st.apply_catalog_rows(&w);
            }
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_repo_catalog_import_clicked(move |overwrite| {
            let Some(w) = weak.upgrade() else { return };
            let selected_ids = st
                .selected_catalog_ids
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let selected_entries: Vec<CatalogRecipeEntry> = st
                .cached_catalog
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .filter(|entry| selected_ids.contains(&entry.id))
                .cloned()
                .collect();

            if selected_entries.is_empty() {
                w.set_repo_catalog_error("Select at least one recipe to import.".into());
                return;
            }

            w.set_repo_catalog_error("".into());
            w.set_repo_catalog_importing(true);

            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let res = tokio::task::spawn_blocking(move || {
                    svc.import_catalog_entries(&selected_entries, overwrite)
                })
                .await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| {
                    w.set_repo_catalog_importing(false);
                    match res {
                        Ok(Ok((imported, adopted))) => {
                            st_cb
                                .selected_catalog_ids
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .clear();
                            w.set_repo_catalog_selected_count(0);
                            w.set_repo_catalog_visible(false);
                            let adopted_suffix = if adopted.is_empty() {
                                String::new()
                            } else {
                                format!(" Adopted {} existing local AppImage(s).", adopted.len())
                            };
                            w.set_toast_message(
                                format!(
                                    "Imported {} recipe(s) from catalog.{adopted_suffix}",
                                    imported.len()
                                )
                                .into(),
                            );
                            w.set_toast_is_error(false);
                            refresh_apps_async(w.as_weak(), st_cb);
                        }
                        Ok(Err(err)) => {
                            w.set_repo_catalog_error(err.to_string().into());
                        }
                        Err(join_err) => {
                            w.set_repo_catalog_error(
                                format!("Catalog import failed: {join_err}").into(),
                            );
                        }
                    }
                });
            });
        });
    }

    // Local Scan Installed Apps wizard inside Add from Repo modal (strictly user-triggered)
    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_repo_catalog_scan_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let entering_scan_mode = !w.get_repo_catalog_scan_mode();
            w.set_repo_catalog_scan_mode(true);
            w.set_repo_catalog_scan_error("".into());
            if entering_scan_mode {
                w.set_repo_catalog_scan_search_query("".into());
            }
            st.scan_visible_limit
                .store(SCAN_PAGE_SIZE, Ordering::SeqCst);
            st.selected_scan_recipe_ids
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clear();
            w.set_repo_catalog_scan_selected_count(0);
            run_local_scan_async(w.as_weak(), Arc::clone(&st));
        });
    }

    {
        let weak = window.as_weak();
        window.on_repo_catalog_scan_back_clicked(move || {
            if let Some(w) = weak.upgrade() {
                w.set_repo_catalog_scan_mode(false);
                w.set_repo_catalog_scan_error("".into());
            }
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_repo_catalog_scan_filter_changed(move |query, unlinked_only, catalog_only| {
            if let Some(w) = weak.upgrade() {
                st.scan_visible_limit
                    .store(SCAN_PAGE_SIZE, Ordering::SeqCst);
                st.apply_scan_rows_with(&w, query.as_str(), unlinked_only, catalog_only);
            }
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_repo_catalog_scan_show_more_clicked(move || {
            if let Some(w) = weak.upgrade() {
                st.scan_visible_limit
                    .fetch_add(SCAN_PAGE_SIZE, Ordering::SeqCst);
                st.apply_scan_rows(&w);
            }
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_repo_catalog_scan_toggle_select(move |recipe_id| {
            let id = recipe_id.trim().to_string();
            if id.is_empty() {
                return;
            }
            let (is_selected, selected_count) = {
                let mut selected = st
                    .selected_scan_recipe_ids
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                let now_selected = if selected.remove(&id) {
                    false
                } else {
                    selected.insert(id.clone());
                    true
                };
                let prepared = st
                    .cached_scan_results
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                let count = selected
                    .iter()
                    .filter(|rid| prepared.selectable_recipe_ids.contains(*rid))
                    .count();
                (now_selected, count)
            };
            if let Some(w) = weak.upgrade() {
                w.set_repo_catalog_scan_selected_count(selected_count as i32);
                let model = w.get_repo_catalog_scan_rows();
                if let Some(vec_model) =
                    model.as_any().downcast_ref::<VecModel<ScannedAppRowData>>()
                {
                    for idx in 0..vec_model.row_count() {
                        if let Some(mut row) = vec_model.row_data(idx)
                            && row.matched_recipe_id.as_str() == id.as_str()
                        {
                            row.selected = row.can_select && is_selected;
                            vec_model.set_row_data(idx, row);
                        }
                    }
                } else {
                    st.apply_scan_rows(&w);
                }
            }
        });
    }

    {
        let weak = window.as_weak();
        let st = Arc::clone(&state);
        window.on_repo_catalog_scan_import_clicked(move || {
            let Some(w) = weak.upgrade() else { return };
            let selected_ids = st
                .selected_scan_recipe_ids
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let selected_entries: Vec<CatalogRecipeEntry> = st
                .cached_catalog
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .filter(|entry| selected_ids.contains(&entry.id))
                .cloned()
                .collect();
            let scanned_snapshot: Vec<ScannedApp> = st
                .cached_scan_results
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .entries
                .iter()
                .filter(|entry| {
                    entry
                        .app
                        .matched_recipe_id
                        .as_deref()
                        .is_some_and(|id| selected_ids.contains(id))
                })
                .map(|entry| entry.app.clone())
                .collect();

            if selected_entries.is_empty() {
                w.set_repo_catalog_scan_error("Select at least one matched app to import.".into());
                return;
            }

            w.set_repo_catalog_scan_error("".into());
            w.set_repo_catalog_importing(true);

            let weak_cb = weak.clone();
            let st_cb = Arc::clone(&st);
            st.runtime.handle().spawn(async move {
                let svc = Arc::clone(&st_cb.service);
                let res = tokio::task::spawn_blocking(move || {
                    svc.import_scanned_catalog_recipes(&selected_entries, &scanned_snapshot, false)
                })
                .await;
                let _ = weak_cb.upgrade_in_event_loop(move |w| {
                    w.set_repo_catalog_importing(false);
                    match res {
                        Ok(Ok((imported, adopted))) => {
                            st_cb
                                .selected_scan_recipe_ids
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .clear();
                            w.set_repo_catalog_scan_selected_count(0);
                            w.set_repo_catalog_scan_mode(false);
                            w.set_repo_catalog_visible(false);
                            let linked_suffix = if adopted.is_empty() {
                                String::new()
                            } else {
                                format!(
                                    " Pre-linked {} local AppImage path(s).",
                                    adopted.len()
                                )
                            };
                            w.set_toast_message(
                                format!(
                                    "Imported {} scanned app recipe(s) from catalog.{linked_suffix}",
                                    imported.len()
                                )
                                .into(),
                            );
                            w.set_toast_is_error(false);
                            refresh_apps_async(w.as_weak(), st_cb);
                        }
                        Ok(Err(err)) => {
                            w.set_repo_catalog_scan_error(err.to_string().into());
                        }
                        Err(join_err) => {
                            w.set_repo_catalog_scan_error(
                                format!("Catalog import failed: {join_err}").into(),
                            );
                        }
                    }
                });
            });
        });
    }

    Ok(should_show_window)
}

fn spawn_tray_action_loop(
    weak: Weak<MainWindow>,
    state: Arc<GuiState>,
    mut tray_rx: mpsc::UnboundedReceiver<TrayAction>,
) {
    let rt = Arc::clone(&state.runtime);
    rt.handle().spawn(async move {
        while let Some(action) = tray_rx.recv().await {
            match action {
                TrayAction::OpenWindow => {
                    let _ = weak.upgrade_in_event_loop(|w| {
                        let _ = w.show();
                    });
                }
                TrayAction::CheckForUpdates => {
                    let svc = Arc::clone(&state.service);
                    let check_res = svc.check_all().await;
                    let (automation, pending_plans, notify_outcome) = match &check_res {
                        Ok(reports) => {
                            state.global_error_count.store(0, Ordering::SeqCst);
                            let (automation, pending_plans) =
                                run_gui_automation(&state, reports).await;
                            let outcome = svc
                                .notify_updates_with_automation(
                                    reports,
                                    automation.as_ref(),
                                    false,
                                    &DbusNotifier,
                                )
                                .await;
                            (automation, pending_plans, Some(outcome))
                        }
                        Err(_) => {
                            state.global_error_count.store(1, Ordering::SeqCst);
                            state.sync_tray_status_async();
                            (None, Vec::new(), None)
                        }
                    };
                    let weak_cb = weak.clone();
                    let st_cb = Arc::clone(&state);
                    let _ = weak_cb.upgrade_in_event_loop(move |w| {
                        match (check_res, notify_outcome) {
                            (Ok(reports), Some(outcome)) => {
                                let auto_suffix = automation
                                    .as_ref()
                                    .map(format_automation_toast_suffix)
                                    .unwrap_or_default();
                                let auto_failed = automation
                                    .as_ref()
                                    .is_some_and(automation_has_failures);
                                let summary = match outcome {
                                    NotificationOutcome::Sent { notified_apps, .. } => format!(
                                        "Checked {} app(s); sent notification for {} update(s).{auto_suffix}",
                                        reports.len(),
                                        notified_apps.len()
                                    ),
                                    NotificationOutcome::NothingToNotify {
                                        skipped_already_notified,
                                    } => format!(
                                        "Checked {} app(s); no new updates to notify ({skipped_already_notified} already notified).{auto_suffix}",
                                        reports.len()
                                    ),
                                    NotificationOutcome::Failed { error, .. } => format!(
                                        "Checked {} app(s), notification failed: {error}{auto_suffix}",
                                        reports.len()
                                    ),
                                };
                                w.set_toast_message(summary.into());
                                w.set_toast_is_error(auto_failed);
                            }
                            (Err(err), _) => {
                                w.set_toast_message(
                                    format!("Background check failed: {err}").into(),
                                );
                                w.set_toast_is_error(true);
                            }
                            _ => {}
                        }
                        refresh_apps_async(w.as_weak(), Arc::clone(&st_cb));
                        st_cb.enqueue_elevated_plans(&w, pending_plans);
                    });
                }
                TrayAction::Quit => {
                    state.quitting.store(true, Ordering::SeqCst);
                    state.tray.disable().await;
                    let _ = slint::invoke_from_event_loop(|| {
                        let _ = slint::quit_event_loop();
                    });
                    break;
                }
            }
        }
    });
}

fn apply_import_preview(window: &MainWindow, raw: &str) {
    match parse_import_preview(raw) {
        Ok(items) => {
            window.set_import_validation_error("".into());
            window.set_import_preview_items(ModelRc::from(Rc::new(VecModel::from(items))));
        }
        Err(err) => {
            window.set_import_validation_error(err.into());
            window.set_import_preview_items(ModelRc::from(Rc::new(VecModel::from(Vec::<
                ImportPreviewItem,
            >::new(
            )))));
        }
    }
}

fn open_export_modal(
    weak: Weak<MainWindow>,
    state: Arc<GuiState>,
    ids: Vec<String>,
    title: &str,
    suggested_filename: &str,
) {
    let title = title.to_string();
    let suggested_filename = suggested_filename.to_string();
    *state
        .export_target_ids
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = ids.clone();
    let portable = true;
    let rt = Arc::clone(&state.runtime);
    rt.handle().spawn(async move {
        let svc = Arc::clone(&state.service);
        let res = tokio::task::spawn_blocking(move || {
            svc.export_json_with_options(&ids, ExportOptions { portable })
        })
        .await;
        let _ = weak.upgrade_in_event_loop(move |w| match res {
            Ok(Ok(json)) => {
                w.set_export_modal_title(title.into());
                w.set_export_suggested_filename(suggested_filename.into());
                w.set_export_portable(portable);
                w.set_export_json_text(json.into());
                w.set_export_busy(false);
                w.set_export_modal_visible(true);
            }
            Ok(Err(err)) => {
                w.set_toast_message(format!("Export failed: {err}").into());
                w.set_toast_is_error(true);
            }
            Err(join_err) => {
                w.set_toast_message(format!("Export task failed: {join_err}").into());
                w.set_toast_is_error(true);
            }
        });
    });
}

fn fetch_catalog_async(weak: Weak<MainWindow>, state: Arc<GuiState>) {
    let url = state
        .service
        .get_settings()
        .map(|s| s.recipe_catalog_url)
        .unwrap_or_default();
    if let Some(w) = weak.upgrade() {
        w.set_repo_catalog_url(url.trim().into());
        w.set_repo_catalog_loading(true);
        w.set_repo_catalog_error("".into());
        w.set_repo_catalog_disabled(false);
    }
    let rt = Arc::clone(&state.runtime);
    rt.handle().spawn(async move {
        let res = state.service.fetch_recipe_catalog().await;
        let _ = weak.upgrade_in_event_loop(move |w| {
            w.set_repo_catalog_loading(false);
            match res {
                Ok(index) => {
                    let total = index.recipes.len() as i32;
                    *state
                        .cached_catalog
                        .lock()
                        .unwrap_or_else(|p| p.into_inner()) = index.recipes;
                    w.set_repo_catalog_generated_at(index.generated_at.into());
                    w.set_repo_catalog_total_count(total);
                    w.set_repo_catalog_error("".into());
                    w.set_repo_catalog_disabled(false);
                    state.apply_catalog_rows(&w);
                }
                Err(GetVeError::CatalogDisabled) => {
                    state
                        .cached_catalog
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .clear();
                    w.set_repo_catalog_generated_at("".into());
                    w.set_repo_catalog_total_count(0);
                    w.set_repo_catalog_rows(ModelRc::from(Rc::new(VecModel::from(Vec::<
                        CatalogRecipeRowData,
                    >::new(
                    )))));
                    w.set_repo_catalog_disabled(true);
                    w.set_repo_catalog_error(GetVeError::CatalogDisabled.to_string().into());
                }
                Err(err) => {
                    state
                        .cached_catalog
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .clear();
                    w.set_repo_catalog_generated_at("".into());
                    w.set_repo_catalog_total_count(0);
                    w.set_repo_catalog_rows(ModelRc::from(Rc::new(VecModel::from(Vec::<
                        CatalogRecipeRowData,
                    >::new(
                    )))));
                    w.set_repo_catalog_disabled(false);
                    w.set_repo_catalog_error(
                        format!("Failed to fetch recipe catalog: {err}").into(),
                    );
                }
            }
        });
    });
}

fn run_local_scan_async(weak: Weak<MainWindow>, state: Arc<GuiState>) {
    let cached_recipes = state
        .cached_catalog
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    let generated_at = weak
        .upgrade()
        .map(|w| w.get_repo_catalog_generated_at().to_string())
        .unwrap_or_default();
    if let Some(w) = weak.upgrade() {
        w.set_repo_catalog_scan_running(true);
        w.set_repo_catalog_scan_error("".into());
    }
    let catalog_opt = if cached_recipes.is_empty() {
        None
    } else {
        Some(RecipeCatalogIndex {
            schema_version: CATALOG_SCHEMA_VERSION,
            generated_at,
            recipes: cached_recipes,
        })
    };

    let rt = Arc::clone(&state.runtime);
    rt.handle().spawn(async move {
        let svc = Arc::clone(&state.service);
        let res = tokio::task::spawn_blocking(move || {
            let scanned = svc.scan_installed_apps(catalog_opt.as_ref())?;
            let recipes = catalog_opt
                .as_ref()
                .map(|c| c.recipes.as_slice())
                .unwrap_or(&[]);
            Ok::<PreparedScanResults, GetVeError>(prepare_scan_results(scanned, recipes))
        })
        .await;
        let _ = weak.upgrade_in_event_loop(move |w| {
            w.set_repo_catalog_scan_running(false);
            match res {
                Ok(Ok(prepared)) => {
                    *state
                        .cached_scan_results
                        .lock()
                        .unwrap_or_else(|p| p.into_inner()) = prepared;
                    state
                        .scan_visible_limit
                        .store(SCAN_PAGE_SIZE, Ordering::SeqCst);
                    state.apply_scan_rows(&w);
                }
                Ok(Err(err)) => {
                    w.set_repo_catalog_scan_error(format!("Local scan failed: {err}").into());
                }
                Err(join_err) => {
                    w.set_repo_catalog_scan_error(
                        format!("Local scan task failed: {join_err}").into(),
                    );
                }
            }
        });
    });
}

fn refresh_apps_async(weak: Weak<MainWindow>, state: Arc<GuiState>) {
    let rt = Arc::clone(&state.runtime);
    rt.handle().spawn(async move {
        let svc = Arc::clone(&state.service);
        let known_fps = state
            .icon_fingerprints
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let allowed_roots = allowed_icon_roots_for_home(&svc.storage().paths().home_dir);
        let res = tokio::task::spawn_blocking(move || {
            let summaries = svc.list_summaries()?;
            let mut preloaded: Vec<(PathBuf, IconFingerprint, Option<PreloadedIconData>)> =
                Vec::new();
            let mut visited = HashSet::new();

            for summary in &summaries {
                let candidate_iter = summary
                    .icon_candidates
                    .iter()
                    .chain(summary.icon_path.iter());
                for path in candidate_iter {
                    if !visited.insert(path.clone()) {
                        continue;
                    }
                    let Some(fp) = icon_file_fingerprint(path) else {
                        continue;
                    };
                    if let Some(&(cached_fp, cached_ok)) = known_fps.get(path)
                        && cached_fp == fp
                    {
                        if cached_ok {
                            break;
                        }
                        continue;
                    }
                    let decoded = preload_icon_in(path, &allowed_roots);
                    let decoded_ok = decoded.is_some();
                    preloaded.push((path.clone(), fp, decoded));
                    if decoded_ok {
                        break;
                    }
                }
            }
            Ok::<_, GetVeError>((summaries, preloaded))
        })
        .await;
        let _ = weak.upgrade_in_event_loop(move |w| match res {
            Ok(Ok((summaries, preloaded))) => {
                let active_icons: HashSet<PathBuf> = summaries
                    .iter()
                    .flat_map(|s| s.icon_candidates.iter().cloned().chain(s.icon_path.clone()))
                    .collect();
                let updated_fps = UI_ICON_CACHE.with(|cache| {
                    let mut c = cache.borrow_mut();
                    for (path, fp, data) in preloaded {
                        c.insert_preloaded(path, fp, data);
                    }
                    c.retain_active_paths(&active_icons);
                    c.live_fingerprints()
                });
                *state
                    .icon_fingerprints
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) = updated_fps;
                *state
                    .cached_summaries
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) = summaries;
                state.apply_cached_rows(&w);
                state.sync_tray_status_async();
            }
            Ok(Err(err)) => {
                w.set_toast_message(format!("Failed to load tracked apps: {err}").into());
                w.set_toast_is_error(true);
            }
            Err(join_err) => {
                w.set_toast_message(format!("Load apps task failed: {join_err}").into());
                w.set_toast_is_error(true);
            }
        });
    });
}

async fn run_gui_automation(
    state: &Arc<GuiState>,
    reports: &[getve_core::CheckReport],
) -> (Option<AutomationRunReport>, Vec<InstallPlan>) {
    if !state
        .service
        .has_eligible_auto_downloads(reports, AutomationExecutionContext::Gui)
    {
        return (None, Vec::new());
    }
    state.begin_download();
    let res = state
        .service
        .run_update_automation(reports, AutomationExecutionContext::Gui)
        .await;
    state.end_download();
    match res {
        Ok(report) => {
            let plans = report.pending_elevated_plans.clone();
            (Some(report), plans)
        }
        Err(_) => (None, Vec::new()),
    }
}

fn automation_has_failures(report: &AutomationRunReport) -> bool {
    report
        .results
        .iter()
        .any(|r| matches!(r.action, AppAutomationAction::Failed { .. }))
}

fn format_automation_toast_suffix(report: &AutomationRunReport) -> String {
    if report.results.is_empty() {
        return String::new();
    }
    let mut downloaded = 0usize;
    let mut installed = 0usize;
    let mut ready_root = 0usize;
    let mut failed = 0usize;
    for r in &report.results {
        match r.action {
            AppAutomationAction::Downloaded { .. } => downloaded += 1,
            AppAutomationAction::AutoInstalled { .. } => installed += 1,
            AppAutomationAction::ReadyForElevatedInstall { .. } => ready_root += 1,
            AppAutomationAction::Failed { .. } => failed += 1,
        }
    }
    let mut parts = Vec::new();
    if downloaded > 0 {
        parts.push(format!("{downloaded} downloaded"));
    }
    if installed > 0 {
        parts.push(format!("{installed} auto-installed"));
    }
    if ready_root > 0 {
        parts.push(format!("{ready_root} ready for root confirmation"));
    }
    if failed > 0 {
        parts.push(format!("{failed} failed"));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" Automation: {}.", parts.join(", "))
    }
}

fn refresh_settings_async(
    weak: Weak<MainWindow>,
    state: Arc<GuiState>,
    status_msg: &str,
    status_is_error: bool,
) {
    let msg = status_msg.to_string();
    let rt = Arc::clone(&state.runtime);
    rt.handle().spawn(async move {
        let svc = Arc::clone(&state.service);
        let res = tokio::task::spawn_blocking(move || {
            let settings = svc.get_settings().unwrap_or_default();
            let timer = timer_status(svc.storage(), &RealSystemctl).ok();
            (settings, timer)
        })
        .await;
        let _ = weak.upgrade_in_event_loop(move |w| {
            if let Ok((settings, timer)) = res {
                state.apply_settings_data(&w, &settings, timer.as_ref(), &msg, status_is_error);
            }
        });
    });
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use tokio::runtime::{Handle, Runtime};

    use super::block_on_tray_enable;
    use crate::tray::TrayEnableOutcome;

    #[test]
    fn minimized_tray_startup_runs_tokio_timers_from_non_tokio_thread() {
        let runtime = Arc::new(Runtime::new().expect("create Tokio runtime"));
        let handle = runtime.handle().clone();

        // Execute on a fresh OS thread with no entered Tokio runtime, matching the Slint main thread.
        let outcome = std::thread::spawn(move || {
            assert!(
                Handle::try_current().is_err(),
                "test thread must not have an ambient Tokio runtime"
            );

            block_on_tray_enable(
                &handle,
                Duration::from_secs(2),
                Duration::from_millis(10),
                "Timed out waiting for system tray host.",
                || async {
                    // Exercise both the Tokio time driver and task spawner inside the attempt.
                    let spawned = tokio::spawn(async {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        TrayEnableOutcome::Active
                    });
                    spawned.await.expect("spawned tray probe task")
                },
            )
        })
        .join()
        .expect("minimized tray startup must not panic on a non-Tokio thread");

        assert_eq!(outcome, TrayEnableOutcome::Active);
    }

    #[test]
    fn minimized_tray_startup_retries_slow_status_notifier_watcher_from_non_tokio_thread() {
        let runtime = Arc::new(Runtime::new().expect("create Tokio runtime"));
        let handle = runtime.handle().clone();
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_in_thread = Arc::clone(&attempts);

        let outcome = std::thread::spawn(move || {
            assert!(Handle::try_current().is_err());

            block_on_tray_enable(
                &handle,
                Duration::from_secs(2),
                Duration::from_millis(15),
                "Timed out waiting for system tray host.",
                move || {
                    let counter = Arc::clone(&attempts_in_thread);
                    async move {
                        let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                        if n < 4 {
                            TrayEnableOutcome::Unavailable(
                                "StatusNotifierWatcher not yet registered".to_string(),
                            )
                        } else {
                            TrayEnableOutcome::Active
                        }
                    }
                },
            )
        })
        .join()
        .expect("slow tray host retry must not panic");

        assert_eq!(outcome, TrayEnableOutcome::Active);
        assert_eq!(attempts.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn minimized_tray_startup_times_out_cleanly_from_non_tokio_thread() {
        let runtime = Arc::new(Runtime::new().expect("create Tokio runtime"));
        let handle = runtime.handle().clone();

        let outcome = std::thread::spawn(move || {
            assert!(Handle::try_current().is_err());

            block_on_tray_enable(
                &handle,
                Duration::from_millis(60),
                Duration::from_millis(10),
                "Timed out waiting for system tray host (StatusNotifierWatcher). Opened normally.",
                std::future::pending::<TrayEnableOutcome>,
            )
        })
        .join()
        .expect("timeout path must not panic on a non-Tokio thread");

        assert_eq!(
            outcome,
            TrayEnableOutcome::Unavailable(
                "Timed out waiting for system tray host (StatusNotifierWatcher). Opened normally."
                    .to_string()
            )
        );
    }

    #[test]
    fn minimized_tray_startup_returns_unavailable_when_host_never_appears() {
        let runtime = Arc::new(Runtime::new().expect("create Tokio runtime"));
        let handle = runtime.handle().clone();
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_in_thread = Arc::clone(&attempts);

        let outcome = std::thread::spawn(move || {
            assert!(Handle::try_current().is_err());

            block_on_tray_enable(
                &handle,
                Duration::from_millis(75),
                Duration::from_millis(15),
                "Timed out waiting for system tray host.",
                move || {
                    let counter = Arc::clone(&attempts_in_thread);
                    async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        TrayEnableOutcome::Unavailable("No tray host found".to_string())
                    }
                },
            )
        })
        .join()
        .expect("persistent unavailable path must not panic");

        assert_eq!(
            outcome,
            TrayEnableOutcome::Unavailable("No tray host found".to_string())
        );
        assert!(
            attempts.load(Ordering::SeqCst) >= 2,
            "should poll multiple times before giving up"
        );
    }

    #[test]
    fn runtime_handle_spawn_executes_async_and_blocking_work_from_non_tokio_thread() {
        let runtime = Arc::new(Runtime::new().expect("create Tokio runtime"));
        let handle = runtime.handle().clone();

        let value = std::thread::spawn(move || {
            assert!(Handle::try_current().is_err());

            let (tx, rx) = std::sync::mpsc::channel();
            handle.spawn(async move {
                let res = tokio::time::timeout(
                    Duration::from_secs(1),
                    tokio::task::spawn_blocking(|| 42usize),
                )
                .await
                .expect("timeout should not elapse")
                .expect("spawn_blocking should succeed");
                let _ = tx.send(res);
            });

            rx.recv_timeout(Duration::from_secs(2))
                .expect("spawned task should reply")
        })
        .join()
        .expect("handle.spawn from non-Tokio thread must not panic");

        assert_eq!(value, 42);
    }
}
