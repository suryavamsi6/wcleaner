#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod fixture_tree;
mod help_content;
mod leftovers;
mod navigation;
mod picker;
mod programs;
mod workbench;

use navigation::{module_navigation, rail_action};

use std::{
    cell::RefCell,
    collections::BTreeMap,
    io::Read as _,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use wcleaner_core::resources::tr;
use wcleaner_core::{AccountScope, InstallEntry, InstallKind, RegistryView};

use zgx::background::BackgroundPool;

use zgx::compose::prelude::*;

use zgx::frame::FrameClock;

use zgx::reactive::Signal;

use zgx_desktop::{Application, TaskSpawner, WindowOptions};

#[derive(Clone, Debug, Eq, PartialEq)]

enum DesktopModule {
    Programs,

    Hunter,

    WindowsApps,

    OperationHistory,

    BrowserExtensions,

    BrowserCleaner,

    Backups,

    JunkFiles,

    Tools,

    Autoruns,

    TraceLogs,

    Settings,
}

/// Keyboard-shortcut actions: Ctrl+1..Ctrl+0 switch modules, F5 refreshes
/// inventories. Actions bubble from the root keymap; unhandled keystrokes
/// fall through to focus navigation unchanged.
struct SwitchModuleAction(DesktopModule);

struct RefreshInventoryAction;

struct ToggleHelpAction;

struct FindProgramAction;

#[derive(Clone)]

struct JunkInventory {
    rows: Vec<wcleaner_scanner::FileCandidate>,

    eligible_bytes: u64,

    issue_count: usize,

    truncated: bool,

    automatic_targets: Vec<wcleaner_core::CleanupTarget>,

    target_seed: String,
}

impl JunkInventory {
    fn empty() -> Self {
        Self {
            rows: Vec::new(),

            eligible_bytes: 0,

            issue_count: 0,

            truncated: false,

            automatic_targets: Vec::new(),

            target_seed: String::new(),
        }
    }
}

#[derive(Clone)]

struct DesktopData {
    revision: u64,

    entries: Rc<Vec<InstallEntry>>,

    entries_metadata: Rc<BTreeMap<String, wcleaner_core::inventory_view::InventoryEntryMetadata>>,

    inventory_error: Option<String>,

    inventory_merge: wcleaner_core::inventory_view::InventoryMergeSummary,

    tools: Rc<Vec<wcleaner_windows::WindowsToolStatus>>,

    tools_error: Option<String>,

    autoruns: Rc<Vec<wcleaner_windows::StartupEntry>>,

    services: Rc<Vec<wcleaner_windows::ServiceEntry>>,

    scheduled_tasks: Rc<Vec<wcleaner_windows::ScheduledTaskEntry>>,

    browser_inventory: Rc<wcleaner_browser::BrowserInventoryReport>,

    backup_rows: Rc<Vec<BackupRow>>,

    junk_inventory: Rc<JunkInventory>,

    hunter_windows: Rc<Vec<wcleaner_windows::HunterWindowIdentity>>,

    windows_apps: Rc<Vec<wcleaner_windows::StoreAppEntry>>,

    privacy_rows: Rc<Vec<BrowserPrivacyRow>>,

    operation_history: Rc<Vec<wcleaner_storage::OperationHistoryRecord>>,

    trace_logs: Rc<Vec<wcleaner_trace_library::TraceLogSummary>>,

    trace_logs_error: Option<String>,
}

impl PartialEq for DesktopData {
    fn eq(&self, other: &Self) -> bool {
        self.revision == other.revision
    }
}

impl DesktopData {
    fn empty() -> Self {
        Self {
            revision: 0,

            entries: Rc::new(Vec::new()),

            entries_metadata: Rc::new(BTreeMap::new()),

            inventory_error: None,

            inventory_merge: wcleaner_core::inventory_view::InventoryMergeSummary::default(),

            tools: Rc::new(Vec::new()),

            tools_error: None,

            autoruns: Rc::new(Vec::new()),

            services: Rc::new(Vec::new()),

            scheduled_tasks: Rc::new(Vec::new()),

            browser_inventory: Rc::new(wcleaner_browser::BrowserInventoryReport::default()),

            backup_rows: Rc::new(Vec::new()),

            junk_inventory: Rc::new(JunkInventory::empty()),

            hunter_windows: Rc::new(Vec::new()),

            windows_apps: Rc::new(Vec::new()),

            privacy_rows: Rc::new(Vec::new()),

            operation_history: Rc::new(Vec::new()),

            trace_logs: Rc::new(Vec::new()),

            trace_logs_error: None,
        }
    }
}

struct DesktopDataLoad {
    entries: Vec<InstallEntry>,

    entries_metadata: BTreeMap<String, wcleaner_core::inventory_view::InventoryEntryMetadata>,

    inventory_error: Option<String>,

    tools: Vec<wcleaner_windows::WindowsToolStatus>,

    tools_error: Option<String>,

    autoruns: Vec<wcleaner_windows::StartupEntry>,

    services: Vec<wcleaner_windows::ServiceEntry>,

    scheduled_tasks: Vec<wcleaner_windows::ScheduledTaskEntry>,

    browser_inventory: wcleaner_browser::BrowserInventoryReport,

    backup_rows: Vec<BackupRow>,

    junk_inventory: JunkInventory,

    hunter_windows: Vec<wcleaner_windows::HunterWindowIdentity>,

    windows_apps: Vec<wcleaner_windows::StoreAppEntry>,

    operation_history: Vec<wcleaner_storage::OperationHistoryRecord>,

    trace_logs: Vec<wcleaner_trace_library::TraceLogSummary>,

    trace_logs_error: Option<String>,

    privacy_rows: Vec<BrowserPrivacyRow>,
}

enum DesktopLoadOutcome {
    Loaded(Box<DesktopDataLoad>),

    Cancelled,
}

fn load_trace_log_summaries() -> (Vec<wcleaner_trace_library::TraceLogSummary>, Option<String>) {
    match wcleaner_trace_library::TraceLibrary::new(desktop_trace_library_root()).list() {
        Ok(logs) => (logs, None),
        Err(error) => (Vec::new(), Some(error.to_string())),
    }
}

fn load_browser_privacy_rows(cancel: Arc<AtomicBool>) -> Vec<BrowserPrivacyRow> {
    let mut rows = Vec::new();
    for root in wcleaner_windows::browser_profile_roots_for_current_user() {
        if cancel.load(Ordering::Acquire) {
            return rows;
        }
        let categories: Vec<&'static str> = match root.browser {
            wcleaner_browser::BrowserKind::Firefox => vec!["history", "cookies", "cache"],
            wcleaner_browser::BrowserKind::Chrome
            | wcleaner_browser::BrowserKind::Edge
            | wcleaner_browser::BrowserKind::Opera => vec!["history", "cookies", "cache"],
            wcleaner_browser::BrowserKind::InternetExplorer => vec![],
        };
        let running = !wcleaner_windows::browser_processes_running(&root.browser).is_empty();
        for category in categories {
            let Ok(path) = wcleaner_windows::browser_privacy_category_path(&root, category) else {
                continue;
            };
            if !path.exists() {
                continue;
            }
            let Ok(targets) =
                wcleaner_windows::browser_privacy_category_cleanup_targets(&root, category, &path)
            else {
                continue;
            };
            let category_root = wcleaner_core::normalize_path(&path.to_string_lossy());
            let category_root_prefix = format!("{category_root}\\");
            let mut scan_roots = vec![wcleaner_scanner::FileScanRoot::owned_install_path(
                &path,
                "browser privacy category",
            )];
            for target_path in targets.iter().filter_map(|target| match target {
                wcleaner_core::CleanupTarget::File { path }
                | wcleaner_core::CleanupTarget::Directory { path } => Some(path),
                _ => None,
            }) {
                let normalized = wcleaner_core::normalize_path(target_path);
                if normalized != category_root && !normalized.starts_with(&category_root_prefix) {
                    scan_roots.push(wcleaner_scanner::FileScanRoot::owned_install_path(
                        target_path,
                        "browser privacy category",
                    ));
                }
            }
            let report = wcleaner_scanner::scan_file_roots(&wcleaner_scanner::FileScanOptions {
                roots: scan_roots,
                intensity: wcleaner_core::ScanIntensity::Safe,
                custom_exclusions: Vec::new(),
                max_depth: 6,
                max_entries: 5_000,
                cancel_after_entries: None,
                cancel_requested: Some(cancel.clone()),
            });
            rows.push(BrowserPrivacyRow {
                browser: format!("{:?}", root.browser),
                profile_id: root.profile_id.clone(),
                category,
                path: path.display().to_string(),
                entries: report.candidates.len(),
                reclaimable_bytes: wcleaner_scanner::total_reclaimable_bytes(&report),
                browser_running: running,
            });
        }
    }
    rows
}

fn inventory_entries_metadata(
    entries: &[InstallEntry],
    cancel: &AtomicBool,
) -> Option<BTreeMap<String, wcleaner_core::inventory_view::InventoryEntryMetadata>> {
    let mut metadata = BTreeMap::new();
    for entry in entries {
        if cancel.load(Ordering::Acquire) {
            return None;
        }
        let details = wcleaner_windows::program_details_metadata(entry);
        metadata.insert(
            entry.stable_id.clone(),
            wcleaner_core::inventory_view::InventoryEntryMetadata {
                display_icon: details.display_icon,
                install_date: details.install_date,
                website: details.url_info_about,
                update_link: details.url_update_info,
                help_link: details.help_link,
            },
        );
    }
    Some(metadata)
}

fn load_desktop_data(cancel: Arc<AtomicBool>) -> DesktopLoadOutcome {
    if cancel.load(Ordering::Acquire) {
        return DesktopLoadOutcome::Cancelled;
    }

    let (entries, inventory_error) = inventory_entries();
    let Some(entries_metadata) = inventory_entries_metadata(&entries, &cancel) else {
        return DesktopLoadOutcome::Cancelled;
    };

    if cancel.load(Ordering::Acquire) {
        return DesktopLoadOutcome::Cancelled;
    }

    let hunter_windows = wcleaner_windows::enumerate_hunter_window_identities(&entries);

    if cancel.load(Ordering::Acquire) {
        return DesktopLoadOutcome::Cancelled;
    }

    let (tools, tools_error) = wcleaner_windows::windows_tools_status_or_builtin();

    if cancel.load(Ordering::Acquire) {
        return DesktopLoadOutcome::Cancelled;
    }

    let autoruns = wcleaner_windows::enumerate_startup_entries();

    if cancel.load(Ordering::Acquire) {
        return DesktopLoadOutcome::Cancelled;
    }

    let (services, scheduled_tasks) = if std::env::args().any(|arg| arg == "--smoke-test") {
        (Vec::new(), Vec::new())
    } else {
        wcleaner_windows::enumerate_services_and_tasks().unwrap_or_default()
    };

    if cancel.load(Ordering::Acquire) {
        return DesktopLoadOutcome::Cancelled;
    }

    let browser_inventory = wcleaner_windows::browser_inventory_for_current_user();

    if cancel.load(Ordering::Acquire) {
        return DesktopLoadOutcome::Cancelled;
    }

    let backup_rows = load_backup_rows();

    if cancel.load(Ordering::Acquire) {
        return DesktopLoadOutcome::Cancelled;
    }

    let junk_inventory = load_junk_inventory(cancel.clone());

    if cancel.load(Ordering::Acquire) {
        return DesktopLoadOutcome::Cancelled;
    }

    let windows_apps = wcleaner_windows::discover_store_apps().unwrap_or_default();

    if cancel.load(Ordering::Acquire) {
        return DesktopLoadOutcome::Cancelled;
    }

    let operation_history = load_operation_history();

    if cancel.load(Ordering::Acquire) {
        return DesktopLoadOutcome::Cancelled;
    }

    let (trace_logs, trace_logs_error) = load_trace_log_summaries();

    if cancel.load(Ordering::Acquire) {
        return DesktopLoadOutcome::Cancelled;
    }

    let privacy_rows = load_browser_privacy_rows(cancel.clone());
    if cancel.load(Ordering::Acquire) {
        return DesktopLoadOutcome::Cancelled;
    }
    DesktopLoadOutcome::Loaded(Box::new(DesktopDataLoad {
        tools,

        tools_error,

        autoruns,

        services,

        scheduled_tasks,

        browser_inventory,

        backup_rows,

        junk_inventory,

        windows_apps,

        operation_history,

        trace_logs,

        trace_logs_error,

        hunter_windows,

        entries,

        entries_metadata,

        inventory_error,

        privacy_rows,
    }))
}

impl DesktopData {
    fn loaded(
        loaded: Box<DesktopDataLoad>,
        revision: u64,
        previous_entries: &[InstallEntry],
        previous_entries_metadata: &BTreeMap<
            String,
            wcleaner_core::inventory_view::InventoryEntryMetadata,
        >,
    ) -> Self {
        // A discovery failure is not an empty inventory. Keep the last good
        // program rows and metadata untouched while other modules still refresh.
        let (entries, entries_metadata, inventory_merge) = if loaded.inventory_error.is_some() {
            (
                previous_entries.to_vec(),
                previous_entries_metadata.clone(),
                wcleaner_core::inventory_view::InventoryMergeSummary::default(),
            )
        } else {
            let merge = wcleaner_core::inventory_view::merge_inventory_entries(
                previous_entries,
                loaded.entries,
            );
            (merge.entries, loaded.entries_metadata, merge.summary)
        };
        Self {
            revision,

            entries: Rc::new(entries),

            entries_metadata: Rc::new(entries_metadata),

            inventory_error: loaded.inventory_error,

            inventory_merge,

            tools: Rc::new(loaded.tools),

            tools_error: loaded.tools_error,

            autoruns: Rc::new(loaded.autoruns),

            services: Rc::new(loaded.services),

            scheduled_tasks: Rc::new(loaded.scheduled_tasks),

            browser_inventory: Rc::new(loaded.browser_inventory),

            backup_rows: Rc::new(loaded.backup_rows),

            junk_inventory: Rc::new(loaded.junk_inventory),

            hunter_windows: Rc::new(loaded.hunter_windows),

            windows_apps: Rc::new(loaded.windows_apps),

            privacy_rows: Rc::new(loaded.privacy_rows),

            operation_history: Rc::new(loaded.operation_history),

            trace_logs: Rc::new(loaded.trace_logs),

            trace_logs_error: loaded.trace_logs_error,
        }
    }
}

fn combine_operation_refresh_status(
    operation_status: Option<&str>,
    refresh_status: String,
) -> String {
    match operation_status.filter(|status| !status.trim().is_empty()) {
        Some(operation) if refresh_status.is_empty() => operation.to_string(),
        Some(operation) => format!("{operation}; {refresh_status}"),
        None => refresh_status,
    }
}

fn start_desktop_inventory_load(
    pool: &BackgroundPool,

    tasks: &TaskSpawner,

    desktop_data: Signal<DesktopData>,

    inventory_status: Signal<String>,

    scan_running: Signal<bool>,

    inventory_view: Signal<wcleaner_core::inventory_view::InventoryViewState>,

    cancel_state: Rc<RefCell<Option<Arc<AtomicBool>>>>,
) {
    start_desktop_inventory_load_with_operation_status(
        pool,
        tasks,
        desktop_data,
        inventory_status,
        scan_running,
        inventory_view,
        cancel_state,
        None,
    );
}

#[allow(clippy::too_many_arguments)]
fn start_desktop_inventory_load_with_operation_status(
    pool: &BackgroundPool,

    tasks: &TaskSpawner,

    desktop_data: Signal<DesktopData>,

    inventory_status: Signal<String>,

    scan_running: Signal<bool>,

    inventory_view: Signal<wcleaner_core::inventory_view::InventoryViewState>,

    cancel_state: Rc<RefCell<Option<Arc<AtomicBool>>>>,

    operation_status: Option<String>,
) {
    if scan_running.with_untracked(|running| *running) {
        return;
    }

    scan_running.set(true);

    let language = wcleaner_core::settings::load_settings().language;

    inventory_status.set(combine_operation_refresh_status(
        operation_status.as_deref(),
        wcleaner_core::resources::tr(&language, "status.inventory-loading"),
    ));

    let cancel = Arc::new(AtomicBool::new(false));

    *cancel_state.borrow_mut() = Some(cancel.clone());

    let worker_cancel = cancel.clone();

    match pool.spawn(move || load_desktop_data(worker_cancel)) {
        Ok(job) => {
            let data_result = desktop_data;

            let status_result = inventory_status.clone();

            let running_result = scan_running.clone();

            let completion_cancel = cancel.clone();

            let completion_state = cancel_state.clone();

            let view_state_result = inventory_view.clone();

            tasks.spawn(async move {
                let outcome = job.await;
                let combine_status = |refresh_status: String| {
                    combine_operation_refresh_status(operation_status.as_deref(), refresh_status)
                };

                let is_current = completion_state
                    .borrow()
                    .as_ref()
                    .is_some_and(|active| Arc::ptr_eq(active, &completion_cancel));

                if !is_current {
                    return;
                }

                completion_state.borrow_mut().take();

                running_result.set(false);

                if completion_cancel.load(Ordering::Acquire) {
                    let language = wcleaner_core::settings::load_settings().language;
                    status_result.set(combine_status(wcleaner_core::resources::tr(
                        &language,
                        "status.inventory-cancelled",
                    )));

                    return;
                }

                match outcome {
                    Ok(DesktopLoadOutcome::Loaded(loaded)) => {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        let mut view_save_error = None;
                        if loaded.inventory_error.is_none() {
                            let changed = view_state_result.update(|state| {
                                state.observe_inventory(&loaded.entries, now);
                            });
                            if changed {
                                view_save_error = view_state_result
                                    .with_untracked(|state| {
                                        wcleaner_core::inventory_view::save_inventory_view_state(
                                            state,
                                        )
                                    })
                                    .err();
                            }
                        }
                        let (previous_entries, previous_entries_metadata, was_initial, revision) =
                            data_result.with_untracked(|data| {
                                (
                                    data.entries.clone(),
                                    data.entries_metadata.clone(),
                                    data.revision == 0,
                                    data.revision + 1,
                                )
                            });
                        let discovery_error = loaded.inventory_error.clone();
                        data_result.set(DesktopData::loaded(
                            loaded,
                            revision,
                            &previous_entries,
                            &previous_entries_metadata,
                        ));

                        if let Some(error) = discovery_error {
                            status_result.set(combine_status(format!(
                                "Inventory discovery failed: {error}; no program rows were changed"
                            )));
                        } else if let Some(error) = view_save_error {
                            status_result.set(combine_status(format!(
                                "Inventory loaded, but new-install view state was not saved: {error}"
                            )));
                        } else if was_initial {
                            status_result.set(combine_status(String::new()));
                        } else {
                            let summary =
                                data_result.with_untracked(|data| data.inventory_merge);
                            status_result.set(combine_status(format!(
                                "Inventory refreshed incrementally: +{} added, ~{} changed, -{} removed, {} unchanged",
                                summary.added, summary.changed, summary.removed, summary.unchanged
                            )));
                        }
                    }

                    Ok(DesktopLoadOutcome::Cancelled) => {
                        let language = wcleaner_core::settings::load_settings().language;
                        status_result.set(combine_status(wcleaner_core::resources::tr(
                            &language,
                            "status.inventory-cancelled",
                        )));
                    }

                    Err(error) => {
                        let language = wcleaner_core::settings::load_settings().language;
                        status_result.set(combine_status(wcleaner_core::resources::trf(
                            &language,
                            "status.inventory-failed",
                            &[&error.to_string()],
                        )));
                    }
                }
            });
        }

        Err(error) => {
            cancel_state.borrow_mut().take();

            inventory_status.set(combine_operation_refresh_status(
                operation_status.as_deref(),
                wcleaner_core::resources::trf(
                    &language,
                    "status.inventory-queue-error",
                    &[&error.to_string()],
                ),
            ));

            scan_running.set(false);
        }
    }
}

/// Shared handle bundle for executing approved operations off the UI thread
/// and refreshing inventory data afterwards. Everything inside is cheap to
/// clone into button handlers.
#[derive(Clone)]
struct DesktopExec {
    query: Signal<String>,
    armed: Signal<Option<String>>,
    review: leftovers::ReviewUi,
    pool: BackgroundPool,
    tasks: TaskSpawner,
    data: Signal<DesktopData>,
    inventory_view: Signal<wcleaner_core::inventory_view::InventoryViewState>,
    status: Signal<String>,
    running: Signal<bool>,
    cancel_state: Rc<RefCell<Option<Arc<AtomicBool>>>>,
}

impl DesktopExec {
    fn refresh_inventory(&self) {
        if self.running.with_untracked(|running| *running) || !self.review.leave_for_inventory() {
            return;
        }
        self.armed.set(None);
        start_desktop_inventory_load(
            &self.pool,
            &self.tasks,
            self.data.clone(),
            self.status.clone(),
            self.running.clone(),
            self.inventory_view.clone(),
            self.cancel_state.clone(),
        );
    }

    fn cancel_inventory(&self, language: &str) {
        if self.review.is_open() {
            self.review_command(leftovers::Command::Cancel, &self.armed);
            return;
        }
        if self.running.with_untracked(|running| *running)
            && let Some(token) = self.cancel_state.borrow().as_ref()
        {
            token.store(true, Ordering::Release);
            // Never release the running lock ahead of this worker's completion.
            self.status
                .set(tr(language, "status.cancellation-requested"));
        }
    }
}

#[derive(Clone)]
struct TraceUi {
    dialogs: zgx_desktop::FileDialogs,
    tasks: TaskSpawner,
    rename_input: Signal<String>,
    monitor_path: Signal<String>,
    monitor_artifact: Arc<std::sync::Mutex<Option<std::path::PathBuf>>>,
    monitor_revision: Signal<u64>,
    detail_state: Arc<std::sync::Mutex<TraceDetailState>>,
    detail_revision: Signal<u64>,
    detail_scroll: Signal<f32>,
    list_scroll: Signal<f32>,
    armed_delete: Signal<Option<String>>,
}

#[derive(Default)]
struct TraceDetailState {
    log_id: Option<String>,
    generation: u64,
    loading: bool,
    lines: Vec<String>,
    error: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TraceExportKind {
    Json,
    Zip,
    Text,
    Html,
}

impl TraceExportKind {
    fn label_key(self) -> &'static str {
        match self {
            Self::Json => "trace.export-json",
            Self::Zip => "trace.export-zip",
            Self::Text => "trace.export-text",
            Self::Html => "trace.export-html",
        }
    }

    fn suggested_file_name(self, log_id: &str) -> String {
        match self {
            Self::Json => format!("{log_id}.wctrace.json"),
            Self::Zip => format!("{log_id}.wctrace.zip"),
            Self::Text => format!("{log_id}.txt"),
            Self::Html => format!("{log_id}.html"),
        }
    }
}

fn desktop_history_database() -> std::path::PathBuf {
    if let Some(base) = std::env::var_os("LOCALAPPDATA") {
        std::path::PathBuf::from(base)
            .join("WCleaner")
            .join("history.db")
    } else {
        std::path::PathBuf::from("wcleaner-history.db")
    }
}

/// Queue a startup-entry state change on the background pool and refresh the
/// inventory afterwards. Mirrors the scan pipeline: the UI thread never blocks
/// on privileged execution, and completion only applies when it is current.
fn spawn_autoruns_operation<F>(exec: &DesktopExec, in_progress: String, operation: F)
where
    F: FnOnce() -> Result<String, String> + Send + 'static,
{
    spawn_desktop_operation(exec, in_progress, operation, |_| {});
}

fn spawn_desktop_operation(
    exec: &DesktopExec,
    in_progress: String,
    operation: impl FnOnce() -> Result<String, String> + Send + 'static,
    on_success: impl FnOnce(&DesktopExec) + 'static,
) {
    if exec.running.with_untracked(|running| *running) {
        let language = wcleaner_core::settings::load_settings().language;
        exec.status.set(wcleaner_core::resources::tr(
            &language,
            "status.another-op-running",
        ));
        return;
    }
    exec.running.set(true);
    exec.status.set(in_progress);
    let generation = Arc::new(AtomicBool::new(false));
    *exec.cancel_state.borrow_mut() = Some(generation.clone());
    match exec.pool.spawn(operation) {
        Ok(job) => {
            let tasks = exec.tasks.clone();
            let exec = exec.clone();
            let completion_generation = generation.clone();
            tasks.spawn(async move {
                let outcome = job.await;
                let is_current = exec
                    .cancel_state
                    .borrow()
                    .as_ref()
                    .is_some_and(|active| Arc::ptr_eq(active, &completion_generation));
                if !is_current {
                    return;
                }
                exec.cancel_state.borrow_mut().take();
                let operation_completion_status = match outcome {
                    Ok(Ok(message)) => {
                        exec.status.set(message.clone());
                        on_success(&exec);
                        message
                    }
                    Ok(Err(error)) => {
                        exec.status.set(error.clone());
                        error
                    }
                    Err(error) => {
                        let language = wcleaner_core::settings::load_settings().language;
                        let error_text = error.to_string();
                        let message = wcleaner_core::resources::trf(
                            &language,
                            "status.autoruns-op-failed",
                            &[&error_text],
                        );
                        exec.status.set(message.clone());
                        message
                    }
                };
                exec.running.set(false);
                start_desktop_inventory_load_with_operation_status(
                    &exec.pool,
                    &exec.tasks,
                    exec.data.clone(),
                    exec.status.clone(),
                    exec.running.clone(),
                    exec.inventory_view.clone(),
                    exec.cancel_state.clone(),
                    Some(operation_completion_status),
                );
            });
        }
        Err(error) => {
            exec.cancel_state.borrow_mut().take();
            exec.running.set(false);
            let language = wcleaner_core::settings::load_settings().language;
            exec.status.set(wcleaner_core::resources::trf(
                &language,
                "status.autoruns-queue-error",
                &[&error.to_string()],
            ));
        }
    }
}

/// Execute a reversible startup-entry state change through the exact shared
/// planning, approval, elevated-worker, and journaling pipeline the CLI uses.
/// Runs synchronously; callers must keep it off the UI thread. The operation
/// targets one precisely identified entry and the approval fingerprint binds
/// the exact target identity, so a changed entry is never mutated.
fn execute_startup_state_toggle(
    entry: &wcleaner_windows::StartupEntry,
    enable: bool,
) -> Result<String, String> {
    let registry_view = entry.registry_view.clone().ok_or_else(|| {
        "only registry Run/RunOnce startup entries support reversible state changes".to_string()
    })?;
    let target = wcleaner_core::CleanupTarget::StartupEntry {
        startup_id: entry.id.clone(),
        name: entry.name.clone(),
        command: entry.command.clone(),
        source: entry.source.clone(),
        registry_view,
        enabled: enable,
    };
    let account_scope = if entry.source.to_ascii_uppercase().starts_with("HKLM\\") {
        AccountScope::Machine
    } else {
        AccountScope::CurrentUser
    };
    execute_single_autoruns_target(
        wcleaner_core::Module::Autoruns,
        target,
        account_scope,
        "desktop-startup-state",
        &entry.id,
        enable,
    )
    .map(|_| {
        format!(
            "startup entry {} and verified on this machine",
            if enable { "enabled" } else { "disabled" }
        )
    })
}

fn execute_service_start_type(
    service: &wcleaner_windows::ServiceEntry,
    desired_start_type: u32,
    label: &str,
) -> Result<String, String> {
    if wcleaner_windows::service_protection_reason(&service.name).is_some() {
        return Err("protected services are never mutated".to_string());
    }
    let target = wcleaner_core::CleanupTarget::ServiceStartType {
        service_name: service.name.clone(),
        desired_start_type,
    };
    execute_single_autoruns_target(
        wcleaner_core::Module::Autoruns,
        target,
        AccountScope::Machine,
        "desktop-service-start-type",
        &service.name,
        desired_start_type as u64 != 0,
    )
    .map(|_| {
        format!(
            "service {} start type set to {label} and verified",
            service.name
        )
    })
}

fn execute_scheduled_task_state(
    task: &wcleaner_windows::ScheduledTaskEntry,
    enable: bool,
) -> Result<String, String> {
    if wcleaner_windows::scheduled_task_protection_reason(&task.task_path, &task.task_name)
        .is_some()
    {
        return Err("protected scheduled tasks are never mutated".to_string());
    }
    let target = wcleaner_core::CleanupTarget::ScheduledTaskState {
        task_path: task.task_path.clone(),
        task_name: task.task_name.clone(),
        desired_enabled: enable,
    };
    execute_single_autoruns_target(
        wcleaner_core::Module::Autoruns,
        target,
        AccountScope::Machine,
        "desktop-task-state",
        &task.task_name,
        enable,
    )
    .map(|_| {
        format!(
            "scheduled task {} {} and verified",
            task.task_name,
            if enable { "enabled" } else { "disabled" }
        )
    })
}

/// Shared single-target execution through the journaled engine. Returns the
/// operation id on success.
fn execute_single_autoruns_target(
    module: wcleaner_core::Module,
    target: wcleaner_core::CleanupTarget,
    account_scope: AccountScope,
    operation_prefix: &str,
    identity: &str,
    polarity: bool,
) -> Result<String, String> {
    let user_sid = wcleaner_windows::current_user_sid()
        .ok_or_else(|| "current user SID unavailable".to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_secs();
    let plan = wcleaner_core::OperationPlan {
        id: format!(
            "{operation_prefix}-{}",
            wcleaner_core::stable_hex_digest(
                format!("{identity}|{now}|{user_sid}|{polarity}").as_bytes()
            )
        ),
        module,
        account_scope: account_scope.clone(),
        scan_intensity: Some(wcleaner_core::ScanIntensity::Safe),
        targets: vec![target],
        requested_by_sid: user_sid.clone(),
        created_epoch_seconds: now,
    };
    let approval = wcleaner_core::Approval {
        operation_id: plan.id.clone(),
        plan_fingerprint: plan.fingerprint(),
        account_scope,
        granted_by_sid: user_sid,
        expires_epoch_seconds: now + 300,
    };
    let mut executor =
        wcleaner_engine::ElevatedItemExecutor::connect_with_error(&plan, &approval, now)
            .map_err(|error| error.to_string())?;
    let mut store = wcleaner_storage::Store::open(desktop_history_database())
        .map_err(|error| error.to_string())?;
    let report = wcleaner_engine::execute_plan(
        &mut store,
        &plan,
        &approval,
        &mut executor,
        &mut || false,
        now,
    )
    .map_err(|error| error.to_string())?;
    if report.cancelled {
        return Err("operation was cancelled; the target was not mutated".to_string());
    }
    if report.failed_items > 0 {
        return Err(format!(
            "operation failed ({} failed item(s)); the target was not mutated or was partially restored",
            report.failed_items
        ));
    }
    Ok(plan.id)
}

fn journaled_item_error_detail(
    store: &wcleaner_storage::Store,
    operation_id: &str,
) -> Option<String> {
    let record = store.operation_history_record(operation_id).ok()??;
    let payload: serde_json::Value =
        serde_json::from_str(&record.items.first()?.payload_json).ok()?;
    let error = payload.get("error")?;
    let text = error
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| error.to_string());
    const WORKER_PREFIX: &str = "elevated worker failed approved item: ";
    if let Some(response_text) = text.strip_prefix(WORKER_PREFIX)
        && let Ok(response) = serde_json::from_str::<serde_json::Value>(response_text)
        && let Some(detail) = response.get("detail").and_then(serde_json::Value::as_str)
    {
        return Some(detail.to_string());
    }
    Some(text)
}

/// Vendor-only uninstall execution for one precisely identified install entry.
/// Conservative desktop policy: a system restore point is required because the
/// GUI offers no risk-acknowledgement flag; when protection cannot be created
/// the operation refuses with guidance rather than running unprotected.
/// Journaled, approval-stamped process termination through the elevated
/// worker: the same contract the CLI close paths use. Identity verification
/// (executable path plus exact creation filetime) is re-checked inside the
/// worker against a single handle, so a recycled pid can never be terminated,
/// and the operation is recorded in the operation journal.
pub(crate) fn execute_journaled_process_termination(
    process_id: u32,
    executable_path: &str,
    creation_filetime: u64,
) -> Result<String, String> {
    let user_sid = wcleaner_windows::current_user_sid()
        .ok_or_else(|| "current user SID unavailable".to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_secs();
    let plan = wcleaner_core::OperationPlan {
        id: format!(
            "desktop-process-termination-{}",
            wcleaner_core::stable_hex_digest(format!("{process_id}|{now}|{user_sid}").as_bytes())
        ),
        module: wcleaner_core::Module::HunterMode,
        account_scope: wcleaner_core::AccountScope::CurrentUser,
        scan_intensity: Some(wcleaner_core::ScanIntensity::Safe),
        targets: vec![wcleaner_core::CleanupTarget::ProcessTermination {
            process_id,
            executable_path: executable_path.to_string(),
            creation_filetime,
        }],
        requested_by_sid: user_sid.clone(),
        created_epoch_seconds: now,
    };
    let approval = wcleaner_core::Approval {
        operation_id: plan.id.clone(),
        plan_fingerprint: plan.fingerprint(),
        account_scope: plan.account_scope.clone(),
        granted_by_sid: user_sid,
        expires_epoch_seconds: now + 300,
    };
    let mut executor =
        wcleaner_engine::ElevatedItemExecutor::connect_with_error(&plan, &approval, now)
            .map_err(|error| error.to_string())?;
    let mut store = wcleaner_storage::Store::open(desktop_history_database())
        .map_err(|error| error.to_string())?;
    let execution = wcleaner_engine::execute_plan(
        &mut store,
        &plan,
        &approval,
        &mut executor,
        &mut || false,
        now,
    )
    .map_err(|error| error.to_string())?;
    if execution.failed_items > 0 {
        let detail = journaled_item_error_detail(&store, &plan.id)
            .unwrap_or_else(|| "worker did not provide failure detail".to_string());
        return Err(format!("process termination failed: {detail}"));
    }
    Ok(format!("process {process_id} termination journaled"))
}

/// Journaled, approval-stamped forced removal for a resolved install:
/// scans the install's file and registry roots read-only, selects the
/// automatic cleanup candidates exactly as the CLI forced-scan workflow
/// does, and executes them through the same shared engine path with a
/// typed plan recorded in the operation journal. Never a shell-out.
pub(crate) fn forced_scan_targets(
    entry: &InstallEntry,
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> Vec<wcleaner_core::CleanupTarget> {
    let file_roots = wcleaner_windows::file_scan_roots_for_install(entry);
    let registry_roots = wcleaner_windows::registry_scan_roots_for_install(entry);
    let intensity = wcleaner_core::ScanIntensity::Safe;
    let file_report = wcleaner_scanner::scan_file_roots(&wcleaner_scanner::FileScanOptions {
        roots: file_roots,
        intensity: intensity.clone(),
        custom_exclusions: Vec::new(),
        max_depth: 64,
        max_entries: 200_000,
        cancel_after_entries: None,
        cancel_requested: cancel.clone(),
    });
    let registry_report = if registry_roots.is_empty() {
        wcleaner_scanner::RegistryScanReport::default()
    } else {
        wcleaner_scanner::scan_registry_roots(
            &wcleaner_windows::WindowsRegistryProvider,
            &wcleaner_scanner::RegistryScanOptions {
                roots: registry_roots,
                intensity: intensity.clone(),
                custom_exclusions: Vec::new(),
                max_depth: 64,
                max_entries: 200_000,
                cancel_after_entries: None,
                cancel_requested: cancel,
            },
        )
    };
    wcleaner_scanner::automatic_cleanup_targets(&file_report, &registry_report)
}

/// Read-only progress of the newest picker forced-removal operation:
/// completed-or-failed items versus total, straight from the journal.
/// Progress of one exact operation: completed, failed, or interrupted
/// terminal rows versus total — keyed by the operation id the executing
/// thread published, never by recency guessing.
pub(crate) fn forced_removal_progress(operation_id: &str) -> Option<(usize, usize)> {
    let store = wcleaner_storage::ReadOnlyStore::open_existing(desktop_history_database()).ok()?;
    let history = store.operation_history(8).ok()?;
    let record = history
        .iter()
        .find(|record| record.operation_id == operation_id)?;
    let done = record
        .items
        .iter()
        .filter(|item| {
            item.state == "completed" || item.state == "failed" || item.state == "interrupted"
        })
        .count();
    Some((done, record.items.len()))
}

/// Confirmed execution of a previously reviewed forced-removal target set:
/// rescans and refuses unless the target set fingerprint still matches the
/// reviewed one exactly — remnants changed after review can never execute
/// under the original confirmation.
pub(crate) fn execute_journaled_forced_removal(
    entry: &InstallEntry,
    reviewed_fingerprint: &str,
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    operation_id_slot: Option<std::sync::Arc<std::sync::Mutex<Option<String>>>>,
) -> Result<String, String> {
    let targets = forced_scan_targets(entry, None);
    let actual_fingerprint = wcleaner_core::cleanup_target_set_fingerprint(&targets);
    if actual_fingerprint != reviewed_fingerprint {
        return Err(format!(
            "target set changed since review; rescan before confirming (reviewed {reviewed_fingerprint}, current {actual_fingerprint})"
        ));
    }
    if targets.is_empty() {
        return Err("no automatic cleanup candidates — nothing safe to remove".into());
    }
    let user_sid = wcleaner_windows::current_user_sid()
        .ok_or_else(|| "current user SID unavailable".to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_secs();
    let target_count = targets.len();
    let plan = wcleaner_core::OperationPlan {
        id: format!(
            "picker-forced-removal-{}",
            wcleaner_core::stable_hex_digest(
                format!("{}|{now}|{user_sid}", entry.stable_id).as_bytes()
            )
        ),
        module: wcleaner_core::Module::ForcedRemoval,
        account_scope: entry.account_scope.clone(),
        scan_intensity: Some(wcleaner_core::ScanIntensity::Safe),
        targets,
        requested_by_sid: user_sid.clone(),
        created_epoch_seconds: now,
    };
    if let Some(slot) = &operation_id_slot {
        *slot.lock().unwrap() = Some(plan.id.clone());
    }
    // The approval window scales with the target set through the shared
    // bounded helper: the worker revalidates expiry at execution time for
    // every item, and each item is a journaled worker roundtrip, so a large
    // remnant set legitimately outlives a fixed short window — validation
    // evidence: 317 items exceeded 300 seconds and the worker correctly
    // rejected the remainder as expired.
    let approval = wcleaner_core::Approval {
        operation_id: plan.id.clone(),
        plan_fingerprint: plan.fingerprint(),
        account_scope: plan.account_scope.clone(),
        granted_by_sid: user_sid,
        expires_epoch_seconds: wcleaner_core::approval_expiration_epoch_seconds(
            now,
            plan.targets.len(),
        ),
    };
    let mut executor =
        wcleaner_engine::ElevatedItemExecutor::connect_with_error(&plan, &approval, now)
            .map_err(|error| error.to_string())?;
    let mut store = wcleaner_storage::Store::open(desktop_history_database())
        .map_err(|error| error.to_string())?;
    let execution = wcleaner_engine::execute_plan(
        &mut store,
        &plan,
        &approval,
        &mut executor,
        &mut || {
            cancel
                .as_ref()
                .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire))
        },
        now,
    )
    .map_err(|error| error.to_string())?;
    if execution.failed_items > 0 {
        return Err(format!(
            "forced removal incomplete: {} of {target_count} items failed; examine the operation journal",
            execution.failed_items
        ));
    }
    if execution.cancelled {
        return Err(format!(
            "forced removal cancelled between items: {} of {target_count} completed before the stop; the journal records exactly which",
            execution.completed_items
        ));
    }
    Ok(format!(
        "forced removal completed: {target_count} remnants removed for {}",
        entry.display_name
    ))
}

fn execute_vendor_uninstall_entry(entry: &InstallEntry) -> Result<String, String> {
    if entry.uninstall_command.is_none() && entry.quiet_uninstall_command.is_none() {
        return Err("entry has no uninstall command; use forced removal analysis instead".into());
    }
    let user_sid = wcleaner_windows::current_user_sid()
        .ok_or_else(|| "current user SID unavailable".to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_secs();
    let target = wcleaner_core::install_entry_cleanup_target(entry);
    let plan = wcleaner_core::OperationPlan {
        id: format!(
            "desktop-vendor-uninstall-{}",
            wcleaner_core::stable_hex_digest(
                format!("{}|{now}|{user_sid}", entry.stable_id).as_bytes()
            )
        ),
        module: wcleaner_core::Module::DesktopUninstall,
        account_scope: entry.account_scope.clone(),
        scan_intensity: Some(wcleaner_core::ScanIntensity::Safe),
        targets: vec![target],
        requested_by_sid: user_sid.clone(),
        created_epoch_seconds: now,
    };
    let approval = wcleaner_core::Approval {
        operation_id: plan.id.clone(),
        plan_fingerprint: plan.fingerprint(),
        account_scope: plan.account_scope.clone(),
        granted_by_sid: user_sid,
        expires_epoch_seconds: now + 300,
    };
    let mut executor =
        wcleaner_engine::ElevatedItemExecutor::connect_with_error(&plan, &approval, now)
            .map_err(|error| error.to_string())?;
    let mut store = wcleaner_storage::Store::open(desktop_history_database())
        .map_err(|error| error.to_string())?;
    let execution = wcleaner_engine::execute_vendor_uninstall_with_restore_preflight(
        &mut store,
        &plan,
        &approval,
        &mut executor,
        &mut || false,
        now,
        wcleaner_engine::VendorUninstallExecutionOptions {
            mode: wcleaner_engine::VendorUninstallMode::Interactive,
            restore_point_fallback: wcleaner_engine::RestorePointFallbackPolicy::RequireVerifiedNew,
        },
    )
    .map_err(|error| match error {
        wcleaner_engine::EngineError::RestorePointUnavailable(_) => format!(
            "{error} - use the CLI with --allow-restore-point-unavailable only after reviewing the risks"
        ),
        wcleaner_engine::EngineError::RestorePointBoundary(_) => format!(
            "{error} - fallback is not allowed because the privileged worker response was not trustworthy"
        ),
        other => other.to_string(),
    })?;
    let report = execution.vendor;
    if report.pending_restart {
        return Err(
            "A restart is required. Review operation history before scanning leftovers.".into(),
        );
    }
    if report.cancelled {
        return Err("uninstall was cancelled".into());
    }
    if report.failed_items > 0 {
        return Err(format!(
            "vendor uninstaller failed ({} failed item(s)); examine the operation journal",
            report.failed_items
        ));
    }
    Ok(format!(
        "vendor uninstaller completed for {}",
        entry.display_name
    ))
}

fn completed_operation_detail(
    database: &std::path::Path,
    operation_id: &str,
    detail_key: &str,
) -> Result<Option<serde_json::Value>, String> {
    let store = wcleaner_storage::ReadOnlyStore::open_existing(database)
        .map_err(|error| format!("operation history unavailable: {error}"))?;
    let Some(record) = store
        .operation_history_record(operation_id)
        .map_err(|error| format!("operation history record unavailable: {error}"))?
    else {
        return Ok(None);
    };
    for item in record.items {
        if item.state != "completed" {
            continue;
        }
        let payload: serde_json::Value = serde_json::from_str(&item.payload_json)
            .map_err(|error| format!("operation history payload is malformed: {error}"))?;
        if let Some(detail) = payload
            .get("result")
            .and_then(|result| result.get(detail_key))
        {
            return Ok(Some(detail.clone()));
        }
    }
    Ok(None)
}

fn firefox_extension_completion_message(
    operation_id: &str,
    extension_id: &str,
    profile_id: &str,
) -> String {
    let detail = match completed_operation_detail(
        &desktop_history_database(),
        operation_id,
        "firefox_extension_removal",
    ) {
        Ok(Some(detail)) => detail,
        Ok(None) => {
            return format!(
                "extension {extension_id} execution finished, but no completion evidence was recorded; review operation {operation_id} before assuming removal"
            );
        }
        Err(error) => {
            return format!(
                "extension {extension_id} execution finished, but completion evidence is unavailable ({error}); review operation {operation_id} before assuming removal"
            );
        }
    };
    let completion = detail
        .get("completion")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unavailable");
    let mut message = match completion {
        "verified" => format!(
            "extension {extension_id} removal verified in Firefox profile {profile_id}; before/after state matched the approved result"
        ),
        "verified_with_residue" => format!(
            "extension {extension_id} metadata removal verified in Firefox profile {profile_id}, but separate residue review is required"
        ),
        "uncertain" => format!(
            "extension {extension_id} removal completion is uncertain in Firefox profile {profile_id}; do not treat it as verified"
        ),
        other => format!(
            "extension {extension_id} execution finished with unavailable completion state {other:?}; review operation {operation_id}"
        ),
    };
    let uncertainties = detail
        .get("completion_uncertainties")
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(serde_json::Value::as_str)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if !uncertainties.is_empty() {
        message.push_str(&format!(" Uncertainties: {}.", uncertainties.join("; ")));
    }
    if detail
        .get("residue_review_required")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
    {
        message.push_str(
            " Residue review is separate and required before calling the browser profile clean.",
        );
    }
    message.push_str(" Firefox Sync or enterprise policy can reinstall the extension.");
    message
}

/// Firefox extension removal through the shared journaled engine. Discovery
/// is repeated at execution time and the target binds the exact
/// extensions.json hash, so a changed profile is never mutated. Chromium is
/// refused by design: Secure Preferences is tamper-signed and direct editing
/// is unsafe.
fn execute_firefox_extension_removal(stable_id: &str) -> Result<String, String> {
    let roots = wcleaner_windows::browser_profile_roots_for_current_user();
    let report = wcleaner_windows::browser_inventory_for_roots(&roots);
    let matches = report
        .extensions
        .iter()
        .filter(|extension| extension.stable_id == stable_id)
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err("extension identity is no longer unique or present; refusing".into());
    }
    let extension = matches[0];
    if extension.browser != wcleaner_browser::BrowserKind::Firefox {
        return Err(
            "only Firefox extension removal is supported; Chromium Secure Preferences is tamper-signed, package-backed Edge uninstall is not implemented, and IE removal is unvalidated"
                .into(),
        );
    }
    if extension.managed_or_policy {
        return Err("extension is managed or policy-controlled; removal is refused".into());
    }
    let running =
        wcleaner_windows::try_browser_processes_running(&wcleaner_browser::BrowserKind::Firefox)
            .map_err(|error| {
                format!("firefox running-process state is unavailable; removal is refused: {error}")
            })?;
    if !running.is_empty() {
        return Err(format!(
            "firefox is running in {} process(es); close it before extension removal",
            running.len()
        ));
    }
    let root = roots
        .iter()
        .find(|root| {
            root.browser == wcleaner_browser::BrowserKind::Firefox
                && root.profile_id == extension.profile_id
        })
        .ok_or_else(|| "firefox profile root for the extension is unavailable".to_string())?;
    let extensions_json_path = root.root.join("extensions.json");
    let current_text = std::fs::read_to_string(&extensions_json_path)
        .map_err(|error| format!("extensions.json unreadable before approval: {error}"))?;
    wcleaner_browser::plan_firefox_extension_removal(&current_text, &extension.extension_id)
        .map_err(|error| error.to_string())?;
    let expected_hash = wcleaner_core::approval_fingerprint(current_text.as_bytes());
    let target = wcleaner_core::CleanupTarget::FirefoxExtensionRemoval {
        browser: "firefox".into(),
        profile_id: extension.profile_id.clone(),
        profile_root: root.root.display().to_string(),
        extension_id: extension.extension_id.clone(),
        expected_extensions_json_sha256: expected_hash,
    };
    let operation_id = execute_single_autoruns_target(
        wcleaner_core::Module::BrowserExtensions,
        target,
        AccountScope::CurrentUser,
        "desktop-extension-removal",
        &extension.stable_id,
        true,
    )?;
    Ok(firefox_extension_completion_message(
        &operation_id,
        &extension.extension_id,
        &extension.profile_id,
    ))
}

/// Store app removal through the shared journaled engine. Rediscovery at
/// execution time plus the identity hash binding mean a changed or vanished
/// package is never mutated; protected, framework, system, and resource
/// packages are refused before any mutation.
fn execute_store_app_removal(package_full_name: &str) -> Result<String, String> {
    let entries = wcleaner_windows::discover_store_apps()
        .map_err(|error| format!("store app inventory unavailable: {error}"))?;
    let matches = entries
        .iter()
        .filter(|entry| entry.package_full_name == package_full_name)
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err("package identity is no longer unique or present; refusing".into());
    }
    let entry = matches[0];
    wcleaner_windows::validate_store_app_removable_with_inventory(entry, &entries)?;
    let target = wcleaner_windows::store_app_cleanup_target(entry);
    execute_single_autoruns_target(
        wcleaner_core::Module::WindowsApps,
        target,
        AccountScope::CurrentUser,
        "desktop-store-app-removal",
        &entry.package_full_name,
        true,
    )
    .map(|_| format!("store app {} removal completed", entry.name))
}

/// Multi-target journaled execution shared by desktop cleanup operations.
/// Same planning, approval, elevated-worker, and recovery pipeline as every
/// other mutation; synchronous - callers keep it off the UI thread.
fn execute_desktop_targets(
    module: wcleaner_core::Module,
    targets: Vec<wcleaner_core::CleanupTarget>,
    account_scope: AccountScope,
    operation_prefix: &str,
    fingerprint_seed: &str,
) -> Result<String, String> {
    if targets.is_empty() {
        return Err("no eligible targets; nothing was executed".to_string());
    }
    let user_sid = wcleaner_windows::current_user_sid()
        .ok_or_else(|| "current user SID unavailable".to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_secs();
    let plan = wcleaner_core::OperationPlan {
        id: format!(
            "{operation_prefix}-{}",
            wcleaner_core::stable_hex_digest(
                format!("{fingerprint_seed}|{now}|{user_sid}").as_bytes()
            )
        ),
        module,
        account_scope: account_scope.clone(),
        scan_intensity: Some(wcleaner_core::ScanIntensity::Safe),
        targets,
        requested_by_sid: user_sid.clone(),
        created_epoch_seconds: now,
    };
    let approval = wcleaner_core::Approval {
        operation_id: plan.id.clone(),
        plan_fingerprint: plan.fingerprint(),
        account_scope,
        granted_by_sid: user_sid,
        expires_epoch_seconds: now + 300,
    };
    let mut executor =
        wcleaner_engine::ElevatedItemExecutor::connect_with_error(&plan, &approval, now)
            .map_err(|error| error.to_string())?;
    let mut store = wcleaner_storage::Store::open(desktop_history_database())
        .map_err(|error| error.to_string())?;
    let report = wcleaner_engine::execute_plan(
        &mut store,
        &plan,
        &approval,
        &mut executor,
        &mut || false,
        now,
    )
    .map_err(|error| error.to_string())?;
    if report.cancelled {
        return Err("operation was cancelled; targets were not mutated".to_string());
    }
    if report.failed_items > 0 {
        return Err(format!(
            "operation completed with {} failed item(s) of {} - unaffected items completed and are journaled for recovery",
            report.failed_items,
            report.completed_items + report.failed_items
        ));
    }
    Ok(format!(
        "{} item(s) cleaned and quarantined with journaled recovery",
        report.completed_items
    ))
}

/// Execute the eligible automatic junk targets captured at scan time. The
/// targets are exactly the scanner-derived automatic set - never widened -
/// and every file is quarantined before deletion through the shared backup
/// pipeline.
fn execute_junk_cleanup(
    targets: Vec<wcleaner_core::CleanupTarget>,
    seed: String,
) -> Result<String, String> {
    execute_desktop_targets(
        wcleaner_core::Module::JunkFiles,
        targets,
        AccountScope::CurrentUser,
        "desktop-junk-cleanup",
        &seed,
    )
}

/// Restore one backup row or its operation remainder through the shared
/// operation-scoped Backup Manager pipeline. Corrupt rows are refused; file
/// rollback restores only missing exact payload entries, and changed current
/// files/registry values become explicit conflicts rather than overwrite
/// targets. Runs unelevated like the CLI: machine-scope targets fail honestly
/// with an access error rather than silently partial-restoring.
fn execute_backup_restore(row: BackupRow) -> Result<String, String> {
    execute_backup_rollback(row, false)
}

fn execute_backup_operation_rollback(row: BackupRow) -> Result<String, String> {
    execute_backup_rollback(row, true)
}

fn execute_backup_rollback(row: BackupRow, operation_remainder: bool) -> Result<String, String> {
    if row.operation_id == "unknown" {
        return Err(format!(
            "backup {} has no verified operation binding; rollback refused",
            row.backup_id
        ));
    }
    let vault = std::env::var_os("WCLEANER_BACKUP_VAULT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::Path::new(r"C:\ProgramData")
                .join("WCleaner")
                .join("BackupVault")
        });
    wcleaner_backup::validate_backup_vault_path(&vault).map_err(|error| error.to_string())?;
    // Verify the backup payload on demand, immediately before the mutation.
    // Startup-time verification was dropped from the inventory load because it
    // hashed every backup in the vault synchronously; verification here is
    // fresher evidence and keeps large vaults from blocking startup.
    let verification = if row.kind == "registry" {
        wcleaner_backup::registry::verify_registry_backup(&vault, &row.backup_id)
            .map(|_| ())
            .map_err(|error| error.to_string())
    } else {
        wcleaner_backup::verify_backup(&vault, &row.backup_id)
            .map(|_| ())
            .map_err(|error| error.to_string())
    };
    if let Err(error) = verification {
        return Err(format!(
            "backup {} is not verified ({}); restore refused",
            row.backup_id, error
        ));
    }
    let database = desktop_history_database();
    if !database.is_file() {
        return Err(format!(
            "operation history database is missing: {}; rollback refused",
            database.display()
        ));
    }
    let mut store = wcleaner_storage::Store::open(&database).map_err(|error| error.to_string())?;
    let selected = (!operation_remainder).then(|| vec![row.backup_id.clone()]);
    let mut registry_io = wcleaner_windows::WindowsRegistryBackupIo::default();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_secs();
    let report = wcleaner_backup::manager::execute_operation_rollback(
        &mut store,
        &vault,
        &row.operation_id,
        selected.as_deref(),
        Some(&wcleaner_windows::WindowsSecurityMetadataIo),
        &mut registry_io,
        now,
    )
    .map_err(|error| error.to_string())?;
    let conflict_count = report.conflicted.len();
    let conflict_detail = report
        .conflicted
        .first()
        .map(|conflict| conflict.conflicts.join("; "))
        .unwrap_or_default();
    let mut message = format!(
        "rollback for operation {}: {} restored, {} already present, {} conflicted, {} unavailable, {} remaining",
        report.operation_id,
        report.restored_backup_ids.len(),
        report.already_restored_backup_ids.len(),
        conflict_count,
        report.skipped_unavailable_backup_ids.len(),
        report.remaining_backup_ids.len()
    );
    if !conflict_detail.is_empty() {
        message.push_str(&format!("; first conflict: {conflict_detail}"));
    }
    if !report.vendor_changes.is_empty() || !report.other_non_reversible_changes.is_empty() {
        message.push_str(
            "; vendor uninstall/package and other non-reversible changes were not rolled back",
        );
    }
    if !report.errors.is_empty() {
        return Err(format!(
            "{message}; stopped after {} backup error(s): {}",
            report.errors.len(),
            report.errors[0].error
        ));
    }
    Ok(message)
}

fn desktop_trace_library_root() -> std::path::PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("."))
        .join("WCleaner")
        .join("TraceLibrary")
}

fn execute_trace_import(path: std::path::PathBuf) -> Result<String, String> {
    let metadata = std::fs::metadata(&path)
        .map_err(|error| format!("trace archive is not readable: {error}"))?;
    if metadata.len() > wcleaner_trace_library::MAX_TRACE_ARCHIVE_BYTES {
        return Err(format!(
            "trace archive exceeds the {} byte schema limit",
            wcleaner_trace_library::MAX_TRACE_ARCHIVE_BYTES
        ));
    }
    let file = std::fs::File::open(&path)
        .map_err(|error| format!("trace archive is not readable: {error}"))?;
    let mut bytes = Vec::new();
    file.take(wcleaner_trace_library::MAX_TRACE_ARCHIVE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("trace archive is not readable: {error}"))?;
    if bytes.len() as u64 > wcleaner_trace_library::MAX_TRACE_ARCHIVE_BYTES {
        return Err(format!(
            "trace archive exceeds the {} byte schema limit",
            wcleaner_trace_library::MAX_TRACE_ARCHIVE_BYTES
        ));
    }
    let library = wcleaner_trace_library::TraceLibrary::new(desktop_trace_library_root());
    let is_zip = path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("zip"));
    let summary = if is_zip {
        library.import_zip_archive(&bytes)
    } else {
        library.import_archive(&bytes)
    }
    .map_err(|error| format!("trace archive rejected: {error}"))?;
    Ok(format!(
        "imported trace log `{}` ({} records; archive treated as data only)",
        summary.log_id, summary.record_count
    ))
}

fn installed_trace_archive_path(log_id: &str) -> std::path::PathBuf {
    desktop_trace_library_root().join(format!(
        "{log_id}.{}",
        wcleaner_trace_library::TRACE_LOG_EXTENSION
    ))
}

fn trace_output_path_identity(path: &std::path::Path) -> String {
    let candidate =
        path.canonicalize()
            .unwrap_or_else(|_| match (path.parent(), path.file_name()) {
                (Some(parent), Some(file_name)) => {
                    let parent = if parent.as_os_str().is_empty() {
                        std::path::Path::new(".")
                    } else {
                        parent
                    };
                    parent
                        .canonicalize()
                        .map(|parent| parent.join(file_name))
                        .unwrap_or_else(|_| path.to_path_buf())
                }
                _ => path.to_path_buf(),
            });
    let text = candidate.display().to_string().replace('/', "\\");
    let without_verbatim = text
        .strip_prefix(r"\\?\")
        .or_else(|| text.strip_prefix(r"\??\"))
        .unwrap_or(&text);
    let normalized = if let Some(unc) = without_verbatim.strip_prefix(r"UNC\") {
        format!(r"\\{unc}")
    } else {
        without_verbatim.to_string()
    };
    normalized.trim_end_matches('\\').to_ascii_lowercase()
}

fn execute_trace_export(
    log_id: String,
    output: std::path::PathBuf,
    kind: TraceExportKind,
) -> Result<String, String> {
    let library_path = installed_trace_archive_path(&log_id);
    if trace_output_path_identity(&output) == trace_output_path_identity(&library_path) {
        return Err(
            "refusing to overwrite the installed trace archive; choose a separate export path"
                .to_string(),
        );
    }
    let library = wcleaner_trace_library::TraceLibrary::new(desktop_trace_library_root());
    let bytes = match kind {
        TraceExportKind::Json => library.export_archive(&log_id),
        TraceExportKind::Zip => library.export_zip_archive(&log_id),
        TraceExportKind::Text => library.export_text(&log_id).map(String::into_bytes),
        TraceExportKind::Html => library.export_html(&log_id).map(String::into_bytes),
    }
    .map_err(|error| format!("trace export failed: {error}"))?;
    std::fs::write(&output, &bytes)
        .map_err(|error| format!("trace export target is not writable: {error}"))?;
    Ok(format!(
        "exported trace log `{log_id}` to {} ({} bytes)",
        output.display(),
        bytes.len()
    ))
}

fn execute_trace_rename(log_id: String, new_name: String) -> Result<String, String> {
    if new_name.trim().is_empty() {
        return Err("trace log name cannot be empty".to_string());
    }
    let library = wcleaner_trace_library::TraceLibrary::new(desktop_trace_library_root());
    let summary = library
        .rename(&log_id, new_name.trim())
        .map_err(|error| format!("trace rename failed: {error}"))?;
    Ok(format!(
        "renamed trace log `{log_id}` to `{}`",
        summary.display_name
    ))
}

fn execute_trace_delete(log_id: String) -> Result<String, String> {
    let library = wcleaner_trace_library::TraceLibrary::new(desktop_trace_library_root());
    let removed = library
        .delete(&log_id)
        .map_err(|error| format!("trace delete failed: {error}"))?;
    if removed {
        Ok(format!(
            "deleted trace log `{log_id}` permanently; no recovery backup is created"
        ))
    } else {
        Err(format!("trace log `{log_id}` was not found"))
    }
}

fn execute_trace_set_icon(log_id: String, icon_path: std::path::PathBuf) -> Result<String, String> {
    let format = match icon_path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| extension.to_ascii_lowercase())
        .as_deref()
    {
        Some("png") => wcleaner_trace_library::TraceIconFormat::Png,
        Some("ico") => wcleaner_trace_library::TraceIconFormat::Ico,
        _ => return Err("trace icons must be .png or .ico files".to_string()),
    };
    let file = std::fs::File::open(&icon_path)
        .map_err(|error| format!("trace icon is not readable: {error}"))?;
    let mut bytes = Vec::new();
    file.take((wcleaner_trace_library::MAX_TRACE_ICON_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("trace icon is not readable: {error}"))?;
    if bytes.len() > wcleaner_trace_library::MAX_TRACE_ICON_BYTES {
        return Err(format!(
            "trace icon exceeds the {} byte schema limit",
            wcleaner_trace_library::MAX_TRACE_ICON_BYTES
        ));
    }
    let library = wcleaner_trace_library::TraceLibrary::new(desktop_trace_library_root());
    library
        .set_icon(&log_id, format, &bytes)
        .map_err(|error| format!("trace icon rejected: {error}"))?;
    Ok(format!("updated icon for trace log `{log_id}`"))
}

fn execute_trace_clear_icon(log_id: String) -> Result<String, String> {
    let library = wcleaner_trace_library::TraceLibrary::new(desktop_trace_library_root());
    library
        .clear_icon(&log_id)
        .map_err(|error| format!("trace icon clear failed: {error}"))?;
    Ok(format!("cleared icon for trace log `{log_id}`"))
}

fn load_trace_detail_lines(log_id: &str) -> Result<Vec<String>, String> {
    let library = wcleaner_trace_library::TraceLibrary::new(desktop_trace_library_root());
    let bytes = library
        .export_archive(log_id)
        .map_err(|error| format!("trace log unavailable: {error}"))?;
    let log = wcleaner_trace_library::decode_trace_log(&bytes)
        .map_err(|error| format!("trace log invalid: {error}"))?;
    let mut lines = vec![
        format!("Log id: {}", log.log_id),
        format!("Display name: {}", log.display_name),
        format!(
            "Product: {} · version: {} · architecture: {:?}",
            log.product_id.as_deref().unwrap_or("unknown"),
            log.version.as_deref().unwrap_or("unknown"),
            log.normalized_trace.architecture
        ),
        format!(
            "Records: {} ({} automatic, {} review, {} blocked)",
            log.normalized_trace.records.len(),
            log.normalized_trace.replay.automatic,
            log.normalized_trace.replay.requires_review,
            log.normalized_trace.replay.blocked
        ),
        "Records are evidence for review/planning only; importing or inspecting never executes them."
            .to_string(),
        String::new(),
    ];
    let maximum_detail_records = 80usize;
    for record in log
        .normalized_trace
        .records
        .iter()
        .take(maximum_detail_records)
    {
        lines.push(format!(
            "#{} {:?} {:?} · ownership {:?} · disposition {:?}{}",
            record.sequence,
            record.operation,
            record.target,
            record.ownership_confidence,
            record.disposition,
            if record.review_reasons.is_empty() {
                String::new()
            } else {
                format!(" · review {:?}", record.review_reasons)
            }
        ));
    }
    if log.normalized_trace.records.len() > maximum_detail_records {
        lines.push(format!(
            "… {} additional record(s) omitted from this preview; export text/HTML for the full data-only report.",
            log.normalized_trace.records.len() - maximum_detail_records
        ));
    }
    Ok(lines)
}

fn bundled_trace_cli_path() -> Result<std::path::PathBuf, String> {
    let executable = std::env::current_exe()
        .map_err(|error| format!("desktop executable path unavailable: {error}"))?;
    let Some(directory) = executable.parent() else {
        return Err("desktop executable has no installation directory".to_string());
    };
    for name in ["wcleaner-cli.exe", "wcleaner-cli"] {
        let candidate = directory.join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(format!(
        "wcleaner-cli is not installed beside the desktop app in {}",
        directory.display()
    ))
}

fn trace_cli_command(program: &std::path::Path) -> std::process::Command {
    let mut command = std::process::Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

fn trace_cli_error_detail(stderr: &[u8], status: std::process::ExitStatus) -> String {
    let detail = serde_json::from_slice::<serde_json::Value>(stderr)
        .ok()
        .and_then(|payload| {
            payload
                .get("error")
                .and_then(|error| error.get("message"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        })
        .filter(|message| !message.trim().is_empty())
        .unwrap_or_else(|| String::from_utf8_lossy(stderr).trim().to_string());
    if detail.is_empty() {
        format!("wcleaner-cli exited with {status}")
    } else {
        format!("wcleaner-cli exited with {status}: {detail}")
    }
}

fn run_trace_cli(arguments: &[std::ffi::OsString]) -> Result<Vec<u8>, String> {
    let program = bundled_trace_cli_path()?;
    let output = trace_cli_command(&program)
        .args(arguments)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|error| format!("failed to start wcleaner-cli: {error}"))?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(trace_cli_error_detail(&output.stderr, output.status))
    }
}

fn run_trace_cli_cancellable(
    arguments: &[std::ffi::OsString],
    cancellation: Option<(Arc<AtomicBool>, Vec<std::ffi::OsString>, std::path::PathBuf)>,
) -> Result<Vec<u8>, String> {
    let program = bundled_trace_cli_path()?;
    let child = trace_cli_command(&program)
        .args(arguments)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|error| format!("failed to start wcleaner-cli: {error}"))?;
    let (completion_sender, completion_receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = completion_sender.send(child.wait_with_output());
    });
    let mut cancellation_delivered = false;
    let mut last_cancel_attempt = None::<std::time::Instant>;
    loop {
        match completion_receiver.try_recv() {
            Ok(Ok(output)) => {
                if output.status.success() {
                    return Ok(output.stdout);
                }
                return Err(trace_cli_error_detail(&output.stderr, output.status));
            }
            Ok(Err(error)) => {
                return Err(format!("failed to read wcleaner-cli output: {error}"));
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                if let Some((token, cancel_arguments, control_path)) = &cancellation
                    && !cancellation_delivered
                    && token.load(Ordering::Acquire)
                {
                    if control_path.exists() {
                        cancellation_delivered = true;
                    } else if last_cancel_attempt
                        .is_none_or(|instant| instant.elapsed() >= Duration::from_millis(500))
                    {
                        last_cancel_attempt = Some(std::time::Instant::now());
                        if let Ok(output) = trace_cli_command(&program)
                            .args(cancel_arguments)
                            .stdin(std::process::Stdio::null())
                            .output()
                        {
                            cancellation_delivered =
                                output.status.success() || control_path.exists();
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                return Err("wcleaner-cli output reader stopped unexpectedly".to_string());
            }
        }
    }
}

fn execute_trace_monitor(
    installer_input: String,
    artifact_root: std::path::PathBuf,
    cancel_requested: Option<Arc<AtomicBool>>,
) -> Result<String, String> {
    let installer_text = installer_input.trim().trim_matches('"');
    if installer_text.is_empty() {
        return Err("choose an installer before starting monitored capture".to_string());
    }
    let installer_path = std::path::PathBuf::from(installer_text);
    if !installer_path.is_file() {
        return Err(format!(
            "installer does not exist or is not a file: {}",
            installer_path.display()
        ));
    }
    std::fs::create_dir_all(&artifact_root)
        .map_err(|error| format!("capture artifact directory is not writable: {error}"))?;
    let arguments = vec![
        std::ffi::OsString::from("trace"),
        std::ffi::OsString::from("monitor-installer"),
        std::ffi::OsString::from("--artifact-root"),
        artifact_root.clone().into_os_string(),
        std::ffi::OsString::from("--installer"),
        installer_path.clone().into_os_string(),
    ];
    let cancel_arguments = vec![
        std::ffi::OsString::from("trace"),
        std::ffi::OsString::from("cancel-capture"),
        std::ffi::OsString::from("--artifact-root"),
        artifact_root.clone().into_os_string(),
    ];
    let cancellation_token = cancel_requested.clone();
    let cancellation = cancel_requested.map(|token| {
        (
            token,
            cancel_arguments,
            artifact_root.join(wcleaner_capture::CAPTURE_CONTROL_FILE_NAME),
        )
    });
    let stdout = run_trace_cli_cancellable(&arguments, cancellation).map_err(|error| {
        format!(
            "monitored capture did not complete successfully and is not reported as a successful trace. {error}; inspect the trace library before retrying; partial artifacts may remain at {}",
            artifact_root.display()
        )
    })?;
    if cancellation_token.is_some_and(|token| token.load(Ordering::Acquire)) {
        return Err(format!(
            "cancellation was requested for the monitored capture; it is not reported as successful even if capture completed before the request was observed. Inspect the trace library before retrying; partial artifacts may remain at {}",
            artifact_root.display()
        ));
    }
    let payload: serde_json::Value = serde_json::from_slice(&stdout)
        .map_err(|error| format!("wcleaner-cli returned malformed capture output: {error}"))?;
    let log_id = payload
        .get("installed_log_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown");
    let records = payload
        .get("record_count")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_default();
    let review = payload
        .get("review_records")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_default();
    let blocked = payload
        .get("blocked_records")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_default();
    Ok(format!(
        "monitored installation captured as `{log_id}` ({records} records; {review} review, {blocked} blocked); inspect and review before uninstall"
    ))
}

fn execute_trace_cancel(artifact_root: std::path::PathBuf) -> Result<String, String> {
    let arguments = vec![
        std::ffi::OsString::from("trace"),
        std::ffi::OsString::from("cancel-capture"),
        std::ffi::OsString::from("--artifact-root"),
        artifact_root.clone().into_os_string(),
    ];
    run_trace_cli(&arguments)?;
    Ok(format!(
        "cancellation requested for the monitored capture; artifacts at {} will not be reported as a successful trace",
        artifact_root.display()
    ))
}

fn new_trace_monitor_artifact_root() -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    std::env::temp_dir().join(format!("wc-monitor-{}-{nanos}", std::process::id()))
}

fn spawn_trace_library_operation(
    exec: &Rc<DesktopExec>,
    in_progress: String,
    operation: impl FnOnce() -> Result<String, String> + Send + 'static,
) {
    spawn_desktop_operation(exec, in_progress, operation, |_| {});
}

fn trace_action_button(label: String, disabled: bool, action: impl FnMut() + 'static) -> View {
    button()
        .px(8.)
        .py(4.)
        .disabled(disabled)
        .child(text(label).text_size(scaled_font(12.)))
        .on_click(action)
}

fn spawn_trace_import_dialog(exec: Rc<DesktopExec>, trace: TraceUi) {
    let dialogs = trace.dialogs.clone();
    trace.tasks.spawn(async move {
        match dialogs
            .open_file(
                zgx_desktop::FileDialogOptions::new("Import trace archive").filter(
                    zgx_desktop::FileFilter::new("WCleaner trace archives", ["json", "zip"]),
                ),
            )
            .await
        {
            Ok(Some(path)) => {
                spawn_trace_library_operation(
                    &exec,
                    format!("Importing trace archive {}...", path.display()),
                    move || execute_trace_import(path),
                );
            }
            Ok(None) => {}
            Err(error) => {
                exec.status
                    .set(format!("trace archive dialog unavailable: {error}"));
            }
        }
    });
}

fn spawn_trace_export_dialog(
    exec: Rc<DesktopExec>,
    trace: TraceUi,
    log_id: String,
    kind: TraceExportKind,
) {
    let dialogs = trace.dialogs.clone();
    let extension = match kind {
        TraceExportKind::Json => "json",
        TraceExportKind::Zip => "zip",
        TraceExportKind::Text => "txt",
        TraceExportKind::Html => "html",
    };
    let file_name = kind.suggested_file_name(&log_id);
    trace.tasks.spawn(async move {
        match dialogs
            .save_file(
                zgx_desktop::FileDialogOptions::new("Export trace log")
                    .file_name(file_name)
                    .filter(zgx_desktop::FileFilter::new(
                        "Selected export format",
                        [extension],
                    )),
            )
            .await
        {
            Ok(Some(path)) => {
                let progress = format!("Exporting trace log `{log_id}`...");
                spawn_trace_library_operation(&exec, progress, move || {
                    execute_trace_export(log_id, path, kind)
                });
            }
            Ok(None) => {}
            Err(error) => {
                exec.status
                    .set(format!("trace export dialog unavailable: {error}"));
            }
        }
    });
}

fn spawn_trace_icon_dialog(exec: Rc<DesktopExec>, trace: TraceUi, log_id: String) {
    let dialogs = trace.dialogs.clone();
    trace.tasks.spawn(async move {
        match dialogs
            .open_file(
                zgx_desktop::FileDialogOptions::new("Choose trace log icon").filter(
                    zgx_desktop::FileFilter::new("PNG or ICO images", ["png", "ico"]),
                ),
            )
            .await
        {
            Ok(Some(path)) => {
                let progress = format!("Updating icon for trace log `{log_id}`...");
                spawn_trace_library_operation(&exec, progress, move || {
                    execute_trace_set_icon(log_id, path)
                });
            }
            Ok(None) => {}
            Err(error) => {
                exec.status
                    .set(format!("trace icon dialog unavailable: {error}"));
            }
        }
    });
}

fn spawn_trace_installer_dialog(exec: Rc<DesktopExec>, trace: TraceUi) {
    let dialogs = trace.dialogs.clone();
    let monitor_path = trace.monitor_path.clone();
    trace.tasks.spawn(async move {
        match dialogs
            .open_file(
                zgx_desktop::FileDialogOptions::new("Choose installer to monitor").filter(
                    zgx_desktop::FileFilter::new("Executable installers", ["exe"]),
                ),
            )
            .await
        {
            Ok(Some(path)) => {
                monitor_path.set(path.display().to_string());
            }
            Ok(None) => {}
            Err(error) => {
                exec.status
                    .set(format!("installer dialog unavailable: {error}"));
            }
        }
    });
}

fn clear_trace_detail_if(trace: &TraceUi, log_id: &str) {
    let mut state = trace.detail_state.lock().unwrap();
    if state.log_id.as_deref() != Some(log_id) {
        return;
    }
    state.generation = state.generation.wrapping_add(1);
    state.log_id = None;
    state.loading = false;
    state.lines.clear();
    state.error = None;
    drop(state);
    trace.detail_revision.update(|revision| *revision += 1);
}

fn spawn_trace_detail_load(exec: &DesktopExec, trace: &TraceUi, log_id: String) {
    let generation = {
        let mut state = trace.detail_state.lock().unwrap();
        state.generation = state.generation.wrapping_add(1);
        state.log_id = Some(log_id.clone());
        state.loading = true;
        state.lines.clear();
        state.error = None;
        state.generation
    };
    trace.detail_scroll.set(0.);
    trace.detail_revision.update(|revision| *revision += 1);
    let worker_log_id = log_id.clone();
    match exec
        .pool
        .spawn(move || load_trace_detail_lines(&worker_log_id))
    {
        Ok(job) => {
            let trace = trace.clone();
            trace.tasks.spawn(async move {
                let outcome = job.await;
                let mut state = trace.detail_state.lock().unwrap();
                if state.generation != generation {
                    return;
                }
                state.loading = false;
                match outcome {
                    Ok(Ok(lines)) => {
                        state.lines = lines;
                        state.error = None;
                    }
                    Ok(Err(error)) => {
                        state.lines.clear();
                        state.error = Some(error);
                    }
                    Err(error) => {
                        state.lines.clear();
                        state.error = Some(format!("trace detail task failed: {error}"));
                    }
                }
                drop(state);
                trace.detail_revision.update(|revision| *revision += 1);
            });
        }
        Err(error) => {
            let mut state = trace.detail_state.lock().unwrap();
            state.loading = false;
            state.error = Some(format!("trace detail could not be queued: {error}"));
            drop(state);
            trace.detail_revision.update(|revision| *revision += 1);
        }
    }
}

fn spawn_trace_monitor_operation(exec: &Rc<DesktopExec>, trace: &TraceUi, installer: String) {
    if exec.running.with_untracked(|running| *running) {
        let language = wcleaner_core::settings::load_settings().language;
        exec.status.set(wcleaner_core::resources::tr(
            &language,
            "status.another-op-running",
        ));
        return;
    }
    if trace.monitor_artifact.lock().unwrap().is_some() {
        exec.status
            .set("a monitored installation capture is already running".to_string());
        return;
    }
    let artifact_root = new_trace_monitor_artifact_root();
    *trace.monitor_artifact.lock().unwrap() = Some(artifact_root.clone());
    trace.monitor_revision.update(|revision| *revision += 1);
    exec.running.set(true);
    exec.status.set(format!(
        "monitored installation capture running; artifacts are in {}",
        artifact_root.display()
    ));
    let generation = Arc::new(AtomicBool::new(false));
    *exec.cancel_state.borrow_mut() = Some(generation.clone());
    let worker_cancel = generation.clone();
    let worker_artifact = artifact_root.clone();
    let job = exec
        .pool
        .spawn(move || execute_trace_monitor(installer, worker_artifact, Some(worker_cancel)));
    match job {
        Ok(job) => {
            let exec = exec.clone();
            let trace = trace.clone();
            let completion_generation = generation.clone();
            let completion_artifact = artifact_root.clone();
            trace.tasks.spawn(async move {
                let outcome = job.await;
                {
                    let mut active = trace.monitor_artifact.lock().unwrap();
                    if active.as_ref() == Some(&completion_artifact) {
                        active.take();
                    }
                }
                trace.monitor_revision.update(|revision| *revision += 1);
                let is_current = exec
                    .cancel_state
                    .borrow()
                    .as_ref()
                    .is_some_and(|active| Arc::ptr_eq(active, &completion_generation));
                if !is_current {
                    return;
                }
                exec.cancel_state.borrow_mut().take();
                let operation_completion_status = match outcome {
                    Ok(Ok(message)) => {
                        exec.status.set(message.clone());
                        message
                    }
                    Ok(Err(error)) => {
                        exec.status.set(error.clone());
                        error
                    }
                    Err(error) => {
                        let message = format!("monitored capture task failed: {error}");
                        exec.status.set(message.clone());
                        message
                    }
                };
                exec.running.set(false);
                start_desktop_inventory_load_with_operation_status(
                    &exec.pool,
                    &exec.tasks,
                    exec.data.clone(),
                    exec.status.clone(),
                    exec.running.clone(),
                    exec.inventory_view.clone(),
                    exec.cancel_state.clone(),
                    Some(operation_completion_status),
                );
            });
        }
        Err(error) => {
            exec.cancel_state.borrow_mut().take();
            exec.running.set(false);
            {
                let mut active = trace.monitor_artifact.lock().unwrap();
                if active.as_ref() == Some(&artifact_root) {
                    active.take();
                }
            }
            trace.monitor_revision.update(|revision| *revision += 1);
            exec.status
                .set(format!("monitored capture could not be queued: {error}"));
        }
    }
}

fn spawn_trace_cancel_operation(
    exec: &Rc<DesktopExec>,
    trace: &TraceUi,
    artifact_root: std::path::PathBuf,
) {
    if let Some(token) = exec.cancel_state.borrow().as_ref() {
        token.store(true, Ordering::Release);
    }
    exec.status.set(format!(
        "requesting cancellation for monitored capture at {}...",
        artifact_root.display()
    ));
    match exec.pool.spawn(move || execute_trace_cancel(artifact_root)) {
        Ok(job) => {
            let exec = exec.clone();
            trace.tasks.spawn(async move {
                match job.await {
                    Ok(Ok(message)) => {
                        exec.status.set(message);
                    }
                    Ok(Err(error)) => {
                        exec.status.set(error);
                    }
                    Err(error) => {
                        exec.status
                            .set(format!("capture cancellation task failed: {error}"));
                    }
                }
            });
        }
        Err(error) => {
            exec.status
                .set(format!("capture cancellation could not be queued: {error}"));
        }
    }
}

fn trace_detail_panel(palette: ShellPalette, trace: &TraceUi) -> View {
    let (log_id, loading, lines, error) = {
        let state = trace.detail_state.lock().unwrap();
        (
            state.log_id.clone(),
            state.loading,
            state.lines.clone(),
            state.error.clone(),
        )
    };
    let Some(log_id) = log_id else {
        return column().w_full();
    };
    let mut panel = column()
        .w_full()
        .p(8.)
        .gap(4.)
        .bg(rgb(palette.card_bg))
        .child(
            text(format!("Trace log detail: {log_id}"))
                .text_size(scaled_font(15.))
                .text_color(rgb(0xf4f7fa)),
        );
    if loading {
        panel = panel.child(
            text("loading validated trace detail...")
                .text_size(scaled_font(12.))
                .text_color(rgb(0xf4f7fa)),
        );
    }
    if let Some(error) = error {
        panel = panel.child(
            text(format!("trace detail unavailable: {error}"))
                .text_size(scaled_font(12.))
                .text_color(rgb(0xf4f7fa)),
        );
    }
    if !lines.is_empty() {
        let mut detail_lines = column().w_full().gap(4.);
        for line in lines {
            detail_lines = detail_lines.child(
                text(line)
                    .text_size(scaled_font(11.))
                    .text_color(rgb(0xf4f7fa)),
            );
        }
        panel = panel.child(
            scroll(trace.detail_scroll.clone())
                .w_full()
                .h(260.)
                .scrollbar(true)
                .child(detail_lines),
        );
    }
    panel
}

fn trace_management_panel(
    palette: ShellPalette,
    exec: Option<Rc<DesktopExec>>,
    trace: Option<TraceUi>,
    language: &str,
) -> View {
    let mut panel = column()
        .w_full()
        .p(8.)
        .gap(6.)
        .bg(rgb(palette.card_bg))
        .child(
            text(tr(language, "trace.monitor-title"))
                .text_size(scaled_font(16.))
                .text_color(rgb(0xf4f7fa)),
        );
    let Some((exec, trace)) = exec.zip(trace) else {
        return panel.child(
            text("trace operations unavailable because the background worker is offline")
                .text_size(scaled_font(12.))
                .text_color(rgb(0xf4f7fa)),
        );
    };
    let monitor_active = trace.monitor_artifact.lock().unwrap().is_some();
    let browse_exec = exec.clone();
    let browse_trace = trace.clone();
    let start_exec = exec.clone();
    let start_trace = trace.clone();
    let cancel_exec = exec.clone();
    let cancel_trace = trace.clone();
    let import_exec = exec.clone();
    let import_trace = trace.clone();
    panel = panel
        .child(
            row()
                .gap(6.)
                .flex_wrap()
                .items_center()
                .child(
                    text_input(
                        tr(language, "trace.installer-placeholder"),
                        trace.monitor_path.clone(),
                    )
                    .w(390.),
                )
                .child(trace_action_button(
                    tr(language, "trace.browse-installer"),
                    false,
                    move || spawn_trace_installer_dialog(browse_exec.clone(), browse_trace.clone()),
                ))
                .child(trace_action_button(
                    tr(language, "trace.start-monitor"),
                    monitor_active,
                    move || {
                        let installer = start_trace
                            .monitor_path
                            .with_untracked(|value| value.clone());
                        spawn_trace_monitor_operation(&start_exec, &start_trace, installer);
                    },
                ))
                .child(trace_action_button(
                    tr(language, "trace.cancel-monitor"),
                    !monitor_active,
                    move || {
                        let artifact = cancel_trace.monitor_artifact.lock().unwrap().clone();
                        if let Some(artifact) = artifact {
                            spawn_trace_cancel_operation(&cancel_exec, &cancel_trace, artifact);
                        }
                    },
                ))
                .child(trace_action_button(
                    tr(language, "trace.import-archive"),
                    false,
                    move || spawn_trace_import_dialog(import_exec.clone(), import_trace.clone()),
                )),
        )
        .child(
            row()
                .gap(6.)
                .flex_wrap()
                .items_center()
                .child(
                    text_input(
                        tr(language, "trace.rename-placeholder"),
                        trace.rename_input.clone(),
                    )
                    .w(300.),
                )
                .child(
                    text(tr(language, "trace.rename-note"))
                        .text_size(scaled_font(12.))
                        .text_color(rgb(0xf4f7fa)),
                ),
        )
        .child(
            text(tr(language, "trace.monitor-note"))
                .text_size(scaled_font(12.))
                .text_color(rgb(0xf4f7fa)),
        );
    panel
}

/// Execute the traced uninstall for one library log through the exact shared
/// planning pipeline as the CLI: decode the validated archive, plan in
/// complete mode, refuse wholesale on blocked/unresolvable records, reconcile
/// against live state (post-install modifications and untraced directory
/// contents become review-only), then run the journaled engine. Deepest-first
/// ordering removes children before their parent directories.
fn execute_traced_uninstall_log(log_id: String) -> Result<String, String> {
    let root = desktop_trace_library_root();
    let library = wcleaner_trace_library::TraceLibrary::new(&root);
    let bytes = library
        .export_archive(&log_id)
        .map_err(|error| format!("trace log unavailable: {error}"))?;
    let log = wcleaner_trace_library::decode_trace_log(&bytes)
        .map_err(|error| format!("trace log invalid: {error}"))?;
    let plan = wcleaner_engine::traced::plan_traced_uninstall(&log, "complete", &[]);
    if !plan.unresolvable_records.is_empty() || !plan.blocked_records.is_empty() {
        return Err(format!(
            "trace log has {} blocked and {} unresolvable record(s); execution refused rather than guessing",
            plan.blocked_records.len(),
            plan.unresolvable_records.len()
        ));
    }
    let (mut targets, review_records) = wcleaner_engine::traced::reconcile_traced_targets(
        &plan.deletion_targets,
        &plan.automatic_records,
    );
    wcleaner_engine::traced::sort_traced_targets_deepest_first(&mut targets);
    let target_count = targets.len();
    let outcome = execute_desktop_targets(
        wcleaner_core::Module::TracedPrograms,
        targets,
        AccountScope::CurrentUser,
        "desktop-traced-uninstall",
        &log_id,
    )?;
    Ok(format!(
        "{outcome}; {} record(s) remain review-only (post-install modifications or untraced contents are never auto-deleted)",
        review_records.len() + plan.review_records.len()
    ))
    .map(|text| format!("{text} across {target_count} target(s)"))
}

/// Execute one browser privacy category cleanup through the shared planner
/// and journaled pipeline. Firefox history is row-level inside the worker
/// (bookmarks preserved); everything is backed up before mutation.
fn execute_browser_privacy_cleanup(
    browser: String,
    profile_id: String,
    category: String,
) -> Result<String, String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_secs();
    let (plan, _preview) = wcleaner_engine::browser::plan_browser_category_cleanup(
        &browser,
        &profile_id,
        &category,
        "desktop-browser-clean",
        now,
    )?;
    let approval = wcleaner_core::Approval {
        operation_id: plan.id.clone(),
        plan_fingerprint: plan.fingerprint(),
        account_scope: plan.account_scope.clone(),
        granted_by_sid: plan.requested_by_sid.clone(),
        expires_epoch_seconds: now + 300,
    };
    let mut executor =
        wcleaner_engine::ElevatedItemExecutor::connect_with_error(&plan, &approval, now)
            .map_err(|error| error.to_string())?;
    let mut store = wcleaner_storage::Store::open(desktop_history_database())
        .map_err(|error| error.to_string())?;
    let report = wcleaner_engine::execute_plan(
        &mut store,
        &plan,
        &approval,
        &mut executor,
        &mut || false,
        now,
    )
    .map_err(|error| error.to_string())?;
    if report.failed_items > 0 {
        return Err("cleanup completed with failed item(s); see operation history".to_string());
    }
    Ok(format!(
        "{category} cleaned for {browser} profile {profile_id}; recoverable backup journaled"
    ))
}

/// Execute a hunter-targeted vendor uninstall: the window identity is
/// re-enumerated live at execution time and must still bind the clicked pid
/// to exactly one inventory entry; a closed, ambiguous, or retargeted window
/// refuses rather than guessing. Execution then reuses the exact vendor
/// uninstall pipeline as Programs rows.
fn execute_hunter_uninstall(pid: u32) -> Result<String, String> {
    let entries =
        wcleaner_windows::discover_desktop_installs().map_err(|error| error.to_string())?;
    let windows = wcleaner_windows::enumerate_hunter_window_identities(&entries);
    let (stable_id, _) = wcleaner_engine::hunter::resolve_hunter_stable_id(&windows, pid, None)?;
    let matches = entries
        .iter()
        .filter(|entry| entry.stable_id == stable_id)
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err(format!(
            "stable install ID must resolve to exactly one entry, found {}",
            matches.len()
        ));
    }
    let entry = matches[0].clone();
    execute_vendor_uninstall_entry(&entry)
}

thread_local! {
    static FONT_SCALE: std::cell::Cell<f64> = const { std::cell::Cell::new(1.0) };
}

/// Scale a base font size by the validated UI settings factor. The factor is
/// set once on the UI thread at startup and never mutated afterwards, so view
/// closures can read it freely.
fn scaled_font(base: f64) -> f32 {
    FONT_SCALE.with(|scale| (base * scale.get()) as f32)
}

fn set_font_scale(factor: f64) {
    FONT_SCALE.with(|scale| scale.set(factor));
}

/// Shell chrome palette (content background, navigation background,
/// navigation text, card background) driven by the validated UI settings.
/// High contrast uses pure black/white with maximum luminance separation.
#[derive(Clone, Copy)]
struct ShellPalette {
    content_bg: u32,

    nav_bg: u32,

    nav_text: u32,

    card_bg: u32,
}

/// The OS light/dark application preference from the Windows personalization
/// key. Absent or unreadable values mean light, matching the shell default.
fn system_prefers_dark() -> bool {
    wcleaner_windows::system_prefers_dark_theme()
}

/// Resolve the configured theme against a live system light/dark preference
/// so OS theme changes retheme the shell without a restart when the user
/// follows the system.
fn resolve_live_theme(
    theme: wcleaner_core::settings::Theme,
    system_dark: bool,
) -> wcleaner_core::settings::Theme {
    match theme {
        wcleaner_core::settings::Theme::System => {
            if system_dark {
                wcleaner_core::settings::Theme::Dark
            } else {
                wcleaner_core::settings::Theme::Light
            }
        }
        other => other,
    }
}

fn palette_for(theme: wcleaner_core::settings::Theme) -> ShellPalette {
    let theme = match theme {
        wcleaner_core::settings::Theme::System => {
            if system_prefers_dark() {
                wcleaner_core::settings::Theme::Dark
            } else {
                wcleaner_core::settings::Theme::Light
            }
        }
        other => other,
    };
    match theme {
        wcleaner_core::settings::Theme::Light => ShellPalette {
            content_bg: 0xf4f6f8,
            nav_bg: 0x101820,
            nav_text: 0xf4f7fa,
            card_bg: 0x1b2733,
        },
        wcleaner_core::settings::Theme::Dark => ShellPalette {
            content_bg: 0x202a3c,
            nav_bg: 0x151c2b,
            nav_text: 0xe8edf2,
            card_bg: 0x243148,
        },
        wcleaner_core::settings::Theme::HighContrast => ShellPalette {
            content_bg: 0xffffff,
            nav_bg: 0x000000,
            nav_text: 0xffffff,
            card_bg: 0x000000,
        },
        // System is resolved to a concrete variant above; this arm only
        // exists so the match stays exhaustive if resolution ever changes.
        wcleaner_core::settings::Theme::System => {
            unreachable!("system theme is resolved before palette selection")
        }
    }
}

fn desktop_module_from_id(id: &str) -> DesktopModule {
    match id {
        "hunter" => DesktopModule::Hunter,
        "autoruns" => DesktopModule::Autoruns,
        "windows-apps" => DesktopModule::WindowsApps,
        "browser-extensions" => DesktopModule::BrowserExtensions,
        "browser-cleaner" => DesktopModule::BrowserCleaner,
        "junk-files" => DesktopModule::JunkFiles,
        "backups" => DesktopModule::Backups,
        "trace-logs" => DesktopModule::TraceLogs,
        "windows-tools" => DesktopModule::Tools,
        "history" => DesktopModule::OperationHistory,
        // Not a valid persisted start module (the schema excludes it) but the
        // validation-hook override uses it to open the settings surface.
        "settings" => DesktopModule::Settings,
        _ => DesktopModule::Programs,
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Renderer policy: zgx's auto selection falls back to the software
    // raster presenter whenever no hardware adapter exists, and the raster
    // presenter does not composite at all on the software-adapter display
    // stacks validated so far (the window stays transparent to what is
    // behind it), while the GPU path presents correctly even through the
    // CPU/Dx12 Microsoft Basic Render Driver. Prefer the GPU path unless
    // the operator overrides it; an explicit ZGX_RENDERER always wins.
    if std::env::var_os("ZGX_RENDERER").is_none() {
        unsafe { std::env::set_var("ZGX_RENDERER", "gpu") };
    }
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    if std::env::args().any(|arg| arg == "--picker") {
        let compact = wcleaner_core::settings::load_settings().picker_compact;
        Application::new()
            .window(WindowOptions {
                title: "WCleaner Picker".into(),
                width: if compact { 240. } else { 300. },
                height: if compact { 270. } else { 330. },
                decorations: true,
                level: zgx_desktop::WindowLevel::AlwaysOnTop,
                ..Default::default()
            })
            .run(move |cx| {
                // zgx has no tray API, so the narrow Windows adapter owns the
                // notification-area icon for the lifetime of exactly this
                // picker window. Clicking it restores the picker; Escape still
                // closes without selecting a target. Startup failure is logged
                // as validation evidence but never disables the picker itself.
                match wcleaner_windows::PickerTrayReturn::start() {
                    Ok(tray_return) => {
                        picker::append_picker_log(serde_json::json!({
                            "action": "tray_return_ready",
                            "owner_hwnd": tray_return.owner_hwnd_for_validation(),
                            "icon_id": tray_return.icon_id_for_validation(),
                            // Keep the standard resolution fields present on
                            // lifecycle entries too: validation harnesses scan
                            // the whole JSONL log without schema-dependent
                            // filtering.
                            "resolution": "tray_return",
                            "target_kind": Option::<String>::None,
                            "title": Option::<String>::None,
                            "process_path": Option::<String>::None,
                            "matched": Option::<String>::None,
                            "ambiguous": false,
                        }));
                        cx.on_closed(move || drop(tray_return));
                    }
                    Err(error) => {
                        picker::append_picker_log(serde_json::json!({
                            "action": "tray_return_unavailable",
                            "detail": error,
                            "resolution": "tray_return",
                            "target_kind": Option::<String>::None,
                            "title": Option::<String>::None,
                            "process_path": Option::<String>::None,
                            "matched": Option::<String>::None,
                            "ambiguous": false,
                        }));
                    }
                }
                cx.render(picker::picker_component(cx.window.clone()));
            })?;
        return Ok(());
    }

    Application::new()
        .window(WindowOptions {
            title: "WCleaner".into(),

            width: 1120.,

            height: 720.,

            ..Default::default()
        })
        .run(move |cx| {
            let smoke = std::env::args().any(|arg| arg == "--smoke-test");

            let offset = cx.ui.signal(0.);
            let tools_offset = cx.ui.signal(0.);

            let ui_settings = wcleaner_core::settings::load_settings();
            let hidden_modules: Rc<Vec<String>> = Rc::new(ui_settings.hidden_modules.clone());
            set_font_scale(ui_settings.font_scale);
            let palette = palette_for(ui_settings.theme);
            let theme_signal = cx.ui.signal(ui_settings.theme);
            // Live OS light/dark tracking: a background thread watches the
            // personalization key; a UI poller applies changes to the signal
            // so reactive palette closures re-resolve while following system.
            let system_dark_signal = cx.ui.signal(system_prefers_dark());
            {
                let dark_atomic = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(
                    system_prefers_dark(),
                ));
                let dirty = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let watch_dark = dark_atomic.clone();
                let watch_dirty = dirty.clone();
                std::thread::spawn(move || {
                    wcleaner_windows::watch_system_theme_changes(watch_dark, watch_dirty)
                });
                let poll_signal = system_dark_signal.clone();
                cx.tasks.spawn(async move {
                    loop {
                        zgx::timer::sleep(std::time::Duration::from_millis(500)).await;
                        if dirty.swap(false, std::sync::atomic::Ordering::Acquire) {
                            let value = dark_atomic.load(std::sync::atomic::Ordering::Acquire);
                            poll_signal.set(value);
                        }
                    }
                });
            }
            // zgx's built-in default theme is dark-oriented, but the shell
            // paints light surfaces for the light and high-contrast themes:
            // unless the zgx theme follows the app theme, body text keeps the
            // dark theme's light glyph colour on a light background and is
            // nearly invisible. Apply the matching built-in at startup and
            // follow later theme changes (settings edits and, for System,
            // OS light/dark flips) through a poller.
            fn zgx_theme_name(theme: wcleaner_core::settings::Theme) -> &'static str {
                match theme {
                    wcleaner_core::settings::Theme::Dark => zgx::theme::DARK,
                    _ => zgx::theme::LIGHT,
                }
            }
            fn resolve_app_theme(
                theme: wcleaner_core::settings::Theme,
                system_dark: bool,
            ) -> wcleaner_core::settings::Theme {
                match theme {
                    wcleaner_core::settings::Theme::System => {
                        if system_dark {
                            wcleaner_core::settings::Theme::Dark
                        } else {
                            wcleaner_core::settings::Theme::Light
                        }
                    }
                    other => other,
                }
            }
            let _ = cx
                .ui
                .theme()
                .set(zgx_theme_name(resolve_app_theme(ui_settings.theme, system_prefers_dark())));
            {
                let theme_watch = theme_signal.clone();
                let dark_watch = system_dark_signal.clone();
                let themes = cx.ui.theme().clone();
                cx.tasks.spawn(async move {
                    let mut applied = String::new();
                    loop {
                        zgx::timer::sleep(std::time::Duration::from_millis(500)).await;
                        let resolved = resolve_app_theme(theme_watch.get(), dark_watch.get());
                        let name = zgx_theme_name(resolved);
                        if name != applied && themes.set(name).is_ok() {
                            applied = name.to_string();
                        }
                    }
                });
            }
            let language: Rc<str> = Rc::from(ui_settings.language.as_str());
            // The picker's in-app search jump launches the shell with the
            // resolved product name pre-filled in the programs module.
            let search_seed = std::env::args()
                .skip_while(|arg| arg != "--programs-search")
                .nth(1);
            let autoruns_seed = std::env::args()
                .skip_while(|arg| arg != "--autoruns-search")
                .nth(1);
            // Validation hook: WCDESKTOP_START_MODULE overrides the start
            // module so harnesses can open surfaces that have no keyboard
            // shortcut (settings is beyond the ctrl+digit range).
            let start_module_override = std::env::var("WCDESKTOP_START_MODULE").ok();
            let initial_module = match start_module_override.as_deref() {
                Some(id) => desktop_module_from_id(id),
                None => desktop_module_from_id(&ui_settings.start_module),
            };
            let initial_module = if search_seed.is_some() {
                DesktopModule::Programs
            } else if autoruns_seed.is_some() {
                DesktopModule::Autoruns
            } else {
                initial_module
            };
            let module = cx.ui.signal(initial_module);
            let help_open = cx.ui.signal(false);
            let help_scroll = cx.ui.signal(0.);
            let help_open_key = help_open.clone();
            let help_open_panel = help_open.clone();
            let help_scroll_panel = help_scroll.clone();

            let query = cx.ui.signal(
                search_seed
                    .clone()
                    .or(autoruns_seed.clone())
                    .unwrap_or_default(),
            );

            let desktop_data = cx.ui.signal(DesktopData::empty());

            let update_notice = wcleaner_core::update::update_recovery_notice(
                &wcleaner_core::update::update_journal_path_for(&std::path::PathBuf::from(
                    std::env::var_os("LOCALAPPDATA")
                        .map(|v| v.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                )),
            );
            let startup_text = match &update_notice {
                Some(wcleaner_core::update::UpdateRecoveryNotice::InterruptedUpgrade { version }) => {
                    format!(
                        "An interrupted upgrade to {version} was detected. Run `wcleaner-cli update recover --restore --confirm` to restore the previous installation."
                    )
                }
                Some(wcleaner_core::update::UpdateRecoveryNotice::RestartPending { boot_scheduled, .. }) => {
                    let key = if *boot_scheduled {
                        "status.update-rollback-boot"
                    } else {
                        "status.update-rollback-manual"
                    };
                    wcleaner_core::resources::tr(
                        &wcleaner_core::settings::load_settings().language,
                        key,
                    )
                }
                None => wcleaner_core::resources::tr(
                    &wcleaner_core::settings::load_settings().language,
                    "status.inventory-loading",
                ),
            };
            let inventory_status = cx
                .ui
                .signal(startup_text);
            let settings_status = cx.ui.signal(String::new());

            let scan_running = cx.ui.signal(false);

            let inventory_view_state = cx
                .ui
                .signal(wcleaner_core::inventory_view::load_inventory_view_state());
            let inventory_group_input = cx.ui.signal(String::new());
            let inventory_comment_input = cx.ui.signal(String::new());

            let armed_uninstall = cx.ui.signal(None::<String>);

            // Confirmation is scoped to the exact inventory and presentation
            // the operator chose. Switching modules, hiding a target, opening
            // Help or changing the filter cannot leave a dormant arm behind.
            {
                let armed = armed_uninstall.clone();
                let module = module.clone();
                let help = help_open.clone();
                let query = query.clone();
                let state = inventory_view_state.clone();
                let owner = cx.ui.root();
                cx.ui.bind(owner, move || {
                    module.with(|_| ());
                    help.with(|_| ());
                    query.with(|_| ());
                    state.with(|_| ());
                    armed.set(None);
                });
            }
            let cancel_state = Rc::new(RefCell::new(None::<Arc<AtomicBool>>));

            let pool_result = BackgroundPool::new(2, 4);
            let review_revision = cx.ui.signal(0_u64);
            let exec_context = pool_result.as_ref().ok().map(|pool| {
                Rc::new(DesktopExec {
                    query: query.clone(),
                    armed: armed_uninstall.clone(),
                    review: leftovers::ReviewUi::new(review_revision.clone(), cx.ui.signal(0.), cx.ui.signal(0.), cx.ui.signal(0.)),
                    pool: pool.clone(),
                    tasks: cx.tasks.clone(),
                    data: desktop_data.clone(),
                    inventory_view: inventory_view_state.clone(),
                    status: inventory_status.clone(),
                    running: scan_running.clone(),
                    cancel_state: cancel_state.clone(),
                })
            });
            let trace_ui = TraceUi {
                dialogs: cx.dialogs.clone(),
                tasks: cx.tasks.clone(),
                rename_input: cx.ui.signal(String::new()),
                monitor_path: cx.ui.signal(String::new()),
                monitor_artifact: Arc::new(std::sync::Mutex::new(None)),
                monitor_revision: cx.ui.signal(0_u64),
                detail_state: Arc::new(std::sync::Mutex::new(TraceDetailState::default())),
                detail_revision: cx.ui.signal(0_u64),
                detail_scroll: cx.ui.signal(0.0_f32),
                list_scroll: cx.ui.signal(0.0_f32),
                armed_delete: cx.ui.signal(None::<String>),
            };
            let shortcut_exec = exec_context.clone();
            let refresh_control = match pool_result {
                Ok(pool) => {
                    let pool_retained = pool.clone();

                    cx.on_closed(move || drop(pool_retained));

                    start_desktop_inventory_load(
                        &pool,
                        &cx.tasks,
                        desktop_data.clone(),
                        inventory_status.clone(),
                        scan_running.clone(),
                        inventory_view_state.clone(),
                        cancel_state.clone(),
                    );

                    let refresh_exec = exec_context.clone();
                    let cancel_exec = exec_context.clone();
                    let cancel_language = language.clone();
                    let refresh_button = rail_action(&language, "action.refresh")
                        .on_click(move || {
                            if let Some(exec) = &refresh_exec { exec.refresh_inventory(); }
                        });
                    let cancel_button = rail_action(&language, "action.cancel-scan")
                        .on_click(move || {
                            if let Some(exec) = &cancel_exec { exec.cancel_inventory(&cancel_language); }
                        });

                    column()
                        .w_full()
                        .gap(6.)
                        .child(refresh_button)
                        .child(cancel_button)
                }

                Err(error) => {
                    inventory_status.set(wcleaner_core::resources::trf(
        &wcleaner_core::settings::load_settings().language,
        "status.inventory-worker-error",
        &[&error.to_string()],
    ));

                    rail_action(&language, "action.refresh-unavailable").disabled(true)
                }
            };

            let content_data = desktop_data.clone();

            let content_status = inventory_status.clone();
            let content_settings_status = settings_status.clone();
            let tuple_settings_status = content_settings_status.clone();

            // Operator-reviewed diagnostic export state: idle when empty,
            // "busy" while preparing; a REVIEW-prefixed payload once
            // the redacted export is ready for in-app review, written/error as terminal outcomes.
            // redacted export is ready for in-app review, "written <path>" or
            // "error <detail>" as terminal outcomes.
            let diag_state = cx.ui.signal(String::new());
            let diag_prepared: std::sync::Arc<
                std::sync::Mutex<Option<wcleaner_diagnostics::PreparedDiagnosticExport>>,
            > = std::sync::Arc::new(std::sync::Mutex::new(None));
            let content_diag_state = diag_state.clone();
            let tuple_diag_state = diag_state.clone();
            let content_diag_prepared = diag_prepared.clone();
            let diag_scroll = cx.ui.signal(0.0f32);
            let content_diag_scroll = diag_scroll.clone();

            let content_offset = offset.clone();

            let content_query = query.clone();

            let content_module = module.clone();

            let content_exec = exec_context.clone();

            let content_armed = armed_uninstall.clone();

            let content_trace_ui = trace_ui.clone();

            let content_inventory_view = inventory_view_state.clone();

            let content_inventory_group_input = inventory_group_input.clone();

            let content_inventory_comment_input = inventory_comment_input.clone();

            let content_trace_ui_key = content_trace_ui.clone();
            let content_armed_key = content_armed.clone();

            // Keyboard shortcuts: Ctrl+1..Ctrl+9,Ctrl+0 switch modules in nav
            // order; F5 refreshes inventories through the exact same pipeline
            // as the Refresh button. Unhandled keystrokes bubble unchanged.
            let modules_in_order = [
                DesktopModule::Programs,
                DesktopModule::Hunter,
                DesktopModule::WindowsApps,
                DesktopModule::BrowserExtensions,
                DesktopModule::BrowserCleaner,
                DesktopModule::Backups,
                DesktopModule::JunkFiles,
                DesktopModule::Tools,
                DesktopModule::Autoruns,
                DesktopModule::TraceLogs,
                DesktopModule::Settings,
            ];
            let control = zgx::input::Modifiers {
                control: true,
                ..Default::default()
            };
            let digit_keys = ["1", "2", "3", "4", "5", "6", "7", "8", "9", "0"];
            let help_open_action = help_open.clone();
            let mut keymap = zgx::actions::Keymap::new().bind(
                zgx::actions::KeyBinding::new(
                    [zgx::actions::Keystroke::new(
                        zgx::input::Key::Function(5),
                        zgx::input::Modifiers::default(),
                    )],
                    zgx::actions::Action::new(RefreshInventoryAction),
                )
                .expect("single-stroke F5 binding"),
            )
            .bind(
                zgx::actions::KeyBinding::new(
                    [zgx::actions::Keystroke::new(
                        zgx::input::Key::Function(1),
                        zgx::input::Modifiers::default(),
                    )],
                    zgx::actions::Action::new(ToggleHelpAction),
                )
                .expect("single-stroke F1 binding"),
            );
            for (index, module_kind) in modules_in_order.iter().enumerate() {
                let Some(digit) = digit_keys.get(index) else {
                    break;
                };
                keymap = keymap.bind(
                    zgx::actions::KeyBinding::new(
                        [zgx::actions::Keystroke::new(
                            zgx::input::Key::Character((*digit).into()),
                            control,
                        )],
                        zgx::actions::Action::new(SwitchModuleAction(module_kind.clone())),
                    )
                    .expect("single-stroke module binding"),
                );
            }
            keymap = keymap
                .bind(zgx::actions::KeyBinding::new(
                    [zgx::actions::Keystroke::new(zgx::input::Key::Character(",".into()), control)],
                    zgx::actions::Action::new(SwitchModuleAction(DesktopModule::Settings)),
                ).expect("settings shortcut"))
                .bind(zgx::actions::KeyBinding::new(
                    [zgx::actions::Keystroke::new(zgx::input::Key::Character("k".into()), control)],
                    zgx::actions::Action::new(FindProgramAction),
                ).expect("program search shortcut"));
            let program_search = Rc::new(RefCell::new(None::<zgx::compose::NodeHandle>));
            let search_for_key = program_search.clone();
            let shortcut_module = module.clone();
            let detailed = cx.ui.signal(false);
            let detailed_key = detailed.clone();
            let review_context = exec_context.clone();
            let preferences = cx.ui.theme().clone();
            let change_module_armed = armed_uninstall.clone();
            let review_exec = exec_context.clone();
            let review_module = module.clone();
            let review_help = help_open.clone();
            let review_armed = armed_uninstall.clone();
            let inventory_view_for_key = content_inventory_view.clone();
            let theme_key = theme_signal.clone();
            let system_dark_key = system_dark_signal.clone();
            if std::env::args().any(|arg| arg == "--fixture-tree") {
                cx.render(fixture_tree::fixture_tree_component());
                return;
            }
            let view = cx.render(
                navigation::shell(
                row()
                    .w_full()
                    .h_full()
                    .bg(rgb(palette.content_bg))
                    .reactive_style({
                        let theme = theme_signal.clone();
                        let system_dark = system_dark_signal.clone();
                        move || {
                            Styles::new().bg(rgb(
                                palette_for(resolve_live_theme(theme.get(), system_dark.get()))
                                    .content_bg,
                            ))
                        }
                    })
                    .keymap(keymap)
                    // Replacing the review page can unmount the focused row.
                    .takes_unfocused_keys()
                    .on_event(move |cx| {
                        if cx.phase != zgx::input::EventPhase::Bubble
                            && let Some(command) = leftovers::shortcut(&cx.event)
                            && review_module.with_untracked(|m| *m == DesktopModule::Programs)
                            && !review_help.with_untracked(|shown| *shown)
                            && let Some(exec) = &review_exec
                            && exec.review_command(command, &review_armed)
                        {
                            cx.prevent_default();
                            cx.stop_propagation();
                        }
                    })
                    .on_action(move |_: &FindProgramAction, action_cx| {
                        // The weak handle cannot focus a stale/unmounted editor.
                        if search_for_key.borrow().as_ref().is_some_and(zgx::compose::NodeHandle::focus) {
                            action_cx.prevent_default();
                            action_cx.stop_propagation();
                        }
                    })
                    .on_action(move |action: &SwitchModuleAction, action_cx| {
                        change_module_armed.set(None);
                        shortcut_module.set(action.0.clone());
                        action_cx.prevent_default();
                        action_cx.stop_propagation();
                    })
                    .on_action(move |action: &ToggleHelpAction, action_cx| {
                        let _ = action;
                        let open = help_open_action.get();
                        help_open_action.set(!open);
                        action_cx.stop_propagation();
                    })
                    .on_action(move |action: &RefreshInventoryAction, action_cx| {
                        let _ = action;
                        if let Some(exec) = &shortcut_exec {
                            exec.refresh_inventory();
                        }
                        action_cx.prevent_default();
                        action_cx.stop_propagation();
                    })
                    .child(module_navigation(
                        cx.ui.theme().clone(),
                        module.clone(),
                        refresh_control,
                        language.clone(),
                        hidden_modules.clone(),
                        theme_signal.clone(),
                        (system_dark_signal.clone(), help_open.clone()),
                    ))
                    .child(switch(
                        move || {
                            (
                                (
                                    content_module.get(),
                                    if content_module.get() == DesktopModule::Programs && !detailed_key.get() {
                                        String::new()
                                    } else {
                                        content_query.get().to_lowercase()
                                    },
                                    content_data.get(),
                                    content_status.get(),
                                    tuple_settings_status.get(),
                                    {
                                        let _ = review_revision.get();
                                        review_context.as_ref().is_some_and(|exec| exec.review.is_open())
                                    },
                                    help_open_key.get(),
                                    tuple_diag_state.get(),
                                ),
                                inventory_view_for_key.get(),
                                (theme_key.get(), system_dark_key.get(), preferences.system_preferences(), detailed_key.get(), scan_running.get()),
                                (
                                    content_trace_ui_key.detail_revision.get(),
                                    content_trace_ui_key.monitor_revision.get(),
                                    content_trace_ui_key.armed_delete.get(),
                                    content_armed_key.get(),
                                ),
                            )
                        },
                        move |((selected, search, data, status, settings_status_text, reviewing, help_shown, diag_state_text), _, (live_theme, live_system_dark, prefs, table, busy), _), _cx| {
                            // Recomputed inside the reactive closure so a live
                            // theme change rethemes every content surface, not
                            // just the chrome.
                            let palette = palette_for(if prefs.increased_contrast {
                                wcleaner_core::settings::Theme::HighContrast
                            } else {
                                resolve_live_theme(live_theme, live_system_dark)
                            });
                            if selected != DesktopModule::Programs && let Some(exec) = &content_exec {
                                exec.review.close();
                            }
                            if help_shown {
                                return help_content::help_panel(
                                    module_help_ids(&selected),
                                    help_open_panel.clone(),
                                    help_scroll_panel.clone(),
                                    &language,
                                );
                            }
                            match selected {
                                DesktopModule::Programs if !table || reviewing => {
                                    let mut ink = workbench::Ink::from(palette);
                                    ink.still |= prefs.reduced_motion || prefs.increased_contrast;
                                    programs::workbench(programs::Workbench {
                                        data, query: query.clone(), state: content_inventory_view.clone(),
                                        offset: content_offset.clone(), status, exec: content_exec.clone(),
                                        armed: content_armed.clone(), table: detailed.clone(), language: language.clone(), ink, busy,
                                        module: module.clone(), hidden_modules: hidden_modules.clone(),
                                        search: program_search.clone(), reduced_transparency: prefs.reduced_transparency,
                                    })
                                }
                                DesktopModule::Programs => column().w_full().h_full()
                                    .child(row().items_center().gap(12.).px(14.).pt(10.)
                                        .child(workbench::Ink::from(palette).action(tr(&language, "workbench.back"))
                                        .on_click({
                                            let detailed = detailed.clone();
                                            let armed = content_armed.clone();
                                            move || { armed.set(None); detailed.set(false); }
                                        }))
                                        .child(workbench::Ink::from(palette).action(tr(&language, if busy { "action.cancel-scan" } else { "action.refresh" }))
                                            .disabled(content_exec.is_none())
                                            .on_click({
                                                let exec = content_exec.clone();
                                                let language = language.clone();
                                                move || if let Some(exec) = &exec {
                                                    if busy { exec.cancel_inventory(&language); } else { exec.refresh_inventory(); }
                                                }
                                            })))
                                    .child(module_shell(
                                    tr(&language, "nav.programs"),
                                    query.clone(),
                                    &status,
                                    programs::inventory_list_filtered(
                                        data.entries.clone(),
                                        data.entries_metadata.clone(),
                                        data.inventory_error.clone(),
                                        data.inventory_merge,
                                        &search,
                                        content_offset.clone(),
                                        inventory_status.clone(),
                                        content_inventory_view.clone(),
                                        content_inventory_group_input.clone(),
                                        content_inventory_comment_input.clone(),
                                        content_exec.clone(),
                                        content_armed.clone(),

                                        &language,
                                    ),
                                &language
).grow().flex_basis(0.)),

                                DesktopModule::Hunter => module_shell(
                                    tr(&language, "nav.hunter"),
                                    query.clone(),
                                    &status,
                                    hunter_windows_list(
                                        data.hunter_windows.clone(),
                                        &search,
                                        content_exec.clone(),
                                        content_armed.clone(),
                                        &language,
                                    ),
                                &language
),

                                DesktopModule::WindowsApps => module_shell(
                                    tr(&language, "nav.windows-apps"),
                                    query.clone(),
                                    &status,
                                    windows_apps_list(
                                        data.windows_apps.clone(),
                                        &search,
                                        content_exec.clone(),
                                        content_armed.clone(),
                                        &language,
                                    ),
                                &language
),

                                DesktopModule::OperationHistory => module_shell(
                                    tr(&language, "nav.operation-history"),
                                    query.clone(),
                                    &status,
                                    operation_history_list(
                                        data.operation_history.clone(),
                                        &search,
                                        &language,
                                    ),
                                &language
),

                                DesktopModule::BrowserExtensions => module_shell(
                                    tr(&language, "nav.browser-extensions"),
                                    query.clone(),
                                    &status,
                                    browser_extensions_list(
                                        data.browser_inventory.clone(),
                                        &search,
                                        content_exec.clone(),
                                        content_armed.clone(),
                                        &language,
                                    ),
                                &language
),

                                DesktopModule::BrowserCleaner => module_shell(
                                    tr(&language, "nav.browser-cleaner"),
                                    query.clone(),
                                    &status,
                                    browser_privacy_list(
                                        data.privacy_rows.clone(),
                                        &search,
                                        content_exec.clone(),
                                        content_armed.clone(),
                                        &language,
                                    ),
                                &language
),

                                DesktopModule::Backups => module_shell(
                                    tr(&language, "nav.backups"),
                                    query.clone(),
                                    &status,
                                    backup_list(
                                        data.backup_rows.clone(),
                                        &search,
                                        content_exec.clone(),
                                        content_armed.clone(),
                                        &language,
                                    ),
                                &language
),

                                DesktopModule::JunkFiles => module_shell(
                                    tr(&language, "nav.junk-files"),
                                    query.clone(),
                                    &status,
                                    junk_files_list(
                                        data.junk_inventory.clone(),
                                        &search,
                                        content_exec.clone(),
                                        content_armed.clone(),
                                        &language,
                                    ),
                                &language
),

                                DesktopModule::Tools => module_shell(
                                    tr(&language, "nav.windows-tools"),
                                    query.clone(),
                                    &status,
                                    windows_tools_list(
                                        tools_offset.clone(),
                                        data.tools.clone(),
                                        data.tools_error.clone(),
                                        &search,
                                        content_exec.clone(),
                                        &language,
                                    ),
                                &language
),

                                DesktopModule::Autoruns => module_shell(
                                    tr(&language, "nav.autoruns"),
                                    query.clone(),
                                    &status,
                                    autoruns_list(
                                        data.autoruns.clone(),
                                        data.services.clone(),
                                        data.scheduled_tasks.clone(),
                                        &search,
                                        content_exec.clone(),
                                        &language,
                                    ),
                                &language
),

                                DesktopModule::TraceLogs => module_shell(
                                    tr(&language, "nav.trace-logs"),
                                    query.clone(),
                                    &status,
                                    trace_logs_list(
                                        palette,
                                        data.trace_logs.clone(),
                                        data.trace_logs_error.as_deref(),
                                        &search,
                                        TraceListContext {
                                            exec: content_exec.clone(),
                                            trace_ui: Some(content_trace_ui.clone()),
                                            armed_uninstall: content_armed.clone(),
                                        },
                                        &language,
                                    ),
                                &language
),
                                DesktopModule::Settings => module_shell(
                                    tr(&language, "nav.settings"),
                                    query.clone(),
                                    &status,
                                    settings_view(
                                        content_settings_status.clone(),
                                        &settings_status_text,
                                        theme_signal.clone(),
                                        &language,
                                        (
                                            (
                                                content_diag_state.clone(),
                                                content_diag_prepared.clone(),
                                                content_diag_scroll.clone(),
                                            ),
                                            &diag_state_text,
                                        ),
                                    ),
                                &language
),
                            }
                        },
                    )
                    .grow()
                    .flex_basis(0.)
                    .overflow_hidden())),
            );

            if smoke {
                let scene = cx.ui.scene.clone();

                let semantics = cx.ui.semantics.clone();

                cx.on_closed(move || {
                    if let Some(node) = view.find("inventory-list") {
                        println!("SMOKE inventory_bounds {:?}", scene.borrow().bounds(node));

                        println!(
                            "SMOKE inventory_semantics {:?}",
                            semantics.borrow().get(node)
                        );
                    } else {
                        println!("SMOKE inventory-list node missing");
                    }

                    // Validation hook: with WCDESKTOP_DUMP_TREE set, print every
                    // semantic label in the tree so harnesses can assert rendered
                    // localized content rather than compile-time wiring alone.
                    if std::env::var_os("WCDESKTOP_DUMP_TREE").is_some() {
                        let scene = scene.borrow();
                        let semantics = semantics.borrow();
                        let mut labels = Vec::new();
                        let mut stack = vec![scene.root()];
                        while let Some(id) = stack.pop() {
                            if let Some(node) = semantics.get(id).filter(|node| !node.label.is_empty()) {
                                labels.push(node.label.clone());
                            }
                            stack.extend(scene.children(id).iter().copied());
                        }
                        labels.sort();
                        labels.dedup();
                        println!("SMOKE tree_labels {}", labels.join(" | "));
                    }
                });

                let window = cx.window.clone();

                let frames = cx.frames.clone();

                let offset = offset.clone();

                let data_ready = desktop_data.clone();

                cx.tasks.spawn(async move {
                    for _ in 0..100 {
                        if data_ready.with_untracked(|data| data.revision != 0) {
                            break;
                        }

                        zgx::timer::sleep(Duration::from_millis(50)).await;
                    }

                    zgx::timer::sleep(Duration::from_millis(100)).await;

                    let memory_before = wcleaner_windows::current_process_memory_usage().ok();

                    let measurement = measure_scrolling_frames(&frames, offset, 2.5).await;

                    let memory_after = wcleaner_windows::current_process_memory_usage().ok();

                    println!(
                        "SMOKE frames={} fps={:.1} max_frame_gap_ms={:.2}",
                        measurement.frames,
                        measurement.frames_per_second,
                        measurement.max_frame_gap_ms
                    );

                    if let (Some(before), Some(after)) = (memory_before, memory_after) {
                        println!(
                            "SMOKE memory_before_bytes={} memory_after_bytes={} peak_bytes={}",
                            before.working_set_bytes,
                            after.working_set_bytes,
                            after.peak_working_set_bytes
                        );
                    }

                    window.close();
                });
            }
        })
}

struct FrameMeasurement {
    frames: usize,

    frames_per_second: f64,

    max_frame_gap_ms: f64,
}

async fn measure_scrolling_frames(
    frames: &FrameClock,

    offset: Signal<f32>,

    seconds: f64,
) -> FrameMeasurement {
    let first = frames.next().await;

    let mut last = first;

    let mut count = 0usize;

    let mut max_gap = std::time::Duration::ZERO;

    while (last.time - first.time).as_secs_f64() < seconds {
        let frame = frames.next().await;

        max_gap = max_gap.max(frame.time - last.time);

        count += 1;

        offset.set((count % 10_000) as f32 * 44.);

        last = frame;
    }

    let elapsed = (last.time - first.time).as_secs_f64().max(0.001);

    FrameMeasurement {
        frames: count,

        frames_per_second: count as f64 / elapsed,

        max_frame_gap_ms: max_gap.as_secs_f64() * 1000.,
    }
}

fn load_junk_inventory(cancel: Arc<AtomicBool>) -> JunkInventory {
    let mut roots = Vec::new();

    if let Some(temp) = std::env::var_os("TEMP") {
        roots.push(std::path::PathBuf::from(temp));
    }

    roots.push(std::path::PathBuf::from(r"C:\Windows\Temp"));

    let scan_roots = roots
        .into_iter()
        .map(|path| {
            wcleaner_scanner::FileScanRoot::owned_install_path(path, "default junk scan root")
        })
        .collect();

    let report = wcleaner_scanner::scan_file_roots(&wcleaner_scanner::FileScanOptions {
        roots: scan_roots,

        intensity: wcleaner_core::ScanIntensity::Safe,

        custom_exclusions: Vec::new(),

        max_depth: 6,

        max_entries: 5_000,

        cancel_after_entries: None,

        cancel_requested: Some(cancel),
    });

    let mut preview =
        wcleaner_junk::build_junk_preview(&report, &wcleaner_junk::default_patterns(), &[], None);
    preview.sort_candidates(wcleaner_junk::JunkPreviewSort::Size);

    // The seed binds this execution to the exact automatic scan-result set:
    // approval is meaningless if the discovered set changed underneath it.
    // Rows shown only for manual review are deliberately outside both the
    // targets and the eligible byte total.
    let rows = std::mem::take(&mut preview.candidates);
    let automatic_targets = std::mem::take(&mut preview.automatic_targets);
    let eligible_bytes = preview.eligible_reclaimable_bytes;
    let target_seed = wcleaner_core::stable_hex_digest(
        automatic_targets
            .iter()
            .map(|target| format!("{target:?}"))
            .collect::<Vec<_>>()
            .join(";")
            .as_bytes(),
    );

    JunkInventory {
        rows,

        eligible_bytes,

        issue_count: report.issues.len(),

        truncated: report.truncated,

        automatic_targets,

        target_seed,
    }
}

fn inventory_entries() -> (Vec<InstallEntry>, Option<String>) {
    if let Some(rows) = std::env::args().find_map(|arg| {
        arg.strip_prefix("--fixture-rows=")
            .and_then(|value| value.parse::<usize>().ok())
    }) {
        return (
            (0..rows)
                .map(|index| InstallEntry {
                    stable_id: format!("fixture-{index}"),

                    display_name: format!("Fixture Program {index:05}"),

                    version: Some("1.0".into()),

                    publisher: Some("Fixture Publisher".into()),

                    install_location: Some(r"C:\Program Files\Fixture".into()),

                    uninstall_command: None,

                    quiet_uninstall_command: None,

                    registry_key: None,

                    product_id: Some(format!("{{FIXTURE-{index:05}}}")),

                    owner_sid: None,

                    registry_view: Some(RegistryView::X64),

                    account_scope: AccountScope::Machine,

                    kind: InstallKind::Exe,

                    size_bytes: Some(1024),

                    system_component: false,

                    hidden: false,
                })
                .collect(),
            None,
        );
    }

    match wcleaner_windows::discover_desktop_installs() {
        Ok(entries) => (entries, None),
        Err(error) => (Vec::new(), Some(error.to_string())),
    }
}

struct TraceListContext {
    exec: Option<Rc<DesktopExec>>,
    trace_ui: Option<TraceUi>,
    armed_uninstall: Signal<Option<String>>,
}

fn trace_logs_list(
    palette: ShellPalette,

    entries: Rc<Vec<wcleaner_trace_library::TraceLogSummary>>,

    load_error: Option<&str>,

    search: &str,

    context: TraceListContext,

    language: &str,
) -> View {
    let TraceListContext {
        exec,
        trace_ui,
        armed_uninstall,
    } = context;
    let filtered = entries
        .iter()
        .filter(|entry| {
            search.is_empty()
                || entry.log_id.to_lowercase().contains(search)
                || entry.display_name.to_lowercase().contains(search)
                || entry
                    .product_id
                    .as_deref()
                    .unwrap_or_default()
                    .to_lowercase()
                    .contains(search)
                || entry
                    .version
                    .as_deref()
                    .unwrap_or_default()
                    .to_lowercase()
                    .contains(search)
        })
        .take(200)
        .cloned()
        .collect::<Vec<_>>();

    let rows = filtered
        .into_iter()
        .map(|entry| {
            let log_id = entry.log_id.clone();
            let mut action_row = row().gap(6.).flex_wrap().items_center();
            let mut export_row = row().gap(6.).flex_wrap().items_center();
            if let Some((exec_action, trace_action)) = exec.clone().zip(trace_ui.clone()) {
                let inspect_exec = exec_action.clone();
                let inspect_trace = trace_action.clone();
                let inspect_id = log_id.clone();
                action_row = action_row.child(trace_action_button(
                    tr(language, "trace.inspect"),
                    false,
                    move || {
                        spawn_trace_detail_load(&inspect_exec, &inspect_trace, inspect_id.clone());
                    },
                ));
                let rename_exec = exec_action.clone();
                let rename_trace = trace_action.clone();
                let rename_id = log_id.clone();
                action_row = action_row.child(trace_action_button(
                    tr(language, "trace.rename"),
                    false,
                    move || {
                        let new_name = rename_trace
                            .rename_input
                            .with_untracked(|value| value.clone());
                        let operation_id = rename_id.clone();
                        let detail_trace = rename_trace.clone();
                        let detail_id = rename_id.clone();
                        spawn_desktop_operation(
                            &rename_exec,
                            format!("renaming trace log `{rename_id}`..."),
                            move || execute_trace_rename(operation_id, new_name),
                            move |exec| {
                                let inspecting =
                                    detail_trace.detail_state.lock().unwrap().log_id.as_deref()
                                        == Some(detail_id.as_str());
                                if inspecting {
                                    spawn_trace_detail_load(exec, &detail_trace, detail_id.clone());
                                }
                            },
                        );
                    },
                ));
                let icon_exec = exec_action.clone();
                let icon_trace = trace_action.clone();
                let icon_id = log_id.clone();
                action_row = action_row.child(trace_action_button(
                    tr(language, "trace.change-icon"),
                    false,
                    move || {
                        spawn_trace_icon_dialog(
                            icon_exec.clone(),
                            icon_trace.clone(),
                            icon_id.clone(),
                        );
                    },
                ));
                let clear_exec = exec_action.clone();
                let clear_id = log_id.clone();
                action_row = action_row.child(trace_action_button(
                    tr(language, "trace.clear-icon"),
                    !entry.has_icon,
                    move || {
                        let operation_id = clear_id.clone();
                        spawn_trace_library_operation(
                            &clear_exec,
                            format!("clearing icon for trace log `{clear_id}`..."),
                            move || execute_trace_clear_icon(operation_id),
                        );
                    },
                ));
                let delete_exec = exec_action.clone();
                let delete_trace = trace_action.clone();
                let delete_id = log_id.clone();
                let delete_armed = delete_trace
                    .armed_delete
                    .with_untracked(|armed| armed.as_deref() == Some(delete_id.as_str()));
                action_row = action_row.child(trace_action_button(
                    if delete_armed {
                        tr(language, "trace.confirm-delete")
                    } else {
                        tr(language, "trace.delete")
                    },
                    false,
                    move || {
                        let id = delete_id.clone();
                        let is_armed = delete_trace
                            .armed_delete
                            .with_untracked(|armed| armed.as_deref() == Some(id.as_str()));
                        if !is_armed {
                            delete_trace.armed_delete.set(Some(id));
                            return;
                        }
                        delete_trace.armed_delete.set(None);
                        let operation_id = delete_id.clone();
                        let detail_trace = delete_trace.clone();
                        let detail_id = delete_id.clone();
                        spawn_desktop_operation(
                            &delete_exec,
                            format!("deleting trace log `{delete_id}` permanently..."),
                            move || execute_trace_delete(operation_id),
                            move |_| {
                                clear_trace_detail_if(&detail_trace, &detail_id);
                            },
                        );
                    },
                ));
                for kind in [
                    TraceExportKind::Json,
                    TraceExportKind::Zip,
                    TraceExportKind::Text,
                    TraceExportKind::Html,
                ] {
                    let export_exec = exec_action.clone();
                    let export_trace = trace_action.clone();
                    let export_id = log_id.clone();
                    export_row = export_row.child(trace_action_button(
                        tr(language, kind.label_key()),
                        false,
                        move || {
                            spawn_trace_export_dialog(
                                export_exec.clone(),
                                export_trace.clone(),
                                export_id.clone(),
                                kind,
                            );
                        },
                    ));
                }
            } else {
                action_row = action_row.child(trace_action_button(
                    tr(language, "trace.inspect"),
                    true,
                    || {},
                ));
                export_row = export_row.child(trace_action_button(
                    tr(language, TraceExportKind::Json.label_key()),
                    true,
                    || {},
                ));
            }
            column()
                .w_full()
                .p(8.)
                .gap(4.)
                .bg(rgb(palette.card_bg))
                .child(text(entry.display_name).text_size(scaled_font(16.)))
                .child(
                    text(wcleaner_core::resources::trf(
                        language,
                        "traces.records-line",
                        &[
                            &entry.log_id,
                            &entry.record_count.to_string(),
                            &entry.automatic_records.to_string(),
                            &entry.review_records.to_string(),
                            &entry.blocked_records.to_string(),
                        ],
                    ))
                    .text_size(scaled_font(13.)),
                )
                .child(action_row)
                .child(export_row)
                .child(row().gap(10.).items_center().child({
                    // Two-click destructive consent armed on the exact log
                    // id; execution decodes, plans, reconciles, and runs
                    // through the shared journaled engine.
                    if let Some(exec) = exec.clone() {
                        let log_id = entry.log_id.clone();
                        let armed_now = armed_uninstall
                            .with_untracked(|armed| armed.as_deref() == Some(log_id.as_str()));
                        let armed_state = armed_uninstall.clone();
                        let log_id_click = log_id.clone();
                        let running_text = wcleaner_core::resources::trf(
                            language,
                            "trace.uninstall-running",
                            &[&log_id_click],
                        );
                        button()
                            .px(10.)
                            .py(5.)
                            .disabled(entry.automatic_records == 0)
                            .child(
                                text(if armed_now {
                                    tr(language, "action.confirm-traced-uninstall")
                                } else {
                                    tr(language, "action.uninstall-traced")
                                })
                                .text_size(scaled_font(13.)),
                            )
                            .on_click(move || {
                                let id = log_id_click.clone();
                                let is_armed = armed_state
                                    .with_untracked(|armed| armed.as_deref() == Some(id.as_str()));
                                if !is_armed {
                                    armed_state.set(Some(id));
                                    return;
                                }
                                armed_state.set(None);
                                let operation_id = log_id_click.clone();
                                spawn_autoruns_operation(&exec, running_text.clone(), move || {
                                    execute_traced_uninstall_log(operation_id)
                                });
                            })
                    } else {
                        button().px(10.).py(5.).disabled(true).child(
                            text(tr(language, "action.uninstall-traced"))
                                .text_size(scaled_font(13.)),
                        )
                    }
                }))
        })
        .collect::<Vec<_>>();

    let row_count = rows.len();
    let rows_view = match trace_ui.as_ref() {
        Some(trace) => scroll(trace.list_scroll.clone())
            .w_full()
            .grow()
            .min_h(0.)
            .scrollbar(true)
            .children_vec(rows),
        None => column().w_full().children_vec(rows),
    };

    column()
        .w_full()
        .h_full()
        .gap(6.)
        .child(trace_management_panel(
            palette,
            exec.clone(),
            trace_ui.clone(),
            language,
        ))
        .child(trace_ui.as_ref().map_or_else(
            || column().w_full(),
            |trace| trace_detail_panel(palette, trace),
        ))
        .child(load_error.map_or_else(
            || column().w_full(),
            |error| {
                text(wcleaner_core::resources::trf(
                    language,
                    "traces.load-error",
                    &[error],
                ))
                .text_size(scaled_font(12.))
                .text_color(rgb(0xf4b8b8))
            },
        ))
        .child(text(wcleaner_core::resources::trf(
            language,
            "traces.counts-note",
            &[&row_count.to_string()],
        )))
        .child(rows_view)
}

fn browser_privacy_list(
    rows: Rc<Vec<BrowserPrivacyRow>>,
    search: &str,
    exec: Option<Rc<DesktopExec>>,
    armed_clean: Signal<Option<String>>,

    language: &str,
) -> View {
    let filtered = rows
        .iter()
        .filter(|row| {
            search.is_empty()
                || row.browser.to_lowercase().contains(search)
                || row.profile_id.to_lowercase().contains(search)
                || row.category.contains(search)
        })
        .take(200)
        .cloned()
        .collect::<Vec<_>>();

    let rows = filtered
        .into_iter()
        .map(|entry| {
            let running_note = if entry.browser_running {
                tr(language, "browser.running-blocked")
            } else {
                tr(language, "browser.not-running")
            };
            row()
                .w_full()
                .px(10.)
                .py(8.)
                .gap(12.)
                .items_center()
                .child(
                    column()
                        .grow()
                        .flex_basis(0.)
                        .overflow_hidden()
                        .gap(2.)
                        .child(
                            text(format!(
                                "{} · {} · {}",
                                entry.browser, entry.profile_id, entry.category
                            ))
                            .text_size(scaled_font(15.)),
                        )
                        .child(
                            text(wcleaner_core::resources::trf(
                                language,
                                "browser.entries-line",
                                &[
                                    &entry.entries.to_string(),
                                    &entry.reclaimable_bytes.to_string(),
                                    &running_note,
                                    &entry.path,
                                ],
                            ))
                            .text_size(scaled_font(12.)),
                        ),
                )
                .child({
                    // Two-click destructive consent armed on the exact
                    // browser/profile/category triple; disabled while the
                    // browser runs because the worker would refuse anyway.
                    if let Some(exec) = exec.clone() {
                        let arm_key =
                            format!("{}|{}|{}", entry.browser, entry.profile_id, entry.category);
                        let armed_now = armed_clean
                            .with_untracked(|armed| armed.as_deref() == Some(arm_key.as_str()));
                        let armed_state = armed_clean.clone();
                        let entry_click = entry.clone();
                        button()
                            .px(10.)
                            .py(5.)
                            .disabled(entry.browser_running || entry.entries == 0)
                            .child(
                                text(if armed_now {
                                    tr(language, "browser.confirm-cleanup")
                                } else {
                                    tr(language, "browser.clean")
                                })
                                .text_size(scaled_font(13.)),
                            )
                            .on_click(move || {
                                let key = arm_key.clone();
                                let is_armed = armed_state
                                    .with_untracked(|armed| armed.as_deref() == Some(key.as_str()));
                                if !is_armed {
                                    armed_state.set(Some(key));
                                    return;
                                }
                                armed_state.set(None);
                                let operation = entry_click.clone();
                                spawn_autoruns_operation(
                                    &exec,
                                    format!(
                                        "Cleaning {} {} for {}...",
                                        operation.browser, operation.category, operation.profile_id
                                    ),
                                    move || {
                                        execute_browser_privacy_cleanup(
                                            operation.browser.clone(),
                                            operation.profile_id.clone(),
                                            operation.category.to_string(),
                                        )
                                    },
                                );
                            })
                    } else {
                        button()
                            .px(10.)
                            .py(5.)
                            .disabled(true)
                            .child(text(tr(language, "action.clean")).text_size(scaled_font(13.)))
                    }
                })
        })
        .collect::<Vec<_>>();

    column()
        .w_full()
        .h_full()
        .gap(6.)
        .child(text(wcleaner_core::resources::trf(
            language,
            "privacy.counts-note",
            &[&rows.len().to_string()],
        )))
        .children_vec(rows)
}

/// Personalization surface for the validated UI settings. Every change is
/// validated and persisted immediately through the same schema as the CLI;
/// theme and font scaling are captured at startup, so the view is explicit
/// that they apply on the next launch rather than pretending a live retheme.
type DiagnosticsReview = (
    Signal<String>,
    std::sync::Arc<std::sync::Mutex<Option<wcleaner_diagnostics::PreparedDiagnosticExport>>>,
    Signal<f32>,
);

fn settings_view(
    status: Signal<String>,
    status_text: &str,
    theme_signal: Signal<wcleaner_core::settings::Theme>,
    language: &str,
    diagnostics: (DiagnosticsReview, &str),
) -> View {
    let ((diag_state, diag_prepared, diag_scroll), diag_state_text) = diagnostics;
    let current = wcleaner_core::settings::load_settings();
    let theme_rows = [
        (
            wcleaner_core::settings::Theme::Light,
            tr(language, "theme.light"),
        ),
        (
            wcleaner_core::settings::Theme::Dark,
            tr(language, "theme.dark"),
        ),
        (
            wcleaner_core::settings::Theme::HighContrast,
            tr(language, "theme.high-contrast"),
        ),
        (
            wcleaner_core::settings::Theme::System,
            tr(language, "theme.system"),
        ),
    ]
    .into_iter()
    .map(|(theme, label)| {
        let status = status.clone();
        let theme_signal = theme_signal.clone();
        let theme_set_text =
            wcleaner_core::resources::trf(language, "settings.theme-set", &[label.as_str()]);
        let save_error_template = wcleaner_core::resources::tr(language, "status.save-error");
        button()
            .px(10.)
            .py(6.)
            .child(text(label).text_size(scaled_font(13.)))
            .on_click(move || {
                let mut settings = wcleaner_core::settings::load_settings();
                settings.theme = theme;
                match wcleaner_core::settings::save_settings(&settings) {
                    Ok(()) => {
                        theme_signal.set(theme);
                        status.set(theme_set_text.clone())
                    }
                    Err(error) => {
                        status.set(save_error_template.replacen("{}", &error.to_string(), 1))
                    }
                };
            })
    })
    .collect::<Vec<_>>();
    let scale_rows = [0.75_f64, 1.0, 1.25, 1.5, 2.0]
        .into_iter()
        .map(|factor| {
            let status = status.clone();
            button()
                .px(10.)
                .py(6.)
                .child(text(format!("{}%", (factor * 100.0) as u32)).text_size(scaled_font(13.)))
                .on_click(move || {
                    let mut settings = wcleaner_core::settings::load_settings();
                    settings.font_scale = factor;
                    match wcleaner_core::settings::save_settings(&settings) {
                        Ok(()) => status.set(format!(
                            "Font scale set to {}%; takes effect on next launch",
                            (factor * 100.0) as u32
                        )),
                        Err(error) => {
                            let language = wcleaner_core::settings::load_settings().language;
                            status.set(wcleaner_core::resources::trf(
                                &language,
                                "status.save-error",
                                &[&error.to_string()],
                            ))
                        }
                    };
                })
        })
        .collect::<Vec<_>>();
    let module_rows = wcleaner_core::settings::KNOWN_MODULE_IDS
        .iter()
        .map(|module_id| {
            let status = status.clone();
            let module_id = (*module_id).to_string();
            button()
                .px(8.)
                .py(4.)
                .child(text(module_id.clone()).text_size(scaled_font(11.)))
                .on_click(move || {
                    let mut settings = wcleaner_core::settings::load_settings();
                    settings.start_module = module_id.clone();
                    match wcleaner_core::settings::save_settings(&settings) {
                        Ok(()) => status.set(format!(
                            "Start module set to {module_id}; takes effect on next launch"
                        )),
                        Err(error) => {
                            let language = wcleaner_core::settings::load_settings().language;
                            status.set(wcleaner_core::resources::trf(
                                &language,
                                "status.save-error",
                                &[&error.to_string()],
                            ))
                        }
                    };
                })
        })
        .collect::<Vec<_>>();
    let visibility_rows = wcleaner_core::settings::KNOWN_MODULE_IDS
        .iter()
        .map(|module_id| {
            let module_id = module_id.to_string();
            let status = status.clone();
            let hidden_now = current.hidden_modules.iter().any(|m| m == &module_id);
            let save_error_template = wcleaner_core::resources::tr(language, "status.save-error");
            let label = if hidden_now {
                wcleaner_core::resources::trf(language, "settings.hidden-suffix", &[&module_id])
            } else {
                module_id.clone()
            };
            button()
                .px(8.)
                .py(4.)
                .child(text(label).text_size(scaled_font(11.)))
                .on_click(move || {
                    let mut settings = wcleaner_core::settings::load_settings();
                    if let Some(position) =
                        settings.hidden_modules.iter().position(|m| m == &module_id)
                    {
                        settings.hidden_modules.remove(position);
                    } else {
                        settings.hidden_modules.push(module_id.clone());
                    }
                    match wcleaner_core::settings::save_settings(&settings) {
                        Ok(()) => status.set(format!(
                            "Visibility for {module_id} updated; takes effect on next launch"
                        )),
                        Err(error) => {
                            status.set(save_error_template.replacen("{}", &error.to_string(), 1))
                        }
                    };
                })
        })
        .collect::<Vec<_>>();
    let export_status = status.clone();
    let import_status = status.clone();
    let io_rows = vec![
        button()
            .px(8.)
            .py(4.)
            .child(text(tr(language, "settings.export")).text_size(scaled_font(11.)))
            .on_click({
                let exported_template = wcleaner_core::resources::tr(language, "settings.exported");
                let export_error_template =
                    wcleaner_core::resources::tr(language, "settings.export-error");
                move || {
                    let settings = wcleaner_core::settings::load_settings();
                    let result = wcleaner_core::settings::serialize_settings(&settings).and_then(
                        |document| {
                            wcleaner_core::settings::settings_path()
                                .map(|path| path.with_extension("export.json"))
                                .ok_or_else(|| "LOCALAPPDATA unavailable".to_string())
                                .and_then(|path| {
                                    std::fs::write(&path, document)
                                        .map(|_| path.display().to_string())
                                        .map_err(|error| error.to_string())
                                })
                        },
                    );
                    match result {
                        Ok(path) => export_status.set(exported_template.replacen("{}", &path, 1)),
                        Err(error) => export_status.set(export_error_template.replacen(
                            "{}",
                            &error.to_string(),
                            1,
                        )),
                    };
                }
            }),
        button()
            .px(8.)
            .py(4.)
            .child(text(tr(language, "settings.import")).text_size(scaled_font(11.)))
            .on_click({
                let import_refused_template =
                    wcleaner_core::resources::tr(language, "settings.import-refused");
                move || {
                    // Imports are validated through the exact schema as the CLI:
                    // unknown fields (including anything resembling consent) are
                    // hard errors and leave existing settings untouched.
                    let result = wcleaner_core::settings::settings_path()
                        .map(|path| path.with_extension("export.json"))
                        .ok_or_else(|| "LOCALAPPDATA unavailable".to_string())
                        .and_then(|path| {
                            std::fs::read_to_string(&path).map_err(|error| error.to_string())
                        })
                        .and_then(|document| wcleaner_core::settings::parse_settings(&document))
                        .and_then(|settings| wcleaner_core::settings::save_settings(&settings));
                    match result {
                        Ok(()) => {
                            let language = wcleaner_core::settings::load_settings().language;
                            import_status.set(wcleaner_core::resources::tr(
                                &language,
                                "settings.import-success",
                            ))
                        }
                        Err(error) => import_status.set(import_refused_template.replacen(
                            "{}",
                            &error.to_string(),
                            1,
                        )),
                    };
                }
            }),
    ];
    let language_rows = [("en", "English"), ("de", "Deutsch")]
        .into_iter()
        .map(|(tag, label)| {
            let status = status.clone();
            button()
                .px(8.)
                .py(4.)
                .child(text(label).text_size(scaled_font(11.)))
                .on_click(move || {
                    let mut settings = wcleaner_core::settings::load_settings();
                    settings.language = tag.to_string();
                    match wcleaner_core::settings::save_settings(&settings) {
                        Ok(()) => status.set(format!(
                            "Language set to {label}; takes effect on next launch"
                        )),
                        Err(error) => {
                            let language = wcleaner_core::settings::load_settings().language;
                            status.set(wcleaner_core::resources::trf(
                                &language,
                                "status.save-error",
                                &[&error.to_string()],
                            ))
                        }
                    };
                })
        })
        .collect::<Vec<_>>();
    column()
        .w_full()
        .h_full()
        .gap(10.)
        .p(10.)
        .child(
            text(wcleaner_core::resources::trf(
                language,
                "settings.current-summary",
                &[
                    &format!("{:?}", current.theme),
                    &((current.font_scale * 100.0) as u32).to_string(),
                    &current.start_module,
                    &current.language,
                ],
            ))
            .text_size(scaled_font(14.)),
        )
        .child(text(tr(language, "settings.theme")).text_size(scaled_font(15.)))
        .child(row().gap(8.).children_vec(theme_rows))
        .child(text(tr(language, "settings.font-scale")).text_size(scaled_font(15.)))
        .child(row().gap(8.).children_vec(scale_rows))
        .child(text(tr(language, "settings.language")).text_size(scaled_font(15.)))
        .child(row().gap(6.).children_vec(language_rows))
        .child(text(tr(language, "settings.import-export")).text_size(scaled_font(15.)))
        .child(row().gap(6.).children_vec(io_rows))
        .child(text(tr(language, "settings.start-module")).text_size(scaled_font(15.)))
        .child(row().gap(6.).children_vec(module_rows))
        .child(row().gap(6.).child({
            let status = status.clone();
            let compact = current.picker_compact;
            button()
                .px(8.)
                .py(4.)
                .child(
                    text(if compact {
                        tr(language, "picker.compact-label")
                    } else {
                        tr(language, "picker.normal-label")
                    })
                    .text_size(scaled_font(11.)),
                )
                .on_click(move || {
                    let mut settings = wcleaner_core::settings::load_settings();
                    settings.picker_compact = !compact;
                    match wcleaner_core::settings::save_settings(&settings) {
                        Ok(()) => {
                            let language = wcleaner_core::settings::load_settings().language;
                            status.set(wcleaner_core::resources::tr(
                                &language,
                                "picker.appearance-updated",
                            ))
                        }
                        Err(error) => {
                            let language = wcleaner_core::settings::load_settings().language;
                            status.set(wcleaner_core::resources::trf(
                                &language,
                                "status.save-error",
                                &[&error.to_string()],
                            ))
                        }
                    };
                })
        }))
        .child(text(tr(language, "diagnostics.heading")).text_size(scaled_font(15.)))
        .child({
            // Operator-reviewed diagnostic export (WC-76): preparing runs off
            // the UI thread, the redacted export renders in-app for review,
            // and only an explicit second click writes exactly the reviewed
            // bytes to a local file. Nothing leaves the machine automatically.
            let mut section = column().gap(6.);
            if diag_state_text.is_empty() {
                let diag_state = diag_state.clone();
                let diag_prepared = diag_prepared.clone();
                section = section.child(
                    row().gap(6.).child(
                        button()
                            .px(10.)
                            .py(5.)
                            .child(
                                text(tr(language, "diagnostics.prepare"))
                                    .text_size(scaled_font(12.)),
                            )
                            .on_click(move || {
                                // Preparation is milliseconds of CPU (100-row
                                // history cap, regex redaction over a few KB), so
                                // it runs inline like the CLI does.
                                match build_desktop_diagnostic_export() {
                                    Ok(prepared) => {
                                        let review = prepared.review_text.clone();
                                        *diag_prepared.lock().unwrap() = Some(prepared);
                                        diag_state.set(format!(
                                            "REVIEW
{review}"
                                        ));
                                    }
                                    Err(error) => {
                                        diag_state.set(format!("error {error}"));
                                    }
                                }
                            }),
                    ),
                );
            } else if diag_state_text == "busy" {
                section = section
                    .child(text(tr(language, "diagnostics.preparing")).text_size(scaled_font(12.)));
            } else if let Some(review) = diag_state_text.strip_prefix("REVIEW\n") {
                let review_scroll = diag_scroll.clone();
                section = section
                    .child(
                        text(tr(language, "diagnostics.review-note")).text_size(scaled_font(12.)),
                    )
                    .child(
                        scroll(review_scroll)
                            .w_full()
                            .h(260.)
                            .scrollbar(true)
                            .child(text(review.to_string()).text_size(scaled_font(11.))),
                    )
                    .child(
                        row()
                            .gap(6.)
                            .child({
                                let diag_state = diag_state.clone();
                                let diag_prepared = diag_prepared.clone();
                                button()
                                    .px(10.)
                                    .py(5.)
                                    .child(
                                        text(tr(language, "diagnostics.write-reviewed"))
                                            .text_size(scaled_font(12.)),
                                    )
                                    .on_click(move || {
                                        let prepared = diag_prepared.lock().unwrap().clone();
                                        match prepared {
                                            Some(prepared) => {
                                                let export_id = prepared.export.export_id.clone();
                                                let dir = std::env::var_os("LOCALAPPDATA")
                                                    .map(std::path::PathBuf::from)
                                                    .unwrap_or_else(std::env::temp_dir)
                                                    .join("WCleaner")
                                                    .join("exports");
                                                let outcome = std::fs::create_dir_all(&dir)
                                                    .map_err(|e| e.to_string())
                                                    .and_then(|()| {
                                                        let path =
                                                            dir.join(format!("{export_id}.json"));
                                                        wcleaner_diagnostics::write_approved_export(
                                                            &path,
                                                            &prepared,
                                                            &prepared.approval(),
                                                        )
                                                        .map(|()| path.display().to_string())
                                                        .map_err(|e| e.to_string())
                                                    });
                                                match outcome {
                                                    Ok(path) => {
                                                        *diag_prepared.lock().unwrap() = None;
                                                        diag_state.set(format!("written {path}"));
                                                    }
                                                    Err(error) => {
                                                        diag_state.set(format!("error {error}"));
                                                    }
                                                }
                                            }
                                            None => {
                                                diag_state.set(String::new());
                                            }
                                        }
                                    })
                            })
                            .child({
                                let diag_state = diag_state.clone();
                                let diag_prepared = diag_prepared.clone();
                                button()
                                    .px(10.)
                                    .py(5.)
                                    .child(
                                        text(tr(language, "diagnostics.discard"))
                                            .text_size(scaled_font(12.)),
                                    )
                                    .on_click(move || {
                                        *diag_prepared.lock().unwrap() = None;
                                        diag_state.set(String::new());
                                    })
                            }),
                    );
            } else {
                // terminal outcome: "written <path>" or "error <detail>"
                let label = if let Some(path) = diag_state_text.strip_prefix("written ") {
                    wcleaner_core::resources::trf(language, "diagnostics.written", &[path])
                } else {
                    wcleaner_core::resources::trf(
                        language,
                        "diagnostics.failed",
                        &[diag_state_text
                            .strip_prefix("error ")
                            .unwrap_or(diag_state_text)],
                    )
                };
                let diag_state = diag_state.clone();
                section = section
                    .child(text(label).text_size(scaled_font(12.)))
                    .child(
                        row().gap(6.).child(
                            button()
                                .px(10.)
                                .py(5.)
                                .child(
                                    text(tr(language, "diagnostics.dismiss"))
                                        .text_size(scaled_font(12.)),
                                )
                                .on_click(move || {
                                    diag_state.set(String::new());
                                }),
                        ),
                    );
            }
            section
        })
        .child(text(tr(language, "settings.visibility")).text_size(scaled_font(15.)))
        .child(row().gap(6.).children_vec(visibility_rows))
        .child(text(tr(language, "settings.note")).text_size(scaled_font(12.)))
        .child(text(status_text.to_string()).text_size(scaled_font(12.)))
}

/// Build the operator-reviewed diagnostic export for the desktop support
/// surface: same input shape as the CLI export, local review only.
fn build_desktop_diagnostic_export()
-> Result<wcleaner_diagnostics::PreparedDiagnosticExport, wcleaner_diagnostics::DiagnosticError> {
    use wcleaner_diagnostics::{
        DiagnosticApplication, DiagnosticEntry, DiagnosticInput, DiagnosticSection,
        DiagnosticSystem, prepare_export,
    };
    let generated = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut sections = vec![DiagnosticSection {
        section_id: "export-notice".into(),
        title: "Export notice".into(),
        entries: vec![DiagnosticEntry::Text {
            label: "boundary".into(),
            value: "local review export only; no automatic upload or telemetry".into(),
        }],
    }];
    let database = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("WCleaner")
        .join("wcleaner.db");
    if database.exists()
        && let Ok(section) =
            wcleaner_diagnostics::operation_history_section_from_store(&database, 100)
    {
        sections.push(section);
    }
    let input = DiagnosticInput {
        export_id: format!("diagnostics-{generated}-{}", std::process::id()),
        generated_epoch_seconds: generated,
        application: DiagnosticApplication {
            name: "wcleaner".into(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            commit: None,
        },
        system: DiagnosticSystem {
            os_product: std::env::var("OS").unwrap_or_else(|_| "Windows".into()),
            os_version: "desktop".into(),
            os_build: wcleaner_windows::os_build_number().unwrap_or(0),
            architecture: std::env::consts::ARCH.to_string(),
            machine_name: std::env::var("COMPUTERNAME").ok(),
        },
        user_names: std::env::var("USERNAME").into_iter().collect(),
        sections,
    };
    prepare_export(input)
}

/// Index module ids whose topics are relevant to each desktop module. The
/// help index tags topics by task area rather than shell module, so one
/// shell module often draws on several task areas.
fn module_help_ids(module: &DesktopModule) -> &'static [&'static str] {
    match module {
        DesktopModule::Programs => &["programs", "uninstaller", "leftovers"],
        DesktopModule::Hunter => &["hunter"],
        DesktopModule::WindowsApps => &["windows-apps"],
        DesktopModule::OperationHistory => &["history"],
        DesktopModule::BrowserExtensions => &["browser"],
        DesktopModule::BrowserCleaner => &["browser", "privacy"],
        DesktopModule::Backups => &["backup-manager", "recovery"],
        DesktopModule::JunkFiles => &["junk", "erasure"],
        DesktopModule::Tools => &["windows-tools"],
        DesktopModule::Autoruns => &["startup"],
        DesktopModule::TraceLogs => &["traced-programs"],
        DesktopModule::Settings => &["support"],
    }
}

fn module_shell(
    title: String,
    query: Signal<String>,
    status: &str,
    content: View,
    language: &str,
) -> View {
    column()
        .w_full()
        .h_full()
        .p(16.)
        .gap(12.)
        .child(text(title).text_size(scaled_font(24.)))
        .child(text_input(tr(language, "action.search"), query).w(420.))
        .child(text(status.to_string()).text_size(scaled_font(12.)))
        .child(content)
}

/// Match an inventory entry against the locally cached signed catalog.
/// Purely offline; honest reporting when no signed cache exists.
fn match_catalog_entry(entry: &InstallEntry) -> String {
    let trust_path = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("WCleaner")
        .join("catalog-trusted-keys.json");
    let keys = match wcleaner_catalog::load_trusted_key_store(&trust_path) {
        Ok(keys) => keys,
        Err(_) => {
            return wcleaner_core::resources::tr(
                &wcleaner_core::settings::load_settings().language,
                "status.catalog-no-keys",
            );
        }
    };
    let cache_root = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("WCleaner")
        .join("CatalogCache");
    let cache = wcleaner_catalog::CatalogCache::new(cache_root);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let cached = match cache.load_last_known_good(&keys, now) {
        Ok(cached) => cached,
        Err(_) => {
            return wcleaner_core::resources::tr(
                &wcleaner_core::settings::load_settings().language,
                "status.catalog-no-cache",
            );
        }
    };
    let matcher = wcleaner_catalog_matching::CatalogMatcher::from_cached(&cached);
    let query = wcleaner_catalog_matching::InstalledProgramQuery {
        product_id: None,
        display_name: entry.display_name.clone(),
        version: entry.version.clone(),
        locale: None,
        architecture: None,
    };
    let report = matcher.match_program(&query);
    use wcleaner_catalog_matching::{CatalogMatchOutcome, MatchRecommendation};
    let outcome = match &report.outcome {
        CatalogMatchOutcome::Exact { .. } => "exact catalog match found".to_string(),
        CatalogMatchOutcome::Ambiguous { candidates } => {
            format!("{} candidate(s) need review", candidates.len())
        }
        CatalogMatchOutcome::Mismatched { candidates } => {
            format!("{} mismatched candidate(s)", candidates.len())
        }
        CatalogMatchOutcome::Revoked { .. } => "matching catalog record is revoked".to_string(),
        CatalogMatchOutcome::NoMatch { .. } => "no catalog match".to_string(),
    };
    let recommendation = match report.recommendation {
        MatchRecommendation::UseCatalogTrace => "catalog trace usable",
        MatchRecommendation::ReviewCatalogCandidates => "review candidates",
        MatchRecommendation::ReviewMismatchedRecords => "review mismatches",
        MatchRecommendation::DoNotReplayRevokedRecord => "do not replay revoked record",
        MatchRecommendation::FallbackToLocalTraceOrForcedReview => {
            "fall back to local trace or forced review"
        }
    };
    format!(
        "Catalog: {} for '{}' ({})",
        outcome, entry.display_name, recommendation
    )
}

fn browser_extensions_list(
    report: Rc<wcleaner_browser::BrowserInventoryReport>,

    search: &str,

    exec: Option<Rc<DesktopExec>>,

    armed_removal: Signal<Option<String>>,

    language: &str,
) -> View {
    let filtered = report
        .extensions
        .iter()
        .filter(|entry| {
            search.is_empty()
                || entry
                    .name
                    .as_deref()
                    .unwrap_or(&entry.extension_id)
                    .to_lowercase()
                    .contains(search)
                || entry.extension_id.to_lowercase().contains(search)
                || format!("{:?}", entry.browser)
                    .to_lowercase()
                    .contains(search)
        })
        .take(200)
        .cloned()
        .collect::<Vec<_>>();

    let rows = filtered
        .into_iter()
        .map(|entry| {
            let removable =
                entry.browser == wcleaner_browser::BrowserKind::Firefox && !entry.managed_or_policy;
            let base = row()
                .w_full()
                .px(10.)
                .py(8.)
                .gap(12.)
                .items_center()
                .child(
                    column()
                        .grow()
                        .flex_basis(0.)
                        .overflow_hidden()
                        .gap(2.)
                        .child(
                            text(
                                entry
                                    .name
                                    .clone()
                                    .unwrap_or_else(|| entry.extension_id.clone()),
                            )
                            .text_size(scaled_font(15.)),
                        )
                        .child(
                            text(format!(
                                "{:?} · {} · {}",
                                entry.browser,
                                entry
                                    .profile_name
                                    .clone()
                                    .unwrap_or_else(|| entry.profile_id.clone()),
                                entry.version.clone().unwrap_or_default()
                            ))
                            .text_size(scaled_font(12.)),
                        ),
                )
                .child(
                    text(if entry.managed_or_policy {
                        "Managed"
                    } else if entry.enabled {
                        "Enabled"
                    } else {
                        "Disabled"
                    })
                    .w(90.)
                    .shrink_0()
                    .text_size(scaled_font(13.)),
                );
            // Two-click destructive consent, same as Programs rows; removal is
            // only offered for Firefox entries because Chromium Secure
            // Preferences is tamper-signed.
            if let Some(exec) = exec.clone().filter(|_| removable) {
                let stable_id = entry.stable_id.clone();
                let armed_now = armed_removal
                    .with_untracked(|armed| armed.as_deref() == Some(stable_id.as_str()));
                let armed_state = armed_removal.clone();
                let row_id = stable_id.clone();
                base.child(
                    button()
                        .px(10.)
                        .py(5.)
                        .child(
                            text(if armed_now {
                                tr(language, "storeapps.confirm-removal")
                            } else {
                                tr(language, "storeapps.remove")
                            })
                            .text_size(scaled_font(13.)),
                        )
                        .on_click(move || {
                            let row_id_click = row_id.clone();
                            let is_armed = armed_state.with_untracked(|armed| {
                                armed.as_deref() == Some(row_id_click.as_str())
                            });
                            if !is_armed {
                                armed_state.set(Some(row_id_click));
                                return;
                            }
                            armed_state.set(None);
                            let removal_id = row_id_click.clone();
                            spawn_autoruns_operation(
                                &exec,
                                format!("Removing Firefox extension {removal_id}..."),
                                move || execute_firefox_extension_removal(&removal_id),
                            );
                        }),
                )
            } else {
                base
            }
        })
        .collect::<Vec<_>>();

    column()
        .w_full()
        .h_full()
        .gap(6.)
        .child(text(wcleaner_core::resources::trf(
            language,
            "extensions.counts-note",
            &[&rows.len().to_string()],
        )))
        .children_vec(rows)
}

#[derive(Clone)]

struct BrowserPrivacyRow {
    browser: String,

    profile_id: String,

    category: &'static str,

    path: String,

    entries: usize,

    reclaimable_bytes: u64,

    browser_running: bool,
}

#[derive(Clone)]

struct BackupRow {
    kind: &'static str,

    backup_id: String,

    operation_id: String,

    source: String,

    detail: String,

    verification: String,

    created_epoch_seconds: u64,
}

fn load_backup_rows() -> Vec<BackupRow> {
    let vault = std::env::var_os("WCLEANER_BACKUP_VAULT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::Path::new(r"C:\ProgramData")
                .join("WCleaner")
                .join("BackupVault")
        });

    let mut rows = Vec::new();

    if let Ok(catalog) = wcleaner_backup::list_file_backups_unverified(&vault) {
        rows.extend(catalog.backups.into_iter().map(|backup| {
            // Verification hashes the full backup payload, so it cannot run
            // inside the startup inventory load: a large vault would block the
            // entire desktop inventory for minutes. Restore paths re-verify
            // on demand before any mutation, which is also fresher evidence.
            let verification = "deferred".to_string();

            BackupRow {
                kind: "file",

                backup_id: backup.backup_id,

                operation_id: backup.operation_id,

                detail: format!("{} entries", backup.entries.len()),

                verification,

                source: backup.original_path,

                created_epoch_seconds: backup.created_epoch_seconds,
            }
        }));

        rows.extend(
            catalog
                .corrupt_backup_ids
                .into_iter()
                .map(|backup_id| BackupRow {
                    kind: "file",

                    detail: "corrupt backup".into(),

                    backup_id,

                    operation_id: "unknown".into(),

                    verification: "corrupt catalog entry".into(),

                    source: "unavailable".into(),

                    created_epoch_seconds: 0,
                }),
        );
    }

    if let Ok(catalog) = wcleaner_backup::registry::list_registry_backups_unverified(&vault) {
        rows.extend(catalog.backups.into_iter().map(|backup| {
            let verification = "deferred".to_string();

            BackupRow {
                kind: "registry",

                backup_id: backup.backup_id,

                operation_id: backup.operation_id,

                detail: format!("{:?} · hash {}", backup.view, &backup.snapshot_sha256[..8]),

                verification,

                source: backup.key_path,

                created_epoch_seconds: backup.created_epoch_seconds,
            }
        }));

        rows.extend(
            catalog
                .corrupt_backup_ids
                .into_iter()
                .map(|backup_id| BackupRow {
                    kind: "registry",

                    detail: "corrupt backup".into(),

                    backup_id,

                    operation_id: "unknown".into(),

                    verification: "corrupt catalog entry".into(),

                    source: "unavailable".into(),

                    created_epoch_seconds: 0,
                }),
        );
    }

    rows.sort_by_key(|row| std::cmp::Reverse(row.created_epoch_seconds));

    rows
}

fn junk_files_list(
    inventory: Rc<JunkInventory>,
    search: &str,
    exec: Option<Rc<DesktopExec>>,
    armed_clean: Signal<Option<String>>,
    language: &str,
) -> View {
    let filtered = inventory
        .rows
        .iter()
        .filter(|candidate| search.is_empty() || candidate.path.to_lowercase().contains(search))
        .take(200)
        .cloned()
        .collect::<Vec<_>>();

    let rows = filtered
        .into_iter()
        .map(|candidate| {
            let disposition = format!("{:?}", candidate.assessment.disposition);

            row().w_full().px(10.).py(8.).gap(12.).items_center().child(
                column()
                    .grow()
                    .flex_basis(0.)
                    .overflow_hidden()
                    .gap(2.)
                    .child(text(candidate.path).text_size(scaled_font(14.)))
                    .child(
                        text(wcleaner_core::resources::trf(
                            language,
                            "junk.bytes-line",
                            &[
                                &disposition,
                                &candidate.logical_bytes.to_string(),
                                &candidate.reclaimable_bytes.to_string(),
                            ],
                        ))
                        .text_size(scaled_font(12.)),
                    ),
            )
        })
        .collect::<Vec<_>>();

    column()
        .w_full()
        .h_full()
        .gap(6.)
        .child(text(format!(
            "{} junk files shown ({} automatic eligible) from {} eligible bytes; {} scan issues{}; results capped at 200",
            rows.len(),
            inventory.automatic_targets.len(),
            inventory.eligible_bytes,
            inventory.issue_count,
            if inventory.truncated {
                "; scan truncated"
            } else {
                ""
            }
        )))
        .child({
            // Two-click destructive consent on the exact scan-result set: the
            // arming key is the scan-result seed, so a rescan invalidates any
            // pending confirmation instead of reusing stale consent.
            if let Some(exec) = exec.clone() {
                let seed = inventory.target_seed.clone();
                let target_count = inventory.automatic_targets.len();
                let armed_now =
                    armed_clean.with_untracked(|armed| armed.as_deref() == Some(seed.as_str()));
                let armed_state = armed_clean.clone();
                let targets = inventory.automatic_targets.clone();
                let seed_click = seed.clone();
                let cleaning_text = wcleaner_core::resources::trf(
                    language,
                    "junk.cleaning",
                    &[&target_count.to_string()],
                );
                let confirm_text = wcleaner_core::resources::trf(
                    language,
                    "junk.confirm-cleanup",
                    &[&target_count.to_string()],
                );
                let clean_text = wcleaner_core::resources::trf(
                    language,
                    "junk.clean-count",
                    &[&target_count.to_string()],
                );
                button()
                    .px(10.)
                    .py(5.)
                    .disabled(target_count == 0)
                    .child(
                        text(if armed_now { confirm_text } else { clean_text })
                        .text_size(scaled_font(13.)),
                    )
                    .on_click(move || {
                        let seed_now = seed_click.clone();
                        let is_armed = armed_state
                            .with_untracked(|armed| armed.as_deref() == Some(seed_now.as_str()));
                        if !is_armed {
                            armed_state.set(Some(seed_now));
                            return;
                        }
                        armed_state.set(None);
                        let operation_targets = targets.clone();
                        let operation_seed = seed_click.clone();
                        spawn_autoruns_operation(
                            &exec,
                            cleaning_text.clone(),
                            move || execute_junk_cleanup(operation_targets, operation_seed),
                        );
                    })
            } else {
                text(wcleaner_core::resources::tr(
                    &wcleaner_core::settings::load_settings().language,
                    "status.worker-offline",
                ))
                .text_size(scaled_font(12.))
            }
        })
        .children_vec(rows)
}

fn backup_list(
    backups: Rc<Vec<BackupRow>>,
    search: &str,
    exec: Option<Rc<DesktopExec>>,
    armed_restore: Signal<Option<String>>,

    language: &str,
) -> View {
    let filtered = backups
        .iter()
        .filter(|backup| {
            search.is_empty()
                || backup.backup_id.to_lowercase().contains(search)
                || backup.operation_id.to_lowercase().contains(search)
                || backup.source.to_lowercase().contains(search)
        })
        .take(200)
        .cloned()
        .collect::<Vec<_>>();

    let rows = filtered
        .into_iter()
        .map(|backup| {
            row()
                .w_full()
                .px(10.)
                .py(8.)
                .gap(12.)
                .items_center()
                .child(
                    column()
                        .grow()
                        .flex_basis(0.)
                        .overflow_hidden()
                        .gap(2.)
                        .child(text(backup.source.clone()).text_size(scaled_font(15.)))
                        .child(
                            text(wcleaner_core::resources::trf(
                                language,
                                "backup.item-line",
                                &[
                                    backup.kind,
                                    &backup.detail,
                                    &backup.verification,
                                    &backup.operation_id,
                                ],
                            ))
                            .text_size(scaled_font(12.)),
                        ),
                )
                .child(
                    text(backup.backup_id.clone())
                        .w(220.)
                        .text_size(scaled_font(12.)),
                )
                .child({
                    // Two-click destructive consent. Restore is conflict-safe
                    // but still reintroduces removed leftover payload, so the
                    // first click arms the exact row and only the second runs.
                    if let Some(exec) = exec.clone() {
                        let backup_id = backup.backup_id.clone();
                        let armed_now = armed_restore
                            .with_untracked(|armed| armed.as_deref() == Some(backup_id.as_str()));
                        let armed_state = armed_restore.clone();
                        let row_for_click = backup.clone();
                        let restoring_text = wcleaner_core::resources::trf(
                            language,
                            "history.restoring",
                            &[&backup.backup_id],
                        );
                        button()
                            .px(10.)
                            .py(5.)
                            .disabled(row_for_click.verification != "verified")
                            .child(
                                text(if armed_now {
                                    tr(language, "action.confirm-item-restore")
                                } else {
                                    tr(language, "action.restore-item")
                                })
                                .text_size(scaled_font(13.)),
                            )
                            .on_click(move || {
                                let row_id = row_for_click.backup_id.clone();
                                let is_armed = armed_state.with_untracked(|armed| {
                                    armed.as_deref() == Some(row_id.as_str())
                                });
                                if !is_armed {
                                    armed_state.set(Some(row_id));
                                    return;
                                }
                                armed_state.set(None);
                                let operation_row = row_for_click.clone();
                                spawn_autoruns_operation(
                                    &exec,
                                    restoring_text.clone(),
                                    move || execute_backup_restore(operation_row),
                                );
                            })
                    } else {
                        button().px(10.).py(5.).disabled(true).child(
                            text(tr(language, "action.restore-item")).text_size(scaled_font(13.)),
                        )
                    }
                })
                .child({
                    // Operation restore uses the same journal and conflict
                    // policy as the CLI remainder rollback. Its arming key is
                    // the exact operation ID rather than a row backup ID.
                    if let Some(exec) = exec.clone() {
                        let operation_key = format!("operation:{}", backup.operation_id);
                        let armed_now = armed_restore.with_untracked(|armed| {
                            armed.as_deref() == Some(operation_key.as_str())
                        });
                        let armed_state = armed_restore.clone();
                        let row_for_click = backup.clone();
                        let restoring_text = wcleaner_core::resources::trf(
                            language,
                            "backup.restoring-operation",
                            &[&backup.operation_id],
                        );
                        button()
                            .px(10.)
                            .py(5.)
                            .disabled(
                                row_for_click.verification != "verified"
                                    || row_for_click.operation_id == "unknown",
                            )
                            .child(
                                text(if armed_now {
                                    tr(language, "action.confirm-operation-restore")
                                } else {
                                    tr(language, "action.restore-operation")
                                })
                                .text_size(scaled_font(13.)),
                            )
                            .on_click(move || {
                                let row_id = operation_key.clone();
                                let is_armed = armed_state.with_untracked(|armed| {
                                    armed.as_deref() == Some(row_id.as_str())
                                });
                                if !is_armed {
                                    armed_state.set(Some(row_id));
                                    return;
                                }
                                armed_state.set(None);
                                let operation_row = row_for_click.clone();
                                spawn_autoruns_operation(
                                    &exec,
                                    restoring_text.clone(),
                                    move || execute_backup_operation_rollback(operation_row),
                                );
                            })
                    } else {
                        button().px(10.).py(5.).disabled(true).child(
                            text(tr(language, "action.restore-operation"))
                                .text_size(scaled_font(13.)),
                        )
                    }
                })
        })
        .collect::<Vec<_>>();

    column()
        .w_full()
        .h_full()
        .gap(6.)
        .child(text(wcleaner_core::resources::trf(
            language,
            "backups.counts-note",
            &[&rows.len().to_string()],
        )))
        .child(text(tr(language, "backups.rollback-note")).text_size(scaled_font(12.)))
        .children_vec(rows)
}

// A process start has no inventory refresh phase. Keep its outcome visible
// and release the busy signal even when the worker or queue fails.
fn spawn_tool_launch(
    exec: &DesktopExec,
    in_progress: String,
    operation: impl FnOnce() -> Result<String, String> + Send + 'static,
) {
    if exec.running.with_untracked(|running| *running) {
        return;
    }
    let job = match exec.pool.spawn(operation) {
        Ok(job) => job,
        Err(error) => {
            exec.status.set(wcleaner_core::resources::trf(
                &wcleaner_core::settings::load_settings().language,
                "status.windows-tool-queue-error",
                &[&error.to_string()],
            ));
            return;
        }
    };
    exec.running.set(true);
    exec.status.set(in_progress);
    let status = exec.status.clone();
    let running = exec.running.clone();
    exec.tasks.spawn(async move {
        let message = match job.await {
            Ok(Ok(message) | Err(message)) => message,
            Err(error) => format!("Windows tool launch failed: {error}"),
        };
        running.set(false);
        status.set(message);
    });
}

fn windows_tools_list(
    offset: Signal<f32>,
    tools: Rc<Vec<wcleaner_windows::WindowsToolStatus>>,
    tools_error: Option<String>,
    search: &str,
    exec: Option<Rc<DesktopExec>>,
    language: &str,
) -> View {
    let filtered = tools
        .iter()
        .filter(|tool| {
            search.is_empty()
                || tool.spec.name.to_lowercase().contains(search)
                || tool.spec.id.to_lowercase().contains(search)
        })
        .cloned()
        .collect::<Vec<_>>();
    let tool_count = filtered.len();
    let launch_controls_enabled = exec.is_some();
    let mut rows = Vec::new();

    if let Some(error) = tools_error {
        rows.push(
            row().w_full().px(10.).py(8.).child(
                text(wcleaner_core::resources::trf(
                    language,
                    "tools.load-error",
                    &[&error],
                ))
                .text_size(scaled_font(12.)),
            ),
        );
    }

    for tool in filtered {
        let can_launch = tool.available;
        let launch_spec =
            wcleaner_core::windows_tools::WindowsToolLaunchSpec::for_tool(tool.spec.id.clone());
        let needs_confirmation =
            wcleaner_core::windows_tools::resolve_windows_tool_launch(&tool.spec, &launch_spec)
                .map(|invocation| invocation.confirmation_required)
                .unwrap_or(tool.spec.changes_system_state);
        let exec_for_click = exec.clone();
        let tool_for_click = tool.clone();
        let cancelled_text =
            wcleaner_core::resources::trf(language, "tools.launch-cancelled", &[&tool.spec.name]);
        let launching_text =
            wcleaner_core::resources::trf(language, "tools.launching", &[&tool.spec.name]);

        rows.push(
            row()
                .w_full()
                .px(10.)
                .py(8.)
                .gap(12.)
                .items_center()
                .child(
                    column()
                        .grow()
                        .flex_basis(0.)
                        .overflow_hidden()
                        .gap(2.)
                        .child(text(tool.spec.name.clone()).text_size(scaled_font(15.)))
                        .child(
                            text(format!(
                                "{}{} · {}",
                                if tool.spec.origin
                                    == wcleaner_core::windows_tools::WindowsToolOrigin::Custom
                                {
                                    "custom · "
                                } else {
                                    ""
                                },
                                if tool.spec.requires_elevation {
                                    "elevation expected · "
                                } else {
                                    ""
                                },
                                tool.availability_detail
                            ))
                            .text_size(scaled_font(12.)),
                        )
                        .child(
                            text(format!(
                                "{} · {}",
                                tool.spec.side_effect, tool.spec.completion_behavior
                            ))
                            .text_size(scaled_font(12.)),
                        )
                        .child(
                            text(format!(
                                "{}{}",
                                tool.spec.help_summary,
                                tool.spec
                                    .manual_section
                                    .as_deref()
                                    .map(|section| format!(" · manual section {section}"))
                                    .unwrap_or_default()
                            ))
                            .text_size(scaled_font(12.)),
                        ),
                )
                .child(
                    button()
                        .px(10.)
                        .py(5.)
                        .disabled(!can_launch || !launch_controls_enabled)
                        .child(text(if can_launch {
                            if needs_confirmation {
                                tr(language, "tools.confirm-launch")
                            } else {
                                tr(language, "tools.launch")
                            }
                        } else {
                            tr(language, "tools.unavailable")
                        }))
                        .on_click(move || {
                            let Some(exec) = exec_for_click.clone() else {
                                return;
                            };
                            let tool = tool_for_click.clone();
                            let launch_spec = launch_spec.clone();
                            if needs_confirmation
                                && !wcleaner_windows::confirm_windows_tool_state_change(
                                    &tool.spec.name,
                                    &tool.spec.side_effect,
                                )
                            {
                                exec.status.set(cancelled_text.clone());
                                return;
                            }
                            spawn_tool_launch(
                                &exec,
                                launching_text.clone(),
                                move || {
                                    wcleaner_engine::windows_tools::validate_windows_tool_launch(
                                        &launch_spec,
                                        needs_confirmation,
                                    )
                                    .map_err(|error| error.to_string())?;
                                    let mut store = wcleaner_storage::Store::open(
                                        desktop_history_database(),
                                    )
                                    .map_err(|error| {
                                        format!(
                                            "Windows tool launch history unavailable; no process started: {error}"
                                        )
                                    })?;
                                    wcleaner_engine::windows_tools::launch_windows_tool(
                                        &launch_spec,
                                        &tool,
                                        needs_confirmation,
                                        Some(&mut store),
                                    )
                                    .map(|outcome| {
                                        let process = outcome
                                            .process_id
                                            .map(|process_id| format!("pid {process_id}"))
                                            .unwrap_or_else(|| {
                                                "process id unavailable".into()
                                            });
                                        let elevation = if outcome.elevation_brokered {
                                            "through the authenticated elevated helper"
                                        } else {
                                            "directly"
                                        };
                                        let history = if let Some(error) = outcome.history_error {
                                            format!("; history recording degraded: {error}")
                                        } else {
                                            "; journaled as process-start evidence".into()
                                        };
                                        let inventory_warning = outcome
                                            .inventory_warning
                                            .map(|warning| format!("; {warning}"))
                                            .unwrap_or_default();
                                        format!(
                                            "{} process started ({process}, {elevation}){history}{inventory_warning}; launch only - completion/repair not evaluated",
                                            tool.spec.name
                                        )
                                    })
                                    .map_err(|error| {
                                        format!("{} launch failed: {error}", tool.spec.name)
                                    })
                                },
                            );
                        }),
                ),
        );
    }

    column()
        .w_full()
        .h_full()
        .gap(6.)
        .child(text(wcleaner_core::resources::trf(
            language,
            "tools.shown-note",
            &[&tool_count.to_string()],
        )))
        .child(
            scroll(offset)
                .w_full()
                .h_full()
                .scrollbar(true)
                .children_vec(rows),
        )
}

fn autoruns_list(
    entries: Rc<Vec<wcleaner_windows::StartupEntry>>,

    services: Rc<Vec<wcleaner_windows::ServiceEntry>>,

    scheduled_tasks: Rc<Vec<wcleaner_windows::ScheduledTaskEntry>>,

    search: &str,

    exec: Option<Rc<DesktopExec>>,

    language: &str,
) -> View {
    let filtered = entries
        .iter()
        .filter(|entry| {
            !entry.source.starts_with("service:") && !entry.source.starts_with("scheduled-task:")
        })
        .filter(|entry| {
            search.is_empty()
                || entry.name.to_lowercase().contains(search)
                || entry.command.to_lowercase().contains(search)
                || entry.source.to_lowercase().contains(search)
        })
        .take(200)
        .cloned()
        .collect::<Vec<_>>();

    let filtered_services = services
        .iter()
        .filter(|entry| {
            search.is_empty()
                || entry.name.to_lowercase().contains(search)
                || entry.display_name.to_lowercase().contains(search)
                || entry
                    .path_name
                    .as_deref()
                    .unwrap_or("")
                    .to_lowercase()
                    .contains(search)
        })
        .take(100)
        .cloned()
        .collect::<Vec<_>>();

    let filtered_tasks = scheduled_tasks
        .iter()
        .filter(|entry| {
            search.is_empty()
                || entry.task_name.to_lowercase().contains(search)
                || entry.task_path.to_lowercase().contains(search)
                || entry
                    .author
                    .as_deref()
                    .unwrap_or("")
                    .to_lowercase()
                    .contains(search)
        })
        .take(100)
        .cloned()
        .collect::<Vec<_>>();

    let startup_count = filtered.len();

    let service_count = filtered_services.len();

    let task_count = filtered_tasks.len();

    let mut rows = Vec::new();

    rows.push(text(tr(language, "autoruns.startup-entries")).text_size(scaled_font(15.)));

    rows.extend(filtered.into_iter().map(|entry| {
        let toggleable = entry.registry_view.is_some();
        let enabled = entry.enabled;
        let enabled_text = text(tr(
            language,
            if enabled {
                "autoruns.enabled"
            } else {
                "autoruns.disabled"
            },
        ))
        .w(90.)
        .shrink_0()
        .text_size(scaled_font(13.));
        let base = row()
            .w_full()
            .px(10.)
            .py(8.)
            .gap(12.)
            .items_center()
            .child(
                column()
                    .grow()
                    .flex_basis(0.)
                    .overflow_hidden()
                    .gap(2.)
                    .child(text(entry.name.clone()).text_size(scaled_font(15.)))
                    .child(
                        text(if let Some(publisher) = entry.publisher.clone() {
                            format!("{publisher} · {}", entry.command)
                        } else {
                            entry.command.clone()
                        })
                        .text_size(scaled_font(12.)),
                    ),
            )
            .child(enabled_text);
        if let Some(exec) = exec.clone().filter(|_| toggleable) {
            let entry_for_click = entry.clone();
            let in_progress = wcleaner_core::resources::trf(
                language,
                if enabled {
                    "autoruns.enabling-entry"
                } else {
                    "autoruns.disabling-entry"
                },
                &[&entry_for_click.name],
            );
            base.child(
                button()
                    .px(10.)
                    .py(5.)
                    .child(
                        text(tr(
                            language,
                            if enabled {
                                "autoruns.disable"
                            } else {
                                "autoruns.enable"
                            },
                        ))
                        .text_size(scaled_font(13.)),
                    )
                    .on_click(move || {
                        spawn_autoruns_operation(&exec, in_progress.clone(), {
                            let entry_operation = entry_for_click.clone();
                            move || execute_startup_state_toggle(&entry_operation, !enabled)
                        });
                    }),
            )
        } else {
            base
        }
    }));

    rows.push(text(tr(language, "autoruns.services")).text_size(scaled_font(15.)));

    rows.extend(filtered_services.into_iter().map(|entry| {
        let protected = wcleaner_windows::service_protection_reason(&entry.name).is_some();
        let base = row()
            .w_full()
            .px(10.)
            .py(8.)
            .gap(12.)
            .items_center()
            .child(
                column()
                    .grow()
                    .flex_basis(0.)
                    .overflow_hidden()
                    .gap(2.)
                    .child(text(entry.display_name.clone()).text_size(scaled_font(15.)))
                    .child(
                        text(format!(
                            "{} · {} · {} · {}",
                            entry.name,
                            entry
                                .publisher
                                .clone()
                                .unwrap_or_else(|| tr(language, "autoruns.publisher-unknown")),
                            entry.start_mode,
                            entry.path_name.clone().unwrap_or_default()
                        ))
                        .text_size(scaled_font(12.)),
                    ),
            )
            .child(
                text(if protected {
                    wcleaner_core::resources::trf(
                        language,
                        "autoruns.protected-suffix",
                        &[&entry.state],
                    )
                } else {
                    entry.state.clone()
                })
                .w(120.)
                .text_size(scaled_font(13.)),
            );
        // Start-type cycling: each click moves one step towards a safer or
        // more available configuration through the journaled engine.
        let mode = entry.start_mode.to_ascii_lowercase();
        let next = if mode.starts_with("auto") {
            Some((
                wcleaner_windows::SERVICE_START_TYPE_MANUAL,
                "manual",
                tr(language, "autoruns.set-manual"),
            ))
        } else if mode.starts_with("manual") || mode.starts_with("demand") {
            Some((
                wcleaner_windows::SERVICE_START_TYPE_DISABLED,
                "disabled",
                tr(language, "autoruns.set-disabled"),
            ))
        } else if mode.starts_with("disab") {
            Some((
                wcleaner_windows::SERVICE_START_TYPE_AUTOMATIC,
                "automatic",
                tr(language, "autoruns.set-automatic"),
            ))
        } else {
            None
        };
        if let (Some(exec), Some((value, label, caption))) =
            (exec.clone().filter(|_| !protected), next)
        {
            let entry_for_click = entry.clone();
            let in_progress = wcleaner_core::resources::trf(
                language,
                "autoruns.setting-start-type",
                &[&entry_for_click.name, &caption],
            );
            base.child(
                button()
                    .px(10.)
                    .py(5.)
                    .child(text(caption.clone()).text_size(scaled_font(13.)))
                    .on_click(move || {
                        let entry_operation = entry_for_click.clone();
                        spawn_autoruns_operation(&exec, in_progress.clone(), move || {
                            execute_service_start_type(&entry_operation, value, label)
                        });
                    }),
            )
        } else {
            base
        }
    }));

    rows.push(text(tr(language, "autoruns.scheduled-tasks")).text_size(scaled_font(15.)));

    rows.extend(filtered_tasks.into_iter().map(|entry| {
        let protected =
            wcleaner_windows::scheduled_task_protection_reason(&entry.task_path, &entry.task_name)
                .is_some();
        let base = row()
            .w_full()
            .px(10.)
            .py(8.)
            .gap(12.)
            .items_center()
            .child(
                column()
                    .grow()
                    .flex_basis(0.)
                    .overflow_hidden()
                    .gap(2.)
                    .child(text(entry.task_name.clone()).text_size(scaled_font(15.)))
                    .child(
                        text(format!(
                            "{} · {}",
                            entry.task_path,
                            entry.author.clone().unwrap_or_default()
                        ))
                        .text_size(scaled_font(12.)),
                    ),
            )
            .child(
                text(if protected {
                    wcleaner_core::resources::trf(
                        language,
                        "autoruns.protected-suffix",
                        &[&entry.state],
                    )
                } else {
                    entry.state.clone()
                })
                .w(120.)
                .text_size(scaled_font(13.)),
            );
        let disabled = entry.state.to_ascii_lowercase().contains("disabled");
        if let Some(exec) = exec.clone().filter(|_| !protected) {
            let entry_for_click = entry.clone();
            let in_progress = wcleaner_core::resources::trf(
                language,
                if disabled {
                    "autoruns.enabling-task"
                } else {
                    "autoruns.disabling-task"
                },
                &[&entry_for_click.task_name],
            );
            base.child(
                button()
                    .px(10.)
                    .py(5.)
                    .child(
                        text(tr(
                            language,
                            if disabled {
                                "autoruns.enable"
                            } else {
                                "autoruns.disable"
                            },
                        ))
                        .text_size(scaled_font(13.)),
                    )
                    .on_click(move || {
                        let entry_operation = entry_for_click.clone();
                        spawn_autoruns_operation(&exec, in_progress.clone(), move || {
                            execute_scheduled_task_state(&entry_operation, disabled)
                        });
                    }),
            )
        } else {
            base
        }
    }));

    column()
        .w_full()
        .h_full()
        .gap(6.)
        .child(text(wcleaner_core::resources::trf(
            language,
            "autoruns.counts-note",
            &[
                &startup_count.to_string(),
                &service_count.to_string(),
                &task_count.to_string(),
            ],
        )))
        .children_vec(rows)
}

fn load_operation_history() -> Vec<wcleaner_storage::OperationHistoryRecord> {
    let Some(base) = std::env::var_os("LOCALAPPDATA") else {
        return Vec::new();
    };

    let path = std::path::PathBuf::from(base)
        .join("WCleaner")
        .join("history.db");

    if !path.exists() {
        return Vec::new();
    }

    wcleaner_storage::ReadOnlyStore::open_existing(path)
        .and_then(|store| store.operation_history(200))
        .unwrap_or_default()
}

fn hunter_windows_list(
    entries: Rc<Vec<wcleaner_windows::HunterWindowIdentity>>,

    search: &str,

    exec: Option<Rc<DesktopExec>>,

    armed_uninstall: Signal<Option<String>>,

    language: &str,
) -> View {
    let filtered = entries
        .iter()
        .filter(|entry| {
            search.is_empty()
                || entry.title.to_lowercase().contains(search)
                || entry
                    .process_path
                    .as_deref()
                    .unwrap_or("")
                    .to_lowercase()
                    .contains(search)
                || entry
                    .install_matches
                    .iter()
                    .any(|matched| matched.display_name.to_lowercase().contains(search))
        })
        .take(200)
        .cloned()
        .collect::<Vec<_>>();

    let rows = filtered
        .into_iter()
        .map(|entry| {
            let matches = entry
                .install_matches
                .iter()
                .map(|matched| matched.display_name.clone())
                .collect::<Vec<_>>()
                .join(", ");

            row()
                .w_full()
                .px(10.)
                .py(8.)
                .gap(12.)
                .items_center()
                .child(
                    column()
                        .grow()
                        .flex_basis(0.)
                        .overflow_hidden()
                        .gap(2.)
                        .child(text(entry.title).text_size(scaled_font(15.)))
                        .child(
                            text(
                                entry
                                    .process_path
                                    .unwrap_or_else(|| tr(language, "picker.path-unknown")),
                            )
                            .text_size(scaled_font(12.)),
                        ),
                )
                .child(
                    text(if matches.is_empty() {
                        if entry.ambiguous {
                            tr(language, "picker.ambiguous")
                        } else {
                            tr(language, "picker.no-inventory-match")
                        }
                    } else {
                        matches
                    })
                    .w(220.)
                    .text_size(scaled_font(12.)),
                )
                .child({
                    // Two-click destructive consent armed on the exact pid;
                    // execution re-enumerates windows live and refuses if the
                    // window closed, retargeted, or is ambiguous. Only rows
                    // with exactly one install match can execute.
                    if let Some(exec) = exec.clone() {
                        let pid = entry.process_id;
                        let arm_key = format!("hunter-pid-{pid}");
                        let armed_now = armed_uninstall
                            .with_untracked(|armed| armed.as_deref() == Some(arm_key.as_str()));
                        let armed_state = armed_uninstall.clone();
                        let single_match = entry.install_matches.len() == 1;
                        button()
                            .px(10.)
                            .py(5.)
                            .disabled(!single_match)
                            .child(
                                text(if armed_now {
                                    tr(language, "action.confirm-uninstall")
                                } else {
                                    tr(language, "action.uninstall")
                                })
                                .text_size(scaled_font(13.)),
                            )
                            .on_click(move || {
                                let key = arm_key.clone();
                                let is_armed = armed_state
                                    .with_untracked(|armed| armed.as_deref() == Some(key.as_str()));
                                if !is_armed {
                                    armed_state.set(Some(key));
                                    return;
                                }
                                armed_state.set(None);
                                spawn_autoruns_operation(
                                    &exec,
                                    format!("Running hunter uninstall for pid {pid}..."),
                                    move || execute_hunter_uninstall(pid),
                                );
                            })
                    } else {
                        button().px(10.).py(5.).disabled(true).child(
                            text(tr(language, "action.uninstall")).text_size(scaled_font(13.)),
                        )
                    }
                })
        })
        .collect::<Vec<_>>();

    column()
        .w_full()
        .h_full()
        .gap(6.)
        .child(text(format!(
            "{} windows shown; rows with exactly one install match can uninstall; results are capped at 200",
            rows.len()
        )))
        .children_vec(rows)
}

fn windows_apps_list(
    entries: Rc<Vec<wcleaner_windows::StoreAppEntry>>,

    search: &str,

    exec: Option<Rc<DesktopExec>>,

    armed_removal: Signal<Option<String>>,

    language: &str,
) -> View {
    let filtered = entries
        .iter()
        .filter(|entry| {
            search.is_empty()
                || entry.name.to_lowercase().contains(search)
                || entry.publisher.to_lowercase().contains(search)
                || entry.package_full_name.to_lowercase().contains(search)
        })
        .take(200)
        .cloned()
        .collect::<Vec<_>>();

    let rows = filtered
        .into_iter()
        .map(|entry| {
            let removable = !entry.non_removable
                && !entry.system_app
                && !entry.framework
                && !entry.resource_package;
            let base = row()
                .w_full()
                .px(10.)
                .py(8.)
                .gap(12.)
                .items_center()
                .child(
                    column()
                        .grow()
                        .flex_basis(0.)
                        .overflow_hidden()
                        .gap(2.)
                        .child(text(entry.name.clone()).text_size(scaled_font(15.)))
                        .child(text(entry.package_full_name.clone()).text_size(scaled_font(12.))),
                )
                .child(
                    text(entry.version.clone())
                        .w(110.)
                        .text_size(scaled_font(12.)),
                )
                .child(
                    text(if entry.non_removable {
                        tr(language, "storeapps.protected")
                    } else if entry.framework {
                        tr(language, "storeapps.framework")
                    } else {
                        tr(language, "storeapps.removable")
                    })
                    .w(130.)
                    .text_size(scaled_font(12.)),
                );
            // Two-click destructive consent, same as the other modules.
            if let Some(exec) = exec.clone().filter(|_| removable) {
                let package_id = entry.package_full_name.clone();
                let armed_now = armed_removal
                    .with_untracked(|armed| armed.as_deref() == Some(package_id.as_str()));
                let armed_state = armed_removal.clone();
                let row_id = package_id.clone();
                let in_progress =
                    wcleaner_core::resources::trf(language, "storeapps.removing", &[&row_id]);
                base.child(
                    button()
                        .px(10.)
                        .py(5.)
                        .child(
                            text(if armed_now {
                                tr(language, "storeapps.confirm-removal")
                            } else {
                                tr(language, "storeapps.remove")
                            })
                            .text_size(scaled_font(13.)),
                        )
                        .on_click(move || {
                            let row_id_click = row_id.clone();
                            let is_armed = armed_state.with_untracked(|armed| {
                                armed.as_deref() == Some(row_id_click.as_str())
                            });
                            if !is_armed {
                                armed_state.set(Some(row_id_click));
                                return;
                            }
                            armed_state.set(None);
                            let removal_id = row_id_click.clone();
                            spawn_autoruns_operation(&exec, in_progress.clone(), move || {
                                execute_store_app_removal(&removal_id)
                            });
                        }),
                )
            } else {
                base
            }
        })
        .collect::<Vec<_>>();

    column()
        .w_full()
        .h_full()
        .gap(6.)
        .child(text(wcleaner_core::resources::trf(
            language,
            "storeapps.counts-note",
            &[&rows.len().to_string()],
        )))
        .children_vec(rows)
}

/// Localize a journaled operation/item state when it is a known terminal or
/// progress state; unknown future states pass through unchanged rather than
/// being hidden.
fn localized_state(language: &str, state: &str) -> String {
    let key = match state {
        "completed" => Some("history.state-completed"),
        "failed" => Some("history.state-failed"),
        "cancelled" => Some("history.state-cancelled"),
        "running" => Some("history.state-running"),
        "interrupted" => Some("history.state-interrupted"),
        "pending" => Some("history.state-pending"),
        "skipped" => Some("history.state-skipped"),
        _ => None,
    };
    match key {
        Some(key) => tr(language, key),
        None => state.to_string(),
    }
}

fn operation_history_list(
    entries: Rc<Vec<wcleaner_storage::OperationHistoryRecord>>,

    search: &str,

    language: &str,
) -> View {
    let filtered = entries
        .iter()
        .filter(|entry| {
            search.is_empty()
                || entry.operation_id.to_lowercase().contains(search)
                || entry.module.to_lowercase().contains(search)
                || entry.state.to_lowercase().contains(search)
        })
        .take(200)
        .cloned()
        .collect::<Vec<_>>();

    let rows = filtered
        .into_iter()
        .map(|entry| {
            let mut state_counts = std::collections::BTreeMap::new();
            for item in &entry.items {
                *state_counts.entry(item.state.clone()).or_insert(0usize) += 1;
            }
            let state_summary = state_counts
                .iter()
                .map(|(state, count)| format!("{}: {count}", localized_state(language, state)))
                .collect::<Vec<_>>()
                .join(" · ");
            let item_preview = entry
                .items
                .iter()
                .take(8)
                .map(|item| {
                    format!(
                        "{} [{}]",
                        &item.item_key[..item.item_key.len().min(12)],
                        localized_state(language, &item.state)
                    )
                })
                .collect::<Vec<_>>()
                .join(" · ");
            row()
                .w_full()
                .px(10.)
                .py(8.)
                .gap(12.)
                .items_center()
                .child(
                    column()
                        .grow()
                        .flex_basis(0.)
                        .overflow_hidden()
                        .gap(2.)
                        .child(text(entry.operation_id).text_size(scaled_font(15.)))
                        .child(
                            text(format!(
                                "{} · {} · {}",
                                entry.module,
                                entry.account_scope,
                                wcleaner_core::resources::trf(
                                    language,
                                    "history.items-word",
                                    &[&entry.items.len().to_string()],
                                )
                            ))
                            .text_size(scaled_font(12.)),
                        )
                        .child(
                            text(format!(
                                "{} {state_summary}",
                                tr(language, "history.states")
                            ))
                            .text_size(scaled_font(11.)),
                        )
                        .child(
                            text(format!("{} {item_preview}", tr(language, "history.items")))
                                .text_size(scaled_font(11.)),
                        ),
                )
                .child(
                    text(localized_state(language, &entry.state))
                        .w(120.)
                        .text_size(scaled_font(12.)),
                )
                .child(
                    text(format!(
                        "{} {}",
                        tr(language, "history.updated"),
                        entry.updated_epoch_seconds
                    ))
                    .w(150.)
                    .text_size(scaled_font(12.)),
                )
        })
        .collect::<Vec<_>>();

    column()
        .w_full()
        .h_full()
        .gap(6.)
        .child(text(wcleaner_core::resources::trf(
            language,
            "history.counts-note",
            &[&rows.len().to_string()],
        )))
        .children_vec(rows)
}
