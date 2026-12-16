#[path = "evidence.rs"]
mod evidence;
use super::{DesktopExec, programs::format_size, scaled_font, workbench::Ink};
use evidence::{Evidence, Row};
use std::{
    cell::RefCell,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use wcleaner_core::resources::{tr, trf};
use wcleaner_core::{AccountScope, CandidateReason, InstallEntry, ScanIntensity};
use wcleaner_scanner::review::{Item, Review, ReviewOptions, Tree};
use zgx::{
    compose::{RowAlign, prelude::*},
    input::{InputEvent, Key},
    reactive::Signal,
    semantics::Role,
};

const SUMMARY_PAGE: usize = 12;
// A second click in a physical double-click must not hit a newly rendered
// removal button. This UI delay supplements (never replaces) plan validation.
const APPLY_PAUSE: Duration = Duration::from_millis(800);

fn removal_ready(approved_at: Option<Instant>, current: Instant) -> bool {
    approved_at.is_some_and(|stamp| current.saturating_duration_since(stamp) >= APPLY_PAUSE)
}

#[derive(Clone, Copy)]
pub(super) enum Command {
    Open,
    Rescan,
    ToggleAt(usize),
    Dismiss,
    ClosePanel,
    Options,
    Search,
    Fold(usize),
    Cancel,
    Scope,
    Intensity,
    Tree,
    Previous,
    Next,
    Inspect(usize),
    Toggle,
    SelectAll,
    Clear,
    Exclude,
    ClearExclusions,
    Summary,
    Approve,
    Apply,
    Scroll(f32),
}

pub(super) fn shortcut(event: &InputEvent) -> Option<Command> {
    use Command::*;
    let InputEvent::KeyDown {
        key,
        modifiers,
        repeat,
    } = event
    else {
        return None;
    };
    if modifiers.shift || modifiers.meta || modifiers.alt {
        return None;
    }
    let command = match (modifiers.control, key) {
        (false, Key::Function(2)) => Open,
        (false, Key::Function(3)) => Tree,
        (false, Key::Function(4)) => Scope,
        (false, Key::Function(6)) => Intensity,
        (false, Key::Function(7)) => Toggle,
        (false, Key::Function(8)) => SelectAll,
        (false, Key::Function(9)) => Clear,
        (false, Key::Function(10)) => Summary,
        (false, Key::Escape) => Dismiss,
        (true, Key::ArrowUp) => Previous,
        (true, Key::ArrowDown) => Next,
        (true, Key::PageUp) => Scroll(-200.),
        (true, Key::PageDown) => Scroll(200.),
        (true, Key::Enter) => Approve,
        _ => return None,
    };
    (!repeat || matches!(command, Previous | Next | Scroll(_))).then_some(command)
}

#[derive(Clone)]
pub(super) struct ReviewUi {
    screen: Rc<RefCell<Option<Screen>>>,
    pub(super) revision: Signal<u64>,
    offset: Signal<f32>,
    summary_offset: Signal<f32>,
    panel_offset: Signal<f32>,
}

struct Screen {
    entry: InstallEntry,
    review: Review,
    token: Arc<AtomicBool>,
    scanning: bool,
    executing: bool,
    notices: Vec<String>,
    tree: Tree,
    evidence: Evidence,
    focus: Option<Command>,
    summary: bool,
    approved_at: Option<Instant>,
    revealed: bool,
    scan_complete: bool,
    summary_start: usize,
    status: String,
}

impl ReviewUi {
    pub(super) fn new(
        revision: Signal<u64>,
        offset: Signal<f32>,
        summary_offset: Signal<f32>,
        panel_offset: Signal<f32>,
    ) -> Self {
        Self {
            screen: Rc::default(),
            revision,
            offset,
            summary_offset,
            panel_offset,
        }
    }

    pub(super) fn is_open(&self) -> bool {
        self.screen.borrow().is_some()
    }

    pub(super) fn leave_for_inventory(&self) -> bool {
        if self
            .screen
            .borrow()
            .as_ref()
            .is_some_and(|screen| screen.summary || screen.executing)
        {
            return false;
        }
        if self.is_open() {
            self.close();
            self.redraw();
        }
        true
    }

    pub(super) fn close(&self) {
        if let Some(mut screen) = self.screen.borrow_mut().take() {
            screen.token.store(true, Ordering::Release);
            screen.review.cancel();
        }
    }

    fn redraw(&self) {
        self.offset.set(0.);
        self.panel_offset.set(0.);
        self.revision.update(|n| *n += 1);
    }
}

fn scan(
    entry: InstallEntry,
    options: ReviewOptions,
    token: Arc<AtomicBool>,
) -> (Review, Vec<String>) {
    let (locations, mut notices) = if options.scope == AccountScope::AllUsers {
        let report = wcleaner_windows::all_user_profile_search_locations();
        (report.locations, report.skipped)
    } else if options.scope == AccountScope::Machine {
        (vec![], vec![])
    } else {
        (wcleaner_windows::default_profile_search_locations(), vec![])
    };
    let roots = wcleaner_windows::file_scan_roots_for_install_in_locations(&entry, &locations);
    notices.extend(roots.skipped_locations);
    let mut review = Review::new(options);
    review.scan(
        roots.roots,
        wcleaner_windows::registry_scan_roots_for_install(&entry),
        &wcleaner_windows::WindowsRegistryProvider,
        token.clone(),
    );
    let registry = wcleaner_windows::WindowsRegistryBackupIo::default();
    review.capture_identities(
        &wcleaner_core::install_entry_identity_hash(&entry),
        |target| {
            if token.load(Ordering::Acquire) {
                return Err("cancelled".into());
            }
            if matches!(target, wcleaner_core::CleanupTarget::File { .. })
                && entry.account_scope != wcleaner_core::AccountScope::Machine
            {
                return Err("File removal requires machine registration".into());
            }
            wcleaner_backup::reviewed::preview(target, &registry)
        },
    );
    (review, notices)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl DesktopExec {
    pub(super) fn open_review(&self, entry: InstallEntry, armed: &Signal<Option<String>>) {
        armed.set(None);
        self.review.close();
        let scope = entry.account_scope.clone();
        *self.review.screen.borrow_mut() = Some(Screen {
            entry,
            review: Review::new(ReviewOptions {
                scope,
                intensity: ScanIntensity::Safe,
                exclusions: vec![],
            }),
            token: Arc::default(),
            scanning: false,
            executing: false,
            notices: vec![],
            tree: Tree::Files,
            evidence: Evidence::default(),
            focus: None,
            summary: false,
            approved_at: None,
            revealed: false,
            scan_complete: false,
            summary_start: 0,
            status: String::new(),
        });
        self.rescan();
    }

    fn rescan(&self) {
        let mut state = self.review.screen.borrow_mut();
        let Some(screen) = state.as_mut() else { return };
        screen.token.store(true, Ordering::Release);
        screen.token = Arc::default();
        screen.evidence = Evidence::default();
        screen.focus = None;
        screen.revealed = false;
        screen.summary = false;
        screen.notices.clear();
        screen.scanning = true;
        screen.scan_complete = false;
        screen.approved_at = None;
        screen.review.cancel();
        screen.status = "Scanning files and registry…".into();
        let options = screen.review.options().clone();
        let entry = screen.entry.clone();
        let token = screen.token.clone();
        let worker = token.clone();
        let ui = self.review.clone();
        match self.pool.spawn(move || scan(entry, options, worker)) {
            Ok(job) => self.tasks.spawn(async move {
                let result = job.await;
                let mut state = ui.screen.borrow_mut();
                let Some(screen) = state.as_mut() else { return };
                if !Arc::ptr_eq(&token, &screen.token) || token.load(Ordering::Acquire) {
                    return;
                }
                screen.scanning = false;
                match result {
                    Ok((review, notices)) => {
                        screen.scan_complete = true;
                        screen.revealed = false;
                        if review.items(screen.tree).is_empty() {
                            let other = other_tree(screen.tree);
                            if !review.items(other).is_empty() {
                                screen.tree = other;
                            }
                        }
                        screen.evidence = Evidence::new(review.items(screen.tree));
                        screen.review = review;
                        screen.notices = notices;
                        screen.status.clear();
                    }
                    Err(error) => screen.status = format!("Scan failed: {error}"),
                }
                drop(state);
                ui.redraw();
            }),
            Err(error) => {
                screen.scanning = false;
                screen.status = format!("Cannot queue scan: {error}");
            }
        }
        drop(state);
        self.review.redraw();
    }

    pub(super) fn review_command(&self, command: Command, armed: &Signal<Option<String>>) -> bool {
        if self.review.is_open() {
            self.dispatch(command);
            return true;
        }
        if matches!(command, Command::Open)
            && let Some(entry) = self.current_program()
        {
            self.open_review(entry, armed);
            return true;
        }
        false
    }

    fn apply_review(&self, screen: &mut Screen) {
        if self.running.with_untracked(|r| *r)
            || !screen.summary
            || !removal_ready(screen.approved_at, Instant::now())
        {
            return;
        }
        let Some((plan, approval)) = screen.review.approved(now()) else {
            screen.status = "Review and approve the selection again.".into();
            return;
        };
        let plan = plan.clone();
        let approval = approval.clone();
        let total = plan.targets.len();
        let token = screen.token.clone();
        let cancel = token.clone();
        let progress = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let worker_progress = progress.clone();
        let job = self.pool.spawn(move || -> Result<String, String> {
            let mut store = wcleaner_storage::Store::open(super::desktop_history_database())
                .map_err(|e| e.to_string())?;
            let mut executor =
                wcleaner_engine::ElevatedItemExecutor::connect(&plan, &approval, now())?;
            let report = executor.run_reviewed_cleanup(
                &mut store,
                false,
                || cancel.load(Ordering::Acquire),
                |n| worker_progress.store(n, Ordering::Release),
            )?;
            let state = if report.cancelled {
                "Cancelled"
            } else if report.pending_restart {
                "Locked item. Restart and review with recover plan before recover resume --approve"
            } else if report.failed_items > 0 {
                "Stopped after failure. See operation history"
            } else {
                "Finished"
            };
            Ok(format!(
                "{state} · {} removed · {} skipped · {}",
                report.completed_items, report.skipped_items, report.operation_id
            ))
        });
        let job = match job {
            Ok(job) => job,
            Err(e) => {
                screen.status = format!("Cleanup unavailable: {e}");
                return;
            }
        };
        screen.executing = true;
        screen.status = "Waiting for the elevated worker…".into();
        self.running.set(true);
        *self.cancel_state.borrow_mut() = Some(token.clone());
        let ui = self.review.clone();
        let active = token.clone();
        self.tasks.spawn(async move {
            loop {
                zgx::timer::sleep(std::time::Duration::from_millis(250)).await;
                let mut state = ui.screen.borrow_mut();
                let Some(screen) = state.as_mut() else { break };
                if !screen.executing
                    || !Arc::ptr_eq(&active, &screen.token)
                    || active.load(Ordering::Acquire)
                {
                    break;
                }
                let n = progress.load(Ordering::Acquire);
                if n > 0 {
                    screen.status = format!("Verifying and cleaning item {n} of {total}…");
                    drop(state);
                    ui.revision.update(|r| *r += 1);
                }
            }
        });
        let exec = self.clone();
        self.tasks.spawn(async move {
            let message = match job.await {
                Ok(Ok(message)) => message,
                Ok(Err(e)) => format!("Cleanup stopped: {e}"),
                Err(e) => format!("Cleanup interrupted: {e}"),
            };
            if exec
                .cancel_state
                .borrow()
                .as_ref()
                .is_some_and(|t| Arc::ptr_eq(t, &token))
            {
                exec.cancel_state.borrow_mut().take();
                exec.running.set(false);
                exec.status.set(message.clone());
            }
            let mut state = exec.review.screen.borrow_mut();
            if let Some(screen) = state.as_mut().filter(|s| Arc::ptr_eq(&s.token, &token)) {
                screen.review.cancel();
                screen.executing = false;
                screen.scan_complete = false;
                screen.approved_at = None;
                screen.summary = false;
                screen.status = message;
                drop(state);
                exec.review.redraw();
            }
        });
    }

    fn dispatch(&self, command: Command) {
        let command = if matches!(command, Command::Dismiss) {
            let state = self.review.screen.borrow();
            let Some(s) = state.as_ref() else { return };
            if s.executing || s.scanning || s.summary {
                Command::Cancel
            } else if s.evidence.search.is_some() {
                Command::Search
            } else if s.evidence.cursor.is_some() || s.evidence.options {
                Command::ClosePanel
            } else {
                Command::Cancel
            }
        } else {
            command
        };
        if let Some(screen) = self
            .review
            .screen
            .borrow_mut()
            .as_mut()
            .filter(|s| s.executing)
        {
            if matches!(command, Command::Cancel) {
                screen.token.store(true, Ordering::Release);
                screen.status = "Stopping after the current item…".into();
                self.review.revision.update(|r| *r += 1);
            }
            return;
        }
        // Closing the confirmation must return to Evidence, not discard its
        // selection. A previously granted review cannot be reused on reopen.
        if self
            .review
            .screen
            .borrow()
            .as_ref()
            .is_some_and(|s| s.summary)
        {
            match command {
                Command::Cancel | Command::Summary => {
                    if let Some(screen) = self.review.screen.borrow_mut().as_mut() {
                        screen.summary = false;
                        screen.focus = Some(Command::Summary);
                        screen.approved_at = None;
                        screen.revealed = false;
                        screen.status.clear();
                    }
                    self.review.revision.update(|n| *n += 1);
                    return;
                }
                Command::Previous
                | Command::Next
                | Command::Scroll(_)
                | Command::Approve
                | Command::Apply => {}
                _ => return,
            }
        }
        if matches!(command, Command::Cancel) {
            self.review.close();
            self.status.set("Leftover review closed.".into());
            self.review.redraw();
            return;
        }
        let mut state = self.review.screen.borrow_mut();
        let Some(screen) = state.as_mut() else { return };
        if screen.scanning {
            return;
        }
        if matches!(command, Command::Rescan) {
            drop(state);
            self.rescan();
            return;
        }
        screen.revealed = false;
        let items = screen.review.items(screen.tree);
        let current = screen.evidence.cursor.and_then(|i| items.get(i));
        let old_cursor = screen.evidence.cursor;
        let old_options = screen.evidence.options;
        screen.focus = Some(command);
        match command {
            Command::Scope | Command::Intensity | Command::Exclude | Command::ClearExclusions => {
                let mut options = screen.review.options().clone();
                match command {
                    Command::Scope => {
                        options.scope = if options.scope == AccountScope::AllUsers {
                            if screen.entry.account_scope == AccountScope::Machine {
                                AccountScope::Machine
                            } else {
                                AccountScope::CurrentUser
                            }
                        } else {
                            AccountScope::AllUsers
                        }
                    }
                    Command::Intensity => {
                        options.intensity = match options.intensity {
                            ScanIntensity::Safe => ScanIntensity::Moderate,
                            ScanIntensity::Moderate => ScanIntensity::Advanced,
                            ScanIntensity::Advanced => ScanIntensity::Safe,
                        }
                    }
                    Command::Exclude => {
                        let Some(item) = current else { return };
                        if options.exclusions.contains(&item.path) {
                            return;
                        }
                        options.exclusions.push(item.path.clone());
                    }
                    _ => options.exclusions.clear(),
                }
                screen.review.reset(options);
                drop(state);
                self.rescan();
                return;
            }
            Command::Scroll(delta) => {
                let scroll = if screen.summary {
                    &self.review.summary_offset
                } else if screen.evidence.options || screen.evidence.cursor.is_some() {
                    &self.review.panel_offset
                } else {
                    &self.review.offset
                };
                scroll.update(|y| *y = (*y + delta).max(0.));
                return;
            }
            Command::Summary => {
                if Selection::from_review(&screen.review).selected() == 0 {
                    return;
                }
                screen.summary = true;
                screen.approved_at = None;
                screen.summary_start = 0;
            }
            Command::Previous if screen.summary => {
                screen.summary_start = screen.summary_start.saturating_sub(SUMMARY_PAGE);
            }
            Command::Next if screen.summary => {
                let count = screen
                    .review
                    .items(Tree::Registry)
                    .iter()
                    .chain(screen.review.items(Tree::Files))
                    .filter(|item| item.selected())
                    .count();
                if screen.summary_start + SUMMARY_PAGE < count {
                    screen.summary_start += SUMMARY_PAGE;
                }
            }
            Command::Apply => self.apply_review(screen),
            Command::Approve if screen.summary => {
                if screen.approved_at.is_some() && screen.review.approved(now()).is_some() {
                    return;
                }
                screen.approved_at = None;
                if let Some(sid) = wcleaner_windows::current_user_sid() {
                    let stamp = now();
                    screen.review.approve(
                        format!("review-{}-{stamp}", screen.entry.stable_id),
                        sid,
                        stamp,
                    );
                    screen.status.clear();
                    if let Some((_, approval)) = screen.review.approved(stamp) {
                        let granted = Instant::now();
                        screen.approved_at = Some(granted);
                        let ui = self.review.clone();
                        self.tasks.spawn(async move {
                            zgx::timer::sleep(APPLY_PAUSE).await;
                            if ui.screen.borrow().as_ref().is_some_and(|s| {
                                s.approved_at == Some(granted) && s.summary && !s.executing
                            }) {
                                ui.revision.update(|n| *n += 1);
                            }
                        });
                        let delay = approval.expires_epoch_seconds.saturating_sub(stamp);
                        let revision = self.review.revision.clone();
                        let token = screen.token.clone();
                        self.tasks.spawn(async move {
                            zgx::timer::sleep(std::time::Duration::from_secs(delay)).await;
                            if !token.load(Ordering::Acquire) {
                                revision.update(|n| *n += 1);
                            }
                        });
                    }
                } else {
                    screen.status = "Approval unavailable: user SID missing".into();
                }
            }
            Command::Tree => {
                screen.tree = other_tree(screen.tree);
                screen.evidence = Evidence::new(screen.review.items(screen.tree));
            }
            _ if screen.summary => return,
            Command::ClosePanel => {
                screen.evidence.inspect(None);
                screen.focus = old_cursor.map(Command::Inspect).or(Some(Command::Options));
            }
            Command::Options => {
                screen.evidence.inspect(None);
                screen.evidence.options = !old_options;
                screen.evidence.search = None;
            }
            Command::Search => {
                screen.evidence.options = false;
                screen.evidence.no_match = false;
                screen.evidence.search = screen.evidence.search.is_none().then(String::new);
            }
            Command::Fold(n) => screen.evidence.toggle_parent(n),
            Command::Previous | Command::Next => {
                screen.evidence.step(matches!(command, Command::Next))
            }
            Command::Inspect(index) if index < items.len() => {
                screen.evidence.inspect(Some(index));
            }
            Command::ToggleAt(index) => {
                // A check changes only membership, never the inspected target.
                if let Some(item) = items.get(index).filter(|item| item.selectable()) {
                    screen
                        .review
                        .select(screen.tree, Some(index), !item.selected());
                }
            }
            Command::Toggle => {
                if let (Some(index), Some(item)) = (screen.evidence.cursor, current)
                    && item.selectable()
                {
                    screen
                        .review
                        .select(screen.tree, Some(index), !item.selected());
                }
            }
            Command::SelectAll | Command::Clear => {
                screen
                    .review
                    .select(screen.tree, None, matches!(command, Command::SelectAll))
            }
            _ => return,
        }
        screen.revealed = !screen.summary
            && !old_options
            && old_cursor.is_none()
            && screen.evidence.cursor.is_some();
        if old_cursor != screen.evidence.cursor || old_options != screen.evidence.options {
            self.review.panel_offset.set(0.);
        }
        // Selecting, inspecting and opening/closing confirmation must not
        // jump back to the top of the evidence surface.
        if screen.summary
            && matches!(
                command,
                Command::Summary | Command::Previous | Command::Next
            )
        {
            self.review.summary_offset.set(0.);
        } else if matches!(command, Command::Tree) {
            self.review.offset.set(0.);
        }
        drop(state);
        self.review.revision.update(|n| *n += 1);
    }

    fn bind_review(&self, view: View, command: Command) -> View {
        let exec = self.clone();
        let revision = self.review.revision.with_untracked(|r| *r);
        view.on_click(move || {
            // Never dispatch a stale click into the results of a later scan.
            if exec.review.revision.with_untracked(|r| *r == revision) {
                exec.dispatch(command);
            }
        })
    }

    fn action(&self, ink: Ink, label: impl Into<String>, command: Command) -> View {
        self.bind_review(ink.action(label), command)
    }

    pub(super) fn review_view(&self, ink: Ink, l: &str, cx: &Context) -> Option<View> {
        let state = self.review.screen.borrow();
        let screen = state.as_ref()?;
        let options = screen.review.options();
        let scan_label = scan_name(l, &options.intensity);
        let status = if screen.scan_complete && screen.status.is_empty() {
            let result = if screen.notices.is_empty() && screen.review.notices().is_empty() {
                "workbench.complete"
            } else {
                "workbench.notices"
            };
            format!("{scan_label}   ·   {}", tr(l, result))
        } else {
            screen.status.clone()
        };
        let close = self.action(
            ink,
            tr(
                l,
                if screen.scanning || screen.executing {
                    "workbench.cancel"
                } else {
                    "workbench.close"
                },
            ),
            Command::Cancel,
        );
        let shell = column()
            .h_full()
            .w_full()
            .bg(rgb(ink.paper))
            .text_color(rgb(ink.fg))
            .child(ink.header(&screen.entry, l, close, screen.scanning));
        let mut content = column().w_full().px(20.).py(14.).gap(12.);
        if screen.scanning || screen.executing || !screen.scan_complete {
            let title = if screen.scanning {
                "workbench.scanning"
            } else {
                "workbench.evidence"
            };
            content = content
                .child(ink.title(tr(l, title)))
                .child(ink.line())
                .child(ink.hint(&screen.status));
            if screen.scanning {
                content = content.child(ink.hint(tr(l, "workbench.read-only")));
            }
            if !screen.scanning && !screen.executing {
                content =
                    content.child(self.action(ink, tr(l, "workbench.rescan"), Command::Rescan));
            }
            return Some(
                shell.child(
                    scroll(self.review.offset.clone())
                        .w_full()
                        .grow()
                        .flex_basis(0.)
                        .child(content),
                ),
            );
        }
        let selection = Selection::from_review(&screen.review);
        let has_panel = screen.evidence.cursor.is_some() || screen.evidence.options;
        let large = scaled_font(12.) > 16.;
        let selected = selection.selected();
        let in_tree = selection.files > 0 && selection.keys == 0;
        let count = if large {
            format!("{}: {selected}", tr(l, "workbench.selected"))
        } else if in_tree {
            format!(
                "{}   ·   {}",
                trf(
                    l,
                    if selected == 1 {
                        "workbench.one-file"
                    } else {
                        "workbench.n-files"
                    },
                    &[&selected.to_string()]
                ),
                format_size(Some(selection.logical_bytes))
            )
        } else {
            let mixed = selection.counts(l);
            if selection.files > 0 {
                format!(
                    "{mixed}   ·   {}",
                    format_size(Some(selection.logical_bytes))
                )
            } else {
                format!("{}   ·   {mixed}", tr(l, "workbench.selected"))
            }
        };
        let mut detail = row().items_center().flex_wrap().gap(10.);
        if !large {
            detail = detail.child(glyph(CHECK, ink.accent));
        }
        detail = detail.child(
            text(count)
                .text_size(scaled_font(13.))
                .font_weight(600)
                .text_wrap(true),
        );
        if !large {
            detail = detail.child(ink.hint(tr(l, "workbench.preview-only")));
        }
        let review = self.bind_review(
            ink.primary(tr(
                l,
                if large {
                    "workbench.short-review"
                } else {
                    "workbench.to-review"
                },
            ))
            .accessible_label(tr(l, "workbench.review"))
            .id("evidence-review")
            .restore_keyboard(!screen.summary && matches!(screen.focus, Some(Command::Summary)))
            .disabled(selected == 0),
            Command::Summary,
        );
        // Measure the actual pane (not monitor pixels). In a small window or
        // at large font scales replace, rather than squeeze, the tree.
        let narrow = cx.state(large);
        let measured = narrow.clone();
        let exec = self.clone();
        let language = l.to_owned();
        let stamp = self.review.revision.with_untracked(|n| *n);
        let mut shell = shell
            .child(self.toolbar(screen, ink, l, &status, cx))
            .child(ink.line())
            .child(
                row()
                    .w_full()
                    .grow()
                    .flex_basis(0.)
                    .min_h(0.)
                    .overflow_hidden()
                    .on_mount(move |node| {
                        let here = node.clone();
                        node.on_layout(move || {
                            if let Some(bounds) = here.window_bounds() {
                                measured.set(large || bounds.width < scaled_font(695.));
                            }
                        });
                    })
                    .child(
                        switch(
                            move || narrow.get(),
                            move |compact, _| {
                                let state = exec.review.screen.borrow();
                                let Some(s) = state.as_ref().filter(|_| {
                                    exec.review.revision.with_untracked(|n| *n == stamp)
                                }) else {
                                    return div();
                                };
                                let mut body = row().w_full().h_full();
                                if !compact || !has_panel {
                                    body = body.child(exec.evidence_list(
                                        s,
                                        ink,
                                        &language,
                                        compact || has_panel,
                                    ));
                                }
                                if has_panel {
                                    let panel = exec.panel(s, ink, &language, compact);
                                    if compact {
                                        body = body.child(panel.w_full());
                                    } else {
                                        body = body
                                            .child(div().w(1.).h_full().bg(rgb(ink.edge)))
                                            .child(
                                                panel
                                                    .w(scaled_font(306.))
                                                    .max_w_percent(38.)
                                                    .shrink_0(),
                                            );
                                    }
                                }
                                body
                            },
                        )
                        .w_full()
                        .h_full()
                        .min_w(0.),
                    ),
            )
            .child(ink.tray(detail, review));
        if screen.summary {
            shell = shell.child(self.approval_dialog(screen, ink, l, cx, &selection));
        }
        Some(shell)
    }

    fn icon_action(&self, ink: Ink, name: String, path: &str, command: Command) -> View {
        let button_size = scaled_font(31.).min(42.);
        let icon = button()
            .size(button_size, button_size)
            .p(0.)
            .items_center()
            .justify_center()
            .rounded(5.)
            .border(1.)
            .border_color(rgb(ink.paper))
            .bg(rgb(ink.paper))
            .hover(move |s| s.bg(rgb(ink.selected)))
            .focus(move |s| s.border_color(rgb(ink.accent)))
            .accessible_label(name.clone())
            .child(glyph(path, ink.muted).tooltip(name));
        self.bind_review(icon, command)
    }

    fn toolbar(&self, s: &Screen, ink: Ink, l: &str, status: &str, cx: &Context) -> View {
        let mut bar = row()
            .items_center()
            .w_full()
            .px(14.)
            .gap(3.)
            .flex_wrap()
            .shrink_0();
        let active = &s.evidence;
        let large = scaled_font(12.) > 16.;
        if let Some(query) = &active.search {
            let input = cx.state(query.clone());
            let click = input.clone();
            let key_exec = self.clone();
            let click_exec = self.clone();
            let stamp = self.review.revision.with_untracked(|n| *n);
            let field = text_input(tr(l, "workbench.find-result"), input.clone())
                .id("evidence-search")
                .placeholder(tr(l, "workbench.find-result"))
                .placeholder_color(rgb(ink.muted))
                .text_size(scaled_font(13.))
                .bg(rgb(ink.tray))
                .text_color(rgb(ink.fg))
                .border(1.)
                .rounded(5.)
                .border_color(rgb(ink.edge))
                .focus(move |s| s.border_color(rgb(ink.accent)))
                .restore_keyboard(!s.summary && matches!(s.focus, Some(Command::Search)))
                .h(scaled_font(32.))
                .grow()
                .flex_basis(0.)
                .min_w(60.)
                .on_event(move |event| {
                    if event.phase != zgx::input::EventPhase::Bubble
                        && let InputEvent::KeyDown {
                            key: Key::Enter,
                            modifiers,
                            repeat: false,
                        } = &event.event
                        && !modifiers.control
                        && !modifiers.meta
                        && !modifiers.alt
                        && !modifiers.shift
                    {
                        event.prevent_default();
                        event.stop_propagation();
                        key_exec.find_result(stamp, input.with_untracked(Clone::clone));
                    }
                });
            bar = bar
                .py(6.)
                .child(field)
                .child(ink.action(tr(l, "workbench.next")).on_click(move || {
                    click_exec.find_result(stamp, click.with_untracked(Clone::clone))
                }))
                .child(self.icon_action(
                    ink,
                    tr(l, "workbench.close-find"),
                    CLOSE,
                    Command::Search,
                ));
            if active.no_match {
                bar = bar.child(
                    ink.hint(tr(l, "workbench.no-match"))
                        .text_color(rgb(ink.caution)),
                );
            }
            return bar;
        }

        for tree in [Tree::Files, Tree::Registry] {
            let label = tree_label(l, tree);
            let count = s.review.items(tree).len();
            let current = tree == s.tree;
            let tone = if current { ink.fg } else { ink.muted };
            let mut caption = row()
                .h(scaled_font(40.).min(48.))
                .items_center()
                .gap(8.)
                .px(9.)
                .child(
                    glyph(if tree == Tree::Files { FOLDER } else { GRID }, tone)
                        .tooltip(label.clone()),
                );
            if !large {
                caption = caption.child(
                    text(label.clone())
                        .text_size(scaled_font(13.))
                        .font_weight(if current { 650 } else { 450 })
                        .text_color(rgb(tone)),
                );
            }
            caption = caption.child(
                text(count.to_string())
                    .text_size(scaled_font(12.))
                    .text_color(rgb(if current { ink.accent } else { ink.muted })),
            );
            let tab = button()
                .p(0.)
                .rounded(3.)
                .border(1.)
                .border_color(rgb(ink.paper))
                .bg(rgb(ink.paper))
                .focus(move |s| s.border_color(rgb(ink.accent)))
                .hover(move |s| s.bg(rgb(ink.selected)))
                .accessible_label(format!("{label}: {count}"))
                .selected_when(move || current)
                .child(
                    column()
                        .child(caption)
                        .child(div().w_full().h(2.).bg(rgb(if current {
                            ink.accent
                        } else {
                            ink.paper
                        }))),
                );
            bar = bar.child(if current {
                tab.restore_keyboard(!s.summary && matches!(s.focus, Some(Command::Tree)))
            } else {
                self.bind_review(tab, Command::Tree)
            });
        }
        let warnings = !s.notices.is_empty() || !s.review.notices().is_empty();
        let tone = if warnings { ink.caution } else { ink.muted };
        let status_name = format!(
            "{status}   ·   {}",
            scope_name(l, &s.review.options().scope)
        );
        let mut info = row()
            .items_center()
            .gap(5.)
            .child(glyph(if warnings { WARN } else { SHIELD }, tone).tooltip(status_name.clone()));
        if !large {
            info = info.child(
                ink.hint(status_name.clone())
                    .text_color(rgb(tone))
                    .truncate()
                    .min_w(0.),
            );
        }
        bar.child(div().grow())
            .child(
                self.bind_review(
                    button()
                        .p(3.)
                        .bg(rgb(ink.paper))
                        .rounded(4.)
                        .border(1.)
                        .border_color(rgb(ink.paper))
                        .max_w_percent(40.)
                        .hover(move |s| s.bg(rgb(ink.selected)))
                        .focus(move |s| s.border_color(rgb(ink.accent)))
                        .accessible_label(status_name)
                        .child(info),
                    Command::Options,
                ),
            )
            .child(self.icon_action(ink, tr(l, "workbench.rescan"), RESCAN, Command::Rescan))
            .child(
                self.icon_action(ink, tr(l, "workbench.find-result"), SEARCH, Command::Search)
                    .restore_keyboard(!s.summary && matches!(s.focus, Some(Command::Search))),
            )
            .child(
                self.icon_action(ink, tr(l, "workbench.options"), SLIDERS, Command::Options)
                    .restore_keyboard(
                        !s.summary && !active.options && matches!(s.focus, Some(Command::Options)),
                    ),
            )
    }

    fn find_result(&self, stamp: u64, query: String) {
        if !self.review.revision.with_untracked(|n| *n == stamp) {
            return;
        }
        let mut state = self.review.screen.borrow_mut();
        let Some(s) = state.as_mut().filter(|s| {
            s.scan_complete && !s.summary && !s.executing && s.evidence.search.is_some()
        }) else {
            return;
        };
        s.evidence.find(s.review.items(s.tree), query);
        self.review.panel_offset.set(0.);
        s.focus = Some(Command::Search);
        s.revealed = false;
        drop(state);
        self.review.revision.update(|n| *n += 1);
    }

    fn evidence_list(&self, s: &Screen, ink: Ink, l: &str, compact: bool) -> View {
        let mode = Columns::new(compact, s.tree);
        let rows = s.evidence.rows.clone();
        let mut list = column()
            .grow()
            .flex_basis(0.)
            .min_w(0.)
            .h_full()
            .overflow_hidden();
        if rows.is_empty() {
            return list.child(ink.hint(tr(l, "workbench.empty-tree")).p(22.));
        }
        let heading = row()
            .w_full()
            .items_center()
            .px(20.)
            .h(scaled_font(36.))
            .shrink_0()
            .child(
                ink.hint(tr(l, "column.name"))
                    .grow()
                    .flex_basis(0.)
                    .truncate(),
            );
        if !mode.tight {
            list = list.child(mode.heading(heading, ink, l));
        }
        let keys = rows.clone();
        let exec = self.clone();
        let language = l.to_owned();
        let stamp = self.review.revision.with_untracked(|n| *n);
        let count = rows.len();
        let mut tree = virtual_list(
            self.review.offset.clone(),
            scaled_font(34.).min(60.),
            3,
            move || count,
            move |i| keys[i],
            move |_, row_key, _| {
                let state = exec.review.screen.borrow();
                let Some(s) = state
                    .as_ref()
                    .filter(|_| exec.review.revision.with_untracked(|n| *n == stamp))
                else {
                    return div();
                };
                match row_key {
                    Row::Parent(n) => exec.group_view(s, ink, &language, n),
                    Row::Leaf(index, last) => exec.item_view(s, ink, &language, mode, index, last),
                }
            },
        )
        .id("evidence-tree")
        .grow()
        .flex_basis(0.)
        .w_full()
        .min_h(0.);
        if !s.summary
            && matches!(
                s.focus,
                Some(Command::Next | Command::Previous | Command::Search | Command::Inspect(_))
            )
            && let Some(n) = s.evidence.position()
        {
            tree = tree.on_mount(move |node| {
                node.scroll_to_row(n, RowAlign::Nearest);
            });
        }
        list.child(tree)
    }

    fn group_view(&self, s: &Screen, ink: Ink, l: &str, n: usize) -> View {
        let (index, count, collapsed) = s.evidence.group(n);
        let item = &s.review.items(s.tree)[index];
        let parent = if item.parent.is_empty() {
            tree_label(l, s.tree)
        } else {
            item.parent.clone()
        };
        let label = format!(
            "{}: {parent} ({count})",
            tr(
                l,
                if collapsed {
                    "workbench.expand"
                } else {
                    "workbench.collapse"
                }
            )
        );
        self.bind_review(
            button()
                .w_full()
                .h_full()
                .px(16.)
                .py(0.)
                .bg(rgb(ink.paper))
                .border(1.)
                .border_color(rgb(ink.paper))
                .rounded(4.)
                .accessible_label(label)
                .restore_keyboard(!s.summary && matches!(s.focus, Some(Command::Fold(g)) if g==n))
                .hover(move |s| s.bg(rgb(ink.selected)))
                .focus(move |s| s.border_color(rgb(ink.accent)))
                .child(
                    row()
                        .w_full()
                        .gap(8.)
                        .items_center()
                        .child(glyph(if collapsed { RIGHT } else { DOWN }, ink.muted))
                        .child(glyph(
                            if s.tree == Tree::Files { FOLDER } else { GRID },
                            ink.muted,
                        ))
                        .child(mono(parent, ink.muted).grow().flex_basis(0.).truncate()),
                ),
            Command::Fold(n),
        )
    }

    fn item_view(
        &self,
        s: &Screen,
        ink: Ink,
        l: &str,
        mode: Columns,
        index: usize,
        last: bool,
    ) -> View {
        let Some(item) = s.review.items(s.tree).get(index) else {
            return div();
        };
        let inspected = Some(index) == s.evidence.cursor;
        let bg = if inspected { ink.selected } else { ink.paper };
        let checked = item.selected();
        let (label, tone) = ownership(item, ink, l);
        let check = if item.selectable() {
            let action = tr(
                l,
                if checked {
                    "workbench.deselect"
                } else {
                    "workbench.select"
                },
            );
            let mut square = div()
                .size(scaled_font(14.), scaled_font(14.))
                .rounded(4.)
                .items_center()
                .justify_center()
                .border(1.)
                .bg(rgb(if checked { ink.accent } else { bg }))
                .border_color(rgb(if checked { ink.accent } else { ink.muted }));
            if checked {
                square = square
                    .child(glyph(CHECK, ink.on_accent).size(scaled_font(12.), scaled_font(12.)))
            }
            self.bind_review(
                button()
                    .role(Role::CheckBox)
                    .checked_when(move || checked)
                    .id(format!("evidence-check-{index}"))
                    .accessible_label(format!("{action}: {}", identity(item)))
                    .restore_keyboard(
                        !s.summary && matches!(s.focus,Some(Command::ToggleAt(n)) if n==index),
                    )
                    .size(scaled_font(28.).min(42.), scaled_font(28.).min(42.))
                    .p(0.)
                    .bg(rgb(bg))
                    .border(1.)
                    .rounded(5.)
                    .border_color(rgb(bg))
                    .items_center()
                    .justify_center()
                    .hover(move |s| s.border_color(rgb(ink.muted)))
                    .focus(move |s| s.border_color(rgb(ink.accent)))
                    .child(square),
                Command::ToggleAt(index),
            )
        } else {
            div()
                .size(scaled_font(28.).min(42.), scaled_font(28.).min(42.))
                .items_center()
                .justify_center()
                .child(glyph(LOCK, tone))
        };
        let name = if item.name.is_empty() {
            tr(l, "workbench.unnamed")
        } else {
            item.name.clone()
        };
        let kind = kind_name(item, l);
        let accessible = format!("{} · {kind} · {label}", identity(item));
        let fields = row().w_full().items_center().child(
            row()
                .grow()
                .flex_basis(0.)
                .min_w(0.)
                .gap(8.)
                .items_center()
                .child(glyph(
                    kind_icon(item, s.tree),
                    if inspected { ink.accent } else { ink.muted },
                ))
                .child(
                    mono(name, ink.fg)
                        .grow()
                        .flex_basis(0.)
                        .min_w(0.)
                        .truncate(),
                ),
        );
        let inspect = button()
            .grow()
            .flex_basis(0.)
            .min_w(0.)
            .h_full()
            .px(4.)
            .py(0.)
            .bg(rgb(bg))
            .border(1.)
            .border_color(rgb(bg))
            .rounded(5.)
            .id(format!("evidence-inspect-{index}"))
            .selected_when(move || inspected)
            .accessible_label(accessible)
            .restore_keyboard(
                !s.summary
                    && match s.focus {
                        Some(Command::Inspect(n)) => n == index,
                        Some(Command::Previous | Command::Next | Command::Toggle) => inspected,
                        _ => false,
                    },
            )
            .hover(move |s| s.bg(rgb(ink.selected)))
            .focus(move |s| s.border_color(rgb(ink.accent)))
            .child(mode.fields(fields, item, ink, kind, label, tone));
        row().w_full().h_full().items_center().px(14.).py(1.).child(
            row()
                .w_full()
                .h_full()
                .items_center()
                .rounded(6.)
                .bg(rgb(bg))
                .border(1.)
                .border_color(rgb(if inspected { ink.edge } else { bg }))
                .child(
                    div()
                        .w(2.)
                        .h_percent(48.)
                        .bg(rgb(if inspected { ink.accent } else { bg })),
                )
                .child(
                    row()
                        .justify_end()
                        .w(35.)
                        .h_full()
                        .items_center()
                        .child(
                            column()
                                .h_full()
                                .w(1.)
                                .bg(rgb(if last { bg } else { ink.edge }))
                                .child(div().h_percent(50.).w(1.).bg(rgb(ink.edge))),
                        )
                        .child(div().w(11.).h(1.).bg(rgb(ink.edge))),
                )
                .child(check.shrink_0())
                .child(self.bind_review(inspect, Command::Inspect(index))),
        )
    }

    fn panel(&self, s: &Screen, ink: Ink, l: &str, compact: bool) -> View {
        let options = s.review.options();
        let current = s
            .evidence
            .cursor
            .and_then(|i| s.review.items(s.tree).get(i));
        let title = if s.evidence.options {
            "workbench.options"
        } else if s.tree == Tree::Files {
            "workbench.file-details"
        } else {
            "workbench.registry-details"
        };
        let mut card = column().w_full().gap(12.).px(20.).py(16.);
        if let Some(item) = current {
            let (label, tone) = ownership(item, ink, l);
            let name = if item.name.is_empty() {
                tr(l, "workbench.unnamed")
            } else {
                item.name.clone()
            };
            let mut meta = row()
                .items_center()
                .gap(6.)
                .flex_wrap()
                .child(glyph(if item.selectable() { SHIELD } else { LOCK }, tone))
                .child(ink.hint(label).text_color(rgb(tone)));
            if s.tree == Tree::Files {
                meta =
                    meta.child(ink.hint(format!(" ·   {}", format_size(Some(item.logical_bytes)))));
            }
            card = card
                .child(
                    row()
                        .gap(9.)
                        .items_center()
                        .child(glyph(kind_icon(item, s.tree), ink.accent).size(20., 20.))
                        .child(
                            ink.title(name)
                                .text_wrap(true)
                                .grow()
                                .flex_basis(0.)
                                .min_w(0.),
                        ),
                )
                .child(meta)
                .child(heading(
                    ink,
                    tr(
                        l,
                        if item.selectable() {
                            "workbench.why"
                        } else {
                            "workbench.why-kept"
                        },
                    ),
                ))
                .child(ink.hint(kind_name(item, l)));
            if !item.selectable() {
                card = card.child(ink.hint(tr(l, "workbench.blocked")));
            }
            for reason in &item.assessment.reasons {
                card = card.child(ink.hint(reason_text(l, reason)));
            }
            card = card
                .child(ink.line())
                .child(heading(ink, tr(l, "programs.location")))
                .child(
                    mono(
                        if s.tree == Tree::Files {
                            item.path.clone()
                        } else {
                            identity(item)
                        },
                        ink.fg,
                    )
                    .w_full()
                    .text_wrap(true),
                )
                .child(ink.hint(format!(
                    "{}: {}",
                    tr(l, "column.scope"),
                    scope_name(l, &options.scope)
                )))
                .child(ink.hint(tr(l, "workbench.inspect")));
            if item.selectable() {
                card = card.child(self.action(
                    ink,
                    format!(
                        "{}   ·   F7",
                        tr(
                            l,
                            if item.selected() {
                                "workbench.deselect"
                            } else {
                                "workbench.select"
                            }
                        )
                    ),
                    Command::Toggle,
                ));
            }
            card = card.child(self.action(ink, tr(l, "workbench.exclude"), Command::Exclude));
        } else {
            card = card
                .child(self.action(
                    ink,
                    format!(
                        "{}: {} · F4",
                        tr(l, "column.scope"),
                        scope_name(l, &options.scope)
                    ),
                    Command::Scope,
                ))
                .child(self.action(
                    ink,
                    format!(
                        "{}: {} · F6",
                        tr(l, "workbench.mode"),
                        scan_name(l, &options.intensity)
                    ),
                    Command::Intensity,
                ))
                .child(ink.hint(tr(l, "workbench.reset-note")))
                .child(ink.line())
                .child(heading(ink, tree_label(l, s.tree)))
                .child(self.action(ink, tr(l, "workbench.all"), Command::SelectAll))
                .child(self.action(ink, tr(l, "workbench.clear"), Command::Clear))
                .child(ink.hint(tr(l, "workbench.inspect")));
            if !options.exclusions.is_empty() {
                card = card.child(ink.line()).child(self.action(
                    ink,
                    tr(l, "workbench.clear-exclusions"),
                    Command::ClearExclusions,
                ));
                for path in &options.exclusions {
                    card = card.child(ink.hint(format!("{}: {path}", tr(l, "workbench.excluded"))));
                }
            }
            if !s.notices.is_empty() || !s.review.notices().is_empty() {
                card = card
                    .child(ink.line())
                    .child(heading(ink, tr(l, "workbench.notices")));
                for notice in s.review.notices().iter().chain(&s.notices) {
                    card = card.child(ink.hint(notice).text_color(rgb(ink.caution)));
                }
            }
        }
        let close = self
            .icon_action(
                ink,
                tr(l, "workbench.close-details"),
                CLOSE,
                Command::ClosePanel,
            )
            .id("evidence-close-panel")
            .restore_keyboard(
                !s.summary && (s.evidence.options || compact) && s.evidence.search.is_none(),
            );
        let panel = column()
            .h_full()
            .w_full()
            .bg(rgb(ink.card))
            .child(
                row()
                    .items_center()
                    .w_full()
                    .px(18.)
                    .pt(7.)
                    .gap(5.)
                    .child(heading(ink, tr(l, title)).grow().flex_basis(0.).min_w(0.))
                    .child(close),
            )
            .child(
                scroll(self.review.panel_offset.clone())
                    .grow()
                    .flex_basis(0.)
                    .min_h(0.)
                    .w_full()
                    .child(card),
            );
        ink.inspector(panel, s.revealed).h_full().overflow_hidden()
    }

    fn approval_dialog(
        &self,
        screen: &Screen,
        ink: Ink,
        l: &str,
        cx: &Context,
        selection: &Selection,
    ) -> View {
        let approved = screen.approved_at.is_some() && screen.review.approved(now()).is_some();
        let title = trf(l, "workbench.review-title", &[&screen.entry.display_name]);
        let stamp = self.review.revision.with_untracked(|r| *r);
        let dismiss = self.clone();
        let key_exec = self.clone();
        let count = selection.selected();
        let section = |mark: &str, title: &str, body: String| {
            row()
                .gap(12.)
                .items_center()
                .w_full()
                .child(ink.tile(mark, scaled_font(32.)))
                .child(
                    column()
                        .gap(4.)
                        .grow()
                        .flex_basis(0.)
                        .child(
                            text(tr(l, title))
                                .font_weight(600)
                                .text_size(scaled_font(13.)),
                        )
                        .child(ink.hint(body)),
                )
        };
        let mut body = column()
            .w_full()
            .gap(14.)
            .child(section(
                "✓",
                "workbench.selected",
                format!(
                    "{}   /   {}",
                    selection.counts(l),
                    selection.logical_size(l)
                ),
            ))
            .child(section("–", "workbench.kept", selection.kept(l)))
            .child(section("↶", "workbench.before", tr(l, "workbench.backup")))
            .child(ink.hint(format!(
                "{}: {}   ·   {}   ·   {}",
                tr(l, "column.scope"),
                scope_name(l, &screen.review.options().scope),
                scan_name(l, &screen.review.options().intensity),
                screen.entry.stable_id
            )));
        if !screen.status.is_empty() {
            body = body.child(ink.hint(&screen.status).text_color(rgb(ink.caution)));
        }
        for item in screen
            .review
            .items(Tree::Registry)
            .iter()
            .chain(screen.review.items(Tree::Files))
            .filter(|item| item.selected())
            .skip(screen.summary_start)
            .take(SUMMARY_PAGE)
        {
            body = body.child(ink.hint(format!("{}   ·   {}", identity(item), kind_name(item, l))));
        }
        let mut dialog = modal(title.clone(), cx.state(true))
            .id("review-confirmation")
            .dismiss_on_backdrop(false)
            .autofocus(true)
            .on_dismiss(move || {
                if dismiss.review.revision.with_untracked(|r| *r == stamp) {
                    dismiss.dispatch(Command::Cancel);
                }
            })
            .on_event(move |event| {
                if event.phase != zgx::input::EventPhase::Bubble
                    && let Some(
                        command @ (Command::Approve
                        | Command::Summary
                        | Command::Previous
                        | Command::Next
                        | Command::Scroll(_)),
                    ) = shortcut(&event.event)
                    && key_exec.review.revision.with_untracked(|r| *r == stamp)
                {
                    key_exec.dispatch(command);
                    event.prevent_default();
                    event.stop_propagation();
                }
            })
            .w(scaled_font(510.))
            .max_w_percent(94.)
            .h(scaled_font(535.))
            .max_h_percent(92.)
            .p(22.)
            .gap(12.)
            .bg(rgb(ink.card))
            .text_color(rgb(ink.fg))
            .rounded(13.)
            .border(1.)
            .border_color(rgb(ink.edge))
            .child(ink.title(title).truncate())
            .child(ink.hint(tr(
                l,
                if approved {
                    "workbench.approved"
                } else {
                    "workbench.separate"
                },
            )))
            .child(ink.line())
            .child(
                scroll(self.review.summary_offset.clone())
                    .focusable(false)
                    .w_full()
                    .grow()
                    .flex_basis(0.)
                    .child(body),
            )
            .child(ink.line());
        let cancel = self
            .action(ink, tr(l, "workbench.cancel"), Command::Cancel)
            .id("review-cancel")
            .focus(move |style| style.border_color(rgb(ink.accent)).border(2.));
        let confirm = if approved {
            self.bind_review(
                ink.primary(tr(l, "workbench.remove"))
                    .id("review-remove")
                    .disabled(!removal_ready(screen.approved_at, Instant::now())),
                Command::Apply,
            )
        } else {
            let label = trf(l, "workbench.approve", &[&count.to_string()]);
            self.bind_review(ink.primary(label).id("review-approve"), Command::Approve)
        };
        // Cancel is intentionally the first focusable control. Even after
        // approval, Enter must not be an implicit request to remove anything.
        dialog = dialog.child(
            row()
                .w_full()
                .justify_end()
                .flex_wrap()
                .gap(10.)
                .child(cancel)
                .child(confirm),
        );
        if count > SUMMARY_PAGE {
            let end = (screen.summary_start + SUMMARY_PAGE).min(count);
            dialog = dialog.child(
                row()
                    .w_full()
                    .items_center()
                    .gap(8.)
                    .child(
                        self.action(ink, tr(l, "workbench.previous"), Command::Previous)
                            .disabled(screen.summary_start == 0),
                    )
                    .child(ink.hint(format!("{}–{end} / {count}", screen.summary_start + 1)))
                    .child(
                        self.action(ink, tr(l, "workbench.next"), Command::Next)
                            .disabled(end == count),
                    ),
            );
        }
        dialog.child(ink.hint(tr(l, "workbench.esc")))
    }
}

// Each revision remounts the review branch. Request focus only for the
// control involved in that interaction, never behind a confirmation modal.
// ZGX's autofocus setting is specifically for modal/popover portals.
trait RestoreKeyboard {
    fn restore_keyboard(self, active: bool) -> Self;
}
impl RestoreKeyboard for View {
    fn restore_keyboard(self, active: bool) -> Self {
        if !active {
            return self;
        }
        self.on_mount(|node| {
            let target = node.clone();
            node.after_layout(move || {
                if target.is_mounted() {
                    target.focus_with(false);
                }
            });
        })
    }
}

// Shared column widths keep the header and virtual rows aligned. Hide
// secondary metadata first; the inspector always has the full identity.
#[derive(Clone, Copy)]
struct Columns {
    kind: bool,
    size: bool,
    tight: bool,
}
impl Columns {
    fn new(compact: bool, tree: Tree) -> Self {
        let tight = scaled_font(12.) > 16.;
        Self {
            kind: !compact,
            size: tree == Tree::Files && !tight,
            tight,
        }
    }
    fn heading(self, mut row: View, ink: Ink, l: &str) -> View {
        if self.kind {
            row = row.child(
                ink.hint(tr(l, "column.type"))
                    .w(scaled_font(150.))
                    .truncate(),
            )
        }
        if !self.tight {
            row = row.child(
                ink.hint(tr(l, "workbench.owner"))
                    .w(scaled_font(115.))
                    .truncate(),
            );
        }
        if self.size {
            row = row.child(
                ink.hint(tr(l, "column.size"))
                    .w(scaled_font(82.))
                    .text_align(TextAlign::Right),
            )
        }
        row
    }
    fn fields(
        self,
        mut fields: View,
        item: &Item,
        ink: Ink,
        kind: String,
        label: String,
        tone: u32,
    ) -> View {
        if self.kind {
            fields = fields.child(ink.hint(kind).w(scaled_font(150.)).truncate())
        }
        if !self.tight {
            fields = fields.child(
                row()
                    .w(scaled_font(115.))
                    .gap(5.)
                    .items_center()
                    .child(glyph(if item.selectable() { SHIELD } else { LOCK }, tone))
                    .child(ink.hint(label).text_color(rgb(tone)).truncate().min_w(0.)),
            );
        }
        if self.size {
            fields = fields.child(
                mono(format_size(Some(item.logical_bytes)), ink.muted)
                    .w(scaled_font(82.))
                    .text_align(TextAlign::Right)
                    .truncate(),
            );
        }
        fields
    }
}

const WARN: &str = "M10 2L1 18h18z M10 7v4M10 14v1";
const CHECK: &str = "M3 11l4 4L17 5";
const LOCK: &str = "M4 9h12v9H4z M6 9V6a4 4 0 0 1 8 0v3";
const SHIELD: &str = "M10 2l7 3v5q0 5 -7 8q-7 -3 -7 -8V5z M7 10l2 2 4-4";
const FOLDER: &str = "M2 4h6l2 2h8v11H2z M2 9h16";
const GRID: &str = "M3 3h5v5H3z M12 3h5v5h-5z M3 12h5v5H3z M12 12h5v5h-5z";
const FILE: &str = "M4 2h8l4 4v12H4z M12 2v5h4 M7 11h6M7 14h4";
const RIGHT: &str = "M7 5l5 5-5 5";
const DOWN: &str = "M5 7l5 5 5-5";
const RESCAN: &str = "M3 3v5h5 M3 8a7 7 0 1 1 1 7";
const SEARCH: &str = "M2 8a6 6 0 1 0 12 0a6 6 0 1 0-12 0 M13 13l5 5";
const CLOSE: &str = "M4 4l12 12 M4 16L16 4";
const SLIDERS: &str = "M2 5h16M2 10h16M2 15h16 M6 3v4M14 8v4M9 13v4";

fn glyph(path: &str, color: u32) -> View {
    let svg_path = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20"><path d="{path}" fill="none" stroke="black" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/></svg>"#
    );
    let data = SvgData::new(svg_path.into_bytes()).expect("static workbench icon");
    let size = scaled_font(15.).min(24.);
    svg("", Arc::new(data.current_color()))
        .size(size, size)
        .shrink_0()
        .text_color(rgb(color))
        .accessible_hidden()
}

fn mono(value: String, color: u32) -> View {
    text(value)
        .font_family(FontFamily::Monospace)
        .text_size(scaled_font(12.))
        .text_color(rgb(color))
}

fn heading(ink: Ink, value: String) -> View {
    text(value)
        .text_size(scaled_font(13.))
        .font_weight(650)
        .text_color(rgb(ink.fg))
        .text_wrap(true)
}

fn scope_name(l: &str, scope: &AccountScope) -> String {
    tr(
        l,
        match scope {
            AccountScope::Machine => "workbench.machine",
            AccountScope::AllUsers => "workbench.all-users",
            AccountScope::CurrentUser => "workbench.current-user",
        },
    )
}

fn scan_name(l: &str, intensity: &ScanIntensity) -> String {
    tr(
        l,
        match intensity {
            ScanIntensity::Safe => "workbench.safe",
            ScanIntensity::Moderate => "workbench.moderate",
            ScanIntensity::Advanced => "workbench.advanced",
        },
    )
}

fn ownership(item: &Item, ink: Ink, l: &str) -> (String, u32) {
    if item.selectable() {
        return (tr(l, "workbench.eligible"), ink.muted);
    }
    let protected = item.assessment.reasons.iter().any(|reason| {
        matches!(
            reason,
            CandidateReason::ProtectedRoot | CandidateReason::UserData
        )
    });
    if protected {
        (tr(l, "storeapps.protected"), ink.caution)
    } else {
        (tr(l, "workbench.kept"), ink.caution)
    }
}

fn kind_name(item: &Item, l: &str) -> String {
    // Context and ownership come from the scanner, never an inference from
    // the filename. Unknown context strings remain readable on upgrades.
    let key = match item.context {
        "File" => "workbench.file",
        "Folder · context only" => "workbench.folder",
        "Link or unreadable file · skipped" => "workbench.unreadable",
        "Identity unavailable · skipped" => "workbench.unknown",
        "Value · shared parent" => "workbench.shared-value",
        "Key · context only" => "workbench.branch",
        "Key including its values" => "workbench.key",
        "Incomplete key · skipped" => "workbench.incomplete",
        _ => return item.context.to_owned(),
    };
    if item.context == "File"
        && let Some((_, extension)) = item.name.rsplit_once('.')
        && !extension.is_empty()
        && extension.len() <= 8
        && extension.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return format!("{} {}", extension.to_ascii_uppercase(), tr(l, key));
    }
    tr(l, key)
}

fn kind_icon(item: &Item, tree: Tree) -> &'static str {
    if tree == Tree::Registry {
        GRID
    } else if item.context == "Folder · context only" {
        FOLDER
    } else {
        FILE
    }
}

fn reason_text(l: &str, reason: &CandidateReason) -> String {
    match reason {
        CandidateReason::Evidence {
            kind,
            confidence,
            detail,
        } => format!("{confidence:?} · {kind:?} · {detail}"),
        CandidateReason::BelowThreshold { highest } => {
            format!("{}: {highest:?}", tr(l, "workbench.threshold"))
        }
        CandidateReason::ProtectedRoot => tr(l, "workbench.protected-root"),
        CandidateReason::UserData => tr(l, "workbench.user-data"),
        CandidateReason::RedirectedPath => tr(l, "workbench.redirected"),
        CandidateReason::CustomExclusion => tr(l, "workbench.excluded"),
        CandidateReason::SharedDependency => tr(l, "workbench.shared"),
        CandidateReason::SimilarNameOnly => tr(l, "workbench.similar"),
        CandidateReason::NoOwnershipEvidence => tr(l, "workbench.no-owner"),
    }
}

/// A shared registry key can hold several independently selectable values.
/// The scanner's parent includes the x86/x64 view; path alone loses both.
fn identity(item: &wcleaner_scanner::review::Item) -> String {
    if item.parent.is_empty() {
        item.name.clone()
    } else {
        format!("{} › {}", item.parent, item.name)
    }
}

fn other_tree(tree: Tree) -> Tree {
    match tree {
        Tree::Registry => Tree::Files,
        Tree::Files => Tree::Registry,
    }
}

fn tree_label(l: &str, tree: Tree) -> String {
    tr(
        l,
        match tree {
            Tree::Files => "workbench.files",
            Tree::Registry => "workbench.registry",
        },
    )
}

#[derive(Debug, Default, PartialEq)]
struct Selection {
    files: usize,
    keys: usize,
    kept_files: usize,
    kept_keys: usize,
    blocked: usize,
    logical_bytes: u64,
}

impl Selection {
    fn from_review(review: &Review) -> Self {
        let mut total = Self::default();
        for tree in [Tree::Files, Tree::Registry] {
            for item in review.items(tree) {
                if item.selected() {
                    if tree == Tree::Files {
                        total.files += 1;
                        total.logical_bytes =
                            total.logical_bytes.saturating_add(item.logical_bytes);
                    } else {
                        total.keys += 1;
                    }
                } else {
                    if tree == Tree::Files {
                        total.kept_files += 1;
                    } else {
                        total.kept_keys += 1;
                    }
                    total.blocked += usize::from(!item.selectable());
                }
            }
        }
        total
    }

    fn selected(&self) -> usize {
        self.files + self.keys
    }

    fn counts(&self, l: &str) -> String {
        trf(
            l,
            "workbench.counts",
            &[&self.files.to_string(), &self.keys.to_string()],
        )
    }

    fn logical_size(&self, l: &str) -> String {
        format!(
            "{}: {}",
            tr(l, "workbench.bytes"),
            format_size(Some(self.logical_bytes))
        )
    }

    fn kept(&self, l: &str) -> String {
        let kept = trf(
            l,
            "workbench.counts",
            &[&self.kept_files.to_string(), &self.kept_keys.to_string()],
        );
        if self.blocked == 0 {
            kept
        } else {
            format!(
                "{kept}   ·   {}",
                trf(l, "workbench.kept-blocked", &[&self.blocked.to_string()])
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wcleaner_core::{Confidence, EvidenceKind, OwnershipEvidence, RegistryView};
    use wcleaner_scanner::{RegistryProvider, RegistryScanRoot};

    #[test]
    fn approving_is_never_a_double_click_shortcut_to_removal() {
        let stamp = Instant::now();
        assert!(!removal_ready(None, stamp + APPLY_PAUSE));
        assert!(!removal_ready(
            Some(stamp),
            stamp + Duration::from_millis(250)
        ));
        assert!(removal_ready(Some(stamp), stamp + APPLY_PAUSE));
        let press = |repeat| InputEvent::KeyDown {
            key: Key::Enter,
            modifiers: zgx::input::Modifiers {
                control: true,
                ..Default::default()
            },
            repeat,
        };
        assert!(matches!(shortcut(&press(false)), Some(Command::Approve)));
        assert!(shortcut(&press(true)).is_none());
    }

    struct FixtureRegistry;
    impl RegistryProvider for FixtureRegistry {
        fn subkeys(&self, _: &RegistryView, _: &str) -> Result<Vec<String>, String> {
            Ok(vec![])
        }
        fn values(&self, _: &RegistryView, _: &str) -> Result<Vec<(String, String)>, String> {
            Ok(vec![
                ("Alpha".into(), "FixtureApp".into()),
                ("Beta".into(), "FixtureApp".into()),
                ("Unrelated".into(), "Other".into()),
            ])
        }
    }

    fn registry_fixture() -> Review {
        let mut review = Review::new(ReviewOptions {
            scope: AccountScope::CurrentUser,
            intensity: ScanIntensity::Safe,
            exclusions: vec![],
        });
        let roots = [RegistryView::X64, RegistryView::X86]
            .into_iter()
            .map(|view| RegistryScanRoot {
                key_path: r"HKCU\Shared".into(),
                view,
                shared_key: true,
                match_terms: vec!["FixtureApp".into()],
                evidence: vec![OwnershipEvidence {
                    kind: EvidenceKind::ProductId,
                    detail: "fixture registration".into(),
                    confidence: Confidence::High,
                }],
            })
            .collect();
        review.scan(vec![], roots, &FixtureRegistry, Arc::default());
        review
    }

    #[test]
    fn tree_has_no_implicit_target_and_keeps_checks_independent_of_inspection() {
        let mut review = registry_fixture();
        let mut state = Evidence::new(review.items(Tree::Registry));
        assert_eq!(state.cursor, None);
        assert_eq!(state.rows.len(), 6); // Two registry views, two values each.
        state.step(true);
        let first = state.cursor.unwrap();
        assert_eq!(state.position(), Some(1));
        state.step(true);
        let second = state.cursor.unwrap();
        assert_ne!(first, second);
        review.select(Tree::Registry, Some(first), true);
        assert_eq!(state.cursor, Some(second));
        state.toggle_parent(0);
        assert_eq!(state.cursor, None);
        assert_eq!(state.rows.len(), 4);
        state.step(true);
        assert_eq!(state.position(), Some(2));
        assert_ne!(state.cursor, Some(second));
        assert_eq!(Selection::from_review(&review).selected(), 1);
        assert!(review.items(Tree::Registry)[first].selected());
        assert!(review.approved(0).is_none());
    }

    #[test]
    fn find_wraps_across_registry_views_and_reopens_the_matching_group_only() {
        let review = registry_fixture();
        let items = review.items(Tree::Registry);
        let mut state = Evidence::new(items);
        state.toggle_parent(0);
        state.toggle_parent(1);
        state.step(false);
        assert_eq!(state.position(), None);
        state.find(items, "aLPha".into());
        let first = state.cursor.unwrap();
        assert_eq!(items[first].name, "Alpha");
        assert_eq!(state.rows.len(), 4);
        state.find(items, "Alpha".into());
        let next = state.cursor.unwrap();
        assert_ne!(first, next);
        assert_ne!(items[first].parent, items[next].parent);
        assert_eq!(state.rows.len(), 6);
        state.find(items, "Alpha".into());
        assert_eq!(state.cursor, Some(first));
        state.find(items, "definitely absent".into());
        assert!(state.no_match);
        assert_eq!(state.cursor, None);
        assert!(items.iter().all(|item| !item.selected()));
    }

    #[test]
    fn review_counts_and_labels_keep_value_and_registry_view_identity() {
        let mut review = registry_fixture();
        let labels = review
            .items(Tree::Registry)
            .iter()
            .map(identity)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(labels.len(), 4);
        assert!(
            labels
                .iter()
                .all(|name| name.contains("Alpha") || name.contains("Beta"))
        );
        assert!(labels.iter().any(|name| name.starts_with("X86")));
        assert!(labels.iter().any(|name| name.starts_with("X64")));
        assert_eq!(Selection::from_review(&review).selected(), 0);
        review.select(Tree::Registry, Some(1), true);
        assert_eq!(
            Selection::from_review(&review),
            Selection {
                keys: 1,
                kept_keys: 3,
                ..Default::default()
            }
        );
        assert!(review.approved(0).is_none());
    }
}
