use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    rc::Rc,
    time::{SystemTime, UNIX_EPOCH},
};
use wcleaner_core::resources::tr;

use wcleaner_core::{
    InstallEntry,
    inventory_view::{
        InventoryColumn, InventoryEntryMetadata, InventoryGroupMode, InventoryListRow,
        InventoryMergeSummary, InventoryProjection, InventoryRow, InventorySortDirection,
        InventoryViewMode, InventoryViewState, InventoryVisualRow, inventory_empty_state_message,
        project_inventory, save_inventory_view_state, visual_inventory_rows,
    },
};
use zgx::{compose::prelude::*, container_query::Query, reactive::Signal};

use super::{
    DesktopExec, DesktopModule, execute_vendor_uninstall_entry, match_catalog_entry,
    navigation::{glyph, rail_icon},
    scaled_font, spawn_desktop_operation,
};

fn now_epoch_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn mutate_view_state(
    view_state: &Signal<InventoryViewState>,
    status: &Signal<String>,
    persist: bool,
    mutate: impl FnOnce(&mut InventoryViewState),
) {
    let current = view_state.with_untracked(Clone::clone);
    let mut next = current.clone();
    mutate(&mut next);
    let save_result = (persist && next != current).then(|| save_inventory_view_state(&next));
    view_state.set(next);
    if let Some(Err(error)) = save_result {
        status.set(format!("Inventory view preference was not saved: {error}"));
    }
}

fn try_mutate_view_state(
    view_state: &Signal<InventoryViewState>,
    status: &Signal<String>,
    mutate: impl FnOnce(&mut InventoryViewState) -> Result<(), String>,
) -> bool {
    let current = view_state.with_untracked(Clone::clone);
    let mut next = current.clone();
    if let Err(error) = mutate(&mut next) {
        status.set(error);
        return false;
    }
    let save_result = (next != current).then(|| save_inventory_view_state(&next));
    view_state.set(next);
    if let Some(Err(error)) = save_result {
        status.set(format!("Inventory view preference was not saved: {error}"));
    }
    true
}

fn state_button(
    label: impl Into<String>,
    view_state: Signal<InventoryViewState>,
    status: Signal<String>,
    mutate: impl Fn(&mut InventoryViewState) + 'static,
) -> View {
    button()
        .px(8.)
        .py(4.)
        .child(text(label.into()).text_size(scaled_font(12.)))
        .on_click(move || {
            mutate_view_state(&view_state, &status, true, |state| mutate(state));
        })
}

fn mode_name(mode: InventoryViewMode, language: &str) -> String {
    match mode {
        InventoryViewMode::Details => tr(language, "programs.details"),
        InventoryViewMode::List => tr(language, "programs.mode-list"),
        InventoryViewMode::Icons => tr(language, "programs.mode-icons"),
    }
}

fn group_mode_name(mode: InventoryGroupMode, language: &str) -> String {
    match mode {
        InventoryGroupMode::None => tr(language, "programs.group-none"),
        InventoryGroupMode::NewInstalls => tr(language, "programs.group-new"),
        InventoryGroupMode::Publisher => tr(language, "programs.group-publisher"),
        InventoryGroupMode::Type => tr(language, "programs.group-type"),
        InventoryGroupMode::AccountScope => tr(language, "programs.group-scope"),
        InventoryGroupMode::Custom => tr(language, "programs.group-custom"),
    }
}

fn next_group_mode(mode: InventoryGroupMode) -> InventoryGroupMode {
    match mode {
        InventoryGroupMode::NewInstalls => InventoryGroupMode::None,
        InventoryGroupMode::None => InventoryGroupMode::Publisher,
        InventoryGroupMode::Publisher => InventoryGroupMode::Type,
        InventoryGroupMode::Type => InventoryGroupMode::AccountScope,
        InventoryGroupMode::AccountScope => InventoryGroupMode::Custom,
        InventoryGroupMode::Custom => InventoryGroupMode::NewInstalls,
    }
}

fn next_sort_column(column: InventoryColumn) -> InventoryColumn {
    let position = InventoryColumn::ALL
        .iter()
        .position(|candidate| *candidate == column)
        .unwrap_or(0);
    InventoryColumn::ALL[(position + 1) % InventoryColumn::ALL.len()]
}

fn column_width(column: InventoryColumn) -> f32 {
    match column {
        InventoryColumn::Name => 205.,
        InventoryColumn::Size => 62.,
        InventoryColumn::Version => 72.,
        InventoryColumn::Type => 58.,
        InventoryColumn::InstallationDate => 92.,
        InventoryColumn::Company => 118.,
        InventoryColumn::Comment => 128.,
        InventoryColumn::UninstallString => 170.,
        InventoryColumn::RegistryKey => 170.,
        InventoryColumn::Website => 140.,
        InventoryColumn::AccountScope => 82.,
        InventoryColumn::ProductId => 105.,
    }
}

pub(super) fn format_size(size_bytes: Option<u64>) -> String {
    let Some(bytes) = size_bytes else {
        return String::new();
    };
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.1} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.0} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn column_value(column: InventoryColumn, row: &InventoryRow) -> String {
    match column {
        InventoryColumn::Name => row.entry.display_name.clone(),
        InventoryColumn::Size => format_size(row.entry.size_bytes),
        InventoryColumn::Version => row.entry.version.clone().unwrap_or_default(),
        InventoryColumn::Type => format!("{:?}", row.entry.kind),
        InventoryColumn::InstallationDate => row.install_date.clone().unwrap_or_default(),
        InventoryColumn::Company => row.entry.publisher.clone().unwrap_or_default(),
        InventoryColumn::Comment => row.comment.clone(),
        InventoryColumn::UninstallString => row.entry.uninstall_command.clone().unwrap_or_default(),
        InventoryColumn::RegistryKey => row.entry.registry_key.clone().unwrap_or_default(),
        InventoryColumn::Website => row.website.clone().unwrap_or_default(),
        InventoryColumn::AccountScope => format!("{:?}", row.entry.account_scope),
        InventoryColumn::ProductId => row.entry.product_id.clone().unwrap_or_default(),
    }
}

/// Desktop-localized column labels; the core `label()` stays English
/// because CLI export formats depend on it.
fn column_label(column: InventoryColumn, language: &str) -> String {
    let key = match column {
        InventoryColumn::Name => "column.name",
        InventoryColumn::Size => "column.size",
        InventoryColumn::Version => "column.version",
        InventoryColumn::Type => "column.type",
        InventoryColumn::InstallationDate => "column.installation-date",
        InventoryColumn::Company => "column.company",
        InventoryColumn::Comment => "programs.comment",
        InventoryColumn::UninstallString => "column.uninstall-string",
        InventoryColumn::RegistryKey => "column.registry-key",
        InventoryColumn::Website => "programs.website",
        InventoryColumn::AccountScope => "column.scope",
        InventoryColumn::ProductId => "column.product-id",
    };
    tr(language, key)
}

fn sort_header_button(
    column: InventoryColumn,
    state: &InventoryViewState,
    view_state: Signal<InventoryViewState>,
    status: Signal<String>,
    language: &str,
) -> View {
    let marker = if state.sort_column == column {
        match state.sort_direction {
            InventorySortDirection::Ascending => " ↑",
            InventorySortDirection::Descending => " ↓",
        }
    } else {
        ""
    };
    state_button(
        format!("{}{marker}", column_label(column, language)),
        view_state,
        status,
        move |state| {
            if state.sort_column == column {
                state.sort_direction = match state.sort_direction {
                    InventorySortDirection::Ascending => InventorySortDirection::Descending,
                    InventorySortDirection::Descending => InventorySortDirection::Ascending,
                };
            } else {
                state.sort_column = column;
                state.sort_direction = InventorySortDirection::Ascending;
            }
        },
    )
    .w(column_width(column))
}

fn selection_button(
    row: &InventoryRow,
    view_state: Signal<InventoryViewState>,
    status: Signal<String>,
) -> View {
    let stable_id = row.entry.stable_id.clone();
    let selected = row.selected;
    button()
        .px(5.)
        .py(3.)
        .accessible_label(format!(
            "{} {}",
            if selected { "Deselect" } else { "Select" },
            row.entry.display_name
        ))
        .child(text(if selected { "[x]" } else { "[ ]" }).text_size(scaled_font(12.)))
        .on_click(move || {
            let stable_id = stable_id.clone();
            mutate_view_state(&view_state, &status, false, |state| {
                state.toggle_selected(&stable_id);
            });
        })
}

fn entry_badges(row: &InventoryRow) -> String {
    let mut badges = Vec::new();
    if row.is_new {
        badges.push("New");
    }
    if row.is_update {
        badges.push("Update");
    }
    if row.entry.hidden {
        badges.push("Hidden");
    }
    if row.entry.system_component {
        badges.push("System");
    }
    badges.join(" · ")
}

/// Both F2 and the visible controls must resolve the same unambiguous target.
/// A hidden selection is not permission to operate on its replacement.
pub(super) fn detail_candidate(
    projection: &InventoryProjection,
    state: &InventoryViewState,
) -> Option<InventoryRow> {
    let mut entries = projection.rows.iter().filter_map(|row| match row {
        InventoryListRow::Entry(row) => Some(row.as_ref()),
        InventoryListRow::GroupHeader { .. } => None,
    });
    match state.selected_ids.len() {
        0 if projection.visible_entries == 1 => entries.next(),
        1 => entries.find(|row| row.selected),
        _ => None,
    }
    .cloned()
}

impl DesktopExec {
    pub(super) fn current_program(&self) -> Option<InstallEntry> {
        if self.running.with_untracked(|running| *running) || self.review.is_open() {
            return None;
        }
        self.data.with_untracked(|data| {
            if data.inventory_error.is_some() {
                return None;
            }
            let state = self.inventory_view.with_untracked(Clone::clone);
            let query = self.query.with_untracked(Clone::clone);
            let projection = project_inventory(
                &state,
                &data.entries,
                &data.entries_metadata,
                &query,
                now_epoch_seconds(),
            );
            detail_candidate(&projection, &state).map(|row| row.entry)
        })
    }

    pub(super) fn review_target(&self, entry: &InstallEntry, armed: &Signal<Option<String>>) {
        if self.current_program().as_ref() == Some(entry) {
            self.open_review(entry.clone(), armed);
        }
    }
}

#[derive(Debug, PartialEq)]
enum VendorStep {
    Ignore,
    Arm,
    Confirm,
}

fn vendor_step(rendered: bool, live: bool) -> VendorStep {
    match (rendered, live) {
        (false, false) => VendorStep::Arm,
        (true, true) => VendorStep::Confirm,
        // A queued click on an old label can never be a confirmation.
        _ => VendorStep::Ignore,
    }
}

fn uninstall_action(
    inventory_row: &InventoryRow,
    exec: Rc<DesktopExec>,
    armed_uninstall: Signal<Option<String>>,
    language: &str,
) -> View {
    let entry = inventory_row.entry.clone();
    // A refreshed registration is not the command the user saw before.
    let stable_id = format!(
        "program:{}:{}",
        exec.data.with_untracked(|data| data.revision),
        wcleaner_core::install_entry_identity_hash(&entry)
    );
    let armed_now =
        armed_uninstall.with_untracked(|armed| armed.as_deref() == Some(stable_id.as_str()));
    let armed_state = armed_uninstall.clone();
    button()
        .px(10.)
        .py(5.)
        .child(
            text(if armed_now {
                tr(language, "action.confirm-uninstall")
            } else {
                tr(language, "action.uninstall")
            })
            .text_size(scaled_font(13.)),
        )
        .on_click(move || {
            let row_id_click = stable_id.clone();
            let is_armed =
                armed_state.with_untracked(|armed| armed.as_deref() == Some(row_id_click.as_str()));
            if exec.current_program().as_ref() != Some(&entry) {
                armed_state.set(None);
                return;
            }
            match vendor_step(armed_now, is_armed) {
                VendorStep::Ignore => return,
                VendorStep::Arm => {
                    armed_state.set(Some(row_id_click));
                    return;
                }
                VendorStep::Confirm => {}
            }
            armed_state.set(None);
            let entry_operation = entry.clone();
            // Keep the original scan roots even if the vendor removes its
            // inventory registration.
            let review_entry = entry_operation.clone();
            let review_armed = armed_state.clone();
            spawn_desktop_operation(
                &exec,
                format!(
                    "Running vendor uninstaller for {}...",
                    entry_operation.display_name
                ),
                move || execute_vendor_uninstall_entry(&entry_operation),
                move |exec| {
                    exec.running.set(false);
                    if !exec.review.is_open() {
                        exec.open_review(review_entry, &review_armed);
                    }
                },
            );
        })
}

fn details_panel(
    inventory_row: InventoryRow,
    exec: Option<Rc<DesktopExec>>,
    armed_uninstall: Signal<Option<String>>,
    status: Signal<String>,
    language: &str,
) -> View {
    let entry = inventory_row.entry.clone();
    let mut panel = column()
        .w_full()
        .gap(3.)
        .p(8.)
        .child(
            text(format!(
                "{} — {}",
                tr(language, "programs.details"),
                entry.display_name
            ))
            .text_size(scaled_font(16.)),
        )
        .child(
            text(format!(
                "{} {} · {} · {:?} · {:?} · {}",
                tr(language, "programs.version"),
                entry.version.as_deref().unwrap_or("unknown"),
                entry.publisher.as_deref().unwrap_or("unknown publisher"),
                entry.kind,
                entry.account_scope,
                format_size(entry.size_bytes)
            ))
            .text_size(scaled_font(12.)),
        )
        .child(
            text(format!(
                "{} {} · {} {} · {} {}",
                tr(language, "programs.install-date"),
                inventory_row.install_date.as_deref().unwrap_or("unknown"),
                tr(language, "programs.location"),
                entry.install_location.as_deref().unwrap_or("unknown"),
                tr(language, "programs.product"),
                entry.product_id.as_deref().unwrap_or("unknown")
            ))
            .text_size(scaled_font(12.)),
        )
        .child(
            text(format!(
                "{} {} · {} {}",
                tr(language, "programs.registry"),
                entry.registry_key.as_deref().unwrap_or("unavailable"),
                tr(language, "programs.uninstall-cmd"),
                entry.uninstall_command.as_deref().unwrap_or("unavailable")
            ))
            .text_size(scaled_font(11.)),
        );
    if !inventory_row.comment.is_empty() {
        panel = panel.child(
            text(format!(
                "{}: {}",
                tr(language, "programs.comment"),
                inventory_row.comment
            ))
            .text_size(scaled_font(12.)),
        );
    }
    if let Some(website) = inventory_row
        .website
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        panel = panel.child(
            text(format!("{}: {website}", tr(language, "programs.website")))
                .text_size(scaled_font(12.)),
        );
    }
    if let Some(help_link) = inventory_row
        .help_link
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        panel = panel.child(
            text(format!(
                "{}: {help_link}",
                tr(language, "programs.help-link")
            ))
            .text_size(scaled_font(12.)),
        );
    }
    if let Some(update_link) = inventory_row
        .update_link
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        panel = panel.child(
            text(format!(
                "{}: {update_link}",
                tr(language, "programs.update-link")
            ))
            .text_size(scaled_font(12.)),
        );
    }
    let badges = entry_badges(&inventory_row);
    if !badges.is_empty() {
        panel = panel.child(text(badges).text_size(scaled_font(12.)));
    }

    let catalog_status = status.clone();
    let entry_for_catalog = entry.clone();
    let mut actions = row().gap(8.).flex_wrap().child(
        button()
            .px(10.)
            .py(5.)
            .child(text(tr(language, "programs.catalog")).text_size(scaled_font(13.)))
            .on_click(move || {
                catalog_status.set(match_catalog_entry(&entry_for_catalog));
            }),
    );
    if let Some(exec) = exec {
        let review_exec = exec.clone();
        let review_entry = entry.clone();
        let review_armed = armed_uninstall.clone();
        actions = actions.child(
            button()
                .px(8.)
                .py(5.)
                .child(text(tr(language, "programs.leftovers")).text_size(scaled_font(13.)))
                .on_click(move || review_exec.review_target(&review_entry, &review_armed)),
        );
        actions = actions.child(uninstall_action(
            &inventory_row,
            exec,
            armed_uninstall,
            language,
        ));
    }
    panel.child(actions)
}

fn icon_card(
    inventory_row: &InventoryRow,
    view_state: Signal<InventoryViewState>,
    status: Signal<String>,
) -> View {
    let initial = inventory_row
        .entry
        .display_name
        .chars()
        .next()
        .unwrap_or('?')
        .to_uppercase()
        .collect::<String>();
    column()
        .w(270.)
        .h_full()
        .p(8.)
        .gap(3.)
        .child(
            row()
                .items_center()
                .gap(8.)
                .child(text(initial).text_size(scaled_font(28.)))
                .child(selection_button(inventory_row, view_state, status)),
        )
        .child(text(inventory_row.entry.display_name.clone()).text_size(scaled_font(14.)))
        .child(
            text(format!(
                "{} · {}",
                inventory_row.entry.version.as_deref().unwrap_or("unknown"),
                inventory_row
                    .entry
                    .publisher
                    .as_deref()
                    .unwrap_or("unknown publisher")
            ))
            .text_size(scaled_font(11.)),
        )
        .child(text(entry_badges(inventory_row)).text_size(scaled_font(11.)))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn inventory_list_filtered(
    entries: Rc<Vec<InstallEntry>>,
    metadata: Rc<BTreeMap<String, InventoryEntryMetadata>>,
    inventory_error: Option<String>,
    merge_summary: InventoryMergeSummary,
    search: &str,
    offset: Signal<f32>,
    export_status: Signal<String>,
    view_state: Signal<InventoryViewState>,
    group_input: Signal<String>,
    comment_input: Signal<String>,
    exec: Option<Rc<DesktopExec>>,
    armed_uninstall: Signal<Option<String>>,
    language: &str,
) -> View {
    let state = view_state.get();
    let projection = project_inventory(&state, &entries, &metadata, search, now_epoch_seconds());
    let mut visible_id_set = BTreeSet::new();
    let visible_ids = Rc::new(
        projection
            .rows
            .iter()
            .filter_map(|row| match row {
                InventoryListRow::Entry(row) => {
                    visible_id_set.insert(row.entry.stable_id.clone());
                    Some(row.entry.stable_id.clone())
                }
                InventoryListRow::GroupHeader { .. } => None,
            })
            .collect::<Vec<_>>(),
    );
    let export_entries = Rc::new(
        projection
            .rows
            .iter()
            .filter_map(|row| match row {
                InventoryListRow::Entry(row) => Some(row.entry.clone()),
                InventoryListRow::GroupHeader { .. } => None,
            })
            .collect::<Vec<_>>(),
    );
    let detail_row = detail_candidate(&projection, &state);
    let empty_message = inventory_empty_state_message(
        inventory_error.as_deref(),
        projection.total_entries,
        projection.visible_entries,
        search,
        &state,
    );
    let visual = Rc::new(visual_inventory_rows(&projection, state.view_mode));
    let visual_count = visual.len();
    let key_rows = visual.clone();
    let rows_by_key = Rc::new(
        visual
            .iter()
            .map(|row| (row.key(), row.clone()))
            .collect::<HashMap<_, _>>(),
    );
    let selected_count = state.selected_ids.intersection(&visible_id_set).count();

    let mut mode_row = row().gap(6.).flex_wrap().items_center().child(
        text(format!(
            "{} of {} entries · {} selected · refresh +{} ~{} -{} · F2 reviews a single program",
            projection.visible_entries,
            projection.total_entries,
            selected_count,
            merge_summary.added,
            merge_summary.changed,
            merge_summary.removed,
        ))
        .text_size(scaled_font(12.)),
    );
    for mode in [
        InventoryViewMode::Details,
        InventoryViewMode::List,
        InventoryViewMode::Icons,
    ] {
        let label = if state.view_mode == mode {
            format!("{} ✓", mode_name(mode, language))
        } else {
            mode_name(mode, language)
        };
        mode_row = mode_row.child(state_button(
            label,
            view_state.clone(),
            export_status.clone(),
            move |state| state.view_mode = mode,
        ));
    }
    mode_row = mode_row.child(state_button(
        format!(
            "{} {}",
            tr(language, "programs.group"),
            group_mode_name(state.group_mode, language)
        ),
        view_state.clone(),
        export_status.clone(),
        move |state| state.group_mode = next_group_mode(state.group_mode),
    ));
    mode_row = mode_row.child(state_button(
        format!(
            "{} {}",
            tr(language, "programs.sort"),
            column_label(state.sort_column, language)
        ),
        view_state.clone(),
        export_status.clone(),
        move |state| state.sort_column = next_sort_column(state.sort_column),
    ));
    mode_row = mode_row.child(state_button(
        match state.sort_direction {
            InventorySortDirection::Ascending => tr(language, "programs.sort-ascending"),
            InventorySortDirection::Descending => tr(language, "programs.sort-descending"),
        },
        view_state.clone(),
        export_status.clone(),
        move |state| {
            state.sort_direction = match state.sort_direction {
                InventorySortDirection::Ascending => InventorySortDirection::Descending,
                InventorySortDirection::Descending => InventorySortDirection::Ascending,
            };
        },
    ));

    let export_entries_for_click = export_entries.clone();
    let export_status_for_click = export_status.clone();
    mode_row = mode_row.child(
        button()
            .px(10.)
            .py(5.)
            .child(text(tr(language, "programs.export-html")).text_size(scaled_font(13.)))
            .on_click(move || {
                let rows = wcleaner_exporters::inventory_rows(&export_entries_for_click);
                let contents = wcleaner_exporters::export_inventory(
                    &rows,
                    wcleaner_exporters::InventoryExportFormat::Html,
                );
                let Some(base) = std::env::var_os("LOCALAPPDATA") else {
                    export_status_for_click.set("Export failed: LOCALAPPDATA unavailable".into());
                    return;
                };
                let directory = std::path::PathBuf::from(base)
                    .join("WCleaner")
                    .join("Exports");
                let result = std::fs::create_dir_all(&directory).and_then(|_| {
                    let stamp = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|duration| duration.as_secs())
                        .unwrap_or(0);
                    let path = directory.join(format!("inventory-{stamp}.html"));
                    std::fs::write(&path, contents).map(|_| path)
                });
                match result {
                    Ok(path) => {
                        export_status_for_click.set(format!(
                            "Exported {} inventory rows to {}",
                            rows.len(),
                            path.display()
                        ));
                    }
                    Err(error) => {
                        export_status_for_click.set(format!("Inventory export failed: {error}"));
                    }
                }
            }),
    );

    let mut filter_row = row().gap(6.).flex_wrap();
    filter_row = filter_row.child(state_button(
        if state.new_only {
            format!("{} ✓", tr(language, "programs.new-only"))
        } else {
            tr(language, "programs.new-only")
        },
        view_state.clone(),
        export_status.clone(),
        |state| state.new_only = !state.new_only,
    ));
    filter_row = filter_row.child(state_button(
        if state.updates_only {
            format!("{} ✓", tr(language, "programs.updates-only"))
        } else {
            tr(language, "programs.updates-only")
        },
        view_state.clone(),
        export_status.clone(),
        |state| state.updates_only = !state.updates_only,
    ));
    filter_row = filter_row.child(state_button(
        if state.include_hidden {
            format!("{} ✓", tr(language, "programs.hidden-shown"))
        } else {
            tr(language, "programs.show-hidden")
        },
        view_state.clone(),
        export_status.clone(),
        |state| state.include_hidden = !state.include_hidden,
    ));
    filter_row = filter_row.child(state_button(
        if state.include_system {
            format!("{} ✓", tr(language, "programs.system-shown"))
        } else {
            tr(language, "programs.show-system")
        },
        view_state.clone(),
        export_status.clone(),
        |state| state.include_system = !state.include_system,
    ));
    let select_visible_ids = visible_ids.clone();
    let select_view_state = view_state.clone();
    let select_status = export_status.clone();
    filter_row = filter_row.child(
        button()
            .px(8.)
            .py(4.)
            .child(text(tr(language, "programs.select-visible")).text_size(scaled_font(12.)))
            .on_click(move || {
                let ids = select_visible_ids.clone();
                mutate_view_state(&select_view_state, &select_status, false, |state| {
                    state.select_ids(ids.iter().cloned());
                });
            }),
    );
    let clear_view_state = view_state.clone();
    let clear_status = export_status.clone();
    filter_row = filter_row.child(
        button()
            .px(8.)
            .py(4.)
            .child(text(tr(language, "programs.clear-selection")).text_size(scaled_font(12.)))
            .on_click(move || {
                mutate_view_state(&clear_view_state, &clear_status, false, |state| {
                    state.clear_selection();
                });
            }),
    );

    let mut customization_row = row().gap(6.).flex_wrap().items_center();
    customization_row =
        customization_row.child(text_input("Group name", group_input.clone()).w(170.));
    let assign_group_input = group_input.clone();
    let assign_view_state = view_state.clone();
    let assign_status = export_status.clone();
    customization_row = customization_row.child(
        button()
            .px(8.)
            .py(4.)
            .child(text(tr(language, "programs.assign-selected")).text_size(scaled_font(12.)))
            .on_click(move || {
                let group_name =
                    assign_group_input.with_untracked(|value| value.trim().to_string());
                let selected = assign_view_state
                    .with_untracked(|state| state.selected_ids.iter().cloned().collect::<Vec<_>>());
                if selected.is_empty() {
                    assign_status
                        .set("Select one or more programs before assigning a group".into());
                    return;
                }
                if try_mutate_view_state(&assign_view_state, &assign_status, |state| {
                    state.assign_group(&selected, &group_name).map(|_| ())
                }) {
                    assign_group_input.set(String::new());
                }
            }),
    );
    let ungroup_view_state = view_state.clone();
    let ungroup_status = export_status.clone();
    customization_row = customization_row.child(
        button()
            .px(8.)
            .py(4.)
            .child(text(tr(language, "programs.ungroup-selected")).text_size(scaled_font(12.)))
            .on_click(move || {
                let selected = ungroup_view_state
                    .with_untracked(|state| state.selected_ids.iter().cloned().collect::<Vec<_>>());
                mutate_view_state(&ungroup_view_state, &ungroup_status, true, |state| {
                    state.ungroup(&selected);
                });
            }),
    );
    customization_row =
        customization_row.child(text_input("Comment", comment_input.clone()).w(190.));
    let comment_target = detail_row.as_ref().map(|row| row.entry.stable_id.clone());
    let comment_input_for_click = comment_input.clone();
    let comment_view_state = view_state.clone();
    let comment_status = export_status.clone();
    customization_row = customization_row.child(
        button()
            .px(8.)
            .py(4.)
            .child(text(tr(language, "programs.set-comment")).text_size(scaled_font(12.)))
            .on_click(move || {
                let selected = comment_view_state
                    .with_untracked(|state| state.selected_ids.iter().cloned().collect::<Vec<_>>());
                let target = if selected.len() == 1 {
                    selected.first().cloned()
                } else {
                    comment_target.clone()
                };
                let Some(target) = target else {
                    comment_status.set("No visible program can receive a comment".into());
                    return;
                };
                if selected.len() > 1 {
                    comment_status.set(
                        "Comments apply to one program; select exactly one or use the details row"
                            .into(),
                    );
                    return;
                }
                let comment = comment_input_for_click.with_untracked(|value| value.clone());
                if try_mutate_view_state(&comment_view_state, &comment_status, |state| {
                    state.set_comment(&target, &comment).map(|_| ())
                }) {
                    comment_input_for_click.set(String::new());
                }
            }),
    );

    let mut column_row = row()
        .gap(5.)
        .flex_wrap()
        .child(text(tr(language, "programs.columns")).text_size(scaled_font(12.)));
    for column in InventoryColumn::ALL {
        let visible = state.visible_columns.contains(&column);
        column_row = column_row.child(
            state_button(
                format!(
                    "{}{}",
                    column_label(column, language),
                    if visible { " ✓" } else { "" }
                ),
                view_state.clone(),
                export_status.clone(),
                move |state| {
                    state.toggle_column(column);
                },
            )
            .disabled(column == InventoryColumn::Name),
        );
    }

    let mut page = column()
        .w_full()
        .h_full()
        .gap(7.)
        .child(mode_row)
        .child(filter_row)
        .child(customization_row)
        .child(column_row);

    if state.view_mode == InventoryViewMode::Details {
        let mut header = row().w_full().items_center().gap(4.).child(text("").w(34.));
        for column in &state.visible_columns {
            header = header.child(sort_header_button(
                *column,
                &state,
                view_state.clone(),
                export_status.clone(),
                language,
            ));
        }
        page = page.child(header);
    }

    if let Some(row) = detail_row {
        page = page.child(details_panel(
            row,
            exec.clone(),
            armed_uninstall.clone(),
            export_status.clone(),
            language,
        ));
    }

    if let Some(message) = empty_message {
        page = page.child(text(message).text_size(scaled_font(14.)).text_wrap(true));
    }
    if let Some(error) = inventory_error
        && projection.visible_entries != 0
    {
        page = page.child(
            text(format!(
                "Inventory discovery error after showing the previous snapshot: {error}"
            ))
            .text_size(scaled_font(12.)),
        );
    }

    let row_height = match state.view_mode {
        InventoryViewMode::Details => 48.,
        InventoryViewMode::List => 40.,
        InventoryViewMode::Icons => 92.,
    };
    let list_view_state = view_state.clone();
    let list_status = export_status.clone();
    let visible_columns = state.visible_columns.clone();
    let mode = state.view_mode;
    page.child(
        virtual_list(
            offset,
            row_height,
            4,
            move || visual_count,
            move |index| key_rows[index].key(),
            move |_, key, _| {
                let Some(visual_row) = rows_by_key.get(&key) else {
                    return text("Inventory row unavailable");
                };
                match visual_row {
                    InventoryVisualRow::GroupHeader { name, count } => row()
                        .w_full()
                        .h_full()
                        .px(8.)
                        .items_center()
                        .child(text(format!("{name} ({count})")).text_size(scaled_font(14.))),
                    InventoryVisualRow::Entry(inventory_row)
                        if mode == InventoryViewMode::Details =>
                    {
                        let mut line = row().w_full().h_full().px(4.).items_center().gap(4.).child(
                            selection_button(
                                inventory_row,
                                list_view_state.clone(),
                                list_status.clone(),
                            ),
                        );
                        for column in &visible_columns {
                            line = line.child(
                                text(column_value(*column, inventory_row))
                                    .w(column_width(*column))
                                    .text_size(scaled_font(11.)),
                            );
                        }
                        line
                    }
                    InventoryVisualRow::Entry(inventory_row) => row()
                        .w_full()
                        .h_full()
                        .px(8.)
                        .items_center()
                        .gap(8.)
                        .child(selection_button(
                            inventory_row,
                            list_view_state.clone(),
                            list_status.clone(),
                        ))
                        .child(
                            text(inventory_row.entry.display_name.clone())
                                .w(300.)
                                .text_size(scaled_font(14.)),
                        )
                        .child(
                            text(inventory_row.entry.version.clone().unwrap_or_default())
                                .w(90.)
                                .text_size(scaled_font(12.)),
                        )
                        .child(
                            text(inventory_row.entry.publisher.clone().unwrap_or_default())
                                .w(180.)
                                .text_size(scaled_font(12.)),
                        )
                        .child(
                            text(entry_badges(inventory_row))
                                .w_full()
                                .text_size(scaled_font(11.)),
                        ),
                    InventoryVisualRow::IconSet(rows) => {
                        let cards = rows
                            .iter()
                            .map(|inventory_row| {
                                icon_card(
                                    inventory_row,
                                    list_view_state.clone(),
                                    list_status.clone(),
                                )
                            })
                            .collect::<Vec<_>>();
                        row().w_full().h_full().px(6.).gap(8.).children_vec(cards)
                    }
                }
            },
        )
        .w_full()
        .h_full()
        .keyboard_navigation(true)
        .id("inventory-list"),
    )
}

pub(super) struct Workbench {
    pub data: super::DesktopData,
    pub query: Signal<String>,
    pub state: Signal<InventoryViewState>,
    pub offset: Signal<f32>,
    pub status: String,
    pub exec: Option<Rc<DesktopExec>>,
    pub armed: Signal<Option<String>>,
    pub table: Signal<bool>,
    pub language: Rc<str>,
    pub ink: super::workbench::Ink,
    pub busy: bool,
    pub module: Signal<DesktopModule>,
    pub hidden_modules: Rc<Vec<String>>,
    pub search: Rc<std::cell::RefCell<Option<zgx::compose::NodeHandle>>>,
    pub reduced_transparency: bool,
}

/// Keep the edit control mounted while filtering. Both panes consume the same
/// projection; inspecting a scan result never rebuilds the inventory index.
pub(super) fn workbench(w: Workbench) -> View {
    component(move |cx| {
        let w = Rc::new(w);
        let ink = w.ink;
        let query = w.query.clone();
        let language = &w.language;
        let state = w.state.with_untracked(Clone::clone);
        let entries = w.data.entries.clone();
        let metadata = w.data.entries_metadata.clone();
        let project = move |q: &str| {
            Rc::new(project_inventory(
                &state,
                &entries,
                &metadata,
                q,
                now_epoch_seconds(),
            ))
        };
        let mut last = query.with_untracked(Clone::clone);
        let rows = cx.state(project(&last));
        let update = rows.clone();
        let offset = w.offset.clone();
        let armed = w.armed.clone();
        cx.retain(cx.runtime().effect_now(move || {
            let q = query.get();
            if q != last {
                last = q;
                armed.set(None);
                offset.set(0.);
                update.set(project(&last));
            }
        }));
        let count = rows.clone();
        let left = w.clone();
        let index = rows.clone();
        let advanced = w.clone();
        let refresh = w.clone();
        let reviewing = w.exec.as_ref().is_some_and(|exec| exec.review.is_open());
        let search = w.search.clone();
        let find = tr(language, "workbench.find");
        let refresh_label = if w.busy {
            tr(language, "action.cancel-scan")
        } else {
            format!("{}   F5", tr(language, "action.refresh"))
        };
        let sidebar = column()
            .w(scaled_font(239.).min(334.))
            .max_w_percent(40.)
            .h_full()
            .container()
            .child(
                column()
                    .px(12.)
                    .pt(9.)
                    .gap(10.)
                    .shrink_0()
                    .child(
                        row()
                            .items_center()
                            .h(scaled_font(34.))
                            .w_full()
                            .bg(rgb(ink.tray))
                            .border(1.)
                            .rounded(8.)
                            .border_color(rgb(ink.edge))
                            .px(8.)
                            .gap(6.)
                            .text_color(rgb(ink.muted))
                            .child(
                                glyph("M15 8a6.5 6.5 0 1 1-13 0a6.5 6.5 0 1 1 13 0 M13 13l5 5")
                                    .when_container(Query::new().max_w(scaled_font(160.)), |s| {
                                        s.hidden()
                                    }),
                            )
                            .child(
                                text_input(find.clone(), w.query.clone())
                                    .id("workbench-search")
                                    .placeholder(find)
                                    .placeholder_color(rgb(ink.muted))
                                    .text_color(rgb(ink.fg))
                                    .text_size(scaled_font(12.5))
                                    .h_full()
                                    .grow()
                                    .min_w(0.)
                                    .flex_basis(0.)
                                    .p(0.)
                                    .border(0.)
                                    .bg(rgba(0))
                                    .focus(move |style| {
                                        style.outline(2., rgb(ink.accent)).outline_offset(-1.)
                                    })
                                    .select_on_focus(true)
                                    .disabled(reviewing)
                                    .disabled_style(|s| s.opacity(1.))
                                    .on_mount(move |handle| *search.borrow_mut() = Some(handle)),
                            )
                            .child(
                                text(tr(language, "workbench.find-key"))
                                    .text_size(scaled_font(11.))
                                    .accessible_hidden()
                                    .reactive_style({
                                        let query = w.query.clone();
                                        move || {
                                            if reviewing || !query.with(String::is_empty) {
                                                Styles::new().hidden()
                                            } else {
                                                Styles::new()
                                            }
                                        }
                                    })
                                    .when_container(Query::new().max_w(scaled_font(230.)), |s| {
                                        s.hidden()
                                    }),
                            ),
                    )
                    .child(
                        row()
                            .w_full()
                            .items_center()
                            .child(w.sort_button(InventoryColumn::Name, Some(count)))
                            .child(w.sort_button(InventoryColumn::Size, None))
                            .child(
                                w.icon_action(
                                    tr(language, "workbench.table"),
                                    "M2 3h16v14H2z M2 7h16M8 7v10M13 7v10",
                                )
                                .disabled(reviewing)
                                .on_click(move || {
                                    advanced.armed.set(None);
                                    advanced.table.set(true);
                                }),
                            )
                            .child(
                                w.icon_action(
                                    refresh_label,
                                    if w.busy {
                                        "M4 4l12 12M4 16L16 4"
                                    } else {
                                        "M3 4v5h5M3 9a7 7 0 1 1 1 5"
                                    },
                                )
                                .disabled(w.exec.is_none())
                                .on_click(move || {
                                    if let Some(exec) = &refresh.exec {
                                        if refresh.busy {
                                            exec.cancel_inventory(&refresh.language);
                                        } else {
                                            exec.refresh_inventory();
                                        }
                                    }
                                }),
                            ),
                    ),
            )
            .child(
                switch(
                    move || index.get(),
                    move |projection, _| left.list(projection),
                )
                .w_full()
                .grow()
                .min_h(0.)
                .flex_basis(0.)
                .overflow_hidden(),
            )
            .child(w.shortcuts());
        let right = w.clone();
        let revision = w.exec.as_ref().map(|e| e.review.revision.clone());
        let mut shell = row()
            .w_full()
            .h_full()
            .pr(7.)
            .pb(7.)
            .bg(rgb(ink.sidebar))
            .text_color(rgb(ink.fg));
        if !w.reduced_transparency && ink.sidebar == 0x242429 {
            shell = shell.bg_gradient(
                std::f32::consts::PI,
                [
                    GradientStop {
                        offset: 0.,
                        color: rgb(0x28272e),
                    },
                    GradientStop {
                        offset: 0.58,
                        color: rgb(ink.sidebar),
                    },
                    GradientStop {
                        offset: 1.,
                        color: rgb(0x332e39),
                    },
                ],
            );
        }
        shell.child(sidebar).child(
            switch(
                move || (rows.get(), revision.as_ref().map(Signal::get)),
                move |(projection, _), cx| {
                    if let Some(exec) = &right.exec
                        && let Some(page) = exec.review_view(ink, &right.language, cx)
                    {
                        return page;
                    }
                    right.preview(&projection, cx)
                },
            )
            .grow()
            .flex_basis(0.)
            .min_w(0.)
            .h_full()
            .bg(rgb(ink.paper))
            .border(1.)
            .border_color(rgb(ink.edge))
            .rounded(12.)
            .overflow_hidden(),
        )
    })
}

impl Workbench {
    fn shortcuts(&self) -> View {
        let ink = self.ink;
        // At reduced heights these destinations remain on the same native
        // module rail. The inventory keeps the remaining space for scrolling.
        let mut links = column()
            .px(10.)
            .pb(10.)
            .gap(1.)
            .shrink_0()
            .when_container(Query::new().max_h(scaled_font(470.)), |s| s.hidden())
            .child(column().px(8.).pb(8.).child(ink.line()));
        for (module, id, key) in [
            (DesktopModule::Backups, "backups", "nav.backups"),
            (
                DesktopModule::OperationHistory,
                "history",
                "nav.operation-history",
            ),
            (DesktopModule::Settings, "settings", "nav.settings"),
        ] {
            if module != DesktopModule::Settings
                && self.hidden_modules.iter().any(|hidden| hidden == id)
            {
                continue;
            }
            let target = self.module.clone();
            let armed = self.armed.clone();
            let mut link = button()
                .w_full()
                .h(scaled_font(36.))
                .px(10.)
                .py(0.)
                .gap(10.)
                .items_center()
                .justify_start()
                .rounded(7.)
                .bg(rgba(0))
                .text_color(rgb(ink.fg))
                .focus(move |s| s.outline(2., rgb(ink.accent)).outline_offset(-2.))
                .hover(move |s| s.bg(rgb(ink.selected)))
                .accessible_label(tr(&self.language, key))
                .child(rail_icon(&module))
                .child(
                    text(tr(&self.language, &format!("nav.short-{id}")))
                        .text_size(scaled_font(13.))
                        .grow()
                        .min_w(0.)
                        .truncate(),
                );
            if module == DesktopModule::Settings {
                link = link.child(
                    text(tr(&self.language, "workbench.settings-key"))
                        .text_size(scaled_font(11.))
                        .text_color(rgb(ink.muted))
                        .accessible_hidden()
                        .when_container(Query::new().max_w(scaled_font(195.)), |s| s.hidden()),
                );
            }
            links = links.child(link.on_click(move || {
                armed.set(None);
                target.set(module.clone());
            }));
        }
        links
    }

    fn icon_action(&self, label: String, path: &'static str) -> View {
        let ink = self.ink;
        let size = scaled_font(30.).clamp(28., 42.);
        button()
            .size(size, size)
            .shrink_0()
            .p(0.)
            .items_center()
            .justify_center()
            .rounded(6.)
            .bg(rgba(0))
            .text_color(rgb(ink.muted))
            .focus(move |s| s.outline(2., rgb(ink.accent)).outline_offset(-2.))
            .hover(move |s| s.bg(rgb(ink.selected)).text_color(rgb(ink.fg)))
            .accessible_label(label.clone())
            .child(glyph(path).tooltip(label))
    }

    fn sort_button(
        &self,
        column: InventoryColumn,
        count: Option<Signal<Rc<InventoryProjection>>>,
    ) -> View {
        let view_state = self.state.clone();
        let ink = self.ink;
        let is_name = column == InventoryColumn::Name;
        let key = if is_name {
            "workbench.sort-name"
        } else {
            "workbench.sort-size"
        };
        let (active, ascending) = view_state.with_untracked(|state| {
            (
                state.sort_column == column,
                state.sort_direction == InventorySortDirection::Ascending,
            )
        });
        let mut label = tr(&self.language, key);
        if active {
            label.push_str(" · ");
            label.push_str(&tr(
                &self.language,
                if ascending {
                    "programs.sort-ascending"
                } else {
                    "programs.sort-descending"
                },
            ));
        }
        let mut control = if let Some(count) = count {
            button()
                .grow()
                .min_w(0.)
                .flex_basis(0.)
                .px(5.)
                .py(4.)
                .gap(5.)
                .items_center()
                .justify_start()
                .rounded(6.)
                .bg(rgba(0))
                .text_color(rgb(ink.muted))
                .focus(move |s| s.outline(2., rgb(ink.accent)).outline_offset(-2.))
                .hover(move |s| s.bg(rgb(ink.selected)))
                .accessible_label(label.clone())
                .overflow_hidden()
                .child(
                    text(tr(&self.language, "workbench.installed"))
                        .font_weight(600)
                        .text_size(scaled_font(12.))
                        .min_w(0.)
                        .truncate()
                        .when_container(Query::new().max_w(scaled_font(165.)), |s| s.hidden()),
                )
                .child(
                    text_signal(move || count.with(|p| p.visible_entries.to_string()))
                        .text_size(scaled_font(11.5))
                        .tooltip(label),
                )
                .child(
                    text(if active && !ascending {
                        "↓"
                    } else if active {
                        "↑"
                    } else {
                        ""
                    })
                    .text_size(scaled_font(11.))
                    .when_container(Query::new().max_w(scaled_font(228.)), |s| s.hidden()),
                )
        } else {
            self.icon_action(
                label,
                if active && !ascending {
                    "M2 5h10M2 10h7M2 15h4M15 7v10m-3-3 3 3 3-3"
                } else {
                    "M2 5h10M2 10h7M2 15h4M15 17V7m-3 3 3-3 3 3"
                },
            )
        };
        if let Some(exec) = &self.exec {
            let offset = self.offset.clone();
            let status = exec.status.clone();
            control = control.on_click(move || {
                mutate_view_state(&view_state, &status, true, |state| {
                    offset.set(0.);
                    state.sort_direction = if state.sort_column == column
                        && state.sort_direction == InventorySortDirection::Ascending
                    {
                        InventorySortDirection::Descending
                    } else {
                        InventorySortDirection::Ascending
                    };
                    state.sort_column = column;
                });
            });
        } else {
            control = control.disabled(true);
        }
        control
    }

    fn list(&self, projection: Rc<InventoryProjection>) -> View {
        let ink = self.ink;
        if projection.visible_entries == 0 {
            return ink.hint(self.empty_text(&projection)).p(16.);
        }
        let language = self.language.clone();
        let by_recency = self
            .state
            .with_untracked(|s| s.group_mode == InventoryGroupMode::NewInstalls);
        // No redundant "Other programs" heading before a single baseline
        // group. Keep user-defined group labels, keys and entry IDs intact.
        let first = usize::from(
            by_recency
                && matches!(
                    projection.rows.as_slice(),
                    [InventoryListRow::GroupHeader { count, .. }, InventoryListRow::Entry(entry), ..]
                    if *count == projection.visible_entries && !entry.is_new
                ),
        );
        let count = projection.rows.len() - first;
        let keys = projection.clone();
        let state = self.state.clone();
        let exec = self.exec.clone();
        let armed = self.armed.clone();
        let active = detail_candidate(&projection, &state.with_untracked(Clone::clone))
            .map(|r| r.entry.stable_id);
        virtual_list(
            self.offset.clone(),
            scaled_font(37.),
            4,
            move || count,
            move |index| keys.rows[index + first].key(),
            move |index, _, _| {
                let idx = index.with_untracked(|i| *i) + first;
                let Some(item) = projection.rows.get(idx) else {
                    return div();
                };
                let record = match item {
                    InventoryListRow::GroupHeader { name, count } => {
                        let label = if by_recency {
                            let is_new = matches!(projection.rows.get(idx + 1),Some(InventoryListRow::Entry(entry)) if entry.is_new);
                            tr(&language, if is_new { "workbench.new-programs" } else { "workbench.other-programs" })
                        } else {
                            name.clone()
                        };
                        return column()
                            .w_full()
                            .h_full()
                            .px(14.)
                            .justify_center()
                            .child(ink.hint(format!("{label}  ·  {count}")).truncate());
                    }
                    InventoryListRow::Entry(item) => item,
                };
                let selected = active.as_ref() == Some(&record.entry.stable_id);
                let entry = &record.entry;
                let stable_id = entry.stable_id.clone();
                let exec = exec.clone();
                let state = state.clone();
                let armed = armed.clone();
                let publisher = entry.publisher.as_deref().unwrap_or_default();
                let size = format_size(entry.size_bytes);
                let label = [entry.display_name.as_str(), publisher, size.as_str()]
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(" · ");
                let fill = if selected { rgb(ink.selected) } else { rgba(0) };
                column().w_full().h_full().px(9.).py(2.).child(
                    button()
                        .w_full()
                        .h(scaled_font(37.) - 4.)
                        .p(0.)
                        .rounded(7.)
                        .bg(fill)
                        .border(1.)
                        .border_color(if ink.contrast && selected {
                            rgb(ink.accent)
                        } else {
                            rgba(0)
                        })
                        .hover(move |s| s.bg(rgb(ink.selected)))
                        .focus(move |s| {
                            s.border_color(rgb(ink.accent)).outline(1., rgb(ink.accent))
                        })
                        .accessible_label(label.clone())
                        .selected_when(move || selected)
                        .child(
                            row()
                                .w_full()
                                .h_full()
                                .items_center()
                                .gap(8.)
                                .pr(12.)
                                .child(
                                    div()
                                        .w(2.5)
                                        .shrink_0()
                                        .h_percent(50.)
                                        .bg(if selected { rgb(ink.accent) } else { rgba(0) })
                                        .rounded(2.),
                                )
                                .child(
                                    ink.tile(&entry.display_name, scaled_font(19.))
                                        .accessible_hidden(),
                                )
                                .child(
                                    text(entry.display_name.clone())
                                        .text_size(scaled_font(13.))
                                        .text_color(rgb(ink.fg))
                                        .font_weight(if selected { 600 } else { 400 })
                                        .grow()
                                        .min_w(0.)
                                        .flex_basis(0.)
                                        .truncate(),
                                )
                                .child(
                                    text(size)
                                        .text_size(scaled_font(11.5))
                                        .text_color(rgb(ink.muted))
                                        .when_container(
                                            Query::new().max_w(scaled_font(182.)),
                                            |s| s.hidden(),
                                        ),
                                ),
                        )
                        .on_click(move || {
                            if exec
                                .as_ref()
                                .is_some_and(|e| !e.review.leave_for_inventory())
                            {
                                return;
                            }
                            armed.set(None);
                            state.update(|state| {
                                state.clear_selection();
                                state.toggle_selected(&stable_id);
                            });
                        })
                        .tooltip(label),
                )
            },
        )
        .w_full()
        .h_full()
        .keyboard_navigation(true)
        .id("inventory-list")
    }

    fn empty_text(&self, projection: &InventoryProjection) -> String {
        inventory_empty_state_message(
            self.data.inventory_error.as_deref(),
            projection.total_entries,
            projection.visible_entries,
            &self.query.with_untracked(Clone::clone),
            &self.state.with_untracked(Clone::clone),
        )
        .unwrap_or_else(|| tr(&self.language, "workbench.pick"))
    }

    fn preview(&self, projection: &InventoryProjection, cx: &Context) -> View {
        let ink = self.ink;
        let l = &self.language;
        let mut body = column()
            .w_full()
            .h_full()
            .text_color(rgb(ink.fg))
            .bg(rgb(ink.paper));
        let Some(target) = detail_candidate(projection, &self.state.with_untracked(Clone::clone))
        else {
            let hint = self.empty_text(projection);
            let mut info = column()
                .w_full()
                .gap(16.)
                .p(24.)
                .child(ink.title(tr(l, "workbench.evidence")))
                .child(ink.line())
                .child(ink.hint(hint));
            if !self.status.is_empty() {
                info = info.child(ink.hint(&self.status));
            }
            return body.child(scroll(cx.state(0.)).w_full().h_full().child(info));
        };
        let blocked = self.busy || self.data.inventory_error.is_some();
        let uninstall = if let Some(exec) = &self.exec {
            uninstall_action(&target, exec.clone(), self.armed.clone(), l)
                .disabled(blocked)
                .bg(rgb(ink.card))
                .border(1.)
                .rounded(6.)
                .border_color(rgb(ink.edge))
        } else {
            div()
        };
        let entry = target.entry;
        body = body.child(ink.header(&entry, l, uninstall, false));
        let mut info = column()
            .w_full()
            .gap(14.)
            .p(22.)
            .child(ink.title(tr(l, "workbench.evidence")))
            .child(ink.line())
            .child(
                glyph("M2 5h6l2 2h8v10H2z M2 9h16")
                    .size(scaled_font(32.), scaled_font(32.))
                    .mt(20.)
                    .text_color(rgb(ink.muted)),
            )
            .child(ink.title(tr(l, "workbench.no-results")))
            .child(ink.hint(tr(l, "workbench.scan-intro")))
            .child(ink.hint(format!(
                "{} · {}",
                tr(l, "programs.location"),
                entry.install_location.as_deref().unwrap_or("—")
            )));
        if let Some(error) = &self.data.inventory_error {
            info = info.child(ink.hint(error));
        }
        if !self.status.is_empty() {
            info = info.child(ink.hint(&self.status));
        }
        let armed = self.armed.clone();
        let exec = self.exec.clone();
        body.child(
            scroll(cx.state(0.))
                .w_full()
                .grow()
                .flex_basis(0.)
                .child(info),
        )
        .child(
            ink.tray(
                ink.hint(tr(l, "workbench.read-only")),
                ink.primary(tr(l, "workbench.scan"))
                    .disabled(blocked || exec.is_none())
                    .on_click(move || {
                        if let Some(exec) = &exec {
                            exec.review_target(&entry, &armed);
                        }
                    }),
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wcleaner_core::{AccountScope, InstallKind};

    fn app(id: &str) -> InstallEntry {
        InstallEntry {
            stable_id: id.into(),
            display_name: id.into(),
            version: None,
            publisher: None,
            install_location: None,
            uninstall_command: None,
            quiet_uninstall_command: None,
            registry_key: None,
            product_id: None,
            owner_sid: None,
            registry_view: None,
            account_scope: AccountScope::Machine,
            kind: InstallKind::Exe,
            size_bytes: None,
            system_component: false,
            hidden: false,
        }
    }

    #[test]
    fn target_is_unique_visible_and_shared_by_f2_and_actions() {
        let entries = [app("Alpha"), app("Beta")];
        let pick = |state: &InventoryViewState, query: &str| {
            let projected = project_inventory(state, &entries, &BTreeMap::new(), query, 0);
            detail_candidate(&projected, state).map(|row| row.entry)
        };
        let mut state = InventoryViewState::default();
        assert_eq!(pick(&state, ""), None);
        assert_eq!(pick(&state, "Beta"), Some(app("Beta")));
        state.toggle_selected("Beta");
        assert_eq!(pick(&state, ""), Some(app("Beta")));
        assert_eq!(pick(&state, "Alpha"), None);
        state.toggle_selected("Alpha");
        assert_eq!(pick(&state, "Beta"), None);
        assert_eq!(pick(&state, ""), None);
    }

    #[test]
    fn stale_uninstall_button_cannot_confirm_or_rearm() {
        assert_eq!(vendor_step(false, false), VendorStep::Arm);
        assert_eq!(vendor_step(false, true), VendorStep::Ignore);
        assert_eq!(vendor_step(true, false), VendorStep::Ignore);
        assert_eq!(vendor_step(true, true), VendorStep::Confirm);
    }

    #[test]
    fn live_filter_keeps_the_search_control_and_virtual_list_in_the_split_shell() {
        use zgx::widgets::Ui;
        let mut ui = Ui::new(1028., 720.);
        let mut data = super::super::DesktopData::empty();
        data.entries = Rc::new(vec![app("Alpha"), app("Beta")]);
        let query = ui.signal(String::new());
        let page = workbench(Workbench {
            data,
            query: query.clone(),
            state: ui.signal(InventoryViewState::default()),
            offset: ui.signal(0.),
            status: String::new(),
            exec: None,
            armed: ui.signal(None),
            table: ui.signal(false),
            language: "en".into(),
            busy: false,
            module: ui.signal(DesktopModule::Programs),
            hidden_modules: Rc::default(),
            search: Rc::default(),
            reduced_transparency: false,
            ink: super::super::palette_for(wcleaner_core::settings::Theme::Dark).into(),
        });
        let view = ui.mount(page);
        ui.prepare_frame();
        let search = view.find("workbench-search").unwrap();
        for q in ["Beta", "Alpha", ""] {
            query.set(q.into());
            ui.prepare_frame();
            assert_eq!(view.find("workbench-search"), Some(search));
            let list = view.find("inventory-list").unwrap();
            let rect = ui.scene.borrow().visible_bounds(list).unwrap();
            assert!(rect.width >= 210. && rect.height >= 250., "{rect:?}");
        }
    }
}
