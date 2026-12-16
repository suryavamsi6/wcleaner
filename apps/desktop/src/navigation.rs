//! Native, retained navigation: compact captions, full localized button names.
use std::{rc::Rc, sync::Arc};

use wcleaner_core::{resources::tr, settings::Theme};
use zgx::{
    compose::{Placement, PlacementEdge, PlacementSide, Tooltip, prelude::*},
    container_query::Query,
    reactive::Signal,
    theme::Themes,
};

use super::{DesktopModule, palette_for, resolve_live_theme, scaled_font};

// The order here is Tab order. A hidden module has no button and Settings
// remains reachable, including when all other modules are hidden.
const MODULES: [(DesktopModule, &str, &str); 12] = [
    (DesktopModule::Programs, "programs", "nav.programs"),
    (DesktopModule::Hunter, "hunter", "nav.hunter"),
    (
        DesktopModule::WindowsApps,
        "windows-apps",
        "nav.windows-apps",
    ),
    (
        DesktopModule::OperationHistory,
        "history",
        "nav.operation-history",
    ),
    (
        DesktopModule::BrowserExtensions,
        "browser-extensions",
        "nav.browser-extensions",
    ),
    (
        DesktopModule::BrowserCleaner,
        "browser-cleaner",
        "nav.browser-cleaner",
    ),
    (DesktopModule::Backups, "backups", "nav.backups"),
    (DesktopModule::JunkFiles, "junk-files", "nav.junk-files"),
    (DesktopModule::Tools, "windows-tools", "nav.windows-tools"),
    (DesktopModule::Autoruns, "autoruns", "nav.autoruns"),
    (DesktopModule::TraceLogs, "trace-logs", "nav.trace-logs"),
    (DesktopModule::Settings, "settings", "nav.settings"),
];

// Reflow the same retained controls; never move focus to an invisible
// duplicate toolbar when resizing or switching modules. Below this width the
// named, vertically scrollable rail also accommodates large type.
fn wide() -> Query {
    Query::new().min_w(scaled_font(820.))
}

pub(super) fn shell(layout: View) -> View {
    column()
        .w_full()
        .h_full()
        .container()
        .child(layout.when_container(wide(), |s| s.flex_col()))
}

fn wordmark(language: Rc<str>, selected: Signal<DesktopModule>) -> View {
    // Static vector geometry only. Never load a path or graphic from a
    // discovered program in the navigation chrome.
    let mark = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 25 18"><path d="M0 0h5.6l4.5 13-3.3 5ZM9 0h5.4l4 12-3.2 6Z" fill="#b69ce8"/><path d="M6.8 18L12.6 0H16L10 18ZM15.2 18L21 0H25l-6.8 18Z" fill="#e5d9fb"/></svg>"##;
    let graphic = SvgData::new(mark.as_bytes().to_vec()).expect("built-in WCleaner mark");
    let machine = tr(&language, "workbench.machine");
    row()
        .id("slate-title")
        .hidden()
        .when_container(wide(), |s| s.flex().flex_row())
        .items_center()
        .grow()
        .flex_basis(0.)
        .min_w(0.)
        .gap(9.)
        .pl(5.)
        .child(
            svg("", Arc::new(graphic))
                .size(scaled_font(25.), scaled_font(18.))
                .accessible_hidden(),
        )
        .child(
            text("WCleaner")
                .text_size(scaled_font(14.))
                .font_weight(700),
        )
        .child(
            text_signal(move || {
                let current = selected.get();
                let key = MODULES
                    .iter()
                    .find(|(module, _, _)| *module == current)
                    .map_or("nav.programs", |(_, _, key)| *key);
                format!("{machine}   ›   {}", tr(&language, key))
            })
            .ml(scaled_font(18.))
            .text_size(scaled_font(12.5))
            .min_w(0.)
            .truncate(),
        )
}

pub(super) fn module_navigation(
    host: Rc<Themes>,
    selected: Signal<DesktopModule>,
    refresh_control: View,
    language: Rc<str>,
    hidden_modules: Rc<Vec<String>>,
    theme: Signal<Theme>,
    system_dark_and_help: (Signal<bool>, Signal<bool>),
) -> View {
    let (system_dark, help_open) = system_dark_and_help;
    component(move |cx| {
        let preference_host = host.clone();
        let appearance = move || {
            if preference_host.system_preferences().increased_contrast {
                Theme::HighContrast
            } else {
                resolve_live_theme(theme.get(), system_dark.get())
            }
        };
        let surface = appearance.clone();
        let rail = scroll(cx.state(0.0))
            .w((scaled_font(74.) + 18.).max(84.))
            .h_full()
            .shrink_0()
            .scrollbar(true)
            .px(6.)
            .py(8.)
            .reactive_style(move || {
                let theme = surface();
                let palette = palette_for(theme);
                let base = Styles::new()
                    .bg(rgb(if theme == Theme::Dark {
                        0x242429
                    } else {
                        palette.nav_bg
                    }))
                    .text_color(rgb(palette.nav_text));
                if theme != Theme::Dark || host.system_preferences().reduced_transparency {
                    return base;
                }
                base.backdrop_blur(12.)
                    .text_color(rgb(0xcccbd4))
                    .bg_gradient(
                        std::f32::consts::PI,
                        [
                            GradientStop {
                                offset: 0.,
                                color: rgba(0x292830fa),
                            },
                            GradientStop {
                                offset: 0.55,
                                color: rgba(0x242429f7),
                            },
                            GradientStop {
                                offset: 1.,
                                color: rgba(0x222227fa),
                            },
                        ],
                    )
            })
            .when_container(wide(), |s| {
                s.w_full().h(scaled_font(44.)).px(12.).py(scaled_font(5.))
            });

        let mut controls = column()
            .w_full()
            .gap(3.)
            .when_container(wide(), |s| s.flex_row().items_center())
            .child(wordmark(language.clone(), selected.clone()));
        for (module, id, key) in MODULES {
            if module == DesktopModule::Settings {
                controls = controls.child(div().grow().when_container(wide(), |s| s.hidden()));
            } else if hidden_modules.iter().any(|hidden| hidden == id) {
                continue;
            }
            controls = controls.child(nav_button(
                selected.clone(),
                appearance.clone(),
                module,
                tr(&language, key),
                tr(&language, &format!("nav.short-{id}")),
            ));
        }

        // Programs already owns these controls in its inventory header.
        let showing_help = help_open.clone();
        controls = controls
            .child(
                refresh_control
                    .reactive_style(move || {
                        if selected.get() == DesktopModule::Programs && !showing_help.get() {
                            Styles::new().hidden()
                        } else {
                            Styles::new().flex()
                        }
                    })
                    .when_container(wide(), |s| s.w_auto().flex_row().items_center()),
            )
            .child(rail_action(&language, "action.help").on_click(move || {
                help_open.set(!help_open.get());
            }));
        rail.child(controls)
    })
}

fn rail_control(label: String) -> View {
    button()
        .w_full()
        .shrink_0()
        .px(3.)
        .py(4.)
        .gap(2.)
        .rounded(7.)
        .items_center()
        .justify_center()
        .bg(rgba(0))
        .accessible_label(label)
        .hover(|s| s.outline(1., rgb(0xaaa6b6)).outline_offset(-1.))
        .active(|s| s.outline(2., rgb(0xd7c7ec)).outline_offset(-2.))
        .focus(|s| s.outline(2., rgb(0xffffff)).outline_offset(-1.))
}

pub(super) fn rail_action(language: &str, key: &str) -> View {
    let caption = match key {
        "action.refresh" => "nav.short-refresh",
        "action.cancel-scan" => "nav.short-cancel",
        "action.refresh-unavailable" => "nav.short-unavailable",
        _ => key,
    };
    let label = tr(language, key);
    rail_control(label.clone())
        .min_h(scaled_font(30.).max(30.))
        .when_container(wide(), |s| s.w_auto().px(8.).py(0.).h(scaled_font(34.)))
        .child(
            text(tr(language, caption))
                .text_size(scaled_font(11.5))
                .tooltip(label),
        )
}

fn nav_button(
    selected: Signal<DesktopModule>,
    appearance: impl Fn() -> Theme + Clone + 'static,
    module: DesktopModule,
    label: String,
    caption: String,
) -> View {
    let current = {
        let selected = selected.clone();
        let target = module.clone();
        move || selected.with(|active| active == &target)
    };
    let marked = current.clone();
    let mark_theme = appearance.clone();
    let indicator = div()
        .absolute()
        .left(1.)
        .top(7.)
        .bottom(7.)
        .w(3.)
        .rounded(1.5)
        .reactive_style(move || {
            if !marked() {
                return Styles::new().hidden();
            }
            let accent = if mark_theme() == Theme::HighContrast {
                0xffffff
            } else {
                0xd7c7ec
            };
            Styles::new().bg(rgb(accent))
        });
    rail_control(label.clone())
        .min_h(scaled_font(44.).max(40.))
        .flex_col()
        .selected_when(current.clone())
        .reactive_style(move || {
            if !current() {
                return Styles::new();
            }
            let fill = if appearance() == Theme::HighContrast {
                0
            } else {
                0x403c49
            };
            Styles::new()
                .bg(rgb(fill))
                .text_color(rgb(0xffffff))
                .font_weight(600)
        })
        .when_container(wide(), |s| {
            s.size(scaled_font(34.), scaled_font(34.))
                .min_h(scaled_font(34.))
                .p(0.)
        })
        .child(rail_icon(&module))
        .child(
            text(caption)
                .text_size(scaled_font(11.5))
                .when_container(wide(), |s| s.hidden()),
        )
        .child(indicator)
        .on_click(move || {
            selected.set(module.clone());
        })
        .tooltip(Tooltip::from(label).placement(Placement {
            side: PlacementSide::Right,
            align: PlacementEdge::Center,
            offset: 8.,
        }))
}

// Original single-stroke glyphs on a common 20-point grid. They inherit the
// live foreground; the button, not its decorative graphic, owns the name.
pub(super) fn rail_icon(module: &DesktopModule) -> View {
    let path = match module {
        DesktopModule::Programs => "M3 3h14v14H3z M3 7h14 M6 11h8",
        DesktopModule::Hunter => "M3 10a7 7 0 1 0 14 0a7 7 0 1 0-14 0 M1 10h5m8 0h5M10 1v5m0 8v5",
        DesktopModule::WindowsApps => "M3 3h5v5H3z M12 3h5v5h-5z M3 12h5v5H3z M12 12h5v5h-5z",
        DesktopModule::OperationHistory => "M3 10a7 7 0 1 0 14 0a7 7 0 1 0-14 0 M10 5v5l3 2",
        DesktopModule::BrowserExtensions => {
            "M3 4h5a2 2 0 1 1 4 0h4v5a2 2 0 1 1 0 4v4h-5a2 2 0 1 0-4 0H3z"
        }
        DesktopModule::BrowserCleaner => "M4 11l10-9 4 4-11 10H5l-3-3z M6 9l5 4M12 16h6",
        DesktopModule::Backups => "M2 6h16v3H2z M4 9v8h12V9M8 12h4M5 3h10",
        DesktopModule::JunkFiles => "M3 5h14M8 5V3h4v2M5 5l1 12h8l1-12 M8 8v6M12 8v6",
        DesktopModule::Tools => "M13 3a4 4 0 0 0-5 5l-6 6 3 3 6-6a4 4 0 0 0 5-5l-3 3-3-3z",
        DesktopModule::Autoruns => "M10 2v8M6 5a7 7 0 1 0 8 0",
        DesktopModule::TraceLogs => "M3 3h14v14H3z M5 10h2l2-4 2 8 2-4h2",
        DesktopModule::Settings => "M6 3h8l4 7-4 7H6l-4-7z M7 10a3 3 0 1 0 6 0a3 3 0 1 0-6 0",
    };
    glyph(path)
}

pub(super) fn glyph(path: &'static str) -> View {
    let source = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20"><path d="{path}" fill="none" stroke="black" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round"/></svg>"#
    );
    let data = SvgData::new(source.into_bytes()).expect("bounded built-in navigation glyph");
    let size = scaled_font(16.).max(14.);
    svg("", Arc::new(data.current_color()))
        .size(size, size)
        .accessible_hidden()
}

#[cfg(test)]
mod tests {
    use super::*;
    use zgx::{
        input::{InputEvent, Key},
        semantics::Role,
        theme::SystemPreferences,
        widgets::Ui,
    };

    fn press(ui: &mut Ui, key: Key) {
        ui.dispatch(InputEvent::KeyDown {
            key: key.clone(),
            modifiers: Default::default(),
            repeat: false,
        });
        ui.dispatch(InputEvent::KeyUp {
            key,
            modifiers: Default::default(),
        });
        ui.prepare_frame();
    }

    #[test]
    fn wide_toolbar_preserves_twelve_named_focus_stops_in_one_row() {
        let mut ui = Ui::new(1120., 720.);
        ui.set_assistive_technology(true);
        let selected = ui.signal(DesktopModule::Programs);
        let nav = module_navigation(
            ui.theme().clone(),
            selected.clone(),
            rail_action("de", "action.refresh"),
            "de".into(),
            Rc::default(),
            ui.signal(Theme::Dark),
            (ui.signal(true), ui.signal(false)),
        );
        let view = ui.mount(shell(
            row()
                .w_full()
                .h_full()
                .child(nav)
                .child(div().id("workspace").grow()),
        ));
        ui.prepare_frame();
        let workspace = ui.scene.borrow().bounds(view.find("workspace").unwrap());
        assert_eq!(workspace.y, 44.);
        assert_eq!(workspace.width, 1120.);
        let mut end = 0.;
        for (module, _, key) in MODULES {
            press(&mut ui, Key::Tab);
            let id = ui.input.focused().unwrap();
            let node = ui.semantics.borrow().get(id).unwrap().clone();
            assert_eq!(node.role, Role::Button);
            assert_eq!(node.label.as_str(), tr("de", key));
            let rect = ui.scene.borrow().visible_bounds(id).unwrap();
            assert!(
                rect.width >= 32.
                    && rect.height >= 32.
                    && rect.x >= end
                    && rect.y + rect.height <= workspace.y,
                "{key}: {rect:?}"
            );
            end = rect.x + rect.width;
            assert!(end <= workspace.width);
            assert_eq!(node.selected, Some(module == DesktopModule::Programs));
        }
    }

    #[test]
    fn rail_preserves_localized_names_tab_order_and_selection_when_scrolling() {
        for (language, scale) in [("en", 1.0), ("de-AT", 2.0)] {
            super::super::set_font_scale(scale);
            let mut ui = Ui::new(360., 230.);
            ui.set_assistive_technology(true);
            let selected = ui.signal(DesktopModule::Programs);
            let host = ui.theme().clone();
            let rail = module_navigation(
                host.clone(),
                selected.clone(),
                rail_action(language, "action.refresh"),
                language.into(),
                Rc::new(if language == "en" {
                    vec![]
                } else {
                    vec!["hunter".into(), "settings".into()]
                }),
                ui.signal(Theme::Dark),
                (ui.signal(false), ui.signal(false)),
            );
            ui.mount(row().w_full().h_full().child(rail));
            ui.prepare_frame();
            super::super::set_font_scale(1.0);
            assert!(ui.scene.borrow().has_backdrop_blur());
            for (module, id, key) in MODULES {
                if id == "hunter" && language != "en" {
                    continue;
                }
                let caption = format!("nav.short-{id}");
                assert_ne!(tr(language, &caption), caption);
                press(&mut ui, Key::Tab);
                let focused = ui.input.focused().unwrap();
                let node = ui.semantics.borrow().get(focused).unwrap().clone();
                assert_eq!(node.role, Role::Button);
                assert_eq!(node.label.as_str(), tr(language, key));
                let visible = ui.scene.borrow().visible_bounds(focused).unwrap();
                assert!(
                    visible.height >= 40. * scale as f32 && visible.width >= 60. * scale as f32,
                    "{language}/{id}: {visible:?}"
                );
                press(&mut ui, Key::Enter);
                assert_eq!(selected.get(), module);
                assert_eq!(
                    ui.semantics.borrow().get(focused).unwrap().selected,
                    Some(true)
                );
            }
            host.set_system_preferences(SystemPreferences {
                reduced_transparency: true,
                ..Default::default()
            });
            ui.prepare_frame();
            assert!(!ui.scene.borrow().has_backdrop_blur());
        }
    }
}
