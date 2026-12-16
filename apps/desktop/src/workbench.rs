//! Presentation primitives for the Programs workbench. No scan or approval
//! state lives in this layer: animations stop when their native view unmounts.
use super::{ShellPalette, scaled_font};
use wcleaner_core::{AccountScope, InstallEntry, resources::tr};
use zgx::{compose::prelude::*, container_query::Query};

#[derive(Clone, Copy)]
pub(super) struct Ink {
    pub paper: u32,
    pub sidebar: u32,
    pub card: u32,
    pub tray: u32,
    pub selected: u32,
    pub fg: u32,
    pub muted: u32,
    pub edge: u32,
    pub accent: u32,
    pub on_accent: u32,
    pub caution: u32,
    pub contrast: bool,
    pub still: bool,
}

impl From<ShellPalette> for Ink {
    fn from(p: ShellPalette) -> Self {
        if p.nav_bg == 0 {
            return Self {
                paper: 0xffffff,
                sidebar: 0xffffff,
                card: 0xffffff,
                tray: 0xffffff,
                selected: 0xffffff,
                fg: 0,
                muted: 0,
                edge: 0,
                accent: 0,
                on_accent: 0xffffff,
                caution: 0,
                contrast: true,
                still: true,
            };
        }
        if p.content_bg == 0xf4f6f8 {
            return Self {
                paper: p.content_bg,
                sidebar: 0xeeedf2,
                card: 0xffffff,
                tray: 0xfaf9fd,
                selected: 0xe6ddf5,
                fg: 0x24212c,
                muted: 0x5f596b,
                edge: 0xccc8d3,
                accent: 0x5d4382,
                on_accent: 0xffffff,
                caution: 0x824600,
                contrast: false,
                still: false,
            };
        }
        Self {
            paper: 0x171719,
            sidebar: 0x242429,
            card: 0x222225,
            tray: 0x141416,
            selected: 0x403c49,
            fg: 0xeeeef1,
            muted: 0xb6b5bf,
            edge: 0x333337,
            accent: 0xd7c7ec,
            on_accent: 0x221e2a,
            caution: 0xebc082,
            contrast: false,
            still: false,
        }
    }
}

impl Ink {
    pub fn action(self, label: impl Into<String>) -> View {
        let label = label.into();
        button()
            .px(10.)
            .py(6.)
            .rounded(6.)
            .border(1.)
            .border_color(rgb(self.edge))
            .bg(rgb(self.card))
            .text_color(rgb(self.fg))
            .hover(move |s| s.bg(rgb(self.selected)))
            .focus(move |s| s.border_color(rgb(self.accent)))
            .disabled_style(|s| s.opacity(0.58))
            .accessible_label(label.clone())
            .child(
                text(label)
                    .text_size(scaled_font(12.))
                    .font_weight(600)
                    .min_w(0.)
                    .text_wrap(true),
            )
    }

    pub fn primary(self, label: impl Into<String>) -> View {
        self.action(label)
            .px(16.)
            .py(8.)
            .bg(rgb(self.accent))
            .border_color(rgb(self.accent))
            .text_color(rgb(self.on_accent))
            .hover(|s| s.opacity(0.9))
            .focus(move |s| s.border_color(rgb(self.on_accent)).border(2.))
    }

    pub fn line(self) -> View {
        div().h(1.).w_full().shrink_0().bg(rgb(self.edge))
    }

    pub fn hint(self, label: impl Into<String>) -> View {
        text(label.into())
            .text_color(rgb(self.muted))
            .text_size(scaled_font(12.))
            .text_wrap(true)
    }

    pub fn title(self, label: impl Into<String>) -> View {
        text(label.into())
            .text_color(rgb(self.fg))
            .text_size(scaled_font(18.))
            .font_weight(650)
    }

    pub fn tile(self, title: &str, size: f32) -> View {
        const COLORS: [u32; 7] = [
            0x3c5570, 0x764b32, 0x4b577d, 0x4b655c, 0x794b58, 0x734745, 0x654e79,
        ];
        let first = title.trim_start().chars().next().unwrap_or('?');
        let color = if self.contrast {
            0
        } else {
            COLORS[first as usize % COLORS.len()]
        };
        div()
            .size(size, size)
            .shrink_0()
            .rounded(size * 0.22)
            .bg(rgb(color))
            .items_center()
            .justify_center()
            .child(
                text(first.to_uppercase().to_string())
                    .text_color(rgb(0xffffff))
                    .text_size(size * 0.48)
                    .font_weight(650),
            )
    }

    pub fn header(
        self,
        entry: &InstallEntry,
        language: &str,
        action: View,
        scanning: bool,
    ) -> View {
        let scope = tr(
            language,
            match entry.account_scope {
                AccountScope::Machine => "workbench.machine",
                AccountScope::AllUsers => "workbench.all-users",
                AccountScope::CurrentUser => "workbench.current-user",
            },
        );
        let size = super::programs::format_size(entry.size_bytes);
        let meta = [
            entry.version.as_deref(),
            entry.publisher.as_deref(),
            Some(size.as_str()),
            Some(scope.as_str()),
        ]
        .into_iter()
        .flatten()
        .filter(|s| !s.trim().is_empty())
        .collect::<Vec<_>>()
        .join("   ·   ");
        let identity = format!("{} · {meta}", entry.display_name);
        // Let OS text scaling consume the old banner's whitespace, not the
        // evidence table. Give the target and action separate lines when narrow.
        let tight = Query::new().max_w(350.);
        let compact = Query::new().max_w(scaled_font(450.));
        let mut head = column()
            .w_full()
            .container()
            .shrink_0()
            .text_color(rgb(self.fg))
            .child(
                row()
                    .w_full()
                    .min_h((scaled_font(34.) + 40.).min(108.))
                    .px(24.)
                    .py(7.)
                    .gap(14.)
                    .items_center()
                    .when_container(compact, |s| s.px(12.))
                    .when_container(tight, |s| s.flex_col().items_start().gap(6.))
                    .child(
                        self.tile(&entry.display_name, scaled_font(36.).min(50.))
                            .when_container(compact, |s| s.hidden())
                            .tooltip(identity),
                    )
                    .child(
                        column()
                            .grow()
                            .flex_basis(0.)
                            .min_w(0.)
                            .overflow_hidden()
                            .gap(3.)
                            .when_container(tight, |s| {
                                s.w_full().flex_basis(zgx::layout::Length::Auto)
                            })
                            .child(
                                text(entry.display_name.clone())
                                    .text_size(scaled_font(21.))
                                    .font_weight(650)
                                    .w_full()
                                    .truncate(),
                            )
                            .child(
                                text(meta)
                                    .text_color(rgb(self.muted))
                                    .text_size(scaled_font(12.))
                                    .w_full()
                                    .truncate(),
                            ),
                    )
                    .child(
                        action
                            .max_w_percent(60.)
                            .when_container(tight, |s| s.max_w_percent(100.)),
                    ),
            );
        // A thin progress glint only during actual scans. No banner or
        // synthetic completion percentage; resting views do no frame work.
        if scanning && !self.still {
            head = head.child(
                overlay()
                    .w_full()
                    .h(2.)
                    .overflow_hidden()
                    .child(scan_sweep()),
            );
        }
        head
    }

    pub fn tray(self, detail: View, action: View) -> View {
        let tight = Query::new().max_w(scaled_font(275.));
        column()
            .w_full()
            .container()
            .bg(rgb(self.tray))
            .shrink_0()
            .child(self.line())
            .child(
                row()
                    .w_full()
                    .items_center()
                    .gap(12.)
                    .px(22.)
                    .py(15.)
                    .when_container(tight, |s| s.flex_col().px(10.).py(8.).gap(6.))
                    .child(
                        detail
                            .grow()
                            .flex_basis(0.)
                            .min_w(0.)
                            .when_container(tight, |s| {
                                s.w_full().flex_basis(zgx::layout::Length::Auto)
                            }),
                    )
                    .child(action.max_w_percent(100.)),
            )
    }

    pub fn inspector(self, body: View, enter: bool) -> View {
        if self.still || !enter {
            return body;
        }
        component(move |cx| {
            let elapsed = cx.state(0_f32);
            let value = elapsed.clone();
            let frames = cx.frames();
            cx.tasks().spawn(async move {
                let start = frames.next().await.time;
                loop {
                    let age = (frames.next().await.time - start).as_secs_f32();
                    if age >= SETTLE {
                        value.set(SETTLE);
                        break;
                    }
                    value.set(age);
                }
            });
            body.reactive_style(move || {
                let age = elapsed.get();
                Styles::new()
                    .translate(spring(age), 0.)
                    .opacity((age / 0.14).min(1.))
            })
        })
    }
}

const SETTLE: f32 = 0.50;

fn spring(age: f32) -> f32 {
    if age >= SETTLE {
        0.
    } else {
        30. * (-9. * age).exp() * (14. * age).cos()
    }
}

/// An indeterminate sweep, not pretend percentage progress. The scanning
/// branch owns this task, so completion and cancellation both stop the clock.
fn scan_sweep() -> View {
    component(|cx| {
        let phase = cx.state(0_f32);
        let value = phase.clone();
        let frames = cx.frames();
        cx.tasks().spawn(async move {
            let start = frames.next().await.time;
            loop {
                let age = (frames.next().await.time - start).as_secs_f32();
                value.set((age / 1.7).min(1.));
                if age >= 1.7 {
                    break;
                }
            }
        });
        canvas(move |(width, height)| {
            let mut surface = Canvas::new();
            let x = (width + 164.) * phase.get() - 36.;
            let rect = zgx::scene::Rect::new(x - 120., 0., 152., height);
            surface.fill(
                Path::rectangle(rect),
                Brush::Linear {
                    start: Point::new(x - 120., 0.),
                    end: Point::new(x + 32., 0.),
                    stops: [
                        GradientStop {
                            offset: 0.,
                            color: rgba(0xc1acd900),
                        },
                        GradientStop {
                            offset: 0.78,
                            color: rgba(0xc1acd937),
                        },
                        GradientStop {
                            offset: 0.79,
                            color: rgba(0xe5d8f383),
                        },
                        GradientStop {
                            offset: 1.,
                            color: rgba(0xc1acd900),
                        },
                    ]
                    .into(),
                },
            );
            surface
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspector_motion_has_one_small_overshoot_and_stops() {
        assert_eq!(spring(0.), 30.);
        assert!((-5.0..0.0).contains(&spring(0.2)));
        assert_eq!(spring(SETTLE), 0.);
        assert_eq!(spring(1.), 0.);
    }
}
