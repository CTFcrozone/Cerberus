use crate::ui::component::{Button, ButtonKind};
use crate::ui::global::ThemeState;
use crate::ui::state::{FEED_CAP, Route};
use crate::ui::support::carbon::{self, Accent};
use crate::ui::support::font::PLEX_MONO;
use gpui::prelude::FluentBuilder;
use gpui::{
	AnyElement, Context, FontWeight, InteractiveElement, IntoElement, ParentElement, Render,
	StatefulInteractiveElement, Styled, Window, div, px, rems,
};

/// Look and keys. Everything here lives in the `ThemeState` global, so the
/// view has no state of its own and changes apply to every window.
#[derive(Default)]
pub struct SettingsView {}

/// Rendering
impl Render for SettingsView {
	fn render(&mut self, _win: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
		let theme = cx.global::<ThemeState>();
		let accent = theme.accent();
		let zoom = format!("{}%  ·  {} px", theme.zoom_percent(), theme.rem_size());

		let accents: Vec<AnyElement> = Accent::ALL
			.into_iter()
			.map(|option| self.div_accent_tile(option, option == accent).into_any_element())
			.collect();
		let mut shortcuts: Vec<AnyElement> = Route::ALL
			.into_iter()
			.map(|route| self.div_shortcut(route.shortcut(), route.label()).into_any_element())
			.collect();
		shortcuts.push(self.div_shortcut("Ctrl+=", "Zoom in").into_any_element());
		shortcuts.push(self.div_shortcut("Ctrl+-", "Zoom out").into_any_element());
		shortcuts.push(self.div_shortcut("Ctrl+0", "Reset zoom").into_any_element());

		div()
			// -- Identity
			.id("settings")
			// -- Layout
			.size_full()
			.flex()
			.flex_col()
			.gap(rems(2.))
			.p(rems(1.5))
			// -- Content
			.child(
				div()
					// -- Style
					.text_size(rems(1.75))
					.font_weight(FontWeight::LIGHT)
					// -- Content
					.child("Settings"),
			)
			.child(
				self.div_section(
					"Accent",
					"The highlight color of buttons, selection and links.",
					div()
						// -- Layout
						.flex()
						.gap(rems(1.))
						// -- Content
						.children(accents),
				),
			)
			.child(self.div_section("Zoom", "Scales the whole window.", self.div_zoom(zoom)))
			.child(self.div_section(
				"Event feeds",
				"Pause and clear them from the Events screen.",
				self.div_note(format!(
					"Each feed keeps the last {FEED_CAP} events. Detections and sequences keep counting while feeds are paused."
				)),
			))
			.child(
				self.div_section(
					"Keyboard shortcuts",
					"",
					div()
						// -- Layout
						.w(rems(24.))
						.flex()
						.flex_col()
						// -- Content
						.children(shortcuts),
				),
			)
			.child(self.div_section(
				"About",
				"",
				self.div_note(format!(
					"Cerberus v{} · GPUI · IBM Carbon (Gray 100) · IBM Plex (SIL OFL 1.1)",
					env!("CARGO_PKG_VERSION")
				)),
			))
			// -- Behavior
			.overflow_y_scroll()
	}
}

/// Sub Divs
impl SettingsView {
	fn div_section(&self, title: &'static str, hint: &'static str, body: impl IntoElement) -> impl IntoElement {
		div()
			// -- Layout
			.flex_none()
			.flex()
			.flex_col()
			.gap(rems(0.75))
			// -- Content
			.child(
				div()
					// -- Layout
					.flex()
					.flex_col()
					.gap(rems(0.25))
					// -- Content
					.child(
						div()
							// -- Style
							.text_size(rems(1.))
							.font_weight(FontWeight::SEMIBOLD)
							// -- Content
							.child(title),
					)
					.when(!hint.is_empty(), |this| {
						this.child(
							div()
								// -- Style
								.text_size(rems(0.75))
								.text_color(carbon::text_secondary())
								// -- Content
								.child(hint),
						)
					}),
			)
			.child(body)
	}

	fn div_accent_tile(&self, accent: Accent, selected: bool) -> impl IntoElement {
		div()
			// -- Identity
			.id(("accent", accent as usize))
			// -- Layout
			.w(rems(14.))
			.p(rems(1.))
			.flex()
			.items_center()
			.gap(rems(0.75))
			// -- Style
			.bg(carbon::layer_01())
			.border_2()
			.border_color(if selected {
				accent.interactive()
			} else {
				carbon::layer_01()
			})
			.cursor_pointer()
			// -- Content
			.child(
				div()
					// -- Layout
					.size(rems(2.))
					.flex_none()
					// -- Style
					.bg(accent.interactive()),
			)
			.child(
				div()
					// -- Layout
					.flex()
					.flex_col()
					.gap(rems(0.125))
					// -- Content
					.child(
						div()
							// -- Style
							.font_weight(FontWeight::SEMIBOLD)
							// -- Content
							.child(accent.label()),
					)
					.child(
						div()
							// -- Style
							.font_family(PLEX_MONO)
							.text_size(rems(0.6875))
							.text_color(carbon::text_placeholder())
							// -- Content
							.child(accent.token()),
					),
			)
			// -- Behavior
			.hover(|style| style.bg(carbon::layer_hover()))
			.on_click(move |_ev, _win, app| ThemeState::apply(app, |theme| theme.set_accent(accent)))
	}

	fn div_zoom(&self, zoom: String) -> impl IntoElement {
		div()
			// -- Layout
			.flex()
			.items_center()
			.gap(rems(0.0625))
			// -- Content
			.child(
				Button::new("zoom-out", "−")
					.kind(ButtonKind::Secondary)
					.on_click(|_ev, _win, app| ThemeState::apply(app, ThemeState::zoom_out)),
			)
			.child(
				div()
					// -- Layout
					.h(rems(2.))
					.w(rems(9.))
					.flex()
					.items_center()
					.justify_center()
					// -- Style
					.bg(carbon::layer_01())
					.font_family(PLEX_MONO)
					.text_size(rems(0.8125))
					// -- Content
					.child(zoom),
			)
			.child(
				Button::new("zoom-in", "+")
					.kind(ButtonKind::Secondary)
					.on_click(|_ev, _win, app| ThemeState::apply(app, ThemeState::zoom_in)),
			)
			.child(
				div()
					// -- Layout
					.w(rems(0.75)),
			)
			.child(
				Button::new("zoom-reset", "Reset")
					.kind(ButtonKind::Ghost)
					.on_click(|_ev, _win, app| ThemeState::apply(app, ThemeState::zoom_reset)),
			)
	}

	fn div_shortcut(&self, keys: &'static str, action: &'static str) -> impl IntoElement {
		div()
			// -- Layout
			.h(rems(2.))
			.flex()
			.items_center()
			// -- Style
			.border_b_1()
			.border_color(carbon::border_subtle())
			.text_size(rems(0.8125))
			// -- Content
			.child(
				div()
					// -- Layout
					.flex_1()
					// -- Content
					.child(action),
			)
			.child(
				div()
					// -- Layout
					.px(rems(0.5))
					.py(px(2.))
					// -- Style
					.bg(carbon::layer_02())
					.font_family(PLEX_MONO)
					.text_size(rems(0.75))
					// -- Content
					.child(keys),
			)
	}

	fn div_note(&self, text: String) -> impl IntoElement {
		div()
			// -- Layout
			.max_w(rems(40.))
			// -- Style
			.text_size(rems(0.8125))
			.text_color(carbon::text_secondary())
			// -- Content
			.child(text)
	}
}
