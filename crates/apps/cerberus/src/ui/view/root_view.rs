use crate::ui::global::ThemeState;
use crate::ui::support::carbon::{self, Accent};
use crate::ui::support::font::{PLEX_MONO, PLEX_SANS};
use gpui::{Context, FontWeight, IntoElement, ParentElement, Render, Styled, Window, div, px, rems};

pub struct RootView {}

/// Constructor
impl RootView {
	pub fn new(_win: &mut Window, _cx: &mut Context<Self>) -> Self {
		Self {}
	}
}

/// Rendering
impl Render for RootView {
	fn render(&mut self, win: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
		// The shared zoom (ThemeState) applies to this window on every render.
		let theme = cx.global::<ThemeState>();
		win.set_rem_size(px(theme.rem_size()));
		let accent = theme.accent();

		div()
			// -- Layout
			.size_full()
			.flex()
			.flex_col()
			// -- Style
			.bg(carbon::background())
			.text_color(carbon::text_primary())
			.font_family(PLEX_SANS)
			.text_size(rems(0.875))
			// -- Content
			.child(self.div_header(accent))
			.child(self.div_body())
	}
}

/// Sub Divs
impl RootView {
	fn div_header(&self, accent: Accent) -> impl IntoElement {
		div()
			// -- Layout
			.h(rems(3.))
			.w_full()
			.flex_none()
			.flex()
			.items_center()
			.gap(rems(0.75))
			.px(rems(1.))
			// -- Style
			.bg(carbon::layer_01())
			.border_b_1()
			.border_color(carbon::border_subtle())
			// -- Content
			.child(
				div()
					// -- Layout
					.w(rems(0.25))
					.h(rems(1.25))
					// -- Style
					.bg(accent.interactive()),
			)
			.child(
				div()
					// -- Style
					.font_weight(FontWeight::SEMIBOLD)
					.text_size(rems(1.))
					// -- Content
					.child("Cerberus"),
			)
			.child(
				div()
					// -- Style
					.font_family(PLEX_MONO)
					.text_size(rems(0.75))
					.text_color(carbon::text_placeholder())
					// -- Content
					.child(concat!("v", env!("CARGO_PKG_VERSION"))),
			)
	}

	fn div_body(&self) -> impl IntoElement {
		div()
			// -- Layout
			.flex_1()
			.min_h(px(0.))
			// -- Style
			.bg(carbon::background())
	}
}
