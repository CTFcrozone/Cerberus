use crate::ui::support::carbon;
use gpui::prelude::FluentBuilder;
use gpui::{
	App, FontWeight, Hsla, IntoElement, ParentElement, RenderOnce, SharedString, Styled, Window, div, px, rems,
};

/// A Carbon number tile: label, big light number, note. An optional color
/// draws the top rule (e.g. red when something failed).
#[derive(IntoElement)]
pub struct StatTile {
	label: SharedString,
	value: SharedString,
	note: Option<SharedString>,
	color: Option<Hsla>,
}

/// Constructor
impl StatTile {
	pub fn new(label: impl Into<SharedString>, value: impl Into<SharedString>) -> Self {
		Self {
			label: label.into(),
			value: value.into(),
			note: None,
			color: None,
		}
	}
}

/// Builders
impl StatTile {
	pub fn note(mut self, note: impl Into<SharedString>) -> Self {
		self.note = Some(note.into());
		self
	}

	pub fn color(mut self, color: Hsla) -> Self {
		self.color = Some(color);
		self
	}
}

/// Rendering
impl RenderOnce for StatTile {
	fn render(self, _win: &mut Window, _app: &mut App) -> impl IntoElement {
		div()
			// -- Layout
			.flex_1()
			.min_w(px(0.))
			.flex()
			.flex_col()
			.gap(rems(0.25))
			.p(rems(1.))
			// -- Style
			.bg(carbon::layer_01())
			.border_t_2()
			.border_color(self.color.unwrap_or_else(carbon::border_subtle))
			// -- Content
			.child(
				div()
					// -- Style
					.text_size(rems(0.75))
					.text_color(carbon::text_secondary())
					// -- Content
					.child(self.label),
			)
			.child(
				div()
					// -- Style
					.text_size(rems(2.))
					.font_weight(FontWeight::LIGHT)
					// -- Content
					.child(self.value),
			)
			.when_some(self.note, |this, note| {
				this.child(
					div()
						// -- Style
						.text_size(rems(0.75))
						.text_color(carbon::text_placeholder())
						// -- Content
						.child(note),
				)
			})
	}
}
