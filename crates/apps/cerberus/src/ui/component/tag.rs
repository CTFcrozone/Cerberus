use crate::ui::support::severity::severity_color;
use gpui::{App, FontWeight, Hsla, IntoElement, ParentElement, RenderOnce, SharedString, Styled, Window, div, rems};
use lib_rules::Severity;

/// A Carbon tag: a small pill, tinted with its color.
#[derive(IntoElement)]
pub struct Tag {
	label: SharedString,
	color: Hsla,
}

/// Constructors
impl Tag {
	pub fn new(label: impl Into<SharedString>, color: Hsla) -> Self {
		Self {
			label: label.into(),
			color,
		}
	}

	pub fn severity(severity: Severity) -> Self {
		Self::new(severity.as_str(), severity_color(severity))
	}
}

/// Rendering
impl RenderOnce for Tag {
	fn render(self, _win: &mut Window, _app: &mut App) -> impl IntoElement {
		div()
			// -- Layout
			.flex_none()
			.h(rems(1.25))
			.px(rems(0.5))
			.flex()
			.items_center()
			// -- Style
			.rounded_full()
			.bg(self.color.opacity(0.2))
			.text_color(self.color)
			.text_size(rems(0.75))
			.font_weight(FontWeight::MEDIUM)
			.whitespace_nowrap()
			// -- Content
			.child(self.label)
	}
}
