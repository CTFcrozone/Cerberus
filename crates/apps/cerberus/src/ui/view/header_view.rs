use crate::ui::global::ThemeState;
use crate::ui::state::AgentState;
use crate::ui::support::carbon;
use crate::ui::support::font::PLEX_MONO;
use gpui::{Context, Entity, FontWeight, Hsla, IntoElement, ParentElement, Render, Styled, Window, div, rems};

/// The Carbon UI-shell header: name and version on the left, live status and
/// totals on the right.
pub struct HeaderView {
	// -- States
	agent: Entity<AgentState>,
}

/// Constructor
impl HeaderView {
	pub fn new(agent: Entity<AgentState>) -> Self {
		Self { agent }
	}
}

/// Rendering
impl Render for HeaderView {
	fn render(&mut self, _win: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
		let accent = cx.global::<ThemeState>().accent();
		let agent = self.agent.read(cx);
		let (status, status_color) = if agent.paused() {
			("Feeds paused", carbon::support_warning())
		} else {
			("Live", carbon::support_success())
		};
		let totals = format!(
			"{} events · {} detections",
			agent.total_events(),
			agent.total_detections()
		);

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
			.bg(carbon::background())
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
			.child(
				div()
					// -- Layout
					.flex_1(),
			)
			.child(self.div_totals(totals))
			.child(self.div_status(status, status_color))
	}
}

/// Sub Divs
impl HeaderView {
	fn div_totals(&self, totals: String) -> impl IntoElement {
		div()
			// -- Style
			.font_family(PLEX_MONO)
			.text_size(rems(0.75))
			.text_color(carbon::text_secondary())
			// -- Content
			.child(totals)
	}

	fn div_status(&self, label: &'static str, color: Hsla) -> impl IntoElement {
		div()
			// -- Layout
			.flex()
			.items_center()
			.gap(rems(0.5))
			.pl(rems(1.))
			// -- Style
			.border_l_1()
			.border_color(carbon::border_subtle())
			.text_size(rems(0.75))
			// -- Content
			.child(
				div()
					// -- Layout
					.size(rems(0.5))
					// -- Style
					.rounded_full()
					.bg(color),
			)
			.child(label)
	}
}
