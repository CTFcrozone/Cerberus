use crate::ui::component::{Panel, StatTile, Tag, Toggle};
use crate::ui::state::{AgentState, Detection, HookRow, ResponseRow};
use crate::ui::support::carbon;
use crate::ui::support::font::PLEX_MONO;
use crate::ui::support::severity::severity_color;
use gpui::prelude::FluentBuilder;
use gpui::{
	AnyElement, Context, Entity, FontWeight, IntoElement, ParentElement, Render, SharedString, Styled, Window, div, px,
	relative, rems,
};
use lib_rules::Severity;

/// Responses listed on the overview (the Detections screen has the rest).
const RESPONSES_SHOWN: usize = 12;

/// The summary screen: totals, detections by severity, the last detection,
/// executed responses, and the hooks with on/off toggles.
pub struct OverviewView {
	// -- States
	agent: Entity<AgentState>,
}

/// Constructor
impl OverviewView {
	pub fn new(agent: Entity<AgentState>) -> Self {
		Self { agent }
	}
}

/// Rendering
impl Render for OverviewView {
	fn render(&mut self, _win: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
		let agent = self.agent.read(cx);

		// -- Tiles
		let tiles = vec![
			StatTile::new("Rules loaded", agent.rules().len().to_string())
				.note(format!("{} fired", agent.rules_fired()))
				.into_any_element(),
			StatTile::new(
				"Hooks enabled",
				format!("{} / {}", agent.hooks_enabled(), agent.hooks().len()),
			)
			.into_any_element(),
			StatTile::new("Detections", agent.total_detections().to_string())
				.note(format!("{} sequences completed", agent.sequences_completed()))
				.into_any_element(),
			{
				let failed = agent.responses_failed();
				let tile =
					StatTile::new("Responses", agent.responses_ok().to_string()).note(format!("{failed} failed"));
				if failed > 0 {
					tile.color(carbon::support_error()).into_any_element()
				} else {
					tile.into_any_element()
				}
			},
		];

		// -- Panels
		let severity = self.div_severity(agent);
		let last = self.div_last_detection(agent.last_detection());
		let responses = self.div_responses(agent.responses().take(RESPONSES_SHOWN).collect());
		let hooks = self.div_hooks(agent.hooks(), cx);

		div()
			// -- Layout
			.size_full()
			.min_h(px(0.))
			.flex()
			.flex_col()
			.gap(rems(1.))
			.p(rems(1.5))
			// -- Content
			.child(self.div_title())
			.child(
				div()
					// -- Layout
					.flex_none()
					.flex()
					.gap(rems(0.0625))
					// -- Content
					.children(tiles),
			)
			.child(
				div()
					// -- Layout
					.flex_1()
					.min_h(px(0.))
					.flex()
					.gap(rems(1.))
					// -- Content
					.child(
						div()
							// -- Layout
							.flex_1()
							.min_w(px(0.))
							.flex()
							.flex_col()
							.gap(rems(1.))
							// -- Content
							.child(severity)
							.child(responses),
					)
					.child(
						div()
							// -- Layout
							.w(rems(24.))
							.flex_none()
							.flex()
							.flex_col()
							.gap(rems(1.))
							// -- Content
							.child(last)
							.child(hooks),
					),
			)
	}
}

/// Sub Divs
impl OverviewView {
	fn div_title(&self) -> impl IntoElement {
		div()
			// -- Style
			.text_size(rems(1.75))
			.font_weight(FontWeight::LIGHT)
			// -- Content
			.child("Overview")
	}

	fn div_severity(&self, agent: &AgentState) -> impl IntoElement {
		let max = Severity::ALL
			.iter()
			.map(|severity| agent.severity_count(*severity))
			.max()
			.unwrap_or(0)
			.max(1);
		let rows: Vec<_> = Severity::ALL
			.iter()
			.rev()
			.map(|severity| self.div_severity_row(*severity, agent.severity_count(*severity), max))
			.collect();

		Panel::new("Detections by severity")
			.meta(format!("{} total", agent.total_detections()))
			// -- Layout
			.flex_none()
			// -- Content
			.child(
				div()
					// -- Layout
					.flex()
					.flex_col()
					.gap(rems(0.5))
					// -- Content
					.children(rows),
			)
	}

	fn div_severity_row(&self, severity: Severity, count: u64, max: u64) -> impl IntoElement {
		let fraction = count as f32 / max as f32;

		div()
			// -- Layout
			.flex()
			.items_center()
			.gap(rems(0.75))
			// -- Content
			.child(
				div()
					// -- Layout
					.w(rems(4.5))
					.flex_none()
					// -- Style
					.text_size(rems(0.75))
					.text_color(carbon::text_secondary())
					// -- Content
					.child(severity.as_str()),
			)
			.child(
				div()
					// -- Layout
					.flex_1()
					.h(rems(0.75))
					// -- Style
					.bg(carbon::layer_02())
					// -- Content
					.child(
						div()
							// -- Layout
							.h_full()
							.w(relative(fraction))
							// -- Style
							.bg(severity_color(severity)),
					),
			)
			.child(
				div()
					// -- Layout
					.w(rems(3.))
					.flex_none()
					.flex()
					.justify_end()
					// -- Style
					.font_family(PLEX_MONO)
					.text_size(rems(0.75))
					// -- Content
					.child(count.to_string()),
			)
	}

	fn div_last_detection(&self, last: Option<&Detection>) -> impl IntoElement {
		let panel = Panel::new("Last detection")
			// -- Layout
			.flex_none();

		let Some(detection) = last else {
			return panel.child(self.div_empty("No detections yet."));
		};

		panel.child(
			div()
				// -- Layout
				.flex()
				.flex_col()
				.gap(rems(0.75))
				// -- Content
				.child(
					div()
						// -- Layout
						.flex()
						.items_center()
						.gap(rems(0.5))
						// -- Content
						.child(Tag::severity(detection.severity))
						.child(
							div()
								// -- Style
								.font_weight(FontWeight::SEMIBOLD)
								.text_size(rems(1.))
								// -- Content
								.child(SharedString::from(detection.rule_id.to_string())),
						),
				)
				.child(self.div_field(
					"Process",
					format!("{} (pid {})", detection.meta.comm, detection.meta.pid),
				))
				.child(self.div_field("UID", detection.meta.uid.to_string()))
				.child(self.div_field("Hits", detection.count.to_string())),
		)
	}

	fn div_responses(&self, rows: Vec<&ResponseRow>) -> impl IntoElement {
		let panel = Panel::new("Response queue")
			// -- Layout
			.flex_1();

		if rows.is_empty() {
			return panel.child(self.div_empty("No responses executed."));
		}
		let items: Vec<AnyElement> = rows.into_iter().map(|row| self.div_response(row).into_any_element()).collect();
		panel.children(items)
	}

	fn div_response(&self, row: &ResponseRow) -> impl IntoElement {
		let (label, color) = if row.success {
			("ok", carbon::support_success())
		} else {
			("failed", carbon::support_error())
		};

		div()
			// -- Layout
			.flex_none()
			.h(rems(2.))
			.flex()
			.items_center()
			.gap(rems(0.75))
			// -- Style
			.border_b_1()
			.border_color(carbon::border_subtle())
			.text_size(rems(0.8125))
			// -- Content
			.child(
				div()
					// -- Layout
					.w(rems(4.))
					.flex_none()
					.flex()
					// -- Content
					.child(Tag::new(label, color)),
			)
			.child(
				div()
					// -- Style
					.font_family(PLEX_MONO)
					.text_size(rems(0.75))
					.text_color(carbon::text_placeholder())
					// -- Content
					.child(row.time.clone()),
			)
			.child(
				div()
					// -- Style
					.font_weight(FontWeight::MEDIUM)
					.whitespace_nowrap()
					// -- Content
					.child(SharedString::from(row.rule_id.to_string())),
			)
			.child(
				div()
					// -- Layout
					.flex_1()
					.min_w(px(0.))
					// -- Style
					.text_color(carbon::text_secondary())
					.truncate()
					// -- Content
					.child(row.summary.clone()),
			)
	}

	fn div_hooks(&self, hooks: &[HookRow], cx: &Context<Self>) -> impl IntoElement {
		let enabled = hooks.iter().filter(|hook| hook.enabled).count();
		let rows: Vec<AnyElement> = hooks
			.iter()
			.enumerate()
			.map(|(index, hook)| self.div_hook(index, hook, cx).into_any_element())
			.collect();

		Panel::new("Hooks")
			.meta(format!("{enabled} of {} on", hooks.len()))
			// -- Layout
			.flex_1()
			// -- Content
			.when(rows.is_empty(), |this| this.child(self.div_empty("No hooks loaded.")))
			.children(rows)
	}

	fn div_hook(&self, index: usize, hook: &HookRow, cx: &Context<Self>) -> impl IntoElement {
		let state = match (hook.pending, hook.enabled) {
			(true, _) => "…",
			(false, true) => "on",
			(false, false) => "off",
		};

		div()
			// -- Layout
			.flex_none()
			.py(rems(0.375))
			.flex()
			.flex_col()
			.gap(rems(0.125))
			// -- Style
			.border_b_1()
			.border_color(carbon::border_subtle())
			// -- Content
			.child(
				div()
					// -- Layout
					.flex()
					.items_center()
					.gap(rems(0.75))
					// -- Content
					.child(
						div()
							// -- Layout
							.flex_1()
							.min_w(px(0.))
							// -- Style
							.font_family(PLEX_MONO)
							.text_size(rems(0.75))
							.truncate()
							// -- Content
							.child(SharedString::from(hook.name.to_string())),
					)
					.child(
						div()
							// -- Style
							.text_size(rems(0.75))
							.text_color(carbon::text_placeholder())
							// -- Content
							.child(state),
					)
					.child(
						Toggle::new(("hook", index), hook.enabled)
							.busy(hook.pending)
							.on_click(cx.listener(move |this, _ev, _win, cx| {
								this.agent.update(cx, |agent, cx| {
									if agent.request_hook_toggle(index) {
										cx.notify();
									}
								});
							})),
					),
			)
			.when_some(hook.error.clone(), |this, error| {
				this.child(
					div()
						// -- Style
						.text_size(rems(0.75))
						.text_color(carbon::support_error())
						.truncate()
						// -- Content
						.child(error),
				)
			})
	}

	fn div_field(&self, label: &'static str, value: String) -> impl IntoElement {
		div()
			// -- Layout
			.flex()
			.gap(rems(0.75))
			// -- Style
			.text_size(rems(0.8125))
			// -- Content
			.child(
				div()
					// -- Layout
					.w(rems(4.5))
					.flex_none()
					// -- Style
					.text_color(carbon::text_secondary())
					// -- Content
					.child(label),
			)
			.child(
				div()
					// -- Style
					.font_family(PLEX_MONO)
					// -- Content
					.child(value),
			)
	}

	fn div_empty(&self, text: &'static str) -> impl IntoElement {
		div()
			// -- Layout
			.py(rems(0.5))
			// -- Style
			.text_color(carbon::text_placeholder())
			// -- Content
			.child(text)
	}
}
