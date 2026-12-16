use crate::ui::component::{Button, ButtonKind, Panel, Tag};
use crate::ui::global::ThemeState;
use crate::ui::state::{AgentState, Detection};
use crate::ui::support::carbon::{self, Accent};
use crate::ui::support::font::PLEX_MONO;
use gpui::prelude::FluentBuilder;
use gpui::{
	AnyElement, Context, Entity, FontWeight, InteractiveElement, IntoElement, ParentElement, Render, SharedString,
	StatefulInteractiveElement, Styled, Window, div, px, rems,
};
use std::sync::Arc;

/// Every loaded rule, matched ones first (most severe, then most hits), with
/// a detail panel for the selected rule.
pub struct DetectionsView {
	// -- States
	agent: Entity<AgentState>,
	/// The rule shown in the detail panel. A view-only choice, so it lives
	/// here and not in `AgentState`.
	selected: Option<Arc<str>>,
}

/// Constructor
impl DetectionsView {
	pub fn new(agent: Entity<AgentState>) -> Self {
		Self { agent, selected: None }
	}
}

/// Rendering
impl Render for DetectionsView {
	fn render(&mut self, _win: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
		let accent = cx.global::<ThemeState>().accent();
		let agent = self.agent.read(cx);
		let detections = agent.detections_sorted();
		let idle = agent.idle_rules();

		let mut rows: Vec<AnyElement> = Vec::with_capacity(detections.len() + idle.len());
		for (index, detection) in detections.iter().enumerate() {
			let selected = self.selected.as_deref() == Some(&*detection.rule_id);
			rows.push(self.div_match_row(index, detection, selected, accent, cx).into_any_element());
		}
		for rule in &idle {
			rows.push(self.div_idle_row(rule).into_any_element());
		}

		let detail = self
			.selected
			.as_deref()
			.and_then(|rule| agent.detection(rule))
			.or(agent.last_detection());
		let detail = self.div_detail(detail);
		let summary = format!("{} rules loaded · {} fired", agent.rules().len(), agent.rules_fired());

		div()
			// -- Layout
			.size_full()
			.min_h(px(0.))
			.flex()
			.flex_col()
			.gap(rems(1.))
			.p(rems(1.5))
			// -- Content
			.child(self.div_title(summary, cx))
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
							// -- Style
							.bg(carbon::layer_01())
							// -- Content
							.child(self.div_header_row())
							.child(
								div()
									// -- Identity
									.id("detections-rows")
									// -- Layout
									.flex_1()
									.min_h(px(0.))
									// -- Content
									.children(rows)
									// -- Behavior
									.overflow_y_scroll(),
							),
					)
					.child(detail),
			)
	}
}

/// Sub Divs
impl DetectionsView {
	fn div_title(&self, summary: String, cx: &Context<Self>) -> impl IntoElement {
		div()
			// -- Layout
			.flex()
			.items_end()
			.gap(rems(1.))
			// -- Content
			.child(
				div()
					// -- Style
					.text_size(rems(1.75))
					.font_weight(FontWeight::LIGHT)
					// -- Content
					.child("Detections"),
			)
			.child(
				div()
					// -- Layout
					.flex_1()
					.pb(rems(0.375))
					// -- Style
					.text_size(rems(0.75))
					.text_color(carbon::text_placeholder())
					// -- Content
					.child(summary),
			)
			.child(
				Button::new("detections-clear", "Clear counts")
					.kind(ButtonKind::Ghost)
					.on_click(cx.listener(|this, _ev, _win, cx| {
						this.selected = None;
						this.agent.update(cx, |agent, cx| {
							agent.clear_detections();
							cx.notify();
						});
					})),
			)
	}

	fn div_header_row(&self) -> impl IntoElement {
		self.div_row_base()
			// -- Layout
			.h(rems(2.))
			// -- Style
			.bg(carbon::layer_02())
			.font_weight(FontWeight::SEMIBOLD)
			.text_size(rems(0.75))
			// -- Content
			.child(self.div_marker(None))
			.child(self.div_col_severity("Severity"))
			.child(self.div_col_rule("Rule"))
			.child(self.div_col_hits("Hits"))
			.child(self.div_col_process("Last process"))
	}

	fn div_match_row(
		&self,
		index: usize,
		detection: &Detection,
		selected: bool,
		accent: Accent,
		cx: &Context<Self>,
	) -> impl IntoElement {
		let rule_id = detection.rule_id.clone();

		self.div_row_base()
			// -- Identity
			.id(("detection", index))
			// -- Style
			.cursor_pointer()
			.when(selected, |this| this.bg(carbon::layer_02()))
			// -- Content
			.child(self.div_marker(selected.then(|| accent.interactive())))
			.child(self.div_col_severity(Tag::severity(detection.severity)))
			.child(self.div_col_rule(SharedString::from(detection.rule_id.to_string())))
			.child(self.div_col_hits(self.div_mono(detection.count.to_string())))
			.child(self.div_col_process(self.div_mono(format!("{} ({})", detection.meta.comm, detection.meta.pid))))
			// -- Behavior
			.hover(|style| style.bg(carbon::layer_hover()))
			.on_click(cx.listener(move |this, _ev, _win, cx| {
				this.selected = Some(rule_id.clone());
				cx.notify();
			}))
	}

	fn div_idle_row(&self, rule: &Arc<str>) -> impl IntoElement {
		self.div_row_base()
			// -- Style
			.text_color(carbon::text_placeholder())
			// -- Content
			.child(self.div_marker(None))
			.child(self.div_col_severity("–"))
			.child(self.div_col_rule(SharedString::from(rule.to_string())))
			.child(self.div_col_hits(self.div_mono("0".to_string())))
			.child(self.div_col_process(""))
	}

	fn div_detail(&self, detection: Option<&Detection>) -> impl IntoElement {
		let panel = Panel::new("Rule detail")
			// -- Layout
			.w(rems(22.))
			.flex_none();

		let Some(detection) = detection else {
			return panel.child(
				div()
					// -- Style
					.text_color(carbon::text_placeholder())
					// -- Content
					.child("Select a matched rule."),
			);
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
						// -- Style
						.text_size(rems(1.25))
						.font_weight(FontWeight::SEMIBOLD)
						// -- Content
						.child(SharedString::from(detection.rule_id.to_string())),
				)
				.child(
					div()
						// -- Layout
						.flex()
						// -- Content
						.child(Tag::severity(detection.severity)),
				)
				.child(self.div_field("Hits", detection.count.to_string()))
				.child(self.div_field("Process", detection.meta.comm.to_string()))
				.child(self.div_field("PID", detection.meta.pid.to_string()))
				.child(self.div_field("UID", detection.meta.uid.to_string()))
				.child(self.div_field("Rule hash", detection.rule_hash.to_string())),
		)
	}

	fn div_field(&self, label: &'static str, value: String) -> impl IntoElement {
		div()
			// -- Layout
			.flex()
			.flex_col()
			.gap(rems(0.125))
			// -- Content
			.child(
				div()
					// -- Style
					.text_size(rems(0.75))
					.text_color(carbon::text_secondary())
					// -- Content
					.child(label),
			)
			.child(
				div()
					// -- Style
					.font_family(PLEX_MONO)
					.text_size(rems(0.8125))
					.truncate()
					// -- Content
					.child(value),
			)
	}

	fn div_row_base(&self) -> gpui::Div {
		div()
			// -- Layout
			.flex_none()
			.h(rems(2.25))
			.pr(rems(1.))
			.flex()
			.items_center()
			.gap(rems(0.75))
			// -- Style
			.border_b_1()
			.border_color(carbon::border_subtle())
			.text_size(rems(0.8125))
	}

	fn div_col_severity(&self, content: impl IntoElement) -> impl IntoElement {
		div()
			// -- Layout
			.w(rems(6.))
			.flex_none()
			.flex()
			// -- Content
			.child(content)
	}

	fn div_col_rule(&self, content: impl IntoElement) -> impl IntoElement {
		div()
			// -- Layout
			.flex_1()
			.min_w(px(0.))
			// -- Style
			.truncate()
			// -- Content
			.child(content)
	}

	fn div_col_hits(&self, content: impl IntoElement) -> impl IntoElement {
		div()
			// -- Layout
			.w(rems(4.))
			.flex_none()
			.flex()
			.justify_end()
			// -- Content
			.child(content)
	}

	fn div_col_process(&self, content: impl IntoElement) -> impl IntoElement {
		div()
			// -- Layout
			.w(rems(11.))
			.flex_none()
			.pl(rems(1.))
			// -- Style
			.truncate()
			// -- Content
			.child(content)
	}

	/// Carbon marks the selected row with an accent bar on its left edge.
	fn div_marker(&self, color: Option<gpui::Hsla>) -> impl IntoElement {
		div()
			// -- Layout
			.w(px(3.))
			.h_full()
			.flex_none()
			// -- Style
			.when_some(color, |this, color| this.bg(color))
	}

	fn div_mono(&self, text: String) -> impl IntoElement {
		div()
			// -- Style
			.font_family(PLEX_MONO)
			.text_size(rems(0.75))
			// -- Content
			.child(text)
	}
}
