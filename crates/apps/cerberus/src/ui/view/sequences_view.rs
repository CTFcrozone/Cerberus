use crate::ui::component::{Button, ButtonKind, Tag};
use crate::ui::state::{AgentState, SeqGroup};
use crate::ui::support::carbon;
use crate::ui::support::font::PLEX_MONO;
use gpui::prelude::FluentBuilder;
use gpui::{
	AnyElement, Context, Entity, FontWeight, InteractiveElement, IntoElement, ParentElement, Render, SharedString,
	StatefulInteractiveElement, Styled, Window, div, px, rems,
};
use lib_rules::CorrelationEvent;
use std::collections::HashSet;
use std::sync::Arc;

/// Steps listed per open sequence (newest last).
const STEPS_SHOWN: usize = 50;

/// Correlation sequences: one Carbon accordion row per (root rule, sequence),
/// opened to show its steps and completions.
pub struct SequencesView {
	// -- States
	agent: Entity<AgentState>,
	/// Open rows, by (root rule, sequence id). View-only, kept here.
	open: HashSet<(Arc<str>, Arc<str>)>,
}

/// Constructor
impl SequencesView {
	pub fn new(agent: Entity<AgentState>) -> Self {
		Self {
			agent,
			open: HashSet::new(),
		}
	}
}

/// Rendering
impl Render for SequencesView {
	fn render(&mut self, _win: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
		let agent = self.agent.read(cx);
		let groups = agent.sequences();
		let summary = format!("{} sequences · {} completed", groups.len(), agent.sequences_completed());
		let rows: Vec<AnyElement> = groups
			.iter()
			.enumerate()
			.map(|(index, group)| self.div_group(index, group, cx).into_any_element())
			.collect();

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
					// -- Identity
					.id("sequences-rows")
					// -- Layout
					.flex_1()
					.min_h(px(0.))
					.flex()
					.flex_col()
					// -- Style
					.bg(carbon::layer_01())
					// -- Content
					.when(rows.is_empty(), |this| {
						this.child(
							div()
								// -- Layout
								.p(rems(1.))
								// -- Style
								.text_color(carbon::text_placeholder())
								// -- Content
								.child("No correlation steps yet."),
						)
					})
					.children(rows)
					// -- Behavior
					.overflow_y_scroll(),
			)
	}
}

/// Sub Divs
impl SequencesView {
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
					.child("Sequences"),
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
				Button::new("sequences-clear", "Clear")
					.kind(ButtonKind::Ghost)
					.on_click(cx.listener(|this, _ev, _win, cx| {
						this.open.clear();
						this.agent.update(cx, |agent, cx| {
							agent.clear_sequences();
							cx.notify();
						});
					})),
			)
	}

	fn div_group(&self, index: usize, group: &SeqGroup, cx: &Context<Self>) -> impl IntoElement {
		let key = (group.root_rule_id.clone(), group.seq_id.clone());
		let open = self.open.contains(&key);
		let steps: Vec<AnyElement> = if open {
			let skip = group.events.len().saturating_sub(STEPS_SHOWN);
			group
				.events
				.iter()
				.skip(skip)
				.map(|event| self.div_step(event).into_any_element())
				.collect()
		} else {
			Vec::new()
		};

		div()
			// -- Layout
			.flex_none()
			.flex()
			.flex_col()
			// -- Style
			.border_b_1()
			.border_color(carbon::border_subtle())
			// -- Content
			.child(
				div()
					// -- Identity
					.id(("sequence", index))
					// -- Layout
					.h(rems(2.5))
					.px(rems(1.))
					.flex()
					.items_center()
					.gap(rems(0.75))
					// -- Style
					.cursor_pointer()
					// -- Content
					.child(
						div()
							// -- Layout
							.w(rems(1.))
							// -- Style
							.text_color(carbon::text_secondary())
							// -- Content
							.child(if open { "−" } else { "+" }),
					)
					.child(
						div()
							// -- Style
							.font_weight(FontWeight::SEMIBOLD)
							// -- Content
							.child(SharedString::from(group.root_rule_id.to_string())),
					)
					.child(
						div()
							// -- Layout
							.flex_1()
							.min_w(px(0.))
							// -- Style
							.font_family(PLEX_MONO)
							.text_size(rems(0.75))
							.text_color(carbon::text_placeholder())
							.truncate()
							// -- Content
							.child(SharedString::from(group.seq_id.to_string())),
					)
					.when(group.completed > 0, |this| {
						this.child(Tag::new(
							format!("{} completed", group.completed),
							carbon::support_success(),
						))
					})
					.child(
						div()
							// -- Layout
							.w(rems(6.))
							.flex()
							.justify_end()
							// -- Style
							.font_family(PLEX_MONO)
							.text_size(rems(0.75))
							.text_color(carbon::text_secondary())
							// -- Content
							.child(format!("{} events", group.events.len())),
					)
					// -- Behavior
					.hover(|style| style.bg(carbon::layer_hover()))
					.on_click(cx.listener(move |this, _ev, _win, cx| {
						if !this.open.remove(&key) {
							this.open.insert(key.clone());
						}
						cx.notify();
					})),
			)
			.when(open, |this| {
				this.child(
					div()
						// -- Layout
						.pl(rems(2.75))
						.pr(rems(1.))
						.pb(rems(0.75))
						.flex()
						.flex_col()
						// -- Content
						.children(steps),
				)
			})
	}

	fn div_step(&self, event: &CorrelationEvent) -> impl IntoElement {
		let row = div()
			// -- Layout
			.h(rems(1.75))
			.flex()
			.items_center()
			.gap(rems(0.75))
			// -- Style
			.font_family(PLEX_MONO)
			.text_size(rems(0.75));

		match event {
			CorrelationEvent::Step {
				step_idx,
				matched_rule_id,
				seq_instance_id,
				..
			} => row
				// -- Content
				.child(self.div_step_label(format!("step {}", step_idx + 1)))
				.child(SharedString::from(matched_rule_id.to_string()))
				.child(self.div_dim(format!("#{seq_instance_id}"))),
			CorrelationEvent::Completed {
				path,
				steps,
				event_meta,
				..
			} => {
				let path = path.iter().map(|rule| &**rule).collect::<Vec<_>>().join(" → ");
				row
					// -- Content
					.child(Tag::new("completed", carbon::support_success()))
					.child(
						div()
							// -- Layout
							.flex_1()
							.min_w(px(0.))
							// -- Style
							.truncate()
							// -- Content
							.child(path),
					)
					.child(self.div_dim(format!("{steps} steps · {} ({})", event_meta.comm, event_meta.pid)))
			}
		}
	}

	fn div_step_label(&self, label: String) -> impl IntoElement {
		div()
			// -- Layout
			.w(rems(5.))
			.flex_none()
			// -- Style
			.text_color(carbon::text_secondary())
			// -- Content
			.child(label)
	}

	fn div_dim(&self, text: String) -> impl IntoElement {
		div()
			// -- Style
			.text_color(carbon::text_placeholder())
			// -- Content
			.child(text)
	}
}
