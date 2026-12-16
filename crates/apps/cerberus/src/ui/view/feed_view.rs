use crate::ui::component::{Button, ButtonKind, Tag};
use crate::ui::state::{AgentState, FEED_CAP, FeedKind, FeedRow};
use crate::ui::support::carbon;
use crate::ui::support::font::PLEX_MONO;
use gpui::prelude::FluentBuilder;
use gpui::{
	Context, Entity, FontWeight, Hsla, InteractiveElement, IntoElement, ParentElement, Render, ScrollEvent,
	ScrollStrategy, Styled, UniformListScrollHandle, Window, div, px, rems, uniform_list,
};
use std::ops::Range;

/// A live event feed (Events or Network): a Carbon data table drawn with
/// `uniform_list`, so only the visible rows are built each frame.
pub struct FeedView {
	// -- States
	agent: Entity<AgentState>,
	kind: FeedKind,
	scroll: UniformListScrollHandle,
	/// Keep the newest row in view. Scrolling the list turns it off.
	follow: bool,
}

/// Constructor
impl FeedView {
	pub fn new(kind: FeedKind, agent: Entity<AgentState>) -> Self {
		Self {
			agent,
			kind,
			scroll: UniformListScrollHandle::new(),
			follow: true,
		}
	}
}

/// Rendering
impl Render for FeedView {
	fn render(&mut self, _win: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
		let agent = self.agent.read(cx);
		let count = agent.feed(self.kind).len();
		let paused = agent.paused();
		let skipped = agent.skipped();
		if self.follow && count > 0 {
			self.scroll.scroll_to_item(count - 1, ScrollStrategy::Bottom);
		}

		div()
			// -- Layout
			.size_full()
			.min_h(px(0.))
			.flex()
			.flex_col()
			.gap(rems(1.))
			.p(rems(1.5))
			// -- Content
			.child(self.div_title(count))
			.child(self.div_toolbar(paused, skipped, cx))
			.child(self.div_table(count, paused, cx))
	}
}

/// Sub Divs
impl FeedView {
	fn div_title(&self, count: usize) -> impl IntoElement {
		let title = match self.kind {
			FeedKind::General => "Events",
			FeedKind::Network => "Network",
		};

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
					.child(title),
			)
			.child(
				div()
					// -- Layout
					.pb(rems(0.375))
					// -- Style
					.text_size(rems(0.75))
					.text_color(carbon::text_placeholder())
					// -- Content
					.child(format!("{count} shown · keeps the last {FEED_CAP}")),
			)
	}

	fn div_toolbar(&self, paused: bool, skipped: u64, cx: &Context<Self>) -> impl IntoElement {
		let pause_label = if paused { "Resume feeds" } else { "Pause feeds" };
		let kind = self.kind;

		div()
			// -- Layout
			.flex()
			.items_center()
			.gap(rems(0.0625))
			// -- Content
			.child(
				Button::new("feed-pause", pause_label)
					.kind(if paused {
						ButtonKind::Primary
					} else {
						ButtonKind::Secondary
					})
					.on_click(cx.listener(|this, _ev, _win, cx| {
						this.agent.update(cx, |agent, cx| {
							let paused = agent.paused();
							if agent.set_paused(!paused) {
								cx.notify();
							}
						});
					})),
			)
			.child(
				Button::new("feed-follow", "Follow newest")
					.kind(ButtonKind::Ghost)
					.selected(self.follow)
					.on_click(cx.listener(|this, _ev, _win, cx| {
						this.follow = !this.follow;
						cx.notify();
					})),
			)
			.child(
				Button::new("feed-clear", "Clear").kind(ButtonKind::Ghost).on_click(cx.listener(
					move |this, _ev, _win, cx| {
						this.agent.update(cx, |agent, cx| {
							agent.clear_feed(kind);
							cx.notify();
						});
					},
				)),
			)
			.when(paused, |this| {
				this.child(
					div()
						// -- Layout
						.pl(rems(1.))
						// -- Style
						.text_size(rems(0.75))
						.text_color(carbon::support_warning())
						// -- Content
						.child(format!("Paused: {skipped} events not shown")),
				)
			})
	}

	fn div_table(&self, count: usize, paused: bool, cx: &Context<Self>) -> impl IntoElement {
		let list_id = match self.kind {
			FeedKind::General => "feed-general",
			FeedKind::Network => "feed-network",
		};

		div()
			// -- Layout
			.flex_1()
			.min_h(px(0.))
			.flex()
			.flex_col()
			// -- Style
			.bg(carbon::layer_01())
			// -- Content
			.child(self.div_header_row())
			.when(count == 0, |this| {
				let text = if paused {
					"Feeds paused."
				} else {
					"Waiting for events…"
				};
				this.child(
					div()
						// -- Layout
						.p(rems(1.))
						// -- Style
						.text_color(carbon::text_placeholder())
						// -- Content
						.child(text),
				)
			})
			.when(count > 0, |this| {
				this.child(
					uniform_list(
						list_id,
						count,
						cx.processor(|this, range: Range<usize>, _win, cx| {
							let feed = this.agent.read(cx).feed(this.kind);
							let end = range.end.min(feed.len());
							let start = range.start.min(end);
							let color = this.tag_color();
							feed.range(start..end).map(|row| this.div_row(row, color)).collect::<Vec<_>>()
						}),
					)
					// -- Layout
					.flex_1()
					// -- Behavior
					.track_scroll(&self.scroll)
					.on_scroll(cx.listener(|this, _ev: &ScrollEvent, _win, cx| {
						if this.follow {
							this.follow = false;
							cx.notify();
						}
					})),
				)
			})
	}

	fn div_header_row(&self) -> impl IntoElement {
		div()
			// -- Layout
			.flex_none()
			.h(rems(2.))
			.px(rems(1.))
			.flex()
			.items_center()
			.gap(rems(0.75))
			// -- Style
			.bg(carbon::layer_02())
			.text_size(rems(0.75))
			.font_weight(FontWeight::SEMIBOLD)
			// -- Content
			.child(self.div_cell_seq("#"))
			.child(self.div_cell_tag("Type"))
			.child("Details")
	}

	fn div_row(&self, row: &FeedRow, color: Hsla) -> gpui::Div {
		div()
			// -- Layout
			.w_full()
			.h(rems(1.75))
			.px(rems(1.))
			.flex()
			.items_center()
			.gap(rems(0.75))
			// -- Style
			.border_b_1()
			.border_color(carbon::border_subtle())
			.text_size(rems(0.75))
			// -- Content
			.child(
				self.div_cell_seq(row.seq.to_string())
					// -- Style
					.font_family(PLEX_MONO)
					.text_color(carbon::text_placeholder()),
			)
			.child(self.div_cell_tag(Tag::new(row.tag.clone(), color)))
			.child(
				div()
					// -- Layout
					.flex_1()
					.min_w(px(0.))
					// -- Style
					.font_family(PLEX_MONO)
					.truncate()
					// -- Content
					.child(row.text.clone()),
			)
	}

	fn div_cell_seq(&self, content: impl IntoElement) -> gpui::Div {
		div()
			// -- Layout
			.w(rems(4.))
			.flex_none()
			// -- Content
			.child(content)
	}

	fn div_cell_tag(&self, content: impl IntoElement) -> impl IntoElement {
		div()
			// -- Layout
			.w(rems(11.))
			.flex_none()
			.flex()
			.overflow_hidden()
			// -- Content
			.child(content)
	}
}

// region:    --- Support

/// Colors
impl FeedView {
	fn tag_color(&self) -> Hsla {
		match self.kind {
			FeedKind::General => carbon::blue_40(),
			FeedKind::Network => carbon::teal_40(),
		}
	}
}

// endregion: --- Support
