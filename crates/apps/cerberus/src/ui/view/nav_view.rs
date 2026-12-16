use crate::ui::global::ThemeState;
use crate::ui::state::{AgentState, FeedKind, Route, RouteState};
use crate::ui::support::carbon::{self, Accent};
use crate::ui::support::font::PLEX_MONO;
use gpui::prelude::FluentBuilder;
use gpui::{
	Context, Entity, FontWeight, InteractiveElement, IntoElement, ParentElement, Render, StatefulInteractiveElement,
	Styled, Window, div, px, rems,
};

/// The Carbon side nav: one row per screen, the current one marked with an
/// accent bar. Clicking a row changes the shared route.
pub struct NavView {
	// -- States
	route: Entity<RouteState>,
	agent: Entity<AgentState>,
}

/// Constructor
impl NavView {
	pub fn new(route: Entity<RouteState>, agent: Entity<AgentState>) -> Self {
		Self { route, agent }
	}
}

/// Rendering
impl Render for NavView {
	fn render(&mut self, _win: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
		let accent = cx.global::<ThemeState>().accent();
		let current = self.route.read(cx).route();
		let items: Vec<_> = Route::ALL
			.into_iter()
			.map(|route| {
				let badge = self.badge(route, cx);
				self.div_item(route, route == current, badge, accent, cx)
			})
			.collect();

		div()
			// -- Layout
			.w(rems(13.))
			.flex_none()
			.h_full()
			.flex()
			.flex_col()
			.pt(rems(1.))
			// -- Style
			.bg(carbon::layer_01())
			.border_r_1()
			.border_color(carbon::border_subtle())
			// -- Content
			.children(items)
	}
}

/// Sub Divs
impl NavView {
	fn div_item(
		&self,
		route: Route,
		selected: bool,
		badge: Option<String>,
		accent: Accent,
		cx: &Context<Self>,
	) -> impl IntoElement {
		div()
			// -- Identity
			.id(("nav", route as usize))
			// -- Layout
			.h(rems(2.25))
			.px(rems(1.))
			.flex()
			.items_center()
			.gap(rems(0.5))
			// -- Style
			.border_l(px(3.))
			.border_color(gpui::transparent_black())
			.text_color(carbon::text_secondary())
			.cursor_pointer()
			.when(selected, |this| {
				this.bg(carbon::layer_02())
					.border_color(accent.interactive())
					.text_color(carbon::text_primary())
					.font_weight(FontWeight::SEMIBOLD)
			})
			// -- Content
			.child(
				div()
					// -- Layout
					.flex_1()
					// -- Content
					.child(route.label()),
			)
			.when_some(badge, |this, badge| {
				this.child(
					div()
						// -- Style
						.font_family(PLEX_MONO)
						.text_size(rems(0.75))
						.text_color(carbon::text_placeholder())
						// -- Content
						.child(badge),
				)
			})
			// -- Behavior
			.hover(|style| style.bg(carbon::layer_hover()))
			.on_click(cx.listener(move |this, _ev, _win, cx| {
				this.route.update(cx, |state, cx| {
					if state.set(route) {
						cx.notify();
					}
				});
			}))
	}
}

// region:    --- Support

/// Badges
impl NavView {
	/// A count next to the label, where one helps.
	fn badge(&self, route: Route, cx: &Context<Self>) -> Option<String> {
		let agent = self.agent.read(cx);
		let count = match route {
			Route::Events => agent.feed(FeedKind::General).len(),
			Route::Network => agent.feed(FeedKind::Network).len(),
			Route::Detections => agent.rules_fired(),
			Route::Sequences => agent.sequences().len(),
			Route::Overview | Route::Settings => return None,
		};
		(count > 0).then(|| count.to_string())
	}
}

// endregion: --- Support
