use crate::ui::action::{
	ROOT_CONTEXT, ShowDetections, ShowEvents, ShowNetwork, ShowOverview, ShowSequences, ShowSettings,
};
use crate::ui::global::ThemeState;
use crate::ui::state::{AgentState, FeedKind, Route, RouteState};
use crate::ui::support::carbon;
use crate::ui::support::font::PLEX_SANS;
use crate::ui::view::{DetectionsView, FeedView, HeaderView, NavView, OverviewView, SequencesView, SettingsView};
use gpui::{
	AnyElement, AppContext, Context, Entity, FocusHandle, InteractiveElement, IntoElement, ParentElement, Render,
	Styled, Window, div, px, rems,
};

/// The window: header on top, side nav on the left, the current screen on
/// the right. Owns the route and handles the Ctrl+1..6 shortcuts.
pub struct RootView {
	// -- States
	route: Entity<RouteState>,
	focus: FocusHandle,

	// -- Subviews
	header: Entity<HeaderView>,
	nav: Entity<NavView>,
	overview: Entity<OverviewView>,
	events: Entity<FeedView>,
	network: Entity<FeedView>,
	detections: Entity<DetectionsView>,
	sequences: Entity<SequencesView>,
	settings: Entity<SettingsView>,
}

/// Constructor
impl RootView {
	pub fn new(agent: Entity<AgentState>, win: &mut Window, cx: &mut Context<Self>) -> Self {
		// -- States
		let route = cx.new(|_| RouteState::default());
		// Focused so key presses dispatch through this view's key context
		// (`ROOT_CONTEXT`) and reach the `.on_action` handlers below.
		let focus = cx.focus_handle();
		focus.focus(win, cx);

		// -- Subviews
		let header = cx.new(|_| HeaderView::new(agent.clone()));
		let nav = cx.new(|_| NavView::new(route.clone(), agent.clone()));
		let overview = cx.new(|_| OverviewView::new(agent.clone()));
		let events = cx.new(|_| FeedView::new(FeedKind::General, agent.clone()));
		let network = cx.new(|_| FeedView::new(FeedKind::Network, agent.clone()));
		let detections = cx.new(|_| DetectionsView::new(agent.clone()));
		let sequences = cx.new(|_| SequencesView::new(agent.clone()));
		let settings = cx.new(|_| SettingsView::default());

		Self {
			route,
			focus,
			header,
			nav,
			overview,
			events,
			network,
			detections,
			sequences,
			settings,
		}
	}
}

/// Rendering
impl Render for RootView {
	fn render(&mut self, win: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
		// The shared zoom (ThemeState) applies to this window on every render.
		win.set_rem_size(px(cx.global::<ThemeState>().rem_size()));
		let route = self.route.read(cx).route();

		div()
			// -- Identity
			.key_context(ROOT_CONTEXT)
			.track_focus(&self.focus)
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
			.child(self.header.clone())
			.child(self.div_body(route))
			// -- Behavior
			.on_action(cx.listener(|this, _: &ShowOverview, _win, cx| this.go(Route::Overview, cx)))
			.on_action(cx.listener(|this, _: &ShowEvents, _win, cx| this.go(Route::Events, cx)))
			.on_action(cx.listener(|this, _: &ShowNetwork, _win, cx| this.go(Route::Network, cx)))
			.on_action(cx.listener(|this, _: &ShowDetections, _win, cx| this.go(Route::Detections, cx)))
			.on_action(cx.listener(|this, _: &ShowSequences, _win, cx| this.go(Route::Sequences, cx)))
			.on_action(cx.listener(|this, _: &ShowSettings, _win, cx| this.go(Route::Settings, cx)))
	}
}

/// Sub Divs
impl RootView {
	fn div_body(&self, route: Route) -> impl IntoElement {
		div()
			// -- Layout
			.flex_1()
			.min_h(px(0.))
			.flex()
			// -- Content
			.child(self.nav.clone())
			.child(
				div()
					// -- Layout
					.flex_1()
					.min_w(px(0.))
					.flex()
					.flex_col()
					// -- Content
					.child(self.screen(route)),
			)
	}

	/// The retained view for a route. All screens stay alive while hidden, so
	/// selections and scroll positions survive switching.
	fn screen(&self, route: Route) -> AnyElement {
		match route {
			Route::Overview => self.overview.clone().into_any_element(),
			Route::Events => self.events.clone().into_any_element(),
			Route::Network => self.network.clone().into_any_element(),
			Route::Detections => self.detections.clone().into_any_element(),
			Route::Sequences => self.sequences.clone().into_any_element(),
			Route::Settings => self.settings.clone().into_any_element(),
		}
	}
}

// region:    --- Support

/// Navigation
impl RootView {
	fn go(&mut self, route: Route, cx: &mut Context<Self>) {
		self.route.update(cx, |state, cx| {
			if state.set(route) {
				cx.notify();
			}
		});
	}
}

// endregion: --- Support
