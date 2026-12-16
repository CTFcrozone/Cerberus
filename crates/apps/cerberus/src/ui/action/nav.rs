use gpui::{App, KeyBinding, actions};

actions!(
	nav,
	[
		ShowOverview,
		ShowEvents,
		ShowNetwork,
		ShowDetections,
		ShowSequences,
		ShowSettings
	]
);

/// Key context set by `RootView`. Unlike zoom, these bindings are scoped to
/// it: `RootView` owns the route, so it handles them with `.on_action`.
pub const ROOT_CONTEXT: &str = "Cerberus";

pub fn bind_nav_keys(app: &mut App) {
	app.bind_keys([
		KeyBinding::new("ctrl-1", ShowOverview, Some(ROOT_CONTEXT)),
		KeyBinding::new("ctrl-2", ShowEvents, Some(ROOT_CONTEXT)),
		KeyBinding::new("ctrl-3", ShowNetwork, Some(ROOT_CONTEXT)),
		KeyBinding::new("ctrl-4", ShowDetections, Some(ROOT_CONTEXT)),
		KeyBinding::new("ctrl-5", ShowSequences, Some(ROOT_CONTEXT)),
		KeyBinding::new("ctrl-6", ShowSettings, Some(ROOT_CONTEXT)),
	]);
}
