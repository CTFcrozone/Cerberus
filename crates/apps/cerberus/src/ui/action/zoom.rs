use crate::ui::global::ThemeState;
use gpui::{App, KeyBinding, actions};

actions!(zoom, [ZoomIn, ZoomOut, ZoomReset]);

/// Ctrl, as cerberus runs on Linux only. (`secondary-` would mean Cmd on
/// macOS and Ctrl elsewhere, but `KeyBinding::new` can't resolve it: it
/// panics at startup.)
pub fn bind_shortcuts(app: &mut App) {
	// -- Key Bindings
	app.bind_keys([
		KeyBinding::new("ctrl-+", ZoomIn, None),
		KeyBinding::new("ctrl-=", ZoomIn, None),
		KeyBinding::new("ctrl-shift-=", ZoomIn, None),
		KeyBinding::new("ctrl--", ZoomOut, None),
		KeyBinding::new("ctrl-0", ZoomReset, None),
	]);

	// -- Action Handlers
	app.on_action(zoom_handler::<ZoomIn>(ThemeState::zoom_in));
	app.on_action(zoom_handler::<ZoomOut>(ThemeState::zoom_out));
	app.on_action(zoom_handler::<ZoomReset>(ThemeState::zoom_reset));
}

// region:    --- Support

fn zoom_handler<A>(update: fn(&mut ThemeState)) -> impl Fn(&A, &mut App) + 'static {
	move |_, app| ThemeState::apply_zoom(app, update)
}

// endregion: --- Support
