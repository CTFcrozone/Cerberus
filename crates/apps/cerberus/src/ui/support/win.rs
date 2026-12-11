use gpui::{App, Bounds, Pixels, Size, point, px};

const WINDOW_TOP_RIGHT_OFFSET_X: Pixels = px(32.);
const WINDOW_TOP_RIGHT_OFFSET_Y: Pixels = px(96.);

/// Top-right of the primary display. Wayland compositors place windows
/// themselves and ignore the origin; X11 honours it.
pub fn pos_win(app: &App, size: Size<Pixels>) -> Bounds<Pixels> {
	let origin = app.primary_display().map_or_else(
		|| point(WINDOW_TOP_RIGHT_OFFSET_X, WINDOW_TOP_RIGHT_OFFSET_Y),
		|display| {
			let bounds = display.bounds();
			point(
				bounds.origin.x + bounds.size.width - size.width - WINDOW_TOP_RIGHT_OFFSET_X,
				bounds.origin.y + WINDOW_TOP_RIGHT_OFFSET_Y,
			)
		},
	);

	Bounds { origin, size }
}
