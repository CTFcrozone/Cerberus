use crate::ui::support::carbon::Accent;
use gpui::{App, Global};

const REM_SIZE_STEP: f32 = 2.;
const MIN_REM_SIZE: f32 = 8.;

/// The look shared by every window: the rem size (zoom) and the accent.
/// `RootView` applies the rem size to its window on each render, so a change
/// shows after `refresh_windows`.
pub struct ThemeState {
	default_rem_size: f32,
	rem_size: f32,
	accent: Accent,
}

impl Global for ThemeState {}

/// Constructor
impl ThemeState {
	pub fn new(rem_size: f32, accent: Accent) -> Self {
		let rem_size = rem_size.max(MIN_REM_SIZE);
		Self {
			default_rem_size: rem_size,
			rem_size,
			accent,
		}
	}
}

/// Accessors
impl ThemeState {
	pub fn rem_size(&self) -> f32 {
		self.rem_size
	}

	pub fn accent(&self) -> Accent {
		self.accent
	}
}

/// Rem size adjustments
impl ThemeState {
	pub fn zoom_in(&mut self) {
		self.rem_size += REM_SIZE_STEP;
	}

	pub fn zoom_out(&mut self) {
		self.rem_size = (self.rem_size - REM_SIZE_STEP).max(MIN_REM_SIZE);
	}

	pub fn zoom_reset(&mut self) {
		self.rem_size = self.default_rem_size;
	}
}

/// Apply zoom to all windows
impl ThemeState {
	pub fn apply_zoom(app: &mut App, update: impl FnOnce(&mut Self)) {
		update(app.global_mut::<Self>());
		app.refresh_windows();
	}
}

// region:    --- Tests

#[cfg(test)]
mod tests {
	type Result<T> = core::result::Result<T, Box<dyn std::error::Error>>; // For tests.

	use super::*;

	#[test]
	fn test_theme_state_zoom_steps_and_reset() -> Result<()> {
		// -- Setup & Fixtures
		let mut theme = ThemeState::new(16., Accent::Blue);

		// -- Exec & Check
		theme.zoom_in();
		assert_eq!(theme.rem_size(), 18.);
		theme.zoom_out();
		theme.zoom_out();
		assert_eq!(theme.rem_size(), 14.);
		theme.zoom_reset();
		assert_eq!(theme.rem_size(), 16.);

		Ok(())
	}

	#[test]
	fn test_theme_state_zoom_out_stops_at_min() -> Result<()> {
		// -- Setup & Fixtures
		let mut theme = ThemeState::new(10., Accent::Green);

		// -- Exec
		for _ in 0..5 {
			theme.zoom_out();
		}

		// -- Check
		assert_eq!(theme.rem_size(), MIN_REM_SIZE);
		assert_eq!(theme.accent(), Accent::Green);

		Ok(())
	}
}

// endregion: --- Tests
