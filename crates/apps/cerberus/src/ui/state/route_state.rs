/// The screens of the window, in side-nav order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Route {
	#[default]
	Overview,
	Events,
	Network,
	Detections,
	Sequences,
	Settings,
}

/// Names
impl Route {
	pub const ALL: [Route; 6] = [
		Route::Overview,
		Route::Events,
		Route::Network,
		Route::Detections,
		Route::Sequences,
		Route::Settings,
	];

	pub fn label(self) -> &'static str {
		match self {
			Self::Overview => "Overview",
			Self::Events => "Events",
			Self::Network => "Network",
			Self::Detections => "Detections",
			Self::Sequences => "Sequences",
			Self::Settings => "Settings",
		}
	}

	/// The key binding from `action::nav`, as shown in the UI.
	pub fn shortcut(self) -> &'static str {
		match self {
			Self::Overview => "Ctrl+1",
			Self::Events => "Ctrl+2",
			Self::Network => "Ctrl+3",
			Self::Detections => "Ctrl+4",
			Self::Sequences => "Ctrl+5",
			Self::Settings => "Ctrl+6",
		}
	}
}

/// Which screen is showing. Shared by `RootView` (shows it, handles the
/// shortcuts) and `NavView` (highlights it, changes it on click).
#[derive(Default)]
pub struct RouteState {
	route: Route,
}

/// Accessors
impl RouteState {
	pub fn route(&self) -> Route {
		self.route
	}
}

/// Changes
impl RouteState {
	/// Returns whether the route changed, so the caller notifies only then.
	pub fn set(&mut self, route: Route) -> bool {
		let changed = self.route != route;
		self.route = route;
		changed
	}
}

// region:    --- Tests

#[cfg(test)]
mod tests {
	type Result<T> = core::result::Result<T, Box<dyn std::error::Error>>; // For tests.

	use super::*;

	#[test]
	fn test_route_state_set_reports_change() -> Result<()> {
		// -- Setup & Fixtures
		let mut state = RouteState::default();

		// -- Exec & Check
		assert!(!state.set(Route::Overview));
		assert!(state.set(Route::Settings));
		assert_eq!(state.route(), Route::Settings);

		Ok(())
	}
}

// endregion: --- Tests
