use crate::ui::action::bind_shortcuts;
use crate::ui::global::ThemeState;
use crate::ui::support::carbon::Accent;
use crate::ui::support::font::load_ibm_plex;
use crate::ui::support::win::pos_win;
use crate::ui::view::RootView;
use gpui::{App, AppContext, TitlebarOptions, WindowBounds, WindowOptions, px, size};
use tokio_util::sync::CancellationToken;
use tracing::{error, warn};

const INITIAL_WINDOW: (f32, f32) = (960., 600.); // (width, height)
const REM_BASE_SIZE: f32 = 16.;
const ACCENT: Accent = Accent::Blue; // or Accent::Green

/// Runs the GUI on the calling thread (the main thread) until its last window
/// closes or `shutdown` is cancelled, then cancels `shutdown` so the workers
/// stop too. Blocks: call it through `tokio::task::block_in_place`.
pub fn run_gui(shutdown: CancellationToken) {
	let on_close = shutdown.clone();
	let on_shutdown = shutdown.clone();

	gpui_platform::application().run(move |app: &mut App| {
		// -- Fonts
		if let Err(err) = load_ibm_plex(app) {
			warn!("IBM Plex not loaded, using the system font: {err}");
		}

		// -- Global State and Shortcuts
		app.set_global(ThemeState::new(REM_BASE_SIZE, ACCENT));
		bind_shortcuts(app);

		// -- Quit when the agent shuts down
		app.spawn(async move |cx| {
			on_shutdown.cancelled().await;
			cx.update(|app| app.quit());
		})
		.detach();

		// -- Win Options
		let (width, height) = INITIAL_WINDOW;
		let options = WindowOptions {
			window_bounds: Some(WindowBounds::Windowed(pos_win(app, size(px(width), px(height))))),
			titlebar: Some(TitlebarOptions {
				title: Some("Cerberus".into()),
				..Default::default()
			}),
			app_id: Some("cerberus".into()),
			..Default::default()
		};

		// -- Open App
		open_root_window(app, options, on_close.clone());

		// -- bring window to front (first click not swallowed)
		app.activate(true);

		// -- Quit on close window
		let on_close = on_close.clone();
		app.on_window_closed(move |app, _win_id| {
			if app.windows().is_empty() {
				on_close.cancel();
				app.quit();
			}
		})
		.detach();
	});

	// The run loop returned (the app quit): stop the workers as well.
	shutdown.cancel();
}

// region:    --- Support

/// Opens the window (GPUI opens it asynchronously). If that fails, says why,
/// stops the workers (`on_fail`) and quits.
fn open_root_window(app: &mut App, options: WindowOptions, on_fail: CancellationToken) {
	let open = app.open_window(options, |win, app| app.new(|cx| RootView::new(win, cx)));
	app.spawn(async move |cx| {
		if let Err(err) = open.await {
			error!("could not open the cerberus window: {err}");
			on_fail.cancel();
			cx.update(|app| app.quit());
		}
	})
	.detach();
}

// endregion: --- Support
