use crate::event::AppEvent;
use crate::hook_registry::HookView;
use crate::hook_registry::event::HookCommand;
use crate::ui::action::{bind_nav_keys, bind_shortcuts};
use crate::ui::global::ThemeState;
use crate::ui::state::{AgentState, spawn_event_bridge};
use crate::ui::support::carbon::Accent;
use crate::ui::support::font::load_ibm_plex;
use crate::ui::support::win::pos_win;
use crate::ui::view::RootView;
use gpui::{App, AppContext, Entity, TitlebarOptions, WindowBounds, WindowOptions, px, size};
use lib_event::unbound::{Rx, Tx};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

const INITIAL_WINDOW: (f32, f32) = (1200., 760.); // (width, height)
const MIN_WINDOW: (f32, f32) = (960., 560.); // (width, height)
const REM_BASE_SIZE: f32 = 16.;
const ACCENT: Accent = Accent::Blue; // or Accent::Green

/// Set to any value to let wgpu use OpenGL (for machines without Vulkan).
const ALLOW_GL_ENV: &str = "CERBERUS_GUI_GL";
/// libglvnd's list of EGL drivers. Pointing it at nothing keeps Mesa's GL
/// driver (libgallium, ~10 MB) from loading when wgpu probes for adapters.
const EGL_VENDORS_ENV: &str = "__EGL_VENDOR_LIBRARY_FILENAMES";

/// What the GUI needs from the agent: the same inputs the TUI takes.
pub struct GuiInput {
	pub hooks: Vec<HookView>,
	pub rules: Arc<[Arc<str>]>,
	pub app_rx: Rx<AppEvent>,
	pub hook_tx: Tx<HookCommand>,
	pub shutdown: CancellationToken,
}

/// Runs the GUI on the calling thread (the main thread) until its last window
/// closes or `shutdown` is cancelled, then cancels `shutdown` so the workers
/// stop too. Blocks: call it through `tokio::task::block_in_place`.
pub fn run_gui(input: GuiInput) {
	let GuiInput {
		hooks,
		rules,
		app_rx,
		hook_tx,
		shutdown,
	} = input;
	let on_close = shutdown.clone();
	let on_shutdown = shutdown.clone();

	skip_gl_drivers();

	gpui_platform::application().run(move |app: &mut App| {
		// -- Fonts
		if let Err(err) = load_ibm_plex(app) {
			warn!("IBM Plex not loaded, using the system font: {err}");
		}

		// -- Global State and Shortcuts
		app.set_global(ThemeState::new(REM_BASE_SIZE, ACCENT));
		bind_shortcuts(app);
		bind_nav_keys(app);

		// -- Agent State and Event Bridge
		let agent = app.new(|_| AgentState::new(hooks, rules, hook_tx));
		spawn_event_bridge(app, agent.downgrade(), app_rx);

		// -- Quit when the agent shuts down
		app.spawn(async move |cx| {
			on_shutdown.cancelled().await;
			cx.update(|app| app.quit());
		})
		.detach();

		// -- Win Options
		let (width, height) = INITIAL_WINDOW;
		let (min_width, min_height) = MIN_WINDOW;
		let options = WindowOptions {
			window_bounds: Some(WindowBounds::Windowed(pos_win(app, size(px(width), px(height))))),
			window_min_size: Some(size(px(min_width), px(min_height))),
			titlebar: Some(TitlebarOptions {
				title: Some("Cerberus".into()),
				..Default::default()
			}),
			app_id: Some("cerberus".into()),
			..Default::default()
		};

		// -- Open App
		open_root_window(app, options, agent, on_close.clone());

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
fn open_root_window(app: &mut App, options: WindowOptions, agent: Entity<AgentState>, on_fail: CancellationToken) {
	let open = app.open_window(options, move |win, app| app.new(|cx| RootView::new(agent, win, cx)));
	app.spawn(async move |cx| {
		if let Err(err) = open.await {
			error!("could not open the cerberus window: {err} (no Vulkan driver? try {ALLOW_GL_ENV}=1)");
			on_fail.cancel();
			cx.update(|app| app.quit());
		}
	})
	.detach();
}

/// GPUI draws with Vulkan, but wgpu also probes OpenGL adapters, which loads
/// Mesa's GL driver for nothing. Hide the EGL drivers unless the user allows
/// GL or already set the variable.
fn skip_gl_drivers() {
	if std::env::var_os(ALLOW_GL_ENV).is_some() || std::env::var_os(EGL_VENDORS_ENV).is_some() {
		return;
	}
	// SAFETY: called before GPUI starts; the agent's workers never read the
	// environment, so nothing reads it while it changes.
	unsafe { std::env::set_var(EGL_VENDORS_ENV, "/nonexistent.json") };
	info!("gui: OpenGL drivers skipped (Vulkan only); set {ALLOW_GL_ENV}=1 to allow GL");
}

// endregion: --- Support
