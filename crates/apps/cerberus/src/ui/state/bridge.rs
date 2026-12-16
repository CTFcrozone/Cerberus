use crate::event::AppEvent;
use crate::ui::state::AgentState;
use gpui::{App, WeakEntity};
use lib_event::unbound::Rx;
use std::time::Duration;

/// Most events applied per redraw.
const MAX_BATCH: usize = 1024;
/// Pause between batches: caps redraws at ~20 per second however busy the
/// agent is. Events wait in the channel meanwhile, nothing is lost.
const FRAME: Duration = Duration::from_millis(50);

/// Moves agent events into `AgentState` on the UI thread: waits for one,
/// takes whatever else is already queued, applies the batch, notifies once.
///
/// The task holds the state weakly, so it ends when the window (the last
/// owner) is gone, or when the agent drops its sender.
pub fn spawn_event_bridge(app: &mut App, state: WeakEntity<AgentState>, mut rx: Rx<AppEvent>) {
	app.spawn(async move |cx| {
		loop {
			let Ok(first) = rx.recv().await else {
				break;
			};
			let mut batch = Vec::with_capacity(64);
			batch.push(first);
			while batch.len() < MAX_BATCH {
				match rx.try_recv() {
					Ok(Some(event)) => batch.push(event),
					_ => break,
				}
			}

			let applied = state.update(cx, |state, cx| {
				let mut changed = false;
				for event in batch {
					changed |= state.apply(event);
				}
				if changed {
					cx.notify();
				}
			});
			if applied.is_err() {
				break;
			}

			cx.background_executor().timer(FRAME).await;
		}
	})
	.detach();
}
