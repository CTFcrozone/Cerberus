use crate::event::AppEvent;
use crate::hook_registry::event::HookCommand;
use crate::hook_registry::{HookState, HookView};
use crate::log_line::format::string_from_event;
use gpui::SharedString;
use lib_common::event::{CerberusEvent, EventMeta};
use lib_event::unbound::Tx;
use lib_rules::{CorrelationEvent, EngineEvent, EvaluatedEvent, ResolvedAction, Severity};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use time::OffsetDateTime;
use time::macros::format_description;

/// Rows kept per event feed (the TUI's `MAX_EVENTS`).
pub const FEED_CAP: usize = 250;
/// Events kept per correlation sequence.
pub const SEQ_EVENTS_CAP: usize = 250;
/// Executed responses kept.
pub const RESPONSES_CAP: usize = 250;

// region:    --- Types

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeedKind {
	General,
	Network,
}

/// One feed line, formatted once when it arrives so rendering stays cheap.
#[derive(Clone, Debug)]
pub struct FeedRow {
	pub seq: u64,
	/// `BPRM_CHECK` from `[BPRM_CHECK] UID:...`.
	pub tag: SharedString,
	/// The line after the tag.
	pub text: SharedString,
}

/// A rule that matched, with the latest match.
#[derive(Clone, Debug)]
pub struct Detection {
	pub rule_id: Arc<str>,
	pub rule_hash: Arc<str>,
	pub severity: Severity,
	pub count: u64,
	pub meta: EventMeta,
}

/// The events of one correlation sequence (one root rule + sequence id).
#[derive(Clone, Debug)]
pub struct SeqGroup {
	pub root_rule_id: Arc<str>,
	pub seq_id: Arc<str>,
	pub events: VecDeque<CorrelationEvent>,
	pub completed: u64,
}

#[derive(Clone, Debug)]
pub struct ResponseRow {
	pub rule_id: Arc<str>,
	pub time: SharedString,
	pub summary: SharedString,
	pub success: bool,
}

#[derive(Clone, Debug)]
pub struct HookRow {
	pub name: Arc<str>,
	pub enabled: bool,
	/// A command was sent and its answer (`HookEnabled`, ...) hasn't come.
	pub pending: bool,
	pub error: Option<SharedString>,
}

// endregion: --- Types

/// What the agent has reported, for every view. `bridge` feeds it `AppEvent`s
/// and notifies GPUI once per batch; views read it in `render`.
pub struct AgentState {
	// -- Feeds
	general: VecDeque<FeedRow>,
	network: VecDeque<FeedRow>,
	next_seq: u64,
	paused: bool,
	skipped: u64,

	// -- Rules and detections
	rules: Arc<[Arc<str>]>,
	detections: HashMap<Arc<str>, Detection>,
	last_detection: Option<Arc<str>>,
	severity_counts: [u64; Severity::COUNT],

	// -- Sequences
	sequences: Vec<SeqGroup>,
	seq_index: HashMap<(Arc<str>, Arc<str>), usize>,

	// -- Responses
	responses: VecDeque<ResponseRow>,
	responses_ok: u64,
	responses_failed: u64,

	// -- Hooks
	hooks: Vec<HookRow>,
	hook_index: HashMap<Arc<str>, usize>,
	hook_tx: Tx<HookCommand>,
}

/// Constructor
impl AgentState {
	pub fn new(hooks: Vec<HookView>, rules: Arc<[Arc<str>]>, hook_tx: Tx<HookCommand>) -> Self {
		let mut hooks: Vec<HookRow> = hooks
			.into_iter()
			.map(|hook| HookRow {
				name: hook.name,
				enabled: matches!(hook.state, HookState::Enabled),
				pending: false,
				error: None,
			})
			.collect();
		hooks.sort_by(|a, b| a.name.cmp(&b.name));
		let hook_index = hooks.iter().enumerate().map(|(i, h)| (h.name.clone(), i)).collect();

		Self {
			general: VecDeque::with_capacity(FEED_CAP),
			network: VecDeque::with_capacity(FEED_CAP),
			next_seq: 1,
			paused: false,
			skipped: 0,
			rules,
			detections: HashMap::new(),
			last_detection: None,
			severity_counts: [0; Severity::COUNT],
			sequences: Vec::new(),
			seq_index: HashMap::new(),
			responses: VecDeque::with_capacity(RESPONSES_CAP),
			responses_ok: 0,
			responses_failed: 0,
			hooks,
			hook_index,
			hook_tx,
		}
	}
}

/// Accessors
impl AgentState {
	pub fn feed(&self, kind: FeedKind) -> &VecDeque<FeedRow> {
		match kind {
			FeedKind::General => &self.general,
			FeedKind::Network => &self.network,
		}
	}

	/// Events received in total, shown or not.
	pub fn total_events(&self) -> u64 {
		self.next_seq - 1
	}

	pub fn paused(&self) -> bool {
		self.paused
	}

	/// Events dropped from the feeds while paused.
	pub fn skipped(&self) -> u64 {
		self.skipped
	}

	pub fn rules(&self) -> &[Arc<str>] {
		&self.rules
	}

	/// Matched rules, most severe first, then most hits.
	pub fn detections_sorted(&self) -> Vec<&Detection> {
		let mut list: Vec<&Detection> = self.detections.values().collect();
		list.sort_by(|a, b| {
			b.severity
				.index()
				.cmp(&a.severity.index())
				.then(b.count.cmp(&a.count))
				.then(a.rule_id.cmp(&b.rule_id))
		});
		list
	}

	/// Loaded rules that haven't matched yet.
	pub fn idle_rules(&self) -> Vec<&Arc<str>> {
		self.rules.iter().filter(|rule| !self.detections.contains_key(*rule)).collect()
	}

	pub fn detection(&self, rule_id: &str) -> Option<&Detection> {
		self.detections.get(rule_id)
	}

	pub fn last_detection(&self) -> Option<&Detection> {
		self.last_detection.as_deref().and_then(|rule| self.detections.get(rule))
	}

	pub fn severity_count(&self, severity: Severity) -> u64 {
		self.severity_counts[severity.index()]
	}

	pub fn total_detections(&self) -> u64 {
		self.severity_counts.iter().sum()
	}

	pub fn rules_fired(&self) -> usize {
		self.detections.len()
	}

	pub fn sequences(&self) -> &[SeqGroup] {
		&self.sequences
	}

	pub fn sequences_completed(&self) -> u64 {
		self.sequences.iter().map(|group| group.completed).sum()
	}

	/// Newest first.
	pub fn responses(&self) -> impl Iterator<Item = &ResponseRow> {
		self.responses.iter().rev()
	}

	pub fn responses_ok(&self) -> u64 {
		self.responses_ok
	}

	pub fn responses_failed(&self) -> u64 {
		self.responses_failed
	}

	pub fn hooks(&self) -> &[HookRow] {
		&self.hooks
	}

	pub fn hooks_enabled(&self) -> usize {
		self.hooks.iter().filter(|hook| hook.enabled).count()
	}
}

/// Event intake (called by the bridge)
impl AgentState {
	/// Applies one event. Returns whether anything a view shows changed.
	pub fn apply(&mut self, event: AppEvent) -> bool {
		match event {
			AppEvent::Cerberus(event) => self.push_feed(&event),
			AppEvent::Engine(EngineEvent::Matched(matched)) => self.push_detection(matched),
			AppEvent::Engine(EngineEvent::Correlation(correlation)) => self.push_correlation(correlation),
			AppEvent::RuleReload { rules } => {
				self.rules = rules;
				true
			}
			AppEvent::HookEnabled { hook } => self.set_hook(&hook, true),
			AppEvent::HookDisabled { hook } => self.set_hook(&hook, false),
			AppEvent::HookFailed { hook, error } => self.fail_hook(&hook, error),
			AppEvent::ResponseExecuted {
				rule_id,
				actions,
				time,
				success,
			} => self.push_response(rule_id, &actions, time, success),
			_ => false,
		}
	}
}

/// User actions (called by views, which notify)
impl AgentState {
	pub fn set_paused(&mut self, paused: bool) -> bool {
		let changed = self.paused != paused;
		self.paused = paused;
		changed
	}

	pub fn clear_feed(&mut self, kind: FeedKind) {
		match kind {
			FeedKind::General => self.general.clear(),
			FeedKind::Network => self.network.clear(),
		}
	}

	pub fn clear_detections(&mut self) {
		self.detections.clear();
		self.last_detection = None;
		self.severity_counts = [0; Severity::COUNT];
	}

	pub fn clear_sequences(&mut self) {
		self.sequences.clear();
		self.seq_index.clear();
	}

	/// Asks the hook registry to flip a hook. The row stays `pending` until
	/// `HookEnabled`, `HookDisabled` or `HookFailed` comes back. Returns
	/// whether the row changed.
	pub fn request_hook_toggle(&mut self, index: usize) -> bool {
		let Some(row) = self.hooks.get_mut(index) else {
			return false;
		};
		if row.pending {
			return false;
		}

		let command = if row.enabled {
			HookCommand::Disable(row.name.clone())
		} else {
			HookCommand::Enable(row.name.clone())
		};
		match self.hook_tx.send(command) {
			Ok(()) => {
				row.pending = true;
				row.error = None;
			}
			Err(err) => row.error = Some(err.to_string().into()),
		}
		true
	}
}

// region:    --- Support

/// Intake helpers
impl AgentState {
	/// Formats the event only when the feeds will show it.
	fn push_feed(&mut self, event: &CerberusEvent) -> bool {
		let line = if self.paused {
			String::new()
		} else {
			string_from_event(event)
		};
		self.push_feed_line(feed_kind(event), &line)
	}

	/// Counts the event and, unless paused, adds its line to the feed.
	fn push_feed_line(&mut self, kind: FeedKind, line: &str) -> bool {
		let seq = self.next_seq;
		self.next_seq += 1;
		if self.paused {
			self.skipped += 1;
			return true;
		}

		let (tag, text) = split_tag(line);
		let row = FeedRow {
			seq,
			tag: SharedString::from(tag.to_string()),
			text: SharedString::from(text.to_string()),
		};
		let feed = match kind {
			FeedKind::General => &mut self.general,
			FeedKind::Network => &mut self.network,
		};
		push_capped(feed, row, FEED_CAP);
		true
	}

	fn push_detection(&mut self, matched: EvaluatedEvent) -> bool {
		self.severity_counts[matched.severity.index()] += 1;
		self.last_detection = Some(matched.rule_id.clone());

		self.detections
			.entry(matched.rule_id.clone())
			.and_modify(|detection| {
				detection.count += 1;
				detection.severity = matched.severity;
				detection.rule_hash = matched.rule_hash.clone();
				detection.meta = matched.event_meta.clone();
			})
			.or_insert(Detection {
				rule_id: matched.rule_id,
				rule_hash: matched.rule_hash,
				severity: matched.severity,
				count: 1,
				meta: matched.event_meta,
			});
		true
	}

	fn push_correlation(&mut self, event: CorrelationEvent) -> bool {
		let (root, seq, completed) = match &event {
			CorrelationEvent::Step {
				root_rule_id, seq_id, ..
			} => (root_rule_id.clone(), seq_id.clone(), false),
			CorrelationEvent::Completed {
				root_rule_id, seq_id, ..
			} => (root_rule_id.clone(), seq_id.clone(), true),
		};

		let index = match self.seq_index.get(&(root.clone(), seq.clone())) {
			Some(index) => *index,
			None => {
				self.sequences.push(SeqGroup {
					root_rule_id: root.clone(),
					seq_id: seq.clone(),
					events: VecDeque::new(),
					completed: 0,
				});
				let index = self.sequences.len() - 1;
				self.seq_index.insert((root, seq), index);
				index
			}
		};

		let Some(group) = self.sequences.get_mut(index) else {
			return false;
		};
		if completed {
			group.completed += 1;
		}
		push_capped(&mut group.events, event, SEQ_EVENTS_CAP);
		true
	}

	fn push_response(
		&mut self,
		rule_id: Arc<str>,
		actions: &[ResolvedAction],
		time: OffsetDateTime,
		success: bool,
	) -> bool {
		if success {
			self.responses_ok += 1;
		} else {
			self.responses_failed += 1;
		}
		let row = ResponseRow {
			rule_id,
			time: format_time(time).into(),
			summary: summarize_actions(actions).into(),
			success,
		};
		push_capped(&mut self.responses, row, RESPONSES_CAP);
		true
	}

	fn set_hook(&mut self, hook: &str, enabled: bool) -> bool {
		let Some(row) = self.hook_index.get(hook).and_then(|index| self.hooks.get_mut(*index)) else {
			return false;
		};
		row.enabled = enabled;
		row.pending = false;
		row.error = None;
		true
	}

	fn fail_hook(&mut self, hook: &str, error: String) -> bool {
		let Some(row) = self.hook_index.get(hook).and_then(|index| self.hooks.get_mut(*index)) else {
			return false;
		};
		row.pending = false;
		row.error = Some(error.into());
		true
	}
}

/// Network events go to the Network feed, the rest to Events (as in the TUI).
fn feed_kind(event: &CerberusEvent) -> FeedKind {
	match event {
		CerberusEvent::InetSock(_) | CerberusEvent::Socket(_) => FeedKind::Network,
		_ => FeedKind::General,
	}
}

/// Splits `[TAG] rest` into `("TAG", "rest")`. A line without a tag comes
/// back whole, with an empty tag.
fn split_tag(line: &str) -> (&str, &str) {
	line.strip_prefix('[')
		.and_then(|rest| rest.split_once(']'))
		.map(|(tag, rest)| (tag, rest.trim_start()))
		.unwrap_or(("", line))
}

fn push_capped<T>(list: &mut VecDeque<T>, item: T, cap: usize) {
	if list.len() >= cap {
		list.pop_front();
	}
	list.push_back(item);
}

fn format_time(time: OffsetDateTime) -> String {
	time.format(format_description!("[hour]:[minute]:[second]"))
		.unwrap_or_else(|_| "--:--:--".to_string())
}

fn summarize_actions(actions: &[ResolvedAction]) -> String {
	if actions.is_empty() {
		return "no action".to_string();
	}
	actions
		.iter()
		.map(|action| match action {
			ResolvedAction::KillProcess { pid } => format!("kill pid {pid}"),
			ResolvedAction::BlockIp { ip } => format!("block {ip}"),
			ResolvedAction::DenyExec { path_key } => {
				let end = path_key.iter().position(|b| *b == 0).unwrap_or(path_key.len());
				format!("deny exec {}", String::from_utf8_lossy(&path_key[..end]))
			}
		})
		.collect::<Vec<_>>()
		.join(", ")
}

// endregion: --- Support

// region:    --- Tests

#[cfg(test)]
mod tests {
	type Result<T> = core::result::Result<T, Box<dyn std::error::Error>>; // For tests.

	use super::*;
	use lib_event::unbound::{Rx, new_channel_unbounded_async};

	// -- Setup & Fixtures

	fn fx_state() -> (AgentState, Rx<HookCommand>) {
		let (hook_tx, hook_rx) = new_channel_unbounded_async::<HookCommand>("test_hooks");
		let hooks = vec![
			HookView {
				name: "lsm_bprm".into(),
				state: HookState::Enabled,
			},
			HookView {
				name: "kprobe_mod".into(),
				state: HookState::Disabled,
			},
		];
		let rules: Arc<[Arc<str>]> = vec![Arc::from("r_exec"), Arc::from("r_mod"), Arc::from("r_idle")].into();
		(AgentState::new(hooks, rules, hook_tx), hook_rx)
	}

	fn fx_match(rule: &str, severity: Severity) -> AppEvent {
		AppEvent::Engine(EngineEvent::Matched(EvaluatedEvent {
			rule_id: rule.into(),
			rule_hash: "h".into(),
			severity,
			event_meta: EventMeta {
				uid: 0,
				pid: 7,
				comm: "nc".into(),
			},
		}))
	}

	#[test]
	fn test_agent_state_split_tag_simple() -> Result<()> {
		// -- Exec & Check
		assert_eq!(split_tag("[BPRM] UID:1 | x"), ("BPRM", "UID:1 | x"));
		assert_eq!(split_tag("no tag"), ("", "no tag"));
		assert_eq!(split_tag("[open"), ("", "[open"));

		Ok(())
	}

	#[test]
	fn test_agent_state_push_feed_line_caps() -> Result<()> {
		// -- Setup & Fixtures
		let (mut state, _rx) = fx_state();

		// -- Exec
		for _ in 0..FEED_CAP + 5 {
			state.push_feed_line(FeedKind::General, "[BPRM_CHECK] UID:1000 | PID:42");
		}
		state.push_feed_line(FeedKind::Network, "[INET_SOCK] UID:0 | 10.0.0.1:443");

		// -- Check
		let general = state.feed(FeedKind::General);
		assert_eq!(general.len(), FEED_CAP);
		assert_eq!(general.front().map(|row| row.seq), Some(6));
		assert_eq!(
			general.back().map(|row| row.tag.to_string()),
			Some("BPRM_CHECK".to_string())
		);
		assert_eq!(
			general.back().map(|row| row.text.to_string()),
			Some("UID:1000 | PID:42".to_string())
		);
		assert_eq!(state.feed(FeedKind::Network).len(), 1);
		assert_eq!(state.total_events(), FEED_CAP as u64 + 6);

		Ok(())
	}

	#[test]
	fn test_agent_state_push_feed_line_paused_skips() -> Result<()> {
		// -- Setup & Fixtures
		let (mut state, _rx) = fx_state();
		state.set_paused(true);

		// -- Exec
		state.push_feed_line(FeedKind::General, "[GENERIC] x");

		// -- Check
		assert!(state.feed(FeedKind::General).is_empty());
		assert_eq!(state.skipped(), 1);
		assert_eq!(state.total_events(), 1);

		Ok(())
	}

	#[test]
	fn test_agent_state_apply_detections_sorted() -> Result<()> {
		// -- Setup & Fixtures
		let (mut state, _rx) = fx_state();

		// -- Exec
		state.apply(fx_match("r_exec", Severity::Low));
		state.apply(fx_match("r_exec", Severity::Low));
		state.apply(fx_match("r_mod", Severity::Critical));

		// -- Check
		let sorted: Vec<&str> = state.detections_sorted().iter().map(|d| &*d.rule_id).collect();
		assert_eq!(sorted, vec!["r_mod", "r_exec"]);
		assert_eq!(state.detection("r_exec").map(|d| d.count), Some(2));
		assert_eq!(state.severity_count(Severity::Low), 2);
		assert_eq!(state.total_detections(), 3);
		assert_eq!(state.last_detection().map(|d| &*d.rule_id), Some("r_mod"));
		let idle: Vec<&str> = state.idle_rules().iter().map(|r| &***r).collect();
		assert_eq!(idle, vec!["r_idle"]);

		Ok(())
	}

	#[test]
	fn test_agent_state_apply_correlation_groups() -> Result<()> {
		// -- Setup & Fixtures
		let (mut state, _rx) = fx_state();
		let step = |root: &str| {
			AppEvent::Engine(EngineEvent::Correlation(CorrelationEvent::Step {
				root_rule_id: root.into(),
				seq_id: "s1".into(),
				seq_instance_id: 1,
				step_idx: 0,
				matched_rule_id: "r_exec".into(),
			}))
		};

		// -- Exec
		state.apply(step("root_a"));
		state.apply(step("root_a"));
		state.apply(step("root_b"));

		// -- Check
		assert_eq!(state.sequences().len(), 2);
		assert_eq!(state.sequences().first().map(|g| g.events.len()), Some(2));
		assert_eq!(state.sequences_completed(), 0);

		Ok(())
	}

	#[test]
	fn test_agent_state_hook_toggle_round_trip() -> Result<()> {
		// -- Setup & Fixtures
		let (mut state, hook_rx) = fx_state();
		let index = state
			.hooks()
			.iter()
			.position(|hook| &*hook.name == "kprobe_mod")
			.ok_or("hook missing")?;

		// -- Exec
		let first = state.request_hook_toggle(index);
		let again = state.request_hook_toggle(index);
		let sent = hook_rx.try_recv()?;
		state.apply(AppEvent::HookEnabled {
			hook: "kprobe_mod".into(),
		});

		// -- Check
		assert!(first);
		assert!(!again, "a pending hook ignores a second click");
		assert!(matches!(sent, Some(HookCommand::Enable(name)) if &*name == "kprobe_mod"));
		let row = state.hooks().get(index).ok_or("row missing")?;
		assert!(row.enabled && !row.pending);
		assert_eq!(state.hooks_enabled(), 2);

		Ok(())
	}

	#[test]
	fn test_agent_state_apply_response_summary() -> Result<()> {
		// -- Setup & Fixtures
		let (mut state, _rx) = fx_state();
		let mut path_key = [0u8; 128];
		path_key[..4].copy_from_slice(b"/tmp");

		// -- Exec
		state.apply(AppEvent::ResponseExecuted {
			rule_id: "r_exec".into(),
			actions: Arc::new([ResolvedAction::KillProcess { pid: 9 }, ResolvedAction::DenyExec { path_key }]),
			time: OffsetDateTime::UNIX_EPOCH,
			success: false,
		});

		// -- Check
		let row = state.responses().next().ok_or("no response")?;
		assert_eq!(&*row.summary, "kill pid 9, deny exec /tmp");
		assert_eq!(&*row.time, "00:00:00");
		assert_eq!(state.responses_failed(), 1);

		Ok(())
	}
}

// endregion: --- Tests
