use crate::ui::support::carbon;
use gpui::Hsla;
use lib_rules::Severity;

/// One Carbon hue per severity, hottest first: red, orange, yellow, green,
/// teal, blue (the same order the TUI used).
pub fn severity_color(severity: Severity) -> Hsla {
	match severity {
		Severity::Critical => carbon::support_error(),
		Severity::High => carbon::orange_40(),
		Severity::Medium => carbon::support_warning(),
		Severity::Low => carbon::support_success(),
		Severity::VeryLow => carbon::teal_40(),
		Severity::Info => carbon::blue_40(),
	}
}
