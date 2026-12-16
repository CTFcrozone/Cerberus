//! IBM Carbon colors, Gray 100 (dark) theme:
//! <https://carbondesignsystem.com/elements/color/tokens/>. Written in OKLCH,
//! converted from Carbon's hex values (in each comment).

#![allow(dead_code)] // The whole palette; views take what they need.

use crate::ui::support::color::oklch;
use gpui::Hsla;

// region:    --- Layers and Text

/// `$background`, gray 100 (#161616).
pub fn background() -> Hsla {
	oklch(0.200, 0., 0.)
}

/// `$layer-01`, gray 90 (#262626).
pub fn layer_01() -> Hsla {
	oklch(0.269, 0., 0.)
}

/// `$layer-02`, gray 80 (#393939).
pub fn layer_02() -> Hsla {
	oklch(0.345, 0., 0.)
}

/// `$layer-hover-01` (#333333): a row or ghost button under the pointer.
pub fn layer_hover() -> Hsla {
	oklch(0.321, 0., 0.)
}

/// `$border-subtle`, gray 80 (#393939).
pub fn border_subtle() -> Hsla {
	oklch(0.345, 0., 0.)
}

/// `$border-strong`, gray 60 (#6f6f6f).
pub fn border_strong() -> Hsla {
	oklch(0.542, 0., 0.)
}

/// `$text-primary`, gray 10 (#f4f4f4).
pub fn text_primary() -> Hsla {
	oklch(0.967, 0., 0.)
}

/// `$text-secondary`, gray 30 (#c6c6c6).
pub fn text_secondary() -> Hsla {
	oklch(0.827, 0., 0.)
}

/// `$text-placeholder`, gray 50 (#8d8d8d).
pub fn text_placeholder() -> Hsla {
	oklch(0.643, 0., 0.)
}

/// `$text-on-color`, white (#ffffff): text on accent or status fills.
pub fn text_on_color() -> Hsla {
	oklch(1.0, 0., 0.)
}

// endregion: --- Layers and Text

// region:    --- Buttons

/// `$button-secondary`, gray 60 (#6f6f6f).
pub fn button_secondary() -> Hsla {
	oklch(0.542, 0., 0.)
}

/// `$button-secondary-hover` (#606060).
pub fn button_secondary_hover() -> Hsla {
	oklch(0.489, 0., 0.)
}

// endregion: --- Buttons

// region:    --- Support (status)

/// `$support-error`, red 50 (#fa4d56).
pub fn support_error() -> Hsla {
	oklch(0.666, 0.209, 22.1)
}

/// `$support-warning`, yellow 30 (#f1c21b).
pub fn support_warning() -> Hsla {
	oklch(0.832, 0.166, 90.4)
}

/// `$support-success`, green 40 (#42be65).
pub fn support_success() -> Hsla {
	oklch(0.712, 0.168, 149.3)
}

/// `$support-info`, blue 50 (#4589ff).
pub fn support_info() -> Hsla {
	oklch(0.647, 0.189, 260.6)
}

// endregion: --- Support (status)

// region:    --- Extra hues (severity scale)

/// Orange 40 (#ff832b).
pub fn orange_40() -> Hsla {
	oklch(0.738, 0.177, 50.6)
}

/// Teal 40 (#08bdba).
pub fn teal_40() -> Hsla {
	oklch(0.722, 0.123, 192.7)
}

/// Blue 40 (#78a9ff).
pub fn blue_40() -> Hsla {
	oklch(0.736, 0.136, 261.1)
}

// endregion: --- Extra hues (severity scale)

// region:    --- Accent

/// The app's accent hue: Carbon blue or green.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Accent {
	#[default]
	Blue,
	Green,
}

/// Names
impl Accent {
	pub const ALL: [Accent; 2] = [Accent::Blue, Accent::Green];

	pub fn label(self) -> &'static str {
		match self {
			Self::Blue => "Blue",
			Self::Green => "Green",
		}
	}

	/// The Carbon token behind `interactive()`, for the settings screen.
	pub fn token(self) -> &'static str {
		match self {
			Self::Blue => "blue 60 · #0f62fe",
			Self::Green => "green 60 · #198038",
		}
	}
}

/// Accent steps
impl Accent {
	/// Step 60, the accent itself: primary buttons, the selected item
	/// (blue 60 is Carbon's `$interactive`). Blue #0f62fe, green #198038.
	pub fn interactive(self) -> Hsla {
		match self {
			Self::Blue => oklch(0.557, 0.243, 262.0),
			Self::Green => oklch(0.527, 0.141, 148.3),
		}
	}

	/// Step 70, for pressed and hovered accents. Blue #0043ce, green #0e6027.
	pub fn strong(self) -> Hsla {
		match self {
			Self::Blue => oklch(0.454, 0.221, 262.6),
			Self::Green => oklch(0.429, 0.117, 148.1),
		}
	}

	/// Step 40, accent text and links on dark layers (blue 40 is Carbon's
	/// `$link-primary` in Gray 100). Blue #78a9ff, green #42be65.
	pub fn highlight(self) -> Hsla {
		match self {
			Self::Blue => oklch(0.736, 0.136, 261.1),
			Self::Green => oklch(0.712, 0.168, 149.3),
		}
	}
}

// endregion: --- Accent
