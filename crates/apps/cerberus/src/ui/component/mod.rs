//! Small Carbon building blocks shared by the views. Each is a `RenderOnce`
//! element: built in a parent's `render`, drawn once, no state of its own.

// region:    --- Modules

mod button;
mod panel;
mod stat_tile;
mod tag;
mod toggle;

pub use button::*;
pub use panel::*;
pub use stat_tile::*;
pub use tag::*;
pub use toggle::*;

/// What a clickable component calls. Pass `cx.listener(...)` from a view to
/// reach the view, or a plain closure for app-wide changes.
pub type ClickHandler = Box<dyn Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static>;

// endregion: --- Modules
