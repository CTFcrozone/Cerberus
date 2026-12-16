// region:    --- Modules

mod detections_view;
mod feed_view;
mod header_view;
mod nav_view;
mod overview_view;
mod root_view;
mod sequences_view;
mod settings_view;

// Note: For now, flatten most views
pub use detections_view::*;
pub use feed_view::*;
pub use header_view::*;
pub use nav_view::*;
pub use overview_view::*;
pub use root_view::*;
pub use sequences_view::*;
pub use settings_view::*;

// endregion: --- Modules
