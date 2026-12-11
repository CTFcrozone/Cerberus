use crate::{Error, Result};
use gpui::App;
use std::borrow::Cow;

pub const PLEX_SANS: &str = "IBM Plex Sans";
pub const PLEX_MONO: &str = "IBM Plex Mono";

/// A font file from `assets/fonts`, built into the binary.
macro_rules! font_file {
	($name:literal) => {
		Cow::Borrowed(&include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/fonts/", $name))[..])
	};
}

/// Registers IBM Plex Sans (300 to 700) and IBM Plex Mono (400 to 600) with
/// GPUI's text system. The fonts are under the SIL Open Font License
/// (`assets/fonts/OFL.txt`).
pub fn load_ibm_plex(app: &App) -> Result<()> {
	let fonts = vec![
		font_file!("IBMPlexSans-Light.ttf"),
		font_file!("IBMPlexSans-Regular.ttf"),
		font_file!("IBMPlexSans-Medium.ttf"),
		font_file!("IBMPlexSans-SemiBold.ttf"),
		font_file!("IBMPlexSans-Bold.ttf"),
		font_file!("IBMPlexMono-Regular.ttf"),
		font_file!("IBMPlexMono-Medium.ttf"),
		font_file!("IBMPlexMono-SemiBold.ttf"),
	];
	app.text_system()
		.add_fonts(fonts)
		.map_err(|err| Error::Custom(format!("IBM Plex fonts: {err}")))
}
