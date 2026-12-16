use crate::ui::component::ClickHandler;
use crate::ui::global::ThemeState;
use crate::ui::support::carbon;
use gpui::prelude::FluentBuilder;
use gpui::{
	App, ClickEvent, ElementId, InteractiveElement, IntoElement, ParentElement, RenderOnce, SharedString,
	StatefulInteractiveElement, Styled, Window, div, rems, transparent_black,
};

/// Carbon button kinds: <https://carbondesignsystem.com/components/button/usage/>.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ButtonKind {
	/// Accent fill: the main action of a screen.
	#[default]
	Primary,
	/// Gray fill: secondary actions.
	Secondary,
	/// Text only: low-emphasis actions, toolbars.
	Ghost,
}

/// A square-cornered Carbon button, 2rem tall (Carbon "small").
#[derive(IntoElement)]
pub struct Button {
	id: ElementId,
	label: SharedString,
	kind: ButtonKind,
	selected: bool,
	on_click: Option<ClickHandler>,
}

/// Constructor
impl Button {
	pub fn new(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Self {
		Self {
			id: id.into(),
			label: label.into(),
			kind: ButtonKind::default(),
			selected: false,
			on_click: None,
		}
	}
}

/// Builders
impl Button {
	pub fn kind(mut self, kind: ButtonKind) -> Self {
		self.kind = kind;
		self
	}

	/// Shows a ghost button as switched on (e.g. "Follow").
	pub fn selected(mut self, selected: bool) -> Self {
		self.selected = selected;
		self
	}

	pub fn on_click(mut self, handler: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static) -> Self {
		self.on_click = Some(Box::new(handler));
		self
	}
}

/// Rendering
impl RenderOnce for Button {
	fn render(self, _win: &mut Window, app: &mut App) -> impl IntoElement {
		let accent = app.global::<ThemeState>().accent();
		let (bg, hover, fg) = match self.kind {
			ButtonKind::Primary => (accent.interactive(), accent.strong(), carbon::text_on_color()),
			ButtonKind::Secondary => (
				carbon::button_secondary(),
				carbon::button_secondary_hover(),
				carbon::text_on_color(),
			),
			ButtonKind::Ghost if self.selected => (carbon::layer_02(), carbon::layer_hover(), accent.highlight()),
			ButtonKind::Ghost => (transparent_black(), carbon::layer_hover(), accent.highlight()),
		};

		div()
			// -- Identity
			.id(self.id)
			// -- Layout
			.h(rems(2.))
			.px(rems(1.))
			.flex_none()
			.flex()
			.items_center()
			// -- Style
			.bg(bg)
			.text_color(fg)
			.text_size(rems(0.875))
			.cursor_pointer()
			// -- Content
			.child(self.label)
			// -- Behavior
			.hover(move |style| style.bg(hover))
			.when_some(self.on_click, |this, handler| this.on_click(handler))
	}
}
