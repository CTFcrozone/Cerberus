use crate::ui::component::ClickHandler;
use crate::ui::support::carbon;
use gpui::prelude::FluentBuilder;
use gpui::{
	App, ClickEvent, ElementId, InteractiveElement, IntoElement, ParentElement, RenderOnce, StatefulInteractiveElement,
	Styled, Window, div, rems,
};

/// A small Carbon toggle (2rem x 1rem): green when on, gray when off, dimmed
/// while a change is on its way.
#[derive(IntoElement)]
pub struct Toggle {
	id: ElementId,
	on: bool,
	busy: bool,
	on_click: Option<ClickHandler>,
}

/// Constructor
impl Toggle {
	pub fn new(id: impl Into<ElementId>, on: bool) -> Self {
		Self {
			id: id.into(),
			on,
			busy: false,
			on_click: None,
		}
	}
}

/// Builders
impl Toggle {
	pub fn busy(mut self, busy: bool) -> Self {
		self.busy = busy;
		self
	}

	pub fn on_click(mut self, handler: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static) -> Self {
		self.on_click = Some(Box::new(handler));
		self
	}
}

/// Rendering
impl RenderOnce for Toggle {
	fn render(self, _win: &mut Window, _app: &mut App) -> impl IntoElement {
		let track = if self.on {
			carbon::support_success()
		} else {
			carbon::border_strong()
		};

		div()
			// -- Identity
			.id(self.id)
			// -- Layout
			.flex_none()
			.w(rems(2.))
			.h(rems(1.))
			.px(rems(0.1875))
			.flex()
			.items_center()
			.when(self.on, |this| this.justify_end())
			// -- Style
			.rounded_full()
			.bg(track)
			.cursor_pointer()
			.when(self.busy, |this| this.opacity(0.5))
			// -- Content
			.child(
				div()
					// -- Layout
					.size(rems(0.625))
					// -- Style
					.rounded_full()
					.bg(carbon::text_on_color()),
			)
			// -- Behavior
			.when_some(self.on_click, |this, handler| this.on_click(handler))
	}
}
