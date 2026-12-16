use crate::ui::support::carbon;
use gpui::prelude::FluentBuilder;
use gpui::{
	AnyElement, App, Div, ElementId, FontWeight, InteractiveElement, IntoElement, ParentElement, RenderOnce,
	SharedString, StatefulInteractiveElement, StyleRefinement, Styled, Window, div, px, rems,
};

/// A Carbon tile with a title row and a scrolling body. Size it like a div
/// (`.flex_1()`, `.h(...)`): it implements `Styled` through its base div.
#[derive(IntoElement)]
pub struct Panel {
	base: Div,
	title: SharedString,
	meta: Option<SharedString>,
	children: Vec<AnyElement>,
}

/// Constructor
impl Panel {
	pub fn new(title: impl Into<SharedString>) -> Self {
		Self {
			base: div(),
			title: title.into(),
			meta: None,
			children: Vec::new(),
		}
	}
}

/// Builders
impl Panel {
	/// Small gray text at the right of the title row (a count, a hint).
	pub fn meta(mut self, meta: impl Into<SharedString>) -> Self {
		self.meta = Some(meta.into());
		self
	}
}

impl ParentElement for Panel {
	fn extend(&mut self, elements: impl IntoIterator<Item = AnyElement>) {
		self.children.extend(elements);
	}
}

impl Styled for Panel {
	fn style(&mut self) -> &mut StyleRefinement {
		self.base.style()
	}
}

/// Rendering
impl RenderOnce for Panel {
	fn render(self, _win: &mut Window, _app: &mut App) -> impl IntoElement {
		let body_id = ElementId::Name(format!("panel-{}", self.title).into());

		self.base
			// -- Layout
			.min_w(px(0.))
			.min_h(px(0.))
			.flex()
			.flex_col()
			// -- Style
			.bg(carbon::layer_01())
			// -- Content
			.child(
				div()
					// -- Layout
					.flex_none()
					.h(rems(2.75))
					.px(rems(1.))
					.flex()
					.items_center()
					.justify_between()
					// -- Content
					.child(
						div()
							// -- Style
							.font_weight(FontWeight::SEMIBOLD)
							.text_size(rems(0.875))
							// -- Content
							.child(self.title),
					)
					.when_some(self.meta, |this, meta| {
						this.child(
							div()
								// -- Style
								.text_size(rems(0.75))
								.text_color(carbon::text_placeholder())
								// -- Content
								.child(meta),
						)
					}),
			)
			.child(
				div()
					// -- Identity
					.id(body_id)
					// -- Layout
					.flex_1()
					.min_h(px(0.))
					.px(rems(1.))
					.pb(rems(1.))
					.flex()
					.flex_col()
					// -- Content
					.children(self.children)
					// -- Behavior
					.overflow_y_scroll(),
			)
	}
}
