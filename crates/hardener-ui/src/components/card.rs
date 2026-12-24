use leptos::prelude::*;

/// Heading level for card titles.
/// Note: All levels defined for semantic HTML flexibility.
#[derive(Default, Clone, Copy, PartialEq)]
#[allow(dead_code)]
pub enum HeadingLevel {
    H2,
    #[default]
    H3,
    H4,
}

/// A titled section. It draws nothing of its own: `card` and `card-title` are
/// names for the screens that hold one, and the caller's `class` places it.
#[component]
pub fn Card(
    /// Optional title displayed in card header.
    #[prop(into, optional)]
    title: Option<String>,
    /// Additional CSS classes to apply.
    #[prop(into, optional)]
    class: Option<String>,
    /// Heading level for the title: H2, H3 (default), or H4.
    #[prop(optional)]
    title_level: Option<HeadingLevel>,
    /// Card content.
    children: Children,
) -> impl IntoView {
    let title_level = title_level.unwrap_or_default();

    let combined_class = match class {
        Some(c) => format!("card {c}"),
        None => "card".to_string(),
    };

    let title_view = title.map(|t| match title_level {
        HeadingLevel::H2 => view! { <h2 class="card-title">{t}</h2>}.into_any(),
        HeadingLevel::H3 => view! { <h3 class="card-title">{t}</h3>}.into_any(),
        HeadingLevel::H4 => view! { <h4 class="card-title">{t}</h4>}.into_any(),
    });

    view! {
        <section class=combined_class>
            {title_view}
            {children()}
        </section>
    }
}
