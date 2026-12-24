//! Shared status/flag icon set (inline SVG).
//!
//! Small, dependency-free glyphs rendered directly in markup, drawn heavy and
//! with square ends to sit beside bold type. Path data is embedded via
//! `inner_html`; every value below is a compile-time string literal, never
//! user input, so the usual innerHTML/XSS caution does not apply here.
//!
//! This is the project's fixed status/flag vocabulary: one glyph plus one
//! colour always means the same thing everywhere it appears
//! (applied/Failed/Manual step/Skipped, and the `(i)` help affordance). Icons
//! are decorative - the adjoining text or the caller's `aria-label` carries
//! the meaning - so every glyph is `aria-hidden="true"`. Colour and size are
//! entirely the caller's call via the `class` prop (`currentColor`, no
//! width/height/fill in the markup).
//!
//! `IconCheck`, `IconX`, `IconWrench`, `IconMinus`, and `IconInfo` are all
//! called from views (see the review/drawer/done/partial slices and the
//! rollback modal). `#[allow(dead_code)]` per-item does not reliably
//! suppress dead-code warnings, because Leptos's `#[component]` macro
//! expands each icon into a function plus a separate Props struct that does
//! not inherit an outer attribute; a module-level allow covers both. The
//! comparison this used to draw, to `card.rs` allowing `dead_code` on
//! `CardVariant`, is gone: those variants were deleted for being unreachable,
//! which is the other answer to the same question and the right one whenever
//! the code is genuinely unused rather than awkward to annotate.
#![allow(dead_code)]

use leptos::prelude::*;

/// Declares one `#[component]` per icon, wrapping the shared `<svg>`
/// boilerplate so each glyph is just a name and its path data.
macro_rules! status_icon {
    ($(#[$doc:meta])* $name:ident, $paths:literal) => {
        $(#[$doc])*
        #[component]
        pub fn $name(#[prop(into)] class: String) -> impl IntoView {
            view! {
                <svg
                    class=class
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="3"
                    aria-hidden="true"
                    inner_html=$paths
                ></svg>
            }
        }
    };
}

status_icon!(
    /// Status "applied": a check mark. Pair with `--state-good`.
    IconCheck,
    r#"<path d="M5 12l5 5l10 -10"/>"#
);

status_icon!(
    /// Status "Failed": a cross. Pair with `--state-critical`.
    IconX,
    r#"<path d="M18 6l-12 12"/><path d="M6 6l12 12"/>"#
);

status_icon!(
    /// Status "Manual step": a wrench. Pair with `--state-medium`.
    IconWrench,
    r#"<path d="M7 10h3v-3l-3.5 -3.5a6 6 0 0 1 8 8l6 6a2 2 0 0 1 -3 3l-6 -6a6 6 0 0 1 -8 -8l3.5 3.5"/>"#
);

status_icon!(
    /// Status "Skipped": a minus. Pair with `--text-faint`.
    IconMinus,
    r#"<path d="M5 12l14 0"/>"#
);

status_icon!(
    /// Marks the number of issues in a row of the apply review.
    IconInfo,
    r#"<circle cx="12" cy="12" r="9"/><path d="M12 8.5h.01"/><path d="M11 12h1v4h1"/>"#
);
