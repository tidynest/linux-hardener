//! The application's own glyphs: the brand mark and the row disclosure.
//!
//! Inline SVG in the markup, so there is no icon font and nothing for the CSP
//! to allow. Both are decorative, `aria-hidden`, and sized by the caller's
//! class. Status glyphs live in `status_icons`.

use leptos::prelude::*;

/// The brand mark: the print a Vickers hardness tester leaves in steel, a
/// square-based diamond with both diagonals showing.
#[component]
pub fn IconMark(#[prop(into)] class: String) -> impl IntoView {
    view! {
        <svg class=class viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
            <path fill-rule="evenodd" d="M0 0h24v24H0zM12 3L3 12l9 9 9-9z"/>
            <path d="M11.25 5h1.5v14h-1.5zM5 11.25h14v1.5H5z"/>
        </svg>
    }
}

/// Points right on a closed row; the stylesheet turns it on an open one.
#[component]
pub fn IconChevron(#[prop(into)] class: String) -> impl IntoView {
    view! {
        <svg
            class=class
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="3"
            aria-hidden="true"
        >
            <path d="M9 5l7 7-7 7"/>
        </svg>
    }
}
