//! Theme picker: a WAI-ARIA radiogroup of plates, one per
//! `utils::theme::THEMES` entry, each a miniature of the dashboard. A plate
//! sets its own `data-theme`, so the miniature is drawn in that theme's real
//! tokens (the theme CSS blocks match any `[data-theme]` element, not only
//! `:root`) and cannot drift from what choosing it gives. Selecting a plate
//! writes the shared `AppState.theme` signal; the apply/persist `Effect` in
//! `App` does the rest. The keyboard model mirrors `segmented_control.rs`.

use crate::state::AppState;
use crate::utils::theme::THEMES;
use leptos::prelude::*;
use wasm_bindgen::JsCast;

/// The state each of the nine small plates shows, chosen so that every theme
/// displays its whole scale. The classes are the dashboard's own.
const MINI_AREAS: [&str; 9] = [
    "area-critical",
    "area-critical",
    "area-high",
    "area-medium",
    "area-good",
    "area-unscanned",
    "area-high",
    "area-good",
    "area-unscanned",
];

/// Focuses a plate by its known element id, avoiding a race with the
/// aria-checked re-render (same trick as `SegmentedControl`).
fn focus_swatch(id: &str) {
    if let Some(el) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.get_element_by_id(&format!("theme-swatch-{id}")))
        .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok())
    {
        let _ = el.focus();
    }
}

/// Grid of theme plates. Reads and writes `AppState.theme`.
#[component]
pub fn ThemePicker() -> impl IntoView {
    let app_state = expect_context::<AppState>();

    // Arrow/Home/End move focus AND selection (Space/Enter are native button
    // clicks, so only directional movement needs a handler).
    let on_keydown = move |ev: web_sys::KeyboardEvent| {
        let count = THEMES.len();
        let current = THEMES
            .iter()
            .position(|(id, _)| *id == app_state.theme.get_untracked())
            .unwrap_or(0);
        let next = match ev.key().as_str() {
            "ArrowRight" | "ArrowDown" => Some((current + 1) % count),
            "ArrowLeft" | "ArrowUp" => Some(current.checked_sub(1).unwrap_or(count - 1)),
            "Home" => Some(0),
            "End" => Some(count - 1),
            _ => None,
        };
        if let Some(idx) = next {
            ev.prevent_default();
            let (id, _) = THEMES[idx];
            app_state.theme.set(id.to_string());
            focus_swatch(id);
        }
    };

    view! {
        <div
            class="theme-grid"
            role="radiogroup"
            aria-label="Colour theme"
            on:keydown=on_keydown
        >
            {THEMES
                .iter()
                .map(|(id, name)| {
                    let id = *id;
                    let name = *name;
                    let is_active = move || app_state.theme.get() == id;
                    view! {
                        <button
                            type="button"
                            id=format!("theme-swatch-{id}")
                            class="theme-swatch"
                            class:is-active=is_active
                            data-theme=id
                            role="radio"
                            aria-checked=move || is_active().to_string()
                            aria-label=name
                            tabindex=move || if is_active() { "0" } else { "-1" }
                            on:click=move |_| app_state.theme.set(id.to_string())
                        >
                            <span class="theme-mini" aria-hidden="true">
                                <span class="theme-mini-head">
                                    <i class="theme-mini-mark"></i>
                                    <i class="theme-mini-page"></i>
                                    <i></i>
                                    <i></i>
                                    <i></i>
                                </span>
                                <span class="theme-mini-hero">
                                    <span class="theme-mini-score">"73"</span>
                                    <i class="theme-mini-ruler"></i>
                                </span>
                                <span class="theme-mini-areas">
                                    {MINI_AREAS
                                        .iter()
                                        .map(|area| view! { <i class=*area></i> })
                                        .collect_view()}
                                </span>
                                <span class="theme-mini-text">
                                    <i></i>
                                    <i></i>
                                </span>
                            </span>
                            <span class="theme-swatch-caption">
                                <span class="theme-swatch-name">{name}</span>
                                <span class="theme-swatch-chosen" aria-hidden="true">"In use"</span>
                            </span>
                        </button>
                    }
                })
                .collect::<Vec<_>>()}
        </div>
    }
}
