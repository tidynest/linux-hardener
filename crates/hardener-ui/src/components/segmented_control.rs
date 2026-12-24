//! A WAI-ARIA radiogroup rendered as a segmented control: one button per
//! segment, roving tabindex, arrow/Home/End moving focus AND selection.
//! Extracted from `configure_section.rs` so the Fleet Apply mode control and
//! the Hardening protection-level control share one implementation. Segment
//! semantics (a "custom" special-case, when to disable) stay in the consumer's
//! `on_select`/`disabled`; this component only reports the chosen id.

use leptos::prelude::*;
use wasm_bindgen::JsCast;

/// `segments` is a slice of `(id, label)`. `selected` holds the active id;
/// `on_select` fires the chosen id on click or keyboard move; `disabled`
/// greys every segment out (defaults to never). `descriptions` gives each
/// segment one line under its label, in `segments` order, and turns the row
/// into large plates; leave it out for the plain row. The label alone stays
/// the accessible name, and the line is tied to it as a description.
#[component]
pub fn SegmentedControl(
    aria_label: &'static str,
    segments: &'static [(&'static str, &'static str)],
    #[prop(into)] selected: Signal<String>,
    #[prop(into)] on_select: Callback<String>,
    #[prop(optional, into)] disabled: Signal<bool>,
    #[prop(optional)] descriptions: &'static [&'static str],
) -> impl IntoView {
    // Arrow keys move focus + selection (Space/Enter are native button clicks,
    // so only directional movement needs a handler).
    let on_keydown = move |ev: web_sys::KeyboardEvent| {
        let count = segments.len();
        let current = segments
            .iter()
            .position(|(id, _)| *id == selected.get_untracked())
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
            let (id, _) = segments[idx];
            on_select.run(id.to_string());
            // Focus by known element id, avoiding a race with the
            // aria-checked re-render.
            if let Some(el) = web_sys::window()
                .and_then(|w| w.document())
                .and_then(|d| d.get_element_by_id(&format!("segment-{}", id)))
                .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok())
            {
                let _ = el.focus();
            }
        }
    };

    view! {
        <div
            class="segmented-control"
            class:segmented-control-described=!descriptions.is_empty()
            role="radiogroup"
            aria-label=aria_label
            on:keydown=on_keydown
        >
            {segments
                .iter()
                .enumerate()
                .map(|(i, (id, label))| {
                    let id = *id;
                    let label = *label;
                    let is_active = move || selected.get() == id;
                    let description = descriptions.get(i).copied();
                    let description_id = description.map(|_| format!("segment-{}-description", id));
                    view! {
                        <button
                            type="button"
                            id=format!("segment-{}", id)
                            role="radio"
                            aria-checked=move || is_active().to_string()
                            aria-label=description.map(|_| label)
                            aria-describedby=description_id.clone()
                            tabindex=move || if is_active() { "0" } else { "-1" }
                            disabled=move || disabled.get()
                            class="segment-btn"
                            class:is-active=is_active
                            on:click=move |_| on_select.run(id.to_string())
                        >
                            <span class="segment-label">{label}</span>
                            {description.map(|text| view! {
                                <span class="segment-description" id=description_id.clone()>{text}</span>
                            })}
                        </button>
                    }
                })
                .collect::<Vec<_>>()}
        </div>
    }
}
