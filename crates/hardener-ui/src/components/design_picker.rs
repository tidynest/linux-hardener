//! Design picker: a radiogroup with one plate per [`Design`], each with a
//! small drawing of it. Choosing one writes `AppState.design`, and the
//! `Effect` in `App` applies and stores it. The keyboard works as it does in
//! the theme picker below it.

use super::form_helpers::{focus_by_id, radio_step};
use crate::designs;
use crate::state::AppState;
use crate::utils::design::Design;
use leptos::prelude::*;

#[component]
pub fn DesignPicker() -> impl IntoView {
    let app_state = expect_context::<AppState>();

    let on_keydown = move |ev: web_sys::KeyboardEvent| {
        let current = Design::ALL
            .iter()
            .position(|design| *design == app_state.design.get_untracked())
            .unwrap_or(0);
        if let Some(idx) = radio_step(&ev.key(), current, Design::ALL.len()) {
            ev.prevent_default();
            app_state.design.set(Design::ALL[idx]);
            focus_by_id(&format!("design-plate-{}", Design::ALL[idx].id()));
        }
    };

    view! {
        <div class="design-grid" role="radiogroup" aria-label="Design" on:keydown=on_keydown>
            {Design::ALL
                .iter()
                .map(|&design| {
                    let is_active = move || app_state.design.get() == design;
                    let summary_id = format!("design-summary-{}", design.id());
                    view! {
                        <button
                            type="button"
                            id=format!("design-plate-{}", design.id())
                            class="design-plate"
                            class:is-active=is_active
                            role="radio"
                            aria-checked=move || is_active().to_string()
                            aria-label=design.name()
                            aria-describedby=summary_id.clone()
                            tabindex=move || if is_active() { "0" } else { "-1" }
                            on:click=move |_| app_state.design.set(design)
                        >
                            <span class="design-mini" aria-hidden="true">{designs::mini(design)}</span>
                            <span class="design-caption">
                                <span class="design-name">{design.name()}</span>
                                <span class="design-chosen" aria-hidden="true">"In use"</span>
                                <span class="design-summary" id=summary_id.clone()>{design.summary()}</span>
                            </span>
                        </button>
                    }
                })
                .collect::<Vec<_>>()}
        </div>
    }
}
