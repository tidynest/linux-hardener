//! Ad-hoc host input: add `user@host[:port]` targets not saved in the
//! inventory. Used by the Fleet Apply page.

use crate::components::form_helpers::input_value;
use crate::utils::{adhoc_canonical, adhoc_target_error};
use hardener_types::remote::RemoteHostProfile;
use leptos::prelude::*;

/// Text input + removable chips for ad-hoc SSH targets. `on_change` fires on
/// every add/remove so callers can invalidate stale state (e.g. the Fleet
/// Apply dry-run gate).
#[component]
pub fn AdhocHostInput(
    adhoc: RwSignal<Vec<String>>,
    /// Saved hosts, so a target that is already one of them is refused.
    #[prop(into)]
    saved: Signal<Vec<RemoteHostProfile>>,
    #[prop(optional)] on_change: Option<Callback<()>>,
) -> impl IntoView {
    let draft = RwSignal::new(String::new());
    let input_error = RwSignal::new(None::<String>);

    let notify = move || {
        if let Some(cb) = on_change {
            cb.run(());
        }
    };

    let add = move || {
        let raw = draft.get().trim().to_string();
        match adhoc_target_error(&raw, &adhoc.get(), &saved.get()) {
            Some(e) => input_error.set(Some(e)),
            None => {
                // Store the canonical user@host:port form: it is the batch
                // history key, so display name and persisted key agree.
                adhoc.update(|v| v.push(adhoc_canonical(&raw)));
                draft.set(String::new());
                input_error.set(None);
                notify();
            }
        }
    };
    let remove = move |target: String| {
        adhoc.update(|v| v.retain(|t| t != &target));
        notify();
    };

    view! {
        <fieldset class="fleet-host-select">
            <legend>"Ad-hoc hosts (not saved)"</legend>
            <div class="fleet-adhoc-row">
                <input
                    type="text"
                    placeholder="user@host[:port]"
                    aria-label="Ad-hoc SSH target"
                    prop:value=draft
                    on:input=move |ev| draft.set(input_value(&ev))
                    on:keydown=move |ev| {
                        if ev.key() == "Enter" {
                            ev.prevent_default();
                            add();
                        }
                    }
                />
                <button
                    type="button"
                    class="btn btn-secondary"
                    on:click=move |_| add()
                    disabled=move || draft.get().trim().is_empty()
                >
                    "Add"
                </button>
            </div>
            <Show when=move || input_error.get().is_some()>
                <p class="error-banner" role="alert">{move || input_error.get().unwrap_or_default()}</p>
            </Show>
            {move || {
                adhoc
                    .get()
                    .into_iter()
                    .map(|target| {
                        let label = target.clone();
                        let on_remove = move |_| remove(target.clone());
                        view! {
                            <span class="fleet-host-option">
                                {label.clone()}
                                <button
                                    type="button"
                                    class="btn btn-secondary"
                                    aria-label=format!("Remove {label}")
                                    on:click=on_remove
                                >
                                    "\u{00d7}"
                                </button>
                            </span>
                        }
                    })
                    .collect_view()
            }}
        </fieldset>
    }
}
