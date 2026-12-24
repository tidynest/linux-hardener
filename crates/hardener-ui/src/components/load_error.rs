//! What a list shows when it could not be read: The reason and a way to try
//! again. An empty state in its place would claim there is nothing to show.

use leptos::prelude::*;

#[component]
pub fn LoadError(
    /// What could not be loaded, as a full sentence without its full stop.
    title: &'static str,
    /// The reason the backend gave.
    reason: String,
    #[prop(into)] on_retry: Callback<()>,
) -> impl IntoView {
    view! {
        <div class="empty-state" role="alert">
            <p class="empty-state-title">{title}</p>
            <p class="empty-state-hint">{reason}</p>
            <button class="btn btn-secondary empty-state-action" on:click=move |_| on_retry.run(())>
                "Try again"
            </button>
        </div>
    }
}
