//! Shared modal shell: backdrop, dismissal, focus, and dialog ARIA.
//!
//! Every modal in the application renders through this component so that
//! Escape and a backdrop click always dismiss, and so the focus handling
//! below is solved once rather than rediscovered per modal.
//!
//! Focus matters more than it looks: a `keydown` listener bound inside the
//! dialog subtree only fires when something inside that subtree holds focus,
//! because key events bubble from the focused element. Without focusing the
//! dialog on mount, Escape silently does nothing. The dialog therefore
//! carries `tabindex="-1"` (focusable programmatically, not in tab order)
//! and is focused as soon as it mounts.
//!
//! A caller whose dialog swaps its own contents between stages must also
//! pull focus back after each swap, since removing the focused node drops
//! focus to `<body>` and out of the subtree. Such a caller passes its own
//! `dialog_ref` and runs that effect itself; see `rollback_modal.rs`. The same
//! goes for a caller that disables the control holding focus, since a browser
//! may drop focus then too; see `host_form.rs`.
//!
//! `aria-modal="true"` promises that the page behind is out of reach, and the
//! browser does nothing to keep that promise. Tab from the last control would
//! walk out of the dialog into the page under the backdrop, so the keydown
//! handler wraps Tab and Shift+Tab at the two ends. The controls are looked up
//! on every press rather than once on mount, because a dialog can swap its
//! contents or disable a button while it is open. The handler sees only presses
//! that start inside the dialog, so it relies on focus staying there. A mouse
//! press on the backdrop would move focus to the page's `<main>`, which can
//! take it, so the backdrop cancels that default. The click still fires.
//!
//! On close, focus goes back to whatever held it before the dialog mounted.
//! Otherwise it drops to `<body>` and a keyboard user starts again from the
//! top of the page. An opener that has left the document by then, such as a
//! button whose row was re-rendered, is skipped.
//!
//! Escape is swallowed here rather than left to bubble. `keyboard.rs` binds a
//! keydown listener on `document` whose Escape branch is a priority chain over
//! global `AppState` (error banner, selected finding, preview panel). Without
//! `stop_propagation` a single press would both close this dialog and advance
//! that chain, so dismissing a host or fleet dialog would silently discard a
//! pending apply review. The event is swallowed even when `dismissible` reads
//! false: a modal that refuses to close during an in-flight operation must not
//! let the press reach the global chain either.

use leptos::html;
use leptos::prelude::*;
use wasm_bindgen::JsCast;
use web_sys::HtmlElement;

/// Elements Tab can stop on. `tabindex="-1"` and hidden ones match too and are
/// dropped in [`tab_stops`], since a selector cannot see either reliably.
const FOCUSABLE: &str = ":is(a[href], button, input, select, textarea, [tabindex]):not(:disabled)";

/// The element holding focus now, if any.
fn focused_element() -> Option<HtmlElement> {
    web_sys::window()?
        .document()?
        .active_element()?
        .dyn_into()
        .ok()
}

/// The controls inside `dialog` that Tab can reach, in document order.
fn tab_stops(dialog: &HtmlElement) -> Vec<HtmlElement> {
    let Ok(nodes) = dialog.query_selector_all(FOCUSABLE) else {
        return Vec::new();
    };
    (0..nodes.length())
        .filter_map(|i| nodes.get(i)?.dyn_into::<HtmlElement>().ok())
        // An element that is not rendered has no client rects.
        .filter(|el| el.tab_index() >= 0 && el.get_client_rects().length() > 0)
        .collect()
}

/// Which of `count` tab stops a Tab press must be sent to, or `None` when the
/// browser's own next stop is already inside the dialog.
///
/// `current` is `None` when focus is on no stop, which is the dialog itself
/// just after it opens.
fn wrapped_tab_stop(count: usize, current: Option<usize>, backwards: bool) -> Option<usize> {
    let last = count.checked_sub(1)?;
    match (current, backwards) {
        (None | Some(0), true) => Some(last),
        (None, false) => Some(0),
        (Some(i), false) if i == last => Some(0),
        _ => None,
    }
}

/// Keeps a Tab press inside `dialog`, or on it when it holds no control.
fn trap_tab(dialog: &HtmlElement, ev: &web_sys::KeyboardEvent) {
    let stops = tab_stops(dialog);
    let current = focused_element().and_then(|el| stops.iter().position(|stop| *stop == el));
    let target = if stops.is_empty() {
        Some(dialog)
    } else {
        wrapped_tab_stop(stops.len(), current, ev.shift_key()).and_then(|i| stops.get(i))
    };
    if let Some(el) = target {
        ev.prevent_default();
        let _ = el.focus();
    }
}

/// Renders `children` inside a dismissible modal dialog.
///
/// `on_dismiss` fires for both Escape and a backdrop click. `dismissible`
/// defaults to true; while it reads false, both dismissal paths are inert,
/// which is how a modal stays put during an in-flight operation.
#[component]
pub fn Modal(
    #[prop(into)] on_dismiss: Callback<()>,
    #[prop(default = Signal::derive(|| true), into)] dismissible: Signal<bool>,
    #[prop(optional, into)] class: Option<String>,
    #[prop(optional, into)] aria_label: Option<String>,
    #[prop(optional, into)] aria_labelledby: Option<String>,
    #[prop(optional)] dialog_ref: Option<NodeRef<html::Div>>,
    children: Children,
) -> impl IntoView {
    let node = dialog_ref.unwrap_or_default();
    let class = format!(
        "modal{}",
        class.map(|c| format!(" {c}")).unwrap_or_default()
    );

    // Read here, before the effect below moves focus into the dialog.
    let opener = focused_element();
    on_cleanup(move || {
        if let Some(el) = opener.filter(|el| el.is_connected()) {
            let _ = el.focus();
        }
    });

    // Focus the dialog on mount so its keydown handler can see Escape.
    Effect::new(move |_| {
        if let Some(el) = node.get() {
            let _ = el.focus();
        }
    });

    let dismiss = move || {
        if dismissible.get_untracked() {
            on_dismiss.run(());
        }
    };

    // A click event retargets to the nearest common ancestor when its mousedown
    // and mouseup land on different elements, so selecting text inside the
    // dialog and releasing over the backdrop would otherwise dismiss and throw
    // away whatever the user had typed. Only a press that began on the backdrop
    // itself counts as a dismissal.
    let pressed_on_backdrop = StoredValue::new(false);

    view! {
        <div
            class="modal-backdrop"
            on:mousedown=move |ev: web_sys::MouseEvent| {
                let on_backdrop = ev.target() == ev.current_target();
                pressed_on_backdrop.set_value(on_backdrop);
                if on_backdrop {
                    // Keeps focus in the dialog when the press does not dismiss.
                    ev.prevent_default();
                }
            }
            on:click=move |_| {
                if pressed_on_backdrop.get_value() {
                    dismiss();
                }
            }
        >
            <div
                class=class
                role="dialog"
                aria-modal="true"
                aria-label=aria_label
                aria-labelledby=aria_labelledby
                tabindex="-1"
                node_ref=node
                on:click=move |ev| ev.stop_propagation()
                on:keydown=move |ev: web_sys::KeyboardEvent| {
                    if ev.key() == "Escape" {
                        ev.stop_propagation();
                        dismiss();
                    } else if ev.key() == "Tab"
                        && let Some(dialog) = node.get_untracked()
                    {
                        trap_tab(&dialog, &ev);
                    }
                }
            >
                {children()}
            </div>
        </div>
    }
}

#[cfg(test)]
mod tests;
