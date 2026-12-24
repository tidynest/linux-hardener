//! Fleet Apply page: apply/roll back hardening across saved hosts (mutating).

use std::collections::HashSet;

/// Deterministic key for a (mode, hosts, ad-hoc targets, plugins) selection.
/// Sorting makes the key insertion-order independent, so the Execute gate
/// compares like with like: Execute is allowed only when the current selection
/// key equals the previewed one.
fn selection_key(
    mode: &str,
    hosts: &HashSet<String>,
    adhoc: &[String],
    plugins: &HashSet<String>,
) -> SelKey {
    let mut h: Vec<String> = hosts.iter().cloned().collect();
    let mut a: Vec<String> = adhoc.to_vec();
    let mut p: Vec<String> = plugins.iter().cloned().collect();
    h.sort();
    a.sort();
    p.sort();
    (mode.to_string(), h, a, p)
}

use crate::components::{
    AdhocHostInput, FleetOutcomeRow, LoadError, Modal, SegmentedControl, plugin_display_name,
};
use crate::tauri_bindings::{
    invoke_fleet_apply, invoke_fleet_rollback, invoke_list_plugins, invoke_list_remote_hosts,
};
use crate::types::{ApplyOutcome, PluginMetadata, RollbackOutcome};
use crate::utils::{
    fleet_apply_aggregate, fleet_apply_cells, fleet_rollback_aggregate, fleet_rollback_cells,
};
use hardener_types::remote::RemoteHostProfile;
use leptos::prelude::*;

type SelKey = (String, Vec<String>, Vec<String>, Vec<String>);

/// The two Fleet Apply modes, in display order, for the segmented control.
const MODE_SEGMENTS: &[(&str, &str)] = &[("apply", "Apply"), ("rollback", "Roll back")];

/// What each mode does, in [`MODE_SEGMENTS`] order.
const MODE_DESCRIPTIONS: &[&str] = &[
    "Harden the areas you choose on every host",
    "Restore the newest checkpoint of each area",
];

fn host_word(count: usize) -> &'static str {
    if count == 1 { "host" } else { "hosts" }
}

/// Mutating fleet page: apply or roll back across saved hosts. Execute is gated
/// behind a mandatory dry-run for the exact current selection + a confirm modal.
#[component]
pub fn FleetApplyPage() -> impl IntoView {
    let mode = RwSignal::new("apply".to_string()); // "apply" | "rollback"
    let hosts = RwSignal::new(Vec::<RemoteHostProfile>::new());
    let plugins = RwSignal::new(Vec::<PluginMetadata>::new());
    let sel_hosts = RwSignal::new(HashSet::<String>::new());
    let adhoc = RwSignal::new(Vec::<String>::new());
    let sel_plugins = RwSignal::new(HashSet::<String>::new()); // empty = all
    let preview_apply = RwSignal::new(Vec::<ApplyOutcome>::new());
    let preview_rollback = RwSignal::new(Vec::<RollbackOutcome>::new());
    let results_apply = RwSignal::new(Vec::<ApplyOutcome>::new());
    let results_rollback = RwSignal::new(Vec::<RollbackOutcome>::new());
    let previewed_key = RwSignal::new(None::<SelKey>);
    let busy = RwSignal::new(false);
    let confirm_open = RwSignal::new(false);
    let error = RwSignal::new(None::<String>);

    let hosts_error = RwSignal::new(None::<String>);
    let load_hosts = move || {
        hosts_error.set(None);
        leptos::task::spawn_local(async move {
            match invoke_list_remote_hosts().await {
                Ok(l) => hosts.set(l),
                Err(e) => hosts_error.set(Some(e)),
            }
        });
    };
    load_hosts();
    leptos::task::spawn_local(async move {
        match invoke_list_plugins().await {
            Ok(l) => plugins.set(l),
            Err(e) => error.set(Some(e)),
        }
    });

    let current_key = move || {
        selection_key(
            &mode.get(),
            &sel_hosts.get(),
            &adhoc.get(),
            &sel_plugins.get(),
        )
    };
    let can_execute = move || previewed_key.get().as_ref() == Some(&current_key()) && !busy.get();
    let invalidate = move || previewed_key.set(None);

    let host_count = move || sel_hosts.get().len() + adhoc.get().len();
    let selection_scope = move || {
        let areas = match sel_plugins.get().len() {
            0 => "all areas".to_string(),
            1 => "1 area".to_string(),
            n => format!("{n} areas"),
        };
        if mode.get() == "apply" {
            format!("Apply {areas}")
        } else {
            format!("Roll back {areas}")
        }
    };
    // True once the current selection has a matching dry-run (Execute armed).
    let previewed = move || previewed_key.get().as_ref() == Some(&current_key());
    let nothing_selected = move || host_count() == 0;
    let has_results = move || !results_apply.get().is_empty() || !results_rollback.get().is_empty();

    let toggle_host = move |name: String| {
        sel_hosts.update(|s| {
            if !s.remove(&name) {
                s.insert(name);
            }
        });
        invalidate();
    };
    let toggle_plugin = move |id: String| {
        sel_plugins.update(|s| {
            if !s.remove(&id) {
                s.insert(id);
            }
        });
        invalidate();
    };
    let set_mode = move |m: &str| {
        mode.set(m.to_string());
        invalidate();
    };

    let run = move |execute: bool| {
        let names: Vec<String> = sel_hosts.get().into_iter().collect();
        let targets = adhoc.get();
        if names.is_empty() && targets.is_empty() {
            return;
        }
        let plugin_ids: Vec<String> = sel_plugins.get().into_iter().collect();
        let key = current_key();
        let is_apply = mode.get() == "apply";
        busy.set(true);
        error.set(None);
        confirm_open.set(false);
        leptos::task::spawn_local(async move {
            if is_apply {
                match invoke_fleet_apply(names, targets, plugin_ids, execute).await {
                    Ok(out) => {
                        if execute {
                            results_apply.set(out);
                            results_rollback.set(Vec::new());
                            previewed_key.set(None);
                        } else {
                            preview_apply.set(out);
                            previewed_key.set(Some(key));
                            results_apply.set(Vec::new());
                            results_rollback.set(Vec::new());
                        }
                    }
                    Err(e) => error.set(Some(e)),
                }
            } else {
                match invoke_fleet_rollback(names, targets, plugin_ids, execute).await {
                    Ok(out) => {
                        if execute {
                            results_rollback.set(out);
                            results_apply.set(Vec::new());
                            previewed_key.set(None);
                        } else {
                            preview_rollback.set(out);
                            previewed_key.set(Some(key));
                            results_apply.set(Vec::new());
                            results_rollback.set(Vec::new());
                        }
                    }
                    Err(e) => error.set(Some(e)),
                }
            }
            busy.set(false);
        });
    };

    view! {
        <div class="fleet-apply-page">
            <header class="page-head">
                <div>
                    <h1>"Fleet Apply"</h1>
                    <p>
                        "Harden many hosts at once, or take them back. Nothing runs until you have previewed it."
                    </p>
                </div>
            </header>

            <Show when=move || error.get().is_some()>
                <div class="error-banner" role="alert">
                    {move || error.get().unwrap_or_default()}
                </div>
            </Show>

            <div class="fleet-apply-layout">
                <div class="fleet-apply-choices">
                    <SegmentedControl
                        aria_label="Action"
                        segments=MODE_SEGMENTS
                        descriptions=MODE_DESCRIPTIONS
                        selected=mode
                        on_select=Callback::new(move |m: String| set_mode(&m))
                        disabled=busy
                    />

                    <fieldset class="pick-set">
                        <legend>"Hosts"</legend>
                        {move || {
                            if let Some(reason) = hosts_error.get() {
                                return view! {
                                    <LoadError
                                        title="Could not load the hosts"
                                        reason=reason
                                        on_retry=move |()| load_hosts()
                                    />
                                }
                                .into_any();
                            }
                            let list = hosts.get();
                            if list.is_empty() {
                                return view! {
                                    <p class="pick-empty">
                                        "No saved hosts. Add hosts on the Hosts page first."
                                    </p>
                                }
                                .into_any();
                            }
                            let picks = list
                                .into_iter()
                                .map(|h| {
                                    let name = h.name.clone();
                                    let checked = move || sel_hosts.get().contains(&name);
                                    let name = h.name.clone();
                                    let on_toggle = move |_| toggle_host(name.clone());
                                    view! {
                                        <label class="pick">
                                            <input
                                                type="checkbox"
                                                prop:checked=checked
                                                on:change=on_toggle
                                            />
                                            <span class="pick-text">
                                                <span class="pick-name">{h.name}</span>
                                                " "
                                                <span class="pick-detail">
                                                    {format!("({})", h.hostname)}
                                                </span>
                                            </span>
                                        </label>
                                    }
                                })
                                .collect_view();
                            view! { <div class="pick-grid">{picks}</div> }.into_any()
                        }}
                    </fieldset>

                    <AdhocHostInput
                        adhoc=adhoc
                        saved=hosts
                        on_change=Callback::new(move |_| invalidate())
                    />

                    // Shown in both modes, because both send the selection.
                        <fieldset class="pick-set">
                            <legend>"Areas"</legend>
                            <p class="pick-hint">
                                {move || if mode.get() == "apply" {
                                    "Leave all unchecked to apply every area"
                                } else {
                                    "Leave all unchecked to roll back every area"
                                }}
                            </p>
                            <div class="pick-grid pick-grid-areas">
                                {move || {
                                    // Sorted by the name shown, not by the id sent. The
                                    // ids arrive alphabetical, so labelling them without
                                    // re-sorting would have left the list looking
                                    // unordered the moment it stopped reading like ids.
                                    let mut listed: Vec<(String, &'static str)> = plugins
                                        .get()
                                        .into_iter()
                                        .map(|p| {
                                            let id = p.plugin_id.to_string();
                                            let name = plugin_display_name(&id);
                                            (id, name)
                                        })
                                        .collect();
                                    listed.sort_by_key(|(_, name)| *name);
                                    listed
                                        .into_iter()
                                        .map(|(id, name)| {
                                            let i2 = id.clone();
                                            let checked = move || sel_plugins.get().contains(&i2);
                                            let on_toggle = move |_| toggle_plugin(id.clone());
                                            view! {
                                                <label class="pick">
                                                    <input
                                                        type="checkbox"
                                                        prop:checked=checked
                                                        on:change=on_toggle
                                                    />
                                                    <span class="pick-name">{name}</span>
                                                </label>
                                            }
                                        })
                                        .collect_view()
                                }}
                            </div>
                        </fieldset>
                </div>

                // The run ticket: the armed selection beside the one button that
                // may be pressed next. It is the preview key made legible, so the
                // user reads exactly what Execute will run.
                <div class="fleet-ticket">
                    <div class="fleet-ticket-inner">
                        <p class="fleet-ticket-reading">
                            <strong>{host_count}</strong>
                            {move || host_word(host_count())}
                        </p>
                        <p class="fleet-ticket-scope">{selection_scope}</p>
                        <div class="fleet-ticket-actions">
                            <Show
                                when=previewed
                                fallback=move || {
                                    view! {
                                        // Keep the button focusable when nothing is
                                        // selected (aria-disabled, not disabled) so a
                                        // screen reader reaches the reason hint; the run
                                        // handler no-ops on an empty selection. A real
                                        // `disabled` only guards the in-flight state.
                                        <Show when=nothing_selected>
                                            <p class="fleet-ticket-hint" id="fleet-preview-hint">
                                                "Select at least one host to preview."
                                            </p>
                                        </Show>
                                        <button
                                            class="btn btn-primary btn-large"
                                            on:click=move |_| run(false)
                                            disabled=move || busy.get()
                                            aria-disabled=move || {
                                                (busy.get() || nothing_selected()).to_string()
                                            }
                                            aria-describedby="fleet-preview-hint"
                                        >
                                            {move || {
                                                if busy.get() { "Working\u{2026}" } else { "Preview Changes" }
                                            }}
                                        </button>
                                    }
                                }
                            >
                                <button
                                    class="btn btn-secondary"
                                    on:click=move |_| run(false)
                                    disabled=move || busy.get()
                                >
                                    "Preview Again"
                                </button>
                                <button
                                    class="btn btn-danger btn-large"
                                    on:click=move |_| confirm_open.set(true)
                                    disabled=move || !can_execute()
                                >
                                    "Execute\u{2026}"
                                </button>
                            </Show>
                        </div>
                    </div>
                </div>
            </div>

            // Review: the dry-run, per host, until a real Execute replaces it.
            <Show when=move || previewed() && !has_results()>
                <section class="fleet-outcomes">
                    <h2>"Preview"</h2>
                    {move || {
                        if mode.get() == "apply" {
                            apply_rows(preview_apply.get())
                        } else {
                            rollback_rows(preview_rollback.get())
                        }
                    }}
                </section>
            </Show>

            // Results: the executed outcome, per host.
            <Show when=has_results>
                <section class="fleet-outcomes">
                    <h2>"Result"</h2>
                    {move || {
                        let a = results_apply.get();
                        if a.is_empty() {
                            rollback_rows(results_rollback.get())
                        } else {
                            apply_rows(a)
                        }
                    }}
                </section>
            </Show>

            <Show when=move || confirm_open.get()>
                <Modal
                    class="fleet-confirm"
                    on_dismiss=Callback::new(move |_| confirm_open.set(false))
                    aria_labelledby="fleet-apply-modal-title"
                >
                    <h2 class="modal-title" id="fleet-apply-modal-title">
                        {move || {
                            let mode_label =
                                if mode.get() == "apply" { "Apply" } else { "Roll back" };
                            let n = host_count();
                            format!("Execute {mode_label} on {n} {}?", host_word(n))
                        }}
                    </h2>
                    <p class="fleet-confirm-stakes">
                        {move || {
                            if mode.get() == "apply" {
                                fleet_apply_aggregate(&preview_apply.get())
                            } else {
                                fleet_rollback_aggregate(&preview_rollback.get())
                            }
                        }}
                    </p>
                    <p class="fleet-confirm-note">
                        "This mutates the selected hosts. Checkpoints are created automatically."
                    </p>
                    <div class="modal-actions">
                        <button
                            class="btn btn-secondary btn-large"
                            on:click=move |_| confirm_open.set(false)
                        >
                            "Cancel"
                        </button>
                        <button class="btn btn-danger btn-large" on:click=move |_| run(true)>
                            {move || {
                                let n = host_count();
                                format!("Yes, Execute on {n} {}", host_word(n))
                            }}
                        </button>
                    </div>
                </Modal>
            </Show>
        </div>
    }
}

/// One row per host for an apply, previewed or executed.
fn apply_rows(outcomes: Vec<ApplyOutcome>) -> AnyView {
    outcomes
        .into_iter()
        .map(|o| {
            let v = fleet_apply_cells(&o);
            view! { <FleetOutcomeRow name=o.name target=o.target view=v /> }
        })
        .collect_view()
        .into_any()
}

/// One row per host for a rollback, previewed or executed.
fn rollback_rows(outcomes: Vec<RollbackOutcome>) -> AnyView {
    outcomes
        .into_iter()
        .map(|o| {
            let v = fleet_rollback_cells(&o);
            view! { <FleetOutcomeRow name=o.name target=o.target view=v /> }
        })
        .collect_view()
        .into_any()
}

#[cfg(test)]
mod tests;
