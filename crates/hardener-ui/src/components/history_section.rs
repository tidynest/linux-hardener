//! History section for the Hardening page.
//!
//! Displays apply results and checkpoint management.

use crate::components::{ConfirmDeleteButton, CopyButton, LoadError, RollbackModal};
use crate::state::AppState;
use crate::tauri_bindings::{
    invoke_create_checkpoint, invoke_delete_checkpoint, invoke_get_checkpoint_detail,
    invoke_get_checkpoints,
};
use crate::types::{CheckpointDetail, CheckpointInfo};
use crate::utils::{checkpoint_detail_heading, checkpoint_time, group_checkpoints_by_date};
use leptos::prelude::*;

/// History section with apply results and checkpoints.
#[component]
pub fn HistorySection() -> impl IntoView {
    let app_state = expect_context::<AppState>();

    // Local checkpoint state
    let checkpoints = RwSignal::new(Vec::<CheckpointInfo>::new());
    let is_loading = RwSignal::new(false);
    let load_error = RwSignal::new(None::<String>);
    // Whether the root-owned system database was skipped. Rendered as a note
    // under the guidance bar; without it an incomplete list reads as complete.
    let system_unreadable = RwSignal::new(false);
    // Rows in those databases that captured a different host, and so are not
    // this machine's restore points. `batch apply --execute` writes every
    // remote host's pre-apply checkpoints into the local user database, so this
    // is a count an ordinary fleet operator sees, not an edge case.
    let other_host_count = RwSignal::new(0usize);
    let checkpoint_name = RwSignal::new(String::new());
    let is_creating = RwSignal::new(false);
    // The checkpoint whose expander is open, and what asking for its detail
    // returned. Keyed by id because the answer arrives after the click and the
    // operator may have opened another row by then; carried as a `Result`
    // because a read that failed is not a row that is still closed, and used to
    // be indistinguishable from one.
    let expanded_detail = RwSignal::new(None::<(String, Result<CheckpointDetail, String>)>);
    // Tracks which checkpoint ID has a pending delete confirmation (None = no confirmation shown)
    let pending_delete = RwSignal::new(None::<String>);
    // Checkpoint currently open in the rollback modal (None = closed).
    let rollback_target = RwSignal::new(None::<CheckpointInfo>);

    // Function to load checkpoints
    let load_checkpoints = move || {
        leptos::task::spawn_local(async move {
            is_loading.set(true);
            match invoke_get_checkpoints().await {
                Ok(list) => {
                    load_error.set(None);
                    checkpoints.set(list.checkpoints);
                    system_unreadable.set(list.system_unreadable);
                    other_host_count.set(list.other_host_count);
                }
                // With nothing listed the reason takes the list's place. A
                // failed refresh keeps the old list, so it goes in the banner.
                Err(e) if checkpoints.with_untracked(Vec::is_empty) => load_error.set(Some(e)),
                Err(e) => app_state
                    .error_message
                    .set(Some(format!("Failed to load checkpoints: {e}"))),
            }
            is_loading.set(false);
        });
    };

    // Load checkpoints on mount and after every apply or retry, each of which
    // saves one. "Done" empties the results, and that adds no checkpoint.
    Effect::new(move |mounted: Option<()>| {
        let has_results = app_state.apply_results.with(|r| !r.is_empty());
        if mounted.is_none() || has_results {
            load_checkpoints();
        }
    });

    // The checkpoint this session's most recent apply created, if any. Used to
    // mark one entry "Latest"; falls back to the newest entry when absent
    // (e.g. after a restart), handled in the render below.
    let latest_applied_id = move || {
        app_state
            .apply_results
            .get()
            .last()
            .and_then(|r| r.apply_checkpoint_id.clone())
    };

    // Create checkpoint handler
    let handle_create = move |_| {
        let name = checkpoint_name.get();
        if name.trim().is_empty() {
            return;
        }
        is_creating.set(true);
        leptos::task::spawn_local(async move {
            match invoke_create_checkpoint(name).await {
                Ok(_id) => {
                    checkpoint_name.set(String::new());
                    if let Ok(list) = invoke_get_checkpoints().await {
                        checkpoints.set(list.checkpoints);
                        system_unreadable.set(list.system_unreadable);
                        other_host_count.set(list.other_host_count);
                    }
                }
                Err(e) => {
                    web_sys::console::error_1(&format!("Create checkpoint failed: {}", e).into());
                    app_state
                        .error_message
                        .set(Some(format!("Create checkpoint failed: {}", e)));
                }
            }
            is_creating.set(false);
        });
    };

    // Delete checkpoint handler
    let handle_delete = move |checkpoint_id: String| {
        leptos::task::spawn_local(async move {
            match invoke_delete_checkpoint(checkpoint_id).await {
                Ok(_) => {
                    if let Ok(list) = invoke_get_checkpoints().await {
                        checkpoints.set(list.checkpoints);
                        system_unreadable.set(list.system_unreadable);
                        other_host_count.set(list.other_host_count);
                    }
                }
                Err(e) => {
                    web_sys::console::error_1(&format!("Delete checkpoint failed: {}", e).into());
                    app_state
                        .error_message
                        .set(Some(format!("Delete checkpoint failed: {}", e)));
                }
            }
        });
    };

    // Detail toggle handler
    let handle_detail = move |checkpoint_id: String| {
        // Toggle off if this row's expander is already open, whichever way it
        // answered: a second press on a row showing the failure closes it, the
        // same as a second press on one showing files.
        if let Some((open_id, _)) = expanded_detail.get()
            && open_id == checkpoint_id
        {
            expanded_detail.set(None);
            return;
        }
        leptos::task::spawn_local(async move {
            // Both arms are kept. The error arm used to log to the browser
            // console and set nothing, so the panel stayed shut and the press
            // did nothing an operator could see.
            let outcome = invoke_get_checkpoint_detail(checkpoint_id.clone())
                .await
                .map_err(|e| e.to_string());
            expanded_detail.set(Some((checkpoint_id, outcome)));
        });
    };

    view! {
        <div class="history-section">
            <p class="section-guidance">
                "Every apply saves a checkpoint first. Restore any of them to return "
                "the system to how it was at that moment."
            </p>

            // Always-present live region, for the reason given at
            // notification_section.rs: a region that only mounts with its
            // content is not reliably read by screen readers, and this note
            // appears after `get_checkpoints` resolves rather than with the
            // tab. Without the wrapper it is announced to nobody, and a
            // screen-reader user is left with a list that silently omits every
            // root-owned checkpoint and no statement that it does.
            //
            // `status`, not `alert`: the system database is root-owned by
            // design, so an unprivileged desktop failing to read it is the
            // normal state on a correctly configured host. `alert` interrupts,
            // and this is the same reason the note is not a red banner. One
            // would fire on every launch and teach the operator to ignore red.
            <div role="status" aria-live="polite">
                <Show when=move || system_unreadable.get()>
                    <p class="checkpoint-source-note">
                        "Checkpoints created with root privileges are not listed here: "
                        "this desktop cannot read "
                        <code>"/var/lib/linux-hardener/checkpoints.db"</code>
                        ". To see them, run "
                        <code>"sudo hardener checkpoint list"</code>
                        "."
                    </p>
                </Show>
                // `!= 0`, not `> 0`: the `>` closes the tag inside `view!`.
                <Show when=move || other_host_count.get() != 0>
                    <p class="checkpoint-source-note">
                        {move || format!(
                            "{} checkpoint(s) here captured a different host and are not listed: \
                             a rollback on this machine cannot restore another machine's files. \
                             Roll them back from the Fleet view, or with ",
                            other_host_count.get(),
                        )}
                        <code>"hardener batch rollback --host <name>"</code>
                        "."
                    </p>
                </Show>
            </div>

            <div class="checkpoint-controls">
                <div class="create-checkpoint-form">
                    <input
                        type="text"
                        class="input-text"
                        placeholder="Checkpoint name..."
                        prop:value=move || checkpoint_name.get()
                        on:input=move |ev| {
                            checkpoint_name.set(event_target_value(&ev));
                        }
                    />
                    <button
                        class="btn btn-primary"
                        on:click=handle_create
                        disabled=move || {
                            is_creating.get() || checkpoint_name.get().trim().is_empty()
                        }
                        aria-live="polite"
                    >
                        {move || if is_creating.get() { "Creating..." } else { "Create Checkpoint" }}
                    </button>
                </div>
                <button
                    class="btn btn-secondary"
                    on:click=move |_| load_checkpoints()
                    disabled=move || is_loading.get()
                    aria-live="polite"
                >
                    {move || if is_loading.get() { "Refreshing..." } else { "Refresh" }}
                </button>
            </div>

            <Show
                when=move || !checkpoints.get().is_empty()
                fallback=move || {
                    if is_loading.get() {
                        view! {
                            <div class="empty-state">
                                <p class="empty-state-title">"Loading checkpoints..."</p>
                            </div>
                        }.into_any()
                    } else if let Some(reason) = load_error.get() {
                        view! {
                            <LoadError
                                title="Could not load the checkpoints"
                                reason=reason
                                on_retry=move |()| load_checkpoints()
                            />
                        }.into_any()
                    } else {
                        view! {
                            <div class="empty-state">
                                <p class="empty-state-title">"No checkpoints yet"</p>
                                <p class="empty-state-hint">"Checkpoints are created automatically when you apply hardening."</p>
                            </div>
                        }.into_any()
                    }
                }
            >
                <ol class="timeline">
                    {move || {
                        let latest_id = latest_applied_id();
                        // The newest entry overall gets "Latest" when no session apply id matches.
                        let newest_id = checkpoints.get().first().map(|c| c.checkpoint_id.clone());
                        let mark_id = latest_id.or(newest_id);
                        group_checkpoints_by_date(&checkpoints.get()).into_iter().map(|(date, cps)| {
                            let nodes = cps.into_iter().map(|cp| {
                                let id = cp.checkpoint_id.clone();
                                let name = cp.checkpoint_name.clone();
                                let time = checkpoint_time(&cp.checkpoint_created).to_string();
                                let user = cp.checkpoint_user.clone();
                                let verified = cp.checkpoint_verified;
                                let is_latest = mark_id.as_deref() == Some(id.as_str());
                                let detail_id = id.clone();
                                let cp_for_modal = cp.clone();
                                let delete_id = id.clone();
                                let row_id = id.clone();

                                view! {
                                    <li class="timeline-node checkpoint">
                                        <div class="checkpoint-what">
                                            <div class="timeline-head">
                                                <span class="timeline-name">{name}</span>
                                                {is_latest.then(|| view! {
                                                    <span class="timeline-latest-pill">"Latest"</span>
                                                })}
                                            </div>
                                            <div class="timeline-meta">
                                                <span class="timeline-time">{time}</span>
                                                <span class="timeline-user">{user}</span>
                                            </div>
                                        </div>
                                        // Drawn as a plate at the left of the row, so the
                                        // state reads as one column down the list. It stays
                                        // after the name here, which is the order it is
                                        // heard in.
                                        //
                                        // The word carries the state and the colour only
                                        // reinforces it, so this survives a monochrome or
                                        // colour-blind read and needs no aria of its own.
                                        //
                                        // What is NOT settled here is whether "Unverified",
                                        // heard alone after the meta row ("14:02, root,
                                        // Unverified"), says enough about WHAT was not
                                        // verified. Adding an sr-only qualifier would fix
                                        // that and would also make every row in a long list
                                        // longer to hear. That trade needs someone who
                                        // navigates one with a screen reader; it is not a
                                        // thing to guess at, and guessing has been declined
                                        // rather than deferred again.
                                        <span class=if verified {
                                            "timeline-verify timeline-verify-ok"
                                        } else {
                                            "timeline-verify timeline-verify-bad"
                                        }>
                                            {if verified { "Verified" } else { "Unverified" }}
                                        </span>
                                        // "Roll back" is not a danger button: it opens a
                                        // dialog and changes nothing. The dialog's own
                                        // button is the one that does.
                                        <div class="timeline-actions">
                                            <button
                                                class="btn btn-secondary btn-small"
                                                on:click=move |_| handle_detail(detail_id.clone())
                                            >
                                                "Details"
                                            </button>
                                            <button
                                                class="btn btn-secondary btn-small"
                                                on:click=move |_| rollback_target.set(Some(cp_for_modal.clone()))
                                            >
                                                "Roll back"
                                            </button>
                                            <ConfirmDeleteButton
                                                item_key=delete_id.clone()
                                                pending=pending_delete
                                                on_confirm=Callback::new(move |id: String| handle_delete(id))
                                            />
                                        </div>
                                        <Show when=move || {
                                            expanded_detail.get()
                                                .as_ref()
                                                .is_some_and(|(id, _)| *id == row_id)
                                        }>
                                            {move || {
                                                let open = expanded_detail.get();
                                                let (_, outcome) = open.as_ref().expect("guarded by Show when=");
                                                let heading = checkpoint_detail_heading(outcome);
                                                // The file table exists only for a detail that
                                                // arrived. A failure gets the heading alone,
                                                // which is the whole report there is.
                                                let files = outcome.as_ref().ok().map(|d| d.files.clone());
                                                let copy_text = files.as_ref().map(|files| {
                                                    let mut text = format!("Checkpoint: {} files\n", files.len());
                                                    for f in files {
                                                        text.push_str(&format!("  {} ({})\n", f.path, f.permissions));
                                                    }
                                                    text
                                                });
                                                view! {
                                                    <div class="timeline-detail">
                                                        <div class="detail-file-header">
                                                            <p class="detail-file-count">{heading}</p>
                                                            {copy_text.map(|text| view! {
                                                                <CopyButton text=Signal::derive(move || text.clone()) />
                                                            })}
                                                        </div>
                                                        // The path comes last because it is the only
                                                        // column of unknown length.
                                                        {files.map(|files| view! {
                                                            <table class="detail-file-list">
                                                                <thead>
                                                                    <tr>
                                                                        <th scope="col">"Mode"</th>
                                                                        <th scope="col">"Saved"</th>
                                                                        <th scope="col">"Path"</th>
                                                                    </tr>
                                                                </thead>
                                                                <tbody>
                                                                    {files.into_iter().map(|f| view! {
                                                                        <tr>
                                                                            <td><code>{f.permissions}</code></td>
                                                                            <td>
                                                                                {if f.has_content { "Content" } else { "Metadata only" }}
                                                                            </td>
                                                                            <td><code>{f.path}</code></td>
                                                                        </tr>
                                                                    }).collect::<Vec<_>>()}
                                                                </tbody>
                                                            </table>
                                                        })}
                                                    </div>
                                                }
                                            }}
                                        </Show>
                                    </li>
                                }
                            }).collect::<Vec<_>>();

                            view! {
                                <li class="timeline-group">
                                    <p class="timeline-date">{date}</p>
                                    <ol class="timeline-nodes">{nodes}</ol>
                                </li>
                            }
                        }).collect::<Vec<_>>()
                    }}
                </ol>
            </Show>

            <RollbackModal
                target=rollback_target
                on_close=Callback::new(move |ran: bool| {
                    if ran {
                        load_checkpoints();
                    }
                })
            />
        </div>
    }
}
