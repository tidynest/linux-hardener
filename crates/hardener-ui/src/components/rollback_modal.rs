//! Rollback confirmation modal for the Hardening History timeline.
//!
//! Owns the whole rollback lifecycle in one dialog: Confirm (preview the
//! captured files + honest caveat), Restoring (neutral progress), Result
//! (per-file outcome). Presentation-only: reuses `invoke_get_checkpoint_detail`
//! and `invoke_rollback` and the shared status icons. The rollback result is
//! held locally here rather than in `AppState`, so History has a single result
//! surface.

use crate::components::{IconCheck, IconX, Modal};
use crate::state::AppState;
use crate::tauri_bindings::{invoke_get_checkpoint_detail, invoke_rollback};
use crate::types::{
    CheckpointDetail, CheckpointInfo, DivergenceState, RollbackDivergence, RollbackResult,
};
use crate::utils::{
    is_auth_cancelled, restore_action_label, restore_kind, rollback_preview_wording,
    rollback_summary_sentence,
};
use leptos::html;
use leptos::prelude::*;

/// The modal's lifecycle stage.
#[derive(Clone)]
enum Stage {
    Confirm,
    Restoring,
    Result(RollbackResult),
}

/// Rollback modal. Rendered only when `target` holds a checkpoint. `on_close`
/// is called when the dialog dismisses; its `bool` is true when a rollback
/// actually ran (so the parent can refresh the checkpoint list).
#[component]
pub fn RollbackModal(
    /// The checkpoint to roll back to; `None` hides the modal.
    target: RwSignal<Option<CheckpointInfo>>,
    /// Called on dismiss; `true` if a rollback ran.
    on_close: Callback<bool>,
) -> impl IntoView {
    let app_state = expect_context::<AppState>();

    let stage = RwSignal::new(Stage::Confirm);
    let detail = RwSignal::new(None::<Result<CheckpointDetail, String>>);
    let did_rollback = RwSignal::new(false);
    // Bound to the dialog element so it can be focused as soon as it mounts -
    // without this, a keydown listener on the dialog never fires because
    // nothing inside it holds focus (key events bubble from whatever *is*
    // focused, which by default is outside this subtree entirely).
    let dialog_ref = NodeRef::<html::Div>::new();

    // Load the captured-file preview whenever a new target opens the modal.
    Effect::new(move |_| {
        if let Some(cp) = target.get() {
            stage.set(Stage::Confirm);
            detail.set(None);
            did_rollback.set(false);
            let id = cp.checkpoint_id.clone();
            leptos::task::spawn_local(async move {
                let outcome = invoke_get_checkpoint_detail(id.clone()).await;
                // Guard a stale response: if the user closed this checkpoint
                // and opened a different one while the fetch was in flight,
                // drop the result rather than render one checkpoint's files
                // under another's confirm (a preview/action mismatch in a
                // destructive flow). The guard covers the failure too: an
                // error painted over a different checkpoint's confirm is the
                // same mismatch, and the error used to be discarded here.
                let still_current = target
                    .get_untracked()
                    .is_some_and(|cp| cp.checkpoint_id == id);
                if still_current {
                    detail.set(Some(outcome));
                }
            });
        }
    });

    // Move focus into the dialog on mount and again on every stage change.
    // Only the inner content is swapped between Confirm/Restoring/Result -
    // the dialog div itself stays mounted - so a stage transition that
    // removes the DOM node currently holding focus (e.g. the "Roll back N
    // files" button, gone as soon as Restoring replaces Confirm) drops
    // focus back onto <body>. From there the dialog's keydown handler,
    // bound only within this subtree, would never see Escape again, so
    // Escape would silently stop closing the modal once Result renders.
    // Tracking `stage` (rather than just `dialog_ref`) makes this effect
    // re-run on every transition and pull focus back in each time.
    Effect::new(move |_| {
        stage.track();
        if let Some(el) = dialog_ref.get() {
            let _ = el.focus();
        }
    });

    let close = move |ran: bool| {
        target.set(None);
        on_close.run(ran);
    };

    let on_confirm = move |_| {
        let Some(cp) = target.get() else { return };
        let id = cp.checkpoint_id.clone();
        stage.set(Stage::Restoring);
        leptos::task::spawn_local(async move {
            match invoke_rollback(id).await {
                Ok(result) => {
                    did_rollback.set(true);
                    stage.set(Stage::Result(result));
                }
                // A cancelled pkexec is not an error: return to Confirm silently.
                Err(e) if is_auth_cancelled(&e) => stage.set(Stage::Confirm),
                Err(e) => {
                    app_state
                        .error_message
                        .set(Some(format!("Rollback failed: {e}")));
                    target.set(None);
                    on_close.run(false);
                }
            }
        });
    };

    // Dismissal (Escape or a backdrop click) cancels from Confirm and closes
    // from Result, but stays inert while a rollback is in flight. Both paths
    // report `did_rollback`, so dismissing from Result cannot tell the parent
    // that nothing happened.
    let can_dismiss = Signal::derive(move || !stage.with(|s| matches!(s, Stage::Restoring)));
    let on_dismiss = Callback::new(move |_| close(did_rollback.get()));

    view! {
        <Show when=move || target.get().is_some()>
            <Modal
                on_dismiss=on_dismiss
                dismissible=can_dismiss
                class="rollback-modal"
                aria_labelledby="rollback-modal-title"
                dialog_ref=dialog_ref
            >
                {move || {
                    let cp = target.get();
                    let cp = match cp.as_ref() {
                        Some(c) => c.clone(),
                        None => return ().into_any(),
                    };
                    match stage.get() {
                        Stage::Confirm => confirm_view(cp, detail, on_confirm, close).into_any(),
                        Stage::Restoring => view! {
                            <div class="rollback-restoring rollback-plate">
                                <h3 id="rollback-modal-title">"Restoring..."</h3>
                                <p class="rollback-progress">
                                    "Applying the checkpoint. Do not close this window."
                                </p>
                            </div>
                        }.into_any(),
                        Stage::Result(result) => result_view(result, close).into_any(),
                    }
                }}
            </Modal>
        </Show>
    }
}

/// The Confirm stage: title, capture summary, file preview, caveat, buttons.
fn confirm_view(
    cp: CheckpointInfo,
    detail: RwSignal<Option<Result<CheckpointDetail, String>>>,
    on_confirm: impl Fn(web_sys::MouseEvent) + 'static + Copy,
    close: impl Fn(bool) + 'static + Copy,
) -> impl IntoView {
    let name = cp.checkpoint_name.clone();
    let created = cp.checkpoint_created.clone();
    let user = cp.checkpoint_user.clone();
    view! {
        <h3 id="rollback-modal-title" class="modal-title">{format!("Roll back to '{name}'?")}</h3>
        <p class="rollback-sub">{format!("Captured {created} by {user}.")}</p>
        {move || {
            let preview = detail.get();
            let (sentence, _) = rollback_preview_wording(preview.as_ref());
            match preview {
                None => view! { <p class="rollback-progress">{sentence}</p> }.into_any(),
                // The reason goes in its own line rather than the sentence: the
                // sentence is what the operator must decide on, the reason is
                // what they would paste into a bug report.
                Some(Err(e)) => view! {
                    <p class="rollback-body">{sentence}</p>
                    <p class="rollback-caveat">{e}</p>
                }.into_any(),
                Some(Ok(d)) => {
                    let files = d.files.clone();
                    view! {
                        <p class="rollback-body">{sentence}</p>
                        <ul class="rollback-file-list">
                            {files.iter().map(|f| {
                                let path = f.path.clone();
                                let kind = restore_kind(f.has_content);
                                view! {
                                    <li>
                                        <code>{path}</code>
                                        <span class="rollback-file-kind">{kind}</span>
                                    </li>
                                }
                            }).collect::<Vec<_>>()}
                        </ul>
                        <p class="rollback-caveat">
                            "Files saved as metadata only can have their permissions "
                            "restored, not their contents."
                        </p>
                    }.into_any()
                }
            }
        }}
        <div class="modal-actions">
            <button class="btn btn-secondary" on:click=move |_| close(false)>"Cancel"</button>
            <button class="btn btn-danger" on:click=on_confirm>
                {move || detail.with(|p| rollback_preview_wording(p.as_ref()).1)}
            </button>
        </div>
    }
}

/// The Result stage: outcome header, summary, per-file list, Done.
fn result_view(result: RollbackResult, close: impl Fn(bool) + 'static + Copy) -> impl IntoView {
    // A rollback that put every file back but left a plugin running the old
    // configuration is not a success the desktop should celebrate: the CLI
    // already exits 1 for exactly this case (`reloads_ok()`), and the two
    // surfaces must agree on what "restored" means.
    let reloads_ok = result.reloads_ok();
    let success = result.rollback_success && reloads_ok;
    let summary = rollback_summary_sentence(&result);
    // A failed file goes first: a checkpoint can hold dozens, and the one that
    // was not put back is the reason the operator reads the list at all. The
    // sort is stable, so the rest keep the order they arrived in.
    let mut files = result.rollback_files;
    files.sort_by_key(|f| f.restore_success);
    let reloads = result.rollback_reloads;
    // Ranking is the same argument the CLI's `divergence_lines` makes (#152):
    // a routine row printed beside a surprising one teaches the operator to
    // skip the block that carries both. Unexpected rows keep "Still
    // diverged:"; expected ones move under their own heading with the reason
    // the plugin gave, on the dialog's own ground and without a coloured
    // label, rather than hidden, because clipping or dropping a row here is
    // the defect #143 fixed.
    let (expected, mut unexpected): (Vec<_>, Vec<_>) = result
        .rollback_divergences
        .into_iter()
        .partition(|d| d.divergence_expected.is_some());
    // Within the unexpected group only (#152 follow-up): a `Diverged` row is
    // the surprise this block exists to surface, and on every systemd host
    // it lands behind the constant glob-source `Unverifiable` rows unless it
    // is sorted forward. The expected group keeps registry order untouched,
    // and no row changes classification. `sort_by_key` is stable, so rows
    // that share a state keep the order they arrived in.
    unexpected.sort_by_key(|d| d.divergence_state != DivergenceState::Diverged);
    let file_rows = view! {
        <ul class="rollback-file-list">
            {files.into_iter().map(|f| {
                // The action is what the restore attempted, so a failed row
                // that printed it would read "Restored" beside its own error.
                let label = if f.restore_success {
                    restore_action_label(f.restore_action)
                } else {
                    "Failed"
                };
                outcome_row(f.restore_path, label.to_string(), f.restore_success, f.restore_error)
            }).collect::<Vec<_>>()}
        </ul>
    }
    .into_any();
    let reload_rows = (!reloads.is_empty())
        .then(|| {
            view! {
                <p class="rollback-body rollback-heading">"Configuration reload:"</p>
                <ul class="rollback-file-list">
                    {reloads.into_iter().map(|r| outcome_row(
                        r.reload_plugin_id,
                        r.reload_action,
                        r.reload_success,
                        r.reload_error,
                    )).collect::<Vec<_>>()}
                </ul>
            }
        })
        .into_any();
    // A failed reload is why the header says failed, so it is read before the
    // files, all of which may have been put back. The files then need a heading
    // of their own, or they read as part of the reload above them.
    let (first, second) = if reloads_ok {
        (file_rows, reload_rows)
    } else {
        let headed_files = view! {
            <p class="rollback-body rollback-heading">"Files:"</p>
            {file_rows}
        };
        (reload_rows, headed_files.into_any())
    };
    view! {
        <div class=if success {
            "rollback-plate rollback-outcome ok"
        } else {
            "rollback-plate rollback-outcome fail"
        }>
            {outcome_icon(success, "rollback-outcome-icon")}
            <h3 id="rollback-modal-title">
                {if success { "Restored" } else { "Rollback failed" }}
            </h3>
            <p class="rollback-summary">{summary}</p>
        </div>
        {first}
        {second}
        // The divergence lists carry their own class beside the shared one, and
        // neither is ever given a height: the dialog does the scrolling. A capped
        // list once cut the second sentence mid-word (#143).
        {(!unexpected.is_empty()).then(|| view! {
            <p class="rollback-body rollback-heading">"Still diverged:"</p>
            <ul class="rollback-file-list rollback-divergence-list">
                {unexpected.into_iter().map(divergence_row).collect::<Vec<_>>()}
            </ul>
        })}
        {(!expected.is_empty()).then(|| view! {
            <p class="rollback-body rollback-heading">"Expected, by design:"</p>
            <ul class="rollback-file-list rollback-divergence-list">
                {expected.into_iter().map(divergence_row).collect::<Vec<_>>()}
            </ul>
        })}
        <div class="modal-actions">
            <button class="btn btn-primary" on:click=move |_| close(true)>"Done"</button>
        </div>
    }
}

/// The tick or cross that goes with an outcome colour.
fn outcome_icon(ok: bool, class: &'static str) -> AnyView {
    if ok {
        view! { <IconCheck class=class /> }.into_any()
    } else {
        view! { <IconX class=class /> }.into_any()
    }
}

/// One restored file or one configuration reload: glyph, subject, what was
/// done, and the error when it failed.
fn outcome_row(subject: String, action: String, ok: bool, error: Option<String>) -> impl IntoView {
    view! {
        <li class=if ok { "restore-ok" } else { "restore-fail" }>
            {outcome_icon(ok, "restore-icon")}
            <code>{subject}</code>
            <span class="restore-action">{action}</span>
            {error.map(|e| view! { <span class="restore-error">{e}</span> })}
        </li>
    }
}

/// One divergence: the subject and its state on one line, the plugin's
/// sentence under it, and the reason when the plugin expected it.
///
/// Stacked rather than laid out like [`outcome_row`] (#143). Those rows carry a
/// path and a few words of error; these carry a sentence of 200 to 400
/// characters.
///
/// A measurement and a probe that could not answer are not the same news, and
/// the first render gave them the same warning colour. The unchecked one is
/// muted instead: it accuses the host of nothing.
fn divergence_row(d: RollbackDivergence) -> impl IntoView {
    let checked = d.divergence_state == DivergenceState::Diverged;
    let expected = d.divergence_expected.is_some();
    view! {
        <li
            class="rollback-divergence"
            class:rollback-divergence-unchecked=!checked
            class:rollback-divergence-expected=expected
        >
            <div class="divergence-head">
                <code>{d.divergence_subject}</code>
                <span class="restore-action">
                    {if checked { "diverged" } else { "could not check" }}
                </span>
            </div>
            <p class="restore-error divergence-detail">{d.divergence_detail}</p>
            {d.divergence_expected.map(|reason| view! {
                <p class="divergence-reason">{reason}</p>
            })}
        </li>
    }
}
