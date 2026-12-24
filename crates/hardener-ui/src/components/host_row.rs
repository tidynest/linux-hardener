//! One row of the fleet table: who the host is at the left, what its last scan
//! found at the right. It expands in place into a `HostPanel`. Ad-hoc targets
//! pass `profile = None`.

use super::icons::IconChevron;
use crate::components::{HostConnState, HostPanel, IconCheck, IconX};
use crate::pages::hosts_page::{SEVERITY_COLUMNS, severity_counts};
use crate::types::{FleetHostScan, FleetHostStatus};
use crate::utils::framework_score_cells;
use hardener_types::remote::RemoteHostProfile;
use leptos::prelude::*;

/// Props are a single row's worth of state, supplied by `HostsPage`.
#[component]
pub fn HostRow(
    /// Selection/scan-map key: profile name or ad-hoc canonical target.
    key: String,
    /// Display name.
    label: String,
    /// `user@host:port`, or what kind of row this is when the name is already
    /// the address.
    detail: String,
    /// Saved profile, or `None` for an ad-hoc target.
    profile: Option<RemoteHostProfile>,
    /// This host's latest scan, if any.
    scan: Signal<Option<FleetHostScan>>,
    /// Whether this row's checkbox is ticked.
    selected: Signal<bool>,
    /// Whether this row is expanded (accordion, one at a time).
    expanded: Signal<bool>,
    /// Live per-host status glyph during a bulk scan: None (idle/pending done),
    /// Some(false) ok, Some(true) failed.
    progress: Signal<Option<bool>>,
    /// Whether a bulk scan is currently running. Gates the `progress` glyph
    /// so it only wins while the scan is live; once it ends the row falls
    /// back to `scan`'s result even though `progress` may still hold a
    /// stale `Some(_)` from the scan that just finished.
    scanning: Signal<bool>,
    /// Whether a running scan still owes this host an answer.
    pending: Signal<bool>,
    /// The frameworks the table has a score column for.
    frameworks: Memo<Vec<&'static str>>,
    conn: Signal<HostConnState>,
    #[prop(into)] on_toggle_select: Callback<()>,
    #[prop(into)] on_toggle_expand: Callback<()>,
    #[prop(into)] on_connect: Callback<()>,
    #[prop(into)] on_disconnect: Callback<()>,
    #[prop(into)] on_scan: Callback<()>,
    #[prop(into)] on_edit: Callback<()>,
    #[prop(into)] on_delete: Callback<()>,
    #[prop(into)] on_remove_adhoc: Callback<()>,
) -> impl IntoView {
    let history_key = key.clone();
    let is_adhoc = profile.is_none();
    let profile_for_panel = profile.clone();

    view! {
        <div
            class="host-row"
            class:host-row-open=move || expanded.get()
            class:host-row-shut=move || !expanded.get() && scan.with(|s| {
                matches!(s, Some(FleetHostScan { status: FleetHostStatus::Failed(_), .. }))
            })
        >
            <div class="host-row-main">
                <input
                    type="checkbox"
                    aria-label=format!("Select {label}")
                    prop:checked=move || selected.get()
                    on:change=move |_| on_toggle_select.run(())
                />
                <div class="host-row-id">
                    <div class="host-row-name">
                        <span>{label.clone()}</span>
                        {move || match conn.get() {
                            HostConnState::Disconnected => None,
                            HostConnState::Connecting => {
                                Some(view! { <span class="host-row-conn">"Connecting"</span> })
                            }
                            HostConnState::Connected(_) => {
                                Some(view! { <span class="host-row-conn">"Connected"</span> })
                            }
                        }}
                    </div>
                    <div class="host-row-detail" class:host-row-kind=is_adhoc>{detail}</div>
                </div>
                // The stylesheet stretches this button over the whole row, so
                // a click anywhere but the checkbox opens the host.
                <button
                    class="host-row-expand"
                    // Named for the host, matching the checkbox above it. A
                    // constant "Expand host" announced the same thing on every
                    // row, so a screen reader user could not tell which host
                    // they were opening and a test could reach a row only by
                    // index (#135). The state is on aria-expanded rather than
                    // in the verb, so the name stays stable while it toggles.
                    aria-label=format!("Expand {label}")
                    aria-expanded=move || expanded.get().to_string()
                    on:click=move |_| on_toggle_expand.run(())
                >
                    <IconChevron class="host-row-chev" />
                </button>
                {move || {
                    // Live progress wins only while a bulk scan is actually
                    // running; once it ends, fall through to the result below
                    // even if `progress` still holds a stale value from the
                    // scan that just finished.
                    if scanning.get() && let Some(failed) = progress.get() {
                        return if failed {
                            view! {
                                <div class="host-run host-prog-failed">
                                    <IconX class="host-run-glyph" />
                                    "Failed"
                                </div>
                            }.into_any()
                        } else {
                            view! {
                                <div class="host-run host-prog-ok">
                                    <IconCheck class="host-run-glyph" />
                                    "Finished"
                                </div>
                            }.into_any()
                        };
                    }
                    if pending.get() {
                        return view! {
                            <div class="host-run host-run-pending">"Scanning"</div>
                        }.into_any();
                    }
                    match scan.get() {
                        None => view! {
                            <div class="host-run host-row-unscanned">"Not scanned yet"</div>
                        }.into_any(),
                        Some(FleetHostScan { status: FleetHostStatus::Failed(e), .. }) => view! {
                            <div class="host-run host-run-failed">
                                <span class="host-row-failed">"Failed"</span>
                                <span class="host-row-error">{e}</span>
                            </div>
                        }.into_any(),
                        Some(s) => view! {
                            <div class="host-row-posture">
                                {SEVERITY_COLUMNS.into_iter().zip(severity_counts(&s.tallies))
                                    .map(|((name, class), count)| view! {
                                        <span class=format!("host-tally {}", if count > 0 { class } else { "" })>
                                            // An empty plate for the eye; the
                                            // zero is still read out.
                                            <b class:sr-only={count == 0}>{count}</b>
                                            <span class="sr-only">{format!(" {name}")}</span>
                                        </span>
                                    }).collect_view()}
                                <span class="host-scores">
                                    {
                                        let cells = framework_score_cells(&s.compliance);
                                        move || frameworks.get().into_iter().map(|column| {
                                            let cell = cells.iter().find(|(name, _, _)| *name == column);
                                            view! {
                                                <span class="host-score">
                                                    {cell.map(|&(name, score, band)| view! {
                                                        <span class="host-score-name">{name}" "</span>
                                                        <b class=band>{score}</b>
                                                    })}
                                                </span>
                                            }
                                        }).collect_view()
                                    }
                                </span>
                            </div>
                        }.into_any(),
                    }
                }}
            </div>

            <Show when=move || expanded.get()>
                <HostPanel
                    profile=profile_for_panel.clone()
                    scan=scan
                    conn=conn
                    history_key=history_key.clone()
                    on_connect=on_connect
                    on_disconnect=on_disconnect
                    on_scan=on_scan
                    on_edit=on_edit
                    on_delete=on_delete
                    on_remove_adhoc=on_remove_adhoc
                />
            </Show>
        </div>
    }
}
