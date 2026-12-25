//! Strip Board: An air traffic control board. Findings are paper strips in
//! coloured holders, sorted into bays, and the pages are latching keys along
//! the bottom. Its rules are in `designs/strip-board.css`.
//!
//! What the pen writes is always a value or a reason the app holds. The real
//! text is beside it for a screen reader, and stands in for it when the pen
//! lacks a character.

mod board;
mod pen;
#[cfg(test)]
mod tests;

use super::{ConfigureView, FindingsView};
use crate::components::{
    AreaMap, AreaStatus, FrameworkScores, RecentActivity, SecurityScore, live_counts,
};
use crate::state::AppState;
use crate::types::{ExceptionOutcome, Finding};
use crate::utils::{PluginFinding, severity_class, severity_label};
use hardener_types::StateSource;
use leptos::prelude::*;
use leptos_router::components::A;
use wasm_bindgen::JsCast;

/// Most strips one dashboard bay draws. The last one says how many more there
/// are and leads to the full list.
const BAY_LIMIT: usize = 24;

pub fn dashboard() -> AnyView {
    let app_state = expect_context::<AppState>();
    let sorted = Signal::derive(move || app_state.scan_results.with(|r| board::sort_findings(r)));
    let scanned = move || app_state.scan_results.with(|r| !r.is_empty());

    view! {
        <div class="sb-host">
            <div class="sb-host-paper">
                <header class="dashboard-header">
                    <div class="sb-cell sb-machine">
                        <span class="sb-label">"This machine"</span>
                        <h1>"Dashboard"</h1>
                    </div>
                    <p class="dashboard-subtitle sb-cell">
                        {move || match app_state.last_scan_completed_at.get() {
                            Some(stamp) => view! {
                                <span class="sb-label">"Last scanned "</span>
                                <span class="sb-value">{stamp}</span>
                            }.into_any(),
                            None => view! {
                                <span class="sb-label">"Last scan"</span>
                                <span class="sb-value">"None on record"</span>
                            }.into_any(),
                        }}
                    </p>
                </header>
                <SecurityScore/>
                {move || scanned().then(severity_counts)}
                <AreaMap/>
            </div>
        </div>
        <div class="sb-board">
            <div class="sb-column">
                <section class="sb-bay sb-needs" aria-labelledby="sb-needs-title">
                    <div class="sb-plate">
                        <h2 id="sb-needs-title">"Needs action"</h2>
                        <span class="sb-count">{move || sorted.with(|s| s.needs.len())}</span>
                        <p>{move || sorted.with(|s| !s.needs.is_empty())
                            .then_some("Open a strip to see the fix")}</p>
                    </div>
                    <div class="sb-rack">
                        {move || sorted.with(|s| bay(
                            &s.needs,
                            false,
                            app_state.scan_results.with(|r| board::nothing_open(r)),
                        ))}
                    </div>
                </section>
            </div>
            <div class="sb-column">
                <section class="sb-bay sb-accepted" aria-labelledby="sb-accepted-title">
                    <div class="sb-plate">
                        <h2 id="sb-accepted-title">"Accepted"</h2>
                        <span class="sb-count">{move || sorted.with(|s| s.accepted.len())}</span>
                        <p>{move || sorted.with(|s| !s.accepted.is_empty())
                            .then_some("Left alone by policy")}</p>
                    </div>
                    <div class="sb-rack">
                        {move || sorted.with(|s| bay(&s.accepted, true, if scanned() {
                            "No finding is covered by a policy exception.".to_string()
                        } else {
                            "Findings you accept are kept here with their reason.".to_string()
                        }))}
                    </div>
                </section>
                <div class="sb-bay sb-compliance">
                    <FrameworkScores/>
                    <Show when=move || app_state.compliance_reports.with(Vec::is_empty)>
                        <div class="sb-plate"><h2>"Compliance"</h2></div>
                        <div class="sb-rack">
                            <p class="sb-note">
                                {move || if scanned() {
                                    "This scan came without framework scores."
                                } else {
                                    "Each framework gets a strip here after a scan."
                                }}
                            </p>
                        </div>
                    </Show>
                </div>
            </div>
            <div class="sb-column">
                {hardened_bay(app_state)}
                {unmeasured_bay(app_state)}
                <RecentActivity/>
            </div>
        </div>
    }
    .into_any()
}

/// The counts at the right end of the top strip. Info is there only when the
/// scan has some, because no other part of the strip ranks it.
fn severity_counts() -> impl IntoView {
    let app_state = expect_context::<AppState>();
    let counts = app_state.scan_results.with(|r| live_counts(r));
    let entry = |class: &'static str, n: usize, word: &'static str| {
        view! {
            <li class=class>
                <i class="sb-chip" aria-hidden="true"></i>
                <b>{n}</b>
                {word}
            </li>
        }
    };
    view! {
        <ul class="sb-cell sb-counts" aria-label="Findings by severity">
            {entry("severity_critical", counts.critical, "critical")}
            {entry("severity_high", counts.high, "high")}
            {entry("severity_medium", counts.medium, "medium")}
            {entry("severity_low", counts.low, "low")}
            {(counts.info > 0).then(|| entry("severity_info", counts.info, "info"))}
            {entry("severity_exception", counts.excepted, "accepted")}
        </ul>
    }
}

/// The strips of one bay, or a note saying why it is empty.
fn bay(findings: &[PluginFinding], accepted: bool, empty: String) -> AnyView {
    if findings.is_empty() {
        return view! { <p class="sb-note">{empty}</p> }.into_any();
    }
    let more = findings.len().saturating_sub(BAY_LIMIT);
    view! {
        <ul class="sb-strips">
            {findings
                .iter()
                .take(BAY_LIMIT)
                .map(|(_, f)| strip(f, accepted))
                .collect::<Vec<_>>()}
            {(more > 0).then(|| view! {
                <li class="sb-more">
                    <A href="/analysis" attr:class="sb-strip">
                        {format!("{more} more on the Analysis page")}
                    </A>
                </li>
            })}
        </ul>
    }
    .into_any()
}

/// One finding as a strip. It opens the finding on the Analysis page.
fn strip(finding: &Finding, accepted: bool) -> AnyView {
    let app_state = expect_context::<AppState>();
    let title = finding.finding_title.clone();
    let body = match exception_reason(finding) {
        Some(reason) if accepted => {
            view! { <span class="sb-cell sb-reason">{pen::written(reason)}</span> }.into_any()
        }
        _ => value_cells(finding),
    };
    let chosen = finding.clone();
    let holder = if accepted {
        "severity_exception"
    } else {
        severity_class(finding.finding_severity)
    };
    let word = if accepted {
        "Accepted"
    } else {
        severity_label(finding.finding_severity)
    };
    view! {
        <li class=holder>
            <A
                href="/analysis"
                attr:class="sb-strip"
                on:click=move |_| app_state.selected_finding.set(Some(chosen.clone()))
            >
                <span class="sb-cap"><i class="sb-glyph" aria-hidden="true"></i>{word}</span>
                <span class="sb-paper">
                    <span class="sb-title">{title}</span>
                    {body}
                </span>
            </A>
        </li>
    }
    .into_any()
}

fn value_cells(finding: &Finding) -> AnyView {
    view! {
        <span class="sb-cell sb-now">
            <span class="sb-label">"Now "</span>
            <span class="sb-value">{finding.finding_current_value.clone()}</span>
        </span>
        <span class="sb-cell sb-should">
            <span class="sb-label">"Should be "</span>
            <span class="sb-value">{finding.finding_recommended_value.clone()}</span>
        </span>
        <span class="sb-cell sb-area">{finding.finding_category.to_string()}</span>
    }
    .into_any()
}

fn exception_reason(finding: &Finding) -> Option<&str> {
    match &finding.finding_exception {
        ExceptionOutcome::Applied(e) if !e.exception_reason.is_empty() => Some(&e.exception_reason),
        _ => None,
    }
}

/// Changes made in this session. The app keeps them until Done is pressed, so
/// the empty bay says where they go after that.
fn hardened_bay(app_state: AppState) -> impl IntoView {
    let changes = Memo::new(move |_| app_state.apply_results.with(|r| board::hardened(r)));
    let change_strip = |h: &board::Hardened| {
        let paper = match board::setting_and_value(&h.change) {
            Some((setting, value)) => view! {
                <span class="sb-title">{setting.to_string()}</span>
                <span class="sb-cell sb-should">
                    <span class="sb-label">"Set to "</span>{pen::written(value)}
                </span>
            }
            .into_any(),
            None => view! { <span class="sb-title">{h.change.clone()}</span> }.into_any(),
        };
        view! {
            <li class="sb-hardened">
                <span class="sb-strip">
                    <span class="sb-cap"><i class="sb-glyph" aria-hidden="true"></i>"Hardened"</span>
                    <span class="sb-paper">
                        {paper}
                        <span class="sb-cell sb-area">{h.area}</span>
                    </span>
                </span>
            </li>
        }
    };
    view! {
        <section class="sb-bay sb-done" aria-labelledby="sb-hardened-title">
            <div class="sb-plate">
                <h2 id="sb-hardened-title">"Hardened"</h2>
                <span class="sb-count">{move || changes.with(Vec::len)}</span>
                <p>"This session"</p>
            </div>
            <div class="sb-rack">
                {move || changes.with(|list| if list.is_empty() {
                    view! {
                        <p class="sb-note">
                            "No changes from this session to show. What a run changes stays here \
                             until you press Done."
                        </p>
                    }.into_any()
                } else {
                    view! {
                        <ul class="sb-strips">
                            {list.iter().map(change_strip).collect::<Vec<_>>()}
                        </ul>
                    }.into_any()
                })}
            </div>
        </section>
    }
}

/// Areas the scan has no result for. An empty bay here is the good case, and
/// the only place that may say so.
fn unmeasured_bay(app_state: AppState) -> impl IntoView {
    let areas = Memo::new(move |_| app_state.scan_results.with(|r| board::unmeasured(r)));
    view! {
        <section class="sb-bay sb-unmeasured" aria-labelledby="sb-unmeasured-title">
            <div class="sb-plate">
                <h2 id="sb-unmeasured-title">"Not measured"</h2>
                <span class="sb-count">{move || areas.with(Vec::len)}</span>
            </div>
            <div class="sb-rack">
                {move || areas.with(|list| if list.is_empty() {
                    view! { <p class="sb-note">"All nine areas gave a result."</p> }.into_any()
                } else {
                    view! {
                        <ul class="sb-strips">
                            {list.iter().map(unmeasured_strip).collect::<Vec<_>>()}
                        </ul>
                    }.into_any()
                })}
            </div>
        </section>
    }
}

/// A failed area is told apart from one nobody scanned, and has room for its
/// error.
fn unmeasured_strip(area: &board::Unmeasured) -> impl IntoView {
    let (holder, word) = if area.status == AreaStatus::Failed {
        ("sb-nodata area-failed", "Failed")
    } else {
        ("sb-nodata", "No result")
    };
    view! {
        <li class=holder>
            <span class="sb-strip">
                <span class="sb-cap"><i class="sb-glyph" aria-hidden="true"></i>{word}</span>
                <span class="sb-paper">
                    <span class="sb-title">{area.area}</span>
                    <span class="sb-cell sb-why">{area.reason.clone()}</span>
                </span>
            </span>
        </li>
    }
}

/// The console needs nothing the masthead does not already have.
pub fn masthead_part() -> AnyView {
    ().into_any()
}

/// The empty desk beside the findings, and the strip a dashboard click chose.
pub fn findings_part(view: FindingsView) -> AnyView {
    let app_state = expect_context::<AppState>();
    if let Some(finding) = app_state.selected_finding.get_untracked() {
        app_state.selected_finding.set(None);
        view.expanded.set(Some(finding.finding_id));
        request_animation_frame(show_open_strip);
    }
    let sources = move || {
        [StateSource::Running, StateSource::Saved]
            .into_iter()
            .filter(|s| {
                view.shown
                    .with(|f| f.iter().any(|(_, f)| f.finding_state_source == *s))
            })
            .filter_map(StateSource::meaning)
            .map(|line| view! { <p>{line}</p> })
            .collect::<Vec<_>>()
    };
    view! {
        <Show when=move || view.shown.with(|f| !f.is_empty())>
            <aside class="sb-desk" aria-label="Open strip">
                <p class="sb-desk-lead">"Pick a strip to open it here."</p>
                {sources}
            </aside>
        </Show>
    }
    .into_any()
}

/// Brings the strip opened from the dashboard into view in a long bay.
fn show_open_strip() {
    if let Some(row) = document()
        .query_selector(".finding-row.open")
        .ok()
        .flatten()
        && let Ok(row) = row.dyn_into::<web_sys::HtmlElement>()
    {
        row.scroll_into_view_with_bool(false);
    }
}

/// The head of an opened strip, with the reason of an exception in pen.
pub fn finding_part(finding: &Finding) -> AnyView {
    let reason = exception_reason(finding);
    let (holder, word) = match reason {
        Some(_) => ("severity_exception", "Accepted"),
        None => (
            severity_class(finding.finding_severity),
            severity_label(finding.finding_severity),
        ),
    };
    view! {
        <div class=format!("sb-opened {holder}")>
            <p class="sb-cap">
                <i class="sb-glyph" aria-hidden="true"></i>{word}
                <span class="sb-opened-area">{finding.finding_category.to_string()}</span>
            </p>
            <p class="sb-opened-title">{finding.finding_title.clone()}</p>
            {reason.and_then(pen::strokes).map(|note| view! {
                <p class="sb-opened-note" aria-hidden="true">{note}</p>
            })}
        </div>
    }
    .into_any()
}

/// The two bay heads over the area strips, and beside them the open findings
/// the chosen areas would act on, each with its old value struck out.
pub fn configure_part(view: ConfigureView) -> AnyView {
    let app_state = expect_context::<AppState>();
    let sorted = Signal::derive(move || app_state.scan_results.with(|r| board::sort_findings(r)));
    let chosen = move || {
        view.areas.with_value(|areas| {
            areas
                .iter()
                .filter(|a| a.on.get())
                .map(|a| a.id)
                .collect::<Vec<_>>()
        })
    };
    let total = view.areas.with_value(Vec::len);
    let run = Signal::derive(move || sorted.with(|s| board::in_run(&s.needs, &chosen())));
    let kept = move || sorted.with(|s| board::in_run(&s.accepted, &chosen()).len());
    let scanned = move || app_state.scan_results.with(|r| !r.is_empty());

    view! {
        <div class="sb-bay-heads" aria-hidden="true">
            <p class="sb-plate">
                <span>"Left out"</span>
                <span class="sb-count">{move || total - chosen().len()}</span>
            </p>
            <p class="sb-plate">
                <span>"In this run"</span>
                <span class="sb-count">{move || chosen().len()}</span>
            </p>
        </div>
        <section class="sb-bay sb-run" aria-labelledby="sb-run-title">
            <div class="sb-plate">
                <h2 id="sb-run-title">"Open in this run"</h2>
                <Show when=scanned>
                    <span class="sb-count">{move || run.with(Vec::len)}</span>
                </Show>
                <p>"From the last scan"</p>
            </div>
            <div class="sb-rack">
                {move || run.with(|list| (!list.is_empty()).then(|| view! {
                    <ul class="sb-strips">
                        {list.iter().map(|(_, f)| run_strip(f)).collect::<Vec<_>>()}
                    </ul>
                }))}
                <p class="sb-note">
                    {move || match (scanned(), run.with(Vec::is_empty)) {
                        (false, _) => "Nothing has been scanned since the app opened, so no \
                            values are known. The preview reads them itself.",
                        (true, true) => "The last scan found nothing open in these areas.",
                        (true, false) => "The preview lists what would really be written.",
                    }}
                </p>
                {move || Some(kept()).filter(|n| *n > 0).map(|n| view! {
                    <p class="sb-note">
                        {format!(
                            "{n} accepted finding{} left as {} by policy.",
                            if n == 1 { " is" } else { "s are" },
                            if n == 1 { "it is" } else { "they are" },
                        )}
                    </p>
                })}
            </div>
        </section>
    }
    .into_any()
}

/// A finding with its current value struck out and the new one written in.
fn run_strip(finding: &Finding) -> AnyView {
    view! {
        <li class=severity_class(finding.finding_severity)>
            <span class="sb-strip">
                <span class="sb-cap">
                    <i class="sb-glyph" aria-hidden="true"></i>
                    {severity_label(finding.finding_severity)}
                </span>
                <span class="sb-paper">
                    <span class="sb-title">{finding.finding_title.clone()}</span>
                    <span class="sb-cell sb-edit">
                        {pen::struck(&finding.finding_current_value)}
                        {pen::written(&finding.finding_recommended_value)}
                    </span>
                </span>
            </span>
        </li>
    }
    .into_any()
}

/// The board in small: The long strip, three bays and the console.
pub fn mini() -> AnyView {
    let strip = |x: i32, y: i32, w: i32, fill: &'static str| {
        view! {
            <path fill=fill d=format!("M{x} {y}h{w}v8h-{w}z")/>
            <path fill="#f3f8f8" d=format!("M{} {}h{}v6h-{}z", x + 10, y + 1, w - 14, w - 14)/>
            <path fill="#14201d" d=format!("M{} {}h{}v1.6h-{}z", x + 13, y + 3, w - 26, w - 26)/>
        }
    };
    view! {
        <svg viewBox="0 0 160 100" aria-hidden="true">
            <path fill="#577269" d="M0 0h160v100H0z"/>
            <path fill="#dbe3e0" d="M4 4h152v17H4z"/>
            <path fill="#f3f8f8" d="M5 5h147v15H5z"/>
            <path fill="#14201d" d="M8 8h16v7H8zM46 11h48v2H46zM8 17h140v.8H8z"/>
            <path fill="#40574f" d="M4 26h56v56H4zM64 26h46v56H64zM114 26h42v56h-42z"/>
            {strip(6, 28, 52, "#b52f27")}
            {strip(6, 38, 52, "#b52f27")}
            {strip(6, 48, 52, "#ea942f")}
            {strip(6, 58, 52, "#efd043")}
            {strip(6, 68, 52, "#86b9d0")}
            {strip(66, 28, 42, "#c6b3d3")}
            {strip(116, 28, 38, "#93cfa0")}
            {strip(116, 38, 38, "#93cfa0")}
            <path fill="none" stroke="#1b3c9c" stroke-width="1.6" stroke-linecap="round"
                d="M80 45q5 5 8 9q5-14 14-19"/>
            <path fill="#dbe3e0" d="M66 62h42v4H66zM66 68h42v4H66zM66 74h42v4H66z"/>
            <path fill="#374b45" d="M0 86h160v14H0z"/>
            <path fill="#dbe3e0" d="M4 89h16v8H4zM22 89h16v8H22zM40 89h16v8H40zM62 89h16v8H62zM80 89h16v8H80z"/>
            <path fill="#ffb52e" d="M6 90h12v2H6z"/>
            <path fill="#14201d" d="M130 89h26v8h-26z"/>
        </svg>
    }
    .into_any()
}
