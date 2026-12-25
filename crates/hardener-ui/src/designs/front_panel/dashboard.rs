//! The dashboard: The needle meter, the lamps by area, the activity slip and
//! one edgewise meter to each framework.

use super::geometry::{
    DIAL_CX, DIAL_CY, DIAL_R, dial_angle, dial_arc, dial_ticks, edge_pointer, edge_ticks, edge_y,
    needle_angle, polar,
};
use super::words::{band_note, count_lines, critical_note, matrix_note, meter_name, missing_line};
use super::{counter, lamp, machine_score};
use crate::components::{
    AreaStatus, AreaTile, LiveCounts, area_href, area_status_text, area_tile_class, area_tiles,
    calculate_all_scores, live_counts,
};
use crate::scan::{run_deep_scan, run_scan};
use crate::state::{AppState, unchecked_tally};
use crate::types::ComplianceFramework;
use crate::utils::{
    VERIFY_WITH_SUDO, VERIFY_WITH_SUDO_HINT, apply_change_summary, last_scanned_label, score_band,
    score_band_class, score_band_label, unchecked_honesty_line,
};
use leptos::prelude::*;
use leptos_router::components::A;

pub fn dashboard() -> AnyView {
    view! {
        <h1 class="sr-only">"Dashboard"</h1>
        {score_plate()}
        {area_plate()}
        {activity_plate()}
        {framework_plate()}
    }
    .into_any()
}

/// The three zones: From, to, the word printed under it and where, and class.
const ZONES: [(f64, f64, &str, f64, &str); 3] = [
    (0.0, 40.0, "Critical", 20.0, "fp-zone-critical"),
    (40.0, 70.0, "Needs attention", 53.0, "fp-zone-warning"),
    (70.0, 100.0, "Good", 87.0, "fp-zone-good"),
];

fn dial(score: impl Fn() -> Option<i32> + Send + Sync + 'static) -> impl IntoView {
    let tip = DIAL_CY - DIAL_R;
    view! {
        <svg class="fp-dial" viewBox="0 0 620 310" aria-hidden="true">
            {ZONES
                .iter()
                .enumerate()
                .map(|(i, &(from, to, word, at, class))| {
                    let id = format!("fp-zone-{i}");
                    let href = format!("#{id}");
                    view! {
                        <path class=format!("fp-zone {class}") d=dial_arc(from, to, DIAL_R - 9.0)/>
                        <path id=id fill="none" d=dial_arc(at - 25.0, at + 25.0, DIAL_R - 36.0)/>
                        <text class="fp-zone-word">
                            <textPath href=href startOffset="50%">{word}</textPath>
                        </text>
                    }
                })
                .collect_view()}
            <path class="fp-scale" d=dial_arc(0.0, 100.0, DIAL_R)/>
            <path class="fp-scale" d=dial_ticks(false)/>
            <path class="fp-scale fp-scale-tens" d=dial_ticks(true)/>
            {(0..=100)
                .step_by(10)
                .map(|value| {
                    let deg = dial_angle(f64::from(value));
                    let (x, y) = polar(DIAL_CX, DIAL_CY, DIAL_R + 26.0, deg);
                    view! {
                        <text
                            class="fp-dial-number"
                            x=format!("{x:.1}")
                            y=format!("{y:.1}")
                            transform=format!("rotate({deg:.1} {x:.1} {y:.1})")
                        >
                            {value}
                        </text>
                    }
                })
                .collect_view()}
            <text class="fp-dial-name" x=DIAL_CX y="140">"Score"</text>
            <text class="fp-dial-unit" x=DIAL_CX y="160">"out of 100"</text>
            <g
                class="fp-needle"
                style:transform=move || format!("rotate({:.2}deg)", needle_angle(score()))
                style:transform-origin=format!("{DIAL_CX}px {DIAL_CY}px")
            >
                <path class="fp-needle-shade" d=format!("M{} {DIAL_CY}V{}", DIAL_CX + 5.0, tip - 6.0)/>
                <path
                    class="fp-needle-blade"
                    d=format!(
                        "M{} {DIAL_CY}L{} {top}H{}L{} {DIAL_CY}Z",
                        DIAL_CX - 4.5, DIAL_CX - 1.3, DIAL_CX + 1.3, DIAL_CX + 4.5,
                        top = tip - 13.0,
                    )
                />
            </g>
            // Seen only where the window is taller than the scale.
            <circle class="fp-hub" cx=DIAL_CX cy=DIAL_CY r="24"/>
        </svg>
    }
}

fn score_plate() -> impl IntoView {
    let app_state = expect_context::<AppState>();
    let score = move || app_state.compliance_reports.with(|r| machine_score(r));
    let no_score = move || {
        if app_state.compliance_reports.with(Vec::is_empty) {
            (
                "No score yet",
                "A scan reads this machine's settings and changes nothing.",
            )
        } else {
            (
                "No score",
                "No control in these frameworks applies to this machine.",
            )
        }
    };
    let tally = move || unchecked_tally(&app_state.scan_results.get());
    let deep_running = app_state.deep_scan_running;

    view! {
        <section class="fp-plate fp-score" aria-label="Security score">
            <div class="fp-head">
                <h2>"Security score"</h2>
                <p class="dashboard-subtitle">
                    {move || last_scanned_label(app_state.last_scan_completed_at.get().as_deref())}
                </p>
            </div>
            <div class="fp-bezel">
                <div class="fp-glass">{dial(score)}</div>
                <div class="fp-cover">
                    {move || counter(score().map(|s| s.max(0) as usize), 3)}
                    {move || match score() {
                        Some(score) => view! {
                            <div class="fp-reading">
                                <p class="score-pill">{score_band_label(score_band(score))}</p>
                                <output class="score-number">
                                    {score}<span class="score-max">"/100"</span>
                                </output>
                            </div>
                        }
                        .into_any(),
                        None => view! {
                            <div class="fp-reading">
                                <p class="score-empty-title">{no_score().0}</p>
                                <p class="score-empty-hint">{no_score().1}</p>
                            </div>
                        }
                        .into_any(),
                    }}
                    {move || score().map(|score| view! {
                        <p class="fp-band-note">
                            {band_note(score)}
                            " "
                            {critical_note(live_counts(&app_state.scan_results.get()))}
                        </p>
                    })}
                </div>
            </div>
            <Show when=move || tally().total != 0>
                <p class="score-honesty">
                    {move || unchecked_honesty_line(tally())}
                    <Show when=move || tally().privilege_would_help()>
                        {VERIFY_WITH_SUDO_HINT}
                        <button
                            class="link-button"
                            on:click=move |_| run_deep_scan(app_state)
                            disabled=move || app_state.scan_in_progress()
                        >
                            {move || if deep_running.get() { "Scanning..." } else { VERIFY_WITH_SUDO }}
                        </button>
                    </Show>
                </p>
            </Show>
            // The stylesheet sets this key into the control module.
            <button
                class="btn btn-primary btn-large score-scan-btn"
                on:click=move |_| run_scan(app_state)
                disabled=move || app_state.scan_in_progress()
                aria-live="polite"
            >
                {move || if app_state.is_scanning.get() { "Scanning..." } else { "Run Security Scan" }}
            </button>
        </section>
    }
}

/// A column of lamps: Its name, its class and how to read its count.
type LampColumn = (&'static str, &'static str, fn(&LiveCounts) -> usize);

/// Info has a column only where a scan found some, because most find none.
fn lamp_columns(counts: LiveCounts) -> Vec<LampColumn> {
    let mut columns: Vec<LampColumn> = vec![
        ("Critical", "severity_critical", |c| c.critical),
        ("High", "severity_high", |c| c.high),
        ("Medium", "severity_medium", |c| c.medium),
        ("Low", "severity_low", |c| c.low),
    ];
    if counts.info > 0 {
        columns.push(("Info", "severity_info", |c| c.info));
    }
    columns
}

fn area_plate() -> impl IntoView {
    let app_state = expect_context::<AppState>();
    let tiles = move || area_tiles(&app_state.scan_results.get());
    let counts = move || live_counts(&app_state.scan_results.get());
    let any_scanned = move || tiles().iter().any(|t| t.status == AreaStatus::Scanned);

    view! {
        <section
            class="fp-plate area-map fp-areas"
            class:fp-areas-info=move || { counts().info > 0 }
            aria-labelledby="area-map-title"
        >
            <div class="fp-head">
                <h2 id="area-map-title">"Findings by area"</h2>
            </div>
            <div class="fp-lamp-head" aria-hidden="true">
                {move || lamp_columns(counts())
                    .into_iter()
                    .map(|(name, _, _)| view! { <span>{name}</span> })
                    .collect_view()}
            </div>
            <ul class="area-grid">
                {move || {
                    let columns = lamp_columns(counts());
                    tiles().into_iter().map(|tile| area_row(tile, &columns)).collect_view()
                }}
            </ul>
            <div class="fp-lamp-total" aria-hidden="true">
                <span>"Total"</span>
                {move || lamp_columns(counts())
                    .into_iter()
                    .map(|(_, _, read)| counter(any_scanned().then(|| read(&counts())), 1))
                    .collect_view()}
            </div>
            <div class="fp-foot">
                <A href="/analysis" attr:class="btn btn-secondary">"Open findings"</A>
                <p>{move || matrix_note(&tiles())}</p>
            </div>
        </section>
    }
}

/// One area: Its lamps where it was scanned, and a stamped tag that says why
/// not where it was not.
fn area_row(tile: AreaTile, columns: &[LampColumn]) -> impl IntoView + use<> {
    let lamps = (tile.status == AreaStatus::Scanned).then(|| {
        columns
            .iter()
            .map(|(_, class, read)| lamp(class, read(&tile.counts)))
            .collect_view()
    });
    let class = format!("area-tile {}", area_tile_class(&tile));
    let (href, status) = (area_href(&tile), area_status_text(&tile));
    let excepted = tile.counts.excepted;
    view! {
        <li class=class data-area=tile.id>
            <A href=href attr:class="area-tile-link">
                <span class="area-name">{tile.name}</span>
                <span class="fp-lamps" aria-hidden="true">{lamps}</span>
                <span class="area-status">
                    {status}
                    {(excepted > 0).then(|| view! {
                        <span class="area-excepted">{format!(", {excepted} excepted")}</span>
                    })}
                </span>
            </A>
        </li>
    }
}

fn activity_plate() -> impl IntoView {
    let app_state = expect_context::<AppState>();
    let last_apply = move || app_state.apply_results.get().last().cloned();
    let has_scan = move || !app_state.scan_results.with(Vec::is_empty);
    let finding_count = move || {
        app_state
            .scan_results
            .with(|results| results.iter().map(|r| r.scan_findings.len()).sum::<usize>())
    };
    let score_line = move || {
        app_state
            .compliance_reports
            .with(|r| machine_score(r))
            .map(|score| format!("Score {score}, {}", score_band_label(score_band(score))))
    };

    view! {
        <section class="fp-plate recent-activity fp-activity" aria-labelledby="fp-activity-title">
            <h2 id="fp-activity-title">"Recent activity"</h2>
            <div class="fp-paper">
                <Show
                    when=move || has_scan() || last_apply().is_some()
                    fallback=|| view! {
                        <div class="empty-state">
                            <p class="empty-state-title">"No activity yet"</p>
                            <p class="empty-state-hint">"Run a security scan to see activity here."</p>
                        </div>
                    }
                >
                    <ul class="activity-list">
                        <Show when=has_scan>
                            <li class="activity-item">
                                <span class="activity-title">"Security Scan"</span>
                                {move || app_state.last_scan_completed_at.get().map(|stamp| view! {
                                    <span>{stamp}</span>
                                })}
                                {move || score_line().map(|line| view! { <span>{line}</span> })}
                                <span>
                                    {move || {
                                        let n = finding_count();
                                        format!("{n} finding{} detected", if n == 1 { "" } else { "s" })
                                    }}
                                </span>
                                {move || count_lines(live_counts(&app_state.scan_results.get()))
                                    .into_iter()
                                    .map(|line| view! { <span>{line}</span> })
                                    .collect_view()}
                                {move || missing_line(&area_tiles(&app_state.scan_results.get()))
                                    .map(|line| view! { <span>{line}</span> })}
                            </li>
                        </Show>
                        {move || last_apply().map(|result| view! {
                            <li class="activity-item">
                                <span class="activity-title">
                                    {if result.apply_success { "Hardening Applied" } else { "Hardening Failed" }}
                                </span>
                                <span>{apply_change_summary(&result)}</span>
                            </li>
                        })}
                    </ul>
                </Show>
            </div>
            <div class="fp-activity-keys">
                <Show when=has_scan>
                    <A href="/analysis" attr:class="btn btn-secondary">"View scan"</A>
                </Show>
                <Show when=move || last_apply().is_some()>
                    <A href="/hardening" attr:class="btn btn-secondary">"Hardening History"</A>
                </Show>
            </div>
        </section>
    }
}

/// What one edgewise meter shows. `score` is `None` where nothing was
/// measured, and `detail` then says why.
struct Reading {
    name: &'static str,
    score: Option<f64>,
    detail: String,
    unassessed: usize,
    excluded: usize,
}

fn framework_plate() -> impl IntoView {
    let app_state = expect_context::<AppState>();
    let readings = move || {
        let reports = app_state.compliance_reports.get();
        if reports.is_empty() {
            return ComplianceFramework::ALL
                .iter()
                .map(|&framework| Reading {
                    name: meter_name(framework),
                    score: None,
                    detail: "no scan".to_string(),
                    unassessed: 0,
                    excluded: 0,
                })
                .collect::<Vec<_>>();
        }
        calculate_all_scores(&reports)
            .1
            .into_iter()
            .zip(&reports)
            .map(|(row, report)| Reading {
                name: meter_name(report.report_framework),
                score: row.score,
                detail: match row.score {
                    Some(_) => format!("{} of {}", row.passing, row.total),
                    None => "n/a".to_string(),
                },
                unassessed: row.manual_review,
                excluded: row.excluded,
            })
            .collect()
    };

    view! {
        <section class="fp-plate framework-scores fp-frameworks" aria-labelledby="framework-scores-title">
            <div class="fp-head">
                <h2 id="framework-scores-title">"Compliance by framework"</h2>
                <p>"Controls passed, per cent"</p>
            </div>
            <div class="fp-meters">
                <div class="fp-meter-legend" aria-hidden="true">
                    {[100.0, 70.0, 40.0, 0.0]
                        .into_iter()
                        .map(|mark| view! {
                            <i style:top=format!("{:.1}%", edge_y(mark) / 1.4)>{mark}</i>
                        })
                        .collect_view()}
                </div>
                <div class="fp-meter-rows" aria-hidden="true">
                    <span>"Per cent"</span>
                    <span>"Passed"</span>
                    <span>"Unassessed"</span>
                    <span>"Excluded"</span>
                </div>
                <ul class="compliance-list">
                    {move || readings().into_iter().map(framework_meter).collect_view()}
                </ul>
            </div>
        </section>
    }
}

fn framework_meter(reading: Reading) -> impl IntoView {
    let band = match reading.score {
        Some(score) => score_band_class(score_band(score.round() as i32)),
        None => "compliance-unscored",
    };
    let zone = |from: f64, to: f64| format!("M33 {:.1}V{:.1}", edge_y(from), edge_y(to));
    view! {
        <li class=format!("compliance-item {band}")>
            <span class="fp-edge" aria-hidden="true">
                <svg viewBox="0 0 36 140" preserveAspectRatio="none">
                    <path class="fp-zone-critical" d=zone(0.0, 40.0)/>
                    <path class="fp-zone-warning" d=zone(40.0, 70.0)/>
                    <path class="fp-zone-good" d=zone(70.0, 100.0)/>
                    <path class="fp-scale" d=edge_ticks(false)/>
                    <path class="fp-scale fp-scale-tens" d=edge_ticks(true)/>
                    <path class="fp-edge-pointer" d=edge_pointer(reading.score)/>
                </svg>
            </span>
            <span class="compliance-name">{reading.name}</span>
            <span class="compliance-score">
                {match reading.score {
                    Some(score) => view! { {format!("{score:.0}")}<span class="sr-only">"%"</span> }.into_any(),
                    None => view! { "Not scored" }.into_any(),
                }}
            </span>
            <span class="compliance-detail">{reading.detail}</span>
            <span class="compliance-notes">
                {(reading.unassessed == 0 && reading.score.is_some())
                    .then(|| view! { <span class="fp-no-unassessed" aria-hidden="true">"0"</span> })}
                {(reading.unassessed != 0).then(|| view! {
                    <span class="compliance-manual" title="Controls this build has no check for. Counted as unmet, not as failed.">
                        {reading.unassessed}<span class="sr-only">" unassessed"</span>
                    </span>
                })}
                {(reading.excluded != 0).then(|| view! {
                    <span class="compliance-excluded" title="Controls declared not applicable in configuration. These leave the score's denominator.">
                        {reading.excluded}<span class="sr-only">" excluded by policy"</span>
                    </span>
                })}
            </span>
        </li>
    }
}
