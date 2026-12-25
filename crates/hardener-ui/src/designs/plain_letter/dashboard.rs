//! The Dashboard as a letter: What the machine scores, what needs attention and
//! what was not measured, then the nine areas and the frameworks as tables.

use super::words::{
    Mark, Run, Unmeasured, count, findings_sentence, framework_name, needing_attention,
    score_sentence,
};
use super::written;
use crate::components::{
    AreaStatus, AreaTile, LiveCounts, RecentActivity, area_href, area_status_text, area_tile_class,
    area_tiles, calculate_all_scores, live_counts,
};
use crate::scan::{run_deep_scan, run_scan};
use crate::state::{AppState, unchecked_tally};
use crate::types::{ScanResult, Severity};
use crate::utils::{
    ScoreBand, VERIFY_WITH_SUDO, VERIFY_WITH_SUDO_HINT, last_scanned_label, score_band,
    score_band_class, score_band_label, severity_label, unchecked_honesty_line,
};
use leptos::prelude::*;
use leptos_router::components::A;

/// Findings one row of the table names before it counts the rest.
const NAMED_FINDINGS: usize = 4;

pub fn dashboard() -> AnyView {
    let app_state = expect_context::<AppState>();
    let results = app_state.scan_results;
    let scanned = move || results.with(|r| !r.is_empty());
    let counts = move || results.with(|r| live_counts(r));
    let unmeasured = move || results.with(|r| Unmeasured::of(&area_tiles(r)));
    let has_gap = move || scanned() && unmeasured().total() != 0;
    let tally = move || results.with(|r| unchecked_tally(r));
    let score = Signal::derive(move || {
        app_state
            .compliance_reports
            .with(|reports| (!reports.is_empty()).then(|| calculate_all_scores(reports).0))
    });

    let opening = move || {
        if !scanned() {
            return written(before_a_scan(
                app_state.scan_in_progress(),
                app_state.last_scan_completed_at.get().is_some(),
            ));
        }
        let mut runs = score_sentence(score.get());
        runs.extend(findings_sentence(
            counts(),
            area_tiles(&[]).len(),
            unmeasured().total(),
            tally().total,
        ));
        written(runs)
    };
    let fixable = move || {
        scanned()
            .then(|| needing_attention(counts()))
            .filter(|n| *n > 0)
    };
    let scan_class = move || {
        if fixable().is_some() {
            "btn score-scan-btn"
        } else {
            "btn btn-primary score-scan-btn"
        }
    };

    view! {
        <div class="pl-letter">
            <h1 class="sr-only">"Dashboard"</h1>
            <div class="pl-line pl-opening">
                <p class="pl-say">{opening}</p>
                <div class="pl-margin">
                    {move || score_reading(score.get())}
                    <p class="dashboard-subtitle">
                        {move || last_scanned_label(app_state.last_scan_completed_at.get().as_deref())}
                    </p>
                </div>
            </div>

            <div class="pl-line">
                <div>
                    <Show when=has_gap>
                        <p class="pl-say">{move || written(unmeasured().sentence())}</p>
                    </Show>
                    <div class="pl-actions">
                        {move || fixable().map(|n| view! {
                            <A href="/hardening" attr:class="btn btn-primary">{fix_label(n)}</A>
                        })}
                        <button
                            class=scan_class
                            on:click=move |_| run_scan(app_state)
                            disabled=move || app_state.scan_in_progress()
                            aria-live="polite"
                        >
                            {move || if app_state.is_scanning.get() { "Scanning..." } else { "Run Security Scan" }}
                        </button>
                    </div>
                </div>
                <div class="pl-margin">
                    {move || has_gap().then(|| unmeasured().names().into_iter()
                        .map(|line| view! { <p>{line}</p> }).collect::<Vec<_>>())}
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
                                    {move || if app_state.deep_scan_running.get() { "Scanning..." } else { VERIFY_WITH_SUDO }}
                                </button>
                            </Show>
                        </p>
                    </Show>
                </div>
            </div>

            <div class="pl-tables">
                <section
                    class="area-map"
                    class:is-scanning=move || app_state.scan_in_progress()
                    aria-labelledby="area-map-title"
                >
                    <div class="pl-area-head">
                        <h2 id="area-map-title">"Nine areas"</h2>
                        <span aria-hidden="true">"What the scan found"</span>
                        <span aria-hidden="true">"Severity"</span>
                    </div>
                    <ul class="area-grid">
                        {move || results.with(|r| {
                            area_tiles(r).iter().map(|tile| area_row(tile, r)).collect::<Vec<_>>()
                        })}
                    </ul>
                </section>
                <div class="pl-side">
                    <Frameworks/>
                    <RecentActivity/>
                </div>
            </div>
        </div>
    }
    .into_any()
}

fn fix_label(findings: usize) -> String {
    match findings {
        1 => "Fix the finding in Hardening".to_string(),
        n => format!("Fix the {} in Hardening", count(n, "finding")),
    }
}

/// The opening when no result is loaded. A scan from an earlier run of the app
/// is in the history, but its findings are not on this page.
fn before_a_scan(scanning: bool, scanned_before: bool) -> Vec<Run> {
    let text = match (scanning, scanned_before) {
        (true, _) => "The scan is reading this machine now. It changes nothing.",
        (false, true) => {
            "No scan has run since the app started, so this page has nothing to tell you yet. \
             A scan reads this machine's settings and changes nothing."
        }
        (false, false) => {
            "This machine has not been scanned yet, so nothing is known about it. \
             A scan reads its settings and changes nothing."
        }
    };
    vec![Run {
        mark: Mark::None,
        text: text.to_string(),
    }]
}

/// The score in the margin, with its band and a ruler under it.
fn score_reading(score: Option<i32>) -> AnyView {
    let Some(score) = score else {
        return view! { <p class="score-empty-title">"No score yet"</p> }.into_any();
    };
    let band = score_band(score);
    view! {
        <div class="score-reading">
            <output class="score-number">{score}<span class="score-max">"/100"</span></output>
            <p class="score-pill">{score_band_label(band)}</p>
        </div>
        {score_ruler(score, band)}
    }
    .into_any()
}

/// The score inked along a ruler from 0 to 100 with the two band limits.
/// Decorative: The number and the band stand above it.
fn score_ruler(score: i32, band: ScoreBand) -> impl IntoView {
    let at = |value: i32| 6.0 + f64::from(value.clamp(0, 100)) * 3.48;
    let end = at(score);
    let class_for = |b: ScoreBand| if b == band { "pl-here" } else { "" };
    view! {
        <svg class="pl-ruler" viewBox="0 0 360 62" aria-hidden="true">
            <path class="pl-thin" d="M6 20C90 18.500 200 21.500 354 19.500M6 14v12M145.200 14v12M249.600 14v12M354 14v12"/>
            <path class="pl-thick" d=format!("M6 20.500C{} 17 {} 23 {end} 19.500", end * 0.3, end * 0.6)/>
            <path class="pl-tick" d=format!("M{} 1L{end} 12L{} 0", end - 7.0, end + 8.0)/>
            <text x="6" y="42">"0"</text>
            <text x="145" y="42">"40"</text>
            <text x="250" y="42">"70"</text>
            <text class="pl-end" x="354" y="42">"100"</text>
            <text x="75" y="59" class=class_for(ScoreBand::Critical)>"critical"</text>
            <text x="197" y="59" class=class_for(ScoreBand::Warning)>"needs attention"</text>
            <text x="302" y="59" class=class_for(ScoreBand::Good)>"good"</text>
        </svg>
    }
}

/// One area: Its name, each finding by title and how severe it is.
fn area_row(tile: &AreaTile, results: &[ScanResult]) -> AnyView {
    let (id, name, href) = (tile.id, tile.name, area_href(tile));
    let found = findings_of(tile, results);
    let rest = found.len().saturating_sub(NAMED_FINDINGS);
    let lines: Vec<_> = found
        .into_iter()
        .take(NAMED_FINDINGS)
        .map(|(title, mark, label)| {
            view! {
                <span class="pl-found">
                    <span><span class=mark.class()>{title}</span></span>
                    <span class="pl-grade">{label}</span>
                </span>
            }
        })
        .collect();
    // An area nobody measured says why, and never looks like a clean one.
    let status = lines.is_empty().then(|| {
        let text = area_status_text(tile);
        let grade = if tile.status == AreaStatus::Scanned {
            "None"
        } else {
            "Unknown"
        };
        view! {
            <span class="pl-found area-status">
                <span>{text}</span>
                <span class="pl-grade">{grade}</span>
            </span>
        }
    });
    view! {
        <li class=format!("area-tile {}", area_tile_class(tile)) data-area=id>
            <A href=href attr:class="area-tile-link">
                <span class="area-name">{name}</span>
                <span class="pl-findings">
                    {lines}
                    {status}
                    {(rest > 0).then(|| view! {
                        <span class="pl-found"><span>{format!("and {rest} more")}</span></span>
                    })}
                </span>
            </A>
        </li>
    }
    .into_any()
}

/// The findings of one area, worst first, with the excepted ones last.
fn findings_of(tile: &AreaTile, results: &[ScanResult]) -> Vec<(String, Mark, &'static str)> {
    let rank = |severity| match severity {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low => 3,
        Severity::Info => 4,
    };
    if tile.status != AreaStatus::Scanned || tile.counts == LiveCounts::default() {
        return Vec::new();
    }
    let mut found: Vec<_> = results
        .iter()
        .filter(|r| hardener_types::plugin_id_named_by(r.scan_plugin_id.as_str(), tile.id))
        .flat_map(|r| &r.scan_findings)
        .map(|f| {
            let title = f.finding_title.clone();
            if f.is_policy_excepted() {
                (5, (title, Mark::Excepted, "Excepted"))
            } else {
                let severity = f.finding_severity;
                let label = severity_label(severity);
                (rank(severity), (title, Mark::from(severity), label))
            }
        })
        .collect();
    found.sort_by_key(|(rank, _)| *rank);
    found.into_iter().map(|(_, finding)| finding).collect()
}

/// Every framework, best first. A framework without applicable controls has no
/// score, so it comes last and says so.
#[component]
fn Frameworks() -> impl IntoView {
    let app_state = expect_context::<AppState>();
    let rows = move || {
        let mut scores = calculate_all_scores(&app_state.compliance_reports.get()).1;
        let worth = |score: Option<f64>| score.unwrap_or(-1.0);
        scores.sort_by(|a, b| worth(b.score).total_cmp(&worth(a.score)));
        scores
    };

    view! {
        <Show when=move || app_state.compliance_reports.with(|r| !r.is_empty())>
            <section class="framework-scores" aria-labelledby="framework-scores-title">
                <div class="pl-framework-head">
                    <h2 id="framework-scores-title">"Frameworks"</h2>
                    <span aria-hidden="true">"Controls passed"</span>
                </div>
                <ul class="compliance-list">
                    {move || rows().into_iter().map(|row| {
                        let band = row.score.map_or("compliance-unscored", |score| {
                            score_band_class(score_band(score.round() as i32))
                        });
                        let (score, detail) = row.score.map_or_else(
                            || ("Not scored".to_string(), "no applicable controls".to_string()),
                            |score| (format!("{score:.0}%"), format!("{} of {}", row.passing, row.total)),
                        );
                        view! {
                            <li class=format!("compliance-item {band}")>
                                <span class="compliance-name">{framework_name(row.name)}</span>
                                <span class="compliance-score">{score}</span>
                                <span class="compliance-detail">{detail}</span>
                                <span class="compliance-notes">
                                    {(row.manual_review != 0).then(|| view! {
                                        <span class="compliance-manual">{format!("{} unassessed", row.manual_review)}</span>
                                    })}
                                    {(row.excluded != 0).then(|| view! {
                                        <span class="compliance-excluded">{format!("{} excluded by policy", row.excluded)}</span>
                                    })}
                                </span>
                            </li>
                        }
                    }).collect::<Vec<_>>()}
                </ul>
            </section>
        </Show>
    }
}
