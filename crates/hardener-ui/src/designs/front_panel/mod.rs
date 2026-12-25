//! Front Panel: A laboratory instrument of the 1970s, bolted into a rack. The
//! control module at the left holds the page selector and the condition of the
//! machine, and every page is a set of plates beside it. Its rules are in
//! `designs/front-panel.css`.

mod dashboard;
mod geometry;
mod words;

use super::{ConfigureView, FindingsView};
use crate::components::{LiveCounts, area_tiles, calculate_all_scores, live_counts};
use crate::state::AppState;
use crate::types::{ComplianceReport, Finding};
use crate::utils::{score_band, score_band_label, severity_class, severity_label};
use geometry::Selector;
use leptos::prelude::*;
use leptos_router::hooks::use_location;

pub use dashboard::dashboard;

/// The pages in the order their links are printed.
const PAGES: [&str; 7] = [
    "/",
    "/analysis",
    "/hardening",
    "/fleet",
    "/fleet-apply",
    "/scheduler",
    "/settings",
];

/// The protection levels in the order their buttons are printed.
const LEVELS: [&str; 4] = ["baseline", "secure", "high", "custom"];

const PAGE_SELECTOR: Selector = Selector {
    items: PAGES.len(),
    row: 35.0,
    radius: 41.0,
    cx: 45.0,
    spread: 63.0,
    legend: 108.0,
};

const LEVEL_SELECTOR: Selector = Selector {
    items: LEVELS.len(),
    row: 56.0,
    radius: 54.0,
    cx: 57.0,
    spread: 46.0,
    legend: 134.0,
};

fn page_position(path: &str) -> Option<usize> {
    let path = if path.len() > 1 {
        path.trim_end_matches('/')
    } else {
        path
    };
    PAGES.iter().position(|page| *page == path)
}

/// A rotary knob pointing at one line of the legend beside it. A drawing: The
/// links or buttons that are the legend do the work.
fn knob(
    selector: Selector,
    class: &'static str,
    position: impl Fn() -> Option<usize> + Send + Sync + 'static,
) -> impl IntoView {
    let (cx, cy, r) = (selector.cx, selector.height() / 2.0, selector.radius);
    let glint = r - 10.0;
    let leaders = selector.leaders();
    let knurl = selector.knurl();
    let view_box = format!("0 0 {} {}", selector.legend, selector.height());
    let turn = move || format!("rotate({:.1}deg)", selector.angle(position()));
    view! {
        <svg class=format!("fp-knob {class}") viewBox=view_box aria-hidden="true">
            <path class="fp-leader" d=leaders/>
            <circle class="fp-shade" cx=cx cy=cy + 6.0 r=r + 1.0/>
            <circle class="fp-skirt" cx=cx cy=cy r=r/>
            <g
                class="fp-turn"
                style:transform=turn
                style:transform-origin=format!("{cx}px {cy}px")
            >
                <path class="fp-knurl" d=knurl/>
                <circle class="fp-cap" cx=cx cy=cy r=r - 9.0/>
                <path class="fp-mark" d=format!("M{cx} {}V{}", cy - r + 3.0, cy - r * 0.28)/>
            </g>
            <path
                class="fp-glint"
                d=format!("M{} {}A{glint} {glint} 0 0 1 {} {}", cx - glint, cy - 4.0, cx + glint, cy - 4.0)
            />
        </svg>
    }
}

/// The score of the machine, or nothing where no framework could be scored.
/// The shared sum gives 0 for both, and a needle at 0 claims a measurement.
fn machine_score(reports: &[ComplianceReport]) -> Option<i32> {
    let (score, frameworks) = calculate_all_scores(reports);
    frameworks
        .iter()
        .any(|framework| framework.score.is_some())
        .then_some(score)
}

/// A counter with one wheel to a digit. The number is always in words nearby.
fn counter(value: Option<usize>, width: usize) -> impl IntoView {
    view! {
        <span class="fp-drum" aria-hidden="true">
            {words::wheels(value, width)
                .into_iter()
                .map(|digit| view! { <b>{digit}</b> })
                .collect_view()}
        </span>
    }
}

/// A lamp with its count in it, or an unlit one for none.
fn lamp(class: &str, n: usize) -> impl IntoView + use<> {
    let class = if n == 0 { "fp-lamp-off" } else { class };
    view! { <i class=format!("fp-lamp {class}")>{(n > 0).then_some(n)}</i> }
}

/// The page selector, the condition of the machine and the time of its last
/// scan. The last two are hidden from a screen reader, which has the posture
/// strip with the same readings. The stylesheet hides that strip from view.
pub fn masthead_part() -> AnyView {
    let app_state = expect_context::<AppState>();
    let path = use_location().pathname;
    let score = move || app_state.compliance_reports.with(|r| machine_score(r));
    let tiles = move || area_tiles(&app_state.scan_results.get());
    let without_result = move || words::areas_without_result(&tiles());
    // Nothing is known where no area has a result, and an unlit lamp must not
    // pass for a clean one.
    let live = move |read: fn(&LiveCounts) -> usize| {
        let tiles = tiles();
        (words::areas_without_result(&tiles) < tiles.len())
            .then(|| read(&live_counts(&app_state.scan_results.get())))
    };
    let severity = move |word: &'static str, class: &'static str, read| {
        move || {
            let n = live(read);
            view! { {lamp(class, n.unwrap_or(0))} {words::severity_line(n, word)} }
        }
    };

    view! {
        {knob(PAGE_SELECTOR, "fp-knob-pages", move || page_position(&path.get()))}
        <div class="fp-condition" aria-hidden="true">
            <p class="fp-condition-title">"Condition"</p>
            <p class="fp-condition-score">
                <span>"Score"</span>
                {move || counter(score().map(|s| s.max(0) as usize), 2)}
                <span>
                    {move || score().map_or("None", |s| score_band_label(score_band(s)))}
                </span>
            </p>
            <p>{severity("critical", "severity_critical", |c| c.critical)}</p>
            <p>{severity("high", "severity_high", |c| c.high)}</p>
            <p>
                {move || lamp("fp-lamp-none", without_result())}
                {move || if without_result() == 1 { "area with no result" } else { "areas with no result" }}
            </p>
            <p>
                <i
                    class="fp-lamp fp-lamp-off"
                    class:fp-lamp-busy=move || app_state.scan_in_progress()
                ></i>
                {move || if app_state.scan_in_progress() { "Scanner running" } else { "Scanner idle" }}
            </p>
        </div>
        <p class="fp-stamp" aria-hidden="true">
            "Last scanned"
            <b>
                {move || app_state
                    .last_scan_completed_at
                    .get()
                    .unwrap_or_else(|| "No scan on record".to_string())}
            </b>
        </p>
    }
    .into_any()
}

/// The plate a finding prints on, while none is open.
pub fn findings_part(view: FindingsView) -> AnyView {
    let nothing_open = move || {
        view.expanded.with(|open| {
            view.shown.with(|shown| {
                !shown.is_empty()
                    && !shown
                        .iter()
                        .any(|(_, f)| Some(&f.finding_id) == open.as_ref())
            })
        })
    };
    view! {
        <Show when=nothing_open>
            <div class="fp-printer" aria-hidden="true">
                <div class="fp-paper">
                    <p>"Press a finding to print it here."</p>
                </div>
            </div>
        </Show>
    }
    .into_any()
}

/// The head of the plate an open finding prints on.
pub fn finding_part(finding: &Finding) -> AnyView {
    let (class, word) = if finding.is_policy_excepted() {
        ("severity_exception", "Exception")
    } else {
        (
            severity_class(finding.finding_severity),
            severity_label(finding.finding_severity),
        )
    };
    view! {
        <div class="fp-finding-head">
            <h2>{finding.finding_title.clone()}</h2>
            <span class=format!("fp-lens {class}")>{word}</span>
        </div>
    }
    .into_any()
}

/// The level knob, and the sheet that waits for a preview.
pub fn configure_part(view: ConfigureView) -> AnyView {
    let chosen = move || {
        view.areas.with_value(|areas| {
            areas
                .iter()
                .filter(|area| area.on.get())
                .map(|area| area.name)
                .collect::<Vec<_>>()
        })
    };
    let level = move || {
        view.profile
            .with(|p| LEVELS.iter().position(|level| *level == p.as_str()))
    };
    view! {
        {knob(LEVEL_SELECTOR, "fp-knob-levels", level)}
        <div class="fp-order" aria-hidden="true">
            <p class="fp-order-title">"Preview"</p>
            <p class="fp-order-state">
                {move || if view.locked.get() { "Reading the settings" } else { "Not previewed" }}
            </p>
            <div class="fp-paper">
                {move || {
                    let areas = chosen();
                    if areas.is_empty() {
                        view! { <p>"Switch on an area to preview it."</p> }.into_any()
                    } else {
                        view! {
                            <p>"A preview prints every change these areas would make:"</p>
                            <ul>
                                {areas.into_iter().map(|name| view! { <li>{name}</li> }).collect_view()}
                            </ul>
                        }
                        .into_any()
                    }
                }}
            </div>
        </div>
    }
    .into_any()
}

/// The control module, the needle meter, three rows of lamps, the slip of
/// paper and the edgewise meters.
pub fn mini() -> AnyView {
    view! {
        <svg viewBox="0 0 160 100" aria-hidden="true">
            <path fill="#46524b" d="M0 0h160v100H0z"/>
            <path fill="#76837a" d="M0 0h4v100H0zM156 0h4v100h-4z"/>
            <path fill="#1d4167" d="M5 2h31v96H5z"/>
            <path fill="#bcc7ba" d="M37.5 2H106v55H37.5zM107.5 2H155v55h-47.5zM64 58.5h91V98H64z"/>
            <path fill="#cfd7cd" d="M37.5 58.5h25V98h-25z"/>
            <path fill="#c3cbc5" d="M8 6h25v6H8z"/>
            <circle cx="13" cy="31" r="5.5" fill="#1f2927"/>
            <path stroke="#ffffff" stroke-width="1.2" d="M13 31l4-3.5"/>
            <path fill="#f0f4f1" d="M21 21h12v4H21z"/>
            <path fill="#9db1c4" d="M22 28.5h9v1.5h-9zM22 33.5h10v1.5H22zM22 38.5h8v1.5h-8zM22 43.5h9v1.5h-9z"/>
            <path fill="none" stroke="#ffffff" stroke-width="0.7" d="M8.5 52h24v24h-24z"/>
            <circle cx="13" cy="58" r="1.9" fill="#e8593b"/>
            <circle cx="13" cy="64" r="1.9" fill="#f2942a"/>
            <circle cx="13" cy="70" r="1.9" fill="#f0f4f1"/>
            <path fill="#f3c222" d="M8 86h25v8H8z"/>
            <path fill="#26312e" d="M41 6h61.5v47H41z"/>
            <path fill="#f0f4f1" d="M43 8h57.5v31H43z"/>
            <path fill="none" stroke="#c8412a" stroke-width="2.5" d="M48.5 27A29 29 0 0 1 64 15.2"/>
            <path fill="none" stroke="#f0bd1f" stroke-width="2.5" d="M64 15.2A29 29 0 0 1 83.5 16.5"/>
            <path fill="none" stroke="#2c6aa0" stroke-width="2.5" d="M83.5 16.5A29 29 0 0 1 95 27"/>
            <path stroke="#17231f" stroke-width="1.4" d="M74 39l10.5-24.5"/>
            <path fill="#1d4167" d="M43 40.5h57.5V51H43z"/>
            <path fill="#161e1c" d="M46 42.5h14v6.5H46z"/>
            <path stroke="#26312e" stroke-width="0.6" d="M111 16h40M111 25h40M111 34h40M111 43h40"/>
            <path fill="#46524b" d="M111 11h13v1.5h-13zM111 20h10v1.5h-10zM111 29h14v1.5h-14zM111 38h9v1.5h-9zM111 48h12v1.5h-12z"/>
            <circle cx="131" cy="11.5" r="2.4" fill="#e8593b"/>
            <circle cx="138" cy="11.5" r="2.4" fill="#f2942a"/>
            <circle cx="131" cy="20.5" r="2.4" fill="#e8593b"/>
            <circle cx="138" cy="29.5" r="2.4" fill="#f2942a"/>
            <circle cx="145" cy="38.5" r="2.4" fill="#f6cb2d"/>
            <path fill="#1d4167" d="M131 46.5h16v4h-16z"/>
            <path fill="#1b2422" d="M41 64h18v3H41z"/>
            <path fill="#f7faf8" d="M42.5 66h15v24h-15z"/>
            <path fill="#8d9a90" d="M45 71h9v1.2h-9zM45 75h7v1.2h-7zM45 79h9v1.2h-9zM45 83h6v1.2h-6z"/>
            <path fill="#26312e" d="M70 64h6v26h-6zM80 64h6v26h-6zM90 64h6v26h-6zM100 64h6v26h-6zM110 64h6v26h-6zM120 64h6v26h-6zM130 64h6v26h-6zM140 64h6v26h-6z"/>
            <path fill="#f0f4f1" d="M71.2 65.5h3.6v23h-3.6zM81.2 65.5h3.6v23h-3.6zM91.2 65.5h3.6v23h-3.6zM101.2 65.5h3.6v23h-3.6zM111.2 65.5h3.6v23h-3.6zM121.2 65.5h3.6v23h-3.6zM131.2 65.5h3.6v23h-3.6zM141.2 65.5h3.6v23h-3.6z"/>
            <path stroke="#b93820" stroke-width="1.4" d="M71.2 70h3M81.2 73h3M91.2 68h3M101.2 78h3M111.2 75h3M121.2 71h3M131.2 72h3M141.2 74h3"/>
        </svg>
    }
    .into_any()
}

#[cfg(test)]
mod tests;
