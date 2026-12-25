//! Star Fort: The machine as an engineer's plan of a fortress with nine
//! bastions. Each area is a bastion, each finding a hole in its wall, and an
//! area nobody measured is only dotted. Its rules are in
//! `designs/star-fort.css`.

mod dashboard;
mod drawing;
mod fort;
mod geometry;
mod layout;
mod survey;

use super::{ConfigureView, FindingsView};
use crate::components::calculate_all_scores;
use crate::state::AppState;
use crate::types::Finding;
use drawing::{Bastion, Gap, Work};
use fort::{Touch, key, wall};
use leptos::prelude::*;
use survey::{Area, SHORT_NAMES, area_of, gap_of, gap_word, survey};

/// The most gaps a small plan shows on one bastion.
const KEY_GAPS: usize = 3;

pub fn dashboard() -> AnyView {
    dashboard::page()
}

/// The title block is the shared masthead, moved to the foot of the sheet.
pub fn masthead_part() -> AnyView {
    ().into_any()
}

fn areas_memo(app_state: AppState) -> Memo<Vec<Area>> {
    Memo::new(move |_| app_state.scan_results.with(|results| survey(results)))
}

/// The overall score, or nothing before the first report.
fn score(app_state: AppState) -> Option<i32> {
    app_state
        .compliance_reports
        .with(|reports| (!reports.is_empty()).then(|| calculate_all_scores(reports).0))
}

/// The small plan as a key to the list, and how to read a wall while no
/// finding is open. A bastion opens the first finding listed for its area.
///
/// The plan draws every finding, also those the severity filter hides: A wall
/// that closed up when a filter was set would lie about the machine.
pub fn findings_part(view: FindingsView) -> AnyView {
    let app_state = expect_context::<AppState>();
    let areas = areas_memo(app_state);
    let open = move || {
        let id = view.expanded.get()?;
        areas.with(|areas| area_of(areas, &id))
    };
    let press = Callback::new(move |k: usize| {
        let first = areas.with_untracked(|areas| {
            let shown = view.shown.get_untracked();
            let listed = |id: &str| shown.iter().any(|(_, finding)| finding.finding_id == id);
            let note = areas[k].notes.iter().find(|note| listed(&note.finding_id));
            note.map(|note| note.finding_id.clone())
        });
        if first.is_some() {
            view.expanded.set(first);
        }
    });
    let touch = Touch {
        hot: RwSignal::new(None),
        press,
    };
    let drawing = move || {
        let areas = areas.get();
        let labels = SHORT_NAMES.map(|name| (name, None));
        key(
            &areas,
            bastions(&areas, |_| Work::None),
            score(app_state),
            labels,
            touch,
            open,
        )
    };

    view! {
        <aside class="sf-key-column" aria-hidden="true">
            {drawing}
            <p class="sf-key-hint">"Press a bastion to open the worst finding of that area."</p>
        </aside>
        <Show when=move || view.expanded.with(Option::is_none)>
            <div class="sf-legend">
                <p class="sf-legend-title">"How to read the wall"</p>
                <p class="sf-legend-lead">
                    "Open a finding to see its wall as it is now and as it should be."
                </p>
                <ul class="sf-legend-list">
                    {LEGEND
                        .into_iter()
                        .map(|(class, line)| view! {
                            <li><i class=format!("sf-glyph {class}") aria-hidden="true"></i>{line}</li>
                        })
                        .collect_view()}
                </ul>
            </div>
        </Show>
    }
    .into_any()
}

/// The drawn glyph of each severity, and what the drawing means.
const LEGEND: [(&str, &str); 6] = [
    (
        "sf-glyph-critical",
        "A wide breach, right through the wall, is a critical finding.",
    ),
    (
        "sf-glyph-high",
        "A narrow breach, still right through, is a high one.",
    ),
    (
        "sf-glyph-medium",
        "A deep bite out of the face is a medium one.",
    ),
    ("sf-glyph-low", "A chip in the face is a low one."),
    (
        "sf-glyph-exception",
        "A gate stands where policy allows the finding.",
    ),
    (
        "sf-glyph-none",
        "A dotted line has not been measured. It is not a sound wall.",
    ),
];

fn glyph_class(gap: Gap) -> &'static str {
    match gap {
        Gap::Critical => "sf-glyph sf-glyph-critical",
        Gap::High => "sf-glyph sf-glyph-high",
        Gap::Medium => "sf-glyph sf-glyph-medium",
        Gap::Low => "sf-glyph sf-glyph-low",
        Gap::Info => "sf-glyph sf-glyph-info",
        Gap::Exception => "sf-glyph sf-glyph-exception",
    }
}

fn bastions(areas: &[Area], work: impl Fn(usize) -> Work) -> Vec<Bastion> {
    let draw = |(k, area): (usize, &Area)| area.bastion(KEY_GAPS, work(k));
    areas.iter().enumerate().map(draw).collect()
}

/// The finding's name and place, then its wall as it is and as it should be.
///
/// The name is set by the stylesheet from `data-title`. The row that opened the
/// finding already says it, and one text should not be in the page twice.
pub fn finding_part(finding: &Finding) -> AnyView {
    let app_state = expect_context::<AppState>();
    let area = app_state.scan_results.with_untracked(|results| {
        let areas = survey(results);
        area_of(&areas, &finding.finding_id).map(|k| areas[k].tile.name)
    });
    let gap = gap_of(finding);
    let place = match area {
        Some(name) => format!("{} in {name}", gap_word(gap)),
        None => gap_word(gap).to_string(),
    };
    let state = |work| Bastion {
        gaps: vec![gap],
        work,
        ..Bastion::default()
    };
    view! {
        <div class="sf-finding-head">
            <p
                class="sf-finding-title"
                aria-hidden="true"
                data-title=finding.finding_title.clone()
            ></p>
            <p class="sf-finding-place">
                <i class=glyph_class(gap) aria-hidden="true"></i>
                {place}
            </p>
        </div>
        <div class="sf-walls" aria-hidden="true">
            {wall(&state(Work::None))}
            {wall(&state(Work::Gaps))}
        </div>
    }
    .into_any()
}

/// The small plan beside the areas, yellow where this run will build.
pub fn configure_part(view: ConfigureView) -> AnyView {
    let app_state = expect_context::<AppState>();
    let areas = areas_memo(app_state);
    let is_on = move |k: usize| {
        view.areas
            .with_value(|areas| areas.get(k).is_some_and(|area| area.on.get()))
    };
    let press = Callback::new(move |k: usize| {
        if let Some(id) = view
            .areas
            .with_value(|areas| areas.get(k).map(|area| area.id))
        {
            view.toggle.run(id);
        }
    });
    let touch = Touch {
        hot: RwSignal::new(None),
        press,
    };
    let drawing = move || {
        let areas = areas.get();
        let states = bastions(
            &areas,
            |k| if is_on(k) { Work::Bastion } else { Work::None },
        );
        let labels =
            std::array::from_fn(|k| (SHORT_NAMES[k], areas.get(k).map(Area::short_status)));
        key(&areas, states, score(app_state), labels, touch, || None)
    };
    view! {
        <aside class="sf-works" class:is-locked=move || view.locked.get() aria-hidden="true">
            {drawing}
            <ul class="sf-works-key">
                <li><i class="sf-swatch sf-swatch-work"></i>"Works in this run"</li>
                <li><i class="sf-swatch sf-swatch-breach"></i>"Breach that stays open"</li>
                <li><i class="sf-swatch sf-swatch-none"></i>"Ground without a result"</li>
            </ul>
        </aside>
    }
    .into_any()
}

/// The sheet at the size of a stamp: Border, plan, notes and title block.
pub fn mini() -> AnyView {
    use geometry::{Pt, SECTOR, SIDES, path};
    let pen = geometry::Pen { scale: 25.0 };
    let line = |line: &[Pt]| {
        let points: Vec<Pt> = (0..SIDES).flat_map(|k| pen.line(line, k)).collect();
        path(&points, true)
    };
    view! {
        <svg viewBox="0 0 160 100" aria-hidden="true">
            <path fill="#17252f" d="M0 0h160v100H0z"/>
            <path fill="#c9d6d8" d="M2 2h156v96H2z"/>
            <path
                fill="none"
                stroke="#17252f"
                stroke-width="2"
                stroke-dasharray="9 9"
                d="M4 5h152M4 95h152M5 4v92M155 4v92"
            />
            <path fill="#c9d6d8" stroke="#17252f" stroke-width=".8" d="M8 8h144v84H8z"/>
            <g transform="translate(58 45)">
                <path fill="#a6bd9f" d=line(&SECTOR.glacis)/>
                <path fill="#d3ddcf" d=line(&SECTOR.covered_way)/>
                <path fill="#6fa3ad" d=line(&SECTOR.ditch)/>
                <path fill="#4d6276" d=line(&SECTOR.trace)/>
                <path fill="#dce5e4" d=line(&SECTOR.inner)/>
                <path fill="#a9bac3" d="M-13-4a14 14 0 0 1 9-9l2 6a7 7 0 0 0-5 5zM13-4a14 14 0 0 0-9-9l-2 6a7 7 0 0 1 5 5zM-12 7a14 14 0 0 0 9 7v-6a7 7 0 0 1-4-4zM12 7a14 14 0 0 1-9 7v-6a7 7 0 0 0 4-4z"/>
                <circle r="5" fill="#4d6276"/>
                <circle r="3.4" fill="#dce5e4"/>
                <path fill="#b0304a" d="M14-20l6 3-3 5-6-2zM21 7l5 3-3 4-5-2zM-22 12l4-4 4 5-4 3z"/>
            </g>
            <path stroke="#17252f" stroke-width=".8" d="M75 28l22-9M83 53l14 8"/>
            <path fill="#17252f" d="M99 16h20v2.6H99zM99 58h18v2.6H99zM126 14h20v4h-20z"/>
            <path fill="#8d1730" d="M99 21h14v1.8H99zM99 63h16v1.8H99z"/>
            <path fill="#17252f" d="M126 25h10v3h-10zM136 28h10v3h-10zM126 38h20v1h-20zM126 44h20v1h-20zM126 50h20v1h-20zM126 56h20v1h-20zM126 62h20v1h-20zM122 8h.8v70h-.8z"/>
            <path fill="#dce5e4" d="M8.400 79h143.200v12.600H8.400z"/>
            <path fill="#17252f" d="M8 78h144v1H8zM12 84h20v3H12zM37 79h17v13H37zM60 85h10v1.500H60zM76 85h10v1.500H76zM92 85h10v1.500H92z"/>
            <path fill="#ecbf45" d="M122 79h29.600v12.600H122z"/>
        </svg>
    }
    .into_any()
}
