//! The dashboard: The plan with its labels, and a column with the figures.

use super::drawing::{BastionDrawing, Detail, Gap, MOST_GAPS, Work, bastion};
use super::fort::{Touch, fort};
use super::geometry::{Pt, SIDES, path, pt};
use super::layout::{Frame, frame, is_right};
use super::survey::{Area, Note, caption, gap_word, headline, tally};
use super::{areas_memo, glyph_class, score};
use crate::components::{
    FrameworkScores, RecentActivity, SecurityScore, area_href, area_tile_class,
};
use crate::state::AppState;
use crate::utils::last_scanned_label;
use leptos::ev;
use leptos::html;
use leptos::prelude::*;
use leptos::wasm_bindgen::{JsCast, JsValue};
use leptos_router::NavigateOptions;
use leptos_router::components::A;
use leptos_router::hooks::use_navigate;

pub fn page() -> AnyView {
    let app_state = expect_context::<AppState>();
    let areas = areas_memo(app_state);
    view! {
        <h1 class="sr-only">"Dashboard"</h1>
        <div class="sf-dashboard">
            <Plan areas/>
            <div class="sf-side">
                <div class="sf-headline">
                    <h2>{move || areas.with(|areas| headline(areas))}</h2>
                    {move || areas.with(|areas| caption(areas))
                        .map(|line| view! { <p>{line}</p> })}
                    <p class="dashboard-subtitle">
                        {move || {
                            let label =
                                last_scanned_label(app_state.last_scan_completed_at.get().as_deref());
                            let (words, date) = split_date(&label);
                            view! {
                                <span>{words.to_string()}</span>
                                <span class="sf-date">{date.to_string()}</span>
                            }
                        }}
                    </p>
                </div>
                <SecurityScore/>
                <Tally areas/>
                <FrameworkScores/>
                <RecentActivity/>
            </div>
        </div>
    }
    .into_any()
}

/// A label as its words and the date they lead up to.
fn split_date(label: &str) -> (&str, &str) {
    label.split_at(
        label
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(label.len()),
    )
}

/// How many holes of each kind, and how much of the wall is only dotted. Before
/// the first result it explains the marks and counts nothing: A zero would read
/// as a clean machine.
#[component]
fn Tally(areas: Memo<Vec<Area>>) -> impl IntoView {
    let unmeasured = move || areas.with(|a| a.iter().filter(|a| a.unmeasured().is_some()).count());
    let is_measured = move || unmeasured() < SIDES;
    let rows = move || {
        let is_measured = is_measured();
        areas
            .with(|areas| tally(areas))
            .into_iter()
            .filter(|&(gap, count)| gap != Gap::Info || count > 0)
            .map(|(gap, count)| {
                let word = if gap == Gap::Exception {
                    "Exception"
                } else {
                    gap_word(gap)
                };
                (glyph_class(gap), word, is_measured.then_some(count))
            })
            .chain([("sf-glyph sf-glyph-none", "No result", Some(unmeasured()))])
            .map(|(glyph, word, count)| {
                view! {
                    <li class:is-none=count == Some(0)>
                        <i class=glyph aria-hidden="true"></i>
                        <span>{word}</span>
                        <strong>{count}</strong>
                    </li>
                }
            })
            .collect_view()
    };
    view! {
        <section class="sf-tally" aria-labelledby="sf-tally-title">
            <h2 id="sf-tally-title">
                {move || if is_measured() { "Breaches by severity" } else { "Marks on the plan" }}
            </h2>
            <ul>{rows}</ul>
        </section>
    }
}

/// One line from a label to the wall.
#[derive(Clone, Debug, PartialEq)]
struct Leader {
    d: String,
    end: Pt,
    is_breach: bool,
}

/// How many findings a label names, by the height of the sheet.
fn most_named(height: f64) -> usize {
    match height {
        h if h < 690.0 => 2,
        h if h < 940.0 => 3,
        _ => MOST_GAPS,
    }
}

/// Where the leaders of one area end, one for each line of its label.
fn targets(area: &Area, drawing: &BastionDrawing) -> Vec<(Pt, bool)> {
    let salient = area.status_line().map(|_| (drawing.salient, false));
    let gaps = area.notes.iter().zip(&drawing.anchors);
    salient
        .into_iter()
        .chain(gaps.map(|(note, &p)| (p, note.gap != Gap::Exception)))
        .collect()
}

/// The labels inside the sheet, as the page has laid them out.
fn labels(sheet: &web_sys::HtmlElement, selector: &str) -> Vec<web_sys::HtmlElement> {
    let Ok(nodes) = sheet.query_selector_all(selector) else {
        return Vec::new();
    };
    (0..nodes.length())
        .filter_map(|i| nodes.get(i)?.dyn_into().ok())
        .collect()
}

/// Text set in a fallback font has other heights, so the labels are measured
/// again once the fonts are in.
async fn fonts_ready() -> Option<()> {
    let document: JsValue = web_sys::window()?.document()?.into();
    let fonts = js_sys::Reflect::get(&document, &"fonts".into()).ok()?;
    let ready = js_sys::Reflect::get(&fonts, &"ready".into()).ok()?;
    let promise: js_sys::Promise = ready.dyn_into().ok()?;
    wasm_bindgen_futures::JsFuture::from(promise).await.ok()?;
    Some(())
}

/// The nine areas around the plan. The labels are the links, and the drawing
/// repeats them for the pointer.
#[component]
fn Plan(areas: Memo<Vec<Area>>) -> impl IntoView {
    let app_state = expect_context::<AppState>();
    let sheet = NodeRef::<html::Section>::new();
    let size = RwSignal::new(None::<Frame>);
    let tops = RwSignal::new(None::<[f64; SIDES]>);
    let leaders = RwSignal::new(Vec::<Leader>::new());
    let fonts = RwSignal::new(false);

    let fit = move || {
        if let Some(el) = sheet.try_get_untracked().flatten() {
            let (width, height) = (f64::from(el.offset_width()), f64::from(el.offset_height()));
            size.set(Some(frame(width, height)));
        }
    };
    Effect::new(move |_| {
        // The error banner takes its height from the sheet, but only once both
        // are on the page.
        app_state.error_message.track();
        sheet.track();
        request_animation_frame(fit);
    });
    let resize = window_event_listener(ev::resize, move |_| fit());
    on_cleanup(move || resize.remove());
    leptos::task::spawn_local(async move {
        if fonts_ready().await.is_some() {
            // The page may have been left while the fonts loaded.
            let _ = fonts.try_set(true);
        }
    });

    // Starts from the height of the sheet, and gives up a line for each area
    // while the labels do not fit.
    let most = RwSignal::new(MOST_GAPS);
    Effect::new(move |_| {
        areas.track();
        most.set(size.with(|f| most_named(f.map_or(0.0, |f| f.height))));
    });
    let drawings = Memo::new(move |_| {
        let draw = |(k, area): (usize, &Area)| {
            bastion(Detail::Plan, k, &area.bastion(most.get(), Work::None))
        };
        areas.with(|areas| areas.iter().enumerate().map(draw).collect::<Vec<_>>())
    });

    // Runs after the labels for this state are on the page.
    let place = move || {
        let (Some(el), Some(f)) = (
            sheet.try_get_untracked().flatten(),
            size.try_get_untracked().flatten(),
        ) else {
            return;
        };
        let tiles = labels(&el, ".area-tile");
        if tiles.len() != SIDES {
            return;
        }
        let heights = std::array::from_fn(|k| f64::from(tiles[k].offset_height()));
        if !f.has_room(heights) && most.get_untracked() > 1 {
            most.update(|most| *most -= 1);
            return;
        }
        let at = f.tops(heights);
        let unit = Detail::Plan.pen().scale;
        let lines = areas.with_untracked(|areas| {
            drawings.with_untracked(|drawings| {
                (0..SIDES)
                    .flat_map(|k| {
                        let x = if is_right(k) {
                            f.width - f.label_width(k) - 9.0
                        } else {
                            14.0
                        };
                        let rows = labels(&tiles[k], ".sf-line-out");
                        let past = |row: &web_sys::HtmlElement| match is_right(k) {
                            true => 0.0,
                            false => f64::from(row.offset_left() + row.offset_width()) + 5.0,
                        };
                        let edge = x + rows.iter().map(past).fold(0.0, f64::max);
                        rows.iter()
                            .zip(targets(&areas[k], &drawings[k]))
                            .map(|(row, (end, is_breach))| {
                                let y = at[k] + f64::from(row.offset_top()) + 10.0;
                                let end = f.place(end, unit);
                                Leader {
                                    d: path(&f.leader(k, pt(x + past(row), y), edge, end), false),
                                    end,
                                    is_breach,
                                }
                            })
                            .collect::<Vec<_>>()
                    })
                    .collect::<Vec<_>>()
            })
        });
        tops.set(Some(at));
        leaders.set(lines);
    };
    Effect::new(move |_| {
        areas.track();
        size.track();
        most.track();
        fonts.track();
        request_animation_frame(place);
    });

    let navigate = StoredValue::new_local(use_navigate());
    let hot = RwSignal::new(None);
    let press = Callback::new(move |k: usize| {
        let href = areas.with_untracked(|areas| area_href(&areas[k].tile));
        navigate.with_value(|go| go(href, NavigateOptions::default()));
    });
    let touch = Touch { hot, press };
    let stand = move || {
        let f = size.get()?;
        let k = f.scale / Detail::Plan.pen().scale;
        Some(format!(
            "translate({:.1} {:.1}) scale({k:.4})",
            f.centre.x, f.centre.y
        ))
    };
    let label = move |k: usize, area: Area| {
        // One string, because a class toggled beside it is lost when it changes.
        let side = if is_right(k) { " sf-right" } else { "" };
        let class = format!("area-tile {}{side}", area_tile_class(&area.tile));
        let width = move || size.get().map(|f| format!("{:.0}px", f.label_width(k)));
        let top = move || tops.get().map(|tops| format!("{:.0}px", tops[k]));
        let named = most.get();
        let more = area.notes.len().saturating_sub(named);
        let (id, name, href) = (area.tile.id, area.tile.name, area_href(&area.tile));
        let status = area.status_line();
        view! {
            <li
                class=class
                data-hot=move || (hot.get() == Some(k)).then_some("")
                data-area=id
                style:width=width
                style:top=top
                on:mouseenter=move |_| hot.set(Some(k))
                on:mouseleave=move |_| hot.set(None)
            >
                <A href=href attr:class="area-tile-link">
                    <span class="area-name">{name}</span>
                    " "
                    {status.map(|line| view! {
                        <span class="area-status sf-line-out">{line}</span>" "
                    })}
                    {area.notes.into_iter().take(named).map(note_line).collect_view()}
                    {(more > 0).then(|| view! {
                        <span class="sf-more">{format!("and {more} more")}</span>
                    })}
                </A>
            </li>
        }
    };

    view! {
        <section
            class="area-map sf-sheet"
            class:is-scanning=move || app_state.scan_in_progress()
            class:is-placed=move || tops.with(Option::is_some)
            aria-labelledby="area-map-title"
            node_ref=sheet
        >
            <h2 id="area-map-title" class="sr-only">"Hardening areas"</h2>
            <svg class="sf-plan sf-plan-large" aria-hidden="true">
                <g transform=stand>
                    {move || areas.with(|areas| {
                        fort(Detail::Plan, areas, drawings.get(), score(app_state), touch, || None)
                    })}
                    <path class="sf-sight" d="M0 -60V-372"/>
                </g>
                <g class="sf-leaders">
                    {move || leaders.get().into_iter().map(|line| view! {
                        <path class="sf-leader-gap" d=line.d.clone()/>
                        <path class="sf-leader" d=line.d/>
                        <circle
                            class=if line.is_breach { "sf-pin sf-pin-breach" } else { "sf-pin" }
                            cx=line.end.x
                            cy=line.end.y
                            r="3.6"
                        />
                    }).collect_view()}
                </g>
            </svg>
            <ul class="area-grid">
                {move || areas.get().into_iter().enumerate()
                    .map(|(k, area)| label(k, area))
                    .collect_view()}
            </ul>
        </section>
    }
}

fn note_line(note: Note) -> impl IntoView {
    let class = if note.gap == Gap::Exception {
        "area-excepted sf-line-out"
    } else {
        "sf-line-out"
    };
    view! {
        <span class=class>
            <b>{gap_word(note.gap)}</b>": "{note.title}
        </span>
        " "
    }
}
