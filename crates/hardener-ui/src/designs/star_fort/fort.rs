//! The drawing as SVG. Colours, line weights and motion are in the stylesheet.

use super::drawing::{
    Bastion, BastionDrawing, Detail, Ground, Mark, bastion, ground, interior, keep, town,
};
use super::geometry::{SIDES, polar};
use super::survey::{Area, surveyed};
use leptos::prelude::*;
use std::sync::atomic::{AtomicUsize, Ordering};

/// What the pointer does on a bastion. The page has a normal control for each
/// of these, so the drawing is hidden from assistive technology and has no tab
/// stops.
#[derive(Clone, Copy)]
pub struct Touch {
    pub hot: RwSignal<Option<usize>>,
    pub press: Callback<usize>,
}

fn paths(marks: Vec<Mark>) -> impl IntoView {
    marks
        .into_iter()
        .map(|mark| view! { <path class=mark.class d=mark.d/> })
        .collect_view()
}

/// Ids are global to the page, and several plans can be on it.
fn next_id() -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    format!("sf-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

/// Everything under the bastions, and the pigment that settles over all of it.
/// The pigment is a still image: A live noise filter this large takes WebKitGTK
/// a noticeable time on every repaint.
fn earthworks(detail: Detail, is_surveyed: [bool; SIDES]) -> (AnyView, AnyView) {
    let Ground {
        surveyed,
        outline,
        marks,
    } = ground(detail, is_surveyed);
    let (tinted, inside) = (next_id(), next_id());
    let clip = format!("url(#{tinted})");
    let reach = detail.pen().scale * 1.5;
    let under = view! {
        <defs>
            <clipPath id=tinted><path d=surveyed/></clipPath>
            <clipPath id=inside.clone()><path d=outline/></clipPath>
        </defs>
        <g clip-path=clip.clone()>{paths(marks)}</g>
        <path class="sf-floor" d=interior(detail).d/>
    };
    let pigment = view! {
        <g class="sf-pigment" clip-path=clip>
            <image
                clip-path=format!("url(#{inside})")
                href="/images/star-fort-wash.webp"
                x=-reach
                y=-reach
                width=reach * 2.0
                height=reach * 2.0
            />
        </g>
    };
    (under.into_any(), pigment.into_any())
}

/// The whole fort around the origin, in the units of `detail`.
pub fn fort(
    detail: Detail,
    areas: &[Area],
    drawings: Vec<BastionDrawing>,
    score: Option<i32>,
    touch: Touch,
    marked: impl Fn() -> Option<usize> + Copy + Send + Sync + 'static,
) -> AnyView {
    let (under, pigment) = earthworks(detail, surveyed(areas));
    let outworks: Vec<Mark> = drawings.iter().filter_map(|d| d.outwork.clone()).collect();
    let scale = detail.pen().scale;
    let bastions = drawings
        .into_iter()
        .enumerate()
        .map(|(k, drawing)| {
            view! {
                <g
                    class="sf-bastion"
                    class:is-hot=move || touch.hot.get() == Some(k)
                    class:is-marked=move || marked() == Some(k)
                    on:mouseenter=move |_| touch.hot.set(Some(k))
                    on:mouseleave=move |_| touch.hot.set(None)
                    on:click=move |_| touch.press.run(k)
                >
                    {paths(drawing.marks)}
                    <path class="sf-ring" d=drawing.ring/>
                    <path class="sf-reach" d=drawing.reach/>
                </g>
            }
        })
        .collect_view();
    view! {
        {under}
        {(detail == Detail::Plan).then(|| paths(town(detail)))}
        {paths(outworks)}
        {bastions}
        {paths(keep(detail))}
        {pigment}
        {score.map(|score| view! {
            <text class="sf-score" y=scale * 0.045>{score}</text>
            {(detail == Detail::Plan).then(|| view! {
                <text class="sf-score-max" y=scale * 0.115>"of 100"</text>
            })}
        })}
    }
    .into_any()
}

/// The small plan with a name beside each bastion, and a line under the name.
pub fn key(
    areas: &[Area],
    states: Vec<Bastion>,
    score: Option<i32>,
    labels: [(&'static str, Option<String>); SIDES],
    touch: Touch,
    marked: impl Fn() -> Option<usize> + Copy + Send + Sync + 'static,
) -> AnyView {
    let draw = |(k, state): (usize, &Bastion)| bastion(Detail::Key, k, state);
    let drawings = states.iter().enumerate().map(draw).collect();
    let names = labels
        .into_iter()
        .enumerate()
        .map(|(k, (name, line))| {
            let spot = polar(151.0, k as f64 * 40.0 - 90.0);
            let side = match spot.x {
                x if x.abs() < 30.0 => "sf-key-name sf-key-middle",
                x if x > 0.0 => "sf-key-name sf-key-right",
                _ => "sf-key-name sf-key-left",
            };
            let x = spot.x * 0.97;
            // Two lines hang from the baseline, so the pair is lifted by one.
            let y = spot.y + if line.is_some() { 0.0 } else { 6.0 };
            let y = if k == 0 && line.is_some() {
                y - 12.0
            } else {
                y
            };
            view! {
                <text class=side class:is-marked=move || marked() == Some(k) x=x y=y>
                    {name}
                    {line.map(|line| view! {
                        <tspan class="sf-key-line" x=x dy="1.25em">{line}</tspan>
                    })}
                </text>
            }
        })
        .collect_view();
    view! {
        <svg class="sf-plan sf-key" viewBox="-222 -186 444 366" aria-hidden="true">
            {fort(Detail::Key, areas, drawings, score, touch, marked)}
            {names}
        </svg>
    }
    .into_any()
}

/// One bastion from close by, between two sound ones.
pub fn wall(state: &Bastion) -> AnyView {
    let (under, pigment) = earthworks(Detail::Wall, [true; SIDES]);
    let sound = Bastion::default();
    let marks: Vec<Mark> = [(8, &sound), (1, &sound), (0, state)]
        .into_iter()
        .flat_map(|(k, state)| bastion(Detail::Wall, k, state).marks)
        .collect();
    view! {
        <svg class="sf-plan sf-wall-view" viewBox="-170 -702 340 243" preserveAspectRatio="xMidYMid slice" aria-hidden="true">
            {under}
            {paths(marks)}
            {pigment}
        </svg>
    }
    .into_any()
}
