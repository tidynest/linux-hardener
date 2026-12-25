//! Plain Letter: The app speaks in sentences, with its controls inside them and
//! the facts in a wide right margin. Pen marks under the words show state. Its
//! rules are in `designs/plain-letter.css`.

mod dashboard;
mod words;

pub use dashboard::dashboard;

use super::{AreaChoice, ConfigureView, FindingsView};
use crate::components::form_helpers::focus_by_id;
use crate::state::AppState;
use crate::types::Finding;
use leptos::prelude::*;
use words::{Run, area_in_a_sentence, joint, list_sentence};

/// The words of a sentence, each run with its pen mark.
fn written(runs: Vec<Run>) -> impl IntoView {
    runs.into_iter()
        .map(|run| view! { <span class=run.mark.class()>{run.text}</span> })
        .collect::<Vec<_>>()
}

pub fn masthead_part() -> AnyView {
    ().into_any()
}

/// The sentence over the list. The stylesheet sets the page's own severity
/// control after it on the same line.
pub fn findings_part(view: FindingsView) -> AnyView {
    let app_state = expect_context::<AppState>();
    let sentence = move || {
        let total = app_state
            .scan_results
            .with(|results| results.iter().map(|r| r.scan_findings.len()).sum());
        list_sentence(view.shown.with(Vec::len), total)
    };
    view! {
        {move || sentence().map(|text| view! { <p class="pl-say pl-list-lead">{text}</p> })}
    }
    .into_any()
}

/// Longest value the correction repeats. Longer ones read better in the list.
const LONGEST_VALUE: usize = 60;

/// The change as a correction: The old value struck out and the new one written
/// after it. The list of values beside it says the same to a screen reader.
pub fn finding_part(finding: &Finding) -> AnyView {
    let current = finding.finding_current_value.clone();
    let recommended = finding.finding_recommended_value.clone();
    let unfit = |value: &str| value.is_empty() || value.chars().count() > LONGEST_VALUE;
    if unfit(&current) || unfit(&recommended) {
        return ().into_any();
    }
    if finding.is_policy_excepted() {
        return view! {
            <p class="pl-change" aria-hidden="true">
                "Your policy accepts "<code>{current}</code>" here."
            </p>
        }
        .into_any();
    }
    view! {
        <p class="pl-change" aria-hidden="true">
            "Change "<code class="pl-old">{current}</code>" to "<code class="pl-new">{recommended}</code>
        </p>
    }
    .into_any()
}

/// The levels the inline control offers, by id.
const LEVELS: [&str; 4] = ["baseline", "secure", "high", "custom"];

/// The selection as two sentences. Pressing an area moves it to the other one,
/// and the tick list below follows.
pub fn configure_part(view: ConfigureView) -> AnyView {
    let split = move |on: bool| {
        view.areas.with_value(|areas| {
            areas
                .iter()
                .filter(|area| area.on.get() == on)
                .copied()
                .collect::<Vec<_>>()
        })
    };
    let any_on = Memo::new(move |_| !split(true).is_empty());
    let any_off = Memo::new(move |_| !split(false).is_empty());

    view! {
        <div class="pl-selection">
            <p class="pl-say">
                {move || if any_on.get() { "Harden " } else { "Harden nothing yet at the " }}
                {move || area_words(view, split(true), true)}
                {move || any_on.get().then_some(" at the ")}
                <select
                    class="pl-level"
                    aria-label="Level of the selection"
                    prop:value=move || view.profile.get()
                    disabled=move || view.locked.get()
                    on:change=move |ev| view.choose_profile.run(event_target_value(&ev))
                >
                    {LEVELS.map(|id| view! {
                        <option value=id selected=move || view.profile.get() == id>{id}</option>
                    })}
                </select>
                {move || if any_on.get() { " level, and save a checkpoint first." } else { " level." }}
            </p>
            <Show when=move || any_off.get()>
                <p class="pl-say pl-aside">
                    "Leave "{move || area_words(view, split(false), false)}" alone."
                </p>
            </Show>
        </div>
    }
    .into_any()
}

/// The areas of one sentence as buttons, with commas and an "and" between them.
fn area_words(view: ConfigureView, areas: Vec<AreaChoice>, on: bool) -> impl IntoView {
    let len = areas.len();
    areas
        .into_iter()
        .enumerate()
        .map(|(i, area)| {
            let id = format!("pl-area-{}", area.id);
            let press = move |_| {
                view.toggle.run(area.id);
                // The press moves the word to the other sentence as a new
                // button, so the keyboard has to follow it there.
                let id = format!("pl-area-{}", area.id);
                request_animation_frame(move || focus_by_id(&id));
            };
            view! {
                {joint(i, len)}
                <button
                    type="button"
                    class="pl-word"
                    id=id
                    aria-label=format!("{} {}", if on { "Leave out" } else { "Include" }, area.name)
                    disabled=move || view.locked.get()
                    on:click=press
                >
                    {area_in_a_sentence(area.id, area.name)}
                </button>
            }
        })
        .collect::<Vec<_>>()
}

/// The opening sentences with their marks, the score in the margin and the
/// ruled areas under them.
pub fn mini() -> AnyView {
    view! {
        <svg viewBox="0 0 160 100" aria-hidden="true" fill="none">
            <path fill="#d2e0d1" d="M0 0h160v100H0z"/>
            <g stroke="#1d2a66" stroke-linecap="round">
                <path stroke-width="2.4" d="M8 12h15"/>
                <path stroke-width="1.6" d="M8 21h11M8 28h13M8 35h10"/>
                <path stroke-width="4.6" d="M34 13h34M73 13h32M34 27h22M61 27h21M87 27h18M34 41h27"/>
                <path stroke-width="1.2" d="M118 18c12-1 22 1 34 0M118 15v6M152 15v6"/>
                <path stroke-width="3" d="M118 18c8-1 16 1 24 0"/>
                <path stroke-width="1.6" d="M118 28h26M118 34h18"/>
                <path stroke-width="1.8" d="M34 62h16M34 73h13M34 84h18M34 95h15"/>
                <path stroke-width="1.8" d="M118 62h20M118 73h15M118 84h22M118 95h13"/>
                <path stroke-width="1.6" stroke-dasharray="5 3.500" d="M60 95h20"/>
            </g>
            <path stroke="#a3b8a8" d="M28 56h80M28 67h80M28 78h80M28 89h80M116 56h38M116 67h38M116 78h38M116 89h38"/>
            <g stroke="#a0142b" stroke-linecap="round">
                <path stroke-width="1.3" d="M34 32c8-1 14 1 22 0M34 34.600c8 1 14-1 22 0M60 61c8-1 15 1 24 0M60 63.400c8 1 15-1 24 0"/>
                <path stroke-width="1.900" d="M61 33c7-1 13 1 21 0M60 74c8-1 12 1 20 0"/>
            </g>
            <path stroke="#744500" stroke-width="1.500" d="M87 33q2-2.500 4 0t4 0 4 0 4 0M60 85q2-2.500 4 0t4 0 4 0 4 0 4 0"/>
        </svg>
    }
    .into_any()
}
