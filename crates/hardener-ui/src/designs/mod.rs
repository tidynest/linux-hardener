//! What each design draws that a stylesheet cannot: A fortress plan, a needle
//! meter, a sentence made of controls.
//!
//! The pages own the markup, the labels and the behaviour, and every design
//! shares them. A page offers a design these slots and nothing else:
//!
//! | Slot | Where it renders |
//! |------|------------------|
//! | `dashboard` | The whole Dashboard page |
//! | `masthead_part` | First in the masthead, before the wordmark |
//! | `findings_part` | Above the findings list on Analysis |
//! | `finding_part` | First in an open finding's detail |
//! | `configure_part` | First in the Configure step of Hardening |
//! | `mini` | The picture of the design in Settings |
//!
//! A slot may repeat what the page already says, as a drawing. It may not be
//! the only place that says it, because the other designs leave it empty.

pub mod front_panel;
pub mod plain_letter;
pub mod star_fort;
pub mod strip_board;
mod tempered_steel;

use crate::state::AppState;
use crate::types::Finding;
use crate::utils::PluginFinding;
use crate::utils::design::Design;
use leptos::prelude::*;

/// One area on the Configure step, as a slot sees it.
#[derive(Clone, Copy)]
pub struct AreaChoice {
    /// Short id, the same one the dashboard tiles carry.
    pub id: &'static str,
    pub name: &'static str,
    /// Whether the area is part of the run. Read it here, and change it with
    /// [`ConfigureView::toggle`].
    pub on: RwSignal<bool>,
}

/// The selection on the Configure step and the two ways to change it.
#[derive(Clone, Copy)]
pub struct ConfigureView {
    pub areas: StoredValue<Vec<AreaChoice>>,
    /// Active profile id: `baseline`, `secure`, `high` or `custom`.
    pub profile: RwSignal<String>,
    /// Takes an area id. Turns that area on or off and sets `custom`.
    pub toggle: Callback<&'static str>,
    /// Takes a profile id.
    pub choose_profile: Callback<String>,
    /// True while a preview runs. The selection must not change then.
    pub locked: RwSignal<bool>,
}

/// The findings list and which of its rows is open.
#[derive(Clone, Copy)]
pub struct FindingsView {
    /// What the severity filter lets through, excepted findings included.
    pub shown: Signal<Vec<PluginFinding>>,
    /// `finding_id` of the open row.
    pub expanded: RwSignal<Option<String>>,
}

/// Calls one slot of the design in use, and again when the design changes.
macro_rules! slot {
    ($name:ident ( $($arg:expr),* ) else $fallback:expr) => {{
        let design = expect_context::<AppState>().design;
        move || match design.get() {
            Design::StarFort => star_fort::$name($($arg),*),
            Design::StripBoard => strip_board::$name($($arg),*),
            Design::FrontPanel => front_panel::$name($($arg),*),
            Design::PlainLetter => plain_letter::$name($($arg),*),
            Design::TemperedSteel => $fallback,
        }
    }};
}

pub fn dashboard() -> impl IntoView {
    slot!(dashboard() else tempered_steel::dashboard())
}

pub fn masthead_part() -> impl IntoView {
    slot!(masthead_part() else ().into_any())
}

pub fn findings_part(view: FindingsView) -> impl IntoView {
    slot!(findings_part(view) else ().into_any())
}

pub fn finding_part(finding: Finding) -> impl IntoView {
    slot!(finding_part(&finding) else ().into_any())
}

pub fn configure_part(view: ConfigureView) -> impl IntoView {
    slot!(configure_part(view) else ().into_any())
}

/// The picture of one design, whichever design is in use.
pub fn mini(design: Design) -> AnyView {
    match design {
        Design::StarFort => star_fort::mini(),
        Design::StripBoard => strip_board::mini(),
        Design::FrontPanel => front_panel::mini(),
        Design::PlainLetter => plain_letter::mini(),
        Design::TemperedSteel => tempered_steel::mini(),
    }
}
