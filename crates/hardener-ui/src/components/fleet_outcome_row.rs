//! One host's fleet outcome, rendered from a pre-computed `OutcomeView`
//! (see `utils::fleet_apply_cells` / `fleet_rollback_cells`). Dumb by design:
//! all "which counts, which colour, which glyph" logic is the tested mapper's;
//! this only lays out the header, the stat cells, and the optional full-width
//! error and note lines (reusing `.host-row-error` so a long SSH message wraps
//! instead of overlapping the host identity; `.host-row-note` is its amber
//! twin for a warning).

use crate::utils::OutcomeView;
use leptos::prelude::*;

#[component]
pub fn FleetOutcomeRow(name: String, target: String, view: OutcomeView) -> impl IntoView {
    let OutcomeView {
        glyph,
        cells,
        error,
        note,
    } = view;
    view! {
        <div class="fleet-outcome">
            <div class="fleet-outcome-main">
                <div class="fleet-outcome-id">
                    <span class="fleet-outcome-name">{name}</span>
                    <span class="fleet-outcome-target">{target}</span>
                </div>
                <div class="fleet-outcome-stats">
                    {cells
                        .into_iter()
                        .map(|(label, band)| {
                            view! { <span class=format!("fleet-stat {band}")>{label}</span> }
                        })
                        .collect_view()}
                    <span class=format!("fleet-glyph {}", glyph.class()) aria-hidden="true">
                        {glyph.symbol()}
                    </span>
                </div>
            </div>
            {error.map(|e| view! { <div class="host-row-error">{e}</div> })}
            {note.map(|n| view! { <div class="host-row-note">{n}</div> })}
        </div>
    }
}
