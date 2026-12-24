//! One host's fleet outcome, rendered from a pre-computed `OutcomeView`
//! (see `utils::fleet_apply_cells` / `fleet_rollback_cells`). Dumb by design:
//! all "which counts, which colour, which glyph" logic is the tested mapper's;
//! this only lays out the state plate, the host, the stat cells, and the
//! optional full-width error and note lines, so a long SSH message wraps
//! instead of overlapping the host identity.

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
    // An ad-hoc host has no name of its own, so both fields hold the address.
    let target = (target != name).then_some(target);
    view! {
        <div class="fleet-outcome">
            <span class=format!("fleet-glyph {}", glyph.class()) aria-hidden="true">
                {glyph.symbol()}
            </span>
            <div class="fleet-outcome-id">
                <span class="fleet-outcome-name">{name}</span>
                {target.map(|t| view! { <span class="fleet-outcome-target">{t}</span> })}
            </div>
            <div class="fleet-outcome-stats">
                {cells
                    .into_iter()
                    .map(|(label, band)| {
                        let (count, words) = split_count(&label);
                        view! {
                            <span class=format!("fleet-stat {band}")>
                                {count.map(|c| view! { <strong>{c.to_string()}</strong> })}
                                {words.to_string()}
                            </span>
                        }
                    })
                    .collect_view()}
            </div>
            {error.map(|e| view! { <p class="host-row-error">{e}</p> })}
            {note.map(|n| view! { <p class="host-row-note">{n}</p> })}
        </div>
    }
}

/// Splits a leading count off a cell label so it can be set as a figure. The
/// space stays with the words, which keeps the text of the cell unchanged.
fn split_count(label: &str) -> (Option<&str>, &str) {
    let digits = label.bytes().take_while(u8::is_ascii_digit).count();
    let (count, words) = label.split_at(digits);
    if digits > 0 && words.starts_with(' ') {
        (Some(count), words)
    } else {
        (None, label)
    }
}

#[cfg(test)]
mod tests {
    use super::split_count;

    #[test]
    fn only_a_leading_count_is_split_off() {
        assert_eq!(split_count("5 would change"), (Some("5"), " would change"));
        assert_eq!(split_count("No changes"), (None, "No changes"));
        assert_eq!(split_count("3rd party"), (None, "3rd party"));
    }
}
