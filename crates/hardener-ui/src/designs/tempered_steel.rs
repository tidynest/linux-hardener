//! Tempered Steel: One coloured block with the score, the nine area plates
//! under it, then the framework scores beside the recent activity. Its rules
//! are `styles.css`, which every other design builds on.

use crate::components::{
    AreaMap, FrameworkScores, RecentActivity, SecurityScore, calculate_all_scores,
};
use crate::state::AppState;
use crate::utils::{last_scanned_label, score_band, score_band_class};
use leptos::prelude::*;

/// The hero block takes its colour from the score band, so the answer to "how
/// is this machine doing" is legible before any text is. Without a score it
/// stays plain ground: colour here is a claim about the host.
///
/// The subtitle reads `AppState::last_scan_completed_at`, which the `Effect`
/// in `App` refreshes after every scan from anywhere in the app.
pub fn dashboard() -> AnyView {
    let app_state = expect_context::<AppState>();
    let hero_class = move || {
        let reports = app_state.compliance_reports.get();
        if reports.is_empty() {
            "hero hero-unscored".to_string()
        } else {
            let band = score_band(calculate_all_scores(&reports).0);
            format!("hero {}", score_band_class(band))
        }
    };

    view! {
            <div class=hero_class>
                <header class="dashboard-header">
                    <h1>"Dashboard"</h1>
                    <p class="dashboard-subtitle">
                        {move || last_scanned_label(app_state.last_scan_completed_at.get().as_deref())}
                    </p>
                </header>
                <SecurityScore/>
            </div>
            <AreaMap/>
            <div class="dashboard-lower">
                <FrameworkScores/>
                <RecentActivity/>
            </div>
    }
    .into_any()
}

/// The score block, its ruler and the nine plates.
pub fn mini() -> AnyView {
    view! {
        <svg viewBox="0 0 160 100" aria-hidden="true">
            <path fill="#1b141a" d="M0 0h160v10H0z"/>
            <path fill="#7db4dc" d="M0 10h160v44H0z"/>
            <path fill="#1d1218" d="M10 18h9v24h-9zM23 18h9v24h-9zM10 46h102v3H10z"/>
            <path fill="#271e25" d="M0 54h160v46H0z"/>
            <path fill="#f4714f" d="M0 56h34v18H0z"/>
            <path fill="#f09a4a" d="M36 56h34v18H36z"/>
            <path fill="#ebc163" d="M72 56h34v18H72z"/>
            <path fill="#7db4dc" d="M108 56h52v18h-52z"/>
            <path fill="#f6eee9" d="M10 82h70v3H10zM10 89h48v3H10z"/>
        </svg>
    }
    .into_any()
}
