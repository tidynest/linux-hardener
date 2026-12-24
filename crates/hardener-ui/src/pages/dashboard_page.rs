//! Dashboard: one coloured block with the score, the nine area plates under
//! it, then the framework scores beside the recent activity.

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
#[component]
pub fn DashboardPage() -> impl IntoView {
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
        <article class="dashboard-page">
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
        </article>
    }
}
