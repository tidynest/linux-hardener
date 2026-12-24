//! Analysis page combining Scanner and Compliance functionality.
//!
//! Provides a tabbed interface for viewing findings and compliance reports.

use crate::components::{ComplianceTab, FindingsTab, ScanHistoryTab, TabBar, TabDef, TabPanel};
use crate::scan::run_scan;
use crate::state::AppState;
use crate::utils::last_scanned_label;
use leptos::prelude::*;

/// Analysis page with tabbed interface for Findings and Compliance.
#[component]
pub fn AnalysisPage() -> impl IntoView {
    let app_state = expect_context::<AppState>();

    // Tab state: 0 = Findings, 1 = Compliance, 2 = History
    let active_tab = RwSignal::new(0_usize);

    // Finding count for badge
    let finding_count = move || {
        app_state
            .scan_results
            .get()
            .iter()
            .flat_map(|r| r.scan_findings.iter())
            .count()
    };

    let on_scan = move |_| run_scan(app_state);

    // Build tab definitions with dynamic badge
    let tabs = move || {
        vec![
            TabDef {
                id: "findings",
                label: "Findings",
                badge: {
                    let count = finding_count();
                    if count > 0 { Some(count) } else { None }
                },
            },
            TabDef {
                id: "compliance",
                label: "Compliance",
                badge: None,
            },
            TabDef {
                id: "history",
                label: "Scan History",
                badge: None,
            },
        ]
    };

    view! {
        <article class="analysis-page">
            <header class="page-head">
                <div>
                    <h1>"Analysis"</h1>
                    <p class="header-subtitle">
                        {move || last_scanned_label(app_state.last_scan_completed_at.get().as_deref())}
                    </p>
                </div>
                <button
                    class="btn btn-primary btn-large"
                    on:click=on_scan
                    disabled=move || app_state.scan_in_progress()
                    aria-live="polite"
                >
                    {move || if app_state.is_scanning.get() { "Scanning..." } else { "Run Security Scan" }}
                </button>
            </header>

            <TabBar tabs=Signal::derive(tabs) active_tab=active_tab aria_label="Analysis options" />

            <TabPanel id="findings" index=0 active_tab=active_tab>
                <FindingsTab />
            </TabPanel>
            <TabPanel id="compliance" index=1 active_tab=active_tab>
                <ComplianceTab />
            </TabPanel>
            <TabPanel id="history" index=2 active_tab=active_tab>
                <ScanHistoryTab active_tab=active_tab />
            </TabPanel>
        </article>
    }
}
