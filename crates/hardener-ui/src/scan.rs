//! Starting a scan of this machine. Every button and the keyboard shortcut
//! call these two, so a scan does the same thing wherever it was started.

use crate::state::AppState;
use crate::tauri_bindings::{invoke_deep_scan, invoke_generate_report, invoke_scan};
use crate::types::ScanResult;
use crate::utils::is_auth_cancelled;
use leptos::prelude::*;

/// Runs the unprivileged scan, unless a scan is already running.
pub fn run_scan(app_state: AppState) {
    if !app_state.begin_scan() {
        return;
    }
    leptos::task::spawn_local(async move {
        match invoke_scan(vec![], app_state.config_path.get_untracked()).await {
            Ok(results) => store_results(app_state, results).await,
            Err(e) => app_state
                .error_message
                .set(Some(format!("Scan failed: {e}"))),
        }
        app_state.is_scanning.set(false);
    });
}

/// Runs the scan with root rights, which reaches the checks that need them.
/// A password prompt the user closes is a choice, so it reports nothing.
pub fn run_deep_scan(app_state: AppState) {
    app_state.deep_scan_running.set(true);
    leptos::task::spawn_local(async move {
        match invoke_deep_scan(vec![], app_state.config_path.get_untracked()).await {
            Ok(results) => store_results(app_state, results).await,
            Err(e) if is_auth_cancelled(&e) => {}
            Err(e) => app_state
                .error_message
                .set(Some(format!("Deep scan failed: {e}"))),
        }
        app_state.deep_scan_running.set(false);
    });
}

/// Shows the results, then scores them against every framework. A failed
/// report keeps the findings on screen and leaves the old score.
async fn store_results(app_state: AppState, results: Vec<ScanResult>) {
    app_state.scan_results.set(results);
    let frameworks = hardener_types::ComplianceFramework::ALL
        .iter()
        .map(|f| f.id().to_string())
        .collect();
    match invoke_generate_report(frameworks).await {
        Ok(reports) => app_state.compliance_reports.set(reports),
        Err(e) => web_sys::console::warn_1(&format!("Compliance report failed: {e}").into()),
    }
}
