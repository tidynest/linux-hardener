use crate::types::{
    ApplyResult, ComplianceReport, ConfigSummary, Finding, NotificationUiConfig, ScanResult,
    SchedulerUiConfig, Severity,
};
use crate::utils::design::Design;
use hardener_types::remote::{RemoteConnectionInfo, RemoteHostProfile};
use hardener_types::{UncheckedTally, ValidationReport};
use leptos::prelude::*;

/// The unchecked checks across a run's scan results, counted whole and by
/// whether privilege would reach them.
///
/// Raw and undeduplicated: the honesty lines report the true count of
/// unverified checks. Privilege is only one of the reasons a check lands here,
/// so the split is what lets a caller offer a privileged re-run when it would
/// help and stay quiet when it would not. Shared by SecurityScore and
/// FindingsTab, each calling it inside its reactive closures.
pub fn unchecked_tally(results: &[ScanResult]) -> UncheckedTally {
    UncheckedTally::from_checks(results.iter().flat_map(|r| &r.scan_unchecked))
}

/// Application state container holding all reactive signals for the UI.
///
/// This struct uses Leptos signals to provide reactive update throughout
/// the application. When signal values change, all components that read
/// them automatically re-render.
#[derive(Clone, Copy)]
pub struct AppState {
    /// Results from the most recent system scan.
    /// Each ScanResult contains findings from one plugin.
    pub scan_results: RwSignal<Vec<ScanResult>>,
    /// Currently selected finding for the detail view.
    /// Set to Some(finding) when user clicks a finding row.
    pub selected_finding: RwSignal<Option<Finding>>,
    /// Minimum severity threshold for findings display.
    /// None shows all findings; Some(level) filters to findings >= level.
    pub severity_filter: RwSignal<Option<Severity>>,
    /// History of apply operations.
    /// Stores results from each hardening application.
    pub apply_results: RwSignal<Vec<ApplyResult>>,
    /// Whether a system scan is currently in progress.
    pub is_scanning: RwSignal<bool>,
    /// Whether hardening changes are currently being applied.
    pub is_applying: RwSignal<bool>,
    /// Compliance reports from the most recent generation.
    pub compliance_reports: RwSignal<Vec<ComplianceReport>>,
    /// Whether compliance reports are currently being generated.
    pub is_generating_report: RwSignal<bool>,
    /// Results from the most recent dry-run preview.
    /// Contains estimated changes that would be applied.
    pub preview_results: RwSignal<Vec<ValidationReport>>,
    /// Whether a dry-run preview is currently being generated.
    pub is_previewing: RwSignal<bool>,
    /// Whether to show the preview panel.
    pub show_preview: RwSignal<bool>,
    /// Global error message displayed as a toast/banner.
    /// Set to Some(message) to show, None to dismiss.
    pub error_message: RwSignal<Option<String>>,
    /// Saved remote host profiles.
    pub remote_hosts: RwSignal<Vec<RemoteHostProfile>>,
    /// Currently active remote connection info (None = disconnected).
    pub remote_connection: RwSignal<Option<RemoteConnectionInfo>>,
    /// Whether an SSH connection attempt is in progress.
    pub is_connecting: RwSignal<bool>,
    /// Whether a remote scan is currently running.
    pub is_remote_scanning: RwSignal<bool>,
    /// Loaded scheduler configuration from config.toml.
    pub scheduler_config: RwSignal<Option<SchedulerUiConfig>>,
    /// Whether scheduler config is being saved.
    pub is_saving_scheduler: RwSignal<bool>,
    /// Whether a test notification is in progress.
    pub is_testing_notification: RwSignal<bool>,
    /// Path to a user-selected custom config file (None = default config).
    pub config_path: RwSignal<Option<String>>,
    /// Validation summary for the currently selected config file.
    pub config_summary: RwSignal<Option<ConfigSummary>>,
    /// Whether a privileged deep scan is currently running. Shared by the
    /// Dashboard hero and the Findings honesty footer so their two deep-scan
    /// buttons disable together during a single run.
    pub deep_scan_running: RwSignal<bool>,
    /// Active colour theme id (see `crate::utils::theme::THEMES`). The single
    /// source of truth shared by the masthead quick-switch and the Settings
    /// page grid; a lone `Effect` in `App` applies it to `<html>` and persists
    /// it.
    pub theme: RwSignal<String>,
    /// The design in use. Settings writes it, and the same kind of `Effect` in
    /// `App` applies and persists it.
    pub design: RwSignal<Design>,
    /// `completed_at` of the most recent persisted scan session, `None` when
    /// history is empty. History-backed, where `scan_results` is
    /// session-backed, so the two can disagree on a fresh launch and both be
    /// right. Written by one `Effect` in `App`; read by the posture strip
    /// and the Dashboard and Analysis subtitles, which used to fetch it
    /// separately.
    pub last_scan_completed_at: RwSignal<Option<String>>,
}

impl Default for AppState {
    fn default() -> AppState {
        AppState {
            scan_results: RwSignal::new(Vec::new()),
            selected_finding: RwSignal::new(None),
            severity_filter: RwSignal::new(None),
            apply_results: RwSignal::new(Vec::new()),
            is_scanning: RwSignal::new(false),
            is_applying: RwSignal::new(false),
            compliance_reports: RwSignal::new(Vec::new()),
            is_generating_report: RwSignal::new(false),
            preview_results: RwSignal::new(Vec::new()),
            is_previewing: RwSignal::new(false),
            show_preview: RwSignal::new(false),
            error_message: RwSignal::new(None),
            remote_hosts: RwSignal::new(Vec::new()),
            remote_connection: RwSignal::new(None),
            is_connecting: RwSignal::new(false),
            is_remote_scanning: RwSignal::new(false),
            scheduler_config: RwSignal::new(None),
            is_saving_scheduler: RwSignal::new(false),
            is_testing_notification: RwSignal::new(false),
            config_path: RwSignal::new(None),
            config_summary: RwSignal::new(None),
            deep_scan_running: RwSignal::new(false),
            theme: RwSignal::new("default".to_string()),
            design: RwSignal::new(Design::default()),
            last_scan_completed_at: RwSignal::new(None),
        }
    }
}

impl AppState {
    /// Whether a plain or a privileged scan of this machine is running. Tracked,
    /// so an `Effect` or a view that calls it re-runs when either one starts or
    /// ends. The two flags are separate because a deep scan never sets
    /// `is_scanning`.
    pub fn scan_in_progress(&self) -> bool {
        self.is_scanning.get() || self.deep_scan_running.get()
    }

    /// Marks a plain scan as running, or returns false where a scan of either
    /// kind already is. For a start that no disabled button guards: Two scans at
    /// once race, and the one that ends last overwrites the other's results.
    pub fn begin_scan(&self) -> bool {
        if self.is_scanning.get_untracked() || self.deep_scan_running.get_untracked() {
            return false;
        }
        self.is_scanning.set(true);
        true
    }
}

/// Lifted form state for the Scheduler page: one owner for both the schedule
/// and notification fields, so a single page-level Save writes the whole
/// `SchedulerUiConfig` at once. The presentational sections read/write these
/// signals; `SchedulerPage` holds the sole config-sync `Effect` and the save.
#[derive(Clone, Copy)]
pub struct SchedulerForm {
    pub enabled: RwSignal<bool>,
    pub selected_preset: RwSignal<String>,
    pub custom_cron: RwSignal<String>,
    pub advanced_open: RwSignal<bool>,
    pub selected_plugins: RwSignal<Vec<String>>,
    pub min_severity: RwSignal<String>,
    pub email_enabled: RwSignal<bool>,
    pub email_recipients: RwSignal<String>,
    pub email_from: RwSignal<String>,
    pub webhook_enabled: RwSignal<bool>,
    pub webhook_url: RwSignal<String>,
    pub webhook_format: RwSignal<String>,
}

impl SchedulerForm {
    /// Fresh bundle with empty/default fields, before the config loads.
    pub fn new() -> Self {
        Self {
            enabled: RwSignal::new(false),
            selected_preset: RwSignal::new(String::new()),
            custom_cron: RwSignal::new(String::new()),
            advanced_open: RwSignal::new(false),
            selected_plugins: RwSignal::new(Vec::new()),
            min_severity: RwSignal::new("medium".to_string()),
            email_enabled: RwSignal::new(false),
            email_recipients: RwSignal::new(String::new()),
            email_from: RwSignal::new(String::new()),
            webhook_enabled: RwSignal::new(false),
            webhook_url: RwSignal::new(String::new()),
            webhook_format: RwSignal::new("generic".to_string()),
        }
    }

    /// Writes the notification fields over `config`, so Save and Test
    /// Notification send the same values. `notify_min_severity` has no field
    /// here and keeps what `config` holds.
    pub fn write_notifications(&self, config: &mut NotificationUiConfig) {
        config.email.enabled = self.email_enabled.get_untracked();
        config.email.recipients = self
            .email_recipients
            .get_untracked()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        config.email.from_address = self.email_from.get_untracked();
        config.webhooks.enabled = self.webhook_enabled.get_untracked();
        config.webhooks.url = self.webhook_url.get_untracked();
        config.webhooks.format = self.webhook_format.get_untracked();
    }
}

impl Default for SchedulerForm {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests;
