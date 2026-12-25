#![cfg(test)]

use super::*;
use crate::types::{ExceptionOutcome, FindingCategory, FindingPolicyException, PluginId};
use hardener_types::{SkipReason, StateSource};

fn finding(id: &str, severity: Severity, exception: ExceptionOutcome) -> Finding {
    Finding {
        finding_category: FindingCategory::Kernel,
        finding_current_value: String::new(),
        finding_description: String::new(),
        finding_explanation: String::new(),
        finding_id: id.to_string(),
        finding_impact: String::new(),
        finding_recommended_value: String::new(),
        finding_remediation_steps: vec![],
        finding_severity: severity,
        finding_title: format!("Title of {id}"),
        finding_compliance: vec![],
        finding_exception: exception,
        finding_exception_key: None,
        finding_state_source: StateSource::Unknown,
    }
}

fn live(id: &str, severity: Severity) -> Finding {
    finding(id, severity, ExceptionOutcome::NotConfigured)
}

fn allowed(id: &str) -> Finding {
    let exception = ExceptionOutcome::Applied(FindingPolicyException::default());
    finding(id, Severity::Critical, exception)
}

fn result(plugin: &str, findings: Vec<Finding>) -> ScanResult {
    ScanResult {
        scan_plugin_id: PluginId::new(plugin),
        scan_success: true,
        scan_findings: findings,
        scan_unchecked: vec![],
        scan_duration_us: 0,
        scan_error: None,
        scan_skipped: None,
    }
}

fn disabled(plugin: &str) -> ScanResult {
    ScanResult {
        scan_skipped: Some(SkipReason::DisabledByConfig),
        ..result(plugin, vec![])
    }
}

fn failed(plugin: &str) -> ScanResult {
    ScanResult {
        scan_success: false,
        ..result(plugin, vec![])
    }
}

#[test]
fn notes_run_from_worst_to_what_policy_allows() {
    let areas = survey(&[result(
        "kernel-hardening",
        vec![
            allowed("a"),
            live("b", Severity::Low),
            live("c", Severity::Critical),
        ],
    )]);
    let gaps: Vec<Gap> = areas[0].notes.iter().map(|note| note.gap).collect();
    assert_eq!(gaps, [Gap::Critical, Gap::Low, Gap::Exception]);
    assert_eq!(area_of(&areas, "b"), Some(0));
    assert_eq!(area_of(&areas, "nowhere"), None);
}

#[test]
fn nothing_scanned_is_never_worded_or_drawn_as_clean() {
    let areas = survey(&[]);
    assert_eq!(headline(&areas), "Nothing measured yet");
    assert!(blind_spots(&areas).is_some());
    assert_eq!(surveyed(&areas), [false; SIDES]);
    assert!(areas.iter().all(|a| a.short_status() == "Not scanned"));
}

#[test]
fn a_clean_area_says_so_and_an_unmeasured_one_says_why() {
    let areas = survey(&[
        result("kernel-hardening", vec![]),
        disabled("ssh-hardening"),
        failed("pam-hardening"),
    ]);
    let line = |k: usize| areas[k].status_line();
    assert_eq!(line(0).as_deref(), Some("No findings"));
    assert_eq!(line(1).as_deref(), Some("Disabled by config"));
    assert_eq!(line(2).as_deref(), Some("Not scanned"));
    assert_eq!(line(3).as_deref(), Some("Scan failed"));
    assert_eq!(headline(&areas), "No findings");
    assert_eq!(
        blind_spots(&areas).as_deref(),
        Some(
            "6 areas were not scanned, 1 is disabled by config, 1 failed to scan. \
             A dotted wall is not a sound one: Nobody has looked there."
        )
    );
}

#[test]
fn the_headline_counts_live_findings_only() {
    let areas = survey(&[
        result(
            "kernel-hardening",
            vec![live("a", Severity::High), live("b", Severity::Info)],
        ),
        result("service-minimisation", vec![allowed("c")]),
    ]);
    assert_eq!(headline(&areas), "2 findings in 1 area");
    assert_eq!(areas[4].status_line().as_deref(), Some("No findings"));
    assert!(caption(&areas).is_some_and(|line| line.starts_with("1 more is allowed by policy. ")));
    assert_eq!(tally(&areas)[5], (Gap::Exception, 1));
    assert_eq!(tally(&areas)[0], (Gap::Critical, 0));
}

#[test]
fn a_bastion_shows_the_worst_of_a_long_list() {
    let mut findings: Vec<Finding> = (0..60)
        .map(|i| live(&format!("f{i}"), Severity::Low))
        .collect();
    findings.push(live("worst", Severity::Critical));
    let areas = survey(&[result("kernel-hardening", findings)]);
    let bastion = areas[0].bastion(3, Work::None);
    assert_eq!(bastion.gaps, [Gap::Critical, Gap::Low, Gap::Low]);
    assert_eq!(areas[0].short_status(), "61 findings");
}

#[test]
fn every_area_measured_leaves_no_blind_spot() {
    let all: Vec<ScanResult> = area_tiles(&[])
        .iter()
        .map(|t| result(t.id, vec![]))
        .collect();
    assert_eq!(blind_spots(&survey(&all)), None);
}
