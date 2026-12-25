#![cfg(test)]

use super::board::{hardened, in_run, nothing_open, setting_and_value, sort_findings, unmeasured};
use super::pen;
use crate::components::AreaStatus;
use crate::types::{ApplyResult, Finding, ScanResult};
use serde_json::{Value, json};

/// Built through JSON, because that is how the app receives every result.
fn finding(id: &str, severity: &str, exception: Value) -> Finding {
    serde_json::from_value(json!({
        "finding_id": id,
        "finding_category": "Kernel",
        "finding_severity": severity,
        "finding_title": id,
        "finding_description": "",
        "finding_current_value": "1",
        "finding_recommended_value": "2",
        "finding_explanation": "",
        "finding_impact": "",
        "finding_remediation_steps": [],
        "finding_compliance": [],
        "finding_exception": exception,
    }))
    .expect("a finding")
}

fn open(id: &str, severity: &str) -> Finding {
    finding(id, severity, json!({ "state": "notconfigured" }))
}

fn accepted(id: &str) -> Finding {
    finding(
        id,
        "Medium",
        json!({
            "state": "applied",
            "exception_allowed_value": "1",
            "exception_reason": "Needed for printing",
            "exception_approved_by": null,
            "exception_approved_date": null,
            "exception_ticket": null,
            "exception_expires": null,
            "exception_is_expired": false,
        }),
    )
}

fn scan(plugin: &str, findings: Vec<Finding>) -> ScanResult {
    serde_json::from_value(json!({
        "scan_plugin_id": plugin,
        "scan_success": true,
        "scan_findings": serde_json::to_value(findings).expect("findings"),
        "scan_unchecked": [],
        "scan_duration_us": 0,
        "scan_error": null,
    }))
    .expect("a scan result")
}

fn ids(findings: &[crate::utils::PluginFinding]) -> Vec<&str> {
    findings
        .iter()
        .map(|(_, f)| f.finding_id.as_str())
        .collect()
}

#[test]
fn needs_action_is_worst_first_and_leaves_exceptions_to_their_own_bay() {
    let results = [
        scan("kernel-hardening", vec![open("low", "Low"), accepted("ok")]),
        scan(
            "ssh-hardening",
            vec![open("worst", "Critical"), open("next", "High")],
        ),
    ];
    let sorted = sort_findings(&results);
    assert_eq!(ids(&sorted.needs), ["worst", "next", "low"]);
    assert_eq!(ids(&sorted.accepted), ["ok"]);
}

#[test]
fn a_run_holds_the_findings_of_its_own_areas_only() {
    let results = [
        scan("kernel-hardening", vec![open("k", "High")]),
        scan("ssh-hardening", vec![open("s", "Critical")]),
    ];
    let needs = sort_findings(&results).needs;
    assert_eq!(ids(&in_run(&needs, &["kernel"])), ["k"]);
    assert!(in_run(&needs, &[]).is_empty());
}

#[test]
fn only_real_successful_changes_count_as_hardened() {
    let change = |kind: &str, ok: bool| {
        json!({
            "change_description": format!("{kind} {ok}"),
            "change_type": kind,
            "change_success": ok,
            "change_error": null,
        })
    };
    let result: ApplyResult = serde_json::from_value(json!({
        "apply_plugin_id": "kernel-hardening",
        "apply_success": false,
        "apply_changes": [
            change("KernelParameter", true),
            change("KernelParameter", false),
            change("Skipped", true),
            change("Checkpoint", true),
        ],
        "apply_checkpoint_id": null,
        "apply_error": null,
    }))
    .expect("an apply result");
    let strips = hardened(&[result]);
    assert_eq!(strips.len(), 1);
    assert_eq!(strips[0].change, "KernelParameter true");
    assert_eq!(strips[0].area, "Kernel Hardening");
}

#[test]
fn a_change_is_split_only_when_it_names_a_setting_and_a_value() {
    assert_eq!(
        setting_and_value("Set kernel.kptr_restrict = 2"),
        Some(("kernel.kptr_restrict", "2"))
    );
    assert_eq!(
        setting_and_value("Set minlen=14 in /etc/security/pwquality.conf"),
        Some(("minlen", "14"))
    );
    assert_eq!(
        setting_and_value("Set min=8 (currently not set) in /etc/x"),
        Some(("min", "8"))
    );
    assert_eq!(
        setting_and_value("Set PermitRootLogin no in /etc/ssh/sshd_config"),
        Some(("PermitRootLogin", "no"))
    );
    for whole in [
        "Set kernel.kptr_restrict to '2' in /etc/sysctl.conf",
        "Set SELinux to enforcing mode",
        "Masked service cups",
        "Set  = 2",
        "Set key =",
    ] {
        assert_eq!(setting_and_value(whole), None, "{whole}");
    }
}

#[test]
fn an_area_without_a_result_says_why() {
    assert_eq!(unmeasured(&[]).len(), 9);

    let mut failed = scan("ssh-hardening", vec![]);
    failed.scan_success = false;
    failed.scan_error = Some("sshd is not installed".to_string());
    let left = unmeasured(&[scan("kernel-hardening", vec![]), failed]);
    assert_eq!(left.len(), 8, "the scanned area is not among them");
    assert_eq!(left[0].status, AreaStatus::Failed);
    assert_eq!(left[0].reason, "sshd is not installed");
    assert_eq!(left[1].reason, "Not scanned");
}

#[test]
fn an_empty_first_bay_never_calls_an_unmeasured_machine_clean() {
    assert!(nothing_open(&[]).starts_with("Nothing has been measured"));

    let mut failed = scan("ssh-hardening", vec![]);
    failed.scan_success = false;
    assert!(nothing_open(std::slice::from_ref(&failed)).starts_with("No area gave a result"));

    let some = [
        scan("kernel-hardening", vec![]),
        scan("pam-hardening", vec![]),
        failed,
    ];
    assert_eq!(
        nothing_open(&some),
        "Nothing open in the 2 areas that gave a result. 7 gave none, see Not measured."
    );
}

#[test]
fn the_pen_writes_every_printable_value_a_scan_is_likely_to_report() {
    let words = pen::write("minlen=12 ucredit=-1 PermitRootLogin").expect("strokes");
    assert_eq!(words.len(), 3, "one drawing per word");
    assert_eq!(words[0].strokes.len(), "minlen=12".len());
    assert!(words.iter().all(|w| w.width > 0.0));
}

/// A missing stroke must not swallow a character: The caller sets type instead.
#[test]
fn the_pen_refuses_what_it_cannot_write_in_full() {
    for text in [
        "",
        "   ",
        "a\u{e5}b",
        "a|b",
        "/etc/ssh/sshd_config.d/x",
        &"xx ".repeat(48),
    ] {
        assert!(pen::write(text).is_none(), "{text:?}");
    }
}
