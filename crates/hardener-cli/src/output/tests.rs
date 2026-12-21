#![cfg(test)]
//
// The module declaration that pulls this file in is already gated, so this
// inner attribute changes nothing about what is compiled. It is here so the
// file says what it is on its own terms: several validators decide test
// context by looking for `cfg(test)` in the file they are reading, and a test
// module that moved out of its source file would otherwise be judged as
// production code by every one of them.

//! Unit tests for [`output`](super).
//!
//! Split out of `output.rs`. This file sits in the `output/` directory beside
//! it, which the 2018 path rules allow with no `mod.rs` and no `#[path]`,
//! so `super` still resolves to `crate::output` and every import carried
//! across unchanged, private items included.
//!
//! Covers the renderers, which are the surface every CLI verdict reaches the
//! operator through. No line count is stated here on purpose: see the note in
//! `crate::cli::tests`.

use super::*;
use hardener_core::Finding;
use hardener_types::RollbackDivergence;

#[test]
fn test_format_severity_critical() {
    let formatted = format_severity(&Severity::Critical);
    assert!(formatted.to_string().contains("CRIT"));
}

#[test]
fn test_format_severity_high() {
    let formatted = format_severity(&Severity::High);
    assert!(formatted.to_string().contains("HIGH"));
}

#[test]
fn test_format_severity_medium() {
    let formatted = format_severity(&Severity::Medium);
    assert!(formatted.to_string().contains("MED"));
}

#[test]
fn test_format_severity_low() {
    let formatted = format_severity(&Severity::Low);
    assert!(formatted.to_string().contains("LOW"));
}

#[test]
fn test_format_severity_info() {
    let formatted = format_severity(&Severity::Info);
    assert!(formatted.to_string().contains("INFO"));
}

#[test]
fn format_change_error_indents_and_carries_the_message() {
    let line = format_change_error("permission denied writing /etc/sysctl.d/99-hardening.conf");
    assert!(line.starts_with("    "));
    assert!(line.contains("permission denied writing /etc/sysctl.d/99-hardening.conf"));
}

use hardener_core::plugin::{Change, ChangeType, FindingCategory, PluginId};

fn change(change_type: ChangeType, success: bool) -> Change {
    Change {
        change_description: "test change".to_string(),
        change_type,
        change_success: success,
        change_error: (!success).then(|| "nft: command failed".to_string()),
    }
}

fn apply_result(changes: Vec<Change>) -> ApplyResult {
    ApplyResult {
        apply_plugin_id: PluginId::new("firewall-hardening"),
        apply_success: false,
        apply_changes: changes,
        apply_checkpoint_id: None,
        apply_error: None,
    }
}

#[test]
fn apply_summary_reports_failures_numerically() {
    let result = apply_result(vec![
        change(ChangeType::FirewallRule, true),
        change(ChangeType::FirewallRule, false),
        change(ChangeType::FirewallRule, false),
        change(ChangeType::FirewallRule, false),
        change(ChangeType::FirewallRule, false),
        change(ChangeType::Skipped, true),
    ]);
    assert_eq!(
        apply_summary(&result),
        "1 of 5 change(s) applied, 4 failed, 1 skipped"
    );
}

#[test]
fn apply_summary_keeps_plain_wording_when_nothing_failed() {
    let all_good = apply_result(vec![
        change(ChangeType::KernelParameter, true),
        change(ChangeType::KernelParameter, true),
    ]);
    assert_eq!(apply_summary(&all_good), "2 change(s) applied");

    let with_skip = apply_result(vec![
        change(ChangeType::KernelParameter, true),
        change(ChangeType::Skipped, true),
    ]);
    assert_eq!(apply_summary(&with_skip), "1 change(s) applied, 1 skipped");
}

#[test]
fn apply_summary_reads_no_changes_when_only_a_checkpoint() {
    // The sole recorded entry is the rollback checkpoint: nothing was
    // hardened, so the summary must say so rather than "1 change applied".
    let checkpoint_only = apply_result(vec![change(ChangeType::Checkpoint, true)]);
    assert_eq!(apply_summary(&checkpoint_only), "no changes needed");
}

#[test]
fn apply_summary_excludes_checkpoint_from_applied_count() {
    let result = apply_result(vec![
        change(ChangeType::Checkpoint, true),
        change(ChangeType::KernelParameter, true),
        change(ChangeType::KernelParameter, true),
    ]);
    assert_eq!(apply_summary(&result), "2 change(s) applied");
}

fn validation_report(issues: Vec<hardener_core::ValidationIssue>) -> ValidationReport {
    ValidationReport {
        validation_report_plugin_id: PluginId::new("ssh-hardening"),
        validation_report_is_valid: issues.is_empty(),
        validation_report_issues: issues,
        validation_report_estimated_changes: vec![],
        validation_report_compliant_count: 0,
        validation_report_exceptions: vec![],
    }
}

/// The same ambiguity from the other direction: a plugin whose only drift
/// is documented by an exception also reports zero pending changes.
/// Printing the count alone reports a deliberate deviation as an absence.
#[test]
fn validation_lines_surface_settings_left_alone_by_an_exception() {
    let mut report = validation_report(vec![]);
    report.validation_report_exceptions =
        vec!["PermitRootLogin: left at 'yes' (POLICY EXCEPTION: Legacy jump host)".to_string()];

    let lines = validation_report_lines(&report);
    let joined = lines.join("\n");

    assert!(
        joined.contains("PermitRootLogin") && joined.contains("Legacy jump host"),
        "the excepted setting must be printed, got: {joined}"
    );
    assert!(
        joined.contains("0 change(s) to apply"),
        "an exception must not be counted as a pending change, got: {joined}"
    );
}

/// A plugin that could not read its config reports zero pending changes,
/// which is exactly what a host needing none reports. The issue is the
/// only thing distinguishing them, so it must reach the operator.
#[test]
fn validation_lines_surface_issues_not_just_pending_changes() {
    let lines = validation_report_lines(&validation_report(vec![hardener_core::ValidationIssue {
        validation_issue_severity: Severity::High,
        validation_issue_message: "Failed to read /etc/ssh/sshd_config".to_string(),
        validation_issue_config_key: Some("sshd_config".to_string()),
    }]));

    assert!(
        lines
            .iter()
            .any(|l| l.contains("Failed to read /etc/ssh/sshd_config")),
        "the issue must be rendered: {lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.contains("HIGH")),
        "severity must be shown so a blocking problem is distinguishable: {lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.contains("sshd_config")),
        "the config key must be shown: {lines:?}"
    );
}

#[test]
fn a_valid_report_renders_unchanged() {
    let lines = validation_report_lines(&validation_report(vec![]));
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("0 change(s) to apply"));
}

#[test]
fn compliant_suffix_only_appears_when_positive() {
    assert_eq!(compliant_suffix(0), "");
    assert_eq!(compliant_suffix(18), " (18 already compliant)");
}

#[test]
fn checkpoint_list_footer_discloses_the_cap() {
    // 25 exist, 20 shown: the footer names both counts and the escape hatch.
    assert_eq!(
        checkpoint_list_footer(20, 25),
        Some("showing 20 of 25; use --all to see all".to_string())
    );
}

/// An uncapped listing states its total too.
///
/// `history list` closes every listing with "N session(s) shown.", and
/// `checkpoint list` closed only the capped ones, so an operator reading an
/// uncapped table had to count the rows to learn how many there were and had
/// nothing telling them the table was complete. The two commands present the
/// same kind of thing and should end the same way.
#[test]
fn checkpoint_list_footer_states_the_total_when_nothing_is_hidden() {
    assert_eq!(
        checkpoint_list_footer(25, 25),
        Some("25 checkpoint(s) shown.".to_string())
    );
    assert_eq!(
        checkpoint_list_footer(1, 1),
        Some("1 checkpoint(s) shown.".to_string())
    );
    // The empty case prints "No checkpoints found." and returns before the
    // footer, so a count there would be a second answer to the same question.
    assert_eq!(checkpoint_list_footer(0, 0), None);
}

/// The text listing must name the category the JSON already carries.
///
/// `plugins --format json` emits `plugin_category` for all nine plugins and
/// the text listing omitted it entirely, so the two views of the same command
/// disagreed about what a plugin is. The category is what tells an operator
/// which of the nine to reach for; the description alone leaves them reading
/// all nine.
#[test]
fn the_plugin_detail_line_names_the_category() {
    let mut plugin = metadata("SSH Hardening");
    plugin.plugin_category = FindingCategory::Network;
    plugin.plugin_description = "Hardens OpenSSH server configuration".to_string();

    assert_eq!(
        plugin_detail_line(&plugin),
        "[Network] Hardens OpenSSH server configuration"
    );
}

fn metadata(name: &str) -> PluginMetadata {
    PluginMetadata {
        plugin_category: FindingCategory::Audit,
        plugin_description: "test".to_string(),
        plugin_id: PluginId::new("audit-hardening"),
        plugin_name: name.to_string(),
        plugin_version: "0.1.0".to_string(),
        plugin_reads: StateSource::Unknown,
    }
}

fn unchecked(id: &str, title: &str) -> UncheckedCheck {
    UncheckedCheck {
        unchecked_check_id: id.to_string(),
        unchecked_title: title.to_string(),
        unchecked_category: FindingCategory::Audit,
        unchecked_reason: "listing loaded audit rules (auditctl -l) requires root".to_string(),
        unchecked_blocker: hardener_types::UncheckedBlocker::Privilege,
        unchecked_compliance: vec![],
    }
}

fn finding(title: &str) -> Finding {
    Finding {
        finding_category: FindingCategory::Audit,
        finding_current_value: "off".to_string(),
        finding_description: "test description".to_string(),
        finding_explanation: String::new(),
        finding_id: "audit-001".to_string(),
        finding_impact: String::new(),
        finding_recommended_value: "on".to_string(),
        finding_remediation_steps: vec![],
        finding_severity: Severity::Medium,
        finding_title: title.to_string(),
        finding_compliance: vec![],
        finding_exception: hardener_types::ExceptionOutcome::NotConfigured,
        finding_exception_key: None,
        finding_state_source: StateSource::Unknown,
    }
}

fn scan_result(
    success: bool,
    findings: Vec<Finding>,
    unchecked: Vec<UncheckedCheck>,
) -> ScanResult {
    ScanResult {
        scan_plugin_id: PluginId::new("audit-hardening"),
        scan_success: success,
        scan_findings: findings,
        scan_unchecked: unchecked,
        scan_duration_us: 0,
        scan_error: (!success).then(|| "auditctl -l: permission denied".to_string()),
        scan_skipped: None,
    }
}

/// The machine-facing half of the same honesty problem. Without these two
/// keys a plugin whose scan failed serialises identically to a compliant
/// one, so every JSON consumer reads a failure as a pass.
#[test]
fn json_entry_carries_scan_success_and_error() {
    let entries = scan_json(&[(
        metadata("Audit Rules Hardening"),
        scan_result(false, vec![], vec![]),
    )]);

    assert_eq!(entries[0]["scan_success"], serde_json::json!(false));
    assert_eq!(
        entries[0]["scan_error"],
        serde_json::json!("auditctl -l: permission denied")
    );

    // A successful scan still says so explicitly, so a consumer can trust
    // the key's presence rather than inferring from its absence.
    let clean = scan_json(&[(
        metadata("Audit Rules Hardening"),
        scan_result(true, vec![], vec![]),
    )]);
    assert_eq!(clean[0]["scan_success"], serde_json::json!(true));
    assert_eq!(clean[0]["scan_error"], serde_json::json!(null));
}

/// A failed scan carries no findings, which is exactly what a compliant
/// host looks like. The terminal must never render that as a tick.
#[test]
fn a_failed_scan_never_renders_as_a_clean_plugin() {
    let lines = scan_plugin_lines(
        &metadata("Audit Rules Hardening"),
        &scan_result(false, vec![], vec![]),
    );

    assert!(
        !lines.iter().any(|l| l.contains("No issues found")),
        "a failed scan must not claim a clean result: {lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.contains("scan did not complete")),
        "the failure must be stated: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("auditctl -l: permission denied")),
        "the reason must survive to the operator: {lines:?}"
    );
}

/// A finding the configuration documents as an accepted deviation is not
/// a violation. The terminal rendered it with its severity, byte-identical
/// to a live finding, so an operator could not tell which of their
/// findings their own policy already accounts for. Every other renderer in
/// the project labels it.
#[test]
fn a_policy_excepted_finding_is_not_rendered_as_a_violation() {
    let mut excepted = finding("Root login permitted");
    excepted.finding_exception = hardener_types::ExceptionOutcome::Applied(
        hardener_types::FindingPolicyException::default(),
    );
    let lines = scan_plugin_lines(
        &metadata("Audit Rules Hardening"),
        &scan_result(true, vec![excepted], vec![]),
    );
    let rendered = lines.join("\n");

    assert!(
        rendered.contains(hardener_types::POLICY_EXCEPTION_LABEL),
        "a documented deviation must be labelled: {rendered:?}"
    );
    assert!(
        !rendered.contains("[MED"),
        "a documented deviation must not render as a severity: {rendered:?}"
    );
}

/// A finding whose configured exception did not apply is still a live
/// violation, so it keeps its real severity, but the operator must be told
/// the exception did nothing rather than left to assume it was covered.
#[test]
fn a_declined_exception_gets_its_own_line_and_keeps_its_severity() {
    let mut declined = finding("Root login permitted");
    declined.finding_severity = Severity::High;
    declined.finding_exception =
        hardener_types::ExceptionOutcome::Declined(hardener_types::FindingExceptionDeclined {
            exception_declined_reason: hardener_types::DeclineReason::ValueMismatch {
                documented: "yes".to_string(),
                observed: "prohibit-password".to_string(),
            },
            exception_reason: "legacy jump host".to_string(),
        });
    let lines = scan_plugin_lines(
        &metadata("Audit Rules Hardening"),
        &scan_result(true, vec![declined], vec![]),
    );
    let joined = lines.join("\n");

    assert!(
        joined.contains("exception not applied"),
        "the operator must be told their exception did nothing: {joined}"
    );
    assert!(
        joined.contains("'prohibit-password'"),
        "and what the host actually has: {joined}"
    );
    assert!(
        joined.contains("[HIGH"),
        "a declined finding is live, so it must keep its real severity: {joined}"
    );
    assert!(
        !joined.contains(&format!("[{}]", hardener_types::POLICY_EXCEPTION_LABEL)),
        "a declined finding must not wear the exception label in the severity slot, \
         which is what an applied exception does instead: {joined}"
    );
}

/// A declined finding already carries a `finding_exception_key`, the operator
/// having written the exception at that key already. The hint that tells an
/// operator with no exception how to write one must not also print here: it
/// would tell them to write the exception they already wrote, right next to
/// the line explaining why that exception did not work.
#[test]
fn a_declined_exception_is_not_told_how_to_except_it_again() {
    let mut declined = finding("Root login permitted");
    declined.finding_severity = Severity::High;
    declined.finding_exception_key = Some("permit-root-login".to_string());
    declined.finding_exception =
        hardener_types::ExceptionOutcome::Declined(hardener_types::FindingExceptionDeclined {
            exception_declined_reason: hardener_types::DeclineReason::ValueMismatch {
                documented: "yes".to_string(),
                observed: "prohibit-password".to_string(),
            },
            exception_reason: "legacy jump host".to_string(),
        });
    let lines = scan_plugin_lines(
        &metadata("Audit Rules Hardening"),
        &scan_result(true, vec![declined], vec![]),
    );
    let joined = lines.join("\n");

    assert!(
        !joined.contains("accept as a documented deviation"),
        "an operator whose exception was declined already wrote one; \
         telling them to write it again is telling them to repeat what \
         did not work: {joined}"
    );
    assert!(
        joined.contains("exception not applied"),
        "the declined line must still be present: {joined}"
    );
}

#[test]
fn unchecked_only_plugin_gets_a_named_header_and_deduped_lines() {
    let entries = vec![
        unchecked("audit-time-change", "Audit rule: time-change"),
        unchecked("audit-time-change", "Audit rule: time-change"),
        unchecked("audit-time-change", "Audit rule: time-change"),
        unchecked("audit-time-change", "Audit rule: time-change"),
        unchecked("audit-identity", "Audit rule: identity"),
    ];
    let lines = scan_plugin_lines(
        &metadata("Audit Rules Hardening"),
        &scan_result(true, vec![], entries),
    );

    let header = &lines[0];
    assert!(
        header.contains("Audit Rules Hardening"),
        "header must name the plugin: {header}"
    );
    assert!(
        header.contains("5 check(s) require root; run with sudo for a full scan"),
        "header must keep the honest raw count: {header}"
    );

    let time_change: Vec<_> = lines
        .iter()
        .filter(|l| l.contains("Audit rule: time-change"))
        .collect();
    assert_eq!(time_change.len(), 1, "duplicates must collapse: {lines:?}");
    assert!(
        time_change[0].contains("(x4)"),
        "collapsed line must carry its multiplier: {}",
        time_change[0]
    );
    assert!(
        lines.iter().any(|l| l.contains("Audit rule: identity")),
        "unique entries must survive dedupe: {lines:?}"
    );
}

#[test]
fn mixed_plugin_nests_findings_and_unchecked_under_one_header() {
    let lines = scan_plugin_lines(
        &metadata("PAM Hardening"),
        &scan_result(
            true,
            vec![finding("Password history not enforced")],
            vec![unchecked("pam-minlen", "PAM setting: minlen")],
        ),
    );

    let named: Vec<_> = lines
        .iter()
        .filter(|l| l.contains("PAM Hardening"))
        .collect();
    assert_eq!(named.len(), 1, "exactly one plugin header: {lines:?}");
    assert!(
        lines[0].contains("PAM Hardening"),
        "header first: {lines:?}"
    );
    assert!(lines[0].contains("1 finding(s)"));
    assert!(
        lines
            .iter()
            .any(|l| l.contains("1 check(s) require root; run with sudo for a full scan")),
        "unchecked sub-header nests under the same plugin: {lines:?}"
    );
    assert!(lines.iter().any(|l| l.contains("PAM setting: minlen")));
}

#[test]
fn clean_plugin_line_is_unchanged() {
    let lines = scan_plugin_lines(
        &metadata("SSH Hardening"),
        &scan_result(true, vec![], vec![]),
    );
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("SSH Hardening"));
    assert!(lines[0].contains("No issues found"));
}

/// An exception is keyed per check, and nothing in the interface named that
/// key: a finding's id is derived from it by a transform that loses
/// information, so reading the source was the only way to learn it. The scan
/// is where an operator is looking at the finding they want to keep.
#[test]
fn a_keyed_finding_names_the_exception_that_would_accept_it() {
    let mut keyed = finding("Bluetooth service is enabled");
    keyed.finding_exception_key = Some("bluetooth".to_string());
    let lines = scan_plugin_lines(
        &metadata("Audit Rules Hardening"),
        &scan_result(true, vec![keyed], vec![]),
    );
    let rendered = lines.join("\n");

    assert!(
        rendered.contains(r#"[audit.exceptions."bluetooth"]"#),
        "the scan must name the complete config.toml path an exception needs: {rendered:?}",
    );
}

/// A key with a dot in it is not a bare TOML key. An operator pasting an
/// unquoted net.ipv4.ip_forward would create three nested tables rather than
/// one exception, and the file would parse, so nothing would tell them.
#[test]
fn a_dotted_exception_key_is_quoted() {
    let mut keyed = finding("IP forwarding is enabled");
    keyed.finding_exception_key = Some("net.ipv4.ip_forward".to_string());
    let lines = scan_plugin_lines(
        &metadata("Audit Rules Hardening"),
        &scan_result(true, vec![keyed], vec![]),
    );

    assert!(
        lines.join("\n").contains(r#""net.ipv4.ip_forward""#),
        "a dotted key must be quoted, or it names three tables instead of one key",
    );
}

/// The operator who already wrote one does not need telling how.
#[test]
fn an_already_excepted_finding_is_not_told_how_to_except_it() {
    let mut excepted = finding("Bluetooth service is enabled");
    excepted.finding_exception_key = Some("bluetooth".to_string());
    excepted.finding_exception = hardener_types::ExceptionOutcome::Applied(
        hardener_types::FindingPolicyException::default(),
    );
    let lines = scan_plugin_lines(
        &metadata("Audit Rules Hardening"),
        &scan_result(true, vec![excepted], vec![]),
    );

    assert!(
        !lines.join("\n").contains("exceptions."),
        "a finding already resting on an exception must not be offered another",
    );
}

/// Some findings are not about a value an operator could accept, and offering
/// them an exception would offer a setting that changes nothing.
#[test]
fn a_keyless_finding_is_offered_no_exception() {
    let lines = scan_plugin_lines(
        &metadata("Audit Rules Hardening"),
        &scan_result(
            true,
            vec![finding("PAM directive is unenforceable")],
            vec![],
        ),
    );

    assert!(
        !lines.join("\n").contains("exceptions."),
        "a finding with no exception key must not be offered one",
    );
}

/// An unrecognised plugin has no section to name, and guessing one would send
/// an operator to a table nothing reads.
#[test]
fn an_unknown_plugin_offers_no_exception_path() {
    let mut keyed = finding("Something");
    keyed.finding_exception_key = Some("some-key".to_string());
    let mut meta = metadata("Third Party Plugin");
    meta.plugin_id = PluginId::new("third-party");
    let lines = scan_plugin_lines(&meta, &scan_result(true, vec![keyed], vec![]));

    assert!(
        !lines.join("\n").contains("exceptions."),
        "an unmapped plugin must say nothing rather than guess a section",
    );
}

fn rollback_result_fixture(divergences: Vec<RollbackDivergence>) -> RollbackResult {
    RollbackResult {
        rollback_checkpoint_id: "cp-1".to_string(),
        rollback_checkpoint_name: "before apply".to_string(),
        rollback_success: true,
        rollback_files: Vec::new(),
        rollback_reloads: Vec::new(),
        rollback_divergences: divergences,
    }
}

/// An empty vector prints no header. A rollback with nothing to report must
/// not look eventful.
#[test]
fn a_clean_rollback_prints_no_divergence_block() {
    let result = rollback_result_fixture(Vec::new());

    assert!(divergence_lines(&result).is_empty());
}

/// Both states reach the operator, and each carries its subject and its
/// sentence. A row that printed only the state would send them nowhere.
#[test]
fn each_state_prints_its_subject_and_sentence() {
    let result = rollback_result_fixture(vec![
        RollbackDivergence {
            divergence_plugin_id: "kernel-hardening".to_string(),
            divergence_subject: "net.ipv4.conf.all.log_martians".to_string(),
            divergence_state: DivergenceState::Diverged,
            divergence_detail: "reads 1 and no configuration file names it".to_string(),
            divergence_expected: None,
        },
        RollbackDivergence {
            divergence_plugin_id: "firewall-hardening".to_string(),
            divergence_subject: "ufw".to_string(),
            divergence_state: DivergenceState::Unverifiable,
            divergence_detail: "ufw status needs root".to_string(),
            divergence_expected: None,
        },
    ]);

    let lines = divergence_lines(&result);

    let joined = lines.join("\n");
    assert!(joined.contains("net.ipv4.conf.all.log_martians"));
    assert!(joined.contains("diverged"));
    assert!(joined.contains("could not check"));
    assert!(joined.contains("ufw status needs root"));
}

/// Finding 6 (final review): the subject column used to be `{:<32}`, but
/// `net.ipv4.conf.default.accept_source_route`, a real managed parameter
/// name, is 41 characters, so a row carrying it printed its state at a
/// different column from every shorter row. The state must land at the same
/// column whichever row carries the longest name.
#[test]
fn the_state_column_aligns_even_for_the_longest_managed_parameter_name() {
    let result = rollback_result_fixture(vec![
        RollbackDivergence {
            divergence_plugin_id: "kernel-hardening".to_string(),
            divergence_subject: "net.ipv4.conf.default.accept_source_route".to_string(),
            divergence_state: DivergenceState::Diverged,
            divergence_detail: "the longest managed parameter name".to_string(),
            divergence_expected: None,
        },
        RollbackDivergence {
            divergence_plugin_id: "kernel-hardening".to_string(),
            divergence_subject: "kernel.kptr_restrict".to_string(),
            divergence_state: DivergenceState::Diverged,
            divergence_detail: "a much shorter one".to_string(),
            divergence_expected: None,
        },
    ]);

    let lines = divergence_lines(&result);
    let row_lines: Vec<&String> = lines
        .iter()
        .filter(|line| line.starts_with("  kernel-hardening"))
        .collect();
    assert_eq!(row_lines.len(), 2, "one header line per row: {lines:?}");

    let state_column = |line: &str| {
        line.find("diverged")
            .expect("a diverged row prints 'diverged'")
    };
    assert_eq!(
        state_column(row_lines[0]),
        state_column(row_lines[1]),
        "the state must start at the same column for every row, longest name included: \
         {row_lines:?}"
    );
}

/// The three arms of the result line, and the middle one is a regression test.
///
/// Until the differential suite's first container run of the audit oracle, a
/// plugin carrying an apply_error had its whole summary replaced by that error,
/// so an operator was told nothing about what HAD been applied. The audit
/// plugin under nspawn writes its rules file and fails the reload, and read as
/// indistinguishable from a plugin that applied nothing.
#[test]
fn apply_result_line_keeps_the_count_beside_a_partial_failure() {
    let mut partial = apply_result(vec![
        change(ChangeType::ConfigFile, true),
        change(ChangeType::Service, false),
    ]);
    partial.apply_error = Some("Some changes failed".to_string());
    assert_eq!(
        apply_result_line(&partial),
        "1 of 2 change(s) applied, 1 failed: Some changes failed"
    );
}

#[test]
fn apply_result_line_leaves_an_error_alone_when_nothing_was_attempted() {
    let mut nothing = apply_result(vec![]);
    nothing.apply_error = Some("No firewall backend: nothing installed".to_string());
    assert_eq!(
        apply_result_line(&nothing),
        "No firewall backend: nothing installed",
        "'no changes needed' beside an error would contradict it"
    );
}

#[test]
fn apply_result_line_is_the_plain_summary_without_an_error() {
    let clean = apply_result(vec![change(ChangeType::KernelParameter, true)]);
    assert_eq!(apply_result_line(&clean), "1 change(s) applied");
}

/// An unmarked row is unexpected and prints above every marked one, whatever
/// order the plugins handed them over in. The input here is deliberately
/// expected-first so a renderer that preserved input order fails.
#[test]
fn unexpected_rows_print_before_expected_ones() {
    let result = rollback_result_fixture(vec![
        RollbackDivergence {
            divergence_plugin_id: "service-minimisation".to_string(),
            divergence_subject: "bluetooth".to_string(),
            divergence_state: DivergenceState::Diverged,
            divergence_detail: "reads enabled but is not running".to_string(),
            divergence_expected: Some("a rollback never starts a unit".to_string()),
        },
        RollbackDivergence {
            divergence_plugin_id: "ssh-hardening".to_string(),
            divergence_subject: "sshd".to_string(),
            divergence_state: DivergenceState::Diverged,
            divergence_detail: "running and masked".to_string(),
            divergence_expected: None,
        },
    ]);

    let joined = divergence_lines(&result).join("\n");

    let unexpected_at = joined.find("sshd").expect("the unexpected row prints");
    let expected_at = joined.find("bluetooth").expect("the expected row prints");
    assert!(
        unexpected_at < expected_at,
        "the surprising row has to come first, whatever order the plugins gave: {joined}"
    );
}

/// Finding 5 (final review, maintainer approved): within the unexpected group,
/// a `Diverged` row prints before an `Unverifiable` one, whatever order the
/// plugin handed them over in. On every systemd host the glob-source
/// `Unverifiable` row from `/usr/lib/sysctl.d/50-default.conf` is a constant,
/// and burying a genuine `Diverged` finding behind it teaches the operator to
/// skip the block. The input here is deliberately `Unverifiable`-first so a
/// renderer that kept input order fails.
#[test]
fn unexpected_diverged_rows_print_before_unexpected_unverifiable_ones() {
    let result = rollback_result_fixture(vec![
        RollbackDivergence {
            divergence_plugin_id: "kernel-hardening".to_string(),
            divergence_subject: "/usr/lib/sysctl.d/50-default.conf".to_string(),
            divergence_state: DivergenceState::Unverifiable,
            divergence_detail: "this configuration source could not be read".to_string(),
            divergence_expected: None,
        },
        RollbackDivergence {
            divergence_plugin_id: "ssh-hardening".to_string(),
            divergence_subject: "sshd".to_string(),
            divergence_state: DivergenceState::Diverged,
            divergence_detail: "running and masked".to_string(),
            divergence_expected: None,
        },
    ]);

    let joined = divergence_lines(&result).join("\n");

    let diverged_at = joined.find("sshd").expect("the diverged row prints");
    let unverifiable_at = joined
        .find("50-default.conf")
        .expect("the unverifiable row prints");
    assert!(
        diverged_at < unverifiable_at,
        "a measured disagreement has to come before a constant probe ceiling, whatever \
         order the plugins gave: {joined}"
    );
}

/// The heading prints whenever any expected row does, including when every row
/// is expected. An operator must never have to infer that an unlabelled block
/// is the alarming kind.
#[test]
fn the_expected_heading_prints_even_when_every_row_is_expected() {
    let result = rollback_result_fixture(vec![RollbackDivergence {
        divergence_plugin_id: "mac-hardening".to_string(),
        divergence_subject: "mac".to_string(),
        divergence_state: DivergenceState::Unverifiable,
        divergence_detail: "no MAC system can be read here. See #242.".to_string(),
        divergence_expected: Some("a stated ceiling. #242".to_string()),
    }]);

    let joined = divergence_lines(&result).join("\n");

    assert!(
        joined.contains("Expected, by design:"),
        "an unlabelled block must always mean the alarming kind: {joined}"
    );
}

/// No expected rows, no heading. A rollback with nothing routine to report
/// must not print an empty section.
#[test]
fn no_expected_rows_prints_no_expected_heading() {
    let result = rollback_result_fixture(vec![RollbackDivergence {
        divergence_plugin_id: "ssh-hardening".to_string(),
        divergence_subject: "sshd".to_string(),
        divergence_state: DivergenceState::Diverged,
        divergence_detail: "running and masked".to_string(),
        divergence_expected: None,
    }]);

    let joined = divergence_lines(&result).join("\n");

    assert!(!joined.contains("Expected, by design:"), "{joined}");
}

/// The reason prints under its row. A demoted row that did not say why it was
/// demoted would be worse than one that was never demoted: the operator would
/// see a quieter row and no account of the quiet.
#[test]
fn an_expected_row_prints_its_reason() {
    let result = rollback_result_fixture(vec![RollbackDivergence {
        divergence_plugin_id: "service-minimisation".to_string(),
        divergence_subject: "bluetooth".to_string(),
        divergence_state: DivergenceState::Diverged,
        divergence_detail: "reads enabled but is not running".to_string(),
        divergence_expected: Some("a rollback never starts a unit".to_string()),
    }]);

    let joined = divergence_lines(&result).join("\n");

    assert!(
        joined.contains("a rollback never starts a unit"),
        "{joined}"
    );
}

// --- skip markers ------------------------------------------------------------
//
// A marker entry is a plugin the config turned off, riding in the results so
// wire consumers and persisted sessions receive the reason. These pin both
// faces: the machine contract carries the key, and the terminal renders the
// marker as neither a failure nor a clean tick.

/// The wire half: a marker names itself in JSON, and every ordinary entry
/// carries the key as null, so a consumer can trust its presence rather
/// than infer from absence.
#[test]
fn json_entry_carries_scan_skipped() {
    let mut marker = scan_result(false, vec![], vec![]);
    marker.scan_skipped = Some(hardener_types::SkipReason::DisabledByConfig);

    let entries = scan_json(&[(metadata("Audit Rules Hardening"), marker.clone())]);
    assert_eq!(
        entries[0]["scan_skipped"],
        serde_json::json!("DisabledByConfig")
    );

    let ordinary = scan_json(&[(
        metadata("Audit Rules Hardening"),
        scan_result(true, vec![], vec![]),
    )]);
    assert_eq!(ordinary[0]["scan_skipped"], serde_json::json!(null));
}

/// The terminal half: a plugin that never ran renders as skipped, not as a
/// scan that did not complete, because the remedies are different edits.
#[test]
fn a_skip_marker_renders_as_skipped_by_config_not_as_a_failure() {
    let mut marker = scan_result(false, vec![], vec![]);
    marker.scan_skipped = Some(hardener_types::SkipReason::DisabledByConfig);

    let lines = scan_plugin_lines(&metadata("Audit Rules Hardening"), &marker);

    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("skipped by config"));
    assert!(
        !lines[0].contains("did not complete"),
        "a plugin that never ran did not fail: {}",
        lines[0]
    );
}

/// The instant type the formatting calls take. These two helpers moved when
/// chrono left the workspace, and the tests below pass the module's own
/// constants, so they check the patterns the tool writes with. The expected
/// text is unchanged.
fn instant(seconds: i64, nanoseconds: u32) -> time::Timestamp {
    time::from_unix_parts(seconds, nanoseconds).expect("a representable instant")
}

fn formatted(instant: time::Timestamp, pattern: &str) -> String {
    time::format_utc(instant, pattern)
}

#[test]
fn the_human_readable_utc_pattern_is_pinned() {
    assert_eq!(
        formatted(instant(1767225600, 0), time::REPORT_STAMP),
        "2026-01-01 00:00:00 UTC"
    );
}

#[test]
fn the_underscore_file_name_pattern_is_pinned() {
    assert_eq!(
        formatted(instant(1767225600, 0), time::FILE_STAMP_UNDERSCORE),
        "20260101_000000"
    );
}

#[test]
fn the_hyphen_file_name_pattern_is_pinned() {
    assert_eq!(
        formatted(instant(1767225600, 0), time::FILE_STAMP_HYPHEN),
        "20260101-000000"
    );
}

#[test]
fn unix_seconds_are_rendered_as_utc_by_format_timestamp() {
    assert_eq!(format_timestamp(1767225600), "2026-01-01 00:00:00 UTC");
}

#[test]
fn a_timestamp_the_library_cannot_hold_is_shown_as_unknown() {
    assert_eq!(format_timestamp(253402300799), "Unknown");
}

/// A plugin that reports one failure as its error and as a failed change has
/// it printed once, under the change.
///
/// The SSH plugin's refused second factor is that shape, and its paragraph of
/// explanation reached the terminal three times in one result: after the
/// count, as the change, and as the change's detail. Read off an Arch VM on
/// 2026-12-15.
#[test]
fn a_failure_the_change_already_states_is_printed_once() {
    let reason = "these accounts could not get past the password prompt: keyonly";
    let mut refused = apply_result(vec![Change {
        change_description: format!("Second factor not applied: {reason}"),
        change_error: Some(reason.to_string()),
        ..change(ChangeType::ConfigFile, false)
    }]);
    refused.apply_error = Some(format!("Second factor not applied: {reason}"));

    assert_eq!(
        apply_result_line(&refused),
        "0 of 1 change(s) applied, 1 failed"
    );
    assert_eq!(change_error_detail(&refused.apply_changes[0]), None);
}

/// The detail still prints wherever it says something the description does
/// not, and never under a change that succeeded.
#[test]
fn change_error_detail_keeps_what_the_description_lacks() {
    let failed = Change {
        change_description: "Reload audit rules".to_string(),
        change_error: Some("augenrules exited 1".to_string()),
        ..change(ChangeType::Service, false)
    };
    assert_eq!(change_error_detail(&failed), Some("augenrules exited 1"));

    let succeeded = Change {
        change_error: Some("stale".to_string()),
        ..change(ChangeType::Service, true)
    };
    assert_eq!(change_error_detail(&succeeded), None);
}

fn finding_reading(title: &str, source: StateSource) -> Finding {
    Finding {
        finding_state_source: source,
        ..finding(title)
    }
}

fn plugin_reading(name: &str, source: StateSource) -> PluginMetadata {
    PluginMetadata {
        plugin_reads: source,
        ..metadata(name)
    }
}

/// A saved-config verdict and a running-state verdict send an operator to
/// different remedies, so the line says which one it is.
#[test]
fn a_finding_line_names_the_state_its_check_read() {
    let lines = scan_plugin_lines(
        &metadata("SSH Hardening"),
        &scan_result(
            true,
            vec![finding_reading(
                "PermitRootLogin is yes",
                StateSource::Saved,
            )],
            vec![],
        ),
    );
    let title = lines
        .iter()
        .find(|l| l.contains("PermitRootLogin is yes"))
        .expect("the finding's line");
    assert!(title.contains("[saved config]"), "{title:?}");
}

/// A pass has no finding to carry a label, so the clean line carries the
/// plugin's own.
#[test]
fn a_clean_plugin_line_names_what_the_plugin_reads() {
    let lines = scan_plugin_lines(
        &plugin_reading("Kernel Hardening", StateSource::Both),
        &scan_result(true, vec![], vec![]),
    );
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("No issues found"));
    assert!(
        lines[0].contains("[running state and saved config]"),
        "{:?}",
        lines[0]
    );
}

/// A producer that stated nothing, or a scan persisted before the field
/// existed, gets no label rather than a guessed one.
#[test]
fn an_unknown_source_prints_no_label() {
    let findings = scan_plugin_lines(
        &metadata("Audit Rules Hardening"),
        &scan_result(true, vec![finding("Audit off")], vec![]),
    );
    let clean = scan_plugin_lines(
        &metadata("Audit Rules Hardening"),
        &scan_result(true, vec![], vec![]),
    );
    // Joined, so the assertions sit at the top level and an empty render
    // cannot pass by having no lines to loop over.
    let printed = [findings, clean].concat().join("\n");
    assert!(printed.contains("Audit off"), "{printed:?}");
    assert!(printed.contains("No issues found"), "{printed:?}");
    assert!(
        !printed.contains("running state") && !printed.contains("saved config"),
        "{printed:?}"
    );
}

/// The legend explains each label the operator saw, once, and nothing they
/// did not see: A failed or skipped plugin prints no label, so its source
/// must not reach the legend either.
#[test]
fn the_legend_lists_each_shown_source_once_in_order_of_appearance() {
    let mut skipped = scan_result(true, vec![], vec![]);
    skipped.scan_skipped = Some(hardener_types::SkipReason::DisabledByConfig);
    let results = vec![
        (
            metadata("SSH Hardening"),
            scan_result(
                true,
                vec![
                    finding_reading("a", StateSource::Saved),
                    finding_reading("b", StateSource::Saved),
                    finding_reading("c", StateSource::Unknown),
                ],
                vec![],
            ),
        ),
        (
            plugin_reading("MAC System Hardening", StateSource::Running),
            scan_result(true, vec![], vec![]),
        ),
        (
            plugin_reading("Firewall Hardening", StateSource::Both),
            scan_result(false, vec![], vec![]),
        ),
        (
            plugin_reading("Kernel Hardening", StateSource::Both),
            skipped,
        ),
    ];
    assert_eq!(
        state_sources_shown(&results),
        vec![StateSource::Saved, StateSource::Running]
    );
}

/// The legend's rule and the lines' rule are one rule: Every source the
/// legend names appears as a label on some line, and every label printed is
/// in the legend.
#[test]
fn the_legend_names_exactly_the_labels_the_lines_carry() {
    let results = vec![
        (
            plugin_reading("SSH Hardening", StateSource::Saved),
            scan_result(
                true,
                vec![finding_reading("a", StateSource::Running)],
                vec![unchecked("x", "X")],
            ),
        ),
        (
            plugin_reading("PAM Hardening", StateSource::Both),
            scan_result(true, vec![], vec![unchecked("y", "Y")]),
        ),
        (
            plugin_reading("Permissions", StateSource::Both),
            scan_result(true, vec![], vec![]),
        ),
    ];
    let lines: Vec<String> = results
        .iter()
        .flat_map(|(m, r)| scan_plugin_lines(m, r))
        .collect();
    let shown = state_sources_shown(&results);
    for source in [StateSource::Running, StateSource::Saved, StateSource::Both] {
        let tag = format!("[{}]", source.label().unwrap());
        assert_eq!(
            lines.iter().any(|l| l.contains(&tag)),
            shown.contains(&source),
            "{source:?}: lines {lines:?}, legend {shown:?}"
        );
    }
}

/// A JSON consumer reads a clean plugin's source from the plugin entry; a
/// finding's source travels inside the finding.
#[test]
fn the_json_entry_names_what_the_plugin_reads() {
    let entries = scan_json(&[(
        plugin_reading("SSH Hardening", StateSource::Saved),
        scan_result(true, vec![finding_reading("a", StateSource::Saved)], vec![]),
    )]);
    assert_eq!(entries[0]["plugin_reads"], serde_json::json!("Saved"));
    assert_eq!(
        entries[0]["findings"][0]["finding_state_source"],
        serde_json::json!("Saved")
    );
}
