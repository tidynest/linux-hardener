//! Audit plugin tests using MockExecutor.
//!
//! These tests verify plugin behavior without touching real auditd.

mod common;

use anyhow::Context as _;
use common::test_checkpoint_manager;
use hardener_common::types::{PluginId, Severity};
use hardener_core::{
    CommandOutput, Context, ExceptionOutcome, FileMetadata, MockExecutor, PluginConfig,
    PolicyException, SystemExecutor, UncheckedBlocker, plugin::HardeningPlugin,
};
use hardener_plugins::AuditHardeningPlugin;
use hardener_types::{ComplianceFramework, DeclineReason, StateSource};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

/// One or more rules for every category, as [`fully_configured_audit_executor`]
/// has them loaded and a host in order has them saved.
const CONFIGURED_RULES: &str = r#"-a always,exit -F arch=b64 -S adjtimex -S settimeofday -k time-change
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/security/opasswd -p wa -k identity
-a always,exit -F arch=b64 -S sethostname -S setdomainname -k network-change
-w /etc/hosts -p wa -k network-change
-a always,exit -F arch=b64 -S chmod -k perm-mod
-a always,exit -F arch=b64 -S chown -k perm-mod
-w /usr/bin/sudo -p x -k privileged
-w /usr/bin/su -p x -k privileged
-a always,exit -F arch=b64 -S unlink -k delete
-w /sbin/insmod -p x -k modules
-w /sbin/rmmod -p x -k modules
-w /sbin/modprobe -p x -k modules
"#;

/// Creates a mock executor with auditd fully configured and running.
fn fully_configured_audit_executor() -> MockExecutor {
    MockExecutor::new()
        .with_command_exists("auditd", true)
        .with_command(
            "systemctl",
            &["is-enabled", "auditd"],
            CommandOutput {
                stdout: "enabled\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_command(
            "systemctl",
            &["is-active", "auditd"],
            CommandOutput {
                stdout: "active\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        // All rules are configured
        .with_command(
            "auditctl",
            &["-l"],
            CommandOutput {
                stdout: CONFIGURED_RULES.to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
}

/// Creates a mock executor where auditd is not installed.
fn no_auditd_executor() -> MockExecutor {
    MockExecutor::new().with_command_exists("auditd", false)
}

/// Creates a mock executor where auditd is installed but not enabled/running.
fn auditd_disabled_executor() -> MockExecutor {
    MockExecutor::new()
        .with_command_exists("auditd", true)
        .with_command(
            "systemctl",
            &["is-enabled", "auditd"],
            CommandOutput {
                stdout: "disabled\n".to_string(),
                stderr: String::new(),
                exit_code: 1,
            },
        )
        .with_command(
            "systemctl",
            &["is-active", "auditd"],
            CommandOutput {
                stdout: "inactive\n".to_string(),
                stderr: String::new(),
                exit_code: 3,
            },
        )
        .with_command(
            "auditctl",
            &["-l"],
            CommandOutput {
                stdout: "No rules\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
}

/// Creates a mock executor with auditd running but missing some rules.
fn partial_rules_executor() -> MockExecutor {
    MockExecutor::new()
        .with_command_exists("auditd", true)
        .with_command(
            "systemctl",
            &["is-enabled", "auditd"],
            CommandOutput {
                stdout: "enabled\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_command(
            "systemctl",
            &["is-active", "auditd"],
            CommandOutput {
                stdout: "active\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        // Only identity rules configured, missing others
        .with_command(
            "auditctl",
            &["-l"],
            CommandOutput {
                stdout: r#"-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
"#
                .to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
}

#[tokio::test]
async fn test_audit_scan_fully_configured_no_findings() {
    let executor = fully_configured_audit_executor().with_file(RULES_FILE, CONFIGURED_RULES);
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = AuditHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(
        result.scan_success,
        "fully configured audit scan should succeed"
    );
    assert_eq!(result.scan_plugin_id, PluginId::new("audit-hardening"));
    assert!(
        result.scan_findings.is_empty(),
        "Fully configured audit should have no findings, but got: {:?}",
        result
            .scan_findings
            .iter()
            .map(|f| &f.finding_title)
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn test_audit_scan_not_installed() {
    let executor = no_auditd_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = AuditHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(result.scan_success, "scan with no auditd should succeed");
    assert_eq!(result.scan_findings.len(), 1);

    let finding = &result.scan_findings[0];
    assert_eq!(finding.finding_id, "audit_not_installed");
    assert_eq!(finding.finding_severity, Severity::Critical);
    assert_eq!(finding.finding_current_value, "not installed");
}

/// A host with no auditd cannot be asked whether its audit service is enabled,
/// and returning no unchecked entries makes the report answer yes.
///
/// `AUDIT_FINDING_TYPES` has five members, of which only `not_installed`
/// answers a presence question. `not_enabled`, `not_running`, `config` and
/// `rules` all describe an auditd that exists. `coverage()` declares every
/// control they map as assessed, so when the not-installed arm returned
/// `scan_unchecked: vec![]` the generator passed those controls on the absence
/// of findings that could never fire, and CIS 4.1.1.2 printed PASS one line
/// under the 4.1.1.1 that failed for exactly that reason (#166).
///
/// The same defect as #159 in the MAC plugin, and fixed the same way.
#[tokio::test]
async fn audit_reports_post_install_checks_unchecked_when_auditd_is_absent() {
    let ctx = Context::with_executor(Arc::new(no_auditd_executor()));
    let plugin = AuditHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(
        result
            .scan_findings
            .iter()
            .any(|f| f.finding_id == "audit_not_installed"),
        "absence is still asserted as a finding; this test is about what \
         accompanies it"
    );

    let entry = result
        .scan_unchecked
        .iter()
        .find(|u| u.unchecked_check_id == "auditd-post-install")
        .expect(
            "a host without auditd must report the checks that need auditd as \
             unchecked, or their controls auto-pass on findings that cannot fire",
        );

    assert_eq!(
        entry.unchecked_blocker,
        UncheckedBlocker::Environment,
        "an uninstalled package stays uninstalled under sudo, so offering a \
         privileged re-run would be a wrong remedy"
    );

    assert!(
        entry.unchecked_compliance.iter().any(|m| {
            m.compliance_framework == ComplianceFramework::CIS
                && m.compliance_control_id == "4.1.1.2"
        }),
        "the entry must carry CIS 4.1.1.2, the control that printed PASS beside \
         the FAIL saying auditd is not installed"
    );
}

#[tokio::test]
async fn test_audit_scan_disabled_and_stopped() {
    let executor = auditd_disabled_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = AuditHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(result.scan_success, "disabled auditd scan should succeed");

    let finding_ids: Vec<_> = result
        .scan_findings
        .iter()
        .map(|f| f.finding_id.as_str())
        .collect();

    // Should find auditd not enabled and not running
    assert!(
        finding_ids.contains(&"audit_not_enabled"),
        "should flag auditd not enabled, got: {finding_ids:?}"
    );
    assert!(
        finding_ids.contains(&"auditd_not_running"),
        "should flag auditd not running, got: {finding_ids:?}"
    );

    // Check severities
    let not_enabled = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "audit_not_enabled")
        .unwrap();
    assert_eq!(not_enabled.finding_severity, Severity::High);
}

#[tokio::test]
async fn test_audit_scan_missing_rules() {
    let executor = partial_rules_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = AuditHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(result.scan_success, "partial rules scan should succeed");

    let finding_ids: Vec<_> = result
        .scan_findings
        .iter()
        .map(|f| f.finding_id.as_str())
        .collect();

    // Should find missing rule categories
    // identity rules are present, but time-change, network-change, perm-mod,
    // privileged, delete, modules should be flagged
    assert!(
        finding_ids.iter().any(|id| id.contains("time_change")),
        "Should flag missing time-change rules"
    );
    assert!(
        finding_ids.iter().any(|id| id.contains("network_change")),
        "Should flag missing network-change rules"
    );
    assert!(
        finding_ids.iter().any(|id| id.contains("perm_mod")),
        "Should flag missing perm-mod rules"
    );

    // identity is present, should NOT be flagged
    // Note: The plugin checks for category name in the rule, so we need to verify
}

#[tokio::test]
async fn test_audit_scan_finding_structure() {
    let executor = no_auditd_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = AuditHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    let finding = &result.scan_findings[0];

    assert_eq!(finding.finding_id, "audit_not_installed");
    assert!(
        !finding.finding_compliance.is_empty(),
        "audit finding should have compliance mappings"
    );
    assert_eq!(
        finding.finding_compliance[0].compliance_control_id,
        "4.1.1.1"
    );
    assert!(
        !finding.finding_remediation_steps.is_empty(),
        "audit finding should have remediation steps"
    );
}

#[tokio::test]
async fn test_audit_validate_with_auditd() {
    let executor = partial_rules_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = AuditHardeningPlugin::new();
    let config = hardener_core::PluginConfig::default();

    let result = plugin.validate(&ctx, &config).await.unwrap();

    assert!(
        result.validation_report_is_valid,
        "validation with auditd should be valid"
    );
    // Should have estimated changes for missing rules
    assert!(
        !result.validation_report_estimated_changes.is_empty(),
        "partial rules should produce estimated changes"
    );
}

#[tokio::test]
async fn test_audit_validate_no_auditd() {
    let executor = no_auditd_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = AuditHardeningPlugin::new();
    let config = hardener_core::PluginConfig::default();

    let result = plugin.validate(&ctx, &config).await.unwrap();

    assert!(
        !result.validation_report_is_valid,
        "validation without auditd should be invalid"
    );
    assert!(
        !result.validation_report_issues.is_empty(),
        "validation without auditd should have issues"
    );

    let issue = &result.validation_report_issues[0];
    assert_eq!(issue.validation_issue_severity, Severity::Critical);
    assert!(
        issue.validation_issue_message.contains("auditd"),
        "issue should mention auditd, got: {}",
        issue.validation_issue_message
    );
}

#[tokio::test]
async fn test_audit_scan_duration_recorded() {
    let executor = fully_configured_audit_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = AuditHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(
        result.scan_duration_us > 0,
        "scan duration should be recorded"
    );
}

#[tokio::test]
async fn test_audit_scan_logs_commands() {
    let executor = partial_rules_executor();
    let ctx = Context::with_executor(Arc::new(executor.clone()));
    let plugin = AuditHardeningPlugin::new();

    let _ = plugin.scan(&ctx, &PluginConfig::default()).await;

    let log = executor.log();

    // Should have executed systemctl and auditctl commands
    assert!(
        log.commands_executed
            .iter()
            .any(|(cmd, _)| cmd == "systemctl"),
        "Should execute systemctl"
    );
    assert!(
        log.commands_executed
            .iter()
            .any(|(cmd, _)| cmd == "auditctl"),
        "Should execute auditctl"
    );
}

#[tokio::test]
async fn test_audit_metadata() {
    let plugin = AuditHardeningPlugin::new();
    let metadata = plugin.metadata();

    assert_eq!(metadata.plugin_id, PluginId::new("audit-hardening"));
    assert_eq!(metadata.plugin_name, "Audit Rules Hardening");
}

#[tokio::test]
async fn test_audit_scan_with_remote_executor() {
    let executor = MockExecutor::new()
        .remote()
        .with_description("ssh://admin@server.example.com")
        .with_command_exists("auditd", true)
        .with_command(
            "systemctl",
            &["is-enabled", "auditd"],
            CommandOutput {
                stdout: "enabled\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_command(
            "systemctl",
            &["is-active", "auditd"],
            CommandOutput {
                stdout: "inactive\n".to_string(), // Not running on remote
                stderr: String::new(),
                exit_code: 3,
            },
        )
        .with_command(
            "auditctl",
            &["-l"],
            CommandOutput {
                stdout: "No rules\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        );

    assert!(
        executor.is_remote(),
        "remote executor should report as remote"
    );

    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = AuditHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(result.scan_success, "remote audit scan should succeed");
    // Should find auditd not running on remote
    assert!(
        result
            .scan_findings
            .iter()
            .any(|f| f.finding_id == "auditd_not_running"),
        "should find auditd not running on remote, got: {:?}",
        result
            .scan_findings
            .iter()
            .map(|f| &f.finding_id)
            .collect::<Vec<_>>()
    );
}

/// Creates a mock executor simulating permission denied when running `auditctl -l`.
/// This is Bug E: auditctl requires root to list rules.
fn auditctl_permission_denied_executor() -> MockExecutor {
    MockExecutor::new()
        .with_command_exists("auditd", true)
        .with_command(
            "systemctl",
            &["is-enabled", "auditd"],
            CommandOutput {
                stdout: "enabled\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_command(
            "systemctl",
            &["is-active", "auditd"],
            CommandOutput {
                stdout: "active\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        // auditctl -l fails with permission denied (needs root)
        .with_command(
            "auditctl",
            &["-l"],
            CommandOutput {
                stdout: String::new(),
                stderr: "You must be root to run this program.\n".to_string(),
                exit_code: 1,
            },
        )
}

/// BUG E TEST: This test exposes the false positive bug.
///
/// When `auditctl -l` fails due to permission denied, the plugin should NOT
/// report all 25 rules as "not configured" - it should either:
/// 1. Report "Unable to verify audit rules (permission denied)"
/// 2. Return scan_success=false with appropriate error
/// 3. Mark findings as "unknown" status instead of "not configured"
///
/// Currently this test will FAIL because the plugin incorrectly reports
/// all audit rules as missing when it can't check them due to permissions.
#[tokio::test]
async fn test_audit_scan_permission_denied_should_not_report_missing_rules() {
    let executor = auditctl_permission_denied_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = AuditHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    // auditd is installed, enabled, and running
    // But auditctl -l failed with permission denied

    // We should NOT have 25 "rule not configured" findings
    // because we don't actually know if the rules are configured or not
    let rule_findings: Vec<_> = result
        .scan_findings
        .iter()
        .filter(|f| {
            f.finding_id.contains("rule_") || f.finding_description.contains("not configured")
        })
        .collect();

    // BUG E: Currently this incorrectly reports ~25 findings for missing rules
    // The correct behaviour would be:
    // A) No rule findings (because we don't know the actual state)
    // B) scan_success = false with permission error
    // C) Findings that say "Unable to verify" (not "not configured")

    // This assertion documents the EXPECTED behaviour
    assert!(
        rule_findings.is_empty(),
        "BUG E: Permission denied on auditctl should NOT result in 'rule not configured' findings. \
         We cannot verify rules without root access. \
         Got {} findings: {:?}",
        rule_findings.len(),
        rule_findings
            .iter()
            .take(5)
            .map(|f| &f.finding_id)
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn test_audit_apply_skips_exceptions() {
    // Auditd installed, enabled, running: apply writes rules file.
    // Exception on "modules" category: those 3 rules should be absent.
    //
    // The rules directory is registered here and in every other apply fixture
    // because the audit package ships it on nearly every host. Apply creates a
    // missing one before writing into it, so a fixture that left it out would
    // describe an unusual host and reach a mkdir instead of the write these
    // assertions are about. The hosts that genuinely lack it have their own
    // tests at the end of this file.
    let ok = CommandOutput {
        stdout: String::new(),
        stderr: String::new(),
        exit_code: 0,
    };
    let executor = MockExecutor::new()
        .with_command_exists("auditd", true)
        .with_command_exists("augenrules", true)
        .with_command(
            "systemctl",
            &["is-enabled", "auditd"],
            CommandOutput {
                stdout: "enabled\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_command(
            "systemctl",
            &["is-active", "auditd"],
            CommandOutput {
                stdout: "active\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_directory("/etc/audit/rules.d")
        .with_command(
            "chmod",
            &["0640", "/etc/audit/rules.d/hardening.rules"],
            ok.clone(),
        )
        .with_command("augenrules", &["--load"], ok);

    let mut ctx = Context::with_executor(Arc::new(executor.clone()));
    let plugin = AuditHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "modules".to_string(),
        PolicyException {
            value: "skip".to_string(),
            allowed: true,
            reason: "Module loading monitored by separate HIDS".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );

    let result = plugin.apply(&mut ctx, &config).await.unwrap();

    // Should have a "skipped" change for modules category
    let skipped = result.apply_changes.iter().find(|c| {
        c.change_description.contains("skipped") && c.change_description.contains("modules")
    });
    assert!(
        skipped.is_some(),
        "should have a skipped change for modules category"
    );
    assert!(
        skipped
            .expect("checked above")
            .change_description
            .contains("HIDS"),
    );

    // Verify the written rules file does NOT contain module rules
    let log = executor.log();
    let rules_write = log
        .files_written
        .iter()
        .find(|(p, _)| p.to_str().unwrap().contains("hardening.rules"));
    assert!(rules_write.is_some(), "should have written rules file");
    let rules_content = &rules_write.expect("checked above").1;

    // "insmod", "rmmod", "modprobe" should NOT appear (they're the 3 module rules)
    assert!(
        !rules_content.contains("insmod"),
        "excepted module rules should not appear in rules file"
    );
    // Other categories should still appear
    assert!(
        rules_content.contains("identity"),
        "non-excepted categories should still appear"
    );
}

/// Builds a mock executor for the reload-failure scenarios: auditd is
/// installed, enabled and running, the rules file writes fine, but both
/// `augenrules --load` and the `systemctl restart auditd` fallback fail
/// (mirroring Arch, where the auditd unit ships `RefuseManualStop=yes` so
/// the systemctl leg is always refused). `auditctl -s` output is supplied
/// by the caller to select the immutable vs. non-immutable case.
fn reload_fails_executor(auditctl_status: CommandOutput) -> MockExecutor {
    let ok = CommandOutput {
        stdout: String::new(),
        stderr: String::new(),
        exit_code: 0,
    };
    MockExecutor::new()
        .with_command_exists("auditd", true)
        .with_command_exists("augenrules", true)
        .with_command(
            "systemctl",
            &["is-enabled", "auditd"],
            CommandOutput {
                stdout: "enabled\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_command(
            "systemctl",
            &["is-active", "auditd"],
            CommandOutput {
                stdout: "active\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_directory("/etc/audit/rules.d")
        .with_command(
            "chmod",
            &["0640", "/etc/audit/rules.d/hardening.rules"],
            ok.clone(),
        )
        .with_command(
            "augenrules",
            &["--load"],
            CommandOutput {
                stdout: String::new(),
                stderr: "augenrules: failed to load rules\n".to_string(),
                exit_code: 1,
            },
        )
        .with_command(
            "systemctl",
            &["restart", "auditd"],
            CommandOutput {
                stdout: String::new(),
                stderr: "Failed to restart auditd.service: Operation refused, unit auditd.service may be requested by dependency only (it is configured to refuse manual start/stop).\n".to_string(),
                exit_code: 1,
            },
        )
        .with_command("auditctl", &["-s"], auditctl_status)
}

#[tokio::test]
async fn test_audit_apply_reload_immutable_becomes_skip() {
    // auditctl -s reports the kernel audit config is locked (-e 2): both
    // reload legs are dead until reboot, but this is not a plugin failure.
    let executor = reload_fails_executor(CommandOutput {
        stdout: "enabled 2\nfailure 1\npid 0\nrate_limit 0\n".to_string(),
        stderr: String::new(),
        exit_code: 0,
    });
    let mut ctx = Context::with_executor(Arc::new(executor));
    let plugin = AuditHardeningPlugin::new();
    let config = PluginConfig::default();

    let result = plugin.apply(&mut ctx, &config).await.unwrap();

    assert!(
        result.apply_success,
        "reload failure explained by immutable audit config must not fail the apply"
    );

    let reload_change = result
        .apply_changes
        .iter()
        .find(|c| c.change_description.to_lowercase().contains("reboot"))
        .expect("should record a reboot-required change");
    assert!(reload_change.is_skipped(), "must be a Skipped change");
    assert!(
        reload_change.change_success,
        "the skipped change itself must report success"
    );
    assert!(
        reload_change.change_description.contains("-e 2")
            || reload_change.change_description.contains("locked"),
        "description should explain the immutable audit config, got: {}",
        reload_change.change_description
    );
}

#[tokio::test]
async fn test_audit_apply_reload_failure_not_immutable_stays_failed() {
    // auditctl -s reports normal (non-immutable) enabled state: both reload
    // legs genuinely failed, so this must remain a real failure. The load
    // failure is NOT a "Rule exists" collision, so no flush may run and the
    // error must say the previously loaded rules are still active.
    let executor = reload_fails_executor(CommandOutput {
        stdout: "enabled 1\nfailure 1\npid 0\nrate_limit 0\n".to_string(),
        stderr: String::new(),
        exit_code: 0,
    });
    let mut ctx = Context::with_executor(Arc::new(executor.clone()));
    let plugin = AuditHardeningPlugin::new();
    let config = PluginConfig::default();

    let result = plugin.apply(&mut ctx, &config).await.unwrap();

    assert!(
        !result.apply_success,
        "a genuinely broken reload (not immutable) must still fail the apply"
    );

    let reload_change = result
        .apply_changes
        .iter()
        .find(|c| {
            c.change_description
                .contains("Failed to reload audit rules")
        })
        .expect("should still record the reload failure");
    assert!(!reload_change.change_success);
    assert!(!reload_change.is_skipped());
    assert!(
        reload_change
            .change_error
            .as_deref()
            .is_some_and(|error| error.contains("still active")),
        "a no-flush failure must say the previous rules are still loaded, got: {:?}",
        reload_change.change_error
    );

    let log = executor.log();
    assert!(
        !log.commands_executed
            .iter()
            .any(|(cmd, args)| cmd == "auditctl" && args == &["-D".to_string()]),
        "a load failure without 'Rule exists' must never flush the kernel rule set"
    );
}

#[tokio::test]
async fn audit_apply_error_names_the_change_that_failed() {
    // #171. `ApplyResult::failure_reason` prefers `apply_error` and only falls
    // back to what the failed changes recorded, so a constant string here
    // shadows the detail the plugin already has. On the fleet path that string
    // is the only text an operator ever sees: the walk's ssh tier printed
    // `x audit-hardening: Some changes failed` beside two plugins naming exact
    // causes, while this same reload failure knew the previous rules were
    // still loaded.
    let executor = reload_fails_executor(CommandOutput {
        stdout: "enabled 1\nfailure 1\npid 0\nrate_limit 0\n".to_string(),
        stderr: String::new(),
        exit_code: 0,
    });
    let mut ctx = Context::with_executor(Arc::new(executor));
    let plugin = AuditHardeningPlugin::new();
    let config = PluginConfig::default();

    let result = plugin.apply(&mut ctx, &config).await.unwrap();

    assert!(!result.apply_success, "the reload genuinely failed");
    let reported = result
        .failure_reason()
        .expect("a failed apply must report some reason");
    assert_ne!(
        reported, "Some changes failed",
        "the generic string shadows what the failed changes recorded"
    );
    assert!(
        reported.contains("still active"),
        "the reason must carry what the failed change said, got: {reported}"
    );
}

#[tokio::test]
async fn test_audit_apply_reload_failure_probe_exit_nonzero_stays_failed() {
    // The immutability probe itself fails (non-zero exit) but emits partial
    // stdout that happens to contain "enabled 2": untrusted output from a
    // failed probe must never downgrade a genuine reload failure to a skip.
    let executor = reload_fails_executor(CommandOutput {
        stdout: "enabled 2\n".to_string(),
        stderr: "auditctl: Operation not permitted\n".to_string(),
        exit_code: 1,
    });
    let mut ctx = Context::with_executor(Arc::new(executor));
    let plugin = AuditHardeningPlugin::new();
    let config = PluginConfig::default();

    let result = plugin.apply(&mut ctx, &config).await.unwrap();

    assert!(
        !result.apply_success,
        "a failed probe must not be trusted, even if its stdout says enabled 2"
    );

    let reload_change = result
        .apply_changes
        .iter()
        .find(|c| {
            c.change_description
                .contains("Failed to reload audit rules")
        })
        .expect("should still record the reload failure");
    assert!(!reload_change.change_success);
    assert!(!reload_change.is_skipped());
}

#[tokio::test]
async fn test_audit_apply_reload_success_unaffected() {
    // Happy path: augenrules succeeds, so the immutability probe must never
    // run and the existing success change is unchanged.
    let ok = CommandOutput {
        stdout: String::new(),
        stderr: String::new(),
        exit_code: 0,
    };
    let executor = MockExecutor::new()
        .with_command_exists("auditd", true)
        .with_command_exists("augenrules", true)
        .with_command(
            "systemctl",
            &["is-enabled", "auditd"],
            CommandOutput {
                stdout: "enabled\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_command(
            "systemctl",
            &["is-active", "auditd"],
            CommandOutput {
                stdout: "active\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_directory("/etc/audit/rules.d")
        .with_command(
            "chmod",
            &["0640", "/etc/audit/rules.d/hardening.rules"],
            ok.clone(),
        )
        .with_command("augenrules", &["--load"], ok);

    let mut ctx = Context::with_executor(Arc::new(executor.clone()));
    let plugin = AuditHardeningPlugin::new();
    let config = PluginConfig::default();

    let result = plugin.apply(&mut ctx, &config).await.unwrap();

    assert!(result.apply_success);
    let reload_change = result
        .apply_changes
        .iter()
        .find(|c| {
            c.change_description
                .contains("Loaded audit rules into running daemon")
        })
        .expect("should record the successful reload");
    assert!(reload_change.change_success);
    assert!(!reload_change.is_skipped());

    let log = executor.log();
    assert!(
        !log.commands_executed
            .iter()
            .any(|(cmd, args)| cmd == "auditctl" && args == &["-s".to_string()]),
        "the immutability probe must not run when reload succeeds"
    );
}

/// Common scaffold for the duplicate-collision retry scenarios: auditd
/// installed, enabled and running, augenrules present, rules directory
/// creatable. Callers register the `augenrules --load` sequence and the
/// `auditctl -D` flush outcome themselves.
fn reload_retry_executor() -> MockExecutor {
    let ok = CommandOutput {
        stdout: String::new(),
        stderr: String::new(),
        exit_code: 0,
    };
    MockExecutor::new()
        .with_command_exists("auditd", true)
        .with_command_exists("augenrules", true)
        .with_command(
            "systemctl",
            &["is-enabled", "auditd"],
            CommandOutput {
                stdout: "enabled\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_command(
            "systemctl",
            &["is-active", "auditd"],
            CommandOutput {
                stdout: "active\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_directory("/etc/audit/rules.d")
        .with_command("chmod", &["0640", "/etc/audit/rules.d/hardening.rules"], ok)
}

/// The `augenrules --load` output seen on a re-apply: kernel-resident rules
/// from the previous load collide with the merged set.
fn rule_exists_failure() -> CommandOutput {
    CommandOutput {
        stdout: String::new(),
        stderr: "/usr/sbin/augenrules: Error sending add rule data request (Rule exists)\n\
                 There was an error in line 6 of /etc/audit/audit.rules\n"
            .to_string(),
        exit_code: 1,
    }
}

#[tokio::test]
async fn test_audit_apply_rule_exists_flushes_and_retries() {
    // Re-apply scenario: the first `augenrules --load` collides with the
    // kernel-resident rules from a previous apply ("Rule exists"). The
    // plugin must flush with `auditctl -D` and retry the load once, and
    // only in that order: load, flush, load.
    let ok = CommandOutput {
        stdout: String::new(),
        stderr: String::new(),
        exit_code: 0,
    };
    let executor = reload_retry_executor()
        .with_command_sequence(
            "augenrules",
            &["--load"],
            vec![rule_exists_failure(), ok.clone()],
        )
        .with_command("auditctl", &["-D"], ok);

    let mut ctx = Context::with_executor(Arc::new(executor.clone()));
    let plugin = AuditHardeningPlugin::new();
    let config = PluginConfig::default();

    let result = plugin.apply(&mut ctx, &config).await.unwrap();

    assert!(
        result.apply_success,
        "re-apply must succeed after the retry"
    );

    let log = executor.log();
    let load_indices: Vec<usize> = log
        .commands_executed
        .iter()
        .enumerate()
        .filter(|(_, (cmd, args))| cmd == "augenrules" && args == &["--load".to_string()])
        .map(|(index, _)| index)
        .collect();
    let flush_index = log
        .commands_executed
        .iter()
        .position(|(cmd, args)| cmd == "auditctl" && args == &["-D".to_string()])
        .expect("auditctl -D should have run as the flush");
    assert_eq!(load_indices.len(), 2, "load should run exactly twice");
    assert!(
        load_indices[0] < flush_index && flush_index < load_indices[1],
        "order must be load, flush, load; got loads at {load_indices:?}, flush at {flush_index}"
    );
}

#[tokio::test]
async fn test_audit_apply_rule_exists_flush_failure_still_succeeds() {
    // The flush is best-effort: if `auditctl -D` itself errors but the
    // retried load succeeds anyway, the apply must succeed. The flush's
    // exit status is never allowed to affect the outcome.
    let ok = CommandOutput {
        stdout: String::new(),
        stderr: String::new(),
        exit_code: 0,
    };
    let executor = reload_retry_executor()
        .with_command_sequence("augenrules", &["--load"], vec![rule_exists_failure(), ok])
        .with_command(
            "auditctl",
            &["-D"],
            CommandOutput {
                stdout: String::new(),
                stderr: "Error deleting all rules\n".to_string(),
                exit_code: 1,
            },
        );

    let mut ctx = Context::with_executor(Arc::new(executor));
    let plugin = AuditHardeningPlugin::new();
    let config = PluginConfig::default();

    let result = plugin.apply(&mut ctx, &config).await.unwrap();

    assert!(
        result.apply_success,
        "a failed best-effort flush must not fail the apply when the retried load succeeds"
    );
    let reload_change = result
        .apply_changes
        .iter()
        .find(|c| {
            c.change_description
                .contains("Loaded audit rules into running daemon")
        })
        .expect("should still record the successful reload");
    assert!(reload_change.change_success);
}

#[tokio::test]
async fn test_audit_apply_rule_exists_retry_failure_discloses_flush() {
    // Both loads fail (the first with "Rule exists", so a flush happened in
    // between) and the systemctl fallback fails on a non-immutable host:
    // the failure must be preserved and its error must disclose that the
    // kernel rule set was flushed, naming the manual reload path, because
    // the host may now be running with no audit rules loaded.
    let executor = reload_retry_executor()
        .with_command_sequence(
            "augenrules",
            &["--load"],
            vec![
                rule_exists_failure(),
                CommandOutput {
                    stdout: String::new(),
                    stderr: "augenrules: failed to load rules\n".to_string(),
                    exit_code: 1,
                },
            ],
        )
        .with_command(
            "auditctl",
            &["-D"],
            CommandOutput {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_command(
            "systemctl",
            &["restart", "auditd"],
            CommandOutput {
                stdout: String::new(),
                stderr: "Failed to restart auditd.service\n".to_string(),
                exit_code: 1,
            },
        )
        .with_command(
            "auditctl",
            &["-s"],
            CommandOutput {
                stdout: "enabled 1\nfailure 1\npid 0\nrate_limit 0\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        );

    let mut ctx = Context::with_executor(Arc::new(executor));
    let plugin = AuditHardeningPlugin::new();
    let config = PluginConfig::default();

    let result = plugin.apply(&mut ctx, &config).await.unwrap();

    assert!(
        !result.apply_success,
        "a reload still failing after the flush-and-retry must fail the apply"
    );
    let reload_change = result
        .apply_changes
        .iter()
        .find(|c| {
            c.change_description
                .contains("Failed to reload audit rules")
        })
        .expect("should record the reload failure");
    let error = reload_change
        .change_error
        .as_deref()
        .expect("the failure must carry an error message");
    assert!(
        error.contains("may currently be unloaded") && error.contains("auditctl -R"),
        "the error must disclose the flush and the manual reload path, got: {error}"
    );
}

#[tokio::test]
async fn test_audit_validate_skips_exceptions() {
    // Partial rules (only identity); normally many missing.
    // Exception on "modules" should reduce the missing count.
    let executor = partial_rules_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = AuditHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "modules".to_string(),
        PolicyException {
            value: "skip".to_string(),
            allowed: true,
            reason: "Module loading monitored externally".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );

    let report = plugin.validate(&ctx, &config).await.unwrap();

    // Without exception: partial_rules_executor has only identity rules.
    // All other categories are missing. With "modules" excepted, the 3 module
    // rules should be excluded from the missing count.
    let config_no_exception = PluginConfig::default();
    let report_no_exception = plugin.validate(&ctx, &config_no_exception).await.unwrap();

    // Both should have an "Add N audit-rules" entry
    let get_count = |changes: &[String]| -> Option<usize> {
        changes
            .iter()
            .find(|c| c.contains("audit-rules"))
            .and_then(|c| c.split_whitespace().nth(1))
            .and_then(|n| n.parse().ok())
    };

    let count_with = get_count(&report.validation_report_estimated_changes);
    let count_without = get_count(&report_no_exception.validation_report_estimated_changes);

    assert!(
        report
            .validation_report_exceptions
            .iter()
            .any(|l| l.contains("modules")),
        "an excepted category must still be previewed"
    );
    assert!(
        !report
            .validation_report_exceptions
            .iter()
            .any(|l| l.contains("skip")),
        "the advisory value was never compared against the host, so the preview \
         may not present it as the category's state: {:?}",
        report.validation_report_exceptions
    );

    assert!(
        count_with.is_some(),
        "should have audit-rules change with exception"
    );
    assert!(
        count_without.is_some(),
        "should have audit-rules change without exception"
    );
    assert!(
        count_with.expect("checked") < count_without.expect("checked"),
        "excepted category should reduce missing rule count: {} should be < {}",
        count_with.expect("checked"),
        count_without.expect("checked")
    );
}

#[tokio::test]
async fn test_audit_apply_is_idempotent_when_rules_file_already_matches() {
    // Mirrors the kernel persistent-config drift guard: a second apply on a
    // host whose /etc/audit/rules.d/hardening.rules already equals the desired
    // content must rewrite nothing, back up nothing and reload nothing, and
    // record exactly one Skipped "already up to date" change so a compliant
    // host reports zero applied changes instead of "2 change(s) applied".
    let ok = CommandOutput {
        stdout: String::new(),
        stderr: String::new(),
        exit_code: 0,
    };
    let executor = MockExecutor::new()
        .with_command_exists("auditd", true)
        .with_command_exists("augenrules", true)
        .with_command(
            "systemctl",
            &["is-enabled", "auditd"],
            CommandOutput {
                stdout: "enabled\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_command(
            "systemctl",
            &["is-active", "auditd"],
            CommandOutput {
                stdout: "active\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_directory("/etc/audit/rules.d")
        .with_command(
            "chmod",
            &["0640", "/etc/audit/rules.d/hardening.rules"],
            ok.clone(),
        )
        .with_command("augenrules", &["--load"], ok);

    let mut ctx = Context::with_executor(Arc::new(executor.clone()));
    let plugin = AuditHardeningPlugin::new();
    let config = PluginConfig::default();

    // First apply writes the rules file and reloads the running daemon.
    let first = plugin.apply(&mut ctx, &config).await.unwrap();
    assert!(first.apply_success, "first apply should succeed: {first:?}");
    assert!(
        first.applied_change_count() >= 1,
        "first apply must do real work (write + reload), got: {:?}",
        first.apply_changes
    );

    // Isolate the second apply's activity from the first.
    executor.clear_log();

    // Second apply: the file now matches the desired content byte-for-byte.
    let second = plugin.apply(&mut ctx, &config).await.unwrap();
    assert!(
        second.apply_success,
        "compliant re-apply should succeed: {second:?}"
    );
    assert_eq!(
        second.applied_change_count(),
        0,
        "a compliant re-apply must count zero applied changes, got: {:?}",
        second.apply_changes
    );

    // Exactly one Skipped "already up to date" change, nothing else counted.
    let up_to_date = second
        .apply_changes
        .iter()
        .find(|c| c.change_description.contains("already up to date"))
        .expect("should record an 'already up to date' skip");
    assert!(
        up_to_date.is_skipped(),
        "the up-to-date entry must be a Skipped change, got: {up_to_date:?}"
    );

    // No rewrite, no backup, no mkdir, no reload on the compliant re-apply.
    let log = executor.log();
    assert!(
        log.files_written.is_empty(),
        "no rules file may be rewritten when it already matches, wrote: {:?}",
        log.files_written
    );
    assert!(
        !log.commands_executed
            .iter()
            .any(|(cmd, _)| cmd == "augenrules"),
        "no reload may run on a compliant re-apply, commands: {:?}",
        log.commands_executed
    );
    assert!(
        !log.commands_executed.iter().any(|(cmd, _)| cmd == "cp"),
        "no backup may be created on a compliant re-apply, commands: {:?}",
        log.commands_executed
    );
    assert!(
        !log.commands_executed.iter().any(|(cmd, _)| cmd == "mkdir"),
        "no directory creation on a compliant re-apply, commands: {:?}",
        log.commands_executed
    );
}

#[tokio::test]
async fn test_audit_apply_rewrites_when_rules_file_read_fails() {
    // Fail-safe: if the current rules file cannot be read (permission/IO), the
    // apply must treat the content as drifted and write, never skip a needed
    // audit hardening because the current state was unknowable.
    let ok = CommandOutput {
        stdout: String::new(),
        stderr: String::new(),
        exit_code: 0,
    };
    let executor = MockExecutor::new()
        .with_command_exists("auditd", true)
        .with_command_exists("augenrules", true)
        .with_command(
            "systemctl",
            &["is-enabled", "auditd"],
            CommandOutput {
                stdout: "enabled\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_command(
            "systemctl",
            &["is-active", "auditd"],
            CommandOutput {
                stdout: "active\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_directory("/etc/audit/rules.d")
        .with_command(
            "chmod",
            &["0640", "/etc/audit/rules.d/hardening.rules"],
            ok.clone(),
        )
        .with_command("augenrules", &["--load"], ok.clone())
        // A file that is present gets backed up before it is rewritten, and
        // the destination carries a timestamp, so the program is registered
        // rather than one exact argument list.
        .with_command_program("cp", ok)
        // The rules file exists but cannot be read (root-only, denied).
        .with_read_permission_denied("/etc/audit/rules.d/hardening.rules");

    let mut ctx = Context::with_executor(Arc::new(executor.clone()));
    let plugin = AuditHardeningPlugin::new();
    let config = PluginConfig::default();

    let result = plugin.apply(&mut ctx, &config).await.unwrap();

    assert!(result.apply_success, "apply should succeed: {result:?}");
    let log = executor.log();
    assert!(
        log.files_written
            .iter()
            .any(|(p, _)| p.to_str().unwrap_or_default().contains("hardening.rules")),
        "an unreadable current file must fail safe toward writing, wrote: {:?}",
        log.files_written
    );
    assert!(
        log.commands_executed
            .iter()
            .any(|(cmd, args)| cmd == "augenrules" && args == &["--load".to_string()]),
        "a drifting/unknowable file must still reload the daemon, commands: {:?}",
        log.commands_executed
    );
}

#[tokio::test]
async fn scan_annotates_valid_exception() {
    // The "modules" rule category is missing and has a valid exception: the
    // finding is still reported but annotated. Audit has no directive
    // override, so there is no target value to assert here (mirrors
    // services_mock_tests::scan_annotates_valid_exception).
    let executor = auditd_disabled_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = AuditHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "modules".to_string(),
        PolicyException {
            value: "skip".to_string(),
            allowed: true,
            reason: "Module loading monitored by separate HIDS".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );

    let result = plugin.scan(&ctx, &config).await.unwrap();

    let f = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "audit_rule_modules")
        .expect("missing modules rule should still produce a finding");
    assert!(
        f.is_policy_excepted(),
        "finding should be annotated with the valid exception"
    );

    // Daemon-state findings have no exception key: they must stay unannotated
    // even though this scan is exercising the same config's exception map.
    let daemon_finding = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "audit_not_enabled")
        .expect("disabled auditd should still produce a finding");
    assert!(
        !daemon_finding.is_policy_excepted(),
        "daemon-state findings have no exception key and stay unannotated"
    );
}

/// A presence check can only ever decline on expiry: there is no host value
/// to mismatch against, since the exception key already names the deviating
/// subsystem state. Silently falling back to `NotConfigured` here would look
/// identical to no exception having been written at all, and an operator
/// reading the report would believe their exception was honoured when it was
/// not.
#[tokio::test]
async fn an_audit_exception_that_has_expired_is_reported_as_declined() {
    let ctx = Context::with_executor(Arc::new(no_auditd_executor()));
    let plugin = AuditHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "auditd-present".to_string(),
        PolicyException {
            value: "absent".to_string(),
            allowed: true,
            reason: "auditing is collected off-host by the agent, JIRA-7731".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: Some("2020-01-01".to_string()),
        },
    );

    let result = plugin.scan(&ctx, &config).await.unwrap();

    let finding = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "audit_not_installed")
        .expect("the finding is still reported");

    match &finding.finding_exception {
        ExceptionOutcome::Declined(declined) => match &declined.exception_declined_reason {
            DeclineReason::Expired { expired_on } => {
                assert_eq!(expired_on, "2020-01-01");
            }
            other => panic!("expected an expiry, got {other:?}"),
        },
        other => panic!("expected Declined, got {other:?}"),
    }
}

/// Same guarantee as the test above, for the second `Finding`-construction
/// site: auditd installed but not enabled to start at boot, keyed on
/// "auditd-at-boot".
#[tokio::test]
async fn an_audit_at_boot_exception_that_has_expired_is_reported_as_declined() {
    let ctx = Context::with_executor(Arc::new(auditd_disabled_executor()));
    let plugin = AuditHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "auditd-at-boot".to_string(),
        PolicyException {
            value: "disabled".to_string(),
            allowed: true,
            reason: "start-up is orchestrated by a unit override, JIRA-7731".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: Some("2020-01-01".to_string()),
        },
    );

    let result = plugin.scan(&ctx, &config).await.unwrap();

    let finding = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "audit_not_enabled")
        .expect("the finding is still reported");

    match &finding.finding_exception {
        ExceptionOutcome::Declined(declined) => match &declined.exception_declined_reason {
            DeclineReason::Expired { expired_on } => {
                assert_eq!(expired_on, "2020-01-01");
            }
            other => panic!("expected an expiry, got {other:?}"),
        },
        other => panic!("expected Declined, got {other:?}"),
    }
}

/// Same guarantee, for the third `Finding`-construction site: auditd
/// installed and enabled but not currently running, keyed on
/// "auditd-running".
#[tokio::test]
async fn an_audit_running_exception_that_has_expired_is_reported_as_declined() {
    let ctx = Context::with_executor(Arc::new(auditd_disabled_executor()));
    let plugin = AuditHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "auditd-running".to_string(),
        PolicyException {
            value: "stopped".to_string(),
            allowed: true,
            reason: "restarted by a maintenance window job, JIRA-7731".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: Some("2020-01-01".to_string()),
        },
    );

    let result = plugin.scan(&ctx, &config).await.unwrap();

    let finding = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "auditd_not_running")
        .expect("the finding is still reported");

    match &finding.finding_exception {
        ExceptionOutcome::Declined(declined) => match &declined.exception_declined_reason {
            DeclineReason::Expired { expired_on } => {
                assert_eq!(expired_on, "2020-01-01");
            }
            other => panic!("expected an expiry, got {other:?}"),
        },
        other => panic!("expected Declined, got {other:?}"),
    }
}

/// Same guarantee, for the fourth `Finding`-construction site: a missing
/// audit rule category, keyed on the category's own name (here
/// "network-change", missing from `partial_rules_executor`'s ruleset).
#[tokio::test]
async fn an_audit_rule_exception_that_has_expired_is_reported_as_declined() {
    let ctx = Context::with_executor(Arc::new(partial_rules_executor()));
    let plugin = AuditHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "network-change".to_string(),
        PolicyException {
            value: "not configured".to_string(),
            allowed: true,
            reason: "network changes are audited by the switch fabric, JIRA-7731".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: Some("2020-01-01".to_string()),
        },
    );

    let result = plugin.scan(&ctx, &config).await.unwrap();

    let finding = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "audit_rule_network_change")
        .expect("the finding is still reported");

    match &finding.finding_exception {
        ExceptionOutcome::Declined(declined) => match &declined.exception_declined_reason {
            DeclineReason::Expired { expired_on } => {
                assert_eq!(expired_on, "2020-01-01");
            }
            other => panic!("expected an expiry, got {other:?}"),
        },
        other => panic!("expected Declined, got {other:?}"),
    }
}

/// The rules file names every path and syscall this host watches, so it is not
/// a world-readable file. A local create lands 0644 like any other
/// configuration file and a remote one lands whatever `tee` gives it, so the
/// mode is stated rather than inherited from whichever write path ran.
#[tokio::test]
async fn test_audit_rules_file_is_not_world_readable() {
    let ok = CommandOutput {
        stdout: String::new(),
        stderr: String::new(),
        exit_code: 0,
    };
    let executor = MockExecutor::new()
        .with_command_exists("auditd", true)
        .with_command_exists("augenrules", true)
        .with_command(
            "systemctl",
            &["is-enabled", "auditd"],
            CommandOutput {
                stdout: "enabled\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_command(
            "systemctl",
            &["is-active", "auditd"],
            CommandOutput {
                stdout: "active\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_directory("/etc/audit/rules.d")
        .with_command(
            "chmod",
            &["0640", "/etc/audit/rules.d/hardening.rules"],
            ok.clone(),
        )
        .with_command("augenrules", &["--load"], ok);

    let mut ctx = Context::with_executor(Arc::new(executor.clone()));

    let result = AuditHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .unwrap();

    assert!(result.apply_success, "{:?}", result.apply_changes);
    assert!(
        executor.log().commands_executed.iter().any(|(cmd, args)| {
            cmd == "chmod"
                && args
                    == &[
                        "0640".to_string(),
                        "/etc/audit/rules.d/hardening.rules".to_string(),
                    ]
        }),
        "the rules file must be given 0640; commands: {:?}",
        executor.log().commands_executed
    );
}

/// A mode that could not be set is recorded and does not stop the run: the
/// rules are loaded into the kernel either way, and refusing an apply over a
/// permission bit would leave the host less hardened for a lesser problem.
#[tokio::test]
async fn test_audit_rules_mode_failure_is_recorded_not_fatal() {
    let ok = CommandOutput {
        stdout: String::new(),
        stderr: String::new(),
        exit_code: 0,
    };
    let executor = MockExecutor::new()
        .with_command_exists("auditd", true)
        .with_command_exists("augenrules", true)
        .with_command(
            "systemctl",
            &["is-enabled", "auditd"],
            CommandOutput {
                stdout: "enabled\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_command(
            "systemctl",
            &["is-active", "auditd"],
            CommandOutput {
                stdout: "active\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_directory("/etc/audit/rules.d")
        .with_command(
            "chmod",
            &["0640", "/etc/audit/rules.d/hardening.rules"],
            CommandOutput {
                stdout: String::new(),
                stderr: "chmod: changing permissions: Read-only file system\n".to_string(),
                exit_code: 1,
            },
        )
        .with_command("augenrules", &["--load"], ok);

    let mut ctx = Context::with_executor(Arc::new(executor.clone()));

    let result = AuditHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .unwrap();

    let mode_change = result
        .apply_changes
        .iter()
        .find(|c| c.change_description.contains("could not set its mode"))
        .expect("a mode that could not be set must be reported, not swallowed");
    assert!(!mode_change.change_success);
    assert!(
        mode_change.change_error.is_some(),
        "the failure must carry chmod's own words"
    );
    assert!(
        !result.apply_success,
        "an unreported gap is the thing to avoid; the run is not fully successful"
    );
    assert!(
        result.apply_changes.iter().any(|c| {
            c.change_description
                .contains("Loaded audit rules into running daemon")
                && c.change_success
        }),
        "the rules still load: the mode is a lesser problem than an unhardened host; changes: {:?}",
        result.apply_changes
    );
}

// =============================================================================
// The directory the rules file lives in
// =============================================================================

const RULES_DIR: &str = "/etc/audit/rules.d";
const RULES_FILE: &str = "/etc/audit/rules.d/hardening.rules";

/// A command that said its piece on **stderr**, which is what the name does not
/// say and what cost a reader minutes: the first argument is the error stream,
/// not the output one. Use [`spoken`] for a command whose answer is read.
fn command_output(stderr: &str, exit_code: i32) -> CommandOutput {
    CommandOutput {
        stdout: String::new(),
        stderr: stderr.to_string(),
        exit_code,
    }
}

/// A command that answered on stdout, for the probes that read the word rather
/// than the exit status.
///
/// The newline is added here because systemd prints one and every caller would
/// otherwise have to remember it. `is-enabled` is judged on its word, so a
/// fixture that answers with an empty stdout represents a host that cannot
/// exist.
fn spoken(stdout: &str, exit_code: i32) -> CommandOutput {
    CommandOutput {
        stdout: format!("{stdout}\n"),
        stderr: String::new(),
        exit_code,
    }
}

/// A host with auditd installed, enabled and running, whose reload and chmod
/// both succeed. Everything the apply needs except the rules directory, which
/// each test below describes for itself.
fn audit_apply_executor() -> MockExecutor {
    MockExecutor::new()
        .with_command_exists("auditd", true)
        .with_command_exists("augenrules", true)
        // Both answers carry the word systemd actually prints. They said
        // nothing but exit 0 until `is_auditd_enabled` began reading the word,
        // at which point a fixture representing "enabled" was answering with a
        // state no systemd emits, and these two tests failed on an enable the
        // fixture had never been asked to permit. A fixture that cannot occur
        // on a real host proves nothing about one.
        .with_command("systemctl", &["is-enabled", "auditd"], spoken("enabled", 0))
        .with_command("systemctl", &["is-active", "auditd"], spoken("active", 0))
        .with_command("chmod", &["0640", RULES_FILE], command_output("", 0))
        .with_command("augenrules", &["--load"], command_output("", 0))
}

/// How many times the apply asked for the audit rules directory to exist.
fn rules_mkdir_count(executor: &MockExecutor) -> usize {
    executor
        .log()
        .commands_executed
        .iter()
        .filter(|(command, args)| {
            command == "mkdir"
                && args.contains(&"-p".to_string())
                && args.contains(&RULES_DIR.to_string())
        })
        .count()
}

/// Whether the apply wrote the rules file.
fn wrote_the_rules_file(executor: &MockExecutor) -> bool {
    executor
        .log()
        .files_written
        .iter()
        .any(|(path, _)| path.to_str() == Some(RULES_FILE))
}

/// A mock host on which a command that succeeded changes what the host
/// answers afterwards.
///
/// A plain `MockExecutor` answers every question from a registry no command
/// ever touches, so it cannot tell "asked before the command" from "asked
/// after it", and a test about that order passes either way. What a command
/// changes is the test's to say, through `react`: a `mkdir` that creates a
/// directory, or an `augenrules --load` that puts rules in the kernel (#211).
struct HostThatReacts {
    inner: Arc<MockExecutor>,
    /// Called after each command that exited 0, with the host to change.
    react: fn(&MockExecutor, &str, &[&str]),
}

/// A `mkdir -p` that exited 0 has created the directory, so the mock's
/// filesystem has to show it from here on.
///
/// Without this a checkpoint taken after the mkdir records the directory
/// absent exactly as one taken before it would. Here the mkdir writes into
/// the same virtual host the capture then reads, which is what the real
/// `mkdir` does, so the stored checkpoint row answers the ordering question by
/// itself.
fn mkdir_creates_the_directory(host: &MockExecutor, program: &str, args: &[&str]) {
    if program == "mkdir"
        && let Some(dir) = args.iter().find(|arg| arg.starts_with('/'))
    {
        // A clone shares the registry, so this lands on the same virtual host.
        let _ = host.clone().with_directory(dir);
    }
}

#[async_trait::async_trait]
impl SystemExecutor for HostThatReacts {
    fn description(&self) -> String {
        self.inner.description()
    }

    fn is_remote(&self) -> bool {
        self.inner.is_remote()
    }

    /// Adds the context layer the local executor adds, which the mock's own
    /// errors lack, so a test can tell whether a report keeps the cause.
    async fn read_file(&self, path: &Path) -> anyhow::Result<String> {
        self.inner
            .read_file(path)
            .await
            .with_context(|| format!("Failed to read file {}", path.display()))
    }

    async fn read_file_optional(&self, path: &Path) -> anyhow::Result<Option<String>> {
        self.inner.read_file_optional(path).await
    }

    async fn write_file(&self, path: &Path, content: &str) -> anyhow::Result<()> {
        self.inner.write_file(path, content).await
    }

    async fn path_exists(&self, path: &Path) -> anyhow::Result<bool> {
        self.inner.path_exists(path).await
    }

    /// Delegated rather than inherited, like the mock's own override: the
    /// provided body shells out to `readlink`, which no fixture registers.
    async fn read_link(&self, path: &Path) -> anyhow::Result<Option<String>> {
        self.inner.read_link(path).await
    }

    /// Delegated for the same reason as `read_link` above, and it has to be
    /// listed separately: a wrapper that forwards one and inherits the other
    /// runs a command no fixture registered, and fails for a reason that names
    /// neither the test nor the wrapper.
    async fn link_target_as_writer(&self, path: &Path) -> anyhow::Result<Option<PathBuf>> {
        self.inner.link_target_as_writer(path).await
    }

    async fn file_metadata(&self, path: &Path) -> anyhow::Result<FileMetadata> {
        self.inner.file_metadata(path).await
    }

    async fn read_dir(&self, path: &Path) -> anyhow::Result<Vec<PathBuf>> {
        self.inner.read_dir(path).await
    }

    /// Delegated for the same reason: the provided body probes through `sh`,
    /// which the fixtures answer with `with_command_exists` instead.
    async fn command_exists(&self, program: &str) -> anyhow::Result<bool> {
        self.inner.command_exists(program).await
    }

    async fn execute_command(&self, program: &str, args: &[&str]) -> anyhow::Result<CommandOutput> {
        let output = self.inner.execute_command(program, args).await?;
        if output.success() {
            (self.react)(&self.inner, program, args);
        }
        Ok(output)
    }
}

/// The directory has to exist before the checkpoint, not merely before the
/// write.
///
/// This apply's checkpoint captures /etc/audit/rules.d, and `hardener-state`
/// stores an absent path with a zero mode, which a rollback reads as "remove
/// this". A directory created after that capture therefore turned a clean
/// rollback into a failure: the removal ran `rm -f` on a directory, which `rm`
/// refuses. Created before the capture, the row records it present and the
/// rollback restores its mode instead.
///
/// The assertion is on the stored row rather than on the order of two logged
/// calls, because the row is the thing the rollback later reads.
#[tokio::test]
async fn audit_apply_creates_the_rules_directory_before_the_checkpoint_captures_it() {
    // No directory registered: this is a host whose auditd install never
    // brought /etc/audit/rules.d with it.
    let mock = Arc::new(audit_apply_executor().with_command(
        "mkdir",
        &["-p", RULES_DIR],
        command_output("", 0),
    ));
    let executor = Arc::new(HostThatReacts {
        inner: mock.clone(),
        react: mkdir_creates_the_directory,
    });
    let mut ctx = Context::with_executor_and_checkpoint(executor, test_checkpoint_manager().await);

    let result = AuditHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("audit apply should not error");

    assert_eq!(
        rules_mkdir_count(&mock),
        1,
        "an absent rules directory must be created, commands: {:?}",
        mock.log().commands_executed
    );

    let checkpoint_id = result
        .apply_checkpoint_id
        .clone()
        .expect("the apply must take a checkpoint on a host with auditd");
    let (_, captured) = ctx
        .checkpoint_manager()
        .expect("the context carries a checkpoint manager")
        .get_checkpoint(&hardener_state::CheckpointId::new(checkpoint_id))
        .await
        .expect("the checkpoint just taken must be readable");
    let directory_row = captured
        .iter()
        .find(|state| state.file_path == RULES_DIR)
        .expect("the checkpoint captures the rules directory");

    assert_ne!(
        directory_row.file_permissions, 0,
        "the checkpoint must record the directory as present; a zero mode is what a \
         rollback reads as 'remove this', and removing a directory with `rm -f` fails. \
         Captured: {captured:?}"
    );
    assert!(
        wrote_the_rules_file(&mock),
        "the rules must still reach the file, writes: {:?}",
        mock.log().files_written
    );
    assert!(
        result.apply_success,
        "an apply that created the directory it needed succeeded, changes: {:?}",
        result.apply_changes
    );
}

/// A probe that cannot answer is not an answer. `path_exists` returns an error
/// for a directory it could not determine, and reading that as "it is there"
/// would skip the creation on exactly the host that needs it. `mkdir -p` on an
/// existing directory does nothing, so attempting it costs nothing.
#[tokio::test]
async fn audit_apply_creates_the_rules_directory_when_the_probe_cannot_answer() {
    let executor = Arc::new(
        audit_apply_executor()
            .with_path_exists_error(RULES_DIR)
            .with_command("mkdir", &["-p", RULES_DIR], command_output("", 0)),
    );
    let mut ctx = Context::with_executor(executor.clone());

    AuditHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("audit apply should not error");

    assert_eq!(
        rules_mkdir_count(&executor),
        1,
        "a probe that failed must be treated as may-be-missing, commands: {:?}",
        executor.log().commands_executed
    );
}

/// `execute_command` returns Ok for a command that ran and failed, so an
/// unchecked exit code would let a failed mkdir be followed by a write that
/// cannot land. The failure must be reported as a failed change carrying the
/// reason, because "Failed to write audit rules" alone tells the operator
/// nothing about the directory.
#[tokio::test]
async fn audit_apply_reports_why_the_rules_directory_could_not_be_created() {
    let executor = Arc::new(audit_apply_executor().with_command(
        "mkdir",
        &["-p", RULES_DIR],
        command_output(
            "mkdir: cannot create directory '/etc/audit/rules.d': Read-only file system\n",
            1,
        ),
    ));
    let mut ctx = Context::with_executor(executor.clone());

    let result = AuditHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("audit apply should not error");

    let failed = result
        .apply_changes
        .iter()
        .find(|change| !change.change_success)
        .expect("a failed mkdir must produce a failed change, not a silent success");
    assert!(
        failed
            .change_error
            .as_deref()
            .is_some_and(|reason| reason.contains("Read-only file system")),
        "the operator must be told why the directory could not be created, got: {:?}",
        failed.change_error
    );
    assert!(
        !wrote_the_rules_file(&executor),
        "a write into a directory that could not be created must not be attempted, \
         writes: {:?}",
        executor.log().files_written
    );
    assert!(
        !result.apply_success,
        "an apply whose rules never reached the disk has not succeeded"
    );
}

/// A host without the auditd package must be left exactly as it was found.
/// The directory belongs to that package, so creating it for a host that does
/// not have auditd would leave a stray directory behind, and there is nothing
/// to checkpoint either: the apply touches nothing.
#[tokio::test]
async fn audit_apply_touches_nothing_when_auditd_is_not_installed() {
    let executor = Arc::new(no_auditd_executor().with_command(
        "mkdir",
        &["-p", RULES_DIR],
        command_output("", 0),
    ));
    let mut ctx =
        Context::with_executor_and_checkpoint(executor.clone(), test_checkpoint_manager().await);

    let result = AuditHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("audit apply should not error");

    assert_eq!(
        rules_mkdir_count(&executor),
        0,
        "no directory may be created for a package that is not installed, commands: {:?}",
        executor.log().commands_executed
    );
    assert!(
        executor.log().files_written.is_empty(),
        "nothing may be written on a host without auditd, writes: {:?}",
        executor.log().files_written
    );
    assert!(
        result.apply_checkpoint_id.is_none(),
        "a host that is not touched is not checkpointed either, got: {:?}",
        result.apply_checkpoint_id
    );
}

/// The rules file the apply creates has to be named in the checkpoint, not
/// merely covered by the directory that holds it.
///
/// Capturing a directory emits a row for the directory and one per child that
/// is there at capture time, and on a host that never had this file there is no
/// such child, so nothing carried it. A rollback walks only the rows the
/// checkpoint holds, which left the hardening in place after an operator had
/// asked for it to be undone. Naming the path makes the capture store it absent
/// with a zero mode, which the restore reads as "remove this".
///
/// The assertion is on the stored row, because the row is what a later rollback
/// reads. It does not prove the removal itself: that belongs to the restore
/// side, which is exercised in `hardener-state`.
#[tokio::test]
async fn audit_apply_checkpoints_the_rules_file_it_is_about_to_create() {
    // The directory is there, courtesy of the auditd package, but the file is
    // not: this is the first apply this host has seen.
    let executor = Arc::new(audit_apply_executor().with_directory(RULES_DIR));
    let mut ctx =
        Context::with_executor_and_checkpoint(executor.clone(), test_checkpoint_manager().await);

    let result = AuditHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("audit apply should not error");

    assert!(
        wrote_the_rules_file(&executor),
        "the apply under test must have created the file, writes: {:?}",
        executor.log().files_written
    );

    let checkpoint_id = result
        .apply_checkpoint_id
        .clone()
        .expect("the apply must take a checkpoint on a host with auditd");
    let (_, captured) = ctx
        .checkpoint_manager()
        .expect("the context carries a checkpoint manager")
        .get_checkpoint(&hardener_state::CheckpointId::new(checkpoint_id))
        .await
        .expect("the checkpoint just taken must be readable");

    let rules_row = captured
        .iter()
        .find(|state| state.file_path == RULES_FILE)
        .unwrap_or_else(|| {
            panic!(
                "the checkpoint must carry a row for the rules file the apply creates, \
                 otherwise a rollback has no way to remove it. Captured: {captured:?}"
            )
        });
    assert_eq!(
        rules_row.file_permissions, 0,
        "a file that was absent at capture must be stored with a zero mode, which is what \
         the restore reads as 'remove this'. Captured: {captured:?}"
    );
}

// =============================================================================
// What augenrules writes outside the rules directory
// =============================================================================

/// The compiled rule set `augenrules` produces, and which auditd loads at boot.
const COMPILED_RULES: &str = "/etc/audit/audit.rules";

/// The copy `augenrules` saves of whatever the compiled file held before it ran.
const COMPILED_RULES_PREV: &str = "/etc/audit/audit.rules.prev";

/// `augenrules --load` saves the previous compiled rule set beside the new one,
/// so an apply that reloads leaves a file behind that the host never had.
///
/// Both this path and the compiled file itself sit in /etc/audit rather than in
/// /etc/audit/rules.d, so the recursive capture of the rules directory does not
/// reach either: the only way a row exists for them is for the apply to declare
/// them. Measured on five distributions, `.prev` was created by the apply and
/// still there after a rollback that reported success on four of them.
///
/// openSUSE was recorded here as producing no `.prev` at all. **That reading
/// was confounded and is corrected: its audit package ships the file, so there
/// was never a new one to notice.** With the shipped copy removed first, its
/// apply leaves a `.prev` like every other distribution, measured on
/// 2026-08-19. The absent-at-capture case this test describes is therefore
/// reached by removing that file rather than by finding a host that never has
/// one, which is what `full-test-suite.sh` section 12A now does before it takes
/// its baseline.
///
/// The assertion is on the stored row, because the row is what a later rollback
/// reads. It does not prove the removal itself: that belongs to the restore
/// side, which is exercised in `hardener-state`.
#[tokio::test]
async fn audit_apply_checkpoints_the_previous_compiled_rules_augenrules_saves() {
    // A host on which augenrules has never run, so it has no .prev to keep.
    let executor = Arc::new(audit_apply_executor().with_directory(RULES_DIR));
    let mut ctx =
        Context::with_executor_and_checkpoint(executor.clone(), test_checkpoint_manager().await);

    let result = AuditHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("audit apply should not error");

    let checkpoint_id = result
        .apply_checkpoint_id
        .clone()
        .expect("the apply must take a checkpoint on a host with auditd");
    let (_, captured) = ctx
        .checkpoint_manager()
        .expect("the context carries a checkpoint manager")
        .get_checkpoint(&hardener_state::CheckpointId::new(checkpoint_id))
        .await
        .expect("the checkpoint just taken must be readable");

    let prev_row = captured
        .iter()
        .find(|state| state.file_path == COMPILED_RULES_PREV)
        .unwrap_or_else(|| {
            panic!(
                "the checkpoint must carry a row for the copy augenrules saves, otherwise a \
                 rollback has no way to remove a file the apply brought into being. \
                 Captured: {captured:?}"
            )
        });
    assert_eq!(
        prev_row.file_permissions, 0,
        "a file that was absent at capture must be stored with a zero mode, which is what \
         the restore reads as 'remove this'. Captured: {captured:?}"
    );
}

/// The compiled rule set is rewritten by the apply and has to be restorable,
/// which asks more of the checkpoint than a removal does: the row must carry the
/// bytes the file held before the run.
///
/// `augenrules --load` compiles everything in /etc/audit/rules.d into
/// /etc/audit/audit.rules, so the file grew from five or six lines to thirty on
/// every distribution measured and read exactly the same after a rollback that
/// reported success. Removing it is not the fix, because auditd loads it at
/// boot and every host measured had one before the apply: the row has to hold
/// the pre-apply content so the restore can write it back.
///
/// The assertion is on the stored content rather than on a mode, because a row
/// recorded present with no content restores nothing, and that is the failure
/// this half of the mechanism has to rule out.
#[tokio::test]
async fn audit_apply_checkpoints_the_content_of_the_compiled_rules_it_replaces() {
    const PRE_APPLY_COMPILED: &str = "## This file is automatically generated\n-D\n-b 8192\n";

    // The ordinary host: auditd shipped a compiled rule set, and the apply is
    // about to have augenrules overwrite it.
    let executor = Arc::new(
        audit_apply_executor()
            .with_directory(RULES_DIR)
            .with_file(COMPILED_RULES, PRE_APPLY_COMPILED),
    );
    let mut ctx =
        Context::with_executor_and_checkpoint(executor.clone(), test_checkpoint_manager().await);

    let result = AuditHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("audit apply should not error");

    let checkpoint_id = result
        .apply_checkpoint_id
        .clone()
        .expect("the apply must take a checkpoint on a host with auditd");
    let (_, captured) = ctx
        .checkpoint_manager()
        .expect("the context carries a checkpoint manager")
        .get_checkpoint(&hardener_state::CheckpointId::new(checkpoint_id))
        .await
        .expect("the checkpoint just taken must be readable");

    let compiled_row = captured
        .iter()
        .find(|state| state.file_path == COMPILED_RULES)
        .unwrap_or_else(|| {
            panic!(
                "the checkpoint must carry a row for the compiled rule set augenrules \
                 rewrites, otherwise a rollback leaves the hardening loaded at the next \
                 boot. Captured: {captured:?}"
            )
        });
    assert_eq!(
        compiled_row.file_content.as_deref(),
        Some(PRE_APPLY_COMPILED.as_bytes()),
        "a file that existed at capture must be stored with its content, because that is \
         what the restore writes back; a row with no content restores nothing. \
         Captured: {captured:?}"
    );
}

/// A host with no audit package is not a host that refused.
///
/// `read_current_audit_rules` returned `PermissionDenied` from the `Err(_)` arm
/// of `execute_command`, and `LocalExecutor` turns ENOENT into exactly that
/// `Err`, so a machine that has never had auditd installed was told that
/// listing its audit rules requires root. No privilege installs a package.
///
/// The three fixtures differ only in what `auditctl` does, and they must reach
/// three different answers.
#[tokio::test]
async fn an_absent_auditctl_is_not_reported_as_a_refusal() {
    let entry_for = async |executor: MockExecutor| {
        let ctx = Context::with_executor(Arc::new(executor));
        let result = AuditHardeningPlugin::new()
            .scan(&ctx, &PluginConfig::default())
            .await
            .expect("an unreadable rule set is reported through ScanResult, never as Err");
        result
            .scan_unchecked
            .iter()
            .find(|check| check.unchecked_title.starts_with("Audit rule:"))
            .cloned()
    };

    let entry = entry_for(auditctl_absent_executor())
        .await
        .expect("the rules must still be reported unchecked");
    assert_eq!(
        entry.unchecked_blocker,
        UncheckedBlocker::Environment,
        "a package that is not installed will not install itself for root"
    );
    assert!(
        entry.unchecked_reason.contains("auditctl could not be run"),
        "the reason must name what actually happened, got: {}",
        entry.unchecked_reason
    );

    // auditctl is there and refuses: the case the old code was right about,
    // which must keep working or this fix would have traded one silence for
    // another.
    let refused = entry_for(auditctl_permission_denied_executor())
        .await
        .expect("a refusal must still be reported unchecked");
    assert_eq!(
        refused.unchecked_blocker,
        UncheckedBlocker::Privilege,
        "an unprivileged session that auditctl refused still has root to try"
    );
    assert!(
        refused.unchecked_reason.contains("requires root"),
        "got: {}",
        refused.unchecked_reason
    );
}

/// auditd is up, but auditctl is not there. `auditctl -l` is deliberately left
/// unregistered, so the mock fails the spawn exactly as a real host does for
/// ENOENT, which is the path that used to be called a refusal.
fn auditctl_absent_executor() -> MockExecutor {
    let ok = |stdout: &str| CommandOutput {
        stdout: stdout.to_string(),
        stderr: String::new(),
        exit_code: 0,
    };
    MockExecutor::new()
        .with_command_exists("auditd", true)
        .with_command_exists("auditctl", false)
        .with_command("systemctl", &["is-enabled", "auditd"], ok("enabled\n"))
        .with_command("systemctl", &["is-active", "auditd"], ok("active\n"))
}

/// A scan that cannot list the loaded rules cannot know whether a `never,task`
/// rule is among them, and that rule decides whether the others record
/// anything. Saying nothing would leave the check looking as if it had run and
/// found the host clean. So both ways of failing to list report it unchecked,
/// with the blocker and the reason of the rule entries beside it.
///
/// The last block is the control: a scan that did list the rules has answered
/// the check and must not also call it unchecked.
#[tokio::test]
async fn the_never_task_check_is_reported_unchecked_when_the_rules_cannot_be_listed() {
    let never_task_entry = async |executor: MockExecutor| {
        let ctx = Context::with_executor(Arc::new(executor));
        AuditHardeningPlugin::new()
            .scan(&ctx, &PluginConfig::default())
            .await
            .unwrap()
            .scan_unchecked
            .iter()
            .find(|check| check.unchecked_check_id == "audit_never_task_rule")
            .cloned()
    };

    for (executor, blocker, reason) in [
        (
            auditctl_permission_denied_executor(),
            UncheckedBlocker::Privilege,
            "requires root",
        ),
        (
            auditctl_absent_executor(),
            UncheckedBlocker::Environment,
            "auditctl could not be run",
        ),
    ] {
        let entry = never_task_entry(executor)
            .await
            .unwrap_or_else(|| panic!("no unchecked entry for the check ({reason})"));
        assert_eq!(entry.unchecked_blocker, blocker, "{reason}");
        assert!(
            entry.unchecked_reason.contains(reason),
            "got: {}",
            entry.unchecked_reason
        );
    }

    assert!(
        never_task_entry(fully_configured_audit_executor())
            .await
            .is_none(),
        "a scan that listed the rules has answered the check"
    );
}

/// A subsystem-level exception for one of auditd's three states.
fn audit_exception_config(key: &str) -> PluginConfig {
    let mut config = PluginConfig::default();
    config.exceptions.insert(
        key.to_string(),
        PolicyException {
            value: "absent".to_string(),
            allowed: true,
            reason: "auditing is collected off-host by the agent, JIRA-7731".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );
    config
}

/// Auditd's three states take three keys rather than one, because accepting a
/// host where auditd is not installed is a different decision from accepting
/// one where it is installed and merely stopped.
#[tokio::test]
async fn scan_honours_an_exception_for_a_host_without_auditd_installed() {
    let ctx = Context::with_executor(Arc::new(no_auditd_executor()));
    let plugin = AuditHardeningPlugin::new();

    let plain = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();
    let plain_finding = plain
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "audit_not_installed")
        .expect("a host without auditd raises the finding at all");
    assert!(
        !plain_finding.is_policy_excepted(),
        "with nothing declared the finding must stay a live violation"
    );

    let excepted = plugin
        .scan(&ctx, &audit_exception_config("auditd-present"))
        .await
        .unwrap();
    assert!(
        excepted
            .scan_findings
            .iter()
            .find(|f| f.finding_id == "audit_not_installed")
            .expect("an approved deviation is still reported, annotated rather than dropped")
            .is_policy_excepted(),
        "the declared exception must reach the finding, or report fails the control"
    );
}

#[tokio::test]
async fn scan_honours_separate_exceptions_for_auditd_at_boot_and_running() {
    let ctx = Context::with_executor(Arc::new(auditd_disabled_executor()));
    let plugin = AuditHardeningPlugin::new();

    let plain = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();
    for id in ["audit_not_enabled", "auditd_not_running"] {
        let finding = plain
            .scan_findings
            .iter()
            .find(|f| f.finding_id == id)
            .unwrap_or_else(|| panic!("{id} is raised at all on this host"));
        assert!(
            !finding.is_policy_excepted(),
            "{id} must stay a live violation when nothing excuses it"
        );
    }

    // Declaring one must not silence the other: they are separate decisions.
    let at_boot_only = plugin
        .scan(&ctx, &audit_exception_config("auditd-at-boot"))
        .await
        .unwrap();
    let excepted = |id: &str| {
        at_boot_only
            .scan_findings
            .iter()
            .find(|f| f.finding_id == id)
            .map(|f| f.is_policy_excepted())
    };
    assert_eq!(
        excepted("audit_not_enabled"),
        Some(true),
        "the boot key must reach the boot finding"
    );
    assert_eq!(
        excepted("auditd_not_running"),
        Some(false),
        "approving a unit that does not start at boot does not approve one that is stopped"
    );
}

/// The fourth state key. A distribution may ship a `never,task` rule, and an
/// operator may keep it on purpose, so the finding has to be one an exception
/// can reach. The daemon keys must not reach it: a host that has accepted a
/// stopped auditd has said nothing about one that runs and records no syscalls.
#[tokio::test]
async fn scan_honours_an_exception_for_a_loaded_never_task_rule() {
    let never_task_loaded = CommandOutput {
        stdout: "-a never,task\n".to_string(),
        stderr: String::new(),
        exit_code: 0,
    };
    let executor =
        fully_configured_audit_executor().with_command("auditctl", &["-l"], never_task_loaded);
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = AuditHardeningPlugin::new();

    let excepted_under = async |key: &str| {
        plugin
            .scan(&ctx, &audit_exception_config(key))
            .await
            .unwrap()
            .scan_findings
            .iter()
            .find(|f| f.finding_id == "audit_never_task_rule")
            .map(|f| f.is_policy_excepted())
    };

    assert_eq!(
        excepted_under("auditd-running").await,
        Some(false),
        "a daemon key must leave the finding a live violation"
    );
    assert_eq!(
        excepted_under("auditd-never-task").await,
        Some(true),
        "the declared exception must reach the finding, or report fails the control"
    );
}

/// Every finding this plugin reports must name the key that silences it, and
/// an audit finding names a failure (`audit_not_installed`) while its exception
/// is keyed on the requirement (`auditd-present`), so neither can be derived
/// from the other.
///
/// The loop is the point: asserting one finding would leave every other
/// directive in this plugin free to advertise a key that does nothing. The
/// emptiness check is the control, because a fixture reporting nothing would
/// satisfy a loop that never runs.
#[tokio::test]
async fn every_audit_finding_names_the_exception_key_that_silences_it() {
    let scan = async |config: &PluginConfig| {
        AuditHardeningPlugin::new()
            .scan(
                &Context::with_executor(Arc::new(no_auditd_executor())),
                config,
            )
            .await
            .expect("audit scan should not error")
    };

    let result = scan(&PluginConfig::default()).await;
    assert!(
        !result.scan_findings.is_empty(),
        "the fixture must report something, or the loop below measures nothing",
    );

    let mut config = PluginConfig::default();
    let mut sampled = Vec::new();
    for finding in &result.scan_findings {
        let key = finding
            .finding_exception_key
            .clone()
            .unwrap_or_else(|| panic!("{} advertises no exception key", finding.finding_id));
        assert_ne!(
            key, finding.finding_id,
            "the key is not the id; an id is derived from the key and loses information",
        );
        sampled.push(key.clone());
        config.exceptions.insert(
            key,
            PolicyException {
                value: finding.finding_current_value.clone(),
                allowed: true,
                reason: "measured deviation".to_string(),
                approved_by: None,
                approved_date: None,
                ticket: None,
                expires: None,
            },
        );
    }

    assert!(
        sampled.iter().any(|key| key == "auditd-present"),
        "the missing-auditd finding is keyed on auditd-present",
    );

    for finding in &scan(&config).await.scan_findings {
        assert!(
            finding.is_policy_excepted(),
            "{} was not annotated by an exception written under the key it named",
            finding.finding_id,
        );
    }
}

/// The prune has to run on an apply that rewrites nothing, and that is the
/// whole of what this test is for.
///
/// Measured on the development host on 2026-08-11, against the first shipped
/// half of #154: `hardener apply --plugin audit-hardening` reported "Audit
/// rules file already matches desired content; skipped backup, rewrite and
/// reload" and left all 17 backups standing. The prune sat beside the copy, so
/// no copy meant no prune, and a host that stays compliant kept its pile for
/// ever. The checkpoint above that guard captures the rules directory
/// recursively either way, so every no-op apply went on copying 17 dead files
/// into a new checkpoint for a rollback to restore.
///
/// The compliant state is produced by applying twice against the same mock
/// rather than by pinning the rules content here: the second run reads back
/// what the first one wrote, so the fixture cannot drift from whatever the
/// plugin generates today.
#[tokio::test]
async fn a_no_op_apply_still_prunes_the_backups_it_did_not_add() {
    let ok = CommandOutput {
        stdout: String::new(),
        stderr: String::new(),
        exit_code: 0,
    };
    let doomed = [
        "/etc/audit/rules.d/hardening.rules.backup.20260223_004824",
        "/etc/audit/rules.d/hardening.rules.backup.20260718_132303.082a30f9",
    ];
    let kept = [
        "/etc/audit/rules.d/hardening.rules.backup.20260718_230736.0eb90a3a",
        "/etc/audit/rules.d/hardening.rules.backup.20260719_052714.32bbd579",
        "/etc/audit/rules.d/hardening.rules.backup.20260719_143205.280682a8",
    ];

    let mut executor = fully_configured_audit_executor()
        .with_command_exists("augenrules", true)
        .with_directory("/etc/audit/rules.d")
        .with_command(
            "chmod",
            &["0640", "/etc/audit/rules.d/hardening.rules"],
            ok.clone(),
        )
        .with_command("augenrules", &["--load"], ok.clone())
        .with_command_program("cp", ok.clone())
        .with_command_program("rm", ok);
    for backup in kept.iter().chain(doomed.iter()) {
        executor = executor.with_file(backup, "-w /etc/passwd -p wa -k identity\n");
    }
    let executor = Arc::new(executor);
    let plugin = AuditHardeningPlugin::new();

    // First apply: writes the rules file into the mock, which is what makes the
    // second one a no-op.
    let mut ctx = Context::with_executor(executor.clone() as Arc<dyn SystemExecutor>);
    plugin
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("the first apply must not error");

    executor.clear_log();
    let mut ctx = Context::with_executor(executor.clone() as Arc<dyn SystemExecutor>);
    let result = plugin
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("the second apply must not error");

    // Proves the run under test really is the no-op path. Without this the test
    // could pass on a second apply that rewrote the file and pruned beside its
    // own copy, which is the behaviour that was already working.
    assert!(
        result
            .apply_changes
            .iter()
            .any(|change| change.change_description.contains("already up to date")),
        "the second apply must hit the idempotency guard, got: {:?}",
        result.apply_changes
    );
    let log = executor.log();
    assert!(
        !log.commands_executed
            .iter()
            .any(|(program, _)| program == "cp"),
        "a no-op apply must take no backup, but cp ran: {:?}",
        log.commands_executed
    );

    let removed: Vec<&String> = log
        .commands_executed
        .iter()
        .filter(|(program, _)| program == "rm")
        .flat_map(|(_, args)| args.iter())
        .collect();
    for backup in doomed {
        assert!(
            removed.iter().any(|argument| *argument == backup),
            "a no-op apply must still prune {backup}, rm was given: {removed:?}"
        );
    }
    for backup in kept {
        assert!(
            !removed.iter().any(|argument| *argument == backup),
            "the newest backups must survive, but {backup} was removed: {removed:?}"
        );
    }
}

// =============================================================================
// THE DEFAULT never,task RULE (#204)
// =============================================================================

/// The rules file the audit packages install next to this plugin's own.
const DISTRO_RULES: &str = "/etc/audit/rules.d/audit.rules";

/// A rules file `augenrules` passes over, because its name starts with a dot.
const HIDDEN_RULES: &str = "/etc/audit/rules.d/.old.rules";

/// A stand-in for what Fedora 44 and openSUSE Leap 16.0 ship there. The real
/// file carries more comment lines and the same two active ones, read from
/// both packages on 2026-11-24.
const STOCK_NEVER_TASK: &str = "## No audit rules are loaded by default\n-D\n-a task,never\n";

/// The same rule as an administrator might narrow it: one a person wrote.
const CUSTOMISED_NEVER_TASK: &str = "-a task,never -F auid>=1000\n";

/// A configuration that accepts the rule, under the key the scan finding
/// names.
fn never_task_excepted() -> PluginConfig {
    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "auditd-never-task".to_string(),
        PolicyException {
            value: "loaded".to_string(),
            allowed: true,
            reason: "Syscall auditing is collected by the hypervisor".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );
    config
}

/// The dry run for a host whose rules directory holds `content` in the
/// distribution's file.
async fn validate_with_distro_rules(
    content: &str,
    config: &PluginConfig,
) -> hardener_core::ValidationReport {
    let executor = fully_configured_audit_executor()
        .with_directory(RULES_DIR)
        .with_file(DISTRO_RULES, content);
    let ctx = Context::with_executor(Arc::new(executor));

    AuditHardeningPlugin::new()
        .validate(&ctx, config)
        .await
        .expect("audit validate should not error")
}

/// The dry run has to name the edit before the apply makes it, file and line
/// included, because this is the one place the plugin writes to a file it did
/// not create. It also has to exit non-zero: the apply it previews reports the
/// run as incomplete, and a dry run that reads clean where its apply fails is
/// the divergence `has_blocking_issue` exists to prevent.
#[tokio::test]
async fn audit_validate_names_the_never_task_edit_and_blocks() {
    let report = validate_with_distro_rules(STOCK_NEVER_TASK, &PluginConfig::default()).await;

    assert!(
        report
            .validation_report_estimated_changes
            .contains(&format!("Comment out `-a task,never` at {DISTRO_RULES}:3")),
        "the dry run must name the edit, its file and its line: {:?}",
        report.validation_report_estimated_changes
    );
    assert!(
        report.has_blocking_issue(),
        "the apply reports this run as incomplete until processes restart, so its dry \
         run must not exit clean: {:?}",
        report.validation_report_issues
    );
    assert!(
        report
            .validation_report_issues
            .iter()
            .any(|issue| issue.validation_issue_message.contains("reboot")),
        "the issue must say what finishes the job: {:?}",
        report.validation_report_issues
    );
}

/// A rule with a filter is somebody's decision. The dry run must not promise
/// an edit the apply will refuse to make, and must say what the operator can
/// do instead.
#[tokio::test]
async fn audit_validate_blocks_on_a_never_task_rule_somebody_customised() {
    let report = validate_with_distro_rules(CUSTOMISED_NEVER_TASK, &PluginConfig::default()).await;

    assert!(
        !report
            .validation_report_estimated_changes
            .iter()
            .any(|change| change.contains("Comment out")),
        "a customised rule is never edited, so no edit may be previewed: {:?}",
        report.validation_report_estimated_changes
    );
    assert!(
        report.has_blocking_issue(),
        "the apply fails on a rule it will not touch, so the dry run must too: {:?}",
        report.validation_report_issues
    );
    assert!(
        report.validation_report_issues.iter().any(|issue| {
            issue.validation_issue_message.contains("audit.rules:1")
                && issue.validation_issue_message.contains("auditd-never-task")
        }),
        "the issue must name the line and the exception that accepts it: {:?}",
        report.validation_report_issues
    );
}

/// The rules files are 0640, so a dry run without root cannot read any of
/// them. That is the ordinary case and not a fault: a blocking issue here
/// would fail every unprivileged dry run on a host with a rules file. The dry
/// run still has to say it could not look, or the check reads as run and
/// clean.
#[tokio::test]
async fn audit_validate_does_not_block_on_a_rules_file_it_cannot_read() {
    let executor = fully_configured_audit_executor()
        .with_directory(RULES_DIR)
        .with_file(DISTRO_RULES, STOCK_NEVER_TASK)
        .with_read_permission_denied(DISTRO_RULES);
    let ctx = Context::with_executor(Arc::new(executor));

    let report = AuditHardeningPlugin::new()
        .validate(&ctx, &PluginConfig::default())
        .await
        .expect("audit validate should not error");

    assert!(
        !report.has_blocking_issue(),
        "an unreadable rules file must not fail the dry run: {:?}",
        report.validation_report_issues
    );
    assert!(
        report
            .validation_report_issues
            .iter()
            .any(|issue| issue.validation_issue_message.contains(DISTRO_RULES)),
        "the dry run must say which file it could not check: {:?}",
        report.validation_report_issues
    );
}

/// An operator who declared the exception chose to keep the rule. The dry run
/// records that as a documented deviation, quoting the rule the host keeps,
/// and previews no edit and no failure.
#[tokio::test]
async fn audit_validate_records_the_never_task_exception() {
    let report = validate_with_distro_rules(STOCK_NEVER_TASK, &never_task_excepted()).await;

    assert!(
        report.validation_report_exceptions.iter().any(|line| {
            line.starts_with("auditd-never-task") && line.contains("-a task,never")
        }),
        "an excepted rule must still be previewed, with the rule it leaves in place: {:?}",
        report.validation_report_exceptions
    );
    assert!(
        !report
            .validation_report_estimated_changes
            .iter()
            .any(|change| change.contains("Comment out")),
        "an excepted rule is left alone: {:?}",
        report.validation_report_estimated_changes
    );
    assert!(
        !report.has_blocking_issue(),
        "an accepted rule is not a failure: {:?}",
        report.validation_report_issues
    );
}

/// `augenrules` compiles only `*.rules` files, so nothing else in the
/// directory can load a rule. This plugin's own backups live there under
/// names ending in a timestamp, and reading one as a rules file would report,
/// and later edit, a file no load ever reads.
#[tokio::test]
async fn audit_validate_reads_only_rules_files() {
    let executor = fully_configured_audit_executor()
        .with_directory(RULES_DIR)
        .with_file(
            "/etc/audit/rules.d/audit.rules.backup.20261124_101500",
            STOCK_NEVER_TASK,
        );
    let ctx = Context::with_executor(Arc::new(executor));

    let report = AuditHardeningPlugin::new()
        .validate(&ctx, &PluginConfig::default())
        .await
        .expect("audit validate should not error");

    assert!(
        !report
            .validation_report_estimated_changes
            .iter()
            .any(|change| change.contains("Comment out")),
        "a file augenrules never loads must not be edited: {:?}",
        report.validation_report_estimated_changes
    );
    assert!(
        report.validation_report_issues.is_empty(),
        "a file augenrules never loads has nothing to report: {:?}",
        report.validation_report_issues
    );
}

/// What the stock file must read after the apply: every line it had, with the
/// one rule behind a `#` under a line saying who put it there and why.
const STOCK_NEVER_TASK_COMMENTED: &str = "## No audit rules are loaded by default\n-D\n\
     # Disabled by Linux Hardening Tool: this rule exempts new processes from auditing\n\
     # -a task,never\n";

/// The apply on a host whose rules directory holds `content` in the
/// distribution's file, with the executor it ran on so a test can read the
/// host back.
async fn apply_with_distro_rules(
    content: &str,
    config: &PluginConfig,
) -> (Arc<MockExecutor>, hardener_core::ApplyResult) {
    let executor = Arc::new(
        audit_apply_executor()
            .with_directory(RULES_DIR)
            .with_file(DISTRO_RULES, content),
    );
    let result = apply_again(&executor, config).await;
    (executor, result)
}

/// One more apply on a host a test already has.
async fn apply_again(
    executor: &Arc<MockExecutor>,
    config: &PluginConfig,
) -> hardener_core::ApplyResult {
    let mut ctx = Context::with_executor(executor.clone());
    AuditHardeningPlugin::new()
        .apply(&mut ctx, config)
        .await
        .expect("audit apply should not error")
}

/// What `path` holds on the mock host now.
async fn host_file(executor: &MockExecutor, path: &str) -> String {
    executor
        .read_file(Path::new(path))
        .await
        .unwrap_or_else(|e| panic!("{path} must be readable on the mock host: {e}"))
}

/// Whether the apply wrote to `path` at all.
fn wrote_to(executor: &MockExecutor, path: &str) -> bool {
    executor
        .log()
        .files_written
        .iter()
        .any(|(written, _)| written.to_str() == Some(path))
}

/// How many times the apply asked `augenrules` to load the rules directory.
fn reload_count(executor: &MockExecutor) -> usize {
    executor
        .log()
        .commands_executed
        .iter()
        .filter(|(command, args)| command == "augenrules" && args == &["--load".to_string()])
        .count()
}

/// The apply has to clear the finding the scan raises (#204). The whole file
/// is compared, not one line of it, because the file belongs to the
/// distribution: an edit that also dropped the `-D` or the comment above it
/// would pass a check for the commented rule alone.
#[tokio::test]
async fn audit_apply_comments_out_the_stock_never_task_rule() {
    let (executor, result) =
        apply_with_distro_rules(STOCK_NEVER_TASK, &PluginConfig::default()).await;

    assert_eq!(
        host_file(&executor, DISTRO_RULES).await,
        STOCK_NEVER_TASK_COMMENTED
    );
    assert!(
        result.apply_changes.iter().any(|change| {
            change.change_success
                && change.change_type == hardener_core::ChangeType::ConfigFile
                && change.change_description.contains("audit.rules:3")
        }),
        "the edit must be listed as a change naming the file and the line: {:?}",
        result.apply_changes
    );
}

/// Removing the rule does not bring auditing back for a process that is
/// already running: the kernel decided when the process was created. So the
/// run that makes the edit is not a finished job and must not say it is. The
/// run after it has nothing left to do and is clean, which is what stops this
/// being a failure that never goes away.
#[tokio::test]
async fn audit_apply_is_incomplete_on_the_run_that_comments_the_rule_out() {
    let (executor, first) =
        apply_with_distro_rules(STOCK_NEVER_TASK, &PluginConfig::default()).await;

    assert!(
        !first.apply_success,
        "processes created under the rule are still exempt, so the run is not complete: {:?}",
        first.apply_changes
    );
    assert!(
        first
            .apply_error
            .as_deref()
            .is_some_and(|error| error.contains("reboot")),
        "the reason must say what finishes the job: {:?}",
        first.apply_error
    );

    let second = apply_again(&executor, &PluginConfig::default()).await;
    assert!(
        second.apply_success,
        "with the rule already commented out there is nothing left to report: {:?}",
        second.apply_changes
    );
}

/// The hosts #201 was about are already hardened: their rules file matches,
/// and an apply that finds it matching used to skip the reload. Commenting
/// the rule out on disk and loading nothing would leave it in the kernel
/// until the next boot, with the apply having said it was dealt with.
#[tokio::test]
async fn audit_apply_reloads_for_the_never_task_edit_alone() {
    let executor = Arc::new(audit_apply_executor().with_directory(RULES_DIR));
    apply_again(&executor, &PluginConfig::default()).await;
    assert_eq!(
        reload_count(&executor),
        1,
        "the first apply writes the rules file and loads it"
    );

    // A clone shares the registry, so this lands on the same mock host.
    let _ = (*executor)
        .clone()
        .with_file(DISTRO_RULES, STOCK_NEVER_TASK);
    apply_again(&executor, &PluginConfig::default()).await;

    assert_eq!(
        reload_count(&executor),
        2,
        "an apply that only commented the rule out must still load the result"
    );
    assert_eq!(
        executor
            .log()
            .files_written
            .iter()
            .filter(|(path, _)| path.to_str() == Some(RULES_FILE))
            .count(),
        1,
        "the rules file already matched, so the second apply must not rewrite it"
    );
}

/// An operator who declared the exception has chosen to keep the rule, and an
/// apply that edited the file anyway would overrule a documented decision.
#[tokio::test]
async fn audit_apply_leaves_the_never_task_rule_alone_under_an_exception() {
    let (executor, result) =
        apply_with_distro_rules(STOCK_NEVER_TASK, &never_task_excepted()).await;

    assert_eq!(host_file(&executor, DISTRO_RULES).await, STOCK_NEVER_TASK);
    assert!(
        !wrote_to(&executor, DISTRO_RULES),
        "an excepted rule's file must not be written at all"
    );
    assert!(
        result.apply_changes.iter().any(|change| {
            change.change_type == hardener_core::ChangeType::Skipped
                && change.change_description.contains("never,task")
        }),
        "a rule left in place under an exception must be reported as skipped: {:?}",
        result.apply_changes
    );
    assert!(
        result.apply_success,
        "an accepted rule is not a failure: {:?}",
        result.apply_changes
    );
}

/// A rule with a filter was written by a person, for a reason this tool
/// cannot know. It is left exactly as found, and the run fails so the
/// operator has to decide: remove it or declare it.
#[tokio::test]
async fn audit_apply_leaves_a_customised_never_task_rule_in_place_and_fails() {
    let (executor, result) =
        apply_with_distro_rules(CUSTOMISED_NEVER_TASK, &PluginConfig::default()).await;

    assert_eq!(
        host_file(&executor, DISTRO_RULES).await,
        CUSTOMISED_NEVER_TASK
    );
    assert!(
        !result.apply_success,
        "a never,task rule the apply will not touch is still loaded, so the run is not \
         a success: {:?}",
        result.apply_changes
    );
    assert!(
        result
            .apply_error
            .as_deref()
            .is_some_and(|error| error.contains("auditd-never-task")),
        "the reason must name the exception that accepts the rule: {:?}",
        result.apply_error
    );
}

/// `augenrules` merges every rules file, so the rule in any one of them is
/// loaded. Stopping at the first file would report the job done with the rule
/// still coming from the second.
#[tokio::test]
async fn audit_apply_comments_out_the_rule_in_every_file_that_holds_it() {
    const SECOND_FILE: &str = "/etc/audit/rules.d/10-no-audit.rules";
    let executor = Arc::new(
        audit_apply_executor()
            .with_directory(RULES_DIR)
            .with_file(DISTRO_RULES, STOCK_NEVER_TASK)
            .with_file(SECOND_FILE, STOCK_NEVER_TASK),
    );

    let result = apply_again(&executor, &PluginConfig::default()).await;

    for path in [DISTRO_RULES, SECOND_FILE] {
        assert_eq!(
            host_file(&executor, path).await,
            STOCK_NEVER_TASK_COMMENTED,
            "{path} must have its rule commented out"
        );
    }
    assert_eq!(
        result
            .apply_changes
            .iter()
            .filter(|change| change.change_success
                && change.change_description.contains("Commented out"))
            .count(),
        2,
        "each edit must be listed: {:?}",
        result.apply_changes
    );
}

/// Four of the six distributions ship a rules file with no such rule. Theirs
/// must not be written, and their apply must stay the clean run it was.
#[tokio::test]
async fn audit_apply_leaves_a_rules_file_without_the_rule_untouched() {
    let (executor, result) =
        apply_with_distro_rules("-D\n-b 8192\n-f 1\n", &PluginConfig::default()).await;

    assert!(
        !wrote_to(&executor, DISTRO_RULES),
        "a file with no never,task rule is none of this plugin's business"
    );
    assert!(
        result.apply_success,
        "a host without the rule has nothing to report: {:?}",
        result.apply_changes
    );
}

/// The apply runs as root, where a rules file that cannot be read is a real
/// fault and not the ordinary case it is for a dry run. A file nobody looked
/// at is not a file without the rule, so the run must not read as clean.
#[tokio::test]
async fn audit_apply_reports_a_rules_file_it_could_not_check() {
    let executor = Arc::new(
        audit_apply_executor()
            .with_directory(RULES_DIR)
            .with_file(DISTRO_RULES, STOCK_NEVER_TASK)
            .with_read_permission_denied(DISTRO_RULES),
    );

    let result = apply_again(&executor, &PluginConfig::default()).await;

    assert!(
        result.apply_changes.iter().any(|change| {
            !change.change_success && change.change_description.contains(DISTRO_RULES)
        }),
        "the file that could not be checked must be named in a failed change: {:?}",
        result.apply_changes
    );
    assert!(!result.apply_success);
}

/// The apply now edits a file it did not create, so the checkpoint has to
/// hold that file's bytes. Nothing leaned on the recursive capture of the
/// rules directory for a file like this before (#204).
///
/// The assertion is on the stored row, because the row is what a rollback
/// reads. The test below runs the rollback itself.
#[tokio::test]
async fn audit_apply_checkpoints_the_distribution_rules_file_it_edits() {
    let executor = Arc::new(
        audit_apply_executor()
            .with_directory(RULES_DIR)
            .with_file(DISTRO_RULES, STOCK_NEVER_TASK),
    );
    let mut ctx =
        Context::with_executor_and_checkpoint(executor.clone(), test_checkpoint_manager().await);

    let result = AuditHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("audit apply should not error");

    let checkpoint_id = result
        .apply_checkpoint_id
        .clone()
        .expect("the apply must take a checkpoint on a host with auditd");
    let (_, captured) = ctx
        .checkpoint_manager()
        .expect("the context carries a checkpoint manager")
        .get_checkpoint(&hardener_state::CheckpointId::new(checkpoint_id))
        .await
        .expect("the checkpoint just taken must be readable");

    let row = captured
        .iter()
        .find(|state| state.file_path == DISTRO_RULES)
        .unwrap_or_else(|| {
            panic!(
                "the checkpoint must carry a row for the distribution's rules file, \
                 otherwise a rollback leaves the edit in place. Captured: {captured:?}"
            )
        });
    assert_eq!(
        row.file_content.as_deref(),
        Some(STOCK_NEVER_TASK.as_bytes()),
        "the row must hold the bytes the file had before the apply, taken before the \
         edit and not after it. Captured: {captured:?}"
    );
}

/// The stored row is half the proof. This runs the rollback and reads the
/// file back, so a restore that skipped the file, or wrote the edited bytes,
/// fails here whatever the row says.
#[tokio::test]
async fn a_rollback_restores_the_distribution_rules_file_the_apply_edited() {
    // The restore removes what the apply created and puts modes and owners
    // back, each through a command the apply itself never runs.
    let executor = Arc::new(
        audit_apply_executor()
            .with_directory(RULES_DIR)
            .with_file(DISTRO_RULES, STOCK_NEVER_TASK)
            .with_command_program("rm", command_output("", 0))
            .with_command_program("chmod", command_output("", 0))
            .with_command_program("chown", command_output("", 0)),
    );
    let mut ctx =
        Context::with_executor_and_checkpoint(executor.clone(), test_checkpoint_manager().await);

    let result = AuditHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("audit apply should not error");
    assert_eq!(
        host_file(&executor, DISTRO_RULES).await,
        STOCK_NEVER_TASK_COMMENTED,
        "the apply must have edited the file, or the rollback below proves nothing"
    );

    let checkpoint_id = hardener_state::CheckpointId::new(
        result
            .apply_checkpoint_id
            .clone()
            .expect("the apply must take a checkpoint on a host with auditd"),
    );
    let rollback = ctx
        .checkpoint_manager()
        .expect("the context carries a checkpoint manager")
        .rollback(executor.as_ref(), &checkpoint_id)
        .await
        .expect("the rollback should not error");

    assert!(
        rollback.rollback_success,
        "the rollback reported failure: {:?}",
        rollback.rollback_files
    );
    assert_eq!(
        host_file(&executor, DISTRO_RULES).await,
        STOCK_NEVER_TASK,
        "a rollback must return the distribution's file byte for byte"
    );
}

/// Where a packaged sample file sits behind a link in the rules directory.
const SAMPLE_RULES: &str = "/usr/share/audit-rules/10-no-audit.rules";

/// A host whose rules file is a symbolic link to a packaged sample holding
/// the stock rule, which is how the audit manual tells an administrator to
/// pick a rule set.
fn symlinked_rules(executor: MockExecutor) -> MockExecutor {
    executor
        .with_directory(RULES_DIR)
        .with_file(DISTRO_RULES, STOCK_NEVER_TASK)
        .with_symlink(DISTRO_RULES, SAMPLE_RULES)
}

/// A write to a link does not edit a file in the rules directory. Over SSH it
/// goes through the link and rewrites the target, which can sit under /usr
/// where no checkpoint holds its bytes; locally the rename replaces the link
/// with a regular file. Neither is the edit the operator was shown, so a
/// linked file is reported and left alone.
#[tokio::test]
async fn audit_apply_does_not_write_through_a_symlinked_rules_file() {
    let executor = Arc::new(symlinked_rules(audit_apply_executor()));

    let result = apply_again(&executor, &PluginConfig::default()).await;

    assert!(
        !wrote_to(&executor, DISTRO_RULES),
        "a linked rules file must not be written"
    );
    assert!(
        result.apply_changes.iter().any(|change| {
            !change.change_success && change.change_description.contains("symbolic link")
        }),
        "the rule the apply would not reach must be a failed change saying why: {:?}",
        result.apply_changes
    );
    assert!(!result.apply_success);
}

/// The dry run must not promise the edit the apply above refuses to make.
#[tokio::test]
async fn audit_validate_previews_no_edit_to_a_symlinked_rules_file() {
    let ctx = Context::with_executor(Arc::new(symlinked_rules(fully_configured_audit_executor())));

    let report = AuditHardeningPlugin::new()
        .validate(&ctx, &PluginConfig::default())
        .await
        .expect("audit validate should not error");

    assert!(
        !report
            .validation_report_estimated_changes
            .iter()
            .any(|change| change.contains("Comment out")),
        "no edit may be previewed for a linked file: {:?}",
        report.validation_report_estimated_changes
    );
    assert!(
        report.has_blocking_issue()
            && report
                .validation_report_issues
                .iter()
                .any(|issue| issue.validation_issue_message.contains("symbolic link")),
        "the apply fails on a linked file, so the dry run must block and say why: {:?}",
        report.validation_report_issues
    );
}

/// A host whose whole rules directory is a symbolic link, with the stock rule
/// in a regular file behind it.
fn symlinked_rules_directory(executor: MockExecutor) -> MockExecutor {
    executor
        .with_directory(RULES_DIR)
        .with_symlink(RULES_DIR, "/srv/audit/rules.d")
        .with_file(DISTRO_RULES, STOCK_NEVER_TASK)
}

/// A checkpoint records a linked directory as the link alone and holds none of
/// the files behind it, so a rollback could not put an edit to one back. The
/// file itself is no link here, which is why the directory is asked as well.
#[tokio::test]
async fn audit_apply_edits_no_never_task_rule_behind_a_symlinked_directory() {
    let executor = Arc::new(symlinked_rules_directory(audit_apply_executor()));

    let result = apply_again(&executor, &PluginConfig::default()).await;

    assert!(
        !wrote_to(&executor, DISTRO_RULES),
        "a rules file no checkpoint holds must not be written"
    );
    assert!(
        result.apply_changes.iter().any(|change| {
            !change.change_success && change.change_description.contains("symbolic link")
        }),
        "the rule left in place must be a failed change saying why: {:?}",
        result.apply_changes
    );
    assert!(!result.apply_success);
}

/// The dry run for the same host names the rule and blocks, as its apply does.
#[tokio::test]
async fn audit_validate_previews_no_edit_behind_a_symlinked_directory() {
    let executor = symlinked_rules_directory(fully_configured_audit_executor());
    let ctx = Context::with_executor(Arc::new(executor));

    let report = AuditHardeningPlugin::new()
        .validate(&ctx, &PluginConfig::default())
        .await
        .expect("audit validate should not error");

    assert!(
        !report
            .validation_report_estimated_changes
            .iter()
            .any(|change| change.contains("Comment out")),
        "no edit may be previewed behind a linked directory: {:?}",
        report.validation_report_estimated_changes
    );
    assert!(
        report.has_blocking_issue()
            && report
                .validation_report_issues
                .iter()
                .any(|issue| issue.validation_issue_message.contains("symbolic link")),
        "the apply fails here, so the dry run must block and say why: {:?}",
        report.validation_report_issues
    );
}

/// What `auditctl -l` printed on an Arch VM on 2026-12-15, kernel 7.3.6 and
/// audit 4.2.2, once `augenrules --load` had loaded this plugin's rules file.
/// The kernel spells a syscall rule's key `-F key=` and a watch's `-k`.
const LOADED_RULES: &str = "\
-a always,exit -F arch=b64 -S adjtimex,settimeofday -F key=time-change
-a always,exit -F arch=b32 -S settimeofday,adjtimex -F key=time-change
-a always,exit -F arch=b64 -S clock_settime -F key=time-change
-w /etc/localtime -p wa -k time-change
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/security/opasswd -p wa -k identity
-a always,exit -F arch=b64 -S sethostname,setdomainname -F key=network-change
-w /etc/hosts -p wa -k network-change
-w /etc/network -p wa -k network-change
-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=-1 -F key=perm-mod
-a always,exit -F arch=b64 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=-1 -F key=perm-mod
-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr -F auid>=1000 -F auid!=-1 -F key=perm-mod
-w /usr/bin/sudo -p x -k privileged
-w /usr/bin/su -p x -k privileged
-w /usr/bin/passwd -p wa -k privileged
-a always,exit -F arch=b64 -S rename,unlink,unlinkat,renameat -F auid>=1000 -F auid!=-1 -F key=delete
-w /sbin/insmod -p x -k modules
-w /sbin/rmmod -p x -k modules
-w /sbin/modprobe -p x -k modules
";

/// What the same command printed on that VM with nothing loaded.
const NO_RULES_LOADED: &str = "No rules\n";

/// `auditctl -l` answering with `rules`.
fn listed(rules: &str) -> CommandOutput {
    CommandOutput {
        stdout: rules.to_string(),
        stderr: String::new(),
        exit_code: 0,
    }
}

/// A host this plugin has already hardened on disk, whose kernel answers
/// `auditctl -l` with `answer`.
///
/// The rules file is put there by an apply, not written by hand, so it holds
/// exactly what the next apply compares it with. That first apply never asks
/// the kernel, because it changed a file and loads for that reason alone.
/// The log is cleared, so what a test reads back is its own apply.
async fn hardened_host_whose_kernel_answers(answer: CommandOutput) -> Arc<MockExecutor> {
    let host = Arc::new(audit_apply_executor().with_directory(RULES_DIR));
    apply_again(&host, &PluginConfig::default()).await;
    // A clone shares the registry, so this lands on the same mock host.
    let _ = (*host).clone().with_command("auditctl", &["-l"], answer);
    host.clear_log();
    host
}

/// What a load that works does to the kernel: every rule on disk is listed
/// from then on, and nothing else is.
fn a_load_fills_the_kernel(host: &MockExecutor, program: &str, args: &[&str]) {
    if program == "augenrules" && args == ["--load"] {
        let _ = host
            .clone()
            .with_command("auditctl", &["-l"], listed(LOADED_RULES));
    }
}

/// One apply on `host`, where a successful `augenrules --load` takes effect.
async fn apply_where_a_load_takes_effect(
    host: &Arc<MockExecutor>,
    config: &PluginConfig,
) -> hardener_core::ApplyResult {
    let mut ctx = Context::with_executor(Arc::new(HostThatReacts {
        inner: host.clone(),
        react: a_load_fills_the_kernel,
    }));
    AuditHardeningPlugin::new()
        .apply(&mut ctx, config)
        .await
        .expect("audit apply should not error")
}

/// #211, as measured on the VM: an earlier run wrote the files and its load
/// failed, so the files are right and the kernel holds nothing. The run after
/// it found the files right, loaded nothing and reported clean, with the scan
/// still raising every rule and telling the operator to run the apply.
#[tokio::test]
async fn audit_apply_loads_again_when_the_kernel_holds_none_of_the_rules_on_disk() {
    let host = hardened_host_whose_kernel_answers(listed(NO_RULES_LOADED)).await;

    let result = apply_where_a_load_takes_effect(&host, &PluginConfig::default()).await;

    assert_eq!(
        reload_count(&host),
        1,
        "the kernel is behind the files, so this run must load them: {:?}",
        host.log().commands_executed
    );
    assert!(
        !wrote_the_rules_file(&host),
        "the file already matched and must not be rewritten for a load"
    );
    assert!(result.apply_success, "{:?}", result.apply_changes);
    let loaded = result
        .apply_changes
        .iter()
        .find(|change| change.change_description.contains("Loaded audit rules"))
        .expect("the load must be listed as a change");
    assert!(
        loaded.change_description.contains("identity")
            && loaded.change_description.contains("modules"),
        "the change must say what the kernel lacked: {}",
        loaded.change_description
    );
    assert_eq!(
        result.applied_change_count(),
        1,
        "the load is the one thing this run did: {:?}",
        result.apply_changes
    );
}

/// The other direction, which is what keeps the retry from firing on every
/// run: a kernel that already holds every category is left alone, and the run
/// counts nothing as applied.
#[tokio::test]
async fn audit_apply_loads_nothing_when_the_kernel_holds_every_rule_on_disk() {
    let host = hardened_host_whose_kernel_answers(listed(LOADED_RULES)).await;

    let result = apply_where_a_load_takes_effect(&host, &PluginConfig::default()).await;

    assert_eq!(
        reload_count(&host),
        0,
        "nothing differs, so nothing is loaded: {:?}",
        host.log().commands_executed
    );
    assert!(result.apply_success, "{:?}", result.apply_changes);
    assert_eq!(
        result.applied_change_count(),
        0,
        "{:?}",
        result.apply_changes
    );
}

/// A list that could not be read says nothing about the kernel. Every
/// container this project builds answers this way, and none of them can load
/// a rule either, so a load fired on that silence would fail on every run
/// there. Both refusals are covered: the one `auditctl` words as a missing
/// privilege, and one this project does not recognise.
#[tokio::test]
async fn audit_apply_loads_nothing_when_the_loaded_rules_cannot_be_listed() {
    for stderr in [
        "You must be root to run this program.",
        "Error receiving audit netlink packet (Protocol not supported)",
    ] {
        let host = hardened_host_whose_kernel_answers(command_output(stderr, 1)).await;

        let result = apply_where_a_load_takes_effect(&host, &PluginConfig::default()).await;

        assert_eq!(
            reload_count(&host),
            0,
            "an unanswered question is not a reason to load ({stderr}): {:?}",
            host.log().commands_executed
        );
        assert!(result.apply_success, "{stderr}: {:?}", result.apply_changes);
    }
}

/// The second half of #211. A run that commented the `never,task` rule out
/// and then failed to load leaves the rule in the kernel and no file holding
/// it. The scan keeps raising it, and the apply the scan sends the operator
/// to found nothing to edit and did nothing.
#[tokio::test]
async fn audit_apply_loads_again_for_a_never_task_rule_no_file_holds_any_more() {
    let still_loaded = format!("-a never,task\n{LOADED_RULES}");
    let host = hardened_host_whose_kernel_answers(listed(&still_loaded)).await;
    let _ = (*host)
        .clone()
        .with_file(DISTRO_RULES, STOCK_NEVER_TASK_COMMENTED);

    let result = apply_where_a_load_takes_effect(&host, &PluginConfig::default()).await;

    assert_eq!(
        reload_count(&host),
        1,
        "the rule is loaded and no file holds it, so the files must be loaded: {:?}",
        host.log().commands_executed
    );
    assert!(result.apply_success, "{:?}", result.apply_changes);
    assert!(
        result.apply_changes.iter().any(|change| change
            .change_description
            .contains("a never,task rule is loaded that no rules file holds")),
        "{:?}",
        result.apply_changes
    );
}

/// A loaded `never,task` rule is not behind the files when a file still holds
/// it, or when the operator has said they keep it. A load would put the first
/// straight back and would overrule the second.
#[tokio::test]
async fn audit_apply_loads_nothing_for_a_never_task_rule_that_is_meant_to_be_loaded() {
    let still_loaded = format!("-a never,task -F uid=1500\n{LOADED_RULES}");

    // A person's own rule, which the apply reports and leaves in its file.
    let host = hardened_host_whose_kernel_answers(listed(&still_loaded)).await;
    let _ = (*host)
        .clone()
        .with_file(DISTRO_RULES, "-a never,task -F uid=1500\n");
    let result = apply_where_a_load_takes_effect(&host, &PluginConfig::default()).await;
    assert_eq!(reload_count(&host), 0, "{:?}", result.apply_changes);

    // No file holds it, and the exception says it stays.
    let host = hardened_host_whose_kernel_answers(listed(&still_loaded)).await;
    let result = apply_where_a_load_takes_effect(&host, &never_task_excepted()).await;
    assert_eq!(reload_count(&host), 0, "{:?}", result.apply_changes);
    assert!(result.apply_success, "{:?}", result.apply_changes);
}

/// A load that exits 0 and leaves the kernel as it was is not a load that
/// worked. Reported as done, it would be reported as done on every run while
/// the scan went on raising the same rules. The plain mock is the host for
/// it: its `augenrules` succeeds and changes nothing.
#[tokio::test]
async fn audit_apply_fails_when_a_load_leaves_the_kernel_behind() {
    let host = hardened_host_whose_kernel_answers(listed(NO_RULES_LOADED)).await;

    let result = apply_again(&host, &PluginConfig::default()).await;

    assert_eq!(reload_count(&host), 1, "the load must still be tried");
    assert!(
        !result.apply_success,
        "the kernel is still behind, so the run is not done: {:?}",
        result.apply_changes
    );
    assert!(
        result.apply_error.as_deref().is_some_and(
            |error| error.contains("no loaded rule for") && error.contains("time-change")
        ),
        "the reason must say what is still missing: {:?}",
        result.apply_error
    );
}

/// The `-e 2` case the issue sets aside, held where it was: a locked kernel
/// refuses the load, and the run says a reboot finishes the job. What #211
/// changes is that the run after it says so again, where it used to say
/// nothing while the kernel still held the old rules.
#[tokio::test]
async fn audit_apply_on_a_locked_kernel_that_is_behind_reports_the_reboot_again() {
    let host = hardened_host_whose_kernel_answers(listed(NO_RULES_LOADED)).await;
    let refused = command_output(
        "Error sending add rule request (Operation not permitted)",
        1,
    );
    let _ = (*host)
        .clone()
        .with_command("augenrules", &["--load"], refused.clone())
        .with_command_program("systemctl", refused)
        .with_command(
            "auditctl",
            &["-s"],
            spoken("enabled 2\nfailure 1\npid 942", 0),
        );

    let result = apply_again(&host, &PluginConfig::default()).await;

    assert!(result.apply_success, "{:?}", result.apply_changes);
    assert!(
        result
            .apply_changes
            .iter()
            .any(|change| change.is_skipped() && change.change_description.contains("reboot")),
        "the run after a refused load must still name the reboot: {:?}",
        result.apply_changes
    );
}

/// The dry run and the apply have to agree, which before #211 they did not:
/// on a kernel that had lost its rules the dry run said "Add 22 audit-rules"
/// and the apply added none (measured on the VM). That line is now kept by
/// the apply, so it stands alone. The load made for a `never,task` rule had
/// no line at all, and gets one.
#[tokio::test]
async fn audit_validate_previews_what_the_apply_loads_for_a_kernel_behind_the_files() {
    let host = hardened_host_whose_kernel_answers(listed(NO_RULES_LOADED)).await;
    let ctx = Context::with_executor(host.clone());
    let preview = async || {
        AuditHardeningPlugin::new()
            .validate(&ctx, &PluginConfig::default())
            .await
            .expect("audit validate should not error")
            .validation_report_estimated_changes
    };

    assert_eq!(
        preview().await,
        ["Add 22 audit-rules"],
        "one line for one load, with no file edit beside it"
    );

    let still_loaded = format!("-a never,task\n{LOADED_RULES}");
    let _ = (*host)
        .clone()
        .with_command("auditctl", &["-l"], listed(&still_loaded));
    assert_eq!(
        preview().await,
        [
            "Load the audit rules, which the running kernel is behind on \
          (a never,task rule is loaded that no rules file holds)"
        ],
    );

    let _ = (*host)
        .clone()
        .with_command("auditctl", &["-l"], listed(LOADED_RULES));
    assert!(
        preview().await.is_empty(),
        "a kernel that holds every rule has nothing to preview"
    );
}

/// Audit judges three different things: Whether auditd starts at boot, which
/// is saved; whether it runs now, and which rules the kernel holds, which are
/// both the running state; and whether it is installed at all, which is the
/// same for both.
#[tokio::test]
async fn each_audit_finding_names_the_state_it_read() {
    let plugin = AuditHardeningPlugin::new();
    let scan = |executor: MockExecutor| {
        let ctx = Context::with_executor(Arc::new(executor));
        async move {
            AuditHardeningPlugin::new()
                .scan(&ctx, &PluginConfig::default())
                .await
                .unwrap()
        }
    };
    let source_of = |result: &hardener_core::plugin::ScanResult, id: &str| {
        result
            .scan_findings
            .iter()
            .find(|f| f.finding_id == id)
            .unwrap_or_else(|| panic!("no finding {id}"))
            .finding_state_source
    };

    let stopped = scan(auditd_disabled_executor()).await;
    assert_eq!(source_of(&stopped, "audit_not_enabled"), StateSource::Saved);
    assert_eq!(
        source_of(&stopped, "auditd_not_running"),
        StateSource::Running
    );

    let partial = scan(partial_rules_executor()).await;
    let rules: Vec<_> = partial
        .scan_findings
        .iter()
        .filter(|f| f.finding_id.starts_with("audit_rule_"))
        .collect();
    assert!(!rules.is_empty(), "the fixture lacks rules");
    for finding in rules {
        assert_eq!(
            finding.finding_state_source,
            StateSource::Running,
            "{}",
            finding.finding_id
        );
    }

    let absent = scan(no_auditd_executor()).await;
    assert_eq!(source_of(&absent, "audit_not_installed"), StateSource::Both);

    assert_eq!(plugin.metadata().plugin_reads, StateSource::Both);
}

// =============================================================================
// LOADED RULES AGAINST SAVED ONES (#240)
// =============================================================================

/// The id the comparison reports under, as a finding and as unchecked.
const NOT_SAVED: &str = "audit_rules_not_saved";

async fn scan_of(executor: MockExecutor, config: &PluginConfig) -> hardener_core::ScanResult {
    AuditHardeningPlugin::new()
        .scan(&Context::with_executor(Arc::new(executor)), config)
        .await
        .expect("audit scan should not error")
}

/// The ids a scan raised, so a test pins all of them and not only its own.
fn raised(result: &hardener_core::ScanResult) -> Vec<&str> {
    result
        .scan_findings
        .iter()
        .map(|finding| finding.finding_id.as_str())
        .collect()
}

/// [`CONFIGURED_RULES`] with every `modules` rule behind a `#`.
fn modules_commented_out() -> String {
    CONFIGURED_RULES
        .lines()
        .map(|line| match line.contains("modules") {
            true => format!("  # {line}\n"),
            false => format!("{line}\n"),
        })
        .collect()
}

/// The kernel spells a syscall rule's key `-F key=` where the file has `-k`,
/// so the two sides agree here only if neither spelling is asked for. Any
/// file counts, not this plugin's own alone.
#[tokio::test]
async fn audit_scan_reports_nothing_when_loaded_and_saved_rules_agree() {
    let executor = fully_configured_audit_executor()
        .with_command("auditctl", &["-l"], listed(LOADED_RULES))
        .with_file(DISTRO_RULES, CONFIGURED_RULES);

    let result = scan_of(executor, &PluginConfig::default()).await;

    assert_eq!(raised(&result), Vec::<&str>::new());
    assert!(
        result.scan_unchecked.is_empty(),
        "{:?}",
        result.scan_unchecked
    );
}

/// Rules loaded by hand used to pass and were gone after the next boot. All
/// the categories go in one finding, because one apply saves them all.
#[tokio::test]
async fn audit_scan_reports_rules_that_are_loaded_and_not_saved_once() {
    let result = scan_of(fully_configured_audit_executor(), &PluginConfig::default()).await;

    assert_eq!(raised(&result), [NOT_SAVED]);
    let finding = &result.scan_findings[0];
    assert_eq!(finding.finding_state_source, StateSource::Both);
    assert_eq!(finding.finding_severity, Severity::Medium);
    assert_eq!(
        finding.finding_current_value,
        "loaded, not saved: time-change, identity, network-change, perm-mod, privileged, \
         delete, modules"
    );
    assert!(!finding.finding_compliance.is_empty());
    assert!(
        finding.finding_remediation_steps[0].contains("hardener apply --plugin audit-hardening"),
        "{:?}",
        finding.finding_remediation_steps
    );
}

/// `augenrules` drops a commented line, so it saves nothing. The other
/// categories are saved, which is what shows the finding names only the one.
#[tokio::test]
async fn audit_scan_does_not_count_a_commented_rule_as_saved() {
    let executor =
        fully_configured_audit_executor().with_file(DISTRO_RULES, &modules_commented_out());

    let result = scan_of(executor, &PluginConfig::default()).await;

    assert_eq!(raised(&result), [NOT_SAVED]);
    assert_eq!(
        result.scan_findings[0].finding_current_value,
        "loaded, not saved: modules"
    );
}

/// `augenrules` passes over a file whose name starts with a dot, so a rule held
/// only there is gone after the next boot.
#[tokio::test]
async fn audit_scan_does_not_count_a_rule_in_a_hidden_file_as_saved() {
    let executor = fully_configured_audit_executor()
        .with_file(DISTRO_RULES, &modules_commented_out())
        .with_file(HIDDEN_RULES, CONFIGURED_RULES);

    let result = scan_of(executor, &PluginConfig::default()).await;

    assert_eq!(raised(&result), [NOT_SAVED]);
    assert_eq!(
        result.scan_findings[0].finding_current_value,
        "loaded, not saved: modules"
    );
}

/// The apply leaves an excepted category out of the file on purpose, so a
/// finding telling the operator to save it by applying could never be cleared.
#[tokio::test]
async fn audit_scan_leaves_an_excepted_category_out_of_the_saved_comparison() {
    let executor =
        fully_configured_audit_executor().with_file(DISTRO_RULES, &modules_commented_out());

    let result = scan_of(executor, &audit_exception_config("modules")).await;

    assert_eq!(raised(&result), Vec::<&str>::new());
}

/// A rule that is saved and not loaded needs a load, where the finding used to
/// tell the operator to add a rule the file already held. It stays the one
/// finding it was for each rule.
#[tokio::test]
async fn audit_scan_says_a_saved_rule_that_is_not_loaded_needs_a_load() {
    let saved_and_not = async |executor: MockExecutor| {
        let result = scan_of(executor, &PluginConfig::default()).await;
        let modules: Vec<_> = result
            .scan_findings
            .iter()
            .filter(|finding| finding.finding_id == "audit_rule_modules")
            .cloned()
            .collect();
        assert_eq!(modules.len(), 3, "one finding for each of the three rules");
        assert!(!raised(&result).contains(&NOT_SAVED));
        modules[0].clone()
    };

    let saved =
        saved_and_not(auditd_disabled_executor().with_file(RULES_FILE, CONFIGURED_RULES)).await;
    assert_eq!(saved.finding_state_source, StateSource::Running);
    assert_eq!(saved.finding_current_value, "saved, not loaded");
    assert!(
        saved.finding_remediation_steps[0].contains("augenrules --load"),
        "{:?}",
        saved.finding_remediation_steps
    );

    let absent = saved_and_not(auditd_disabled_executor()).await;
    assert_eq!(absent.finding_current_value, "not configured");
    assert!(
        absent.finding_remediation_steps[0].starts_with("Add rule: "),
        "{:?}",
        absent.finding_remediation_steps
    );
}

/// A rule missing from the files that could be read may sit in the one that
/// could not, so neither an unlistable directory nor an unreadable file is a
/// difference. Root would settle both.
#[tokio::test]
async fn audit_scan_claims_no_difference_when_the_rules_files_cannot_be_read() {
    for (executor, unread) in [
        (
            fully_configured_audit_executor().with_read_dir_permission_denied(RULES_DIR),
            RULES_DIR,
        ),
        (
            fully_configured_audit_executor().with_read_permission_denied(RULES_FILE),
            RULES_FILE,
        ),
    ] {
        let result = scan_of(executor, &PluginConfig::default()).await;

        assert_eq!(raised(&result), Vec::<&str>::new(), "{unread}");
        assert_eq!(result.scan_unchecked.len(), 1, "{unread}");
        let entry = &result.scan_unchecked[0];
        assert_eq!(entry.unchecked_check_id, NOT_SAVED);
        assert_eq!(entry.unchecked_blocker, UncheckedBlocker::Privilege);
        assert!(
            entry.unchecked_reason.contains(unread),
            "{}",
            entry.unchecked_reason
        );
    }
}

/// An unreadable file leaves nothing open once the readable ones hold every
/// loaded category.
#[tokio::test]
async fn audit_scan_ignores_an_unreadable_file_when_the_others_answer() {
    let executor = fully_configured_audit_executor()
        .with_file(RULES_FILE, CONFIGURED_RULES)
        .with_read_permission_denied(DISTRO_RULES);

    let result = scan_of(executor, &PluginConfig::default()).await;

    assert_eq!(raised(&result), Vec::<&str>::new());
    assert!(
        result.scan_unchecked.is_empty(),
        "{:?}",
        result.scan_unchecked
    );
}

/// With no list from the kernel there is nothing to compare the files with.
#[tokio::test]
async fn audit_scan_compares_nothing_when_auditctl_gave_no_list() {
    for stderr in [
        "You must be root to run this program.",
        "Error receiving audit netlink packet (Protocol not supported)",
    ] {
        let executor = fully_configured_audit_executor()
            .with_command("auditctl", &["-l"], command_output(stderr, 1))
            .with_read_dir_permission_denied(RULES_DIR);

        let result = scan_of(executor, &PluginConfig::default()).await;

        assert!(!raised(&result).contains(&NOT_SAVED), "{stderr}");
        assert!(
            !result
                .scan_unchecked
                .iter()
                .any(|check| check.unchecked_check_id == NOT_SAVED),
            "{stderr}"
        );
    }
}

// =============================================================================
// THE never,task RULE: EXPIRED EXCEPTIONS AND FILES THAT CANNOT BE READ (#204)
// =============================================================================

/// [`never_task_excepted`], past its expiry date.
fn never_task_exception_expired() -> PluginConfig {
    let mut config = never_task_excepted();
    for exception in config.exceptions.values_mut() {
        exception.expires = Some("2020-01-01".to_string());
    }
    config
}

async fn dry_run_of(
    executor: MockExecutor,
    config: &PluginConfig,
) -> hardener_core::ValidationReport {
    AuditHardeningPlugin::new()
        .validate(&Context::with_executor(Arc::new(executor)), config)
        .await
        .expect("audit validate should not error")
}

/// `augenrules` loads no rule from a directory, whatever its name ends in.
/// Read as a file, one failed every apply as "could not check".
#[tokio::test]
async fn audit_ignores_a_directory_named_like_a_rules_file() {
    const NAMED_LIKE_RULES: &str = "/etc/audit/rules.d/old.rules";
    let host = Arc::new(
        audit_apply_executor()
            .with_directory(RULES_DIR)
            .with_directory(NAMED_LIKE_RULES),
    );

    let applied = apply_again(&host, &PluginConfig::default()).await;
    assert!(applied.apply_success, "{:?}", applied.apply_changes);

    let report = dry_run_of(
        fully_configured_audit_executor().with_directory(NAMED_LIKE_RULES),
        &PluginConfig::default(),
    )
    .await;
    assert!(
        report.validation_report_issues.is_empty(),
        "{:?}",
        report.validation_report_issues
    );
}

/// `augenrules` never loads a hidden file, so the rule in one exempts nothing.
/// Editing it changed nothing on the host and still failed the run.
#[tokio::test]
async fn audit_apply_leaves_a_never_task_rule_in_a_hidden_file_alone() {
    let host = Arc::new(
        audit_apply_executor()
            .with_directory(RULES_DIR)
            .with_file(HIDDEN_RULES, STOCK_NEVER_TASK),
    );

    let applied = apply_again(&host, &PluginConfig::default()).await;

    assert!(applied.apply_success, "{:?}", applied.apply_changes);
    assert_eq!(host_file(&host, HIDDEN_RULES).await, STOCK_NEVER_TASK);
}

/// The control for the directory test above: A path that cannot be read and
/// whose kind cannot be asked either may be a rules file, so it is still
/// reported.
#[tokio::test]
async fn audit_apply_reports_an_unreadable_path_whose_kind_is_unknown() {
    let host = Arc::new(
        audit_apply_executor()
            .with_directory(RULES_DIR)
            .with_read_permission_denied(DISTRO_RULES)
            .with_metadata_error(DISTRO_RULES),
    );

    let result = apply_again(&host, &PluginConfig::default()).await;

    assert!(!result.apply_success);
    assert!(
        result.apply_changes.iter().any(|change| {
            !change.change_success && change.change_description.contains(DISTRO_RULES)
        }),
        "{:?}",
        result.apply_changes
    );
}

/// The local executor's error names the path and holds the cause one layer
/// down. A failed change that printed the outer layer alone would name the
/// path twice and never say why the read failed.
#[tokio::test]
async fn audit_apply_says_why_a_rules_file_could_not_be_read() {
    let host = Arc::new(HostThatReacts {
        inner: Arc::new(
            audit_apply_executor()
                .with_directory(RULES_DIR)
                .with_file(DISTRO_RULES, STOCK_NEVER_TASK)
                .with_read_permission_denied(DISTRO_RULES),
        ),
        react: |_, _, _| {},
    });
    let mut ctx = Context::with_executor(host);

    let result = AuditHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("audit apply should not error");

    assert!(
        result.apply_changes.iter().any(|change| {
            change.change_description.contains(DISTRO_RULES)
                && change
                    .change_error
                    .as_deref()
                    .is_some_and(|error| error.contains("Mock: permission denied"))
        }),
        "{:?}",
        result.apply_changes
    );
}

/// An unlistable directory hides every file in it, so the apply cannot say
/// the host is free of the rule.
#[tokio::test]
async fn audit_apply_fails_when_the_rules_directory_cannot_be_listed() {
    let host = Arc::new(
        audit_apply_executor()
            .with_directory(RULES_DIR)
            .with_read_dir_permission_denied(RULES_DIR),
    );

    let result = apply_again(&host, &PluginConfig::default()).await;

    assert!(!result.apply_success);
    assert!(
        result.apply_changes.iter().any(|change| {
            !change.change_success
                && change.change_description
                    == format!("Could not check {RULES_DIR} for a never,task rule")
        }),
        "{:?}",
        result.apply_changes
    );
}

/// Under the exception the dry run printed neither the rule it keeps nor a
/// word about the file it could not read, which reads as a host without one.
#[tokio::test]
async fn audit_validate_says_when_an_excepted_rule_could_not_be_looked_for() {
    let report = dry_run_of(
        fully_configured_audit_executor()
            .with_file(DISTRO_RULES, STOCK_NEVER_TASK)
            .with_read_permission_denied(DISTRO_RULES),
        &never_task_excepted(),
    )
    .await;

    let [issue] = report.validation_report_issues.as_slice() else {
        panic!("one issue wanted: {:?}", report.validation_report_issues);
    };
    assert_eq!(issue.validation_issue_severity, Severity::Medium);
    assert!(
        issue.validation_issue_message.contains(DISTRO_RULES)
            && issue
                .validation_issue_message
                .contains("the exception keeps"),
        "{}",
        issue.validation_issue_message
    );
    assert!(!report.has_blocking_issue());
}

/// A valid exception for a rule that is on disk and in the kernel leaves the
/// apply with nothing to load. A load would only put the same rule back.
#[tokio::test]
async fn audit_apply_does_not_reload_for_an_excepted_never_task_rule() {
    let still_loaded = format!("-a never,task\n{LOADED_RULES}");
    let host = hardened_host_whose_kernel_answers(listed(&still_loaded)).await;
    let _ = (*host).clone().with_file(DISTRO_RULES, STOCK_NEVER_TASK);

    let result = apply_again(&host, &never_task_excepted()).await;

    assert!(result.apply_success, "{:?}", result.apply_changes);
    assert_eq!(reload_count(&host), 0, "{:?}", result.apply_changes);
}

/// An expired exception accepts nothing, so the apply edits the rule as if
/// none were written. The dry run has to say why, or the operator who wrote
/// it sees an accepted rule about to go and no reason given.
#[tokio::test]
async fn an_expired_never_task_exception_is_treated_as_none_and_named() {
    let config = never_task_exception_expired();

    let report = validate_with_distro_rules(STOCK_NEVER_TASK, &config).await;
    assert!(
        report
            .validation_report_estimated_changes
            .contains(&format!("Comment out `-a task,never` at {DISTRO_RULES}:3")),
        "{:?}",
        report.validation_report_estimated_changes
    );
    assert!(
        report.validation_report_issues.iter().any(|issue| {
            issue
                .validation_issue_message
                .contains("expired 2020-01-01")
                && issue.validation_issue_message.contains("auditd-never-task")
        }),
        "{:?}",
        report.validation_report_issues
    );

    let (host, _) = apply_with_distro_rules(STOCK_NEVER_TASK, &config).await;
    assert_eq!(
        host_file(&host, DISTRO_RULES).await,
        STOCK_NEVER_TASK_COMMENTED
    );
}

/// With no rule on the host, a lapsed exception changes nothing and is not
/// worth an issue on every dry run.
#[tokio::test]
async fn an_expired_never_task_exception_is_not_named_where_there_is_no_rule() {
    let report = validate_with_distro_rules("-D\n", &never_task_exception_expired()).await;

    assert!(
        report.validation_report_issues.is_empty(),
        "{:?}",
        report.validation_report_issues
    );
}

/// One file can hold the distribution's rule and one a person wrote. The
/// first is commented out and the second stays, with the run failing over it.
#[tokio::test]
async fn audit_apply_edits_only_the_stock_rule_in_a_file_holding_both_kinds() {
    let (host, result) = apply_with_distro_rules(
        &format!("{STOCK_NEVER_TASK}{CUSTOMISED_NEVER_TASK}"),
        &PluginConfig::default(),
    )
    .await;

    assert_eq!(
        host_file(&host, DISTRO_RULES).await,
        format!("{STOCK_NEVER_TASK_COMMENTED}{CUSTOMISED_NEVER_TASK}")
    );
    assert!(!result.apply_success);
    assert!(
        result.apply_changes.iter().any(|change| {
            !change.change_success && change.change_description.contains("audit.rules:4")
        }),
        "the rule left in place must be named: {:?}",
        result.apply_changes
    );
}
