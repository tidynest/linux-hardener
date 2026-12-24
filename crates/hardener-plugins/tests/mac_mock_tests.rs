//! MAC (Mandatory Access Control) plugin tests using MockExecutor.
//!
//! These tests verify plugin behavior without touching real SELinux/AppArmor.

mod common;

use common::apply_context;
use hardener_common::types::{FindingCategory, PluginId, Severity};
use hardener_core::{
    ChangeType, CommandOutput, Context, ExceptionOutcome, FileMetadata, MockExecutor, PluginConfig,
    PolicyException, SystemExecutor,
    plugin::{HardeningPlugin, ScanResult},
};
use hardener_plugins::MacHardeningPlugin;
use hardener_types::{ComplianceFramework, DeclineReason, StateSource, UncheckedBlocker};
use std::sync::Arc;

/// Where SELinux records the mode it boots into.
const SELINUX_CONFIG: &str = "/etc/selinux/config";

/// Creates a mock executor with SELinux in enforcing mode.
fn selinux_enforcing_executor() -> MockExecutor {
    MockExecutor::new()
        // SELinux path exists
        .with_file_metadata(
            "/sys/fs/selinux",
            "",
            FileMetadata {
                exists: true,
                is_file: false,
                is_dir: true,
                mode: 0o755,
                size: 0,
                uid: 0,
                gid: 0,
            },
        )
        // AppArmor path doesn't exist
        .with_command(
            "getenforce",
            &[],
            CommandOutput {
                stdout: "Enforcing\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_file(SELINUX_CONFIG, "SELINUX=enforcing\n")
}

/// Creates a mock executor with SELinux in permissive mode.
fn selinux_permissive_executor() -> MockExecutor {
    MockExecutor::new()
        .with_file_metadata(
            "/sys/fs/selinux",
            "",
            FileMetadata {
                exists: true,
                is_file: false,
                is_dir: true,
                mode: 0o755,
                size: 0,
                uid: 0,
                gid: 0,
            },
        )
        .with_command(
            "getenforce",
            &[],
            CommandOutput {
                stdout: "Permissive\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_file(SELINUX_CONFIG, "SELINUX=permissive\n")
}

/// Creates a mock executor with SELinux disabled.
fn selinux_disabled_executor() -> MockExecutor {
    MockExecutor::new()
        .with_file_metadata(
            "/sys/fs/selinux",
            "",
            FileMetadata {
                exists: true,
                is_file: false,
                is_dir: true,
                mode: 0o755,
                size: 0,
                uid: 0,
                gid: 0,
            },
        )
        .with_command(
            "getenforce",
            &[],
            CommandOutput {
                stdout: "Disabled\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_file(SELINUX_CONFIG, "SELINUX=disabled\n")
}

/// Creates a mock executor with AppArmor fully configured.
fn apparmor_enforcing_executor() -> MockExecutor {
    MockExecutor::new()
        // AppArmor path exists
        .with_file_metadata(
            "/sys/kernel/security/apparmor",
            "",
            FileMetadata {
                exists: true,
                is_file: false,
                is_dir: true,
                mode: 0o755,
                size: 0,
                uid: 0,
                gid: 0,
            },
        )
        // SELinux path doesn't exist (MockExecutor returns exists: false by default)
        .with_command(
            "aa-status",
            &["--verbose"],
            CommandOutput {
                stdout: r#"apparmor module is loaded.
37 profiles are loaded.
37 profiles are in enforce mode.
   /snap/snapd/21759/usr/lib/snapd/snap-confine
   /usr/bin/evince
   /usr/bin/man
   ...
0 profiles are in complain mode.
5 processes have profiles defined.
"#
                .to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
}

/// Creates a mock executor with AppArmor profiles in complain mode.
fn apparmor_complain_executor() -> MockExecutor {
    MockExecutor::new()
        .with_file_metadata(
            "/sys/kernel/security/apparmor",
            "",
            FileMetadata {
                exists: true,
                is_file: false,
                is_dir: true,
                mode: 0o755,
                size: 0,
                uid: 0,
                gid: 0,
            },
        )
        .with_command(
            "aa-status",
            &["--verbose"],
            CommandOutput {
                stdout: r#"apparmor module is loaded.
37 profiles are loaded.
10 profiles are in enforce mode.
27 profiles are in complain mode.
5 processes have profiles defined.
"#
                .to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
}

/// Creates a mock executor with AppArmor installed but no profiles loaded,
/// which `aa-status` reports with exit code 2.
fn apparmor_no_profiles_executor() -> MockExecutor {
    MockExecutor::new()
        .with_file_metadata(
            "/sys/kernel/security/apparmor",
            "",
            FileMetadata {
                exists: true,
                is_file: false,
                is_dir: true,
                mode: 0o755,
                size: 0,
                uid: 0,
                gid: 0,
            },
        )
        .with_command(
            "aa-status",
            &["--verbose"],
            CommandOutput {
                stdout: r#"apparmor module is loaded.
0 profiles are loaded.
0 profiles are in enforce mode.
0 profiles are in complain mode.
0 processes have profiles defined.
"#
                .to_string(),
                stderr: String::new(),
                exit_code: 2,
            },
        )
}

/// Creates a mock executor with no MAC system.
fn no_mac_executor() -> MockExecutor {
    MockExecutor::new()
    // Both paths will return exists: false by default
}

#[tokio::test]
async fn test_mac_scan_selinux_enforcing_no_findings() {
    let executor = selinux_enforcing_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = MacHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(result.scan_success, "SELinux enforcing scan should succeed");
    assert_eq!(result.scan_plugin_id, PluginId::new("mac-hardening"));
    assert!(
        result.scan_findings.is_empty(),
        "SELinux enforcing should have no findings, but got: {:?}",
        result
            .scan_findings
            .iter()
            .map(|f| &f.finding_title)
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn test_mac_scan_selinux_permissive() {
    let executor = selinux_permissive_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = MacHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(
        result.scan_success,
        "SELinux permissive scan should succeed"
    );
    assert!(
        !result.scan_findings.is_empty(),
        "SELinux permissive should have findings"
    );

    let finding = &result.scan_findings[0];
    assert!(
        finding.finding_id.contains("selinux"),
        "finding ID should mention selinux, got: {}",
        finding.finding_id
    );
    assert_eq!(finding.finding_current_value, "Permissive");
    assert_eq!(finding.finding_recommended_value, "Enforcing");
    assert_eq!(finding.finding_severity, Severity::High);
}

#[tokio::test]
async fn test_mac_scan_selinux_disabled() {
    let executor = selinux_disabled_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = MacHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(result.scan_success, "SELinux disabled scan should succeed");
    assert!(
        !result.scan_findings.is_empty(),
        "SELinux disabled should have findings"
    );

    let finding = &result.scan_findings[0];
    assert_eq!(finding.finding_current_value, "Disabled");
    // SELinux not enforcing is High severity (same as Permissive)
    assert_eq!(finding.finding_severity, Severity::High);
}

#[tokio::test]
async fn test_mac_scan_apparmor_enforcing_no_findings() {
    let executor = apparmor_enforcing_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = MacHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(
        result.scan_success,
        "AppArmor enforcing scan should succeed"
    );
    // All profiles in enforce mode - should have no findings
    assert!(
        result.scan_findings.is_empty(),
        "AppArmor all-enforce should have no findings, but got: {:?}",
        result
            .scan_findings
            .iter()
            .map(|f| &f.finding_title)
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn test_mac_scan_apparmor_complain_mode() {
    let executor = apparmor_complain_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = MacHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(result.scan_success, "AppArmor complain scan should succeed");
    assert!(
        !result.scan_findings.is_empty(),
        "AppArmor complain mode should have findings"
    );

    // Should flag profiles in complain mode
    let finding = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id.contains("apparmor"))
        .expect("Should have AppArmor finding");

    assert!(
        finding.finding_description.contains("complain")
            || finding.finding_current_value.contains("complain"),
        "finding should mention complain mode, got description: {}, value: {}",
        finding.finding_description,
        finding.finding_current_value
    );
}

#[tokio::test]
async fn test_mac_scan_no_mac_system() {
    let executor = no_mac_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = MacHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(result.scan_success, "no MAC system scan should succeed");
    assert!(
        !result.scan_findings.is_empty(),
        "no MAC system should have findings"
    );

    let finding = &result.scan_findings[0];
    assert_eq!(finding.finding_id, "no-mac-system");
    // No MAC system is Medium severity (not Critical per the implementation)
    assert_eq!(finding.finding_severity, Severity::Medium);
}

#[tokio::test]
async fn test_mac_scan_compliance_mappings() {
    let executor = selinux_permissive_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = MacHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    let finding = &result.scan_findings[0];
    assert!(
        !finding.finding_compliance.is_empty(),
        "MAC finding should have compliance mappings"
    );
    // CIS control for MAC
    assert!(
        finding.finding_compliance[0]
            .compliance_control_id
            .starts_with("1.6"),
        "MAC compliance control should start with 1.6, got: {}",
        finding.finding_compliance[0].compliance_control_id
    );
}

#[tokio::test]
async fn test_mac_validate_with_selinux() {
    let executor = selinux_enforcing_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = MacHardeningPlugin::new();
    let config = hardener_core::PluginConfig::default();

    let result = plugin.validate(&ctx, &config).await.unwrap();

    assert!(
        result.validation_report_is_valid,
        "validation with SELinux should be valid"
    );
}

#[tokio::test]
async fn test_mac_validate_no_mac() {
    let executor = no_mac_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = MacHardeningPlugin::new();
    let config = hardener_core::PluginConfig::default();

    let result = plugin.validate(&ctx, &config).await.unwrap();

    // Current implementation: validate returns valid even with no MAC
    // (the scan will flag the issue, but validate just checks prerequisites)
    // This is a design choice - validate checks if apply CAN run, not if it SHOULD
    assert!(
        result.validation_report_is_valid,
        "validation without MAC should still be valid (checks prerequisites only)"
    );
    // Apply records a no-MAC host as a skip, not a change, so the preview
    // must not inflate "N item(s) to apply" with a pseudo-change either.
    assert!(
        result.validation_report_estimated_changes.is_empty(),
        "a no-MAC host has nothing to apply; estimated changes must be empty, got: {:?}",
        result.validation_report_estimated_changes
    );
}

#[tokio::test]
async fn test_mac_scan_duration_recorded() {
    let executor = selinux_enforcing_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = MacHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(
        result.scan_duration_us > 0,
        "scan duration should be recorded"
    );
}

#[tokio::test]
async fn test_mac_metadata() {
    let plugin = MacHardeningPlugin::new();
    let metadata = plugin.metadata();

    assert_eq!(metadata.plugin_id, PluginId::new("mac-hardening"));
    assert_eq!(metadata.plugin_name, "MAC System Hardening");
}

#[tokio::test]
async fn test_mac_scan_with_remote_executor() {
    let executor = MockExecutor::new()
        .remote()
        .with_description("ssh://admin@rhel-server.example.com")
        .with_file_metadata(
            "/sys/fs/selinux",
            "",
            FileMetadata {
                exists: true,
                is_file: false,
                is_dir: true,
                mode: 0o755,
                size: 0,
                uid: 0,
                gid: 0,
            },
        )
        .with_command(
            "getenforce",
            &[],
            CommandOutput {
                stdout: "Permissive\n".to_string(),
                stderr: String::new(),
                exit_code: 0,
            },
        )
        .with_file(SELINUX_CONFIG, "SELINUX=permissive\n");

    assert!(
        executor.is_remote(),
        "remote executor should report as remote"
    );

    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = MacHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(result.scan_success, "remote MAC scan should succeed");
    // Should find SELinux not enforcing on remote
    assert!(
        !result.scan_findings.is_empty(),
        "SELinux permissive on remote should have findings"
    );
}

#[tokio::test]
async fn scan_annotates_valid_exception() {
    // Exceptions annotate findings, they never drop them. MAC's exception
    // keys are literal strings that differ from the finding ids (the same
    // "selinux-enforcing" / "apparmor-enforce" keys apply checks at
    // config.has_valid_exception), so this exercises both MAC systems plus
    // the no-mac-system finding, which carries no exception key at all.

    // SELinux: not enforcing, with a valid exception on "selinux-enforcing".
    let executor = selinux_permissive_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = MacHardeningPlugin::new();

    let mut selinux_config = PluginConfig::default();
    selinux_config.exceptions.insert(
        "selinux-enforcing".to_string(),
        PolicyException {
            value: "Permissive".to_string(),
            allowed: true,
            reason: "Development environment".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );

    let result = plugin.scan(&ctx, &selinux_config).await.unwrap();
    let selinux_finding = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "selinux-not-enforcing")
        .expect("non-compliant SELinux mode should still produce a finding");
    assert!(
        selinux_finding.is_policy_excepted(),
        "SELinux finding should be annotated with the valid exception"
    );

    // AppArmor: profiles in complain mode, with a valid exception on
    // "apparmor-enforce" (the literal key apply checks, not the
    // "apparmor-complain-mode" finding id).
    let executor = apparmor_complain_executor();
    let ctx = Context::with_executor(Arc::new(executor));

    let mut apparmor_config = PluginConfig::default();
    apparmor_config.exceptions.insert(
        "apparmor-enforce".to_string(),
        PolicyException {
            value: "complain".to_string(),
            allowed: true,
            reason: "Profile rollout in progress".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );

    let result = plugin.scan(&ctx, &apparmor_config).await.unwrap();
    let apparmor_finding = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "apparmor-complain-mode")
        .expect("non-compliant AppArmor mode should still produce a finding");
    assert!(
        apparmor_finding.is_policy_excepted(),
        "AppArmor finding should be annotated with the valid exception"
    );

    // no-mac-system carries no exception key at all: it must stay
    // unannotated, even under a config that holds valid exceptions for the
    // two keys above (a fresh default config keeps that explicit).
    let executor = no_mac_executor();
    let ctx = Context::with_executor(Arc::new(executor));

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();
    let no_mac_finding = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "no-mac-system")
        .expect("absent MAC system should still produce a finding");
    assert!(
        !no_mac_finding.is_policy_excepted(),
        "no-mac-system has no exception key and must never be annotated"
    );
}

#[tokio::test]
async fn scan_annotates_apparmor_no_profiles_exception() {
    // The second AppArmor finding site (no profiles loaded) must honour the
    // same "apparmor-enforce" key as the complain-mode site.
    let executor = apparmor_no_profiles_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = MacHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "apparmor-enforce".to_string(),
        PolicyException {
            value: "0 profiles loaded".to_string(),
            allowed: true,
            reason: "Fresh install, profiles not yet deployed".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );

    let result = plugin.scan(&ctx, &config).await.unwrap();
    let finding = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "apparmor-no-profiles")
        .expect("no loaded AppArmor profiles should still produce a finding");
    assert!(
        finding.is_policy_excepted(),
        "AppArmor no-profiles finding should be annotated with the valid exception"
    );
}

/// A presence check can only ever decline on expiry: there is no host value
/// to mismatch against, since the exception key already names the deviating
/// subsystem state. Silently falling back to `NotConfigured` here would look
/// identical to no exception having been written at all, and an operator
/// reading the report would believe their exception was honoured when it was
/// not.
#[tokio::test]
async fn a_mac_exception_that_has_expired_is_reported_as_declined() {
    let executor = selinux_permissive_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = MacHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "selinux-enforcing".to_string(),
        PolicyException {
            value: "Permissive".to_string(),
            allowed: true,
            reason: "Development environment".to_string(),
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
        .find(|f| f.finding_id == "selinux-not-enforcing")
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
/// site: AppArmor profiles present but some in complain mode, keyed on
/// "apparmor-enforce".
#[tokio::test]
async fn an_apparmor_complain_mode_exception_that_has_expired_is_reported_as_declined() {
    let executor = apparmor_complain_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = MacHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "apparmor-enforce".to_string(),
        PolicyException {
            value: "complain".to_string(),
            allowed: true,
            reason: "Profile rollout in progress".to_string(),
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
        .find(|f| f.finding_id == "apparmor-complain-mode")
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

/// Same guarantee, for the third `Finding`-construction site: AppArmor
/// installed with no profiles loaded at all, also keyed on
/// "apparmor-enforce" (the same key the complain-mode site above uses).
#[tokio::test]
async fn an_apparmor_no_profiles_exception_that_has_expired_is_reported_as_declined() {
    let executor = apparmor_no_profiles_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = MacHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "apparmor-enforce".to_string(),
        PolicyException {
            value: "0 profiles loaded".to_string(),
            allowed: true,
            reason: "Fresh install, profiles not yet deployed".to_string(),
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
        .find(|f| f.finding_id == "apparmor-no-profiles")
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

/// Same guarantee, for the `Finding` raised when no MAC system is detected at
/// all, keyed on "mac-present", which no other finding here uses.
#[tokio::test]
async fn a_no_mac_system_exception_that_has_expired_is_reported_as_declined() {
    let executor = no_mac_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = MacHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "mac-present".to_string(),
        PolicyException {
            value: "absent".to_string(),
            allowed: true,
            reason: "confinement is enforced by the hypervisor layer instead".to_string(),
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
        .find(|f| f.finding_id == "no-mac-system")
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

#[tokio::test]
async fn test_mac_apply_skips_exceptions() {
    // SELinux permissive, but NO setenforce command registered.
    // If the plugin tries to call setenforce, the mock will error → test fails.
    let executor = selinux_permissive_executor();
    let mut ctx = apply_context(Arc::new(executor.clone())).await;
    let plugin = MacHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "selinux-enforcing".to_string(),
        PolicyException {
            value: "Permissive".to_string(),
            allowed: true,
            reason: "Development environment".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );

    let result = plugin.apply(&mut ctx, &config).await.unwrap();

    // Should have a "skipped" change for SELinux enforcement
    let skipped = result
        .apply_changes
        .iter()
        .find(|c| c.change_description.contains("skipped"));
    assert!(
        skipped.is_some(),
        "should have a skipped change for SELinux"
    );
    assert!(
        skipped
            .expect("checked above")
            .change_description
            .contains("Development environment"),
    );

    // Verify no setenforce command was issued
    let log = executor.log();
    assert!(
        !log.commands_executed
            .iter()
            .any(|(cmd, _)| cmd == "setenforce"),
        "should not execute setenforce for excepted MAC action"
    );
}

#[tokio::test]
async fn test_mac_validate_skips_exceptions() {
    let executor = selinux_permissive_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = MacHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "selinux-enforcing".to_string(),
        PolicyException {
            value: "Permissive".to_string(),
            allowed: true,
            reason: "Development environment".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );

    let report = plugin.validate(&ctx, &config).await.unwrap();

    // Excepted action should NOT appear in estimated_changes
    assert!(
        !report
            .validation_report_estimated_changes
            .iter()
            .any(|c| c.contains("SELinux") || c.contains("selinux")),
        "excepted SELinux action should not appear in estimated changes"
    );
}

/// The preview line for an excepted setting may not present the exception's
/// `value` as something read from the host.
///
/// For `[mac]`, `[services]`, `[audit]` and `[firewall]` the exception key
/// already names the deviating item and `value` is advisory only: nothing
/// compares it against the system, which `configuration.md` states outright.
/// The middle slot of `exception_preview_line` is documented as the value the
/// host keeps, so filling it with an unchecked field prints an operator's own
/// text as a reading taken from their machine. The fixture is a Permissive
/// host carrying an exception that claims `Enforcing`, so an implementation
/// echoing `value` states the opposite of the truth.
#[tokio::test]
async fn an_advisory_exception_value_is_not_reported_as_the_host_state() {
    let executor = selinux_permissive_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = MacHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "selinux-enforcing".to_string(),
        PolicyException {
            value: "Enforcing".to_string(),
            allowed: true,
            reason: "development host, tracked in JIRA-4417".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );

    let report = plugin.validate(&ctx, &config).await.unwrap();
    let line = report
        .validation_report_exceptions
        .iter()
        .find(|l| l.contains("selinux-enforcing"))
        .expect("an excepted setting must still be previewed");

    // Positive control first: a finding that quietly stopped being emitted
    // would satisfy the absence assertion below perfectly.
    assert!(
        line.contains("development host, tracked in JIRA-4417"),
        "the preview line must carry the documented reason: {line}"
    );
    assert!(
        !line.contains("Enforcing"),
        "the advisory value was never compared against the host, so the preview \
         may not present it as the host's state: {line}"
    );
}

#[tokio::test]
async fn test_mac_apply_no_mac_system_is_graceful_skip() {
    // A host with neither SELinux nor AppArmor is a normal configuration
    // (many desktop distros ship without a MAC system). Apply must report a
    // successful no-op skip, not a plugin failure: a failure here makes every
    // all-plugin apply abort with "One or more plugins failed to apply".
    let executor = no_mac_executor();
    let mut ctx = apply_context(Arc::new(executor)).await;
    let plugin = MacHardeningPlugin::new();

    let result = plugin
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .unwrap();

    assert!(
        result.apply_success,
        "absent MAC system must be a graceful skip, got error: {:?}",
        result.apply_error
    );
    assert!(result.apply_error.is_none());
    let skip = result
        .apply_changes
        .iter()
        .find(|c| c.change_description.contains("No MAC system"))
        .expect("should record an explanatory no-op change");
    assert!(skip.change_success);
    assert_eq!(
        skip.change_type,
        ChangeType::Skipped,
        "a no-op skip must not carry a real ChangeType, or renderers will \
         count it as an applied change"
    );
}

#[tokio::test]
async fn test_mac_apply_exception_skips_carry_skipped_change_type() {
    // Policy-exception skips (SELinux/AppArmor) are semantically the same as
    // the no-MAC-system skip: nothing was touched on the host, so they must
    // not be counted as applied changes either.
    let executor = selinux_permissive_executor();
    let mut ctx = apply_context(Arc::new(executor)).await;
    let plugin = MacHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "selinux-enforcing".to_string(),
        PolicyException {
            value: "Permissive".to_string(),
            allowed: true,
            reason: "Development environment".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );

    let result = plugin.apply(&mut ctx, &config).await.unwrap();

    let skip = result
        .apply_changes
        .iter()
        .find(|c| c.change_description.contains("skipped"))
        .expect("should have a skipped change for SELinux");
    assert_eq!(skip.change_type, ChangeType::Skipped);
}

#[tokio::test]
async fn test_mac_apply_selinux_already_enforcing_is_a_skip() {
    // SELinux already Enforcing and no exception: apply touches nothing (no
    // setenforce) and the "already in enforcing mode" entry must be a Skipped
    // no-op, not a counted ConfigFile change, so a compliant host reports zero
    // applied changes rather than "1 change(s) applied".
    let executor = selinux_enforcing_executor();
    let mut ctx = apply_context(Arc::new(executor.clone())).await;
    let plugin = MacHardeningPlugin::new();

    let result = plugin
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .unwrap();

    assert!(
        result.apply_success,
        "compliant apply should succeed: {result:?}"
    );
    assert_eq!(
        result.applied_change_count(),
        0,
        "an already-enforcing host must count zero applied changes, got: {:?}",
        result.apply_changes
    );
    let already = result
        .apply_changes
        .iter()
        .find(|c| c.change_description.contains("already in enforcing mode"))
        .expect("should record the already-enforcing entry");
    assert_eq!(already.change_type, ChangeType::Skipped);

    assert!(
        !executor
            .log()
            .commands_executed
            .iter()
            .any(|(cmd, _)| cmd == "setenforce"),
        "an already-enforcing host must not run setenforce"
    );
}

#[tokio::test]
async fn test_mac_apply_apparmor_advisory_is_not_counted_as_applied() {
    // With AppArmor present and no policy exception, apply only offers
    // guidance ("use aa-enforce...") -- it does not touch the host. Counting
    // that advisory as an applied change is the same defect class the
    // no-MAC-system skip fixed: it must read as a skip, not "1 change(s)
    // applied".
    let executor = apparmor_enforcing_executor();
    let mut ctx = apply_context(Arc::new(executor)).await;
    let plugin = MacHardeningPlugin::new();

    let result = plugin
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .unwrap();

    let advisory = result
        .apply_changes
        .iter()
        .find(|c| c.change_description.contains("aa-enforce"))
        .expect("should record the AppArmor advisory change");
    assert_eq!(
        advisory.change_type,
        ChangeType::Skipped,
        "the AppArmor advisory does not modify the host, so it must not \
         carry a real ChangeType, or renderers will count it as an applied \
         change"
    );
    assert_eq!(
        result.applied_change_count(),
        0,
        "an advisory-only apply must report zero applied changes"
    );
}

// === Permission-denied honesty (root-only aa-status) ===

/// Creates a mock executor where AppArmor is installed but the current
/// privilege level cannot read profile state: `aa-status --verbose` exits
/// non-zero with the sentence the real tool prints for unprivileged callers.
fn apparmor_permission_denied_executor() -> MockExecutor {
    MockExecutor::new()
        .with_file_metadata(
            "/sys/kernel/security/apparmor",
            "",
            FileMetadata {
                exists: true,
                is_file: false,
                is_dir: true,
                mode: 0o755,
                size: 0,
                uid: 0,
                gid: 0,
            },
        )
        .with_command(
            "aa-status",
            &["--verbose"],
            CommandOutput {
                stdout: String::new(),
                stderr: "You do not have enough privilege to read the profile set.\n".to_string(),
                exit_code: 4,
            },
        )
}

/// A root-only `aa-status` must not be reported as "no AppArmor profiles
/// loaded": that would falsely flag a hardened host as unconfined. The
/// privilege failure surfaces as an unchecked entry instead.
#[tokio::test]
async fn test_mac_scan_apparmor_permission_denied_is_unchecked_not_silent() {
    let executor = apparmor_permission_denied_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = MacHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(
        result.scan_success,
        "a permission-denied probe must not fail the scan"
    );
    assert!(
        !result
            .scan_findings
            .iter()
            .any(|f| f.finding_id == "apparmor-no-profiles"),
        "a permission failure must not masquerade as 'no profiles loaded'"
    );

    let unchecked = result
        .scan_unchecked
        .iter()
        .find(|u| u.unchecked_check_id == "apparmor-no-profiles")
        .expect("apparmor-no-profiles must be unchecked when aa-status is root-only");
    assert_eq!(unchecked.unchecked_category, FindingCategory::Kernel);
    assert_eq!(
        unchecked.unchecked_blocker,
        UncheckedBlocker::Privilege,
        "a privileged re-run would answer this, so the operator must be offered one"
    );
    assert!(
        !unchecked.unchecked_compliance.is_empty(),
        "the unchecked entry must carry the same compliance mappings the finding would have"
    );
}

/// The evidence gap survives an existence probe that disagrees with the probe
/// that already ran.
///
/// Reaching the permission-denied arm means `aa-status` executed and refused,
/// which is proof it is installed. Asking again whether it exists can only
/// contradict that, and the contradiction used to delete the unchecked entry:
/// the scan then rendered a host whose AppArmor state nobody could read
/// exactly like a host with nothing left to check.
#[tokio::test]
async fn test_mac_scan_apparmor_permission_denied_unchecked_survives_a_denying_existence_probe() {
    let executor = apparmor_permission_denied_executor().with_command_exists("aa-status", false);
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = MacHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(
        result
            .scan_unchecked
            .iter()
            .any(|u| u.unchecked_check_id == "apparmor-no-profiles"),
        "aa-status ran and refused for lack of privilege, so the evidence gap \
         is real however a second existence probe answers"
    );
}

/// A probe that failed is not a host without a MAC system.
///
/// `detect_mac_system` folded `path_exists` errors to `false`, so a transient
/// probe failure took the "nothing here" path: apply recorded
/// `change_success: true` with "No MAC system detected - nothing to
/// configure", which reads as a deliberate, clean no-op on a host that may
/// have a real and misconfigured SELinux or AppArmor.
fn undetectable_mac_executor() -> MockExecutor {
    MockExecutor::new()
        .with_path_exists_error("/sys/fs/selinux")
        .with_path_exists_error("/sys/kernel/security/apparmor")
}

#[tokio::test]
async fn mac_apply_does_not_report_success_when_detection_failed() {
    let mut ctx = apply_context(Arc::new(undetectable_mac_executor())).await;
    let plugin = MacHardeningPlugin::new();

    let result = plugin
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .unwrap();

    assert!(
        !result.apply_success,
        "an undetectable MAC system must not report a successful apply"
    );
    assert!(
        !result.apply_changes.iter().any(|c| {
            c.change_description.contains("No MAC system detected") && c.change_success
        }),
        "a failed probe must not be recorded as a clean skip: {:?}",
        result.apply_changes
    );
    let failed = result
        .apply_changes
        .iter()
        .find(|c| !c.change_success)
        .expect("the failed probe must be recorded as a change that did not succeed");
    assert!(
        failed.change_error.is_some(),
        "the reason must reach the operator"
    );
}

#[tokio::test]
async fn mac_scan_reports_undetectable_as_unchecked_not_absent() {
    let ctx = Context::with_executor(Arc::new(undetectable_mac_executor()));
    let plugin = MacHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(
        !result
            .scan_findings
            .iter()
            .any(|f| f.finding_id == "no-mac-system"),
        "absence must not be asserted from a probe that failed"
    );
    let unchecked = result
        .scan_unchecked
        .iter()
        .find(|u| u.unchecked_check_id == "no-mac-system")
        .expect("an undetermined MAC system must be reported unchecked");
    assert!(
        !unchecked.unchecked_compliance.is_empty(),
        "the unchecked entry must carry the mappings, so its controls reach manual review"
    );
}

/// A host with no MAC system cannot be asked whether its MAC mode is
/// enforcing, and saying nothing about that is not the same as saying it is
/// fine.
///
/// The enforcement-mode controls are declared in this plugin's `coverage()`,
/// because `selinux-not-enforcing`, `selinux-config-not-enforcing`,
/// `apparmor-complain-mode` and `apparmor-no-profiles` all map to them. None of
/// those ids can fire when there is no MAC system to be in the wrong mode, and
/// `no-mac-system` maps only to the *installation* control. The generator
/// passes a control that is assessed, unchecked by nothing, and carries no
/// finding, so CIS 1.6.1.4 reported `Pass` on a host that has no MAC system at
/// all, three lines under the 1.6.1.1 that correctly failed for exactly that
/// reason (#159).
///
/// Recording the unreachable checks as unchecked is what routes them to manual
/// review instead. `Environment` rather than `Privilege`: a MAC system that is
/// not installed stays not installed under sudo.
#[tokio::test]
async fn mac_scan_reports_enforcement_unchecked_when_no_mac_system_exists() {
    let ctx = Context::with_executor(Arc::new(no_mac_executor()));
    let plugin = MacHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(
        result
            .scan_findings
            .iter()
            .any(|f| f.finding_id == "no-mac-system"),
        "absence is still asserted as a finding; this test is about what \
         accompanies it"
    );

    let enforcement = result
        .scan_unchecked
        .iter()
        .find(|u| u.unchecked_check_id == "mac-enforcement-mode")
        .expect(
            "a host with no MAC system must report the enforcement-mode check \
             as unchecked, or its controls auto-pass on the absence of a \
             finding that could never fire",
        );

    assert_eq!(
        enforcement.unchecked_blocker,
        UncheckedBlocker::Environment,
        "no MAC system installed survives a privileged re-run, so offering \
         sudo would be a wrong remedy"
    );

    // The mappings are the whole point: without them the entry reaches the
    // generator's unchecked set under no control id and changes nothing.
    assert!(
        enforcement.unchecked_compliance.iter().any(|m| {
            m.compliance_framework == ComplianceFramework::CIS
                && m.compliance_control_id == "1.6.1.4"
        }),
        "the entry must carry CIS 1.6.1.4, the control that was passing \
         vacuously"
    );
}

/// A command that ran and exited 1 with `stderr`.
fn exits_one(stderr: &str) -> CommandOutput {
    CommandOutput {
        stdout: String::new(),
        stderr: stderr.to_string(),
        exit_code: 1,
    }
}

/// Asserts that a scan of `executor` found nothing and reported the
/// enforcement mode as the one check it could not make, with `blocker` and a
/// reason containing `reason`.
///
/// A MAC system that is present and whose mode nobody could read used to leave
/// findings and unchecked checks both empty, so the report passed the
/// enforcement controls on a probe that had failed.
async fn assert_enforcement_mode_unchecked(
    executor: MockExecutor,
    blocker: UncheckedBlocker,
    reason: &str,
) {
    let ctx = Context::with_executor(Arc::new(executor));
    let result = MacHardeningPlugin::new()
        .scan(&ctx, &PluginConfig::default())
        .await
        .unwrap();

    assert!(
        result.scan_findings.is_empty(),
        "a mode nobody read is not a violation: {:?}",
        result.scan_findings
    );
    assert_eq!(
        result.scan_unchecked.len(),
        1,
        "{:?}",
        result.scan_unchecked
    );
    let entry = &result.scan_unchecked[0];
    assert_eq!(entry.unchecked_check_id, "mac-enforcement-mode");
    assert_eq!(entry.unchecked_blocker, blocker);
    assert!(
        entry.unchecked_reason.contains(reason),
        "the operator needs the cause, got: {}",
        entry.unchecked_reason
    );
    assert!(
        entry.unchecked_compliance.iter().any(|m| {
            m.compliance_framework == ComplianceFramework::CIS
                && m.compliance_control_id == "1.6.1.4"
        }),
        "the entry must carry CIS 1.6.1.4, or that control passes on a failed probe"
    );
}

// assertions-in-helper: `assert_enforcement_mode_unchecked` holds them.
#[tokio::test]
async fn a_missing_getenforce_leaves_the_mode_unchecked() {
    assert_enforcement_mode_unchecked(
        MockExecutor::new()
            .with_directory("/sys/fs/selinux")
            .with_command_spawn_failure("getenforce"),
        UncheckedBlocker::Environment,
        "No such file or directory",
    )
    .await;
}

// assertions-in-helper: `assert_enforcement_mode_unchecked` holds them.
#[tokio::test]
async fn a_failing_getenforce_leaves_the_mode_unchecked() {
    assert_enforcement_mode_unchecked(
        MockExecutor::new()
            .with_directory("/sys/fs/selinux")
            .with_command("getenforce", &[], exits_one("getenforce() failed")),
        UncheckedBlocker::Unknown,
        "getenforce exited 1: getenforce() failed",
    )
    .await;
}

/// The refusal wording decides the blocker, so an unprivileged operator is
/// offered the re-run that would help.
// assertions-in-helper: `assert_enforcement_mode_unchecked` holds them.
#[tokio::test]
async fn a_refused_getenforce_is_blocked_by_privilege() {
    assert_enforcement_mode_unchecked(
        MockExecutor::new()
            .with_directory("/sys/fs/selinux")
            .with_command("getenforce", &[], exits_one("Permission denied")),
        UncheckedBlocker::Privilege,
        "Permission denied",
    )
    .await;
}

// assertions-in-helper: `assert_enforcement_mode_unchecked` holds them.
#[tokio::test]
async fn a_missing_aa_status_leaves_the_mode_unchecked() {
    assert_enforcement_mode_unchecked(
        MockExecutor::new()
            .with_directory("/sys/kernel/security/apparmor")
            .with_command_spawn_failure("aa-status"),
        UncheckedBlocker::Environment,
        "No such file or directory",
    )
    .await;
}

/// aa-status(8): Exit code 2 says that AppArmor is enabled and no policy is
/// loaded. That once read as a probe that failed, so the High finding for it
/// never reached a real host.
#[tokio::test]
async fn aa_status_exit_2_is_the_no_profiles_finding_and_not_a_failed_probe() {
    let result = scan_mac(apparmor_no_profiles_executor()).await;

    let ids: Vec<&str> = result
        .scan_findings
        .iter()
        .map(|finding| finding.finding_id.as_str())
        .collect();
    assert_eq!(ids, ["apparmor-no-profiles"]);
    assert!(
        result.scan_unchecked.is_empty(),
        "{:?}",
        result.scan_unchecked
    );

    let ctx = Context::with_executor(Arc::new(apparmor_no_profiles_executor()));
    let report = MacHardeningPlugin::new()
        .validate(&ctx, &PluginConfig::default())
        .await
        .unwrap();
    assert!(
        report.validation_report_is_valid,
        "{:?}",
        report.validation_report_issues
    );
}

// assertions-in-helper: `assert_enforcement_mode_unchecked` holds them.
#[tokio::test]
async fn an_unrecognised_aa_status_failure_leaves_the_mode_unchecked() {
    assert_enforcement_mode_unchecked(
        MockExecutor::new()
            .with_directory("/sys/kernel/security/apparmor")
            .with_command(
                "aa-status",
                &["--verbose"],
                exits_one("apparmor filesystem is not mounted."),
            ),
        UncheckedBlocker::Unknown,
        "aa-status exited 1: apparmor filesystem is not mounted.",
    )
    .await;
}

/// The enforcement entry is reported whether or not the operator has excused
/// the missing MAC system, and that is deliberate.
///
/// An applied exception makes `has_live_finding` treat `no-mac-system` as a
/// documented deviation rather than a failure, so on an excused host the
/// controls it maps to go back to Pass. The enforcement controls must not
/// follow them there. An exception excuses a violation; it does not manufacture
/// evidence that the mode is enforcing, and on a host with no MAC system that
/// evidence still cannot exist.
///
/// The visible consequence is that an excused host reports CIS 1.6.1.1 as Pass
/// and 1.6.1.4 as manual review at the same time. Those are different
/// questions: one asks whether a MAC system is installed, which the exception
/// answers, and the other asks what mode it is in, which nothing can.
#[tokio::test]
async fn mac_enforcement_stays_unchecked_even_when_absence_is_excepted() {
    let ctx = Context::with_executor(Arc::new(no_mac_executor()));
    let plugin = MacHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "mac-present".to_string(),
        PolicyException {
            value: "absent".to_string(),
            allowed: true,
            reason: "confinement is enforced by the hypervisor layer instead".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );

    let result = plugin.scan(&ctx, &config).await.unwrap();

    let finding = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "no-mac-system")
        .expect("the finding is still raised, and carries the exception");
    assert!(
        finding.is_policy_excepted(),
        "the fixture must actually apply the exception, or this test is about \
         the unexcused case that the neighbouring test already covers"
    );

    assert!(
        result
            .scan_unchecked
            .iter()
            .any(|u| u.unchecked_check_id == "mac-enforcement-mode"),
        "an excused absence is still an absence: the mode remains unevaluable, \
         so the enforcement controls must not return to passing on it"
    );
}

#[tokio::test]
async fn mac_validate_raises_an_issue_when_detection_failed() {
    let ctx = Context::with_executor(Arc::new(undetectable_mac_executor()));
    let plugin = MacHardeningPlugin::new();

    let report = plugin
        .validate(&ctx, &PluginConfig::default())
        .await
        .unwrap();

    assert!(
        !report.validation_report_is_valid,
        "a dry run that could not detect the MAC system is not valid"
    );
    let issue = report
        .validation_report_issues
        .first()
        .expect("the failure must be raised as an issue");
    assert_eq!(issue.validation_issue_severity, Severity::High);
}

/// A subsystem-level exception, keyed the way this plugin already keys
/// `selinux-enforcing` and `apparmor-enforce`.
fn mac_exception_config(key: &str) -> PluginConfig {
    let mut config = PluginConfig::default();
    config.exceptions.insert(
        key.to_string(),
        PolicyException {
            value: "none".to_string(),
            allowed: true,
            reason: "container host, MAC enforced by the hypervisor, JIRA-9107".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );
    config
}

/// The plugin keys an exception for SELinux not enforcing and for AppArmor not
/// enforcing, and had none for the case where neither is installed, so a host
/// an operator had approved to run without a MAC system still failed every
/// control the finding maps to.
#[tokio::test]
async fn scan_honours_an_exception_for_a_host_with_no_mac_system() {
    let ctx = Context::with_executor(Arc::new(no_mac_executor()));
    let plugin = MacHardeningPlugin::new();

    // Positive control: the finding exists and is live when nothing excuses it.
    let plain = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();
    let plain_finding = plain
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "no-mac-system")
        .expect("a host with no MAC system raises the finding at all");
    assert!(
        !plain_finding.is_policy_excepted(),
        "with nothing declared the finding must stay a live violation"
    );

    let excepted = plugin
        .scan(&ctx, &mac_exception_config("mac-present"))
        .await
        .unwrap();
    let finding = excepted
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "no-mac-system")
        .expect("an approved deviation is still reported, annotated rather than dropped");

    assert!(
        finding.is_policy_excepted(),
        "the declared exception must reach the finding, or report fails the control"
    );
}

/// Every finding this plugin reports must name the key that silences it, and
/// a MAC finding names a state (`selinux-not-enforcing`) while its exception
/// is keyed on the goal (`selinux-enforcing`), so the two are unrelated strings.
///
/// The loop is the point: asserting one finding would leave every other
/// directive in this plugin free to advertise a key that does nothing. The
/// emptiness check is the control, because a fixture reporting nothing would
/// satisfy a loop that never runs.
#[tokio::test]
async fn every_mac_finding_names_the_exception_key_that_silences_it() {
    let scan = async |config: &PluginConfig| {
        MacHardeningPlugin::new()
            .scan(
                &Context::with_executor(Arc::new(selinux_permissive_executor())),
                config,
            )
            .await
            .expect("mac scan should not error")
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
        sampled.iter().any(|key| key == "selinux-enforcing"),
        "the SELinux mode finding is keyed on selinux-enforcing",
    );

    for finding in &scan(&config).await.scan_findings {
        assert!(
            finding.is_policy_excepted(),
            "{} was not annotated by an exception written under the key it named",
            finding.finding_id,
        );
    }
}

/// `getenforce`, `aa-status` and /sys/fs say what the kernel enforces now, so a
/// finding raised from them claims no more than that. The one finding about the
/// next boot is `selinux-config-not-enforcing`, covered below. The plugin reads
/// both states, so a clean scan is labelled with both.
#[tokio::test]
async fn every_mac_finding_from_a_live_probe_is_about_the_running_state() {
    let plugin = MacHardeningPlugin::new();
    for executor in [
        selinux_permissive_executor(),
        apparmor_complain_executor(),
        apparmor_no_profiles_executor(),
        no_mac_executor(),
    ] {
        let ctx = Context::with_executor(Arc::new(executor));
        let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();
        assert!(!result.scan_findings.is_empty(), "each fixture is insecure");
        for finding in &result.scan_findings {
            assert_eq!(
                finding.finding_state_source,
                StateSource::Running,
                "{}",
                finding.finding_id
            );
        }
    }
    assert_eq!(plugin.metadata().plugin_reads, StateSource::Both);
}

/// Scans `executor` with nothing excused.
async fn scan_mac(executor: MockExecutor) -> ScanResult {
    MacHardeningPlugin::new()
        .scan(
            &Context::with_executor(Arc::new(executor)),
            &PluginConfig::default(),
        )
        .await
        .expect("mac scan should not error")
}

#[tokio::test]
async fn an_enforcing_host_that_boots_enforcing_is_clean() {
    let result = scan_mac(selinux_enforcing_executor()).await;

    assert!(
        result.scan_findings.is_empty(),
        "{:?}",
        result.scan_findings
    );
    assert!(
        result.scan_unchecked.is_empty(),
        "both modes were read, so nothing is left unchecked: {:?}",
        result.scan_unchecked
    );
}

/// `setenforce 1` on a host whose file says permissive holds until the next
/// reboot, and the scan used to read only the half that looked right (#240).
#[tokio::test]
async fn an_enforcing_host_that_boots_into_another_mode_is_a_finding() {
    for saved in ["permissive", "disabled"] {
        let executor =
            selinux_enforcing_executor().with_file(SELINUX_CONFIG, &format!("SELINUX={saved}\n"));
        let result = scan_mac(executor).await;

        assert_eq!(result.scan_findings.len(), 1, "saved mode {saved}");
        let finding = &result.scan_findings[0];
        assert_eq!(finding.finding_id, "selinux-config-not-enforcing");
        assert_eq!(finding.finding_current_value, saved);
        assert_eq!(finding.finding_severity, Severity::High);
        assert_eq!(finding.finding_state_source, StateSource::Saved);
        assert_eq!(
            finding.finding_exception_key.as_deref(),
            Some("selinux-enforcing")
        );
        assert_eq!(
            finding.finding_remediation_steps,
            ["Edit /etc/selinux/config and set SELINUX=enforcing"]
        );
        assert!(
            finding.finding_compliance.iter().any(|m| {
                m.compliance_framework == ComplianceFramework::CIS
                    && m.compliance_control_id == "1.6.1.4"
            }),
            "the finding must fail the enforcement control"
        );
        assert!(result.scan_unchecked.is_empty());
    }
}

#[tokio::test]
async fn an_exception_for_the_mode_covers_the_saved_mode_too() {
    let executor = selinux_enforcing_executor().with_file(SELINUX_CONFIG, "SELINUX=permissive\n");
    let result = MacHardeningPlugin::new()
        .scan(
            &Context::with_executor(Arc::new(executor)),
            &mac_exception_config("selinux-enforcing"),
        )
        .await
        .unwrap();

    assert_eq!(result.scan_findings.len(), 1);
    assert!(result.scan_findings[0].is_policy_excepted());
}

#[tokio::test]
async fn a_permissive_host_that_boots_enforcing_needs_only_setenforce() {
    let executor = selinux_permissive_executor().with_file(SELINUX_CONFIG, "SELINUX=enforcing\n");
    let result = scan_mac(executor).await;

    assert_eq!(result.scan_findings.len(), 1, "one deviation, one finding");
    let finding = &result.scan_findings[0];
    assert_eq!(finding.finding_id, "selinux-not-enforcing");
    let steps = &finding.finding_remediation_steps;
    assert_eq!(steps.len(), 1, "{steps:?}");
    assert!(steps[0].starts_with("Run: setenforce 1"), "{steps:?}");
}

/// A running mode that is right says nothing about the next boot, so a saved
/// mode nobody could learn is a gap in the evidence and not a pass.
#[tokio::test]
async fn a_saved_mode_that_could_not_be_learned_is_unchecked() {
    let cases = [
        (
            "unreadable",
            selinux_enforcing_executor().with_read_permission_denied(SELINUX_CONFIG),
            UncheckedBlocker::Privilege,
            "could not determine the mode SELinux boots into",
        ),
        (
            "only a commented directive",
            selinux_enforcing_executor().with_file(SELINUX_CONFIG, "#SELINUX=enforcing\n"),
            UncheckedBlocker::Unknown,
            "no SELINUX= line in /etc/selinux/config names a mode",
        ),
        (
            "a directive with no value",
            selinux_enforcing_executor().with_file(SELINUX_CONFIG, "SELINUX=\n"),
            UncheckedBlocker::Unknown,
            "no SELINUX= line in /etc/selinux/config names a mode",
        ),
        (
            "an indented directive, which libselinux skips at boot",
            selinux_enforcing_executor().with_file(SELINUX_CONFIG, " SELINUX=enforcing\n"),
            UncheckedBlocker::Unknown,
            "the line must not be indented",
        ),
        (
            "missing",
            selinux_enforcing_executor().without_file(SELINUX_CONFIG),
            UncheckedBlocker::Environment,
            "/etc/selinux/config does not exist",
        ),
    ];

    for (case, executor, blocker, reason) in cases {
        let result = scan_mac(executor).await;

        assert!(
            result.scan_findings.is_empty(),
            "{case}: {:?}",
            result.scan_findings
        );
        assert_eq!(result.scan_unchecked.len(), 1, "{case}");
        let entry = &result.scan_unchecked[0];
        assert_eq!(
            entry.unchecked_check_id, "selinux-config-not-enforcing",
            "{case}"
        );
        assert_eq!(entry.unchecked_blocker, blocker, "{case}");
        assert!(
            entry.unchecked_reason.contains(reason),
            "{case}: {}",
            entry.unchecked_reason
        );
        assert!(
            entry.unchecked_compliance.iter().any(|m| {
                m.compliance_framework == ComplianceFramework::CIS
                    && m.compliance_control_id == "1.6.1.4"
            }),
            "{case}: the entry must carry the control it leaves open"
        );
    }
}
