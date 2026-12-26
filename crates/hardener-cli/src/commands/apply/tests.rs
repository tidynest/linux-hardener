#![cfg(test)]
//
// The module declaration that pulls this file in is already gated, so this
// inner attribute changes nothing about what is compiled. It is here so the
// file says what it is on its own terms: several validators decide test
// context by looking for `cfg(test)` in the file they are reading, and a test
// module that moved out of its source file would otherwise be judged as
// production code by every one of them.

//! Unit tests for [`apply`](super).
//!
//! Split out of `commands/apply.rs`. This file sits in the `apply/` directory beside
//! it, which the 2018 path rules allow with no `mod.rs` and no `#[path]`,
//! so `super` still resolves to `crate::commands::apply` and every import carried
//! across unchanged, private items included.

use super::*;
use hardener_common::executor::{CommandOutput, MockExecutor};
// Only the severity-rule tests need this now: the production code stopped
// matching on Severity when the rule moved onto ValidationReport.
use hardener_common::types::Severity;
use hardener_types::StateSource;

/// The gate must ask the executor, not the local process: a non-root
/// test process talking to an executor that reports uid 1000 and denies
/// passwordless sudo must bail with the privilege message, and that
/// message must cover the remote (--ssh) case explicitly.
#[tokio::test]
async fn run_bails_with_privilege_message_when_executor_lacks_privilege() {
    let fail = CommandOutput {
        stdout: String::new(),
        stderr: String::new(),
        exit_code: 1,
    };
    let executor = Arc::new(
        MockExecutor::new()
            .with_command(
                "id",
                &["-u"],
                CommandOutput {
                    stdout: "1000\n".into(),
                    stderr: String::new(),
                    exit_code: 0,
                },
            )
            .with_command("sudo", &["-n", "true"], fail),
    );

    // `None` for the logger, and it is a parameter at all so that this line
    // has to say so. It used to be resolved inside `run`, which answers with
    // this host's own audit trail: the refusal below happens before anything is
    // filed, so nothing leaked here, but nothing about the call said that.
    let err = run(
        &[],
        true,
        false,
        OutputFormat::Json,
        true,
        None,
        executor,
        None,
        None,
        None,
    )
    .await
    .expect_err("non-privileged executor must not be allowed to apply");

    let message = err.to_string();
    assert!(
        message.contains("Root privileges required to apply hardening changes"),
        "unexpected message: {message}"
    );
    assert!(
        message.contains("--ssh"),
        "message should mention the remote case: {message}"
    );
}

fn report_with(severity: Severity) -> ValidationReport {
    ValidationReport {
        validation_report_plugin_id: PluginId::new("ssh-hardening"),
        validation_report_is_valid: false,
        validation_report_issues: vec![hardener_core::ValidationIssue {
            validation_issue_severity: severity,
            validation_issue_message: "Failed to read /etc/ssh/sshd_config".to_string(),
            validation_issue_config_key: None,
        }],
        validation_report_estimated_changes: vec![],
        validation_report_compliant_count: 0,
        validation_report_exceptions: vec![],
    }
}

/// `--dry-run` on an unreadable config produced "0 change(s) to apply"
/// and exit 0, which an operator reads as "this host needs nothing".
/// A serious validation issue has to reach the exit code.
#[test]
fn a_serious_validation_issue_fails_the_dry_run() {
    assert!(report_with(Severity::Critical).has_blocking_issue());
    assert!(report_with(Severity::High).has_blocking_issue());
}

/// Advisory severities must not flip the exit code, or the signal becomes
/// noise and operators learn to ignore it.
#[test]
fn an_advisory_validation_issue_does_not_fail_the_dry_run() {
    assert!(!report_with(Severity::Medium).has_blocking_issue());
    assert!(!report_with(Severity::Low).has_blocking_issue());
    assert!(!report_with(Severity::Info).has_blocking_issue());

    let clean = ValidationReport {
        validation_report_issues: vec![],
        validation_report_is_valid: true,
        ..report_with(Severity::High)
    };
    assert!(!clean.has_blocking_issue());
}

#[tokio::test]
async fn apply_host_dry_run_validates_without_mutation() {
    let executor = Arc::new(MockExecutor::new());
    let cfg = HardenerConfig::default();
    let registry = create_plugin_registry();
    let ids: Vec<_> = registry
        .list()
        .unwrap()
        .into_iter()
        .map(|m| m.plugin_id)
        .collect();

    let result = apply_host(
        executor,
        &ids,
        true,
        &cfg,
        None,
        None,
        &OutputFormat::Json,
        true,
    )
    .await;

    assert!(
        result.results.is_empty(),
        "dry-run must not produce apply results"
    );
    // Some plugins may error against a bare MockExecutor (missing files/commands);
    // assert we got at least one validation report and zero apply results.
    assert!(
        !result.validation_reports.is_empty(),
        "dry-run should validate at least one plugin (some plugins error on a bare MockExecutor)"
    );
}

/// `apply` carried its own narrower copy of the enablement rule, reading
/// only `[global] disabled_plugins`. A host whose config turned ssh off in
/// its own section was hardened anyway, and `scan` on that same host had
/// already stopped showing it.
///
/// Neither outcome of running the plugin can pass here: a plugin that
/// validates contributes a report, and one that errors against the bare
/// MockExecutor sets `had_failure`. Only skipping it produces both.
#[tokio::test]
async fn a_section_disabled_plugin_is_skipped_by_apply() {
    let mut config = HardenerConfig::default();
    config.ssh.enabled = Some(false);

    let result = apply_host(
        Arc::new(MockExecutor::new()),
        &[PluginId::new("ssh-hardening")],
        true,
        &config,
        None,
        None,
        &OutputFormat::Json,
        true,
    )
    .await;

    assert!(
        result.validation_reports.is_empty(),
        "a plugin its own section disables must never be validated"
    );
    assert!(
        !result.had_failure,
        "skipping a disabled plugin is not a failure"
    );
    // Named, not merely absent: `run` refuses to exit 0 when this accounts
    // for every plugin the operator selected.
    assert_eq!(result.skipped, vec![PluginId::new("ssh-hardening")]);
    assert!(result.errored.is_empty(), "a skipped plugin did not error");
    assert!(result.audit.is_none(), "no logger was passed in");
}

/// The `[global] enabled_plugins` allow-list is the other half of the same
/// divergence: `scan` narrowed its selection by it while `apply` ignored it
/// entirely, so the two commands disagreed about which plugins the config
/// selects.
#[tokio::test]
async fn a_global_allow_list_narrows_apply_too() {
    let mut config = HardenerConfig::default();
    config.global.enabled_plugins = vec!["kernel-hardening".to_string()];

    let result = apply_host(
        Arc::new(MockExecutor::new()),
        &[PluginId::new("ssh-hardening")],
        true,
        &config,
        None,
        None,
        &OutputFormat::Json,
        true,
    )
    .await;

    assert!(
        result.validation_reports.is_empty(),
        "a plugin absent from a non-empty allow-list must never be validated"
    );
    assert!(!result.had_failure);
}

/// A plugin that fails is exactly the run an auditor goes looking for, and it
/// used to leave nothing behind: a result with `apply_success: false` was
/// handed to a writer that refuses failures and the refusal was discarded,
/// while a plugin whose `apply()` returned `Err` never reached the logging
/// loop at all.
///
/// Both plugins fail here, since a bare `MockExecutor` has none of the files
/// they read. Which of the two shapes each takes does not matter to the
/// assertion: one entry per plugin that ran, either way.
#[tokio::test]
async fn every_plugin_that_ran_leaves_an_apply_entry_whether_or_not_it_succeeded() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("audit.log");
    let path_str = path.to_str().expect("utf-8 path");
    let logger = AuditLogger::new(path_str).await.expect("logger");
    let pool = hardener_state::init_db(Some(&dir.path().join("checkpoints.db")))
        .await
        .expect("database");
    let signer = hardener_state::CheckpointSigner::new_with_path(&dir.path().join("signing.key"))
        .expect("signer");
    let manager = CheckpointManager::new_with_signer(pool, signer).expect("manager");

    let ids = vec![
        PluginId::new("ssh-hardening"),
        PluginId::new("kernel-hardening"),
    ];
    let result = apply_host(
        Arc::new(MockExecutor::new()),
        &ids,
        false,
        &HardenerConfig::default(),
        Some(manager),
        Some(logger),
        &OutputFormat::Json,
        true,
    )
    .await;
    assert!(
        result.had_failure,
        "a bare MockExecutor must fail at least one plugin, or this proves nothing"
    );
    // Every plugin that ran is accounted for once: a result, or an error
    // before one. The login check reads `errored` to see a plugin that broke
    // before it could say what it changed.
    assert_eq!(
        result.outcomes().count(),
        ids.len(),
        "results: {:?}, errored: {:?}, refused: {:?}",
        result
            .results
            .iter()
            .map(|(m, _)| &m.plugin_id)
            .collect::<Vec<_>>(),
        result.errored,
        result.refused
    );
    assert!(
        result.audit.is_some(),
        "the logger passed in must come back for the login check to use"
    );

    let entries = AuditLogger::query(
        path_str,
        hardener_state::audit::QueryFilter::new().with_action_type(ActionType::Apply),
    )
    .await
    .expect("query");
    assert_eq!(
        entries.len(),
        ids.len(),
        "one apply entry per plugin that ran, got: {entries:?}"
    );
    assert!(
        entries
            .iter()
            .any(|e| e.entry_result == hardener_state::ActionResult::Failure
                && e.entry_details.contains_key("error")),
        "the failure must be recorded with its reason, got: {entries:?}"
    );
    assert!(
        AuditLogger::verify_integrity(path_str)
            .await
            .expect("verify"),
        "the trail must still verify after a failed apply"
    );
}

/// Without a checkpoint manager no plugin that would change the host may run,
/// whoever calls this: The command, the fleet apply and the desktop, which
/// starts one of the two. The dry run beside it is the control.
///
/// The desktop reads the JSON and drops stderr, so the refusal has to be in the
/// document: A plugin missing from it showed as a clean apply.
///
/// Nothing changed, so the ssh plugin among them calls for no login check. That
/// check warned that the apply had changed SSH, under a refusal saying it had not.
#[tokio::test]
async fn an_apply_without_a_checkpoint_manager_is_refused_and_a_dry_run_is_not() {
    let ids = vec![
        PluginId::new("ssh-hardening"),
        PluginId::new("kernel-hardening"),
    ];
    for dry_run in [false, true] {
        let host = MockExecutor::new().with_file("/etc/ssh/sshd_config", "PermitRootLogin yes\n");
        let result = apply_host(
            Arc::new(host.clone()),
            &ids,
            dry_run,
            &HardenerConfig::default(),
            None,
            None,
            &OutputFormat::Json,
            true,
        )
        .await;

        assert!(host.log().files_written.is_empty(), "dry run: {dry_run}");
        assert!(result.results.is_empty(), "dry run: {dry_run}");
        if dry_run {
            assert!(result.refused.is_empty(), "{:?}", result.refused);
            assert_eq!(result.validation_reports.len(), ids.len());
        } else {
            assert!(result.had_failure);
            assert_eq!(result.refused.len(), ids.len(), "{:?}", result.errored);
            assert!(!needs_after_check(&result));
            let json = serde_json::to_string(&result.outcomes().collect::<Vec<_>>())
                .expect("serialise as `apply_results` does");
            let shown: Vec<(PluginMetadata, ApplyResult)> =
                serde_json::from_str(&json).expect("parse as the desktop does");
            assert_eq!(shown.len(), ids.len(), "{json}");
            for ((metadata, refused), id) in shown.iter().zip(&ids) {
                assert_eq!(&metadata.plugin_id, id);
                assert_eq!(&refused.apply_plugin_id, id);
                assert!(!refused.apply_success);
                assert!(
                    refused
                        .failure_reason()
                        .is_some_and(|reason| reason.contains("Apply refused")),
                    "{refused:?}"
                );
            }
        }
    }
}

/// `apply` refused at the privilege gate used to file nothing, while `batch
/// apply --execute` recorded the same refusal (#212). A bare `MockExecutor`
/// answers neither probe, so the gate refuses before any plugin is chosen.
///
/// The dry run beside it is the control that must stay green: it never
/// reaches the gate, so it files nothing whatever the gate does.
#[tokio::test]
async fn an_apply_refused_at_the_privilege_gate_is_recorded_and_a_dry_run_is_not() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("audit.log");
    let path_str = path.to_str().expect("utf-8 path");
    let executor = Arc::new(MockExecutor::new());

    // Naming no plugin and not `--all` stops a dry run at the next check,
    // before anything could be validated or filed.
    let logger = AuditLogger::new(path_str).await.expect("logger");
    run(
        &[],
        false,
        true,
        OutputFormat::Json,
        true,
        None,
        executor.clone(),
        Some(logger),
        None,
        None,
    )
    .await
    .expect_err("no plugin was named");
    let all = hardener_state::audit::QueryFilter::new;
    assert!(
        AuditLogger::query(path_str, all())
            .await
            .expect("query")
            .is_empty(),
        "a dry run never reaches the gate"
    );

    let logger = AuditLogger::new(path_str).await.expect("logger");
    run(
        &[],
        true,
        false,
        OutputFormat::Json,
        true,
        None,
        executor.clone(),
        Some(logger),
        None,
        None,
    )
    .await
    .expect_err("an unprivileged session must be refused");

    let entries = AuditLogger::query(path_str, all()).await.expect("query");
    assert_eq!(entries.len(), 1, "exactly one entry, got: {entries:?}");
    assert_eq!(entries[0].entry_action_type, ActionType::Apply);
    assert_eq!(
        entries[0].entry_result,
        hardener_state::ActionResult::Failure
    );
    assert_eq!(
        entries[0].entry_target,
        format!("apply @ {}", executor.description())
    );
    assert!(
        entries[0].entry_details["error"].starts_with("not privileged on "),
        "got: {entries:?}"
    );
}

// -----------------------------------------------------------------------------
// The fresh login check (#238)
// -----------------------------------------------------------------------------

use super::login::{needs_after_check, touches_remote_access};
use hardener_core::{Change, ChangeType};
use hardener_types::LoginCheck;

/// One plugin's result, with `changed` changes applied.
pub(crate) fn ran(id: &str, success: bool, changed: usize) -> (PluginMetadata, ApplyResult) {
    let plugin_id = PluginId::new(id);
    let change = Change {
        change_description: "set".to_string(),
        change_type: ChangeType::ConfigFile,
        change_success: true,
        change_error: None,
    };
    let metadata = PluginMetadata {
        plugin_category: hardener_types::FindingCategory::Network,
        plugin_description: String::new(),
        plugin_id: plugin_id.clone(),
        plugin_name: id.to_string(),
        plugin_version: "0.0.0".to_string(),
        plugin_reads: StateSource::Unknown,
    };
    let result = ApplyResult {
        apply_plugin_id: plugin_id,
        apply_success: success,
        apply_changes: vec![change; changed],
        apply_checkpoint_id: None,
        apply_error: None,
    };
    (metadata, result)
}

pub(crate) fn host_result(
    results: Vec<(PluginMetadata, ApplyResult)>,
    errored: Vec<(PluginMetadata, ApplyResult)>,
) -> ApplyHostResult {
    ApplyHostResult {
        results,
        validation_reports: vec![],
        had_failure: !errored.is_empty(),
        skipped: vec![],
        errored,
        refused: vec![],
        audit: None,
    }
}

#[test]
fn a_disabled_ssh_plugin_takes_no_baseline() {
    let mut config = HardenerConfig::default();
    config.ssh.enabled = Some(false);
    assert!(!touches_remote_access(
        &[PluginId::new("ssh-hardening")],
        &config
    ));
    assert!(touches_remote_access(
        &[PluginId::new("firewall-hardening")],
        &config
    ));
    assert!(!touches_remote_access(
        &[PluginId::new("kernel-hardening")],
        &HardenerConfig::default()
    ));
}

#[test]
fn an_ssh_plugin_that_errored_still_gets_the_after_check() {
    let result = host_result(vec![], vec![ran("ssh-hardening", false, 0)]);
    assert!(needs_after_check(&result));
}

#[test]
fn an_ssh_plugin_that_changed_nothing_needs_no_after_check() {
    let result = host_result(vec![ran("ssh-hardening", true, 0)], vec![]);
    assert!(!needs_after_check(&result));
}

#[test]
fn a_firewall_apply_that_failed_part_way_gets_the_after_check() {
    let result = host_result(vec![ran("firewall-hardening", false, 0)], vec![]);
    assert!(needs_after_check(&result));
}

#[test]
fn only_the_remote_access_plugins_call_for_the_after_check() {
    let result = host_result(
        vec![ran("kernel-hardening", true, 3)],
        vec![ran("audit-hardening", false, 0)],
    );
    assert!(!needs_after_check(&result));
    let result = host_result(vec![ran("ssh-hardening", true, 1)], vec![]);
    assert!(needs_after_check(&result));
}

#[test]
fn only_a_verdict_reaches_the_audit_trail() {
    use super::login::audit_outcome;
    assert_eq!(audit_outcome(&LoginCheck::Verified), Some(Ok(())));
    assert_eq!(
        audit_outcome(&LoginCheck::Failed {
            reason: "refused".into()
        }),
        Some(Err("refused".to_string()))
    );
    for warning in [
        LoginCheck::KeyStepOnly,
        LoginCheck::NotVerifiedLocal,
        LoginCheck::NotVerified {
            reason: "unknown".into(),
        },
    ] {
        assert_eq!(audit_outcome(&warning), None, "{warning:?}");
    }
}

#[test]
fn a_reason_ending_in_a_full_stop_does_not_print_two() {
    use super::login::sentence;
    assert_eq!(
        sentence("root@h: Permission denied (publickey)."),
        "root@h: Permission denied (publickey)"
    );
    assert_eq!(sentence("no answer within 60 s"), "no answer within 60 s");
}

#[test]
fn a_baseline_that_did_not_work_is_said_before_the_apply() {
    use super::login::{Baseline, baseline_warning};
    let target = hardener_core::SshConfig {
        host: "web-01".to_string(),
        user: Some("root".to_string()),
        ..SshConfig::default()
    };
    let refused = Baseline {
        target: &target,
        before: LoginCheck::Failed {
            reason: "ssh: connect to host web-01 port 22: Connection refused".to_string(),
        },
    };
    let warning = baseline_warning(&refused).expect("a refused baseline warns");
    assert!(
        warning.contains("root@web-01 does not work before the apply"),
        "{warning}"
    );
    assert!(
        warning.contains("Connection refused. The check after"),
        "{warning}"
    );

    for quiet in [LoginCheck::Verified, LoginCheck::KeyStepOnly] {
        let baseline = Baseline {
            target: &target,
            before: quiet.clone(),
        };
        assert_eq!(baseline_warning(&baseline), None, "{quiet:?}");
    }
}

// -----------------------------------------------------------------------------
// The timed rollback (#239)
// -----------------------------------------------------------------------------

/// Over `--ssh` the checkpoint stays on this machine, so a timer on the remote
/// host would have nothing to restore. The apply is refused before a plugin
/// is chosen: the mock answers the privilege probe and nothing else, so any
/// further step would fail on an unregistered command instead.
#[tokio::test]
async fn confirm_within_over_ssh_is_refused_before_anything_is_applied() {
    let executor = Arc::new(MockExecutor::new().with_command(
        "id",
        &["-u"],
        CommandOutput {
            stdout: "0\n".into(),
            stderr: String::new(),
            exit_code: 0,
        },
    ));
    let target = SshConfig {
        host: "web-01".to_string(),
        ..SshConfig::default()
    };

    let err = run(
        &["ssh".to_string()],
        false,
        false,
        OutputFormat::Json,
        true,
        None,
        executor.clone(),
        None,
        Some(target),
        Some(TimedRollback {
            window: std::time::Duration::from_secs(300),
            process_is_root: true,
        }),
    )
    .await
    .expect_err("a timed rollback cannot be armed over --ssh");

    assert!(
        err.to_string().contains("does not work over --ssh"),
        "got: {err}"
    );
    assert!(
        executor.log().files_written.is_empty(),
        "nothing may be written before the refusal"
    );
}
