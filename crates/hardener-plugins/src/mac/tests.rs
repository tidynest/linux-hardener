#![cfg(test)]
//
// The module declaration that pulls this file in is already gated, so this
// inner attribute changes nothing about what is compiled. It is here so the
// file says what it is on its own terms: several validators decide test
// context by looking for `cfg(test)` in the file they are reading, and a test
// module that moved out of its source file would otherwise be judged as
// production code by every one of them.

//! Unit tests for [`mac`].
//!
//! Split out of `mac.rs`. This file sits in the `mac/` directory
//! beside it, so `super` still resolves to `crate::mac` and every
//! import carried across unchanged, private items included.

use super::*;
use hardener_common::executor::{CommandOutput, MockExecutor};
use std::sync::Arc;

/// The arguments one command was called with, or `None` if it never ran.
fn call_args(executor: &MockExecutor, program: &str) -> Option<Vec<String>> {
    executor
        .log()
        .commands_executed
        .iter()
        .find(|(command, _)| command == program)
        .map(|(_, args)| args.clone())
}

/// A mock where `setenforce` exists and succeeds, so a test that expects it
/// not to run fails on the decision rather than on a missing command.
fn setenforce_available() -> MockExecutor {
    MockExecutor::new().with_command_program(
        "setenforce",
        CommandOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        },
    )
}

#[tokio::test]
async fn the_restored_mode_is_read_from_the_target_not_the_controller() {
    // Every other file operation in rollback goes through the executor, so
    // against a remote host this one read the controller's own
    // /etc/selinux/config and restored the wrong mode on the target.
    let executor =
        Arc::new(setenforce_available().with_file("/etc/selinux/config", "SELINUX=permissive\n"));
    let ctx = Context::with_executor(executor.clone());

    MacHardeningPlugin::new()
        .reload_mac_system(&ctx)
        .await
        .expect("the leg this fixture leaves working did not fail");

    assert_eq!(
        call_args(&executor, "setenforce").as_deref(),
        Some(["0".to_string()].as_slice()),
        "the target's config says permissive, so the target must be set permissive; \
         commands: {:?}",
        executor.log().commands_executed
    );
}

#[tokio::test]
async fn an_enforcing_config_on_the_target_restores_enforcing() {
    // The other direction, so the test above cannot pass by the mode being
    // hardcoded to the value it happens to expect.
    let executor =
        Arc::new(setenforce_available().with_file("/etc/selinux/config", "SELINUX=enforcing\n"));
    let ctx = Context::with_executor(executor.clone());

    MacHardeningPlugin::new()
        .reload_mac_system(&ctx)
        .await
        .expect("the leg this fixture leaves working did not fail");

    assert_eq!(
        call_args(&executor, "setenforce").as_deref(),
        Some(["1".to_string()].as_slice()),
    );
}

#[tokio::test]
async fn a_config_that_cannot_be_read_is_not_guessed_at() {
    // The read used .ok().unwrap_or("1"), so a file that exists and cannot
    // be read produced the same answer as one that says enforcing. A
    // rollback exists to restore a recorded state, and enforcing a mode
    // nobody read is not restoring it.
    let executor = Arc::new(
        setenforce_available()
            .with_file("/etc/selinux/config", "SELINUX=permissive\n")
            .with_read_permission_denied("/etc/selinux/config"),
    );
    let ctx = Context::with_executor(executor.clone());

    MacHardeningPlugin::new()
        .reload_mac_system(&ctx)
        .await
        .expect("the leg this fixture leaves working did not fail");

    assert!(
        call_args(&executor, "setenforce").is_none(),
        "a mode that could not be read must not be invented; commands: {:?}",
        executor.log().commands_executed
    );
}

#[tokio::test]
async fn a_host_with_no_selinux_config_reloads_apparmor() {
    // What an AppArmor host looks like. This used to work by accident:
    // setenforce was called with a guessed mode and the call failed because
    // the command is absent, which is what led to the AppArmor branch.
    let executor = Arc::new(MockExecutor::new().with_command_program(
        "systemctl",
        CommandOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        },
    ));
    let ctx = Context::with_executor(executor.clone());

    MacHardeningPlugin::new()
        .reload_mac_system(&ctx)
        .await
        .expect("the leg this fixture leaves working did not fail");

    assert!(
        call_args(&executor, "setenforce").is_none(),
        "no SELinux configuration means it is not an SELinux host; commands: {:?}",
        executor.log().commands_executed
    );
    assert_eq!(
        call_args(&executor, "systemctl").as_deref(),
        Some(["reload".to_string(), "apparmor".to_string()].as_slice()),
        "the AppArmor reload must still happen"
    );
}

#[test]
fn the_mode_parse_skips_comments_and_takes_the_first_directive() {
    // Pins the parse contract rather than the fix: The first SELINUX= line that
    // names a mode wins, and a commented one sets nothing.
    let argument = |content| selinux_config_mode(content).map(setenforce_argument);
    assert_eq!(
        argument("# SELINUX=disabled\nSELINUX=enforcing\nSELINUX=permissive\n"),
        Some("1")
    );
    assert_eq!(argument("#SELINUX=enforcing\n"), None);
    assert_eq!(argument("SELINUX=permissive  \n"), Some("0"));
    // libselinux compares the raw line, so an indented directive sets nothing.
    assert_eq!(argument("  SELINUX=enforcing\n"), None);
    assert_eq!(
        argument("\tSELINUX=enforcing\nSELINUX=permissive\n"),
        Some("0")
    );
    // Its releases differ on a space before the value, so the line leaves the
    // mode unknown instead of handing over to the next one.
    assert_eq!(argument("SELINUX= permissive\nSELINUX=enforcing\n"), None);
    // Not enforcing, and setenforce cannot disable SELinux at runtime.
    assert_eq!(argument("SELINUX=disabled\n"), Some("0"));
    assert_eq!(argument("SELINUXTYPE=targeted\n"), None);
    // The mode is the first word of the value, and an empty value names none.
    assert_eq!(
        selinux_config_mode("SELINUX=enforcing # note\n"),
        Some("enforcing")
    );
    assert_eq!(selinux_config_mode("SELINUX=\n"), None);
    assert_eq!(selinux_config_mode("SELINUX=   \n"), None);
    assert_eq!(
        selinux_config_mode("SELINUX=\nSELINUX=permissive\n"),
        Some("permissive")
    );
}

#[tokio::test]
async fn setenforce_that_ran_and_failed_is_not_a_reload() {
    // execute_command returns Ok for a command that ran and failed, and the
    // SELinux branch tested only is_ok(). On a host carrying setenforce
    // without SELinux enabled, the rollback logged a policy reload that
    // never happened and never tried AppArmor. The AppArmor branch beside
    // it has always checked the exit code.
    let executor = Arc::new(
        MockExecutor::new()
            .with_file("/etc/selinux/config", "SELINUX=enforcing\n")
            .with_command_program(
                "setenforce",
                CommandOutput {
                    stdout: String::new(),
                    stderr: "setenforce: SELinux is disabled\n".to_string(),
                    exit_code: 1,
                },
            )
            .with_command_program(
                "systemctl",
                CommandOutput {
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: 0,
                },
            ),
    );
    let ctx = Context::with_executor(executor.clone());

    let result = MacHardeningPlugin::new().reload_mac_system(&ctx).await;

    assert_eq!(
        call_args(&executor, "systemctl").as_deref(),
        Some(["reload".to_string(), "apparmor".to_string()].as_slice()),
        "a setenforce that exited non-zero reloaded nothing, so the other MAC \
         system is still worth trying; commands: {:?}",
        executor.log().commands_executed
    );
    assert!(
        result.is_err(),
        "a setenforce that exited non-zero must not be reported as a successful reload just \
         because the apparmor attempt that followed it exited zero"
    );
}

/// The exact shape of the residual sentinel conflation this branch closes: a
/// host carrying a restored SELinux config whose `setenforce` is refused, and
/// a systemd `apparmor` unit that happens to reload cleanly straight after.
/// `reload_mac_system` used to return on the AppArmor success and throw the
/// setenforce failure away, so a host where the file it just restored named
/// an SELinux mode nobody applied still produced `Ok(Some("AppArmor profiles
/// reloaded"))`.
#[tokio::test]
async fn a_failed_setenforce_is_not_hidden_by_a_later_apparmor_success() {
    let executor = Arc::new(
        MockExecutor::new()
            .with_file("/etc/selinux/config", "SELINUX=enforcing\n")
            .with_command_program(
                "setenforce",
                CommandOutput {
                    stdout: String::new(),
                    stderr: "setenforce: SELinux is disabled\n".to_string(),
                    exit_code: 1,
                },
            )
            .with_command_program(
                "systemctl",
                CommandOutput {
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: 0,
                },
            ),
    );
    let ctx = Context::with_executor(executor.clone());

    let error = MacHardeningPlugin::new()
        .reload_mac_system(&ctx)
        .await
        .expect_err(
            "a setenforce that ran and failed must not be erased by a later AppArmor success",
        );

    assert!(
        error.to_string().contains("setenforce"),
        "the SELinux failure must still be named in the error, got: {error}"
    );
}

/// A host with neither SELinux nor AppArmor has nothing for a rollback to
/// reload. Claiming "MAC policy reloaded" there reports an action that never
/// happened, so the absent case must produce no row rather than a row nobody
/// can trust.
#[tokio::test]
async fn a_host_with_no_mac_system_reports_no_reload() {
    // No overrides: MockExecutor's default path_exists is false everywhere,
    // so detect_mac_system finds neither /sys/fs/selinux nor
    // /sys/kernel/security/apparmor and reports Absent.
    let executor = Arc::new(MockExecutor::new());
    let ctx = Context::with_executor(executor);

    let reloaded = MacHardeningPlugin::new()
        .reload_after_rollback(&ctx, &[])
        .await
        .expect("an absent MAC system is not an error");

    assert_eq!(
        reloaded, None,
        "no MAC system was detected, so nothing was reloaded"
    );
}

/// A representative MAC check (`selinux-not-enforcing`) must now carry
/// multi-framework mappings: the existing CIS control plus NIST 800-53 and
/// STIG sourced from SSG `selinux_state`.
#[test]
fn selinux_enforcing_has_multi_framework_mappings() {
    let mappings = get_mac_compliance_mappings("selinux-not-enforcing");

    let has = |fw| mappings.iter().any(|m| m.compliance_framework == fw);
    assert!(
        has(ComplianceFramework::CIS),
        "CIS mapping must be retained"
    );
    assert!(
        has(ComplianceFramework::NIST),
        "NIST mapping must be present"
    );
    assert!(
        has(ComplianceFramework::STIG),
        "STIG mapping must be present"
    );

    // Verify the exact SSG-sourced STIG and NIST identifiers.
    let stig = mappings
        .iter()
        .find(|m| m.compliance_framework == ComplianceFramework::STIG)
        .unwrap();
    assert_eq!(stig.compliance_control_id, "OL08-00-010170");
    let nist = mappings
        .iter()
        .find(|m| m.compliance_framework == ComplianceFramework::NIST)
        .unwrap();
    assert_eq!(nist.compliance_control_id, "AC-3");
}

/// MAC enforcement findings must also carry HIPAA, GDPR and ISO/IEC
/// 27001:2022 mappings alongside the existing CIS/NIST/STIG set. ISO uses
/// both the Technological (8.3) and Organizational (5.15) access clauses.
#[test]
fn selinux_enforcing_has_privacy_and_iso_mappings() {
    let mappings = get_mac_compliance_mappings("selinux-not-enforcing");

    let has = |fw| mappings.iter().any(|m| m.compliance_framework == fw);
    assert!(has(ComplianceFramework::HIPAA), "HIPAA must be present");
    assert!(has(ComplianceFramework::GDPR), "GDPR must be present");
    assert!(
        has(ComplianceFramework::ISO27001),
        "ISO 27001 must be present"
    );

    // Both ISO access-control clauses (technological + organizational).
    let iso_ids: Vec<&str> = mappings
        .iter()
        .filter(|m| m.compliance_framework == ComplianceFramework::ISO27001)
        .map(|m| m.compliance_control_id.as_str())
        .collect();
    assert!(iso_ids.contains(&"8.3"), "ISO 8.3 must be present");
    assert!(iso_ids.contains(&"5.15"), "ISO 5.15 must be present");

    // HIPAA access-control safeguard for MAC enforcement. SSG cites
    // 164.312(a) (not the integrity standard) for SELinux state, so
    // 164.312(c)(1) is intentionally absent.
    assert!(
        mappings
            .iter()
            .any(|m| m.compliance_framework == ComplianceFramework::HIPAA
                && m.compliance_control_id == "164.312(a)(1)")
    );
    assert!(
        !mappings
            .iter()
            .any(|m| m.compliance_framework == ComplianceFramework::HIPAA
                && m.compliance_control_id == "164.312(c)(1)")
    );
}

/// The two finding-type tables must partition, with `no-mac-system` the only
/// member on the presence side.
///
/// `MAC_ENFORCEMENT_FINDING_TYPES` is maintained by hand as a subset of
/// `MAC_FINDING_TYPES`, and it decides which controls the `Absent` arm reports
/// unchecked. A new enforcement id added to the wider table alone would map
/// a control that `coverage()` declares assessed and that nothing then records
/// as unevaluable, which is exactly the construction that made CIS 1.6.1.4 pass
/// on a host with no MAC system (#159). Nothing else in this file would notice:
/// the three loops below all iterate `MAC_FINDING_TYPES`, so a new id would be
/// covered by them and invisible here.
#[test]
fn mac_finding_type_tables_partition() {
    for finding_type in MAC_ENFORCEMENT_FINDING_TYPES {
        assert!(
            MAC_FINDING_TYPES.contains(finding_type),
            "{finding_type} is declared an enforcement finding but is not a MAC \
             finding type at all, so coverage() never sees it"
        );
    }

    let presence: Vec<&&str> = MAC_FINDING_TYPES
        .iter()
        .filter(|t| !MAC_ENFORCEMENT_FINDING_TYPES.contains(t))
        .collect();

    assert_eq!(
        presence,
        vec![&"no-mac-system"],
        "every MAC finding type is either about a MAC system being present or \
         about the mode it is in. A new id on the presence side needs its \
         mappings answered by the no-mac-system finding; one on the enforcement \
         side belongs in MAC_ENFORCEMENT_FINDING_TYPES so the Absent arm reports \
         it unchecked"
    );
}

/// Confirms every MAC finding type carries the SOC 2 unauthorised-software
/// criterion CC6.8, filed under its Trust Services Criteria series.
#[test]
fn mac_findings_map_soc2_unauthorised_software() {
    assert!(
        MAC_FINDING_TYPES.len() >= 4,
        "the finding-type table has fallen below the 4 rows the loop below was written against; a table cut to one proves proportionally less and an emptiness guard would pass on it"
    );
    for finding_type in MAC_FINDING_TYPES {
        let soc2 = get_mac_compliance_mappings(finding_type)
            .into_iter()
            .find(|m| m.compliance_framework == ComplianceFramework::SOC2)
            .unwrap_or_else(|| panic!("{finding_type} must carry a SOC 2 mapping"));
        assert_eq!(soc2.compliance_control_id, "CC6.8");
        assert_eq!(
            soc2.compliance_section.as_deref(),
            Some("Logical and Physical Access Controls")
        );
    }
}

/// Confirms the 800-171r3 crosswalk: every MAC finding translates its
/// AC-3 entry to requirement 3.1.2 under the Access Control family.
#[test]
fn mac_findings_map_nist_800_171_access_enforcement() {
    assert!(
        MAC_FINDING_TYPES.len() >= 4,
        "the finding-type table has fallen below the 4 rows the loop below was written against; a table cut to one proves proportionally less and an emptiness guard would pass on it"
    );
    for finding_type in MAC_FINDING_TYPES {
        let mapping = get_mac_compliance_mappings(finding_type)
            .into_iter()
            .find(|m| m.compliance_framework == ComplianceFramework::NIST800171)
            .unwrap_or_else(|| panic!("{finding_type} must carry an 800-171 mapping"));
        assert_eq!(mapping.compliance_control_id, "3.1.2");
        assert_eq!(
            mapping.compliance_section.as_deref(),
            Some("Access Control")
        );
    }
}

/// Confirms the FedRAMP derivation: AC-3 is a GSA rev5 Moderate baseline
/// member, so every MAC finding mirrors its existing 800-53 entry
/// verbatim under the Access Control family.
#[test]
fn mac_findings_map_fedramp_access_enforcement() {
    assert!(
        MAC_FINDING_TYPES.len() >= 4,
        "the finding-type table has fallen below the 4 rows the loop below was written against; a table cut to one proves proportionally less and an emptiness guard would pass on it"
    );
    for finding_type in MAC_FINDING_TYPES {
        let mapping = get_mac_compliance_mappings(finding_type)
            .into_iter()
            .find(|m| m.compliance_framework == ComplianceFramework::FedRAMP)
            .unwrap_or_else(|| panic!("{finding_type} must carry a FedRAMP mapping"));
        assert_eq!(mapping.compliance_control_id, "AC-3");
        assert_eq!(
            mapping.compliance_section.as_deref(),
            Some("Access Control")
        );
    }
}

/// Names only mac's own paths, so a failure here cannot come from another
/// plugin's entry in a shared list.
#[test]
fn mac_reloads_for_its_own_paths_and_no_others() {
    let plugin = MacHardeningPlugin::new();
    assert!(plugin.reloads_for_path(Path::new("/etc/selinux/config")));
    assert!(plugin.reloads_for_path(Path::new("/etc/apparmor.d/usr.bin.foo")));
    assert!(!plugin.reloads_for_path(Path::new("/etc/nftables.conf")));
}

/// Ties the predicate to the literals `apply` actually checkpoints, so the
/// two cannot drift apart unnoticed. `/etc/apparmor` and `/etc/apparmor.d`
/// are checkpointed as two separate paths, and `Path::starts_with` compares
/// whole components, so the predicate has to name both.
#[test]
fn every_path_mac_checkpoints_is_one_it_reloads_for() {
    let plugin = MacHardeningPlugin::new();
    for path in [SELINUX_CONFIG_PATH, "/etc/apparmor", "/etc/apparmor.d"] {
        assert!(
            plugin.reloads_for_path(Path::new(path)),
            "mac checkpoints {path} but would not reload for it"
        );
    }
}

/// A reload nobody performed must not be reported as one. Both legs failing
/// used to end in `warn!` and an unconditional `Some("MAC policy reloaded")`,
/// so a host whose `setenforce` was refused and whose `systemctl reload
/// apparmor` failed still produced a green row and `reloads_ok() == true`.
/// That is the sentinel conflation this whole branch exists to close.
#[tokio::test]
async fn a_mac_reload_that_failed_on_both_legs_is_reported_as_an_error() {
    let executor = Arc::new(
        MockExecutor::new()
            .with_path_exists("/sys/fs/selinux", true)
            .with_file(SELINUX_CONFIG_PATH, "SELINUX=enforcing\n")
            .with_command_program(
                "setenforce",
                CommandOutput {
                    stdout: String::new(),
                    stderr: "setenforce: SELinux is disabled\n".to_string(),
                    exit_code: 1,
                },
            )
            .with_command_program(
                "systemctl",
                CommandOutput {
                    stdout: String::new(),
                    stderr: "Failed to reload apparmor.service: Unit not found".to_string(),
                    exit_code: 5,
                },
            ),
    );
    let ctx = Context::with_executor(executor);

    let error = MacHardeningPlugin::new()
        .reload_after_rollback(&ctx, &[])
        .await
        .expect_err("neither leg reloaded anything, so this is not a success");

    assert!(
        error.to_string().contains("Unit not found"),
        "the error must carry what the host said, got: {error}"
    );
}

/// The AppArmor leg succeeding is a genuine reload and must be reported as
/// one, with the row naming what actually ran rather than a fixed sentence.
#[tokio::test]
async fn a_mac_reload_that_reached_apparmor_reports_what_it_reloaded() {
    let executor = Arc::new(
        MockExecutor::new()
            .with_path_exists("/sys/kernel/security/apparmor", true)
            .with_command_program(
                "systemctl",
                CommandOutput {
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: 0,
                },
            ),
    );
    let ctx = Context::with_executor(executor);

    let reloaded = MacHardeningPlugin::new()
        .reload_after_rollback(&ctx, &[])
        .await
        .expect("an AppArmor reload that succeeded is not an error");

    assert_eq!(
        reloaded.as_deref(),
        Some("AppArmor profiles reloaded"),
        "the row must name the leg that ran"
    );
}

/// A mode nobody could read is deliberately not forced, and a rollback that
/// forced nothing reloaded nothing. Reporting a reload there is the same
/// untruth as reporting one after a failure, so the unreadable case produces
/// no row rather than a row nobody can trust.
#[tokio::test]
async fn an_unreadable_selinux_mode_reports_no_reload() {
    let executor = Arc::new(
        MockExecutor::new()
            .with_path_exists("/sys/fs/selinux", true)
            .with_file(SELINUX_CONFIG_PATH, "# no mode line here\n"),
    );
    let ctx = Context::with_executor(executor);

    let reloaded = MacHardeningPlugin::new()
        .reload_after_rollback(&ctx, &[])
        .await
        .expect("an unreadable mode is a no-op, not a failure");

    assert_eq!(
        reloaded, None,
        "nothing was reloaded, so nothing may be reported"
    );
}

/// Every control this plugin declares assessed must have a route to being
/// reported unchecked. See
/// [`crate::tests::assert_every_covered_control_is_reportable`] for why.
///
/// Nothing is excused, and nothing needs to be: the `Absent` arm reports the
/// enforcement checks unchecked and the `Indeterminate` arm reports the
/// presence check unchecked, so between them the two host states this plugin
/// cannot draw a conclusion from reach every control it declares.
///
/// The unchecked entries come from running both scans rather than from a list
/// written here. Hand-building them would compare `coverage()` against a union
/// composed in this file, which is `coverage()`'s own definition restated and
/// would survive either arm being deleted. Driving the plugin does not:
/// `mac_finding_type_tables_partition` guards the tables, and this guards that
/// the code actually reaches them.
#[tokio::test]
async fn every_covered_mac_control_can_be_reported_unchecked() {
    let config = PluginConfig::default();
    let plugin = MacHardeningPlugin::new();

    // No overrides: every path_exists answers false, so detection reports
    // Absent and the enforcement checks go unchecked.
    let absent = plugin
        .scan(
            &Context::with_executor(Arc::new(MockExecutor::new())),
            &config,
        )
        .await
        .expect("an absent MAC system is not an error");

    // A probe that fails rather than answering: detection reports
    // Indeterminate and the presence check goes unchecked.
    let indeterminate = plugin
        .scan(
            &Context::with_executor(Arc::new(
                MockExecutor::new().with_path_exists_error("/sys/fs/selinux"),
            )),
            &config,
        )
        .await
        .expect("an unreadable probe is not an error");

    let reportable: Vec<_> = absent
        .scan_unchecked
        .into_iter()
        .chain(indeterminate.scan_unchecked)
        .collect();

    crate::tests::assert_every_covered_control_is_reportable("mac", &coverage(), &reportable, &[]);
}

/// A failed spawn must say WHY it failed.
///
/// `LocalExecutor::execute_command` attaches "Failed to execute command X" as
/// anyhow CONTEXT over the underlying `io::Error`, so `{}` prints the context
/// and silently discards the source. The CLI walk caught this on the SSH
/// plugin's service restart, where an operator was told "Failed to execute
/// command service" and could not tell a missing binary from a denied one.
/// Nine other call sites shared the shape; this pins the decision for all of
/// them by pinning one, since a revert to `{}` is a one-character edit.
///
/// The mock's ordinary failure is a bare `anyhow!` with no source, against
/// which `{}` and `{:#}` render identically, so this drives
/// `with_command_spawn_failure` instead. A test on the ordinary failure would
/// have passed whichever specifier the code used, which is the whole question.
#[tokio::test]
async fn a_failed_spawn_reports_the_reason_and_not_only_the_command() {
    let executor = MockExecutor::new().with_command_spawn_failure("getenforce");
    let error = MacHardeningPlugin::new()
        .get_selinux_mode(&Context::with_executor(Arc::new(executor)))
        .await
        .expect_err("a command that cannot be spawned is an error");

    let message = error.to_string();
    assert!(
        message.contains("Failed to execute command getenforce"),
        "the message lost the command it was trying to run: {message}"
    );
    assert!(
        message.contains("No such file or directory"),
        "the message names the command but drops the reason it failed, which is \
         the half an operator needs: {message}"
    );
}

/// The remedy names only the steps the host still needs.
///
/// A disabled host with a correct file is its own case: `setenforce` refuses to
/// run there, so offering it would be a step that cannot work.
#[test]
fn the_selinux_remedy_names_only_the_steps_that_are_left() {
    let saved_enforcing = selinux_remediation("Permissive", true);
    assert_eq!(saved_enforcing.len(), 1);
    assert!(saved_enforcing[0].starts_with("Run: setenforce 1"));

    let disabled = selinux_remediation("Disabled", true);
    assert_eq!(disabled.len(), 1);
    assert!(disabled[0].starts_with("Reboot"));

    assert_eq!(
        selinux_remediation("Permissive", false),
        [
            "Run: setenforce 1",
            "Edit /etc/selinux/config and set SELINUX=enforcing"
        ]
    );
    // setenforce fails on a disabled host, so no step may offer it.
    assert_eq!(
        selinux_remediation("Disabled", false),
        [
            "Edit /etc/selinux/config and set SELINUX=enforcing",
            "Reboot: setenforce cannot enable SELinux while it is disabled"
        ]
    );
}
