#![cfg(test)]
//
// The module declaration that pulls this file in is already gated, so this
// inner attribute changes nothing about what is compiled. It is here so the
// file says what it is on its own terms: several validators decide test
// context by looking for `cfg(test)` in the file they are reading.

//! Unit tests for [`confirm`](super), the timed rollback (#239).

use super::*;
use crate::commands::apply::tests::{host_result, ran};
use hardener_common::executor::{CommandOutput, MockExecutor};
use hardener_common::types::PluginId;

fn exits(exit_code: i32, stderr: &str) -> CommandOutput {
    CommandOutput {
        stdout: String::new(),
        stderr: stderr.to_string(),
        exit_code,
    }
}

fn prints(stdout: &str) -> CommandOutput {
    CommandOutput {
        stdout: stdout.to_string(),
        stderr: String::new(),
        exit_code: 0,
    }
}

const FIVE_MINUTES: Duration = Duration::from_secs(300);

fn as_strs(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}

#[test]
fn a_window_is_a_whole_number_and_a_unit() {
    assert_eq!(parse_window("90s"), Ok(Duration::from_secs(90)));
    assert_eq!(parse_window("5m"), Ok(FIVE_MINUTES));
    assert_eq!(parse_window("1h"), Ok(Duration::from_secs(3600)));
    assert_eq!(parse_window(" 24h "), Ok(Duration::from_secs(86_400)));
}

/// A bare number is the case that matters: read as seconds it rolls back
/// before anyone has logged in, read as minutes it does not.
#[test]
fn a_window_without_a_unit_or_outside_the_bounds_is_refused() {
    for text in [
        "5", "", "m", "5 m", "-5m", "1.5h", "5d", "five", "29s", "25h",
    ] {
        assert!(parse_window(text).is_err(), "`{text}` must be refused");
    }
    // Large enough to overflow when multiplied out to seconds.
    assert!(parse_window("9999999999999999999h").is_err());
    assert!(
        parse_window("30s").is_ok(),
        "the lower bound itself is allowed"
    );
}

#[test]
fn a_unit_is_named_after_the_checkpoint_and_nothing_else_gets_into_the_name() {
    assert_eq!(
        unit_name("cp_1766300000_0a1b2c3d").expect("a real id"),
        "linux-hardener-rollback-cp_1766300000_0a1b2c3d"
    );
    for id in ["", "cp 1", "cp;reboot", "../cp", "cp.timer", "cp/1"] {
        assert!(unit_name(id).is_err(), "`{id}` must be refused");
    }
}

/// Pinned whole, because each argument carries a guarantee: the unit name
/// `confirm` looks for, the oneshot type the ordering depends on, and the
/// `--` that keeps the rollback's own arguments away from systemd-run.
#[test]
fn the_timer_runs_this_binary_s_rollback_of_that_checkpoint() {
    let args = arm_args(
        "linux-hardener-rollback-cp_2",
        FIVE_MINUTES,
        Path::new("/usr/bin/hardener"),
        "cp_2",
        None,
    );
    assert_eq!(
        args,
        [
            "--quiet",
            "--unit=linux-hardener-rollback-cp_2",
            "--description=Roll back hardener checkpoint cp_2 unless confirmed",
            "--on-active=300s",
            "--timer-property=AccuracySec=1s",
            "--service-type=oneshot",
            "--",
            "/usr/bin/hardener",
            "--quiet",
            "rollback",
            "cp_2",
        ]
    );

    let ordered = arm_args(
        "linux-hardener-rollback-cp_1",
        FIVE_MINUTES,
        Path::new("/usr/bin/hardener"),
        "cp_1",
        Some("linux-hardener-rollback-cp_2"),
    );
    assert_eq!(
        ordered[6], "--property=After=linux-hardener-rollback-cp_2.service",
        "the second rollback waits for the first: {ordered:?}"
    );
    assert_eq!(ordered[7], "--");
}

fn with_checkpoint(
    id: &str,
    success: bool,
    changed: usize,
    checkpoint: &str,
) -> (hardener_core::PluginMetadata, hardener_core::ApplyResult) {
    let (metadata, mut result) = ran(id, success, changed);
    result.apply_checkpoint_id = Some(checkpoint.to_string());
    (metadata, result)
}

/// Kernel changed something too, and is left out: its change cannot stop a
/// login. SSH ran first, so its checkpoint is the older one and comes last.
#[test]
fn only_ssh_and_firewall_checkpoints_are_covered_newest_first() {
    let result = host_result(
        vec![
            with_checkpoint("ssh-hardening", true, 2, "cp_ssh"),
            with_checkpoint("kernel-hardening", true, 5, "cp_kernel"),
            with_checkpoint("firewall-hardening", true, 1, "cp_firewall"),
        ],
        vec![],
    );
    assert_eq!(armable_checkpoints(&result), ["cp_firewall", "cp_ssh"]);
}

#[test]
fn a_plugin_that_changed_nothing_is_not_covered_and_one_that_failed_is() {
    let unchanged = host_result(
        vec![with_checkpoint("ssh-hardening", true, 0, "cp_ssh")],
        vec![],
    );
    assert!(armable_checkpoints(&unchanged).is_empty());

    let failed = host_result(
        vec![with_checkpoint("ssh-hardening", false, 0, "cp_ssh")],
        vec![],
    );
    assert_eq!(
        armable_checkpoints(&failed),
        ["cp_ssh"],
        "a plugin that failed part way may have written before it failed"
    );
}

fn request() -> Request {
    Request {
        over_ssh: false,
        touches_remote_access: true,
        process_is_root: true,
    }
}

fn systemd_host() -> MockExecutor {
    MockExecutor::new()
        .with_directory(SYSTEMD_RUNTIME_DIR)
        .with_command_exists("systemd-run", true)
}

#[tokio::test]
async fn a_host_that_can_hold_the_timer_is_let_through() {
    refuse_unless_armable(&systemd_host(), &request())
        .await
        .expect("root, on the host, with systemd, selecting ssh");
}

/// Each refusal is checked against the host that passes above with one thing
/// taken away, so the message is the one that thing causes.
#[tokio::test]
async fn each_missing_piece_is_refused_with_its_own_reason() {
    let refusal = |executor: MockExecutor, request: Request| async move {
        refuse_unless_armable(&executor, &request)
            .await
            .expect_err("must be refused")
            .to_string()
    };

    let over_ssh = Request {
        over_ssh: true,
        ..request()
    };
    assert!(
        refusal(systemd_host(), over_ssh)
            .await
            .contains("does not work over --ssh")
    );

    let other_plugins = Request {
        touches_remote_access: false,
        ..request()
    };
    assert!(
        refusal(systemd_host(), other_plugins)
            .await
            .contains("this run selects neither")
    );

    let through_sudo = Request {
        process_is_root: false,
        ..request()
    };
    assert!(
        refusal(systemd_host(), through_sudo)
            .await
            .contains("needs the apply to run as root")
    );

    let no_systemd = MockExecutor::new().with_command_exists("systemd-run", true);
    let said = refusal(no_systemd, request()).await;
    assert!(said.contains("needs systemd"), "got: {said}");
    assert!(said.contains("Nothing was applied"), "got: {said}");

    let no_systemd_run = MockExecutor::new()
        .with_directory(SYSTEMD_RUNTIME_DIR)
        .with_command_exists("systemd-run", false);
    assert!(
        refusal(no_systemd_run, request())
            .await
            .contains("needs systemd")
    );
}

/// A probe that could not answer is not the same finding as a host without
/// systemd, and the operator is sent somewhere different by each.
#[tokio::test]
async fn a_probe_that_fails_is_refused_as_a_failed_probe() {
    let executor = MockExecutor::new()
        .with_directory(SYSTEMD_RUNTIME_DIR)
        .with_command_exists_error("systemd-run");
    let said = refuse_unless_armable(&executor, &request())
        .await
        .expect_err("an unanswered probe must not let the apply through")
        .to_string();
    assert!(said.contains("could not tell"), "got: {said}");
    assert!(!said.contains("is not running it"), "got: {said}");
}

#[tokio::test]
async fn two_checkpoints_get_two_timers_and_the_second_waits_for_the_first() {
    let executor = MockExecutor::new().with_command_program("systemd-run", exits(0, ""));

    let found = arm(
        &executor,
        FIVE_MINUTES,
        Path::new("/usr/bin/hardener"),
        &["cp_firewall", "cp_ssh"],
    )
    .await;

    assert_eq!(found.armed, ["cp_firewall", "cp_ssh"]);
    assert_eq!(found.failure, None);
    let runs = executor.log().commands_executed;
    assert_eq!(runs.len(), 2, "one systemd-run per checkpoint: {runs:?}");
    assert!(
        !runs[0].1.iter().any(|arg| arg.contains("After=")),
        "the first waits for nothing: {:?}",
        runs[0]
    );
    assert!(
        runs[1]
            .1
            .contains(&"--property=After=linux-hardener-rollback-cp_firewall.service".to_string()),
        "the second waits for the first: {:?}",
        runs[1]
    );
}

/// The first timer is registered by its exact arguments and succeeds; the
/// second is registered by its exact arguments and is refused. What is armed
/// and what is not must both be reported, since the operator acts on both.
#[tokio::test]
async fn a_timer_systemd_refuses_is_reported_beside_the_ones_it_took() {
    let hardener = Path::new("/usr/bin/hardener");
    let first = arm_args(
        "linux-hardener-rollback-cp_firewall",
        FIVE_MINUTES,
        hardener,
        "cp_firewall",
        None,
    );
    let second = arm_args(
        "linux-hardener-rollback-cp_ssh",
        FIVE_MINUTES,
        hardener,
        "cp_ssh",
        Some("linux-hardener-rollback-cp_firewall"),
    );
    let executor = MockExecutor::new()
        .with_command("systemd-run", &as_strs(&first), exits(0, ""))
        .with_command(
            "systemd-run",
            &as_strs(&second),
            exits(1, "Failed to start transient timer unit: Access denied\n"),
        );

    let found = arm(
        &executor,
        FIVE_MINUTES,
        hardener,
        &["cp_firewall", "cp_ssh"],
    )
    .await;

    assert_eq!(found.wanted, ["cp_firewall", "cp_ssh"]);
    assert_eq!(found.armed, ["cp_firewall"]);
    let failure = found.failure.expect("the second timer was refused");
    assert!(failure.contains("cp_ssh"), "got: {failure}");
    assert!(failure.contains("Access denied"), "got: {failure}");
}

#[tokio::test]
async fn a_failure_to_arm_fails_the_apply_and_names_the_rollback_by_hand() {
    let result = host_result(
        vec![with_checkpoint("ssh-hardening", true, 1, "cp_ssh")],
        vec![],
    );
    let found = Armed {
        wanted: vec!["cp_ssh".to_string()],
        armed: vec![],
        failure: Some("systemd-run refused the timer for cp_ssh: Access denied".to_string()),
    };

    let err = report_armed(&OutputFormat::Json, FIVE_MINUTES, &result, found)
        .await
        .expect_err("an apply whose rollback is not armed must not exit 0");

    let said = err.to_string();
    assert!(
        said.contains("NOT every change has a timed rollback"),
        "got: {said}"
    );
    assert!(said.contains("hardener rollback cp_ssh"), "got: {said}");
}

#[tokio::test]
async fn an_apply_that_changed_neither_plugin_arms_nothing_and_still_succeeds() {
    let result = host_result(vec![ran("ssh-hardening", true, 0)], vec![]);
    let found = arm(&MockExecutor::new(), FIVE_MINUTES, Path::new("/x"), &[]).await;
    report_armed(&OutputFormat::Json, FIVE_MINUTES, &result, found)
        .await
        .expect("nothing to cover is not a failure");
}

#[test]
fn the_notice_says_how_long_and_gives_the_command_to_keep_the_change() {
    let notice = armed_notice(
        Duration::from_secs(5400),
        &["cp_firewall".to_string(), "cp_ssh".to_string()],
    );
    assert!(notice.contains("roll back in 1h 30m"), "got: {notice}");
    assert!(
        notice.ends_with("sudo hardener confirm cp_firewall cp_ssh"),
        "got: {notice}"
    );
}

const TIMER: &str = "linux-hardener-rollback-cp_1.timer";
const SERVICE_STATE: [&str; 4] = [
    "show",
    "--property=ActiveState",
    "--value",
    "linux-hardener-rollback-cp_1.service",
];

/// Only `is-active` is registered. A `stop` would be an unregistered command
/// and an error, so reaching `NotArmed` proves no stop was sent.
#[tokio::test]
async fn confirming_with_no_timer_waiting_is_not_a_confirmation() {
    let executor = MockExecutor::new().with_command(
        "systemctl",
        &["is-active", "--quiet", TIMER],
        exits(3, ""),
    );
    assert_eq!(
        disarm(&executor, "cp_1").await.expect("probe ran"),
        Disarm::NotArmed
    );
}

#[tokio::test]
async fn a_waiting_timer_is_stopped_and_one_that_will_not_stop_is_said_to_be_armed() {
    let waiting = || {
        MockExecutor::new()
            .with_command("systemctl", &["is-active", "--quiet", TIMER], exits(0, ""))
            .with_command("systemctl", &SERVICE_STATE, prints("inactive\n"))
    };

    let stops = waiting().with_command("systemctl", &["stop", TIMER], exits(0, ""));
    assert_eq!(
        disarm(&stops, "cp_1").await.expect("ran"),
        Disarm::Confirmed
    );

    let stuck = waiting().with_command("systemctl", &["stop", TIMER], exits(1, "Access denied\n"));
    assert_eq!(
        disarm(&stuck, "cp_1").await.expect("ran"),
        Disarm::Failed("Access denied".to_string())
    );
}

/// The timer of a rollback that is running still reads as active. No `stop`
/// is registered, so reaching `Started` proves none was sent, and a state
/// systemctl could not give is a failure to confirm, never a confirmation.
#[tokio::test]
async fn a_rollback_that_has_started_is_not_confirmed() {
    let waiting = || {
        MockExecutor::new().with_command(
            "systemctl",
            &["is-active", "--quiet", TIMER],
            exits(0, ""),
        )
    };

    let running = waiting().with_command("systemctl", &SERVICE_STATE, prints("activating\n"));
    assert_eq!(
        disarm(&running, "cp_1").await.expect("ran"),
        Disarm::Started("activating".to_string())
    );

    let unreadable = waiting().with_command("systemctl", &SERVICE_STATE, exits(1, "no bus\n"));
    let Disarm::Failed(reason) = disarm(&unreadable, "cp_1").await.expect("ran") else {
        panic!("a state that could not be read must not confirm");
    };
    assert!(reason.ends_with("no bus"), "got: {reason}");

    let err = run(
        &["cp_1".to_string()],
        OutputFormat::Json,
        true,
        &running,
        None,
    )
    .await
    .expect_err("a rollback under way is not a confirmation");
    assert_eq!(err.to_string(), "1 of 1 not confirmed");
}

/// Two ids, one waiting and one not: the waiting one is confirmed, the
/// command still fails, and the audit trail holds the confirmation alone.
#[tokio::test]
async fn confirm_exits_non_zero_when_any_id_had_no_timer_and_records_the_one_it_stopped() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("audit.log");
    let path_str = path.to_str().expect("utf-8 path");
    let logger = AuditLogger::new(path_str).await.expect("logger");
    let gone = "linux-hardener-rollback-cp_2.timer";
    let executor = MockExecutor::new()
        .with_command("systemctl", &["is-active", "--quiet", TIMER], exits(0, ""))
        .with_command("systemctl", &SERVICE_STATE, prints("inactive\n"))
        .with_command("systemctl", &["stop", TIMER], exits(0, ""))
        .with_command("systemctl", &["is-active", "--quiet", gone], exits(3, ""));

    let err = run(
        &["cp_1".to_string(), "cp_2".to_string()],
        OutputFormat::Json,
        true,
        &executor,
        Some(logger),
    )
    .await
    .expect_err("one of the two had no timer");
    assert_eq!(err.to_string(), "1 of 2 not confirmed");

    let entries = AuditLogger::query(path_str, hardener_state::audit::QueryFilter::new())
        .await
        .expect("query");
    assert_eq!(entries.len(), 1, "got: {entries:?}");
    assert_eq!(entries[0].entry_target, "timed rollback confirmed: cp_1");
    assert_eq!(
        entries[0].entry_result,
        hardener_state::ActionResult::Success
    );
}

/// An errored plugin left no checkpoint id for a timer to name. Saying so is
/// a warning, and it must not turn a covered apply into a failed one.
#[tokio::test]
async fn an_errored_plugin_is_warned_about_without_failing_the_rest() {
    let result = host_result(
        vec![with_checkpoint(
            "firewall-hardening",
            true,
            1,
            "cp_firewall",
        )],
        vec![PluginId::new("ssh-hardening")],
    );
    let found = Armed {
        wanted: vec!["cp_firewall".to_string()],
        armed: vec!["cp_firewall".to_string()],
        failure: None,
    };
    report_armed(&OutputFormat::Json, FIVE_MINUTES, &result, found)
        .await
        .expect("the firewall change is covered");
}
