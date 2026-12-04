#![cfg(test)]
//
// The module declaration that pulls this file in is already gated, so this
// inner attribute changes nothing about what is compiled. It is here so the
// file says what it is on its own terms: several validators decide test
// context by looking for `cfg(test)` in the file they are reading, and a test
// module that moved out of its source file would otherwise be judged as
// production code by every one of them.

//! Unit tests for [`privilege`](super).
//!
//! Split out of `commands/privilege.rs`. This file sits in the `privilege/` directory beside
//! it, which the 2018 path rules allow with no `mod.rs` and no `#[path]`,
//! so `super` still resolves to `crate::commands::privilege` and every import carried
//! across unchanged, private items included.

use super::*;
use hardener_common::executor::{CommandOutput, MockExecutor};

#[tokio::test]
async fn is_privileged_via_uid_and_sudo() {
    let ok = |stdout: &str| CommandOutput {
        stdout: stdout.into(),
        stderr: String::new(),
        exit_code: 0,
    };
    let fail = CommandOutput {
        stdout: String::new(),
        stderr: String::new(),
        exit_code: 1,
    };

    // uid 0 -> privileged; sudo is not even consulted
    let root = MockExecutor::new().with_command("id", &["-u"], ok("0\n"));
    assert!(is_privileged(&root).await);

    // non-root but passwordless sudo -> privileged
    let sudoer = MockExecutor::new()
        .with_command("id", &["-u"], ok("1000\n"))
        .with_command("sudo", &["-n", "true"], ok(""));
    assert!(is_privileged(&sudoer).await);

    // non-root, sudo denied -> not privileged
    let nope = MockExecutor::new()
        .with_command("id", &["-u"], ok("1000\n"))
        .with_command("sudo", &["-n", "true"], fail);
    assert!(!is_privileged(&nope).await);

    // id -u errors (transport/IO) and sudo also unavailable -> fail closed
    let broken = MockExecutor::new();
    assert!(
        !is_privileged(&broken).await,
        "errors from both probes must fail closed"
    );
}

// ---- a refusal at the gate reaches the trail (#212) ----

/// An audit logger on a temporary directory, with the path to read it back.
async fn trail() -> (tempfile::TempDir, AuditLogger, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir
        .path()
        .join("audit.log")
        .to_str()
        .expect("utf-8 path")
        .to_string();
    let logger = AuditLogger::new(&path).await.expect("logger");
    (dir, logger, path)
}

async fn entries(path: &str) -> Vec<hardener_state::AuditEntry> {
    AuditLogger::query(path, hardener_state::audit::QueryFilter::new())
        .await
        .expect("query")
}

/// A bare `MockExecutor` answers neither probe, so the gate fails closed.
/// The refusal is filed as a failed action that names the session, and the
/// caller still gets the message it asked for.
#[tokio::test]
async fn a_refusal_is_filed_before_the_gate_stops_the_command() {
    let (_dir, logger, path) = trail().await;
    let executor = MockExecutor::new();

    let refused = require_privilege(
        &executor,
        Some(&logger),
        ActionType::Rollback,
        "cp-1".to_string(),
        "Root privileges required to rollback changes.",
    )
    .await
    .expect_err("an unprivileged session must be refused");
    assert_eq!(
        refused.to_string(),
        "Root privileges required to rollback changes."
    );

    let filed = entries(&path).await;
    assert_eq!(filed.len(), 1, "exactly one entry, got: {filed:?}");
    assert_eq!(filed[0].entry_action_type, ActionType::Rollback);
    assert_eq!(filed[0].entry_result, hardener_state::ActionResult::Failure);
    assert_eq!(filed[0].entry_target, "cp-1");
    assert_eq!(
        filed[0].entry_details.get("error"),
        Some(&refusal_reason(&executor.description())),
        "the entry must say which session refused"
    );
    assert!(
        AuditLogger::verify_integrity(&path).await.expect("verify"),
        "the trail must still verify"
    );
}

/// The other half, which has to stay green whatever the refusal branch does:
/// a session the gate lets through files nothing here. Its outcome is the
/// command's to record, and a second entry from the gate would double it.
#[tokio::test]
async fn a_session_the_gate_passes_files_nothing() {
    let (_dir, logger, path) = trail().await;
    let root = MockExecutor::new().with_command(
        "id",
        &["-u"],
        CommandOutput {
            stdout: "0\n".into(),
            stderr: String::new(),
            exit_code: 0,
        },
    );

    require_privilege(
        &root,
        Some(&logger),
        ActionType::Apply,
        "apply @ mock".to_string(),
        "unused",
    )
    .await
    .expect("root passes the gate");

    assert!(entries(&path).await.is_empty());
}
