#![cfg(test)]
//
// The module declaration that pulls this file in is already gated, so this
// inner attribute changes nothing about what is compiled. It is here so the
// file says what it is on its own terms: several validators decide test
// context by looking for `cfg(test)` in the file they are reading, and a test
// module that moved out of its source file would otherwise be judged as
// production code by every one of them.

//! Unit tests for [`context`](super).
//!
//! These sit beside `context.rs` because
//! `PluginAuditEntry::current_timestamp` is private and
//! `tests/context_tests.rs` cannot reach it. That file keeps the public
//! surface.

use super::*;

/// The audit timestamp is the clock, not a number.
///
/// Every `PluginAuditEntry` carries one, and they are what order an operator's
/// account of what a plugin did. As a constant the whole account collapses onto
/// one instant. Bracketed between two independent readings, since only an
/// independent reference can fail a constant.
#[test]
fn the_audit_entry_timestamp_is_read_from_the_clock() {
    use std::time::{SystemTime, UNIX_EPOCH};

    let seconds = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("the system clock is after the epoch")
            .as_secs()
    };

    let before = seconds();
    let stamped = PluginAuditEntry::current_timestamp();
    let after = seconds();

    assert!(
        (before..=after).contains(&stamped),
        "the stamp must fall between two readings taken either side of it, got \
         {stamped} outside {before}..={after}"
    );
}

async fn a_checkpoint_manager() -> CheckpointManager {
    let dir = tempfile::tempdir().expect("tempdir");
    let pool = hardener_state::init_db(Some(&dir.path().join("ctx.db")))
        .await
        .expect("init_db");
    let signer = hardener_state::CheckpointSigner::new_with_path(&dir.path().join("ctx.key"))
        .expect("signer");
    std::mem::forget(dir);
    CheckpointManager::new_with_signer(pool, signer).expect("manager")
}

/// Every way of attaching a checkpoint manager actually attaches it.
///
/// Two builders survived being replaced by `Default::default()` and the setter
/// survived being replaced by nothing, all three discarding the manager they
/// were handed; the accessor survived returning `None`, which hides one that
/// was attached. Either way `checkpoint_manager()` answers `None`, and a
/// plugin that finds none takes no checkpoint: an apply proceeds with nothing
/// to roll back to, and reports success.
///
/// The `with_executor_and_checkpoint` case also asserts the executor, because
/// `Default::default()` discards both and an assertion on the manager alone
/// would leave half the builder unpinned.
#[tokio::test]
async fn a_context_keeps_the_checkpoint_manager_it_was_given() {
    let built = Context::with_checkpoint_manager(a_checkpoint_manager().await);
    assert!(
        built.checkpoint_manager().is_some(),
        "the builder must keep what it was handed, or an apply runs with \
         nothing to roll back to and still reports success"
    );

    let remote: Arc<dyn SystemExecutor> = Arc::new(
        hardener_common::executor::MockExecutor::new()
            .remote()
            .with_description("root@web-01:22"),
    );
    let both = Context::with_executor_and_checkpoint(remote, a_checkpoint_manager().await);
    assert!(
        both.checkpoint_manager().is_some(),
        "and so must the builder that takes both"
    );
    assert!(
        both.executor().is_remote(),
        "which must also keep the executor, or a remote apply silently runs \
         against the controller"
    );

    let mut set_afterwards = Context::new();
    assert!(
        set_afterwards.checkpoint_manager().is_none(),
        "the control: a fresh context has none"
    );
    set_afterwards.set_checkpoint_manager(a_checkpoint_manager().await);
    assert!(
        set_afterwards.checkpoint_manager().is_some(),
        "and the setter attaches one"
    );
}

/// The audit logger is kept, and the in-memory audit log records what it is
/// given.
///
/// `set_audit_logger` survived being replaced by nothing and `audit_logger`
/// survived returning `None`, either of which silently drops persistent audit
/// logging for the whole run. `log_audit` survived being replaced by `Ok(())`,
/// which reports every entry as recorded while recording none.
#[tokio::test]
async fn a_context_keeps_its_audit_logger_and_records_what_it_is_told() {
    let dir = tempfile::tempdir().expect("tempdir");
    let log_path = dir.path().join("audit.log");
    let logger = hardener_state::AuditLogger::new(log_path.to_str().expect("utf-8 path"))
        .await
        .expect("logger");

    let mut context = Context::new();
    assert!(
        context.audit_logger().is_none(),
        "the control: a fresh context has no persistent logger"
    );
    context.set_audit_logger(logger);
    assert!(
        context.audit_logger().is_some(),
        "the setter must attach it, or the run keeps no persistent audit trail \
         and nothing says so"
    );

    context
        .log_audit(PluginAuditEntry::new(
            "ssh-hardening",
            AuditOperation::Apply,
            "PermitRootLogin set to no",
            true,
        ))
        .expect("recording an entry does not fail");

    let recorded = context.audit_log.read().expect("audit log lock");
    assert_eq!(
        recorded.len(),
        1,
        "the entry must actually be held, not merely reported as held"
    );
    assert_eq!(
        recorded[0].entry_description, "PermitRootLogin set to no",
        "and it must be the entry that was given"
    );
}
