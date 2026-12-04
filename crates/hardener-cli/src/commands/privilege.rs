//! Shared privilege probe for commands that mutate system state.
//!
//! Every command in this crate can run against either a local executor or a
//! remote `--ssh` session, so the privilege gate must ask the *executor*
//! whether its session is privileged rather than inspecting the local
//! process euid, which only reflects the CLI's own invocation.

use anyhow::{Result, bail};
use hardener_core::{SystemExecutor, session_is_root};
use hardener_state::{ActionType, AuditLogger};

use super::state::record_outcome;

/// True if the executor's session is root (uid 0) or has passwordless sudo.
///
/// The uid half is [`session_is_root`], which the ssh plugin's remote-root
/// guard and the unchecked entries' blocker both need as well; this gate is
/// the only one of the three that also accepts an available elevation, because
/// it is asking whether a mutation can be performed rather than whether one
/// has already been tried.
///
/// Fails closed: any error from `id -u` or `sudo -n true` is treated as
/// "not privileged", never as privileged. The privilege gate must never
/// pass on ambiguity.
pub(crate) async fn is_privileged(executor: &dyn SystemExecutor) -> bool {
    session_is_root(executor).await
        || matches!(
            executor.execute_command("sudo", &["-n", "true"]).await,
            Ok(o) if o.success()
        )
}

/// Why the gate refused, as the audit trail words it on every path.
///
/// It names the session because the trail belongs to the machine the command
/// was typed on, which is not the machine that refused when `--ssh` is in
/// play. `batch` has always filed this sentence. The single-host verbs filed
/// nothing until #212.
pub(crate) fn refusal_reason(session: &str) -> String {
    format!("not privileged on {session} (need uid 0 or passwordless sudo)")
}

/// The gate itself: passes a privileged session, and otherwise files the
/// refusal as a failed `action` on `target` before stopping with `message`.
///
/// `apply`, `rollback` and `checkpoint create` used to stop with a bare
/// `bail!` ahead of the logger, so a root shell that reached an unprivileged
/// remote session left no trace of the attempt in the host's own trail, while
/// `batch` recorded the same refusal. The entry is filed first because the
/// error is the last thing the caller sees of this function.
///
/// An unprivileged local run files into that user's own log, the only one it
/// can open, so this hands nobody a way to write to root's trail.
pub(crate) async fn require_privilege(
    executor: &dyn SystemExecutor,
    logger: Option<&AuditLogger>,
    action: ActionType,
    target: String,
    message: &str,
) -> Result<()> {
    if is_privileged(executor).await {
        return Ok(());
    }
    if let Some(logger) = logger {
        let reason = refusal_reason(&executor.description());
        record_outcome(logger, action, target, Err(reason)).await;
    }
    bail!("{message}")
}

#[cfg(test)]
mod tests;
