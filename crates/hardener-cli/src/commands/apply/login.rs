//! The fresh login check around an apply that touches SSH or the firewall
//! (#238).
//!
//! The session that runs an apply survives it: sshd keeps existing sessions
//! across a restart and the firewall keeps established traffic. So only a new
//! login shows whether the next one works. One is made before the apply as a
//! baseline, so a failure afterwards is blamed on the apply only when the same
//! login worked minutes earlier.

use super::ApplyHostResult;
use crate::cli::OutputFormat;
use crate::commands::state::record_outcome;
use crate::output;
use hardener_common::types::PluginId;
use hardener_core::executor::ssh::effective_ssh_user;
use hardener_core::{
    HardenerConfig, SshConfig, SystemExecutor, check_fresh_login, judge_against_baseline,
};
use hardener_plugins::ssh::root_cannot_finish_second_step;
use hardener_state::ActionType;
use hardener_types::LoginCheck;

/// The plugins whose apply can stop the next SSH login.
const REMOTE_ACCESS: [&str; 2] = ["ssh-hardening", "firewall-hardening"];

/// What every warning ends with: the one step that still protects the operator.
const TRY_ONE: &str = "Try a new login from another terminal before closing this session.";

pub(crate) fn is_remote_access(id: &PluginId) -> bool {
    REMOTE_ACCESS.contains(&id.as_str())
}

/// Whether this run selects a plugin that can stop the next SSH login and the
/// config lets it run, which is when a baseline login is worth taking.
pub(crate) fn touches_remote_access(plugin_ids: &[PluginId], config: &HardenerConfig) -> bool {
    plugin_ids
        .iter()
        .any(|id| is_remote_access(id) && config.is_plugin_enabled(id.as_str()))
}

/// Whether the apply may have changed how the next SSH login goes: a plugin
/// that can stop it changed something, failed part way, or errored before it
/// could say what it did. A plugin that refused to start changed nothing, so
/// it does not count.
pub(crate) fn needs_after_check(result: &ApplyHostResult) -> bool {
    result
        .errored
        .iter()
        .any(|(_, r)| is_remote_access(&r.apply_plugin_id))
        || result.results.iter().any(|(_, r)| {
            is_remote_access(&r.apply_plugin_id)
                && (r.applied_change_count() > 0 || !r.apply_success)
        })
}

/// One fresh login to `target`, given twice its connect timeout in all.
///
/// A key accepted with a prompt still to come is a warning, except where sshd
/// refuses the account every second step, as it does root under any
/// `PermitRootLogin` but `yes`: that account can never log in, so it is a
/// failure. `executor` is the apply's own session, through which sshd's
/// configuration is read.
pub(crate) async fn verify_login(target: &SshConfig, executor: &dyn SystemExecutor) -> LoginCheck {
    let check = check_fresh_login(target, 2 * target.connect_timeout).await;
    if check != LoginCheck::KeyStepOnly {
        return check;
    }
    match root_cannot_finish_second_step(executor).await {
        Ok(false) => check,
        Ok(true) => LoginCheck::Failed {
            reason: "the key was accepted, but sshd refuses root every second step under \
                     this PermitRootLogin"
                .to_string(),
        },
        Err(reason) => LoginCheck::NotVerified { reason },
    }
}

/// The login made before the apply, and where it went.
pub(crate) struct Baseline<'a> {
    pub target: &'a SshConfig,
    pub before: LoginCheck,
}

/// Who logs in where, as the reports name it.
fn place(target: &SshConfig) -> String {
    let user = effective_ssh_user(target.user.as_deref(), &target.host);
    format!("{user}@{}", target.host)
}

/// A warning when the login made before the apply did not work, or `None`.
///
/// Said now, before the apply runs: a login that already fails is something
/// the operator needs to know before hardening the host, and a working login
/// afterwards would otherwise hide it, since the after-check's verdict wins.
/// A key step with a second one to follow is left to the after-check, which
/// warns about it once.
pub(crate) fn baseline_warning(baseline: &Baseline<'_>) -> Option<String> {
    let (LoginCheck::Failed { reason } | LoginCheck::NotVerified { reason }) = &baseline.before
    else {
        return None;
    };
    Some(format!(
        "A fresh SSH login as {} does not work before the apply: {}. The check after \
         the apply cannot show whether the apply broke it.",
        place(baseline.target),
        sentence(reason)
    ))
}

/// The next login after the apply, judged against the baseline, or `None`
/// where the apply cannot have changed it.
///
/// Without a baseline the apply ran on this machine, where a loopback login
/// would not cross the firewall the way a remote one does, so the answer is
/// only a warning.
pub(crate) async fn login_after(
    baseline: Option<&Baseline<'_>>,
    result: &ApplyHostResult,
    executor: &dyn SystemExecutor,
) -> Option<LoginCheck> {
    if !needs_after_check(result) {
        return None;
    }
    Some(match baseline {
        Some(baseline) => judge_against_baseline(
            &baseline.before,
            verify_login(baseline.target, executor).await,
        ),
        None => LoginCheck::NotVerifiedLocal,
    })
}

/// What the audit trail records of a login check: a verdict, or nothing.
/// A warning records that nothing was proved, which the trail has no use for.
pub(crate) fn audit_outcome(check: &LoginCheck) -> Option<Result<(), String>> {
    match check {
        LoginCheck::Verified => Some(Ok(())),
        LoginCheck::Failed { reason } => Some(Err(reason.clone())),
        _ => None,
    }
}

/// Checks the next login after the apply, reports what it found, records a
/// verdict, and says whether the login failed.
pub(crate) async fn check_after(
    format: &OutputFormat,
    quiet: bool,
    baseline: Option<&Baseline<'_>>,
    result: &ApplyHostResult,
    executor: &dyn SystemExecutor,
) -> bool {
    let Some(check) = login_after(baseline, result, executor).await else {
        return false;
    };
    let place = baseline.map_or_else(|| "this machine".to_string(), |b| place(b.target));
    match &check {
        LoginCheck::Verified if !quiet => output::status(
            format,
            &format!("A fresh SSH login as {place} works after the apply."),
        ),
        LoginCheck::Verified => {}
        LoginCheck::KeyStepOnly => output::warning(
            format,
            &format!(
                "A fresh SSH login as {place} got past the key. The second step needs \
                 a person, so it was not finished. {TRY_ONE}"
            ),
        ),
        LoginCheck::NotVerified { reason } => output::warning(
            format,
            &format!(
                "A fresh SSH login as {place} could not be verified: {}. {TRY_ONE}",
                sentence(reason)
            ),
        ),
        LoginCheck::NotVerifiedLocal => output::warning(
            format,
            &format!(
                "This apply changed SSH or firewall settings on this machine, and \
                 nothing checked that a new SSH login still works. {TRY_ONE}"
            ),
        ),
        LoginCheck::Failed { reason } => output::error(
            format,
            &format!(
                "A fresh SSH login as {place} FAILED after the apply: {}. Keep this \
                 session open.{}",
                sentence(reason),
                rollback_hint(result)
            ),
        ),
    }
    let Some(outcome) = audit_outcome(&check) else {
        return false;
    };
    let failed = outcome.is_err();
    if let Some(logger) = &result.audit {
        let target = format!("login check @ {}", executor.description());
        record_outcome(logger, ActionType::Apply, target, outcome).await;
    }
    failed
}

/// `reason` ready to end a sentence: ssh ends some of its messages with a
/// full stop of its own, which would otherwise print doubled.
pub(crate) fn sentence(reason: &str) -> &str {
    reason.trim_end_matches('.')
}

/// How to undo the apply from the session still open, naming the checkpoints
/// the plugins that can stop a login left behind.
fn rollback_hint(result: &ApplyHostResult) -> String {
    let ids: Vec<&str> = result
        .results
        .iter()
        .filter(|(_, r)| is_remote_access(&r.apply_plugin_id))
        .filter_map(|(_, r)| r.apply_checkpoint_id.as_deref())
        .collect();
    if ids.is_empty() {
        return String::new();
    }
    format!(
        " To undo it, run `hardener rollback <id>` over the same --ssh target, with \
         checkpoint {}.",
        ids.join(" or ")
    )
}
