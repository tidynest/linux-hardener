//! Timed rollback: an apply that undoes itself unless somebody confirms it
//! (#239).
//!
//! An SSH or firewall change can cut the access needed to undo it. With
//! `apply --confirm-within <duration>` each checkpoint those two plugins made
//! gets a transient systemd timer that runs `hardener rollback <id>` when the
//! duration is up. `hardener confirm <id>` stops the timer. The timer belongs
//! to systemd, not to the session that armed it, so it still fires after that
//! session is gone, which a background process would not survive.
//!
//! What it covers is what the checkpoint restores. A change made outside this
//! tool in the meantime is not undone.

use std::path::Path;
use std::time::Duration;

use anyhow::{Result, bail};
use hardener_core::SystemExecutor;
use hardener_state::{ActionType, AuditLogger};

use super::apply::ApplyHostResult;
use super::apply::login::is_remote_access;
use super::state::record_outcome;
use crate::cli::OutputFormat;
use crate::output;

/// The shortest window: long enough to open a second terminal and log in.
const SHORTEST_SECS: u64 = 30;

/// The longest window. Past a day the host is running on a change nobody has
/// vouched for, with a rollback waiting that everyone has forgotten.
const LONGEST_SECS: u64 = 24 * 60 * 60;

/// What every timer and service this module arms is named after, ahead of the
/// checkpoint id.
const UNIT_PREFIX: &str = "linux-hardener-rollback-";

/// What `systemctl show --property=ActiveState` prints for a service that has
/// not been started, whether or not the unit is loaded.
const SERVICE_NOT_STARTED: &str = "inactive";

/// Where systemd keeps its runtime state, which exists only on a host it
/// booted. `sd_booted(3)` asks the same question the same way.
const SYSTEMD_RUNTIME_DIR: &str = "/run/systemd/system";

/// Reads `--confirm-within`: a whole number and a unit, as in `90s`, `5m` or
/// `1h`.
///
/// A bare number is refused, because `5` reads as minutes to one person and as
/// seconds to the next, and the two differ by the time it takes to log in.
pub(crate) fn parse_window(text: &str) -> std::result::Result<Duration, String> {
    let text = text.trim();
    let per_unit = match text.chars().last() {
        Some('s') => 1,
        Some('m') => 60,
        Some('h') => 60 * 60,
        _ => return Err("give a number and a unit, as in 90s, 5m or 1h".to_string()),
    };
    // The unit matched one ASCII byte, so the split lands on a char boundary.
    let secs = text[..text.len() - 1]
        .parse::<u64>()
        .ok()
        .and_then(|count| count.checked_mul(per_unit))
        .ok_or_else(|| format!("`{text}` is not a whole number and a unit, as in 90s, 5m or 1h"))?;
    if !(SHORTEST_SECS..=LONGEST_SECS).contains(&secs) {
        return Err(format!(
            "the window must be between {SHORTEST_SECS}s and 24h, and `{text}` is not"
        ));
    }
    Ok(Duration::from_secs(secs))
}

/// The unit a checkpoint's timed rollback runs under, without its `.timer` or
/// `.service` suffix.
///
/// The id goes into a unit name and on to a command line, so anything but the
/// characters this tool's own ids are made of is refused instead of escaped.
pub(crate) fn unit_name(checkpoint_id: &str) -> Result<String> {
    let plain = !checkpoint_id.is_empty()
        && checkpoint_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if !plain {
        bail!("`{checkpoint_id}` is not a checkpoint id");
    }
    Ok(format!("{UNIT_PREFIX}{checkpoint_id}"))
}

/// What the apply being asked for looks like to the timed rollback.
pub(crate) struct Request {
    /// The apply runs over `--ssh`.
    pub over_ssh: bool,
    /// The run selects SSH or the firewall, and the config lets it run.
    pub touches_remote_access: bool,
    /// This process is uid 0, which decides the checkpoint database it writes.
    pub process_is_root: bool,
}

/// Refuses, before anything is written, an apply whose timed rollback could
/// not be armed afterwards. Applying first and finding out second would leave
/// the host changed with no safety net, which is the case the flag exists to
/// rule out.
pub(crate) async fn refuse_unless_armable(
    executor: &dyn SystemExecutor,
    request: &Request,
) -> Result<()> {
    if request.over_ssh {
        bail!(
            "--confirm-within does not work over --ssh. The checkpoint is kept on this \
             machine, so a timer on the remote host would have nothing to restore. Over \
             --ssh the fresh login check runs instead, and this session stays open for \
             `hardener rollback`. Run the apply on the host itself to use --confirm-within."
        );
    }
    if !request.touches_remote_access {
        bail!(
            "--confirm-within covers the ssh and firewall plugins, and this run selects \
             neither. Leave the flag out, or select one of them."
        );
    }
    if !request.process_is_root {
        bail!(
            "--confirm-within needs the apply to run as root (sudo hardener apply ...). \
             The timer runs as root and reads root's checkpoints, and an apply that \
             reaches root through passwordless sudo keeps its checkpoints with the \
             invoking user."
        );
    }
    // A probe that failed is said as such. Folding it into "no systemd" would
    // send the operator looking for an init system when the probe is at fault.
    let booted = executor.path_exists(Path::new(SYSTEMD_RUNTIME_DIR)).await;
    let has_run = executor.command_exists("systemd-run").await;
    match (booted, has_run) {
        (Ok(true), Ok(true)) => Ok(()),
        (Err(e), _) | (_, Err(e)) => bail!(
            "--confirm-within could not tell whether this host runs systemd: {e}. \
             Nothing was applied."
        ),
        _ => bail!(
            "--confirm-within needs systemd to hold the timer, and this host is not \
             running it. Nothing was applied. Apply without the flag only if you can \
             reach this host some other way than the one being changed."
        ),
    }
}

/// The `systemd-run` arguments that arm one checkpoint's rollback.
///
/// `after` is the unit of a rollback that must finish first. Two rollbacks
/// armed by one apply come due together, and each writes the audit trail, so
/// the second waits for the first. `Type=oneshot` is what makes it wait: a
/// oneshot service counts as started only once its process has exited.
pub(crate) fn arm_args(
    unit: &str,
    window: Duration,
    hardener: &Path,
    checkpoint_id: &str,
    after: Option<&str>,
) -> Vec<String> {
    let mut args = vec![
        "--quiet".to_string(),
        format!("--unit={unit}"),
        format!("--description=Roll back hardener checkpoint {checkpoint_id} unless confirmed"),
        format!("--on-active={}s", window.as_secs()),
        "--timer-property=AccuracySec=1s".to_string(),
        "--service-type=oneshot".to_string(),
    ];
    if let Some(earlier) = after {
        args.push(format!("--property=After={earlier}.service"));
    }
    args.extend([
        "--".to_string(),
        hardener.display().to_string(),
        "--quiet".to_string(),
        "rollback".to_string(),
        checkpoint_id.to_string(),
    ]);
    args
}

/// The checkpoints a timed rollback covers: the ones the SSH and firewall
/// plugins took in this run, where the plugin changed something or failed
/// part way. Newest first, the order they are rolled back in.
pub(crate) fn armable_checkpoints(result: &ApplyHostResult) -> Vec<&str> {
    result
        .results
        .iter()
        .rev()
        .filter(|(_, r)| {
            is_remote_access(&r.apply_plugin_id)
                && (r.applied_change_count() > 0 || !r.apply_success)
        })
        .filter_map(|(_, r)| r.apply_checkpoint_id.as_deref())
        .collect()
}

/// What arming the timers came to.
pub(crate) struct Armed {
    /// The checkpoints that should be covered, newest first.
    pub wanted: Vec<String>,
    /// The ones whose timer is now waiting.
    pub armed: Vec<String>,
    /// Why arming stopped short, when it did.
    pub failure: Option<String>,
}

/// Arms one timer per checkpoint, each waiting for the one before it. Stops
/// at the first that systemd refuses, since the ones after it would be
/// ordered behind a unit that does not exist.
pub(crate) async fn arm(
    executor: &dyn SystemExecutor,
    window: Duration,
    hardener: &Path,
    checkpoint_ids: &[&str],
) -> Armed {
    let mut found = Armed {
        wanted: checkpoint_ids.iter().map(|id| (*id).to_string()).collect(),
        armed: Vec::new(),
        failure: None,
    };
    let mut earlier: Option<String> = None;
    for id in checkpoint_ids {
        let unit = match unit_name(id) {
            Ok(unit) => unit,
            Err(e) => {
                found.failure = Some(e.to_string());
                break;
            }
        };
        let args = arm_args(&unit, window, hardener, id, earlier.as_deref());
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        match executor.execute_command("systemd-run", &args).await {
            Ok(output) if output.success() => {}
            Ok(output) => {
                found.failure = Some(format!(
                    "systemd-run refused the timer for {id}: {}",
                    output.stderr.trim()
                ));
                break;
            }
            Err(e) => {
                found.failure = Some(format!("systemd-run could not run for {id}: {e}"));
                break;
            }
        }
        found.armed.push((*id).to_string());
        earlier = Some(unit);
    }
    found
}

/// Arms the rollback of what this apply changed in SSH and the firewall.
pub(crate) async fn arm_changes(
    window: Duration,
    result: &ApplyHostResult,
    executor: &dyn SystemExecutor,
) -> Armed {
    let ids = armable_checkpoints(result);
    match std::env::current_exe() {
        Ok(hardener) => arm(executor, window, &hardener, &ids).await,
        Err(e) => Armed {
            wanted: ids.iter().map(|id| (*id).to_string()).collect(),
            armed: Vec::new(),
            failure: Some(format!("this program could not find its own path: {e}")),
        },
    }
}

/// How the trail names an armed rollback, and a confirmed one.
fn audit_target(verb: &str, checkpoint_id: &str) -> String {
    format!("timed rollback {verb}: {checkpoint_id}")
}

/// A window as a person says it: `90s`, `5m`, `1h 30m`.
pub(crate) fn spoken(window: Duration) -> String {
    let secs = window.as_secs();
    let (hours, minutes, seconds) = (secs / 3600, secs % 3600 / 60, secs % 60);
    [(hours, "h"), (minutes, "m"), (seconds, "s")]
        .iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, unit)| format!("{count}{unit}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The sentence that tells the operator what is armed and how to keep it.
pub(crate) fn armed_notice(window: Duration, armed: &[String]) -> String {
    format!(
        "These changes roll back in {} unless you confirm them. Log in from a second \
         terminal first, then run: sudo hardener confirm {}",
        spoken(window),
        armed.join(" ")
    )
}

/// Tells the operator what was armed and how to keep the change, and records
/// each timer in the audit trail.
///
/// Fails when a timer that should exist does not, so the apply exits non-zero
/// and nobody walks away from a host they believe is protected.
pub(crate) async fn report_armed(
    format: &OutputFormat,
    window: Duration,
    result: &ApplyHostResult,
    found: Armed,
) -> Result<()> {
    // A plugin that errored left no result, so its checkpoint id never reached
    // this command and no timer can name it.
    let errored = result.errored.iter().map(|(_, r)| &r.apply_plugin_id);
    for id in errored.filter(|id| is_remote_access(id)) {
        output::warning(
            format,
            &format!(
                "{} failed before it reported a checkpoint, so no timed rollback covers \
                 it. `hardener checkpoint list` shows whether it took one.",
                id.as_str()
            ),
        );
    }

    if found.wanted.is_empty() {
        output::status(
            format,
            "Neither ssh nor the firewall changed anything, so no timed rollback was armed.",
        );
        return Ok(());
    }

    if let Some(logger) = &result.audit {
        for id in &found.armed {
            let target = audit_target(&format!("armed for {}", spoken(window)), id);
            record_outcome(logger, ActionType::Apply, target, Ok(())).await;
        }
    }
    if !found.armed.is_empty() {
        output::warning(format, &armed_notice(window, &found.armed));
    }

    let Some(failure) = found.failure else {
        return Ok(());
    };
    if let Some(logger) = &result.audit {
        let target = "timed rollback not armed".to_string();
        record_outcome(logger, ActionType::Apply, target, Err(failure.clone())).await;
    }
    bail!(
        "{failure}. The apply went through and NOT every change has a timed rollback. \
         Keep this session open, and undo by hand with `hardener rollback {}` if a new \
         login fails.",
        found.wanted.join("` or `hardener rollback ")
    )
}

/// What stopping one checkpoint's timer found.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Disarm {
    /// The timer was waiting and is now stopped: the change stays.
    Confirmed,
    /// No timer is waiting under this id. It ran, was confirmed already, or
    /// was never armed.
    NotArmed,
    /// The timer ran out and its rollback is under way. Holds the state
    /// systemd reports for the service.
    Started(String),
    /// systemd would not stop a timer that is waiting.
    Failed(String),
}

/// Stops the timer for one checkpoint, asking first whether one is waiting.
///
/// The question comes first because `systemctl stop` on a unit that is not
/// loaded answers differently across systemd versions, and "nothing to stop"
/// must not read as "confirmed".
///
/// A second question follows it. A timer that has run out stays active until
/// its service ends, measured on systemd 262 with a service that slept: the
/// timer read `active` while the service read `activating`. Stopping that
/// timer succeeds and stops nothing, so without this a confirm that lands
/// while the rollback runs would report a change as kept that is being undone.
pub(crate) async fn disarm(executor: &dyn SystemExecutor, checkpoint_id: &str) -> Result<Disarm> {
    let unit = unit_name(checkpoint_id)?;
    let timer = format!("{unit}.timer");
    let waiting = executor
        .execute_command("systemctl", &["is-active", "--quiet", &timer])
        .await?;
    if !waiting.success() {
        return Ok(Disarm::NotArmed);
    }
    let service = format!("{unit}.service");
    let state = executor
        .execute_command(
            "systemctl",
            &["show", "--property=ActiveState", "--value", &service],
        )
        .await?;
    if !state.success() {
        return Ok(Disarm::Failed(format!(
            "systemctl could not say whether the rollback has started: {}",
            state.stderr.trim()
        )));
    }
    // A service nothing has started reads `inactive`, loaded or not.
    let service_state = state.stdout.trim();
    if service_state != SERVICE_NOT_STARTED {
        return Ok(Disarm::Started(service_state.to_string()));
    }
    let stopped = executor
        .execute_command("systemctl", &["stop", &timer])
        .await?;
    Ok(if stopped.success() {
        Disarm::Confirmed
    } else {
        Disarm::Failed(stopped.stderr.trim().to_string())
    })
}

/// `hardener confirm <id>...`: keeps the changes behind each checkpoint by
/// stopping its timed rollback.
pub async fn run(
    checkpoint_ids: &[String],
    format: OutputFormat,
    quiet: bool,
    executor: &dyn SystemExecutor,
    logger: Option<AuditLogger>,
) -> Result<()> {
    let mut unconfirmed = 0;
    for id in checkpoint_ids {
        let found = disarm(executor, id).await?;
        let outcome = match &found {
            Disarm::Confirmed => {
                if !quiet {
                    output::status(
                        &format,
                        &format!("Confirmed {id}: its timed rollback is cancelled."),
                    );
                }
                Some(Ok(()))
            }
            Disarm::NotArmed => {
                unconfirmed += 1;
                output::error(
                    &format,
                    &format!(
                        "No timed rollback is waiting for {id}. It has already run, was \
                         confirmed before, or was never armed. `hardener checkpoint list` \
                         and the audit log show which."
                    ),
                );
                None
            }
            Disarm::Started(state) => {
                unconfirmed += 1;
                output::error(
                    &format,
                    &format!(
                        "The rollback of {id} has already started: systemd reports its \
                         service as `{state}`. The change is being undone, not kept."
                    ),
                );
                None
            }
            Disarm::Failed(reason) => {
                unconfirmed += 1;
                output::error(
                    &format,
                    &format!("The timed rollback for {id} is still armed: {reason}"),
                );
                Some(Err(reason.clone()))
            }
        };
        if let (Some(logger), Some(outcome)) = (&logger, outcome) {
            record_outcome(
                logger,
                ActionType::Apply,
                audit_target("confirmed", id),
                outcome,
            )
            .await;
        }
    }
    if unconfirmed > 0 {
        bail!("{unconfirmed} of {} not confirmed", checkpoint_ids.len());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
