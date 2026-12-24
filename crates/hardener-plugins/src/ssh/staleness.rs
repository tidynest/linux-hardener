//! Whether an sshd configuration file is newer than the settings the running
//! sshd loaded (#240).
//!
//! Every other SSH verdict is about the files, which sshd reads at its next
//! start or reload. A host whose files were fixed and whose daemon was never
//! reloaded therefore passes while sshd still serves the old settings. This
//! compares the newest modification time among the files sshd reads with the
//! last time systemd saw the unit change state.
//!
//! **The time is a hint, not proof.** A reload takes the unit through
//! `reloading` and back, so `StateChangeTimestamp` moves for a start and for a
//! reload alike. It moves for a reload that failed as well, and sshd then keeps
//! its old settings with nothing here to show it. A file put in place with an
//! older time than the daemon's, a drop-in that was deleted, and a file edited
//! behind a symbolic link are missed too. The check can miss an unloaded
//! change, so its silence proves nothing and no control depends on it.
//!
//! For the same reason a probe that cannot answer is logged and not reported
//! as unchecked. `--timestamp=unix` needs systemd 251, so an older host, such
//! as Ubuntu 22.04, is one of those.

use super::include::ResolvedConfig;
use hardener_common::types::{FindingCategory, Severity};
use hardener_core::{
    context::Context,
    plugin::{Finding, StateSource},
};
use hardener_types::{ExceptionOutcome, time};
use tracing::debug;

/// The names the unit goes by. Debian and Ubuntu call it `ssh`, and their
/// `sshd` alias exists only while the unit is enabled.
const UNITS: [&str; 2] = ["sshd", "ssh"];

/// The finding for a configuration file modified after sshd last started or
/// reloaded, or `None` where nothing is newer or the host cannot say.
pub(super) async fn finding(ctx: &Context, config: &ResolvedConfig) -> Option<Finding> {
    let files = config.files();
    let mut arguments = vec!["-c", "%Y", "--"];
    arguments.extend(&files);
    let times = stdout_of(ctx, "stat", &arguments).await?;
    let Some((file, modified)) = newest(&files, &times) else {
        debug!("stat gave no usable modification times for the sshd configuration: {times:?}");
        return None;
    };

    let (unit, loaded) = running_unit(ctx).await?;
    (modified > loaded).then(|| not_reloaded(file, modified, unit, loaded))
}

/// The first unit name that is running, and when it last changed state.
///
/// A socket-activated sshd that is started per connection has no running unit
/// of either name, which is right: Each connection reads the files afresh.
async fn running_unit(ctx: &Context) -> Option<(&'static str, i64)> {
    for unit in UNITS {
        let arguments = [
            "show",
            unit,
            "-p",
            "ActiveState",
            "-p",
            "StateChangeTimestamp",
            "--timestamp=unix",
        ];
        let Some(shown) = stdout_of(ctx, "systemctl", &arguments).await else {
            continue;
        };
        if let Some(loaded) = last_load(&shown) {
            return Some((unit, loaded));
        }
        debug!("systemctl show {unit} names no running unit with a usable time: {shown:?}");
    }
    None
}

/// The command's output, or `None`, logged, where it could not run or failed.
async fn stdout_of(ctx: &Context, program: &str, arguments: &[&str]) -> Option<String> {
    match ctx.executor().execute_command(program, arguments).await {
        Ok(output) if output.success() => Some(output.stdout),
        Ok(output) => {
            debug!(
                "sshd staleness check skipped, {program} failed: {}",
                output.stderr.trim()
            );
            None
        }
        Err(e) => {
            debug!("sshd staleness check skipped, {program} could not run: {e:#}");
            None
        }
    }
}

/// The newest file and its time, from the one line per file `stat` prints in
/// the order it was given them. `None` where the lines do not match the files.
fn newest<'a>(files: &[&'a str], times: &str) -> Option<(&'a str, i64)> {
    let times: Vec<i64> = times
        .lines()
        .map(|line| line.trim().parse::<i64>().ok())
        .collect::<Option<_>>()?;
    if times.len() != files.len() {
        return None;
    }
    files
        .iter()
        .copied()
        .zip(times)
        .max_by_key(|&(_, modified)| modified)
}

/// When an active unit last changed state, in seconds since the Unix epoch,
/// from `systemctl show --timestamp=unix`. `None` for a unit in any other
/// state and for a time that does not parse.
fn last_load(shown: &str) -> Option<i64> {
    let property = |name: &str| shown.lines().find_map(|line| line.strip_prefix(name));
    if property("ActiveState=")?.trim() != "active" {
        return None;
    }
    property("StateChangeTimestamp=@")?.trim().parse().ok()
}

fn not_reloaded(file: &str, modified: i64, unit: &str, loaded: i64) -> Finding {
    let modified = stamp(modified);
    let loaded = stamp(loaded);
    Finding {
        finding_id: "ssh-config-not-reloaded".to_string(),
        finding_category: FindingCategory::Network,
        finding_current_value: format!(
            "{file} modified {modified}, {unit} last started or reloaded {loaded}"
        ),
        finding_description: "Reload sshd after its configuration changes".to_string(),
        finding_explanation: format!(
            "{file} was modified after {unit} last started or reloaded. sshd reads its \
             configuration only then, so it may still be using the old settings. The other \
             SSH checks read the files and cannot see that."
        ),
        finding_impact: "New SSH settings are not in force until sshd loads them".to_string(),
        finding_recommended_value: format!("{unit} reloaded after the last change"),
        finding_remediation_steps: vec![
            "Validate with: sshd -t".to_string(),
            format!("Reload the SSH service: systemctl reload {unit}"),
        ],
        finding_severity: Severity::Medium,
        finding_title: "SSH configuration changed since sshd last loaded it".to_string(),
        // No framework asks when sshd was reloaded, and a mapping would let a
        // hint built on two timestamps fail a control.
        finding_compliance: vec![],
        // Not about a value an operator could accept: A reload settles it, and
        // the two times change with every edit.
        finding_exception: ExceptionOutcome::NotConfigured,
        finding_exception_key: None,
        finding_state_source: StateSource::Both,
    }
}

/// `seconds` since the epoch as a report writes a time, or the bare number
/// where it is outside the calendar.
fn stamp(seconds: i64) -> String {
    time::from_unix_seconds(seconds).map_or_else(
        || seconds.to_string(),
        |instant| time::format_utc(instant, time::REPORT_STAMP),
    )
}

#[cfg(test)]
mod tests;
