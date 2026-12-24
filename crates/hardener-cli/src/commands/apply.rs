//! Apply command: applies hardening changes with dry-run and checkpoint support.

use crate::cli::OutputFormat;
use crate::output;
use anyhow::{Result, bail};
use hardener_common::error::HardeningError;
use hardener_common::types::PluginId;
use hardener_core::{
    ApplyResult, Context, HardenerConfig, PluginMetadata, SshConfig, SystemExecutor,
    ValidationReport,
};
use hardener_plugins::create_plugin_registry;
use hardener_state::{ActionType, AuditLogger, CheckpointManager};
use std::sync::Arc;

use super::confirm;
use super::privilege::require_privilege;
use super::state::{checkpoint_manager_for_apply, record_outcome};

pub(crate) mod login;

/// `--confirm-within`: how long the operator has to confirm, and whose
/// checkpoints this process writes.
pub struct TimedRollback {
    pub window: std::time::Duration,
    /// Whether this process is uid 0. Passed in because it decides which
    /// checkpoint database the apply writes, and a test must be able to say.
    pub process_is_root: bool,
}

/// Result of running `apply_host` for one executor target.
pub(crate) struct ApplyHostResult {
    pub results: Vec<(PluginMetadata, ApplyResult)>,
    pub validation_reports: Vec<ValidationReport>,
    pub had_failure: bool,
    /// Plugins the config disabled, returned rather than dropped so a caller
    /// can tell "nothing needed changing" apart from "nothing was allowed to
    /// run". Both otherwise render as a clean exit.
    pub skipped: Vec<PluginId>,
    /// Plugins whose `apply` returned an error before it produced a result,
    /// each with a failed result that carries the error. Kept apart from
    /// `results` because such a plugin may have changed the host before it
    /// failed, which its empty change list does not say.
    pub errored: Vec<(PluginMetadata, ApplyResult)>,
    /// Plugins that refused to start because their checkpoint could not be
    /// saved, each with a failed result that carries the refusal. Kept apart
    /// from `errored` because these changed nothing.
    pub refused: Vec<(PluginMetadata, ApplyResult)>,
    /// The audit logger this run wrote to, handed back so a check made after
    /// the apply can record its verdict in the same trail.
    pub audit: Option<Arc<AuditLogger>>,
}

impl ApplyHostResult {
    /// Whether the config disabled every plugin the caller selected, leaving
    /// this run with nothing to do.
    ///
    /// One rule, because `apply` and `batch apply` both need it and a second
    /// copy is how the enablement check diverged in the first place. A plugin
    /// that actually ran leaves a result, a validation report, or a failure, so
    /// the absence of all three alongside a non-empty skip list is exactly the
    /// no-op case.
    pub fn nothing_ran(&self) -> bool {
        !self.skipped.is_empty()
            && self.results.is_empty()
            && self.validation_reports.is_empty()
            && !self.had_failure
    }

    /// Every plugin that ran: The ones that returned a result, then the ones
    /// that errored, then the ones that refused. What reports the run to an
    /// operator reads this, so a refused plugin is never missing from it.
    pub fn outcomes(&self) -> impl Iterator<Item = &(PluginMetadata, ApplyResult)> {
        self.results
            .iter()
            .chain(&self.errored)
            .chain(&self.refused)
    }

    /// The skipped plugin ids as an operator writes them in a config file.
    pub fn skipped_list(&self) -> String {
        self.skipped
            .iter()
            .map(|id| id.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Core apply/validate loop over a single executor target.
///
/// Handles plugin iteration, disabled-plugin skipping, audit logging, and
/// result collection. Rendering and the CLI-level root gate live in `run`.
///
/// A dry run needs no `checkpoint`. A real apply without one changes nothing:
/// Each plugin that would change the host refuses, and is listed in `refused`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn apply_host(
    executor: Arc<dyn SystemExecutor>,
    plugin_ids: &[PluginId],
    dry_run: bool,
    hardener_config: &HardenerConfig,
    checkpoint: Option<CheckpointManager>,
    audit: Option<AuditLogger>,
    format: &OutputFormat,
    quiet: bool,
) -> ApplyHostResult {
    // Built per call (not shared): deterministic + gives each concurrent batch-apply
    // host its own registry, since plugin instances aren't shared across tasks.
    let registry = create_plugin_registry();

    let mut ctx = match (dry_run, checkpoint) {
        (false, Some(mgr)) => Context::with_executor_and_checkpoint(executor, mgr),
        _ => Context::with_executor(executor),
    };
    if let Some(logger) = audit {
        ctx.set_audit_logger(logger);
    }

    let mut results = Vec::new();
    let mut validation_reports = Vec::new();
    let mut had_failure = false;
    let mut skipped = Vec::new();
    let mut errored = Vec::new();
    let mut refused = Vec::new();

    for plugin_id in plugin_ids {
        let Ok(Some(plugin)) = registry.get(plugin_id) else {
            had_failure = true;
            if !quiet {
                output::error(format, &format!("Plugin not found: {}", plugin_id.as_str()));
            }
            continue;
        };

        let id_str = plugin_id.as_str();
        // One predicate, shared with `scan`. This site used to carry its own
        // narrower copy reading only `[global] disabled_plugins`, so a plugin
        // its own section disabled, or one absent from a non-empty
        // `enabled_plugins`, was hardened by a command that had already
        // stopped showing it in a scan.
        if !hardener_config.is_plugin_enabled(id_str) {
            if !quiet {
                output::status(format, &format!("Skipping (disabled): {id_str}"));
            }
            skipped.push(plugin_id.clone());
            continue;
        }

        let plugin_config = hardener_config.get_plugin_config(id_str);
        let metadata = plugin.metadata();

        if !quiet {
            let verb = if dry_run { "Validating" } else { "Applying" };
            output::status(format, &format!("{verb}: {}", metadata.plugin_name));
        }

        if dry_run {
            match plugin.validate(&ctx, plugin_config).await {
                Ok(report) => {
                    // A dry run that could not validate is not a clean dry
                    // run. Without this, an unreadable config renders as
                    // "0 change(s) to apply" and exits 0, so the operator is
                    // told the host needs nothing when it was never read.
                    if report.has_blocking_issue() {
                        had_failure = true;
                    }
                    validation_reports.push(report);
                }
                Err(e) => {
                    had_failure = true;
                    if !quiet {
                        output::error(
                            format,
                            &format!("Validation failed for {}: {e}", metadata.plugin_name),
                        );
                    }
                }
            }
        } else {
            let applied = plugin.apply(&mut ctx, plugin_config).await;

            // Recorded here, per plugin and before the result is sorted into a
            // success or a failure, so no shape of failure can miss the trail.
            // The loop that used to do this after the fact saw only the plugins
            // that returned a result, and handed the failed ones to a writer
            // that refuses failures.
            if let Some(logger) = ctx.audit_logger() {
                let outcome = match &applied {
                    Ok(result) if result.apply_success => Ok(()),
                    Ok(result) => Err(result
                        .failure_reason()
                        .unwrap_or_else(|| "no reason given".to_string())),
                    Err(e) => Err(e.to_string()),
                };
                record_outcome(
                    logger,
                    ActionType::Apply,
                    metadata.plugin_name.clone(),
                    outcome,
                )
                .await;
            }

            match applied {
                Ok(result) => results.push((metadata, result)),
                Err(e) => {
                    had_failure = true;
                    if !quiet {
                        output::error(
                            format,
                            &format!("Failed to apply {}: {e}", metadata.plugin_name),
                        );
                    }
                    let failed = ApplyResult {
                        apply_plugin_id: plugin_id.clone(),
                        apply_success: false,
                        apply_changes: Vec::new(),
                        apply_checkpoint_id: None,
                        apply_error: Some(e.to_string()),
                    };
                    if matches!(e, HardeningError::ApplyRefused(_)) {
                        refused.push((metadata, failed));
                    } else {
                        errored.push((metadata, failed));
                    }
                }
            }
        }
    }

    if results.iter().any(|(_, r)| !r.apply_success) {
        had_failure = true;
    }

    ApplyHostResult {
        results,
        validation_reports,
        had_failure,
        skipped,
        errored,
        refused,
        audit: ctx.audit_logger().cloned(),
    }
}

/// Takes its audit logger rather than resolving one, as `scope::run_exclude`
/// beside it does and for the same reason: the name that resolved it answers
/// with this host's own trail, and a test calling this verb had no way to say
/// otherwise.
///
/// `login_target` is the `--ssh` target, for the fresh login check around an
/// apply that touches SSH or the firewall; `None` on this machine.
///
/// `timed_rollback` is `--confirm-within`: the ssh and firewall changes roll
/// back by themselves unless `hardener confirm` is run in time. An apply that
/// could not arm that afterwards is refused before it writes anything.
///
/// The eighth argument is what trips the lint, and a struct for a single call
/// site would be more machinery than the parameter is worth.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    plugin_filter: &[String],
    all: bool,
    dry_run: bool,
    format: OutputFormat,
    quiet: bool,
    config_path: Option<&std::path::PathBuf>,
    executor: Arc<dyn SystemExecutor>,
    audit: Option<AuditLogger>,
    login_target: Option<SshConfig>,
    timed_rollback: Option<TimedRollback>,
) -> Result<()> {
    // Must be privileged (on the target session, local or remote) to apply
    // changes. A dry run never reaches the gate, so it files nothing.
    if !dry_run {
        require_privilege(
            executor.as_ref(),
            audit.as_ref(),
            ActionType::Apply,
            format!("apply @ {}", executor.description()),
            "Root privileges required to apply hardening changes. \
             Use sudo (or connect as root with --ssh) or --dry-run.",
        )
        .await?;
    }

    if plugin_filter.is_empty() && !all {
        bail!("Specify plugins with --plugin or use --all to apply all plugins.");
    }

    // A path the operator named is load-bearing policy: it selects which
    // plugins write, the values they write and the violations deliberately left
    // alone, so failing over to defaults would harden this host against a
    // policy nobody asked for. Refuse instead, as `scan` and `report` already
    // do for the same flag. Without the flag a broken *default* config still
    // degrades to defaults, which is the behaviour that shipped.
    let hardener_config = match super::config_loader(config_path).load() {
        Ok(config) => config,
        Err(e) if config_path.is_some() => bail!("Config error: {e}"),
        Err(e) => {
            if !quiet {
                output::warning(&format, &format!("Config load failed, using defaults: {e}"));
            }
            HardenerConfig::default()
        }
    };

    let registry = create_plugin_registry();
    let plugins = registry.list()?;
    let plugin_ids: Vec<PluginId> = if all {
        plugins.iter().map(|m| m.plugin_id.clone()).collect()
    } else {
        super::plugin_filter::expand(&plugins, plugin_filter)?
    };

    if dry_run && !quiet {
        output::info(&format, "Dry run - no changes will be made");
    }

    // Before the checkpoint and before any plugin: an apply that finds out
    // afterwards that it cannot arm its rollback has already changed the host.
    if let Some(timed) = &timed_rollback
        && !dry_run
    {
        confirm::refuse_unless_armable(
            executor.as_ref(),
            &confirm::Request {
                over_ssh: login_target.is_some(),
                touches_remote_access: login::touches_remote_access(&plugin_ids, &hardener_config),
                process_is_root: timed.process_is_root,
            },
        )
        .await?;
    }

    let checkpoint = if dry_run {
        None
    } else {
        Some(checkpoint_manager_for_apply().await?)
    };
    // The session running this apply survives it, so only a fresh login shows
    // whether the next one works. One now is the baseline the one after is
    // judged against.
    let check_login = !dry_run && login::touches_remote_access(&plugin_ids, &hardener_config);
    let baseline = match login_target.as_ref() {
        Some(target) if check_login => {
            if !quiet {
                output::status(&format, "Checking that a fresh SSH login works first");
            }
            let baseline = login::Baseline {
                target,
                before: login::verify_login(target, executor.as_ref()).await,
            };
            if let Some(warning) = login::baseline_warning(&baseline) {
                output::warning(&format, &warning);
            }
            Some(baseline)
        }
        _ => None,
    };

    let result = apply_host(
        executor.clone(),
        &plugin_ids,
        dry_run,
        &hardener_config,
        checkpoint,
        audit,
        &format,
        quiet,
    )
    .await;

    // Exiting 0 having hardened nothing is a positive claim about the host that
    // this run has not earned. `scan` already refuses the same situation.
    if result.nothing_ran() {
        bail!(
            "Config disabled every selected plugin ({}). Nothing was applied. \
             Remove them from [global] disabled_plugins, set enabled = true in \
             their own section, or select a plugin the config enables.",
            result.skipped_list()
        );
    }

    // Armed before anything is printed, so the timer is running for as much
    // of the window as possible. Reported after the results, where it is the
    // last thing on the screen.
    let armed = match &timed_rollback {
        Some(timed) if !dry_run => {
            Some(confirm::arm_changes(timed.window, &result, executor.as_ref()).await)
        }
        _ => None,
    };

    if dry_run {
        output::validation_reports(&format, &result.validation_reports);
    } else {
        output::apply_results(&format, &result.outcomes().collect::<Vec<_>>());
    }

    if let (Some(armed), Some(timed)) = (armed, &timed_rollback) {
        confirm::report_armed(&format, timed.window, &result, armed).await?;
    }

    if check_login
        && login::check_after(
            &format,
            quiet,
            baseline.as_ref(),
            &result,
            executor.as_ref(),
        )
        .await
    {
        bail!("A fresh SSH login failed after the apply");
    }

    if result.had_failure {
        bail!("One or more plugins failed to apply");
    }

    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
