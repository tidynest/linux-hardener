#![cfg(test)]
//
// The module declaration that pulls this file in is already gated, so this
// inner attribute changes nothing about what is compiled. It is here so the
// file says what it is on its own terms: several validators decide test
// context by looking for `cfg(test)` in the file they are reading, and a test
// module that moved out of its source file would otherwise be judged as
// production code by every one of them.

//! Unit tests for the crate root.
//!
//! Split out of `lib.rs`. Unlike a root module that leans on `use super::*`,
//! this block already reached the crate through `crate::` and an absolute path,
//! so every import carried across unchanged.

use hardener_core::plugin::HardeningPlugin;

use crate::define_plugin;

// Use the macro to define a test plugin
define_plugin! {
    TestPlugin {
        id: "test-plugin",
        name: "Test Plugin",
        version: "0.1.0",
        description: "A test plugin for macro validation",
        category: Kernel,
        dependencies: [],
    }
}

#[test]
fn test_macro_generates_plugin() {
    // Create an instance
    let plugin = TestPlugin;

    // Test metadata
    let meta = plugin.metadata();
    assert_eq!(meta.plugin_id.to_string(), "test-plugin");
    assert_eq!(meta.plugin_name, "Test Plugin");
    assert_eq!(meta.plugin_version, "0.1.0");
    assert_eq!(
        meta.plugin_description,
        "A test plugin for macro validation"
    );

    // Test dependencies
    let deps = plugin.dependencies();
    assert_eq!(deps.len(), 0);
}

/// A checkpoint manager on a temporary database. With `open` false the database
/// is closed, so every checkpoint fails where it has to be stored.
async fn checkpoint_manager(open: bool) -> hardener_core::CheckpointManager {
    let dir = tempfile::tempdir().expect("tempdir");
    let pool = hardener_state::init_db(Some(&dir.path().join("checkpoints.db")))
        .await
        .expect("init_db");
    let signer = hardener_state::CheckpointSigner::new_with_path(&dir.path().join("test.key"))
        .expect("signer");
    if !open {
        pool.close().await;
    }
    // Keeps the directory for as long as the manager may use it.
    std::mem::forget(dir);
    hardener_core::CheckpointManager::new_with_signer(pool, signer).expect("manager")
}

/// The context an apply needs: `executor`, and a checkpoint manager.
pub(crate) async fn apply_context(
    executor: std::sync::Arc<dyn hardener_core::SystemExecutor>,
) -> hardener_core::Context {
    hardener_core::Context::with_executor_and_checkpoint(executor, checkpoint_manager(true).await)
}

/// A host every plugin has work on, with old backups for the three that prune
/// and without the two directories an apply creates.
fn host_with_work_for_every_plugin() -> hardener_core::MockExecutor {
    let mut host = hardener_core::MockExecutor::new()
        .with_command_exists("auditd", true)
        .with_command_exists("ufw", true)
        .with_file("/etc/ssh/sshd_config", "PermitRootLogin yes\n")
        .with_file("/etc/login.defs", "PASS_MAX_DAYS 99999\n");
    for prefix in [
        "/etc/ssh/sshd_config.backup.",
        "/etc/login.defs.backup-",
        "/etc/audit/rules.d/hardening.rules.backup.",
    ] {
        for stamp in 1784374759..1784374764 {
            host = host.with_file(&format!("{prefix}{stamp}"), "old\n");
        }
    }
    host
}

/// An apply that could not be rolled back must not start, in any plugin and
/// whether the manager is missing or cannot store what it captured.
///
/// Every registered plugin is asked, so a new one cannot skip the rule. The
/// updates plugin is the one exception, because its apply changes nothing.
/// The host is compared as a whole, and the commands are held to the ones that
/// only read, so a prune or a `mkdir` above the checkpoint fails this too.
#[tokio::test]
async fn an_apply_without_a_checkpoint_is_refused_and_changes_nothing() {
    const CHANGES_THE_HOST: [&str; 9] = [
        "rm",
        "mkdir",
        "cp",
        "chmod",
        "chown",
        "augenrules",
        "setenforce",
        "ufw",
        "systemctl",
    ];
    // The words a probe passes to the last two.
    const ONLY_READS: [&str; 5] = [
        "status",
        "is-enabled",
        "is-active",
        "show",
        "list-unit-files",
    ];

    let registry = crate::create_plugin_registry();
    let mut refused = 0;
    for metadata in registry.list().expect("the registry lists its plugins") {
        let id = metadata.plugin_id.as_str();
        if id == "updates-latency" {
            continue;
        }
        let plugin = registry
            .get(&metadata.plugin_id)
            .expect("the registry answers")
            .expect("a listed plugin is registered");

        for manager in [None, Some(checkpoint_manager(false).await)] {
            let missing = manager.is_none();
            let host = host_with_work_for_every_plugin();
            let files_before = host.files();
            let mut ctx = hardener_core::Context::with_executor(std::sync::Arc::new(host.clone()));
            if let Some(manager) = manager {
                ctx.set_checkpoint_manager(manager);
            }

            let refusal = match plugin.apply(&mut ctx, &Default::default()).await {
                Ok(result) => panic!("{id} applied without a checkpoint: {result:?}"),
                Err(refusal) => refusal,
            };
            assert!(
                matches!(
                    refusal,
                    hardener_common::error::HardeningError::ApplyRefused(_)
                ),
                "{id}: {refusal:?}"
            );
            let refusal = refusal.to_string();

            assert!(refusal.contains("nothing was changed"), "{id}: {refusal}");
            let remedy = if missing {
                "hardener apply"
            } else {
                "apply again"
            };
            assert!(refusal.contains(remedy), "{id}: {refusal}");
            assert!(refusal.contains("--dry-run"), "{id}: {refusal}");

            assert_eq!(host.files(), files_before, "{id} changed a file");
            for (program, args) in host.log().commands_executed {
                let reads = args.iter().any(|arg| ONLY_READS.contains(&arg.as_str()));
                assert!(
                    reads || !CHANGES_THE_HOST.contains(&program.as_str()),
                    "{id} ran {program} {args:?}"
                );
            }
            refused += 1;
        }
    }
    assert_eq!(refused, 16, "eight plugins, each refused in two ways");
}

/// The control for the test above: A scan and a dry run save nothing, so they
/// need no manager.
#[tokio::test]
async fn a_scan_and_a_dry_run_need_no_checkpoint_manager() {
    let registry = crate::create_plugin_registry();
    let ctx = hardener_core::Context::with_executor(std::sync::Arc::new(
        host_with_work_for_every_plugin(),
    ));
    let mut errors = Vec::new();
    for metadata in registry.list().expect("the registry lists its plugins") {
        let plugin = registry
            .get(&metadata.plugin_id)
            .expect("the registry answers")
            .expect("a listed plugin is registered");
        errors.extend(plugin.scan(&ctx, &Default::default()).await.err());
        errors.extend(plugin.validate(&ctx, &Default::default()).await.err());
    }
    assert!(
        !errors
            .iter()
            .any(|error| error.to_string().contains("checkpoint")),
        "asked for a checkpoint: {errors:?}"
    );
}

/// `coverage_for` returning `None` for a real plugin would silently strip
/// that plugin's controls from the failure path, handing them back the Pass
/// this table exists to prevent. A new plugin must therefore appear here,
/// and this test is what says so.
#[test]
fn every_registered_plugin_declares_its_coverage() {
    let registry = crate::create_plugin_registry();
    let registered = registry.list().expect("the registry lists its plugins");
    // A registry that listed nothing would satisfy "every registered plugin
    // declares its coverage" by having none, which is the reassuring answer a
    // check that cannot reach the question always gives.
    assert!(
        registered.len() >= 9,
        "the registry listed fewer than the 9 plugins this workspace registers, so the loop below covers less than it was written to; an emptiness guard would pass on a registry down to one"
    );
    for metadata in registered {
        assert!(
            crate::coverage_for(metadata.plugin_id.as_str()).is_some(),
            "plugin '{}' is registered but absent from coverage_table",
            metadata.plugin_id.as_str()
        );
    }
}

/// A clean plugin's pass is labelled from `plugin_reads`, so a registered
/// plugin left at `Unknown` passes with no label and the operator cannot tell
/// whether a reload is due. The macro scaffold above is not registered and
/// keeps `Unknown`, which is the one place that is right.
#[test]
fn every_registered_plugin_states_what_its_checks_read() {
    let registered = crate::create_plugin_registry()
        .list()
        .expect("the registry lists its plugins");
    assert!(
        registered.len() >= 9,
        "the registry listed fewer than the 9 plugins this workspace registers, so the loop below covers less than it was written to; an emptiness guard would pass on a registry down to one"
    );
    for metadata in registered {
        assert_ne!(
            metadata.plugin_reads,
            hardener_core::plugin::StateSource::Unknown,
            "plugin '{}' does not say which state of the host it reads",
            metadata.plugin_id.as_str()
        );
    }
}

/// A plugin the registry lists but `get_plugin_config` does not name falls
/// through to one shared empty default whose `enabled` is `true`. The
/// operator's `enabled = false`, directive overrides and policy exceptions
/// for that plugin are then read as absent rather than as unroutable, so
/// the plugin runs unconfigured, applies baseline values the operator
/// overrode, and reports the deviations its exceptions document as
/// violations.
///
/// The routing is a hand-written match over nine literals because
/// `HardenerConfig` names its sections as struct fields, leaving nothing to
/// derive it from; the registry is the only thing that can say the match is
/// complete. `hardener-core` cannot see the registry, which is why this
/// guard lives here rather than beside the code it guards.
#[test]
fn every_registered_plugin_routes_to_its_own_config_section() {
    let config = hardener_core::HardenerConfig::default();
    // Every unroutable id gets the one shared static, so identity with it
    // is precisely the fell-through state and nothing else.
    let fallback = config.get_plugin_config("no-plugin-answers-to-this-id");

    let registered = crate::create_plugin_registry()
        .list()
        .expect("the registry lists its plugins");
    assert!(
        registered.len() >= 9,
        "the registry listed fewer than the 9 plugins this workspace registers, so the loop below covers less than it was written to; an emptiness guard would pass on a registry down to one"
    );
    for metadata in registered {
        let id = metadata.plugin_id.as_str();
        assert!(
            !std::ptr::eq(config.get_plugin_config(id), fallback),
            "plugin '{id}' is registered but HardenerConfig::get_plugin_config \
             does not route it, so its configuration is silently ignored"
        );
    }
}

/// `HARDENER_ENABLED_PLUGINS` and `HARDENER_DISABLED_PLUGINS` are checked
/// against `ConfigLoader::KNOWN_PLUGIN_IDS`, a hand-written list of nine
/// literals, for the same reason the config routing above is hand-written:
/// `hardener-core` cannot depend on the crate that holds the registry, so it
/// cannot ask. This is the guard that asks on its behalf.
///
/// Set equality both ways, not a subset. An id the list is missing is an
/// operator refused the plugin they named; an id the list has and the registry
/// does not is an env var that accepts a plugin nothing will ever run.
///
/// It is the last hand-written copy of this set. The desktop's two lists were
/// deleted when `validate_plugin_ids` began deriving from the registry, and the
/// short-id rule they encoded is `plugin_id_named_by`.
#[test]
fn known_plugin_ids_are_the_registry_ids() {
    use std::collections::BTreeSet;

    let registered: BTreeSet<String> = crate::create_plugin_registry()
        .list()
        .expect("the registry lists its plugins")
        .iter()
        .map(|m| m.plugin_id.as_str().to_string())
        .collect();
    let declared: BTreeSet<String> = hardener_core::ConfigLoader::KNOWN_PLUGIN_IDS
        .iter()
        .map(|id| (*id).to_string())
        .collect();

    assert_eq!(
        registered, declared,
        "the plugin ids the env vars accept and the ids the registry runs must be the same set"
    );
}

#[test]
fn compliance_coverage_spans_multiple_frameworks() {
    use std::collections::HashSet;
    let coverage = crate::compliance_coverage();
    assert!(!coverage.is_empty(), "plugins must declare coverage");

    // Entries are deduplicated by (framework, control_id).
    let unique: HashSet<_> = coverage
        .iter()
        .map(|m| (m.compliance_framework, m.compliance_control_id.as_str()))
        .collect();
    assert_eq!(
        unique.len(),
        coverage.len(),
        "coverage must be deduplicated"
    );

    // CIS is fully wired; at least one non-CIS framework must also be covered
    // or the multi-framework reports would all collapse to manual review.
    let frameworks: HashSet<_> = coverage.iter().map(|m| m.compliance_framework).collect();
    assert!(
        frameworks.len() >= 2,
        "coverage must span multiple frameworks"
    );
}

/// The 11 curated CIS controls wired off ManualReview in the
/// 2026-06-29 CIS-coverage work must all reach `compliance_coverage()`.
/// Each is a catalogued control, so its presence here flips it to Pass/Fail.
#[test]
fn newly_wired_cis_controls_are_all_covered() {
    use hardener_common::types::ComplianceFramework;
    let required = [
        "6.1.2", "6.1.3", "6.1.4", "6.1.5", // permissions
        "3.2.2", "3.2.3", "3.2.4",   // kernel
        "2.1.1",   // services (xinetd)
        "3.4.1.1", // firewall
        "5.3.2", "5.3.3", // pam
    ];
    let covered: Vec<String> = crate::compliance_coverage()
        .into_iter()
        .filter(|m| m.compliance_framework == ComplianceFramework::CIS)
        .map(|m| m.compliance_control_id)
        .collect();
    for id in required {
        assert!(
            covered.contains(&id.to_string()),
            "CIS {id} missing from coverage"
        );
    }
}

mod backup_pruning {
    use std::sync::Arc;

    use hardener_common::executor::SystemExecutor;
    use hardener_core::{CommandOutput, Context, MockExecutor};

    use crate::{BACKUPS_KEPT, prune_timestamped_backups};

    fn succeeding() -> CommandOutput {
        CommandOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        }
    }

    /// The oldest go and the newest stay, and the sort that decides which is
    /// which is a text sort over the whole name.
    ///
    /// Asserted on which paths `rm` was given rather than on how many, because
    /// "the surplus was removed" is equally true of a prune that removed the
    /// newest ones.
    ///
    /// The two shapes in the fixture are both real. `/etc/ssh` on the
    /// development host holds `sshd_config.backup.1763680168` beside
    /// `sshd_config.backup.20251209_012340`: the plugin wrote unix seconds
    /// before it wrote a formatted stamp, and both are still there. A text sort
    /// orders those correctly for as long as unix seconds are ten digits
    /// beginning with a 1 and formatted stamps begin with a 2, which is until
    /// the year 2033. Neither shape is generated any more; both are still on
    /// disk to be removed.
    #[tokio::test]
    async fn the_newest_backups_are_kept_and_the_rest_removed() {
        let prefix = "/etc/ssh/sshd_config.backup.";
        let doomed = ["1763680168", "20251209_012340"];
        let kept = ["20260718_112302", "20260810_120000", "20260810_120001"];

        let mut executor = MockExecutor::new().with_command_program("rm", succeeding());
        for stamp in kept.iter().chain(doomed.iter()) {
            executor = executor.with_file(&format!("{prefix}{stamp}"), "Port 22\n");
        }
        let executor = Arc::new(executor);
        let ctx = Context::with_executor(executor.clone() as Arc<dyn SystemExecutor>);

        prune_timestamped_backups(&ctx, prefix, BACKUPS_KEPT).await;

        let log = executor.log();
        let (_, args) = log
            .commands_executed
            .iter()
            .find(|(program, _)| program == "rm")
            .expect("a directory over the retention limit must be pruned");
        for stamp in doomed {
            let path = format!("{prefix}{stamp}");
            assert!(
                args.contains(&path),
                "the older backup {path} must be removed, got: {args:?}"
            );
        }
        for stamp in kept {
            let path = format!("{prefix}{stamp}");
            assert!(
                !args.contains(&path),
                "the newest {BACKUPS_KEPT} backups must be kept, but {path} was removed: {args:?}"
            );
        }
    }

    /// The file being backed up, and anything else sharing the directory, is
    /// not a backup. The prefix is the whole of what makes a path a candidate.
    ///
    /// The same fixture proves the count guard: five files sit in the
    /// directory and two of them are backups, so a prune counting entries
    /// rather than backups would be over its limit and delete something.
    #[tokio::test]
    async fn only_paths_carrying_the_prefix_are_candidates() {
        let executor = Arc::new(
            MockExecutor::new()
                .with_command_program("rm", succeeding())
                .with_file("/etc/ssh/sshd_config.backup.20260718_112302", "Port 22\n")
                .with_file("/etc/ssh/sshd_config.backup.20260810_120000", "Port 22\n")
                .with_file("/etc/ssh/sshd_config", "Port 22\n")
                .with_file("/etc/ssh/ssh_config", "Host *\n")
                .with_file("/etc/ssh/sshd_config.d/10-hardening.conf", "Port 22\n"),
        );
        let ctx = Context::with_executor(executor.clone() as Arc<dyn SystemExecutor>);

        prune_timestamped_backups(&ctx, "/etc/ssh/sshd_config.backup.", BACKUPS_KEPT).await;

        let log = executor.log();
        assert!(
            !log.commands_executed
                .iter()
                .any(|(program, _)| program == "rm"),
            "a directory holding fewer backups than the retention limit must not be \
             pruned at all, but rm ran: {:?}",
            log.commands_executed
        );
    }
}

/// Shared by every plugin's own coverage-invariant test.
///
/// The invariant is the one the whole #159/#166/#167 defect class violates: a
/// plugin declares a control in `coverage()`, some host state makes the finding
/// that reaches it unraisable, nothing records that, and
/// `hardener-compliance`'s generator passes the control on the absence of a
/// finding alone. The generator cannot see `scan_success`, so a plugin that
/// fails outright with no unchecked entries passes its whole catalogue.
///
/// `always_answerable` is the deliberate escape hatch, and it is checked in
/// both directions. A control belongs there only when the plugin can answer it
/// on every host it runs on: the MAC plugin's presence control is the model,
/// since "is a MAC system installed" is answered by the very absence that makes
/// the enforcement controls unevaluable. An id listed there that `coverage()`
/// no longer declares fails too, so the list cannot rot into a set of excuses
/// for controls nobody checks any more.
///
/// Both inputs are asserted non-empty. That is the vacuity guard: a plugin
/// covering nothing, or a builder yielding nothing, would otherwise satisfy
/// this without asserting anything at all.
pub(crate) fn assert_every_covered_control_is_reportable(
    plugin: &str,
    covered: &[hardener_types::ComplianceMapping],
    reportable: &[hardener_core::plugin::UncheckedCheck],
    always_answerable: &[&str],
) {
    assert!(
        !covered.is_empty(),
        "{plugin} declares no coverage, so the check below would assert nothing"
    );
    assert!(
        !reportable.is_empty(),
        "{plugin} produced no unchecked entries to check against, so the check \
         below would assert nothing"
    );

    let mut reachable: std::collections::HashSet<&str> = reportable
        .iter()
        .flat_map(|entry| &entry.unchecked_compliance)
        .map(|mapping| mapping.compliance_control_id.as_str())
        .collect();
    reachable.extend(always_answerable.iter().copied());

    let covered_ids: std::collections::HashSet<&str> = covered
        .iter()
        .map(|mapping| mapping.compliance_control_id.as_str())
        .collect();

    let unreportable: Vec<&str> = covered_ids
        .iter()
        .copied()
        .filter(|id| !reachable.contains(id))
        .collect();
    assert!(
        unreportable.is_empty(),
        "{plugin} declares these controls assessed, and no unchecked entry maps \
         them, so a host where their evidence is unreachable passes them \
         silently: {unreportable:?}"
    );

    let stale: Vec<&&str> = always_answerable
        .iter()
        .filter(|id| !covered_ids.contains(**id))
        .collect();
    assert!(
        stale.is_empty(),
        "{plugin} excuses these controls from needing an unchecked route, but no \
         longer declares them covered at all: {stale:?}"
    );
}
