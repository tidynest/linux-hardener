# Linux Hardener - File Map

**Last Updated**: 2026-12-26

This document lists all source files with their purpose and key exports.

---

## hardener-types (WASM-Compatible Shared Types)

| File | Purpose | Key Exports |
|------|---------|-------------|
| `src/lib.rs` | All shared type definitions | `PluginId`, `Severity`, `FindingCategory`, `ComplianceFramework`, `ComplianceMapping`, `ControlStatus`, `FindingPolicyException`, `PluginMetadata`, `ScanResult`, `Finding`, `UncheckedCheck`, `ApplyResult`, `Change`, `ChangeType`, `ValidationReport`, `ValidationIssue`, `ComplianceReport`, `ControlResult`, `ComplianceSummary`, `ConfigSummary`, `FleetHostScan`, `FleetHostStatus`, `SeverityTallies`, `ComplianceProfile`, `profile_label()` |
| `src/checkpoint.rs` | Checkpoint and scan-session types shared by the Tauri backend and the Leptos frontend. Hand-mirrored in `hardener-ui/src/types.rs` until #157; two fields fell through that copy (`system_unreadable` in #156, `checkpoint_verified` in #157) because the mirror sat outside the tree `validate_gui_mock_fixtures.py` resolves | `CheckpointInfo`, `CheckpointList`, `CheckpointDetail`, `CheckpointFileInfo`, `ScanSessionInfo` |
| `src/config_picker.rs` | Config file picker types | `ConfigSummary`, WASM-safe validation results for config file picker |
| `src/remote.rs` | Remote SSH scanning types | `RemoteHostProfile`, `HostsConfig`, `RemoteConnectionStatus`, `RemoteConnectionInfo` |
| `src/time.rs` | The only module that names the time library. Writes and reads timestamps in the bytes chrono gave 1.9.1, through the `rfc3339` serde adaptor and the named strftime patterns; the clock and the machine's time zone sit behind the `clock` feature, which the WASM interface leaves off | `Timestamp`, `Date`, `Zoned`, `REPORT_STAMP`, `FILE_STAMP_UNDERSCORE`, `FILE_STAMP_HYPHEN`, `MINUTE_STAMP`, `from_unix_seconds()`, `utc_zoned()`, `unix_seconds()`, `date_utc()`, `format_utc()`, `parse_iso_date()`, `add_months()`, `rfc3339`; with `clock`: `now()`, `now_unix_seconds()`, `today_utc()`, `today_local()`, `format_local()` |
| `src/scheduler.rs` | Scheduler UI types | `SchedulerUiConfig`, `NotificationUiConfig`, `EmailUiConfig`, `WebhookUiConfig` (converted to the on-disk endpoint list by the private `WebhookWire`), `TestNotificationResult` |
| `src/tests.rs` | Unit tests for the crate root, seven modules split out of `lib.rs` | Test-only; a child of the crate root, so it still reaches private items |
| `src/remote/tests.rs` | Unit tests for `src/remote.rs` | Test-only; `super` resolves to `crate::remote`, so its imports carried across unchanged |
| `src/time/tests.rs` | Unit tests for `src/time.rs`. Every literal is what chrono gave for the same input, checked side by side against chrono 0.4.42. The crate takes itself as a dev-dependency with `clock` on, so the workspace run tests the clock functions; the local-time test runs this binary as a child under each `TZ` it needs, so it never depends on the host's zone | Test-only; names no chrono API, so the tests survive chrono's removal from this crate |
| `tests/time_library_guard.rs` | Integration test with one test, `only_this_crate_names_the_time_library`. Reads every other crate's `.rs` files and `Cargo.toml` as text, skipping `target`, `node_modules`, `dist` and `gen`, and fails on any line that names `jiff` or `chrono` outside this crate. It also fails if it visited fewer than eight crate directories or read fewer than 200 files, so a wrong path cannot pass by finding nothing. Standard library only | Test-only; a text scan, so it needs no build of the crates it reads |
| `src/scheduler/tests.rs` | Unit tests for `src/scheduler.rs` | Test-only; `super` resolves to `crate::scheduler`, so the private webhook wire types stay reachable. Uses `toml` as a dev-dependency, because the webhook config's subject is the shape it takes in a TOML file |

### Key Types (lib.rs)

```rust
// Core identifiers
pub struct PluginId(String);

// Severity levels (ordered)
pub enum Severity { Info, Low, Medium, High, Critical }

// Finding categories
pub enum FindingCategory { Audit, Authentication, Cryptography, FileSystem, Kernel, MandatoryAccessControl, Network, Services }

// Compliance frameworks
pub enum ComplianceFramework { CIS, HIPAA, ISO27001, NIST, PCIDSS, STIG, GDPR, SOC2, NIST800171, FedRAMP }

// Scan/Apply results
pub struct ScanResult { scan_plugin_id, scan_success, scan_findings, scan_unchecked, scan_duration_us, scan_error, scan_skipped }
pub struct ApplyResult { apply_plugin_id, apply_success, apply_changes, apply_checkpoint_id, apply_error }
pub struct Finding { finding_id, finding_title, finding_severity, ... }
pub struct UncheckedCheck { unchecked_check_id, unchecked_title, unchecked_category, unchecked_reason, unchecked_blocker, unchecked_compliance }
pub enum UncheckedBlocker { Privilege, Environment, Unknown }
pub fn unchecked_summary(...)  // the one roll-up line every CLI renderer prints
pub struct UncheckedTally { total, needing_privilege }  // and privilege_would_help()

// Compliance report types
pub struct ComplianceReport { report_framework, report_profile, report_generated_at, report_controls, report_summary }
pub struct ControlResult { control_id, control_title, control_section, control_status, control_findings }
pub struct ComplianceSummary { summary_total_controls, summary_passing, summary_failing, ... }

// Fleet scan types
pub enum FleetHostStatus { Ok, Failed(String) }
pub struct SeverityTallies { critical, high, medium, low, info: u32 }
pub struct FleetHostScan { host_name: String, status: FleetHostStatus, tallies: SeverityTallies, scan_results: Vec<ScanResult>, compliance: Vec<FleetFrameworkPosture>, profile: ComplianceProfile }
```

---

## hardener-cli (CLI Binary)

| File | Purpose | Key Exports/Functions |
|------|---------|----------------------|
| `src/main.rs` | Entry point, command routing | `main()` |
| `src/cli.rs` | Clap argument definitions | `Cli`, `Command`, `BatchAction`, `CheckpointAction`, `DaemonAction`, `ExceptionAction`, `HistoryAction`, `SystemdAction`, `AuditAction`, `ScopeAction`, `GlobalFormat`, `ScanMode`, `SeverityFilter`, `SshRefusal`; re-exports `OutputFormat` from `hardener-compliance` |
| `src/output.rs` | Output formatting utilities | `status()`, `info()`, `error()`, `warning()`, `scan_results()`, `scan_timings()`, `apply_results()`, `plugin_list()`, `checkpoint_list()`, `checkpoint_created()`, `checkpoint_deleted()`, `checkpoint_repair()`, `checkpoint_details()`, `audit_chain()`, `rollback_result()`, `validation_reports()` |
| `src/commands/mod.rs` | Command module exports | - |
| `src/commands/scan.rs` | Scan command implementation | `run()`, `persist_scan_session()` |
| `src/commands/plugin_filter.rs` | Shared `--plugin` filter resolution, so `scan`, `apply` and `batch` agree on which names are valid and what order they run in. A filter entry naming no plugin is refused rather than dropped, which is what let `apply -p services` harden nothing and exit 0 | `matches()`, `validate()`, `expand()` |
| `src/commands/apply.rs` | Apply command implementation | `run()` |
| `src/commands/apply/login.rs` | The fresh SSH login check around an apply over SSH (#238): which applies need it, the baseline, the check after, its report and audit entry | `touches_remote_access()`, `verify_login()`, `baseline_warning()`, `login_after()`, `check_after()` |
| `src/commands/audit.rs` | `hardener audit verify`: walks the audit log's hash chain without opening a logger, and fails when it does not hold | `verify()` |
| `src/commands/checkpoint.rs` | Checkpoint management | `list()`, `create()`, `show()`, `delete()`, `repair()`, `rollback()` |
| `src/commands/confirm.rs` | The timed rollback (#239): reads `--confirm-within`, refuses an apply that could not be armed, arms one transient systemd timer per `ssh` or `firewall` checkpoint, and `hardener confirm` stops them | `parse_window()`, `refuse_unless_armable()`, `arm_args()`, `armable_checkpoints()`, `arm()`, `report_armed()`, `disarm()`, `run()` |
| `src/commands/plugins.rs` | List plugins command | `run()` |
| `src/commands/report.rs` | Compliance report generation | `run()` |
| `src/commands/report_wizard.rs` | Interactive report wizard | `run()`. Every line it prints goes to stderr, where `dialoguer` puts its prompts; the single `writeln!` to stdout is the report body |
| `src/commands/daemon.rs` | Daemon management commands | `start()`, `run_once()`, `status()` |
| `src/commands/systemd.rs` | Systemd unit file commands. `install` and `uninstall` go through `hardener-core`'s shared writer, so a unit file is replaced whole rather than rewritten in place and both directions file an audit entry: a timer running `hardener scan` as root is host state, and its removal is the direction that reports itself least. `generate --output-dir` is deliberately outside that, since it writes to a directory the operator named rather than to a unit path | `generate()`, `install()`, `uninstall()`, `status()`, `unit_audit()`, `unit_dir_for()`, `scope_name()` |
| `src/commands/history.rs` | Scan history commands | `list()`, `show()`, `export()`, `trends()`, `regressions()` |
| `src/commands/batch.rs` | Multi-host concurrent scan/report/apply/rollback commands | `run()`, `run_report()`, `run_apply()`, `run_rollback()`, `BatchOptions`, `BatchReportOptions`, `BatchApplyOptions`, `BatchRollbackOptions`, `resolve_and_scan()`, `run_on_all()` |
| `src/ssh_config.rs` | SSH connection config helper | `SshConnectionConfig` |
| `src/commands/state.rs` | Shared state initialisation (DB + signing key paths) | `get_checkpoint_manager()`, `get_audit_logger()`, `effective_user()` |
| `src/commands/privilege.rs` | Shared privilege probe for mutating commands; asks the executor session (`id -u` / `sudo -n`) so `--ssh` targets gate correctly | `is_privileged()` |
| `src/commands/exception.rs` | `hardener exception add`/`remove`: pins the value a live scan reports for a keyed finding, then writes or removes the exception table for it via `document`. `add` refuses a key the scan did not itself produce (`pin_from_findings`), so a crafted key over IPC can never reach the file | `AddOptions`, `RemoveOptions`, `pin_from_findings()`, `add()`, `remove()`, `exception_details()`, and re-exports of `WriteAudit` and `write_atomically()` |
| `src/commands/exception/document.rs` | Pure TOML-text edits of one `[<section>.exceptions."<key>"]` table, `toml_edit`-based so an operator's comments, formatting and unrelated sections survive the write untouched (the reason `save_scheduler_config` at `src-tauri/src/commands/scheduler.rs` already gives). No file IO, no scanning, no clap: those live in `exception.rs`. A freshly created `exceptions` table is marked implicit, so it contributes no empty `[<section>.exceptions]` header of its own | `upsert_exception()`, `remove_exception()` |
| `src/commands/scope.rs` | `hardener scope exclude`/`include`: writes one `[compliance.not_applicable.<framework>."<control>"]` table through `toml_edit`, for the same reason `exception/document.rs` gives, and files one audit entry beside it. Validation runs before the write, because an exclusion raises a score by leaving its denominator: an unparseable framework id, an empty reason and, where a curated catalogue exists to check against, an unknown control id are all refused first | `run_exclude()`, `run_exclude_to()`, `run_include()`, `run_include_to()`, `unknown_control_refusal()`, `inert_exclusion_advisory()`, `upsert_exclusion()`, `remove_exclusion()` |
| `src/cli/tests.rs` | Unit tests for `src/cli.rs`, 44 tests of argument parsing | Test-only; `super` resolves to `crate::cli`, so its imports carried across unchanged |
| `src/output/tests.rs` | Unit tests for `src/output.rs`, 56 tests of the renderers | Test-only; `super` resolves to `crate::output`, so its imports carried across unchanged |
| `src/ssh_config/tests.rs` | Unit tests for `src/ssh_config.rs` | Test-only; `super` resolves to `crate::ssh_config`, so its imports carried across unchanged |
| `src/commands/scan/tests.rs` | Unit tests for `src/commands/scan.rs` | Test-only; `super` resolves to `crate::commands::scan`, so its imports carried across unchanged |
| `src/commands/plugin_filter/tests.rs` | Unit tests for `src/commands/plugin_filter.rs` | Test-only; `super` resolves to `crate::commands::plugin_filter`, so its imports carried across unchanged |
| `src/commands/apply/tests.rs` | Unit tests for `src/commands/apply.rs` | Test-only; `super` resolves to `crate::commands::apply`, so its imports carried across unchanged |
| `src/commands/confirm/tests.rs` | Unit tests for `src/commands/confirm.rs`, 19 tests | Test-only: the window's bounds, the unit name, the exact `systemd-run` arguments, each refusal, the order two timers run in, and `confirm` on a timer that is not waiting |
| `src/commands/audit/tests.rs` | Unit tests for `src/commands/audit.rs` | Test-only: an intact log verifies, a broken chain fails the command and names the line, a missing log is an error and is not created |
| `src/commands/report/tests.rs` | Unit tests for `src/commands/report.rs` | Test-only; `super` resolves to `crate::commands::report`, so its imports carried across unchanged |
| `src/commands/systemd/tests.rs` | Unit tests for `src/commands/systemd.rs`, 20 tests | Test-only; `super` resolves to `crate::commands::systemd`. `unit_dir_for`, the root check and `LocalExecutor` stay outside what is driven; `status` still spawns `systemctl` itself and only its stream join is asserted |
| `src/commands/report_wizard/tests.rs` | Unit tests for `src/commands/report_wizard.rs` | Test-only; `super` resolves to `crate::commands::report_wizard`, so its imports carried across unchanged |
| `src/commands/history/tests.rs` | Unit tests for `src/commands/history.rs` | Test-only; `super` resolves to `crate::commands::history`, so its imports carried across unchanged |
| `src/commands/batch/tests.rs` | Unit tests for `src/commands/batch.rs`, 95 tests | Test-only; `super` resolves to `crate::commands::batch`, so its imports carried across unchanged |
| `src/commands/checkpoint/tests.rs` | Unit tests for `src/commands/checkpoint.rs` | Test-only; `super` resolves to `crate::commands::checkpoint`, so its imports carried across unchanged |
| `src/commands/state/tests.rs` | Unit tests for `src/commands/state.rs` | Test-only; `super` resolves to `crate::commands::state`, so its imports carried across unchanged |
| `src/commands/privilege/tests.rs` | Unit tests for `src/commands/privilege.rs` | Test-only; `super` resolves to `crate::commands::privilege`, so its imports carried across unchanged |
| `src/commands/exception/document/tests.rs` | Unit tests for `src/commands/exception/document.rs`, 9 tests | Test-only; `super` resolves to `crate::commands::exception::document`, so its imports carried across unchanged |
| `src/commands/scope/tests.rs` | Unit tests for `src/commands/scope.rs`, 19 tests | Test-only; `super` resolves to `crate::commands::scope`. The tests drive the `_to` variants, which exist so the audit log and the config can be pointed at a temporary directory; `run_exclude`/`run_include` differ from them only in resolving those paths |
| `src/commands/exception/tests.rs` | Unit tests for `src/commands/exception.rs`, 13 tests | Test-only; `super` resolves to `crate::commands::exception`, so its imports carried across unchanged |

---

## hardener-core (Plugin Framework)

| File | Purpose | Key Exports |
|------|---------|-------------|
| `src/lib.rs` | Module exports, feature flags | Re-exports all public types |
| `src/plugin.rs` | Core plugin trait and types | `HardeningPlugin`, `Finding`, `ScanResult`, `ApplyResult` |
| `src/context.rs` | Execution context | `Context`, `PluginAuditEntry` |
| `src/plugin_manager.rs` | Plugin orchestration | `PluginManager` |
| `src/registry.rs` | Plugin registration | `PluginRegistry` |
| `src/config.rs` | Configuration structs | `HardenerConfig`, `GlobalConfig`, `PluginConfig`, `PasswordPolicy`, `PolicyException` |
| `src/config/scope.rs` | The `[compliance]` schema: controls declared not applicable to this system, so they leave the score's denominator rather than counting against it as `ManualReview`. Holds the review-interval table (twelve months for every framework, sourced per framework in the module header), the expiry arithmetic and the host-targeting predicate | `ScopeExclusion`, `ComplianceConfig`, `default_review_months()`, `review_deadline()`, `is_valid_on()`, `covers_host()` |
| `src/config_loader.rs` | Config loading and merging | `ConfigLoader` |
| `src/testing.rs` | MockPlugin builder for tests | `MockPlugin` |
| `src/config_validation.rs` | Config directive validation at load time | `validate_config()`, per-plugin validators (kernel, SSH, firewall, PAM, permissions) |
| `src/executor/mod.rs` | Re-exports executor abstraction from `hardener-common` | `SystemExecutor`, `CommandOutput`, `FileMetadata`, `MockExecutor` |
| `src/executor/local.rs` | Local file/command operations | `LocalExecutor` |
| `src/executor/ssh.rs` | SSH remote operations | `SshExecutor`, `SshConfig` |
| `src/executor/login_check.rs` | A fresh `ssh` login sharing no connection, under a time budget, classified from ssh's own log and judged against a baseline (#238) | `check_fresh_login()`, `classify_login()`, `judge_against_baseline()` |
| `src/inventory.rs` | Shared host-inventory persistence: the one definition of where `~/.config/linux-hardener/hosts.toml` lives, read and written by both the CLI `batch` command and the desktop backend. The `HostsConfig` it moves is defined in `hardener-types`, not here. Writing goes through `config_write`, so a host joining or leaving the fleet is atomic and recorded; the audit descriptor is mandatory because only the caller knows which it was | `default_path()`, `load()`, `save_audited()` |
| `src/config_write.rs` | The one way this project writes a configuration file, and the one place it decides where this host's audit trail lives. `write_atomically` takes a `WriteAudit` and files the entry itself, so a config write that records nothing does not compile | `WriteAudit`, `write_atomically()`, `remove_file_audited()`, `read_or_empty()`, `effective_user()`, `audit_logger()`, `audit_log_path()`, `get_audit_logger()`, `logger_at()` |
| `src/config/tests.rs` | Unit tests for `src/config.rs` | Test-only; `super` resolves to `crate::config` |
| `src/config/scope/tests.rs` | Unit tests for `src/config/scope.rs`, 20 tests | Test-only; `super` resolves to `crate::config::scope` |
| `src/config_loader/tests.rs` | Unit tests for `src/config_loader.rs` | Test-only; `super` resolves to `crate::config_loader` |
| `src/config_validation/tests.rs` | Unit tests for `src/config_validation.rs` | Test-only; `super` resolves to `crate::config_validation` |
| `src/context/tests.rs` | Unit tests for `src/context.rs` | Test-only; `super` resolves to `crate::context`. `PluginAuditEntry::current_timestamp` is private, so `tests/context_tests.rs` cannot reach it |
| `src/plugin/tests.rs` | Unit tests for `src/plugin.rs` | Test-only; `super` resolves to `crate::plugin` |
| `src/inventory/tests.rs` | Unit tests for `src/inventory.rs` | Test-only; `super` resolves to `crate::inventory` |
| `src/config_write/tests.rs` | Unit tests for `src/config_write.rs`, 13 tests: the mode preservation and new-file arms of the writer, both arms of `read_or_empty`, the entry a successful write files, the entry a failed write files while the cause still reaches the caller, a write with no logger still landing, and the two audit-directory tests that moved here from `hardener-cli` with the function they exercise | Test-only; `super` resolves to `crate::config_write` |
| `src/executor/local/tests.rs` | Unit tests for `src/executor/local.rs`, 19 of them | Test-only; `super` resolves to `crate::executor::local` |
| `src/executor/ssh/tests.rs` | Unit tests for `src/executor/ssh.rs` | Test-only; `super` resolves to `crate::executor::ssh` |
| `src/executor/login_check/tests.rs` | Unit tests for `src/executor/login_check.rs`, including real `ssh` runs against a listener that never answers and a closed port | Test-only; `super` resolves to `crate::executor::login_check` |

### Key Trait (plugin.rs)

```rust
#[async_trait]
pub trait HardeningPlugin: Send + Sync {
    fn metadata(&self) -> PluginMetadata;
    fn dependencies(&self) -> Vec<PluginId>;
    async fn scan(&self, ctx: &Context, config: &PluginConfig) -> Result<ScanResult>;
    async fn apply(&self, ctx: &mut Context, config: &PluginConfig) -> Result<ApplyResult>;
    fn reloads_for_path(&self, path: &Path) -> bool { false }
    async fn reload_after_rollback(&self, ctx: &Context, removed: &[PathBuf]) -> Result<Option<String>> { Ok(None) }
    // No default body since #142: every plugin must answer, so a ninth cannot
    // inherit an empty vector, which every renderer reads as "everything
    // checkable came back".
    async fn divergences_after_rollback(&self, ctx: &Context, restored: &[PathBuf]) -> Vec<RollbackDivergence>;
    async fn validate(&self, ctx: &Context, config: &PluginConfig) -> Result<ValidationReport>;
}
```

---

## hardener-common (Shared Utilities)

| File | Purpose | Key Exports |
|------|---------|-------------|
| `src/lib.rs` | Module exports | Re-exports |
| `src/types.rs` | Re-exports from hardener-types | `pub use hardener_types::*` (backwards compatibility) |
| `src/error.rs` | Error types | `HardeningError`, `Result<T>` |
| `src/logging.rs` | Logging setup | `init_logger()` |
| `src/file_utils.rs` | File utilities | `update_file_atomically()`, `read_config_file()`, `set_config_directive()`, `create_timestamped_backup()`, `parse_config_value()` for a reader that keeps the first line and `parse_last_config_value()` for one that keeps the last, and the `login.defs` readers and writer `login_defs_definitions()`, `login_defs_number()`, `login_defs_int()`, `parse_pam_search_key()`, `set_login_defs_directive()` |
| `src/binary_utils.rs` | Safe binary path resolution (CWE-426 prevention) | `resolve_binary()`, `TRUSTED_PATH` |
| `src/text.rs` | Shortens text to a column's budget, ellipsis included in the count. Lived twice until 2026-08-25, and the two copies disagreed about whether the marker was charged against the budget, so a parameter named `max_chars` returned `max_chars + 3` in the PDF renderer | `truncate_string()` |
| `src/executor/mod.rs` | Executor abstraction (trait + types) | `SystemExecutor`, `CommandOutput`, `FileMetadata`, `host_key_for()`, `host_keys_for()`, `session_host_key()`, `hostname_file_name()`, `session_is_root()` |
| `src/executor/mock.rs` | Virtual filesystem for unit testing | `MockExecutor` |
| `src/vendor_config.rs` | Resolves configuration a distribution layers across `/etc` and `/usr/etc`. `/usr/etc` is consulted only on absence positively confirmed at `/etc`, because an `/etc` file that exists but cannot be read is still the file the system obeys, and answering with the vendor copy would report a configuration that is not in force | `ConfigLayer`, `LayeredRead`, `read_layered()`, `vendor_path_for()` |
| `src/error/tests.rs` | Unit tests for `src/error.rs` | Test-only; `super` resolves to `crate::error` |
| `src/binary_utils/tests.rs` | Unit tests for `src/binary_utils.rs` | Test-only; `super` resolves to `crate::binary_utils` |
| `src/text/tests.rs` | Unit tests for `src/text.rs`, including that no budget from 0 to 40 is ever exceeded | Test-only; `super` resolves to `crate::text` |
| `src/vendor_config/tests.rs` | Unit tests for `src/vendor_config.rs` | Test-only; `super` resolves to `crate::vendor_config` |
| `src/file_utils/tests.rs` | Unit tests for `src/file_utils.rs`, the first of the two test modules that file carried | Test-only; `super` resolves to `crate::file_utils` |
| `src/file_utils/global_scope_tests.rs` | The second, kept under its own name: that a directive written at global scope is not confused with the same directive inside an sshd `Match` block | Test-only; `super` resolves to `crate::file_utils` |
| `src/executor/tests.rs` | Unit tests for `src/executor/mod.rs`, 32 of them | Test-only; that file *is* the module `executor`, so its tests go in the directory it already owns |
| `src/executor/mock/tests.rs` | Unit tests for `src/executor/mock.rs`, 15 of them | Test-only; `super` resolves to `crate::executor::mock` |

**Note**: Core types (Severity, FindingCategory, etc.) are now defined in `hardener-types` and re-exported here for backwards compatibility. The executor abstraction (`SystemExecutor`, `CommandOutput`, `FileMetadata`, `MockExecutor`) relocated here from `hardener-core` and is re-exported from that crate for source compatibility.

---

## hardener-plugins (Security Plugins)

| File | Purpose | Plugin Struct |
|------|---------|---------------|
| `src/lib.rs` | Module exports, helpers | `create_checkpoint_for_apply()`, `create_checkpoint_metadata_only_for_apply()`, `checkpoint_change()` (shared `ChangeType::Checkpoint` bookkeeping change), `reconcile_plugins_after_rollback()` (returns `RollbackReconciliation`: reload rows, then divergence rows), `create_plugin_registry()`, `compliance_coverage()` |
| `src/macros.rs` | Plugin definition macro, `#[cfg(test)]` since #142 and compiled for this crate's own tests only, its sole caller. The `divergences_after_rollback` it generates returns an empty vector, which reads at every renderer as everything checkable came back, so a plugin written through the macro would publish that claim with nothing but a comment to warn its author. Gating the module is what withdraws it: `#[macro_export]` puts a macro at the crate root of every downstream build whatever the module's visibility | `define_plugin!` |
| `src/scan_outcome.rs` | What this crate hands a compliance report: `plugin_inventory()`, every registered plugin paired with the coverage it declares, and `failed_scan()`, the stand-in result for a plugin whose scan errored. The flatten that used to live here moved to `hardener-compliance::scan_evidence`, behind `ReportGenerator::generate`, because being in front of the generator made it something every caller had to remember and one of them did not | `plugin_inventory()`, `failed_scan()` |
| `src/example_configs.rs` | Test support, `#[cfg(test)]`. Loads a file under `docs/examples/` through the loader `--config` uses, and holds the assertion that every directive in a section is one the plugin manages and survives the tighten-only clamp. The ssh, pam and services tests each check their own section through it (#199) | `load()`, `assert_directives_tighten()` |
| `src/strictness.rs` | The one definition of which direction counts as stricter for a configuration value, shared by the pam, ssh and kernel plugins. Also the single place an operator's directive override is clamped, so an override can tighten a target but never relax it | `Strictness` (`AtMost`, `AtLeast`, `NonZeroAtMost`, `PositiveAtMost`, `ClosestToZero`, `OffAtOrBelowZero`, `AtLeastOrUnlimited`, `Ranked`), `clamp_target()`, `violated_by()`, `is_stricter()`, `resolved_target()` |
| `src/shell_config.rs` | Reads the last value a key is assigned in a shell-sourced configuration file, the format ufw's own init scripts and defaults files use: `.`-sourced by `ufw-init-functions`, so the last assignment wins and a commented-out line is not an assignment at all. Shared by the firewall plugin's ufw backend and its rollback divergence probe | `shell_value()` |
| `src/fuzz_seams.rs` | Re-exports of the configuration parsers for the fuzz targets under `fuzz/`, compiled only under cargo-fuzz's `--cfg fuzzing`: the parsers stay unreachable from every other consumer, so the crate's public surface is unchanged where it ships | `ssh_include`, `pam_parsing`, `nftables_include` |

### Individual Plugins

| Plugin File | Category | Key Checks |
|-------------|----------|------------|
| `src/ssh/mod.rs` | Network | PermitRootLogin, PasswordAuthentication, KbdInteractiveAuthentication, PermitEmptyPasswords, MaxAuthTries, X11Forwarding, ClientAliveInterval, ClientAliveCountMax |
| `src/ssh/dropin.rs` | Network | Writes SSH hardening to `/etc/ssh/sshd_config.d/00-hardener.conf`, which sorts before the fragments distributions ship, so sshd takes this file's values first. Precedence is verified after writing by re-resolving, never assumed from the filename, and an empty directive set removes the file rather than leaving an empty one | `DROPIN_PATH`, `Directive`, `render()`, `write_dropin()` |
| `src/ssh/include.rs` | Network | Resolves `Include` directives in sshd's own order, so scan reports the value sshd will actually use and names the file supplying it. sshd takes the **first** value it obtains and distributions put the Include above everything this tool writes, so a drop-in silently won while the tool reported its own write | `ResolvedConfig`, `EffectiveValue`, `MatchBlock`, `effective()`, `effective_without()`, `effective_arguments()`, `match_blocks()`, `main_line_ahead_of_dropins()`, `split_arguments()` |
| `src/ssh/auth_methods.rs` | Network | Decides whether an authentication method can finish a login on passwords alone under the `AuthenticationMethods` lists in force (#186). Also judges the opt-in second factor (#185): whether every list asks for the key before the account password, and whether one key alone is enough, which is all the remote mode can offer | `AUTHENTICATION_METHODS`, `finishes_alone()`, `requires_key_then_password()`, `key_alone_suffices()` |
| `src/ssh/second_factor.rs` | Network | The opt-in second factor (#185): `[ssh.directives] AuthenticationMethods = "publickey,keyboard-interactive"` makes the plugin hold `AuthenticationMethods`, `KbdInteractiveAuthentication yes` and `UsePAM yes` together in `00-hardener.conf`. [ssh-second-factor.md](ssh-second-factor.md) describes the lockout guards apply runs before writing | `requested()`, `plan()`, `planned_lists()`, `shortfall()`, `check()`, `candidate_refusal()`, `match_refusal()`, `explain_unsatisfiable()`, `usable_lists()`, `password_alone()`, `Verdict`, `ELSEWHERE_PROBE_ADDRESS`, `LOCKOUT_EXCEPTION_KEY`, `UNLISTED_KEYS_EXCEPTION_KEY` |
| `src/ssh/divergence.rs` | Network | What an sshd rollback left running against a configuration it could not reload onto (#142). Report-only; writes nothing | `sshd_divergences()` |
| `src/ssh/staleness.rs` | Network | Whether a file sshd reads is newer than the last start or reload of the running sshd (#240). It compares the newest modification time with the unit's `StateChangeTimestamp` and raises `ssh-config-not-reloaded`. The time is a hint, so a probe that cannot answer is logged and not reported. Report-only; writes nothing | `finding()` |
| `src/ssh/assess.rs` | Network | The body of `SshHardeningPlugin::scan`, extracted so the trait impl in `mod.rs` stays whole (a trait impl cannot span files) and the plugin's file count matches its seams. Reads whichever sshd_config layer is in force, resolves includes in sshd's own order, and reports the directives whose effective values violate the baseline | `scan()` |
| `src/ssh/apply.rs` | Network | The body of `SshHardeningPlugin::apply`. Locks and checkpoints the config path the layered reader resolved, backs it up, writes the managed directives (the drop-in where the main file cannot win), gates every commit on `sshd -t`, and restarts sshd only after the candidate passed | `apply()` |
| `src/ssh/validate.rs` | Network | The body of `SshHardeningPlugin::validate`, the dry-run preview. Reads through the same layered reader scan and apply use, so a preview cannot name a different file than the run it previews | `validate()` |
| `src/kernel/mod.rs` | Kernel | ASLR, kptr_restrict, dmesg_restrict, ptrace_scope, suid_dumpable, rp_filter, tcp_syncookies |
| `src/kernel/persistence.rs` | Kernel | Reports a managed parameter that a file applied after `99-hardener.conf` sets looser than its target, so hardening that will not survive the next reboot is named rather than assumed to hold. Report-only; the apply writes nothing for it | `procfs_key()`, `boot_persistence()` |
| `src/kernel/divergence.rs` | Kernel | What a kernel rollback left running that its restored files do not name (#138). Report-only; writes nothing | `sysctl_divergences()` |
| `src/firewall/mod.rs` | Network | Firewall enabled, baseline rules |
| `src/firewall/nftables.rs` | Network | nftables backend |
| `src/firewall/firewalld.rs` | Network | firewalld backend |
| `src/firewall/ufw.rs` | Network | UFW backend |
| `src/firewall/divergence.rs` | Network | What a firewall rollback left enforcing that its restored files do not ask for (#139). ufw only: reads `ufw status` itself after the rollback's reload and classifies on its status line exactly, against the restored `ENABLED` flag in `/etc/ufw/ufw.conf`. Report-only; writes nothing | `firewall_divergences()` |
| `src/pam/mod.rs` | Auth | Password complexity, ageing, lockout |
| `src/pam/login_defs.rs` | Auth | Carries a `/usr/etc` configuration file into `/etc` before the managed directives are edited into it, with the vendor file's own permissions rather than the temporary file's | `mode_for_copy_of()` |
| `src/pam/layer_drift.rs` | Auth | Reports the keys an `/etc` file hides from its `/usr/etc` counterpart, for every layered file the plugin reads rather than for `login.defs` alone | `LAYERED_CONFS`, `masked_keys()`, `masked_keys_finding()` |
| `src/pam/parsing.rs` | Auth | The pure parsing halves of the PAM readers (`stack_loads_module`, `inline_arg_in_content`, `apply_exact_directive`), extracted so the fuzz targets can hold them to their invariants without a live host. The async readers in `mod.rs` call in; `pub(crate)` so the crate's fuzz-seam can re-export them | `stack_loads_module()`, `inline_arg_in_content()`, `apply_exact_directive()` |
| `src/pam/assess.rs` | Auth | The body of `PamHardeningPlugin::scan`, extracted beside `mod.rs`'s whole trait impl. Classified reads of every managed file, directive findings, layer drift and module presence | `scan()` |
| `src/pam/apply.rs` | Auth | The body of `PamHardeningPlugin::apply`. Checkpoints the six managed paths, rewrites pwquality.conf and login.defs through the backup-and-write path, and refuses to edit the PAM stack itself | `apply()` |
| `src/pam/validate.rs` | Auth | The body of `PamHardeningPlugin::validate`, the dry-run preview through the same module-presence, drift and classified readers scan and apply use | `validate()` |
| `src/pam/hashing.rs` | Auth | Password hashing for new passwords (#191): `ENCRYPT_METHOD`, `YESCRYPT_COST_FACTOR` and `SHA_CRYPT_MIN_ROUNDS`, judged across `login.defs` and the `pam_unix` lines that override it, read from the shared stack files and the `passwd`, `chpasswd` and `newusers` services where Linux-PAM looks for them (`/etc/pam.d`, `/usr/lib/pam.d`, `/usr/etc/pam.d`) | `Hashing`, `HOST_PROBE_SCRIPT`, `plan_writes()`, `cost_refusal()`, `planned_cost()`, `manual_steps()`, `cost_memory_finding()`, `stored_hashes_finding()` |
| `src/pam/passwdqc.rs` | Auth | pam_passwdqc on hosts whose stack loads it and not pam_pwquality (#200), where its rows stand in for the pwquality rows: `enforce`, `min`, and `random` or `max` by password policy, read from `/etc/security/passwdqc.conf` and from the options on the stack line in the order passwdqc takes them. One plan shared by scan, apply and validate; apply writes the file and reports a value the stack line decides as a manual step | `rows()`, `StackLine`, `plan()`, `step()`, `set_line()`, `in_force()` |
| `src/pam/policy.rs` | Auth | The selectable password policy (#190): the benchmark rules are the directive table itself, and the NIST SP 800-63B-4 policy is the rows it changes plus `minclass` and `maxclassrepeat`, which it switches off | `policy_directives()`, `rule_mappings()`, `departure_finding()`, `unmet_by_either_finding()`, `relaxation_note()`, `ignored_override()` |
| `src/services/mod.rs` | Services | Unnecessary services (xinetd, cups, avahi, etc.) |
| `src/services/divergence.rs` | Services | What a service-minimisation rollback left running that its restored unit files do not name (#142). Report-only; writes nothing | `service_divergences()` |
| `src/permissions/mod.rs` | FileSystem | Critical paths, SUID/SGID, world-writable. Where `/etc` holds nothing at all, `scan` reads the `/usr/etc` copy through `vendor_path_for()` and reports a violating vendor mode as a finding keyed on the `/etc` path, so the id stays `perm--etc-sudoers` while the title names the file in force. The vendor file is never written, so that finding's remediation is an install into `/etc`; `apply` is unchanged and still leaves a path absent from `/etc` alone | `PermissionCheck::VendorOnly`, `check_vendor_layer_permissions()`, `effective_directive()` |
| `src/audit/mod.rs` | Audit | auditd rules for time, users, permissions. The scan also compares the loaded rules with the files in `/etc/audit/rules.d/`, and reports a category that is loaded and saved in none of them as `audit_rules_not_saved` (#240) |
| `src/audit/divergence.rs` | Audit | What an audit rollback left the kernel's loaded rule set disagreeing with, on a host where that can be read at all (#142). Always reports one `Unverifiable` row naming #242, never `Diverged` and never an empty vector | `audit_divergences()` |
| `src/audit/never_task.rs` | Audit | The `never` rule on the audit task list as it sits in the files under `/etc/audit/rules.d/` (#204). The scan reads that rule from the kernel; the apply and the dry run read it from disk through this module, so the two cannot disagree about which line is which. Classifies a line as the stock rule Fedora and openSUSE ship or as one somebody customised, surveys every `*.rules` file but the plugin's own, and comments out only the stock line, keeping the original text behind a `#`. `is_never_task_rule()` in `mod.rs` asks the same classifier | `classify_never_task_line()`, `survey_never_task_rules()`, `estimate_never_task()`, `apply_never_task()` |
| `src/mac/mod.rs` | MAC | SELinux/AppArmor status, and on SELinux whether `/etc/selinux/config` keeps the host enforcing after a reboot (`selinux-config-not-enforcing`, #240) |
| `src/mac/divergence.rs` | MAC | What a MAC rollback left enforcing that its restored files do not ask for, on a host where that can be read at all (#142). A detected SELinux or AppArmor system reports one `Unverifiable` row naming #242, never `Diverged`: an empty vector means "everything checkable came back" in this codebase, and this probe has not earned that claim there | `mac_divergences()` |
| `src/updates/mod.rs` | Services | Patch latency, scan only. Three checks read from the local package cache through the executor, with no refresh: pending security updates (`apt-get -s upgrade`, `dnf -q -C check-update --security`, `zypper -n --no-refresh -x list-patches`), whether anything installs updates automatically (`apt-config dump` on Debian and Ubuntu, the dnf-automatic timers plus `apply_updates` on Fedora and Rocky, a manual item on Arch, openSUSE and Gentoo), and the age of the package lists against a seven day limit |
| `src/tests.rs` | Tests | Unit tests for the crate root | Test-only; reached the crate through `crate::` already, so no import changed |
| `src/reload_tests.rs` | Tests | Unit tests for `reconcile_plugins_after_rollback()` in `src/lib.rs`, against four stub plugins rather than any real plugin's `scan`/`apply`/`validate` | Test-only; reached the crate through `crate::` already, so no import changed |
| `src/audit/tests.rs` | Tests | Unit tests for `src/audit/mod.rs` | Test-only; `super` resolves to `crate::audit` |
| `src/audit/divergence/tests.rs` | Tests | Unit tests for `src/audit/divergence.rs` | Test-only; `super` resolves to `crate::audit::divergence` |
| `src/audit/never_task/tests.rs` | Tests | Unit tests for `src/audit/never_task.rs`: the line classifier and the rewrite of a file's content | Test-only; `super` resolves to `crate::audit::never_task` |
| `src/firewall/tests.rs` | Tests | Unit tests for `src/firewall/mod.rs`, 78 of them | Test-only; `super` resolves to `crate::firewall` |
| `src/kernel/tests.rs` | Tests | Unit tests for `src/kernel/mod.rs` | Test-only; `super` resolves to `crate::kernel` |
| `src/kernel/persistence/tests.rs` | Tests | Unit tests for `src/kernel/persistence.rs` | Test-only; `super` resolves to `crate::kernel::persistence` |
| `src/kernel/divergence/tests.rs` | Tests | Unit tests for `src/kernel/divergence.rs` | Test-only; `super` resolves to `crate::kernel::divergence` |
| `src/firewall/divergence/tests.rs` | Tests | Unit tests for `src/firewall/divergence.rs` | Test-only; `super` resolves to `crate::firewall::divergence` |
| `src/shell_config/tests.rs` | Tests | Unit tests for `src/shell_config.rs` | Test-only; `super` resolves to `crate::shell_config` |
| `src/mac/tests.rs` | Tests | Unit tests for `src/mac/mod.rs` | Test-only; `super` resolves to `crate::mac` |
| `src/mac/divergence/tests.rs` | Tests | Unit tests for `src/mac/divergence.rs` | Test-only; `super` resolves to `crate::mac::divergence` |
| `src/pam/tests.rs` | Tests | Unit tests for `src/pam/mod.rs` | Test-only; `super` resolves to `crate::pam` |
| `src/pam/layer_drift/tests.rs` | Tests | Unit tests for `src/pam/layer_drift.rs` | Test-only; `super` resolves to `crate::pam::layer_drift` |
| `src/pam/login_defs/tests.rs` | Tests | Unit tests for `src/pam/login_defs.rs` | Test-only; `super` resolves to `crate::pam::login_defs` |
| `src/pam/hashing/tests.rs` | Tests | Unit tests for `src/pam/hashing.rs`, including runs of the real host probe against a fixture shadow file that proves no hash or user name leaves it, and against fixture library trees shaped on Fedora, RHEL, Arch and Debian | Test-only; `super` resolves to `crate::pam::hashing` |
| `src/pam/passwdqc/tests.rs` | Tests | Unit tests for `src/pam/passwdqc.rs`, against the file and stack line `gentoo/stage3` ships | Test-only; `super` resolves to `crate::pam::passwdqc` |
| `src/pam/policy/tests.rs` | Tests | Unit tests for `src/pam/policy.rs` | Test-only; `super` resolves to `crate::pam::policy` |
| `src/permissions/tests.rs` | Tests | Unit tests for `src/permissions/mod.rs` | Test-only; `super` resolves to `crate::permissions` |
| `src/services/tests.rs` | Tests | Unit tests for `src/services/mod.rs` | Test-only; `super` resolves to `crate::services` |
| `src/services/divergence/tests.rs` | Tests | Unit tests for `src/services/divergence.rs` | Test-only; `super` resolves to `crate::services::divergence` |
| `src/ssh/tests.rs` | Tests | Unit tests for `src/ssh/mod.rs` | Test-only; `super` resolves to `crate::ssh` |
| `src/ssh/dropin/tests.rs` | Tests | Unit tests for `src/ssh/dropin.rs` | Test-only; `super` resolves to `crate::ssh::dropin` |
| `src/ssh/include/tests.rs` | Tests | Unit tests for `src/ssh/include.rs`, one of them resolving a quoted `Include` on a real file system, and one root-gated `#[ignore]`d test running a real `sshd -t` over the staged candidate and the shape it replaced (`real_sshd_accepts_the_staged_candidate_where_the_old_shape_failed`) | Test-only; `super` resolves to `crate::ssh::include` |
| `src/ssh/auth_methods/tests.rs` | Tests | Unit tests for `src/ssh/auth_methods.rs` | Test-only; `super` resolves to `crate::ssh::auth_methods` |
| `src/ssh/second_factor/tests.rs` | Tests | Unit tests for `src/ssh/second_factor.rs`, the guards included, against `MockExecutor`, and two root-gated `#[ignore]`d tests against a real sshd: its `sshd -T` output read the way the guards read it (`real_sshd_output_is_read_the_way_the_guards_expect`), and Gentoo's layout accepted once the line above its foot `Include` is switched on (`real_sshd_runs_the_second_factor_once_a_line_above_a_foot_include_is_on`) | Test-only; `super` resolves to `crate::ssh::second_factor` |
| `src/ssh/divergence/tests.rs` | Tests | Unit tests for `src/ssh/divergence.rs` | Test-only; `super` resolves to `crate::ssh::divergence` |
| `src/ssh/staleness/tests.rs` | Tests | Unit tests for `src/ssh/staleness.rs`: How the `stat` and `systemctl show` answers are parsed. The scan cases are in `tests/ssh_mock_tests.rs` | Test-only; `super` resolves to `crate::ssh::staleness` |
| `src/strictness/tests.rs` | Tests | Unit tests for `src/strictness.rs` | Test-only; `super` resolves to `crate::strictness` |

### Plugin Constants (Examples)

**SSH (ssh/mod.rs):**
```rust
const SSH_DIRECTIVES: &[SshConfigDirective] = &[
    SshConfigDirective { ssh_directive_name: "PermitRootLogin", ssh_secure_value: "no", ... },
    SshConfigDirective { ssh_directive_name: "PasswordAuthentication", ssh_secure_value: "no", ... },
    // ... 8 total
];
```

**Kernel (kernel/mod.rs):**
```rust
const KERNEL_PARAMS: &[KernelParameter] = &[
    KernelParameter {
        kernel_parameter_name: "kernel.randomize_va_space",
        kernel_secure_value: "2",
        kernel_description: "Enable full address space layout randomisation (ASLR)",
        kernel_severity: Severity::High,
        kernel_compare: Strictness::AtLeast,
    },
    // ... 18 total
];
```

---

## hardener-state (State Management)

| File | Purpose | Key Exports |
|------|---------|-------------|
| `src/lib.rs` | Module exports | Re-exports |
| `src/checkpoint.rs` | Checkpoint types | `Checkpoint`, `CheckpointId`, `FileState`; re-exports `RollbackResult`, `FileRestoreResult`, `FileRestoreAction` from `hardener-types` |
| `src/manager.rs` | Checkpoint operations | `CheckpointManager`, `create_checkpoint_metadata_only()`, `capture_directory_entry()`, `latest_named_for_host()` |
| `src/audit.rs` | Audit logging | `AuditEntry`, `AuditLogger`, `ActionType`, `ActionResult`, `QueryFilter`, `ChainReport`, `ChainBreak`, `ChainBreakReason`, `AuditLogger::verify_chain()` |
| `src/hash_chain.rs` | Tamper detection | `HashChain` |
| `src/signing.rs` | Cryptographic signing | `CheckpointSigner` |
| `src/db.rs` | Database schema | `init_db()` |
| `src/scan_history.rs` | GUI scan session types | `ScanSessionId`, `ScanStatus`, `ScanSession` |
| `src/scan_manager.rs` | GUI scan persistence | `ScanHistoryManager` |
| `src/manager/tests.rs` | Unit tests for `src/manager.rs`, 55 of them | Test-only; `super` resolves to `crate::manager`, so imports carried across unchanged |
| `src/checkpoint/tests.rs` | Unit tests for `FileState::restore_mode_string`, the mode a rollback hands to `chmod`, 5 of them | Test-only; `super` resolves to `crate::checkpoint`. Added 2026-08-27 to close a hole this crate could not see: narrowing the mask left all 146 of its tests green while every rollback stripped setuid, setgid and sticky |
| `src/hash_chain/tests.rs` | Unit tests for `src/hash_chain.rs` | Test-only; same shape |
| `src/audit/tests.rs` | Unit tests for `src/audit.rs` | Test-only; same shape. `recover_chain` and `QueryFilter::matches` are private, so `tests/audit_tests.rs` cannot reach them |
| `src/scan_manager/tests.rs` | Unit tests for `src/scan_manager.rs` | Test-only; same shape. `current_timestamp` is private, so `tests/scan_manager_tests.rs` cannot reach it |
| `src/signing/tests.rs` | Unit tests for `src/signing.rs` | Test-only; same shape |
| `src/db/tests.rs` | Unit tests for `src/db.rs` | Test-only; same shape |

### Key Structures

```rust
pub struct Checkpoint {
    pub checkpoint_id: CheckpointId,
    pub checkpoint_name: String,
    pub checkpoint_timestamp: i64,
    pub checkpoint_username: String,
    pub checkpoint_signature: Vec<u8>,
    pub host_key: String,
}

pub struct FileState {
    pub file_path: String,
    pub file_content: Option<Vec<u8>>,
    pub file_permissions: u32,
    pub file_owner_uid: u32,
    pub file_owner_gid: u32,
    pub file_link_target: Option<String>,
    pub file_content_absence: Option<ContentAbsence>,
}
```

---

## hardener-compliance (Compliance Reports)

| File | Purpose | Key Exports |
|------|---------|-------------|
| `src/lib.rs` | Module exports | Re-exports |
| `src/report.rs` | Report types | `ComplianceReport`, `ControlResult`, `ComplianceSummary` |
| `src/generator.rs` | Report generation. `generate` takes raw per-plugin scan results and flattens them itself through `scan_evidence`, so a caller cannot hand it a pair it flattened by hand; the private `score` beside it is the scoring pass the framework tests exercise. `new` takes a `PluginInventory` rather than a coverage union, because naming the plugins that produced no evidence needs to know who is missing | `ReportGenerator`, `new()`, `for_host()`, `generate()` |
| `src/scan_evidence.rs` | The unassessed-plugin rule, behind the generator rather than in front of it. A plugin that contributed nothing gets an `UncheckedCheck` carrying its whole declared coverage, so its controls report `ManualReview` instead of passing on the silence its own absence caused. `flatten` is public for callers that publish the list rather than score it (`batch scan` emits it as JSON and builds no report); that cannot weaken the rule, since scoring is only reachable through `generate` | `flatten()`, `Unassessed` |
| `src/profiles.rs` | Report-time profile ID translation (sourced RHEL 10 STIG V1R1 / CIS v1.0.1 tables) | `translate()`, `translate_all()`, `resolve_profile()`, `profile_label()` (re-export; defined in `hardener-types` so the WASM frontend can reach it too) |
| `src/config.rs` | Report configuration | `ReportConfig` |
| `src/frameworks/mod.rs` | Framework routing and curated catalogue aggregation | `curated_controls()` |
| `src/frameworks/cis.rs` | CIS Benchmark curated catalogue | `get_controls()` (CIS control definitions) |
| `src/frameworks/iso27001.rs` | ISO/IEC 27001:2022 Annex A curated catalogue | `get_controls()` (93 controls across 4 themes: Organizational, People, Physical, Technological) |
| `src/output/mod.rs` | Formatter routing | `CsvFormatter`, `HtmlFormatter`, `JsonFormatter`, `PdfFormatter`, `TextFormatter` (re-exports) |
| `src/output/text.rs` | Text formatter | `TextFormatter` |
| `src/output/json.rs` | JSON formatter | `JsonFormatter` |
| `src/output/csv.rs` | CSV formatter | `CsvFormatter` |
| `src/output/html.rs` | HTML formatter | `HtmlFormatter` |
| `src/output/pdf.rs` | PDF formatter | `PdfFormatter` |
| `src/fonts/NotoSans-Regular.ttf` | Embedded font | Regular weight |
| `src/fonts/NotoSans-Bold.ttf` | Embedded font | Bold weight |
| `src/fonts/LICENSE-noto-sans.txt` | SIL OFL 1.1 text for both Noto Sans weights, which every package installs beside its own licence | Noto Project Authors copyright line |
| `src/generator/tests.rs` | Unit tests for `src/generator.rs` | Test-only; `super` resolves to `crate::generator`, so its imports carried across unchanged. They call `score` rather than `generate`, being about the scoring rules: `generate` would flatten first and add a stand-in for the plugin that declared their synthetic coverage and produced no result |
| `src/scan_evidence/tests.rs` | Unit tests for `src/scan_evidence.rs`, 14 tests | Test-only; ported from `hardener-plugins/src/scan_outcome/tests.rs` with the flatten. They build their inventory by hand, so the assertions do not move when the real nine plugins change what they declare |
| `src/profiles/tests.rs` | Unit tests for `src/profiles.rs` | Test-only; `super` resolves to `crate::profiles` |
| `src/frameworks/iso27001/tests.rs` | Unit tests for `src/frameworks/iso27001.rs` | Test-only; `super` resolves to `crate::frameworks::iso27001` |
| `src/output/test_support.rs` | Fixtures shared by the formatter test modules, split out of `src/output/mod.rs` | Test-only; that file *is* the module `output`, so this sits in the directory it already owns and the formatter tests still reach it as `crate::output::test_support` |
| `src/output/tests.rs` | Unit tests for `ReportFormatter`'s own two defaults, 4 of them | Test-only; `super` resolves to `crate::output`. Added 2026-08-27: every formatter reached the defaults and none asserted them, so putting `format_all_bytes` back to the single-report indexing its doc records as the defect it fixed left the whole workspace green at 2277. That single-report method, `format_bytes`, was deleted the same day: nothing called it |
| `src/output/text/tests.rs` | Unit tests for `src/output/text.rs` | Test-only; `super` resolves to `crate::output::text` |
| `src/output/json/tests.rs` | Unit tests for `src/output/json.rs` | Test-only; `super` resolves to `crate::output::json` |
| `src/output/csv/tests.rs` | Unit tests for `src/output/csv.rs` | Test-only; `super` resolves to `crate::output::csv` |
| `src/output/html/tests.rs` | Unit tests for `src/output/html.rs` | Test-only; `super` resolves to `crate::output::html` |
| `src/output/pdf/tests.rs` | Unit tests for `src/output/pdf.rs` | Test-only; `super` resolves to `crate::output::pdf` |

---

## hardener-distro (Distribution Detection)

| File | Purpose | Key Exports |
|------|---------|-------------|
| `src/lib.rs` | `/etc/os-release` parsing and family mapping; the whole of the crate | `Distribution`, `DistroFamily` |
| `src/tests.rs` | Unit tests for the crate root, split out of `lib.rs` | Test-only; a crate root cannot become a directory, so `super` here means this file and its `use super::*` became `use crate::*` |

The crate held a `package/` module (a `PackageManager` trait over apt, dnf,
pacman and zypper) and an `adapter.rs` defining `DistributionAdapter`. Both were
deleted under issue #127 after a reference search found no user of either
anywhere in the tree, dependent crates included. The two symbols above are what
`src-tauri`, `hardener-cli` and `hardener-compliance` actually import, and they
are the whole public surface now.

---

## hardener-scheduler (Scheduled Scanning)

| File | Purpose | Key Exports |
|------|---------|-------------|
| `src/lib.rs` | Module exports | Re-exports public types |
| `src/config.rs` | Scheduler configuration | `SchedulerConfig`, `StorageConfig`, `NotificationConfig`, `EmailConfig`, `WebhookConfig` |
| `src/db.rs` | SQLite scan history | `ScanHistoryManager`, `ScanSession`, `ScanFinding`, `SeverityCounts` |
| `src/json_store.rs` | JSON file storage | `JsonStore` |
| `src/runner.rs` | Scan execution orchestrator | `ScanRunner`, `ScanSummary`, `TriggerType` |
| `src/daemon.rs` | Cron-scheduled scanning daemon. A task of its own, `run_schedule`, compares the wall clock with the next firing in steps of at most 30 seconds, so a firing missed during a suspend runs once on resume, and finds the next firing from the later of the clock and the instant just run, so a clock set back never repeats one. SIGTERM or SIGINT stops it. `start` also returns when that task ends by itself, after any running scan, and both `start` and `stop` report a task that panicked as an error | `Daemon` |
| `src/notification/mod.rs` | Notification system module | `Notifier`, `NotificationResult`, `parse_severity()`, `meets_severity_threshold()` |
| `src/notification/email.rs` | SMTP email notifications | `EmailNotifier` |
| `src/notification/webhook.rs` | HTTP webhook notifications | `WebhookNotifier` |
| `src/notification/dispatcher.rs` | Notification coordinator | `NotificationDispatcher` |
| `src/schedule.rs` | Schedule expressions read by `croner` 4 through the time module. `Schedule` parses a six-field expression and gives the firing strictly after an instant, in whole seconds; `wait_step` caps a sleep at 30 seconds. A step written `N/S` runs from N to the field's maximum, as under `croner` 3. `next_after` logs a `croner` error at `warn` before it returns `None`. The daemon loop is its only caller | `Schedule::parse()`, `Schedule::next_after()`, `LONGEST_WAIT_STEP`, `wait_step()`, all crate-private |
| `src/systemd.rs` | Systemd unit file generation | `SystemdGenerator`, `cron_to_calendar()`, `service_name()`, `timer_name()` |
| `src/config/tests.rs` | Unit tests for `src/config.rs` | Test-only; `super` resolves to `crate::config`, so its imports carried across unchanged |
| `src/db/tests.rs` | Unit tests for `src/db.rs`, 16 tests over the host-aware scan history | Test-only; `super` resolves to `crate::db`, so its imports carried across unchanged |
| `src/json_store/tests.rs` | Unit tests for `src/json_store.rs` | Test-only; `super` resolves to `crate::json_store`, so its imports carried across unchanged |
| `src/runner/tests.rs` | Unit tests for `src/runner.rs` | Test-only; `super` resolves to `crate::runner`, so its imports carried across unchanged |
| `src/daemon/tests.rs` | Unit tests for `src/daemon.rs`, 18 tests | Test-only; `super` resolves to `crate::daemon`, so its imports carried across unchanged |
| `src/notification/tests.rs` | Unit tests for `src/notification/mod.rs`, that file is the module, so its tests go to the directory it already owns | Test-only; `super` resolves to `crate::notification`, so its imports carried across unchanged |
| `src/notification/email/tests.rs` | Unit tests for `src/notification/email.rs` | Test-only; `super` resolves to `crate::notification::email`, so its imports carried across unchanged |
| `src/notification/webhook/tests.rs` | Unit tests for `src/notification/webhook.rs`, 33 tests, the largest block in this crate | Test-only; `super` resolves to `crate::notification::webhook`, so its imports carried across unchanged |
| `src/notification/dispatcher/tests.rs` | Unit tests for `src/notification/dispatcher.rs` | Test-only; `super` resolves to `crate::notification::dispatcher`, so its imports carried across unchanged |
| `src/schedule/tests.rs` | Pins the five instants each of six cron expressions fires at after 2026-01-01T00:00:00Z, recorded under `tokio-cron-scheduler` 0.15.1 and now reproduced by `Schedule`. A second table pins nine more, steps written `N/S`, `L`, `W` and `#` among them, recorded from `croner` 3.0.1 by a scratch crate outside the repository on 2026-11-20. Also a five-field expression and nonsense refused with the daemon's old error text, fractions of a second, the wait step and an expression that never fires, 8 tests | Test-only; the tables' literals are never edited, and the module names no time library |
| `src/systemd/tests.rs` | Unit tests for `src/systemd.rs` | Test-only; `super` resolves to `crate::systemd`, so its imports carried across unchanged |

### Key Structures (daemon.rs)

```rust
/// Cron-scheduled scanning daemon with graceful shutdown.
pub struct Daemon {
    daemon_config: SchedulerConfig,
    daemon_runner: Arc<ScanRunner>,
    daemon_scheduler: Option<JoinHandle<()>>,
    daemon_shutdown_tx: Option<broadcast::Sender<()>>,
    daemon_scan_in_progress: Arc<AtomicBool>,
}

impl Daemon {
    pub fn new(config: SchedulerConfig, db: Arc<ScanHistoryManager>, json_store: Arc<JsonStore>) -> Self;
    pub async fn start(&mut self, pm: Arc<PluginManager>, ctx: Arc<Context>) -> Result<()>;
    pub async fn run_once(&self, pm: &PluginManager, ctx: &Context, trigger: TriggerType) -> Result<ScanSummary>;
    pub async fn stop(&mut self) -> Result<()>;
}
```

### Key Structures (config.rs)

```rust
pub struct SchedulerConfig {
    pub enabled: bool,
    pub schedule: String,                     // Cron expression
    pub plugins: Vec<String>,
    pub min_severity: String,
    pub storage: StorageConfig,
    pub notifications: NotificationConfig,
}

pub struct StorageConfig {
    pub database_path: PathBuf,
    pub json_output_dir: PathBuf,
    pub retention_count: u32,
    pub retention_days: u32,
}
```

### Database Schema (db.rs)

```sql
CREATE TABLE scan_sessions (
    id TEXT PRIMARY KEY,
    started_at INTEGER NOT NULL,
    completed_at INTEGER,
    status TEXT NOT NULL DEFAULT 'running',
    trigger_type TEXT NOT NULL,
    host_identifier TEXT NOT NULL,
    plugins_scanned TEXT NOT NULL,
    total_findings INTEGER DEFAULT 0,
    critical_count INTEGER DEFAULT 0,
    high_count INTEGER DEFAULT 0,
    medium_count INTEGER DEFAULT 0,
    low_count INTEGER DEFAULT 0,
    info_count INTEGER DEFAULT 0,
    error_message TEXT,
    json_file_path TEXT,
    hash TEXT
);

CREATE TABLE scan_findings (...);
CREATE TABLE notification_log (...);
```

### Key Trait (notification/mod.rs)

```rust
/// Trait for notification channels.
#[async_trait]
pub trait Notifier: Send + Sync {
    /// Sends a notification with the scan summary.
    async fn send(&self, summary: &ScanSummary) -> NotificationResult;
    /// Returns the channel identifier for logging.
    fn channel(&self) -> &str;
}

/// Result of a notification attempt.
pub struct NotificationResult {
    pub channel: String,
    pub success: bool,
    pub error: Option<String>,
}
```

### Key Structures (dispatcher.rs)

```rust
/// Dispatches notifications to all configured channels.
pub struct NotificationDispatcher {
    notifiers: Vec<Box<dyn Notifier>>,
    min_severity: Severity,
    db: Arc<ScanHistoryManager>,
    mode: NotifyMode,
}

impl NotificationDispatcher {
    pub fn new(config: &NotificationConfig, db: Arc<ScanHistoryManager>) -> Self;
    pub async fn dispatch(&self, summary: &ScanSummary) -> Vec<NotificationResult>;
}
```

### Key Structures (runner.rs)

```rust
/// Trigger source for a scan session.
pub enum TriggerType {
    Scheduled,  // Cron scheduler daemon
    Manual,     // CLI command
    Systemd,    // Systemd timer
}

/// Summary of a completed scan for notifications.
pub struct ScanSummary {
    pub session_id: String,
    pub host: String,
    pub plugins_scanned: Vec<String>,
    pub total_findings: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub info_count: usize,
    pub json_path: Option<String>,
    pub json_hash: Option<String>,
    pub had_errors: bool,
    pub regression: Option<RegressionInfo>,
}

/// Orchestrates plugin scans with database and JSON persistence.
pub struct ScanRunner {
    db: Arc<ScanHistoryManager>,
    json_store: Arc<JsonStore>,
    min_severity: Severity,
    plugins: Vec<String>,
    host: String,
    dispatcher: Option<NotificationDispatcher>,
}
```

---

## hardener-ui (Leptos WASM Frontend)

| File | Purpose | Key Exports |
|------|---------|-------------|
| `index.html` | Entry HTML; a `copy-dir` link bundles `fonts/` into `dist/` (a remote font stylesheet would be blocked by the Tauri CSP) | `#app` mount point |
| `fonts/` | Every font the designs use, as Latin subsets, with the licence texts beside them. Each `@font-face` rule is at the top of the sheet that needs it | `.woff2` files, `LICENSE-*.txt` |
| `images/` | The wash texture Star Fort paints its plan with | `star-fort-wash.webp` |
| `designs/` | One sheet per design, scoped to `[data-design="id"]`. Tempered Steel has none, because `styles.css` is that design | `star-fort.css`, `strip-board.css`, `front-panel.css`, `plain-letter.css` |
| `styles.css` | The base every design builds on, and the whole of Tempered Steel. Wrapped in `@layer base`, so a design sheet wins without extra weight: Font faces, one token block per theme (`[data-theme="..."]`), the scale of sizes and spaces, shared controls, then one section per screen. Direction in `DESIGN.md`, tokens in `docs/design/theming.md` | Colour tokens (`--bg-*`, `--text*`, `--fill-*`, `--state-*`, `--accent*`, `--head-*`), scale tokens |
| `src/lib.rs` | Main App component and WASM entry point; defines seven routes (Dashboard, Analysis, Hardening, Hosts at `/fleet`, Fleet Apply, Scheduler, Settings) plus a `/remote` -> `/fleet` redirect, mounts the `Masthead`, and owns the sole theme apply/persist `Effect` | `App`, `#[wasm_bindgen(start)] main()` |
| `src/types.rs` | Re-exports from hardener-types, and nothing else. It defined `CheckpointInfo`, `CheckpointList`, `ScanSessionInfo`, `CheckpointDetail` and `CheckpointFileInfo` by hand until #157; those five now come from `hardener-types/src/checkpoint.rs`, so no type in the UI is a copy of a backend one | `pub use hardener_types::*` (ApplyResult, Change, ChangeType, CheckpointDetail, CheckpointFileInfo, CheckpointInfo, CheckpointList, ComplianceFramework, ComplianceMapping, ComplianceReport, ComplianceSummary, ConfigSummary, ControlResult, ControlStatus, FileRestoreAction, FileRestoreResult, Finding, FindingCategory, FindingPolicyException, PluginId, PluginMetadata, RollbackResult, ScanResult, ScanSessionInfo, Severity, UncheckedCheck, ValidationIssue, ValidationReport, WrittenException), scheduler re-exports (SchedulerUiConfig, NotificationUiConfig, EmailUiConfig, WebhookUiConfig, TestNotificationResult) |
| `src/state/mod.rs` | Reactive state | `AppState` (24 signals; `last_scan_completed_at` is the history-backed last-scan stamp one `Effect` in `App` owns; `scan_in_progress()` and `begin_scan()` keep a plain and a privileged scan from running at once), `unchecked_tally()`, `SchedulerForm` (the lifted Scheduler-page form bundle, imported by `pages/scheduler_page.rs` and `components/notification_section.rs`) |
| `src/scan.rs` | Starts a plain or a privileged scan. Every button and the shortcut call these two | `run_scan()`, `run_deep_scan()` |
| `src/tauri_bindings.rs` | Tauri command bindings | `tauri_available`, `invoke_scan`, `invoke_deep_scan`, `invoke_apply`, `invoke_apply_dry_run`, `invoke_generate_report`, `invoke_export_report`, `invoke_get_latest_scan`, `invoke_get_checkpoints`, `invoke_create_checkpoint`, `invoke_delete_checkpoint`, `invoke_get_scan_history`, `invoke_get_scan_session`, `invoke_get_checkpoint_detail`, `invoke_rollback`, `invoke_list_remote_hosts`, `invoke_save_remote_host`, `invoke_delete_remote_host`, `invoke_connect_remote`, `invoke_disconnect_remote`, `invoke_remote_scan`, `invoke_fleet_scan`, `invoke_fleet_apply`, `invoke_fleet_rollback`, `invoke_get_host_history`, `invoke_list_plugins`, `invoke_get_scheduler_config`, `invoke_save_scheduler_config`, `invoke_test_notification`, `invoke_validate_config`, `invoke_pick_config_file`, `invoke_add_policy_exception`, `invoke_remove_policy_exception` (both called from the finding row's Accept/Remove control in `components/findings_tab.rs`) |
| `src/keyboard.rs` | Global keyboard event handler | Ctrl+1-7 page nav (`/`, `/analysis`, `/hardening`, `/fleet`, `/scheduler`, `/fleet-apply`, `/settings`, looked up in `page_shortcut()`; Ctrl+4 navigates straight to `/fleet`, not through the retained `/remote` redirect), Ctrl+Shift+S scan from anywhere unless a scan is running, Alt+T theme cycle, Escape priority chain, F11 fullscreen |
| `src/navigation.rs` | Navigation signal helpers | Page routing helpers for keyboard and UI nav |
| `src/utils/mod.rs` | Utils module exports and preview/apply helpers | `annotate_preview()`, `PreviewDecision`, `apply_change_summary()`, `is_auth_cancelled()`, `parse_rate_limit_wait_secs()`, `unchecked_honesty_line()`, `apply_written_exception()`, `clear_exception()`, `adhoc_target_error()` (refuses an ad-hoc target that is malformed, already added or already a saved host, for Hosts and Fleet Apply), `shown_user()` (the login user a saved host's row shows, `root` when it names none), `PluginFinding`, `profile_badge_label()` (suppresses the `Generic` default, otherwise delegates to `hardener_types::profile_label`); `theme` mod |
| `src/utils/theme.rs` | Shared theme metadata plus the single apply/persist side effects; the only writer of `<html data-theme>` and the `theme` localStorage key | `THEMES` (7 themes), `apply_theme()`, `get_stored_theme()`, `store_theme()` |
| `src/utils/design.rs` | The list of designs, and what applies and stores the choice | `Design` (5 designs) |
| `src/utils/design/tests.rs` | Unit tests for the list of designs and their ids |
| `src/utils/tests.rs` | Unit tests for `src/utils/mod.rs` | Test-only; that file *is* the module `utils`, so its tests go in the directory it already owns |
| `src/utils/theme/tests.rs` | Unit tests for `src/utils/theme.rs` | Test-only; `super` resolves to `crate::utils::theme` |
| `src/pages/mod.rs` | Pages module exports | `DashboardPage`, `AnalysisPage`, `HardeningPage`, `HostsPage`, `SchedulerPage`, `SettingsPage`, `FleetApplyPage` |
| `src/components/mod.rs` | Components module exports | All component re-exports, `Card`, `HeadingLevel` |

### Pages (7-page architecture)

| File | Purpose | Key Exports |
|------|---------|-------------|
| `src/pages/dashboard_page.rs` | Dashboard: header, security score hero, hardening area map, recent activity | `DashboardPage` |
| `src/pages/analysis_page.rs` | Tabbed interface for findings and compliance | `AnalysisPage` |
| `src/pages/hardening_page.rs` | Sectioned interface for configuration and history | `HardeningPage` |
| `src/pages/hosts_page.rs` | Hosts page: the merged inventory, bulk read-only scan across selected hosts plus the single-host connect session, both surfaced through one expandable row per host (replaces the former Remote and Fleet pages) | `HostsPage` |
| `src/pages/fleet_apply_page.rs` | Mutating multi-host **Fleet Apply** page: apply/roll back across saved hosts by shelling out to the audited `batch apply/rollback` CLI; mode toggle, host+plugin select, mandatory dry-run + confirm modal | `FleetApplyPage` |
| `src/pages/fleet_apply_page/tests.rs` | Unit tests for `src/pages/fleet_apply_page.rs` | Test-only; `super` resolves to `crate::pages::fleet_apply_page` |
| `src/pages/scheduler_page.rs` | Scheduler and notification configuration | `SchedulerPage` |
| `src/pages/settings_page.rs` | Settings page: The design and colour pickers plus a static About block | `SettingsPage` |

### Designs

What a design draws that a stylesheet cannot. The pages share their controls, labels and roles in every design. How it fits together is in `docs/design/theming.md`.

| File | Purpose |
|------|---------|
| `src/designs/mod.rs` | The slots a page offers, and which design fills each |
| `src/designs/star_fort/mod.rs` | Star Fort: The machine as the plan of a fortress with nine bastions. The slots it fills |
| `src/designs/star_fort/dashboard.rs` | The dashboard: The plan with its labels, and a column with the figures |
| `src/designs/star_fort/survey.rs` | What a scan found in each area, in the words and gaps the plan draws |
| `src/designs/star_fort/geometry.rs` | Vauban's construction on a nonagon: The wall, the ditch and the slopes around it |
| `src/designs/star_fort/drawing.rs` | The plan as path data. Each mark names its class, and the stylesheet gives it a colour |
| `src/designs/star_fort/fort.rs` | The drawing as SVG |
| `src/designs/star_fort/layout.rs` | Where the plan and its labels stand on the dashboard |
| `src/designs/star_fort/survey/tests.rs` | Unit tests for the survey |
| `src/designs/star_fort/geometry/tests.rs` | Unit tests for the geometry |
| `src/designs/star_fort/drawing/tests.rs` | Unit tests for the drawing, among them that an area nobody measured has no wall |
| `src/designs/star_fort/layout/tests.rs` | Unit tests for the layout: No label overlaps another at four window sizes |
| `src/designs/strip_board/mod.rs` | Strip Board: An air traffic control board with paper strips. The slots it fills |
| `src/designs/strip_board/board.rs` | What goes in which bay, as pure functions over the scan and apply results |
| `src/designs/strip_board/pen.rs` | The blue pen: Values and reasons written on a strip, one stroke path to each character |
| `src/designs/strip_board/tests.rs` | Unit tests for the bays and the pen |
| `src/designs/front_panel/mod.rs` | Front Panel: A laboratory instrument in a rack. The control module at the left and the slots it fills |
| `src/designs/front_panel/dashboard.rs` | The dashboard: The needle meter, the lamps by area, the activity slip and the framework meters |
| `src/designs/front_panel/geometry.rs` | Where the marks on the dials go |
| `src/designs/front_panel/words.rs` | The sentences printed on the instrument |
| `src/designs/front_panel/tests.rs` | Unit tests for the geometry and the sentences |
| `src/designs/plain_letter/mod.rs` | Plain Letter: The app in sentences, with its controls inside them. The slots it fills |
| `src/designs/plain_letter/dashboard.rs` | The dashboard as a letter, then the nine areas and the frameworks as tables |
| `src/designs/plain_letter/words.rs` | The sentences of the letter, built from what a scan returned |
| `src/designs/plain_letter/words/tests.rs` | Unit tests that read each sentence as text |
| `src/designs/tempered_steel.rs` | Tempered Steel: The dashboard. Everything else is `styles.css` |

### Components

| File | Purpose | Key Exports |
|------|---------|-------------|
| `src/components/security_score.rs` | Main security score gauge with compliance-based calculation; also renders the deep-scan "Verify with sudo" offer inline when unprivileged results contain unverifiable checks (replaces the old UncheckedBanner) | `SecurityScore`, `calculate_all_scores()`, `FrameworkScore` |
| `src/components/recent_activity.rs` | Recent scan/apply activity summary | `RecentActivity` |
| `src/components/posture_strip.rs` | Read-only statusline above `<main>` on every route: score and band, live critical and high counts, the last-scan stamp, a scanning segment. No button, heading or live region, for the test reasons in its module doc | `PostureStrip` |
| `src/components/area_map.rs` | Dashboard area map: one tile per hardening area in Hardening page order, banded by the worst live severity, with not-scanned, disabled-by-config and scan-failed states that cannot pass for clean; pure half unit-tested on the host | `AreaMap`, `area_tiles()`, `live_counts()`, `AreaTile`, `AreaStatus`, `LiveCounts` |
| `src/components/masthead.rs` | The row across the top: Wordmark, the pages for this machine and for the fleet, the theme quick-switch and Settings | `Masthead` |
| `src/components/tabs.rs` | Reusable tab bar and panel with WAI-ARIA | `TabBar`, `TabDef` (id, label, badge), `TabPanel` (id, index, active_tab) |
| `src/components/findings_tab.rs` | Findings tab wrapper for Analysis page; each row's detail carries an Accept/Remove-exception control, keyed per plugin id + `finding_exception_key` so two plugins keying on the same word cannot collide | `FindingsTab` |
| `src/components/exception_modal.rs` | The form that writes one finding's policy exception: required reason, optional approved-by/ticket/expires, rendered through the shared `Modal` | `ExceptionModal`, `ExceptionDraft` |
| `src/components/compliance_tab.rs` | Compliance framework selection and reports with status feedback. The tab opens with every framework that has a report, through `opening_selection`, and with CIS alone while there is none. The chips choose which generated reports show, and the status counts filter the controls of their own report. Export and Generate sit beside the chips, and each report names its score band and draws its four counts as one bar | `ComplianceTab` |
| `src/components/configure_section.rs` | Profile selection and plugin toggles | `ConfigureSection` |
| `src/components/configure_section/tests.rs` | Unit tests for `src/components/configure_section.rs` | Test-only; `super` resolves to `crate::components::configure_section` |
| `src/components/segmented_control.rs` | Reusable WAI-ARIA segmented control (roving-tabindex radiogroup); shared by the Fleet Apply mode toggle and the Hardening protection-level control | `SegmentedControl` |
| `src/components/history_section.rs` | Apply results and checkpoint management with refresh button | `HistorySection` |
| `src/components/modal.rs` | Shared modal shell used by every dialog: Backdrop, Escape and backdrop-click dismissal, dialog ARIA, focus on mount, a Tab trap at the two ends of the dialog, and focus back to the opener on close. Swallows Escape so dismissing a dialog cannot also advance the global `keyboard.rs` priority chain and discard a pending apply review | `Modal` |
| `src/components/rollback_modal.rs` | Rollback confirmation modal for the Hardening History timeline (confirm, restoring, and per-file result stages) | `RollbackModal` |
| `src/components/card.rs` | Reusable card container component | `Card`, `HeadingLevel` |
| `src/components/theme_toggle.rs` | Theme quick-switch `<select>` in the masthead, bound to the shared `AppState.theme` signal (presentational only; the App `Effect` applies/persists it) | `ThemeToggle` |
| `src/components/theme_picker.rs` | Settings page theme picker: WAI-ARIA radiogroup of plates, each a miniature of the dashboard in that theme's own tokens, one per `THEMES` entry | `ThemePicker` |
| `src/components/design_picker.rs` | Settings page design picker: One plate per design with a small drawing of it, a WAI-ARIA radiogroup | `DesignPicker` |
| `src/components/status_icons.rs` | Shared status/flag inline SVG icon set (applied/failed/manual/skipped plus the issue mark), declared through a `status_icon!` macro and re-exported from `components/mod.rs` | `IconCheck`, `IconInfo`, `IconX`, `IconWrench`, `IconMinus` |
| `src/components/icons.rs` | The brand mark, a Vickers hardness indent, and the disclosure chevron. The module is private; callers reach it as `super::icons::...` | `IconMark`, `IconChevron` |
| `src/components/load_error.rs` | What a list shows when it could not be read: The reason and a "Try again" button, in place of an empty state | `LoadError` |
| `src/components/host_form.rs` | Add/edit remote host profile form. The page owns its saving flag, so the dialog cannot be dismissed while a save runs | `HostForm` |
| `src/components/host_panel.rs` | Expanded per-host panel: The connection and its actions in the head, collapsible compliance detail beside collapsible findings, and the scan history; rendered when a `HostRow` is expanded | `HostPanel`, `HostConnState` |
| `src/components/host_row.rs` | One Hosts-page inventory row (name, target, connection, severity counts, framework scores) that expands in place into a `HostPanel` | `HostRow` |
| `src/components/scan_history_tab.rs` | Scan history timeline for Analysis page; loads on mount and again when a scan ends | `ScanHistoryTab` |
| `src/components/schedule_section.rs` | Cron schedule configuration form | `ScheduleSection` |
| `src/components/notification_section.rs` | Email and webhook notification config | `NotificationSection` |
| `src/components/config_file_card.rs` | Config file picker card component (text input, browse, validation) | `ConfigFileCard` |
| `src/components/clipboard.rs` | Copy-to-clipboard button with async Clipboard API | `CopyButton` |
| `src/components/confirm_delete.rs` | Inline delete confirmation component | `ConfirmDeleteButton` |
| `src/components/form_helpers.rs` | Shared JsCast event extraction helpers | `input_value()`, `checkbox_checked()`, `select_value()` |
| `src/components/fleet_outcome_row.rs` | One host's Fleet Apply/rollback outcome row, rendered from a pre-computed `OutcomeView` (`utils::fleet_apply_cells` / `fleet_rollback_cells`) | `FleetOutcomeRow` |
| `src/components/adhoc_host_input.rs` | Ad-hoc SSH target entry for fleet scans (host:user@addr rows, add/remove) | `AdhocHostInput` |
| `src/components/modal/tests.rs` | Unit tests for `src/components/modal.rs`: Which control a Tab press wraps to | Test-only; `super` resolves to `crate::components::modal` |
| `src/keyboard/tests.rs` | Unit tests for `src/keyboard.rs`: The page shortcut lookup | Test-only; `super` resolves to `crate::keyboard` |
| `src/state/tests.rs` | Unit test for `src/state/mod.rs`: A scan cannot begin while one of either kind runs | Test-only; that file *is* the module `state`, so its tests go in the directory it already owns |

**Note**: This crate depends only on `hardener-types` for shared types to ensure WASM compatibility. External dependencies include Leptos (WASM framework), wasm-bindgen, and web-sys for browser APIs.

### Theme Files (crates/hardener-ui/themes/)

**This directory is gitignored** (`.gitignore`, `crates/hardener-ui/themes/`), so a
fresh clone will not contain it. It is a local reference copy kept beside the
build, listed here so the mapping between a theme id and its palette has a
written home.

| File | Purpose |
|------|---------|
| `themes/README.md` | Theme system documentation |
| `themes/fortress.css` | Deep slate-blue with gold accents |
| `themes/sentinel.css` | Warm charcoal with amber accents |
| `themes/command.css` | Navy with ice-blue accents |
| `themes/guardian.css` | Forest black with emerald accents |
| `themes/daywatch.css` | Light mode with warm off-white |
| `themes/github-dark.css` | GitHub-inspired dark theme |
| `themes/midnight-teal.css` | Deep teal dark theme |
| `themes/high-contrast.css` | WCAG AAA maximum-contrast accessibility theme |

**Note**: These files describe the palettes from before the redesign of 2026-12-24 and match no theme the app offers now. The live definitions are the `[data-theme="..."]` blocks in `styles.css`, and `docs/design/theming.md` lists the seven names, ids and materials.

---

## src-tauri (Desktop Backend)

| File | Purpose | Key Exports |
|------|---------|-------------|
| `src/main.rs` | Tauri app entry | `main()` |
| `src/commands/mod.rs` | Shared plumbing for every command, split from the flat `commands.rs` this table used to carry as one row: error sanitisation for the GUI (CWE-209), the single-flight guard around privileged operations, `RemoteState`/`ActiveConnection`, config and inventory paths, the validated hardener-binary lookup, `run_privileged` and its JSON acceptance, database and manager factories, `persist_scan_results`, `fail_session_on_err`, `scan_selection_refusal`. Declares the nine domain modules below and re-exports their commands | `sanitise_error`, `PrivilegedOpGuard`, `run_privileged`, `create_checkpoint_manager`, `fail_session_on_err`, `scan_selection_refusal` |
| `src/commands/scan.rs` | Local scanning, apply, dry-run and rollback commands, plus the CLI-shaped entry type they parse | `run_scan`, `run_deep_scan`, `run_apply`, `run_apply_dry_run`, `run_rollback`, `list_plugins`, `get_latest_scan`, `CliScanEntry::into_scan_result` |
| `src/commands/checkpoint.rs` | Checkpoint listing, creation, deletion and detail, the reachability rule behind the list, and the guard deciding whether a deletion is worth an authentication prompt | `get_checkpoints`, `create_checkpoint`, `delete_checkpoint`, `get_checkpoint_detail`, `collect_checkpoints`, `restorable_here`, `resolve_delete` |
| `src/commands/exception.rs` | Policy-exception commands and the flag construction behind them | `add_policy_exception`, `remove_policy_exception`, `exception_add_args` |
| `src/commands/compliance.rs` | Compliance report generation and export, and the source selection deciding between a persisted scan and a fresh one | `generate_compliance_report`, `export_compliance_report` (both refuse through `selected_frameworks` when the selection names no framework the tool knows, before any scan is sourced), `collect_findings`, `latest_or_fresh_findings`, `export_destination` |
| `src/commands/history.rs` | Scan-session history and per-host history, with the row ceiling both obey | `get_scan_history`, `get_scan_session`, `get_host_history`, `session_to_info`, `scan_history_rows` |
| `src/commands/remote.rs` | Host inventory commands and the one live connection, plus the executor-shared scan helper | `list_remote_hosts`, `save_remote_host`, `delete_remote_host`, `connect_remote`, `disconnect_remote`, `upsert_host`, `remove_host`, `scan_with_executor` |
| `src/commands/fleet.rs` | Fleet scan, apply and rollback over the host inventory or ad-hoc targets: the bounded-concurrency orchestrator, posture folding, and the batch-argv builders | `run_remote_scan`, `run_fleet_scan`, `run_fleet_apply`, `run_fleet_rollback`, `scan_fleet`, `ssh_config_for`, `fleet_targets`, `run_fleet_mutation`, `build_batch_args` |
| `src/commands/scheduler.rs` | Scheduler settings read and write, and the test-notification verdict; the write overlays a TOML table through `toml_edit` so an operator's comments survive | `get_scheduler_config`, `save_scheduler_config`, `test_notification`, `write_scheduler_config`, `overlay`, `test_notification_verdict` |
| `src/commands/config.rs` | Config validation and the file picker, with the section summary the picker card reports | `validate_config`, `pick_config_file`, `plugin_sections`, `summarise_config` |
| `src/validation.rs` | IPC input validation layer | `validate_ipc_string()`, `validate_plugin_ids()`, `validate_checkpoint_id()`, `validate_checkpoint_name()`, `validate_privileged_config_path()`, `validate_user_config_path()`, `validate_output_path()`, `validate_ssh_key_path()` |
| `src/acl_tests.rs` | Tests for per-command Tauri ACL scoping (SAM-039) | `#[cfg(test)]` ACL coverage |
| `src/decoration_tests.rs` | Unit tests for `desktop_is_tiling()` in `src/main.rs` | Test-only; `main.rs` is the crate root, so this sits beside it exactly as `acl_tests.rs` does |
| `src/validation/tests.rs` | Unit tests for `src/validation.rs` | Test-only; `super` resolves to `crate::validation` |
| `src/commands/fleet_tests.rs` | Fleet command tests, the first of the three test modules `src/commands.rs` carried | Test-only; `super` resolves to `crate::commands` |
| `src/commands/delete_escalation_tests.rs` | Tests for the guard deciding whether deleting a checkpoint is worth an authentication prompt | Test-only; `super` resolves to `crate::commands`. Takes the database path as a parameter so it runs the same on a host with a system database and one without |
| `src/commands/checkpoint_host_tests.rs` | Tests for `restorable_here`, the rule narrowing the checkpoint list to this host | Test-only; `super` resolves to `crate::commands`. Generic in what travels beside the checkpoint, so the rule is exercised with no database and no executor |
| `src/commands/fail_session_on_err_tests.rs` | Tests for `fail_session_on_err`, the helper that marks an aborted scan's history row Failed rather than orphaning it as running | Test-only; `super` resolves to `crate::commands` |
| `src/commands/compliance_source_tests.rs` | Tests for the compliance report's source selection | Test-only; `super` resolves to `crate::commands` |
| `src/commands/webhook_shape_tests.rs` | Tests that what the desktop writes to `[scheduler.notifications.webhooks]` is what `hardener-scheduler` reads back | Test-only; `super` resolves to `crate::commands`. This crate depends on both, so it is the only place the two shapes meet |
| `src/commands/exception_args_tests.rs` | Tests for `exception_add_args`, the flag-construction helper behind `add_policy_exception`: an absent optional field must add no flag, not an empty one | Test-only; `super` resolves to `crate::commands` |
| `src/commands/config_write_detail_tests.rs` | Tests for the audit detail the desktop's three in-process config writes carry, 12 tests. Ceiling: the six detail tests still pass on an entry that is never filed, and nothing here pins which path `writable_config_path` or `inventory_path` picks | Test-only; `super` resolves to `crate::commands` |
| `src/commands/config_summary_tests.rs` | Tests for what the config picker card reports about a file it just loaded, 9 tests | Test-only; `super` resolves to `crate::commands` |
| `src/commands/checkpoint_detail_tests.rs` | Tests for `checkpoint_to_detail`, the mapping behind the history expander's file list, 6 tests | Test-only; `super` resolves to `crate::commands` |
| `src/commands/test_notification_tests.rs` | Tests for `test_notification_verdict`, the one line the settings pane shows after a test send, 6 tests | Test-only; `super` resolves to `crate::commands` |
| `src/commands/notification_form_tests.rs` | Tests for `notification_test_config`, the settings a test send uses when the form has unsaved values, 7 tests. They pin what is kept from the saved config, and that saved `headers` stay behind when the typed URL has another origin | Test-only; `super` resolves to `crate::commands` |
| `src/commands/export_destination_tests.rs` | Tests for `export_destination`, where a compliance export is written and when the path is refused, 7 tests | Test-only; `super` resolves to `crate::commands` |
| `src/commands/format_timestamp_tests.rs` | Tests for `format_timestamp`, the Unix-seconds text the history and checkpoint commands return, 2 tests: a known second renders as UTC, and the last second of year 9999, which the time library cannot hold, gives `Invalid timestamp: N` with the number it was given | Test-only; `super` resolves to `crate::commands`, so the private function stays reachable |
| `src/commands/sanitise_error_tests.rs` | Tests for `sanitise_error`, which cuts filesystem paths out of an error before the GUI shows it, 4 tests: Swedish letters before and inside a path, what a labelled directory keeps, and which paths get no label | Test-only; `super` resolves to `crate::commands`, so the private function stays reachable |
| `src/commands/apply_args_tests.rs` | Tests for `apply_args`, the argv `run_apply` and `run_apply_dry_run` share, 5 tests. The two commands built the same vector twice and differed in `--dry-run`, so after the merge that one flag is all that stands between a preview and a real modification of the host, and `dry_run_adds_the_flag_and_a_real_apply_does_not` is the test that goes red when it is dropped | Test-only; `super` resolves to `crate::commands` |
| `src/commands/history_limit_tests.rs` | Tests for `scan_history_rows`, the row count `get_scan_history` asks the database for, 5 tests | Test-only; `super` resolves to `crate::commands` |
| `src/commands/scan_selection_tests.rs` | Tests for `scan_selection_refusal`, the refusal `run_scan` owes when the config disables every plugin the operator selected, 6 tests |

### Tauri Commands
```rust
pub async fn add_policy_exception(plugin_id: String,
    exception_key: String,
    reason: String,
    approved_by: Option<String>,
    ticket: Option<String>,
    expires: Option<String>,) -> Result<hardener_types::WrittenException, String>
pub async fn connect_remote(name: String,
    state: tauri::State<'_, RemoteState>,) -> Result<RemoteConnectionStatus, String>
pub async fn create_checkpoint(name: String) -> Result<String, String>
pub async fn delete_checkpoint(checkpoint_id: String) -> Result<bool, String>
pub async fn delete_remote_host(name: String) -> Result<(), String>
pub async fn disconnect_remote(state: tauri::State<'_, RemoteState>) -> Result<(), String>
pub async fn export_compliance_report(frameworks: Vec<String>,
    format: String,
    output_path: Option<String>,) -> Result<String, String>
pub async fn generate_compliance_report(frameworks: Vec<String>,) -> Result<Vec<ComplianceReport>, String>
pub async fn get_checkpoint_detail(checkpoint_id: String) -> Result<CheckpointDetail, String>
pub async fn get_checkpoints() -> Result<CheckpointList, String>
pub async fn get_host_history(host: String,
    limit: Option<u32>,) -> Result<Vec<HostSessionInfo>, String>
pub async fn get_latest_scan() -> Result<Option<Vec<ScanResult>>, String>
pub async fn get_scan_history(limit: Option<i32>) -> Result<Vec<ScanSessionInfo>, String>
pub async fn get_scan_session(session_id: String) -> Result<Vec<ScanResult>, String>
pub async fn get_scheduler_config() -> Result<hardener_types::scheduler::SchedulerUiConfig, String>
pub async fn list_plugins() -> Result<Vec<PluginMetadata>, String>
pub async fn list_remote_hosts() -> Result<Vec<RemoteHostProfile>, String>
pub async fn pick_config_file(app: tauri::AppHandle) -> Result<Option<String>, String>
pub async fn remove_policy_exception(plugin_id: String,
    exception_key: String,) -> Result<(), String>
pub async fn run_apply(plugin_ids: Vec<String>,
    config_path: Option<String>,) -> Result<Vec<ApplyResult>, String>
pub async fn run_apply_dry_run(plugin_ids: Vec<String>,
    config_path: Option<String>,) -> Result<Vec<ValidationReport>, String>
pub async fn run_deep_scan(plugin_ids: Option<Vec<String>>,
    config_path: Option<String>,) -> Result<Vec<ScanResult>, String>
pub async fn run_fleet_apply(hosts: Vec<String>,
    adhoc: Option<Vec<String>>,
    plugins: Vec<String>,
    execute: bool,) -> Result<Vec<ApplyOutcome>, String>
pub async fn run_fleet_rollback(hosts: Vec<String>,
    adhoc: Option<Vec<String>>,
    plugins: Vec<String>,
    execute: bool,) -> Result<Vec<RollbackOutcome>, String>
pub async fn run_fleet_scan(host_names: Vec<String>,
    adhoc: Option<Vec<String>>,
    plugin_ids: Option<Vec<String>>,
    app: tauri::AppHandle,) -> Result<Vec<FleetHostScan>, String>
pub async fn run_remote_scan(plugin_ids: Option<Vec<String>>,
    state: tauri::State<'_, RemoteState>,) -> Result<Vec<ScanResult>, String>
pub async fn run_rollback(checkpoint_id: String) -> Result<RollbackResult, String>
pub async fn run_scan(plugin_ids: Option<Vec<String>>,
    config_path: Option<String>,) -> Result<Vec<ScanResult>, String>
pub async fn save_remote_host(profile: RemoteHostProfile) -> Result<(), String>
pub async fn save_scheduler_config(config: hardener_types::scheduler::SchedulerUiConfig,) -> Result<String, String>
pub async fn test_notification(notifications: Option<hardener_types::scheduler::NotificationUiConfig>,) -> Result<hardener_types::scheduler::TestNotificationResult, String>
pub async fn validate_config(path: String) -> Result<ConfigSummary, String>
```

---

## Configuration Files

| File | Purpose |
|------|---------|
| `Cargo.toml` | Workspace definition |
| `.cargo/config.toml` | WASM rustflags (getrandom backend) |
| `.cargo/audit.toml` | Cargo audit configuration |
| `deny.toml` | Cargo deny (dependency policy) configuration |
| `release.toml` | cargo-release configuration |
| `cliff.toml` | git-cliff changelog generation |
| `.gitignore` | Git ignore rules |
| `src-tauri/tauri.conf.json` | Tauri app configuration |
| `src-tauri/build.rs` | Tauri build script |
| `crates/hardener-ui/Trunk.toml` | Trunk WASM build configuration |
| `src-tauri/Cargo.toml` | Desktop crate manifest (`linux-hardener-desktop`) |
| `src-tauri/capabilities/default.json` | Main-window capability: grants each application command's `allow-*` permission explicitly, ordered by risk tier (SAM-039) |
| `crates/hardener-ui/index.html` | WASM app entry HTML |

---

## Systemd Units

| File | Purpose |
|------|---------|
| `packaging/systemd/linux-hardener.service` | Oneshot service for scheduled security scans |
| `packaging/systemd/linux-hardener.timer` | Timer unit triggering daily scans at 02:00 local time |

---

## Packaging Assets

| File | Purpose |
|------|---------|
| `packaging/assets/linux-hardener.desktop` | XDG desktop entry for the GUI application |
| `packaging/assets/config.toml.example` | Commented example configuration with all 9 plugin sections |
| `packaging/assets/hardener.1` | Unix man page (troff) for the `hardener` CLI |
| `packaging/assets/com.tidynest.linux-hardener.policy` | Polkit policy for privileged desktop operations |

---

## Packaging

| File | Purpose |
|------|---------|
| `packaging/PKGBUILD` | AUR (Arch Linux) package build script |
| `packaging/.SRCINFO` | The metadata the AUR reads in place of the PKGBUILD, checked by `validate_srcinfo.py` |
| `packaging/docker/Dockerfile` | Two-stage build of a `FROM scratch` image carrying the static musl binary and its licences |
| `packaging/docker/README.md` | How to build and run the Docker image |
| `packaging/linux-hardener.spec` | RPM (Fedora/RHEL/openSUSE) spec file |
| `packaging/debian/control` | Debian package metadata and dependencies |
| `packaging/debian/rules` | Debian build instructions (debhelper) |
| `packaging/debian/changelog` | Debian changelog |
| `packaging/debian/postinst` | Post-installation script (systemd reload, permissions) |
| `packaging/debian/prerm` | Pre-removal script (stop/disable timer) |
| `packaging/debian/copyright` | Machine-readable copyright file: Apache-2.0 for the project's own files, OFL-1.1 and LPPL-1.3c with their full texts for the embedded fonts |

---

## CI/CD Files

| File | Purpose |
|------|---------|
| `.github/workflows/ci.yml` | GitHub Actions: check, test, clippy, fmt, security audit of both lockfiles, WASM check and lint, desktop check/clippy/test, root-gated integration tests, fuzz build, MSRV, build |
| `.github/workflows/release.yml` | GitHub Actions: multi-target builds, GitHub releases on tag push |
| `.github/workflows/advisories.yml` | GitHub Actions, weekly and by hand: `cargo audit` on both lockfiles between pushes |
| `.github/workflows/codeql.yml` | GitHub Actions: CodeQL static analysis on push and pull request to `main` and weekly on Monday |
| `.github/codeql/codeql-config.yml` | CodeQL paths: leaves out `crates/hardener-ui` and `src-tauri`, whose macro-heavy glue cannot resolve under build-mode none |
| `.github/ISSUE_TEMPLATE/baseline-change.yml` | Issue form for proposing a different baseline value, with the source that backs it |
| `.github/FUNDING.yml` | Sponsor links GitHub shows on the repository page |

---

## Fuzzing

| File | Purpose |
|------|---------|
| `fuzz/Cargo.toml` | Detached cargo-fuzz workspace, outside the main workspace |
| `fuzz/Cargo.lock` | The fuzz workspace's own lockfile, which CI audits separately |
| `fuzz/rust-toolchain.toml` | Pins nightly for the sanitizer build cargo-fuzz spawns |
| `fuzz/README.md` | What the targets cover and assert, and how to run them |
| `fuzz/fuzz_targets/*.rs` | Five targets: `config_directives`, `nftables_include_line`, `pam_stack_parsing`, `ssh_include_resolution` and `vendor_path_for` |
| `fuzz/tests/invariant_smoke.rs` | Runs the targets' asserted invariants on fixed inputs, without libfuzzer |

---

## Scripts

| File | Purpose |
|------|---------|
| `scripts/README.md` | Comprehensive script documentation |
| `scripts/lib/common.sh` | Shared colours, box-banner helper, `resolve_target_dir`, the distro/container name tables sourced by the test runners and container tooling, and the three binary-identity questions (`workspace_version`, `binary_version_line`, `first_source_newer_than`) that the release-readiness and CLI walk runners both ask before trusting a container's output |
| `scripts/lib/parallel.sh` | Shared bounded-concurrency job pool for the `--parallel` cross-distro and Web UI GUI test runners |
| `scripts/lib/sshd-privsep.sh` | Creates sshd's privilege separation directory in an unbooted container, sourced by every suite that reaches sshd there |
| `scripts/build_identity.rs` | Shared build script: embeds `HARDENER_BUILD_IDENTITY` (git short SHA and build date) in the crates that show it |
| `scripts/badges/README.md` | How the vendored README badges are rendered and regenerated |
| `scripts/badges/generate.js`, `package.json` | Renders the badges offline with shields.io's `badge-maker` |
| `scripts/badges/*.svg` | Logo inputs for the badges: `archlinux.svg`, `linux.svg`, `rust.svg` |
| `scripts/screenshots/build.py` | Assembles the screenshot harness's `serve/` directory: a copy of the prebuilt `crates/hardener-ui/dist`, plus `gui-tests/tauri-mock.js` injected ahead of the WASM module so `is_tauri_available()` sees a runtime, plus an animation/transition killer so headless virtual time settles on a deterministic frame. Refuses when `dist/` is absent rather than serving an empty directory, since it cannot build the frontend and a missing one otherwise looks like a broken page |
| `scripts/screenshots/serve.py` | Localhost SPA server on port 8137 for that directory: unknown paths fall back to `index.html`, so the Leptos client-side router resolves `/analysis`, `/fleet-apply` and the rest |
| `scripts/screenshots/shoot.py` | Captures the seven static routes through `chromium --headless --screenshot`, trimmed to content height. Cannot reach a state behind a click, which is why `capture-docs.js` exists beside it |
| `scripts/screenshots/capture-docs.js` | Drives all 27 states `docs/assets/screenshots/` documents, at a fixed 1920x1080, with Playwright out of `gui-tests/node_modules`. Each shot names a `ready` selector that exists ONLY in the state it claims and fails when it never appears: twelve of the first run's twenty-three failed on selectors guessed from the previous corpus, and a capture step that clicked and hoped would have written a plausible PNG of the wrong screen |
| `scripts/screenshots/mock-scan.json` | Curated demo `get_latest_scan` payload, wire-shaped like `hardener_types::ScanResult`. `build.py` copies it into `serve/` and nothing reads it there: `tauri-mock.js` answers that command itself, for `shoot.py` and `capture-docs.js` alike |
| `scripts/screenshots/mock-reports.json` | Curated `generate_compliance_report` payload, real `ComplianceReport` JSON, regenerable with `hardener report --scenario all --report-format json --quiet`. Copied like `mock-scan.json`, and read by nothing either |
| `scripts/screenshots/README.md` | How to run the harness, and why its IPC fixture is `gui-tests/tauri-mock.js` rather than a copy of its own |
| `scripts/validate/validate_naming.py` | Naming convention validator |
| `scripts/validate/validate_all.py` | Master validation orchestrator |
| `scripts/validate/validate_cli_docs.py` | CLI command documentation validator |
| `scripts/validate/validate_compliance_docs.py` | Compliance framework documentation validator. Holds each `ComplianceFramework` variant to being the **subject** of a table row, its marker in the row's first cell, rather than appearing anywhere in the joined text of every pipe-carrying line |
| `scripts/validate/validate_cross_document_facts.py` | Cross-document fact validator: holds a fact stated in more than one document to the site that owns it, with the canonical source named per fact rather than always the evidence ledger. Each registered fact names its reason beside it in the script. Dated readings are deliberately never registered |
| `scripts/validate/validate_doc_attachment.py` | Loose doc comment validator: an undocumented free function beside a long doc block |
| `scripts/validate/validate_badges.py` | README badge validator |
| `scripts/validate/validate_readme_claims.py` | README "Known limitations" validator: holds each bullet to the code that would make it false, four of six machine-checked and two registered as judgements |
| `scripts/validate/validate_changelog_headings.py` | CHANGELOG heading validator: no release entry repeats a change-type heading, and every release heading links to the compare its tags call for |
| `scripts/validate/validate_doc_links.py` | Markdown link validator: every link in a tracked `.md` must resolve for a reader who has only the repository, so a target that is missing or gitignored fails |
| `scripts/validate/validate_doc_targets.py` | Doc sync target validator |
| `scripts/validate/validate_file_map.py` | file-map.md accuracy validator |
| `scripts/validate/validate_policy_exception_sites.py` | Policy exception site registry |
| `scripts/validate/validate_gui_mock_fixtures.py` | GUI mock fixtures: every payload `gui-tests/tauri-mock.js` returns matches the Rust type the frontend deserialises it into, field for field, with enum-valued fields checked against the real variants. Obtained by running the mock rather than parsing it. A drift here empties a view and reads as a stale Playwright selector |
| `scripts/validate/validate_persisted_finding_fields.py` | Persisted finding fields: every field of the `Finding` rebuilt by `ScanHistoryManager::get_result_findings` must be read from its database row, not given a hardcoded default, unless a comment above it gives the reason. A dropped field compiles and passes any test that does not assert on it |
| `scripts/validate/validate_documented_exception_keys.py` | Documented exception keys: every key `docs/reference/configuration.md` names as one an operator types must exist as a string literal in `crates/hardener-plugins/src`. An exception whose key matches nothing never fires, so the host is hardened against a documented deviation and nothing reports it |
| `scripts/validate/validate_baseline_sources.py` | Baseline sources validator: `docs/reference/baseline-sources.md` against `KERNEL_PARAMS`, `SSH_DIRECTIVES`, `SSH_CRYPTO_DIRECTIVES`, `PAM_DIRECTIVES`, `HASHING_DIRECTIVES`, `NIST_RULES`, `NIST_ONLY_ROWS`, `UNNECESSARY_SERVICES`, `CRITICAL_PERMISSIONS`, `get_baseline_rules` and `AUDIT_RULES`. Every setting needs one row with the code's default, comparison and severity and a stated source, in both directions, and every comparison the code uses needs a definition in the page's legend |
| `scripts/validate/validate_evidence_ledger.py` | Evidence ledger validator: every path `docs/reference/evidence-ledger.md` cites must exist, wherever in the file it sits, the Command and Ceiling cells and the prose included rather than the Evidence column alone. A row whose file was renamed or deleted keeps asserting coverage that is gone. The citations are also cross-checked against the ledger's structure, every capability row having to cite at least one path, because any non-empty count passes an existence test and a gutted table would otherwise report a smaller healthy number |
| `scripts/validate/validate_srcinfo.py` | `.SRCINFO` validator: the AUR reads it and never the PKGBUILD beside it, so the two must agree |
| `scripts/validate/validate_last_updated.py` | Last Updated timestamp validator |
| `scripts/validate/validate_plugin_docs.py` | Plugin documentation validator |
| `scripts/validate/validate_tauri_docs.py` | Tauri integration documentation validator |
| `scripts/validate/validate_write_sites.py` | File-creation site registry: every plugin call site that creates a file is classified on two questions, `ensured` or `exempt` for its parent directory and `declared` or `exempt` for its plugin's pre-apply checkpoint, each with a written reason; the `cp` sites are additionally asserted to copy with both `-p` and `--no-dereference` |
| `scripts/validate/validate_unit_state_reads.py` | Unit state read registry: every `systemctl is-enabled` call site declares whether it judges systemd's word or its exit status and why, with the declared answer cross-checked against whether the enclosing function reads `output.success()` |
| `scripts/validate/validate_test_assertions.py` | Test assertion reachability across the whole tree: every test function must reach an assertion on every path through its body, so a test cannot exit 0 having asserted nothing while still counting towards the suite total. A `match` with every arm asserting, an `if`/`else` chain ending in a bare `else`, and a `for` over a table written at the site (in the header, or bound just above by a non-`mut` `let` or `const`) all satisfy it; an `if` with no `else`, a loop over a `let mut` binding, and a loop over a table declared in another file do not |
| `scripts/validate/validate_contrast.py` | Colour contrast validator: the static half of contrast checking. Weighs every foreground and background pair that `crates/hardener-ui/styles.css` or a design sheet declares together in one rule, across all seven themes, translucent fills included, each `rgba()` composited over every opaque `--bg-*` surface the theme declares and scored on the best of those ratios so that a failure holds whatever the real ancestor turns out to be |
| `scripts/validate/validate_directory_modes.py` | Directory mode registry: every file that states a mode for the packaged directories agrees with the authority |
| `scripts/validate/validate_gitignore.py` | Ignore rules: every documented claim that a path is ignored holds, and no file is both tracked and ignored without a reason |
| `scripts/validate/validate_test_counts.py` | Test counts: the figures the evidence ledger states, held to the tree |
| `scripts/validate/validate_version_locations.py` | Version sites: every file that states the current version matches `Cargo.toml` |
| `scripts/validate/update_all_docs.py` | Batch documentation updater |
| `scripts/release/release.sh` | Automated version bumping and release |
| `scripts/dev/tauri-dev.sh` | Tauri development launcher |
| `scripts/test/full-test-suite.sh` | Complete validation suite, 29 sections recording 159 checks on a booted container under `--apply`. `suite_section_sizes` declares what each section records and `require_expected_total` refuses a run of the wrong size |
| `scripts/test/differential-suite.sh` | Differential harness: applies hardening, then asks `sshd -T`, `chage -l` and `stat -c %a` what the system enforces and compares that against `scan` (`--self-test` runs anywhere) |
| `scripts/test/run-cross-distro-tests.sh` | Non-interactive cross-distro test orchestrator (`--differential` swaps in the differential suite) |
| `scripts/test/root-test-suite.sh` | Root-level privilege tests inside a container: 34 results on a read-only run and 37 with `--apply`, counted from its pass, fail and skip calls |
| `scripts/test/ssh-ignored-suite.sh` | Boots the SSH fixture, reads the `export` line it prints, runs the three `#[ignore]` binaries that gate on `SSH_TEST_HOST` (`ssh_executor_tests`, `ssh_integration_tests`, `batch_ssh_integration`) and stops the machine; the tests gated on `NFTABLES_LIVE_APPLY_HOST` are skipped unless that variable is set, their names read from the test source at run time because they panic without it by design; one test thread per binary, since the tests share one sshd; wants a freshly created container |
| `scripts/test/manual-verification-test.sh` | Interactive verification tests |
| `scripts/containers/create-container.sh` | systemd-nspawn test containers for the seven test distributions (`arch`, `debian`, `ubuntu`, `fedora`, `rhel`, `opensuse`, `gentoo`) and the `arch-nftables` fixture |
| `scripts/test/timed-rollback-suite.sh` | The timed rollback (#239) on every distribution: applies inside a booted container with `--confirm-within 30s`, checks the root login is cut, and waits for the timer to bring it back, once through sshd and once through the firewall; a third case confirms and checks the change stays. Written 2026-12-21 and not run yet |
| `scripts/test/verify-rollback.sh` | Rollback verification for nspawn containers, in fourteen tests (TESTs 1-14). The [evidence ledger](evidence-ledger.md) cites it as an oracle for checkpoint and rollback |
| `scripts/test/cli-walk/walk-lib.sh` | Capture library: `run_recipe` records argv, stdout, stderr and exit code per invocation, `walk_skip` records what could not be attempted so an omission never reads as a pass, `walk_write_index` renders the index, and `walk_write_diff_pointer` names which distributions disagree with arch after `walk_normalise` blanks paths and timestamps. The one total check is that a `--format json` recipe produced parseable JSON, and it flags rather than fails |
| `scripts/test/cli-walk/recipes.sh` | Data only: every invocation, tagged with the minimum tier it needs (`unprivileged`, `root`, `booted`, `ssh`) and whether it is safe to repeat across phases. `RUNTIME_ID`, `RUNTIME_SESSION`, `RUNTIME_OUT` and `RUNTIME_SSH` are sentinels the runners substitute |
| `scripts/test/cli-walk/coverage.sh` | Recurses `--help` and fails if any discovered command has neither a recipe nor a written skip, so a new subcommand cannot be added and walked past |
| `scripts/test/cli-walk/selftest.sh` | Proves the capture machinery before a walk trusts it: files written, a failing command captured rather than swallowed, a timeout recorded as 124, a literal pipe escaped in the index, and the diff pointer naming a real difference while ignoring paths and timestamps |
| `scripts/test/cli-walk/cli-walk-host.sh` | Runs the `unprivileged` tier against this host and refuses every other tier structurally, because `apply` on the development host is the one unrecoverable action available here |
| `scripts/test/cli-walk/cli-walk-inner.sh` | Runs inside one container as root across the five phases (`pristine`, `mutate`, `applied`, `restore`, `restored`), resolving runtime ids between them from the CLI's own JSON |
| `scripts/test/cli-walk/cli-walk-container.sh` | Recreates and walks every container in `DISTRO_ORDER` with a bounded job pool, then runs the `ssh` tier last and alone against the booted fixture, and writes the cross-distribution diff pointer |
| `scripts/test/run-all-tests-parallel.sh` | Master runner: unit, cross-distro and Web UI GUI tests in parallel, desktop tests after |
| `scripts/test/run-package-tests.sh` | Package install runner: install, validate, functional test and uninstall in each nspawn container |
| `scripts/test/test-package-install.sh` | Runs inside a container for `run-package-tests.sh`: mirrors the PKGBUILD install, then checks layout, modes and function |
| `scripts/test/test-readiness-summary.sh` | Unprivileged unit test of the release-readiness summary's carry-forward |
| `scripts/test/polkit/detect-polkit-agent.sh` | Detects the desktop, its polkit agent and whether pkexec can show a dialog |
| `scripts/test/polkit/test-polkit-matrix.sh` | pkexec and polkit escalation checks across desktop environments |
| `scripts/test/polkit/test-polkit.sh` | Per-desktop polkit entry point, plus the no-agent error path |
| `scripts/containers/boot-ssh-test-container.sh` | Boots a test container with networking and sshd for the `#[ignore]` SSH tests |
| `scripts/containers/nftables-fixture.sh` | Puts a test container into the state where the firewall plugin selects nftables |
| `scripts/test/release-readiness-root.sh` | One root invocation for every suite an unprivileged session cannot start: the polkit matrix, then the cross-distro, differential, packaging and Web UI suites and the rollback readback. All seven containers are destroyed and rebuilt before each suite that runs inside one, and the run refuses to start unless the musl binary matches the working tree by version, commit and modification time |

---

## Documentation Files

Root files follow GitHub convention; everything else lives under `docs/` in
purpose-named directories.

| File | Purpose |
|------|---------|
| `README.md` | User documentation |
| `CHANGELOG.md` | Version history |
| `CONTRIBUTING.md` | Contribution guidelines |
| `SECURITY.md` | Security policy |
| `LICENSE` | Apache-2.0 licence |
| `docs/README.md` | Documentation index (map of everything under `docs/`) |
| `docs/ROADMAP.md` | Development roadmap |
| `docs/NEXT.md` | Session handoff and current state |

### End-user guide (`docs/guide/`)

| File | Purpose |
|------|---------|
| `docs/guide/getting-started.md` | First scan to first compliance report, task by task |
| `docs/guide/installation.md` | Installation guide for all supported distros (incl. Docker) |
| `docs/guide/troubleshooting.md` | Symptom-organised fixes (GUI launch, polkit, timer, partial scans) |
| `docs/guide/ssh-remote-scanning.md` | SSH remote scanning user guide |
| `docs/guide/desktop-environment-compatibility.md` | Polkit agent matrix per desktop environment |
| `docs/guide/upgrading.md` | Per-release notices for defects a hardened host keeps after upgrading, with how to check and fix |

### Example configurations (`docs/examples/`)

| File | Purpose |
|------|---------|
| `docs/examples/server.toml` | Directives that tighten the baseline for a server, each with the guide its value comes from |
| `docs/examples/desktop.toml` | Exceptions that keep Bluetooth, printing, network discovery and mobile broadband on a desktop |

### Reference (`docs/reference/`)

| File | Purpose |
|------|---------|
| `docs/reference/cli.md` | CLI command reference |
| `docs/reference/configuration.md` | Configuration reference (config.toml, scheduler, hosts.toml) |
| `docs/reference/naming-conventions.md` | Naming standards |
| `docs/reference/file-map.md` | This file |
| `docs/reference/data-flow.md` | Data flow diagrams |
| `docs/reference/distribution-validation.md` | Multi-distro validation results |
| `docs/reference/evidence-ledger.md` | Per-capability evidence: what each claim's tests actually ask, the command that reproduces the reading, and the ceiling on what it can show |
| `docs/reference/coverage-baseline.md` | Measured line coverage per crate and per file, what no test reaches at all, and the limitations of the measurement itself |
| `docs/reference/what-is-not-proven.md` | The release's stated limits, written for an operator: where this tool may well be correct and nothing has ever checked |
| `docs/reference/baseline-sources.md` | Every value the plugins check, its comparison and severity, and where it came from |

### Architecture (`docs/architecture/`)

| File | Purpose |
|------|---------|
| `docs/architecture/architecture.md` | Architecture overview |

### Contributing (`docs/contributing/`)

| File | Purpose |
|------|---------|
| `docs/contributing/building.md` | Build commands and workflow |
| `docs/contributing/testing.md` | Test commands and container suites |
| `docs/contributing/plugin-authoring.md` | How to write a hardening plugin |
| `docs/contributing/documentation.md` | Documentation validation and update commands |
| `docs/contributing/releasing.md` | Versioning and release process |

### Design (`docs/design/`)

| File | Purpose |
|------|---------|
| `docs/design/theming.md` | GUI theming system documentation |

### Plans and archives

| Location | Purpose |
|----------|---------|
| `docs/plans/` | Active plans (none at present) |
| `docs/plans/archive/` | Completed or superseded plans and design docs |
| `docs/security/external-audit-scope.md` | External audit scope (forward-looking) |
| `docs/security/archive/2026-02-25-internal-audit/` | 2026-02-25 internal audit record (report, tracker, threat model, domain notes) |
| `docs/assets/` | Logo and badge artwork |

---

## Test Files

Unit tests sit beside the source file they exercise, in a `#[cfg(test)]` module of their own file rather than inside it: `foo.rs` is accompanied by `foo/tests.rs`, and a `foo/mod.rs` by `foo/tests.rs` in the directory it already owns. They are still child modules, so they still read private items; only their location changed. Integration tests, which see the public API only, remain in each crate's `tests/` directory. The **Unit Tests** column below names the source files under test, not the files the tests live in.

The counts below are `#[test]` and `#[tokio::test]` annotations counted in the
tree, not a run total: a run also executes doctests and, for `hardener-ui`,
`wasm_bindgen_test` cases that no annotation count here covers. The table was
counted whole on **2026-08-28**. Since then each commit that adds or removes
tests has moved its own crate's row, and `scripts/validate/validate_file_map.py`
compares every row with the tree on each run. Treat them as the size of each
crate's declared test surface, and read the workspace run itself for what
passed.

The table covers the ten crates under `crates/` and sums to 2907. The eleventh
workspace member, `src-tauri`, carries 206 more, which is why the tree total the
evidence ledger records is 3113 and not this table's sum.

| Crate | Unit Tests | Integration Tests | Annotations |
|-------|------------|-------------------|-------------|
| hardener-common | `error.rs`, `file_utils.rs`, `binary_utils.rs`, `text.rs`, `vendor_config.rs`, `executor/mod.rs`, `executor/mock.rs` | `common_types.rs`, `error_tests.rs`, `file_utils_tests.rs`, `common/mod.rs` | 153 |
| hardener-compliance | `generator.rs`, `profiles.rs`, `scan_evidence.rs`, `config.rs`, `frameworks/iso27001.rs`, `output/mod.rs`, and five of `output/`: `text.rs`, `json.rs`, `csv.rs`, `html.rs`, `pdf.rs` | `assessment_honesty.rs`, `config_tests.rs`, `framework_tests.rs`, `report_tests.rs` | 151 |
| hardener-state | `db.rs`, `hash_chain.rs`, `signing.rs`, `manager.rs`, `checkpoint.rs`, `audit.rs`, `scan_manager.rs` | `audit_tests.rs`, `checkpoint_system.rs`, `db_tests.rs`, `scan_manager_tests.rs`, `signing_tests.rs`, `common/mod.rs` | 173 |
| hardener-distro | `lib.rs` | - | 9 |
| hardener-scheduler | `config.rs`, `db.rs`, `json_store.rs`, `runner.rs`, `daemon.rs`, `systemd.rs`, `schedule.rs`, `notification/*.rs` | - | 131 |
| hardener-cli | `cli.rs`, `output.rs`, `ssh_config.rs`, and sixteen of `commands/`: `apply.rs`, `audit.rs`, `batch.rs`, `checkpoint.rs`, `confirm.rs`, `exception.rs`, `exception/document.rs`, `history.rs`, `plugin_filter.rs`, `privilege.rs`, `report.rs`, `report_wizard.rs`, `scan.rs`, `scope.rs`, `state.rs`, `systemd.rs` | `batch_ssh_integration.rs` (live-sshd, `#[ignore]`), `ssh_refusal.rs` (drives the built binary), `config_flag.rs` (drives the built binary), `quiet_output.rs` (drives the built binary), `output_artefacts.rs` (drives the built binary), `scope_tests.rs` (drives the built binary), `packaging_wrapper.rs` (reads the RPM spec as text) | 403 |
| hardener-plugins | `lib.rs`, `strictness.rs`, `scan_outcome.rs`, `shell_config.rs`, and eight of the nine plugin modules, `updates` being tested from `tests/` only (`ssh/dropin.rs`, `ssh/include.rs`, `kernel/divergence.rs`, `firewall/divergence.rs`, `ssh/divergence.rs`, `ssh/staleness.rs`, `mac/divergence.rs`, `services/divergence.rs`, `audit/divergence.rs` and `audit/never_task.rs` also carry their own) | `*_tests.rs` (9 files), `*_mock_tests.rs` (10 files: one per plugin, plus `pam_hashing_mock_tests.rs`), `ssh_integration_tests.rs`, `common/mod.rs` | 1269 |
| hardener-core | `config.rs`, `config/scope.rs`, `config_loader.rs`, `config_validation.rs`, `plugin.rs`, `inventory.rs`, `context.rs`, `config_write.rs`, `executor/local.rs`, `executor/ssh.rs`, `executor/login_check.rs` | `config_env_precedence.rs`, `config_tests.rs`, `context_tests.rs`, `inventory_shared_path.rs`, `mock_executor_tests.rs`, `plugin_manager_tests.rs`, `registry_tests.rs`, `ssh_executor_tests.rs` | 274 |
| hardener-types | `lib.rs`, `remote.rs`, `scheduler.rs`, `time.rs` | `time_library_guard.rs` | 98 |
| hardener-ui | `keyboard.rs`, `state/mod.rs`, `utils/mod.rs`, `utils/theme.rs`, `utils/design.rs`, `pages/fleet_apply_page.rs`, the four drawn designs under `designs/`, and eight of `components/`: `area_map.rs`, `compliance_tab.rs`, `configure_section.rs`, `fleet_outcome_row.rs`, `modal.rs`, `scan_history_tab.rs`, `schedule_section.rs`, `security_score.rs` | - | 246 |

### Executor and Mock Test Files

Added with the executor abstraction in v0.3.0 and grown considerably since;
counts measured the same way as the table above, last re-counted on
2026-12-24. No validator checks this table.

| File | Purpose | Annotations |
|------|---------|-------------|
| `hardener-core/tests/inventory_shared_path.rs` | `load`/`save` against the shared inventory path | 3 |
| `hardener-core/tests/mock_executor_tests.rs` | MockExecutor unit tests | 15 |
| `hardener-core/tests/ssh_executor_tests.rs` | SshExecutor unit/integration tests | 19 |
| `hardener-plugins/tests/*_mock_tests.rs` | Mock-based plugin tests (10 files: one per plugin, plus `pam_hashing_mock_tests.rs`) | 633 |
| `hardener-plugins/tests/ssh_integration_tests.rs` | Plugin SSH integration tests | 15 |

---

## GUI Tests (Playwright + Desktop)

**235 Playwright tests in 14 files target the Web UI across every distro in `DISTRO_ORDER`.** The last container run, the v1.11.1 release run of 2026-12-20, was green on all seven at 187 of 187. The 48 added since have not run in that suite yet. [distribution-validation.md](distribution-validation.md) holds the readings. Separately from the Web UI suite, **89 desktop checks validate the Tauri app** through `scripts/test/run-desktop-tests.sh`, 43 in `tauri-ux-test.sh` and 46 in `tauri-functional-test.sh`, and **`gui-tests/run-tests.mjs` carries 28 checks** over keyboard navigation, themes, ARIA, clipboard and the TabBar. Those three figures are counts of distinct check names in the sources, not readings.

The rows below were counted again from the spec files on 2026-12-25, and they add up to the 235. They are written by hand and no validator reads them, and they had been too low since August, so check a row against its file before you quote it.

### Test Files

| File | Purpose |
|------|---------|
| `gui-tests/package.json` | npm dependencies (Playwright) |
| `gui-tests/playwright.config.js` | Playwright configuration (base URL, browser, timeouts) |
| `gui-tests/tauri-mock.js` | Tauri IPC mock (`window.__TAURI__`) covering all IPC commands |
| `gui-tests/spa-server.py` | SPA-aware HTTP server (port 8787, client-side routing) |
| `gui-tests/run-tests.mjs` | Node.js Playwright test orchestrator (28 checks: keyboard nav, themes, ARIA, clipboard, TabBar). Runs headed against a live dev server on `127.0.0.1:1420`, so it is not part of the container suite and no dated run of it is recorded |
| `scripts/test/gui/tauri-functional-test.sh` | Hyprland-based functional tests (46 tests: scan, apply, checkpoints, scheduler, remote, themes) |
| `scripts/test/gui/tauri-ux-test.sh` | Hyprland-based UX tests (43 tests: keyboard nav, tab bars, detail panels, fullscreen, skip link) |
| `gui-tests/debug-tabs.mjs` | Tab system debugging helper |
| `gui-tests/tests/helpers.js` | Shared test helpers and utilities |
| `gui-tests/tests/dashboard.spec.js` | T-DASH-01..13 (13 tests): Score, scan trigger, navigation and its shortcuts, activity, the area map |
| `gui-tests/tests/analysis.spec.js` | T-FIND-01..23, T-COMP-01..13, T-EXC-01..05 (42 tests): Findings, the state label, the lockout between a plain and a privileged scan, compliance and its filters, and finding-row exception authoring. T-FIND-18 runs once on Analysis and once on the Dashboard |
| `gui-tests/tests/hardening.spec.js` | T-CONF-01..16, T-HIST-01..06 and 11..16, T-APPLY-01..05, T-DIVG-01..05 (39 tests): Configure, history, what an executed apply produces, and the rollback modal's divergence section. T-DIVG-03 is parameterised over two widths (`-wide`, `-narrow`), so the five DIVG ids run as 6 tests |
| `gui-tests/tests/rollback-modal.spec.js` | T-RBM-01..09 (9 tests): the rollback modal's lifecycle around that divergence section |
| `gui-tests/tests/modal.spec.js` | T-MODAL-01..09 (9 tests): What the shared modal shell gives every dialog, which is the Tab trap, focus return and Escape, and the host dialog while its save runs |
| `gui-tests/tests/designs.spec.js` | T-DESIGN-01..05 (9 tests): Choosing and storing a design, and every page opened in every design. T-DESIGN-05 runs once per design |
| `gui-tests/tests/themes.spec.js` | T-THEME-01..09 (9 tests + 42 screenshots): all 7 themes. T-THEME-08 covers High Contrast and reads `body`'s computed colours as well as the attribute, because a beaten cascade renders as no theme and still carries the attribute; T-THEME-09 holds the selector's option list against this file's own list, so the next theme added cannot arrive uncovered. The 42 are generated at collection time from 6 states x 7 themes, the sixth being the rollback modal so that `.modal` is weighed in every theme rather than in one |
| `gui-tests/tests/errors.spec.js` | T-ERR-01..06 (6 tests): error handling, dismiss, and lists that fail to load |
| `gui-tests/tests/contrast.spec.js` | T-CONTRAST (7 tests, one per theme): the computed-cascade half of contrast checking (#158). Drives 13 routes, 11 of them into a state the default fixture does not produce. [distribution-validation.md](distribution-validation.md) carries the full row in its Spec Inventory |
| `gui-tests/tests/contrast-math.js` | The WCAG arithmetic behind `contrast.spec.js`: relative luminance, contrast ratio, source-over compositing of a translucent backdrop stack, which it no longer holds alone now that `validate_contrast.py` composites against declared surfaces, and the large-text threshold. Split out so it can be proved without a browser; `node gui-tests/tests/contrast-math.js` runs a self-check whose oracle is #158's own hand measurements |
| `gui-tests/tests/fleet.spec.js` | T-FLEET-01..17 (17 tests): Fleet scan view, including a failed host that still opens, lists that fail to load, the expanded host's persisted history rail, the state label on its findings, a refused duplicate target and a list that fails to reload after a save |
| `gui-tests/tests/fleet-apply.spec.js` | T-FAPPLY-01..11 (11 tests): Fleet Apply mode toggle, selection, confirm modal, the areas a rollback sends, and a host list that fails to load |
| `gui-tests/tests/remote.spec.js` | T-REMOTE-01..03 (3 tests): the `/remote` redirect, the saved host list, the Add Host form |
| `gui-tests/tests/scheduler.spec.js` | T-SCHED-01..11 (11 tests): A failed load and its retry, Scheduler and notification configuration, the two notes shown only while scheduled scanning is off, a page that is not editable before its config arrives, and a test send with unsaved values |
| `gui-tests/tests/settings.spec.js` | T-SET-01..08 (8 tests): the Settings page, the Appearance theme swatch grid (`ThemePicker`'s roving-tabindex keyboard nav and `aria-checked` state), and the About block's version/build identity |
| `gui-tests/output-dir.js` | Per-distro output/report path helper (`test-results/<distro>`, `test-reports/<distro>.json`), required by `playwright.config.js` and `tests/helpers.js` so the two do not disagree about the path |

### Runner Scripts

| File | Purpose |
|------|---------|
| `scripts/test/gui/run-gui-tests.sh` | Host orchestrator for Web UI tests across all distros |
| `scripts/test/gui/gui-test-inner.sh` | Container inner script (SPA server + headless Playwright, no X server); dynamically generates `index.html` at serve-time by stripping SRI `integrity` attributes and injecting `tauri-mock.js` into the built `dist/index.html` |
| `scripts/test/gui/run-tauri-gui-tests.sh` | Host orchestrator for Tauri desktop tests |
| `scripts/test/gui/tauri-gui-test-inner.sh` | Container inner script for Tauri desktop tests |

---

**Last Updated**: 2026-12-26
