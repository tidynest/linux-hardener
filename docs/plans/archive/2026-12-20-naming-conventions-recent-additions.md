# Naming conventions: additions, November and December 2025

> Moved on 2026-12-20 from `docs/reference/naming-conventions.md`, where it
> was the dated section "Additions, November and December 2025". Kept as it
> stood, so its names and counts describe the tree at the time.

---

### 2025-12-05 (GUI Styling)

**CSS Styling**:
- Added `styles.css` with dark terminal theme (~500 lines)
- CSS Variables for colours, typography, spacing (e.g., `--bg-primary`, `--accent-green`, `--font-mono`)
- Component class naming: `kebab-case` (e.g., `.security-score`, `.nav-links`, `.severity-badge`)
- State class naming: `<component>-<state>` (e.g., `.score-good`, `.score-warning`, `.score-critical`, `.score-pending`)

### 2025-12-05 (WASM Fix)

**hardener-types Crate**:
- New crate for WASM-compatible shared type definitions
- Contains all types previously in hardener-common/src/types.rs, hardener-core/src/plugin.rs, hardener-compliance/src/report.rs
- Dependencies: serde, chrono only (no system dependencies)
- Key exports: `PluginId`, `Severity`, `FindingCategory`, `ComplianceFramework`, `Finding`, `ScanResult`, `ApplyResult`, `ComplianceReport`, `ControlResult`, `ComplianceSummary`

**Type Re-exports**:
- `hardener-common/src/types.rs` now uses `pub use hardener_types::*;`
- `hardener-core/src/plugin.rs` now re-exports from hardener-types
- `hardener-compliance/src/report.rs` now re-exports from hardener-types
- `hardener-ui/src/types.rs` now uses `pub use hardener_types::*;`

**hardener-compliance Feature Gate**:
- krilla PDF library now behind `pdf` feature (default enabled)
- Allows WASM builds to exclude native PDF dependencies

### 2025-12-05 (History/Systemd)

**History CLI Domain**:
- Added `HistoryAction` enum with variants: `List`, `Show`, `Export`
- CLI commands: `history list`, `history show`, `history export`
- Helper functions: `list()`, `show()`, `export()`, `open_database()`, `format_timestamp()`, `print_session_detail()`, `truncate_string()`
- Internal struct: `SessionDetail` for JSON serialisation

**Systemd Integration Domain**:
- Added `SystemdGenerator` struct for unit file generation
- Added module-level helper functions: `service_name()`, `timer_name()`, `system_unit_path()`, `user_unit_path()`
- Added `cron_to_calendar()` function for cron-to-systemd conversion
- CLI commands: `systemd generate`, `systemd install`, `systemd uninstall`, `systemd status`
- Added `SystemdAction` enum to CLI

### 2025-12-04

**Scheduler/Daemon Domain**:
- Added `Daemon` struct for cron-scheduled scanning
- Fields use `daemon_*` prefix: `daemon_config`, `daemon_runner`, `daemon_scheduler`, `daemon_shutdown_tx`, `daemon_scan_in_progress`
- Added `ScanRunner` struct for scan orchestration
- Added `ScanSummary` struct for notification payloads
- Added `TriggerType` enum: `Scheduled`, `Manual`, `Systemd`
- Added `JsonStore` struct for timestamped JSON output
- Added `ScanHistoryManager` for SQLite scan history
- Added `SchedulerConfig`, `StorageConfig`, `NotificationConfig` structs
- Config fields use domain prefixes: `scheduler_*`, `storage_*`

### 2025-11-24

**Plugin Naming Standardisation**:
- Standardised ALL plugin struct names to `*HardeningPlugin` pattern
- Standardised ALL plugin IDs to use descriptive suffixes (e.g., `-hardening`)
- Updated kernel plugin ID from `"kernel"` to `"kernel-hardening"` for consistency
- Confirmed struct names: All 8 plugins now follow `<Domain>HardeningPlugin` pattern
- Added comprehensive plugin ID naming convention documentation
- Added rationale for descriptive suffixes (prevents ambiguity)
- Special case documented: `"service-minimisation"` uses British spelling and descriptive function name

**Plugin ID and Struct Name Reference**:
- `KernelHardeningPlugin` → `"kernel-hardening"`
- `SshHardeningPlugin` → `"ssh-hardening"`
- `FirewallHardeningPlugin` → `"firewall-hardening"` (struct previously was `FirewallPlugin`)
- `PamHardeningPlugin` → `"pam-hardening"`
- `ServicesHardeningPlugin` → `"service-minimisation"` (struct previously was `ServicesPlugin`)
- `AuditHardeningPlugin` → `"audit-hardening"`
- `PermissionsHardeningPlugin` → `"permissions-hardening"`
- `MacHardeningPlugin` → `"mac-hardening"` (struct previously was `MacPlugin`)

**Bug Fix**:
- Fixed critical frontend bug where configuration page was sending incorrect plugin IDs to backend
- Only kernel plugin was working due to ID mismatch; now all 8 plugins work correctly

**Verification**:
- All 53 tests passing (36 plugin + 17 core)
- Tauri application builds successfully
- Backend plugin registration and ID resolution verified working
- Known issue: Wayland/GBM graphics errors on some Linux configurations (workaround: use `GDK_BACKEND=x11`)

### 2025-11-23

**User Interface (Leptos) Domain**:
- Added page component naming pattern: `<Name>Page` suffix for route handlers
- Added reusable component naming: `<Name>` without suffix
- Added component props patterns: descriptive names, no special prefixes
- Added UI state signal patterns: descriptive names (e.g., `is_scanning`, `selected_finding`)
- Added CSS class naming: kebab-case matching component/purpose
- Comprehensive examples for all UI naming patterns

### 2025-11-22

**Firewall Management Domain**:
- Added `FirewallBackend` trait
- Added backend structs: `FirewalldBackend`, `UfwBackend`, `NftablesBackend`
- Added `FirewallPlugin` struct
- Added `Rule` struct with `rule_*` field prefixes
- Added helper functions: `execute_firewall_cmd`, `get_default_zone`, `parse_nft_rule_line`, `build_nft_rule_args`, `get_baseline_rules`

**SSH Hardening Domain**:
- Added `SshHardeningPlugin` struct
- Added `SshConfigDirective` struct with `ssh_*` field prefixes
- Added constants: `SSH_DIRECTIVES`, `SSH_CONFIG_PATH`, `SSH_BACKUP_DIR`
- Added helper functions: `parse_ssh_directive`, `apply_ssh_directive`, `create_ssh_config_backup`, `restart_ssh_service`

**Service Minimisation Domain**:
- Added `ServicesPlugin` struct
- Added `ServiceDirective` struct with `service_*` field prefixes
- Added constant: `UNNECESSARY_SERVICES`
- Added helper functions: `is_service_exists`, `is_service_enabled`, `is_service_active`, `stop_service`, `disable_service`, `mask_service`

**MAC (Mandatory Access Control) System Domain**:
- Added `MacPlugin` struct
- Added `MacSystem` enum (SELinux, AppArmor)
- Added helper functions: `detect_mac_system`, `get_selinux_mode`, `set_selinux_enforcing`, `get_apparmor_status`, `count_apparmor_profiles`
- Filesystem-based detection patterns: `/sys/fs/selinux`, `/sys/kernel/security/apparmor`
- Command execution patterns: `getenforce`, `setenforce`, `aa-status`

**Updated Patterns**:
- Backend struct naming: `<Technology>Backend` (e.g., FirewalldBackend, NftablesBackend)
- Rule field naming: All fields prefixed with `rule_` for clarity
- SSH directive fields: All fields prefixed with `ssh_` for clarity
- Service directive fields: All fields prefixed with `service_` for clarity
- MAC system enum naming: Direct technology names (SELinux, AppArmor) without prefixes
- Comprehensive examples added for all new domains
