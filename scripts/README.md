# Project Scripts

**Last Updated**: 2026-12-24

This directory contains utility scripts for the Linux Hardening Tool project.

## Directory Layout

| Subdirectory | Contents |
|--------------|----------|
| `containers/` | systemd-nspawn container lifecycle: `create-container.sh` (the seven test distributions and the `arch-nftables` fixture), `boot-ssh-test-container.sh` (booted SSH fixture; confirms a real login before reporting ready), `nftables-fixture.sh` (makes nftables the selected backend in a container; stops every other running machine first) |
| `test/` | Host-side test suites and orchestrators: cross-distro, package-install, root/full suites, desktop tests, rollback verification, parallel runner, plus `release-readiness-root.sh` which batches every root-only suite into one invocation, and `test-readiness-summary.sh`, the one unprivileged unit test of that batcher's summary carry-forward |
| `test/gui/` | GUI test runners and inner scripts (Web UI and Tauri desktop), plus the host desktop UX/functional suites |
| `test/polkit/` | Polkit authentication matrix tests and agent detection helper: `test-polkit-matrix.sh [--interactive]`, which exits 2 when nothing failed but a precondition was absent so part of the matrix never ran; `test-polkit.sh <gnome\|kde\|xfce\|no-agent> [--interactive]`; and `detect-polkit-agent.sh`, which prints a report or can be sourced for its functions |
| `test/cli-walk/` | The CLI walk, seven scripts that run every CLI command and capture its output for a person to read; see [testing.md](../docs/contributing/testing.md#cli-walk-staging-not-asserting) |
| `validate/` | Documentation and naming validators (`validate_*.py`) plus the auto-updater `update_all_docs.py` |
| `release/` | `release.sh` (version bumping, changelog, release gate) |
| `dev/` | `tauri-dev.sh` (Tauri development launcher) |
| `badges/` | `generate.js` (regenerates the README status badges as local SVGs under `docs/assets/badges/`, using shields.io's renderer offline) plus the vendored logo glyphs |
| `lib/` | Shared shell helpers sourced by the test scripts: `common.sh` (logging, colours, guards), `parallel.sh` (job control for `--parallel`) and `sshd-privsep.sh` (creates the privilege separation directory sshd needs in an unbooted container) |
| `screenshots/` | The headless screenshot harness: renders the real UI with mock data and refreshes `docs/assets/screenshots/`. See its own `README.md` |

`build_identity.rs` stays at the `scripts/` root: it is referenced as a
`build =` script by both `crates/hardener-cli/Cargo.toml` and
`crates/hardener-ui/Cargo.toml`.

## Quick Reference

| Task | Command |
|------|---------|
| **Start Tauri dev** | `./scripts/dev/tauri-dev.sh` |
| **Validate all docs** | `./scripts/validate/validate_all.py` |
| **Quick validation** | `./scripts/validate/validate_all.py --quick` |
| **Auto-fix docs** | `./scripts/validate/update_all_docs.py --apply` |
| **Refresh doc screenshots** | `cd scripts/screenshots && python3 build.py && (python3 serve.py &) && node capture-docs.js ../../docs/assets/screenshots` |
| **Check naming** | `./scripts/validate/validate_naming.py` |
| **Verify versions** | `./scripts/release/release.sh --verify` |
| **Dry-run release** | `./scripts/release/release.sh patch --dry-run` |
| **Actual release** | `./scripts/release/release.sh patch --no-push` |
| **Create test container (Arch)** | `sudo ./scripts/containers/create-container.sh arch` |
| **Enter test container** | `sudo ./scripts/containers/create-container.sh arch enter` |
| **Create Debian container** | `sudo ./scripts/containers/create-container.sh debian` |
| **Create Ubuntu container** | `sudo ./scripts/containers/create-container.sh ubuntu` |
| **Create Fedora container** | `sudo ./scripts/containers/create-container.sh fedora` |
| **Create openSUSE container** | `sudo ./scripts/containers/create-container.sh opensuse` |
| **Create Rocky 10 container** | `sudo ./scripts/containers/create-container.sh rhel` |
| **Create Gentoo container** | `sudo ./scripts/containers/create-container.sh gentoo` |
| **Verify rollback** | `sudo ./scripts/test/verify-rollback.sh` |
| **Run root tests** | `sudo ./scripts/test/root-test-suite.sh` |
| **Run root tests (full)** | `sudo ./scripts/test/root-test-suite.sh --apply` |
| **Full test suite** | `sudo ./scripts/test/full-test-suite.sh` |
| **Manual verification** | `sudo ./scripts/test/manual-verification-test.sh` |
| **Cross-distro tests** | `sudo ./scripts/test/run-cross-distro-tests.sh --apply` |
| **Cross-distro + GUI** | `sudo ./scripts/test/run-cross-distro-tests.sh --apply --gui` |
| **Single distro test** | `sudo ./scripts/test/run-cross-distro-tests.sh --distro arch` |
| **GUI tests (Web UI)** | `sudo ./scripts/test/gui/run-gui-tests.sh` |
| **Tauri GUI tests** | `sudo ./scripts/test/gui/run-tauri-gui-tests.sh` |
| **Desktop tests (host)** | `./scripts/test/run-desktop-tests.sh` |
| **SSH ignored tests (booted fixture)** | `./scripts/test/ssh-ignored-suite.sh` |
| **Fresh login after apply (#238)** | `sudo bash -c './scripts/test/login-check-suite.sh'` |
| **Timed rollback (#239)** | `sudo bash -c './scripts/test/timed-rollback-suite.sh'` |
| **PARALLEL: All tests** | `sudo ./scripts/test/run-all-tests-parallel.sh --apply` |
| **PARALLEL: All + desktop** | `sudo ./scripts/test/run-all-tests-parallel.sh --apply --desktop` |
| **PARALLEL: All + kitty** | `sudo ./scripts/test/run-all-tests-parallel.sh --apply --kitty` |
| **PARALLEL: CLI only** | `sudo ./scripts/test/run-cross-distro-tests.sh --parallel --apply` |
| **PARALLEL: GUI only** | `sudo ./scripts/test/gui/run-gui-tests.sh --parallel` |
| **Package install tests** | `sudo ./scripts/test/run-package-tests.sh` |
| **Single distro pkg test** | `sudo ./scripts/test/run-package-tests.sh --distro arch` |
| **Release readiness pre-check** | `./scripts/test/release-readiness-root.sh --dry-run` |
| **Release readiness (all root suites)** | `sudo ./scripts/test/release-readiness-root.sh` |
| **Release readiness (one suite)** | `sudo ./scripts/test/release-readiness-root.sh --only differential` |
| **Readiness summary unit test** | `./scripts/test/test-readiness-summary.sh` (unprivileged, ~1s) |

---

## Cargo Target Directory Resolution

The host-side runners do not assume binaries live under `./target`. How they
find the cargo target directory, and how the container runners mount it, is in
[testing.md](../docs/contributing/testing.md#cargo-target-directory-resolution).

---

## Tauri Development Launcher

**Script**: `tauri-dev.sh`

**Purpose**: Bulletproof Tauri dev server launcher for Arch Linux + Hyprland + NVIDIA. Automatically detects session type and applies WebKitGTK workarounds to prevent blank windows and crashes.

**Usage**:
```bash
# Standard launch
./scripts/dev/tauri-dev.sh

# Pass additional arguments to cargo tauri dev
./scripts/dev/tauri-dev.sh --release
```

**What It Does**:

1. **Session Detection**: Identifies Wayland/X11/Hyprland environment
2. **NVIDIA Workaround**: Sets `WEBKIT_DISABLE_DMABUF_RENDERER=1` if NVIDIA GPU detected
3. **Hyprland Workaround**: Sets `WEBKIT_DISABLE_COMPOSITING_MODE=1` for Hyprland sessions
4. **Pre-flight Checks**:
   - Verifies `webkit2gtk-4.1` and `librsvg` packages installed
   - Ensures `wasm32-unknown-unknown` target available
   - Kills existing processes on port 1420
   - Terminates lingering app processes

**Environment Variables Set**:
| Variable | Condition | Purpose |
|----------|-----------|---------|
| `WEBKIT_DISABLE_DMABUF_RENDERER=1` | NVIDIA GPU detected | Fixes blank window on NVIDIA+Wayland |
| `WEBKIT_DISABLE_COMPOSITING_MODE=1` | Hyprland session | Fixes resize crashes in Hyprland |
| `RUST_BACKTRACE=1` | Always | Better error messages |
| `RUST_LOG=info` | Default (overridable) | Logging level |
| `HARDENER_UI_DIR` | Always | Absolute path to `crates/hardener-ui`, so Tauri's hooks find the frontend from any working directory |

**When To Use**:
- Always use this script instead of raw `cargo tauri dev` on Wayland systems
- Essential for NVIDIA GPU users on Wayland
- Required for Hyprland window manager

**Manual Alternative** (if script unavailable):
```bash
WEBKIT_DISABLE_COMPOSITING_MODE=1 cargo tauri dev
```

**Exit Codes**:
- `0`: Dev server exited normally
- `1`: Pre-flight check failed (missing package, etc.)

**Dependencies**:
- Bash
- `lspci` or `nvidia-smi` (for GPU detection)
- `pacman` (for package verification)
- `lsof` (for port conflict detection)

---

## Master Validation Script

**Script**: `validate_all.py`

**Purpose**: Runs all documentation validators in one go and provides a unified summary.

**Usage**:
```bash
# Run all validations
./scripts/validate/validate_all.py

# Auto-fix issues where possible
./scripts/validate/validate_all.py --fix

# Quick mode (skip slower checks)
./scripts/validate/validate_all.py --quick
```

**What It Runs**:
| Validator | Script | Description |
|-----------|--------|-------------|
| Version Synchronisation | `release.sh --verify` | Checks version numbers match |
| Readiness Tooling | `test-readiness-summary.sh` | Checks, unprivileged, that the readiness batch never counts a summary row carried from a previous run, and that every suite log states which binary it exercised |
| file-map.md Completeness | `validate_file_map.py` | All source files documented |
| Plugin Documentation | `validate_plugin_docs.py` | Plugin tables match source |
| Tauri Command Documentation | `validate_tauri_docs.py` | Every `#[tauri::command]` in the `src-tauri/src/commands/` tree is documented in `file-map.md`, every `tauri_bindings.rs` invoke names a command that exists, and every command is registered in `main.rs`, `build.rs` and `capabilities/default.json` |
| Last Updated Dates | `validate_last_updated.py` | Dates current with git |
| Doc Comment Attachment | `validate_doc_attachment.py` | No `///` block silently reassigned to the following item |
| File Creation Sites | `validate_write_sites.py` | Every file-creating plugin call site carries a written reason its parent directory exists, and a written answer to whether a rollback reaches what it creates; every literal `cp` copies with both `-p` and `--no-dereference` |
| Unit State Reads | `validate_unit_state_reads.py` | Every `systemctl is-enabled` call site says whether it judges systemd's word or its exit status, and why, with the answer cross-checked against the code |
| Doc Sync Targets | `validate_doc_targets.py` | The updater's declared targets and the tree agree in both directions |
| Badges | `validate_badges.py` | Every badge under `docs/assets/badges/` renders the label and message `scripts/badges/generate.js` declares for it |
| Policy Exception Sites | `validate_policy_exception_sites.py` | Every scan finding that hardcodes `finding_exception: ExceptionOutcome::NotConfigured` carries a comment saying why |
| Persisted Finding Fields | `validate_persisted_finding_fields.py` | Every field the `Finding` rebuild in `ScanHistoryManager::get_result_findings` gives a hardcoded default, rather than reading from the database row, carries a comment saying why |
| GUI Mock Fixtures | `validate_gui_mock_fixtures.py` | Every payload `gui-tests/tauri-mock.js` returns carries the fields the Rust type requires and no field it does not have, and every enum-valued field names a real variant |
| Documented Exception Keys | `validate_documented_exception_keys.py` | Every exception key `docs/reference/configuration.md` publishes exists as a string literal in the plugins |
| Baseline Sources | `validate_baseline_sources.py` | `docs/reference/baseline-sources.md` against the baseline tables in the plugins: every setting has exactly one row, and its default, comparison and severity are the code's |
| Evidence Ledger | `validate_evidence_ledger.py` | Every path `docs/reference/evidence-ledger.md` cites anywhere in the file still exists |
| CHANGELOG Headings | `validate_changelog_headings.py` | No release entry repeats a change-type heading |
| .SRCINFO | `validate_srcinfo.py` | `packaging/.SRCINFO` says what `packaging/PKGBUILD` declares |
| Directory Modes | `validate_directory_modes.py` | The mode of `/etc/linux-hardener`, `/var/lib/linux-hardener` and `/var/log/linux-hardener` against `packaging/PKGBUILD`, across every site that states one |
| Test Assertions | `validate_test_assertions.py` | Every test in the tree reaches an assertion on every path through its body |
| Markdown Links | `validate_doc_links.py` | Every markdown link in a tracked `.md` file resolves for a reader who has only the repository |
| CLI Documentation | `validate_cli_docs.py` | Every command and subcommand in `cli.rs` appears in each reference surface, `docs/reference/cli.md` and the man page, and has a worked example in `README.md` |
| Compliance Framework List | `validate_compliance_docs.py` | Framework tables, the prose lists in README.md, SECURITY.md and CONTRIBUTING.md, and the suite's array match the enum |
| Cross-Document Facts | `validate_cross_document_facts.py` | A fact stated in more than one document against the site that owns it |
| Ignore Rules | `validate_gitignore.py` | Every path a document says is ignored still is, and no file is tracked and ignored at once without a registered reason |
| Colour Contrast | `validate_contrast.py` | Every foreground and background pair `crates/hardener-ui/styles.css` declares together in one rule clears WCAG AA, across all seven themes |
| Version Locations | `validate_version_locations.py` | Every file stating the CURRENT version agrees with `Cargo.toml`, and any tracked file carrying a current-version marker that is not registered fails rather than passing unseen |
| Test Counts | `validate_test_counts.py` | The test-count figures in `docs/reference/evidence-ledger.md` against the tree, without running cargo |
| README Limitations | `validate_readme_claims.py` | Every "Known limitations" bullet in README.md is held to the code that would make it false |

**Modes**:
- Default: Runs all 30 checks in the table above, which are 28 Python validators plus two shell checks, `release.sh --verify` and `test-readiness-summary.sh`
- `--quick`: Skips five validators: CLI Documentation, Compliance Framework List, Cross-Document Facts, Colour Contrast and Version Locations (faster)
- `--fix`: Passes `--fix` to `validate_last_updated.py` only. `validate_file_map.py` also takes `--fix`, but `validate_all.py` never passes it

Some validators take flags `validate_all.py` never passes: `--self-test` on
`validate_badges.py`, `validate_baseline_sources.py`,
`validate_readme_claims.py` and `validate_test_assertions.py`, `--selftest` on
`update_all_docs.py`, `--explain SELECTOR` on `validate_contrast.py`, and
`--fix` on `validate_file_map.py`.

**Exit Codes**:
- `0`: All validations passed
- `1`: One or more validations failed

**Example Output**:
```
############################################################
#  Linux Hardener - Documentation Validator         #
############################################################

============================================================
Running: Version Synchronisation
============================================================
...

############################################################
#  Summary                                                 #
############################################################

  ✓ Version Synchronisation: passed
  ✓ file-map.md Completeness: passed
  ✓ Plugin Documentation: passed
  ✓ Tauri Command Documentation: passed
  ✓ Last Updated Dates: passed
  ✓ Doc Comment Attachment: passed
  ...
  ✓ CLI Documentation: passed
  ✓ Compliance Framework List: passed

All 30 validations passed!
```

**Integration with CI/CD**: none. No workflow runs `validate_all.py`; run it
locally. `release.sh` step 2c runs it with `--quick`.

**Dependencies**:
- Python 3.10+
- Bash (for release.sh)
- Git (for date validation)

---

## Naming Convention Validator

**Script**: `validate_naming.py`

**Purpose**: Validates that all Rust code follows the naming conventions defined in `docs/reference/naming-conventions.md`

**Usage**:
```bash
# Run from project root
./scripts/validate/validate_naming.py

# Or with python3 explicitly
python3 scripts/validate/validate_naming.py
```

**What It Checks**:
- ✅ Struct names use PascalCase
- ✅ Enum names use PascalCase
- ✅ Trait names use PascalCase (and don't end with "Trait")
- ✅ Function names use snake_case
- ✅ Constant names use SCREAMING_SNAKE_CASE
- ✅ No forbidden abbreviations (mgr, ctx, cfg, cmd, etc.)
- ✅ British English spellings (authorise, colour, organisation)
- ✅ No em-dash or en-dash in any tracked file, including the two written as
  Rust unicode escapes rather than as the glyph
- ✅ Rule 6, one name for the project: the pre-#51 project name in any tracked
  file that no allow-list entry exempts. Unlike the checks above this one reads
  every tracked file whatever its suffix, since the name reaches `.desktop`,
  `.policy` and `.service` files. Every exemption is now permanent: the AUR
  resubmission landed on 2026-08-29, and the three files still naming the old
  package do so to tell an operator crossing the rename what they cross from

**Exit Codes**:
- `0`: All naming conventions validated successfully
- `1`: Naming convention errors found

**Example Output**:
```
🔍 Validating naming conventions...

❌ Found 2 naming convention error(s):

  crates/hardener-core/src/plugin.rs:45
    [Function Name] Function 'scanSystem' should use snake_case
    Suggestion: scan_system

  crates/hardener-plugins/src/kernel/mod.rs:12
    [Constant Name] Constant 'KernelParams' should use SCREAMING_SNAKE_CASE
    Suggestion: KERNEL_PARAMS

⚠️  Found 1 naming convention warning(s):

  crates/hardener-core/src/context.rs:78
    [Abbreviation] Avoid abbreviation 'ctx'
    Suggestion: Use 'context' instead

Summary: 2 errors, 1 warnings

Refer to docs/reference/naming-conventions.md for complete naming standards.
```

**Integration with CI/CD**:

This script can be added to CI/CD pipeline to enforce naming conventions. No
workflow runs it today, and `validate_all.py` does not run it either.

Example GitHub Actions workflow:
```yaml
- name: Validate Naming Conventions
  run: ./scripts/validate/validate_naming.py
```

**Dependencies**:
- Python 3.8+
- No external packages required (uses standard library only)

---

## Pre-Commit Hook

Nothing in this repository installs a pre-commit hook, so a fresh clone runs no
naming validation on commit. To add one by hand:

```bash
printf '#!/bin/sh\nexec ./scripts/validate/validate_naming.py\n' > .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

Once installed it runs on every `git commit` command. Until then, run
`./scripts/validate/validate_naming.py` yourself.

---

## Release Script

`release.sh` bumps the version, runs the release gate and tags the release. Its
steps and flags are in
[docs/contributing/releasing.md](../docs/contributing/releasing.md).

---

## File Map Validator

**Script**: `validate_file_map.py`

**Purpose**: Validates that `docs/reference/file-map.md` accurately reflects all Rust source files in the workspace.

**Usage**:
```bash
# Run from project root
./scripts/validate/validate_file_map.py

# Generate stub entries for missing files
./scripts/validate/validate_file_map.py --fix
```

**What It Checks**:
- All `.rs` files in `crates/` and `src-tauri/src/` are documented
- No deleted files remain documented in file-map.md
- Files are listed under their correct crate sections
- A description claiming "N tests" agrees with the file it describes, counted
  from its `#[test]` and `#[tokio::test]` declarations

**Exit Codes**:
- `0`: file-map.md is complete and accurate
- `1`: Discrepancies found (missing or extra files, or a test count the source
  does not support)

**Example Output (Discrepancies Found)**:
```
Validating file-map.md completeness...

Files missing from file-map.md (3):

  hardener-state:
    - crates/hardener-state/src/scan_history.rs
    - crates/hardener-state/src/scan_manager.rs

  hardener-ui:
    - crates/hardener-ui/src/components/tabs.rs

file-map.md validation failed

Run with --fix to generate stub entries for missing files.
```

**Example Output (--fix mode)**:
```
Suggested stub entries:

# Add to hardener-state section:
| `crates/hardener-state/src/scan_history.rs` | Scan History | Implemented |
| `crates/hardener-state/src/scan_manager.rs` | Scan Manager | Implemented |
```

**Exclusions**:
- Shared test utilities (`/tests/common/`) are excluded; test files themselves are NOT
- Build artefacts (`/target/`) are excluded

**Dependencies**:
- Python 3.10+
- No external packages required (uses standard library only)

---

## Cross-Document Fact Validator

**Script**: `validate_cross_document_facts.py`

**Purpose**: Holds a fact stated in more than one document to the site that owns
it. The canonical source is named per fact: the tree where the tree decides it,
one named document where a measurement does.

**Example Output**, the last lines of a green run:
```
All 44 registered sites agree with their source
  Dated readings are deliberately not registered.
```

That first line is registered against the validator's own registry, so it
moves on every registry change. The per-fact lines above it in a real run are
not held here.

---

## Documentation Auto-Updater

**Script**: `update_all_docs.py`

**Purpose**: Automatically updates documentation files with data from source code. Safe, idempotent updates that won't break prose.

**Usage**:
```bash
# Preview changes (dry-run)
./scripts/validate/update_all_docs.py

# Apply changes
./scripts/validate/update_all_docs.py --apply

# Prove the date derivation against a throwaway repository
./scripts/validate/update_all_docs.py --selftest
```

**Idempotency is enforced rather than asserted.** It did not hold until
2026-08-14: the date came from the last commit touching a file for any reason,
including the tool's own stamp, so `--apply` made every file it wrote stale
again and a second run demanded a newer date for a document nobody had edited
(#172). `--selftest` builds a real repository, commits a content change, then a
stamp-only change, and fails if the second is taken as the answer. Six cases,
including a root commit, two stamp-only commits in a row, and a commit that
moves the stamp *and* the body, which must count.

**What It Auto-Fixes**:
| Category | Action |
|----------|--------|
| Last Updated dates | Syncs to the last commit that changed the file's content, ignoring commits that only move the stamp |
| file-map.md | Adds stub entries for new source files |
| Compliance counts | Updates framework control counts |
| Tauri signatures | Regenerates command signatures |
| Version references | Syncs to Cargo.toml version |

**What It Cannot Fix** (requires manual attention):
- Plugin names and descriptions in README.md
- CLI command examples and explanations
- Architecture prose and design docs
- Removing stale/deleted entries

**Integration with release.sh**:

This script is automatically called during the release process:
```
release.sh
  ├── Step 2b: update_all_docs.py --apply
  └── Step 2c: validate_all.py --quick
```

If validation fails after auto-update, you'll be prompted to continue or abort.

**Exit Codes**:
- `0`: All updates successful
- `1`: Manual fixes needed (see output)

**Example Output**:
```
############################################################
#  Documentation Auto-Updater                              #
############################################################

Running in preview mode (use --apply to write changes)

Updating Last Updated dates...
  ✓ Would update: docs/architecture/architecture.md: 2025-12-01 → 2025-12-06

Checking file-map.md for missing files...
  ✓ Would update: Added stub for crates/hardener-state/src/new_file.rs

Updating compliance framework counts...
  ✓ Would update: architecture.md: CIS → 38

Checking for issues requiring manual attention...
  ! Manual fix needed: Plugin 'New Plugin' missing from README.md

Summary: 3 pending updates, 1 manual fix needed
```

**Dependencies**:
- Python 3.10+
- Git (for date lookup)

---

## Last Updated Date Validator

**Script**: `validate_last_updated.py`

**Purpose**: Validates that "Last Updated" dates in markdown files are current with git history, and can auto-fix stale dates.

**Usage**:
```bash
# Check for stale dates
./scripts/validate/validate_last_updated.py

# Auto-fix stale dates
./scripts/validate/validate_last_updated.py --fix
```

**What It Checks**:
- Scans all `.md` files in project root, `docs/`, and `scripts/`
- Scans the root `*.md` files, every `.md` under `docs/` and `scripts/README.md`, skipping gitignored files
- Compares documented "Last Updated" date against git commit history
- Flags any date older than the last git change to that file's content, with no tolerance; archived documents are skipped

**Supported Date Formats**:
```markdown
**Last Updated**: 2026-08-18
*Last Updated*: 2025-12-06
Last Updated: 2025-12-06
```

**Exit Codes**:
- `0`: All dates are current (or only missing dates, which are warnings)
- `1`: Stale dates found (unless --fix is used)

**Example Output**:
```
Validating 'Last Updated' dates in markdown files...

Found 15 markdown files to check

Current files (2):
  ✓ docs/reference/naming-conventions.md: 2025-12-04
  ✓ scripts/README.md: 2025-12-06

Files without 'Last Updated' date (13):
  - README.md
  - docs/ROADMAP.md
  ...

Warning: 13 file(s) missing 'Last Updated' date
```

**Example Output (Stale Dates)**:
```
Stale dates found (2):
  ✗ docs/architecture/architecture.md
      Documented: 2025-11-15
      Git shows:  2025-12-06 (21 days newer)

Run with --fix to update stale dates automatically
```

**Dependencies**:
- Python 3.10+
- Git (for commit history lookup)
- No external packages required

---

## Safe Root Testing Infrastructure

Eight scripts for root-level testing in isolated containers.

### Why Isolated Testing?

The hardener modifies critical system files (`/etc/sysctl.conf`, `/etc/ssh/sshd_config`, firewall rules, etc.). Testing these operations on a real system risks:
- Breaking SSH access
- Locking yourself out
- Misconfiguring services

**Solution**: Use a systemd-nspawn container that provides complete isolation with full systemd support.

---

### Test Container Creator

**Script**: `create-container.sh`

**Purpose**: Creates and manages the isolated systemd-nspawn test containers for the seven test distributions. The distro is the first argument; the Arch container is the primary one used by most suites.

**Usage**:
```bash
# Create Arch container (one-time, ~2-3 minutes)
sudo ./scripts/containers/create-container.sh arch

# Enter existing container
sudo ./scripts/containers/create-container.sh arch enter

# Clean up container
sudo ./scripts/containers/create-container.sh arch clean

# Clean up without the confirmation prompt
sudo ./scripts/containers/create-container.sh arch clean --no-confirm

# Check an existing container against its contract
sudo ./scripts/containers/create-container.sh arch verify

# Quick shell, no systemd boot
sudo ./scripts/containers/create-container.sh arch shell
```

**Options**: `--no-confirm` answers the `clean` deletion prompt with yes, and
may appear in any argument position. It exists for the recreate-then-measure
loop: a measurement taken against a container that survived the loop is not a
baseline, and five prompts in a row is where that gets skipped. Any other
unrecognised option is refused rather than ignored, so a mistyped flag cannot
leave the loop waiting on a keypress.

**What It Does**:
1. Creates an Arch Linux rootfs at `/var/lib/machines/hardener-test`
2. Installs `base`, `base-devel` and the test packages (`openssh`, `audit`, `bluez`, `iptables`, `nftables`, `ufw`, `sudo`, `polkit`, `jq`)
3. Configures test users (`root:test`, `testuser:test` with passwordless sudo)
4. Bind-mounts project at `/project` for testing pre-built binaries

**Container Features**:
| Feature | Value |
|---------|-------|
| Location | `/var/lib/machines/hardener-test` |
| Root password | `test` |
| Test user | `testuser` / `test` |
| Project mount | `/project` (read-write) |
| Systemd | Full support (unlike Docker) |

**Exit Codes**:
- `0`: Operation completed successfully
- `1`: Bad argument, missing dependency, or not root
- `3`: Create was asked for a container that already exists, and built nothing

**Dependencies**:
- `systemd-nspawn` (part of systemd)
- `pacstrap` (Arch Linux only)
- Root privileges

---

### Distribution Containers

`create-container.sh` covers all seven distributions the cross-distribution
runner iterates; the per-distro bootstrap mechanics differ. **All seven have a
dated result.** Gentoo joined on 2026-12-20, after every suite had passed on it
alone. Ubuntu joined on 2026-08-07 and was recorded VALIDATED on 2026-08-14, 149
declared and recorded, 147 passed, 0 failed, 8 skipped, identical to the other
five. See
[distribution-validation.md](../docs/reference/distribution-validation.md).

| Distro argument | Distribution | Package Manager |
|-----------------|--------------|-----------------|
| `arch` | Arch Linux | pacman (pacstrap) |
| `debian` | Debian 13 (Trixie) | apt/debootstrap |
| `ubuntu` | Ubuntu 24.04 LTS (Noble) | apt/debootstrap |
| `fedora` | Fedora 44 | podman export |
| `rhel` | Rocky Linux 10 | podman export |
| `opensuse` | openSUSE Leap 16.0 | podman export |
| `gentoo` | Gentoo 2.18 (systemd stage3) | podman export, then `emerge --getbinpkg` |

**Usage** (same pattern for all):
```bash
# Create container
sudo ./scripts/containers/create-container.sh <distro>

# Enter container
sudo ./scripts/containers/create-container.sh <distro> enter

# Clean up
sudo ./scripts/containers/create-container.sh <distro> clean

# Recreate all seven for a clean baseline, no prompts
for d in arch debian ubuntu fedora rhel opensuse gentoo; do
    sudo ./scripts/containers/create-container.sh "$d" clean --no-confirm
    sudo ./scripts/containers/create-container.sh "$d" || { echo "CREATE FAILED: $d"; break; }
done
```

**Container Locations**:
| Distribution | Location |
|--------------|----------|
| Arch | `/var/lib/machines/hardener-test` |
| Debian | `/var/lib/machines/hardener-test-debian` |
| Ubuntu | `/var/lib/machines/hardener-test-ubuntu` |
| Fedora | `/var/lib/machines/hardener-test-fedora` |
| RHEL/Rocky | `/var/lib/machines/hardener-test-rhel` |
| openSUSE | `/var/lib/machines/hardener-test-opensuse` |
| Gentoo | `/var/lib/machines/hardener-test-gentoo` |
| Arch, nftables only | `/var/lib/machines/hardener-test-nftables` |

**Key Differences by Family**:
| Feature | Arch | Debian | Red Hat | SUSE | Gentoo |
|---------|------|--------|---------|------|--------|
| Firewall | ufw | ufw | firewalld | firewalld | nftables only |
| MAC | AppArmor (optional) | AppArmor | SELinux | AppArmor | none by default |
| Bootstrap tool | pacstrap | debootstrap | podman export | podman export | podman export, then `emerge --getbinpkg` |
| Covers | Manjaro, EndeavourOS | Ubuntu, Mint, Pop!_OS | RHEL, CentOS, Rocky | SLES | Gentoo only; derivatives set their own `ID` |

All containers:
- Include required packages (openssh, audit, firewall tools, etc.)
- Have test users configured (`root:test`, `testuser:test`)
- Bind-mount project at `/project`
- Provide full systemd support

---

### Rollback Verification Script

**Script**: `verify-rollback.sh`

**Purpose**: Runs 14 targeted tests to verify that the rollback system works
correctly inside an nspawn container: TEST 1-9 ask whether a value returned to
its pre-apply state, and TEST 10-14 ask whether each plugin's scan
(ssh-hardening, service-minimisation, audit-hardening, permissions-hardening,
pam-hardening) correctly reports a divergence forced onto the host behind the
rollback's back. Validates the complete apply-then-rollback cycle for multiple
plugins. The runner is `release-readiness-root.sh --only rollback`, which runs
the script twice against the same arch container: once under `--pipe` (TEST 1-9
plus TEST 12-14, which need no service manager; TEST 10-11 record their
precondition and skip) and once more booted (TEST 10-14 only, all askable).
Measured 2026-08-11 at commit `dd85255f`: the `--pipe` pass read 30 of 32 checks
passed, 2 skipped, 0 failed; the booted pass read 5 of 5, 0 skipped.

**Usage**:
```bash
# Run inside a container (or via nspawn from host)
sudo ./scripts/test/verify-rollback.sh
```

**Test Cases**:
| # | Test | Assertions |
|---|------|-----------|
| 1 | Kernel rollback | sysctl runtime values restored, config file removed |
| 2 | SSH rollback | `sshd_config` byte-identical after rollback |
| 3 | Permissions rollback | Directory modes restored, mixed actions (permissions/skipped) |
| 4 | JSON output validation | Valid `RollbackResult` with per-file `restore_action` |
| 5 | Multi-checkpoint | Sequential applies create separate checkpoints, both roll back correctly |
| 6 | PAM rollback | `PASS_MAX_DAYS` in `/etc/login.defs` seeded to shadow's 99999, moved by the apply, read back by value and by file hash |
| 7 | Firewall rollback | Whichever backend the plugin selects: its own configuration and what the host is actually enforcing |
| 8 | Divergence reporting | A rollback leaving a sysctl no surviving file names reports it as `Diverged` rather than plain success |
| 9 | Legacy `/etc/sysctl.conf` | A parameter named only in that file stays `Diverged`, with the sentence saying the value is lost at the next reboot rather than that no file names it |
| 10 | What `ssh-hardening` reports after a rollback | Needs `--booted`; forces a divergence via `systemctl mask` and checks the plugin reports it |
| 11 | What `service-minimisation` reports after a rollback | Needs `--booted`; forces a divergence via `systemctl start` on a masked unit |
| 12 | What `audit-hardening` reports after a rollback | Runs unbooted; forces a divergence via `auditctl` reaching the kernel audit subsystem |
| 13 | What `permissions-hardening` reports after a rollback | Runs unbooted; forces `/etc/shadow` to mode 666 after the checkpoint and checks the rollback restores it |
| 14 | What `pam-hardening` reports after a rollback | Runs unbooted; forces a line appended to `/etc/security/faillock.conf` after the checkpoint |

**Exit Codes**:
- `0`: Every check ran and passed
- `1`: One or more checks failed
- `2`: Every check that ran passed and at least one was skipped

**Dependencies**:
- Bash
- Pre-built musl binary at `/project/target/release/hardener`
- Root privileges
- Container environment. The runner, `release-readiness-root.sh --only rollback`,
  builds and uses the arch container, which is what the readings above
  were taken on

---

### SSH Ignored Suite

**Script**: `ssh-ignored-suite.sh`

**Purpose**: Runs the `#[ignore]` tests that need the booted SSH fixture, all
three binaries in one invocation: `hardener-core`'s `ssh_executor_tests`,
`hardener-plugins`' `ssh_integration_tests` and `hardener-cli`'s
`batch_ssh_integration`. Each of those ran only when someone booted the fixture,
exported its four variables and named the binary by hand. The script boots the
fixture through `containers/boot-ssh-test-container.sh`, reads the `export` line
that script prints rather than restating the variable names, adds the key to the
agent, runs the three binaries in turn, and stops the machine. The tests gated
on `NFTABLES_LIVE_APPLY_HOST` panic without it by design (they apply a
default-drop firewall to whatever it names), so they are skipped unless the
variable is set; their names are read from the test source at run time, the
function enclosing each `env::var` read, because a hand-kept list missed the
third of them on the script's first run. Each binary runs with
`--test-threads=1`: the tests share one sshd, and an apply that restarts it
while a sibling connects reads as "Connection refused" on the sibling, which is
how three of ten failed on that first run. **Run it against a freshly created
container**: Two tests apply the SSH plugin and need a host that still has
something to change. On a container an earlier run already hardened nothing
changes, a true reading the tests cannot tell from a broken apply. The second of
them, which reads the crypto lists back from `sshd -T`, has not been run yet.

**Usage**:
```bash
# As yourself, not root: cargo has to go through the PATH shim. Sudo is asked once, for the boot.
./scripts/test/ssh-ignored-suite.sh

# Against a different booted container
./scripts/test/ssh-ignored-suite.sh hardener-test-debian

# Fresh container first, or the apply-then-assert test fails on a true reading
sudo ./scripts/containers/create-container.sh arch clean
sudo ./scripts/containers/create-container.sh arch
```

**Exit status**: the first failing binary's, after all three have run and the machine is stopped.

---

### Login Check Suite

**Script**: `login-check-suite.sh`

**Purpose**: Proves on real sshd, on every distribution in `DISTRO_ORDER`, that
an apply over SSH notices a login it broke (#238). Each distribution's container
is recreated and booted with the SSH fixture, then three cases run with the host
build of `hardener`, and two more on arch:

- **negative**: a `DenyUsers root` drop-in is written but not loaded, so the
  baseline login works and the apply's own sshd restart loads it. The apply must
  exit non-zero and name the failed login and its checkpoint. This is the case
  that shows the check can go red.
- **refused**: sshd, and Ubuntu's `ssh.socket`, are stopped with a timer
  restarting them 3 s later, and the apply runs through an ssh master opened
  first. The baseline login meets a refused port and must retry until sshd is
  back. A probe confirms the port really was refused, so the case cannot pass on
  an sshd that never went down. A baseline that gave up prints "does not work before the
  apply" before the apply starts, and the case fails on that line: the verdict
  after the apply reads the same whether or not the retry happened.
- **positive**: `apply --plugin ssh --plugin firewall` exits 0 and reports a
  login that works.
- **key-step** (arch only): A `Match User root` block asks for the key and then
  the account password, with `PermitRootLogin yes` so root may answer. The apply
  runs through an ssh master that answered the prompt from a script. It must
  exit 0 and warn that only the key step was checked. The case also reads
  `sshd -T` afterwards: Keyboard-interactive has to be off for `testuser` and
  still on for root, since the plugin holds only the global value at `no`.
- **root-step** (arch only): The same block with `PermitRootLogin
  prohibit-password`, under which sshd refuses root the password step. It is
  written but not loaded, as in the negative case. The apply must exit non-zero
  and give that refusal as the reason.

The last two log in as root because an SSH apply needs a root session. Only file
writes go through `sudo`, so the plugin's backup copy into `/etc/ssh` and its
sshd restart would both fail as `testuser`. Root's password is generated for the
run, never printed, and the script holding it is removed on exit. These two
cases have not been run yet.

Between cases `/etc/ssh` is restored from a snapshot taken after setup, so the
next apply has real work: an apply that changes nothing makes no after-check.
The whole directory, because the SSH plugin writes the main `sshd_config` as
well as its drop-in. The fixture's `MaxAuthTries 10` is removed at setup: it
sorts before the plugin's drop-in, so the plugin reported that change as failed
and every apply exited 1. Each restart the suite makes runs `systemctl
reset-failed` first: a quick apply restarts sshd often enough to hit systemd's
start limit (5 in 10 s), after which sshd will not start at all.

**Usage**:
```bash
cargo build -p hardener-cli
# One password prompt for the whole run
sudo bash -c './scripts/test/login-check-suite.sh'
# Some distributions only
sudo bash -c './scripts/test/login-check-suite.sh arch debian'
# A control run against a build from before the check: every case must FAIL
sudo bash -c 'HARDENER_BIN=/path/to/old/hardener ./scripts/test/login-check-suite.sh arch'
```

**Output**: `test-results/login-check/<timestamp>/summary.txt`, one PASS or FAIL
line per distribution and case, with the binary's identity at the top and a log
per case beside it.

**Exit status**: 0 only when every case passed on every distribution run.

---

### Timed Rollback Suite

**Script**: `timed-rollback-suite.sh`

**Purpose**: Proves on a booted system, on every distribution in
`DISTRO_ORDER`, that `apply --confirm-within` undoes a change that cut remote
access when nobody confirms it, and keeps one that was confirmed (#239). Each
distribution's container is recreated and booted with the SSH fixture, and the
static build of `hardener` is copied into it, because `--confirm-within` is
only allowed for an apply on the host itself. The suite reaches the container
through its dbus, so it can still get in while SSH is cut. Three cases, each
with a 30 s window:

- **ssh**: `apply --plugin ssh` sets `PermitRootLogin no`, which cuts the root
  key login the suite uses. Nobody confirms. The login must fail after the
  apply and work again within 45 s of the window ending.
- **firewall**: `apply --plugin firewall` under a config with
  `"ssh.action" = "drop"`, which a local apply is allowed to ask for. The port
  must stop answering and answer again after the window.
- **confirmed**: the ssh apply again, then `hardener confirm` with the ids the
  apply printed. The login must still fail once the window has passed and no
  timer may be left waiting. Without this case the other two could pass on a
  rollback that runs whatever anyone does.

Each cut is checked before the wait, so a case cannot pass on a login that
never stopped working. The fixture's own sshd drop-in is removed at setup: it
pins `PermitRootLogin`, and a drop-in is read before anything the SSH plugin
writes, so with it in place no apply could cut the login. A host without
systemd, where the apply must refuse, is not covered, since every container
here boots systemd.

**Status**: written on 2026-12-21 and not run yet.

**Usage**:
```bash
cargo build --release --target x86_64-unknown-linux-musl -p hardener-cli
# One password prompt for the whole run
sudo bash -c './scripts/test/timed-rollback-suite.sh'
# Some distributions only
sudo bash -c './scripts/test/timed-rollback-suite.sh arch debian'
```

**Output**: `test-results/timed-rollback/<timestamp>/summary.txt`, one PASS or
FAIL line per distribution and case, with the binary's identity at the top and
a log per case beside it.

**Exit status**: 0 only when every case passed on every distribution run.

---

### Root Test Suite

**Script**: `root-test-suite.sh`

**Purpose**: Comprehensive automated test suite for root operations. Tests are organised into the following categories covering all CLI functionality.

**Usage**:
```bash
# Inside container: run safe tests (read-only + dry-run)
sudo ./scripts/test/root-test-suite.sh

# Run full tests INCLUDING apply + rollback
sudo ./scripts/test/root-test-suite.sh --apply
```

**Test Categories**:
| Category | Tests | Description |
|----------|-------|-------------|
| Environment | 4 | Root check, binary exists, container detection, `--version` |
| Basic commands | 2 | `hardener --help`, `hardener plugins` |
| Scan (root) | 9 | Full scan, 6 of 9 plugins individually (kernel, firewall, audit, ssh, pam, permissions; not services, mac or updates), severity filter, `--exit-code` |
| Reports | 8 | 6 of the 10 `ComplianceFramework` variants (cis, stig, nist, pcidss, hipaa, gdpr) + JSON + PDF |
| Dry-run | 5 | `--all --dry-run`, then 4 of 9 plugins individually (kernel, firewall, permissions, ssh) |
| Daemon/History | 2 | Database path, scan history |
| Systemd | 2 | Generate, status commands |
| Checkpoint | 1 | List checkpoints |
| Apply + Rollback | 5 | Apply kernel hardening, verify, checkpoint created, rollback, verify rollback (with `--apply`) |

**Test Modes**:
| Test | Without `--apply` | With `--apply` |
|------|-------------------|----------------|
| Read-only operations | ✅ Runs | ✅ Runs |
| Dry-run validation | ✅ Runs | ✅ Runs |
| **Apply hardening** | ⏭️ Skipped | ✅ Runs |
| **Rollback** | ⏭️ Skipped | ✅ Runs |

**Safety Features**:
1. **Container detection**: Warns if not running in container
2. **Explicit opt-in**: Destructive tests require `--apply` flag
3. **Pre-flight checks**: Verifies binary exists and is executable

**Exit Codes**:
- `0`: All tests passed
- `1`: One or more tests failed

**Dependencies**:
- Bash
- Pre-built binary at `/project/target/release/hardener`
- Root privileges

---

### Full Test Suite

**Script**: `full-test-suite.sh`

**Purpose**: Comprehensive non-interactive test of the hardener in one automated
run. Tests all commands, the 8 plugins that apply changes,
**all 10 compliance frameworks**, all output formats, and all apply/rollback
operations. It read "every single capability" and "all 7 frameworks" until
2026-08-16, then "7 of the 10" until 2026-08-19, both of which the `FRAMEWORKS`
array did not support: SOC 2, NIST 800-171 r3 and FedRAMP were in
`ComplianceFramework::ALL` and rendered by no run of this suite. The array names
all ten as of 2026-08-19 and all six distributions rendered them at `5652bb45`.
See [what-is-not-proven.md](../docs/reference/what-is-not-proven.md).

**Usage**:
```bash
# Inside container: run safe tests (read-only, dry-run, scan)
sudo ./scripts/test/full-test-suite.sh

# Run ALL tests INCLUDING apply + rollback
sudo ./scripts/test/full-test-suite.sh --apply
```

**What It Tests** (29 test sections, 159 individual tests on a booted container
under `--apply`, 153 unbooted, 117 without `--apply`):

| Section | Tests |
|---------|-------|
| 1. Basic Commands | --version, --help, all subcommand help |
| 2. Scan All Plugins | Individual scan for the 8 plugins in the suite's table. `updates-latency` is not in it yet and is reached only by the full scan |
| 3. Scan Filters | All 5 severity levels, --audit, --exit-code |
| 4. Scan Output Formats | text and json rendered; csv and html refused at the parse |
| 5. Reports All Frameworks | cis, stig, nist, pcidss, hipaa, gdpr, iso27001, soc2, 800-171, fedramp |
| 5A. Report Profile Labels | The STIG and CIS headings name the identifier scheme the host is scored against: Rocky 10's own profiles on `rhel`, the RHEL 8 baseline IDs on the others |
| 6. Reports All Scenarios | server, workstation, government, healthcare, financial, gdpr, all |
| 7. Report Output Formats | text, json, csv, html, pdf (generates PDFs for all frameworks) |
| 8. Dry-Run All Plugins | --dry-run for the 8 plugins in the suite's table |
| 9. Checkpoint Operations | list, create, show, delete |
| 10. Daemon Commands | status, run-once |
| 11. History Commands | list, show, export |
| 12. Systemd Commands | generate, install, status, uninstall |
| 12A. Rollback Undoes The Audit Apply | Apply audit hardening, roll it back, and assert on the filesystem that the rules file is gone, that `/etc/audit` lists exactly the paths it listed beforehand, and that the compiled rule set is back at its pre-apply line count (--apply only). |
| 12B. Rollback Undoes The Services Apply | Apply service minimisation, roll it back, and assert on the filesystem that the mask link `systemctl mask` created is gone, that the unit is enabled again, and that `/etc/systemd/system` lists exactly the paths it listed beforehand (--apply only). |
| 13. Apply Kernel | Apply kernel hardening + verify changes |
| 14. Apply Other Plugins | Apply 5 remaining plugins (ssh, permissions, pam, firewall, service-minimisation); audit and mac are skipped in containers. Kernel is handled in section 13. |
| 15. Apply --all | Apply all plugins at once |
| 16. Rollback | Rollback to checkpoint, verify restoration |
| 17. Global --format Flag | Test global format flag with various commands |
| 18. Error Handling | Invalid plugin, framework, checkpoint ID |
| 19. Post-Apply Verification | Final scan + compliance report |
| 20. Scan History Persistence | scan -> history list -> verify UUID present |
| 21. History Filtering | --limit, --status filters |
| 22. Plugin Filter Combinations | Short names (kernel, ssh), mixed, multi-plugin |
| 23. Per-Plugin Lifecycle | Apply, re-scan, roll back, re-scan, for kernel, ssh and permissions (--apply only). |
| 24. Config File Loading | Valid/invalid config file paths |
| 25. Report Combinations | Framework + scenario + format combos |
| 26. Flag Combinations | --quiet + --format, --audit + --format, multi-flag |

Why 12A and 12B run first, and what section 23 can and cannot ask, are in
[testing.md](../docs/contributing/testing.md#full-test-suite-comprehensive-29-sections).

**Output**:
- Detailed test log: `/tmp/hardener-full-test-TIMESTAMP.log`
- Generated reports: `/tmp/hardener-test-reports/`
- PDF reports for all 10 compliance frameworks

**Test Modes**:

The `--apply` flag gates destructive tests (sections 12A, 12B, 13-16 and 23).
Without it, those sections are skipped. **Section 19 is not gated**:
`test_post_scan_verify` is called after both `DO_APPLY` blocks close, so it runs
last on every run. Container-mode auto-detection skips 6 environment-dependent
tests inside `systemd-nspawn`, and an unbooted container skips section 12B as
well. A booted `--apply` run skips 8 in total: the other two are section 23's
rollback rows for a plugin whose apply took no checkpoint, and unlike the first
six those two are counted as checks before being skipped, which is why 157
passed and 0 failed does not add up to the declared 159. The row establishing
that the plugin took no checkpoint is a pass rather than a third skip:
`apply_real_change_count` reads the apply's own change list, so a no-op is
confirmed rather than assumed, and an apply that changed the host while
recording no checkpoint fails there instead of being reported as having nothing
to do.

Recreate the container before each `--apply` run, as
[testing.md](../docs/contributing/testing.md#recreate-the-containers-before-every---apply-run)
says. The declared size of a run and the suite's `--self-test` are described
there too, under
[The size of a run is declared](../docs/contributing/testing.md#the-size-of-a-run-is-declared-and-a-wrong-size-is-refused).

**Exit Codes**:
- `0`: All tests passed
- `1`: One or more tests failed

**Logging Functions**:
| Function | Purpose | Counts in Summary? |
|----------|---------|-------------------|
| `log_test` | Start a test, increment TOTAL | Yes |
| `log_pass` | Mark test passed, increment PASSED | Yes |
| `log_fail` | Mark test failed, increment FAILED | Yes |
| `log_skip` | Mark test skipped, increment SKIPPED | Yes |
| `log_check` | Verification step (not a test) | No |

The `log_check()` function displays a green [PASS] but doesn't increment any counters, making it ideal for preflight checks and verification steps.

**Dependencies**:
- Bash
- Pre-built binary at `/project/target/release/hardener`
- Root privileges
- Container environment (recommended)

---

### Cross-Distro Test Runner

**Script**: `run-cross-distro-tests.sh`

**Purpose**: Orchestrates `full-test-suite.sh` across all supported Linux distributions using `systemd-nspawn --pipe`. Runs tests non-interactively inside each container, captures output, parses results, and generates a summary report. Single command, zero interaction.

**Usage**:
```bash
# Run all distros with apply tests
sudo ./scripts/test/run-cross-distro-tests.sh --apply

# Test single distro
sudo ./scripts/test/run-cross-distro-tests.sh --distro arch --apply

# Rebuild musl binary first, then test
sudo ./scripts/test/run-cross-distro-tests.sh --rebuild --apply

# Safe mode (no apply/rollback tests)
sudo ./scripts/test/run-cross-distro-tests.sh
```

**Options**:
| Flag | Description |
|------|-------------|
| `--apply` | Enable destructive tests (apply + rollback) inside containers |
| `--booted` | Boot the container under systemd instead of `--pipe`, so services, audit and firewall are testable |
| `--gui` | Run Playwright GUI tests after CLI tests (requires WASM build in `dist/`) |
| `--distro NAME` | Test single distro: `arch`, `debian`, `ubuntu`, `fedora`, `rhel`, `opensuse`, `gentoo`, or the `arch-nftables` fixture |
| `--parallel` | Run distros in parallel instead of serially, up to `--jobs` of them at a time |
| `--jobs N` | Max parallel jobs (with `--parallel`; default: 3) |
| `--rebuild` | Build musl static binary before testing |
| `--differential` | Run `differential-suite.sh` instead of `full-test-suite.sh` |
| `--self-test` | Assert the runner's own count parsing and reporting, then exit. Needs no root, no container and no binary, and refuses any other flag beside it |
| `--help` | Show usage |

**`--differential`** runs `differential-suite.sh`, which applies hardening and
then asks each setting's real consumer what is in force. What it checks, the
size of a run and its self-test are in
[testing.md](../docs/contributing/testing.md#differential-suite-ask-the-system-not-the-tool).

**How It Works**:

1. For each distribution, verifies the container exists at `/var/lib/machines/<name>`
2. Executes `full-test-suite.sh` inside the container via `systemd-nspawn --pipe`
3. Captures all output to `test-results/<distro>.log`, or `test-results/differential-<distro>.log` under `--differential`
4. Strips ANSI escape codes and parses pass/fail/skip counts from the log
5. Generates `test-results/summary.txt` with aggregated results (`differential-summary.txt` under `--differential`)
6. Prints colour-coded summary table to stdout
7. Exits non-zero if any distro had failures

**Container Mapping**:
| Distro | Container Path | Creation Method |
|--------|---------------|----------------|
| arch | `/var/lib/machines/hardener-test` | pacstrap |
| debian | `/var/lib/machines/hardener-test-debian` | debootstrap |
| ubuntu | `/var/lib/machines/hardener-test-ubuntu` | debootstrap (24.04 LTS Noble) |
| fedora | `/var/lib/machines/hardener-test-fedora` | podman export |
| rhel | `/var/lib/machines/hardener-test-rhel` | podman export (Rocky 10) |
| opensuse | `/var/lib/machines/hardener-test-opensuse` | podman export (Leap 16.0 image) |
| gentoo | `/var/lib/machines/hardener-test-gentoo` | podman export, then `emerge --getbinpkg` |
| arch-nftables | `/var/lib/machines/hardener-test-nftables` | pacstrap, ufw left out (#47) |

**Output Files**:
```
test-results/
  arch.log           # Full output from Arch container
  debian.log         # Full output from Debian container
  ubuntu.log         # Full output from Ubuntu container
  fedora.log         # Full output from Fedora container
  rhel.log           # Full output from Rocky 10 container
  opensuse.log       # Full output from openSUSE container
  gentoo.log         # Full output from Gentoo container
  summary.txt        # Aggregated results table

  differential-<distro>.log   # The same, one per distro, under --differential
  differential-summary.txt    # so a differential run cannot overwrite a full one
```

**Safety**:
- Tests run exclusively inside `systemd-nspawn` containers, never on the host
- `full-test-suite.sh` hard-exits if not running inside a container
- Three-layer protection: nspawn isolation + container detection + `--apply` gating
- `test-results/` directory is gitignored

**Dependencies**:
- Bash
- systemd-nspawn (part of systemd)
- Pre-built musl binary (or use --rebuild)
- Root privileges
- Container filesystems at `/var/lib/machines/`

---

### Parallel Mode (`--parallel`)

Both `run-cross-distro-tests.sh` and `run-gui-tests.sh` accept `--parallel` to run all distros **in parallel** using background processes instead of serially. Each container has its own network namespace, so no port conflicts.

**Usage**:
```bash
# Run all distros in parallel with apply tests
sudo ./scripts/test/run-cross-distro-tests.sh --parallel --apply

# Limit parallel jobs
sudo ./scripts/test/run-cross-distro-tests.sh --parallel --apply --jobs 3

# Web UI tests in parallel
sudo ./scripts/test/gui/run-gui-tests.sh --parallel

# Limit parallel jobs
sudo ./scripts/test/gui/run-gui-tests.sh --parallel --jobs 2
```

**Output**: Same files as serial mode (`test-results/<distro>.log`, `test-results/gui/<distro>-webui.log`).

---

### Master Parallel Test Runner

**Script**: `run-all-tests-parallel.sh`

**Purpose**: Runs **ALL** test suites in parallel: unit tests, CLI cross-distro, and GUI web UI. Single command for complete validation.

**Usage**:
```bash
# Run everything in parallel (fastest full validation)
sudo ./scripts/test/run-all-tests-parallel.sh --apply

# Run everything including desktop tests
sudo ./scripts/test/run-all-tests-parallel.sh --apply --desktop

# Run in separate kitty windows (visual separation)
sudo ./scripts/test/run-all-tests-parallel.sh --apply --kitty

# Quick test: unit tests only, skip containers
sudo ./scripts/test/run-all-tests-parallel.sh --no-cli --no-gui

# Skip unit tests, just containers
sudo ./scripts/test/run-all-tests-parallel.sh --apply --no-unit
```

**Options**:
| Flag | Description |
|------|-------------|
| `--apply` | Enable destructive tests (apply + rollback) |
| `--desktop` | Include desktop GUI tests (runs after containers, as user) |
| `--no-cli` | Skip CLI cross-distro tests |
| `--no-gui` | Skip GUI web UI tests |
| `--no-unit` | Skip unit tests (cargo test) |
| `--jobs N` | Max parallel jobs per suite (default: 5) |
| `--kitty` | Open each test suite in a separate kitty window |
| `--rebuild` | Build musl binary before testing |
| `--help` | Show usage |

**Kitty Mode**:
With `--kitty`, each test suite opens in its own terminal window:
- Visual separation of output
- Easy to monitor progress
- Press Enter in each window to close after completion

**Desktop Tests**:
Desktop tests run after container tests complete because:
- They require user session (not root)
- They need exclusive window focus (wtype/hyprctl)
- They test real Tauri IPC, not mocked

**Output**:
```
test-results/
  unit-tests.log        # Cargo test output
  cli-tests.log         # Parallel CLI runner output
  gui-tests.log         # Parallel GUI runner output
  desktop-tests.log     # Desktop runner output
  summary.txt           # CLI per-distro summary
  gui/gui-summary.txt   # GUI per-distro summary
  desktop/              # Desktop test screenshots
```

**Dependencies**:
- Bash
- systemd-nspawn (for container tests)
- Cargo (for unit tests)
- kitty terminal (only if using `--kitty` flag)
- Root privileges (for container tests)

---

### Manual Verification Test

**Script**: `manual-verification-test.sh`

**Purpose**: Step-by-step interactive test with visible evidence for each operation. Ideal for verifying scan, apply, and rollback actually work correctly.

**Usage**:
```bash
# Inside container
sudo ./scripts/test/manual-verification-test.sh
```

**Test Cycles**:
| Cycle | Purpose |
|-------|---------|
| 1. Scan | Record BEFORE state, run scan, review findings |
| 2. Apply | Dry-run preview, apply changes, verify AFTER state |
| 3. Rollback | Get checkpoint ID, rollback, verify restoration |
| 4. Re-scan | Confirm final security state |

**Interactive Features**:
- Pauses after each step for review
- Shows actual `/proc/sys/` values before and after
- Displays config file contents
- Extracts checkpoint ID automatically for rollback

**Evidence Displayed**:
```
[EVIDENCE] Current kernel parameter values:
  kernel.kptr_restrict    = 1
  kernel.dmesg_restrict   = 0
  kernel.randomize_va_space = 2
  ...

[EVIDENCE] Contents of /etc/sysctl.d/99-hardener.conf:
  kernel.kptr_restrict = 2
  kernel.dmesg_restrict = 1
  ...
```

**Exit Codes**:
- `0`: Test completed (review evidence manually)
- `1`: Pre-flight check failed

**When to Use**:
- Verifying the checkpoint/rollback system works
- Debugging apply operations
- Demonstrating hardener functionality
- Learning what each operation does

**Dependencies**:
- Bash
- Pre-built binary at `/project/target/release/hardener`
- Root privileges

---

## GUI Test Scripts (Playwright)

Two scripts run the Playwright Web UI suite inside nspawn containers, and two run the Tauri desktop app in the Arch container under Xvfb and `xdotool`. `run-desktop-tests.sh` tests the desktop app on the host.

---

### Web UI Test Runner

**Script**: `run-gui-tests.sh`

**Purpose**: Host orchestrator that runs the Playwright Web UI suite across
every distro in `DISTRO_ORDER`. The suite is **231 tests in 14 files**, counted
from the spec files. The last full run was the v1.11.1 release run on 2026-12-20:
187 of 187 on all seven distributions, 44 screenshots each, 3.8 to 4.2 minutes
each. The 44 tests added since have not run in the containers yet. Readings are
in [distribution-validation.md](../docs/reference/distribution-validation.md).
The count is partly generated rather than literal, which is why `npx
playwright test --list` is the way to read it:
`themes.spec.js` produces 42 from 7 themes x 6 states, `contrast.spec.js` one per
theme, `hardening.spec.js`'s T-DIVG-03 two from two viewport widths,
`analysis.spec.js`'s T-FIND-18 two from two pages, and `designs.spec.js`'s
T-DESIGN-05 one per design. For each distro, copies the WASM
build and test files into the container, then delegates to `gui-test-inner.sh`
via `systemd-nspawn --pipe`.

**Four verdicts, not two.** `PASS` (exit 0), `DEGRADED` (98), `MISSING` (99, no
container), `FAIL` (anything else). **`DEGRADED` means every test passed AND a
package install did not**: `run_install` in `gui-test-inner.sh` records the
failed step in `DEPS_FAILED`, and the run is rescued only because the container
was already provisioned, so the next one may not be. Repair rather than rebuild,
then re-run:

```bash
sudo systemd-nspawn -q -D /var/lib/machines/hardener-test-debian --pipe /bin/bash -c 'apt-get update && apt-get -y -f install && apt-get install -y python3 chromium nodejs npm'
```

**Usage**:
```bash
# Run GUI tests on every distro in DISTRO_ORDER
sudo ./scripts/test/gui/run-gui-tests.sh

# Run distros in parallel
sudo ./scripts/test/gui/run-gui-tests.sh --parallel

# Or via the cross-distro runner
sudo ./scripts/test/run-cross-distro-tests.sh --gui
```

**Options**:
| Flag | Description |
|------|-------------|
| `--distro NAME` | Run only one distro: any container key in `common.sh`, `arch-nftables` included |
| `--parallel` | Run distros in parallel instead of serially |
| `--jobs N` | Max parallel jobs (with `--parallel`; default: 5) |
| `--grep PATTERN` | Run only tests whose title matches `PATTERN` |
| `--help` | Show usage |

**What It Does**:
1. Verifies WASM build exists in `crates/hardener-ui/dist/`
2. For each distro container, copies `gui-tests/` and `dist/` into the container
3. Executes `gui-test-inner.sh` inside the container via nspawn
4. Captures output to `test-results/gui/<distro>-webui.log`
5. Collects theme screenshots to `test-results/gui/screenshots/webui/`
6. Generates `test-results/gui/gui-summary.txt`

**Exit Codes**:
- `0`: All tests passed on all distros
- `1`: One or more tests failed

---

### Web UI Container Inner Script

**Script**: `gui-test-inner.sh`

**Purpose**: Runs inside the nspawn container. Launches the SPA Python server on port 8787, installs npm dependencies, then executes Playwright tests.

**What It Does**:
1. Generates `index.html` dynamically from `dist/index.html` (SRI `integrity` attributes stripped, `tauri-mock.js` injected before the first `<script type="module">` tag) using a Python one-liner, then launches `spa-server.py` serving the modified file
2. Auto-detects system Chromium path per distribution
3. Runs `npx playwright test` with the detected browser
4. Cleans up the server on exit

No X server is started. `playwright.config.js` sets `headless: true`, and Fedora's binary is `headless_shell`, which has no X support at all and runs the suite regardless.

**Distro-Specific Setup**:
| Distribution | Chromium Path | Extra Setup |
|--------------|--------------|-------------|
| Arch | `/usr/bin/chromium` | -- |
| Debian | `/usr/bin/chromium` | -- |
| Ubuntu | Playwright's own Chromium, since `chromium` is a stub for the snap | `npx playwright install --only-shell --with-deps chromium` |
| Fedora | `/usr/lib64/chromium-browser/headless_shell` | `chromium-headless` package |
| Rocky 10 | `/usr/bin/chromium-browser` | EPEL + CRB repos |
| openSUSE | `/usr/bin/chromium` | `--gpg-auto-import-keys`, `nodejs-default`/`npm-default` |
| Gentoo | Playwright's own Chromium | the libraries it links against, via `emerge --getbinpkg` |

**Dependencies** (installed inside container):
- Python 3, Node.js, npm, system Chromium

---

### Tauri Desktop Test Runner

**Script**: `run-tauri-gui-tests.sh`

**Purpose**: Host orchestrator for Tauri desktop GUI tests. Similar to `run-gui-tests.sh` but targets the Tauri desktop application instead of the Web UI.

**Usage**:
```bash
sudo ./scripts/test/gui/run-tauri-gui-tests.sh
```

---

### Tauri Desktop Container Inner Script

**Script**: `tauri-gui-test-inner.sh`

**Purpose**: Runs inside the Arch nspawn container for Tauri desktop tests.
Starts Xvfb on display `:99`, launches the Tauri binary
(`target/debug/linux-hardener-desktop`), and runs 13 checks, T-TAURI-01 to
T-TAURI-13, through `xdotool`: launch, window title, first render, scans, page
navigation, a theme switch and a clean exit. Nothing that needs `pkexec` is
driven. Captures screenshots via `xwd` + ImageMagick.

**Usage**:
```bash
# Called automatically by run-tauri-gui-tests.sh, not invoked directly
/bin/bash /project/scripts/test/gui/tauri-gui-test-inner.sh
```

---

### Desktop GUI Test Runner (Host)

**Script**: `run-desktop-tests.sh`

**Purpose**: Starts Tauri desktop app automatically, runs UX + functional tests with wtype/hyprctl on the host Wayland session, then cleans up. Unlike container tests, this tests the real desktop app with real IPC.

**Usage**:
```bash
# Run all desktop tests (starts app if not running)
./scripts/test/run-desktop-tests.sh

# Run only UX tests (keyboard navigation)
./scripts/test/run-desktop-tests.sh --ux-only

# Run only functional tests (scans, reports)
./scripts/test/run-desktop-tests.sh --fn-only

# Run in a new kitty window
./scripts/test/run-desktop-tests.sh --kitty

# Keep app running after tests (for debugging)
./scripts/test/run-desktop-tests.sh --no-cleanup
```

**Options**:
| Flag | Description |
|------|-------------|
| `--kitty` | Open tests in a new kitty window |
| `--ux-only` | Run only UX tests (keyboard navigation) |
| `--fn-only` | Run only functional tests (scans, reports) |
| `--no-cleanup` | Leave Tauri app running after tests |
| `--help` | Show usage |

**Requirements**:
| Tool | Purpose |
|------|---------|
| `hyprctl` | Window detection and focus |
| `wtype` | Keyboard input simulation |
| `grim` | Screenshots |
| `python3` | JSON parsing |

**What It Tests**:
| Category | Tests | Description |
|----------|-------|-------------|
| UX Tests | 43 | Page navigation (Ctrl+1-5), theme cycling (Alt+T), tab keyboard nav, findings grid, skip link, fullscreen (F11) |
| Functional Tests | 46 | Security scan, compliance reports, checkpoint create, remote host form, scheduler config, error handling |

These are the `pass` assertions in `gui/tauri-ux-test.sh` and
`gui/tauri-functional-test.sh` (`grep -cE '^\s*pass ' <script>`), and they sum to
the 89 desktop checks [file-map.md](../docs/reference/file-map.md) states.
**Do not read them off the screenshots**, which is a different count: the UX
script takes 42, one fewer than it asserts, so `ux-*.png` and the row above it
are meant to disagree by one.

**Output**:
```
test-results/desktop/    Desktop test screenshots
  ux-*.png               UX test screenshots (42 files)
  fn-*.png               Functional test screenshots (46 files)
/tmp/test-grouped/       Working directory for test output
```

**Integration with Master Runner**:
```bash
# Run everything including desktop (desktop runs after containers)
sudo ./scripts/test/run-all-tests-parallel.sh --apply --desktop
```

**Dependencies**:
- Hyprland compositor (or hyprctl-compatible)
- wtype, grim, python3
- Tauri binary: `target/debug/linux-hardener-desktop`

---

## Package Install Test Scripts

Two scripts validate a package-style install: the inner script mirrors PKGBUILD's `package()` into a container, then checks the layout and that the binary works. No `.deb` or `.rpm` is built or installed.

---

### Package Install Test Runner

**Script**: `run-package-tests.sh`

**Purpose**: Host orchestrator that validates package installs across every distro in `DISTRO_ORDER`. For each distro, copies the musl binary and `test-package-install.sh` into the container, then runs the inner script via `systemd-nspawn --pipe`. Mirrors the structure of `run-cross-distro-tests.sh` but focuses on packaging: install, validate, functional test, uninstall.

**Usage**:
```bash
# Run on every distro in DISTRO_ORDER
sudo ./scripts/test/run-package-tests.sh

# Single distro
sudo ./scripts/test/run-package-tests.sh --distro arch

# With destructive tests (apply + rollback)
sudo ./scripts/test/run-package-tests.sh --apply

# Rebuild musl binary first
sudo ./scripts/test/run-package-tests.sh --rebuild
```

**Options**:
| Flag | Description |
|------|-------------|
| `--apply` | Enable apply + rollback tests inside containers |
| `--distro NAME` | Test single distro: `arch`, `debian`, `ubuntu`, `fedora`, `rhel`, `opensuse`, `gentoo`, or the `arch-nftables` fixture |
| `--rebuild` | Build musl static binary before testing |
| `--help` | Show usage |

**Output Files**:
```
test-results/
  pkg-arch.log         # Package test output for Arch
  pkg-debian.log       # Package test output for Debian
  pkg-ubuntu.log       # Package test output for Ubuntu
  pkg-fedora.log       # Package test output for Fedora
  pkg-rhel.log         # Package test output for Rocky 10
  pkg-opensuse.log     # Package test output for openSUSE
  pkg-gentoo.log       # Package test output for Gentoo
  pkg-summary.txt      # Aggregated results table
```

**Exit Codes**:
- `0`: All distros passed
- `1`: One or more distros had failures

**Dependencies**:
- Bash
- systemd-nspawn (part of systemd)
- Pre-built musl binary (or use --rebuild)
- Root privileges
- Container filesystems at `/var/lib/machines/`

---

### Package Install Validation (Inner Script)

**Script**: `test-package-install.sh`

**Purpose**: Runs inside the nspawn container via `run-package-tests.sh`. Simulates a distribution package install by mirroring the PKGBUILD `package()` function, then validates the complete file layout, permissions, and basic functionality.

**Usage**:
```bash
# Called automatically by run-package-tests.sh, not invoked directly
/bin/bash /project/scripts/test/test-package-install.sh [--apply]
```

**What It Validates**:
| Category | Checks |
|----------|--------|
| Binary install | `/usr/bin/hardener` at mode 755 |
| Man page | `/usr/share/man/man1/hardener.1` at 644, and `man -l` renders it |
| Systemd units | `linux-hardener.service` and `linux-hardener.timer` at 644, checked with `systemd-analyze verify` |
| Config files | Default config at `/etc/linux-hardener/config.toml` |
| Permissions | `/etc/linux-hardener` 755, `/var/lib/linux-hardener` and `/var/log/linux-hardener` 700 |
| Desktop entry | `linux-hardener.desktop` and the polkit policy `com.tidynest.linux-hardener.policy` |
| Functional | `hardener --version`, `hardener plugins`, `scan --format json`, `scan --audit --format json` and `apply --all --dry-run`; under `--apply`, an apply of `kernel-hardening`, then a checkpoint and a rollback |
| Uninstall | Every installed file and directory is removed again |

**Exit Codes**:
- `0`: All tests passed
- `1`: One or more tests failed

**Dependencies**:
- Bash
- Pre-built musl binary at `/project/target/*/release/hardener`
- Root privileges
- Container environment

---

## Release Readiness Root Batch

**Script**: `release-readiness-root.sh`

**Purpose**: run every suite that needs root in one invocation, so a single
privileged prompt buys all of them. An unprivileged session cannot start a
systemd-nspawn container, which blocks the cross-distro suite, the differential
suite, the packaging install tests, the Web UI suite and the rollback readback.
Those are where the deepest evidence in this project comes from.

**Usage**:

```bash
# Unprivileged pre-check: every read-only gate, plus the plan. Run this first.
./scripts/test/release-readiness-root.sh --dry-run

# The real run
sudo ./scripts/test/release-readiness-root.sh

# One suite (safe on its own: each suite rebuilds its own containers)
sudo ./scripts/test/release-readiness-root.sh --only differential
```

**What it runs**, in order:

| Suite | Invocation | Containers |
|-------|-----------|------------|
| `polkit` | `polkit/test-polkit-matrix.sh` | none, host check |
| `cross-distro` | `run-cross-distro-tests.sh --apply --booted` | all seven, rebuilt first |
| `differential` | `run-cross-distro-tests.sh --differential --booted` | all seven, rebuilt first |
| `package` | `run-package-tests.sh --apply` | all seven, rebuilt first |
| `gui` | `gui/run-gui-tests.sh` | all seven, rebuilt first |
| `rollback` | `verify-rollback.sh` twice in one container: under `systemd-nspawn --pipe`, then booted for TEST 10 onward (`rollback-booted`) | arch, rebuilt first |

The polkit matrix runs first because it is cheap and needs no container: a
failure there is worth knowing before an hour of container work. Its three
interactive tests are not run, because they block on a human at an
authentication dialog; the matrix reports them as skips.

**Containers are rebuilt before every suite that uses one.** A completed
differential run leaves its container hardened, and the next suite against it
fails a rotating subset that reads as a regression when each of those failures
is really a pre-apply control working. The rule is uniform so there is no
per-suite exception to get wrong, and it is what makes `--only` trustworthy.
Each clean and create is judged on two signals rather than one. The container
directory is checked directly on both sides, because a clean that silently did
nothing would leave the previous run's hardened container in place; and the
create's exit status is checked as well, because the arch, debian and ubuntu
bootstraps create the directory before they populate it, so a bootstrap that
dies halfway leaves the path in place. Either signal alone would let a
half-built container reach a suite. `create-container.sh` refuses a container
that already exists with exit status 3 rather than the 0 it used to return, so
the two signals now agree instead of disagreeing.

**Binary freshness gate**: the run refuses to start unless the musl binary
matches the working tree on all three of:

1. semantic version against `[workspace.package]` in `Cargo.toml`;
2. embedded build commit against `git rev-parse --short HEAD`;
3. no tracked `*.rs`, `Cargo.toml` or `Cargo.lock` newer than the binary, which
   is what catches an uncommitted edit that leaves the commit unchanged.

After the cross-distro and differential suites it also greps the verified
version string back out of each per-distro log, so a container that reached a
different binary through its bind mount is caught rather than assumed. There is
no override: the runners already check that a binary exists, and a run that
attributed a container failure to code the binary did not contain is what this
gate exists to prevent. Rebuild as your normal user, never under sudo, or the
artefacts in `~/.cache/cargo-target` end up root-owned:

```bash
cargo build --release --target x86_64-unknown-linux-musl -p hardener-cli
```

**Output**: `test-results/release-readiness/`

| File | Contents |
|------|----------|
| `00-preflight.log` | Binary path, version, tree version, commit, working-tree status. Written before any suite |
| `<suite>.log` | That suite's own stdout and stderr |
| `<suite>-containers.log` | That suite's container clean and create output |
| `<suite>/` | The suite runner's own artefacts, copied aside |
| `summary.txt` | The status table |

The per-suite subdirectories exist because the sub-runners write to fixed names
in one shared results directory, so a suite's artefacts are copied aside as soon
as it finishes and stay attributable to it. The full and the differential suite
no longer collide there either: the differential run prefixes its per-distro
logs and its summary with `differential-`.

**Exit codes**:
- `0`: every selected suite passed
- `1`: pre-flight failed, or a suite reported `FAIL` or `NOTRUN`

A suite that could not run is reported as `NOTRUN`, never as a skip and never
as a pass, and it makes the exit code non-zero. `--dry-run` needs no privileges
and exits non-zero for the same reasons the real run would, so a session that
was going to abort in its first minute aborts before the root prompt.

**Dependencies**: root, `systemd-nspawn`, `machinectl`, `systemd-run`, `podman`,
`git`, `find`, `stat`, `awk`,
a current musl binary, a network throughout (the container bootstraps fetch
packages, and the GUI suite installs Playwright inside each container), and
`crates/hardener-ui/dist/index.html` from `trunk build --release` for the GUI
suite. Without the GUI artefacts every other suite still runs and the GUI suite
is recorded `NOTRUN`. Stale ones stop everything: if any file under
`crates/hardener-ui/src`, `crates/hardener-types/src` or
`crates/hardener-ui/styles.css` is newer than `dist/index.html`, pre-flight
fails and nothing runs. These are the paths `gui/run-gui-tests.sh` watches.
