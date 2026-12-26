<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <img src="docs/assets/logo.svg" alt="Linux Hardener" height="72">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/tidynest/linux-hardener/actions/workflows/ci.yml"><img src="https://github.com/tidynest/linux-hardener/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
  <img src="docs/assets/badges/version.svg" alt="Released version">
  <img src="docs/assets/badges/license.svg" alt="License Apache-2.0">
  <img src="docs/assets/badges/rust.svg" alt="Rust 1.94+">
  <a href="https://aur.archlinux.org/packages/linux-hardener"><img src="docs/assets/badges/aur.svg" alt="AUR package"></a>
  <img src="docs/assets/badges/platform.svg" alt="Platform Linux">
  <img src="docs/assets/badges/tests.svg" alt="Test suite status">
</p>

**Scan a Linux system for security misconfigurations, fix them, and undo the
fix.** Every change is snapshotted before it is made, so `hardener rollback`
puts the host back. Findings map onto ten compliance frameworks, and a control
the engine cannot actually assess is reported as needing manual review rather
than assumed to pass.

Written in Rust. One CLI binary, one desktop application, nine security
plugins, five distribution families.

> New here? Start with the [getting started guide](docs/guide/getting-started.md).
> Upgrading from an earlier release? Read [upgrading](docs/guide/upgrading.md)
> first, because some fixes do not repair a host that was already hardened.
> The full documentation index is [docs/README.md](docs/README.md).

---

## Contents

- [Install](#install)
- [First run](#first-run)
- [What it checks](#what-it-checks)
- [Screenshots](#screenshots)
- [Usage](#usage)
- [Configuration](#configuration)
- [How it works](#how-it-works)
- [Security considerations](#security-considerations)
- [Project status](#project-status)
- [Contributing](#contributing)
- [Licence](#licence)

---

## Install

### Arch Linux, from the AUR

```bash
paru -S linux-hardener
```

This installs both the `hardener` CLI and the `linux-hardener-desktop` GUI.

**Already have `linux-system-hardener`? Run the command above; nothing moves
you across on its own** ([why](docs/guide/upgrading.md#151-and-earlier-the-package-and-the-project-are-renamed)).

### Everything else

No package is published for Fedora, RHEL, Debian, Ubuntu, openSUSE or Gentoo.
A static binary and an install from source are covered in the
[installation guide](docs/guide/installation.md).

### Docker, for a read-only audit

A `FROM scratch` image holding only the static binary and its licence texts
can audit the host without being able to change it. `apply` is unsupported in
a container by design. The build and run commands are in the
[installation guide](docs/guide/installation.md#run-with-docker-scan-and-report-only).

### From source

Rust 1.94 or newer with the `wasm32-unknown-unknown` target, and
[trunk](https://trunkrs.dev) for the desktop app's frontend. The system
libraries each distribution needs are in the
[installation guide](docs/guide/installation.md#install-from-source).

```bash
git clone https://github.com/tidynest/linux-hardener.git
cd linux-hardener
cd crates/hardener-ui && trunk build --release && cd ../..
cargo build --release
cargo test
```

The trunk step has to come first. The desktop crate embeds
`crates/hardener-ui/dist/` when it compiles, and that directory comes from
Trunk rather than from git, so on a fresh clone `cargo build` stops with
`frontendDist ... this path doesn't exist`. The command-line tool on its own,
`cargo build --release -p hardener-cli`, needs neither trunk nor the WASM
target.

Cross-compilation, the static musl binary, the desktop build and development
mode are in [docs/contributing/building.md](docs/contributing/building.md).

---

## First run

```bash
hardener scan                      # what is wrong, read-only, no root needed
sudo hardener apply --dry-run --all   # what would change, still changes nothing
sudo hardener apply --all             # change it
sudo hardener checkpoint list         # the snapshot that run just took
```

If something breaks, roll back to the checkpoint that run created:

```bash
sudo hardener rollback <checkpoint-id>
```

The rollback takes its own snapshot first, so it too can be undone.

---

## What it checks

### Security Plugins

| Plugin | What it does |
|---|---|
| **Kernel Hardening** | sysctl parameters: ASLR, ptrace scope, network stack |
| **SSH Hardening** | OpenSSH configuration, including key exchange, cipher and MAC selection intersected with what the host actually supports, and an opt-in second factor (the key, then the account password) |
| **Firewall Hardening** | rules and default policy across nftables, firewalld and ufw |
| **PAM Authentication Hardening** | password quality, lockout, history and ageing, under a selectable policy: the CIS and STIG-style rules, or NIST SP 800-63B-4 (long passphrases, no character classes, no forced change); and how new passwords are hashed (yescrypt where the host supports it, SHA-512 with 100000 rounds in FIPS mode or where it does not) |
| **Service Minimisation** | disables services that need not be running |
| **Audit Rules Hardening** | auditd rule files (`auditd.conf` is checkpointed but not modified) |
| **File Permissions Hardening** | file modes on account, boot and authentication paths (ownership is not checked) |
| **MAC System Hardening** | SELinux and AppArmor detection and status. SELinux changes are runtime-only, and AppArmor reports manual steps rather than editing profiles |
| **Patch Latency** | pending security updates (affected GLSAs on Gentoo), package lists older than seven days, and whether automatic updates are on. It reads the local package cache, never refreshes it, and its apply changes nothing. Its findings map to no compliance control yet |

Every verdict in `scan` says which state of the host it read: `[running state]`
for what the host is doing now, `[saved config]` for what it loads at the next
start, reload or boot, or both. SSH reads sshd_config on disk, so an edit sshd
has not reloaded is judged by the file.
The text, HTML and PDF compliance reports put the same label after each finding.

### Compliance frameworks

Findings are mapped onto CIS, STIG, NIST 800-53, PCI-DSS, HIPAA, GDPR,
ISO/IEC 27001:2022, SOC 2 Trust Services Criteria, NIST SP 800-171 Revision 3
and FedRAMP (Moderate, Rev 5 baseline).

Coverage is declared per control by the plugin that would assess it. A control
no plugin covers is reported as **Manual Review**, never as a pass. A covered
control passes when its plugin finds nothing weaker than the baseline, which is
not always everything the control asks for; see
[Known limitations](#known-limitations). RHEL-10-family hosts are assessed
against DISA RHEL 10 STIG V1R1 and CIS RHEL 10 Benchmark v1.0.1 identifiers
automatically; `--profile` overrides that.

### Where the default values come from

**linux-hardener does not follow one hardening guide.** Its built-in values,
the baseline, are the project's own choice, and the repository does not record
which guide most of them came from. Comparing them with the guides shows where
they sit. The password rules, a 14-character minimum and 5 remembered
passwords, are those of the older CIS Benchmarks for Red Hat Enterprise Linux 7
and 8. The kernel pointer setting matches the Kernel Self Protection Project,
and the SSH algorithm lists are close to one of ssh-audit's hardened policies.
Most other values agree with the CIS Benchmarks or the DISA STIGs, but the
guides disagree with one another, and the baseline matches none of them on
every setting. Its 90-day password expiry is stricter than both the CIS
Benchmarks' 365 days and the current Red Hat STIGs' 180, while its 14-character
minimum is one short of the STIGs' 15.

The [baseline sources](docs/reference/baseline-sources.md) page lists every
value with its comparison and severity, any source that is recorded, the
closest match among the guides, and what each guide asks for on the same
setting. `scripts/validate/validate_all.py` fails when a value in the code
changes without its row on that page.

The values are the same on every distribution. A compliance profile changes the
control identifiers a report prints, never a value, and a **Pass** means the
host meets the baseline's value, which is not always everything the control's
own text asks for. `directives` can only tighten a value as the code ranks
it, although for one setting, `ClientAliveCountMax`, it ranks the value that
switches the check off as the strictest. An exception is how a host records a
deliberately looser value.

There is no written rule yet for choosing between guides where they disagree.
To propose a different default, open an issue with the **Propose a baseline
change** form, naming the setting, the value, and the guide, version and rule
that back it. The default password rules stay as they are; `password_policy =
"nist-800-63b"` in `[pam]` selects the NIST SP 800-63B-4 rules instead, with a
15-character minimum, no character classes and no forced expiry
([#190](https://github.com/tidynest/linux-hardener/issues/190)). How new
passwords are hashed is part of the baseline too
([#191](https://github.com/tidynest/linux-hardener/issues/191)).

### Supported distributions

| Distribution | Package manager | Init | Status |
|---|---|---|---|
| Debian 12 and later (incl. 13 "Trixie") | apt | systemd | validated on 13 |
| Ubuntu 22.04 LTS and later (incl. 26.04) | apt | systemd | validated on 24.04 LTS |
| Fedora 40 and later (incl. 44) | dnf | systemd | validated on 44 |
| RHEL 9 and later (incl. 10) | dnf | systemd | validated on Rocky 10 |
| Arch Linux (rolling) | pacman | systemd | validated on rolling |
| openSUSE Leap 16, Tumbleweed; Leap 15.6 is end of life | zypper | systemd | validated on Leap 16, see below |
| Gentoo, systemd profile | Portage | systemd | validated on the 2.18 stage3; OpenRC is not supported yet |

**Validated** means a dated end-to-end run against a container of that
distribution, 159 checks as of 2026-12-20, recorded in
[distribution-validation.md](docs/reference/distribution-validation.md). Ubuntu
joined that list on 2026-08-07, when its container ran the cross-distro suite
under `--apply --booted` and the differential suite, both passing. Its
cross-distro counts are identical to the other six; its differential counts
match the other four but not Arch or Gentoo, which record two fewer askable rows
because their shadow builds have no minimum-password-age field. **That is a
property of Arch and Gentoo, not a shortfall of Ubuntu**, and this sentence said
"identical to the other five" of both suites until 2026-08-18.

Support is **mostly not family-based**: eight of the nine plugins never ask
which distribution they are on, and probe for files and tools instead. The
compliance profile and the Patch Latency plugin read the os-release `ID` and
accept twenty identifiers in five families, Debian, Red Hat, Arch, SUSE and
Gentoo, so a newer release of a listed family is covered without a code change.
That is a design decision rather than a measurement: seven distributions have
been run by every suite. The seventh
is `gentoo`, which joined every suite's default run on 2026-12-20. Which are
which, and what follows from it, is in
[what this release does not prove](docs/reference/what-is-not-proven.md).
openSUSE Leap 15.x reached end of life in April 2026; use Leap 16.

**openSUSE keeps packaged configuration under `/usr/etc`** and reserves `/etc`
for administrator overrides, where an `/etc` file overrides the vendor copy as a
whole file rather than setting by setting. The tool reads both layers. SSH
assesses whichever `sshd_config` is in force and hardens through a drop-in, so
the vendor file's own `Include` lines survive. PAM creates its `/etc` copy from
the vendor file before editing it, so the settings it does not manage survive
too.

One manual step remains, in the permissions plugin: where `/etc` holds nothing
it assesses the `/usr/etc` copy and reports a violating mode there, but it never
writes a package-owned file, because a package update would revert the change.
The finding prints the command that copies the file into `/etc` for you. See the
[troubleshooting guide](docs/guide/troubleshooting.md#scan-reports-a-permissions-finding-under-usretc-and-apply-changes-nothing).

---

## Screenshots

<p align="center">
  <img src="docs/assets/screenshots/dashboard.png" alt="Dashboard: security score, per-framework compliance, and recent activity" width="820">
</p>
<p align="center">
  <img src="docs/assets/screenshots/hardening.png" alt="System Hardening: security profiles and per-plugin selection" width="49%">
  <img src="docs/assets/screenshots/settings.png" alt="Settings: the five designs and the colour themes" width="49%">
</p>
<p align="center">
  <img src="docs/assets/screenshots/fleet-apply.png" alt="Fleet Apply: staged preview and execute across hosts" width="49%">
  <img src="docs/assets/screenshots/analysis-findings.png" alt="Security Analysis: findings grouped by severity" width="49%">
</p>

<p align="center">
  <img src="docs/assets/screenshots/dashboard-strip-board.png" alt="The dashboard in the Strip Board design" width="49%">
  <img src="docs/assets/screenshots/dashboard-front-panel.png" alt="The dashboard in the Front Panel design" width="49%">
</p>
<p align="center">
  <img src="docs/assets/screenshots/dashboard-plain-letter.png" alt="The dashboard in the Plain Letter design" width="49%">
  <img src="docs/assets/screenshots/dashboard-tempered-steel.png" alt="The dashboard in the Tempered Steel design" width="49%">
</p>

<p align="center"><sub>The real Leptos/WASM interface on the default Star Fort design, captured on 2026-12-25 after the redesign that follows 1.11.1, against the test fixture rather than a live scan, which is why the hosts read <code>web-01</code> and <code>db-01</code>. The fixture is <code>gui-tests/tauri-mock.js</code>, driven by the 235-case Playwright suite, so these are reproducible on any machine and contain no data from anyone's system. The Hosts and Scheduler screens, and the states these do not reach, are in <a href="docs/assets/screenshots/">docs/assets/screenshots</a>.</sub></p>

---

## Usage

### Command line

The commands you will use most:

```bash
hardener plugins                        # List available security plugins
hardener scan                           # Scan the system for security issues
hardener scan --format json             # Machine-readable scan output
hardener report --framework cis         # Compliance report for one framework of ten
sudo hardener apply --dry-run --all     # Preview hardening without changing anything
sudo hardener apply --all               # Apply all recommended hardening
sudo hardener checkpoint list           # List rollback checkpoints
sudo hardener rollback <checkpoint-id>  # Roll back to a checkpoint
sudo hardener apply -p ssh -p firewall --confirm-within 5m  # Undone in 5 minutes unless...
sudo hardener confirm <checkpoint-id>   # ...you confirm a new login still works
sudo hardener audit verify              # Check the audit log's hash chain
hardener history list                   # Recent scan sessions
```

The rest of the surface at a glance. Every command and flag is documented in the
[CLI reference](docs/reference/cli.md):

```bash
# Checkpoints: create, inspect, prune
sudo hardener checkpoint create "before-hardening"
sudo hardener checkpoint show <checkpoint-id>
sudo hardener checkpoint delete <checkpoint-id>

# History: sessions, per-host trends, CI regression gate
hardener history show <session-id>
hardener history export <session-id> --output export.json
hardener history trends --host web-01
hardener history regressions            # Exit 1 when any host got worse
hardener --quiet history regressions    # Script-friendly quiet output

# Policy exceptions: accept a single finding as a documented deviation
sudo hardener exception add mac-hardening mac-present --reason "no MAC system on this image"
sudo hardener exception remove mac-hardening mac-present

# Scope: declare a control not applicable, so it leaves the score's denominator
sudo hardener scope exclude iso27001 7.1 --reason "no premises; cloud-hosted"
sudo hardener scope exclude iso27001 7.1 --reason "..." --host web-01 --host web-02
sudo hardener scope include iso27001 7.1

# Scheduled scanning: daemon and systemd timer
hardener daemon start                   # Blocks; run-once and status also available
hardener daemon run-once
hardener daemon status
hardener systemd generate               # Print unit files
sudo hardener systemd install           # Daily timer, or --user
hardener systemd status
sudo hardener systemd uninstall

# Remote and fleet operations over SSH
hardener --ssh admin@server --port 22 --ssh-key ~/.ssh/id_ed25519 --ssh-timeout 30 scan
hardener --config /etc/linux-hardener/config.toml scan
hardener batch scan --all               # Every inventory host, concurrently
hardener batch report --all --framework cis
hardener batch apply --all              # Dry-run by default; add --execute
sudo hardener batch rollback --host web-01,web-02 --plugin ssh --execute
```

`batch apply` and `batch rollback` are **dry-run by default**: they validate and
preview, and change nothing until `--execute` is given. Under `--execute` every
host is privilege-probed first, so an unprivileged host fails in isolation. The
dry run does not probe, since it changes nothing.

SSH authentication is key or agent based. There is no password path, and
`BatchMode=yes` is passed at the ssh layer, so a password-only host fails at
connect rather than prompting. A host that asks for a password, alone or as a
second factor after the key, is reached over a connection you opened yourself
(`--ssh-control-path <socket>`), or through a `Match` block that keeps the
automation account on its key. Details in
[SSH remote scanning](docs/guide/ssh-remote-scanning.md); the host inventory
lives at `~/.config/linux-hardener/hosts.toml`.

### Desktop application

1. Launch the application.
2. Run a security scan.
3. Review findings by severity: Critical, High, Medium, Low.
4. Select what to apply on the **Hardening** page.
5. Apply. This asks for an administrator's password through polkit. The button reads
   "Nothing to Apply" when the selection would change nothing.
6. Roll back from **Hardening History** if needed.

Seven pages. Settings has five designs to choose from, each in seven colour
themes, one of them at WCAG AAA contrast for text.

| Shortcut | Action |
|---|---|
| Ctrl+1 to Ctrl+7 | Dashboard, Analysis, Hardening, Hosts, Scheduler, Fleet Apply, Settings |
| Ctrl+Shift+S | Run a scan from any page, unless one is already running |
| Alt+T | Cycle themes |
| Escape | Close detail panels, exit fullscreen |
| F11 | Toggle fullscreen |
| Arrow keys | Move within tab bars and segmented controls |
| Enter or Space | Open a finding |

The interface is built against WAI-ARIA: Tab semantics, a skip link, live regions
and managed focus.

The frontend also builds as a browser application through Trunk, which renders
every page but cannot scan, apply or report, since those need the Tauri backend.
It is for interface development.

---

## Configuration

Loaded from four sources, each overriding the last:

1. `/etc/linux-hardener/config.toml`
2. `~/.config/linux-hardener/config.toml`, **read only when not running as root**
3. `--config /path/to/file.toml`
4. `HARDENER_*` environment variables

The user file is skipped under root deliberately, so an unprivileged user's
config cannot steer a privileged run. That means `sudo hardener apply` ignores
`~/.config/linux-hardener/config.toml` entirely. To apply a config as root, put
it in `/etc/linux-hardener/` or pass `--config`, which is always honoured.

```toml
# /etc/linux-hardener/config.toml

[global]
disabled_plugins = ["mac-hardening"]

# Document an accepted deviation, with an audit trail
[ssh.exceptions.PasswordAuthentication]
value = "yes"
allowed = true
reason = "Legacy LDAP integration until Q2 2027 migration"
expires = "2027-06-30"
```

Two scan modes interact with the configuration. The default applies `directives`
overrides and reports what happened to each configured exception: one that
matches the host annotates its finding, one that does not, because its value
no longer matches or it expired, leaves the finding live with a line
explaining why. `hardener scan --audit` ignores the configuration entirely and
measures against the unmodified baseline. It is `hardener report` that treats
an annotated finding as satisfied for a compliance control, while still
listing it as evidence.

Every section, key and default is in the
[configuration reference](docs/reference/configuration.md). To start from a
whole file, copy [`docs/examples/server.toml` or
`docs/examples/desktop.toml`](docs/examples/) to
`/etc/linux-hardener/config.toml`. Each holds only the settings that differ from
the baseline.

---

## How it works

A scan asks each plugin what it can observe. An apply asks each plugin to write
what it can change, after taking a checkpoint of every path it might touch. A
rollback restores from that checkpoint, taking a fresh one first so the undo is
itself reversible.

Checkpoints are Ed25519-signed rows in SQLite. The audit log is a hash chain, so
an edited or reordered entry does not verify, and neither does a log with
entries removed from the front. `hardener audit verify` walks the chain and
names the first line that fails. Entries removed from the end are not
detected: the chain has no expected length and no anchor outside the file, so
a shortened log verifies like a whole one. An entry written by 1.10.0 or
earlier also leaves the fraction of a second in its timestamp outside the
hash, so that fraction can be edited unseen.

A checkpoint signature attests to less than it might sound like. The signing
key is encrypted at rest under a key derived from this host's machine
identity, so a valid signature proves a checkpoint was written by this tool
on this host and was not edited afterwards by a process without root. Root
on the host can re-derive the key and re-sign, so this is tamper-evidence
against non-root modification, not proof against the host itself. That
boundary is the honest limit of the design, and
[what this release does not prove](docs/reference/what-is-not-proven.md)
records the rest.

```mermaid
graph TD
    subgraph binaries [Binaries]
        CLI["hardener-cli<br>(CLI binary)"]
        DESKTOP["linux-hardener-desktop<br>(Tauri backend)"]
        UI["hardener-ui<br>(Leptos/WASM frontend)"]
    end
    subgraph domain [Domain]
        PLUGINS["hardener-plugins<br>(9 security plugins)"]
        COMPLIANCE["hardener-compliance<br>(10 frameworks)"]
        SCHEDULER["hardener-scheduler<br>(scan daemon)"]
        CORE["hardener-core<br>(plugin trait, executors)"]
        STATE["hardener-state<br>(checkpoints, audit log)"]
        DISTRO["hardener-distro<br>(distribution detection)"]
    end
    subgraph foundation [Foundation]
        COMMON["hardener-common<br>(shared utilities)"]
        TYPES["hardener-types<br>(WASM-safe shared types)"]
    end

    CLI --> PLUGINS & COMPLIANCE & SCHEDULER & CORE & STATE & DISTRO
    DESKTOP --> PLUGINS & COMPLIANCE & SCHEDULER & CORE & STATE & DISTRO
    COMPLIANCE --> CORE & DISTRO
    PLUGINS --> CORE & DISTRO
    SCHEDULER --> CORE
    COMPLIANCE -. "dev-dependency (tests)" .-> PLUGINS
    PLUGINS -. "dev-dependency (tests)" .-> STATE
    CORE -. "optional (system feature)" .-> STATE
    DESKTOP -. "bundles prebuilt WASM dist" .-> UI
    COMMON --> TYPES
```

Edges to `hardener-common` and `hardener-types` are omitted for clarity except
where they are the only dependency: `hardener-ui` takes `hardener-types` alone
because it compiles to WASM, and `hardener-distro` takes `hardener-common`
alone. Dotted edges are an optional feature, a WASM bundle or a dev-dependency.

The full picture, including the executor abstraction that lets every plugin run
against a local or a remote host unchanged, is in
[architecture.md](docs/architecture/architecture.md).

---

## Security considerations

### Privilege model

- **Scanning** runs as a normal user wherever it can.
- **Applying** needs root.
- **Checkpoints** live in a signed SQLite database whose location depends on who
  ran the command: root uses `/var/lib/linux-hardener/checkpoints.db`, and a
  normal user gets a separate database under their own data directory. Run
  `checkpoint` and `rollback` with the same privilege you applied with, or you
  will be reading a different database from the one that was written.

### What it defends against

Kernel-level exploitation, network exposure, privilege escalation through PAM
and file permissions, lateral movement through unnecessary services, and audit
evasion.

### Known limitations

- Some changes need a reboot to take full effect.
- Some hardening breaks specific applications. Test in staging.
- SELinux and AppArmor policies are detected, not managed.
- Not every finding is one `apply` can act on. Where a distribution layers its
  configuration, a permissions finding can name a package-owned file under
  `/usr/etc` that the tool deliberately never writes. `scan` reports it and
  prints the command that copies it into `/etc`; `apply` stays silent about it
  by design.
- `scan --format json` emits a bare array with no schema version, so a consumer
  cannot detect which shape of output it is reading. The fields themselves have
  been stable, and every entry carries `scan_success` and `scan_error`, so a
  failed plugin is distinguishable; what is missing is a way to know that
  without inspecting the payload. Each entry also names the state of the host
  its plugin's checks read in `plugin_reads`, and each finding names its own in
  `finding_state_source`.
- A compliance **Pass** is judged against linux-hardener's own value for each
  check, never against a number in the control's text. Where a control asks for
  more than the baseline, such as a 15-character password minimum where the
  baseline asks for 14, or for something the check does not read, such as the
  owner of `/etc/shadow`, a host meeting the baseline still passes it. So does
  a host that switches a check off with a value the code ranks as strictest,
  such as faillock `deny = 0`.
  [Baseline sources](docs/reference/baseline-sources.md#where-a-pass-and-the-control-disagree)
  lists the cases found so far.

Open defects are tracked as
[GitHub issues](https://github.com/tidynest/linux-hardener/issues),
including the ones not yet fixed, so the risk is yours to judge rather than
mine to summarise.

Those are the limits that are **known**. The limits of what has been
**measured** are a different question and a separate document, written for
someone deciding whether to run this on a host that matters:
[what this release does not prove](docs/reference/what-is-not-proven.md). It
names, among other things, the two plugins whose applies no independent oracle
has ever read back, and that `apply --all` includes both of them anyway.

---

## Project status

**This page describes `main`.** Where `main` and the newest release differ,
this page follows `main`.

### Releases

**Version**: 1.11.1

Install a release unless you have a reason not to. Per-release detail is in
[CHANGELOG.md](CHANGELOG.md), and anything a release fixed that your already
hardened host still carries is in [upgrading](docs/guide/upgrading.md).

### Tests

```
Rust workspace (cargo nextest run --workspace):  3066 passed, 0 failed, 47 skipped
```

The 47 skipped tests need root, a live SSH host, or a specific firewall backend,
so they run only inside the test containers. Beyond the workspace suite there is
a cross-distribution suite that applies and rolls back on seven booted
containers, and a differential suite that compares the host before and after an
apply through an oracle independent of the tool. Both are described in
[testing.md](docs/contributing/testing.md) and
[scripts/README.md](scripts/README.md).

The browser-level end-to-end suite was rewritten against the redesigned
interface ([#48](https://github.com/tidynest/linux-hardener/issues/48), closed
2026-08-08). It passed 187 of 187 on all seven distributions on 2026-12-20, and runs
only inside the containers, through `scripts/test/gui/run-gui-tests.sh`, which
refuses a `dist/` older than the frontend source so that a stale bundle cannot
pass tests written for a change. Dated readings of it are in
[what-is-not-proven.md](docs/reference/what-is-not-proven.md).

A test count says how much ran, not what it asked. What each capability's
evidence actually asks, and the grade of that evidence, is in the
[evidence ledger](docs/reference/evidence-ledger.md); what no test reaches is in
the [coverage baseline](docs/reference/coverage-baseline.md); and what the
release therefore cannot claim is in
[what this release does not prove](docs/reference/what-is-not-proven.md).

---

## Contributing

Contributions are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md).

- Naming follows [naming-conventions.md](docs/reference/naming-conventions.md).
- `cargo clippy --workspace --all-targets -- -D warnings` must pass.
- New code carries tests, and a test that passes against the unfixed code is not
  evidence.
- British English in prose and user-facing text.

Issues labelled
[good first issue](https://github.com/tidynest/linux-hardener/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22)
are self-contained and have the pattern to copy named in the body.

Milestones, shipped and planned, are in [docs/ROADMAP.md](docs/ROADMAP.md).

---

## Licence

Apache License, Version 2.0. See [LICENSE](LICENSE).

Some fonts ride along under the SIL Open Font License, Version 1.1. Both
binaries embed Noto Sans for the PDF reports, and the desktop app also embeds
Martian Mono and IBM Plex Sans. Each font's licence text sits beside it in the
tree, and every package installs those texts next to `LICENSE`. The release
tarballs hold only the CLI, so they carry `LICENSE` and the Noto Sans text.

## Acknowledgements

Drawing on [Lynis](https://cisofy.com/lynis/),
[OpenSCAP](https://www.open-scap.org/) and the
[CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks).
[Baseline sources](docs/reference/baseline-sources.md) compares the default
values with the CIS Benchmarks, the DISA STIGs, the Kernel Self Protection
Project, OpenSSH, ssh-audit and others.

---

**Author**: Eric Jingryd
**Contact**: tidynest@proton.me
**Repository**: https://github.com/tidynest/linux-hardener

**Last Updated**: 2026-12-26
