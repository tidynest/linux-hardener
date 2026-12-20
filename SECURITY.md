# Security Policy

## Supported Versions

The current release is **1.11.1**. Only the current release series receives
security fixes; there are no backports, so upgrade rather than pin.

| Version           | Supported          | Notes                                                 |
| ----------------- | ------------------ | ----------------------------------------------------- |
| 1.11.x            | :white_check_mark: | Current release series                                |
| 1.10.x and earlier | :x:               | End of life; upgrade                                  |
| 1.4.x and earlier | :x:                | Also affected by GHSA-x4xp-32mf-xwjh, fixed in 1.5.0 |

There are no backported patches. GHSA-x4xp-32mf-xwjh applies to every release up
to and including 1.4.0 and was fixed in 1.5.0, so any installation still on 1.4.x
or older carries a High-severity data-loss defect. **Upgrade rather than pin.**

### Fixes not yet in a release

The `Unreleased` section of [CHANGELOG.md](CHANGELOG.md) lists what has landed on
`main` since the newest release. A defect in this project's own code that the
newest release still has is under its `Fixed` heading, and a vulnerable
dependency under `Security`, which comes last. Read both before deploying. The
section is empty right after a release and fills again as fixes land. A fix
that is on `main` but not yet tagged protects nobody who installed from a
package.

## Reporting a Vulnerability

We take security vulnerabilities seriously. If you discover a security issue, please report it responsibly.

### Reporting Process

1. **Do not** open a public GitHub issue for security vulnerabilities.
2. Use GitHub's private vulnerability reporting, which is enabled on this
   repository: **[Report a vulnerability](https://github.com/tidynest/linux-hardener/security/advisories/new)**.
   This is the preferred channel, because it opens a private advisory thread
   with the maintainer and becomes the published advisory once fixed.
3. If you would rather not use GitHub, email your findings to:
   **tidynest@proton.me**.
4. Include:
   - Description of the vulnerability
   - Steps to reproduce
   - Potential impact
   - Affected version (`hardener --version`)
   - Suggested fix (if any)

### Response Timeline

- **Initial Response**: Within 48 hours
- **Status Update**: Within 7 days
- **Resolution Target**: Within 30 days for critical issues

### What to Expect

1. Acknowledgement of your report
2. Assessment of severity and impact
3. Development of a fix
4. Coordinated disclosure (if applicable)
5. Credit in release notes (unless you prefer anonymity)

## Security Considerations

### Privilege Model

Linux Hardener operates with a split privilege model:

- **Scanning**: Can run as regular user for most checks
- **Applying Changes**: Requires root privileges
- **Rollback**: Requires root privileges
- **Checkpoint creation**: Requires root privileges
- **Exceptions and scope**: `exception` and `scope` write `/etc/linux-hardener/config.toml` unless `--config` names another file, so they need root
- **Timer installation**: `systemd install` and `uninstall` need root unless given `--user`

### Threat Model

This tool is designed to harden systems against common attack vectors, but is **not** designed to protect against:

- Kernel-level rootkits (if already compromised)
- Physical access attacks
- Supply chain attacks on this tool itself
- Vulnerabilities in the underlying operating system

### Security Features

1. **Checkpoint System**
   - All changes are reversible via checkpoints
   - Checkpoints use Ed25519 cryptographic signatures
   - Tamper-evident hash chain for audit logs

2. **Input Validation**
   - All user inputs are validated before processing
   - Path traversal attacks are prevented
   - Configuration values are sanitised

3. **Least Privilege**
   - Scanning runs unprivileged and reports what it could not read rather than
     escalating in order to read it
   - Only the commands that change the host or its policy require root (see
     the privilege model above), and the desktop application holds
     none of its own: it escalates per invocation through `pkexec`, and the
     privileged process is the short-lived CLI child rather than the GUI
   - Individual operations request only necessary permissions

4. **Audit Logging**
   - Every command that changes the host or its policy is logged with its
     outcome, failures included: apply, rollback, checkpoint create and delete,
     and edits to exceptions, scope and schedules. Read-only commands such as
     `scan` and `report` are not logged
   - A SHA-256 hash chain makes a modified or reordered entry **detectable**. It
     prevents nothing: an attacker who can write the file can still write it,
     and what the chain gives you is that the edit does not verify afterwards
   - `hardener audit verify` runs `verify_integrity`, which walks from a
     32-zero-byte genesis and stops at
     end-of-file, holding no expected length and no anchor outside the file, so
     **a prefix of a valid chain is itself a valid chain and truncation of the
     tail is not detected**. Measured 2026-08-18: deleting the last of three
     entries left it returning `true`; deleting the first returned `false`,
     because the survivor no longer links to the genesis. An operator who needs
     the record of what the tool last did has to protect the file
   - An entry written by 1.10.0 or earlier hashed its timestamp as whole
     seconds, so the fraction of a second in it can be edited and the log still
     verifies. Later entries hash the full timestamp. Measured 2026-12-05
   - When not running as root the log is written to
     `~/.local/share/linux-hardener/audit.log`, **where the same user the
     entries describe can rewrite the chain from genesis**. The root path
     (`/var/log/linux-hardener/audit.log`, 0700 directory) is the one with a
     privilege boundary under it
   - Both ceilings, and the evidence behind them, are in
     [evidence-ledger.md](docs/reference/evidence-ledger.md)

### Known Limitations

The limitations below are the ones that are known. The separate question of what
has never been **measured** is answered in
[what this release does not prove](docs/reference/what-is-not-proven.md), which
ships with the release and names, for each capability, the reading that does not
exist: the plugins whose applies no independent oracle reads back, and the
distributions accepted by name and never run. Read it alongside this section
before deploying to a host that matters.

1. **Race Conditions**: Configuration file locking is implemented for `sshd_config` via an exclusive advisory `flock` held across the full read-modify-write cycle. Other configuration files do not currently use advisory locking.

2. **Symbolic Links**: The permissions plugin uses `O_NOFOLLOW` with `fchmod` on local targets to prevent TOCTOU symlink substitution. Backup creation refuses to follow or overwrite symlinks at the destination. Remote execution paths fall back to the executor's `chmod` command and do not carry this guarantee.

3. **External Dependencies**: System utilities (`sysctl`, `systemctl`, etc.) are resolved via a trusted binary path allowlist (`/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`, `/usr/local/bin`, `/usr/local/sbin`) rather than the ambient `PATH`, preventing PATH-substitution attacks (CWE-426). The binaries themselves must still be trusted.

4. **Distribution Detection**: Relies on `/etc/os-release` which could be spoofed on a compromised system.

5. **Findings the Tool Will Not Remediate**: `hardener scan` can report a finding, up to Critical severity, that `apply` will never act on. Where a distribution layers its configuration (openSUSE keeps packaged files under `/usr/etc` and reserves `/etc` for overrides; Fedora is moving the same way) and a critical path is absent from `/etc`, the permissions plugin assesses the vendor copy and reports a violating mode there. It never writes that file: the file is package-owned, so a package update would revert the change, and `/etc` is where a deviation belongs. `apply` therefore makes no change for such a path and `apply --dry-run` previews nothing about it, so `scan` is the only command that surfaces it. The finding carries the `install` command that copies the file into `/etc` at the required mode, and an operator has to run it; the control keeps reporting `Fail` until they do. Measured case: `/usr/etc/sudoers` at mode 0444 where 0440 is required, which leaves the sudo policy readable by every account on the host.

6. **Compliance Coverage**: All 10 frameworks (CIS, STIG, NIST 800-53, PCI-DSS, HIPAA, GDPR, ISO 27001:2022, SOC 2, NIST 800-171, FedRAMP) emit real Pass/Fail results via plugin-declared per-control coverage. Controls not covered by any plugin are reported as `ManualReview`. Do not treat a `ManualReview` result as compliant.

### SSH Remote Scanning Security

The SSH remote scanning feature (`--ssh` flag) has these security considerations:

1. **Host Key Verification**: By default, strict host key checking is enforced. The `--ssh-no-verify` flag disables this but should only be used for testing.

2. **Credential Handling**: SSH connections use key-based authentication only (via the `openssh` crate, which drives the system `ssh` client). Keys held in a running `ssh-agent` are honoured. The tool never handles a password. A host that asks for one, alone or after the key, is reached over a connection you opened yourself (`--ssh-control-path`).

3. **Privilege Escalation**: Connect as root for apply and rollback on remote hosts. A non-root account is gated on `sudo -n true`, so a command-limited `NOPASSWD` list that omits `true` is refused, and only file writes run through `sudo`. See the SSH guide's [Sudo configuration](docs/guide/ssh-remote-scanning.md#sudo-configuration).

4. **Network Exposure**: SSH connections should use secure networks. Consider using VPNs or jump hosts for production environments.

### Scheduler Notification Credentials

The scheduled scanning daemon supports email notifications via SMTP:

1. **SMTP Password**: Read from the `HARDENER_SMTP_PASSWORD` environment variable at runtime. This value is never written to disk or logged. Set it in your systemd unit environment or shell session before starting the daemon.

2. **Webhook URLs**: Webhook endpoints (Slack, Discord, generic) are stored in `config.toml`. Ensure appropriate file permissions on the config file if webhook URLs contain secrets.

### Desktop Application Privilege Escalation

The Tauri desktop application uses `pkexec` (polkit) for operations that require root privileges:

1. **Apply/Rollback**: When the user triggers apply or rollback from the GUI, the app invokes the hardener CLI binary via `pkexec`, prompting for authentication through the desktop polkit agent.

2. **No Persistent Root**: The GUI process itself never runs as root. Privilege escalation is scoped to the specific CLI invocation and drops back to user-level immediately after completion.

3. **Polkit Agent Requirement**: A polkit authentication agent must be running in the desktop session. GNOME on Wayland and KDE Plasma start one; tiling window managers such as Hyprland and Sway need one installed and autostarted (see [desktop environment compatibility](docs/guide/desktop-environment-compatibility.md)).

4. **Per-Command Capability ACLs**: Every application IPC command is declared in `src-tauri/build.rs` (`tauri_build::AppManifest`), which autogenerates an `allow-*`/`deny-*` permission pair per command and enables Tauri's runtime ACL check for application commands. The main-window capability (`src-tauri/capabilities/default.json`) grants each of the 32 commands explicitly, grouped by risk tier; a command whose permission is removed is rejected by the ACL layer before argument deserialisation or handler dispatch. This layers beneath the existing IPC input validation, `PrivilegedOpGuard` rate limiting, and pkexec boundary rather than replacing any of them.

## Secure Development Practices

The project follows these security practices:

- All dependencies are regularly audited: `cargo audit` runs in GitHub CI (`.github/workflows/ci.yml`) against both the workspace lockfile and the detached `fuzz/Cargo.lock`, on every push and pull request and again every Monday (`.github/workflows/advisories.yml`), `cargo deny check` runs from the release checklist, and `deny.toml` pins the licence/advisory policy. GitLab is a push mirror carrying no pipeline of its own, so GitHub is the only place CI catches anything. Nothing in this repository blocks a push, so CI is where an advisory is caught rather than before it
- Code is reviewed before merging
- No use of `unsafe` Rust without justification
- Error handling avoids information disclosure
- Sensitive data is not logged
- All IPC inputs are validated (length limits, control character rejection, allowlist-based plugin IDs) with 50 dedicated tests
- Signing keys are encrypted at rest using AES-256-GCM with HKDF-SHA256 derived from the machine identity and a frozen salt. The salt is a key-derivation input rather than a label, so changing it makes every existing signing key undecryptable and every signature already written unverifiable; it is named `KEY_DERIVATION_SALT` and pinned by a known-answer test whose expected bytes are computed independently from RFC 5869 rather than recorded from this implementation
- System binaries are resolved via a trusted path allowlist, not the ambient `PATH` environment variable
- Privileged IPC operations are rate-limited (5-second cooldown) with mutual exclusion to prevent concurrent privilege escalation attempts
- Error messages are sanitised before reaching the frontend to avoid leaking internal filesystem paths (CWE-209)
- HTML report output escapes all dynamic fields to prevent XSS
- File writes use atomic tempfile-and-rename to prevent partial write exposure
- Advisory exclusive file locking is held across read-modify-write cycles on files where concurrent modification is a risk

## Security Hardening This Tool Provides

### Kernel Hardening
- ASLR enforcement
- ptrace restrictions
- dmesg restrictions
- Core dump restrictions
- Module loading restrictions

### Network Hardening
- SSH configuration security
- Firewall rule management
- IP forwarding controls
- ICMP restrictions

### Authentication Hardening
- PAM configuration
- Password policies
- Login attempt limits
- Account lockout

### System Hardening
- Service minimisation
- File permission auditing
- Mandatory Access Control (SELinux/AppArmor)
- Audit daemon configuration

## Compliance Standards

This tool maps findings to:

- CIS Benchmark for Distribution Independent Linux v2.0 (benchmark levels are not modelled, so a report cannot be scoped to Level 1 or Level 2)
- DISA STIG (where applicable)
- NIST 800-53 security controls
- PCI-DSS v4.0 requirements
- HIPAA technical safeguards
- GDPR Article 32 (security of processing)
- ISO 27001:2022 Annex A controls
- SOC 2 Trust Services Criteria
- NIST SP 800-171 (protection of Controlled Unclassified Information)
- FedRAMP Moderate baseline

## Published Advisories for This Project

### GHSA-x4xp-32mf-xwjh - Rollback could delete account files on a remote host (High)

Published 2026-07-27. Affects **all versions up to and including 1.4.0**; fixed
in **1.5.0**, with no backport.

Over SSH, the metadata probe ran `stat ... || echo 'NOTFOUND'`, so a host whose
`stat` output this tool could not parse reported every path as missing.
Checkpoint capture records a missing path with permissions `0`, and rollback
removes any path recorded that way, so `apply` followed by `rollback` on such a
host deleted `/etc/passwd`, `/etc/group`, `/etc/shadow`, `/etc/gshadow` and
`/etc/sudoers`. Hosts with a working `stat` were unaffected.

The probe now confirms absence with `test -e` and reports a path it cannot read
as an error, which capture propagates, so the operation stops rather than
recording a file as absent. Separately, rollback now refuses to delete a
protected system path that a checkpoint records as absent while the file is
present on the host, which covers checkpoints written before the fix: those rows
were already stored and the probe fix does not rewrite them.

**If you hold checkpoints taken by 1.4.0 or earlier against a remote host,
upgrading is necessary but not sufficient on its own to make those stored rows
correct; the refusal above is what protects a rollback that reads one.**

## Known Security Advisories

The entries below concern **dependencies**, not this project's own code. For
advisories against this project, see the section above.

### RUSTSEC-2026-0459 (bundled SQLite) - Fixed in 1.10.0

**What it is.** SQLite before 3.54.0 can hand back uninitialised memory when it
opens a database together with a `-wal` (write-ahead log) file whose page size
differs from the database's (CVE-2026-119375). A crafted pair of files makes
ordinary queries return stale bytes from the process's memory. Version 1.9.1
and earlier compile in SQLite 3.46.0 from `libsqlite3-sys` 0.30.1, through
`sqlx` and its `sqlite` feature, so updating the host's own SQLite package does
not change them.

**The fix.** The workspace now builds on `sqlx` 0.9.1 and `libsqlite3-sys`
0.40.0, which bundles SQLite 3.54.1. No earlier `sqlx` release accepted a fixed
`libsqlite3-sys`, so the advisory was accepted in `.cargo/audit.toml` and
`deny.toml` until 0.9.1 came out; both entries are gone now. Release 1.10.0 is
the first one built from that tree. An installed 1.9.1 or older binary still
carries SQLite 3.46.0 until it is upgraded.
[Issue #188](https://github.com/tidynest/linux-hardener/issues/188) tracked the
upgrade.

**Who is exposed on 1.9.1 and earlier.** Only a process that opens a database
and `-wal` that someone less trusted could have written. The checkpoint
database, which holds
the files rollback restores, is always `/var/lib/linux-hardener/checkpoints.db`
for root and your own data directory otherwise, and no database is read over
SSH. The scan history database is the one exception. A root run takes its
location, `[scheduler] storage.database_path`, from a config file, and that
file can be one you, the desktop user, are able to write, in two ways:

- The desktop's deep scan hands the root CLI whatever config file is chosen in
  the app, which may be your own `~/.config/linux-hardener/config.toml`.
- A root run that keeps your `HOME` or `XDG_CONFIG_HOME`, such as
  `sudo -E hardener scan`, or `su` without `--login` in a session that sets
  `XDG_CONFIG_HOME`, reads the `[scheduler]` section from your
  `~/.config/linux-hardener/config.toml` before `/etc/linux-hardener/config.toml`.
  The rest of the configuration is never read from there under root; this one
  section is.

So software running as your user could choose, and plant, the pair a root scan
opens. Whether memory leaked that way could be read back has not been tested.

**What to do.** Upgrade to 1.10.0 or newer. Until you can, on a machine where
software you do not fully trust runs under your desktop account:

- Run the desktop's deep scan with the config field empty, or with a file under
  `/etc/linux-hardener/`. pkexec gives the root CLI root's own home and does not
  pass on your `XDG_CONFIG_HOME`, so it then reads only root's own and the
  system config.
- Run the CLI as root with a clean environment: plain `sudo` or `su --login`,
  not `sudo -E`, and without `HOME` or `XDG_CONFIG_HOME` in sudoers' `env_keep`.
- Keep any config file that root reads owned by root, with `database_path`
  unset or in a directory only root can write. On its own this only protects
  against a mistaken path, not against software that can edit the file, which
  is why the two points above come first.

A smaller, separate case: an ordinary-user CLI run keeps its checkpoint
database in `./.linux-hardener` under the working directory (the desktop app
in `./linux-hardener`) only when the account has no home directory at all: no
`XDG_DATA_HOME`, no `HOME`, and none in its passwd entry, as with some
container user IDs. Run it from a directory only you can write in that case.

### serde_json and lettre advisories - Fixed in 1.11.0

1.11.0 moves `serde_json` from 1.0.145 to 1.0.157 for RUSTSEC-2026-0649 and
RUSTSEC-2026-0650, and `lettre` from 0.11.24 to 0.11.26 for RUSTSEC-2026-0665
to RUSTSEC-2026-0669. 1.10.0 and earlier carry the older versions.

**Who is exposed on 1.10.0 and earlier.** No workspace crate uses `RawValue`,
which RUSTSEC-2026-0649 needs. RUSTSEC-2026-0650 is a stack overflow when
untrusted input is parsed into an untyped `Value`, and which of the tool's JSON
inputs go through `Value` was not audited. Of the `lettre` advisories, only
RUSTSEC-2026-0666 matches how the scheduler sends email: converting the line
endings of a long body took time that grew with the square of its line count.
The body is the tool's own scan summary, and which of its fields someone else
could lengthen was not audited. The other four need features the tool does not
use.

**What to do.** Upgrade to 1.11.0 or newer. The full notes are in the
[1.11.0 changelog](CHANGELOG.md#1110---2026-12-20).

### Unmaintained crates that are accepted

Three crates in the dependency tree are marked unmaintained and have no release to move to. None of the three advisories reports a defect.

- `paste` (RUSTSEC-2024-0436) is a macro helper that `leptos` brings in through `either_of` for the desktop frontend. It runs when the frontend is compiled and is not part of what ships.
- `rustybuzz` (RUSTSEC-2026-0206) and `ttf-parser` (RUSTSEC-2026-0192) shape the text of the PDF compliance report, under `krilla`. The only fonts they parse are the two Noto Sans files compiled into the binary. `krilla` 0.8.2, the newest release, still uses `rustybuzz`.

`deny.toml` lists the three with a reason for each. `cargo audit` prints them as warnings and passes. `.cargo/audit.toml` accepts nothing: its last entry, `glib` (RUSTSEC-2024-0429), went in December 2026 when the tauri stack moved to `glib` 0.22. The same update took seven other unmaintained crates out of the lockfile, the two `proc-macro-error` crates and the five `unic-*` Unicode tables, and their entries went with them.

## Contact

For security concerns: [private vulnerability report](https://github.com/tidynest/linux-hardener/security/advisories/new)
(preferred), or **tidynest@proton.me**

For general issues: [GitHub Issues](https://github.com/tidynest/linux-hardener/issues)

**Last Updated**: 2026-12-20
