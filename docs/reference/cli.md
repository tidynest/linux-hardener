# CLI Commands

Command reference for the `hardener` binary (`crates/hardener-cli/`).

**Binary locations** (relative to the cargo target directory, `./target` by
default, or wherever `CARGO_TARGET_DIR`/`[build] target-dir` points):
- Debug: `debug/hardener`
- Release: `release/hardener`

---

## Global Flags

These flags can be placed before or after any subcommand.

| Flag | Description | Default |
|------|-------------|---------|
| `-f`, `--format <FORMAT>` | Output format: `text` or `json`. A value it cannot render is refused at the parse, exit 2. The rich formats belong to `report --report-format`, not to this flag. On `report`, the report body follows `--report-format` when it is given, and this flag otherwise | `text` |
| `-q`, `--quiet` | Suppress non-essential output | off |
| `-C`, `--config <FILE>` | Path to TOML configuration file | auto-detected |
| `--ssh <HOST>` | Remote host to act on via SSH (`user@host` or `host`). Accepted by the commands that reach a host, refused by the ones that do not: see below | local |
| `--port <PORT>` | SSH port for `--ssh`, and for any `batch` ad-hoc target that names no port of its own. **Only `batch` targets take a `:port` suffix**, and a valid one there outranks this flag; for every other command the whole `--ssh` value is the host, so `web-01:2200` is looked up as that hostname. Inventory hosts carry their own port and default to 22 without it | `22` |
| `--ssh-key <FILE>` | SSH private key file. Also the fallback for any `batch` host that names no key of its own | SSH agent |
| `--ssh-timeout <SECONDS>` | SSH connection timeout. Also applies to every `batch` connection | `30` |
| `--ssh-no-verify` | Skip SSH host key verification (insecure). With `batch` it reaches ad-hoc `--ssh` targets only; inventory hosts keep their own `host_key_checking` | off |
| `--ssh-control-path <SOCKET>` | Run over an SSH connection you opened yourself (`ssh -M -S <SOCKET> -o ControlPersist=yes ...`), for a host that asks for a password or a second factor this tool cannot answer. Commands run as the account that opened it, so it suits a scan of what that account can read: where `sshd_config` is root-only (Gentoo, Fedora, RHEL, Rocky) the SSH checks come back unchecked. Requires `--ssh` naming the same host, which checkpoints are filed under. Refused by `batch`, exit 2, since it opens its own connections. See [SSH remote scanning](../guide/ssh-remote-scanning.md#hosts-that-ask-for-a-second-factor) | none |
| `-h`, `--help` | Print help | |
| `-V`, `--version` | Print version | |

**Where `-C`, `--config` takes effect.** clap accepts it anywhere, but only the
commands that read a `config.toml` act on it: `scan`, `apply`, `report`, `batch
scan`, `batch report`, `batch apply`, `daemon`, `history`, `exception add`,
`exception remove`, `scope exclude`, `scope include`, and `systemd
generate`/`install`, which embed the path in the unit they write.

`exception` and `scope` are the two places this flag names a file to **write**,
not only read. `exception add`, `exception remove`, `scope exclude` and `scope
include` all edit the file at this path (or `/etc/linux-hardener/config.toml`
when it is not given), and `exception add` additionally
loads it as policy first, to build the plugin config the scan that supplies the
pinned value runs against.

`daemon` and `history` read only the `[scheduler]` section, and they read it
from the named file when there is one. A single file carrying both a `[global]`
and a `[scheduler]` section is therefore honoured whole: before, `scan` took its
policy from the named file and then wrote its history to whichever database the
default search happened to find.

**That section does not merge**, and the named file is searched **first** rather
than instead: the first file that actually configures the scheduler wins whole.
A file with no `[scheduler]` section is not that file configuring it, so your
system or user config still decides. That matters because `systemd
generate`/`install` embed the `--config` path in the unit they write, so a timer
installed against a policy file would otherwise run its scheduled scan on the
compiled-in defaults, disabled and writing elsewhere, while your own config said
otherwise. A named path that is missing or will not parse is an error for these
verbs. It is not
everywhere: `batch scan`, `batch report` and `batch apply --dry-run`
deliberately keep their fallback to the compiled-in defaults, warning on stderr,
because they change no host.

Every other command accepts the flag, because clap declares it globally, and
does nothing with it: `rollback`, all five `checkpoint` verbs, `plugins`,
`audit verify`, and `systemd uninstall`/`status` read no configuration at all. Two are worth naming
because they do read configuration and still ignore the flag, each evaluating
the host against the system and user configuration instead:

- `report --interactive`, which the wizard documents as deliberate: it loads the
  default sources so that it cannot score a host differently from
  `hardener report`. The same rule now covers the other two inputs to a score:
  the wizard scans through the executor the CLI built, so `--ssh` reaches it,
  and it resolves the compliance profile from the host it scanned rather than
  defaulting to `generic`. `--profile` overrides that resolution here exactly as
  it does for `hardener report`, and is parsed before the first prompt so that a
  name it cannot read is refused before five questions are answered. The
  resolved profile is printed before the reports are generated, whichever way it
  was arrived at.
- `batch rollback`, which reads no `config.toml` at all.

**Where `--ssh` takes effect, and where it is refused.** It is honoured by
`scan`, `apply`, `rollback`, `report` (including `--interactive`), `checkpoint
list` and `checkpoint create`, and by `batch`, whose own `--ssh` is the same
argument: `hardener --ssh web-01 batch scan` and `hardener batch scan --ssh
web-01` are one invocation naming one ad-hoc target.

Every other command **refuses it, exiting 2 before any connection is opened**,
and names itself in the refusal:

- `daemon start`, `run-once` and `status`, which run on this host, on this
  host's timer, and read and write this host's scheduler database. Scanning a
  remote is `hardener --ssh HOST scan`.
- `systemd generate`, `install`, `uninstall` and `status`, which write and
  manage this host's own unit files.
- `history list`, `trends`, `regressions`, `show` and `export`, which read this
  host's own scan history. A host **within** that history is selected with
  `--host`, which is a different question from which host to connect to.
- `checkpoint show` and `checkpoint delete`, which address one row of this
  host's checkpoint database by an id that names it whichever host it was
  captured from. `checkpoint repair` is refused too: it reads and mends this
  host's own checkpoint database, which holds the rows of every host it has
  reached. The other two verbs do reach a host: `list` scopes its rows to the
  target's key, and `create` captures the target's files.
- `plugins`, which lists what is compiled into this binary and asks no host
  anything.
- `exception add` and `exception remove`, which edit this host's own
  configuration file, the one this host's apply reads. An exception for a
  remote host is written on that host.
- `scope exclude` and `scope include`, which edit the same file, the one the
  controller evaluates a fleet against.
- `audit verify`, which reads an audit log on this host. A remote host keeps
  its own log, and that one is verified on that host.

---

## Plugin Names

These names are used with `--plugin` in `scan` and `apply`:

| Name | Description |
|------|-------------|
| `kernel` | Sysctl hardening (ASLR, ptrace, symlink protection, network) |
| `ssh` | SSH daemon configuration |
| `firewall` | Firewall rules (nftables, firewalld, ufw backends) |
| `pam` | PAM password quality and ageing policies |
| `service` | Unnecessary service minimisation |
| `permissions` | File and directory permission auditing |
| `audit` | Audit daemon (auditd) rule configuration |
| `mac` | Mandatory Access Control (SELinux, AppArmor) |
| `updates` | Patch latency: pending security updates, stale package lists, automatic updates. Reports only |

Short names (above) and full names (e.g. `kernel-hardening`, `ssh-hardening`) are
both accepted. A short name matches by prefix up to the first hyphen, so the
service plugin is `service`, not `services`: its full id is
`service-minimisation`.

> Every command rejects an unrecognised `--plugin` value with an error naming
> the valid ids, and exits non-zero. This applies to `scan`, `apply`,
> `batch apply` and `batch rollback` alike: a name that matches nothing is
> never dropped, so a typo cannot narrow the selection to nothing while the
> command still reports success.

---

## scan

Scan the system for security misconfigurations. Read-only: makes no changes.

```
hardener scan [FLAGS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `-p`, `--plugin <NAME>` | Scan only this plugin (repeatable for multiple) | all config-enabled plugins |
| `--audit` | Ignore config file, run a pure security assessment | off |
| `--exit-code` | Exit with code 1 if any findings exist, or if any plugin's scan did not complete (for CI/CD pipelines) | off |
| `-s`, `--severity <LEVEL>` | Minimum severity to report: `info`, `low`, `medium`, `high`, `critical` | `info` |
| `--timings` | Print a per-plugin timing table (slowest first) after the scan | off |

Plugins scan concurrently; `--timings` writes to stderr, so `--format json`
stdout stays machine-parseable.

**`scan` honours the configuration file.** Three things follow from that:

- A `directives` entry overrides the target value a check is measured against,
  so a check is judged against your policy rather than the shipped baseline.
- A finding covered by a policy exception whose `value` still matches the
  host, and whose `expires` date has not passed, is **annotated** with that
  exception rather than hidden. `scan` never removes a finding; it is
  `hardener report` that treats an annotated finding as satisfied for a
  compliance control, while still listing it as evidence. `allowed = true` on
  its own is not enough: an exception the host has since drifted away from, or
  that has aged past `expires`, is **declined** instead, the finding stays
  live with its real severity, and `scan` prints a line saying why.
- `[global] enabled_plugins` and `disabled_plugins` gate which plugins run.
  A plugin you asked for that the config disables is named in a
  `Skipped by config:` line rather than silently omitted, because silence
  there would read as a clean host. If the config disables **every** selected
  plugin, `scan` exits with an error instead of reporting an empty, clean-looking
  result.

`scan --audit` opts out of all of the above and measures against the unmodified
secure baseline.

**Unprivileged runs and unchecked checks:** some checks (root-only config
files such as `/etc/security/pwquality.conf` or `/etc/ssh/sshd_config`,
`auditctl -l`, `aa-status`, the active firewall ruleset) need root to read.
Running `scan` without root never reports these as failed or missing;
instead they are reported unchecked, distinct from a genuine finding.

Privilege is not the only reason a check goes unchecked: a plugin the
operator disabled, a path on a filesystem with no POSIX permission bits, a
check this tool leaves to a person on that distribution and a probe that
failed for its own reasons all land in the same list, and sudo helps with
none of them. Both the per-plugin list and the closing summary
therefore describe only what they can. Where every entry wants privilege they
read "N check(s) require root; run with sudo for a full scan"; where none
does, "N check(s) could not be verified"; and on a mixed run, "N check(s)
could not be verified, M of them for want of root; run with sudo for a fuller
scan". The reason beside each entry is always the authority.
`--format json` carries the same information as a per-plugin `unchecked`
array alongside `findings`, so automation can distinguish "no issue" from
"not checked". Run `sudo hardener scan` for a fully privileged scan, with no
check left unchecked for want of root.

**Which state a verdict read.** Each finding line ends with a dimmed label
naming the state of the host its check read, and so does the line of a plugin
with no issues:

```text
  • [HIGH] Insecure SSH setting: PermitRootLogin [saved config]
✓ Kernel Hardening - No issues found [running state and saved config]
```

- `[running state]`: What the host is doing now, such as a `/proc/sys` value,
  the live firewall ruleset or `systemctl is-active`. A restart or reboot can
  change it.
- `[saved config]`: What the host loads at its next start, reload or boot, such
  as sshd_config or `systemctl is-enabled`. A running service keeps its old
  settings until it is reloaded or restarted.
- `[running state and saved config]`: Both, either because the check read both
  or because nothing caches the thing it read, as with a file mode or a PAM
  file.

SSH is where the first two part most often: sshd_config is edited and sshd is
not reloaded. `scan` raises the Medium finding `ssh-config-not-reloaded` when a
configuration file is newer than the last start or reload of the running sshd.
It compares two times and nothing more, so its absence does not prove that
sshd has loaded the files. A reload that failed also moves the second time, and
a systemd older than 251 cannot be asked.

A finding or plugin that does not say prints no label, and a scan read back
from history that was stored before the label existed is one of them. After
the totals, `scan` prints one sentence for each of the first two labels it
showed, saying what it means for the next step. In `--format json` the
finding's source is `finding_state_source` and the plugin's is `plugin_reads`,
each one of `Running`, `Saved`, `Both` or `Unknown`.

**Examples:**

```bash
hardener scan                                # Scan all plugins, show everything
hardener scan --plugin kernel --plugin ssh   # Scan only kernel and SSH
hardener scan --severity high                # Only show high and critical findings
hardener scan --audit                        # Ignore config, pure security check
hardener scan --exit-code                    # Return 1 on findings or an incomplete scan
hardener scan --timings                      # Show where scan time is spent
hardener --format json scan                  # JSON output for automation
hardener --ssh user@server scan              # Scan a remote host via SSH
```

---

## apply

Apply hardening changes to the system. Requires root or passwordless sudo on the
target session (unless `--dry-run`). A run refused for want of it files a failure
entry naming the session in the audit log of the account that ran it.

Creates a checkpoint automatically before writing any changes, so all modifications can be rolled back. A plugin whose checkpoint cannot be saved is refused and changes nothing, and the error says why and what to do. With `--format json` it has an entry like any other plugin, with `apply_success` false and the reason in `apply_error`. A `--dry-run` needs no checkpoint.

```
sudo hardener apply [FLAGS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `-a`, `--all` | Apply all available plugins | |
| `-p`, `--plugin <NAME>` | Apply only this plugin (repeatable for multiple) | |
| `--dry-run` | Show what would change without writing anything (no root needed) | off |
| `--confirm-within <DURATION>` | Roll the `ssh` and `firewall` changes back unless [`confirm`](#confirm) is run within this long: `90s`, `5m`, `1h` | off |

Either `--all` or at least one `--plugin` is required. `--all` and `--plugin` are
mutually exclusive. As with `scan`, a plugin the config disables is named in a
`Skipping (disabled):` line rather than dropped silently, and if the config
disables **every** selected plugin the command exits with an error instead of
reporting a clean run that hardened nothing.

**Examples:**

```bash
hardener apply --dry-run --all               # Preview all changes (no root needed)
hardener apply --dry-run --plugin pam        # Preview PAM changes only
sudo hardener apply --all                    # Apply everything (creates checkpoint first)
sudo hardener apply --plugin kernel          # Apply only kernel sysctl hardening
sudo hardener apply -p ssh -p firewall --confirm-within 5m   # Undone in 5 minutes unless confirmed
```

**Timed rollback (`--confirm-within`).** An SSH or firewall change can cut the
access you would need to undo it. With this flag, each checkpoint the `ssh` and
`firewall` plugins take gets a systemd timer that runs `hardener rollback` for
it when the window ends. The apply prints the command that keeps the change,
`sudo hardener confirm <id>...`. Log in from a second terminal first, then
confirm. If nobody confirms, the rollback runs, reloads what it restored and
records its outcome in the audit log like any other rollback. The timer belongs
to systemd, so it still fires after your session has ended.

- The window is a whole number and a unit, between `30s` and `24h`. A bare
  number is refused, since `5` could mean seconds or minutes.
- It covers what those checkpoints restore and nothing else. A change made
  outside `hardener` in the meantime is not undone, and the other plugins'
  changes stay, because they cannot stop a login.
- It needs systemd. On a host without it the apply is refused before anything
  is written, instead of going ahead with no safety net.
- It needs the apply to run as root on the host itself (`sudo hardener apply`).
  Over `--ssh` it is refused: the checkpoint is kept on the machine that ran the
  command, so a timer on the remote host would have nothing to restore. Over
  `--ssh` the fresh login check below does the watching, and the session stays
  open for `hardener rollback`.
- A run that selects neither `ssh` nor `firewall` is refused. If both are
  selected and neither changes anything, nothing is armed and the apply says so.
- If systemd refuses a timer after the apply has gone through, the apply exits
  non-zero and names the `hardener rollback` to run by hand.
- Two timers armed by one apply run one after the other, newest checkpoint
  first, the order `rollback` asks for.

**Dry-run vs real apply:**
- `--dry-run` lists each pending change, with an "N already compliant" tail per plugin for settings that already meet policy, then exits. No files are modified, no checkpoint is created, and no privilege is required. **Neither category covers a finding apply cannot act on**, and there is one: on a distribution that keeps configuration under `/usr/etc`, a permission violation in the vendor copy is reported by `scan` and is deliberately absent from the dry run, because the vendor file is never written and so no change is pending. A clean dry run for `permissions` is therefore not the same as a clean `scan`.
- Over `--ssh`, an apply that includes `ssh` or `firewall` makes a fresh login before it and, if either plugin changed something or failed, another after it. A plugin refused because its checkpoint could not be saved changed nothing and does not count. A login that fails after the apply exits non-zero with `A fresh SSH login failed after the apply` and names the checkpoint to roll back to. A login that already failed before the apply is warned about before any plugin runs. A local apply only warns, since a loopback login does not cross the firewall. See "Fresh login check" in [the SSH guide](../guide/ssh-remote-scanning.md).
- Without `--dry-run`, root or passwordless sudo is required on the target session (local, or the `--ssh` host). A checkpoint is created before any writes, and each plugin's changes are applied to the live system and persisted to config files. Apply is state-aware and idempotent: already-compliant settings are skipped rather than rewritten, unless the value is correct but the line's separator is not, which is repaired in place. The per-plugin summary counts only successful, non-skipped changes ("N change(s) applied"); a plugin that needed nothing reads "no changes needed", and failures are reported as "N failed".

---

## confirm

Keep the changes of an apply made with `--confirm-within`, by stopping the
timed rollback armed for each checkpoint named. Run it on the host that ran the
apply, as root. `--ssh` is refused.

```
sudo hardener confirm <CHECKPOINT_ID>...
```

| Argument | Description |
|----------|-------------|
| `CHECKPOINT_ID` | One or more checkpoint ids, as `apply --confirm-within` printed them |

Confirming removes the safety net, so test a new login first. A confirmed
change is recorded in the audit log as `timed rollback confirmed: <id>`, next
to the `timed rollback armed for <window>: <id>` entry the apply wrote.

**Exit codes:** `0` = every id named had a timer waiting and it is stopped; `1`
= at least one did not. An id with no timer waiting has already been rolled
back, was confirmed before, or was never armed, and `hardener checkpoint list`
with the audit log shows which. A rollback that has already run leaves a
`Before rollback to ...` checkpoint behind, which is how to undo it.

A confirm that arrives after the window has ended, while the rollback is still
running, is refused too. systemd keeps a timer active until its service ends,
so `confirm` asks for the service's state before it stops anything, and says
that the change is being undone when the service has started.

---

## rollback

Restore the system to a previous checkpoint snapshot. Requires root or passwordless sudo on the target session (local, or the `--ssh` host). A run refused for want of it files a failure entry naming the session in the audit log of the account that ran it. Rollback is reversible: before restoring, it captures the current state of the affected files as a new checkpoint (named after the one being restored), and fails closed (refuses, writing nothing) if that snapshot cannot be taken.

The symlink guard probes at the same privilege the restoring write uses, and
refuses any path it cannot determine an answer for rather than treating an
unreadable path as an ordinary file. The guard judges the final path component;
a regular file beneath a symlinked parent directory is restored without the
parent being resolved.

```
sudo hardener rollback <CHECKPOINT_ID>
```

| Argument | Description |
|----------|-------------|
| `CHECKPOINT_ID` | ID of the checkpoint to restore (from `checkpoint list`) |

**Example:**

```bash
hardener checkpoint list                     # Find the checkpoint ID
sudo hardener rollback abc123                # Restore to that checkpoint
```

**One rollback undoes one plugin, not one apply.** `apply --all` records a
separate `<plugin>-pre-apply` checkpoint for each plugin it runs, so a single
whole-system apply leaves eight of them, the ninth plugin recording none
because `updates` changes nothing, and `rollback` takes exactly one id.
Reverting a full harden therefore means eight invocations, newest first, with
the ids read off `checkpoint list`; rolling back only the newest leaves the
other seven plugins hardened. This is deliberate rather than an oversight. The
blast radius of an undo is one plugin, and a single command that reverted all
eight would have to choose what to do when one of them failed partway, where
refusing to continue leaves a machine neither hardened nor at its starting
state.

A checkpoint that records a protected system path (account databases, `/etc/ssh`,
`/etc/sudoers` and similar; see `UNDELETABLE_ROLLBACK_PATHS` in the source) as
absent is never trusted to mean the file should be deleted. If that path is
present on the host, rollback refuses to remove it, reports it as skipped, and
marks the run unsuccessful, leaving the file untouched; every other file in the
checkpoint still restores normally. A path that really is still absent restores
as a silent no-op, so a host that genuinely lacks an optional file is
unaffected.

**Restored files are reloaded.** Writing the bytes back is only half of a
rollback: until the services that read them re-read them, the machine keeps
running the configuration you just undid. Once the files are restored, every
plugin that owns one of the restored paths is asked to re-read it, and each
reload is listed in the output with what it did. Six plugins have something to
reload: `sshd` is restarted, kernel parameters go through `sysctl --system`,
the firewall backend re-reads its own configuration, audit rules go through
`augenrules --load`, systemd gets a `daemon-reload`, and the MAC policy is put
back with `setenforce` or `systemctl reload apparmor`. `pam` and `permissions`
reload nothing, because their changes take effect the moment the file is
written. A plugin with nothing to reload produces no line rather than an
empty one.

The firewall backend's own reload is the least uniform of the six.
`firewall-cmd --reload` and `ufw reload` are exactly what they say. nftables
first runs `nft destroy table inet linux_hardener` to remove the table the
apply installed, then `nft -f` loads whichever file `nftables.service` actually
reads on this host, probed rather than assumed; see
[`[firewall]` on nftables](configuration.md#firewall-on-nftables). Where the
probed file is confirmed absent and the unit carries no `ConditionPathExists`
guarding it, nftables runs `systemctl disable nftables`, so
a `Type=oneshot` unit left with nothing to load is not left to fail at every
boot after.

**Exit codes:** `0` = every file restored and every reload succeeded; `1` = the
rollback did not fully succeed, which now covers two distinct cases the message
tells apart. Either some files were not restored, or the files were restored
and a service refused to reload, in which case that service is still running
the previous configuration and needs attention even though the disk is correct.
A reload the host genuinely cannot perform is not counted as a failure: a
kernel audit configuration locked with `-e 2` is reported as restored but not
loaded until the next reboot, and exits `0`. nftables has its own version of
this. Where the first apply created the boot file, as on a stock openSUSE, the
restore leaves the file absent and the reload is skipped. The table the apply
installed is still removed from the running kernel.

---

## checkpoint

Manage checkpoint snapshots.

### checkpoint list

List stored checkpoints newest first, with their IDs, names, host, and
timestamps. Capped at `--limit` rows by default; a dimmed footer discloses the
total when the list is capped.

**Only the current target's checkpoints are listed.** The rows are filtered to
the host key of the executor this invocation is using, so a plain run lists the
local host and `hardener --ssh user@server checkpoint list` lists that server's.
Checkpoints belonging to other hosts are never shown, which matches the rollback
rule that refuses to restore one host's state onto another. A target that names
no user is filtered on the key ssh resolves it to *and* on the older key an
earlier release fabricated for it, so nothing already recorded drops out of the
list; see the checkpoint host key under [batch](#batch). The JSON field is
`host_key`, which `history list` spells `host_identifier` for the same concept:
see [history list](#history-list) for why both names are kept.

```
hardener checkpoint list [FLAGS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `-l`, `--limit <N>` | Maximum number of checkpoints to show | `20` |
| `--all` | Show every checkpoint, ignoring the limit | off |

### checkpoint create

Create a named checkpoint. Requires root or passwordless sudo on the target
session. A run refused for want of it files a failure entry naming the session
in the audit log of the account that ran it.

```
sudo hardener checkpoint create <NAME>
```

| Argument | Description |
|----------|-------------|
| `NAME` | Human-readable name for the checkpoint |

This captures a **fixed list of configuration paths**, not the whole system:
`/etc/ssh/sshd_config`, `/etc/sysctl.conf`, `/etc/sysctl.d`, `/etc/pam.d`,
`/etc/security`, `/etc/audit/auditd.conf` and `/etc/audit/rules.d`
(`collect_config_paths` in `commands/checkpoint.rs`). A plugin's own pre-apply
checkpoint captures what that plugin is about to touch, which is not the same
set, so a manual checkpoint is a companion to an apply rather than a substitute
for the one `apply` takes.

### checkpoint delete

Delete a checkpoint by its ID.

```
hardener checkpoint delete <CHECKPOINT_ID>
```

**Not host-scoped, and it refuses `--ssh`.** The id is unique across every host
in the database, so it names one row on its own. This is deliberately unlike
`list`, which is scoped: an id copied out of `hardener --ssh web-01 checkpoint
list` is deleted by a plain `hardener checkpoint delete <id>`, which is also the
only way to clear the rows of a host that no longer answers.

A successful delete names the row it removed on stdout, as `checkpoint create`
names the one it made, so `--format json` yields `{"deleted": true,
"checkpoint_id": "..."}` rather than an empty stream. An id matching no
checkpoint is an error, exit 1: nothing was removed, so there is nothing to
report as removed.

### checkpoint show

Display full details of a specific checkpoint.

```
hardener checkpoint show <CHECKPOINT_ID>
```

**Not host-scoped, and it refuses `--ssh`, on the same rule as `checkpoint
delete`.**

### checkpoint repair

Report file rows that no checkpoint owns, and remove them on request.

```
hardener checkpoint repair [--execute]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--execute` | Remove the rows instead of only reporting them | off, report only |

A checkpoint is stored across two tables: one metadata row, and one file row per
captured file tagged with that checkpoint's id. A file row whose checkpoint is
gone can never be listed, restored or deleted, because `checkpoint delete`
refuses an id that matches no metadata row and is the only other statement that
removes from that table.

**A clean answer is the expected one.** The schema declares the foreign key and
the database is opened with enforcement on, so nothing acting through this tool
can strand a row. What this repairs is a database edited by something else:
`sqlite3` defaults that enforcement off, so deleting a checkpoint row by hand
leaves its file rows behind.

Reporting is the default because the run deletes from the state database,
matching `batch`, where a destructive run is asked for explicitly. Under
`--format json` the two runs are distinguishable by `executed` rather than by a
count that happens to be zero:

```
{"executed":false,"orphaned_checkpoints":1,"orphaned_rows":2,"removed_rows":null}
{"executed":true,"orphaned_checkpoints":1,"orphaned_rows":2,"removed_rows":2}
```

**Not host-scoped, and it refuses `--ssh`**: it mends this host's own checkpoint
database, which holds the rows of every host it has ever reached.

---

## audit

Inspect the audit log.

### audit verify

Walk the audit log's hash chain and say whether it still holds.

```
hardener audit verify [--path <FILE>]
```

| Flag | Description |
|------|-------------|
| `--path <FILE>` | Verify this log file. Without it the command reads your own log: `/var/log/linux-hardener/audit.log` as root, `$XDG_DATA_HOME/linux-hardener/audit.log` otherwise |

Root's log sits in a directory only root can read, so verifying the host's
trail needs `sudo`.

The command prints how many entries verified. When the chain is broken it
names the first line that fails and why, and exits with status 1, so a script
can act on it. The three reasons it can give:

- the entry's hash does not follow from the entry before it, which means the
  entry was edited or reordered, or an earlier entry was removed
- a failure entry carries a detail other than `error`, which its hash does not
  cover and no writer in this tool produces
- the line is not an audit entry at all

A missing log is an error that names the path, and the command does not create
one.

**It cannot detect entries removed from the end of the log.** The chain starts
at a fixed first value and has no expected length and no anchor outside the
file, so a shortened log verifies like a whole one. The printed entry count is
the only hint: compare it with a count you recorded earlier. Both the text and
the JSON output say this on every run, a passing one included.

**It cannot detect an edit to the fraction of a second in an entry written by
1.10.0 or earlier.** Those releases hashed each timestamp as whole seconds.
Entries written since hash the full timestamp, and the command accepts both
forms so that an existing log keeps verifying. The output does not say which
form an entry used.

With `--format json` the output has `path`, `intact`, `entries_verified`,
`first_break` (`null`, or an object with `line` and `reason`) and
`detects_removal_from_end`, which is always `false`.

**Not host-scoped, and it refuses `--ssh`**: it reads a log file on this host.
A remote host keeps its own trail, and verifying that one is run on that host.

---

## plugins

List all available security plugins with their descriptions.

```
hardener plugins
```

No flags. Displays the 9 built-in plugins with their IDs, names, versions, and descriptions.

---

## exception

Accept a single finding as a documented deviation, without hand-editing
`config.toml`. Writes or removes one `[<section>.exceptions.<key>]` table; every
other line of the file is left exactly as it was.

**Not host-scoped, and it refuses `--ssh`**: it edits this host's own
configuration file, which is the file this host's apply reads. An exception for
a remote host is written on that host.

### exception add

```
hardener exception add <PLUGIN_ID> <KEY> --reason <REASON> [OPTIONS]
```

| Argument | Description |
|----------|-------------|
| `PLUGIN_ID` | Plugin the finding came from, as `hardener plugins` lists it |
| `KEY` | Exception key, as `hardener scan` prints beside the finding |

| Flag | Description | Default |
|------|-------------|---------|
| `--reason <TEXT>` | Why this deviation is accepted. Required: an undocumented deviation is what an exception exists to prevent | |
| `--approved-by <NAME>` | Who approved it | none |
| `--ticket <REF>` | Approval ticket or issue reference | none |
| `--expires <DATE>` | Date the exception stops applying (ISO 8601, e.g. `2027-01-31`) | none |

The value pinned into the exception is not typed on the command line: it is
read from the current scan of `PLUGIN_ID`, from the finding whose exception key
matches `KEY`. A key the scan did not produce is refused by name, which is also
the input validation for a caller reaching this over IPC rather than a
terminal, so a crafted key can never match a live finding.

Worked example, a host with no SELinux or AppArmor installed:

```
$ hardener scan --plugin mac-hardening
  • [MED ] No MAC System Found
    No MAC system detected on this system
    accept as a documented deviation: [mac.exceptions."mac-present"]

$ hardener exception add mac-hardening mac-present --reason "no MAC system on this image"
Accepted 'mac-present' in [mac.exceptions] at value 'None'. Written to /etc/linux-hardener/config.toml.

$ hardener scan --plugin mac-hardening
  • [POLICY EXCEPTION] No MAC System Found
```

Under `--format json`, `add` prints the written row rather than a sentence.
Fields are in alphabetical order.

```json
{"approved_by":null,"expires":null,"key":"mac-present","path":"/etc/linux-hardener/config.toml","reason":"no MAC system on this image","section":"mac","ticket":null,"value":"None"}
```

### exception remove

```
hardener exception remove <PLUGIN_ID> <KEY>
```

| Argument | Description |
|----------|-------------|
| `PLUGIN_ID` | Plugin the finding came from |
| `KEY` | Exception key |

Removes `[<section>.exceptions.<key>]`, and the tables above it when they are
left empty, so that `add` followed by `remove` is a round trip rather than a
file gaining an empty table each time it is used. Removing a key that is not
there is an error, exit 1: a typo against a hand-edited file would otherwise
report success and change nothing.

No `exception list`: `hardener scan` already prints the exact table beside
every keyed finding, and the config file itself is readable, so a read verb
would be a third code path restating both.

---

## scope

Declare a compliance control not applicable to this system, so it leaves the
score's denominator instead of counting against it. Writes or removes one
`[compliance.not_applicable.<framework>."<control>"]` table, leaving every
other line of `config.toml` as it was, and writes an audit entry.

An `exception` documents a deviation the engine found. A `scope` exclusion
covers a control the engine cannot assess at all, such as an ISO 27001 Annex A
control about premises on a host with no premises. **The two are not
interchangeable: an exclusion can never mute a failing control.** See
[`[compliance]`](configuration.md#compliance) for why, and for when an
exclusion stops applying.

**It refuses `--ssh`**, like `exception`, because it edits this host's own
configuration file. Unlike `exception`, that file is also the policy the
controller evaluates the whole fleet against, so an exclusion written here
reaches every host a `batch` verb touches. Use `--host` to narrow it.

### scope exclude

```
hardener scope exclude <FRAMEWORK> <CONTROL> --reason <REASON> [OPTIONS]
```

| Argument | Description |
|----------|-------------|
| `FRAMEWORK` | Framework the control belongs to, as `report --framework` names it |
| `CONTROL` | Control id, as the compliance report prints it |

| Flag | Description | Default |
|------|-------------|---------|
| `--reason <TEXT>` | Why the control does not apply. Required: an exclusion raises the score by leaving its denominator, and an unexplained one raises it for no stated cause | |
| `--approved-by <NAME>` | Who approved it | none |
| `--ticket <REF>` | Approval ticket or issue reference | none |
| `--review-by <DATE>` | Date the exclusion must be reviewed again (ISO 8601) | twelve months; see [the interval](configuration.md#the-interval-comes-from-the-framework-owner) |
| `--host <HOST>` | A host the exclusion covers, repeatable. Matched against a saved profile's name, hostname, `user@host:port` target, or that target with the port dropped (`user@host`), case-insensitively | every host |

`approved_date` is always written, and is not a flag. Without it the config
layer treats the exclusion as having no usable date and refuses to apply it, so
an omitted date would write a declaration that silently never took effect.

An empty reason and an unknown framework id are both refused, and both refusals
are written to the audit log. A log that recorded only successes could not show
an operator attempting to exclude something they should not have.

A control id belonging to no catalogue is refused the same way, for the reason
`exception add` refuses a key the scan did not produce: it is also the input
validation for a caller reaching this over IPC rather than a terminal. Written
instead, the typo would be inert twice over, changing no report while leaving
both the configuration and the audit log stating that a control had been
excluded. Notation differs between catalogues, so the refusal names the
framework and points at `hardener report --framework <id>`, which prints every
control with the id to give here. ISO/IEC 27001 is the trap: this catalogue
holds the bare clause numbers, so `7.1` is the control and `A.7.1`, the Annex A
notation, is refused. Only CIS and ISO/IEC 27001 can be checked at all. The
other eight frameworks derive their catalogue from live plugin coverage at
report time, so no catalogue exists at the moment of the write, and an exclusion
for one of them cannot take effect whatever it names, which the warning above
already says.

### scope include

```
hardener scope include <FRAMEWORK> <CONTROL>
```

Removes the declaration and returns the control to the score. It appends a
second audit entry rather than erasing the first: the log is append-only and
hash-chained, so an exclusion's history is the sequence, not the current state.

---

## report

Generate compliance reports against security frameworks.

```
hardener report [FLAGS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `-s`, `--scenario <SCENARIO>` | Use case preset: `server`, `workstation`, `government`, `healthcare`, `financial`, `gdpr`, `all`. **`all` is all ten frameworks.** | `server` |
| `--framework <FRAMEWORK>` | Specific framework: `cis`, `stig`, `nist`, `pcidss`, `hipaa`, `gdpr`, `iso27001`, `soc2`, `800-171`, `fedramp` | |
| `--profile <PROFILE>` | Compliance ID profile: `generic`, `rhel10` | auto-detect |
| `--report-format <FORMAT>` | Report format: `text` (or `txt`), `json`, `csv`, `html`, `pdf`. This is the only flag that reaches the CSV, HTML and PDF formatters, none of which the global `--format` renders | `text`, or `json` under `--format json` |
| `-o`, `--output <FILE>` | Write to file instead of stdout | stdout |
| `-i`, `--interactive` | Launch interactive wizard to pick scenario/framework. It prompts for `--scenario`, `--framework`, `--report-format` and `--output`, so those four are ignored beside it; `--profile` is honoured | off |

`--scenario` and `--framework` are mutually exclusive. Use `--scenario` for a preset that selects relevant frameworks for your environment, or `--framework` to target a single standard. With neither flag the report falls back to the `server` scenario (CIS plus STIG) and says so on stderr.

`--report-format` selects how the report is rendered. When it is absent, the
global `-f`, `--format` decides, so `report --format json` prints a JSON report
(#160). A value the
formatter does not know is refused rather than silently rendered as text. Two
notes on file handling: `--output` gains the format's extension when the path
you give has none (`report.json` from `--output report --report-format json`),
and a path whose extension **contradicts** `--report-format` is refused rather
than filled with the other document. With neither flag the report is text, so
`report --output report.json` used to write a human text report into a file
named `.json` and exit 0. Only an extension naming one of the five formats this
command renders (`.txt`, `.json`, `.csv`, `.htm`, `.html`, `.pdf`) counts as a
contradiction: a path is compared against the same closed list `history export`
uses, so a name that merely contains dots, such as `report.2026.08.03`, asks for
no document and is written as given. An extension naming something this command
does not render is written as given too, and nothing converts or compresses it:
`--output archive.tar.gz` under the default `text` puts a plain text report in a
file called `.tar.gz`. The list is closed on purpose, because
`Path::extension()` cannot tell a format from a date. `pdf` always writes a file, so without
`--output` it saves
`compliance-report-<timestamp>.pdf` in the working directory instead of printing
to stdout.

In the `text`, `html` and `pdf` formats each finding line carries the same state
label that `scan` prints, such as `[saved config]`, and no label where the
finding does not say which state it read. In the PDF a long line puts the label
on the line below. `json` has it as `finding_state_source`.

The `csv` format has one row per control. `Finding Count` is its live findings,
and the last column, `Excepted Count`, is the ones a policy exception covers.

`--profile` selects which benchmark's control identifiers the report renders.
It auto-detects from the scanned system's `/etc/os-release` (read through the
scan executor, so a `--ssh` target resolves from its own os-release):
RHEL-family major 10 (RHEL/Rocky/Alma 10) selects `rhel10`: DISA RHEL 10
STIG V1R1 and CIS RHEL 10 Benchmark v1.0.1 identifiers; everything else uses
the `generic` baseline (RHEL 8 STIG identifiers, distribution-independent CIS
numbering). Canonical controls without a sourced counterpart in the selected
benchmark are omitted from the profiled report rather than guessed.

**Examples:**

```bash
hardener report --scenario server            # All frameworks relevant to servers
hardener report --framework cis              # CIS Benchmark report only
hardener report --framework stig --profile rhel10   # Force RHEL 10 STIG V1R1 IDs
hardener report --interactive                # Step-by-step wizard
hardener report --scenario all --output report.json --report-format json
```

---

## batch

Scan, assess, apply, or roll back hardening across multiple hosts concurrently.
All four subcommands share the same host-selection flags and accept the global
`--format text|json` flag. **There is no `--report-format` on `batch report`**,
so a fleet compliance report is text or JSON: the CSV, HTML and PDF formatters
are reachable only per host, through `hardener report --report-format`.
`apply` and `rollback` are **dry-run by default**; pass `--execute` to mutate
the remote hosts.

`batch scan`, `batch report` and `batch apply` honour the global `-C`,
`--config` flag, and without it they load the controller's own system and user
configuration, as a local `hardener scan` does. On the failure path they split
by whether the run writes:

- `batch apply --execute` **refuses**, exit `2`, when a `--config` path was
  named and will not load. It refuses before opening the first connection, so
  no host is touched. Falling back here would harden every host in the run from
  the compiled-in defaults, which enable every plugin and carry no directives
  and no exceptions, so the fleet would be written to against a policy nobody
  selected while the run still exited `0`.
- `batch scan`, `batch report` and `batch apply` without `--execute` keep the
  fallback: a config that will not load leaves the run on the compiled-in
  defaults with a warning on stderr. These verbs only read the hosts, so the
  worst outcome is a report against the wrong baseline, and the warning says so.

`batch rollback` reads no `config.toml` at all: it restores checkpoints and has
no directive, exception or plugin list to consult, so `--config` has no effect
on it.

> **Remote hosts are evaluated against the controller's configuration, not
> their own.** Directive overrides, policy exceptions and the plugin lists all
> come from the machine running `batch`, never from a file on the target. The
> policy belongs where the operator maintains it: a target supplying its own
> config could otherwise relax the very audit being run against it. This
> matches single-host `--ssh`, which has always evaluated a remote host against
> the local config file.

Host selection (common to all four subcommands):

| Flag | Description |
|------|-------------|
| `--all` | Target every host in the inventory (`~/.config/linux-hardener/hosts.toml`) |
| `--host <NAMES>` | Comma-separated inventory host names (repeatable) |
| `--ssh <user@host[:port]>` | Ad-hoc host not in the inventory (repeatable). Without a `:port` it takes the global `--port`, which defaults to 22 |

`--all` and `--host` are mutually exclusive.

An `--ssh` target that names a host already selected is dropped, and the
inventory entry wins. Two targets are the same host when their canonical
`user@host:port` matches, so `--ssh admin@web-01` and `--ssh admin@web-01:2222`
are two targets and both are scanned, as are `--ssh root@web-01` and `--ssh
admin@web-01`. An inventory entry's name is a nickname rather than an address,
so an `--ssh` target is compared against the inventory host's connection
details and not against what it is called. Hostnames are compared as written
and never resolved: `web-01`, `web-01.local` and the address behind them are
three targets.

This applies to `--ssh` targets alone. `--all` and `--host` are taken as given,
so two inventory entries pointing at one machine, or `--host web-01,web-01`,
still produce two hosts. Under `--execute` such a selection is then refused by
the checkpoint host-key check below, which names both inventory entries.

The history key is a *different* identity: an inventory host files its history
under its nickname and an ad-hoc target under `user@host:port`. Reaching one
machine both ways in separate runs therefore records two series for it, which
de-duplication cannot help with because only one form is present in each run.

The **checkpoint** host key is a third identity: `ssh://user@host:port`, where
`user` is the account ssh itself would use. A target that names no user is
**resolved**, through `ssh -G`, which applies your `~/.ssh/config` without
opening a connection. So `--ssh web-01` and `--ssh admin@web-01` are one
checkpoint host key whenever your configuration puts `web-01` on `admin`, and
`hardener --ssh admin@web-01 rollback <id>` reaches a checkpoint that
`hardener --ssh web-01 apply` wrote. Only if ssh cannot be run at all does the
key fall back to the literal `root` an earlier release always used.

> **Checkpoints written by an earlier release are still found.** A bare target
> used to be filed under `ssh://root@host:port` whether or not that was the
> account it reached. Lookups accept that older key alongside the resolved one,
> so no existing checkpoint became invisible or stopped being offered as a
> rollback point; new captures never write it. The two cannot be merged into
> one: `ssh://root@web-01:22` cannot say whether the operator wrote
> `root@web-01` or wrote `web-01` and had the `root` invented for them, so any
> rewrite would corrupt whichever it guessed wrong.

Two selections can still land on one checkpoint host key, and a fleet run that
writes **refuses** such a selection, exit `2`, before it connects to anything:

- two inventory entries pointing at one endpoint, or `--host web-01,web-01`;
- a bare `--ssh web-01` alongside an explicit target naming the account ssh
  resolves it to.

Their pre-apply checkpoints would land under one `(host key, name)` pair, the
newest would win, and a later rollback could restore state the other selection
had already hardened while reporting success. The refusal names both hosts, by
inventory name and canonical target, and says what to change. `batch scan` and
`batch report` take no checkpoints and are not affected, nor is a dry run.

> **The refusal covers one invocation, not the underlying collision.** The
> newest checkpoint per key wins across the whole database rather than within a
> run, so reaching one machine under both forms in *separate* runs files both
> under the same key with nothing to refuse them, and a later rollback of either
> can restore the state the other left behind. The single-host `apply` and
> `rollback` verbs do not pass through this check at all. Where two selections
> genuinely name one account on one machine, no key format can tell them apart:
> **reach a given machine once per run.**

### batch scan

Scan selected hosts concurrently and print one clearly-headed section per
host (name, target, status and severity breakdown) followed by a fleet
summary. Headers and statuses are lightly coloured on a terminal; colour
disappears automatically when output is piped or `NO_COLOR` is set.

```
hardener batch scan (--all | --host a,b | --ssh user@host) [FLAGS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--concurrency <N>` | Maximum hosts scanned in parallel | `8` |
| `--output <FILE>` | Write report to a file instead of stdout | stdout |

Tiered exit codes: `0` = no findings; `1` = findings present; `2` = one or more host errors.
`2` also covers the refusals made before any connection: no hosts selected, an
unknown `--host` name, a host inventory that will not load, and an `--output`
path whose extension contradicts `--format`.
Since `1` is returned even on a successful scan whenever findings exist, a
following `&&` in a shell chain will short-circuit; use `;` instead, or
inspect the `--output` file.

**Examples:**

```bash
hardener batch scan --all                               # Scan every inventory host
hardener batch scan --host web-01,db-02                # Scan two named hosts
hardener batch scan --ssh ops@10.0.0.5 --ssh ops@10.0.0.6  # Ad-hoc hosts
hardener --format json batch scan --all --output fleet.json
```

**Example output** (all four batch verbs share this per-host section shape):

```
==== web-01  admin@web-01.local:22 =====================================
  status:    ok
  findings:  38 total (7 crit, 13 high, 16 med, 2 low)
  unchecked: 3 check(s) require root; run with sudo for a full scan

==== db-02  admin@db-02.local:22 =======================================
  status:    FAILED
  error:     connection refused

---
2 host(s): 1 scanned, 1 failed; findings: 7 crit, 13 high, 16 med, 2 low (38 total)
```

### batch report

Assess selected hosts against a compliance framework and print one section per
host (header names the host, target and resolved compliance profile; one line
per framework with score and pass/fail/manual/NA control counts) plus a fleet
rollup of failing controls per framework.

```
hardener batch report (--all | --host a,b | --ssh user@host) [FLAGS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--framework <FRAMEWORK>` | Single framework: `cis`, `stig`, `nist`, `pcidss`, `hipaa`, `gdpr`, `iso27001`, `soc2`, `800-171`, `fedramp` | |
| `--scenario <SCENARIO>` | Preset: `server`, `workstation`, `government`, `healthcare`, `financial`, `gdpr`, `all` | `server` |
| `--profile <PROFILE>` | Compliance ID profile: `generic`, `rhel10` | per-host auto-detect |
| `--concurrency <N>` | Maximum hosts assessed in parallel | `8` |
| `--output <FILE>` | Write report to a file instead of stdout | stdout |

`--framework` and `--scenario` are mutually exclusive.

Profiles resolve **per host** from each host's `/etc/os-release` (read over the
existing SSH session): a RHEL-10-family host is assessed against DISA RHEL 10
STIG V1R1 / CIS RHEL 10 v1.0.1 identifiers while the rest of the fleet keeps
the generic baseline, in the same run. JSON rows carry each host's resolved
`profile`. An explicit `--profile` forces one profile fleet-wide.

Tiered exit codes: `0` = all controls passing; `1` = any failing control; `2` = any host error.
`2` also covers the refusals made before any connection: no hosts selected, an
unknown `--host` name, a host inventory that will not load, an unknown scenario
or framework, a `--profile` it cannot read, and an `--output` path whose
extension contradicts `--format`.

**Examples:**

```bash
hardener batch report --all --framework cis
hardener batch report --host web-01,db-02 --scenario server
hardener --format json batch report --all --output posture.json
```

### batch apply

Apply hardening to selected hosts concurrently. **Dry-run unless `--execute` is given.**
Each host undergoes a privilege probe (`root` or `sudo -n true`) before any writes;
unprivileged hosts are isolated with a `Failed` result while the rest proceed.
Host-keyed checkpoints are created automatically on execute. A plugin whose
checkpoint cannot be saved changes nothing and counts as failed, and the report
gives its reason. When no selected plugin finishes, the host itself is `Failed`.

```
hardener batch apply (--all | --host a,b | --ssh user@host) [FLAGS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--plugin <NAMES>` | Comma-separated plugins to apply (repeatable) | all plugins |
| `--execute` | Actually apply changes (without this, dry-run only) | dry-run |
| `--concurrency <N>` | Maximum hosts applied in parallel | `8` |
| `--output <FILE>` | Write report to a file instead of stdout | stdout |

Tiered exit codes: `0` = clean; `1` = apply or validation failure; `2` = connect, privilege, or usage error,
or a fresh SSH login that fails after the apply. Every host whose selection includes
`ssh` or `firewall` gets the fresh login check `apply --ssh` makes, and the text
report adds a `login` line to that host's section.
The usage errors refused before any connection are: no hosts selected, an
unknown `--host` name, a `--config` that will not load under `--execute`, a
selection whose hosts share one checkpoint host key, and an `--output` path whose
extension contradicts `--format`. All five are judged before anything is
contacted, so a refused run costs no fleet work. A fleet report is text or JSON
only, so a path naming CSV, HTML or PDF contradicts it whichever way `--format`
is set.

**Examples:**

```bash
hardener batch apply --all                              # Dry-run all hosts
hardener batch apply --all --execute                   # Apply to all hosts
hardener batch apply --host web-01 --plugin ssh --execute
```

### batch rollback

Roll back selected hosts to their latest per-plugin checkpoint concurrently.
**Dry-run preview unless `--execute` is given.**

```
hardener batch rollback (--all | --host a,b | --ssh user@host) [FLAGS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--plugin <NAMES>` | Comma-separated plugins to roll back (repeatable) | all plugins |
| `--execute` | Actually restore (without this, dry-run preview only) | dry-run |
| `--concurrency <N>` | Maximum hosts rolled back in parallel | `8` |
| `--output <FILE>` | Write report to a file instead of stdout | stdout |

Selection is by checkpoint **name**: for each selected plugin it takes the
newest checkpoint on that host called `<plugin-id>-pre-apply`, which is the name
`apply` captures under. A host with no such checkpoint is reported as having
nothing to do rather than as a failure. Name and recency are not the same thing
as the checkpoint a particular apply took, so this restores the last apply of
each plugin on each host, not a nominated run.

Tiered exit codes: `0` = every host restored or previewed cleanly, including
hosts with nothing to roll back; `1` = at least one checkpoint failed to
restore, or restored cleanly but whose plugin failed to reload; `2` = at
least one host-level error, which covers a failed connection, a host without
root or passwordless sudo, a checkpoint store that could not be read, and a
rollback task that did not finish. `2` also covers the refusals that happen
before any connection: an `--output` path whose extension contradicts `--format`,
which is judged first of all, no hosts selected, an unknown `--host` name, and a
selection whose hosts would file their checkpoints under one host key. The last
of those is judged only under `--execute`, as it is for `batch apply`; a dry-run
preview takes no checkpoints and so cannot collide. There is no `--config`
refusal here, because `batch rollback` reads no `config.toml`.

**What a rollback left diverged is reported per host, in full.** Where a
plugin's probe finds the running system still disagreeing with the
configuration the rollback restored, or cannot answer at all, the host's block
carries one line per row beneath its result line: the subject, the plugin that
took the reading, and the sentence. `diverged` is a measurement and
`unverifiable` is a probe that could not answer, and they are labelled apart
because they ask for different things next. The result line keeps the counts,
so the short form is still there for anyone reading twenty hosts at once.

Each row also carries whether it is the designed consequence of the plugin's
own apply (`divergence_expected`, #152): a row a rollback is expected to leave
behind, such as a service `apply` stopped staying stopped until it is started
by hand, versus one nothing in the design explains. Fleet rows nothing in the
design produces print first within each host's block, routine ones after;
unlike the single-host CLI and the desktop rollback modal, this surface adds
no "Expected, by design:" heading and no new counts, only the reorder, so a
script already parsing `--format json`'s `divergences` array is unaffected.
Expected is not a lesser severity: a row can be marked and still be `diverged`,
and nothing here is hidden or dropped either way.

None of this touches the exit code. A divergence is something to look at, not
something that went wrong, and the tiered codes above read only the failures.
Hosts with nothing to report print no such lines. `--format json` carries the
same rows under `divergences`; a payload from a release older than this field
parses with none, which is not the same as a host having none.

**Examples:**

```bash
hardener batch rollback --all                           # Preview rollback for all hosts
hardener batch rollback --all --execute                # Restore all hosts
hardener batch rollback --host db-02 --plugin kernel --execute
```

---

## daemon

Manage the scheduled scanning daemon.

### daemon start

Start the daemon process. Blocks until shutdown (Ctrl+C or signal). The daemon
reads the `schedule` key of `[scheduler]` in UTC, so the default
`0 0 2 * * *` scans at 02:00 UTC. It refuses to start unless `[scheduler]` sets
`enabled = true`; `daemon run-once` runs without it.

```
sudo hardener daemon start
```

### daemon run-once

Run a single scan immediately, then exit. Does not start the daemon loop.

```
sudo hardener daemon run-once
```

### daemon status

Show daemon status and recent scan history.

```
hardener daemon status [FLAGS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `-l`, `--limit <N>` | Number of recent scan sessions to display | `10` |

---

## systemd

Generate, install, and manage systemd unit files for scheduled scanning.

The timer runs on the system's local time, as systemd reads an `OnCalendar`
expression unless the expression names a time zone, while the daemon reads its
`schedule` key in UTC. The same hour names two different moments unless the
system's time zone is UTC.

All four verbs honour the global `-f`, `--format`. Under `--format json` each
prints one envelope on stdout instead of its human text: `generate` carries the
two units as `service` and `timer` objects, or the paths it wrote as
`generated`; `install` carries `installed` and `timer_enabled`; `uninstall`
carries `removed`, which is empty when there was nothing to remove, and
`timer_disabled`, which reports what `systemctl disable --now` returned. Expect
that to be `false` on a host where the timer was never enabled, since
`systemctl` fails for a unit that does not exist; it is worth reading only
alongside a non-empty `removed`, where it means the units are gone and the timer
may still be running. And `status`
carries `user_mode`, `exit_code`, `stdout` and `stderr`. `status` reports the
exit code rather than discarding it, because an inactive timer and a unit that
does not exist both make `systemctl` return non-zero and nothing else
distinguishes them without reading prose.

### systemd generate

Generate timer and service unit files. Prints to stdout by default.

```
hardener systemd generate [FLAGS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `-o`, `--output <DIR>` | Write files to a directory instead of stdout | stdout |
| `--binary <PATH>` | Path to the hardener binary | auto-detected |
| `-s`, `--schedule <EXPR>` | systemd calendar expression, read in local time unless it names a time zone (e.g. `daily`, `*-*-* 02:00:00`) | `daily` |

**The global `-C`, `--config` is written into the unit, not just used to
generate it.** Given `-C`, the service runs
`hardener --config <path> daemon run-once`; without it, plain
`hardener daemon run-once`, which resolves the config at each run through the
normal search order. Two consequences, both of the embedded path rather than of
the flag:

- **The path is embedded verbatim, and it reaches the scheduled run intact.**
  It is written as a quoted `ExecStart` word with any `%` escaped, so a path
  holding a space or a percent sign is delivered to the process as you typed it
  rather than being re-split or specifier-expanded by systemd. What is *not*
  done for you is resolving it: a relative `-C` produces a relative argument,
  which systemd resolves against the service's working directory (`/` for a
  system unit) rather than yours. Give `-C` an absolute path here.
- **The unit is pinned to that file for as long as it is installed.** A named
  path that is later moved, renamed or deleted does not fall back to the search
  order: the scheduled run exits non-zero every time, because the unit runs
  `daemon run-once`, and a `--config` that will not load is fatal for that verb.
  (It is not fatal everywhere; see the [global flags](#global-flags) for the
  three `batch` verbs that keep the fallback.) Regenerate or reinstall after
  moving the file.

The scheduled run takes its scan policy from that file as well: directives,
exceptions and which plugins are enabled, merged over the system and user files
the way `scan -C` merges them.

### systemd install

Install unit files to systemd. Requires root for system-level install.

```
sudo hardener systemd install [FLAGS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--user` | Install as user service instead of system service | system |
| `-s`, `--schedule <EXPR>` | systemd calendar expression, read in local time unless it names a time zone | `daily` |

**System vs user install:** System install (`sudo`, no `--user`) runs the scheduled scan as root, so root-only checks are read. User install (`--user`, no sudo) runs it under your user account and scans what that account can read. Neither applies changes: both units run `daemon run-once`, which only scans.

`install` embeds the global `-C` on exactly the terms described under
[systemd generate](#systemd-generate). The units themselves are not identical,
because `generate` has no `--user` flag and always prints the system unit: under
`--user` the sandbox collapses to `NoNewPrivileges=true` alone and `WantedBy`
becomes `default.target`. That difference reaches the `-C` advice in one place.
A user unit's working directory is your home directory, not `/`, so a relative
`-C` resolves somewhere else again. Absolute either way.

The system unit can write only under `/var/lib/linux-hardener`
(`ProtectSystem=strict`, `ProtectHome=read-only`). Keep `[scheduler.storage]`
`database_path` and `json_output_dir` inside it, or every scheduled run fails.

### systemd uninstall

Remove unit files from systemd.

```
sudo hardener systemd uninstall [FLAGS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--user` | Remove user service instead of system service | system |

### systemd status

Show the current state of the systemd timer and service.

```
hardener systemd status [FLAGS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--user` | Show user service status instead of system service | system |

---

## history

View and export past scan sessions.

### history list

List recent scan sessions.

**The JSON key here is `host_identifier`; `checkpoint list` calls the same thing
`host_key`.** One concept under two released names. Both values come from one
helper, `host_key_for` in `hardener-common`, but the two commands read different
databases (`scheduler.db` here, `checkpoints.db` there), so neither field was
ever renamed to match the other and renaming one now would break whichever
consumers read it. A parser accepts the name emitted by the command it runs.

The values agree for a remote target, `ssh://user@host:port` in both. They
differ for the **local** host: `checkpoint list` records the literal `local`,
`history list` records what `/etc/hostname` says. That is deliberate. The
scheduler daemon and the CLI both write this table, so their local-host rule had
to be shared, and the daemon has no executor to ask; checkpoints live in a table
nothing else writes and never needed it. The three identities a fleet run keeps
apart are described under [batch](#batch).

```
hardener history list [FLAGS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `-l`, `--limit <N>` | Maximum number of sessions to show | `20` |
| `--host <HOST>` | Filter by host identifier | all hosts |
| `--status <STATUS>` | Filter by status: `running`, `completed`, `failed` | all |

### history show

Display full details of a specific scan session.

```
hardener history show <SESSION_ID>
```

| Argument | Description |
|----------|-------------|
| `SESSION_ID` | UUID of the session (from `history list`) |

### history trends

Show a per-host security timeline (per-severity counts and direction), oldest
scan first. Useful for spotting long-term improvement or drift.

```
hardener history trends --host <KEY> [FLAGS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--host <KEY>` | Host identifier: inventory name or `user@host:port` for ad-hoc | (required) |
| `-l`, `--limit <N>` | Maximum number of scans to include | `20` |

**Example:**

```bash
hardener history trends --host web-01
hardener history trends --host ops@10.0.0.5:22 --limit 10
```

### history regressions

Compare each host's two newest completed scans. Reports any host whose latest
scan is worse than the previous one. Exits `1` when any regression is found,
`0` when all hosts are stable or improving, suitable as a CI gate.

```
hardener history regressions [FLAGS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--host <KEY>` | Limit check to a single host (default: every host in history) | all hosts |

**Examples:**

```bash
hardener history regressions                            # Check all hosts (CI gate)
hardener history regressions --host web-01
hardener --format json history regressions
```

### history export

Export a scan session to JSON.

```
hardener history export <SESSION_ID> [FLAGS]
```

| Argument / Flag | Description | Default |
|-----------------|-------------|---------|
| `SESSION_ID` | UUID of the session to export | |
| `-o`, `--output <FILE>` | Output file path. JSON is the only document this command produces, so a path ending in one of the report formats this tool renders elsewhere (`.csv`, `.htm`, `.html`, `.pdf`, `.txt`) is refused rather than filled with JSON. Any other path is written as given, including one with no extension and one whose name merely contains dots, such as `backups.2026.08.03` | `session-<first 8 chars of id>.json` |

**Last Updated**: 2026-12-24
