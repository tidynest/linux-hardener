# SSH Remote Scanning User Guide

This guide explains how to use Linux Hardener to scan and harden remote
Linux hosts via SSH without installing the tool on them.

## Overview

SSH remote scanning allows you to:

- **Scan** remote hosts for security issues
- **Apply** hardening configurations remotely
- **Roll back** changes using checkpoints
- **Generate** compliance reports from remote systems

All four happen over SSH: the hardener tool runs locally and executes commands
on the remote host.

**`--ssh` is refused by the commands that cannot honour it**, exiting 2 before
any connection is opened and naming themselves in the message. Those are
`daemon`, `systemd`, `history`, `plugins`, `audit`, `exception`, `scope`, and
every checkpoint verb except `list` and `create`; each acts on the machine you
are typing on. The daemon runs on this host and writes this host's database,
`systemd` manages this host's unit files, `history` reads this host's own scan
history, `plugins` lists what is compiled into the binary, `audit verify` reads
this host's audit log, `exception` and `scope` edit this host's configuration
file, and the checkpoint database is this host's however many hosts it holds
rows for. Every release up
to and including 1.5.1 accepted the flag on all of them, connected, said so
unless `--quiet` had silenced the line, and then acted on this host anyway. Use
`--host` to select a host within your history, and `hardener --ssh HOST scan` to
scan a remote.

## Prerequisites

### Local Machine
- Linux Hardener installed
- SSH client available

### Remote Host
- SSH server running (OpenSSH)
- Linux operating system
- Standard utilities the executor itself runs: `cat`, `test`, `stat`, `find`,
  and `sudo tee` for writes. Plugins add their own, `systemctl` and `sysctl`
  among them.
- For apply/rollback: a root session, or a user whose `sudo -n true` succeeds.
  Only file writes go through `sudo` (see "Non-root sessions only half
  elevate" in the limitations table below), so the SSH plugin's apply, which
  runs `sshd` and reads root-only files, needs a root session

### Authentication
- SSH key authentication (recommended)
- SSH agent for passphrase-protected keys

A host that accepts passwords alone is covered under
[Password Authentication](#password-authentication).

## Quick Start

```bash
# Basic scan of a remote host
hardener --ssh user@hostname scan

# Scan with a specific SSH key
hardener --ssh admin@192.168.1.100 --ssh-key ~/.ssh/id_ed25519 scan

# Generate a compliance report from remote host
hardener --ssh root@server.example.com report --framework cis --report-format pdf
```

## CLI Reference

### SSH Connection Options

| FLAG               | DESCRIPTION                                        | DEFAULT |
|--------------------|----------------------------------------------------|---------|
| --ssh HOST         | Remote host to connect to (user@host or just host; no `:port` suffix here, use --port) |    -    |
| --port PORT        | SSH port number (always sent, overrides ssh config) |   22    |
| --ssh-key FILE     | Path to SSH private key                            |    -    |
| --ssh-timeout SECS | Connection timeout in seconds                      |   30    |
| --ssh-no-verify    | Skip host key verification (insecure)              |  false  |
| --ssh-control-path SOCKET | Run over a connection you opened yourself (ControlMaster socket), for a host that asks for a password or a second factor. Needs --ssh; refused by `batch` |    -    |

### Host Format

The --ssh flag accepts these formats:

```bash
# With username
--ssh admin@server.example.com

# Without username (uses current user or SSH config)
--ssh server.example.com

# With IP address
--ssh root@192.168.1.100
```

## Authentication Methods

### SSH Agent (Recommended)

The most convenient method. Add your key to the agent:

```bash
# Start agent if needed
eval $(ssh-agent)

# Add your key
ssh-add ~/.ssh/id_ed25519

# Now scan without specifying key
hardener --ssh user@host scan
```

### Key File

Specify the private key directly:

```bash
hardener --ssh user@host --ssh-key ~/.ssh/id_ed25519 scan
```

Naming a key file makes it the only key offered: the flag is passed to ssh
together with `IdentitiesOnly=yes`, so an agent identity or an `IdentityFile`
from your `~/.ssh/config` is not tried as a fallback. Omit `--ssh-key` when you
want the agent and your config to decide.

### SSH Config Integration

The tool shells out to `ssh`, so your `~/.ssh/config` is read as usual. If you
have:

```
Host myserver
    HostName server.example.com
    User admin
    IdentityFile ~/.ssh/server_key
```

You can simply use:

```bash
hardener --ssh myserver scan
```

`HostName`, `User` and `IdentityFile` are honoured. **`Port` is not.** The
`--port` flag defaults to 22 and is always handed to ssh on the command line,
where it outranks the config file, so a host reached on another port needs the
port given explicitly every time:

```bash
hardener --ssh myserver --port 2222 scan
```

### Password Authentication

Not supported, and not merely unimplemented. `SshExecutor::connect` builds its
session from a key file, the agent, and your `~/.ssh/config` only, so there is
no password prompt and no environment variable that supplies one. Underneath,
the ssh master connection is launched with `BatchMode=yes` and its stdin closed,
which disables every interactive authentication method at the ssh layer itself.
A host that accepts passwords alone therefore fails at connect, immediately and
without a prompt. To reach it without authorising a key, open the connection
yourself, typing the password into `ssh`, and pass its socket with
`--ssh-control-path`, as in the next section.

### Hosts that ask for a second factor

A host that wants a key and then the account password (the SSH plugin's
opt-in second factor, see the
[SSH second factor](../reference/ssh-second-factor.md))
accepts the key and then asks a question this tool cannot answer. The connect
fails with `Permission denied (keyboard-interactive)`, and the error now says
so instead of telling you to load a key. There are two ways in.

**A connection you opened yourself.** Open it once, answering the prompt, and
keep it open:

```bash
ssh -M -S ~/.ssh/cm-server -o ControlPersist=yes -f -N eric@server
hardener --ssh eric@server --ssh-control-path ~/.ssh/cm-server scan
```

Every command then runs over that socket without logging in again, and the
connection stays open after the run; close it with
`ssh -S ~/.ssh/cm-server -O exit server`. The host key was checked when you
opened it, so `--ssh-no-verify` changes nothing here. `--ssh` must name the
host the socket reaches: the socket cannot say which host that is, and
checkpoints are filed under the name you give. Keep the socket path short,
since ssh refuses one of 108 bytes or more, and in a directory only you can
read.

This suits a scan of what your own account can read. Gentoo, Fedora, RHEL and
Rocky install `/etc/ssh/sshd_config` readable by root only, and keep
`sshd_config.d` that way too, so on those hosts a scan over such a connection
reports every SSH check as unchecked ("reading /etc/ssh/sshd_config requires
root"), which leaves out the very settings a second factor is about. On the
other distributions the main file is readable, and the drop-in this tool
writes is not: `00-hardener.conf` is kept at `0600`, and with the second
factor on it always exists. A scan as your own account then reports every SSH
check as unchecked there as well, naming that file ("reading
/etc/ssh/sshd_config.d/00-hardener.conf requires root"). Up to 1.10.0 it ended
with the SSH plugin's scan marked as not completed instead (measured on Arch
on 2026-12-15). For a full scan of any host with the second factor on, use the
`Match` block below, as for an apply, or run the scan on the host itself as
root.

It does not suit an apply either. An apply needs a root session,
because commands run as the connecting user and only file writes go through
`sudo`: as any other user the SSH plugin's own `sshd -t` check stops at
`sshd: no hostkeys available`, and the second factor's lockout check cannot
read `/etc/shadow`. Root cannot open such a connection either: under
`PermitRootLogin prohibit-password`, sshd refuses root every
keyboard-interactive step. For a remote apply, use the `Match` block below, or
run the apply in a session on the host itself.

**A Match block for the automation account.** To keep a remote root apply, or
any key-only automation, working from one controller, exempt that account from
that address:

```
# /etc/ssh/sshd_config.d/50-automation.conf on the target
Match User root Address 192.0.2.10
    AuthenticationMethods publickey
    PermitRootLogin prohibit-password
```

That one identity then logs in on its key alone, so restrict its key as well
(`from="192.0.2.10",restrict` in `authorized_keys`). The plugin's apply checks
for exactly this over `--ssh`: it refuses to add the second factor when the
account it connected as would lose its key-only login, and the block above is
what lets it through. The `PermitRootLogin` line keeps it working after an
apply run on the host itself, which sets `PermitRootLogin no` everywhere the
block does not reach. Use an address that does not move, a VPN or a jump host,
rather than a laptop's.

`batch` and the desktop's Hosts and Fleet Apply screens open their own
connections and cannot use a socket yet, so they need the `Match` block.

## Common Use Cases

### Scan a Single Host

```bash
# Full scan with all plugins
hardener --ssh root@webserver scan

# Scan specific plugins only (short names or full IDs work)
hardener --ssh root@webserver scan --plugin kernel --plugin ssh --plugin firewall
```

### Generate Compliance Report

```bash
# CIS Benchmark report in PDF format
hardener --ssh root@server report --framework cis --report-format pdf --output server-cis.pdf

# NIST 800-53 report in JSON for automation
hardener --ssh root@server report --framework nist --report-format json --output report.json

# Several frameworks at once: use a scenario preset, not a list.
# --framework takes exactly one id and rejects a comma-separated one.
# "server" is CIS + STIG.
hardener --ssh root@server report --scenario server --report-format html
```

`--report-format` accepts `text`, `json`, `csv`, `html` and `pdf`. A `pdf` run
writes to a file: give `--output`, or a timestamped name is generated for you.

### Apply Hardening Remotely

```bash
# Apply all recommended hardening
hardener --ssh root@server apply --all

# Apply specific plugins (short names work)
hardener --ssh root@server apply --plugin kernel --plugin ssh

# Dry-run to see what would change
hardener --ssh root@server apply --all --dry-run
```

The privilege gate probes the *executor* session (`id -u` / `sudo -n`), not the
local process, so `--ssh root@host apply` works when the remote session is
privileged even if you launched the CLI as an unprivileged local user.

Self-lockout guard: when apply runs as root over an SSH session, `PermitRootLogin`
is only tightened to `prohibit-password` (key-based root login still works, so the
session is not severed). The scan keeps recommending `no`, so a rescan honestly
reports the residual gap. Reaching `no` is a deliberate console step.

Fresh login check: the session running an apply survives it, because sshd keeps
an established connection through a restart and a firewall keeps an established
flow. So the session itself cannot show that the apply left a new login working.
When `apply --ssh` or `batch apply --execute` includes `ssh` or `firewall`,
hardener logs in once with a fresh `ssh` before the apply, and once more after it
when either plugin changed something, failed part way, or errored. A plugin
refused because its checkpoint could not be saved changed nothing, so it calls
for no second login. Each login is a new connection: `ControlMaster=no`,
`ControlPath=none`, `BatchMode=yes`, the same key, port and host-key policy as the session, under a budget of twice the
connect timeout. A refused port is retried every second inside that budget,
because sshd refuses connections for a moment while the apply restarts it.

| Result | What you see | Exit |
|--------|--------------|------|
| The login works | `A fresh SSH login as root@host works after the apply.` | unchanged |
| The login fails | an error naming the reason and the checkpoint to roll back to, with the advice to keep the session open | `apply`: non-zero; `batch apply`: tier 2 |
| The key was accepted and the server asks for a second step | a warning that the login was not finished, since no person is there to answer | unchanged |
| The login did not work before the apply either | `apply`: a warning before any plugin runs. If the login after the apply fails too, it is a warning that it failed before as well, not a failure, since the apply did not cause it | unchanged |
| The apply ran on this machine | a warning to try a new login from another terminal; a loopback login does not cross the firewall a remote one does | unchanged |

Root on a host that asks for a second step is the exception to the warning row:
sshd refuses root every keyboard-interactive step under any `PermitRootLogin`
but `yes`, so that login can never finish and is reported as failed. A pass or a
failure is recorded in the audit trail as `login check @ <host>`; a warning is
not, because it proves nothing either way. The desktop's fleet apply runs
`batch apply`, so its host rows carry the same result as a Login cell.

Timed rollback: the fresh login check tells you a login broke while your
session is still open. For the case where the session is lost too, an apply run
on the host itself can undo its own `ssh` and `firewall` changes unless you
confirm them: `sudo hardener apply -p ssh -p firewall --confirm-within 5m`, then
`sudo hardener confirm <id>` once a new login works. It needs systemd, and it is
refused over `--ssh`, because the checkpoint is kept on the machine that ran the
command and a timer on the remote host would have nothing to restore. See
[`apply`](../reference/cli.md#apply) in the CLI reference.

### Roll Back Changes

```bash
# List available checkpoints
hardener --ssh root@server checkpoint list

# Roll back to a specific checkpoint
hardener --ssh root@server rollback abc123
```

## Batch Scanning Multiple Hosts

The `hardener batch scan` command scans many hosts in a single run, connecting to
them concurrently and printing a per-host section (each under a coloured host
header) followed by a fleet rollup. This replaces the older shell-loop pattern
with bounded parallelism and CI-friendly exit codes. A `--output FILE` copy is
written colour-free (ANSI escapes stripped).

### Host Inventory

Hosts are read from the inventory file:

```
~/.config/linux-hardener/hosts.toml
```

This file is shared with the desktop GUI: hosts you add through the GUI's host
list appear here, and entries you hand-edit appear in the GUI. You can also scan
ad-hoc hosts that are not in the inventory with the --ssh flag.

### Selecting Hosts

```bash
# Scan every host in the inventory
hardener batch scan --all

# Scan named inventory hosts (comma-separated or repeated)
hardener batch scan --host web-01,db-02
hardener batch scan --host web-01 --host db-02

# Scan an ad-hoc host not in the inventory (repeatable)
hardener batch scan --ssh admin@10.0.0.5

# Ad-hoc host on a non-default SSH port (user@host:port)
hardener batch scan --ssh admin@10.0.0.5:2222

# Or give the whole run a port, for targets that name none of their own
hardener --port 2222 batch scan --ssh admin@10.0.0.5 --ssh admin@10.0.0.6

# Machine-readable output for automation (global --format flag)
hardener --format json batch scan --all

# Raise the parallelism (default is 8 concurrent hosts)
hardener batch scan --all --concurrency 16
```

The --all and --host flags are mutually exclusive. Output honours the global
--format (text or json) and --quiet flags.

### Exit Codes

`batch scan` returns a tiered exit code so it can gate CI pipelines:

| CODE | MEANING                                                        |
|------|----------------------------------------------------------------|
|  0   | All selected hosts were reachable and had no findings          |
|  1   | All hosts reachable, but at least one host has findings         |
|  2   | At least one host errored/was unreachable, or a usage error    |
|      | (no hosts selected, unknown --host name)                       |

`batch apply --execute` uses the same tiers, with `1` for an apply failure. A
fresh login that fails after the apply makes that host a tier `2` failure, the
same as an unreachable host, because the next person to connect cannot.

## Desktop Hosts Screen

The desktop application's **Hosts** screen (under the Fleet group in the left
sidebar, routed at `/fleet`) lets you scan multiple saved inventory hosts (and
ad-hoc `user@host[:port]` targets) from the GUI without using the CLI. It
merged the former single-host Remote view with multi-host fleet scanning into
one screen; the old `/remote` route now just redirects here.

### What it does

- Select any number of saved inventory hosts from a multi-select list, and/or
  enter ad-hoc `user@host[:port]` targets that are not in the inventory
- Click **Scan Selected** to scan them concurrently over SSH (bounded to 8 parallel
  connections, matching `hardener batch scan --concurrency 8`)
- Watch live per-host progress while the scan runs (a tick or cross appears as each
  host finishes), then review the completed table
- Each host row shows a per-severity tally (critical / high / medium / low) and a
  compliance score strip, one cell per framework the scan carries posture for
- Expand any row to see that host's compliance detail and its findings, listed
  and grouped by severity, in a collapsible panel built into the row itself

**The compliance strip scores nine of the ten frameworks.**
`FLEET_FRAMEWORKS` in `src-tauri/src/commands/fleet.rs` omits ISO 27001 deliberately:
it is a column rather than a report, and ISO 27001's measured ceiling is 11.8
per cent, so the column could never leave the critical band however well a host
is hardened. Per-host ISO 27001 remains available through `--framework
iso27001`.

### How it relates to the CLI

| Surface | Scope | Mutates? | Ad-hoc targets? |
|---------|-------|----------|-----------------|
| Hosts page (GUI) | Inventory + ad-hoc `user@host[:port]` (single or many) | No (scan only) | Yes |
| Fleet Apply page (GUI) | Inventory + ad-hoc `user@host[:port]` | Yes (dry-run + confirm gate) | Yes |
| `hardener batch scan` (CLI) | Inventory + ad-hoc `--ssh` | No | Yes |
| `hardener batch apply` (CLI) | Inventory + ad-hoc `--ssh` | Yes (with `--execute`) | Yes |

The Hosts screen reuses the single-host `scan_with_executor` helper internally,
the same plugin path that powers its single-host connect session and the CLI's
`--ssh` scan. The Hosts screen is read-only by structure: its scan context carries
no checkpoint manager or audit logger, so apply and rollback paths are unreachable
from it. Mutating fleet operations live on the separate Fleet **Apply** page.

Fleet scanning reads saved hosts from the shared inventory file:

```
~/.config/linux-hardener/hosts.toml
```

Hosts added via the Hosts screen's **Add Host** form appear in fleet selections
immediately. Ad-hoc hosts that are not in the inventory can be entered directly in
the Hosts screen's ad-hoc target field (`user@host[:port]`); invalid targets (a
space or comma in the hostname, a leading dash) are rejected at entry.

### What remains CLI-only

- Fleet compliance reports as standalone documents
  (`hardener batch report --framework ...`); the Hosts page shows compliance
  scores inline per host but does not generate a report file
- Machine-readable JSON, `--output FILE` export, and `--concurrency` tuning

## Troubleshooting

### Connection Refused

```
Error: Connection refused (os error 111)
```

Causes:
- SSH server not running on remote host
- Firewall blocking port 22
- Wrong port number

Solutions:
- Verify SSH is running: ssh user@host manually
- Check firewall rules on remote host
- Use --port if SSH runs on non-standard port

### Permission Denied

```
SSH connection failed: Failed to connect to server.example.com: ... Permission
denied (publickey,password) (no usable SSH key - load one with `ssh-add` or
configure a key file for this host)
```

The underlying ssh reason always reaches you; the key hint in brackets is
appended only when that reason names an authentication or agent failure, so a
refused connection, a timeout or an unresolvable name keeps its own wording and
never gets mislabelled as an auth problem.

Causes:
- Wrong username
- Key not authorised on remote
- Key not loaded in SSH agent
- The host offers passwords only, which this tool cannot use
- The host accepted the key and asks for a second factor: the message ends
  `Permission denied (keyboard-interactive)` and the hint names
  `--ssh-control-path` (see "Hosts that ask for a second factor")

Solutions:
- Verify username: --ssh correctuser@host
- Add public key to remote ~/.ssh/authorized_keys
- Run ssh-add to load your key
- Check `SSH_AUTH_SOCK` is set in the shell you launched from

### Host Key Verification Failed

```
Error: Host key verification failed
```

Causes:
- First connection to this host
- Host key changed (potential security issue!)

Solutions:
- For new hosts: ssh user@host once to accept the key
- If key legitimately changed: remove old key from ~/.ssh/known_hosts
- For testing only: --ssh-no-verify (not recommended for production)

### Command Not Found on Remote

```
Error: systemctl: command not found
```

Causes:
- Remote host missing required utilities
- PATH not set correctly for SSH session

Solutions:
- Install missing packages on remote host
- Ensure remote user has proper PATH

### Timeout Issues

```
Error: Connection timed out
```

Causes:
- Network connectivity issues
- Host unreachable
- Firewall dropping packets

Solutions:
- Verify network connectivity: ping host
- Increase timeout: --ssh-timeout 60
- Check intermediate firewalls

## Security Considerations

### Key-Based Authentication Is the Only Path

Password authentication is vulnerable to brute-force attacks, which is why this
tool never offers it. Use Ed25519 or RSA keys:

```bash
# Generate a secure key
ssh-keygen -t ed25519 -C "hardener@$(hostname)"
```

### Host Key Verification

Never use --ssh-no-verify in production. This flag disables host key checking,
making you vulnerable to man-in-the-middle attacks.

If you must use it for initial testing:

```bash
# Only for testing new infrastructure!
hardener --ssh root@newhost --ssh-no-verify scan
```

### Sudo Configuration

**Connect as root for apply and rollback.** That is what the examples above do,
and it is the only arrangement the tool exercises end to end.

A non-root remote user is gated on `sudo -n true` succeeding, and the gate fails
closed, so a command-limited `NOPASSWD` list that omits `true` refuses the whole
run before it starts. Passing the gate is also not enough on its own: of the
remote operations, only file writes are elevated, through `sudo tee`. Everything
else, `systemctl` and `sysctl` included, is run as the connecting user with no
`sudo` in front of it, so a plugin that changes unit or runtime state will not
take effect for a non-root session even once the gate is satisfied.

If you must use a non-root account, give it unrestricted passwordless sudo and
treat the result as unvalidated:

```
# /etc/sudoers.d/hardener
admin ALL=(ALL) NOPASSWD: ALL
```

### Audit Trail

Two separate records exist locally, and they answer different questions.

**What was changed** is the audit log, a hash-chained file of JSON lines written
by the local process: `/var/log/linux-hardener/audit.log` when run as root, and
`$XDG_DATA_HOME/linux-hardener/audit.log` (normally
`~/.local/share/linux-hardener/audit.log`) otherwise. There is no subcommand
that prints it; read it with ordinary tools:

```bash
sudo tail -n 20 /var/log/linux-hardener/audit.log
```

`sudo hardener audit verify` checks that the hash chain still holds and names
the first line that fails.

**What was found, and when** is the scan history database, which is what the
history subcommands read:

```bash
hardener history list
hardener history show <session-id>
```

## Limitations

Current limitations of SSH remote scanning:

| Limitation                      | Description                                                  |
|---------------------------------|--------------------------------------------------------------|
| No jump host support            | Cannot use bastion/jump hosts (yet)                          |
| No password authentication      | The tool never handles a password; a password-only host is reached over your own connection (`--ssh-control-path`), CLI only |
| Second-factor hosts             | CLI only, over your own connection (`--ssh-control-path`) or a `Match` exemption; `batch` and the desktop need the exemption |
| ssh config `Port` ignored       | `--port` is always sent and outranks the config file. The port only: a target naming no user has that user **resolved** from your config, through `ssh -G`, and that resolved account is what the checkpoint host key records |
| Non-root sessions only half elevate | Only file writes go through `sudo`; other commands do not |
| Local checkpoints               | Checkpoint data stored on local machine. `list` and `rollback` are scoped to the host `--ssh` selects, which for a target naming no user means the resolved key **and** the key an earlier release fabricated for it, so nothing already recorded drops out; `show` and `delete` address any row by id and refuse the flag |
| Scheduling is local only        | `daemon` and `systemd` refuse `--ssh`: a remote is scheduled by installing the tool on it, or by scheduling `--ssh HOST scan` here |
| Vendor-layer permissions        | On a layering host, scan reports permission findings apply cannot fix |

The last one needs explaining, because a run looks inconsistent with itself.
Where a remote host keeps its packaged configuration under `/usr/etc` (openSUSE,
and Fedora is moving the same way), a critical file can be absent from `/etc`
while the copy in force sits in the vendor layer. The scan assesses that copy and
reports a violating mode, naming the vendor file, but this tool never writes a
package-owned file, because the next package update on the remote host would
revert it. So `apply` makes no change for that path and `apply --dry-run`
previews none either, which is by design rather than a failure to connect or a
privilege problem. The finding carries an `install` command that copies the file
into `/etc` at the required mode, and it has to be run on the remote host; the
[troubleshooting guide](troubleshooting.md#scan-reports-a-permissions-finding-under-usretc-and-apply-changes-nothing) shows the
worked example.

Parallel multi-host scanning is available via `hardener batch scan` (CLI) and
the desktop **Hosts** screen, see *Batch Scanning Multiple Hosts* and
*Desktop Hosts Screen* above.

## Future Enhancements

Planned for future releases:
- Jump host / bastion support
- Remote checkpoint storage option

**Last Updated**: 2026-12-24
