# Getting started

**Last Updated**: 2026-12-20

A task-oriented tour of the hardener for new users: scan a system, read the
findings, preview and apply hardening, roll it back, and produce a first
compliance report. Install the tool first ([installation guide](installation.md)),
then work through this page top to bottom.

Every command here is available in both the `hardener` CLI and the desktop
app; the CLI form is shown, with a desktop orientation at the end. The
complete flag-by-flag reference is [reference/cli.md](../reference/cli.md).

---

## 1. Run your first scan

Scanning is read-only and needs no root:

```bash
hardener scan
```

This runs all 9 security plugins (kernel, SSH, firewall, PAM, services,
permissions, audit, MAC, updates) and prints each finding with a severity, the current
value, and the recommended value.

Useful variations:

```bash
hardener scan --severity high            # Only high and critical findings
hardener scan --plugin ssh --plugin pam  # Scan two plugins only
hardener --format json scan              # Machine-readable output
sudo hardener scan                       # Full results for root-only checks
```

Some checks (audit rules, service status) return partial results without
root; run with `sudo` when you want the complete picture.

## 2. Review the findings

Each finding shows:

- **Severity**: critical, high, medium, low, or info.
- **Current vs recommended value**: what the system has now and what the
  secure baseline expects.
- **Remediation steps**: what `apply` would change, or what to do manually
  where automatic changes are not safe.

If a finding is an accepted risk in your environment, do not just ignore it:
record a policy exception so the deviation carries a reason, an approver, and
an expiry date. `sudo hardener exception add <plugin-id> <key> --reason <text>`
writes it for you, pinning the value the finding reports right now (the key
is printed beside the finding); on the desktop, open the finding's detail
and click **Accept This Finding**. Hand-editing `config.toml` still works if
you prefer it; see the [configuration reference](../reference/configuration.md)
for the exception format either way, then use the scan modes to check your
policy:

```bash
hardener scan --audit         # Ignore config entirely: the raw security truth
hardener scan --exit-code     # Exit 1 on findings or an incomplete scan (CI gate)
```

## 3. Preview changes with a dry-run

Before changing anything, see exactly what `apply` would do:

```bash
hardener apply --dry-run --all
```

The dry-run lists every change with its current and target value, modifies
nothing, creates no checkpoint, and needs no root. It covers what `apply` will
change and nothing else, so a scan finding that has to be remediated by hand
appears in `scan` and not here; the finding's own remediation steps are then the
instructions, and the
[troubleshooting guide](troubleshooting.md#scan-reports-a-permissions-finding-under-usretc-and-apply-changes-nothing) works
through the case you are most likely to meet. You can narrow the preview to one
plugin:

```bash
hardener apply --dry-run --plugin kernel
```

## 4. Apply hardening

When the preview looks right:

```bash
sudo hardener apply --all                # Everything
sudo hardener apply --plugin ssh         # One plugin at a time
```

Apply requires root. Before writing anything, each plugin captures a
checkpoint of the files it is about to change, so every change is reversible.
Plugins whose subsystem is absent (for example the MAC plugin on a host with
neither SELinux nor AppArmor) skip gracefully rather than failing.

## 5. Roll back if needed

Checkpoints make hardening safe to try. To undo:

```bash
sudo hardener checkpoint list            # Find the checkpoint ID
sudo hardener rollback <checkpoint-id>   # Restore the captured state
```

Both commands run under `sudo` on purpose. The checkpoint database is chosen
from the user the command runs as, so an apply performed with `sudo` writes its
checkpoint where only a `sudo` checkpoint command will find it; see section 6.

Rollback restores the exact file contents captured at apply time.

Rollback is reversible too: before it restores, a checkpoint of your current
state is saved automatically (named after the one you are restoring), so you can
undo the rollback itself from the checkpoint list. If that safety checkpoint
cannot be created, the rollback is refused rather than run.

## 6. Manage checkpoints

```bash
sudo hardener checkpoint list                    # Newest 20 checkpoints (--limit N, or --all for every one)
sudo hardener checkpoint create "pre-change"     # Manual snapshot before your own edits
sudo hardener checkpoint show <checkpoint-id>    # What a checkpoint contains
sudo hardener checkpoint delete <checkpoint-id>  # Remove one you no longer need
```

Checkpoints are stored in a signed SQLite database:
`/var/lib/linux-hardener/checkpoints.db` when created as root,
`~/.local/share/linux-hardener/checkpoints.db` otherwise. Every checkpoint
command picks its database the same way, from the user it runs as, so
`hardener checkpoint list` without `sudo` reads your own database and reports
nothing about the checkpoints a `sudo hardener apply` took. Creating a
checkpoint needs root regardless.

The list is also filtered to the host you are pointed at, so
`hardener --ssh user@host checkpoint list` shows that remote host's checkpoints
out of the local database rather than your own machine's.

## 7. Generate your first compliance report

`report` runs its own scan and assesses the result against security frameworks
(CIS, STIG, NIST 800-53, PCI-DSS, HIPAA, GDPR, ISO 27001, SOC 2, NIST 800-171,
FedRAMP). It does not read a scan you ran earlier, so run it under `sudo` when
you want the root-only checks to contribute:

```bash
hardener report --interactive            # Wizard: pick scenario or framework
hardener report --framework cis          # One framework
hardener report --scenario server        # Preset bundle of frameworks
hardener report --framework cis --report-format json --output report.json
```

Controls the engine cannot automatically assess are reported as manual
review, never assumed compliant. RHEL 10 family hosts are assessed against
RHEL 10 STIG and CIS identifiers automatically; `--profile` overrides the
auto-detection.

## 8. Where to go next

- **Track history**: `hardener history list`, `hardener history trends --host <name>`,
  and `hardener history regressions` (a CI-friendly gate that exits 1 when a
  host got worse).
- **Schedule scans**: `sudo hardener systemd install` sets up a daily timer;
  `hardener daemon status` shows recent runs. Configuration lives in the
  `[scheduler]` config section
  ([configuration reference](../reference/configuration.md)).
- **Remote hosts**: `hardener --ssh user@host scan` scans over SSH;
  see the [SSH remote scanning guide](ssh-remote-scanning.md).
- **Fleets**: `hardener batch scan --all` and friends run against every host
  in the inventory concurrently; see [reference/cli.md](../reference/cli.md#batch).
- **Check the audit log**: `sudo hardener audit verify` checks that its hash
  chain still holds.
- **Start from an example config**: [`docs/examples/`](../examples/) holds one
  for a server and one for a desktop.
- **Something broke?** See the [troubleshooting guide](troubleshooting.md).

---

## Desktop app orientation

The desktop app (`linux-hardener-desktop`) wraps the same engine:

1. Launch the app and click **Run Security Scan** on the Dashboard.
2. Review findings by severity on the **Analysis** page; click a finding for
   its detail panel. A finding you want to accept as a documented deviation
   has an **Accept This Finding** button there; a reason is required, and the
   row relabels immediately as a Policy Exception, no second scan needed.
3. On the **Hardening** page (Configure tab) pick a profile and plugins, click
   **Preview Changes**, then the Apply button (labelled "Apply N Changes"); a
   polkit dialog asks for an administrator's password (root work runs through `pkexec`, see
   the [desktop environment compatibility guide](desktop-environment-compatibility.md)).
4. Use the Hardening History tab on the Hardening page (it lists the
   checkpoints saved on every apply) to roll back if needed.

Seven pages in total, reached from the grouped left sidebar: Dashboard,
Analysis and Hardening (grouped Local); Hosts (the merged read-only
multi-host scan posture and remote scanning), Fleet Apply (apply and roll
back across hosts) and Scheduler (grouped Fleet); plus Settings (theme
picker and About), pinned below the groups. `Ctrl+1` to `Ctrl+5` jump to
Dashboard, Analysis, Hardening, Hosts and Scheduler; Fleet Apply and Settings
have no dedicated shortcut yet. `Ctrl+Shift+S` starts a scan from anywhere,
`Alt+T` cycles themes, `F11` toggles fullscreen, `Escape` closes panels. The
old single-host `/remote` route still resolves and redirects to Hosts, so an
existing bookmark keeps working.
