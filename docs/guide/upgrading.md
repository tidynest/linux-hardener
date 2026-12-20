# Upgrading

**Last Updated**: 2026-12-20

Some releases fixed defects that a hardened host keeps carrying after the
upgrade. Installing a newer version repairs the tool, not the system it already
changed, so each notice below tells you how to check whether your host is
affected and what to do about it.

Read the section for the version you are upgrading **from**. If you are
installing for the first time, none of this applies to you.

The full per-release history is in [CHANGELOG.md](../../CHANGELOG.md).

---

## Contents

- [1.4.0 and earlier: rollback could delete account files on a remote host](#140-and-earlier-rollback-could-delete-account-files-on-a-remote-host)
- [1.4.0 and earlier: password ageing was never actually written](#140-and-earlier-password-ageing-was-never-actually-written)
- [1.5.0 and earlier: openSUSE hosts may have a short file masking the vendor copy](#150-and-earlier-opensuse-hosts-may-have-a-short-file-masking-the-vendor-copy)
- [1.5.0 and earlier: compliance reports could pass controls that were never assessed](#150-and-earlier-compliance-reports-could-pass-controls-that-were-never-assessed)
- [1.5.0 and earlier: rollback did not restore systemd unit files](#150-and-earlier-rollback-did-not-restore-systemd-unit-files)
- [1.5.1 and earlier: the package and the project are renamed](#151-and-earlier-the-package-and-the-project-are-renamed)
- [1.5.1 and earlier: a remote checkpoint was filed under an account you never named](#151-and-earlier-a-remote-checkpoint-was-filed-under-an-account-you-never-named)
- [1.5.1 and earlier: `custom_directives` had no effect](#151-and-earlier-custom_directives-had-no-effect)
- [1.10.0 and earlier: password expiry or lockout switched off read as compliant](#1100-and-earlier-password-expiry-or-lockout-switched-off-read-as-compliant)
- [1.10.0 and earlier: re-applying PAM moves new passwords to yescrypt](#1100-and-earlier-re-applying-pam-moves-new-passwords-to-yescrypt)
- [1.10.0 and earlier: a new plugin reports pending security updates](#1100-and-earlier-a-new-plugin-reports-pending-security-updates)

---

## 1.4.0 and earlier: rollback could delete account files on a remote host

**Affects** anyone who managed remote hosts over SSH. Local-only use was never
affected, and neither was a remote host whose `stat` output this tool could
parse.

The remote metadata probe ended in `|| echo 'NOTFOUND'`, so a host whose `stat`
could not be parsed reported *every* path as missing. Checkpoint capture records
a missing path with permissions `0`, and a rollback removes anything recorded
that way, so `apply` followed by `rollback` on such a host deleted
`/etc/passwd`, `/etc/group`, `/etc/shadow`, `/etc/gshadow` and `/etc/sudoers`.
Do not run `rollback` on 1.4.0 or earlier against a remote target; upgrade
first.

Fixed in **1.5.0**. Full detail:
[GHSA-x4xp-32mf-xwjh](https://github.com/tidynest/linux-hardener/security/advisories/GHSA-x4xp-32mf-xwjh).

### What the upgrade does not fix

**Checkpoints taken before 1.5.0 keep the wrong rows.** The probe fix stops new
captures recording a readable file as absent, but it does not rewrite rows that
were already stored, so a checkpoint written by 1.4.0 or earlier against an
affected remote host still says those paths were missing.

What protects you when a rollback reads one of those old rows is a second,
independent guard added in the same release: a rollback that finds a protected
system path recorded as absent, while the file is in fact present on the host,
refuses to delete it, reports that file as skipped and marks the run
unsuccessful. The other files in the same checkpoint are still restored.

So upgrading is necessary and is not sufficient on its own. Prefer taking a
fresh checkpoint on the upgraded version over trusting an old one.

---

## 1.4.0 and earlier: password ageing was never actually written

**Affects** every host hardened with the PAM plugin on 1.4.0 or earlier.

Those releases wrote `/etc/login.defs` in a syntax the file does not accept, so
`PASS_MAX_DAYS`, `PASS_MIN_DAYS` and `PASS_WARN_AGE` were left unchanged. A
later scan then read the tool's own discarded line back and reported the host as
compliant, so nothing pointed at the problem.

Fixed in **1.5.0**, in both the writing and the reading, and the fix is verified
against the system rather than against the tool.

Expect the upgrade to make the problem *visible* before you repair it: a host
hardened by an earlier release now reports a violation where it previously
reported a pass. That is the corrected reader telling you the truth, not a
regression. The re-apply below fixes the file and the report together, and it
also removes the stale `NAME = VALUE` line the old release appended.

### Repairing a host

Upgrading does not repair a host that was already hardened, because the old file
is still on disk. Re-apply:

```bash
sudo hardener apply -p pam-hardening
```

### Confirming it

Ask the system rather than the tool. `/etc/login.defs` supplies defaults for new
accounts only, so create a throwaway account and read what it was given:

```bash
sudo useradd --no-create-home ageing-probe
sudo chage -l ageing-probe | grep -i maximum
sudo userdel ageing-probe
```

A large number such as 99999 means the ageing policy is not in force. After
re-applying on 1.5.0 or later it should read 90.

---

## 1.5.0 and earlier: openSUSE hosts may have a short file masking the vendor copy

**Affects** openSUSE hosts hardened on 1.5.0 or earlier. Other distributions
were never affected.

openSUSE keeps packaged configuration under `/usr/etc` and reserves `/etc` for
your overrides, and an `/etc` file overrides the vendor copy **as a whole file**
rather than setting by setting. Every release up to and including 1.5.0 created
a three-line `/etc/login.defs`, which silenced the roughly 35 other settings the
vendor file makes. `ENCRYPT_METHOD` was among them, and it chooses the hashing
algorithm for every password set afterwards: masking a vendor `ENCRYPT_METHOD
SHA512` drops password hashing to DES, which truncates every password at eight
characters.

`/etc/security/faillock.conf` and `/etc/security/pwhistory.conf` were affected
the same way. `/etc/security/pwquality.conf` was not: openSUSE ships no vendor
copy of it, so creating it masked nothing.

### Checking

Look for a file of a few lines where `/usr/etc` holds a long one:

```bash
wc -l /etc/login.defs /etc/security/faillock.conf /etc/security/pwhistory.conf
wc -l /usr/etc/login.defs /usr/etc/security/faillock.conf \
      /usr/etc/security/pwhistory.conf
```

### Repairing

Restore the vendor file, then re-apply your intended values. Do this for each of
the three that turned out short:

```bash
sudo cp /usr/etc/login.defs /etc/login.defs
```

The tool cannot repair this for you, because an `/etc` file that already exists
is edited rather than replaced. The scan does point you at it: 1.6.0 added a
Medium finding naming the keys a short `/etc/login.defs` masks, and asks the
same question of the other three files too.

### What each version does

| version | behaviour on openSUSE |
|---|---|
| up to 1.5.0 | creates a short `/etc` file, masking the vendor copy. **This is the defect.** |
| 1.5.1 | refuses the write, so nothing is masked and PAM hardening is declined instead |
| 1.6.0 and later | creates the `/etc` copy **from the vendor file** and edits the managed directives into it, so the host is hardened and the vendor settings survive |

If you are running 1.5.1 and your openSUSE host reports PAM hardening as
declined, that is the release behaving as designed rather than a fault.

---

## 1.5.0 and earlier: compliance reports could pass controls that were never assessed

**Affects** any compliance report generated on 1.5.0 or earlier, and desktop
users much more than command-line users.

A compliance report decides `Pass` from what a plugin declares it covers plus
the absence of a finding. Up to and including 1.5.0, a plugin that produced no
evidence therefore passed every control it covers, on the silence its own
absence caused.

From the command line this needed a plugin's scan to fail. **In the desktop it
needed no failure at all**: disabling a plugin, or scanning a subset, was enough
for every control of every plugin that did not run to be reported as satisfied.

Any report you have kept, filed or forwarded may therefore state passes that
were never assessed.

### Repairing

Regenerate. Desktop users should do so unconditionally:

```bash
sudo hardener report --framework cis
```

Fixed in **1.5.1**: a plugin that contributed no evidence now reports its
controls as **Manual Review**.

---

## 1.5.0 and earlier: rollback did not restore systemd unit files

**Affects** hosts where the services plugin disabled something.

The services plugin recorded unit files in its checkpoint, but the rollback
allow-list did not cover the systemd unit directories, so `hardener rollback`
aborted without restoring anything. Nothing was lost or damaged.

### Repairing

Re-enable by hand:

```bash
sudo systemctl enable --now <service>
```

Fixed in **1.5.1**.

---

## 1.5.1 and earlier: the package and the project are renamed

**Affects** everyone, and **it needs one action from you**: installing the new
package.

The project answered to two names. The repository and the package were
`linux-system-hardener`; every path on your host, the systemd units, the polkit
actions and the desktop entry were already `linux-hardener`. They are now one
name, `linux-hardener`, written "Linux Hardener".

**Nothing on your host moves.** `/etc/linux-hardener`, `/var/lib/linux-hardener`,
`/var/log/linux-hardener` and `~/.config/linux-hardener` are unchanged, and so
are your checkpoints, your signing key, the units and the polkit actions. The
command is still `hardener`.

**You have to install the new package yourself. Nothing moves you across.**
That is the whole of the action needed:

```bash
# Arch
yay -S linux-hardener

# Debian/Ubuntu
sudo dpkg -i linux-hardener_*.deb

# Fedora/RHEL/openSUSE
sudo dnf install ./linux-hardener-*.rpm
```

Your package manager will then offer to remove `linux-system-hardener` as part
of installing the new one. That is the rename working, not a mistake: the new
package carries `replaces`/`conflicts` on Arch, `Replaces`/`Breaks` in the deb
and `Obsoletes` in the rpm, and all three are honoured when you install it.
Say yes; declining aborts the install rather than leaving you with both.

**What that metadata does not do is find you.** An upgrade sweep reads it from
a *repository*, and there is no repository serving this project on any
distribution. On Arch the AUR is not a sync database, so `pacman -Syu` never
sees the new package's `replaces` and an AUR helper only checks your installed
packages against the AUR by name. The deb and the rpm are files you download
and install, so `apt upgrade` and `dnf upgrade` have nothing to read either.

**If you do nothing, you stay on `linux-system-hardener` indefinitely.** It is
frozen at 1.5.1 and gets no further updates.

If you installed from source or from a git clone, the repository moved to
`https://github.com/tidynest/linux-hardener`. The old address redirects, so an
existing clone keeps working, and `git remote set-url` is tidiness rather than
repair.

### Back up `/etc/linux-hardener/config.toml` first if you edited it

**On Arch only, and only if you changed that file.** Check before you upgrade:

```bash
pacman -Qii linux-system-hardener | grep -A2 'Backup Files'
diff /etc/linux-hardener/config.toml \
     /usr/share/doc/linux-system-hardener/config.toml.example
```

If `Backup Files` reads `None` and the `diff` shows changes, copy the file
somewhere safe before upgrading:

```bash
sudo cp /etc/linux-hardener/config.toml ~/config.toml.bak
```

**Why.** The `backup=` array that tells pacman to preserve a modified
configuration was added to the packaging *after* 1.5.1 was published, so the
1.5.1 package on your host does not carry it while still owning that file. A
package's own files are removed with it, and the protection that would normally
turn a modified one into a `.pacsave` is exactly the thing that release is
missing. Rather than assert what pacman does in that case, the cheap move is to
have a copy.

**Most people need not bother.** The file is installed as the shipped default
and there is nothing in it you must change: the per-user configuration at
`~/.config/linux-hardener/config.toml` overrides it, and neither that file nor
`hosts.toml` is owned by any package, so an upgrade cannot touch either. Every
release from 1.6.0 onward carries `backup=`, so this applies to crossing 1.5.1
and to nothing after it.

---

## 1.5.1 and earlier: a remote checkpoint was filed under an account you never named

**Affects** anyone who ran `--ssh <host>` **without** naming a user. Local use
was never affected, and neither was a target that named its user outright.

The checkpoint host key is `ssh://user@host:port`, and when the target named no
user this tool substituted the literal `root`. That was not a claim about the
remote account: ssh resolves a bare target through your `~/.ssh/config`, so the
account it actually reached was frequently something else.

Two things followed. `hardener --ssh web-01 apply` filed under
`ssh://root@web-01:22`, so `hardener --ssh admin@web-01 rollback <id>` was
refused as belonging to a different host even though it was the same machine and
the same account. And `--ssh web-01` alongside `--ssh root@web-01` were two
targets everywhere else and one key here.

The user is now resolved, through `ssh -G`, which reads your configuration
without opening a connection.

### What this means for checkpoints you already have

**Nothing of yours became invisible, and there is nothing to migrate.** Lookups
accept the old key alongside the resolved one, so a checkpoint written by an
earlier release is still listed by `checkpoint list` and still offered as a
rollback point. New captures never write the old key.

The two keys cannot be merged into one, and this is a limit rather than a
postponement: `ssh://root@web-01:22` cannot say whether you wrote `root@web-01`
or wrote `web-01` and had the `root` invented for you, so any rewrite would
corrupt whichever of the two it guessed wrong. Accepting both is the only answer
that loses nothing.

**No signature is affected.** The signed digest covers the checkpoint id, name,
timestamp, username and file states, and never the host key, so everything you
have stays valid and verifiable. Only its filing moved.

---

## 1.5.1 and earlier: `custom_directives` had no effect

**Affects** any `config.toml` that sets a `custom_directives` table.

Earlier releases accepted and validated a
`custom_directives` table that no plugin ever read, so anything set there had
no effect. It has been removed rather than implemented. A file that still
names it loads unchanged, because the key is simply ignored, but the table
can be deleted. If it holds a directive the plugin does support, move that
entry into `directives`, where it will take effect.

Removed in **1.6.0**.

---

## 1.10.0 and earlier: password expiry or lockout switched off read as compliant

**Affects** hosts whose `/etc/login.defs` sets `PASS_MAX_DAYS` to `-1` or `0`,
or whose `/etc/security/faillock.conf` (or a `pam_faillock.so` line in the PAM
stack) sets `deny = 0`, and any `config.toml` whose `[pam.directives]` sets
either of those values. Other hosts are not affected.

The PAM plugin counted a smaller number as stricter all the way down, so `-1`
and `0` beat the baseline of 90 days and `deny = 0` beat the baseline of 5. All
three switch the setting off, or in the case of `PASS_MAX_DAYS 0` expire every
password as soon as it is set, yet the scan passed every control mapped to them.
An override naming one of those values was also written to the host as if it
were a tightening.

### Checking

```bash
grep -E '^[[:space:]]*PASS_MAX_DAYS' /etc/login.defs /usr/etc/login.defs 2>/dev/null
grep -E '^[[:space:]]*deny' /etc/security/faillock.conf
grep -rn 'pam_faillock.so.*deny=' /etc/pam.d/
```

`/usr/etc/login.defs` is the vendor copy openSUSE ships; the tool reads it when
`/etc/login.defs` does not exist. After the upgrade, a scan reports any of these
values as a finding instead of a pass.

### Before re-applying: a value you set on purpose

Re-applying writes the baseline over a switched-off value, so decide first
whether yours was deliberate. If you set `PASS_MAX_DAYS -1` because you do not
want forced password changes, you have two ways to keep it:

- Choose the `nist-800-63b` password policy described in
  [pam.md](../reference/pam.md#pam-password-policy), which
  accepts `-1`. It still reports it as an Info departure that fails the CIS,
  DISA STIG and PCI DSS controls, which require a maximum age.
- Or stay on the default policy and record the deviation as a policy exception
  before re-applying, so `apply` skips the directive and the report lists it as
  documented rather than failing it:

  ```toml
  [pam.exceptions.PASS_MAX_DAYS]
  value = "-1"
  allowed = true
  reason = "No forced password changes; see NIST SP 800-63B-4 3.1.1.2"
  ```

`deny = 0` switches lockout off, which neither password policy accepts (NIST SP
800-63B-4 requires limiting failed attempts too), so the only way to keep it is
an exception of the same shape with `value = "0"` under
`[pam.exceptions.deny]`.

### Repairing

Re-apply, which writes the baseline over a switched-off value and keeps any
stricter positive value the file sets explicitly:

```bash
sudo hardener apply -p pam-hardening
```

A `deny=0` set inline on a `pam_faillock.so` line is reported as a manual step,
because this tool does not edit the PAM stack. One case is not covered by
"keeps any stricter value": where `deny` or `remember` is not set at all,
pam_faillock and pam_pwhistory use their built-in defaults of 3 and 10, which
are stricter than the baseline's 5, yet `apply` writes 5. That is older than
this fix and is tracked separately; set the value you want explicitly if it
matters to you.

`/etc/login.defs` only supplies defaults for accounts created after it changes.
Existing accounts keep the ageing recorded in `/etc/shadow`; read it with
`sudo chage -l <user>`.

---

## 1.10.0 and earlier: re-applying PAM moves new passwords to yescrypt

**Affects** hosts not in FIPS mode whose `/etc/login.defs` sets
`ENCRYPT_METHOD SHA512` and where every part of the password stack supports
yescrypt. Other hosts are not moved.

1.11.0 holds new passwords to `YESCRYPT` on such a host. After the upgrade the
scan reports the move as a Low finding, and the next
`sudo hardener apply -p pam-hardening` writes `ENCRYPT_METHOD YESCRYPT`.

### Before re-applying: a host held to a DISA STIG

The DISA STIGs require SHA-512. A host configured to a STIG without FIPS mode
would be moved off it, and a STIG scan run afterwards would fail. The
`--profile` that selects STIG identifiers in reports does not reach the plugin,
so record an exception first:

```toml
[pam.exceptions.ENCRYPT_METHOD]
value = "SHA512"
allowed = true
reason = "DISA STIG requires SHA-512"
```

The same exception keeps any other host on SHA-512 on purpose. See
[password hashing](../reference/pam.md#password-hashing-in-pam).

### What the re-apply does not change

`ENCRYPT_METHOD` decides how a password is hashed when it is next set. A stored
hash keeps its scheme until then. `pam-stored-password-hashes` counts the
accounts whose hash uses a weaker scheme than new passwords get. It needs root,
and it prints a command that lists those accounts on the host itself.

---

## 1.10.0 and earlier: a new plugin reports pending security updates

**Affects** every host. 1.11.0 adds a ninth plugin, `updates-latency`, which
reports pending security updates as a High finding. It also reports package
lists older than seven days and a host where nothing installs security updates
automatically. A host that scanned clean before the upgrade can raise these,
and `hardener scan --exit-code` then exits 1. The plugin only reports: `apply`
changes nothing.

If patching is handled elsewhere, turn the plugin off:

```toml
[global]
disabled_plugins = ["updates-latency"]
```

Or accept single findings under `[updates.exceptions]`, keyed by the finding
id; see the
[configuration reference](../reference/configuration.md#updates-patch-latency-is-reported-never-changed).

---

## A note from the author

This is a tool you install to make a system safer, and in the cases above it did
the opposite. If any of it has cost you anything, I apologise. Known problems
are listed here as they are found, including the ones not yet fixed, so you can
judge the risk yourself.
