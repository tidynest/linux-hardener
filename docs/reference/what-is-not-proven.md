# What This Release Does Not Prove

**Last Updated**: 2026-12-24

This release does not claim to be proven bug-free, and no release of anything
ever has been. It claims something narrower and checkable: every capability it
advertises carries named evidence, and every claim it cannot make is written
down and shipped. [The evidence ledger](evidence-ledger.md) is the first half of
that sentence. This document is the second.

It is written for an operator deciding whether to run this on a host that
matters, and it is organised as the questions such a person actually asks rather
than as a list of internal test-harness limitations. Nothing here is a bug
report: defects already known to affect a shipped release are in
[SECURITY.md](../../SECURITY.md) and [CHANGELOG.md](../../CHANGELOG.md), and open
ones are GitHub issues. What follows is the less commonly published thing, namely
**the places where this tool may well be correct and nothing has ever checked.**

Every figure below was measured rather than remembered, and the two documents it
draws on say how. [The evidence ledger](evidence-ledger.md) records what each
capability's tests actually ask, and grades them: a mock, a real filesystem, or a
live oracle that puts the question to the setting's own consumer.
[The coverage baseline](coverage-baseline.md) records what no test reaches at
all, and warns in its own words that its list is a lower bound, because coverage
cannot see dead code that its own tests cover.

---

## Contents

- [If it breaks my host, can I get it back?](#if-it-breaks-my-host-can-i-get-it-back)
- [When it says it changed something, did it?](#when-it-says-it-changed-something-did-it)
- [Will it behave the same on my distribution, my hardware and my kernel?](#will-it-behave-the-same-on-my-distribution-my-hardware-and-my-kernel)
- [Can I point it at a fleet over SSH and believe what comes back?](#can-i-point-it-at-a-fleet-over-ssh-and-believe-what-comes-back)
- [Can I hand the compliance report to an auditor?](#can-i-hand-the-compliance-report-to-an-auditor)
- [Does every change it makes reach the audit log?](#does-every-change-it-makes-reach-the-audit-log)
- [Does any of this cover the desktop application?](#does-any-of-this-cover-the-desktop-application)
- [Does configuration load in the order the docs promise?](#does-configuration-load-in-the-order-the-docs-promise)
- [What runs automatically, and what needed a person?](#what-runs-automatically-and-what-needed-a-person)
- [What happens when I upgrade from the version I am on?](#what-happens-when-i-upgrade-from-the-version-i-am-on)
- [Keeping this document true](#keeping-this-document-true)

---

## If it breaks my host, can I get it back?

Usually, and here is the boundary of that word.

**A checkpoint stores text.** Restore writes captured content back through
`String::from_utf8_lossy`, so a configuration file holding non-UTF-8 bytes
cannot round-trip, and no test asserts that it can. If a path this tool touches
on your host is not text, its restore is unproven.

**Seven of the eight plugins that apply anything have a rollback reading
written against a real system, and the kernel's is the one to read the small print on.**
`scripts/test/verify-rollback.sh` re-reads kernel sysctl values, `sshd_config`
content and directory modes after a rollback. Section 12A of
`scripts/test/full-test-suite.sh` requires that the audit rules file the apply
wrote is gone, that the whole `/etc/audit` tree diffs identical to its pre-apply
state, and that the compiled rule count came back. Section 12B does the same for
the `systemctl mask` symlink the services plugin leaves. The differential suite
puts an ssh rollback and reload cycle back through `sshd -T`. The same script's
TEST 6 seeds `PASS_MAX_DAYS` in `/etc/login.defs` to shadow's own default of
99999, which the pam plugin's 90-day maximum (`PositiveAtMost`) makes a genuine
violation, and asserts that the apply lowers it, that the rollback returns it,
and that the file comes back byte for byte. TEST 7 does the same for the
firewall, against whichever backend the plugin selects rather than an assumed
one, and asks both the backend's own configuration and **what the host is
actually enforcing**.

**The mac plugin now has one reading, and it is the inverse of every other one
here.** Measured on the development host 2026-08-09, `/sys/kernel/security/lsm`
reads `capability,landlock,lockdown,yama,bpf`: this kernel carries neither
SELinux nor AppArmor, and a container shares the host's kernel. So the
differential suite asks the only question that exists on this machine, which is
whether the apply leaves `/etc/selinux`, `/etc/apparmor` and `/etc/apparmor.d`
exactly as it found them on a host with no MAC system to configure. The oracle
is the kernel's own LSM registry read beside a content, mode and size digest of
that tree, and the registry is a different source from the two securityfs paths
the plugin probes, which is what keeps it from being an echo of the tool.

What that catches is a plugin writing an SELinux configuration onto a host that
has no SELinux. It catches nothing else, and in particular it says nothing
whatever about enforcement.

**Reading mac enforcement back still needs a virtual machine, which is issue
#242.** Loading an LSM policy is host-global, so a container cannot be given the
question: this is not a missing nspawn flag, the way the kernel arm's private
network namespace turned out to be. Where the LSM registry does name a MAC
system, the suite declares these rows unaskable rather than passing them,
because a no-op oracle asserted against a host the plugin is supposed to act on
would be asserting the opposite of the requirement. It does the same where the registry cannot be read
at all.

**No container mounts securityfs, measured on all six booted fixtures
2026-08-09**, which is the same thing the arch container showed under `--pipe`
on 2026-08-08: no AppArmor or SELinux tooling, no `/sys/kernel/security/lsm`, no
securityfs. The first container run of this oracle therefore asked nothing and
declared every row unaskable, correctly and uselessly. So the runner reads the
host's registry and declares it into the container the way it already declares
`HARDENER_DIFF_BOOTED` and `HARDENER_DIFF_NETNS`. The container shares that
kernel, so it is the same fact rather than a second one, and the log names which
source answered. The cost is real and is stated here rather than hidden: this
row now depends on the runner declaring the truth, where before it depended only
on the kernel.

**Read green on five of six fixtures 2026-08-09**, the rows asked rather than
declared unaskable, each reporting `/etc/selinux` unchanged across the apply.
Arch was the sixth and went unasked for a different reason, which turned out to
be a fault in the oracle rather than in the fixture: it required a
configuration tree to already exist, on the reasoning that an untouched absence
compares one absence with another. It does not. A plugin that CREATES
`/etc/selinux/config` on a host with no `/etc/selinux` moves the digest from
empty to non-empty and fails the row, and that is the likeliest way this plugin
could misbehave. The condition is gone, so a host with no MAC configuration at
all is now asked whether one appeared.

**Re-read on all six 2026-08-09, and every fixture now asks the row.** Arch
moved from 94 declared and 12 unaskable to 96 and 10, and the other five did not
move at all, which is what says the change reached the one fixture it was for
and nothing else. Arch's row reports that none of the three paths existed before
the apply and none was created; the other five report `/etc/selinux` unchanged.

**The kernel reading in that script can now fail, and its runtime half is asked
only where a container permits the question.** Both halves used to be
unfalsifiable. The file half recorded an apply that wrote no
`/etc/sysctl.d/99-hardener.conf` as information rather than as a failure, so the
removal assertion could pass over a file that was never written; it now fails
that run at the apply, and separately requires the written file to name the
parameter under test. The runtime half read `kernel.kptr_restrict` and
`kernel.dmesg_restrict` before the apply and again after the rollback and
asserted them equal, which no apply inside a container can move, so it compared
a constant with itself. The probe is now `net.ipv4.conf.all.log_martians`,
seeded below the plugin's target before the apply and read back after the
rollback, with the seed itself asserted so that a seed which did not take fails
rather than quietly restoring the old vacuity.

**That stronger reading has now been taken, on 2026-08-08.** A rolled-back
kernel runtime value has been read off a real system:
`net.ipv4.conf.all.log_martians` seeded to 0, raised to 1 by the apply and read
back at 0 after the rollback, all three asserted. 18 checks, none skipped, none
failing.

It took a one-flag change to get there, and the flag was withheld by a wrong
belief rather than by a limitation. `/proc/sys` inside an nspawn container is
the host's and read-only outside `/proc/sys/net`, and even `/proc/sys/net` is
writable only for a container holding its own network namespace. The one runner
that calls this script did not give it one, so the arm recorded a named skip on
every run and the capability existed without ever being exercised: issue #131.
The runner now passes `--private-network`, **measured** to be sufficient under
`--pipe`, `--boot` not being required despite a code comment and three
documents saying it was. Where the namespace is absent the arm still skips
rather than passing, and the script now exits 2 rather than 0 so that a skip
cannot be reported as a reading.

The seven `kernel.` and `fs.` parameters
`scripts/test/differential-suite.sh` declares permanently unaskable stay
unaskable here: `/proc/sys` outside `/proc/sys/net` is the host's and read-only
whatever the namespace. **So the confirmed reading covers one `net.ipv4`
parameter, and is one parameter rather than a class.**

**None of those readings runs unless a person starts a container.**
`scripts/test/verify-rollback.sh` is invoked by no CI job, and by exactly one
runner, `scripts/test/release-readiness-root.sh`, a root-only batch that was
first run on 2026-08-07. Its rollback suite passed that day, 11 checks with none
failing, reading the kernel config file, ssh and permissions back after a
rollback, with the runtime kernel arm skipped. It was run again on 2026-08-08
with `--private-network`, and passed 18 checks with none skipped: three new ones
for the runtime arm that issue #131 was filed about, and four more for the pam
readback added the same day. A third run the same day added the firewall arm and
passed 21. A fourth added TEST 8 and passed 23, and a fifth added TEST 9 and
passed 26; both are described below. **Five dated runs rather than a habit**,
at 11, 18, 21, 23 and 26 checks: nothing runs this without a person.

**A rollback can now say what it left diverged, and a container run has read
that capability since 2026-08-08**: TEST 8 below, which passed again in the
v1.11.1 release run on 2026-12-20. Kernel and firewall were the first two
plugins to ask their own subsystem after the reload whether the running
host still disagrees with what was restored: a managed sysctl that no surviving
file names, and a `ufw` still enforcing over a restored `/etc/ufw/ufw.conf` that
says `ENABLED=no`, or the reverse. `RollbackResult.rollback_divergences` carries one
row per subject a probe examined, and distinguishes a measured disagreement
(`Diverged`) from a probe that could not answer at all (`Unverifiable`), so an
empty vector means everything checkable came back rather than that nobody
looked. The CLI, the GUI rollback modal and the fleet summary all render it,
the fleet summary as two separate counts. **This is reporting, not
reconciliation.** No rollback behaviour, exit code or `rollback_success` value
changed to add it: nothing is restarted, stopped or re-enabled because of what
the probe found.
`scripts/test/verify-rollback.sh` gained an eighth arm, TEST 8, which removes
TEST 1's own baseline-drop-in workaround so that a surviving file does not name
the seeded parameter, then requires the rollback's own JSON to carry it as
`Diverged`. **It was read green on 2026-08-08, 23 of 23 with none skipped**, on
the arch container, against a musl binary the pre-flight verified against the
working tree. That run is the first time a rollback's own report of what it
left behind has been read off a real system.

A ninth arm, TEST 9, followed on the same day for #140: it names a managed
parameter in `/etc/sysctl.conf` with no drop-in surviving, and requires the row
to come back `Diverged` saying that the rollback's own `sysctl --system` reads
that file while the boot applier does not. It asks three questions rather than
one, so **the suite is now nine tests and 26 checks, read green on the arch
container on 2026-08-08 at 26 of 26 with none failed and none skipped.** The row
it read was `net.ipv4.conf.all.log_martians`, reported `Diverged`.

The 26-of-26 run measured what the kernel probe actually says, which no reasoning
had settled: **15 rows, 12 of them `Diverged` and 3 `Unverifiable`.** The
23-of-23 run had read the same three figures before the `/etc/sysctl.conf` work,
so that work moved no row in this breakdown; the reading quoted here is the one
taken against the post-change binary. The 12 are
not noise. An apply writes one drop-in naming every parameter it moves and the
rollback deletes it, so those 12 parameters really are still hardened in the
running kernel with no surviving file naming them, and every one of them is an
instance of the defect this reporting exists to surface. The 3 are the glob
source row for `/usr/lib/sysctl.d/50-default.conf` and the two managed keys its
patterns could name, `net.ipv4.conf.all.rp_filter` and
`net.ipv4.conf.all.accept_source_route`. That is the narrowing working: the
same file's patterns block those two parameters and leave the other seventeen
attributable, where an earlier draft let one glob anywhere make every parameter
on every systemd host unverifiable.

**Those 12 rows are exactly the case #152 later marked `divergence_expected`.**

That container must be a fresh one, and the runner rebuilds it for exactly that
reason. Run by hand against a container an earlier run has finished with, the
suite reports three failures that are all one artefact: the pre-apply state it
records is the previous run's post-apply state, so the config file it "restores"
is already the hardened one, sshd is already compliant and leaves no checkpoint,
and the checkpoint count is then short. Measured 2026-08-08, and none of the
three was a defect.
Sections 12A and 12B need `scripts/test/full-test-suite.sh` started as root
inside a container with its `--apply` flag; 12B additionally needs that
container booted under systemd, and 12A needs a container no earlier `--apply`
run has touched, or it reports its own reading void rather than passing it.

**All eight plugins that apply anything now answer what a rollback left
diverged (#142), not two,
and three of the answers are a ceiling rather than a reading.** The trait's
default was an empty vector, which this codebase treats as "everything
checkable came back": six plugins were inheriting that claim without a probe
ever having looked, and the default is now deleted so a ninth plugin cannot
inherit the same silence. The ninth, `updates-latency`, answers with an empty
list because its apply changes nothing.

**A row can now also say whether it was expected (#152), and expected does not
mean lesser.** `RollbackDivergence.divergence_expected: Option<String>` carries
`Some(reason)` when the row is the designed consequence of a plugin's own
apply plus a rollback that never starts, stops or writes anything live, and
`None` otherwise. The field has no default, so every construction site,
including a ninth plugin's, has to answer rather than inherit a claim nobody
made. The test is direction, not frequency: expected means the rollback left
the host STRONGER than the configuration it just restored asks for; unexpected
means WEAKER, or means the rollback did not reach what it should have. Two
kernel rows fire on every rollback of a host with a legacy
`/etc/sysctl.conf` and stay unmarked anyway, because they leave the host
weaker at the next reboot, and marking them expected would teach an operator
to skip a row saying their host silently loses a hardening setting. An
expected row can still be `Diverged`; the field says the row was predictable,
not that it is unimportant, and none of the three reporting surfaces hides or
drops it. The CLI and the desktop rollback modal print the rows nothing in the
design produces first, then the rest under an "Expected, by design:" heading
carrying the reason; the fleet `batch rollback` summary changes only the
order, keeping its existing counts.

**`audit-hardening` reports a single `Unverifiable` row naming #242, and that is
a statement about this project's containers, not about the plugin.**
`auditctl` cannot run in any container this project builds at all, measured
twice on 2026-08-10, booted and unbooted. **`mac-hardening` reports nothing at
all in the same containers**, not an `Unverifiable` row: none of them expose
SELinux or AppArmor, so `MacDetection::Absent` is what this probe reads there,
and a host with no MAC system installed has no restored configuration and no
enforced policy for either to disagree with. That is a correct empty answer,
the same one `firewall/divergence.rs` gives for a host with no firewall
backend, not the "everything checkable came back" claim an empty vector
means everywhere else in this file: nothing here was checkable to begin with.
A container that could be handed a detected-but-unreadable MAC system would
still get `mac-hardening`'s `Unverifiable` row naming #242; none of this
project's containers can produce that state either, measured the same way as
`audit-hardening`. Neither row, where either appears, is ever `Diverged`,
because nothing here has been compared against anything. Both plugins mark
their #242 row `divergence_expected`: it is a stated ceiling rather than a
probe that failed, and #242 is what turns it into a measurement. **Read neither
the `Unverifiable` row nor the silence as "this plugin cannot diverge after a
rollback."** That claim was never earned; the only claim earned is that no
container this machine can build lets it be asked, and #242, a real virtual
machine, is what changes that.

**`service-minimisation`'s probe is readable on any booted host and has never
fired against a real divergence.** Unlike mac and audit, its state genuinely
can be read in a container: `systemctl is-enabled`/`is-active` work wherever
systemd is PID 1. What no container this project builds can do is force the
divergence the probe exists to catch. `bluetooth.service`, the one candidate
judged safe to force, was measured 2026-08-10 to go `failed` rather than
`active` when a start was attempted against it, so the probe's `Diverged`
branch is written but has never been exercised against a real one. That is a
narrower gap than mac or audit's, and a real one rather than a formality: the
probe could be silently wrong about a case nothing has ever put in front of
it. Only one of its two `Diverged` arms is marked expected: enabled-but-stopped
is, because `reload_after_rollback` runs `daemon-reload` only and never starts
anything, so a unit `apply` had stopped stays stopped and that is the design
working. Not-enabled-but-running is the reverse case, the host running a unit
its own restored files say should be disabled, and it is not marked: nothing
here explains why the unit would still be running, so it stays in the
unexpected group that sorts first.

**`permissions-hardening` and `pam-hardening` earned their empty vectors
rather than inheriting them, on the strength of a forcing exercise repeated
three times against one distribution in one container.** `/etc/shadow` was
forced to `666` and read back at `600` after the rollback; a line appended to
`/etc/security/faillock.conf` was forced in and read back gone. Both reverted
cleanly on every reproduction. That is strong evidence for the host it was
measured on, and not a proof that covers every distribution or every path
either plugin manages.

**`ssh-hardening`'s probe closes a gap for sshd specifically: a reload that
silently fails to take.** It is not a gap the other seven plugins all shared:
kernel's sysctl probe and firewall's ufw probe already exist for the same
reason, catching a reload that did not take on the running system. sshd had
none of its own, because `reload_after_rollback` restarts it unconditionally
and reports a failed restart only through its own `Err`, never through the
divergence row, so the two paths could disagree with each other with nothing
to say so. Measured 2026-08-10 in a booted arch container: masking
`sshd.service` before a rollback left it reporting `active` both before the
mask and after the rollback's restart attempt, which the probe now reports as
`Diverged`, and a second run confirmed it fires. **This probe has no expected
rows at all**, pinned by a test rather than left as an absence: every row it
can emit is a reload that did not take, which is never the designed outcome of
a rollback, so every row it prints is worth an operator's attention.

**`scripts/test/verify-rollback.sh` now runs as two passes, and only TEST 10
and TEST 11 are work the booted one adds.** The default invocation (unbooted,
under `--pipe`) runs TESTs 1-14, not the nine the 26-of-26 reading above
measured: that reading predates TESTs 10-14 existing at all, back when TESTs
1-9 were the whole suite. TEST 10 and TEST 11 gate on `host_is_booted` and
SKIP in the unbooted pass, because `ssh-hardening`'s and
`service-minimisation`'s probes need systemd as PID 1 to be askable at all,
but TESTs 12, 13 and 14 carry no such gate and run to completion there the
same as TESTs 1-9. A second invocation, with
`VERIFY_ROLLBACK_DIVERGENCE_ONLY` set, runs under `--boot` and covers TEST 10
onward: TEST 10 and TEST 11 are what it makes askable for the first time,
while TESTs 12, 13 and 14 run a second time and their assertions are counted
twice rather than added once. Both were read green on 2026-08-10 and again on
2026-08-11 against `d04de4c4`, with the same figures: **30 passed and 2 skipped
on the unbooted pass (TEST 10 and TEST 11, exactly the two `host_is_booted`
gates above), exiting 2 rather than 0 because a skip must never be recorded as
a clean pass, and 5 of 5 on the booted invocation.** The second reading is the
one that counts, because it is the first since #152 changed what every
divergence row reports; the 2026-08-10 figures were taken before that.

**On a remote host without root, a restore degrades to content only.** The
content write goes through `sudo tee`, but the `chmod`, `chown` and `rm` that
follow it do not, so modes and ownership can fail to come back while the bytes
succeed. Account databases are captured metadata-only by design, which is a
deliberate choice rather than an oversight, and the distinct `ContentAbsence`
discriminant keeps that apart from a read that failed.

**On RHEL, a rollback of the audit apply could end with a file the host never
had. The cause was found on 2026-12-20 and is fixed.** The release-readiness run of 2026-08-19 failed one
check on one distribution: `/etc/audit/audit.rules.prev` was absent before the
apply and present after the rollback. The content is correct, and the assertion
immediately after it passed, reading `audit.rules` back at its original six
lines; what survives is the backup copy, not wrong hardening. The runs that
followed, and how each was read, are kept in
[the closed entries](../plans/archive/2026-12-20-what-is-not-proven-closed-entries.md).

**The failure came back on 2026-12-20, on Rocky 10, and this time it was
measured.** auditd cannot start in a container. The apply's own `systemctl start
auditd` fails, and systemd retries it every 100 ms until its start limit stops
it. On Rocky and Fedora each retry pulls in `audit-rules.service`, a oneshot
`augenrules --load`. In a booted Rocky container that came to five compiles in
the second after the apply returned. The rollback restores in path order, and
one of those compiles landing after it restored `audit.rules` but before it
removed `rules.d/hardening.rules` compiles the hardened set and writes a fresh
`.prev`. The audit plugin's cleanup read which compiled files existed *after*
the restore and kept anything already there, so it kept that one. Driving
`augenrules` in a loop during the rollback left a `.prev` five times in five.
With only systemd's own retries it did not happen once in sixteen tries, since
the window is a few milliseconds wide. That fits a failure seen twice in four
months.

Each plugin's rollback reload is now told which paths the restore removed, and
the audit plugin removes any of those it finds present after its reload,
whoever wrote them back. The same loop against the fixed binary left nothing in
eight tries. The suite also waits for systemd to stop retrying auditd before
section 12A rolls back, so that section reads the rollback rather than the
container's restart loop. **What this does not prove** is a real host where an
administrator runs `augenrules` by hand while a rollback is still working:
anything that writes a path the restore did not remove, and that no reload
looks at, is still outside what a rollback checks.

**One rollback has been read on a real host.** On 2026-12-20 the installed
package, `hardener 1.11.0 (release 2026-12-20)`, was applied and rolled back
on the maintainer's Arch desktop, and 13 of 13 checks passed. The check seeded
its own starting values first. The kernel arm set the host's
`99-hardener.conf` aside and set `log_martians` to 0; the apply raised it to 1
and wrote a new `99-hardener.conf`, and the rollback removed that file and the
reload brought 0 back. The permissions arm set `/etc/sudoers.d` to 755; the
apply took it to 750 and the rollback back to 755. Afterwards the host's own
`99-hardener.conf` was back with the same sha256 as before, and all 18 runtime
values read were unchanged. It covers two plugins on one host, against 1.11.0 rather
than 1.11.1.

What is proven, and is worth stating beside the above: a rollback takes its own
checkpoint before it writes anything, so the undo is itself reversible, and a
rollback aimed at a checkpoint belonging to another host is refused outright by
comparing the stored host key.

---

## When it says it changed something, did it?

For seven of the eight plugins that apply anything there is an answer that does
not come from this tool. The ninth plugin, `updates-latency`, never says it
changed something, because its apply reports one skipped change and writes
nothing. For the eighth, mac, the only answer available on this machine is that it
changed nothing, which is what that host requires of it.

A **live oracle** is the only grade of evidence that can catch a reader and a
writer which agree with each other and disagree with Linux, because it asks the
setting's real consumer: `sshd -T`, `sysctl`, `chage`, `nft list ruleset`,
`systemctl is-enabled`, `stat`. It lives in `scripts/test/differential-suite.sh`
and `scripts/test/full-test-suite.sh`, and both run only inside an nspawn
container, as root, by hand.

| Plugin | Is there an oracle that reads the system back? |
|---|---|
| `ssh-hardening` | Yes. `sshd -T` answers for it, which this project's parser cannot satisfy by agreeing with this project's writer. The best-evidenced plugin in the tree, with one thing about it that no test pins: the crypto allow-lists are intersected with `ssh -Q` at runtime, so which ciphers, key exchanges and MACs your host ends up offering follows its own OpenSSH build and is fixed by nothing here. |
| `permissions-hardening` | Yes, for modes. `stat` is asked about nine paths. Ownership and ACLs are read back by nothing. |
| `firewall-hardening` | Yes, for nftables only. Three rows against `nft list ruleset` in the fixture container from `scripts/containers/nftables-fixture.sh`. The firewalld and ufw backends have mock evidence only. |
| `pam-hardening` | Partly. `chage` and `passwd -S` answer for password ageing, and libpwquality's own `pwscore` answers for password strength. **On a pwquality host no probe password reaches the live PAM stack.** On a host that loads pam_passwdqc instead, as Gentoo does, one does: the differential suite changes a probe account's password with `chpasswd`, which runs the stack's password-change path, and requires a weak password refused and a strong one accepted. That ran on Gentoo on 2026-12-20. A login attempt through PAM to a refusal is still tested nowhere. The apply is also narrower than the name suggests: it writes `/etc/security/*.conf` and `/etc/login.defs`, and it refuses by design to edit `/etc/pam.d/*`, because a malformed edit to the authentication stack can lock every user out. Where a directive is set inline in that stack it overrides the file the apply may write, so the plugin reports the manual edit you must make and marks the run unsuccessful rather than making it for you. The password hashing check (#191) has less behind it than ageing does. The differential suite compares no hashing verdict of the tool's with anything: its only hashing assertion is that the scheme `crypt` writes for a probe account is not weaker after an apply than before, which shows the apply did not weaken the algorithm, not that the scan judged it correctly. Nothing reads the cost back either, although a yescrypt hash carries its cost in its setting string; the cost the tool reports is worked out from configuration and from the host probe. The probe's binary checks were measured on Ubuntu 24.04's real PAM 1.5.3 and libcrypt.so.1 and on Ubuntu 26.04's PAM 1.7.0 binary; the libcrypt.so.2 layout of Fedora, RHEL and Arch is exercised only against fixture trees shaped on their package specifications. RHEL 9's shadow is known to lack yescrypt from its package build flags rather than from a run, and FIPS mode has not been tried on a host booted into it. The order the stack files are looked for in (`/etc/pam.d`, then `/usr/lib/pam.d`, then `/usr/etc/pam.d`) follows Linux-PAM 1.7.3's source and is exercised by mocks only, and the `newusers` service is read because shadow's source sets passwords through it, not because a run showed it. |
| `kernel-hardening` | Only in a container holding its own network namespace, and only for 11 of the 18 parameters the plugin manages. A boot is not part of the requirement: this cell said "a booted container" until 2026-08-09, and `--private-network` under `--pipe` was measured sufficient (#137). |
| `service-minimisation` | Only in a booted container, because `systemctl` needs systemd as PID 1. |
| `audit-hardening` | **No.** See below. |
| `mac-hardening` | **Only for what it must not do.** The kernel's LSM registry says this host has no MAC system, and the suite reads the configuration tree back to prove the apply left it alone. Nothing here reads enforcement. See below. |

**The kernel plugin's ceiling is a property of containers, not of the tests.**
Under `systemd-nspawn`, `/proc/sys` is the host's and mounted read-only, so a
container cannot show the plugin writing a value: a write is refused with
`sysctl: permission denied on key "kernel.kptr_restrict"`. Only `/proc/sys/net`
is remounted read-write, and only for a container holding its own network
namespace, which is why the 11 askable parameters are all `net.ipv4`. The other
seven, covering ASLR, kernel pointer restriction, dmesg restriction, ptrace
scope and the three `fs.` protections, are declared permanently unaskable in the
suite itself and are proven by no live reading anywhere.

**`audit-hardening`'s scan is mock-only and its apply is judged on the
filesystem.** The plugin does ask `auditctl`, at `-l` for the loaded rules and
`-s` for the subsystem's status
(`crates/hardener-plugins/src/audit/mod.rs`), but nothing in this tree ever asks
a real one: every test that reaches those calls hands them a programmed answer
through `MockExecutor`, and no shell script in `scripts/` runs `auditctl` or
`augenrules` at all. So every claim about what this plugin *reports* is the
plugin agreeing with a fixture it was handed. Its apply is better placed, and the common
shorthand that it has no differential evidence is too strong: section 12A of
`scripts/test/full-test-suite.sh` runs the apply on a real host and then reads
`/etc/audit` back, as described in the previous section. What is absent is an
oracle that asks the audit subsystem's own state, so nothing anywhere compares
what the plugin reported against what auditd actually holds. In a container the
apply also fails by design, because there is no auditd for `augenrules --load`
and `systemctl restart auditd` to reach, which is why that section judges the
filesystem and not the exit status.

**The comparison of loaded with saved audit rules rests on a mock (#240).** It
matches category names only, so a saved rule that differs from the loaded one
inside the same category is not seen, and it has not run against a real kernel.
It takes `/etc/audit/rules.d` as the source of the boot rules, so a host that
loads a hand-written `/etc/audit/audit.rules` is told its rules are not saved.
That `augenrules` skips a file whose name starts with a dot was read from one
installed copy of the script.

**The `never,task` finding rests on a mock for the scan and on one host for the
kernel.** The check added for #201 reads `auditctl -l` like every other audit
check, so it too is the plugin agreeing with a fixture it was handed. The kernel
behaviour behind it was measured once, on 2026-11-24, on an Arch host with
kernel 7.3.5 and audit 4.2.1: with the rule loaded, a watched file read by a
process the rule matched produced no event, and the same read by a process it
did not match produced one. That rule carried a filter for a single uid, so the
rest of the machine kept its auditing. Fedora 44 and openSUSE Leap 16.0 ship the
rule with no filter, which was read from what their packages install, and
neither was booted with it, because no container this project builds can run
`auditctl`. What is unproven is the pairing: either distribution's own kernel
under its own default rule. Both forms of the rule reach the same decision in
the kernel's `audit_alloc`, which is a reason to expect the same result and not
a measurement of it.

**The edit `apply` makes to that rule has only ever run against a mock.** Since
#204 the apply comments out a stock `never,task` line in the distribution's own
rules file. Every test of it, the rollback that puts the file back included,
runs on `MockExecutor`, where a write is a map insert and `augenrules --load`
is a canned exit code. No Fedora or openSUSE host has been through it, booted
or not. These follow, and an operator should know them:

- A later run cannot tell whether the reboot happened. The run that makes the
  edit reports itself incomplete. The next one finds no rule on disk and
  reports clean, whether or not the processes that were exempt have restarted.
- The reload takes the rule out of the running kernel because the stock file
  opens with `-D`, which empties the loaded set first. A file that held the
  rule with no `-D` anywhere in the directory could leave it loaded until the
  next boot. The advice to reboot covers that case, and nothing measures it.
- The scan asks the kernel and the apply edits the files. A rule somebody
  loaded by hand with `auditctl`, with no file behind it, has no line for the
  apply to comment out. Since #211 the apply sees it in `auditctl -l` and
  loads the files again. That clears it where a rules file opens with `-D`,
  or where other rules are loaded and the load is retried behind a flush. On
  a kernel holding that rule and nothing else, with no `-D` in any file, the
  load succeeds and the rule stays, and the run fails saying so.
- Only a line that is exactly `-a task,never` or `-a never,task` is edited. A
  rule spelt `-A`, or with a filter or a key, fails the run and stays where it
  is, by design. So does a stock rule where its file, or `/etc/audit/rules.d`
  itself, is a symbolic link.
- A reload that fails is retried by the next run, since #211. A run that
  changes no file reads `auditctl -l` and loads the files when a category has
  no loaded rule or a `never,task` rule is loaded that no file holds. The
  retry is as coarse as the scan: a rule that changed inside a category whose
  key is still loaded is seen by neither. Where `auditctl -l` cannot be read
  the retry does not run, so in a container and without root the old
  behaviour stands. This one was run against a real kernel, once: an Arch VM
  on 2026-12-15, kernel 7.3.6 and audit 4.2.2. A load made to fail left "No
  rules" loaded, and the next run loaded all 22 and the scan raised none. A
  `never,task` rule added by hand beside them was gone after the next run.
  Added to an otherwise empty kernel it survived the load, and the run
  failed naming it. No test in the tree repeats any of this.
- Over SSH as a user who is not root, a rules directory that cannot be listed
  is reported as unreadable, as it is on a local run. The tests of this run the
  listing command in a local shell and feed the parser fixed text. No SSH host
  has been through it.

**`mac-hardening` has an oracle for its no-op case only, and the safety point
below is unchanged by it.** The differential suite proves the apply writes
nothing where the kernel carries no MAC system. Nothing proves what it does
where one exists, which is the whole of its enforcing behaviour. Live
runs of this plugin do exist, and `getenforce` and `aa-status` are reached
through the real executor on any host carrying them, but every one of those runs
judges an exit status, a plugin id or a non-zero duration. None holds what those
tools answer against what the plugin reported, and outside
`crates/hardener-plugins/tests/mac_mock_tests.rs` nothing decides which of the
two systems is present except the host itself. The safety point is this. Section
14 of `scripts/test/full-test-suite.sh` deliberately skips the audit and mac
per-plugin applies inside a container, on the stated grounds that there is no
SELinux or AppArmor there. Section 15 then runs `apply --all`, which carries no
container guard, and `crates/hardener-cli/src/commands/apply.rs` selects **every
registered plugin** under `--all`, all nine of which are registered
unconditionally in `crates/hardener-plugins/src/lib.rs`. So the two applies
section 14 calls unsafe run anyway, one section later, and section 15 now says
so rather than leaving it to be inferred: its check reads the apply's own JSON
result document and fails a run in which any of the eight plugins in its table left no
result, which is what would catch `--all` quietly ceasing to select one. Reading
the tool's account of itself is the whole of what it can do, and no check
anywhere reads the host back after that apply. **If you run
`hardener apply --all`, MAC hardening is included**, on a plugin whose live
behaviour no reading has ever confirmed. `disabled_plugins = ["mac-hardening"]`
in the configuration is how you decline it.

Two later additions to that plugin rest on the same mock. The comparison of the
running SELinux mode with `/etc/selinux/config` has not run on a host with
SELinux. It skips an indented `SELINUX=` line because libselinux does, and no
test here runs libselinux to confirm that. It does not read the kernel command
line, so an enforcing host passes even where `enforcing=0` or `selinux=0` in the
boot loader's settings will stop it from enforcing at the next boot. Check those
settings and `/proc/cmdline` yourself. The meaning of `aa-status` exit code 2, which gives
`apparmor-no-profiles`, comes from its manual page and not from a host without
profiles.

**The audit log cannot show that it is complete.** `hardener audit verify`
walks the hash chain and catches an entry that was edited or reordered, and a
log with entries removed from the front. It does not catch entries removed
from the end. The chain starts from a fixed first value and holds no expected
length and no anchor outside the file, so a prefix of a valid chain is itself
a valid chain. This is pinned by a test,
`an_entry_removed_from_the_end_is_not_detected`, so the limit cannot be closed
or widened without that test changing. The command prints the number of
entries it verified, and comparing that with a count kept somewhere the log's
owner cannot rewrite is the only check available today. An unprivileged run
also writes its log under the user's own data directory, where that user can
rewrite the whole chain from the start. Up to and including 1.10.0 the README
said a deleted entry does not verify, with no exception for the end of the log.

**Nor can it vouch for the fraction of a second in an older entry.** Releases
up to 1.10.0 hashed each timestamp as whole seconds, so in an entry they wrote
the digits after the decimal point can be edited and the log still verifies.
Later entries hash the full timestamp. Old ones cannot be rehashed, and a test,
`a_subsecond_edit_to_an_entry_hashed_by_the_second_is_not_detected`, pins it.

**Nor does it notice a key added to a line.** An entry has a fixed set of
fields, and a key outside that set is dropped when the line is read, so the
line verifies as before. The tool never shows such a key, but someone reading
the file by hand would see it. Measured 2026-12-07 and pinned by
`a_key_added_beside_an_entry_s_fields_is_not_detected`.

**Extending the oracle to the remaining plugins was tracked as
[issue #47](https://github.com/tidynest/linux-hardener/issues/47), closed on
2026-08-13.** Read it for
its reasoning about what each plugin's oracle would need, which is still
accurate. Do not read its counts: its body predates the current suite and says
two plugins are covered, where the compared set is now seven under `--pipe` and
eight in a booted run.

**The label beside a verdict is what its producer states, and nothing checks
it (#240).** Each finding and each clean plugin says whether it read the
running state, the saved config, or both. That word is set by hand where the
finding is built, and no test compares it with what the probe behind it did,
so a check that reads a file and is labelled `Running` would pass every test.
Findings about an SSH directive are all `Saved`, and nothing reads the
configuration the running sshd holds, so an sshd_config edited and never
reloaded is still judged by the file, whatever the daemon is doing.

**`ssh-config-not-reloaded` is a hint at that case and no proof.** It compares
the newest modification time of the files sshd reads with the time systemd last
saw the unit change state. It stays silent about several cases:

- A reload that failed, because that moves the time too.
- A file put in place with an old modification time.
- A drop-in that was deleted, or a file edited behind a symbolic link.
- A host with systemd older than 251, which cannot print the time as asked.

Only mock tests cover it. It has never been compared with a real sshd.

The desktop shows the label on the findings list and in the fleet host panel. A
clean plugin carries none. The text and HTML reports print it, and tests look
for it in the rendered string. For the PDF the tests look at the lines handed to
the PDF library, no test reads the file back, and whether a line fits rests on an
estimate of characters per line.

The GUI test for the findings list, T-FIND-16, reads the mock. It passed on
the host on 2026-12-21 against a release bundle served the way the container
suite serves it, with the rest of `analysis.spec.js` at 29 of 29 and
`contrast.spec.js` at 7 of 7, and it failed as it should when the served mock
gave the SSH finding the wrong source. T-FLEET-12, for the host panel, has not
run at all. Neither has run in the container suite on any distribution, and that
suite's last recorded run is still the one of 187 cases.

**How a PAM setting is read comes from source and binaries, not from logins.**

- How libeconf reads `login.defs` was taken from the source of libeconf 0.5.2
  and 0.7.9 and of Linux-PAM 1.5.1, 1.5.3 and 1.7.1. No test runs a real
  libeconf build.
- Which line `pam_faillock`, `pam_pwhistory` and `pam_unix` obey when a setting
  is defined twice was read from the Linux-PAM 1.7.4 binaries. No container run
  has planted a duplicate.
- That `pam_unix` rejects a number with text after it was read from the
  installed Linux-PAM 1.7.4 and from upstream source. No test runs a real
  `pam_unix`.

---

## Will it behave the same on my distribution, my hardware and my kernel?

**Seven distributions have been run end to end, across five families.** They
are Arch rolling, Debian 13 "Trixie", Ubuntu 24.04 LTS "Noble", Fedora 44,
Rocky Linux 10, openSUSE Leap 16.0 and Gentoo 2.18 on its systemd stage3, all
built by `scripts/containers/create-container.sh`. The last full
cross-distribution run was 2026-12-20 with the containers recreated first: 159
declared, 157 passed, 0 failed and 8 skipped on six of them. On Rocky two audit
rollback rows failed once and passed in three reruns, an audit rollback race
found and fixed the same day (#234); see the rollback section above. Every
result and every per-distribution difference is in
[distribution-validation.md](distribution-validation.md). Five families, not
seven: Ubuntu takes the Debian family, and Fedora and Rocky are both RedHat.
Gentoo is the fifth `DistroFamily` variant in
`crates/hardener-distro/src/lib.rs`, added on 2026-12-20 for the updates
plugin, and it joined `DISTRO_ORDER` the same day, after every suite had
passed on it alone. The cross-distribution suite passed read-only, 117 of 117,
and under `--apply --booted`, 159 declared, 157 passed, 0 failed and the same 8
skips as the others. The differential suite, booted, passed 98 of 98 with
10 rows unaskable, the same ten Arch declares. The GUI suite passed 187 of 187
on Playwright's own Chromium, since Gentoo has no prebuilt one. The package
suite passed 30 of 31 under `--apply`, where the other six pass 29. All seven
skip the desktop binary, which was not built, and the other six also skip the
man page check, their images shipping no `man`. This paragraph said Gentoo's
one skip was the same as theirs until 2026-12-20.

**Twenty distribution identifiers are accepted, and seven distributions have
been run.** `Distribution::map_to_family` in
`crates/hardener-distro/src/lib.rs` matches an allowlist of twenty
`/etc/os-release` `ID` values and returns `UnsupportedDistro` for anything else.
That answer is consulted in two places only: the compliance profile, which
falls back to `Generic` outside the list, and the updates plugin, which then
reports its three checks as unchecked. The other eight plugins never ask which
distribution they are on. They probe for files and tools, so on an unlisted
distribution they scan and apply exactly as on a listed one, which is not the
same as having been run there. Inside the list, family routing means an identifier no container has ever presented takes a
measured family's code path unchanged. **Ubuntu used to be the case worth
naming** and is no longer: it was the release a newcomer is most likely to reach
for with no run behind it, and on 2026-08-07 it got one. Its container was built
by `scripts/containers/create-container.sh ubuntu` and ran the full cross-distro
suite under `--apply --booted` and the differential suite, both passing, with a
dated result in [distribution-validation.md](distribution-validation.md). Linux
Mint, Pop!\_OS, elementary, RHEL proper, CentOS, AlmaLinux, Oracle Linux,
Manjaro, EndeavourOS, Garuda, openSUSE Tumbleweed and SLES are still accepted on
family routing alone, and so is whichever of `opensuse` and `opensuse-leap` the
Leap container does not present, both being in the allowlist. That is
thirteen identifiers no suite has ever run, and the seven every default run
covers.

**No hardware variation is covered and no kernel variation is covered.** Every
container is `systemd-nspawn`, which shares the host's kernel, so seven
distributions on one machine are seven userlands on one kernel. Nothing has been
run on a different CPU, a different kernel version, a different kernel
configuration, a hardened or vendor kernel, a virtual machine of a different
hypervisor, or bare metal other than the development machine. The packages
declare `x86_64` and `amd64` only. The release workflow also publishes
`hardener-linux-aarch64`, a CLI tarball cross-built on an x86_64 runner, which
no suite has ever run.

**Only systemd hosts have been run.** Every test container boots systemd,
Gentoo's included, since it is built from the systemd stage3. The services and
audit plugins act through `systemctl`, and the README lists OpenRC as not
supported yet. No run on any other init system exists.

**Continuous integration adds no variety.** Every job in
`.github/workflows/ci.yml` runs on `ubuntu-latest`, a single distribution on a
single runner image.

**The patch latency plugin has run on one real host and in six unbooted
container images, and no suite asserts what it finds.** `updates-latency` was run through
the built CLI on the Arch development host on 2026-12-19. The same day a
static build of the CLI scanned with it inside the stock images of Debian
13.0, Ubuntu 26.04, Fedora 44, Rocky Linux 10.0, openSUSE Leap 16.0 and Arch,
once as shipped and once after the package lists were refreshed. The
refreshed runs counted between 14 and 57 pending security updates on the five
that label them, and the shipped Debian and Ubuntu images were reported as
having stale lists with the pending check unchecked. That was one run by
hand, in rootless podman, and it is not repeated by anything. Since
2026-12-20 the cross-distribution suite reaches it on all seven distributions,
through its full scan and its `--all` runs, but `scripts/test/full-test-suite.sh`
does not list it in its plugin table and nothing checks its findings. The
differential suite has no row for it. The mock tests replay output captured from the same images.
What is known to be unmeasured:

- **Timer state on a booted system.** `systemctl is-enabled` was asked in
  containers with systemd installed and not running. Whether a booted Fedora
  or Rocky host prints the same words for the dnf-automatic timers is
  unread. The stock Fedora and Rocky images carry no `systemctl`, so the
  plugin's own run there reported the automatic updates check as unchecked.
- **Whether the counts are right.** The plugin's count was not compared with
  a second reading of the same host, such as the advisories the vendor lists
  for that day.
- **Ubuntu's `APT::Periodic::Enable "0"`.** The container image carries it
  and the plugin reads it as automatic updates being off. Where the setting
  comes from, and whether an installed Ubuntu has it, was not established, so
  `updates_automatic_off` on Ubuntu may be reporting the image.
- **openSUSE's unattended route.** None was identified, so the check is a
  manual item there, as it is on Arch and Gentoo.
- **Gentoo on a real host.** The GLSA count and the snapshot age were read by
  hand from `glsa-check` and `metadata/timestamp.chk` in a rootless
  `gentoo/stage3:systemd` container on 2026-12-20, after `emerge-webrsync`
  and with two advisories written for the test. No GLSA in the real tree
  affected that image, so a count above zero has only been seen against
  those two. A repository synced with `sync-type = git` was not tried; the
  developer repository carries no `timestamp.chk`, which the plugin reports
  as unchecked.
- **Audit rules at boot on Gentoo.** `auditd.service` there carries
  `Wants=audit-rules.service`, so enabling auditd, which the audit plugin
  does, should load the rules at every boot even though `audit-rules.service`
  ships disabled. That is read from the unit files of `sys-process/audit`
  4.2.1, not seen: no auditd can run in a container, so the reboot check on
  2026-12-20 showed only that the firewall persisted. It did, with Gentoo's
  own `nftables.service` loading the hardened table after the reboot.
- **A dnf run without root on Fedora.** Every dnf reading was taken as root.
- **An Arch upgrade that leaves no `starting full system upgrade` line.**
  The age is read from that line in `/var/log/pacman.log`. A front end that
  upgrades without writing it reads as never upgraded, and an upgrade that
  was started and then abandoned reads as done.
- **The seven day limit.** It is the maintainer's decision of 2026-12-19 and
  has not been compared with any guide.
- **Compliance.** No control in any of the ten catalogues is mapped to these
  findings, so a report does not change with them.
- **The remote path.** Over SSH the plugin has mock evidence only.

---

## Can I point it at a fleet over SSH and believe what comes back?

This is the section to read hardest, because almost nothing in it runs unless a
person boots a container first.

**One happy path per fleet verb, and not one of them runs by default.**
`crates/hardener-cli/tests/batch_ssh_integration.rs` holds a single test each
for `batch scan`, `report`, `apply` and `rollback`, all four `#[ignore]`d behind
a live `SSH_TEST_HOST`. That is the only live evidence any of the four fleet
verbs has. A green reading from that file used to be indistinguishable from not
running it, because each test opened with an early return when the variable was
unset and the run then printed `test result: ok. 4 passed; 0 failed` having
reached no host at all. It now aborts with `SSH_TEST_HOST not set` instead,
matching the two SSH suites in `crates/hardener-core` and
`crates/hardener-plugins`, so the output can be believed. What that fixed is
whether you can read the result, not how much of the fleet path was exercised:
four happy paths, against one container, started by hand.

**Nothing that touches a wire runs by default or in CI.** Of the 47 tests the
workspace suite skips, 29 need `SSH_TEST_HOST` and a booted fixture from
`scripts/containers/boot-ssh-test-container.sh`. A regression in the SSH
transport is therefore invisible to `cargo test`.

**The 94 in-crate `batch` tests never hold a connection.** They are target
parsing, output shaping and refusal policy over fixtures. Multi-host behaviour
against real hosts, partial failure part-way across a fleet, and a privilege
refusal from a host that genuinely refuses are unproven against anything live.

**`run_fleet_scan`, the desktop's own fleet path, is still entered by no test,
but most of what it decides no longer lives inside it.** It is a
`#[tauri::command]` opening one SSH connection per host, so nothing reaches the
command itself without live SSH, and unlike the CLI's four fleet verbs it has no
`#[ignore]`d live test standing ready for a booted fixture. Of its 126 lines,
five need a socket. On 2026-08-22 the rest moved into `fleet_targets`,
`ssh_config_for` and `attach_compliance`, and all three are covered by
`src-tauri/src/commands/fleet_tests.rs` over `MockExecutor` and plain fixtures:
the profile map keyed by inventory name and by full ad-hoc target, the
precedence of a saved host over an ad-hoc target spelling its name, the
`host_key_checking` to `KnownHosts` mapping, the identity each host's generator
is handed, which is what makes a host-targeted exclusion apply to the right row,
and the gate that leaves a failed host with no posture at all. What is still
proven by nothing is the wiring: that the command hands those three the right
arguments, and that `SshExecutor::connect` and `detect_host_profile` behave over
a real connection. `local_exclusions()`, the read that loads the operator's
declared-not-applicable set, is called only from the command body and is entered
by no test.

**That paragraph used to end by saying a mutation in any of those decisions
would leave the whole workspace suite green. One already had.** The flatten
written by hand in that body counted 38 passing CIS controls for a fleet row
scanned with a single plugin, the same 38 a row scanned with all eight counted,
because a plugin that reports nothing leaves nothing for the generator to mark
unassessed and its controls pass on the silence. The fleet path now flattens
through `flatten_scan_results`, the same call the local compliance tab makes, so
a plugin missing from a row contributes an unassessed entry: the one-plugin row
counts 10. The defect is fixed and asserted. The general point is the one worth
keeping, that a function body no test enters is where this happens, and that a
copy of logic that already exists elsewhere is where it happens first.

**Whether a plugin can error at all on a remote host is unproven, and the arm
that handles it is asserted only in isolation.** `scan_with_executor` now
records a plugin whose `scan` returns `Err` as a failed result rather than
dropping it, which is what both local scan paths already did. No fixture reaches
that arm: measured over a `MockExecutor` stubbing nothing, all nine plugins
return `Ok`, three of them carrying `scan_success: false` because the host is
too bare to assess rather than because anything failed. The `Err` arm is a
transport failure part-way through a host, and nothing short of a live
connection that drops mid-scan produces one. What is asserted is the rule in
isolation, that `recorded_scan` turns an error into a failed result carrying its
message, and separately that a bare host still yields nine accounted rows and
not six.

**The remote executor's own default coverage is four tests of nineteen.** Three
assert configuration shape and description formatting, and the fourth checks
that attaching to a control socket nobody opened fails. The other fifteen are
`#[ignore]`d behind `SSH_TEST_HOST`.

**What the remote executor says about a missing path has met a local shell
only.** The existence probe, the metadata probe and the `find -H` listing are
tested by running the same command line in a local shell with GNU tools, and by
feeding their parsers fixed text. None has been tried against a remote host as a
user who may not reach the path, nor against a `stat` or `find` that is not GNU.

**`--ssh-control-path` has one live test, and it is `#[ignore]`d.** The flag
runs every command over a ControlMaster socket the operator opened, as the
account that opened it. `test_ssh_executor_attach_runs_over_an_open_master`
needs both `SSH_TEST_HOST` and `SSH_TEST_CONTROL_PATH`; by default only the
refusal of a socket nobody opened runs. `batch` refuses the flag and the
desktop does not offer it, so a fleet run reaches a second-factor host only
through a `Match` exemption.

**The refusal of an apply without a checkpoint has met only mocks.** Since
2026-12-24 such an apply changes nothing. A unit test asks every plugin that
writes, once with no checkpoint manager and once with a store that cannot save,
and compares the host before and after. No real host with a full disk or a
read-only `/var/lib/linux-hardener` has been tried, and neither has the
desktop's own page. Unit tests cover the entry that page reads and the text it
shows. With the second factor
asked for, the SSH plugin still stages its candidate files in `/tmp` ahead of
the checkpoint, and removes them again.

**The fresh login check after an SSH apply (#238) is proved live on seven
containers, by a suite a person starts.** `scripts/test/login-check-suite.sh`
runs three cases per distribution against real sshd: a `DenyUsers root` drop-in
that the apply's own restart loads, which must fail the apply; sshd down when
the apply starts, which the baseline login must wait out; and a clean ssh plus
firewall apply, which must pass. It passed 21 of 21 on 2026-12-21. A build with
the retry disabled failed the refused case and nothing else, so that case can go
red. It needs sudo and recreates every container, so nothing runs it by default
or in CI. What it does not cover:

- **A host that asks for a second step after the key.** The classifier reads the
  server's partial-success line from `ssh -v`, and that line was measured on
  this machine's OpenSSH 10.6p2 client only. Every suite run also used that
  client, since the login runs from the host. A client that words the line
  differently would still warn, but with the wrong reason: that the host offers
  the account no key login at all, when the key was in fact accepted.
  The suite has two cases for a second step, on arch only: One a person has to
  answer, and one sshd refuses root. They are written and have not been run, and
  the 21 above do not include them.
- **A local apply.** It only warns. No loopback login is made, because it would
  not cross the firewall the way a remote one does, so nothing checks a local
  apply at all.
- **`batch apply` against a host whose login already fails.** Its report shows
  the judged result only, so a baseline that failed and a later login that
  worked leaves no trace in a fleet report. `apply --ssh` warns before it
  starts; the fleet path has no moment before the apply to warn in.
- **The desktop's Login cell** is asserted over the GUI mock
  (`gui-tests/tauri-mock.js`), not over a real fleet apply.

**The timed rollback (#239) has unit tests and no run on a real system yet.**
`apply --confirm-within` arms a transient systemd timer for each checkpoint the
`ssh` and `firewall` plugins take, and `hardener confirm` stops them. The unit
tests pin the arguments `systemd-run` is given, each refusal, and what `confirm`
does with systemctl's answers, all against a mock. Three properties of systemd
itself were measured by hand on systemd 262 on 2026-12-21, with harmless user
units: a transient timer armed this way waits and can be stopped; two that
come due together run one after the other when the second is ordered `After=`
the first and both are `Type=oneshot`; and a timer that has run out still
reads `active` while its service reads `activating`, which is why `confirm`
asks for the service's state before it stops a timer. What is not proved:

- **That the timer's rollback restores access.** `scripts/test/timed-rollback-suite.sh`
  cuts the root login on purpose in a booted container, through sshd and
  through the firewall, and waits for it to come back. It is written and has
  not been run on any distribution.
- **Older systemd.** The hand measurements used systemd 262. RHEL 9 ships 252,
  and the suite is what would show a difference.
- **A host without systemd.** The apply refuses before writing anything, by
  asking for `/run/systemd/system` and `systemd-run`. That is unit-tested only,
  because every test container boots systemd.
- **An apply over `--ssh`.** It is refused, not covered: the checkpoint is kept
  on the operator's machine, so nothing on the remote host could restore it.
- **A plugin that errored before it reported a checkpoint.** No timer can name
  a checkpoint the command never learnt, so the apply warns and that plugin's
  changes have no timed rollback.
- **Changes made outside `hardener` during the window.** The rollback restores
  what the checkpoint holds and nothing else.
- **A confirm in the instant the window ends.** `confirm` reads the service's
  state and then stops the timer, as two commands. A rollback that starts
  between them is reported as confirmed. The gap is one `systemctl` call wide.

Two things bound the risk rather than adding to it. Authentication is key and
agent based with no password path anywhere in the code, so there is no password
handling to get wrong. And `batch apply` and `batch rollback` are dry-run by
default and privilege-probe every host under `--execute`, so an unprivileged
host fails in isolation rather than half-way through.

---

## Can I hand the compliance report to an auditor?

The honesty guarantee is real and its foundation is a declaration rather than a
measurement.

**A control no plugin covers is reported as Manual Review and never as a Pass.**
That is asserted directly, and it is the property that stops a report claiming
compliance the engine never measured.

**A control no plugin *reached on this host* is a separate rule, and it is the
one that broke.** Coverage is declared statically, so a plugin that declares a
control but never ran leaves that control with no finding against it, and a
control with no finding and no unchecked entry passes. What stops that is the
flatten, which contributes an unassessed entry for a plugin missing from the
results.

Until 2026-08-23 that flatten sat in `hardener_plugins::scan_outcome`, in front
of the generator, so the rule held only where a caller remembered to go through
it. On 2026-08-22 the desktop's fleet path did not. All six sites building a
`ReportGenerator` were traced by hand that day and each fixed, and **nothing
enforced it for a seventh.** A validator was considered and not written, because
deciding whether a call's arguments came from an approved flatten needs to
follow bindings through pass-through functions, and a regex that guesses would
either miss the case or need enough exemptions to stop meaning anything.

**It is now structural.** `ReportGenerator::generate` takes raw per-plugin scan
results and flattens them itself; the scoring pass beside it is private. There
is no flattened pair a caller can hand to scoring, so a seventh site cannot get
this wrong the way the sixth did. The rule's own tests live with it in
`hardener-compliance/src/scan_evidence/tests.rs`, and both front ends keep the
behavioural tests they had:
`flattening_no_results_leaves_every_plugin_unassessed` for the desktop's local
path and `a_fleet_row_cannot_pass_a_control_the_scan_never_assessed` for the
fleet column. Deleting the absent-plugin loop fails eight tests across three
crates, including both of those.

**What that does not cover.** `scan_evidence::flatten` is still public, because
`batch scan` publishes the flattened pair as JSON and never builds a report. A
caller can therefore still flatten by hand for output purposes and get it wrong;
what it cannot do is score the result, which is where a wrong answer became a
false `Pass`. The seal is on the scoring path, not on the flatten.

**Coverage is declared by each plugin's own `coverage()` function.** The
guarantee is therefore exactly as good as those declarations: a plugin that
over-declares turns a Manual Review into a Pass, and nothing in the compliance
crate would notice. The curated catalogues are CIS and ISO 27001:2022; the other
eight frameworks are derived from coverage, so a mapping error in a derived
framework is a data defect no test can see.

**ISO 27001 cannot score above 11.8 per cent, on any host, at root.** Measured
2026-08-18 on the arch capture host with a privileged scan: 93 controls, 11
assessable, 82 `ManualReview`. The ceiling is `11 / 93`, so that row can never
leave the critical colour band however well a machine is hardened. This is a
*measured* ceiling and not an inference from the catalogue's size: an
unprivileged run of the same scan left 86 unassessed, and root moved only four
of them, which is what separates the two causes. The 82 are Annex A controls
about policy, personnel, supplier relationships and physical security, and no
configuration scanner can assess them; adding plugins raises the ceiling only
as far as the technological subset of Annex A reaches.

**The comparison the dashboard invites is therefore not one the numbers
support.** A curated framework's denominator is the whole published standard
and a derived framework's is only what the engine assesses, so ISO 27001's 8.6
per cent and SOC 2's 60 per cent from the same privileged scan are answering
different questions. The per-framework row states its unassessed count beside
the score, which makes each row honest read alone; nothing stops a reader
ranking one row against another, and on this evidence a ranking would be wrong.
Whether curated and derived frameworks should share one list, one colour scale
or one screen is an open design question, recorded here rather than decided.

**SOC 2's unassessed controls were entirely a privilege artefact**, by
contrast, and the same run proves it: 3 of 5 `ManualReview` unprivileged, 0 of
5 at root, with both failures unchanged. So an unassessed count is not one
thing. On a derived framework it usually means a check could not run; on a
curated one it usually means no check exists. The report's coverage note
distinguishes them only in the first case.

**Two of the four text formats are now parsed back by a reader. HTML and PDF
are not.** The JSON goes through `serde_json::from_str` and is asserted by path
rather than by substring, and the CSV goes through an RFC 4180 reader written
in its own test file, which is pinned on five known documents before anything
is judged by it. The HTML is still handed to no parser, and the PDF row still
checks only that the output starts with `%PDF-` and exceeds 1000 bytes, so a
structurally invalid document of either kind that no viewer could open would
still pass.

**What the substring assertions could not see, measured rather than argued.**
Dropping `escape_csv_field` from the title column left every existing test in
`output/csv/tests.rs` green while a title containing a comma shifted Status and
Finding Count one place right, which is precisely the positional read
`CSV_HEADER`'s own comment describes. Flattening `report_summary` to the top
level of the JSON left every existing test in `output/json/tests.rs` green
while breaking the documented shape for every consumer. Both mutations were
applied and watched, and in each case only the new parse-back test went red.

**The entry point every real consumer calls was entered by no test, and it was
losing data.** `ReportFormatter::format_all` is the multi-report path used by
`hardener report`, the report wizard and the desktop. Nothing entered it, and
underneath it all five binary-output sites wrote `format_bytes(&reports[0])`:
an operator selecting three frameworks and exporting PDF received the first
one, with the other two dropped and nothing said, while the same selection
through text, JSON, CSV or HTML carried all three. The same index panicked on
an empty set, which `parse_frameworks` in the desktop can produce because it
drops unknown framework identifiers silently.

`format_all_bytes` on the trait is what those five sites call now, and the PDF
renderer overrides it to draw every report into one document, each framework
starting its own page. An empty set yields a contentless but structurally valid
PDF instead of an index panic. Reverting the override to `generate_pdf(&reports[0])`
fails both new tests, which is how the fix was believed.

**Reading `format_all` for the PDF fix found a second thing wrong with it.**
The default joins whole rendered documents with a blank line, which for HTML
meant one `<!DOCTYPE html>`, `<html>`, `<head>`, `<body>` and copy of the
embedded stylesheet per selected framework, all in one file. This one loses no
data, and a browser recovers from it and shows every framework, which is why it
survived: the substring assertions were right that the content was all there.
It is still not a document any parser, validator or archive tool would accept,
and an auditor's toolchain is likelier to be one of those than a browser. The
HTML renderer overrides `format_all` now, and `format` goes through it over a
one-element slice, so a single-framework export is unchanged. Reconstructing
the old behaviour exactly fails the new test at two document type declarations
against one, and fails nothing else.

**What is still uncovered here.** `compare_control_ids`, the comparator
ordering controls in every rendered report, is still reached by nothing per the
coverage baseline. `format_all` is entered by tests for JSON and HTML; text and
CSV inherit the default implementation, correctly, and no test drives it
through them.

**A scope exclusion typed into `config.toml` by hand produces no audit entry.**
`hardener scope exclude` writes the `[compliance.not_applicable]` table and
files a signed entry beside it saying who raised the score, when and on what
grounds. The same table typed into the file by an editor is honoured by the
generator identically, and nothing logs it, because no code ran. This is a
property of the mechanism rather than a defect in it: any configuration key an
operator can write by hand has the same shape, and a config file is not a
tamper-evident record. The rendered report does list the controls an exclusion
removed from the denominator, so the effect is visible in the artefact; that is
a mitigation and it is not the log. An estate that needs the log has to reach
the declarations through the verb, and nothing in this tool enforces that.

**The report names the controls an exclusion removed from the score and never
says why any of them was removed.** Every format marks such a control `N/A` in
its per-control table, the text report gives them a "Not applicable" listing of
their own, and the score line states that exclusions are in force, so the effect
is visible. The reason the operator gave is in none of it. It lives in the
`[compliance.not_applicable]` table and in the audit entry `hardener scope
exclude` files beside it, and `ControlResult`, which is what a rendered report
carries, has no field to put it in; adding one is a change to a type the
backend, the compliance renderers and the desktop all share, and it was judged
out of scope for the branch that added exclusions rather than attempted. The
practical shape of the gap is this: an operator can reduce the denominator of a
compliance score, and the artefact an auditor is handed lists the controls that
left it and offers no justification for a single one of them. **The information
is not lost, it is in the wrong document.** The audit log holds each reason with
the person who declared it and the date, so an estate that reached its
declarations through the verb can produce them; the report does not, and does
not say where to look.

**An inert exclusion is flagged in the log, but only as a boolean.** Only CIS
and ISO 27001:2022 have a curated catalogue; for the other eight frameworks the
catalogue is derived from live plugin coverage at report time, so every control
in it is one the engine assesses and the generator settles it before reaching
the arm that would honour an exclusion. `hardener scope exclude` still writes
such a declaration and still audits it, with `W  ...` on stderr saying it will
not take effect. The entry carries `takes_effect = false` beside it, inside the
hash chain, so the log alone distinguishes an inert declaration from an
effective one; both directions are asserted, including that a curated framework
gets no such key. What the entry does not carry is the advisory's own text,
which names the reason the catalogue cannot honour the control. An operator who
redirects stderr, or who reaches the verb over IPC, gets the flag and not the
explanation.

---

## Does every change it makes reach the audit log?

**A desktop config change lands in a chain the host's auditor does not read.**
Every configuration write in this project now goes through one writer that files
its own entry, the CLI's four and the desktop's three alike, and a write that
records nothing does not compile. Where the entry lands is still chosen by uid:
root writes `/var/log/linux-hardener/audit.log`, everyone else writes
`$XDG_DATA_HOME/linux-hardener/audit.log`. The desktop's own writes, the
scheduler section and the two host-inventory commands, run as the desktop user
and do not escalate, so their entries are in that user's chain and not the
host's. An auditor reading `/var/log` sees the exception and scope entries,
which reach it through `pkexec`, and none of the three above. **Nothing is lost
and nothing is unrecorded; it is in a second file, per user, and no tool in this
project collects the two together.** Making the desktop escalate to record its
own settings would be a worse trade than the gap.

**`hardener systemd generate --output-dir` writes files and records nothing,
deliberately.** `install` and `uninstall` both go through the shared writer now
and file an entry each way. `generate` does not, because it writes to a
directory the operator named on the command line rather than to a systemd unit
path: it produces units for inspection, and nothing it writes runs. If a future
change lets `generate` target a live unit directory, that reasoning stops
holding.

**The wiring in `install` and `uninstall` is one definition now, and two of its
three answers are still untested.** Those two verbs each spelled out
`LocalExecutor::new()`, `dirs::home_dir()` and
`nix::unistd::Uid::effective().is_root()`, six literals in two triples that
nothing held in agreement. An `uninstall` reading a different home from the
`install` that wrote the units would have reported removing nothing, correctly
and uselessly, against a directory the units were never in. `LocalTarget::current`
resolves all three once.

**`dirs::home_dir()` and the root check are not covered and will not be.** Each
is one standard call, and a test of either could only compare it against another
spelling of the same question: `geteuid() == 0` against
`Uid::effective().is_root()` asserts nothing about whether the right question is
being asked. Driving them would mean moving them to `main.rs`, which relocates
the two lines rather than covering them. They are named here instead.

**The suite wrote real audit entries into the operator's own log until
2026-08-24, and four modules keep the shape that allowed it.**
`exception::add` and `remove` each had a no-argument form beside an `add_at`
form compiled for tests. Five call sites in `exception/tests.rs` reached for the
short name, so every `cargo test --workspace` filed four genuine exception
entries, an add and a remove for `ssh:PasswordAuthentication` and
`audit:auditd-present`, into `$XDG_DATA_HOME/linux-hardener/audit.log`. 126 had
accumulated by the time it was found. The short forms are gone and the logger is
now a parameter, so the leak cannot be reached by forgetting a suffix.

**No command in `hardener-cli` resolves its own audit logger any more.** All
eleven that file entries take an `Option<AuditLogger>`, and `main.rs` supplies
it: `exception` add and remove, `scope` exclude and include, `checkpoint`
create, delete, repair and rollback, `apply` run, `batch` apply and rollback
through their options structs, and `systemd` install and uninstall. The rule is
checkable rather than remembered, which is the point:

```
git grep -c 'get_audit_logger[(]' -- crates/hardener-cli/src
```

answers `main.rs:13` and names no other file. A command that grew its own
resolution would show up as a second file in that output.

**Both oddities in that pattern are load-bearing, and two earlier spellings had
to fail to find them.** Without the paren, it matches every doc comment
discussing the rule as readily as every call: 21 lines across 5 files, 8 of them
prose, which reads at a glance as the rule being broken in `exception.rs`,
`scope.rs` and `systemd.rs`, where it holds. With a plain `()`, it matches the
line in `commands/state.rs` that writes the command down, so the check reports
its own documentation as a second call site. The character class matches a
literal `(` without being one.

**It is checkable, not enforced.** Nothing runs that grep. No validator asserts
it and no test fails if a twelfth command resolves its own, because what a test
would have to observe is a write to a path outside the temporary directory it
controls, and it has no way to see one. The measurement that stands in for it is
crude and was run: `cargo test --workspace` leaves
`$XDG_DATA_HOME/linux-hardener/audit.log` byte-identical, checked by line count
before and after.

**Nor is any of this defended against being undone.** Reverting means restoring
a no-argument form, and no assertion anywhere would notice. The seal is the
signature, and the only thing holding it is that there is no second spelling.

**`hardener systemd status` still spawns `systemctl` itself.** It was left
alone deliberately: it already captures rather than inheriting, its decision
about which stream holds the answer is asserted by `status_report`, and moving
it to the executor would change `exit_code` in the JSON envelope from a
nullable field to an always-present number for no coverage gained.

**All three of the desktop's writes are observed reaching the file and the
log.** Each command reads both its target path and the audit log path from the
process environment, and moving environment variables under `cargo test`'s
threads is the race that put
`crates/hardener-core/tests/inventory_shared_path.rs` in its own binary, so in
each case the part that edits and writes takes both as arguments:
`write_scheduler_config`, `upsert_host` and `remove_host`. Six tests in
`src-tauri/src/commands/config_write_detail_tests.rs` drive them against a
temporary config, inventory and log, and read back both the file and the entry.

**What remains uncovered is which path each command picks.**
`writable_config_path` and `inventory_path` resolve from the environment, and a
test that moved it would be the race above. So a change that sent a write to
the wrong file would still pass: every test here would watch it arrive at the
path it was handed. The two resolvers are one line each and are read by nothing
else, which is the whole of the argument that this is a small gap rather than
no gap.

**`inventory::save_audited_to` exists so those tests can name a file.** It is
public and takes an arbitrary path, which the module otherwise refuses: the
`save_to` that used to sit beside it was removed for taking a path *and*
writing it unaudited with a bare `std::fs::write`. This keeps the mandatory
audit descriptor and the atomic write and gives up only the location, and every
production caller still goes through `save_audited`, which resolves
`default_path`. **A second production answer to where the inventory lives would
not fail any test**; it would show up as a call to this function outside a test
module.

---

## Does any of this cover the desktop application?

No. This is the largest single hole in the release's evidence and it is stated
here rather than left to be inferred.

**The evidence ledger has no row for the desktop.** Its Tauri IPC surface and
its Leptos frontend are covered by nothing in that table, so no claim in it
should be read as a claim about the graphical application.

**Continuous integration runs both crates' tests.** Since 2026-08-29 the test
job in `.github/workflows/ci.yml` builds the frontend with `trunk build` and
then runs a plain `cargo test --workspace`, both desktop crates included.
`hardener-ui`'s tests run on the host target, not as WASM. Other jobs still
carry `WORKSPACE_EXCLUDE`, and the desktop and wasm-check jobs lint the two
crates on their own.

**`src-tauri/src/commands.rs` was the single largest uncovered file in the
workspace**, at 26.60 per cent line coverage with 1115 lines missed across
thirty-two command bodies. The percentage and the missed-line count are the
2026-08-14 coverage reading. On 2026-08-29 (`164fe1f9`) the file was split into
the `src-tauri/src/commands/` tree, where nine files carry the same 32
`#[tauri::command]` functions. Its neighbour `src-tauri/src/validation.rs` reaches 91.39
per cent, so the split is clean and deliberate: the pure validation layer is
tested and the command bodies that need a Tauri runtime and `pkexec` are not.

**The desktop's largest untested file gave up a defect the moment a decision
was lifted out of it.** The coverage baseline's reason is true
of the parts which talk to the runtime, and it had been quietly extended to the
decisions those bodies make. `validate_config` decided which plugins a chosen
config file enables, and reported a set built from each section's own `enabled`
flag while scan and apply gate on `is_plugin_enabled`, which also reads
`global.disabled_plugins` and the `global.enabled_plugins` allow list. A file
naming one plugin in its allow list was reported to the operator as running
eight.

**Not every command in that file carries the same risk, and the split is
checkable.** Of the 32, seven reach the CLI through `run_privileged_command`,
`Command::new` or `run_fleet_mutation`, and a command that shells out to
`hardener` inherits the CLI's rules and cannot disagree with them:
`add_policy_exception` builds its argv through `exception_add_args`, which has
its own tests, and `remove_policy_exception` is a pass-through. The remaining
25 decide something in-process, and that is where a desktop answer can drift
from the CLI's. All three defects found in this file, the fleet flatten in
August, the plugin count above and the mode string below, were in-process
decisions. The count is a filter rather than a proof: it comes from matching
three call shapes, so a command reaching the CLI by some other helper is
miscounted as in-process.

**The third one drifted from the rollback rather than from the CLI, which the
split does not describe.** `get_checkpoint_detail` decides in-process and was
read on 2026-08-26 for that reason, and what it disagreed with was not the CLI
at all: `hardener checkpoint show` prints no mode in text output and serialises
the raw `u32` in JSON, so there was nothing there to disagree with. It
disagreed with `restore_file_state`. `file_permissions` holds the whole
`st_mode`, and the expander printed it unmasked under a column headed
"permissions", so a file captured at 0644 read `100644` and a directory at 0755
read `40755`. The number shown was not the number the rollback would `chmod`,
in the one view whose purpose is to say what a rollback will do.

The lesson generalises past this file: **the reference an in-process decision
must agree with is whoever else reads the same row, and that is not always the
CLI.** Both readers now go through `FileState::restore_mode_string`, and the
test asserting they agree compares them to each other rather than to a literal,
because a literal would prove only that the desktop matches a literal.

`test_notification`, read the same day, has no second reader at all:
`send_test` has exactly one non-test consumer in the tree and it is that
command. Where there is no counterpart, the reference is the data itself, and
the summary was discarding two things out of it. It dropped
`NotificationResult::channel`, which both notifiers populate and the webhook
one populates per endpoint, so four configured channels produced
`Failed: connection refused` and named none of them. It also collected the
reasons with a `filter_map` over `error`, which drops a failure it cannot
describe, and dropping the only failure empties the list, which is the branch
that reports success.

**`export_compliance_report` is the one that did disagree with the CLI, and it
was found by reading the CLI first.** The desktop's path resolution is
character-for-character the expression at `report.rs:165`, which reads as
agreement and is where a comparison would ordinarily stop. Fifty lines further
down that file is `refuse_extension_that_contradicts`, added because
`report --output report.json` under the default text format wrote a text report
into a `.json` file and exited 0. Three CLI callers use it. The desktop had
none, so choosing PDF and typing `audit.json` produced a PDF named `audit.json`
and reported it saved.

The lesson is about where a comparison ends. **Matching the line is not
matching the behaviour**: the CLI's guard is not at the site the desktop
copied, it is upstream of it, and reading only the copied line finds nothing
wrong. The shared piece is now `OutputFormat::contradicted_by`, the decision
alone, because the sentences cannot be shared: the CLI's names `--output` and
there is no flag in front of a desktop operator to correct.

**`connect_remote` gave a fourth answer to the same question.**
`RemoteConnectionStatus::Connected` carries the user the desktop banner shows
at `hosts_page.rs:156`, and `connect_remote` filled it with
`profile.user.clone().unwrap_or_else(whoami::username)`. The same connection
files its checkpoints under `SshExecutor::description()`, which for a profile
naming no user calls `resolve_ssh_user`, which runs `ssh -G` and takes the
`user` line the operator's `~/.ssh/config` produces, falling back to `root`
rather than to the local account.

So a profile with no user against a host whose `~/.ssh/config` block says
`User deploy` connected as `deploy`, filed every checkpoint under
`ssh://deploy@host:22`, and told the operator they were connected as their own
local username. Neither string was wrong on its own; they were answers to the
same question from one connection, and the one the operator read was the one
that is not load bearing.

**Fixed with an accessor rather than a second resolution.**
`effective_ssh_user` is the user half of `checkpoint_host_key`, which now
frames it rather than resolving separately, and `SshExecutor::effective_user`
passes the same two fields `description` passes. A second call to
`resolve_ssh_user` from the desktop would have been the tempting shape and the
wrong one: it agrees wherever ssh answers and disagrees only in the fallback,
`root` against the local username, which is correct on every machine that can
run ssh and wrong exactly where nothing else works either. That is the narrow
failure that survives longest.

**The agreement test passes under the mutation, and that is the point of the
other three.** `the_key_is_the_effective_user_framed_by_the_format` asserts the
two halves match; replacing the resolution with `user.unwrap_or("bakri")`
leaves it green, because both halves move together. Four tests go red, and all
four assert against a literal. A test that two things agree cannot notice them
agreeing on the wrong answer, which is why it is written beside literals rather
than instead of them.

Removing the guess left `whoami` with no caller. It was in the workspace
manifest for `src-tauri` alone, and both entries are gone.

**That second one is not reachable and is recorded anyway.**
`NotificationResult::failed` is the only constructor setting `success: false`
and it always records a reason, so no row in the tree takes that path. The
fields are `pub`, so it is a property of today's call sites rather than of the
type, and the failure direction is a channel that did not deliver being
reported as one that did. Two tests pin it. Both go red on the old reduction
at `assertion failed: !verdict.success` rather than on a message comparison,
which is the distinction worth keeping: the message was wrong, the verdict was
inverted.

It also measured something about the restore path. Narrowing that mask to
`0o777` leaves **all 146 `hardener-state` tests green** while every rollback
strips setuid, setgid and sticky from every binary it restores.
`the_setuid_setgid_and_sticky_bits_are_kept`, in the desktop's test file, is
the only thing in the tree that fails on it. That is a genuine gap in
`hardener-state`'s own coverage and it is now covered from the wrong crate:
`cargo test --workspace` runs both, so the tree is held, but a reader changing
the mask and running `cargo test -p hardener-state` alone would see nothing.

**The rollback modal could arm its danger button over a preview that had
failed, and say nothing.** `rollback_modal.rs` held the captured file list in an
`Option<CheckpointDetail>` and fetched it with `if let Ok(d) = ...`, so the error
arm did not exist. `None` meant both "still arriving" and "failed", and the
Confirm stage rendered the first: "Loading captured files..." stayed on screen
indefinitely while the red button read "Roll back" and still fired a real
`pkexec` restore. An operator could confirm an overwrite of their live
configuration having been shown nothing. The stale-response guard directly above
the drop was written for a preview/action mismatch in a destructive flow, and it
guarded a response that arrived late rather than one that never arrived.

`rollback_preview_wording` now decides the body sentence and the button label
together for all three states, and four tests in `hardener-ui` assert the six
strings as literals. The failure still labels a working button: a preview this
process cannot read does not mean a rollback it cannot run, because the restore
goes out through `pkexec` against a database the desktop never opens, so
refusing there would block rollbacks that would have succeeded.

**Which element each of those strings lands in is proven by nothing.**
`gui-tests/tests/` carries no history or rollback spec, so the modal has no
browser-level coverage at all, and the `view!` block that places the wording is
`wasm32` only. The decision is held on the host; the rendering is held nowhere.

**The reachable trigger is a race, not the privilege split, and saying so
matters more than the fix.** A system-database checkpoint never reaches the
list: `collect_checkpoints` cannot build a manager without
`/etc/linux-hardener/signing.key`, which is 0400 root, so an unprivileged
desktop reports `system_unreadable` and shows no such row to click. What is left
is the row deleted by the CLI or another window between the list render and the
click, or a locked database.

**A sibling inconsistency was found beside it and deliberately left.**
`get_checkpoint_detail` tests both databases with `Path::exists()`, where
`get_checkpoints` and `system_database_denies` use `try_exists()` and carry the
comment explaining why, naming a `drwx------ root` data directory. Correcting it
alone changes no observable behaviour, because `create_checkpoint_manager` fails
on that database whether or not the branch is entered. It is recorded here so a
later reader takes it as a measured non-difference rather than an oversight.

The fix is the same shape the fleet path took in August: `summarise_config` is
a plain function over a `HardenerConfig`, the command resolves a path and reads
a file, and six tests drive the decision. **What the tests are worth is
measurable rather than asserted**: restoring the old predicate fails exactly
the two global-list tests and leaves the section-flag one green, which is the
defect's own shape isolated.

It also caught a second fault the first was hiding. The sections were listed
under short names, which `get_plugin_config` does not match, so it returned its
shared empty default, which reports enabled. The old code never noticed because
its predicate read the section struct directly rather than through the id.
**Correcting the predicate alone would have reported all eight plugins enabled
for every config**, which is strictly worse than the bug being fixed. Two
faults, each invisible while the other stood.

**The frontend's coverage figure cannot be read as a coverage figure.**
`hardener-ui` was measured on the host target, and what ships is a
`wasm32-unknown-unknown` build. On the host there is no DOM, so a Leptos
component body is compiled and never instantiated. Its 10.02 per cent says
nothing about whether the interface works.

**The browser-level end-to-end suite was rewritten against the redesigned
interface** ([issue #48](https://github.com/tidynest/linux-hardener/issues/48),
closed 2026-08-08). It read **187 of 187 on all seven distributions on
2026-12-20** at `dbf67f7b`, `T-DASH-11` included, as
[distribution-validation.md](distribution-validation.md) records. **A declared
case that has never executed proves nothing**, so a count from
`npx playwright test --list` is a count and not a result until a container run
comes back.

**The contrast checks were built in August 2026, and the log of that work is
archived.** [The contrast log](../plans/archive/2026-12-20-contrast-log-2026-08.md)
records each run, each failure the checks found and each fix, with the
readings per theme. What it leaves open is below.

`scripts/validate/validate_contrast.py` parses the stylesheet. For a
translucent fill it composites the tint over every `--bg-*` surface the theme
declares and keeps the best ratio. `gui-tests/tests/contrast.spec.js` measures
the ancestor that actually painted, inside the containers. A translucent fill
is weighed by both, and `validate_contrast.py --explain <selector>` prints
each theme's spread from the best surface to the worst, so the two can be
compared without anyone remembering a number.

- **Best of every surface is a ceiling.** A pair that fails on the darker
  surfaces but clears on one is not reported by the static half, so a green
  line there is a claim about the most favourable ancestor rather than about
  every ancestor.
- **The static half does not know which surface a parent paints.** It
  enumerates surfaces as hypotheses. The shape it misses is a parent's hover
  fill under a child's own fill, where the two live in different rules and
  only the cascade joins them. `summary:hover` no longer lifts the backdrop,
  which removed the one instance found.
- **The browser half has no hover step.** It weighs what its routes render at
  rest, with the pointer parked at the viewport corner.
- **The severity dots are outside both.** `severity_class()` lands on empty
  spans, `finding-dot` and `host-finding-dot`, so a text-contrast check has no
  text to weigh there, by construction.
- **`MUST_REACH` asks whether a selector was measured, not which rule won the
  cascade for the element.** A route can satisfy it from an instance whose
  colour came from another rule, which happened once with `.restore-error`.
- **Neither vacuity guard can see drift.** `MINIMUM_PAIRS` and `MUST_REACH`
  are absolute checks, so a different set of pairings reads exactly like the
  same set. No check compares the collected set across themes within a run.

**What that suite drives is not the desktop application.** It serves the same
wasm bundle the desktop embeds, with `gui-tests/tauri-mock.js` injected ahead of
it to stand in for `window.__TAURI__.core.invoke`. So the markup, the
behaviour, the routing and the theming are exercised, and **the Tauri command
bodies, `pkexec` and the CLI beneath them are not reached by it**: the frontend
is asked what it renders for a given reply, never whether the backend would
send that reply. The mock's field names are a hand-written copy of the Rust
structs, so it can drift from them, and a drift empties a view rather than
failing loudly.

**The mock and the real command set are not the same set.**
The `src-tauri/src/commands/` tree carries 32 `#[tauri::command]` functions;
`gui-tests/tauri-mock.js` carries 35 distinct commands over 39 `case` labels,
four of them appearing in both of the mock's two switch blocks
(`get_checkpoints`, `run_apply`, `run_apply_dry_run`, `run_scan`). The two lists
differed in both directions until 2026-12-24. `get_host_history` and `run_deep_scan` are real
commands the frontend calls (`crates/hardener-ui/src/tauri_bindings.rs`, from
`components/host_panel.rs` and the deep-scan action), and until 2026-08-18
neither had a mock case: a Playwright run that reaches either path falls
through to the mock's `default:` arm, which throws an "Unknown command" error
naming the command it could not answer. `get_host_history` got one
that day and `run_deep_scan` on 2026-12-24, so the mock now answers every real
command.

**The two are not in the same position, and this paragraph said they were until
2026-08-16.** It claimed no spec file mentions either command name, "so no test
reaches that path to trigger the throw either; both are simply untouched by the
browser suite". The premise is true and **the inference does not hold**: a spec
never names an IPC command that a component fires for it.

- `run_deep_scan` was genuinely untouched. It sat behind a button no spec
  clicked, and both call sites `match` on the result, so a run that did reach it
  would have surfaced an error rather than silence. `T-FIND-18` and `T-FIND-19`
  now click it. Neither has been run yet, and what they reach is the mock.
- **`get_host_history` is reached on every fleet row expand**, which
  `T-FLEET-05`, `T-FLEET-08` and `T-FLEET-09` all perform. `HostPanel` fires it
  from a `spawn_local` on mount and takes the result through
  `.unwrap_or_default()` at `host_panel.rs:85`, so the mock's throw became an
  empty `Vec` and the panel rendered its no-history state whatever the backend
  would have returned. The mock now answers it, with rows for `web-01` and
  none for `db-01` so both branches are reachable from a real answer. **What
  has not changed is the reason it went unnoticed: the per-host history panel
  is entered by three tests and asserted on by none.** Adding the handler adds
  no case, so the suite total does not move; the assertion that would make the
  rail visible to a run is still owed, and until it exists a mock that stopped
  answering would be swallowed exactly as the throw was.

The correction matters beyond the one command: "no spec mentions it" was being
used as a proxy for "no test reaches it", and for anything a component invokes
on mount the two are unrelated questions.
`export_report`, `run_scan_filtered` and `run_scan_with_options` run the other
way: all three have a mock case and none exists in the `commands/` tree, so they
answer a command the frontend never sends. `scripts/validate/validate_gui_mock_fixtures.py`,
the one validator that reads the mock's payload shapes at all, invokes 12 of the
32 real commands (`run_scan`, `run_apply`, `list_plugins`, `run_rollback`,
`run_fleet_scan`, `generate_compliance_report`, `add_policy_exception`,
`remove_policy_exception`, `get_checkpoints`, `get_checkpoint_detail`,
`get_scan_history`, `get_host_history`) to do it, so it does not catch the three
dead mock ones. It is what caught this one:
the probe was added before the handler and reported `Unknown command:
get_host_history`, which is the only reading in this document produced by a
check written to fail first.

The practical reading for an operator: the command-line tool is the surface this
release has the deepest evidence for; the desktop's interface is now exercised
automatically against a stubbed backend, and the path from a button to a
privileged command is still checked by eye.

**The desktop changes of 2026-12-24 have not been checked by eye or by a
container run.** Unit tests cover the decisions behind them, and browser cases
against the mock are written for the filters on the compliance tab, the reports it
opens with, the history
that refreshes after a scan, the lockout between two scans and the focus handling
in dialogs. That suite drives Chromium, and the desktop draws with WebKitGTK. The
focus return has a known gap: Where the control that opened a dialog is replaced
by a list reload, focus is not put back.

**That eye-check was carried out on 2026-08-16**, driving the real desktop app
against the real backend in a headless compositor, and it is worth recording
what it changes and what it does not. It found five interface defects the
then 154-test suite could not: three of them on the Scheduler and Fleet Apply
screens, which no screenshot in the corpus covers, and one of those was a
plugin naming inconsistency that a green suite had rendered past for months. It
also produced one **retracted** finding, where the instrument rather than the
application was at fault.

None of that moves the paragraphs above. A person driving the application once
is not coverage, the evidence ledger still has no desktop row, and CI still
excludes both crates. What it does establish is that the eye-check named here is
a thing that has actually happened rather than an intention.

**The screenshots were the oldest evidence in this project and nothing checks
their age. They were replaced on 2026-08-18.** The previous set dated from
2026-07-27 (`3cb7d762`), with 54 commits to `crates/hardener-ui/src` and 20 to
`styles.css` in between, and two of them were substantively wrong rather than
merely old: Fleet Apply and Scheduler both listed plugins by raw identifier,
which is the naming inconsistency the 2026-08-16 eye-check found and this
release fixed, so the front page advertised a defect that was gone.

All seven subjects were re-captured at `653b4ff1` by driving the desktop app in
the headless sandbox, and **sixteen further images record states no single view
reaches**: the finding detail expander, the per-control compliance view, the
scan-history timeline, the hardening advanced override, the dry-run preview,
the checkpoint timeline and its detail and rollback confirmation, the expanded
host panel, the armed delete, the add-host and ad-hoc forms, the Fleet Apply
rollback tab, and the Scheduler with its custom-cron field, its notification
channels, and the toggle both on and off.

**Three things this does not establish, and one it does.**

- **The rollback result stage is not photographed.** Its divergence rows render
  only after a restore actually executes, which on the capture host means
  overwriting `/etc/ssh/sshd_config` for a screenshot. The confirm stage is
  captured; the stage the `T-DIVG-*` tests assert on is not.
- **The dry-run preview reads "Nothing to apply"** on both the Secure and the
  High profile, because the capture host is already hardened and PAM findings
  are manual-only by design. That is an honest reading of that host and not a
  demonstration of the feature.
- **Nothing checks any of this next time.** `validate_markdown_links.py` asks
  that the path resolves, and an image that resolves is not an image that is
  current. The same drift starts accumulating from today.

**And it began the same week, and was closed the same day.** The
compliance-score reconciliation landed after the 2026-08-18 capture and changed
what that screen renders: the per-framework row used to print a graded score
beside a binary fraction and now prints one number twice, with an unassessed
count that did not exist when the image was taken. `dashboard.png` was
**recaptured at `b263ae10`** in the same headless sandbox and against the same
scratch `XDG_CONFIG_HOME`, so it is current rather than known-stale. The other
twenty-two are untouched by that change, and `analysis-compliance.png` in
particular, because the compliance tab already read the report's score.

**The recapture is also the only end-to-end evidence the fix has.** No
Playwright case asserts the dashboard's per-framework row, so the new markup is
covered by nothing that executes; what the image shows is ten rows whose
percentage equals the fraction beside it, driven by the real backend rather
than the mock. The starkest pair is worth keeping in words, because the image
is the only place it is recorded: SOC 2 read **63 per cent beside 0/5** before
and reads **0 per cent** after, so the old dashboard published a passing-looking
figure for a framework where nothing passed. ISO 27001 read 80 against 4/93 and
now reads 4 with **86 unassessed** stated beside it.
- What it does establish is the Scheduler notes from `a5ca6d03` and `3fcc75a8`,
  seen present with scheduled scanning off and absent with it on, in the real
  application against the real backend rather than through the Playwright mock.

**The capture procedure changed, and the reason is a defect in the old one.**
The app reads `~/.config/linux-hardener/config.toml`, so the Scheduler's
Notifications section renders whatever addresses that file holds. `3cb7d762`
tried to handle this by editing the recipient in the running app, and reached
Recipients while leaving a real personal address in From address, where it has
sat in the published image ever since. The new captures were taken against a
scratch `XDG_CONFIG_HOME`, so the file holding personal data is never read and
every address on screen is the field's own placeholder.

**Replacing the image does not remove the old one from git history, and the
decision on 2026-08-18 was to leave it.** One blob carries it, the one
`3cb7d762` was written to replace, reachable from 33 commits and from both the
`v1.5.0` and `v1.5.1` tags. Stripping it rewrites 871 commits, and this corpus
cites SHAs in nearly every document, so the cure changes more facts than the
disease. A force-push would not finish the job either: unreachable objects stay
fetchable by hash on both forges until support purges them. The exposure is
pixels in an image rather than text, so no code search reaches it. **This is
recorded as a decision taken rather than an oversight**, so a later session does
not rediscover the blob and rewrite history for it.

---

## Does configuration load in the order the docs promise?

The sequence tests added on 2026-08-20 drive `ConfigLoader::load()` through
real files and a real seam for the first time, in
`crates/hardener-core/src/config_loader/tests.rs` and
`crates/hardener-core/tests/config_env_precedence.rs`. What follows is what
they reach and what they still leave open, each measured the same day.

**The real root check is never exercised.** `an_unprivileged_session_reads_the_user_config_the_root_rule_would_skip`
and `a_root_session_skips_the_user_config_an_unprivileged_one_reads` prove the
rule through the `with_running_as_root` seam, both directions, against a
directory the test owns. `is_running_as_root`'s real body,
`nix::unistd::geteuid().is_root()`, is called by no test, because the suite
runs unprivileged and the seam exists precisely so the rule can be asked
without it. `pkexec` running this tool as root from an unprivileged session is
the entire reason the rule exists, and nothing here has run as the root that
matters.

**The `#[cfg(not(feature = "system"))]` branch of `is_running_as_root` returns
`false` and is dead in every build this workspace performs.** Nothing runs
`cargo test --no-default-features`. `hardener-compliance` is the one crate
that builds `hardener-core` with `default-features = false`, and it never
calls `ConfigLoader::load()`, so the branch is unreachable from a running
program as well as from a test.

**The system config's real path is still observed by no test.** The seam in
`with_system_config` proves the layer merges, and
`system_config_path_for_falls_back_to_the_real_path_when_unset` now guards the
fallback from that seam to `Self::system_config_path()`, so an unset seam is
provably still the real path rather than `None`. What neither test does is
read `/etc/linux-hardener/config.toml` itself: nothing in this suite writes to
that path or runs against a host where it exists, so the resolved default is
pinned and the file it names is not.

**`[compliance.not_applicable]` has no documented cross-source merge rule, so
there is nothing to test against.** `merge_compliance` merges the table per
control id, the same shape `merge_plugin` gives directives and exceptions:
a later source naming one control of a framework does not discard an earlier
source's exclusions for other controls of that framework.
[File locations and precedence](configuration.md#file-locations-and-precedence)
states the merge rule for directives, exceptions and `enabled`, and states
nothing for `[compliance.not_applicable]`, so a reader has no promise to check
the code against and no test enforces one.

**The 1 MiB size cap is per file, not per merged config.** Two files each
comfortably under `MAX_CONFIG_SIZE` that together exceed it are not caught:
`load_from_file` stats and rejects one file at a time, before any merge runs.
That is the opposite of the directive and exclusion caps, both of which are
checked cumulatively after the merge for exactly this reason, and both of
which have a test that splits its fixture across two sources to prove it
(`two_files_each_under_the_directive_cap_are_refused_together`, driven through
two real files and `load()`, and
`the_exclusion_limit_admits_the_maximum_and_refuses_one_more`, split across
`merge_compliance`'s two arguments). The exception cap is enforced the same
cumulative way in `merge_plugin`, beside the directive cap, but its own test
does not split across two sources the way those two do. No test splits a
fixture across two sources for the size cap either, and none of the four
caps' tests establishes what an operator with two large but individually
compliant files should expect.

---

## What runs automatically, and what needed a person?

**Little automated rises above a real-filesystem test.** `.github/workflows/ci.yml`
runs no shell suite, and seven `#[ignore]`d tests: since 2026-08-29 its
root-tests job runs the four root-gated integration tests for kernel,
permissions, pam and ssh as root on the runner, and the three `real_sshd`
library tests against a real sshd. Every other live-oracle result cited
anywhere in this project was produced by a person starting a container by hand,
and the date of the last such run is in
[distribution-validation.md](distribution-validation.md).

**A green CI run covers the workspace suite.** Since 2026-08-29 CI's test job
runs `cargo test --workspace` with no crate excluded, so its set is the
workspace total.
CI runs `cargo test`, whose comparable figure is **2052 passed, measured
2026-08-18**, which is what [evidence-ledger.md](evidence-ledger.md)'s baseline
records; `cargo nextest run --workspace` read 2046 the same day, the difference
being the six doctests nextest does not run. Earlier readings of the same growing
suite were 1693 on 2026-08-07, 1815 on 2026-08-08 and 1991 on 2026-08-12. **The
1991 stood here, and in the ledger, after the baseline had moved on**;
re-measure this figure rather than copying it forward again.

**The 47 tests the workspace suite skips, and what each needs:**

| What it needs | Count | Where |
|---|---:|---|
| A live SSH host (`SSH_TEST_HOST`) | 29 | `crates/hardener-core/tests/ssh_executor_tests.rs` (15), `crates/hardener-plugins/tests/ssh_integration_tests.rs` (10), `crates/hardener-cli/tests/batch_ssh_integration.rs` (4) |
| Root, and permission to change the host it runs on | 8 | one per plugin that applies changes, in each plugin's integration test file |
| Root and an `sshd` binary (the `real_sshd` tests) | 3 | `crates/hardener-plugins/src/ssh/include/tests.rs` (1), `crates/hardener-plugins/src/ssh/second_factor/tests.rs` (2) |
| The nftables fixture container | 3 | `crates/hardener-plugins/tests/ssh_integration_tests.rs` |
| A named firewall backend already installed | 3 | `crates/hardener-plugins/tests/firewall_tests.rs` |
| A person to look at the output | 1 | `crates/hardener-cli/src/commands/batch/tests.rs` |

The `ssh_executor_tests.rs` cell grew from 12 to 14 on 2026-08-11, when the
mutation-testing pass added two more `#[ignore]`d tests, `read_dir` and
`legacy_description`, while killing survivors in `executor/ssh.rs` (see
[evidence-ledger.md](evidence-ledger.md)); that is the whole of the 40-to-42
change. It reached 15 on 2026-11-15, when `--ssh-control-path` (#185) added
`test_ssh_executor_attach_runs_over_an_open_master`, and the three `real_sshd`
library tests landed the same day, which took the total to 46. It reached 47 on
2026-12-24 with `ssh_apply_writes_crypto_lists_the_real_sshd_accepts_and_uses`,
which has not been run yet.

Seven of the 47 run in CI, in its root-tests job: The four root-gated
integration tests for kernel, permissions, pam and ssh, and the three
`real_sshd` library tests. A `cargo test --workspace` run reports a larger
ignored figure than 47, because it also builds a documentation-test binary for
each of the workspace's nine library crates and seven documentation examples are
`#[ignore]`d as well.

**Coverage: 60.09 per cent is what the release ships, 79.11 per cent is what the
release tests.** The gap between the two figures is the desktop application. The
full per-crate and per-file picture, and the six limitations of how it was
measured, are in [the coverage baseline](coverage-baseline.md).

**Mutation testing has run on three of the workspace's eleven crates.** Coverage
says which lines a test reaches and cannot say whether the test checks
anything; mutation testing is the question that separates the two. A full pass
against the three integrity-critical crates, `hardener-common`,
`hardener-state` and `hardener-core`, completed on 2026-08-11 at `56245cc7`:
700 mutants, 430 caught and 161 missed on the first reading. A day of kill
commits against that survivor list, `269dadc2` through `dd85255f`, brought it
to 580 caught and 10 missed, 2 per cent of viable mutants, and found two
production bugs along the way rather than only test gaps: `SshExecutor`
classified a device as a regular file
(`crates/hardener-core/src/executor/ssh.rs`, fixed in `fb98c044`), and the same
file misread `stat` output entirely under a non-English locale
([issue #155](https://github.com/tidynest/linux-hardener/issues/155), fixed in
`dabbb1fe`). Full detail, cluster by cluster, is in
[evidence-ledger.md](evidence-ledger.md).

**Seven survivors remain, identified but not resolved.**
`hardener-common/file_utils.rs` keeps one, recorded acceptable because a
comment can never match a directive name. `hardener-common/logging.rs` keeps
one, recorded acceptable because the process-global logger it installs panics
if called twice, so a test exercising it would poison every other test in the
binary. `hardener-core/executor/ssh.rs` keeps three: two are unreachable over a
real connection, because a signal-killed remote command exits through the
local ssh client, which never reports the sentinel the mutant touches; and one
needs a change to the test fixture rather than to the code.
`hardener-core/config_loader.rs` keeps one, provably equivalent under a non-root
test runner. `hardener-core/testing.rs` keeps one, a test double's own method,
provably equivalent.

**This paragraph read "ten" until 2026-08-16, and the three it lost are worth
naming, because each was recorded here with a reason that turned out to be
wrong rather than merely old.** `hardener-core/inventory.rs`'s `load` and `save`
were said to need "a signature change reaching the CLI and two Tauri commands,
judged a larger change than two mutants justify"; no signature changed, and
`crates/hardener-core/tests/inventory_shared_path.rs` pins both by controlling
the ambient config root instead. The fourth in `executor/ssh.rs` was recorded as
provably equivalent, which held only for well-formed `stat` output, and this
parser reads whatever a remote host sends. Full detail in
[evidence-ledger.md](evidence-ledger.md).

**The seven is an enumeration of the survivors described above and in the
ledger, not a fresh reading.** The last measured pass is 2026-08-12; only a
`cargo mutants` re-run confirms it.

**Seven of the eleven workspace crates have never been mutation-tested at
all:** `hardener-plugins` (all nine plugins), `hardener-compliance` (the
compliance renderers), `hardener-cli`, `hardener-scheduler`,
`hardener-types`, `hardener-ui` and `src-tauri` (`linux-hardener-desktop`, the
desktop). `hardener-distro` was
mutation-tested once, before the Phase 3 deletion that removed the dead module
holding every one of its survivors; that reading no longer corresponds to the
crate as it stands and is kept in the ledger only for the `-j 1` finding it
paid for, not as a current figure. Until the plugins and the compliance
renderers have been mutation-tested, no figure anywhere in this project
distinguishes, for that code, a line a test pins from a line a test merely
visits.

**Cross-document fact checking holds what is registered, and quantities only.**
`validate_cross_document_facts.py` compares a fact stated in more than one
document against the site that owns it, and `crosscheck.py`, which lives
outside this repository in `~/Documents/DEVELOPMENT/prose-sweep/`, is what
finds candidates for it. Four limits, all of them deliberate:

- **It reads quantities, not claims.** "Five distributions" is in scope. "The
  suite has never been run against a booted host" carries no number and is
  invisible to both tiers.
- **The gate holds only what is registered.** Its registry holds ten facts,
  counted off `REGISTRY` on 2026-12-20. The first to grow from a confirmed
  survivor of a sweep was the GUI Playwright test count. The compliance
  framework count predates `crosscheck.py` entirely, added from an earlier
  throwaway probe, so the registry is evidence-driven only where a fact
  happens to be, not by design. A fact nobody has swept for, or swept for and
  not registered, is not held.
- **The sweep is not scheduled.** Nothing runs it. It was last run on
  2026-08-20, returning seven clusters and no defect: the one real staleness
  that day was found by asking whether the largest number was the current one,
  which is a question the sweep has no way to put.
- **A stale pointer is found only when it carries a number.** The defect it
  found on 2026-08-19 was caught because the sentence contained "154". The
  same sentence phrased "superseded by the August reading" would be invisible.

---

## What happens when I upgrade from the version I am on?

**No automated test upgrades an installed older release to this one.** The
notices in [upgrading](../guide/upgrading.md) cover three starting points, "1.4.0
and earlier", "1.5.0 and earlier" and "1.5.1 and earlier", and each was written
from the defect it describes and verified by hand. Nothing in this repository
installs an old package, upgrades it and reads the result:
`scripts/test/test-package-install.sh` mirrors the `PKGBUILD` package function to
check the installed file layout, which is a fresh install rather than an
upgrade, and the `replaces`, `Replaces`/`Breaks` and `Obsoletes` metadata that
performs the rename swap is declared in the packaging and exercised by no test.
The RPM spec and the debian recipe are not built by any test at all. Both
installed the desktop binary from a path the build never writes until
2026-12-20, which nothing caught. Since 2026-12-24 one test,
`crates/hardener-cli/tests/packaging_wrapper.rs`, reads the desktop launcher out
of the RPM spec as text. It would notice a launcher that names the wrong
directory, and no RPM has been built to confirm the rest.

Two narrower upgrade paths are tested, and they are the ones inside the data
rather than around the package. `every_migration_restores_its_column` in
`crates/hardener-state/src/db/tests.rs` enumerates the checkpoint database's
in-place column migrations and requires each to restore what it promises, and
`a_legacy_key_is_migrated_to_the_encrypted_format` in
`crates/hardener-state/src/signing/tests.rs` covers the move from a raw signing
key to the encrypted format.

The practical reading: an upgrade to a stored database or a stored key has
evidence, and an upgrade as your package manager performs it does not. Read
[upgrading](../guide/upgrading.md) before installing over an existing
installation, because several of the fixes it describes repair the tool and not
the host the tool already changed.

---

## Keeping this document true

This file is only worth anything while it is accurate, so three rules govern it.

1. **Every entry names what was measured, not how it felt.** A ceiling that
   cannot be traced to a file, a section number or a command does not belong
   here.
2. **Closing a gap means deleting its entry, in the same change.** An entry that
   outlives the limitation it describes is worse than no entry, because it
   understates a release that has improved.
3. **A new limitation is recorded when it is found, not when it is fixed.** The
   point of this document is that an operator learns a limit from the project
   rather than from their own host.

Re-measure before amending a figure here. Do not copy one forward from an older
document, and record the commit any new run was taken on, exactly as
[the coverage baseline](coverage-baseline.md) and
[the evidence ledger](evidence-ledger.md) do.
