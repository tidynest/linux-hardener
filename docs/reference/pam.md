# PAM password policy and hashing

**Last Updated**: 2026-12-24

This page covers how the `[pam]` section judges the hashing of new passwords
and which password policy it enforces. The keys themselves are listed in the
[configuration reference](configuration.md#plugin-sections).

## Password hashing in `[pam]`

`[pam]` judges how a new password is stored as well as how it is chosen.
Three directives cover it, and a host is held to only one of the two costs, the
one belonging to the algorithm its new passwords will use:

| Directive | Baseline | What it judges |
|---|---|---|
| `ENCRYPT_METHOD` | `YESCRYPT`, or `SHA512` where FIPS mode is on or the host cannot confirm yescrypt | The algorithm new passwords are hashed with, on every path that sets one |
| `YESCRYPT_COST_FACTOR` | `5` | The yescrypt cost, where new passwords are yescrypt |
| `SHA_CRYPT_MIN_ROUNDS` | `100000` | The SHA-512 rounds, where new passwords are SHA-512 |

**Two places decide the algorithm, and the PAM stack wins.** shadow's own
tools (`chpasswd -c`, `chgpasswd`, `gpasswd`, and `chpasswd` and `newusers`
outright on a shadow built without PAM, as RHEL 9's is) read `ENCRYPT_METHOD`
from `/etc/login.defs`. They compare it case-sensitively, so a lowercase
`yescrypt` is not a value they accept. `pam_unix`, which `passwd` uses, and
`chpasswd` and `newusers` too on a shadow built with PAM, reads the same key
only as a default and lets an algorithm named on its own `password` line
override it. The cost works the same way: `rounds=` on the `pam_unix` line
wins, then `YESCRYPT_COST_FACTOR` or `SHA_CRYPT_MAX_ROUNDS` from `login.defs`.
Linux-PAM before 1.6.0, which Ubuntu 24.04 and Debian 12 ship, never reads
`YESCRYPT_COST_FACTOR`.

The scan reads the `pam_unix` password lines of `common-password`,
`system-auth`, `password-auth`, `passwd`, `chpasswd` and `newusers`, each
where Linux-PAM looks for it: `/etc/pam.d` first, then `/usr/lib/pam.d`, where
openSUSE installs `common-password`, then `/usr/etc/pam.d`. It reports the
weakest of all these paths, and its finding says which path falls short and
names the file the host actually has. Where only `login.defs` is weak, as on a
stock Ubuntu 24.04 whose `common-password` already names `yescrypt`, the
finding says that `passwd` already gives yescrypt and only shadow's own tools
do not.

**`apply` writes `/etc/login.defs` and nothing else.** Where a `pam_unix` line
names a weaker algorithm, carries a `rounds=` below the target, or sits on a
Linux-PAM that ignores the cost factor, `apply` records a manual step naming
the file, and the run does not report success. `/etc/pam.d` is never edited,
for the reason given for `deny` and `remember`: a malformed stack edit can lock
everyone out. Make the change through the tool that manages the stack where
there is one (an authselect profile on Fedora and RHEL, pam-auth-update on
Debian and Ubuntu, pam-config on openSUSE, and on Gentoo the `sha512` and
`yescrypt` USE flags of `sys-auth/pambase`),
or its next run may undo a hand edit. On openSUSE the `/usr/etc/login.defs`
vendor copy is carried into `/etc` first, as for every other `login.defs`
directive.

**yescrypt only where the host can use it.** Before judging anything, the scan
asks the target, in one shell round trip that works over `--ssh` too, whether
`pam_unix.so`, the libcrypt it links against and shadow (through
`chpasswd --help`) were built with yescrypt, whether `pam_unix` reads
`YESCRYPT_COST_FACTOR`, and whether `/proc/sys/crypto/fips_enabled` is set.
The libcrypt is the one `pam_unix.so` names: `libcrypt.so.2` on Fedora, RHEL 9
and 10 and Arch, whose libxcrypt keeps `libcrypt.so.1` in an optional compat
package, and `libcrypt.so.1` on Debian, Ubuntu and openSUSE. The host is held
to yescrypt only when all three components say yes and FIPS mode is off;
otherwise the target is SHA-512 with 100000 rounds. This is not caution for
its own sake: every shadow release before 4.20.0 answers an `ENCRYPT_METHOD`
it was built without, or does not recognise, with DES, which keeps only the
first eight characters of a password, and RHEL 9 ships one (4.9) built without
yescrypt. That covers every supported family but openSUSE Tumbleweed, whose
shadow 4.20.3 falls back to SHA-512 instead. shadow 4.20.0 also stopped
accepting `DES` and `MD5` as values, so its own tools use SHA-512 for both, but
`pam_unix` still reads `MD5` as its `md5` default, so the scan still rates it
High. A host already on yescrypt is never moved down to SHA-512, in FIPS mode
or out of it.

**Overrides only tighten.** `[pam.directives] ENCRYPT_METHOD = "YESCRYPT"` is
how an operator chooses yescrypt on a host in FIPS mode, where FIPS 140 does
not approve it; it has no effect on a host that cannot confirm yescrypt.
`YESCRYPT_COST_FACTOR` can be raised to at most 11, the largest cost libxcrypt,
shadow and `pam_unix` all accept, and `SHA_CRYPT_MIN_ROUNDS` to at most
9999999, where `pam_unix` stops. A lower value is raised back to the baseline,
as for every other directive.

**A raised yescrypt cost is checked against the host's memory.** Each check of
a yescrypt password needs 2^(cost - 1) MiB: 16 MiB at the default of 5, 128 MiB
at 8 and 1 GiB at 11, the maximum. Every simultaneous check needs its own, and
a password the host cannot afford to check is rejected even when it is typed
correctly. A cost above 5 is therefore accepted only where ten simultaneous
checks fit in half of `MemTotal`, so cost `c` needs a `MemTotal` of at least
10 x 2^c MiB: 640 MiB for 6, 2.5 GiB for 8, 10 GiB for 10 and 20 GiB for 11.
`MemTotal` reads a little below the installed memory, so a machine sold as
20 GB does not reach 11. Ten is a safety margin rather than a measured load:
local checks run side by side (login, `su`, `sudo`, screen lockers), and where
sshd still takes a password or a keyboard-interactive answer through PAM, each
unauthenticated connection can start one, up to the ten at which sshd's default
`MaxStartups` begins refusing. This tool's SSH baseline turns both of those off,
so on a host it has hardened only a key holder reaches a password prompt.

The check is part of the plan the scan, `apply` and `apply --dry-run` share. A
cost the host cannot afford is refused once, and is never written to
`login.defs` or offered as a `rounds=` manual step: on a Linux-PAM older than
1.6.0 that line is what every user's password gets, so naming the refused cost
there would be the lockout the refusal prevents. The plan aims instead for the
largest cost the host can carry, and never for less than the default of 5, so
a refused override cannot leave a host weaker than no override would: that
cost is what `apply` writes and what any `rounds=` step names. Where
`/proc/meminfo` cannot be read, nothing above 5 can be shown to be safe, so the
plan holds the host to 5. The run then does not report success, and the dry
run shows the refusal as a High issue. A container's cgroup memory limit is not
read, so choose the cost by hand on a host whose real limit is lower than
`MemTotal`.

**A cost defined twice keeps the higher value.** `pam_unix` reads the first line
that names a cost, and shadow the first or the last, depending on its build. The
build of Linux-PAM decides whether a line in another letter case or with an `=`
counts for `pam_unix`: It does without libeconf, as on Arch, and does not with
it, as on Fedora, RHEL 9 and 10 and openSUSE. The scan judges both and counts the
lower cost. So where any reader's cost is too low, `apply` leaves one line with
the highest of these costs and the target. A yescrypt line only `pam_unix` could
read does not count where it never does, because Linux-PAM is older than 1.6.0
or every stack line sets `rounds=`. Where the higher yescrypt cost is more than
the host's memory can carry, `apply` leaves the file alone and reports it,
because it neither lowers a cost nor writes one the host cannot afford.

**A cost with something wrong around it is not the cost it looks like.** Without
libeconf, `pam_unix` from Linux-PAM 1.6.0 on rejects a number that has white space
or a carriage return after it and uses its default. No reader takes a
`YESCRYPT_COST_FACTOR` above 2147483647. The scan judges both as the default, and
the line `apply` writes has neither problem.

**A cost already in force that the host cannot carry is reported.** The cost
check only asks whether the cost is high enough, and `apply` never lowers one,
so a host where a cost was raised by hand (to the 1 GiB of cost 11, say) would
otherwise scan clean. `pam-yescrypt-cost-memory` reports the highest yescrypt
cost on any path, from `login.defs` or from `rounds=` on a `pam_unix` line, when
it is above 5 and above what the same measure allows. It is a Medium advisory
with no compliance mapping, `apply` leaves it to the operator, and
`[pam.exceptions.YESCRYPT_COST_FACTOR]` with that cost as its `value` accepts a
cost chosen on purpose for a host with few simultaneous logins. It says nothing
where `/proc/meminfo` cannot be read, and it does not look at the cost of
hashes already stored.

| Cost | Memory per check | Time per check |
|---|---|---|
| 5 (default) | 16 MiB | 21 ms |
| 6 | 32 MiB | 34 ms |
| 7 | 64 MiB | 76 ms |
| 8 | 128 MiB | 141 ms |
| 11 (maximum) | 1 GiB | 1.29 s |

Measured on 2026-11-15 with libxcrypt 4.4.36 on a 2.1 GHz Xeon virtual
machine, best of five runs (two at cost 11). SHA-512 took 3.5 ms at 5000
rounds and 54 ms at 100000, with no memory to speak of.

**Stored hashes are counted, never changed.** A stored hash keeps the
algorithm and cost it was made with until that password is set again, so
`pam-stored-password-hashes` counts the accounts whose hash uses a weaker
scheme than the one new passwords get, by scheme name only. `/etc/shadow` is
read inside the target's own shell, and only a scheme name per account leaves
it: no hash, salt or user name reaches this tool, its logs or its reports. The
count needs root and is reported unchecked without it. It takes no exception
and maps to no compliance control, because it changes every time a password is
set. The finding prints a command that lists the accounts on the host itself.

**Exceptions** take the directive name and the value the scan reports, so
`[pam.exceptions.ENCRYPT_METHOD]` with `value = "SHA512"` accepts a host kept
on SHA-512 on purpose, for example one whose hashes are copied to systems that
cannot verify yescrypt. The cost judged on that host is then SHA-512's.

A host held to a DISA STIG is the other case for that exception. The STIGs for
RHEL 8, 9 and 10 and Ubuntu 24.04 require SHA-512 with 100000 rounds, and the
RHEL 10 STIG requires it in `login.defs` and on the `pam_unix` lines and for
every stored hash. A fully compliant host also runs in FIPS mode, and FIPS mode
already holds it to SHA-512 here. A host configured to the STIG without FIPS
mode, a virtual machine or a container on a non-FIPS kernel for example, would
otherwise be moved to yescrypt, and the STIG scan run against it afterwards
would fail. The `--profile` that selects STIG identifiers in reports does not
reach the plugin, so record the exception on such hosts.

**Compliance.** The three directives map to NIST 800-53 IA-5(1)(d), NIST SP
800-171 3.5.7, FedRAMP IA-5(1)(d) and PCI DSS 4.0 8.3.2, beside the HIPAA,
GDPR, ISO/IEC 27001 8.5 and SOC 2 CC6.1 entries every PAM check carries.
IA-5(1)(d) is password storage in 800-53 Rev 5, the revision this project
cites; the ComplianceAsCode rules for the same settings cite IA-5(1)(c), which
is storage only in Rev 4. Rev 5 asks for "an approved salted key derivation
function". SP 800-63B names PBKDF2 (specified in SP 800-132) and Balloon as
examples, and neither yescrypt nor sha512crypt. A pass here therefore means
the strongest scheme the host's own password stack offers, and counting it
towards (d) is this project's judgement, not NIST's.

An `ENCRYPT_METHOD` finding for salted SHA-512 on a host held to yescrypt
carries no compliance mapping. A control fails on any live finding mapped to
it, whatever the finding's severity, and SHA-512 is the value the DISA STIGs
require for the same control, so the preference for yescrypt is this tool's
baseline, not a framework's. Such a host passes the controls; anything weaker
than SHA-512, or an algorithm that cannot be determined, fails them.

No STIG rule is mapped: every STIG rule for password storage requires SHA-512,
so a host this tool passes on yescrypt would fail it. No CIS control is mapped
either, because the hashing control of the benchmark the curated catalogue
follows could not be checked against the benchmark itself.

**Rollback** restores `/etc/login.defs`. A password set while the new settings
were in force keeps its new hash, algorithm and cost alike, which is never
weaker than before, but may be one an older system cannot verify if the hash is
copied there. A raised cost therefore outlives a rollback: an account whose
password was set at a cost the host cannot carry stays that way until the
password is set again with `passwd`. Rollback reports no divergence for this,
because the plugin's state is the file it restores.

## `[pam]` password policy

`[pam]` accepts one key the other sections do not, `password_policy`, which
chooses the set of password rules the PAM plugin enforces. Config validation
refuses the key in any other section, and a value it does not recognise stops
the configuration loading rather than falling back to a default.

```toml
[pam]
password_policy = "nist-800-63b"
```

| Value | What it enforces |
|---|---|
| `"classic"` (default) | The rules every earlier release enforced: `minlen` 14; one digit, one uppercase letter, one lowercase letter and one other character (`dcredit`, `ucredit`, `lcredit` and `ocredit` at `-1`); and a maximum password age of 90 days for new accounts. |
| `"nist-800-63b"` | NIST SP 800-63B-4: `minlen` 15; all four credits at `0`, so no character class is required and none shortens the minimum; `minclass` and `maxclassrepeat` at `0`, because either one at 4, as the CIS and STIG benchmarks set them, refuses every passphrase made of words; and `PASS_MAX_DAYS 99999`, so new accounts are not made to change their password on a schedule. |

Both policies keep the same `maxrepeat`, minimum password age, expiry warning,
lockout (`deny`) and history (`remember`) rules. Neither policy manages
libpwquality's dictionary check, `dictcheck`: its default is on, and a host
that sets `dictcheck = 0` keeps it. `maxsequence` is not managed either. Like
`maxrepeat` it bans a pattern rather than requiring a mixture. Measured on
2026-11-15, `maxsequence = 3` refused 2 of the 1,979 random passphrases of five
or seven EFF words that the rest of the NIST policy accepted, both for the
`rstu` in "overstuff".

**Why there are two.** The standards no longer agree. Section 3.1.1.2 of NIST
SP 800-63B-4 says verifiers "SHALL require passwords that are used as a
single-factor authentication mechanism to be a minimum of 15 characters",
"SHALL NOT impose other composition rules (e.g., requiring mixtures of
different character types)" and "SHALL NOT require subscribers to change
passwords periodically", forcing a change only on evidence that the password
has been compromised. The CIS and DISA STIG benchmarks still require character
classes and a maximum age, and PCI DSS v4.0.1 asks for a digit and a letter
(8.3.6) and, where the password is the only factor, for a change at least every
90 days or for the account's security posture to be analysed dynamically
instead (8.3.9). No host meets both sides. The default stays `classic`, so an
upgrade changes nothing on a host whose configuration did not ask for a
change; choose `nist-800-63b` where those frameworks do not apply, or where an
auditor accepts the deviation.

The NIST policy covers the length, composition and rotation rules of SP
800-63B-4. It does not cover the blocklist the same section requires ("SHALL
compare the prospective secret against a blocklist that contains known commonly
used, expected, or compromised passwords"), because no PAM module this tool
manages has one; see "What no setting here can enforce" below. A host on this
policy therefore meets SP 800-63B-4 only once a blocklist is in place by other
means.

**What the report says about the choice.** A control the chosen policy
deliberately does not meet is reported as failing, never as passing. Under
`nist-800-63b`, a host that requires no character class, or forces no expiry,
gets one Info finding per dropped rule, `pam-<directive>-policy-departure`. It
carries the CIS, DISA STIG and PCI DSS controls the benchmark check maps to,
because those texts still require the rule, so those controls read Fail and the
finding under them names the policy. It does not carry the NIST SP 800-53, NIST
SP 800-171 or FedRAMP controls. SP 800-53 Rev 5 IA-5(1) has no password
lifetime item, leaves composition rules to the organisation in item (h), and
says "Enforced composition rules provide marginal security benefits while
decreasing usability"; SP 800-171 r3 requirement 03.05.07 says the same; and
FedRAMP's Rev 5 baselines add that password policies "shall not enforce special
character or minimum password rotation requirements". Following SP 800-63B-4
therefore fails none of them. The HIPAA, GDPR, ISO/IEC 27001 and SOC 2 controls
ask that a password policy is followed rather than which one, so the departure
does not fail them either. `apply` never acts on a departure finding.

The SP 800-171 judgement follows Revision 3, the revision this tool labels its
800-171 framework with, although the control ID it reports keeps the Revision 2
number, 3.5.7. An assessment under Revision 2, which CMMC Level 2 uses, reads
3.5.7 as "Enforce a minimum password complexity and change of characters when
new passwords are created", with the complexity left to the organisation to
define. Under such an assessment, record how the 15-character minimum meets it,
or choose `classic`.

A value that is set and meets neither rule, such as `PASS_MAX_DAYS 0` (every
password expires at once), `PASS_MAX_DAYS 120` or a positive credit (which lets
a password be shorter than the minimum), is one ordinary finding instead,
carrying every control the check maps to at the benchmark's severity. A value
that is not set is one Low finding asking for it to be written down. Unset, a
credit is libpwquality's `0` and the maximum age is login.defs(5)'s `-1`, which
already behave as the policy asks, so that finding carries the CIS, DISA STIG
and PCI DSS controls a departure would, and the four policy-agnostic ones, but
no NIST SP 800-53, NIST SP 800-171 or FedRAMP control. `apply` rewrites either
kind to the policy's value, after which only the departure remains.

Where an auditor accepts a departure, record it as an ordinary policy exception
under the directive's own name, documenting the host's value, and the control
then lists the documented deviation instead of failing:

```toml
[pam.exceptions.PASS_MAX_DAYS]
value = "99999"
allowed = true
reason = "MFA on every login, so PCI DSS 8.3.9 does not apply"
```

An exception is keyed by directive, not by framework, so it lists the deviation
under every control the departure carries: the CIS and DISA STIG controls as
well as PCI DSS, whatever its `reason` names. There is no way to accept a
departure for one framework alone; where another framework's control must keep
failing, leave the departure unexcepted.

**Exit codes and notifications.** A host that follows the NIST policy always
carries its departure findings, as Info, even when every one of them is
excepted, because an excepted finding is still listed. `hardener scan
--exit-code` exits 1 whenever any finding is left after the `--severity` filter,
whose default is `info`, so a CI gate on such a host should run `hardener scan
--exit-code --severity low`. A scheduled scan that notifies at the Info
threshold notifies on every run for the same reason.

**What `apply` does under `nist-800-63b`.** It writes `minlen = 15`, writes each
credit as `0` (over a `-1` an earlier apply wrote, too), writes `minclass = 0`
and `maxclassrepeat = 0`, and writes `PASS_MAX_DAYS 99999`. A host already at
`PASS_MAX_DAYS -1`, which is shadow's own "never expires", is left alone. Every
write that relaxes a rule the host had names the policy in its change line, and
`apply --dry-run` shows the same note beside each pending change, so a
relaxation never appears as an anonymous edit. A write that repairs a value
rather than relaxing it, such as `PASS_MAX_DAYS 0` becoming 99999, carries no
such note. A negative `minclass` or `maxclassrepeat` is off to libpwquality
just as `0` is, because it tests only for a `maxclassrepeat` above 0 and for
fewer classes than `minclass`, so the scan does not report one; `apply` spells
it `0`, which changes nothing, and labels nothing. The checkpoint is taken first as always, so `rollback` restores the
files the apply changed. It cannot reach accounts created between the apply and
the rollback: they keep the maximum age they were created with (99999). Check
them with `sudo chage -l <user>` and set the age you want with `sudo chage -M
<days> <user>`.

**Overrides follow the selected policy's direction.** An override is still
clamped tighten-only, but on the selected policy's own scale. Under
`nist-800-63b` nothing is stricter than `0` for a credit, `minclass` or
`maxclassrepeat`, so an override such as `dcredit = "-1"` has no effect; the dry
run reports that as a Low issue and the scan log says so too. To require a
character class, choose `classic`. `PASS_MAX_DAYS = "-1"` is honoured under
`nist-800-63b`, because it means no expiry at all. A longer minimum is honoured
under either policy, because it tightens: `minlen = "24"` under
`[pam.directives]` asks for passphrase-length passwords.

**Where the policy takes effect.** The pwquality rows take effect only where the
PAM stack loads `pam_pwquality.so`. Where the scan does not find it, it reports
the module as not loaded against each directive, and `apply` still writes
`pwquality.conf` but reports the PAM run as not fully successful, because the
step that remains, adding the module to the stack, is the operator's. The same
holds for `pam_faillock.so` and `pam_pwhistory.so` and their files.

A host that is meant to run without one of these modules can say so. Record an
exception with the value `not enforced` for every setting the file holds, and
the run no longer fails for it, `apply` leaves the file alone, and the scan
shows each finding as a documented deviation with your reason:

```toml
[pam.exceptions.remember]
value = "not enforced"
reason = "Password history is kept by the directory service"
```

`remember` is the only setting in `pwhistory.conf`, and `deny` the only one in
`faillock.conf`. `pwquality.conf` holds six under the `classic` policy:
`minlen`, the four credits and `maxrepeat`. An exception for a value, such as
`minlen` with `value = "14"`, does not count here: it accepts a 14-character
minimum, and a host that loads no module has none. Gentoo's `pambase` loads
`pam_pwhistory.so` only with its `pwhistory` USE flag, which is off by
default, so a stock Gentoo host needs either the flag or this exception. Some
distributions do not load it by default; Arch's `pambase` `system-auth` did
not, as far as the archived copy shows. The scan looks for it in `system-auth`,
`password-auth` and `common-password`, and does not follow which of those files
a given program actually uses. That can matter on Arch: in the archived
`shadow` 4.13 package (2023, before Arch moved to shadow 4.14; the current file
may differ), `/etc/pam.d/passwd` holds its own `pam_unix.so` line and does not
include `system-auth`, so a `pam_pwquality.so` line added to `system-auth`
would satisfy the scan while `passwd` never runs it, and one added to
`/etc/pam.d/passwd` would work while the scan reports it as not loaded. Check
with `grep -n include /etc/pam.d/passwd`.

**Hosts that load pam_passwdqc.** Gentoo's `pambase` loads pam_passwdqc rather
than pam_pwquality by default: its `passwdqc` USE flag is on by default and
cannot be combined with `pwquality`. Where the PAM stack loads pam_passwdqc and
not pam_pwquality, the pwquality settings above are left out and the selected
policy is stated in passwdqc's own settings, in
`/etc/security/passwdqc.conf` (passwdqc.conf(5)):

| Setting | `classic` | `nist-800-63b` |
|---|---|---|
| `enforce` | `everyone` | `everyone` |
| `min` | `disabled,disabled,disabled,disabled,N` | `N,N,N,N,N` |
| `max` | not managed | at least `64` |
| `random` | `0` | not managed |

`N` is the `minlen` of the selected policy, 14 or 15, or your own `minlen`
under `[pam.directives]` where that is longer. Gentoo ships `enforce=none`,
which warns about a weak password and then accepts it, so nothing else in the
file has any effect until that row is met. The classic `min` accepts only
passwords with all four character classes. passwdqc does not count a capital
at the start or a digit at the end as a class, so it is stricter than
pwquality's credits: it refused `Password1234567!`. `random=0` stops passwdqc
offering a generated passphrase, because it accepts the one it offers whatever
the class rule says. Under the NIST policy a host that asks for no character
classes gets the same Info finding as on a pwquality host, so the CIS, DISA
STIG and PCI DSS controls for those classes fail and do not pass.

`maxrepeat` has no passwdqc setting and is reported as unchecked on such a
host. An exception is recorded under the names `passwdqc_enforce`,
`passwdqc_min`, `passwdqc_max` and `passwdqc_random`, and
`passwdqc_min_classes` for the Info finding.

`apply` writes `/etc/security/passwdqc.conf` and never the PAM stack. passwdqc
reads no file unless its stack line names one with `config=`, and an option
written after `config=` on that line beats the file. So a line with no
`config=`, a line that names another file, and a value set after `config=` are
each reported as a step for you to take by hand, and the run does not report
success. A host that loads both modules keeps the pwquality settings and its
passwdqc settings are not checked. The settings were measured with `pwqcheck`
from passwdqc 2.1.0 in the `gentoo/stage3` image on 2026-12-19. Gentoo has
been among the distributions every test suite runs on since 2026-12-20, and
the differential suite's
`weak-password-refused` row confirms through `chpasswd` that these settings
make PAM refuse a weak password.

Arguments written on the `pam_pwquality.so` line itself, such as `minclass=4`
or `dcredit=-1`,
override `pwquality.conf` (pam_pwquality(8)), and this tool does not read them
yet, so a host that sets composition rules there still refuses passphrases
while the scan reports the policy as met. Neither does it read the drop-ins in
`/etc/security/pwquality.conf.d/`; libpwquality reads those before
`pwquality.conf`, so the explicit lines `apply` writes there win over them.

**Existing accounts keep their ageing.** `/etc/login.defs` supplies ageing to
accounts created after it changes. Accounts that already exist keep the maximum
age recorded for them in `/etc/shadow`, under either policy, and this tool does
not change it. Read it with `sudo chage -l <user>`; `sudo chage -M -1 <user>`
removes the forced change from one account (chage(1): "-1 as MAX_DAYS will
remove checking a password's validity").

**What no setting here can enforce.** pam_pwquality, the module this tool
manages on a host that does not load pam_passwdqc, judges one string at a
time. It cannot tell a passphrase of truly random words from a phrase someone
made up, and it has no notion of a word count, so the 15-character minimum
makes room for long passphrases without
being able to require them. Choosing the words at random, with dice or a
generator over a published list, is what makes a passphrase strong. A different
module, pam_passwdqc, can go further, and this tool does not manage that part
of it: passwdqc.conf(5) offers `passphrase=N`, "The number of words required for a
passphrase", and `random=N,only`, whose `only` modifier "can be used to
disallow user-chosen passwords". A password is then accepted only if it
contains the passphrase passwdqc generated and offered ("Any passphrase that
contains the offered randomly-generated string will be allowed"), sized at 24
to 136 bits. passwdqc builds it from its own list of 4,096 words, each with a
random capital, joined by random digits and symbols, so passwdqc 2.0.3's
`pwqgen random=85` offers five words and `random=91` six.

libpwquality's dictionary check is not a breach list either: it never compares
a password with passwords leaked elsewhere, and it accepted `password password
password` under these settings. It errs the other way too: on Ubuntu 24.04
(libpwquality 1.4.5, cracklib 2.9.6), measured on 2026-11-15, it refused
between 1 and 2 in every 100 random passphrases of four to seven words from
the EFF long list as "too simplistic/systematic". Picking another phrase is the
remedy. Under `classic` the same test accepted none of them, for want of a
digit. Spaces are accepted and count towards the length. libpwquality counts
bytes rather than characters, so a character outside ASCII counts as more than
one, and pam_unix refuses a new password longer than 512 bytes.
