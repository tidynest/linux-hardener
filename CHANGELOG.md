# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **An apply can roll itself back unless it is confirmed (#239).** `apply
  --confirm-within <duration>` arms a systemd timer for each checkpoint the
  `ssh` and `firewall` plugins take. When the window ends the timer runs
  `hardener rollback` for it, so a change that cut remote access is undone
  with nobody at the console. The new `hardener confirm <id>...` stops the
  timers and keeps the change. It works for an apply run as root on the host
  itself. Over `--ssh`, on a host without systemd, or when neither plugin is
  selected, the apply is refused before anything is written. Arming and
  confirming are recorded in the audit log. A container suite,
  `scripts/test/timed-rollback-suite.sh`, cuts SSH on purpose and waits for the
  timer to bring it back; it is written and has not been run yet.
- **An apply over SSH checks that a new login still works (#238).** The
  session running an apply survives it, so it could not show that the apply
  had locked everyone else out. `apply --ssh` and `batch apply --execute` now
  make a fresh `ssh` login before an apply that includes `ssh` or `firewall`,
  and another after it when either plugin changed something or failed. A
  login that fails afterwards exits non-zero (tier 2 in `batch apply`), names
  the checkpoint to roll back to, and is recorded in the audit trail.
  `apply --ssh` also warns, before anything is written, when the login
  already fails. The desktop's fleet apply shows the result as a Login cell. A
  container suite, `scripts/test/login-check-suite.sh`, runs a negative
  control, a refused port and a clean apply on all seven distributions. Two
  cases with a second factor, on Arch only, are written and have not been run.
- **Every verdict says which state of the host it read (#240).** A finding
  now carries `finding_state_source` and a plugin `plugin_reads`: `Running`
  for what the host is doing now, `Saved` for what it loads at the next start,
  reload or boot, `Both`, or `Unknown` where the producer did not say. `scan`
  prints the label after each finding's title and after a clean plugin's
  line, as `[saved config]`, `[running state]` or `[running state and saved
  config]`, and closes with one sentence for each label it showed. The JSON
  carries both fields, and scan history stores the finding's in a new
  column. A scan stored before this reads as `Unknown` and shows no label.
  The desktop findings list shows the same label on each row and the
  sentence in the row's detail. Its Rust tests pass, and the desktop test
  for it, T-FIND-16, passes on the host against the mock. The container
  GUI suite has not run with it yet. The fleet host panel shows the label
  too, and the text, HTML and PDF compliance reports print it after each
  finding.
- **The scan compares the running state with the saved one in three more places
  (#240).** None of the three has met a real host yet, only mocks.
  - The audit plugin raises `audit_rules_not_saved`, Medium, for a category
    whose rules are loaded and in no file under `/etc/audit/rules.d`, because
    the next boot drops them. A category that is saved and not loaded now tells
    you to load it, where it used to tell you to add a rule you already had.
  - The MAC plugin raises `selinux-config-not-enforcing`, High, where SELinux is
    enforcing now and `/etc/selinux/config` says something else. A file it
    cannot read is an unchecked entry, and so is one whose `SELINUX=` line is
    indented, because libselinux skips such a line at boot.
  - The SSH plugin raises `ssh-config-not-reloaded`, Medium, where a file sshd
    reads is newer than the last start or reload of the running sshd. It is a
    hint. A reload that failed moves the time as well, and the check then stays
    silent.
- **The CSV report counts excepted findings.** They get a new last column,
  `Excepted Count`. `Finding Count` still counts live violations only.
- **The compliance tab can be filtered.** Pressing a status count shows only
  the controls with that status. The framework chips now choose which generated
  reports are on screen as well as what Generate and Export ask for.
- **The compliance tab opens with every report there is.** Every framework that
  has a report starts selected, and Generate and Export ask for the same ones.
  Without a report the tab still starts on CIS alone. Once you press a chip,
  your own choice stays until you leave the page.
- **Ctrl+6 opens Fleet Apply and Ctrl+7 opens Settings.**

### Changed

- **The desktop app is redesigned.** Every screen is laid out again. An area
  whose worst finding is high no longer shares the medium colour. The
  protection level, the nine areas and the change count take the space the
  preview's small text had. `DESIGN.md` records the direction.
- **Five designs to choose from.** Settings now has Star Fort, Strip Board,
  Front Panel, Plain Letter and Tempered Steel. Each changes the layout, the
  type and the drawings of every page, and each comes in all seven colour
  themes. Star Fort is the first one you see. The choice applies at once and is
  remembered. The default theme is called Original, because it is each design's
  own colours.
- **Seven new themes replace the old palettes.** Original, Cyanotype, Olive
  Drab, Greenbar, Verdigris, Zinc and High Contrast. Greenbar and Zinc are
  light. A saved choice stays on the same slot and takes its new palette.
- **Findings list the areas without a result last.** The line above the
  findings still counts them, and their notices are shorter. A finding opens on
  its current value beside the recommended one.
- **Each compliance report names its score band in words**, and a control
  waiting for a manual review reads Manual, where it read MANUAL.
- **A services finding says whether the unit is running, enabled, or both.**
  The title read "is running" for a unit that was only enabled. It now ends
  "is running", "is enabled" or "is running and enabled", and the
  description says what that means for the next boot. The current value is
  worded as before.
- **Test Notification sends what is on screen, saved or not.** It used to send
  with the saved settings, so a URL you had just typed was not the one tested.
  Saved webhook headers go along only when the URL keeps the scheme, host and
  port they were saved with, since they can hold a token. The Format field is
  now called Destination, Generic JSON is Custom JSON, and each destination
  says where to find its webhook URL.
- **The privileged scan button reads "Verify with sudo".** It said "Run with
  sudo", which beside a list of problems looked like an offer to fix them. The
  text next to it now says that it changes nothing.
- **Scan history and checkpoints refresh by themselves** after a scan or an
  apply. You had to press Refresh or leave the page and come back.
- **The documentation validators check more.** They hold the framework lists in
  `README.md`, `SECURITY.md` and `CONTRIBUTING.md` to the code, and more of the
  places that state how many plugins there are.

### Fixed

- **A score of 0 no longer stands for "nothing was measured".** When policy
  excluded every control of a framework, it read 0/100 and Critical. It now
  reads "Not scored", and it does not pull the security score down.
- **An area whose scan failed is listed on Findings, with its reason.** It was
  left out, and when every area failed the page said that there were no
  findings.
- **The severity filter shows the value it filters by.** After a visit to
  another page it read "All" while it still hid the lower severities.
- **Score bars could stay empty in the desktop window.** Their width was set in
  a `style` attribute, which the app's content security policy refuses. The
  widths are now set in a way the policy allows.
- **Fleet Apply shows the areas a rollback will use.** The picker disappeared
  in Roll back mode while its selection was still sent, so areas ticked for an
  apply narrowed the rollback out of sight.
- **A host whose scan failed can be opened.** It could not be expanded, which
  put Connect, Edit and Delete out of reach for the host that needed them.
- **A list that could not be read says so.** Hosts, checkpoints, the scan
  history and a host's own history claimed to be empty, and the Scheduler page
  said it was loading for ever. Each now gives the reason and a "Try again"
  button.
- **A scan that found nothing no longer says "No findings yet".** It says "No
  findings", and still names the checks it could not verify.
- **One applied change reads "1 change made".** It read "1 changes made".
- **A PAM setting defined twice is judged by the line its reader obeys.** The
  scan took the first line everywhere, so a good value with a weak one below it
  passed where the reader keeps the last. shadow without libeconf, libpwquality
  and `pam_faillock` keep the last line, while `pam_pwhistory`, `pam_unix` and
  shadow with libeconf keep the first. Where the readers of one file disagree,
  the weaker value counts. `apply` leaves one line.
- **`login.defs` is read the way the programs that use it read it.** Several
  values passed that set nothing on the host:
  - On Fedora, RHEL 9 and 10 and openSUSE, whose Linux-PAM is built with
    libeconf, a `SHA_CRYPT_MAX_ROUNDS` in lower case or written with `=`.
  - A number with a leading zero, which shadow reads as octal.
  - A value that libeconf joins with the line below it. `apply` puts a comment
    between the two, also where removing a duplicate would bring them together.
  - A number with white space or a carriage return after it, or one too large
    for a C int, where the host falls back to a default.
- **Over SSH, a path you may not reach no longer counts as missing.** A path is
  absent only when `stat` on the host ran and said so. Anything else is an
  error, and a checkpoint refuses to record such a path as missing. A remote
  apply without root may therefore stop where it used to go on. A warning from
  the host's dynamic loader no longer gets in the way of the answer.
- **Over SSH, a directory that cannot be listed is unreadable, not empty.** That
  includes a host whose `find` cannot load its libraries, which reports them in
  the words of a missing directory. A directory given as a symbolic link now
  lists its files.
- **An `Include` that names one file you may not reach no longer fails the SSH
  scan.** The scan completes and lists each SSH check as waiting for root, as it
  already did for a drop-in or a drop-in directory.
- **A MAC mode that cannot be read is no longer a pass.** The scan lists it as
  unchecked and gives the reason.
- **A host with AppArmor enabled and no policy loaded gets the High finding
  `apparmor-no-profiles`.** It was an unchecked entry.
- **The audit apply leaves alone what `augenrules` never loads (#204).** A
  directory whose name ends in `.rules` made every apply fail, and a file whose
  name starts with a dot was edited for nothing. The dry run now says when the
  `auditd-never-task` exception has expired, and names a rules file it could not
  read.
- **A failed sshd restart says what `systemctl` answered.** It used to report a
  missing service command, whatever had gone wrong.
- **An apply that cannot save its checkpoint is refused and changes nothing.**
  This holds for the command line, `--ssh`, `batch apply` and the desktop, which
  runs the same command. A refused plugin counts as failed there, with its
  reason, also when others in the same run succeed. An apply without a
  checkpoint manager went ahead before with nothing to roll back to. The error
  says why, names the two directories to check when the store does not open, and
  points to `--dry-run`, which needs no checkpoint, as a scan does. The desktop
  shows the two as `[data]` and `[config]`. A refused SSH or firewall plugin
  changed nothing, so it calls for no login check afterwards. The audit, kernel,
  PAM and SSH plugins used to create a directory or prune old backups ahead of
  their checkpoint, and now do it after.
- **A desktop error with a letter such as `å` in it loses no text.** One
  before or inside a path could cut the wrong text or crash the command. A path
  below the program's own directories also lost its middle, so
  `/etc/linux-hardener/a/b` was shown as `[config]b`. It is now `[config]a/b`.
- **The desktop refuses a webhook URL the daemon would skip**, such as one with
  a private address, both when saving and when testing.
- **A fleet target you type in is refused when it is already a saved host.** The
  same machine could be scanned or hardened twice, and it was counted twice. A
  host saved without an SSH user counts as `root`, which is what its row shows.
- **Two scans of this machine no longer run at once in the desktop.** A plain
  scan started during a privileged one could finish last and overwrite its
  results. This covers the buttons, Ctrl+Shift+S and the scan offered after an
  apply.
- **Tab stays inside an open dialog, and closing it puts focus back** on the
  control that opened it.
- **The host dialog cannot be dismissed while its save runs.** Doing so stopped
  the interface.
- **The HTML report's grey, green and blue text is dark enough to read.** The
  colours reach the 4.5:1 contrast WCAG AA asks for.
- **The RPM's desktop launcher starts the program from the directory it is
  installed in.** On x86_64 that is `/usr/lib64`, and the launcher named
  `/usr/lib`.
- **A scheduled scan honours the policy in the config file it was named
  with.** `daemon run-once -C <file>`, which is what a unit installed with
  `systemd install -C <file>` runs, read only the `[scheduler]` section from
  that file. Its directives, exceptions and enabled plugins came from the system
  and user files alone, so the timer scanned plugins the named file disabled
  and judged them by the wrong policy. It now loads the file the way
  `scan -C` does.

## [1.11.1] - 2026-12-20

### Fixed

- **`scan --exit-code` no longer exits 1 because the config disables a
  plugin.** Since 1.8.2 a disabled plugin rides in the results as a skip
  marker, and the exit-code check counted that marker as a scan that did not
  complete. A CI job on a host whose config disabled any plugin failed on
  every run, findings or none. A disabled plugin is still reported as
  skipped; a scan that ran and failed still exits 1.
- **The release-readiness pre-flight now refuses a GUI bundle older than
  `crates/hardener-types/src`, as the GUI runner does.** It watched only the
  UI sources and the stylesheet, so during the 1.11.0 run it passed a stale
  bundle that the GUI runner then refused, and the GUI row failed without
  running.

## [1.11.0] - 2026-12-20

### Added

- **A ninth plugin reports how far behind on security updates a host is.**
  Nothing looked at patching before, so a host with months of security
  updates waiting scanned as clean as one patched that morning. The new
  `updates-latency` plugin, Patch Latency, configured under `[updates]`,
  reports pending security updates as a High finding with
  the count, package lists older than seven days, and a host where nothing
  installs security updates without a person. It reads what the package
  manager already holds on disk and never refreshes it, so a scan makes no
  network call. Where old lists show nothing pending, the check is reported
  as unchecked and not as clean, because an old list cannot know. Arch
  labels no package as a security update, so there the finding goes by the
  date of the last full upgrade in `pacman.log`, with the same seven day
  limit. The plugin only reports: `apply` changes nothing, and it never
  turns automatic updates on. On Arch and openSUSE the automatic updates
  check is a manual item. The findings map to no compliance control yet.
  Exceptions go under `[updates.exceptions]`, keyed by the finding id.
- **The updates plugin reads Portage on Gentoo.** Gentoo was refused as an
  unsupported distribution, so all three checks were unchecked. Pending
  security updates are now the GLSAs that `glsa-check` finds affecting the
  host, and the age of the package lists is the snapshot time of the Portage
  tree. `glsa-check` answers "not affected" when it has no advisories to
  check, so a repository holding none is reported as unchecked and not as
  clean. Automatic updates are a manual item, because Gentoo ships no
  unattended upgrade. Only the ID `gentoo` is accepted; derivatives that set
  their own ID are not. Gentoo is one of the distributions every test suite
  runs on by default.
- **The PAM plugin manages pam_passwdqc where it replaces pam_pwquality
  (#200).** Gentoo loads pam_passwdqc by default, so the pwquality settings
  were reported as "not loaded" there and neither password policy changed
  which passwords the host accepted. On a host whose PAM stack loads
  pam_passwdqc and not pam_pwquality, the scan now checks
  `/etc/security/passwdqc.conf` against the selected policy and `apply`
  writes it: `enforce`, `min`, and `random` or `max` depending on the policy.
  Gentoo ships `enforce=none`, which only warns about a weak password, and
  that is the first thing reported. As with pwquality, the PAM stack itself
  is never edited, so a value set on the stack line is reported as a manual
  step. The differential suite checks it on Gentoo by setting a weak and a
  strong password through `chpasswd`.
- **A missing PAM module can be recorded as accepted.** Where the stack
  does not load `pam_pwquality`, `pam_faillock` or `pam_pwhistory`, `apply`
  writes the module's file anyway and reports the run as failed, and nothing
  the operator could record changed that. An exception with the value
  `not enforced` for every setting in the file now does: the run no longer
  fails for it, the file is left alone, and the scan shows the findings as
  documented deviations. An exception for a value in the file does not
  count, because accepting `minlen = 14` is not accepting no minimum at all.
- **Example configurations for a server and for a desktop (#199).** The
  baseline is one set of values, and it is written for servers. Two files
  under `docs/examples/` are a starting point for each kind of machine.
  `server.toml` tightens four values to what the DISA STIG or CIS asks for.
  `desktop.toml` keeps Bluetooth, printing, network discovery and mobile
  broadband through exceptions, signed with your own name. They are files to
  copy and edit, not presets the tool selects by name. The tests load both,
  so a setting that is renamed later fails the build.
- **`hardener audit verify` checks the audit log's hash chain (#213).** The
  code that walks the chain had tests but no command, so nobody could run it
  without writing Rust. The new command reads your own log, or the file given
  with `--path`, prints how many entries verified, and exits with status 1
  when the chain is broken. It names the first line that fails and says why:
  an edited or reordered entry, a failure entry carrying a detail its hash
  does not cover, or a line that is not an entry at all. A missing log is an
  error, and the command does not create one. It refuses `--ssh`, because the
  log it reads is on this host.
- **The PAM plugin checks how new passwords are hashed (#191).** Nothing
  looked at `ENCRYPT_METHOD` before, so a host hashing passwords with MD5, or
  with DES, which keeps only the first eight characters, scanned clean. Three
  new directives judge it: `ENCRYPT_METHOD`, held to `YESCRYPT` where the
  host's `pam_unix`, the `libcrypt` it links against (`libcrypt.so.2` on
  Fedora, RHEL and Arch, `libcrypt.so.1` elsewhere) and shadow all support it
  and FIPS mode is off, and to `SHA512` otherwise; `YESCRYPT_COST_FACTOR`, at
  least 5; and `SHA_CRYPT_MIN_ROUNDS`, at least 100000 where new passwords are
  SHA-512. The scan reads both places that decide it, `/etc/login.defs` and
  the `pam_unix` password lines of the PAM stack, which override it, and
  reports the weaker. The stack lines are read from the shared files and from
  the `passwd`, `chpasswd` and `newusers` services, each where Linux-PAM looks
  for it (`/etc/pam.d`, then `/usr/lib/pam.d`, where openSUSE installs
  `common-password`, then `/usr/etc/pam.d`). `apply` writes `login.defs` only
  and reports a stack line that overrides it as a manual step, as it already
  does for `deny` and `remember`. A host already on yescrypt is never moved
  down, and a host that cannot confirm yescrypt is never moved to it: every
  shadow before 4.20.0 falls back to DES for a method it was built without,
  and RHEL 9's is built without yescrypt. A host on salted SHA-512 that would
  be moved to yescrypt gets a Low finding with no compliance mapping, because
  SHA-512 is what the DISA STIGs require. A raised cost is accepted only where
  ten simultaneous password checks fit in half the host's memory; one that
  does not is refused once and is never written or offered as a `rounds=` step
  for the stack, which on Linux-PAM before 1.6.0 is what every user's password
  gets, and the plan raises the host to the largest cost it can carry
  instead, never less than 5. The default stays at 5 (16 MiB, about 20 ms),
  the cost libxcrypt, shadow and `pam_unix` all use when nothing names one,
  because a cost of 11 (1 GiB per check) makes every simultaneous password
  check claim a gigabyte and rejects correct passwords on a host that cannot
  spare it.
- **The scan reports a yescrypt cost the host's memory cannot carry (#191).**
  The cost check only asks whether a cost is high enough and `apply` never
  lowers one, so a small VM given the 1 GiB of cost 11 by hand scanned clean.
  `pam-yescrypt-cost-memory` reports the highest cost on any path when it is
  above 5 and above what the memory guard allows, as a Medium advisory with no
  compliance mapping. A cost chosen on purpose is accepted with
  `[pam.exceptions.YESCRYPT_COST_FACTOR]`.
- **The scan counts stored passwords that still use an older scheme (#191).**
  A stored hash keeps its algorithm until the password is set again, whatever
  the configuration says. `pam-stored-password-hashes` counts those accounts
  by scheme name only: `/etc/shadow` is read in the target's own shell and no
  hash, salt or user name leaves it. The finding is read-only, needs root, and
  says how to list the accounts on the host itself.
- **The PAM plugin can enforce NIST SP 800-63B-4 instead of character classes
  and a 90-day expiry (#190).** `[pam] password_policy = "nist-800-63b"` raises
  `minlen` to 15, sets the four libpwquality credits to 0, so no digit, capital
  or symbol is demanded and none shortens the minimum, switches `minclass` and
  `maxclassrepeat` off, since either one at 4, as the CIS and STIG benchmarks
  set them, refuses every passphrase made of words, and writes
  `PASS_MAX_DAYS 99999`, so new accounts are not made to change their password
  on a schedule. Lockout, password history and the minimum age stay as they
  were, and libpwquality's dictionary check is left as the host has it. Once
  `apply` has run, a passphrase made of plain words, which the old rules refused
  for lacking a digit, is accepted, apart from the occasional phrase
  libpwquality's dictionary check refuses, wherever the PAM stack loads
  `pam_pwquality.so` and sets no composition rule on that line itself. The
  default stays `"classic"`, the rules every earlier release enforced, so
  nothing changes on a host whose configuration does not ask for it. The report
  stays honest about the choice: a CIS, DISA STIG or PCI DSS control whose rule
  the policy drops reads Fail, through an Info finding that names the policy,
  and an auditor's accepted deviation is recorded as an ordinary exception,
  which, being keyed by directive, lists it under the CIS and DISA STIG
  controls as well as PCI DSS. The
  NIST SP 800-53, NIST SP 800-171 and FedRAMP controls do not fail for it,
  because their current texts require neither a password lifetime nor
  composition rules. A value that meets neither policy, such as
  `PASS_MAX_DAYS 0`, is one ordinary finding that fails every control. Every
  write that relaxes a rule the host had names the policy, in `apply` and in
  the dry run. The key is refused in any section but `[pam]`, and a value the
  tool does not know stops the configuration loading.
- **SSH can ask for the account password after the key, if you switch it on
  (#185).** A key on its own is a file on the client, and whoever copies it
  logs in. `[ssh.directives] AuthenticationMethods =
  "publickey,keyboard-interactive"` in your own config now makes the SSH
  plugin require the key first and the account password through PAM after it.
  It writes `AuthenticationMethods`, `KbdInteractiveAuthentication yes` and
  `UsePAM yes` together to `00-hardener.conf`, which sshd reads before Arch's
  `99-archlinux.conf` and every other shipped drop-in, and leaves
  `PasswordAuthentication` at `no`. Nothing changes for anyone who does not set
  it. `scan` reports an opted-in host that does not enforce it as
  `ssh-authenticationmethods`, `apply --dry-run` previews the settings and
  says that the account check runs only in the apply, and rollback or removing
  the directive takes them out again. On Gentoo,
  whose `sshd_config` includes the drop-ins at its foot, the apply also
  switches on a `KbdInteractiveAuthentication no` it finds above that
  `Include`, since sshd reads that line before every drop-in. Before writing,
  `apply` reads the staged candidate with `sshd -T`, because `sshd -t` checks
  only the global lists, and compares it with the same apply staged without
  the second factor. It checks that the key, `KbdInteractiveAuthentication
  yes` and `UsePAM yes` are what sshd will run with (a `UsePAM no` above the
  main file's `Include` passes `sshd -t` and stops every login after the key),
  that the PAM service sshd uses, `PAMServiceName` included, reaches
  `pam_unix`, that an apply over `--ssh` keeps its own account's key-only
  login, and that every account that logs in over SSH keeps a way in from two
  addresses, loopback or the session's and one no `Match` block names: every
  account with a key file, `nologin` shells included, and every password-only
  account an exception keeps password login open for. It refuses where
  switching keyboard-interactive on would turn a `Match` list into a
  password-only login. Logins through `AuthorizedKeysCommand`,
  `TrustedUserCAKeys`, `HostbasedAuthentication`, or Kerberos where a keytab
  exists, cannot be checked and are refused until an exception names them. A
  default Arch install is among them, because its systemd package sets
  `AuthorizedKeysCommand` in `20-systemd-userdb.conf`. If
  a check fails, the second factor is left out, the rest is still hardened,
  and the run fails naming the reason; when it goes ahead, the run names every
  account that will now be asked for its password, since a script logging in
  as one with a key alone stops working. Accounts can be accepted as losing
  SSH access with `[ssh.exceptions."second-factor-lockout"]`. Any other
  `AuthenticationMethods` value is refused when the config loads. Three
  root-gated tests hold the `sshd -t` candidate, the reading of `sshd -T` and
  the Gentoo layout against a real sshd, and CI's root job runs them.
- **`--ssh-control-path` runs over an SSH connection you opened yourself
  (#185).** The remote mode connects with `BatchMode=yes` and cannot answer a
  password prompt. Open a ControlMaster connection once, answering the prompt,
  and pass its socket: every command then runs over it, as the account that
  opened it. That suits a scan of what the account can read; where
  `sshd_config` is root-only, as on Gentoo, Fedora, RHEL and Rocky, the SSH
  checks come back unchecked. It is for the CLI's global `--ssh` only; `batch`
  refuses it, and the desktop does not offer it yet.

### Changed

- **Gentoo is the seventh tested distribution.** Every test suite, and
  `release-readiness-root.sh`, now runs on Gentoo's systemd stage3 by
  default beside the six it ran on before. The readiness run on 2026-12-20
  passed it in every suite. OpenRC is not tested. Building the Gentoo
  container compiles jq and bluez, which have no matching binary package,
  so a readiness run takes longer than before.
- **The workspace manifest no longer declares dependencies that nothing
  uses.** Cargo 1.100 warns about each one on every build, and there were
  seven. `argon2`, `config`, `procfs` and `sysinfo` had no user in any crate,
  and nothing depends on `hardener-ui`, so those five entries are removed.
  `hardener-state` and `hardener-compliance` were declared and then named by
  path in the four manifests that use them, which now take the workspace
  entry like the other internal crates. No built crate changes.
- **The execution context no longer reads the local host's identity.**
  Every context took the distribution, hostname and kernel version from the
  machine running the tool, even when it scanned a remote host over SSH, and
  nothing ever read them. The struct holding them is removed, along with the
  `hostname` dependency of `hardener-core`.

### Fixed

- **A rollback no longer leaves `/etc/audit/audit.rules.prev` behind when
  something else compiles the audit rules during it.** The audit plugin
  removed that backup only if it appeared during its own reload after the
  restore. Where auditd fails to start, systemd keeps retrying it, and on
  Fedora and RHEL each retry runs `augenrules` through
  `audit-rules.service`. A compile that landed while the restore was still
  working wrote a `.prev` before the reload began, so the rollback kept it.
  Each reload is now told which paths the restore removed, and the audit
  plugin removes any of those it finds afterwards. This failed the
  cross-distribution suite on the Rocky container on 2026-08-19 and again
  on 2026-12-20. The suite also waits for systemd to stop retrying auditd
  before section 12A rolls back, so that section measures the rollback
  and not the container.
- **A single-quoted `/etc/os-release` is read correctly.** os-release(5)
  allows single quotes, and Gentoo writes every value in them, but only
  double quotes were removed, so Gentoo's ID was read as `'gentoo'` with the
  quotes and the updates plugin said `Distribution ''gentoo'' is not
  supported`. Any distribution spelled that way was refused the same way,
  including one on the supported list. Values are now unquoted as the
  manual describes, escapes included. The cross-distribution suite and the
  nftables fixture had the same bug in shell and are fixed too.
- **The `PASS_MIN_DAYS` "not enforced" finding no longer says the value is
  already correct.** It is raised before `/etc/login.defs` is read, and on a
  stock Gentoo host the file has no `PASS_MIN_DAYS` line, so the sentence was
  false until `apply` had run. It now says what `apply` does.
- **A scan without root no longer fails on a drop-in it may not read
  (#185).** The SSH plugin writes its own drop-in, `00-hardener.conf`, as
  `0600 root:root`. Arch, Debian and Ubuntu keep `sshd_config` readable by
  everyone, so after the first apply every scan as an ordinary user ended
  with "scan did not complete: Cannot read the included file", and did not
  say that root was what it lacked. A drop-in or drop-in directory that
  refuses the read is now treated like a root-only `sshd_config`: the scan
  completes, and each SSH check is listed as unchecked with "reading
  /etc/ssh/sshd_config.d/00-hardener.conf requires root". A drop-in that
  fails to read for any other reason still fails the scan. Found by the #185
  login test on an Arch VM.
- **A refused second factor is explained once, not three times (#185).** The
  apply printed the same paragraph after the plugin's count, as the failed
  change, and again as that change's detail. The count now stands alone
  where a failed change beneath it carries the explanation, and a change's
  detail is left out where its description already holds it word for word.
  This is in the text output of `apply` for every plugin. JSON output is
  unchanged.
- **An apply says which lines it takes out of the SSH drop-in (#185).** Each
  apply rewrites `00-hardener.conf` to the directives that still need it, so
  a line left out is removed from the host. Switching the second factor off
  reported one rewrite and a restart while `AuthenticationMethods`,
  `KbdInteractiveAuthentication yes` and `UsePAM yes` left the file. The
  apply now lists them in one change: "`00-hardener.conf` no longer sets:
  ...". The dry run does not preview that line yet.
- **An audit apply whose load failed is retried by the next run (#211).** The
  apply loaded the rules only when it had changed a file. A run whose
  `augenrules --load` failed had already written the files, so every later
  run found them correct, loaded nothing and reported "no changes needed",
  while the kernel kept the old rules and the scan went on raising them with
  the apply as its remedy. Measured on an Arch VM: after one failed load the
  second run reported clean with `auditctl -l` printing "No rules" and the
  scan raising all 22. A run that changes no file now reads `auditctl -l`
  and loads the files when the kernel is behind them: a category the rules
  file holds with no loaded rule carrying its key, or a loaded `never,task`
  rule that no rules file holds any more. These are the scan's own two
  questions. The change names what the kernel lacked, and a load that exits
  0 and leaves the kernel behind fails the run. `apply --dry-run` already
  said "Add 22 audit-rules" on such a host, a line the apply then did not
  keep, and it now names a load made for a `never,task` rule as well. Where
  the list cannot be read, as in a container or without
  root, nothing is loaded, as before. A kernel locked with `-e 2` is still a
  skipped change that names the reboot, and the run after it now says so
  again where it used to say nothing. A rule that drifted inside a category
  whose key is still loaded is not seen, by this or by the scan.
- **An audit entry's hash now covers its whole timestamp.** Every release up
  to 1.10.0 hashed the timestamp as whole seconds and stored it with its
  fraction, so the fraction could be edited and `hardener audit verify` still
  passed. New entries hash the timestamp as stored. Existing logs keep
  verifying, because the check accepts both forms, and in entries written
  before this change the fraction stays unprotected: they cannot be rehashed.
- **Password expiry or lockout switched off no longer reads as compliant
  (#190).** `PASS_MAX_DAYS -1` disables expiry and `0` expires every password
  as soon as it is set, and faillock's `deny = 0` disables lockout. All three
  scored as stricter than the baseline, because a smaller number counted as
  stricter all the way down, so a host with expiry or lockout off passed every
  control the check maps to. An override of `PASS_MAX_DAYS = "-1"` or
  `deny = "0"` in `config.toml` was even written to the host as a tightening.
  Only a positive number now counts as a working limit for these two
  directives, the way `maxrepeat = 0` is already treated. Such a host gains a
  finding on its next scan and `apply` writes the baseline, while a stricter
  positive value is still kept. The upgrading guide has a section on checking
  a host.
- **The README no longer says a deleted audit entry does not verify (#213).**
  That is true for an entry removed from the front or the middle of the log.
  An entry removed from the end is not detected, because the chain has no
  expected length and no anchor outside the file. The module's own header has
  said so since August. The README, `what-is-not-proven.md` and the new
  command's output now say it too, on a passing run as well as a failing one.
- **A command refused at the privilege gate now reaches the audit log
  (#212).** `hardener apply`, `rollback` and `checkpoint create` stopped with
  "Root privileges required" before anything was recorded, while `batch apply`
  and `batch rollback` recorded the same refusal. So whether an attempt showed
  up in the trail depended on which command was typed. The case that matters
  is `--ssh` from a root shell: the remote session turns out to be
  unprivileged, and the host's own log in `/var/log/linux-hardener` held no
  trace of the attempt. All three commands now write a failure entry that
  names the session that refused. A dry run never reaches the gate, so it
  still records nothing. An unprivileged local run can only write to its own
  log, as before, so this gives nobody a way into root's trail.
- **The SSH plugin reads Gentoo's `sshd_config` (#185).** Gentoo's file
  includes its drop-ins near its end with
  `Include "/etc/ssh/sshd_config.d/*.conf"`, quoted, and sshd drops the
  quotes. The plugin kept them, read the pattern as a relative path, and could
  not list `/etc/ssh/"/etc/ssh/sshd_config.d`, so on a stock Gentoo host the
  scan reported every SSH check as unchecked and the apply refused to run.
  `Include` lines are now split the way sshd splits them, quotes, escapes and
  a trailing comment included.
- **The `sshd -t` check reads the new SSH drop-in, not the copy it replaces
  (#185).** The candidate was the new body of `00-hardener.conf` pasted ahead
  of the main file, whose `Include` then read the old copy on disk as well. A
  rewrite that drops a directive was checked with the dropped value still in
  force behind it, and on openSUSE a stale `KbdInteractiveAuthentication no`
  made `sshd -t` refuse the very apply that would have removed it. The
  candidate now names the drop-in files one by one in sshd's own order, with
  the new body staged where `00-hardener.conf` sorts.
- **A remote connect that stops at a password prompt says so (#185).** A host
  that accepts the key and then asks for keyboard-interactive ends the login
  with `Permission denied (keyboard-interactive)`, and the error told the
  operator to load a key that had already worked. It now names the second
  factor and the two ways round it.

### Security

- **`serde_json` moves from 1.0.145 to 1.0.157 for RUSTSEC-2026-0649 and
  RUSTSEC-2026-0650.** The first is `RawValue` skipping JSON validation when
  it is read out of a map, and no workspace crate uses `RawValue`. The second
  is a stack overflow when untrusted input is parsed into an untyped `Value`.
  Which of the project's JSON inputs go through `Value` was not audited, so
  the upgrade is the answer for both. The workspace manifest now asks for
  1.0.157 so an older version cannot come back, and the detached fuzz
  lockfile moves from 1.0.151. `ryu` leaves `serde_json`'s dependencies and
  `zmij` 1.0.23 arrives in its place.
- **`lettre` moves from 0.11.24 to 0.11.26 for five advisories,
  RUSTSEC-2026-0665 to RUSTSEC-2026-0669.** It sends the scheduler's email
  notifications. One of the five matches how the project calls it: the
  notification body is a `String`, and converting its line endings took time
  that grew with the square of the number of lines (RUSTSEC-2026-0666). The
  body is the tool's own scan summary. Which of its fields somebody else
  could lengthen was not audited. The other four need things the project does
  not do. It builds no file transport (RUSTSEC-2026-0665) and no `wasm32`
  copy of `lettre` (RUSTSEC-2026-0667), it sets one typed header and no
  header names of its own (RUSTSEC-2026-0668), and it passes no `hello_name`
  or custom command parameter (RUSTSEC-2026-0669). The scheduler's manifest
  now asks for 0.11.26 so an older version cannot come back. The fuzz
  lockfile never carried `lettre`.
- **Both lockfiles are brought up to date, and ten of the thirteen warnings
  `cargo audit` printed are gone.** `tauri` moves from 2.11.3 to 2.13.1 with
  `wry` 0.58.2 and `tao` 0.38.0, and the GTK bindings under them leave the
  0.18 generation. `glib` is 0.22.11 now, outside RUSTSEC-2024-0429, so
  `.cargo/audit.toml` accepts nothing any more. Seven unmaintained crates
  left the lockfile and their entries left `deny.toml`: the two
  `proc-macro-error` crates and the five `unic-*` Unicode tables. `chrono`,
  which only `serde_with` kept in the lockfile, is out of it as well. The
  yanked `pin-project-lite` 0.2.16 and `spin` 0.9.8 are replaced, and so are
  the yanked `serde` 1.0.229 and `pin-project-lite` 0.2.17 in the detached
  fuzz lockfile, which now audits with no warning at all. `leptos` moves
  from 0.8.14 to 0.8.23. `wasm-bindgen` moves from 0.2.122 to 0.2.129 and
  is held there by the frontend's manifest: 0.2.130 warns on every build
  that the stripped bundle has lost its `target_features` section, and
  changes how it treats such a bundle. Its advice is to run `wasm-opt`
  in place of stripping, which the frontend build does not do yet. The
  schemas under `src-tauri/gen/schemas` are the ones `tauri-build` 2.8.1
  writes. They show that `core:default`, which the main window is granted,
  is five commands larger in this `tauri`: `resolve-external-bin` among the
  path lookups, and four tray calls that set an icon or show the menu. The
  capability file itself is unchanged. Three warnings stay, each for a crate
  marked unmaintained with no
  release to move to: `paste` under `leptos`, and `rustybuzz` with
  `ttf-parser` under `krilla`, whose newest release, 0.8.2, still uses
  `rustybuzz`. `SECURITY.md` says why each is accepted.

## [1.10.0] - 2026-12-04

### Added

- **The README says where the default values come from, and a new reference
  page lists every one (#189).** linux-hardener follows no single hardening
  guide, and nothing said so. A short README section now explains that the
  baseline is the project's own choice, that most values were set in November
  2025 with no recorded source, and that most agree with the CIS Benchmarks or
  the DISA STIGs without matching either on every setting.
  `docs/reference/baseline-sources.md` lists every setting the plugins check
  with its default, comparison, severity, any recorded source, the closest
  match among the guides, and what the main guides ask for, each guide dated.
  It explains how the baseline relates to compliance profiles, directives,
  exceptions and scope, and says how to propose a change. It also lists the
  controls a host can pass without doing what the control's own text asks, in
  four kinds: the control wants a stricter value; it asks for something the
  check does not read, such as file ownership, the audit log size or the
  SELinux boot setting; the host has switched the check off with a value the
  code ranks as strictest (faillock `deny = 0`, `PASS_MAX_DAYS -1`,
  `ClientAliveCountMax 0`); or the STIG asks for exactly 1 where the baseline
  writes 2 (`kptr_restrict`, `ptrace_scope`). It also records that the PAM
  plugin's three PCI DSS identifiers are PCI DSS v3.2.1 numbers, which name
  unrelated requirements in v4.0.1. A **Propose a baseline change** issue form
  and a section in CONTRIBUTING.md ask for the evidence such a proposal needs.
- **`validate_baseline_sources.py` holds that page to the code.** It reads the
  baseline tables in the kernel, SSH, PAM, services, permissions, firewall and
  audit plugins, and fails when a default, comparison or severity differs from
  its row, when a setting has no row or a row names one the code dropped, and
  when a row does not say where its value came from. It also fails on any new
  table of a plugin struct it does not read yet, so a check added in a new
  file cannot pass with no row, and on a comparison the page's legend does not
  define. Each listed Pass that falls short must name a control the check's own
  mapping arm still holds, so a plugin that drops the mapping fails the row
  even while `profiles.rs` keeps the identifier, and a switched-off row fails
  once its comparison is fixed. The baseline values README quotes, and its
  sentence on what a Pass means, are held too, against the Fail, Manual Review
  and Pass arms of the report generator. `validate_all.py` now runs 30 checks
  and fails until a changed default and its row agree; CI does not run it.

### Changed

- **Building from source now needs Rust 1.94 (#188).** The workspace moves
  from `sqlx` 0.8.6 to 0.9.1, and every 0.9 release declares Rust 1.94. The
  code itself still needs only 1.88. Where a distribution's own `rustc` is
  older, a toolchain from rustup meets it. The prebuilt binaries are
  unaffected. The SQLite features stay what 0.8.6 compiled in: the bundled
  SQLite and unlock-notify, without the extension loading and deserialisation
  that 0.9's plain `sqlite` feature adds. sqlx 0.9 accepts only literal SQL
  unless a statement is marked as audited, so the dynamic statements are now
  literals with bound values where SQLite allows it, and the three still built
  at run time carry a written reason why nothing from outside reaches them.
  The schema, the migrations and the connection settings are unchanged. `rsa`
  leaves both lockfiles, since 0.9 no longer pulls it in through MySQL
  support, and with it the RUSTSEC-2023-0071 entry in `.cargo/audit.toml` and
  `SECURITY.md`.
- **Timestamps now come from `jiff`, behind one module (#197).** The
  timestamps and dates that used the `chrono` crate now go through a single
  `time` module in `hardener-types`, which uses `jiff` 0.2, and a new test
  fails if any other crate depends on either library. Nothing
  stored or printed changed: the history databases, the audit log, the reports,
  the file names and the desktop's text read as they did before. At that stage
  `chrono` was still built, only for the cron library the scheduling daemon
  used, so RUSTSEC-2026-0543 and RUSTSEC-2026-0555 stayed accepted. The next
  entry records how the daemon's cron library was replaced.
- **The daemon reads its schedule with `croner` 4 and its own wait loop
  (#197).** `tokio-cron-scheduler` has left the workspace. The schedule is
  still a six-field cron expression, read in UTC, and the default is still
  02:00 UTC. A scan missed while the machine was suspended runs once on
  resume, and it may start up to 30 seconds late. Missed scans never queue up.
  Steps written `N/S`, such as `0 0/20 * * * *`, still parse and run from N
  to the end of the field. croner's own migration notes name this step form
  as the breaking parse change in 4.0, and the parser now sets
  `sloppy_ranges(true)`, the switch those notes give to undo it. Nine
  expressions were checked against the parser 1.9.1 used and fire at the same
  instants: steps written `N/S`, `L`, `W`, `#`, `@daily` and a year field.
  Two forms that 1.9.1 refused are now accepted: a step with no start, such as
  `0 /10 * * * *`, which reads as `*/10`, and `LW` in the day of month, the
  last weekday. A last Sunday written with `7` now fires where it did not,
  which differs from 1.9.1. Measured here, `0 0 3 * * 7L` parsed under 1.9.1
  and never fired, and it now fires at 03:00 UTC on the last Sunday of each
  month. croner's 4.0.3 changelog gives `7#L` the same change, which was not
  measured here. If the schedule task ends by itself, `daemon start` returns
  an error and exits non-zero.

### Fixed

- **A failed apply, rollback or checkpoint delete now reaches the audit
  log.** Five places handed a failure to an audit writer that only accepts
  successes, and ignored its refusal, so the runs an auditor most wants to
  see left no entry. A plugin whose apply returned an error outright was
  never logged either, nor was a rollback refused before it restored anything
  or a checkpoint that could not be created. Each of these now writes a
  failure entry carrying its reason: the plugin's own error for `apply`, which half failed for
  `rollback`, and the failed plugins by name for `batch apply`. Successful
  runs are logged as before, and the hash chain still verifies. If an entry
  cannot be written, the command now says so on stderr.

- **The desktop and the documents say the daemon's schedule is UTC.** The
  daemon has always read its cron schedule in UTC, but the desktop's presets
  read "Daily at 2:00 AM", which looks like local time. They now name the zone,
  as in "Daily at 02:00 UTC", and so do the custom cron hint, the CLI help, the
  man page, `daemon status` and the reference documents. The systemd timer is
  a different mechanism and runs on the system's local time, as systemd reads
  an `OnCalendar` expression that names no time zone. The packaged timer, the generated one, the `systemd` help and
  the documents now say so. No firing time changed, and no default or parsing
  changed either.
- **The packages carry the licences of the fonts the binaries embed.** The
  PDF report embeds Noto Sans and the desktop embeds Martian Mono and IBM Plex
  Sans, all three under the SIL Open Font License 1.1, which requires its text
  to accompany every copy. Noto Sans had no licence text in the tree at all and
  now has `crates/hardener-compliance/src/fonts/LICENSE-noto-sans.txt`. The
  PKGBUILD and the RPM spec install all three licence files beside the
  project's own, and the Debian copyright file gains a stanza per font and the
  OFL text.
- **The licence fields name OFL-1.1 wherever the fonts ship.** They read
  `Apache-2.0` alone, which left the fonts out. `hardener-compliance` and
  `hardener-ui`, the two crates with font files in them, now declare
  `Apache-2.0 AND OFL-1.1`, and `deny.toml` allows OFL-1.1 for those two crates
  only. The PKGBUILD and `.SRCINFO` list both licences, and the RPM spec and the
  Tauri bundle settings carry the same expression. The README and the man page
  now say which fonts the binaries embed. The other crates keep `Apache-2.0`,
  since they hold only the project's own code.
- **The release tarballs carry `LICENSE` and the Noto Sans licence.** Each
  archive held the `hardener` binary and nothing else, though the binary embeds
  Noto Sans for PDF reports. The two licence texts now sit beside it at the
  archive root, so extracting and installing works as before.
- **The Tauri bundles and the Docker image carry the licence texts too.**
  `cargo tauri build` made a `.deb`, an `.rpm` and an AppImage with no licence
  file in any of them. The `.deb` now installs `packaging/debian/copyright` as
  its copyright file, and the other two install `LICENSE` and the three font
  licences under `/usr/share/licenses/linux-hardener/`. The Docker image adds
  `LICENSE` and the Noto Sans licence there, and labels itself
  `Apache-2.0 AND OFL-1.1`.
- **The README no longer says the permissions plugin checks ownership (#189).**
  It checks file modes only, and the owner and group in its table are never
  read. README also stops saying a report "cannot claim compliance the tool did
  not measure": a covered control passes when its plugin finds nothing weaker
  than the baseline, which is not always everything the control asks for. Its
  known limitations gain a bullet saying so, held by `validate_readme_claims.py`
  to the report generator's status chain. README, CONTRIBUTING.md and the
  configuration reference no longer say a directive can only tighten without
  naming the three settings where the code ranks switching the check off as
  the strictest value. The comment on the SSH key-exchange list, which named
  "OpenSSH 10 defaults and Mozilla Modern" as its source, now names ssh-audit's
  Hardened OpenSSH Server v9.9 policy as the nearest published list, a match
  rather than a recorded source; neither of the old names matched it. The
  architecture document's plugin table, which listed 4 of the 18 kernel
  settings and 3 of the 8 SSH directives and claimed a SUID/SGID check, and
  the permissions plugin's module comment, which claimed SUID/SGID,
  world-writable and SSH key checks, now say what the plugins check.

- **The audit scan reports a loaded `never,task` rule (#201).** Fedora 44 and
  openSUSE Leap 16.0 ship `-a task,never` in their default audit rules, and
  that rule makes every new process skip audit rule processing. The plugin's
  rules loaded beside it and the scan reported them as present, while the
  syscall rules and file watches among them recorded nothing for any process
  started afterwards. The scan now raises `audit_never_task_rule` at High,
  quoting the rule as the kernel lists it, with or without a filter. A scan
  that cannot list the rules, for want of root or of `auditctl`, reports the
  check as unchecked instead of saying nothing. A host that keeps the rule on
  purpose can declare the exception key `auditd-never-task`. What `apply` does
  about the rule is the next entry.
- **`apply` comments out the stock `never,task` rule (#204).** The finding
  above came straight back after every `apply`, because the rule sits in a
  file the distribution ships and the plugin wrote only its own. `apply` now
  looks through the `*.rules` files in `/etc/audit/rules.d/` and comments out
  a line that is exactly `-a task,never`, leaving the original text in the
  file behind a `#`, then reloads. `apply --dry-run` names the file and the
  line first. A rule with a filter or a key was written by a person, so it is
  left in place and the run fails until it is removed or the
  `auditd-never-task` exception is declared. A stock rule is treated the same
  way where its file, or `/etc/audit/rules.d` itself, is a symbolic link,
  because a rollback could not undo a write through one. With that exception
  `apply` writes to none of those files. The run that makes the edit exits non-zero,
  and so does its dry run: a process that was already running stays exempt
  until it restarts, so the job is not finished until the host is rebooted or
  its long-running services are restarted. The next run is clean. A rollback
  puts the distribution's file back as it was, which loads the rule again.

### Security

- **Checkpoint signing moves to `ed25519-dalek` 3 (#208, RUSTSEC-2026-0620).**
  The advisory, published on 2026-11-29, reports an arithmetic bug in the
  AVX-512 code of `curve25519-dalek` 4.1.3, which the checkpoint signer reached
  through `ed25519-dalek` 2.2.0. The workspace and the fuzz lockfile now build
  `ed25519-dalek` 3.0.0 on `curve25519-dalek` 5.1.0, where it is fixed. No
  code changed. The key files, the signatures and the public key format are
  what they were, so checkpoints signed by an earlier release still verify,
  and a new test pins the signer to the first test vector of RFC 8032 so that
  a later library change cannot quietly break that.
- **A password no longer gets in through keyboard-interactive on a host the
  scan calls hardened (#186).** sshd has two methods a typed password
  satisfies, `password` and `keyboard-interactive`, and
  `PasswordAuthentication no` closes only the first. openSUSE Leap 16.0 sets
  `KbdInteractiveAuthentication` nowhere, so sshd's default of `yes` applied:
  after `hardener apply` the account password still logged in while the scan
  passed CIS 5.2.11. The other five distributions switch it off themselves,
  which the plugin never checked. `KbdInteractiveAuthentication` is now a
  managed directive, Critical, with a target of `no`, and it shares the
  compliance mappings of `PasswordAuthentication`, so those controls fail
  while either method takes a password. A host that leaves the keyword unset
  gains that finding on its next scan. The older names
  `ChallengeResponseAuthentication` and `SkeyAuthentication` are read as the
  same option in sshd's own first-wins order, and where the main file uses one
  `apply` rewrites that line. The directive is left alone where no
  `AuthenticationMethods` list lets keyboard-interactive finish a login on
  passwords alone, so `publickey,keyboard-interactive` is neither reported nor
  written over. The `PasswordAuthentication` finding no longer describes
  itself as requiring key-based authentication only.
- **`event-listener` moves from 5.4.1 to 5.4.2 for RUSTSEC-2026-0221.** The
  older version marked its stack listener `Send` and `Sync` whatever tag it
  carried, so a `!Send` tag could cross threads in safe code. It reaches the
  binaries through `sqlx-core` and through `async-lock` under Leptos, and no
  workspace crate depends on it directly. 5.4.2 also drops `concurrent-queue`,
  which leaves the lockfile. The detached fuzz lockfile was already on 5.4.2.
- **`quinn-udp` moves from 0.5.14 to 0.5.16 for RUSTSEC-2026-0538.** A
  truncated datagram could leave its receive loop spinning. It sits in the
  lockfile under `quinn`, which `reqwest` lists for HTTP/3, but no build turns
  that on, so no binary contains it. The fuzz lockfile never carried it.
- **`rustix` moves from 1.1.2 to 1.1.6 for RUSTSEC-2026-0486.** Its xattr
  functions marked unwritten bytes as initialised when given an empty buffer.
  It reaches the binaries through `tempfile`, and the fuzz lockfile moves from
  1.1.4 to the same version.
- **`url` moves from 2.5.7 to 2.5.9 for RUSTSEC-2026-0592.** `Url::origin()`
  called itself once for every `blob:` prefix on a URL, with no limit, so a URL
  nested deeply enough overflowed the stack and killed the process. The
  scheduler uses `url` to parse the webhook address from its own configuration,
  and no workspace crate calls `origin()`. What the crates that depend on `url`
  do with it was not audited. `form_urlencoded` moves to 1.2.3 with it, the
  scheduler's manifest now asks for 2.5.9 so an older version cannot come back,
  and the detached fuzz lockfile moves from 2.5.8.
- **`cookie` moves from 0.18.1 to 0.18.3 for RUSTSEC-2026-0594.** A process
  that forks and then adds private cookies in more than one of the resulting
  processes could repeat a nonce. `cookie` reaches the desktop binary through
  `tauri`, and no workspace crate depends on it or uses private cookies.
- **`lettre` moves from 0.11.22 to 0.11.24 for six advisories in its SMTP
  client, RUSTSEC-2026-0560 to RUSTSEC-2026-0565.** It sends the scheduler's
  email notifications. With `smtp_tls = true`, the default, the connection
  starts in cleartext and upgrades with `STARTTLS`, and three of the six apply
  to that path: someone between the host and the mail server could forge the
  server's replies, so a rejected notification looked delivered
  (RUSTSEC-2026-0560), crash the sending task with an `EHLO` reply line of
  white space (RUSTSEC-2026-0562), or send a reply that never ends until
  memory ran out (RUSTSEC-2026-0565). The mail server itself could do the
  last two under either setting. The other three need input the project does
  not take from outside: the sender and the recipients come from the
  operator's own configuration, and the body is a `String`, whose line endings
  `lettre` converts before sending. The manifest's minimum moves to 0.11.24
  too, so no build can resolve an affected version. `email-encoding` moves to
  0.4.3 with it and brings in `base64` 0.23.1. The fuzz lockfile never carried
  `lettre`.
- **Nothing builds `chrono` or `chrono-tz` any more (#197).** RUSTSEC-2026-0543
  and RUSTSEC-2026-0555 marked every version of both unmaintained on
  2026-11-17, so no upgrade could clear them, and `cargo deny` treats an
  unmaintained crate as an error. Neither advisory reports a defect. Both
  crates were accepted in `deny.toml` while the daemon's cron library built
  them. That library is gone, and `chrono-tz` has left the lockfile with it.
  `chrono` stays listed there only under `serde_with`, which does not build
  it: `cargo tree -i chrono --target all` prints nothing, which shows that no
  crate in the build depends on it on any target. With the two entries taken
  out of `deny.toml`, `cargo deny check` passes and names neither advisory,
  and `cargo audit` exits 0. It prints one warning, for RUSTSEC-2026-0543 on
  the `chrono` line under `serde_with`, and nothing for RUSTSEC-2026-0555.
  The acceptance and its section in `SECURITY.md` are removed.
- **`pin-utils` leaves the lockfile, for RUSTSEC-2026-0441.** Its repository
  was archived on 2026-10-01, so it will get no more releases. `futures-util`
  0.3.31 and `hyper` 1.8.1 pulled it in, and both dropped it later:
  `futures-util` in 0.3.32 and `hyper` in 1.9.0. `futures` moves from 0.3.31
  to 0.3.34 and `hyper` from 1.8.1 to 1.12.0, which also takes `num_cpus` and
  `hermit-abi` out. `cargo audit` reports an unmaintained crate as a warning
  and `cargo deny` as an error, so only the deny stage of the push gate
  stopped on it. The fuzz lockfile was already on `futures` 0.3.34.
- **`deny.toml` no longer ignores eleven advisories that match nothing.** The
  ten gtk3 binding advisories, RUSTSEC-2024-0411 to RUSTSEC-2024-0420, were
  withdrawn on 2026-08-14. The eleventh, RUSTSEC-2026-0097, named `rand`
  0.8.5, which left the lockfile on 2026-08-30, and `cargo deny` does not
  check unsound advisories for transitive crates anyway. The five `unic`
  reasons now name `urlpattern` under `tauri-utils` as the crate that pulls
  them in, not `idna`.
- **`rand` 0.7.3 and `fxhash` leave the lockfile, and their two accepted
  advisories go with them.** `tauri-plugin` 2.5.2 switched on the older HTML
  code in `tauri-utils`, which pulled in `kuchikiki`, `selectors` 0.24 and the
  `phf` 0.8 generator, and that generator required `rand` 0.7. `tauri-plugin`
  moves to 2.6.3, which uses the `dom_query` code the rest of the tauri build
  crates already used, and the `phf` copies older than 0.12 leave with it.
  RUSTSEC-2026-0097, `rand` unsound with a custom logger, comes out of
  `.cargo/audit.toml`, and RUSTSEC-2025-0057, `fxhash` unmaintained, comes out
  of `deny.toml`. This code only ever ran at compile time, in build scripts
  and proc macros, and none of it reached a shipped binary. The fuzz lockfile
  never carried it.
- **The bundled SQLite moves to 3.54.1, which fixes RUSTSEC-2026-0459
  (#188).** 1.9.1 compiles in SQLite 3.46.0 from `libsqlite3-sys` 0.30.1, and
  SQLite before 3.54.0 can return uninitialised memory when a database and its
  `-wal` file disagree on page size (CVE-2026-119375). `sqlx` 0.9.1 is the
  first release that accepts a fixed `libsqlite3-sys`, and both lockfiles now
  hold 0.40.0. The acceptance in `.cargo/audit.toml` and `deny.toml` is gone,
  and so is the weekly watch that waited for this release. Exposure on 1.9.1
  is low. The one way in is the scan-history database, whose location a root
  run takes from a config file the desktop user can write: the one the deep
  scan passes to the root CLI, or the user's own config when root keeps the
  user's `HOME` or `XDG_CONFIG_HOME`, as `sudo -E` does. `SECURITY.md` says
  what to do until this release is installed. Checkpoint databases written by
  1.9.1, including one left with an unfolded write-ahead log, are held by
  tests to read back byte for byte on the new SQLite. The Security Audit job
  also audits `fuzz/Cargo.lock`, which nothing read before and which held the
  same copy, and a weekly Advisories workflow audits both lockfiles between
  pushes.

## [1.9.1] - 2026-10-30

### Fixed

- **Building from source the way the README describes works on a fresh clone
  (#183).** The README went straight to `cargo build --release`, but the
  desktop crate embeds `crates/hardener-ui/dist/` when it compiles, and that
  directory comes from Trunk and is gitignored, so a fresh clone stopped with
  `frontendDist ... this path doesn't exist`. The README, `CONTRIBUTING.md`,
  `docs/contributing/building.md` and `docs/contributing/testing.md` now run
  `trunk build --release` first, the order CI and every packaging recipe
  already used.
- **The PKGBUILD builds with Arch's own Rust package, not only with rustup.**
  `build()` compiles the CLI for `x86_64-unknown-linux-musl` and the frontend
  for `wasm32-unknown-unknown`, but Arch's `rust` carries only the host target
  and the makedepends named nothing else, so without rustup the first
  `cargo build` had no musl standard library. `rust-musl` and `rust-wasm` are
  now makedepends. rustup provides both names, so a rustup toolchain still
  satisfies them. The Arch line in the installation guide lists them too.

### Security

- **Notification TLS no longer trusts distrusted intermediates (#184).**
  `rustls-webpki` 0.103.16 fixes RUSTSEC-2026-0382, where certificate
  verification could accept distrusted intermediates, and `webpki-roots`
  1.0.11 fixes RUSTSEC-2026-0381, whose bundled roots trusted distrusted
  emSign intermediates. Both reach the binaries through the scheduler's
  webhook and email clients, `reqwest` and `lettre`. `tokio` moves from
  1.48.0 to 1.54.1 for RUSTSEC-2026-0386, an unsound `AsyncFd` constructor
  nothing in the project calls directly, and brings `mio`, `socket2`, `libc`
  and `tokio-macros` forward with it. The detached fuzz lockfile gets the
  same three fixes.

## [1.9.0] - 2026-09-04

### Changed

- **The console redesign: an ink frame, seven re-paletted themes, bundled
  fonts.** The posture strip and the sidebar are one dark surface in every
  theme, the light one included, and the page sits inside it; eight new
  `--ink-*` tokens carry it, literal per theme so the static contrast
  validator can weigh them. Every accent is now a hue no status colour uses
  and no two themes share: Guardian's accent was the same emerald as a pass
  and Sentinel's the same amber as a warning, and Fortress, Command and
  Midnight Teal were three near-identical blue-blacks. Fortress is a neutral
  slate with steel blue, Command an indigo with violet, Guardian a forest
  with ivory, Sentinel an umber with rose. Martian Mono (variable weight and
  width) is the display face at full width for the score, the strip, page
  titles and the tile digits, and the data mono at 87.5% width; IBM Plex
  Sans is the body face. The score is 64px. The Settings swatches are
  miniatures of the frame each theme draws. All 322 declared colour pairs
  pass in all seven themes.
- **The desktop interface reads as one system: a type scale, tonal depth, one
  primary button, one focus ring.** Page titles set at 24px with tight
  tracking and the score at a 52px mono display size, the only display-size
  object in the app; the tracked all-caps labels (sidebar groups, table
  headers, the Recent Activity heading, timeline dates) are sentence case at
  their normal weight. Surfaces are a change of tone with a faint `--edge`
  rather than a full `--border` (the light and high-contrast themes keep a
  real line), cards no longer light up on hover, and the boxed tab bar is an
  underline strip. The primary button is ink on paper (`--text-primary` fill,
  `--bg-primary` label) instead of a fixed green, which in Guardian was the
  same green as a pass. Radii are three tokens (chips, controls, surfaces),
  every control inherits the one global focus ring, no transition animates
  `all`, and `prefers-reduced-motion` has a floor that stops every animation
  and transition. The Dashboard hero carries a "Security score" label, its
  empty state reads "No score yet" (the header subtitle names the last
  recorded scan; the hero is session-backed, and "Not scanned yet" under
  "Last scanned 2026-02-23" was two true lines that contradicted each
  other), and the Hardening summary column lists the selected areas by name
  under the count. Sidebar icons are 18px so their stroke matches the label
  weight. Hosts and scheduler rules that carried `rem` and `px` literals use
  the shared tokens. `T-DASH-02` asserts the new hero text.
- **Fonts are bundled, not fetched.** `index.html` linked Inter and JetBrains
  Mono from Google Fonts, and the Tauri CSP (`default-src 'self'`, no
  `font-src`) blocked that stylesheet on every launch, so the app had always
  rendered in the desktop's own fonts while the link only phoned home from
  browser previews. The link is gone; two variable woff2 files (Martian Mono,
  IBM Plex Sans, latin subset, OFL, about 85 KB) live under
  `crates/hardener-ui/fonts/`, reach `dist/` through a `copy-dir` link and
  are served from the app's own origin. The stacks fall back to the local
  faces a Linux desktop has (Adwaita Sans and Mono, JetBrainsMono Nerd Font,
  Cantarell, Noto), so a failed load degrades to the previous look.

### Fixed

- **A 2px accent stripe down the sidebar's right edge on every screen.** The
  routed `<main>` takes focus on navigation so a screen reader lands on the
  new page, Chromium treats programmatic focus as focus-visible, and the
  global focus ring drew a 2px accent outline around the whole content area,
  2px outside it, over the sidebar. It appears in every container screenshot
  since the shell was built and no stylesheet rule drew it, so nothing in the
  stylesheet could be found for it. `.app-main:focus-visible` now has no
  outline; a landmark is not a control.

- **The two backend error texts the interface matches on are one definition
  each.** `is_auth_cancelled` recognised a dismissed polkit prompt by a
  substring of a sentence written in the desktop backend, and the "manual
  step" rendering recognised PAM's inline-override refusal by a literal the
  PAM plugin wrote; a rewording on either side would have turned a cancelled
  prompt or a manual step into a reported failure with nothing to say so.
  Both texts now live in `hardener-types` as `AUTH_CANCELLED_MESSAGE` and
  `PAM_INLINE_OVERRIDE_MARKER`, read by the writer and the reader alike.
- **The audit dry-run now previews the rules file the apply will write (#180).**
  The apply compared the whole generated file with the one on disk and
  rewrote on any difference; the dry-run estimated from which rule
  categories `auditctl -l` showed loaded. A template change that kept every
  category, the backlog fix above, previewed as 0 changes on the host it was
  measured on and applied as a rewrite and reload. One renderer now serves
  both, and the dry-run reports `Create`, `Rewrite`, or nothing by the same
  comparison the apply makes; when the file cannot be read (it is held at
  0640, so every unprivileged dry-run on an applied host) it says the apply
  rewrites in that case and why the preview could not compare. Four tests,
  the prelude-only difference among them, shown red first.
- **A compliance report request naming no known framework is refused, not
  answered with nothing.** The desktop commands parse the selection by
  dropping unknown spellings, and nothing downstream refused the empty result:
  the generator ran over zero frameworks and returned an empty report list,
  or wrote a contentless export file. Both commands now refuse before any
  scan is sourced, with one sentence for an empty selection and another,
  naming the spellings, for a selection nothing matched. The compliance tab
  already disables both buttons on an empty selection (T-COMP-07), so the
  refusal is the second door, reached by any other caller of the commands.
  The CLI needed nothing: `hardener report --framework` already refuses an
  unknown name and has no empty form.
- **Audit rules no longer saturate the kernel backlog on a build host.**
  Measured 2026-09-02 on a 16-core box: the backlog sat at its 8192 limit from
  twenty minutes after boot, `audit_lost` passed 564,000, and three 8.1 MB log
  rotations carried the same minute a push gate's cargo cycle ran. The flood
  came from the `delete` and `perm-mod` families, which fired unscoped on
  both arches for every build artefact, SQLite journal rename and browser
  cache sweep. The generated template now opens with `-b 65536` and
  `--backlog_wait_time 0` (augenrules hoists the last `-b` it reads, and
  `hardening.rules` sorts after the numbered files, so the value wins), drops
  the b32 mirrors of those two families, and scopes them to
  `-F auid>=1000 -F auid!=unset`, the CIS form. Identity, time-change,
  network-change, privileged and modules rules are unchanged. Two tests pin
  the shape and the prelude's position in the written file; the prelude test
  was shown red with the emit line removed. Accepted live on the same host
  the same day: the apply rewrote the file and loaded it (the plugin's
  flush-and-retry absorbed the "Rule exists" collision with the old set),
  `auditctl -s` read `backlog_limit 65536`, the loaded set carried the four
  `auid>=1000` rules and no b32 `perm-mod`/`delete` rule, `lost` stayed at
  809751 across the apply, a `hardener-plugins` rebuild and forty 5-second
  samples with `backlog 0` at every one, and a `sudo` exec and an
  `/etc/passwd` touch each landed under their key.

### Added

- **A posture strip on every route and a hardening area map on the
  Dashboard.** The strip is a read-only statusline above the page: score and
  band, live critical and high counts, the last-scan stamp, and a scanning
  segment. It holds no button, heading or live region, so the one scan
  button per page and the hero's status region stay unique for the test
  suite. The area map is one tile per hardening area in the order the
  Hardening page lists them, banded by the worst live severity, with a
  digit row for critical, high, medium and low; an area the scan did not
  reach, one disabled by configuration and one whose scan failed each get
  their own look so none can pass for clean. Policy-excepted findings are
  counted aside, matching the Findings tab's split. Both read a new
  `AppState::last_scan_completed_at`, owned by one `Effect` in `App`, which
  replaces the Dashboard's and Analysis's private history fetches and now
  also refreshes after a privileged deep scan. Five unit tests on the pure
  half, and `T-DASH-12` asserts eight tiles and the kernel tile's band.
- **`scripts/test/ssh-ignored-suite.sh`: the SSH fixture's `#[ignore]` tests in
  one command.** Three binaries gate on `SSH_TEST_HOST` and ran only when
  someone booted the fixture, exported its variables and named each binary
  by hand. The script boots the fixture, reads the `export` line it prints,
  runs the three binaries single-threaded (they share one sshd, and an apply
  restarting it reads as "Connection refused" on a parallel sibling), skips
  the `NFTABLES_LIVE_APPLY_HOST` tests by names read from the test source,
  and stops the machine. Run against a freshly created container, since one
  test asserts an apply changed `sshd_config`. First clean run 2026-09-02
  against a recreated arch container: 14, 9 and 4 passed, none failed,
  three nftables tests skipped.
- **Rollback modal lifecycle browser coverage (T-RBM-01..09).** The
  divergence section of the rollback modal's Result stage had its own tests
  since #143/#152; everything around it shipped on reading alone. Nine
  Playwright cases now drive the Confirm preview and its file kinds, Cancel
  proven not to have invoked the rollback (the mock records every command),
  the unreadable-preview arm, the Restoring stage with Escape held inert
  mid-flight, the cancelled-auth return to Confirm, the hard-error banner,
  the reload section the mock never returned before (`rollback_reloads` was
  absent and `#[serde(default)]` read it empty, so the section had never
  rendered with data), the `reloads_ok()` half of the failure header posed by
  a fixture whose files all restore, and Done dismissing into a live history
  list. The mock grows `rollback_mode=reload_failed|error|cancelled|hold` and
  a default kernel reload; `validate_gui_mock_fixtures.py` gains the
  `ReloadResult` probe the field's absence used to slip past. First executed
  2026-09-02 on all six distributions: 185 of 186, T-RBM-04 calling the
  hold fixture's release function inside the mock's latency sleep, before it
  existed. The test now waits for it; the re-run read 186 of 186 on all
  six, and the two dated reading sites in `distribution-validation.md` moved
  to 186.

## [1.8.2] - 2026-08-31

### Added

- **A plugin the config disables now rides in the scan results as a marker
  entry that names its remedy, instead of vanishing.** The CLI printed
  `Skipped by config` to stderr, which `--format json` suppresses entirely,
  so a deep scan's payload and the persisted session carried no signal, and
  the desktop derived absence from inventory minus results: the consequence
  without the reason, unable to separate disabled by config from an absence
  the payload does not explain. `ScanResult` gains `scan_skipped`
  (serde-defaulted, so every pre-marker payload parses unchanged), and each
  path that knows the reason emits one marker entry per skipped plugin: the
  CLI's JSON array, the desktop's scan and deep scan, and the persisted
  session, where an unknown reason surfaces as a corrupt row rather than a
  guess. Compliance routes markers to the same unassessed entry the skipped
  parameter produces, so a disabled plugin's controls score ManualReview,
  never a pass on their own silence; the findings tab splits its notice by
  reason - a skip names the config edit, an unexplained absence names an
  investigation.

### Changed

- **The polkit test matrix's three interactive arms are rewritten and have
  been field-executed.** The arms had drifted from the app: the wizard
  stopped showing an error banner for a dismissed prompt long ago, and
  since the preview moved onto the same pkexec channel the prompt an
  operator meets first is the one Preview Changes raises, so the Tauri arm
  now drives that prompt and expects the calm return to the selection
  view. Executing them on the real desktop (issue #18, 2026-08-30) found
  that the order mattered: the project's polkit policy annotates both
  actions with `auth_admin_keep`, which caches a successful authentication
  for about five minutes, and inside that window a cancel arm cannot raise
  a dialog to cancel. Cancel now runs first, and each arm says what a
  missing dialog means - a warm credential cache, wait five minutes and
  re-run - instead of letting an uncanceled run report a defect that is
  not there. Field result: 12 pass, 0 fail, 1 skip, the skip being the
  agent/DE match line, permanent on a desktop the script's matrix does
  not enumerate.

### Fixed

- **The Hardening wizard's preview runs with Apply's privileges, so the
  confirm step no longer dead-ends on a privilege-gated host.** The scan
  and the real apply both elevate, but the confirm step was gated on the
  unprivileged dry-run staging a change, and that dry-run estimated zero
  across every plugin - root-only configuration files, a firewall ruleset
  that needs root to read - leaving nine findings and a permanently
  disabled "Nothing to Apply" button, found by the operator on the release
  host the day 1.8.1 shipped. The preview now elevates through the same
  pkexec channel and estimates what the privileged apply would actually
  do; read-only under root is the CLI's own guarantee, because
  `apply --dry-run` takes no checkpoint and runs each plugin's validate
  only, never apply. A dismissed polkit prompt returns the wizard to the
  selection view without an error banner, and the "Nothing to Apply" line
  states the preview already ran with Apply's privileges, so a blocked
  estimate reads as a condition of the host, not a privilege gap another
  run could close. Browser test T-CONF-16 pins the dismissed prompt, and
  the field execution above ran the fixed build through a real polkit
  prompt.

### Security

- **RUSTSEC-2026-0097 / GHSA-cq8v-f236-94qc**: Updated `rand` 0.8.5 → 0.8.8
  (unsound output when a custom logger uses `rand::rng()`, patched in
  0.8.6; reachable here through tauri's selector codegen).
- **Two upstream-blocked advisories are recorded as accepted in
  `.cargo/audit.toml` rather than force-bumped.** `rand` 0.7.3 is required
  by `phf_generator` 0.8 under tauri's prerelease-tagged `kuchiki`
  requirement, which no newer line can satisfy, and it runs in build
  scripts with no logger, so the advisory's preconditions are absent.
  `glib` 0.18.5 (RUSTSEC-2024-0429) is held by the released tauri stack's
  gtk-rs 0.18 pin and is transitive-only in this tree. `cargo audit` exits
  clean with both accepted; revisit when tauri moves.

## [1.8.1] - 2026-08-30

### Fixed

- **An inserted directive no longer glues itself to an unterminated
  trailing `Match` line.** When a configuration file's final line was a
  live `Match` block the file never newline-terminated, the writer's
  insert-above-boundary path gave the inserted directive the boundary
  line's terminator - which was none - producing `PermitRootLogin
  noMatch Address 10.0.0.0/8`: one line, an sshd value that refuses to
  parse, written by the code that exists to keep the global region
  separate from the block. An inserted line is never the file's final
  line and always takes a real newline now. Found by the
  `config_directives` fuzz target's round-trip assertion on the first CI
  run that had an accumulated corpus; the regression test pins both the
  realistic shape and the target's exact input.

## [1.8.0] - 2026-08-30

### Added

- **The desktop backend is compiled, linted and tested by CI for the first
  time, and release runs test it too.** Every workflow job excluded the
  crate for want of GTK and WebKitGTK system libraries, so a tree where it
  stopped compiling passed green; the desktop job installs them, builds the
  embedded frontend bundle, and runs check, clippy with `-D warnings` and
  the test suite. The frontend crate gains a clippy gate beside its
  existing compile check. The security-audit job installs a prebuilt
  cargo-audit instead of compiling it from source on every run.
- **The root-gated integration tests run in CI.** The tests marked
  `#[ignore]` for needing root ran only inside the local cross-distro
  containers, so a regression in a root-only apply path could sit between
  container runs with nothing automated watching. A curated set - the
  kernel, permissions, PAM and SSH tests that operate on files a stock
  runner carries - now runs under sudo, in its own target directory so the
  shared cache stays unprivileged.
- **Fuzz targets exist for the configuration directive parsers.**
  `set_config_directive`, `parse_config_value` and `global_scope`, and the
  `/etc` to `/usr/etc` mapping, consume files that arrive from remote hosts
  over the SSH executor, which is input the operator does not control. The
  targets assert the parsers' documented invariants, not only survival, and
  CI builds them on nightly so they cannot silently rot.
- **Three more fuzz targets cover the parsers that read remote hosts, which
  was the case that motivated fuzzing here at all.** The first two targets
  fuzzed the write-path directive parsers and the `/usr/etc` mapping; the
  sshd_config include resolution, the PAM stack lines and the nftables
  include append all consume content that arrives over the SSH executor,
  input the operator does not control, and none was reachable by a target.
  The new ones assert the semantics each parser exists to keep: first-wins
  over sshd's include order and the structural facts of the glob matcher,
  comment decoys and whole-token `arg=` matching in PAM stacks plus the
  conffile writer's convergence, and the include append's idempotence and
  refusal to lose a byte of the distribution's own boot file. The parsers
  are re-exported through a `cfg(fuzzing)`-gated seam, so the crate's
  public surface is unchanged in every build that ships, and each target's
  invariants also run on fixed inputs in a plain test beside them, which
  held the expectations honest until CI began executing the targets.
- **CI executes the fuzz targets, not only compiling them.** The fuzz job
  built every target on each push while nothing anywhere ran a single
  iteration, so a wrong expectation inside a target, or a parser bug on
  inputs the fixed-input tests do not hold, would have failed only for
  whoever first ran the fuzzer, in a crisis rather than in CI. Every
  target now gets a 60-second burst per push, all targets run even after
  one crashes, and the job fails when a burst ends by crashing rather than
  by its timer. The corpus accumulates across runs through the Actions
  cache, so each burst starts where the last one left off instead of
  rediscovering the same shallow inputs from empty.

### Changed

- **`release.sh` writes the three packaging version strings that were
  hand-edited at every release through v1.7.0.** The RPM spec's `Version:`
  field, the debian changelog's top stanza header and `docs/NEXT.md`'s
  `Current Version` marker hold nothing but the version, and each was typed
  by hand while nine other files moved mechanically - the shape of drift
  where a number is right everywhere a check reads it and wrong in the one
  place a package builds from. Step 3d rewrites the spec field and the
  marker, inserts the new debian stanza header (append-only: the previous
  stanza is history, not an edit target) with the maintainer and date from
  the packaging itself, and asserts every substitution matched exactly once;
  `--verify` reads all three back. Deliberately not automated: `PKGBUILD`
  and `.SRCINFO`, which are the authority for the AUR badge and move only
  when that package does, and the `%changelog` stanza and debian bullets,
  which need a human's sentences.
- **CI and the release workflow run `cargo test --workspace` as one
  invocation, GUI crates included.** The Test job excluded them and the
  Desktop job tested the desktop crate against its own selection, so the
  unified feature graph, the one build a developer runs locally, was
  executed by no job: two green jobs each covered a slice and the
  combination was covered by neither, which is precisely the build in
  which a test-support or feature-gating mistake surfaces. The Test job
  installs the GTK libraries and builds the frontend bundle to get there;
  the Desktop job keeps its unique work, check and clippy, dropping its
  `-p` test step as subsumed; and the release workflow's test job, which
  already carried every prerequisite, runs the single invocation too.
- **The mock executor no longer compiles into release binaries.** It is
  feature-gated behind `test-support`, which the workspace's
  dev-dependencies enable, so every test build keeps it while `cargo build
  --release` leaves a make-believe executor out of the shipped `hardener`
  and desktop binaries. Verified in the feature graph and the binary: the
  release build carries no mock symbol, the test build carries 232.
- **Disabling SSH host-key verification now leaves a warning in the log at
  every connection.** The CLI printed one to stderr when its own flag
  lowered the policy, but the desktop built the same permissive
  configuration with no warning anywhere, and stderr is not where a later
  audit looks. The warning now fires at the executor, the one place every
  connection passes through, whichever front end built the configuration.
- **The README states what a checkpoint signature attests.** The signing
  key is encrypted under a key derived from the host's machine identity,
  so a signature proves a checkpoint was written by this tool on this host
  and not edited by a process without root; root can re-derive and re-sign.
  Saying only "Ed25519-signed rows" invited the stronger reading.
- **The desktop's command surface is ten files rather than one.** The
  3,262-line `commands.rs` is split along the seams its fourteen test files
  had already named: nine domain modules beside a `mod.rs` holding the
  shared plumbing. No behaviour change; the 187 desktop tests and the
  three-site registration check pass unchanged.
- **The pam and ssh plugins' method bodies live one module each.** The two
  largest plugin files (2,935 and 2,622 lines) each held a whole
  `HardeningPlugin` impl whose scan, apply and validate bodies dwarfed the
  helpers around them; a trait impl cannot span files, so each impl stays
  whole in its `mod.rs` and the three bodies moved into `assess.rs`,
  `apply.rs` and `validate.rs` as free functions the trait methods delegate
  to. No behaviour change; every moved body was verified token-identical to
  its original, the write-site registry keys moved with the two ssh sites
  that changed file, and the workspace suite passes unchanged.

### Fixed

- **The configuration writer no longer panics when a case-insensitive
  directive match would end inside a multi-byte character.** The
  case-insensitive prefix matcher sliced at the directive name's byte
  length before comparing, and content from a remote host decoded with
  replacement characters put that index mid-character: the slice panicked
  rather than answering no-match, taking the scan or apply path down with
  it. A true match always ends on a character boundary, so a non-boundary
  index now reads as no match. Found by the `config_directives` fuzz
  target on its first executed run.
- **Setting a directive no longer rewrites the line endings the file
  already had.** The writer rebuilt content from `str::lines`, which eats
  a carriage return sitting before a newline, so a CRLF file had every
  ending normalised by any pass and a run of bare carriage returns shrank
  by one byte per application: a compliant file reported a change on
  every run until the bytes stopped moving, and the change was recorded
  as a hardening success it was not. Untouched lines now carry their
  terminators through the rebuild, a rewritten line keeps its own, and a
  new line takes the ending style of the line it lands beside. Found by
  the `pam_stack_parsing` fuzz target on its first executed run; both
  crash inputs are pinned as fixed cases in the invariant smoke tests.
- **`validate_tauri_docs.py` no longer says the commands live in
  `commands.rs`.** The validator has read the `commands/` tree since the
  split; its banner, its error messages and its docstrings still named the
  file that no longer exists.
- **`scan --format json` has carried `scan_success` and `scan_error` on every
  entry since `685cf305` (2026-07-27), and the README's known limitations spent
  a month saying it did not.** The sentence was added at 10:02 that morning,
  when it was true; the renderer was taught the fields at 14:31 the same day
  and the document was not swept again, so the limitation outlived its own
  defect and told the readers who pipe the output into `jq` to work around a
  problem that was not there. The bullet now states the limitation that is
  real: the payload is a bare array with no schema version, so a consumer
  cannot tell which shape it is reading without inspecting it.
- **The commit that corrected that bullet, `da41777e`, misdated both facts in
  its message, and the record is set straight here rather than by rewriting
  history already pushed to both remotes.** "In the CLI output since
  2025-11-25" is the struct field's birthday, arrived at by taking the oldest
  search hit for the name; the renderer emitted nothing until `685cf305`.
  "It was false the day it was written" is wrong by four and a half hours: the
  claim was true at 10:02 and false from 14:31.

## [1.7.0] - 2026-08-29

### Added

- **The Analysis tab now says when a registered plugin produced no result.**
  A scan returns one entry per plugin that ran, so a plugin missing from that
  list did not run, and the findings list shows nothing for its domain.
  **Nothing renders exactly like a clean one**, which is the reading this
  closes. `hardener scan` has always printed "Skipped by config" for this, on
  stderr, which the desktop discards.
  Derived from the registered inventory minus the results rather than reported
  over the wire. Carrying it would have meant a new type crossing the Tauri
  boundary **and** a change to `scan --format json`, whose top level is a bare
  array that the installation guide shows users piping into `jq`. Subtraction
  needs neither, reads no configuration, and is therefore correct for the
  unprivileged scan and the pkexec one alike, which resolve configuration
  differently and must not be assumed to agree.
  It cannot separate "disabled by config" from a registry lookup returning
  nothing. Those have different remedies and the same consequence, and the
  consequence is what the operator needs. A plugin that ran and *failed* is
  present in the results and reports itself, so it is not listed here. The
  notice sits above the findings list rather than below it, because it
  qualifies how to read that list including its empty state.

### Fixed

- **The hardening preview claimed a host was compliant while the Analysis tab
  showed nine findings.** Reported from a real host running v1.6.0. With no
  changes staged, the summary under the preview read "Nothing to apply.
  Everything in this selection is already compliant", and it read that whenever
  the change count was zero, whatever the reason. Zero has two causes and only
  one is good news: everything really is compliant, or an area produced no
  estimate because something stopped it.
  The per-area rows had this right and say so at their own definition, refusing
  to print "Already compliant" for an area carrying issues. **The summary
  seventy lines below them did not, and contradicted them.** On the reported
  host, `pam-hardening` came back with zero changes and eight HIGH warnings,
  which the CLI prints in full and marks the plugin failed over; the desktop
  showed "0 changes" on the row, kept the warnings behind an expander, and
  then declared the whole selection clean.
  The summary is three-way now: changes staged, none with areas blocked, none
  with nothing blocked. Only the last says compliant, and the blocked case
  names how many areas to go and look at. It stays silent about the cause,
  because the causes differ: some of those warnings are a privilege the preview
  does not take, and two are structural, since no privileged re-run fixes a PAM
  stack that does not load `pam_pwquality.so`.
  **The reason the two screens disagreed at all is now stated too.**
  `run_apply_dry_run` deliberately does not escalate, because a run that
  changes nothing should not cost a password prompt, while `run_apply` goes
  through `run_privileged`. So a privileged scan followed by a preview compares
  a root reading against an unprivileged one, which is exactly what produced
  the report: nine findings from a sudo scan, then a preview that could not
  read the file they came from. The blocked message says so.
  It says it as a fact about the two commands, not about any issue. Claiming
  per-issue that root is the cause would repeat the mistake
  `UncheckedTally::privilege_would_help` exists to prevent, where four
  renderers each named root as the cause of every entry; `ValidationIssue`
  carries no structured blocker the way `UncheckedCheck` does, so the producer
  has not said and guessing from the wording is worse. Phrased as "may", not
  "will", because some blocked areas are structural and no privileged re-run
  fixes a PAM stack that does not load `pam_pwquality.so`.


- **The desktop's two scan buttons disagreed about a config that disables
  everything.** `hardener scan` refuses that state and says how to leave it:
  "Config disabled every selected plugin (...). Nothing was scanned." The
  desktop's deep scan shells out to the CLI and inherited the refusal, while
  the local scan returned an empty result set, which the Analysis tab renders
  as "No findings yet. Run a Security Scan above", telling an operator who had
  just run a scan to run a scan. `run_scan` now applies the same rule, in the
  CLI's own wording so the two messages read as one condition rather than two
  problems, and inside `fail_session_on_err` so a refused scan marks its history
  session Failed instead of leaving a `running` row. The predicate needs both
  halves: nothing scanned **and** the config is why. An empty registry or a
  filter matching no plugin also scans nothing and has a different remedy.
  **Compliance reporting was never affected** and is why the bare `continue`
  read as safe when it was examined on its own: `scan_evidence::flatten` pushes
  an unassessed entry for any absent plugin, so a report says ManualReview
  rather than Pass. It is the findings list that was silent. **Still open, and
  needing more than a guard:** a partial disable tells the operator nothing in
  either desktop path, because `Vec<ScanResult>` has no channel to carry what
  was skipped, where the CLI prints "Skipped by config" on stderr.

- **Every packaging shipped `/var/lib/linux-hardener` as `0755` while the code
  set it to `0700` the moment it was used.** That directory holds
  `checkpoints.db`, which stores captured contents of files including
  `/etc/shadow`, and `init_db` chmods the directory to `0700` and the database
  itself to `0600` on creation. So the mode a host ends up with was always
  `0700` and **no install was ever exposed**: the only window at `0755` is
  between installing the package and the first checkpoint, when the directory
  is empty. What the mismatch did produce was a `directory permissions differ
  on /var/lib/linux-hardener/ filesystem: 700 package: 755` warning on every
  upgrade, for a discrepancy the tool silently corrected. All four sites now
  declare `0700`, matching `/var/log/linux-hardener`, which already did.
  `/etc/linux-hardener` deliberately stays `0755`: the configuration is read
  unprivileged and the signing key inside it is `0400`. Found by installing the
  packaged build on a real host, which is the release-checklist step that
  exists for exactly this and had never turned anything up before.

## [1.6.0] - 2026-08-29

### Security

- **A compliance report can no longer be scored from a hand-flattened scan.**
  The rule that stops a control passing on silence, an unassessed entry for
  every plugin that produced no evidence, used to live in
  `hardener_plugins::scan_outcome`, in front of the report generator. Being in
  front of it made it something every caller had to remember, and on 2026-08-22
  the desktop's fleet path did not: a row scanned with one plugin reported the
  same 38 passing CIS controls as a row scanned with all eight. All six sites
  building a generator were traced by hand and fixed, **and nothing stopped a
  seventh.** `ReportGenerator::generate` now takes the per-plugin scan results
  as they came back and flattens them itself, with the scoring pass private
  beside it, so there is no flattened pair a new caller can hand to scoring.
  `new` takes a `PluginInventory`, every registered plugin with the coverage it
  declares, in place of the coverage union it took before: naming the plugins
  that produced no evidence needs to know who is missing, and the union is
  derived from the inventory so the two can no longer disagree. A registry that
  cannot be enumerated is its own variant rather than an empty list, which
  reads identically to a build registering no plugins and passes everything.
  **No output changes.** `batch scan` still emits the same JSON, from the same
  flatten, which stays public for callers that publish the list rather than
  score it. The compliance crate still does not depend on the plugins crate:
  the inventory types live in `hardener-types`, which both already use.

- **`hardener systemd install` put a root timer on the host and recorded
  nothing, and `uninstall` took it away in the same silence.** The units it
  writes run `hardener scan` on a schedule as root. Installing them was two
  bare `fs::write` calls, so a unit could be left half written for the
  `daemon-reload` immediately after to read, and removing them was a
  `remove_file` that reported nothing at all. **Removal is the direction that
  reports itself least:** a scheduled scan that stops running produces no
  failure, no finding and no output, so nothing distinguishes an uninstalled
  timer from one that has not fired yet. Both verbs now go through the shared
  writer, which replaces a unit file whole and files an entry each way. One
  entry per unit rather than one per command, so a run that writes the service
  and then cannot write the timer says which half it managed. The entry targets
  the unit name rather than its path, because `--user` and a system install
  write the same two names to different directories and an auditor asking
  whether the scheduled scan changed wants both; a `scope` detail tells them
  apart. An uninstall entry carries whether `disable --now` succeeded, since a
  unit file removed while its timer is still loaded is the state worth finding
  later. `generate --output-dir` is deliberately left out: it writes to a
  directory the operator named, and nothing it produces runs.

- **Fixed: two files sharing a stem in one directory shared a temporary write
  path.** The shared writer derived its temporary from
  `path.with_extension("toml.new")`, which replaces the extension rather than
  adding to it, so `linux-hardener.service` and `linux-hardener.timer` both
  mapped to `linux-hardener.toml.new`. Nothing was corrupted, because the unit
  writes are sequential and each rename completes before the next begins, but
  the collision was one concurrent caller away from losing a write, and the
  name was a lie in the meantime. The temporary is now the whole file name with
  `.new` appended. `config.toml` is unaffected either way, which is why the old
  form looked correct: both spellings give `config.toml.new`.

- **The desktop wrote three kinds of host state in process and recorded none of
  them.** `save_scheduler_config` wrote the `[scheduler]` section, deciding
  which scans this host runs unattended and who is notified.
  `save_remote_host` and `delete_remote_host` wrote the fleet inventory, and a
  host leaving that file stops being scanned with nothing else reporting it: the
  fleet simply has one fewer row the next time anybody looks. All three used a
  bare `std::fs::write`, so none was atomic, none preserved the target's mode,
  and none filed an audit entry. **The cause was structural rather than an
  oversight.** The writer that does all three things lived in `hardener-cli`,
  which is a binary, so nothing may depend on it, and the desktop could not
  reach the code that would have made its own writes safe. It now lives in
  `hardener-core` as `config_write`, behind the `system` feature that already
  carries the audit log and the effective user, and both front ends go through
  it. `hardener_core::inventory::save` became `save_audited` and takes the same
  mandatory descriptor, so a host cannot join or leave the fleet unrecorded.
  The scheduler entry names what the host now runs unattended, the schedule, the
  plugin set and the reporting thresholds; recipient addresses and the webhook
  URL are deliberately left out, because whether a channel is on is what
  changed and an append-only hash-chained log is the wrong place to copy
  personal data to. A host entry names the endpoint, the port, the user and
  `host_key_checking`, that last one because a profile saved with it off accepts
  whatever key the far end presents. **These entries are written to the invoking
  user's audit log, not the host's**, since the desktop does not escalate to
  change its own settings; the consequence for an auditor is stated in
  `docs/reference/what-is-not-proven.md`.

- **The desktop's three writes are atomic now, which changes when they fail.**
  They write a sibling temporary file and rename it over the target, so an
  interrupted write can no longer leave a half-written `config.toml` or
  `hosts.toml` that the next read fails to parse. The rename also carries the
  target's existing mode, which a bare write did not. **The failure mode moves
  rather than disappearing:** the temporary file needs the target's directory to
  be writable, so a directory that permits replacing a file but not creating one
  beside it now fails the save outright where it previously truncated the
  existing file and wrote what it could. The old behaviour was not the safer
  one. It reported success while leaving a fleet inventory the desktop would
  read back as empty, or as fewer hosts than it holds. An operator who meets the
  new refusal has a config directory their user cannot write to, which is worth
  being told about rather than working around.

- **`exception add` and `exception remove` wrote a root-owned configuration
  file and left no audit entry.** Four commands write
  `/etc/linux-hardener/config.toml`, all four through one shared writer, and
  only two of them filed anything: `scope exclude` and `scope include` audited,
  the two exception verbs did not. Granting a documented deviation from policy
  was therefore invisible to `hardener audit`, and the module doc for `scope`
  already stated the principle the exception verbs were missing, that what a
  hand edit cannot produce is the record of who changed the host's policy, when
  and on what grounds. `ActionType::ConfigChange` had existed as a variant the
  whole time and was emitted nowhere. **Nothing was wrong with the writer, and
  nothing was wrong with either verb read on its own,** which is why review
  never caught it: auditing was a habit two of the four callers happened to
  have rather than anything the code required. It is now required.
  `write_atomically` takes a `WriteAudit` naming the action type, the target
  and the details, and files the entry itself, so a config write that records
  nothing no longer compiles. The exception entries carry every field the
  exception documents, `reason` included, since an entry naming only the key
  records that a deviation was granted and nothing about why. `scope`'s own
  `record` helper is gone, absorbed by the writer; its `ScopeExclusion` variant
  and its separate refusal path for attempts that never reach the file are
  unchanged. **Operators auditing a host through `hardener audit` will see
  `ConfigChange` entries that earlier versions never wrote. Their absence
  before now is a gap in the record, not evidence that no exception was
  granted.**

- **An unprivileged scan and a root apply silently resolved different
  configuration.** `save_key` tightened the signing key's parent directory to
  `0700`, and that parent is `/etc/linux-hardener`, which is not a key
  directory but the shared configuration directory: `packaging/PKGBUILD`
  installs it `0755` and ships `config.toml` inside it. A second site in
  `state.rs` wrote the same mode. After a single root run the directory was
  `drwx------ root:root`, so `Path::exists()` on
  `/etc/linux-hardener/config.toml` answered `false` for an unprivileged
  process, because `statx` fails `EACCES` and `exists()` is
  `metadata(..).is_ok()` with no error channel. `merge_source` read that
  `false` as "no such file" and dropped the entire system configuration layer
  without a word. On any host that had run as root once, `hardener scan` and
  `pkexec hardener apply` therefore hardened against different policy, and
  nothing in the tool could report it. Neither site tightens the shared
  directory now. One helper widens a directory back to `0755` **only** when its
  mode is exactly `0o700`, which is the precise value these two sites used to
  write and so the signature of this defect; any other restrictive mode is an
  administrator's decision and is left alone. The signing key's own protection
  is unchanged and is what was always doing the work: it is created `0o400` and
  root-owned, the same posture as `/etc/shadow` inside a `0755` `/etc`. Repair
  is automatic on the next root run. **An operator who will not run as root
  again should repair it by hand with `chmod 755 /etc/linux-hardener`.**

- **A configuration source that could not be reached was indistinguishable from
  one that did not exist.** `Path::exists()` collapses three states an operator
  cares about into two: absent, present, and unreachable. `ConfigLoader` now
  classifies the three separately through `try_exists`, which is the idiom
  `CheckpointSigner::new_with_path` and the systemd uninstall path already use
  for this exact reason. An absent optional source is still skipped in silence,
  because most hosts genuinely carry no `/etc/linux-hardener/config.toml`, and
  a source named by `--config` is still a hard error whether it is absent or
  unreachable. An unreachable optional source is still skipped, deliberately:
  failing closed would break every unprivileged `scan` on a host already in the
  state above, for what is usually a benign default config. It now logs a
  warning naming the path and the error kind, so the divergence is visible
  rather than silent. The classification is a value the tests assert directly,
  so the decision is proved rather than the log line.

- **The coverage invariant is now asserted by all eight plugins.** The defect
  behind #159, #166, #167 and the SSH silence above is one shape: a plugin
  declares a control in `coverage()`, some host state makes the finding that
  reaches it unraisable, nothing records that, and the compliance generator
  passes the control on the absence of a finding alone. Five instances were
  found by hand. The SSH fix added a test asserting the invariant directly, and
  it now exists for `kernel`, `firewall`, `pam`, `services`, `permissions`,
  `mac` and `audit` as well, sharing one definition in
  `crate::tests::assert_every_covered_control_is_reportable` so that eight
  plugins state it once rather than eight times. All eight pass, so no sixth
  instance is present. The helper checks its escape hatch in both directions: a
  control may be excused from needing an unchecked route only by being listed,
  and an id listed that `coverage()` no longer declares fails too, so the list
  cannot rot into excuses for controls nobody checks. Both inputs are asserted
  non-empty, which is the vacuity guard. `mac` and `audit` build their unchecked
  entries inline rather than through a builder, so their tests drive real scans
  through `MockExecutor` and read what the plugin actually emitted; composing
  the entries in the test would have restated `coverage()`'s own definition and
  survived either production arm being deleted. No plugin excuses any control:
  `audit` excused four (`3.3.1`, `4.1.1.1`, `AU-2(a)`, `OL08-00-030180`) until
  the probe change below gave them an unchecked route. Both halves of the check
  were confirmed to go red before the work was accepted.

- **Rolling back to a checkpoint that does not exist reported a database
  fault**, the second defect the CLI walk found. `get_checkpoint` mapped every
  `fetch_one` failure to `HardeningError::Database`, including sqlx's
  `RowNotFound`, so an operator naming an id that was never created was told
  `Database error: no rows returned by a query that expected to return at least
  one row`. That names neither the checkpoint nor the remedy, and it points at
  a database where nothing is wrong. A new `HardeningError::NotFound` variant
  carries the distinction the enum was missing: every variant around it says
  the tool failed at something, and this one says the tool worked and the
  answer is no. The message now reads `Not found: checkpoint '<id>'. Run
  \`hardener checkpoint list\` to see the checkpoints that exist.` Only this
  call site changed: the other three `fetch_one` uses in the crate select a
  COUNT or return an inserted row, where a missing row genuinely is a fault.

- **Ten error messages named the command that failed and dropped the reason it
  failed**, the first product defect the CLI walk found. `LocalExecutor` builds
  its errors as an `io::Error` under an anyhow context line, and `{}` on an
  anyhow error prints only the outermost context, so an apply inside a
  container reported `Failed to execute service restart command: Failed to
  execute command service`: doubled, and silent on whether the binary was
  missing, not executable or denied. All ten sites are the same shape, an
  executor call whose error is interpolated with `{}`, in `firewall`
  (firewalld, nftables, ufw), `mac` and `ssh`. They now use `{:#}`, which
  renders the whole chain. The 101 other sites matching the same regex were
  measured and left alone: `serde_json`, `io::Error` and `HardeningError`
  (whose variants carry a `String` and no `#[source]`) have no chain for `{}`
  to hide, and changing them would be churn rather than a fix.
  `MockExecutor::with_command_spawn_failure` is new because the mock's ordinary
  failure is a bare `anyhow!` with no source, against which `{}` and `{:#}`
  render identically, so a test written on it would have passed whichever the
  code used.

- **`audit` reported "could not tell" as "not installed".**
  `is_auditd_installed` resolved a failed probe to `false` with
  `unwrap_or(false)`, so a host whose probe could not run (a broken `sh`, an
  exhausted process table, an SSH transport that dropped mid-scan) was told its
  audit daemon was missing. This was never a false pass: the `not_installed`
  finding fails a control rather than passing it, so the outcome was
  fail-closed, which is why it survived. It was wrong in two other ways. An
  operator was sent to install a package that was very likely already there,
  and because a finding rather than an unchecked entry answered the four
  controls `not_installed` maps, those four had to be excused by name from the
  coverage invariant above. The probe now returns three states, matching the
  `mac` plugin's `MacDetection`, whose reasoning is the same: reporting a
  failed probe as absence turns "we could not look" into "there is nothing
  there". `scan` reports the presence check and the post-install checks
  unchecked, so the controls reach manual review; `apply` still refuses, but
  says which of the two reasons it is refusing for; and `validate`, which
  already kept the states apart, now carries the probe's own reason instead of
  dropping it. `MockExecutor::with_command_exists_error` was added because
  without it no test could reach a failed probe at all.

- **Two CLI listings told the operator less than their own JSON did.**
  `plugins` carried `plugin_category` for all eight plugins in `--format json`
  and named it for none of them in the table, so the two views of one command
  disagreed about what a plugin is; the category now leads each detail line
  (`[Network] Hardens OpenSSH server configuration`), because it is also the
  field that answers which of the eight to reach for. `checkpoint list` closed
  only its capped listings, with "showing 20 of 25; use --all to see all", and
  said nothing at all when the table was complete, so an operator had to count
  rows to learn the total and had nothing telling them nothing was hidden. It
  now closes every non-empty listing, matching `history list`'s "N session(s)
  shown."; the empty case still prints "No checkpoints found." and adds no
  count, which would answer the same question twice. Both found by the host CLI
  walk, in the observations it recorded without filing.

- **The same PAM read failure was reported twice in every scan.**
  `layer_drift_findings` walks its own table of layered configuration files so
  that a caller cannot cover three and forget the fourth, and read all four
  itself. `scan` and `validate` had each already read `pwquality.conf` and
  `login.defs` by the time they called it, and `read_conf_classified` warns on
  failure, so on this host - where `/etc/security/pwquality.conf` is mode 0600 -
  every scan printed the identical "Failed to read ... permission denied" line
  twice, which reads as two separate problems. The walk now takes the reads its
  caller already holds as a hint: it still iterates the table itself, so a
  caller that omits a file costs a second read rather than a missed check. A
  second privileged read of an already-read file goes with the duplicate line.
  `validate`'s two reads moved above the call to make them available there.
  Measured on the binary: one `WARN` for `pwquality.conf` per scan, previously
  two. `faillock.conf` and `pwhistory.conf` are still read once per directive by
  the threshold reader, which several directives share; collapsing that needs a
  read cache and is not part of this change. Found by the host CLI walk, in the
  observations it recorded without filing.

- **Three remote-access controls were answerable only by a check on a
  directory's mode** (#167). `AC-17(a)`, NIST 800-171r3 `3.1.12` and ISO
  27001:2022 8.2 were mapped in exactly one place in the tree: the `/etc/ssh`
  arm of the permissions plugin, which asks what mode that directory carries.
  That check is honest on a host with no `/etc/ssh` - no directory, so no wrong
  permissions on it - and returns `Clear`, which the generator reads as a Pass
  for three controls nothing had assessed. The SSH plugin, which reads the
  configuration those controls are about, claimed none of them. They are now
  carried by `PermitRootLogin` and by the `ClientAliveInterval` /
  `ClientAliveCountMax` pair, both SSG-sourced: `sshd_disable_root_login`
  declares `AC-6(2),AC-17(a),IA-2,IA-2(5),CM-7(a),CM-7(b),CM-6(a)` and
  `sshd_set_idle_timeout` declares `CM-6(a),AC-17(a),AC-2(5),AC-12,SC-10`. ISO
  8.2 is the 27001:2022 successor of `A.9.2.3`, which the same root-login rule
  declares; the correspondence is the standard's own, not an analogy. The
  permissions mapping is left in place, because its own SSG source
  (`directory_permissions_sshd_config_d`) really does declare `AC-17(a)` and
  removing it would make the file disagree with the citation beside it. The
  fix is that an unchecked entry now exists to outrank it: the generator
  prefers unchecked over an assessed silence. A second false pass closes with
  it, on hosts where the configuration *is* readable - a compliant
  `PermitRootLogin` with no idle timeout used to report `AC-17(a)` as a Pass
  that one of its two sourced rules contradicts. Measured on this host:
  `report --framework nist` reports `AC-17(a)` PASS before and after, 19
  controls, 13 passing, score 68.4%, so a configured host sees no change.

- **A host with no `sshd_config` passed every SSH compliance control.** The SSH
  plugin's `coverage()` declares CIS 5.2.6, 5.2.7, 5.2.10, 5.2.11, 5.2.13 and
  5.2.14, HIPAA `164.312(a)(1)` and `164.312(d)`, ISO 8.5, 8.20 and 8.24, GDPR
  `TM-AUTH` and `TM-SH`, and NIST `SC-13` assessed. When `read_layered` returned
  `Absent`, meaning no `sshd_config` at `/etc/ssh` or its `/usr/etc`
  counterpart, the plugin returned an error and both an empty findings vector
  and an empty unchecked vector. The compliance generator cannot see
  `scan_success`, and passes any control that is assessed, carries no finding
  and is recorded unchecked by nothing, so all fourteen controls reported Pass
  on a host with no SSH configuration to have hardened. The same silence
  followed a read that failed for a reason other than privilege, where the
  existence probe could not confirm absence either. Both arms now record every
  directive and crypto directive unchecked, which is the route the
  permission-denied arm two branches above already took. `Environment` as the
  blocker for the absent case, since a file that is not installed stays not
  installed under sudo; `Unknown` for the indeterminate read, because the plugin
  has established only that privilege was not the cause and a wrong remedy costs
  an operator more than a missing one. `scan_success` stays false and the error
  stays: the scan really could not run, and only its silence was the defect.
  This is the fifth instance of the pattern behind #159, #166 and #167, and the
  widest. A unit test now pins the invariant directly: every control
  `coverage()` declares must be mapped by some unchecked entry.

- **Two CLI tables were laid out to widths their own data outgrew.** `plugins`
  padded the id column to 20 while the longest id, `permissions-hardening`, is
  21, so that one row began its second column a character right of the other
  seven. `checkpoint list` padded NAME to 24 against names up to 31, and on this
  host the HOST column began at five different offsets down a single listing.
  Both now measure their widths from the rows being rendered, so a longer id or
  name cannot reintroduce it. The padding is applied outside the styling rather
  than through `{:<width$}`: a colour code is bytes the formatter counts as
  width, so a styled value inside a padded field pads short and the fix would
  not have survived a terminal. `checkpoint list` also stopped wasting eleven
  columns on a 36-wide field holding 25-character ids. Found by the host CLI
  walk, in the observations it recorded without filing.

- **Scan history recorded when the database was written, not when the scan
  ran** (#168). Both CLI paths reach persistence only after every plugin has
  finished: `commands/scan.rs` passes its completed results, and
  `commands/batch.rs` calls `persist_host` once `scan_grouped` has returned.
  `create_session` stamped `Utc::now()` inside the insert, so `started_at` held
  the completion time under the name of the start, and
  `completed_at - started_at` measured the finding inserts rather than the scan.
  Measured on 353 rows: zero seconds for 83 of 106 `batch` rows and 238 of 245
  `cli` rows, with every non-zero one carrying a large finding count. A full
  eight-plugin scan of a remote host over SSH does not complete in under a
  second. The scheduler's runner was never affected, because it opens the
  session before scanning, which is what the `running` status was always for.
  Callers that persist after the fact now pass the instant their scan began.
  Verified end to end: a scan begun at a known epoch now records exactly that
  epoch and a duration matching the wall clock. Found while confirming a
  suspicion the host CLI walk left open; the walk's own theory, a double-persist
  on the batch path, was disproved by counting rows around a single invocation.

- **Timestamps were local and unlabelled in some commands, UTC and labelled in
  others** (#164). The binary carried two `format_timestamp` implementations,
  both converting to local time and both printing no zone, so on a `CEST` host
  one instant read `09:06:17` in `history list`, `07:06:17 UTC` in the
  compliance report, and `2026-08-13T07:06:17Z` in the tracing lines, with only
  the report saying which it was. An operator correlating the history table
  against `journalctl`, or against the scan's own log lines, saw a two hour gap
  and nothing in either output to explain it. On a security tool, timeline
  reconstruction after an incident is a core use, and an unlabelled zone is the
  classic way to get it wrong. There is now one definition for the whole binary,
  in UTC, labelled. **This changes what `history list`, `history trends` and
  `checkpoint list` display**: the same instants, named correctly, two hours
  from where a CEST reader last saw them. UTC rather than labelled local,
  because the report already prints UTC and the alternative would have left two
  conventions in one tool. The `Started` columns widened from 19 to 23 to hold
  the label, which is what the accompanying test guards: a label that overflows
  a fixed-width column pushes every column after it out of alignment on every
  row. Found by the host CLI walk.

- **A killed service probe was read as a host with no services installed**
  (#167, partial). `systemctl list-unit-files` exits 1 with an empty stderr when
  none of the named units exist, which is the ordinary answer on a clean host,
  so the services plugin tolerated that combination deliberately. It tolerated
  any non-zero exit with an empty stderr, and `LocalExecutor` reports
  `status.code().unwrap_or(-1)`, so a child killed by a signal arrives as
  exactly that shape. Every unit then read as absent, all five directives
  reported clean, and the scan returned success with no findings and no
  unchecked entries, so the compliance generator passed every control they cover
  on the silence. The tolerated case is now exit 1 specifically; anything else
  fails the scan, which the scan-outcome net turns into five unchecked entries
  carrying their compliance mappings. The `permissions` half of #167 is
  deliberately not fixed: there the question about permissions is answered, and
  only the broader control the directive feeds is left unsupported, which is a
  mapping decision rather than a check one. Recorded on the issue.

- **The JSON and CSV reports did not say which profile they used** (#163).
  Under one framework, `--profile rhel10` and `--profile generic` produce
  completely disjoint control identifier sets: for STIG, 25 controls of the form
  `RHEL-10-200531` against 22 of another scheme, 47 differing lines and not one
  in common. The text, HTML and PDF renderers have always named the profile in
  their title, through `report_title`. JSON and CSV did not, so two runs that
  agree on nothing produced indistinguishable metadata and a consumer archiving
  compliance evidence could not tell which scheme a stored report speaks. The
  renderer that can say so was the one nobody parses. JSON gains
  `report_profile`; CSV gains a `Profile` column, appended rather than placed
  beside the framework columns it belongs with, because a consumer splitting on
  commas reads by position and an inserted column would silently shift Status
  and Finding Count. CSV writes it per row rather than per file, since
  `format_all` concatenates several reports under one header and nothing says
  they share a profile. Found by the host CLI walk; the CSV half was found while
  fixing the JSON half.

- **`history list` rendered a whole fleet as one unlabelled timeline** (#162).
  The text table had no host column, though the JSON beside it has always
  carried `host_identifier` and `--host` exists as a filter. On the machine
  that found this, eighteen of twenty rows were an SSH test container and two
  were the desktop, and the plain reading of the table was that findings here
  had fallen from 5 critical and 11 high to 0 critical and 1 high. Those are
  two different machines, and nothing in the output said so: a security tool
  misleading its user about the state of the box in front of them. The table now
  names the host in a column of its own, beside the session id. Values are
  padded and never truncated, because two machines that render identically are
  the defect this column exists to fix. It also closes a discovery dead end:
  `history trends` requires `--host`, and `history list` was the only surface
  that could show a valid value. `total_findings` was deliberately not added
  alongside it: the four severity columns already sum to it in every row, so a
  fifth number would add width and no information. Found by the host CLI walk.

- **The compliance report published a score without saying its scan was
  partial** (#161). `report` runs the same scan `scan` does, and `scan` is
  honest about what it could not reach: "28 check(s) could not be verified, 26
  of them for want of root; run with sudo for a fuller scan". The report then
  printed six summary numbers and a percentage with no caveat anywhere, in any
  renderer, while those unchecked checks sat in the score's denominator. An
  operator printed it, saw a figure, and had no way to learn from the document
  that a privileged re-run would produce a different one. The report is the
  artefact people keep; `scan` is the one they run once. Reports now carry
  `report_coverage_note`, rendered under the score in text and as a field in
  JSON, and it is the same sentence from the same `unchecked_summary`, which
  decides whether to offer sudo from each entry's own blocker rather than
  assuming root. A run that verified everything says nothing, and its JSON is
  unchanged. Found by the host CLI walk.

- **`report --format json` was accepted, exited 0, and printed the text
  report** (#160). `report` carries two flags whose help text both read "Output
  format": `--report-format`, which drives the report body, and the global
  `-f/--format`, which did not. The global flag reached only the progress
  rendering, which it suppressed, so the one invocation that looked most like
  machine mode was the one that emitted prose, byte-identical to running with no
  format flag at all. Every other verb honours `--format json` in that position,
  including `scan`, `plugins`, `checkpoint list` and `history list`. A CI job
  piping this into a parser fails at the parse, which is the good case; one
  grepping for `"control_status": "Fail"` finds nothing and calls the host
  clean. `--report-format` now takes no clap default, so the command can tell an
  explicit `text` from an unstated flag, and the global format decides only in
  the second case. An explicit `--report-format` still wins in every
  combination, and `csv`, `html` and `pdf` are unaffected: the global flag has
  no spelling for them and never did. Found by the host CLI walk.

- **Audit controls reported PASS on a host with no audit daemon** (#166). The
  same defect as #159 one plugin over, found by the review of that fix. When
  auditd is not installed the scan raised its finding and returned early with
  no unchecked entries, so the four finding types that describe a running
  daemon, `not_enabled`, `not_running`, `config` and `rules`, left every control
  they map passing on an absence. Nine did: CIS 4.1.1.2 "Ensure auditd service
  is enabled and running" printed PASS one line below the 4.1.1.1 that failed
  because auditd is not installed, along with CIS 4.1.2.1, STIG
  `OL08-00-030181`, NIST and FedRAMP `AU-12(c)`, NIST SP 800-171 `3.3.3`,
  PCI-DSS `10.2.7`, ISO 27001 `8.16` and SOC 2 `CC7.1`. The plugin now records
  those checks as unchecked with an `Environment` blocker, since an uninstalled
  package stays uninstalled under sudo. Both plugins gained a test asserting
  their two finding-type tables partition, so a new finding id added to the
  wider table alone cannot silently reintroduce either defect.

- **CIS 1.6.1.4 reported PASS on a host with no MAC system at all** (#159).
  One report stated, four lines apart, that no MAC system is installed and that
  the MAC system's mode is correctly enforcing. The MAC plugin declares the
  enforcement-mode control as covered, because `selinux-not-enforcing`,
  `apparmor-complain-mode` and `apparmor-no-profiles` all map to it, but none of
  those findings can fire on a host with no MAC system to be in the wrong mode,
  and `no-mac-system` maps only to the installation control. The generator
  passes a control that is assessed, unchecked by nothing, and carries no
  finding, so the enforcement control passed on an absence that could never have
  been a presence. The plugin now records the enforcement checks as unchecked
  with an `Environment` blocker when no MAC system is detected, which routes
  them to manual review. `Environment` and not `Privilege`: a MAC system that is
  not installed stays not installed under sudo. Frameworks that express
  installation and enforcement as one control, as NIST does with `AC-3`, were
  never affected, because the `no-mac-system` finding reaches them directly and
  a live finding still outranks an unchecked one. On the host that found this,
  the CIS score falls from 70.5% to 68.2% as one inflated pass becomes a manual
  review. Found by the host CLI walk.

  **One deliberate behaviour change on hosts with a `mac-present` exception.**
  An applied exception makes the engine treat `no-mac-system` as a documented
  deviation rather than a failure, so the nine controls it shares with the
  enforcement findings previously returned to Pass. They now report manual
  review instead, because the enforcement entry is recorded whether or not the
  absence is excused. An exception excuses a violation; it does not manufacture
  evidence that a MAC system is enforcing, and on a host without one that
  evidence cannot exist. Such a host now reports CIS 1.6.1.1 as Pass and 1.6.1.4
  as manual review at once, which is correct: one asks whether a MAC system is
  installed, and the exception answers it, while the other asks what mode it is
  in, and nothing can.

- **A remote `apply` on the nftables backend locked the operator out of the
  host it was hardening.** `enable` created the input chain with `policy drop`
  and no rules, and ran before `apply_rules` installed the baseline rule named
  "Allow SSH to prevent lockout". Over SSH the drop policy severed the very
  connection carrying the rest of the apply, so the anti-lockout rule was never
  installed and the host was left filtering all inbound traffic with no SSH. On
  a real remote host that is unrecoverable without console access. Reversing the
  two calls would not have helped: `ensure_managed_chain` created the same
  dropping chain at the top of `apply_rules` itself. The whole ruleset is now
  rendered and loaded in **one `nft -f` transaction**, so the policy is never
  live without the accepts beside it; nftables applies a file or none of it.
  `policy drop` is kept rather than traded for `accept` plus the baseline's
  final drop rule, so a host whose load fails outright stays closed rather than
  open. The replacement is **scoped to a table this plugin owns**, `inet
  linux_hardener`, with the bare `table` declaration then `delete table` then
  the new definition, all in the same transaction. Two wider drafts were written
  and rejected before it. A whole-ruleset `flush ruleset` came first and would
  tear down the tables Docker, libvirt and `iptables-nft` create, on a host this
  tool was only asked to harden. Scoping those same statements to `inet filter`
  came second and was narrower without being correct: that is the conventional
  default name rather than an owned one, most distributions ship a packaged
  ruleset using it, and measured in a network namespace against an
  administrator's chain holding two accepts, the old incremental path left both
  standing while a rendered `delete table inet filter` removed both. **Stated
  consequence of owning a separate table:** the plugin no longer merges into the
  administrator's chain, so an accept of theirs no longer keeps a port open,
  because a `drop` verdict in any chain ends a packet's journey and this chain's
  `policy drop` governs whatever its own rules do not accept. A port that must
  stay open is expressed as a directive to this tool.
  **A second ceiling runs the other way and is stated rather than fixed:** the
  ruleset is written to `/etc/nftables.conf` and that write replaces the whole
  file, which on Arch and Debian is where the administrator's own `inet filter`
  table is defined. Their table survives the apply in the running kernel and is
  gone at the next boot. Scoping the `nft` load stopped the runtime destruction;
  it did not stop this one, which is a question about which file the ruleset is
  written to and is tracked as #98.
  Per-rule reporting is unchanged, the diff being taken before the load,
  so `applied_change_count()` and `is_skipped()` keep meaning what they meant.
  `ensure_managed_chain` is deleted and `enable` now only enables the unit at
  boot. Because an apply now creates `/etc/nftables.conf` on any host that
  never had one, that path is **deliberately deletable on rollback** and was
  removed from `UNDELETABLE_ROLLBACK_PATHS`: protecting it would leave the
  rendered ruleset on disk with the unit enabled, so the posture the operator
  rolled back would return at the next boot, because the unit the same apply
  enabled loads that file. Same precedent as the ssh and kernel drop-ins.
  **Back up `/etc/nftables.conf` before a first apply** on a host whose ruleset
  you maintain by hand, for the reason recorded against #98 above.
  The checkpoint itself is now scoped to the backend that was selected, through
  a new `FirewallBackend::config_paths`, rather than listing all three
  backends' paths on every host. The combined list recorded a row for
  `/etc/nftables.conf` on ufw and firewalld hosts too, where no apply can
  create it, and a row recorded absent is an instruction to delete: a rollback
  would have removed an `/etc/nftables.conf` that arrived between the
  checkpoint and the undo, from the `nftables` package or from the
  administrator, with nothing to show it had ever been ours. A backend now
  declares what it writes beside the writing, so the two cannot drift apart.
  **Stated ceiling:** the ruleset is written to `/etc/nftables.conf`,
  which persists it on hosts whose `nftables.service` reads that path, but
  Fedora and RHEL ship `/etc/sysconfig/nftables.conf`, so boot persistence there
  is still unresolved and #52 stays open. Closes #92.

- **A firewall `source`, `protocol` or `port` directive could weaken the
  ruleset and the tool applied it as written.** `apply_rule_directives` clamped
  the `action` field alone; the other three were assigned onto the rule exactly
  as the operator gave them. All four are now clamped, and the direction is the
  rule's rather than the field's: an **accepting** rule admits what it matches
  and so weakens as it matches more, a **blocking** rule refuses what it matches
  and so weakens as it matches less. The sharpest case was the second kind and
  went unnamed in #64: `drop_default.source = "10.0.0.0/8"` narrows the catch-all
  drop so that everything outside that subnet stops being dropped at all, and on
  firewalld it also silently stopped the zone's default target being set to DROP,
  because `sets_default_target` is gated on that rule still holding `any`.
  `port` is clamped too, contrary to the belief that it merely moves: the
  configuration layer accepts `1-65535` as a range, so `ssh.port = "1-65535"`
  was accept-all-TCP through a validated config. Breadth is measured rather than
  matched textually, so every spelling of the whole address space is caught,
  `any` and `0.0.0.0/0` and `8.8.8.8/0` alike. The `action` clamp now runs
  **first**, so the other three are judged against the action the rule ends up
  carrying: tightening a rule into a `drop` and widening its port in the same
  config is a stricter ruleset and is admitted. Refusals are logged and the
  baseline value stands. **Stated ceiling:** two values of the same width
  compare equal, so a source of the same prefix length covering a different
  range, `127.0.0.1/8` becoming `10.0.0.0/8`, is still honoured. Refusing that
  needs CIDR containment across both address families, and this plugin
  deliberately does not own an address comparator. Anything the clamp cannot
  measure, including a source in the other family and a prefix longer than its
  family allows, is refused rather than guessed at. The issue's own worked
  example, `ssh.source = "0.0.0.0/0"`, turned out to widen nothing: that rule's
  baseline source is already `any`. Closes #64.

- **A rollback probed as the login user and wrote as root, so a path the probe
  could not reach was admitted and written through.** `SshExecutor::write_file`
  goes through `sudo tee` while its command probes ran bare, and GNU `readlink`
  exits 1 both for "not a symlink" and for a path it may not traverse. The
  rollback guard read that status as the positive answer, so on a remote host
  where the login user could not reach an allow-listed path, the guard admitted
  the row and root wrote through whatever actually stood there. `/root` is in
  `DEFAULT_ROLLBACK_PREFIXES` and is 0700 on an ordinary host. The guard now
  asks through `link_target_as_writer`, which elevates exactly as the write
  does; anything undeterminable refuses. The whole probe body runs inside one
  elevated invocation, so an elevation that refuses to run anything, a `sudo`
  rule scoped to a command list among them, yields no answer rather than the
  admitting one, and the probe pins its own `PATH` to the same trusted list
  `resolve_binary` uses. What makes the negative trustworthy is that matched
  privilege, not the parent gate the probe also applies: resolving a parent
  needs search permission on that parent's ancestors while the `lstat` behind
  `test -h` needs it on the parent itself, so the gate is kept for the two
  cases it does settle, a dangling link and a missing parent component, and is
  claimed for nothing more. Rollback already required root or passwordless
  sudo on the target session, so this demands nothing new. Checkpoint capture
  is deliberately unchanged, because it reads content as the login user and
  its degrading to content-only is an accepted ceiling. **Stated ceiling:**
  the guard still judges the final component alone, so a regular file under a
  symlinked parent directory is admitted without resolution, as it always was;
  and a checkpoint row whose parent directory has since been removed is now
  refused at the guard rather than admitted, where the restore used to run
  `ensure_directory` and recreate the tree with `mkdir -p`. That is the
  fail-closed direction, and it is a behaviour change rather than a defect
  fixed: the probe cannot say what a path under an absent parent would become.

  The probe elevates exactly when the executor's own `write_file` does.
  `SshExecutor::write_file` goes through `sudo tee`, so a remote probe
  elevates; `LocalExecutor::write_file` writes as the process user, so a local
  probe does not. Elevating unconditionally would have made a local probe
  answer for root while a local write happened as somebody else, which is the
  same mismatch pointed the other way.

  A path spelled with a trailing slash, or with a trailing `/.` or `/..`, made
  the kernel resolve the final named component before the check, so a symlink
  answered "not a symlink", the admitting answer. Trailing slashes are now
  normalised away, and a path whose final component is `.` or `..` is refused
  rather than guessed at, because resolving a dot segment by name disagrees
  with the kernel whenever the component before it is a link.

  `SystemExecutor::canonical_path` was removed. It had no callers once the
  guard moved, and the reasoning it carried now lives on `LINK_PROBE_SCRIPT`.
  Closes #83.

- **The rollback symlink guard asked the machine running the tool, not the
  machine being rolled back.** `rollback_target_refusal` decided whether a
  restore may write a path by calling `Path::is_symlink` and
  `Path::canonicalize`, both `std::fs` syscalls against the controller's own
  filesystem, while the path named belongs to the target host. Both remote
  rollback paths reach it with an `SshExecutor` active, single-host
  `hardener rollback --ssh` and per-host `hardener batch rollback`, and it was
  wrong in both directions. Fail-open: a remote path the checkpoint recorded as
  a regular file, standing now as a symlink into a directory the allowlist
  excludes, does not exist on the controller, so `is_symlink` answered false,
  the prefix allowlist became the whole check, and the restore wrote a captured
  copy through the link. The identical local case has always been refused.
  False refusal: a link the controller happened to hold at an allow-listed path,
  resolving outside it, refused a remote rollback of that path with a message
  naming a path the operator reads as the remote's, and if every restorable row
  was such a path the whole rollback aborted. The check now resolves through
  `SystemExecutor::read_link`, the same primitive capture has used since
  `link_target_of`, for the question of whether the path is a link at all, and
  through a new `SystemExecutor::canonical_path` for the question of where it
  leads. Two questions, two primitives, and the split is the load-bearing part:
  `canonical_path` is `realpath` semantics, every component resolved by the
  filesystem that owns them, which is exactly what `Path::canonicalize` gave and
  must not be given up to reach the target host. Resolving the chain here
  instead, one hop at a time with `..` flattened by name, is wrong wherever the
  component before a `..` is itself a link: with `<allowed>/dlink` pointing at a
  directory outside the allowlist, `<allowed>/f -> dlink/../victim` collapses by
  name to `<allowed>/victim` and is admitted, while the write lands on
  `<outside>/victim`. That was measured on a real filesystem, not reasoned
  about, and it is why the resolution is asked rather than computed. A path that
  does not resolve to something that exists, whether from a dangling target, a
  missing component, a traversal that is refused or a symlink loop, is refused:
  what the write would reach is unknown, and that is the same answer
  `canonicalize` returning `Err` produced. Unchanged: the prefix allowlist, the
  exemption for a row carrying a link target, and the exemption for a row
  recorded absent, both of which restore onto the path itself and follow
  nothing; and the scope of the check, which is still a path whose own final
  component is a link, since a regular file under a symlinked parent was
  admitted by `Path::is_symlink` too.

- **The shared IPC string guard let U+007F through the check that exists to
  reject control characters.** `validate_ipc_string` tested `b < 0x20`, and DEL
  is `0x7F`, so the one ASCII control character above space passed a guard whose
  name, doc comment and error message all say it rejects control characters. It
  is the check on 31 call sites, among them `webhook_url`, `from_address`,
  `email_recipient`, `schedule`, `checkpoint_name`, `config_path`,
  `output_path`, `key_file` and `hostname`. Reached live rather than reasoned
  about: a `Delete` keypress that inserts a literal DEL left one in the
  desktop's webhook URL field, and the save wrote it into the config as an
  endpoint URL. No caller mishandles it today, and the TOML serialiser escapes
  the byte so nothing breaks out of its string; the defect is that a guard did
  not do what every description of it says. Tab stays permitted, deliberately.
  The C1 range is still accepted, because it is multi-byte in UTF-8 and no
  single-byte comparison reaches it; that is recorded at the function rather
  than left to be discovered.

- **A partial `--config` re-enabled a plugin the system configuration had
  disabled, on the verb that writes.** A plugin section's `enabled` key was a
  `bool` defaulting to `true`, so a later source that mentioned a section for
  any reason at all, a single directive included, supplied `enabled = true` for
  it. A file that asked for the plugin and a file that merely named it were
  indistinguishable. Site policy disabling `mac-hardening` was therefore undone
  by `sudo hardener apply --all --config /tmp/tighten-ssh.toml`, and the plugin
  was applied; the desktop makes this the ordinary case, since it persists a
  user-picked config file and passes it to the privileged apply, and such files
  are typically partial. The key is now an `Option`, so a section that does not
  state it decides nothing and the earlier decision stands. An explicit
  `enabled = true` still revives a plugin, and an explicit `enabled = false`
  still disables one. Read it through `PluginConfig::is_enabled`, which answers
  `true` when no source stated it, so a configuration that mentions the key
  nowhere behaves exactly as it always has.

- **Two ad-hoc targets for one machine could file their checkpoints under a
  single key, so a fleet rollback could restore already-hardened state and
  report success.** The checkpoint host key comes from
  `SshExecutor::description`, which substitutes a literal `root` when a target
  named no user, so `--ssh web-01` and `--ssh root@web-01` are two targets
  everywhere else and one host key there. Checkpoints are scoped by
  `(host key, name)` and the newest per key wins, so under `batch apply
  --execute` both captured a pre-apply checkpoint under the same pair and the
  survivor could be the one taken after the other target had already hardened
  the machine. The cross-host guard could not refuse the later rollback, because
  by its measure the two keys are equal. This was not a race introduced by
  concurrency: `--concurrency 1` serialises the two captures and still writes
  both under one key. A fleet run that writes now refuses such a selection,
  exit `2`, before it opens a connection, naming both targets and the single key
  they would have shared. The refusal covers `batch rollback --execute` as well
  as `batch apply --execute`: rollback takes its own reversible-rollback
  snapshot through the same path, and it also *reads* by host key, so a
  colliding pair could restore one target from the other's checkpoint. The key
  itself is unchanged, so no stored checkpoint is affected; correcting it means
  resolving the effective remote user at connect time, which orphans every
  checkpoint already filed under the old key and is a separate decision.

  **This closes the collision within one invocation and not the underlying
  defect.** The newest checkpoint per key wins across the whole database rather
  than within a run, so reaching one machine as `--ssh web-01` in one run and as
  `--ssh root@web-01` in another still files both under one key, with no
  selection to refuse, and the single-host `apply` and `rollback` verbs never
  reach this check at all. Until the key is corrected, reach a given machine by
  one and only one form of target. Both the limitation and the key format are
  now documented in the CLI reference, which had never recorded either despite
  two commit messages claiming it did.
- **`batch apply --execute` hardened an entire fleet from the compiled-in
  defaults when the `--config` path it was given could not be loaded.** The
  fleet loader warned on stderr and fell back for any configuration failure: a
  mistyped or moved path, a parse error in any source, or a directive the
  validator rejected. That file decides which plugins write, the values they
  write and the violations deliberately excepted, so the fallback did not change
  what was reported about the hosts, it changed what was written to them, over
  SSH, on every host in the run. Nothing recorded that policy had been
  defaulted, so the run still exited `0` on success, and the `nothing_ran()`
  guard could not fire either: it refuses a run that hardened nothing, and the
  defaults enable every plugin. A named `--config` that will not load is now
  fatal for that run, before the first connection is opened, and it exits `2` to
  match the tier `batch` already uses for its own usage refusals. This is the
  fleet half of the single-host `apply` fix, which was deliberately left out of
  that change because refusing mid-fleet alters fleet behaviour and wanted
  deciding on its own. `batch rollback` is unaffected: it reads no config at all.

  Two limits of this fix are worth stating rather than leaving to be discovered.
  **The verbs that do not write to a host keep the fallback**, so `batch scan`,
  `batch report` and `batch apply` without `--execute` still warn and continue.
  That is not free: a fleet scan persists a session per host into the scheduler
  database, and the findings it stores come from the config, so a defaulted run
  writes a different plugin set at different thresholds into rows that outlive
  the warning and are later read by `history trends`, `history regressions` and
  the daemon's regression notifications. It can therefore manufacture or mask a
  regression on a later run where no warning is in sight. Refusing there too was
  considered and not taken, because those verbs change no host. **And the guard
  keys on the flag, not on the outcome**: a run that names no `--config` still
  degrades to defaults when the controller's own `/etc/linux-hardener/config.toml`
  is present but broken, which is the behaviour single-host `apply` also keeps.
  The desktop's Fleet Apply passes no `--config` at all, so it cannot reach this
  refusal and is exposed to exactly that case.
- **Debian hosts hardened by any release up to and including 1.5.1 may have no
  firewall at all, while the tool reported one was applied.** `apply --plugin
  firewall-hardening` decided ufw was already enabled when `systemctl is-active
  ufw` printed `active`, and skipped enabling it. Debian ships `ENABLED=no` in
  `/etc/ufw/ufw.conf` and its `ufw` unit is a oneshot that reports active having
  loaded no rules, so that check passed on a host with no firewall. The
  subsequent `ufw allow` commands succeeded, because they write ufw's own rule
  files rather than the kernel's tables, and the tool reported three applied
  changes against a kernel holding an empty filter table and a default-ACCEPT
  policy. Measured on the Debian test container: identical binary, identical
  run, Arch ended with a 392-line ruleset and `-P INPUT DROP` while Debian ended
  with nothing. **Check an affected host with `ufw status` (not `systemctl
  is-active ufw`) and run `ufw --force enable` if it reports inactive.** The
  activity probe now asks ufw rather than systemd; the unit hint is still used,
  but only where it belongs, to mark a root-blocked probe as unverified rather
  than as confirmed.
- **Arch hosts hardened by any release up to and including 1.5.1 lose their ufw
  firewall at the next reboot, while the tool reported it enabled.** `apply
  --plugin firewall-hardening` turned ufw on with `ufw --force enable` and did
  nothing else. That command writes `ENABLED=yes` into `/etc/ufw/ufw.conf` and
  loads the rules into the running kernel, but it never asks systemd to want
  the `ufw` unit at boot: ufw's own code contains no call to `systemctl` at
  all. Whether the unit starts at boot is decided by the distribution's
  packaging, and Debian's package enables it where Arch's does not. Measured by
  booting the hardened Arch test container: `systemctl is-active ufw` read
  `inactive`, `/etc/ufw/ufw.conf` read `ENABLED=yes`, and
  `/etc/systemd/system/multi-user.target.wants/ufw.service` did not exist. The
  same check on Debian showed the symlink present and the unit active, so
  Debian is unaffected. **Check an affected host with `systemctl is-enabled
  ufw` and run `systemctl enable ufw` if it reports disabled.** The ufw backend
  now runs `systemctl enable ufw` after turning the firewall on, and a unit
  that cannot be enabled fails the apply with systemd's own message, matching
  what the firewalld backend has always done.
- **A firewall that is running but will not come back after a reboot is now
  reported, and repaired.** The fix above only reaches a host whose firewall is
  off when `apply` runs, because `enable` is called only when the firewall is
  not already running. A host already running an unwanted unit, which is every
  Arch host hardened by an earlier release, was skipped and no re-run could
  repair it. Scan now asks systemd separately whether the backend's unit starts
  at boot and reports a High finding when it does not, with its own id rather
  than the existing `{backend}-disabled` one, because a running firewall is not
  a disabled one. Apply enables the unit, and records a skipped no-op when it
  was already wanted. Two answers that look like success are treated as the
  faults they are: `enabled-runtime` is an enablement held in `/run` and
  discarded at the next boot, and a unit with no `[Install]` section cannot be
  enabled at all; both exit zero, so the state is judged on systemd's word and
  never on its exit code. A question systemd cannot answer becomes an unchecked
  entry rather than a silent pass. **On nftables this makes the unit start
  without making this tool's rules come back**, because that backend writes into
  the running kernel and never into `/etc/nftables.conf`; that gap is separate
  and still open.
- **A host running ufw may be reverting kernel parameters at every boot, and no
  release up to and including 1.5.1 said so.** The kernel plugin writes
  `/etc/sysctl.d/99-hardener.conf` and treated that as its boot-persistence
  guarantee. `ufw.service` is ordered after `systemd-sysctl` and applies its own
  sysctl file when it starts, so whatever that file sets lands after everything
  in `sysctl.d`. Measured on the booted Debian test container:
  `99-hardener.conf` holds `log_martians = 1` and the running kernel reads 0,
  because the ufw package ships a file setting both `log_martians` scopes to 0.
  A host reported compliant therefore stopped being compliant at its next
  restart. `scan` now reports a `kernel_boot_override_*` finding for a managed
  parameter that a unit applies after `systemd-sysctl` has run, at that
  parameter's own severity, because what is at stake is the setting's
  consequence arriving at the next boot rather than now. A `sysctl.d` drop-in is
  deliberately not reported: those are applied in filename order and
  `99-hardener.conf` sorts after what distributions ship, so reporting mere
  presence would raise findings on hosts that have no defect. ufw applies its
  file only where its own `ENABLED` flag in `/etc/default/ufw` says yes, and
  that gate is honoured, so an installed but disabled ufw raises nothing.
  **The check is report-only.** Editing another package's configuration is not
  this tool's to do, so `apply` gains no change and writes no file it did not
  write before; the repair is to remove the managed parameters from the other
  package's file by hand.
- **Fedora, RHEL and openSUSE hosts were reported as having SSH crypto
  hardening they did not have, in every release up to and including 1.5.1.**
  Those distributions ship a layout where `Include
  /etc/ssh/sshd_config.d/*.conf` sits above everything this tool writes and
  crypto-policies supplies `Ciphers`, `MACs` and `KexAlgorithms` from a drop-in,
  and sshd uses the **first** value it obtains. `scan` resolved `Include`
  directives for every other directive and kept reading those three from the
  main file alone, so the tool wrote a strong list into `sshd_config`, read it
  back, and reported the host compliant while sshd went on negotiating whatever
  the drop-in said. Those three directives are declared in the plugin's
  `coverage()`, so the missing finding was not merely silence: the report
  generator passes an assessed control that produced no finding, and the
  compliance report claimed those controls too. The mirror was wrong in the
  other direction, and cost an operator differently: a drop-in already holding a
  strong list read as "not set", so the tool raised a finding against a
  compliant host and sent them to edit a file that decides nothing. `scan` now
  reads the crypto directives from the resolved configuration and names the file
  in force when it is not the main one, and `apply` routes an overridden crypto
  directive to `/etc/ssh/sshd_config.d/00-hardener.conf`, whose precedence is
  verified afterwards by re-resolving the configuration rather than assumed from
  the filename. **This tool overrides a distribution's crypto-policies fragment
  rather than deferring to it**, because a hardening run that reports a change
  must make one; a file underneath offering only algorithms from the allow-list
  is left alone and recorded as a skipped no-op instead. **Check an affected
  host by asking sshd rather than the file: `sudo sshd -T | grep -iE
  '^(ciphers|macs|kexalgorithms)'`.**
- **openSUSE hosts hardened by 1.5.0 or earlier may be storing DES password
  hashes, and should have those passwords set again.** Those releases wrote a
  short `/etc/login.defs` on a distribution that keeps its copy under
  `/usr/etc`, and that override is whole-file rather than per directive, so
  every key the vendor file set stopped applying. Measured on openSUSE Leap:
  `ENCRYPT_METHOD SHA512` stopped applying and shadow fell back to **DES**,
  which truncates a password at eight characters however long it was typed, and
  `HOME_MODE 0700` stopped applying, so new home directories were created
  world readable at 755. This release stops the masking happening, and reports
  it where it has already happened, but it cannot undo it: a password already
  hashed with DES stays DES until it is set again, and an `/etc/login.defs`
  that already exists is edited rather than replaced, so the keys an older
  release dropped stay dropped until they are restored by hand. `hardener scan`
  now names them in a Medium finding, `pam-login-defs-masked-keys`. Checking and
  repairing an affected host is written out in
  [docs/guide/upgrading.md](docs/guide/upgrading.md#150-and-earlier-opensuse-hosts-may-have-a-short-file-masking-the-vendor-copy).

### Added

- **`hardener scope exclude|include`, declaring a compliance control not
  applicable so it leaves the score's denominator.** ISO 27001 ships the whole
  93-control Annex A, most of it about policy, personnel, suppliers and physical
  premises, and a configuration scanner can never assess those. On a cloud host
  with no premises they are not unmeasured, they do not apply, and the tool had
  no way to say so: measured at root on the arch host, ISO 27001 read 8.6 per
  cent with 82 of 93 controls unassessable, a ceiling of 11/93 that no amount of
  hardening could lift.
  **An exclusion can never hide a failure.** The generator decides a live
  finding, then a check that could not run, then a control it assessed, and only
  then exclusions, so an exclusion converts a Manual Review and nothing else.
  That arm order is the feature's security property rather than a detail: moving
  the arm to first position turns two guard tests red at NotApplicable against
  Fail and against Pass, which was measured, not argued. The same ordering
  supplies the change trigger most frameworks actually specify: when a plugin
  gains the ability to assess an excluded control, the engine's answer
  supersedes the declaration on the next scan without waiting for a review date.
  **Review intervals come from the framework owners.** Twelve months
  everywhere. Four publish an interval bearing on a scope determination (PCI DSS
  Req 12.5.2, FedRAMP CA-2, SOC 2's Type II period, and 32 CFR 170.22's annual
  affirmation for NIST 800-171); the other six publish none and name a change
  trigger instead, so twelve months there is this project's default and is
  documented as such. PCI DSS service providers must set six months by hand
  under Req 12.5.2.1, because the tool cannot know which an operator is.
  **Exclusions are authored on the controller and reach the fleet**, matched per
  host against a saved profile's name, hostname or `user@host:port` target, so a
  narrowed exclusion raises the score of the hosts it names and no others. The
  controller's own local report honours an untargeted exclusion and never a
  targeted one, so narrowing cannot quietly raise the score of the machine the
  declaration was written on. **This changes existing behaviour:** the desktop
  fleet view now applies the controller's exclusions where it applied none, so a
  remote host's score can rise on the next scan with no change to that host.
  **The declaration is written to the tamper-evident audit log**, which is why
  the verb exists at all rather than the config being hand-edited: a hand edit
  runs no code and can log nothing. A refusal is logged too, since a record of
  successes alone cannot show an operator attempting an exclusion they should
  not have.
  Three inputs are refused before anything is written: an empty reason, an
  unknown framework, and a control id belonging to no catalogue. The last was
  found by running the binary rather than by the suite, and it mattered more
  than it looks: every published example and every pre-existing test used
  `A.7.1`, the ISO 27001:2022 Annex A notation, where this catalogue holds bare
  clause numbers and the control is `7.1`. The verb accepted it, wrote the
  config, filed an audit entry recording a declaration, and changed no report.
  **It has no effect for eight of the ten frameworks**, and says so. Only CIS
  and ISO 27001 ship a curated catalogue; the rest derive theirs from what the
  engine can already assess, so they list no control an exclusion could apply
  to. The verb still writes and audits such a declaration, in case a framework
  gains a catalogue later, and warns that it cannot take effect.

- **`cli-walk-container.sh --booted`**, which boots each container under its own
  systemd and is the only way to reach the walk's `booted` tier. Its five
  recipes, behind `daemon start`, `systemd install`, `systemd status` and
  `systemd uninstall`, had been registered and structurally unreachable: the
  orchestrator launched every container with `--pipe` and passed its tier list
  as a hardcoded literal. The boot, readiness and terminate sequence mirrors
  `nspawn_suite_booted` in `run-cross-distro-tests.sh`, including the two
  details that were hard-won there: readiness waits on the transport rather
  than on `machinectl status`, which succeeds long before the container's bus
  is listening, and a container that never accepts a command is reported as a
  failure rather than skipped.

  Captures land in `test-results/cli-walk/<distro>-booted`, beside the `--pipe`
  ones rather than over them, because the two are different hosts and not two
  capability levels.

  `WALK_CONTAINER_BOOTED_TIERS` joins the reachability set, which made the
  `unreachable_tier booted` declaration stale, and `coverage.sh` refused the run
  until it was removed. That is the direction that check exists to fail in, and
  it fired without being prompted.

- **A fixture that reaches the pure-nftables firewall path, and the oracle
  arms it makes askable** (#47). All six standard containers select ufw or
  firewalld: arch and debian find no active backend and fall back to ufw, while
  fedora, rhel and openSUSE choose firewalld. Nothing could exercise the
  plugin's nftables branch, so the differential suite's `firewall_backend_kind`
  read a pure-nftables ruleset as `none` and its default-drop row recorded a
  failure. `create-container.sh arch-nftables` is the same Arch bootstrap with
  ufw left out; with no ufw and no firewalld installed, nftables is the only
  backend `classify_installed` finds and `detect_backend` selects it whether or
  not it is active. It is a second Arch rather than a seventh distribution and
  is deliberately absent from `DISTRO_ORDER`, so no cross-distro runner's
  container count, timings or expected totals move. The fixture came first and
  the oracle second, in that order, because an oracle taught to recognise a
  state no fixture produces is a check nothing exercises, which is the vacuity
  this suite exists to remove. `firewall_backend_kind` names nftables last of
  the three, since this tool's table can coexist with ufw's or firewalld's and
  the backend that matters is the one managing traffic;
  `firewall_default_is_drop` asks the input hook by name rather than matching
  `policy drop` anywhere, because the forward chain carries it too and a
  ruleset dropping only forwarded traffic would otherwise read as hardened. The
  priority is left unconstrained, since `nft list ruleset` prints a well-known
  priority back by name and pinning the literal the tool writes would make the
  arm match the tool's file instead of the kernel's answer.

- **Contrast checking can now see colour-only rules** (#158).
  `validate_contrast.py` weighs only rules declaring both a text colour and a
  background in the same block, and its docstring says why a wider static parse
  was tried and rejected: it manufactured defects, and a check that
  manufactures defects gets muted. The cost of that scope was paid twice, most
  recently by a Daywatch `--color-good` pair sitting at 3.49:1 on the surface
  that actually renders, across 22 use sites, through six themes and 222
  screenshots, found only by hand arithmetic during an unrelated review. The
  missing capability was the computed cascade, which means a browser, so the
  browser half now exists as `gui-tests/tests/contrast.spec.js`: it asks the
  page which `color`-only rules matched a rendered element, reads the real
  colour and the real backdrop off `getComputedStyle`, and weighs those. Every
  pairing it reports provably rendered, so nothing is manufactured. The
  selector list is derived from the stylesheet at run time rather than curated,
  because a hand list answers the question once and then rots. Failure policy
  follows the static file exactly: everything measured is reported every run
  and only pairings absent from `DEFERRED` fail. Because a browser knows the
  rendered font size, large text gets the 3.0 bar the specification allows
  instead of the flat 4.5 a static parse must assume. The two files are
  disjoint by design, since one defect failing two checks with two different
  numbers is how a team learns to read neither. The WCAG arithmetic is split
  into `contrast-math.js` so it can be proved without a browser; its
  self-check's oracle is #158's own hand measurements.

- **The CLI walk harness refuses to walk a binary the tree does not describe.**
  Its first real run walked one from the previous day and faithfully reproduced
  `report --format json` printing prose, a defect fixed that morning (#160), so
  every line of the capture was true about a binary nobody was asking about.
  **The semantic version matched**, which is why nothing noticed; only the
  commit and the modification-time questions catch it. The orchestrator now asks
  all three, the same three `release-readiness-root.sh` asks, from helpers moved
  into `scripts/lib/common.sh` rather than copied. There is no override. That
  same run also lost its entire mutate phase to six recipes carrying flags the
  CLI does not have (`apply --execute`, `checkpoint create --name`,
  `exception add --plugin/--key`), each sitting in the index as an ordinary
  non-zero exit beside the genuine refusals; `coverage.sh` proves every command
  has a recipe and cannot prove a recipe's arguments parse, so `run_recipe` now
  flags a clap parse error as `RECIPE BUG` at the moment it happens. The recipes
  are corrected against `--help` rather than memory, `report` is walked through
  both its format paths because the global flag and `--report-format` are
  different code, and `history list`'s id key is read out of a real capture
  after the guessed `session_id` made every `history show` skip silently.

- **A CLI walk harness that stages every command's output for a person to read
  rather than asserting anything about it**
  (`scripts/test/cli-walk/`). A check can only fail on a case somebody already
  imagined; the GUI walk found four defects that 142 tests and 222 screenshots
  had all passed over, which is the argument for reading output rather than
  only asserting on it. Every command and subcommand runs, its argv, stdout,
  stderr and exit code are captured untruncated, and a non-zero exit is data
  rather than a failure. There is exactly one total check and it flags rather
  than fails: stdout from a `--format json` recipe that does not parse. Only an
  untrustworthy capture fails a walk, so the exit code keeps meaning
  "trustworthy or not" and nothing else. `cli-walk-host.sh` runs the
  unprivileged tier here and refuses every other tier structurally, because
  `apply` on a development host is unrecoverable and a filter that depends on
  data staying correct is not a guard. `cli-walk-container.sh` walks all six
  distribution containers through five phases (`pristine`, `mutate`, `applied`,
  `restore`, `restored`), recreating each container first because a completed
  run poisons its own, then runs the `ssh` tier last and alone against the
  booted fixture, and writes a cross-distribution diff pointer naming every
  invocation whose output disagrees with arch once paths and timestamps are
  normalised away. What could not be attempted is recorded with a reason:
  "never ran" must never render as "ran and passed". `coverage.sh` fails if a
  discovered command has neither a recipe nor a written skip, and `selftest.sh`
  proves the capture machinery before any walk trusts it, because a bug that
  silently wrote empty stdout files would make every walk worthless while
  looking entirely healthy. Documented in
  [docs/contributing/testing.md](docs/contributing/testing.md).

- **A finding can now be accepted as a documented policy exception without
  hand-editing a root-owned `config.toml`, from the CLI or the desktop**
  (#66). `hardener exception add <plugin-id> <key> --reason <text>` (plus
  optional `--approved-by`, `--ticket`, `--expires`) runs the named plugin's
  own scan and pins the value the finding matching `<key>` reports right now,
  so the documented value is always the host's actual current one rather than
  one typed by hand and liable to drift from it. A key the scan did not
  produce is refused by name. `hardener exception remove <plugin-id> <key>`
  deletes the table again, and the parent tables above it too when that leaves
  them empty, so add followed by remove is a round trip. Both edit only the
  one `[<section>.exceptions.<key>]` table; every other line of the file,
  including comments and section order, is left alone. The Analysis finding
  row carries the same two actions: a keyed finding not yet excepted offers
  **Accept This Finding**, which opens a modal (reason required, approver,
  ticket and expiry optional) and calls the same verb over a new Tauri
  command pair (`add_policy_exception`, `remove_policy_exception`, both root
  via `pkexec`); an already-excepted finding offers **Remove Exception**
  instead. Either patches the row in place from what the write reported, with
  no second scan. Details: [CLI: exception](docs/reference/cli.md#exception),
  [configuration reference](docs/reference/configuration.md#writing-an-exception-without-hand-editing-the-file).

- **The Analysis finding row now says when a policy exception did not apply**
  (#133). `ExceptionOutcome` has carried a `Declined` state since the
  three-state rework, meaning the operator wrote an exception that was allowed
  and still did nothing, because its documented value does not match the host or
  because it has expired. `hardener scan` has rendered that as a line under the
  finding all along; the GUI rendered nothing, which put the gap where it hurts
  most. Someone editing the configuration file is at least near the text they
  wrote. Someone in the desktop application had no other surface to learn it
  from. The expanded detail now carries the line, built by
  `hardener_types::exception_declined_line`, the **same formatter the CLI
  calls**, so the two surfaces cannot word one outcome differently. The row
  keeps its real severity and stays in its severity group: a declined exception
  leaves the finding live, unlike an applied one, which moves the finding into
  Policy Exceptions and replaces its severity with the label. Covered by
  `T-FIND-11`, with the fixture's `ssh-001` carrying a declined value mismatch,
  which was chosen over adding a finding because a declined finding changes no
  count the suite asserts.

- **The firewall plugin has a rollback readback, including what the host is
  actually enforcing** (#131, part 2). Seven of the eight plugins now have one.
  The live half was recorded as needing a booted container; measured, it needs
  only the network namespace, which is the **third** place today a requirement
  written down as "booted" turned out to be narrower than stated. The arm asks
  whichever backend the plugin selects rather than an assumed one: a first
  draft hard-coded nftables and failed on a container that also has ufw
  installed, where the plugin correctly picked ufw. A test naming one backend
  tests the container, not the plugin.
  **It asserts the plugin's actual rule, which is not "the live state comes
  back".** A rollback may leave the host better protected than it found it and
  may never leave it worse, `reload_after_rollback` deliberately never starting
  or enabling a unit in either direction. Where the live state has not
  returned, the divergence is reported rather than failed, and is #139: after a
  firewall rollback `/etc/ufw` is back to its pre-apply bytes while ufw is
  still enforcing, so a reboot can change the posture with nothing having been
  asked.

- **A rollback now reports what it knowingly left diverged from the
  configuration it restored** (#138, #139). `RollbackResult` gained
  `rollback_divergences`, one row per subject a plugin's own subsystem was
  asked about after its reload: `DivergenceState::Diverged` for a measured
  disagreement, `Unverifiable` for a probe that could not answer, and no third
  state standing for "converged", because an empty vector already carries that
  meaning. The kernel probe compares each managed `/proc/sys` value against
  every surviving configuration file after `sysctl --system`; where nothing
  names a parameter, it is diverged only if the running value is at least as
  strict as the plugin's own baseline, judged by `Strictness::violated_by`
  rather than by an equality this path has no `PluginConfig` to check against.
  An unreadable `/proc/sys` entry and an unresolved configuration source, a
  glob-assigning file or an unreadable drop-in, are each `Unverifiable`, and
  every unresolved source gets a row of its own naming the file. The two kinds
  of unresolved source block different amounts: an unreadable file could name
  anything, so it blocks every parameter, while a glob blocks only the
  parameters its own pattern could name. Without that narrowing the stock
  `/usr/lib/sysctl.d/50-default.conf`, which globs three `net.ipv4` keys, would
  make every parameter on every systemd host unverifiable. The firewall
  probe is ufw only: it reads `ufw status` itself and classifies on the status
  line exactly, enforcing against `ENABLED=no` in `/etc/ufw/ufw.conf` or the
  reverse. firewalld's restored directory is re-read by its own daemon, which
  the reload already converges; nftables was the neighbouring #97, closed
  separately by #106. The CLI, the GUI rollback modal and the fleet summary all
  render the new rows, the fleet summary as two counts, `diverged` and
  `unverifiable`, kept apart because one is a measurement and the other is its
  absence. **This is reporting only.** No rollback behaviour, exit code or
  `rollback_success` value changed to add it, and the other six plugins are
  asked nothing, because no probe has been written for them, not because
  nothing there could diverge. `scripts/test/verify-rollback.sh` gained an
  eighth arm, TEST 8, which removes TEST 1's own baseline-drop-in workaround so
  a surviving file does not name the seeded parameter, then requires the
  rollback's own JSON to carry the resulting row as `Diverged`. **Read green on
  a real arch container, 23 of 23 with none skipped**, up from the suite's
  previous 21 of 21; TEST 9 has since taken the suite to 26, recorded below
  under `### Fixed`. The 26-of-26 run measured what the kernel probe says on a
  real host: 15 rows, 12 `Diverged` and 3 `Unverifiable`, the 3 being the glob
  source `/usr/lib/sysctl.d/50-default.conf` and the two managed keys its own
  patterns could name, `net.ipv4.conf.all.rp_filter` and
  `net.ipv4.conf.all.accept_source_route`. The 23-of-23 run had read the same
  15/12/3 before the `/etc/sysctl.conf` work, so that work moved no row in it.

- **All eight plugins now answer what a rollback left diverged, not two, and
  `Plugin::divergences_after_rollback`'s trait default is deleted so a ninth
  plugin cannot inherit silence the way six of these did** (#142). The default
  returned an empty vector, and an empty vector means "everything checkable
  came back" in this codebase; `mac-hardening`, `ssh-hardening`,
  `service-minimisation`, `audit-hardening`, `permissions-hardening` and
  `pam-hardening` were all making that claim with no probe behind it.
  **`ssh-hardening`** closes a gap for sshd specifically, not one the other
  seven plugins all shared: kernel's sysctl probe and firewall's ufw probe
  already exist to catch a reload that did not take. sshd had none of its
  own: its reload restarts it unconditionally and reports a failed restart
  only through its own `Err`, never through the divergence row, so the two
  could disagree with nothing to say so. Measured 2026-08-10 in a booted arch
  container: masking `sshd.service` before a rollback left it reporting
  `active` both before the mask and after the rollback's restart attempt,
  previously unreported; the probe now reports `Diverged` for exactly that
  state, and a second run confirmed it fires.
  **`permissions-hardening` and `pam-hardening`** earned an empty vector
  rather than inherited one: `/etc/shadow` forced to `666` came back `600`,
  and an appended `faillock.conf` line came back gone, across three
  reproductions of one distribution in one container.
  **`audit-hardening`** reports a single `Unverifiable` row naming #18:
  `auditctl` cannot run in any container this project builds at all,
  measured twice on 2026-08-10, booted and unbooted. **`mac-hardening`**
  reports nothing at all in the same containers, not an `Unverifiable` row:
  none of them expose SELinux or AppArmor, so a host with no MAC system
  installed has no restored configuration and no enforced policy for either
  to disagree with, the same reasoning firewall-hardening's probe already
  applies to no firewall backend installed. Neither audit-hardening's row nor
  mac-hardening's silence is ever `Diverged`, and neither says the plugin
  cannot diverge, only that nothing here could ask.
  **`service-minimisation`**'s probe is readable on any booted host but has
  never fired against a real divergence: `bluetooth.service`, the one
  candidate judged safe to force, was measured 2026-08-10 to go `failed`
  rather than `active` when a container attempted to start it, so no
  container this project builds could put a real divergence in front of it.
  Dispatch changed from gating the question on `reloads_for_path` to asking
  every plugin unconditionally: `permissions-hardening` and `pam-hardening`
  override that predicate for no path and could never have been asked under
  the old gate, and scoping moves into the probes that need it, which already
  receive the restored slice; the two probes that existed before this keep
  the identical predicate one level down, so their own behaviour is
  unchanged. `scripts/test/verify-rollback.sh` now runs as two passes: an
  unbooted one (TESTs 1-14, where TEST 10 and TEST 11 gate on
  `host_is_booted` and skip) and a booted one added specifically for TEST 10
  and TEST 11, which need systemd as PID 1 for the ssh and
  service-minimisation arms to be askable at all; TESTs 12 to 14 carry no
  such gate and run in both passes. Both read green on 2026-08-10: **30
  passed and 2 skipped on the unbooted pass, exiting 2 rather than 0 because
  a skip must never be recorded as a clean pass, and 5 of 5 on the booted
  pass**, where TEST 10 and TEST 11 are the only new work and TESTs 12 to 14
  repeat assertions the unbooted pass already made.

- **The mac plugin's rollback is recorded as a ceiling rather than covered.**
  Measured rather than assumed, after three "cannot" claims fell over the same
  day: the container has no AppArmor or SELinux tooling, no
  `/sys/kernel/security/lsm`, and no securityfs at all. Loading an LSM policy
  is host-global, so no nspawn flag can grant the question. It needs a virtual
  machine, which is #18. No skipping arm was added for it, because a permanent
  skip would make the script exit 2 on every future run and trade its detailed
  summary line for a fact that never changes.

- **The pam plugin has a rollback readback** (#131, part 2). Six of the eight
  plugins now have one; before this, pam, firewall and mac had none at all and
  their rollback was covered only by in-crate tests over temporary directories.
  TEST 6 seeds `PASS_MAX_DAYS` in `/etc/login.defs` to **shadow's own default
  of 99999**, which the plugin's `AtMost 90` makes a genuine violation rather
  than an invented one, then asserts that the apply lowers it, that the
  rollback returns it, and that the file comes back byte for byte. The hash is
  asked beside the value because a restore can produce the right directive
  inside a file it otherwise rewrote. `/etc/login.defs` over the plugin's four
  other files because shadow ships it on every distribution the suite runs
  against, where the others arrive with libpwquality or pam and a container
  missing one would skip.

- **A rolled-back kernel runtime value has been read off a real system**, for
  the first time (#131, part 1). `net.ipv4.conf.all.log_martians` seeded to 0,
  raised to 1 by the apply, read back at 0 after the rollback, all three
  asserted. The capability to ask had existed since #125 and had never once
  been exercised: `/proc/sys/net` is writable only for a container holding its
  own network namespace, and the sole runner of `verify-rollback.sh` did not
  give it one, so the arm recorded a named skip on every run. **The flag was
  withheld by a wrong belief rather than by a limitation.** A code comment and
  three documents all stated that `--boot --private-network` was required;
  measured, `--private-network` alone is sufficient under `--pipe`. Two
  documents had taken that claim from the code and the code cited the
  documents, which is two restatements rather than two measurements.

- **A skipped check can no longer be recorded as a reading.**
  `verify-rollback.sh` exits **2** for "everything that ran passed, and
  something was not asked", distinct from 0 and 1. Its runner recorded
  `rollback PASS` with the detail "kernel, ssh and permissions read back after
  rollback" whether or not the runtime arm had run, and under the old
  invocation it never ran: the skip was in the log and absent from the summary,
  which is the half that gets read. The detail line now names which half was
  taken. Callers testing `-eq 0` are unaffected, and callers testing `-ne 0`
  treat a skip as a failure, which is the safe direction.

- **What an executed hardening apply produces is asserted at last** (#136).
  Nothing in this repository had ever observed it: `T-HIST-06` covers the
  acknowledgement gate and stops there. **The obstacle was the fixture, not the
  test.** `APPLY_RESULTS` is three changes, all successful, so
  `applied_change_count()` and `apply_changes.len()` both return 3 and any
  assertion on the count passes under either implementation, which is an
  assertion that cannot fail. A second fixture, reached with
  `?apply_mode=mixed`, makes the two diverge: **seven entries, three genuinely
  applied**, spread over four areas so each lands on a different branch of the
  classifier. Kernel applies two settings beside a checkpoint entry that counts
  as neither; Firewall installs one rule and fails another, which must read as
  failed rather than applied, because an area that did real work and still
  failed is a failure; MAC returns a single skipped no-op; and PAM fails with
  the sole string in `MANUAL_ACTION_MARKERS`, so it is a manual step rather
  than a failure. `T-APPLY-01..04` assert the success path's own totals, that
  the header reads `3 of 5 settings applied` and never 7, each area's outcome
  and badge, and that neither a skip nor a checkpoint is ever counted as
  hardening. The mock validator gained `ApplyResult` and `Change` probes, so a
  field rename in either is now caught statically for both fixtures.

- **The GUI suite is green on all six distributions**, 114 of 114 each, in 1.7
  to 2.4 minutes against a 600 s ceiling the investigation began with it
  exceeding. Recorded in `docs/reference/distribution-validation.md` under
  **GUI Test Suite, 2026-08-08**, which supersedes a 2026-06-29 reading of 113
  across five. The two figures are not comparable and the document now says so:
  the specs were rewritten in between, so they count different tests rather
  than measuring growth. The stale claim that Xvfb provides a display is gone
  with it, Xvfb having been removed rather than repaired.

- **The GUI containers are checked for a font, and openSUSE is given one.** No
  distribution's package list ever named a font; they passed because Chromium's
  own dependencies happened to drag one in, and Leap 16 was the first where
  that stopped being true. A browser with no font lays every glyph out at zero
  width, which fails in a way that reads as anything but its cause: the markup
  is complete, the accessibility tree carries every string, the SVG icons draw,
  and only the assertions on **visible text** fail, as `hidden` against
  elements the log shows resolving. Measured at 72 of 110, with the 38
  survivors being the tests that assert attributes, counts and classes.
  `require_a_font` now refuses to start the suite, asked of `/usr/share/fonts`
  rather than through `fc-list`, which is itself a package that may be absent.
  It is a **total** check and not a per-distribution one, because a
  per-distribution check would only ever cover the distributions already seen
  to fail. openSUSE's font install is a transaction of its own, since zypper
  abandons the whole of one on a single unresolvable name.

- **`runScan` waited on a locator its own click invalidated.** The helper found
  the scan button by the accessible name `/Run.*Scan/i` and then waited for
  that same locator's text to stop reading "Scanning...". The name is what
  changes, so mid-scan the locator matched nothing and Playwright reported a
  missing element rather than a pending one. Being a race it presented
  differently on every machine, passing wherever the mock settled before the
  first poll. The locator now matches both states.

- **The GUI test runner refuses to run against a stale `dist/`.** Nothing in
  `run-gui-tests.sh` invokes `trunk`, so the containers serve whatever bundle is
  already sitting in `crates/hardener-ui/dist/`, and the script only ever
  checked that one existed. A frontend edit therefore reached the containers
  only if someone rebuilt by hand, and forgetting failed in the worst available
  way: the suite ran green against the **previous** interface, and the one test
  written for the change failed as though the change were wrong. Measured on
  `T-FIND-11`, whose declined-exception line was missing from the page because
  it was missing from the wasm. The script now compares `dist/index.html`
  against everything under `crates/hardener-ui/src` and `styles.css`, refuses to
  start when a source file is newer, and names the file that is ahead. Same
  shape as the stale musl binary the cross-distro runner used to serve.

- **A validator for the GUI mock fixtures**, which nothing read.
  `gui-tests/tauri-mock.js` is a hand-written mirror of the Rust types the
  frontend deserialises, and eight separate drifts had accumulated in it: a
  removed `finding_policy_exception` still being sent, missing
  `finding_exception`, `plugin_version` and `controls`, an invented
  `plugin_dependencies`, `Logging` and `AccessControl` where `FindingCategory`
  has neither, a framework key nothing could match, four frameworks absent
  outright, and a `window.__TAURI__` claiming a runtime it implemented half of.
  Every one failed silently: the frontend's "missing field" message lands in an
  alert box no test asserts on, the view empties, and the Playwright suite
  reports what reads as a stale selector. The check obtains its payloads by
  **running** the mock against a stubbed `window` rather than parsing it, so
  what it compares is what serde receives, and it treats `Option<T>` and
  `#[serde(default)]` as the optional fields they are. Proved against five of
  the eight historical defects by reintroducing each and confirming it is
  named. Twenty validators become twenty-one.

- **A nineteenth validator: every exception key the configuration reference
  publishes must exist in the plugins.** `docs/reference/configuration.md` names
  the literal strings an operator types into `[<plugin>.exceptions."<key>"]`,
  which is a published contract rather than a description. An exception whose key
  matches nothing is not an error, it is **silence**: `matching_exception` never
  fires, the plugin applies the change, and the host is hardened against a
  deviation its operator wrote down and approved, with nothing in the run saying
  so. The keys were already pinned inside the code, by tests such as
  `every_audit_finding_names_the_exception_key_that_silences_it`, but that guards
  the code's agreement with itself rather than with the documentation: renaming a
  constant and updating the test beside it is one natural edit. Measured while
  building this, rather than supposed: mutating `AUDITD_PRESENT_EXCEPTION` to
  `auditd_present` failed that test and left **all eighteen validators passing**.
  It now fails, naming the key and what its absence costs. Twenty-one documented
  keys are covered, and the check states its own limit at the top of the file:
  it validates documentation against source and cannot catch the reverse, a key
  that exists in source and is documented nowhere, because source is full of
  string literals that are not exception keys. An empty key set is a failure
  rather than a pass, so the section being renamed or moved cannot turn this into
  a validator that succeeds on nothing.

- **`read_link` over SSH is measured against a real remote host rather than
  read.** It is the primitive a remote checkpoint capture rests on, and it had
  no live coverage at all: `ssh_executor_tests.rs` never mentioned it. The
  failure it guards is the one this project keeps meeting, a probe that cannot
  reach the answer returning the reassuring one. `read_link` shells out to
  `readlink`, so a host where that is missing would answer `None`, and `None`
  means **positively not a symlink**, which captures a symlink as a plain file
  and restores another file's bytes through the link.
  `ssh_read_link_tells_a_symlink_from_a_regular_file` creates a real symlink and
  a real regular file on the remote and asserts both directions, because an
  implementation that always answers `None` satisfies the regular-file case on
  its own. Proven by mutation: making a symlink answer `None` fails it by name.
  `#[ignore]`d like the rest of the live-fixture suite, so the standard run is
  unchanged. Closes #44.

- **The desktop's scan history keeps the exception key a finding names.** The
  key every plugin populates died at one line: `scan_manager` rebuilt a stored
  finding with `finding_exception_key: None` regardless of what had been found.
  The desktop has no live findings path, so that was every finding an operator
  sees there. `scan_findings` now carries a nullable `exception_key`, migrated
  in place so a database that already exists keeps working, and a finding
  stored before the column reads back as no key. Nothing renders it yet; the
  action on a finding row is the next slice (#66).

- **`scan` now names the policy exception each finding accepts**, printing the
  complete `config.toml` path beneath the finding itself. The key an exception
  is written under was previously discoverable only by reading the source: a
  finding's id is derived from that key by a transform that loses information,
  so `service_bluetooth` names either `bluetooth` or a key that never existed,
  and no consumer could work backwards to it. Findings carry the key directly
  now (`Finding::finding_exception_key`), across all eight plugins. Nothing is
  offered for a finding already resting on an exception, nor for the few
  findings an exception cannot be about: a PAM directive whose module is
  absent is already set correctly and simply reaches nothing, so there is no
  value for an exception to document (#66).

- **A policy exception that was configured but did not apply is now reported
  against the finding rather than passed over in silence.** An `allowed = true`
  exception whose `value` no longer matches the host, or whose `expires` date
  has passed, leaves the finding a live violation exactly as before, but
  `scan` now prints a line naming which of the two happened; `allowed = false`
  stays silent, since that is the operator deliberately declining the
  exception rather than one that lapsed on its own. Second half of #66, the
  half that reads exceptions; the desktop still does not render the new line
  (#133).

- **The services plugin has differential coverage.** Nothing but the tool's own
  report previously said a unit it claimed to have disabled would fail to start
  at the next boot. `differential-suite.sh` now asks systemd and the filesystem,
  either side of the apply, about `bluetooth`: whether `systemctl is-enabled`
  still returns a state the plugin counts as enabled, whether
  `/etc/systemd/system/bluetooth.service` is a link to `/dev/null`, and whether
  a unit that was running was stopped. The first two are separate rows on
  purpose, because systemd reports a disabled unit and a masked one identically,
  so one row would pass against a tool that had stopped masking. The third
  declares itself unaskable where the unit was never running rather than
  reporting a pass nothing earned. The enabled-state list is copied from the
  plugin's own `ENABLED_STATES` rather than from the firewall oracle beside it,
  which shares the word `enabled-runtime` and means the opposite by it. Requires
  a booted container (`run-cross-distro-tests.sh --differential --booted`),
  because `systemctl mask` and `is-enabled` need systemd as PID 1; under
  `--pipe` the plugin leaves the compared set and its rows are declared
  unaskable. Audit and MAC remain uncovered, for the reasons recorded in
  `scripts/README.md`. Refs #47.

- **A fleet host's compliance count can be drilled into.** The Hosts panel
  showed a score and per-framework pass/fail/manual counts with no way to find
  out what they were counts of. `FleetFrameworkPosture` now carries one
  `ControlOutcome` per control the summary counted, and the host panel renders
  a collapsed list per framework, reusing the compliance tab's own
  `control-row` markup and `.status-*` classes so one verdict cannot read two
  ways across two screens. Manual review stays amber and never red: a control
  the engine does not assess is a gap in coverage, not a gap in the host, and
  `control_status_class` moved into `utils` so both screens share one mapping.
  The rows were already being computed and thrown away: `posture_for_findings`
  generated a full `ComplianceReport` per framework and kept two of its fields.
  `ControlOutcome` is `ControlResult` without `control_findings`, deliberately:
  a control's findings are selected by a pure filter on each finding's own
  `finding_compliance` mappings, so a consumer holding the host's
  `scan_results` reproduces them exactly and duplicates no backend judgement,
  while the `ControlStatus` needs the coverage and exception logic the
  generator owns and so is what travels. Measured on one host across the nine
  fleet frameworks, 145 controls: these rows are 23 KB against 222 KB for the
  full `ControlResult`s, on a per-host response already carrying 122 KB of
  `scan_results`. No IPC command, no capability entry, no database and no
  migration are involved, contrary to the issue's own description of the work.
  Closes #50.

- **`hardener checkpoint repair` reports file rows that no checkpoint owns, and
  removes them with `--execute`.** A checkpoint is stored as one metadata row
  plus one file row per captured file. A file row whose checkpoint row is gone
  can never be listed, restored or deleted: `checkpoint delete` refuses an id
  matching no metadata row, and it is the only other statement in the tree that
  removes from that table, so such a row was unreachable. A clean answer is the
  expected one, because the schema declares the foreign key and the database is
  opened with enforcement on, so nothing acting through this tool can strand a
  row. What this repairs is a database edited by something else: `sqlite3`
  defaults that enforcement off, so deleting a checkpoint row by hand leaves its
  file rows behind. Reporting is the default and `--execute` is required to
  delete, matching `batch`, where a destructive run is asked for explicitly.
  Counting and removal share one SQL predicate, so a repair cannot reach a row
  its own report did not offer. Under `--format json` a report and a removal are
  told apart by `executed` rather than by a count that happens to be zero. It
  refuses `--ssh`, like `checkpoint show` and `delete`, and a removal is written
  to the audit log.

- **`validate_file_map.py` derives the test counts `file-map.md` claims.** Five
  rows describe a test module by how many tests it holds, and the number was
  kept by hand; it drifted twice in two sessions. Each claim is now checked
  against the `#[test]` and `#[tokio::test]` declarations in the file the row
  names, both spellings, so a module that gained an async test cannot start
  undercounting without saying so.

- **The same validator now enforces `file-map.md`'s per-crate annotation
  counts.** That column names a crate rather than a file and carries no "N
  tests" phrase, so the per-file rule above could never see it, and it drifted
  three times in two days: every time because a commit added tests elsewhere in
  the branch and the number was already written. Each row's last column is
  checked against the annotations declared across the whole crate, tests
  directory included, which is exactly what the table says it holds. The count
  has to be taken after the last test in a branch rather than before it, and
  the failure message says so.

- **`/etc/sudoers` and `/etc/sudoers.d` are reported on by a compliance
  framework.** Both fell through the catch-all arm of the permissions plugin's
  mapping table, so neither contributed a control identifier and a framework
  report rendered them as neither Pass nor Fail nor ManualReview. They were
  absent, which is quieter than a wrong answer and harder to notice: a reader
  looking for sudoers found nothing and could not tell whether the tool had
  checked and was content or had never looked at all. Both paths are Critical
  and both now carry the seven control identifiers already sourced in that file
  whose titles name no file, on the same reasoning that puts least privilege
  and access restriction on `/etc/shadow`. CIS and PCI-DSS are deliberately
  left out and the reason is recorded at the site: a CIS control names its own
  file in its title, so `/etc/shadow`'s cannot be transferred and no sudoers
  control identifier exists anywhere in this tree to put in its place, and
  PCI-DSS is decided per file by the upstream SSG rule, which is why
  `/etc/gshadow` already drops it. Both absences are asserted by a test, with
  the account files as its positive control, so the set cannot be completed by
  inventing the two.

### Changed

- **The desktop's real apply and its preview build one argv and read the answer
  by one rule.** They built the same `hardener apply` vector twice, differing in
  `--dry-run`, and the preview then interpreted the CLI's reply with a
  hand-written copy of `accept_json_output` that skipped forward to the first
  `[`. A comment gave the reason: a leading `{"info": "Dry run..."}` document.
  That line has gone to stderr since `output::info`'s JSON arm was fixed, so the
  skip stepped over nothing and left the preview the one path in the desktop
  reading CLI output by a rule nothing tested. Both now call `apply_args`, whose
  `--dry-run` argument is the only thing separating a preview from a real
  modification of the host and is pinned by a test that goes red when it is
  dropped, and the preview parses through the shared helper, which also gives it
  the error the other three give when output is unparseable and stderr is empty
  rather than an empty reason. `parse_outcomes`, the fleet path's parser, keeps
  its own skip: it is exit-code agnostic where the helper is not, which is why
  the two cannot merge, and its comment now says the skip is tolerance rather
  than repeating the same claim about a stream `batch` does not produce. No
  behaviour changes for any well formed CLI output.

- **One rule now decides which plugin a `--plugin` entry names, for the CLI,
  both desktop scan paths and the Leptos label lookup.** It is
  `hardener_types::plugin_id_named_by`: the full id, or the segment before the
  first hyphen, and nothing else. The rule was written out four times. The CLI's
  copy is the one that carries its reasoning, because the hyphen is what stops
  `serv` naming `service-minimisation` and stops an empty entry naming every
  plugin there is. The Leptos copy had no hyphen at all, so a plugin whose id
  began with another plugin's short id would have been labelled as that other
  one. **Nothing turned on that yet**, because no short id is a prefix of
  another plugin's id today, and nothing was keeping it that way. No behaviour
  changes for the eight plugins that ship.

- **The desktop validates plugin ids against the registry rather than against a
  list of them.** `validate_plugin_ids` held sixteen literals in two constants
  under a doc comment calling them "the known plugin registry", while nothing
  compared them to it. They agreed. Keeping them agreeing was nobody's job:
  adding a plugin would have left the desktop refusing it as an unknown id, and
  renaming one would have left an id that passed the guard and then matched no
  plugin, which is a scan that runs nothing and reports success. The guard now
  asks `create_plugin_registry`, and a test drives every id it admits through
  the filter that follows it to prove each selects exactly one plugin. A
  registry that cannot be listed refuses every id by name rather than admitting
  them on the silence.

  `ConfigLoader::KNOWN_PLUGIN_IDS`, which decides what
  `HARDENER_DISABLED_PLUGINS` accepts, is the last copy of that set and stays
  hand-written: `hardener-plugins` depends on `hardener-core`, so the dependency
  cannot be turned round to read the registry there. It is now `pub`, and a test
  in the crate that does hold the registry asserts set equality both ways.

- **`hardener systemd install` and `uninstall` no longer print what `systemctl`
  said when it succeeded.** Both used to spawn `systemctl` with this process's
  streams inherited, so `Created symlink /etc/systemd/system/timers.target.wants/...`
  and anything else it had to say went straight to the terminal. They now run it
  through the executor abstraction the plugins already scan through, and stderr
  is forwarded only when the invocation fails. A `daemon-reload` or an `enable`
  that goes wrong still says why; a successful one is silent beside the summary
  the verb prints for itself. **`hardener systemd status` is unchanged**, and
  the JSON envelopes of all three are unchanged.

  The reason for the change is that neither verb could be tested at all while it
  spawned `systemctl` itself: the test would have reloaded the operator's own
  systemd and enabled a real timer in their session. `install_with` and
  `uninstall_with` now take the executor, the unit directory and the audit
  logger as arguments, and four new tests drive them against a mock, covering
  the reload arriving before the enable, a system install never carrying
  `--user`, a timer that would not start, and an uninstall proceeding past a
  `disable` that failed. Each was proved to go red under the mutation it exists
  to catch.

- **Five writes that record host state are now watched reaching the log, not
  only building the entry they would send.** `hardener systemd install` and
  `uninstall`, and the desktop's scheduler save, host save and host delete,
  each had their audit descriptor asserted in one test and the writer asserted
  in another, with nothing between them: a descriptor that was correct and
  never reached a write passed both. The obstacle was that none of them could
  be driven at all, `install` because it reloads systemd and enables a real
  timer, the desktop writes because they resolve their paths from the process
  environment. The half of each that touches the filesystem now takes those
  paths as arguments, as `write_units`, `remove_units`,
  `write_scheduler_config`, `upsert_host` and `remove_host`, so a test can
  drive it against a temporary directory without moving an environment variable
  other threads are reading. `hardener_core::inventory::save_audited_to` is new
  and is what lets the host tests name a file; it keeps the mandatory audit
  descriptor and the atomic write that `save_audited` has and gives up only the
  location. Eight new tests, each proved to go red under the mutation it exists
  to catch, including an upsert that appends rather than replaces and a
  `retain` inverted. **No behaviour changes**, in output, on disk or in the
  log. Still uncovered: the `systemctl` half of the two systemd verbs, and
  which path each write resolves for itself; both are recorded in
  `docs/reference/what-is-not-proven.md`.

- **The desktop built its SSH connection twice, and the fleet scan's target map
  could not be reached without a network.** `connect_remote` and the fleet scan
  each assembled a `hardener_core::SshConfig` from a host profile, the same
  eleven lines both times, and among those lines is the one that turns
  `host_key_checking` into `KnownHosts::Strict` or `KnownHosts::Accept`. That is
  the switch deciding whether a host key is verified at all, so a second copy of
  it is a second place for it to be got backwards. Both sites now call
  `ssh_config_for`, and the connect timeout both were hard-coding is a named
  constant. Separately, the fleet scan's profile map moved out of the command
  body into `fleet_targets`. That extraction is what made the logic reachable:
  `run_fleet_scan` is 126 lines of which five need a live socket, and the other
  121 were untested only because the five sat in the middle of them. The rule
  that a saved inventory host beats an ad-hoc target spelling its name was
  carried by an `or_insert` and a comment saying so; changing it to `insert`
  broke nothing any test could see. It now fails one by name. `scan_with_executor`,
  which every plugin scan on both the single-host and fleet paths runs through,
  had no test at all, though it takes a `dyn SystemExecutor` that `MockExecutor`
  has always satisfied. Its plugin-id filter is asserted on both arms now, the
  bare-prefix match that joins the GUI's `kernel` to the registry's
  `kernel-hardening`, and the guard that reads an empty id list as no filter
  rather than as no plugins. The compliance pass at the end of the command body
  moved out too, as `attach_compliance`, which takes the coverage set and the
  exclusion set as arguments rather than reading them from disk itself, so the
  caller does the one read and the scoring is a pure function of its inputs.
  Extracting it is what surfaced the false-Pass recorded under Fixed below.
  Eight tests, no network and no root, and each one was checked by breaking the
  code it covers and watching it go red.

- **`hardener report --scenario all` now renders all ten frameworks, where it
  rendered nine.** ISO 27001 was missing from a scenario whose own
  `Scenario::name()` returns "All Frameworks", so the command silently omitted
  the second of the project's only two curated catalogues, and a report that
  omits a framework is indistinguishable from one where that framework had
  nothing to say. The cause was a hand-written list of nine in
  `Scenario::All`: a second copy of `ComplianceFramework::ALL` that drifted the
  way a second copy does. It is now `ComplianceFramework::ALL.to_vec()`, so a
  framework added to the catalogue reaches this scenario without a second edit.
  The suite had asserted the length was nine, pinning the omission rather than
  catching it; that assertion is now equality against `ALL`, which is what
  catches drift in either direction. Confirmed against the release binary: ten
  reports, ISO 27001 among them with its 93 controls, in catalogue order. **The
  desktop fleet table is deliberately not changed** and still scores nine:
  `FLEET_FRAMEWORKS` omits ISO 27001 because that is a column rather than a
  report, and ISO 27001's measured ceiling of 11.8 per cent would leave the
  column pinned to the critical band however well a host is hardened.

- **Every screenshot replaced, and sixteen states added that no single view
  reaches.** The published set dated from 2026-07-27 and two of the seven were
  substantively wrong rather than old: Fleet Apply and Scheduler listed plugins
  by raw identifier, the naming inconsistency the eye-check found and this
  release fixed, so the front page advertised a defect that is gone. The
  Scheduler shot also predated the checkbox layout and both paused-schedule
  notes. All seven were re-captured at `653b4ff1`, joined by the finding detail
  expander, the per-control compliance view, the scan-history timeline, the
  advanced override, the dry-run preview, the checkpoint timeline with its
  detail and rollback confirmation, the expanded host panel, the armed delete,
  the add-host and ad-hoc forms, the Fleet Apply rollback tab, and the Scheduler
  with its cron field, notification channels and toggle in both positions. The
  capture procedure changed too: the app is now driven against a scratch
  `XDG_CONFIG_HOME`, so the config holding personal data is never read and every
  address on screen is a placeholder. `3cb7d762` had tried to do that by editing
  the running app and reached one of the two email fields.

- **The two owed Playwright assertions are written, and neither has been run.**
  `T-SCHED-07` covers the notes added in `a5ca6d03` and `3fcc75a8`, which appear
  only while scheduled scanning is off; both directions are asserted, because a
  note that rendered unconditionally would pass a presence check and one that
  never rendered would pass an absence check. `T-FLEET-10` covers the per-host
  history rail, and is the assertion whose absence let the missing mock handler
  above go unnoticed through three tests that expand a row. The declared suite is
  now **156**, and it is a result rather than a declaration: the container run
  the same day read **156 of 156 on all six distributions** against
  `hardener 1.5.1 (653b4ff1)`, containers destroyed and recreated first, none
  failed, none skipped, none flaky, with both new cases green everywhere. For
  the hours between writing them and running them the two figures were recorded
  separately, because a declared case that has never executed proves nothing,
  and that distinction is kept in `distribution-validation.md` rather than
  deleted: it recurs every time a case is added between runs.

- **The Playwright Tauri mock answers `get_host_history`.** `HostPanel` fires it
  on every fleet row expand, the mock had no case for it, and
  `host_panel.rs:85` takes the result through `.unwrap_or_default()`, so the
  rejection became an empty `Vec` and every host rendered the no-history state
  whatever the backend would have returned. `T-FLEET-05`, `T-FLEET-08` and
  `T-FLEET-09` all expand a row and none noticed. `web-01` now has three
  sessions and `db-01` deliberately none, so both the timeline and the empty
  state are reachable from a real answer. The probe in
  `validate_gui_mock_fixtures.py` was added first and watched fail, which
  exposed a second defect: the harness writes its reason to stdout and the
  Python side reported stderr alone, so the whole message was "could not run
  the mock" and a blank line. Both streams are printed now. No Playwright case
  was added in that change, so it moved no total on its own; the assertion on
  the history rail followed, and `T-FLEET-10` now fails if the handler goes
  away.

- **Every `HardeningError` variant is now asserted whole, and a fifteenth will
  not compile untested.** `error_tests.rs` had eleven near-identical tests
  covering eleven of the fourteen variants; `Executor`, `NotFound` and
  `Serialisation` had no Display test at all, and `System` was reached only
  through `.into()` with a `contains` on the payload, weak enough that the
  misspelling `Sytem error: ` passed it. One parameterised test now asserts the
  complete rendering of all fourteen, and the match that supplies the expected
  strings is exhaustive, so a new variant fails to compile here rather than
  joining an untested set nobody is counting. Both controls were run before the
  change was kept: the misspelling to prove the assertion fires, a fifteenth
  variant to prove the match refuses it. Both `From<anyhow::Error>` paths are
  covered too, the chain that carries a `HardeningError` and the one that does
  not. The ceiling is in the evidence ledger: the compile error is the prompt to
  add the new case, not the proof that it was added.

- **`rollback --help` now states that a whole-system apply has no whole-system
  undo.** `apply --all` records one checkpoint per plugin rather than one for
  the run, and `rollback` restores exactly one id, so reverting a full harden
  takes eight invocations with the ids read off `checkpoint list`. Nothing was
  broken: each rollback restores precisely what its checkpoint holds and says
  which files it touched. The gap was invisible to per-plugin tests, which all
  pass, and surfaced only when the CLI walk diffed its pristine snapshot
  against its restored one and found 50 findings against 45. It is recorded as
  a ceiling rather than fixed because the alternative is worse: grouping the
  eight needs a new column on `Checkpoint`, and a `--last-apply` that reverts
  them in sequence has to decide what to do when the fourth fails, where
  fail-closed leaves a machine neither hardened nor pristine. Eight commands
  that each succeed or refuse beat one that can die halfway. `recipes.sh` in
  the walk harness carries the same note, so the difference between the two
  snapshots is not mistaken for a harness bug and "fixed" by reverting all
  eight.

- **The `host_key` / `host_identifier` JSON key split is now documented rather
  than reconciled.** `checkpoint list` emits `host_key` and `history list` emits
  `host_identifier` for one concept, both derived from `host_key_for` in
  `hardener-common`. They were never unified because the two commands read
  different databases and both names are a released machine contract, so a
  rename breaks whichever consumers read the renamed one. `docs/reference/cli.md`
  now states this under both commands, along with the one place the values
  themselves diverge: a remote target is `ssh://user@host:port` in both, while
  the local host is the literal `local` in checkpoints and the `/etc/hostname`
  name in history, because the scheduler daemon writes that table without an
  executor to ask. No code changed.

- Rollback divergence rows now say whether they are the designed consequence of
  a plugin's own apply. The CLI, desktop and fleet surfaces print the rows
  nothing in the design produces first, and routine ones under an "Expected, by
  design:" heading with the reason they are routine. No row is hidden, no row is
  dropped and no flag was added. Every plugin's arms were classified by
  measurement rather than by assumption, and `ssh-hardening` has no routine rows
  at all (#152).

- **An unreadable drop-in no longer downgrades every parameter's verdict, only
  the ones its name could reach.** `effective.blocks_all` was a whole-host flag,
  so a single `0600` drop-in reported every disagreeing parameter as
  `Unverifiable`. The narrowing comes from something other than the unread
  file's content, which is unknowable: its NAME. Both appliers sort every
  candidate file by filename across all four directories and let the
  lexicographically last name win, measured on 2026-08-09 from `sysctl.d(5)`
  ("regardless of which of the directories they reside in") and from `sysctl(8)`
  for `--system`, which is what a rollback's own reload runs. An unread file
  sorting BEFORE the file that decided a key therefore cannot have decided it,
  and no longer blocks it. Three cases stay un-narrowable and still block every
  parameter: a directory nobody could list, since the names it holds are exactly
  what went unread; a ufw file nobody could read, since its unit is ordered
  after `systemd-sysctl` and it is chained last whatever it is called; and the
  silence case where no file was credited with the key at all, since there is
  nothing for a name to sort against. Same-name masking needs no special case:
  the reader already keeps one path per filename, highest-precedence directory
  first, so a file shadowed by an unreadable copy in `/etc` was never read in
  the first place. **The unread file still earns a row of its own naming it**,
  so this narrows a verdict and hides nothing. Proved by mutation rather than by
  a green suite: reverting the comparison to whole-host blocking turns the
  before-sorting test red and leaves the after-sorting test green.
  `MockExecutor` gained `with_read_dir_permission_denied`, because its `read_dir`
  could not fail at all and every branch taken on an unlistable directory was
  unreachable from a test. Closes #145.

- **The differential suite's kernel oracle asked nothing in any `--pipe` run,
  on a reason that was not true.** One variable, `KERNEL_BOOTED`, gated both the
  kernel rows and the services rows, and the comment beside it said a booted
  container was "the only configuration where `/proc/sys/net` is writable".
  Measured on 2026-08-08 against `/var/lib/machines/hardener-test`,
  `systemd-nspawn --private-network --pipe` makes it writable with no `--boot`
  anywhere: the requirement is the network namespace, and booting is one way of
  having been given one rather than the condition itself. All 11 `net.ipv4.*`
  rows, the stricter-seeded row and the kernel plugin's own pre-apply control
  were therefore recorded unaskable in every unbooted run for the cost of one
  flag. The two requirements are now two signals, `HARDENER_DIFF_NETNS` for
  `/proc/sys/net` and `HARDENER_DIFF_BOOTED` for systemd as PID 1, which is what
  the services rows genuinely need, and neither is inferred from the other: a
  runner that declares one and forgets the other loses that oracle and keeps the
  other, which is the direction a mistake here should fail in.
  `run-cross-distro-tests.sh` passes `--private-network` on the `--pipe` path
  **for the differential suite only**, since the flag also grants
  `CAP_NET_ADMIN` and no reading has been taken of the full suite under it.
  `expected_check_total` became one expression with a term per signal rather
  than an arm per mode, because four combinations cannot each keep their own
  copy of the arithmetic in step, and `--self-test` pins all four: 70 with
  neither signal, 83 with the namespace alone, 89 booted with the services unit
  running, 88 where it was not, and 76 for the boot-without-namespace
  combination no runner produces. The run header prints the two signals on
  their own lines. Closes #137.
- **BREAKING (packaging): the project is one name, `linux-hardener`, written
  "Linux Hardener".** It answered to two. The repository, the AUR/deb/rpm
  package and the user-facing product were `linux-system-hardener`, while every
  runtime path on a hardened host, the systemd units, the polkit actions and the
  desktop entry were `linux-hardener`. Nobody chose that split; it accumulated,
  and it cost a reader time at every boundary between the halves. Closes #51.
  **Nothing on a hardened host moves.** The direction was chosen for exactly
  that reason: unifying on the longer name would have moved
  `/etc/linux-hardener`, `/var/lib/linux-hardener`, `/var/log/linux-hardener`
  and `~/.config/linux-hardener`, taking `checkpoints.db` and `signing.key` with
  them, and every one of those migrations is a chance to lose an operator's
  signed state on a machine that was working. Unifying on the shorter name is a
  repository rename and package metadata, and the benefit is identical either
  way, so the whole asymmetry was in the risk.
  Existing installs upgrade in place: the Arch package carries
  `provides`/`conflicts`/`replaces`, the deb carries
  `Provides`/`Replaces`/`Breaks`, and the rpm carries `Obsoletes`/`Provides`.
  All three are needed together on Arch: `replaces` alone leaves a dependency on
  the old name unsatisfiable, and `provides` alone never triggers the swap.
  **The CLI binary stays `hardener`**, as does the `hardener-` crate prefix and
  the `00-hardener.conf`/`99-hardener.conf` fragments this tool writes into
  other packages' directories. Renaming the command an operator types is a
  separate breaking change that wants its own deprecation window, and it is not
  taken here. Archived documents and past changelog entries keep the name they
  were written with, because they are accurate about their own moment.
  `docs/reference/naming-conventions.md` gains the rule, with both exceptions
  stated, so the split cannot re-accumulate.
- **The five in-place column migrations are a table the test suite enumerates,
  rather than five calls only three of which anyone had tested.** `init_db`
  applied `checkpoints.host_key`, `scan_results.unchecked_json`,
  `file_states.link_target`, `file_states.content_absence` and
  `scan_findings.exception_key` as separate `add_column_if_missing` calls, and
  three of the five had no test at all: a database written before those columns
  existed had never been proven to open and read correctly, and a regression in
  any of the three blocks would have passed the whole suite. Each block looked
  obviously right, which is exactly why nobody wrote a case for it, and
  obviously right is not a property a suite can report on. The blocks are now
  entries in a `MIGRATIONS` constant carrying the table, the column, the DDL and
  **the value a row written before the column existed reads back as**, `local`
  for `host_key` and NULL for the other four. `init_db` iterates it, and
  `every_migration_restores_its_column` walks the same constant: for each entry
  it builds a current database, inserts a row, drops the column to produce the
  state an upgrade actually migrates from, reopens, and asserts both that the
  column returns and that the old row reads back as that entry promises. A sixth
  migration is covered the moment it joins the table, with nobody having written
  a case for it, which is the only kind of case that ships. The check asserts the
  table is non-empty before it starts, because zero subjects examined reads
  exactly like zero problems found. Verified by mutation: inverting the guard,
  giving `unchecked_json` a default, changing `host_key`'s default and emptying
  the table each fail it. Closes #110. One blind spot is stated rather than
  hidden: deleting an entry deletes the subject with it, so the check cannot see
  a migration removed on purpose.

- **Ten of the eleven kernel rows in the differential suite now arrive loosened,
  so they can no longer pass on a host that was already compliant.** The suite
  seeded one parameter below the tool's target before the first apply,
  `net.ipv4.conf.all.accept_source_route`, and the other ten read their target
  before the apply and read it again after: no mutation of the kernel plugin
  could have moved either reading, so ten of the eleven assertions were vacuous
  on an already-compliant container. `SEEDED_LOOSER_KERNEL_CHECKS` now carries
  every askable row except `net.ipv4.tcp_syncookies`, each seeded in the
  direction that scores it, 1 for an `at-most 0` row, 0 for an `at-least 1` row,
  and 0 for `rp_filter`, whose space is ranked `0,2,1` weakest first and whose
  looser value is therefore not the larger number. If the plugin does nothing
  the seeds are still standing when the checks read them, and all ten fail.
  `tcp_syncookies` is excluded because `SEEDED_KERNEL_CHECKS` seeds it *stricter*
  to ask whether an apply un-hardens a host already ahead of its target: one
  parameter cannot carry both seeds, since whichever write landed second would
  decide the reading and the check that lost would be scoring the other one's
  seed. That row stays vacuous in `KERNEL_CHECKS` and is answered by
  `run_seeded_kernel_check` instead. The pre-apply control gained the assertion
  the seeds' own read-backs cannot make: a seeded parameter the capture finds
  back at its target fails the control by name, because a read-back proves what
  the kernel reported at seed time while the control scores a capture taken
  afterwards, and without it nine loosened rows would carry a tenth that was as
  vacuous as before. The self-test pins the arithmetic rather than the literal,
  so a twelfth askable parameter cannot be added without a seed in one table or
  the other. No total moves: the loosened rows are already counted among the
  eleven. Part of #47; the remaining plugins there are unaffected.

- **`--format csv`, `--format html` and `--format pdf` are refused rather than
  rendered as text.** The global `-f`/`--format` flag was typed as the
  compliance crate's five-valued enum because that enum already existed, so clap
  accepted all five on every command in the binary while **not one command
  rendered any of the three**: every renderer matches JSON and sends the rest to
  a text arm, making csv, html and pdf byte-identical aliases of text. Measured
  by hashing the output of eight verbs across all five values, rather than
  inferred. The sharpest edges were `batch report`, the fleet compliance surface,
  which has no `--report-format` of its own and so had the global flag as its
  only lever; and `hardener --format pdf history export <id> -o report.pdf`,
  which wrote a JSON document into a file named `report.pdf` and exited 0. The
  flag now has its own two-valued type, so clap refuses the other three when the
  arguments are parsed, exit 2, listing what it does render. **No capability is
  lost**: the CSV, HTML and PDF formatters were never reachable through this
  flag, and `report --report-format` and the interactive wizard still reach them.
  The manual page was wrong in both directions and is corrected: it promised the
  three on the global flag and denied them on `--report-format`, which is the
  one flag that has always had them.

- **`--port` reaches a `batch` ad-hoc target instead of being dropped.** The one
  site that parses `--ssh user@host` targets for the fleet verbs passed the
  literal `22`, while `--ssh-key`, `--ssh-timeout` and `--ssh-no-verify` all
  reached them, so `hardener --ssh web-01 --port 2222 batch scan` dialled 22.
  On a host answering on both ports that scanned the wrong daemon, with a
  different `Port`, `ListenAddress` and `Match` set from the one the operator
  named, and the report called the host `web-01:22`. It is the same
  accepted-and-discarded defect as the refusal below, on the one command that
  shares `--ssh` with the global flag. A port written into the target still
  outranks the flag, and inventory hosts still carry their own.

- **`--ssh` is refused by the commands that never acted on the target, instead
  of being accepted and discarded.** One executor is built for the whole
  process and handed to some commands and not to others, and from the outside
  the difference was invisible: `daemon`, `systemd`, `history`, `plugins` and
  the two checkpoint verbs that address a row by id opened the connection,
  announced it unless `--quiet` had silenced that line, and then read and wrote
  the controller. `hardener --ssh web-01 daemon run-once` scanned the machine it
  was typed on and filed the result under that machine's name; `hardener --ssh
  web-01 history list` printed the controller's own history, which an operator
  could easily read as the remote's. The flag's only live effect on those
  commands was that an unreachable target stopped them, so it could refuse work
  and never redirect it, and under `--quiet` it did both without a word. **They
  now exit 2 with a message naming themselves and what they act on instead,
  before any connection is opened**, so a refused command costs no round trip,
  no key prompt and no host-key decision. `history` says in the same breath that
  a host inside the history is selected with `--host`, which is the question its
  operators were really asking, and `daemon run-once` names `hardener --ssh HOST
  scan`. **This is a behaviour change**: a command line that used to run, having
  quietly done the wrong thing, now fails. Nothing that reaches a host changes:
  `scan`, `apply`, `rollback`, `report`, `checkpoint list`, `checkpoint create`
  and `batch` all keep the flag, and `batch`'s own `--ssh` is the same argument
  as the global one, so `--ssh host batch scan` and `batch scan --ssh host`
  remain one invocation naming one ad-hoc target. `checkpoint show` and
  `checkpoint delete` are refused rather than scoped deliberately: their id is
  unique across every host in the database, and scoping them to a host would
  have made the rows of a decommissioned host unreachable, since its key cannot
  be produced without connecting to it.

- **`UncheckedCheck` records what blocked a check rather than a single
  boolean.** `unchecked_needs_privilege: bool` is replaced by
  `unchecked_blocker`, one of `Privilege`, `Environment` or `Unknown`. The
  boolean had to stand for two situations that need opposite advice: the
  session is not privileged and a re-run with sudo would reach the check, or it
  is already privileged and something else blocks it, so sudo changes nothing.
  There was nowhere to record the second, and four producers asserted the first
  without checking anything, which is how a container running as uid 0 came to
  be told to try again as root.

  **Two consequences worth knowing before you upgrade.** A scan already in your
  history was persisted with the old field, which no longer exists, so it reads
  back as `Unknown` and the desktop stops offering "Run with sudo" for it until
  you rescan. Nothing errors and no history is lost. Separately, `batch
  --format json` now emits `unchecked_blocker` with a string value in place of
  `unchecked_needs_privilege` with a boolean, so anything outside this project
  keying on that field needs updating.

  **Four plugins now ask before they answer.** `firewall`, `audit`, `mac` and
  `ssh` asserted that a privileged re-run would reach a check they could not
  perform, without ever asking whether the session was already privileged. On a
  host running as root that is a remedy the operator has already applied, and
  whatever stopped the probe stops it again. Each now records `Environment` when
  the session is already uid 0 and `Privilege` otherwise, so an unprivileged
  scan reports exactly what it always did and a privileged one stops sending
  the operator in a circle. The uid probe behind it is one definition shared
  with the CLI's privilege gate and the ssh plugin's remote-root guard, which
  had each grown their own copy.

  Two entries also stopped claiming things they had not established: a plugin
  whose own scan failed is no longer reported as beyond privilege's reach, since
  the reason is that plugin's prose and nothing reads it, and the ssh entry
  raised when Include resolution fails no longer says "reading
  /etc/ssh/sshd_config requires root" about a file it read successfully three
  lines earlier.
- **The differential test suite asks whether settings the tool does not manage
  survived the run.** `ENCRYPT_METHOD`, `HOME_MODE` and `UMASK` are captured
  before apply and again afterwards and must be unchanged, each read from the
  setting's own consumer rather than from a configuration file. The assertion
  is the invariant, never a particular value, because the correct value differs
  between distributions while "unchanged" does not. Nothing in the suite
  previously asked this, so a masking regression could have reappeared with
  every existing check green. The per-distribution total moves from 22 checks
  to 25, and the five-distribution total from 110 to 125.
- **The full test suite asks whether a rollback undid anything.** Its per-plugin
  lifecycle section applied a plugin and rolled it back, and its only rollback
  assertion was that the command exited 0, so it reported a pass for a rollback
  that restored nothing. That is the defect family this project keeps finding in
  its own product, and two instances of it were fixed in the audit plugin alone
  while the suite read the same 126 of 126 on five distributions before and
  after. New section 12A applies audit hardening, rolls it back and then reads
  the filesystem: the rules file must be gone, `/etc/audit` must list exactly
  the paths it listed beforehand, and the compiled rule set must be back at its
  pre-apply line count. It runs first inside the apply block by necessity, since
  a rollback can only be seen to *remove* a created file on a host that does not
  have it yet, and it refuses to report at all on a container an earlier
  `--apply` run has already hardened, because a reading taken there would answer
  a different question. The per-distribution total moves from 126 tests to 133.
  A services arm is owed and deliberately absent: reading the equivalent mask
  defect needs a unit the plugin manages, and no container image installs one.
- **The services arm that entry says is owed now exists, as section 12B**, and
  it takes the per-distribution total from 133 to 140. It asks the same
  questions of `systemctl mask`: that the apply created the mask link, that the
  rollback removed it, that the unit is enabled again afterwards and that
  `/etc/systemd/system` lists exactly the paths it listed before. It needs a
  host running systemd, says so before doing anything, and under `--pipe` skips
  while naming the flag that would let it run.
- **The suite refuses a run whose size it did not expect.** That total has moved
  twice without anyone deciding it should, 126 to 133 and 133 to 140, and
  nothing held it, so a section that quietly stopped recording checks would have
  read as a shorter run rather than as a fault. Each section now declares how
  many checks it records, the declarations are counted off the pinned lengths of
  the plugin, framework, scenario, format and severity tables rather than off
  the tables themselves, and a run that recorded a different number is reported
  as a failure rather than only as a non-zero exit, because the cross-distro
  runner writes PASS into its summary for any distribution whose failure count
  is zero. The five per-distribution logs of the last full run were counted
  section by section to establish the declarations, and all five agreed on every
  section.
- **The per-plugin lifecycle section asks what its apply and its rollback did.**
  Section 23 applies, re-scans and rolls back kernel, ssh and permissions on a
  host sections 13 to 15 have already hardened, and it could see none of that.
  Its rollback was judged on the exit status alone. Its finding count was
  compared with `-le`, which is satisfied by nothing having happened, so the
  false branch was unreachable on every host the suite runs on and fifteen
  readings across five distributions all read N to N. Its checkpoint was chosen
  with `head -1` over an unfiltered listing, so a plugin whose apply failed
  before taking one would have rolled back another plugin's snapshot and
  reported a pass for undoing somebody else's work. The count is now compared
  for equality, with each direction named, and the checkpoint comes from the
  apply's own result document, which is the only place the pairing between an
  apply and the checkpoint it took exists. A plugin whose apply had nothing to
  do takes none, ssh says so at its own apply site, and the rollback rows are
  then skipped with that reason rather than rolling back some other apply's
  checkpoint. The host is re-scanned after the rollback as well, and the count
  must be where the apply found it, which is what a rollback removing a drop-in
  it should have restored would break. A scan that produced no document is told apart from a host with
  no findings, because a failed scan prints no finding id and its count of zero
  compared equal to a clean host's. Whether a rollback removes what an apply
  created cannot be asked at this position, since the apply here changes
  nothing, and that question stays with sections 12A and 12B. The
  per-distribution total moves from 140 to 149.
- **Three more validators.** `validate_doc_attachment.py` catches a `///`
  block that came loose from the item it describes, which is what happens when
  a new item is inserted between a comment and its function: it compiles,
  rustdoc renders, and the only symptom is one function documented as two
  things while the function the prose describes has nothing. Eight instances
  had accumulated.
  `validate_write_sites.py` is a registry holding every file-creating call site
  in the plugins tree to two written answers, why its parent directory exists
  and whether the path it creates is declared to that plugin's own pre-apply
  checkpoint. Both questions were answered by hand, three times and twice
  respectively, before anything swept for them, which is the point at which this
  project stops fixing instances one at a time. That script also asserts that
  every `cp` site passes both `-p` and `--no-dereference`, as an assertion
  rather than a registry column, because unlike the other two that question has
  a single correct answer everywhere and a column would only offer somewhere to
  write "exempt". `validate_unit_state_reads.py` holds every `systemctl
  is-enabled` site to a declared answer about whether it judges the printed word
  or the exit status, because the three sites differ deliberately and a rule
  banning either reading would be wrong at one of them.
- **The cross-distro runner can boot the container it tests in.** Under `--pipe`
  the suite itself is PID 1, so systemd never runs and every question that goes
  through the service manager is unanswerable, which is why services, audit and
  firewall had no differential oracle. `--booted` runs the same suite as a child
  of the container's own systemd instead, leaving `--pipe` untouched as the
  default so every measurement taken under it stays valid. The container is
  given `--private-network` rather than `--network-veth`, measured rather than
  reasoned about: both give an identical capability set with `CAP_NET_ADMIN`,
  the same read-write `/proc/sys/net` and the same working iptables.
- **The release notices that used to open `README.md` now live in
  [docs/guide/upgrading.md](docs/guide/upgrading.md)**, organised by the version
  a host is being upgraded **from** rather than by the release that fixed the
  defect, so an operator reads the one section that applies to the host in front
  of them. `README.md` describes the tool before it apologises for it.

- **Six more validators, so `scripts/validate/validate_all.py` runs sixteen
  checks.** `validate_doc_targets.py` holds `update_all_docs.py`'s declared
  target lists and the tree to each other in both directions, because the
  updater silently skips a target whose file is missing and then reports "no
  changes needed" for work it never attempted: five compliance files it names
  had been deleted six weeks earlier and every run said there was nothing to
  do. `validate_badges.py` compares the committed badge SVGs against the
  generator that declares them, which had drifted to a different version and a
  different test count, making the documented regeneration step destructive.
  `validate_test_assertions.py` refuses a test whose every assertion sits
  inside an `if`, a `for` or a `match` arm, since such a test asserts nothing
  when the condition does not hold and still counts towards the total everyone
  reads. `validate_policy_exception_sites.py` fails on a finding that hardcodes
  its policy exception to `None` with no comment beside it, because counting
  those sites cannot tell an oversight from a decision and neither can a test
  asserting the field is `None`. `validate_srcinfo.py` holds
  `packaging/.SRCINFO` to `packaging/PKGBUILD`, field by field always and byte
  for byte against a fresh `makepkg --printsrcinfo` where `makepkg` exists.
  `validate_changelog_headings.py` refuses a release entry that repeats a
  change-type heading, which had happened in four releases unnoticed.
- **The full test suite's dry-run and apply rows read the document they are
  given.** Both passed on the command exiting 0 or on a result document merely
  existing, so a row read the same whether the plugin's preview was correct,
  wrong or reverted to an earlier version. Each now compares the exit code
  against the document's own verdict, which the CLI derives one from the other:
  a dry run fails on a Critical or High validation issue, and for a single
  plugin an apply's exit code is exactly `apply_success`. A run that exits
  non-zero with nothing in its report to explain it is now a failure, and the
  blocking issues are printed into the log, so a run can say which blocker
  fired rather than only that one did.

### Fixed

- **One machine reached under both an inventory name and its own endpoint was
  scanned twice by the desktop and applied to once.** The dedup added on
  2026-08-28 compares the two host lists as strings, which catches an ad-hoc
  target spelling a saved host's *name* and nothing else. An operator who ticks
  `web-01` and then types that host's `user@host:port` has selected one machine
  under two names sharing no character: two SSH sessions opened, the progress
  total read one too many, and two rows appeared for one host. The CLI settled
  this question first and by a different measure. `resolve_hosts` drops an
  inline target whose canonical `target()` matches a selected profile, and its
  doc says why a name cannot serve as the identity, so the same selection sent
  to `run_fleet_apply`, which shells out to that code, came back as a single
  outcome. The desktop's own scan was the last caller still asking only whether
  the strings matched. `fleet_row_names` now takes the resolved profiles and
  compares endpoints as well. **Ad-hoc targets only**, which is where
  `resolve_hosts` draws the same line: two inventory entries for one machine
  are two deliberate selections and stay two rows, and the harm they can do is
  two checkpoints filed under one key, which `colliding_host_key` already
  refuses for a run that writes. A name resolving to no profile keeps its row,
  so a typo stays a visible Failed row rather than becoming a host that
  silently reports nothing.

- **`get_scan_history` handed its argument to SQL's `LIMIT` without looking at
  it.** Its sibling `get_host_history` has clamped at 100 rows since it was
  written and takes an unsigned count, so it cannot be asked for a negative one.
  This command took an `i32` and passed it through, and in SQLite `LIMIT -1`
  means no limit at all: the argument that looks like the smallest possible
  request asks for every session in the database, which the desktop then
  renders. Both commands now read the ceiling from one place, and a negative is
  refused rather than clamped, since reading it as 1 or as the default would
  turn an obviously wrong argument into a plausible answer. Zero still asks for
  no rows and gets none.

- **The desktop read `checkpoint create`'s output by a key spelled at both
  ends.** It was the only CLI payload the desktop pulled out of an untyped
  `serde_json::Value` rather than deserialising into a type, and the failure
  that invites is a bad one: renaming the CLI's key compiles, the checkpoint is
  still written, and the desktop reports "Missing checkpoint_id in response".
  An operator reads a failure for an operation that succeeded, and the obvious
  answer is to make a second checkpoint. `hardener-cli` is a binary and cannot
  be depended on, so `CheckpointCreated` lives in `hardener-state`, which both
  ends already use and `hardener-ui` does not. A test pins the wire key,
  because sharing the struct makes a mismatch a compile error but leaves a
  rename silent, and that key is what `docs/reference/cli.md` publishes.

- **A host named in both fleet lists was scanned twice and shown twice.**
  `fleet_targets` already decided that an inventory host and an ad-hoc target
  spelling its name are one host, and a test pins that decision, but
  `run_fleet_scan` then chained the two lists straight into `scan_fleet`, which
  builds one row per entry. So the host was connected to twice, scanned twice
  over two SSH sessions, counted twice in the progress total, and rendered as
  two rows a reader had no way to tell apart, while its profile stayed single.
  `scan_fleet`'s own comment calls this "the one-row-per-host contract", which
  holds only when the entries are hosts rather than mentions of hosts. The names
  are deduplicated in order now, inventory spelling first, so a row is named the
  way its profile is keyed.

- **The config picker offered files that Apply would refuse, and said nothing
  until Apply refused them.** One picked path feeds five commands under two
  rules. `run_scan`, `run_apply_dry_run` and the validation behind the picker
  card take any `.toml` outside a deny list. `run_apply` and `run_deep_scan`
  hand the file to root through `pkexec`, so they take one only from
  `/etc/linux-hardener/` or `~/.config/linux-hardener/`. A config in the
  operator's own documents therefore validated, reported its plugins and
  directives, ran a scan, showed a full preview of the changes it would make,
  and was refused at the one step that changes the host. Both rules are right
  and the narrower one is not going to widen: a config the operator can rewrite
  between the preview and the apply is not one root should read. What was
  missing is that nothing said so while the file was still being chosen.
  `ConfigSummary` carries `config_apply_accepts`, answered by
  `validate_privileged_config_path` itself rather than by a third statement of
  where a config may live, and the card says which buttons will read the file.
  Decided by the path alone, so it promises one refusal out of the way and not
  a successful apply.

- **A file dialog that could not open left the picker card unchanged.** The
  rejection went to the browser console and set no signal, so pressing Browse
  read as a dead button. It now says the chooser could not open and names the
  text field, which is the way round it. Third instance of this shape fixed in
  one day, after the rollback modal's and the checkpoint expander's, and missed
  in both earlier passes because only the two history components were read.

- **`ReportFormatter`'s two defaults were reached by every formatter and
  asserted by none.** Putting `format_all_bytes` back to
  `self.format_bytes(&reports[0])`, the exact shape its own doc records as the
  defect it was written to fix, left the whole workspace green at **2277
  passed, 0 failed**: every non-PDF export would have rendered the first
  selected framework and dropped the rest without a word, and panicked on an
  empty set. Reducing the default `format_all`'s `join("\n\n")` to `join("")`
  was equally invisible, running two text reports together with no boundary.

  Only `PdfFormatter` was covered, and only because it overrides
  `format_all_bytes` and its own module tests the override. An override being
  proven says nothing about the default the other four inherit.

  `output/tests.rs` asserts both defaults through a formatter that overrides
  nothing, and adds a total check driving Text, JSON, CSV and HTML through
  `format_all_bytes` with two frameworks. The per-formatter shape is what let
  this hide: JSON, CSV and HTML override `format_all`, Text does not, and
  testing the ones that override said nothing about the one that does not. No
  behaviour changed.

- **`hardener-state` could not see its own most dangerous mutation.**
  `FileState::restore_mode_string` produces the mode a rollback hands to
  `chmod`, and narrowing its `0o7777` mask to `0o777` left **all 146 tests in
  the crate that owns it green** while every rollback stripped setuid, setgid
  and sticky from every path it restored. `chmod 755` succeeds perfectly well,
  so the rollback would have reported success.

  The only test in the workspace that failed on it lived in `src-tauri`, two
  crates away, and reaches the function through the desktop's checkpoint
  expander. The expander merely **displays** the string; the rollback
  **executes** it. A crate relying on a caller in another crate to notice is
  relying on a test that could be deleted for reasons having nothing to do with
  file modes.

  `checkpoint/tests.rs` closes it: setuid, setgid and sticky asserted one bit at
  a time as well as together, because all three at once alone would pass a mask
  that kept any one of them. The call site was already covered, by mock
  executors registering `chmod` with the exact mode string. No behaviour
  changed.

- **Pressing Details on a checkpoint the desktop could not read did nothing at
  all.** The History expander rendered from an `Option<CheckpointDetail>` and
  dropped the error: `handle_detail` logged to the browser console and set
  nothing, so the panel stayed shut. An operator has no console, and a control
  that does nothing when pressed reads as a broken button rather than as a
  report they cannot get.

  It is the same defect the rollback modal was fixed for one row above in the
  same component, and it survived that fix because only the modal was looked at.
  The expander holds the outcome either way now, keyed by the checkpoint that
  was asked for, and `checkpoint_detail_heading` says the list could not be read
  **and** that rolling the checkpoint back is unaffected: the restore reads the
  checkpoint itself, through `pkexec`, from a database this process never opens.
  A sentence reporting only the failure would invite the conclusion that the
  checkpoint is unusable.

  Four tests, one of them asserting that the two components go on making the
  same promise about the rollback, and one that a checkpoint capturing zero
  files never says the same thing as one that could not be read. `T-HIST-15`
  covers it in the browser suite and has not been run.

- **The desktop offered another host's checkpoints as this machine's restore
  points.** Every checkpoint records the host it captured, and
  `CheckpointManager::rollback` refuses to restore one host's state onto
  another. The checkpoint list ignored that field: it merged both local
  databases and showed every row, each with a working file preview and an armed
  red Roll back button. `batch apply --execute` runs unprivileged, so its
  checkpoints of every remote host land in the local user database, which is
  the first source that list reads. The machine this was found on holds 84 such
  rows and no local one.

  **The operator never reached the cross-host refusal.** The desktop's rollback
  escalates through `pkexec` first, and the root CLI resolves to
  `/var/lib/linux-hardener/checkpoints.db` alone, where a user-database row is
  simply absent: pick a remote host's checkpoint, read a preview of that host's
  files, authenticate, and be told the checkpoint does not exist. Delete already
  refuses to raise an authentication dialog for an operation that cannot
  succeed; rollback did not.

  The list is narrowed to this host and reports how many rows it withheld,
  because a list that quietly shrank would be indistinguishable from a host that
  never took those checkpoints. The History tab states the count in the live
  region the unreadable-database note already uses and names
  `hardener batch rollback` as what can restore them. `T-HIST-14` covers that
  note in the browser suite and has not been run: the GUI suite runs only inside
  the nspawn containers.

- **The rollback dialog armed its confirm button over a preview that had
  failed, and said nothing.** `rollback_modal.rs` held the captured file list in
  an `Option<CheckpointDetail>` and fetched it with `if let Ok(d) = ...`, so the
  error arm did not exist. `None` meant both "still arriving" and "failed", and
  the Confirm stage rendered the first of those: "Loading captured files..."
  stayed on screen indefinitely while the red button read "Roll back" and still
  fired a real `pkexec` restore. An operator could confirm an overwrite of their
  live configuration having been shown nothing at all. **The guard directly
  above the drop was written for this exact hazard** and missed it: it discards
  a response that arrives for the wrong checkpoint, and the failure it sat
  beside was one that never arrived.

  A failed preview is now its own state, and `rollback_preview_wording` decides
  the body sentence and the button label together for all three. **The failure
  still labels a working button**: a preview this process cannot read does not
  mean a rollback it cannot run, because the restore goes out through `pkexec`
  against a database the desktop never opens, so refusing there would block
  rollbacks that would have succeeded. The button says
  "Roll back without preview", the body says what could not be read, and the
  error itself is printed below it rather than folded into the sentence.

  The reachable trigger is a race rather than the privilege split: a
  system-database checkpoint never reaches the list to be clicked, so what is
  left is the row deleted by another window or by the CLI between the list
  rendering and the click.

- **The desktop's remote connection banner named the local account, not the one
  it connected as.** `connect_remote` filled
  `RemoteConnectionStatus::Connected`'s user with
  `profile.user.clone().unwrap_or_else(whoami::username)`. The same connection
  files its checkpoints under `SshExecutor::description()`, which for a profile
  naming no user resolves the account through `ssh -G`, reading whatever the
  operator's `~/.ssh/config` says and falling back to `root`. So a profile with
  no user against a host whose config block says `User deploy` connected as
  `deploy`, filed every checkpoint under `ssh://deploy@host:22`, and told the
  operator they were connected as themselves.

  `SshExecutor::effective_user` is the executor's own answer, and
  `checkpoint_host_key` now frames that same string rather than resolving
  separately, so the banner and the key cannot disagree again. **A second call
  to the resolver would have been the wrong fix**: it agrees wherever ssh
  answers and disagrees only in the fallback, `root` against the local
  username, which is correct on every machine that can run ssh and wrong
  exactly where nothing else works either.

  `whoami` was left with no caller and is removed from the workspace.

- **The desktop wrote a compliance export into a file whose extension named a
  different document, which the CLI refuses.** `hardener report` has refused an
  `--output` path contradicting `--report-format` since
  `refuse_extension_that_contradicts` was added, on the grounds that writing a
  text report into a file called `.json` and exiting 0 is a lie the next
  consumer acts on. `export_compliance_report` reached the same fork
  in-process, appended an extension only when there was none, and never looked
  at one that was there. So choosing PDF in the export dialog and typing
  `audit.json` produced a PDF named `audit.json` and reported it saved.

  Both decide through `OutputFormat::contradicted_by` now, and only the
  decision is shared. The CLI's sentence names `--output`, and a desktop
  operator has no flag to go and correct, so the two refusals are worded
  separately on purpose. A path naming no document this tool renders is not a
  contradiction and is left exactly as typed: `q3.2026.08` has extension `08`,
  and the operator was not asking for a document at all.

  The path is also resolved before anything is rendered, so a refusal no longer
  arrives after a host has been scanned to build a report nobody may write.
  **A PDF export rendered its report twice**, once through `format_all` into a
  lossy `String` that was discarded and once through `format_all_bytes` for the
  bytes actually written. There is one render and one write now, PDF no longer
  special-cased: every formatter answers `format_all_bytes`, the four text ones
  through the trait's default, so there is no arm left over to except.

- **A failed test notification did not say which channel failed.** The settings
  pane's "send test" reduces one result per configured channel to a single
  line, and that line dropped `NotificationResult::channel`, which both
  notifiers populate and the webhook one populates per endpoint. A host with
  email and three webhooks configured was told `Failed: connection refused` and
  could not tell which of the four to go and fix, nor that the other three had
  worked. Every message names its channels now, and a partial failure counts
  the rest: `1 of 4 channels failed. webhook:slack: connection refused`.

  The reasons were also collected with a `filter_map` over `error`, which drops
  a failure it cannot describe. Drop the only failure and the list is empty,
  which is the branch reporting success, so a channel that failed without a
  recorded reason was reported as sent. **Nothing in the tree builds such a
  row**, `NotificationResult::failed` being the only constructor that sets
  `success: false` and always recording a reason, so this was never reachable.
  The fields are `pub`, which makes that a fact about today's call sites rather
  than about the type, and the direction it fails in is the one that hides.

- **The desktop listed a checkpointed file's mode as `100644`, under a column
  headed "permissions".** Expanding a checkpoint in the history section lists
  every captured path with the mode it was captured at. `file_permissions`
  holds the whole `st_mode`, type field included, which is deliberate and is
  how a captured directory is told from a captured file without a second
  column; rollback masks it down to the permission bits before it builds its
  `chmod` argument, and the expander did not. So an ordinary file at 0644 read
  `100644`, a directory at 0755 read `40755`, and a captured symlink read
  `120777`. Nothing was lost and no rollback behaved differently: the number
  the operator was shown simply was not the number the rollback would apply,
  in the one view whose entire purpose is to say what a rollback will do.

  The mode now comes from `FileState::restore_mode_string`, one function
  masking `& 0o7777`, and the rollback's `chmod` argument comes from the same
  one. Two readers of one row cannot be kept in step by writing the mask twice.
  The setuid, setgid and sticky bits survive it, which matters more than it
  looks: **narrowing the mask to `0o777` leaves all 146 `hardener-state` tests
  green while every rollback silently strips setuid from every binary it
  restores.** One test in the new file fails on that, and it is the only thing
  in the tree that does.

- **The desktop's config picker reported plugins that the config file turns
  off.** Choosing a config file shows a card reading "N plugins, X directives,
  Y exceptions", which is what an operator reads to confirm they picked the
  file they meant. That N came from each section's own `enabled` flag, and the
  gate scan and apply actually use, `is_plugin_enabled`, reads two more things:
  `global.disabled_plugins` and the `global.enabled_plugins` allow list. So a
  file carrying `enabled_plugins = ["ssh-hardening"]` reported eight plugins
  and ran one, and `disabled_plugins = ["mac-hardening"]`, the documented way
  to decline the MAC plugin, reported eight and ran seven. It could only ever
  over-report, never claim a plugin was off while it ran, because a section
  disabled by its own flag fails the wider gate too.

  **Correcting the predicate alone would have made it worse.** The sections
  were listed under short names (`"kernel"`), and `get_plugin_config` matches
  full plugin ids and falls through to a shared empty default for anything
  else, which reports enabled whatever the file says. The two faults masked
  each other: the short names were harmless only because the old predicate read
  the section directly and never used them. Both are fixed together, and
  `every_section_id_resolves_to_its_own_section` disables each of the eight in
  turn and requires it to leave the reported set, so an id that drifts out of
  step fails rather than silently reporting everything enabled. The decision
  moved out of the `#[tauri::command]` body into `summarise_config`, which is
  what let any of it be driven at all. The counts stay a description of what
  the file declares rather than of what will run, which is now pinned.

- **`truncate_string` existed twice and the two copies disagreed about their
  own budget.** Both shorten text to fill a fixed-width slot, a PDF table cell
  at a known x offset and a `{:<24}` terminal column. `hardener-cli`'s counted
  the ellipsis against the budget and returned exactly `max_len` characters;
  `hardener-compliance`'s took `max_chars` characters and *then* appended
  three more, so a parameter named `max_chars` returned `max_chars + 3` and a
  70-character PDF title column was handed 73. Whether those three glyphs
  actually overran the column depends on their widths and was not measured;
  the function violating its own parameter needs no measurement. Neither
  copy's tests could see the disagreement, because each tested only itself,
  and the PDF one asserted `"this is a ..."` verbatim, dangling space and all,
  which recorded what the code did rather than what the cell can hold. One
  implementation now lives in `hardener_common::text`, both copies are
  deleted, and its own tests sweep every budget from 0 to 40. Two edge cases
  neither copy handled are now defined rather than accidental: a budget under
  four characters cuts without a marker instead of returning three dots that
  overflow it, and a cut landing mid-gap drops the trailing space.

- **Exporting several frameworks as HTML produced several documents in one
  file.** `ReportFormatter`'s default `format_all` joins whole rendered
  documents with a blank line, and the HTML renderer emitted a complete
  `<!DOCTYPE html>` through `</html>` each time, so a three-framework export
  wrote three document type declarations, three `<html>` roots, three `<head>`
  sections and three copies of the whole embedded stylesheet into one file.
  Browsers recover from that and show the content, which is why it went
  unnoticed for as long as it did; no parser, validator or archive tool would
  accept the file, and an auditor's toolchain is likelier to be one of those
  than a browser. The renderer now overrides `format_all` to emit one header,
  every report's markup, and one footer. `format` renders through the same
  path over a one-element slice, so a single-framework export is unchanged.
  Found while writing the multi-report test the PDF fix below called for.

- **Exporting several frameworks as PDF kept the first and discarded the rest
  without saying so.** Selecting CIS, STIG and ISO 27001 and exporting as text,
  JSON, CSV or HTML gave an artefact carrying all three; exporting the same
  selection as PDF gave a document containing CIS alone. All five binary-output
  sites, in `hardener report`, the report wizard and the desktop's export
  command, wrote `format_bytes(&reports[0])`, and `ReportFormatter` offered no
  multi-report byte path for them to call instead. The same index panicked when
  the set was empty, which the desktop can produce: `parse_frameworks` drops
  identifiers the enum does not recognise, by design and silently, so an export
  naming none of them reached an index into an empty vector. A compliance
  artefact that quietly omits what was asked for is the worst shape this
  project has, because the omission is invisible in the file that results.
  `ReportFormatter::format_all_bytes` is the multi-report counterpart of
  `format_bytes`, defaulting to the UTF-8 encoding of `format_all` and
  overridden by the PDF renderer to draw every report into one document, each
  framework starting its own page. An empty selection now yields a contentless
  but structurally valid PDF rather than a crash; refusing that export with a
  reason is a separate decision, left to the callers where a reason can be
  worded. No single-framework export changes by a byte, which is asserted.

- **The CLI printed four different status markers for the same three states.**
  `output.rs` used `✓` at eleven sites and `✗` at six, and alongside them `i`
  for info, `x` for error, `W` for warning at one site and `!` for warning at
  two others. `batch.rs` had its own `x`, and `scope.rs` and
  `core::config_write` printed a literal `W  ` prefix to stderr. An operator
  reading two commands saw two vocabularies for the same outcome.

  They are now `ℹ`, `✗` and `⚠`, matching the `✓` and `✗` the file already used
  everywhere else. The dimmed `?` for an unchecked control is unchanged; it
  means something none of the others do and was already used consistently.
  Verified by running the built binary, not just by compiling it: the info,
  warning and success markers were each rendered from a real invocation.

- **The compliance documentation validator could not tell a framework's table
  row from a mention of it.** `validate_compliance_docs.py` joined every
  pipe-carrying line in a document and searched that text for each framework's
  marker, which answers whether the framework is mentioned anywhere in anything
  table-shaped. Renaming architecture.md's `| ISO 27001:2022 |` row to
  `| ISO 27002:2022 |` passed, because the same row's own description says
  `ISO/IEC 27001:2022` and cites `frameworks/iso27001.rs`, so the `27001` marker
  survived the label being wrong. It now looks in each row's **first cell**,
  where a table names its subject.

  Found by mutating each of the 26 validators in turn and checking it went red.
  Deleting the row and deleting every row mentioning the framework were both
  already caught and still are; relabelling was the case that slipped. The other
  25 validators all failed under a mutation of the property each claims.

- **`install` and `uninstall` no longer each resolve the host they act on.**
  Both spelled out the same three answers, the local executor, the home
  directory and whether this process is root, so six literals in two triples had
  to be kept in agreement by whoever edited one of them. Nothing would have
  failed if they drifted: an `uninstall` reading a different home from the
  `install` that wrote the units reports having removed nothing, correctly, and
  against a directory the units were never in. `LocalTarget::current` resolves
  all three once.

  Its executor field is a concrete local executor rather than a trait object, so
  the one `main.rs` builds from `--ssh` cannot reach these verbs, and a test
  asserts it is not a remote executor. **`dirs::home_dir()` and the root check
  stay untested**, because a test of either could only compare it against
  another spelling of the same question; both are named in
  `docs/reference/what-is-not-proven.md`. **No behaviour changes.**

- **The systemd privilege gate is driven by tests, and its wording is pinned.**
  `install` and `uninstall` each carried their own copy of the root check,
  inline and unreachable by any test, so nothing held the refusal to refusing
  before it had written anything. Both now share `refuse_unprivileged`, which
  takes the root answer as an argument. Four tests cover it: a system install
  without root leaves the unit directory absent and asks systemd nothing, a
  `--user` install never needs root, and the uninstall message names its own
  verb rather than a copied one.

  The check stays narrower than `privilege::is_privileged` beside it, which
  answers root **or** passwordless sudo. The unit files are written by
  `std::fs` in this process, so an operator with working `sudo -n` would pass
  the wider check and then fail at the write with a permission error naming a
  path instead of a reason.

  A fifth test pins why these two verbs hard-code a local executor rather than
  taking the one already built from `--ssh`: the executor is asked for
  `systemctl` and never to write a file, so a remote target would enable a timer
  on one host against unit files written on another. **No behaviour changes.**

- **`hardener systemd install --user` now says so when it cannot find a home
  directory, instead of writing units under a relative path.** `unit_dir_for`
  called `dirs::home_dir()` itself and propagated the `None` case as an error,
  which was correct, and no test could reach it: the only test of that branch
  took whatever home the runner had and checked that the answer ended in
  `.config/systemd/user`, which is true of that suffix joined onto anything,
  including an empty path. The home directory is now a parameter, both answers
  are asserted whole, and the no-home case is covered in both directions: a
  system install still resolves, because it runs under a `sudo` that often
  carries no home and never needed one, and a user install refuses.

  **No behaviour changes.** The two call sites pass `dirs::home_dir()`, which is
  what the function read before.

- **No command resolves its own audit logger any more.** The fix below closed
  the one module that was leaking. `scope`, `apply`, `batch`, `checkpoint` and
  `systemd` kept the shape that allowed it: a public verb calling
  `get_audit_logger`, which answers with this host's real trail chosen by uid,
  with nothing a test could say about it. None of them was leaking, measured
  rather than assumed, but the distance between them and the one that did was a
  single new test calling the obvious name.

  All eleven verbs that file entries now take an `Option<AuditLogger>` and
  `main.rs` supplies it. `git grep -c 'get_audit_logger[(]' --
  crates/hardener-cli/src` now answers `main.rs:13` and names no other file, so
  a command that grew its own resolution would show up as a second file. The
  bracketed paren is load-bearing twice over: without a paren the search matches
  the doc comments describing the rule as readily as the calls, and with a plain
  `()` it matches the line that writes the command down.
  **No behaviour changes**: the same logger is resolved for the same verbs, one
  call frame further out.

- **Running the test suite wrote real policy exceptions into the audit log of
  whoever ran it.** `hardener exception add` and `remove` each had a
  no-argument form, which resolved this host's audit trail by uid, beside an
  `add_at` form compiled for tests that named its own log. Five call sites in
  `exception/tests.rs` used the short name, so every `cargo test --workspace`
  filed four genuine entries into `$XDG_DATA_HOME/linux-hardener/audit.log`: an
  add and a remove for `ssh:PasswordAuthentication` and for
  `audit:auditd-present`, indistinguishable from an operator having granted and
  withdrawn those exceptions. 126 had accumulated on the development machine
  before anyone looked.

  The short forms are gone. `add` and `remove` take their logger as a
  parameter, so there is no spelling that quietly reaches the real one, and the
  suite now leaves the file byte-identical. **No behaviour changes for anyone
  running the shipped binary**, which resolved the same logger before and
  resolves it in the command dispatch now. `scope`, `apply`, `batch` and
  `checkpoint` still resolve theirs internally; none of them leaks today, and
  that is recorded in `docs/reference/what-is-not-proven.md` as measured rather
  than guaranteed.

- **A remote scan dropped a plugin whose scan errored, where a local scan
  records it.** Both local scan paths in `commands.rs` push
  `hardener_plugins::failed_scan(..)` on the error arm, with a comment on each
  saying why: a dropped plugin is indistinguishable from a plugin that found
  nothing, and the two are scored differently, `NotCovered` against
  `ScanIncomplete` carrying the reason. `scan_with_executor`, which is the
  remote path for both the single-host scan and every fleet row, logged the
  error and dropped the plugin. On a remote host the error arm is a transport
  failure part-way through, so the case it loses is exactly the one a fleet
  operator most needs told apart from a clean result. All three sites now go
  through one `recorded_scan` helper rather than three copies of the same rule,
  two of which agreed and one of which did not. **This changes nothing about a
  host that is merely bare**: measured over an executor stubbing nothing, three
  of the eight plugins already returned `Ok` carrying `scan_success: false`,
  which was never the dropped case. Firewall finds no backend, ssh finds no
  `sshd_config`, service minimisation cannot run `systemctl`, and all three came
  back before this change and come back after it.

- **A fleet row passed compliance controls no plugin on that host had
  assessed.** The desktop's fleet view derives each host's posture from the
  findings that host's scan returned, and it flattened them by hand: two
  `flat_map` passes concatenating the findings and the unchecked entries each
  plugin reported. A plugin that reports nothing therefore contributed nothing,
  and a control with no finding against it and no unchecked entry beside it is
  a control that passed. A fleet scan does not always come back with every
  plugin. The caller may filter to a subset, and `scan_with_executor` logs and
  drops a plugin whose scan errored on that host, which is the case that needs
  no user action to happen. Measured on the fixture: a row scanned with only
  `kernel-hardening` reported **38 passing CIS controls, the same 38** a row
  scanned with all eight reported. The local compliance tab never had this
  defect, because it goes through `flatten_persisted_scans`, which contributes
  an unassessed entry for every registered plugin missing from the results and
  for every result marked `scan_success: false`. The fleet path now makes the
  same call. The one-plugin row reports 10. **A fleet compliance column will
  read lower than it did wherever a plugin failed on a host**, and that drop is
  the correction: those controls were never assessed, and this project's rule
  is that an unassessed control is Manual Review and never a Pass. Asserted by
  a differential rather than a pinned number, so it cannot pass on two zeroes.

- **The scheduler page was editable before it had a config, and the config then
  landed on top of the edit.** The page loads its configuration after mount and
  populates the form when it arrives, so switching scheduled scanning on in the
  window between the two switched itself back off a moment later, silently and
  with no error. Save was live in the same window and was the more expensive
  half: firing it there would have written the form's empty defaults over the
  real configuration, reaching the file rather than the screen. Nothing on the
  page is editable now until the configuration arrives; a "Loading
  configuration..." line stands in its place, and Save is disabled until then.
  The header stays, so the route still identifies itself and the page is never
  blank. **The window is a race and it had never been reported as one**: it was
  found as a single openSUSE test failure in a six-distribution run where the
  other five passed, and the difference between them was which side of a
  150-350 ms coin flip they landed on. `T-SCHED-08` pins it deterministically,
  the Tauri mock having gained a per-command latency hook so a test can stand
  inside the window rather than hope to. The test asserts the controls are
  ABSENT first and the loading line second, because with that order reversed a
  removed gate fails on a missing line and never reaches the question the test
  exists to ask - measured, by removing it. Both directions were run: without
  the fix `T-SCHED-08` fails reporting the toggle present mid-load, with it the
  suite is 158 of 158 on all six distributions. A first attempt that refused to
  hydrate TWICE was built, measured and discarded, because the damage is done
  by the first and only hydration.
- **A notification channel could be switched on with nowhere to send, and
  nothing said so at either end.** `WebhookUiConfig` writes an endpoint list
  and never writes an entry with no URL, so a desktop form saved with the
  toggle on and the URL blank produced `enabled = true` beside an empty list.
  The desktop reported `Saved to <path>`; the daemon had nothing to warn about
  either, because its per-endpoint warning sits inside a loop over that empty
  list. The operator is left believing they are being alerted. The IPC boundary
  now refuses the save, for webhooks with no URL and for email with no
  recipient, naming the field to fill, and the existing failure path in the
  scheduler page shows the refusal rather than a success. The daemon warns once
  when webhooks are enabled and the list is empty, which is what a hand-edited
  file reaches. Whitespace is not a URL, and dropping the `trim` was confirmed
  to fail the test; disabling the email arm was too. **`smtp_host` is out of
  scope** and stated as such: the desktop has no field for it, so email with a
  recipient and a from-address still meets a daemon refusal one layer down that
  is logged and not shown.

- **`validate_naming.py` exempted `color` unconditionally, and carried a rule
  it never applied.** The British-English check skipped the word outright,
  justified as "From PDF/graphics libraries (printpdf crate)", which described
  1 of the 38 lines in the tree that carry it: 35 are CSS, 2 are a webhook
  payload field name, 1 is a crate path. So a Rust field of our own named
  `color` was exempted by a rule written for a PDF crate. The skip is now
  conditional on what the line actually is, and matches on the CSS **value**
  rather than on `color:` alone, because `color: String,` is a Rust field and
  matched the first attempt, leaving the narrowing worth nothing. Controls:
  the tree still warns nowhere, at 122 production warnings either way, and a
  probe declaring `pub color: String` now warns where it did not. One CSS
  declaration in `html.rs` wraps across two lines, so its value is not on the
  line the word is on; that has its own pattern rather than a reflowed string.
  Separately, a `field_prefixes` table naming six types was deleted: no method
  ever read it. The rule it describes is real and documented, the tree already
  follows it, and `docs/reference/naming-conventions.md` now says outright that
  it is convention rather than gate.

- **A misspelt framework key under `[compliance.not_applicable]` excluded
  nothing and said nothing.** `ReportGenerator` resolves every key through
  `ComplianceFramework::from_id` and drops the ones that do not resolve, so
  `[compliance.not_applicable.iso270001]` is inert: the operator gets back
  exactly the report they wrote the exclusion to change, with nothing in it
  naming the spelling. Inert is the safe direction, which is why the silence
  survived. `validate_config` now warns once per unresolvable key at load,
  listing the ten ids that are accepted. Warned rather than refused, because
  refusing would stop this version loading a file that names a framework a
  later version adds, and the failure being reported costs an unraised score
  rather than a weakened host. The check returns the offending keys sorted, so
  the test asserts a whole list rather than whichever key the map yielded
  first, and inverting its predicate was confirmed to fail that test.

- **Three of the ten compliance frameworks were rendered on no distribution.**
  `FRAMEWORKS` in `scripts/test/full-test-suite.sh` named seven, so SOC 2, NIST
  800-171 r3 and FedRAMP were reported by the cross-distro matrix in neither
  section 5 nor section 7 despite being in `ComplianceFramework::ALL` and in
  every framework picker. The array now names all ten, spelled as
  `ComplianceFramework::id()` spells them, which changes `pcidss` to the
  canonical `pci-dss`. This is the same defect `8ea544db` fixed in
  `Scenario::All`, one surface later, and the reason it survived that fix is
  that no instrument read the array: `validate_compliance_docs.py` checked two
  documentation tables and nothing else. It now holds `FRAMEWORKS` to the enum
  by **set equality**, so a framework added later cannot be left out of the
  matrix in silence and a renamed id cannot fall through to the alias table
  `from_id` keeps for legacy spellings. Both directions of the check were
  confirmed to go red before the work was accepted. **The six checks this adds
  passed on all six distributions**, containers recreated first, each log
  recording `Version: hardener 1.5.1 (5652bb45 2026-08-19)` and each container
  finishing with ten framework PDFs on disk between 27 and 35 KB. The declared
  run size moved with them: `157 declared, 155 passed, 0 failed, 8 skipped` on
  arch, debian, ubuntu, fedora, RHEL and openSUSE.

- **The declared size of a suite run was written down in three places and two
  of them had drifted.** `--self-test` pins the three figures the sections sum
  to, and the framework fix moves them to **157** booted, **151** unbooted and
  **115** without `--apply`. The table in `docs/contributing/testing.md` still
  said 149, 143 and 109: it had missed section 12A's two checks entirely and
  sat two low for four days, because the guard the section above it describes
  holds the *script* to its sections and has never had anything to say about a
  number in a document. The per-section table in
  `docs/reference/distribution-validation.md` had the same rot in a different
  shape, listing 12A at 7 rows rather than 9. `validate_test_counts.py` now
  reads the three `--self-test` pins and compares each to its row in the
  guide, and sums the per-section table against the booted pin rather than
  matching rows one at a time: the row that was wrong is exactly the kind a
  per-row check has to have been told about in advance to notice. Both checks
  were confirmed to go red on the stale figures.

- **Eight contrast defects shipped behind a gap both contrast checks shared: a
  translucent background.** An `rgba()` fill has no single colour until it
  composites over its ancestor, and a static parse cannot know which ancestor,
  so each instrument declined it from the opposite side.
  `validate_contrast.py` resolved it to `None` on the principle that silence
  beats a fabricated reading, and `gui-tests/tests/contrast.spec.js` skips any
  rule declaring a background so that one defect cannot fail two checks with
  two different numbers. **18 rules fell exactly between them, every severity
  badge among them**, and the worst read **1.77:1**. The static half now
  composites a translucent fill over every opaque `--bg-*` surface its theme
  declares and weighs the BEST of those ratios, which raises the pairs it
  checks from 182 to 322. Best rather than worst is the whole design: a
  failure then holds whatever the real ancestor turns out to be, so it stays a
  fact. The worst-case rule was measured as a control and reports **61**
  failures on pairings that may never co-occur, which is the
  manufactured-defect mode that got the earlier wide check muted; best-case
  reports **8**, and all 8 were real. The cost is stated rather than hidden: a
  pair that fails on the darker surfaces but clears on one is still not
  reported.

- **`.severity_medium` was the only severity badge whose text colour was a
  literal rather than a token, and that is precisely why Daywatch could not
  correct it.** Its four siblings resolve `--color-critical-bright`,
  `--color-warning-bright`, `--color-info` and `--text-secondary`; it
  hardcoded `#e3b341`, used nowhere else in the workspace. A light theme
  retunes the `-bright` tokens and had nothing to override here, so the badge
  rendered at 1.77:1 on its own amber tint. It now reads a new
  `--color-medium-bright`, defaulting to the literal it replaces so the six
  dark themes do not move at all, with Daywatch overriding it to `#7a5c00`.
  That value clears AA on **all four** of Daywatch's surfaces, worst 4.60:1 on
  `--bg-tertiary`, so it does not lean on the best-case reading the check
  grants an alpha background. A ceiling comes with it and is recorded rather
  than papered over: on Daywatch medium and high read alike, because every
  amber legible on a light tint sits within 1.29:1 of that theme's
  `--color-warning-bright`. The rank is carried by the badge's own word, since
  `severity_class` is always emitted beside `severity_label`.

- **`.partial-row-badge-failed` and `.status-error` used the plain
  `--color-critical` as text on a red tint, where the passing sibling
  `.severity_critical` already used `--color-critical-bright` on the same
  tint.** Six of the eight defects were that one inconsistency, measuring 4.07
  to 4.49:1 across five dark themes. Both now use the bright token and those
  six clear 5.54 to 6.11:1. One case is deferred rather than fixed:
  `.severity_low` on Daywatch at 3.32:1, because no `--color-info-bright`
  token exists in any theme, so clearing it means retuning `--color-info`
  theme-wide rather than reaching for a brighter sibling, and that is a design
  decision rather than tooling's to take.

- **Three deferrals outlived the defect they deferred, and nothing could have
  said so.** `validate_contrast.py` consults `DEFERRED` only once a pair has
  already failed, so an entry whose defect was fixed goes on sitting there
  reported by nothing at all. `.tab-badge`, `.error-page a` and
  `.plugin-row-help:hover` deferred Daywatch's `#0d9488` accent at 3.47:1 and
  3.74:1; `4284612d` darkened that accent to `#096961` on 2026-08-15 and they
  now measure 6.07:1 and 6.55:1. All three are removed, and the mechanism's
  comment now warns that a stale entry is invisible by construction. The
  browser half's own note claiming it "has never been run" is corrected too:
  #173 was its first container execution.

- **The `.compliance-excluded` pill is now weighed, and passes.** It was
  recorded in `what-is-not-proven.md` as measured by neither instrument, with
  an opaque token proposed as the way to make it checkable. Widening the
  instrument turned out to close it without touching a single theme colour:
  the pill measures 5.18:1 on the default theme through 12.12:1 on High
  Contrast, and `.severity_exception`, which shares `--pill-muted-bg`, reads
  identically.

- **The Dashboard scored compliance differently from the compliance report, and
  one row printed both.** `calculate_framework_score` in
  `components/security_score.rs` graded a control - `Pass` 100, `ManualReview`
  80, a failure 25 to 90 by worst live finding severity - while
  `ComplianceSummary::from_controls`, which the CLI `report`, every export
  format and the fleet columns use, is `passing / (total - not_applicable)`.
  The graded number was therefore always greater than or equal to the report's
  for the same scan, and could be far greater: a framework whose controls all
  fail on `Low` findings read 75 against the report's 0. Worse,
  `FrameworkScore` carried both, so the per-framework row rendered a graded
  percentage beside a binary fraction and a single line could read `91%` next
  to `30/44`, which is 68 per cent. The graded scorer and its
  `severity_to_weight` helper are deleted; the dashboard and its hero now read
  `summary_score_percentage`, so the percentage equals the fraction printed
  beside it by construction and no screen can read softer than the artefact an
  auditor keeps. **The tie was not broken on preference.** Three existing
  decisions already answered the question the graded scorer reopened, and all
  three agree that an unassessed control stays in the denominator with its
  count stated beside the score: `assessment_honesty.rs` pins that an
  unassessed framework must not read as compliant, the text report prints
  `Manual Review: N` immediately above the score, and `report_coverage_note`
  exists (#161) to say in the document that the checks which could not run are
  in the score's denominator. Grading contradicted all three silently.
  **The cost is answered by rendering rather than by arithmetic:**
  `ManualReview` means this build has no check for that control, which is a
  statement about coverage and not about the host, and it scores zero, so a
  coverage-derived framework reads low. The row now carries the unassessed
  count beside the score, as the compliance tab and the text report already
  did, so a low number reads "unassessed" rather than "failing"; pricing that
  uncertainty at 80 hid it. Two tests were watched failing first, at 90 against
  50 and 95 against 75 - the two figures the module header had predicted in
  prose without anything asserting them - and they are the first assertions
  anywhere on `ManualReview`'s contribution to a score. **Every compliance
  figure the desktop displays moves down**, so
  `docs/assets/screenshots/dashboard.png` was recaptured in the headless
  sandbox against the same scratch `XDG_CONFIG_HOME` the rest of the corpus
  uses. That image is the fix's only end-to-end evidence, since no Playwright
  case asserts this row: the hero moves from `81/100 Good` to `45/100 Needs
  attention` on the same scan, and SOC 2 moves from **63 per cent beside 0/5**
  to 0 per cent, which is the case the graded scorer was always going to get
  wrong - a passing-looking figure for a framework where nothing passed. ISO
  27001 moves from 80 against 4/93 to 4 with `86 unassessed` printed beside it,
  which is what the new count is for.

- **The Scheduler named eight hardening areas by their raw registry ids.** The
  checkbox group rendered the id itself as its label, so that screen read
  `mac-hardening` and `service-minimisation` where Hardening reads "MAC System"
  and "Service Minimisation" for the same eight areas. The ids were correct and
  are unchanged: they are the values, and the labels now come from
  `plugin_display_name`, the table Hardening already uses. Two tests hold the
  join between the two tables, one for a rename leaving a checkbox reading
  "Unknown area" and one for two ids collapsing onto a single name, which the
  first cannot see. Both were watched failing before being kept.

- **The Dashboard and Analysis subtitles read "Not scanned yet" over a scanned
  page**, in all seven themes and every one of the 222 theme screenshots. The
  fault was in the Playwright fixture rather than either page:
  `gui-tests/tauri-mock.js` claimed `status: 'completed'` while omitting
  `completed_at`, which is an `Option<String>` and so deserialised to `None`,
  and `last_scanned_label` correctly reported never-scanned. The fixture
  validator passes an absent `Option` deliberately, since calling it required
  would report a mock that works, so nothing contradicted it. **The populated
  branch of that label had never rendered in any test or any screenshot**, and
  it is the one element on each page whose job is to say how current the rest
  of it is. The fixture now carries a completion time for the two completed
  sessions and null for the failed one, and both subtitles are asserted
  (T-DASH-10, T-FIND-12). T-DASH-02 was tightened at the same time: it matched
  "Not scanned yet" through `.first()`, which silently chose between two
  unrelated elements saying the same thing, and now names the score hero.

- **A scheduled scan ignored its own plugin selection and recorded it anyway.**
  `ScanRunner` computed `plugins_to_scan` and passed it to `create_session` and
  to nothing else; `PluginManager::execute_scan` took no selection at all and
  ran the full `execution_order()`, narrowed only by the global config's enable
  flags. Selecting a subset therefore scanned every plugin while the history row
  claimed the subset, and every consumer of that row (trends, regressions, the
  fleet view) read it as the truth. The default is unaffected: with no selection
  the computed list is already every enabled plugin. `execute_scan` now takes
  the selection and one value drives both the row and the run, which is what the
  `scannable_plugins` doc comment had claimed since it was written. An empty
  selection still means every plugin, asserted beside the narrowing test,
  because inverting that would make a scan of nothing indistinguishable from a
  clean result. The same shape was fixed one layer down when this loop learned
  to honour `is_plugin_enabled`; the schedule's own list sat above it and was
  missed.

- **The Scheduler screen wrote plugin ids no plugin answers to.** Its checkbox
  group hardcoded `kernel`, `ssh`, `firewall` and so on, while the plugins
  declare `kernel-hardening`, `ssh-hardening`, `firewall-hardening`. Nothing
  rejected them because `HardenerConfig::is_plugin_enabled` returns true for an
  unknown id, so a schedule saved from that screen recorded plugins that do not
  exist. Corrected to the declared ids, which also collapses the third of three
  naming schemes the same eight plugins carried across three screens. Because
  this had masked the defect above, `scannable_plugins` now **refuses** an id no
  plugin declares rather than dropping it: a stale config naming `kernel` would
  otherwise have started selecting nothing and scanning nothing, silently, the
  moment the selection began to be honoured.

- **Daywatch's warning and accent colours failed WCAG AA as text on all four of
  its surfaces, and nothing had ever been able to see it.** The first run of the
  contrast sweep after its flattener was fixed reported four failing pairings,
  all in this one theme: `#d97706` at 2.73:1 and 2.95:1 as the score and
  compliance figures, `#0d9488` at 3.21:1 and 3.47:1 as `.activity-link` and
  `.timeline-latest-pill`. Against this theme's darkest surface, `--bg-tertiary
  #e8e3db`, which is the worst case rather than the page background, they read
  2.49:1 and 2.93:1 against a 4.5 bar. **This is the third instalment of a sweep
  whose first two are described in the comments beside them**: `--color-good`
  and `--color-critical` were corrected for exactly this, and these two were
  left out of both. `--color-warning` becomes `#8e4e04` (5.07:1) and
  `--color-accent` becomes `#096961` (5.13:1), each holding its own hue and
  saturation with only lightness lowered, so the palette keeps its amber and
  teal rather than adopting stock shades. Both land level with the pairs above
  rather than clearing the bar by as much as possible, which is the standard
  this theme already set so that no state shouts over another. **The two
  emphasis partners were also inverted**, `#f59e0b` and `#14b8a6` being lighter
  than their bases: on a light ground that makes the emphasis state the weaker
  one, and they now darken to `#794203` and `#085a53`. The same change clears a
  second class of failure the sweep cannot see, because both tokens are also
  backgrounds under white text, in 2 and 7 rules, where they read 3.19:1 and
  3.74:1 and now read 6.48:1 and 6.55:1. `--color-accent-bg` and `--color-focus`
  keep the original triplet deliberately: they are tints and rings rather than
  text, and darkening a 12 per cent wash would only reduce the contrast of what
  sits on it.

- **The computed-cascade contrast sweep measured nothing, on every
  distribution, from the day it was written.** `gui-tests/tests/contrast.spec.js`
  flattens a stylesheet's rules with `if (rule.cssRules) recurse; else if
  (rule.style) push`. Since CSS nesting, a plain `CSSStyleRule` carries a
  `cssRules` collection of its own: empty, but an object, and therefore truthy.
  Every style rule took the recursion branch into nothing and none was ever
  pushed, so the sweep collected **0 pairings** and its own vacuity guard
  failed all seven theme cases with "too few to be a real page". Measured in
  Chromium against a page with two plain rules and one inside `@media`: the old
  order collected 0, the corrected order collects all of them, and the check now
  runs against the shipped function rather than a transcription of it. The fix
  is to do both, in order, rather than one or the other: a grouping rule has no
  `.style` and contributes only its children, while a nested rule contributes
  itself and its children. **The suite was 145 of 152 on all six
  distributions**, and the seven failures were this one test, so nothing about
  the colours themselves was in question: `validate_contrast.py` weighs the
  rules that declare both colours and passed throughout, and the two checks are
  deliberately disjoint. What was dark is the half that reads the computed
  cascade in a browser. The spec was added on 2026-08-13 and the last green GUI
  reading predates it, so this was its first execution in a container (#173).

- **`update_all_docs.py`'s `Last Updated` dates never converged, because its
  own writes reset them.** The date came from `git log -1 -- <file>`, the last
  commit that touched the file for any reason, and a date bump is such a
  commit. So `--apply` wrote `docs/guide/installation.md` its honest
  `2026-08-10`, and by writing it made that file's last commit `2026-08-14`;
  the next run demanded `2026-08-14` for a document whose content had not
  changed since the 10th. Six documents were in that state, and applying a
  second pass would have written six false dates into a field whose entire
  purpose is to be true, which the `doc_date < git_date` guard then makes
  permanent. The date now comes from the last commit whose diff for that file
  touches something other than the `Last Updated` line, which converges by
  construction: a commit that only stamps a date can never become the source of
  a later stamp. `git show` rather than a diff against `<sha>^`, so a root
  commit answers instead of failing on a parent it does not have. Proved by
  `--selftest`, which builds a throwaway repository and drives real commits
  rather than mocking `git log`, on the grounds that the defect was in what the
  command was asked and not in how its output was parsed: a mock would have
  reproduced the parsing faithfully and the bug not at all. Six cases, and the
  two that matter were watched failing against the old derivation first. This
  also mattered beyond tidiness, because release gate G7's mechanical clause is
  read off this tool printing "All documentation is up to date", and that line
  was reachable only by writing dates that were wrong (#172).

- **`audit-hardening` reported `Some changes failed` and discarded the reasons
  its own changes had recorded.** `ApplyResult::failure_reason` prefers
  `apply_error` and derives from the change list only where that field is
  `None`, so a plugin filling it with a constant shadows detail it already
  holds. audit records specific errors in six places in the same file,
  `systemctl enable failed` and `systemctl start failed` among them, and over
  `batch` not one of them reached the operator: the CLI walk's ssh tier printed
  `x audit-hardening: Some changes failed` beside two plugins naming exact
  causes. `pam` and `ssh` read exactly for the opposite reason, leaving
  `apply_error: None` so the derivation runs. This is the gap the fleet detail
  envelope was built to close, reappearing one level in, and it was invisible
  locally because the CLI lists every failed change with its own error
  underneath. audit now composes its error through
  `Change::join_failure_reasons`, extracted from `failure_reason` and shared
  rather than inlined so the two cannot disagree about one change list. The old
  wording survives as a floor: a failure path recording no reason of its own
  still yields it rather than the renderer's "no reason given" placeholder,
  which is the check that kept this from being a one-line deletion (#171).

- **`README.md`'s test count read 1991 against a tree running 2049, and no
  validator could have said so.** `validate_test_counts.py` holds other
  documents to the evidence ledger through `CROSS_DOCUMENT_SITES`, and the
  README's Tests section was never registered there, so its figure went stale
  before the fleet detail envelope and survived it. Three sites are registered
  now: the sample output's pass count, its skip count, and the prose one line
  below restating the skip count, which is the shape this validator exists for.
  Registering them exposed an ordering defect one level in. The cross-document
  loop ran before the loop that reads the figures no static read can produce,
  and a site naming a label the run has not learned yet was skipped in silence,
  so a README figure held to `nextest passes` could never have been compared at
  all. Confirmed by mutation: with the two blocks in their old order the run
  reports every check green with 1991 still in the README. Three things changed
  rather than one, because the number was the symptom. The pinned figures are
  read first; a registered site the loop skips is now an error naming both
  causes rather than a silent pass; and the summary counts the sites it
  compared rather than the sites registered, since the mutant printed 5 while
  comparing 4. Registered is not compared, the same shape as `coverage.sh`
  counting recipes registered rather than recipes a runner can reach.

- **`batch apply` on a fleet said how many plugins failed and never which ones
  or why.** The JSON envelope's `ApplyStatus::Applied` carried only `ok` and
  `failed` counts, and the text renderer printed `5 ok, 3 failed` with nothing
  underneath. On the CLI walk's ssh fixture three plugins failed applying to
  the same host, and only one of them said anywhere why: pam logged its reason
  at INFO (`pam_pwquality.so is not loaded`, so nothing on the host reads the
  file it would write), which is benign and expected, while the other two were
  silent in both the envelope and the log. An operator hardening a fleet had no
  way to tell that apart from a host left half-hardened, and a fleet is
  precisely where they cannot go and look at the machine directly.

  `ApplyStatus::Applied` now carries `plugins: Vec<PluginOutcome>`, one row per
  plugin that returned a result, naming it, whether it succeeded, how many
  changes applied and failed, and its reason where it did not succeed. The
  reason prefers the plugin's own `apply_error` and falls back to what its
  failed changes recorded about themselves, because `pam` and `ssh` set
  `apply_success` from a computed boolean with `apply_error: None` beside it
  while each failed change underneath carried a usable `change_error`. That
  fallback lives in `ApplyResult::failure_reason` rather than in the eight
  plugins, so the next plugin to compute its success does not start out
  silent. It was found by reading the first fleet capture that carried the
  rows, which named three failures and gave reasons for one. A
  plugin whose `apply()` errors outright never produces a result, so it has
  no row; a host where every selected plugin fails that way now reports
  `Failed` rather than `Applied { ok: 0, failed: 0, plugins: [] }`, which
  used to read as a clean fleet apply that had in fact applied nothing at
  all. The `ok` count is now summed through those rows rather than tracked
  alongside them, so the headline and the list cannot disagree. The text
  renderer names every failing plugin and its reason, four-space indented
  under the summary line; a clean fleet's output is unchanged, because there
  is nothing to list and the successes stay a single count exactly as
  before. `batch report`'s per-host posture gained
  the matching detail: `FrameworkPosture` now carries a `controls` row per
  control, the same shape the local `report` command already returned, so a
  fleet-wide compliance JSON names every control id and verdict instead of a
  framework tally alone; its text output is unchanged too.

  A prerequisite surfaced on the way and was a real gap of its own:
  firewall-hardening's ruleset-refusal branch set `apply_error: None` beside
  `apply_success: false`, the only one of eight failing-apply sites in the
  plugins crate that failed without saying why. It now returns its refusal
  reason on both the change and the result, so the new per-plugin row has
  something to report for that plugin rather than an empty one.

- **`systemd status` put its answer on a different stream in each renderer.**
  Text mode wrote `Checking system service status` to stdout and forwarded
  systemctl's stderr to its own, and systemctl reports absent units there:
  `hardener systemd status | ...` yielded a 31-byte progress line and no
  answer, while the same query under `--format json` yielded the substance,
  because the JSON envelope carries both streams as fields. Both exit 0, so
  nothing said the answer had gone missing. Text mode now writes everything
  systemctl said to stdout, in the order systemctl produced it, which is where
  a status command's answer belongs in either renderer. The exit code is
  unchanged: 0 for a query that succeeded, with systemctl's own code carried in
  the JSON body, which stays the only way to tell an absent unit from a healthy
  one without parsing prose.

  The join is a named function rather than two `print!` calls so the decision
  has a test that does not have to boot a container to observe a stream; the
  absent-unit case is asserted alongside the ordinary one, so swapping the
  streams would fail as loudly as dropping one. Found by the first booted CLI
  walk, and found the way the text/JSON pairing is meant to work: two adjacent
  captures of one verb, differing in where the content sat rather than in
  whether there was any.

- **Every SSH rollback on openSUSE reported a failure it had not had.** The
  pre-apply checkpoint captured the resolved main config, which on openSUSE is
  the vendor copy at `/usr/etc/ssh/sshd_config`. `DEFAULT_ROLLBACK_PREFIXES`
  covers `/etc` alone, by design, so the rollback refused that path and exited
  1 with `Rollback completed with errors: some files were not restored` having
  restored everything that was ever changed. The apply never writes the vendor
  file: `edit_target` sends every managed directive to the drop-in where the
  vendor copy is in force, because creating `/etc/ssh/sshd_config` would make
  sshd stop reading the vendor config and discard its Include lines. So the
  capture recorded a restore obligation nothing could ever meet, and an
  operator was told a rollback had failed when it had not.

  The checkpoint now captures the main config only where it is the
  administrator's, which is the rule the legacy backup eleven lines below
  already followed and for the same stated reason. The five distributions that
  keep sshd_config under `/etc` are unaffected, and their capture is unchanged.

  Found by the first booted six-distribution CLI walk, as the single exit-code
  disagreement across 119 slugs. That section of the diff pointer leads the file
  because content differences named 51 of 73 slugs and were useless; this is the
  first defect it has caught.

- **The CLI walk's index pointed away from its own best rows.** Its `Bytes`
  column counted stdout alone, so a command whose entire output was a message
  on stderr read as `0` and looked like one that had produced nothing. On the
  first host walk the two such rows were the most worthwhile in the capture: a
  PAM warning naming the file it was denied permission to read, and the `--ssh`
  refusal explaining that the flag changed nothing but the exit status. Split
  into `Out` and `Err`.

  Three further gaps closed with it. The invocation is now in the index, since
  every navigation decision needed it and the binary path, identical on every
  row, belongs in the header where the version already sits. A `stderr.txt`
  with ANSI escapes stripped is written beside the raw file, which stays,
  because what the tool emitted is the evidence. And the index ends with **Not
  exercised by this walk**, naming every registered recipe the run never
  attempted and its tier: the host walk attempts 17 of 44 and passed over the
  other 27 without so much as a skip row, so the table read as the whole
  command surface.

  Ten self-test cases cover the four, each asserted in both directions, and two
  mutations confirm they fail: the section's list emptied and the stderr count
  forced to zero each turn one red. The first of those mutations restores a real
  bug this work introduced and caught, worth recording because of how it
  presented. A `printf` format opening with a dash is read as an option, so the
  section printed its heading and an accurate "27 of 44" and then nothing at
  all, and the error went to a stderr the run had redirected away.

- **The CLI walk's coverage report counted recipes registered, not recipes
  anything could run.** It ended "All discovered commands are covered" while
  `daemon start`, `systemd install`, `systemd status` and `systemd uninstall`
  had never been executed by any walk. Their recipes exist and declare the
  `booted` tier; no runner gives it, because `cli-walk-container.sh` launches
  every container with `--pipe` and passed its tier list as a hardcoded
  literal, and `cli-walk-host.sh` refuses every tier but `unprivileged`. Each
  walk skipped the five affected recipes by name, honestly, and the coverage
  report contradicted them without either side noticing.

  What a runner can give is now stated once, in `recipes.sh`, and the runners
  read those definitions instead of carrying their own copy, which is what let
  the two drift. A command reachable by no runner is reported under REGISTERED
  BUT UNREACHABLE with its tier and a declared reason, and the summary now
  reads "24 of 28 discovered commands are covered by a tier a runner can give"
  rather than claiming all of them. The tier declaration is checked in both
  directions: an unreachable tier nobody declared fails the report, and a tier
  declared unreachable that a runner can in fact reach fails it too, so the
  declaration cannot become cover for a tier that started working. Both
  directions were confirmed by mutation, as was the pre-existing uncovered-
  command path, which still fires.

  Same shape as the defect above it and as the seven before that: something
  confirmed to exist without being confirmed to work, and the silence read as
  success. Found while verifying a `--tier booted` invocation before publishing
  it in a handoff, where it would have exited 2 on an unknown option.

- **A lifecycle check reported an apply with no way back as one that had
  nothing to do.** Section 23 of the full test suite reads the checkpoint each
  plugin's apply recorded, and where the document held none it skipped the
  three rows below it saying "it took no checkpoint, so it had nothing to do".
  That is the ssh plugin's usual reason on a host sections 13 to 15 have
  already hardened, and it was never the thing measured: an apply that changed
  the host and recorded no checkpoint reaches the identical branch, and nothing
  it did there could be rolled back at all. The row now reads the apply's own
  change list through `apply_real_change_count`, which counts every
  `change_type` except `Skipped` and `Checkpoint`, and either passes on a
  confirmed no-op or fails naming the number of real changes applied with no
  rollback point. Counted by exclusion rather than by listing the six real
  variants, so a `ChangeType` added later counts as real and the check can only
  ever become stricter, never quietly weaker. Four self-test cases cover it,
  and the helper mutated to answer zero turns two of them red, so the failing
  branch is observed rather than assumed. Measured on all six distributions
  booted under `--apply`, every one identical: ssh reports no real change
  there, and the run reads 149 declared, 147 passed, 0 failed, 8 skipped
  against the 146 and 9 of the reading before it. No check was added or removed
  to move those numbers; one that was recorded and then skipped now carries a
  verdict.

- **A rollback left behind the compiled audit rule set its own reload had
  recreated.** `/etc/audit/audit.rules` and `/etc/audit/audit.rules.prev` are
  captured by the checkpoint and restored correctly, and the rollback then runs
  `augenrules` so the running kernel agrees with the restored files. But
  `augenrules` writes a compiled rule set whenever it runs, so on a host whose
  audit package ships none it put back the very file the restore had just
  removed. Five distributions ship one and showed nothing wrong; Arch ships
  none, and a rollback there ended with an `/etc/audit/audit.rules` the host
  never had. The rules in it carry no hardening, so this was a file left
  behind rather than a posture left applied, but a rollback is meant to end
  with the host as it was. The reload now removes whichever compiled paths it
  brought into existence that the restore had not left, and an unreadable
  answer counts as present, because deleting a distribution's own compiled rule
  set on the strength of a stat that failed would be the far worse mistake.
  Found by the cross-distribution suite against rebuilt containers.

- **The SSH restart fallback asked for Debian's service name everywhere.**
  `restart_ssh_service` tries `systemctl restart sshd` first, which is correct
  on every distribution because Debian ships `sshd.service` as an alias, and
  falls back to the `service` command when that fails. The fallback asked for
  `service ssh restart`: Debian's init script name, and not the one the Red Hat
  family or openSUSE use. Reachable only on a host with no working systemd,
  since a booted one never needs the fallback, so the effect was confined to
  non-systemd Rocky, Fedora and SUSE hosts, which were told to restart a
  service that does not exist there and got a message naming that absence
  rather than the real problem. It now tries `sshd` and then `ssh`, and when
  neither works the error names both attempts rather than only the last, which
  would have sent an operator after the wrong init script. Found by reading the
  one row the cross-distribution walk's exit-code pointer flagged; the
  containers show the shape of it but cannot prove it, because they fail on not
  having booted rather than on the unit name.

- **`apply` counted SSH directives it never wrote.** When `sshd -t` rejects the
  candidate configuration the plugin aborts before touching the live file,
  which is the behaviour that makes a lockout impossible and is not in
  question. But the directive edits were moved into the committed list one line
  above that gate, so every one of them was reported as applied anyway: on the
  debian and ubuntu fixtures, which have no `/run/sshd` and so fail the gate for
  real, `apply` announced "11 of 12 change(s) applied" having written no bytes,
  and the scan immediately after still raised all ten SSH findings. They are
  now marked `Skipped`, which keeps them out of both the applied and the failed
  counts because neither is what happened, while leaving them listed so the
  operator can still read what would have changed. The backup file is still
  counted, because it genuinely was written. Found by the cross-distribution CLI
  walk: every per-plugin test passed throughout, since each individual rollback
  and apply was correct in isolation, and the overcount was visible only by
  comparing what `apply` claimed against what the next scan saw.

- **The note explaining why root-owned checkpoints are missing from the History
  list was announced to nobody.** It renders after `get_checkpoints` resolves
  rather than with the tab, and it sat in no live region, so a screen-reader
  user was left with a list that silently omits every root-owned checkpoint and
  no statement that it does. It is now wrapped in an always-present
  `role="status" aria-live="polite"` region, which is the pattern the
  notification and scheduler sections already use and for the reason already
  written down at both: a region that mounts together with its content is not
  reliably read. `status` rather than `alert`, because an unprivileged desktop
  being unable to read a root-owned database is the normal state on a correctly
  configured host, and this is the same reason the note is not a red banner.
  The Playwright case asserts the region as an ancestor of the note rather than
  on the note itself, since moving the attributes onto the note would satisfy a
  simpler assertion while reintroducing exactly the bug.

- **`/etc/security/faillock.conf` and `/etc/security/pwhistory.conf` were read
  twice by every PAM scan and every PAM dry run** (#170). Both `scan` and
  `validate` walk the layer-drift table and then walk the directive table, and
  the hand-over that stops the second walk re-reading a file named only two of
  the four files the drift table covers, so the other two were read once by
  each. `read_conf_classified` warns on failure, so on a host where either file
  is mode 0600 every run printed the identical "Failed to read ... permission
  denied" line twice, reading as two separate problems, and a second privileged
  read went with it. `read_effective_threshold` now takes the same `already_read`
  hand-over the drift walk takes, with the same read-if-absent fallback rather
  than a new cache, and both verbs hoist all four files. `apply` never called
  the drift walk and already read each once; it passes an empty hand-over and is
  unchanged. Measured on the mock executor's read log before and after: scan and
  validate went from 2 to 1 for each of the two files, apply stayed at 1. Both
  paths are covered by their own read-count test, and the two paths are named by
  one constant each so a path spelled differently in the two places cannot
  silently revert this.

- **A PAM `finding_impact` said "that file" and named no file** (#169). The
  finding raised when a directive's module is absent from the PAM stack carried
  the path only in `finding_description`, a sibling field, so a JSON consumer
  rendering `finding_impact` on its own got a sentence pointing at nothing. Both
  it and the neighbouring unenforceable-`PASS_MIN_DAYS` finding, which said
  "whatever the file says", now name their file. Guarded by a rule over the
  whole directive table rather than by two string assertions: any `finding_impact`
  referring to "the file" or "that file" must also carry a path, so a third
  finding phrased the same way fails rather than shipping.

- **Daywatch's two success colours were dark-theme values on a light ground,
  and both failed WCAG AA everywhere they were read.** `--color-good`
  `#059669` measured 3.49:1 on the page background and 2.95:1 on the theme's
  darkest surface; `--color-good-bright` `#10b981` measured 2.35:1 and 1.99:1,
  the lowest readings anywhere in the theme, across 22 and 9 use sites of
  which nearly all set `color`. They are now `#036b52` and `#065f46`, holding
  6.03:1/5.09:1 and 7.12:1/6.02:1. The base was picked to sit level with
  `--color-critical` rather than to clear the bar by the widest margin, so a
  verified and an unverified checkpoint carry equal weight. This is the same
  correction `--color-critical` and `--color-critical-bright` already received
  for this theme, including the inversion the stylesheet documents there: on a
  light ground emphasis goes darker, so "bright" is the darker of the pair.
  The green pair was simply left out of that sweep. **Found by arithmetic, not
  by review** - `validate_contrast.py` cannot see either, by its documented
  scope: it weighs only rules declaring a colour and a background in the same
  block, and these are colour-only rules inheriting their surface from an
  ancestor. Six themes and 222 screenshots did not surface it either.
- **Every checkpoint's signature was verified on every Hardening History load
  and the answer thrown away** (#157). `get_checkpoints` has called
  `verify_checkpoint` on each row since `8d2abc1d`, the commit closing
  SAM-032, whose stated remedy was to show verification status in the
  checkpoint list. The frontend's hand-written copy of `CheckpointInfo` had no
  field to receive it, so the result was discarded before it reached the view
  and an operator could not learn a checkpoint failed verification until a
  rollback refused. `git log -S checkpoint_verified` over the frontend file is
  empty: the field was never mirrored, so this was an unfinished fix rather
  than a decision to hide it. **Not a security hole at any point.**
  `CheckpointManager::rollback` verifies the signature itself on a path that
  never calls `verify_checkpoint`, so a tampered checkpoint could not be
  restored either way; what was lost was the operator's ability to see it
  coming. Every checkpoint row now states `Verified` or `Unverified`, both
  spelled as words rather than colour alone, and both shown rather than only
  the failure: silence would leave "checked and it passed" and "never checked"
  reading identically, which is the ambiguity #156 was about.
- **The five checkpoint and scan-session types were defined twice, by hand**,
  which is what let #156 and #157 both happen. `CheckpointInfo`,
  `CheckpointList`, `CheckpointDetail`, `CheckpointFileInfo` and
  `ScanSessionInfo` were written out in `src-tauri/src/commands.rs` and again
  in `crates/hardener-ui/src/types.rs`, the only hand-written types in a file
  that otherwise re-exports everything. They now live once in
  `crates/hardener-types/src/checkpoint.rs`, so a field the backend adds is a
  frontend compile error rather than a silent loss, and so
  `validate_gui_mock_fixtures.py`, which resolves structs only under
  `crates/hardener-types/src`, can reach them: it gained five probes over
  `get_checkpoints`, `get_scan_history` and `get_checkpoint_detail`, 17 to 22,
  and was confirmed to fail with the field removed rather than pass
  vacuously. `impl From<ScanSession> for ScanSessionInfo` became the free
  function `session_to_info`, because both types are now foreign to
  `src-tauri` and the coherence rules reject the trait impl.
- **Hardening History showed an incomplete checkpoint list as though it were
  complete** (#156). The desktop merges its own checkpoint database with the
  root-owned system one, and an unprivileged process cannot read the second,
  so every checkpoint taken by a privileged operation was missing with nothing
  said about it. Measured on a real host: the list showed six checkpoints while
  the system database held five more, including one created through the GUI
  ninety seconds earlier with the operator answering the polkit prompt, and one
  taken automatically before a rollback. Since `create_checkpoint` signals
  success only by clearing its input, a successful privileged checkpoint and a
  failed one produced the same screen. `get_checkpoints` already computed
  whether the system database could be read, and reported it with a
  `tracing::warn!` that reaches a log file rather than the person reading the
  list. The command now returns that fact, and the list says which source is
  missing and which command shows it. No test caught this because the
  Playwright mock returns one merged fixture and cannot hold an unreadable
  root-owned database, so the seam does not exist there.

- **Scan History said "1 findings across 8 checks".** The meta line under each
  timeline entry interpolated both counts without pluralising either, so every
  single-finding scan read as a grammatical error on a page the operator returns
  to often. Eleven other sites in `hardener-ui` already pluralise with an inline
  `if n == 1` test; this one did not. Both counts now use it, so a one-plugin
  scan is correct too. Found by walking the running desktop against the real
  scan-history database, where single-finding sessions are common; the Playwright
  mock returns a fixture with eight findings, so no test could ever have rendered
  the singular.

- **The confirm box drew an empty accent frame when there was nothing to
  apply.** In the hardening review step the reassurance line about checkpoints
  and passwords was shown only when the preview held changes, but the box that
  contains it was shown unconditionally. A selection that was already compliant
  therefore produced a highlighted panel drawing the eye to blank space beside
  two buttons, one of them disabled. The box now falls back to naming the
  situation, "Nothing to apply. Everything in this selection is already
  compliant.", so the accent always has something to say.

- **A remote executor called a device a file, and the local one did not.**
  `SshExecutor` parses `stat -c '%F ...'` output, and its `is_file` test
  accepted any `%F` string containing the word `file`. Every string for a
  regular file, `regular file` and `regular empty file`, contains it, but so do
  `character special file` and `block special file`. `LocalExecutor` answers the
  same question from `std::fs::Metadata::is_file`, which is false for a device,
  so the two executors disagreed about the same path, and checkpoint capture
  gates on exactly this field. The test is now `contains("regular")` alone,
  which is the only word the regular-file strings share and no special-file
  string carries. Found by mutation testing: replacing the condition's `||` with
  `&&` produced code that no test could distinguish from the shipped form, and
  the mutant was the more correct of the two.

- **A remote host in any language but English had every path misread** (#155).
  The same `stat -c '%F'` output is a **translated** string, and
  `parse_stat_fields` matches `regular` and `directory` literally, so on a host
  running under another locale both tests failed: `LC_ALL=sv_SE.utf8 stat -c
  '%F' /etc/passwd` prints `normal fil` and the same command on `/etc` prints
  `katalog`. A regular file reported `is_file: false`, and since
  `hardener-state` gates checkpoint capture on that field, a remote capture
  recorded nothing for a file it had looked at and found; a directory reported
  `is_dir: false` and took `S_IFREG` as its type bit. `mode` stayed non-zero
  throughout, so the sentinel that makes rollback delete a path it recorded as
  absent was never reached: this was a capture gap rather than a destructive
  one. `metadata_probe_command` now pins **`LC_ALL=C` on the `stat`
  invocation**, matching what `scripts/test/differential-suite.sh` already does
  for `chage` and `passwd`. It is the only remote probe that parses translated
  prose; the others read paths, numbers, exit codes, or literals the command
  itself chose. `LocalExecutor` was never affected, since `std::fs::Metadata`
  carries no locale. The test runs the real probe through a real shell under an
  inherited hostile locale and searches the installed locales for one that
  actually changes `stat`'s answer, so a machine that cannot ask the question
  says so instead of passing quietly.

- **A no-op apply prunes too, in `audit-hardening` and `pam-hardening`**
  (#154). The first half of this fix put the prune beside the copy, where it
  runs only when a file is actually rewritten. Running the binary on the
  development host on 2026-08-11 showed what that misses: the apply reported
  "Audit rules file already matches desired content; skipped backup, rewrite
  and reload" and left all **17** backups exactly where they were. A host that
  stays compliant never prunes, and the pile it already has never shrinks.
  **The harm is not the disk, and it kept happening.** Both plugins create
  their checkpoint above that guard, and each captures the directory the
  backups sit in, so every no-op apply went on copying 17 dead files into a
  fresh checkpoint for a rollback to restore. Each now prunes **once per apply,
  above the checkpoint capture**, as well as beside the copy: the first keeps a
  compliant host from carrying its pile for ever and keeps the copies out of
  the checkpoint, the second keeps the count exact after a rewrite. **A
  consequence worth stating:** because the prune now runs above the capture, a
  rollback no longer restores what it removed, which is the point of a
  retention limit and the opposite of what the earlier placement documented.
  **`ssh-hardening` prunes on every apply as well**, decided after the same
  measurement was made of it: `/etc/ssh` held 17 copies while `apply --dry-run`
  reported "0 change(s) to apply", so on a host that stays compliant the
  copy-side prune was never going to reach them. It differs from the other two
  only in what sits above it, because a no-op ssh apply creates no checkpoint at
  all; that changes nothing about what may be removed, since all three prune
  before any capture and older checkpoints still hold the copies. The no-op
  contract is unchanged and still asserted: a compliant apply copies nothing,
  rewrites nothing and restarts nothing.

- **`ssh-hardening` and `pam-hardening` prune their own backups too** (#154).
  The issue was found in `audit-hardening` and asked whether any other plugin
  wrote timestamped backups the same way. Two do, and counted on the
  development host on 2026-08-11 they had accumulated at the same rate: **17 in
  `/etc/ssh`, 16 across `/etc/security` and `/etc/pam.d`, 17 in
  `/etc/audit/rules.d`**. Each plugin's checkpoint captures the directory its
  copies sit in, so the bloat and the long rollback file list are the same in
  all three. One helper now serves them, `prune_timestamped_backups`, taking the
  prefix the writing site itself builds so the two cannot drift apart; the
  retention is per file rather than per directory, so the three configuration
  files under `/etc/security` each keep their own newest three. **The two
  plugins differ from `audit-hardening` in when they write at all**: both copy
  only a file they are about to rewrite, so a compliant host adds nothing and
  has nothing to prune. `/etc/ssh` also holds two naming shapes side by side,
  unix seconds from an older version and `%Y%m%d_%H%M%S` from this one, and a
  text sort orders them correctly until 2033; both are removed as surplus.

- **`audit-hardening` no longer leaves a backup of its rules file behind on
  every apply for ever** (#154). Each apply copies
  `/etc/audit/rules.d/hardening.rules` to a timestamped name before overwriting
  it, and nothing removed one; seventeen had accumulated on the development
  host, fourteen from a single afternoon. The cost is not the disk: the
  checkpoint captures the whole rules directory, so every copy was written into
  every later checkpoint and restored by every rollback, and a rollback of one
  apply reported 24 files of which 17 were dead backups. **The newest three
  survive, counting the copy the running apply just took**, which leaves the
  last apply and the two before it; the checkpoint, not the copies, is the
  recovery path. The prune sits beside the copy in `write_audit_rules_file` so
  the two cannot drift, matches on the full `<rules file>.backup.` prefix so the
  rules file and the `*.rules` a distribution ships are never candidates, and
  sorts the names as text, which is chronological because the timestamp leads
  and is fixed width. **A prune that fails does not fail the apply**: the rules
  are written either way and the operator keeps every copy they had. Nothing
  stale was ever loaded into the kernel, because `augenrules` compiles `*.rules`
  and these names end in the timestamp.

- **Rollback divergence reporting no longer claims that nothing names a kernel
  parameter that `/etc/sysctl.conf` names** (#140). The row stays a divergence,
  because the applier that runs at boot does not read that file and the value is
  lost at the next reboot, but the sentence now says that rather than the two
  things that were untrue. Where no boot applier can be identified the row is
  reported as unverifiable instead. The file is read by a second reader
  belonging to the rollback probe alone, `legacy_sysctl_conf`, rather than by
  widening `SYSCTL_DROPIN_DIRS`: the scan path wants the files `systemd-sysctl`
  merges at boot, which is a different question, so `boot_persistence` never
  sees `/etc/sysctl.conf` and cannot start reporting it as an override. Measured
  on 2026-08-08: `systemd-sysctl` names four `sysctl.d` directories and not
  `/etc/sysctl.conf`, while the procps `sysctl` binary names those four plus the
  file and reads it **last**, so it can override any of them. Of arch, Debian 13
  trixie, Fedora, RHEL and openSUSE, **only Fedora ships `/etc/sysctl.conf`, as
  a real file, and none ships an `/etc/sysctl.d/99-sysctl.conf` symlink.**
  Fedora's copy assigns nothing, being a comment block that points the reader at
  `/etc/sysctl.d/`, so **no tested distribution ships a value in that file** and
  a parameter named there is one an operator wrote by hand. That
  retires two claims in #140, which had it that Debian derivatives ship the file
  and that Arch ships the symlink, and the symlink justification that used to
  stand on `SYSCTL_DROPIN_DIRS`. **One behaviour change is stated rather than
  hidden:** an unprivileged run against a drop-in it cannot read now reports the
  disagreeing parameters that file could have decided as unverifiable rather
  than diverged. That is the same fail-closed shape the silence arm already had,
  and a probe that cannot read the files is not entitled to accuse the host. It
  landed as a whole-host flag and was narrowed to the parameters an unread name
  could actually reach before release, under #145 below. `scripts/test/verify-rollback.sh` gained a ninth
  arm, TEST 9, which names a managed parameter in `/etc/sysctl.conf` with no
  drop-in surviving and requires the row to come back `Diverged` carrying the
  true sentence; it calls the counting helper three times, which moves that
  suite from 23 checks to **26**. Read green against the arch container on
  2026-08-08: **26 of 26, none failed and none skipped**, with TEST 9 reporting
  `net.ipv4.conf.all.log_martians` as `Diverged` off a real system.

- **A parameter `/etc/sysctl.conf` names at a value the kernel is not running is
  reported as the reload having failed, not as the file's own value.** The row
  above was emitted whenever that file named the parameter at all, and it then
  asserted the running value came from it. Where the two differ that was false,
  and it buried the plainer present-tense fact: the reload ran and the host is
  not running what its only naming file says. Nothing exotic reaches this state,
  because a rollback deliberately tolerates a non-zero exit from its own
  `sysctl --system` (a read-only parameter under a container runtime produces
  one on an otherwise unremarkable host), so every key that reload failed to
  write lands here holding what the apply left. Two further wording corrections
  ship with it: no row reporting a disagreement now claims what the boot applier
  does with `/etc/sysctl.conf`, because a host can reach the same file through an
  `/etc/sysctl.d/99-sysctl.conf` symlink and the boot applier then does apply its
  content under the drop-in's name, so those rows predict the next boot from the
  file that decides among the ones the boot sequence applies. The row reported
  where no drop-in names the parameter still makes the stronger claim, and may:
  a linked file lands the parameter in the drop-in reader's own results, so it
  cannot reach that row at all. There is also the claim that
  the legacy file's value is the deciding one is now qualified to the reload,
  because `/etc/ufw/sysctl.conf` is applied after `systemd-sysctl` and
  `sysctl --system` never reads it, so on a ufw host it is ufw's value that
  decides the boot. **Stated as a ceiling in `docs/reference/configuration.md`
  and in the plugin's own module comment:** `scan` never reports
  `/etc/sysctl.conf`, so a loosening value there costs no compliance score; only
  the rollback divergence probe reports it.

- **The Web UI suite installed nothing on three of six distributions, and the
  run said so on only one of them.** The first cross-distribution run of the
  suite recorded a single cause, name resolution, for all three; the logs
  support it on one. Ubuntu could genuinely not resolve, its `/etc/resolv.conf`
  being a symlink to a systemd-resolved stub nothing in the container starts,
  which `systemd-nspawn --resolv-conf=auto` leaves alone where it would manage
  a regular file; the apt bootstrap now leaves the regular file the four
  working containers already have. Rocky reached EPEL over the network and then
  installed nothing in silence, because every install ended `2>/dev/null ||
  true`; installs now run through a helper that keeps the output and names the
  failure, the same shape `enable_test_services` already uses next door.
  openSUSE asked for `nodejs20`, `npm20` and `libicu73_2`, which Leap 16 does
  not carry, and zypper abandons the entire transaction when one name does not
  resolve, so Python and Chromium went uninstalled too; it now asks for the
  `-default` metapackages and leaves Chromium's own library dependencies to the
  resolver. **Xvfb is no longer installed or started at all**: the Playwright
  config is `headless: true`, and Fedora's `headless_shell` binary, which cannot
  talk to X, ran the suite regardless, so it was one more package to get right
  on six distributions in exchange for nothing. With Ubuntu resolving again, a
  fourth fault came out from behind the first: its `chromium` package is a
  transitional stub for the snap, and `/usr/bin/chromium-browser` exits telling
  you to install one on a container with no snapd. **The probe tested only that
  the file was executable**, accepted the signpost, and all 113 tests failed in
  about three milliseconds each having never started a browser. A candidate is
  now asked for its version and must name itself, which an apologetic stub does
  not do whatever it exits with, and a distribution with no usable system
  Chromium falls back to Playwright's own build.

- **One stale class in a shared helper, not 113 stale tests, is what blew the
  Web UI suite's 600 s ceiling.** With Ubuntu finally reaching a browser, every
  test failed at exactly 30.1 s, and the failure snapshots showed the redesigned
  interface rendering perfectly: the sidebar, the `Analysis` heading and the
  `Run Security Scan` button all present under the accessible names the tests
  ask for. `waitForApp` waited on `.nav-header`, which the redesign removed, and
  every spec's `beforeEach` calls it, so all 113 tests spent their full 30 s in
  setup before reaching an assertion of their own. It now waits on the `main`
  landmark. Two harness gaps found alongside it: the suite's artefacts were
  copied out from inside the container, after the tests, so the ceiling killing
  the container discarded the copy for exactly the runs whose evidence was
  wanted, and the copy now runs in the outer script once nspawn returns; and
  `--grep` is passed through to Playwright, so a session diagnosing the suite
  can run one spec within the ceiling rather than waiting out 113 tests.

- **The Playwright Tauri mock was left behind by the exception-outcome type
  change, and it read as stale selectors.** With the suite finally running,
  six of nine Findings tests failed on an empty findings table. The cause was
  not markup: the Analysis view was showing **"Scan failed: Failed to
  deserialise scan result: Error: missing field `finding_exception`"**.
  `finding_policy_exception: Option<..>` became `finding_exception:
  ExceptionOutcome`, which is not optional, so serde rejected every finding in
  `gui-tests/tauri-mock.js` and no scan populated anything. The mock now sends
  `{ state: 'notconfigured' }`, the wire form measured rather than assumed. The
  fixture is a hand-written mirror of the backend types and **no validator
  reads it**, so a type change can leave it behind in silence and the damage
  surfaces several layers away as a test suite that looks obsolete.

- **The Findings tests, rewritten against what the redesign actually built.**
  With the mock fixed, five of the nine passed unchanged, so `.finding-row` and
  `.finding-detail` survived and the suite is far less stale than "every one of
  the 34 died because it was a styling hook" suggests. The four that remained
  were not all repairs. The heading lost its `Security` prefix and the selected
  tab is now read from `aria-selected` rather than a `tab-active` class. The
  findings **table is gone**: findings are grouped under severity headings, as
  the empty state says in as many words, so repairing the column selectors
  would have pinned a layout the interface deliberately stopped having. The
  detail is an inline expander rather than a panel, so there is no
  `.detail-header h2` and no close button, and collapsing is a second click on
  the button that expanded it. One assertion was also worthless rather than
  stale: the remediation-step check read `toHaveCount(await ...count())`,
  comparing a count against itself, which passes for every value including
  zero.

- **An SSH policy exception could be reported as honoured by the same run that
  overwrote the value it documented.** Scan and the dry-run preview compared an
  exception against the value sshd actually obeys, resolved through the
  `Include`; apply compared it against the main file's global scope alone. On
  the layout RHEL, Fedora and openSUSE ship, where a drop-in answers the
  keyword above everything this tool writes, the two readings disagree: scan
  saw the drop-in's value, matched the operator's exception and annotated the
  finding, `report --framework cis` passed the control, and apply saw
  "not set", declined to honour the exception, and hardened over the deviation
  by writing its own fragment. The three now read one function, so an exception
  binds all of them or none. Two comments claiming the readings already matched,
  one on each side, were false in mirror image and are replaced. Found while
  reviewing the exception-outcome work, which turned a silent disagreement into
  two contradictory sentences an operator reads in one sitting.

- **The tag bytes a recorded content absence contributes to a checkpoint's
  signature were never pinned, only required to differ.** `ContentAbsence`
  hashes `b"d"` for `ByDesign` and `b"f"` for `ReadFailed` into the signed
  digest. The test covering it asserted that the two differ from each other and
  from a row recording no absence, which is a weaker promise than it reads as:
  every one of those assertions stays true if the bytes are changed to anything
  else at all. The obvious tidy-up is the dangerous one, since spelling them
  `b"by_design"` and `b"read_failed"` to match `as_column` looks like a
  consistency fix and **silently stops every checkpoint signed since the field
  existed from verifying**, on a database nobody touched. Measured rather than
  supposed: with `b"d"` changed to `b"D"`, `hardener-state` passed 113 of 113.
  The expected digests are now built independently, in the order the real
  algorithm uses and with the tag written out as a literal, the same way the
  pre-field oracle beside them is. Both bytes were mutated separately and each
  killed the new test by name. `ENCRYPTED_KEY_MAGIC` was checked for the same
  weakness and does not have it, since changing it fails loudly and
  `test_signer_creates_new_key` catches it; it gains a note instead, because
  `LSH` spells the pre-rename product name and correcting it to match #51 is an
  edit somebody will reach for.
- **The HKDF salt that protects every signing key reads like a path, and a
  rename would have taken it.** `signing.rs` derived the AES-256-GCM key that
  encrypts `/etc/linux-hardener/signing.key` at rest from the host's machine
  identity and the inline literal `b"linux-hardener-signing-key-v1"`. That is a
  key-derivation input rather than a label: change it and the derivation returns
  a different key, so the signing key already on the host stops decrypting,
  nothing can be signed, and every signature already written becomes
  unverifiable. #51 proposes exactly the sweep that would take it, and the
  change would have compiled and passed the whole suite, because every
  encrypt/decrypt round trip in the tests derives the same wrong key and agrees
  with itself. What none of them do is read a key an earlier binary wrote, which
  is every operator's key on every host that has run `apply`. The literal is now
  the named `KEY_DERIVATION_SALT`, carrying what it costs to move it, and
  `derive_encryption_key` is split so the machine identity is supplied rather
  than read: `the_key_derivation_has_a_known_answer` pins the derived bytes for
  a fixed identity, which covers the salt, the `signing-key-encryption` info
  string and the algorithm choice together. The expected bytes are computed
  independently from RFC 5869 rather than recorded from this implementation, so
  it is a cross-implementation answer and not a snapshot of whatever the code
  produces. Proved by applying the #51 rename to the constant and watching the
  test fail with the message that says to revert it. Refs #51.
- **A remote checkpoint was filed under an account the session never reached.**
  `checkpoint_host_key` formatted `ssh://{user}@{host}:{port}` and substituted
  the literal `root` when the target named no user. That was not a claim about
  the remote account but a fabrication: ssh resolves a bare target through the
  operator's `~/.ssh/config`, so the account it lands on is frequently something
  else. Two consequences followed. `hardener --ssh web-01 apply` filed under
  `ssh://root@web-01:22`, so `hardener --ssh admin@web-01 rollback <id>` was
  refused as belonging to a different host though it was the same machine and
  the same account; and `--ssh web-01` and `--ssh root@web-01` were two targets
  everywhere else and one key here, which a fleet run had to refuse outright.
  The user is now **resolved** rather than assumed, through `ssh -G`, which
  applies the configuration without opening a connection: the key stays
  derivable before any connection exists, which the fleet collision check needs.
  The resolver is injected behind `checkpoint_host_key_with` so the format and
  the fallback are tested without depending on whose machine the suite runs on;
  a resolver that cannot answer leaves the old `root` in place rather than
  inventing a different one.
  **Nothing already recorded became invisible.** Lookups accept
  `legacy_checkpoint_host_key` alongside the resolved one, through
  `SystemExecutor::legacy_description` (`None` for every local executor and for
  every remote target that named its user, since only a bare target moved) and
  `host_keys_for`, which both `checkpoint list` and `batch rollback` selection
  pass. Captures never write the legacy key. Losing sight of a rollback point is
  a worse failure than the filing bug that moved it, and the test proving the
  legacy key is what finds an old checkpoint also asserts the same lookup fails
  without it, so it cannot pass vacuously.
  **A migration is impossible, not merely deferred.** `ssh://root@h:22` cannot
  say whether the operator wrote `root@h` or wrote `h` and had the `root`
  invented for them, so any rewrite corrupts whichever of the two it guesses
  wrong. No signature is affected either way: `generate_digest` hashes the id,
  name, timestamp, username and file states, and never the host key, so existing
  checkpoints stay valid and verifiable and only their filing moved.
  The fleet refusal survives but is **narrower**, because the defect that made it
  broad is gone: with the user resolved, the key and the canonical target are
  isomorphic for a target that names its user, so two distinct selections can
  only collide through resolution or by genuinely naming one account on one
  machine twice. Its two end-to-end tests are rebuilt on the second of those,
  two inventory entries for one endpoint, which needs no ssh configuration at
  all; the earlier pairing of a bare target against an explicit `root@` one
  cannot collide any more, and pinning the resolver's configuration from a test
  is not possible, since `ssh -G` reads `~` through `getpwuid` and ignores
  `HOME`. Both `--execute` call sites were confirmed covered by cutting a mutant
  at each and watching exactly one test die. Closes #72.
- **Two processes opening the checkpoint database at once could both attempt the
  same migration, and the loser refused to open it at all.**
  `add_column_if_missing` read whether a column was present and then added it,
  with nothing holding a lock between the two statements. On the first run after
  an upgrade that added a column, two openers could both read it as absent and
  both attempt the `ALTER TABLE`; the second one to reach it failed with
  `duplicate column name`, which `init_db` returned as an error, so that process
  would not open the database. All three non-test `init_db` callers share
  `/var/lib/linux-hardener/checkpoints.db`, so a `hardener state` invocation and
  the desktop opening its history at the same moment was enough. The whole
  migration set now runs inside one **`BEGIN IMMEDIATE`** transaction, which
  takes the write lock at that statement rather than at the first write, so the
  check and the act cannot be separated; a plain `BEGIN` is deferred in SQLite
  and would have left the gap exactly as it was. `add_column_if_missing` takes a
  connection rather than a pool, because a pool is free to run the two statements
  on different connections and the lock would then guard neither. Catching
  `duplicate column name` was the alternative and was rejected: it means matching
  an error string SQLite has never promised, and it would also swallow a genuine
  `column`/`ddl` disagreement that `test_init_db_idempotent` catches today.
  Running the set in one transaction also means an upgrade no longer leaves a
  database carrying some of its columns and not the rest, and that promise has
  its own test rather than resting on the code looking right: the rollback branch
  had **no subject** among the real migrations, since all five succeed, so
  `apply_migrations` takes the set as a parameter and the test passes one whose
  second entry SQLite refuses. Both tests were watched failing first, the race
  with `duplicate column name: exception_key` and the rollback against an
  unconditional `COMMIT`. Closes #113.

- **The SSH fixture failed in two ways that both read as something else.** A
  recreated container regenerates its host keys while keeping the fixed address
  `10.242.117.2`, so the operator's `known_hosts` still pinned the previous
  container's key and ssh refused outright. The readiness probe uses
  `StrictHostKeyChecking=accept-new`, which accepts an **unknown** host and never
  a **changed** one, so it spent its whole window failing and reported "container
  never became reachable over SSH" while ping answered in 0.085 ms and port 22
  accepted connections. The script now drops the pin for that address before
  probing, which is safe specifically there and nowhere else: it owns the
  address, the peer is one end of a veth pair to a directory on the same disk,
  and the container is disposable by design. Second, the drop-in that re-enables
  root login after a hardening run did not also raise **`MaxAuthTries`**, which a
  hardening run leaves at 2. Since the documented workflow is `ssh-add
  $SSH_TEST_KEY`, a maintainer whose agent already holds a few keys has the test
  key offered last and is disconnected before it is reached, which surfaces as
  `Too many authentication failures` from the tests while a plain `ssh -i` still
  works. Both unlocks are harmless on an unhardened image, where upstream
  OpenSSH already defaults to `prohibit-password` and 6.

- **The declared minimum Rust version was wrong, and the workspace could not be
  built on it.** `rust-version` said `1.85` and the README badge repeated it,
  both resting on the reasoning that edition 2024 stabilised in 1.85 rather than
  on any measurement. The tree uses let-chains (`if cond && let Some(x) = opt`)
  in 31 places across 8 crates, and those stabilised in **1.88**: 1.87 rejects
  them with `error[E0658]: 'let' expressions in this position are unstable`.
  Anyone taking the declared floor at its word got a compiler error rather than
  cargo's own message naming the version. The floor is now `1.88`, measured in
  both directions: 1.87 fails on the feature, and `cargo +1.88 check --workspace
  --all-targets` exits 0 over the whole tree including the desktop and WASM
  crates. A new `msrv` CI job builds on the declared version on every push and
  pull request, reading it out of `Cargo.toml` rather than repeating it, which
  is what stops the declaration drifting from the tree again: every other job
  installs `@stable`, so this class of drift was invisible to all of them.
  `docs/contributing/building.md` had predicted this exact failure in advance
  and named the missing CI job as the fix.
- **A firewall apply wrote the whole rendered ruleset over `/etc/nftables.conf`,
  and on Arch and Debian that file already held the administrator's own
  ruleset.** `apply_rules` rendered the entire ruleset and wrote it over that
  file outright, so the write deleted the administrator's `inet filter` table
  from disk. It survived the apply in the running kernel, because the live
  load only replaces what the loaded file names, and it was gone at the next
  boot, because the file that had defined it no longer did. Nothing at apply
  time warned that this would happen. Issue #98.

  The boot path itself was a constant, asserted as `/etc/nftables.conf` rather
  than asked for, and the constant was wrong for most of the distributions
  this tool supports. It is now probed from the unit's own `ExecStart`,
  through `systemctl show nftables.service -p ExecStart -p
  ConditionPathExists`, and through the executor so the answer describes the
  target host rather than the controller running the tool. Arch and Debian do
  load `/etc/nftables.conf`. Fedora and RHEL load
  `/etc/sysconfig/nftables.conf`. openSUSE's unit carries no `-f` argument at
  all: it runs an inline program, `nft 'flush ruleset; include
  "/etc/nftables/rules/main.nft"'`, and the file has to be read out of the
  `include` rather than off a flag. The old constant was right for two of the
  five families this tool supports and wrong for the other three. Issue #52.

  The plugin now writes its rendered ruleset to a fragment it owns outright,
  `/etc/linux-hardener/nftables/50-linux-hardener.nft`, and persists it by
  appending exactly one line to whatever file the probe names as the boot
  path: `include "/etc/linux-hardener/nftables/*.nft"`. Nothing already in
  that file is rewritten or otherwise touched.

  That include is a **glob**, deliberately, rather than a literal path to the
  one fragment this plugin writes. Measured against nft 1.1.6 in a network
  namespace: a glob include matching no file loads at exit 0, while a literal
  include naming a file that is absent is a parse error that exits 1. A
  rollback removes the fragment, so a literal include would turn every
  rollback into an unbootable firewall: the boot unit would fail to parse the
  very file it was told to load, and the host would come up filtering
  nothing.

  openSUSE gains a boot path it did not have before this fix.
  `/etc/nftables/rules/main.nft` does not exist on a stock host, and the unit
  carries `ConditionPathExists` on that same file, so the unit has never run
  there. Once an apply creates the file in order to append the include line,
  a previously inert unit starts running at boot, and its `ExecStart` opens
  with `flush ruleset`, ahead of `network-pre.target` and everything Docker
  and libvirt create afterwards, so it removes nothing of theirs.

  A rollback now issues `nft destroy table inet linux_hardener`
  unconditionally, before it touches any file. It previously only restored
  the pre-apply boot file and reloaded it, and because that file never
  mentioned this plugin's table, the applied table survived untouched in the
  running kernel: the rollback reported success while the host stayed exactly
  as hardened as the apply had left it, until its next reboot.

  A rollback now also disables `nftables.service`, but only when the probed
  `ExecStart` names a path that no longer exists **and** no
  `ConditionPathExists` on the unit guards that same path. Issue #97. An
  earlier attempt at this guard used the first condition alone and was
  reviewed and withdrawn before it landed, because it disabled a working
  firewall on Fedora and RHEL, whose unit loads a file the guard never asked
  about. The second condition exists for openSUSE specifically: its unit
  already gates itself on the very file it loads, so systemd already treats
  that file's absence as "do not run", and disabling the unit on top of that
  would leave it off for an administrator who later creates the file by hand.

  **Two ceilings, stated rather than left for an operator to discover.** An
  empty `/etc/linux-hardener/nftables/` directory survives a rollback: the
  restore removes files with `rm -f`, which does not remove directories, so
  the now-empty directory this plugin's first apply created is left behind.
  The same is true of the boot file's own parent directory wherever the apply
  had to create one, openSUSE's `/etc/nftables/rules` on a stock host: `mkdir
  -p` brings it into being ahead of the write and nothing removes it either.
  And a host whose unit cannot be read persists nothing at all: the ruleset
  still loads live, so the host is filtered now, a reported change states
  that persistence was not achieved and names why, and nothing is written to
  any boot path, the fragment included.

  The live integration test proving the fragment, the glob, the destroy and
  the disable guard together has now been run against a real Debian
  container over real SSH, rather than staying `#[ignore]`d and unverified.
  It failed on its first run: rollback refused to restore the fragment,
  reporting `Rollback path outside allowed directories:
  /etc/linux-hardener/nftables/50-linux-hardener.nft`.
  `DEFAULT_ROLLBACK_PREFIXES` in `hardener-state` is the allowlist a rollback
  validates every captured path against, by string prefix, and no entry
  covered the fragment's directory. The same gap existed, undetected, for
  Fedora and RHEL's boot path, `/etc/sysconfig/nftables.conf`: the existing
  `/etc/nftables` entry string-prefixes the Arch/Debian and openSUSE boot
  paths but not that one. A Debian container cannot surface that second gap,
  and no mock surfaces either one, because `MockExecutor`'s checkpoint and
  rollback never run `CheckpointManager`'s prefix check at all. Two entries
  close both: `/etc/linux-hardener/nftables`, deliberately narrower than
  `/etc/linux-hardener`, whose `signing.key` must never be restorable over,
  and `/etc/sysconfig/nftables.conf`, deliberately narrower than
  `/etc/sysconfig`, which on Fedora and RHEL also holds network scripts and
  much else this tool never writes. `DEFAULT_ROLLBACK_PREFIXES` is now `pub`
  so a plugin in another crate can assert against it directly, and a new test
  checks every path the nftables backend can declare from `checkpoint_paths`,
  probed with each shipped distribution's real `ExecStart` line, against that
  same list rather than a second, hand-copied one that could drift from it.
  With both entries added, the live test now passes. It needs root and a
  booted container, and stays `#[ignore]`d, gated on its own
  `NFTABLES_LIVE_APPLY_HOST`. Closes #52, #98 and #97.
- **The nftables live-proving fixture could pass against the wrong container,
  which is worse than failing outright.** `nftables-fixture.sh` and
  `boot-ssh-test-container.sh` share the one hard-coded veth address (host
  `10.242.117.1/30`, container `10.242.117.2`) because only one container is
  meant to be up at a time, but the old code only stopped a machine of the
  SAME name before booting a new one. Booting `hardener-test-opensuse` while
  `hardener-test-debian` was still running left both alive, each claiming that
  address, and traffic to the container end kept reaching Debian. A live test
  then ran, PASSED, and reported the Debian boot path while the fixture
  claimed an openSUSE run; nothing in the test or either script noticed.
  `nftables-fixture.sh` now enumerates every running machine with `machinectl
  list` and stops all of them before booting, this one included, waiting for
  each stop to land rather than assuming it is instant. **Three more defects
  surfaced proving this against real Debian and openSUSE containers.** The
  fixture's own "Fixture ready" banner used to follow from nothing stronger
  than `boot-ssh-test-container.sh`'s exit code, a liveness signal rather than
  a readiness one the fixture verified for itself; it now authenticates
  independently as the invoking user with the same key the live tests use,
  and fails loudly, naming the key and the `authorized_keys` path to check, if
  that does not succeed. The openSUSE image carries
  `/etc/ssh/sshd_config.d/00-hardener.conf` setting `PermitRootLogin no` from
  an earlier hardening run of this very tool, and sshd keeps the first value
  it finds for a directive while the Include glob expands alphabetically, so
  nothing sorted after that file had any effect; `boot-ssh-test-container.sh`
  now drops in `00-0-hardener-test.conf`, sorting first rather than editing or
  removing the hardener's own file, validates it with `sshd -t` before
  restarting sshd so a bad config cannot strand the container, and confirms
  with `sshd -T` that the directive actually took. And because SSH has no
  opinion about which host answered, only that some host did, the fixture now
  reads `/etc/os-release` back over the connection it just authenticated and
  refuses to continue if the machine name and what the container reports
  disagree, which is exactly what would have caught the wrong-host defect
  immediately rather than after a full test run had already passed.

- **An apply could install a firewall that admitted nothing, or that severed the
  connection carrying it, and both were reached through documented routes.** The
  input chain is rendered with `policy drop` whatever it holds, so the surviving
  rules are the whole of what a host still admits. Excepting every rule left a
  chain dropping even loopback: not a stricter firewall, an unreachable host.
  Excepting the rule named "Allow SSH to prevent lockout" **alone** was sharper,
  because loopback and established connections were still accepted, so a check
  asking only "did anything survive?" waved it through while a remote apply
  severed itself: issue #92's outcome reached through configuration rather than
  through ordering. An apply now refuses both before the backend is asked to
  install anything, and says which shape it is. The second refusal applies to a
  **remote** session only; an operator at a console who excepts the SSH rule has
  said something coherent, and refusing it would override a decision this tool
  asked them to record. The same precedent already exists in the ssh plugin,
  where `PermitRootLogin no` is not set over the session it would sever.
  **A third route was found while testing and is covered by the same guard:**
  `ssh.action = "drop"` is a tightening, so the clamp permits it, and the rule
  then survives under its own id while admitting nothing. Presence is not
  admission, so the guard asks what a rule does rather than whether it is there.
  Closes #101.

- **A ruleset `nft` would not parse was written to the boot path before `nft`
  ever saw it.** The write precedes the load, so a file that rendered cleanly
  and failed at load had already replaced the ruleset `nftables.service` reads
  at boot, on a unit the same apply enabled. The render-time refusal that
  guarded this read a `source` and nothing else, which is an enumeration of the
  fields somebody thought of: a `port` reached the file as the operator's own
  string until it was renotated, and the same shape returns with any field the
  plugin later renders. The candidate ruleset is now parked in
  `/run/linux-hardener-nftables-check.nft` and put to `nft --check` first, so
  the parser that would refuse the file at load time is the one that judges it,
  and a refusal costs a scratch file rather than the boot path. `/run` rather
  than `/etc` deliberately: root-owned, so nobody unprivileged can swap the file
  between the write and the check, and tmpfs, so anything an interrupted apply
  leaves behind is gone at the next boot. It is outside every path the plugin
  checkpoints, so a scratch file can never be mistaken for configuration to
  restore or delete. Fails closed in every direction, and the scratch file is
  removed whether the check passed or failed without its removal being allowed
  to mask the verdict. The pure `source` check is kept, because it costs no host
  access at all. Closes #100.

- **A `port` directive with a leading zero installed a rule for a different
  port, and a remote apply reported success while locking the operator out.**
  Every layer of this tool reads a port with `str::parse::<u16>()`, which takes
  a leading zero as decimal. `nft` takes it as octal. Measured under nft 1.1.6:
  `tcp dport 022 accept` loads as `tcp dport 18 accept`, and `0100` as `64`. So
  `ssh.port = "022"` passed validation as 22, passed the #64 breadth clamp as
  one port against a baseline of one port, rendered as the operator's own
  string, and installed an accept for port 18 while 22 fell through to
  `policy drop`. Over SSH that severs the connection carrying the apply and
  reports `apply_success` with four green change rows, which is the lockout of
  #92 arriving through a different door and without even hanging. A directive's
  value is now applied as the number the tool validated rather than as it was
  spelled, so the tool's reading and `nft`'s are the same by construction
  instead of by both happening to agree about notation. Done once where a
  directive is applied rather than at one renderer, so it reaches every backend:
  ufw already re-rendered a port *range* this way and passed a single port
  through untouched. Only `port` is renotated; a `source` or `protocol` reaches
  the backend exactly as written. Closes #99, and closes the `"+22"` half of
  #100, which Rust parses as 22 and `nft` refuses outright.

- **An IPv6 firewall `source` rendered an IPv4 match, and under one transaction
  that cost the entire ruleset.** `build_nft_rule_args` emitted `ip saddr` for
  every source whatever family it was in, so `ssh.source = "::1"` rendered
  `ip saddr ::1`, which `nft` refuses with "Address family for hostname not
  supported". Nothing upstream refused the value: the configuration layer admits
  a `:` in a source, and the #64 breadth clamp reads `::1` as a narrowing of the
  baseline `any` and permits it. Under the old per-rule path one bad value cost
  one rule and the other baseline rules still applied; under the single
  transaction the load is refused outright, so **no** baseline rule lands, the
  default drop included. The family now comes from parsing the address with
  `std::net`, so `ip` and `ip6` are chosen by what the value actually is rather
  than guessed.
  A source that parses as neither, which the clamp deliberately does not check
  because it measures prefix width alone, now **refuses the whole ruleset before
  anything is written**. That ordering is the second half of the fix: the write
  precedes the load, so a ruleset that rendered and then failed at `nft` left
  the host holding a file `nftables.service` cannot parse, at the path it loads
  from at boot, on a unit the same apply had already enabled. Closes #94.

- **The remote-apply lockout now has a test that a mock cannot fake.** A
  `MockExecutor` answers from a table the test author wrote, so it cannot sever
  its own transport and will report success for a ruleset that would have cut
  the wire. `the_remote_apply_keeps_the_connection_it_arrived_on` applies the
  firewall plugin over a real SSH connection to a container and then issues a
  further command **over the same connection**, which is the assertion issue #92
  is about: everything before it could be reported by a host that had already
  dropped the caller. It also reads the loaded ruleset back to confirm the
  anti-lockout rule is in force and that a table the plugin does not own
  survived. A sibling test applies twice and requires the second to report
  nothing applied and to leave exactly one SSH accept, which is the idempotency
  claim measured against a real `nft` rather than against a fixture's idea of
  one. Both are `#[ignore]`, need root for `scripts/containers/nftables-fixture.sh`,
  and are gated on their own `NFTABLES_LIVE_APPLY_HOST` variable rather than the
  suite's shared `SSH_TEST_HOST`, because unlike their neighbours they install a
  default-drop firewall on whatever they are pointed at.

- **The four tests guarding the rendered nftables ruleset could not fail.**
  Each asserted with `contains` or `find` over the whole rendered blob, which
  anchors a needle to nothing, and two mutations proved the cost while the whole
  suite stayed green. Rendering every statement behind a `# ` marker ships the
  input chain with `policy drop;` and no effective rules, which is the lockout
  of #92 delivered in one transaction instead of two, and every needle still
  matched inside the commented line in the same byte order. Slicing the argv
  from index 4 rather than 5 prefixes every statement with the chain name, which
  `nft` refuses outright, and a needle built from `args[5..]` is then a suffix
  of the rendered line and invisible to `contains`. The assertions now compare
  whole lines for equality, against the input chain's rules alone, so a
  commented-out statement is not its statement and a prefixed one is not
  either; the chain is additionally required to hold one line per baseline rule
  and nothing else, which refuses an addition as well as a removal. Both
  mutations are now killed by a named assertion. Closes #96.

- **The SSH test-container boot script could not cold-boot a container, which
  is the only thing it exists to do.** Its registration wait read
  `machinectl status` into a bare assignment through a pipeline. Until the
  machine registers that command exits non-zero, `pipefail` promotes it to the
  pipeline's status, and a bare `x="$(cmd)"` under `set -e` aborts on it, unlike
  the `local x="$(cmd)"` form. The first loop iteration therefore killed the
  script silently, before its own timeout branch or `diagnose` could print
  anything, so the documented 60 second registration window was unreachable. The
  script only ever succeeded against a machine that was **already** registered.
  A cold boot left the machine running with its veth down and no address, and
  the next thing an operator saw was an unrelated SSH timeout against
  `10.242.117.2`. Because the `#[ignore]` SSH integration tests need this script
  to bring their fixture up, they have been unrunnable from a cold start.
  Proved in isolation: `set -euo pipefail; x="$(false | awk '{print}')"` exits 1
  without reaching the next line, and reaches it with `|| true` appended inside
  the substitution. Verified live by a real cold boot afterwards.

- **A firewall port range reached ufw in a syntax ufw refuses.** `rule_port` was
  passed to each backend as written, and the three backends do not agree on how
  a range is spelled. nftables (`dport 80-443`) and firewalld (`80-443/tcp`)
  both take the dash, which is also the one form `validate_firewall_value`
  accepts, so the dash is the canonical separator. ufw wants a colon and rejects
  the dash outright, measured rather than inferred: `ufw --dry-run allow to any
  port 80-443 proto tcp` answers `ERROR: Bad port '80-443'` and exits at the
  parser, while `80:443` gets past it to the root check. The translation now
  happens in the ufw backend, at the one place the difference lives, and the
  other two are untouched. Reachable through `loopback.port = "80-443"`, which
  narrows an accepting rule whose baseline port is `any` and so passes the
  directive clamp; on a ufw host the rule then failed at apply time while the
  same config worked on the other two backends. `Rule::rule_port`'s own doc
  comment was the other half of the disagreement: it gave `"80:443"` as its
  example, a value its own validator refuses, and now gives `"80-443"`. A value
  that is not a dash-separated pair of port numbers is handed to ufw unchanged
  rather than rewritten, so it fails with ufw's own message instead of being
  quietly turned into a different malformed value. Closes #85.

- **The merged checkpoint list's de-duplication had no test, and the case it
  guards cannot be built through the public API.** `collect_checkpoints` merges
  the user and system databases and drops an id it has already seen, first-wins.
  That guard is what stands between the operator and the same checkpoint offered
  twice, and which copy survives is load-bearing rather than cosmetic: the
  manager kept beside the row decides the verification flag and where a later
  operation acts. Every write generates a fresh id, so one id in two databases
  is unconstructible by creating checkpoints; the fixture copies the database
  instead and lets the second directory keep a signing key of its own, which is
  what a real host has and what makes the surviving pairing observable. Covered
  now, and proved by two mutations: removing the guard lists the row twice, and
  making it last-wins keeps the count at one while pairing the row with the key
  that did not sign it.

- **`report --interactive` put its own chatter on stdout, so a redirected JSON
  report was not JSON.** The wizard decorated its prompts with `println!`: the
  banner, the three step headings, the review block, the progress lines and the
  completion summary all went to stdout, and the summary is printed *after* the
  report body is written there. `hardener report --interactive > report.json`,
  choosing JSON with stdout as the destination, therefore produced a file with a
  banner above the document and a summary below it. The non-interactive path had
  been disciplined about this all along, which is what made the difference easy
  to miss. All fifty of those calls now write to stderr, where `dialoguer`
  already puts the prompts they decorate, and the single `writeln!` that emits
  the report body is the only thing left addressing stdout.

- **`systemd uninstall` said "Systemd units removed" whatever happened, and
  discarded the one outcome that could contradict it.** The `disable --now` exit
  status went to `let _`, so an uninstall that removed the unit files but failed
  to stop the timer reported plain success, and a host with nothing installed
  reported a removal it had not performed. The JSON envelope now carries
  `timer_disabled` beside `removed`, matching the `timer_enabled` that `install`
  reports forty-eight lines above, and the text line says which of the three
  things happened. Expect `timer_disabled: false` where the timer was never
  enabled, because `systemctl` fails for a unit that does not exist; it is worth
  reading beside a non-empty `removed`, where it means the files are gone and
  the timer may still be running. The same function decided whether to remove a
  file with `Path::exists`, which is `metadata(..).is_ok()` and answers `false`
  for a unit this process may not stat, so it could report a clean uninstall
  having touched nothing; that check is now `try_exists` and its error is
  surfaced.

- **A webhook configured in the desktop never reached the daemon, and both
  sides reported success.** `WebhookUiConfig` serialised its own flat shape, so
  the desktop wrote `url` and `format` into
  `[scheduler.notifications.webhooks]`, whose backend struct has neither field
  and expects an `endpoints` list. Nothing rejects an unknown key, so the file
  saved without complaint, `endpoints` stayed empty, and the dispatcher built no
  notifier. `get_scheduler_config` read the file back through the same UI type
  that wrote it, so the round trip was self-consistent: the operator saved a
  URL, reopened the page and saw their URL, and only the daemon disagreed, by
  doing nothing. The desktop's single webhook is now converted to and from the
  one-entry endpoint list the scheduler reads, under the name `desktop`. A
  config written by an earlier build is still read, so an existing setting
  reaches the form instead of coming back blank and being discarded on the next
  save. Driven on a real desktop before release: the GUI now writes an
  `[[scheduler.notifications.webhooks.endpoints]]` block, the daemon parses that
  file, and navigating away and back reads the URL out of the list again.

  Two things found while fixing it, both of which would have defeated the fix on
  their own. The section writer moved each serialised table header under
  `[scheduler]` by replacing the first `[`, which turns an array-of-tables
  header into `[scheduler.[notifications.webhooks.endpoints]]` and leaves the
  file unparseable; nothing had met that because the desktop rendered no list.
  And `WebhookUiConfig::default()` leaves `format` empty while the scheduler
  page sets the form straight from it, so a fresh form saved unchanged carried
  an empty format through. As a flat key that was inert, since the backend never
  read it; inside an endpoint it is fatal, because `""` is not one of the three
  variants the enum accepts and the whole file then fails to parse. Measured
  both ways. The guard is therefore part of making the endpoint list safe rather
  than a defect that had been biting, and an unset format is written as the
  documented `generic`.

- **Saving the desktop's scheduler page destroyed every `[scheduler]` key the
  form does not model.** The save rewrote the whole section from a UI type that
  carries a strict subset of the scheduler's, so pressing Save without changing
  anything deleted `smtp_host`, `smtp_port`, `smtp_tls` and `smtp_username`,
  the whole of `[scheduler.storage]`, and `notify_mode`. `enabled` *is*
  modelled, so it survived: the result was a config asserting email
  notifications were on while `EmailNotifier::new` returned `None` for an empty
  SMTP host, and a host pointed at a custom `database_path` silently reverting
  to the default while its history appeared to stop. The form shows none of
  these fields, so the loss was neither visible nor repairable from the desktop.
  The save now merges the form over the section already in the file: a key the
  form does not emit is a key it does not own. Deliberately generic rather than
  a list of fields to carry across, because a list has to be remembered every
  time the backend gains a key, which is the same defect one step later. What
  the form does model it still owns outright, including the endpoint list, so
  clearing the webhook URL removes the endpoint. Ownership reaches inside that
  list: an endpoint the desktop writes carries `name`, `url` and `format` only,
  so a hand-written `headers` table is replaced by the first save from the GUI,
  which the reference now states for a single endpoint and not only for a
  multi-endpoint list. Reading the existing section fails the save rather than
  falling back to an empty one, since a silent fallback would be this defect
  again with no bad input required.

  The merge needed two things retired with it. The flat `url`/`format` pair
  earlier builds wrote is now deleted rather than merely not written: under a
  merge, a key the form does not emit is a key it keeps, and the read path
  prefers that pair whenever the endpoint list is empty, so a webhook deleted in
  the GUI reappeared on the next load and went live again on the save after
  that, with the daemon posting to an endpoint the operator had removed. And the
  rendered section is now serialised nested under its own key instead of having
  each table header re-prefixed textually afterwards. That pass could not tell a
  header from a line of a multi-line string starting with `[`, and once the
  merge began carrying every existing string through, each save nested such a
  value one level deeper than the last.

- **A `[scheduler]` section that named some of its keys and not others failed
  the whole configuration file, stopping `daemon` and `history` outright.**
  `SchedulerConfig` was the only struct in that tree without a struct-level
  `#[serde(default)]`, so its four scalar keys were mandatory as a group even
  though each one is documented with a default: `[scheduler]` followed by
  `enabled = true` was refused with ``missing field `schedule` ``. It is also the
  one table in that tree an operator writes by hand. The section is read from
  whichever file in the search order carries it and a parse failure there is
  returned rather than skipped, so a partial section anywhere in that search was
  fatal to `daemon` and to every `history` verb. The other two callers that open
  the same database, `scan` and `batch`, swallow the error instead, so for them
  the same file silently dropped scan-history persistence and still exited 0,
  which is the quieter half of the same defect and was reported nowhere. Each
  key now falls back to the default the reference already listed for it. The
  same omission one level down, on `WebhookEndpoint`'s `format`, is fixed with
  it, and `name` and `url` stay required because neither has an answer worth
  guessing. The section still does not merge across files, so a partial section
  in the user config hides a complete one in the system config and takes these
  defaults for what it omits rather than that file's values; `configuration.md`
  said the opposite of the new behaviour and has been corrected. One thing is
  given up: the mandatory group was an accidental typo detector, so a misspelled
  key is now accepted in silence. Nothing in this workspace sets
  `deny_unknown_fields`, and setting it here alone would refuse a file written
  for a newer version, so the trade is recorded rather than taken back.

- **A configuration path containing a space or a `%` produced a systemd unit
  that could never run.** `systemd generate` and `install` interpolate `-C` and
  the binary path straight into `ExecStart=`, which is neither a shell line nor
  a value passed through untouched: systemd expands `%` specifiers over it and
  then splits it on whitespace. Measured on a live unit, `--config
  /etc/my conf.toml` reached the process as the two arguments `/etc/my` and
  `conf.toml`, so clap refused the command with `unrecognized subcommand
  'conf.toml'` and exited 2 at every scheduled run, reported nowhere because
  nothing watches a timer's exit status by default; `%h` in a path was replaced
  by the home directory before the process saw it. Both paths are now emitted as
  quoted words with `%` escaped, so what the operator typed is what the
  scheduled run receives.

- **A refused desktop operation blocked the next real one for five seconds.**
  The rate limit that paces privileged operations was started by the RAII
  guard's `Drop`, and every command takes that guard *before* it validates its
  arguments. So a mistyped plugin name, a checkpoint id in neither database, or
  any other refusal that raised no authentication prompt still armed the
  cooldown, and the operator's next genuine apply, rollback or checkpoint met
  "Rate limit: please wait N seconds". Deleting a checkpoint from a stale list
  made that the ordinary case. The cooldown now starts where `pkexec` actually
  ran, so it paces prompts rather than attempts. A prompt that was refused or
  cancelled still counts, because pacing retries is the point; a failure to
  launch `pkexec` at all does not. The guard keeps the mutual exclusion it also
  provides, which was never the part at fault.

- **Verification-only signing never engaged for the readers it was built for, so
  the desktop could not open the system checkpoint database at all.** The mode
  exists so a reader holding the public key can check signatures without the
  private one, and it was selected only when the private key was **absent**.
  That is not the shipped layout: a root-owned `signing.key` at 0400 sits beside
  a readable `signing.pub`, so for every unprivileged reader the private key is
  present and unreadable. Construction took the load path, failed on permission,
  and the public key next to it was never tried. The desktop therefore could
  neither list nor verify any privileged checkpoint, whatever else it did. Being
  unable to read the private key now selects the same mode as not having one.
  The absence test also moves from `Path::exists` to `try_exists`, so a key
  under a directory this process cannot search is no longer mistaken for a key
  that is not there: that distinction is what decides whether a fresh key is
  generated, and generating one where a key already exists would void the
  signature of every checkpoint already written. When neither half can be read,
  the error now says so rather than reporting whatever a write into an
  unreachable directory happened to fail with.

- **The desktop's checkpoint list could omit every privileged checkpoint and
  look like a host that had none.** It decided whether to consult the system
  database with `Path::exists`, which is `metadata(..).is_ok()` and therefore
  answers `false` for a file this process merely may not stat. That database is
  root-owned, and its directory is `drwx------` on at least one real host, so an
  unprivileged desktop read "cannot see it" as "not there" and silently dropped
  its rows. The two are now told apart, and a system database that cannot be
  reached is logged as such, so a checkpoint an operator watched being created
  and then cannot find is diagnosable rather than a mystery. The same conflation
  was fixed in the delete path in this release; this was the other half of it.
  The two near-identical collection blocks also become one, which removes a
  redundant manager construction per checkpoint.

- **The desktop's Rollback failed outright for any operator who had set a
  configuration file.** It appended `--config <path>` to the CLI argv *after*
  the `--` that shields the checkpoint id, so clap read `--config` as a second
  positional, refused the command with "unexpected argument" and exited 2 before
  anything was restored; the desktop then surfaced that as a parse failure
  rather than as the reason. The flag had nothing to do there in the first
  place: `rollback` restores the files a checkpoint captured and consults no
  directive, exception or plugin list, exactly as `batch rollback` reads no
  `config.toml` at all. The path is gone from the Tauri command, the frontend
  binding and the modal that called it, rather than merely moved earlier in the
  argv. The argv is now built by one function whose test asserts the id is last
  and behind the separator, because anything appended after it is a positional
  the command does not take.

- **A timer installed against a policy file ran its scheduled scan on the
  compiled-in scheduler defaults.** `systemd generate` and `systemd install`
  embed the `--config` path in the unit they write, and making `-C` reach the
  `[scheduler]` section had it replace the search rather than join it, so a
  named file with no `[scheduler]` section meant "use the defaults" rather than
  "this file does not configure the scheduler". Measured: with a real config
  enabling a 04:00 scan into a chosen database, the same host under
  `--config policy.toml` reported the scheduler **disabled**, on another
  schedule, writing to the default database, and said nothing about it. Since
  the unit embeds that path, the misconfiguration was permanent and silent, and
  every scheduled scan it produced would have been skipped.
  The named path is now searched **first** rather than instead, and a file
  without the section is not treated as configuring it, so the operator's own
  settings still decide. The section still does not merge: the first file that
  actually configures it wins whole. This also corrects the same shadowing
  between the default locations, where a user config mentioning only `[global]`
  silenced a system config that had the settings.

- **A fleet run whose `--output` named the wrong document scanned the whole
  fleet before saying so.** The check sat at the point of writing, so `batch
  report --output fleet.json` under the default text format contacted every
  host, produced the report, and only then refused its destination. It also
  exited 1 from there, while every other pre-connection refusal in `batch` exits
  2, the tier the reference documents for a batch usage error. Two arguments
  contradicting each other is knowable before a single host is reached, so all
  four fleet verbs now judge `--output` first: refused runs cost no fleet work
  and exit 2 with the rest. `report` still exits 1 for its own, which is not a
  tier but the ordinary error path of a command with no per-host tiering, and
  both references now say which is which. The fleet message is worded
  separately from `report`'s, which offers the named format as an alternative:
  that advice is wrong here, because a fleet report is text or JSON only and the
  CSV, HTML and PDF formatters are reachable per host alone.

- **The desktop raised an authentication prompt to delete a checkpoint that
  does not exist.** Delete tries the user database and falls back to a
  privileged `hardener checkpoint delete` for root-owned rows. The fallback is
  right, and it became reachable once the delete stopped reporting success for a
  row it had not removed, but it fired for an id in neither database too, which
  is what a stale list, a double click, or a row already removed from the CLI
  produces: a polkit dialog appeared and the operation then failed. It now
  escalates only when the row could plausibly be there. The system database is
  root-owned and an unprivileged desktop may be unable to read it, so the only
  case treated as decisive is the one that is: a reachable system database that
  positively lacks the row, or no system database at all, which is every desktop
  that has never run a privileged apply. A database that cannot be read is not
  an answer and still escalates, so a root-owned checkpoint is never left
  undeletable.

- **`-C`, `--config` was ignored by `daemon` and by all five `history` verbs**,
  which read the `[scheduler]` section through a loader that took no path and
  searched the default locations itself. A single file carrying both a
  `[global]` and a `[scheduler]` section was half honoured: `scan` read its
  policy from the named file and then wrote its history to whichever database
  the default search happened to find, so the two halves of one configuration
  could disagree about where the run's results went. The scheduler section now
  comes from the named file when one was named, and a named path that is missing
  or will not parse is an error rather than a fall-through to the defaults. That
  is not universal and the reference now says so: `batch scan`, `batch report`
  and `batch apply --dry-run` deliberately keep their fallback, warning on
  stderr, because they change no host. The default search is unchanged when no
  path is named. One consequence is worth knowing before passing `-C` to these
  verbs: the `[scheduler]` section does not merge, so a named file that has no
  `[scheduler]` section yields the compiled-in defaults rather than the settings
  in your system or user config, and a partial `[scheduler]` table will not parse
  at all. `docs/reference/cli.md` enumerated the
  surfaces that accept `-C` without acting on it and presented that list as
  complete while naming neither of these; the list is now correct.

- **`--format json` was ignored by every `systemd` verb, so a caller parsing
  stdout as JSON received a unit file beginning with `#` or a systemctl status
  table.** `main` passed the four verbs no format at all and the module imported
  no `OutputFormat`. All four now honour the flag and print one envelope each:
  `generate` carries the units it produced, or the paths it wrote; `install`
  carries the paths and whether the timer was enabled; `uninstall` carries what
  it removed, which is empty rather than absent when there was nothing to
  remove; and `status` carries `user_mode`, `exit_code`, `stdout` and `stderr`.
  `status` reports the exit code rather than discarding it, because an inactive
  timer and a unit that does not exist both make `systemctl` return non-zero and
  nothing else tells them apart without reading prose. `install` reports
  `timer_enabled` from what `systemctl enable --now` actually returned, rather
  than asserting an outcome nothing had checked. The text rendering is
  unchanged. `--quiet` continues to suppress progress and never a result, so
  `generate` writing units to stdout still prints them.

  The other half of the same report was **`report` ignoring the global
  `--format`, and that is by design**: `--report-format` selects the report
  body, and the global flag governs only the command's own progress. The
  reference already said so where `--report-format` is described; it now says so
  in the global flag's own row as well, which is where a reader looking for the
  promise would start.

- **`report --output` wrote the wrong document into a path that named a
  format.** The extension was added when the path had none and never checked
  when it had one, and `--report-format` defaults to `text`, so
  `hardener report --output report.json` wrote a human text report into a file
  called `report.json`, exited 0 and said it had saved a report. A path whose
  extension contradicts the selected format is now refused, naming both
  documents and the flag that would reconcile them. Refusing rather than letting
  the extension choose the format is deliberate: `report` renders five formats,
  and an extension that silently overrode `--report-format` would be the same
  defect pointing the other way, with no way to tell an explicit
  `--report-format text` from the default. The comparison uses a closed list of
  the formats this tool actually renders, because `Path::extension` answers
  "what follows the last dot" rather than "what document is this", so
  `report.2026.08.03` asks for nothing and is still written as given. That list
  now lives with the formats themselves as `OutputFormat::from_extension`, a
  left inverse of `extension()` (`htm` maps to HTML, which writes `html`), and
  `history export` and `batch`'s `--output` writer were moved onto it, so the
  commands that judge a path can no longer disagree about what an extension
  names. `history export` accepts and refuses exactly what it did before: the
  two predicates are the same set. The wizard behind `report --interactive`
  carried the same defect on its own code path and is refused there too.

- **The container test suite no longer fails a rollback that did its job.** A
  rollback restores the files and then asks each plugin to reload the service
  that reads them, reporting a reload that did not happen rather than calling
  the rollback clean. Inside an nspawn container auditd cannot load rules, so
  `augenrules --load` and `systemctl restart` both fail and the rollback exits 1
  with every file correctly restored. The suite's two rollback rows asserted
  exit 0 flatly, so four of five distributions failed a run in which
  `/etc/audit` came back byte-identical to its pre-apply state and every other
  assertion in the section passed. Arch was unaffected only because its reload
  succeeds. The rows now accept a non-zero exit whose cause is the reload alone,
  which is the allowance the apply row two sections up already carries and
  states. The allowance is deliberately narrow: a rollback that failed to
  restore files reports that with a different sentence and still fails the row,
  and the classification is a function of its own with three self-test
  assertions covering both halves and neither. No check was added to a section
  and no declared size moved.

- **`checkpoint delete` says which row it removed, and refuses an id that
  matched none.** Under `--format json` a successful delete wrote nothing at
  all, so a machine consumer had to read success out of a zero-byte stream; the
  only line it ever produced was an intent announcement on stderr, printed
  before the work and suppressed under `--quiet`. Making that report honest
  required fixing what sat underneath it: `DELETE ... WHERE` matching no rows
  is a successful statement, and the row count was never inspected, so deleting
  an id that never existed committed a transaction, returned `Ok`, exited 0 and
  wrote a success into the audit log. The manager's own documentation already
  said it "returns an error if checkpoint doesn't exist", so the contract was
  right and the implementation was not. A delete that removed nothing is now an
  error, and a successful one prints `{"deleted": true, "checkpoint_id": ...}`
  under `--format json` and a `✓` line otherwise, matching `checkpoint create`.
  Both outcomes are now written to the audit log, before anything is printed:
  a delete that found no such row is an operator action on the checkpoint store
  just as much as one that succeeded, and it is the shape a probe takes, so
  returning early would have removed it from the trail entirely. `rollback` and
  `apply` already recorded both. This also restores the desktop's fallback to
  the system checkpoint database: it treated any non-error as proof of
  deletion, so on a machine that had ever run the GUI it stopped there and a
  root-owned checkpoint was silently never deleted while the interface reported
  success. One consequence to know about: the desktop now reaches its `pkexec`
  fallback for an id in neither database, so clicking Delete on a stale row
  raises an authentication prompt for an operation that then fails, where it
  previously reported success without prompting. A second: `file_states` rows
  orphaned from their checkpoint, which nothing in the current code can create,
  were previously swept by deleting their absent parent and now cannot be. The
  container suite's existing delete row matches the reported outcome rather
  than the exit status, without adding a check.
- **`history export -o report.pdf` is refused instead of writing JSON into
  that name.** Narrowing the global `--format` closed the half of this defect
  that needed a refused format value; `--output` reached the same wrong
  artefact with no format flag involved at all, because the extension was
  produced when building the default filename and never read when the operator
  supplied one. The command exited 0 and reported success, leaving a file whose
  name promised a document nobody could open. This exporter serialises one
  struct and has no second formatter behind it, which the help text, the
  reference and the default filename all already said, so the honest answer is
  to refuse the path rather than invent renderers. What is refused is a closed
  list of the formats this tool genuinely renders elsewhere, reachable through
  `report --report-format`: `.csv`, `.htm`, `.html`, `.pdf` and `.txt`, in any
  casing. The inverse rule, refusing anything that is not `.json`, was rejected
  because a path's last dotted segment is not a document type: a dated backup
  name like `backups.2026.08.03` would have been refused for an "extension" of
  `03`, breaking an invocation that asks for nothing this command cannot give.
  The refusal happens before the database is opened, so a rejected run reads
  nothing, writes nothing, and leaves no file under the misleading name. No
  caller in this repository passes a refused path.
- **A `batch` run no longer silently drops a host you named, and no longer
  scans one machine twice.** Ad-hoc `--ssh` targets were de-duplicated on
  `name`, which is not an identity: for an ad-hoc target it is the bare
  hostname, with the user and port already split off, and for an inventory host
  it is a free-form nickname unrelated to the hostname. Both directions were
  wrong. `--ssh admin@web-01:22 --ssh admin@web-01:2222` collapsed to one host
  and reported `Scanning 1 host(s)`, as did `--ssh root@web-01 --ssh
  admin@web-01`, though the account decides which checks can run at all. This
  reaches all four batch verbs, so `batch apply --execute` could report success
  having never hardened a host that was named on the command line. In the other
  direction, an ad-hoc target genuinely duplicating an inventory host was
  compared against that host's nickname, never matched, and the same machine
  was scanned twice under two different history keys. The desktop already
  de-duplicated its own ad-hoc targets on the canonical form before shelling
  out, and the CLI then undid that; it has never compared an ad-hoc target
  against a selected inventory host, and still does not. Targets are now
  compared on the canonical `user@host:port`, the identity `host_key_of` already
  reached for the history key of an ad-hoc host. No existing history key is
  renamed; runs that used to collapse simply write the row for each host they
  were always asked to scan. Hostnames are still compared as written and never
  resolved, matching every other host identity in the tree, and only `--ssh`
  targets are compared at all: `--all` and `--host` are taken as given, so two
  inventory entries for one machine still produce two hosts. The one existing
  test asserted the wrong outcome, calling a distinct endpoint a duplicate, and
  has been corrected. **One collision is left open and is not this change's to
  close:** `SshExecutor::description` substitutes a literal `root` when `--ssh`
  named no user, so `--ssh web-01` and `--ssh root@web-01` are now two hosts
  sharing one checkpoint host key, and under `batch apply --execute` they run
  concurrently and their pre-apply checkpoints collide. Telling those targets
  apart is correct; the fabricated `root` is the defect and has to be fixed
  where it is invented.
- **`apply --dry-run --quiet` no longer prints its dry-run notice.** Every other
  status line in `apply` is gated on `--quiet` by hand; the announcement that
  opens a dry run was the one that was not, so a run asked for in silence still
  wrote a line to stdout ahead of its results. The gating happens at each call
  site rather than inside the output helper, so nothing type-checks it and no
  unit test could see the omission. Only text output was affected: under
  `--format json` this helper already writes to stderr, so no JSON consumer ever
  saw it. The test drives the built binary and asserts the notice is present
  without the flag as well as absent with it, since an absence claim alone would
  hold just as well for a line that had been deleted.
- **`apply` acts on the `--config` file it is given, instead of hardening the
  host against defaults it was never shown.** The flag is global and every other
  policy-reading command honoured it; `apply` alone built its loader with
  `ConfigLoader::new()` and never passed the path, so the file decided nothing.
  That file selects which plugins run, the target values they write and the
  violations deliberately excepted, which makes this the one verb where losing
  it changes what is written to the system. It also failed open: a path that
  does not exist is exit 1 on `scan` and `report`, and was exit 0 on `apply`,
  which then hardened the host from built-in defaults. A mistyped `--config` was
  therefore refused by the read-only commands and silently ignored by the one
  that changes the host. The `nothing_ran()` guard, which exists to refuse
  exiting 0 having hardened nothing, could not fire for a `--config`-supplied
  policy either, because the config that would have populated its skip list was
  never loaded. Naming a `--config` path now makes any configuration failure
  fatal for that run, whichever source it came from: the loader merges all
  sources into one result and cannot attribute a parse error to one file, and a
  run told to use a named policy should not proceed on a guess about policy.
  Without the flag, a broken config at a default location still degrades to
  defaults with a warning, which is the behaviour that shipped. `batch apply`
  was not covered by this change and is fixed by its own entry above. All four
  commands that build a loader now share one definition of
  what the flag means. `docs/reference/cli.md` and `docs/reference/configuration.md`
  described the old behaviour accurately and have been corrected: they recorded a
  defect, and the workaround they offered ("install it at one of the default
  locations first") did not work for a privileged `apply`, which skips the user
  config by design.
- **The cross-distro runner's clean run no longer reads as three silent
  failures.** A complete, correct sweep printed `146/149 passed, 9 skipped` and
  named no failure count at all, so a reader was left to infer one from
  arithmetic that does not work: `TESTS_TOTAL` counts announcements, a skip
  taken after one occupies a slot that never becomes a pass, and a skip taken
  before one never enters the total. The maintainer read that line as three
  failures on a run that had none. Both result-line paths now come from one shared
  function, and both summary tables from another, so a clean run and a failed one
  carry the same fields wherever they are printed. The skips are split into the
  ones the total holds and the ones it never saw: `149 declared, 146 passed, 0
  failed, 9 skipped (3 declared without a verdict, 6 never declared)`. That
  first number is derived as declared minus resolved, so it is named for what it
  measures rather than for what it is usually taken to mean: a check announced
  and then left without any verdict at all would land there too, and calling it
  a skip would report a hole confidently. The two summary tables gain the same
  split, and an `Unask` column beside it, because `summary.txt` is the file this
  project's own suite calls the one most likely to be looked at first. A
  `--differential` run reconciles by construction, since a check it cannot
  determine is recorded as a failure rather than as a skip, so the reconciliation
  was nothing but zeroes there while the count that does move between fixtures,
  the rows declared unaskable and never asked, went unmentioned: the runner reads
  that line now and the result line names it. Counts that cannot be reconciled
  print `?` rather than a negative, and the serial failure line now reports the
  exit status it never used to. The shared formatter refuses a call it cannot
  read rather than reporting one, because nothing binds its single call site to
  its seven arguments and the transposition that costs the most is silent: with
  the distribution's name where the exit code belongs, the arithmetic test reads
  an unset name as zero and every distribution reports a pass. The runner gains
  its first `--self-test`, 33 assertions over the parser, the arithmetic, both
  result paths and that refusal, needing no root, no container and no binary, and
  it refuses any other argument beside it: it runs above the pre-flight and above
  the line that creates the results directory, so `--apply --booted --self-test`
  would otherwise exit 0 in a second having entered no container, leaving the
  previous run's `summary.txt` to be read as this run's. Closes the reporting
  half of the "146 is correct and complete" confusion; the counts themselves
  never moved.

- **`report --interactive` scanned the controller after announcing a connection
  to a remote, and scored every host against the generic profile.** Two faults
  in one surface. The wizard built its own `LocalExecutor` instead of taking the
  one the CLI had already connected, so `hardener --ssh user@remote report
  --interactive` printed "Connecting to remote...", scanned the operator's own
  workstation, and produced a CIS, STIG or HIPAA report of it. Nothing in a
  report names the host it describes, so there was nothing on the page to give
  it away. Separately the wizard passed `ComplianceProfile::default()`, which is
  `generic`, where the non-interactive `hardener report` resolves the profile
  from the scanned host: a RHEL 10 host was therefore scored against two
  different identifier sets depending on which of the two surfaces the operator
  used, and the pair gave no way to tell which answer was right. The wizard now
  takes the caller's executor and resolves the profile through it, so both
  inputs come off the host that was actually scanned. `docs/reference/cli.md`
  already claimed the wizard "cannot score a host differently from `hardener
  report`"; the documentation was the correct witness and the code was the
  defect. `--profile` reaches the wizard for the same reason: `hardener report`
  honours the flag and falls back to detection, so a wizard that detected
  regardless overruled the operator without saying so. It is parsed before the
  first prompt, so a name it cannot read is refused before five questions have
  been answered, and the resolved profile is now printed before the reports are
  generated, whichever way it was arrived at: no wizard output named it before,
  and a report scored against the RHEL 10 identifiers looks exactly like one
  scored against the generic set.

- **The differential suite's kernel pre-apply control reports a torn capture
  rather than ending the run from an assignment.** The control read each
  parameter out of the pre-apply capture with a bare `reading="$(grep ... | cut
  ...)"`, and under `set -euo pipefail` a parameter the capture holds no line
  for fails the grep, fails the pipeline, and ends the whole suite from that
  assignment: exit 1 with not one check printed, which reads as a finding and is
  not. The capture is built from the same table the control walks, so the two
  coming apart is a fault in the suite rather than in the host; it is now
  reported as a named failure. Counting the missing row as a parameter away
  from target was rejected as the worse answer, because the control would then
  pass on the strength of a reading nobody took. Two further assignments of the same shape are guarded with it: a `jq`
  capture in the rollback reload check, which is reached directly and whose
  `2>/dev/null` would have swallowed the only explanation, and a `pwscore`
  capture whose non-zero exit is the normal case on the path that calls it. That
  one is latent rather than live, because every caller today reaches it from
  inside a command substitution, where `set -e` does not apply unless
  `inherit_errexit` is set, and this project never sets it. The self-test case
  that proves all of this carried one of its own, since it arranges a torn
  capture with a `grep -v`: it is guarded now, and the count of what survives
  the guard is asserted, because an empty capture would be missing every row and
  the assertion below it would still have passed, for a reason that has nothing
  to do with what it claims.

- **`scan --ssh` filed a remote host's findings under the operator's own host
  name.** The scan itself was already remote-correct, because `--ssh` builds an
  `SshExecutor` and every plugin asks the host through it. Only the history key
  was not: the session was identified by reading the **controller's**
  `/etc/hostname` with `std::fs`, so scanning a fleet from one workstation piled
  every remote's findings into the workstation's own row. Anything derived from
  that database read the wrong host: `history trends` and `history regressions`
  reported an invented history for the controller and none at all for the hosts
  actually scanned, and a regression on a remote could be masked by, or falsely
  attributed to, a change on the controller. A remote is now keyed by the target it was
  reached at, the same derivation that scopes checkpoints, rather than by the
  name it reports: `/etc/hostname` is neither unique, since two fresh Rocky
  hosts both answer `localhost.localdomain`, nor stable, since a session that
  could not read it would key the same host differently. A host reached both by
  name and by address therefore gets two rows, which loses continuity but
  corrupts nothing, and is what `batch` has always done. The local key stays the
  host's own name so that history written by earlier releases keeps its rows,
  and an unreadable or empty name there falls back to the same derivation rather
  than to the literal `localhost`, which cannot be told apart from a real
  remote's row. The scheduler daemon writes the same table and derived that key
  separately, by asking the kernel for its nodename and falling back to the
  literal `localhost`, so a machine whose static name and transient name differ,
  or whose `/etc/hostname` cannot be read, held two disjoint histories: each
  side saw no earlier scan, and the daemon's own regression comparison ran on
  half the rows. Both surfaces now share one derivation, which lives beside the
  checkpoint host key. It also reads `/etc/hostname` as `hostname(5)` defines
  it, taking the first line that is neither blank nor a comment, where a
  whole-file trim would have made a commented file's key the name, a newline and
  the comment. `batch` never shared this path and its history is unaffected;
  existing rows are not rewritten, so a database written by an earlier release
  still holds the mixed rows it recorded, and a host the daemon had keyed on a
  transient name keeps those rows under it.

- **Arch hosts were told `PASS_MIN_DAYS` was enforced when no account receives
  it.** `apply` writes the directive into `/etc/login.defs`, and `scan` reported
  no finding for it, but Arch builds shadow with no minimum password age at all:
  `chage` there has no `-m/--mindays`, and `useradd` leaves the field empty
  while honouring `PASS_MAX_DAYS` and `PASS_WARN_AGE` from the same file. One
  `useradd` run taking two of the three directives and dropping the third is
  what rules out a file-reading problem. The scan now asks `chage` whether the
  field exists at all, through the executor so a remote scan asks the remote
  host, and reports the directive as **not enforced** where it does not. The
  value is left in `/etc/login.defs`, because it is already correct and would
  take effect if the build ever gained the field. A probe that cannot be run is
  reported as unchecked rather than as either answer. Affected hosts should
  rely on `pam_pwhistory`, which this plugin also manages, for password reuse.
  Other distributions are unaffected.

- **Arch hosts were told `PASS_MIN_DAYS` was enforced when no account receives
  it.** `apply` writes the directive into `/etc/login.defs`, and `scan` reported
  no finding for it, but Arch builds shadow with no minimum password age at all:
  `chage` there has no `-m/--mindays`, and `useradd` leaves the field empty
  while honouring `PASS_MAX_DAYS` and `PASS_WARN_AGE` from the same file. One
  `useradd` run taking two of the three directives and dropping the third is
  what rules out a file-reading problem. The scan now asks `chage` whether the
  field exists at all, through the executor so a remote scan asks the remote
  host, and reports the directive as **not enforced** where it does not. The
  value is left in `/etc/login.defs`, because it is already correct and would
  take effect if the build ever gained the field. A probe that cannot be run is
  reported as unchecked rather than as either answer. Affected hosts should
  rely on `pam_pwhistory`, which this plugin also manages, for password reuse.
  Other distributions are unaffected.

- **The differential suite declares `PASS_MIN_DAYS` unaskable where shadow has
  no minimum-password-age field**, rather than failing a host for a target it
  cannot reach. `SHADOW_MIN_DAYS` is a second mode signal beside
  `KERNEL_BOOTED`: probed once from `chage --help`, printed in the run header,
  and the expected totals branch on it, so a run asks for 68 checks unbooted
  and 81 booted on such a host against 70 and 83 elsewhere. Both rows are
  declared rather than one, so the totals stay comparable. Arch therefore
  reaches a clean run again now that the product reports the directive
  honestly.

- **The differential test suite can reach a clean run on Arch and on RHEL.**
  Two of its own pre-apply controls could never be satisfied there, so neither
  distribution could be used as a merge gate however often the run was
  repeated. On Arch the login.defs oracle had no reader for `PASS_MIN_DAYS`:
  that shadow build has no minimum-days field at all, so `chage -l` prints no
  such line and `chage --help` offers no `-m`. The row now carries a second
  reader, the `passwd -S` field holding the same setting, consulted only where
  the first comes up empty; the other four distributions go on using the label
  they always used. On RHEL every managed kernel parameter already met its
  target before the apply, so the control correctly refused to certify checks
  that would have passed whether or not the tool had run. A seed now loosens
  one row, `net.ipv4.conf.all.accept_source_route`, before the pre-apply
  capture, and reads it back rather than trusting the write. Where neither
  login.defs reader has a directive, the failure now carries what each of them
  printed, so the cause can be read off the log instead of needing a container.

- **An Arch upgrade no longer replaces the configuration the operator wrote.**
  `package()` installs `config.toml` into `/etc` and the PKGBUILD declared no
  `backup` array, so pacman treated it as an ordinary owned file: a routine
  `pacman -Syu` overwrote it with the shipped default, taking the operator's
  policy exceptions with their reasons, approvers and expiry dates, along with
  any directive overrides, and left no `.pacnew` to recover them from. Nothing
  was printed at any point. The other packagings were never affected, since the
  RPM marks the same path `%config(noreplace)` and the Debian package gets
  conffile handling from debhelper for anything under `/etc`, which is what
  `docs/guide/installation.md` has always promised for all of them.

  The array is declared now, and pacman applies it retroactively: a host
  installed before this release is protected by the upgrade that carries the
  fix, not only by the ones after it. An operator who has edited the file gets a
  `.pacnew` to merge whenever the shipped default changes, exactly as RPM and
  Debian users already do.

- **A rollback no longer reports success for a file whose bytes it never
  restored.** A checkpoint that could not read a file's content stored a row
  identical to one captured metadata-only on purpose: no content, a real mode,
  no link target. Restore re-applied permissions to both and reported success,
  so an operator who asked for a file's contents back was told the rollback
  worked while the contents were whatever the apply had left there. The only
  trace was a warning at capture time that the checkpoint did not keep.

  `FileState` records why a row carries no content, and a rollback of a row
  whose bytes could not be read now restores the permissions and owner, says
  what it could not restore, and exits non-zero. A row with no bytes by design,
  a directory or an account database captured metadata-only so its contents
  never enter the checkpoint database, is unaffected and still a plain success.

  Reached only through a declared directory: a declared file is captured
  strictly and a read failure refuses the capture outright. So the paths at risk
  were the recursed ones, `/etc/pam.d`, `/etc/sysctl.d`, `/etc/audit/rules.d`,
  `/etc/systemd/system` and their kin.

  **Existing checkpoints are unaffected and keep verifying.** The new column is
  added by an idempotent migration, an older row reads as "not recorded" rather
  than as either answer, and the field is hashed into the signature only when
  present, so a checkpoint signed before it existed hashes to what it hashed
  then. `hardener checkpoint show --format json` gains a field.

- **A dry run now warns before PAM hardening can lock every password change on
  the host.** libpwquality's `dictcheck` defaults on and fails closed: with
  `pam_pwquality` in the stack and no cracklib dictionary installed, every
  password change is refused, strong ones included, and the refusal names no
  cause. This tool does not create that condition, but it is what ran
  immediately before the symptom appears, so an operator who hardens PAM and
  then cannot change a password will reasonably blame it.

  `apply --dry-run --plugin pam` reports it at Medium, naming both remedies
  (install `cracklib-dicts` on dnf hosts or `cracklib-runtime` on apt hosts, or
  set `dictcheck = 0`). Medium rather than High on purpose: High blocks the dry
  run, and refusing to preview an otherwise sound hardening run over a missing
  package would be the wrong lever. **The tool will not install a package on
  your behalf.**

  It stays silent unless all three conditions hold, and silent when it cannot
  tell: a stack that does not load `pam_pwquality`, a `dictcheck = 0` already in
  `pwquality.conf`, a dictionary present at either of the two paths
  distributions use, or a probe that failed, each mean nothing is said.

- **Two plugins told you to try again as root for failures root cannot fix.**
  The firewall plugin replaced every `ufw status` failure with the literal
  string "Unable to determine UFW status (permission denied)", discarding
  whatever ufw had actually said, so a ufw whose iptables backend was broken
  reported a privilege problem. It now carries the real error, and the shared
  permission predicate learned the wording ufw actually prints
  (`You need to be root to run this script`), which nothing else in the tree
  emits and which was the only reason the fabricated string had been getting
  away with it.

  The audit plugin returned "permission denied" from the arm that catches a
  failure to spawn `auditctl` at all, and `LocalExecutor` turns a missing
  binary into exactly that failure, so **a host that has never had the audit
  package installed was told that listing its audit rules requires root**. A
  spawn failure is now its own outcome, and whether it is worth a privileged
  retry is decided by asking whether the binary exists rather than assuming.
  Its refusal test also stopped being `stderr.contains("root")`, which matched
  any message naming a path under `/root`.

- **The Rust 1.85 minimum is now declared, so cargo enforces it instead of
  three documents merely asserting it.** The rust badge, `README.md` and
  `docs/contributing/building.md` all stated a 1.85 floor while no `Cargo.toml`
  carried a `rust-version` key, so building on an older toolchain produced
  whatever compiler error the code happened to hit first rather than cargo's
  message naming the required version. It is declared in `[workspace.package]`
  beside the edition that sets it, since edition 2024 stabilised in 1.85, and
  inherited by all eleven members: a workspace key nothing inherits enforces
  nothing, which was confirmed by removing the inheritance from one crate and
  watching it build under a floor every other crate refused. The rust badge is
  now checked against the declared value too, so the three assertions cannot
  drift from it. **The declaration states the intended floor rather than a
  verified one**: nothing builds the tree on 1.85, so code that starts requiring
  a newer release still passes here and in CI, and a CI job on the declared
  version is what would close that.
- **Two README badges were wrong, and regenerating them from their own source
  would have made two others worse.** `scripts/badges/generate.js` is the
  declared source for the badge SVGs and the release procedure regenerates from
  it, but the artefacts had been edited without the source: the generator
  declared version 1.5.0 and tests 1100+ while the committed SVGs read 1.5.1 and
  1191+, so running the documented step would have reverted both. Beside that,
  the AUR badge read 1.5.0 against a 1.5.1 that is already published, and the
  test count was well behind the tree. The generator now declares 1.5.1, 1.5.1
  and 1400+, and the SVGs are regenerated from it. `validate_badges.py` holds
  them together from now on, and additionally compares the `aur` and `version`
  badges against `packaging/PKGBUILD` and `Cargo.toml`, which is the check that
  catches a badge agreeing with its generator about a release both are behind.
- **`hardener scan` no longer reports a PAM directive as set in a file it could
  not read.** Where the PAM stack does not load the module that reads a
  configuration file, the scan reports the directive as unenforced whatever the
  file holds, which is correct and deliberate: the check runs before the value
  is read, because a file nothing consults makes its own value irrelevant. The
  finding then narrated a premise that check had skipped, opening "PAM directive
  'minlen' is set in /etc/security/pwquality.conf", and its impact line said the
  setting "appears configured". One sentence covered four different hosts: one
  whose file sets the directive, one whose file could not be read, one with no
  such file at either layer, and one whose file simply omits it. Only the first
  made the claim true. Reproduced on an unprivileged scan of an Arch host whose
  `/etc/security/pwquality.conf` is mode 0600, where the tool logged the failed
  read and then reported six directives as set in it. Both sentences now describe
  the PAM stack, which is the thing that was actually read, and the remediation
  is unchanged. No verdict, severity or compliance mapping moves; a control that
  failed still fails.
- **A PAM configuration file that cannot be read now says why in the log.** The
  warning printed the path twice and the cause never, so an operator could not
  tell a privilege failure, which a privileged re-run fixes, from an I/O or
  encoding failure, which it does not. The distinction was already computed one
  line above and discarded, while the audit and firewall plugins say "requires
  root" plainly in the same scan.
- **`hardener apply --plugin firewall-hardening` now reports turning the
  firewall on.** Enabling a firewall that was off is the most consequential
  thing this plugin does, taking a host from no firewall to a firewall, and it
  appeared only in the log: the change list named the rules and said nothing
  about the enable that made them mean anything. An operator reading the
  summary, or the desktop's confirmation, was told about two or three rules and
  not about the firewall being switched on. It is now recorded like any other
  change, and a backend that was already enabled is recorded as a skipped
  no-op, consistent with how already-satisfied rules are reported. Nothing
  about what the tool does to a host has changed; this makes the record match
  it. The omission was previously masked by the ufw and firewalld overcounts
  fixed below, which made the totals look right for the wrong reason.
- **`hardener apply --plugin firewall-hardening` no longer reports adding ufw
  rules that were already in force.** The ufw backend read nothing before
  running `ufw allow`, and ufw exits 0 for a rule it already has, so every
  apply recorded every baseline rule as newly added. On the Debian test
  container the second apply printed the same "3 change(s) applied" as the
  first, on a host the first had already hardened, while SSH, PAM and file
  permissions in the same run all correctly reported needing no changes.
  ufw was in fact saying so all along, printing "Skipping adding existing
  rule" in output the backend discarded, and that is now read and recorded as
  a skipped no-op. The default incoming policy is the one rule that cannot
  report its own outcome, because `ufw default deny incoming` prints the same
  line whether or not the policy moved, so it is read from `ufw status
  verbose` before the run instead. Together with the firewalld fix below, all
  three firewall backends now behave as the documented state-aware apply
  describes; nftables already did. Nothing about which traffic is permitted
  has changed. A host whose state cannot be read is treated as unhardened, so
  its rules are applied and reported rather than skipped.
- **`hardener apply --plugin firewall-hardening` no longer reports adding a
  firewalld port or setting a zone target that was already in place.** On
  Fedora, RHEL and openSUSE the backend ran `firewall-cmd --add-port` and
  `--set-target=DROP` without first asking what the zone already held.
  `firewall-cmd` exits 0 either way, printing `ALREADY_ENABLED` for a port that
  is present, so the exit status could not tell an addition from a no-op and
  both were recorded as applied changes on every run. A second apply on the
  Fedora test container printed the same "3 change(s) applied" as the first, on
  a zone the first had already hardened. That count is what the CLI summary and
  the desktop's confirmation both read, so an operator re-running a hardened
  host was told three things changed when nothing had. The backend now reads
  the zone's permanent port list and target before writing, records an
  already-satisfied rule as a skipped no-op, and skips the reload entirely when
  nothing was written, so an already-hardened firewalld host reads "no changes
  needed". Nothing about which traffic is permitted has changed: the port was
  allowed either way, and this is a reporting fix. A zone whose state cannot be
  read is treated as unhardened, so the rules are applied and reported rather
  than skipped on a host the tool cannot see.
- **`hardener apply --dry-run` no longer hides a firewall rule it is leaving
  alone because a policy exception documents it.** An excepted rule was filtered
  out of the "Apply N baseline firewall rules" count and recorded nowhere, so the
  number shrank with nothing anywhere saying why, and once every baseline rule
  was excepted the count reached zero and the line was not emitted at all. A
  preview that would skip four rules, and that `apply` reports as four skipped
  changes, rendered identically to a host whose firewall already matches the
  baseline. The count and the line naming a waived rule are now computed in one
  pass over the baseline, so a rule cannot leave the count without being
  reported. No plugin returns an unconditionally empty exceptions list any more;
  this was the second of the two the 1.5.1 sweep missed.
- **`hardener apply --dry-run` no longer hides a permission path it is leaving
  alone because a policy exception documents it.** The preview honoured the
  exception and then recorded nothing about it, so a host whose only drift was
  excepted previewed as no pending change beside an empty exceptions list, which
  is byte-identical to a host that needs nothing doing. The real `apply` has
  always reported such a path as a skipped change naming the reason, so the dry
  run did not preview what the run it previews would do, and a stale exception
  still suppressing work stayed invisible to the operator reviewing it. The
  1.5.1 sweep that recorded excepted settings across seven sites reached six
  plugins; `[permissions]` received only the struct field it needed in order to
  compile, because its exception check sits in a helper and returns "nothing to
  predict" rather than reaching the `continue` in a loop that sweep read. The
  deviation is now recorded through the same shared helper as the rest, naming
  the mode the path keeps and why, and the exception is honoured in the loop
  where `apply` honours its own.
- **`hardener apply --dry-run` previews the persistent sysctl file the kernel
  apply is about to write.** The plugin's validate path looped over the
  parameters, estimated where the observed value differed from the target and
  returned, so the file
  the whole plugin exists to leave behind was never part of that answer. On a
  host where every parameter already reaches its target the preview was
  therefore empty, and the apply then wrote `/etc/sysctl.d/99-hardener.conf` and
  reported it: an operator on a fully compliant host was told nothing was
  pending and approved a run that put a file into `/etc`. The RHEL test
  container is the one fixture where that shows, because the other four have
  non-empty previews for unrelated reasons that mask the missing line.
  Predicting the write means knowing the content, and the content carries two
  rules that lived inside apply alone: an excepted parameter is written as a
  comment rather than a setting, and the value written is clamped so a host
  already stricter than the baseline keeps its own. Rather than copy either into
  validate, a parameter's plan is now decided once from one observation and
  consumed by the runtime write and by the file alike.
- **`hardener apply --dry-run` previews the firewall boot enable it is about to
  make.** The boot-persistence repair above is performed by `apply` in the arm
  where the firewall was already running, and that arm of the preview asked
  about rules and nothing else, so the preview omitted a line the run would
  write and asked an operator to approve something they were never shown. It is
  not a rare corner: Fedora, RHEL and openSUSE all took that arm in the
  container runs of 2026-07-30. The preview now asks the same question through
  the same classifier `apply` uses, ahead of the rule estimate because that is
  where `apply` pushes it. A unit already wanted at boot is nothing pending,
  because `apply` records that as a skipped no-op and a preview line standing
  for a no-op would be counted into the change count a renderer prints and into
  the fleet's `would_change`. An install state that cannot be read becomes an
  issue for the same reason, at Medium rather than High because failing the dry
  run over it would fail it everywhere a unit has no `[Install]` section.
- **`hardener apply --dry-run` previews the SSH configuration the apply will
  read.** The plugin's validate path parsed the main file alone while scan and
  apply both resolve
  `Include` first, so on the layout Fedora, RHEL and openSUSE ship a main file
  already holding the target previewed no change at all while the apply went on
  to write a fragment. Failing to resolve is now a blocking issue rather than a
  quiet fall back to the main file, because that fall back is precisely the
  reading that was wrong. The crypto directives were previewed by nothing
  whatsoever: validate had no loop over them, so an apply writing three
  cryptographic lists announced none of them beforehand. The preview asks
  `ssh -Q` exactly as the apply does, so both compute the same intersection of
  the allow-list with what the host supports, and a host that cannot answer
  yields an empty intersection which both of them skip. The fragment is named
  once, because an operator approving a run should know a file will appear in
  `/etc`.
- **A kernel parameter this host does not have is no longer previewed as a
  read-only one, and a probe that failed is no longer previewed as absence.**
  Kernel validate wired three answers to two messages and got both wrong. A
  positively confirmed absence arrives carrying a zero mode, and a zero mode has
  no write bit, so a parameter this kernel does not carry was announced "is
  read-only" at High, which blocks the dry run; a probe that could not be
  determined announced "does not exist on this kernel" at Low, which does not.
  The missing parameter failed the run for the wrong reason and the unreadable
  one passed it. Absence is now answered before the mode is consulted and stays
  Low, since `apply` cannot set a parameter the kernel does not have and there
  is nothing for an operator to fix; the failed probe becomes a High issue
  carrying its reason, because the preview cannot describe what apply would do.
  `kernel.yama.ptrace_scope` is the ordinary case rather than a theoretical one,
  being absent on any kernel built without that LSM. The read-only wording is
  kept and is now reachable only for a parameter that is present with no write
  bit on its inode.
- **`hardener scan` no longer reports a critical permission check as clean on a
  distribution that keeps the file under `/usr/etc`.** Measured on the openSUSE
  test container: `/etc/sudoers` does not exist there, `/usr/etc/sudoers` does, at
  mode **0444**, and the directive requires **0440** exactly at Critical severity.
  The file in force is therefore world readable, which discloses the sudo policy,
  and the plugin reported **neither a finding nor an unchecked check**, because a
  confirmed absence from `/etc` was treated as nothing to report. A Critical
  severity check was passing on evidence nobody had collected. The permissions
  plugin now consults the same vendor layer the ssh and pam plugins already read,
  and reports what it finds there. The mechanism differs from theirs because this
  plugin audits modes rather than content: where those two read the contents of
  whichever copy is in force, this one takes the `/usr/etc` counterpart of a path
  confirmed absent from `/etc` and probes that counterpart's mode. Only paths under
  `/etc` have a counterpart at all, so `/root` and `/boot` are unaffected.
  **The vendor file is never written.** The finding names `/usr/etc/sudoers` and its
  remediation is a copy into `/etc` at the required mode, which is where a
  distribution layering its configuration expects a deviation to be stated, and
  which survives the next package update where editing the vendor file in place
  would not. The finding is keyed on the `/etc` path, so the report, the
  deduplication between a path's finding and its unchecked entry, and any
  compliance mappings the path carries all resolve it by the identifier they
  already ask for. `/etc/sudoers` carried no compliance mapping in this tool when this
  entry was written, so no framework report changed for the measured case; it
  and `/etc/sudoers.d` gained one later (issue #39). The permission paths
  carrying one at the time were `/etc/passwd`, `/etc/shadow`, `/etc/group`,
  `/etc/gshadow` and
  `/etc/ssh`. A policy exception written for the `/etc` path still annotates the
  finding, matched against the vendor copy's mode because that is the mode in
  force.
  **`apply` is unchanged, and so is the preview:** apply does nothing for a path
  absent from `/etc`, so `apply --dry-run` still reports no pending change for a
  vendor violation, and `scan` is the command that tells you about it. A path absent
  from both layers is still nothing to report, which is what `/etc/gshadow` reads on
  that same container, and a vendor path whose existence or mode cannot be read is
  reported as unchecked rather than as absence.

- **A kernel parameter that could not be read is no longer a compliance pass.**
  The scan judged the value it read and said nothing at all when the read
  failed, under a comment asserting a single cause it could not establish:
  reading `/proc/sys` fails for a kernel that does not carry the parameter, for
  a read an LSM or DAC refuses, for a `/proc` mounted `subset=pid` or not
  mounted at all, and over SSH for any failed command or dropped channel. All of
  it became the same silence. `coverage()` declares all eighteen parameters
  assessed and the report generator passes an assessed control on the mere
  absence of a finding, so a host whose ASLR value was never read rendered CIS
  1.5.1 as a Pass. Each unreadable parameter now leaves an unchecked entry
  carrying that parameter's own compliance mappings, which is what holds those
  controls at Manual Review, and the other seventeen keep their verdicts. Its
  own mappings rather than the plugin's whole coverage, deliberately: an
  unreadable `sysctl.d` file says nothing about any parameter, while an
  unreadable `/proc/sys` entry says nothing about exactly one. Whether a
  privileged re-run would reach it is derived from the failure rather than
  asserted, since a refused read is what root fixes and a parameter this kernel
  does not carry is not.

- **A permission path whose probe failed is no longer treated as a path that is
  absent.** `path_exists` has three outcomes by contract, and two callers in the
  permissions plugin collapsed them behind `unwrap_or(false)`, one of them under
  a comment calling the error "not an error". In validate the consequence was a
  preview that omitted a Critical path entirely, so an operator read a dry run,
  saw nothing about `/etc/shadow` and approved an apply whose scope they were
  never shown; it is now reported at High with the reason the probe gave, which
  is the first issue this plugin's validate can raise. In apply the consequence
  was quieter and worse: returning nothing recorded no change at all, and an
  omitted change cannot be a failed one, so the run reported success and the
  change list, which is the operator's record of what was hardened, held nothing
  for the path, indistinguishable from a host that was already correct. It is
  now a failed change carrying the probe's error, so the remaining paths are
  still hardened and the summary still says something went wrong. A confirmed
  absence still skips silently in both.

- **`auditd` enabled for this boot only is no longer read as enabled at boot.**
  `systemctl is-enabled` was judged on its exit status, and the exit status is
  not the answer: `static` and `indirect` each print their own word and exit 0,
  and so does `enabled-runtime`, which is an enablement held in
  `/run/systemd/system` that the next boot discards. The consequence ran through
  all three callers in the same direction, so scan reported a compliance the
  host did not have, validate previewed no change, and apply skipped the
  `systemctl enable` that would have made it true. Only the exact word `enabled`
  is now read as a permanent enablement. Everything else is not enabled, which
  is the safe direction: at worst it costs an enable attempt on a unit that
  cannot be enabled, recorded honestly as a failed change, where the other
  direction costs an operator their audit trail in silence. The services plugin
  asks systemd the same question and keeps the exit status deliberately, because
  a static unit reaches its unconditional mask only through that reading and
  taking the word there would leave a startable unit unmasked; its site now says
  so rather than looking like the same defect unfixed.

- **A configuration file is created in a directory that exists.** `write_file`
  lands content through a temporary file in the target directory, so it cannot
  create a missing parent. On the RHEL family `/etc/sysctl.d` belongs to
  systemd-udev rather than to systemd, so an install carrying systemd without it
  has no such directory, and the kernel plugin's apply reported "Failed to write
  file /etc/sysctl.d/99-hardener.conf" with no cause while kernel hardening
  never survived a reboot. The same gap sat behind every PAM write, where a host
  without the pam package has no `/etc/security`. Both now ensure the parent
  first, and the ordering is the subtle half: the creation runs **above** the
  checkpoint, because the checkpoint captures the directory, an absent path is
  stored with a zero mode, and a rollback reads a zero mode as "remove this", so
  a directory created after the capture would have turned a clean rollback into
  a refusal on exactly the hosts the fix is for. The audit plugin already
  created its rules directory but took its checkpoint first, which is that same
  defect in its ordering and the one instance whose rollback had no backstop;
  its installed-check moves above both, so a host with no audit package is
  neither given a stray directory nor checkpointed before being left alone. The
  four private copies of probe-then-mkdir are now one `ensure_directory` in the
  plugins crate. The comments claiming that no apply can create an undeletable
  path are corrected rather than left false, and every entry stays in that list.

- **A backup copy keeps the file's mode and does not follow a symlink.** Three
  plugins copy a configuration file before rewriting it, and all three asked
  `cp` the same question with three different answers: pam passed no flags, ssh
  passed `-p`, audit passed `--no-dereference`. Each was losing exactly what the
  other two kept, so there was no correct copy in the tree to copy from. A copy
  taken without `-p` carries none of the source's mode, ownership or timestamps,
  which matters most on the audit rules file, whose 0640 exists precisely so
  that the map of every path and syscall the host watches is not readable by
  everyone. A copy taken without `--no-dereference` follows a link and records
  the target, so a config that is a link elsewhere is backed up as some other
  file and the object about to be overwritten has no backup at all, which is
  likeliest at the ssh site on a host managed by configuration management.
  **Behaviour change worth stating:** `cp -p` exits non-zero when it cannot
  preserve ownership, which an unprivileged copy of a root-owned file cannot,
  and all three sites check the exit status and abort, so a non-root run now
  refuses at the backup rather than producing a copy that is not one. That is
  the fail-closed direction, and apply runs as root.

- **A configuration file this tool creates arrives at 0644 rather than 0600.**
  `update_file_atomically` stages content in a temporary file, which is right
  for a temporary file and wrong for the configuration file it becomes, and it
  only ever put a mode back where there was an original to restore. A file that
  did not exist therefore arrived at 0600 silently, and at 0600 the
  ordinary-user tools that read these files cannot: `pwscore` and `pwmake` fall
  back to their built-in defaults without saying so, which is a configuration
  that appears to apply and does not. 0644 is not a guess. It is what the
  distributions ship and what the remote path already produced, since
  `SshExecutor` writes through `tee` and a remote create lands 0644 under the
  standard umask, so one operation behaved differently depending on where it ran
  and nobody had recorded that divergence. The mode is set explicitly rather
  than left to the umask, because a hardening tool whose output depends on the
  shell it was launched from cannot be reasoned about, and it is set before the
  rename, so the target never exists at 0600 for even an instant.

- **The candidate `sshd_config` is cleaned up on the host it was staged on.**
  Validation stages a candidate, runs `sshd -t` against it and removes it. The
  staging and the check went through the executor, so on a remote target they
  happened there, while the removal was a bare local filesystem call that always
  ran on the controller. Every remote apply therefore left a complete copy of
  the incoming configuration in the target's `/tmp`, on the host it had just
  finished hardening, and asked the controller to delete a path of its own it
  had never written. The rejection path is the worse of the two, because a
  candidate the daemon refused is exactly the content an operator would least
  like left readable somewhere. The removal now goes through the executor like
  the three deletions already in this tree, cleanup stays best-effort so a
  failure to tidy up cannot mask the validation result, and both failure shapes
  are reported. The candidate also states 0600 for itself rather than inheriting
  the created-file 0644 above, which would otherwise have left a predictable
  filename in a world-writable directory holding the configuration about to be
  applied.

- **A second SSH apply no longer hands the host back to the drop-in it was
  hardened against.** The apply path asked whether anything *other than this
  tool's own fragment* overrode the main configuration, and read the empty
  answer as "nothing overrides it". Those stopped being the same question the
  moment the fragment existed. On Fedora and RHEL the first apply routes
  `X11Forwarding` to `00-hardener.conf` because `50-redhat.conf` outranks
  `sshd_config`; the second apply then found its own fragment supplying the
  value, discarded it, saw nothing left, wrote the directive into `sshd_config`
  where `50-redhat.conf` still beats it, and pruned the fragment that was
  holding the host. The run reported success while the host went from hardened
  back to unhardened, and because the scheduler applies on a cadence, a fleet
  host would do exactly that on its second scheduled run and report success
  every time. The question that decides where a directive belongs is now what
  would win if the fragment were not there. The same conflation reached the
  remote-root lockout guard through a different variable: a value the fragment
  alone supplied counted as "already safe enough", and every branch reaching
  that conclusion falls through to a rewrite of the fragment built from the
  directives that did need writing, so a second apply over a root session
  rewrote it without `PermitRootLogin` and handed a vendor-layer host back to
  the vendor's `yes`. Such a value is now carried into the rewrite; a fragment
  the file underneath has made genuinely redundant is still pruned.

- **A rollback command the host refused is no longer reported as a restore that
  worked.** Rollback issues `rm`, `chmod` and `chown` through the executor and
  none of the three looked at whether the command did anything.
  `execute_command` returns `Ok` for a process that started and exited non-zero,
  so all three inspected only the half of the answer that reports the command
  never starting. A removal blocked by a read-only mount or an unwritable parent
  directory came back successful, so the operator was told the host was back at
  its checkpoint while the file the apply had created was still there, still
  hardening the host they were trying to undo. The metadata half is worse for
  being anticipated: the design already expects a remote restore by a user who
  does not own the target to degrade to content only, and that degradation is
  exactly a command that runs and is refused, so the one failure the design
  expects was the one it could not see. For a rollback that puts `/etc/shadow`
  back, the difference between the recorded mode and whatever the file happens
  to carry is the whole point of recording it. All three now go through one
  function that runs the command and describes why it did not happen, and a
  refusal that prints nothing on stderr is reported by its exit status rather
  than as an empty string.

- **Rolling a remote host back restores the MAC mode that host recorded, not the
  controller's.** The rollback restored the target's files through the executor
  and then read `/etc/selinux/config` off the controller with a bare local
  filesystem call to decide what mode to put the target in, while every other
  file operation in that function goes through the executor. On a controller
  without that file the read failed, the failure folded into "no mode", and the
  default turned it into enforcing: three ways to be wrong stacked in one
  expression, and the outcome looked identical to a correct restore. The read
  now goes through the executor and its three outcomes are kept apart. A mode
  that was read is applied. A configuration confirmed absent means the target is
  not an SELinux host, which is what an AppArmor host looks like, and the
  AppArmor reload follows. A file that exists and could not be read, or that
  names no mode, leaves the running system alone and says so, because enforcing
  a mode nobody read is not restoring one; the file the rollback just put back
  still governs the next boot either way. Found in the same twenty lines:
  `setenforce`'s exit status was never checked, so `setenforce: SELinux is
  disabled` was logged as "SELinux policy reloaded" and, because the branch was
  chosen on that result, the AppArmor reload beside it was never attempted. On
  an ordinary Debian carrying `policycoreutils`, the rollback reloaded nothing
  and reported success.

- **Asking whether a command is installed works on a host without `which`.** The
  probe ran `which`, which is a separate package that Fedora, RHEL and openSUSE
  do not install, so on those three every question about every command came back
  as an error rather than as an answer and each caller turned that error into
  whatever it does with a failure. Service minimisation aborted its entire
  validate, and the firewall plugin fared worse: all three backend probes ask
  the same question, and the first error aborted backend classification before
  any backend was considered. Both audit paths and the AppArmor probe ask it
  too. `command -v` replaces it, because a shell is the one thing a host running
  this tool is guaranteed to have. It runs under `sh` with the program name
  passed as a positional argument rather than spliced into the script, so a name
  carrying shell metacharacters cannot alter what runs, and its answer is
  required to be an absolute path, since `command -v` also reports builtins and
  shell functions that this executor cannot spawn. The probe existed in two
  copies, one per executor, and is now one provided method on the trait, each
  executor still routing through its own `execute_command` so the probe runs on
  whichever host that executor targets.

- **Three configuration sections were validated by nothing.** `validate_config`
  named five plugin sections in five separate calls and left `[audit]`, `[mac]`
  and `[services]` out. The omission was invisible because the only code
  mentioning those three read the `custom_directives` table removed below; with
  that gone, their `directives` maps were checked by nothing at all, neither the
  key check that exists to stop path traversal through the kernel plugin's
  sysctl rewrite nor the universal shell metacharacter check. The configuration
  reference has been promising the opposite for as long as the gap existed, so
  the documentation was right and the code was wrong and nothing there needed
  changing. No unvalidated value reaches plugin code today, because none of the
  three reads a directive yet, which is exactly why it was worth fixing: a
  validation layer that is only correct while its consumers stay unwritten is
  not defence in depth. The five calls are now one table of eight rows, since a
  section absent from a list of separate calls is not validated leniently, it is
  not validated at all.

- **A plugin registry failure passes no compliance control.**
  `flatten_persisted_scans` resolved plugin metadata with a call that folded an
  error into an empty list, and an empty list is indistinguishable from a build
  that registers no plugins. Both loops beneath it are driven by that list, so
  the unchecked list came back holding only what the results themselves carried,
  and the generator passes any control it finds neither failed nor unchecked:
  every control the engine covers would have reported Pass on evidence nobody
  collected. The path is unreachable as the code stands, since the registry is
  built and read inside one expression and nothing else can hold the lock; it
  becomes reachable the moment that registry is hoisted to a shared `OnceLock`,
  which is a natural thing to do to a function that builds eight plugins on
  every report. It was also the only such call in production that did not
  propagate its error. The failure now takes the shape this module already uses
  for every other reason a plugin produced no evidence: an unchecked entry
  carrying declared coverage, which routes those controls to manual review.

- **A checkpoint can now record a symlink, so `systemctl disable` and
  `systemctl mask` are undoable for the first time.** `file_metadata` follows a
  link, so capturing `/etc/systemd/system` stored the *contents of the packaged
  unit files* its enablement links point at. Restoring that meant writing those
  bytes back through the link into `/usr/lib/systemd/system`, and chmod and chown
  follow a link just as readily, so the rollback allowlist refused the path. The
  result was that service enable, disable and mask state has never been
  recoverable on any distribution: rollback either skipped those entries or, until
  the fix above, abandoned the whole run over them.
  `FileState` gained a link target, `file_states` gained a `link_target` column,
  and a captured link is now restored by recreating the link rather than by
  writing through it, so nothing outside the allowlist is touched and the
  allowlist question becomes the link's own path. A path that is a link to a
  directory is recorded as a link instead of being walked into, which had captured
  the target directory's files under paths that resolved back through it.
  **Existing checkpoints keep working.** The new column reads back as NULL for
  them, which means "not a symlink" and restores exactly as before, and the
  signature digest includes the target only when one is present, so a checkpoint
  signed before this release still verifies.

- **`hardener rollback` now recreates a directory that was removed after the
  checkpoint, which is what `systemctl disable` leaves behind.** Recording a
  symlink, above, made the enablement link storable; placing one whose directory
  had gone was still impossible. `systemctl disable` removes the enablement
  symlink and then the `*.target.wants` directory it emptied, which is the
  ordinary case for a service that is the only thing wanting its target, and a
  rollback restored one recorded path at a time without creating anything on the
  way. Measured on all five test distributions: rollback of a
  `service-minimisation-pre-apply` checkpoint exited 1 with exactly two failures
  per host, `chmod: cannot access
  '/etc/systemd/system/bluetooth.target.wants'` and `ln: failed to create
  symbolic link ...: No such file or directory`, while a sibling link in the
  surviving `/etc/systemd/system` came back in the same run. Both sites now
  create the directory they need first, independently of each other: the
  directory's own row and the link's parent, each probed before any `mkdir -p`
  so a directory already present is never written to. A row is treated as a
  directory by the file-type bit in its recorded mode, never by the absence of
  content: the permissions plugin checkpoints `/etc/passwd`, `/etc/shadow`,
  `/etc/gshadow` and `/etc/sudoers` metadata-only, deliberately, so that no
  password file's contents reach the checkpoint database, and those rows are
  content-less too. Restoring one whose file had since been removed must not put
  a directory named `/etc/shadow` in its place; it reports that it could not
  restore the path, which is the honest answer for a checkpoint holding nothing
  to rebuild the file from. Checkpoints written before capture recorded the type
  bit store a directory as bare permission bits and are unaffected, restoring
  exactly as before.

- **`systemctl mask` is now recorded well enough to be reversed.** The services
  plugin's pre-apply checkpoint declared only the directory a mask link lands
  in, and a recursive capture emits one row for that directory and one for each
  child that is there when it runs, so the link, which by definition is not
  there yet, was carried by no row at all. Rollback walks only the rows a
  checkpoint holds and has no sweep for anything else, so the mask survived it:
  the state was recorded well enough to describe and not well enough to reverse.
  Each masked unit's path is now named to the checkpoint the way the kernel and
  ssh plugins already name the files their own applies create, and an absent
  declared path is stored with a zero mode that the restore reads as an
  instruction to remove what is there, so the existing mechanism does the work
  and nothing new deletes anything. Only the units the host actually has
  installed contribute a path, because that directory is also where an
  administrator's own unit overrides live.

- **`hardener rollback` now removes the `/dev/null` symlink `systemctl mask`
  leaves behind, rather than refusing it.** The services plugin declares each
  masked unit's path to its pre-apply checkpoint, and a path absent at capture is
  stored with a zero mode meaning "remove on restore", so the row that undoes a
  mask was present and correct. The restore refused it: the guard that stops a
  rollback writing captured content *through* a symlink asks what the path
  resolves to now, and at rollback time the path is the mask link, which resolves
  to `/dev/null`, outside every allowlist. Measured in a container:
  `[skipped] /etc/systemd/system/bluetooth.service`, "Rollback symlink
  /etc/systemd/system/bluetooth.service resolves outside allowed directories",
  and the mask outlived the rollback meant to undo it. A row recorded absent is
  restored by `rm -f` on the path, which unlinks the entry itself and follows
  nothing, so it now carries the same exemption a recorded symlink already had,
  for the same reason: the write lands on that path and nowhere else. The
  exemption is deliberately narrow, keyed on what the row records rather than on
  what stands at the path. A row carrying content is still refused when its path
  is now a link out of bounds, because that write would go through the link, and
  so is a directory row, whose `chmod` and `chown` follow one just as readily.
  The paths a rollback may never delete are unaffected: that rule is enforced
  after this guard, and a protected path recorded as absent is still probed and
  still never removed.

- **Rolling back an audit apply now restores the compiled rule set auditd
  actually loads, instead of leaving the hardening in force at the next boot.**
  `apply --plugin audit-rules` writes `/etc/audit/rules.d/hardening.rules` and
  then runs `augenrules --load`, which compiles everything in `rules.d` into
  `/etc/audit/audit.rules` and saves the previous compiled copy as
  `/etc/audit/audit.rules.prev`. Neither of those two lives in `rules.d`, so the
  recursive capture of that directory never reached them, and the pre-apply
  checkpoint named neither. Measured on all five test distributions:
  `/etc/audit/audit.rules` went from 5 lines to 30 on Arch and from 6 to 31 on
  Debian, Fedora, RHEL and openSUSE during the apply, and read **exactly the
  same after a rollback that reported success**, so the rollback removed the
  source file and left the compiled output auditd reads at start-up. The `.prev`
  file was created by the apply and survived the rollback on Arch, Debian,
  Fedora and RHEL; openSUSE's `augenrules` writes no `.prev`, and the gap was
  present there too. Both paths are now declared to the checkpoint alongside the
  three that were already there, which handles the two cases separately:
  `audit.rules` exists before the apply on every host measured, so it is
  captured with its content and restored to its pre-apply bytes, while `.prev`
  usually does not exist, so it is stored absent and removed, and an
  administrator's own earlier copy is captured and restored instead.
  Re-running `augenrules` after the restore was considered and rejected: it
  would load rules as a side effect of an undo, it fails in exactly the
  environments where the apply already fails, and it does nothing about `.prev`.
  **The rollback returns the persistent state only.** Rules already loaded into
  the running kernel stay loaded until a reload or a reboot, which is the same
  limit the kernel plugin's rollback has always had with runtime sysctl values.

- **`hardener rollback` no longer refuses to restore anything because one file
  in the checkpoint cannot be restored.** Measured on the five test
  distributions: four of them failed rollback outright, restoring nothing, with
  `Rollback aborted: symlink /etc/systemd/system/autovt@.service resolves
  outside allowed directories`. The services plugin declares
  `/etc/systemd/system` so a checkpoint captures what a distribution ships
  there, including stock unit symlinks pointing into the package-owned
  `/usr/lib/systemd/system`. Refusing to write a captured copy through such a
  link is correct and unchanged: it would overwrite a packaged unit file. What
  was wrong is what happened next. The pre-validation pass returned an error on
  the first such path and abandoned the whole rollback, while the restore pass
  had always recorded the identical condition as one skipped file, so two copies
  of one guard disagreed and the fatal copy ran first. They are now one
  definition. A refused path is skipped with its reason named in the result, the
  rollback restores everything in bounds, and it reports failure so the exit code
  is non-zero. A checkpoint in which no path at all may be restored is still an
  error, and still leaves no pre-rollback snapshot behind.

- **A configuration file that is not there is no longer reported as a malformed
  one, and no longer fails the dry run.** PAM's validate probed
  `/etc/security/pwquality.conf` and `/etc/login.defs` with `file_metadata` and
  read `is_file` alone. That field is false both for a file which is absent and
  for a directory standing where a file should, because a positively confirmed
  absence is reported as existing-false with is-file-false, so both states
  rendered as "exists but is not a regular file" at High severity, which fails
  `apply --dry-run`. Measured on the five test distributions: three of them do
  not keep `pwquality.conf` under `/etc` and openSUSE keeps `login.defs` under
  `/usr/etc`, so the run called a file malformed on every host that merely kept
  it somewhere else. The probe is removed rather than corrected: the layered read
  beside it already answers the same question across both configuration layers
  with three outcomes, previewing an absent file's directives as "currently not
  set" for apply to create, and naming any file that exists but cannot be read.

- **A dry run no longer counts a check it could not make as a pending change.**
  `hardener apply --dry-run` prints "N change(s) to apply" from the plugin's
  list of pending changes, and `hardener batch --dry-run` sums that same list
  into the fleet's `would_change` total. The PAM plugin put a line there for
  every directive whose configuration file it could not read, and the firewall
  plugin put one there when the live ruleset could not be read without root, so
  a host on which the tool will attempt no write at all was previewed as six
  changes, or as one. Both now report the limitation as a validation issue,
  which the terminal already prints beneath the count and the desktop already
  renders, so nothing an operator was told disappears. The PAM issue is High,
  matching what apply does with the same host: it refuses to rewrite a file
  whose contents it could not see, records the refusal as a failed change and
  exits non-zero, so an unprivileged dry run against a root-only
  `/etc/security/*.conf` now fails instead of reporting a clean nothing-to-do.
  The firewall issue is Medium, because a privileged apply reads the ruleset
  and succeeds: the limit is on what an unprivileged preview can see, not on
  the run.

- **The kernel plugin no longer writes a host's stricter sysctl back down to
  the baseline, at runtime or at the next boot.** All eighteen parameters were
  compared for equality, which has no direction. A host with
  `kernel.yama.ptrace_scope = 3`, which forbids `ptrace` outright, was reported
  as violating a baseline of 2 and written down to 2; the same held for
  `net.ipv4.tcp_syncookies = 2`. The persistent half was worse than the runtime
  half: `/etc/sysctl.d/99-hardener.conf` was written with the plain baseline for
  every parameter, outside the check that skipped an already-compliant runtime
  write, so even where the runtime value was left alone the file restored the
  looser value at the next boot. Both now write the stricter of the target and
  what the host already runs.

  Three parameters needed more than a direction, because their strictness is
  not what their integer says. `net.ipv4.conf.all.rp_filter` and its `default`
  twin rank strict mode `1` above loose mode `2` above off `0`, so the
  strongest value is the middle number and no numeric direction can express it.
  `fs.suid_dumpable` ranks `0` above `2` above `1` for the same reason.

  **Behaviour change worth noting:** a `[kernel]` directive override in
  `config.toml` is now clamped tighten-only, as `[pam]` and `[ssh]` are, so
  `kernel.kptr_restrict = "0"` yields 2. `[permissions]` is now the only plugin
  where an override is applied as given. Record a deliberate deviation as a
  policy exception, which the report labels.

- **The SSH plugin no longer writes a host's stricter setting back up to the
  baseline.** `MaxAuthTries`, `ClientAliveInterval` and `ClientAliveCountMax`
  were compared for equality, which has no direction, so a host allowing two
  authentication attempts against a baseline of three counted as violating and
  apply wrote the three over it, through the drop-in that sshd reads first.
  Measured on a mock host: `MaxAuthTries 2`, `ClientAliveInterval 60` and
  `ClientAliveCountMax 1` were all reported as findings and all three were
  loosened by an apply that reported success. This is the same defect that was
  fixed in the PAM plugin below, in a second plugin, and rather than copy the
  rule a third time the comparison now has one definition that pam, ssh and
  kernel share. `ClientAliveInterval 0` stops sshd probing an idle client at
  all, so zero is treated as the loosest value that setting has rather than the
  smallest; `MaxAuthTries 0` and `ClientAliveCountMax 0` really are the strict
  end and are honoured as such. `PermitRootLogin` is now ordered explicitly
  (`no` over `forced-commands-only` over `prohibit-password` over `yes`, with
  `without-password` ranking alongside the modern spelling of the same
  setting), which replaces a hand-written list that expressed the same ordering
  only for the remote-root lockout guard. **Behaviour change worth noting:** an
  `[ssh]` directive override in `config.toml` is now clamped tighten-only, as
  `[pam]` already was, so `MaxAuthTries = "10"` yields 3 and
  `X11Forwarding = "yes"` yields `no`; record a deliberate deviation as a policy
  exception instead, which the report labels rather than silently lowering the
  bar.

- **`apply` no longer makes a host less secure than it found it.** Nine of the
  eleven PAM directives compared for equality, so any value other than the
  baseline counted as a violation, stricter ones included, and apply then wrote
  the baseline over it. Measured on a mock host: `PASS_MAX_DAYS 30`,
  `PASS_MIN_DAYS 7` and `PASS_WARN_AGE 14` came out of an apply as `90`, `1`
  and `7`, relaxing a 30-day password expiry to 90 days while reporting
  success. The same held for `minlen`, the four credit settings and
  `maxrepeat`. The no-loosen rule and the machinery for it already existed and
  had been applied to shadow permissions, `PermitRootLogin` and the
  faillock/pwhistory thresholds; these nine were never swept into it. Every PAM
  directive now carries a direction, apply writes the stricter of the baseline
  and the host's own value, and the direction-less comparison has been removed
  outright so a directive added later cannot be given one. `maxrepeat = 0` is
  treated as the check being switched off rather than as the strictest possible
  value. **Behaviour change worth noting:** a `[pam]` directive override in
  `config.toml` is now clamped tighten-only like `deny` and `remember` always
  were, so an override that loosens the baseline no longer takes effect; record
  a deliberate deviation as a policy exception instead.

- **A PAM configuration file no module reads is no longer reported as the
  host's policy.** `/etc/security/pwquality.conf` is consumed by
  `pam_pwquality.so` and by nothing else, and the plugin never checked that the
  module was in the stack: it read the file, found `minlen = 14`, and passed the
  control. A host whose stack does not load the module enforces no minimum
  length at all, and `minlen` alone carries mappings to CIS, STIG
  RHEL-08-020230, NIST IA-5(1)(a), 800-171 3.5.7, ISO 27001, SOC 2 and FedRAMP,
  so the silent pass was seven frameworks wide. `faillock.conf` and
  `pwhistory.conf` had the same gap. `scan` now reads
  `/etc/pam.d/{system-auth,password-auth,common-*}` and reports every directive
  in an unread file as not enforced, naming the module to add;
  `apply` writes the file but records the missing module as a failed change; and
  `apply --dry-run` raises it as a High issue, so the preview and the apply
  reach the same verdict. Absence is concluded only from a stack file that was
  actually read: an unreadable stack, or a distribution whose stack layout this
  tool does not recognise, is reported unchecked instead. `/etc/login.defs` is
  unaffected, since shadow-utils reads it with no module loaded.
  Measured on a stock Arch workstation: `/etc/pam.d/system-auth` loads
  `pam_faillock.so` four times and `pam_pwquality.so` not at all,
  `libpwquality` is not installed, and `/etc/security/pwquality.conf` is 0600.
  A privileged scan there used to read that file and pass six controls on it.
  `pam_pwhistory.so` is present on disk but likewise absent from the stack, so
  `remember` was passing the same way. Measured again across the five
  distribution images the project tests against: **three of the five do not
  load `pam_pwquality.so`** (Arch, Debian and openSUSE; Fedora and Rocky do),
  so six password-quality directives were passing on three of five images. The
  differential suite gained a check that asks the stack and holds it against
  the tool's own verdict, and the two now agree on all five.
- **The unchecked roll-up no longer tells an operator to re-run with sudo for
  a check sudo cannot reach.** Every check a scan could not evaluate was
  summarised as needing root, in four separate renderers that had each written
  their own sentence: the scan footer, the per-plugin note, the per-host batch
  line and the report wizard. Privilege is only one of the causes. A plugin
  disabled in the configuration, a path on a filesystem with no POSIX
  permission bits, a service list that could not be read and a probe that
  failed for its own reasons all land in the same list, and none of them
  improves with root; a container already running as root printed
  `1 check(s) require root`. `UncheckedCheck` now carries
  `unchecked_needs_privilege`, set by the producer that knows, and one shared
  `unchecked_summary` builds the line for all four renderers. Sudo is offered
  when every entry wants it, withheld when none does, and a mixed run says how
  many of the total root would reach. A scan persisted before the field existed
  reads as claiming nothing rather than as promising a remedy. The desktop's
  score hero and findings tab had the same two copies of the claim and a
  "Run with sudo" button offered whatever the cause; both now share one honesty
  line, and the button appears only when a privileged re-run would reach
  something. Measured on a developer workstation: 33 unchecked checks, 32 of
  them privilege-blocked and one a `/boot` on vfat that no privilege can give
  POSIX permission bits.

- **`batch apply --dry-run` and `apply --dry-run` no longer disagree about
  whether a host failed.** The single-host dry run fails on Critical and High
  validation issues only, treating anything lower as advisory so a note cannot
  become a non-zero exit. The fleet path instead counted every host whose report
  carried any issue at all, and that count feeds the exit code, so one host and
  one report exited 0 through `apply --dry-run` and 1 through
  `batch apply --dry-run`. A CI gate built on the fleet verb therefore failed on
  advisory notes. The rule now has one definition, `ValidationReport::
  has_blocking_issue`, which both paths call. `validation_report_is_valid` is
  unchanged and still means "this report has something to say"; it is what the
  text renderer's marker reads.

- **`apply --dry-run` reports layer drift, which only `scan` did.** The preview
  an operator reads before applying listed the directives that would change and
  said nothing about masked keys, so a host whose vendor settings had already
  reverted previewed identically to one whose had not. Drift is reported as a
  Medium validation issue, not as an estimated change: `apply` does not import
  keys an existing `/etc` file omits, so listing it as a pending change would
  inflate the change count and promise a write that never happens. Medium is
  advisory, so a dry run still exits zero; only Critical and High fail it.

- **Layer drift is reported for every layered PAM configuration file, not only
  `/etc/login.defs`.** The whole-file override belongs to the layering, not to
  one path, so a hand-rolled `/etc/security/pwquality.conf` masks its
  `/usr/etc` counterpart exactly as `/etc/login.defs` does. The check was
  wired to `login.defs` alone, so masked password-quality, lockout and
  reuse-prevention settings were reported nowhere and the host scanned clean
  while running those modules on their built-in defaults.
  `/etc/security/{pwquality,faillock,pwhistory}.conf` are now checked too, each
  with its own Medium finding (`pam-pwquality-conf-masked-keys`,
  `pam-faillock-conf-masked-keys`, `pam-pwhistory-conf-masked-keys`) naming the
  keys that file hides. `pam-login-defs-masked-keys` is unchanged.

- **Configuration layered across `/etc` and `/usr/etc` is read from the layer
  that supplies it.** openSUSE Leap 15.6+, Tumbleweed and MicroOS ship vendor
  configuration under `/usr/etc` and reserve `/etc` for administrator
  overrides, and Fedora is moving the same way. The tool read `/etc` only, so
  on such a host every directive the vendor set read as unset: an unprivileged
  scan reported findings against a host that was already compliant, and apply
  wrote a short `/etc` file that silenced the rest. Both the SSH and PAM
  plugins now resolve the file the system actually obeys. `/usr/etc` is
  consulted only on absence positively confirmed at `/etc`, so a root-only
  `/etc` file that cannot be read is never answered with the vendor copy's
  values.
- **SSH hardening is written where sshd will actually read it.** Fedora and
  RHEL ship `/etc/ssh/sshd_config.d/50-redhat.conf`, which sets
  `X11Forwarding yes`, and sshd takes the **first** value it obtains, so the
  distribution's fragment beat everything the tool wrote to the main file and
  the host was left unhardened while the tool reported success. Hardening now
  goes to `/etc/ssh/sshd_config.d/00-hardener.conf`, which sorts before what
  distributions ship, and the precedence is verified after writing by
  re-resolving the configuration rather than assumed from the filename.
- **A vendor configuration file is copied into `/etc` before it is edited.**
  Where the setting being hardened lives in a `/usr/etc` file, the whole file
  is carried over first and the managed directives edited into that copy, so
  nothing the distribution set is lost. 1.5.1 refused the write instead, which
  was honest and left the host unhardened. The copy is given the vendor file's
  own permissions rather than the temporary file's, because at 0600 the
  ordinary-user tools that read `/etc/security/pwquality.conf`, `pwscore` and
  `pwmake`, silently fall back to their built-in defaults.
- **`scan` reports keys an `/etc` file masks.** New Medium finding
  `pam-login-defs-masked-keys`, naming every key `/usr/etc/login.defs` sets
  that `/etc/login.defs` does not. It fires on the drift rather than on its
  cause, so it covers an operator's hand-rolled file and a vendor that adds a
  key in a later package as well as the file an older release of this tool
  wrote.

- **A configuration file this tool writes ends with a newline.**
  `set_config_directive` read its input with `str::lines`, which discards the
  terminator, and reassembled it with `join("\n")`, which does not put one
  back, so every file it produced was one byte short and the next thing
  appended landed on the last directive rather than below it. The symptom that
  found it was sshd refusing a `MACs` value with a `MaxAuthTries` welded onto
  its end. The loss was never conditional on appending: a directive merely
  rewritten where it already stood came back truncated too, so a host needed no
  new directive to end up one `echo >>` away from an sshd that will not start.
- **A permissions directive override may tighten a target and never relax it.**
  The permissions plugin was the last one applying an operator's override
  exactly as given, so a configured mode replaced the shipped target with
  nothing comparing the two. The rule could not be borrowed from the type the
  other plugins use, which scores every value on one scale: a permission mode
  is a bitmask whose order is partial, and 0640 and 0604 are neither stricter
  nor looser than one another but different. It is stated here as a subset
  test, so an override earns its place by setting no bit the baseline does not
  already set.
- **A kernel dry run stops promising a write to a read-only mount.** The plugin
  decided a parameter was read-only from the write bit of its inode under
  `/proc/sys`, a test that can never observe the thing it is asked about:
  read-only is a property of the mount and every file under `/proc/sys` is 0644
  either way. Inside a container whose `/proc/sys` is the host's and mounted
  read-only, `apply --dry-run` previewed writes the apply could not perform and
  raised nothing, on exactly the surface an operator uses to decide whether a
  run is safe. The mount is asked directly now.
- **A dry run stops reporting an unchecked value as the host's state.** For
  services, mac, audit and firewall a policy exception's value field is
  advisory: the key already names the deviating item and nothing ever matches
  the value, which the configuration reference has stated for some time. Three
  of the four passed that field into the slot of the preview line documented as
  the value the host keeps, so a stale or placeholder declaration was printed
  as though it had been read from the machine. On a Permissive host an
  exception declaring Enforcing made the preview state the opposite of the
  truth.
- **An approved deviation an operator wrote down reaches compliance.** Six scan
  findings across firewall, mac and audit hardcoded their policy exception to
  `None`, so the configuration could not excuse them however the operator wrote
  it. A control is failed by any finding carrying no exception, which means a
  documented deviation was honoured by apply and by the dry run and ignored by
  scan and by report, against what the configuration reference promises. Each
  now takes a key naming the subsystem state, the shape mac already used for
  `selinux-enforcing`. Keying on the finding identifier was rejected because
  firewall builds its identifiers from the detected backend, so an exception
  written on a ufw host would have stopped matching on a firewalld one.
- **A release run completes rather than aborting on a target that had moved.**
  Step 3c of `scripts/release/release.sh` asserted on a README alt-text pattern
  that stopped existing when the test badge became status-only, so a real
  release aborted after `Cargo.toml`, `architecture.md`, the man page and
  `tauri.conf.json` had already been rewritten, leaving a half-versioned tree.
  The dry run could not report any of this, because it skipped the step
  outright: the one step able to abort a release was the one step a rehearsal
  never reached. It now runs the same assertions and writes nothing.

- **`packaging/.SRCINFO` describes the package the PKGBUILD builds.** It read
  `pkgver = 1.2.2` against a PKGBUILD of 1.5.1, and the `source` line derived
  from it pointed at the v1.2.2 tarball. The AUR reads `.SRCINFO` and never the
  PKGBUILD beside it, so its web page, its search index and every helper
  resolved this package's version and sources from a file three releases behind.
  Regenerated, and held there by `validate_srcinfo.py`.

- **A firewall directive override can no longer weaken a rule's action.** The
  firewall plugin was the last one applying an operator's override exactly as
  given, so `[firewall] directives` carrying `"drop_default.action" = "accept"`
  passed validation and apply wrote an ACCEPT catch-all where the baseline had
  DROP, against what the configuration reference promised for every plugin. A
  blocking rule can no longer be overridden into an accepting one; tightening an
  accepting rule, and swapping `drop` for `reject`, both still work. `action` is
  the only field clamped, because it is the only one whose direction holds for
  any rule, and `docs/reference/configuration.md` now says exactly that rather
  than promising a clamp on `port`, `source` and `protocol` that is not
  performed.

- **`hardener rollback` restored files but never asked the services reading
  them to reload, so a host could stay on the configuration the rollback was
  meant to undo.** Restoring `/etc/ssh/sshd_config` did not restart sshd,
  restoring a sysctl drop-in did not re-run `sysctl --system`, and the same
  gap existed for the firewall, audit, service-unit and MAC plugins: the file
  on disk changed while the running process kept whatever it had loaded at the
  last apply. An operator who rolled back to undo an unwanted apply saw the
  rollback reported as successful while the host went on enforcing the
  configuration the rollback was supposed to have reverted, which is not the
  host running weaker security than asked, but the recovery path failing to
  recover. PAM and file-permission changes take effect immediately and were
  never affected.

  Every plugin now answers whether a restored path is one it needs to reload,
  and a rollback asks each plugin that claims one of its restored paths to do
  so once apply finishes restoring files. `RollbackResult` carries the outcome
  of each reload alongside the existing restore result, and the CLI now exits
  non-zero when either half failed, naming which one. **Check an affected
  host rolled back by any release up to and including 1.5.1: the running
  configuration may not match the restored files, and a reboot resolves it.**

### Removed

- **`ReportFormatter::format_bytes`, the single-report byte path.** Nothing
  called it. The desktop and the CLI both take `format_all_bytes`, whose
  default routes through `format_all`; `PdfFormatter::format_all_bytes` calls
  `generate_pdf_all` directly and never went through it. The only calls left in
  the tree were in `pdf/tests.rs`, reaching PDF's own override. Emptying the
  default body left the whole workspace green at 2281, which is how this was
  found.

  `coverage-baseline.md` already excepted it as "an unreachable default" and
  named five call sites taking the override. **Those five do not call it and
  had not since `format_all_bytes` was introduced**, which is the change that
  moved them; the paragraph recorded the state before it. Following the
  document's own evidence to the source is what turned "defaulted past" into
  "dead".

  Its shape, `format_bytes(&reports[0])`, is the defect `format_all_bytes`
  exists to prevent: the first selected framework rendered, the rest dropped
  without a word, a panic on an empty set. Leaving the method in place kept that
  mistake reachable for the next caller wanting bytes for one report, and the
  mutation that reintroduces it no longer compiles. No behaviour changed; the
  three PDF tests that used it as an entry point take a one-element slice.

- `hardener_scheduler::systemd::user_unit_path` and `system_unit_path`, two
  accessors nothing in the workspace called. The first returned
  `/etc/systemd/user` under a doc comment promising a path relative to home,
  and described neither the value nor what the product does: both places that
  install a user unit build `$HOME/.config/systemd/user` themselves. Correcting
  it was rejected, because the right answer depends on `HOME` and a
  `&'static str` cannot hold it. `service_name` and `timer_name` stay; the CLI
  and the crate's own tests call both.
- `custom_directives`, the per-plugin config table that was accepted, merged
  across config sources, counted towards the directive limit and validated at
  load time, while no plugin ever read it. Anything set there had no effect,
  and the configuration reference's own SSH example put `ClientAliveInterval`
  and `ClientAliveCountMax` in it, two directives the SSH plugin does support,
  so an operator following the documentation set two real settings in the one
  place they could not take effect. The table has been removed rather than
  implemented. **A config file that still names it loads unchanged**, because
  nothing sets `deny_unknown_fields` and an unknown key is ignored. Move any
  entry the plugin does support into `directives`, where it takes effect.

## [1.5.1] - 2026-07-27

### Changed
- `scan --exit-code` exits non-zero on an incomplete scan as well as on
  findings. A clean exit is a positive claim about the host, and a plugin that
  never ran has not earned it. **A CI gate built on this flag can now fail where
  it previously passed**, on a host where a plugin cannot complete its scan
  rather than on one with new findings. `--format json` names which plugin and
  why.

### Removed
- `scan --compliance`, which never did anything. clap accepted it, it conflicted
  with `--audit` as though the two were alternatives, and the behaviour it
  documented ("only show findings without valid policy exceptions") was
  implemented nowhere: the flag set a mode value no code read, so every run it
  appeared in produced exactly the default scan. It was documented as a working
  feature in the manual page, the CLI reference, the architecture overview, the
  getting-started guide and the roadmap, and exercised by the cross-distro test
  suite, none of which could tell that it did nothing. `hardener report
  --framework <id>` is the real compliance output, and a finding covered by an
  exception is now labelled everywhere rather than hidden anywhere.

### Fixed
- Hardening no longer destroys vendor configuration on openSUSE. That
  distribution keeps vendor files in `/usr/etc` and reserves `/etc` for
  administrator overrides, and the override is whole-file rather than per
  directive: the first file found wins entirely. None of the PAM plugin's
  configuration files exists under `/etc` on such a host, so `apply` treated
  each as absent, merged its directives into an empty buffer and wrote it. The
  three-directive `/etc/login.defs` that produced silenced the other 35 keys
  `/usr/etc/login.defs` sets, among them `ENCRYPT_METHOD`, which selects the
  password hashing algorithm for every password set afterwards, and `UMASK`,
  `HOME_MODE`, `FAIL_DELAY`, `LOGIN_RETRIES` and `LOGIN_TIMEOUT`. Four of those
  are login-hardening settings, so the tool was disabling controls in its own
  subject area, and it defeated itself as well: it set `PASS_MAX_DAYS` while
  clearing `PASS_WARN_AGE`, so accounts expired with no warning. `apply` now
  refuses to create a file under `/etc` when a vendor counterpart exists, names
  it, and asks the operator to copy it first; the run is reported unsuccessful
  rather than clean. **If you have run this tool on openSUSE, check
  `/etc/login.defs`, `/etc/security/faillock.conf` and
  `/etc/security/pwhistory.conf`. All three have vendor counterparts under
  `/usr/etc`, and a file of a few lines is this defect. Restoring the vendor
  settings means copying the `/usr/etc` version over each short file and
  re-applying your intended values.** `/etc/security/pwquality.conf` is not
  affected: openSUSE ships no vendor copy of it, so creating it masks nothing.
  Hardening the refused directives on openSUSE is declined rather than done
  until layered vendor configuration is supported; scanning is unaffected.
- The desktop could mark a compliance control as passed for a plugin that never
  ran, with nothing having failed. A compliance report decides `Pass` from
  statically declared plugin coverage plus the absence of a finding, so a plugin
  contributing no evidence passes every control it covers on the silence its own
  absence caused. The desktop reached that state three ways, and none of them
  needs an error: it discarded `scan_success` when flattening a stored scan
  session, so the value survived the database round trip and was then thrown
  away; it swallowed a plugin whose scan returned an error; and it dropped the
  plugins the configuration had disabled, so **turning a plugin off was on its
  own enough to pass every control that plugin covers**. A scan filtered to a
  single plugin did the same for the other seven. Any plugin that contributed no
  results now reports its controls as **Manual Review**, and the rule lives in
  one place shared with the CLI rather than being reimplemented on each side.
  Regenerate any compliance report the desktop produced, whether or not you ever
  saw a scan fail.
- A plugin whose scan did not complete passed its compliance controls. The same
  mechanism from the command line: `report` dropped an errored plugin entirely
  and kept no record of one that returned successfully while reporting
  `scan_success: false`, so neither failure reached the generator and every
  control that plugin covers was marked `Pass` on evidence nobody collected. A
  plugin that did not complete now contributes an unchecked entry carrying its
  whole declared coverage, which routes those controls to Manual Review through
  the mechanism already built for checks that could not run. A report filed or
  forwarded from a host where a plugin's scan failed states passes that were
  never assessed, so regenerate it rather than trusting the copy you have.
- A drop-in under `/etc/ssh/sshd_config.d/` no longer overrides the tool
  silently. The shipped `sshd_config` on several distributions carries
  `Include /etc/ssh/sshd_config.d/*.conf` on line 2, sshd uses the first value
  it obtains for a keyword, and everything this tool writes lands below that
  line, so a drop-in always won while the tool reported the value it had
  written. `sshd -t` does not object to this. Scan now resolves `Include`
  directives in sshd's own order and reports the value sshd will actually use,
  naming the file that supplies it; apply refuses to claim success for a write
  a drop-in overrides and tells the operator which file to edit. A pattern that
  cannot be expanded faithfully, or a drop-in directory that cannot be listed,
  is an error rather than an assumption that there are no drop-ins.
- An `sshd_config` directive inside a `Match` block is no longer read as the
  host's global setting. `Match Address 10.0.0.0/8` followed by
  `PermitRootLogin no` was read back as though root login were closed
  everywhere. Apply then found the target value apparently in place, wrote
  nothing and recorded no change at all, leaving the real global directive at
  sshd's compiled default while the tool reported the host compliant.
- `apply --dry-run` shows the validation issues it found. Every operator-facing
  renderer read the estimated changes and never the issues alongside them, so a
  plugin that could not read its own configuration file rendered as
  "0 change(s) to apply" and exited 0, which is byte-identical to a host that
  needs nothing: an unreadable `sshd_config` looked exactly like a compliant
  one. Issues now render with their severity and the configuration key they
  concern, in the CLI and in the desktop preview. A Critical or High issue fails
  the run while lower severities stay advisory, and a group carrying an issue
  can no longer present itself as already compliant.
- The MAC plugin no longer reports success when it merely failed to detect
  SELinux or AppArmor. Detection folded a failed filesystem probe into "no MAC
  system present", so `apply` recorded a successful change reading "nothing to
  configure": a deliberate-looking no-op on a host that may have carried a real
  and misconfigured SELinux or AppArmor installation. Detection now
  distinguishes absent from indeterminate. Scan reports the latter as unchecked,
  carrying the plugin's coverage so its controls reach Manual Review, apply
  records a failed change, and validation raises a High issue, which the dry run
  treats as blocking.
- `hardener apply --plugin <name>` refuses a name that matches no plugin,
  as `scan` already did. It previously dropped such names, so
  `hardener apply -p services` (the plural of a real plugin, matching nothing)
  hardened nothing, printed nothing and exited 0. The same applies to
  `batch apply` and `batch rollback`.
- `hardener apply` no longer exits 0 having hardened nothing when the config
  disables every plugin selected. A clean exit is a positive claim about the
  host, and `scan` already refused the same situation. Per host, `batch apply`
  reported this as "0 ok, 0 failed", which reads as complete success.
- The checkpoint signing key can no longer be destroyed by a failed migration.
  Loading a legacy plaintext key re-read the file to decide whether it needed
  migrating, folded any read failure into "not yet encrypted", then deleted the
  key and wrote a new one. A failure at that second step left the host with no
  signing key at all and logged only a warning, taking the tamper-evidence of
  every existing checkpoint with it. The format is now decided from the bytes
  already read, and the replacement is written alongside and renamed into place,
  so a failure leaves the original key exactly as it was and the migration
  simply happens next time.
- The audit plugin no longer overwrites its rules file after a backup that
  failed. The backup ran only when an existence probe returned true, so a probe
  that errored skipped it, and the `cp` exit code was never checked, so a failed
  copy reported success and the write went ahead. A failed backup now aborts
  before the write.
- `hardener rollback` now restores what the services plugin changed. That
  plugin checkpointed `/etc/systemd/system` and `/usr/lib/systemd/system`,
  neither of which was in the rollback allow-list, and rollback validates every
  captured path before writing anything, so it aborted with "path outside
  allowed directories" and restored nothing at all. Services rollback had never
  worked. `/etc/systemd/system` is now allow-listed, and the packaged unit
  directory is no longer captured: nothing this tool does writes there, and
  keeping it out means a restore can never overwrite a distribution's unit
  files with copies taken before a package update.
- `LocalExecutor::path_exists` distinguishes "absent" from "could not tell".
  It answered with `Path::exists`, which folds every error into `false`, so a
  path the process could not stat read as confirmed absence. That left the
  rollback guard protecting the account databases unreachable on a local target.
- `scan --format json` reports whether each plugin's scan completed. The
  renderer took a findings triple, so `scan_success` and `scan_error` had
  nowhere to live and could not have reached the JSON even in principle, and the
  desktop's parser hardcoded `scan_success: true`. A machine consumer therefore
  could not distinguish a plugin that found nothing wrong from a plugin that
  never ran. Both fields are part of the JSON contract now, the terminal prints
  a trailing count of incomplete scans, and an entry arriving without the field
  fails closed rather than being assumed successful.
- A critical path whose permissions cannot be read is reported as unchecked.
  `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `/etc/passwd`, `/root` and
  `/etc/ssh` previously produced neither a finding nor an unchecked entry when
  unreadable, which is silence indistinguishable from a verified clean result.
- A failed service listing is reported instead of read as a clean host. It
  degraded to zero findings, which is byte-identical to a host with nothing
  wrong; every managed service is now reported as unchecked so a compliance
  report renders ManualReview.
- A plugin that reports its own scan failed is named in the output rather than
  rendering as a plugin with no findings.
- A rewritten configuration file keeps its own permissions. The shared write
  path for every non-kernel configuration file captured the original mode with a
  call that folded a failed `stat` into "the file does not exist", so a stat
  failure left the rewritten file wearing the temporary file's 0600 rather than
  the mode it had before, with no error and no log line. Only a genuinely
  missing file now means there is nothing to restore; any other stat failure
  refuses the write and names the path. **On a host where stat fails but writes
  succeed, hardening now stops where it previously appeared to succeed.** The
  refusal happens before anything is written, so the target is left exactly as
  it was.
- A permissions change that could not be verified is no longer blamed on a vfat
  filesystem. `apply` named a non-POSIX filesystem whenever verification came
  back unsatisfied, including when the verification read itself failed, and scan
  diverts a path positively confirmed to be on a non-POSIX filesystem long
  before apply runs, so the one cause the message named had already been
  excluded by the time it could fire. Three outcomes are now distinct: verified,
  a mode that did not move (reporting the mode observed and the mode wanted),
  and a verification that failed (carrying its error, rather than implying the
  `chmod` did not work).
- A finding covered by a policy exception is labelled rather than hidden, and
  never mistaken for a violation. The compliance reports had this right all
  along: they render a documented deviation as `POLICY EXCEPTION` in place of
  its severity and keep it under the control it belongs to, so a pass resting on
  an exception stays distinguishable from a genuinely clean one. Three other
  places did not. The desktop's Compliance view dropped excepted findings
  outright, so a deviation the operator had recorded was indistinguishable from
  a finding that never existed. The desktop's audit view and the `scan` terminal
  both kept them and labelled nothing, so a documented deviation read as a live
  violation. The rule now lives once, in the crate both front ends share. The
  desktop lists deviations in their own group below the severity groups, where
  they can neither vanish nor inflate a severity count, and the expanded detail
  carries the reason the deviation was accepted. The desktop's All/Compliance
  view switch is gone: hiding them was its only function. The fleet host panel
  gets the same treatment, and it is the reason the split happens where each
  view renders rather than inside the shared severity grouping: that grouping
  also decides whether the fleet panel shows a Findings section at all, so
  filtering there would have made a host whose findings are all excepted read
  as a host with nothing wrong.
- The apply preview shows a setting it is leaving alone because a policy
  exception documents it. This was the same defect one surface further on:
  each plugin's validation reached the exception check and skipped the setting
  outright, so it entered neither the estimated changes nor anything else, and
  a host whose only drift was excepted previewed as "0 change(s) to apply" over
  an empty panel. That is byte-identical to a host needing nothing done, so an
  operator could not see that a deviation was in play, nor notice a stale
  exception still suppressing work they wanted done. Excepted settings are now
  reported separately from the pending changes, in the terminal and in the
  desktop, so they can neither be mistaken for changes nor inflate the count
  the confirm button is named after. Seven sites across six plugins skipped an
  exception this way; all now record it through one shared helper.
- A damaged scan-history record is reported instead of read as a scan that
  covered no plugins. The list of plugins a session covered is stored as JSON
  and was parsed with a fallback to the empty list, so a row that would not
  parse produced the same answer as a scan that genuinely ran nothing, and
  `history show` printed the same empty line either way. Parsing is fallible now
  and the reason is printed. A short list remains perfectly legitimate: a
  session records the plugins the configuration selected, not everything in the
  registry.
- A plugin's own `enabled = false` now stops it running. The key existed in the
  config schema, was validated on load, and was read by nothing: only
  `[global] disabled_plugins` and `[global] enabled_plugins` were ever
  consulted. Anyone who turned a plugin off in its own section has been scanned
  and hardened by it ever since, without a word. `apply` carried a third,
  narrower copy of the rule that consulted only `disabled_plugins`, so it also
  ignored the `[global] enabled_plugins` allow-list that `scan` honoured, and
  the two commands disagreed about which plugins the config selects. All three
  call sites now share one predicate, and disabled anywhere is final: `enabled`
  defaults to `true`, so it can only turn a plugin off, never re-enable one the
  `[global]` lists have refused. **After upgrading, plugins you disabled in
  their own section will disappear from your output.** That is the configuration
  you asked for; if you did not intend it, remove the `enabled = false` line.
- Scheduled scans honour plugin enablement. `PluginManager::execute_scan`, the
  entry point the daemon runs scans through, resolved each plugin's settings
  without ever asking whether the config enabled that plugin, so a daemon
  scanned plugins the operator had turned off. The session row naming which
  plugins a scan covered is written before any plugin runs and was derived from
  dependency order alone, so it is now derived from the same rule the scan
  obeys and can no longer name a plugin that never ran.
- `hardener report` honours the plugin lists. It ran every registered plugin
  regardless of configuration, while `scan` on the same host skipped the
  disabled ones, so the two commands disagreed about which plugins the config
  selects. Controls covered by a disabled plugin now report Manual Review
  rather than being assessed by a plugin the operator turned off.
- Every `batch` subcommand honours the global `-C`, `--config` flag. clap
  accepted it and all four verbs threw it away. `batch scan` and `batch report`
  went further and evaluated every host against the compiled-in defaults, so a
  fleet was assessed against the raw baseline and then hardened to the
  operator's actual policy: directive overrides, policy exceptions and the
  plugin lists applied to `batch apply` but not to the scan that justified it.
  Remote hosts are evaluated against the controller's configuration, matching
  single-host `--ssh`.
- The PAM plugin no longer reports every read failure as needing root. An I/O
  error, or a configuration file that is not valid UTF-8, sent the operator to
  `sudo`, which cannot help with either. Reads are classified with the same
  permission-denied helper the SSH plugin already used, and the wording follows
  the actual cause in the unchecked reason and in both dry-run estimates.
- A privileged operation no longer runs with its audit trail silently absent.
  Resolving the audit log path folded every failure into "no logger" and every
  caller matched on exactly that, so `apply`, `checkpoint` and `batch` could run
  unlogged on a host whose log directory could not be created or opened, and say
  nothing about it. Path resolution now reports the directory it could not use.
  Callers still continue without a logger, deliberately: refusing to harden a
  host because its log directory is unwritable would be the worse failure. The
  operator is told either way.
- The CLI installs a log subscriber. Without one the tracing macros were a
  no-op, so every warning the engine raised was discarded, including warnings
  that have no `Change` counterpart and were the only record that a step
  degraded. Records go to stderr, so `--format json` stays parseable.
- `--format json` output is a single document again. An informational message
  was written to stdout ahead of the payload, so a strict parser rejected the
  whole stream with "Extra data" even though the payload itself was well formed.

### Known Limitations
- **SSH cannot be hardened on openSUSE, and could not be in any earlier release
  either.** That distribution ships `sshd_config` at
  `/usr/etc/ssh/sshd_config`, and every path in this tool is a hardcoded
  constant under `/etc`, so the scan reports that it could not read
  `/etc/ssh/sshd_config` and `apply` fails outright. Nothing is damaged and
  nothing is falsely reported as hardened; the plugin simply does not work
  there. This is disclosed now rather than at the fix because a user running
  the tool on openSUSE should know that a clean SSH section means the check did
  not run, not that the host is secure. Every other distribution is unaffected,
  and the other plugins work on openSUSE.
- Where a drop-in under `/etc/ssh/sshd_config.d/` sets a directive this tool
  manages, on Fedora and RHEL typically `50-redhat.conf`, `apply` reports that
  it cannot make the change and names the file to edit, rather than writing a
  value sshd will ignore. The host is left unhardened for that directive until
  the drop-in is edited by hand. Writing a drop-in that wins is the fix, and it
  is not in this release.

## [1.5.0] - 2026-07-27

### Added
- Desktop Settings page: a visual theme picker (a swatch grid across all
  seven themes, Midnight Teal, Fortress, Sentinel, Command, Guardian,
  Daywatch and High Contrast) applies a theme live on selection, plus an
  About block naming the application, version and build identity.
- Differential test suite (`scripts/test/differential-suite.sh`, run inside a
  container via `run-cross-distro-tests.sh --differential`). It applies
  hardening and then asks each setting's real consumer what is in force,
  `sshd -T` for SSH and `chage -l` on an account created after the apply for
  `/etc/login.defs`, rather than re-reading the file with this tool's own
  parser. Every directive is checked twice: the system holds the target value,
  and `scan` agrees with the system. A value that cannot be determined is a
  failure rather than a skip, including the tool's own "could not check", and
  a pre-apply control proves the checks match real output rather than passing
  by matching nothing. This is the first test in the project that can catch a
  defect where the reader and the writer share one mistake and therefore agree
  with each other, which is how the `/etc/login.defs` fault below survived
  every release since 1.0.0.

### Changed
- `hardener scan` now honours the configuration file. `Plugin::scan` receives
  the plugin's config, so a `directives` entry overrides the target value a
  check is measured against, and a finding matching a valid policy exception is
  annotated with that exception instead of being reported as a plain violation.
  `hardener report` treats an annotated finding as satisfied, so a documented
  deviation no longer fails a compliance control, and the text, HTML, PDF and
  JSON reports still list the finding as evidence labelled `POLICY EXCEPTION`
  so a pass carried by an exception is never presented as a clean pass. An
  exception is honoured only when its `value` matches the value found on the
  system for `[ssh]`, `[kernel]`, `[pam]` and `[permissions]`; one that does
  not match is ignored and the finding stays a live violation. `scan --audit`
  still ignores the config entirely and evaluates the unmodified secure
  baseline. `scan` also names the plugins the config kept it from running, and
  fails instead of reporting an empty scan when the config disables every
  selected plugin. This covers the local scan path only: `batch scan`,
  `batch report` and the desktop's fleet scan still evaluate every host against
  the unmodified baseline, because loading a config per remote host is a
  separate design question.
- Desktop UI redesigned end to end. The flat top navigation bar is gone,
  replaced by a grouped left sidebar (Local: Dashboard, Analysis,
  Hardening; Fleet: Hosts, Fleet Apply, Scheduler; plus a pinned Settings
  area) with a collapsible icon rail for narrow windows. Dashboard now
  shows the security score as a bar; Analysis groups findings by severity;
  Hardening is restyled to match. The former Remote and Fleet screens are
  merged into a single Hosts page (old `/remote` links redirect there
  automatically). Fleet Apply is now a staged Preview/Execute flow with a
  segmented Apply/Roll back control and a sticky summary bar. Scheduler
  moves to a single Save action over schedule presets, with a custom-cron
  option behind an Advanced disclosure. This is a frontend-only change:
  no behaviour, IPC, or backend logic changed.
- Rollback is now reversible. Before restoring a checkpoint, `hardener rollback`
  (CLI, desktop, and fleet) first captures the current state of exactly the
  files it is about to overwrite as a new signed checkpoint, named after the
  checkpoint being restored, so a rollback can itself be undone from History.
  Account databases (`/etc/shadow`, `/etc/gshadow`) are captured metadata-only,
  matching apply-time behaviour, so no password hashes enter the checkpoint
  database. The snapshot is fail-closed: if the current state cannot be
  captured, the rollback is refused and nothing is written, rather than running
  a restore that could not be undone. This closes the asymmetry where apply
  checkpointed before changing but rollback did not.
- A policy exception is now honoured by `apply` and `apply --dry-run` only when
  its `value` matches the value found on the system, which `scan` and
  `hardener report` already required. An exception describing a deviation the
  host does not have no longer stops that setting being hardened, so a host
  carrying a stale exception may see changes it did not see before. For
  `[pam]`'s `deny` and `remember` thresholds, that hardening can itself fail
  rather than apply quietly: if an inline `pam.d` override is present,
  `apply` refuses to auto-edit the authentication stack and marks the run
  unsuccessful instead of editing `faillock.conf` or `pwhistory.conf`
  underneath it. A value that cannot be read never matches, so for `[ssh]`
  and `[kernel]` the setting is hardened rather than silently skipped.
  `[pam]` renders an unreadable directive the same as an absent one, both as
  `"not set"`, so an exception documenting `value = "not set"` still
  matches when the file could not be read; outside that gap, an unreadable
  `[pam]` value is hardened the same way as `[ssh]` and `[kernel]`.
  `[permissions]` treats a missing path, which is left alone, differently
  from one that exists but could not be stat'd: the seven paths with a
  single exact target mode are hardened anyway, chmod'd to their baseline
  with a note that the prior mode was unknown, while the two mask-based
  paths, `/etc/shadow` and `/etc/gshadow`, cannot compute a safe target
  without a verified mode and are skipped instead, now with the skip and a
  warning recorded rather than silent. `[services]`, `[mac]`, `[audit]` and
  `[firewall]` are unaffected: their exception key names the deviating item
  rather than a value.
- SSH `apply --dry-run` now honours the configuration file.
  `SshHardeningPlugin::validate` bound its config parameter as `_config` and
  never read it, so directive overrides and policy exceptions had no effect
  on the SSH preview and it could not agree with what `apply` then did.
- A rollback that meets a protected path recorded as absent, but present on the
  host, reports that file as skipped and the run as unsuccessful rather than
  deleting it. The remaining files in the same checkpoint are still restored.
  This can also happen for an innocent reason: a package installed after the
  checkpoint was taken supplies a file that genuinely was not there before.
- A checkpoint no longer records "no content" for a path passed to it
  directly, whether by a plugin's pre-apply checkpoint or by `hardener
  checkpoint create` (which declares `/etc/ssh/sshd_config` and
  `/etc/audit/auditd.conf` among others). Capture now fails when such a path
  exists and its content cannot be read, rather than storing a row a rollback
  could not restore from. This can fail a checkpoint that used to succeed
  silently: `checkpoint create` against a remote host as a non-root user, for
  one, since a declared file this project's own hardening has locked down to
  root can no longer be read over a plain SSH session. Files found by
  recursing into a declared directory keep the previous best-effort
  behaviour and are logged, so a single unreadable file somewhere under a
  captured directory does not stop an apply.
- `hardener scan` no longer reports a `[pam]` directive as "not set" because
  it could not read the file that holds it. Only a permission denial counted
  as unverifiable before; every other read failure of
  `/etc/security/pwquality.conf`, `faillock.conf` or `pwhistory.conf` (a file
  that is not valid UTF-8, or an I/O error, for instance) was treated as empty
  content, so each directive in it became a finding claiming it was unset.
  Such a file now produces one unchecked check per directive instead, the same
  treatment a root-only file already received. On an affected host the finding
  count falls, the "could not be verified" count rises, and a compliance
  control covered only by those checks reports ManualReview rather than a
  false Fail. A file confirmed to be absent still reports its directives as
  genuinely not set, and `/etc/login.defs` is unaffected: `scan` still reads it
  leniently. `apply --dry-run` follows the same rule, listing the directive as
  "current value requires root" instead of "currently not set".
- Which line `apply` rewrites in a configuration file has changed. Within the
  part of a file that sets a host's global policy, a live definition is now
  always the line it targets. `/etc/ssh/sshd_config` ships its defaults
  commented out, and wherever a commented directive preceded the live one, the
  comment was the line that got rewritten, leaving the live directive
  untouched below it and the file carrying two live definitions of the same
  directive. That global part ends at the first live `Match` line, since every
  directive below one applies only to the connections its block matches; see
  the related entry under Fixed. In `/etc/security/pwquality.conf`, `/etc/login.defs`,
  `/etc/security/faillock.conf` and `/etc/security/pwhistory.conf`, a
  commented directive is now activated where it sits when the file holds no
  live definition of it, rather than a new line being appended at the end of
  the file; and when `apply` rewrites one of these four, a second live
  definition of the same key is dropped, since each takes one definition per
  key and a second is stale. `sshd_config` keeps every definition it has,
  because a repeated directive there is scoped by the `Match` block it sits
  in and dropping one would change which connections a rule applies to.

### Fixed
- Rollback could delete the files it was meant to protect. Over SSH,
  `file_metadata` ran `stat ... || echo 'NOTFOUND'`, so a host whose `stat`
  output this tool cannot parse reported every path as missing. Checkpoint
  capture records a missing path with permissions `0`, and rollback removes any
  path recorded that way, so `apply` followed by `rollback` on such a host
  deleted `/etc/passwd`, `/etc/group`, `/etc/shadow`, `/etc/gshadow` and
  `/etc/sudoers`. The probe now confirms absence with `test -e` and reports a
  path it cannot read as an error, which capture propagates, so the operation
  stops instead of recording a file as absent. Hosts with a working `stat` are
  unaffected.
- Rollback now refuses to delete a protected system path that a checkpoint
  records as absent while the file is present on the host. Fixing the probe
  stops new checkpoints recording a false absence, but does not rewrite rows
  already stored, so a checkpoint taken before this release can still carry one.
  Deleting any of these paths is never a correct restore, because an apply never
  creates them. A path that is genuinely still absent is a silent no-op, so
  hosts legitimately lacking an optional file are unaffected.
- `SshExecutor::path_exists` reported a path as absent whenever its probe
  returned anything other than `yes`, so unexpected output from a remote shell
  read as a missing file. It now reports output it cannot interpret as an error.
- The PAM plugin could replace a configuration file with one containing only
  its own directives. Every read on the apply path turned a failure into an
  empty string, so a file that existed but could not be read was merged into
  nothing and written back, discarding the host's settings. Neither recovery
  path worked: `create_config_backup` checked only that `cp` started, not that
  it succeeded, so a failed backup was reported as created; and checkpoint
  capture stored an unreadable file with no content, which rollback restores as
  permissions only. `apply` now stops before writing anything: the pre-apply
  checkpoint refuses to record a declared file whose contents it could not
  read, which aborts the apply for the whole plugin, and this is what every
  `hardener` command that applies now does. The plugin also refuses on its own,
  per file, reporting that one file as failed and hardening the rest, which is
  what protects an embedding of the plugin crate that applies with no
  checkpoint manager configured. A `cp` that exits non-zero is reported as a
  failed backup rather than as a created one. This covers `pwquality.conf`,
  `login.defs`, `faillock.conf` and `pwhistory.conf`.
- Password ageing was never applied, and was then reported as compliant.
  `/etc/login.defs` takes `NAME VALUE`, but every release since v1.0.0 wrote
  `NAME = VALUE`, a syntax the file does not accept. The directive matcher
  trimmed a line before testing whether the name was followed by whitespace,
  so that test was false for every possible input: the live line was never
  recognised and a new one was appended instead. The reader had the same
  fault, so a later scan skipped the live line, found the tool's own appended
  line, and reported `PASS_MAX_DAYS`, `PASS_MIN_DAYS` and `PASS_WARN_AGE`
  compliant on the strength of a line the tool had written itself, in a syntax
  `login.defs(5)` does not define, while the file's own syntax was left saying
  exactly what it said before the apply. Both now recognise a whitespace
  separated directive, `apply` writes the syntax the file accepts and rewrites
  the line that is in force rather than a comment that names it, and the line
  an earlier release appended is removed even where the live value already
  matches the target and there is nothing else about the file to change. A host
  hardened by an earlier release will report a violation it previously reported
  as a pass; running `apply` repairs the file and the report together. A
  definition that already holds the target value but is written in another form
  the reader accepts, such as a tab separator in `login.defs` or a bare space
  in `pwquality.conf`, is rewritten once into the form `apply` writes for that
  file and converges there; only that line's separator changes, so the first
  run after this release can report a change that hardens nothing.
- `scan` and `apply` now recognise a directive written as `Key=Value`. The
  writer took a directive's name to end at whitespace, so `PermitRootLogin=yes`
  in `/etc/ssh/sshd_config` and `deny=10` in `/etc/security/faillock.conf`
  matched nothing, though `ssh_config(5)` and the `security/*.conf` files all
  accept that syntax and `sshd -t` passes it: `apply` left the operator's line
  where it stood and defined the key a second time elsewhere in the file, so
  the file carried two definitions of the same directive, never converged
  however often `apply` ran, and the tool could report a value the host does
  not enforce. Reading was blind to the same syntax only where a file is read
  as space separated, which is `/etc/ssh/sshd_config` alone, so `scan` reported
  an `=` separated directive there as not set; `faillock.conf` and
  `pwhistory.conf` are read as key-value, which already accepted `deny=10`. A
  name now ends at whitespace or at `=`, whichever comes first, for both
  reading and writing. On a host whose `sshd_config` carries such a directive
  the reported value changes from "not set" to the value the file holds, which
  can turn a finding into a pass or the reverse, and the first `apply` after
  this release rewrites that line rather than adding to it. An exception for
  such a directive written as
  `value = "not set"` stops matching, since the directive was never unset.
- `apply` could scope a global SSH setting to a single `Match` block. A
  directive `/etc/ssh/sshd_config` did not mention at all was appended to the
  end of the file, and because `sshd_config(5)` puts `Match` blocks last, that
  is inside the final block on any host that has one. The setting then applied
  only to the users, groups or addresses that block matches, while the rest of
  the host kept sshd's compiled default. `apply` now treats the first live
  `Match` line as the end of the file's global section: it never rewrites a
  directive below one, and inserts a new directive above the block instead of
  at the end of the file. On such a host the damage was usually larger than one
  mis-scoped directive: `sshd_config(5)` permits neither `KexAlgorithms`,
  `Ciphers` nor `MACs` inside a `Match` block, so once one of those was the
  directive being appended, the `sshd -t` validation added in v1.2.0 rejected
  the candidate file and the apply aborted having written nothing at all. On a
  host whose `sshd_config` ends with a live `Match` block and does not already
  name those three above it, no release since v1.2.0 has hardened any SSH
  directive; `apply` reported the failure each time. Hosts with a `Match` block
  that were hardened by an earlier release should be checked for a hardening
  directive sitting inside it, which `apply` cannot move on its own.

## [1.4.0] - 2026-07-19

### Added
- `hardener scan` (CLI and desktop) now distinguishes checks it could not
  verify at the current privilege level from checks that ran and found
  nothing wrong. Plugins can report `UncheckedCheck` entries (new shared
  `hardener-types` type, `ScanResult.scan_unchecked`, additive) alongside
  findings; text output dims a per-plugin "N check(s) could not be
  verified without root" list with the reason for each, plus a closing
  "N check(s) require root; run with sudo for a full scan" hint, and
  `--format json` carries a per-plugin `unchecked` array beside
  `findings`. `report`, the report wizard and the desktop Fleet view's
  posture scoring all thread unchecked checks into compliance scoring: a
  control covered only by an unchecked check now reports ManualReview
  instead of a false Pass (a real Fail against the same control still
  wins). `batch report` now carries unchecked data per host too, so an
  unprivileged remote fleet assessment gets the same honest ManualReview
  treatment as a local one.
  Scan history persists unchecked checks (a new `unchecked_json`
  column, added by an idempotent in-place migration; existing rows
  round-trip with an empty list) so restored and exported sessions keep
  the distinction.
- Desktop "deep scan": a new `run_deep_scan` command (pkexec, the same
  privileged-op guard and rate limit as apply) re-runs `hardener scan
  --format json` as root and replaces the current results, matching
  what `sudo hardener scan` would report; results persist as a new scan
  session, so restarting the app keeps the privileged results. An
  unchecked-checks banner above the Dashboard and Analysis pages names
  the outstanding count and offers a "Run deep scan" button that also
  regenerates compliance reports; because report generation reads the
  persisted scan session (see Changed below), the regenerated report
  reflects the deep scan's privileged results and the score moves
  accordingly. The findings tab lists the unverifiable checks
  (deduplicated by check id,
  since the audit plugin emits one entry per underlying rule) under a
  "Not verifiable without privileges" heading, and the score gauge
  shows a muted "N check(s) not verified (needs privileges)" note. All
  of this presentation is muted-only, never severity-coloured.
- `hardener checkpoint list` accepts `--limit <N>` (default 20, newest
  first) and `--all`, and prints a "showing N of M; use --all to see all"
  footer when the list is capped, so a long-lived host no longer dumps
  every checkpoint at once. The limit applies to `--format json` too, so
  scripted output matches the table; pass `--all` for the full set.

### Changed
- Dry-run and apply are now state-aware for the kernel and PAM plugins, so
  scan, dry-run and apply tell one coherent story: settings already at their
  target are reported as such (tallied separately in dry-run and never
  listed among pending changes, Skipped "already set"/"already compliant"
  entries in apply) instead of being re-applied on every run. Kernel apply
  writes only drifted
  sysctls and rewrites `/etc/sysctl.d/99-hardener.conf` only when a
  parameter changed or the file's content no longer matches; PAM rewrites
  `pwquality.conf`/`login.defs` only when at least one directive actually
  differs, and creates a backup only when a file will be rewritten (no more
  backup churn in /etc on already-compliant hosts). Already-compliant and
  policy-exception entries are typed `Skipped` and the pre-apply rollback
  checkpoint is typed `Checkpoint`, so "N change(s) applied" counts real
  hardening work only. The no-loosen threshold semantics for
  faillock/pwhistory are unchanged.
- Batch text output (`batch scan`/`report`/`apply`/`rollback`) now groups
  results in per-host sections instead of one compact table: each host
  gets a coloured header rule naming the inventory name, full
  `user@host:port` target (and, for `batch report`, the compliance
  profile), followed by short labelled status/detail lines (green ok,
  yellow partial or pending, red FAILED; severity counts reuse the scan
  palette), so an admin hardening several hosts can see at a glance
  which output belongs to which machine. Scan sections list the
  unchecked-check count when non-zero, and every verb keeps (apply and
  rollback: gains) a fleet summary footer after the sections. Colour
  degrades automatically on pipes and `NO_COLOR`, and files written via
  `--output` are always colour-free; `--format json` output is
  byte-identical and exit codes are unchanged.
- Desktop compliance reports (and the security score derived from them)
  now source findings and unchecked checks from the latest persisted
  completed scan session instead of always re-running a fresh
  unprivileged in-process scan. A privileged deep scan's results,
  including root-only checks, therefore flow into the compliance report
  and move the score: controls previously stuck at ManualReview for
  lack of privileges resolve to Pass or Fail once verified. Export uses
  the same sourcing, so an exported report matches the one on screen.
  With no completed session yet (fresh install, compliance tab opened
  before any scan) or an unreadable history database, report generation
  falls back to the previous fresh in-process scan; both paths stay
  unprivileged and never prompt. This also removes the double
  in-process scan the GUI previously paid on every report regeneration.

### Fixed
- Ad-hoc SSH targets with invalid hostname characters are now rejected at
  entry. A mistyped `user@host, note:port` previously parsed the hostname as
  everything between `@` and the last `:` (e.g. `10.242.117.2, scan`) and
  failed confusingly at connect time; the ad-hoc input and the Tauri backend
  now share one conservative hostname check (ASCII letters/digits, `.`, `-`,
  plus `:` `[` `]` for IPv6 literals), so bad input fails immediately whilst
  every valid host, IPv6 included, is still accepted.
- SSH connection failures now report the underlying reason instead of a bare
  "Failed to connect to <host>". The real ssh cause (connection refused,
  timeout, name resolution, permission denied, and so on) is folded into the
  error message so batch and the Fleet view both show it; when the failure is
  an authentication or agent problem an actionable ssh-agent/key hint is
  appended, and a genuine network failure never gets that hint.
- The firewall dry-run preview no longer falsely reports "Enable ufw
  firewall" when the active ruleset cannot be verified without root. The
  validator now shares the scan's backend-activity classification
  (Verified / unit-active-but-unverifiable / Unknown / positively
  inactive) and selects the same winning backend the apply drives, so
  preview and apply can never disagree: a verified-active firewall reports
  only its baseline rule estimate, a genuinely disabled firewall keeps the
  honest "Enable X firewall" line, and an unverifiable ruleset (e.g.
  nftables loaded in-kernel but root-only on a hardened host) reports
  "Firewall ruleset could not be verified without root - run with sudo (or
  a deep scan) for an accurate preview" instead of a guess.
- The desktop "Preview Changes" dry-run now marks plugins the last deep
  scan verified fully compliant as "0 changes - Verified compliant by last
  deep scan" instead of listing conditional estimates the real apply
  would skip. A plugin is suppressed only when the latest persisted scan
  holds a matching, successful result with zero findings and zero
  unchecked checks (only a privileged/deep scan clears the root-only
  unchecked list); any uncertainty - no matching result, a failed scan, or
  any finding or unchecked entry - shows the estimate as before. The
  annotation is display-only and never alters what apply does; the
  privileged apply re-checks everything and stays authoritative.
- The permissions plugin no longer reports a false finding or attempts a
  futile chmod for directories on filesystems that cannot hold POSIX
  permissions (e.g. a vfat `/boot` ESP, where chmod exits 0 but the mode
  is fixed by the mount's fmask/dmask); it reports the situation with
  fstab mount-option guidance instead. Scan, apply and validate share one
  probe-driven filesystem gate (`findmnt`, falling back to `stat -f`):
  scan emits an `UncheckedCheck` in place of the finding, apply records a
  `Skipped` change with the guidance, and validate omits the path from
  pending changes. The gate is fail-safe: a finding or chmod is only
  suppressed when a non-POSIX filesystem is positively confirmed, so any
  probe failure or unrecognised filesystem falls back to today's
  behaviour and a real permissions gap is never hidden.
- Creating a rollback checkpoint before applying no longer counts as an
  applied hardening change. The checkpoint entry is typed `Checkpoint` (a
  new `ChangeType`) and excluded from both the applied and the failed
  counts, so a plugin whose only action was the checkpoint now reads "no
  changes needed" with the checkpoint listed beneath it, instead of the
  misleading "1 change(s) applied". The CLI, batch and desktop apply
  summaries all inherit the corrected count.
- A fully compliant host no longer reports phantom pending changes in
  dry-run. The kernel and PAM validators carry a structured
  `validation_report_compliant_count` instead of appending an "N already
  compliant" line to the estimated changes, so the pending count reflects
  only genuine changes: the CLI shows "0 change(s) to apply (18 already
  compliant)", and batch and the desktop fleet view append "(N already
  compliant)" beside a true "0 change(s) pending"/"0 would change" rather
  than counting the summary line as an item to apply.
- The compliance report wizard's summary no longer shows scores an order of
  magnitude too small: colouring the score string before applying `{:.1}`
  in the `println!` template truncated the coloured string to one
  character wide instead of formatting the number (75.0% rendered as
  "7%"). The number is now formatted first and the finished string
  coloured afterwards.
- The compliance report wizard's output path prompt now expands a leading
  `~` or `~/` to the user's home directory and treats an existing
  directory (or input ending in `/`) as a destination folder, joining a
  default `compliance-report` filename, instead of saving a literal file
  named `~.txt` in the current directory.
- "N change(s) applied" no longer counts failed changes: the shared
  `ApplyResult` count helpers now treat only successful non-skipped
  changes as applied, with failures counted separately, so a partial
  apply reads "1 of 5 change(s) applied, 4 failed" in the CLI and the
  desktop summaries name failed changes instead of folding them into
  the applied or skipped totals.
- Privilege-blocked ("unchecked") checks in CLI scan output are now
  labelled with their own plugin's header instead of rendering an
  anonymous block that visually attached to the previous plugin, and
  duplicate entries sharing an `unchecked_check_id` collapse to a
  single line with an `(xN)` multiplier (matching the GUI), so an
  unprivileged audit scan shows 7 labelled lines instead of 25
  repeating ones while headers keep the honest raw count.
- Applying SSH hardening over a remote root session no longer locks the
  session out of the target host: when the apply itself runs as root
  through `--ssh`, `PermitRootLogin` is downgraded from `no` to
  `prohibit-password` (password root login stays blocked, key-based
  access survives the sshd restart) with an honest change description
  naming the downgrade. An existing `no` is never loosened, and a value
  already at `prohibit-password` (or stricter, e.g.
  `forced-commands-only`) is reported as a skipped change instead of
  being overwritten. Local applies still write the strict `no`, the
  scan recommendation stays `no` so a rescan reports the residual gap,
  and setting `no` remains a deliberate console step.
- `apply`, `checkpoint create` and `rollback` no longer demand LOCAL root
  when targeting a remote host with `--ssh`: the three commands checked
  the euid of the CLI's own process, so a remote root session was
  rejected with "Root privileges required" even though it was fully
  capable of doing the work through the executor. Privilege is now
  probed on the target session (`id -u`, falling back to `sudo -n
  true`), matching the check `batch apply`/`batch rollback` already
  used; the apply error message now also mentions connecting as root
  with `--ssh`.
- The desktop security score is restored on launch: the app now
  regenerates compliance reports from the last persisted scan session
  when it loads saved results, instead of showing "--" until a new scan
  is run.
- ConfigFormat::Auto now tries KeyValue format before SpaceSeparated
  when parsing config files, fixing a bug where directives with spaces
  around the `=` (e.g. `max_retries = 3` in `/etc/security/pwquality.conf`)
  were parsed with the current value as a literal `=` symbol, causing
  secure settings to appear insecure when scanned as root.
- firewall scan now checks all installed backends in a single pass
  instead of stopping after the first inaccessible probe, fixing a false
  `Firewall disabled` finding when the selected backend was inactive but
  another backend was permission-blocked and unknowable; unverifiable
  backends now report as unchecked instead of a red finding.
- pam, firewall, audit, ssh and mac no longer report false findings
  when scanned without root on a hardened host. Each previously treated
  a permission-denied read of a privilege-gated source as "value not
  set" or "feature absent" and raised a High/Critical finding for
  something it never actually inspected; each now classifies the
  permission failure and reports the affected checks as unchecked
  instead of a finding:
  - pam: `/etc/security/pwquality.conf` and the faillock/pwhistory
    threshold configs are root-only on a hardened host; a denied read
    no longer produces a "not set" finding per directive.
  - firewall: probing the live ruleset (nftables/ufw/firewalld) needs
    root; a denied probe now falls back to a root-free `systemctl
    is-active <unit>` hint for backend selection and reports the
    ruleset itself unchecked instead of "disabled".
  - audit: `auditctl -l` needs root to list loaded rules; a denied
    listing now reports one unchecked entry per expected rule instead
    of treating every rule as missing.
  - ssh: `/etc/ssh/sshd_config` is root-only on a hardened host; a
    denied read now reports every directive and crypto setting
    unchecked instead of "not configured".
  - mac: `aa-status --verbose` needs root; a permission-denied probe
    with AppArmor actually installed now reports enforcement unchecked
    instead of "no profiles enforced".

  kernel, services and permissions were audited for the same failure
  mode and need no change: kernel reads `/proc/sys/*`, world-readable
  on stock Linux (a scan error there means the sysctl does not exist,
  not that it is unreadable); the services scan issues two batched
  listings, `systemctl list-unit-files` and `systemctl list-units`,
  both unprivileged queries; permissions only needs directory traversal
  for `stat`, and `/etc/shadow` metadata (not content) reads fine
  unprivileged.
- Dark-theme select dropdowns rendered unreadable popup lists on the
  Schedule page, Notifications page and Compliance export control: the
  `<option>` entries fell back to the browser's native white popup with
  pale text because only `.theme-select` (theme toggle) and
  `.severity-filter select` (findings filter) carried the appearance
  reset, custom arrow and forced option colours needed for a themed
  popup. `.form-select` and `.format-select` are now part of the same
  shared rule group, so every select in the app (theme toggle, findings
  severity filter, schedule, notifications, compliance export) gets
  matching hover, focus and daywatch light-theme treatment from one
  definition instead of a partial or missing copy. As a side effect,
  `.format-select` also picks up a real border and focus colour again;
  it previously referenced two custom properties (`--border-default`,
  `--accent-primary`) that are not defined anywhere in the stylesheet,
  so its border and focus outline were silently dropped.
- `hardener batch report` now threads each host's unchecked checks
  through to the compliance generator instead of discarding them: a
  covered control whose only evidence is an unchecked check (root-only
  read, unprivileged remote scan) reports ManualReview, matching what a
  local `report` run already did, instead of a false Pass. The report
  wizard's closing summary now prints a "N check(s) could not be
  evaluated without root privileges" hint when the scan left any checks
  unverified.
- aborted scans (e.g. cancelled authentication) no longer leave running
  session rows in scan history.
- dismissing the polkit authentication prompt during a deep scan or an
  apply no longer shows a red error toast; cancellation is treated as a
  non-error and only resets the in-progress UI state.
- the "Run deep scan" button now shares one running flag across the
  Dashboard and Analysis pages, so both disable together for the
  duration of a single deep scan instead of only the page that
  triggered it.
- a failed compliance-report refresh after a successful deep scan is
  now surfaced as an error message instead of only a console warning,
  so the user knows the displayed score may be stale until the next
  scan.
- the desktop rate-limit notice now clears itself once its cooldown
  elapses instead of lingering as a red error banner demanding manual
  dismissal: the privileged-op cooldown is a transient wait, not a
  genuine failure, so the shared error banner parses the wait time out
  of the backend message and arms a timer for that wait plus five
  seconds, clearing the message when it fires - but only while the
  banner still holds the exact message the timer was armed for, so a
  later, unrelated error reusing the same banner is never wiped by a
  stale timer.
- firewall apply is now idempotent on nftables hosts: `nft add rule`
  always appends a fresh handle, so re-running apply previously stacked
  a duplicate of every baseline rule each time. Apply now ensures the
  managed `inet filter` table and `input` chain first (idempotent
  `nft add table`/`add chain`, fixing an ENOENT when a foreign
  `hook input` chain made the scan-time heuristic skip `enable()`), then
  reads the live chain and only adds rules whose canonical form is
  absent, reporting the rest as skipped. Matching is tolerant of nft's
  output formatting (quoted interface names, comma-joined state lists)
  and fails closed, re-adding a rule it cannot match rather than leaving
  a gap. ufw and firewalld already dedupe rule adds natively and were
  left unchanged.
- SSH apply no longer rewrites `sshd_config` or restarts sshd when
  nothing changed: the plugin now compares the hardened config against
  what it read and, when byte-identical, skips the backup, the write and
  the restart entirely (reporting a single skipped change) rather than
  restarting the very daemon that can drop the admin's own session for
  no reason. A remote-root PermitRootLogin guard-skip with no other
  drift is now a full no-op too. A drifting config still backs up,
  validates with `sshd -t`, writes and restarts exactly as before.
- Audit apply is now idempotent: it compares the rules file it would
  write against the current `/etc/audit/rules.d/hardening.rules` and,
  when byte-identical, skips the backup, the rewrite and the daemon
  reload entirely (reporting a single skipped change) instead of
  rewriting the file, churning a fresh timestamped backup and reloading
  auditd on every run. A drifting or absent file still backs up, writes
  and reloads with the same "Rule exists" flush-and-retry semantics as
  before; a failed read of the current file fails safe toward rewriting.
- Every plugin's deliberate no-op skips now carry `ChangeType::Skipped`
  uniformly: the SSH crypto and directive exception skips, the firewall,
  services and permissions policy exceptions, the SELinux "already
  enforcing" path and the audit category exception join the kernel and
  PAM skips in leaving the "N change(s) applied" count, so a fully
  compliant host reports zero applied changes across all eight plugins.

## [1.3.2] - 2026-07-18

### Fixed
- Local sysctl apply no longer fails on every runtime write: `LocalExecutor`
  wrote all files through a temp-file-plus-rename, but `/proc` and `/sys`
  reject file creation and cannot be renamed onto, so every live
  `/proc/sys/...` write failed outright. Kernel-interface paths now write
  directly (already atomic as a single syscall); persistent config paths
  such as `/etc/sysctl.d` keep the atomic-rename path unchanged.
- The dashboard's recent-activity card now appends ", N skipped" to its
  apply summary when skips occurred, matching the history section's
  wording; previously it showed only the applied-change count.
- Firewall backend selection now prefers the ACTIVE backend over the
  first one merely installed: on a host with ufw installed but disabled
  and nftables actually running the firewall (a common Arch setup),
  hardening previously drove the inactive ufw and left nftables
  untouched. Backends are now probed in the existing priority order
  (firewalld, ufw, nftables) and the first one reporting itself enabled
  wins; if none are active, selection falls back to the prior
  installed-order behaviour. The nftables activity check itself was
  tightened to require an actual input-hook chain in the ruleset rather
  than a bare `table`, since Docker, libvirt, and iptables-nft create
  their own nftables tables (NAT/routing, not filtering) that must not
  be mistaken for an intentional firewall.
- ufw rule mapping no longer sends two baseline rules through the wrong
  syntax: "allow established and related connections" is not a ufw rule
  at all (ufw tracks connection state implicitly) and is now recorded as
  a no-op instead of running `ufw allow` with no criteria, which ufw
  rejected as invalid syntax; "drop all other inbound by default" now
  runs ufw's real default-policy command, `ufw default deny incoming`,
  instead of the invalid `ufw deny` with no criteria.
- Applying audit rules no longer fails outright when the kernel audit
  configuration is immutable (`-e 2`, locked until reboot): both reload
  legs (`augenrules --load` and the `systemctl restart auditd` fallback)
  are expected to fail in that state, and on Arch the fallback is always
  refused anyway (the auditd unit ships `RefuseManualStop=yes`). The
  plugin now probes `auditctl -s` after a reload failure; if it reports
  the immutable state, the rules file is recorded as written with a
  reboot required to load it (a skipped change, not a failure) instead of
  failing the whole apply. A genuinely broken reload (immutability probe
  says otherwise) still fails as before.
- Applying audit rules a second time on the same host no longer fails at
  reload. `augenrules --load` merges `/etc/audit/rules.d/*.rules` but
  never clears kernel-resident rules from a prior load, so nothing in a
  standard setup ever ran the `-D` delete-all first; the second and every
  later apply collided with the still-loaded rules and augenrules
  refused with "Rule exists". When (and only when) the load fails with
  that duplicate collision, the reload now flushes the kernel rule set
  with a best-effort `auditctl -D` and retries the load once. A load
  failing for any other reason performs no flush, so the previously
  loaded rules keep running, and the healthy first-apply path never
  flushes at all. If the retried load still fails after a flush, the
  reported error discloses that audit rules may currently be unloaded
  and names the manual reload (`auditctl -R /etc/audit/audit.rules` or
  reboot); without a flush it states the previous rules are still
  active.
- A partial-failure apply no longer hides which plugins failed and why.
  The desktop app discarded the CLI's per-plugin JSON whenever `apply` or
  `rollback` exited 1 (both print their result before failing on a
  partial failure), so the GUI could only show the generic "One or more
  plugins failed to apply" banner; it now parses that payload on exit 1
  the same way Fleet Apply already did, so failed plugins render with
  their real per-change status. `apply --dry-run` had the identical gap
  and is fixed the same way. The CLI's human-readable table also printed
  a bare cross mark for a failed change with no indication why; it now
  prints the change's error message, indented and dimmed, underneath.
- The findings tab's "Min severity" and "View" dropdowns rendered
  legibly when closed but showed native white option lists with pale
  text once opened, because a themed `<select>`'s colour and background
  are not automatically inherited by its `<option>` entries. They now
  force option background and text colour explicitly, get a themed
  custom arrow in place of the native one, and pick up the same
  hover/focus treatment already used for the colour-theme picker.

## [1.3.1] - 2026-07-18

### Fixed
- The build identity no longer picks up an unrelated git repository: a
  tarball extracted inside a foreign checkout (such as yay's AUR package
  clone) stamped that repository's commit into `--version` instead of the
  `release` marker. The build script now only trusts a git toplevel that
  contains `scripts/build_identity.rs` itself.
- The PKGBUILD now pins `CARGO_TARGET_DIR` inside the build root, so a
  user-level cargo configuration with a global `[build] target-dir` no
  longer relocates the artifacts that `package()` installs from relative
  `target/` paths (published to AUR as 1.3.0-2).

## [1.3.0] - 2026-07-18

### Fixed
- The container test suite now aborts its pre-flight when the hardener
  binary cannot execute (for example a glibc version mismatch between the
  build host and the container), printing the loader error instead of
  reporting a passing version check and then failing every test.
- Applying hardening no longer fails on hosts without a MAC system: the
  mac-hardening plugin treated an absent SELinux/AppArmor as a plugin
  failure, which aborted every all-plugin apply (CLI and desktop) with
  "One or more plugins failed to apply". An absent MAC system is now
  recorded as a successful no-op skip, matching the scan finding and the
  dry-run preview.
- The Analysis run-scan handler and the global scan shortcut auto-generated
  compliance reports for only six frameworks, omitting ISO 27001, SOC 2,
  NIST 800-171 and FedRAMP. All framework lists (including the report
  picker) now derive from a single `ComplianceFramework::ALL` source, with
  a test locking every canonical id to the CLI and desktop parsers.
- The no-MAC-system no-op apply was recorded as a fabricated `ConfigFile`
  change, so a host without SELinux or AppArmor read as "1 change(s)
  applied" in the CLI and "1 changes made" on the desktop; the audit log
  continues to record the apply action itself. A new `ChangeType::Skipped`
  variant (matching the existing `ControlStatus::NotApplicable` and
  `FileRestoreAction::Skipped` idioms) marks no-op changes distinctly; the
  CLI and desktop renderers now count only real changes towards "N
  change(s) applied" and list skips separately. Applies to the
  no-MAC-system skip and the SELinux/AppArmor policy-exception skips alike.
- The AppArmor advisory that apply emits when AppArmor is present with no policy
  exception ("AppArmor detected - use aa-enforce...") also inflated the
  applied-change count despite touching nothing on the host; it now reports
  as a skip, consistent with the no-MAC-system fix above.
- The services plugin's existence probe called
  `systemctl list-unit-files <name>` without the `.service` suffix, which
  `list-unit-files` does not mangle the way `is-enabled`/`is-active` do: the
  pattern matched nothing, so every service looked absent and the plugin
  scanned, validated and applied as a silent no-op. The batched scan listings
  and the suffixed per-service probe now detect enabled services again
  (enabled Avahi/CUPS correctly fail CIS 2.2.3/2.2.4 instead of
  false-passing).
- The ssh plugin's three STIG crypto mappings carried V-IDs that name
  unrelated rules in the real RHEL 8 STIG (V-230290/1/2 are known-hosts
  authentication, Kerberos and separate-/var). Ciphers and MACs now carry
  their true V2R7 identifiers (`RHEL-08-010291`/V-230252 and
  `RHEL-08-010290`/V-230251, both CAT I), and the KexAlgorithms check no
  longer claims a STIG control at all: its rule was removed from the RHEL 8
  STIG in V2R6 and none exists in the RHEL 10 STIG.
- The SSH executor's remote `write_file` no longer appends a spurious
  trailing newline to newline-terminated content, so files written over
  `--ssh` (apply, checkpoint restore) round-trip byte-exact instead of
  growing by one newline per write. Caught by the new live-sshd
  integration tests.
- Scan-history findings are now persisted with the official display strings
  for severity and category (`CRITICAL`, `File System`) instead of Rust
  variant names (`Critical`, `FileSystem`). Existing rows are unaffected:
  severity counting is case-insensitive and the stored category string is
  never parsed back.
- A corrupted policy-exception entry in the desktop scan-history database now
  surfaces as a database error instead of being silently read back as "no
  exception". A stored exception suppresses findings, so an unreadable one
  must not vanish quietly.

### Added
- Build identity in version output: `hardener --version` and a quiet chip
  beside the desktop wordmark now show the git short SHA and build date
  alongside the semantic version, so a stale installed build is visible at
  a glance. Tarball builds without git report `release`;
  `SOURCE_DATE_EPOCH` is honoured for reproducible packaged builds.
- FedRAMP compliance framework: `report --framework fedramp` (CLI and desktop,
  including the fleet posture set, `--scenario all` and
  `--scenario government`) assesses against the FedRAMP Moderate baseline
  (Rev 5). FedRAMP's control set is NIST 800-53 at a baseline, so no new ids
  are invented: every mapping mirrors a plugin's existing 800-53 entry
  verbatim, filtered to membership in the official GSA rev5 Moderate baseline
  (version 5.1.1+fedramp-20240111-0, 323 controls). All 18 base controls the
  plugins cite are baseline members (including SC-5, SI-11 and SI-16, which
  800-171r3 tailors out), giving 19 distinct printed control ids across six
  800-53 families. Like SOC 2 and 800-171, the catalogue is derived from live
  plugin coverage, so every reported control is genuinely assessed.
- NIST SP 800-171 compliance framework: `report --framework 800-171` (CLI and
  desktop, including the fleet posture set, `--scenario all` and
  `--scenario government`) assesses against SP 800-171 Revision 3 (May 2024),
  the protection standard for Controlled Unclassified Information in
  nonfederal systems. Every requirement id is crosswalked from the plugins'
  existing 800-53 control entries via the official r3 source-control table:
  14 distinct requirements across six families (access control, audit,
  configuration management, identification & authentication, communications
  protection, system integrity). Controls that 800-171r3 tailors out as not
  CUI-related (SC-5, SI-11, SI-16) map nothing: the report never over-claims.
  Like SOC 2, the catalogue is derived from live plugin coverage, so every
  reported requirement is genuinely assessed.
- SOC 2 compliance framework: `report --framework soc2` (CLI and desktop,
  including the fleet posture set and `--scenario all`) assesses against the
  AICPA 2017 Trust Services Criteria (with the 2022 points of focus). All
  eight plugins map their checks onto five common criteria, CC6.1 (logical
  access), CC6.6 (boundary protection), CC6.8 (unauthorised software), CC7.1
  (configuration-change detection) and CC7.2 (anomaly monitoring), each
  mapping mirroring the check's existing sourced NIST/CIS intent. SOC 2 has no
  curated catalogue: its control list is derived from live plugin coverage, so
  every reported criterion is genuinely assessed (Pass/Fail, never a false
  pass). The desktop compliance tab also gains the previously missing
  ISO 27001 checkbox.
- RHEL 10 compliance profiles: `report` and `batch report` render DISA RHEL 10
  STIG V1R1 and CIS RHEL 10 Benchmark v1.0.1 control identifiers on
  RHEL-10-family hosts (RHEL/Rocky/Alma 10). Profiles resolve automatically
  from the scanned system's `/etc/os-release` (per host in batch, through the
  scan executor for `--ssh` targets) and are overridable with
  `--profile <generic|rhel10>`. Translation happens at report time from
  sourced tables (official DISA V1R1 XCCDF; ComplianceAsCode's `cis_rhel10.yml`
  v1.0.1 encoding): canonical controls without a sourced counterpart are
  omitted from the profiled report rather than guessed, and generic STIG
  headings now name their RHEL 8 baseline honestly. Desktop report and fleet
  posture resolve the same way.
- Per-host scan history in the desktop fleet view: expanding a host row now
  shows its persisted sessions (from the scheduler database that `batch scan`
  and scheduled scans write) with severity counts and a better/worse/same
  trend per scan. Ad-hoc targets are stored in their canonical
  `user@host:port` form so the GUI's display names match the CLI's history
  keys.
- Live per-host progress during desktop fleet scans: the Fleet page now
  shows each host as pending/finished/failed with an n-of-total counter
  while the scan runs, driven by a `fleet-progress` Tauri event emitted as
  each host completes. Progress is best-effort and purely cosmetic: the
  scan's outcome remains the awaited command result.
- Ad-hoc SSH targets in the desktop fleet pages: both **Fleet** (scan) and
  **Fleet Apply** (apply/rollback) now accept `user@host[:port]` targets that
  are not saved in the inventory, matching the CLI's `--ssh` flag. The
  target parser is shared between CLI and GUI (one definition in
  `hardener-types`), and the Fleet Apply dry-run gate treats a changed
  ad-hoc set as a new selection.
- End-to-end integration tests for `batch scan/report/apply/rollback` against
  a live sshd (`#[ignore]`, `SSH_TEST_HOST` convention), closing the gap where
  a *successful* SSH connection was never exercised by the suite, plus a
  `boot-ssh-test-container.sh` fixture that boots a test container with
  networking and an authorised test key.
- Docker image for containerised read-only auditing
  (`packaging/docker/Dockerfile`, built from the repository root): a
  `FROM scratch` image carrying only the static musl `hardener` binary. `scan`
  and `report` run read-only against mounted host state (`--pid=host`,
  `-v /etc:/etc:ro` and friends); `systemctl`/D-Bus-dependent checks degrade
  to tool-unavailable findings, and `apply` is deliberately unsupported
  in-container. Usage and the capability boundary are documented in
  `packaging/docker/README.md`.

- `hardener scan --timings`: per-plugin timing table (slowest first, from each
  plugin's self-reported `scan_duration_us`) plus summed plugin time and wall
  clock, written to stderr so JSON stdout stays machine-parseable.

### Changed
- Desktop layout compacted: the shared spacing scale, card and control
  paddings, summary tiles and page title sizes all tighten so more content
  fits above the fold on every page.
- Documentation restructured into `docs/guide/`, `docs/reference/`,
  `docs/architecture/`, `docs/contributing/`, `docs/design/` and
  `docs/security/` (with archived plans and the resolved 2026-02-25
  internal audit under `archive/`); `ROADMAP.md` and `NEXT.md` moved under
  `docs/`. All intra-repo links and the doc validators follow the new
  tree. New docs: a documentation index, a getting-started guide, a
  symptom-organised troubleshooting guide, a full configuration
  reference and a plugin-authoring guide; the README single-sources
  usage, configuration and roadmap content to them.
- Test tooling consolidated: the five per-distribution container
  scripts became `scripts/containers/create-container.sh <distro>`, the
  four per-desktop polkit wrappers became
  `scripts/test/polkit/test-polkit.sh <desktop>`, and the separate
  parallel runner variants merged behind a `--parallel` flag. Scripts
  now live in `scripts/{containers,test,validate,release,dev}`
  subdirectories.
- Packaging inputs moved under `packaging/`: `data/` is now
  `packaging/assets/` and `systemd/` is `packaging/systemd/`. Install
  destinations are unchanged; built packages are identical.
- Test tooling deduplicated: the six copies of `resolve_target_dir`, the
  three `CONTAINERS`/`DISTRO_ORDER` distro tables (plus the same names
  hardcoded in `create-container.sh`), the colour/box-banner preambles, and
  the parallel job-pool frame duplicated across the cross-distro and Web UI
  GUI runners now live in `scripts/lib/common.sh` and
  `scripts/lib/parallel.sh`. Each runner's serial and `--parallel` code
  paths share one `run_single_distro` instead of carrying two near-identical
  bodies, and the cross-distro parallel runner reads its pass/fail/skip
  counts back from the persisted per-distro logfile instead of a
  `.passed`/`.failed`/`.skipped`/`.total` temp-file relay. `create-container.sh`'s
  Fedora and Rocky (RHEL) bootstraps, identical bar the image and one
  package name, are now one parameterised `bootstrap_dnf_family` (openSUSE's
  zypper bootstrap stayed separate; its user/group setup diverges enough
  that folding it in would cost more clarity than it would save). No CLI
  flag, invocation path or output file changed.
- The CLI `--framework` flag and the desktop framework parser each
  hand-maintained their own alias table for legacy framework spellings
  (`pci`, `iso`, `soc-2` and similar). Both now delegate to a new
  `ComplianceFramework::from_id`, the single source of truth for framework
  identifiers; every spelling either parser accepted before still parses,
  and the two alias sets are merged so `iso-27001` (desktop-only) and `iso`
  (CLI-only) are both accepted everywhere now.
- README presentation overhaul (issue #23): new Midnight Teal wordmark
  (`docs/assets/logo.svg` + dark variant, selected via `<picture>` and
  `prefers-color-scheme`), shields badges recoloured to the same teal palette
  plus a CI workflow-status badge, the long CLI usage fence folded into a short
  "most common commands" block with one collapsible `<details>` section per
  verb, plugin/distro table statuses and completed roadmap headings rendered
  as ✅ glyphs, and the ASCII crate tree replaced by a Mermaid dependency
  graph verified against the workspace manifests (directory layout kept in a
  collapsible block). Stale counts refreshed: tests badge now reads 750+ and
  the compliance crate is annotated with its 10 frameworks.
- Scan performance: the `scan` and `report`/`batch` scan paths now run all
  plugins concurrently (`futures::future::join_all`; output order is
  preserved by rendering in plugin order), `LocalExecutor` spawns commands
  through `tokio::process` so concurrent scans genuinely overlap, and the
  services plugin batches its systemctl probing: two pattern-filtered
  listings (`list-unit-files`/`list-units`) for the whole scan instead of up
  to three spawns per service. Measured locally (debug build, 8 plugins):
  wall clock ~25 ms → ~10 ms per scan; the services plugin ~13 ms → ~8 ms and
  15 spawns → 2. Remote scans gain more: each spawn saved is an SSH
  round-trip. The scheduler's `PluginManager::execute_scan` stays
  deliberately sequential: it honours the dependency graph and only the
  daemon uses it. Criterion benches remain deliberately out of scope; the
  `--timings` flag plus these recorded numbers are the measurement story.

### Security
- Per-command Tauri capability ACLs for the desktop app (SAM-039, issue #22):
  `src-tauri/build.rs` now declares all 29 IPC commands via
  `tauri_build::AppManifest`, autogenerating an `allow-*`/`deny-*` permission
  pair per command and enabling Tauri's runtime ACL check for application
  commands. The main-window capability grants each permission explicitly,
  ordered by risk tier, so any single command can be revoked by removing one
  line from `capabilities/default.json`. Enforcement is verified by
  mock-runtime tests (`src-tauri/src/acl_tests.rs`): invoking an ungranted
  command is rejected by the ACL layer before dispatch. Layers on top of the
  existing IPC validation, `PrivilegedOpGuard`, and pkexec boundary.

## [1.2.2] - 2026-07-02

### Fixed
- **Checkpoint rollback could delete files with `0000` permissions.** The
  executor captured a file's mode with the type bits masked off, so a regular
  file whose permissions are `0000` (as `/etc/shadow` and `/etc/gshadow` ship on
  Arch Linux) was recorded as mode `0` (indistinguishable from "did not exist
  at checkpoint time") and rollback removed it instead of restoring its
  permissions. The local and SSH (`--ssh`) executors now preserve the file-type
  bit, so an existing file is never mistaken for an absent one.
- **The permissions plugin's apply → rollback cycle aborted with a
  path-not-allowed error.** The account-database files newly checkpointed for
  CIS 6.1.2-6.1.5 (`/etc/passwd`, `/etc/group`, `/etc/shadow`, `/etc/gshadow`)
  were absent from the rollback allowlist, so rolling back a permissions
  checkpoint failed outright (the cross-distro suite's per-plugin lifecycle
  exited 1 on every distribution). They are now allow-listed. Regression tests
  cover both issues at the unit, executor, and end-to-end rollback levels.

## [1.2.1] - 2026-07-01

### Fixed
- Documentation version references and the README version badge now read the
  current release. The v1.2.0 source tarball shipped a README still showing the
  1.1.0 badge (the fix landed just after the v1.2.0 tag); this patch makes the
  packaged docs consistent.

## [1.2.0] - 2026-07-01

### Added
- **CIS compliance coverage completion.** Eleven curated CIS controls are now
  genuinely assessed instead of `ManualReview`: file permissions on
  `/etc/{passwd,group,shadow,gshadow}` (6.1.2-6.1.5), ICMP redirect and
  martian-packet sysctls (3.2.2-3.2.4), `xinetd` removal (2.1.1), firewall
  installed (3.4.1.1), and faillock/pwhistory (5.3.2/5.3.3). `report --framework
  cis` now reports 6 `ManualReview` (down from 17): the remainder are honestly
  out of scope (cron.allow, sshd_config perms, SSH Protocol 2, SELinux
  bootloader/policy, X11). Each newly-checked item also gains a
  checkpoint-protected apply action.
- **Polkit desktop-environment test tooling.** New `scripts/detect-polkit-agent.sh`
  diagnostic plus a `test-polkit-matrix.sh` harness and GNOME/KDE/XFCE/no-agent
  wrappers that validate `pkexec` privilege escalation across desktops, and a
  `docs/de-compatibility.md` matrix documenting the polkit agent each DE needs.

- **Desktop Fleet Apply page**: apply and roll back hardening across saved
  hosts over SSH from the GUI, by shelling out to the audited `batch apply`/`rollback`
  CLI. Mandatory dry-run preview + confirmation before any change; the page is
  read-only until you confirm.
- **Desktop fleet view.** A new read-only **Fleet** page scans several saved
  inventory hosts concurrently and shows each host's severity posture
  (per-host critical/high/medium/low/info tallies, expandable to that host's
  findings). Reuses the single-host scan path in-process; per-host failure is
  isolated. Fleet apply/rollback and compliance scoring remain CLI-only.
- **Desktop fleet view: compliance scores.** Each fleet host row now shows a
  colour-coded CIS compliance score, and the row's expander lists every
  framework's score with pass/fail/manual/NA counts. Derived in-process from the
  findings already scanned (no extra SSH); the view remains read-only.

### Fixed
- **`polkit` was missing from the Arch package's `depends`.** Installing the AUR
  package could leave a system without polkit, so `pkexec` privilege escalation
  (apply / rollback) would fail. `polkit` is now a hard dependency, with
  `optdepends` recommending an agent per desktop; RPM gains `Recommends`/`Supplements`
  and Debian a `Suggests` for the same.

### Security
- **RUSTSEC-2026-0190**: Updated `anyhow` 1.0.100 → 1.0.103, fixing an
  unsoundness (undefined behaviour) in `Error::downcast_mut()` after
  `Error::context()`.
- **RUSTSEC-2026-0192**: `ttf-parser` flagged unmaintained with no safe upgrade;
  accepted in `deny.toml`. Transitive via `krilla`→`rustybuzz` for PDF
  compliance-report export; no first-party usage, no runtime attack surface.
- **Permission checks never loosen `/etc/shadow`/`/etc/gshadow`.** These files
  are distro-variant (`0000` on RHEL, `0640` on Debian); the check now uses an
  allowed-bits mask so a stricter mode is compliant and apply only ever strips
  disallowed bits, never adding them.
- **faillock/pwhistory apply never loosens a stricter setting.** `deny`/`remember`
  use a threshold comparison (`deny ≤ 5`, `remember ≥ 5`); a stricter existing
  value is compliant and apply writes the CIS boundary only when the current
  value actually violates it. The effective value is read from either
  `/etc/security/{faillock,pwhistory}.conf` **or** an inline `pam_faillock.so`/
  `pam_pwhistory.so` argument in the PAM stack (which overrides the `.conf`), so
  a host configured inline is no longer misreported. A stricter per-host override
  is honoured (clamped so it can never loosen below the CIS baseline); when a
  non-compliant value is set inline in the PAM stack, apply refuses to auto-edit
  the auth stack and reports the manual action instead.

## [1.1.0] - 2026-06-24

### Added
- **`hardener batch apply`**: apply hardening across many hosts concurrently.
  Dry-run by default (validates each host and reports what would change); pass
  `--execute` to perform real changes. Before executing on a host the command
  probes for privilege (uid 0 or passwordless `sudo`); a non-privileged host is
  isolated as failed while the others proceed. On `--execute` each host gets an
  automatic host-keyed checkpoint and a best-effort audit-log entry. Tiered exit
  codes: 0 all clean, 1 any apply or validation failure, 2 any connect, privilege
  or usage error. Flags mirror `batch scan`: `--all`, `--host`, `--ssh`,
  `--plugin`, `--concurrency`, `--format`, `--output`, `--quiet`.
- **`hardener batch rollback`**: roll back many hosts concurrently to their
  latest per-plugin checkpoint (`<plugin-id>-pre-apply`). Dry-run by
  default (previews per host which checkpoint(s) would be restored); pass
  `--execute` to restore. Before executing on a host it probes for privilege
  (uid 0 or passwordless `sudo`) and isolates a non-privileged host as failed
  while the others proceed. Restores reuse the host-keyed checkpoints created by
  `batch apply`, so a checkpoint is never restored onto a different host; each
  `--execute` host gets a best-effort audit-log entry. Tiered exit codes: 0 all
  clean, 1 any checkpoint restore failure, 2 any connect, privilege or usage
  error. Flags mirror `batch apply`: `--all`, `--host`, `--ssh`, `--plugin`,
  `--execute`, `--concurrency`, `--format`, `--output`, `--quiet`.
- **`hardener batch report`**: assess multiple hosts against a compliance
  framework or scenario in one concurrent run, printing a fleet posture table
  (host × framework → score and pass/fail/manual/N-A control counts) with a
  tiered exit code (0 compliant / 1 failing control / 2 host error) for CI
  gating. Reuses the `batch scan` engine; `--format json` and `--output`
  supported.
- **Per-host security trend.** `hardener history trends --host <key>` charts a
  host's completed scans oldest-first: per-severity counts, the change in total
  findings, and a per-scan direction (`better`/`worse`/`same`) computed by
  severity priority (a new critical outranks any number of lower-severity
  improvements). Derived on query from the persisted scan history; no score is
  stored. `--format json` emits the trend points for automation.
- **Regression detection / CI gate.** `hardener history regressions [--host <key>]`
  reports hosts whose latest completed scan is worse than the previous one (by the
  same severity priority as trends) and exits `1` when any regression is found, so
  it can gate CI; `0` when clean. `--format json` emits the regression records.
- **Scheduled-scan regression alerts.** The scheduler can now notify (email/webhook)
  when a scheduled scan is *worse than the host's previous scan*, not only when it
  has findings above a threshold. New `notify_mode` setting: `findings` (default,
  unchanged behaviour), `regression` (quiet until the posture worsens), or `both`.
  Regressions are measured at the existing `notify_min_severity` floor and the
  alert is annotated with the per-severity deltas. Self-deduping: fires only on
  the scan where the posture changes.
- **Batch scan persists per-host history.** `hardener batch scan` now records each
  host's results to the scan-history database keyed by host (the inventory name,
  or `user@host:port` for ad-hoc `--ssh` hosts); read them back with
  `hardener history list --host <key>`. Persistence is best-effort: a history
  write failure never changes a host's scan result. The history pool now uses
  SQLite WAL so concurrent per-host writes are safe.
- **Multi-host batch scanning.** `hardener batch scan` scans many hosts at once
  (`--all`, `--host a,b`, ad-hoc `--ssh user@host`) with bounded concurrency
  (`--concurrency`), a per-host + rollup report (text or `--format json`), and
  tiered CI exit codes (0 clean / 1 findings / 2 host or usage error). The host
  inventory (`~/.config/linux-hardener/hosts.toml`) is now shared between the CLI
  and the desktop GUI via `hardener_core::inventory`.
- **ISO/IEC 27001:2022 compliance framework.** The empty `ISO27001` stub is
  replaced with the full 93-control Annex A:2022 catalogue (Organizational,
  People, Physical, Technological themes), and plugin findings map to the
  Technological controls, so ISO 27001 reports now assess real system state.
- **Multi-framework compliance mappings.** All 8 plugins now tag findings with
  STIG, NIST 800-53, PCI-DSS, HIPAA, GDPR and ISO 27001:2022 control IDs
  (sourced from ComplianceAsCode/SSG and the project catalogues) alongside CIS,
  so every framework genuinely fails on insecure systems instead of only
  reporting `ManualReview`. A wrong mapping can only cause a false *failure*,
  never a false pass.
- **Plugin-declared compliance coverage (single source of truth).** Each plugin
  now exposes `coverage()` (the complete set of `(framework, control)` it can
  assess) aggregated by `hardener_plugins::compliance_coverage()` and injected
  into the report generator. This replaces the framework-level
  `AUTOMATED_FRAMEWORKS` flag with per-control coverage, so partial framework
  support is reported honestly.
- **Accurate `Pass` for hardened systems.** A control the engine assesses and
  finds compliant now reports `Pass` for *every* framework, not just CIS, so a
  genuinely hardened host scores accurately instead of being buried under
  `ManualReview`.
- **SSH crypto-algorithm hardening.** The SSH plugin now hardens `KexAlgorithms`,
  `Ciphers` and `MACs`, including post-quantum key exchange
  (`mlkem768x25519-sha256`). It auto-detects what the host's OpenSSH supports
  (`ssh -Q …`) and only ever writes the intersection with a strong allow-list, so
  it cannot set an unknown algorithm (no lockout) or a weak one (no downgrade),
  and validates the candidate config with `sshd -t` before restarting.

### Fixed
- **Corrected HIPAA citations on kernel hardening controls.** The kernel plugin
  cited HIPAA `164.312(c)(1)` (Integrity) on six exploit-mitigation sysctls,
  which guard against memory disclosure rather than ePHI alteration. Cross-checked
  against the upstream SSG `references:` blocks: where SSG maps these rules to
  HIPAA it cites `164.312(a)` (Access Control), never `(c)(1)`, and for several it
  carries no HIPAA reference at all. ASLR, `dmesg_restrict` and `suid_dumpable`
  are re-cited to `164.312(a)(1)`; `kptr_restrict`, `yama.ptrace_scope` and
  `protected_hardlinks/symlinks` (no SSG HIPAA reference) drop the mapping. The
  permissions plugin (credential files) and MAC plugin, which already carried
  `164.312(a)(1)` alongside the `(c)(1)` citation, drop the redundant `(c)(1)` to
  match the same SSG preference. NIST, STIG, CIS, GDPR and ISO mappings are
  unchanged.
- **Removed an unsourced CIS mapping.** The kernel plugin tagged
  `fs.protected_hardlinks` / `fs.protected_symlinks` with CIS `1.6.1`, but the
  upstream SSG rules (`sysctl_fs_protected_hardlinks/symlinks`) carry no CIS
  reference, and `1.6.1` is the Mandatory Access Control subsection header (the
  curated catalogue already lists `1.6.1.1`-`1.6.1.4` there). The mapping is
  dropped; the sourced NIST `CM-6(a)`/`AC-6(1)` and STIG `OL08-00-010373/4`
  mappings are kept.
- **Desktop compliance commands build again.** The phase-3 coverage change gave
  `ReportGenerator::new` a second `coverage` parameter but the Tauri
  `generate_compliance_report` / `export_compliance_report` commands still called
  the one-argument form, so the desktop crate failed to compile. Both now inject
  `hardener_plugins::compliance_coverage()`, matching the CLI. (The frontend
  `dist/` already exists, so this was the desktop crate's only build blocker.)
- **Ad-hoc batch SSH targets honour a `:port` suffix.** `hardener batch scan
  --ssh user@host:2222` now connects on the given port instead of always
  defaulting to 22; an unbracketed IPv6 literal keeps the default port (it has no
  unambiguous `host:port` form).
- **Honest reporting for not-yet-assessed frameworks.** Control results are
  derived from scan findings, which initially carried CIS control IDs only. For
  frameworks without mappings yet (STIG, NIST, PCI-DSS, HIPAA, GDPR), a control
  with no matching finding previously defaulted to `Pass`, reporting coverage the
  engine had not actually evaluated. Such controls now report `ManualReview`
  until a mapping exists, and the generator surfaces any finding-referenced
  control missing from a framework's catalogue, so an incomplete mapping can
  only ever over-report a failure, never a pass.
- **Remote checkpoint capture and restore now operate on the remote host.**
  Previously, `apply --ssh` and `rollback --ssh` would snapshot and restore files
  on the controller rather than the target. Checkpoint operations now run through
  the active `SystemExecutor`, so remote sessions correctly read and write files on
  the remote. Checkpoints are keyed by host; rollback refuses to restore one host's
  checkpoint onto another.

### Changed
- **`tauri` 2.11.2 → 2.11.3.** Routine patch bump (no CVE); pulls the matching
  `tauri-runtime`/`tauri-utils`/`wry` updates in the lockfile.
- **Curated CIS SSH section completed.** The curated CIS catalogue now lists the
  strong-crypto SSH controls `5.2.14`-`5.2.16` (Key Exchange, Ciphers, MACs)
  alongside the existing `5.2.x` entries, so the SSH plugin's crypto assessment
  is reflected in the curated standard rather than surfacing only via the
  coverage merge.
- **Non-CIS catalogues are derived from plugin coverage.** The hand-written
  STIG / NIST 800-53 / PCI-DSS / HIPAA / GDPR catalogues (whose identifier
  schemes diverged from the upstream (SSG) IDs the plugins emit, producing
  duplicate and `ManualReview`-only noise) are removed. Each of those
  frameworks' reports now lists exactly the controls the engine assesses, on a
  single identifier scheme. CIS and ISO/IEC 27001:2022 keep their curated
  catalogues (the full standard, with unassessed controls flagged
  `ManualReview`).
- **Executor abstraction relocated to `hardener-common`.** `SystemExecutor`,
  `FileMetadata`, `CommandOutput`, and `MockExecutor` now live in
  `hardener-common` (under `executor/`), re-exported from `hardener-core` for
  source compatibility. `SystemExecutor` gained a `read_dir` method;
  `FileMetadata` gained `uid` and `gid` fields.

### Removed
- **Obsolete SSH `Protocol 2` directive.** Modern OpenSSH ignores the `Protocol`
  keyword (SSHv1 was removed years ago), so enforcing it was vestigial.
- **Hand-written non-CIS framework catalogues** (`frameworks/{stig,nist,pci,
  hipaa,gdpr}.rs`) and the `AUTOMATED_FRAMEWORKS` / `is_automated` API, replaced
  by coverage-derived catalogues and per-control coverage (see above).

### Security
- **RUSTSEC-2026-0185**: Updated `quinn-proto` 0.11.14 → 0.11.15 (remote memory
  exhaustion, CVSS 7.5: unbounded out-of-order QUIC stream reassembly; pulled
  transitively).
- **RUSTSEC-2026-0173**: `proc-macro-error2` flagged unmaintained with no safe
  upgrade; accepted in `deny.toml`. Compile-time-only proc-macro, transitive via
  the Leptos macro stack (`leptos_macro`/`leptos_router`/`rstml`), no runtime
  attack surface.
- Pruned two stale `deny.toml` advisory ignores no longer present in the resolved
  dependency graph: `RUSTSEC-2024-0429` (`glib`) and `RUSTSEC-2026-0097` (`rand`).

## [1.0.5] - 2026-05-24

### Security
- **CVE-2026-42184 / GHSA-7gmj-67g7-phm9**: Updated `tauri` 2.9.5 → 2.11.2, fixing an origin-confusion flaw that could let remote pages invoke local-only IPC commands.
- **RUSTSEC-2026-0141**: Updated `lettre` 0.11.19 → 0.11.22 (TLS hostname verification bypass in the Boring TLS backend; not exposed: the project builds `lettre` with the rustls backend).
- **RUSTSEC-2026-0104**: Updated `rustls-webpki` 0.103.12 → 0.103.13 (reachable panic when parsing a certificate revocation list).

## [1.0.4] - 2026-04-15

### Changed
- Updated to Rust edition 2024.
- Bumped all dependencies to latest compatible versions.

## [1.0.3] - 2026-02-28

### Added (Testing Infrastructure)
- **Parallel test runners**: 4 new scripts for concurrent cross-distro testing
  - `run-gui-tests-parallel.sh`: Web UI tests across 5 distros simultaneously
  - `run-cross-distro-tests-parallel.sh`: CLI tests across 5 distros simultaneously
  - `run-desktop-tests.sh`: Tauri desktop GUI tests (auto-starts app)
  - `run-all-tests-parallel.sh`: Master runner with `--desktop` flag
- **Scripts documentation**: `scripts/README.md` expanded with +207 lines covering all parallel test workflows

### Fixed (GUI Tests)
- **TabBar selector migration**: GUI tests now use `getByRole('tab', { name: '...' })` instead of deprecated `.section-btn` class selectors
  - Aligns with Analysis and Hardening pages' migration to shared `TabBar` component (v1.0.2)
  - Affects `hardening.spec.js`, `themes.spec.js`, `errors.spec.js`, `helpers.js`

### Changed
- Removed unused theme screenshots from `pics-debug/`

## [1.0.2] - 2026-02-28

### Fixed (CLI)
- **Daemon status crash**: `daemon status` no longer panics when no scan history exists
- **Checkpoint list crash**: `checkpoint list` handles empty database gracefully
- **Report wizard crash**: Interactive wizard no longer panics on empty scan results
- **Stderr routing**: Progress messages now sent to stderr, keeping stdout clean for piping (`report` command)
- **Idempotent directory creation**: State initialisation no longer fails if directories already exist
- **User-mode systemd**: `systemd install --user` now generates correct user-scoped unit paths

### Added (Desktop UX)
- **Keyboard navigation**: Global shortcuts: Ctrl+1-5 (page nav), Alt+T (theme cycle), Escape (close panels/fullscreen), F11 (fullscreen)
- **ARIA accessibility**: Full WAI-ARIA tabs pattern (`role="tab"`, `role="tablist"`, `role="tabpanel"`), skip link, `aria-selected`, `aria-live` regions
- **Shared TabBar component**: Reusable `TabBar` with keyboard nav (ArrowLeft/Right, Home, End) and ARIA, migrated Analysis and Hardening pages
- **CopyButton component**: Async Clipboard API integration with visual feedback for compliance reports
- **ConfirmDelete component**: Inline delete confirmation to prevent accidental checkpoint deletion
- **Findings grid keyboard nav**: Arrow keys, Enter/Space to open detail, full focus management
- **95 automated desktop tests**: `tauri-ux-test.sh` (49 tests), `tauri-functional-test.sh` (46 tests), `run-tests.mjs` (21 Playwright tests)

### Changed
- **TabBar migration**: Analysis page (Findings/Compliance/History) and Hardening page (Configure/History) now use shared `TabBar` component instead of page-specific tab implementations
- **Focus management**: Tab focus race condition resolved; keyboard focus properly tracked across tab switches

## [1.0.1] - 2026-02-27

### Fixed
- Source checksum updated for AUR package

## [1.0.0] - 2026-02-27

### 1.0.0: Production Release

First stable release. Feature-complete Linux system hardener with 8 security plugins, CLI and desktop GUI, compliance reporting across 6 frameworks, remote SSH scanning, scheduled scanning with notifications, and checkpoint/rollback. Validated across 5 Linux distributions (Arch, Debian, Fedora, Rocky 9, openSUSE).

### Added
- Installation guide covering all 5 distro families (`docs/INSTALL.md`)
- Package install validation scripts for cross-distro packaging QA
- Distribution packages: AUR PKGBUILD, RPM spec, Debian packaging tree

### Changed
- All 53 internal security audit findings resolved
- Extracted shared helpers to reduce code duplication across UI and package crates
- SECURITY.md updated with 8 security practices, corrected 3 stale Known Limitations
- 505+ tests pass, clippy clean, native + WASM builds clean

### Fixed
- Systemd `ReadWritePaths` covers all required runtime directories
- Man page URL corrected to project homepage
- Tauri plugin ID matches canonical `service-minimisation`
- AUR, RPM, and Debian packaging install all data files correctly

## [0.3.3] - 2026-02-25

### Added (v1.0.0 Infrastructure 2026-02-25)
- **Packaging Infrastructure**: Complete build specs for three distribution families
  - AUR `PKGBUILD` with musl CLI + Tauri desktop builds
  - RPM `.spec` for Fedora/RHEL/openSUSE with systemd integration
  - Debian packaging (`debian/control`, `rules`, `changelog`, `postinst`, `prerm`, `copyright`)
- **Systemd Units**: `linux-hardener.service` (oneshot) and `linux-hardener.timer` (daily at 02:00)
  - Security hardened: `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTemp`
- **Desktop Entry**: XDG `.desktop` file for application launcher integration
- **Config Example**: Comprehensive `data/config.toml.example` with all 8 plugin sections documented
- **Polkit Policy**: `com.tidynest.linux-hardener.policy` for nicer pkexec authentication dialogs
  - Separate actions for apply and rollback with descriptive messages
  - `auth_admin_keep` for active sessions (avoids repeated password prompts)
- **Man Page**: `data/hardener.1` troff man page covering all commands, options, and examples
- **High Contrast Theme**: WCAG AAA accessibility theme with 7:1+ contrast ratios
  - Pure black background with bright white text for maximum readability
  - High-saturation semantic colours chosen for colour-blind distinguishability
  - Available in theme selector dropdown alongside existing 6 themes

### Changed (Test Quality 2026-02-25)
- **Assertion Messages**: Added descriptive messages to 178+ bare `assert!()` calls across 12 test files
  - Failure output now shows what was expected and the actual value
  - Consistent patterns: `.is_ok()` shows error, `.contains()` shows searched value, `.is_empty()` shows contents
- **Test Output Cleanup**: Removed 80+ `println!`/`eprintln!` calls from test code
  - Some replaced with proper assertions; others simply removed (test output noise)
  - Net reduction of 422 lines while improving test diagnostics

### Changed (UI Polish Pass 2026-02-24)
- **Dashboard**: `RecentActivity` card no longer stretches to fill remaining page height
  - Removed `flex: 1 1 auto` and `min-height: 150px`, card sizes to content
  - Empty-state hint directs users to Quick Actions above
- **Remote Page**: Empty right panel replaced with numbered quick-start guide
  - Dropped `min-height: 400px` on `.remote-layout`
  - "Getting Started" guide with CSS-counter numbered steps
- **Hardening Configure Tab**: Security Profile and Plugin Control now side-by-side
  - Shared `.two-col-row` CSS class for consistent two-column layouts
  - Preview Changes button is standalone (removed unnecessary Card wrapper)
- **Hardening History Tab**: Latest Apply and Latest Rollback now side-by-side
  - Directional empty-state guidance ("Configure and apply hardening in the Configure tab...")
  - System Checkpoints table remains full-width below
- **Scheduler Page**: Cards no longer height-stretch to match sibling
  - `align-self: start` prevents shorter Notifications card from expanding
  - Removed `margin-top: auto` that pinned buttons to bottom of stretched cards

### Added (Config File Picker 2026-02-24)
- **Config File Picker**: GUI equivalent of CLI `--config FILE` flag on Hardening page
  - Text input + native file dialog (Browse button) via `tauri-plugin-dialog`
  - Inline validation with one-line summary (plugin count, directives, exceptions)
  - Config path threaded through scan, apply, dry-run, and rollback commands
  - `ConfigSummary` type in `hardener-types` for WASM-safe validation results

### Added (Scheduler UI 2026-02-24)
- **Scheduler Configuration Page**: New top-level "Scheduler" page for configuring scan scheduling and notifications
  - Schedule section: enabled toggle, cron presets (Daily/6h/12h/Weekly) with custom cron input, plugin checkboxes, severity threshold
  - Notification section: email recipients and from address, webhook endpoint with Slack/Discord/Generic format
  - Test notification button with inline success/failure feedback
- **WASM-safe Scheduler Types**: `SchedulerUiConfig`, `NotificationUiConfig`, `EmailUiConfig`, `WebhookUiConfig`, `TestNotificationResult` in `hardener-types`
- **Tauri IPC Commands**: `get_scheduler_config`, `save_scheduler_config`, `test_notification` with `toml_edit` for surgical config updates
- **Mock Handlers**: 3 new scheduler IPC mock handlers for GUI testing

### Added (Rollback JSON Output 2026-02-23)
- **Structured Rollback Results**: `checkpoint rollback` now returns per-file restore status
  - `RollbackResult` with `rollback_success`, `rollback_checkpoint_id`, `rollback_files`
  - `FileRestoreResult` per file: path, action (Restored/Removed/PermissionsRestored/Skipped), success, error
  - `FileRestoreAction` enum for discriminating restore types
  - CLI outputs JSON (`--format json`) or human-readable summary with colour-coded status
  - Non-zero exit code on partial rollback failure
- **GUI Rollback Detail**: Tauri GUI now parses and displays per-file rollback results
  - Rollback types (`RollbackResult`, `FileRestoreResult`, `FileRestoreAction`) canonicalised in `hardener-types` for WASM compatibility; `hardener-state` re-exports to avoid duplication
  - `run_rollback` Tauri command returns `RollbackResult` instead of `bool`
  - WASM bindings deserialise structured result; `AppState.rollback_result` reactive signal stores it
  - "Latest Rollback" card in History section shows success/failure, file count, and per-file restore actions
- **Extended Tauri IPC Mock**: 8 new mock handlers for GUI testing
  - `run_scan_filtered`, `run_scan_with_options`, `create_checkpoint`, `delete_checkpoint`
  - `export_report`, `get_scan_history`, `get_scan_session`, plus mock scan history data
- **Severity Filter**: Full severity filtering for the analysis view
  - `severity_filter` reactive signal in `AppState` with `severity_rank()` and `parse_severity()` helpers
  - `FindingsGrid` refactored to accept a `findings` prop (filtered externally)
  - Dropdown in `FindingsTab` for selecting minimum severity threshold
  - "X of Y findings" count display updates reactively
  - `ViewMode` filter (All / Compliance) for toggling compliance-only findings
  - CSS styling for the severity dropdown and filter controls

### Fixed (2026-02-23)
- **Checkpoint Directory Permissions**: Checkpoints now capture and restore directory metadata (mode/uid/gid)
  - Added `capture_directory_entry()` to `CheckpointManager` for metadata-only directory snapshots
  - `capture_directory_recursive()` now includes the directory entry itself, not just child files
  - `restore_file_state()` distinguishes directories (restore permissions) from absent paths (delete)
- **Metadata-Only Checkpoints**: Permissions plugin uses `create_checkpoint_metadata_only()` instead of recursive file snapshots
  - Captures 5 `FileState` entries (~200 bytes) instead of recursively snapshotting entire directory trees (e.g., 156MB `/boot` ESP)
  - Apply operations complete instantly instead of minutes
- **FAT32/vfat chmod Detection**: Post-chmod verification detects filesystems where `chmod` is a no-op
  - Re-reads actual permissions after `chmod` and reports failure if unchanged
  - Clear error message explaining mount-option-governed permissions
- **Scan History Persistence**: `hardener scan` now persists results to the history database
  - `history list` and `history show` commands now display CLI scan results
  - Best-effort persistence (failures silently ignored to avoid disrupting scan output)
- **Audit Rules Reload**: Uses `augenrules --load` instead of `systemctl restart auditd`
  - On Arch/RHEL/Fedora, auditd ignores SIGTERM from systemd; direct restart fails
  - `augenrules --load` is the supported mechanism, with systemctl as fallback
  - Fixed in both apply and rollback code paths
- **CLI Apply Output**: Partial failures now show individual change status instead of blanket "Unknown error"

### PluginConfig Wiring (2026-02-23)
- **All 8 plugins now consume PluginConfig**: Directives override default values; exceptions exempt specific items from hardening
  - Two families: **value-override** (directives + exceptions) for SSH, Kernel, Firewall, PAM, Permissions; **binary** (exceptions only) for Services, Audit, MAC
  - SSH (`755bc35`), Kernel (`ca53286`), Firewall (`820f406`), PAM (`95bf62b`), Services (`f97e33b`), Permissions (`d01432a`), Audit (`2ec356a`), MAC (`ef0f8f6`)
  - `HardeningPlugin` trait receives `&PluginConfig` per-plugin; `HardenerConfig` decomposed by callers
  - 418 tests pass, clippy clean

### Added (GUI/CLI Feature Parity - Phase 1)
- **Preview & Apply Flow**: Users can now preview changes before applying hardening
  - "Preview Changes" button runs dry-run and displays estimated changes
  - Preview panel shows changes grouped by plugin with Cancel/Confirm actions
  - "Confirm & Apply" triggers actual apply with pkexec authentication
  - Safer workflow prevents accidental system modifications
- **`run_apply_dry_run` Tauri Command**: Backend support for dry-run preview
  - Calls CLI with `--dry-run --format json` without pkexec (read-only operation)
  - Returns `Vec<ValidationReport>` with estimated changes per plugin
- **Preview State Signals**: Leptos reactive state for preview workflow
  - `preview_results`, `is_previewing`, `show_preview` signals in AppState
- **Short Plugin Name Support for Apply**: `apply --plugin kernel` now works
  - Expands short names to full IDs (e.g., "kernel" → "kernel-hardening")
  - Consistent with scan command behaviour

### Fixed (GUI/CLI Feature Parity - Phase 1)
- **CLI Output Format Inverted**: Fixed 7 functions in `output.rs` where `--format json` outputted text
  - `scan_results`, `apply_results`, `plugin_list`, `checkpoint_list`, `checkpoint_created`, `checkpoint_details`, `validation_reports`
- **Dry-run JSON Not Array**: Changed from per-plugin JSON objects to single array output
  - Added `validation_reports()` function for proper array formatting

### Added (Cross-Distro Validation 2026-02-23)
- **Cross-Distro Test Runner**: `scripts/run-cross-distro-tests.sh` orchestrates testing across all distributions
  - Single command: `sudo ./scripts/run-cross-distro-tests.sh --apply`
  - Uses `systemd-nspawn --pipe` for non-interactive container execution
  - Per-distro logs saved to `test-results/<distro>.log`
  - Aggregated summary in `test-results/summary.txt`
  - Options: `--apply`, `--distro NAME`, `--rebuild`, `--help`
- **Expanded Test Suite**: `scripts/full-test-suite.sh` expanded from 102 to 123 tests (26 sections)
  - Section 20: Scan history persistence (scan -> history list verification)
  - Section 21: History filtering (--limit, --status)
  - Section 22: Plugin filter combinations (short names, mixed, multi-plugin)
  - Section 23: Per-plugin apply/rollback lifecycle (gated behind --apply)
  - Section 24: Config file loading (valid/invalid paths)
  - Section 25: Report framework + scenario combinations
  - Section 26: Flag combinations (--quiet + --format, --audit + --format)
- **Container-Aware Testing**: Auto-detects container environment and skips impossible tests
  - 6 tests correctly SKIPPED instead of falsely FAILED in containers
  - Partial apply treated as pass in container mode (expected behaviour)
  - `--apply` flag gates destructive tests (apply + rollback)
- **3-Layer Host Safety**: Prevents accidental execution on real systems
  - Layer 1: nspawn container isolation
  - Layer 2: Container detection with hard `exit 1` if not in container
  - Layer 3: `--apply` flag gates all destructive operations
- **Rocky Linux 9 Validation**: Added 5th distribution (RHEL family)
  - Container created via podman export at `/var/lib/machines/hardener-test-rhel`
  - 123/123 tests pass, 6 skipped (container limitations)
- **5-Distro Validation Results**: 123/123 tests pass on all distributions
  - Arch Linux (Rolling): 123/123 pass, 6 skip
  - Debian 12 (Bookworm): 123/123 pass, 6 skip
  - Fedora 41: 123/123 pass, 6 skip
  - Rocky Linux 9: 123/123 pass, 6 skip
  - openSUSE Leap 15.6: 123/123 pass, 6 skip

### Added (GUI Testing 2026-02-23)
- **Web UI Test Suite**: 84 Playwright tests covering all GUI functionality
  - Dashboard (9 tests): score display, scan trigger, navigation, activity feed
  - Findings (10 tests): scan, table, detail panel, finding count
  - Compliance (8 tests): framework selection, report generation, score colours
  - Configure (10 tests): profiles, plugin toggles, preview, cancel
  - History (6 tests): checkpoints, rollback, apply results
  - Themes (7 tests + 30 screenshots): all 6 themes verified
  - Error handling (4 tests): scan/apply/checkpoint errors, dismiss
- **Tauri IPC Mock**: JavaScript mock of `window.__TAURI__` with all IPC commands
- **Cross-Distro GUI Validation**: 84/84 tests pass on all 5 distros
- **GUI Test Runner**: `scripts/run-gui-tests.sh` orchestrates Playwright tests inside nspawn containers
- **`--gui` flag for cross-distro runner**: `run-cross-distro-tests.sh --gui` runs GUI tests after CLI tests

### Fixed (GUI Testing 2026-02-23)
- **GUI Test HTML Generation**: `mock-index.html` removed; `gui-test-inner.sh` now generates `index.html` at
  serve-time by reading `dist/index.html`, stripping SRI integrity attributes, and injecting `tauri-mock.js`,
  eliminating hash drift when the WASM bundle changes

### Added (Distribution Validation)
- **Container Test Scripts**: Distribution-specific container creation scripts
  - `scripts/create-debian-container.sh` - Debian/Ubuntu testing
  - `scripts/create-fedora-container.sh` - Fedora/RHEL testing
  - `scripts/create-opensuse-container.sh` - openSUSE/SUSE testing
- **Musl Static Build**: Cross-distribution binary using musl libc for maximum compatibility

### Fixed (2025-12-10)
- **Invalid Plugin Name Accepted Silently**: `--plugin nonexistent` now returns error with valid plugin list
  - Added `validate_plugin_filter()` in scan.rs to check plugin names before scanning
  - Supports both full IDs (`kernel-hardening`) and short names (`kernel`)
  - Exit code 1 for invalid plugins, enabling proper CI/CD error detection
- **Test Script 105% Pass Rate**: Fixed test counter bug in `full-test-suite.sh`
  - Preflight checks were incrementing PASSED without incrementing TOTAL
  - Added `log_check()` function for non-test verification steps

### Fixed (2025-12-09)
- **Security Score Calculation**: Redesigned from findings-based to compliance-based weighted scoring
  - Pass = 100pts, Critical fail = 0pts, High = 25pts, Medium = 50pts, Low = 75pts
  - Overall score = average of framework weighted scores
  - Added expandable "Framework Breakdown" showing per-framework scores
- **UFW False Positive**: Firewall plugin now uses `systemctl is-active ufw` first (no root needed)
  - Falls back to `ufw status` only when systemctl unavailable
- **Audit Rules False Positives**: Added `AuditRulesResult` enum to distinguish permission denied from missing rules
  - No longer reports 25 false positives when running without root
- **Empty validate() Stubs**: Implemented proper validate() for permissions, SSH, and firewall plugins
  - Now reports estimated changes like "PermitRootLogin: yes → no"
- **Kernel Rollback Gap**: apply() now creates `/etc/sysctl.d/99-hardener.conf`
  - Kernel hardening persists across reboot
  - Rollback properly removes config and reloads sysctl

### Fixed (GUI Issues 2025-12-09)
- **Theme Selector Unreadable**: Added `appearance: none` CSS reset for cross-browser styling
  - Custom SVG dropdown arrow for dark and light themes
  - WebKit now respects CSS colours instead of native controls
- **Generate Reports No Feedback**: Added status message display for report generation
  - Shows success message with report count after generation
  - Shows error message if generation fails
- **Checkpoints Not Visible After Apply**: Now reads from both user and system databases
  - GUI reads from `~/.local/share/linux-hardener/checkpoints.db` (user) AND `/var/lib/linux-hardener/checkpoints.db` (system)
  - Added refresh button to checkpoint list
  - Checkpoints from privileged apply operations (pkexec) now visible
- **Score Mismatch Dashboard vs Analysis**: Unified score calculation
  - `MiniSecurityScore` component now uses shared `calculate_all_scores()` function
  - Both pages display identical compliance-based weighted scores

### Added
- **GUI Dark Terminal Theme**: Complete CSS styling with professional dark aesthetic
- **Fluid Typography**: Score ring text uses `clamp()` for proportional scaling across viewport widths
- **Card Component**: Reusable `Card` component in `card.rs` with `CardVariant` (Default, Compact, Empty) and `HeadingLevel` (H2, H3, H4) props for consistent section styling
- **CSS Transitions**: Added transition variables (`--transition-fast`, `--transition-normal`, `--transition-slow`) for smooth hover animations
- **Empty State Icons**: Consistent empty states with contextual icons across all pages: activity, findings, compliance, apply operations, checkpoints
- **Button Hover Effects**: Subtle `translateY(-1px)` lift effect with box-shadow on hover for action buttons
- **E2E Test Cases**: Added TC-11 to TC-14 covering empty states, animations, themes, and responsive layout

### Changed
- **Responsive Dashboard Layout**: Improved single-column mode with compact sections and proper stacking order (Score → Actions → Activity)
- **Refactored Section Containers**: All page sections now use the `Card` component instead of raw `<section>` tags for consistent styling
- **Score Ring Sizing**: Changed from fixed 160px to proportional `min(160px, 45vw)` with `aspect-ratio: 1` for smooth scaling
- **No Minimum Width**: Removed 320px minimum width constraint; content now shrinks/wraps at any viewport width
- **Playwright MCP Documentation**: Added `MCP_INSTRUCTIONS.md` with detailed instructions for automated UI testing
- **Accessibility: Skip Link**: Added keyboard-accessible skip link for screen reader users (`lib.rs`)
- **Accessibility: Tab ARIA**: Full WAI-ARIA tabs pattern with `aria-controls`, `aria-labelledby`, `tabindex` management
- **CSS Utility Classes**: Added `.truncate`, `.line-clamp-2`, `.line-clamp-3`, `.sr-only`, `.min-w-0`, `.skip-link`
- **CSS Flex/Grid Utilities**: Added `.flex`, `.flex-col`, `.flex-wrap`, `.flex-1`, `.items-center`, `.items-start`, `.justify-center`, `.justify-between`, `.grid`, `.gap-xs`, `.gap-sm`, `.gap-md`, `.gap-lg`, `.gap-xl`
- **CSS Variables**: Extended spacing scale (`--space-xs` to `--space-2xl`), border radius scale, z-index scale
- **Responsive Testing**: Verified layouts at 320px, 640px, 1920px viewports
- Test suite expanded from 220 to 428+ tests (95% increase)
- PDF findings now display with better visual hierarchy and spacing
- All 8 plugins converted to async with `#[async_trait]`
- HardeningPlugin trait methods now async: `scan()`, `apply()`, `rollback()`, `validate()`
- **hardener-ui** now depends only on `hardener-types` (removed hardener-core, hardener-common, hardener-compliance dependencies)
- Types re-exported from source crates for backwards compatibility

### Fixed
- **WCAG AA Text Contrast**: Brightened `--text-secondary` (#a1aebe → #a8b8c8) and `--text-muted` (#7a8a9e → #8a9aae) to meet 4.5:1 contrast ratio
- **Theme Select Dropdown**: Added `!important` rules for option styling to override browser defaults in all themes
- **Section Header Readability**: Increased section headers (Security-Score, Quick Actions, Recent Activity) from 0.875rem to 0.9375rem
- **CSS Cleanup**: Removed redundant container styles (`.dashboard-section`, `.profile-selector`, `.plugin-toggles`, `.apply-controls`, `.framework-selection`) - Card component now provides these styles
- **GUI Responsive Layout (Ultra-Wide)**: Content now constrained to 1600px max-width and centred on ultra-wide screens (4K)
- **GUI Value Cell Overflow**: Long file paths in tables now truncate with ellipsis instead of breaking layout
- **Flex Container Overflow**: Added `min-width: 0` to flex children (`.navigation`, `.nav-links`, `.header-content`, `.activity-content`)
- **Grid Container Overflow**: Updated grid templates to use `minmax(0, 1fr)` pattern (`.dashboard-grid`, `.scanner-layout`, `.report-summary`)
- **Auto-fill Grid Overflow**: Used `minmax(min(Xpx, 100%), 1fr)` for `.plugin-grid` and `.framework-grid` to prevent narrow viewport overflow
- **GUI "Loading..." text persistence**: Fixed by mounting app to `#app` element instead of body and clearing inner HTML
- **Security score showing 100/100 before scan**: Added `has_scan_results()` check, now shows "--/100" and "Run a scan to see your score" initially
- **"View Findings" appearing as hyperlink**: Changed from `<A>` link to styled `<button>` with programmatic navigation

- Configuration file support with layered loading (system → user → CLI → env vars)
- `HardenerConfig`, `GlobalConfig`, `PluginConfig` structs for configuration management
- `ConfigLoader` with multi-source config merging
- `PolicyException` support for documenting security deviations with audit trail
- `FindingPolicyException` field on `Finding` struct for policy annotation
- CLI flags: `--config`, `--audit`, `--compliance`, `--exit-code` for scan command
- Three scan modes: Default (annotated), Audit (pure), Compliance (violations only)
- Config paths: `/etc/linux-hardener/config.toml` (system), `~/.config/linux-hardener/config.toml` (user)
- Interactive report wizard with `--interactive` flag for guided report generation
- CSV and HTML output format support in CLI report command
- `dialoguer` dependency for interactive terminal prompts
- PDF report formatter with professional multi-page layout and embedded fonts (NotoSans)
- Automatic timestamped PDF filenames (`compliance-report-YYYYMMDD-HHMMSS.pdf`)
- Colour-coded status badges in PDF reports (PASS=green, FAIL=red, PARTIAL=amber)
- `krilla` dependency for PDF generation
- Full compliance framework names in report titles (e.g., "CIS Benchmark" instead of "CIS")
- `full_name()` and `description()` methods on `ComplianceFramework` enum
- Improved PDF findings formatting: bold 10pt text, proper indentation, spacing after FAIL rows
- GUI compliance report page with framework selection and report generation
- Tauri command `generate_compliance_report` for GUI integration
- Compliance page route `/compliance` with navigation link

### Added (continued)
- CSS Variables for consistent theming (colours, typography, spacing)
- JetBrains Mono for data/code, Inter for UI text
- Colour-coded security states (green/amber/red for good/warning/critical)
- Horizontal navigation bar with hover effects
- Security score circular gauge with glow effects
- Styled buttons, tables, forms, badges, and empty states
- Foundation styles for 3-page architecture: Dashboard, Analysis (tabbed), Hardening (sectioned)
- **WASM-Compatible Types Crate**: New `hardener-types` crate for shared type definitions
  - Extracted all shared types (PluginId, Severity, Finding, ScanResult, etc.) to dedicated crate
  - WASM-safe dependencies only (serde, chrono)
  - Enables GUI frontend to compile to `wasm32-unknown-unknown` target
- **PDF Feature Gate**: krilla PDF library now behind optional `pdf` feature in hardener-compliance
- **WASM Entry Point**: Added `#[wasm_bindgen(start)]` entry point for Leptos app mounting
- `.cargo/config.toml` for WASM rustflags (getrandom backend configuration)
- `crates/hardener-ui/styles.css` - Complete dark terminal theme CSS (~2700 lines)

### Added (v0.3.0 Features)
- **SSH Remote Scanning**: Scan, apply, and rollback on remote hosts via SSH
- `SystemExecutor` trait for abstracting local/remote operations
- `LocalExecutor` implementation (wraps std::fs and std::process)
- `SshExecutor` implementation (uses openssh crate for remote operations)
- `MockExecutor` implementation for unit testing without filesystem access
- CLI SSH flags: `--ssh`, `--ssh-key`, `--port`, `--ssh-timeout`, `--ssh-no-verify`
- `SshConnectionConfig` helper for CLI argument parsing
- SSH remote scanning user guide (`docs/SSH_REMOTE_SCANNING.md`)
- Context now holds executor via `ctx.executor()` accessor
- 94 new mock-based unit tests for plugin testing
- SSH integration tests (Docker-compatible)
- `testing.rs` module with `MockPlugin` builder for test infrastructure
- **Scheduled Scanning (Phase 1 + 1.5)**: Foundation for scheduled security scans
- `hardener-scheduler` crate with configuration, SQLite storage, JSON output, and scan orchestration
- `SchedulerConfig` structs for TOML configuration
- `ScanHistoryManager` for SQLite scan history storage
- `JsonStore` for timestamped JSON file output with SHA-256 integrity hashing
- `ScanRunner` for orchestrating plugin scans with database and JSON persistence
- `TriggerType` enum (Scheduled, Manual, Systemd) for session tracking
- `ScanSummary` struct for notification payloads with severity counts
- `SeverityCounts` shared helper for consistent severity counting across crate
- Severity filtering with configurable minimum threshold
- Compliance mapping conversion for scheduled scan findings
- **Scheduled Scanning Daemon**: Cron-based scheduling with graceful shutdown
- `Daemon` struct with tokio-cron-scheduler for automated scans
- Signal handling (SIGTERM, SIGINT) for graceful daemon shutdown
- Atomic scan guard to prevent overlapping scans
- CLI daemon commands: `hardener daemon start`, `run-once`, `status`
- Scan history display with session ID, status, trigger type, and severity counts
- **Notification System**: Email and webhook notifications for scan results
- `Notifier` trait with `NotificationResult` for consistent notification handling
- `EmailNotifier` implementation using lettre for SMTP delivery
- `WebhookNotifier` for Slack, Discord, and generic HTTP endpoints
- `NotificationDispatcher` for coordinating multiple notification channels
- Configurable severity thresholds for notification triggers
- **Systemd Integration**: Generate and manage systemd unit files
- `SystemdGenerator` for creating `.service` and `.timer` unit files
- `cron_to_calendar()` function for cron-to-systemd calendar conversion
- CLI commands: `hardener systemd generate`, `install`, `uninstall`, `status`
- Security hardening directives in generated service unit (NoNewPrivileges, ProtectSystem, etc.)
- Support for both system and user service installation
- **History CLI Commands**: View and export scan history
- CLI commands: `hardener history list`, `show`, `export`
- Session filtering by host, status, and limit
- JSON export for session data and findings

### Documentation
- Added `docs/SSH_REMOTE_SCANNING.md` - comprehensive user guide for SSH remote scanning

### CI/CD Status
- GitHub Actions CI/CD workflows connected and functional
- Runs on push/PR to `main`: check, test, clippy, fmt, security audit, multi-platform builds
- GitLab CI also functional for builds and releases

## [0.3.2] - 2025-12-09

GUI major redesign with dark terminal theme, responsive layouts, accessibility improvements (WCAG AA contrast, WAI-ARIA tabs, skip link), and multiple bug fixes including security score calculation, UFW false positives, audit rules false positives, and checkpoint visibility.

## [0.3.1] - 2025-12-05

GUI polish pass: CSS transitions, empty state icons, button hover effects, fluid typography, reusable Card component, and E2E test cases TC-11 through TC-14.

## [0.3.0] - 2025-12-01

Remote SSH scanning (`--ssh` flag), scheduled scanning daemon with cron-based scheduling, notification system (email via SMTP, webhooks for Slack/Discord), systemd integration for service/timer generation, and scan history CLI commands.

## [0.2.0] - 2025-11-28

Configuration file support with layered loading, compliance framework reporting (CIS, STIG, NIST 800-53, PCI-DSS, HIPAA, GDPR), PDF report generation, interactive report wizard, and CSV/HTML output formats.

## [0.1.0] - 2025-11-25

### Added

#### Core Infrastructure
- Plugin trait system for modular security checks
- Plugin manager with dependency resolution and topological sorting
- Distribution detection (Debian, Red Hat, Arch, SUSE families)
- Package manager abstraction (apt, dnf, pacman, zypper)
- Checkpoint system with SQLite storage
- Ed25519 cryptographic signatures for checkpoints
- Hash chain audit logging with tamper detection
- Full plugin rollback integration with checkpoint system

#### Security Plugins (8 Total)
- **Kernel Hardening**: 12 sysctl security parameters (ASLR, ptrace, dmesg, etc.)
- **SSH Hardening**: 8 SSH configuration directives with secure defaults
- **Firewall Hardening**: firewalld/nftables/ufw backend support
- **PAM Hardening**: Password policies and authentication configuration
- **Services Minimisation**: Disable unnecessary services
- **Audit Hardening**: auditd configuration and rules
- **Permissions Hardening**: File permission security checks
- **MAC Hardening**: SELinux/AppArmor detection and status

#### Command Line Interface
- `hardener scan` - Scan system for security issues
- `hardener apply` - Apply hardening recommendations
- `hardener report` - Generate compliance reports
- `hardener checkpoint` - Manage system checkpoints
- `hardener plugins` - List available plugins
- Severity filtering and JSON output support

#### Compliance Report Generation
- **CIS Benchmark** framework (35+ controls)
- **STIG** framework - DISA Security Technical Implementation Guides (20+ controls)
- **NIST 800-53** framework - US Federal security controls (20+ controls)
- **PCI-DSS v4.0** framework - Payment Card Industry standards (20+ controls)
- **HIPAA** Security Rule framework (15+ controls)
- **GDPR** Article 32 framework (12+ controls)
- Output formats: Text, JSON, CSV, HTML

#### User Interface
- Tauri-based desktop application
- Leptos (Rust) frontend with reactive state
- Dashboard with security score
- Scanner page with real-time progress
- Configuration page for plugin selection
- Results page with severity filtering
- Checkpoints page for rollback management

#### Developer Tools
- Naming convention validator script
- Pre-commit hook for validation
- Comprehensive test suite (220 tests)

### Security
- Disabled unused sqlx database backends (mysql, postgres) to reduce attack surface

### Test Coverage
- 48 plugin tests
- 59 core infrastructure tests
- 113 new unit/integration tests added
- >90% code coverage

### Known Limitations
- Some hardening requires system reboot
- SELinux/AppArmor policies detected but not fully managed
- Certain checks require root privileges
- Wayland/GBM issues on some Linux configurations

### Dependencies
- Rust 1.85+
- Tauri 2.0
- Leptos 0.8
- SQLite (via sqlx)
- tokio async runtime

---

[Unreleased]: https://github.com/tidynest/linux-hardener/compare/v1.11.1...HEAD
[1.11.1]: https://github.com/tidynest/linux-hardener/compare/v1.11.0...v1.11.1
[1.11.0]: https://github.com/tidynest/linux-hardener/compare/v1.10.0...v1.11.0
[1.10.0]: https://github.com/tidynest/linux-hardener/compare/v1.9.1...v1.10.0
[1.9.1]: https://github.com/tidynest/linux-hardener/compare/v1.9.0...v1.9.1
[1.9.0]: https://github.com/tidynest/linux-hardener/compare/v1.8.2...v1.9.0
[1.8.2]: https://github.com/tidynest/linux-hardener/compare/v1.8.1...v1.8.2
[1.8.1]: https://github.com/tidynest/linux-hardener/compare/v1.8.0...v1.8.1
[1.8.0]: https://github.com/tidynest/linux-hardener/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/tidynest/linux-hardener/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/tidynest/linux-hardener/compare/v1.5.1...v1.6.0
[1.5.1]: https://github.com/tidynest/linux-hardener/compare/v1.5.0...v1.5.1
[1.5.0]: https://github.com/tidynest/linux-hardener/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/tidynest/linux-hardener/compare/v1.3.2...v1.4.0
[1.3.2]: https://github.com/tidynest/linux-hardener/compare/v1.3.1...v1.3.2
[1.3.1]: https://github.com/tidynest/linux-hardener/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/tidynest/linux-hardener/compare/v1.2.2...v1.3.0
[1.2.2]: https://github.com/tidynest/linux-hardener/compare/v1.2.1...v1.2.2
[1.2.1]: https://github.com/tidynest/linux-hardener/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/tidynest/linux-hardener/compare/v1.0.5...v1.2.0
[1.0.5]: https://github.com/tidynest/linux-hardener/compare/v1.0.4...v1.0.5
[1.0.4]: https://github.com/tidynest/linux-hardener/compare/v1.0.3...v1.0.4
[1.0.3]: https://github.com/tidynest/linux-hardener/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/tidynest/linux-hardener/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/tidynest/linux-hardener/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/tidynest/linux-hardener/releases/tag/v1.0.0

**Last Updated**: 2026-12-25
