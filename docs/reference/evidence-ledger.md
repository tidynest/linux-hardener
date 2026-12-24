# Evidence Ledger

**Last Updated**: 2026-12-24

This release does not claim to be proven bug-free. It claims something narrower
and checkable: every capability it advertises carries a named piece of evidence
and a written ceiling, and where no evidence exists that is written down too.

The **Ceiling** column is the point of the document. A green test proves that
the code agreed with whatever the test handed it, which is not the same as the
code agreeing with Linux. A row whose ceiling says nothing useful is a row that
has not been thought about hard enough.

---

## The four columns

| Column | What it holds |
|---|---|
| Claim | What the release says the capability does, stated as narrowly as the evidence actually supports. |
| Evidence | The files that carry the proof, as repo-relative paths in backticks. `validate_evidence_ledger.py` reads every path in this document rather than this column alone, the Command and Ceiling cells and the surrounding prose included, and fails `validate_all.py` when one no longer exists, so a row cannot outlive the file it points at and no citation is exempt because of where it sits. |
| Command | What a reader runs to watch the evidence pass, with no privileged setup unless the cell says otherwise. In most rows this is deliberately the part of the Evidence column a reader can run unprivileged rather than all of it, and what it leaves out of the row's strongest evidence is named in that row's Ceiling: a container suite, a booted host, an `#[ignore]`d test. A cited file the default suite already runs may go unnamed there. |
| Ceiling | What the row does **not** prove. Where the only evidence is a mock, it says so. Where the evidence is an `#[ignore]`d test the default suite never runs, it says so, because a regression there is invisible to `cargo test`. |

---

## Baseline, as measured on 2026-11-20

Numbers taken from commands rather than from prose. Re-measure before amending
them; do not copy a figure from an older document.

The heading date and the version row are from 2026-11-20. The count rows have
moved since: the test counts were last measured on 2026-12-21 at `047eeaee`,
on the #238 branch after 1.11.1, with `cargo test --workspace`. The nextest row
follows from it by the identities below rather than from a nextest run.

**The tree has grown since that run, and the merged tree of 2026-12-24 has not
been run.** It declares 3026 tests, of which 47 are `#[ignore]`d. The two rows
counted from the tree say so already. The rows a build produces still hold the
2026-12-21 reading, so `validate_test_counts.py` fails until a run replaces them.
The validator row below is that older reading too: There are still 30, and they
do not all pass while the counts wait for a run.

| Measurement | Command | Reading |
|---|---|---|
| Workspace version measured | `grep -m1 '^version' Cargo.toml` | 1.9.1 |
| Tests the default suite runs | `cargo nextest run --workspace` | 2849 passed, 46 skipped |
| Tests `cargo test` runs, doctests included (nextest total plus 6 doctests) | `cargo test --workspace`, summing every `test result:` line | 2855 passed, 0 failed, 53 ignored |
| Doctests, which nextest does not run at all | `cargo test --doc --workspace` | 6 passed, 7 ignored |
| Test binaries reporting a result | `cargo test --workspace` piped through `grep -c "^test result:"` | 67 |
| Documentation and naming validators | `python3 scripts/validate/validate_all.py` | All 30 validations passed |
| Test annotations in the tree | `grep -rEc '^\s*#\[(tokio::)?test\]' crates src-tauri` summed | 3026 |
| Tests the assertion check reads | `python3 scripts/validate/validate_test_assertions.py --all` | 3026 across 376 files |

Three of these rows are re-derived from the tree on every `validate_all.py` run
by `scripts/validate/validate_test_counts.py`: the annotation count, the
ignored count, and the validator count, each by the command stated beside it.
Those three carry today's answer rather than the header date's, and the date above
governs only the rows a build produces. The validator row read 21 for two days
after the count became 23, which is what prompted the check.

The rows a build produces are not re-measured there, and are not therefore
unchecked: they are pinned to each other by the identities this section states,
so a figure edited alone fails even though nothing about it was measured.

On 2026-12-21 the gap between 2895 annotations and 2849 executions was exactly
46, and all 46 were `#[ignore]`d tests. The tree now holds 47, listed by
`cargo nextest list --workspace --run-ignored ignored-only`. Every one of them
is named in the rows below. Nothing in the tree is skipped for a reason this
ledger does not record.

Two further reconciliations, because three of the rows above look like they
disagree and do not. The annotation count and the assertion check's walk total
are the same number, 3026, and they are meant to be: the check globs every `.rs`
file under `crates/*/src/` and `src-tauri/src/` rather than the file names unit
tests are conventionally split out under, so every annotated test in the tree is
one it reads. A walk total below the annotation count would mean tests were
going unread, which is what issue #130 was. And `cargo test --workspace` reports
6 more passes and 7 more ignores than `cargo nextest run --workspace` does;
those 13 are doctests, which nextest does not run and which no annotation count
covers. For that run, 2849 + 6 = 2855 and 46 + 7 = 53.

---

## Three grades of evidence

Every row is graded by what its evidence actually asks:

1. **Mock.** A `MockExecutor` is told what the system says, and the test checks
   the plugin's reaction. Deterministic and fast, and it proves only that the
   plugin's logic is self-consistent. It cannot catch a reader that disagrees
   with the real command.
2. **Real filesystem.** The test writes into a temporary directory and reads it
   back with the operating system. Stronger, and still unprivileged, so nothing
   root-owned or system-wide is touched.
3. **Live oracle.** The setting's real consumer is asked: `sshd -T`, `sysctl`,
   `chage`, `nft list ruleset`, `systemctl is-enabled`, `stat`. This is the only
   grade that can catch a reader and a writer that agree with each other and
   disagree with Linux. It lives mostly in two scripts,
   `scripts/test/differential-suite.sh` and `scripts/test/full-test-suite.sh`,
   and both run only inside an nspawn container, as root, by hand. The
   exception is the three `real_sshd` library tests, which ask a real sshd and
   run as root in CI's `root-tests` job.

---

## Mutation testing, run across the integrity-critical crates on 2026-08-11

The three grades above say what a test's evidence is worth once it runs. None
of them, and no coverage figure either, can say whether a test checks anything
at all: a line a test reaches and asserts nothing about counts exactly as
covered as a line it pins. Mutation testing asks the one question that
separates the two. Change the code, and does anything go red?

**The full pass has now run, on 2026-08-11 at `56245cc7`.** All three
integrity-critical crates, `-j 1` throughout, 24 minutes of wall clock:

| Crate | Mutants | Caught | Missed | Unviable | Timeouts | Missed, of viable |
|---|---|---|---|---|---|---|
| `hardener-common` | 164 | 106 | 48 | 10 | 0 | 31% |
| `hardener-state` | 217 | 146 | 19 | 52 | 0 | 12% |
| `hardener-core` | 319 | 178 | 94 | 47 | 0 | 35% |
| **Total as the pass read it** | **700** | **430** | **161** | **109** | **0** | **27%** |

**A hundred and fifty-one of those 161 have since been killed**, all on
2026-08-11, so the reading at the end of that day was:

| Crate | Caught | Missed | Change |
|---|---|---|---|
| `hardener-common` | 152 | 2 | both `session_is_root`, 13 of the 14 in `file_utils.rs`, and all nine left in `executor/mod.rs` |
| `hardener-state` | 165 | 0 | all seven in `signing.rs`, and the twelve left across `manager.rs`, `audit.rs` and `scan_manager.rs` |
| `hardener-core` | 263 | 8 | all twenty in `executor/local.rs`, 12 of the 16 in `config_loader.rs`, and the pure functions in `executor/ssh.rs`, one of them by fixing the code the mutant indicted |
| **Total, 2026-08-11** | **580** | **10** | **2% of viable** |

**That is not the current figure.** Three of those 10 were killed afterwards and
**7 survive today**, each recorded below as equivalent, unreachable or
acceptable.

**The 7 is an enumeration of the survivors recorded below, not a fresh reading.**
The last measured pass is the 2026-08-12 one, and only a re-run confirms this
number. It is stated because the alternative is a figure nobody can reconstruct:
count the survivors this document describes and there are seven, three in
`executor/ssh.rs` and one each in `file_utils.rs`, `config_loader.rs`,
`testing.rs` and `logging.rs`.

### The 7 survivors

| File | Mutant | Why it stands |
|---|---|---|
| `crates/hardener-core/src/executor/ssh.rs` | `unwrap_or(-1)` in `run_command` | Unreachable over ssh. A remote command killed by a signal makes the local ssh client exit 255, so `output.status.code()` is always `Some` and the `-1` branch never runs. |
| `crates/hardener-core/src/executor/ssh.rs` | `unwrap_or(-1)` in `execute_command` | Unreachable over ssh, for the same reason. |
| `crates/hardener-core/src/executor/ssh.rs` | `legacy_description -> None` | Needs a change to the fixture, not to the tests. It is only observable on a bare target, and the container has no account named after whoever runs the suite, so the connection is refused before an executor exists to ask. |
| `crates/hardener-common/src/file_utils.rs` | `\|\|` becoming `&&` in the comment and blank-line skip of `config_values`, which `parse_config_value` and `parse_last_config_value` share | Acceptable. Nothing is skipped, and a comment still cannot match a directive name, so no test dies. Pinning it would enshrine comment parsing as a behaviour. |
| `crates/hardener-core/src/config_loader.rs` | `is_running_as_root` replaced by `false` | Provably equivalent under a non-root runner, where the real function already returns `false`. |
| `crates/hardener-core/src/testing.rs` | `MockPlugin::divergences_after_rollback` returning `vec![]` | Provably equivalent. The body is `Vec::new()`, the same value spelled differently. |
| `crates/hardener-common/src/logging.rs` | `init_logger` replaced by nothing | Acceptable. It installs a process-global `tracing` subscriber and panics if called twice, so a test would poison every other test in the binary. A build shipping no logging at all would go unnoticed by the suite. |

The per-file account of every kill, the 2026-08-12 re-run under a wider scope,
and the `hardener-distro` smoke run that showed the runner needs `-j 1` are in
the [archive](../plans/archive/2026-12-20-mutation-testing-2026-08.md).

---

## Ceilings that apply to every row

These are stated once here rather than repeated in every cell below.

- **Little that runs automatically reaches grade 3.** `.github/workflows/ci.yml`
  runs `cargo test --workspace` with no exclusion since 2026-08-29, so its
  `test` job runs the set the `cargo test` row above counts. Its `root-tests`
  job runs, as root, the `#[ignore]`d tests in `kernel_tests`,
  `permissions_tests`, `pam_tests` and `ssh_tests`, and the library's
  `real_sshd` tests, which ask a real sshd through `sshd -t` and `sshd -T`. No
  shell suite runs in CI. Every other grade-3 result in this ledger was
  produced by a person starting a root session, since 2026-08-07 through
  `scripts/test/release-readiness-root.sh`, which batches every root-only suite
  into one prompt and rebuilds all seven containers before each suite that uses
  one. The date of the last such run, and its per-distribution readings, are in
  `docs/reference/distribution-validation.md`, not here. That script was first
  run on 2026-08-07: four of its six suites passed, and neither failure was a
  product defect. Both are recorded in that document.
- **The gate's assertion check proves an assertion is reached, never that it is
  worth reaching.** `validate_test_assertions.py` now runs over the whole tree
  (issue #130), so no test escapes it by living in a `src/` module. What it
  reads is control flow: every path through a test body must arrive at an
  assertion. It cannot judge whether that assertion pins anything, so a test
  asserting `true == true` on every path satisfies it. That half is a reading
  made at review time and by mutation testing, not by this check.
  It also cannot see a table declared in another file, and refuses to count a
  loop over one, deliberately: an emptied table is exactly the silent vacuity
  the check exists to catch.
- **`scripts/test/differential-suite.sh` applies eight plugins at most.** Its
  `DIFF_PLUGINS` list is ssh, pam, permissions, firewall, kernel, audit and mac,
  and the services plugin joins only in a booted run. Two of the eight carry a
  ceiling stated in the oracle itself. Audit's rows read what `augenrules`
  compiled, which is what the next boot would load rather than what auditd is
  enforcing, because no auditd can run in a container. Mac's single row proves
  only that the apply wrote nothing, on a kernel whose LSM registry carries
  neither SELinux nor AppArmor; **nothing anywhere reads mac ENFORCEMENT back**,
  and that needs a virtual machine (#242).
  Their applies are placed differently again:
  section 12A of `scripts/test/full-test-suite.sh` reads audit's whole write
  surface back off a real filesystem after an apply and again after a rollback,
  while `mac-hardening`'s apply reaches a live host only through section 15's
  `apply --all`. That section's one check now reads the apply's own JSON result
  document rather than grepping the aggregate text, and asks three things of it:
  that a result exists at all, that every plugin in the suite's table left one,
  and that the exit code and the document agree about success. All three are put
  to the tool's account of itself, so **nothing reads mac's apply back off the
  host**. What a container skips is that plugin's dedicated section 14 apply,
  not its apply as such: `apply --all` selects every registered plugin, so
  mac's apply does run there, checkpoints its config paths, and on a container
  that carries SELinux or AppArmor tries to raise the mode. Its scan gets an unconditional exit-status check in section
  2 and runs again inside the section 8 per-plugin dry run, and between those
  two that is the whole of it.
- **A container without its own network namespace cannot be asked about the
  kernel.** Under a bare `systemd-nspawn --pipe`, `/proc/sys/net` is the host's
  and read-only, so the suite records those rows as unaskable rather than
  passing them. `--private-network` is what lifts it, with or without a boot
  (#137), and the differential runner passes it on both paths.
- **The desktop application has no row here yet.** Its Tauri IPC surface and its
  Leptos frontend are not covered by anything in this table, so nothing in it
  should be read as a claim about the GUI.

---

## Capabilities

### Configuration loading

This subsection is first because the file it describes decides which
configuration every row below is about. It had no row here until 2026-08-18,
for the same reason the hash-chained log had none: `validate_evidence_ledger.py`
reads paths rather than claims, `config_loader.rs` was cited in the mutation
tables above, and a citation that resolves is all that check can ask for.

| Claim | Evidence | Command | Ceiling |
|---|---|---|---|
| A `--config` file decides the policy of the run it was passed to, a missing one is an error where a missing default is not, and a root session refuses the unprivileged user config beside it | `crates/hardener-core/src/config_loader/tests.rs` (33 tests), `crates/hardener-core/tests/config_env_precedence.rs` (1 test, its own binary because it writes a process-wide variable), `crates/hardener-cli/tests/config_flag.rs` (13 tests, driven through the built binary rather than through `apply::run`, because the flag is threaded by `main` and a unit test cannot enter it), `crates/hardener-core/tests/config_tests.rs` (21 tests on the `HardenerConfig` the loader returns and on `is_plugin_enabled`, which is what the merge rules ultimately decide) | `cargo nextest run -p hardener-core config_loader` and `cargo nextest run -p hardener-cli --test config_flag`, both unprivileged | Grade 2 throughout: the fixtures are real files in temporary directories, and no privileged path is reached. **No test reads the packaged `/etc/linux-hardener/config.toml` itself**, only the seam's redirect and temporary files standing in for it, so the path constant is asserted while the shipped file is read by nothing. The two permission behaviours are pinned at real paths in temporary directories: a file that exists and cannot be read is a hard error naming the path, and a file under a directory that refuses traversal is skipped with a warning. **Nor is the warning asserted**: this workspace has no `tracing` subscriber harness, so the decision that produces the warning is asserted directly of `classify_source` and the log call itself is taken on trust. **The root rule is still proven through a seam, not by running as root.** `with_running_as_root(true)` is what makes the refusal observable; the real `is_running_as_root` answers `false` in every run of this suite, so the `true` branch of `nix::unistd::geteuid().is_root()` is executed by no test and by no script, and that function's replacement by `false` is recorded above as permanently alive and provably equivalent. The rule is also **feature-gated**: under `default-features = false` the check compiles to a constant `false` and a root process reads the user config. Only `hardener-compliance` builds `hardener-core` that way today and it does not call the loader, so nothing ships in that state, and nothing checks that nothing does. How the row reached this, and the ceilings it closed, is in the [archive](../plans/archive/2026-12-20-mutation-testing-2026-08.md). |

### The nine plugins

| Claim | Evidence | Command | Ceiling |
|---|---|---|---|
| `audit-hardening` reports the auditd state its checks describe, and its apply writes the rules it names | `crates/hardener-plugins/tests/audit_mock_tests.rs` (91 tests), `crates/hardener-plugins/src/audit/tests.rs` (42 tests), `crates/hardener-plugins/src/audit/never_task/tests.rs` (4 tests), `crates/hardener-plugins/tests/audit_tests.rs` (4 run, 1 `#[ignore]`d behind root), `scripts/test/full-test-suite.sh` (section 12A: the rules file the apply writes, the compiled `audit.rules` line count, and the whole `/etc/audit` tree diffed pre-apply against post-rollback) | `cargo nextest run -p hardener-plugins --test audit_mock_tests` | **Mock only for the scan.** `auditctl` and `augenrules` are asked in no test and in no script in this tree, and `audit-hardening` is absent from the differential suite's plugin list, so every claim about what this plugin *reports* is the plugin agreeing with a fixture it was handed. That includes the comparison of the loaded rules with the saved files (#240). The apply is better placed: section 12A of `scripts/test/full-test-suite.sh` runs it on a real host and then judges the filesystem rather than the exit status, requiring that the rules file appeared, that a rollback removed it, that `/etc/audit` diffs identical to its pre-apply state, and that the compiled `audit.rules` line count came back. That runs only inside a container, as root, by hand, behind the suite's `--apply` flag, and only in a container no earlier `--apply` run has touched: where the rules file is already present the section reports the reading void rather than passing it. The single real-host Rust test is `#[ignore]`d because it modifies system audit configuration, so a default `cargo test` still asserts nothing about auditd at all. |
| `firewall-hardening` reports the active backend's rules, and its apply installs the rules it names | `crates/hardener-plugins/tests/firewall_mock_tests.rs` (63 tests), `crates/hardener-plugins/src/firewall/tests.rs` (78 tests), `crates/hardener-plugins/tests/firewall_tests.rs` (6 run, 4 `#[ignore]`d), `scripts/test/differential-suite.sh` (3 firewall rows against `nft list ruleset`), `scripts/containers/nftables-fixture.sh` | `cargo nextest run -p hardener-plugins --test firewall_mock_tests` | Three backends are supported (nftables, firewalld, ufw), and the differential suite's firewall rows ask whichever one each container runs: ufw on Arch, Debian and Ubuntu and firewalld on Fedora, Rocky and openSUSE. Gentoo has neither, so its rows ask nftables. All passed on 2026-12-20. Only the three backend smoke tests in `firewall_tests.rs` are `#[ignore]`d on "only run on systems with that backend installed". A fixture container can also boot the wrong distribution and still pass, so a live result is worth nothing until `/etc/os-release` has been read over the connection that produced it. |
| `kernel-hardening` reports the sysctl values it names, and its apply leaves the running kernel enforcing them | `crates/hardener-plugins/tests/kernel_mock_tests.rs` (62 tests), `crates/hardener-plugins/src/kernel/tests.rs` (10 tests), `crates/hardener-plugins/src/kernel/persistence/tests.rs` (18 tests), `crates/hardener-plugins/tests/kernel_tests.rs` (4 run, 1 `#[ignore]`d behind root), `scripts/test/differential-suite.sh` (11 parameters read back with `sysctl`, plus 10 seeded looser-than-target controls and 1 seeded stricter-than-baseline control) | `cargo nextest run -p hardener-plugins --test kernel_mock_tests` | The default suite is grade 1 throughout: `/proc/sys` is never touched. The only oracle is the differential suite, and all 11 of its kernel rows are recorded unaskable unless the run holds its own network namespace, because otherwise `/proc/sys/net` belongs to the host and is read-only. **The namespace is the whole of the requirement and a boot is not part of it** (#137): this row said "booted with its own network namespace" until 2026-08-09, and `systemd-nspawn --private-network --pipe` was measured on 2026-08-08 to make `/proc/sys/net` writable with no `--boot` anywhere. Both paths of `run-cross-distro-tests.sh` now declare the namespace, so an unbooted `--pipe` differential run asks all 11 rows rather than recording them unaskable; the boot signal is still required for the services rows, which need systemd as PID 1, and the two are separate signals. **Read on both paths on 2026-08-09, against containers created immediately beforehand: 81 of 81 under `--pipe --private-network` on arch, and booted across all six distributions 86 of 86 on arch with 88 of 88 on each of the other five. Not one kernel row was unaskable in either.** The load-bearing line of that reading is the pre-apply control, which found 10 of the 11 parameters away from target beforehand: the suite's looser-than-baseline seeds were written into `/proc/sys/net` and stood there, which is what a namespace that only claimed to be writable could not produce. A further 7 parameters are declared permanently unaskable and are proven nowhere, because `/proc/sys` outside `/proc/sys/net` is the host's and read-only whatever the namespace. |
| `mac-hardening` reports whether SELinux or AppArmor is enforcing, and its apply raises the mode it names | `crates/hardener-plugins/tests/mac_mock_tests.rs` (46 tests), `crates/hardener-plugins/src/mac/tests.rs` (22 tests), `crates/hardener-plugins/tests/mac_tests.rs` (4 run, 1 `#[ignore]`d behind root) | `cargo nextest run -p hardener-plugins --test mac_mock_tests` | **No oracle anywhere reads MAC ENFORCEMENT back, and one now reads its no-op case.** `scripts/test/differential-suite.sh` compares this plugin for what it must NOT do: the kernel's LSM registry says this host carries neither SELinux nor AppArmor, and the suite digests `/etc/selinux`, `/etc/apparmor` and `/etc/apparmor.d` either side of the apply to prove nothing was written there. That catches the plugin configuring a MAC system the host does not have. It says nothing about enforcement, and where the registry does name a system the rows are declared unaskable rather than passed. Live runs do exist: `crates/hardener-plugins/tests/mac_tests.rs` scans the host by default, and `scripts/test/full-test-suite.sh` scans, dry-runs and applies this plugin inside a container, so `getenforce` and `aa-status` are reached through the real executor on any host carrying them. Every one of those runs judges an exit status, a plugin id, a non-zero duration or the tool's own result document, and none holds what those tools answer against what the plugin reported. The enforcing comparison would live in the differential suite, and cannot: loading an LSM policy is host-global, so a container cannot be given the question (#242). The mock decides which of the two systems is present by planting `/sys/fs/selinux` metadata, so the detection logic is proven against a fixture and never against a host that actually runs either one. The comparison of the running SELinux mode with `/etc/selinux/config` rests on the same mock. |
| `pam-hardening` reports the password and lockout policy the stack will enforce, including inline `deny` and `remember` overrides on the `pam_faillock.so` and `pam_pwhistory.so` lines (arguments on the `pam_pwquality.so` line are not read) | `crates/hardener-plugins/tests/pam_mock_tests.rs` (117 tests), `crates/hardener-plugins/src/pam/tests.rs` (27 tests), `crates/hardener-plugins/src/pam/policy/tests.rs` (12 tests), `crates/hardener-plugins/src/pam/layer_drift/tests.rs` (8 tests), `crates/hardener-plugins/src/pam/login_defs/tests.rs` (2 tests), `crates/hardener-plugins/tests/pam_tests.rs` (4 run, 1 `#[ignore]`d behind root), `scripts/test/differential-suite.sh` (3 login.defs rows via `chage` and `passwd -S`, 2 pwquality enforcement rows: `module-loaded`, which offers no password at all and holds the PAM stack text against the tool's own minlen findings, and `weak-password-refused`, which carries both probes in the one check and requires the weak password refused and the strong one accepted; on a pam_passwdqc host the pair asks passwdqc's `enforce` and `min` rows and `chpasswd` instead) | `cargo nextest run -p hardener-plugins --test pam_mock_tests` | Apply deliberately refuses to edit `/etc/pam.d/*` and reports a manual action instead, so the strongest claim available for the stack files is that the tool told the truth about what a person must do, not that it did it. `PASS_MIN_DAYS` is unaskable on Arch and Gentoo, whose `chage` offers no minimum-days option, so that row is absent from a run on the project's own development distribution and on Gentoo. The pwquality oracle needs the module actually loaded, which is a booted container, and neither probe password ever reaches the live PAM stack: both are piped to `pwscore`, libpwquality's own CLI, which applies the same configuration file the module would. That makes the file's consumer the thing answering rather than a second parser. On a pam_passwdqc host the probes do reach the stack: `chpasswd` changes a probe account's password through PAM's password-change path, measured on Gentoo on 2026-12-20, where stock `enforce=none` accepted `abc` and the applied settings refused it. A login attempt through PAM to a refusal is tested nowhere on either kind of host. |
| `permissions-hardening` reports the modes and ownership on the paths it names, and its apply sets them | `crates/hardener-plugins/tests/permissions_mock_tests.rs` (41 tests), `crates/hardener-plugins/src/permissions/tests.rs` (15 tests), `crates/hardener-plugins/tests/permissions_tests.rs` (4 run, 1 `#[ignore]`d behind root), `scripts/test/differential-suite.sh` (9 permission rows read back with `stat`) | `cargo nextest run -p hardener-plugins --test permissions_mock_tests` | The live oracle asks `stat` about 9 paths, which covers modes and nothing else: no oracle anywhere reads back ownership or an ACL after an apply. The remote path, where this plugin runs through `SshExecutor`, has grade-1 evidence only. Shadow and gshadow use a no-loosen mask, so a host already stricter than the target is left alone, and the oracle rows are written to accept that rather than to demand equality. |
| `service-minimisation` reports which units systemd will start at boot, and its apply disables or masks the units it names | `crates/hardener-plugins/tests/services_mock_tests.rs` (24 tests), `crates/hardener-plugins/src/services/tests.rs` (13 tests), `crates/hardener-plugins/tests/services_tests.rs` (4 run, 1 `#[ignore]`d behind root), `scripts/test/differential-suite.sh` (3 rows via `systemctl is-enabled`, `is-active` and `readlink`), `scripts/test/full-test-suite.sh` (section 12B: the mask symlink read off the filesystem after an apply and after a rollback, booted hosts only) | `cargo nextest run -p hardener-plugins --test services_mock_tests` | The smallest mock suite of the nine, at 24 tests against 117 for pam. Under `--pipe` this plugin's scan errors and its apply does nothing, so it joins the compared set only in a booted run; the differential suite declares its rows unaskable rather than letting an empty reading compare equal to an empty reading and pass. `systemctl mask` leaves a link into `/dev/null`, which is the case the rollback guard finds hardest, so this plugin and the checkpoint row below share a failure mode; section 12B of `scripts/test/full-test-suite.sh` is the reading that can catch it, and it needs a booted container run with the suite's `--apply` flag. |
| `ssh-hardening` reports the effective sshd configuration, including drop-ins and includes, and its apply leaves sshd serving what it reported | `crates/hardener-plugins/tests/ssh_mock_tests.rs` (126 tests), `crates/hardener-plugins/src/ssh/include/tests.rs` (19 run, 1 `#[ignore]`d behind root: `real_sshd_accepts_the_staged_candidate_where_the_old_shape_failed`), `crates/hardener-plugins/src/ssh/second_factor/tests.rs` (43 run, 2 `#[ignore]`d behind root: `real_sshd_output_is_read_the_way_the_guards_expect` and `real_sshd_runs_the_second_factor_once_a_line_above_a_foot_include_is_on`), `crates/hardener-plugins/src/ssh/dropin/tests.rs` (4 tests), `crates/hardener-plugins/src/ssh/staleness/tests.rs` (4 tests), `crates/hardener-plugins/tests/ssh_tests.rs` (7 run, 1 `#[ignore]`d behind root), `scripts/test/differential-suite.sh` (7 rows read back through `sshd -T` itself, plus seeded no-loosen rows and a reload cycle) | `cargo nextest run -p hardener-plugins --test ssh_mock_tests` | The best-evidenced plugin in the tree, because sshd is its own oracle and `sshd -T` cannot be satisfied by this project's parser agreeing with this project's writer. The ceiling is availability, not depth: that oracle runs only inside a container, as root, started by hand. The three root-gated library tests are the exception. They hold the `sshd -t` candidate, the second factor's reading of `sshd -T` and Gentoo's layout (the drop-ins included at the foot of the main file) against a real sshd in scratch directories, and CI's root job runs them (`cargo test -p hardener-plugins --lib -- --ignored real_sshd`), but they read configuration only: no login through the second factor is tested anywhere. The crypto allow-lists are intersected with `ssh -Q` at runtime, so what a given host ends up offering depends on its OpenSSH build and is not pinned by any test. The hint that a file is newer than the running sshd (`ssh-config-not-reloaded`, #240) has only met a mock. |
| `updates-latency` reports pending security updates, whether anything installs them automatically and how old the package lists are, from the local package cache alone, and its apply changes nothing | `crates/hardener-plugins/tests/updates_mock_tests.rs` (43 tests replaying output captured on 2026-12-19 from Debian 13, Ubuntu, Fedora 44, Rocky Linux 10.0 and openSUSE Leap 16.0 images and on 2026-12-20 from `gentoo/stage3:systemd`, plus `pacman.log` lines from the Arch host; one of them pins the exact commands a scan runs, so a refresh cannot be added unnoticed), `crates/hardener-plugins/tests/updates_tests.rs` (3 tests) | `cargo nextest run -p hardener-plugins --test updates_mock_tests` | **No suite runs it against a real package manager.** The built CLI ran the plugin once on the Arch development host, and a static build ran it once by hand in the stock images of Debian 13.0, Ubuntu 26.04, Fedora 44, Rocky Linux 10.0, openSUSE Leap 16.0 and Arch, as shipped and after a refresh, on 2026-12-19. No container suite lists it, so nothing repeats that run, and the default suite is the plugin agreeing with a recording of the package manager. Timer state was read in unbooted containers only. A zero count from stale lists is reported as unchecked, but a count above zero from stale lists is a floor and says so. No compliance control is mapped. The list of what was not measured is in [what-is-not-proven.md](what-is-not-proven.md). |

### The two executors

| Claim | Evidence | Command | Ceiling |
|---|---|---|---|
| `LocalExecutor` reads and writes the local filesystem as the plugins expect, and refuses paths it must not reach | `crates/hardener-core/src/executor/local/tests.rs` (19 tests against a real temporary filesystem), `crates/hardener-core/tests/mock_executor_tests.rs` (15 tests pinning the mock to the same contract) | `cargo nextest run -p hardener-core executor::local` | This is the only executor the default suite exercises against a real filesystem, and it does so entirely in unprivileged temporary directories. Nothing in a default run writes a root-owned file, runs `sudo tee`, or chmods a path outside the test's own tree, so the privileged behaviour that every apply depends on is proven only by the container suites. The `MockExecutor` conformance tests keep the two implementations answering the same shape, which is a weaker guarantee than answering the same values. |
| `SshExecutor` performs the same reads and writes against a remote host over a key-authenticated connection | `crates/hardener-core/tests/ssh_executor_tests.rs` (4 run, 15 `#[ignore]`d behind `SSH_TEST_HOST`, one of them, `test_ssh_executor_attach_runs_over_an_open_master`, also behind `SSH_TEST_CONTROL_PATH`), `crates/hardener-plugins/tests/ssh_integration_tests.rs` (2 run, 13 `#[ignore]`d), `scripts/containers/boot-ssh-test-container.sh`, `crates/hardener-cli/tests/ssh_refusal.rs` (12 tests) | `cargo test -p hardener-core --test ssh_executor_tests -- --ignored`, after running `scripts/containers/boot-ssh-test-container.sh` under `sudo` and then, in your own shell, exporting the variables it prints and running the `ssh-add` it prints. The script prints those lines for you to paste; a child process cannot export into the shell that invoked it. | Only 4 of the 19 tests run by default: three assert config shape and description formatting, and one checks that attaching to a control socket nobody opened fails with a message saying how to open one. Nothing that touches a wire runs in the default suite or in CI, so **a regression in the SSH transport is invisible to `cargo test`**. Both suites fail loudly rather than silently when `SSH_TEST_HOST` is unset, which is the correct behaviour and which the fleet row below now shares. There is no password authentication path by design, so nothing here covers one. |

### Checkpoint and rollback

| Claim | Evidence | Command | Ceiling |
|---|---|---|---|
| A checkpoint captures the files an apply is about to change, and a rollback restores the bytes and modes it captured | `crates/hardener-state/tests/checkpoint_system.rs` (14 tests), `crates/hardener-state/src/manager/tests.rs` (55 tests), `crates/hardener-state/tests/signing_tests.rs` (11 tests), `crates/hardener-plugins/src/kernel/divergence/tests.rs` (41 tests, the kernel rollback probe's own), `scripts/test/verify-rollback.sh`, `scripts/test/differential-suite.sh` (a rollback and reload cycle read back through `sshd -T`), `scripts/test/full-test-suite.sh` (sections 12A and 12B, which read the audit tree and the services mask link back off a real filesystem after a rollback) | `cargo nextest run -p hardener-state --test checkpoint_system` | Grade 2 in the default suite, which writes real files in temporary directories and reads them back. The grade-3 readings come only from the container scripts named below. **Checkpoints are text-only.** Restore writes content through `String::from_utf8_lossy`, so a file with non-UTF-8 bytes cannot round-trip and no test asserts that it can. Non-root remote restore degrades to content-only, because the `chmod`, `chown` and `rm` that follow the write run without sudo; the content write itself uses `sudo tee`, so the two halves have different privilege requirements. Cross-host rollback is refused outright by comparing `host_key`. Account databases are captured metadata-only on purpose, which the `ContentAbsence` discriminant distinguishes from a read that failed, so a rollback that could not read what it was asked to no longer reports success. The oracles that re-read a system after a rollback are `scripts/test/verify-rollback.sh` and sections 12A and 12B of `scripts/test/full-test-suite.sh`, and every one of them is container-and-root only. The two full-test-suite sections need that suite's `--apply` flag as well, and 12A needs a container no earlier `--apply` run has touched, or it reports its reading void. The kernel arm of `scripts/test/verify-rollback.sh` reads a runtime `sysctl` value back only where `/proc/sys/net` is writable, which needs a container holding its own network namespace. Where the namespace is absent the arm still skips, and the script exits 2 rather than 0 so a skip cannot be recorded as a reading. `scripts/test/verify-rollback.sh` runs as two passes, an unbooted one and a booted one for TEST 10 and TEST 11, which need systemd as PID 1. It was read green on 2026-12-20 at `dbf67f7b`, **30 passed and 2 skipped on the unbooted pass, exiting 2 rather than 0 because a skip must never be recorded as a clean pass, and 5 of 5 on the booted pass**. In TEST 9's `/etc/sysctl.conf` arm, **the symlinked case is exercised by no image in the matrix and remains unread**. **A rollback reports what it left diverged from the configuration it restored.** This is reporting only: no rollback behaviour, exit code or `rollback_success` value changed to add it. `permissions-hardening` and `pam-hardening` each earned an empty vector rather than inheriting one: `/etc/shadow` was forced to `666` and verified back at `600`, and an appended `faillock.conf` line was forced in and verified gone, across three reproductions of one distribution in a container, which is strong evidence for that host and not a proof for every one. `audit-hardening` reports a single `Unverifiable` row naming #242: `auditctl` cannot run in any container this project builds at all, measured twice, booted and unbooted. `mac-hardening` reports nothing at all in the same containers, not an `Unverifiable` row: none of them expose SELinux or AppArmor, so `MacDetection::Absent` is what it reads there. Neither audit-hardening's row nor mac-hardening's silence is a `Diverged` reading of anything, and **neither measurement says the plugin cannot diverge, only that nothing here could ask**. `service-minimisation`'s probe is readable on any booted host, but its one safe forcing candidate, `bluetooth.service`, could not be started in any container this project builds (measured 2026-08-10: a forced start left it `failed` rather than `active`), so **this probe has never fired against a real divergence, which is the same unmeasured status as mac and audit rather than a weaker one**. The history of this row, #140 to #152, is in the [archive](../plans/archive/2026-12-20-mutation-testing-2026-08.md). |
| An action the tool took is recorded in a hash-chained log, and modifying or reordering a recorded entry is detected | `crates/hardener-state/tests/audit_tests.rs` (30 tests), `crates/hardener-state/src/audit/tests.rs` (4 tests), `crates/hardener-state/src/hash_chain/tests.rs` (3 tests) | `cargo nextest run -p hardener-state --test audit_tests` | **Modification is detected; deletion of the tail is not, and that is measured rather than reasoned about.** `test_tamper_detection` edits an entry in place and re-verifies, which is the case the chain does catch. `AuditLogger::verify_integrity` walks from a genesis of 32 zero bytes and re-derives each link, holding no expected length and no anchor outside the file, so a prefix of a valid chain is itself a valid chain. **Measured 2026-08-18: deleting the last of three entries left `verify_integrity` returning `true` and the log reporting 2 entries.** Removing entries from the *front* is caught, measured the same day at `false`, because the survivor's `previous_hash` no longer matches the genesis; removing them from the end is not, so an operator who wants the record of what the tool last did has to protect the file, and the chain alone will not tell them. `an_entry_removed_from_the_end_is_not_detected` now pins it. **The fraction of a second in a timestamp was outside the hash up to 1.10.0**, measured 2026-12-05: every writer hashed whole Unix seconds, so that fraction could be edited and the log still verified. A writer now hashes the full instant and the verifier accepts both forms, so the gap is closed for new entries and stays open for every entry an earlier release wrote, which `a_subsecond_edit_to_an_entry_hashed_by_the_second_is_not_detected` pins. `a_log_hashed_over_the_whole_instant_still_verifies` holds two lines captured from the first code that hashes the instant, so a later change to that form goes red. **A key added beside an entry's own fields is not detected either**, measured 2026-12-07: the parser drops a key it does not know, so the line hashes as before, which `a_key_added_beside_an_entry_s_fields_is_not_detected` pins. The log is also written unprivileged to `~/.local/share/linux-hardener/audit.log` when not root, where the same user the entries describe can rewrite the whole chain from genesis. |

### The compliance renderers

| Claim | Evidence | Command | Ceiling |
|---|---|---|---|
| A control the engine does not assess is reported as ManualReview and never as a green Pass | `crates/hardener-compliance/tests/assessment_honesty.rs` (8 tests), `crates/hardener-compliance/src/generator/tests.rs` (34 tests), `crates/hardener-compliance/tests/report_tests.rs` (9 tests) | `cargo nextest run -p hardener-compliance --test assessment_honesty` | Coverage is declared by each plugin's own `coverage()` function, so the honesty guarantee is only as good as those declarations: a plugin that over-declares turns a ManualReview into a Pass and nothing here would notice. The framework catalogues themselves are curated for CIS and ISO 27001 and derived from coverage for the rest, so a mapping error in a derived framework is a data defect no test in this crate can see. |
| Every output format renders a report the intended consumer can read | `crates/hardener-compliance/src/output/text/tests.rs` (10 tests), `crates/hardener-compliance/src/output/json/tests.rs` (7 tests), `crates/hardener-compliance/src/output/csv/tests.rs` (7 tests), `crates/hardener-compliance/src/output/html/tests.rs` (11 tests), `crates/hardener-compliance/src/output/pdf/tests.rs` (8 tests) | `cargo nextest run -p hardener-compliance output::` | **Forty-three tests. Twenty-three assert on substrings of the rendered string, on a substring's absence, or in one case that two renderings differ. Two count structural landmarks in the rendered HTML (`several_frameworks_render_as_one_document`, `a_single_framework_document_is_header_body_footer`). Four hand a rendered document to a reader: `the_rendered_json_parses_back_into_the_documented_shape` and `format_all_emits_one_array_a_consumer_can_parse` give the JSON to `serde_json`, and `a_field_carrying_a_comma_does_not_shift_the_columns_after_it` and `excepted_findings_are_counted_in_their_own_last_column` give the CSV to an RFC 4180 reader written in the test file, which another test, `the_csv_reader_splits_the_way_a_spreadsheet_does`, pins before anything is judged by it. Four assert a prefix or a byte length on the PDF bytes. Seven assert on a helper rather than on any rendered output (`test_csv_escape`, `test_csv_formula_injection_guard`, `test_html_escape`, `test_truncate_string`, `wrap_text_leaves_an_overlong_word_whole`, `an_evidence_line_ends_with_the_state_its_check_read`, `a_label_that_would_run_off_the_page_takes_its_own_line`). One, `every_coloured_text_rule_reaches_the_wcag_aa_contrast`, works out the contrast of the colours in the HTML stylesheet from a list written in the test, so a colour rule nobody added to the list is not checked. And one, `the_report_generation_time_is_written_as_1_9_1_wrote_it`, asserts on the report type's own serialisation, which the JSON formatter does not use.** JSON is the only format read back by a parser a consumer would use. The CSV reader is this project's own, so no CSV library and no spreadsheet has read the output. The HTML is never handed to a parser, and the PDF tests check only that the output starts with `%PDF-`, exceeds 1000 bytes, or grows when more is drawn, so a structurally invalid PDF no reader can open would pass. The CSV escaping and formula-injection guard are the strongest of the seven helper tests, being asserted directly on the escaper that the injection risk lives in. |

### The fleet verbs

| Claim | Evidence | Command | Ceiling |
|---|---|---|---|
| `batch scan`, `report`, `apply` and `rollback` reach every host in the inventory, default to a dry run, and refuse a host whose privilege probe fails | `crates/hardener-cli/src/commands/batch/tests.rs` (93 run, 1 `#[ignore]`d eyeball helper), `crates/hardener-cli/src/ssh_config/tests.rs` (5 tests), `crates/hardener-cli/tests/ssh_refusal.rs` (12 tests) | `cargo nextest run -p hardener-cli commands::batch` | The 93 in-crate tests that run are target parsing, output shaping, exit codes, audit outcomes and refusal policy over fixtures, with every scan that succeeds driven through a `MockExecutor`. One, `scan_all_preserves_order_and_isolates_failures`, dials loopback port 1 for three hosts and is refused each time. No other test opens a socket and none ever holds a connection, so multi-host behaviour against real hosts, partial failure across a fleet, and a privilege refusal from a host that genuinely refuses are all unproven at grade 3. |
| Each of the four fleet verbs completes against a live remote host | `crates/hardener-cli/tests/batch_ssh_integration.rs` (4 tests, all 4 `#[ignore]`d behind `SSH_TEST_HOST`), `scripts/containers/boot-ssh-test-container.sh` | `cargo test -p hardener-cli --test batch_ssh_integration -- --ignored`, after running `scripts/containers/boot-ssh-test-container.sh` under `sudo` and then, in your own shell, exporting the variables it prints and running the `ssh-add` it prints. The script prints those lines rather than exporting them, so a reader who skipped the paste has `SSH_TEST_HOST` unset; the run then aborts by name rather than reporting four passes. | Four tests, one happy path per verb, and **none of them runs in the default suite or in CI**: all four are `#[ignore]`d and every one needs a booted fixture container, so no `cargo test` and no CI job produces a single live reading of any fleet verb. What has changed is what a green reading is worth, not how much is covered. The shared `target()` helper in that file panics with `SSH_TEST_HOST not set` where it used to return early, so a run against no host now fails instead of exiting 0 with "4 passed", matching the two SSH suites in the executor row. That closed a silent pass and left the gap beneath it exactly where it was: four happy paths, one per verb, against one container, started by hand. |

### The error surface

| Claim | Evidence | Command | Ceiling |
|---|---|---|---|
| An error the tool surfaces renders a message naming its category and its cause | `crates/hardener-common/tests/error_tests.rs` (4 tests) | `cargo nextest run -p hardener-common --test error_tests` | **All 14 `HardeningError` variants are now asserted whole**, `assert_eq!` on the complete rendering rather than `contains` on the payload, so a deleted or misspelt category prefix fails. That closed three variants that had no Display test at all (`Executor`, `NotFound`, `Serialisation`) and one, `System`, whose assertion was weak enough that the misspelling `Sytem error: ` passed it; the control run that proves the new assertion fires used exactly that misspelling. `Serialisation` and `System` are reached through their `#[from]` conversions rather than constructed, because that is the only way either is ever reached, and both `From<anyhow::Error>` paths are covered: a chain carrying a `HardeningError` keeps its own variant, and one that does not renders as `Executor`. The eleven near-identical single-variant tests this replaced are gone, which is why the row's test count fell while its coverage rose. **The exhaustiveness guarantee forces an arm, not a case.** A fifteenth variant fails to compile in `expected_rendering`, verified by adding one; nothing then forces it into `one_of_each_variant()`, and the discriminant assertion catches a variant listed twice rather than one left out. The compile error is the prompt to add the case, not the proof that it was added. Nothing here reads a message as it reaches a terminal: every assertion is on `to_string()`, so what the CLI and the desktop actually print, including any wrapping or truncation, is proven by no test in this row. The payloads are fixtures too, so that `NotFound` renders its payload is proven and that the code puts a remedy in that payload at each call site is not. |

---

## Adding a row

1. State the claim as narrowly as the evidence supports. If the honest claim is
   "the parser accepts this input", do not write "the feature works".
2. Cite evidence as repo-relative paths in backticks, beginning `crates/`,
   `scripts/`, `src-tauri/` or `gui-tests/`. A bare filename sits here
   permanently unchecked, which is the vacuity this ledger exists to remove.
3. Give a command a reader can run. Say in the cell when it needs root, a
   container, or an environment variable.
4. Write the ceiling last, and write it as though a sceptical reader will use it
   to decide whether to trust the row. Name the grade of evidence, name what the
   row does not reach, and name any `#[ignore]` that keeps it out of a default
   run.
