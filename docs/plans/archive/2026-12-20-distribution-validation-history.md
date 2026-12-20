# Distribution validation: dated readings, February to August 2026

> Moved on 2026-12-20 from `docs/reference/distribution-validation.md`. Kept
> as it stood, so its versions, counts and container releases describe the
> tree at the time. Only relative links were repointed, so they still resolve
> from this folder. The current readings are in that document.

---

## GUI readings from the 2026-08-14 Summary

The Playwright GUI suite was read the same day, also against `7c81c491` and on
the same six: **134 of 134 everywhere, none failed, none skipped, none flaky**,
one worker and no name filter. It read 127 earlier the same day, and the seven
added between the two readings are `T-THEME-08`, `T-THEME-09` and the five High
Contrast screenshots. Every theme the application offers is now covered,
and `T-THEME-09` compares the selector's own option list against the suite's,
so the next theme added cannot arrive uncovered.

Re-read against `dd85255f` on 2026-08-12, after a `trunk build --release`:
**134 of 134 on all six, none failed, none skipped, no name filter.** rhel took
two runs. The first never started a test: `dnf` could not fetch `baseos` and
`appstream` metadata, so chromium, node and the fonts never installed, and the
runner refused to continue with no font under `/usr/share/fonts` rather than let
Chromium lay every glyph out at zero width. The mirrors answered 200 from the
host at the time, DNS resolved inside the container under the runner's own nspawn
flags, and `dnf makecache` returned 0 on the next attempt, so the cause was a
transient mirror failure and **nothing in the repository was changed for it**.
The on-disk `/etc/resolv.conf` differs per container, 22 bytes naming
`100.64.0.7` on rhel against fedora's 920-byte stub, and that is a red herring:
nspawn overrides the file at runtime and both see `127.0.0.53`, which works
because no `--private-network` means the container shares the host's loopback.

**Both 134-of-134 readings above are superseded, and the 142 static count that
replaced them never was a result.** That figure came from `npx playwright test
--list` against the working tree and had been read on no container.

**Measured 2026-08-15 against `hardener 1.5.1 (4284612d)`, all six containers
recreated first: 152 of 152 on every distribution, none failed, none skipped,
none flaky, 37 screenshots each.**

**Superseded 2026-08-16 against `hardener 1.5.1 (5b715039)`, all six containers
recreated first: 154 of 154 on every distribution, none failed, none skipped,
none flaky, 3.3 to 3.8 minutes each.** The suite grew by two, `T-DASH-10` and
`T-FIND-12`, which assert the Dashboard and Analysis header subtitles. Their
subject is the reason this reading was taken rather than inherited: the
populated branch of `last_scanned_label` had never rendered in any test or any
of the 222 screenshots, because the Playwright fixture claimed a completed scan
while omitting its completion time, and both pages therefore printed "Not
scanned yet" over a score of 60/100. **That is a defect no count in this
document could have caught**, found by reading the captures rather than the
results, and the captures at `5b715039` show the subtitle populated.

That run is also the first in which `tests/contrast.spec.js` measured anything
at all. It landed on 2026-08-13, after every reading above, and its rule
flattener dropped every style rule it was given, so it collected 0 pairings and
its own vacuity guard failed all seven theme cases (#173, fixed in `05510893`).
The first repaired run then failed 1 of 152 on a real defect, four Daywatch
pairings below the WCAG bar, fixed in `4284612d`. **A green suite is not
evidence of contrast, and for two days this one was green about nothing.**

---

## Docker Image Validation (2026-07-17)

The container image (`packaging/docker/Dockerfile`, `rust:1.97-alpine` build
stage, `FROM scratch` runtime carrying only the static musl binary) was built
from a clean tree and validated on the Arch host (Docker 29.6.1). The image
supports **scan and report only**; `apply` is unsupported in-container by
design and was deliberately not validated. Usage and the capability boundary:
`packaging/docker/README.md`.

| Item | Result |
|------|--------|
| `docker build -f packaging/docker/Dockerfile .` (repo root context) | OK: 5 m 40 s cold build, image 13.6 MB |
| Binary in image | `hardener 1.2.2`, static-pie, stripped |
| Documented scan (`--pid=host`, `/etc` `/var/log` `/usr/lib` read-only, `scan --format json`) | Exit 0, valid JSON, 19 findings |
| Same scan as `--user 1000:1000` | Identical to the root-in-container run (19 findings, same IDs) |
| Native run of the identical binary (extracted from image, non-root host user) | 20 findings |
| Scan with additional `-v /boot:/boot:ro -v /root:/root:ro` | 21 findings (= native 20 + audit degradation below) |
| `report --framework cis` in-container | Exit 0, 44 controls: 26 pass, 12 fail, 6 manual review |

**Finding-ID delta, container vs native (same binary, so the delta isolates
the container environment: exactly 3 IDs differ):**

- `permissions-hardening`: `perm--root` (0750) and `perm--boot` (0755) are
  absent in-container because `/root` and `/boot` sit outside the documented
  mounts; mounting them read-only restores both findings.
- `audit-hardening`: the container adds `audit_not_installed` because it
  cannot see the host's service manager (auditd is running on the host): the
  documented tool-unavailable degradation, to be read as *unverifiable
  in-container*, not as host truth.
- Every other finding ID is identical (kernel 4, mac 1, pam 10, ssh 3,
  firewall 0, services 0).

Remote `--ssh` operations are unavailable in the image (no ssh client binary).

---

## v1.1.0 Re-validation (2026-06-28)

The v1.1.0 musl static binary (`hardener 1.1.0`, ~13.6 MB, `static-pie`) was run
through the full CLI suite (`sudo ./scripts/test/run-cross-distro-tests.sh --apply`)
across all five containers. The GUI/Playwright suite was **subsequently re-run and
is green on all five distros** (113 tests across 9 specs, 2026-06-29, adds fleet,
fleet-apply, remote, and scheduler coverage). That GUI reading is a record of its
own date and has been superseded twice over: the specs were rewritten in August
and the current one is
[GUI Test Suite, 2026-08-08](../../reference/distribution-validation.md#gui-test-suite-2026-08-08), green on all **six**
at 114 tests.

### Result (final, all harness fixes applied)

| Distro | Total | Pass | Fail | Skip | Exit |
|--------|-------|------|------|------|------|
| arch | 127 | 127 | 0 | 6 | 0 |
| debian | 127 | 127 | 0 | 6 | 0 |
| fedora | 127 | 127 | 0 | 6 | 0 |
| rhel (Rocky 9) | 127 | 127 | 0 | 6 | 0 |
| opensuse | 127 | 127 | 0 | 6 | 0 |

### Failure analysis: no product regressions

The validation ran in two passes; every failure was triaged directly against the
v1.1.0 binary, which emits all expected output correctly.

**Pass 1: stale test/doc drift (fixed).** `daemon status` failed on all 5 distros
because the suite (and the README) used the pre-v1.1.0 positional form
`daemon status 5`; v1.1.0 renamed it to `-l, --limit <N>`, so the old form errors
(`unexpected argument '5'`, exit 2). Fixed both suite invocations to `--limit 5`
and corrected the README. **Confirmed:** every `daemon status` test passes on all
5 distros.

**Pass 2: intermittent JSON-grep flake (resolved).** After the daemon fix, some
structure checks intermittently failed to find a field that was demonstrably present:
`"plugin_id"` (`--format json scan`), `report_framework` (`report --report-format
json`), `Checkpoints`/`cp_` (`checkpoint list`). Triage steps, each ruling out a
hypothesis:

- **Not the binary.** Run directly it emits every field every time (`plugin_id` ×8,
  `report_framework` ×3; 0/40 empty over a tight host loop).
- **Not stderr-fold, not capture truncation.** Switching `run_test_output` from a
  `$(eval … 2>&1)` capture to writing stdout to a temp file did not fix it. A
  failure-path probe then proved the field *was* in the captured file: a direct
  `grep -ac` counted 8 / 240 / 3 matches while the test's own check missed.
- **Root cause: the `sed` ANSI-strip pre-filter.** The check piped the file through
  `sed 's/ANSI//g'` before `grep`. Under openSUSE's minimal-container locale that
  `sed` intermittently emitted nothing (the differ between the passing `grep -ac`
  probe and the failing `sed | grep`); it was not reproducible on a host with full
  locales, even forcing `LC_ALL=C sed`.
- **Fix: delete the pre-strip.** ANSI colour codes wrap whole styled segments and
  never split the matched tokens, so the strip was unnecessary. `run_test_output`
  now runs `grep -aqE "$pattern" "$file"` directly on the captured file.

Product correctness, verified against the v1.1.0 binary directly:

```
hardener --format json scan                            | grep -c '"plugin_id"'        -> 8
hardener report --framework stig --report-format json  | grep -c report_framework     -> 3
hardener daemon status --limit 5                       | grep -c 'Database:'           -> 1  (exit 0)
hardener --format json daemon status --limit 5                                         -> exit 0, valid JSON
```

**Net:** both harness issues are fixed; the full suite is repeatably **127/127 on all
five distributions** (confirmed by a clean back-to-back single-distro and full run).
A self-diagnosing `diag:` line (exit/bytes/head) remains in `run_test_output`'s
failure path so any future capture anomaly is debuggable from the host log in one run.

---

> **Note:** the detailed per-distro breakdowns below are the **v0.3.3 baseline**
> (2026-02-23). They remain representative of product behaviour; the v1.1.0
> re-validation and its failure analysis are in
> [v1.1.0 Re-validation](#v110-re-validation-2026-06-28) above.

## Arch Linux

**Test Date:** 2026-02-23
**Environment:** systemd-nspawn container
**Distro:** Arch Linux (Rolling)
**Binary:** hardener 0.3.3 (musl static build)

### Test Results

```
Total Tests:  123
Passed:       123
Failed:       0
Skipped:      6 (container environment limitations)
Pass Rate:    100%
```

### Test Categories

| Category | Tests | Result |
|----------|-------|--------|
| Basic Commands | all | All pass |
| Scan - All Plugins | 8 | All pass |
| Scan - Filters & Options | all | All pass |
| Scan - Output Formats | 4 | All pass |
| Reports - All Frameworks | 6 | All pass |
| Reports - All Scenarios | 7 | All pass |
| Reports - Output Formats | all | All pass |
| Dry-Run - All Plugins | 8 | All pass |
| Checkpoint Operations | all | All pass |
| Daemon Commands | all | All pass (1 skipped: daemon start) |
| History Commands | 3 | All pass |
| Systemd Commands | all | 3 skipped (install/status/uninstall) |
| Apply - Kernel Hardening | all | All pass |
| Apply - Other Plugins | all | All pass (2 skipped: audit, mac) |
| Apply --all | 1 | Pass |
| Rollback | 1 | Pass |
| Global --format Flag | 3 | All pass |
| Error Handling | all | All pass |
| Post-Apply Verification | 2 | All pass |
| Scan History Persistence | 3 | All pass |
| History Filtering | 3 | All pass |
| Plugin Filter Combinations | 4 | All pass |
| Per-Plugin Lifecycle | all | All pass (skips for audit, mac) |
| Config File Loading | 2 | All pass |
| Report Combinations | 2 | All pass |
| Flag Combinations | 3 | All pass |

### Plugin-Specific Results

| Plugin | Scan | Dry-Run | Apply | Notes |
|--------|------|---------|-------|-------|
| audit-hardening | Pass | Pass | Skipped | No kernel audit subsystem in container |
| firewall-hardening | Pass | Pass | Pass | ufw/nftables working |
| kernel-hardening | Pass | Pass | Pass | sysctl params applied |
| mac-hardening | Pass | Pass | Skipped | No AppArmor kernel modules in container |
| pam-hardening | Pass | Pass | Pass | PAM config updated |
| permissions-hardening | Pass | Pass | Pass | File perms corrected |
| service-minimisation | Pass | Pass | Pass | Services managed |
| ssh-hardening | Pass | Pass | Pass | sshd_config hardened |

### Compliance Reports Generated

| Framework | Status |
|-----------|--------|
| CIS Benchmark | Generated |
| STIG | Generated |
| NIST 800-53 | Generated |
| PCI-DSS | Generated |
| HIPAA | Generated |
| GDPR | Generated |

### Notes

- All 8 plugins functional (6 fully applied, 2 correctly skipped in container)
- Checkpoint create/show/delete working
- Rollback successfully restores state
- PDF generation working (krilla library)
- JSON/CSV/HTML output formats all valid
- Scan history persistence and filtering operational
- Config file loading validated

---

## Debian

**Test Date:** 2026-02-23
**Environment:** systemd-nspawn container (debootstrap)
**Distro:** Debian 12 (Bookworm)
**Binary:** hardener 0.3.3 (musl static build)

### Test Results

```
Total Tests:  123
Passed:       123
Failed:       0
Skipped:      6 (container environment limitations)
Pass Rate:    100%
```

### Test Categories

| Category | Tests | Result |
|----------|-------|--------|
| Basic Commands | all | All pass |
| Scan - All Plugins | 8 | All pass |
| Scan - Filters & Options | all | All pass |
| Scan - Output Formats | 4 | All pass |
| Reports - All Frameworks | 6 | All pass |
| Reports - All Scenarios | 7 | All pass |
| Reports - Output Formats | all | All pass |
| Dry-Run - All Plugins | 8 | All pass |
| Checkpoint Operations | all | All pass |
| Daemon Commands | all | All pass (1 skipped: daemon start) |
| History Commands | 3 | All pass |
| Systemd Commands | all | 3 skipped (install/status/uninstall) |
| Apply - Kernel Hardening | all | All pass |
| Apply - Other Plugins | all | All pass (2 skipped: audit, mac) |
| Apply --all | 1 | Pass |
| Rollback | 1 | Pass |
| Global --format Flag | 3 | All pass |
| Error Handling | all | All pass |
| Post-Apply Verification | 2 | All pass |
| Scan History Persistence | 3 | All pass |
| History Filtering | 3 | All pass |
| Plugin Filter Combinations | 4 | All pass |
| Per-Plugin Lifecycle | all | All pass (skips for audit, mac) |
| Config File Loading | 2 | All pass |
| Report Combinations | 2 | All pass |
| Flag Combinations | 3 | All pass |

### Plugin-Specific Results

| Plugin | Scan | Dry-Run | Apply | Notes |
|--------|------|---------|-------|-------|
| audit-hardening | Pass | Pass | Skipped | No kernel audit subsystem in container |
| firewall-hardening | Pass | Pass | Pass | ufw working (default on Debian) |
| kernel-hardening | Pass | Pass | Pass | sysctl params applied |
| mac-hardening | Pass | Pass | Skipped | No AppArmor kernel modules in container |
| pam-hardening | Pass | Pass | Pass | PAM config updated |
| permissions-hardening | Pass | Pass | Pass | File perms corrected |
| service-minimisation | Pass | Pass | Pass | Services managed |
| ssh-hardening | Pass | Pass | Pass | sshd_config hardened |

### Compliance Reports Generated

| Framework | Status |
|-----------|--------|
| CIS Benchmark | Generated |
| STIG | Generated |
| NIST 800-53 | Generated |
| PCI-DSS | Generated |
| HIPAA | Generated |
| GDPR | Generated |

### Build Notes

The standard glibc-linked binary from Arch Linux fails on Debian due to GLIBC version mismatch (Arch has 2.39, Debian 12 has 2.36). Solution: build a statically-linked musl binary:

```bash
# On Arch host (requires musl package)
cargo build --release --target x86_64-unknown-linux-musl -p hardener-cli
```

The musl binary is ~16MB and works across all glibc versions. **No copy into
`target/release/` is needed**, and the `cp` that stood here until 2026-08-19
failed on any machine whose cargo config puts the target directory outside the
tree: the runner resolves it through `resolve_target_dir` and prefers the musl
artefact of its own accord.

---

## Fedora

**Test Date:** 2026-02-23
**Environment:** systemd-nspawn container (dnf bootstrap)
**Distro:** Fedora 41
**Binary:** hardener 0.3.3 (musl static build)

### Test Results

```
Total Tests:  123
Passed:       123
Failed:       0
Skipped:      6 (container environment limitations)
Pass Rate:    100%
```

### Test Categories

| Category | Tests | Result |
|----------|-------|--------|
| Basic Commands | all | All pass |
| Scan - All Plugins | 8 | All pass |
| Scan - Filters & Options | all | All pass |
| Scan - Output Formats | 4 | All pass |
| Reports - All Frameworks | 6 | All pass |
| Reports - All Scenarios | 7 | All pass |
| Reports - Output Formats | all | All pass |
| Dry-Run - All Plugins | 8 | All pass |
| Checkpoint Operations | all | All pass |
| Daemon Commands | all | All pass (1 skipped: daemon start) |
| History Commands | 3 | All pass |
| Systemd Commands | all | 3 skipped (install/status/uninstall) |
| Apply - Kernel Hardening | all | All pass |
| Apply - Other Plugins | all | All pass (2 skipped: audit, mac) |
| Apply --all | 1 | Pass |
| Rollback | 1 | Pass |
| Global --format Flag | 3 | All pass |
| Error Handling | all | All pass |
| Post-Apply Verification | 2 | All pass |
| Scan History Persistence | 3 | All pass |
| History Filtering | 3 | All pass |
| Plugin Filter Combinations | 4 | All pass |
| Per-Plugin Lifecycle | all | All pass (skips for audit, mac) |
| Config File Loading | 2 | All pass |
| Report Combinations | 2 | All pass |
| Flag Combinations | 3 | All pass |

### Plugin-Specific Results

| Plugin | Scan | Dry-Run | Apply | Notes |
|--------|------|---------|-------|-------|
| audit-hardening | Pass | Pass | Skipped | No kernel audit subsystem in container |
| firewall-hardening | Pass | Pass | Pass | firewalld working |
| kernel-hardening | Pass | Pass | Pass | sysctl params applied |
| mac-hardening | Pass | Pass | Skipped | SELinux not functional in container |
| pam-hardening | Pass | Pass | Pass | PAM config updated |
| permissions-hardening | Pass | Pass | Pass | File perms corrected |
| service-minimisation | Pass | Pass | Pass | Services managed |
| ssh-hardening | Pass | Pass | Pass | sshd_config hardened |

### Compliance Reports Generated

| Framework | Status |
|-----------|--------|
| CIS Benchmark | Generated |
| STIG | Generated |
| NIST 800-53 | Generated |
| PCI-DSS | Generated |
| HIPAA | Generated |
| GDPR | Generated |

### Fedora-Specific Notes

1. **Kernel restrictions**: Container already had hardened defaults (`dmesg_restrict=1`, `kptr_restrict=2`).
2. **Firewalld**: Fedora uses firewalld by default (not ufw).
3. **SELinux**: Compiled into systemd but not functional in nspawn container.

---

## Rocky Linux

**Test Date:** 2026-02-23
**Environment:** systemd-nspawn container (podman export)
**Distro:** Rocky Linux 9
**Binary:** hardener 0.3.3 (musl static build)

### Test Results

```
Total Tests:  123
Passed:       123
Failed:       0
Skipped:      6 (container environment limitations)
Pass Rate:    100%
```

### Test Categories

| Category | Tests | Result |
|----------|-------|--------|
| Basic Commands | all | All pass |
| Scan - All Plugins | 8 | All pass |
| Scan - Filters & Options | all | All pass |
| Scan - Output Formats | 4 | All pass |
| Reports - All Frameworks | 6 | All pass |
| Reports - All Scenarios | 7 | All pass |
| Reports - Output Formats | all | All pass |
| Dry-Run - All Plugins | 8 | All pass |
| Checkpoint Operations | all | All pass |
| Daemon Commands | all | All pass (1 skipped: daemon start) |
| History Commands | 3 | All pass |
| Systemd Commands | all | 3 skipped (install/status/uninstall) |
| Apply - Kernel Hardening | all | All pass |
| Apply - Other Plugins | all | All pass (2 skipped: audit, mac) |
| Apply --all | 1 | Pass |
| Rollback | 1 | Pass |
| Global --format Flag | 3 | All pass |
| Error Handling | all | All pass |
| Post-Apply Verification | 2 | All pass |
| Scan History Persistence | 3 | All pass |
| History Filtering | 3 | All pass |
| Plugin Filter Combinations | 4 | All pass |
| Per-Plugin Lifecycle | all | All pass (skips for audit, mac) |
| Config File Loading | 2 | All pass |
| Report Combinations | 2 | All pass |
| Flag Combinations | 3 | All pass |

### Plugin-Specific Results

| Plugin | Scan | Dry-Run | Apply | Notes |
|--------|------|---------|-------|-------|
| audit-hardening | Pass | Pass | Skipped | No kernel audit subsystem in container |
| firewall-hardening | Pass | Pass | Pass | firewalld working |
| kernel-hardening | Pass | Pass | Pass | sysctl params applied |
| mac-hardening | Pass | Pass | Skipped | SELinux not functional in container |
| pam-hardening | Pass | Pass | Pass | PAM config updated |
| permissions-hardening | Pass | Pass | Pass | File perms corrected |
| service-minimisation | Pass | Pass | Pass | Services managed |
| ssh-hardening | Pass | Pass | Pass | sshd_config hardened |

### Compliance Reports Generated

| Framework | Status |
|-----------|--------|
| CIS Benchmark | Generated |
| STIG | Generated |
| NIST 800-53 | Generated |
| PCI-DSS | Generated |
| HIPAA | Generated |
| GDPR | Generated |

### Rocky Linux-Specific Notes

1. **RHEL binary compatibility**: Rocky Linux 9 is a 1:1 binary-compatible rebuild of RHEL 9. Validating on Rocky confirms compatibility with RHEL 9, AlmaLinux 9, and CentOS Stream 9.
2. **Firewalld**: Uses firewalld by default (same as Fedora/RHEL).
3. **SELinux**: Compiled into systemd but not functional in nspawn container.
4. **Container creation**: Built via `podman export` from an official Rocky Linux 9 container image.

---

## openSUSE

**Test Date:** 2026-02-23
**Environment:** systemd-nspawn container (zypper bootstrap)
**Distro:** openSUSE Leap 15.6
**Binary:** hardener 0.3.3 (musl static build)

### Test Results

```
Total Tests:  123
Passed:       123
Failed:       0
Skipped:      6 (container environment limitations)
Pass Rate:    100%
```

### Test Categories

| Category | Tests | Result |
|----------|-------|--------|
| Basic Commands | all | All pass |
| Scan - All Plugins | 8 | All pass |
| Scan - Filters & Options | all | All pass |
| Scan - Output Formats | 4 | All pass |
| Reports - All Frameworks | 6 | All pass |
| Reports - All Scenarios | 7 | All pass |
| Reports - Output Formats | all | All pass |
| Dry-Run - All Plugins | 8 | All pass |
| Checkpoint Operations | all | All pass |
| Daemon Commands | all | All pass (1 skipped: daemon start) |
| History Commands | 3 | All pass |
| Systemd Commands | all | 3 skipped (install/status/uninstall) |
| Apply - Kernel Hardening | all | All pass |
| Apply - Other Plugins | all | All pass (2 skipped: audit, mac) |
| Apply --all | 1 | Pass |
| Rollback | 1 | Pass |
| Global --format Flag | 3 | All pass |
| Error Handling | all | All pass |
| Post-Apply Verification | 2 | All pass |
| Scan History Persistence | 3 | All pass |
| History Filtering | 3 | All pass |
| Plugin Filter Combinations | 4 | All pass |
| Per-Plugin Lifecycle | all | All pass (skips for audit, mac) |
| Config File Loading | 2 | All pass |
| Report Combinations | 2 | All pass |
| Flag Combinations | 3 | All pass |

### Plugin-Specific Results

| Plugin | Scan | Dry-Run | Apply | Notes |
|--------|------|---------|-------|-------|
| audit-hardening | Pass | Pass | Skipped | No kernel audit subsystem in container |
| firewall-hardening | Pass | Pass | Pass | firewalld working |
| kernel-hardening | Pass | Pass | Pass | sysctl params applied |
| mac-hardening | Pass | Pass | Skipped | No AppArmor kernel modules in container |
| pam-hardening | Pass | Pass | Pass | PAM config updated |
| permissions-hardening | Pass | Pass | Pass | File perms corrected, but see the note below |
| service-minimisation | Pass | Pass | Pass | Services managed |
| ssh-hardening | Pass | Pass | Pass | sshd_config hardened |

**On permissions-hardening, three Passes do not mean every managed path was
corrected here.** openSUSE holds no `/etc/sudoers`, so before 2026-07-30 the
plugin reported nothing at all about `sudoers` and apply had nothing to do, which
is what "Pass" records. `/usr/etc/sudoers` was meanwhile sitting at 0444 against
a required 0440. `scan` now reports that as a Critical finding, and `apply` still
passes without correcting it, because the vendor file is never written and the
remediation is a copy into `/etc` that an operator has to make. On this
distribution a green apply and an outstanding Critical permission finding are the
expected, correct combination.

### Compliance Reports Generated

| Framework | Status |
|-----------|--------|
| CIS Benchmark | Generated |
| STIG | Generated |
| NIST 800-53 | Generated |
| PCI-DSS | Generated |
| HIPAA | Generated |
| GDPR | Generated |

### openSUSE-Specific Notes

1. **Reverse Path Filtering**: openSUSE defaults to `rp_filter=2` (loose mode). Hardener recommends `1` (strict mode) per CIS.
2. **Firewalld**: openSUSE uses firewalld by default (same as Fedora/RHEL).
3. **Kernel restrictions**: Container already had some hardened defaults (`dmesg_restrict=1`, `kptr_restrict=2`).

---

## From GUI Testing: the callout above the Summary

> **The current reading is not in this section.** It is the row marked
> current in the Reading table below. This callout named the 2026-08-21 run
> until 2026-12-20, although the table had marked a later row current since
> 2026-09-03. That run read **165 of 165 on every distribution**, none failed,
> none skipped, none flaky, 3.7 to 4.7 minutes each, 44 screenshots each, one
> worker and no name filter. **The containers were not recreated for it.** All six were created on
> 2026-08-19 between 21:53 and 22:00 and have been reused since, read from
> their directory birth times; `run-gui-tests.sh` permits this because it only
> checks that a container exists and skips when one does not, recreation being
> a separate manual step.
>
> **The two contrast routes that first open a modal landed the same day**, with
> `rollback_mode=partial`, the fixture flag they turned out to need. Every
> prediction `04930f71` made is now measured rather than computed:
> `.restore-error` 5.91 to 13.68 against a predicted 5.91 to 13.68,
> `.restore-warn .restore-error` 5.55 to 15.02 against 5.55 to 15.02, and
> `.exception-modal .modal-error` 5.02 to 8.33 against 5.00 to 8.32. Arch and
> openSUSE agree to the digit on all five dark-theme readings.
>
> **The first run of those routes was GREEN while measuring the wrong thing.**
> It collected fourteen `.restore-error` pairings and `--color-critical-bright`
> was in none of them, both default instances being overridden by a more
> specific rule; the rule's own colour renders only when a file or reload fails,
> which the all-success fixture never produced. `MUST_REACH` asks whether a
> selector was measured, not which rule won the cascade for it, so it could not
> have caught this. Detail in `docs/reference/what-is-not-proven.md`.
>
> **The suite grew by seven without a single new `test()` call site**, which is
> the one shape `validate_cross_document_facts.py` documents itself as unable
> to see. The theme sweep gained a sixth state, so seven cases appeared inside
> a site that already existed, and the call-site count stayed at 117 while the
> case count moved 158 to 165. The validator was green throughout, against
> documents that all said 158. It is registered against the row below marked
> **current**, so that row is what turns them red, and nothing in the tree
> could have turned the row itself red.
>
> **A six-distribution run earlier the same day was not green**, and it is
> kept in the Reading table rather than dropped: 157 of 157 on five and one
> failure on openSUSE, which was not an openSUSE fault but a race the other
> five won. Everything below is either
> infrastructure read off the tree or a dated record kept for its failure
> analysis.
>
> **The 156 was a declaration for one day and is now a result.** `T-FLEET-10`
> and `T-SCHED-07` were written on 2026-08-18 and could not be run when they
> were written, so every site carrying the figure said which kind of number it
> was until this run. Both executed and both passed on all six. The distinction
> is kept in this paragraph rather than deleted, because it is the one a reader
> needs the next time a case is added between runs.
>
> This block previously claimed the last run was 2026-06-29 and that the suite
> had not been re-run since the desktop redesign. Both were true when written
> and neither is now, which is the hazard of a second place to record one fact:
> the Summary was corrected and this copy was not.

## From GUI Testing: the v0.3.3 baseline table

| Distribution | Family | Version | Test Date | Tests | Pass | Fail | Status |
|--------------|--------|---------|-----------|-------|------|------|--------|
| Arch Linux | Arch | Rolling | 2026-02-23 | 84 | 84 | 0 | VALIDATED (v0.3.3 baseline) |
| Debian | Debian | 12 (Bookworm) | 2026-02-23 | 84 | 84 | 0 | VALIDATED (v0.3.3 baseline) |
| Fedora | Red Hat | 41 | 2026-02-23 | 84 | 84 | 0 | VALIDATED (v0.3.3 baseline) |
| Rocky Linux | Red Hat | 9 | 2026-02-23 | 84 | 84 | 0 | VALIDATED (v0.3.3 baseline) |
| openSUSE | SUSE | Leap 15.6 | 2026-02-23 | 84 | 84 | 0 | VALIDATED (v0.3.3 baseline) |
