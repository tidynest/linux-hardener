# Development Roadmap

## Overview

This document tracks the development progress and planned features for Linux Hardener.

**Legend**: ⬜ Pending | 🔄 In Progress | ✅ Complete

> **Where open work actually lives.** Since 2026-08-01 every known open item has
> a GitHub issue, and the
> [issue tracker](https://github.com/tidynest/linux-hardener/issues) is
> the authoritative list. This roadmap records the milestone shape and names the
> issue for anything still open, rather than restating the plan beside it. For
> what each release changed, and for merged work that is not yet released, read
> [CHANGELOG.md](../CHANGELOG.md).

---

## Completed Features

### v0.1.0: Core Infrastructure ✅

- [x] Plugin system with dependency-aware execution
- [x] Checkpoint system with Ed25519 signatures
- [x] Hash chain audit logging
- [x] Distribution detection (Debian, Red Hat, Arch, SUSE)
- [x] Desktop application (Tauri + Leptos)
- [x] Full plugin rollback integration with checkpoint system

### v0.1.x: Security Plugins (8/8) ✅

- [x] Kernel Hardening (sysctl parameters)
- [x] SSH Hardening (OpenSSH configuration)
- [x] Firewall Hardening (nftables/firewalld/ufw)
- [x] PAM Hardening (authentication modules)
- [x] Services Minimisation (disable unnecessary services)
- [x] Audit Hardening (auditd rules)
- [x] Permissions Hardening (file permissions)
- [x] MAC Hardening (SELinux/AppArmor)

### v0.1.x: Compliance Report Generation ✅

- [x] CLI `report` command with direct mode
- [x] CIS Benchmark framework
- [x] STIG framework (DISA)
- [x] NIST 800-53 framework
- [x] PCI-DSS v4.0 framework
- [x] HIPAA Security Rule framework
- [x] GDPR Article 32 framework
- [x] Text output formatter
- [x] JSON output formatter
- [x] CSV output formatter
- [x] HTML output formatter
- [x] All plugins with compliance mappings

### v0.2.0: CLI & Reporting Enhancements ✅

- [x] Config file support (`~/.config/linux-hardener/`)
- [x] CLI flags: `--config`, `--audit`, `--exit-code`
- [x] Policy exception system with audit trail
- [x] Interactive report wizard
- [x] CSV and HTML format support in CLI
- [x] PDF report formatter
- [x] GUI compliance report page

---

## Milestone history

Every milestone in this section is delivered.

| Milestone | What it delivered |
|-----------|-------------------|
| v0.3.0 | Remote scanning over SSH, scheduled scanning, exit codes for CI and a GUI that compiles to WASM |
| v0.3.1 | GUI fixes, scan results kept across pages, and systemd-nspawn test containers |
| v0.3.2 | Frontend layout, themes and accessibility, backend wiring, and pkexec for privileged operations |
| v0.3.3 | Validation on Arch, Debian, Fedora, Rocky Linux 9 and openSUSE Leap 15.6 |
| v0.4.0 | GUI and CLI feature parity and a UI polish pass |
| v1.0.0 | The internal security audit, packaging, a man page and cross-distribution validation |
| v1.0.2 | CLI crash fixes, and keyboard and ARIA support in the desktop app |
| v1.2.0 | The multi-host batch CLI, per-host history and regression alerts, ISO/IEC 27001:2022 and the desktop Fleet view |
| v1.5.0 | The desktop GUI/UX redesign: a grouped sidebar, one Hosts page and a Settings page |

The task lists behind each milestone are in
[plans/archive/2026-12-20-roadmap-milestone-detail.md](plans/archive/2026-12-20-roadmap-milestone-detail.md).

### v1.3.0 to v1.5.1: released, recorded in the changelog ✅

The six releases from v1.3.0 to v1.5.1, like every release since, are
deliberately not restated here, because [CHANGELOG.md](../CHANGELOG.md) is
their single source. The six were:
**v1.3.0** (RHEL 10 profiles, the SOC 2 / 800-171 / FedRAMP frameworks,
per-command Tauri ACLs, build identity in `--version`, and the
docs/scripts/packaging restructure), **v1.3.1** (build-identity and PKGBUILD
target-dir packaging fixes), **v1.3.2** (the first defects surfaced by real
local apply runs), **v1.4.0** (honest apply counts, idempotent state-aware apply
across all eight plugins, honest unchecked reporting, remote privilege probing),
**v1.5.0** (the GUI/UX redesign, reversible rollback, and three security
fixes), and **v1.5.1** (`scan --exit-code` fails on an incomplete scan,
`scan --compliance` removed, and the openSUSE vendor-configuration fix).

v1.11.0 added the ninth plugin, `updates-latency`, which reports how far
behind on security updates a host is and changes nothing, and made Gentoo the
seventh tested distribution.

**v1.11.1 is the current release.** No count is given here on purpose: it
changes with every commit, and the two figures that used to stand in this
sentence were both stale within days. Read whatever has accumulated since
the tag with `git rev-list --count v1.11.1..main`.
`CHANGELOG.md` `[Unreleased]` describes unreleased work.

---

## Future Enhancements

Features planned for post-v1.0.0 releases.

### Configuration Management Integration

| Feature | Description | Priority | Status |
|---------|-------------|----------|--------|
| Ansible modules | Ansible playbook integration for hardening | Low | ⬜ Pending |
| Puppet modules | Puppet manifest integration for hardening | Low | ⬜ Pending |
| Salt states | SaltStack state integration | Low | ⬜ Pending |
| Chef recipes | Chef cookbook integration | Low | ⬜ Pending |

### Compliance Assessment Coverage

All 10 frameworks now emit genuine Pass/Fail results via plugin-declared per-control
coverage (`coverage()` per plugin, aggregated by `hardener_plugins::compliance_coverage()`
and injected into `ReportGenerator`). CIS and ISO 27001:2022 keep curated catalogues
(full standard; unassessed controls → `ManualReview`). Non-CIS catalogues are derived
from coverage so each report uses a single id scheme with no placeholder noise.
`report --framework cis` shows 6 `ManualReview` (down from 17); all other frameworks
report zero `ManualReview` for covered controls.

| Task | Description | Priority | Status |
|------|-------------|----------|--------|
| Honest manual-review status | Stop reporting unassessed controls as `Pass` | High | ✅ Complete |
| Per-control multi-framework mappings | Plugins emit STIG/NIST/PCI-DSS/HIPAA/GDPR/ISO 27001 control IDs alongside CIS | High | ✅ Complete |
| Catalogue id reconciliation | Unify catalogue vs SSG-scheme ids for clean reports | Low | ✅ Complete (`frameworks::curated_controls` returns a hand-curated catalogue for CIS and ISO 27001 only; every other framework's catalogue is derived from live plugin coverage, so catalogue and findings share one identifier scheme) |
| Option B: `Pass` for checked-passing controls | Per-control coverage set; every non-CIS framework reports zero `ManualReview` | Low | ✅ Complete |
| CIS curated-catalogue coverage | 11 CIS controls now genuinely assessed; `report --framework cis` shows 6 `ManualReview` (from 17), the remainder genuinely out of scope | Medium | ✅ Complete |

### Additional Compliance Frameworks

| Framework | Description | Priority | Status |
|-----------|-------------|----------|--------|
| ISO/IEC 27001:2022 | 93 Annex A controls across 4 themes; catalogue implemented and findings mapped to the Technological theme | Medium | ✅ Complete |
| SOC 2 | Service organisation controls (AICPA Trust Services Criteria) | Low | ✅ Complete |
| FedRAMP | Federal Risk and Authorization Management Program | Low | ✅ Complete |
| NIST SP 800-171 | Rev 3 CUI requirements, crosswalked from the plugins' 800-53 controls | Low | ✅ Complete |

### Advanced Features

| Feature | Description | Priority | Status |
|---------|-------------|----------|--------|
| SSH crypto-algorithm hardening | Harden `KexAlgorithms`/`Ciphers`/`MACs`, incl. post-quantum kex (`mlkem768x25519-sha256`, default in OpenSSH 10). Must detect supported algorithms (`ssh -Q kex`) and run `sshd -t` before restart to avoid lockout | High | ✅ Done |
| RHEL 10 compliance profiles | Report-time ID translation to DISA RHEL 10 STIG V1R1 and CIS RHEL 10 v1.0.1, auto-detected on RHEL-family 10 (`hardener-compliance/src/profiles.rs`) | Medium | ✅ Complete |
| Multi-host SSH management | Manage/monitor multiple hosts from one UI: host profiles, parallel scanning, trend history, regression alerts | Medium | ✅ Complete: CLI `batch scan/report/apply/rollback` + `history trends/regressions` + scheduler regression alerts; GUI Fleet scan/compliance/apply/rollback + ad-hoc SSH targets + live per-host progress + per-host history. Compliance-count drill-down added, issue #50, closed 2026-08-04 and shipped in v1.6.0 |
| nftables ruleset persistence | The nftables backend probes which file `nftables.service` actually loads on this host, rather than assuming one, and persists its ruleset through that path: `/etc/nftables.conf` on Arch and Debian, `/etc/sysconfig/nftables.conf` on Fedora and RHEL, `/etc/nftables/rules/main.nft` on openSUSE | High | ✅ Complete, issue #52 closed |
| Security audit (external) | Third-party security review; scope in [security/external-audit-scope.md](security/external-audit-scope.md) | Medium | ⬜ Open, issue #19 |
| Performance optimisation | Scan speed improvements; `scan --timings` shipped | Medium | ✅ Done, issue #20 closed 2026-07-17 |
| Internationalisation | Multi-language support | Low | ⬜ Pending |
| SELinux policy management | Full policy editing, not just detection | Low | ⬜ Pending |
| AppArmor profile editor | Create and manage AppArmor profiles | Low | ⬜ Pending |
| High Contrast theme | WCAG AAA accessibility theme | Low | ✅ Complete |

---

## Technical Debt & Improvements

| Item | Description | Priority | Status |
|------|-------------|----------|--------|
| Increase test coverage | Target 90%+ coverage | Low | Partial. The 90 per cent target is not met: `docs/reference/coverage-baseline.md` lists every file under 60 per cent and records `src-tauri/src/commands.rs`, since split into the `src-tauri/src/commands/` tree, at 26.60 per cent. **No suite size is quoted here on purpose.** It moves with every commit, and the figure that stood in this sentence read 1991 from 2026-08-12, correct that day and two days later superseded by the 2054 the ledger measured. [evidence-ledger.md](reference/evidence-ledger.md) carries the current baseline and is the only place a count belongs |

The finished items, with the deduplication, field naming and test restructure
write-ups, are in
[plans/archive/2026-12-20-roadmap-milestone-detail.md](plans/archive/2026-12-20-roadmap-milestone-detail.md).

---

## Architecture Notes

### CLI/GUI Code Sharing

The CLI and the desktop app share `hardener-compliance` for reports. The
diagram is in [architecture/architecture.md](architecture/architecture.md#high-level-architecture).

### Supported Compliance Frameworks

The "Controls" column is the size of each framework's control **catalogue**.
For CIS and ISO 27001 that is the curated file's own size. For the other eight
it is the coverage-derived catalogue, so the number is the count of distinct
control ids `hardener_plugins::compliance_coverage()` supplies for that
framework and moves whenever a plugin gains or loses a mapping. **Five of these
rows carried the sizes of catalogue files that no longer exist** until
2026-08-18: `stig.rs`, `nist.rs`, `pci.rs`, `hipaa.rs` and `gdpr.rs` were
deleted when coverage-derived catalogues landed, and the figures written here on
2026-06-20 outlived them. Re-read them from the tool rather than from a file:
`hardener report --framework <id> --format json | jq '.[0].report_controls | length'`.
The CIS row stays the curated file's 41 by the definition above; that same
command renders **44** for CIS, because the generator folds plugin coverage into
the curated catalogue, and the two numbers answer different questions.
"Assessed" indicates whether plugin findings are mapped to the framework so
controls genuinely pass/fail. All 10 frameworks are finding-mapped and use
plugin-declared per-control coverage (Option B): an assessed control reports
`Pass` or `Fail`; an unassessed one reports `ManualReview`.

| Framework | Controls | Assessed | Description |
|-----------|----------|----------|-------------|
| CIS | 41 | ✅ Yes | Center for Internet Security Benchmarks |
| STIG | 22 | ✅ Yes | DISA Security Technical Implementation Guides |
| NIST 800-53 | 19 | ✅ Yes | US Federal security controls (Rev 5) |
| PCI-DSS | 8 | ✅ Yes | Payment Card Industry standards (v4.0) |
| HIPAA | 8 | ✅ Yes | Healthcare security requirements |
| GDPR | 6 | ✅ Yes | EU data protection (Article 32) |
| ISO/IEC 27001:2022 | 93 | ✅ Yes | Information security management (Annex A, 4 themes) |
| SOC 2 | 5 | ✅ Yes | AICPA Trust Services Criteria (2017, CC-series; coverage-derived) |
| NIST SP 800-171 | 14 | ✅ Yes | Revision 3 CUI requirements, crosswalked from 800-53 (coverage-derived) |
| FedRAMP | 19 | ✅ Yes | Moderate (Rev 5) baseline members among the 800-53 controls (coverage-derived) |

---

## Contributing

Track open work as a GitHub issue; this file names the issue rather than
restating the plan. The workflow and the checks to run before you push are in
[CONTRIBUTING.md](../CONTRIBUTING.md).

---

**Last Updated**: 2026-12-20
