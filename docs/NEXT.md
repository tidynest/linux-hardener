# Next Development Session: Linux Hardener

---

## Current State (as of 2026-12-20)

**Read this first: the last release is v1.11.1, 2026-12-20, a patch so that
`scan --exit-code` no longer exits 1 because the config disables a plugin.
v1.11.0, the same day, added the updates plugin, the password-hashing and
NIST SP 800-63B-4 checks, `hardener audit verify` and Gentoo as the seventh
tested distribution.** The month of work that had piled up behind v1.5.1 shipped in v1.6.0 and v1.7.0 on
2026-08-29, v1.8.0 to v1.8.2 followed on 30 and 31 August, v1.9.0 on
2026-09-04 carried the desktop's console redesign, v1.9.1 on 2026-10-30
was a patch for one install bug and one security advisory pair, and v1.10.0
on 2026-12-04 carried the SQLite fix, the move off chrono and a Rust 1.94
floor for source builds. No count of unreleased commits is given here on
purpose: it
changes with every commit, and the figure that used to stand in this sentence
was stale within days. Read whatever has accumulated since the tag live, with
`git rev-list --count --no-merges v1.11.1..main`. `CHANGELOG.md` is the
authoritative record of what shipped; this section only orients. The bulk of
the work behind v1.5.1 was defect repair proved on the five test containers of
the time: firewall boot persistence (a ufw enable that never asked
systemd to want the unit at boot, and a Debian activity probe that read a
oneshot unit as a live firewall), configuration layered across `/etc` and
`/usr/etc`, SSH crypto directives read and written where sshd actually reads
them, kernel parameters that could not be read no longer counted as passes, and
the cross-distro suite gaining rollback-lifecycle sections plus a refusal to
accept a run that is not the size it declares.

**Open work is tracked as GitHub issues, not in this file.** Nineteen issues,
[#36 to #54](https://github.com/tidynest/linux-hardener/issues), were filed on
2026-08-01 covering everything known and unfixed; #18 and #19 predate them.
All of that batch is closed, and the open list is not restated here, because it
moves and this file does not: read it live with `gh issue list`. Where a
heading below still describes an open item, it names its issue, and an issue
that is still open is not evidence the work is undone. Grep for the thing it
says is missing first.

**The specs and plans this file cites under `docs/superpowers/` are a local
working area, not part of the repository.** Those paths are named so the
maintainer can find them on their own disk; they resolve nowhere in a clone.

One representative piece of that work, shipped in v1.6.0, because several
documents link to it: the permissions plugin's vendor layer (`f008a10`). When
a critical path is absent from `/etc`, the scan now assesses the distribution's
copy under `/usr/etc` and reports a finding naming that file when its mode
violates the directive. Measured on openSUSE, `/etc/sudoers` does not exist and
`/usr/etc/sudoers` is mode 0444 against a required 0440, so a Critical control had
been passing on evidence nobody collected. The vendor file is never written,
because it is package-owned and a package update would revert the change, so
`apply` does nothing for such a path and `apply --dry-run` previews nothing about
it; the finding instead carries the `install` command that copies the file into
`/etc`, and the operator runs it. Documented for operators in
[guide/troubleshooting.md](guide/troubleshooting.md#scan-reports-a-permissions-finding-under-usretc-and-apply-changes-nothing).

The differential suite (`scripts/test/differential-suite.sh`, introduced in
v1.5.0) grew alongside it and keeps growing. It now pins how
many checks each block records, so an emptied table cannot shrink a run into a
pass. Do not quote a check total from this file: `expected_check_total` in that
script is the live count, and the comment above it traces how each block arrived
at its size. Issue #47 tracked extending the oracle to the remaining six
plugins; all eight are now in the compared set, two of them with a ceiling
stated in the oracle. The one fixture that was left, a container reaching the
pure-nftables path, now exists as `create-container.sh arch-nftables`: the same
Arch bootstrap with ufw left out, so nftables is the only backend the plugin
can select. `firewall_backend_kind` and `firewall_default_is_drop` gained their
nftables arms alongside it, in that order, because an oracle taught to
recognise a state no fixture produces is a check nothing exercises. **Both arms
have since run on Gentoo**, whose image has no firewall front end and so takes
the nftables backend: all three firewall rows passed there on 2026-12-20 (PR
#230). No run against the `arch-nftables` fixture itself is recorded.

The history to v1.5.0, the finished items that used to sit under "What's
next" and the earlier sessions are in
[plans/archive/2026-12-20-next-history.md](plans/archive/2026-12-20-next-history.md).

---

## What's next (priority order)

> Refreshed 2026-12-20. Items are open unless marked Done. Anything still open
> here has a GitHub issue, named inline, except the patch latency follow-ups,
> which have none yet; the
> [issue tracker](https://github.com/tidynest/linux-hardener/issues) is
> the authoritative list and this section is the narrative around it.

### Open: patch latency plugin follow-ups (added 2026-12-19)

The ninth plugin, `updates-latency`, reports pending security updates, stale
package lists and whether automatic updates are on. It shipped in v1.11.0 and
has no issue yet. Four things are left:

- Add it to the `PLUGINS` table in `scripts/test/full-test-suite.sh` and amend
  the pinned totals from a real cross-distribution run.
- Give it a differential row and run the CLI walk with it. The 2026-12-20
  readiness run reached it on all seven distributions only through the full
  scan and `apply --all`, so its findings were carried and never asserted.
- Read `systemctl is-enabled` for the dnf-automatic timers on a booted Fedora
  and Rocky host.
- Decide whether the findings map to a compliance control, and compare the
  seven day limit with the guides.

What was not measured is listed in
[reference/what-is-not-proven.md](reference/what-is-not-proven.md).

The third-party security audit is open as issue #19, scoped in
[security/external-audit-scope.md](security/external-audit-scope.md).

---

## Project Summary

**Linux Hardener** is a comprehensive Linux security automation tool written in Rust:

- **11 Crates** (10 core + 1 Tauri app)
- **9 Security Plugins**: Kernel, SSH, Firewall, PAM, Services, Audit, Permissions, MAC, Patch Latency
- **2763 Passing Tests** (plus 46 skipped: root-, SSH- or backend-gated), measured
  2026-12-20 with `cargo nextest run --workspace` at v1.11.1; re-measure before
  quoting it, this number moves most weeks
- **Multi-Distribution Support**: Debian, Red Hat, Arch, SUSE and Gentoo
  families, seven distributions tested
- **Current Version**: 1.11.1 (code, tag and packaging; the AUR package
  followed on 2026-12-20). **No count here**,
  per this file's own opening rule: the pair read "189 commits, 178 excluding
  merges" from 2026-08-02 and measured 819 and 778 on 2026-08-18. Read whatever
  has accumulated since the tag with
  `git rev-list --count --no-merges v1.11.1..main`
- **WASM Support**: GUI frontend compiles to `wasm32-unknown-unknown`

For version history and detailed feature tracking, see [ROADMAP.md](ROADMAP.md).
For coding standards, workflow, and conventions, see [CONTRIBUTING.md](../CONTRIBUTING.md).

---

## Codebase Architecture

The crate layout is in
[architecture/architecture.md](architecture/architecture.md#crate-overview), and
[reference/file-map.md](reference/file-map.md) maps each source file.

---

*This document is prepared for continuity between development sessions.*

**Last Updated**: 2026-12-20
