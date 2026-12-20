# Desktop identifiers

**Last Updated**: 2026-12-20

A maintainer note, moved here from the
[desktop environment compatibility guide](../guide/desktop-environment-compatibility.md).

## Identifier Namespaces (verified 2026-07-17, do not re-chase)

Two deliberately different identifier namespaces exist:

- **Polkit action ids:** `com.tidynest.linux-hardener.apply` /
  `com.tidynest.linux-hardener.rollback`, declared in
  `packaging/assets/com.tidynest.linux-hardener.policy`, installed by every package to
  `/usr/share/polkit-1/actions/com.tidynest.linux-hardener.policy`
  (the `package()` step of `packaging/PKGBUILD`; the rpm spec and debian rules
  mirror it).
  `scripts/test/polkit/detect-polkit-agent.sh` checks exactly this id and path, and they
  agree with what ships.
- **Tauri bundle identifier:** `com.ericjingryd.linux-hardener` in
  `src-tauri/tauri.conf.json`. This names the desktop application bundle,
  not the polkit action; the two are unrelated namespaces and their
  difference is intentional, not drift.
