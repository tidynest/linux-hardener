# Releasing Linux Hardener

This document describes the versioning strategy and release process for Linux Hardener.

---

## Versioning Strategy

This project follows [Semantic Versioning 2.0.0](https://semver.org/):

```
MAJOR.MINOR.PATCH
```

- **MAJOR**: Breaking changes to CLI, config format, or plugin API
- **MINOR**: New features, plugins, or backwards-compatible enhancements
- **PATCH**: Bug fixes, security patches, documentation updates

### Pre-release Versions

For pre-release versions, use suffixes:

- `1.0.0-alpha.1` - Alpha releases (incomplete features)
- `1.0.0-beta.1` - Beta releases (feature complete, testing)
- `1.0.0-rc.1` - Release candidates (final testing)

Nothing in the release tooling supports them yet. `release.sh` takes only
`patch`, `minor` or `major` and splits the version on dots, and the
`release.yml` tag filter, `v[0-9]+.[0-9]+.[0-9]+`, does not match a suffixed
tag. No tag so far has carried one.

---

## Commit Message Convention

We use [Conventional Commits](https://www.conventionalcommits.org/) for automated changelog generation:

```
<type>(<scope>): <description>

[optional body]

[optional footer(s)]
```

### Types

| Type | Description | CHANGELOG Section |
|------|-------------|-------------------|
| `feat` | New feature | Added |
| `fix` | Bug fix | Fixed |
| `docs` | Documentation | Documentation |
| `style` | Formatting (no code change) | Styling |
| `refactor` | Code restructuring | Changed |
| `perf` | Performance improvement | Performance |
| `test` | Adding tests | Testing |
| `build` | Build system changes | Build |
| `ci` | CI/CD changes | CI/CD |
| `chore` | Maintenance tasks | Miscellaneous |
| `security` | Security improvements | Security |

### Scopes

| Scope | Description |
|-------|-------------|
| `cli` | Command-line interface |
| `core` | Core plugin framework |
| `plugins` | Plugin implementations |
| `config` | Configuration system |
| `state` | Checkpoint/rollback system |
| `compliance` | Compliance reporting |
| `scheduler` | Scheduled scanning and daemon |
| `ui` | Desktop GUI |
| `deps` | Dependencies |

### Examples

```bash
# Feature
feat(cli): add --timings flag for scan command

# Bug fix
fix(plugins): correct SSH directive parsing for comments

# Breaking change
feat(config)!: change config file format from JSON to TOML

BREAKING CHANGE: Config files must be migrated to TOML format.
```

---

## Release Process

### Quick Release (Recommended)

Use the release script:

```bash
# Dry run first
./scripts/release/release.sh patch --dry-run

# Actual release, as the checklist runs it: tag locally, publish separately
./scripts/release/release.sh patch --no-push   # 0.1.0 -> 0.1.1
./scripts/release/release.sh minor --no-push   # 0.1.1 -> 0.2.0
./scripts/release/release.sh major --no-push   # 0.2.0 -> 1.0.0
```

**Use `--no-push`.** Without it the script performs step 8 below,
publishing the branch and the tag in the same run that creates them, and the
release-readiness gates are then reading a tag the world already has. The flag
stops after the tag and prints the push commands, so a failed gate costs
`git tag -d` and a `git reset --hard HEAD~1` rather than a retraction. The
reasoning is under [Release Checklist](#release-checklist).

The release script runs these steps, labelled as it prints them:

- **Pre-flight**: refuses to start unless the branch is `main` or `master` and
  the working tree is clean
- **Step 1**: runs `cargo test --workspace`
- **Step 1b**: runs `cargo nextest run --workspace` for the figure the README
  quotes, and exits if `cargo-nextest` is not installed
- **Step 2**: runs clippy; warnings do not stop the release
- **Step 2b**: auto-updates documentation (`update_all_docs.py --apply`):
  - Syncs "Last Updated" dates to git commit dates
  - Adds stub entries to docs/reference/file-map.md for new source files
  - Updates the CIS control count in architecture.md
  - Rewrites the Tauri command signatures in file-map.md
  - Syncs version references to Cargo.toml
- **Step 2c**: validates documentation (`validate_all.py --quick`)
- **Step 3**: updates the version in `Cargo.toml` (`workspace.package.version`)
- **Step 3b**: runs `update_all_docs.py --apply` a second time so the four
  version markers (architecture.md, data-flow.md and README.md's `**Version**`
  markers, plus SECURITY.md's supported-release sentence) follow the bump
  rather than the version it replaced, and asserts all four against
  `Cargo.toml` afterwards. Also rewrites `packaging/assets/hardener.1` (the
  `.TH` header) and `src-tauri/tauri.conf.json`
- **Step 3c**: rewrites the test count in `README.md`, in
  `docs/assets/badges/tests.svg` and in the `tests` `message` in
  `scripts/badges/generate.js`, taken from the `cargo nextest run --workspace`
  figure measured in step 1b, and the version in
  `docs/assets/badges/version.svg` and the `version` `message` beside it
- **Step 3d**: writes the new version into the spec's `Version:` field and
  NEXT.md's `**Current Version**` marker, and inserts a new top stanza in
  `packaging/debian/changelog` whose bullets are a TODO
- **Step 4**: updates `CHANGELOG.md`
- **Step 5**: refreshes `Cargo.lock` (`cargo update --workspace`)
- **Step 6**: creates the bump commit. It stops first if the release wrote a
  file it did not stage, and afterwards runs `validate_last_updated.py --fix`
  and folds any repaired stamps into the same commit with `--amend`
- **Step 7**: creates the tag
- **Step 8**: pushes the branch and the tag to GitHub and GitLab **unless
  `--no-push` was given**, in which case it prints the push commands instead

If documentation validation fails, you'll be prompted to continue or abort the release.

The test-count step asserts on the number of matches it made and aborts the
release when a pattern matches nothing. That is not defensive decoration: an
earlier version of it looked for a "Total Tests:" line that `README.md` had
stopped carrying, matched nothing, exited 0 and printed a success it had not
achieved, and the published count fell 86 tests behind across several releases.

> **Note:** The README status badges are vendored SVGs under
> `docs/assets/badges/`, generated by `scripts/badges/generate.js`, and
> **running the generator is always manual** (`cd scripts/badges && npm
> install && node generate.js`). The release script never runs it, because
> `scripts/badges/node_modules` is gitignored and a release must not need the
> network. Instead it rewrites both sides in place: step 3c writes the number in
> `docs/assets/badges/tests.svg` and the version in
> `docs/assets/badges/version.svg`, and the matching `message` literals in
> `generate.js`, so a later regeneration reproduces the badges rather than
> reverting them. That pairing is not optional: `validate_badges.py` compares the
> committed SVG against the generator, so moving one without the other fails the
> next validation run.
>
> The `aur` badge is the one left behind on purpose. It tracks the version
> actually published to the AUR, which is `packaging/PKGBUILD`, and that is
> bumped by hand. Until that bump, `validate_version_locations.py` fails on
> `PKGBUILD` and `.SRCINFO`, which is the AUR step still being owed;
> `validate_badges.py` fails only once `PKGBUILD` has moved and the badge pair
> has not. See `scripts/badges/README.md`.

### Version Verification Only

```bash
./scripts/release/release.sh --verify
```

Compares the workspace version in `Cargo.toml` against six files and no
others: `docs/architecture/architecture.md` (`**Version:**`),
`packaging/assets/hardener.1` (the `.TH` header),
`src-tauri/tauri.conf.json`, `packaging/linux-hardener.spec` (`Version:`),
`packaging/debian/changelog` (the top stanza) and `docs/NEXT.md` (the
`**Current Version**` marker). No changes are made. `PKGBUILD` and
`.SRCINFO` are **not** checked here and are not touched by the release
script at all: they track the published AUR package, not the workspace
version.

`./scripts/release/release.sh --help` prints the full option list.

### Manual Release

If you prefer manual control, edit every "Yes" row of [Version
Locations](#version-locations) by hand; the version sits in many more files
than `Cargo.toml`. Then run `./scripts/release/release.sh --verify` and
`python3 scripts/validate/validate_all.py`, commit, and tag with
`git tag -a vX.Y.Z -m "Release X.Y.Z"`. Push nothing yet: follow [At the
tag](#at-the-tag) from the gates onwards, as for a scripted release.

### Using cargo-release

`release.toml` is still in the tree, but `cargo release` is not a supported
route. It rewrites only `CHANGELOG.md` and the README's `**Version**` marker,
so most of what steps 3b to 3d write is left behind, and its `push = true`
publishes the tag before any gate has run, which `--no-push` exists to
prevent.

---

## CI/CD Pipelines

### GitHub Actions

| Workflow | Trigger | Purpose |
|----------|---------|---------|
| `ci.yml` | Push/PR to `main` or `master` | Check, tests, clippy, fmt, security audit, WASM check, desktop, root-gated tests, fuzz run, MSRV |
| `release.yml` | Tag `v[0-9]+.[0-9]+.[0-9]+` | Tests, build binaries, create release |
| `codeql.yml` | Push to `main` or `master`, PR to `main`, weekly | CodeQL analysis |
| `advisories.yml` | Weekly, and by hand | `cargo audit` on both lockfiles |

[testing.md](testing.md#ci-pipeline-commands) lists the commands each job runs.

> **Note:** GitHub Actions CI/CD is connected and functional. Workflows trigger on
> push/PR to the `main` branch for continuous integration. For releases, you can
> either push a version tag to trigger automated builds or use `./scripts/release/release.sh`.

GitLab has no CI of its own. It receives `main` and the release tag because
`origin` has two push URLs, GitHub and GitLab, so every `git push origin`
reaches both; the `gitlab` remote is the GitLab URL on its own, and
`release.sh` pushes to it as well. A merge done on github.com never reaches
GitLab. `cargo audit` runs in GitHub CI on every push and pull request to
`main` or `master`, and weekly in `advisories.yml`.

### Artifacts

Releases produce these artifacts:

| Artifact | Target | Description |
|----------|--------|-------------|
| `hardener-linux-x86_64.tar.gz` | x86_64-unknown-linux-gnu | Standard Linux binary |
| `hardener-linux-x86_64-musl.tar.gz` | x86_64-unknown-linux-musl | Static binary (portable) |
| `hardener-linux-aarch64.tar.gz` | aarch64-unknown-linux-gnu | ARM64 Linux binary |

Each archive holds the `hardener` binary with `LICENSE` and
`LICENSE-noto-sans.txt` beside it. The second is there because the binary
embeds Noto Sans for PDF reports, and the font's licence asks for its text to
travel with every copy.

### Branch Synchronisation

The `main` branch is kept in sync on both GitHub and GitLab:

```
origin (GitHub)     gitlab (GitLab)
└── main    <──────>  main
```

Under the `--no-push` the checklist requires, `release.sh` pushes nothing and
prints the push commands for both remotes, which are run by hand once the gates
pass. Without `--no-push` it pushes `main` and the tag to both.

---

## Changelog Generation

### Automatic Generation

Use `git-cliff` for automated changelog. Conventional Commits parsing is
configured in `cliff.toml`.

```bash
# Install
cargo install git-cliff

# Generate full changelog
git-cliff --output CHANGELOG.md

# Generate changelog since last tag
git-cliff --unreleased --output CHANGELOG.md

# Preview without writing
git-cliff --unreleased

# Generate as if the unreleased commits were tagged vX.Y.Z
git-cliff --tag vX.Y.Z --output CHANGELOG.md
```

### Manual Maintenance

The CHANGELOG follows [Keep a Changelog](https://keepachangelog.com/) format:

```markdown
## [Unreleased]

### Added
- New feature description

### Changed
- Changed behaviour description

### Fixed
- Bug fix description

### Security
- Security improvement description
```

---

## Version Locations

Version is defined in the workspace root and inherited by all crates:

| File | Field | Purpose | Updated by `release.sh` |
|------|-------|---------|-------------------------|
| `Cargo.toml` | `workspace.package.version` | Rust crate version | Yes, step 3 |
| `Cargo.lock` | workspace entries | Lockfile | Yes, step 5 |
| `CHANGELOG.md` | `## [X.Y.Z]` | Release documentation | Yes, step 4 |
| `docs/architecture/architecture.md` | `**Version:**` | Architecture doc header | Yes, step 3b |
| `docs/reference/data-flow.md` | `**Version:**` | Data-flow doc header | Yes, step 3b |
| `README.md` | `**Version**:` | README footer | Yes, step 3b |
| `SECURITY.md` | supported-release sentence | Security policy | Yes, step 3b |
| `packaging/assets/hardener.1` | `.TH` header | Man page version | Yes, step 3b |
| `src-tauri/tauri.conf.json` | `version` | Desktop app version | Yes, step 3b |
| `scripts/badges/generate.js` | `version` `message` | Badge declaration | Yes, step 3c |
| `docs/assets/badges/version.svg` | rendered label | README version badge | Yes, step 3c |
| `packaging/PKGBUILD` | `pkgver` (reset `pkgrel=1`) | Arch/AUR package version | No, manual |
| `packaging/.SRCINFO` | `pkgver` | AUR metadata, generated from `PKGBUILD` | No, manual, `makepkg --printsrcinfo` |
| `packaging/linux-hardener.spec` | `Version:` + `%changelog` | RPM package version | `Version:` yes, step 3d; `%changelog` manual |
| `packaging/debian/changelog` | top stanza `(X.Y.Z-1)` | Debian package version | header yes, step 3d; bullets manual |
| `scripts/badges/generate.js` | `aur` `message` | AUR badge declaration | No, manual, tracks `PKGBUILD` |
| `docs/assets/badges/aur.svg` | rendered label | README AUR badge | No, manual, tracks `PKGBUILD` |
| `SECURITY.md` | supported-versions table | Security policy | No, manual |
| `docs/NEXT.md` | `**Current Version**:` and the opening prose | Working notes | the number yes, step 3d; prose manual |
| `docs/ROADMAP.md` | current-release prose | Working notes | No, manual |

What remains manual is manual because it cannot be a version substitution:
the AUR badge pair tracks `PKGBUILD` rather than the tag, SECURITY.md's
supported-versions table is a table, and the prose in `docs/NEXT.md` and
`docs/ROADMAP.md` says things a number cannot. The pure version strings in
the spec, the debian stanza header and NEXT.md's marker are written by
step 3d and read back by `--verify`, so they can no longer drift between
two hand-edits; the `%changelog` stanza, the debian bullets and the prose
still wait on the checklist below.

The first four doc rows arrive through `update_all_docs.py`, which owns them
(architecture.md, data-flow.md and README.md's `**Version**` markers, plus
SECURITY.md's supported-release sentence, matched separately since it names the
release in prose rather than as a marker), and step 3b runs it **after** the
bump for that reason. It also runs at step 2b, before the bump, where it syncs
them to the version being replaced; that used to be the only run, so
`architecture.md` stayed correct through its own sed while `README.md` and
`data-flow.md` shipped a version behind. Step 3b now asserts all four against
the workspace version afterwards, and imports the target list from the updater
rather than restating it, so a target added there is covered here. Only
SECURITY.md's supported-versions table stays manual: growing it to name a new
series and retire an old one is a judgement call the sentence sync cannot make.

All crates use `version.workspace = true` to inherit the workspace version.
`Cargo.lock` workspace entries are refreshed with `cargo update --workspace` after the bump.

**AUR** (separate repo `ssh://aur@aur.archlinux.org/linux-hardener.git`): after the
`vX.Y.Z` tag is pushed, bump `pkgver`, run `updpkgsums` to fill `sha256sums` from the tag
tarball, regenerate `.SRCINFO` (`makepkg --printsrcinfo > .SRCINFO`), then commit and push.

---

## Hotfix Process

For urgent fixes to released versions. `release.sh` refuses to run on any
branch other than `main` or `master`, so a hotfix lands on `main` and ships
with whatever else `main` already holds. A branch cut from an old tag cannot be
released with the script.

```bash
# 1. Land the fix on main
git checkout main
vim crates/...
git commit -m "fix(cli): critical bug description"

# 2. Bump patch version and tag, publishing nothing
./scripts/release/release.sh patch --no-push

# 3. Read the gates at the tag, then publish the branch and the tag
git push origin main && git push origin vX.Y.Z
git push gitlab main && git push gitlab vX.Y.Z
```

`--no-push` is not optional here either. A hotfix is the case where the
temptation to skip the gap between tagging and publishing is strongest and the
cost of a retraction is highest, and the reasoning under
[Release Checklist](#release-checklist) applies unchanged: the gates read the
tagged commit, so the tag has to exist before they run and stay unpublished
until they pass. This step read `release.sh patch` until 2026-08-18, which
tagged and pushed in one run and contradicted the instruction at the top of this
document.

---

## Release Checklist

Three phases, in order. The first is the one that used to be the whole list,
and a release that stops there ships correct crates with stale packaging.

Every item after the tag exists because nothing automates it: the AUR
publish is a submission, the changelog stanzas and the prose markers need a
human's sentences, and `PKGBUILD` moves only when the package does. (The
pure version strings - the spec's `Version:`, the debian stanza header,
NEXT.md's marker - are written by step 3d since 2026-08-29 and read back by
`--verify`; the rows are the manual half of [Version
Locations](#version-locations), which is the table to consult rather than
this list when you want to know what holds a version string.)

### Before the tag

- [ ] All tests pass (`cargo test --workspace`)
- [ ] No clippy warnings (`cargo clippy --workspace`)
- [ ] Code is formatted (`cargo fmt --check`)
- [ ] Validators pass (`python3 scripts/validate/validate_all.py`)
- [ ] CHANGELOG.md is updated, and the `[Unreleased]` section is the size of
      the release rather than the size of the last one. Measure it:
      `git rev-list --count --no-merges <last tag>..main`
- [ ] Documentation is current
- [ ] Security audit passes on both lockfiles (`cargo audit` and
      `cargo audit --file fuzz/Cargo.lock`, from the repository root)
- [ ] Dependency policy passes (`cargo deny check`: licenses, advisories, bans)
- [ ] Working directory is clean
- [ ] On `main` branch

### At the tag

**The tag is created before it is published, and the gap between the two is
where the gates run.** This phase used to list the script first and the gates
second, which could not be carried out: the script tags and pushes in one run,
so by the time the tagged commit existed it was already on both remotes, and a
failing gate meant retracting a published tag rather than deleting a local one.
`--no-push` is what separates the two, and `git` already separates `tag` from
`push` for this reason.

- [ ] `./scripts/release/release.sh <major|minor|patch> --dry-run` first
- [ ] `./scripts/release/release.sh <major|minor|patch> --no-push`, which writes
      every "Yes" row of [Version Locations](#version-locations), commits the
      bump and creates the tag, **publishing nothing**
- [ ] Rebuild from the tagged commit and read the version back, because the
      gates below run against a binary and an artefact rather than a tree:
      `cargo build --release --target x86_64-unknown-linux-musl -p hardener-cli`
      and, for the GUI suite, `cd crates/hardener-ui && trunk build --release`
- [ ] **The release-readiness gates G1 through G8 all pass at the tagged
      commit**, not only before the release branch was cut. G9 is this
      procedure, and it is the last gate for the reason that the other eight
      are about the tree it ships: issues closed or deferred with a reason
      (G1), differential coverage or a stated ceiling (G2), the
      seven-distribution matrix green and dated against a binary whose version
      was read back (G3), mutation testing on the integrity-critical crates
      (G4), dead code resolved (G5), the GUI exercised and eyeballed (G6),
      every document current (G7), and the claim ledger and ceiling document
      accurate (G8).
      claims about the release rather than about a commit that preceded it.
- [ ] Publish, and only now, the branch and the tag to both remotes. The script
      prints these:

      git push origin main && git push origin vX.Y.Z
      git push gitlab main && git push gitlab vX.Y.Z

- [ ] **If any gate fails, unwind instead of pushing:** `git tag -d vX.Y.Z` then
      `git reset --hard HEAD~1`. That is the whole reason the tag was withheld,
      and it is only cheap while nothing has fetched it

### After the tag, all by hand

- [ ] `packaging/PKGBUILD`: bump `pkgver`, reset `pkgrel=1`, then regenerate
      `packaging/.SRCINFO` from it (`makepkg --printsrcinfo > .SRCINFO` in
      `packaging/`), or `validate_srcinfo.py` fails
- [ ] `packaging/linux-hardener.spec`: a new `%changelog` stanza (`Version:` was
      already bumped by step 3d at the tag)
- [ ] `packaging/debian/changelog`: fill the bullets of the top stanza step 3d
      inserted with a TODO header
- [ ] `CHANGELOG.md`: add the `[X.Y.Z]` compare link at the foot and move
      `[Unreleased]` to compare from `vX.Y.Z`. The CHANGELOG Headings
      validator fails from the moment the tag exists until both are right
- [ ] Publish to the AUR, following the note under [Version
      Locations](#version-locations)
- [ ] AUR badge pair once that package is live, not before: the `aur` `message`
      in `scripts/badges/generate.js` and `docs/assets/badges/aur.svg`. They
      track `PKGBUILD` rather than the tag, so a badge updated at the tag
      advertises a package nobody can install yet
- [ ] `SECURITY.md`: the supported-versions table gains the new series with the
      previous one moved down. (The current-release sentence is not a manual
      step here: step 3b already wrote it, same mechanism as the README.md and
      architecture.md rows.)
- [ ] `docs/ROADMAP.md` and `docs/NEXT.md`: the prose naming the current
      release. Name the tag and no commit count; a count is stale the day it is
      written, which is why `git rev-list --count v<X.Y.Z>..main` is given
      instead of a number
- [ ] **Install the first packaged build on a real host and run it** before
      announcing anything. A package that builds is not a package that installs

---

## Tooling Setup

### Required Tools

```bash
# Rust toolchain
rustup update stable

# Release tools
cargo install git-cliff
cargo install cargo-audit
cargo install cargo-nextest
cargo install cargo-deny
cargo install trunk
rustup target add x86_64-unknown-linux-musl
```

### Recommended Git Hooks

**The project ships no git hook.** `.git/hooks/` is not tracked and git never
clones hooks, so a fresh clone runs no naming validation on commit and nothing
in this repository installs one. Any hook is hand-installed and personal; see
[scripts/README.md](../../scripts/README.md) for the one-liner that runs
`validate_naming.py`. This sentence read "The project includes a pre-commit
hook" until 2026-08-18, which told a new contributor that naming was enforced
for them when it was not.

Additional hooks can be added the same way:

```bash
# .git/hooks/pre-push (example)
#!/bin/bash
cargo test --workspace
```

---

## Support

For release issues:

1. Check CI pipeline logs
2. Verify all prerequisites are met
3. Consult this document
4. Open an issue if needed

**Last Updated**: 2026-12-20
