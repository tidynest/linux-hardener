# Building Commands

Commands for compiling the CLI, desktop GUI, and WASM frontend.

The workspace is on Rust **edition 2024** (`Cargo.toml`, `workspace.package`) and
needs a toolchain of **1.94 or newer**, declared as `rust-version = "1.94"`
beside the edition and inherited by every member, so cargo refuses an older
toolchain with a message naming the version rather than letting it fail later as
a compiler error. The README's rust badge says the same
(`scripts/badges/generate.js`) and `validate_badges.py` holds it to the declared
value.

**1.94 comes from `sqlx`, not from the language.** The workspace moved to the
`sqlx` 0.9 line for #188, because only that line can take the `libsqlite3-sys`
release that fixes RUSTSEC-2026-0459, and every 0.9 release declares
`rust-version = "1.94.0"`. The sqlx FAQ fixes that figure for the whole 0.9
cycle, so it will not drop in a patch release. On 1.93 cargo stops before
compiling anything, naming the workspace crates and `sqlx` with the version
each needs. The code itself still needs only 1.88, for the reason below, so
the floor can come down again only if `sqlx` does.

**The figure is measured rather than inferred**, which it was not before
2026-08-05. It used to read 1.85, on the reasoning that edition 2024 stabilised
there, and this page said in as many words that nothing built the tree on 1.85
and that "code that quietly starts requiring a newer release would compile here,
compile in CI, and fail only for someone on 1.85". That is what had happened. The
workspace uses let-chains (`if cond && let Some(x) = opt`) throughout: 31
occurrences of `&& let` when this was measured on 2026-08-05
and 42 on 2026-08-18, so re-read it with
`git grep -h '&& let ' -- 'crates/**/*.rs' 'src-tauri/**/*.rs' | wc -l` rather
than quoting either figure; most of those lines are `rustfmt`'s wrapped
continuation of a chain rather than a chain apiece. Let-chains stabilised in
**1.88**: 1.87 rejects them with
`error[E0658]: 'let' expressions in this position are unstable`, and 1.88 accepts
them. `cargo +1.88 check --workspace --all-targets` then exits 0 over the whole
tree, desktop and WASM crates included, so 1.88 was the floor exactly and not
just a lower bound until `sqlx` 0.9 raised it.

The `msrv` job in `.github/workflows/ci.yml` builds on the declared version on
every push and pull request, which is what stops the declaration drifting away
from the tree again. It reads the version out of `Cargo.toml` rather than
repeating it, so there is one number to change. There is still no
`rust-toolchain.toml` at the root pinning a version for local work (the one in
`fuzz/` pins nightly for cargo-fuzz alone), and the other CI jobs
install `dtolnay/rust-toolchain@stable`, so the tree is expected to build on
current stable as well as on the floor.

Raising the floor deliberately touches more than the declaration. Change
`rust-version` in `Cargo.toml` and `message` for the `rust` badge in
`scripts/badges/generate.js`, then `cd scripts/badges && node generate.js` to
re-render the SVG. Then the prose that repeats the number: the README's badge
`alt` text and its "From source" line, the prerequisites in `CONTRIBUTING.md`,
the opening of this page, the build dependencies in
`docs/guide/installation.md`, and the badge example in
`docs/contributing/documentation.md`. Run
`python3 scripts/validate/validate_badges.py` afterwards: it cross-checks the
badge against `Cargo.toml` and fails if they disagree, but nothing checks the
prose, so a `git grep` for the old number is the way to find what still names it.

Binary paths below assume the default cargo target directory (`./target`). With
`CARGO_TARGET_DIR` or a `[build] target-dir` in `~/.cargo/config.toml`, output
lands under the configured directory instead; the repository's test scripts
resolve this automatically (see `docs/contributing/testing.md`).

**On a fresh clone, build the frontend first.** `cargo build`, `cargo check`,
`cargo clippy` and `cargo test` run from the root or with `--workspace` all
compile the desktop crate, and `tauri::generate_context!()` in
`src-tauri/src/main.rs` embeds `crates/hardener-ui/dist/` as it does. Trunk
generates that directory and `.gitignore` excludes it, so until the
[production WASM build](#production-wasm-build) has run, each of those commands
stops with `frontendDist ... this path doesn't exist`. `cargo tauri build` runs
that step itself and plain `cargo` does not. Rerun it after frontend changes too,
since the desktop binary embeds whatever `dist/` holds when it compiles. Commands
scoped with `-p` to any other crate are unaffected.

---

## CLI Binary

### Debug build (fast compilation, no optimisations)

```bash
cargo build -p hardener-cli
```

Binary: `target/debug/hardener`

### Release build (LTO, stripped, optimised)

```bash
cargo build --release -p hardener-cli
```

Binary: `target/release/hardener`

Build takes longer (minutes) but produces a smaller, faster binary. Uses the release profile defined in workspace `Cargo.toml` (LTO, codegen-units=1, opt-level=3, stripped).

### Full workspace build

```bash
cargo build                    # Debug, all crates
cargo build --release          # Release, all crates
```

Builds every crate in the workspace including CLI, core, plugins, state, and the Tauri backend. The Tauri backend needs `crates/hardener-ui/dist/` to exist, so on a fresh clone run the [production WASM build](#production-wasm-build) first.

### Cross-compilation targets

```bash
# Static musl binary (used for container testing)
cargo build --release --target x86_64-unknown-linux-musl -p hardener-cli

# Standard GNU binary
cargo build --release --target x86_64-unknown-linux-gnu -p hardener-cli

# ARM64 binary
cargo build --release --target aarch64-unknown-linux-gnu -p hardener-cli
```

Binary locations follow the pattern `target/<target-triple>/release/hardener`.

These require the corresponding rustup targets to be installed (see "Rustup Targets" below).

---

## Desktop GUI (Tauri)

### Development mode (hot-reload)

```bash
./scripts/dev/tauri-dev.sh
```

Preferred method. The script auto-detects your session type (Wayland/X11), applies NVIDIA and Hyprland workarounds, checks that required system packages are installed, and then launches `cargo tauri dev`. It also exports `HARDENER_UI_DIR` (the absolute path to `crates/hardener-ui`) so Tauri's `beforeDevCommand` and `beforeBuildCommand` hooks locate the frontend regardless of the working directory they run from.

Internally, Tauri runs `trunk serve` (WASM frontend on port 1420) and compiles the Rust backend. Changes to either trigger a rebuild.

To pass extra arguments through to `cargo tauri dev`:

```bash
./scripts/dev/tauri-dev.sh -- --release
```

The direct command without the wrapper script:

```bash
cargo tauri dev
```

This skips the environment detection and NVIDIA workarounds. Use the script if you are on Wayland, Hyprland, or NVIDIA hardware.

### Production build

```bash
cargo tauri build
```

Produces distributable packages: `.AppImage`, `.deb`, and `.rpm` (configured in `src-tauri/tauri.conf.json`).

The desktop binary embeds the fonts of the PDF report and of the five designs.
Hardener Schola is under the LPPL 1.3c and the others are under the SIL OFL 1.1,
so `bundle.license` reads `Apache-2.0 AND OFL-1.1 AND LPPL-1.3c` and each bundle
carries the licence texts. The `.deb` gets `packaging/debian/copyright`
as its copyright file. The `.rpm` and the AppImage get `LICENSE` and the six
font licences under `/usr/share/licenses/linux-hardener/`.

### Environment info

```bash
cargo tauri info
```

Prints Tauri version, system dependencies, and environment details for debugging build issues.

---

## WASM Frontend (Trunk)

The Leptos frontend in `crates/hardener-ui/` is compiled to WASM via Trunk. `cargo tauri dev` and `cargo tauri build` run these automatically, but a plain `cargo` build of the workspace does not, which is why a fresh clone needs the production build below before anything else.

### Dev server

```bash
cd crates/hardener-ui && trunk serve
```

Starts a development server on `http://127.0.0.1:1420` with file watching and automatic WASM rebuilds. This is what `cargo tauri dev` runs as its `beforeDevCommand`; the actual hook is `cd "${HARDENER_UI_DIR:-crates/hardener-ui}" && trunk serve`, so it honours the `HARDENER_UI_DIR` override set by `tauri-dev.sh` and falls back to `crates/hardener-ui` otherwise.

### Production WASM build

```bash
cd crates/hardener-ui && trunk build --release
```

Compiles optimised WASM into `crates/hardener-ui/dist/`. This is what `cargo tauri build` runs as its `beforeBuildCommand` (the hook is `cd "${HARDENER_UI_DIR:-crates/hardener-ui}" && trunk build --release`).

### Debug WASM build

```bash
cd crates/hardener-ui && trunk build
```

Same as above but without optimisations. Faster compilation, larger output.

---

## Type Checking

### Full workspace check (faster than building)

```bash
cargo check --workspace
```

Type-checks all crates without producing binaries. Catches compilation errors without the full build cost.

### WASM target check

```bash
cargo check -p hardener-ui --target wasm32-unknown-unknown
```

Verifies the WASM frontend compiles against the `wasm32` target. Useful for catching platform-specific issues (the UI crate cannot depend on system libraries).

---

## Code Quality

### Linting

```bash
cargo clippy --workspace                     # Warnings allowed (dev use)
cargo clippy --workspace -- -D warnings      # Warnings are errors (CI mode)
```

Both check all crates. The CI variant (`-D warnings`) fails on any lint warning.

### Formatting

```bash
cargo fmt                                    # Format all source files in-place
cargo fmt --all -- --check                   # Check formatting without modifying (CI mode)
```

The `--check` variant exits non-zero if any file would be reformatted. Run `cargo fmt` to fix.

### Security audit

```bash
cargo audit                                  # the workspace lockfile
cargo audit --file fuzz/Cargo.lock           # the detached fuzz workspace's lockfile
```

Scans each lockfile for known security advisories in dependencies. Uses `.cargo/audit.toml` for configuration (e.g. ignored advisories), which is why both commands run from the repository root: run from inside `fuzz/`, the second would not find it. `fuzz/` is a workspace of its own with its own `Cargo.lock`, which the first command never reads, and it pulls the same crates through `hardener-core`.

### Documentation generation

```bash
cargo doc                                    # Generate rustdoc for all crates
cargo doc --open                             # Generate and open in browser
```

---

## Rustup Targets

Required for cross-compilation and WASM builds.

```bash
rustup target add wasm32-unknown-unknown     # Required for GUI (Leptos/Trunk)
rustup target add x86_64-unknown-linux-musl  # Required for container test binaries
rustup target add aarch64-unknown-linux-gnu  # Required for ARM64 release builds
rustup target list --installed               # List currently installed targets
```

---

## Dependency Management

```bash
cargo update --workspace                     # Refresh only the workspace entries in Cargo.lock
cargo update                                 # Update every dependency in Cargo.lock
```

**Last Updated**: 2026-12-20
