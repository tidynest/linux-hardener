# README status badges

The README status badges are **vendored**: rendered once to local SVGs under
`docs/assets/badges/` and served from this repository. Because GitHub serves
them from the repo itself (the same way it serves `docs/assets/logo.svg`), they
never depend on `shields.io` being reachable and cannot break.

Only the CI badge stays remote: it uses GitHub's native
`actions/workflows/ci.yml/badge.svg` because it reports live build status, which
a frozen SVG could not.

## Regenerating

`generate.js` uses shields.io's own renderer (`badge-maker`) offline, so the
output matches the flat-square look exactly, including the white simple-icons
glyphs embedded from `rust.svg`, `linux.svg` and `archlinux.svg` in this folder.

```sh
cd scripts/badges
npm install      # fetches badge-maker (dev only, never committed)
node generate.js # rewrites docs/assets/badges/*.svg
```

## When to run it

Four badges carry values that change; bump their `message` in `generate.js`
before regenerating:

| Badge      | Changes on              |
|------------|-------------------------|
| `version`  | every release           |
| `aur`      | every AUR package update |
| `tests`    | when the test count moves |
| `rust`     | when `rust-version` in `Cargo.toml` moves |

`license` and `platform` are constant and normally never need a rebuild.

`release.sh` step 3c rewrites the `version` and `tests` messages here, and the
matching text in the committed SVGs, in place and without regenerating, so a
release needs no `npm install`. `validate_badges.py` compares every committed
SVG with the `message` declared here, and also checks the `aur` badge against
`packaging/PKGBUILD` and the `version` and `rust` badges against `Cargo.toml`.
The teal palette (`#134e4a` label, `#0f766e` body, `#0d9488` tests) lives at the
top of `generate.js`.
