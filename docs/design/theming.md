# Theme Design Guide

How the desktop app's seven themes work, and what a new one has to do. The
design they belong to is in [DESIGN.md](../../DESIGN.md).

---

## How a theme reaches the page

1. `styles.css` holds one block of colour tokens per theme, selected by
   `[data-theme="id"]`.
2. `THEMES` in `crates/hardener-ui/src/utils/theme.rs` is the one list of ids
   and names. Every control reads it.
3. Three controls write the shared `AppState.theme` signal: The theme plates in
   **Settings**, the select in the masthead, and **Alt+T**, which steps through
   the list.
4. One `Effect` in `App` reacts to the signal, calls `apply_theme` and
   `store_theme`, and is the only thing that touches `<html data-theme>` or
   localStorage.

A fourth control writes the signal too. It never calls `apply_theme` itself.

The default block is written `:root, [data-theme="default"]`. `apply_theme`
removes the attribute for the default theme, so `:root` is what styles the
page. The second selector lets the default theme's plate in Settings show its
own colours while another theme is active.

| File | Purpose |
|------|---------|
| `crates/hardener-ui/styles.css` | Theme blocks, the scale, and every rule |
| `crates/hardener-ui/fonts/` | IBM Plex Sans and Martian Mono, latin subsets with their OFL licences, served from the app's own origin |
| `crates/hardener-ui/src/utils/theme.rs` | `THEMES`, `apply_theme`, `get_stored_theme`, `store_theme` |
| `crates/hardener-ui/src/components/theme_picker.rs` | The plates in Settings |
| `crates/hardener-ui/src/components/theme_toggle.rs` | The select in the masthead |
| `crates/hardener-ui/src/keyboard.rs` | `cycle_theme`, the Alt+T shortcut |

---

## The seven themes

Each theme is one real material. That is the rule that keeps them apart: A
theme is not the default with another accent.

| Name | Id | Material | Ground |
|------|----|----------|--------|
| Tempered | `default` | Heat treated steel | Plum |
| Cyanotype | `fortress` | A machine drawing, white line and wax pencil | Prussian blue |
| Olive Drab | `sentinel` | Surplus field equipment, stencil white and brass | Olive |
| Greenbar | `command` | Line printer paper | Pale green, light |
| Verdigris | `guardian` | A copper roof | Deep patina green |
| Zinc | `daywatch` | Galvanised sheet, pale cyan passivation | Cold grey, light |
| High Contrast | `high-contrast` | None, it is an accessibility target | Black |

The ids are older than the names. A saved preference stores the id, so rename a
theme freely but never change its id.

---

## Tokens

Every theme sets every colour token, so nothing is inherited by accident.

| Token | Use |
|-------|-----|
| `--bg-sunk`, `--bg-ground`, `--bg-plate`, `--bg-raised` | Four surfaces, from a well below the page to a plate on a plate |
| `--text`, `--text-soft`, `--text-faint` | Three text strengths, each readable on all four surfaces |
| `--line`, `--line-strong` | A divider, and the outline of a control |
| `--accent`, `--accent-hover`, `--on-accent` | Buttons, selection, focus. Always the brightest neutral of a dark theme or the darkest of a light one |
| `--fill-critical`, `-high`, `-medium`, `-low`, `-good`, `-none` | A solid state plate |
| `--on-fill` | The ink on every fill |
| `--state-critical`, `-high`, `-medium`, `-low`, `-good`, `-none` | The same state as text on any surface |
| `--bg-head`, `--head-text`, `--head-soft`, `--head-accent`, `--on-head-accent` | The masthead, dark in every theme |

Two rules follow from the names. A state colour never decorates, because the
colour is the message. The accent never means a state, because a button that is
not pressed has no state to report.

The type sizes, spaces and layers further down in `styles.css` are the same in
every theme. High Contrast is the one exception: It widens `--seam` to 3px.

---

## Adding a theme

1. **Pick a material**, and take the ground, the ink and the good colour from
   it. Keep the order of the state scale: Red, orange, yellow, a pale neutral,
   then good. The good colour must not be mistaken for any of the other five.
2. **Copy a whole block** in `styles.css`, a dark one or a light one, and change
   every value. Write six digit hex and close the block with a brace in the
   first column: `validate_contrast.py` parses it. Set `color-scheme`, which
   decides how the browser draws native controls.
3. **Register it** in `THEMES`. Add it to `THEMES` in
   `gui-tests/tests/helpers.js` as well, or `T-THEME-09` fails.
4. **Check the numbers:**

   | Pair | Ratio |
   |------|-------|
   | Every text and state token on all four surfaces | 4.5:1 |
   | `--on-fill` on every fill | 4.5:1 |
   | `--line-strong` on all four surfaces | 3:1 |
   | High Contrast, text pairs | 7:1 |

5. **Look at it** on all seven pages: `/`, `/analysis`, `/hardening`, `/fleet`,
   `/fleet-apply`, `/scheduler` and `/settings`, with findings on screen.

---

## What the checks see

`scripts/validate/validate_contrast.py` runs inside `validate_all.py`. It reads
the text and background pairs that one rule in `styles.css` declares together,
in all seven themes. It does not pair every token with every surface, so step 4
above is yours.

`gui-tests/tests/contrast.spec.js` measures the pairs the browser really
paints, including text whose background comes from an ancestor.

Neither can say whether a theme looks good or whether two states are easy to
tell apart. That needs eyes on a screenshot.

---

**Last Updated**: 2026-12-24
