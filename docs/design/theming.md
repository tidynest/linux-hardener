# Theme Design Guide

How the desktop app's designs and themes work, and what a new one of either has
to do. The five looks are described in [DESIGN.md](../../DESIGN.md).

A **design** is the whole look: Layout, type, shapes and drawings. A **theme**
is only its colours. A person picks both in Settings, and every theme works with
every design.

---

## How a design reaches the page

1. `Design` in `crates/hardener-ui/src/utils/design.rs` is the list of designs.
   The first in `Design::ALL` is what a new user gets.
2. One `Effect` in `App` writes the choice to `<html data-design>` and to the
   `design` key in localStorage.
3. `styles.css` is wrapped in `@layer base`. Each design has a sheet in
   `crates/hardener-ui/designs/`, scoped to `[data-design="id"]` and outside any
   layer, so its rules win over the base whatever the selectors.
4. Where a design draws something the shared page has no markup for, it does so
   through a slot in `crates/hardener-ui/src/designs/mod.rs`: The dashboard, the
   masthead, the findings list, one finding, the hardening form, and the small
   picture in Settings.

The pages keep one set of controls, labels and roles in every design. That is
what lets the same browser tests run in all of them, with `GUI_DESIGN=id`.

`tempered-steel` has no sheet of its own. The base stylesheet is that design.

### Colours in a design sheet

| Selector | Sets |
|----------|------|
| `[data-design="X"]:not([data-theme]), [data-design="X"] [data-theme="default"]` | The design's own colours, which Settings calls Original |
| `[data-design="X"][data-theme="T"], [data-design="X"] [data-theme="T"]` | Extra tokens for one of the other six |

The second half of each pair feeds the small plates in Settings. Never set a
colour token on a plain `[data-design="X"]`: The sheet is outside the layer, so
it would beat all six themes.

---

## How a theme reaches the page

1. `styles.css` holds one block of colour tokens per theme, selected by
   `[data-theme="id"]`. A design sheet replaces the default block with its own
   colours, and may add tokens for the other six.
2. `THEMES` in `crates/hardener-ui/src/utils/theme.rs` is the one list of ids
   and names. Every control reads it.
3. Three controls write the shared `AppState.theme` signal: The theme plates in
   **Settings**, the select in the masthead, and **Alt+T**, which steps through
   the list.
4. One `Effect` in `App` reacts to the signal, calls `apply_theme` and
   `store_theme`, and is the only thing that touches `<html data-theme>` or
   localStorage.

The default block is written `:root, [data-theme="default"]`. `apply_theme`
removes the attribute for the default theme, so `:root` is what styles the
page. The second selector lets the default theme's plate in Settings show its
own colours while another theme is active.

| File | Purpose |
|------|---------|
| `crates/hardener-ui/styles.css` | Theme blocks, the scale, and the base rules |
| `crates/hardener-ui/designs/` | One sheet per design |
| `crates/hardener-ui/src/designs/` | The slots, and what each design draws in them |
| `crates/hardener-ui/src/utils/design.rs` | `Design`, `apply_design`, `get_stored_design`, `store_design` |
| `crates/hardener-ui/src/components/design_picker.rs` | The design plates in Settings |
| `crates/hardener-ui/fonts/` | IBM Plex Sans and Martian Mono, latin subsets with their OFL licences, served from the app's own origin |
| `crates/hardener-ui/src/utils/theme.rs` | `THEMES`, `apply_theme`, `get_stored_theme`, `store_theme` |
| `crates/hardener-ui/src/components/theme_picker.rs` | The plates in Settings |
| `crates/hardener-ui/src/components/theme_toggle.rs` | The select in the masthead |
| `crates/hardener-ui/src/keyboard.rs` | `cycle_theme`, the Alt+T shortcut |

---

## The seven themes

Six of them are one real material each. That is the rule that keeps them apart:
A theme is not the default with another accent. The seventh, Original, is
whatever colours the chosen design was drawn in.

| Name | Id | Material | Ground |
|------|----|----------|--------|
| Original | `default` | The design's own. In Tempered Steel, heat treated steel | The design's own |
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

## Adding a design

1. **Add it** to `Design`, to `Design::ALL`, and to `DESIGNS` in
   `gui-tests/tests/designs.spec.js`.
2. **Write the sheet** `designs/<id>.css` and link it in `index.html`. Reset what
   the base draws and the design does not want.
3. **Fill the slots** it needs in `src/designs/<id>.rs`. The rest return nothing.
   Draw only what the state holds, and never let an area nobody measured look
   clean.
4. **Check all seven themes**, then run the browser suite in the design.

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

5. **Look at it** in every design, on all seven pages: `/`, `/analysis`, `/hardening`, `/fleet`,
   `/fleet-apply`, `/scheduler` and `/settings`, with findings on screen.

---

## What the checks see

`scripts/validate/validate_contrast.py` runs inside `validate_all.py`. It reads
the text and background pairs that one rule declares together, in `styles.css`
and in every design sheet, in all seven themes. It does not pair every token with every surface, so step 4
above is yours.

`gui-tests/tests/contrast.spec.js` measures the pairs the browser really
paints, including text whose background comes from an ancestor. Under a design
with a sheet of its own it also weighs the pairs a base rule declares whole,
because the design may have replaced one half.

Neither can say whether a theme looks good or whether two states are easy to
tell apart. That needs eyes on a screenshot.

---

**Last Updated**: 2026-12-25
