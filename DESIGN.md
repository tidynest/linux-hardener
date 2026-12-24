# Design

## Direction

Recorded 2026-12-24. It replaces the direction of 2026-12-21. Eric left the
choice open, with one condition: It must not look like a typical AI default.

**Purpose and audience.** The desktop app is for Linux administrators
hardening one machine or a fleet: Scanning, applying fixes, and rolling back
when something breaks. Fleet tables hold many hosts, and every screen stays
readable by someone hardening a single machine.

**Idea.** Tempered steel. Steel that is heat treated takes a fixed run of
oxide colours, and the interface uses that run as its state scale. Vermilion
is the hottest and means risk. Orange and straw follow. Blue is the coolest
and means hardened. The default ground is plum, the colour between straw and
blue. The brand mark is the diamond print a Vickers hardness tester leaves.

**Colour means state.** The temper colours appear only where they say
something about a machine. Buttons, selected tabs and the open page use the
brightest neutral of the theme. A fill always carries a word or a number in
dark ink.

| Token | Means |
|-------|-------|
| `--fill-critical`, `--state-critical` | Critical, failed |
| `--fill-high`, `--state-high` | High |
| `--fill-medium`, `--state-medium` | Medium, needs attention |
| `--fill-low`, `--state-low` | Low |
| `--fill-good`, `--state-good` | Good, applied, verified |
| `--fill-none`, `--state-none` | Informational, accepted exception |

`--fill-*` is a solid plate written on in `--on-fill`. `--state-*` is the same
state as text on any ground of the theme. An area nobody measured is hatched
and takes no colour.

**Themes.** Each theme is one real material, never a tint of the same
dashboard. It sets its own ground, its own mix of the state colours and its
own good colour. The order red, orange, yellow, pale neutral, good never
changes.

| Name | Id | Material |
|------|----|----------|
| Tempered | `default` | Heat treated steel, on plum |
| Cyanotype | `fortress` | A machine drawing: White line and wax pencil on Prussian blue |
| Olive Drab | `sentinel` | Surplus field equipment, stencil white and brass |
| Greenbar | `command` | Line printer paper, light |
| Verdigris | `guardian` | A copper roof, green patina and bare metal |
| Zinc | `daywatch` | Galvanised sheet with a pale cyan passivation, light |
| High Contrast | `high-contrast` | Black ground, white seams, text at 7:1 |

The ids are older than the names. A saved preference stores the id, so an id
never changes. The masthead stays dark in all seven, with its own `--head-*`
tokens.

**Shape.** Flat plates with square corners, laid edge to edge with a 2px seam
of ground between them. A change of tone separates things. There are no
shadows, no gradients as decoration and no hairline boxes around content. The
plate that holds the answer runs to the edge of the window.

**Type.** IBM Plex Sans for everything a person reads, with real size steps:
A score at over 200px, a page title at 40px, body at 15px. Martian Mono,
narrowed, only for text a machine reads: Paths, keys, addresses, cron lines.

**Layout.** Navigation is one row across the top, so tables and the nine area
plates have the whole window. Each page puts its one action at the right of
its head. Groups hang on a coloured plate at the left that names them and
counts them.

**Motion.** One moment: After a scan the nine plates arrive white hot and
cool to their colour, left to right. Everything else is a short colour change.
Reduced motion turns both off.

**Hard constraints.**

- WCAG AA contrast: 4.5:1 for text, 3:1 for large text and glyphs. The High
  Contrast theme holds 7:1 for text.
- A dark theme is required, and it is the default.
- No state is shown by colour alone. Every pass, failure and warning also
  carries a glyph or a word.
- The app's CSP is `style-src 'self'`. Set a dynamic width with Leptos'
  `style:width`. A `style="..."` string is refused in the desktop window and
  works everywhere else, which hides the fault.

### Project refusals

- No GitHub look-alike: none of its greys, greens and blue links.
- No alarm everywhere: Red is for a real risk to a host, never for routine
  information.
- No emoji as icons. Glyphs and words carry state.
- No near-black ground with one bright accent, no left sidebar of icons, no
  rounded cards, no coloured stripe down the side of a box, no monospace
  headings.
