# Design

## Direction

Recorded 2026-12-25. It replaces the direction of 2026-12-24, which had one
design. Eric left the choice open, with one condition: It must not look like a
typical AI default. He then asked for every direction to be built, as
alternatives the user picks from in Settings.

**Purpose and audience.** The desktop app is for Linux administrators
hardening one machine or a fleet: Scanning, applying fixes, and rolling back
when something breaks. Fleet tables hold many hosts, and every screen stays
readable by someone hardening a single machine.

**Designs.** Each is one real object, taken seriously, never a new skin on the
same layout. A design owns layout, type, shapes and drawings. The pages keep
the same controls, labels and roles in all of them.

| Name | Id | Idea |
|------|----|------|
| Star Fort | `star-fort` | The default. An engineer's plan of a fortress with nine bastions, one per area. A finding is a hole in the wall. An area nobody measured is only dotted |
| Strip Board | `strip-board` | An air traffic control board. Findings are paper strips in coloured holders, sorted into bays by what they need |
| Front Panel | `front-panel` | A laboratory instrument of the 1970s: A needle meter, lamps, a rotary selector and rocker switches |
| Plain Letter | `plain-letter` | The app speaks in sentences. The controls are words in them, and pen marks under a word show its state |
| Tempered Steel | `tempered-steel` | Flat steel plates in the oxide colours of heat treatment, which are the severity scale |

A new design is worth adding when its object says something about the machine
that the others do not. How to add one is in `docs/design/theming.md`.

**Colour means state.** The severity colours appear only where they say
something about a machine. A design may give its one main action a colour of
its own, which is never a severity colour. A fill always carries a word or a number in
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
state as text on any ground of the theme. An area nobody measured takes
no severity colour and says so in words. Nothing measured means no score and no
count, never a zero.

**Themes.** Every design comes in the same seven. Each theme is one real
material, never a tint of the same dashboard. It sets its own ground, its own
mix of the state colours and its own good colour.

| Name | Id | Material |
|------|----|----------|
| Original | `default` | The design's own colours. Light in all but Tempered Steel |
| Cyanotype | `fortress` | A machine drawing: White line and wax pencil on Prussian blue |
| Olive Drab | `sentinel` | Surplus field equipment, stencil white and brass |
| Greenbar | `command` | Line printer paper, light |
| Verdigris | `guardian` | A copper roof, green patina and bare metal |
| Zinc | `daywatch` | Galvanised sheet with a pale cyan passivation, light |
| High Contrast | `high-contrast` | Black ground, white seams, text at 7:1 |

The ids are older than the names. A saved preference stores the id, so an id
never changes.

**Shape and layout.** Each design follows its object. Star Fort keeps ink rules
and a neat line around the map. Strip Board has holders, racks and latching
keys. Front Panel has plates and screws. Plain Letter has a text column and a
wide margin for the facts. Tempered Steel has flat plates laid edge to edge.

**Type.** Each design has its own faces, bundled with the app. Star Fort is set
in Noto Serif with Noto Serif Display. Strip Board uses Open Sans Condensed,
Front Panel and Tempered Steel IBM Plex Sans, and Plain Letter Hardener Schola.
A monospaced face is only for text a machine reads: Paths, keys, addresses,
values, cron lines.

**Motion.** Short, and only where something happened. Reduced motion turns it
off.

**Hard constraints.**

- WCAG AA contrast: 4.5:1 for text, 3:1 for large text and glyphs. The High
  Contrast theme holds 7:1 for text.
- Dark themes are required. Cyanotype, Olive Drab, Verdigris and High Contrast
  are dark, though a design may set its papers light on a dark ground.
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
