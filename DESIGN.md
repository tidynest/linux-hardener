# Design

## Direction

Recorded 2026-12-21.

**Purpose and audience.** The desktop app is for Linux administrators
hardening one machine or a fleet: scanning, applying fixes, and rolling back
when something breaks. Fleet work comes first, so tables are dense enough
for many hosts, but every screen stays readable by someone hardening a single
machine.

**Mood.** Calm, precise, trustworthy. Surfaces are quiet. Colour marks state,
and nothing raises its voice unless a host is at risk.

**References.** Linear, for its restrained palette, crisp type and status
colour used sparingly.

**Hard constraints.**

- WCAG AA contrast: 4.5:1 for text, 3:1 for large text and UI glyphs.
- A dark theme is required.
- No state is shown by colour alone. Every pass, failure and warning also
  carries a glyph or a word.

### Project refusals

- No GitHub look-alike: none of its greys, greens and blue links.
- No alarm everywhere: red is for a real risk to a host, never for routine
  information.
- No emoji as icons. Glyphs and words carry state.
