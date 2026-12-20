# Testing guide: dated history moved out

> Moved on 2026-12-20 from `docs/contributing/testing.md`. Each passage is kept
> as it stood, so its counts and dates describe the tree at the time. The
> heading above each one names the section it sat in. Relative links are
> rewritten to resolve from this folder.

---

## From Unit and Integration Tests (Cargo), "Run all tests"

Measured 2026-08-12 at commit `dddb7651`: 1997 passed, 0
failed, 49 ignored, over 60 result lines. 1991 of those passes and 42 of those
ignores are the unit and integration tests `cargo nextest run --workspace`
also runs; the remaining 6 passes and 7 ignores are doctests, which nextest
does not run at all.

## From Unit and Integration Tests (Cargo), "Run ignored tests"

**The split is the reason this row and the
one above it are easy to get wrong**, and they were: the two counts were
written as 28 and 2 on 2026-08-12, a week after the third live test landed on
2026-08-05, and because the pair still summed to 42 the arithmetic below the
table reconciled with one test in the wrong bucket.

## From Test Container Creation

**The Ubuntu container was the newest entry until Gentoo joined, and is validated like the rest.**
It takes the Debian family's code path and the same `debootstrap` bootstrap,
with `universe` enabled because Ubuntu splits its archive where Debian does not.
[distribution-validation.md](../../reference/distribution-validation.md) records it
VALIDATED on 2026-08-14, 149 checks declared and recorded, 147 passed, 0 failed,
8 skipped, identical to the other five, and green in the GUI suite on the same
six-distribution runs.

This paragraph said "no suite has been run inside it" until 2026-08-16, and it
named its own falsification condition in the next sentence: "until a dated
result appears in distribution-validation.md". The result appeared on 2026-08-07
and again on 2026-08-14. **A claim that states how to falsify it is only worth
anything if someone runs the test**, and for nine days nobody did.

## From Differential Suite, "Self-test (safe anywhere)"

Adding the idempotency table did exactly that: the self-test
refused the run at `got '28', want '25'` until the literal was raised on
purpose, and the pwquality enforcement pair did it again at
`got '30', want '28'`. The permissions table did it a third time: adding nine
paths and a third plugin moved the total from 30 to 51, and the self-test refused
the run until both literals were raised on purpose. The `permission-modes`
idempotency reading did it a fourth time, refusing the run at
`got '51', want '52'`. The firewall oracle and then the kernel oracle did it
again. `boot-persistence` did it a seventh time, and failed twice over as the
firewall tables are meant to: with `FIREWALL_CHECKS_EXPECTED` left at 2 the
self-test reads `got '55', want '56'` and `require_check_tables` refuses the
three-entry table beside it. The preview-agreement oracle and the
introduced-finding registry then did it twice more, six checks each and neither
of them affected by the mode. The per-distribution total now stands at **82** for
a run holding neither signal and **95** for one holding its own network
namespace, both pinned as literals in `--self-test`, with **101** (100 where the
services unit was not running) and **88** for the other two combinations
pinned beside them.

Those two figures read **68** and **81** until 2026-08-18, and the pair is worth
knowing about because of *how* they went wrong rather than by how much. They
were written on 2026-08-01, when this suite had two modes and "unbooted" and
"booted" named them exhaustively; #137 then split the boot signal from the
namespace signal, so 81 became the size of an **unbooted** run holding a
namespace while the sentence still called it the booted one. The numbers went
stale separately and on one day: `7c8bedab` and `2cd5fe73`, both 2026-08-09,
added the audit and MAC oracles and moved every one of the five declared totals
by exactly ten. **Five counts moving by the same delta had one cause**, and the
paragraph above them was written earlier that same day, correct when written.
