# What is not proven: closed entries

> Moved on 2026-12-20 from `docs/reference/what-is-not-proven.md`, where it
> was part of the audit `.prev` entry under "If it breaks my host, can I
> get it back?". The race it chased was found and fixed on 2026-12-20
> (#234). Kept as it stood.

---

A second run at `16f08948` passed on all six. **It was recorded here as proving
nothing on the grounds that no distribution had produced a `.prev` that time.
That was wrong, and the reasoning is worth keeping because it is a trap this
document exists to catch: `.prev` is named in a run's log only when the tree
comparison fails and prints its diff.** A run in which every host passed had no
reason to mention the file whether or not it existed, so reading the silence as
absence inferred a fact from a log that was never asked the question. What that
run actually established is weaker and real: the audit tree came back identical
on all six.

The third run, at `99723784`, settled it. Section 12A now says which case it is
in, and **`augenrules` created the backup during the apply on all five
distributions that completed, RHEL included** - the fallback that would have
created one never fired. So the conditions of the 2026-08-18 failure were
reproduced on the host that failed, and the rollback removed the file. The named
assertion `Audit rollback: the compiled-rules backup is gone` passed on arch,
debian, ubuntu, fedora and RHEL.

**That leaves the original failure unexplained rather than absent.** It has now
been observed once and not reproduced across two later runs under conditions
that look the same from the log. The check is no longer a lottery ticket: it
forces the file into existence when an apply leaves none, and it names the file
when it survives rather than reporting only that two directory listings differ.
But a pass still cannot prove the intermittent case is gone, only that it did
not occur.

**openSUSE needed a second attempt, and the first version of this check got it
wrong.** Its audit package arrives with `.prev` already present, on a container
the runner recreates moments before. The check refused that as a host state an
earlier run must have left, failed the section and returned, costing that
distribution the other eight checks including the tree comparison. It now
removes the file before taking its baseline instead.

**That fix ran at `c269ef84` and openSUSE passed: 151 declared, 149 passed, 0
failed.** Its log carries the removal line on that host and on no other, then
records `augenrules` leaving a fresh `.prev` during the apply and the rollback
removing it. So all six distributions now exercise the removal path through the
real mechanism, and all six pass it.

Three mechanisms could produce it: the apply recording no checkpoint row for
the path, the restore declining to act on that row, or the audit plugin's own
post-reload cleanup missing the copy `augenrules` writes again on the way out.
**The middle one has since been ruled out.**
`rollback_deletes_the_compiled_rules_backup_augenrules_saved` gives the restore
exactly that row and reads what it does: it issues `rm -f` and reports
`Removed`. Both of its assertions were watched failing against mutated code
before being believed, one with the path added to
`UNDELETABLE_ROLLBACK_PATHS` and one with `recorded_absent` forced false. That
left the other two, and the cause turned out to be the third in a form nobody
had listed: the cleanup was right about its own reload and blind to a compile
it did not start.
