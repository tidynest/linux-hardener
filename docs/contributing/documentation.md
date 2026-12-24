# Documentation Commands

Commands for validating and auto-updating project documentation.

`scripts/validate/` holds the master runner `validate_all.py`, the auto-updater
`update_all_docs.py`, the validators `validate_all.py` runs, and
`validate_naming.py`, which is standalone and is what a hand-installed
pre-commit hook runs, if there is one. Two checks are shell scripts that live
elsewhere: version consistency is `scripts/release/release.sh --verify`, and the
readiness tooling check is `scripts/test/test-readiness-summary.sh`.
`validate_all.py` shells out to both, which is why the run reports two more
checks than there are Python validators.

**No count is written here on purpose.** Read them off the tree:

```bash
ls scripts/validate/*.py | wc -l                       # every script here
./scripts/validate/validate_all.py | tail -1           # checks the run reports
```

---

## Master Validator

### Full validation

```bash
./scripts/validate/validate_all.py
```

Runs the individual validators listed below in sequence (all except the standalone naming validator). Exits non-zero if any check fails. Includes slower checks (CLI doc verification, compliance framework list).

### Quick validation

```bash
./scripts/validate/validate_all.py --quick
```

Skips the five slower validators (`validate_cli_docs.py`, `validate_compliance_docs.py`, `validate_cross_document_facts.py`, `validate_contrast.py` and `validate_version_locations.py`). Suitable for pre-commit checks where speed matters.

### Auto-fix mode

```bash
./scripts/validate/validate_all.py --fix
```

Where possible, automatically corrects issues (e.g. outdated "Last Updated" dates). Not all validators support auto-fix; those that don't will still report errors for manual resolution.

---

## Auto-Update Documentation

### Preview changes (dry run)

```bash
./scripts/validate/update_all_docs.py
```

Scans all documentation and reports what would be updated, without modifying any files. Shows:
- "Last Updated" dates that are older than the file's last git commit
- Missing entries in `docs/reference/file-map.md` for new source files
- Compliance framework control counts that are out of sync
- Version references that don't match `Cargo.toml`

### Apply changes

```bash
./scripts/validate/update_all_docs.py --apply
```

Same scan as above, but writes the fixes. This is what `release.sh` runs during the release process.

---

## Individual Validators

Most of these are called by `validate_all.py`, and each can also be run standalone for targeted checks. The naming validator is the exception: it is not part of `validate_all.py` and is only run standalone.

### Naming conventions

```bash
./scripts/validate/validate_naming.py
```

Checks that Rust identifiers follow the naming conventions in `docs/reference/naming-conventions.md`: PascalCase for types, snake_case for functions, SCREAMING_SNAKE_CASE for constants.

### File map completeness

```bash
python3 scripts/validate/validate_file_map.py
```

Verifies that every `.rs` file under `crates/` and `src-tauri/src` has an entry
in `docs/reference/file-map.md`, and that no entry names a file that is gone.
`EXCLUDE_PATTERNS` holds the exceptions, and it is narrower than it looks: only
`/target/`, `/tests/common/` and editor temp files are skipped, so an ordinary
`tests/` file is expected to be documented. `--fix` prints stub rows for what is
missing rather than writing them.

It also derives the test counts the descriptions claim. A row reading
"21 tests of the renderers" is checked against the `#[test]` and
`#[tokio::test]` declarations in the file it describes, so a number kept by
hand cannot drift away from the tests it counts. Both spellings are matched,
because a file that gained an async test would otherwise start undercounting
without saying so. A claim on a row whose file no longer exists is left to the
missing-file report above rather than counted twice.

### Plugin documentation

```bash
python3 scripts/validate/validate_plugin_docs.py
```

Reads each plugin's `metadata()` in `crates/hardener-plugins/src/*/mod.rs` and
makes three comparisons: the plugin **names** against the README plugin table,
the derived **struct names** against the `docs/architecture/architecture.md`
plugin table, and the number of plugins registered in `create_plugin_registry()`
against the number found in source. Both table comparisons report in each
direction, missing and extra.

Its module docstring also mentions a `docs/ROADMAP.md` checklist; `main()` does
not check one, so a plugin missing from the ROADMAP passes here. Descriptions are
parsed out of `metadata()` but nothing compares them either.

### Tauri command documentation

```bash
./scripts/validate/validate_tauri_docs.py
```

Verifies that every `#[tauri::command]` function in the `src-tauri/src/commands/`
tree is documented in `docs/reference/file-map.md` with a matching signature, and that
every `invoke_command()` call in `crates/hardener-ui/src/tauri_bindings.rs` names
a command that actually exists. It also checks that every command is registered
in the places that must know it: `generate_handler!` in `src-tauri/src/main.rs`,
`COMMANDS` in `src-tauri/build.rs` and an `allow-<command>` grant in
`src-tauri/capabilities/default.json`. Without the last, Tauri denies the call.

### Last Updated dates

```bash
./scripts/validate/validate_last_updated.py
```

Checks the "Last Updated" date in every `.md` file under the project root,
`docs/` and `scripts/` against that file's last git commit date, and reports a
date more than `STALE_THRESHOLD_DAYS` (7) behind it as stale. A file with no
"Last Updated" line at all is a warning rather than an error. `--fix` rewrites
the stale ones.

The tolerance is the reason this validator can pass while `update_all_docs.py`
in preview mode still names a file: the updater flags any documented date older
than the git date at all, so up to seven days of drift is stale to the updater
and current to the validator.

### Doc comment attachment

```bash
python3 scripts/validate/validate_doc_attachment.py
```

Reports a free function with no doc comment of its own sitting immediately
after an item that carries a long one. Rust attaches a `///` block to the item
that follows it, so inserting a new item between a comment and its function
silently hands the comment over: one function is then documented as two things
and the other as nothing, and nothing warns.

Fix a report either by moving the stolen half of the neighbour's doc down onto
the function it describes, or by writing the function a line of its own. The
script's own docstring records the threshold, what the rule cannot see, and the
sharper rule that was measured and rejected for reporting eighty-one innocent
functions.

### File creation sites

```bash
python3 scripts/validate/validate_write_sites.py
```

Holds every file-creating call site under `crates/hardener-plugins/src` to two
written answers, one per defect the tree has repeated, then asserts a third
thing of the `cp` sites alone.

The first is why the write can land at all, classifying each site as `ensured`
(a `crate::ensure_directory` for that parent, named by the entry) or `exempt`
(the parent is guaranteed by something else, and the entry says what).

The second is whether a rollback reaches what the write created, classifying
each site as `declared` (the path is named to this plugin's pre-apply
checkpoint, and the entry names the tokens the path list has to contain) or
`exempt` (nothing declares it, and the entry says why no state of ours outlives
the rollback). A checkpoint captures a declared directory recursively, so it
records only the children present when it runs, and a rollback walks only the
rows it holds. A file the apply is about to create therefore has no row and
survives the rollback meant to undo it, unless its path is declared in its own
right: a declared path that is absent at capture is stored with a zero mode,
which the restore reads as "remove this".

The third is not a classification but an assertion, and applies only to the
sites whose argv[0] is the literal `cp`: every one of them must pass both `-p`
and `--no-dereference` before the source and destination. A copy without `-p` records none of the source's mode, ownership or
timestamps, so restoring it hands the operator the file at whatever the umask
gives; a copy without `--no-dereference` follows a symlink and records the
target, so a config that is a link is backed up as some other file and the one
about to be overwritten has no backup at all. It is asserted rather than
registered because, unlike the other two questions, it has a single correct
answer at every site: there is nothing for an entry to decide, and a column
would only offer somewhere to write "exempt".

Fix a report on either of the first two questions by deciding both
classifications for the new site and adding its entry as a pair of pairs, then
moving `EXPECTED_SITE_COUNT` to match. A report on the third is fixed by
passing the flag. The count
is pinned as a literal on purpose: a registry that counts its own size cannot
fail when a site is added, which is the one thing this check exists to do. The
second question needs no pin of its own, because an entry that does not answer
it is rejected as malformed and the registry's length is already held to the
pin.

What it proves is narrow, and the script's own docstring says so at length. It
proves no site is unclassified on either question and that no literal `cp`
copies without both flags.

### Unit state reads

```bash
python3 scripts/validate/validate_unit_state_reads.py
```

Holds every `systemctl is-enabled` call site to a written answer: does it judge
systemd's word, or systemd's exit status, and why is that right there.

The two are different questions. Measured on a live host: `static` and
`indirect` each print their own word and exit 0, while `disabled` and `masked`
exit 1, and `enabled-runtime` exits 0 although the next boot discards it. So
"the command succeeded" does not mean "this unit starts at the next boot".

A rule banning the exit status would be wrong, which is why this is a registry
rather than a ban.

What makes it more than a form is that the answer is cross-checked against the
code: a site answering `word` must not read `output.success()` in the function
holding it, and a site answering `exit-status` must. Flipping an implementation
without touching its entry fails here. The cross-check is deliberately crude, as
the script's docstring says at length, along with what it cannot see.

Fix a report by adding an entry that names the file and enclosing function,
answers `word` or `exit-status`, and says why, then moving
`EXPECTED_SITE_COUNT`. The count is pinned as a literal for the same reason the
file-creation registry pins its own: a check that counts its own expected size
cannot fail when a site is added, and it is the guard against this script
quietly matching nothing at all.

### Doc sync targets

```bash
python3 scripts/validate/validate_doc_targets.py
```

Holds the updater's declared targets and the tree to agreeing in both
directions. Forward: every target it declares resolves, the file it names exists
and its pattern matches something in that file. Inverse: no markdown file
outside an archive carries a version line without being a declared target.

The updater walks two lists and skips, in silence, any target whose file is
missing or whose pattern matches nothing. A skipped target produces no update
and no complaint, so the run reports "no changes needed" for work it never
attempted.

The inverse direction is issue #54, and it exists because a list of files to
rewrite cannot notice a file that should be on it.

The version-line pattern is deliberately loose about where the colon sits.
`architecture.md` writes `**Version:**` and `README.md` writes `**Version**:`.

Anything under an `archive` directory is exempt. An archived audit is supposed
to name the version it was written for, and rewriting it would be the wrong kind
of correct.

It imports the target lists rather than restating them, because a second copy of
a list is a second thing to drift.

### Test assertions

```bash
python3 scripts/validate/validate_test_assertions.py --all
```

Checks that every test reaches an assertion on every path through its body.

`--all` is the whole tree, and it is what `validate_all.py` runs. Without it the
scope is the integration suites under `crates/*/tests/` and `src-tauri/tests/`
alone. Run the narrow form for a faster local pass if you like, but the gate
reads everything.

A test whose only assertions sit inside an `if` with no `else`, or inside a loop
over a collection that might be empty, does not assert when the condition does
not hold. It still exits 0 and it still counts towards the suite total, which is
the number everyone reads.

Constructs that cover all their own paths satisfy the check: a `match`, which
Rust makes exhaustive, provided every arm asserts or panics; an `if`/`else`
chain ending in a bare `else` with every branch asserting; and a `for` over a
table written at the site, which is the good form of the table-driven test
rather than the bad one. The table counts as written at the site whether it sits
in the `for` header or is bound just above it by a non-`mut` `let` or `const`,
because the reader can count it either way. A `let mut` does not count: it can be
drained or filtered between its literal and the loop.

A loop over a table declared in another file is a different matter, and is
reported. This script cannot see whether such a table is empty, and an emptied
one is exactly the silent vacuity it exists to catch, so assert the table is not
empty before the loop.

`expect_err` and `unwrap_err` count as assertions, as `expect` and `unwrap` do.
They are the same family pointed the other way: they fail the test when the call
succeeded, which is the whole point of a test that proves a refusal.

Where the assertions genuinely live in a helper the test calls, write

```rust
// assertions-in-helper: <reason>
```

above the test attribute. It is a comment rather than a naming convention so
that the reason travels with the exemption, and so a single grep lists every
exemption in the tree with its justification attached.

### Badges

```bash
python3 scripts/validate/validate_badges.py
```

Checks that each SVG under `docs/assets/badges/` renders the label and message
that `scripts/badges/generate.js` declares for it.

The generator is the declared source and `docs/contributing/releasing.md`
documents regenerating from it as a release step.

Agreeing with the generator is not the same as being true, so a badge with a
single authority in the repo is compared against that authority as well. `aur`
is checked against `packaging/PKGBUILD`, and `version` and `rust` against
`Cargo.toml`'s `version` and `rust-version`. A trailing plus in a badge marks a
floor rather than an exact value, so the rust badge's `1.94+` is compared on the
number in front of it. Where the authority itself
cannot be read, or its pattern matches nothing, that is reported rather than
passed, because a cross-check that could not run must not read as one that
agreed.

Two ceilings are deliberate. It compares rendered text rather than SVG bytes, so
it needs no node or `npm install` in the gate and a change to badge-maker's
colours or geometry is invisible to it; only the values a human edits are
pinned, which are the ones that have drifted. And the tests badge has no
authority: its `+` makes it a floor rather than a count, and pinning it to a
measured figure would make this gate depend on a full workspace test run.

### README limitations

```bash
python3 scripts/validate/validate_readme_claims.py
```

Holds each bullet of README.md's "Known limitations" against the code that
would make it false. A limitation is a claim of absence, and absence leaves no
structure for the other validators to read. Each machine-checked predicate reads the code that produces
the behaviour, and a bullet no parser can reach is registered as a judgement,
so the summary counts it rather than skipping it.

### Policy exception sites

```bash
python3 scripts/validate/validate_policy_exception_sites.py
```

Checks that every scan finding hardcoding `finding_exception:
ExceptionOutcome::NotConfigured` carries a comment above the field saying why.

`ReportGenerator::has_live_finding` fails a compliance control on any finding
whose exception did not apply, `NotConfigured` and a declined exception alike,
so a hardcoded `NotConfigured` is not a missing feature: it silently overrides
a deviation the operator wrote down and approved. Counting
the sites cannot tell an oversight from a decision, and neither can a test,
because a test asserting the field is `NotConfigured` passes just as happily
on either. A comment beside it can, and it travels with the exemption.

### Evidence ledger

```bash
python3 scripts/validate/validate_evidence_ledger.py
```

Checks that every path `docs/reference/evidence-ledger.md` cites still exists,
and that the ledger's own table is what the citations are counted against.

A ledger row states a claim and names the file that backs it. Rename or delete
that file and the row goes on asserting coverage that is gone, which makes the
ledger worse than no ledger: a promise nobody checks. Nothing else looks, because
the paths are prose to every other tool in the tree.

It reads the whole file rather than one table, matching backticked paths that
begin `crates/`, `scripts/`, `src-tauri/` or `gui-tests/`, which is the citation
form the ledger's own "Adding a row" section requires. The Evidence column is
therefore not the only column checked: a citation in a Command or a Ceiling cell,
or in the prose around the tables, is held to exactly the same rule, so no path
in the document is exempt because of where it sits.

Existence on its own would not be worth much, because any non-empty result passes
it. So the references are cross-checked against the ledger's structure. Every
row of a capability table, meaning every row under a
`| Claim | Evidence | Command | Ceiling |` header, must cite at least one path in
its Evidence cell, and a run with no such row at all is failed rather than passed
on whatever the prose still carries.

The floor is derived from the document rather than written into the validator, so
adding a row raises it with no edit here, and amending a citation leaves it
alone. What it cannot check is whether the named test exercises
the claim beside it; that judgement is made at review time, and this catches only
the mechanical half.

### Persisted finding fields

```bash
python3 scripts/validate/validate_persisted_finding_fields.py
```

Checks that every field in the `Finding` literal that
`ScanHistoryManager::get_result_findings` rebuilds from a database row, in
`crates/hardener-state/src/scan_manager.rs`, comes from that row rather than a
hardcoded default.

The rebuild is not shaped uniformly: most fields read `row.get(...)` directly,
two pass through a transform (`str_to_category`, `str_to_severity`), and three
are local variables already deserialised from JSON earlier in the loop. A
field given a hardcoded default such as `None` or `vec![]` instead compiles,
passes every test that does not happen to assert on it, and drops the
persisted value in silence.

A comment written immediately above a hardcoded field exempts it, for a field
that genuinely has no column, the same idiom Policy exception sites uses
above. The check deliberately stops there rather than trying to prove
provenance for every field: a rule demanding `row.get` appear in every
expression would itself be wrong about five of the thirteen fields, the ones
sitting behind a transform or already read out into a variable above the
literal. What that leaves unseen, a field that is not one of the literal
defaults this check recognises yet still fails to survive the round trip, is
covered instead by `every_finding_field_survives_the_scan_history`, a
whole-struct serde round-trip test in
`crates/hardener-state/tests/scan_manager_tests.rs`.

### GUI mock fixtures

```bash
python3 scripts/validate/validate_gui_mock_fixtures.py
```

Checks that every payload `gui-tests/tauri-mock.js` returns carries the fields
the Rust type requires, carries no field that type does not have, and gives
every enum-valued field a real variant name.

The mock is a hand-written mirror of the types the Leptos frontend
deserialises, and until this check existed nothing in the tree read it.

The payloads are obtained by **running** the mock against a stubbed `window`
and invoking each command, not by parsing the file, so what is compared is what
serde actually receives. A field serde can supply is not required: `Option<T>`
deserialises to `None` when absent and `#[serde(default)]` says so outright.
An extra field is reported as well as a missing one, because a rename arrives as both
and naming only the missing half describes half the problem.

### .SRCINFO

```bash
python3 scripts/validate/validate_srcinfo.py
```

Checks that `packaging/.SRCINFO` says what `packaging/PKGBUILD` declares.

`.SRCINFO` is generated rather than edited, and it is the only file the AUR
reads: the web interface, the search index and every helper resolve a package's
version, dependencies and sources from it and never from the PKGBUILD beside it.

It asks twice on purpose. A full `makepkg --printsrcinfo` regeneration compared
byte for byte is the whole truth and catches a field this check has never
thought about, but it needs `makepkg` and so cannot run on the project's Ubuntu
CI. A pure-Python comparison of the scalars, plus the assertion that no line
carries a version string other than `pkgver`, needs nothing and still fails on
the exact drift that happened. Where `makepkg` is absent that is reported as a
reduced run rather than a pass, because a check that quietly skips itself
off-platform is a control that cannot fail.

### Directory modes

```bash
python3 scripts/validate/validate_directory_modes.py
```

Checks that every file stating a mode for the packaged directories agrees with
`packaging/PKGBUILD`, and fails a tracked file that states one without being
registered.

### CHANGELOG headings

```bash
python3 scripts/validate/validate_changelog_headings.py
```

Checks that no release entry in `CHANGELOG.md` repeats a change-type heading,
and that every `## [version]` heading carries the link git's tags call for.

A second `### Fixed` under one `## [version]` hides its own entries from anyone
who found the first, and a release whose notes are cut from the file publishes
the same heading twice with its entries split between them on no principle.

The comparison is on the exact heading text, which is deliberately narrow:
`[1.0.3]` writes `### Added (Testing Infrastructure)` beside `### Fixed (GUI
Tests)`, two different sections rather than a duplicate pair, so matching on a
normalised prefix would fail a file doing nothing wrong. Everything below the
last release entry is ignored, so the link-reference definitions and the
version-history summary are not read as part of the release above them.

The link check reads those definitions. A tagged release compares against the
tagged release below it, the oldest links its own tag, `[Unreleased]` compares
the newest tag with HEAD, and a heading with no tag carries no link, because
the URL would lead nowhere. A release fails the
check from the moment its tag exists until its link is added, and a clone
with no tags fails rather than passing on nothing.

### Markdown links

```bash
python3 scripts/validate/validate_doc_links.py
```

Checks that every markdown link in a tracked `.md` resolves for a reader who
has only the repository.

A link to a missing file is the obvious half. The half this exists for is
invisible to the maintainer by construction: a link whose target sits on their
disk but is gitignored. It opens in their editor, on every check they think to
run, and 404s for everyone who clones.

Relative targets are resolved against the linking file's own directory rather
than matched as text, so `docs/archive/` and `../archive/` are the same
directory to it. Anchors are not resolved,
because a hand audit of all 63 in the corpus found none broken.

### CLI documentation (slower)

```bash
./scripts/validate/validate_cli_docs.py
```

Parses the CLI command definitions in `crates/hardener-cli/src/cli.rs` and cross-references them against the CLI examples in `README.md`. Reports commands, subcommands, or global flags that are missing from the README. Slower because it parses Rust source.

### Compliance documentation (slower)

```bash
./scripts/validate/validate_compliance_docs.py
```

Checks that every framework defined in the `ComplianceFramework` enum (`crates/hardener-types/src/lib.rs`) appears in each documented framework table (`docs/architecture/architecture.md` and `docs/ROADMAP.md`) and in the prose lists of `README.md`, `SECURITY.md` and `CONTRIBUTING.md`, each anchored on one paragraph or list item and failing when the anchor is not found. The `FRAMEWORKS` array in `scripts/test/full-test-suite.sh` must match the enum exactly. It validates the framework list rather than per-control counts, because post-rework catalogues are plugin-declared and aggregated at runtime (static per-control counts are no longer meaningful here). Grouped with the slower checks.

### Cross-document facts

```bash
python3 scripts/validate/validate_cross_document_facts.py
```

Holds a fact stated in more than one document to the site that owns it. Each
registered fact names a canonical source, a callable taking the project root:
the tree, where the tree is the one that decides the fact, or one named
document, where a measurement does.

Its four failure arms are kept distinguishable rather than folded into one
generic mismatch: a number that drifted from its canonical source, a pattern
that matched nothing and so left the site unchecked rather than found clean,
a pattern that matched more than one place and so would depend on file order,
and a capture that was not an integer. Each is reported as its own error with
its own explanation.

A dated reading is never registered. A present-tense claim is expected to
still be true today, while a reading that names its own date or commit is
supposed to keep saying what it said, and registering one would fail the
check the moment the fact changed even though the reading would still be
correct history.

### Ignore rules

```bash
python3 scripts/validate/validate_gitignore.py
```

Checks that every path a document says is ignored still is, and that no file is
tracked and ignored at once without a registered reason.

Some of those claims are instructions rather than description. `docs/superpowers/`
and `.rust-sec-ci.toml` being ignored is the stated reason `git add -A` is safe
here, so a reader following that after a rule changed would put specifications
and a CI configuration into a release commit. The reverse state is quieter and
one file was already in it: git honours the index, so the rule does nothing while
every reader of `.gitignore` is told otherwise. Whether a rule is still *needed*
is not checked, because a stale rule matching nothing is harmless and nagging
about one gets a check turned off.

### Documented exception keys

```bash
python3 scripts/validate/validate_documented_exception_keys.py
```

Checks that every exception key `docs/reference/configuration.md` publishes
exists as a string literal in the plugins.

A key matching nothing is silence rather than an error: the exception never
fires and the host is hardened against a deviation its operator documented and
approved. The in-code tests pin the keys against themselves, so renaming a
constant and its test together leaves the reference promising a key that is
gone. It checks documentation against source only, so a key that exists and is
documented nowhere is not covered.

### Baseline sources

```bash
python3 scripts/validate/validate_baseline_sources.py
python3 scripts/validate/validate_baseline_sources.py --self-test
```

Holds `docs/reference/baseline-sources.md` to the baseline tables in the
plugins. Every kernel, SSH, PAM, service, permission, firewall and audit setting
must have exactly one row, its default, comparison and severity must be the
code's, and the row must say where the value came from, even if what it says is
that no source was recorded. A row for a setting the code no longer has fails
too, and so does a comparison the page's legend does not define. Each table on
the page opens with a `<!-- baseline-table: KEY -->` marker, which is how the
check finds it.

A new table of values fails as well. Any `const` or `static` in the plugin
sources that holds a slice or array of a struct the plugins define counts as a
table until the script reads it or names it in `NOT_BASELINE` with the reason
it holds no value. Values built inside a function, as the firewall's rules are,
or kept in tuples are not found this way, so a check written like that needs
its parser added by hand.

So `validate_all.py` fails until a changed default and its row agree, and until
a new check has a row with a stated source, which is the gap issue #189
reported. CI does not run it, so this holds for whoever runs it before a pull
request, as the checklist in CONTRIBUTING.md asks.

The page also lists, in four tables, the controls a host can pass without
doing what the control's own text asks. Each of those rows names the check, the
control the plugin maps it to and the control's RHEL 10 identifier. The mapped
control must sit in that check's own arm of the plugin's mapping function, the
RHEL 10 identifier must be what `profiles.rs` translates it to, and a quoted
baseline value must still be the code's. A plugin that stops mapping a control
therefore fails the row, even while `profiles.rs` still holds the identifier,
and in a row that names several checks each one must still map its own part. A
row for a check that ranks its switched-off value as the strictest fails once
the check's comparison stops being plain *at most*, so the row goes when the
defect does.

README.md is held too, on three points: the baseline values its "Where the
default values come from" section and its Pass limitation quote must be the
code's, and the sentence in "Compliance frameworks" saying a Pass is not always
everything a control asks must still be there while the report generator
decides Pass on findings alone. That last condition reads the first three arms
of the generator's status chain, Fail, Manual Review and Pass, so a change that
sends partly measured controls to Manual Review fails it and asks for the
sentence to be read again.

What the guides say is not checked. Their values are quoted with a version and
the date they were read, and only a person reading a new release can tell
whether one moved.

### Version locations

```bash
python3 scripts/validate/validate_version_locations.py
```

Checks that every file stating the **current** version agrees with `Cargo.toml`,
and fails any tracked file carrying a current-version marker that is not
registered.

`release.sh --verify` reads seven such files; this reads thirteen. Historical
mentions, changelog headings and older debian stanzas are silent by design,
since they are supposed to keep saying what they say after a bump. It overlaps
Doc sync targets above and does not replace it: that check asks whether the
updater's target list is honest, this one asks whether the versions themselves
agree.

### Colour contrast

```bash
python3 scripts/validate/validate_contrast.py
```

Checks that every foreground and background pair `crates/hardener-ui/styles.css`
declares **together in one rule** clears WCAG AA, across all seven themes.

Translucent fills are composited rather than skipped. An `rgba()` background has
no one colour until it lands on an ancestor, so each is weighed over every
opaque `--bg-*` surface the theme declares and scored on the best of those
ratios, which keeps a failure a fact whatever the real ancestor turns out to be.

It deliberately does not weigh every token against every surface. The ceiling
follows directly from the scope. A pair the stylesheet never states in one rule is
unchecked, and text whose background comes from an ancestor is not reached by a
static parse at all. See
[theming.md](../design/theming.md) for what a new theme owes it.

### Test counts

```bash
python3 scripts/validate/validate_test_counts.py
```

Checks the test-count figures in `docs/reference/evidence-ledger.md` against the
tree, without running cargo.

Counts a `grep` can reproduce are reproduced from the command the ledger states
beside each reading. The rest are pinned to each other by identities the ledger
asserts in prose, so a figure edited alone fails even though nothing about it was
measured: the gap between annotations and executions **is** the `#[ignore]`d
count, and the `cargo test` totals **are** the nextest totals plus the doctests.

**Its cross-document scope is a hand-maintained list and is the thing to know
about it.** `CROSS_DOCUMENT_SITES` names `README.md` and `scripts/README.md`, so
a count stated as current in any other tracked document is read by nothing.
Dated readings are exempt on purpose, and that exemption is why the list cannot
simply be widened to the whole corpus: a reading naming its own commit is
supposed to keep saying what it says.

### Readiness tooling

```bash
bash scripts/test/test-readiness-summary.sh
```

The second shell check `validate_all.py` runs, unprivileged and in about a
second. It covers two properties of the root-only readiness batch in
`scripts/test/release-readiness-root.sh`: a row a `--only` run did not exercise
is carried from the previous summary and marked, but a carried PASS never counts
toward the exit code, and every suite log names the binary it exercised. It
extracts the functions it tests from the real script rather than copying them.

### Version consistency

```bash
./scripts/release/release.sh --verify
```

Compares the workspace version in `Cargo.toml` against
`docs/architecture/architecture.md`, `packaging/assets/hardener.1`,
`src-tauri/tauri.conf.json`, the RPM spec, `packaging/debian/changelog` and the
`**Current Version**` line of `docs/NEXT.md`. `PKGBUILD` and `.SRCINFO` are
outside its reach on purpose, because they track the published AUR package. Also
invoked by `validate_all.py`, as its first entry.

**Last Updated**: 2026-12-24
