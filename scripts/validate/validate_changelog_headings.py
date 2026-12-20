#!/usr/bin/env python3
"""
Validates that no release entry in CHANGELOG.md repeats a change-type heading.

Keep a Changelog gives each release one section per change type. A second
`### Fixed` under the same `## [version]` is not a formatting quibble: the
entries under it are invisible to anyone reading the first one, a reader who
finds "the Fixed section" has no way to know there is another eighty lines
further down, and a release whose notes are cut from the file publishes the same
heading twice with its entries split between them on no principle at all.

It had happened four times and nobody noticed, because nothing looked. The
`[Unreleased]` block carried two `### Changed`, which is the one that would have
shipped; `[1.3.0]` carried Added, Changed and Fixed twice each; `[1.1.0]`
carried Fixed and Changed twice.

The comparison is on the exact heading text, which is deliberately narrow.
`[1.0.3]` writes `### Added (Testing Infrastructure)` beside `### Fixed (GUI
Tests)`, and those are two different sections rather than a duplicate pair, so
matching on a normalised prefix would fail a file that is doing nothing wrong.
The failure this exists to catch is the identical heading, twice.

Everything below the last release entry is ignored: the link-reference
definitions and the version-history summary carry no `###` headings, and a
future appendix that did should not be read as part of the release above it.

The second check reads those link definitions. Each `## [x.y.z]` heading is a
link when a `[x.y.z]: url` line defines it, and nothing wrote that line: the
definitions were last kept by hand on 2026-08-01, nine releases from 1.6.0 to
1.11.0 shipped without one, and `[Unreleased]` went on comparing against
v1.5.1. Which link a heading should carry comes from git's tags, not from the
file. A tagged release compares against the tagged release below it, or links
its own tag when it is the oldest; a heading with no tag carries no link,
because the URL would lead nowhere, which is what the six 0.x links and
`[1.0.0]`'s compare from `v0.3.3` did; `[Unreleased]` compares the newest tag
with HEAD. A clone with no tags fails rather than passing, because every
heading would read as untagged and the check would have nothing to compare.
"""

import re
import subprocess
import sys
from pathlib import Path

GREEN = "\033[0;32m"
RED = "\033[0;31m"
BLUE = "\033[0;34m"
NC = "\033[0m"

CHANGELOG = Path("CHANGELOG.md")
REPO = "https://github.com/tidynest/linux-hardener"
RELEASE = re.compile(r"^## (\[[^\]]+\].*)$", re.M)
HEADING_NAME = re.compile(r"^## \[([^\]]+)\]", re.M)
LINK = re.compile(r"^\[([^\]]+)\]:\s*(\S+)\s*$", re.M)
SECTION = re.compile(r"^### .+$")


def find_project_root() -> Path:
    current = Path.cwd()
    while current != current.parent:
        if (current / "Cargo.toml").exists():
            return current
        current = current.parent
    return Path.cwd()


def duplicate_headings(text: str) -> list[str]:
    """Every heading that appears more than once inside one release entry."""
    problems = []
    release = None
    seen: dict[str, int] = {}

    for number, line in enumerate(text.splitlines(), 1):
        if match := RELEASE.match(line):
            release = match.group(1)
            seen = {}
            continue
        if release is None or not SECTION.match(line):
            continue
        heading = line.strip()
        if heading in seen:
            problems.append(
                f"CHANGELOG.md:{number}: {release} repeats '{heading}', "
                f"first seen at line {seen[heading]}"
            )
        else:
            seen[heading] = number
    return problems


def release_tags(root: Path) -> set[str] | None:
    """The `v*` tags git knows, or None when git cannot answer."""
    result = subprocess.run(
        ["git", "tag", "--list", "v*"], cwd=root, capture_output=True, text=True
    )
    return set(result.stdout.split()) if result.returncode == 0 else None


def expected_links(headings: list[str], tags: set[str]) -> dict[str, str | None]:
    """The URL each heading should link to, or None where no tag exists."""
    tagged = [name for name in headings if f"v{name}" in tags]
    expected: dict[str, str | None] = dict.fromkeys(headings)
    for newer, older in zip(tagged, tagged[1:] + [None]):
        expected[newer] = (
            f"{REPO}/compare/v{older}...v{newer}"
            if older
            else f"{REPO}/releases/tag/v{newer}"
        )
    if "Unreleased" in expected and tagged:
        expected["Unreleased"] = f"{REPO}/compare/v{tagged[0]}...HEAD"
    return expected


def link_problems(text: str, tags: set[str]) -> list[str]:
    """Every heading whose link definition is missing, wrong or dead."""
    links = dict(LINK.findall(text))
    problems = []
    for name, want in expected_links(HEADING_NAME.findall(text), tags).items():
        have = links.get(name)
        if have == want:
            continue
        if want is None:
            problems.append(f"[{name}] links {have}, but there is no v{name} tag")
        elif have is None:
            problems.append(f"[{name}] has no link; add [{name}]: {want}")
        else:
            problems.append(f"[{name}] links {have}; expected {want}")
    return problems


def main() -> int:
    print(f"{BLUE}Validating CHANGELOG release headings...{NC}\n")
    root = find_project_root()
    path = root / CHANGELOG
    if not path.exists():
        print(f"  {RED}x{NC} {CHANGELOG} does not exist")
        return 1

    text = path.read_text()
    releases = len(RELEASE.findall(text))
    if releases == 0:
        print(f"  {RED}x{NC} {CHANGELOG} carries no '## [version]' entry to check")
        return 1

    problems = duplicate_headings(text)
    if problems:
        print(f"  {RED}Release entries with a repeated change-type heading:{NC}")
        for problem in problems:
            print(f"    {RED}x{NC} {problem}")
        print(
            f"\n{RED}{len(problems)} duplicate heading(s). Move the later "
            f"section's entries under the first heading and delete the "
            f"duplicate; nothing is dropped, so the file's lines should compare "
            f"equal as a multiset before and after.{NC}"
        )
        return 1

    print(f"  {GREEN}v{NC} All {releases} release entries carry each heading once")

    tags = release_tags(root)
    if not tags:
        print(
            f"  {RED}x{NC} git lists no v* tag, so no heading's link can be "
            f"checked; run 'git fetch --tags' and try again"
        )
        return 1
    problems = link_problems(text, tags)
    if problems:
        print(f"  {RED}Release headings whose link definition is wrong:{NC}")
        for problem in problems:
            print(f"    {RED}x{NC} {problem}")
        print(
            f"\n{RED}{len(problems)} link(s) to fix in the definitions at the "
            f"foot of {CHANGELOG}.{NC}"
        )
        return 1

    print(f"  {GREEN}v{NC} Every heading links to the tags git holds")
    print(f"\n{GREEN}CHANGELOG heading validation passed{NC}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
