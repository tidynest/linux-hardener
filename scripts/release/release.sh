#!/usr/bin/env bash
# Release script for Linux Hardener
# Usage: ./scripts/release/release.sh [patch|minor|major] [--dry-run] [--no-push]
#        ./scripts/release/release.sh --verify
#
# The release checklist requires --no-push: the G1-G8 gates are read AT the
# tagged commit, and a tag that is already published cannot be gated, only
# retracted. Run --help for the full option list.

set -euo pipefail

# Resolve the repository root (this script lives in scripts/release/) and run
# from there: every path below (Cargo.toml, docs/, packaging/assets/, git adds) is
# repo-relative.
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

# Colours for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Colour

# Default values
DRY_RUN=false
BUMP_TYPE=""
VERIFY_ONLY=false
NO_PUSH=false

# Function to verify all version references match
verify_versions() {
    echo -e "${BLUE}Verifying version consistency...${NC}"

    # Get version from Cargo.toml workspace.package
    local cargo_version
    cargo_version=$(grep -A1 '^\[workspace\.package\]' Cargo.toml | grep 'version' | sed 's/.*"\(.*\)".*/\1/')

    local all_match=true
    local mismatches=()

    # Check docs/architecture/architecture.md
    if [[ -f "docs/architecture/architecture.md" ]]; then
        local arch_version
        arch_version=$(grep '^\*\*Version:\*\*' docs/architecture/architecture.md | sed 's/.*\*\* \([0-9]\+\.[0-9]\+\.[0-9]\+\).*/\1/' || echo "NOT_FOUND")
        if [[ "$arch_version" != "$cargo_version" ]]; then
            all_match=false
            mismatches+=("docs/architecture/architecture.md: $arch_version")
        fi
    fi

    # Check packaging/assets/hardener.1 (.TH header)
    if [[ -f "packaging/assets/hardener.1" ]]; then
        local man_version
        man_version=$(grep '^\.\s*TH' packaging/assets/hardener.1 | sed 's/.*"\([0-9]\+\.[0-9]\+\.[0-9]\+\)".*/\1/' || echo "NOT_FOUND")
        if [[ "$man_version" != "$cargo_version" ]]; then
            all_match=false
            mismatches+=("packaging/assets/hardener.1: $man_version")
        fi
    fi

    # Check src-tauri/tauri.conf.json
    if [[ -f "src-tauri/tauri.conf.json" ]]; then
        local tauri_version
        tauri_version=$(grep '"version"' src-tauri/tauri.conf.json | head -1 | sed 's/.*"\([0-9]\+\.[0-9]\+\.[0-9]\+\)".*/\1/' || echo "NOT_FOUND")
        if [[ "$tauri_version" != "$cargo_version" ]]; then
            all_match=false
            mismatches+=("src-tauri/tauri.conf.json: $tauri_version")
        fi
    fi

    # The three packaging version strings step 3d writes. Read back here so
    # --verify covers what the release owns end to end; PKGBUILD and
    # .SRCINFO stay out on purpose (they track the published AUR package,
    # not the workspace version).
    if [[ -f "packaging/linux-hardener.spec" ]]; then
        local spec_version
        spec_version=$(grep -m1 '^Version:' packaging/linux-hardener.spec | sed 's/^[^0-9]*\([0-9]\+\.[0-9]\+\.[0-9]\+\).*$/\1/' || echo "NOT_FOUND")
        if [[ "$spec_version" != "$cargo_version" ]]; then
            all_match=false
            mismatches+=("packaging/linux-hardener.spec: $spec_version")
        fi
    fi
    if [[ -f "packaging/debian/changelog" ]]; then
        local debian_version
        debian_version=$(sed -n 's/^linux-hardener (\([0-9]\+\.[0-9]\+\.[0-9]\+\)-[0-9]\+.*$/\1/p' packaging/debian/changelog | head -1)
        if [[ -z "$debian_version" ]]; then
            debian_version="NOT_FOUND"
        fi
        if [[ "$debian_version" != "$cargo_version" ]]; then
            all_match=false
            mismatches+=("packaging/debian/changelog: $debian_version")
        fi
    fi
    if [[ -f "docs/NEXT.md" ]]; then
        local next_version
        next_version=$(sed -n 's/.*\*\*Current Version\*\*: \([0-9]\+\.[0-9]\+\.[0-9]\+\).*/\1/p' docs/NEXT.md | head -1)
        if [[ -z "$next_version" ]]; then
            next_version="NOT_FOUND"
        fi
        if [[ "$next_version" != "$cargo_version" ]]; then
            all_match=false
            mismatches+=("docs/NEXT.md: $next_version")
        fi
    fi

    # Report results
    echo -e "  Cargo.toml (workspace): ${GREEN}${cargo_version}${NC}"

    if $all_match; then
        echo -e "  architecture.md:        ${GREEN}${cargo_version}${NC}"
        echo -e "  packaging/assets/hardener.1:        ${GREEN}${cargo_version}${NC}"
        echo -e "  tauri.conf.json:        ${GREEN}${cargo_version}${NC}"
        echo -e "  linux-hardener.spec:    ${GREEN}${cargo_version}${NC}"
        echo -e "  debian/changelog:       ${GREEN}${cargo_version}${NC}"
        echo -e "  docs/NEXT.md:           ${GREEN}${cargo_version}${NC}"
        echo -e "\n${GREEN}✓ All version references match${NC}"
        return 0
    else
        for mismatch in "${mismatches[@]}"; do
            echo -e "  ${RED}✗ ${mismatch}${NC}"
        done
        echo -e "\n${RED}Version mismatch detected!${NC}"
        echo "Run './scripts/release/release.sh patch|minor|major' to synchronise versions."
        return 1
    fi
}

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        patch|minor|major)
            BUMP_TYPE="$1"
            shift
            ;;
        --dry-run)
            DRY_RUN=true
            shift
            ;;
        --verify)
            VERIFY_ONLY=true
            shift
            ;;
        --no-push)
            NO_PUSH=true
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [patch|minor|major] [--dry-run] [--no-push]"
            echo "       $0 --verify"
            echo ""
            echo "Arguments:"
            echo "  patch     Bump patch version (0.1.0 -> 0.1.1)"
            echo "  minor     Bump minor version (0.1.0 -> 0.2.0)"
            echo "  major     Bump major version (0.1.0 -> 1.0.0)"
            echo ""
            echo "Options:"
            echo "  --verify   Check that all version references match (no changes)"
            echo "  --dry-run  Show what would be done without making changes"
            echo "  --no-push  Bump, commit and tag locally, then stop and print the"
            echo "             push commands. Required by the release checklist: the"
            echo "             G1-G8 gates are read AT the tagged commit, and a tag"
            echo "             that is already published cannot be gated, only"
            echo "             retracted."
            echo "  -h, --help Show this help message"
            exit 0
            ;;
        *)
            echo -e "${RED}Unknown argument: $1${NC}"
            exit 1
            ;;
    esac
done

# Handle --verify mode
if $VERIFY_ONLY; then
    verify_versions
    exit $?
fi

# Validate bump type
if [[ -z "$BUMP_TYPE" ]]; then
    echo -e "${RED}Error: Please specify version bump type (patch, minor, or major)${NC}"
    echo "Usage: $0 [patch|minor|major] [--dry-run] [--no-push]"
    echo "       $0 --verify"
    exit 1
fi

# Check we're on main or master branch
CURRENT_BRANCH=$(git rev-parse --abbrev-ref HEAD)
if [[ "$CURRENT_BRANCH" != "main" && "$CURRENT_BRANCH" != "master" ]]; then
    echo -e "${RED}Error: Releases must be created from main or master branch${NC}"
    echo "Current branch: $CURRENT_BRANCH"
    exit 1
fi

# Check for uncommitted changes
if [[ -n $(git status --porcelain) ]]; then
    echo -e "${RED}Error: Working directory has uncommitted changes${NC}"
    echo "Please commit or stash your changes before releasing."
    exit 1
fi

# Get current version from Cargo.toml
CURRENT_VERSION=$(grep -m1 'version = "' Cargo.toml | sed 's/.*"\(.*\)".*/\1/')
echo -e "${BLUE}Current version: ${CURRENT_VERSION}${NC}"

# Calculate new version
IFS='.' read -ra VERSION_PARTS <<< "$CURRENT_VERSION"
MAJOR=${VERSION_PARTS[0]}
MINOR=${VERSION_PARTS[1]}
PATCH=${VERSION_PARTS[2]}

case $BUMP_TYPE in
    major)
        MAJOR=$((MAJOR + 1))
        MINOR=0
        PATCH=0
        ;;
    minor)
        MINOR=$((MINOR + 1))
        PATCH=0
        ;;
    patch)
        PATCH=$((PATCH + 1))
        ;;
esac

NEW_VERSION="${MAJOR}.${MINOR}.${PATCH}"
echo -e "${GREEN}New version: ${NEW_VERSION}${NC}"

if $DRY_RUN; then
    echo -e "\n${YELLOW}=== DRY RUN - No changes will be made ===${NC}\n"
fi

# Step 1: Run tests (and capture test counts for the release markers)
#
# TWO counts, because the tree publishes two and they are not the same number.
# `cargo test --workspace` includes doctests; `cargo nextest run --workspace`
# does not. The evidence ledger records both, beside the command that produces
# each, and forbids deriving one from the other.
#
# The README line step 3c rewrites is labelled "Rust workspace (cargo nextest
# run --workspace)", so it needs NEXTEST_COUNT. Feeding it TEST_COUNT publishes
# a figure no reader can reproduce with the command printed next to it, which is
# what the v1.6.0 attempt on 2026-08-28 did: it wrote 2300, the cargo test
# total, into a line naming nextest, which reports 2294. Nothing caught it
# before the tag except validate_test_counts afterwards.
echo -e "\n${BLUE}Step 1: Running tests...${NC}"
TEST_COUNT=0
NEXTEST_COUNT=0
if $DRY_RUN; then
    echo "Would run: cargo test --workspace"
    echo "Would run: cargo nextest run --workspace"
    TEST_COUNT="(dry-run)"
    NEXTEST_COUNT="(dry-run)"
else
    TEST_OUTPUT=$(cargo test --workspace 2>&1)
    echo "$TEST_OUTPUT"
    # Extract total test count from "test result:" lines
    TEST_COUNT=$(echo "$TEST_OUTPUT" | grep -E "^test result:" | awk '{sum += $4} END {print sum}')
    echo -e "\n${GREEN}Total tests passed: ${TEST_COUNT}${NC}"

    echo -e "\n${BLUE}Step 1b: Measuring the nextest figure the README quotes...${NC}"
    if ! command -v cargo-nextest > /dev/null 2>&1; then
        echo -e "${RED}Error: cargo-nextest is not installed.${NC}"
        echo "The README quotes 'cargo nextest run --workspace' beside its"
        echo "figure, so the release must measure it rather than substitute"
        echo "the cargo test total. Install it, or correct the README label."
        exit 1
    fi
    NEXTEST_OUTPUT=$(cargo nextest run --workspace 2>&1)
    NEXTEST_COUNT=$(echo "$NEXTEST_OUTPUT" |
        grep -oE '[0-9]+ (tests? )?passed' | grep -oE '^[0-9]+' | tail -1)
    echo -e "${GREEN}Nextest passed: ${NEXTEST_COUNT}${NC}"

    # Catches a swapped variable, the one mistake this split invites. nextest
    # skips doctests, so its total can never exceed cargo test's.
    if [[ ! "$NEXTEST_COUNT" =~ ^[0-9]+$ ]] || (( NEXTEST_COUNT > TEST_COUNT )); then
        echo -e "${RED}Error: nextest reported '${NEXTEST_COUNT}' against" \
                "cargo test's '${TEST_COUNT}'.${NC}"
        echo "nextest runs no doctests, so its total must be the smaller one."
        echo "Either the parse above broke or the two were swapped."
        exit 1
    fi
fi

# Step 2: Run clippy
echo -e "\n${BLUE}Step 2: Running clippy...${NC}"
if $DRY_RUN; then
    echo "Would run: cargo clippy --workspace"
else
    cargo clippy --workspace || true  # Don't fail on warnings
fi

# Step 2b: Auto-update documentation
echo -e "\n${BLUE}Step 2b: Auto-updating documentation...${NC}"
VALIDATE_DIR="${REPO_ROOT}/scripts/validate"
if [[ -f "${VALIDATE_DIR}/update_all_docs.py" ]]; then
    if $DRY_RUN; then
        echo "Would run: python3 ${VALIDATE_DIR}/update_all_docs.py --apply"
        python3 "${VALIDATE_DIR}/update_all_docs.py" || true
    else
        python3 "${VALIDATE_DIR}/update_all_docs.py" --apply || true
    fi
else
    echo -e "${YELLOW}Warning: update_all_docs.py not found, skipping auto-update${NC}"
fi

# Step 2c: Validate documentation
echo -e "\n${BLUE}Step 2c: Validating documentation...${NC}"
if [[ -f "${VALIDATE_DIR}/validate_all.py" ]]; then
    if ! python3 "${VALIDATE_DIR}/validate_all.py" --quick; then
        echo -e "\n${YELLOW}Warning: Some documentation validations failed.${NC}"
        echo "These may require manual fixes before release."
        read -p "Continue with release anyway? (y/N) " -n 1 -r
        echo
        if [[ ! $REPLY =~ ^[Yy]$ ]]; then
            echo -e "${RED}Release aborted.${NC}"
            exit 1
        fi
    fi
else
    echo -e "${YELLOW}Warning: validate_all.py not found, skipping validation${NC}"
fi

# Step 3: Update version in Cargo.toml (workspace.package.version)
echo -e "\n${BLUE}Step 3: Updating version in Cargo.toml...${NC}"
if $DRY_RUN; then
    echo "Would update workspace version from ${CURRENT_VERSION} to ${NEW_VERSION}"
else
    # Update the workspace.package version (not a top-level version)
    sed -i "s/^\[workspace\.package\]$/[workspace.package]\nVERSION_MARKER/" Cargo.toml
    sed -i "/VERSION_MARKER/{n;s/version = \"${CURRENT_VERSION}\"/version = \"${NEW_VERSION}\"/}" Cargo.toml
    sed -i "/VERSION_MARKER/d" Cargo.toml
fi

# Step 3b: Update version in documentation files
echo -e "\n${BLUE}Step 3b: Updating version in documentation...${NC}"
# The `**Version**` markers belong to update_all_docs.py, which reads the number
# out of Cargo.toml. Step 2b already ran it, but that was before step 3 bumped
# Cargo.toml, so it wrote the version being replaced and a release left
# README.md and docs/reference/data-flow.md one version behind. Step 2c could
# not report it either: it validates before the bump, when the old number is
# still the right answer, so the only check able to see the problem ran at the
# only moment it could not. The hand-rolled sed this replaces covered
# architecture.md alone, which is exactly why that one file stayed correct while
# the other two drifted.
if [[ ! -f "${VALIDATE_DIR}/update_all_docs.py" ]]; then
    echo -e "  ${RED}Error: update_all_docs.py not found; version markers would be left behind${NC}"
    exit 1
fi
if $DRY_RUN; then
    python3 "${VALIDATE_DIR}/update_all_docs.py" || true
else
    python3 "${VALIDATE_DIR}/update_all_docs.py" --apply || true
fi

# Asserted rather than assumed, because the updater reports success for a target
# whose pattern matched nothing, which is how a step was believed for months
# while doing nothing. The list is imported from the updater rather than
# restated, so a target added there is covered here without a second list to
# keep in step. The expected number is whatever Cargo.toml holds at this point
# in the run, which is the new version in a real run and the current one in a
# rehearsal, so both modes assert the same property and a voided pattern fails
# the rehearsal too.
python3 - "${VALIDATE_DIR}" <<'PYEOF' || exit 1
import re, sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from update_all_docs import VERSION_REFERENCE_TARGETS

source = Path("Cargo.toml").read_text()
match = re.search(r'^\[workspace\.package\](?:.|\n)*?^version = "([^"]+)"', source, re.M)
if match is None:
    sys.exit("  Cargo.toml: could not read the workspace version")
version = match.group(1)

for name, pattern in VERSION_REFERENCE_TARGETS:
    path = Path(name)
    text = path.read_text()
    updated, hits = re.subn(pattern, rf'\g<1>{version}', text)
    if hits == 0:
        sys.exit(f"  {name}: no version marker matched /{pattern}/; update_all_docs.py and this step disagree")
    if updated != text:
        sys.exit(f"  {name}: version marker is behind the workspace version {version}")
print(f"  Verified {len(VERSION_REFERENCE_TARGETS)} version marker(s) at {version}")
PYEOF

# Update man page version in .TH header
if [[ -f "packaging/assets/hardener.1" ]]; then
    if $DRY_RUN; then
        echo "Would update version in packaging/assets/hardener.1"
    else
        sed -i "s/^\(\.TH HARDENER 1 \"[^\"]*\" \"\)[0-9]\+\.[0-9]\+\.[0-9]\+/\1${NEW_VERSION}/" "packaging/assets/hardener.1"
        echo "  Updated packaging/assets/hardener.1"
    fi
fi

# Update Tauri desktop app version
if [[ -f "src-tauri/tauri.conf.json" ]]; then
    if $DRY_RUN; then
        echo "Would update version in src-tauri/tauri.conf.json"
    else
        sed -i "s/\"version\": \"[0-9]\+\.[0-9]\+\.[0-9]\+\"/\"version\": \"${NEW_VERSION}\"/" "src-tauri/tauri.conf.json"
        echo "  Updated src-tauri/tauri.conf.json"
    fi
fi

# Step 3c: Update the test count and the badges that track a released number
echo -e "\n${BLUE}Step 3c: Updating test count and version badges...${NC}"
if $DRY_RUN || [[ "$NEXTEST_COUNT" =~ ^[0-9]+$ ]]; then
    # Asserts on the match count rather than trusting the substitution.
    # This step used to `sed` for a "Total Tests:" line that README.md
    # stopped having in ea1a0c4, so it matched nothing, exited 0 and
    # printed a success it had not achieved. The count silently fell 86
    # tests behind across several releases. A rewrite that finds nothing
    # is now a failure, which is the whole point of running it.
    #
    # The dry run asserts the same targets and writes nothing, because the
    # step that can abort a release was the one step a rehearsal never
    # reached. 9b49fe1 made the README badge status-only, voiding a target
    # this step still required, and no dry run could report it: the failure
    # would first have appeared in a real run, after four files had already
    # been rewritten.
    RELEASE_MODE="write"
    $DRY_RUN && RELEASE_MODE="check"
    # NEXTEST_COUNT, not TEST_COUNT: every target below sits beside the words
    # "cargo nextest run --workspace", in the README line and in the tests
    # badge the same block renders. See step 1's comment.
    python3 - "$NEXTEST_COUNT" "$RELEASE_MODE" "$NEW_VERSION" <<'PYEOF' || exit 1
import re, sys
from pathlib import Path

count, mode, version = sys.argv[1], sys.argv[2], sys.argv[3]
# `scripts/badges/generate.js` is the source `validate_badges.py` compares the
# committed SVG against, so the declaration and the rendering move together or
# the next validation run fails on a badge this step just desynchronised. The
# `version` badge is cross-checked against `Cargo.toml`, which step 3 has just
# bumped, so leaving it alone is what desynchronises it.
#
# The `aur` badge deliberately stays put: it tracks the version actually
# published, which is `packaging/PKGBUILD`, and that is bumped by hand. Until
# that bump, validate_version_locations.py fails on PKGBUILD and .SRCINFO,
# which is the AUR step still being owed; validate_badges.py fails only after
# PKGBUILD moves and before the aur badge pair does.
#
# ponytail: the SVG text is rewritten in place rather than regenerated, because
# `scripts/badges/node_modules` is gitignored and a release must not need the
# network. The ceiling is that `width` and `textLength` stay as generated, so a
# version string of a different length renders slightly off; regenerate with
# `npm --prefix scripts/badges install && npm --prefix scripts/badges run build`
# when that day comes.
targets = [
    # `[^:\n]*` tolerates the command the README now names beside the figure,
    # "Rust workspace (cargo nextest run --workspace):". The label gained that
    # parenthetical on 2026-08-12 and this pattern still wanted a bare colon, so
    # the first release attempt after it aborted here. Aborting is the designed
    # outcome and the reason the hit count is asserted at all; matching the label
    # loosely is what stops the same rewording costing a release next time.
    (Path("README.md"), r'(Rust workspace[^:\n]*:\s+)\d+( passed)', rf'\g<1>{count}\g<2>'),
    (Path("docs/assets/badges/tests.svg"), r'\d+\+', f'{count}+'),
    (Path("scripts/badges/generate.js"), r"(file: 'tests'.*?message: ')\d+\+", rf"\g<1>{count}+"),
    (Path("scripts/badges/generate.js"), r"(file: 'version'.*?message: ')[^']+", rf"\g<1>{version}"),
    (Path("docs/assets/badges/version.svg"), r'\d+\.\d+\.\d+', version),
]
total = 0
for path, pattern, replacement in targets:
    text = path.read_text()
    text, hits = re.subn(pattern, replacement, text)
    if hits == 0:
        sys.exit(f"  {path}: no release marker matched /{pattern}/; update release.sh")
    if mode == "write":
        path.write_text(text)
    total += hits
verb = "Would update" if mode == "check" else "Updated"
print(f"  {verb} {total} release marker(s): tests to {count}, version to {version}")
PYEOF
else
    echo -e "  ${RED}Error: could not determine test count from the suite output${NC}"
    exit 1
fi

# Step 3d: The packaging version strings that are pure version
echo -e "\n${BLUE}Step 3d: Updating the packaging version strings...${NC}"
# The three sites below were hand-edited at every release through v1.7.0,
# which is how a number can be right in nine files and wrong in the tenth:
# the spec's `Version:`, the debian stanza header and NEXT.md's marker hold
# nothing but the version, so the release owns them now. What is NOT here is
# deliberate: PKGBUILD and .SRCINFO are the authority for the aur badge and
# move only when the AUR package does, and the spec's `%changelog` stanza and
# the debian stanza's bullets are prose a human writes - the after-the-tag
# checklist item is where.
RELEASE_MODE="write"
$DRY_RUN && RELEASE_MODE="check"
STANZA_DATE=$(date -u '+%a, %d %b %Y %H:%M:%S +0000')
python3 - "$RELEASE_MODE" "$NEW_VERSION" "$STANZA_DATE" <<'PYEOF' || exit 1
import re, sys
from pathlib import Path

mode, version, stanza_date = sys.argv[1], sys.argv[2], sys.argv[3]

# The debian stanza's trailer names the maintainer; control is the one
# place the packaging already records it.
maintainer = None
for line in Path("packaging/debian/control").read_text().splitlines():
    if line.startswith("Maintainer:"):
        maintainer = line[len("Maintainer:"):].strip()
        break
if maintainer is None:
    sys.exit("  packaging/debian/control: no Maintainer line to sign the new stanza")

changed = []

# The spec's own Version: field. Rewritten in place; the %changelog stanza
# below it is prose and stays with the checklist.
spec = Path("packaging/linux-hardener.spec")
text, hits = re.subn(r'(?m)^(Version:\s*)[\d.]+', rf'\g<1>{version}', spec.read_text())
if hits != 1:
    sys.exit(f"  {spec}: expected exactly one Version: field, matched {hits}")
changed.append(f"{spec}: Version -> {version}")

# NEXT.md's marker: the leading number only. The parenthetical after it is
# prose about what PKGBUILD holds, and that is the checklist's, not a sed's.
nextmd = Path("docs/NEXT.md")
next_text, next_hits = re.subn(
    r'(\*\*Current Version\*\*:\s*)[\d.]+', rf'\g<1>{version}', nextmd.read_text()
)
if next_hits != 1:
    sys.exit(f"  {nextmd}: expected exactly one Current Version marker, matched {next_hits}")
changed.append(f"{nextmd}: marker -> {version}")

# The debian changelog is append-only history: a new release adds a new top
# stanza rather than editing the old one, because rewriting the previous
# stanza's version would falsify what shipped. The header and trailer are
# mechanical; the bullets are the checklist's. A retry after an unwind finds
# the stanza already inserted and leaves it be.
changelog = Path("packaging/debian/changelog")
body = changelog.read_text()
top = re.match(r'linux-hardener \(([\d.]+)-\d+\)', body)
if top is None:
    sys.exit(f"  {changelog}: no top stanza header to read")
inserted = False
if top.group(1) == version:
    print(f"  {changelog}: top stanza already {version}; left as is")
else:
    stanza = (
        f"linux-hardener ({version}-1) unstable; urgency=medium\n"
        f"\n"
        f"  * TODO: the {version} release notes, mirroring CHANGELOG.md's\n"
        f"    [{version}] section. Fill in before packaging; this is the\n"
        f"    after-the-tag checklist item.\n"
        f"\n"
        f" -- {maintainer}  {stanza_date}\n"
        f"\n"
    )
    body = stanza + body
    inserted = True
    changed.append(f"{changelog}: new {version}-1 stanza header (bullets are a TODO)")

if mode == "write":
    spec.write_text(text)
    nextmd.write_text(next_text)
    if inserted:
        changelog.write_text(body)
verb = "Would update" if mode == "check" else "Updated"
for line in changed:
    print(f"  {verb}: {line}")
PYEOF

# Step 4: Update CHANGELOG.md
echo -e "\n${BLUE}Step 4: Updating CHANGELOG.md...${NC}"
TODAY=$(date +%Y-%m-%d)
if $DRY_RUN; then
    echo "Would update CHANGELOG.md with version ${NEW_VERSION} dated ${TODAY}"
else
    # Replace [Unreleased] with new version section
    sed -i "s/## \[Unreleased\]/## [Unreleased]\n\n## [${NEW_VERSION}] - ${TODAY}/" CHANGELOG.md
fi

# Step 5: Update Cargo.lock
echo -e "\n${BLUE}Step 5: Updating Cargo.lock...${NC}"
if $DRY_RUN; then
    echo "Would run: cargo update --workspace"
else
    cargo update --workspace
fi

# Step 6: Commit version bump
echo -e "\n${BLUE}Step 6: Creating version bump commit...${NC}"
if $DRY_RUN; then
    echo "Would commit with message: chore(release): bump version to ${NEW_VERSION}"
else
    # Add all potentially modified documentation files
    git add Cargo.toml Cargo.lock CHANGELOG.md README.md SECURITY.md CONTRIBUTING.md
    git add docs/ 2>/dev/null || true
    git add scripts/README.md 2>/dev/null || true
    git add packaging/assets/hardener.1 2>/dev/null || true
    git add src-tauri/tauri.conf.json 2>/dev/null || true
    # Step 3c writes three files and `git add docs/` above catches only two of
    # them. The third, the generator, lives under scripts/.
    git add scripts/badges/generate.js 2>/dev/null || true
    # Step 3d's packaging sites: docs/NEXT.md is already caught by
    # `git add docs/` above; the spec and the debian changelog are not.
    git add packaging/linux-hardener.spec packaging/debian/changelog 2>/dev/null || true

    # Anything still unstaged is a file this release wrote and did not stage.
    #
    # Step 0 refused to start on a dirty tree, so there is nothing else it could
    # be. Without this the v1.6.0 attempt on 2026-08-28 tagged a commit carrying
    # the two badge SVGs at 1.6.0 and 2300+ while the generator beside them
    # still said 1.5.1 and 1400+; validate_badges.py compares exactly that pair,
    # so the tag failed validation and regenerating would have reverted both
    # badges. Listing the missing path fixes that instance. This makes the whole
    # class loud: a future step that writes a file nobody remembered to add
    # stops the release here rather than at the next validation run, or at a
    # reader wondering why the badges went backwards.
    unstaged=$(git diff --name-only)
    if [[ -n "$unstaged" ]]; then
        echo -e "${RED}Error: the release wrote files it did not stage:${NC}"
        echo "$unstaged" | sed 's/^/  /'
        echo ""
        echo "Add them to the 'git add' list in step 6 of this script. Nothing"
        echo "has been committed or tagged, so there is nothing to unwind."
        exit 1
    fi

    git commit -m "chore(release): bump version to ${NEW_VERSION}"

    # Then repair the stamps this commit just staled, and fold the repair into
    # it rather than leaving a follow-up.
    #
    # validate_last_updated compares each "Last Updated" marker against
    # `git log -1` for that file, so editing SECURITY.md, architecture.md and
    # data-flow.md to carry the new version makes their own stamps stale the
    # moment the commit lands. Every previous release left that for a separate
    # "docs: stamp ..." commit, which is fine for ordinary work and not fine
    # here: it means checking out the tag and running validate_all reports a
    # failure. A release tag has to validate as it stands.
    #
    # The order matters and only works this way round. --fix reads the dates
    # from git, so it has to run AFTER the commit exists; amending then folds
    # the corrected stamps into that same commit, whose date they now name.
    if python3 scripts/validate/validate_last_updated.py --fix > /dev/null 2>&1; then
        echo "  Stamps already current."
    fi
    if [[ -n "$(git diff --name-only)" ]]; then
        echo "  Folding $(git diff --name-only | wc -l) repaired stamp(s) into the bump commit."
        git add -u
        git commit --amend --no-edit
    fi

    if ! python3 scripts/validate/validate_last_updated.py > /dev/null 2>&1; then
        echo -e "${RED}Error: stamps are still stale after the repair.${NC}"
        python3 scripts/validate/validate_last_updated.py 2>&1 | tail -20
        echo ""
        echo "The tag has not been created yet. Unwind with:"
        echo "  git reset --hard HEAD~1"
        exit 1
    fi
fi

# Step 7: Create tag
echo -e "\n${BLUE}Step 7: Creating git tag...${NC}"
TAG_NAME="v${NEW_VERSION}"
if $DRY_RUN; then
    echo "Would create tag: ${TAG_NAME}"
else
    git tag -a "${TAG_NAME}" -m "Release ${NEW_VERSION}"
fi

# Step 8: Push to remotes (both branches on both remotes)
#
# Skipped under --no-push, which is what the release checklist calls for. The
# G1-G8 release-readiness gates are read AT the tagged commit, and this script
# creates that commit; if it published in the same run, the gates could only
# ever run against a tag the world already has, and failing one would mean
# retracting a published tag rather than deleting a local one. git separates
# `tag` from `push` for exactly this reason.
echo -e "\n${BLUE}Step 8: Pushing to remotes...${NC}"
if $NO_PUSH; then
    echo -e "${YELLOW}Skipped: --no-push.${NC}"
    if $DRY_RUN; then
        echo "The bump commit and ${TAG_NAME} would exist locally, unpublished."
    else
        echo "The bump commit and ${TAG_NAME} exist locally and are not published."
    fi
    echo ""
    echo "Read G1 through G8 at ${TAG_NAME} now. Publish only once they pass:"
    echo ""
    echo "  git push origin ${CURRENT_BRANCH} && git push origin ${TAG_NAME}"
    echo "  git push gitlab ${CURRENT_BRANCH} && git push gitlab ${TAG_NAME}"
    echo ""
    echo "If a gate fails, undo the tag and the commit instead:"
    echo ""
    echo "  git tag -d ${TAG_NAME} && git reset --hard HEAD~1"
elif $DRY_RUN; then
    echo "Would push to all remotes and branches:"
    echo "  - origin/${CURRENT_BRANCH}"
    echo "  - origin/${TAG_NAME}"
    echo "  - gitlab/${CURRENT_BRANCH}"
    echo "  - gitlab/${TAG_NAME}"
else
    # `origin` carries two push URLs (GitHub and GitLab), so this reaches both.
    # The explicit `gitlab` push below is a no-op safety net for the case where
    # only one of the two URLs is configured.
    echo "Pushing to origin (GitHub)..."
    git push origin "${CURRENT_BRANCH}" || echo -e "${YELLOW}GitHub ${CURRENT_BRANCH} push failed${NC}"

    git push origin "${TAG_NAME}" || echo -e "${YELLOW}GitHub tag push failed${NC}"

    echo "Pushing to gitlab..."
    git push gitlab "${CURRENT_BRANCH}" || echo -e "${YELLOW}GitLab ${CURRENT_BRANCH} push failed${NC}"

    git push gitlab "${TAG_NAME}" || echo -e "${YELLOW}GitLab tag push failed${NC}"
fi

# Summary
echo -e "\n${GREEN}=== Release Summary ===${NC}"
echo -e "Version: ${CURRENT_VERSION} -> ${NEW_VERSION}"
echo -e "Tag: ${TAG_NAME}"
echo -e "Branch: ${CURRENT_BRANCH}"
if $NO_PUSH; then
    echo -e "Pushed: ${YELLOW}nothing, --no-push${NC}. ${TAG_NAME} is local only."
elif $DRY_RUN; then
    echo -e "Pushed: ${YELLOW}nothing, --dry-run${NC}."
else
    echo -e "Pushed: ${CURRENT_BRANCH} and ${TAG_NAME} to GitHub and GitLab"
fi

if $DRY_RUN; then
    echo -e "\n${YELLOW}This was a dry run. No changes were made.${NC}"
    echo "Run without --dry-run to perform the actual release."
elif $NO_PUSH; then
    echo -e "\n${GREEN}Release ${NEW_VERSION} prepared, not published.${NC}"
    echo ""
    echo "Next steps:"
    echo "1. Read G1 through G8 at ${TAG_NAME}, per docs/contributing/releasing.md"
    echo "2. Push the branch and the tag with the commands above, if they pass"
    echo "3. Then the manual after-the-tag set: packaging, AUR, badges, prose"
else
    echo -e "\n${GREEN}Release ${NEW_VERSION} complete!${NC}"
    echo ""
    echo "Next steps:"
    echo "1. Monitor CI pipelines on GitHub and GitLab"
    echo "2. Verify release assets are published correctly"
    echo "3. Update any external documentation if needed"
fi
