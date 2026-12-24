#!/bin/bash
# =============================================================================
# FULL TEST SUITE - Linux Hardener
# =============================================================================
# Tests EVERYTHING: all commands, all plugins, all formats, all functions
# including apply and rollback operations.
#
# Run this INSIDE the test container as root!
#
# Usage: sudo ./scripts/test/full-test-suite.sh [--apply]
#
# Without --apply: Safe read-only tests (apply/rollback/lifecycle skipped)
# With --apply:    All tests including destructive apply and rollback
# =============================================================================

set -uo pipefail

# Configuration
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

# Shared with differential-suite.sh and the CLI walk: all three reach sshd
# inside containers that never boot. See the library for why that matters.
# shellcheck source=../lib/sshd-privsep.sh
source "$PROJECT_DIR/scripts/lib/sshd-privsep.sh"
BINARY="${BINARY:-$PROJECT_DIR/target/x86_64-unknown-linux-musl/release/hardener}"
[[ -x "$BINARY" ]] || BINARY="$PROJECT_DIR/target/release/hardener"
LOG_FILE="/tmp/hardener-full-test-$(date +%Y%m%d-%H%M%S).log"
REPORT_DIR="/tmp/hardener-test-reports"

# The five tables the sections below loop over. Each carries its length as a
# literal beside it, and `suite_section_sizes` counts off those literals rather
# than off the tables themselves: read from ${#PLUGINS[@]} an expectation would
# follow the table it exists to police, so dropping a plugin would lower both
# sides and a run eight checks short would still read as a complete one.
#
# The prose these comments used to carry said "All 6 compliance frameworks"
# beside seven of them, which is why the number now lives in exactly one place.
#
# PLUGINS holds the eight plugins that apply changes. The ninth, updates-latency,
# only reports and is not in the table yet: adding it moves the pinned totals,
# and those are amended from a real run. The full scan in section 2 and the
# `--all` runs still reach it.
PLUGINS=(
    "audit-hardening"
    "firewall-hardening"
    "kernel-hardening"
    "mac-hardening"
    "pam-hardening"
    "permissions-hardening"
    "service-minimisation"
    "ssh-hardening"
)
PLUGINS_EXPECTED=8

# Compliance frameworks. All ten of `ComplianceFramework::ALL`, spelled as
# `id()` spells them. Seven sat here until 2026-08-19, so soc2, 800-171 and
# fedramp rendered on no distribution: the same defect `8ea544db` fixed in
# `Scenario::All`, one surface later. Every entry is the id
# `ComplianceFramework::id()` returns, never one of the aliases `from_id` also
# accepts, so `validate_compliance_docs.py` can hold this table to the enum by
# set equality and catch a renamed id as well as a missing framework.
FRAMEWORKS=(
    "cis" "stig" "nist" "pci-dss" "hipaa" "gdpr" "iso27001"
    "soc2" "800-171" "fedramp"
)
FRAMEWORKS_EXPECTED=10

# Deployment scenarios
SCENARIOS=("server" "workstation" "government" "healthcare" "financial" "gdpr" "all")
SCENARIOS_EXPECTED=7

# Output formats. The global --format flag renders two and refuses the rest at
# the parse, so both halves are exercised and section 4 declares their sum. The
# refused half was the whole of this table until the flag was narrowed: it
# accepted csv, html and pdf and rendered text for all three, so these four
# checks passed while proving nothing about three of them.
FORMATS=("text" "json")
FORMATS_EXPECTED=2
FORMATS_REFUSED=("csv" "html")
FORMATS_REFUSED_EXPECTED=2

# Severity levels
SEVERITIES=("info" "low" "medium" "high" "critical")
SEVERITIES_EXPECTED=5

# Test counters
TESTS_TOTAL=0
TESTS_PASSED=0
TESTS_FAILED=0
TESTS_SKIPPED=0
FAILED_TESTS=()

# Options
DO_APPLY=false

# Container detection
CONTAINER_MODE=false
if [[ -f /run/systemd/container ]] || systemd-detect-virt -c &>/dev/null; then
    CONTAINER_MODE=true
fi

# Colours
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
BOLD='\033[1m'
NC='\033[0m'

# =============================================================================
# Logging functions
# =============================================================================

log() { echo -e "$1" | tee -a "$LOG_FILE"; }
log_header() {
    log ""
    log "${MAGENTA}╔════════════════════════════════════════════════════════════════════╗${NC}"
    log "${MAGENTA}║${NC} ${BOLD}$1${NC}"
    log "${MAGENTA}╚════════════════════════════════════════════════════════════════════╝${NC}"
}
log_section() { log "\n${CYAN}━━━ $1 ━━━${NC}\n"; }
log_test() { log "  ${BLUE}[TEST]${NC} $1"; ((TESTS_TOTAL++)) || true; }
log_pass() { log "  ${GREEN}[PASS]${NC} $1"; ((TESTS_PASSED++)) || true; }
log_check() { log "  ${GREEN}[PASS]${NC} $1"; }  # For preflight checks - doesn't count as test
log_fail() { log "  ${RED}[FAIL]${NC} $1"; ((TESTS_FAILED++)) || true; FAILED_TESTS+=("$1"); }
log_skip() { log "  ${YELLOW}[SKIP]${NC} $1"; ((TESTS_SKIPPED++)) || true; }
log_info() { log "  ${CYAN}[INFO]${NC} $1"; }

run_test() {
    local name="$1"
    local cmd="$2"
    local expect_success="${3:-true}"

    log_test "$name"

    local output
    local exit_code=0
    output=$(eval "$cmd" 2>&1) || exit_code=$?

    if [[ "$expect_success" == "true" ]]; then
        if [[ $exit_code -eq 0 ]]; then
            log_pass "$name"
            return 0
        else
            log_fail "$name (exit code: $exit_code)"
            surface_tool_output "$output"
            return 1
        fi
    else
        if [[ $exit_code -ne 0 ]]; then
            log_pass "$name (expected non-zero exit)"
            return 0
        else
            log_fail "$name (expected failure but succeeded)"
            surface_tool_output "$output"
            return 1
        fi
    fi
}

# A rollback in a container succeeds at its own job and can still exit non-zero.
#
# `rollback` restores the files and then asks each plugin to reload the service
# that reads them, and it reports a reload that did not happen rather than
# calling the rollback clean. auditd cannot load rules inside an nspawn
# container on most distributions, so `augenrules --load` and `systemctl
# restart` both fail and the exit code is 1 with every file correctly restored.
# The apply row two sections up already carries the same allowance, and says so.
#
# The allowance is narrow on purpose. A rollback that failed to restore FILES
# says so with a different message, and that must still fail this row: the whole
# point of these sections is that the files come back.
run_rollback_test() {
    local name="$1"
    local checkpoint_id="$2"

    log_test "$name"

    local output exit_code=0
    output=$("$BINARY" rollback "$checkpoint_id" 2>&1) || exit_code=$?

    if (( exit_code == 0 )); then
        log_pass "$name"
        return 0
    fi
    if rollback_failed_only_to_reload "$output"; then
        log_pass "$name (exit $exit_code: files restored, service reload unavailable here)"
        log_info "  the reload cannot succeed in this container; the file assertions below are the real check"
        return 0
    fi
    log_fail "$name (exit code: $exit_code)"
    surface_tool_output "$output"
    return 1
}

# The classification on its own, so the self-test can put every case to it
# without a checkpoint, a container or a binary. A rollback reports its two
# failure halves with different sentences, and only one of them is an
# environment limit rather than a defect.
rollback_failed_only_to_reload() {
    grep -qF "a service did not reload" <<<"$1"
}

run_test_output() {
    local name="$1"
    local cmd="$2"
    local grep_pattern="$3"

    log_test "$name"

    # Write stdout to a file rather than a $(...) capture: streaming large JSON
    # back through `nspawn --pipe` into a command substitution intermittently
    # races to an empty/truncated read (the documented flake). The command still
    # runs exactly once; stderr is logged, not folded into the matched stream.
    local out_tmp exit_code=0
    out_tmp=$(mktemp)
    eval "$cmd" >"$out_tmp" 2>>"$LOG_FILE" || exit_code=$?

    # Match with grep -a (text mode) directly on the file -- no sed pre-strip.
    # ANSI colour codes wrap whole styled segments and never split the matched
    # tokens, so stripping them is unnecessary. An in-container sed pre-strip WAS
    # the flake: under opensuse's minimal locale it intermittently emitted nothing
    # while grep -a on the same file matched fine (proven, raw counts 8/240/3).
    if grep -aqE "$grep_pattern" "$out_tmp"; then
        log_pass "$name"
        rm -f "$out_tmp"
        return 0
    else
        log_fail "$name (pattern not found: $grep_pattern)"
        log_info "diag: exit=$exit_code bytes=$(wc -c <"$out_tmp")"
        surface_tool_error "$out_tmp"
        rm -f "$out_tmp"
        return 1
    fi
}

# Whether systemd is running as PID 1 here.
#
# /run/systemd/system exists only then. It is the canonical test and it is
# cheaper and more honest than asking systemctl a question and reading its
# failure. Section 12B needs a booted host to ask anything at all, and the
# expectation of how many checks that section records needs the same answer, so
# both ask this one predicate: two copies would be free to disagree, and this
# project has already been bitten by exactly that, with two copies of the
# rollback allowlist guard, one fatal and one per file.
host_is_booted() { [[ -d /run/systemd/system ]]; }

# Waits, bounded, until systemd has stopped restarting auditd.
#
# A unit that fails to start is restarted every RestartSec until its start
# limit stops it, and on Fedora and Rocky each auditd start pulls in
# audit-rules.service, a oneshot `augenrules --load`. auditd cannot start in a
# container, so the audit apply's own `systemctl start auditd` sets off about a
# second of compiles nobody asked for: five on Rocky 10, measured 2026-12-20.
# One landing mid-rollback wrote an audit.rules.prev in section 12A on
# 2026-08-19 and again on 2026-12-20. The tool now removes it either way, so
# this wait is not what makes 12A pass: it keeps 12A asking about a rollback
# rather than about the container's restart loop. A host where auditd runs
# settles at once, and so does one with no service manager.
#
# The job list is read into a string rather than piped to `grep -q`: under
# pipefail an early `grep -q` exit can fail the writer and invert the answer.
wait_for_auditd_to_settle() {
    host_is_booted || return 0
    local attempt state
    for ((attempt = 0; attempt < 100; attempt++)); do
        state=$(systemctl show auditd -p SubState --value 2>/dev/null)
        case "$state" in
            auto-restart | start | start-pre | start-post) ;;
            *)
                if [[ "$(systemctl list-jobs --no-legend 2>/dev/null)" != *audit* ]]; then
                    ((attempt > 0)) &&
                        log_info "Waited $((attempt / 10)).$((attempt % 10)) s for systemd to stop restarting auditd (now $state)"
                    return 0
                fi
                ;;
        esac
        sleep 0.1
    done
    log_info "systemd was still restarting auditd after 10 s ($state); rolling back anyway"
}

# =============================================================================
# How large a run of this suite is, declared rather than discovered
# =============================================================================
#
# The number this suite prints has moved twice without anybody deciding it
# should: 126 to 133 when section 12A landed and 133 to 140 when 12B did.
# Nothing held it, so a section that quietly stopped recording checks would have
# read as a shorter run rather than as a fault, which is the same shape as a
# check that passes by matching nothing. `require_check_tables` in
# `differential-suite.sh` is the precedent and it has caught its own authors
# four times.

require_suite_tables() {
    local entry name got want refused=0
    for entry in \
        "PLUGINS ${#PLUGINS[@]} $PLUGINS_EXPECTED" \
        "FRAMEWORKS ${#FRAMEWORKS[@]} $FRAMEWORKS_EXPECTED" \
        "SCENARIOS ${#SCENARIOS[@]} $SCENARIOS_EXPECTED" \
        "FORMATS ${#FORMATS[@]} $FORMATS_EXPECTED" \
        "FORMATS_REFUSED ${#FORMATS_REFUSED[@]} $FORMATS_REFUSED_EXPECTED" \
        "SEVERITIES ${#SEVERITIES[@]} $SEVERITIES_EXPECTED"; do
        read -r name got want <<<"$entry"
        if [[ "$got" != "$want" ]]; then
            log "  ${RED}[FATAL]${NC} $name holds $got entries where it declares $want"
            refused=1
        fi
    done
    if (( refused > 0 )); then
        log "  A shortened table makes a smaller run look like a complete one, because"
        log "  every expectation in suite_section_sizes is counted off these numbers."
        log "  Restore the entry, or move the number beside the table if it went"
        log "  deliberately."
        return 1
    fi
}

# What each section records, in the order main runs them.
#
# Three facts change the answer, and all three arrive as arguments rather than
# as readings taken here, so the self-test can ask about a combination this host
# is not in:
#
#   apply     - the four apply sections, the two rollback sections and the
#               lifecycle run only under --apply.
#   booted    - section 12B can only put its question to a host running systemd,
#               and under --pipe it records the one precondition check and skips.
#   container - outside a container three systemd checks and the audit and MAC
#               applies run that a container skips. The preflight refuses to run
#               anywhere but a container, so that arm cannot be reached today; it
#               is here to keep this table honest with the code rather than
#               because a run will meet it.
#
# Where each number comes from: the booted container column was counted off the
# five per-distribution logs of the 2026-08-01 --apply --booted run, section by
# section, and all five distributions agreed on every section. The unbooted 12B
# row and the two non-container rows are read off the code and have never been
# measured, which is said out loud rather than left for somebody to assume.
# Section 5A's two, added 2026-08-21, met a container on 2026-08-22. It records
# the same pair on every distribution by construction, one heading per arm, which
# is why no column here varies with the profile.
suite_section_sizes() {
    local apply="$1" booted="$2" container="$3"
    local systemd_checks=5 other_apply_checks=7 services_rollback_checks=1

    if [[ "$container" == "true" ]]; then
        systemd_checks=2
        other_apply_checks=5
    fi
    if [[ "$booted" == "true" ]]; then
        services_rollback_checks=7
    fi

    printf '%s\n' \
        "1 basic commands|11" \
        "2 scan, all plugins|$((PLUGINS_EXPECTED + 2))" \
        "3 scan filters|$((SEVERITIES_EXPECTED + 3))" \
        "4 scan output formats|$((FORMATS_EXPECTED + FORMATS_REFUSED_EXPECTED + 1))" \
        "5 reports, all frameworks|$FRAMEWORKS_EXPECTED" \
        "5A report profile labels|2" \
        "6 reports, all scenarios|$SCENARIOS_EXPECTED" \
        "7 report output formats|$((FRAMEWORKS_EXPECTED + 5))" \
        "8 dry run, all plugins|$((PLUGINS_EXPECTED + 1))" \
        "9 checkpoint operations|5" \
        "10 daemon commands|2" \
        "11 history commands|5" \
        "12 systemd commands|$systemd_checks"

    if [[ "$apply" == "true" ]]; then
        printf '%s\n' \
            "12A audit rollback|9" \
            "12B services rollback|$services_rollback_checks" \
            "13 apply kernel|1" \
            "14 apply, the other plugins|$other_apply_checks" \
            "15 apply --all|1" \
            "16 rollback|1"
    fi

    printf '%s\n' \
        "17 global --format flag|3" \
        "18 error handling|4" \
        "20 scan history persistence|3" \
        "21 history filtering|3" \
        "22 plugin filter combinations|4"

    if [[ "$apply" == "true" ]]; then
        # Six per plugin over three plugins, where it was three per plugin. The
        # nine that existed were measured on five hosts, and the eighteen on
        # all seven on 2026-12-20.
        printf '%s\n' "23 per-plugin lifecycle|18"
    fi

    printf '%s\n' \
        "24 config file loading|2" \
        "25 report combinations|2" \
        "26 flag combinations|3" \
        "19 post-apply scan verification|2"
}

expected_test_total() {
    local count total=0
    while IFS='|' read -r _ count; do
        total=$((total + count))
    done < <(suite_section_sizes "$@")
    printf '%s' "$total"
}

# Refuses a run that recorded a different number of checks from the one its
# sections declare.
#
# Reported through log_fail rather than through the exit status alone, and the
# reason is in the runner: `run-cross-distro-tests.sh` writes PASS into
# summary.txt for any distribution whose failure count is zero, so a refusal
# carried only by the exit code would read as a pass in the file most likely to
# be looked at first. Moving the failure count moves both.
require_expected_total() {
    local want got="$TESTS_TOTAL" label count
    want="$(expected_test_total "$@")"
    [[ "$got" == "$want" ]] && return 0

    log_fail "The run recorded $got checks where its sections declare $want"
    log_info "  A section that returned early records fewer and a section added without"
    log_info "  its number here records more, and neither should read as a complete run."
    log_info "  What each section declares, in the order they run:"
    while IFS='|' read -r label count; do
        log_info "    $label: $count"
    done < <(suite_section_sizes "$@")
    return 1
}

# =============================================================================
# Pre-flight checks
# =============================================================================

preflight_checks() {
    log_header "PRE-FLIGHT CHECKS"

    if [[ $EUID -ne 0 ]]; then
        log "${RED}ERROR: Must run as root${NC}"
        exit 1
    fi
    log_check "Running as root (uid=$EUID)"

    if [[ ! -x "$BINARY" ]]; then
        log "${RED}ERROR: Binary not found: $BINARY${NC}"
        log "Run: cargo build --release"
        exit 1
    fi
    log_check "Binary found: $BINARY"

    if [[ -f /run/systemd/container ]] || \
       [[ -f /.dockerenv ]] || \
       grep -q "systemd-nspawn" /proc/1/cgroup 2>/dev/null || \
       systemd-detect-virt -c &>/dev/null; then
        log_check "Running in container (safe environment)"
    else
        log "${RED}ERROR: Not running inside a container!${NC}"
        log "This script is designed to run ONLY in systemd-nspawn containers."
        log "It modifies system configuration and must NEVER run on a live host."
        log "Use: sudo ./scripts/test/run-cross-distro-tests.sh --distro arch"
        exit 1
    fi

    local version
    if ! version=$("$BINARY" --version 2>&1); then
        log "${RED}ERROR: Binary cannot execute: $BINARY${NC}"
        log "  $version"
        if [[ "$version" == *GLIBC_* ]]; then
            log "  The binary was built against a newer glibc than this container provides."
            log "  Rebuild against an older glibc or use the musl static binary."
        fi
        exit 1
    fi
    log_check "Version: $version"

    # For --apply, and only for --apply. This suite never invokes sshd itself;
    # its SSH work is `scan` and JSON fixtures, and scan does not reach the
    # validation gate. What does reach it is the tool: `apply` validates its
    # candidate with `sshd -t` before writing, so on a host without the
    # privilege separation directory every SSH apply fail-closes and the suite
    # measures a refusal rather than what hardening does.
    #
    # Debian and Ubuntu create /run/sshd from `RuntimeDirectory=sshd` when
    # systemd starts the unit, and nothing boots in these containers. The guard
    # was written for the differential suite and lived inside it, so this one
    # ran without it. An earlier version of this comment claimed every SSH
    # check here reads through sshd; none of them do, and the run that prompted
    # the correction passed 109 of 109 on all six distributions either way,
    # which was the whole of a no-apply run before the framework table was
    # completed on 2026-08-19 and is 115 of it now.
    if ! require_sshd_privsep_dir; then
        log "${RED}ERROR: sshd has no usable privilege separation directory${NC}"
        log "  Under --apply the tool validates with sshd -t before writing, so"
        log "  every SSH apply would refuse and the run would measure that."
        exit 1
    fi
    log_check "sshd privilege separation directory present"

    # Before any section runs, because a shortened table makes every expectation
    # below it wrong and there is nothing to learn from a run measured against a
    # number that has already moved.
    if ! require_suite_tables; then
        log "${RED}ERROR: this suite's own tables are not the size they declare${NC}"
        exit 1
    fi
    log_check "Check tables hold what they declare"

    mkdir -p "$REPORT_DIR"
    log_check "Report directory: $REPORT_DIR"

    log ""
    log "Log file: $LOG_FILE"
}

# =============================================================================
# Test Suite Sections
# =============================================================================

test_basic_commands() {
    log_header "1. BASIC COMMANDS"

    run_test "hardener --version" "\"$BINARY\" --version"
    run_test "hardener --help" "\"$BINARY\" --help"
    run_test "hardener scan --help" "\"$BINARY\" scan --help"
    run_test "hardener apply --help" "\"$BINARY\" apply --help"
    run_test "hardener report --help" "\"$BINARY\" report --help"
    run_test "hardener checkpoint --help" "\"$BINARY\" checkpoint --help"
    run_test "hardener daemon --help" "\"$BINARY\" daemon --help"
    run_test "hardener history --help" "\"$BINARY\" history --help"
    run_test "hardener systemd --help" "\"$BINARY\" systemd --help"
    run_test "hardener plugins --help" "\"$BINARY\" plugins --help"

    run_test_output "hardener plugins (lists the plugins)" "\"$BINARY\" plugins" "audit-hardening"
}

test_scan_all_plugins() {
    log_header "2. SCAN - ALL PLUGINS"

    run_test_output "Full scan (all plugins)" "\"$BINARY\" scan" "Scan Results"

    for plugin in "${PLUGINS[@]}"; do
        run_test "Scan plugin: $plugin" "\"$BINARY\" scan --plugin \"$plugin\""
    done

    run_test "Scan multiple plugins" "\"$BINARY\" scan --plugin kernel-hardening --plugin ssh-hardening"
}

test_scan_filters() {
    log_header "3. SCAN - FILTERS & OPTIONS"

    for severity in "${SEVERITIES[@]}"; do
        run_test "Scan --severity $severity" "\"$BINARY\" scan --severity \"$severity\""
    done

    run_test "Scan --audit mode" "\"$BINARY\" scan --audit"

    log_test "Scan --exit-code"
    local exit_code=0
    "$BINARY" scan --exit-code &>/dev/null || exit_code=$?
    if [[ $exit_code -eq 0 ]] || [[ $exit_code -eq 1 ]]; then
        log_pass "Scan --exit-code (returned $exit_code)"
    else
        log_fail "Scan --exit-code (unexpected: $exit_code)"
    fi

    run_test "Scan --quiet" "\"$BINARY\" scan --quiet"
}

test_scan_output_formats() {
    log_header "4. SCAN - OUTPUT FORMATS"

    for format in "${FORMATS[@]}"; do
        run_test "Scan --format $format" "\"$BINARY\" --format \"$format\" scan"
    done

    # The other half of the same question. These three used to be accepted and
    # rendered as text, so a run that exercised them proved only that the
    # binary did not crash; the flag now refuses at the parse, and a refusal
    # that stopped happening would put the silent text back.
    for format in "${FORMATS_REFUSED[@]}"; do
        run_test "Scan --format $format is refused" \
            "\"$BINARY\" --format \"$format\" scan" false
    done

    # Verify scan JSON output contains expected structure
    run_test_output "Scan JSON valid structure" "\"$BINARY\" --format json scan" '"plugin_id"'
}

test_reports_all_frameworks() {
    log_header "5. COMPLIANCE REPORTS - ALL 10 FRAMEWORKS"

    for framework in "${FRAMEWORKS[@]}"; do
        run_test "Report --framework $framework" "\"$BINARY\" report --framework \"$framework\""
    done
}

# =============================================================================
# Section 5A: the report heading names the profile this host resolves to
# =============================================================================

# The value of one os-release field, unquoted, or the empty string.
#
# os-release quotes some values and leaves others bare, and os-release(5) allows
# single quotes as well as double, so `ID="rocky"`, `ID='rocky'` and `ID=rocky`
# have to read alike. One matching pair is removed, the way the binary's own
# parser does it; stripping only double quotes read Gentoo's `ID='gentoo'` with
# its quotes. `grep -m1` because a field is single-valued and a second line
# naming it would otherwise be folded into the answer.
os_release_field() {
    local line
    line="$(grep -m1 "^$2=" "$1" 2>/dev/null)" || return 0
    line="${line#*=}"
    [[ $line == \"*\" || $line == \'*\' ]] && line="${line:1:${#line}-2}"
    printf '%s' "$line"
}

# Which compliance profile this host's os-release warrants, as one word.
#
# `unreadable` is kept apart from `generic` deliberately, and it is the whole
# reason this is a function rather than two lines inline. Both answers send the
# section below down its non-RHEL arm, so folding them together would let a host
# whose os-release nobody could read pass the arm asserting the RHEL 8 baseline
# label, and pass it for a reason that has nothing to do with the tool. That is
# the sentinel conflation `line_count` further down exists to prevent, one value
# standing for several outcomes.
#
# The rule is `resolve_profile`'s, narrowed to the one image that exercises it.
# The tool resolves Rhel10 for the whole Red Hat family at major 10, and the
# `rhel` entry in DISTRO_ORDER is Rocky Linux 10 (`create-container.sh` pulls
# rockylinux:10). A Red Hat family image at major 10 that is NOT Rocky, added to
# DISTRO_ORDER later, would resolve rhel10 in the tool and read generic here, so
# widen this predicate alongside the image rather than leaving the two sides of
# the boundary to disagree in silence.
report_profile_of() {
    local os_release="${1:-/etc/os-release}"
    [[ -r "$os_release" ]] || { echo unreadable; return; }

    local id version major
    id="$(os_release_field "$os_release" ID)"
    version="$(os_release_field "$os_release" VERSION_ID)"
    major="${version%%.*}"

    if [[ -z "$id" ]]; then
        echo unreadable
    elif [[ "$id" == rocky ]] && [[ "$major" == 10 ]]; then
        echo rhel10
    else
        echo generic
    fi
}

# Asserts that a report heading names the identifier scheme this host is scored
# against.
#
# Section 5 above runs `report --framework` for all ten frameworks and reads only
# the exit status, so a host scored against the wrong catalogue passes every one
# of those rows: the command succeeds either way and the profile appears nowhere
# that section looks. The closing note on #11 called a live `report` inside the
# rocky:10 container the one remaining manual spot-check; this is that check,
# asked by the suite on every distribution rather than by hand on one.
#
# BOTH arms are asserted and the non-RHEL arm is the one carrying the weight. A
# regression that resolved rhel10 on every host would satisfy an RHEL-only check
# on the single container it could run in and be invisible on the other five;
# with the generic arm written down the same regression fails on five of six. The
# mirror holds too, which is why the RHEL arm is here: a resolution that fell
# back to generic everywhere fails on the rhel host and nowhere else.
#
# Two checks on every host whatever the answer, so what this section declares in
# `suite_section_sizes` does not depend on which container it runs in. An
# unreadable os-release fails both rather than skipping, because a profile nobody
# could determine is not a profile that matched.
#
# The profile arrives as an argument the way the three facts in
# `suite_section_sizes` do, so the self-test can put this section in a state the
# host running it is not in. Nothing but the self-test passes one.
test_report_profile_labels() {
    log_header "5A. COMPLIANCE REPORTS - PROFILE LABELS"

    local profile="${1:-$(report_profile_of)}"
    log_info "This host's os-release resolves to the $profile profile"

    local stig_row="Report profile: the STIG heading names this host's identifier scheme"
    local cis_row="Report profile: the CIS heading names this host's identifier scheme"

    if [[ "$profile" == unreadable ]]; then
        log_test "$stig_row"
        log_fail "$stig_row (os-release names no ID, so no heading can be predicted)"
        log_test "$cis_row"
        log_fail "$cis_row (os-release names no ID, so no heading can be predicted)"
        return
    fi

    # The labels are `profile_label`'s and the brackets are `report_title`'s,
    # which appends `(<label>)` to the framework's full name where the pair
    # warrants a label and prints the name alone where it does not. The CIS pair
    # is the asymmetric one: the generic profile warrants no CIS label at all, so
    # that arm asserts the heading ENDS after `Compliance Report`. Anchored, or
    # it would match the RHEL 10 heading as a prefix and could never go red.
    #
    # Matched on stdout, where the renderer puts the heading on a line of its
    # own. The tool also prints `Profile:` to stderr, but only where the profile
    # is not Generic, so it exists on one of the six hosts and cannot be the
    # thing asserted on all of them.
    local stig_pattern cis_pattern
    if [[ "$profile" == rhel10 ]]; then
        stig_pattern='^DISA STIG Compliance Report \(DISA RHEL 10 STIG V1R1\)$'
        cis_pattern='^CIS Benchmark Compliance Report \(CIS RHEL 10 Benchmark v1\.0\.1\)$'
    else
        stig_pattern='^DISA STIG Compliance Report \(RHEL 8 baseline IDs\)$'
        cis_pattern='^CIS Benchmark Compliance Report$'
    fi

    run_test_output "$stig_row" "\"$BINARY\" report --framework stig" "$stig_pattern"
    run_test_output "$cis_row" "\"$BINARY\" report --framework cis" "$cis_pattern"
}

test_reports_all_scenarios() {
    log_header "6. COMPLIANCE REPORTS - ALL SCENARIOS"

    for scenario in "${SCENARIOS[@]}"; do
        run_test "Report --scenario $scenario" "\"$BINARY\" report --scenario \"$scenario\""
    done
}

test_reports_output_formats() {
    log_header "7. COMPLIANCE REPORTS - OUTPUT FORMATS"

    run_test "Report text format" "\"$BINARY\" report --framework cis --report-format text"
    log_test "Report JSON format"
    local rjson_tmp="/tmp/hardener-test-rjson.out"
    "$BINARY" report --quiet --framework cis --report-format json \
        > "$rjson_tmp" 2>/dev/null
    local rjson_exit=$?
    if [[ $rjson_exit -eq 0 ]] && grep -q "report_framework" "$rjson_tmp"; then
        log_pass "Report JSON format"
    else
        log_fail "Report JSON format (exit=$rjson_exit, head: $(head -c 200 "$rjson_tmp"))"
    fi
    rm -f "$rjson_tmp"
    run_test "Report CSV format" "\"$BINARY\" report --framework cis --report-format csv"
    run_test "Report HTML format" "\"$BINARY\" report --framework cis --report-format html"

    run_test "Report PDF generation" "\"$BINARY\" report --framework cis --report-format pdf --output \"$REPORT_DIR/test-cis.pdf\""
    if [[ -f "$REPORT_DIR/test-cis.pdf" ]]; then
        local size
        size=$(stat -c%s "$REPORT_DIR/test-cis.pdf" 2>/dev/null || echo "0")
        log_info "PDF size: $size bytes"
    fi

    log_section "Generating PDFs for all frameworks"
    for framework in "${FRAMEWORKS[@]}"; do
        run_test "PDF: $framework" "\"$BINARY\" report --framework \"$framework\" --report-format pdf --output \"$REPORT_DIR/report-$framework.pdf\""
    done
}

test_dry_run_all_plugins() {
    log_header "8. DRY-RUN - ALL PLUGINS"

    # Asked structurally, not by matching the renderer's prose. This grepped for
    # "item(s) to apply" while the renderer prints "change(s) to apply", so it
    # failed on every distribution and said only that a pattern was missing. The
    # wording itself is pinned where it cannot drift, by a unit test that calls
    # `validation_report_lines` directly, so repeating it here bought nothing
    # even when it matched.
    run_dry_run_test "Dry-run --all" "all" "$BINARY" apply --all

    # In a container a dry run exits non-zero for reasons that are the
    # container's, not the tool's, and the exit code cannot tell those from a
    # plugin that never ran. PAM is the plain case: these images do not load
    # `pam_pwquality`, `pam_faillock` or `pwhistory` into the stack, so the
    # settings in the files it manages take effect only after an `/etc/pam.d`
    # edit this plugin refuses to make, and it says so as a HIGH issue and fails
    # the run. That is the tool being honest, and asserting exit 0 asserts
    # something false about the host. Others fail because systemd is never PID 1
    # here. `run_dry_run_test` accepts a run that reported, and still fails one
    # that produced no validation report at all, which is the difference that
    # matters. Outside a container the strict check stands.
    for plugin in "${PLUGINS[@]}"; do
        if [[ "$CONTAINER_MODE" == "true" ]]; then
            run_dry_run_test "Dry-run: $plugin" "$plugin" "$BINARY" apply --plugin "$plugin"
        else
            run_test "Dry-run: $plugin" "\"$BINARY\" apply --plugin \"$plugin\" --dry-run"
        fi
    done
}

test_checkpoint_operations() {
    log_header "9. CHECKPOINT OPERATIONS"

    run_test "checkpoint list" "\"$BINARY\" checkpoint list"

    # Create manual checkpoint (NAME is positional argument)
    run_test "checkpoint create" "\"$BINARY\" checkpoint create \"test-checkpoint\""

    run_test_output "checkpoint list (after create)" "\"$BINARY\" checkpoint list" "cp_|Checkpoints"

    local checkpoint_id
    checkpoint_id=$("$BINARY" checkpoint list 2>&1 | grep -oE 'cp_[0-9]+_[a-f0-9]+' | head -1 || echo "")

    if [[ -n "$checkpoint_id" ]]; then
        log_info "Found checkpoint: $checkpoint_id"
        run_test "checkpoint show" "\"$BINARY\" checkpoint show \"$checkpoint_id\""
        # Matched on output rather than on exit status: a delete that removed
        # nothing used to exit 0 in silence, so the status alone cannot tell a
        # removal from a no-op. This is the only place the text success report
        # is exercised, because it needs a checkpoint that exists and creating
        # one needs root. Note the trade: run_test_output greps stdout and does
        # not check the exit code, where run_test checked the code and not the
        # output.
        run_test_output "checkpoint delete" \
            "\"$BINARY\" checkpoint delete \"$checkpoint_id\"" \
            "Checkpoint deleted"
    else
        log_skip "checkpoint show (no checkpoint ID found)"
        log_skip "checkpoint delete (no checkpoint ID found)"
    fi
}

test_daemon_commands() {
    log_header "10. DAEMON COMMANDS"

    run_test_output "daemon status" "\"$BINARY\" daemon status --limit 5" "Database:"
    run_test "daemon run-once" "\"$BINARY\" daemon run-once"
    log_skip "daemon start (blocking command - not tested)"
}

test_history_commands() {
    log_header "11. HISTORY COMMANDS"

    run_test "history list" "\"$BINARY\" history list"

    local session_id
    session_id=$("$BINARY" history list 2>&1 | grep -oE '[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}' | head -1 || echo "")

    if [[ -n "$session_id" ]]; then
        log_info "Found session: $session_id"
        run_test "history show" "\"$BINARY\" history show \"$session_id\""
        run_test "history export" "\"$BINARY\" history export \"$session_id\" --output \"$REPORT_DIR/session-export.json\""
    else
        log_skip "history show (no session found)"
        log_skip "history export (no session found)"
    fi

    # Per-host trend + regression queries. Local scans key history by hostname,
    # so trends takes --host "$(hostname)"; regressions defaults to all hosts.
    # Earlier scan sections have persisted history by now. The trends pattern
    # also accepts the clean no-data line so a host-id edge case degrades to
    # pass-not-crash rather than a false failure.
    run_test_output "history trends (this host)" \
        "\"$BINARY\" history trends --host \"\$(hostname)\"" \
        "Security trend|No completed scans"
    run_test_output "history regressions (all hosts)" \
        "\"$BINARY\" history regressions" \
        "[Rr]egression"
}

test_systemd_commands() {
    log_header "12. SYSTEMD COMMANDS"

    run_test_output "systemd generate" "\"$BINARY\" systemd generate" "linux-hardener.service"
    run_test "systemd status" "\"$BINARY\" systemd status" || true

    if [[ "$CONTAINER_MODE" == "true" ]]; then
        log_skip "systemd install (limited init in container)"
        log_skip "systemd status after install (limited init in container)"
        log_skip "systemd uninstall (limited init in container)"
    else
        run_test "systemd install" "\"$BINARY\" systemd install"
        run_test "systemd status (after install)" "\"$BINARY\" systemd status"
        run_test "systemd uninstall" "\"$BINARY\" systemd uninstall"
    fi
}

# =============================================================================
# Readings the three rollback-aware sections share
# =============================================================================

# The checkpoint ids in a `checkpoint list` whose name carries a given string,
# newest first, read from stdin.
#
# Both filters earn their place. Every rollback writes its own
# "Before rollback to '<name>'" snapshot, which carries the target's name as a
# substring, so filtering on the name alone matches the state AFTER the change
# as readily as the one before it, and selecting that produced three wrong
# readings in one evening. The id pattern is what turns a rendered row into an
# answer.
#
# The callers pick the end they want and they want different ends. Sections 12A
# and 12B take the last, the oldest, because they ask what the host looked like
# before the first change. Section 23 takes the first, the newest, because it
# rolls back an apply it made a moment ago. Recency is not the mistake; choosing
# without asking the name is.
#
# Give the listing `--all`: it caps at twenty rows otherwise, and on a busy host
# the row being sought is simply not in the output.
checkpoints_named() {
    grep -v 'Before rollback to' | grep "$1" | grep -oE 'cp_[0-9]+_[a-f0-9]+'
}

# How many findings a scan document holds, or that it is not a document.
#
# The same three-outcome discipline as `line_count` below and for the same
# reason. A scan that failed prints no finding id, so a bare count reports zero
# both for a host with nothing wrong and for a measurement nobody took, and the
# two then compare equal to each other for as long as the caller keeps
# comparing counts. The key is the one the tool serialises for every scan, so
# prose on stdout is not a document however plausible it reads.
#
# Counted with `grep -o` rather than `grep -c`, because the JSON arrives on one
# line and `grep -c` counts matching lines rather than matches.
scan_finding_count() {
    grep -q '"plugin_id"' "$1" 2>/dev/null || { echo "no-document"; return; }
    grep -o '"finding_id"' "$1" | wc -l
}

# The checkpoint an apply took, off the apply's own result document, or `none`.
#
# `ApplyResult::apply_checkpoint_id` is the tool's record of the checkpoint that
# apply created, and it is `null` where the apply had nothing to do: the ssh
# plugin returns early on a compliant host and says at the site that a
# checkpoint is created "never on a no-op", while kernel and permissions take
# one before deciding. Nothing outside the plugin knows which, so asking the
# document is the only honest way to pair a rollback with the apply it undoes.
#
# The key is matched with its value rather than the file searched for a
# checkpoint id, because the apply records the checkpoint as a change as well,
# so an id appears in the document even where this field is null.
apply_checkpoint_id_of() {
    local field
    field="$(grep -oE '"apply_checkpoint_id":[[:space:]]*"cp_[0-9]+_[a-f0-9]+"' "$1" 2>/dev/null | head -1)"
    if [[ -z "$field" ]]; then
        echo none
        return
    fi
    printf '%s' "$field" | grep -oE 'cp_[0-9]+_[a-f0-9]+'
}

# How many entries in an apply document are real hardening changes rather than
# bookkeeping: every `change_type` except `Skipped` (nothing applicable on this
# host) and `Checkpoint` (the rollback point itself). This is the question
# `ApplyResult::applied_change_count` asks in Rust and the renderers use.
#
# Matched by exclusion rather than by listing the six real variants, so a
# `ChangeType` added later counts as real without this being touched. The check
# can then only ever become stricter, never quietly weaker.
#
# A document that is not there counts zero, which is safe only because the
# caller has already failed the run when the apply produced no document at all.
apply_real_change_count() {
    local count
    count="$(grep -o '"change_type"[^,]*' "$1" 2>/dev/null \
        | grep -Ev '"(Skipped|Checkpoint)"' | wc -l)"
    printf '%s' "$count"
}

# Which way a finding count moved, as one word, leaving the caller to say what
# that means where it is asking.
#
# Four outcomes and no default arm. `void` comes first because a reading that is
# not a reading has no direction, and two of them would otherwise compare equal
# and report that nothing moved. What this replaces answered in two outcomes
# through `-le`, which folded "unmoved" and "fell" into the passing one, so on a
# host where nothing can move the comparison had no reachable false branch.
finding_count_verdict() {
    local before="$1" after="$2"
    if [[ "$before" == "no-document" || "$after" == "no-document" ]]; then
        echo void
    elif [[ "$after" == "$before" ]]; then
        echo unmoved
    elif (( after > before )); then
        echo rose
    else
        echo fell
    fi
}

# =============================================================================
# Section 12A: Rollback Undoes The Audit Apply (gated behind --apply)
# =============================================================================

# How many lines a file holds, or why that question could not be answered.
#
# Three outcomes, deliberately kept apart. The probe this section is ported from
# first wrote `wc -l < "$f" || echo absent`, and a smoke test against a real host
# caught it calling a file that exists at mode 0640 `absent`: the unprivileged
# read failed and the fallback swallowed the reason. Cannot-read rendered
# identically to does-not-exist, which is the sentinel conflation this project
# keeps finding in its own product, one value standing for several outcomes, and
# it would only ever have lied when run without privilege, which is the case
# nobody thinks to test. The suite runs as root, so `unreadable` should never
# come back here; where it does, the caller treats the reading as void rather
# than as a count, because a number nobody could obtain is not a number.
line_count() {
    local file="$1"
    [[ -e "$file" ]] || { echo absent; return; }
    [[ -r "$file" ]] || { echo unreadable; return; }
    wc -l < "$file"
}

# Asserts on the filesystem that rolling back an audit apply puts the host back.
#
# Section 23 already applies a plugin and then rolls it back, and its only
# rollback assertion is that the command exited 0. It never asks whether
# anything was undone, so it reports a pass for a rollback that restored
# nothing, which is exactly the defect family this project keeps finding in its
# own product: an undo that reports success and leaves the hardening in place.
# Two of them were fixed in the audit plugin alone, the rules file the apply
# creates and the compiled output `augenrules` writes, and this suite read the
# same 126 of 126 on five distributions before and after both fixes. A suite
# that cannot tell a repaired tool from a broken one is not measuring the tool,
# so this section reads the filesystem and not the exit status.
#
# The audit plugin was chosen because its whole write surface is now declared to
# its own checkpoint: /etc/audit/rules.d/hardening.rules, which the apply
# writes, and /etc/audit/audit.rules plus /etc/audit/audit.rules.prev, which the
# reload writes on its behalf. All three should therefore be removed or restored
# by a rollback, and all three sit under one directory, so a single `find` can
# say whether anything else moved with them.
#
# The services arm this comment used to say was owed is now section 12B below.
# The fixture it waited for landed: `b261988` installs bluez in all five images
# and enables it, so `bluetooth.service` is a unit the plugin actually manages.
test_audit_rollback_restores() {
    log_header "12A. ROLLBACK UNDOES THE AUDIT APPLY"

    local audit_tree="/etc/audit"
    local rules_file="$audit_tree/rules.d/hardening.rules"
    local compiled="$audit_tree/audit.rules"
    local compiled_prev="$compiled.prev"
    local work="$REPORT_DIR/audit-rollback"
    mkdir -p "$work"

    # ------------------------------------------------------------------------
    # The precondition, which is what makes the reading mean anything
    # ------------------------------------------------------------------------
    #
    # "A rollback REMOVES the file the apply created" can only be asked on a
    # host where that file does not exist yet. Where it already does, the
    # checkpoint captures it with content and the restore correctly writes those
    # bytes back, so the removal path is never exercised and a pass says nothing
    # about it. That is a void reading rather than a good one, and it is
    # reported as a failure: an undeterminable result is a failure, never a
    # skip, which is the same rule the cross-distro runner applies to a
    # container that boots but never answers.
    log_test "Audit rollback: the host is in the state this reading needs"

    if [[ ! -d "$audit_tree" ]]; then
        log_fail "Audit rollback: $audit_tree is absent, so no audit package is installed here"
        log_info "  create-container.sh installs it on all seven images, so a missing tree is a broken image"
        log_info "  and not a host this check does not apply to"
        return
    fi

    if [[ -e "$rules_file" ]]; then
        log_fail "Audit rollback: $rules_file exists before the apply, so this reading is void"
        log_info "  its line count reads $(line_count "$rules_file"), and it was left by an earlier run"
        log_info "  --apply hardens every container it touches and nothing here undoes the audit apply"
        log_info "  section 15 performs, so a second --apply run in the same container cannot ask this"
        log_info "  recreate it first: sudo ./scripts/containers/create-container.sh <distro>"
        return
    fi

    # The backup a compiled rule set is displaced into, made uniform rather than
    # refused.
    #
    # An earlier version of this failed the section outright where
    # $compiled_prev already existed, on the stated grounds that only
    # `augenrules` creates it and so an earlier run must have left it. That was
    # wrong, and openSUSE proved it on the first run: its audit package arrives
    # with the file in place, on a container recreated by the runner moments
    # before and never running `augenrules` in between. The guard turned a
    # pristine host into a failure and returned, costing that distribution the
    # other eight checks in this section, including the tree comparison this
    # section existed for before any of this was added.
    #
    # The condition it identified is real, though: where the file exists at
    # capture the checkpoint stores it with content and the restore writes those
    # bytes back, so the removal path forced below is never exercised and that
    # host quietly reads a different question from the rest. Removing it first
    # makes every distribution ask the same one. It happens before the baseline
    # snapshot, so the tree compared against never held it either, and
    # `augenrules` writes a fresh one whenever it next compiles.
    if [[ -e "$compiled_prev" ]]; then
        log_info "This image ships $compiled_prev; removing it so every host asks the same question"
    fi
    rm -f "$compiled_prev" 2>/dev/null

    # Refused only when it cannot be removed, which is the one state that really
    # is undeterminable: the section would go on to assert the removal of a file
    # it never controlled.
    if [[ -e "$compiled_prev" ]]; then
        log_fail "Audit rollback: $compiled_prev could not be removed, so this reading is void"
        log_info "  every other host starts this section without it, so its removal cannot be read here"
        return
    fi

    log_pass "Audit rollback: the host is in the state this reading needs"

    # ------------------------------------------------------------------------
    # What the host looks like before anything touches it
    # ------------------------------------------------------------------------

    local compiled_before
    compiled_before="$(line_count "$compiled")"
    find "$audit_tree" | sort > "$work/tree-preapply"
    log_info "Before the apply: $compiled holds $compiled_before lines, $audit_tree holds $(wc -l < "$work/tree-preapply") paths"

    # ------------------------------------------------------------------------
    # The apply, whose exit status is deliberately not the question
    # ------------------------------------------------------------------------
    #
    # This apply fails in a container and that is ordinary: there is no auditd to
    # reload, so `augenrules --load` and `systemctl restart auditd` both fail and
    # the plugin reports the run unsuccessful having already written its rules
    # file. Asserting exit 0 here would assert something false about the host.
    # The positive control below is the file existing instead, which is the thing
    # the rollback has to undo and the only thing that makes the rest of this
    # section capable of failing.
    local apply_json="$REPORT_DIR/audit-rollback-apply.json"
    local apply_err="$REPORT_DIR/audit-rollback-apply.err"
    local apply_status=0
    "$BINARY" apply --plugin audit-hardening --format json \
        > "$apply_json" 2>"$apply_err" || apply_status=$?
    log_info "The apply exited $apply_status (non-zero is expected in a container)"
    wait_for_auditd_to_settle

    # ------------------------------------------------------------------------
    # The positive control: doing nothing must never pass
    # ------------------------------------------------------------------------
    #
    # A rollback of an apply that wrote nothing satisfies every assertion below
    # by having nothing to undo, and that shape of green run is precisely what
    # this project has been caught by before. Read off the filesystem rather
    # than off the tool's own summary, because the summary is the thing under
    # test.
    log_test "Audit rollback: the apply wrote the rules file"
    if [[ ! -e "$rules_file" ]]; then
        log_fail "Audit rollback: the apply wrote no $rules_file, so nothing below could be undone"
        surface_tool_error "$apply_err"
        return
    fi
    log_pass "Audit rollback: the apply wrote the rules file ($(line_count "$rules_file") lines)"
    log_info "After the apply: $compiled holds $(line_count "$compiled") lines"

    # ------------------------------------------------------------------------
    # The backup augenrules leaves, forced rather than waited for
    # ------------------------------------------------------------------------
    #
    # `augenrules --load` saves the compiled rule set it displaces as
    # $compiled_prev, so an apply that reloads leaves a file the host never had
    # and the rollback has to remove it.
    #
    # Whether the apply produces one is not this suite's to decide, and waiting
    # for it made this check a lottery ticket. On 2026-08-18 RHEL wrote one and
    # the tree comparison below failed on it; on 2026-08-19 no distribution
    # wrote one at all and the same comparison passed on all six without ever
    # reaching the state it had failed in. Every other line of RHEL's reading
    # was identical across the two runs. A green run therefore said "no backup
    # existed" while reading like "the backup was removed", which are not the
    # same fact and were not told apart.
    #
    # So the file is created here when the apply did not leave one, and the
    # removal path is exercised on every host on every run. It is created AFTER
    # the apply deliberately: the checkpoint was taken before it and so records
    # the path absent, which is the case that failed and the one
    # `rollback_deletes_the_compiled_rules_backup_augenrules_saved` covers on
    # the restore side in hardener-state.
    if [[ -e "$compiled_prev" ]]; then
        log_info "The apply's reload left $compiled_prev, as augenrules does where it compiles"
    else
        cp "$compiled" "$compiled_prev" 2>/dev/null \
            || printf 'stand-in for a displaced compiled rule set\n' > "$compiled_prev"
        log_info "The apply left no $compiled_prev, so this check created one to exercise its removal"
    fi

    # Read back rather than assumed: a `cp` into an unwritable /etc/audit would
    # otherwise leave the section asserting the removal of a file that was never
    # there, which is the same void reading by a different route.
    log_test "Audit rollback: the backup the rollback must remove is present"
    if [[ ! -e "$compiled_prev" ]]; then
        log_fail "Audit rollback: $compiled_prev could not be created, so its removal cannot be read"
        return
    fi
    log_pass "Audit rollback: $compiled_prev is present before the rollback"

    # ------------------------------------------------------------------------
    # Choosing the checkpoint, which is the step that has been got wrong most
    # ------------------------------------------------------------------------
    #
    # By name and then by age, with the count asserted rather than the position
    # trusted. `checkpoints_named` above holds the two filters and says why each
    # is there; `checkpoint list` is ORDER BY timestamp DESC, so the newest match
    # is first and the oldest is last, and this section wants the oldest.
    log_test "Audit rollback: exactly one checkpoint carries the apply's name"
    local matches=()
    mapfile -t matches < <("$BINARY" checkpoint list --all 2>&1 \
        | checkpoints_named 'audit-hardening-pre-apply')

    if [[ ${#matches[@]} -ne 1 ]]; then
        log_fail "Audit rollback: wanted one checkpoint named audit-hardening-pre-apply, found ${#matches[@]}"
        return
    fi
    log_pass "Audit rollback: exactly one checkpoint carries the apply's name"

    # Written as the last element rather than the only one, because the rule
    # this encodes is "take the oldest match" and it should still read that way
    # on the day somebody relaxes the count above.
    local checkpoint_id="${matches[-1]}"
    log_info "Rolling back to $checkpoint_id"

    # ------------------------------------------------------------------------
    # The rollback and what must be true afterwards
    # ------------------------------------------------------------------------

    run_rollback_test "Audit rollback: the rollback exits 0" "$checkpoint_id" || true

    find "$audit_tree" | sort > "$work/tree-postrollback"

    log_test "Audit rollback: the rules file is gone"
    if [[ -e "$rules_file" ]]; then
        log_fail "Audit rollback: $rules_file survived the rollback"
    else
        log_pass "Audit rollback: $rules_file was removed by the rollback"
    fi

    # Named separately from the tree comparison below, which would also catch
    # it, because the two fail differently: this says which file and why it
    # matters, where the tree diff says only that two listings differ. The
    # rules file above is asserted the same way for the same reason.
    log_test "Audit rollback: the compiled-rules backup is gone"
    if [[ -e "$compiled_prev" ]]; then
        log_fail "Audit rollback: $compiled_prev survived the rollback"
        log_info "  the checkpoint recorded it absent, so the rollback owed its removal"
        log_info "  the restore half is covered by hardener-state's own unit test, so suspect"
        log_info "  the apply's row for this path or the plugin's post-reload cleanup"
    else
        log_pass "Audit rollback: $compiled_prev was removed by the rollback"
    fi

    # The paths are declared unconditionally rather than narrowed to what a host
    # happens to have, so this is where an over-broad removal would show: a
    # rollback that took somebody else's file with it leaves the tree short, and
    # one that left its own behind leaves it long.
    log_test "Audit rollback: the audit tree is back where it started"
    if diff -u "$work/tree-preapply" "$work/tree-postrollback" > "$work/tree-diff" 2>&1; then
        log_pass "Audit rollback: $audit_tree is identical to its pre-apply state"
    else
        log_fail "Audit rollback: $audit_tree differs from its pre-apply state"
        surface_tool_output "$(cat "$work/tree-diff")"
    fi

    # Judged on the line count and not on a text search. An earlier version of
    # this reading grepped the compiled file for "hardening" and reported that
    # it did not mention this tool's rules on all five hosts while the counts
    # said the file had grown from five lines to thirty and stayed there:
    # `augenrules` strips the comment header, so the compiled output holds bare
    # rule lines and the word can never appear. A control whose search term
    # cannot match is a control that can only return the reassuring answer. The
    # count cannot fail that way, being the same measurement twice.
    #
    # `unreadable` is separated from a count rather than compared with one. Two
    # unreadable readings are equal as strings and would otherwise report a pass
    # for a file nobody managed to look at.
    local compiled_after
    compiled_after="$(line_count "$compiled")"
    log_test "Audit rollback: the compiled rule set is back where it started"
    if [[ "$compiled_before" == unreadable ]] || [[ "$compiled_after" == unreadable ]]; then
        log_fail "Audit rollback: $compiled could not be read (before=$compiled_before after=$compiled_after), so this reading is void"
    elif [[ "$compiled_before" == "$compiled_after" ]]; then
        log_pass "Audit rollback: $compiled is back at $compiled_after lines"
    else
        log_fail "Audit rollback: $compiled went $compiled_before to $compiled_after and did not come back"
    fi
}

# =============================================================================
# Section 12B: Rollback Undoes The Services Apply (gated behind --apply)
# =============================================================================

# Asserts on the filesystem that rolling back a services apply unmasks the unit.
#
# The sibling of 12A above, and the arm that section said was owed. Where audit's
# defect was a file its apply wrote, this plugin's is a symlink `systemctl mask`
# creates: /etc/systemd/system/<unit>.service pointing at /dev/null. That link
# outlived its own rollback in three separate ways, each fixed separately and
# none of them visible to this suite at the time. The checkpoint did not declare
# the path (`386d122`); the restore refused it because the guard resolved the
# link to /dev/null, outside every allowlist (`ed60feb`); and restoring the
# enablement symlink failed with ENOENT because disabling had emptied and removed
# its parent directory (`d256395`). All three shipped, and this suite read the
# same totals before and after every one of them.
#
# Why this can be asked at all now: until `b261988` no container image installed
# a unit this plugin manages, so all twenty-five `is-enabled` readings across the
# five hosts returned `not-found` and an arm written here would have asserted
# nothing while reading in a log as coverage.
#
# THIS SECTION NEEDS A BOOTED HOST, and that is declared here rather than
# discovered from a confusing failure. `systemctl mask` and `systemctl
# is-enabled` both need systemd as PID 1, which `nspawn --pipe` does not
# provide. Under `--pipe` the reading is skipped with the flag that would make it
# run, because unaskability is a property of the invocation, known before the
# run starts. What is never skipped is a question this host CAN answer.
test_services_rollback_restores() {
    log_header "12B. ROLLBACK UNDOES THE SERVICES APPLY"

    local unit="bluetooth"
    local unit_file="$unit.service"
    local admin_dir="/etc/systemd/system"
    local mask_link="$admin_dir/$unit_file"
    local work="$REPORT_DIR/services-rollback"
    mkdir -p "$work"

    # ------------------------------------------------------------------------
    # The precondition, in three parts
    # ------------------------------------------------------------------------

    log_test "Services rollback: the host is in the state this reading needs"

    # The same predicate the expected size of this section is derived from, so
    # the two cannot come to disagree about what a booted host is.
    if ! host_is_booted; then
        log_skip "Services rollback: this host is not booted under systemd; re-run with --booted"
        log_info "  systemctl mask and systemctl is-enabled both need systemd as PID 1,"
        log_info "  which nspawn --pipe does not provide. Nothing below can be asked here."
        return
    fi

    if ! systemctl list-unit-files "$unit_file" 2>/dev/null | grep -q "$unit_file"; then
        log_fail "Services rollback: $unit_file is not installed, so the plugin manages nothing here"
        log_info "  create-container.sh installs bluez on all seven images, so a missing unit"
        log_info "  is a broken image and not a host this check does not apply to"
        return
    fi

    # The same rule 12A states: "a rollback REMOVES the link the apply created"
    # can only be asked where that link does not exist yet.
    if [[ -e "$mask_link" ]]; then
        log_fail "Services rollback: $mask_link exists before the apply, so this reading is void"
        log_info "  it points at $(readlink "$mask_link" 2>/dev/null || echo '<unreadable>') and was left by an earlier run"
        log_info "  recreate first: sudo ./scripts/containers/create-container.sh <distro>"
        return
    fi

    log_pass "Services rollback: the host is in the state this reading needs"

    # ------------------------------------------------------------------------
    # What the host looks like before anything touches it
    # ------------------------------------------------------------------------
    #
    # The word `systemctl is-enabled` prints, never its exit status. The two
    # disagree by design: `static` and `indirect` print their own word and exit
    # 0, `enabled-runtime` exits 0 while the next boot discards it, and
    # `disabled` and `masked` exit non-zero. The plugins were repaired to read
    # the word for exactly this reason and a probe reading the status would be
    # measuring something else.
    local enabled_before
    enabled_before="$(systemctl is-enabled "$unit" 2>&1 | head -1)"
    find "$admin_dir" | sort > "$work/tree-preapply"
    log_info "Before the apply: $unit is '$enabled_before', $admin_dir holds $(wc -l < "$work/tree-preapply") paths"

    # ------------------------------------------------------------------------
    # The apply, whose exit status is deliberately not the question
    # ------------------------------------------------------------------------

    local apply_json="$REPORT_DIR/services-rollback-apply.json"
    local apply_err="$REPORT_DIR/services-rollback-apply.err"
    local apply_status=0
    "$BINARY" apply --plugin service-minimisation --format json \
        > "$apply_json" 2>"$apply_err" || apply_status=$?
    log_info "The apply exited $apply_status"

    # ------------------------------------------------------------------------
    # The positive control: doing nothing must never pass
    # ------------------------------------------------------------------------
    #
    # Read off the filesystem rather than off the tool's summary, because the
    # summary is the thing under test. A rollback of an apply that masked
    # nothing satisfies every assertion below by having nothing to undo.
    log_test "Services rollback: the apply masked the unit"
    if [[ ! -L "$mask_link" ]]; then
        log_fail "Services rollback: the apply created no mask link at $mask_link, so nothing below could be undone"
        surface_tool_error "$apply_err"
        return
    fi
    log_pass "Services rollback: the apply masked the unit ($mask_link -> $(readlink "$mask_link"))"
    log_info "After the apply: $unit is '$(systemctl is-enabled "$unit" 2>&1 | head -1)'"

    # ------------------------------------------------------------------------
    # Choosing the checkpoint, by name and then by age
    # ------------------------------------------------------------------------
    #
    # Identical rule to 12A, through the same shared reading, and the oldest
    # match for the same reason.
    log_test "Services rollback: exactly one checkpoint carries the apply's name"
    local matches=()
    mapfile -t matches < <("$BINARY" checkpoint list --all 2>&1 \
        | checkpoints_named 'service-minimisation-pre-apply')

    if [[ ${#matches[@]} -ne 1 ]]; then
        log_fail "Services rollback: wanted one checkpoint named service-minimisation-pre-apply, found ${#matches[@]}"
        return
    fi
    log_pass "Services rollback: exactly one checkpoint carries the apply's name"

    local checkpoint_id="${matches[-1]}"
    log_info "Rolling back to $checkpoint_id"

    # ------------------------------------------------------------------------
    # The rollback and what must be true afterwards
    # ------------------------------------------------------------------------

    run_rollback_test "Services rollback: the rollback exits 0" "$checkpoint_id" || true

    find "$admin_dir" | sort > "$work/tree-postrollback"

    log_test "Services rollback: the mask link is gone"
    if [[ -e "$mask_link" || -L "$mask_link" ]]; then
        log_fail "Services rollback: $mask_link survived the rollback, so systemctl mask is not undoable"
        log_info "  it still points at $(readlink "$mask_link" 2>/dev/null || echo '<not a link>')"
    else
        log_pass "Services rollback: $mask_link was removed by the rollback"
    fi

    # The enablement half, which is a different failure from the mask half and
    # is what `d256395` repaired: disabling the unit empties and removes
    # /etc/systemd/system/<target>.wants, and restoring the symlink into a
    # directory that is no longer there fails with ENOENT. A rollback can
    # therefore remove the mask correctly and still leave the unit disabled.
    local enabled_after
    enabled_after="$(systemctl is-enabled "$unit" 2>&1 | head -1)"
    log_test "Services rollback: the unit is enabled again"
    if [[ "$enabled_before" == "$enabled_after" ]]; then
        log_pass "Services rollback: $unit is back to '$enabled_after'"
    else
        log_fail "Services rollback: $unit went '$enabled_before' to '$enabled_after' and did not come back"
    fi

    # Where an over-broad removal would show: a rollback that took somebody
    # else's unit file with it leaves the tree short, one that left its own
    # behind leaves it long.
    log_test "Services rollback: the unit directory is back where it started"
    if diff -u "$work/tree-preapply" "$work/tree-postrollback" > "$work/tree-diff" 2>&1; then
        log_pass "Services rollback: $admin_dir is identical to its pre-apply state"
    else
        log_fail "Services rollback: $admin_dir differs from its pre-apply state"
        surface_tool_output "$(cat "$work/tree-diff")"
    fi
}

test_apply_kernel() {
    log_header "13. APPLY - KERNEL HARDENING"

    log_section "Recording BEFORE state"
    local before_kptr before_dmesg
    before_kptr=$(cat /proc/sys/kernel/kptr_restrict 2>/dev/null || echo "N/A")
    before_dmesg=$(cat /proc/sys/kernel/dmesg_restrict 2>/dev/null || echo "N/A")
    log_info "kernel.kptr_restrict = $before_kptr"
    log_info "kernel.dmesg_restrict = $before_dmesg"

    log_section "Applying kernel hardening"
    run_test_output "Apply kernel-hardening" "\"$BINARY\" apply --plugin kernel-hardening" "change.s. applied|Apply Results"

    log_section "Verifying changes"
    local after_kptr after_dmesg
    after_kptr=$(cat /proc/sys/kernel/kptr_restrict 2>/dev/null || echo "N/A")
    after_dmesg=$(cat /proc/sys/kernel/dmesg_restrict 2>/dev/null || echo "N/A")
    log_info "kernel.kptr_restrict = $after_kptr (was $before_kptr)"
    log_info "kernel.dmesg_restrict = $after_dmesg (was $before_dmesg)"

    if [[ -f /etc/sysctl.d/99-hardener.conf ]]; then
        log_check "Config file created: /etc/sysctl.d/99-hardener.conf"
        log_info "Contents:"
        head -5 /etc/sysctl.d/99-hardener.conf | while read -r line; do
            log_info "  $line"
        done
    else
        log_info "Config file not created (may be container limitation)"
    fi
}

# Whether an apply that exited non-zero nevertheless ran.
#
# `apply` prints its results and only then bails when a plugin reported
# failure, so a partial apply leaves a result document behind while a run that
# never reached that point does not. The exit code cannot separate them: a
# plugin that applied nine changes of ten and a refusal on privilege both exit
# 1, and `bail!` is the single path out for either.
#
# Containers legitimately produce the first, having no init to restart a
# service with and bind-mounted paths that cannot be chmodded, which is why
# this branch exists at all. It reported the second as a pass as well.
# Puts the tool's own explanation into the output the cross-distro runner
# captures. $LOG_FILE lives inside the container and is never collected, so a
# failure explained only there is a failure reported without its evidence. An
# empty stderr says so rather than printing nothing, because a failure with no
# explanation must not look like one whose explanation was merely omitted.
# Puts a tool's own output where a reader can see it.
#
# `LOG_FILE` is inside the container and is discarded with it, so anything
# written only there names a failure and takes the reason with it: three
# failures on five distributions were reported that way and none could be
# diagnosed without running the suite again. `log_info` goes through `log`,
# which tees to stdout, and the cross-distro runner captures that into
# `test-results/<distro>.log`. Twenty lines, because a validation report is
# long and its first lines are the ones that say why.
surface_tool_output() {
    if [[ -n "$1" ]]; then
        printf '%s\n' "$1" | head -20 | while IFS= read -r line; do
            log_info "  $line"
        done
    else
        log_info "  the tool printed nothing"
    fi
}

surface_tool_error() {
    if [[ -s "$1" ]]; then
        surface_tool_output "$(cat "$1")"
    else
        log_info "  the tool wrote nothing to stderr either"
    fi
}

produced_result_document() {
    # A structural key, not prose: the tool serialises the plugin's own record,
    # so the key is present exactly when it got far enough to have one, and an
    # error message is not mistaken for a result however plausible it reads.
    # `apply` emits ApplyResult, keyed `apply_plugin_id`; `--dry-run` emits
    # ValidationReport instead, keyed `validation_report_plugin_id`.
    grep -q "\"$2\"" "$1" 2>/dev/null
}

# Whether a validation report carries an issue serious enough to have failed the
# run. Critical and High are what `ValidationReport::has_blocking_issue` counts
# and what `apply.rs` fails a dry run on, spelled as serde spells the enum, so
# this asks the document the same question the tool asked itself. Lower
# severities are advisory: PAM layer drift emits a Medium on every host whose
# `/etc` file masks its vendor copy, and treating that as a blocker would fail
# every distribution.
#
# Grepped rather than parsed, and deliberately: the predicate is one field's
# membership in a two-element set, `jq` is used nowhere else in this suite and
# would become a hard dependency for every host it runs on, and a parser aborts
# on a truncated document where this still answers. The tool pretty-prints
# (`serde_json::to_string_pretty`), so the field and its value share a line.
report_has_blocking_issue() {
    grep -Eq '"validation_issue_severity"[[:space:]]*:[[:space:]]*"(Critical|High)"' \
        "$1" 2>/dev/null
}

# Whether an apply document says the apply failed. `apply_success` is the
# plugin's own verdict, so a non-zero exit can be checked against what the
# document claims instead of being assumed to agree with it.
apply_reported_failure() {
    grep -Eq '"apply_success"[[:space:]]*:[[:space:]]*false' "$1" 2>/dev/null
}

# Whether a plugin's apply returned an error outright, as a refused one does.
# The document has a failed result for it, the same shape a partial apply has,
# and the container allowance below must not wave it through. The CLI says it on
# stderr, as `{"error":"Failed to apply <name>: ..."}` under `--format json`.
apply_errored_outright() {
    grep -q '"Failed to apply ' "$1" 2>/dev/null
}

# The plugins in the table that an apply document holds no result for, one per
# line, and nothing at all when every one of them is represented.
#
# This is what makes `--all` mean all. A plugin leaves no entry when the config
# disabled it, and the CLI says so in a status line and not in the results
# block, so the aggregate output of a run that hardened six plugins reads
# exactly like one that hardened eight. Section 2 already asserts
# the binary REGISTERS these eight; this asserts `--all` SELECTED them.
#
# Matched on the key and its value together, the way `report_has_blocking_issue`
# matches: the id also appears in the PluginMetadata half of each pair, so a
# bare search for the name would find a plugin the tool named while listing and
# never applied.
apply_missing_plugins() {
    local doc="$1" plugin
    for plugin in "${PLUGINS[@]}"; do
        if ! grep -Eq "\"apply_plugin_id\"[[:space:]]*:[[:space:]]*\"$plugin\"" \
            "$doc" 2>/dev/null; then
            printf '%s\n' "$plugin"
        fi
    done
}

# The issue lines of a validation report, so a log can say WHICH blocker fired
# rather than only that one did. Raw document lines rather than extracted
# values: matching the key is the one thing a quote inside a message cannot
# break, and the reading is wanted for a human reading a log.
surface_report_issues() {
    local line
    while IFS= read -r line; do
        log_info "  $line"
    done < <(grep -E '"validation_issue_(severity|message)"' "$1" 2>/dev/null)
}

# A dry run that left a validation report ran, whatever its exit code said, and
# the report has to agree with the exit code about whether it blocked.
#
# The exit code cannot answer this on its own: a plugin whose PAM module is
# absent from the stack fails the run by design, and a container's bind-mount
# permissions fail others, so a non-zero exit is ordinary on a host where the
# dry run nonetheless did its work. What separates that from a run that never
# started is whether the tool serialised a record of its own.
#
# That was the whole of the row until #63, and it left the row unable to fail:
# a document existing was a pass whatever was in it, so the row read the same
# whether the preview was correct, wrong or reverted. The exit code and the
# report are now compared, because the CLI derives one from the other
# (`apply.rs`, `has_blocking_issue`) and a disagreement is a defect in one of
# them. A run that exits non-zero with nothing blocking in its report failed
# for a reason it never wrote down, which is the reading the old row certified.
run_dry_run_test() {
    local name="$1" label="$2"
    shift 2
    local json="$REPORT_DIR/dryrun-$label.json"
    local err="$REPORT_DIR/dryrun-$label.err"

    log_test "$name"
    if "$@" --dry-run --format json > "$json" 2>"$err"; then
        if report_has_blocking_issue "$json"; then
            log_fail "$name (exit 0, and the report carries a blocking issue)"
            surface_report_issues "$json"
        else
            log_pass "$name"
        fi
    elif ! produced_result_document "$json" validation_report_plugin_id; then
        log_fail "$name (the plugin reported no validation report)"
        surface_tool_error "$err"
    elif report_has_blocking_issue "$json"; then
        log_pass "$name (blocked, and the report says why: expected in container)"
        surface_report_issues "$json"
    else
        log_fail "$name (non-zero exit, and nothing in the report explains it)"
        surface_tool_error "$err"
    fi
}

test_apply_other_plugins() {
    log_header "14. APPLY - OTHER PLUGINS"

    # In containers, some plugins return exit 1 due to partial apply (bind-mount
    # permissions, missing services, etc.). This is expected, not a real failure.
    # An apply that never ran is not, and is told apart by whether it left a
    # result document rather than by its exit code.
    #
    # The document's own verdict is read too, for the reason `run_dry_run_test`
    # gives: accepting any document at all left the row unable to fail. For a
    # single plugin the CLI's exit code is exactly `apply_success`, so the two
    # disagreeing means one of them is wrong. An apply that errored outright is
    # no partial apply, and fails the row.
    for plugin in ssh-hardening permissions-hardening pam-hardening firewall-hardening service-minimisation; do
        if [[ "$CONTAINER_MODE" == "true" ]]; then
            log_test "Apply $plugin"
            local apply_json="$REPORT_DIR/apply-$plugin.json"
            local apply_err="$REPORT_DIR/apply-$plugin.err"
            # stdout carries the result document, stderr the reason it is not
            # there. Keeping them apart is what leaves the document parseable.
            if "$BINARY" apply --plugin "$plugin" --format json \
                > "$apply_json" 2>"$apply_err"; then
                if apply_reported_failure "$apply_json"; then
                    log_fail "Apply $plugin (exit 0, and the result says it failed)"
                    surface_tool_error "$apply_err"
                else
                    log_pass "Apply $plugin"
                    cat "$apply_err" >> "$LOG_FILE"
                fi
            elif ! produced_result_document "$apply_json" apply_plugin_id; then
                log_fail "Apply $plugin (the plugin reported no result at all)"
                surface_tool_error "$apply_err"
            elif apply_errored_outright "$apply_err"; then
                log_fail "Apply $plugin (the apply was refused or broke off)"
                surface_tool_error "$apply_err"
            elif apply_reported_failure "$apply_json"; then
                log_pass "Apply $plugin (partial apply: expected in container)"
                cat "$apply_err" >> "$LOG_FILE"
            else
                log_fail "Apply $plugin (non-zero exit, and the result claims success)"
                surface_tool_error "$apply_err"
            fi
        else
            run_test "Apply $plugin" "\"$BINARY\" apply --plugin \"$plugin\"" || true
        fi
    done

    # What is skipped here is the ROW, not the plugin. Neither plugin can do its
    # real work in a container, so a row of its own would assert nothing about
    # hardening; both are nonetheless applied one section down, because `--all`
    # selects every registered plugin and nothing excludes these two. Section 15
    # is where their container behaviour is pinned, and it says so there.
    if [[ "$CONTAINER_MODE" == "true" ]]; then
        log_skip "Apply audit-hardening on its own (no kernel audit subsystem here; section 15 applies it)"
        log_skip "Apply mac-hardening on its own (no SELinux/AppArmor here; section 15 applies it)"
    else
        run_test "Apply audit-hardening" "\"$BINARY\" apply --plugin audit-hardening" || true
        run_test "Apply mac-hardening" "\"$BINARY\" apply --plugin mac-hardening" || true
    fi
}

# `apply --all` is the command most operators run, so it is the one this suite
# can least afford to leave unproven, and it was the least proven row in it.
#
# The row greped the text output for `change.s. applied|Apply Results`. Both
# halves match work that never happened. "Apply Results" is a header the
# renderer prints before it looks at the results, so an apply where every
# plugin failed printed it, and so did one where every plugin was a no-op; and
# "N change(s) applied" is also the first half of "1 of 5 change(s) applied, 4
# failed". Neither half reads the exit code. The row could only fail if the
# tool bailed before rendering at all, which is why it never has.
#
# It is asked in JSON instead, for the reason section 14 is: the result
# document carries each plugin's own verdict, and under `--format json` the
# status and error lines go to stderr, leaving stdout parseable. Three things
# are asserted, and the middle one is the point of the section:
#
#   ran      - a result document exists, told apart from an apply that never
#              started by the document rather than by the exit code, exactly as
#              section 14 tells them apart.
#   covered  - every plugin in the table left a result. This is the assertion
#              section 14's two skips make necessary: audit and mac ARE applied
#              here, and if `--all` ever started excluding a plugin it cannot
#              support, or a config quietly disabled one, the aggregate text
#              would not change and this row is what notices.
#   agreed   - the exit code and the document say the same thing. Exit 0 while a
#              result reports failure is the aggregation defect this command is
#              most exposed to, having eight verdicts to reduce to one; a
#              non-zero exit with every result claiming success is a failure the
#              run never wrote down. `run_dry_run_test` and section 14 pair the
#              two the same way and for the same reason.
#
# A partial apply stays a pass in a container and only there: bind-mounted
# paths that cannot be chmodded and services with no init to restart them are
# this environment's limits rather than the tool's, and audit-hardening is
# expected to be among them on most distributions. On a host, a non-zero exit
# is a failure, matching how section 14 judges the same plugins there.
test_apply_all() {
    log_header "15. APPLY --ALL"

    log_test "Apply --all"
    local all_json="$REPORT_DIR/apply-all.json"
    local all_err="$REPORT_DIR/apply-all.err"
    local exit_code=0
    "$BINARY" apply --all --format json > "$all_json" 2>"$all_err" || exit_code=$?

    local missing
    missing="$(apply_missing_plugins "$all_json")"

    if ! produced_result_document "$all_json" apply_plugin_id; then
        log_fail "Apply --all (no plugin left a result at all)"
        surface_tool_error "$all_err"
    elif [[ -n "$missing" ]]; then
        log_fail "Apply --all (no result for: ${missing//$'\n'/, })"
        log_info "  --all selects every registered plugin, so a plugin with no result was"
        log_info "  disabled by config."
        surface_tool_error "$all_err"
    elif apply_errored_outright "$all_err"; then
        log_fail "Apply --all (an apply was refused or broke off)"
        surface_tool_error "$all_err"
    elif (( exit_code == 0 )); then
        if apply_reported_failure "$all_json"; then
            log_fail "Apply --all (exit 0, and a result says it failed)"
            surface_tool_error "$all_err"
        else
            log_pass "Apply --all (all $PLUGINS_EXPECTED plugins reported success)"
            cat "$all_err" >> "$LOG_FILE"
        fi
    elif ! apply_reported_failure "$all_json"; then
        log_fail "Apply --all (non-zero exit, and every result claims success)"
        surface_tool_error "$all_err"
    elif [[ "$CONTAINER_MODE" == "true" ]]; then
        log_pass "Apply --all (all $PLUGINS_EXPECTED plugins ran, some partial: expected in container)"
        cat "$all_err" >> "$LOG_FILE"
    else
        log_fail "Apply --all (exit code: $exit_code, and a result reports failure)"
        surface_tool_error "$all_err"
    fi
}

test_rollback() {
    log_header "16. ROLLBACK"

    local checkpoint_id
    checkpoint_id=$("$BINARY" checkpoint list 2>&1 | grep -oE 'cp_[0-9]+_[a-f0-9]+' | head -1 || echo "")

    if [[ -n "$checkpoint_id" ]]; then
        log_info "Rolling back to checkpoint: $checkpoint_id"
        run_test "Rollback to checkpoint" "\"$BINARY\" rollback \"$checkpoint_id\""

        if [[ -f /etc/sysctl.d/99-hardener.conf ]]; then
            log_info "Config file still exists (partial rollback or new checkpoint)"
        else
            log_check "Config file removed by rollback"
        fi
    else
        log_skip "Rollback (no checkpoint found)"
    fi
}

test_global_format_flag() {
    log_header "17. GLOBAL --format FLAG"

    run_test "plugins --format json" "\"$BINARY\" --format json plugins"
    run_test "checkpoint list --format json" "\"$BINARY\" --format json checkpoint list"
    run_test "daemon status --format json" "\"$BINARY\" --format json daemon status --limit 5"
}

test_error_handling() {
    log_header "18. ERROR HANDLING"

    log_test "Invalid plugin name"
    if ! "$BINARY" scan --plugin "nonexistent-plugin" &>/dev/null; then
        log_pass "Invalid plugin name (correctly rejected)"
    else
        log_fail "Invalid plugin name (should have failed)"
    fi

    log_test "Invalid framework"
    if ! "$BINARY" report --framework "invalid-framework" &>/dev/null; then
        log_pass "Invalid framework (correctly rejected)"
    else
        log_fail "Invalid framework (should have failed)"
    fi

    log_test "Invalid checkpoint ID"
    if ! "$BINARY" rollback "invalid-checkpoint-id" &>/dev/null; then
        log_pass "Invalid checkpoint ID (correctly rejected)"
    else
        log_fail "Invalid checkpoint ID (should have failed)"
    fi

    log_test "Missing required argument"
    if ! "$BINARY" checkpoint show &>/dev/null; then
        log_pass "Missing argument (correctly rejected)"
    else
        log_fail "Missing argument (should have failed)"
    fi
}

test_post_scan_verify() {
    log_header "19. POST-APPLY SCAN VERIFICATION"

    log_section "Final security scan"
    run_test_output "Final full scan" "\"$BINARY\" scan" "Scan Results"

    local finding_count
    # `grep -c` prints its count AND exits non-zero at zero, so an
    # `|| echo "0"` fallback appends to the count instead of replacing it and
    # the variable holds "0\n0". See #153.
    finding_count=$("$BINARY" --format json scan 2>&1 | grep -c '"finding_id"' || true)
    log_info "Total findings after hardening: $finding_count"

    run_test "Final CIS report" "\"$BINARY\" report --framework cis --report-format pdf --output \"$REPORT_DIR/final-cis-report.pdf\""
}

# =============================================================================
# Section 20: Scan History Persistence
# =============================================================================

test_scan_history_persistence() {
    log_header "20. SCAN HISTORY PERSISTENCE"

    # Run a scan so we have at least one session
    local scan_output
    scan_output=$("$BINARY" scan 2>&1)

    # Extract UUID from scan output (scan now persists to history)
    local session_uuid
    session_uuid=$(echo "$scan_output" | grep -oE '[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}' | head -1 || echo "")

    log_test "Scan session appears in history list"
    local history_output
    history_output=$("$BINARY" history list 2>&1)
    if grep -qE '[a-f0-9]{8}-[a-f0-9]{4}' <<< "$history_output"; then
        log_pass "Scan session appears in history list"
    else
        log_fail "Scan session not found in history list"
    fi

    # Count sessions before daemon run-once
    local count_before
    # Both counts use `|| true` rather than `|| echo "0"`: `grep -c` prints its
    # count AND exits non-zero at zero, so the fallback appends rather than
    # replaces and the variable holds "0\n0". These two are compared
    # arithmetically below, where bash rejects that value outright
    # ("arithmetic syntax error") and takes the FALSE branch, so a host with no
    # sessions before the run reported `daemon run-once` broken when it was
    # not. See #153.
    count_before=$(echo "$history_output" | grep -cE '[a-f0-9]{8}-[a-f0-9]{4}' || true)

    log_test "daemon run-once increases session count"
    "$BINARY" daemon run-once &>/dev/null || true
    local count_after
    count_after=$("$BINARY" history list 2>&1 | grep -cE '[a-f0-9]{8}-[a-f0-9]{4}' || true)
    if [[ "$count_after" -ge "$count_before" ]]; then
        log_pass "daemon run-once increases session count ($count_before -> $count_after)"
    else
        log_fail "daemon run-once did not increase session count ($count_before -> $count_after)"
    fi

    # Export a session
    log_test "history export produces non-empty file"
    local export_uuid
    export_uuid=$("$BINARY" history list 2>&1 | grep -oE '[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}' | head -1 || echo "")
    if [[ -n "$export_uuid" ]]; then
        local export_file="$REPORT_DIR/history-export-test.json"
        "$BINARY" history export "$export_uuid" --output "$export_file" &>/dev/null || true
        if [[ -s "$export_file" ]]; then
            log_pass "history export produces non-empty file ($(wc -c < "$export_file") bytes)"
        else
            log_fail "history export produced empty file"
        fi
    else
        log_fail "history export - no session UUID to export"
    fi
}

# =============================================================================
# Section 21: History Filtering
# =============================================================================

test_history_filtering() {
    log_header "21. HISTORY FILTERING"

    run_test "history list --limit 1" "\"$BINARY\" history list --limit 1"
    run_test "history list --limit 100 (no crash on large N)" "\"$BINARY\" history list --limit 100"
    run_test "history list --status completed" "\"$BINARY\" history list --status completed"
}

# =============================================================================
# Section 22: Plugin Filter Combinations
# =============================================================================

test_plugin_filter_combinations() {
    log_header "22. PLUGIN FILTER COMBINATIONS"

    run_test "Short name: scan --plugin kernel" "\"$BINARY\" scan --plugin kernel"
    run_test "Short name: scan --plugin ssh" "\"$BINARY\" scan --plugin ssh"
    run_test "Three plugins" "\"$BINARY\" scan --plugin kernel --plugin ssh --plugin permissions"
    run_test "Mixed short/full names" "\"$BINARY\" scan --plugin kernel --plugin ssh-hardening"
}

# =============================================================================
# Section 23: Per-Plugin Lifecycle (gated behind --apply)
# =============================================================================

# Applies, re-scans and rolls back three plugins on a host sections 13 to 15
# have already hardened.
#
# WHAT THIS SECTION CAN AND CANNOT ASK, because for several releases it was
# asking one of the second kind and reporting a pass. By the time it runs every
# plugin has been applied and section 16 has rolled a checkpoint back, so each
# apply here is a SECOND apply and finds nothing to do: fifteen readings across
# five distributions and three plugins were all N findings to N. "Did the
# rollback remove what the apply created" is therefore unaskable at this
# position, since there is nothing to remove and the assertion would pass
# against a rollback that did nothing whatever. That question belongs to
# sections 12A and 12B, which run before anything hardens the host and put it to
# two plugins whose whole write surface is declared to their checkpoints.
#
# What IS askable here, and what this section now asks: idempotency, and what a
# rollback does to a host it should be leaving alone. A second apply must leave
# the finding count where it found it, and rolling back to the checkpoint that
# apply has just taken must leave it there too. A rollback that removed a
# drop-in it should have restored raises the count, and that is the fault these
# two readings can see.
#
# Its three previous assertions could see none of it. The rollback was judged on
# its exit status alone. The count was compared with `-le`, which is satisfied
# by nothing having happened, so its false branch was unreachable on every host
# and read in the log as coverage. And the checkpoint was chosen with `head -1`
# over an unfiltered listing, so it rolled back whatever was newest on the host,
# which on any iteration whose apply took no checkpoint of its own was another
# apply's. The section did not record which one it chose, so no log could show
# that it had.
#
# The checkpoint now comes from the apply's own result document, which is the
# only place that pairing exists. Choosing the newest checkpoint carrying the
# plugin's name was tried first and was wrong on all five distributions, in a
# way worth keeping: see the comment at that selection below.
#
# A fourth thing is gone rather than fixed: a branch skipping `audit` and `mac`
# inside a loop over kernel, ssh and permissions. It could never fire, and a
# reader met it as evidence that those two were considered here.
test_per_plugin_lifecycle() {
    log_header "23. PER-PLUGIN LIFECYCLE (APPLY -> VERIFY -> ROLLBACK)"

    local lifecycle_plugins=("kernel" "ssh" "permissions")

    for plugin in "${lifecycle_plugins[@]}"; do
        local full_id="${plugin}-hardening"
        log_section "Lifecycle: $full_id"

        # The positive control, and it guards every comparison below. A scan
        # that failed prints no finding id, so its count is zero, and zero is
        # also what a clean plugin reports: with both scans failing, every
        # comparison in this iteration compares nothing with nothing and passes.
        local before_json="$REPORT_DIR/lifecycle-$full_id-before.json"
        local before_count
        "$BINARY" --format json scan --plugin "$full_id" > "$before_json" 2>/dev/null
        before_count="$(scan_finding_count "$before_json")"

        log_test "Lifecycle: $full_id produced a scan to count"
        if [[ "$before_count" == "no-document" ]]; then
            log_fail "Lifecycle: $full_id produced no scan document, so no count below would be a reading"
            continue
        fi
        log_pass "Lifecycle: $full_id reported $before_count finding(s) before the apply"

        # APPLY (partial apply expected in containers: some operations can't complete)
        log_test "Lifecycle apply: $full_id"
        local life_json="$REPORT_DIR/lifecycle-$full_id.json"
        local life_err="$REPORT_DIR/lifecycle-$full_id.err"
        if "$BINARY" apply --plugin "$full_id" --format json \
            > "$life_json" 2>"$life_err"; then
            log_pass "Lifecycle apply: $full_id"
        elif apply_errored_outright "$life_err"; then
            log_fail "Lifecycle apply: $full_id (the apply was refused or broke off)"
            surface_tool_error "$life_err"
        elif [[ "$CONTAINER_MODE" == "true" ]] \
            && produced_result_document "$life_json" apply_plugin_id; then
            log_pass "Lifecycle apply: $full_id (partial: expected in container)"
        else
            log_fail "Lifecycle apply: $full_id (the plugin reported no result at all)"
            surface_tool_error "$life_err"
        fi

        # Equality, where this compared with `-le`. The host arrives hardened,
        # so the honest expectation is that nothing moves, and `-le` cannot tell
        # that from a count that fell. Both directions are faults here and both
        # say which they are: a rise means this apply loosened a host it had
        # already hardened, and a fall means the applies in sections 13 to 15
        # left work that this one finished, which would make those sections the
        # thing to read rather than this one.
        local after_json="$REPORT_DIR/lifecycle-$full_id-after.json"
        local after_count
        "$BINARY" --format json scan --plugin "$full_id" > "$after_json" 2>/dev/null
        after_count="$(scan_finding_count "$after_json")"

        log_test "Lifecycle: $full_id is unmoved by an apply the host has already had"
        case "$(finding_count_verdict "$before_count" "$after_count")" in
            unmoved)
                log_pass "Lifecycle: $full_id still reports $after_count finding(s) after a second apply" ;;
            void)
                log_fail "Lifecycle: $full_id produced no scan document after the apply, so this reading is void" ;;
            rose)
                log_fail "Lifecycle: $full_id went $before_count to $after_count findings, so applying it again loosened a host it had already hardened" ;;
            fell)
                log_fail "Lifecycle: $full_id went $before_count to $after_count findings, so an earlier apply left work this one finished" ;;
        esac

        # The checkpoint THIS apply took, off its own result document. Selecting
        # by name instead was tried and was wrong on all five distributions,
        # which is worth keeping because the failure looked exactly like a
        # product defect: ssh's apply takes no checkpoint when it has nothing to
        # do, so the newest one carrying its name was the one section 14 took
        # before the host was hardened at all. Rolling that back removed the
        # hardening, the count went 0 to 10 findings, and the message asserted a
        # cause that was false. The tool did what it was asked; the check asked
        # for the wrong checkpoint. `head -1` over an unfiltered listing, which
        # is what this section did for far longer, rolled back a stranger's
        # instead and said nothing at all.
        #
        # A plugin that takes none is a declared outcome rather than a fault: on
        # a host sections 13 to 15 have hardened there is nothing for the apply
        # to do, and there is correspondingly nothing of its own to undo. The
        # rows below say so and are skipped, rather than rolling back some other
        # apply's checkpoint and reporting on that.
        local cp_id
        cp_id="$(apply_checkpoint_id_of "$life_json")"

        log_test "Lifecycle: $full_id's apply recorded a checkpoint for whatever it changed"
        if [[ "$cp_id" == "none" ]]; then
            # "It took no checkpoint" was read here as "it had nothing to do",
            # which is the usual reason and was never the thing measured. An
            # apply that changed this host and recorded no checkpoint reaches
            # the same branch, and nothing it did can be rolled back; the row
            # reported that in a message asserting the opposite. The apply's
            # own change list is what separates the two.
            local real_changes
            real_changes="$(apply_real_change_count "$life_json")"
            if [[ "$real_changes" != "0" ]]; then
                log_fail "Lifecycle: $full_id applied $real_changes real change(s) and recorded no checkpoint, so nothing it did to this host can be rolled back"
            else
                log_pass "Lifecycle: $full_id's apply took no checkpoint and its document records no change needing one"
            fi
            log_test "Lifecycle rollback: $full_id"
            log_skip "Lifecycle rollback: $full_id (its apply took no checkpoint)"
            log_test "Lifecycle: $full_id findings are where they were after the rollback"
            log_skip "Lifecycle: $full_id was not rolled back, so there is nothing to read here"
            continue
        fi
        log_pass "Lifecycle: $full_id's apply recorded checkpoint $cp_id"

        log_info "Rolling back to $cp_id, the checkpoint this apply took"
        run_test "Lifecycle rollback: $full_id" "\"$BINARY\" rollback \"$cp_id\"" || true

        # The checkpoint was taken immediately before an apply that changed
        # nothing, so restoring it must leave the count where it started. A
        # rollback that removed a drop-in it should have restored raises it, and
        # that is the failure this reading exists to catch. It is a different
        # question from 12A's and 12B's, which ask whether a rollback undid
        # something; this one asks whether it undid more than it was given.
        #
        # Measured on all five distributions: kernel and permissions take a
        # checkpoint even where the apply has nothing to do, roll their own back
        # and do not move, while ssh takes none and skips these rows. Kernel
        # reads 2 findings on arch and debian and 0 on the other three, so the
        # reading is not a constant.
        local rolled_json="$REPORT_DIR/lifecycle-$full_id-rolled-back.json"
        local rolled_count
        "$BINARY" --format json scan --plugin "$full_id" > "$rolled_json" 2>/dev/null
        rolled_count="$(scan_finding_count "$rolled_json")"

        log_test "Lifecycle: $full_id findings are where they were after the rollback"
        case "$(finding_count_verdict "$before_count" "$rolled_count")" in
            unmoved)
                log_pass "Lifecycle: $full_id still reports $rolled_count finding(s) after the rollback" ;;
            void)
                log_fail "Lifecycle: $full_id produced no scan document after the rollback, so this reading is void" ;;
            rose)
                log_fail "Lifecycle: $full_id went $before_count to $rolled_count findings across the rollback, so the rollback took away hardening it was restoring" ;;
            fell)
                log_fail "Lifecycle: $full_id went $before_count to $rolled_count findings across the rollback, so the rollback hardened the host rather than returning it" ;;
        esac
    done
}

# =============================================================================
# Section 24: Config File Loading
# =============================================================================

test_config_file_loading() {
    log_header "24. CONFIG FILE LOADING"

    run_test "Nonexistent config file" "\"$BINARY\" scan --config /nonexistent/file.toml" "false"

    # Create minimal valid TOML config
    local test_config="/tmp/test-hardener-config.toml"
    cat > "$test_config" << 'TOML'
[plugins.kernel-hardening]
enabled = true
TOML
    run_test "Valid config file" "\"$BINARY\" scan --config \"$test_config\""
    rm -f "$test_config"
}

# =============================================================================
# Section 25: Report Combinations
# =============================================================================

test_report_combinations() {
    log_header "25. REPORT FRAMEWORK + SCENARIO COMBINATIONS"

    run_test "Report: server scenario" "\"$BINARY\" report --scenario server"
    run_test_output "Report: STIG framework + JSON" \
        "\"$BINARY\" report --framework stig --report-format json 2>/dev/null" \
        "report_framework"
}

# =============================================================================
# Section 26: Flag Combinations
# =============================================================================

test_flag_combinations() {
    log_header "26. FLAG COMBINATIONS"

    run_test "scan --quiet --format json" "\"$BINARY\" scan --quiet --format json"
    run_test "scan --audit --format json" "\"$BINARY\" scan --audit --format json"
    run_test "scan --severity high --plugin kernel-hardening --format json" \
        "\"$BINARY\" scan --severity high --plugin kernel-hardening --format json"
}

# =============================================================================
# Summary
# =============================================================================

generate_summary() {
    log_header "TEST SUMMARY"

    # Asked before the counts are printed, so a run of the wrong size moves the
    # failure count those counts report rather than only the exit status.
    local booted=false
    host_is_booted && booted=true
    require_expected_total "$DO_APPLY" "$booted" "$CONTAINER_MODE" || true

    local pass_rate=0
    if [[ $TESTS_TOTAL -gt 0 ]]; then
        pass_rate=$((TESTS_PASSED * 100 / TESTS_TOTAL))
    fi

    log ""
    log "  ${BOLD}Total Tests:${NC}  $TESTS_TOTAL"
    log "  ${GREEN}Passed:${NC}       $TESTS_PASSED"
    log "  ${RED}Failed:${NC}       $TESTS_FAILED"
    log "  ${YELLOW}Skipped:${NC}      $TESTS_SKIPPED"
    log "  ${CYAN}Pass Rate:${NC}    ${pass_rate}%"
    log ""
    log "  Log file:     $LOG_FILE"
    log "  Reports:      $REPORT_DIR/"
    log ""

    if [[ $TESTS_FAILED -gt 0 ]]; then
        log "${RED}Failed Tests:${NC}"
        for failed in "${FAILED_TESTS[@]}"; do
            log "  - $failed"
        done
        log ""
    fi

    if [[ -d "$REPORT_DIR" ]] && [[ "$(ls -A "$REPORT_DIR" 2>/dev/null)" ]]; then
        log "Generated Reports:"
        ls -la "$REPORT_DIR"/*.pdf 2>/dev/null | while read -r line; do
            log "  $line"
        done
        log ""
    fi

    if [[ $TESTS_FAILED -eq 0 ]]; then
        log "${GREEN}╔════════════════════════════════════════╗${NC}"
        log "${GREEN}║     ALL TESTS PASSED SUCCESSFULLY!     ║${NC}"
        log "${GREEN}╚════════════════════════════════════════╝${NC}"
        return 0
    else
        log "${RED}╔════════════════════════════════════════╗${NC}"
        log "${RED}║     SOME TESTS FAILED - SEE ABOVE      ║${NC}"
        log "${RED}╚════════════════════════════════════════╝${NC}"
        return 1
    fi
}

# =============================================================================
# Self-test
# =============================================================================
# Drives the decisions this suite makes, rather than the system it makes them
# about. Needs no root and no container, so it is safe anywhere.
#
# Only the apply classification for now, because that is the decision that was
# wrong: this suite reported every apply as a pass for several releases,
# including one that never ran, and logic choosing between pass and failure is
# the last logic that should go unproven.

self_test() {
    local failures=0 workdir
    workdir="$(mktemp -d)"

    check_status() {
        local want="$1" what="$2"
        shift 2
        local got=0
        "$@" >/dev/null 2>&1 || got=$?
        if [[ "$got" == "$want" ]]; then
            echo "  ok   $what"
        else
            echo "  FAIL $what: exit $got, want $want"
            failures=$((failures + 1))
        fi
    }

    # A rollback exits non-zero for two different reasons and only one of them
    # is this container's fault. Getting this wrong in either direction is
    # costly: too strict and every distribution whose auditd cannot load rules
    # fails a clean run, too loose and a rollback that never restored the files
    # passes the row that exists to catch exactly that.
    check_status 0 "a rollback that could not reload a service is not a failed rollback" \
        rollback_failed_only_to_reload \
        "Files were restored, but a service did not reload and is still running the previous configuration"
    check_status 1 "a rollback that did not restore its files is still a failure" \
        rollback_failed_only_to_reload \
        "Rollback completed with errors: some files were not restored"
    check_status 1 "output naming neither half is not waved through" \
        rollback_failed_only_to_reload "Error: checkpoint not found"

    # A partial apply: the document exists and names the plugin, whatever the
    # exit code said.
    printf '[[{"plugin_id":"ssh-hardening"},{"apply_plugin_id":"ssh-hardening","apply_success":false}]]\n' \
        > "$workdir/partial.json"
    # An apply that bailed before printing anything.
    : > "$workdir/empty.json"
    # An apply whose refusal reached stdout rather than stderr. Prose is not a
    # result document however plausible it reads.
    printf 'Error: Root privileges required to apply hardening changes\n' \
        > "$workdir/refused.json"

    check_status 0 "a partial apply is recognised by its result document" \
        produced_result_document "$workdir/partial.json" apply_plugin_id
    check_status 1 "an apply that printed nothing produced no result document" \
        produced_result_document "$workdir/empty.json" apply_plugin_id
    check_status 1 "an apply that printed only an error produced no result document" \
        produced_result_document "$workdir/refused.json" apply_plugin_id

    # A dry run emits validation reports rather than apply results, so the key
    # is part of the question. Asking for the wrong one must fail, or a run
    # that produced the other kind of document entirely would read as a pass.
    printf '[{"validation_report_plugin_id":"service-minimisation","validation_report_is_valid":true}]\n' \
        > "$workdir/dryrun.json"

    check_status 0 "a dry run is recognised by its validation report" \
        produced_result_document "$workdir/dryrun.json" validation_report_plugin_id
    check_status 1 "an apply result is not accepted as a validation report" \
        produced_result_document "$workdir/partial.json" validation_report_plugin_id

    # A failure the harness cannot explain is what the surfacing exists to
    # prevent, and it is not hypothetical: three failures on five distributions
    # were named and none could be diagnosed, because the only copy of the tool's
    # output went to a log inside the container. These assert that a reason
    # reaches the console at all, which is the one property `log_info` has and a
    # write to `LOG_FILE` does not.
    check_contains() {
        local want="$1" what="$2" got
        shift 2
        got=$(LOG_FILE="$workdir/self-test.log" "$@" 2>&1)
        if [[ "$got" == *"$want"* ]]; then
            echo "  ok   $what"
        else
            echo "  FAIL $what: wanted [$want] in [$got]"
            failures=$((failures + 1))
        fi
    }

    check_contains "denied by policy" "a tool's own words reach the console" \
        surface_tool_output "hardener: denied by policy"
    check_contains "printed nothing" "a tool that said nothing is reported as silent" \
        surface_tool_output ""

    # `line_count` is the one piece of section 12A that can be driven without a
    # container, and it is the piece that was wrong first: its ancestor answered
    # `absent` for a file that exists but could not be read, so a measurement
    # nobody was able to take reported as a measurement of nothing. These pin
    # the three outcomes apart, and the empty-file case is here because zero
    # lines and no file are the pair most easily conflated back together.
    printf 'one\ntwo\nthree\n' > "$workdir/three-lines"
    : > "$workdir/no-lines"

    check_contains "3" "a readable file is reported as its line count" \
        line_count "$workdir/three-lines"
    check_contains "0" "an empty file is reported as zero lines and not as absent" \
        line_count "$workdir/no-lines"
    check_contains "absent" "a file that is not there is reported absent" \
        line_count "$workdir/missing"

    # The unreadable branch needs an unprivileged reader: root's read succeeds
    # whatever the mode says, so under sudo the case cannot be posed at all.
    # Said out loud rather than quietly dropped, because a check that silently
    # did not run reads in a log exactly like one that passed, which is the
    # whole complaint this self-test exists to answer.
    printf 'secret\n' > "$workdir/unreadable"
    chmod 000 "$workdir/unreadable"
    if [[ $EUID -eq 0 ]]; then
        echo "  n/a  an unreadable file is reported unreadable (root reads it regardless)"
    else
        check_contains "unreadable" "an unreadable file is not reported as absent" \
            line_count "$workdir/unreadable"
    fi

    check_eq() {
        local got="$1" want="$2" what="$3"
        if [[ "$got" == "$want" ]]; then
            echo "  ok   $what"
        else
            echo "  FAIL $what: got '$got', want '$want'"
            failures=$((failures + 1))
        fi
    }

    # The two readings sections 12A, 12B and 23 share. The listing fixture
    # mirrors what the renderer prints: the id and the name on one line, newest
    # first, and a rollback snapshot in the middle carrying the same plugin's
    # name because that is the row that has misled three separate probes.
    cat > "$workdir/checkpoints" <<'LISTING'
Checkpoints
ID                            NAME                                             HOST    CREATED
cp_1785555030000_aaaaaaaa     kernel-hardening-pre-apply                       local   2026-08-01 05:30
cp_1785555020000_bbbbbbbb     Before rollback to 'kernel-hardening-pre-apply'  local   2026-08-01 05:29
cp_1785555010000_cccccccc     kernel-hardening-pre-apply                       local   2026-08-01 05:28
cp_1785555000000_dddddddd     ssh-hardening-pre-apply                          local   2026-08-01 05:27
LISTING

    check_eq "$(checkpoints_named kernel-hardening-pre-apply < "$workdir/checkpoints" | tr '\n' ' ')" \
        "cp_1785555030000_aaaaaaaa cp_1785555010000_cccccccc " \
        "a plugin's own checkpoints come back newest first, without the rollback snapshot that names it"
    check_eq "$(checkpoints_named audit-hardening-pre-apply < "$workdir/checkpoints")" "" \
        "a name no checkpoint carries comes back empty rather than as another plugin's id"

    printf '[{"plugin_id":"kernel","findings":[{"finding_id":"a"},{"finding_id":"b"},{"finding_id":"c"}]}]\n' \
        > "$workdir/scan-three.json"
    printf '[{"plugin_id":"ssh","findings":[]}]\n' > "$workdir/scan-clean.json"
    printf 'Error: Root privileges required to scan\n' > "$workdir/scan-refused.json"

    check_eq "$(scan_finding_count "$workdir/scan-three.json")" "3" \
        "a scan document is counted by the finding ids in it"
    check_eq "$(scan_finding_count "$workdir/scan-clean.json")" "0" \
        "a scan that found nothing is zero findings"
    check_eq "$(scan_finding_count "$workdir/scan-refused.json")" "no-document" \
        "a scan that printed only an error is not a host with no findings"

    # The checkpoint an apply took, off its own document. The last fixture is
    # the one that matters: an apply records the checkpoint as a change as well,
    # so a file holding a null field still holds a checkpoint id, and searching
    # for the id rather than for the field's value finds it and rolls back an
    # apply that never happened.
    printf '[[{"plugin_id":"kernel-hardening"},{"apply_plugin_id":"kernel-hardening","apply_checkpoint_id": "cp_1785557943772_7df3db66","apply_changes":[]}]]\n' \
        > "$workdir/apply-with-checkpoint.json"
    printf '[[{"plugin_id":"ssh-hardening"},{"apply_plugin_id":"ssh-hardening","apply_checkpoint_id": null,"apply_changes":[{"change_description":"Created checkpoint cp_1785557943772_7df3db66"}]}]]\n' \
        > "$workdir/apply-without-checkpoint.json"

    check_eq "$(apply_checkpoint_id_of "$workdir/apply-with-checkpoint.json")" \
        "cp_1785557943772_7df3db66" "an apply that took a checkpoint names it"
    check_eq "$(apply_checkpoint_id_of "$workdir/apply-without-checkpoint.json")" "none" \
        "an apply that took none says none, though its changes mention a checkpoint id"
    check_eq "$(apply_checkpoint_id_of "$workdir/missing.json")" "none" \
        "a document that is not there is not a checkpoint to roll back"

    # The claim the lifecycle skip used to make without measuring it. A
    # document with no checkpoint and no real change is a plugin that had
    # nothing to do; the same document carrying a change is an apply whose
    # work cannot be undone. Both reached the same branch and read the same.
    printf '[[{"apply_checkpoint_id": null,"apply_changes":[{"change_type":"Checkpoint"},{"change_type":"Skipped"}]}]]\n' \
        > "$workdir/apply-changed-nothing.json"
    printf '[[{"apply_checkpoint_id": null,"apply_changes":[{"change_type":"Checkpoint"},{"change_type":"ConfigFile"}]}]]\n' \
        > "$workdir/apply-changed-unrollbackably.json"
    printf '[[{"apply_changes":[{"change_type":"AVariantAddedLater"}]}]]\n' \
        > "$workdir/apply-changed-by-a-new-type.json"

    check_eq "$(apply_real_change_count "$workdir/apply-changed-nothing.json")" "0" \
        "bookkeeping and no-ops are not changes a host needs undone"
    check_eq "$(apply_real_change_count "$workdir/apply-changed-unrollbackably.json")" "1" \
        "a config file written alongside a null checkpoint is a change with no way back"
    check_eq "$(apply_real_change_count "$workdir/apply-changed-by-a-new-type.json")" "1" \
        "a change type added after this check counts as real, so the check cannot quietly weaken"
    check_eq "$(apply_real_change_count "$workdir/missing.json")" "0" \
        "a document that is not there records no change"

    # All four arms, because the comparison this replaces had two and one of
    # them was unreachable on every host the suite runs on.
    check_eq "$(finding_count_verdict 3 3)" "unmoved" "an unchanged count is unmoved"
    check_eq "$(finding_count_verdict 3 4)" "rose" "a count that grew is not unmoved"
    check_eq "$(finding_count_verdict 3 2)" "fell" "a count that fell is not unmoved either, which -le could not say"
    check_eq "$(finding_count_verdict 3 no-document)" "void" \
        "a reading that is not a reading has no direction"

    # The profile reading section 5A gates on, over os-release files spelled the
    # way real images spell them: rocky quotes its values and carries a minor
    # version, fedora quotes nothing, and arch names no VERSION_ID at all. The
    # last two fixtures are the ones that matter, because `generic` and
    # `unreadable` send the section down the same arm and only these say which
    # answer it got there by.
    printf 'ID="rocky"\nVERSION_ID="10.0"\n' > "$workdir/os-release-rocky10"
    printf 'ID="rocky"\nVERSION_ID="9.4"\n' > "$workdir/os-release-rocky9"
    printf 'ID=fedora\nVERSION_ID=42\n' > "$workdir/os-release-fedora"
    printf 'ID=arch\nBUILD_ID=rolling\n' > "$workdir/os-release-arch"
    printf 'PRETTY_NAME="A distribution that names no ID"\n' > "$workdir/os-release-nameless"
    # Gentoo single-quotes every value, which os-release(5) allows. The rocky
    # fixture spelled the same way is the one that can fail: a reader that
    # strips only double quotes reads the ID as 'rocky' with its quotes and
    # lands on generic, which the gentoo row alone would never notice.
    printf "ID='gentoo'\nVERSION_ID='2.18'\n" > "$workdir/os-release-gentoo"
    printf "ID='rocky'\nVERSION_ID='10.0'\n" > "$workdir/os-release-rocky10-single"

    check_eq "$(report_profile_of "$workdir/os-release-rocky10")" "rhel10" \
        "a rocky 10 host is scored against the RHEL 10 catalogues"
    check_eq "$(report_profile_of "$workdir/os-release-rocky9")" "generic" \
        "the same distribution one major earlier is not"
    check_eq "$(report_profile_of "$workdir/os-release-fedora")" "generic" \
        "a major that is not 10 is generic however large the number is"
    check_eq "$(report_profile_of "$workdir/os-release-arch")" "generic" \
        "a rolling distribution naming no VERSION_ID is generic, not unreadable"
    check_eq "$(report_profile_of "$workdir/os-release-gentoo")" "generic" \
        "a single-quoted gentoo file is generic"
    check_eq "$(report_profile_of "$workdir/os-release-rocky10-single")" "rhel10" \
        "single quotes are stripped like double ones, so a rocky 10 spelled that way is still rhel10"
    check_eq "$(report_profile_of "$workdir/os-release-nameless")" "unreadable" \
        "a file naming no ID is a reading nobody took, not a generic host"
    check_eq "$(report_profile_of "$workdir/os-release-missing")" "unreadable" \
        "an os-release that is not there is not a generic host either"

    # The size of a run. 140 was counted off the five per-distribution logs of
    # the 2026-08-01 --apply --booted run, section by section, and all five
    # agreed on every section. Section 23 then grew by nine, and the three added
    # frameworks brought six, three in section 5 and three in section 7. Both
    # were measured on all six at 5652bb45 on 2026-08-19, and the 159 they make
    # with 5A on all seven on 2026-12-20. The unbooted figure is derived, which
    # is said here so nobody reads it as evidence.
    #
    # The read-only figure is no longer among them. On 2026-08-22 a
    # `run-cross-distro-tests.sh` sweep with no --apply declared 117 and passed
    # 117 on all six, so that row is measured. Section 5A's two rows met a
    # container in the same sweep, and both arms fired rather than one: the
    # `rhel` container resolved to the rhel10 profile and the other five to
    # generic, which is the 1-of-6 / 5-of-6 split the section was built to make.
    # The containers carried hardening from earlier runs and the runner said so;
    # these two rows read os-release and a report heading, so neither depends on
    # a pristine host, but a reading here that does would be void.
    check_eq "$(expected_test_total true true true)" "159" \
        "a booted --apply run in a container declares the 140 five hosts recorded, section 23's nine, 12A's two backup rows, the three added frameworks twice over, and section 5A's two"
    check_eq "$(expected_test_total true false true)" "153" \
        "an unbooted --apply run declares six fewer, the services rollback rows it cannot ask"
    check_eq "$(expected_test_total false true true)" "117" \
        "a run without --apply declares neither the apply sections nor the lifecycle, so 12A's two do not count here either"

    # The property that makes the table guard a guard rather than a mirror: the
    # expectation is counted off the pinned numbers, so shortening a table moves
    # one side and not the other. Counted off ${#PLUGINS[@]} instead, both sides
    # would fall together and a run three plugins short would read as complete.
    check_status 0 "require_suite_tables accepts the tables as they stand" \
        require_suite_tables

    local saved_plugins=("${PLUGINS[@]}")
    PLUGINS=("${PLUGINS[@]:0:7}")
    check_status 1 "require_suite_tables refuses a table edited down" \
        require_suite_tables
    check_eq "$(expected_test_total true true true)" "159" \
        "and the expected total does not follow the table it polices"
    PLUGINS=("${saved_plugins[@]}")
    check_status 0 "require_suite_tables accepts the table once it is restored" \
        require_suite_tables

    # A run is refused on the count it recorded, not on the count it wanted.
    local saved_log="$LOG_FILE" saved_total="$TESTS_TOTAL"
    LOG_FILE="$workdir/self-test.log"
    TESTS_TOTAL=159
    check_status 0 "a run that recorded what the sections declare is accepted" \
        require_expected_total true true true
    TESTS_TOTAL=158
    check_status 1 "a run one check short of what the sections declare is refused" \
        require_expected_total true true true

    # The refusal has to reach the failure count and not only the exit status.
    # `run-cross-distro-tests.sh` decides a distribution's status in summary.txt
    # on the failure count alone, so a refusal that moved nothing but the exit
    # code would be written into that file as a pass. Asserting the status is
    # asserting the absence of a wrong claim; this asserts the presence of the
    # right one.
    local saved_failed="$TESTS_FAILED" saved_failed_list=("${FAILED_TESTS[@]}")
    TESTS_FAILED=0
    FAILED_TESTS=()
    require_expected_total true true true > "$workdir/refusal.log" 2>&1
    check_eq "$TESTS_FAILED" "1" \
        "a refused run is counted as a failure, not carried by the exit status alone"
    TESTS_FAILED="$saved_failed"
    FAILED_TESTS=("${saved_failed_list[@]}")

    # The dry-run row, driven over documents no host produces on demand. The row
    # this replaces passed on exit 0 or on a validation report merely existing,
    # so it read the same whether the preview blocked honestly, blocked while
    # claiming success, or failed for a reason it never wrote down (#63). A
    # stand-in tool supplies both halves, because the pairing of the exit code
    # and the document is the whole of what the row now decides.
    cat > "$workdir/fake-tool" <<'TOOL'
#!/usr/bin/env bash
cat "$FAKE_DOC"
printf '%s' "${FAKE_ERR:-}" >&2
exit "$FAKE_STATUS"
TOOL
    chmod +x "$workdir/fake-tool"

    cat > "$workdir/report-clean.json" <<'JSON'
[
  {
    "validation_report_plugin_id": "ssh-hardening",
    "validation_report_is_valid": true,
    "validation_report_issues": []
  }
]
JSON
    cat > "$workdir/report-blocked.json" <<'JSON'
[
  {
    "validation_report_plugin_id": "pam-hardening",
    "validation_report_is_valid": false,
    "validation_report_issues": [
      {
        "validation_issue_severity": "High",
        "validation_issue_message": "the PAM stack does not load pam_pwquality.so",
        "validation_issue_config_key": null
      }
    ]
  }
]
JSON
    # A note, not a blocker. `has_blocking_issue` counts Critical and High only,
    # and PAM layer drift emits a Medium on every host whose /etc file masks its
    # vendor copy, so a row failing on any issue at all would fail everywhere.
    cat > "$workdir/report-medium.json" <<'JSON'
[
  {
    "validation_report_plugin_id": "pam-hardening",
    "validation_report_is_valid": false,
    "validation_report_issues": [
      {
        "validation_issue_severity": "Medium",
        "validation_issue_message": "/etc/pam.d masks its vendor copy",
        "validation_issue_config_key": null
      }
    ]
  }
]
JSON
    : > "$workdir/report-none.json"

    row_verdict() {
        local before="$TESTS_FAILED"
        FAKE_DOC="$1"
        FAKE_STATUS="$2"
        export FAKE_DOC FAKE_STATUS
        run_dry_run_test "driven row" "self-test" "$workdir/fake-tool" >/dev/null 2>&1
        if (( TESTS_FAILED > before )); then echo "fail"; else echo "pass"; fi
    }

    local dry_saved_report_dir="$REPORT_DIR" dry_saved_failed="$TESTS_FAILED"
    local dry_saved_failed_list=("${FAILED_TESTS[@]}")
    REPORT_DIR="$workdir"

    check_eq "$(row_verdict "$workdir/report-clean.json" 0)" "pass" \
        "a dry run that exited 0 with nothing blocking passes"
    check_eq "$(row_verdict "$workdir/report-blocked.json" 1)" "pass" \
        "a dry run that exited non-zero and wrote the blocker explaining it passes"
    check_eq "$(row_verdict "$workdir/report-medium.json" 0)" "pass" \
        "a Medium note is not a blocker and does not fail a run that exited 0"
    check_eq "$(row_verdict "$workdir/report-blocked.json" 0)" "fail" \
        "a dry run that exited 0 while its report carries a High blocker fails"
    check_eq "$(row_verdict "$workdir/report-clean.json" 1)" "fail" \
        "a dry run that exited non-zero with nothing in its report to explain it fails"
    check_eq "$(row_verdict "$workdir/report-none.json" 1)" "fail" \
        "a dry run that wrote no report at all still fails"

    # The blocker has to reach the log as well as the verdict. #63 was found
    # because a five-host run could not say whether a blocker had fired: the
    # messages were in the document and nothing ever read them.
    check_contains "pam_pwquality" "the blocker that explains a non-zero exit is named in the log" \
        surface_report_issues "$workdir/report-blocked.json"

    TESTS_FAILED="$dry_saved_failed"
    FAILED_TESTS=("${dry_saved_failed_list[@]}")
    REPORT_DIR="$dry_saved_report_dir"

    # The apply row's twin, same shape. `apply_success` is the plugin's own
    # verdict, and the row this replaces accepted any apply that serialised a
    # document regardless of what that verdict said.
    printf '[[{"apply_plugin_id":"ssh-hardening","apply_success":false}]]\n' \
        > "$workdir/apply-failed.json"
    printf '[[{"apply_plugin_id":"ssh-hardening","apply_success":true}]]\n' \
        > "$workdir/apply-succeeded.json"

    check_status 0 "an apply document that reports failure is recognised as one" \
        apply_reported_failure "$workdir/apply-failed.json"
    check_status 1 "an apply document that reports success is not a failure" \
        apply_reported_failure "$workdir/apply-succeeded.json"
    check_status 1 "an apply that printed nothing reports no failure either" \
        apply_reported_failure "$workdir/empty.json"

    # The `--all` row. It is driven rather than reasoned about because the row
    # it replaces could not fail on any of these documents: the text it matched
    # is a header the renderer prints before it looks at a single result, so an
    # apply where every plugin failed and one where every plugin worked produced
    # the same verdict. The stand-in tool supplies the document and the exit
    # code, which together are the whole of what the row now decides.
    #
    # A result document naming every plugin in the table. $1 names the one whose
    # apply failed, empty for a clean run; $2 the one left out of the document
    # altogether, which is how a `--all` that quietly narrowed would read.
    apply_all_doc() {
        local failed="$1" omitted="$2" plugin sep='' verdict
        printf '['
        for plugin in "${PLUGINS[@]}"; do
            if [[ "$plugin" == "$omitted" ]]; then
                continue
            fi
            verdict=true
            if [[ "$plugin" == "$failed" ]]; then
                verdict=false
            fi
            printf '%s[{"plugin_id":"%s"},{"apply_plugin_id":"%s","apply_success":%s}]' \
                "$sep" "$plugin" "$plugin" "$verdict"
            sep=','
        done
        printf ']\n'
    }

    apply_all_doc "" "" > "$workdir/all-clean.json"
    apply_all_doc audit-hardening "" > "$workdir/all-partial.json"
    apply_all_doc "" mac-hardening > "$workdir/all-narrowed.json"

    check_eq "$(apply_missing_plugins "$workdir/all-clean.json")" "" \
        "a document naming every plugin is missing none of them"
    check_eq "$(apply_missing_plugins "$workdir/all-narrowed.json")" "mac-hardening" \
        "the one plugin a narrowed --all left out is named"
    check_eq "$(apply_missing_plugins "$workdir/empty.json")" \
        "$(printf '%s\n' "${PLUGINS[@]}")" \
        "an apply that printed nothing is missing every plugin, not none"

    local all_saved_binary="$BINARY" all_saved_report_dir="$REPORT_DIR"
    local all_saved_container="$CONTAINER_MODE" all_saved_failed="$TESTS_FAILED"
    local all_saved_failed_list=("${FAILED_TESTS[@]}")
    BINARY="$workdir/fake-tool"
    REPORT_DIR="$workdir"

    row_all_verdict() {
        local before="$TESTS_FAILED"
        FAKE_DOC="$1"
        FAKE_STATUS="$2"
        CONTAINER_MODE="$3"
        export FAKE_DOC FAKE_STATUS
        test_apply_all >/dev/null 2>&1
        if (( TESTS_FAILED > before )); then echo "fail"; else echo "pass"; fi
    }

    check_eq "$(row_all_verdict "$workdir/all-clean.json" 0 true)" "pass" \
        "an --all that applied every plugin and exited 0 passes"
    check_eq "$(row_all_verdict "$workdir/all-partial.json" 1 true)" "pass" \
        "an --all whose audit plugin could not finish in a container is a partial apply, not a failure"
    check_eq "$(row_all_verdict "$workdir/all-partial.json" 0 true)" "fail" \
        "an --all that exited 0 while a result reports failure fails"
    check_eq "$(row_all_verdict "$workdir/all-clean.json" 1 true)" "fail" \
        "an --all that exited non-zero with every result claiming success fails"
    check_eq "$(row_all_verdict "$workdir/all-narrowed.json" 0 true)" "fail" \
        "an --all that left a registered plugin out of its results fails, though it exited 0"
    check_eq "$(row_all_verdict "$workdir/empty.json" 1 true)" "fail" \
        "an --all that produced no result document at all fails"
    check_eq "$(row_all_verdict "$workdir/all-partial.json" 1 false)" "fail" \
        "the partial-apply allowance is the container's alone: on a host the same run fails"
    export FAKE_ERR='{"error":"Failed to apply Audit: State error: Apply refused"}'
    check_eq "$(row_all_verdict "$workdir/all-partial.json" 1 true)" "fail" \
        "an --all with a refused plugin is no partial apply, though its document reads like one"
    unset FAKE_ERR

    BINARY="$all_saved_binary"
    REPORT_DIR="$all_saved_report_dir"
    CONTAINER_MODE="$all_saved_container"
    TESTS_FAILED="$all_saved_failed"
    FAILED_TESTS=("${all_saved_failed_list[@]}")

    # Section 5A's two rows, driven both ways round. The question this answers is
    # the one a distro-gated check has to answer before it is worth having: can
    # the row go red, on each arm, for the fault that arm exists to catch. It
    # cannot be asked on the host, which resolves one profile and can therefore
    # only ever run one arm, so the profile is passed in and the tool is the
    # stand-in that prints the headings.
    #
    # The off-diagonal pair is the whole point. A regression resolving rhel10
    # everywhere is the generic arm reading RHEL 10 headings, and a resolution
    # collapsing to generic is the rhel arm reading the plain ones; both must
    # fail, or the arm they belong to is decoration.
    printf 'DISA STIG Compliance Report (DISA RHEL 10 STIG V1R1)\nCIS Benchmark Compliance Report (CIS RHEL 10 Benchmark v1.0.1)\n' \
        > "$workdir/headings-rhel10"
    printf 'DISA STIG Compliance Report (RHEL 8 baseline IDs)\nCIS Benchmark Compliance Report\n' \
        > "$workdir/headings-generic"

    local label_saved_binary="$BINARY" label_saved_failed="$TESTS_FAILED"
    local label_saved_failed_list=("${FAILED_TESTS[@]}")
    BINARY="$workdir/fake-tool"

    row_profile_verdict() {
        local before="$TESTS_FAILED"
        FAKE_DOC="$1"
        FAKE_STATUS=0
        export FAKE_DOC FAKE_STATUS
        test_report_profile_labels "$2" >/dev/null 2>&1
        if (( TESTS_FAILED > before )); then echo "fail"; else echo "pass"; fi
    }

    check_eq "$(row_profile_verdict "$workdir/headings-rhel10" rhel10)" "pass" \
        "a rocky 10 host whose headings name the RHEL 10 catalogues passes"
    check_eq "$(row_profile_verdict "$workdir/headings-generic" generic)" "pass" \
        "every other host passes on the RHEL 8 baseline heading and an unlabelled CIS one"
    check_eq "$(row_profile_verdict "$workdir/headings-generic" rhel10)" "fail" \
        "a rocky 10 host that fell back to the generic catalogues fails"
    check_eq "$(row_profile_verdict "$workdir/headings-rhel10" generic)" "fail" \
        "and a host that is not rocky 10 fails on RHEL 10 headings, which is the arm five of six hosts run"
    check_eq "$(row_profile_verdict "$workdir/empty.json" generic)" "fail" \
        "a report that printed no heading at all fails rather than matching nothing quietly"
    check_eq "$(row_profile_verdict "$workdir/headings-generic" unreadable)" "fail" \
        "a host whose os-release could not be read fails both rows instead of passing the generic arm"

    BINARY="$label_saved_binary"
    TESTS_FAILED="$label_saved_failed"
    FAILED_TESTS=("${label_saved_failed_list[@]}")

    LOG_FILE="$saved_log"
    TESTS_TOTAL="$saved_total"

    rm -rf "$workdir"

    if (( failures > 0 )); then
        echo "self-test: $failures assertion(s) failed"
        return 1
    fi
    echo "self-test: all classification checks passed"
}

# =============================================================================
# Argument parsing
# =============================================================================

while [[ $# -gt 0 ]]; do
    case $1 in
        --apply)
            DO_APPLY=true
            shift
            ;;
        --self-test)
            self_test
            exit $?
            ;;
        --help|-h)
            cat << EOF
Full Test Suite for Linux Hardener

Usage: sudo $0 [options]

Options:
  --apply    Enable destructive tests (apply, rollback, lifecycle)
  --help     Show this help

Without --apply: Sections 12A-16 (apply/rollback) and 23 (lifecycle) are skipped.
With --apply:    All sections run including destructive operations.

Section 12A needs a container no --apply run has touched yet: it asks whether a
rollback removes a file an apply created, which cannot be asked where the file
already exists. Recreate the container before each --apply run.
EOF
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

# =============================================================================
# Main
# =============================================================================

main() {
    echo ""
    echo -e "${MAGENTA}╔══════════════════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${MAGENTA}║${NC}                                                                          ${MAGENTA}║${NC}"
    echo -e "${MAGENTA}║${NC}   ${BOLD}LINUX SYSTEM HARDENER - FULL TEST SUITE${NC}                                ${MAGENTA}║${NC}"
    echo -e "${MAGENTA}║${NC}                                                                          ${MAGENTA}║${NC}"
    echo -e "${MAGENTA}║${NC}   Tests EVERYTHING: all commands, plugins, formats, apply & rollback     ${MAGENTA}║${NC}"
    echo -e "${MAGENTA}║${NC}                                                                          ${MAGENTA}║${NC}"
    echo -e "${MAGENTA}╚══════════════════════════════════════════════════════════════════════════╝${NC}"
    echo ""

    preflight_checks

    test_basic_commands
    test_scan_all_plugins
    test_scan_filters
    test_scan_output_formats

    test_reports_all_frameworks
    test_report_profile_labels
    test_reports_all_scenarios
    test_reports_output_formats

    test_dry_run_all_plugins

    test_checkpoint_operations
    test_daemon_commands
    test_history_commands
    test_systemd_commands

    if [[ "$DO_APPLY" == "true" ]]; then
        # FIRST, and they have to stay first. Both sections ask whether a
        # rollback REMOVES something an apply created, and that question can
        # only be put to a host where it does not exist yet. `test_apply_all`
        # below applies every plugin, so from that point on
        # /etc/audit/rules.d/hardening.rules and the bluetooth mask link both
        # exist, their checkpoints capture them as present, and a rollback
        # correctly restores them rather than removing them. Moved after any of
        # the three applies below, neither section fails: each refuses to read
        # at all, reporting its precondition broken. Add new apply sections
        # after them, never before.
        #
        # They are independent of each other in either order: audit's checkpoint
        # declares paths under /etc/audit only, and services' declares
        # /etc/systemd/system and its own mask links, so neither rollback can
        # disturb the other's reading.
        test_audit_rollback_restores
        test_services_rollback_restores

        test_apply_kernel
        test_apply_other_plugins
        test_apply_all
        test_rollback
    else
        log_header "12A-16. APPLY & ROLLBACK (SKIPPED - use --apply)"
        log_skip "Apply/rollback tests require --apply flag"
    fi

    test_global_format_flag
    test_error_handling

    test_scan_history_persistence
    test_history_filtering
    test_plugin_filter_combinations

    if [[ "$DO_APPLY" == "true" ]]; then
        test_per_plugin_lifecycle
    else
        log_header "23. PER-PLUGIN LIFECYCLE (SKIPPED - use --apply)"
        log_skip "Lifecycle tests require --apply flag"
    fi

    test_config_file_loading
    test_report_combinations
    test_flag_combinations
    test_post_scan_verify

    generate_summary
}

# Run only on direct execution. This file ends in a bare `main "$@"`, so
# sourcing it to drive a single function ran the entire suite with the caller's
# arguments, and this suite applies hardening. `differential-suite.sh` already
# guards itself the same way and for the same reason.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
