#!/bin/bash
# =============================================================================
# ROLLBACK VERIFICATION SCRIPT
# =============================================================================
# Reads back off the system what a rollback claims to have restored: file
# contents, a directory mode, and, where the container permits the question,
# a runtime kernel parameter. Nothing here trusts the tool's own report.
#
# Run INSIDE a test container as root. Two binds are needed: the project at
# /project, and cargo's target directory at /project/target, because a machine
# with CARGO_TARGET_DIR or a [build] target-dir in ~/.cargo/config.toml builds
# the binary outside the tree and the first bind then carries no binary at all:
#
#   TARGET_DIR=$(cargo metadata --format-version 1 --no-deps |
#       sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')
#   sudo systemd-nspawn -D /var/lib/machines/hardener-test \
#       --bind="$PWD:/project" --bind-ro="$TARGET_DIR:/project/target" --pipe \
#       /bin/bash /project/scripts/test/verify-rollback.sh
#
# The second bind is harmless when the target directory is already inside the
# tree: it then mounts the same directory onto itself. scripts/test/
# release-readiness-root.sh adds it only when it differs, and is the only
# runner that calls this script -- twice, an unbooted pass and a booted one
# (see Environment below).
#
# Environment:
#   VERIFY_ROLLBACK_DIVERGENCE_ONLY   Unset/empty (default): run TESTs 1-14,
#                                      exactly as before this existed. Any
#                                      non-empty value: run only the
#                                      divergence-measurement arms, TEST 10
#                                      onward, skipping TESTs 1-9. Used by
#                                      release-readiness-root.sh's second,
#                                      booted invocation so it does not repeat
#                                      the TESTs 1-9 the unbooted pass already
#                                      covered; TEST 10-11 need systemd as
#                                      PID 1, which only that booted pass has.
#
# Tests:
#   1. Kernel plugin:  persistent config file written by the apply, then
#                      removed (or restored) by the rollback, plus the runtime
#                      sysctl value where /proc/sys/net is writable (see TEST 1)
#   2. SSH plugin:     sshd_config backup + content restoration
#   3. Permissions:    directory mode restoration
#   4. JSON output:    rollback --format json produces valid RollbackResult
#   5. Checkpoints:    two applies leave two checkpoints
#   6. PAM plugin:     a login.defs directive seeded looser than its target,
#                      moved by the apply and read back after the rollback
#   7. Firewall:       the backend's own config AND what the host is actually
#                      enforcing, asked of whichever backend the plugin picks
#                      (see TEST 7)
#   8. Divergences:    a rollback with no surviving file naming a parameter
#                      reports it rather than reporting plain success
#   9. Legacy file:    a parameter named only in /etc/sysctl.conf, the file
#                      procps sysctl --system reads and systemd-sysctl does
#                      not. The fixture unlinks the path, writes a real file
#                      and puts back whatever it found, link or file; only
#                      fedora ships one (see TEST 9)
#
# Exit status:
#   0  every check ran and passed
#   1  at least one check failed
#   2  every check that ran passed, and at least one was SKIPPED
#
# 2 exists because 0 was a lie by omission. A container that cannot answer the
# runtime sysctl question skips that arm and exits 0, and the only runner then
# recorded "kernel, ssh and permissions read back after rollback", naming a
# reading it had not taken. The skip was in the log and absent from the
# summary, which is the half nobody reads twice. A caller that does not
# distinguish 2 from 0 is no worse off than before.
# =============================================================================

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

# shellcheck source=../lib/common.sh
source "$SCRIPT_DIR/../lib/common.sh"

# Resolved the way every other runner resolves it, rather than by naming
# $PROJECT_DIR/target directly: cargo redirects its output out of the tree
# whenever CARGO_TARGET_DIR or a [build] target-dir is set, and a hand-written
# path then misses both candidates and stops the run before it starts.
if [[ -z "${BINARY:-}" ]]; then
    TARGET_DIR="$(resolve_target_dir "x86_64-unknown-linux-musl/release/hardener" "release/hardener")"
    BINARY="$TARGET_DIR/x86_64-unknown-linux-musl/release/hardener"
    [[ -x "$BINARY" ]] || BINARY="$TARGET_DIR/release/hardener"
fi

# TESTs 1-9 run whenever this variable is unset or empty, which is every
# invocation before this existed: that is the default this had to preserve
# exactly. Set to any non-empty value, only the divergence-measurement arms
# (TEST 10 onward) run. release-readiness-root.sh sets it for the second,
# booted pass it adds specifically to give TESTs 10-11 the systemd PID 1 they
# need and TESTs 1-9 do not, so that pass does not pay to repeat them.
#
# TESTs 10-14 do not depend on state TESTs 1-9 leave behind: each applies its
# own plugin, checkpoints and rolls back independently, using variable names
# (SSH_*, SERVICES_*, AUDIT_*, PERMS_*, PAM_*) namespaced away from TEST 1-9's
# KERNEL_*/PAM_PROBE_* variables, and the helper functions they call
# (divergence_rows_for, report_measurement, host_is_booted) are defined in
# this file below TEST 9 regardless of which branch runs above them. The
# preflight cleanup above (rm -rf /var/lib/linux-hardener) runs unconditionally
# before this point either way, so TEST 10 always starts against a clean
# checkpoint database whether or not TESTs 1-9 ran first.
DIVERGENCE_ONLY="${VERIFY_ROLLBACK_DIVERGENCE_ONLY:-}"

TESTS_TOTAL=0
TESTS_PASSED=0
TESTS_FAILED=0
TESTS_SKIPPED=0
FAILED_TESTS=()

# ---------------------------------------------------------------------------
# Safety: refuse to run outside a container
# ---------------------------------------------------------------------------
CONTAINER_MODE=false
if [[ -f /run/systemd/container ]] || systemd-detect-virt -c &>/dev/null; then
    CONTAINER_MODE=true
fi
if [[ "$CONTAINER_MODE" != "true" ]]; then
    echo -e "${RED}ERROR: This script must run INSIDE a test container.${NC}"
    echo "Use: sudo systemd-nspawn -D /var/lib/machines/hardener-test \\"
    echo "         --bind=$PROJECT_DIR:/project \\"
    echo "         --bind-ro=${TARGET_DIR:-$PROJECT_DIR/target}:/project/target \\"
    echo "         --pipe /bin/bash /project/scripts/test/verify-rollback.sh"
    exit 1
fi

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
log() { echo -e "$1"; }
pass() { log "  ${GREEN}[PASS]${NC} $1"; ((TESTS_PASSED++)); ((TESTS_TOTAL++)); }
fail() { log "  ${RED}[FAIL]${NC} $1"; ((TESTS_FAILED++)); ((TESTS_TOTAL++)); FAILED_TESTS+=("$1"); }
# A question this environment cannot answer. Counted and printed rather than
# passed, so an arm that could not be asked never reads as an arm that was
# asked and was clean. Every call must name the reason.
skip() { log "  ${YELLOW}[SKIP]${NC} $1"; ((TESTS_SKIPPED++)); ((TESTS_TOTAL++)); }
info() { log "  ${CYAN}[INFO]${NC} $1"; }
header() {
    log ""
    log "${MAGENTA}=== $1 ===${NC}"
}

assert_eq() {
    local label="$1" expected="$2" actual="$3"
    if [[ "$expected" == "$actual" ]]; then
        pass "$label (expected=$expected)"
    else
        fail "$label (expected=$expected, got=$actual)"
    fi
}

assert_file_exists() {
    local label="$1" path="$2"
    if [[ -e "$path" ]]; then
        pass "$label exists"
    else
        fail "$label missing: $path"
    fi
}

assert_file_missing() {
    local label="$1" path="$2"
    if [[ ! -e "$path" ]]; then
        pass "$label removed"
    else
        fail "$label still exists: $path"
    fi
}

# Literal match (-F): every needle passed here is a fixed string, and the
# sysctl names among them are full of dots that a regexp would treat as
# wildcards, so a near-miss could match and be reported as a pass.
#
# The haystack arrives on a herestring rather than a pipe. Under `set -o
# pipefail`, piping a large payload into `grep -q` reports the pipeline as
# failed whenever grep matches early and leaves the writer to die of SIGPIPE,
# so the assertion fails precisely when the needle IS present and the haystack
# outgrows the 64 KB pipe buffer. Found in test-package-install.sh, where a
# 165 KB scan payload failed this way on all six distros.
assert_contains() {
    local label="$1" haystack="$2" needle="$3"
    if grep -qF "$needle" <<< "$haystack"; then
        pass "$label"
    else
        fail "$label (missing '$needle')"
    fi
}

# Whether this container may write the sysctl at PATH, measured by writing the
# value already there (a no-op whatever the answer is).
#
# The inode cannot be asked: every file under /proc/sys is 0644 whether or not
# the mount allows writing, so `[[ -w ]]` says yes on a read-only /proc/sys and
# only the write itself tells the truth.
# The redirection is inside the group so that the shell's own "Read-only file
# system" message goes to /dev/null with everything else: a failed redirection
# is reported before a trailing 2>/dev/null on the same command takes effect,
# which would put a bare error line above the SKIP that explains it.
sysctl_write_allowed() {
    local path="$1" current
    current=$(cat "$path" 2>/dev/null) || return 1
    { printf '%s\n' "$current" > "$path"; } 2>/dev/null
}

# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------
header "PREFLIGHT"

if [[ ! -x "$BINARY" ]]; then
    log "${RED}Binary not found: $BINARY${NC}"
    exit 1
fi
info "Binary: $BINARY"

# Clean slate: remove any leftover checkpoints/database
rm -rf /var/lib/linux-hardener
info "Cleaned /var/lib/linux-hardener"

if [[ -n "$DIVERGENCE_ONLY" ]]; then
    header "TESTS 1-9 SKIPPED (VERIFY_ROLLBACK_DIVERGENCE_ONLY is set)"
    info "Running only the divergence-measurement arms (TEST 10 onward)."
fi

if [[ -z "$DIVERGENCE_ONLY" ]]; then

# =============================================================================
# TEST 1: KERNEL PLUGIN: persistent config file + runtime sysctl value
# =============================================================================
# The parameter this arm asks about, and why it is a net.ipv4 one.
#
# systemd-nspawn mounts /proc/sys read-only and it is the HOST's, so the
# kernel.* and fs.* parameters the plugin manages cannot be moved by any apply
# run in here: an assertion that one of them came back would compare a constant
# with itself and pass whatever the code did. Only /proc/sys/net is remounted
# read-write, and only for a container holding its own network namespace, which
# `--private-network` is sufficient to give: measured on 2026-08-08, under
# `--pipe`, without `--boot`. This comment previously said `--boot
# --private-network, not --pipe`, and the boot half was wrong. The requirement
# is the namespace, and booting is one way to have been given one rather than
# the condition itself. differential-suite.sh still conflates the two for its
# own kernel table, which is tracked separately.
#
# log_martians rather than one of the other ten net.ipv4 parameters: it is the
# only one whose value cannot cost anything if the container turns out to share
# the host's network namespace after all (rp_filter and the redirect settings
# decide whether packets are dropped; this one decides whether a line is
# logged), and nothing in /usr/lib/sysctl.d names it on Arch, which is the
# distribution release-readiness-root.sh gives this script. A distribution that
# does ship a log_martians default would win over the baseline drop-in below
# under sysctl's merge order, and this arm would then report the restored value
# as that default rather than as the seed: a named failure to read, not a
# silent pass.
KERNEL_PROBE_PARAM="net.ipv4.conf.all.log_martians"
KERNEL_PROBE_PROC="/proc/sys/net/ipv4/conf/all/log_martians"
KERNEL_PROBE_BASELINE="0"   # looser than the plugin's target, so apply must move it
KERNEL_PROBE_TARGET="1"     # KERNEL_PARAMS in crates/hardener-plugins/src/kernel/mod.rs
KERNEL_BASELINE_CONF="/etc/sysctl.d/00-rollback-readback-baseline.conf"
HARDENER_CONF="/etc/sysctl.d/99-hardener.conf"

header "TEST 1: KERNEL PLUGIN ROLLBACK"

# Record BEFORE state
BEFORE_CONF_EXISTS="false"
BEFORE_CONF_HASH=""
if [[ -f "$HARDENER_CONF" ]]; then
    BEFORE_CONF_EXISTS="true"
    BEFORE_CONF_HASH=$(sha256sum "$HARDENER_CONF" | awk '{print $1}')
fi

# Seed the runtime half, where this container permits it at all.
#
# The seed is two writes, and both are needed. The runtime write puts the
# parameter below the plugin's target so the apply has to move it; the baseline
# drop-in puts the same value in the configuration that survives the rollback,
# because a rollback restores files and then runs `sysctl --system` and never
# writes /proc/sys itself. Without a surviving file naming the pre-apply value
# there is nothing for that reload to read, and the runtime value would stay
# hardened after a rollback that did everything it promises.
RUNTIME_ASKABLE=false
BEFORE_PROBE=""
if sysctl_write_allowed "$KERNEL_PROBE_PROC"; then
    RUNTIME_ASKABLE=true
    printf '# Pre-apply baseline written by verify-rollback.sh\n%s = %s\n' \
        "$KERNEL_PROBE_PARAM" "$KERNEL_PROBE_BASELINE" > "$KERNEL_BASELINE_CONF"
    printf '%s\n' "$KERNEL_PROBE_BASELINE" > "$KERNEL_PROBE_PROC"
    BEFORE_PROBE=$(cat "$KERNEL_PROBE_PROC")
    info "BEFORE: $KERNEL_PROBE_PARAM=$BEFORE_PROBE (seeded)  conf_exists=$BEFORE_CONF_EXISTS"
    # Asserted rather than assumed: if the seed did not take, the pre-apply
    # value is already the target and both assertions below would compare the
    # target with itself, which is the exact defect this arm was rebuilt to
    # get rid of.
    assert_eq "Seeded $KERNEL_PROBE_PARAM below its target" \
        "$KERNEL_PROBE_BASELINE" "$BEFORE_PROBE"
else
    skip "Runtime sysctl readback: /proc/sys/net is read-only here, so no apply can move $KERNEL_PROBE_PARAM and no rollback can bring it back"
    info "  nspawn remounts /proc/sys/net read-write only for a container holding its"
    info "  own network namespace. Add --private-network to the invocation; --boot is"
    info "  not required. Without it the file assertions below are the whole of this arm."
    info "BEFORE: conf_exists=$BEFORE_CONF_EXISTS"
fi

# Apply kernel hardening
info "Applying kernel hardening..."
"$BINARY" apply --plugin kernel-hardening > /dev/null 2>&1 || true

# The persistent file is written whether or not the runtime writes succeed, so
# these two are asked in every container. Reported as failures rather than as
# information: an apply that silently wrote nothing leaves exactly the state a
# rollback is supposed to leave, and the removal assertion further down would
# pass over a file that was never there.
assert_file_exists "Persistent sysctl config after apply" "$HARDENER_CONF"
assert_contains "Persistent sysctl config names $KERNEL_PROBE_PARAM" \
    "$(cat "$HARDENER_CONF" 2>/dev/null)" "$KERNEL_PROBE_PARAM = $KERNEL_PROBE_TARGET"

if [[ "$RUNTIME_ASKABLE" == "true" ]]; then
    AFTER_PROBE=$(cat "$KERNEL_PROBE_PROC")
    info "AFTER APPLY: $KERNEL_PROBE_PARAM=$AFTER_PROBE"
    assert_eq "Apply raised $KERNEL_PROBE_PARAM to its target" \
        "$KERNEL_PROBE_TARGET" "$AFTER_PROBE"
fi

# Get checkpoint ID
KERNEL_CP=$("$BINARY" checkpoint list 2>&1 | grep -oE 'cp_[0-9]+_[a-f0-9]+' | head -1 || echo "")
if [[ -z "$KERNEL_CP" ]]; then
    fail "No checkpoint created during kernel apply"
else
    info "Checkpoint: $KERNEL_CP"
fi

# Rollback
if [[ -n "$KERNEL_CP" ]]; then
    info "Rolling back kernel hardening..."
    "$BINARY" rollback "$KERNEL_CP" > /dev/null 2>&1 || true

    # The persistent file: removed if the apply created it, restored byte for
    # byte if it was already there. One of the two is always asked, so the file
    # half of this arm can never go quiet.
    if [[ "$BEFORE_CONF_EXISTS" == "false" ]]; then
        assert_file_missing "Config file after rollback" "$HARDENER_CONF"
    else
        RESTORED_CONF_HASH=$(sha256sum "$HARDENER_CONF" 2>/dev/null | awk '{print $1}')
        assert_eq "Pre-existing config file restored" \
            "$BEFORE_CONF_HASH" "${RESTORED_CONF_HASH:-<file missing>}"
    fi

    # The runtime value: back to the baseline the surviving drop-in names,
    # which is what the rollback's `sysctl --system` reload has to produce once
    # the hardener's own file is gone.
    if [[ "$RUNTIME_ASKABLE" == "true" ]]; then
        RESTORED_PROBE=$(cat "$KERNEL_PROBE_PROC")
        info "AFTER ROLLBACK: $KERNEL_PROBE_PARAM=$RESTORED_PROBE"
        assert_eq "Rollback restored $KERNEL_PROBE_PARAM" \
            "$BEFORE_PROBE" "$RESTORED_PROBE"
    fi
fi

# The baseline drop-in is this script's, not the tool's: taken back out so the
# container is left as it was found and nothing downstream reads it as an
# operator's own setting.
rm -f "$KERNEL_BASELINE_CONF"

# =============================================================================
# TEST 2: SSH PLUGIN: sshd_config content restoration
# =============================================================================
header "TEST 2: SSH PLUGIN ROLLBACK"

# Record BEFORE state
BEFORE_SSHD=""
if [[ -f /etc/ssh/sshd_config ]]; then
    BEFORE_SSHD=$(cat /etc/ssh/sshd_config)
    BEFORE_SSHD_HASH=$(sha256sum /etc/ssh/sshd_config | awk '{print $1}')
    info "BEFORE: sshd_config hash=${BEFORE_SSHD_HASH:0:16}..."
else
    info "BEFORE: /etc/ssh/sshd_config does not exist"
fi

# Clean checkpoints
rm -rf /var/lib/linux-hardener

# Apply SSH hardening
info "Applying SSH hardening..."
"$BINARY" apply --plugin ssh-hardening 2>&1 || true

# Verify sshd_config was modified
if [[ -f /etc/ssh/sshd_config ]]; then
    AFTER_SSHD_HASH=$(sha256sum /etc/ssh/sshd_config | awk '{print $1}')
    info "AFTER APPLY: sshd_config hash=${AFTER_SSHD_HASH:0:16}..."

    if [[ -n "$BEFORE_SSHD" && "$BEFORE_SSHD_HASH" != "$AFTER_SSHD_HASH" ]]; then
        pass "sshd_config modified by apply"
    elif [[ -n "$BEFORE_SSHD" ]]; then
        info "sshd_config unchanged (may already have been hardened)"
    fi
fi

# Get checkpoint and rollback
SSH_CP=$("$BINARY" checkpoint list 2>&1 | grep -oE 'cp_[0-9]+_[a-f0-9]+' | head -1 || echo "")
if [[ -n "$SSH_CP" && -n "$BEFORE_SSHD" ]]; then
    info "Rolling back SSH hardening (checkpoint: $SSH_CP)..."
    "$BINARY" rollback "$SSH_CP" 2>&1 || true

    # Verify content restored
    if [[ -f /etc/ssh/sshd_config ]]; then
        RESTORED_SSHD_HASH=$(sha256sum /etc/ssh/sshd_config | awk '{print $1}')
        info "AFTER ROLLBACK: sshd_config hash=${RESTORED_SSHD_HASH:0:16}..."
        assert_eq "sshd_config hash restored" "$BEFORE_SSHD_HASH" "$RESTORED_SSHD_HASH"
    else
        fail "sshd_config missing after rollback"
    fi
elif [[ -z "$BEFORE_SSHD" ]]; then
    info "Skipping SSH rollback verification (no original sshd_config)"
else
    fail "No SSH checkpoint found"
fi

# =============================================================================
# TEST 3: PERMISSIONS PLUGIN: directory mode restoration
# =============================================================================
header "TEST 3: PERMISSIONS PLUGIN ROLLBACK"

# Record BEFORE state: /root permissions
BEFORE_ROOT_MODE=$(stat -c '%a' /root 2>/dev/null || echo "N/A")
info "BEFORE: /root mode=$BEFORE_ROOT_MODE"

# Clean checkpoints
rm -rf /var/lib/linux-hardener

# Apply permissions hardening
info "Applying permissions hardening..."
"$BINARY" apply --plugin permissions-hardening 2>&1 || true

AFTER_ROOT_MODE=$(stat -c '%a' /root 2>/dev/null || echo "N/A")
info "AFTER APPLY: /root mode=$AFTER_ROOT_MODE"

# Get checkpoint and rollback
PERM_CP=$("$BINARY" checkpoint list 2>&1 | grep -oE 'cp_[0-9]+_[a-f0-9]+' | head -1 || echo "")
if [[ -n "$PERM_CP" ]]; then
    info "Rolling back permissions (checkpoint: $PERM_CP)..."
    "$BINARY" rollback "$PERM_CP" 2>&1 || true

    RESTORED_ROOT_MODE=$(stat -c '%a' /root 2>/dev/null || echo "N/A")
    info "AFTER ROLLBACK: /root mode=$RESTORED_ROOT_MODE"
    assert_eq "/root permissions restored" "$BEFORE_ROOT_MODE" "$RESTORED_ROOT_MODE"
else
    fail "No permissions checkpoint found"
fi

# =============================================================================
# TEST 4: JSON OUTPUT FORMAT
# =============================================================================
header "TEST 4: ROLLBACK JSON OUTPUT"

# Clean checkpoints
rm -rf /var/lib/linux-hardener

# Apply kernel (simplest plugin for JSON test)
"$BINARY" apply --plugin kernel-hardening > /dev/null 2>&1 || true

JSON_CP=$("$BINARY" checkpoint list 2>&1 | grep -oE 'cp_[0-9]+_[a-f0-9]+' | head -1 || echo "")
if [[ -n "$JSON_CP" ]]; then
    info "Rolling back with --format json..."
    # Capture stdout only (stderr may have status messages)
    "$BINARY" --format json rollback "$JSON_CP" > /tmp/rollback-json-output.txt 2>/dev/null || true

    JSON_OUTPUT=$(cat /tmp/rollback-json-output.txt)
    info "JSON output (first 500 chars): ${JSON_OUTPUT:0:500}"

    # Verify JSON structure
    if command -v python3 &>/dev/null; then
        if python3 -c "import json; json.load(open('/tmp/rollback-json-output.txt'))" 2>/dev/null; then
            pass "JSON output is valid JSON"
        else
            fail "JSON output is not valid JSON"
        fi
    elif echo "$JSON_OUTPUT" | grep -q '"rollback_success"'; then
        pass "JSON output contains rollback_success field"
    else
        fail "JSON output missing rollback_success field"
    fi

    assert_contains "JSON has checkpoint_id" "$JSON_OUTPUT" '"rollback_checkpoint_id"'
    assert_contains "JSON has rollback_files" "$JSON_OUTPUT" '"rollback_files"'
    assert_contains "JSON has restore_action" "$JSON_OUTPUT" '"restore_action"'

    rm -f /tmp/rollback-json-output.txt
else
    fail "No checkpoint for JSON test"
fi

# =============================================================================
# TEST 5: MULTI-PLUGIN APPLY + SELECTIVE ROLLBACK
# =============================================================================
header "TEST 5: MULTI-PLUGIN CHECKPOINT ORDERING"

# Clean checkpoints
rm -rf /var/lib/linux-hardener

# Apply two plugins sequentially: each creates its own checkpoint
info "Applying kernel-hardening..."
"$BINARY" apply --plugin kernel-hardening > /dev/null 2>&1 || true

info "Applying ssh-hardening..."
"$BINARY" apply --plugin ssh-hardening > /dev/null 2>&1 || true

# List checkpoints: should have at least 2.
#
# `grep -c` prints its count AND exits non-zero when the count is zero, so an
# `|| echo "0"` fallback fires alongside the count it was meant to replace and
# both land in the substitution: CP_COUNT held "0\n0" and the info line below
# printed it over two lines. Same defect as TEST 11's and TEST 14's readbacks,
# fixed there during #142; this one predates that work.
#
# `set -o pipefail` is not what makes this happen and removing it would not
# help: grep is the LAST command in the pipeline, so its status is the
# pipeline's status either way. The measurement is the same under `set -u`
# alone.
#
# Unlike those two, there is no `:-unreadable` fallback to pair with the
# capture. They run `grep -c PATTERN FILE` under `2>/dev/null`, where an
# unreadable file produces no output at all and empty is therefore meaningful.
# Here grep reads a pipe and always prints a count, including when the command
# feeding it failed, so "0" covers both an empty list and a failed one and an
# empty-string branch could never be taken.
CP_COUNT=$("$BINARY" checkpoint list 2>&1 | grep -cE 'cp_[0-9]+_[a-f0-9]+' || true)
info "Checkpoint count: $CP_COUNT"

if [[ "$CP_COUNT" -ge 2 ]]; then
    pass "Multiple checkpoints created ($CP_COUNT)"

    # Show checkpoint details
    "$BINARY" checkpoint list 2>&1 | grep -E 'cp_[0-9]+' | while read -r line; do
        info "  $line"
    done
else
    fail "Expected >= 2 checkpoints, got $CP_COUNT"
fi

# =============================================================================
# TEST 6: PAM PLUGIN: a login.defs directive moved by apply and restored
# =============================================================================
#
# Part 2 of issue #131: pam, firewall and mac had no rollback readback of any
# kind. This closes pam, which the #125 assessment called the achievable one.
#
# `/etc/login.defs` rather than one of the four other files the plugin manages.
# It is shipped by shadow, so it is present on every distribution this suite
# runs against, where `/etc/security/pwquality.conf` arrives with libpwquality
# and `faillock.conf` and `pwhistory.conf` with pam itself: a container without
# them would skip rather than read, and a skip is the outcome this arm exists
# to stop being the only one available.
#
# PASS_MAX_DAYS rather than PASS_MIN_DAYS or PASS_WARN_AGE, because it is the
# one whose comparison is PositiveAtMost. Its target is 90 and shadow's own default is
# 99999, so the pre-apply state is genuinely a violation without inventing one,
# and the apply has to move the value rather than agreeing with it. Seeding a
# value that already passes is how the kernel arm used to compare a constant
# with itself.
header "TEST 6: PAM PLUGIN ROLLBACK"

rm -rf /var/lib/linux-hardener

PAM_PROBE_FILE="/etc/login.defs"
PAM_PROBE_DIRECTIVE="PASS_MAX_DAYS"
PAM_PROBE_BASELINE="99999"  # shadow's default, and looser than the target
PAM_PROBE_TARGET="90"       # PAM_DIRECTIVES in crates/hardener-plugins/src/pam/mod.rs

# The directive's value, read the way login.defs is actually parsed: first
# match wins, whitespace-separated, comments ignored because a commented line
# does not start with the key.
login_defs_value() {
    awk -v key="$PAM_PROBE_DIRECTIVE" '$1 == key { print $2; exit }' \
        "$PAM_PROBE_FILE" 2>/dev/null
}

if [[ ! -f "$PAM_PROBE_FILE" ]]; then
    skip "PAM rollback readback: $PAM_PROBE_FILE is absent, so there is no directive to move"
else
    # Seed by deleting any existing setting and appending one, rather than by
    # editing in place: a distribution that ships the directive commented out,
    # twice, or not at all would otherwise need three different edits.
    sed -i "/^[[:space:]]*${PAM_PROBE_DIRECTIVE}[[:space:]]/d" "$PAM_PROBE_FILE"
    printf '%s\t%s\n' "$PAM_PROBE_DIRECTIVE" "$PAM_PROBE_BASELINE" >> "$PAM_PROBE_FILE"

    PAM_BEFORE_HASH=$(sha256sum "$PAM_PROBE_FILE" | awk '{print $1}')
    PAM_BEFORE_VALUE=$(login_defs_value)
    info "BEFORE: $PAM_PROBE_DIRECTIVE=$PAM_BEFORE_VALUE (seeded)"
    assert_eq "Seeded $PAM_PROBE_DIRECTIVE above its target" \
        "$PAM_PROBE_BASELINE" "$PAM_BEFORE_VALUE"

    info "Applying PAM hardening..."
    "$BINARY" apply --plugin pam-hardening > /dev/null 2>&1 || true

    PAM_AFTER_VALUE=$(login_defs_value)
    info "AFTER APPLY: $PAM_PROBE_DIRECTIVE=$PAM_AFTER_VALUE"
    assert_eq "Apply lowered $PAM_PROBE_DIRECTIVE to its target" \
        "$PAM_PROBE_TARGET" "$PAM_AFTER_VALUE"

    PAM_CP=$("$BINARY" checkpoint list 2>&1 | grep -oE 'cp_[0-9]+_[a-f0-9]+' | head -1 || echo "")
    if [[ -z "$PAM_CP" ]]; then
        fail "No PAM checkpoint found"
    else
        info "Rolling back PAM (checkpoint: $PAM_CP)..."
        "$BINARY" rollback "$PAM_CP" > /dev/null 2>&1 || true

        # Both halves are asked. The value is what an operator cares about; the
        # hash is what catches a restore that produced the right directive in a
        # file it had otherwise rewritten.
        PAM_RESTORED_VALUE=$(login_defs_value)
        info "AFTER ROLLBACK: $PAM_PROBE_DIRECTIVE=$PAM_RESTORED_VALUE"
        assert_eq "Rollback restored $PAM_PROBE_DIRECTIVE" \
            "$PAM_BEFORE_VALUE" "$PAM_RESTORED_VALUE"

        PAM_RESTORED_HASH=$(sha256sum "$PAM_PROBE_FILE" 2>/dev/null | awk '{print $1}')
        assert_eq "Rollback restored $PAM_PROBE_FILE byte for byte" \
            "$PAM_BEFORE_HASH" "${PAM_RESTORED_HASH:-<file missing>}"
    fi
fi

# =============================================================================
# TEST 7: FIREWALL PLUGIN: the restored config AND the live enforcement state
# =============================================================================
#
# Part 2 of issue #131, for firewall. The #125 assessment recorded the live
# half as needing "a booted container with its own network namespace", so only
# the file half was thought reachable. Measured on 2026-08-08: nft creates,
# lists and deletes a table under `--private-network --pipe` with no `--boot`.
# That is the third place where a requirement stated as "booted" turned out to
# be "has its own network namespace", after the kernel arm above and
# differential-suite.sh (#137).
#
# The backend is asked for rather than assumed. The first draft of this arm
# asserted nftables specifics and failed on the arch container, which has ufw
# installed as well: the plugin picked ufw, correctly, and reported so. A test
# that hard-codes one backend does not test the plugin, it tests the container.
#
# The order below mirrors `classify_installed` in
# crates/hardener-plugins/src/firewall/mod.rs and must be changed with it.
# `find_winner` prefers an ACTIVE backend over installed-order, which nothing
# in a freshly built container is, so the two agree here. Where they ever
# disagree the assertions below fail loudly rather than passing on the wrong
# backend's state, which is the safe direction.
header "TEST 7: FIREWALL PLUGIN ROLLBACK"

rm -rf /var/lib/linux-hardener

FW_BACKEND=""
if command -v firewall-cmd > /dev/null 2>&1; then
    FW_BACKEND="firewalld"
elif command -v ufw > /dev/null 2>&1; then
    FW_BACKEND="ufw"
elif command -v nft > /dev/null 2>&1; then
    FW_BACKEND="nftables"
fi

# What the host is actually enforcing, as one line, asked of the backend in
# charge and of nothing else. Compared before and after rather than matched
# against an expected string: the point is that the rollback returns the host
# to where it started, not that it reaches some particular wording.
firewall_live_state() {
    case "$FW_BACKEND" in
        ufw)       ufw status 2>/dev/null | head -1 ;;
        nftables)  if nft list table inet linux_hardener > /dev/null 2>&1;
                   then echo "managed table present"; else echo "managed table absent"; fi ;;
        firewalld) firewall-cmd --state 2>&1 | head -1 ;;
    esac
}

# Whether a live state string means the host is being protected. Derived from
# the string `firewall_live_state` produced rather than re-asking, so the two
# can never answer about different moments.
# Whitespace is squeezed and the match is exact. `*active*` was the first
# version and it reported "Status: inactive" as enforcing, "inactive" containing
# "active": the arm would then have called a firewall that a rollback switched
# off no worse than one it left on, which is the precise failure it exists to
# catch.
firewall_enforcing() {
    local state="${1// /}"
    case "$FW_BACKEND" in
        ufw)       [[ "$state" == "Status:active" ]] ;;
        nftables)  [[ "$state" == "managedtablepresent" ]] ;;
        firewalld) [[ "$state" == "running" ]] ;;
        *)         return 1 ;;
    esac
}

# The configuration the backend owns, as one digest. A directory for ufw and
# firewalld, a single file for nftables, so it is hashed as a tree either way.
firewall_config_digest() {
    local path="$1"
    if [[ ! -e "$path" ]]; then
        echo "<absent>"
        return
    fi
    find "$path" -type f -exec sha256sum {} + 2>/dev/null | sort | sha256sum | awk '{print $1}'
}

case "$FW_BACKEND" in
    ufw)       FW_CONFIG_PATH="/etc/ufw" ;;
    nftables)  FW_CONFIG_PATH="/etc/nftables.conf" ;;
    firewalld) FW_CONFIG_PATH="/etc/firewalld" ;;
    *)         FW_CONFIG_PATH="" ;;
esac

if [[ -z "$FW_BACKEND" ]]; then
    skip "Firewall rollback readback: no firewall backend is installed in this container"
elif [[ "$FW_BACKEND" == "nftables" ]] && ! nft list tables > /dev/null 2>&1; then
    skip "Firewall rollback readback: nft cannot reach a ruleset here, which needs --private-network"
else
    info "Backend in charge: $FW_BACKEND (config: $FW_CONFIG_PATH)"

    FW_BEFORE_STATE=$(firewall_live_state)
    FW_BEFORE_DIGEST=$(firewall_config_digest "$FW_CONFIG_PATH")
    info "BEFORE: live='$FW_BEFORE_STATE'  config=${FW_BEFORE_DIGEST:0:16}"

    info "Applying firewall hardening..."
    "$BINARY" apply --plugin firewall-hardening > /dev/null 2>&1 || true

    FW_AFTER_STATE=$(firewall_live_state)
    FW_AFTER_DIGEST=$(firewall_config_digest "$FW_CONFIG_PATH")
    info "AFTER APPLY: live='$FW_AFTER_STATE'  config=${FW_AFTER_DIGEST:0:16}"

    # The apply has to have moved something, or every assertion after it
    # compares a constant with itself. Both halves are asked because a backend
    # may express hardening in either: ufw flips from inactive to active and
    # rewrites /etc/ufw, nftables writes a file and loads a table.
    if [[ "$FW_AFTER_STATE" == "$FW_BEFORE_STATE" && "$FW_AFTER_DIGEST" == "$FW_BEFORE_DIGEST" ]]; then
        fail "Apply changed neither the live firewall state nor $FW_CONFIG_PATH, so nothing here can be read back"
    else
        pass "Apply changed the firewall (live and/or $FW_CONFIG_PATH)"

        FW_CP=$("$BINARY" checkpoint list 2>&1 | grep -oE 'cp_[0-9]+_[a-f0-9]+' | head -1 || echo "")
        if [[ -z "$FW_CP" ]]; then
            fail "No firewall checkpoint found"
        else
            info "Rolling back firewall (checkpoint: $FW_CP)..."
            "$BINARY" rollback "$FW_CP" > /dev/null 2>&1 || true

            FW_RESTORED_DIGEST=$(firewall_config_digest "$FW_CONFIG_PATH")
            assert_eq "Rollback restored $FW_CONFIG_PATH" \
                "$FW_BEFORE_DIGEST" "$FW_RESTORED_DIGEST"

            # The half nothing has ever asked, and the contract it is asked
            # against is NOT "the live state comes back".
            #
            # The first version of this assertion demanded exactly that and
            # failed: ufw was inactive before the apply and active after the
            # rollback. Reading the plugin, that is deliberate.
            # `reload_after_rollback` re-reads the restored configuration and
            # "never starts or enables a unit either", because the settled rule
            # is that undoing a hardening run must not leave a host less secure
            # than it was found. Disabling a firewall the operator now has would
            # do exactly that.
            #
            # So what is asserted is the rule itself: a rollback may leave the
            # host better protected than it found it, and may never leave it
            # worse. Where the live state has not come back, that is reported
            # rather than failed, because the running host then disagrees with
            # its own configuration files and an operator should know: see the
            # issue named below.
            FW_RESTORED_STATE=$(firewall_live_state)
            info "AFTER ROLLBACK: live='$FW_RESTORED_STATE'"

            if firewall_enforcing "$FW_BEFORE_STATE" && ! firewall_enforcing "$FW_RESTORED_STATE"; then
                fail "Rollback left the host less protected than it found it (was '$FW_BEFORE_STATE', now '$FW_RESTORED_STATE')"
            else
                pass "Rollback did not leave the host less protected"
            fi

            if [[ "$FW_RESTORED_STATE" != "$FW_BEFORE_STATE" ]]; then
                info "  Divergence: $FW_CONFIG_PATH is back to its pre-apply bytes while the"
                info "  running host is still '$FW_RESTORED_STATE'. Deliberate, and it means a"
                info "  reboot can change the posture with nothing having been asked. See #139."
            fi
        fi
    fi
fi

# =============================================================================
# TEST 8: A ROLLBACK REPORTS WHAT IT LEFT DIVERGED
# =============================================================================
# TEST 1 seeds a baseline drop-in so a surviving file names the pre-apply
# value. This arm deliberately does not: with nothing naming it, the rollback
# restores files, runs `sysctl --system`, and leaves the parameter hardened.
# That is correct behaviour and it is issue #138. What is asserted here is
# that the rollback SAYS so.
header "TEST 8: DIVERGENCE REPORTING"

if [[ "$RUNTIME_ASKABLE" == "true" ]]; then
    # Clean checkpoints, matching every other arm in this file.
    rm -rf /var/lib/linux-hardener

    # TEST 5 applies kernel-hardening and never rolls it back, so
    # $HARDENER_CONF is still on disk naming $KERNEL_PROBE_PARAM at its
    # target value; TESTs 6 and 7 only clear the checkpoint database, not
    # that file. Left in place, this arm's own apply would checkpoint it as
    # already present and the rollback would restore it byte for byte: a
    # surviving file WOULD name the parameter, which is precisely the case
    # this arm exists to not have. Removed here, alongside the baseline
    # drop-in, so the precondition this arm asserts is the precondition it
    # actually builds.
    rm -f "$HARDENER_CONF" "$KERNEL_BASELINE_CONF"
    printf '%s\n' "$KERNEL_PROBE_BASELINE" > "$KERNEL_PROBE_PROC"
    assert_eq "Seeded $KERNEL_PROBE_PARAM with no file naming it" \
        "$KERNEL_PROBE_BASELINE" "$(cat "$KERNEL_PROBE_PROC")"

    "$BINARY" apply --plugin kernel-hardening > /dev/null 2>&1 || true

    # The script's own idiom for both halves, taken from TEST 4: the id is
    # grepped out of the text listing, and `--format json` is a GLOBAL flag
    # that precedes the verb. The verb is a top-level `rollback`, not
    # `checkpoint rollback`.
    DIVERGE_CP=$("$BINARY" checkpoint list 2>&1 | grep -oE 'cp_[0-9]+_[a-f0-9]+' | head -1 || echo "")
    if [[ -z "$DIVERGE_CP" ]]; then
        fail "No checkpoint created during divergence apply"
    elif ! command -v python3 &>/dev/null; then
        skip "Divergence reporting: python3 is not available to parse the rollback's JSON output"
    else
        "$BINARY" --format json rollback "$DIVERGE_CP" > /tmp/diverge.json 2>/dev/null || true

        # Read back out of a file rather than a pipe: this shell reports the last
        # command in a pipeline, which has inverted an assertion here before.
        #
        # subject:state pairs, not subject alone: the parameter appearing at
        # all is not what #138 was about, it is appearing as Diverged.
        # docs/reference/file-map.md and docs/reference/what-is-not-proven.md
        # both describe this arm as requiring the state, and until this line
        # it did not.
        DIVERGE_ROWS=$(python3 -c 'import json;print("\n".join(d["divergence_subject"] + ":" + d["divergence_state"] for d in json.load(open("/tmp/diverge.json")).get("rollback_divergences",[])))')

        MATCHING_ROW=$(printf '%s\n' "$DIVERGE_ROWS" | grep "^$KERNEL_PROBE_PARAM:" | head -1)

        if printf '%s' "$DIVERGE_ROWS" | grep -qx "$KERNEL_PROBE_PARAM:Diverged"; then
            pass "The rollback reported $KERNEL_PROBE_PARAM as diverged"
        elif [[ -n "$MATCHING_ROW" ]]; then
            # Reported, but not as Diverged: a different diagnosis from
            # silence, and one worth its own message now that a row can also
            # come back Unverifiable.
            fail "The rollback reported $KERNEL_PROBE_PARAM, but as '${MATCHING_ROW#*:}' rather than Diverged"
        else
            fail "The rollback left $KERNEL_PROBE_PARAM hardened but did not report it as a divergence. Rows: ${DIVERGE_ROWS:-none}"
        fi

        # The breakdown, not just the total. A row that reports a real
        # divergence and a row that reports an unanswerable probe are the
        # difference between a probe worth reading and one an operator learns
        # to skip, and the total cannot tell them apart.
        DIVERGED_COUNT=$(printf '%s\n' "$DIVERGE_ROWS" | grep -c ':Diverged$' || true)
        UNVERIFIABLE_COUNT=$(printf '%s\n' "$DIVERGE_ROWS" | grep -c ':Unverifiable$' || true)
        info "Rows reported: $(printf '%s' "$DIVERGE_ROWS" | grep -c . || true) ($DIVERGED_COUNT diverged, $UNVERIFIABLE_COUNT unchecked)"
        if [[ "$UNVERIFIABLE_COUNT" != "0" ]]; then
            info "  Unchecked subjects: $(printf '%s\n' "$DIVERGE_ROWS" | grep ':Unverifiable$' | sed 's/:Unverifiable$//' | tr '\n' ' ')"
        fi

        rm -f /tmp/diverge.json
    fi
else
    skip "Divergence reporting: /proc/sys/net is read-only here, so no apply can move $KERNEL_PROBE_PARAM"
fi

# =============================================================================
# TEST 9: A PARAMETER NAMED ONLY IN /etc/sysctl.conf
# =============================================================================
# TEST 8 leaves nothing naming the parameter. This arm names it in
# /etc/sysctl.conf, which `sysctl --system` reads and systemd-sysctl does not.
# The row must still be Diverged, because the next boot drops the value, but
# it must NOT say no configuration file names it: a file does, and that
# sentence was issue #140.
#
# The file is created here rather than relied upon. Of the five distributions
# measured 2026-08-08 only fedora ships one, and a fixture that depends on
# which container it lands in decides a different thing on every run. That
# reading is five of six: ubuntu joined DISTRO_ORDER on 2026-08-07, the day
# before, and was not among them. Creating the file rather than relying on it
# is what makes the gap harmless here, which is not true of the same
# measurement quoted in crates/hardener-plugins/src/kernel/persistence.rs.
#
# Counting: this arm adds THREE checks to the total on the path where every
# check runs (state, the claim it must not make, the file it must name), so a
# clean run reports 26 rather than the 23 that preceded it. Any arm that skips,
# and the missing-detail arm below, contribute one instead of three.
header "TEST 9: A PARAMETER NAMED ONLY IN /etc/sysctl.conf"

LEGACY_CONF="/etc/sysctl.conf"

if [[ "$RUNTIME_ASKABLE" != "true" ]]; then
    skip "Legacy sysctl.conf reporting: /proc/sys/net is read-only here, so no apply can move $KERNEL_PROBE_PARAM"
elif ! command -v python3 &>/dev/null; then
    skip "Legacy sysctl.conf reporting: python3 is not available to parse the rollback's JSON output"
elif [[ ! -e /usr/lib/systemd/systemd-sysctl ]]; then
    # Without the boot applier on disk, `boot_reads_legacy_conf` cannot say
    # which applier runs at boot and answers Unknown, which makes the row
    # Unverifiable. That is the code behaving as designed, so asserting
    # Diverged here would report a correct answer as a regression.
    #
    # This test reads the machine THIS SHELL runs on, while the probe reads the
    # machine the BINARY targets (#147). They are the same machine only because
    # no arm of this script passes `--ssh`, so every invocation runs under a
    # LocalExecutor inside this container. A remote arm would have to ask the
    # target host instead, and would find the rest of the file equally local:
    # every other arm writes /proc/sys, /etc/sysctl.d and /etc/login.defs
    # directly and hashes local files.
    skip "Legacy sysctl.conf reporting: /usr/lib/systemd/systemd-sysctl is absent, so the probe cannot say which applier runs at boot and the row is Unverifiable by design rather than by fault"
else
    rm -rf /var/lib/linux-hardener
    # Same precondition as TEST 8, for the same reason: a surviving
    # $HARDENER_CONF or baseline drop-in would name the parameter from a
    # directory the boot applier DOES read, which is not the case under test.
    rm -f "$HARDENER_CONF" "$KERNEL_BASELINE_CONF"

    LEGACY_EXISTED=false
    if [[ -e "$LEGACY_CONF" ]]; then
        LEGACY_EXISTED=true
        cp -a "$LEGACY_CONF" "$LEGACY_CONF.rollback-readback.bak"
    fi
    # Removed rather than overwritten, and the redirect below is why (#144).
    # `printf >` follows a symlink and writes to its TARGET. On a host where
    # /etc/sysctl.conf links into /etc/sysctl.d, that would destroy a drop-in's
    # content while `cp -a` had backed up only the link, so the restore below
    # would put the link back over a target it had emptied.
    #
    # The worse consequence is to the test rather than to the host: with the
    # parameter landing in a directory the boot applier DOES read, the drop-in
    # reader finds it under the drop-in's name, `effective.values` carries it,
    # and the row asserted on comes from a different branch of
    # `sysctl_divergences` entirely. All three assertions still pass, so the arm
    # would report success while exercising something other than what it is for.
    #
    # Unlinking first makes the redirect create a real file on every
    # distribution, so the branch under test is the intended one and the restore
    # puts back whatever was found, link or file.
    rm -f "$LEGACY_CONF"
    printf '%s = %s\n' "$KERNEL_PROBE_PARAM" "$KERNEL_PROBE_TARGET" > "$LEGACY_CONF"

    printf '%s\n' "$KERNEL_PROBE_BASELINE" > "$KERNEL_PROBE_PROC"
    "$BINARY" apply --plugin kernel-hardening > /dev/null 2>&1 || true

    LEGACY_CP=$("$BINARY" checkpoint list 2>&1 | grep -oE 'cp_[0-9]+_[a-f0-9]+' | head -1 || echo "")
    if [[ -z "$LEGACY_CP" ]]; then
        fail "No checkpoint created during legacy sysctl.conf apply"
    else
        "$BINARY" --format json rollback "$LEGACY_CP" > /tmp/legacy.json 2>/dev/null || true

        # Read out of a file, never a pipe: this shell reports the last command
        # in a pipeline and that has inverted an assertion in this script before.
        #
        # One invocation for both fields, tab separated and split with
        # parameter expansion: two near-identical parsers of the same document
        # is duplication, and a rollback that wrote unparsable JSON printed the
        # same traceback twice. stderr goes to /dev/null so an unparsable
        # document reads as an empty answer, which the assertions below report
        # in the script's own words.
        LEGACY_ROW=$(python3 -c 'import json,sys;rows=[d for d in json.load(open("/tmp/legacy.json")).get("rollback_divergences",[]) if d["divergence_subject"]==sys.argv[1]];print(rows[0]["divergence_state"]+"\t"+rows[0]["divergence_detail"] if rows else "none\t")' "$KERNEL_PROBE_PARAM" 2>/dev/null)
        LEGACY_STATE=${LEGACY_ROW%%$'\t'*}
        LEGACY_DETAIL=${LEGACY_ROW#*$'\t'}

        # Which sentence the container produced, recorded before anything is
        # asserted. More than one Diverged sentence satisfies all three checks
        # below, and which one this run reached depends on the state the
        # earlier arms left behind. One container cycle is expensive enough
        # that it should record the branch it exercised, not only that some
        # branch passed.
        info "Row for $KERNEL_PROBE_PARAM: state='$LEGACY_STATE' detail='${LEGACY_DETAIL:-none}'"

        assert_eq "The row for $KERNEL_PROBE_PARAM is Diverged" "Diverged" "$LEGACY_STATE"

        # Both sentence checks need a sentence. With no row at all the pair
        # would otherwise print a PASS saying the rollback did not make the
        # false claim, which is true of silence and proves nothing.
        if [[ -z "$LEGACY_DETAIL" ]]; then
            fail "The rollback reported no detail sentence for $KERNEL_PROBE_PARAM, so neither wording check could be asked (state='$LEGACY_STATE')"
        else
            # The point of the whole issue. Substring, not equality: the
            # sentence is allowed to change wording, it is not allowed to make
            # this claim. Literal match on a herestring for the two reasons
            # written out at assert_contains above.
            if grep -qF "no configuration file names it" <<< "$LEGACY_DETAIL"; then
                fail "The rollback claimed no file names $KERNEL_PROBE_PARAM while $LEGACY_CONF names it: $LEGACY_DETAIL"
            else
                pass "The rollback did not claim $KERNEL_PROBE_PARAM is named by nothing"
            fi

            if grep -qF "$LEGACY_CONF" <<< "$LEGACY_DETAIL"; then
                pass "The sentence names $LEGACY_CONF"
            else
                fail "The sentence does not name the file an operator must go and look at: $LEGACY_DETAIL"
            fi
        fi

        rm -f /tmp/legacy.json
    fi

    # Put back whatever was found, or leave nothing where nothing was.
    #
    # "Whatever was found" is accurate again as of #144, and was not before it:
    # `cp -a` backs up a symlink as a symlink, and while the fixture above
    # overwrote the path in place, the link's TARGET was destroyed and this `mv`
    # restored only the link. The `rm -f` above is what makes the pair whole,
    # since a real file created at an unlinked path restores by the same `mv`
    # that a link does.
    if [[ "$LEGACY_EXISTED" == "true" ]]; then
        mv "$LEGACY_CONF.rollback-readback.bak" "$LEGACY_CONF"
    else
        rm -f "$LEGACY_CONF"
    fi
fi

fi # DIVERGENCE_ONLY: end of TESTs 1-9

# =============================================================================
# DIVERGENCE MEASUREMENT (#142): five plugins asked what they report
# =============================================================================
# These five scenarios MEASURE. None of them asserts what a plugin reports,
# because an assertion written before the measurement is the reasoning this
# work exists to replace. Each forces live state out of step with the files it
# will restore, rolls back, and prints two things: what it forced, and what
# came back. Printing both is the point. A plugin that reports nothing and a
# scenario that failed to force anything produce identical JSON, and telling
# them apart is the whole value of this run.

# Rolls back $1 and prints every divergence row, one "subject:state" per line.
# Reads out of a file rather than a pipe: this shell reports the last command
# in a pipeline, which has inverted an assertion in this script before.
divergence_rows_for() {
    local checkpoint="$1" outfile="$2"
    "$BINARY" --format json rollback "$checkpoint" > "$outfile" 2>/dev/null || true
    python3 -c 'import json,sys;print("\n".join(d["divergence_plugin_id"] + "/" + d["divergence_subject"] + ":" + d["divergence_state"] for d in json.load(open(sys.argv[1])).get("rollback_divergences",[])))' "$outfile"
}

# Prints what a scenario measured, in the one format Run 2 will be written
# from. "none" is printed explicitly rather than left as an empty line, so a
# plugin that reported nothing is legible in the transcript.
report_measurement() {
    local plugin="$1" forced="$2" rows="$3"
    info "MEASURED $plugin"
    info "  forced:   $forced"
    info "  reported: $(printf '%s' "$rows" | grep "^$plugin/" | tr '\n' ' ' || true)"
    info "  all rows: ${rows:-none}"
}

# Whether systemd is running as PID 1 here. Only TEST 10 and TEST 11 need it:
# both force their divergence through systemctl (mask, start), which needs a
# service manager to talk to and has none under a --pipe container. Same
# predicate and the same reasoning as full-test-suite.sh:223-230 ("cheaper and
# more honest than asking systemctl a question and reading its failure"), kept
# identical on purpose so the two files can never disagree about what "booted"
# means for the same question.
host_is_booted() { [[ -d /run/systemd/system ]]; }

header "TEST 10: WHAT ssh-hardening REPORTS AFTER A ROLLBACK"

if ! command -v python3 &>/dev/null; then
    skip "ssh divergence measurement: python3 is not available to parse the rollback's JSON"
elif ! command -v sshd &>/dev/null; then
    skip "ssh divergence measurement: no sshd on this host, so nothing can serve a stale configuration"
elif ! host_is_booted; then
    skip "ssh divergence measurement: systemd is not PID 1 here, because release-readiness-root.sh runs this script under --pipe rather than --boot; systemctl mask has no service manager to talk to, so this scenario cannot force its divergence"
else
    # TESTs 1-9 of the unbooted pass already ran `apply --plugin
    # ssh-hardening` (lines 386 and 507). This script runs a second time
    # against the SAME container for the booted pass, so by the time the
    # apply below would run, sshd_config is already fully compliant: an apply
    # with nothing to change creates no checkpoint, and this scenario used to
    # fail right there. The block below loosens a directive first,
    # unconditionally, so the apply always has something to tighten
    # regardless of what ran before it.
    #
    # MaxAuthTries is the directive chosen. Raising it is a real loosening
    # (fewer retries is stricter: ssh/mod.rs:104-111, Strictness::AtMost
    # against a "3" baseline), it takes any non-negative integer so `sshd -t`
    # has no fixed token list to reject it against the way it could reject a
    # typo'd yes/no value, and unlike PermitRootLogin it never changes
    # whether the session running this script can log back in
    # (ssh/mod.rs:363-364 warns about PermitRootLogin specifically, not this
    # one). `sshd -t` is still asked to confirm rather than assumed, because
    # that is the same check the plugin's own apply runs before it writes
    # anything (ssh/apply.rs:691), and this scenario must not fail differently
    # than the thing it is testing.
    #
    # sshd keeps the first value it finds for a repeated directive, and this
    # tool's own parser agrees (file_utils.rs:189 global_scope, :224
    # parse_config_value), so prepending the loosened line is enough to make
    # it authoritative: no search for an existing line is needed, and
    # prepending ahead of every line keeps it ahead of any `Match` block too.
    SSH_CONFIG_PATH="/etc/ssh/sshd_config"
    SSH_BACKUP_PATH="${SSH_CONFIG_PATH}.rollback-readback.bak"
    SSH_BACKED_UP=false
    SSH_PERTURBED=false
    SSH_PERTURB_REASON=""

    if [[ ! -e "$SSH_CONFIG_PATH" ]]; then
        SSH_PERTURB_REASON="$SSH_CONFIG_PATH does not exist, so no directive can be loosened"
    elif [[ ! -r "$SSH_CONFIG_PATH" || ! -w "$SSH_CONFIG_PATH" ]]; then
        SSH_PERTURB_REASON="$SSH_CONFIG_PATH is not both readable and writable"
    elif ! cp -a "$SSH_CONFIG_PATH" "$SSH_BACKUP_PATH" 2>/dev/null; then
        SSH_PERTURB_REASON="$SSH_CONFIG_PATH could not be backed up, so loosening it would leave no safe way to undo"
    else
        SSH_BACKED_UP=true
        if { printf 'MaxAuthTries 6\n'; cat "$SSH_BACKUP_PATH"; } > "$SSH_CONFIG_PATH" 2>/dev/null \
            && sshd -t > /dev/null 2>&1; then
            SSH_PERTURBED=true
        else
            SSH_PERTURB_REASON="sshd -t rejected sshd_config with MaxAuthTries loosened to 6"
        fi
    fi

    if [[ "$SSH_PERTURBED" != "true" ]]; then
        skip "ssh divergence measurement: not forced: ${SSH_PERTURB_REASON:-sshd_config could not be perturbed}"
    else
        "$BINARY" apply --plugin ssh-hardening > /dev/null 2>&1 || true

        # The divergence this aims at: sshd still serving the pre-rollback
        # configuration because the restart could not run. Making the restart fail
        # is the forcing step, and masking the unit is the least violent way to do
        # it that a container permits.
        #
        # The unit name that actually masked is tracked rather than assumed, so
        # the readback below asks the unit that was really touched instead of
        # chaining on exit status: `systemctl is-enabled` exits 1 for a masked
        # unit same as for a missing one, so `mask sshd.service || mask
        # ssh.service` and then querying both the same way would query the wrong
        # unit whenever the first one succeeded.
        # The unit name is resolved from what the host actually ships, before
        # anything is done to it. Resolving it from the mask's exit status
        # instead, as this arm did until the running-state question was added,
        # forces the mask to happen first and there is no way to start a unit
        # after masking it: `systemctl start` on a masked unit is refused.
        # `systemctl cat` asks only whether the unit is known and changes
        # nothing.
        SSH_UNIT="sshd.service"
        if ! systemctl cat sshd.service > /dev/null 2>&1; then
            SSH_UNIT="ssh.service"
        fi

        # Whether sshd is RUNNING decides what a failed reload even means, and
        # the first booted run established the mask and not this. A masked and
        # stopped sshd serves nothing, so a restored configuration that was
        # never reloaded is not in force anywhere and there is no divergence to
        # report: silence from the plugin would be correct. A masked and
        # running sshd is the opposite, still serving the pre-rollback
        # configuration with no way to be restarted onto the restored one, and
        # silence there is the gap #142 is about. The two are different systems
        # and the transcript could not tell them apart.
        #
        # The unit is started BEFORE the mask, because masking does not stop a
        # running unit, it only refuses future starts: that ordering is what
        # produces the running-and-unrestartable state this arm exists to put
        # the plugin in front of. Started rather than merely observed, so the
        # interesting case is reached instead of waited for.
        # The host's own state, captured before this arm starts anything, so
        # the teardown has the real original to put back rather than the
        # running state this arm is about to create.
        SSH_ACTIVE_ORIGINAL=$(systemctl is-active "$SSH_UNIT" 2>/dev/null || true)

        systemctl start "$SSH_UNIT" > /dev/null 2>&1 || true
        SSH_ACTIVE_BEFORE=$(systemctl is-active "$SSH_UNIT" 2>/dev/null || true)
        info "  $SSH_UNIT active state before masking: ${SSH_ACTIVE_BEFORE:-unknown} (was ${SSH_ACTIVE_ORIGINAL:-unknown} before this arm started it)"

        systemctl mask "$SSH_UNIT" > /dev/null 2>&1 || true

        # An independently checkable signal that the forcing step actually took,
        # read back rather than assumed. TESTs 12 to 14 each print one; TEST 10
        # previously did not, which made "forced and the plugin stayed silent"
        # and "never forced" indistinguishable in the transcript for exactly the
        # scenario that just proved most able to lie (Finding 1).
        SSH_MASK_STATE=$(systemctl is-enabled "$SSH_UNIT" 2>/dev/null || true)
        info "  $SSH_UNIT state after masking: ${SSH_MASK_STATE:-unknown}"

        # The forced: line is derived from that readback, never from the mask
        # call's exit status: `systemctl mask ... || true` swallows failure, so
        # the "masked" claim used to be printed whether or not the mask actually
        # took, on a host where the unit does not exist, is already masked in a
        # way that refuses re-masking, or the mask is refused for any other
        # reason. `systemctl is-enabled` prints the literal word "masked" for a
        # masked unit and something else, or nothing at all, for anything short
        # of that (Review Finding 1).
        if [[ "$SSH_MASK_STATE" == "masked" ]]; then
            SSH_FORCED="$SSH_UNIT masked, so reload_after_rollback cannot restart it"
        else
            SSH_FORCED="attempted to mask $SSH_UNIT but it did not take (state after masking: ${SSH_MASK_STATE:-unknown}); reload_after_rollback may still be able to restart it"
        fi

        SSH_CP=$("$BINARY" checkpoint list 2>&1 | grep -oE 'cp_[0-9]+_[a-f0-9]+' | head -1 || echo "")
        if [[ -z "$SSH_CP" ]]; then
            fail "No checkpoint created during the ssh divergence measurement"
        else
            SSH_ROWS=$(divergence_rows_for "$SSH_CP" /tmp/diverge-ssh.json)

            # The half the first booted run could not supply. Read AFTER the
            # rollback, because the rollback is what tried and failed to
            # restart the unit, and it is the state the plugin was asked about.
            SSH_ACTIVE_AFTER=$(systemctl is-active "$SSH_UNIT" 2>/dev/null || true)
            info "  $SSH_UNIT active state after the rollback: ${SSH_ACTIVE_AFTER:-unknown}"
            if [[ "$SSH_ACTIVE_BEFORE" == "active" && "$SSH_ACTIVE_AFTER" == "active" ]]; then
                SSH_DIVERGENCE_AVAILABLE=true
                info "  DIVERGENCE WAS AVAILABLE: $SSH_UNIT is still running and could not be restarted onto the restored configuration, so silence from ssh-hardening is a gap"
            else
                SSH_DIVERGENCE_AVAILABLE=false
                info "  NO DIVERGENCE WAS AVAILABLE: $SSH_UNIT is not running (before=${SSH_ACTIVE_BEFORE:-unknown} after=${SSH_ACTIVE_AFTER:-unknown}), so the restored configuration is in force nowhere and silence from ssh-hardening is correct"
            fi

            report_measurement "ssh-hardening" "$SSH_FORCED" "$SSH_ROWS"

            # Earned by the 2026-08-10 measurement (Task 3/3c/3d in the SDD
            # log): with the divergence forced, ssh-hardening reported
            # nothing until ssh/divergence.rs was written, and that row is
            # what this asserts now. Gated on SSH_DIVERGENCE_AVAILABLE rather
            # than asked unconditionally, because on the other path sshd
            # really is not running and a Diverged row there would be the
            # probe lying, not a defect this check should catch. The subject
            # is the probe's own constant, "sshd" (ssh/divergence.rs
            # SSHD_UNIT), not $SSH_UNIT: the probe queries that literal name
            # regardless of which systemd unit this arm resolved.
            if [[ "$SSH_DIVERGENCE_AVAILABLE" == "true" ]]; then
                if printf '%s\n' "$SSH_ROWS" | grep -Fxq "ssh-hardening/sshd:Diverged"; then
                    pass "ssh-hardening reports sshd Diverged when it stayed active behind a mask the rollback's restart could not lift"
                else
                    fail "ssh-hardening did not report sshd Diverged although sshd stayed active before and after the rollback behind a mask (rows: ${SSH_ROWS:-none})"
                fi
            else
                skip "ssh-hardening Diverged assertion: sshd was not active both before and after the rollback (before=${SSH_ACTIVE_BEFORE:-unknown} after=${SSH_ACTIVE_AFTER:-unknown}), so whether ssh-hardening reports sshd Diverged correctly cannot be asked"
            fi

            rm -f /tmp/diverge-ssh.json
        fi

        # Unmask before restoring the running state: a masked unit refuses to
        # start, so stopping and starting in the other order cannot put back a
        # unit this arm found running.
        systemctl unmask "$SSH_UNIT" > /dev/null 2>&1 || true
        if [[ "$SSH_ACTIVE_ORIGINAL" == "active" ]]; then
            systemctl start "$SSH_UNIT" > /dev/null 2>&1 || true
        else
            systemctl stop "$SSH_UNIT" > /dev/null 2>&1 || true
        fi
    fi

    # Teardown, independent of which branch above ran: whatever this scenario
    # backed up before touching the file is put back exactly, restoring the
    # loosened content to what was there before the perturbation whether the
    # apply-and-rollback measurement ran or `sshd -t` refused the perturbed
    # file outright. Nothing runs here when the file never existed or was
    # never backed up in the first place -- there is nothing to restore.
    if [[ "$SSH_BACKED_UP" == "true" ]]; then
        mv "$SSH_BACKUP_PATH" "$SSH_CONFIG_PATH"
    fi
fi

header "TEST 11: WHAT service-minimisation REPORTS AFTER A ROLLBACK"

if ! command -v python3 &>/dev/null; then
    skip "services divergence measurement: python3 is not available to parse the rollback's JSON"
elif ! command -v systemctl &>/dev/null; then
    skip "services divergence measurement: no systemctl on this host"
elif ! host_is_booted; then
    skip "services divergence measurement: systemd is not PID 1 here, because release-readiness-root.sh runs this script under --pipe rather than --boot; systemctl start has no service manager to talk to, so this scenario cannot force its divergence"
else
    # The divergence this aims at: a unit the restored files say should not
    # be running, which is running anyway.
    #
    # The previous shape picked its candidate with `--state=disabled` AFTER
    # the apply below had already run. That apply (services/mod.rs:816-907)
    # unconditionally masks any directive unit that is enabled or active, and
    # bluetooth.service -- the one known-safe candidate, chosen because
    # create-container.sh installs and enables it on every image -- starts out
    # enabled. By the time the old code looked, the apply had almost always
    # already masked it, and `--state=disabled` correctly does not match a
    # masked unit: "forced: nothing" on essentially every run (Finding 2).
    #
    # The candidate is now selected and neutralised BEFORE this apply call
    # instead: stopped and disabled, never masked. That keeps it inside the
    # apply's own skip gate (`!is_enabled && !is_active`, services/mod.rs:824)
    # so the apply leaves it alone, which is what the readback just below the
    # apply call confirms rather than assumes. Its checkpoint -- taken before
    # that gate is even reached -- therefore captures "disabled, unmasked" as
    # the state a rollback restores, and a plain `systemctl start` afterwards
    # is what then disagrees with it: a masked unit would refuse that start
    # outright and leave this scenario as structurally dead as before.
    SERVICES_KNOWN_SAFE_UNIT="bluetooth.service"
    SERVICES_UNIT=""
    SERVICES_PRESENT=false
    SERVICES_ORIG_ENABLED=""
    SERVICES_ORIG_ACTIVE=""
    if systemctl list-unit-files --type=service --no-legend "$SERVICES_KNOWN_SAFE_UNIT" 2>/dev/null | grep -q .; then
        SERVICES_UNIT="$SERVICES_KNOWN_SAFE_UNIT"
        SERVICES_PRESENT=true
        # Recorded before anything below touches the unit, so the teardown at
        # the end of this scenario has the host's true original to restore,
        # not the disabled state this scenario is about to put there instead.
        SERVICES_ORIG_ENABLED=$(systemctl is-enabled "$SERVICES_UNIT" 2>/dev/null || true)
        SERVICES_ORIG_ACTIVE=$(systemctl is-active "$SERVICES_UNIT" 2>/dev/null || true)
    fi

    SERVICES_NEUTRALISED=false
    SERVICES_PRE_APPLY_ENABLED=""
    SERVICES_PRE_APPLY_ACTIVE=""
    if [[ "$SERVICES_PRESENT" == "true" ]]; then
        systemctl stop "$SERVICES_UNIT" > /dev/null 2>&1 || true
        systemctl disable "$SERVICES_UNIT" > /dev/null 2>&1 || true
        SERVICES_PRE_APPLY_ENABLED=$(systemctl is-enabled "$SERVICES_UNIT" 2>/dev/null || true)
        SERVICES_PRE_APPLY_ACTIVE=$(systemctl is-active "$SERVICES_UNIT" 2>/dev/null || true)
        info "  $SERVICES_UNIT state before the apply: enabled=${SERVICES_PRE_APPLY_ENABLED:-unknown} active=${SERVICES_PRE_APPLY_ACTIVE:-unknown}"
        if [[ "$SERVICES_PRE_APPLY_ENABLED" == "disabled" && "$SERVICES_PRE_APPLY_ACTIVE" != "active" ]]; then
            SERVICES_NEUTRALISED=true
        fi
    fi

    "$BINARY" apply --plugin service-minimisation > /dev/null 2>&1 || true

    # The forced: line is derived from readbacks at every step, never from an
    # intent or an exit status swallowed by `|| true` (Finding 1's rule,
    # applied here on top of Finding 2's restructure).
    if [[ "$SERVICES_PRESENT" != "true" ]]; then
        SERVICES_FORCED="nothing: $SERVICES_KNOWN_SAFE_UNIT is not installed on this host, so this scenario cannot force its divergence"
    elif [[ "$SERVICES_NEUTRALISED" != "true" ]]; then
        SERVICES_FORCED="nothing: $SERVICES_KNOWN_SAFE_UNIT could not be stopped and disabled before the apply ran (state: enabled=${SERVICES_PRE_APPLY_ENABLED:-unknown} active=${SERVICES_PRE_APPLY_ACTIVE:-unknown}), so this scenario cannot force its divergence safely"
    else
        # Confirms the apply's skip gate actually held, rather than assuming
        # it: a masked unit refuses to start outright, and attempting that
        # start anyway would report a forcing that did not happen.
        SERVICES_POST_APPLY_ENABLED=$(systemctl is-enabled "$SERVICES_UNIT" 2>/dev/null || true)
        if [[ "$SERVICES_POST_APPLY_ENABLED" == "masked" ]]; then
            SERVICES_FORCED="nothing: $SERVICES_UNIT was masked by the apply despite being stopped and disabled beforehand, so starting it would not be safe here"
        else
            systemctl start "$SERVICES_UNIT" > /dev/null 2>&1 || true

            # An independently checkable signal that the forcing step
            # actually took, read back rather than assumed (Finding 3): a
            # masked unit refuses to start outright, so this line is what
            # tells "started" and "start silently refused" apart.
            #
            # Captured and defaulted in two steps rather than `cmd || echo
            # unknown`: `systemctl is-active` prints a real word (e.g.
            # "failed") to stdout AND exits non-zero for every state short of
            # "active", so the `|| echo` branch used to fire on top of output
            # that was already there, landing both in the variable as two
            # lines ("failed\nunknown"). Reading the command's own output
            # first and only substituting when it is genuinely empty keeps a
            # real value and "the command produced nothing" distinguishable
            # without ever concatenating the two.
            SERVICES_START_STATE=$(systemctl is-active "$SERVICES_UNIT" 2>/dev/null)
            SERVICES_START_STATE="${SERVICES_START_STATE:-unknown}"
            info "  $SERVICES_UNIT active state after the forcing step: $SERVICES_START_STATE"

            if [[ "$SERVICES_START_STATE" == "active" ]]; then
                SERVICES_FORCED="$SERVICES_UNIT started while its unit files say disabled"
            else
                SERVICES_FORCED="attempted to start $SERVICES_UNIT while its unit files say disabled, but it did not take (state after starting: ${SERVICES_START_STATE:-unknown})"
            fi
        fi
    fi

    SERVICES_CP=$("$BINARY" checkpoint list 2>&1 | grep -oE 'cp_[0-9]+_[a-f0-9]+' | head -1 || echo "")
    if [[ -z "$SERVICES_CP" ]]; then
        fail "No checkpoint created during the services divergence measurement"
    else
        SERVICES_ROWS=$(divergence_rows_for "$SERVICES_CP" /tmp/diverge-services.json)
        report_measurement "service-minimisation" "$SERVICES_FORCED" "$SERVICES_ROWS"

        # No assertion follows, deliberately. bluetooth.service is the only
        # known-safe candidate this scenario can force (see the block
        # comment above), and it cannot start in any container this project
        # builds: SERVICES_FORCED above reads "attempted ... but it did not
        # take" on every run measured 2026-08-10, never "started". The
        # divergence service-minimisation's probe exists to catch was
        # therefore never forced here, and asserting a row (or its absence)
        # for THIS candidate would assert an outcome nobody produced.
        # services/divergence.rs may still emit Diverged rows of its own in
        # SERVICES_ROWS for OTHER units this rollback's reload touched
        # (`UNNECESSARY_SERVICES` left enabled-but-stopped or
        # disabled-but-running by an earlier apply): that is ordinary,
        # unforced behaviour, not this scenario's measurement, so its count
        # is not asserted either way. A host where bluetooth.service can
        # actually start (a real VM, not a container: see #242) is what would
        # measure the forced case and earn an assertion here.
        rm -f /tmp/diverge-services.json
    fi

    # Teardown, independent of whether the checkpoint above was found and of
    # which branch above ran: this scenario's own pre-apply stop and disable
    # is what the apply's checkpoint captured, so a rollback restores THAT
    # state, not the host's true original recorded before this scenario
    # touched anything. Putting the true original back -- both enablement and
    # running state -- is this scenario's own responsibility on every path,
    # including the one where an earlier step in this scenario failed.
    if [[ "$SERVICES_PRESENT" == "true" ]]; then
        SERVICES_TEARDOWN_ENABLED=$(systemctl is-enabled "$SERVICES_UNIT" 2>/dev/null || true)
        if [[ "$SERVICES_TEARDOWN_ENABLED" == "masked" && "$SERVICES_ORIG_ENABLED" != "masked" ]]; then
            systemctl unmask "$SERVICES_UNIT" > /dev/null 2>&1 || true
        fi
        if [[ "$SERVICES_ORIG_ENABLED" == "enabled" ]]; then
            systemctl enable "$SERVICES_UNIT" > /dev/null 2>&1 || true
        elif [[ "$SERVICES_ORIG_ENABLED" == "masked" ]]; then
            systemctl mask "$SERVICES_UNIT" > /dev/null 2>&1 || true
        fi

        SERVICES_TEARDOWN_ACTIVE=$(systemctl is-active "$SERVICES_UNIT" 2>/dev/null || true)
        if [[ "$SERVICES_TEARDOWN_ACTIVE" != "$SERVICES_ORIG_ACTIVE" ]]; then
            if [[ "$SERVICES_ORIG_ACTIVE" == "active" ]]; then
                systemctl start "$SERVICES_UNIT" > /dev/null 2>&1 || true
            else
                systemctl stop "$SERVICES_UNIT" > /dev/null 2>&1 || true
            fi
        fi
    fi
fi

header "TEST 12: WHAT audit-hardening REPORTS AFTER A ROLLBACK"

if ! command -v python3 &>/dev/null; then
    skip "audit divergence measurement: python3 is not available to parse the rollback's JSON"
elif ! command -v auditctl &>/dev/null; then
    skip "audit divergence measurement: no auditctl on this host, so no kernel rule set can be read"
else
    "$BINARY" apply --plugin audit-hardening > /dev/null 2>&1 || true

    # The divergence this aims at: a rule loaded in the kernel that no
    # restored file names. auditctl loads it directly, touching no file, which
    # is exactly the state a rollback cannot reach by restoring files.
    #
    # The forced: line is derived from the AUDIT_LOADED readback below, never
    # from having issued the load command: `auditctl -w ... || true` swallows
    # failure, so a container where the audit netlink socket is unreachable
    # (measured 2026-08-08 under --pipe: the -w call runs and exits, the rule
    # never lands) used to print "loaded" regardless. Same defect class and
    # same fix shape as TESTs 10 and 11 above (Finding 1), scoped out of that
    # pass by mistake.
    #
    # Three cases, kept distinguishable in the wording rather than collapsed
    # to a boolean: the rule loaded; auditctl -w ran and exited cleanly but
    # the rule did not land (attempted, did not take); and auditctl -w itself
    # failed to run at all, so the scenario never got as far as attempting the
    # load in the first place.
    if auditctl -w /etc/hardener-divergence-probe -p wa -k hardener_probe > /dev/null 2>&1; then
        AUDIT_LOAD_RAN=true
    else
        AUDIT_LOAD_RAN=false
    fi
    AUDIT_LOADED=$(auditctl -l 2>/dev/null | grep -c 'hardener_probe' || true)
    info "  kernel rules naming hardener_probe before rollback: $AUDIT_LOADED"

    if [[ "$AUDIT_LOAD_RAN" != "true" ]]; then
        AUDIT_FORCED="nothing: auditctl -w /etc/hardener-divergence-probe -k hardener_probe failed to run, so this scenario never got as far as attempting to load the kernel rule (kernel rules naming hardener_probe before rollback: $AUDIT_LOADED)"
    elif [[ "$AUDIT_LOADED" -gt 0 ]]; then
        AUDIT_FORCED="kernel rule -w /etc/hardener-divergence-probe -k hardener_probe loaded, named in no file"
    else
        AUDIT_FORCED="attempted to load kernel rule -w /etc/hardener-divergence-probe -k hardener_probe but it did not take (kernel rules naming hardener_probe before rollback: $AUDIT_LOADED)"
    fi

    AUDIT_CP=$("$BINARY" checkpoint list 2>&1 | grep -oE 'cp_[0-9]+_[a-f0-9]+' | head -1 || echo "")
    if [[ -z "$AUDIT_CP" ]]; then
        fail "No checkpoint created during the audit divergence measurement"
    else
        AUDIT_ROWS=$(divergence_rows_for "$AUDIT_CP" /tmp/diverge-audit.json)
        report_measurement "audit-hardening" "$AUDIT_FORCED" "$AUDIT_ROWS"

        # audit-hardening's own forcing never lands in any container (see
        # AUDIT_FORCED above), so no assertion follows about a forced
        # divergence: there is nothing to assert. audit/divergence.rs
        # (audit_divergences) returns exactly one Unverifiable row on EVERY
        # call regardless of forcing, because auditctl cannot be read back
        # here at all; that is asserted below.
        #
        # reconcile_plugins_after_rollback (hardener-plugins/src/lib.rs)
        # asks every registered plugin's divergences_after_rollback on every
        # rollback, not only the plugin whose apply created the checkpoint
        # (create_plugin_registry registers all eight unconditionally), so
        # this rollback's AUDIT_ROWS also carries mac-hardening's answer.
        # mac/divergence.rs (mac_divergences) is NOT the same shape as
        # audit's here: none of this project's containers expose SELinux or
        # AppArmor, so MacDetection::Absent is what it reads, and Absent
        # reports nothing at all, the same way firewall/divergence.rs treats
        # no firewall backend installed. Both are asserted from this one
        # rollback rather than duplicated across every scenario in this file
        # that also triggers them.
        if printf '%s\n' "$AUDIT_ROWS" | grep -Fxq "audit-hardening/audit-rules:Unverifiable"; then
            pass "audit-hardening reports an Unverifiable row for audit-rules, as it does on every call"
        else
            fail "audit-hardening did not report an Unverifiable row for audit-rules (rows: ${AUDIT_ROWS:-none})"
        fi
        if printf '%s\n' "$AUDIT_ROWS" | grep -q '^mac-hardening/'; then
            fail "mac-hardening reported a row although no MAC system is installed in this container (rows: ${AUDIT_ROWS:-none})"
        else
            pass "mac-hardening reports nothing, as it does on every host with no MAC system detected"
        fi

        rm -f /tmp/diverge-audit.json
    fi

    auditctl -W /etc/hardener-divergence-probe -p wa -k hardener_probe > /dev/null 2>&1 || true
fi

header "TEST 13: WHAT permissions-hardening REPORTS AFTER A ROLLBACK"

if ! command -v python3 &>/dev/null; then
    skip "permissions divergence measurement: python3 is not available to parse the rollback's JSON"
else
    # Read BEFORE the apply, not after: the checkpoint the apply creates
    # snapshots the state it found /etc/shadow in, which is this mode, not
    # whatever the apply itself changes it to. Reading it afterwards held the
    # POST-apply mode while the rollback restores the PRE-apply one, so the
    # gate below only ever held on a host where the apply happened not to
    # touch /etc/shadow's mode, which is why it passed on arch and would
    # silently stop asserting anything on a host where it did not.
    PERMS_ORIG_MODE=$(stat -c '%a' /etc/shadow 2>/dev/null || echo "")

    "$BINARY" apply --plugin permissions-hardening > /dev/null 2>&1 || true

    # The hypothesis is that this plugin cannot diverge: a mode lives in the
    # file, so restoring the file IS the whole revert, with no runtime state
    # anywhere else. The scenario still tries, because a hypothesis that is
    # never tested is the thing this issue was filed about.
    chmod 0666 /etc/shadow > /dev/null 2>&1 || true
    PERMS_FORCED="/etc/shadow chmod 0666 live, out of step with the mode the checkpoint holds"
    PERMS_MODE_BEFORE_ROLLBACK=$(stat -c '%a' /etc/shadow 2>/dev/null || echo unreadable)
    info "  /etc/shadow mode before rollback: $PERMS_MODE_BEFORE_ROLLBACK"

    PERMS_CP=$("$BINARY" checkpoint list 2>&1 | grep -oE 'cp_[0-9]+_[a-f0-9]+' | head -1 || echo "")
    if [[ -z "$PERMS_CP" ]]; then
        fail "No checkpoint created during the permissions divergence measurement"
    else
        PERMS_ROWS=$(divergence_rows_for "$PERMS_CP" /tmp/diverge-perms.json)
        PERMS_MODE_AFTER_ROLLBACK=$(stat -c '%a' /etc/shadow 2>/dev/null || echo unreadable)
        info "  /etc/shadow mode after rollback: $PERMS_MODE_AFTER_ROLLBACK"
        report_measurement "permissions-hardening" "$PERMS_FORCED" "$PERMS_ROWS"

        # Earned by three reproductions (2026-08-10, unbooted and booted):
        # forced to 666, rollback restored it to the checkpoint's mode,
        # permissions-hardening reported nothing (permissions/mod.rs
        # divergences_after_rollback is an unconditional Vec::new()). Gated
        # on the readback confirming BOTH halves of the round trip, not
        # assumed: the forcing must have actually taken (mode was 666 right
        # before the rollback) AND the rollback must have actually restored
        # it (mode is back to the original afterwards). Without that gate,
        # an empty PERMS_ROWS could mean "nothing to report" or "the
        # rollback silently restored nothing", and the two must not be
        # asserted as the same thing (the vacuity trap this project has hit
        # before): a rollback that restored nothing calls
        # reconcile_plugins_after_rollback on an empty path list, which
        # returns before any plugin, including this one, is even asked.
        if [[ "$PERMS_MODE_BEFORE_ROLLBACK" == "666" && -n "$PERMS_ORIG_MODE" \
            && "$PERMS_MODE_AFTER_ROLLBACK" == "$PERMS_ORIG_MODE" ]]; then
            if printf '%s\n' "$PERMS_ROWS" | grep -q '^permissions-hardening/'; then
                fail "permissions-hardening reported a row after a rollback that verifiably restored /etc/shadow's mode from a forced 666 (rows: ${PERMS_ROWS})"
            else
                pass "permissions-hardening reports no row once the rollback verifiably restored /etc/shadow's mode from a forced 666"
            fi
        else
            skip "permissions divergence measurement: forcing not confirmed by the readback (before=$PERMS_MODE_BEFORE_ROLLBACK orig=${PERMS_ORIG_MODE:-unknown} after=$PERMS_MODE_AFTER_ROLLBACK), so whether permissions-hardening reports a row correctly cannot be asked"
        fi

        rm -f /tmp/diverge-perms.json
    fi

    # Teardown, independent of whether the checkpoint above was found: a
    # rollback that restores the correct mode makes this line a no-op, and a
    # rollback that never ran (no checkpoint, or an unparsable JSON document)
    # would otherwise leave /etc/shadow world-writable for the rest of the run.
    if [[ -n "$PERMS_ORIG_MODE" ]]; then
        chmod "$PERMS_ORIG_MODE" /etc/shadow > /dev/null 2>&1 || true
    fi
fi

header "TEST 14: WHAT pam-hardening REPORTS AFTER A ROLLBACK"

if ! command -v python3 &>/dev/null; then
    skip "pam divergence measurement: python3 is not available to parse the rollback's JSON"
elif [[ ! -d /etc/pam.d ]]; then
    skip "pam divergence measurement: no /etc/pam.d on this host"
else
    "$BINARY" apply --plugin pam-hardening > /dev/null 2>&1 || true

    # Same shape as TEST 13, same hypothesis: PAM's state is its files, apply
    # refuses to edit /etc/pam.d/* at all, and a restore is therefore the whole
    # revert. Forced anyway.
    # Backed up before the append, same idiom as TEST 9's LEGACY_CONF: this is
    # the safety net for the path where the checkpoint below is never found
    # and the rollback that would otherwise undo the append never runs.
    PAM_BACKED_UP=false
    PAM_EXISTED_BEFORE=false
    if [[ -e /etc/security/faillock.conf ]]; then
        PAM_EXISTED_BEFORE=true
        cp -a /etc/security/faillock.conf /etc/security/faillock.conf.rollback-readback.bak 2>/dev/null && PAM_BACKED_UP=true
    fi

    # The append only runs where its teardown is guaranteed (Finding 4). A
    # file that did not exist before is undone by removing it again; a file
    # that did exist is only appended to once its backup is confirmed on
    # disk. Without this gate, a `cp -a` failure on an existing file left
    # `PAM_BACKED_UP` false while the append still ran, and neither branch of
    # the teardown below would put anything back.
    if [[ "$PAM_EXISTED_BEFORE" == "true" && "$PAM_BACKED_UP" != "true" ]]; then
        PAM_FORCED="nothing: /etc/security/faillock.conf exists but could not be backed up, so appending to it would leave no safe way to undo"
    else
        printf '\n# hardener divergence probe\n' >> /etc/security/faillock.conf 2>/dev/null || true
        PAM_FORCED="a line appended to /etc/security/faillock.conf after the checkpoint was taken"
    fi

    # Same `grep -c` idiom as the after-rollback readback below, and for the
    # same reason: capturing the count on its own, with the fallback
    # covering only "grep produced nothing" (an unreadable file), never a
    # genuine zero. Read before the rollback so the assertion below has a
    # readback that the append actually landed, not just PAM_FORCED's word
    # for it.
    PAM_PROBE_COUNT_BEFORE_ROLLBACK=$(grep -c 'hardener divergence probe' /etc/security/faillock.conf 2>/dev/null || true)
    info "  faillock.conf names the probe before rollback: ${PAM_PROBE_COUNT_BEFORE_ROLLBACK:-unreadable}"

    PAM_CP=$("$BINARY" checkpoint list 2>&1 | grep -oE 'cp_[0-9]+_[a-f0-9]+' | head -1 || echo "")
    if [[ -z "$PAM_CP" ]]; then
        fail "No checkpoint created during the pam divergence measurement"
    else
        PAM_ROWS=$(divergence_rows_for "$PAM_CP" /tmp/diverge-pam.json)
        # `grep -c` prints its count AND exits non-zero when the count is
        # zero, so an `|| echo 0` fallback fires alongside the count it was
        # meant to replace and both land in the substitution: the transcript
        # read "0" followed by a bare "0" on its own line, on both runs. The
        # count is captured on its own, and the fallback covers only the case
        # where grep produced nothing at all, which is an unreadable file
        # rather than an absent match.
        PAM_PROBE_COUNT=$(grep -c 'hardener divergence probe' /etc/security/faillock.conf 2>/dev/null || true)
        info "  faillock.conf still names the probe after rollback: ${PAM_PROBE_COUNT:-unreadable}"
        report_measurement "pam-hardening" "$PAM_FORCED" "$PAM_ROWS"

        # Earned by three reproductions (2026-08-10, unbooted and booted):
        # append landed, rollback removed it (count 0), pam-hardening
        # reported nothing (pam/mod.rs divergences_after_rollback is an
        # unconditional Vec::new()). Gated on both readbacks, same reasoning
        # as TEST 13: the append must have verifiably landed before the
        # rollback (PAM_PROBE_COUNT_BEFORE_ROLLBACK a positive count, not
        # "unreadable" or zero) AND the rollback must have verifiably
        # removed it (PAM_PROBE_COUNT back to 0) before an empty PAM_ROWS is
        # asserted to mean anything: a rollback that restored nothing never
        # reaches this plugin at all, and that silence must not be read as
        # this plugin's own answer.
        if [[ "$PAM_PROBE_COUNT_BEFORE_ROLLBACK" =~ ^[1-9][0-9]*$ && "$PAM_PROBE_COUNT" == "0" ]]; then
            if printf '%s\n' "$PAM_ROWS" | grep -q '^pam-hardening/'; then
                fail "pam-hardening reported a row after a rollback that verifiably removed the appended faillock.conf probe line (rows: ${PAM_ROWS})"
            else
                pass "pam-hardening reports no row once the rollback verifiably removed a forced faillock.conf append"
            fi
        else
            skip "pam divergence measurement: forcing not confirmed by the readback (before=${PAM_PROBE_COUNT_BEFORE_ROLLBACK:-unreadable} after=${PAM_PROBE_COUNT:-unreadable}), so whether pam-hardening reports a row correctly cannot be asked"
        fi

        rm -f /tmp/diverge-pam.json
    fi

    # Teardown, independent of whether the checkpoint above was found: put
    # back whatever was found, or leave nothing where nothing was, matching
    # TEST 9's own restore. A rollback that already restored the file makes
    # this overwrite with identical content, a no-op in substance.
    if [[ "$PAM_BACKED_UP" == "true" ]]; then
        mv /etc/security/faillock.conf.rollback-readback.bak /etc/security/faillock.conf
    elif [[ "$PAM_EXISTED_BEFORE" == "false" ]]; then
        rm -f /etc/security/faillock.conf
    fi
fi

# =============================================================================
# SUMMARY
# =============================================================================
header "SUMMARY"
log ""
log "  Total:   $TESTS_TOTAL"
log "  ${GREEN}Passed:  $TESTS_PASSED${NC}"
log "  ${YELLOW}Skipped: $TESTS_SKIPPED${NC}"
if [[ $TESTS_FAILED -gt 0 ]]; then
    log "  ${RED}Failed:  $TESTS_FAILED${NC}"
    log ""
    log "  ${RED}Failed tests:${NC}"
    for t in "${FAILED_TESTS[@]}"; do
        log "    - $t"
    done
else
    log "  Failed:  0"
fi
log ""

# Cleanup
rm -rf /var/lib/linux-hardener

if [[ $TESTS_FAILED -gt 0 ]]; then
    exit 1
fi
# A skip is not a failure and must not read as a pass either. See the exit
# status block in this file's header.
if [[ $TESTS_SKIPPED -gt 0 ]]; then
    log "  ${YELLOW}Exit 2: passed, but $TESTS_SKIPPED check(s) were not asked.${NC}"
    exit 2
fi
exit 0
