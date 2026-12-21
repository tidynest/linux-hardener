#!/usr/bin/env bash
# The timed rollback (#239), against real sshd, a real firewall and a real
# systemd timer on every distribution.
#
# Unit tests pin the arguments a timer is armed with and what `confirm` does
# with the answers systemctl gives. Only a booted system can show that the
# timer fires with nobody logged in, that the rollback it runs brings access
# back, and that a confirmed change stays. Three cases per distribution, each
# on a container this run created, each applying INSIDE the container as root,
# since that is the only place `--confirm-within` is allowed:
#
#   ssh        `apply --plugin ssh --confirm-within 30s` sets PermitRootLogin
#              no, which cuts the root key login this suite uses. Nobody
#              confirms. The login must fail after the apply and work again
#              once the window has passed.
#   firewall   The same with `--plugin firewall` under a config that turns the
#              SSH rule into a drop, which a local apply is allowed to ask for.
#              The port must stop answering and answer again after the window.
#   confirmed  The ssh apply again, then `hardener confirm` with the ids the
#              apply printed. The login must still fail once the window has
#              passed, and no timer may be left waiting. This is the case that
#              shows the other two are not passing on a rollback that runs
#              whatever anyone does.
#
# Each cut is checked before the wait: an apply that did not cut the login
# would otherwise pass the "works again" check on a login that never stopped
# working.
#
# The commands reach the container through its dbus (`systemd-run --machine`),
# not through sshd, so the suite can still get in while SSH is cut.
#
# Not covered: a host without systemd, where the apply must refuse. Every
# container here boots systemd, so that refusal has unit tests only.
#
# Usage, once, with one password prompt:
#   cargo build --release --target x86_64-unknown-linux-musl -p hardener-cli
#   sudo bash -c './scripts/test/timed-rollback-suite.sh [distro...]'
# HARDENER_BIN=/path/to/hardener, set inside the bash -c so sudo keeps it,
# runs another static build.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
# shellcheck source-path=SCRIPTDIR source=../lib/common.sh
source "$SCRIPT_DIR/../lib/common.sh"

[[ $EUID -eq 0 && -n "${SUDO_USER:-}" ]] || {
    echo "run as: sudo bash -c './scripts/test/timed-rollback-suite.sh [distro...]'" >&2
    exit 2
}
USER_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
KEY="${SSH_TEST_KEY:-$USER_HOME/.ssh/hardener_test_ed25519}"
DISTROS=("$@")
[[ ${#DISTROS[@]} -gt 0 ]] || DISTROS=("${DISTRO_ORDER[@]}")

# The static build, because it runs inside every container and the host's
# glibc is newer than most of theirs.
MUSL=x86_64-unknown-linux-musl/release/hardener
if [[ -n "${HARDENER_BIN:-}" ]]; then
    BIN="$HARDENER_BIN"
else
    BIN="$(resolve_target_dir "$MUSL")/$MUSL"
    stale="$(first_source_newer_than "$BIN" || true)"
    [[ -z "$stale" ]] || {
        echo "$BIN is older than $stale: build the musl target first" >&2
        exit 2
    }
fi
[[ -x "$BIN" ]] || { echo "no hardener binary at $BIN" >&2; exit 2; }

OUT="$PROJECT_DIR/test-results/timed-rollback/$(date +%Y-%m-%d-%H%M%S)"
mkdir -p "$OUT"
chown -R "$SUDO_USER:" "$PROJECT_DIR/test-results/timed-rollback"
SUMMARY="$OUT/summary.txt"
print_run_identity "timed-rollback" "$BIN" | tee "$SUMMARY"

# The window every case arms, the shortest the flag takes, and how long past
# it a rollback is given to restore, reload and let sshd come back.
WINDOW=30
GRACE=45
HARDENER=/usr/local/bin/hardener
SNAPSHOT=/root/timed-rollback-etc-ssh
CUT_CONFIG=/root/timed-rollback-cut.toml

as_user() { sudo -u "$SUDO_USER" -H "$@"; }

# Runs the script on stdin inside MACHINE, as root, through its dbus.
in_machine() { systemd-run --machine="$1" --wait --pipe --quiet /usr/bin/bash -s; }

# One fresh root login from the host, the access every case cuts.
login_works() {
    as_user ssh -o BatchMode=yes -o ConnectTimeout=5 -o IdentitiesOnly=yes \
        -o ControlMaster=no -o ControlPath=none -i "$KEY" "root@$IP" true \
        > /dev/null 2>&1
}

# Waits up to SECONDS for a login to work, and says whether one did.
login_returns_within() {
    local deadline=$((SECONDS + $1))
    while ((SECONDS < deadline)); do
        login_works && return 0
        sleep 2
    done
    return 1
}

# Puts /etc/ssh back to the snapshot and restarts sshd. See the login check
# suite for why reset-failed comes before every restart.
reset_ssh() {
    in_machine "$1" << INNER
set -euo pipefail
rm -rf /etc/ssh
cp -a $SNAPSHOT /etc/ssh
sshd -t
systemctl reset-failed sshd
systemctl restart sshd
INNER
}

failures=0
record() { # distro case verdict detail
    printf '%-9s %-9s %-4s %s\n' "$1" "$2" "$3" "$4" | tee -a "$SUMMARY"
    [[ "$3" == PASS ]] || failures=$((failures + 1))
}

# Runs one apply inside the container, the whole output to LOG, and echoes
# the exit status.
apply_in_machine() { # machine log args...
    local machine="$1" log="$2" rc=0
    shift 2
    in_machine "$machine" > "$log" 2>&1 << INNER || rc=$?
$HARDENER $* --confirm-within ${WINDOW}s
INNER
    echo "$rc"
}

# The checkpoint ids the apply said to confirm, on one line.
armed_ids() { # log
    grep -o 'sudo hardener confirm .*' "$1" | grep -o 'cp_[0-9]*_[0-9a-f]*' | tr '\n' ' '
}

# One cut that nobody confirms: the login must stop, then come back.
unconfirmed_case() { # distro machine case apply-args...
    local distro="$1" machine="$2" case="$3" log rc
    shift 3
    log="$OUT/$distro-$case.log"
    rc="$(apply_in_machine "$machine" "$log" "$@")"
    if [[ "$rc" != 0 ]] || [[ -z "$(armed_ids "$log")" ]]; then
        record "$distro" "$case" FAIL "exit $rc or no timer armed, see $distro-$case.log"
    elif login_works; then
        record "$distro" "$case" FAIL "the apply did not cut the login, so the wait proves nothing"
    elif login_returns_within $((WINDOW + GRACE)); then
        record "$distro" "$case" PASS "cut by the apply, back after the window with nobody confirming"
    else
        record "$distro" "$case" FAIL "the login did not come back within $((WINDOW + GRACE))s"
    fi
    in_machine "$machine" >> "$log" 2>&1 << INNER || true
echo '--- after the window ---'
$HARDENER checkpoint list
systemctl list-units --all --plain --no-legend 'linux-hardener-rollback-*'
journalctl --no-pager -n 40 -u 'linux-hardener-rollback-*'
INNER
}

for distro in "${DISTROS[@]}"; do
    machine="${CONTAINERS[$distro]:?unknown distribution $distro}"
    echo "=== $distro ($machine) ===" | tee -a "$SUMMARY"

    # A container an earlier run hardened has nothing left to change, so no
    # checkpoint would be armed. Recreated, never reused.
    machinectl stop "$machine" 2> /dev/null || true
    for _ in $(seq 1 30); do
        machinectl status "$machine" > /dev/null 2>&1 || break
        sleep 1
    done
    "$PROJECT_DIR/scripts/containers/create-container.sh" "$distro" clean --no-confirm \
        > "$OUT/$distro-create.log" 2>&1 || true
    if ! "$PROJECT_DIR/scripts/containers/create-container.sh" "$distro" \
        >> "$OUT/$distro-create.log" 2>&1; then
        record "$distro" setup FAIL "container creation failed, see $distro-create.log"
        continue
    fi
    if ! fixture="$("$PROJECT_DIR/scripts/containers/boot-ssh-test-container.sh" "$machine" 2>&1)"; then
        printf '%s\n' "$fixture" > "$OUT/$distro-boot.log"
        record "$distro" setup FAIL "SSH fixture did not boot, see $distro-boot.log"
        continue
    fi
    IP="$(printf '%s\n' "$fixture" | sed -n 's/.*SSH_TEST_HOST=\([^ ]*\).*/\1/p')"
    [[ -n "$IP" ]] || { record "$distro" setup FAIL "fixture printed no address"; continue; }

    # The fixture's drop-in pins PermitRootLogin, and a drop-in is read before
    # anything the SSH plugin writes, so with it in place no apply could cut
    # the root login. It goes, and sshd's own default keeps the key login.
    if ! machinectl copy-to "$machine" "$BIN" "$HARDENER" 2> "$OUT/$distro-copy.log" \
        || ! in_machine "$machine" > "$OUT/$distro-setup.log" 2>&1 << INNER; then
set -euo pipefail
chmod 755 $HARDENER
$HARDENER --version
rm -f /etc/ssh/sshd_config.d/00-0-hardener-test.conf
sshd -t
systemctl reset-failed sshd
systemctl restart sshd
rm -rf $SNAPSHOT
cp -a /etc/ssh $SNAPSHOT
printf '[firewall.directives]\n"ssh.action" = "drop"\n' > $CUT_CONFIG
INNER
        record "$distro" setup FAIL "the binary did not install or run, see $distro-setup.log"
        machinectl stop "$machine" 2> /dev/null || true
        continue
    fi
    if ! login_returns_within 20; then
        record "$distro" setup FAIL "root key login does not work without the fixture drop-in"
        machinectl stop "$machine" 2> /dev/null || true
        continue
    fi

    # --- ssh: sshd cuts the login, the timer restores it ---------------------
    unconfirmed_case "$distro" "$machine" ssh apply --plugin ssh
    if ! reset_ssh "$machine" || ! login_returns_within 20; then
        record "$distro" reset FAIL "the login did not come back between cases"
        machinectl stop "$machine" 2> /dev/null || true
        continue
    fi

    # --- firewall: the port stops answering, the timer restores it -----------
    unconfirmed_case "$distro" "$machine" firewall -C "$CUT_CONFIG" apply --plugin firewall
    if ! login_returns_within 20; then
        record "$distro" reset FAIL "the firewall still drops SSH after its case"
        machinectl stop "$machine" 2> /dev/null || true
        continue
    fi

    # --- confirmed: a confirmed change stays ---------------------------------
    log="$OUT/$distro-confirmed.log"
    rc="$(apply_in_machine "$machine" "$log" apply --plugin ssh)"
    ids="$(armed_ids "$log")"
    confirm_rc=0
    in_machine "$machine" >> "$log" 2>&1 << INNER || confirm_rc=$?
$HARDENER confirm $ids
INNER
    if [[ "$rc" != 0 || -z "$ids" || "$confirm_rc" != 0 ]]; then
        record "$distro" confirmed FAIL "apply exit $rc, confirm exit $confirm_rc, see $distro-confirmed.log"
    elif login_works; then
        record "$distro" confirmed FAIL "the apply did not cut the login, so the wait proves nothing"
    else
        sleep $((WINDOW + GRACE))
        waiting="$(in_machine "$machine" << 'INNER' || true
systemctl list-units --plain --no-legend 'linux-hardener-rollback-*.timer'
INNER
        )"
        if login_works; then
            record "$distro" confirmed FAIL "a confirmed change was rolled back all the same"
        elif [[ -n "$waiting" ]]; then
            record "$distro" confirmed FAIL "a timer is still waiting after confirm: $waiting"
        else
            record "$distro" confirmed PASS "confirmed, still cut after the window, no timer left"
        fi
    fi

    machinectl stop "$machine" 2> /dev/null || true
done

chown -R "$SUDO_USER:" "$OUT"
echo "$failures failure(s); summary in $SUMMARY" | tee -a "$SUMMARY"
[[ $failures -eq 0 ]]
