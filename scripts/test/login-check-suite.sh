#!/usr/bin/env bash
# The fresh SSH login check (#238), against real sshd on every distribution.
#
# Unit tests pin how a login is classified and judged; only a real sshd can
# show that an apply over SSH notices a login it broke. Three cases per
# distribution, each on a container this run created:
#
#   negative   A `DenyUsers root` drop-in is written but not loaded, so the
#              baseline login works and the apply's own sshd restart loads it.
#              The apply must exit non-zero and name the failed login. This is
#              the case that proves the check can go red.
#   refused    sshd is stopped, with a timer restarting it 3 s later, and the
#              apply runs through an ssh master opened beforehand. The baseline
#              login meets a refused port and must retry until sshd is back.
#              A baseline that gave up warns before the apply, so the warning's
#              absence is the evidence: the verdict after the apply would read
#              the same either way.
#   positive   `apply --plugin ssh --plugin firewall` exits 0 and reports a
#              login that works.
#
# Between cases /etc/ssh is put back to a snapshot taken after setup, so the
# next apply has real work: an apply that changes nothing makes no
# after-check, and a negative control would then pass on silence. The whole
# directory, because the SSH plugin writes the main sshd_config as well as its
# drop-in, and deleting only the drop-in left the next apply nothing to do.
#
# The key-then-password case (a second factor) is not here yet; it waits on a
# first run showing what the SSH plugin does to keyboard-interactive.
#
# Usage, once, with one password prompt:
#   cargo build -p hardener-cli
#   sudo bash -c './scripts/test/login-check-suite.sh [distro...]'
# HARDENER_BIN=/path/to/hardener, set inside the bash -c so sudo keeps it,
# runs another build, such as one from before the check existed, which must
# fail every case.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
# shellcheck source-path=SCRIPTDIR source=../lib/common.sh
source "$SCRIPT_DIR/../lib/common.sh"

[[ $EUID -eq 0 && -n "${SUDO_USER:-}" ]] || {
    echo "run as: sudo bash -c './scripts/test/login-check-suite.sh [distro...]'" >&2
    exit 2
}
USER_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
KEY="${SSH_TEST_KEY:-$USER_HOME/.ssh/hardener_test_ed25519}"
DISTROS=("$@")
[[ ${#DISTROS[@]} -gt 0 ]] || DISTROS=("${DISTRO_ORDER[@]}")

if [[ -n "${HARDENER_BIN:-}" ]]; then
    BIN="$HARDENER_BIN"
else
    BIN="$(resolve_target_dir debug/hardener)/debug/hardener"
    stale="$(first_source_newer_than "$BIN" || true)"
    [[ -z "$stale" ]] || {
        echo "$BIN is older than $stale: run cargo build -p hardener-cli first" >&2
        exit 2
    }
fi
[[ -x "$BIN" ]] || { echo "no hardener binary at $BIN" >&2; exit 2; }

OUT="$PROJECT_DIR/test-results/login-check/$(date +%Y-%m-%d-%H%M%S)"
mkdir -p "$OUT"
chown -R "$SUDO_USER:" "$PROJECT_DIR/test-results/login-check"
SUMMARY="$OUT/summary.txt"
print_run_identity "login-check" "$BIN" | tee "$SUMMARY"

as_user() { sudo -u "$SUDO_USER" -H "$@"; }

# Runs the script on stdin inside MACHINE, as root, through its dbus.
in_machine() { systemd-run --machine="$1" --wait --pipe --quiet /usr/bin/bash -s; }

# Where the container keeps /etc/ssh as setup left it.
SNAPSHOT=/root/login-check-etc-ssh

# systemd refuses a sixth start of a unit within ten seconds, and this suite
# restarts sshd that often when an apply is quick: a build without the login
# retry ran every step in four seconds and sshd stopped starting at all. Every
# restart the suite makes clears that count first, so no case inherits the
# limit from the one before it.
#
# Puts /etc/ssh back to the snapshot, which undoes everything the SSH plugin
# wrote and takes out this suite's deny drop-in, then restarts sshd so the
# container serves what its files say.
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

# Runs one apply as the operator, the whole output to LOG, and echoes the
# exit status. Text format, not --quiet, because the login line is the
# evidence.
apply_as_user() { # log args...
    local log="$1" rc=0
    shift
    as_user "$BIN" --ssh "root@$IP" --ssh-key "$KEY" "$@" > "$log" 2>&1 || rc=$?
    echo "$rc"
}

for distro in "${DISTROS[@]}"; do
    machine="${CONTAINERS[$distro]:?unknown distribution $distro}"
    echo "=== $distro ($machine) ===" | tee -a "$SUMMARY"

    # A container an earlier run hardened has nothing left to change, so
    # every case would make no after-check. Recreated, never reused.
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

    # The fixture's drop-in also raises MaxAuthTries, for a maintainer whose
    # agent offers several keys. It sorts first, so it overrides the SSH
    # plugin's own value and the plugin reports that change as failed, which
    # makes every apply here exit 1 for a reason that is not the login. This
    # suite offers one key only, so the raise goes and root key login stays.
    in_machine "$machine" << 'INNER'
set -euo pipefail
sed -i '/^MaxAuthTries/d' /etc/ssh/sshd_config.d/00-0-hardener-test.conf
sshd -t
systemctl reset-failed sshd
systemctl restart sshd
INNER
    in_machine "$machine" << INNER
rm -rf $SNAPSHOT
cp -a /etc/ssh $SNAPSHOT
INNER

    # --- negative: a login the apply breaks ---------------------------------
    in_machine "$machine" << 'INNER'
printf 'DenyUsers root\n' > /etc/ssh/sshd_config.d/00-0-login-check-deny.conf
INNER
    log="$OUT/$distro-negative.log"
    rc="$(apply_as_user "$log" apply --plugin ssh)"
    # Both lines are the login check's own; a plugin failure prints neither,
    # and "Created checkpoint" in the log is not the rollback hint.
    if [[ "$rc" != 0 ]] && grep -q 'Error: A fresh SSH login failed after the apply' "$log" \
        && grep -q 'with checkpoint cp_' "$log"; then
        record "$distro" negative PASS "exit $rc, failed login named with its checkpoint"
    else
        record "$distro" negative FAIL "exit $rc, see $distro-negative.log"
    fi
    if ! reset_ssh "$machine"; then
        record "$distro" reset FAIL "sshd did not come back between cases"
        machinectl stop "$machine" 2> /dev/null || true
        continue
    fi

    # --- refused: sshd down when the baseline login is made ------------------
    sock="$(as_user mktemp -u /tmp/login-check-XXXXXX.sock)"
    as_user ssh -M -S "$sock" -o ControlPersist=yes -fN -o BatchMode=yes \
        -o IdentitiesOnly=yes -i "$KEY" "root@$IP" 2> /dev/null
    # Ubuntu socket-activates sshd, so its socket goes down with the service.
    in_machine "$machine" << 'INNER'
set -euo pipefail
units=()
for unit in ssh.socket sshd.socket ssh.service sshd.service; do
    systemctl is-active --quiet "$unit" && units+=("$unit")
done
systemctl stop "${units[@]}"
systemctl reset-failed "${units[@]}"
systemd-run --on-active=3s --quiet systemctl start "${units[@]}"
INNER
    log="$OUT/$distro-refused.log"
    probe_rc=0
    as_user ssh -o BatchMode=yes -o ConnectTimeout=2 -o IdentitiesOnly=yes \
        -i "$KEY" "root@$IP" true \
        > "$log" 2>&1 || probe_rc=$?
    rc="$(apply_as_user "$log.apply" --ssh-control-path "$sock" apply --plugin ssh)"
    cat "$log.apply" >> "$log" && rm -f "$log.apply"
    as_user ssh -S "$sock" -O exit "root@$IP" > /dev/null 2>&1 || true
    if [[ "$probe_rc" == 0 ]] || ! grep -q 'Connection refused' "$log"; then
        record "$distro" refused FAIL "sshd was not down when the check began, see $distro-refused.log"
    elif grep -q 'does not work before the apply' "$log"; then
        record "$distro" refused FAIL "the baseline gave up on the refused port, see $distro-refused.log"
    elif [[ "$rc" == 0 ]] && grep -q 'works after the apply' "$log"; then
        record "$distro" refused PASS "refused at first, verified after the apply"
    else
        record "$distro" refused FAIL "exit $rc, see $distro-refused.log"
    fi
    if ! reset_ssh "$machine"; then
        record "$distro" reset FAIL "sshd did not come back between cases"
        machinectl stop "$machine" 2> /dev/null || true
        continue
    fi

    # --- positive: the apply leaves logins working ---------------------------
    log="$OUT/$distro-positive.log"
    rc="$(apply_as_user "$log" apply --plugin ssh --plugin firewall)"
    if [[ "$rc" == 0 ]] && grep -q 'works after the apply' "$log"; then
        record "$distro" positive PASS "exit 0, login verified"
    else
        record "$distro" positive FAIL "exit $rc, see $distro-positive.log"
    fi

    machinectl stop "$machine" 2> /dev/null || true
done

chown -R "$SUDO_USER:" "$OUT"
echo "$failures failure(s); summary in $SUMMARY" | tee -a "$SUMMARY"
[[ $failures -eq 0 ]]
