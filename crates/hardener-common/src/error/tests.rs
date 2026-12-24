#![cfg(test)]
//
// The module declaration that pulls this file in is already gated, so this
// inner attribute changes nothing about what is compiled. It is here so the
// file says what it is on its own terms: several validators decide test
// context by looking for `cfg(test)` in the file they are reading, and a test
// module that moved out of its source file would otherwise be judged as
// production code by every one of them.

//! Unit tests for [`error`](super).
//!
//! Split out of `error.rs`. This file sits in the `error/` directory beside
//! it, which the 2018 path rules allow with no `mod.rs` and no `#[path]`, so
//! `super` still resolves to `crate::error` and every import carried across
//! unchanged, private items included.

#[allow(unused_imports)]
use anyhow::Context;

use super::*;

#[test]
fn detects_io_permission_denied_through_anyhow_chain() {
    let io = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
    let err = anyhow::Error::new(io).context("Failed to read file /etc/security/pwquality.conf");
    assert!(is_permission_denied(&err));
}

#[test]
fn detects_permission_strings() {
    assert!(message_indicates_permission_denied(
        "nft: Permission denied"
    ));
    assert!(message_indicates_permission_denied(
        "Operation not permitted"
    ));
    assert!(message_indicates_permission_denied(
        "You must be root to run this"
    ));
    assert!(!message_indicates_permission_denied(
        "No such file or directory"
    ));
}

/// ufw does not use any of the wordings the other tools do, and the firewall
/// plugin used to paper over that by fabricating "(permission denied)" for
/// every ufw failure, which classified a broken install as a refusal. With the
/// real stderr propagated instead, this predicate has to recognise what ufw
/// actually prints or the genuine root case stops being detected at all.
#[test]
fn detects_ufws_own_wording() {
    assert!(message_indicates_permission_denied(
        "ERROR: You need to be root to run this script"
    ));
    // And the failure that is not a refusal must stay unmatched, which is the
    // whole reason the fabricated string had to go.
    assert!(!message_indicates_permission_denied(
        "ufw command failed: ERROR: problem running iptables-restore"
    ));
}

/// aa-status names neither root nor permission when it refuses, so its sentence
/// needs an entry of its own. Its other failures are not refusals.
#[test]
fn detects_aa_statuss_own_wording() {
    assert!(message_indicates_permission_denied(
        "You do not have enough privilege to read the profile set."
    ));
    assert!(!message_indicates_permission_denied(
        "apparmor filesystem is not mounted."
    ));
}

#[test]
fn not_found_is_not_permission_denied() {
    let io = std::io::Error::new(std::io::ErrorKind::NotFound, "missing");
    let err = anyhow::Error::new(io).context("Failed to read file /etc/nothing");
    assert!(!is_permission_denied(&err));
}

#[test]
fn detects_ssh_auth_failure_signatures() {
    // The strings ssh prints to stderr when a key/agent is the problem.
    assert!(message_indicates_ssh_auth_failure(
        "root@host: Permission denied (publickey)."
    ));
    assert!(message_indicates_ssh_auth_failure(
        "Permission denied (publickey,password)"
    ));
    assert!(message_indicates_ssh_auth_failure(
        "Could not open a connection to your authentication agent."
    ));
    assert!(message_indicates_ssh_auth_failure(
        "Load key \"/x\": no such identity"
    ));
    // Case-insensitive.
    assert!(message_indicates_ssh_auth_failure(
        "PERMISSION DENIED (PUBLICKEY)"
    ));
}

#[test]
fn network_failures_are_not_ssh_auth_failures() {
    // A genuine network fault must never be mislabelled as an auth problem.
    assert!(!message_indicates_ssh_auth_failure(
        "connect to host 10.0.0.5 port 22: Connection refused"
    ));
    assert!(!message_indicates_ssh_auth_failure(
        "connect to host 10.0.0.5 port 22: Connection timed out"
    ));
    assert!(!message_indicates_ssh_auth_failure(
        "connect to host 10.0.0.5 port 22: No route to host"
    ));
    assert!(!message_indicates_ssh_auth_failure(
        "ssh: Could not resolve hostname bogus: Name or service not known"
    ));
}

/// Every signature the ssh auth hint looks for matches on its own.
///
/// The five are joined by `||`, so any one is enough. Turned into `&&` a pair of
/// them becomes a conjunction, and a message carrying only one of that pair
/// stops matching: the ssh-agent hint disappears from exactly the failure it
/// exists for, and an operator with a locked agent is told nothing about it.
/// Each case below carries one signature and none of the others, which is what
/// makes it able to fail; the network messages are the control, because a hint
/// that fired on everything would satisfy the first half on its own.
#[test]
fn each_ssh_auth_signature_is_enough_by_itself() {
    for message in [
        "Permission denied",
        "no matching publickey in the offered set",
        "authentication failed",
        "Could not open a connection to your authentication agent",
        "no such identity: /home/user/.ssh/id_ed25519",
    ] {
        assert!(
            message_indicates_ssh_auth_failure(message),
            "`{message}` carries an auth signature and must produce the hint"
        );
    }

    for message in [
        "connect to host 10.0.0.5 port 22: Connection refused",
        "connect to host 10.0.0.5 port 22: Connection timed out",
        "ssh: Could not resolve hostname web-01: Name or service not known",
        "connect to host 10.0.0.5 port 22: No route to host",
    ] {
        assert!(
            !message_indicates_ssh_auth_failure(message),
            "`{message}` is a network fault, and labelling it an auth problem \
             sends an operator to their keys while the host is unreachable"
        );
    }
}
