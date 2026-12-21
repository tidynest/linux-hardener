#![cfg(test)]
//
// Gated twice on purpose, as in `executor/ssh/tests.rs`: validators decide
// test context by looking for `cfg(test)` in the file they read.

//! Unit tests for [`login_check`](super).

use super::*;
use hardener_types::LoginCheck;
use openssh::KnownHosts;
use std::time::{Duration, Instant};

fn config(host: &str) -> SshConfig {
    SshConfig {
        host: host.into(),
        ..SshConfig::default()
    }
}

fn has_pair(args: &[String], pair: [&str; 2]) -> bool {
    args.windows(2).any(|w| w == pair)
}

#[test]
fn the_check_never_shares_a_connection() {
    let args = login_check_args(&config("h"), Path::new("/tmp/log"));
    assert!(has_pair(&args, ["-o", "ControlMaster=no"]));
    assert!(has_pair(&args, ["-o", "ControlPath=none"]));
    assert!(has_pair(&args, ["-o", "BatchMode=yes"]));
}

#[test]
fn a_host_that_looks_like_an_option_stays_a_host() {
    let args = login_check_args(&config("-oProxyCommand=x"), Path::new("/tmp/log"));
    let dashdash = args
        .iter()
        .position(|a| a == "--")
        .expect("no -- before the host");
    assert_eq!(&args[dashdash + 1..], ["-oProxyCommand=x", "true"]);
}

#[test]
fn host_key_policy_matches_what_openssh_passes() {
    for (policy, option) in [
        (KnownHosts::Strict, "StrictHostKeyChecking=yes"),
        (KnownHosts::Add, "StrictHostKeyChecking=accept-new"),
        (KnownHosts::Accept, "StrictHostKeyChecking=no"),
    ] {
        let cfg = SshConfig {
            known_hosts: policy,
            ..config("h")
        };
        assert!(has_pair(
            &login_check_args(&cfg, Path::new("/l")),
            ["-o", option]
        ));
    }
}

#[test]
fn user_port_key_and_log_reach_ssh() {
    let cfg = SshConfig {
        user: Some("admin".into()),
        port: 2222,
        identity_file: Some("/k".into()),
        ..config("h")
    };
    let args = login_check_args(&cfg, Path::new("/l"));
    for pair in [
        ["-p", "2222"],
        ["-l", "admin"],
        ["-o", "IdentitiesOnly=yes"],
        ["-i", "/k"],
        ["-E", "/l"],
    ] {
        assert!(has_pair(&args, pair), "missing {pair:?} in {args:?}");
    }
}

// What ssh writes when the key is accepted as the first of two steps. It
// appears only in ssh's own log (`-v` to the `-E` file), never in what the
// server sends.
const PARTIAL: &str = "debug1: Authenticated using \"publickey\" with partial success.\n";
// How ssh gives up when only a prompt is left, which a login that cannot answer
// prompts reaches after the key has been accepted.
const PROMPT_ONLY: &str = "admin@h: Permission denied (keyboard-interactive).\n";

#[test]
fn exit_zero_is_a_working_login() {
    assert_eq!(classify_login(Some(0), "", ""), LoginCheck::Verified);
}

#[test]
fn an_accepted_key_with_a_prompt_left_is_the_key_step_only() {
    let log = format!("{PARTIAL}{PROMPT_ONLY}");
    assert_eq!(classify_login(Some(255), &log, ""), LoginCheck::KeyStepOnly);
}

#[test]
fn a_banner_cannot_forge_the_partial_success_line() {
    // The server's banner reaches stderr and carries the sentence. ssh's own
    // log has only the refusal, so the key was never accepted.
    assert!(matches!(
        classify_login(Some(255), PROMPT_ONLY, PARTIAL),
        LoginCheck::NotVerified { .. }
    ));
}

#[test]
fn a_rejected_key_is_a_failure_with_ssh_s_reason() {
    let log = "debug1: Next authentication method: publickey\n\
               u@h: Permission denied (publickey,password).\n";
    assert_eq!(
        classify_login(Some(255), log, ""),
        LoginCheck::Failed {
            reason: "u@h: Permission denied (publickey,password).".into()
        }
    );
}

#[test]
fn an_unexplained_ending_is_never_a_pass() {
    // Debug lines are ssh thinking aloud, never its verdict.
    assert_eq!(
        classify_login(None, "debug1: Exit status -1\n", ""),
        LoginCheck::Failed {
            reason: "ssh ended without saying why".into()
        }
    );
}

#[test]
fn an_error_before_the_log_opens_comes_from_stderr() {
    let stderr = "command-line: line 0: Bad configuration option: identityonly\n";
    assert_eq!(
        classify_login(Some(255), "", stderr),
        LoginCheck::Failed {
            reason: "command-line: line 0: Bad configuration option: identityonly".into()
        }
    );
}

#[test]
fn a_failure_counts_only_when_the_baseline_worked() {
    let failed = || LoginCheck::Failed {
        reason: "refused".into(),
    };
    assert_eq!(
        judge_against_baseline(&LoginCheck::Verified, failed()),
        failed()
    );
    assert_eq!(
        judge_against_baseline(&LoginCheck::KeyStepOnly, failed()),
        failed()
    );

    let before = LoginCheck::Failed {
        reason: "timed out".into(),
    };
    assert_eq!(
        judge_against_baseline(&before, failed()),
        LoginCheck::NotVerified {
            reason: "a fresh login did not work before the apply either: timed out".into()
        }
    );
    assert_eq!(
        judge_against_baseline(&before, LoginCheck::Verified),
        LoginCheck::Verified
    );
}

/// A target on this machine's loopback, at `port`, with a one-second connect
/// timeout so a test never waits long for ssh's own give-up.
fn local_target(port: u16) -> SshConfig {
    SshConfig {
        port,
        known_hosts: KnownHosts::Accept,
        connect_timeout: Duration::from_secs(1),
        ..config("127.0.0.1")
    }
}

#[tokio::test]
async fn a_port_that_accepts_and_never_answers_fails_inside_the_budget() {
    // Bound but never accepted: The kernel completes the TCP handshake and then
    // nothing speaksm the way a firewall that drops after the handshake looks.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let started = Instant::now();
    let got = check_fresh_login(&local_target(port), Duration::from_secs(3)).await;

    assert!(matches!(got, LoginCheck::Failed { .. }), "{got:?}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "took {:?}",
        started.elapsed()
    );
    drop(listener);
}

#[tokio::test]
async fn a_closed_port_is_retried_then_fails_with_ssh_s_reason() {
    // Bind to learn a free port, then close it at once, so nothing listens.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();

    let got = check_fresh_login(&local_target(port), Duration::from_secs(3)).await;

    let LoginCheck::Failed { reason } = got else {
        panic!("a closed port must fail, got {got:?}");
    };
    assert!(
        reason.contains("refused") || reason.contains("no answer"),
        "{reason}"
    );
}
