#![cfg(test)]
//
// Gated twice on purpose, as in `executor/ssh/tests.rs`: validators decide
// test context by looking for `cfg(test)` in the file they read.

//! Unit tests for [`login_check`](super).

use super::*;
use openssh::KnownHosts;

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
