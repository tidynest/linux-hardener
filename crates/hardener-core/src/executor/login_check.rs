//! A fresh SSH login, made after an apply, to find out whether the next login
//! still works.
//!
//! The connection that ran an apply survives it: sshd keeps existing sessions
//! across a restart and the firewall keeps established traffic. So the only
//! way to know whether the next login works is to make one. This spawns the
//! `ssh` binary directly rather than going through `openssh`, because the
//! crate deletes ssh's log, and that log is the only evidence that a key was
//! accepted with a second step still to come.

use super::ssh::SshConfig;
use openssh::KnownHosts;
use std::path::Path;

/// The arguments for one fresh login to `config`'s target, ending in the
/// command `true`, with ssh's own log written to `log_file`.
///
/// Held to the same standards as the apply's own connection: The host-key
/// policy, port, user and key are passed exactly as `openssh` 0.11.6 passes
/// them (`builder.rs:446` and `:543`; its mapping is private, so it is copied
/// here). Connection sharing is switched off, so a socket left open by the
/// apply or by the operator's own `~/.ssh/config` cannot answer for a login
/// that never happened.
pub fn login_check_args(config: &SshConfig, log_file: &Path) -> Vec<String> {
    let host_key = match config.known_hosts {
        KnownHosts::Strict => "StrictHostKeyChecking=yes",
        KnownHosts::Add => "StrictHostKeyChecking=accept-new",
        KnownHosts::Accept => "StrictHostKeyChecking=no",
    };
    let timeout = format!("ConnectTimeout={}", config.connect_timeout.as_secs());

    let mut args = vec![
        "-v".to_string(),
        "-E".to_string(),
        log_file.display().to_string(),
    ];
    for option in [
        "ControlMaster=no",
        "ControlPath=none",
        "BatchMode=yes",
        &timeout,
        host_key,
    ] {
        args.extend(["-o".to_string(), option.to_string()]);
    }
    args.extend(["-p".to_string(), config.port.to_string()]);
    if let Some(user) = &config.user {
        args.extend(["-l".to_string(), user.clone()]);
    }
    if let Some(key) = &config.identity_file {
        args.extend([
            "-o".into(),
            "IdentitiesOnly=yes".into(),
            "-i".into(),
            key.clone(),
        ]);
    }
    // `--` ends ssh's options, so a host starting with `-` stays a host.
    args.extend(["--".to_string(), config.host.clone(), "true".to_string()]);
    args
}

#[cfg(test)]
mod tests;
