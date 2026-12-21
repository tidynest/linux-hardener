//! A fresh SSH login, made after an apply, to find out whether the next login
//! still works.
//!
//! The connection that ran an apply survives it: sshd keeps existing sessions
//! across a restart and the firewall keeps established traffic. So the only
//! way to know whether the next login works is to make one. This spawns the
//! `ssh` binary directly rather than going through `openssh`, because the
//! crate deletes ssh's log, and that log is the only evidence that a key was
//! accepted with a second step still to come.

use super::ssh::{SshConfig, server_wants_a_prompt};
use hardener_types::LoginCheck;
use openssh::KnownHosts;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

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

/// What ssh writes to its own log when the key is accepted as the first of
/// two steps.
const PARTIAL_SUCCESS: &str = "Authenticated using \"publickey\" with partial success";

/// Reads one finished login: ssh's exit code (`None` when a signal ended it),
/// its own log from the `-E` file, and its stderr.
///
/// Under `-E`, ssh writes all of its own messages, debug lines and verdicts
/// alike, to the log. stderr keeps only what ssh says before it opens the log
/// and what the server sends, such as its banner. So the log decides the
/// answer, and stderr can at most supply the words of a failure. Anything this
/// cannot place is a failure, never a pass.
pub fn classify_login(exit_code: Option<i32>, log: &str, stderr: &str) -> LoginCheck {
    if exit_code == Some(0) {
        return LoginCheck::Verified;
    }
    if server_wants_a_prompt(log) {
        return if log.contains(PARTIAL_SUCCESS) {
            LoginCheck::KeyStepOnly
        } else {
            LoginCheck::NotVerified {
                reason: "this host offers the account no key login, only a password or prompt"
                    .into(),
            }
        };
    }
    let reason = last_message(log)
        .or_else(|| last_message(stderr))
        .unwrap_or("ssh ended without saying why");
    LoginCheck::Failed {
        reason: reason.to_string(),
    }
}

/// ssh's last word in `text`: its final line that is not a `debug` line.
fn last_message(text: &str) -> Option<&str> {
    text.lines()
        .map(str::trim)
        .rfind(|line| !line.is_empty() && !line.starts_with("debug"))
}

/// Judges the login made after an apply against the one made before it, so a
/// failure is blamed on the apply only when the same login worked minutes
/// earlier.
pub fn judge_against_baseline(baseline: &LoginCheck, after: LoginCheck) -> LoginCheck {
    match (baseline, after) {
        (_, LoginCheck::Verified) => LoginCheck::Verified,
        (LoginCheck::Failed { reason } | LoginCheck::NotVerified { reason }, _) => {
            LoginCheck::NotVerified {
                reason: format!("a fresh login did not work before the apply either: {reason}"),
            }
        }
        (_, after) => after,
    }
}

/// How long to wait before trying again while sshd refuses the connection,
/// which it does for a moment while the apply restarts it.
const RETRY_PAUSE: Duration = Duration::from_secs(1);

/// Makes one fresh login to `config`'s target and says what it shows.
///
/// `budget` is the whole wait, retries included. ssh's `ConnectTimeout`
/// covers only part of a login, so a firewall that lets the connection open
/// and then stays silent would otherwise hold this up for as long as ssh
/// cares to wait. A refused connection is tried again until the budget runs
/// out. Anything else is answered at once.
pub async fn check_fresh_login(config: &SshConfig, budget: Duration) -> LoginCheck {
    match tokio::time::timeout(budget, login_until_answered(config)).await {
        Ok(check) => check,
        Err(_) => LoginCheck::Failed {
            reason: format!("no answer within {} s", budget.as_secs()),
        },
    }
}

/// Logs in until sshd stops refusing the connection.
async fn login_until_answered(config: &SshConfig) -> LoginCheck {
    loop {
        match login_once(config).await {
            LoginCheck::Failed { reason } if reason.contains("Connection refused") => {
                tokio::time::sleep(RETRY_PAUSE).await;
            }
            answered => return answered,
        }
    }
}

/// One `ssh` run, its log written to a temporary file and read back.
async fn login_once(config: &SshConfig) -> LoginCheck {
    let log = match tempfile::NamedTempFile::new() {
        Ok(file) => file,
        Err(e) => {
            return LoginCheck::Failed {
                reason: format!("no file for ssh's log: {e}"),
            };
        }
    };
    let output = tokio::process::Command::new("ssh")
        .args(login_check_args(config, log.path()))
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output()
        .await;
    let output = match output {
        Ok(output) => output,
        Err(e) => {
            return LoginCheck::Failed {
                reason: format!("could not run ssh: {e}"),
            };
        }
    };
    let log_text = match tokio::fs::read_to_string(log.path()).await {
        Ok(text) => text,
        // The log holds ssh's verdict, so without it only a login that plainly
        // worked can be believed.
        Err(_) if output.status.success() => return LoginCheck::Verified,
        Err(e) => {
            return LoginCheck::Failed {
                reason: format!("ssh's log could not be read: {e}"),
            };
        }
    };
    classify_login(
        output.status.code(),
        &log_text,
        &String::from_utf8_lossy(&output.stderr),
    )
}

#[cfg(test)]
mod tests;
