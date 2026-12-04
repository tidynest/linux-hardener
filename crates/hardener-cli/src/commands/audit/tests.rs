#![cfg(test)]
//
// The module declaration that pulls this file in is already gated, so this
// inner attribute changes nothing about what is compiled. It is here so the
// file says what it is on its own terms: several validators decide test
// context by looking for `cfg(test)` in the file they are reading.

//! Unit tests for [`audit`](super).

use super::*;
use hardener_state::ActionType;

/// A log with two entries in a temporary directory.
async fn two_entry_log() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("audit.log");
    let logger = AuditLogger::new(path.to_str().expect("utf-8 path"))
        .await
        .expect("logger");
    for target in ["first", "second"] {
        logger
            .log_outcome(
                ActionType::Apply,
                "eric".to_string(),
                target.to_string(),
                Ok(()),
            )
            .await
            .expect("logged");
    }
    (dir, path)
}

/// The control: an untouched log verifies and the command succeeds.
#[tokio::test]
async fn an_intact_log_verifies() {
    let (_dir, path) = two_entry_log().await;
    verify(Some(path), OutputFormat::Json)
        .await
        .expect("an untouched log verifies");
}

/// A broken chain fails the command, so a script sees a non-zero exit, and
/// the error names the line.
#[tokio::test]
async fn a_broken_chain_fails_the_command_and_names_the_line() {
    let (_dir, path) = two_entry_log().await;
    let text = std::fs::read_to_string(&path).expect("read");
    let edited = text.replace("second", "2nd");
    assert_ne!(text, edited, "the replacement actually fired");
    std::fs::write(&path, edited).expect("write");

    let failed = verify(Some(path), OutputFormat::Json)
        .await
        .expect_err("an edited entry must fail verification");
    assert!(
        failed.to_string().contains("does not verify from line 2"),
        "unexpected message: {failed}"
    );
}

/// A log that is not there is an error that names the path, and verifying
/// does not create it.
#[tokio::test]
async fn a_missing_log_is_an_error_and_is_not_created() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("audit.log");

    let failed = verify(Some(path.clone()), OutputFormat::Json)
        .await
        .expect_err("there is no log to verify");
    assert!(
        failed.to_string().contains(&path.display().to_string()),
        "the error should name the path: {failed}"
    );
    assert!(!path.exists(), "verifying must not create the log");
}
