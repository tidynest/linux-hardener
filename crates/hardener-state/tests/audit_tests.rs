use hardener_state::audit::QueryFilter;
use hardener_state::{ActionResult, ActionType, AuditLogger, ChainBreak, ChainBreakReason};
use std::collections::HashMap;
use tempfile::NamedTempFile;

#[tokio::test]
async fn test_audit_logger_basic() {
    let temp_file = NamedTempFile::new().unwrap();
    let log_path = temp_file.path().to_str().unwrap();

    let logger = AuditLogger::new(log_path).await.unwrap();

    // Log a successful action
    logger
        .log_action(
            ActionType::Scan,
            "testuser".to_string(),
            "/etc/ssh/sshd_config".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    // Verify integrity
    let is_valid = AuditLogger::verify_integrity(log_path).await.unwrap();
    assert!(is_valid);
}

#[tokio::test]
async fn test_multiple_entries_appending() {
    let temp_file = NamedTempFile::new().unwrap();
    let log_path = temp_file.path().to_str().unwrap();

    let logger = AuditLogger::new(log_path).await.unwrap();

    // Log multiple different actions
    logger
        .log_action(
            ActionType::Scan,
            "alice".to_string(),
            "/etc/ssh/sshd_config".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    logger
        .log_action(
            ActionType::Apply,
            "bob".to_string(),
            "kernel_hardening".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    logger
        .log_failure(
            ActionType::Rollback,
            "alice".to_string(),
            "checkpoint_123".to_string(),
            "Checkpoint not found".to_string(),
        )
        .await
        .unwrap();

    // Query all entries
    let all_entries = AuditLogger::query(log_path, QueryFilter::new())
        .await
        .unwrap();

    // Should have exactly 3 entries
    assert_eq!(all_entries.len(), 3);

    // Verify the entries are in order
    assert_eq!(all_entries[0].entry_action_type, ActionType::Scan);
    assert_eq!(all_entries[0].entry_user, "alice");
    assert_eq!(all_entries[0].entry_result, ActionResult::Success);

    assert_eq!(all_entries[1].entry_action_type, ActionType::Apply);
    assert_eq!(all_entries[1].entry_user, "bob");

    assert_eq!(all_entries[2].entry_action_type, ActionType::Rollback);
    assert_eq!(all_entries[2].entry_result, ActionResult::Failure);
    assert_eq!(
        all_entries[2].entry_details.get("error").unwrap(),
        "Checkpoint not found"
    );

    // Verify integrity is still valid
    let is_valid = AuditLogger::verify_integrity(log_path).await.unwrap();
    assert!(is_valid);
}

#[tokio::test]
async fn test_query_filter_by_action_type() {
    let temp_file = NamedTempFile::new().unwrap();
    let log_path = temp_file.path().to_str().unwrap();

    let logger = AuditLogger::new(log_path).await.unwrap();

    // Log various action types
    logger
        .log_action(
            ActionType::Scan,
            "user1".to_string(),
            "target1".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    logger
        .log_action(
            ActionType::Apply,
            "user2".to_string(),
            "target2".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    logger
        .log_action(
            ActionType::Scan,
            "user3".to_string(),
            "target3".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    logger
        .log_action(
            ActionType::CheckpointCreate,
            "user1".to_string(),
            "cp_001".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    // Query only Scan actions
    let scan_filter = QueryFilter::new().with_action_type(ActionType::Scan);
    let scan_entries = AuditLogger::query(log_path, scan_filter).await.unwrap();

    // Should have exactly 2 Scan entries
    assert_eq!(scan_entries.len(), 2);
    assert!(
        scan_entries
            .iter()
            .all(|e| e.entry_action_type == ActionType::Scan)
    );

    // Query only Apply actions
    let apply_filter = QueryFilter::new().with_action_type(ActionType::Apply);
    let apply_entries = AuditLogger::query(log_path, apply_filter).await.unwrap();

    // Should have exactly 1 Apply entry
    assert_eq!(apply_entries.len(), 1);
    assert_eq!(apply_entries[0].entry_action_type, ActionType::Apply);
    assert_eq!(apply_entries[0].entry_user, "user2");
}

#[tokio::test]
async fn test_query_filter_by_user() {
    let temp_file = NamedTempFile::new().unwrap();
    let log_path = temp_file.path().to_str().unwrap();

    let logger = AuditLogger::new(log_path).await.unwrap();

    // Log actions by different users
    logger
        .log_action(
            ActionType::Scan,
            "alice".to_string(),
            "target1".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    logger
        .log_action(
            ActionType::Apply,
            "bob".to_string(),
            "target2".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    logger
        .log_action(
            ActionType::Rollback,
            "alice".to_string(),
            "target3".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    logger
        .log_action(
            ActionType::CheckpointCreate,
            "charlie".to_string(),
            "cp_001".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    // Query actions by alice
    let alice_filter = QueryFilter::new().with_user("alice".to_string());
    let alice_entries = AuditLogger::query(log_path, alice_filter).await.unwrap();

    // Should have exactly 2 entries for alice
    assert_eq!(alice_entries.len(), 2);
    assert!(alice_entries.iter().all(|e| e.entry_user == "alice"));

    // Query actions by bob
    let bob_filter = QueryFilter::new().with_user("bob".to_string());
    let bob_entries = AuditLogger::query(log_path, bob_filter).await.unwrap();

    // Should have exactly 1 entry for bob
    assert_eq!(bob_entries.len(), 1);
    assert_eq!(bob_entries[0].entry_user, "bob");
    assert_eq!(bob_entries[0].entry_action_type, ActionType::Apply);
}

#[tokio::test]
async fn test_query_filter_by_result() {
    let temp_file = NamedTempFile::new().unwrap();
    let log_path = temp_file.path().to_str().unwrap();

    let logger = AuditLogger::new(log_path).await.unwrap();

    // Log mix of successful and failed actions
    logger
        .log_action(
            ActionType::Scan,
            "user1".to_string(),
            "target1".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    logger
        .log_failure(
            ActionType::Apply,
            "user2".to_string(),
            "target2".to_string(),
            "Permission denied".to_string(),
        )
        .await
        .unwrap();

    logger
        .log_action(
            ActionType::Rollback,
            "user3".to_string(),
            "target3".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    logger
        .log_failure(
            ActionType::CheckpointCreate,
            "user4".to_string(),
            "cp_001".to_string(),
            "Disk full".to_string(),
        )
        .await
        .unwrap();

    // Query only successful actions
    let success_filter = QueryFilter::new().with_result(ActionResult::Success);
    let success_entries = AuditLogger::query(log_path, success_filter).await.unwrap();

    // Should have exactly 2 successful entries
    assert_eq!(success_entries.len(), 2);
    assert!(
        success_entries
            .iter()
            .all(|e| e.entry_result == ActionResult::Success)
    );

    // Query only failed actions
    let failure_filter = QueryFilter::new().with_result(ActionResult::Failure);
    let failure_entries = AuditLogger::query(log_path, failure_filter).await.unwrap();

    // Should have exactly 2 failed entries
    assert_eq!(failure_entries.len(), 2);
    assert!(
        failure_entries
            .iter()
            .all(|e| e.entry_result == ActionResult::Failure)
    );

    // Verify error messages are present in failures
    assert!(failure_entries[0].entry_details.contains_key("error"));
    assert!(failure_entries[1].entry_details.contains_key("error"));
}

#[tokio::test]
async fn test_query_combined_filters() {
    let temp_file = NamedTempFile::new().unwrap();
    let log_path = temp_file.path().to_str().unwrap();

    let logger = AuditLogger::new(log_path).await.unwrap();

    // Log various combinations
    logger
        .log_action(
            ActionType::Scan,
            "alice".to_string(),
            "target1".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    logger
        .log_failure(
            ActionType::Scan,
            "alice".to_string(),
            "target2".to_string(),
            "Error occurred".to_string(),
        )
        .await
        .unwrap();

    logger
        .log_action(
            ActionType::Scan,
            "bob".to_string(),
            "target3".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    logger
        .log_action(
            ActionType::Apply,
            "alice".to_string(),
            "target4".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    // Query: Scan actions by alice that were successful
    let combined_filter = QueryFilter::new()
        .with_action_type(ActionType::Scan)
        .with_user("alice".to_string())
        .with_result(ActionResult::Success);

    let entries = AuditLogger::query(log_path, combined_filter).await.unwrap();

    // Should have exactly 1 entry matching all criteria
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].entry_action_type, ActionType::Scan);
    assert_eq!(entries[0].entry_user, "alice");
    assert_eq!(entries[0].entry_result, ActionResult::Success);
    assert_eq!(entries[0].entry_target, "target1");
}

#[tokio::test]
async fn test_tamper_detection() {
    let temp_file = NamedTempFile::new().unwrap();
    let log_path = temp_file.path().to_str().unwrap();

    let logger = AuditLogger::new(log_path).await.unwrap();

    // Log some entries
    logger
        .log_action(
            ActionType::Scan,
            "alice".to_string(),
            "target1".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    logger
        .log_action(
            ActionType::Apply,
            "bob".to_string(),
            "target2".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    // Verify integrity before tampering
    let is_valid = AuditLogger::verify_integrity(log_path).await.unwrap();
    assert!(is_valid);

    // Now tamper with the log file by modifying an entry
    let content = tokio::fs::read_to_string(log_path).await.unwrap();
    let lines: Vec<&str> = content.lines().collect();

    // Modify the first entry (change user from "alice" to "eve")
    let mut first_entry: hardener_state::AuditEntry = serde_json::from_str(lines[0]).unwrap();
    first_entry.entry_user = "eve".to_string();

    // Write the tampered entry back
    let tampered_line = serde_json::to_string(&first_entry).unwrap();
    let mut new_content = String::new();
    new_content.push_str(&tampered_line);
    new_content.push('\n');
    new_content.push_str(lines[1]);
    new_content.push('\n');

    tokio::fs::write(log_path, new_content).await.unwrap();

    // Verify integrity after tampering - should detect tampering
    let is_valid = AuditLogger::verify_integrity(log_path).await.unwrap();
    assert!(!is_valid, "Tampering should have been detected!");
}

#[tokio::test]
async fn test_query_filter_by_time_range() {
    let temp_file = NamedTempFile::new().unwrap();
    let log_path = temp_file.path().to_str().unwrap();

    let logger = AuditLogger::new(log_path).await.unwrap();

    // Log first entry
    logger
        .log_action(
            ActionType::Scan,
            "user1".to_string(),
            "target1".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    // Wait a bit to create time separation
    tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
    let middle_time = hardener_types::time::now();
    tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

    // Log second entry (after middle_time)
    logger
        .log_action(
            ActionType::Apply,
            "user2".to_string(),
            "target2".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

    // Log third entry (even later)
    logger
        .log_action(
            ActionType::Rollback,
            "user3".to_string(),
            "target3".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    // Query entries after middle_time
    let filter = QueryFilter::new().with_start_time(middle_time);
    let entries = AuditLogger::query(log_path, filter).await.unwrap();

    // Should have 2 entries (the last two)
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].entry_action_type, ActionType::Apply);
    assert_eq!(entries[1].entry_action_type, ActionType::Rollback);

    // Query entries before middle_time
    let filter = QueryFilter::new().with_end_time(middle_time);
    let entries = AuditLogger::query(log_path, filter).await.unwrap();

    // Should have 1 entry (the first one)
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].entry_action_type, ActionType::Scan);
}

#[tokio::test]
async fn test_query_empty_filter_returns_all() {
    let temp_file = NamedTempFile::new().unwrap();
    let log_path = temp_file.path().to_str().unwrap();

    let logger = AuditLogger::new(log_path).await.unwrap();

    // Log 5 different entries
    logger
        .log_action(
            ActionType::Scan,
            "user1".to_string(),
            "target1".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    logger
        .log_failure(
            ActionType::Apply,
            "user2".to_string(),
            "target2".to_string(),
            "Error".to_string(),
        )
        .await
        .unwrap();

    logger
        .log_action(
            ActionType::Rollback,
            "user3".to_string(),
            "target3".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    logger
        .log_action(
            ActionType::CheckpointCreate,
            "user4".to_string(),
            "cp_001".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    logger
        .log_action(
            ActionType::ConfigChange,
            "user5".to_string(),
            "config.toml".to_string(),
            ActionResult::Success,
        )
        .await
        .unwrap();

    // Query with empty filter (should return all)
    let all_entries = AuditLogger::query(log_path, QueryFilter::new())
        .await
        .unwrap();

    // Should have all 5 entries
    assert_eq!(all_entries.len(), 5);
}

fn details() -> HashMap<String, String> {
    let mut d = HashMap::new();
    d.insert("operation".to_string(), "exclude".to_string());
    d.insert("reason".to_string(), "No physical premises".to_string());
    d.insert("review_by".to_string(), "2027-08-18".to_string());
    d
}

#[tokio::test]
async fn a_details_bearing_entry_round_trips_and_verifies() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("audit.log");
    let path_str = path.to_str().expect("utf-8 path");

    let logger = AuditLogger::new(path_str).await.expect("logger");
    logger
        .log_action_with_details(
            ActionType::ScopeExclusion,
            "eric".to_string(),
            "iso27001:A.7.1".to_string(),
            ActionResult::Success,
            details(),
        )
        .await
        .expect("logged");

    let entries = AuditLogger::query(path_str, QueryFilter::new())
        .await
        .expect("query");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].entry_action_type, ActionType::ScopeExclusion);
    assert_eq!(entries[0].entry_target, "iso27001:A.7.1");
    assert_eq!(
        entries[0].entry_details.get("reason").map(String::as_str),
        Some("No physical premises")
    );

    assert!(
        AuditLogger::verify_integrity(path_str)
            .await
            .expect("verify"),
        "a details-bearing success entry must still verify"
    );
}

/// The regression this task exists for. Details are inside the hash, so
/// rewriting a reason after the fact must break verification.
#[tokio::test]
async fn tampering_with_details_is_detected() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("audit.log");
    let path_str = path.to_str().expect("utf-8 path");

    let logger = AuditLogger::new(path_str).await.expect("logger");
    logger
        .log_action_with_details(
            ActionType::ScopeExclusion,
            "eric".to_string(),
            "iso27001:A.7.1".to_string(),
            ActionResult::Success,
            details(),
        )
        .await
        .expect("logged");
    drop(logger);

    let original = std::fs::read_to_string(&path).expect("read");
    let tampered = original.replace("No physical premises", "Approved by management");
    assert_ne!(original, tampered, "the replacement actually fired");
    std::fs::write(&path, tampered).expect("write");

    assert!(
        !AuditLogger::verify_integrity(path_str)
            .await
            .expect("verify"),
        "an altered reason must fail verification"
    );
}

/// Backwards compatibility. An entry written before details existed carries an
/// empty map and was hashed as a five-tuple; it must still verify.
#[tokio::test]
async fn a_detail_free_success_entry_still_verifies() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("audit.log");
    let path_str = path.to_str().expect("utf-8 path");

    let logger = AuditLogger::new(path_str).await.expect("logger");
    logger
        .log_action(
            ActionType::Scan,
            "eric".to_string(),
            "localhost".to_string(),
            ActionResult::Success,
        )
        .await
        .expect("logged");

    assert!(
        AuditLogger::verify_integrity(path_str)
            .await
            .expect("verify"),
        "the pre-existing five-tuple hash must not be invalidated"
    );
}

/// A `Failure` through the details-bearing writer is refused, because the
/// failure branch of `verify_integrity` hashes the legacy six-tuple ending in
/// the `error` string and never reaches `hashable`. No details map makes the
/// two agree, and the log is append-only, so one such entry would fail
/// verification for the whole file permanently.
#[tokio::test]
async fn a_failure_result_is_refused_by_the_details_writer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("audit.log");
    let path_str = path.to_str().expect("utf-8 path");

    let logger = AuditLogger::new(path_str).await.expect("logger");
    let refused = logger
        .log_action_with_details(
            ActionType::ScopeExclusion,
            "eric".to_string(),
            "iso27001:A.7.1".to_string(),
            ActionResult::Failure,
            details(),
        )
        .await;

    let error = refused.expect_err("a Failure must be rejected, not written");
    assert!(
        error.to_string().contains("log_failure"),
        "the refusal must name the correct method, got: {error}"
    );

    // Nothing was written, so the chain is untouched and still verifies.
    assert_eq!(
        std::fs::read_to_string(&path).expect("read"),
        "",
        "a refused call must not append an entry"
    );
    assert!(
        AuditLogger::verify_integrity(path_str)
            .await
            .expect("verify")
    );
}

/// A success entry written by the v1.5.1 code, captured verbatim from a
/// throwaway run at commit 9725dcb5 (the parent of the details work) and
/// hard-coded here including its `entry_hash` bytes.
///
/// Reconstructing this line with the current code would prove nothing: writer
/// and verifier would agree by construction whatever `hashable` emits. Only a
/// fixture the pre-change binary produced can catch a change to the five-tuple
/// success hash, which every released `audit.log` depends on.
const V1_5_1_SUCCESS_ENTRY: &str = r#"{"entry_timestamp":"2026-08-18T18:20:01.601580572Z","entry_action_type":"Scan","entry_user":"eric","entry_target":"localhost","entry_result":"Success","entry_details":{},"entry_hash":[87,228,192,248,62,138,232,146,196,188,119,150,140,158,47,228,6,70,37,108,204,213,34,104,178,52,179,251,164,139,96,182]}"#;

/// Backwards compatibility against an already-released binary, which the
/// write-then-verify test above cannot check. Removing the `details.is_empty()`
/// guard in `hashable` leaves that one green and turns this one red.
#[tokio::test]
async fn a_v1_5_1_entry_still_verifies() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("audit.log");
    let path_str = path.to_str().expect("utf-8 path");

    std::fs::write(&path, format!("{V1_5_1_SUCCESS_ENTRY}\n")).expect("write fixture");

    assert!(
        AuditLogger::verify_integrity(path_str)
            .await
            .expect("verify"),
        "a log written by v1.5.1 must still verify: the five-tuple success hash \
         is a released format, not an internal detail"
    );
}

/// Both shapes in one chain, since a real log will interleave them.
#[tokio::test]
async fn a_mixed_chain_verifies_end_to_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("audit.log");
    let path_str = path.to_str().expect("utf-8 path");

    let logger = AuditLogger::new(path_str).await.expect("logger");
    logger
        .log_action(
            ActionType::Scan,
            "eric".into(),
            "localhost".into(),
            ActionResult::Success,
        )
        .await
        .expect("logged");
    logger
        .log_action_with_details(
            ActionType::ScopeExclusion,
            "eric".into(),
            "iso27001:A.7.1".into(),
            ActionResult::Success,
            details(),
        )
        .await
        .expect("logged");
    logger
        .log_failure(
            ActionType::Apply,
            "eric".into(),
            "sshd".into(),
            "denied".into(),
        )
        .await
        .expect("logged");

    assert!(
        AuditLogger::verify_integrity(path_str)
            .await
            .expect("verify")
    );
}

/// `log_action` carried the same defect as the details writer and predated it:
/// the hash covers the caller's `result`, while `AuditEntry::new` hard-codes
/// `entry_result: Success`. A `Failure` therefore stored one result and hashed
/// another, and the entry could never verify. It was unreachable, because every
/// failure path uses `log_failure`, so nothing caught it for the life of the
/// module.
#[tokio::test]
async fn a_failure_result_is_refused_by_log_action() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("audit.log");
    let path_str = path.to_str().expect("utf-8 path");

    let logger = AuditLogger::new(path_str).await.expect("logger");
    let refused = logger
        .log_action(
            ActionType::Scan,
            "eric".to_string(),
            "localhost".to_string(),
            ActionResult::Failure,
        )
        .await;

    let error = refused.expect_err("a Failure must be rejected, not written");
    assert!(
        error.to_string().contains("log_failure"),
        "the refusal must name the correct method, got: {error}"
    );

    // Nothing was written, so the chain is untouched and still verifies.
    assert!(
        AuditLogger::verify_integrity(path_str)
            .await
            .expect("verify"),
        "a refused write must leave no entry behind"
    );
}

/// A `Failure` entry hashes the legacy six-tuple ending in the `error` string,
/// so every other key of its details map sits outside the hash. Adding one on
/// disk changes what `query` returns while leaving the chain arithmetic intact:
/// an appended `"approved_by": "security-team"` would read back as authentic on
/// a refusal that granted nothing.
///
/// No writer can produce a second key - `log_failure` writes exactly `error`
/// and `log_action_with_details` refuses a `Failure` outright - so the shape
/// itself is the evidence, and `verify_integrity` refuses it without needing to
/// hash it.
#[tokio::test]
async fn a_failure_entry_with_a_key_outside_the_hash_fails_verification() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("audit.log");
    let path_str = path.to_str().expect("utf-8 path");

    let logger = AuditLogger::new(path_str).await.expect("logger");
    logger
        .log_failure(
            ActionType::ScopeExclusion,
            "eric".to_string(),
            "iso27001:A.7.1".to_string(),
            "reason must not be empty".to_string(),
        )
        .await
        .expect("logged");
    drop(logger);

    // The untouched refusal verifies, so the assertion below cannot pass for
    // some unrelated reason.
    assert!(
        AuditLogger::verify_integrity(path_str)
            .await
            .expect("verify"),
        "a log_failure entry must verify before it is tampered with"
    );

    let original = std::fs::read_to_string(&path).expect("read");
    let tampered = original.replace(
        r#""entry_details":{"error":"#,
        r#""entry_details":{"approved_by":"security-team","error":"#,
    );
    assert_ne!(original, tampered, "the injection actually fired");
    std::fs::write(&path, tampered).expect("write");

    let entries = AuditLogger::query(path_str, QueryFilter::new())
        .await
        .expect("query");
    assert_eq!(
        entries[0]
            .entry_details
            .get("approved_by")
            .map(String::as_str),
        Some("security-team"),
        "the fixture must really carry the injected key, or the guard is \
         being tested against nothing"
    );

    assert!(
        !AuditLogger::verify_integrity(path_str)
            .await
            .expect("verify"),
        "a Failure entry carrying a key outside the hash must not verify"
    );
}

/// The other half of the guard above: it must reject a shape no writer emits
/// without rejecting the shape every writer does emit. `log_failure` is the
/// only path to a `Failure` entry, its map holds exactly `error`, and a
/// released log is full of them.
#[tokio::test]
async fn an_untouched_failure_entry_still_verifies() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("audit.log");
    let path_str = path.to_str().expect("utf-8 path");

    let logger = AuditLogger::new(path_str).await.expect("logger");
    for target in ["sshd", "iso27001:A.7.1"] {
        logger
            .log_failure(
                ActionType::Apply,
                "eric".to_string(),
                target.to_string(),
                "permission denied".to_string(),
            )
            .await
            .expect("logged");
    }

    let entries = AuditLogger::query(path_str, QueryFilter::new())
        .await
        .expect("query");
    assert_eq!(entries.len(), 2);
    assert!(
        entries
            .iter()
            .all(|e| e.entry_details.keys().collect::<Vec<_>>() == vec!["error"]),
        "the writer emits exactly one detail key, which is what the guard allows"
    );

    assert!(
        AuditLogger::verify_integrity(path_str)
            .await
            .expect("verify"),
        "the guard must not reject a log this program wrote"
    );
}

/// What a caller that only knows "it worked" or "it failed, and why" should
/// reach for. Five call sites built an `ActionResult` from a boolean and handed
/// it to `log_action`, which refuses `Failure`, and each discarded the refusal,
/// so a failed apply, rollback or checkpoint delete left no entry at all. A
/// failure handed to `log_outcome` has to carry its reason, and lands as a
/// failure entry that verifies.
#[tokio::test]
async fn a_failed_outcome_is_written_as_a_failure_entry_with_its_reason() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("audit.log");
    let path_str = path.to_str().expect("utf-8 path");

    let logger = AuditLogger::new(path_str).await.expect("logger");
    logger
        .log_outcome(
            ActionType::Apply,
            "eric".to_string(),
            "sshd".to_string(),
            Err("sshd -t rejected the file".to_string()),
        )
        .await
        .expect("a failed outcome must be written, not refused");

    let entries = AuditLogger::query(path_str, QueryFilter::new())
        .await
        .expect("query");
    assert_eq!(entries.len(), 1, "exactly one entry for one outcome");
    assert_eq!(entries[0].entry_result, ActionResult::Failure);
    assert_eq!(
        entries[0].entry_details.get("error").map(String::as_str),
        Some("sshd -t rejected the file"),
        "the reason must be in the entry, where the hash covers it"
    );
    assert!(
        AuditLogger::verify_integrity(path_str)
            .await
            .expect("verify"),
        "a failure entry written this way must verify"
    );
}

#[tokio::test]
async fn a_successful_outcome_is_written_as_a_success_entry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("audit.log");
    let path_str = path.to_str().expect("utf-8 path");

    let logger = AuditLogger::new(path_str).await.expect("logger");
    logger
        .log_outcome(
            ActionType::Rollback,
            "eric".to_string(),
            "checkpoint-1".to_string(),
            Ok(()),
        )
        .await
        .expect("logged");

    let entries = AuditLogger::query(path_str, QueryFilter::new())
        .await
        .expect("query");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].entry_result, ActionResult::Success);
    assert!(entries[0].entry_details.is_empty());
    assert!(
        AuditLogger::verify_integrity(path_str)
            .await
            .expect("verify")
    );
}

// ---- verify_chain says where a log breaks, and why (#213) ----

/// Three entries with a failure in the middle, which hashes differently from
/// the successes around it. Returns the directory guard and the log's path.
async fn three_entry_log() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("audit.log");
    let logger = AuditLogger::new(path.to_str().expect("utf-8 path"))
        .await
        .expect("logger");
    for (target, outcome) in [
        ("first", Ok(())),
        ("second", Err("refused".to_string())),
        ("third", Ok(())),
    ] {
        logger
            .log_outcome(
                ActionType::Apply,
                "eric".to_string(),
                target.to_string(),
                outcome,
            )
            .await
            .expect("logged");
    }
    (dir, path)
}

/// Rewrites the log through `edit`, which gets the lines and returns the new
/// ones, then walks the chain.
async fn chain_after(
    path: &std::path::Path,
    edit: impl FnOnce(Vec<String>) -> Vec<String>,
) -> hardener_state::ChainReport {
    let lines = std::fs::read_to_string(path)
        .expect("read")
        .lines()
        .map(str::to_string)
        .collect();
    let mut text = edit(lines).join("\n");
    text.push('\n');
    std::fs::write(path, text).expect("write");
    AuditLogger::verify_chain(path.to_str().expect("utf-8 path"))
        .await
        .expect("the log is readable")
}

fn broken_at(line: usize, reason: ChainBreakReason) -> Option<ChainBreak> {
    Some(ChainBreak { line, reason })
}

/// The control every case below is read against: the untouched log reports
/// all three entries and no break.
#[tokio::test]
async fn an_untouched_log_reports_every_entry_and_no_break() {
    let (_dir, path) = three_entry_log().await;
    let report = chain_after(&path, |lines| lines).await;
    assert_eq!(report.entries, 3);
    assert_eq!(report.first_break, None);
    assert!(report.is_intact());
}

/// An edited entry is named by its own line, and the count says how many
/// entries ahead of it still stand.
#[tokio::test]
async fn an_edited_entry_is_reported_at_its_own_line() {
    let (_dir, path) = three_entry_log().await;
    let report = chain_after(&path, |mut lines| {
        let edited = lines[1].replace("second", "2nd");
        assert_ne!(edited, lines[1], "the replacement actually fired");
        lines[1] = edited;
        lines
    })
    .await;
    assert_eq!(report.entries, 1);
    assert_eq!(
        report.first_break,
        broken_at(2, ChainBreakReason::HashMismatch)
    );
}

/// Swaps the fraction of a line's timestamp for `fraction`, leaving the whole
/// second alone.
fn with_fraction(line: &str, fraction: &str) -> String {
    let key = r#""entry_timestamp":""#;
    let start = line.find(key).expect("a timestamp") + key.len();
    let end = start + line[start..].find('"').expect("a closing quote");
    let whole = line[start..end]
        .split(['.', 'Z'])
        .next()
        .expect("the seconds");
    format!("{}{whole}.{fraction}Z{}", &line[..start], &line[end..])
}

/// The fraction of a second is part of what an entry records, so editing it
/// alone breaks the chain at that line. Line 1 is a success and line 2 a
/// failure, which hash through different tuples.
#[tokio::test]
async fn a_subsecond_edit_to_a_timestamp_is_reported_at_its_own_line() {
    for index in [0, 1] {
        let (_dir, path) = three_entry_log().await;
        let report = chain_after(&path, |mut lines| {
            let edited = with_fraction(&lines[index], "000000001");
            assert_ne!(edited, lines[index], "the replacement actually fired");
            lines[index] = edited;
            lines
        })
        .await;
        assert_eq!(
            report.first_break,
            broken_at(index + 1, ChainBreakReason::HashMismatch)
        );
    }
}

/// The limit, pinned: an entry written up to 1.10.0 hashed the whole second
/// only, so its fraction can still be edited and the line still verifies.
/// Nothing can close this for a log that already exists.
#[tokio::test]
async fn a_subsecond_edit_to_an_entry_hashed_by_the_second_is_not_detected() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("audit.log");
    let edited = with_fraction(V1_5_1_SUCCESS_ENTRY, "000000001");
    assert_ne!(
        edited, V1_5_1_SUCCESS_ENTRY,
        "the replacement actually fired"
    );
    std::fs::write(&path, format!("{edited}\n")).expect("write fixture");

    let report = AuditLogger::verify_chain(path.to_str().expect("utf-8 path"))
        .await
        .expect("the log is readable");
    assert_eq!(report.entries, 1);
    assert!(report.is_intact(), "the fraction is outside a 1.5.1 hash");
}

/// A limit, pinned: a top-level key the entry does not define is dropped when
/// the line is parsed, so adding one changes nothing the hash covers and the
/// line still verifies. The tool never reads such a key back, but a person
/// reading the file does.
#[tokio::test]
async fn a_key_added_beside_an_entry_s_fields_is_not_detected() {
    let (_dir, path) = three_entry_log().await;
    let report = chain_after(&path, |mut lines| {
        let edited = lines[1].replacen('{', r#"{"entry_note":"added later","#, 1);
        assert_ne!(edited, lines[1], "the replacement actually fired");
        lines[1] = edited;
        lines
    })
    .await;
    assert_eq!(report.entries, 3);
    assert!(report.is_intact(), "an unknown key is outside the hash");
}

/// A success entry and the failure entry after it, written by the first code
/// that hashes the whole timestamp and captured verbatim on 2026-12-07 from
/// the commit that made the change, a25630e4.
///
/// It is here for the reason the 1.5.1 line above is: a log the current code
/// writes and then verifies agrees with itself whatever the hash covers. Only
/// a line already on disk can catch a later change to how the instant is
/// hashed.
const WHOLE_INSTANT_LOG: &str = r#"{"entry_timestamp":"2026-12-07T15:43:23.699815624Z","entry_action_type":"Scan","entry_user":"eric","entry_target":"localhost","entry_result":"Success","entry_details":{},"entry_hash":[124,10,57,216,48,82,197,138,1,34,253,84,21,131,203,56,99,51,202,230,132,37,193,112,49,38,37,182,231,43,84,177]}
{"entry_timestamp":"2026-12-07T15:43:23.699892326Z","entry_action_type":"Apply","entry_user":"eric","entry_target":"localhost","entry_result":"Failure","entry_details":{"error":"permission denied"},"entry_hash":[183,176,217,229,106,215,182,213,44,144,245,45,206,68,192,99,32,69,125,68,83,76,6,221,25,91,59,206,106,226,19,162]}
"#;

/// The captured log verifies, and editing the fraction of its first timestamp
/// breaks line 1. The second half is what shows these lines were hashed over
/// the instant: a line hashed by the second would pass the first half too.
#[tokio::test]
async fn a_log_hashed_over_the_whole_instant_still_verifies() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("audit.log");
    let path_str = path.to_str().expect("utf-8 path");

    std::fs::write(&path, WHOLE_INSTANT_LOG).expect("write fixture");
    let report = AuditLogger::verify_chain(path_str)
        .await
        .expect("the log is readable");
    assert_eq!(report.entries, 2);
    assert!(
        report.is_intact(),
        "a released hash form must keep verifying"
    );

    let edited = with_fraction(WHOLE_INSTANT_LOG, "000000001");
    assert_ne!(edited, WHOLE_INSTANT_LOG, "the replacement actually fired");
    std::fs::write(&path, edited).expect("write fixture");
    let report = AuditLogger::verify_chain(path_str)
        .await
        .expect("the log is readable");
    assert_eq!(
        report.first_break,
        broken_at(1, ChainBreakReason::HashMismatch)
    );
}

/// Removing the first entry leaves a survivor that no longer follows from the
/// genesis, so the break is at line 1.
#[tokio::test]
async fn an_entry_removed_from_the_front_breaks_the_first_line() {
    let (_dir, path) = three_entry_log().await;
    let report = chain_after(&path, |lines| lines[1..].to_vec()).await;
    assert_eq!(report.entries, 0);
    assert_eq!(
        report.first_break,
        broken_at(1, ChainBreakReason::HashMismatch)
    );
}

/// A line that is not an entry is a break at that line and not an error, so
/// the operator gets a line number for it too.
#[tokio::test]
async fn a_line_that_is_not_an_entry_is_a_break_and_not_an_error() {
    let (_dir, path) = three_entry_log().await;
    let report = chain_after(&path, |mut lines| {
        lines.insert(2, "not json".to_string());
        lines
    })
    .await;
    assert_eq!(report.entries, 2);
    let found = report.first_break.expect("a break");
    assert_eq!(found.line, 3);
    assert!(
        matches!(found.reason, ChainBreakReason::Unreadable(_)),
        "got: {:?}",
        found.reason
    );
    assert!(
        !AuditLogger::verify_integrity(path.to_str().expect("utf-8 path"))
            .await
            .expect("verify"),
        "verify_integrity answers false for the same log"
    );
}

/// A detail added to a failure entry sits outside its hash, so the hash still
/// checks out. The shape is what gives it away, and the reason says so.
#[tokio::test]
async fn a_detail_added_to_a_failure_is_named_as_unhashed() {
    let (_dir, path) = three_entry_log().await;
    let report = chain_after(&path, |mut lines| {
        let edited = lines[1].replace(
            r#""error":"refused""#,
            r#""approved_by":"security-team","error":"refused""#,
        );
        assert_ne!(edited, lines[1], "the replacement actually fired");
        lines[1] = edited;
        lines
    })
    .await;
    assert_eq!(report.entries, 1);
    assert_eq!(
        report.first_break,
        broken_at(2, ChainBreakReason::UnhashedDetail)
    );
}

/// The limit, pinned so nobody reads an intact report as a complete log: with
/// the last entry removed the chain still verifies, and only the count moved.
#[tokio::test]
async fn an_entry_removed_from_the_end_is_not_detected() {
    let (_dir, path) = three_entry_log().await;
    let report = chain_after(&path, |lines| lines[..2].to_vec()).await;
    assert_eq!(report.entries, 2);
    assert!(
        report.is_intact(),
        "a prefix of a valid chain is a valid chain"
    );
}
