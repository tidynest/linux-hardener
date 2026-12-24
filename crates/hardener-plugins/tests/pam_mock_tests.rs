//! PAM plugin tests using MockExecutor.
//!
//! These tests verify plugin behavior without touching real PAM configuration.

use hardener_common::types::{ComplianceFramework, PluginId, Severity};
use hardener_core::{
    Change, CommandOutput, Context, ExceptionOutcome, MockExecutor, PasswordPolicy, PluginConfig,
    PolicyException, SystemExecutor,
    plugin::{ApplyResult, HardeningPlugin},
};
use hardener_plugins::PamHardeningPlugin;
use hardener_types::{DeclineReason, StateSource};
use std::path::Path;
use std::sync::Arc;

/// The secure fixture's login.defs, in the space-separated format.
///
/// One constant rather than a literal in the fixture, so that a key another
/// change adds to it (#191's hashing keys, for one) reaches every host built
/// from it, including the NIST policy's hosts below, which differ from it only
/// in the maximum age (#190, control round 2).
///
/// The hashing keys are the SHA-512 target the plugin holds a host to when
/// its host probe cannot run, which no fixture here registers (#191).
const SECURE_LOGIN_DEFS: &str = "# Login defaults
PASS_MAX_DAYS 90
PASS_MIN_DAYS 1
PASS_WARN_AGE 7
ENCRYPT_METHOD SHA512
SHA_CRYPT_MIN_ROUNDS 100000
SHA_CRYPT_MAX_ROUNDS 100000
";

/// [`SECURE_LOGIN_DEFS`] with its maximum-age line replaced by `line`, which
/// is empty to leave the age unset.
fn login_defs_with_max_days(line: &str) -> String {
    let secure = "PASS_MAX_DAYS 90\n";
    assert!(
        SECURE_LOGIN_DEFS.contains(secure),
        "the secure login.defs no longer sets the 90-day maximum this replaces"
    );
    SECURE_LOGIN_DEFS.replace(secure, line)
}

/// The secure fixture minus faillock.conf, so callers can model an absent or
/// unreadable faillock file without duplicating the other compliant directives.
fn secure_pam_executor_base() -> MockExecutor {
    with_pam_stack(MockExecutor::new())
        // pwquality.conf uses "key = value" format, which is also the form
        // apply writes: a compliant host in that form has nothing to rewrite.
        .with_file(
            "/etc/security/pwquality.conf",
            r#"# Password Quality Configuration
minlen = 14
dcredit = -1
ucredit = -1
lcredit = -1
ocredit = -1
maxrepeat = 3
"#,
        )
        .with_file("/etc/login.defs", SECURE_LOGIN_DEFS)
        // pwhistory.conf: remember=10 exceeds the minimum of 5, compliant
        .with_file("/etc/security/pwhistory.conf", "remember = 10\n")
}

/// Creates a mock executor with secure PAM configuration.
fn secure_pam_executor() -> MockExecutor {
    // faillock.conf: deny=3 is stricter than the threshold of 5, compliant
    secure_pam_executor_base().with_file("/etc/security/faillock.conf", "deny = 3\n")
}

/// Asserts that a file apply refused to rewrite is named by exactly one change,
/// the refusal, and that nothing recorded for it counts as a hardening success.
/// A directive that could not be written must record nothing of its own, or
/// "N change(s) applied" tallies writes that never happened.
fn assert_refusal_is_the_only_change(changes: &[Change], label: &str) {
    let named: Vec<&str> = changes
        .iter()
        .filter(|c| c.change_description.contains(label))
        .map(|c| c.change_description.as_str())
        .collect();
    assert_eq!(
        named.len(),
        1,
        "{label} must contribute exactly one change, the refusal, got: {named:?}"
    );
    assert!(
        !changes
            .iter()
            .any(|c| c.change_success && !c.is_skipped() && c.change_description.contains(label)),
        "no change for {label} may count as a hardening success, got: {named:?}"
    );
}

/// Registers the `cp` that `create_config_backup` issues for `path`, across a
/// three-second window so a clock tick between registration and call cannot
/// break the test.
fn with_backup_cp(mut executor: MockExecutor, path: &str) -> MockExecutor {
    use std::time::{SystemTime, UNIX_EPOCH};

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before the unix epoch")
        .as_secs();
    for t in now..now + 3 {
        let backup = format!("{path}.backup-{t}");
        executor = executor.with_command(
            "cp",
            &["-p", "--no-dereference", path, &backup],
            hardener_core::CommandOutput {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
            },
        );
    }
    executor
}

/// A PAM stack that loads every module this plugin's configuration files
/// depend on.
///
/// Every fixture below carries it, because a host with no PAM stack at all is
/// not a host any of these tests mean to describe: `/etc/security/*.conf` is
/// read by a module or by nothing, and a mock with no `/etc/pam.d` was the
/// second of those while every assertion here assumed the first. Added when
/// the plugin learned to tell them apart.
///
/// It goes in `password-auth` rather than `system-auth` deliberately. Several
/// tests register their own `system-auth` to place an inline argument, and
/// `with_file` replaces rather than merges, so putting the modules there would
/// have made those tests describe a host with no pwquality module by accident.
fn with_pam_stack(executor: MockExecutor) -> MockExecutor {
    executor
        // Nearly every host ships the directories these config files live in.
        // Apply creates a missing one before writing into it, so a fixture that
        // left them unregistered would describe a host without the pam package
        // and reach a mkdir instead of the write every assertion here means.
        // The hosts that genuinely lack /etc/security have their own tests at
        // the end of this file.
        .with_directory("/etc")
        .with_directory("/etc/security")
        .with_file(
            "/etc/pam.d/password-auth",
            "auth     required pam_faillock.so preauth silent\n\
         password required pam_pwquality.so retry=3\n\
         password required pam_pwhistory.so\n\
         password required pam_unix.so sha512 shadow use_authtok\n",
        )
}

/// Creates a mock executor with insecure PAM configuration.
fn insecure_pam_executor() -> MockExecutor {
    with_pam_stack(
        MockExecutor::new()
            .with_file(
                "/etc/security/pwquality.conf",
                r#"# Default password quality
minlen 8
# No complexity requirements set
"#,
            )
            .with_file(
                "/etc/login.defs",
                r#"# Default login settings
PASS_MAX_DAYS 99999
PASS_MIN_DAYS 0
PASS_WARN_AGE 7
"#,
            ),
    )
}

/// Creates a mock executor with missing PAM config files.
fn missing_pam_config_executor() -> MockExecutor {
    // No files - both configs will fail to read. The directories they belong
    // in are still there, which is what a host missing only the files looks
    // like.
    MockExecutor::new()
        .with_directory("/etc")
        .with_directory("/etc/security")
}

/// Creates a mock executor with partial configuration.
fn partial_pam_executor() -> MockExecutor {
    with_pam_stack(MockExecutor::new())
        // pwquality.conf exists but missing some settings
        .with_file(
            "/etc/security/pwquality.conf",
            r#"minlen 14
dcredit -1
# Missing ucredit, lcredit, ocredit, maxrepeat
"#,
        )
        // login.defs has some secure settings
        .with_file(
            "/etc/login.defs",
            r#"PASS_MAX_DAYS 90
PASS_MIN_DAYS 0
PASS_WARN_AGE 7
"#,
        )
}

#[tokio::test]
async fn test_pam_scan_secure_config_no_findings() {
    let executor = secure_pam_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(result.scan_success, "secure PAM scan should succeed");
    assert_eq!(result.scan_plugin_id, PluginId::from("pam-hardening"));
    assert!(
        result.scan_findings.is_empty(),
        "Secure PAM config should have no findings, but got: {:?}",
        result
            .scan_findings
            .iter()
            .map(|f| &f.finding_title)
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn test_pam_scan_insecure_config_finds_issues() {
    let executor = insecure_pam_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(result.scan_success, "insecure PAM scan should succeed");
    assert!(
        !result.scan_findings.is_empty(),
        "insecure PAM config should have findings"
    );

    let finding_ids: Vec<_> = result
        .scan_findings
        .iter()
        .map(|f| f.finding_id.as_str())
        .collect();

    // Should find minlen is too short
    assert!(
        finding_ids.contains(&"pam-minlen"),
        "Should flag weak minlen"
    );

    // Should find missing complexity requirements
    assert!(
        finding_ids.contains(&"pam-dcredit") || finding_ids.contains(&"pam-ucredit"),
        "Should flag missing complexity"
    );

    // Should find PASS_MAX_DAYS is too long
    assert!(
        finding_ids.contains(&"pam-PASS_MAX_DAYS"),
        "should flag PASS_MAX_DAYS, got: {finding_ids:?}"
    );

    // Should find PASS_MIN_DAYS is 0
    assert!(
        finding_ids.contains(&"pam-PASS_MIN_DAYS"),
        "should flag PASS_MIN_DAYS, got: {finding_ids:?}"
    );
}

#[tokio::test]
async fn test_pam_scan_missing_configs_flags_all() {
    let executor = missing_pam_config_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(
        result.scan_success,
        "scan with missing configs should succeed"
    );
    // All directives should be flagged as "not set"
    assert!(
        !result.scan_findings.is_empty(),
        "missing configs should produce findings"
    );

    // All findings should have "not set" as current value, except the
    // stored-hash count, which is not a setting, and the hashing cost, which
    // reports the rounds in force: sha512crypt's own 5000 when nothing sets
    // them (#191).
    for finding in &result.scan_findings {
        let expected = match finding.finding_id.as_str() {
            "pam-SHA_CRYPT_MIN_ROUNDS" => "5000",
            _ => "not set",
        };
        assert_eq!(
            finding.finding_current_value, expected,
            "Missing config should show '{expected}' for {}",
            finding.finding_id
        );
    }
}

#[tokio::test]
async fn test_pam_scan_partial_config() {
    let executor = partial_pam_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(result.scan_success, "partial PAM scan should succeed");

    let finding_ids: Vec<_> = result
        .scan_findings
        .iter()
        .map(|f| f.finding_id.as_str())
        .collect();

    // minlen and dcredit are set correctly - should NOT be flagged
    assert!(
        !finding_ids.contains(&"pam-minlen"),
        "correctly set minlen should not be flagged"
    );
    assert!(
        !finding_ids.contains(&"pam-dcredit"),
        "correctly set dcredit should not be flagged"
    );

    // ucredit, lcredit, ocredit, maxrepeat are missing - should be flagged
    assert!(
        finding_ids.contains(&"pam-ucredit"),
        "missing ucredit should be flagged"
    );
    assert!(
        finding_ids.contains(&"pam-lcredit"),
        "missing lcredit should be flagged"
    );
    assert!(
        finding_ids.contains(&"pam-ocredit"),
        "missing ocredit should be flagged"
    );
    assert!(
        finding_ids.contains(&"pam-maxrepeat"),
        "missing maxrepeat should be flagged"
    );

    // PASS_MIN_DAYS is wrong (0 vs 1) - should be flagged
    assert!(
        finding_ids.contains(&"pam-PASS_MIN_DAYS"),
        "wrong PASS_MIN_DAYS should be flagged"
    );
}

#[tokio::test]
async fn test_pam_scan_finding_structure() {
    let executor = with_pam_stack(MockExecutor::new())
        .with_file("/etc/security/pwquality.conf", "minlen 8\n")
        .with_file("/etc/login.defs", "");

    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    // Find minlen finding
    let minlen_finding = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-minlen")
        .expect("Should have minlen finding");

    assert_eq!(minlen_finding.finding_current_value, "8");
    assert_eq!(minlen_finding.finding_recommended_value, "14");
    assert_eq!(minlen_finding.finding_severity, Severity::High);
    assert!(
        minlen_finding.finding_title.contains("minlen"),
        "finding title should mention minlen, got: {}",
        minlen_finding.finding_title
    );
    assert!(
        !minlen_finding.finding_compliance.is_empty(),
        "minlen finding should have compliance mappings"
    );
}

#[tokio::test]
async fn test_pam_scan_compliance_mappings() {
    let executor = insecure_pam_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    // minlen should have CIS 5.3.1 mapping
    let minlen_finding = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-minlen")
        .expect("Should have minlen finding");

    assert!(
        !minlen_finding.finding_compliance.is_empty(),
        "minlen finding should have compliance mappings"
    );
    assert!(
        minlen_finding.finding_compliance[0]
            .compliance_control_id
            .starts_with("5.3"),
        "minlen compliance control should start with 5.3, got: {}",
        minlen_finding.finding_compliance[0].compliance_control_id
    );
}

#[tokio::test]
async fn test_pam_scan_severity_levels() {
    let executor = insecure_pam_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    // minlen should be High severity
    if let Some(minlen) = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-minlen")
    {
        assert_eq!(minlen.finding_severity, Severity::High);
    }

    // maxrepeat should be Low severity (if missing)
    if let Some(maxrepeat) = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-maxrepeat")
    {
        assert_eq!(maxrepeat.finding_severity, Severity::Low);
    }

    // dcredit/ucredit/lcredit/ocredit should be Medium severity
    if let Some(dcredit) = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-dcredit")
    {
        assert_eq!(dcredit.finding_severity, Severity::Medium);
    }
}

#[tokio::test]
async fn test_pam_validate() {
    // PAM validate checks config file access and estimates changes
    let executor = MockExecutor::new()
        .with_file("/etc/security/pwquality.conf", "minlen 8\n")
        .with_file("/etc/login.defs", "PASS_MAX_DAYS 99999\n");

    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();
    let config = hardener_core::PluginConfig::default();

    let result = plugin.validate(&ctx, &config).await.unwrap();

    // Should have estimated changes
    assert!(
        !result.validation_report_estimated_changes.is_empty(),
        "validation should produce estimated changes"
    );
}

#[tokio::test]
async fn test_pam_scan_logs_file_reads() {
    let executor = MockExecutor::new()
        .with_file("/etc/security/pwquality.conf", "minlen 14")
        .with_file("/etc/login.defs", "PASS_MAX_DAYS 90");

    let ctx = Context::with_executor(Arc::new(executor.clone()));
    let plugin = PamHardeningPlugin::new();

    let _ = plugin.scan(&ctx, &PluginConfig::default()).await;

    let log = executor.log();

    // Should have read both config files
    assert!(
        log.files_read
            .iter()
            .any(|p| p.to_str().unwrap().contains("pwquality")),
        "Should read pwquality.conf"
    );
    assert!(
        log.files_read
            .iter()
            .any(|p| p.to_str().unwrap().contains("login.defs")),
        "Should read login.defs"
    );
}

#[tokio::test]
async fn test_pam_scan_duration_recorded() {
    let executor = secure_pam_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(
        result.scan_duration_us > 0,
        "scan duration should be recorded"
    );
}

#[tokio::test]
async fn test_pam_metadata() {
    let plugin = PamHardeningPlugin::new();
    let metadata = plugin.metadata();

    assert_eq!(metadata.plugin_id, PluginId::from("pam-hardening"));
    assert_eq!(metadata.plugin_name, "PAM Authentication Hardening");
}

#[tokio::test]
async fn test_pam_scan_with_remote_executor() {
    let executor = MockExecutor::new()
        .remote()
        .with_description("ssh://admin@server.example.com")
        .with_file("/etc/security/pwquality.conf", "minlen 8\n")
        .with_file("/etc/login.defs", "PASS_MAX_DAYS 99999\n");

    assert!(
        executor.is_remote(),
        "remote executor should report as remote"
    );

    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(result.scan_success, "remote PAM scan should succeed");
    // Should find issues on remote system
    assert!(
        !result.scan_findings.is_empty(),
        "insecure remote PAM config should have findings"
    );
}

#[tokio::test]
async fn test_pam_scan_whitespace_handling() {
    // Test that the parser handles space-separated format (which is what Auto format expects)
    let executor = MockExecutor::new()
        .with_file(
            "/etc/security/pwquality.conf",
            r#"minlen 14
dcredit -1
ucredit -1
lcredit -1
ocredit -1
maxrepeat 3
"#,
        )
        .with_file(
            "/etc/login.defs",
            r#"PASS_MAX_DAYS 90
PASS_MIN_DAYS 1
PASS_WARN_AGE 7
ENCRYPT_METHOD SHA512
SHA_CRYPT_MIN_ROUNDS 100000
SHA_CRYPT_MAX_ROUNDS 100000
"#,
        )
        .with_file("/etc/security/faillock.conf", "deny = 3\n")
        .with_file("/etc/security/pwhistory.conf", "remember = 10\n");

    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(
        result.scan_success,
        "whitespace-variant scan should succeed"
    );
    // All secure values should be recognized
    assert!(
        result.scan_findings.is_empty(),
        "Secure config should parse correctly, but got: {:?}",
        result
            .scan_findings
            .iter()
            .map(|f| &f.finding_id)
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn test_pam_apply_respects_directives() {
    let executor = insecure_pam_executor();
    let mut ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config
        .directives
        .insert("minlen".to_string(), "20".to_string());

    let result = plugin.apply(&mut ctx, &config).await.unwrap();

    // The directive-overridden value should appear in the change description
    let minlen_change = result
        .apply_changes
        .iter()
        .find(|c| c.change_description.contains("minlen"));
    assert!(minlen_change.is_some(), "should have a minlen change");
    assert!(
        minlen_change
            .expect("checked above")
            .change_description
            .contains("20"),
        "expected directive value '20', got: {}",
        minlen_change.expect("checked above").change_description
    );

    // Other directives should still use baseline values
    let dcredit_change = result
        .apply_changes
        .iter()
        .find(|c| c.change_description.contains("dcredit"));
    assert!(dcredit_change.is_some(), "should have a dcredit change");
    assert!(
        dcredit_change
            .expect("checked above")
            .change_description
            .contains("-1"),
        "non-overridden directive should use baseline"
    );
}

/// No-loosen contract for threshold directives (CIS 5.3.2/5.3.3): when
/// faillock/pwhistory already hold a STRICTER value than the compliant boundary,
/// apply must leave them untouched, never rewrite `deny = 3` up to `deny = 5`.
#[tokio::test]
async fn test_pam_apply_never_loosens_stricter_thresholds() {
    // deny = 3 is stricter than the boundary of 5; remember = 10 exceeds the
    // minimum of 5. Both are already compliant and must not be rewritten.
    let executor = Arc::new(
        secure_pam_executor()
            .with_file("/etc/security/faillock.conf", "deny = 3\n")
            .with_file("/etc/security/pwhistory.conf", "remember = 10\n"),
    );
    let mut ctx = Context::with_executor(executor.clone());
    let plugin = PamHardeningPlugin::new();

    let result = plugin
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .unwrap();

    // The virtual filesystem must still hold the stricter values verbatim.
    let files = executor.files();
    assert_eq!(
        files
            .get(std::path::Path::new("/etc/security/faillock.conf"))
            .map(String::as_str),
        Some("deny = 3\n"),
        "apply must not loosen a stricter faillock deny"
    );
    assert_eq!(
        files
            .get(std::path::Path::new("/etc/security/pwhistory.conf"))
            .map(String::as_str),
        Some("remember = 10\n"),
        "apply must not loosen a stricter pwhistory remember"
    );

    // There must be no "Set deny"/"Set remember" write, and the skip should be
    // recorded as an "already meets threshold" success change.
    assert!(
        !result
            .apply_changes
            .iter()
            .any(|c| c.change_description.starts_with("Set deny")
                || c.change_description.starts_with("Set remember")),
        "apply must not emit a write change for already-compliant thresholds"
    );
    for name in ["deny", "remember"] {
        assert!(
            result.apply_changes.iter().any(|c| {
                c.change_success
                    && c.change_description
                        .contains(&format!("{} already meets threshold", name))
            }),
            "expected an 'already meets threshold' change for {name}"
        );
    }
}

/// Complementary to the no-loosen test: a LOOSER (or unset) threshold must be
/// tightened to the compliant boundary on apply.
#[tokio::test]
async fn test_pam_apply_tightens_looser_thresholds() {
    use std::time::{SystemTime, UNIX_EPOCH};

    let mut executor = secure_pam_executor()
        .with_file("/etc/security/faillock.conf", "deny = 10\n")
        .with_file("/etc/security/pwhistory.conf", "remember = 2\n");
    // Both files are rewritten, and the backup path embeds a unix timestamp;
    // register cp for both across a small clock window.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for path in [
        "/etc/security/faillock.conf",
        "/etc/security/pwhistory.conf",
    ] {
        for t in now..now + 3 {
            let backup = format!("{path}.backup-{t}");
            executor = executor.with_command(
                "cp",
                &["-p", "--no-dereference", path, &backup],
                hardener_core::CommandOutput {
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: 0,
                },
            );
        }
    }
    let executor = Arc::new(executor);
    let mut ctx = Context::with_executor(executor.clone());
    let plugin = PamHardeningPlugin::new();

    plugin
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .unwrap();

    let files = executor.files();
    let faillock = files
        .get(std::path::Path::new("/etc/security/faillock.conf"))
        .cloned()
        .unwrap_or_default();
    let pwhistory = files
        .get(std::path::Path::new("/etc/security/pwhistory.conf"))
        .cloned()
        .unwrap_or_default();
    assert!(
        faillock.contains("deny = 5"),
        "looser deny should be tightened to the boundary 5, got: {faillock}"
    );
    assert!(
        pwhistory.contains("remember = 5"),
        "too-small remember should be raised to the boundary 5, got: {pwhistory}"
    );
}

#[tokio::test]
async fn test_pam_apply_skips_exceptions() {
    let executor = insecure_pam_executor();
    let mut ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "minlen".to_string(),
        PolicyException {
            value: "8".to_string(),
            allowed: true,
            reason: "Legacy application requires short passwords".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );

    let result = plugin.apply(&mut ctx, &config).await.unwrap();

    // Should have a "skipped" change for minlen
    let skipped = result.apply_changes.iter().find(|c| {
        c.change_description.contains("skipped") && c.change_description.contains("minlen")
    });
    assert!(skipped.is_some(), "should have a skipped change for minlen");
    assert!(
        skipped
            .expect("checked above")
            .change_description
            .contains("Legacy application"),
    );

    // Should NOT have a "Set minlen" change (it was skipped)
    assert!(
        !result
            .apply_changes
            .iter()
            .any(|c| c.change_description.contains("Set minlen")),
        "should not have a 'Set minlen' change when excepted"
    );
}

/// A stale exception (documented value no longer matches the host) must not
/// suppress hardening: apply must treat it as if there were no exception.
#[tokio::test]
async fn apply_ignores_exception_whose_value_does_not_match() {
    let executor = insecure_pam_executor();
    let mut ctx = Context::with_executor(Arc::new(executor.clone()));
    let plugin = PamHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "minlen".to_string(),
        PolicyException {
            value: "99".to_string(),
            allowed: true,
            reason: "Stale exception".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );

    let result = plugin.apply(&mut ctx, &config).await.unwrap();

    assert!(
        !result
            .apply_changes
            .iter()
            .any(|c| c.change_description.contains("Stale exception")),
        "a non-matching exception must not produce a skipped change"
    );
    assert!(
        result
            .apply_changes
            .iter()
            .any(|c| c.change_description.contains("Set minlen")),
        "the directive must actually be hardened once the stale exception is ignored, got: {:?}",
        result.apply_changes
    );
}

#[tokio::test]
async fn scan_honours_directive_override() {
    // deny = 3 is compliant against the built-in boundary of 5, but a
    // directive override that tightens the boundary to 2 makes the same
    // value violate -> a finding appears even though the host already
    // meets the hardcoded baseline. The override must be clamped through
    // the same path apply uses, never compared against the raw baseline.
    let executor = secure_pam_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config
        .directives
        .insert("deny".to_string(), "2".to_string());

    let result = plugin.scan(&ctx, &config).await.unwrap();

    let finding = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-deny")
        .unwrap_or_else(|| {
            panic!(
                "stricter directive should surface a finding, got: {:?}",
                result
                    .scan_findings
                    .iter()
                    .map(|f| &f.finding_id)
                    .collect::<Vec<_>>()
            )
        });

    // Target-dependent field must reflect the clamped override (2), not the
    // hardcoded baseline (5) - otherwise the finding would self-contradict
    // by recommending a value the host already exceeds.
    assert_eq!(
        finding.finding_recommended_value, "2",
        "recommended value should reflect the directive override, not the baseline"
    );
}

#[tokio::test]
async fn scan_annotates_valid_exception() {
    // minlen = 8 violates the baseline of 14, and carries a valid exception:
    // exceptions annotate findings, they never drop them, so the finding
    // stays present and carries the exception annotation.
    let executor = insecure_pam_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "minlen".to_string(),
        PolicyException {
            value: "8".to_string(),
            allowed: true,
            reason: "Legacy application requires short passwords".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );

    let result = plugin.scan(&ctx, &config).await.unwrap();

    let finding = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-minlen")
        .expect("non-compliant directive should still produce a finding");
    assert!(
        finding.is_policy_excepted(),
        "finding should be annotated with the valid exception"
    );
}

/// minlen = 8 on the host, the operator's exception documents 10. Silently
/// falling back to `NotConfigured` here would look identical to no exception
/// having been written at all, and an operator reading the report would
/// believe their exception was honoured when it was not.
#[tokio::test]
async fn a_pam_exception_documenting_the_wrong_value_is_reported_as_declined() {
    let executor = insecure_pam_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "minlen".to_string(),
        PolicyException {
            value: "10".to_string(),
            allowed: true,
            reason: "documented the wrong value".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );

    let result = plugin.scan(&ctx, &config).await.unwrap();

    let finding = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-minlen")
        .expect("the finding is still reported");

    match &finding.finding_exception {
        ExceptionOutcome::Declined(declined) => match &declined.exception_declined_reason {
            DeclineReason::ValueMismatch {
                documented,
                observed,
            } => {
                assert_eq!(documented, "10");
                assert_eq!(observed, "8");
            }
            other => panic!("expected a value mismatch, got {other:?}"),
        },
        other => panic!("expected Declined, got {other:?}"),
    }
}

#[tokio::test]
async fn test_pam_validate_skips_exceptions() {
    let executor = MockExecutor::new()
        .with_file("/etc/security/pwquality.conf", "minlen 8\n")
        .with_file("/etc/login.defs", "PASS_MAX_DAYS 99999\n");

    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "minlen".to_string(),
        PolicyException {
            value: "8".to_string(),
            allowed: true,
            reason: "Legacy application".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );

    let report = plugin.validate(&ctx, &config).await.unwrap();

    // minlen should NOT appear in estimated changes
    assert!(
        !report
            .validation_report_estimated_changes
            .iter()
            .any(|c| c.contains("minlen")),
        "excepted directive should not appear in estimated changes"
    );

    // Other directives should still appear
    assert!(
        report
            .validation_report_estimated_changes
            .iter()
            .any(|c| c.contains("dcredit")),
        "non-excepted directives should still appear"
    );
}

/// A stale exception (documented value no longer matches the host) must not
/// remove the directive from validate's preview.
#[tokio::test]
async fn validate_ignores_exception_whose_value_does_not_match() {
    let executor = MockExecutor::new()
        .with_file("/etc/security/pwquality.conf", "minlen 8\n")
        .with_file("/etc/login.defs", "PASS_MAX_DAYS 99999\n");

    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "minlen".to_string(),
        PolicyException {
            value: "99".to_string(),
            allowed: true,
            reason: "Stale exception".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );

    let report = plugin.validate(&ctx, &config).await.unwrap();

    assert!(
        report
            .validation_report_estimated_changes
            .iter()
            .any(|c| c.contains("minlen")),
        "a non-matching exception must leave the directive in the preview, got: {:?}",
        report.validation_report_estimated_changes
    );
}

/// State-aware apply: a fully compliant host gets no file rewrites and no
/// backups; every directive is reported as an already-set Skipped no-op, so
/// the applied count is honestly zero.
#[tokio::test]
async fn pam_apply_all_compliant_writes_nothing_and_makes_no_backups() {
    let executor = Arc::new(secure_pam_executor());
    let mut ctx = Context::with_executor(executor.clone());
    let plugin = PamHardeningPlugin::new();

    let result = plugin
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .unwrap();

    assert!(result.apply_success, "compliant apply should succeed");

    let log = executor.log();
    assert!(
        log.files_written.is_empty(),
        "no file should be rewritten on a compliant host, got: {:?}",
        log.files_written
    );
    assert!(
        !log.commands_executed.iter().any(|(prog, _)| prog == "cp"),
        "no backup should be created on a compliant host, got: {:?}",
        log.commands_executed
    );

    // Every pwquality/login.defs directive reports an already-set Skipped line.
    for name in ["minlen", "PASS_MAX_DAYS"] {
        assert!(
            result.apply_changes.iter().any(|c| c.is_skipped()
                && c.change_success
                && c.change_description.contains(name)
                && c.change_description.contains("already set")),
            "expected an already-set Skipped change for {name}, got: {:?}",
            result.apply_changes
        );
    }
    assert_eq!(
        result.applied_change_count(),
        0,
        "a compliant host must count zero applied changes"
    );
}

/// State-aware apply: one drifted pwquality directive causes exactly one file
/// rewrite and exactly one backup; login.defs is left completely untouched.
#[tokio::test]
async fn pam_apply_one_drifted_rewrites_one_file_with_one_backup() {
    use std::time::{SystemTime, UNIX_EPOCH};

    // minlen drifted to 8; everything else compliant, in the form apply writes.
    let mut executor = secure_pam_executor().with_file(
        "/etc/security/pwquality.conf",
        "minlen = 8\ndcredit = -1\nucredit = -1\nlcredit = -1\nocredit = -1\nmaxrepeat = 3\n",
    );
    // The backup path embeds a unix timestamp; register the cp for a small
    // clock window (same idiom as the SSH mock tests).
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for t in now..now + 3 {
        let backup = format!("/etc/security/pwquality.conf.backup-{t}");
        executor = executor.with_command(
            "cp",
            &[
                "-p",
                "--no-dereference",
                "/etc/security/pwquality.conf",
                &backup,
            ],
            hardener_core::CommandOutput {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
            },
        );
    }
    let executor = Arc::new(executor);
    let mut ctx = Context::with_executor(executor.clone());
    let plugin = PamHardeningPlugin::new();

    let result = plugin
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .unwrap();

    let log = executor.log();
    assert_eq!(
        log.files_written.len(),
        1,
        "exactly one file should be rewritten, got: {:?}",
        log.files_written
    );
    assert_eq!(
        log.files_written[0].0.to_str().unwrap(),
        "/etc/security/pwquality.conf"
    );
    assert!(
        log.files_written[0].1.contains("minlen = 14"),
        "rewrite must fix the drifted directive, got: {}",
        log.files_written[0].1
    );
    assert_eq!(
        log.commands_executed
            .iter()
            .filter(|(prog, _)| prog == "cp")
            .count(),
        1,
        "exactly one backup should be created, got: {:?}",
        log.commands_executed
    );

    // The drifted directive is a real change; a compliant one is Skipped.
    assert!(
        result
            .apply_changes
            .iter()
            .any(|c| !c.is_skipped() && c.change_description.contains("Set minlen = 14")),
        "drifted minlen must be a real change, got: {:?}",
        result.apply_changes
    );
    assert!(
        result.apply_changes.iter().any(|c| c.is_skipped()
            && c.change_description.contains("dcredit")
            && c.change_description.contains("already set")),
        "compliant dcredit must be a Skipped no-op, got: {:?}",
        result.apply_changes
    );
}

#[tokio::test]
async fn apply_refuses_to_rewrite_an_unreadable_security_conf() {
    // The file exists with a non-compliant value, so apply wants to rewrite it,
    // but its contents cannot be read. Merging directives into an empty buffer
    // would replace the host's file with ours, so the write must not happen.
    // The refusal is detected, and the function returns, before any backup is
    // attempted, so no `cp` is registered here: a registration that never runs
    // would misleadingly suggest that path is exercised.
    let path = "/etc/security/faillock.conf";
    let executor = secure_pam_executor()
        .with_file(path, "deny = 10\n")
        .with_read_permission_denied(path);
    let executor = Arc::new(executor);
    let mut ctx = Context::with_executor(executor.clone());
    let plugin = PamHardeningPlugin::new();

    let result = plugin
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("apply must run rather than abort");

    let log = executor.log();
    assert!(
        !log.files_written
            .iter()
            .any(|(written, _)| written.to_str() == Some(path)),
        "an unreadable config must never be rewritten, but got: {:?}",
        log.files_written
    );
    assert!(
        !result.apply_success,
        "refusing to harden a file must be reported, not silently swallowed"
    );
    assert!(
        result
            .apply_changes
            .iter()
            .any(|change| { !change.change_success && change.change_description.contains(path) }),
        "the refusal must be reported as a failed change naming {}, got: {:?}",
        path,
        result.apply_changes
    );
}

#[tokio::test]
async fn apply_still_creates_an_absent_security_conf() {
    use std::time::{SystemTime, UNIX_EPOCH};

    // Guard against over-correction: a file that is simply not there has
    // genuinely unset directives and must still be created. Built from the
    // base fixture (no faillock.conf registration) rather than
    // `secure_pam_executor()`, which registers a compliant faillock.conf.
    let path = "/etc/security/faillock.conf";
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before the unix epoch")
        .as_secs();
    let mut executor = secure_pam_executor_base();
    for t in now..now + 3 {
        let backup = format!("{path}.backup-{t}");
        // A missing source cannot be backed up: this is what `cp` actually
        // does when the file is not there, and is why absence must skip the
        // backup rather than attempt and fail it.
        executor = executor.with_command(
            "cp",
            &["-p", "--no-dereference", path, &backup],
            hardener_core::CommandOutput {
                stdout: String::new(),
                stderr: format!("cp: cannot stat '{path}': No such file or directory\n"),
                exit_code: 1,
            },
        );
    }
    let executor = Arc::new(executor);
    let mut ctx = Context::with_executor(executor.clone());
    let plugin = PamHardeningPlugin::new();

    plugin
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("apply must run");

    let log = executor.log();
    assert!(
        log.files_written
            .iter()
            .any(|(written, _)| written.to_str() == Some(path)),
        "an absent config must still be created, got: {:?}",
        log.files_written
    );
}

#[tokio::test]
async fn apply_refuses_to_rewrite_an_unreadable_pwquality() {
    // pwquality.conf exists with a drifted value, so apply wants to rewrite it,
    // but cannot read it. Rewriting would discard every directive the host has.
    // No `cp` is registered, for the reason given in
    // `apply_refuses_to_rewrite_an_unreadable_security_conf`: the refusal is
    // recorded at read time and every directive for the file is skipped, so no
    // backup is ever attempted, and a registration that cannot run would
    // misleadingly suggest that path is exercised.
    let path = "/etc/security/pwquality.conf";
    let executor = secure_pam_executor()
        .with_file(path, "minlen 8\n")
        .with_read_permission_denied(path);
    let executor = Arc::new(executor);
    let mut ctx = Context::with_executor(executor.clone());
    let plugin = PamHardeningPlugin::new();

    let result = plugin
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("apply must run rather than abort");

    let log = executor.log();
    assert!(
        !log.files_written
            .iter()
            .any(|(written, _)| written.to_str() == Some(path)),
        "an unreadable pwquality.conf must never be rewritten, got: {:?}",
        log.files_written
    );
    assert_refusal_is_the_only_change(&result.apply_changes, "pwquality.conf");
    assert!(
        !result.apply_success,
        "refusing to harden a file must be reported"
    );
}

/// Mirrors `apply_refuses_to_rewrite_an_unreadable_pwquality` for login.defs:
/// a genuinely distinct code path (its own read, its own write gate), so it
/// needs its own proof rather than relying on the pwquality coverage above.
#[tokio::test]
async fn apply_refuses_to_rewrite_an_unreadable_login_defs() {
    // No `cp` is registered here either: the refusal returns before any backup
    // is attempted, so a registration would only suggest a path that cannot run.
    let path = "/etc/login.defs";
    let executor = secure_pam_executor()
        .with_file(path, "PASS_MAX_DAYS 99999\n")
        .with_read_permission_denied(path);
    let executor = Arc::new(executor);
    let mut ctx = Context::with_executor(executor.clone());
    let plugin = PamHardeningPlugin::new();

    let result = plugin
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("apply must run rather than abort");

    let log = executor.log();
    assert!(
        !log.files_written
            .iter()
            .any(|(written, _)| written.to_str() == Some(path)),
        "an unreadable login.defs must never be rewritten, got: {:?}",
        log.files_written
    );
    assert_refusal_is_the_only_change(&result.apply_changes, "login.defs");
    assert!(
        !result.apply_success,
        "refusing to harden a file must be reported"
    );
}

/// Guard against over-correction on the other two files this task touches:
/// neither pwquality.conf nor login.defs is registered, so both are Absent
/// (a confirmed non-existence), which must still start from an empty buffer
/// and be created, exactly as before this fix, distinct from the refusal
/// above which requires a confirmed Unreadable classification.
#[tokio::test]
async fn apply_still_creates_absent_pwquality_and_login_defs() {
    let executor = Arc::new(missing_pam_config_executor());
    let mut ctx = Context::with_executor(executor.clone());
    let plugin = PamHardeningPlugin::new();

    plugin
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("apply must run");

    let log = executor.log();
    for path in ["/etc/security/pwquality.conf", "/etc/login.defs"] {
        assert!(
            log.files_written
                .iter()
                .any(|(written, _)| written.to_str() == Some(path)),
            "an absent {} must still be created, got: {:?}",
            path,
            log.files_written
        );
    }
}

/// `login.defs(5)` takes `NAME VALUE`; `=` is not part of its syntax. A host
/// hardened by an earlier release carries the proof in its own file: an
/// appended `PASS_MAX_DAYS = 90` the tools ignore, sitting below the live
/// `99999` it was meant to replace. Apply must rewrite the live line in the
/// syntax the file accepts, and clear the stale line it left behind.
#[tokio::test]
async fn apply_writes_login_defs_in_the_syntax_login_defs_accepts() {
    const REAL_LOGIN_DEFS: &str = "\
#\tPASS_MAX_DAYS\tMaximum number of days a password may be used.
#
PASS_MAX_DAYS\t99999
PASS_MIN_DAYS\t0
PASS_WARN_AGE\t7
PASS_MAX_DAYS = 90
";

    let path = "/etc/login.defs";
    // Everything else in the fixture is already compliant, so login.defs is the
    // only file this apply rewrites.
    let executor = Arc::new(with_backup_cp(
        secure_pam_executor().with_file(path, REAL_LOGIN_DEFS),
        path,
    ));
    let mut ctx = Context::with_executor(executor.clone());

    PamHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("apply must run");

    let log = executor.log();
    let written = &log
        .files_written
        .iter()
        .find(|(p, _)| p.to_str() == Some(path))
        .expect("login.defs must be rewritten")
        .1;

    let live: Vec<&str> = written
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter(|line| line.split_whitespace().next() == Some("PASS_MAX_DAYS"))
        .collect();
    assert_eq!(
        live.len(),
        1,
        "login.defs takes one definition per key, so the stale one must go:\n{written}"
    );
    assert_eq!(
        live[0].split_whitespace().collect::<Vec<_>>(),
        ["PASS_MAX_DAYS", "90"],
        "the live line must read `NAME VALUE`, with no `=`:\n{written}"
    );
    assert!(
        !written.contains("99999"),
        "the insecure value must no longer be in force:\n{written}"
    );
    assert!(
        !written.contains("PASS_MAX_DAYS = 90"),
        "`=` is not login.defs syntax:\n{written}"
    );
    assert!(
        written.contains("#\tPASS_MAX_DAYS\tMaximum number of days"),
        "the explanatory comment is documentation and must survive:\n{written}"
    );
}

/// A file that ends with a blank line is still a file with nothing to repair.
/// The writer joins the lines it was given, which drops a trailing blank, so
/// counting every line would read that as a dropped duplicate and rewrite a
/// compliant host's file for nothing.
#[tokio::test]
async fn apply_leaves_a_compliant_file_ending_in_a_blank_line_alone() {
    let path = "/etc/login.defs";
    let executor = Arc::new(with_backup_cp(
        secure_pam_executor().with_file(
            path,
            "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\nENCRYPT_METHOD SHA512\n\
             SHA_CRYPT_MIN_ROUNDS 100000\nSHA_CRYPT_MAX_ROUNDS 100000\n\n",
        ),
        path,
    ));
    let mut ctx = Context::with_executor(executor.clone());

    PamHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("apply must run");

    assert!(
        executor.log().files_written.is_empty(),
        "a compliant host must not be rewritten, got: {:?}",
        executor.log().files_written
    );
}

/// Clearing the line an earlier release appended cannot depend on the value
/// having drifted. `PASS_WARN_AGE 7` is the stock setting on most hosts and is
/// already the target, so the stale `PASS_WARN_AGE = 7` below it survived every
/// apply: the directive reported as already set and the writer never ran. The
/// file must converge to one definition instead.
#[tokio::test]
async fn apply_clears_a_stale_definition_whose_value_already_matches() {
    const LOGIN_DEFS: &str = "\
PASS_MAX_DAYS\t90
PASS_MIN_DAYS\t1
PASS_WARN_AGE\t7
PASS_WARN_AGE = 7
";

    let path = "/etc/login.defs";
    let executor = Arc::new(with_backup_cp(
        secure_pam_executor().with_file(path, LOGIN_DEFS),
        path,
    ));
    let mut ctx = Context::with_executor(executor.clone());

    PamHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("apply must run");

    let log = executor.log();
    let written = &log
        .files_written
        .iter()
        .find(|(p, _)| p.to_str() == Some(path))
        .expect("login.defs must be rewritten to clear the stale definition")
        .1;

    let live: Vec<&str> = written
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter(|line| line.split_whitespace().next() == Some("PASS_WARN_AGE"))
        .collect();
    assert_eq!(
        live.len(),
        1,
        "login.defs takes one definition per key, so the stale one must go:\n{written}"
    );
    assert_eq!(
        live[0].split_whitespace().collect::<Vec<_>>(),
        ["PASS_WARN_AGE", "7"],
        "the surviving line must read `NAME VALUE`, with no `=`:\n{written}"
    );
    assert!(
        written.contains("PASS_MAX_DAYS 90"),
        "a directive with nothing else to repair keeps its value, in the file's own syntax:\n{written}"
    );
}

/// The shape an earlier release left on a host where the key was absent or
/// commented out: it appended `NAME = VALUE`, so the file's only definition of
/// that key is in a syntax `login.defs(5)` does not define, carrying the value
/// the tool still targets today. Nothing about the file's line count changes
/// when the writer repairs it in place, so a skip that counts lines leaves the
/// host broken and green for ever. Apply must repair the line, and a second
/// apply must then find nothing to do.
#[tokio::test]
async fn apply_repairs_a_lone_definition_left_in_the_appended_syntax() {
    const APPENDED_ONLY: &str = "\
#PASS_MAX_DAYS\t99999
PASS_MIN_DAYS 1
PASS_WARN_AGE 7
PASS_MAX_DAYS = 90
";

    let path = "/etc/login.defs";
    let executor = Arc::new(with_backup_cp(
        secure_pam_executor().with_file(path, APPENDED_ONLY),
        path,
    ));
    let mut ctx = Context::with_executor(executor.clone());

    PamHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("apply must run");

    let log = executor.log();
    let written = log
        .files_written
        .iter()
        .find(|(p, _)| p.to_str() == Some(path))
        .expect("login.defs must be rewritten: its only definition is unreadable to shadow")
        .1
        .clone();

    assert!(
        written.contains("PASS_MAX_DAYS 90"),
        "the definition must be repaired to `NAME VALUE`:\n{written}"
    );
    assert!(
        !written.contains("PASS_MAX_DAYS = 90"),
        "`=` is not login.defs syntax:\n{written}"
    );
    let live: Vec<&str> = written
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter(|line| line.split_whitespace().next() == Some("PASS_MAX_DAYS"))
        .collect();
    assert_eq!(
        live.len(),
        1,
        "repairing the line must not add a second definition:\n{written}"
    );
    assert!(
        written.contains("#PASS_MAX_DAYS\t99999"),
        "the commented stock line is documentation and must survive:\n{written}"
    );

    // Second pass over what the first one wrote: the backup command stays
    // registered, so an empty write log means the repair converged, not that a
    // failed backup blocked the write.
    let second = Arc::new(with_backup_cp(
        secure_pam_executor().with_file(path, &written),
        path,
    ));
    let mut ctx = Context::with_executor(second.clone());

    PamHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("apply must run");

    assert!(
        second.log().files_written.is_empty(),
        "the repair must converge in one pass, got: {:?}",
        second.log().files_written
    );
}

/// The `pwquality.conf` analogue of the repair above. Its written form is
/// `key = value`; a lone definition already at the target value but left
/// bare-space separated must still be rewritten once to repair the
/// separator, and a second apply must then find nothing to do.
#[tokio::test]
async fn apply_repairs_a_lone_pwquality_definition_left_space_separated() {
    const SPACE_SEPARATED_MINLEN: &str = "\
# Password Quality Configuration
minlen 14
dcredit = -1
ucredit = -1
lcredit = -1
ocredit = -1
maxrepeat = 3
";

    let path = "/etc/security/pwquality.conf";
    let executor = Arc::new(with_backup_cp(
        secure_pam_executor().with_file(path, SPACE_SEPARATED_MINLEN),
        path,
    ));
    let mut ctx = Context::with_executor(executor.clone());

    PamHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("apply must run");

    let log = executor.log();
    let written = log
        .files_written
        .iter()
        .find(|(p, _)| p.to_str() == Some(path))
        .expect("pwquality.conf must be rewritten: minlen is space separated, not key = value")
        .1
        .clone();

    let live: Vec<&str> = written
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter(|line| line.split_whitespace().next() == Some("minlen"))
        .collect();
    assert_eq!(
        live.len(),
        1,
        "repairing the line must not add a second definition:\n{written}"
    );
    assert_eq!(
        live[0].split_whitespace().collect::<Vec<_>>(),
        ["minlen", "=", "14"],
        "the surviving line must read `key = value`:\n{written}"
    );

    // Second pass over what the first one wrote: the backup command stays
    // registered, so an empty write log means the repair converged, not that a
    // failed backup blocked the write.
    let second = Arc::new(with_backup_cp(
        secure_pam_executor().with_file(path, &written),
        path,
    ));
    let mut ctx = Context::with_executor(second.clone());

    PamHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("apply must run");

    assert!(
        second.log().files_written.is_empty(),
        "the repair must converge in one pass, got: {:?}",
        second.log().files_written
    );
}

/// The refusal is per file, not per run: one unreadable config must not stop
/// the other three being hardened, and must contribute exactly one change, the
/// refusal itself.
///
/// Built on a context with no checkpoint manager, which is the only place this
/// fallback is reachable. Where a manager is present, which is every path a
/// `hardener` command takes, the unreadable declared path fails the pre-apply
/// capture and aborts the whole apply before this loop runs.
#[tokio::test]
async fn apply_refuses_only_the_unreadable_file_and_hardens_the_rest() {
    let unreadable = "/etc/security/pwquality.conf";
    let written = [
        "/etc/login.defs",
        "/etc/security/faillock.conf",
        "/etc/security/pwhistory.conf",
    ];

    // Every file drifts, so apply wants to rewrite all four; only pwquality.conf
    // cannot be read.
    let mut executor = MockExecutor::new()
        .with_file(unreadable, "minlen 8\n")
        .with_read_permission_denied(unreadable)
        .with_file(
            "/etc/login.defs",
            "PASS_MAX_DAYS 99999\nPASS_MIN_DAYS 0\nPASS_WARN_AGE 7\n",
        )
        .with_file("/etc/security/faillock.conf", "deny = 10\n")
        .with_file("/etc/security/pwhistory.conf", "remember = 2\n");
    for path in written {
        executor = with_backup_cp(executor, path);
    }
    let executor = Arc::new(executor);
    let mut ctx = Context::with_executor(executor.clone());

    let result = PamHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("apply must run rather than abort");

    let log = executor.log();
    assert!(
        !log.files_written
            .iter()
            .any(|(path, _)| path.to_str() == Some(unreadable)),
        "the unreadable file must never be rewritten, got: {:?}",
        log.files_written
    );
    for path in written {
        assert!(
            log.files_written
                .iter()
                .any(|(p, _)| p.to_str() == Some(path)),
            "one unreadable file must not stop {} being hardened, got: {:?}",
            path,
            log.files_written
        );
    }

    assert_refusal_is_the_only_change(&result.apply_changes, "pwquality.conf");
    assert!(
        !result.apply_success,
        "refusing to harden a file must be reported, not silently swallowed"
    );
}

/// State-aware validate: a fully compliant host lists zero pending directives;
/// every checked directive is tallied in `validation_report_compliant_count`.
#[tokio::test]
async fn pam_validate_all_compliant_lists_no_pending_changes() {
    let executor = secure_pam_executor();
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let report = plugin
        .validate(&ctx, &PluginConfig::default())
        .await
        .unwrap();

    assert!(
        report.validation_report_estimated_changes.is_empty(),
        "a fully compliant host has no pending changes, got: {:?}",
        report.validation_report_estimated_changes
    );
    assert_eq!(
        report.validation_report_compliant_count, 13,
        "all 11 directives, plus the hashing algorithm and its rounds (#191), must be \
         counted as already compliant, not listed as pending"
    );
}

/// State-aware validate: one drifted directive is listed with its current and
/// target values; the rest are summarised as compliant.
#[tokio::test]
async fn pam_validate_one_drifted_lists_exactly_that_directive() {
    let executor = secure_pam_executor().with_file(
        "/etc/security/pwquality.conf",
        "minlen 8\ndcredit -1\nucredit -1\nlcredit -1\nocredit -1\nmaxrepeat 3\n",
    );
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let report = plugin
        .validate(&ctx, &PluginConfig::default())
        .await
        .unwrap();

    let pending = &report.validation_report_estimated_changes;
    assert_eq!(
        pending.len(),
        1,
        "exactly one directive should be pending, got: {pending:?}"
    );
    assert!(
        pending[0].contains("minlen") && pending[0].contains('8') && pending[0].contains("14"),
        "pending line must show current and target, got: {}",
        pending[0]
    );
    assert_eq!(
        report.validation_report_compliant_count, 12,
        "the other 10 directives, plus the hashing algorithm and its rounds (#191), must \
         be counted as already compliant"
    );
}

/// State-aware validate must not assert false facts without privileges: a
/// root-only pwquality.conf (stat succeeds, read denied) must say so, never a
/// confident "(currently not set)". What the requires-root line then promises
/// is pinned by `pam_validate_does_not_promise_a_write_into_an_unreadable_conf`;
/// this test only requires that the privilege failure is named at all, which is
/// why it stayed green while the wording beside it was false.
#[tokio::test]
async fn pam_validate_reports_requires_root_when_pwquality_is_root_only() {
    let executor = MockExecutor::new()
        // File exists (stat succeeds) but reading it needs root.
        .with_file("/etc/security/pwquality.conf", "minlen 14\n")
        .with_read_permission_denied("/etc/security/pwquality.conf")
        .with_file(
            "/etc/login.defs",
            "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\n",
        )
        .with_file("/etc/security/faillock.conf", "deny = 3\n")
        .with_file("/etc/security/pwhistory.conf", "remember = 10\n");
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let report = plugin
        .validate(&ctx, &PluginConfig::default())
        .await
        .unwrap();

    assert!(
        !report
            .validation_report_estimated_changes
            .iter()
            .any(|c| c.contains("(currently not set)")),
        "an unreadable file must never be claimed 'not set', got: {:?}",
        report.validation_report_estimated_changes
    );
    let minlen_line = report
        .validation_report_issues
        .iter()
        .map(|i| i.validation_issue_message.as_str())
        .find(|m| m.contains("minlen"))
        .expect("minlen must still be reported");
    assert!(
        minlen_line.contains("requires root"),
        "unreadable pwquality directives must use the requires-root wording, got: {minlen_line}"
    );
}

/// The `PwQuality`/`LoginDefs` arm of validate must describe a host the way
/// apply treats it. Apply refuses to rewrite a file whose current contents it
/// could not read, which `apply_refuses_to_rewrite_an_unreadable_pwquality` and
/// `apply_refuses_to_rewrite_an_unreadable_login_defs` both assert, so a preview
/// offering to set the directive "only if it differs" describes a conditional
/// write no apply will attempt.
///
/// Both files are unreadable in one fixture so the arm's file selector is
/// exercised twice: naming the wrong file is as wrong as promising the wrong
/// action, and only a line-by-line comparison catches a swapped selector.
#[tokio::test]
async fn pam_validate_does_not_promise_a_write_into_an_unreadable_conf() {
    let executor = MockExecutor::new()
        .with_file("/etc/security/pwquality.conf", "minlen 8\n")
        .with_read_permission_denied("/etc/security/pwquality.conf")
        .with_file("/etc/login.defs", "PASS_MAX_DAYS 99999\n")
        .with_read_permission_denied("/etc/login.defs")
        .with_file("/etc/security/faillock.conf", "deny = 3\n")
        .with_file("/etc/security/pwhistory.conf", "remember = 10\n");
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let report = plugin
        .validate(&ctx, &PluginConfig::default())
        .await
        .unwrap();

    let reported: Vec<&str> = report
        .validation_report_issues
        .iter()
        .map(|i| i.validation_issue_message.as_str())
        .collect();
    assert!(
        !reported.iter().any(|m| m.contains("applied only if")),
        "no preview may promise a write apply refuses, got: {reported:?}"
    );
    for (directive, target, path) in [
        ("minlen", "14", "/etc/security/pwquality.conf"),
        ("PASS_MAX_DAYS", "90", "/etc/login.defs"),
    ] {
        let line = reported
            .iter()
            .find(|m| m.contains(directive))
            .unwrap_or_else(|| panic!("{directive} must still be reported, got: {reported:?}"));
        assert_eq!(
            *line,
            format!(
                "{directive} will not be set to {target}: {path} could not be read \
                 (current value requires root)"
            ),
            "the report must name the file that failed and the action apply takes"
        );
    }
}

/// A configuration file that is not there is absent, not malformed.
///
/// `file_metadata` reports a positively-confirmed absence as
/// `Ok(FileMetadata { exists: false, is_file: false, .. })`, so a check reading
/// `is_file` alone cannot tell "no such file" from "a directory where a file
/// should be". Both rendered as "exists but is not a regular file" at High,
/// which fails the dry run. Measured consequence: `/etc/security/pwquality.conf`
/// is not under `/etc` on three of the five test distributions and openSUSE
/// keeps `/etc/login.defs` under `/usr/etc` too, so `apply --dry-run` called a
/// file malformed on every host where it merely lived somewhere else.
///
/// Absence is a state the rest of the plugin already handles correctly: the
/// layered read returns `Absent`, validate previews the directives as
/// "currently not set", and apply creates the file. The assertions below require
/// that reporting, so the fix cannot be to fall silent about the file instead.
#[tokio::test]
async fn pam_validate_does_not_call_an_absent_conf_malformed() {
    // The secure fixture minus pwquality.conf, which is therefore absent rather
    // than unreadable: the mock answers an unregistered path exactly as
    // LocalExecutor answers a NotFound.
    let executor = with_pam_stack(MockExecutor::new())
        .with_file(
            "/etc/login.defs",
            "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\n",
        )
        .with_file("/etc/security/faillock.conf", "deny = 3\n")
        .with_file("/etc/security/pwhistory.conf", "remember = 10\n");
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let report = plugin
        .validate(&ctx, &PluginConfig::default())
        .await
        .unwrap();

    let messages: Vec<&str> = report
        .validation_report_issues
        .iter()
        .map(|i| i.validation_issue_message.as_str())
        .collect();
    assert!(
        !messages.iter().any(|m| m.contains("is not a regular file")),
        "an absent file must not be called malformed, got: {messages:?}"
    );
    assert!(
        !report.has_blocking_issue(),
        "a file apply will simply create must not fail the dry run, got: {messages:?}"
    );
    assert!(
        report
            .validation_report_estimated_changes
            .iter()
            .any(|c| c.contains("minlen") && c.contains("currently not set")),
        "the absent file's directives must still be previewed as pending, got: {:?}",
        report.validation_report_estimated_changes
    );
}

/// A directive whose file could not be read is not a pending change, and the
/// count an operator reads comes straight from the pending list.
///
/// `validation_report_estimated_changes` is documented as genuinely pending
/// changes only, so its length is the real change count: `output.rs` prints it
/// as "N change(s) to apply" and the fleet path sums it into `would_change`. A
/// "will not be set" line is the opposite of a pending change. Apply refuses
/// the whole file, records the refusal as a failed change and fails the run, so
/// counting these told an operator six writes were queued on a host where none
/// were, and the same six travelled into a fleet total.
///
/// The pwquality half of the fixture is compliant, so the count cannot be
/// confused with drift: every line in the pending list would be one of these.
#[tokio::test]
async fn pam_validate_does_not_count_an_unreadable_file_as_a_pending_change() {
    let executor =
        secure_pam_executor().with_read_permission_denied("/etc/security/pwquality.conf");
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let report = plugin
        .validate(&ctx, &PluginConfig::default())
        .await
        .unwrap();

    assert!(
        report.validation_report_estimated_changes.is_empty(),
        "a file that cannot be read queues no writes, got: {:?}",
        report.validation_report_estimated_changes
    );
    let unreadable: Vec<&str> = report
        .validation_report_issues
        .iter()
        .map(|i| i.validation_issue_message.as_str())
        .filter(|m| m.contains("could not be read"))
        .collect();
    assert_eq!(
        unreadable.len(),
        6,
        "every pwquality directive must still be reported, got: {unreadable:?}"
    );
    assert!(
        report.has_blocking_issue(),
        "apply refuses this file and fails the run, so the dry run must fail too"
    );
    assert_eq!(
        report.validation_report_compliant_count, 7,
        "the five directives in readable files, plus the hashing algorithm and its rounds \
         from the readable login.defs (#191), are still counted compliant"
    );
}

/// Validate's `SecurityConf` estimate reuses the `observed` value already
/// computed for the exception check instead of reading the conf file a
/// second time. This pins down the "compliant" and "needs tightening"
/// wordings so that reuse can never silently change what an operator is
/// told.
#[tokio::test]
async fn pam_validate_security_conf_estimate_reuses_observed_value() {
    let executor = MockExecutor::new()
        .with_file(
            "/etc/security/pwquality.conf",
            "minlen 14\ndcredit -1\nucredit -1\nlcredit -1\nocredit -1\nmaxrepeat 3\n",
        )
        .with_file(
            "/etc/login.defs",
            "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\n",
        )
        // deny = 3 is stricter than the boundary of 5: compliant, no estimate line.
        .with_file("/etc/security/faillock.conf", "deny = 3\n")
        // remember = 2 is looser than the minimum of 5: needs tightening.
        .with_file("/etc/security/pwhistory.conf", "remember = 2\n");
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let report = plugin
        .validate(&ctx, &PluginConfig::default())
        .await
        .unwrap();

    assert!(
        !report
            .validation_report_estimated_changes
            .iter()
            .any(|c| c.contains("deny")),
        "a compliant deny must not appear as a pending change, got: {:?}",
        report.validation_report_estimated_changes
    );
    let remember_line = report
        .validation_report_estimated_changes
        .iter()
        .find(|c| c.contains("remember"))
        .expect("looser remember must be listed");
    assert_eq!(
        remember_line, "remember will change: 2 -> 5",
        "wording must reflect the observed value and the clamped target"
    );
}

/// Complementary to the estimate test above: a `SecurityConf` file blocked by
/// privileges must say so, and must not promise a write.
///
/// This pinned `"deny <= 5 (current value requires root; applied only if
/// currently looser)"` until the promise in it was checked against what apply
/// does with the same host. `apply_refuses_to_rewrite_an_unreadable_security_conf`
/// asserts the file is never written, so the preview was describing a
/// conditional write no apply would attempt, and the two tests described one
/// host two ways. The wording asserted here is the one that matches.
#[tokio::test]
async fn pam_validate_security_conf_requires_root_when_faillock_is_root_only() {
    let executor = MockExecutor::new()
        .with_file(
            "/etc/security/pwquality.conf",
            "minlen 14\ndcredit -1\nucredit -1\nlcredit -1\nocredit -1\nmaxrepeat 3\n",
        )
        .with_file(
            "/etc/login.defs",
            "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\n",
        )
        .with_file("/etc/security/faillock.conf", "deny = 3\n")
        .with_read_permission_denied("/etc/security/faillock.conf")
        .with_file("/etc/security/pwhistory.conf", "remember = 10\n");
    let ctx = Context::with_executor(Arc::new(executor));
    let plugin = PamHardeningPlugin::new();

    let report = plugin
        .validate(&ctx, &PluginConfig::default())
        .await
        .unwrap();

    assert!(
        !report
            .validation_report_estimated_changes
            .iter()
            .any(|c| c.contains("deny") && c.contains("not set")),
        "an unreadable faillock.conf must never be claimed 'not set', got: {:?}",
        report.validation_report_estimated_changes
    );
    let deny_line = report
        .validation_report_issues
        .iter()
        .map(|i| i.validation_issue_message.as_str())
        .find(|m| m.contains("deny"))
        .expect("deny must still be reported");
    assert_eq!(
        deny_line,
        "deny will not be set to 5: /etc/security/faillock.conf could not be read \
         (current value requires root)",
        "the report must name the file and must not promise a write apply refuses"
    );
}

/// Scan reads the effective faillock/pwhistory value from inline pam.d args
/// when the /etc/security/*.conf file is empty or absent, because inline args
/// override the .conf at runtime.
#[tokio::test]
async fn pam_scan_reads_inline_pamd_override() {
    // Case A: faillock.conf absent, inline deny=3 in system-auth → compliant (3 ≤ 5).
    let executor_compliant = Arc::new(
        MockExecutor::new()
            .with_file(
                "/etc/security/pwquality.conf",
                "minlen 14\ndcredit -1\nucredit -1\nlcredit -1\nocredit -1\nmaxrepeat 3\n",
            )
            .with_file(
                "/etc/login.defs",
                "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\n",
            )
            .with_file("/etc/security/pwhistory.conf", "remember = 10\n")
            // faillock.conf is intentionally absent; deny configured inline below
            .with_file(
                "/etc/pam.d/system-auth",
                "auth required pam_faillock.so preauth silent deny=3\n",
            ),
    );
    let ctx = Context::with_executor(executor_compliant);
    let plugin = PamHardeningPlugin::new();
    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(
        !result
            .scan_findings
            .iter()
            .any(|f| f.finding_id == "pam-deny"),
        "inline deny=3 (≤5) should not produce a deny finding, got: {:?}",
        result
            .scan_findings
            .iter()
            .map(|f| &f.finding_id)
            .collect::<Vec<_>>()
    );

    // Case B: inline deny=10 (> 5) → non-compliant, finding expected.
    let executor_non_compliant = Arc::new(
        MockExecutor::new()
            .with_file(
                "/etc/security/pwquality.conf",
                "minlen 14\ndcredit -1\nucredit -1\nlcredit -1\nocredit -1\nmaxrepeat 3\n",
            )
            .with_file(
                "/etc/login.defs",
                "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\n",
            )
            .with_file("/etc/security/pwhistory.conf", "remember = 10\n")
            .with_file(
                "/etc/pam.d/system-auth",
                "auth required pam_faillock.so preauth silent deny=10\n",
            ),
    );
    let ctx2 = Context::with_executor(executor_non_compliant);
    let result2 = plugin.scan(&ctx2, &PluginConfig::default()).await.unwrap();

    assert!(
        result2
            .scan_findings
            .iter()
            .any(|f| f.finding_id == "pam-deny"),
        "inline deny=10 (>5) should produce a deny finding"
    );
}

/// When a non-compliant value is set inline in the PAM stack, apply must NOT
/// write to the .conf (a silent no-op) and must report the manual action.
#[tokio::test]
async fn pam_apply_refuses_inline_pamd_override() {
    let executor = Arc::new(
        MockExecutor::new()
            .with_file(
                "/etc/security/pwquality.conf",
                "minlen 14\ndcredit -1\nucredit -1\nlcredit -1\nocredit -1\nmaxrepeat 3\n",
            )
            .with_file(
                "/etc/login.defs",
                "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\n",
            )
            // faillock.conf empty; the inline arg is what counts
            .with_file("/etc/security/faillock.conf", "")
            .with_file("/etc/security/pwhistory.conf", "remember = 10\n")
            // Non-compliant inline: deny=10 overrides the .conf at runtime
            .with_file(
                "/etc/pam.d/system-auth",
                "auth required pam_faillock.so preauth silent deny=10\n",
            ),
    );
    let mut ctx = Context::with_executor(executor.clone());
    let plugin = PamHardeningPlugin::new();

    let result = plugin
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .unwrap();

    // (a) faillock.conf must NOT have been written with a new deny value.
    assert!(
        !result
            .apply_changes
            .iter()
            .any(|c| { c.change_description.contains("Set deny") && c.change_success }),
        "apply must not emit a successful 'Set deny' change when deny is inline"
    );

    // (b) There must be a failed change whose description mentions the PAM stack
    //     and a manual edit.
    let inline_change = result
        .apply_changes
        .iter()
        .find(|c| !c.change_success && c.change_description.contains("deny"));
    assert!(
        inline_change.is_some(),
        "apply must emit a failed change for inline deny, got: {:?}",
        result.apply_changes
    );
    let inline_change = inline_change.unwrap();
    assert!(
        inline_change.change_description.contains("PAM stack")
            || inline_change.change_description.contains("pam.d")
            || inline_change.change_description.contains("manually"),
        "failed change should mention the PAM stack or manual edit, got: {}",
        inline_change.change_description
    );
    assert!(
        !result.apply_success,
        "apply_success must be false when an inline override blocks auto-remediation"
    );
}

/// A root-only pwquality.conf must not read as an empty file: that would
/// falsely flag every directive as "not set" on a hardened, unprivileged
/// scan. The permission failure surfaces as unchecked instead.
#[tokio::test]
async fn pam_scan_reports_unchecked_not_findings_when_pwquality_is_root_only() {
    // Registered as an existing file, then marked unreadable: a root-only
    // conf is still stat-able (its existence is not secret), only its
    // content is blocked, so the mock must reflect both facts for the
    // classifier's existence probe to land on Unreadable, not Absent.
    let mock = MockExecutor::new()
        .with_file("/etc/security/pwquality.conf", "minlen 14\n")
        .with_read_permission_denied("/etc/security/pwquality.conf")
        .with_file("/etc/login.defs", "PASS_MAX_DAYS 365\n");
    let ctx = Context::with_executor(Arc::new(mock));
    let result = PamHardeningPlugin::new()
        .scan(&ctx, &PluginConfig::default())
        .await
        .unwrap();

    // No false "not set" findings for pwquality directives.
    assert!(
        !result
            .scan_findings
            .iter()
            .any(|f| f.finding_id == "pam-minlen"),
        "minlen must not be flagged when the file is unreadable"
    );
    // Every pwquality directive appears as unchecked instead.
    let unchecked_ids: Vec<&str> = result
        .scan_unchecked
        .iter()
        .map(|u| u.unchecked_check_id.as_str())
        .collect();
    assert!(unchecked_ids.contains(&"pam-minlen"));
    assert!(unchecked_ids.contains(&"pam-dcredit"));
    assert!(result.scan_success);
}

/// Root-only faillock/pwhistory confs with no inline pam.d override must
/// surface their threshold directives as unchecked, not as "not set" findings.
#[tokio::test]
async fn pam_scan_reports_unchecked_when_threshold_confs_are_root_only() {
    // Both threshold confs are registered as existing files, then marked
    // unreadable, so the classifier's existence probe lands on Unreadable
    // rather than the Absent it would (wrongly) see for a path with no
    // metadata at all.
    let mock = MockExecutor::new()
        .with_file(
            "/etc/security/pwquality.conf",
            "minlen 14\ndcredit -1\nucredit -1\nlcredit -1\nocredit -1\nmaxrepeat 3\n",
        )
        .with_file(
            "/etc/login.defs",
            "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\n",
        )
        .with_file("/etc/security/faillock.conf", "deny = 3\n")
        .with_read_permission_denied("/etc/security/faillock.conf")
        .with_file("/etc/security/pwhistory.conf", "remember = 10\n")
        .with_read_permission_denied("/etc/security/pwhistory.conf");
    let ctx = Context::with_executor(Arc::new(mock));
    let result = PamHardeningPlugin::new()
        .scan(&ctx, &PluginConfig::default())
        .await
        .unwrap();

    let finding_ids: Vec<&str> = result
        .scan_findings
        .iter()
        .map(|f| f.finding_id.as_str())
        .collect();
    assert!(
        !finding_ids.contains(&"pam-deny") && !finding_ids.contains(&"pam-remember"),
        "root-only threshold confs must not produce 'not set' findings, got: {finding_ids:?}"
    );

    let unchecked_ids: Vec<&str> = result
        .scan_unchecked
        .iter()
        .map(|u| u.unchecked_check_id.as_str())
        .collect();
    assert!(
        unchecked_ids.contains(&"pam-deny"),
        "deny must be unchecked, got: {unchecked_ids:?}"
    );
    assert!(
        unchecked_ids.contains(&"pam-remember"),
        "remember must be unchecked, got: {unchecked_ids:?}"
    );
    assert!(result.scan_success);
}

/// An inline pam.d override wins outright even when the backing
/// /etc/security conf is root-only: the directive is evaluated from the
/// inline value (world-readable) and never lands in scan_unchecked.
#[tokio::test]
async fn pam_scan_inline_override_wins_over_permission_denied_conf() {
    // Inline deny=10 (> 5) is non-compliant, so an evaluation from the inline
    // value must produce a genuine finding with that value, proving the
    // root-only faillock.conf was never needed.
    let mock = MockExecutor::new()
        .with_file(
            "/etc/security/pwquality.conf",
            "minlen 14\ndcredit -1\nucredit -1\nlcredit -1\nocredit -1\nmaxrepeat 3\n",
        )
        .with_file(
            "/etc/login.defs",
            "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\n",
        )
        .with_file("/etc/security/pwhistory.conf", "remember = 10\n")
        // Registered as well as denied: an unregistered path reads as absent,
        // which would model a host with no faillock.conf rather than the
        // root-only one this test is named for. The compliant deny = 3 it holds
        // is the value the finding must NOT carry, since the inline override
        // wins before this file is ever read.
        .with_file("/etc/security/faillock.conf", "deny = 3\n")
        .with_read_permission_denied("/etc/security/faillock.conf")
        .with_file(
            "/etc/pam.d/system-auth",
            "auth required pam_faillock.so preauth silent deny=10\n",
        );
    let ctx = Context::with_executor(Arc::new(mock));
    let result = PamHardeningPlugin::new()
        .scan(&ctx, &PluginConfig::default())
        .await
        .unwrap();

    let deny_finding = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-deny")
        .expect("inline deny=10 (>5) must be evaluated and flagged");
    assert_eq!(
        deny_finding.finding_current_value, "10",
        "finding must carry the inline value"
    );
    assert!(
        !result
            .scan_unchecked
            .iter()
            .any(|u| u.unchecked_check_id == "pam-deny"),
        "deny must not be unchecked when the inline override supplies its value"
    );
    assert!(result.scan_success);
}

/// Apply honours a stricter per-host override (clamped so it never loosens).
#[tokio::test]
async fn pam_apply_honours_stricter_override() {
    use std::time::{SystemTime, UNIX_EPOCH};

    // Case A: config override deny→"3", conf has deny=5 → apply should write deny=3.
    let mut executor_tighten = MockExecutor::new()
        .with_file(
            "/etc/security/pwquality.conf",
            "minlen 14\ndcredit -1\nucredit -1\nlcredit -1\nocredit -1\nmaxrepeat 3\n",
        )
        .with_file(
            "/etc/login.defs",
            "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\n",
        )
        .with_file("/etc/security/faillock.conf", "deny = 5\n")
        .with_file("/etc/security/pwhistory.conf", "remember = 10\n");
    // deny drifts from 5 to 3, so faillock.conf is rewritten; the backup path
    // embeds a unix timestamp, so register cp across a small clock window.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for t in now..now + 3 {
        let backup = format!("/etc/security/faillock.conf.backup-{t}");
        executor_tighten = executor_tighten.with_command(
            "cp",
            &[
                "-p",
                "--no-dereference",
                "/etc/security/faillock.conf",
                &backup,
            ],
            hardener_core::CommandOutput {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
            },
        );
    }
    let executor_tighten = Arc::new(executor_tighten);
    let mut ctx_tighten = Context::with_executor(executor_tighten.clone());
    let plugin = PamHardeningPlugin::new();

    let mut config_tighten = PluginConfig::default();
    config_tighten
        .directives
        .insert("deny".to_string(), "3".to_string());

    plugin
        .apply(&mut ctx_tighten, &config_tighten)
        .await
        .unwrap();

    let files = executor_tighten.files();
    let faillock = files
        .get(std::path::Path::new("/etc/security/faillock.conf"))
        .cloned()
        .unwrap_or_default();
    assert!(
        faillock.contains("deny = 3"),
        "stricter override (deny→3) should be written, got: {faillock}"
    );

    // Case B: config override deny→"10" (looser than 5), conf has deny=5 (compliant) →
    //         apply must NOT write (override clamped to 5, already compliant).
    let executor_clamp = Arc::new(
        MockExecutor::new()
            .with_file(
                "/etc/security/pwquality.conf",
                "minlen 14\ndcredit -1\nucredit -1\nlcredit -1\nocredit -1\nmaxrepeat 3\n",
            )
            .with_file(
                "/etc/login.defs",
                "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\n",
            )
            .with_file("/etc/security/faillock.conf", "deny = 5\n")
            .with_file("/etc/security/pwhistory.conf", "remember = 10\n"),
    );
    let mut ctx_clamp = Context::with_executor(executor_clamp.clone());

    let mut config_clamp = PluginConfig::default();
    config_clamp
        .directives
        .insert("deny".to_string(), "10".to_string());

    let result_clamp = plugin.apply(&mut ctx_clamp, &config_clamp).await.unwrap();

    let files_clamp = executor_clamp.files();
    let faillock_clamp = files_clamp
        .get(std::path::Path::new("/etc/security/faillock.conf"))
        .cloned()
        .unwrap_or_default();
    assert_eq!(
        faillock_clamp, "deny = 5\n",
        "looser override (deny→10) must be clamped; conf with deny=5 (already compliant) must not be rewritten"
    );
    assert!(
        result_clamp.apply_changes.iter().any(|c| {
            c.change_success
                && c.change_description
                    .contains("deny already meets threshold")
        }),
        "clamped looser override should produce an 'already meets threshold' change"
    );
}

/// A vendor `login.defs` of the shape openSUSE ships under `/usr/etc`. Only
/// the keys the assertions need are present; the real file sets 38.
/// `ENCRYPT_METHOD` is `SHA512`, as openSUSE's `shadow-login_defs-suse.patch`
/// sets it (read 2026-11-15); it was a lowercase `yescrypt` until #191 made
/// the value matter, and shadow rejects that spelling.
const VENDOR_LOGIN_DEFS: &str = "\
UMASK           022
ENCRYPT_METHOD  SHA512
PASS_MAX_DAYS   99999
PASS_MIN_DAYS   0
PASS_WARN_AGE   7
";

#[tokio::test]
async fn apply_materialises_the_vendor_file_before_editing_it() {
    // openSUSE keeps vendor configuration in /usr/etc and reserves /etc for
    // administrator overrides, and that override is whole-file rather than per
    // directive. Creating a three-directive /etc/login.defs therefore silences
    // every other key the vendor file sets, including ENCRYPT_METHOD and
    // UMASK. Hardening three settings by disabling the rest is not hardening,
    // so the vendor copy is carried over first and the managed directives are
    // edited into that copy.
    let executor = Arc::new(
        secure_pam_executor_base()
            .with_file("/etc/security/faillock.conf", "deny = 3\n")
            .without_file("/etc/login.defs")
            .with_file("/usr/etc/login.defs", VENDOR_LOGIN_DEFS)
            .with_command_program(
                "chmod",
                hardener_core::CommandOutput {
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: 0,
                },
            ),
    );
    let mut ctx = Context::with_executor(executor.clone());

    let result = PamHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("apply must run rather than abort");

    let log = executor.log();
    let written = log
        .files_written
        .iter()
        .find(|(path, _)| path.to_str() == Some("/etc/login.defs"))
        .map(|(_, content)| content.clone())
        .unwrap_or_else(|| {
            panic!(
                "login.defs must be written, not refused; wrote: {:?}",
                log.files_written
            )
        });
    for key in ["UMASK", "ENCRYPT_METHOD", "PASS_MIN_DAYS", "PASS_WARN_AGE"] {
        assert!(
            written.contains(key),
            "materialising must preserve every vendor key; {key} is missing from: {written}"
        );
    }
    assert!(
        written.contains("PASS_MAX_DAYS 90"),
        "the managed directive must still be applied to the copy: {written}"
    );
    assert!(
        result.apply_success,
        "the host is hardened and the vendor settings survive: {:?}",
        result.apply_changes
    );
}

#[tokio::test]
async fn a_materialised_file_wears_the_vendor_mode_not_the_temporary_file_s() {
    // update_file_atomically restores an *original* mode, and a file being
    // created has none, so it keeps whatever the temporary file had. That is
    // how the tool's /etc/security/pwquality.conf landed 0600 on openSUSE
    // against the vendor's 0644, and at 0600 pwscore and pwmake cannot read it
    // and silently fall back to their built-in defaults: a configuration that
    // appears to apply and does not.
    let executor = Arc::new(
        secure_pam_executor_base()
            .with_file("/etc/security/faillock.conf", "deny = 3\n")
            .without_file("/etc/login.defs")
            .with_file("/usr/etc/login.defs", VENDOR_LOGIN_DEFS)
            .with_command_program(
                "chmod",
                hardener_core::CommandOutput {
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: 0,
                },
            ),
    );
    let mut ctx = Context::with_executor(executor.clone());

    PamHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("apply must run");

    assert!(
        executor
            .log()
            .commands_executed
            .iter()
            .any(|(command, args)| {
                command == "chmod"
                    && args.iter().any(|a| a == "/etc/login.defs")
                    && args.iter().any(|a| a.contains("644"))
            }),
        "the created file must be given the vendor file's mode, commands: {:?}",
        executor.log().commands_executed
    );
}

#[tokio::test]
async fn apply_refuses_when_it_cannot_tell_whether_a_vendor_file_exists() {
    // Fail closed. A probe that errors is not evidence of absence, and
    // authorising the write on it would mask the vendor file exactly as
    // confidently as ignoring the layer altogether.
    let executor = secure_pam_executor_base()
        .with_file("/etc/security/faillock.conf", "deny = 3\n")
        .without_file("/etc/login.defs")
        .with_path_exists_error("/usr/etc/login.defs");
    let executor = Arc::new(executor);
    let mut ctx = Context::with_executor(executor.clone());
    let plugin = PamHardeningPlugin::new();

    let result = plugin
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("apply must run rather than abort");

    let log = executor.log();
    assert!(
        !log.files_written
            .iter()
            .any(|(written, _)| written.to_str() == Some("/etc/login.defs")),
        "an unverifiable vendor layer must not authorise the write, but apply wrote: {:?}",
        log.files_written
    );
    assert!(!result.apply_success, "the refusal must be reported");
    assert!(
        result.apply_changes.iter().any(|change| {
            !change.change_success && change.change_description.contains("could not be checked")
        }),
        "an indeterminate probe must read differently from a confirmed vendor file, got: {:?}",
        result.apply_changes
    );
}

#[tokio::test]
async fn apply_materialises_a_vendor_security_conf_before_editing_it() {
    // The same door, on the other file kind. faillock.conf is written through
    // the SecurityConf arm, which has its own read and its own write, so
    // handling login.defs alone would leave this one masking its vendor copy.
    // The vendor value breaches the threshold, so a write is genuinely wanted
    // and the vendor's other settings have to survive it.
    let executor = Arc::new(
        secure_pam_executor_base()
            .with_file(
                "/usr/etc/security/faillock.conf",
                "deny = 10\naudit\nsilent\n",
            )
            .with_command_program(
                "chmod",
                hardener_core::CommandOutput {
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: 0,
                },
            ),
    );
    let mut ctx = Context::with_executor(executor.clone());

    let result = PamHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("apply must run rather than abort");

    let log = executor.log();
    let written = log
        .files_written
        .iter()
        .find(|(path, _)| path.to_str() == Some("/etc/security/faillock.conf"))
        .map(|(_, content)| content.clone())
        .unwrap_or_else(|| {
            panic!(
                "faillock.conf must be written, not refused; wrote: {:?}",
                log.files_written
            )
        });
    for key in ["audit", "silent"] {
        assert!(
            written.contains(key),
            "the vendor's unmanaged settings must survive; {key} is missing from: {written}"
        );
    }
    assert!(
        written.contains("deny = 5"),
        "the managed directive must be clamped into the copy: {written}"
    );
    assert!(
        result.apply_success,
        "the host is hardened and the vendor settings survive: {:?}",
        result.apply_changes
    );
}

/// A vendor `login.defs` whose password-ageing keys already meet this tool's
/// targets, so a scan that reads the layer it lives in has nothing to report.
const COMPLIANT_VENDOR_LOGIN_DEFS: &str = "\
UMASK           022
ENCRYPT_METHOD  yescrypt
PASS_MAX_DAYS   90
PASS_MIN_DAYS   1
PASS_WARN_AGE   7
";

#[tokio::test]
async fn scan_reads_login_defs_from_the_vendor_layer() {
    // openSUSE ships no /etc/login.defs. Reading only that path made every
    // directive it sets read as unset, so the scan reported findings against a
    // host whose vendor file already held compliant values.
    let executor = Arc::new(
        secure_pam_executor()
            .without_file("/etc/login.defs")
            .with_file("/usr/etc/login.defs", COMPLIANT_VENDOR_LOGIN_DEFS),
    );
    let ctx = Context::with_executor(executor.clone());

    let result = PamHardeningPlugin::new()
        .scan(&ctx, &PluginConfig::default())
        .await
        .expect("scan runs");

    let reported: Vec<&str> = result
        .scan_findings
        .iter()
        .map(|f| f.finding_id.as_str())
        .collect();
    for key in ["PASS_MAX_DAYS", "PASS_MIN_DAYS", "PASS_WARN_AGE"] {
        assert!(
            !reported.iter().any(|id| id.contains(key)),
            "the vendor file already sets a compliant {key}, so there is nothing to \
             report; got: {reported:?}"
        );
    }
}

#[tokio::test]
async fn scan_does_not_report_an_unreadable_login_defs_as_unset() {
    // A root-only /etc/login.defs is not an empty one. Folding the read failure
    // into an empty buffer made every directive it sets read as unset, so an
    // unprivileged scan reported findings against a host that is hardened.
    let executor = Arc::new(secure_pam_executor().with_read_permission_denied("/etc/login.defs"));
    let ctx = Context::with_executor(executor.clone());

    let result = PamHardeningPlugin::new()
        .scan(&ctx, &PluginConfig::default())
        .await
        .expect("scan runs");

    let reported: Vec<&str> = result
        .scan_findings
        .iter()
        .map(|f| f.finding_id.as_str())
        .collect();
    for key in ["PASS_MAX_DAYS", "PASS_MIN_DAYS", "PASS_WARN_AGE"] {
        assert!(
            !reported.iter().any(|id| id.contains(key)),
            "a file this scan could not read must never be reported as unset; got: \
             {reported:?}"
        );
    }
    assert!(
        !result.scan_unchecked.is_empty(),
        "the privilege failure must surface as unchecked entries instead"
    );
}

#[tokio::test]
async fn an_inline_pam_argument_in_a_vendor_stack_file_is_honoured() {
    // pam.d layers per service file. A vendor system-auth with an inline deny=
    // overrides /etc/security/faillock.conf, so missing that layer makes the
    // tool report a threshold that is not the one in force.
    let executor = Arc::new(secure_pam_executor().with_file(
        "/usr/etc/pam.d/system-auth",
        "auth required pam_faillock.so deny=10\n",
    ));
    let ctx = Context::with_executor(executor.clone());

    let result = PamHardeningPlugin::new()
        .scan(&ctx, &PluginConfig::default())
        .await
        .expect("scan runs");

    assert!(
        result
            .scan_findings
            .iter()
            .any(|f| f.finding_id.contains("deny")),
        "deny=10 inline exceeds the threshold and is what sshd's PAM stack \
         actually enforces, so it must be reported; got: {:?}",
        result
            .scan_findings
            .iter()
            .map(|f| f.finding_id.as_str())
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn a_compliant_vendor_security_conf_needs_neither_a_write_nor_a_refusal() {
    // Reading the layer the value lives in is what makes this case visible at
    // all. While the tool could only see /etc it read the directive as unset,
    // wanted to write, and the vendor-mask guard had to stop it; the host was
    // reported unsuccessful for being already compliant. Now the value is
    // observed, nothing needs writing, and there is nothing to refuse.
    let executor = Arc::new(secure_pam_executor_base().with_file(
        "/usr/etc/security/faillock.conf",
        "deny = 3\naudit\nsilent\n",
    ));
    let mut ctx = Context::with_executor(executor.clone());

    let result = PamHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("apply must run");

    assert!(
        !executor
            .log()
            .files_written
            .iter()
            .any(|(written, _)| written.to_str() == Some("/etc/security/faillock.conf")),
        "a compliant vendor value must not be copied into /etc, wrote: {:?}",
        executor.log().files_written
    );
    assert!(
        result.apply_success,
        "being already compliant is not a failure: {:?}",
        result.apply_changes
    );
}

#[tokio::test]
async fn scan_reports_vendor_keys_the_admin_file_masks() {
    // The override is whole-file, so an /etc/login.defs setting one key silences
    // every other key the vendor file sets. Nothing in the tool said so: the
    // scan read the file in force, found the directives it manages, and reported
    // a host whose ENCRYPT_METHOD and UMASK had quietly reverted to shadow's
    // built-in defaults as clean.
    //
    // It fires whoever caused the masking. An operator's hand-rolled file, a
    // vendor that adds a key in a later package, and an older release of this
    // tool all produce the same drift, and the scan cannot tell them apart.
    let executor = Arc::new(
        secure_pam_executor()
            .with_file("/etc/login.defs", "PASS_MAX_DAYS 90\n")
            .with_file("/usr/etc/login.defs", VENDOR_LOGIN_DEFS),
    );
    let ctx = Context::with_executor(executor.clone());

    let result = PamHardeningPlugin::new()
        .scan(&ctx, &PluginConfig::default())
        .await
        .expect("scan runs");

    let drift = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-login-defs-masked-keys")
        .unwrap_or_else(|| {
            panic!(
                "a masked vendor key must be reported; got: {:?}",
                result
                    .scan_findings
                    .iter()
                    .map(|f| f.finding_id.as_str())
                    .collect::<Vec<_>>()
            )
        });

    // This finding names a set of masked keys rather than one directive, so
    // there is no single setting an exception could be about. Offering an
    // operator a key here would offer them a setting that changes nothing.
    assert!(
        drift.finding_exception_key.is_none(),
        "a finding covering several keys at once must advertise no exception key, got: {:?}",
        drift.finding_exception_key,
    );

    for key in ["ENCRYPT_METHOD", "UMASK", "PASS_MIN_DAYS", "PASS_WARN_AGE"] {
        assert!(
            drift.finding_current_value.contains(key),
            "the finding must name every masked key; {key} is missing from: {}",
            drift.finding_current_value
        );
    }
    // PASS_MAX_DAYS is set in /etc, so the vendor's value is overridden rather
    // than lost. Listing it would turn every layered host into a wall of keys
    // that are working as intended, and would pass an implementation that
    // reports the vendor file's contents instead of the difference.
    assert!(
        !drift.finding_current_value.contains("PASS_MAX_DAYS"),
        "a key the admin file sets is overridden, not masked: {}",
        drift.finding_current_value
    );
    assert_eq!(
        drift.finding_severity,
        Severity::Medium,
        "masking a vendor login.defs was measured dropping password hashing to \
         DES on openSUSE, and the scheduler drops anything below Medium, so at \
         Low a fleet host with DES passwords would record nothing"
    );
    assert!(
        drift.finding_compliance.is_empty(),
        "no framework maps this, and a mapping would let it drive a control to \
         Fail: {:?}",
        drift.finding_compliance
    );
}

#[tokio::test]
async fn nothing_is_reported_when_the_admin_file_sets_every_vendor_key() {
    // Opposite direction: this passes against an implementation that never
    // reports anything, so it is not evidence of the fix. It is here to stop the
    // finding firing on the mere presence of a vendor file, which would put a
    // permanent Low on every openSUSE host that has taken a full copy.
    let executor = Arc::new(
        secure_pam_executor()
            .with_file("/etc/login.defs", VENDOR_LOGIN_DEFS)
            .with_file("/usr/etc/login.defs", VENDOR_LOGIN_DEFS),
    );
    let ctx = Context::with_executor(executor.clone());

    let result = PamHardeningPlugin::new()
        .scan(&ctx, &PluginConfig::default())
        .await
        .expect("scan runs");

    assert!(
        !result
            .scan_findings
            .iter()
            .any(|f| f.finding_id == "pam-login-defs-masked-keys"),
        "an admin file that keeps every vendor key masks nothing"
    );
}

#[tokio::test]
async fn scan_reports_masked_keys_in_every_layered_pam_conf_not_only_login_defs() {
    // The whole-file override is a property of the layering, not of login.defs.
    // /etc/security/{pwquality,faillock,pwhistory}.conf mask their /usr/etc
    // counterparts identically, and the drift check covered none of them, so a
    // hand-rolled pwquality.conf silenced every quality rule the vendor set and
    // the scan reported the host clean.
    //
    // All three in one test on purpose: the defect is that the check is wired to
    // one path rather than to the layering, so proving one file is fixed proves
    // nothing about the other two.
    let executor = Arc::new(
        secure_pam_executor()
            .with_file(
                "/usr/etc/security/pwquality.conf",
                "minlen = 8\ndifok = 5\nminclass = 4\n",
            )
            .with_file(
                "/usr/etc/security/faillock.conf",
                "deny = 5\nunlock_time = 900\neven_deny_root =\n",
            )
            .with_file(
                "/usr/etc/security/pwhistory.conf",
                "remember = 5\nenforce_for_root =\n",
            ),
    );
    let ctx = Context::with_executor(executor.clone());

    let result = PamHardeningPlugin::new()
        .scan(&ctx, &PluginConfig::default())
        .await
        .expect("scan runs");

    let seen: Vec<&str> = result
        .scan_findings
        .iter()
        .map(|f| f.finding_id.as_str())
        .collect();

    for (id, masked, overridden) in [
        (
            "pam-pwquality-conf-masked-keys",
            &["difok", "minclass"][..],
            "minlen",
        ),
        (
            "pam-faillock-conf-masked-keys",
            &["even_deny_root", "unlock_time"][..],
            "deny",
        ),
        (
            "pam-pwhistory-conf-masked-keys",
            &["enforce_for_root"][..],
            "remember",
        ),
    ] {
        let drift = result
            .scan_findings
            .iter()
            .find(|f| f.finding_id == id)
            .unwrap_or_else(|| panic!("{id} must be reported; got: {seen:?}"));

        // Compared key by key rather than by substring: `even_deny_root`
        // contains `deny`, so a `contains` check would call the masked key the
        // overridden one and fail against correct output.
        let named: Vec<&str> = drift.finding_current_value.split(", ").collect();
        assert_eq!(
            named, masked,
            "{id} must name exactly the keys the vendor sets and the admin file \
             does not"
        );
        // Set at both layers, so the vendor's value is overridden rather than
        // lost. Naming it would pass an implementation that lists the vendor
        // file's contents instead of the set difference.
        assert!(
            !named.contains(&overridden),
            "{id} must not name {overridden}, which the admin file sets: {}",
            drift.finding_current_value
        );
        assert_eq!(
            drift.finding_severity,
            Severity::Medium,
            "{id} must match the severity login.defs drift already carries, or \
             the scheduler drops it below its default min_severity"
        );
        // Guard, not evidence: this passes against the unfixed code too, since
        // the unfixed code emits no such finding at all. It is here so a later
        // edit cannot quietly map these to a framework control, which would let
        // a masked file drive that control to Fail on evidence no framework
        // asked for.
        assert!(
            drift.finding_compliance.is_empty(),
            "{id} must carry no compliance mapping: {:?}",
            drift.finding_compliance
        );
    }
}

#[tokio::test]
async fn validate_reports_the_layer_drift_scan_reports() {
    // `apply --dry-run` runs this path, and it is what an operator reads before
    // deciding to apply. It described the directives that would change and said
    // nothing about masked keys, so a host whose vendor settings had already
    // reverted previewed identically to one whose had not, and the operator
    // applied believing the preview was the whole story.
    //
    // Two files rather than one, because the point is that validate asks the
    // same shared question scan asks. A second hardcoded path would satisfy a
    // single-file assertion.
    let executor = Arc::new(
        secure_pam_executor()
            .with_file("/usr/etc/login.defs", VENDOR_LOGIN_DEFS)
            .with_file(
                "/usr/etc/security/pwquality.conf",
                "minlen = 8\ndifok = 5\n",
            ),
    );
    let ctx = Context::with_executor(executor.clone());

    let report = PamHardeningPlugin::new()
        .validate(&ctx, &PluginConfig::default())
        .await
        .expect("validate runs");

    let messages: Vec<&str> = report
        .validation_report_issues
        .iter()
        .map(|i| i.validation_issue_message.as_str())
        .collect();

    // UMASK rather than ENCRYPT_METHOD for login.defs: the secure fixture sets
    // ENCRYPT_METHOD itself since #191, so it is no longer masked.
    for (file, key) in [
        ("/etc/login.defs", "UMASK"),
        ("/etc/security/pwquality.conf", "difok"),
    ] {
        let issue = report
            .validation_report_issues
            .iter()
            .find(|i| {
                i.validation_issue_message.contains(file)
                    && i.validation_issue_message.contains("mask")
            })
            .unwrap_or_else(|| {
                panic!("validate must report {file} masking its vendor copy; got: {messages:?}")
            });
        assert!(
            issue.validation_issue_message.contains(key),
            "the issue for {file} must name the masked key {key}: {}",
            issue.validation_issue_message
        );
        assert_eq!(
            issue.validation_issue_severity,
            Severity::Medium,
            "drift is the same severity here as the finding scan reports for it"
        );
    }

    // Drift is not a pending change. apply deliberately does not import keys an
    // existing /etc file omits, so listing it here would inflate the change
    // count and promise a write that never happens, which is the defect this
    // preview already carries one arm over.
    assert!(
        !report
            .validation_report_estimated_changes
            .iter()
            .any(|c| c.contains("mask")),
        "masked keys are not a change apply will make: {:?}",
        report.validation_report_estimated_changes
    );
}

// === An unreadable PAM stack (M) ===

/// The first file `pamd_module_for("deny")` searches. An inline
/// `pam_faillock.so ... deny=N` here overrides `/etc/security/faillock.conf`
/// entirely, which is what makes an unreadable copy of it consequential.
const PAM_STACK_FILE: &str = "/etc/pam.d/system-auth";

/// A PAM stack this run could not read leaves the effective value unknown, and
/// unknown is not the same as compliant.
///
/// An inline argument on the module wins over the `.conf`, so a stack that
/// could not be read means the `.conf` value may not be the one in force. The
/// read folded that into the same answer as a stack positively confirmed to
/// carry no override, and the scan then reported the `.conf` value as the
/// host's own: a host whose stack says `deny=10` reads as compliant on the
/// strength of a `faillock.conf` nothing consults.
#[tokio::test]
async fn scan_reports_deny_unchecked_when_the_pam_stack_cannot_be_read() {
    let executor = Arc::new(
        secure_pam_executor()
            .with_file(PAM_STACK_FILE, "auth required pam_faillock.so deny=10\n")
            .with_read_permission_denied(PAM_STACK_FILE),
    );
    let ctx = Context::with_executor(executor.clone());

    let result = PamHardeningPlugin::new()
        .scan(&ctx, &PluginConfig::default())
        .await
        .expect("scan runs");

    assert!(
        result
            .scan_unchecked
            .iter()
            .any(|u| u.unchecked_check_id == "pam-deny"),
        "deny cannot be assessed while the stack that may override it is \
         unreadable, got unchecked: {:?} findings: {:?}",
        result
            .scan_unchecked
            .iter()
            .map(|u| &u.unchecked_check_id)
            .collect::<Vec<_>>(),
        result
            .scan_findings
            .iter()
            .map(|f| &f.finding_id)
            .collect::<Vec<_>>()
    );
}

/// Apply must not write a file whose value may already be overridden.
///
/// Writing `faillock.conf` while an inline `deny=` sits in the stack is a
/// silent no-op: the write succeeds, the change is recorded as applied, and
/// the host keeps enforcing the inline value. Apply already refuses when it
/// can see the inline argument. It could not see one it failed to read, so it
/// wrote the file and reported a success that changed nothing.
///
/// The backup command is registered across a small clock window so the write
/// is genuinely reachable. Without it the apply stops at a failed backup, and
/// the test passes for a reason that has nothing to do with the stack.
#[tokio::test]
async fn apply_refuses_to_write_the_conf_when_the_pam_stack_cannot_be_read() {
    use std::time::{SystemTime, UNIX_EPOCH};

    let conf = "/etc/security/faillock.conf";
    let mut executor = secure_pam_executor_base()
        .with_file(conf, "deny = 10\n")
        .with_file(PAM_STACK_FILE, "auth required pam_faillock.so deny=10\n")
        .with_read_permission_denied(PAM_STACK_FILE);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for t in now..now + 3 {
        executor = executor.with_command(
            "cp",
            &[
                "-p",
                "--no-dereference",
                conf,
                &format!("{conf}.backup-{t}"),
            ],
            hardener_core::CommandOutput {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
            },
        );
    }
    let executor = Arc::new(executor);
    let mut ctx = Context::with_executor(executor.clone());

    let result = PamHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("apply must run rather than abort");

    assert!(
        !executor
            .log()
            .files_written
            .iter()
            .any(|(written, _)| written.to_str() == Some(conf)),
        "writing {conf} cannot take effect while an unread stack may override \
         it, but it was written: {:?}",
        executor.log().files_written
    );
    assert!(
        result
            .apply_changes
            .iter()
            .any(|c| !c.change_success && c.change_description.contains(PAM_STACK_FILE)),
        "the operator must learn which stack file could not be read, got: {:?}",
        result.apply_changes
    );
}

// === A configuration file no module reads (queue item 3) ===

/// Every stack file `pam_module_for` searches for `pam_pwquality.so`. A host
/// whose stack loads none of them does not enforce password quality, whatever
/// `/etc/security/pwquality.conf` says.
const PWQUALITY_STACK_FILES: [&str; 3] = [
    "/etc/pam.d/system-auth",
    "/etc/pam.d/password-auth",
    "/etc/pam.d/common-password",
];

/// A stack that loads faillock and pwhistory but never pwquality: the shape
/// openSUSE's `pam-config` writes when the pwquality module is not installed.
fn stack_without_pwquality() -> MockExecutor {
    let mut executor = secure_pam_executor();
    for file in PWQUALITY_STACK_FILES {
        executor = executor.with_file(
            file,
            "auth     required pam_faillock.so preauth silent\n\
             password required pam_pwhistory.so\n\
             password required pam_unix.so sha512 shadow use_authtok\n",
        );
    }
    executor
}

/// `/etc/security/pwquality.conf` is read by `pam_pwquality.so` and by nothing
/// else. A host whose PAM stack never loads that module enforces no minimum
/// length however the file is written, so reporting the file's own value as the
/// host's policy passes a control on evidence nothing consults.
///
/// This is not a hypothetical shape. `minlen` alone carries mappings to CIS,
/// STIG RHEL-08-020230, NIST IA-5(1)(a), 800-171 3.5.7, ISO 27001, SOC 2 and
/// FedRAMP, so the silent pass is seven frameworks wide.
#[tokio::test]
async fn scan_refuses_to_pass_a_pwquality_file_no_module_reads() {
    let executor = Arc::new(stack_without_pwquality());
    let ctx = Context::with_executor(executor);

    let result = PamHardeningPlugin::new()
        .scan(&ctx, &PluginConfig::default())
        .await
        .expect("scan runs");

    let minlen = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-minlen")
        .unwrap_or_else(|| {
            panic!(
                "a compliant pwquality.conf no module reads must not pass, got findings: {:?}",
                result
                    .scan_findings
                    .iter()
                    .map(|f| &f.finding_id)
                    .collect::<Vec<_>>()
            )
        });
    assert!(
        minlen.finding_description.contains("pam_pwquality.so"),
        "the finding must name the module that is missing, got: {}",
        minlen.finding_description
    );
    assert!(
        !minlen.finding_compliance.is_empty(),
        "the finding must carry minlen's mappings, or the frameworks it covers \
         stay passed on the same absent evidence"
    );
    assert!(
        !result
            .scan_unchecked
            .iter()
            .any(|u| u.unchecked_check_id == "pam-minlen"),
        "a stack that was read and does not load the module is a fact, not an \
         unknown, got: {:?}",
        result.scan_unchecked
    );
}

/// Guard against over-correction: a stack that does load the module must go on
/// reporting the file's value as the host's policy, which is what every other
/// test in this file assumes.
#[tokio::test]
async fn scan_still_passes_a_pwquality_file_the_stack_does_read() {
    let executor = Arc::new(secure_pam_executor());
    let ctx = Context::with_executor(executor);

    let result = PamHardeningPlugin::new()
        .scan(&ctx, &PluginConfig::default())
        .await
        .expect("scan runs");

    assert!(
        !result
            .scan_findings
            .iter()
            .any(|f| f.finding_id == "pam-minlen"),
        "a compliant pwquality.conf the stack reads must stay compliant, got: {:?}",
        result
            .scan_findings
            .iter()
            .map(|f| &f.finding_id)
            .collect::<Vec<_>>()
    );
}

/// A module-absent finding must not narrate a premise the scan skipped.
///
/// `module_absent_finding` fires from the `NotInStack` arm, which by design
/// runs before the directive's value is read, so one sentence covers four
/// states: a file that sets the directive, one that cannot be read, one absent
/// at both layers, and one that is readable and omits it. Only the first makes
/// "is set in" true.
///
/// This fixture is the second, and it is the host that produced the report: an
/// unprivileged scan of an Arch workstation whose `/etc/security/pwquality.conf`
/// is mode 0600 and whose stack loads no `pam_pwquality.so`. The scan logged
/// the failed read and then reported six directives as set in that file.
#[tokio::test]
async fn scan_does_not_claim_a_directive_is_set_in_a_file_it_could_not_read() {
    let executor =
        stack_without_pwquality().with_read_permission_denied("/etc/security/pwquality.conf");
    let ctx = Context::with_executor(Arc::new(executor));

    let result = PamHardeningPlugin::new()
        .scan(&ctx, &PluginConfig::default())
        .await
        .expect("scan runs");

    // Positive control. Without it every assertion below is satisfied by a
    // finding that stopped being emitted at all, which is the reassuring
    // direction this plugin is repeatedly fixed for.
    let minlen = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-minlen")
        .unwrap_or_else(|| {
            panic!(
                "an unreadable file whose module is absent must still be reported, got: {:?}",
                result
                    .scan_findings
                    .iter()
                    .map(|f| &f.finding_id)
                    .collect::<Vec<_>>()
            )
        });
    assert!(
        minlen.finding_description.contains("pam_pwquality.so"),
        "the finding must still name the missing module, got: {}",
        minlen.finding_description
    );

    assert!(
        !minlen.finding_description.contains("is set in"),
        "the description claims the directive is set in a file this scan was \
         denied permission to read, got: {}",
        minlen.finding_description
    );
    assert!(
        !minlen.finding_impact.contains("appears configured"),
        "the impact claims the file is configured, which this scan did not \
         establish, got: {}",
        minlen.finding_impact
    );
}

/// A stack this run could not read is not a stack without the module. The same
/// distinction the inline read already makes, applied to presence: concluding
/// absence from a file that could not be opened would fail a control on a host
/// that may well be compliant.
#[tokio::test]
async fn scan_reports_a_directive_unchecked_when_the_stack_cannot_be_read() {
    let mut executor = stack_without_pwquality();
    for file in PWQUALITY_STACK_FILES {
        executor = executor.with_read_permission_denied(file);
    }
    let ctx = Context::with_executor(Arc::new(executor));

    let result = PamHardeningPlugin::new()
        .scan(&ctx, &PluginConfig::default())
        .await
        .expect("scan runs");

    assert!(
        result
            .scan_unchecked
            .iter()
            .any(|u| u.unchecked_check_id == "pam-minlen"),
        "an unreadable stack leaves the question open, got unchecked: {:?}",
        result
            .scan_unchecked
            .iter()
            .map(|u| &u.unchecked_check_id)
            .collect::<Vec<_>>()
    );
    assert!(
        !result
            .scan_findings
            .iter()
            .any(|f| f.finding_id == "pam-minlen"),
        "an unreadable stack must not be reported as a missing module"
    );
}

/// Apply writes the file anyway, because the value will be right the moment the
/// module is added and refusing would leave the operator with neither. What it
/// must not do is call that hardening: this plugin does not edit /etc/pam.d, so
/// the step that makes the file matter is the operator's.
#[tokio::test]
async fn apply_reports_a_file_it_wrote_that_nothing_reads() {
    let executor = Arc::new(with_backup_cp(
        stack_without_pwquality(),
        "/etc/security/pwquality.conf",
    ));
    let mut ctx = Context::with_executor(executor.clone());

    let result = PamHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("apply must run rather than abort");

    let named: Vec<&str> = result
        .apply_changes
        .iter()
        .filter(|c| c.change_description.contains("pam_pwquality.so"))
        .map(|c| c.change_description.as_str())
        .collect();
    assert_eq!(
        named.len(),
        1,
        "the missing module must be reported exactly once, per file rather than \
         per directive, got: {named:?}"
    );
    assert!(
        result
            .apply_changes
            .iter()
            .any(|c| !c.change_success && c.change_description.contains("pam_pwquality.so")),
        "a step the operator still has to take is not a change that succeeded"
    );
    assert!(
        !result.apply_success,
        "a run whose hardening does not take effect has not earned a clean result"
    );
}

/// The dry run must reach the same verdict as the apply it previews. A dry run
/// exiting 0 where the apply exits non-zero is the divergence
/// `has_blocking_issue` exists to prevent, and it was a shipped defect once.
#[tokio::test]
async fn validate_fails_the_dry_run_when_no_module_reads_the_file() {
    let ctx = Context::with_executor(Arc::new(stack_without_pwquality()));

    let report = PamHardeningPlugin::new()
        .validate(&ctx, &PluginConfig::default())
        .await
        .expect("validate runs");

    let issue = report
        .validation_report_issues
        .iter()
        .find(|i| i.validation_issue_message.contains("pam_pwquality.so"))
        .unwrap_or_else(|| {
            panic!(
                "the preview must say the write will not take effect, got: {:?}",
                report
                    .validation_report_issues
                    .iter()
                    .map(|i| &i.validation_issue_message)
                    .collect::<Vec<_>>()
            )
        });
    assert_eq!(issue.validation_issue_severity, Severity::High);
    assert!(
        report.has_blocking_issue(),
        "the dry run must fail, because the apply it previews reports a failure"
    );
}

// === A missing module the operator has accepted (#200 follow-up) ===

/// The classic rows `/etc/security/pwquality.conf` holds.
const PWQUALITY_ROWS: [&str; 6] = [
    "minlen",
    "dcredit",
    "ucredit",
    "lcredit",
    "ocredit",
    "maxrepeat",
];

/// A config with an exception of `value` for each of `rows`.
fn excepting(rows: &[&str], value: &str) -> PluginConfig {
    let mut config = PluginConfig::default();
    for row in rows {
        config.exceptions.insert(
            (*row).to_string(),
            PolicyException {
                value: value.to_string(),
                allowed: true,
                reason: "Password quality is enforced by the directory service".to_string(),
                approved_by: None,
                approved_date: None,
                ticket: None,
                expires: None,
            },
        );
    }
    config
}

async fn apply_without_pwquality(config: &PluginConfig) -> (ApplyResult, Arc<MockExecutor>) {
    let executor = Arc::new(with_backup_cp(
        stack_without_pwquality(),
        "/etc/security/pwquality.conf",
    ));
    let mut ctx = Context::with_executor(executor.clone());
    let result = PamHardeningPlugin::new()
        .apply(&mut ctx, config)
        .await
        .expect("apply must run rather than abort");
    (result, executor)
}

fn fails_for_the_missing_module(result: &ApplyResult) -> bool {
    result
        .apply_changes
        .iter()
        .any(|c| !c.change_success && c.change_description.contains("pam_pwquality.so"))
}

/// A missing module is a fact about the host, and on some hosts a chosen one:
/// Gentoo's pambase loads no `pam_pwhistory` unless a USE flag asks for it.
/// An operator who has recorded that, with a reason, must be able to get a
/// clean run. The value such an exception documents is the one the scan
/// reports for the state, "not enforced".
#[tokio::test]
async fn apply_passes_a_missing_module_every_row_of_the_file_accepts() {
    let before =
        stack_without_pwquality().files()[Path::new("/etc/security/pwquality.conf")].clone();
    let (result, executor) =
        apply_without_pwquality(&excepting(&PWQUALITY_ROWS, "not enforced")).await;

    assert!(
        !fails_for_the_missing_module(&result),
        "an accepted deviation is not a failed change, got: {:?}",
        result.apply_changes
    );
    assert!(result.apply_success, "got: {:?}", result.apply_changes);
    assert_eq!(
        executor.files()[Path::new("/etc/security/pwquality.conf")],
        before,
        "a file the operator has said nothing reads must be left as it is"
    );
    for row in PWQUALITY_ROWS {
        assert!(
            result
                .apply_changes
                .iter()
                .any(|c| c.is_skipped() && c.change_description.starts_with(&format!("{row}:"))),
            "{row} must be recorded as skipped for its exception, got: {:?}",
            result.apply_changes
        );
    }
}

/// The hazard an exception here must not open: `minlen = "14"` accepts a
/// 14-character minimum, and a host that loads no module enforces none at all.
/// Honouring it would pass the run on a deviation nobody accepted.
#[tokio::test]
async fn an_exception_for_a_value_does_not_accept_a_missing_module() {
    let (result, _) = apply_without_pwquality(&excepting(&PWQUALITY_ROWS, "14")).await;
    assert!(fails_for_the_missing_module(&result));
    assert!(!result.apply_success);
}

/// One accepted row does not speak for the file: the other five are still
/// written into a file nothing reads.
#[tokio::test]
async fn a_missing_module_is_not_accepted_by_some_of_its_rows() {
    let (result, _) = apply_without_pwquality(&excepting(&["minlen"], "not enforced")).await;
    assert!(fails_for_the_missing_module(&result));
    assert!(!result.apply_success);
}

#[tokio::test]
async fn validate_passes_a_missing_module_every_row_of_the_file_accepts() {
    let ctx = Context::with_executor(Arc::new(stack_without_pwquality()));

    let report = PamHardeningPlugin::new()
        .validate(&ctx, &excepting(&PWQUALITY_ROWS, "not enforced"))
        .await
        .expect("validate runs");

    assert!(
        !report.has_blocking_issue(),
        "the dry run must agree with the apply it previews, got: {:?}",
        report.validation_report_issues
    );
    assert_eq!(
        report.validation_report_exceptions.len(),
        PWQUALITY_ROWS.len(),
        "each accepted row is shown, got: {:?}",
        report.validation_report_exceptions
    );
}

/// The scan keeps the finding and marks it as a documented deviation, so the
/// gap stays in the report with the reason beside it.
#[tokio::test]
async fn scan_marks_an_accepted_missing_module_as_a_documented_deviation() {
    let ctx = Context::with_executor(Arc::new(stack_without_pwquality()));

    let result = PamHardeningPlugin::new()
        .scan(&ctx, &excepting(&PWQUALITY_ROWS, "not enforced"))
        .await
        .expect("scan runs");

    let minlen = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-minlen")
        .expect("the missing module is still reported");
    assert!(
        matches!(minlen.finding_exception, ExceptionOutcome::Applied(_)),
        "got: {:?}",
        minlen.finding_exception
    );
    assert_eq!(minlen.finding_exception_key.as_deref(), Some("minlen"));
}

// === A host already stricter than the baseline (no-loosen) ===

/// A hardening tool must never leave a host less secure than it found it. The
/// project applies that rule by name to shadow permissions, `PermitRootLogin`
/// and the faillock/pwhistory thresholds, and built `PamCompare::AtMost` and
/// `AtLeast` to express it. Nine directives were left comparing `Exact`, which
/// reads any value other than the baseline as a violation, stricter ones
/// included.
#[tokio::test]
async fn scan_does_not_report_a_stricter_host_as_violating() {
    // secure_pam_executor, not the base: the base omits faillock.conf, which
    // would leave `deny` genuinely unset and the finding for it correct.
    let executor = Arc::new(
        secure_pam_executor()
            .with_file(
                "/etc/login.defs",
                "PASS_MAX_DAYS 30\nPASS_MIN_DAYS 7\nPASS_WARN_AGE 14\nENCRYPT_METHOD SHA512\n\
                 SHA_CRYPT_MIN_ROUNDS 200000\nSHA_CRYPT_MAX_ROUNDS 200000\n",
            )
            .with_file(
                "/etc/security/pwquality.conf",
                "minlen = 20\ndcredit = -2\nucredit = -2\nlcredit = -2\nocredit = -2\nmaxrepeat = 2\n",
            ),
    );
    let ctx = Context::with_executor(executor);

    let result = PamHardeningPlugin::new()
        .scan(&ctx, &PluginConfig::default())
        .await
        .expect("scan runs");

    let offenders: Vec<&str> = result
        .scan_findings
        .iter()
        .map(|f| f.finding_id.as_str())
        .filter(|id| id.starts_with("pam-"))
        .collect();
    assert!(
        offenders.is_empty(),
        "every directive here is stricter than the baseline, so none is a \
         violation, got: {offenders:?}"
    );
}

/// The consequence, and the part that costs the operator something: apply acts
/// on those findings and writes the baseline over the stricter value.
#[tokio::test]
async fn apply_does_not_loosen_a_host_stricter_than_the_baseline() {
    let executor = Arc::new(with_backup_cp(
        with_backup_cp(
            secure_pam_executor_base()
                .with_file(
                    "/etc/login.defs",
                    "PASS_MAX_DAYS 30\nPASS_MIN_DAYS 7\nPASS_WARN_AGE 14\n",
                )
                .with_file(
                    "/etc/security/pwquality.conf",
                    "minlen = 20\ndcredit = -2\nucredit = -2\nlcredit = -2\nocredit = -2\nmaxrepeat = 2\n",
                ),
            "/etc/login.defs",
        ),
        "/etc/security/pwquality.conf",
    ));
    let mut ctx = Context::with_executor(executor.clone());

    PamHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("apply runs");

    for (path, kept) in [
        ("/etc/login.defs", vec!["30", "7", "14"]),
        ("/etc/security/pwquality.conf", vec!["20", "-2", "2"]),
    ] {
        let Some(content) = executor
            .log()
            .files_written
            .iter()
            .find(|(written, _)| written.to_str() == Some(path))
            .map(|(_, content)| content.clone())
        else {
            continue;
        };
        for value in kept {
            assert!(
                content.contains(value),
                "{path} must keep its stricter '{value}', got: {content}"
            );
        }
    }
}

/// `maxrepeat = 0` disables the consecutive-character check outright, so it is
/// the loosest value the setting has and not the strictest. A plain "at most"
/// comparison would score it compliant, which is the same shape as every other
/// defect in this file: a setting switched off reading as a setting satisfied.
#[tokio::test]
async fn scan_reports_a_disabled_maxrepeat_rather_than_scoring_zero_as_strict() {
    let executor = Arc::new(secure_pam_executor_base().with_file(
        "/etc/security/pwquality.conf",
        "minlen = 14\ndcredit = -1\nucredit = -1\nlcredit = -1\nocredit = -1\nmaxrepeat = 0\n",
    ));
    let ctx = Context::with_executor(executor);

    let result = PamHardeningPlugin::new()
        .scan(&ctx, &PluginConfig::default())
        .await
        .expect("scan runs");

    assert!(
        result
            .scan_findings
            .iter()
            .any(|f| f.finding_id == "pam-maxrepeat"),
        "maxrepeat = 0 turns the check off and must not read as compliant, got: {:?}",
        result
            .scan_findings
            .iter()
            .map(|f| &f.finding_id)
            .collect::<Vec<_>>()
    );
}

/// The content apply wrote to `path`, if it wrote it.
fn written_content(executor: &MockExecutor, path: &str) -> Option<String> {
    executor
        .log()
        .files_written
        .iter()
        .find(|(written, _)| written.to_str() == Some(path))
        .map(|(_, content)| content.clone())
}

/// `PASS_MAX_DAYS -1` disables expiry (login.defs(5)), and `0` expires every
/// password as soon as it is set. A plain "at most" comparison scored both as
/// stricter than 90, so a host with expiry switched off passed every control
/// the check maps to, which is the `maxrepeat = 0` defect above in another
/// directive.
#[tokio::test]
async fn scan_reports_a_disabled_or_broken_maximum_age() {
    for value in ["-1", "0"] {
        let login_defs = format!("PASS_MAX_DAYS {value}\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\n");
        let executor =
            Arc::new(secure_pam_executor().with_file("/etc/login.defs", login_defs.as_str()));
        let ctx = Context::with_executor(executor);

        let result = PamHardeningPlugin::new()
            .scan(&ctx, &PluginConfig::default())
            .await
            .expect("scan runs");

        let finding = result
            .scan_findings
            .iter()
            .find(|f| f.finding_id == "pam-PASS_MAX_DAYS")
            .unwrap_or_else(|| {
                panic!("PASS_MAX_DAYS {value} must not read as a strict maximum age")
            });
        assert_eq!(finding.finding_current_value, value);
        assert_eq!(finding.finding_recommended_value, "90");
    }
}

/// The apply half: a host with expiry switched off is given the baseline,
/// rather than having its `-1` kept as the stricter of the two.
#[tokio::test]
async fn apply_replaces_a_disabled_maximum_age_with_the_baseline() {
    let executor = Arc::new(with_backup_cp(
        secure_pam_executor().with_file(
            "/etc/login.defs",
            "PASS_MAX_DAYS -1\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\n",
        ),
        "/etc/login.defs",
    ));
    let mut ctx = Context::with_executor(executor.clone());

    let result = PamHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("apply runs");

    let content = written_content(&executor, "/etc/login.defs")
        .expect("a host with expiry switched off must have login.defs rewritten");
    assert!(
        content.contains("PASS_MAX_DAYS 90") && !content.contains("PASS_MAX_DAYS -1"),
        "expiry must be restored to the baseline, got: {content}"
    );
    assert!(result.apply_success, "changes: {:?}", result.apply_changes);
}

/// An override is clamped tighten-only, and `-1` used to place as the
/// tightest maximum age of all, so `PASS_MAX_DAYS = "-1"` in config.toml was
/// written to the host as a hardening step that switched expiry off.
#[tokio::test]
async fn an_override_that_disables_expiry_is_not_written_as_a_tightening() {
    let executor = Arc::new(with_backup_cp(
        secure_pam_executor().with_file(
            "/etc/login.defs",
            "PASS_MAX_DAYS 99999\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\n",
        ),
        "/etc/login.defs",
    ));
    let mut config = PluginConfig::default();
    config
        .directives
        .insert("PASS_MAX_DAYS".to_string(), "-1".to_string());

    let ctx = Context::with_executor(executor.clone());
    let scan = PamHardeningPlugin::new()
        .scan(&ctx, &config)
        .await
        .expect("scan runs");
    let finding = scan
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-PASS_MAX_DAYS")
        .expect("99999 is still looser than the baseline");
    assert_eq!(
        finding.finding_recommended_value, "90",
        "the override switches expiry off, so it must lose the clamp"
    );

    let mut ctx = Context::with_executor(executor.clone());
    PamHardeningPlugin::new()
        .apply(&mut ctx, &config)
        .await
        .expect("apply runs");
    let content = written_content(&executor, "/etc/login.defs").expect("login.defs is rewritten");
    assert!(
        content.contains("PASS_MAX_DAYS 90") && !content.contains("PASS_MAX_DAYS -1"),
        "apply must write the baseline, never the override that disables expiry: {content}"
    );
}

/// `deny = 0` disables faillock's lockout outright (`pam_faillock` locks only
/// `if (opts->deny && failures >= opts->deny)`), so it is the loosest value
/// the setting has. It used to score as the strictest.
#[tokio::test]
async fn lockout_switched_off_is_reported_and_restored() {
    let executor = Arc::new(with_backup_cp(
        secure_pam_executor_base().with_file("/etc/security/faillock.conf", "deny = 0\n"),
        "/etc/security/faillock.conf",
    ));

    let ctx = Context::with_executor(executor.clone());
    let scan = PamHardeningPlugin::new()
        .scan(&ctx, &PluginConfig::default())
        .await
        .expect("scan runs");
    let finding = scan
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-deny")
        .expect("deny = 0 switches lockout off and must not read as compliant");
    assert_eq!(finding.finding_recommended_value, "5");

    let mut ctx = Context::with_executor(executor.clone());
    let result = PamHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("apply runs");
    let content = written_content(&executor, "/etc/security/faillock.conf")
        .expect("faillock.conf is rewritten");
    assert!(
        content.contains("deny = 5"),
        "lockout must be restored to the baseline, got: {content}"
    );
    assert!(result.apply_success, "changes: {:?}", result.apply_changes);
}

// =============================================================================
// The directory the config files live in
// =============================================================================

const SECURITY_DIR: &str = "/etc/security";
const FAILLOCK_CONF: &str = "/etc/security/faillock.conf";

/// How many times the apply asked for /etc/security to exist.
fn security_mkdir_count(executor: &MockExecutor) -> usize {
    executor
        .log()
        .commands_executed
        .iter()
        .filter(|(command, args)| {
            command == "mkdir"
                && args.contains(&"-p".to_string())
                && args.contains(&SECURITY_DIR.to_string())
        })
        .count()
}

/// Whether the apply wrote the faillock configuration.
fn wrote_faillock(executor: &MockExecutor) -> bool {
    executor
        .log()
        .files_written
        .iter()
        .any(|(path, _)| path.to_str() == Some(FAILLOCK_CONF))
}

fn command_output(stderr: &str, exit_code: i32) -> CommandOutput {
    CommandOutput {
        stdout: String::new(),
        stderr: stderr.to_string(),
        exit_code,
    }
}

/// A host whose /etc/security does not exist: the directory belongs to the pam
/// package, so an install without it has no such directory. `write_file` lands
/// its content through a temporary file in the target directory, so it cannot
/// create a missing parent, and every config file this plugin creates there
/// failed with an error naming only the file.
#[tokio::test]
async fn pam_apply_creates_the_security_directory_when_it_is_absent() {
    let executor = Arc::new(
        secure_pam_executor_base()
            .with_path_exists(SECURITY_DIR, false)
            .with_command("mkdir", &["-p", SECURITY_DIR], command_output("", 0)),
    );
    let mut ctx = Context::with_executor(executor.clone());

    let result = PamHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("pam apply should not error");

    assert_eq!(
        security_mkdir_count(&executor),
        1,
        "an absent parent must be created, commands: {:?}",
        executor.log().commands_executed
    );
    assert!(
        wrote_faillock(&executor),
        "the absent config must still be created, writes: {:?}",
        executor.log().files_written
    );
    assert!(
        result.apply_success,
        "an apply that created the directory it needed succeeded, changes: {:?}",
        result.apply_changes
    );
}

/// A probe that cannot answer is not an answer. `path_exists` returns an error
/// for a directory it could not determine, and reading that as "it is there"
/// would skip the creation on exactly the host that needs it. `mkdir -p` on an
/// existing directory does nothing, so attempting it costs nothing.
#[tokio::test]
async fn pam_apply_creates_the_security_directory_when_the_probe_cannot_answer() {
    let executor = Arc::new(
        secure_pam_executor_base()
            .with_path_exists_error(SECURITY_DIR)
            .with_command("mkdir", &["-p", SECURITY_DIR], command_output("", 0)),
    );
    let mut ctx = Context::with_executor(executor.clone());

    PamHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("pam apply should not error");

    assert_eq!(
        security_mkdir_count(&executor),
        1,
        "a probe that failed must be treated as may-be-missing, commands: {:?}",
        executor.log().commands_executed
    );
}

/// `execute_command` returns Ok for a command that ran and failed, so an
/// unchecked exit code would let a failed mkdir be followed by a write that
/// cannot land. The failure must be reported as a failed change carrying the
/// reason, because "Failed to write faillock.conf" alone tells the operator
/// nothing about the directory.
#[tokio::test]
async fn pam_apply_reports_why_the_security_directory_could_not_be_created() {
    let executor = Arc::new(
        secure_pam_executor_base()
            .with_path_exists(SECURITY_DIR, false)
            .with_command(
                "mkdir",
                &["-p", SECURITY_DIR],
                command_output(
                    "mkdir: cannot create directory '/etc/security': Read-only file system\n",
                    1,
                ),
            ),
    );
    let mut ctx = Context::with_executor(executor.clone());

    let result = PamHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("pam apply should not error");

    let failed = result
        .apply_changes
        .iter()
        .find(|change| !change.change_success)
        .expect("a failed mkdir must produce a failed change, not a silent success");
    assert!(
        failed
            .change_error
            .as_deref()
            .is_some_and(|reason| reason.contains("Read-only file system")),
        "the operator must be told why the directory could not be created, got: {:?}",
        failed.change_error
    );
    assert!(
        !wrote_faillock(&executor),
        "a write into a directory that could not be created must not be attempted, \
         writes: {:?}",
        executor.log().files_written
    );
    assert!(
        !result.apply_success,
        "an apply that could not write a config file has not succeeded"
    );
}

/// The creation runs only where it is needed. A file that is already there
/// proves its directory is too, so the probe and the mkdir are pointless for a
/// rewrite and must not run.
///
/// The fixture reports /etc/security absent deliberately, so that a guard which
/// stopped consulting `creating` would issue a mkdir here and be caught. A
/// fixture reporting the directory present cannot tell the two apart.
#[tokio::test]
async fn pam_apply_issues_no_mkdir_when_the_config_file_already_exists() {
    let executor = Arc::new(
        with_backup_cp(
            secure_pam_executor_base().with_file(FAILLOCK_CONF, "deny = 10\n"),
            FAILLOCK_CONF,
        )
        .with_path_exists(SECURITY_DIR, false)
        .with_command("mkdir", &["-p", SECURITY_DIR], command_output("", 0)),
    );
    let mut ctx = Context::with_executor(executor.clone());

    PamHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("pam apply should not error");

    assert!(
        wrote_faillock(&executor),
        "this test is only meaningful on a run that rewrites the file, writes: {:?}",
        executor.log().files_written
    );
    assert_eq!(
        security_mkdir_count(&executor),
        0,
        "a file that is already there proves its directory is, commands: {:?}",
        executor.log().commands_executed
    );
}

/// Issue #41: a host that will refuse every password change is told so, and a
/// host that will not is left alone.
///
/// libpwquality's `dictcheck` defaults on and fails closed. With `pam_pwquality`
/// in the stack and no cracklib dictionary installed, every password change is
/// refused, strong ones included, and the refusal names no cause. This tool does
/// not cause that, but it runs immediately before the symptom appears, so an
/// operator who hardens PAM and then cannot change a password will blame it.
///
/// The value of this check is entirely in the three cases where it stays quiet.
/// A warning that fires whenever it cannot tell is one nobody reads twice, so
/// each of the ways out is asserted rather than assumed.
#[tokio::test]
async fn a_host_with_no_cracklib_dictionary_is_warned_before_it_locks_itself_out() {
    let lockout_issue = async |executor: MockExecutor| {
        let ctx = Context::with_executor(Arc::new(executor));
        let report = PamHardeningPlugin::new()
            .validate(&ctx, &PluginConfig::default())
            .await
            .expect("validate reports through ValidationReport, never as Err");
        report
            .validation_report_issues
            .iter()
            .find(|issue| issue.validation_issue_config_key.as_deref() == Some("dictcheck"))
            .cloned()
    };

    // The dangerous host: the module is loaded and neither dictionary exists.
    let warned = lockout_issue(secure_pam_executor())
        .await
        .expect("a host that will refuse every password change must be told");
    assert_eq!(
        warned.validation_issue_severity,
        Severity::Medium,
        "High blocks the dry run, and refusing to preview a sound hardening run \
         over a missing package would be the wrong lever"
    );
    assert!(
        warned.validation_issue_message.contains("cracklib-dicts"),
        "the remedy must be named, got: {}",
        warned.validation_issue_message
    );

    // A host that has the dictionary is in no danger. Either path is enough,
    // because libpwquality's is compiled in and differs by distribution.
    for present in [
        "/usr/share/cracklib/pw_dict.pwd",
        "/var/cache/cracklib/cracklib_dict.pwd",
    ] {
        assert!(
            lockout_issue(secure_pam_executor().with_file(present, "dictionary\n"))
                .await
                .is_none(),
            "a host carrying {present} must not be warned"
        );
    }

    // An operator who switched the check off is in no danger either.
    assert!(
        lockout_issue(
            secure_pam_executor_base()
                .with_file("/etc/security/faillock.conf", "deny = 3\n")
                .with_file(
                    "/etc/security/pwquality.conf",
                    "minlen = 14\ndictcheck = 0\n"
                )
        )
        .await
        .is_none(),
        "dictcheck = 0 disables the check, so there is nothing to warn about"
    );
    assert!(
        lockout_issue(secure_pam_executor().with_file(
            "/etc/security/pwquality.conf",
            "minlen = 14\nDictCheck = 0\n"
        ))
        .await
        .is_none(),
        "libpwquality ignores the case of a name, so this disables it too"
    );

    // And a host whose stack does not load the module reads no dictionary at
    // all, so it cannot be refused by one that is missing. This is the case
    // this very machine is in.
    assert!(
        lockout_issue(
            MockExecutor::new()
                .with_directory("/etc")
                .with_directory("/etc/security")
                .with_file(
                    "/etc/pam.d/password-auth",
                    "password required pam_unix.so sha512 shadow use_authtok\n",
                )
                .with_file("/etc/security/pwquality.conf", "minlen = 14\n")
        )
        .await
        .is_none(),
        "a module nothing loads reads no dictionary and refuses nothing"
    );
}

/// A PAM finding carries the directive an exception is keyed on. The id adds
/// a `pam-` prefix, and stripping a prefix back off is exactly the guesswork
/// this field exists to remove: no consumer should have to know which plugin
/// decorates its ids and how.
#[tokio::test]
async fn a_pam_finding_names_the_exception_key_that_silences_it() {
    let scan = async |config: &PluginConfig| {
        PamHardeningPlugin::new()
            .scan(
                &Context::with_executor(Arc::new(insecure_pam_executor())),
                config,
            )
            .await
            .expect("pam scan should not error")
    };

    let result = scan(&PluginConfig::default()).await;
    let finding = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-minlen")
        .expect("the insecure fixture sets minlen too low");

    assert_eq!(
        finding.finding_exception_key.as_deref(),
        Some("minlen"),
        "the finding must name the PAM directive, not its own id",
    );

    // This plugin reaches exceptions through matching_exception, so the
    // documented value has to equal the live one. Taking it from the finding
    // proves the value a consumer would copy is the value that is accepted.
    let mut config = PluginConfig::default();
    config.exceptions.insert(
        "minlen".to_string(),
        PolicyException {
            value: finding.finding_current_value.clone(),
            allowed: true,
            reason: "site password policy".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );

    let excepted = scan(&config).await;
    let annotated = excepted
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-minlen")
        .expect("an excepted finding is still reported, annotated");

    assert!(
        annotated.is_policy_excepted(),
        "an exception written under the advertised key must annotate the finding",
    );
}

/// The same finding id, from a host where the module that would read the
/// directive is absent. The finding used to offer no exception key, because
/// an exception changed nothing there. One for the value the finding shows,
/// "not enforced", now accepts the state, so the key is offered and, as for
/// every other finding, what the finding shows is what the operator writes.
/// An exception for a value the file could hold says nothing about a module
/// that is missing, and must not annotate it.
#[tokio::test]
async fn a_pam_finding_for_an_absent_module_offers_a_key_for_that_state_only() {
    let scan = |config: PluginConfig| async move {
        let executor =
            stack_without_pwquality().with_read_permission_denied("/etc/security/pwquality.conf");
        let ctx = Context::with_executor(Arc::new(executor));
        PamHardeningPlugin::new()
            .scan(&ctx, &config)
            .await
            .expect("scan runs")
            .scan_findings
            .into_iter()
            .find(|f| f.finding_id == "pam-minlen")
            .expect("an absent module is still reported")
    };

    let minlen = scan(PluginConfig::default()).await;
    // The positive control: this must be the module-absent finding and not the
    // ordinary one, or the assertions below are about the wrong site entirely.
    assert!(
        minlen.finding_description.contains("pam_pwquality.so"),
        "this test is about the module-absent finding, got: {}",
        minlen.finding_description,
    );
    assert_eq!(minlen.finding_exception_key.as_deref(), Some("minlen"));

    assert!(
        scan(excepting(&["minlen"], &minlen.finding_current_value))
            .await
            .is_policy_excepted(),
        "an exception for the value the finding shows must annotate it",
    );
    assert!(
        !scan(excepting(&["minlen"], "14"))
            .await
            .is_policy_excepted(),
        "an exception for a minimum length does not accept having none",
    );
}

/// The prune has to run on an apply that rewrites nothing.
///
/// PAM's checkpoint is taken at the top of `apply`, before anything is read,
/// and it captures `/etc/security` and `/etc/pam.d`. So a compliant host that
/// rewrites no file still copies every dead backup into a fresh checkpoint on
/// every apply, and a rollback of that apply restores them. The copy-side
/// prune cannot reach this: no rewrite means no copy means no prune. Measured
/// in the sibling `audit-hardening` case on the development host on
/// 2026-08-11, where a no-op apply left all 17 backups standing.
///
/// `secure_pam_executor` is a host with nothing to rewrite, which is what makes
/// this the no-op path rather than a rewrite that pruned beside its own copy.
#[tokio::test]
async fn a_no_op_pam_apply_still_prunes_the_backups_it_did_not_add() {
    let ok = CommandOutput {
        stdout: String::new(),
        stderr: String::new(),
        exit_code: 0,
    };
    let doomed = [
        "/etc/security/pwquality.conf.backup-1784373783",
        "/etc/security/pwquality.conf.backup-1784373999",
    ];
    let kept = [
        "/etc/security/pwquality.conf.backup-1784374759",
        "/etc/security/pwquality.conf.backup-1784374800",
        "/etc/security/pwquality.conf.backup-1784374900",
    ];

    let mut executor = secure_pam_executor().with_command_program("rm", ok);
    for backup in kept.iter().chain(doomed.iter()) {
        executor = executor.with_file(backup, "minlen = 14\n");
    }
    let executor = Arc::new(executor);
    let mut ctx = Context::with_executor(executor.clone() as Arc<dyn SystemExecutor>);

    PamHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("a compliant host must apply without error");

    let log = executor.log();
    assert!(
        !log.commands_executed
            .iter()
            .any(|(program, _)| program == "cp"),
        "a compliant host must rewrite nothing and so take no backup, but cp ran: {:?}",
        log.commands_executed
    );

    let removed: Vec<&String> = log
        .commands_executed
        .iter()
        .filter(|(program, _)| program == "rm")
        .flat_map(|(_, args)| args.iter())
        .collect();
    for backup in doomed {
        assert!(
            removed.iter().any(|argument| *argument == backup),
            "a no-op apply must still prune {backup}, rm was given: {removed:?}"
        );
    }
    for backup in kept {
        assert!(
            !removed.iter().any(|argument| *argument == backup),
            "the newest backups must survive, but {backup} was removed: {removed:?}"
        );
    }
}

/// The drift walk must not re-read a file its caller has already read.
///
/// `layer_drift_findings` walks `LAYERED_CONFS` itself, so a caller cannot
/// cover three files and forget the fourth. `scan` and `validate` have both
/// already read `pwquality.conf` and `login.defs` by the time they call it, so
/// those two were read twice per run. The visible cost was a duplicate warning:
/// on a host where `/etc/security/pwquality.conf` is mode 0600, every scan
/// printed the identical "Failed to read ... permission denied" line twice,
/// which reads as two separate problems. The invisible cost is a second
/// privileged read of a file the run had already read.
///
/// Asserted on the executor's read log rather than on log output, because the
/// duplicate line is the symptom and the repeated read is the thing.
///
/// `faillock.conf` and `pwhistory.conf` are deliberately not asserted here.
/// They are read once per directive by the threshold reader, several directives
/// share each file, and collapsing that needs a read cache rather than the
/// reuse hint this covers. Written as a loop over the two files the hint
/// reaches so that adding a third to the hint extends the check by one line.
#[tokio::test]
async fn the_drift_walk_does_not_reread_what_its_caller_read() {
    let executor = Arc::new(secure_pam_executor());
    let ctx = Context::with_executor(executor.clone());

    PamHardeningPlugin::new()
        .scan(&ctx, &PluginConfig::default())
        .await
        .unwrap();

    for path in ["/etc/security/pwquality.conf", "/etc/login.defs"] {
        let reads = executor
            .log()
            .files_read
            .iter()
            .filter(|read| read.as_os_str() == path)
            .count();
        assert!(
            reads <= 1,
            "{path} was read {reads} times in one scan; a file read twice \
             warns twice about the same failure"
        );
    }
}

/// `validate` reads the same files as `scan` and had the same duplicate.
///
/// Separate from the `scan` test rather than folded into it: the two verbs
/// hoist their reads independently, so one can regress while the other holds,
/// and a single test covering both would have to pick one verb's failure
/// message. `apply` is not covered because it never calls the drift walk, so
/// it never had the second read to remove; a test asserting a property it gets
/// for free would pass whatever this fix did.
#[tokio::test]
async fn validate_does_not_reread_what_it_already_read() {
    let executor = Arc::new(secure_pam_executor());
    let ctx = Context::with_executor(executor.clone());

    PamHardeningPlugin::new()
        .validate(&ctx, &PluginConfig::default())
        .await
        .unwrap();

    for path in [
        "/etc/security/pwquality.conf",
        "/etc/login.defs",
        "/etc/security/faillock.conf",
        "/etc/security/pwhistory.conf",
    ] {
        let reads = executor
            .log()
            .files_read
            .iter()
            .filter(|read| read.as_os_str() == path)
            .count();
        assert!(
            reads <= 1,
            "{path} was read {reads} times in one validate; a file read twice \
             warns twice about the same failure"
        );
    }
}

// =============================================================================
// The password policy (#190)
// =============================================================================

/// The four frameworks every PAM check maps to whatever it checks.
const POLICY_AGNOSTIC: [ComplianceFramework; 4] = [
    ComplianceFramework::HIPAA,
    ComplianceFramework::GDPR,
    ComplianceFramework::ISO27001,
    ComplianceFramework::SOC2,
];

/// The three frameworks derived from NIST SP 800-53, which the NIST policy
/// must never fail for a rule it deliberately drops.
const NIST_DERIVED: [ComplianceFramework; 3] = [
    ComplianceFramework::NIST,
    ComplianceFramework::NIST800171,
    ComplianceFramework::FedRAMP,
];

/// `[pam] password_policy = "nist-800-63b"`.
fn nist_config() -> PluginConfig {
    PluginConfig {
        password_policy: Some(PasswordPolicy::Nist80063b),
        ..Default::default()
    }
}

/// The NIST policy's pwquality.conf, with `extra` appended.
fn nist_pwquality(extra: &str) -> String {
    format!(
        "minlen = 15\ndcredit = 0\nucredit = 0\nlcredit = 0\nocredit = 0\nmaxrepeat = 3\n\
         minclass = 0\nmaxclassrepeat = 0\n{extra}"
    )
}

/// A host that already follows the NIST policy: 15 characters, no credits, no
/// class minimum or class-run limit, no forced expiry, and the lockout and
/// history of the secure fixture.
fn nist_pam_executor() -> MockExecutor {
    secure_pam_executor()
        .with_file("/etc/security/pwquality.conf", &nist_pwquality(""))
        .with_file(
            "/etc/login.defs",
            &login_defs_with_max_days("PASS_MAX_DAYS 99999\n"),
        )
}

fn finding_ids(findings: &[hardener_core::plugin::Finding]) -> Vec<&str> {
    let mut ids: Vec<&str> = findings.iter().map(|f| f.finding_id.as_str()).collect();
    ids.sort_unstable();
    ids
}

/// Naming the default policy outright changes nothing: the findings are the
/// ones every earlier release produced, word for word.
#[tokio::test]
async fn naming_the_classic_policy_changes_no_finding() {
    let ctx = Context::with_executor(Arc::new(insecure_pam_executor()));
    let plugin = PamHardeningPlugin::new();
    let implicit = plugin
        .scan(&ctx, &PluginConfig::default())
        .await
        .expect("scan runs");
    let explicit = plugin
        .scan(
            &ctx,
            &PluginConfig {
                password_policy: Some(PasswordPolicy::Classic),
                ..Default::default()
            },
        )
        .await
        .expect("scan runs");

    let render = |findings: &[hardener_core::plugin::Finding]| {
        findings
            .iter()
            .map(|f| (f.finding_id.clone(), f.finding_description.clone()))
            .collect::<Vec<_>>()
    };
    assert!(
        !implicit.scan_findings.is_empty(),
        "the fixture is insecure"
    );
    assert_eq!(
        render(&implicit.scan_findings),
        render(&explicit.scan_findings)
    );
    assert!(
        implicit
            .scan_findings
            .iter()
            .all(|f| !f.finding_description.contains("password policy")),
        "the classic policy's wording is the wording that shipped"
    );
}

/// A host hardened to the benchmark, scanned under the NIST policy: minlen
/// is too short for it, the credits and the 90-day expiry are rules it drops,
/// and `minclass` and `maxclassrepeat` are not yet written as off. None of
/// those findings may fail a framework control the host meets, so the relaxed
/// rules carry only the four policy-agnostic frameworks.
#[tokio::test]
async fn the_nist_policy_asks_a_benchmark_host_for_length_and_fewer_rules() {
    let ctx = Context::with_executor(Arc::new(secure_pam_executor()));
    let result = PamHardeningPlugin::new()
        .scan(&ctx, &nist_config())
        .await
        .expect("scan runs");

    assert_eq!(
        finding_ids(&result.scan_findings),
        vec![
            "pam-PASS_MAX_DAYS",
            "pam-dcredit",
            "pam-lcredit",
            "pam-maxclassrepeat",
            "pam-minclass",
            "pam-minlen",
            "pam-ocredit",
            "pam-ucredit",
        ],
        "the host meets every benchmark rule, so nothing departs from one"
    );

    let minlen = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-minlen")
        .expect("14 is short of 15");
    assert_eq!(minlen.finding_recommended_value, "15");
    assert_eq!(minlen.finding_severity, Severity::High);
    assert!(minlen.finding_description.contains("nist-800-63b"));

    for f in result
        .scan_findings
        .iter()
        .filter(|f| f.finding_id != "pam-minlen")
    {
        assert_eq!(f.finding_severity, Severity::Low, "{}", f.finding_id);
        assert!(
            f.finding_title.contains("nist-800-63b"),
            "{}: {}",
            f.finding_id,
            f.finding_title
        );
        assert!(
            f.finding_compliance
                .iter()
                .all(|m| POLICY_AGNOSTIC.contains(&m.compliance_framework)),
            "{} keeps what CIS, STIG and PCI DSS ask for, so it must not fail them",
            f.finding_id
        );
    }
}

/// A host that already follows the NIST policy reports only the benchmark
/// rules it does not meet, as Info, each carrying the framework controls that
/// still require the rule so that those controls fail instead of passing.
#[tokio::test]
async fn the_nist_policy_reports_the_benchmark_rules_it_drops_on_a_compliant_host() {
    let ctx = Context::with_executor(Arc::new(nist_pam_executor()));
    let result = PamHardeningPlugin::new()
        .scan(&ctx, &nist_config())
        .await
        .expect("scan runs");

    assert_eq!(
        finding_ids(&result.scan_findings),
        vec![
            "pam-PASS_MAX_DAYS-policy-departure",
            "pam-dcredit-policy-departure",
            "pam-lcredit-policy-departure",
            "pam-ocredit-policy-departure",
            "pam-ucredit-policy-departure",
        ],
        "the host follows the policy, so only its departures are reported"
    );
    for f in &result.scan_findings {
        assert_eq!(f.finding_severity, Severity::Info, "{}", f.finding_id);
        assert!(
            f.finding_compliance
                .iter()
                .any(|m| m.compliance_framework == ComplianceFramework::STIG),
            "{} must fail the STIG control that requires the rule",
            f.finding_id
        );
        assert!(
            f.finding_compliance
                .iter()
                .all(|m| !POLICY_AGNOSTIC.contains(&m.compliance_framework)),
            "{} must not fail a framework the policy satisfies",
            f.finding_id
        );
        // SP 800-53 Rev 5, SP 800-171 r3 and FedRAMP Rev 5 do not require
        // the rules this policy drops, so following SP 800-63B-4 fails none
        // of them.
        assert!(
            f.finding_compliance.iter().all(|m| !matches!(
                m.compliance_framework,
                ComplianceFramework::NIST
                    | ComplianceFramework::NIST800171
                    | ComplianceFramework::FedRAMP
            )),
            "{} must not fail a NIST-derived framework",
            f.finding_id
        );
    }

    let expiry = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-PASS_MAX_DAYS-policy-departure")
        .expect("reported above");
    assert_eq!(expiry.finding_current_value, "99999");
    assert_eq!(expiry.finding_recommended_value, "90");
}

/// `PASS_MAX_DAYS -1` is shadow's own "never expires", which is what the NIST
/// policy wants, so it is kept rather than rewritten as 99999, and the
/// benchmark rule it breaks is reported as a departure.
#[tokio::test]
async fn the_nist_policy_accepts_expiry_switched_off() {
    let executor = nist_pam_executor().with_file(
        "/etc/login.defs",
        &login_defs_with_max_days("PASS_MAX_DAYS -1\n"),
    );
    let ctx = Context::with_executor(Arc::new(executor));
    let result = PamHardeningPlugin::new()
        .scan(&ctx, &nist_config())
        .await
        .expect("scan runs");

    let ids = finding_ids(&result.scan_findings);
    assert!(!ids.contains(&"pam-PASS_MAX_DAYS"), "{ids:?}");
    assert!(
        ids.contains(&"pam-PASS_MAX_DAYS-policy-departure"),
        "{ids:?}"
    );
}

/// The apply half: length goes up, the credits and the maximum age are
/// relaxed with the policy named on each change, and lockout, history and the
/// minimum age are left exactly as they were.
#[tokio::test]
async fn the_nist_policy_apply_writes_length_and_names_each_relaxation() {
    let executor = Arc::new(with_backup_cp(
        with_backup_cp(secure_pam_executor(), "/etc/login.defs"),
        "/etc/security/pwquality.conf",
    ));
    let mut ctx = Context::with_executor(executor.clone());

    let result = PamHardeningPlugin::new()
        .apply(&mut ctx, &nist_config())
        .await
        .expect("apply runs");
    assert!(result.apply_success, "changes: {:?}", result.apply_changes);

    let pwquality = written_content(&executor, "/etc/security/pwquality.conf")
        .expect("pwquality.conf is rewritten");
    for line in [
        "minlen = 15",
        "dcredit = 0",
        "ucredit = 0",
        "lcredit = 0",
        "ocredit = 0",
        "maxrepeat = 3",
        "minclass = 0",
        "maxclassrepeat = 0",
    ] {
        assert!(pwquality.contains(line), "missing '{line}' in: {pwquality}");
    }
    let login_defs =
        written_content(&executor, "/etc/login.defs").expect("login.defs is rewritten");
    assert!(
        login_defs.contains("PASS_MAX_DAYS 99999") && login_defs.contains("PASS_MIN_DAYS 1"),
        "{login_defs}"
    );
    assert!(
        written_content(&executor, "/etc/security/faillock.conf").is_none(),
        "lockout is the same under both policies, so a compliant faillock.conf is left alone"
    );

    let described = |name: &str| {
        result
            .apply_changes
            .iter()
            .find(|c| c.change_description.starts_with(&format!("Set {name} = ")))
            .map(|c| c.change_description.clone())
            .unwrap_or_else(|| panic!("no change recorded for {name}: {:?}", result.apply_changes))
    };
    assert!(
        described("dcredit").ends_with("(nist-800-63b password policy: no composition rules)"),
        "{}",
        described("dcredit")
    );
    assert!(
        described("PASS_MAX_DAYS")
            .ends_with("(nist-800-63b password policy: no forced periodic change)"),
        "{}",
        described("PASS_MAX_DAYS")
    );
    assert!(
        !described("minlen").contains("password policy"),
        "a tightening needs no explanation: {}",
        described("minlen")
    );
    // The fixture sets neither option, so writing them as off changes what
    // libpwquality does by default not at all: a repair, not a relaxation.
    for name in ["minclass", "maxclassrepeat"] {
        assert!(
            !described(name).contains("password policy"),
            "{}",
            described(name)
        );
    }
}

/// The dry run previews the same writes with the same notes, and none of them
/// blocks it.
#[tokio::test]
async fn the_nist_policy_dry_run_previews_each_relaxation_with_its_reason() {
    let ctx = Context::with_executor(Arc::new(secure_pam_executor()));
    let report = PamHardeningPlugin::new()
        .validate(&ctx, &nist_config())
        .await
        .expect("validate runs");

    let changes = &report.validation_report_estimated_changes;
    for expected in [
        "minlen will change: 14 -> 15",
        "dcredit will change: -1 -> 0 (nist-800-63b password policy: no composition rules)",
        "PASS_MAX_DAYS will change: 90 -> 99999 (nist-800-63b password policy: no forced periodic change)",
    ] {
        assert!(
            changes.iter().any(|c| c == expected),
            "missing '{expected}' in {changes:?}"
        );
    }
    // minlen, the four credits and the maximum age, plus minclass and
    // maxclassrepeat written as off.
    assert_eq!(changes.len(), 8, "{changes:?}");
    assert!(
        !report.has_blocking_issue(),
        "{:?}",
        report.validation_report_issues
    );
}

/// An override cannot put a character class back under the NIST policy, and
/// the preview says so rather than leaving the operator to believe it did.
#[tokio::test]
async fn the_nist_policy_calls_out_an_override_that_cannot_restore_a_character_class() {
    let mut config = nist_config();
    config
        .directives
        .insert("dcredit".to_string(), "-1".to_string());
    let ctx = Context::with_executor(Arc::new(nist_pam_executor()));
    let plugin = PamHardeningPlugin::new();

    let report = plugin.validate(&ctx, &config).await.expect("validate runs");
    let issue = report
        .validation_report_issues
        .iter()
        .find(|i| i.validation_issue_config_key.as_deref() == Some("dcredit"))
        .expect("the refused override is called out");
    assert_eq!(issue.validation_issue_severity, Severity::Low);
    assert!(!report.has_blocking_issue());

    let scan = plugin.scan(&ctx, &config).await.expect("scan runs");
    assert!(
        !finding_ids(&scan.scan_findings).contains(&"pam-dcredit"),
        "the policy's own target is still 0, which the host has"
    );
}

/// An auditor who accepts a departure records it the usual way, keyed by the
/// directive and documenting the host's value, and the finding carries it.
#[tokio::test]
async fn an_exception_records_a_departure_an_auditor_accepted() {
    let mut config = nist_config();
    config.exceptions.insert(
        "PASS_MAX_DAYS".to_string(),
        PolicyException {
            value: "99999".to_string(),
            allowed: true,
            reason: "MFA on every login; PCI DSS 8.3.9 does not apply".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );
    let ctx = Context::with_executor(Arc::new(nist_pam_executor()));
    let result = PamHardeningPlugin::new()
        .scan(&ctx, &config)
        .await
        .expect("scan runs");

    let departure = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-PASS_MAX_DAYS-policy-departure")
        .expect("the departure is still reported");
    assert!(
        matches!(departure.finding_exception, ExceptionOutcome::Applied(_)),
        "{:?}",
        departure.finding_exception
    );
    let credit = result
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-dcredit-policy-departure")
        .expect("reported");
    assert!(
        matches!(credit.finding_exception, ExceptionOutcome::NotConfigured),
        "the control: a departure nobody excepted stays live"
    );
}

/// A host hardened to CIS or STIG also sets `minclass = 4` and
/// `maxclassrepeat = 4`, and either one refuses every passphrase made of
/// words. Under the NIST policy both are reported, as Low findings that fail
/// no framework the host meets, and `apply` switches them off with the policy
/// named on the write. Under the classic policy neither is read, as before.
#[tokio::test]
async fn the_nist_policy_switches_off_minclass_and_maxclassrepeat_on_a_hardened_host() {
    // login.defs is registered for a backup too, so the apply below does not
    // depend on every login.defs check passing on this host: only pwquality
    // is this test's subject.
    let hardened_host = || {
        with_backup_cp(
            with_backup_cp(
                nist_pam_executor().with_file(
                    "/etc/security/pwquality.conf",
                    "minlen = 15\ndcredit = 0\nucredit = 0\nlcredit = 0\nocredit = 0\n\
                     maxrepeat = 3\nminclass = 4\nmaxclassrepeat = 4\n",
                ),
                "/etc/security/pwquality.conf",
            ),
            "/etc/login.defs",
        )
    };
    let plugin = PamHardeningPlugin::new();

    let scan = plugin
        .scan(
            &Context::with_executor(Arc::new(hardened_host())),
            &nist_config(),
        )
        .await
        .expect("scan runs");
    for id in ["pam-minclass", "pam-maxclassrepeat"] {
        let finding = scan
            .scan_findings
            .iter()
            .find(|f| f.finding_id == id)
            .unwrap_or_else(|| panic!("{id} missing: {:?}", finding_ids(&scan.scan_findings)));
        assert_eq!(finding.finding_current_value, "4");
        assert_eq!(finding.finding_recommended_value, "0");
        assert_eq!(finding.finding_severity, Severity::Low);
        assert!(
            finding
                .finding_compliance
                .iter()
                .all(|m| POLICY_AGNOSTIC.contains(&m.compliance_framework)),
            "{id}: keeping what CIS and STIG ask for must not fail them"
        );
    }

    let executor = Arc::new(hardened_host());
    let mut ctx = Context::with_executor(executor.clone());
    let result = plugin
        .apply(&mut ctx, &nist_config())
        .await
        .expect("apply runs");
    assert!(result.apply_success, "changes: {:?}", result.apply_changes);
    let pwquality = written_content(&executor, "/etc/security/pwquality.conf")
        .expect("pwquality.conf is rewritten");
    assert!(
        pwquality.contains("minclass = 0") && pwquality.contains("maxclassrepeat = 0"),
        "{pwquality}"
    );
    for name in ["minclass", "maxclassrepeat"] {
        let line = result
            .apply_changes
            .iter()
            .find(|c| c.change_description.starts_with(&format!("Set {name} = 0")))
            .unwrap_or_else(|| panic!("no change for {name}: {:?}", result.apply_changes));
        assert!(
            line.change_description
                .ends_with("(nist-800-63b password policy: no composition rules)"),
            "{}",
            line.change_description
        );
    }

    // The classic policy never managed either option, and still does not.
    let benchmark = plugin
        .scan(
            &Context::with_executor(Arc::new(hardened_host())),
            &PluginConfig::default(),
        )
        .await
        .expect("scan runs");
    let ids = finding_ids(&benchmark.scan_findings);
    assert!(
        !ids.contains(&"pam-minclass") && !ids.contains(&"pam-maxclassrepeat"),
        "{ids:?}"
    );
}

/// A value that meets neither the NIST policy nor the benchmark gets one
/// finding, not a policy finding beside a departure that says `apply` will
/// leave the value alone. `PASS_MAX_DAYS 0`, which expires every password at
/// once, keeps the benchmark's Medium rather than the policy's Low, and so does
/// a positive credit, which lets a password be shorter than the minimum.
/// Repairing either is a tightening, so the write carries no relaxation note.
#[tokio::test]
async fn a_value_that_meets_neither_policy_is_one_finding_and_its_repair_is_no_relaxation() {
    let broken_host = || {
        with_backup_cp(
            with_backup_cp(
                nist_pam_executor()
                    .with_file(
                        "/etc/security/pwquality.conf",
                        &nist_pwquality("").replace("dcredit = 0", "dcredit = 2"),
                    )
                    .with_file(
                        "/etc/login.defs",
                        &login_defs_with_max_days("PASS_MAX_DAYS 0\n"),
                    ),
                "/etc/login.defs",
            ),
            "/etc/security/pwquality.conf",
        )
    };
    let plugin = PamHardeningPlugin::new();

    let scan = plugin
        .scan(
            &Context::with_executor(Arc::new(broken_host())),
            &nist_config(),
        )
        .await
        .expect("scan runs");
    let ids = finding_ids(&scan.scan_findings);
    assert!(
        !ids.contains(&"pam-PASS_MAX_DAYS-policy-departure")
            && !ids.contains(&"pam-dcredit-policy-departure"),
        "a departure would say apply leaves the value alone: {ids:?}"
    );
    for id in ["pam-PASS_MAX_DAYS", "pam-dcredit"] {
        let finding = scan
            .scan_findings
            .iter()
            .find(|f| f.finding_id == id)
            .unwrap_or_else(|| panic!("{id} missing: {ids:?}"));
        assert_eq!(finding.finding_severity, Severity::Medium, "{id}");
        assert!(
            finding.finding_title.contains("neither"),
            "{id}: {}",
            finding.finding_title
        );
        for framework in [ComplianceFramework::STIG, ComplianceFramework::HIPAA] {
            assert!(
                finding
                    .finding_compliance
                    .iter()
                    .any(|m| m.compliance_framework == framework),
                "{id} meets neither rule, so it fails {framework:?} too"
            );
        }
    }

    let executor = Arc::new(broken_host());
    let mut ctx = Context::with_executor(executor.clone());
    let result = plugin
        .apply(&mut ctx, &nist_config())
        .await
        .expect("apply runs");
    assert!(result.apply_success, "changes: {:?}", result.apply_changes);
    assert!(
        written_content(&executor, "/etc/login.defs")
            .is_some_and(|content| content.contains("PASS_MAX_DAYS 99999")),
        "{:?}",
        result.apply_changes
    );
    assert!(
        written_content(&executor, "/etc/security/pwquality.conf")
            .is_some_and(|content| content.contains("dcredit = 0")),
        "{:?}",
        result.apply_changes
    );
    for name in ["PASS_MAX_DAYS", "dcredit"] {
        let line = result
            .apply_changes
            .iter()
            .find(|c| c.change_description.starts_with(&format!("Set {name} = ")))
            .unwrap_or_else(|| panic!("no change for {name}: {:?}", result.apply_changes));
        assert!(
            !line.change_description.contains("password policy"),
            "a repair is not a relaxation: {}",
            line.change_description
        );
    }
}

/// An unset maximum age already means no expiry, which is what the NIST policy
/// wants, so it is one Low finding asking for the value to be written down.
/// It fails the CIS, STIG and PCI DSS controls, because the benchmark rule is
/// not met either, and no NIST-derived control, because the behaviour is the
/// one they accept.
#[tokio::test]
async fn an_unset_maximum_age_under_the_nist_policy_is_one_low_finding() {
    let executor = nist_pam_executor().with_file("/etc/login.defs", &login_defs_with_max_days(""));
    let scan = PamHardeningPlugin::new()
        .scan(&Context::with_executor(Arc::new(executor)), &nist_config())
        .await
        .expect("scan runs");

    let ids = finding_ids(&scan.scan_findings);
    assert!(
        !ids.contains(&"pam-PASS_MAX_DAYS-policy-departure"),
        "{ids:?}"
    );
    let finding = scan
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-PASS_MAX_DAYS")
        .unwrap_or_else(|| panic!("an unset maximum age is reported: {ids:?}"));
    assert_eq!(finding.finding_severity, Severity::Low);
    assert_eq!(finding.finding_current_value, "not set");
    assert!(
        finding
            .finding_compliance
            .iter()
            .any(|m| m.compliance_framework == ComplianceFramework::STIG)
    );
    assert!(
        finding
            .finding_compliance
            .iter()
            .all(|m| !NIST_DERIVED.contains(&m.compliance_framework)),
        "{:?}",
        finding.finding_compliance
    );
}

/// A stock pwquality.conf sets no credit at all, and libpwquality's default
/// for each is 0, which is exactly what the NIST policy asks. Each credit is
/// one Low finding asking for the value to be written down, failing the CIS,
/// STIG and PCI DSS controls the benchmark rule maps to and none of the
/// NIST-derived ones (#190, control round 2). The length row, whose unset
/// default of 8 is genuinely short of 15, still fails those as before.
#[tokio::test]
async fn an_unset_credit_under_the_nist_policy_fails_no_nist_derived_control() {
    let executor = nist_pam_executor().with_file(
        "/etc/security/pwquality.conf",
        "minlen = 15\nmaxrepeat = 3\nminclass = 0\nmaxclassrepeat = 0\n",
    );
    let scan = PamHardeningPlugin::new()
        .scan(&Context::with_executor(Arc::new(executor)), &nist_config())
        .await
        .expect("scan runs");

    let ids = finding_ids(&scan.scan_findings);
    assert_eq!(
        ids,
        vec![
            "pam-PASS_MAX_DAYS-policy-departure",
            "pam-dcredit",
            "pam-lcredit",
            "pam-ocredit",
            "pam-ucredit",
        ],
        "one finding per unset credit, and no departure beside it"
    );
    for credit in ["pam-dcredit", "pam-ucredit", "pam-lcredit", "pam-ocredit"] {
        let finding = scan
            .scan_findings
            .iter()
            .find(|f| f.finding_id == credit)
            .unwrap_or_else(|| panic!("{credit} missing: {ids:?}"));
        assert_eq!(finding.finding_severity, Severity::Low, "{credit}");
        assert_eq!(finding.finding_current_value, "not set", "{credit}");
        assert!(
            finding
                .finding_compliance
                .iter()
                .any(|m| m.compliance_framework == ComplianceFramework::STIG),
            "{credit}: the benchmark rule is not met, so STIG still fails"
        );
        assert!(
            finding
                .finding_compliance
                .iter()
                .all(|m| !NIST_DERIVED.contains(&m.compliance_framework)),
            "{credit}: {:?}",
            finding.finding_compliance
        );
    }

    // The control: an unset minimum length is libpwquality's 8, short of the
    // 15 the policy asks, so it fails the NIST-derived controls as it should.
    let minlen = PamHardeningPlugin::new()
        .scan(
            &Context::with_executor(Arc::new(nist_pam_executor().with_file(
                "/etc/security/pwquality.conf",
                &nist_pwquality("").replace("minlen = 15\n", ""),
            ))),
            &nist_config(),
        )
        .await
        .expect("scan runs");
    let finding = minlen
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-minlen")
        .unwrap_or_else(|| panic!("{:?}", finding_ids(&minlen.scan_findings)));
    assert!(
        finding
            .finding_compliance
            .iter()
            .any(|m| m.compliance_framework == ComplianceFramework::NIST),
        "{:?}",
        finding.finding_compliance
    );
}

/// libpwquality treats a negative `minclass` or `maxclassrepeat` as off,
/// exactly as it treats 0, so under the NIST policy neither is a finding, the
/// dry run counts it as compliant and `apply` labels nothing as a relaxation,
/// while a positive value still is a finding (#190, control round 2). `apply`
/// does spell the value `0`, as every tie in a clamp is written in this tool's
/// own spelling, which changes nothing libpwquality does.
#[tokio::test]
async fn a_negative_class_rule_is_already_off_under_the_nist_policy() {
    let off_host = || {
        with_backup_cp(
            with_backup_cp(
                nist_pam_executor().with_file(
                    "/etc/security/pwquality.conf",
                    &nist_pwquality("")
                        .replace("minclass = 0", "minclass = -1")
                        .replace("maxclassrepeat = 0", "maxclassrepeat = -2"),
                ),
                "/etc/security/pwquality.conf",
            ),
            "/etc/login.defs",
        )
    };
    let plugin = PamHardeningPlugin::new();

    let scan = plugin
        .scan(
            &Context::with_executor(Arc::new(off_host())),
            &nist_config(),
        )
        .await
        .expect("scan runs");
    let ids = finding_ids(&scan.scan_findings);
    assert!(
        !ids.contains(&"pam-minclass") && !ids.contains(&"pam-maxclassrepeat"),
        "{ids:?}"
    );

    let executor = Arc::new(off_host());
    let mut ctx = Context::with_executor(executor.clone());
    let result = plugin
        .apply(&mut ctx, &nist_config())
        .await
        .expect("apply runs");
    assert!(result.apply_success, "changes: {:?}", result.apply_changes);
    assert!(
        result
            .apply_changes
            .iter()
            .all(|c| !c.change_description.contains("password policy")),
        "off written as off relaxes nothing: {:?}",
        result.apply_changes
    );

    let report = plugin
        .validate(
            &Context::with_executor(Arc::new(off_host())),
            &nist_config(),
        )
        .await
        .expect("validate runs");
    assert!(
        report
            .validation_report_estimated_changes
            .iter()
            .all(|c| !c.contains("minclass") && !c.contains("maxclassrepeat")),
        "{:?}",
        report.validation_report_estimated_changes
    );

    // The control: a positive value imposes the check and is still reported.
    let on = plugin
        .scan(
            &Context::with_executor(Arc::new(nist_pam_executor().with_file(
                "/etc/security/pwquality.conf",
                &nist_pwquality("").replace("minclass = 0", "minclass = 1"),
            ))),
            &nist_config(),
        )
        .await
        .expect("scan runs");
    assert!(
        finding_ids(&on.scan_findings).contains(&"pam-minclass"),
        "{:?}",
        finding_ids(&on.scan_findings)
    );
}

/// A stack that does not load pam_pwquality enforces no character-class rule
/// at all, which is what the rows that only switch checks off ask for, so the
/// missing module is reported against the length row and not against them.
#[tokio::test]
async fn a_missing_pam_pwquality_is_not_reported_against_rows_that_only_switch_checks_off() {
    let executor =
        stack_without_pwquality().with_file("/etc/security/pwquality.conf", &nist_pwquality(""));
    let scan = PamHardeningPlugin::new()
        .scan(&Context::with_executor(Arc::new(executor)), &nist_config())
        .await
        .expect("scan runs");

    let minlen = scan
        .scan_findings
        .iter()
        .find(|f| f.finding_id == "pam-minlen")
        .unwrap_or_else(|| {
            panic!(
                "the length row reports the missing module: {:?}",
                finding_ids(&scan.scan_findings)
            )
        });
    assert_eq!(minlen.finding_current_value, "not enforced");
    let ids = finding_ids(&scan.scan_findings);
    assert!(
        !ids.contains(&"pam-minclass") && !ids.contains(&"pam-maxclassrepeat"),
        "{ids:?}"
    );
}

/// PAM modules and login.defs are read afresh at every authentication or
/// password change, so a file's verdict holds for the running host and the
/// next boot alike.
#[tokio::test]
async fn every_pam_finding_holds_for_both_states() {
    let ctx = Context::with_executor(Arc::new(insecure_pam_executor()));
    let plugin = PamHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();

    assert!(!result.scan_findings.is_empty(), "the fixture is insecure");
    for finding in &result.scan_findings {
        assert_eq!(
            finding.finding_state_source,
            StateSource::Both,
            "{}",
            finding.finding_id
        );
    }
    assert_eq!(plugin.metadata().plugin_reads, StateSource::Both);
}

/// The secure fixture's pwquality.conf with `line` appended.
fn pwquality_with(line: &str) -> String {
    format!(
        "minlen = 14\ndcredit = -1\nucredit = -1\nlcredit = -1\nocredit = -1\n\
         maxrepeat = 3\n{line}\n"
    )
}

/// libpwquality, pam_faillock and most shadow builds keep the last definition
/// of a key, so a compliant line with a weaker one below it is a weak host.
/// Reading the first line reported each of these as a pass. libpwquality also
/// ignores the case of a name, so `MINLEN` is a definition of `minlen`.
#[tokio::test]
async fn scan_reports_a_weak_definition_below_a_compliant_one() {
    let max_days = login_defs_with_max_days("PASS_MAX_DAYS 90\nPASS_MAX_DAYS 99999\n");
    for (path, content, id, current) in [
        ("/etc/login.defs", max_days, "pam-PASS_MAX_DAYS", "99999"),
        (
            "/etc/security/pwquality.conf",
            pwquality_with("minlen = 6"),
            "pam-minlen",
            "6",
        ),
        (
            "/etc/security/pwquality.conf",
            pwquality_with("minlen 6"),
            "pam-minlen",
            "6",
        ),
        (
            "/etc/security/pwquality.conf",
            pwquality_with("MINLEN = 6"),
            "pam-minlen",
            "6",
        ),
        (
            "/etc/security/faillock.conf",
            "deny = 3\ndeny = 10\n".to_string(),
            "pam-deny",
            "10",
        ),
    ] {
        let executor = secure_pam_executor().with_file(path, content.as_str());
        let ctx = Context::with_executor(Arc::new(executor));

        let result = PamHardeningPlugin::new()
            .scan(&ctx, &PluginConfig::default())
            .await
            .unwrap();

        assert_eq!(finding_ids(&result.scan_findings), [id], "{content}");
        assert_eq!(
            result.scan_findings[0].finding_current_value, current,
            "{content}"
        );
    }
}

/// The other order: The value in force is the strong one, so there is nothing
/// to report. login.defs is not here, because a shadow built with libeconf
/// obeys the weak first line.
#[tokio::test]
async fn scan_passes_a_strong_definition_below_a_weak_one() {
    let executor = secure_pam_executor()
        .with_file(
            "/etc/security/pwquality.conf",
            format!("minlen = 6\n{}", pwquality_with("")).as_str(),
        )
        .with_file("/etc/security/faillock.conf", "deny = 10\ndeny = 3\n");
    let ctx = Context::with_executor(Arc::new(executor));

    let result = PamHardeningPlugin::new()
        .scan(&ctx, &PluginConfig::default())
        .await
        .unwrap();

    assert!(
        result.scan_findings.is_empty(),
        "{:?}",
        finding_ids(&result.scan_findings)
    );
}

/// login.defs takes `NAME VALUE` and compares the name with case, and which of
/// two definitions counts depends on how shadow was built. A build with
/// libeconf also adds a line without a space to the entry above it, and every
/// build reads a leading zero as octal. Each file here leaves some shadow
/// without the 90-day limit, so none of them may pass, and the dry run must
/// preview the write that repairs it.
#[tokio::test]
async fn scan_and_validate_judge_login_defs_the_way_shadow_reads_it() {
    for (lines, current, preview) in [
        (
            "PASS_MAX_DAYS 99999\nPASS_MAX_DAYS = 90\n",
            "= 90",
            "PASS_MAX_DAYS will change: = 90 -> 90",
        ),
        (
            "PASS_MAX_DAYS 99999\nPASS_MAX_DAYS=90\n",
            "99999 joined with the line below",
            "PASS_MAX_DAYS will change: 99999 joined with the line below -> 90",
        ),
        (
            "PASS_MAX_DAYS 90\nPASS_MAX_DAYS=60\n",
            "90 joined with the line below",
            "PASS_MAX_DAYS will change: 90 joined with the line below -> 90",
        ),
        (
            "PASS_MAX_DAYS 90\nUMASK=022\n",
            "90 joined with the line below",
            "PASS_MAX_DAYS will change: 90 joined with the line below -> 90",
        ),
        (
            "PASS_MAX_DAYS 090\n",
            "090",
            "PASS_MAX_DAYS will change: 090 -> 90",
        ),
        (
            "PASS_MAX_DAYS 0x5B\n",
            "0x5B",
            "PASS_MAX_DAYS will change: 0x5B -> 90",
        ),
        (
            "PASS_MAX_DAYS\nPASS_MAX_DAYS 30\n",
            "not set",
            "Set PASS_MAX_DAYS = 30 (currently not set)",
        ),
        (
            "PASS_MAX_DAYS 99999\nPASS_MAX_DAYS 90\n",
            "99999",
            "PASS_MAX_DAYS will change: 99999 -> 90",
        ),
        (
            "PASS_MAX_DAYS 99999\nPASS_MAX_DAYS 30\n",
            "99999",
            "PASS_MAX_DAYS will change: 99999 -> 30",
        ),
        (
            "PASS_MAX_DAYS = 90\n",
            "= 90",
            "PASS_MAX_DAYS will change: = 90 -> 90",
        ),
        (
            "PASS_MAX_DAYS=90\n",
            "not set",
            "Set PASS_MAX_DAYS = 90 (currently not set)",
        ),
        (
            "pass_max_days 90\n",
            "not set",
            "Set PASS_MAX_DAYS = 90 (currently not set)",
        ),
    ] {
        let executor = secure_pam_executor()
            .with_file("/etc/login.defs", login_defs_with_max_days(lines).as_str());
        let ctx = Context::with_executor(Arc::new(executor));
        let plugin = PamHardeningPlugin::new();

        let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();
        assert_eq!(
            finding_ids(&result.scan_findings),
            ["pam-PASS_MAX_DAYS"],
            "{lines}"
        );
        assert_eq!(
            result.scan_findings[0].finding_current_value, current,
            "{lines}"
        );

        let report = plugin
            .validate(&ctx, &PluginConfig::default())
            .await
            .unwrap();
        assert_eq!(
            report.validation_report_estimated_changes,
            [preview],
            "{lines}"
        );
    }
}

/// shadow reads the ageing keys into a C `int` and rejects a larger number, so
/// each of these leaves its default in force: No minimum age and no warning.
#[tokio::test]
async fn an_ageing_value_too_large_for_shadow_is_not_a_pass() {
    const LOGIN_DEFS: &str = "/etc/login.defs";
    let secure = login_defs_with_max_days("PASS_MAX_DAYS 90\n");
    for (good, id) in [
        ("PASS_MIN_DAYS 1\n", "pam-PASS_MIN_DAYS"),
        ("PASS_WARN_AGE 7\n", "pam-PASS_WARN_AGE"),
    ] {
        let (name, _) = good.split_once(' ').expect("the line has a value");
        let too_large = secure.replace(good, &format!("{name} 3000000000\n"));
        let executor = secure_pam_executor().with_file(LOGIN_DEFS, too_large.as_str());
        let executor = Arc::new(with_backup_cp(executor, LOGIN_DEFS));
        let mut ctx = Context::with_executor(executor.clone());
        let plugin = PamHardeningPlugin::new();

        let result = plugin.scan(&ctx, &PluginConfig::default()).await.unwrap();
        assert_eq!(finding_ids(&result.scan_findings), [id]);
        assert_eq!(result.scan_findings[0].finding_current_value, "3000000000");

        let applied = plugin
            .apply(&mut ctx, &PluginConfig::default())
            .await
            .unwrap();
        assert!(applied.apply_success, "{:?}", applied.apply_changes);
        assert_eq!(executor.files()[Path::new(LOGIN_DEFS)], secure);
    }
}

/// One definition is left, so it takes the stricter of the two: The shadow that
/// obeyed the 30 must not be given 90. A lowercase name is not a definition, so
/// that line is not this tool's to touch. Octal 036 is 30 days to shadow, so a
/// write of 36 or 90 would loosen it. The scan afterwards has nothing left.
#[tokio::test]
async fn apply_keeps_the_stricter_login_defs_line_and_ignores_another_case() {
    const LOGIN_DEFS: &str = "/etc/login.defs";
    for (lines, expected) in [
        (
            "PASS_MAX_DAYS 99999\nPASS_MAX_DAYS 30\n",
            "PASS_MAX_DAYS 30\n",
        ),
        (
            "PASS_MAX_DAYS 30\nPASS_MAX_DAYS 99999\n",
            "PASS_MAX_DAYS 30\n",
        ),
        (
            "pass_max_days 5\nPASS_MAX_DAYS 99999\n",
            "pass_max_days 5\nPASS_MAX_DAYS 90\n",
        ),
        ("PASS_MAX_DAYS 090\n", "PASS_MAX_DAYS 90\n"),
        (
            "PASS_MAX_DAYS 036\nPASS_MAX_DAYS 99999\n",
            "PASS_MAX_DAYS 30\n",
        ),
        (
            "PASS_MAX_DAYS 90\nUMASK=022\n",
            "PASS_MAX_DAYS 90\n# The line below is not part of PASS_MAX_DAYS\nUMASK=022\n",
        ),
    ] {
        let executor =
            secure_pam_executor().with_file(LOGIN_DEFS, login_defs_with_max_days(lines).as_str());
        let executor = Arc::new(with_backup_cp(executor, LOGIN_DEFS));
        let mut ctx = Context::with_executor(executor.clone());

        let result = PamHardeningPlugin::new()
            .apply(&mut ctx, &PluginConfig::default())
            .await
            .unwrap();

        assert!(result.apply_success, "{:?}", result.apply_changes);
        assert_eq!(
            executor.files()[Path::new(LOGIN_DEFS)],
            login_defs_with_max_days(expected),
            "{lines}"
        );

        let after = PamHardeningPlugin::new()
            .scan(&ctx, &PluginConfig::default())
            .await
            .unwrap();
        assert!(
            after.scan_findings.is_empty(),
            "{lines}: {:?}",
            finding_ids(&after.scan_findings)
        );
    }
}

/// pam_pwhistory stops at the first line naming the key, unlike the others, so
/// a strong line below a weak one changes nothing on the host.
#[tokio::test]
async fn scan_judges_pwhistory_by_its_first_definition() {
    for (content, expected) in [
        ("remember = 2\nremember = 10\n", vec!["pam-remember"]),
        ("remember = 10\nremember = 2\n", vec![]),
        ("Remember = 2\nremember = 10\n", vec!["pam-remember"]),
        ("remember\nremember = 10\n", vec!["pam-remember"]),
    ] {
        let executor = secure_pam_executor().with_file("/etc/security/pwhistory.conf", content);
        let ctx = Context::with_executor(Arc::new(executor));

        let result = PamHardeningPlugin::new()
            .scan(&ctx, &PluginConfig::default())
            .await
            .unwrap();

        assert_eq!(finding_ids(&result.scan_findings), expected, "{content}");
    }
}

/// pam_pwhistory ignores the case of a key and stops at a line with no value,
/// so apply must not leave either kind above the line it writes.
#[tokio::test]
async fn apply_leaves_one_pwhistory_line_whatever_case_or_value_it_had() {
    const CONF: &str = "/etc/security/pwhistory.conf";
    for content in ["Remember = 2\nremember = 10\n", "remember\nremember = 10\n"] {
        let executor = with_backup_cp(secure_pam_executor().with_file(CONF, content), CONF);
        let executor = Arc::new(executor);
        let mut ctx = Context::with_executor(executor.clone());
        let plugin = PamHardeningPlugin::new();

        let first = plugin
            .apply(&mut ctx, &PluginConfig::default())
            .await
            .unwrap();
        assert!(first.apply_success, "{:?}", first.apply_changes);
        assert_eq!(executor.files()[Path::new(CONF)], "remember = 5\n");

        let second = plugin
            .apply(&mut ctx, &PluginConfig::default())
            .await
            .unwrap();
        assert_eq!(second.applied_change_count(), 0, "{content}");
    }
}

/// `pam_unix` obeys a hashing key in another case or with no value where shadow
/// passes over it, so apply must rewrite the file although shadow's line is
/// already right. The name alone would also join the entry above it in a
/// libeconf build, so apply puts a comment between the two.
#[tokio::test]
async fn apply_replaces_a_hashing_line_only_pam_unix_obeys() {
    const LOGIN_DEFS: &str = "/etc/login.defs";
    for (above, comment) in [
        ("encrypt_method MD5", ""),
        (
            "ENCRYPT_METHOD",
            "# The line below is not part of PASS_WARN_AGE\n",
        ),
    ] {
        let content = SECURE_LOGIN_DEFS.replace(
            "ENCRYPT_METHOD SHA512",
            &format!("{above}\nENCRYPT_METHOD SHA512"),
        );
        let executor = secure_pam_executor()
            .with_file(LOGIN_DEFS, &content)
            .with_file(
                "/etc/pam.d/common-password",
                "password required pam_unix.so\n\
                 password required pam_pwquality.so\n\
                 password required pam_pwhistory.so\n",
            );
        let executor = Arc::new(with_backup_cp(executor, LOGIN_DEFS));
        let mut ctx = Context::with_executor(executor.clone());

        let result = PamHardeningPlugin::new()
            .apply(&mut ctx, &PluginConfig::default())
            .await
            .unwrap();

        assert_eq!(
            executor.files()[Path::new(LOGIN_DEFS)],
            SECURE_LOGIN_DEFS.replace(
                "ENCRYPT_METHOD SHA512",
                &format!("{comment}ENCRYPT_METHOD SHA512")
            ),
            "{above}: {:?}",
            result.apply_changes
        );
    }
}

/// Apply must see the weaker later line, leave exactly one definition of each
/// key, and then have nothing left to do.
#[tokio::test]
async fn apply_collapses_a_weak_later_definition_and_then_settles() {
    let files = [
        (
            "/etc/login.defs",
            login_defs_with_max_days("PASS_MAX_DAYS 90\nPASS_MAX_DAYS 99999\n"),
            "PASS_MAX_DAYS 90",
        ),
        (
            "/etc/security/pwquality.conf",
            pwquality_with("MINLEN = 6\nminlen = 6"),
            "minlen = 14",
        ),
        (
            "/etc/security/faillock.conf",
            "deny = 3\ndeny = 10\n".to_string(),
            "deny = 5",
        ),
    ];
    let mut executor = secure_pam_executor();
    for (path, content, _) in &files {
        executor = with_backup_cp(executor.with_file(path, content.as_str()), path);
    }
    let executor = Arc::new(executor);
    let mut ctx = Context::with_executor(executor.clone());
    let plugin = PamHardeningPlugin::new();

    let first = plugin
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .unwrap();
    assert!(first.apply_success, "{:?}", first.apply_changes);

    let after_first = executor.files();
    for (path, _, expected) in &files {
        let written = &after_first[Path::new(path)];
        let key = expected.split_whitespace().next().unwrap();
        let live: Vec<&str> = written
            .lines()
            .filter(|line| {
                line.split_whitespace()
                    .next()
                    .is_some_and(|name| name.eq_ignore_ascii_case(key))
            })
            .collect();
        assert_eq!(live, [*expected], "{path}:\n{written}");
    }

    let writes = executor.log().files_written.len();
    let second = plugin
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .unwrap();
    assert!(second.apply_success, "{:?}", second.apply_changes);
    assert_eq!(second.applied_change_count(), 0);
    assert_eq!(
        executor.log().files_written.len(),
        writes,
        "a second apply must write nothing"
    );
}

/// The dry run reads the same line apply does.
#[tokio::test]
async fn validate_previews_the_change_a_weak_later_definition_needs() {
    let executor = secure_pam_executor().with_file(
        "/etc/security/pwquality.conf",
        pwquality_with("minlen = 6").as_str(),
    );
    let ctx = Context::with_executor(Arc::new(executor));

    let report = PamHardeningPlugin::new()
        .validate(&ctx, &PluginConfig::default())
        .await
        .unwrap();

    assert_eq!(
        report.validation_report_estimated_changes,
        ["minlen will change: 6 -> 14"]
    );
}
