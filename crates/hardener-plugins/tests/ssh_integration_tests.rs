//! SSH Integration Tests for Plugins.
//!
//! These tests verify that plugins work correctly when executed over SSH.
//!
//! # Running These Tests
//!
//! These tests require an accessible SSH host. They are marked `#[ignore]`
//! by default and must be run explicitly.
//!
//! ## Using Docker (recommended)
//!
//! ```bash
//! # Start an SSH-enabled container
//! docker run -d --name hardener-ssh-test \
//!     -p 2222:22 \
//!     -e SSH_USERS="testuser:testpass" \
//!     -e SUDO_ACCESS="testuser" \
//!     panubo/sshd:latest
//!
//! # Run tests
//! SSH_TEST_HOST=localhost \
//! SSH_TEST_PORT=2222 \
//! SSH_TEST_USER=testuser \
//!     cargo test -p hardener-plugins --test ssh_integration_tests -- --ignored
//!
//! # Cleanup
//! docker stop hardener-ssh-test && docker rm hardener-ssh-test
//! ```
//!
//! ## Using a real host
//!
//! ```bash
//! SSH_TEST_HOST=myserver.example.com \
//! SSH_TEST_USER=admin \
//! SSH_TEST_KEY=~/.ssh/id_ed25519 \
//!     cargo test -p hardener-plugins --test ssh_integration_tests -- --ignored
//! ```

mod common;

use common::{apply_context, test_checkpoint_manager};
use hardener_core::{
    Context, PluginConfig, SystemExecutor,
    executor::ssh::{SshConfig, SshExecutor},
    plugin::HardeningPlugin,
};
use hardener_plugins::{KernelHardeningPlugin, ServicesHardeningPlugin, SshHardeningPlugin};
use std::env;
use std::sync::Arc;
use std::time::Duration;

/// Get SSH configuration from environment variables.
fn get_ssh_config() -> Option<SshConfig> {
    let host = env::var("SSH_TEST_HOST").ok()?;

    Some(SshConfig {
        host,
        port: env::var("SSH_TEST_PORT")
            .ok()
            .and_then(|p| p.parse().ok())
            .unwrap_or(22),
        user: env::var("SSH_TEST_USER").ok(),
        identity_file: env::var("SSH_TEST_KEY").ok(),
        connect_timeout: Duration::from_secs(15),
        // Note: known_hosts stays as default (Strict) for security
        ..Default::default()
    })
}

/// Helper to create a Context with SSH executor.
async fn create_ssh_context() -> Context {
    let config = get_ssh_config().expect("SSH_TEST_HOST environment variable required");
    let executor = SshExecutor::connect(config)
        .await
        .expect("Failed to connect via SSH");

    Context::with_executor(Arc::new(executor))
}

// =============================================================================
// KERNEL PLUGIN OVER SSH
// =============================================================================

#[tokio::test]
#[ignore = "Requires SSH_TEST_HOST environment variable"]
async fn test_kernel_plugin_scan_over_ssh() {
    let ctx = create_ssh_context().await;
    let plugin = KernelHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await;

    assert!(
        result.is_ok(),
        "Kernel scan should succeed: {:?}",
        result.err()
    );

    let scan_result = result.unwrap();
    assert!(scan_result.scan_success, "Scan should report success");
    assert!(
        scan_result.scan_duration_us > 0,
        "Duration should be recorded"
    );
}

#[tokio::test]
#[ignore = "Requires SSH_TEST_HOST environment variable"]
async fn test_kernel_plugin_validate_over_ssh() {
    let ctx = create_ssh_context().await;
    let plugin = KernelHardeningPlugin::new();
    let config = hardener_core::PluginConfig::default();

    let result = plugin.validate(&ctx, &config).await;

    assert!(
        result.is_ok(),
        "Kernel validate should succeed: {:?}",
        result.err()
    );

    let report = result.unwrap();
    assert!(!report.validation_report_plugin_id.as_str().is_empty());
}

// =============================================================================
// SSH PLUGIN OVER SSH (meta!)
// =============================================================================

#[tokio::test]
#[ignore = "Requires SSH_TEST_HOST environment variable"]
async fn test_ssh_plugin_scan_over_ssh() {
    let ctx = create_ssh_context().await;
    let plugin = SshHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await;

    assert!(
        result.is_ok(),
        "SSH plugin scan should succeed: {:?}",
        result.err()
    );

    let scan_result = result.unwrap();
    // Note: scan might fail if sshd_config doesn't exist on target
    // That's okay - we're testing the remote execution path

    // Scan might fail if sshd_config doesn't exist on target - that's OK
    assert_eq!(scan_result.scan_plugin_id.as_str(), "ssh-hardening");
}

// =============================================================================
// SERVICES PLUGIN OVER SSH
// =============================================================================

#[tokio::test]
#[ignore = "Requires SSH_TEST_HOST environment variable"]
async fn test_services_plugin_scan_over_ssh() {
    let ctx = create_ssh_context().await;
    let plugin = ServicesHardeningPlugin::new();

    let result = plugin.scan(&ctx, &PluginConfig::default()).await;

    assert!(
        result.is_ok(),
        "Services scan should succeed: {:?}",
        result.err()
    );

    let scan_result = result.unwrap();
    assert!(scan_result.scan_success, "Scan should report success");
}

#[tokio::test]
#[ignore = "Requires SSH_TEST_HOST environment variable"]
async fn test_services_plugin_validate_over_ssh() {
    let ctx = create_ssh_context().await;
    let plugin = ServicesHardeningPlugin::new();
    let config = hardener_core::PluginConfig::default();

    let result = plugin.validate(&ctx, &config).await;

    assert!(
        result.is_ok(),
        "Services validate should succeed: {:?}",
        result.err()
    );

    let report = result.unwrap();
    assert!(!report.validation_report_plugin_id.as_str().is_empty());
}

// =============================================================================
// MULTI-PLUGIN WORKFLOW
// =============================================================================

#[tokio::test]
#[ignore = "Requires SSH_TEST_HOST environment variable"]
async fn test_multiple_plugins_sequential_over_ssh() {
    let ctx = create_ssh_context().await;

    let plugins: Vec<Box<dyn HardeningPlugin>> = vec![
        Box::new(KernelHardeningPlugin::new()),
        Box::new(ServicesHardeningPlugin::new()),
    ];
    // The count is asserted rather than assumed: every assertion below lives
    // inside the loop, so a list that lost an entry would still pass, and the
    // point of this test is that BOTH plugins survive one shared connection.
    assert_eq!(
        plugins.len(),
        2,
        "both plugins must run over the one context"
    );

    for plugin in &plugins {
        let metadata = plugin.metadata();

        let result = plugin.scan(&ctx, &PluginConfig::default()).await;
        assert!(
            result.is_ok(),
            "{} scan failed: {:?}",
            metadata.plugin_name,
            result.err()
        );

        let scan_result = result.unwrap();
        assert!(
            scan_result.scan_success,
            "{} scan should succeed",
            metadata.plugin_name
        );
    }
}

// =============================================================================
// ERROR HANDLING TESTS
// =============================================================================

#[tokio::test]
#[ignore = "Requires SSH_TEST_HOST environment variable"]
async fn test_executor_error_handling_over_ssh() {
    let ctx = create_ssh_context().await;

    // Try to read a file that definitely doesn't exist
    let result = ctx
        .executor()
        .read_file(std::path::Path::new(
            "/this/path/definitely/does/not/exist/anywhere",
        ))
        .await;

    assert!(result.is_err(), "Reading non-existent file should fail");

    // read_file_optional should return None instead of error
    let result = ctx
        .executor()
        .read_file_optional(std::path::Path::new(
            "/this/path/definitely/does/not/exist/anywhere",
        ))
        .await;

    assert!(result.is_ok(), "read_file_optional should succeed");
    assert!(
        result.unwrap().is_none(),
        "Should return None for missing file"
    );
}

#[tokio::test]
#[ignore = "Requires SSH_TEST_HOST environment variable"]
async fn test_command_not_found_over_ssh() {
    let ctx = create_ssh_context().await;

    let exists = ctx
        .executor()
        .command_exists("this_command_definitely_does_not_exist")
        .await;
    assert!(
        exists.is_ok(),
        "command_exists should not return error, got: {exists:?}"
    );
    assert!(!exists.unwrap(), "Non-existent command should return false");
}

// =============================================================================
// CONNECTION FAILURE TESTS
// =============================================================================

#[tokio::test]
async fn test_ssh_connection_failure() {
    // Try to connect to a host that doesn't exist
    let config = SshConfig {
        host: "192.0.2.1".to_string(), // TEST-NET-1, guaranteed not to route
        port: 22,
        user: Some("test".to_string()),
        connect_timeout: Duration::from_secs(2), // Short timeout
        ..Default::default()
    };

    let result = SshExecutor::connect(config).await;

    assert!(result.is_err(), "Connection to invalid host should fail");
}

#[tokio::test]
async fn test_ssh_connection_wrong_port() {
    let host = env::var("SSH_TEST_HOST").unwrap_or_else(|_| "localhost".to_string());

    let config = SshConfig {
        host,
        port: 65534, // Almost certainly not an SSH server
        user: Some("test".to_string()),
        connect_timeout: Duration::from_secs(2),
        ..Default::default()
    };

    let result = SshExecutor::connect(config).await;

    // Should fail - either connection refused or timeout
    assert!(result.is_err(), "Connection to wrong port should fail");
}

// =============================================================================
// CHECKPOINT / ROLLBACK INTEGRATION
// =============================================================================

/// Verifies that a remote `apply` captures a checkpoint through the SSH executor
/// and that `rollback` restores the original remote file byte-for-byte.
///
/// Requires a booted SSH container or host with `sshd` running and write
/// access to `/etc/ssh/sshd_config`. See the module-level doc for setup.
#[tokio::test]
#[ignore = "requires SSH_TEST_HOST (booted container)"]
async fn remote_apply_then_rollback_restores_remote_file() {
    let Some(ssh_cfg) = get_ssh_config() else {
        return;
    };

    let executor = std::sync::Arc::new(
        SshExecutor::connect(ssh_cfg)
            .await
            .expect("SSH connect failed"),
    );

    let manager = test_checkpoint_manager().await;
    let mut ctx = Context::with_executor_and_checkpoint(executor.clone(), manager);

    let path = std::path::Path::new("/etc/ssh/sshd_config");

    // Capture the remote file's content before any changes.
    let before = executor
        .read_file(path)
        .await
        .expect("read remote sshd_config before apply");

    // Apply the SSH hardening plugin: this writes the hardened sshd_config
    // and, because a CheckpointManager is present in the context, also
    // captures a checkpoint of the original file via the SSH executor.
    let plugin = SshHardeningPlugin::new();
    let config = hardener_core::PluginConfig::default();
    plugin
        .apply(&mut ctx, &config)
        .await
        .expect("SSH plugin apply failed");

    // The remote file must have changed after apply.
    let after = executor
        .read_file(path)
        .await
        .expect("read remote sshd_config after apply");
    assert_ne!(
        before, after,
        "apply must change the remote sshd_config; \
         if they are equal the plugin made no modifications"
    );

    // Retrieve the latest checkpoint (list is newest-first).
    let manager = ctx
        .checkpoint_manager()
        .expect("CheckpointManager must be present")
        .clone();

    let checkpoints = manager
        .list_checkpoints()
        .await
        .expect("list_checkpoints failed");
    let latest_id = checkpoints
        .first()
        .expect("at least one checkpoint must exist after apply")
        .checkpoint_id
        .clone();

    // Roll back through the SSH executor: writes must target the remote host.
    let result = manager
        .rollback(executor.as_ref(), &latest_id)
        .await
        .expect("rollback failed");
    assert!(
        result.rollback_success,
        "rollback reported failure: {:?}",
        result
            .rollback_files
            .iter()
            .filter(|f| !f.restore_success)
            .collect::<Vec<_>>()
    );

    // The remote file must now match the original content byte-for-byte.
    let restored = executor
        .read_file(path)
        .await
        .expect("read remote sshd_config after rollback");
    assert_eq!(
        before, restored,
        "rollback must restore the remote file to its original content"
    );
}

/// The first global line in `config` setting `keyword`, as the algorithm names
/// it lists. A plain line read, on purpose: The plugin's own resolver is part
/// of what the test below checks. sshd prints one lower-case `keyword value`
/// pair per line, so the same read serves `sshd -T`.
fn algorithms_set(config: &str, keyword: &str) -> Vec<String> {
    config
        .lines()
        .filter_map(|line| line.trim().split_once(char::is_whitespace))
        .find(|(name, _)| name.eq_ignore_ascii_case(keyword))
        .map(|(_, value)| value.trim().split(',').map(str::to_string).collect())
        .unwrap_or_default()
}

/// Runs a command on the host and returns what it printed, or its failure in
/// words, so a caller can put the host back before it panics.
async fn printed(executor: &SshExecutor, program: &str, args: &[&str]) -> Result<String, String> {
    match executor.execute_command(program, args).await {
        Ok(output) if output.success() => Ok(output.stdout),
        Ok(output) => Err(format!("{program} {args:?} failed: {}", output.stderr)),
        Err(e) => Err(format!("{program} {args:?} could not run: {e:#}")),
    }
}

/// The full crypto path against a real OpenSSH: The apply asks `ssh -Q` what
/// the host supports, writes the strong subset, and sshd must then report
/// exactly the lists that were written. The mock tests settle the selection;
/// only a real sshd can say that it accepts the names and that nothing read
/// earlier overrides them.
///
/// Needs a freshly created container, booted by `boot-ssh-test-container.sh`
/// with a root session, as `scripts/test/ssh-ignored-suite.sh` sets it up. It
/// has not been run yet. The files are rolled back before anything is
/// asserted, so the other applying test in this file still finds a host with
/// something to change, whichever of the two runs first.
///
/// `apply_success` is not asserted: The fixture's own drop-in holds
/// `MaxAuthTries` ahead of this tool's, which the apply rightly reports as a
/// failed change and which has nothing to do with the algorithms.
#[tokio::test]
#[ignore = "Requires SSH_TEST_HOST environment variable"]
async fn ssh_apply_writes_crypto_lists_the_real_sshd_accepts_and_uses() {
    let config = get_ssh_config().expect("SSH_TEST_HOST environment variable required");
    let executor = Arc::new(
        SshExecutor::connect(config)
            .await
            .expect("Failed to connect via SSH"),
    );
    let manager = test_checkpoint_manager().await;
    let mut ctx = Context::with_executor_and_checkpoint(executor.clone(), manager.clone());

    let applied = SshHardeningPlugin::new()
        .apply(&mut ctx, &PluginConfig::default())
        .await
        .expect("SSH plugin apply failed");

    // sshd reads the drop-in first, so it is searched first here too. It is
    // absent where nothing on the host overrides the main file.
    let mut written = String::new();
    for path in [
        "/etc/ssh/sshd_config.d/00-hardener.conf",
        "/etc/ssh/sshd_config",
    ] {
        if let Ok(Some(content)) = executor
            .read_file_optional(std::path::Path::new(path))
            .await
        {
            written.push_str(&content);
            written.push('\n');
        }
    }
    let effective = printed(&executor, "sshd", &["-T"]).await;
    let mut supported = Vec::new();
    for (keyword, query) in [
        ("KexAlgorithms", "kex"),
        ("Ciphers", "cipher"),
        ("MACs", "mac"),
    ] {
        supported.push((keyword, printed(&executor, "ssh", &["-Q", query]).await));
    }

    let checkpoint = applied
        .apply_checkpoint_id
        .clone()
        .expect("an apply that changed the host must record a checkpoint");
    let rollback = manager
        .rollback(
            executor.as_ref(),
            &hardener_state::CheckpointId::new(checkpoint),
        )
        .await
        .expect("rollback failed");
    assert!(
        rollback.rollback_success,
        "the rollback must restore every file: {:?}",
        rollback.rollback_files
    );

    let effective = effective.expect("sshd -T must accept the applied configuration");
    for (keyword, supported) in supported {
        let supported = supported.expect("ssh -Q must list what the host supports");
        let written = algorithms_set(&written, keyword);
        assert!(
            !written.is_empty(),
            "{keyword} must be written, changes: {:?}",
            applied.apply_changes
        );
        for name in &written {
            assert!(
                supported.lines().any(|line| line.trim() == name),
                "{keyword} names {name}, which this host's ssh -Q does not list"
            );
        }
        assert_eq!(
            algorithms_set(&effective, keyword),
            written,
            "sshd -T must report the {keyword} that were written"
        );
    }
}

// =============================================================================
// FIREWALL PLUGIN OVER SSH - the regression test for #92
// =============================================================================

/// The live regression test for issue #92, and the one thing in this branch a
/// mock cannot stand in for.
///
/// #92 was a remote apply locking the operator out of the host it was
/// hardening: `enable()` installed an input chain with `policy drop` and no
/// rules, before `apply_rules` added the accepts, so over SSH the drop policy
/// went live and severed the connection carrying the rest of the apply. The
/// baseline rule named "Allow SSH to prevent lockout" was never installed.
///
/// **A `MockExecutor` cannot sever its own transport.** It answers from a table
/// the test author wrote, so it will happily report success for a ruleset that
/// would have cut the wire. The only honest evidence is a real apply over a
/// real SSH connection, asserting the connection is still there afterwards, so
/// that is what this does.
///
/// Before the fix the red is a HANG, not a failure: the apply blocks until the
/// SSH timeout because the reply never arrives. To reproduce it, check out
/// `main`'s `crates/hardener-plugins/src/firewall/nftables.rs` alongside this
/// test.
///
/// # Running it
///
/// Needs root to bring the container up, and the fixture that makes nftables
/// the selected backend rather than ufw:
///
/// ```bash
/// sudo ./scripts/containers/nftables-fixture.sh hardener-test-debian
/// NFTABLES_LIVE_APPLY_HOST=10.242.117.2 \
/// SSH_TEST_USER=root SSH_TEST_KEY=~/.ssh/hardener_test_ed25519 \
///     cargo test -p hardener-plugins --test ssh_integration_tests -- --ignored \
///     the_remote_apply_keeps_the_connection_it_arrived_on
/// ```
///
/// **Gated on its own variable, deliberately.** Every other test in this file
/// scans or validates, or writes one file it restores; this one installs a
/// firewall with a default-drop policy. Sharing `SSH_TEST_HOST` with them would
/// mean anyone running the suite against a host they care about gets a firewall
/// applied to it. `NFTABLES_LIVE_APPLY_HOST` has to be set on purpose, and the
/// container address is the only value it is ever meant to hold.
#[tokio::test]
#[ignore = "Requires NFTABLES_LIVE_APPLY_HOST and a container from nftables-fixture.sh"]
async fn the_remote_apply_keeps_the_connection_it_arrived_on() {
    let host = match env::var("NFTABLES_LIVE_APPLY_HOST") {
        Ok(host) => host,
        Err(_) => panic!(
            "NFTABLES_LIVE_APPLY_HOST must name the fixture container. This test \
             applies a default-drop firewall to whatever it points at, so it \
             refuses to guess and never falls back to SSH_TEST_HOST."
        ),
    };

    let executor = Arc::new(
        SshExecutor::connect(SshConfig {
            host,
            port: env::var("SSH_TEST_PORT")
                .ok()
                .and_then(|port| port.parse().ok())
                .unwrap_or(22),
            user: env::var("SSH_TEST_USER").ok(),
            identity_file: env::var("SSH_TEST_KEY").ok(),
            connect_timeout: Duration::from_secs(15),
            ..Default::default()
        })
        .await
        .expect("SSH connect to the fixture container failed"),
    );
    let mut ctx = apply_context(executor.clone()).await;

    // The fixture asserts exactly one input hook before this runs, in its own
    // table, so nftables is the backend selection will choose and the reading
    // below is of nftables rather than of ufw driving iptables-nft.
    let before = executor
        .execute_command("nft", &["list", "ruleset"])
        .await
        .expect("reading the ruleset before the apply must succeed");
    assert!(
        before.stdout.contains("hardener_fixture"),
        "the fixture's own table must be loaded before the apply, or this test \
         is measuring a host it was not set up on: ruleset\n{}",
        before.stdout
    );

    let result = hardener_plugins::FirewallHardeningPlugin::new()
        .apply(&mut ctx, &hardener_core::PluginConfig::default())
        .await
        .expect("the remote apply must return rather than hang");

    assert!(
        result.apply_success,
        "the remote apply must report success, failed changes: {:?}",
        result
            .apply_changes
            .iter()
            .filter(|change| !change.change_success)
            .collect::<Vec<_>>()
    );

    // THE ASSERTION THIS TEST EXISTS FOR. Anything above here could be reported
    // by a host that had already dropped the connection, because the apply's
    // own result is assembled before the reply is read. Issuing a NEW command
    // over the SAME connection is what proves the transport survived its own
    // hardening.
    let after = executor
        .execute_command("nft", &["list", "ruleset"])
        .await
        .expect(
            "the connection the apply arrived on must still carry a command \
             afterwards: this failing is issue #92",
        );

    assert!(
        after.stdout.contains("table inet linux_hardener"),
        "the apply must have loaded its own table, or the success above was \
         reported for a ruleset that never reached the kernel: ruleset\n{}",
        after.stdout
    );
    assert!(
        after.stdout.contains("tcp dport 22 accept"),
        "the rule named \"Allow SSH to prevent lockout\" must be in force in the \
         loaded ruleset, which is the whole of #92: ruleset\n{}",
        after.stdout
    );
    // #95, live. The scoped replacement must leave a table this plugin does not
    // own exactly where it was; a `flush ruleset` or a delete naming another
    // table takes this with it.
    assert!(
        after.stdout.contains("hardener_fixture"),
        "the administrator's own table must survive the apply: ruleset\n{}",
        after.stdout
    );
}

/// A second remote apply changes nothing and stacks nothing, against a real
/// `nft` rather than a fixture's idea of one.
///
/// The idempotency claim rests on `nft list chain` printing a rule back in the
/// same spelling `build_nft_rule_args` produced. Every mock in this repository
/// asserts the author's model of that output against itself, so only a live
/// host can refute it. Runs under the same variable and after the same fixture
/// as the test above.
#[tokio::test]
#[ignore = "Requires NFTABLES_LIVE_APPLY_HOST and a container from nftables-fixture.sh"]
async fn a_second_remote_apply_reports_every_rule_already_present() {
    let host = env::var("NFTABLES_LIVE_APPLY_HOST")
        .expect("NFTABLES_LIVE_APPLY_HOST must name the fixture container");

    let executor = Arc::new(
        SshExecutor::connect(SshConfig {
            host,
            port: env::var("SSH_TEST_PORT")
                .ok()
                .and_then(|port| port.parse().ok())
                .unwrap_or(22),
            user: env::var("SSH_TEST_USER").ok(),
            identity_file: env::var("SSH_TEST_KEY").ok(),
            connect_timeout: Duration::from_secs(15),
            ..Default::default()
        })
        .await
        .expect("SSH connect to the fixture container failed"),
    );
    let mut ctx = apply_context(executor.clone()).await;
    let plugin = hardener_plugins::FirewallHardeningPlugin::new();
    let config = hardener_core::PluginConfig::default();

    plugin
        .apply(&mut ctx, &config)
        .await
        .expect("the first apply must return");
    let second = plugin
        .apply(&mut ctx, &config)
        .await
        .expect("the second apply must return");

    assert!(second.apply_success, "the second apply must report success");
    assert_eq!(
        second.applied_change_count(),
        0,
        "a second apply against an unchanged host must report nothing applied, \
         or the diff disagrees with what nft prints back: changes {:?}",
        second.apply_changes
    );

    let ruleset = executor
        .execute_command("nft", &["list", "chain", "inet", "linux_hardener", "input"])
        .await
        .expect("reading the chain after two applies must succeed");
    assert_eq!(
        ruleset.stdout.matches("tcp dport 22 accept").count(),
        1,
        "two applies must leave exactly one SSH accept, not a stacked \
         duplicate: chain\n{}",
        ruleset.stdout
    );
}

// =============================================================================
// FIREWALL PLUGIN OVER SSH - the live regression test for #98
// =============================================================================

/// Issue #98, asked of the machine rather than of our own model.
///
/// #98 was `apply_rules` rendering the whole nftables ruleset and writing it
/// over `/etc/nftables.conf`. On Arch and Debian that file is where the
/// administrator's own `inet filter` table is defined, so the write deleted
/// their table from the file: it stayed live in the running kernel and
/// vanished, silently, at the next boot. The fix writes this plugin's
/// ruleset to its own fragment instead and appends one `include` line to
/// whatever file `nftables.service` actually loads.
///
/// **A `MockExecutor` cannot referee this.** Every chain body in the fixture
/// suite is a string this project wrote, so a mock test checks that model
/// against itself. The only honest referee is real `nft`, and the assertion
/// this test carries is not "did we write the right bytes" but "does the
/// host end up in the state we claimed": step 4 below flushes the live
/// ruleset and re-feeds it the boot file, which is the reboot, without
/// rebooting.
///
/// Steps 4 to 6, the simulated reboot and the rollback, run over one
/// independent connection the apply never touched, because what they prove
/// is that the persisted file survives past the process that wrote it, not
/// that the process's own connection survived it. That is not what the two
/// live tests above establish: they deliberately reuse the SAME connection
/// throughout, to prove the opposite thing, that the connection itself
/// survives its own hardening. Step 3, which reads the boot file straight
/// back over `apply_executor`, needs neither guarantee: it is checking what
/// the apply wrote, not whether the wire it wrote over still stands, so it
/// reads over the apply's own connection rather than a fresh one.
///
/// # Running it
///
/// Same fixture and the same gate as the two tests above, deliberately: this
/// one seeds and then flushes the boot ruleset, so sharing `SSH_TEST_HOST`
/// with the scan/validate tests in this file would mean anyone running the
/// full suite against a host they care about gets its `/etc/nftables.conf`
/// overwritten.
///
/// ```bash
/// sudo ./scripts/containers/nftables-fixture.sh hardener-test-debian
/// NFTABLES_LIVE_APPLY_HOST=10.242.117.2 \
/// SSH_TEST_USER=root SSH_TEST_KEY=~/.ssh/hardener_test_ed25519 \
///     cargo test -p hardener-plugins --test ssh_integration_tests -- --ignored \
///     a_live_apply_leaves_the_administrators_ruleset_loadable
/// ```
#[tokio::test]
#[ignore = "needs a booted container; see scripts/containers/nftables-fixture.sh"]
async fn a_live_apply_leaves_the_administrators_ruleset_loadable() {
    let host = env::var("NFTABLES_LIVE_APPLY_HOST")
        .expect("NFTABLES_LIVE_APPLY_HOST must name the fixture container");

    fn ssh_config(host: &str) -> SshConfig {
        SshConfig {
            host: host.to_string(),
            port: env::var("SSH_TEST_PORT")
                .ok()
                .and_then(|port| port.parse().ok())
                .unwrap_or(22),
            user: env::var("SSH_TEST_USER").ok(),
            identity_file: env::var("SSH_TEST_KEY").ok(),
            connect_timeout: Duration::from_secs(15),
            ..Default::default()
        }
    }

    const INCLUDE_LINE: &str = "include \"/etc/linux-hardener/nftables/*.nft\"";

    // Independent oracle, deliberately not the code under test. `boot_ruleset`
    // and `parse_boot_ruleset` in
    // crates/hardener-plugins/src/firewall/nftables.rs are what this test
    // exists to check, so asking them for the boot path would make the test
    // agree with itself: a bug in that parser would produce the same wrong
    // path here as it does in the plugin, and the test would pass regardless.
    // That is the same "one mistake shared by reader and writer" failure this
    // codebase already shipped once, in the login.defs handling. This
    // function reads the same `systemctl show` text with its own small,
    // separately written extraction, so a parser bug has to fool two
    // different pieces of code, not one. Do not "helpfully" replace this with
    // a call into the plugin's parser: that would remove the one thing that
    // makes this a differential test.
    fn boot_path_from_exec_start(exec_start: &str) -> String {
        let Some((_, argv)) = exec_start.split_once("argv[]=") else {
            panic!(
                "systemctl show nftables.service -p ExecStart carried no argv[] to read a \
                 boot path from: {exec_start:?}"
            );
        };

        let words: Vec<&str> = argv.split_whitespace().collect();
        let flag_form = words
            .windows(2)
            .find(|pair| pair[0] == "-f")
            .map(|pair| pair[1].to_string());
        if let Some(path) = flag_form {
            return path;
        }

        let include_form = argv
            .split_once("include \"")
            .and_then(|(_, after)| after.split_once('"'))
            .map(|(path, _)| path.to_string())
            .filter(|path| !path.is_empty());
        if let Some(path) = include_form {
            return path;
        }

        panic!(
            "the ExecStart argv named no boot ruleset path, by -f and by include \"...\": \
             argv={argv:?}"
        );
    }

    // ------------------------------------------------------------------
    // Step 0. Discover the boot path from the container itself rather than
    // assuming one: Arch and Debian load /etc/nftables.conf, Fedora and RHEL
    // load /etc/sysconfig/nftables.conf, and openSUSE runs an inline program
    // naming /etc/nftables/rules/main.nft with no -f at all.
    // ------------------------------------------------------------------
    let seed_executor = Arc::new(
        SshExecutor::connect(ssh_config(&host))
            .await
            .expect("SSH connect to seed the boot file failed"),
    );
    let exec_start_shown = seed_executor
        .execute_command(
            "systemctl",
            &["show", "nftables.service", "-p", "ExecStart"],
        )
        .await
        .expect("systemctl show nftables.service failed to run");
    assert!(
        exec_start_shown.success(),
        "systemctl show nftables.service must succeed: {}",
        exec_start_shown.stderr
    );
    let boot_path = boot_path_from_exec_start(&exec_start_shown.stdout);
    println!("discovered boot path: {boot_path}");

    // ------------------------------------------------------------------
    // Step 1. Seed the boot file with an administrator's own ruleset - the
    // shape Debian's own nftables package ships - and keep the exact bytes
    // for the byte-identical comparison in step 6. On a host where the boot
    // file's directory does not exist yet (a stock openSUSE image: the unit
    // is ConditionPathExists-gated on the file and has never run), create it
    // first, or the seed write itself has nowhere to land.
    // ------------------------------------------------------------------
    let boot_path_dir = std::path::Path::new(&boot_path)
        .parent()
        .map(|parent| parent.to_string_lossy().into_owned())
        .unwrap_or_else(|| "/".to_string());
    let mkdir_result = seed_executor
        .execute_command("mkdir", &["-p", boot_path_dir.as_str()])
        .await
        .expect("creating the boot file's parent directory failed");
    assert!(
        mkdir_result.success(),
        "mkdir -p {boot_path_dir} must succeed so the seed write has somewhere to land: {}",
        mkdir_result.stderr
    );
    let admins_ruleset = "#!/usr/sbin/nft -f\n\nflush ruleset\n\ntable inet filter {\n    chain input {\n        type filter hook input priority filter; policy accept;\n        ct state established,related accept\n        iif lo accept\n    }\n    chain forward {\n        type filter hook forward priority filter; policy accept;\n    }\n    chain output {\n        type filter hook output priority filter; policy accept;\n    }\n}\n";
    seed_executor
        .write_file(std::path::Path::new(&boot_path), admins_ruleset)
        .await
        .expect("seeding the administrator's boot ruleset failed");
    let seeded_bytes = seed_executor
        .read_file(std::path::Path::new(&boot_path))
        .await
        .expect("reading back the seeded boot file failed");
    assert_eq!(
        seeded_bytes, admins_ruleset,
        "the seed write must round-trip exactly, or the comparison in step 6 proves nothing"
    );

    // ------------------------------------------------------------------
    // Step 2. Run the apply over its own, dedicated connection.
    // ------------------------------------------------------------------
    let apply_executor = Arc::new(
        SshExecutor::connect(ssh_config(&host))
            .await
            .expect("SSH connect for the apply failed"),
    );
    let checkpoint_manager = test_checkpoint_manager().await;
    let mut apply_ctx =
        Context::with_executor_and_checkpoint(apply_executor.clone(), checkpoint_manager);

    let apply_result = hardener_plugins::FirewallHardeningPlugin::new()
        .apply(&mut apply_ctx, &PluginConfig::default())
        .await
        .expect("the live apply must return");
    assert!(
        apply_result.apply_success,
        "the apply must report success, failed changes: {:?}",
        apply_result
            .apply_changes
            .iter()
            .filter(|change| !change.change_success)
            .collect::<Vec<_>>()
    );
    let checkpoint_id = apply_result
        .apply_checkpoint_id
        .expect("an apply with a CheckpointManager in its context must record a checkpoint");

    // ------------------------------------------------------------------
    // Step 3. Still over the apply's own connection: the boot file must
    // still define the administrator's table, and the include line this
    // apply appends must appear exactly once, not stacked by a rerun and
    // not missing outright.
    // ------------------------------------------------------------------
    let after_apply = apply_executor
        .read_file(std::path::Path::new(&boot_path))
        .await
        .expect("reading the boot file after the apply failed");
    assert!(
        after_apply.contains("table inet filter"),
        "the administrator's table must still be defined in the boot file after the apply, \
         or issue #98 has come back: boot file\n{after_apply}"
    );
    assert_eq!(
        after_apply
            .lines()
            .filter(|line| line.trim() == INCLUDE_LINE)
            .count(),
        1,
        "the boot file must carry the include line exactly once: boot file\n{after_apply}"
    );

    // ------------------------------------------------------------------
    // Step 4. The reboot, without rebooting. A fresh connection the apply
    // never touched flushes the live ruleset and re-feeds it the boot file,
    // which is exactly what nftables.service does at boot.
    // ------------------------------------------------------------------
    let verify_executor = Arc::new(
        SshExecutor::connect(ssh_config(&host))
            .await
            .expect("SSH connect for the independent verification failed"),
    );
    let flushed = verify_executor
        .execute_command("nft", &["flush", "ruleset"])
        .await
        .expect("flushing the live ruleset failed");
    assert!(
        flushed.success(),
        "nft flush ruleset must succeed: {}",
        flushed.stderr
    );
    let loaded = verify_executor
        .execute_command("nft", &["-f", boot_path.as_str()])
        .await
        .expect("re-feeding the boot file to nft failed");
    assert!(
        loaded.success(),
        "nft -f {boot_path} must succeed on the file the apply left behind: {}",
        loaded.stderr
    );
    let ruleset_after_reload = verify_executor
        .execute_command("nft", &["list", "ruleset"])
        .await
        .expect("listing the ruleset after the simulated reboot failed");

    // ------------------------------------------------------------------
    // Step 5. Both tables must have survived the simulated reboot: the
    // administrator's, and this plugin's own.
    // ------------------------------------------------------------------
    assert!(
        ruleset_after_reload.stdout.contains("table inet filter"),
        "the administrator's table must survive a reboot, or issue #98 has come back: \
         ruleset\n{}",
        ruleset_after_reload.stdout
    );
    assert!(
        ruleset_after_reload
            .stdout
            .contains("table inet linux_hardener"),
        "this plugin's own table must load at boot: ruleset\n{}",
        ruleset_after_reload.stdout
    );

    // ------------------------------------------------------------------
    // Step 6. Roll back, over the same independent connection, driving the
    // rollback exactly the way `hardener rollback` does: restore the
    // checkpointed files, then hand the restored paths to
    // `reconcile_plugins_after_rollback` so the firewall plugin re-reads them
    // (see `reload_restored_paths` in
    // `crates/hardener-cli/src/commands/checkpoint.rs`, which this mirrors
    // because that function is `pub(crate)` to the CLI crate and
    // unreachable from here). Then check both the live ruleset and the
    // boot file on disk.
    // ------------------------------------------------------------------
    let rollback_ctx = Context::with_executor(verify_executor.clone());
    let manager = apply_ctx
        .checkpoint_manager()
        .expect("the apply context must still carry its CheckpointManager")
        .clone();
    let rollback_id = hardener_state::CheckpointId::new(checkpoint_id);
    let mut rollback_result = manager
        .rollback(verify_executor.as_ref(), &rollback_id)
        .await
        .expect("rollback must succeed");
    assert!(
        rollback_result.rollback_success,
        "rollback must restore every file it captured: {:?}",
        rollback_result
            .rollback_files
            .iter()
            .filter(|file| !file.restore_success)
            .collect::<Vec<_>>()
    );

    let registry = hardener_plugins::create_plugin_registry();
    rollback_result.rollback_reloads = hardener_plugins::reconcile_plugins_after_rollback(
        &rollback_ctx,
        &registry,
        &rollback_result.restored_paths(),
        &rollback_result.removed_paths(),
    )
    .await
    .reloads;
    assert!(
        rollback_result.reloads_ok(),
        "every reload a rollback attempts must succeed: {:?}",
        rollback_result.rollback_reloads
    );

    let ruleset_after_rollback = verify_executor
        .execute_command("nft", &["list", "ruleset"])
        .await
        .expect("listing the ruleset after rollback failed");
    assert!(
        !ruleset_after_rollback
            .stdout
            .contains("table inet linux_hardener"),
        "the applied table must be gone from the live ruleset after rollback: ruleset\n{}",
        ruleset_after_rollback.stdout
    );

    let boot_file_after_rollback = verify_executor
        .read_file(std::path::Path::new(&boot_path))
        .await
        .expect("reading the boot file after rollback failed");
    assert_eq!(
        boot_file_after_rollback, seeded_bytes,
        "the boot file must be byte-identical to what step 1 seeded, include line and all: \
         boot file\n{boot_file_after_rollback}"
    );
}
