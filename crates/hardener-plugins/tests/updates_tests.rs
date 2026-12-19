//! Integration tests for the patch latency plugin.

use hardener_core::{Context, PluginConfig, plugin::HardeningPlugin};
use hardener_plugins::UpdatesLatencyPlugin;

#[test]
fn the_plugin_names_itself_and_depends_on_nothing() {
    let plugin = UpdatesLatencyPlugin::new();
    let metadata = plugin.metadata();

    assert_eq!(metadata.plugin_id.to_string(), "updates-latency");
    assert_eq!(metadata.plugin_name, "Patch Latency");
    assert_eq!(metadata.plugin_version, env!("CARGO_PKG_VERSION"));
    assert!(plugin.dependencies().is_empty());
}

/// The frameworks this workspace carries hold no control about installing
/// updates, so declaring one would let a report pass a control nothing scans.
#[test]
fn no_compliance_control_is_declared() {
    assert!(hardener_plugins::updates::coverage().is_empty());
}

/// Declared environment smoke test: `Context::new()` is wired to the local
/// executor, so this runs against whatever host executes the suite and may
/// assert only what holds on every host. What a finding says is a property of
/// the machine, so the deterministic coverage is in `updates_mock_tests.rs`.
#[tokio::test]
async fn a_scan_of_this_host_completes_and_names_its_plugin() {
    let result = UpdatesLatencyPlugin::new()
        .scan(&Context::new(), &PluginConfig::default())
        .await
        .expect("the scan returns a result");

    assert!(result.scan_success);
    assert_eq!(result.scan_plugin_id.to_string(), "updates-latency");
    for finding in &result.scan_findings {
        assert!(finding.finding_id.starts_with("updates_"));
        assert!(finding.finding_compliance.is_empty());
    }
}
