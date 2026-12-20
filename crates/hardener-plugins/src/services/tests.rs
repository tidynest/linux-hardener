#![cfg(test)]
//
// The module declaration that pulls this file in is already gated, so this
// inner attribute changes nothing about what is compiled. It is here so the
// file says what it is on its own terms: several validators decide test
// context by looking for `cfg(test)` in the file they are reading, and a test
// module that moved out of its source file would otherwise be judged as
// production code by every one of them.

//! Unit tests for [`services`].
//!
//! Split out of `services.rs`. This file sits in the `services/` directory
//! beside it, so `super` still resolves to `crate::services` and every
//! import carried across unchanged, private items included.

use super::*;
use hardener_common::executor::{CommandOutput, MockExecutor};
use std::sync::Arc;

/// A rollback that reports success on a reload systemd itself refused is a
/// rollback that told an operator the unit files it just restored are live
/// when `daemon-reload` never re-read them. The non-zero exit has to reach
/// the caller as an error, carrying systemd's own stderr, not a warning that
/// stops at this function's boundary.
#[tokio::test]
async fn a_failed_daemon_reload_is_reported_as_an_error() {
    let executor = Arc::new(MockExecutor::new().with_command_program(
        "systemctl",
        CommandOutput {
            stdout: String::new(),
            stderr: "Failed to reload daemon: access denied".to_string(),
            exit_code: 1,
        },
    ));
    let ctx = Context::with_executor(executor);

    let result = ServicesHardeningPlugin::new()
        .reload_after_rollback(&ctx, &[])
        .await;

    let err = result.expect_err("a non-zero daemon-reload must not be reported as a success");
    assert!(
        err.to_string().contains("access denied"),
        "the error must carry systemd's own stderr, got: {err}"
    );
}

/// The mask link's path is the administrator unit directory plus the unit
/// name, and it is derived for the units handed in and no others.
///
/// The narrowing is the load-bearing half. A declared path that is absent
/// when the checkpoint is taken is deleted on rollback without further
/// question, and `/etc/systemd/system` is also where an administrator's own
/// unit overrides live, so deriving a path for a unit this host never had
/// would put an unrelated override on the rollback's removal list. Kept
/// pure and tested here rather than through the apply, because the probe
/// that decides which units are installed is I/O and would prove nothing
/// about the derivation itself.
#[test]
fn a_mask_link_path_is_derived_for_the_handed_in_units_only() {
    let bluetooth = UNNECESSARY_SERVICES
        .iter()
        .find(|directive| directive.service_name == "bluetooth")
        .expect("bluetooth is one of the assessed directives");

    assert_eq!(
        mask_link_paths(&[bluetooth]),
        vec![PathBuf::from("/etc/systemd/system/bluetooth.service")],
        "the mask link takes the unit name, suffix included, under the admin unit directory"
    );
    assert!(
        mask_link_paths(&[]).is_empty(),
        "a host with none of these units installed declares no override slot at all"
    );
}

/// Confirms a representative service finding (xinetd) now carries a NIST
/// mapping (`CM-7`, from the SSG `package_xinetd_removed` rule) alongside
/// the existing CIS mapping.
///
/// STIG and PCI-DSS are intentionally not asserted: the SSG service-disable
/// and package-removal rules for these daemons carry no STIG or PCI-DSS
/// reference, so those frameworks are omitted rather than invented.
#[test]
fn service_xinetd_maps_cis_and_nist() {
    let frameworks: Vec<ComplianceFramework> = get_service_compliance_mappings("xinetd")
        .iter()
        .map(|m| m.compliance_framework)
        .collect();

    assert!(
        frameworks.contains(&ComplianceFramework::CIS),
        "xinetd must preserve its CIS mapping"
    );
    assert!(
        frameworks.contains(&ComplianceFramework::NIST),
        "xinetd must add a NIST mapping"
    );
}

/// Confirms a representative disabled service (bluetooth) now carries the
/// governance-framework mappings: ISO/IEC 27001:2022 (8.20 Networks security
/// plus the 8.19/8.9 minimisation pair, under "Technological") and GDPR
/// "TM-SH". HIPAA is intentionally absent: no service maps cleanly to a
/// HIPAA Security Rule specification.
#[test]
fn xinetd_is_in_the_coverage_set() {
    assert!(
        coverage()
            .iter()
            .any(|m| m.compliance_framework == ComplianceFramework::CIS
                && m.compliance_control_id == "2.1.1"),
        "xinetd (CIS 2.1.1) must be in the assessed coverage set"
    );
}

#[test]
fn service_bluetooth_maps_iso_and_gdpr() {
    let mappings = get_service_compliance_mappings("bluetooth");
    let frameworks: Vec<ComplianceFramework> =
        mappings.iter().map(|m| m.compliance_framework).collect();

    assert!(
        frameworks.contains(&ComplianceFramework::ISO27001),
        "bluetooth must add an ISO 27001 mapping"
    );
    assert!(
        frameworks.contains(&ComplianceFramework::GDPR),
        "bluetooth must add a GDPR mapping"
    );
    assert!(
        !frameworks.contains(&ComplianceFramework::HIPAA),
        "services carry no HIPAA mapping"
    );

    // Bluetooth, being network-exposed, must carry the Networks security
    // control filed under the "Technological" theme.
    let iso_networks = mappings.iter().find(|m| {
        m.compliance_framework == ComplianceFramework::ISO27001 && m.compliance_control_id == "8.20"
    });
    let iso_networks = iso_networks.expect("bluetooth must map ISO 8.20");
    assert_eq!(
        iso_networks.compliance_section.as_deref(),
        Some("Technological")
    );
}

/// Confirms every mapped daemon carries the SOC 2 unauthorised-software
/// criterion CC6.8, filed under its Trust Services Criteria series.
#[test]
fn services_map_soc2_unauthorised_software() {
    for service in ["xinetd", "avahi-daemon", "cups", "bluetooth"] {
        let soc2 = get_service_compliance_mappings(service)
            .into_iter()
            .find(|m| m.compliance_framework == ComplianceFramework::SOC2)
            .unwrap_or_else(|| panic!("{service} must carry a SOC 2 mapping"));
        assert_eq!(soc2.compliance_control_id, "CC6.8");
        assert_eq!(
            soc2.compliance_section.as_deref(),
            Some("Logical and Physical Access Controls")
        );
    }
}

/// Confirms the 800-171r3 crosswalk: every mapped daemon translates CM-7
/// to 3.4.6, and Bluetooth additionally translates AC-18 to 3.1.16.
#[test]
fn services_map_nist_800_171_requirements() {
    for service in ["xinetd", "avahi-daemon", "cups", "bluetooth"] {
        let ids: Vec<_> = get_service_compliance_mappings(service)
            .into_iter()
            .filter(|m| m.compliance_framework == ComplianceFramework::NIST800171)
            .map(|m| m.compliance_control_id)
            .collect();
        assert!(
            ids.contains(&"3.4.6".to_string()),
            "{service} must carry 800-171 3.4.6"
        );
        assert_eq!(
            ids.contains(&"3.1.16".to_string()),
            service == "bluetooth",
            "only bluetooth carries the wireless-access requirement"
        );
    }
}

/// Confirms the FedRAMP derivation: CM-7 and AC-18 are both GSA rev5
/// Moderate baseline members, so every mapped daemon mirrors CM-7 and
/// Bluetooth additionally mirrors AC-18, verbatim from the 800-53 entries.
#[test]
fn services_map_fedramp_moderate_controls() {
    for service in ["xinetd", "avahi-daemon", "cups", "bluetooth"] {
        let ids: Vec<_> = get_service_compliance_mappings(service)
            .into_iter()
            .filter(|m| m.compliance_framework == ComplianceFramework::FedRAMP)
            .map(|m| m.compliance_control_id)
            .collect();
        assert!(
            ids.contains(&"CM-7".to_string()),
            "{service} must carry FedRAMP CM-7"
        );
        assert_eq!(
            ids.contains(&"AC-18".to_string()),
            service == "bluetooth",
            "only bluetooth carries the wireless-access control"
        );
    }
}

/// Names only services' own paths, so a failure here cannot come from
/// another plugin's entry in a shared list.
#[test]
fn services_reloads_for_its_own_paths_and_no_others() {
    let plugin = ServicesHardeningPlugin::new();
    assert!(plugin.reloads_for_path(Path::new("/etc/systemd/system/telnet.socket")));
    assert!(!plugin.reloads_for_path(Path::new("/etc/ssh/sshd_config")));
}

/// Ties the predicate to the literal `apply` actually checkpoints, so the
/// two cannot drift apart unnoticed.
#[test]
fn every_path_services_checkpoints_is_one_it_reloads_for() {
    let plugin = ServicesHardeningPlugin::new();
    assert!(
        plugin.reloads_for_path(Path::new(ADMIN_UNIT_DIR)),
        "services checkpoints {ADMIN_UNIT_DIR} but would not reload for it"
    );
}

/// The guard at the top of `divergences_after_rollback` is deletable in
/// silence unless something exercises it directly: with the guard removed by
/// hand, `cargo test -p hardener-plugins` still passed, because the generic
/// self-scoping probe in `reload_tests.rs` exercises only a stub, never this
/// plugin's own predicate. Both halves are asserted, because the empty-result
/// half alone would also pass against a probe that can never report anything.
/// No `systemctl` command is registered on the mock, so `is_service_exists`
/// fails outright for the first managed unit, which is the cheapest reliable
/// way to make the owned-path half produce a row.
#[tokio::test]
async fn services_divergences_after_rollback_is_scoped_to_restored_unit_paths() {
    let ctx = Context::with_executor(Arc::new(MockExecutor::new()));
    let plugin = ServicesHardeningPlugin::new();

    let unrelated = plugin
        .divergences_after_rollback(&ctx, &[PathBuf::from("/etc/ssh/sshd_config")])
        .await;
    assert!(
        unrelated.is_empty(),
        "no restored path was under {ADMIN_UNIT_DIR}, so the probe must not have run"
    );

    let owned = plugin
        .divergences_after_rollback(&ctx, &[PathBuf::from(ADMIN_UNIT_DIR)])
        .await;
    assert!(
        !owned.is_empty(),
        "a restored path under {ADMIN_UNIT_DIR} must let the probe run"
    );
}

/// Every control this plugin declares assessed must have a route to being
/// reported unchecked. See
/// [`crate::tests::assert_every_covered_control_is_reportable`] for why.
///
/// Nothing is excused here. `unchecked_all_services` walks the same table and
/// the same mapping function as `coverage()`, so every declared control is
/// reachable by construction; this is what would notice a mapping added from
/// anywhere else.
// assertions-in-helper: the invariant has one definition, in
// crate::tests::assert_every_covered_control_is_reportable, so that eight
// plugins state it once rather than eight times. Both of its assertions,
// including the two vacuity guards, fire from there.
#[test]
fn every_covered_service_control_can_be_reported_unchecked() {
    crate::tests::assert_every_covered_control_is_reportable(
        "services",
        &coverage(),
        &unchecked_all_services("the listing failed"),
        &[],
    );
}

/// The desktop example keeps services through exceptions. A key that names
/// no service in the baseline would be accepted by the loader and excuse
/// nothing, so every key has to be a baseline service, and every exception
/// has to be one the plugin honours as written.
#[test]
fn the_desktop_example_excepts_only_services_the_baseline_stops() {
    let config = crate::example_configs::load("desktop.toml");
    let services = &config.services;

    assert!(!services.exceptions.is_empty());
    for key in services.exceptions.keys() {
        assert!(
            UNNECESSARY_SERVICES.iter().any(|d| d.service_name == key),
            "{key} is not a service the baseline stops"
        );
        assert!(
            services.has_valid_exception(key).is_some(),
            "the exception for {key} is not valid as written"
        );
    }
}
