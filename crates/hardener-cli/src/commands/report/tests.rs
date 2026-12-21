#![cfg(test)]
//
// The module declaration that pulls this file in is already gated, so this
// inner attribute changes nothing about what is compiled. It is here so the
// file says what it is on its own terms: several validators decide test
// context by looking for `cfg(test)` in the file they are reading, and a test
// module that moved out of its source file would otherwise be judged as
// production code by every one of them.

//! Unit tests for [`report`](super).
//!
//! Split out of `commands/report.rs`. This file sits in the `report/` directory beside
//! it, which the 2018 path rules allow with no `mod.rs` and no `#[path]`,
//! so `super` still resolves to `crate::commands::report` and every import carried
//! across unchanged, private items included.

use super::*;

/// One plugin declaring exactly `coverage`, so the assessed set is what the
/// caller asked for. The generator takes an inventory rather than a bare union
/// now, because it has to name the plugins that produced no evidence.
fn inventory_declaring(
    coverage: Vec<hardener_common::types::ComplianceMapping>,
) -> hardener_types::PluginInventory {
    hardener_types::PluginInventory::Known(vec![hardener_types::PluginCoverage {
        metadata: hardener_types::PluginMetadata {
            plugin_category: hardener_common::types::FindingCategory::Kernel,
            plugin_description: String::new(),
            plugin_id: hardener_types::PluginId::new("test-plugin"),
            plugin_name: "test plugin".to_string(),
            plugin_version: "0.1.0".to_string(),
            plugin_reads: StateSource::Unknown,
        },
        coverage,
    }])
}

use hardener_common::types::{ControlStatus, FindingCategory, PluginId, Severity};
use hardener_core::config::scope::ComplianceConfig;
use hardener_core::{MockExecutor, PolicyException};
use hardener_types::{ExceptionOutcome, StateSource};
use std::sync::Arc;

#[test]
fn finding_to_scan_finding_uses_display_strings() {
    let meta = PluginMetadata {
        plugin_category: FindingCategory::FileSystem,
        plugin_description: "test".to_string(),
        plugin_id: PluginId::new("test-plugin"),
        plugin_name: "Test".to_string(),
        plugin_version: "0.0.0".to_string(),
        plugin_reads: StateSource::Unknown,
    };
    let finding = Finding {
        finding_id: "TEST-001".to_string(),
        finding_category: FindingCategory::FileSystem,
        finding_severity: Severity::Critical,
        finding_title: "title".to_string(),
        finding_description: "description".to_string(),
        finding_explanation: "explanation".to_string(),
        finding_impact: "impact".to_string(),
        finding_current_value: "current".to_string(),
        finding_recommended_value: "recommended".to_string(),
        finding_remediation_steps: vec![],
        finding_compliance: vec![],
        finding_exception: ExceptionOutcome::NotConfigured,
        finding_exception_key: None,
        finding_state_source: StateSource::Unknown,
    };

    let row = finding_to_scan_finding(&meta, &finding);

    assert_eq!(
        row.severity, "CRITICAL",
        "severity must persist via Display, not Debug"
    );
    assert_eq!(
        row.category.as_deref(),
        Some("File System"),
        "category must persist via Display, not Debug"
    );
}

#[test]
fn parse_profile_accepts_known_values_and_rejects_unknown() {
    assert_eq!(parse_profile("rhel10").unwrap(), ComplianceProfile::Rhel10);
    assert_eq!(
        parse_profile("generic").unwrap(),
        ComplianceProfile::Generic
    );
    let err = parse_profile("rhel9").unwrap_err().to_string();
    assert!(err.contains("Valid options: generic, rhel10"), "{err}");
}

#[test]
fn profile_line_prefers_framework_labels() {
    // Frameworks with a labelled RHEL 10 scheme name it outright.
    let stig = Scenario::Custom(vec![ComplianceFramework::STIG]);
    assert_eq!(
        profile_line(ComplianceProfile::Rhel10, &stig),
        "DISA RHEL 10 STIG V1R1 identifiers"
    );
    // Profile-invariant frameworks fall back to the plain profile name.
    let nist = Scenario::Custom(vec![ComplianceFramework::NIST]);
    assert_eq!(profile_line(ComplianceProfile::Rhel10, &nist), "rhel10");
}

#[tokio::test]
async fn scan_grouped_keeps_plugin_grouping_and_flattening_matches() {
    let exec = Arc::new(MockExecutor::new());
    let default_config = HardenerConfig::default();
    let grouped = scan_grouped(true, exec.clone(), &CliOutputFormat::Json, &default_config)
        .await
        .unwrap();
    // Every group carries its plugin metadata (so plugin_id is preserved).
    for (meta, _result) in &grouped.results {
        assert!(!meta.plugin_id.as_str().is_empty(), "group has a plugin id");
    }
    // Every registered plugin appears, including any whose scan failed:
    // dropping one is what let a failure read as a clean result. The
    // default config enables them all, so nothing is skipped here.
    assert_eq!(
        grouped.results.len(),
        create_plugin_registry().list().unwrap().len(),
        "no plugin may be missing from the grouped results"
    );
    assert!(
        grouped.skipped.is_empty(),
        "default config disables nothing"
    );

    // `run_scan_for_report` hands on what the scan produced, unflattened: the
    // generator flattens it now. So the evidence must be exactly the grouped
    // results, plugin for plugin, with nothing dropped and nothing invented.
    let (results, skipped) =
        run_scan_for_report(true, exec, &CliOutputFormat::Json, &default_config)
            .await
            .unwrap();
    assert_eq!(
        results.len(),
        grouped.results.len(),
        "every grouped result has to travel, including the failed ones"
    );
    let grouped_ids: Vec<&str> = grouped
        .results
        .iter()
        .map(|(_, r)| r.scan_plugin_id.as_str())
        .collect();
    let evidence_ids: Vec<&str> = results.iter().map(|r| r.scan_plugin_id.as_str()).collect();
    assert_eq!(evidence_ids, grouped_ids, "and in the same order");
    assert!(skipped.is_empty(), "default config disables nothing");

    // The bare MockExecutor has no fixture data, so at least one plugin's scan
    // reports failure. That the failure survives the hand-off is the thing
    // worth pinning: dropping it is what let a failed scan read as a clean one.
    let failed = results.iter().filter(|r| !r.scan_success).count();
    assert!(failed > 0, "expected at least one plugin scan to fail here");
}

/// A plugin whose scan did not complete must not hand its controls a Pass.
///
/// The generator decides Pass from static plugin-declared coverage plus the
/// absence of a finding. A failed scan produces no findings, so without the
/// failure reaching the report the two are indistinguishable and every
/// control that plugin covers passes on evidence nobody collected. This is
/// the compliance-report face of the same conflation `scan` hit: silence
/// standing for both "verified" and "never checked".
#[tokio::test]
async fn a_failed_plugin_scan_cannot_pass_its_compliance_controls() {
    // No sshd_config on this executor, so the ssh plugin's scan reports
    // scan_success = false and returns no findings.
    let executor: Arc<dyn SystemExecutor> = Arc::new(MockExecutor::new());
    let report_config = ReportConfig {
        scenario: Scenario::Custom(vec![ComplianceFramework::CIS]),
        formats: vec![OutputFormat::Json],
        output_dir: None,
        profile: ComplianceProfile::default(),
    };

    let (findings, unchecked) = run_scan_for_report(
        true,
        executor,
        &CliOutputFormat::Json,
        &HardenerConfig::default(),
    )
    .await
    .unwrap();

    let report = ReportGenerator::new(
        report_config,
        hardener_plugins::plugin_inventory(),
        ComplianceConfig::default(),
    )
    .generate(&findings, &unchecked)
    .into_iter()
    .next()
    .expect("one report");
    let control = report
        .report_controls
        .iter()
        .find(|c| c.control_id == "5.2.10")
        .expect("CIS 5.2.10 is covered by the ssh plugin");

    assert_ne!(
        control.control_status,
        ControlStatus::Pass,
        "CIS 5.2.10 passed on a host whose ssh scan never completed"
    );
    assert_eq!(
        control.control_status,
        ControlStatus::ManualReview,
        "a control whose covering scan failed is exactly the manual-review case"
    );
}

#[test]
fn every_canonical_framework_id_parses() {
    // Guards the shared enum ids against drift: the UI builds its picker
    // and auto-report requests from ComplianceFramework::ALL, so every
    // canonical id must stay accepted by the CLI parser.
    // The canonical list is the single source the pickers, the CLI parser and
    // this layer all build from, so a framework added to or removed from it
    // must be re-checked here rather than silently skipping this layer. The
    // count is pinned to say so: the loop below covers whatever ALL holds,
    // and an ALL that changed size is exactly the case nobody looked at.
    assert_eq!(
        ComplianceFramework::ALL.len(),
        10,
        "the canonical framework list changed size; confirm the CLI's parse_framework still \
         accepts every id"
    );
    for framework in ComplianceFramework::ALL {
        assert_eq!(
            parse_framework(framework.id()).unwrap(),
            framework,
            "canonical id '{}' must parse to its framework",
            framework.id()
        );
    }
}

#[test]
fn parse_framework_accepts_legacy_aliases() {
    // Every spelling the flag historically accepted must keep working
    // now that parsing delegates to ComplianceFramework::from_id.
    for (alias, expected) in [
        ("pcidss", ComplianceFramework::PCIDSS),
        ("pci-dss", ComplianceFramework::PCIDSS),
        ("pci", ComplianceFramework::PCIDSS),
        ("iso", ComplianceFramework::ISO27001),
        ("soc-2", ComplianceFramework::SOC2),
        ("nist800171", ComplianceFramework::NIST800171),
        ("nist-800-171", ComplianceFramework::NIST800171),
        ("fed-ramp", ComplianceFramework::FedRAMP),
        ("PCI-DSS", ComplianceFramework::PCIDSS),
    ] {
        assert_eq!(
            parse_framework(alias).unwrap(),
            expected,
            "alias '{alias}' must still parse"
        );
    }
}

#[test]
fn parse_framework_rejects_unknown() {
    let err = parse_framework("nonsense").unwrap_err().to_string();
    assert!(err.contains("Unknown framework 'nonsense'"), "{err}");
}

/// Proves the report scan path is config-aware end to end: a config that
/// excepts a known finding changes the mapped control's outcome, which
/// `PluginConfig::default()` (Task 1's placeholder) could never do.
#[tokio::test]
async fn report_scan_path_honours_config_exceptions() {
    // A genuine CIS 1.5.1 violation: ASLR disabled. No other plugin has
    // fixture data on this MockExecutor; scan_grouped tolerates and skips
    // a plugin whose scan errors, so only this finding is at play.
    let executor: Arc<dyn SystemExecutor> =
        Arc::new(MockExecutor::new().with_file("/proc/sys/kernel/randomize_va_space", "0"));
    let coverage = hardener_plugins::compliance_coverage();
    let report_config = ReportConfig {
        scenario: Scenario::Custom(vec![ComplianceFramework::CIS]),
        formats: vec![OutputFormat::Json],
        output_dir: None,
        profile: ComplianceProfile::default(),
    };

    // Baseline: an unexcepted violation fails the control.
    let (findings, unchecked) = run_scan_for_report(
        true,
        executor.clone(),
        &CliOutputFormat::Json,
        &HardenerConfig::default(),
    )
    .await
    .unwrap();
    let report = ReportGenerator::new(
        report_config.clone(),
        inventory_declaring(coverage.clone()),
        ComplianceConfig::default(),
    )
    .generate(&findings, &unchecked)
    .into_iter()
    .next()
    .expect("one report");
    let control = report
        .report_controls
        .iter()
        .find(|c| c.control_id == "1.5.1")
        .expect("CIS 1.5.1 is covered by the kernel plugin");
    assert_eq!(
        control.control_status,
        ControlStatus::Fail,
        "an unexcepted ASLR violation must fail CIS 1.5.1"
    );

    // A real config excepting the exact finding the kernel plugin reports.
    let mut config = HardenerConfig::default();
    config.kernel.exceptions.insert(
        "kernel.randomize_va_space".to_string(),
        PolicyException {
            value: "0".to_string(),
            allowed: true,
            reason: "test exception".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );

    let (results, skipped) = run_scan_for_report(true, executor, &CliOutputFormat::Json, &config)
        .await
        .unwrap();
    // The real inventory, because these results come from a real scan of every
    // registered plugin. A synthetic one-plugin inventory would report the
    // other seven unassessed and route 1.5.1 to manual review.
    let report = ReportGenerator::new(
        report_config,
        hardener_plugins::plugin_inventory(),
        ComplianceConfig::default(),
    )
    .generate(&results, &skipped)
    .into_iter()
    .next()
    .expect("one report");
    let control = report
        .report_controls
        .iter()
        .find(|c| c.control_id == "1.5.1")
        .expect("CIS 1.5.1 remains covered");
    assert_eq!(
        control.control_status,
        ControlStatus::Pass,
        "an excepted finding must not fail its mapped control"
    );
}

/// A PAM host for the password-policy test below, with every module loaded
/// so that each value is judged rather than reported unenforced. `minclass`
/// and `maxclassrepeat` are off on both hosts: the classic policy does not
/// read them, and the NIST policy asks for exactly that.
///
/// Both hosts must meet every PAM check other than the password policy's, or
/// the NIST-derived assertions below fail for that check rather than for the
/// policy. A check added to the plugin that maps to the same controls needs
/// its keys added here, as the password hashing check #191 maps to
/// IA-5(1)(d) has: the three hashing keys are the SHA-512 target the plugin
/// holds a host to when its host probe cannot run.
fn pam_host(minlen: &str, credit: &str, max_days: &str) -> Arc<dyn SystemExecutor> {
    Arc::new(
        MockExecutor::new()
            .with_directory("/etc")
            .with_directory("/etc/security")
            .with_file(
                "/etc/pam.d/password-auth",
                "auth required pam_faillock.so preauth silent\n\
                 password required pam_pwquality.so retry=3\n\
                 password required pam_pwhistory.so\n",
            )
            .with_file(
                "/etc/security/pwquality.conf",
                format!(
                    "minlen = {minlen}\ndcredit = {credit}\nucredit = {credit}\n\
                     lcredit = {credit}\nocredit = {credit}\nmaxrepeat = 3\n\
                     minclass = 0\nmaxclassrepeat = 0\n"
                )
                .as_str(),
            )
            .with_file(
                "/etc/login.defs",
                format!(
                    "PASS_MAX_DAYS {max_days}\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\n\
                     ENCRYPT_METHOD SHA512\nSHA_CRYPT_MIN_ROUNDS 100000\n\
                     SHA_CRYPT_MAX_ROUNDS 100000\n"
                )
                .as_str(),
            )
            .with_file("/etc/security/faillock.conf", "deny = 3\n")
            .with_file("/etc/security/pwhistory.conf", "remember = 10\n"),
    )
}

/// #190, end to end through the report: a control the selected password
/// policy deliberately does not meet is reported failing, never passing.
///
/// Each host is scanned under the policy it follows, so the PAM plugin itself
/// raises nothing to fix. The benchmark host passes the expiry and
/// composition controls; the NIST host, which forces no change and requires no
/// character class, fails exactly those, while the 15-character minimum it
/// does enforce passes the STIG length control. The NIST SP 800-53, SP 800-171
/// and FedRAMP controls pass for both: their current texts require neither a
/// password lifetime nor composition rules, so following SP 800-63B-4 must not
/// fail them.
#[tokio::test]
async fn a_control_the_password_policy_drops_fails_rather_than_passes() {
    use hardener_core::PasswordPolicy;

    let report_config = ReportConfig {
        scenario: Scenario::Custom(vec![
            ComplianceFramework::STIG,
            ComplianceFramework::PCIDSS,
            ComplianceFramework::NIST,
            ComplianceFramework::NIST800171,
            ComplianceFramework::FedRAMP,
        ]),
        formats: vec![OutputFormat::Json],
        output_dir: None,
        profile: ComplianceProfile::default(),
    };
    let statuses = |policy: PasswordPolicy, host: Arc<dyn SystemExecutor>| {
        let report_config = report_config.clone();
        async move {
            let mut config = HardenerConfig::default();
            config.pam.password_policy = Some(policy);
            let (findings, unchecked) =
                run_scan_for_report(true, host, &CliOutputFormat::Json, &config)
                    .await
                    .expect("the scan runs");
            ReportGenerator::new(
                report_config,
                hardener_plugins::plugin_inventory(),
                ComplianceConfig::default(),
            )
            .generate(&findings, &unchecked)
            .into_iter()
            .flat_map(|report| {
                let framework = report.report_framework;
                report
                    .report_controls
                    .into_iter()
                    .map(move |control| ((framework, control.control_id), control.control_status))
            })
            .collect::<std::collections::HashMap<_, _>>()
        }
    };

    let benchmark = statuses(PasswordPolicy::Classic, pam_host("14", "-1", "90")).await;
    let nist = statuses(PasswordPolicy::Nist80063b, pam_host("15", "0", "99999")).await;
    let status =
        |statuses: &std::collections::HashMap<(ComplianceFramework, String), ControlStatus>,
         framework: ComplianceFramework,
         control: &str| { statuses.get(&(framework, control.to_string())).cloned() };

    // RHEL-08-020200: maximum lifetime. RHEL-08-020130: a digit required.
    // 8.2.4: change every 90 days.
    for (framework, control) in [
        (ComplianceFramework::STIG, "RHEL-08-020200"),
        (ComplianceFramework::STIG, "RHEL-08-020130"),
        (ComplianceFramework::PCIDSS, "8.2.4"),
    ] {
        assert_eq!(
            status(&benchmark, framework, control),
            Some(ControlStatus::Pass),
            "the benchmark host meets {control}"
        );
        assert_eq!(
            status(&nist, framework, control),
            Some(ControlStatus::Fail),
            "the NIST policy drops the rule behind {control}, so it must not pass"
        );
    }
    // RHEL-08-020230: a 15-character minimum, which the NIST policy enforces.
    assert_eq!(
        status(&nist, ComplianceFramework::STIG, "RHEL-08-020230"),
        Some(ControlStatus::Pass),
        "the control: a rule the NIST policy keeps or tightens still passes"
    );
    // The NIST-derived controls the dropped rules map to pass under both
    // policies, because a departure does not fail them.
    for (framework, control) in [
        (ComplianceFramework::NIST, "IA-5(1)(a)"),
        (ComplianceFramework::NIST, "IA-5(1)(d)"),
        (ComplianceFramework::NIST800171, "3.5.7"),
        (ComplianceFramework::FedRAMP, "IA-5(1)(a)"),
        (ComplianceFramework::FedRAMP, "IA-5(1)(d)"),
    ] {
        for (policy, statuses) in [("classic", &benchmark), ("nist-800-63b", &nist)] {
            assert_eq!(
                status(statuses, framework, control),
                Some(ControlStatus::Pass),
                "{framework:?} {control} under the {policy} policy"
            );
        }
    }
}

/// `--output report.json` under the default `--report-format text` wrote a
/// human text report into a file named `.json`, exited 0 and said "Report saved
/// to". The extension was added when absent and never checked when present.
#[test]
fn an_output_path_naming_another_format_is_refused() {
    let refusal =
        refuse_extension_that_contradicts(std::path::Path::new("report.json"), OutputFormat::Text)
            .expect_err("a .json path under --report-format text must be refused");
    let refusal = refusal.to_string();

    assert!(
        refusal.contains("json") && refusal.contains("txt"),
        "the refusal names both documents by extension, which is the vocabulary \
         `--report-format` itself accepts; got: {refusal}"
    );
    assert!(
        refuse_extension_that_contradicts(std::path::Path::new("report.json"), OutputFormat::Json,)
            .is_ok(),
        "the same path agrees with --report-format json and must be allowed"
    );
}

/// The control against the check being made too broad. `Path::extension`
/// answers "what follows the last dot", not "what document is this", so a dated
/// or versioned name asks for nothing and must not be refused. Judged against
/// the closed list of formats this tool actually renders, exactly as
/// `history export` judges its own.
#[test]
fn an_output_path_that_names_no_document_is_left_alone() {
    // Judged against Json, not against the default Text: a list broadened to
    // map `03` to Text would leave this green under Text, because the mapping
    // would then agree with the selection and nothing would contradict.
    for path in ["report.2026.08.03", "session-1.5.1", "report", "a.tar.gz"] {
        assert!(
            refuse_extension_that_contradicts(std::path::Path::new(path), OutputFormat::Json)
                .is_ok(),
            "'{path}' names no document this tool renders and must not be refused"
        );
    }
    assert!(
        refuse_extension_that_contradicts(std::path::Path::new("REPORT.HTML"), OutputFormat::Text)
            .is_err(),
        "the comparison is case-insensitive, so an upper-case extension is still a document"
    );
    assert!(
        refuse_extension_that_contradicts(std::path::Path::new("report.htm"), OutputFormat::Html)
            .is_ok(),
        "htm and html are one document type, so neither contradicts the other"
    );
}

/// `--report-format` wins whenever it is given, and the global `-f/--format`
/// decides only when it is not.
///
/// The middle two cases are the ones #160 got wrong. `report --format json`
/// was accepted, exited 0, suppressed the progress rendering, and printed the
/// text report, because `--report-format` carried a clap `default_value` and
/// the command could not tell a defaulted "text" from an unstated one.
#[test]
fn the_global_format_decides_only_when_report_format_is_unstated() {
    // Unstated: the global flag decides. Both directions, so a function that
    // ignored its argument and returned a constant fails one of them.
    assert_eq!(
        resolve_output_format(None, OutputFormat::Json).unwrap(),
        OutputFormat::Json,
        "report --format json must render JSON, as it does for every other verb"
    );
    assert_eq!(
        resolve_output_format(None, OutputFormat::Text).unwrap(),
        OutputFormat::Text,
        "no flags at all still means text"
    );

    // Stated: it wins, including when it names the value the other flag
    // contradicts. Both directions again, for the same reason.
    assert_eq!(
        resolve_output_format(Some("text"), OutputFormat::Json).unwrap(),
        OutputFormat::Text,
        "an explicit --report-format text is a choice, not an absence, and \
         must not be overridden by the global flag"
    );
    assert_eq!(
        resolve_output_format(Some("json"), OutputFormat::Text).unwrap(),
        OutputFormat::Json,
        "an explicit --report-format json wins over a global text"
    );

    // The three formats the global flag cannot express still work when named,
    // and are unreachable through the None arm because `GlobalFormat` narrows
    // the global flag to Text or Json at parse time.
    for (spelling, expected) in [
        ("csv", OutputFormat::Csv),
        ("html", OutputFormat::Html),
        ("pdf", OutputFormat::Pdf),
        ("TXT", OutputFormat::Text),
        ("JSON", OutputFormat::Json),
    ] {
        assert_eq!(
            resolve_output_format(Some(spelling), OutputFormat::Text).unwrap(),
            expected,
            "'{spelling}' must still resolve, case-insensitively"
        );
    }

    assert!(
        resolve_output_format(Some("xml"), OutputFormat::Json).is_err(),
        "a value no renderer implements is still refused, and is not quietly \
         replaced by the global flag"
    );
}
