use super::*;
use hardener_common::executor::{CommandOutput, MockExecutor};
use std::sync::Arc;

/// `/etc/security/passwdqc.conf` as `gentoo/stage3` ships it, read on
/// 2026-12-19.
const GENTOO_CONF: &str = "min=disabled,24,11,8,7\nmax=72\npassphrase=3\nmatch=4\n\
                           similar=deny\nrandom=47\nenforce=none\nretry=3\n";

fn stack(options: &str) -> String {
    format!(
        "password\trequired\tpam_passwdqc.so {options}\n\
         password\trequired\tpam_unix.so try_first_pass shadow use_authtok nullok yescrypt\n"
    )
}

fn host(options: &str, conf: Option<&str>) -> MockExecutor {
    let executor = MockExecutor::new().with_file("/etc/pam.d/system-auth", &stack(options));
    match conf {
        Some(conf) => executor.with_file(PASSWDQC_CONF, conf),
        None => executor,
    }
}

fn gentoo(conf: &str) -> MockExecutor {
    host(&format!("config={PASSWDQC_CONF}"), Some(conf))
}

fn nist() -> PluginConfig {
    PluginConfig {
        password_policy: Some(PasswordPolicy::Nist80063b),
        ..Default::default()
    }
}

async fn finding_ids(executor: MockExecutor, config: &PluginConfig) -> Vec<String> {
    let ctx = Context::with_executor(Arc::new(executor));
    let mut ids: Vec<String> = scan(&ctx, config)
        .await
        .expect("the stack loads pam_passwdqc")
        .findings
        .into_iter()
        .map(|finding| finding.finding_id)
        .collect();
    ids.sort();
    ids
}

#[test]
fn min_takes_five_fields_and_nothing_else() {
    assert_eq!(
        min_fields("disabled,24,11,8,7"),
        Some([None, Some(24), Some(11), Some(8), Some(7)])
    );
    for malformed in ["", "15", "15,15,15,15", "15,15,15,15,15,15", "a,b,c,d,e"] {
        assert_eq!(
            min_fields(malformed),
            None,
            "{malformed:?} is not a min value"
        );
    }
}

#[test]
fn the_classic_rule_wants_four_classes_and_the_length() {
    assert!(min_requires_classes(
        "disabled,disabled,disabled,disabled,14",
        14
    ));
    assert!(min_requires_classes(
        "disabled,disabled,disabled,disabled,20",
        14
    ));
    assert!(!min_requires_classes(
        "disabled,disabled,disabled,disabled,13",
        14
    ));
    assert!(!min_requires_classes(
        "disabled,disabled,disabled,14,14",
        14
    ));
    assert!(!min_requires_classes("disabled,24,11,8,8", 14));
}

#[test]
fn the_nist_rule_wants_one_length_for_every_kind() {
    assert!(min_is_length_only("15,15,15,15,15", 15));
    assert!(min_is_length_only("20,20,20,20,20", 15));
    assert!(!min_is_length_only("14,14,14,14,14", 15));
    assert!(!min_is_length_only("20,20,20,20,16", 15));
    assert!(!min_is_length_only(
        "disabled,disabled,disabled,disabled,15",
        15
    ));
}

#[test]
fn a_rewritten_min_keeps_a_longer_host_length() {
    assert_eq!(kept_length("disabled,24,11,8,7", 14), 14);
    assert_eq!(kept_length("disabled,30,30,30,20", 14), 20);
    assert_eq!(kept_length("garbage", 14), 14);
}

#[test]
fn set_line_writes_one_definition_without_spaces() {
    assert_eq!(
        set_line(
            "# note\nenforce=none\nmax=72\nenforce=users\n",
            "enforce",
            "everyone"
        ),
        "# note\nenforce=everyone\nmax=72\n"
    );
    assert_eq!(set_line("max=72", "random", "0"), "max=72\nrandom=0\n");
    // `max` must not claim the `match` line.
    assert_eq!(set_line("match=4\n", "max", "64"), "match=4\nmax=64\n");
}

#[test]
fn an_option_after_config_beats_the_file_and_one_before_it_does_not() {
    let line = StackLine::parse(&format!(
        "password required pam_passwdqc.so enforce=none config={PASSWDQC_CONF} random=0"
    ));
    assert_eq!(line.config(), Some(PASSWDQC_CONF));
    let (over, under) = line.split();
    assert_eq!(over, ["random=0"]);
    assert_eq!(under, ["enforce=none"]);
}

#[tokio::test]
async fn a_pwquality_host_is_left_to_the_pwquality_rows() {
    let executor = MockExecutor::new().with_file(
        "/etc/pam.d/system-auth",
        "password requisite pam_pwquality.so\npassword required pam_passwdqc.so\n",
    );
    let ctx = Context::with_executor(Arc::new(executor));
    assert!(!in_force(&ctx).await);
    assert!(scan(&ctx, &PluginConfig::default()).await.is_none());
}

#[tokio::test]
async fn the_file_gentoo_ships_fails_every_classic_row() {
    assert_eq!(
        finding_ids(gentoo(GENTOO_CONF), &PluginConfig::default()).await,
        [
            "pam-passwdqc-enforce",
            "pam-passwdqc-min",
            "pam-passwdqc-random"
        ]
    );
}

#[tokio::test]
async fn the_classic_settings_leave_no_finding() {
    let conf = "min=disabled,disabled,disabled,disabled,14\nrandom=0\nenforce=everyone\n";
    assert!(
        finding_ids(gentoo(conf), &PluginConfig::default())
            .await
            .is_empty()
    );
}

/// Under the NIST policy the length rule is met and the class rule the
/// benchmarks keep is not, so the departure is the one finding left. It must
/// stay when the settings are right, or CIS and STIG pass on a host that asks
/// for no character class at all.
#[tokio::test]
async fn the_nist_settings_leave_only_the_departure() {
    let conf = "min=15,15,15,15,15\nenforce=everyone\n";
    assert_eq!(
        finding_ids(gentoo(conf), &nist()).await,
        ["pam-passwdqc-min-policy-departure"]
    );
}

#[tokio::test]
async fn the_file_gentoo_ships_fails_the_nist_length_and_enforcement() {
    assert_eq!(
        finding_ids(gentoo(GENTOO_CONF), &nist()).await,
        [
            "pam-passwdqc-enforce",
            "pam-passwdqc-min",
            "pam-passwdqc-min-policy-departure"
        ]
    );
}

/// An unset file is passwdqc's defaults: enforcing, but with lengths neither
/// policy accepts.
#[tokio::test]
async fn an_absent_file_is_judged_by_the_defaults() {
    assert_eq!(
        finding_ids(
            host(&format!("config={PASSWDQC_CONF}"), None),
            &PluginConfig::default()
        )
        .await,
        ["pam-passwdqc-min", "pam-passwdqc-random"]
    );
}

#[tokio::test]
async fn a_file_this_tool_does_not_manage_is_unchecked_and_not_passed() {
    let ctx = Context::with_executor(Arc::new(host("config=/etc/passwdqc.conf", None)));
    let found = scan(&ctx, &PluginConfig::default())
        .await
        .expect("the stack loads pam_passwdqc");
    assert!(found.findings.is_empty());
    let unchecked: Vec<&str> = found
        .unchecked
        .iter()
        .map(|check| check.unchecked_check_id.as_str())
        .collect();
    assert_eq!(
        unchecked,
        [
            "pam-maxrepeat",
            "pam-passwdqc-enforce",
            "pam-passwdqc-min",
            "pam-passwdqc-random"
        ]
    );
}

#[tokio::test]
async fn apply_writes_the_classic_settings_and_keeps_the_rest() {
    let ok = CommandOutput {
        stdout: String::new(),
        stderr: String::new(),
        exit_code: 0,
    };
    let executor = Arc::new(gentoo(GENTOO_CONF).with_command_program("cp", ok));
    let ctx = Context::with_executor(executor.clone());
    let mut changes = Vec::new();

    assert!(
        apply(&ctx, &PluginConfig::default(), &mut changes).await,
        "got: {changes:?}"
    );

    assert_eq!(
        executor.files()[std::path::Path::new(PASSWDQC_CONF)],
        "min=disabled,disabled,disabled,disabled,14\nmax=72\npassphrase=3\nmatch=4\n\
         similar=deny\nrandom=0\nenforce=everyone\nretry=3\n"
    );
}

/// The stack is never edited, so a value an inline option decides is the
/// operator's to change and the run must not report success.
#[tokio::test]
async fn apply_refuses_a_value_the_stack_line_decides() {
    let conf = "min=disabled,disabled,disabled,disabled,14\nrandom=0\nenforce=everyone\n";
    let executor = Arc::new(host(
        &format!("config={PASSWDQC_CONF} enforce=none"),
        Some(conf),
    ));
    let ctx = Context::with_executor(executor.clone());
    let mut changes = Vec::new();

    assert!(!apply(&ctx, &PluginConfig::default(), &mut changes).await);

    assert_eq!(executor.files()[std::path::Path::new(PASSWDQC_CONF)], conf);
    assert!(
        changes
            .iter()
            .any(|change| !change.change_success && change.change_description.contains("inline")),
        "got: {changes:?}"
    );
}

#[tokio::test]
async fn validate_previews_what_apply_writes() {
    let ctx = Context::with_executor(Arc::new(gentoo(GENTOO_CONF)));
    let preview = validate(&ctx, &nist())
        .await
        .expect("the stack loads pam_passwdqc");
    assert!(preview.issues.is_empty());
    assert_eq!(
        preview.compliant_count, 1,
        "max=72 already meets the policy"
    );
    assert_eq!(
        preview.estimated_changes,
        [
            "passwdqc enforce will change: none -> everyone",
            "passwdqc min will change: disabled,24,11,8,7 -> 15,15,15,15,15 \
             (nist-800-63b password policy: no composition rules)",
        ]
    );
}
