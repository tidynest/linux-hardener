#![cfg(test)]
//
// The module declaration that pulls this file in is already gated, so this
// inner attribute changes nothing about what is compiled. It is here so the
// file says what it is on its own terms: several validators decide test
// context by looking for `cfg(test)` in the file they are reading, and a test
// module that moved out of its source file would otherwise be judged as
// production code by every one of them.

//! Unit tests for [`validation`](super).
//!
//! Split out of `validation.rs`. This file sits in the `validation/`
//! directory beside it, which the 2018 path rules allow with no `mod.rs` and
//! no `#[path]`, so `super` still resolves to `crate::validation` and every
//! import carried across unchanged, private items included.

use super::*;

/// The home directory the checks below resolve `~` and dotfile prefixes through.
///
/// A host without one is a broken test environment, not a reason to skip. Nine
/// of these tests once opened with `if let Some(home) = dirs::home_dir()` and no
/// `else`, so on such a host they asserted nothing whatsoever and still reported
/// green. That is precisely backwards for this module: it decides whether a path
/// the desktop was handed may be written to, and the paths it is strictest about
/// (`~/.ssh/`, `~/.bashrc`) are the ones only expressible relative to a home.
/// Failing loudly on a missing home tells the truth; passing silently does not.
fn test_home() -> PathBuf {
    dirs::home_dir().expect("these tests need a home directory; the checks under test resolve one")
}

#[test]
fn ipc_string_accepts_normal_text() {
    assert!(validate_ipc_string("Hello World 123", "test").is_ok());
}

#[test]
fn ipc_string_accepts_empty() {
    assert!(validate_ipc_string("", "test").is_ok());
}

#[test]
fn ipc_string_accepts_tab() {
    assert!(validate_ipc_string("line\ttab", "test").is_ok());
}

#[test]
fn ipc_string_rejects_null_byte() {
    assert!(validate_ipc_string("hello\x00world", "test").is_err());
}

#[test]
fn ipc_string_rejects_newline() {
    assert!(validate_ipc_string("line\nbreak", "test").is_err());
}

/// DEL is the control character that sits above space, not below it.
///
/// The guard tested `b < 0x20`, so `0x7F` passed a check whose name, doc
/// comment and error message all say it rejects control characters. Reached
/// live: `wtype -k Delete` inserts a literal DEL rather than deleting, so the
/// desktop's webhook URL field held one and the save wrote it to the config as
/// an endpoint URL. An operator pasting from a terminal arrives the same way.
#[test]
fn ipc_string_rejects_delete_character() {
    assert!(validate_ipc_string("hello\u{7f}world", "test").is_err());
    // The control: the boundary either side of DEL is still accepted, so the
    // fix cannot have been a blanket refusal of everything above `~`.
    assert!(validate_ipc_string("hello~world", "test").is_ok());
    assert!(validate_ipc_string("hello\u{80}world", "test").is_ok());
}

#[test]
fn ipc_string_rejects_oversize() {
    let big = "a".repeat(MAX_IPC_STRING_LEN + 1);
    assert!(validate_ipc_string(&big, "test").is_err());
}

#[test]
fn ipc_string_accepts_max_size() {
    let exact = "a".repeat(MAX_IPC_STRING_LEN);
    assert!(validate_ipc_string(&exact, "test").is_ok());
}

#[test]
fn plugin_ids_accepts_full_id() {
    assert!(validate_plugin_ids(&["kernel-hardening".into()]).is_ok());
}

#[test]
fn plugin_ids_accepts_short_id() {
    assert!(validate_plugin_ids(&["ssh".into(), "firewall".into()]).is_ok());
}

/// Every entry this guard admits selects exactly one plugin, and the plugin it
/// selects is the one it was derived from. Driven from the registry, because a
/// hand-written list of sixteen strings is precisely what this guard used to
/// be, and the one failure such a list cannot see is itself disagreeing with
/// the registry.
///
/// The pairing is the point, not the acceptance. An id this guard admits and
/// the scan filter then matches against nothing is a scan that runs no plugin
/// and reports success; one it matches against two is a scan that runs a plugin
/// the operator did not name. Both are silent, and both become reachable the
/// day a plugin is added or renamed and only one of the two lists is updated.
///
/// A plugin id with no hyphen has one spelling rather than two, and this test
/// stays true of it: both derived entries are then the full id.
#[test]
fn every_admitted_id_selects_the_one_plugin_it_names() {
    let registry = hardener_plugins::create_plugin_registry();
    let ids: Vec<String> = registry
        .list()
        .expect("the registry lists its plugins")
        .iter()
        .map(|p| p.plugin_id.as_str().to_string())
        .collect();
    assert!(!ids.is_empty(), "an empty registry would pass vacuously");

    for (index, full) in ids.iter().enumerate() {
        let short = full.split('-').next().expect("split yields one part");
        for entry in [full.as_str(), short] {
            let owned = entry.to_string();
            assert!(
                validate_plugin_ids(std::slice::from_ref(&owned)).is_ok(),
                "'{entry}' names {full} and must be admitted"
            );

            let selected: Vec<usize> = ids
                .iter()
                .enumerate()
                .filter(|(_, id)| hardener_types::plugin_id_named_by(id, entry))
                .map(|(i, _)| i)
                .collect();
            assert_eq!(
                selected,
                vec![index],
                "'{entry}' must select {full} and nothing else"
            );
        }
    }
}

#[test]
fn plugin_ids_rejects_unknown() {
    assert!(validate_plugin_ids(&["nonexistent".into()]).is_err());
}

#[test]
fn plugin_ids_rejects_argument_injection() {
    assert!(validate_plugin_ids(&["--config".into()]).is_err());
}

#[test]
fn plugin_ids_accepts_empty_list() {
    assert!(validate_plugin_ids(&[]).is_ok());
}

#[test]
fn checkpoint_id_accepts_valid() {
    assert!(validate_checkpoint_id("cp_1740000000000_abcdef01").is_ok());
}

#[test]
fn checkpoint_id_rejects_path_traversal() {
    assert!(validate_checkpoint_id("../../../etc/shadow").is_err());
}

#[test]
fn checkpoint_id_rejects_flag_injection() {
    assert!(validate_checkpoint_id("--format").is_err());
}

#[test]
fn checkpoint_id_rejects_empty() {
    assert!(validate_checkpoint_id("").is_err());
}

#[test]
fn checkpoint_id_rejects_wrong_prefix() {
    assert!(validate_checkpoint_id("xx_123_abcdef01").is_err());
}

#[test]
fn checkpoint_name_accepts_valid() {
    assert!(validate_checkpoint_name("My Backup 2026-02").is_ok());
}

#[test]
fn checkpoint_name_accepts_underscores() {
    assert!(validate_checkpoint_name("pre_update_snapshot").is_ok());
}

#[test]
fn checkpoint_name_rejects_empty() {
    assert!(validate_checkpoint_name("").is_err());
}

#[test]
fn checkpoint_name_rejects_oversize() {
    let long = "a".repeat(256);
    assert!(validate_checkpoint_name(&long).is_err());
}

#[test]
fn checkpoint_name_rejects_shell_metachar() {
    assert!(validate_checkpoint_name("$(rm -rf /)").is_err());
}

#[test]
fn checkpoint_name_rejects_backtick() {
    assert!(validate_checkpoint_name("`whoami`").is_err());
}

// --- Path helper tests ---

#[test]
fn path_traversal_rejects_dotdot() {
    assert!(reject_path_traversal(Path::new("/etc/linux-hardener/../../shadow")).is_err());
}

#[test]
fn path_traversal_accepts_clean_path() {
    assert!(reject_path_traversal(Path::new("/etc/linux-hardener/config.toml")).is_ok());
}

#[test]
fn dangerous_path_detects_proc() {
    assert!(is_dangerous_path(Path::new("/proc/self/environ")));
}

#[test]
fn dangerous_path_detects_shadow() {
    assert!(is_dangerous_path(Path::new("/etc/shadow")));
}

#[test]
fn dangerous_path_detects_ssh_dir() {
    assert!(is_dangerous_path(&test_home().join(".ssh/id_rsa")));
}

#[test]
fn dangerous_path_allows_safe_location() {
    assert!(!is_dangerous_path(Path::new(
        "/etc/linux-hardener/config.toml"
    )));
}

#[test]
fn expand_home_resolves_tilde() {
    let result = expand_home("~/Documents/report.txt").unwrap();
    assert_eq!(result, test_home().join("Documents/report.txt"));
}

#[test]
fn expand_home_passes_absolute() {
    let result = expand_home("/etc/config.toml").unwrap();
    assert_eq!(result, PathBuf::from("/etc/config.toml"));
}

// --- Privileged config path tests ---

#[test]
fn privileged_config_rejects_etc_shadow() {
    assert!(validate_privileged_config_path("/etc/shadow").is_err());
}

#[test]
fn privileged_config_rejects_traversal() {
    assert!(validate_privileged_config_path("/etc/linux-hardener/../../shadow").is_err());
}

#[test]
fn privileged_config_rejects_proc() {
    assert!(validate_privileged_config_path("/proc/self/environ").is_err());
}

// --- User config path tests ---

#[test]
fn user_config_accepts_toml_in_downloads() {
    let path = format!("{}/Downloads/custom.toml", test_home().display());
    assert!(validate_user_config_path(&path).is_ok());
}

#[test]
fn user_config_rejects_non_toml() {
    assert!(validate_user_config_path("/tmp/evil.sh").is_err());
}

#[test]
fn user_config_rejects_proc() {
    assert!(validate_user_config_path("/proc/cpuinfo").is_err());
}

#[test]
fn user_config_rejects_ssh_dir() {
    // `.toml`, deliberately. The old input was `~/.ssh/id_rsa`, which this
    // function rejects for having the wrong extension and never asks the
    // dangerous-path guard about at all: a mutation dropping ".ssh" from
    // DANGEROUS_DOTFILES left the test green (#132). A config file that is
    // genuinely named like one reaches the guard, which is what the test's
    // name claims it covers.
    let path = format!("{}/.ssh/config.toml", test_home().display());
    assert!(
        validate_user_config_path(&path).is_err(),
        "a .toml inside ~/.ssh must be refused by the dangerous-path guard rather than accepted \
         for having the right extension"
    );
    // And the guard itself, named directly, because the end-to-end call above
    // has more than one reason to fail and only one of them is this one.
    assert!(is_dangerous_path(Path::new(&path)));
}

// --- Output path tests ---

#[test]
fn output_path_accepts_documents() {
    let path = format!("{}/Documents/report.html", test_home().display());
    assert!(validate_output_path(&path).is_ok());
}

#[test]
fn output_path_accepts_tmp() {
    assert!(validate_output_path("/tmp/report.json").is_ok());
}

#[test]
fn output_path_rejects_bashrc() {
    let path = format!("{}/.bashrc", test_home().display());
    assert!(validate_output_path(&path).is_err());
}

#[test]
fn output_path_rejects_etc() {
    assert!(validate_output_path("/etc/cron.d/evil").is_err());
}

#[test]
fn output_path_rejects_ssh_authorized_keys() {
    let path = format!("{}/.ssh/authorized_keys", test_home().display());
    assert!(validate_output_path(&path).is_err());
    // The end-to-end refusal above comes from the output allow-list, which
    // ~/.ssh is not on, so it would stand whatever DANGEROUS_DOTFILES held: a
    // mutation dropping ".ssh" left it green (#132). The guard this test is
    // named for is asserted directly, because no output path can both satisfy
    // the allow-list and be a dangerous dotfile, and a test that cannot reach
    // its subject end to end should say so rather than imply it did.
    assert!(
        is_dangerous_path(Path::new(&path)),
        "~/.ssh must be a dangerous path in its own right, not merely off the output allow-list"
    );
}

// --- SSH key path tests ---

#[test]
fn ssh_key_accepts_standard_path() {
    // The tilde form is the subject here, so the home is a precondition rather
    // than an input: `validate_ssh_key_path` resolves it itself.
    test_home();
    assert!(validate_ssh_key_path("~/.ssh/id_ed25519").is_ok());
}

#[test]
fn ssh_key_rejects_outside_ssh_dir() {
    assert!(validate_ssh_key_path("/etc/ssl/private/server.key").is_err());
}

#[test]
fn ssh_key_rejects_traversal_escape() {
    assert!(validate_ssh_key_path("~/.ssh/../../etc/shadow").is_err());
}

#[test]
fn ssh_key_rejects_absolute_outside() {
    let path = format!("{}/Documents/key.pem", test_home().display());
    assert!(validate_ssh_key_path(&path).is_err());
}

/// A channel switched on with nowhere to send is refused, and one switched off
/// is not.
///
/// The off arms are the control and are the reason this is one test rather
/// than two: a check written as "webhooks with no URL is an error" alone is
/// satisfied by refusing every config, and the operator who has never touched
/// notifications could then save nothing at all.
#[test]
fn a_notification_channel_that_cannot_notify_is_refused() {
    use hardener_types::scheduler::NotificationUiConfig;

    let mut config = NotificationUiConfig::default();
    assert!(
        validate_notification_channels(&config).is_ok(),
        "the control: notifications untouched must save"
    );

    config.webhooks.enabled = true;
    let refusal = validate_notification_channels(&config)
        .expect_err("webhooks on with no URL sends nothing and must be refused");
    assert!(
        refusal.contains("endpoint URL"),
        "the refusal must name the field to fill: {refusal}"
    );

    // Whitespace is not a URL. The form trims nothing, so a space typed into
    // the field would otherwise satisfy a bare `is_empty` and write an
    // endpoint list the daemon then rejects one layer down.
    config.webhooks.url = "   ".to_string();
    assert!(
        validate_notification_channels(&config).is_err(),
        "a whitespace-only URL is no URL"
    );

    // The notifier skips such a URL with only a log line, so saving it would
    // leave the webhook on and silent.
    config.webhooks.url = "hooks.example.com/services/x".to_string();
    let refusal = validate_notification_channels(&config)
        .expect_err("a URL with no scheme is never posted to and must be refused");
    assert!(
        refusal.contains("endpoint URL"),
        "the refusal must name the field to correct: {refusal}"
    );
    config.webhooks.enabled = false;
    assert!(
        validate_notification_channels(&config).is_ok(),
        "the control: a webhook that is off may keep an unusable URL"
    );
    config.webhooks.enabled = true;

    config.webhooks.url = "https://hooks.example.com/services/x".to_string();
    assert!(
        validate_notification_channels(&config).is_ok(),
        "the control: a webhook with a URL must save"
    );

    config.email.enabled = true;
    config.email.recipients = vec![String::new(), "  ".to_string()];
    let refusal = validate_notification_channels(&config)
        .expect_err("email on with only blank recipients sends nothing and must be refused");
    assert!(
        refusal.contains("recipient"),
        "the refusal must name the field to fill: {refusal}"
    );

    config.email.recipients = vec!["ops@example.com".to_string()];
    assert!(
        validate_notification_channels(&config).is_ok(),
        "the control: both channels configured must save"
    );
}
