#![cfg(test)]
//
// Already gated by the module declaration. Repeated here because several
// validators look for `cfg(test)` in the file they are reading.

//! What a test notification is sent with when the form has unsaved edits.
//!
//! The form shows part of the notification settings. What it shows has to win,
//! or the test checks something other than the screen, and what it does not
//! show has to stay, or the test fails on a setup that works.

use super::*;
use hardener_scheduler::config::WebhookFormat;
use hardener_types::scheduler::NotificationUiConfig;

const SAVED: &str = "\
[scheduler.notifications.email]
enabled = true
smtp_host = \"smtp.example.invalid\"
smtp_port = 465
recipients = [\"ops@example.invalid\"]
from_address = \"scanner@example.invalid\"

[scheduler.notifications.webhooks]
enabled = true

[[scheduler.notifications.webhooks.endpoints]]
name = \"ops-channel\"
url = \"https://saved.invalid/hook\"
format = \"slack\"

[scheduler.notifications.webhooks.endpoints.headers]
Authorization = \"Bearer ${HARDENER_AUTH_TOKEN}\"

[[scheduler.notifications.webhooks.endpoints]]
name = \"second\"
url = \"https://second.invalid/hook\"
";

/// A form with the webhook on at `url` and email off.
fn form_with_url(url: &str) -> NotificationUiConfig {
    let mut form = NotificationUiConfig::default();
    form.webhooks.enabled = true;
    form.webhooks.url = url.to_string();
    form.webhooks.format = "discord".to_string();
    form
}

#[test]
fn the_unsaved_url_wins_and_the_unmodelled_endpoint_keys_survive() {
    let form = form_with_url("https://saved.invalid/typed");
    let config = notification_test_config(SAVED, Some(&form)).expect("the form is valid");
    let endpoints = &config.notifications.webhooks.endpoints;

    assert_eq!(endpoints[0].url, "https://saved.invalid/typed");
    assert_eq!(endpoints[0].format, WebhookFormat::Discord);
    assert_eq!(endpoints[0].name, "ops-channel");
    assert_eq!(
        endpoints[0]
            .headers
            .get("Authorization")
            .map(String::as_str),
        Some("Bearer ${HARDENER_AUTH_TOKEN}")
    );
    assert_eq!(endpoints.len(), 2, "the endpoint not on screen stays");
    assert_eq!(endpoints[1].url, "https://second.invalid/hook");
}

/// The headers can hold a token, which only the server it was saved for may see.
#[test]
fn the_saved_headers_do_not_follow_the_url_to_another_origin() {
    for url in [
        "https://typed.invalid/hook",
        "http://saved.invalid/hook",
        "https://saved.invalid:8443/hook",
        "https://saved.invalid@typed.invalid/hook",
    ] {
        let config =
            notification_test_config(SAVED, Some(&form_with_url(url))).expect("the form is valid");
        let endpoint = &config.notifications.webhooks.endpoints[0];

        assert_eq!(endpoint.url, url);
        assert!(endpoint.headers.is_empty(), "{url} must get no headers");
    }
}

#[test]
fn unsaved_recipients_win_and_the_smtp_settings_survive() {
    let mut form = NotificationUiConfig::default();
    form.email.enabled = true;
    form.email.recipients = vec!["typed@example.invalid".to_string()];
    form.email.from_address = "typed-from@example.invalid".to_string();
    let config = notification_test_config(SAVED, Some(&form)).expect("the form is valid");
    let email = &config.notifications.email;

    assert_eq!(email.recipients, ["typed@example.invalid"]);
    assert_eq!(email.from_address, "typed-from@example.invalid");
    assert_eq!(email.smtp_host, "smtp.example.invalid");
    assert_eq!(email.smtp_port, 465);
}

/// `NotificationDispatcher::new` builds a notifier only for an enabled channel,
/// so the flags are what decide whether anything is sent.
#[test]
fn a_channel_switched_off_in_the_form_is_off_for_the_test() {
    let config = notification_test_config(SAVED, Some(&NotificationUiConfig::default()))
        .expect("the form is valid");

    assert!(!config.notifications.webhooks.enabled);
    assert!(!config.notifications.email.enabled);
}

#[test]
fn a_url_the_save_would_refuse_is_refused_by_the_test() {
    for url in [
        "",
        "   ",
        "https://typed.invalid/\u{7f}hook",
        "not a url",
        "typed.invalid/hook",
        "ftp://typed.invalid/hook",
        "http://10.0.0.5/hook",
    ] {
        assert!(
            notification_test_config(SAVED, Some(&form_with_url(url))).is_err(),
            "{url:?} must be refused"
        );
    }
}

#[test]
fn a_webhook_typed_before_any_config_exists_can_be_tested() {
    let form = form_with_url("https://typed.invalid/hook");
    let config = notification_test_config("", Some(&form)).expect("the form is valid");
    let endpoints = &config.notifications.webhooks.endpoints;

    assert_eq!(endpoints.len(), 1);
    assert_eq!(endpoints[0].url, "https://typed.invalid/hook");
}

#[test]
fn without_a_form_the_saved_config_is_tested() {
    let config = notification_test_config(SAVED, None).expect("the saved config parses");

    assert!(config.notifications.email.enabled);
    assert_eq!(
        config.notifications.webhooks.endpoints[0].url,
        "https://saved.invalid/hook"
    );
}
