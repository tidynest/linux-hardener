//! Notification configuration section (presentational): email + webhook
//! toggle-reveal fields over the shared `SchedulerForm`, plus the contextual
//! Test Notification action. The page owns the config sync and the single Save;
//! only the test handler lives here.

use crate::components::form_helpers;
use crate::state::{AppState, SchedulerForm};
use crate::tauri_bindings;
use leptos::prelude::*;

/// Where to get the webhook URL for a destination. An unknown or empty format
/// is treated as custom JSON, which is what a save writes for it.
fn webhook_url_hint(format: &str) -> &'static str {
    match format {
        "slack" => {
            "In Slack, create an app, turn on Incoming Webhooks, add a webhook to a channel \
             and copy its URL."
        }
        "discord" => {
            "In Discord, open the channel's settings, then Integrations, create a webhook \
             and copy its URL."
        }
        _ => {
            "Use the http or https URL of a service that accepts a JSON POST. Local and \
             private network addresses are refused."
        }
    }
}

#[component]
pub fn NotificationSection(form: SchedulerForm) -> impl IntoView {
    let app_state = expect_context::<AppState>();
    let test_result = RwSignal::new(None::<(bool, String)>);

    let handle_test = move |_| {
        app_state.is_testing_notification.set(true);
        test_result.set(None);
        let mut notifications = app_state
            .scheduler_config
            .get_untracked()
            .unwrap_or_default()
            .notifications;
        form.write_notifications(&mut notifications);
        leptos::task::spawn_local(async move {
            match tauri_bindings::invoke_test_notification(notifications).await {
                Ok(result) => test_result.set(Some((result.success, result.message))),
                Err(e) => test_result.set(Some((false, format!("Request failed: {e}")))),
            }
            app_state.is_testing_notification.set(false);
        });
    };

    view! {
        <div class="notification-section">
            // The two toggles sit on one screen and neither referenced the
            // other, so this section offered to deliver the results of a
            // scanner that is switched off, with a recipient and a From address
            // configured and nothing remarking on it.
            //
            // The claim is checked rather than assumed: `Daemon::start` returns
            // `Config("Scheduler is disabled in configuration")` before it
            // builds a scheduler, so with this off nothing reaches a dispatcher
            // on its own. Test Notification is an explicit user action and does
            // still send, which is why the note says so instead of claiming
            // these settings do nothing.
            <Show when=move || !form.enabled.get()>
                <p class="scheduler-override-note">
                    "Scheduled scanning is off, so these are not sent automatically. \
                     Test Notification still sends."
                </p>
            </Show>

            <div class="notification-channels">
                <div class="notification-channel">
                    <h3>"Email"</h3>
                    <label class="toggle-switch">
                        <input
                            type="checkbox"
                            class="toggle-switch-input"
                            prop:checked=move || form.email_enabled.get()
                            on:change=move |ev| form.email_enabled.set(form_helpers::checkbox_checked(&ev))
                        />
                        <span class="toggle-switch-label">"Enable email notifications"</span>
                    </label>
                    <Show when=move || form.email_enabled.get()>
                        <div class="form-row">
                            <label class="form-label" for="email-recipients">"Recipients"</label>
                            <input
                                id="email-recipients"
                                type="text"
                                class="form-input"
                                placeholder="admin@example.com, ops@example.com"
                                prop:value=move || form.email_recipients.get()
                                on:input=move |ev| form.email_recipients.set(form_helpers::input_value(&ev))
                            />
                            <span class="form-hint">"Comma-separated email addresses"</span>
                        </div>
                        <div class="form-row">
                            <label class="form-label" for="email-from">"From address"</label>
                            <input
                                id="email-from"
                                type="text"
                                class="form-input"
                                placeholder="hardener@example.com"
                                prop:value=move || form.email_from.get()
                                on:input=move |ev| form.email_from.set(form_helpers::input_value(&ev))
                            />
                        </div>
                        <div class="form-row">
                            <span class="form-hint">
                                "The mail server is set in config.toml, under \
                                 [scheduler.notifications.email]: smtp_host, smtp_port, smtp_tls and \
                                 smtp_username. The password is read from HARDENER_SMTP_PASSWORD."
                            </span>
                        </div>
                    </Show>
                </div>

                <div class="notification-channel">
                    <h3>"Webhook"</h3>
                    <label class="toggle-switch">
                        <input
                            type="checkbox"
                            class="toggle-switch-input"
                            prop:checked=move || form.webhook_enabled.get()
                            on:change=move |ev| form.webhook_enabled.set(form_helpers::checkbox_checked(&ev))
                        />
                        <span class="toggle-switch-label">"Enable webhook notifications"</span>
                    </label>
                    <Show when=move || form.webhook_enabled.get()>
                        <div class="form-row">
                            <label class="form-label" for="webhook-url">"Endpoint URL"</label>
                            <input
                                id="webhook-url"
                                type="url"
                                class="form-input is-machine"
                                placeholder="https://hooks.slack.com/services/..."
                                prop:value=move || form.webhook_url.get()
                                on:input=move |ev| form.webhook_url.set(form_helpers::input_value(&ev))
                            />
                        </div>
                        <div class="form-row">
                            <label class="form-label" for="webhook-format">"Destination"</label>
                            <select
                                id="webhook-format"
                                class="form-select"
                                prop:value=move || form.webhook_format.get()
                                on:change=move |ev| form.webhook_format.set(form_helpers::select_value(&ev))
                            >
                                <option value="generic">"Custom JSON"</option>
                                <option value="slack">"Slack"</option>
                                <option value="discord">"Discord"</option>
                            </select>
                            <span class="form-hint">
                                {move || webhook_url_hint(&form.webhook_format.get())}
                            </span>
                        </div>
                    </Show>
                </div>
            </div>

            <div class="notification-actions">
                <button
                    class="btn btn-secondary"
                    on:click=handle_test
                    disabled=move || app_state.is_testing_notification.get()
                >
                    {move || {
                        if app_state.is_testing_notification.get() {
                            "Sending..."
                        } else {
                            "Test Notification"
                        }
                    }}
                </button>
                // Always-present live region so the test result is announced
                // when it appears (a region that only mounts with its content
                // is not reliably read by screen readers).
                <div class="notification-test-region" role="status" aria-live="polite">
                    {move || {
                        test_result
                            .get()
                            .map(|(ok, msg)| {
                                let class = if ok {
                                    "scheduler-save-status is-ok"
                                } else {
                                    "scheduler-save-status is-fail"
                                };
                                view! { <span class=class>{msg}</span> }
                            })
                    }}
                </div>
            </div>
        </div>
    }
}
