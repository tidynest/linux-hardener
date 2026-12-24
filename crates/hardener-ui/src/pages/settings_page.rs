//! Settings page: Appearance (theme plates) + About. Presentational over
//! the shared `AppState.theme` signal (via `ThemePicker`); the About block is
//! static compile-time build info. No Save - theme applies live on selection.

use crate::components::ThemePicker;
use leptos::prelude::*;

#[component]
pub fn SettingsPage() -> impl IntoView {
    view! {
        <div class="settings-page">
            <header class="page-head">
                <div>
                    <h1>"Settings"</h1>
                    <p>"Choose how Hardener looks and see what you are running."</p>
                </div>
            </header>

            <section class="settings-block">
                <div class="settings-block-head">
                    <h2>"Appearance"</h2>
                    <p>"Pick a colour theme. It applies instantly and is remembered on this device."</p>
                </div>
                <ThemePicker/>
            </section>

            <section class="settings-block settings-about-block">
                <h2>"About"</h2>
                <dl class="settings-about">
                    <div class="settings-about-row">
                        <dt>"Application"</dt>
                        <dd>"Linux Hardener"</dd>
                    </div>
                    <div class="settings-about-row">
                        <dt>"Description"</dt>
                        <dd>
                            "Audit and harden a Linux system against a curated security baseline."
                        </dd>
                    </div>
                    <div class="settings-about-row">
                        <dt>"Version"</dt>
                        <dd>{env!("CARGO_PKG_VERSION")}</dd>
                    </div>
                    <div class="settings-about-row">
                        <dt>"Build"</dt>
                        <dd>{env!("HARDENER_BUILD_IDENTITY")}</dd>
                    </div>
                </dl>
            </section>
        </div>
    }
}
