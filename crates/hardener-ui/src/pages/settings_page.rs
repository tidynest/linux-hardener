//! Settings page: Appearance (the design, then its colours) and About. The two
//! pickers write the shared `AppState.design` and `AppState.theme` signals, so
//! a choice applies at once and there is no Save. About is build information
//! fixed at compile time.

use crate::components::{DesignPicker, ThemePicker};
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
                    <p>"Pick a design, then its colours. Both apply instantly and are remembered on this device."</p>
                </div>
                <h3 class="settings-choice">"Design"</h3>
                <DesignPicker/>
                <h3 class="settings-choice">"Colours"</h3>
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
