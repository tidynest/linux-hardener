//! The masthead: wordmark, the seven pages in two groups, and the theme
//! quick-switch, on one row across the top of the window.
//!
//! Navigation sits on top rather than down the side so that a page has the
//! whole window width. The dashboard's nine area plates and the fleet tables
//! are both wider than they are tall. The build identity is on the Settings
//! page, under About.

use super::ThemeToggle;
use super::icons::IconMark;
use crate::designs;
use leptos::prelude::*;
use leptos_router::components::A;

/// Pages about this machine.
const LOCAL: &[(&str, &str)] = &[
    ("/", "Dashboard"),
    ("/analysis", "Analysis"),
    ("/hardening", "Hardening"),
];

/// Pages about machines reached over SSH, and the scan timer.
const FLEET: &[(&str, &str)] = &[
    ("/fleet", "Hosts"),
    ("/fleet-apply", "Fleet Apply"),
    ("/scheduler", "Scheduler"),
];

#[component]
pub fn Masthead() -> impl IntoView {
    view! {
        <header class="masthead">
            {designs::masthead_part()}
            <span class="wordmark">
                <IconMark class="wordmark-mark"/>
                "Linux Hardener"
            </span>
            <nav class="masthead-nav" aria-label="Main navigation">
                <NavGroup label="This machine" links=LOCAL/>
                <NavGroup label="Fleet" links=FLEET/>
            </nav>
            <div class="masthead-end">
                <ThemeToggle/>
                <A href="/settings" attr:class="nav-link">"Settings"</A>
            </div>
        </header>
    }
}

/// One group of page links. The router marks the open page with
/// `aria-current`, which is also what the stylesheet reads.
#[component]
fn NavGroup(label: &'static str, links: &'static [(&'static str, &'static str)]) -> impl IntoView {
    view! {
        <ul class="nav-group" aria-label=label>
            {links
                .iter()
                .map(|&(href, name)| view! { <li><A href=href attr:class="nav-link">{name}</A></li> })
                .collect::<Vec<_>>()}
        </ul>
    }
}
