//! Dashboard: the state of this machine at a glance. Each design draws the
//! page its own way, from the components they share.

use crate::designs;
use leptos::prelude::*;

#[component]
pub fn DashboardPage() -> impl IntoView {
    view! { <article class="dashboard-page">{designs::dashboard()}</article> }
}
