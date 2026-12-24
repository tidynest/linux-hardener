//! Plain Letter. Its rules are in `designs/plain-letter.css`.

use super::{ConfigureView, FindingsView};
use crate::types::Finding;
use leptos::prelude::*;

pub fn dashboard() -> AnyView {
    super::tempered_steel::dashboard()
}

pub fn masthead_part() -> AnyView {
    ().into_any()
}

pub fn findings_part(_view: FindingsView) -> AnyView {
    ().into_any()
}

pub fn finding_part(_finding: &Finding) -> AnyView {
    ().into_any()
}

pub fn configure_part(_view: ConfigureView) -> AnyView {
    ().into_any()
}

pub fn mini() -> AnyView {
    ().into_any()
}
