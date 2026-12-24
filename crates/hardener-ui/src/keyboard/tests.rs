#![cfg(test)]
//! Unit tests for [`keyboard`](super).

use super::page_shortcut;

// Not the sidebar order: 6 and 7 were appended so that 1 to 5 kept their pages.
#[test]
fn number_keys_map_to_their_pages() {
    let routes: Vec<_> = ["1", "2", "3", "4", "5", "6", "7"]
        .into_iter()
        .map(page_shortcut)
        .collect();

    assert_eq!(
        routes,
        [
            "/",
            "/analysis",
            "/hardening",
            "/fleet",
            "/scheduler",
            "/fleet-apply",
            "/settings",
        ]
        .map(Some)
    );
}

#[test]
fn other_keys_are_not_page_shortcuts() {
    for key in ["0", "8", "s", "Escape"] {
        assert_eq!(page_shortcut(key), None, "{key}");
    }
}
