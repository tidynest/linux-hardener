#![cfg(test)]
//! Unit tests for [`state`](super).

use super::AppState;
use leptos::prelude::*;

#[test]
fn a_scan_begins_only_while_no_other_scan_runs() {
    for (plain, deep, begins) in [
        (false, false, true),
        (true, false, false),
        (false, true, false),
        (true, true, false),
    ] {
        let state = AppState::default();
        state.is_scanning.set(plain);
        state.deep_scan_running.set(deep);

        assert_eq!(state.begin_scan(), begins, "plain {plain}, deep {deep}");
        assert_eq!(
            state.is_scanning.get_untracked(),
            plain || begins,
            "a refused start changes nothing: plain {plain}, deep {deep}"
        );
    }
}
