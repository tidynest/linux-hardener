#![cfg(test)]
//
// The declaration in `modal.rs` is already gated. This line is for the
// validators that decide test context by looking for `cfg(test)` in the file
// they are reading.

//! Unit tests for [`modal`](super).
//!
//! Only the index choice is covered here. Everything around it needs a DOM and
//! is covered by `gui-tests/tests/modal.spec.js`.

use super::*;

#[test]
fn tab_wraps_from_the_last_stop_to_the_first() {
    assert_eq!(wrapped_tab_stop(3, Some(2), false), Some(0));
}

#[test]
fn shift_tab_wraps_from_the_first_stop_to_the_last() {
    assert_eq!(wrapped_tab_stop(3, Some(0), true), Some(2));
}

/// Focus is on the dialog itself just after it opens.
#[test]
fn from_the_dialog_itself_tab_enters_at_either_end() {
    assert_eq!(wrapped_tab_stop(3, None, false), Some(0));
    assert_eq!(wrapped_tab_stop(3, None, true), Some(2));
}

/// Between the ends the browser moves focus, which keeps the segments of a
/// date input reachable.
#[test]
fn a_press_that_stays_inside_is_left_to_the_browser() {
    assert_eq!(wrapped_tab_stop(3, Some(0), false), None);
    assert_eq!(wrapped_tab_stop(3, Some(1), false), None);
    assert_eq!(wrapped_tab_stop(3, Some(1), true), None);
    assert_eq!(wrapped_tab_stop(3, Some(2), true), None);
}

#[test]
fn a_single_stop_wraps_to_itself() {
    assert_eq!(wrapped_tab_stop(1, Some(0), false), Some(0));
    assert_eq!(wrapped_tab_stop(1, Some(0), true), Some(0));
}

#[test]
fn no_stops_gives_no_index() {
    assert_eq!(wrapped_tab_stop(0, None, false), None);
    assert_eq!(wrapped_tab_stop(0, None, true), None);
}
