#![cfg(test)]
//
// The module declaration that pulls this file in is already gated, so this
// inner attribute changes nothing about what is compiled. It is here so the
// file says what it is on its own terms: several validators decide test
// context by looking for `cfg(test)` in the file they are reading, and a
// test module that moved out of its source file would otherwise be judged as
// production code by every one of them.

//! Unit tests for the parsing half of [`staleness`]. What a scan reports is
//! settled in `tests/ssh_mock_tests.rs`.

use super::*;

#[test]
fn the_newest_file_is_picked_with_its_own_time() {
    assert_eq!(
        newest(&["/a", "/b", "/c"], "100\n300\n200\n"),
        Some(("/b", 300))
    );
}

#[test]
fn times_that_do_not_match_the_files_name_no_file() {
    assert_eq!(newest(&["/a", "/b"], "100\n"), None, "one line short");
    assert_eq!(newest(&["/a"], "100\n200\n"), None, "one line over");
    assert_eq!(newest(&["/a", "/b"], "100\nsoon\n"), None, "not a number");
    assert_eq!(newest(&["/a"], ""), None, "no output");
}

#[test]
fn an_active_unit_gives_the_time_of_its_last_state_change() {
    assert_eq!(
        last_load("ActiveState=active\nStateChangeTimestamp=@1798135418\n"),
        Some(1_798_135_418)
    );
    assert_eq!(
        last_load("StateChangeTimestamp=@1798135418\nActiveState=active\n"),
        Some(1_798_135_418),
        "the order systemctl prints the properties in must not matter"
    );
}

#[test]
fn a_unit_that_is_not_active_or_has_no_readable_time_gives_none() {
    for shown in [
        "ActiveState=inactive\nStateChangeTimestamp=@1798135418\n",
        "ActiveState=reloading\nStateChangeTimestamp=@1798135418\n",
        "ActiveState=active\nStateChangeTimestamp=\n",
        "ActiveState=active\nStateChangeTimestamp=Thu 2026-12-24 10:00:00 CET\n",
        "ActiveState=active\nStateChangeTimestamp=@soon\n",
        "StateChangeTimestamp=@1798135418\n",
    ] {
        assert_eq!(last_load(shown), None, "{shown:?}");
    }
    assert_eq!(last_load(""), None, "no output");
}
