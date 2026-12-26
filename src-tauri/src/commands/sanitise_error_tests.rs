#![cfg(test)]
//
// The module declaration that pulls this file in is already gated, so this
// inner attribute changes nothing about what is compiled. It is here so the
// file says what it is on its own terms, following `fleet_tests.rs`.

//! Tests for [`sanitise_error`](super::sanitise_error), which cuts filesystem
//! paths out of an error before the GUI shows it.

use super::*;

/// The path used to be cut at character positions in a byte string, so each
/// `å`, `ä` or `ö` ahead of it moved the cut one byte too far to the left.
#[test]
fn swedish_letters_before_a_path_do_not_move_the_cut() {
    assert_eq!(
        sanitise_error("Åtkomst nekad, kan inte läsa /home/anna/fil.txt: försök igen"),
        "Åtkomst nekad, kan inte läsa fil.txt: försök igen"
    );
}

/// A cut that landed inside one of these letters was a panic.
#[test]
fn swedish_letters_inside_a_path_are_cut_whole() {
    assert_eq!(
        sanitise_error("cannot read /srv/källa/åäö.toml or /ö/ä/å: denied"),
        "cannot read åäö.toml or å: denied"
    );
}

#[test]
fn a_labelled_directory_keeps_everything_below_it() {
    for (message, shown) in [
        ("/etc/linux-hardener/a/b", "[config]a/b"),
        (
            "läs /etc/linux-hardener/värdar/å.toml, tack",
            "läs [config]värdar/å.toml, tack",
        ),
        (
            "open /var/lib/linux-hardener/checkpoints.db: denied",
            "open [data]checkpoints.db: denied",
        ),
        (
            "/var/log/linux-hardener/2026/audit.log",
            "[log]2026/audit.log",
        ),
        ("Check /etc/linux-hardener.", "Check [config]."),
    ] {
        assert_eq!(sanitise_error(message), shown);
    }
}

/// Only the program's own directories are labelled, not one whose name starts
/// the same way. A lone slash and a path of one part have nothing to hide.
#[test]
fn other_paths_get_no_label() {
    assert_eq!(
        sanitise_error("/etc/linux-hardener-old/a/b, / and /tmp"),
        "b, / and /tmp"
    );
}
