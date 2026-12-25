#![cfg(test)]
//! Unit tests for [`design`](super).

use super::Design;

/// A stored id must find its own design again, or a saved choice is lost.
#[test]
fn every_id_leads_back_to_its_design() {
    assert_eq!(Design::ALL.len(), 5);
    for design in Design::ALL {
        assert_eq!(Design::from_id(design.id()), Some(design));
        assert!(!design.name().is_empty() && !design.summary().is_empty());
    }
}

#[test]
fn an_unknown_id_is_refused() {
    assert_eq!(Design::from_id("steel"), None);
    assert_eq!(Design::from_id(""), None);
}

/// The first radio in Settings is the one a new user has.
#[test]
fn the_default_design_is_listed_first() {
    assert_eq!(Design::ALL[0], Design::default());
}
