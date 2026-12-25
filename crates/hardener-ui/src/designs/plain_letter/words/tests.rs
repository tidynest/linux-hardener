#![cfg(test)]

use super::*;

fn text(runs: &[Run]) -> String {
    let joined: String = runs.iter().map(|run| run.text.as_str()).collect();
    joined.trim_end().to_string()
}

fn counts(critical: usize, high: usize, medium: usize, low: usize) -> LiveCounts {
    LiveCounts {
        critical,
        high,
        medium,
        low,
        ..LiveCounts::default()
    }
}

#[test]
fn numbers_are_words_up_to_ten() {
    assert_eq!(number(0), "no");
    assert_eq!(number(10), "ten");
    assert_eq!(number(11), "11");
    assert_eq!(count(1, "area"), "one area");
    assert_eq!(count(60, "finding"), "60 findings");
}

#[test]
fn a_list_ends_in_and() {
    assert_eq!(list(&[]), "");
    assert_eq!(list(&["a"]), "a");
    assert_eq!(list(&["a", "b"]), "a and b");
    assert_eq!(list(&["a", "b", "c"]), "a, b and c");
}

#[test]
fn the_score_is_named_by_its_band() {
    assert_eq!(
        text(&score_sentence(Some(73))),
        "This machine scores 73 out of 100, which is good."
    );
    assert!(text(&score_sentence(Some(40))).ends_with("which needs attention."));
    assert!(text(&score_sentence(Some(0))).ends_with("which is critical."));
    assert_eq!(
        text(&score_sentence(None)),
        "This machine has no score yet."
    );
}

#[test]
fn findings_are_counted_by_severity() {
    let mut mixed = counts(2, 3, 1, 1);
    mixed.excepted = 1;
    let runs = findings_sentence(mixed, 9, 3, 0);
    assert_eq!(
        text(&runs),
        "Seven findings need your attention: Two are critical, three are high, one is medium \
         and one is low. Your policy excepts one more."
    );
    let marks: Vec<Mark> = runs
        .iter()
        .map(|run| run.mark)
        .filter(|mark| *mark != Mark::None)
        .collect();
    assert_eq!(
        marks,
        [
            Mark::Critical,
            Mark::High,
            Mark::Medium,
            Mark::Low,
            Mark::Excepted
        ]
    );
}

#[test]
fn one_kind_of_finding_makes_a_short_sentence() {
    let say = |c| text(&findings_sentence(c, 9, 0, 0));
    assert_eq!(
        say(counts(1, 0, 0, 0)),
        "One finding needs your attention, and it is critical."
    );
    assert_eq!(
        say(counts(0, 2, 0, 0)),
        "Two findings need your attention, and both are high."
    );
    assert_eq!(
        say(counts(0, 0, 0, 60)),
        "60 findings need your attention, and all are low."
    );
}

#[test]
fn notes_and_exceptions_ask_for_nothing() {
    let quiet = LiveCounts {
        info: 2,
        excepted: 1,
        ..LiveCounts::default()
    };
    assert_eq!(needing_attention(quiet), 0);
    assert_eq!(
        text(&findings_sentence(quiet, 9, 0, 0)),
        "Nothing that was checked needs your attention. Two findings are for information only. \
         Your policy excepts one more."
    );
}

/// No finding is only good news about what was measured.
#[test]
fn a_gap_is_never_called_clean() {
    let say = |unmeasured, unverified| {
        text(&findings_sentence(
            LiveCounts::default(),
            9,
            unmeasured,
            unverified,
        ))
    };
    assert_eq!(say(0, 0), "Nothing that was checked needs your attention.");
    assert_eq!(
        say(0, 1),
        "Nothing that was checked needs your attention, but one check could not be verified."
    );
    assert_eq!(
        say(3, 0),
        "Nothing needs your attention in the six areas that gave a result."
    );
    assert_eq!(
        say(9, 0),
        "No area gave a result, so nothing is known about this machine."
    );
}

#[test]
fn unmeasured_areas_are_told_apart() {
    let gap = Unmeasured {
        not_scanned: vec!["Audit Rules", "MAC System"],
        disabled: vec!["Firewall"],
        failed: vec!["PAM Authentication"],
    };
    assert_eq!(gap.total(), 4);
    assert_eq!(
        text(&gap.sentence()),
        "Two areas were not scanned. One area failed to scan. One area is switched off in your \
         configuration."
    );
    assert_eq!(
        gap.names(),
        [
            "Audit Rules and MAC System gave no result and no reason, so nothing is known about them.",
            "PAM Authentication did not finish, so nothing is known about it.",
            "Your configuration leaves out Firewall.",
        ]
    );
    assert!(Unmeasured::default().sentence().is_empty());
}

#[test]
fn before_any_scan_every_area_is_unscanned() {
    let gap = Unmeasured::of(&crate::components::area_tiles(&[]));
    assert_eq!(gap.not_scanned.len(), 9);
    assert_eq!(gap.total(), 9);
}

#[test]
fn the_list_says_how_much_of_it_is_shown() {
    let say = |shown, total| list_sentence(shown, total).unwrap_or_default();
    assert_eq!(say(0, 0), "");
    assert_eq!(say(1, 1), "Here is the one finding.");
    assert_eq!(say(2, 2), "Here are both findings.");
    assert_eq!(say(8, 8), "Here are all eight findings.");
    assert_eq!(say(5, 8), "Here are five of the eight findings,");
    assert_eq!(say(1, 60), "Here is one of the 60 findings,");
    assert_eq!(say(0, 8), "None of the eight findings match");
}

#[test]
fn every_area_has_a_name_for_a_sentence() {
    for (id, name) in crate::components::area_tiles(&[])
        .iter()
        .map(|t| (t.id, t.name))
    {
        assert_ne!(area_in_a_sentence(id, "missing"), "missing", "{name}");
    }
}
