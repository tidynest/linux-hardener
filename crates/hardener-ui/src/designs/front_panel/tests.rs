#![cfg(test)]
//! Unit tests for the geometry and the sentences of the Front Panel.

use super::geometry::{dial_angle, edge_pointer, needle_angle, polar};
use super::words::{
    areas_without_result, band_note, count_lines, critical_note, matrix_note, meter_name,
    missing_line, severity_line, wheels,
};
use super::{LEVEL_SELECTOR, PAGE_SELECTOR, machine_score, page_position};
use crate::components::{AreaStatus, AreaTile, LiveCounts, area_tiles};
use crate::types::{ComplianceFramework, ComplianceSummary, ControlResult, ControlStatus};

fn scanned(mut tiles: Vec<AreaTile>, id: &str, counts: LiveCounts) -> Vec<AreaTile> {
    let tile = tiles.iter_mut().find(|t| t.id == id).expect("area exists");
    tile.status = AreaStatus::Scanned;
    tile.counts = counts;
    tiles
}

#[test]
fn angles_run_clockwise_from_straight_up() {
    let (x, y) = polar(10.0, 10.0, 5.0, 90.0);
    assert!((x - 15.0).abs() < 1e-9 && (y - 10.0).abs() < 1e-9);
    assert_eq!(dial_angle(50.0), 0.0);
    assert_eq!(dial_angle(0.0), -dial_angle(100.0));
}

#[test]
fn a_knob_points_at_its_legend_and_at_nothing_without_one() {
    assert_eq!(PAGE_SELECTOR.angle(Some(3)), 90.0, "the middle page");
    assert_eq!(PAGE_SELECTOR.angle(Some(0)), 27.0);
    assert_eq!(PAGE_SELECTOR.angle(Some(6)), 153.0);
    assert_eq!(PAGE_SELECTOR.angle(None), 0.0);
    assert_eq!(LEVEL_SELECTOR.leaders().matches('M').count(), 4);
}

#[test]
fn every_page_has_a_position_and_an_unknown_one_has_none() {
    assert_eq!(page_position("/"), Some(0));
    assert_eq!(page_position("/analysis/"), Some(1));
    assert_eq!(page_position("/settings"), Some(6));
    assert_eq!(page_position("/nowhere"), None);
}

/// A needle at zero claims a measurement, so a missing one rests below it.
#[test]
fn a_missing_score_parks_the_needle_below_zero() {
    assert!(needle_angle(None) < needle_angle(Some(0)));
    assert_eq!(needle_angle(Some(130)), needle_angle(Some(100)));
    assert_ne!(edge_pointer(None), edge_pointer(Some(0.0)));
}

#[test]
fn the_band_note_names_the_next_limit() {
    assert_eq!(band_note(70), "Good starts at 70.");
    assert_eq!(band_note(69), "Good starts at 70, 1 up from here.");
    assert_eq!(
        band_note(39),
        "Needs attention starts at 40, 1 up from here."
    );
}

#[test]
fn open_critical_findings_are_counted_in_words() {
    let with = |critical| {
        critical_note(LiveCounts {
            critical,
            ..Default::default()
        })
    };
    assert_eq!(with(0), None);
    assert_eq!(with(1).as_deref(), Some("1 critical finding is open."));
    assert_eq!(with(2).as_deref(), Some("2 critical findings are open."));
}

#[test]
fn the_lamp_note_keeps_exceptions_out_of_the_sum() {
    let none = area_tiles(&[]);
    assert_eq!(areas_without_result(&none), 9);
    assert!(matrix_note(&none).starts_with("No area has a result"));

    let one = scanned(
        none,
        "service",
        LiveCounts {
            low: 1,
            excepted: 1,
            ..Default::default()
        },
    );
    assert_eq!(areas_without_result(&one), 8);
    assert_eq!(
        matrix_note(&one),
        "1 finding open. 1 policy exception in Service Minimisation."
    );

    let two = scanned(
        one,
        "kernel",
        LiveCounts {
            critical: 2,
            excepted: 2,
            ..Default::default()
        },
    );
    assert_eq!(
        matrix_note(&two),
        "3 findings open. 3 policy exceptions in 2 areas."
    );
}

#[test]
fn a_clean_area_reads_as_no_findings_and_not_as_unscanned() {
    let clean = scanned(area_tiles(&[]), "ssh", LiveCounts::default());
    assert_eq!(matrix_note(&clean), "No findings in the 1 area scanned.");
}

#[test]
fn a_lamp_line_tells_none_found_from_not_known() {
    assert_eq!(severity_line(None, "high"), "high not known");
    assert_eq!(severity_line(Some(0), "high"), "no high findings");
    assert_eq!(severity_line(Some(1), "high"), "high finding");
    assert_eq!(severity_line(Some(2), "high"), "high findings");
}

/// Every control excluded is no measurement, though the shared sum says 0.
#[test]
fn a_machine_has_no_score_without_a_scored_framework() {
    let report = |statuses: &[ControlStatus]| {
        let controls: Vec<_> = statuses
            .iter()
            .map(|status| ControlResult {
                control_id: String::new(),
                control_title: String::new(),
                control_section: String::new(),
                control_status: status.clone(),
                control_findings: Vec::new(),
            })
            .collect();
        serde_json::from_value(serde_json::json!({
            "report_framework": "CIS",
            "report_generated_at": "2026-08-18T00:00:00Z",
            "report_controls": controls,
            "report_summary": ComplianceSummary::from_controls(&controls),
        }))
        .expect("the report deserialises")
    };
    let excluded = report(&[ControlStatus::NotApplicable]);
    assert_eq!(machine_score(&[]), None);
    assert_eq!(machine_score(std::slice::from_ref(&excluded)), None);
    let failed = report(&[ControlStatus::Fail]);
    assert_eq!(machine_score(&[excluded, failed]), Some(0), "a measured 0");
}

#[test]
fn the_slip_names_the_areas_it_has_no_counts_for() {
    let mut tiles = area_tiles(&[]);
    assert_eq!(missing_line(&tiles).as_deref(), Some("9 areas, no result"));
    for tile in &mut tiles {
        tile.status = AreaStatus::Scanned;
    }
    assert_eq!(missing_line(&tiles), None);
    assert_eq!(matrix_note(&tiles), "0 findings open.");
}

#[test]
fn the_slip_prints_two_counts_to_a_line_and_no_zeros() {
    let counts = LiveCounts {
        critical: 2,
        medium: 1,
        low: 4,
        ..Default::default()
    };
    assert_eq!(count_lines(counts), ["2 critical, 1 medium", "4 low"]);
    assert!(count_lines(LiveCounts::default()).is_empty());
}

#[test]
fn a_counter_pads_grows_and_goes_blank() {
    assert_eq!(wheels(Some(73), 3), ["0", "7", "3"]);
    assert_eq!(wheels(Some(100), 2), ["1", "0", "0"]);
    assert_eq!(wheels(None, 2), ["\u{a0}", "\u{a0}"]);
}

#[test]
fn every_framework_has_its_own_name() {
    let mut names: Vec<_> = ComplianceFramework::ALL
        .iter()
        .map(|&f| meter_name(f))
        .collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), ComplianceFramework::ALL.len());
}
