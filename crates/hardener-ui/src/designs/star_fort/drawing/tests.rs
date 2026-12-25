#![cfg(test)]

use super::*;

fn has(drawing: &BastionDrawing, class: &str) -> bool {
    drawing.marks.iter().any(|mark| mark.class == class)
}

fn standing(gaps: &[Gap]) -> Bastion {
    Bastion {
        gaps: gaps.to_vec(),
        ..Bastion::default()
    }
}

fn pieces(drawing: &BastionDrawing) -> usize {
    drawing
        .marks
        .iter()
        .filter(|mark| mark.class == "sf-wall")
        .count()
}

/// The bar of the drawing: An area nobody measured may not look sound.
#[test]
fn an_area_without_a_result_has_no_wall_and_no_floor_plate() {
    for reason in [
        Unmeasured::NotScanned,
        Unmeasured::Disabled,
        Unmeasured::Failed,
    ] {
        let state = Bastion {
            unmeasured: Some(reason),
            ..Bastion::default()
        };
        let drawing = bastion(Detail::Plan, 5, &state);
        assert!(!has(&drawing, "sf-wall") && !has(&drawing, "sf-plate"));
        assert!(has(&drawing, reason.class()));
        assert!(drawing.outwork.is_some());
        assert!(drawing.anchors.is_empty());
    }
}

#[test]
fn the_three_reasons_for_no_result_are_drawn_apart() {
    assert_ne!(Unmeasured::NotScanned.class(), Unmeasured::Disabled.class());
    assert_ne!(Unmeasured::NotScanned.class(), Unmeasured::Failed.class());
    assert_ne!(Unmeasured::Disabled.class(), Unmeasured::Failed.class());
}

#[test]
fn a_sound_wall_is_one_piece_and_a_breach_through_it_makes_two() {
    assert_eq!(pieces(&bastion(Detail::Plan, 0, &standing(&[]))), 1);
    assert_eq!(
        pieces(&bastion(Detail::Plan, 0, &standing(&[Gap::Critical]))),
        2
    );
    assert_eq!(
        pieces(&bastion(Detail::Plan, 0, &standing(&[Gap::Exception]))),
        2
    );
    // Low and medium chip the face without going through.
    assert_eq!(
        pieces(&bastion(
            Detail::Plan,
            0,
            &standing(&[Gap::Medium, Gap::Low])
        )),
        1
    );
}

#[test]
fn a_worse_finding_leaves_a_wider_gap() {
    let widths = [Gap::Critical, Gap::High, Gap::Medium, Gap::Low, Gap::Info].map(Gap::width);
    assert!(widths.windows(2).all(|pair| pair[0] > pair[1]));
}

#[test]
fn every_drawn_gap_has_an_anchor_and_a_fifth_is_not_drawn() {
    assert_eq!(MOST_GAPS, 4);
    for k in 0..SIDES {
        for count in 0..=6 {
            let drawing = bastion(Detail::Plan, k, &standing(&vec![Gap::High; count]));
            assert_eq!(drawing.anchors.len(), count.min(MOST_GAPS));
        }
    }
}

/// Labels stand in a column in the order of the gaps, so the anchors run down
/// the sheet in that order too.
#[test]
fn anchors_run_down_the_sheet_in_label_order() {
    let anchors = bastion(Detail::Plan, 1, &standing(&[Gap::High; 4])).anchors;
    assert_eq!(anchors.len(), 4);
    for k in 1..SIDES {
        let drawing = bastion(Detail::Plan, k, &standing(&[Gap::High; 4]));
        assert!(
            drawing
                .anchors
                .windows(2)
                .all(|pair| pair[0].y <= pair[1].y),
            "bastion {k}"
        );
    }
}

#[test]
fn planned_work_fills_the_gaps_and_marks_the_bastion() {
    let state = Bastion {
        work: Work::Bastion,
        ..standing(&[Gap::Critical])
    };
    let drawing = bastion(Detail::Key, 0, &state);
    assert!(has(&drawing, "sf-new") && has(&drawing, "sf-work"));
    assert!(!has(&drawing, "sf-breach") && !has(&drawing, "sf-rubble"));
    let mended = Bastion {
        work: Work::Gaps,
        ..state
    };
    assert!(!has(&bastion(Detail::Wall, 0, &mended), "sf-work"));
}

#[test]
fn only_measured_sectors_are_tinted() {
    assert_eq!(ground(Detail::Key, [false; SIDES]).surveyed, "");
    let mut one = [false; SIDES];
    one[2] = true;
    assert_eq!(ground(Detail::Key, one).surveyed.matches('Z').count(), 1);
    assert_eq!(
        ground(Detail::Key, [true; SIDES])
            .surveyed
            .matches('Z')
            .count(),
        SIDES
    );
}

#[test]
fn hatching_stays_inside_its_plate() {
    let plate = [pt(0.0, 0.0), pt(40.0, 0.0), pt(40.0, 40.0), pt(0.0, 40.0)];
    let d = stripes(&plate, 100.0);
    assert!(d.matches('M').count() > 5);
    let numbers = d
        .split(['M', 'L', ' '])
        .filter_map(|n| n.parse::<f64>().ok());
    assert!(numbers.into_iter().all(|n| (-0.1..=40.1).contains(&n)));
}
