#![cfg(test)]

use super::*;

const SIZES: [(f64, f64); 4] = [
    (850.0, 704.0),
    (1010.0, 804.0),
    (1410.0, 984.0),
    (866.0, 620.0),
];

#[test]
fn the_plan_stays_between_its_columns() {
    assert!(SECTOR.extent() > 1.0);
    for (width, height) in SIZES {
        let f = frame(width, height);
        assert!(
            f.centre.x - SECTOR.extent() * f.scale >= f.left - 0.01,
            "{width}"
        );
        assert!(
            f.centre.x + SECTOR.extent() * f.scale <= width - f.right + 0.01,
            "{width}"
        );
        assert!(
            f.centre.y + 0.98 * SECTOR.extent() * f.scale <= height,
            "{height}"
        );
    }
}

/// Four findings of two lines each on every area is the tallest label drawn.
#[test]
fn labels_neither_overlap_nor_leave_the_sheet() {
    let labels: usize = COLUMNS.iter().map(|column| column.len()).sum();
    assert_eq!(labels, SIDES);
    for (width, height) in SIZES {
        let f = frame(width, height);
        for tall in [44.0, 90.0, 110.0] {
            let tops = f.tops([tall; SIDES]);
            for column in COLUMNS {
                for pair in column.windows(2) {
                    assert!(
                        tops[pair[0]] + tall <= tops[pair[1]],
                        "{width} {tall} {pair:?}"
                    );
                }
                let last = column[column.len() - 1];
                assert!(tops[last] + tall <= height);
                assert!(tops[column[0]] >= 0.0);
            }
        }
    }
}

#[test]
fn a_column_too_tall_for_the_sheet_is_noticed() {
    let f = frame(1010.0, 804.0);
    assert!(f.has_room([140.0; SIDES]));
    assert!(!f.has_room([160.0; SIDES]));
    let mut one_side = [100.0; SIDES];
    one_side[7] = 400.0;
    assert!(!f.has_room(one_side));
}

#[test]
fn a_leader_leaves_its_label_on_the_side_of_the_plan() {
    let f = frame(1010.0, 804.0);
    let to = pt(500.0, 300.0);
    let right = f.leader(2, pt(815.0, 300.0), 815.0, to);
    assert!(right[1].x < right[0].x);
    let left = f.leader(7, pt(130.0, 300.0), 130.0, to);
    assert!(left[1].x > left[0].x);
}

#[test]
fn a_leader_bends_past_the_longest_line_of_its_label() {
    let f = frame(1010.0, 804.0);
    let bend = f.leader(0, pt(130.0, 40.0), 210.0, pt(500.0, 300.0))[1];
    assert!(bend.x > 210.0);
    assert_eq!(bend.y, 40.0);
}
