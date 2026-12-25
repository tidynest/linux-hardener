#![cfg(test)]

use super::*;

fn close(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9
}

#[test]
fn the_trace_is_symmetric_with_the_salient_in_the_middle() {
    let trace = &SECTOR.trace;
    assert_eq!(trace.len(), 7);
    assert!(close(trace[3].x, 1.0) && close(trace[3].y, 0.0));
    for i in 0..3 {
        assert!(close(trace[i].x, trace[6 - i].x));
        assert!(close(trace[i].y, -trace[6 - i].y));
    }
}

#[test]
fn neighbouring_sectors_join_without_a_gap() {
    assert_eq!(SIDES, 9);
    let pen = Pen { scale: 1.0 };
    for line in [&SECTOR.trace, &SECTOR.glacis, &SECTOR.covered_way] {
        for k in 0..SIDES {
            let end = pen.at(line[line.len() - 1], k);
            let start = pen.at(line[0], (k + 1) % SIDES);
            assert!((end - start).len() < 1e-9, "sector {k}");
        }
    }
}

#[test]
fn each_line_lies_outside_the_one_before_it() {
    let reach = |line: &[Pt]| line.iter().map(|p| p.len()).fold(0.0, f64::max);
    let s = &*SECTOR;
    assert!(reach(&s.terrace) < reach(&s.inner));
    assert!(reach(&s.inner) < reach(&s.trace));
    assert!(reach(&s.trace) < reach(&s.ditch));
    assert!(reach(&s.ditch) < reach(&s.covered_way));
    assert!(reach(&s.covered_way) < reach(&s.glacis));
    assert!(close(reach(&s.glacis), s.extent()));
}

#[test]
fn the_wall_has_one_thickness_along_every_side() {
    assert_eq!(SECTOR.inner.len(), SECTOR.trace.len());
    for i in 0..6 {
        let (a, b) = (SECTOR.trace[i], SECTOR.trace[i + 1]);
        let inwards = (b - a).unit().normal();
        for p in [SECTOR.inner[i], SECTOR.inner[i + 1]] {
            let away = p - a;
            let distance = away.x * inwards.x + away.y * inwards.y;
            assert!(close(distance, WALL), "side {i}: {distance}");
        }
    }
}

#[test]
fn the_first_bastion_points_up_and_the_rest_follow_clockwise() {
    let pen = Pen { scale: 100.0 };
    let salient = pt(1.0, 0.0);
    let first = pen.at(salient, 0);
    assert!(close(first.x, 0.0) && close(first.y, -100.0));
    let second = pen.at(salient, 1);
    assert!(second.x > 0.0 && second.y < 0.0);
}

#[test]
fn jitter_repeats_for_one_seed_and_stays_in_range() {
    let draw = |seed| {
        let mut jitter = Jitter(seed);
        (0..50).map(|_| jitter.next()).collect::<Vec<_>>()
    };
    assert_eq!(draw(7), draw(7));
    assert_ne!(draw(7), draw(8));
    assert!(draw(7).iter().all(|n| (0.0..1.0).contains(n)));
}

#[test]
fn path_data_opens_with_a_move_and_closes_on_request() {
    let points = [pt(0.0, 1.0), pt(2.26, 3.0)];
    assert_eq!(path(&points, false), "M0.0 1.0L2.3 3.0");
    assert_eq!(path(&points, true), "M0.0 1.0L2.3 3.0Z");
}
