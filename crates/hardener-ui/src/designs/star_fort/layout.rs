//! Where the plan and its labels stand on the dashboard. The labels are HTML,
//! so their heights come from the page, and everything else is worked out here.

use super::geometry::{Pt, SECTOR, SIDES, pt};

/// Space between two labels, and between a label and the edge of the sheet.
const GAP: f64 = 10.0;
const EDGE: f64 = 14.0;
/// From the end of a leader to the bend beside its label.
const TAIL: f64 = 12.0;

/// The size of the plan and the columns left and right of it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Frame {
    pub centre: Pt,
    /// Pixels for each radius of the fort.
    pub scale: f64,
    pub left: f64,
    pub right: f64,
    pub height: f64,
    pub width: f64,
}

/// Fits the plan between two columns of labels. Room it cannot use goes to them.
pub fn frame(width: f64, height: f64) -> Frame {
    let reach = SECTOR.extent();
    let (mut left, mut right) = (124.0, 204.0);
    let across = 2.0 * reach;
    let scale = ((height - 16.0) / 2.0 / (reach * 0.985))
        .min((width - left - right) / across)
        .max(60.0);
    let spare = (width - left - right - across * scale).max(0.0);
    left += (spare * 0.4).min(120.0);
    right += (spare * 0.4).min(120.0);
    let rest = (width - left - right - across * scale).max(0.0);
    Frame {
        centre: pt(left + reach * scale + rest / 2.0, height / 2.0 + 2.0),
        scale,
        left,
        right,
        height,
        width,
    }
}

/// Whether the label of a bastion stands right of the plan.
pub fn is_right(k: usize) -> bool {
    (1..=4).contains(&k)
}

/// The labels of each column, from the top down.
const COLUMNS: [&[usize]; 2] = [&[1, 2, 3, 4], &[0, 8, 7, 6, 5]];

/// Pushes the labels of one column apart, then back above the lower edge.
fn stack(wanted: &[(f64, f64)], height: f64) -> Vec<f64> {
    let mut floor = EDGE;
    let mut tops: Vec<f64> = wanted
        .iter()
        .map(|&(top, tall)| {
            let top = top.max(floor);
            floor = top + tall + GAP;
            top
        })
        .collect();
    let mut ceiling = height - EDGE;
    for (top, &(_, tall)) in tops.iter_mut().zip(wanted).rev() {
        *top = top.min(ceiling - tall);
        ceiling = *top - GAP;
    }
    tops
}

impl Frame {
    /// The width a label may take. The two at the top left and bottom left
    /// corners have the empty corner of the sheet to themselves.
    pub fn label_width(&self, k: usize) -> f64 {
        match k {
            0 => self.left + 118.0,
            5 | 8 => self.left + 34.0,
            _ if is_right(k) => self.right - 14.0,
            _ => self.left + 4.0,
        }
    }

    /// Whether labels of these heights fit above each other.
    pub fn has_room(&self, heights: [f64; SIDES]) -> bool {
        COLUMNS.iter().all(|column| {
            let tall: f64 = column.iter().map(|&k| heights[k] + GAP).sum();
            tall - GAP <= self.height - 2.0 * EDGE
        })
    }

    /// The top of each label, level with its bastion where there is room.
    pub fn tops(&self, heights: [f64; SIDES]) -> [f64; SIDES] {
        let level = |k: usize| {
            let angle = (k as f64 * 40.0 - 90.0).to_radians();
            let y = match k {
                0 => return EDGE,
                8 => self.centre.y - self.scale * 0.86,
                // Between two points of the glacis, which reach far left here.
                7 => self.centre.y,
                _ => self.centre.y + angle.sin() * self.scale * 1.16,
            };
            y - heights[k] / 2.0
        };
        let mut tops = [0.0; SIDES];
        for column in COLUMNS {
            let wanted: Vec<(f64, f64)> = column.iter().map(|&k| (level(k), heights[k])).collect();
            for (&k, top) in column.iter().zip(stack(&wanted, self.height)) {
                tops[k] = top;
            }
        }
        tops
    }

    /// A point of the drawing on the sheet, `unit` being the drawing's scale.
    pub fn place(&self, p: Pt, unit: f64) -> Pt {
        self.centre + p * (self.scale / unit)
    }

    /// From beside a line of a label to a point on the wall. `row` is the line's
    /// free end at half the height of its first line of text, and `edge` is where
    /// the longest line of the label ends: A leader that bent before it would run
    /// over the words of the next line.
    pub fn leader(&self, k: usize, row: Pt, edge: f64, to: Pt) -> [Pt; 3] {
        let tail = if is_right(k) { -TAIL } else { TAIL };
        [row, pt(edge + tail, row.y), to]
    }
}

#[cfg(test)]
mod tests;
