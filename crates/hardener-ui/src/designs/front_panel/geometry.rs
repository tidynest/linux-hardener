//! Where the marks on the dials go: Plain trigonometry, with every angle in
//! degrees clockwise from straight up.

/// The point at `deg` on a circle.
pub fn polar(cx: f64, cy: f64, r: f64, deg: f64) -> (f64, f64) {
    let (sin, cos) = deg.to_radians().sin_cos();
    (cx + r * sin, cy - r * cos)
}

/// A rotary selector: The knob, and the printed lines from it to its legend.
/// Lengths are in the drawing's own units.
pub struct Selector {
    pub items: usize,
    /// Height of one line of the legend.
    pub row: f64,
    pub radius: f64,
    pub cx: f64,
    /// Half the angle between the first position and the last.
    pub spread: f64,
    /// Where the legend begins.
    pub legend: f64,
}

impl Selector {
    pub fn height(&self) -> f64 {
        self.items as f64 * self.row
    }

    /// Where the knob points for one position. With no position it points
    /// straight up, at nothing.
    pub fn angle(&self, position: Option<usize>) -> f64 {
        let last = self.items.saturating_sub(1).max(1) as f64;
        position.map_or(0.0, |i| {
            90.0 - self.spread + 2.0 * self.spread * i as f64 / last
        })
    }

    /// One line from the knob to each legend, as a single path.
    pub fn leaders(&self) -> String {
        (0..self.items)
            .map(|i| {
                let (x, y) = polar(
                    self.cx,
                    self.height() / 2.0,
                    self.radius + 7.0,
                    self.angle(Some(i)),
                );
                let line = (i as f64 + 0.5) * self.row;
                format!(
                    "M{x:.1} {y:.1}L{:.1} {line:.1}H{:.1}",
                    self.legend - 13.0,
                    self.legend - 3.0
                )
            })
            .collect()
    }

    /// The grip round the rim of the knob.
    pub fn knurl(&self) -> String {
        let cy = self.height() / 2.0;
        (0..36)
            .map(|i| {
                let deg = f64::from(i) * 10.0;
                let (x1, y1) = polar(self.cx, cy, self.radius - 1.0, deg);
                let (x2, y2) = polar(self.cx, cy, self.radius - 7.0, deg);
                format!("M{x1:.1} {y1:.1}L{x2:.1} {y2:.1}")
            })
            .collect()
    }
}

/// The big meter. Its window is 620 by 310, and the scale is a slice of a
/// circle whose centre lies under the window.
pub const DIAL_CX: f64 = 310.0;
pub const DIAL_CY: f64 = 364.0;
pub const DIAL_R: f64 = 306.7;
const DIAL_SPREAD: f64 = 59.4;

/// Where the needle rests with nothing to show: A little below zero.
const PARKED: f64 = -4.0;

pub fn dial_angle(value: f64) -> f64 {
    (value - 50.0) * DIAL_SPREAD / 50.0
}

/// The needle for a score, or its rest position without one.
pub fn needle_angle(score: Option<i32>) -> f64 {
    dial_angle(score.map_or(PARKED, |s| f64::from(s.clamp(0, 100))))
}

/// The part of the scale between two values, `r` away from the centre.
pub fn dial_arc(from: f64, to: f64, r: f64) -> String {
    let (x1, y1) = polar(DIAL_CX, DIAL_CY, r, dial_angle(from));
    let (x2, y2) = polar(DIAL_CX, DIAL_CY, r, dial_angle(to));
    format!("M{x1:.1} {y1:.1}A{r} {r} 0 0 1 {x2:.1} {y2:.1}")
}

/// The scale marks, as one path: Every tenth value, or the ones between.
pub fn dial_ticks(tens: bool) -> String {
    (0..=100)
        .step_by(2)
        .filter(|v| (v % 10 == 0) == tens)
        .map(|v| {
            let deg = dial_angle(f64::from(v));
            let (x1, y1) = polar(DIAL_CX, DIAL_CY, DIAL_R, deg);
            let (x2, y2) = polar(
                DIAL_CX,
                DIAL_CY,
                DIAL_R + if tens { 18.0 } else { 8.0 },
                deg,
            );
            format!("M{x1:.1} {y1:.1}L{x2:.1} {y2:.1}")
        })
        .collect()
}

/// Height of a value on an edgewise meter, whose window is 36 by 140.
pub fn edge_y(value: f64) -> f64 {
    132.0 - value * 1.24
}

/// The scale marks of an edgewise meter: The three long ones, or the rest.
pub fn edge_ticks(long: bool) -> String {
    (0..=100)
        .step_by(10)
        .filter(|v| (v % 50 == 0) == long)
        .map(|v| {
            let start = if long { 21 } else { 26 };
            format!("M{start} {:.1}H34", edge_y(f64::from(v)))
        })
        .collect()
}

/// The pointer of an edgewise meter. Without a score it hangs under the zero.
pub fn edge_pointer(score: Option<f64>) -> String {
    let y = edge_y(score.map_or(PARKED, |s| s.clamp(0.0, 100.0)));
    format!("M0 {:.1}H20L29 {y:.1}L20 {:.1}H0Z", y - 2.8, y + 2.8)
}
