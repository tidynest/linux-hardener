//! Vauban's construction on a nonagon with circumradius 1: One bastion for each
//! hardening area, and the ditch, covered way and glacis parallel to its faces.
//!
//! Everything here is worked out for one sector, with the point of the bastion
//! on the positive x axis. [`Pen`] turns a sector into its place on the sheet.

use std::ops::{Add, Mul, Sub};
use std::sync::LazyLock;

/// Bastions on the plan, one for each hardening area.
pub const SIDES: usize = 9;
/// Degrees between two bastions.
const STEP: f64 = 360.0 / SIDES as f64;
/// Thickness of the wall.
pub const WALL: f64 = 0.052;
const DITCH: f64 = 0.105;
const RAVELIN_DITCH: f64 = 0.062;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Pt {
    pub x: f64,
    pub y: f64,
}

pub const fn pt(x: f64, y: f64) -> Pt {
    Pt { x, y }
}

impl Add for Pt {
    type Output = Pt;
    fn add(self, other: Pt) -> Pt {
        pt(self.x + other.x, self.y + other.y)
    }
}

impl Sub for Pt {
    type Output = Pt;
    fn sub(self, other: Pt) -> Pt {
        pt(self.x - other.x, self.y - other.y)
    }
}

impl Mul<f64> for Pt {
    type Output = Pt;
    fn mul(self, k: f64) -> Pt {
        pt(self.x * k, self.y * k)
    }
}

impl Pt {
    pub fn len(self) -> f64 {
        self.x.hypot(self.y)
    }

    pub fn unit(self) -> Pt {
        self * (1.0 / self.len())
    }

    /// A quarter turn, clockwise on screen.
    pub fn normal(self) -> Pt {
        pt(-self.y, self.x)
    }

    /// The point a share `t` of the way to `other`.
    pub fn mix(self, other: Pt, t: f64) -> Pt {
        self + (other - self) * t
    }

    pub fn turned(self, degrees: f64) -> Pt {
        let (sin, cos) = degrees.to_radians().sin_cos();
        pt(self.x * cos - self.y * sin, self.x * sin + self.y * cos)
    }

    fn mirrored(self) -> Pt {
        pt(self.x, -self.y)
    }
}

pub fn polar(radius: f64, degrees: f64) -> Pt {
    pt(radius, 0.0).turned(degrees)
}

/// Where the line through `p` along `d` crosses the line through `q` along `e`.
fn meet(p: Pt, d: Pt, q: Pt, e: Pt) -> Pt {
    let k = ((q.x - p.x) * e.y - (q.y - p.y) * e.x) / (d.x * e.y - d.y * e.x);
    p + d * k
}

/// The line parallel to an open one, `d` inwards of it.
pub fn inset(line: &[Pt], d: f64) -> Vec<Pt> {
    let normals: Vec<Pt> = line
        .windows(2)
        .map(|w| (w[1] - w[0]).unit().normal())
        .collect();
    let last = line.len() - 1;
    line.iter()
        .enumerate()
        .map(|(i, &p)| match i {
            0 => p + normals[0] * d,
            _ if i == last => p + normals[last - 1] * d,
            _ => meet(
                p + normals[i - 1] * d,
                p - line[i - 1],
                p + normals[i] * d,
                line[i + 1] - p,
            ),
        })
        .collect()
}

/// A half outline and its mirror image, read from one end to the other.
fn sector(half: &[Pt]) -> Vec<Pt> {
    let mirrored = half.iter().rev().map(|p| p.mirrored());
    let rest = half.iter().copied().filter(|p| p.y.abs() > 1e-9);
    mirrored.chain(rest).collect()
}

/// The lines of one sector.
pub struct Sector {
    /// Outer face of the wall: Half curtain, flank, face, face, flank, half
    /// curtain. Side `i` runs from point `i` to point `i + 1`.
    pub trace: Vec<Pt>,
    /// Inner face of the wall.
    pub inner: Vec<Pt>,
    /// The terrace behind the wall.
    pub terrace: Vec<Pt>,
    pub ditch: Vec<Pt>,
    pub covered_way: Vec<Pt>,
    pub glacis: Vec<Pt>,
    /// Lines in the water, parallel to its bank, nearest the bank first.
    pub ripples: Vec<Vec<Pt>>,
    /// The island in the ditch before the curtain to the next bastion.
    pub ravelin: [Pt; 4],
}

pub static SECTOR: LazyLock<Sector> = LazyLock::new(Sector::new);

impl Sector {
    fn new() -> Self {
        let half = STEP / 2.0;
        let salient = pt(1.0, 0.0);
        let next = polar(1.0, STEP);
        let side = (next - salient).len();
        let middle = salient.mix(next, 0.5);
        let axis = middle.unit();
        // The faces of a bastion point at this spot before the curtain.
        let aim = middle - axis * (0.205 * side);
        let shoulder = salient + (aim - salient).unit() * (0.345 * side);
        let far_shoulder = next + (aim - next).unit() * (0.345 * side);
        let reach = (far_shoulder - shoulder).len();
        let flank = far_shoulder + (aim - next).unit() * reach;
        let far_flank = shoulder + (aim - salient).unit() * reach;
        let curtain = flank.mix(far_flank, 0.5);

        let along = (shoulder - salient).unit();
        let out = match along.normal() {
            n if n.x > 0.0 => n,
            n => n * -1.0,
        };
        let tip = axis * 1.075;
        let ravelin_face = (salient.mix(shoulder, 0.8) - tip).unit();
        let ravelin_out = match ravelin_face.normal() {
            n if n.x * axis.x + n.y * axis.y < 0.0 => n * -1.0,
            n => n,
        };

        let origin = pt(0.0, 0.0);
        // The outworks `w` from the faces of the bastion and `r` from the ravelin.
        let bank =
            |w: f64, r: f64| {
                let hollow = meet(
                    salient + out * w,
                    along,
                    tip + ravelin_out * r,
                    ravelin_face,
                );
                let turn = out.y.atan2(out.x);
                let mut line: Vec<Pt> = (0..=8)
                    .map(|i| salient + polar(w, (turn * f64::from(i) / 8.0).to_degrees()))
                    .collect();
                line.push(hollow);
                let from = ravelin_out.y.atan2(ravelin_out.x);
                let to = half.to_radians();
                line.extend((0..=6).map(|i| {
                    tip + polar(r, (from + (to - from) * f64::from(i) / 6.0).to_degrees())
                }));
                sector(&line)
            };
        let ridge = |w: f64, r: f64| {
            let start = salient + out * w;
            let bank = tip + ravelin_out * r;
            sector(&[
                meet(start, along, origin, pt(1.0, 0.0)),
                meet(start, along, bank, ravelin_face),
                meet(bank, ravelin_face, origin, axis),
            ])
        };

        let trace = sector(&[salient, shoulder, flank, curtain]);
        let edge = salient + out * DITCH;
        let gorge = meet(edge, along, tip, ravelin_face);
        Self {
            inner: inset(&trace, WALL),
            terrace: inset(&trace, 0.088),
            ditch: bank(DITCH, RAVELIN_DITCH),
            covered_way: ridge(DITCH + 0.042, RAVELIN_DITCH + 0.04),
            glacis: ridge(DITCH + 0.15, RAVELIN_DITCH + 0.135),
            ripples: [0.012, 0.028, 0.05]
                .into_iter()
                .map(|d| bank(DITCH - d, RAVELIN_DITCH - d * 0.9))
                .collect(),
            ravelin: [
                tip,
                gorge,
                meet(edge, along, origin, axis),
                gorge.mirrored().turned(STEP),
            ],
            trace,
        }
    }

    /// How far the plan reaches from its centre.
    pub fn extent(&self) -> f64 {
        self.glacis.iter().map(|p| p.len()).fold(0.0, f64::max)
    }
}

/// Puts a sector on the sheet: Around the origin, the first bastion pointing up,
/// the rest clockwise.
#[derive(Clone, Copy, Debug)]
pub struct Pen {
    /// Drawing units for each radius of the fort.
    pub scale: f64,
}

impl Pen {
    pub fn at(self, p: Pt, bastion: usize) -> Pt {
        p.turned(bastion as f64 * STEP - 90.0) * self.scale
    }

    pub fn line(self, line: &[Pt], bastion: usize) -> Vec<Pt> {
        line.iter().map(|&p| self.at(p, bastion)).collect()
    }
}

/// The nine-sided keep.
pub fn nonagon(radius: f64) -> Vec<Pt> {
    (0..SIDES)
        .map(|i| polar(radius, STEP * (i as f64 + 0.5) - 90.0))
        .collect()
}

/// Mulberry32. The jitter of a drawing has to be the same on every render, or
/// the rubble would jump when a signal changes.
pub struct Jitter(pub u32);

impl Jitter {
    /// The next number, from 0 up to but not including 1.
    pub fn next(&mut self) -> f64 {
        self.0 = self.0.wrapping_add(0x6D2B_79F5);
        let mut t = (self.0 ^ (self.0 >> 15)).wrapping_mul(1 | self.0);
        t = t.wrapping_add((t ^ (t >> 7)).wrapping_mul(61 | t)) ^ t;
        f64::from(t ^ (t >> 14)) / 4_294_967_296.0
    }

    /// The next number around zero, up to `spread` / 2 to either side.
    pub fn around(&mut self, spread: f64) -> f64 {
        (self.next() - 0.5) * spread
    }
}

/// Path data through the points.
pub fn path(points: &[Pt], closed: bool) -> String {
    use std::fmt::Write;
    let mut d = String::with_capacity(points.len() * 14);
    for (i, p) in points.iter().enumerate() {
        let command = if i == 0 { 'M' } else { 'L' };
        let _ = write!(d, "{command}{:.1} {:.1}", p.x, p.y);
    }
    if closed {
        d.push('Z');
    }
    d
}

#[cfg(test)]
mod tests;
