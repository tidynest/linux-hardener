//! The plan as path data: Ground, bastions, town and keep. A mark names its
//! class and its path, and `designs/star-fort.css` gives each class its colour,
//! so the same drawing serves every theme.

use super::geometry::{Jitter, Pen, Pt, SECTOR, SIDES, WALL, inset, nonagon, path, polar, pt};
use std::f64::consts::TAU;

const HAIR: &str = "sf-ln sf-hair";
const THIN: &str = "sf-ln sf-thin";
const LINE: &str = "sf-ln sf-line";
const BOLD: &str = "sf-ln sf-bold";
const HEAVY: &str = "sf-ln sf-heavy";

/// One path of the drawing.
#[derive(Clone, Debug, PartialEq)]
pub struct Mark {
    pub class: &'static str,
    pub d: String,
}

fn mark(class: &'static str, d: String) -> Mark {
    Mark { class, d }
}

/// A hole in the wall, by what made it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Gap {
    Critical,
    High,
    Medium,
    Low,
    Info,
    /// A gate: Policy allows this one.
    Exception,
}

impl Gap {
    /// Width along the wall, in radii of the fort.
    fn width(self) -> f64 {
        match self {
            Gap::Critical => 0.155,
            Gap::High => 0.105,
            Gap::Medium => 0.07,
            Gap::Low => 0.042,
            Gap::Info => 0.028,
            Gap::Exception => 0.05,
        }
    }

    /// Whether it goes right through the wall.
    fn is_through(self) -> bool {
        matches!(self, Gap::Critical | Gap::High | Gap::Exception)
    }

    fn stones(self) -> usize {
        match self {
            Gap::Critical => 20,
            Gap::High => 12,
            Gap::Medium => 7,
            Gap::Low => 4,
            Gap::Info => 2,
            Gap::Exception => 0,
        }
    }
}

/// Why an area has no result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unmeasured {
    NotScanned,
    Disabled,
    Failed,
}

impl Unmeasured {
    fn class(self) -> &'static str {
        match self {
            Unmeasured::NotScanned => "sf-dots",
            Unmeasured::Disabled => "sf-dots sf-dots-disabled",
            Unmeasured::Failed => "sf-dots sf-dots-failed",
        }
    }
}

/// How much of a bastion is drawn as works to be built.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Work {
    #[default]
    None,
    /// The holes are filled in.
    Gaps,
    /// The holes are filled in and the whole bastion is marked.
    Bastion,
}

/// What one bastion shows.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Bastion {
    pub unmeasured: Option<Unmeasured>,
    /// At most four are drawn, worst first.
    pub gaps: Vec<Gap>,
    pub work: Work,
}

/// How much of the fort is on the sheet, and how finely.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Detail {
    Plan,
    Key,
    /// The first bastion and the two beside it, from close by.
    Wall,
}

impl Detail {
    pub fn pen(self) -> Pen {
        Pen {
            scale: match self {
                Detail::Plan => 270.0,
                Detail::Key => 100.0,
                Detail::Wall => 600.0,
            },
        }
    }

    fn is_fine(self) -> bool {
        self != Detail::Key
    }

    fn sectors(self) -> &'static [usize] {
        match self {
            Detail::Wall => &[8, 0, 1],
            _ => &[0, 1, 2, 3, 4, 5, 6, 7, 8],
        }
    }
}

/// Cuts a line as an engraver would, with the light from the top left: An edge
/// that faces away from it is heavier.
fn cut(points: &[Pt], closed: bool, light: &'static str, dark: &'static str) -> [Mark; 2] {
    let n = points.len();
    let edges = || (0..n).map(|i| (points[i], points[(i + 1) % n]));
    let area: f64 = edges().map(|(p, q)| p.x * q.y - q.x * p.y).sum();
    let mut lines = [String::new(), String::new()];
    for (p, q) in edges().take(if closed { n } else { n - 1 }) {
        let u = q - p;
        let faces_away = (u.y - u.x) * area.signum() > 0.0;
        lines[usize::from(faces_away)].push_str(&path(&[p, q], false));
    }
    let [lit, shaded] = lines;
    [mark(light, lit), mark(dark, shaded)]
}

/// The ground around the wall, and the outlines its colours stay inside.
pub struct Ground {
    /// The sectors a scan has measured. Nothing else is tinted.
    pub surveyed: String,
    pub outline: String,
    pub marks: Vec<Mark>,
}

/// Water, covered way, glacis and ravelins.
pub fn ground(detail: Detail, is_surveyed: [bool; SIDES]) -> Ground {
    let pen = detail.pen();
    let sectors = detail.sectors();
    let whole = detail != Detail::Wall;
    let s = &*SECTOR;
    let all =
        |line: &[Pt]| -> Vec<Pt> { sectors.iter().flat_map(|&k| pen.line(line, k)).collect() };
    let fill = |line: &[Pt]| {
        let mut points = all(line);
        if !whole {
            points.push(pt(0.0, 0.0));
        }
        path(&points, true)
    };
    let (glacis, way, ditch) = (all(&s.glacis), all(&s.covered_way), all(&s.ditch));

    let mut marks = vec![
        mark("sf-glacis", fill(&s.glacis)),
        mark("sf-way", fill(&s.covered_way)),
        mark("sf-water", fill(&s.ditch)),
    ];
    let ripples = if detail.is_fine() { 3 } else { 1 };
    marks.extend(
        s.ripples
            .iter()
            .take(ripples)
            .map(|line| mark("sf-ripple", path(&all(line), whole))),
    );
    marks.push(mark("sf-hachure", hachures(detail)));
    marks.extend(cut(&way, whole, THIN, LINE));
    marks.extend(cut(&ditch, whole, LINE, THIN));

    let centre = s
        .ravelin
        .iter()
        .fold(pt(0.0, 0.0), |sum, &p| sum + p * 0.25);
    let top: Vec<Pt> = s.ravelin.iter().map(|p| p.mix(centre, 0.34)).collect();
    for &k in sectors {
        let (foot, top) = (pen.line(&s.ravelin, k), pen.line(&top, k));
        marks.push(mark("sf-ravelin", path(&foot, true)));
        marks.push(mark("sf-ravelin-top", path(&top, true)));
        marks.extend(cut(&foot, true, THIN, BOLD));
        marks.push(mark(HAIR, path(&top, true)));
    }

    Ground {
        surveyed: sectors
            .iter()
            .filter(|&&k| is_surveyed[k])
            .map(|&k| path(&wedge(pen, k, is_surveyed), true))
            .collect(),
        outline: path(
            &if whole {
                glacis
            } else {
                [glacis, vec![pt(0.0, 0.0)]].concat()
            },
            true,
        ),
        marks,
    }
}

/// The slice of the sheet one scan covers. Where the next area has no result
/// the slice runs a little further and ends in a torn edge.
fn wedge(pen: Pen, k: usize, is_surveyed: [bool; SIDES]) -> Vec<Pt> {
    let mut jitter = Jitter(k as u32 * 7 + 3);
    let mut edge = |neighbour: usize, sign: f64| -> Vec<Pt> {
        let torn = !is_surveyed[neighbour % SIDES];
        let degrees = sign * if torn { 29.5 } else { 20.15 };
        [
            0.2, 0.4, 0.55, 0.7, 0.8, 0.9, 0.97, 1.04, 1.11, 1.18, 1.25, 1.33, 1.45, 1.6,
        ]
        .into_iter()
        .map(|r| {
            let tear = if torn && r > 0.6 {
                jitter.around(3.4)
            } else {
                0.0
            };
            polar(r, degrees + tear)
        })
        .collect()
    };
    let left = edge(k + SIDES - 1, -1.0);
    let right = edge(k + 1, 1.0);
    let mut slice = vec![pt(0.0, 0.0)];
    slice.extend(left);
    slice.extend(right.into_iter().rev());
    pen.line(&slice, k)
}

/// Tapering strokes down the slope of the glacis.
fn hachures(detail: Detail) -> String {
    let pen = detail.pen();
    let (spacing, half) = if detail.is_fine() {
        (4.6, 0.75)
    } else {
        (4.2, 0.5)
    };
    let (top, foot) = (&SECTOR.covered_way, &SECTOR.glacis);
    let mut jitter = Jitter(11);
    let mut d = String::new();
    for &k in detail.sectors() {
        for i in 0..top.len() - 1 {
            let [a, b, c, e] = [top[i], top[i + 1], foot[i], foot[i + 1]].map(|p| pen.at(p, k));
            let count = ((b - a).len() / spacing).round().max(3.0) as usize;
            for j in 0..count {
                let t = j as f64 / count as f64;
                let from = a.mix(b, t);
                let share = [1.0, 0.5, 0.78, 0.44][j % 4] * (0.92 + jitter.next() * 0.1);
                let to = from.mix(c.mix(e, t), share);
                let side = (to - from).unit().normal() * half;
                d.push_str(&path(&[from + side, to, from - side], true));
            }
        }
    }
    d
}

/// The floor inside the wall.
pub fn interior(detail: Detail) -> Mark {
    let pen = detail.pen();
    let mut floor: Vec<Pt> = detail
        .sectors()
        .iter()
        .flat_map(|&k| pen.line(&SECTOR.inner, k))
        .collect();
    if detail == Detail::Wall {
        floor.push(pt(0.0, 0.0));
    }
    mark("sf-floor", path(&floor, true))
}

/// Streets and houses between the keep and the wall.
pub fn town(detail: Detail) -> Vec<Mark> {
    let pen = detail.pen();
    let slope = 20f64.to_radians().tan();
    let end = SECTOR.trace[6].len() - 0.125;
    let ring = |i: usize| 0.27 + (end - 0.27) * [0.0, 0.33, 0.67, 1.0][i];
    let mut houses = String::new();
    let mut edges = [String::new(), String::new()];
    for k in 0..SIDES {
        for i in 0..3 {
            let near = ring(i) + if i > 0 { 0.014 } else { 0.0 };
            let far = ring(i + 1) - 0.014;
            for side in [-1.0, 1.0] {
                let block: Vec<Pt> = [
                    pt(near, 0.012),
                    pt(far, 0.012),
                    pt(far, far * slope - 0.024),
                    pt(near, near * slope - 0.024),
                ]
                .iter()
                .map(|p| pen.at(pt(p.x, p.y * side).turned(20.0), k))
                .collect();
                houses.push_str(&path(&block, true));
                for (all, cut) in edges.iter_mut().zip(cut(&block, true, HAIR, LINE)) {
                    all.push_str(&cut.d);
                }
            }
        }
    }
    let [lit, shaded] = edges;
    vec![
        mark("sf-house", houses),
        mark(HAIR, lit),
        mark(LINE, shaded),
    ]
}

/// The keep, where the score stands.
pub fn keep(detail: Detail) -> Vec<Mark> {
    let pen = detail.pen();
    let ring =
        |radius: f64| -> Vec<Pt> { nonagon(radius).iter().map(|&p| p * pen.scale).collect() };
    let (outer, inner) = (ring(0.225), ring(0.19));
    let mut marks = vec![
        mark("sf-wall", path(&outer, true)),
        mark("sf-keep-floor", path(&inner, true)),
    ];
    marks.extend(cut(&outer, true, LINE, HEAVY));
    marks.extend(cut(&inner, true, LINE, THIN));
    marks
}

/// One bastion, and where each of its gaps is.
#[derive(Clone, Debug, PartialEq)]
pub struct BastionDrawing {
    /// The line of the ditch, dotted. Only for an area without a result.
    pub outwork: Option<Mark>,
    pub marks: Vec<Mark>,
    /// In the order of [`Bastion::gaps`].
    pub anchors: Vec<Pt>,
    /// The outermost point, for a label with no gap to point at.
    pub salient: Pt,
    /// A line around the bastion, for hover and selection.
    pub ring: String,
    /// The whole sector, to catch the pointer.
    pub reach: String,
}

/// The most gaps one bastion can show: Two faces and two half curtains.
pub const MOST_GAPS: usize = 4;

/// The side of the bastion each gap goes in, worst gap first. Read down a list
/// of labels, the lines to the gaps do not cross.
fn gap_sides(pen: Pen, k: usize, count: usize) -> Vec<usize> {
    let mut sides = [3, 2, 5, 0][..count.min(MOST_GAPS)].to_vec();
    if k > 4 && count == 1 {
        sides = vec![2];
    }
    let place = |side: &usize| {
        let middle = pen.at(SECTOR.trace[*side].mix(SECTOR.trace[*side + 1], 0.5), k);
        if k == 0 { -middle.x } else { middle.y }
    };
    sides.sort_by(|a, b| place(a).total_cmp(&place(b)));
    sides
}

pub fn bastion(detail: Detail, k: usize, state: &Bastion) -> BastionDrawing {
    let pen = detail.pen();
    let trace = pen.line(&SECTOR.trace, k);
    let inner = pen.line(&SECTOR.inner, k);
    let terrace = pen.line(&SECTOR.terrace, k);
    let mut marks = Vec::new();

    let plate = path(&terrace[1..6], true);
    if state.work == Work::Bastion {
        marks.push(mark("sf-work", plate.clone()));
        marks.push(mark("sf-work-lines", stripes(&terrace[1..6], pen.scale)));
    } else if state.unmeasured.is_none() {
        marks.push(mark("sf-plate", plate));
    }

    let mut anchors = Vec::new();
    let mut outwork = None;
    if let Some(reason) = state.unmeasured {
        let class = reason.class();
        if state.work == Work::Bastion {
            let band: Vec<Pt> = trace.iter().chain(inner.iter().rev()).copied().collect();
            marks.push(mark("sf-work", path(&band, true)));
        }
        outwork = Some(mark(
            "sf-dots sf-dots-far",
            path(&pen.line(&SECTOR.ditch, k), false),
        ));
        marks.push(mark(class, path(&trace, false)));
        if detail.is_fine() {
            marks.push(mark("sf-dots sf-dots-near", path(&inner, false)));
        }
    } else {
        let wall = Wall {
            trace: &trace,
            inner: &inner,
            scale: pen.scale,
        };
        anchors = wall.draw(pen, k, state, &mut marks);
        if detail.is_fine() {
            marks.push(mark(HAIR, path(&terrace, false)));
        }
    }

    let around = pen.line(&inset(&SECTOR.trace, -0.022), k);
    let reach: Vec<Pt> = trace
        .iter()
        .copied()
        .chain([polar(0.3, 20.0), polar(0.3, -20.0)].map(|p| pen.at(p, k)))
        .collect();
    BastionDrawing {
        outwork,
        marks,
        anchors,
        salient: pen.at(pt(1.0, 0.0), k),
        ring: path(&around[1..6], false),
        reach: path(&reach, true),
    }
}

/// Parallel lines across a convex-enough plate, the hatching of planned work.
/// Each line is kept to the points inside the plate.
fn stripes(plate: &[Pt], scale: f64) -> String {
    let step = (scale * 0.035).max(4.5);
    // Along (1, -1) the sum of x and y is constant.
    let sum = |p: &Pt| p.x + p.y;
    let low = plate.iter().map(sum).fold(f64::MAX, f64::min);
    let high = plate.iter().map(sum).fold(f64::MIN, f64::max);
    let mut d = String::new();
    let mut at = low + step / 2.0;
    while at < high {
        let mut hits: Vec<Pt> = (0..plate.len())
            .filter_map(|i| {
                let (p, q) = (plate[i], plate[(i + 1) % plate.len()]);
                let (a, b) = (sum(&p) - at, sum(&q) - at);
                (a * b < 0.0).then(|| p.mix(q, a / (a - b)))
            })
            .collect();
        hits.sort_by(|a, b| a.x.total_cmp(&b.x));
        for pair in hits.as_chunks::<2>().0 {
            d.push_str(&path(pair, false));
        }
        at += step;
    }
    d
}

struct Wall<'a> {
    trace: &'a [Pt],
    inner: &'a [Pt],
    scale: f64,
}

impl Wall<'_> {
    /// The masonry in as many pieces as the gaps leave it. Returns the anchors.
    fn draw(&self, pen: Pen, k: usize, state: &Bastion, marks: &mut Vec<Mark>) -> Vec<Pt> {
        let sides = gap_sides(pen, k, state.gaps.len());
        let mut gaps: Vec<(usize, usize, Gap)> = sides
            .iter()
            .zip(&state.gaps)
            .enumerate()
            .map(|(order, (&side, &gap))| (side, order, gap))
            .collect();
        gaps.sort_by_key(|&(side, ..)| side);

        let mut anchors = vec![pt(0.0, 0.0); gaps.len()];
        let mut jitter = Jitter(k as u32 * 31 + 5);
        let mut holes = Vec::new();
        let mut rubble = String::new();
        let mut pieces: Vec<Vec<Pt>> = Vec::new();
        let (mut outer, mut inner) = (vec![self.trace[0]], vec![self.inner[0]]);
        let mut corner = 0;
        for (side, order, gap) in gaps {
            while corner < side {
                corner += 1;
                outer.push(self.trace[corner]);
                inner.push(self.inner[corner]);
            }
            let hole = Hole::new(self, side, gap, &mut jitter);
            anchors[order] = hole.anchor(gap, self.scale);
            if gap.is_through() {
                outer.extend(hole.left.iter().copied());
                let mut piece = std::mem::replace(&mut outer, hole.right.clone());
                piece.extend(
                    std::mem::replace(&mut inner, vec![hole.right[0]])
                        .iter()
                        .rev(),
                );
                pieces.push(piece);
            } else {
                outer.extend(hole.left.iter().chain(&hole.right).copied());
            }
            if gap == Gap::Exception && state.work == Work::None {
                holes.extend(hole.gate(self.scale));
            } else if state.work == Work::None {
                holes.extend(hole.breach(gap, self.scale, &mut jitter));
                rubble.push_str(&hole.rubble(gap, self.scale, &mut jitter));
            } else {
                holes.extend(hole.masonry(gap, self.scale));
            }
        }
        outer.extend_from_slice(&self.trace[corner + 1..]);
        inner.extend_from_slice(&self.inner[corner + 1..]);
        outer.extend(inner.iter().rev());
        pieces.push(outer);

        marks.extend(
            pieces
                .iter()
                .map(|piece| mark("sf-wall", path(piece, true))),
        );
        marks.extend(holes);
        marks.extend(
            pieces
                .iter()
                .flat_map(|piece| cut(piece, true, LINE, HEAVY)),
        );
        if !rubble.is_empty() {
            marks.push(mark("sf-rubble", rubble));
        }
        anchors
    }
}

/// One gap in one side of the wall.
struct Hole {
    /// The broken edge of the masonry before the gap, from its face inwards.
    left: Vec<Pt>,
    /// The edge after the gap, from inside out to the face.
    right: Vec<Pt>,
    middle: Pt,
    along: Pt,
    out: Pt,
    width: f64,
}

impl Hole {
    fn new(wall: &Wall, side: usize, gap: Gap, jitter: &mut Jitter) -> Self {
        let (a, b) = (wall.trace[side], wall.trace[side + 1]);
        let along = (b - a).unit();
        let out = along.normal() * -1.0;
        let middle = a.mix(b, 0.5);
        let half = along * (gap.width() * wall.scale / 2.0);
        let (from, to) = (middle - half, middle + half);
        let depth = WALL * wall.scale;
        let mut jag = |p: Pt, q: Pt, steps: usize, rough: f64| -> Vec<Pt> {
            let sideways = (q - p).unit().normal();
            (1..steps)
                .map(|i| p.mix(q, i as f64 / steps as f64) + sideways * jitter.around(rough))
                .collect()
        };
        let (left, right) = if gap == Gap::Exception {
            (vec![from, from - out * depth], vec![to - out * depth, to])
        } else if gap.is_through() {
            let (deep_from, deep_to) = (
                from + half * 0.34 - out * depth,
                to - half * 0.34 - out * depth,
            );
            let rough = wall.scale * 0.022;
            let mut left = vec![from];
            left.extend(jag(from, deep_from, 6, rough));
            left.push(deep_from);
            let mut right = vec![deep_to];
            right.extend(jag(deep_to, to, 6, rough));
            right.push(to);
            (left, right)
        } else {
            let bite = depth * if gap == Gap::Medium { 0.62 } else { 0.42 };
            let low = from.mix(to, 0.2) - out * bite;
            let high = from.mix(to, 0.8) - out * (bite * 0.85);
            let rough = wall.scale * 0.008;
            let mut left = vec![from];
            left.extend(jag(from, low, 3, rough));
            left.push(low);
            left.extend(jag(low, high, 3, rough * 1.5));
            let mut right = vec![high];
            right.extend(jag(high, to, 3, rough));
            right.push(to);
            (left, right)
        };
        Self {
            left,
            right,
            middle,
            along,
            out,
            width: (to - from).len(),
        }
    }

    fn anchor(&self, gap: Gap, scale: f64) -> Pt {
        let lift = if gap == Gap::Exception { 0.0 } else { 0.012 };
        self.middle + self.out * (scale * lift)
    }

    fn outline(&self) -> String {
        let points: Vec<Pt> = self.left.iter().chain(&self.right).copied().collect();
        path(&points, true)
    }

    fn mouth(&self) -> [Pt; 2] {
        [self.left[0], self.right[self.right.len() - 1]]
    }

    /// The inner ends of both edges.
    fn throat(&self) -> [Pt; 2] {
        [self.left[self.left.len() - 1], self.right[0]]
    }

    /// Two posts and a bar.
    fn gate(&self, scale: f64) -> Vec<Mark> {
        let ends = [0, 1].map(|i| (self.mouth()[i], self.throat()[i]));
        let bar = ends.map(|(p, q)| p.mix(q, 0.5));
        let posts = ends
            .map(|(p, q)| {
                path(
                    &[
                        p + self.out * (scale * 0.018),
                        q - self.out * (scale * 0.014),
                    ],
                    false,
                )
            })
            .concat();
        vec![
            mark("sf-gate", self.outline()),
            mark(HEAVY, path(&bar, false)),
            mark(HEAVY, posts),
        ]
    }

    /// Fallen ground behind the hole, and the line where the wall stood.
    fn breach(&self, gap: Gap, scale: f64, jitter: &mut Jitter) -> Vec<Mark> {
        let back = if gap.is_through() { 0.045 } else { 0.012 };
        let centre = self.middle - self.out * (scale * back);
        let stain: Vec<Pt> = (0..18)
            .map(|i| {
                let radius = self.width * (0.52 + jitter.next() * 0.16);
                centre + polar(radius, f64::from(i) * 20.0)
            })
            .collect();
        vec![
            mark("sf-stain", path(&stain, true)),
            mark("sf-breach", self.outline()),
            mark("sf-lost", path(&self.mouth(), false)),
        ]
    }

    /// Broken stone in the ditch before the hole.
    fn rubble(&self, gap: Gap, scale: f64, jitter: &mut Jitter) -> String {
        (0..gap.stones())
            .map(|_| {
                let across = jitter.around(self.width * 0.95);
                let away = jitter.next().powf(1.3) * scale * 0.075 + scale * 0.008;
                let centre = self.middle
                    + self.along * (across * (1.0 - away / scale * 4.0))
                    + self.out * away;
                let size =
                    scale * (0.0055 + jitter.next() * 0.0085) * (1.0 - 0.3 * away / (scale * 0.08));
                let corners = 4 + (jitter.next() * 2.0) as usize;
                let start = jitter.next() * TAU;
                let stone: Vec<Pt> = (0..corners)
                    .map(|i| {
                        let angle = start + TAU * i as f64 / corners as f64;
                        centre + polar(size * (0.75 + jitter.next() * 0.45), angle.to_degrees())
                    })
                    .collect();
                path(&stone, true)
            })
            .collect()
    }

    /// The hole closed again, with the courses of the new stone.
    fn masonry(&self, gap: Gap, scale: f64) -> Vec<Mark> {
        let mut marks = vec![mark("sf-new", self.outline())];
        if gap.is_through() {
            let courses = (self.width / (scale * 0.022)).round().max(2.0) as usize;
            let ([a, b], [c, d]) = (self.mouth(), self.throat());
            let joints = (1..courses)
                .map(|i| {
                    let t = i as f64 / courses as f64;
                    path(&[a.mix(b, t), c.mix(d, t)], false)
                })
                .collect();
            marks.push(mark(HAIR, joints));
        }
        marks
    }
}

#[cfg(test)]
mod tests;
