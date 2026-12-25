//! What a scan found in each area, in the words and gaps the plan draws.

use super::drawing::{Bastion, Gap, Unmeasured, Work};
use super::geometry::SIDES;
use crate::components::{AreaStatus, AreaTile, area_status_text, area_tiles};
use crate::types::{Finding, ScanResult, Severity};
use hardener_types::plugin_id_named_by;

/// One finding, as a hole in the wall and a line in its label.
#[derive(Clone, Debug, PartialEq)]
pub struct Note {
    pub gap: Gap,
    pub title: String,
    pub finding_id: String,
}

/// One area of the plan.
#[derive(Clone, Debug, PartialEq)]
pub struct Area {
    pub tile: AreaTile,
    /// Worst first, and what policy allows after the live findings.
    pub notes: Vec<Note>,
}

/// The gap a finding makes.
pub fn gap_of(finding: &Finding) -> Gap {
    if finding.is_policy_excepted() {
        return Gap::Exception;
    }
    match finding.finding_severity {
        Severity::Critical => Gap::Critical,
        Severity::High => Gap::High,
        Severity::Medium => Gap::Medium,
        Severity::Low => Gap::Low,
        Severity::Info => Gap::Info,
    }
}

/// The word before a finding's title.
pub fn gap_word(gap: Gap) -> &'static str {
    match gap {
        Gap::Critical => "Critical",
        Gap::High => "High",
        Gap::Medium => "Medium",
        Gap::Low => "Low",
        Gap::Info => "Info",
        Gap::Exception => "Policy exception",
    }
}

/// The nine areas, in the order of the bastions.
pub fn survey(results: &[ScanResult]) -> Vec<Area> {
    area_tiles(results)
        .into_iter()
        .map(|tile| {
            let mut notes: Vec<Note> = results
                .iter()
                .find(|r| plugin_id_named_by(r.scan_plugin_id.as_str(), tile.id))
                .filter(|_| tile.status == AreaStatus::Scanned)
                .map(|r| r.scan_findings.iter().map(note).collect())
                .unwrap_or_default();
            notes.sort_by_key(|note| note.gap);
            Area { tile, notes }
        })
        .collect()
}

fn note(finding: &Finding) -> Note {
    Note {
        gap: gap_of(finding),
        title: finding.finding_title.clone(),
        finding_id: finding.finding_id.clone(),
    }
}

/// The bastion of the finding with this id.
pub fn area_of(areas: &[Area], finding_id: &str) -> Option<usize> {
    areas
        .iter()
        .position(|area| area.notes.iter().any(|note| note.finding_id == finding_id))
}

impl Area {
    pub fn unmeasured(&self) -> Option<Unmeasured> {
        match self.tile.status {
            AreaStatus::NotScanned => Some(Unmeasured::NotScanned),
            AreaStatus::DisabledByConfig => Some(Unmeasured::Disabled),
            AreaStatus::Failed => Some(Unmeasured::Failed),
            AreaStatus::Scanned => None,
        }
    }

    /// The bastion with its first `most` notes as gaps.
    pub fn bastion(&self, most: usize, work: Work) -> Bastion {
        Bastion {
            unmeasured: self.unmeasured(),
            gaps: self.notes.iter().take(most).map(|note| note.gap).collect(),
            work,
        }
    }

    fn has_live_findings(&self) -> bool {
        self.notes.iter().any(|note| note.gap != Gap::Exception)
    }

    /// The line a label opens with when there is no live finding to name.
    pub fn status_line(&self) -> Option<String> {
        (!self.has_live_findings()).then(|| area_status_text(&self.tile))
    }

    /// Two or three words for the small plans.
    pub fn short_status(&self) -> String {
        let live = self
            .notes
            .iter()
            .filter(|note| note.gap != Gap::Exception)
            .count();
        match (self.tile.status, live) {
            (AreaStatus::NotScanned, _) => "Not scanned".to_string(),
            (AreaStatus::DisabledByConfig, _) => "Disabled".to_string(),
            (AreaStatus::Failed, _) => "Failed".to_string(),
            (AreaStatus::Scanned, 0) => "No findings".to_string(),
            (AreaStatus::Scanned, 1) => "1 finding".to_string(),
            (AreaStatus::Scanned, n) => format!("{n} findings"),
        }
    }
}

/// Which bastions stand on measured ground.
pub fn surveyed(areas: &[Area]) -> [bool; SIDES] {
    std::array::from_fn(|k| areas.get(k).is_some_and(|area| area.unmeasured().is_none()))
}

/// One word for an area beside a small plan, by its bastion.
pub const SHORT_NAMES: [&str; SIDES] = [
    "Kernel", "SSH", "Firewall", "PAM", "Services", "Audit", "Files", "MAC", "Patches",
];

fn counted(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The heading of the plan.
pub fn headline(areas: &[Area]) -> String {
    if areas.iter().all(|area| area.unmeasured().is_some()) {
        return "Nothing measured yet".to_string();
    }
    let live = |area: &&Area| area.has_live_findings();
    let hit = areas.iter().filter(live).count();
    let total = areas.iter().flat_map(|area| &area.notes);
    let total = total.filter(|note| note.gap != Gap::Exception).count();
    if total == 0 {
        return "No findings".to_string();
    }
    format!(
        "{} in {}",
        counted(total, "finding", "findings"),
        counted(hit, "area", "areas")
    )
}

/// What the plan cannot say about the areas without a result, or nothing when
/// every area has one.
fn blind_spots(areas: &[Area]) -> Option<String> {
    let count = |reason| {
        areas
            .iter()
            .filter(|a| a.unmeasured() == Some(reason))
            .count()
    };
    let parts: Vec<String> = [
        (
            Unmeasured::NotScanned,
            "was not scanned",
            "were not scanned",
        ),
        (
            Unmeasured::Disabled,
            "is disabled by config",
            "are disabled by config",
        ),
        (Unmeasured::Failed, "failed to scan", "failed to scan"),
    ]
    .into_iter()
    .map(|(reason, one, many)| (count(reason), one, many))
    .filter(|(n, ..)| *n > 0)
    .enumerate()
    .map(|(i, (n, one, many))| {
        let noun = match (i, n) {
            (0, 1) => " area",
            (0, _) => " areas",
            _ => "",
        };
        format!("{n}{noun} {}", if n == 1 { one } else { many })
    })
    .collect();
    let missing: usize = areas.iter().filter(|a| a.unmeasured().is_some()).count();
    if missing == areas.len() && count(Unmeasured::NotScanned) == missing {
        return Some("Every wall is dotted until a scan has measured it.".to_string());
    }
    (!parts.is_empty()).then(|| {
        format!(
            "{}. A dotted wall is not a sound one: Nobody has looked there.",
            parts.join(", ")
        )
    })
}

/// What the heading leaves out: Findings policy allows, and areas nobody saw.
pub fn caption(areas: &[Area]) -> Option<String> {
    let notes = areas.iter().flat_map(|area| &area.notes);
    let allowed = match notes.filter(|note| note.gap == Gap::Exception).count() {
        0 => None,
        1 => Some("1 more is allowed by policy.".to_string()),
        n => Some(format!("{n} more are allowed by policy.")),
    };
    let lines: Vec<String> = allowed.into_iter().chain(blind_spots(areas)).collect();
    (!lines.is_empty()).then(|| lines.join(" "))
}

/// Everything found, by gap.
pub fn tally(areas: &[Area]) -> [(Gap, usize); 6] {
    [
        Gap::Critical,
        Gap::High,
        Gap::Medium,
        Gap::Low,
        Gap::Info,
        Gap::Exception,
    ]
    .map(|gap| {
        let notes = areas.iter().flat_map(|area| &area.notes);
        (gap, notes.filter(|note| note.gap == gap).count())
    })
}

#[cfg(test)]
mod tests;
