//! The sentences printed on the instrument, each built from what the scan holds.

use crate::components::{AreaStatus, AreaTile, LiveCounts};
use crate::types::ComplianceFramework;

fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// How far a score is from the next band. The limits are the ones
/// [`score_band`](crate::utils::score_band) uses.
pub fn band_note(score: i32) -> String {
    match score {
        70.. => "Good starts at 70.".to_string(),
        40..=69 => format!("Good starts at 70, {} up from here.", 70 - score),
        _ => format!("Needs attention starts at 40, {} up from here.", 40 - score),
    }
}

/// The critical findings nobody has dealt with, or nothing.
pub fn critical_note(counts: LiveCounts) -> Option<String> {
    (counts.critical > 0).then(|| {
        let verb = if counts.critical == 1 { "is" } else { "are" };
        format!(
            "{} {verb} open.",
            count(counts.critical, "critical finding", "critical findings")
        )
    })
}

/// How many areas the last scan said nothing about, whatever the reason.
pub fn areas_without_result(tiles: &[AreaTile]) -> usize {
    tiles
        .iter()
        .filter(|tile| tile.status != AreaStatus::Scanned)
        .count()
}

/// What a severity lamp in the condition box stands for. `None` is a machine
/// with no result, which is not the same as none found.
pub fn severity_line(n: Option<usize>, word: &str) -> String {
    match n {
        None => format!("{word} not known"),
        Some(0) => format!("no {word} findings"),
        Some(1) => format!("{word} finding"),
        Some(_) => format!("{word} findings"),
    }
}

/// The areas the slip has no counts for, or nothing when it covers them all.
pub fn missing_line(tiles: &[AreaTile]) -> Option<String> {
    let missing = areas_without_result(tiles);
    (missing > 0).then(|| format!("{}, no result", count(missing, "area", "areas")))
}

/// The line under the lamps: The sum, and what a policy exception keeps out
/// of it.
pub fn matrix_note(tiles: &[AreaTile]) -> String {
    let missing = areas_without_result(tiles);
    if missing == tiles.len() {
        return "No area has a result, so no lamp can light.".to_string();
    }
    let live: usize = tiles
        .iter()
        .map(|t| t.counts)
        .map(|c| c.critical + c.high + c.medium + c.low + c.info)
        .sum();
    let excepted: Vec<&AreaTile> = tiles.iter().filter(|t| t.counts.excepted > 0).collect();
    let open = if live == 0 && missing > 0 {
        let read = count(tiles.len() - missing, "area", "areas");
        format!("No findings in the {read} scanned.")
    } else {
        format!("{} open.", count(live, "finding", "findings"))
    };
    let total = excepted.iter().map(|t| t.counts.excepted).sum();
    let exceptions = count(total, "policy exception", "policy exceptions");
    match excepted.as_slice() {
        [] => open,
        [only] => format!("{open} {exceptions} in {}.", only.name),
        many => format!("{open} {exceptions} in {} areas.", many.len()),
    }
}

/// The counts for the activity slip, two to a line and without the zeros.
pub fn count_lines(counts: LiveCounts) -> Vec<String> {
    let parts: Vec<String> = [
        (counts.critical, "critical"),
        (counts.high, "high"),
        (counts.medium, "medium"),
        (counts.low, "low"),
        (counts.info, "info"),
        (counts.excepted, "excepted"),
    ]
    .into_iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, word)| format!("{n} {word}"))
    .collect();
    parts.chunks(2).map(|pair| pair.join(", ")).collect()
}

/// The digits of a counter with `width` wheels, or empty wheels for no value.
pub fn wheels(value: Option<usize>, width: usize) -> Vec<String> {
    match value {
        Some(n) => format!("{n:0width$}")
            .chars()
            .map(|c| c.to_string())
            .collect(),
        None => vec!["\u{a0}".to_string(); width],
    }
}

/// The name printed under a meter. The word joiner keeps 800-171 on one line.
pub fn meter_name(framework: ComplianceFramework) -> &'static str {
    match framework {
        ComplianceFramework::CIS => "CIS",
        ComplianceFramework::STIG => "STIG",
        ComplianceFramework::NIST => "NIST",
        ComplianceFramework::PCIDSS => "PCI DSS",
        ComplianceFramework::HIPAA => "HIPAA",
        ComplianceFramework::GDPR => "GDPR",
        ComplianceFramework::ISO27001 => "ISO 27001",
        ComplianceFramework::SOC2 => "SOC 2",
        ComplianceFramework::NIST800171 => "NIST 800-\u{2060}171",
        ComplianceFramework::FedRAMP => "FedRAMP",
    }
}
