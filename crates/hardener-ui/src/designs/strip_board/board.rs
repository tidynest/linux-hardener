//! What goes in which bay. Pure functions over the scan and apply results, so
//! the drawing code only lays strips out.

use crate::components::{AreaStatus, AreaTile, area_tiles, plugin_display_name};
use crate::types::{ApplyResult, ScanResult};
use crate::utils::{PluginFinding, group_findings_by_severity, split_policy_excepted};

/// The findings of one scan, sorted into the two bays that hold them.
#[derive(Clone, Debug, Default)]
pub struct Sorted {
    /// Live findings, worst first.
    pub needs: Vec<PluginFinding>,
    /// Findings a policy exception covers, worst first.
    pub accepted: Vec<PluginFinding>,
}

pub fn sort_findings(results: &[ScanResult]) -> Sorted {
    let all: Vec<PluginFinding> = results
        .iter()
        .flat_map(|r| {
            let plugin = r.scan_plugin_id.as_str();
            r.scan_findings
                .iter()
                .map(move |f| (plugin.to_string(), f.clone()))
        })
        .collect();
    let (needs, accepted) = split_policy_excepted(&all);
    Sorted {
        needs: worst_first(&needs),
        accepted: worst_first(&accepted),
    }
}

fn worst_first(findings: &[PluginFinding]) -> Vec<PluginFinding> {
    group_findings_by_severity(findings)
        .into_iter()
        .flat_map(|(_, group)| group)
        .collect()
}

/// One change this session made and that took effect.
#[derive(Clone, Debug, PartialEq)]
pub struct Hardened {
    pub area: &'static str,
    pub change: String,
}

/// Real, successful changes only. A skip changed nothing, and a checkpoint is
/// bookkeeping.
pub fn hardened(results: &[ApplyResult]) -> Vec<Hardened> {
    results
        .iter()
        .flat_map(|r| {
            let area = plugin_display_name(r.apply_plugin_id.as_str());
            r.apply_changes
                .iter()
                .filter(|c| c.change_success && !c.is_skipped() && !c.is_checkpoint())
                .map(move |c| Hardened {
                    area,
                    change: c.change_description.clone(),
                })
        })
        .collect()
}

/// Splits "Set KEY = VALUE", "Set KEY=VALUE in FILE" and "Set KEY VALUE in FILE"
/// into key and value, so the value can be written in pen. `None` for any other
/// sentence, which then stays whole.
pub fn setting_and_value(change: &str) -> Option<(&str, &str)> {
    let change = change.strip_prefix("Set ")?;
    if let [key, value, "in", file] = change.split(' ').collect::<Vec<_>>()[..]
        && file.starts_with('/')
        && !key.contains('=')
    {
        return Some((key, value));
    }
    let (key, rest) = change.split_once('=')?;
    let key = key.trim();
    let value = [" in /", " ("]
        .into_iter()
        .filter_map(|end| rest.find(end))
        .min()
        .map_or(rest, |end| &rest[..end])
        .trim();
    (!key.is_empty() && !value.is_empty() && !key.contains(' ')).then_some((key, value))
}

/// An area without a result, and what is known about why.
#[derive(Clone, Debug, PartialEq)]
pub struct Unmeasured {
    pub area: &'static str,
    pub status: AreaStatus,
    pub reason: String,
}

pub fn unmeasured(results: &[ScanResult]) -> Vec<Unmeasured> {
    area_tiles(results)
        .into_iter()
        .filter(|tile| tile.status != AreaStatus::Scanned)
        .map(|tile| Unmeasured {
            area: tile.name,
            status: tile.status,
            reason: reason(&tile, results),
        })
        .collect()
}

/// What the empty first bay says. It never calls an unmeasured machine clean.
pub fn nothing_open(results: &[ScanResult]) -> String {
    if results.is_empty() {
        return "Nothing has been measured yet. A scan fills this bay.".to_string();
    }
    let missing = unmeasured(results).len();
    match area_tiles(results).len() - missing {
        0 => "No area gave a result, so nothing is known about this machine.".to_string(),
        _ if missing == 0 => "Nothing open in any area.".to_string(),
        1 => "Nothing open in the one area that gave a result.".to_string(),
        n => format!(
            "Nothing open in the {n} areas that gave a result. {missing} gave none, \
             see Not measured."
        ),
    }
}

fn reason(tile: &AreaTile, results: &[ScanResult]) -> String {
    match tile.status {
        AreaStatus::DisabledByConfig => "Disabled by config".to_string(),
        AreaStatus::Failed => results
            .iter()
            .find(|r| hardener_types::plugin_id_named_by(r.scan_plugin_id.as_str(), tile.id))
            .and_then(|r| r.scan_error.clone())
            .unwrap_or_else(|| "The scan failed and gave no reason".to_string()),
        AreaStatus::NotScanned | AreaStatus::Scanned => "Not scanned".to_string(),
    }
}

/// The open findings of the areas chosen for a run, worst first.
pub fn in_run(needs: &[PluginFinding], chosen: &[&str]) -> Vec<PluginFinding> {
    needs
        .iter()
        .filter(|(plugin, _)| {
            chosen
                .iter()
                .any(|id| hardener_types::plugin_id_named_by(plugin, id))
        })
        .cloned()
        .collect()
}
