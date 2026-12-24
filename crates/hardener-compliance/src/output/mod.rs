//! Report output formatters.
//!
//! Provides formatters to convert compliance reports to various output formats.

pub mod csv;
pub mod html;
pub mod json;
#[cfg(feature = "pdf")]
pub mod pdf;
pub mod text;

pub use csv::CsvFormatter;
pub use html::HtmlFormatter;
pub use json::JsonFormatter;
#[cfg(feature = "pdf")]
pub use pdf::PdfFormatter;
pub use text::TextFormatter;

use crate::report::{ComplianceReport, ComplianceSummary};
use hardener_types::StateSource;

/// Trait for formatting compliance reports.
pub trait ReportFormatter {
    /// Formats a single compliance report.
    fn format(&self, report: &ComplianceReport) -> String;

    /// Formats multiple compliance reports.
    fn format_all(&self, reports: &[ComplianceReport]) -> String {
        reports
            .iter()
            .map(|r| self.format(r))
            .collect::<Vec<_>>()
            .join("\n\n")
    }

    /// Formats a set of reports as raw bytes. **The only byte path there is.**
    ///
    /// There was a single-report `format_bytes` beside this, and every caller
    /// wanting bytes for a set reached for `format_bytes(&reports[0])`, which
    /// rendered the first framework, threw the rest away without a word, and
    /// panicked on an empty set. This method was added to fix that, and the one
    /// it replaced was left in place: by 2026-08-27 nothing outside
    /// `pdf/tests.rs` called it, and emptying its body left the whole workspace
    /// green at 2281. A method whose only remaining job is to be the shape of a
    /// defect somebody might reach for again is worth less than its absence, so
    /// it is gone. A binary renderer overrides this to combine the set into one
    /// document.
    fn format_all_bytes(&self, reports: &[ComplianceReport]) -> Vec<u8> {
        self.format_all(reports).into_bytes()
    }
}

/// Report heading: the framework's full name plus the active profile's
/// identifier-scheme label, e.g. "DISA STIG Compliance Report (DISA RHEL 10 STIG V1R1)".
pub(crate) fn report_title(report: &ComplianceReport) -> String {
    let base = format!("{} Compliance Report", report.report_framework.full_name());
    match crate::profiles::profile_label(report.report_profile, report.report_framework) {
        Some(label) => format!("{base} ({label})"),
        None => base,
    }
}

/// The score line's exclusion clause, or `None` when nothing was excluded.
///
/// A score whose denominator a human reduced must say so beside the figure. An
/// exclusion is a declaration rather than a measurement, and without this
/// sentence an auditor reading the artefact sees only a number that moved.
///
/// It also settles which of the two published counts the score used. `Total
/// Controls` is the catalogue size and does not move on exclusion; the scoring
/// denominator is `total - not_applicable` and does, so a report could print
/// `Total Controls: 93` beside a score computed over 92 with nothing naming
/// the difference. The clause names both numbers rather than leaving a reader
/// to work out which one is which.
///
/// Composed once, here beside the other shared renderer helpers, so the three
/// human-readable formats cannot drift into telling an auditor three different
/// things. The machine formats carry `summary_not_applicable` as a field and
/// need no prose.
pub(crate) fn exclusion_note(summary: &ComplianceSummary) -> Option<String> {
    let excluded = summary.summary_not_applicable;
    if excluded == 0 {
        return None;
    }
    let total = summary.summary_total_controls;
    let scored = total.saturating_sub(excluded);
    Some(format!(
        "Score measured against {scored} of {total} controls: an operator \
         declared {excluded} not applicable, and a control declared not \
         applicable leaves the denominator rather than counting against the \
         score."
    ))
}

/// The bracketed state label that follows a finding's title, the one `scan`
/// prints, or nothing where the producer did not say which state it read.
pub(crate) fn source_suffix(source: StateSource) -> String {
    source
        .label()
        .map(|label| format!(" [{label}]"))
        .unwrap_or_default()
}

/// Compares dotted control IDs numerically (e.g. "1.5.2" < "1.10.1").
pub(crate) fn compare_control_ids(id_a: &str, id_b: &str) -> std::cmp::Ordering {
    let parts_a: Vec<u32> = id_a.split('.').filter_map(|s| s.parse().ok()).collect();
    let parts_b: Vec<u32> = id_b.split('.').filter_map(|s| s.parse().ok()).collect();

    for (pa, pb) in parts_a.iter().zip(parts_b.iter()) {
        match pa.cmp(pb) {
            std::cmp::Ordering::Equal => continue,
            other => return other,
        }
    }

    parts_a.len().cmp(&parts_b.len())
}

/// Sorts grouped sections by their first control ID in numerical order.
pub(crate) fn sort_sections_by_control_id<'a>(
    sections: &mut [(&'a str, Vec<&'a crate::report::ControlResult>)],
) {
    sections.sort_by(|a, b| {
        let id_a = a.1.first().map(|c| c.control_id.as_str()).unwrap_or("");
        let id_b = b.1.first().map(|c| c.control_id.as_str()).unwrap_or("");
        compare_control_ids(id_a, id_b)
    });
}

/// Groups report controls by section name.
pub(crate) fn group_controls_by_section<'a>(
    report: &'a ComplianceReport,
) -> Vec<(&'a str, Vec<&'a crate::report::ControlResult>)> {
    let mut sections: std::collections::BTreeMap<&str, Vec<&'a crate::report::ControlResult>> =
        std::collections::BTreeMap::new();
    for control in &report.report_controls {
        sections
            .entry(control.control_section.as_str())
            .or_default()
            .push(control);
    }
    let mut sorted: Vec<_> = sections.into_iter().collect();
    sort_sections_by_control_id(&mut sorted);
    sorted
}

/// Fixtures shared by the formatter test modules.
#[cfg(test)]
pub(crate) mod test_support;

/// Tests for the trait's own defaults, which every formatter reached and none
/// asserted.
#[cfg(test)]
mod tests;
