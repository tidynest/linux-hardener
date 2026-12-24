//! HTML report formatter.
//!
//! Produces styled HTML compliance reports for web viewing and sharing.

use crate::output::{ReportFormatter, exclusion_note, report_title, source_suffix};
use crate::report::ComplianceReport;
use hardener_common::types::ControlStatus;
use hardener_types::time;

/// Formats compliance reports as HTML.
pub struct HtmlFormatter;

impl HtmlFormatter {
    /// Creates a new HtmlFormatter.
    pub fn new() -> Self {
        Self
    }
}

impl Default for HtmlFormatter {
    fn default() -> Self {
        Self::new()
    }
}

impl ReportFormatter for HtmlFormatter {
    fn format(&self, report: &ComplianceReport) -> String {
        self.format_all(std::slice::from_ref(report))
    }

    /// One document carrying every report, rather than several concatenated.
    ///
    /// The trait's default joins whole rendered documents with a blank line,
    /// which for HTML meant a file with one `<!DOCTYPE html>`, `<html>`,
    /// `<head>` and `<body>` per selected framework. A browser recovers from
    /// that and shows the content, which is why it went unnoticed; it is still
    /// not a document any parser, validator or archive tool would accept, and
    /// the whole embedded stylesheet was repeated once per framework.
    fn format_all(&self, reports: &[ComplianceReport]) -> String {
        let mut html = String::from(HTML_HEADER);
        for report in reports {
            push_report_body(&mut html, report);
        }
        html.push_str(HTML_FOOTER);
        html
    }
}

/// Appends one report's markup, between the shared header and footer.
fn push_report_body(html: &mut String, report: &ComplianceReport) {
    // Report Title
    html.push_str(&format!(
        "<h1>{}</h1>\n",
        html_escape(&report_title(report))
    ));
    html.push_str(&format!(
        "<p class=\"subtitle\">{}</p>\n",
        html_escape(report.report_framework.description())
    ));
    html.push_str(&format!(
        "<p class=\"generated\">Generated: {}</p>\n",
        time::format_utc(report.report_generated_at, time::REPORT_STAMP)
    ));

    // Summary Box
    html.push_str("<div class=\"summary\">\n");
    html.push_str("<h2>Summary</h2>\n");
    html.push_str(&format!(
        "<div class=\"score\">{:.1}%</div>\n",
        report.report_summary.summary_score_percentage
    ));
    html.push_str("<div class=\"stats\">\n");
    html.push_str(&format!(
        "<span class=\"pass\">Passing: {}</span>\n",
        report.report_summary.summary_passing
    ));
    html.push_str(&format!(
        "<span class=\"fail\">Failing: {}</span>\n",
        report.report_summary.summary_failing
    ));
    if report.report_summary.summary_not_applicable > 0 {
        html.push_str(&format!(
            "<span class=\"na\">N/A: {}</span>\n",
            report.report_summary.summary_not_applicable
        ));
    }
    html.push_str("</div>\n");

    // Inside the summary box and under the figure, because it is that
    // figure the sentence qualifies: an auditor who reads only the box
    // must still learn that a human reduced the denominator.
    if let Some(note) = exclusion_note(&report.report_summary) {
        html.push_str(&format!(
            "<p class=\"scope-note\">{}</p>\n",
            html_escape(&note)
        ));
    }

    html.push_str("</div>\n");

    let sections_vec = super::group_controls_by_section(report);

    for (section, controls) in &sections_vec {
        html.push_str(&format!("<h2>{}</h2>\n", html_escape(section)));
        html.push_str("<table>\n");
        html.push_str("<thead><tr><th>Control ID</th><th>Title</th><th>Status</th></tr></thead>\n");
        html.push_str("<tbody>\n");

        for control in controls {
            let (status_str, status_class) = match control.control_status {
                ControlStatus::Pass => ("PASS", "pass"),
                ControlStatus::Fail => ("FAIL", "fail"),
                ControlStatus::NotApplicable => ("N/A", "na"),
                ControlStatus::ManualReview => ("MANUAL", "manual"),
            };

            html.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td class=\"{}\">{}</td></tr>\n",
                html_escape(&control.control_id),
                html_escape(&control.control_title),
                status_class,
                status_str
            ));

            // Show the evidence behind the status. A control carrying only
            // excepted findings passes, but the documented deviations are
            // still listed (in their own style) so the pass is not mistaken
            // for a clean one.
            for finding in &control.control_findings {
                let row_class = if finding.is_policy_excepted() {
                    "exception"
                } else {
                    "finding"
                };
                html.push_str(&format!(
                    "<tr class=\"{}\"><td></td><td colspan=\"2\">→ [{}] {}{}</td></tr>\n",
                    row_class,
                    html_escape(&finding.evidence_label()),
                    html_escape(&finding.finding_title),
                    html_escape(&source_suffix(finding.finding_state_source))
                ));
            }
        }

        html.push_str("</tbody>\n</table>\n");
    }
}

/// Escapes HTML special characters.
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

const HTML_HEADER: &str = r#"<!DOCTYPE html>
  <html lang="en">
  <head>
      <meta charset="UTF-8">
      <meta name="viewport" content="width=device-width, initial-scale=1.0">
      <title>Compliance Report</title>
      <style>
          body {
              font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen,
  Ubuntu, sans-serif;
              max-width: 1200px;
              margin: 0 auto;
              padding: 20px;
              background: #f5f5f5;
              color: #333;
          }
          h1 {
              color: #2c3e50;
              border-bottom: 3px solid #3498db;
              padding-bottom: 10px;
          }
          h2 {
              color: #34495e;
              margin-top: 30px;
          }
          .subtitle {
              color: #5d6d7e;
              font-size: 1.1em;
              font-style: italic;
              margin-top: -10px;
              margin-bottom: 5px;
          }
          .generated {
              color: #5f6a6b;
              font-size: 0.9em;
          }
          .summary {
              background: white;
              border-radius: 8px;
              padding: 20px;
              margin: 20px 0;
              box-shadow: 0 2px 4px rgba(0,0,0,0.1);
          }
          .score {
              font-size: 3em;
              font-weight: bold;
              color: #1e8449;
          }
          .stats span {
              display: inline-block;
              margin-right: 20px;
              padding: 5px 15px;
              border-radius: 4px;
          }
          .stats .pass { background: #d4edda; color: #155724; }
          .stats .fail { background: #f8d7da; color: #721c24; }
          .stats .na { background: #e2e3e5; color: #383d41; }
          .scope-note {
              margin: 15px 0 0;
              padding-top: 12px;
              border-top: 1px solid #e2e3e5;
              color: #5d6d7e;
              font-size: 0.9em;
          }
          table {
              width: 100%;
              border-collapse: collapse;
              background: white;
              border-radius: 8px;
              overflow: hidden;
              box-shadow: 0 2px 4px rgba(0,0,0,0.1);
          }
          th, td {
              padding: 12px 15px;
              text-align: left;
              border-bottom: 1px solid #ddd;
          }
          th {
              background: #2471a3;
              color: white;
          }
          tr:hover {
              background: #f8f9fa;
          }
          td.pass { color: #155724; font-weight: bold; }
          td.fail { color: #721c24; font-weight: bold; }
          td.na { color: #383d41; }
          td.manual { color: #856404; }
          tr.finding td {
              background: #fff3cd;
              font-size: 0.9em;
              color: #856404;
          }
          tr.exception td {
              background: #e8eef6;
              font-size: 0.9em;
              color: #2c3e50;
              font-style: italic;
          }
          footer {
              margin-top: 40px;
              padding-top: 20px;
              border-top: 1px solid #ddd;
              color: #5f6a6b;
              font-size: 0.9em;
          }
      </style>
  </head>
  <body>
  "#;

const HTML_FOOTER: &str = r#"
  <footer>
      Generated by Linux Hardener
  </footer>
  </body>
  </html>
  "#;

#[cfg(test)]
mod tests;
