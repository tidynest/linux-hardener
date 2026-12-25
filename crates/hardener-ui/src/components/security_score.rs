//! Security score calculation based on compliance reports.
//!
//! Reads the per-framework score off each report and averages them for the
//! hero. **There is one scoring function in this project and it is not here**:
//! `ComplianceSummary::from_controls` in `hardener-types`, which is simply
//! `passing / (total - not_applicable)`.
//!
//! # Why this module no longer scores anything itself
//!
//! It used to hold a second, graded scorer - `Pass` 100, `ManualReview` 80, a
//! failing control 25 to 90 by worst live finding severity. That score was
//! always greater than or equal to the report's for the same scan and could be
//! far greater, so the dashboard and the compliance report published two
//! numbers for one host. Worse, `FrameworkScore` carried both and the row
//! rendered them together, so a single line read `91%` beside `30/44`, which
//! is 68 per cent. It contradicted itself without needing a second screen.
//!
//! The tie was not broken on taste. The project had already answered the
//! question the graded scorer reopened, in three places that all agree:
//! `assessment_honesty.rs` pins that an unassessed framework must not read as
//! compliant, the text report prints `Manual Review: N` immediately above the
//! score, and `report_coverage_note` exists (#161) to say in the artefact that
//! the checks which could not run are in the score's denominator. Unassessed
//! stays in the denominator and the count is shown beside the number.
//!
//! Grading contradicted all three silently: it priced a coverage gap at 80 and
//! a `High` failure at 25 with no count and no caveat, so a framework where
//! every control fails could publish 25 per cent with nothing passing.
//!
//! **The cost of the binary score is real and is answered by rendering, not by
//! arithmetic.** `ManualReview` means the engine has no check for that control,
//! which is a statement about this tool's coverage rather than about the host,
//! and it scores zero. So the row carries [`FrameworkScore::manual_review`] and
//! prints it: a low number reads "unassessed", not "failing". Pricing that
//! uncertainty at 80 hid it instead.

use crate::scan::{run_deep_scan, run_scan};
use crate::state::{AppState, unchecked_tally};
use crate::types::ComplianceReport;
use crate::utils::{
    VERIFY_WITH_SUDO, VERIFY_WITH_SUDO_HINT, framework_name, score_band, score_band_class,
    score_band_label, unchecked_honesty_line,
};
use leptos::prelude::*;

/// Holds the score for a single framework, as the report scores it.
#[derive(Clone)]
pub struct FrameworkScore {
    pub name: &'static str,
    /// `None` when every control of the framework was declared not applicable,
    /// so nothing was measured and no percentage tells the truth. The option is
    /// the honesty: a bare `f64` can only say 0 or 100 here, and both are
    /// claims about a host nobody assessed.
    pub score: Option<f64>,
    pub passing: usize,
    /// Applicable controls, that is the scoring denominator. Zero exactly when
    /// [`score`](Self::score) is `None`.
    pub total: usize,
    /// Controls the engine has no check for. Not a judgement about the host,
    /// so the row renders it beside the score rather than letting an operator
    /// read a low number as failure.
    pub manual_review: usize,
    /// Controls a human declared not applicable. Distinct from `manual_review`
    /// because this count *raised* the score and that one lowered it.
    pub excluded: usize,
}

/// Calculates scores for all frameworks and returns overall average.
/// Returns (overall_score, framework_scores) tuple.
///
/// # A framework with no applicable controls keeps its row and is not scored
///
/// An operator can exclude every control of a framework from configuration,
/// each exclusion audited and legitimate on its own. That row used to be
/// dropped, which was the worst of the three options available: the disclosure
/// lost the framework entirely, so the `excluded by policy` count that exists
/// to explain the state had no row to print itself on, and the hero - a mean
/// over the surviving rows - rose by losing a term. A framework scoring 20 per
/// cent could be scoped out of existence and lift the headline number.
///
/// The other two options are the numbers themselves, and neither is true.
/// `ComplianceSummary::from_controls` scores this state 0 rather than 100
/// because overstating compliance is the reading this project forbids, but on
/// a dashboard row 0 reads as a *failing* framework, which is a different claim
/// from "nobody measured this one". So the row is rendered with
/// [`FrameworkScore::score`] as `None`, printed as `Not scored`, and it carries
/// its excluded count like any other row.
///
/// # The hero denominator
///
/// An unscored framework contributes no term to the mean. Contributing 0 would
/// drag the headline down as though the host failed those controls and
/// contributing 100 would lift it as though the host met them; both invent a
/// measurement. Leaving the denominator is the only arithmetic that adds
/// nothing.
///
/// When *no* framework is scored, or there is no report yet, the mean has no
/// terms and the overall score is `None`. It was 0 until 2026-12-25, which each
/// page then had to explain, and most printed "0/100, Critical" bare.
pub fn calculate_all_scores(reports: &[ComplianceReport]) -> (Option<i32>, Vec<FrameworkScore>) {
    let framework_scores: Vec<FrameworkScore> = reports
        .iter()
        .map(|report| {
            let summary = &report.report_summary;
            let total = summary
                .summary_total_controls
                .saturating_sub(summary.summary_not_applicable);
            FrameworkScore {
                name: framework_name(report.report_framework),
                score: summary.measured_score(),
                passing: summary.summary_passing,
                total,
                manual_review: summary.summary_manual_review,
                excluded: summary.summary_not_applicable,
            }
        })
        .collect();

    let scored: Vec<f64> = framework_scores.iter().filter_map(|f| f.score).collect();
    if scored.is_empty() {
        return (None, framework_scores);
    }

    let avg = scored.iter().sum::<f64>() / scored.len() as f64;
    (Some(avg.round() as i32), framework_scores)
}

/// Why there is no overall score: Nothing was scanned, or nothing applied.
pub fn no_score_text(has_reports: bool) -> (&'static str, &'static str) {
    if has_reports {
        (
            "No score",
            "No control in these frameworks applies to this machine.",
        )
    } else {
        (
            "No score yet",
            "A scan reads this machine's settings and changes nothing.",
        )
    }
}

/// The Dashboard security-score hero: a band-coloured number with a thin bar,
/// a status pill, the primary Run Security Scan action, an in-hero honesty line
/// (offering a privileged deep scan when checks are unverified), and a collapsed
/// per-framework compliance disclosure. Empty until the first scan.
#[component]
pub fn SecurityScore() -> impl IntoView {
    let app_state = expect_context::<AppState>();

    let has_compliance_data = move || !app_state.compliance_reports.get().is_empty();
    let tally = move || unchecked_tally(&app_state.scan_results.get());
    let score = move || calculate_all_scores(&app_state.compliance_reports.get()).0;

    let on_run_scan = move |_| run_scan(app_state);
    let deep_running = app_state.deep_scan_running;
    let on_deep_scan = move |_| run_deep_scan(app_state);

    let scan_label = move || {
        if app_state.is_scanning.get() {
            "Scanning..."
        } else {
            "Run Security Scan"
        }
    };

    view! {
        <section class="score-hero" aria-label="Security score">
            <div class="score-reading">
                {move || match score() {
                    Some(score) => view! {
                        <output class="score-number">
                            {score}<span class="score-max">"/100"</span>
                        </output>
                        <p class="score-pill">{score_band_label(score_band(score))}</p>
                    }.into_any(),
                    None => {
                        let (title, hint) = no_score_text(has_compliance_data());
                        view! {
                            <p class="score-empty-title">{title}</p>
                            <p class="score-empty-hint">{hint}</p>
                        }.into_any()
                    }
                }}
            </div>
            <button
                class="btn btn-large score-scan-btn"
                on:click=on_run_scan
                disabled=move || app_state.scan_in_progress()
                aria-live="polite"
            >
                {scan_label}
            </button>
            <Show when=move || score().is_some()>
                <ScoreScale score=Signal::derive(move || score().unwrap_or_default())/>
            </Show>
            <Show when=move || has_compliance_data() && tally().total != 0>
                <p class="score-honesty">
                    {move || unchecked_honesty_line(tally())}
                    <Show when=move || tally().privilege_would_help()>
                        {VERIFY_WITH_SUDO_HINT}
                        <button
                            class="link-button"
                            on:click=on_deep_scan
                            disabled=move || app_state.scan_in_progress()
                        >
                            {move || if deep_running.get() { "Scanning..." } else { VERIFY_WITH_SUDO }}
                        </button>
                    </Show>
                </p>
            </Show>
        </section>
    }
}

/// The score on a ruler from 0 to 100, with the two band limits marked, so a
/// reader sees how far the machine is from the next band. Decorative: The
/// number and the band word beside it already say both things.
///
/// The width goes through `style:width`, which sets the property. A `style`
/// attribute string is refused by the app's `style-src 'self'` policy, and the
/// bar then renders empty in the desktop window only.
#[component]
fn ScoreScale(#[prop(into)] score: Signal<i32>) -> impl IntoView {
    view! {
        <div class="score-scale" aria-hidden="true">
            <div class="score-bar">
                <div
                    class="score-bar-fill"
                    style:width=move || format!("{}%", score.get().clamp(0, 100))
                ></div>
            </div>
            <span class="score-limit score-limit-0">"Critical"</span>
            <span class="score-limit score-limit-40">"40 Needs attention"</span>
            <span class="score-limit score-limit-70">"70 Good"</span>
        </div>
    }
}

/// The score of every framework the scan was read against. Renders nothing
/// before the first report.
#[component]
pub fn FrameworkScores() -> impl IntoView {
    let app_state = expect_context::<AppState>();
    let rows = move || calculate_all_scores(&app_state.compliance_reports.get()).1;

    view! {
        <Show when=move || !app_state.compliance_reports.get().is_empty()>
            <section class="framework-scores" aria-labelledby="framework-scores-title">
                <h2 id="framework-scores-title">"Compliance by framework"</h2>
                <ul class="compliance-list">
                    {move || rows().into_iter().map(framework_row).collect::<Vec<_>>()}
                </ul>
            </section>
        </Show>
    }
}

fn framework_row(fs: FrameworkScore) -> impl IntoView {
    let band = match fs.score {
        Some(score) => score_band_class(score_band(score.round() as i32)),
        None => "compliance-unscored",
    };
    let (score_text, detail) = match fs.score {
        Some(score) => (
            format!("{score:.0}%"),
            format!("{} of {}", fs.passing, fs.total),
        ),
        None => (
            "Not scored".to_string(),
            "no applicable controls".to_string(),
        ),
    };
    let score_title = fs.score.is_none().then_some(
        "Every control of this framework was declared not applicable, so nothing was measured. It is left out of the overall score rather than counted as failing.",
    );
    view! {
        <li class=format!("compliance-item {band}")>
            <span class="compliance-name">{fs.name}</span>
            <span class="compliance-bar" aria-hidden="true">
                <span
                    class="compliance-bar-fill"
                    style:width=format!("{:.0}%", fs.score.unwrap_or(0.0).clamp(0.0, 100.0))
                ></span>
            </span>
            <span class="compliance-score" title=score_title>{score_text}</span>
            <span class="compliance-detail">{detail}</span>
            <span class="compliance-notes">
                {(fs.manual_review != 0).then(|| view! {
                    <span class="compliance-manual" title="Controls this build has no check for. Counted as unmet, not as failed.">
                        {format!("{} unassessed", fs.manual_review)}
                    </span>
                })}
                {(fs.excluded != 0).then(|| view! {
                    <span class="compliance-excluded" title="Controls declared not applicable in configuration. These leave the score's denominator.">
                        {format!("{} excluded by policy", fs.excluded)}
                    </span>
                })}
            </span>
        </li>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ComplianceSummary, ControlResult, ControlStatus};
    use serde_json::json;

    /// Builds a report whose summary is derived from its own controls.
    ///
    /// The summary is computed by [`ComplianceSummary::from_controls`] rather
    /// than written out, so the fixture cannot state a percentage its controls
    /// disagree with - which is the whole defect these tests are about. The
    /// report is assembled through JSON because that is the path the running
    /// application takes: the UI only ever deserialises reports, and it reads
    /// `report_generated_at` through the same serde adaptor the backend writes.
    fn report_of(statuses: &[ControlStatus]) -> ComplianceReport {
        let controls: Vec<ControlResult> = statuses
            .iter()
            .enumerate()
            .map(|(i, status)| ControlResult {
                control_id: format!("1.{i}"),
                control_title: format!("Control {i}"),
                control_section: "Fixture".to_string(),
                control_status: status.clone(),
                control_findings: Vec::new(),
            })
            .collect();
        let summary = ComplianceSummary::from_controls(&controls);

        serde_json::from_value(json!({
            "report_framework": "CIS",
            "report_generated_at": "2026-08-18T00:00:00Z",
            "report_controls": serde_json::to_value(&controls).expect("controls serialise"),
            "report_summary": serde_json::to_value(&summary).expect("summary serialises"),
        }))
        .expect("fixture deserialises as a report")
    }

    /// A `ManualReview` control is one the engine has no check for, so it is
    /// unassessed rather than met. The report, the PDF and the fleet columns
    /// all count it in the denominator and not in the numerator; the dashboard
    /// used to price it at 80, which is why one row could read 91% beside
    /// 30/44.
    #[test]
    fn manual_review_weighs_as_unmet_in_the_dashboard_score() {
        let (_, rows) = calculate_all_scores(&[report_of(&[
            ControlStatus::Pass,
            ControlStatus::ManualReview,
        ])]);

        let row = rows.first().expect("one framework");
        assert_eq!(
            row.score,
            Some(50.0),
            "one of two assessable controls passes"
        );
        assert_eq!((row.passing, row.total), (1, 2));
    }

    /// The row prints a percentage and a fraction side by side, so the only
    /// defensible relationship between them is equality. `NotApplicable` is
    /// excluded from both, which is what makes the fraction's denominator 4
    /// rather than 5.
    #[test]
    fn dashboard_row_percentage_equals_the_fraction_beside_it() {
        let (overall, rows) = calculate_all_scores(&[report_of(&[
            ControlStatus::Pass,
            ControlStatus::Pass,
            ControlStatus::Pass,
            ControlStatus::ManualReview,
            ControlStatus::NotApplicable,
        ])]);

        let row = rows.first().expect("one framework");
        assert_eq!((row.passing, row.total), (3, 4), "NotApplicable excluded");
        assert_eq!(
            row.score,
            Some(row.passing as f64 / row.total as f64 * 100.0),
            "the percentage must equal the fraction printed beside it"
        );
        assert_eq!(
            overall,
            Some(75),
            "the hero is the mean of those same numbers"
        );
    }

    /// `unassessed` and `excluded` point in opposite directions: unassessed stays
    /// in the denominator and pushes the score down, excluded leaves it and pushes
    /// the score up. The row carries both counts so they cannot be read as one.
    #[test]
    fn the_row_carries_the_excluded_count_separately_from_the_unassessed_one() {
        let (_, rows) = calculate_all_scores(&[report_of(&[
            ControlStatus::Pass,
            ControlStatus::ManualReview,
            ControlStatus::NotApplicable,
            ControlStatus::NotApplicable,
        ])]);

        let row = rows.first().expect("one framework");
        assert_eq!(
            (row.passing, row.total),
            (1, 2),
            "excluded controls leave the denominator"
        );
        assert_eq!(row.manual_review, 1);
        assert_eq!(row.excluded, 2);
        assert_eq!(row.score, Some(50.0));
    }

    /// An operator can exclude every control of a framework, one legitimate
    /// exclusion at a time. The row used to vanish, taking the `excluded by
    /// policy` count with it, so the one state that most needs an explanation
    /// was the one state with nowhere to print it.
    ///
    /// The row survives and carries no score. `None` is the whole point: there
    /// is no number that tells the truth here, because nothing was measured.
    #[test]
    fn a_fully_excluded_framework_keeps_a_row_and_is_not_scored() {
        let (_, rows) = calculate_all_scores(&[report_of(&[
            ControlStatus::NotApplicable,
            ControlStatus::NotApplicable,
        ])]);

        let row = rows.first().expect("the framework must keep its row");
        assert_eq!(
            row.score, None,
            "nothing was measured, so nothing is scored"
        );
        assert_eq!(row.total, 0, "no control remained in the denominator");
        assert_eq!(row.excluded, 2, "the row carries the explanation");
    }

    /// The hero is a mean, so what a framework contributes to it matters as
    /// much as whether it appears. An unmeasured framework leaves the
    /// denominator: contributing 0 would drag the mean down as though the host
    /// failed, and contributing 100 would lift it as though the host passed.
    ///
    /// The three numbers are deliberately far apart. With 20% and 100% beside
    /// one fully excluded framework, the honest mean is 60; a contributed 0
    /// gives 40 and a contributed 100 gives 73, so no arithmetic accident can
    /// satisfy this assertion.
    #[test]
    fn a_fully_excluded_framework_leaves_the_hero_denominator() {
        let (hero, rows) = calculate_all_scores(&[
            report_of(&[
                ControlStatus::Pass,
                ControlStatus::Fail,
                ControlStatus::Fail,
                ControlStatus::Fail,
                ControlStatus::Fail,
            ]),
            report_of(&[ControlStatus::Pass, ControlStatus::Pass]),
            report_of(&[
                ControlStatus::NotApplicable,
                ControlStatus::NotApplicable,
                ControlStatus::NotApplicable,
            ]),
        ]);

        assert_eq!(rows.len(), 3, "every framework is still listed");
        assert_eq!(rows[0].score, Some(20.0));
        assert_eq!(rows[1].score, Some(100.0));
        assert_eq!(rows[2].score, None);
        assert_eq!(
            hero,
            Some(60),
            "the mean of the two measured frameworks, not of three"
        );
    }

    /// The degenerate end of the same case: every framework fully excluded, so
    /// the mean has no terms at all. No number is true of it, so there is none.
    #[test]
    fn a_measured_zero_is_a_score() {
        let (hero, _) = calculate_all_scores(&[
            report_of(&[ControlStatus::NotApplicable]),
            report_of(&[ControlStatus::Fail]),
        ]);
        assert_eq!(hero, Some(0));
        assert_eq!(calculate_all_scores(&[]).0, None, "no report yet");
    }

    #[test]
    fn an_entirely_excluded_set_has_no_score() {
        let (hero, rows) = calculate_all_scores(&[
            report_of(&[ControlStatus::NotApplicable]),
            report_of(&[ControlStatus::NotApplicable]),
        ]);

        assert_eq!(rows.len(), 2, "neither framework disappears");
        assert!(rows.iter().all(|r| r.score.is_none()));
        assert_eq!(hero, None, "an unmeasured host must not publish a number");
    }
}
