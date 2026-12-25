//! Compliance tab content for the Analysis page.
//!
//! A framework chip picker over the ten supported frameworks, then one report
//! section per generated framework the chips select: The score on a plate in its
//! band colour, a bar of the four status counts, the counts themselves as
//! filters, and the control rows. The tab opens with every framework that has a
//! report selected. The chips also stage what Generate and Export ask for, so
//! those two sit beside them, and stay there when no report exists yet.
//! Presentation-only over the frozen report bindings.

use crate::state::AppState;
use crate::tauri_bindings::{invoke_export_report, invoke_generate_report};
use crate::types::{ComplianceFramework, ComplianceReport, ControlStatus};
use crate::utils::{
    control_status_class, control_status_word, score_band, score_band_class, score_band_label,
};
use leptos::prelude::*;

/// Whether the chip picker's selected ids include `framework`.
fn framework_is_selected(selected: &[String], framework: ComplianceFramework) -> bool {
    selected.iter().any(|id| id == framework.id())
}

/// The chips that are on before the operator has pressed one: Every framework
/// that has a report. Without any report it is CIS alone, so that Generate has
/// something to ask for.
fn opening_selection(reports: &[ComplianceReport]) -> Vec<String> {
    if reports.is_empty() {
        return vec![ComplianceFramework::CIS.id().to_string()];
    }
    reports
        .iter()
        .map(|report| report.report_framework.id().to_string())
        .collect()
}

/// Whether a control row shows under `filter`. No filter shows every row.
fn control_is_shown(filter: Option<&ControlStatus>, status: &ControlStatus) -> bool {
    filter.is_none_or(|wanted| wanted == status)
}

/// The filter after pressing a count: Pressing the active one clears it.
fn pressed_filter(
    current: Option<&ControlStatus>,
    pressed: ControlStatus,
) -> Option<ControlStatus> {
    (current != Some(&pressed)).then_some(pressed)
}

/// Compliance tab: framework chip picker, its Export and Generate controls,
/// and the per-framework reports.
#[component]
pub fn ComplianceTab() -> impl IntoView {
    let app_state = expect_context::<AppState>();

    // The ten frameworks as (id, full name), from the shared enum so the
    // picker cannot drift when a framework is added.
    let frameworks: Vec<(&'static str, &'static str)> = ComplianceFramework::ALL
        .iter()
        .map(|f| (f.id(), f.full_name()))
        .collect();

    // What the operator chose, or `None` until a chip is pressed. The reports
    // arrive after this tab is built, from the last saved scan or a new one, so
    // an untouched picker has to follow them.
    let chosen = RwSignal::new(None::<Vec<String>>);
    let selected = Memo::new(move |_| {
        chosen.get().unwrap_or_else(|| {
            app_state
                .compliance_reports
                .with(|reports| opening_selection(reports))
        })
    });
    let export_format = RwSignal::new("text".to_string());
    let is_exporting = RwSignal::new(false);
    let status_message = RwSignal::new(Option::<(String, bool)>::None);

    let toggle = move |id: String| {
        let mut ids = selected.get_untracked();
        if ids.contains(&id) {
            ids.retain(|f| f != &id);
        } else {
            ids.push(id);
        }
        chosen.set(Some(ids));
    };

    // The generated reports the chips select. Filtering here is what lets a chip
    // hide or show a report without generating it again.
    let shown_reports = move || {
        let ids = selected.get();
        app_state
            .compliance_reports
            .get()
            .into_iter()
            .filter(|report| framework_is_selected(&ids, report.report_framework))
            .collect::<Vec<_>>()
    };

    let on_generate = move |_| {
        let frameworks = selected.get();
        if frameworks.is_empty() {
            return;
        }
        app_state.is_generating_report.set(true);
        status_message.set(None);
        leptos::task::spawn_local(async move {
            match invoke_generate_report(frameworks).await {
                Ok(reports) => app_state.compliance_reports.set(reports),
                Err(e) => status_message.set(Some((format!("Failed: {e}"), false))),
            }
            app_state.is_generating_report.set(false);
        });
    };

    let on_export = move |_| {
        let frameworks = selected.get();
        if frameworks.is_empty() {
            return;
        }
        let format = export_format.get();
        is_exporting.set(true);
        status_message.set(None);
        leptos::task::spawn_local(async move {
            match invoke_export_report(frameworks, format, None).await {
                Ok(path) => status_message.set(Some((format!("Exported to {path}"), true))),
                Err(e) => status_message.set(Some((format!("Export failed: {e}"), false))),
            }
            is_exporting.set(false);
        });
    };

    view! {
        <div class="compliance-tab">
            <div class="analysis-toolbar">
                <p id="compliance-frameworks-label" class="analysis-lead">
                    "Frameworks to include"
                </p>
                <div class="compliance-actions">
                    <select
                        class="format-select"
                        aria-label="Export format"
                        on:change=move |ev| export_format.set(event_target_value(&ev))
                    >
                        <option value="text" selected=true>"Text"</option>
                        <option value="json">"JSON"</option>
                        <option value="csv">"CSV"</option>
                        <option value="html">"HTML"</option>
                        <option value="pdf">"PDF"</option>
                    </select>
                    <button
                        class="btn btn-secondary"
                        on:click=on_export
                        disabled=move || selected.get().is_empty() || is_exporting.get()
                    >
                        {move || if is_exporting.get() { "Exporting..." } else { "Export" }}
                    </button>
                    <button
                        class="btn btn-primary"
                        on:click=on_generate
                        disabled=move || selected.get().is_empty() || app_state.is_generating_report.get()
                    >
                        {move || if app_state.is_generating_report.get() { "Generating..." } else { "Generate Report" }}
                    </button>
                </div>
            </div>
            {move || status_message.get().map(|(msg, ok)| {
                let cls = if ok { "status-success" } else { "status-error" };
                view! { <p class=format!("status-message {cls}")>{msg}</p> }
            })}
            <div
                class="compliance-frameworks"
                role="group"
                aria-labelledby="compliance-frameworks-label"
            >
                {frameworks.into_iter().map(|(id, label)| {
                    let id_str = id.to_string();
                    let id_check = id_str.clone();
                    let id_click = id_str.clone();
                    // Copy Signal so `is_sel` reads at both the class and aria sites.
                    let is_sel = Signal::derive(move || selected.get().iter().any(|f| f == &id_check));
                    view! {
                        <button
                            type="button"
                            class="framework-chip"
                            class:selected=move || is_sel.get()
                            aria-pressed=move || is_sel.get().to_string()
                            on:click=move |_| toggle(id_click.clone())
                        >
                            {label}
                        </button>
                    }
                }).collect::<Vec<_>>()}
            </div>

            <Show
                when=move || !app_state.compliance_reports.get().is_empty()
                fallback=|| view! {
                    <div class="empty-state">
                        <p class="empty-state-title">"No reports generated yet"</p>
                        <p class="empty-state-hint">
                            "Select frameworks and generate a report to see per-control compliance."
                        </p>
                    </div>
                }
            >
                <Show
                    when=move || !shown_reports().is_empty()
                    fallback=|| view! {
                        <div class="empty-state">
                            <p class="empty-state-title">"No report for the selected frameworks"</p>
                            <p class="empty-state-hint">
                                "Reports exist for other frameworks. Select one of those, or select at least one framework and generate a report."
                            </p>
                        </div>
                    }
                >
                    // Keyed, so a chip press leaves the filter of every report
                    // that stays on screen alone. The timestamp is in the key
                    // because a regenerated report must replace the old one.
                    <div class="compliance-reports">
                        <For
                            each=shown_reports
                            key=|report| (report.report_framework, report.report_generated_at)
                            let:report
                        >
                            <ReportSection report=report />
                        </For>
                    </div>
                </Show>
            </Show>
        </div>
    }
}

/// One framework's report: Score, status counts and control rows.
///
/// Each count is a toggle that narrows the rows to its status. The numbers
/// always describe the whole report, so a filter never changes them.
#[component]
fn ReportSection(report: ComplianceReport) -> impl IntoView {
    let name = report.report_framework.full_name();
    let summary = report.report_summary;
    let controls = report.report_controls;
    // No number where no control applied: "0/100, Critical" would be a claim
    // about a machine nobody measured.
    let score = summary.measured_score().map(|score| score.round() as i32);
    let band_cls = score.map_or("score-none", |score| score_band_class(score_band(score)));
    let band_text = score.map_or("Not scored", |score| score_band_label(score_band(score)));
    let assessed = summary.summary_total_controls - summary.summary_not_applicable;
    let counts = [
        (ControlStatus::Pass, summary.summary_passing, "Pass"),
        (ControlStatus::Fail, summary.summary_failing, "Fail"),
        (
            ControlStatus::ManualReview,
            summary.summary_manual_review,
            "Manual review",
        ),
        (
            ControlStatus::NotApplicable,
            summary.summary_not_applicable,
            "N/A",
        ),
    ];
    let status_filter = RwSignal::new(None::<ControlStatus>);
    // A bar of the four counts, each as its share of them all.
    let counted = counts.iter().map(|(_, count, _)| *count).sum::<usize>();
    let shares = counts
        .iter()
        .filter(|(_, count, _)| *count > 0)
        .map(|(status, count, _)| {
            let share = *count as f64 * 100.0 / counted as f64;
            view! {
                <span class=control_status_class(status) style:width=format!("{share}%")></span>
            }
        })
        .collect::<Vec<_>>();

    view! {
        <section class=format!("compliance-report {band_cls}")>
            <div class="compliance-report-plate">
                <div class="compliance-report-label">
                    <h3 class="compliance-report-name">{name}</h3>
                    <div class="compliance-report-score">
                        {match score {
                            Some(score) => view! {
                                {score}<span class="compliance-report-max">"/100"</span>
                            }.into_any(),
                            None => "n/a".into_any(),
                        }}
                    </div>
                    <p class="compliance-report-band">{band_text}</p>
                    <p>{format!("{assessed} controls assessed")}</p>
                </div>
            </div>
            <div class="compliance-report-body">
                // The buttons below say the same in words, so the bar is drawn
                // for the eye alone.
                <div class="compliance-shares" aria-hidden="true">
                    {shares}
                </div>
                <div
                    class="compliance-counts"
                    role="group"
                    aria-label=format!("Filter {name} controls by status")
                >
                    {counts.into_iter().map(|(status, count, label)| {
                        let key_cls = format!("compliance-key {}", control_status_class(&status));
                        let has_none = count == 0;
                        let pressed_status = status.clone();
                        let is_pressed = Signal::derive(move || {
                            status_filter.get().as_ref() == Some(&pressed_status)
                        });
                        view! {
                            <button
                                type="button"
                                class="compliance-count"
                                class:selected=move || is_pressed.get()
                                aria-pressed=move || is_pressed.get().to_string()
                                disabled=has_none
                                on:click=move |_| status_filter.update(|filter| {
                                    *filter = pressed_filter(filter.as_ref(), status.clone());
                                })
                            >
                                <span class=key_cls></span>
                                <span class="count-num">{count}</span>
                                <span class="count-label">{format!(" {label}")}</span>
                            </button>
                        }
                    }).collect::<Vec<_>>()}
                </div>
                <ul class="compliance-controls-list">
                    {move || {
                        let filter = status_filter.get();
                        controls
                            .iter()
                            .filter(|c| control_is_shown(filter.as_ref(), &c.control_status))
                            .map(|c| {
                                let sc = control_status_class(&c.control_status);
                                view! {
                                    <li class="control-row">
                                        <span class="control-id">{c.control_id.clone()}</span>
                                        <span class="control-title">{c.control_title.clone()}</span>
                                        <span class=format!("control-status {sc}")>
                                            {control_status_word(&c.control_status)}
                                        </span>
                                    </li>
                                }
                            })
                            .collect::<Vec<_>>()
                    }}
                </ul>
            </div>
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ComplianceSummary;

    /// The chips hold ids and a report holds the enum, so the match has to go
    /// through `id()`. PCI-DSS is the case where the id is not simply the
    /// variant name in lower case.
    #[test]
    fn a_report_shows_only_while_its_framework_is_selected() {
        let selected = ["cis".to_string(), "pci-dss".to_string()];
        assert!(framework_is_selected(&selected, ComplianceFramework::CIS));
        assert!(framework_is_selected(
            &selected,
            ComplianceFramework::PCIDSS
        ));
        assert!(!framework_is_selected(
            &selected,
            ComplianceFramework::HIPAA
        ));
        assert!(!framework_is_selected(&[], ComplianceFramework::CIS));
    }

    #[test]
    fn the_tab_opens_with_every_framework_that_has_a_report() {
        let reports = [ComplianceFramework::STIG, ComplianceFramework::PCIDSS].map(|framework| {
            serde_json::from_value::<ComplianceReport>(serde_json::json!({
                "report_framework": framework,
                "report_generated_at": "2026-12-24T00:00:00Z",
                "report_controls": [],
                "report_summary": ComplianceSummary::from_controls(&[]),
            }))
            .expect("a report the backend could send")
        });
        assert_eq!(opening_selection(&reports), ["stig", "pci-dss"]);
        assert_eq!(opening_selection(&[]), ["cis"]);
    }

    #[test]
    fn a_filter_shows_only_controls_of_its_own_status() {
        let filter = Some(&ControlStatus::Fail);
        assert!(control_is_shown(filter, &ControlStatus::Fail));
        assert!(!control_is_shown(filter, &ControlStatus::Pass));
        assert!(!control_is_shown(filter, &ControlStatus::ManualReview));
        assert!(control_is_shown(None, &ControlStatus::NotApplicable));
    }

    #[test]
    fn pressing_the_active_count_clears_the_filter() {
        let fail = pressed_filter(None, ControlStatus::Fail);
        assert_eq!(fail, Some(ControlStatus::Fail));
        assert_eq!(
            pressed_filter(fail.as_ref(), ControlStatus::Pass),
            Some(ControlStatus::Pass),
            "another count switches the filter"
        );
        assert_eq!(pressed_filter(fail.as_ref(), ControlStatus::Fail), None);
    }
}
