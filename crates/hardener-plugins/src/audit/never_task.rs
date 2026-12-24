//! The `never` rule on the audit task list, as it sits in the files under
//! [`AUDIT_RULES_DIR`].
//!
//! The scan reads the rule from the kernel, through `auditctl -l`. The apply
//! and the dry run read it from disk, because the file is what the apply can
//! change and what the next boot loads. Everything about the file side lives
//! here, so the two commands cannot come to disagree about which line is
//! which (#204).

use super::{
    AUDIT_RULES_DIR, AUDIT_RULES_PATH, AUDITD_NEVER_TASK_EXCEPTION, UnreadPath, read_rules_files,
};
use hardener_common::types::{Severity, exception_preview_line};
use hardener_core::{
    Change, ChangeType, ExceptionOutcome, PluginConfig, ValidationIssue, context::Context,
};
use hardener_types::exception_declined_line;
use std::path::{Path, PathBuf};
use tracing::info;

/// What one line of a rules file is, when it is a `never` rule on the task
/// list at all.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NeverTaskLine {
    /// Exactly `-a task,never` or `-a never,task`, the line the audit
    /// packages of Fedora 44 and openSUSE Leap 16.0 install. The apply
    /// comments this one out.
    Stock,
    /// The same rule with anything more on the line, a filter or a key, or
    /// spelt with `-A`. No package ships one, so a person wrote it, and the
    /// apply reports it and leaves it alone.
    Customised,
}

/// The line that replaces a stock rule, ahead of the original text behind a
/// `#`. A commented line is no rule to [`classify_never_task_line`], which is
/// what makes a second apply find nothing to do.
pub(super) const NEVER_TASK_DISABLED_MARKER: &str =
    "# Disabled by Linux Hardening Tool: this rule exempts new processes from auditing";

/// Classifies one line of a rules file, or of `auditctl -l` output.
///
/// `None` for anything that is not a `never` rule on the task list.
///
/// The file spells the rule `-a task,never` and the kernel prints it back as
/// `-a never,task`, so both orders are one rule. `-A` adds to the head of the
/// list where `-a` adds to its tail, and the rule exempts the same processes
/// from either end.
pub(super) fn classify_never_task_line(line: &str) -> Option<NeverTaskLine> {
    let mut words = line.split_whitespace();
    let flag = words.next().filter(|flag| matches!(*flag, "-a" | "-A"))?;
    words
        .next()
        .filter(|list| matches!(*list, "never,task" | "task,never"))?;

    Some(match (flag, words.next()) {
        ("-a", None) => NeverTaskLine::Stock,
        _ => NeverTaskLine::Customised,
    })
}

/// `content` with every stock rule replaced by the marker and the original
/// line behind `# `, every other byte of the string kept. `None` when no line is stock, so
/// a caller has nothing to write.
pub(super) fn comment_out_stock_rules(content: &str) -> Option<String> {
    let is_stock = |line: &str| classify_never_task_line(line) == Some(NeverTaskLine::Stock);
    if !content.lines().any(is_stock) {
        return None;
    }

    // `split_inclusive` hands each line over with its own ending, so a last
    // line that had no newline still has none and nothing else is re-joined.
    Some(
        content
            .split_inclusive('\n')
            .map(|line| match is_stock(line) {
                true => format!("{NEVER_TASK_DISABLED_MARKER}\n# {line}"),
                false => line.to_string(),
            })
            .collect(),
    )
}

/// One `never` rule on the task list, where a rules file holds it.
pub(super) struct NeverTaskRule {
    /// Counted from 1, as an editor and `grep -n` count it.
    pub line_number: usize,
    /// The line with its surrounding whitespace removed.
    pub text: String,
    pub kind: NeverTaskLine,
}

/// One rules file that holds at least one `never` rule on the task list.
pub(super) struct SurveyedFile {
    pub path: PathBuf,
    /// The whole file as read, so the apply rewrites what the survey saw and
    /// not what a second read might return.
    pub content: String,
    pub rules: Vec<NeverTaskRule>,
    /// Whether the file or [`AUDIT_RULES_DIR`] is a symbolic link, or could
    /// not be shown not to be. A checkpoint records a link as the link alone,
    /// so a write that goes through one changes bytes no rollback can put
    /// back. Every write under a linked directory does that. A write to a
    /// linked file does it over SSH, and locally the rename replaces the link
    /// with a regular file.
    pub linked: bool,
}

impl SurveyedFile {
    /// Why the apply will not edit `rule`, or `None` for the one rule it
    /// comments out. Asked by the dry run and the apply alike, so a preview
    /// cannot promise an edit the run then declines.
    fn left_because(&self, rule: &NeverTaskRule) -> Option<&'static str> {
        match rule.kind {
            NeverTaskLine::Customised => Some("it is not the stock rule"),
            NeverTaskLine::Stock if self.linked => Some(
                "its file or the rules directory is a symbolic link, and a write would go through \
                 the link or replace it",
            ),
            NeverTaskLine::Stock => None,
        }
    }
}

/// What the rules directory holds, as far as this rule goes.
#[derive(Default)]
pub(super) struct NeverTaskSurvey {
    /// Sorted by path, so a report reads the same on every run.
    pub files: Vec<SurveyedFile>,
    /// Every path that could not be read, with the reason. Kept apart from
    /// `files` because a file nobody could read is not a file without the
    /// rule.
    pub unread: Vec<UnreadPath>,
}

/// Why a run that removed the rule is still not finished, worded once for the
/// dry run and the apply.
pub(super) const STILL_EXEMPT_REASON: &str = "a process created while the never,task rule was \
     loaded stays exempt from auditing until it restarts: reboot, or restart long-running services";

impl NeverTaskSurvey {
    /// Every rule found, with the file that holds it, in report order.
    fn rules(&self) -> impl Iterator<Item = (&SurveyedFile, &NeverTaskRule)> {
        self.files
            .iter()
            .flat_map(|file| file.rules.iter().map(move |rule| (file, rule)))
    }
}

/// A rule as every message names it: its text, then where an editor finds it.
fn located(path: &Path, rule: &NeverTaskRule) -> String {
    format!("`{}` at {}:{}", rule.text, path.display(), rule.line_number)
}

/// The two ways out for an operator whose rule the apply will not edit.
fn customised_advice() -> String {
    format!("remove the line, or declare the {AUDITD_NEVER_TASK_EXCEPTION} exception")
}

/// Whether `path` is a symbolic link, as far as the host can say.
///
/// Only `Ok(None)` is "not a link". A probe that could not answer is read as a
/// link, the direction that writes nothing.
async fn may_be_link(ctx: &Context, path: &Path) -> bool {
    !matches!(ctx.executor().read_link(path).await, Ok(None))
}

/// Surveys the files [`read_rules_files`] returns, except this plugin's own,
/// which is left out because
/// [`rendered_rules_file`](super::rendered_rules_file) never writes the rule.
///
/// A directory or file that could not be read is recorded in `unread`, because
/// a file nobody looked at is not a file without the rule.
pub(super) async fn survey_never_task_rules(ctx: &Context) -> NeverTaskSurvey {
    let mut survey = NeverTaskSurvey::default();
    let directory_linked = may_be_link(ctx, Path::new(AUDIT_RULES_DIR)).await;

    for file in read_rules_files(ctx).await {
        let (path, content) = match file {
            Ok(file) => file,
            Err(unread) if unread.path == Path::new(AUDIT_RULES_PATH) => continue,
            Err(unread) => {
                survey.unread.push(unread);
                continue;
            }
        };
        if path == Path::new(AUDIT_RULES_PATH) {
            continue;
        }
        let rules: Vec<NeverTaskRule> = content
            .lines()
            .enumerate()
            .filter_map(|(index, line)| {
                classify_never_task_line(line).map(|kind| NeverTaskRule {
                    line_number: index + 1,
                    text: line.trim().to_string(),
                    kind,
                })
            })
            .collect();
        if !rules.is_empty() {
            let linked = directory_linked || may_be_link(ctx, &path).await;
            survey.files.push(SurveyedFile {
                path,
                content,
                rules,
                linked,
            });
        }
    }
    survey
}

/// What the dry run says about the rule: the edit the apply would make, and
/// an issue for each thing that apply would report as not done.
///
/// The issues are High wherever the apply records a failed change, so the dry
/// run exits non-zero exactly when its apply would. An unreadable file is the
/// exception and is Medium: the files are 0640, so a dry run without root can
/// read none of them, while the apply runs as root and can.
pub(super) async fn estimate_never_task(
    ctx: &Context,
    config: &PluginConfig,
    estimated_changes: &mut Vec<String>,
    exceptions: &mut Vec<String>,
    issues: &mut Vec<ValidationIssue>,
) {
    let survey = survey_never_task_rules(ctx).await;
    let mut issue = |severity, message| {
        issues.push(ValidationIssue {
            validation_issue_config_key: None,
            validation_issue_message: message,
            validation_issue_severity: severity,
        });
    };

    let exception = config.has_valid_exception(AUDITD_NEVER_TASK_EXCEPTION);
    let kept: Vec<&str> = survey.rules().map(|(_, rule)| rule.text.as_str()).collect();

    // Under an exception a rule that was found is reported below, and one that
    // was not found may be in a file nobody could read.
    if exception.is_none() || kept.is_empty() {
        let consequence = match exception {
            Some(_) => "the exception keeps any it holds",
            None => "the apply comments out the stock rule where it finds one",
        };
        for UnreadPath { path, reason, .. } in &survey.unread {
            issue(
                Severity::Medium,
                format!(
                    "Could not read {} to check it for a never,task rule ({reason}); {consequence}",
                    path.display()
                ),
            );
        }
    }

    // An operator who accepted the rule is told which rule the host keeps,
    // and nothing else here applies: no edit, and nothing left undone.
    if let Some(exception) = exception {
        if !kept.is_empty() {
            exceptions.push(exception_preview_line(
                AUDITD_NEVER_TASK_EXCEPTION,
                &kept.join("; "),
                &exception.reason,
            ));
        }
        return;
    }

    // An exception that lapsed reads as none, and the operator who wrote it
    // would otherwise see their accepted rule edited with no reason given.
    // Medium, because what the apply does about the rule has its own issue.
    if let ExceptionOutcome::Declined(declined) =
        config.exception_outcome_for_presence(AUDITD_NEVER_TASK_EXCEPTION)
        && (!kept.is_empty() || !survey.unread.is_empty())
    {
        issue(
            Severity::Medium,
            format!(
                "{}, so {AUDITD_NEVER_TASK_EXCEPTION} no longer accepts a never,task rule",
                exception_declined_line(&declined)
            ),
        );
    }

    let mut any_stock = false;
    for (file, rule) in survey.rules() {
        match file.left_because(rule) {
            None => {
                any_stock = true;
                estimated_changes.push(format!("Comment out {}", located(&file.path, rule)));
            }
            Some(why) => issue(
                Severity::High,
                format!(
                    "The apply leaves {} in place, because {why}: {}",
                    located(&file.path, rule),
                    customised_advice()
                ),
            ),
        }
    }
    if any_stock {
        issue(
            Severity::High,
            format!(
                "The apply comments the never,task rule out and still reports the run as \
                 incomplete: {STILL_EXEMPT_REASON}"
            ),
        );
    }
}

/// Comments out every stock rule the survey finds and records what it did.
///
/// Returns whether a file was rewritten, which is what tells the caller to
/// reload.
///
/// Only a stock rule is edited. The file is the distribution's, so the line
/// stays in it behind a `#` and can be put back by hand; the caller's
/// checkpoint holds the bytes for a rollback. A customised rule and a file
/// that could not be read are each recorded as a failed change, since either
/// may leave the rule loaded.
///
/// A run that edits anything records one more failed change, and that is the
/// point of it: the kernel decides once, when a process is created, whether
/// to audit it, so removing the rule does nothing for a process already
/// running. The edit is done and the job is not, and a run that said
/// otherwise would be believed.
pub(super) async fn apply_never_task(
    ctx: &Context,
    config: &PluginConfig,
    changes: &mut Vec<Change>,
) -> bool {
    let survey = survey_never_task_rules(ctx).await;
    // A change with a reason attached is one that failed.
    let mut record = |change_type, change_description: String, change_error: Option<String>| {
        changes.push(Change {
            change_type,
            change_description,
            change_success: change_error.is_none(),
            change_error,
        });
    };

    if let Some(exception) = config.has_valid_exception(AUDITD_NEVER_TASK_EXCEPTION) {
        if survey.rules().next().is_some() {
            info!(
                "Leaving the never,task audit rule in place (exception: {})",
                exception.reason
            );
            record(
                ChangeType::Skipped,
                format!(
                    "never,task audit rule left in place (exception: {})",
                    exception.reason
                ),
                None,
            );
        }
        return false;
    }

    for UnreadPath { path, reason, .. } in &survey.unread {
        record(
            ChangeType::ConfigFile,
            format!("Could not check {} for a never,task rule", path.display()),
            Some(reason.clone()),
        );
    }

    let mut edited = false;
    for file in &survey.files {
        // Asked rule by rule, so a file holding both kinds reports its
        // customised line and still has its stock one commented out.
        let (editable, left): (Vec<_>, Vec<_>) = file
            .rules
            .iter()
            .partition(|rule| file.left_because(rule).is_none());

        for rule in left {
            let why = file.left_because(rule).unwrap_or_default();
            record(
                ChangeType::ConfigFile,
                format!("Left {} in place: {why}", located(&file.path, rule)),
                Some(customised_advice()),
            );
        }

        // Nothing editable covers a file behind a link, whose stock rules are
        // all in `left`, as well as the file with only customised ones.
        if editable.is_empty() {
            continue;
        }
        let Some(rewritten) = comment_out_stock_rules(&file.content) else {
            continue;
        };
        let written = ctx.executor().write_file(&file.path, &rewritten).await;
        edited |= written.is_ok();
        for rule in editable {
            let rule = located(&file.path, rule);
            match &written {
                Ok(()) => {
                    info!("Commented out {rule}");
                    record(
                        ChangeType::ConfigFile,
                        format!("Commented out {rule}"),
                        None,
                    );
                }
                Err(e) => record(
                    ChangeType::ConfigFile,
                    format!("Failed to comment out {rule}"),
                    Some(e.to_string()),
                ),
            }
        }
    }

    if edited {
        record(
            ChangeType::Service,
            "Processes already running are still exempt from auditing".to_string(),
            Some(STILL_EXEMPT_REASON.to_string()),
        );
    }
    edited
}

#[cfg(test)]
mod tests;
