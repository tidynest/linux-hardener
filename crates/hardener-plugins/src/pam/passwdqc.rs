//! pam_passwdqc, for hosts whose PAM stack loads it and not pam_pwquality
//! (#200).
//!
//! Gentoo's pambase is the case this was written for: its `passwdqc` USE flag
//! is on by default and excludes `pwquality`, so the pwquality rows of the
//! directive table describe a module nothing loads. On such a host those rows
//! are left out and the rows below stand in for them, stating the selected
//! password policy in passwdqc's own settings.
//!
//! **Where the settings live.** passwdqc reads no file by itself. The stack
//! line names one with `config=FILE`, options are taken in the order written,
//! and a later one replaces an earlier one (passwdqc.conf(5)). So an option
//! written after `config=` beats the file and one written before it loses to
//! the file. `apply` writes [`PASSWDQC_CONF`] and nothing else: it never edits
//! the stack, so a value an inline option decides is reported as a manual
//! step, and a stack that names another file, or none, is not written to.
//!
//! **The rows, and what was measured.** Run with `pwqcheck` from passwdqc
//! 2.1.0 in `gentoo/stage3` on 2026-12-19:
//!
//! - `enforce=everyone`, both policies. Gentoo ships `enforce=none`, which
//!   warns about a weak password and then accepts it, so no other row has any
//!   effect until this one is met.
//! - `min`, five lengths, one per kind of password. The classic policy writes
//!   `disabled,disabled,disabled,disabled,N`: all four character classes and
//!   N characters. passwdqc does not count a leading capital or a trailing
//!   digit as a class, so this refused `Password1234567!`, which libpwquality's
//!   credits accept. The NIST policy writes `N,N,N,N,N`: N characters whatever
//!   they are. It accepted four-word phrases with spaces, with hyphens and run
//!   together, and refused everything shorter than N, a repeated character and
//!   a keyboard walk. `passphrase=` made no difference with five equal
//!   lengths, so it is not managed. N is the `minlen` the selected policy
//!   resolves to, operator override included.
//! - `max` of at least 64 under the NIST policy, which asks that long
//!   passwords be accepted. The default, 72, meets it.
//! - `random=0` under the classic policy. A phrase passwdqc generates and
//!   offers is accepted "regardless of other possible restrictions", the
//!   class rule included, and the default offers one.
//!
//! `maxrepeat` has no passwdqc setting, so it is reported as unchecked rather
//! than left to pass on evidence nothing gathered.

use super::policy::{self, policy_directives};
use super::{
    ConfRead, PASSWDQC_CONF, PASSWORD_STACK_FILES, backup_and_write, clamped_baseline,
    conf_is_writable, get_pam_compliance_mappings, parsing, read_conf_classified,
    unreadable_reason,
};
use hardener_common::types::{ComplianceMapping, FindingCategory, Severity};
use hardener_core::{
    Change, ChangeType, Context, PasswordPolicy, PluginConfig,
    plugin::{Finding, StateSource, UncheckedBlocker, UncheckedCheck, ValidationIssue},
};
use tracing::warn;

const MODULE: &str = "pam_passwdqc.so";

/// The pwquality rows whose controls a passwdqc class rule answers.
const CLASS_RULES: [&str; 4] = ["dcredit", "ucredit", "lcredit", "ocredit"];

/// The five `min` lengths, `None` for `disabled`. `None` for the whole value
/// when it is not five fields of that shape.
fn min_fields(value: &str) -> Option<[Option<u32>; 5]> {
    let mut fields = [None; 5];
    let mut parts = value.split(',');
    for field in &mut fields {
        *field = match parts.next()?.trim() {
            "disabled" => None,
            number => Some(number.parse().ok()?),
        };
    }
    parts.next().is_none().then_some(fields)
}

/// True when `value` allows only passwords of all four classes, `length`
/// characters or longer.
fn min_requires_classes(value: &str, length: u32) -> bool {
    min_fields(value).is_some_and(|fields| {
        fields[..4].iter().all(Option::is_none) && fields[4].is_none_or(|n| n >= length)
    })
}

/// True when `value` asks for `length` characters or more and the same of
/// every kind of password, which is what having no composition rule means.
fn min_is_length_only(value: &str, length: u32) -> bool {
    min_fields(value).is_some_and(|fields| {
        fields[0] == fields[4]
            && fields
                .iter()
                .all(|field| field.is_some_and(|n| n >= length))
    })
}

/// The length a rewritten `min` asks of a four-class password: the policy's,
/// or the host's own where that is longer, so the write never shortens the
/// one length every policy keeps.
fn kept_length(current: &str, length: u32) -> u32 {
    min_fields(current)
        .and_then(|fields| fields[4])
        .map_or(length, |host| host.max(length))
}

/// One passwdqc setting as the selected policy states it.
struct Row {
    key: &'static str,
    /// What passwdqc does when the setting is written nowhere.
    default: &'static str,
    description: &'static str,
    severity: Severity,
    /// The directive-table rows whose controls travel with this one.
    controls: &'static [&'static str],
    /// A rule no benchmark states, carrying only the frameworks that ask
    /// that a password policy be followed.
    agnostic_only: bool,
    /// What the rule drops from the benchmark, for a change line.
    drops: Option<&'static str>,
    meets: fn(&str, u32) -> bool,
    /// The value `apply` writes over `current`.
    target: fn(&str, u32) -> String,
}

fn enforce_row(controls: &'static [&'static str]) -> Row {
    Row {
        key: "enforce",
        default: "everyone",
        description: "pam_passwdqc refuses a weak password rather than only warning about it",
        severity: Severity::High,
        controls,
        agnostic_only: false,
        drops: None,
        meets: |value, _| value == "everyone",
        target: |_, _| "everyone".to_string(),
    }
}

fn rows(policy: PasswordPolicy) -> Vec<Row> {
    match policy {
        PasswordPolicy::Classic => vec![
            enforce_row(&["minlen", "dcredit", "ucredit", "lcredit", "ocredit"]),
            Row {
                key: "min",
                default: "disabled,24,11,8,8",
                description: "Passwords need all four character classes and the minimum length",
                severity: Severity::High,
                controls: &["minlen", "dcredit", "ucredit", "lcredit", "ocredit"],
                agnostic_only: false,
                drops: None,
                meets: min_requires_classes,
                target: |current, length| {
                    format!(
                        "disabled,disabled,disabled,disabled,{}",
                        kept_length(current, length)
                    )
                },
            },
            Row {
                key: "random",
                default: "47",
                description: "No generated passphrase is offered: pam_passwdqc accepts the one \
                              it offers whatever the character-class rule says",
                severity: Severity::Medium,
                controls: &CLASS_RULES,
                agnostic_only: false,
                drops: None,
                meets: |value, _| value.split(',').next() == Some("0"),
                target: |_, _| "0".to_string(),
            },
        ],
        PasswordPolicy::Nist80063b => vec![
            enforce_row(&["minlen"]),
            Row {
                key: "min",
                default: "disabled,24,11,8,8",
                description: "One minimum length for every password, whatever characters it is \
                              made of (NIST SP 800-63B-4 3.1.1.2)",
                severity: Severity::High,
                controls: &["minlen"],
                agnostic_only: false,
                drops: Some(policy::NO_COMPOSITION_RULES),
                meets: min_is_length_only,
                target: |current, length| {
                    let n = kept_length(current, length);
                    format!("{n},{n},{n},{n},{n}")
                },
            },
            Row {
                key: "max",
                default: "72",
                description: "Passwords of at least 64 characters are accepted (NIST SP \
                              800-63B-4 3.1.1.2)",
                severity: Severity::Low,
                controls: &["minlen"],
                agnostic_only: true,
                drops: None,
                meets: |value, _| value.parse::<u32>().is_ok_and(|n| n >= 64),
                target: |_, _| "64".to_string(),
            },
        ],
    }
}

impl Row {
    fn id(&self) -> String {
        format!("pam-passwdqc-{}", self.key)
    }

    /// The name an exception and a change line know the setting by.
    fn name(&self) -> String {
        format!("passwdqc_{}", self.key)
    }

    fn compliance(&self) -> Vec<ComplianceMapping> {
        let mut mappings: Vec<ComplianceMapping> = Vec::new();
        for mapping in self
            .controls
            .iter()
            .flat_map(|name| get_pam_compliance_mappings(name))
        {
            if (!self.agnostic_only || policy::is_policy_agnostic(mapping.compliance_framework))
                && !mappings.contains(&mapping)
            {
                mappings.push(mapping);
            }
        }
        mappings
    }

    fn unchecked(&self, reason: String, needs_privilege: bool) -> UncheckedCheck {
        UncheckedCheck {
            unchecked_check_id: self.id(),
            unchecked_title: format!("pam_passwdqc setting: {}", self.key),
            unchecked_category: FindingCategory::Authentication,
            unchecked_reason: reason,
            unchecked_blocker: match needs_privilege {
                true => UncheckedBlocker::Privilege,
                false => UncheckedBlocker::Environment,
            },
            unchecked_compliance: self.compliance(),
        }
    }
}

/// The options on the stack line that loads passwdqc.
struct StackLine {
    args: Vec<String>,
    /// Where `config=` sits among them, if it is there.
    config_at: Option<usize>,
}

impl StackLine {
    fn parse(line: &str) -> Self {
        let args: Vec<String> = line
            .split_whitespace()
            .skip_while(|token| !token.contains(MODULE))
            .skip(1)
            .map(str::to_string)
            .collect();
        let config_at = args.iter().position(|arg| arg.starts_with("config="));
        Self { args, config_at }
    }

    fn config(&self) -> Option<&str> {
        self.config_at
            .and_then(|at| self.args[at].strip_prefix("config="))
    }

    /// The options written after `config=`, which beat the file, and those
    /// before it, which lose to it. With no `config=` every option is the
    /// first kind, since there is no file to lose to.
    fn split(&self) -> (&[String], &[String]) {
        match self.config_at {
            Some(at) => (&self.args[at + 1..], &self.args[..at]),
            None => (&self.args, &[]),
        }
    }
}

/// The last `key=value` among `lines`, as passwdqc reads them.
fn last_value<'a>(lines: impl DoubleEndedIterator<Item = &'a str>, key: &str) -> Option<&'a str> {
    lines.rev().find_map(|line| {
        line.trim()
            .strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
    })
}

/// `content` with `key=value` as its one definition of `key`: the first live
/// line for the key is rewritten where it stands, later ones are dropped, and
/// a file with none gets the line appended. No spaces round the `=`, which
/// passwdqc.conf(5) does not allow.
fn set_line(content: &str, key: &str, value: &str) -> String {
    let defines = |line: &str| {
        line.trim()
            .strip_prefix(key)
            .is_some_and(|rest| rest.starts_with('='))
    };
    let mut written = false;
    let mut out = String::with_capacity(content.len() + key.len() + value.len() + 2);
    for line in content.lines() {
        if !defines(line) {
            out.push_str(line);
        } else if !written {
            written = true;
            out.push_str(&format!("{key}={value}"));
        } else {
            continue;
        }
        out.push('\n');
    }
    if !written {
        out.push_str(&format!("{key}={value}\n"));
    }
    out
}

/// The stack line that loads passwdqc, on a host where it is the password
/// quality module: `None` where pam_pwquality is loaded too, or where no
/// stack file that could be read loads passwdqc. A host with both keeps the
/// pwquality rows it has always had.
async fn stack_line(ctx: &Context) -> Option<StackLine> {
    let mut found = None;
    for file in PASSWORD_STACK_FILES {
        let ConfRead::Content(content, _) = read_conf_classified(ctx, file).await else {
            continue;
        };
        if parsing::stack_loads_module(&content, "pam_pwquality.so") {
            return None;
        }
        if found.is_none() {
            found = content
                .lines()
                .map(str::trim)
                .find(|line| !line.starts_with('#') && line.contains(MODULE))
                .map(StackLine::parse);
        }
    }
    found
}

/// Whether passwdqc stands in for pwquality on this host.
pub(super) async fn in_force(ctx: &Context) -> bool {
    stack_line(ctx).await.is_some()
}

/// One row judged against the host.
struct Judged {
    row: Row,
    /// The value in force where one is written, inline or in the file.
    current: Option<String>,
    /// True when an inline option decides the value, so the file cannot.
    inline: bool,
    met: bool,
    target: String,
}

impl Judged {
    fn display(&self) -> &str {
        self.current.as_deref().unwrap_or("not set")
    }
}

/// What all three entry points work from, so they cannot disagree about one
/// host.
enum Plan {
    /// The settings cannot be judged or written, and why.
    Unknown {
        reason: String,
        needs_privilege: bool,
    },
    Rows {
        rows: Vec<Judged>,
        length: u32,
        /// The file's content, or `None` where the stack names no file.
        file: Option<ConfRead>,
    },
}

async fn plan(ctx: &Context, config: &PluginConfig, line: &StackLine) -> Plan {
    let policy = config.password_policy();
    let unknown = |reason: String, needs_privilege| Plan::Unknown {
        reason,
        needs_privilege,
    };
    let file = match line.config() {
        None => None,
        Some(PASSWDQC_CONF) => Some(read_conf_classified(ctx, PASSWDQC_CONF).await),
        Some(other) => {
            return unknown(
                format!(
                    "the PAM stack points pam_passwdqc at {other}, and this tool manages only \
                     {PASSWDQC_CONF}"
                ),
                false,
            );
        }
    };
    let content = match &file {
        Some(ConfRead::Content(content, _)) => content.as_str(),
        Some(ConfRead::Unreadable {
            path,
            permission_denied,
            ..
        }) => {
            return unknown(
                unreadable_reason(path, *permission_denied),
                *permission_denied,
            );
        }
        Some(ConfRead::Absent) | None => "",
    };
    if last_value(content.lines(), "config").is_some() {
        return unknown(
            format!(
                "{PASSWDQC_CONF} loads another file with config=, which this tool does not follow"
            ),
            false,
        );
    }
    let length = policy_directives(policy)
        .iter()
        .find(|directive| directive.rule.pam_directive_name == "minlen")
        .and_then(|directive| clamped_baseline(&directive.rule, config).parse().ok())
        .expect("every policy has a numeric minlen row");
    let (over, under) = line.split();
    let rows = rows(policy)
        .into_iter()
        .map(|row| {
            let inline = last_value(over.iter().map(String::as_str), row.key);
            let current = inline
                .or_else(|| last_value(content.lines(), row.key))
                .or_else(|| last_value(under.iter().map(String::as_str), row.key))
                .map(str::to_string);
            let effective = current.as_deref().unwrap_or(row.default);
            Judged {
                met: (row.meets)(effective, length),
                target: (row.target)(effective, length),
                inline: inline.is_some(),
                current,
                row,
            }
        })
        .collect();
    Plan::Rows { rows, length, file }
}

/// What a scan of a passwdqc host adds.
pub(super) struct PasswdqcScan {
    pub(super) findings: Vec<Finding>,
    pub(super) unchecked: Vec<UncheckedCheck>,
}

/// The scan half, or `None` where passwdqc is not the password quality module
/// and the pwquality rows apply as they always have.
pub(super) async fn scan(ctx: &Context, config: &PluginConfig) -> Option<PasswdqcScan> {
    let line = stack_line(ctx).await?;
    let policy = config.password_policy();
    let mut found = PasswdqcScan {
        findings: Vec::new(),
        unchecked: Vec::new(),
    };
    if let Some(maxrepeat) = policy_directives(policy)
        .iter()
        .find(|directive| directive.rule.pam_directive_name == "maxrepeat")
    {
        found.unchecked.push(super::unchecked_pam_directive(
            &maxrepeat.rule,
            "pam_passwdqc has no setting that limits repeated characters, so this rule cannot be \
             checked on a host that loads it in place of pam_pwquality"
                .to_string(),
            false,
        ));
    }
    match plan(ctx, config, &line).await {
        Plan::Unknown {
            reason,
            needs_privilege,
        } => found.unchecked.extend(
            rows(policy)
                .iter()
                .map(|row| row.unchecked(reason.clone(), needs_privilege)),
        ),
        Plan::Rows { rows, length, file } => {
            for judged in &rows {
                if !judged.met {
                    found
                        .findings
                        .push(rule_finding(policy, judged, file.is_some(), config));
                }
                // The classes the benchmarks still ask for, where the policy
                // in force asks for length alone.
                if judged.row.drops.is_some()
                    && !min_requires_classes(
                        judged.current.as_deref().unwrap_or(judged.row.default),
                        length,
                    )
                {
                    found
                        .findings
                        .push(departure_finding(policy, judged, length, config));
                }
            }
        }
    }
    Some(found)
}

fn rule_finding(
    policy: PasswordPolicy,
    judged: &Judged,
    reads_file: bool,
    config: &PluginConfig,
) -> Finding {
    let row = &judged.row;
    let (key, target, current) = (row.key, &judged.target, judged.display());
    let remediation = match (judged.inline, reads_file) {
        (true, _) => format!(
            "{key} is set on the pam_passwdqc line of the PAM stack, which overrides \
             {PASSWDQC_CONF}. Edit that line by hand to say {key}={target}; this tool does not \
             edit the PAM stack"
        ),
        (false, true) => format!("Set {key}={target} in {PASSWDQC_CONF}"),
        (false, false) => format!(
            "The pam_passwdqc line of the PAM stack names no file, so add \
             config={PASSWDQC_CONF} to it by hand and set {key}={target} in that file; this \
             tool does not edit the PAM stack"
        ),
    };
    Finding {
        finding_id: row.id(),
        finding_category: FindingCategory::Authentication,
        finding_current_value: current.to_string(),
        finding_description: format!(
            "pam_passwdqc setting '{key}' is currently '{current}' but should be '{target}' \
             under the {} password policy",
            policy.id()
        ),
        finding_explanation: row.description.to_string(),
        finding_impact: "This host checks new passwords with pam_passwdqc, and as it is set the \
                         module accepts passwords the selected password policy refuses"
            .to_string(),
        finding_recommended_value: target.clone(),
        finding_remediation_steps: vec![remediation],
        finding_severity: row.severity,
        finding_title: format!("Insecure pam_passwdqc setting: {key}"),
        finding_compliance: row.compliance(),
        finding_exception: config.exception_outcome(&row.name(), current),
        finding_exception_key: Some(row.name()),
        finding_state_source: StateSource::Both,
    }
}

/// The finding for the character-class rule the NIST policy drops, on a host
/// whose `min` does not ask for all four classes. Info, and never acted on by
/// `apply`: it is there so the frameworks that still require the classes fail
/// their controls and do not pass them, as `policy::departure_finding` does
/// on a pwquality host.
fn departure_finding(
    policy: PasswordPolicy,
    judged: &Judged,
    length: u32,
    config: &PluginConfig,
) -> Finding {
    let name = format!("{}_classes", judged.row.name());
    let current = judged.display();
    let benchmark = format!("disabled,disabled,disabled,disabled,{length}");
    let mut compliance: Vec<ComplianceMapping> = Vec::new();
    for mapping in CLASS_RULES
        .iter()
        .flat_map(|rule| policy::departure_mappings(rule))
    {
        if !compliance.contains(&mapping) {
            compliance.push(mapping);
        }
    }
    Finding {
        finding_id: format!("{}-policy-departure", judged.row.id()),
        finding_category: FindingCategory::Authentication,
        finding_current_value: current.to_string(),
        finding_description: format!(
            "The {} password policy deliberately does not require all four character classes, \
             which the benchmark rules do (min={benchmark} in {PASSWDQC_CONF}); this host has \
             '{current}'. The {} controls mapped to that rule are reported as not met rather \
             than passing",
            policy.id(),
            policy::departure_framework_names(&compliance),
        ),
        finding_explanation: "Benchmarks ask for a digit, an upper-case letter, a lower-case \
                              letter and a special character in every password"
            .to_string(),
        finding_impact: format!(
            "Compliance only: by the {} policy this is the intended setting, and apply will not \
             change it",
            policy.id()
        ),
        finding_recommended_value: benchmark,
        finding_remediation_steps: vec![
            format!(
                "Nothing to change if your organisation follows NIST SP 800-63B-4. Where an \
                 auditor accepts the deviation, record it as a policy exception for {name} with \
                 value '{current}' under [pam.exceptions]"
            ),
            "Where a framework's control for this rule must pass, set password_policy = \
             \"classic\" under [pam] instead"
                .to_string(),
        ],
        finding_severity: Severity::Info,
        finding_title: format!(
            "Benchmark rule not enforced by the {} policy: character classes",
            policy.id()
        ),
        finding_compliance: compliance,
        finding_exception: config.exception_outcome(&name, current),
        finding_exception_key: Some(name),
        finding_state_source: StateSource::Both,
    }
}

/// What `apply` does about one row, and what `validate` previews.
enum Step {
    Compliant,
    Excepted(String),
    /// The file is not where the value lives: say what to do by hand.
    Manual(String),
    Write {
        note: String,
    },
}

fn step(policy: PasswordPolicy, judged: &Judged, reads_file: bool, config: &PluginConfig) -> Step {
    let row = &judged.row;
    if let Some(exception) = config.matching_exception(&row.name(), judged.display()) {
        return Step::Excepted(exception.reason.clone());
    }
    if judged.met {
        return Step::Compliant;
    }
    let (key, target) = (row.key, &judged.target);
    if judged.inline {
        return Step::Manual(format!(
            "{key}={} is set inline in the PAM stack and overrides {PASSWDQC_CONF}; edit the PAM \
             stack manually to set {key} to {target}",
            judged.display()
        ));
    }
    if !reads_file {
        return Step::Manual(format!(
            "pam_passwdqc is loaded with no config= option, so it reads no file; add \
             config={PASSWDQC_CONF} to its line in the PAM stack manually, after which apply \
             sets {key} to {target}"
        ));
    }
    Step::Write {
        note: match (row.drops, &judged.current) {
            (Some(drops), Some(_)) => format!(" ({} password policy: {drops})", policy.id()),
            _ => String::new(),
        },
    }
}

fn failed(description: String, error: &str) -> Change {
    Change {
        change_type: ChangeType::ConfigFile,
        change_description: description,
        change_success: false,
        change_error: Some(error.to_string()),
    }
}

/// The apply half: writes [`PASSWDQC_CONF`] where the stack reads it. Returns
/// false when something was left for the operator.
pub(super) async fn apply(ctx: &Context, config: &PluginConfig, changes: &mut Vec<Change>) -> bool {
    let Some(line) = stack_line(ctx).await else {
        return true;
    };
    let policy = config.password_policy();
    let (rows, file) = match plan(ctx, config, &line).await {
        Plan::Unknown { reason, .. } => {
            warn!("pam_passwdqc settings left unchanged: {}", reason);
            changes.push(failed(
                format!("pam_passwdqc settings were not changed: {reason}"),
                "pam_passwdqc settings could not be managed",
            ));
            return false;
        }
        Plan::Rows { rows, file, .. } => (rows, file),
    };
    let mut success = true;
    let mut content = match &file {
        Some(ConfRead::Content(content, _)) => content.clone(),
        _ => String::new(),
    };
    let mut written: Vec<String> = Vec::new();
    for judged in &rows {
        let (key, target) = (judged.row.key, &judged.target);
        match step(policy, judged, file.is_some(), config) {
            Step::Compliant => changes.push(Change {
                change_type: ChangeType::Skipped,
                change_description: format!("{key} already meets the policy in {PASSWDQC_CONF}"),
                change_success: true,
                change_error: None,
            }),
            Step::Excepted(reason) => changes.push(Change {
                change_type: ChangeType::Skipped,
                change_description: format!("{}: skipped (exception: {reason})", judged.row.name()),
                change_success: true,
                change_error: None,
            }),
            Step::Manual(message) => {
                warn!("{message}");
                success = false;
                changes.push(failed(message, hardener_types::PAM_INLINE_OVERRIDE_MARKER));
            }
            Step::Write { note } => {
                content = set_line(&content, key, target);
                written.push(format!("Set {key}={target} in {PASSWDQC_CONF}{note}"));
            }
        }
    }
    let Some(read) = file.filter(|_| !written.is_empty()) else {
        return success;
    };
    let write = conf_is_writable(ctx, PASSWDQC_CONF, &read, changes, &mut success).await;
    if !write.allowed {
        return false;
    }
    if !backup_and_write(
        ctx,
        PASSWDQC_CONF,
        PASSWDQC_CONF,
        &content,
        write.create_mode,
        changes,
    )
    .await
    {
        return false;
    }
    changes.extend(written.into_iter().map(|description| Change {
        change_type: ChangeType::ConfigFile,
        change_description: description,
        change_success: true,
        change_error: None,
    }));
    success
}

/// The validate half, from the same plan and the same steps `apply` takes.
pub(super) async fn validate(
    ctx: &Context,
    config: &PluginConfig,
) -> Option<super::hashing::HashingPreview> {
    let line = stack_line(ctx).await?;
    let policy = config.password_policy();
    let mut preview = super::hashing::HashingPreview {
        issues: Vec::new(),
        estimated_changes: Vec::new(),
        exceptions: Vec::new(),
        compliant_count: 0,
    };
    // High, so the dry run fails where the apply it previews would.
    let blocking = |message: String| ValidationIssue {
        validation_issue_config_key: None,
        validation_issue_message: message,
        validation_issue_severity: Severity::High,
    };
    match plan(ctx, config, &line).await {
        Plan::Unknown { reason, .. } => preview.issues.push(blocking(format!(
            "pam_passwdqc settings will not be changed: {reason}"
        ))),
        Plan::Rows { rows, file, .. } => {
            for judged in &rows {
                let (key, target) = (judged.row.key, &judged.target);
                match step(policy, judged, file.is_some(), config) {
                    Step::Compliant => preview.compliant_count += 1,
                    Step::Excepted(reason) => {
                        preview
                            .exceptions
                            .push(hardener_common::types::exception_preview_line(
                                &judged.row.name(),
                                judged.display(),
                                &reason,
                            ))
                    }
                    Step::Manual(message) => preview.issues.push(blocking(message)),
                    Step::Write { note } => preview.estimated_changes.push(match &judged.current {
                        Some(current) => {
                            format!("passwdqc {key} will change: {current} -> {target}{note}")
                        }
                        None => format!(
                            "Set passwdqc {key}={target} (currently not set, so {}){note}",
                            judged.row.default
                        ),
                    }),
                }
            }
        }
    }
    Some(preview)
}

#[cfg(test)]
mod tests;
