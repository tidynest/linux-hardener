//! The sentences of the letter, built from what a scan returned. Nothing here
//! touches the page, so the tests read each sentence as text.
//!
//! A sentence is a list of [`Run`]s, because some of its words carry a pen
//! mark. The words always say what the mark says.

use crate::components::{AreaStatus, AreaTile, LiveCounts};
use crate::types::Severity;
use crate::utils::{ScoreBand, score_band};

/// What the pen draws under a word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    None,
    Strong,
    Critical,
    High,
    Medium,
    Low,
    Excepted,
    Unknown,
}

impl Mark {
    pub fn class(self) -> &'static str {
        match self {
            Mark::None => "",
            Mark::Strong => "pl-strong",
            Mark::Critical => "pl-mark pl-critical",
            Mark::High => "pl-mark pl-high",
            Mark::Medium => "pl-mark pl-medium",
            Mark::Low => "pl-mark pl-low",
            Mark::Excepted => "pl-mark pl-excepted",
            Mark::Unknown => "pl-mark pl-unknown",
        }
    }
}

impl From<Severity> for Mark {
    fn from(severity: Severity) -> Self {
        match severity {
            Severity::Critical => Mark::Critical,
            Severity::High => Mark::High,
            Severity::Medium => Mark::Medium,
            Severity::Low => Mark::Low,
            Severity::Info => Mark::None,
        }
    }
}

/// Some words and the mark under them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    pub mark: Mark,
    pub text: String,
}

fn run(mark: Mark, text: impl Into<String>) -> Run {
    Run {
        mark,
        text: text.into(),
    }
}

fn plain(text: impl Into<String>) -> Run {
    run(Mark::None, text)
}

/// A count as a letter writes it: Words up to ten, figures after that.
pub fn number(n: usize) -> String {
    const WORDS: [&str; 11] = [
        "no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
    ];
    WORDS
        .get(n)
        .map_or_else(|| n.to_string(), |word| (*word).to_string())
}

/// "one finding", "two findings".
pub fn count(n: usize, noun: &str) -> String {
    format!("{} {noun}{}", number(n), if n == 1 { "" } else { "s" })
}

pub fn capital(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

/// What stands before item `i` of `len` in a list: "a, b and c".
pub fn joint(i: usize, len: usize) -> &'static str {
    match i {
        0 => "",
        _ if i + 1 == len => " and ",
        _ => ", ",
    }
}

pub fn list(items: &[&str]) -> String {
    items
        .iter()
        .enumerate()
        .flat_map(|(i, item)| [joint(i, items.len()), item])
        .collect()
}

/// The areas a scan left without a result, by the reason.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Unmeasured {
    pub not_scanned: Vec<&'static str>,
    pub disabled: Vec<&'static str>,
    pub failed: Vec<&'static str>,
}

impl Unmeasured {
    pub fn of(tiles: &[AreaTile]) -> Self {
        let named = |status| {
            tiles
                .iter()
                .filter(|tile| tile.status == status)
                .map(|tile| tile.name)
                .collect()
        };
        Self {
            not_scanned: named(AreaStatus::NotScanned),
            disabled: named(AreaStatus::DisabledByConfig),
            failed: named(AreaStatus::Failed),
        }
    }

    pub fn total(&self) -> usize {
        self.not_scanned.len() + self.disabled.len() + self.failed.len()
    }

    /// One short sentence for each reason.
    pub fn sentence(&self) -> Vec<Run> {
        let mut runs = Vec::new();
        let mut say = |n: usize, one: &str, many: &str| {
            if n > 0 {
                runs.push(plain(format!("{} ", capital(&count(n, "area")))));
                runs.push(run(Mark::Unknown, if n == 1 { one } else { many }));
                runs.push(plain(". "));
            }
        };
        say(
            self.not_scanned.len(),
            "was not scanned",
            "were not scanned",
        );
        say(self.failed.len(), "failed to scan", "failed to scan");
        say(
            self.disabled.len(),
            "is switched off in your configuration",
            "are switched off in your configuration",
        );
        runs
    }

    /// The same areas by name, for the margin.
    pub fn names(&self) -> Vec<String> {
        let them = |names: &[&str]| if names.len() == 1 { "it" } else { "them" };
        let mut lines = Vec::new();
        if !self.not_scanned.is_empty() {
            lines.push(format!(
                "{} gave no result and no reason, so nothing is known about {}.",
                list(&self.not_scanned),
                them(&self.not_scanned)
            ));
        }
        if !self.failed.is_empty() {
            lines.push(format!(
                "{} did not finish, so nothing is known about {}.",
                list(&self.failed),
                them(&self.failed)
            ));
        }
        if !self.disabled.is_empty() {
            lines.push(format!(
                "Your configuration leaves out {}.",
                list(&self.disabled)
            ));
        }
        lines
    }
}

/// "This machine scores 73 out of 100, which is good."
pub fn score_sentence(score: Option<i32>) -> Vec<Run> {
    let Some(score) = score else {
        return vec![plain("This machine has no score yet. ")];
    };
    let verdict = match score_band(score) {
        ScoreBand::Good => "which is good",
        ScoreBand::Warning => "which needs attention",
        ScoreBand::Critical => "which is critical",
    };
    vec![
        plain("This machine scores "),
        run(Mark::Strong, format!("{score} out of 100")),
        plain(format!(", {verdict}. ")),
    ]
}

/// Findings that ask for something. A note for information does not.
pub fn needing_attention(counts: LiveCounts) -> usize {
    counts.critical + counts.high + counts.medium + counts.low
}

/// The findings by severity, or what the lack of them means. `unmeasured` areas
/// out of `areas` gave no result and `unverified` checks gave no answer, and a
/// sentence without findings says so instead of calling the machine clean.
pub fn findings_sentence(
    counts: LiveCounts,
    areas: usize,
    unmeasured: usize,
    unverified: usize,
) -> Vec<Run> {
    let kinds: Vec<(usize, &str, Mark)> = [
        (counts.critical, "critical", Mark::Critical),
        (counts.high, "high", Mark::High),
        (counts.medium, "medium", Mark::Medium),
        (counts.low, "low", Mark::Low),
    ]
    .into_iter()
    .filter(|(n, _, _)| *n > 0)
    .collect();
    let total = needing_attention(counts);

    let mut runs = match kinds.as_slice() {
        [] => vec![plain(nothing_found(areas, unmeasured, unverified))],
        [(n, name, mark)] => {
            let (verb, all) = match n {
                1 => ("needs", "and it is "),
                2 => ("need", "and both are "),
                _ => ("need", "and all are "),
            };
            vec![
                plain(format!(
                    "{} {verb} your attention, {all}",
                    capital(&count(total, "finding"))
                )),
                run(*mark, *name),
                plain(". "),
            ]
        }
        _ => {
            let mut runs = vec![plain(format!(
                "{} need your attention: ",
                capital(&count(total, "finding"))
            ))];
            for (i, (n, name, mark)) in kinds.iter().enumerate() {
                let words = format!(
                    "{} {} {name}",
                    number(*n),
                    if *n == 1 { "is" } else { "are" }
                );
                runs.push(plain(joint(i, kinds.len())));
                runs.push(run(*mark, if i == 0 { capital(&words) } else { words }));
            }
            runs.push(plain(". "));
            runs
        }
    };

    let more = |n: usize, some_before: bool| {
        if some_before {
            format!("{} more", number(n))
        } else {
            count(n, "finding")
        }
    };
    if counts.info > 0 {
        runs.push(plain(format!(
            "{} {} for information only. ",
            capital(&more(counts.info, total > 0)),
            if counts.info == 1 { "is" } else { "are" }
        )));
    }
    if counts.excepted > 0 {
        runs.push(plain("Your policy "));
        runs.push(run(
            Mark::Excepted,
            format!("excepts {}", more(counts.excepted, total + counts.info > 0)),
        ));
        runs.push(plain(". "));
    }
    runs
}

fn nothing_found(areas: usize, unmeasured: usize, unverified: usize) -> String {
    let measured = areas.saturating_sub(unmeasured);
    if measured == 0 {
        return "No area gave a result, so nothing is known about this machine. ".to_string();
    }
    let mut text = if unmeasured == 0 {
        "Nothing that was checked needs your attention".to_string()
    } else {
        format!(
            "Nothing needs your attention in the {} that gave a result",
            count(measured, "area")
        )
    };
    if unverified > 0 {
        text.push_str(&format!(
            ", but {} could not be verified",
            count(unverified, "check")
        ));
    }
    text.push_str(". ");
    text
}

/// The line over the findings list. The severity control stands after it.
/// `None` when the scan found nothing, which the page says itself.
pub fn list_sentence(shown: usize, total: usize) -> Option<String> {
    Some(match (shown, total) {
        (_, 0) => return None,
        (0, _) => format!("None of the {} match", count(total, "finding")),
        (1, 1) => "Here is the one finding.".to_string(),
        (2, 2) => "Here are both findings.".to_string(),
        (s, t) if s == t => format!("Here are all {}.", count(t, "finding")),
        (1, _) => format!("Here is one of the {},", count(total, "finding")),
        _ => format!(
            "Here are {} of the {},",
            number(shown),
            count(total, "finding")
        ),
    })
}

/// An area the way a sentence names it.
pub fn area_in_a_sentence(id: &str, name: &'static str) -> &'static str {
    match id {
        "kernel" => "the kernel",
        "ssh" => "SSH",
        "firewall" => "the firewall",
        "pam" => "PAM",
        "service" => "services",
        "audit" => "audit rules",
        "permissions" => "file permissions",
        "mac" => "the MAC system",
        "updates" => "patch latency",
        _ => name,
    }
}

/// A framework the way its own documents write it.
pub fn framework_name(name: String) -> String {
    match name.as_str() {
        "NIST" => "NIST 800-53",
        "NIST800171" => "NIST 800-171",
        "ISO27001" => "ISO 27001",
        "PCIDSS" => "PCI DSS",
        "SOC2" => "SOC 2",
        _ => return name,
    }
    .to_string()
}

#[cfg(test)]
mod tests;
