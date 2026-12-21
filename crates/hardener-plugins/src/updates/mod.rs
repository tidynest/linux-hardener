//! Patch latency: how far behind on security updates the host is.
//!
//! The plugin only scans. It asks the package manager three things, each from
//! what is already on disk: whether security updates are waiting, whether
//! anything installs them without a person, and how old the package lists are.
//! It never refreshes the lists, because a scan that contacts a mirror is a
//! different kind of tool, and `apply` changes nothing.
//!
//! **A count of nothing is trusted only from fresh lists.** A list refreshed
//! a month ago answers "nothing pending" for a host that is a month behind, so
//! a zero from lists that are stale or of unknown age is reported as unchecked.
//! A count above zero is reported either way, because updates that an old list
//! already knows about are still waiting.
//!
//! Arch Linux labels no package as a security update, and its sync databases
//! carry the mirror's timestamps and not the time of the refresh. The pending
//! check there goes by the last full system upgrade in `pacman.log`.
//!
//! Gentoo counts the GLSAs that `glsa-check` finds affecting the host, and
//! dates the Portage tree by the snapshot time it carries.

use async_trait::async_trait;
use hardener_common::error::Result;
use hardener_common::types::{ComplianceMapping, FindingCategory, PluginId, Severity};
use hardener_core::{
    ApplyResult, Change, ChangeType, CommandOutput, PluginConfig, ValidationReport,
    context::Context,
    plugin::{
        Finding, HardeningPlugin, PluginMetadata, ScanResult, StateSource, UncheckedBlocker,
        UncheckedCheck,
    },
};
use hardener_distro::{Distribution, DistroFamily};
use hardener_types::time::{self, Timestamp};
use std::path::Path;
use std::time::Instant;

/// Package lists older than this are stale, and so is an Arch host whose last
/// full upgrade is older. Decided by the maintainer on 2026-12-19.
const STALE_AFTER_DAYS: i64 = 7;

const SECONDS_PER_DAY: i64 = 86_400;

/// How a `pacman.log` line ends at the start of every `pacman -Syu`. The tag
/// before it names the program that drove the upgrade and is not read.
const FULL_UPGRADE_MARK: &str = "] starting full system upgrade";

/// Where the Gentoo repository records when its snapshot was taken, relative
/// to the path `portageq` gives.
const GENTOO_SNAPSHOT_STAMP: &str = "metadata/timestamp.chk";

/// Where the Gentoo repository keeps its security advisories, relative to the
/// path `portageq` gives.
const GENTOO_ADVISORIES: &str = "metadata/glsa";

/// The exit code of `glsa-check -t` when at least one GLSA affects the host.
const GLSA_AFFECTED_EXIT: i32 = 6;

/// The timer that installs updates whatever `apply_updates` says.
const DNF_INSTALL_TIMER: &str = "dnf-automatic-install.timer";

/// The timers that install updates only when `apply_updates` is on.
const DNF_CONFIGURED_TIMERS: [&str; 2] = ["dnf-automatic.timer", "dnf5-automatic.timer"];

/// Where `apply_updates` is read from, the administrator's files first. The
/// first file that sets it decides.
const DNF_AUTOMATIC_CONFIGS: [&str; 3] = [
    "/etc/dnf/dnf5-plugins/automatic.conf",
    "/etc/dnf/automatic.conf",
    "/usr/share/dnf5/dnf5-plugins/automatic.conf",
];

/// The fixed text of one check. `id` is the finding id, the unchecked id and
/// the key an operator writes under `[updates.exceptions]`.
struct Check {
    id: &'static str,
    /// What the check looks at, for an entry that could not be evaluated.
    subject: &'static str,
    /// What is wrong, for a finding.
    title: &'static str,
    severity: Severity,
    explanation: &'static str,
    impact: &'static str,
    recommended: &'static str,
    remedy: fn(DistroFamily) -> &'static str,
    /// Which state of the host the verdict holds for. The age and pending
    /// checks read the package database and its logs on disk, which nothing
    /// caches, so they are `Both`. The automatic-updates check reads
    /// configuration and `is-enabled`, which say what happens from the next
    /// start, so it is `Saved`.
    source: StateSource,
}

const PENDING_EXPLANATION: &str = "A published fix shows an attacker where the flaw is. \
     Until the fix is installed the host stays open to an exploit built from it.";
const PENDING_IMPACT: &str =
    "Installing updates can restart services, and a new kernel needs a reboot";

const PENDING: Check = Check {
    id: "updates_security_pending",
    subject: "Pending security updates",
    title: "Security updates are waiting",
    severity: Severity::High,
    explanation: PENDING_EXPLANATION,
    impact: PENDING_IMPACT,
    recommended: "0",
    source: StateSource::Both,
    remedy: |family| match family {
        DistroFamily::Debian => "Run: apt-get update && apt-get upgrade",
        DistroFamily::RedHat => "Run: dnf upgrade --security",
        DistroFamily::Suse => "Run: zypper patch --category security",
        DistroFamily::Arch => "Run: pacman -Syu",
        DistroFamily::Gentoo => "Run: emerge --sync, then glsa-check -p affected",
    },
};

/// The Arch form of [`PENDING`], under the same id.
const UPGRADE_AGE: Check = Check {
    subject: "Age of the last full system upgrade",
    title: "The last full system upgrade is over a week old",
    recommended: "at most 7 days",
    ..PENDING
};

const AUTOMATIC: Check = Check {
    id: "updates_automatic_off",
    subject: "Automatic security updates",
    title: "Nothing installs security updates automatically",
    severity: Severity::Medium,
    explanation: "Security updates are installed only when a person does it, \
         so how long a fix waits depends on somebody remembering.",
    impact: "Unattended installs change packages overnight and can restart services",
    recommended: "on",
    source: StateSource::Saved,
    remedy: |family| match family {
        DistroFamily::Debian => {
            "Install unattended-upgrades, then run: dpkg-reconfigure -plow unattended-upgrades"
        }
        DistroFamily::RedHat => {
            "Install dnf-automatic, set apply_updates = yes in its automatic.conf, \
             then run: systemctl enable --now dnf-automatic.timer"
        }
        DistroFamily::Suse | DistroFamily::Arch | DistroFamily::Gentoo => {
            "Review how this host is kept up to date"
        }
    },
};

const METADATA: Check = Check {
    id: "updates_metadata_stale",
    subject: "Age of the package lists",
    title: "The package lists are over a week old",
    severity: Severity::Medium,
    explanation: "The package manager knows only the updates published before its lists \
         were last refreshed, so an old list reports nothing pending on a host that is \
         far behind.",
    impact: "A refresh contacts the configured mirrors and changes no installed package",
    recommended: "at most 7 days",
    source: StateSource::Both,
    remedy: |family| match family {
        DistroFamily::Debian => "Run: apt-get update",
        DistroFamily::RedHat => "Run: dnf makecache",
        DistroFamily::Suse => "Run: zypper refresh",
        DistroFamily::Arch => "Run: pacman -Syu",
        DistroFamily::Gentoo => "Run: emerge --sync",
    },
};

/// What one check concluded.
enum Outcome {
    /// Looked, and nothing is wrong. Also a check that does not apply.
    Clean,
    Fails {
        current: String,
        description: String,
    },
    Unchecked {
        reason: String,
        blocker: UncheckedBlocker,
    },
}

impl Outcome {
    /// A probe that did not answer. Whether root would have got an answer is
    /// not known, so no remedy is claimed.
    fn unknown(reason: String) -> Outcome {
        Outcome::Unchecked {
            reason,
            blocker: UncheckedBlocker::Unknown,
        }
    }

    /// A check this tool leaves to a person on this distribution.
    fn manual(reason: &str) -> Outcome {
        Outcome::Unchecked {
            reason: reason.to_string(),
            blocker: UncheckedBlocker::Environment,
        }
    }

    /// Fails when `age` is over the limit, and is unchecked when it is unknown.
    fn from_age(age: std::result::Result<i64, String>, what: &str) -> Outcome {
        match age {
            Ok(days) if days <= STALE_AFTER_DAYS => Outcome::Clean,
            Ok(days) => Outcome::Fails {
                current: format!("{days} days"),
                description: format!("{what} {days} days ago"),
            },
            Err(reason) => Outcome::unknown(reason),
        }
    }
}

/// Whether an age is known and within the limit.
fn is_fresh(age: &std::result::Result<i64, String>) -> bool {
    matches!(age, Ok(days) if *days <= STALE_AFTER_DAYS)
}

fn unchecked_entry(check: &Check, reason: String, blocker: UncheckedBlocker) -> UncheckedCheck {
    UncheckedCheck {
        unchecked_check_id: check.id.to_string(),
        unchecked_title: check.subject.to_string(),
        unchecked_category: FindingCategory::Services,
        unchecked_reason: reason,
        unchecked_blocker: blocker,
        unchecked_compliance: Vec::new(),
    }
}

/// The findings and unchecked entries of one scan.
#[derive(Default)]
struct Report {
    findings: Vec<Finding>,
    unchecked: Vec<UncheckedCheck>,
}

impl Report {
    fn record(
        &mut self,
        check: &Check,
        outcome: Outcome,
        family: DistroFamily,
        config: &PluginConfig,
    ) {
        match outcome {
            Outcome::Clean => {}
            Outcome::Unchecked { reason, blocker } => {
                self.unchecked.push(unchecked_entry(check, reason, blocker));
            }
            Outcome::Fails {
                current,
                description,
            } => self.findings.push(Finding {
                finding_category: FindingCategory::Services,
                finding_current_value: current,
                finding_description: description,
                finding_explanation: check.explanation.to_string(),
                finding_id: check.id.to_string(),
                finding_impact: check.impact.to_string(),
                finding_recommended_value: check.recommended.to_string(),
                finding_remediation_steps: vec![(check.remedy)(family).to_string()],
                finding_severity: check.severity,
                finding_title: check.title.to_string(),
                finding_compliance: Vec::new(),
                finding_exception: config.exception_outcome_for_presence(check.id),
                finding_exception_key: Some(check.id.to_string()),
                finding_state_source: check.source,
            }),
        }
    }
}

/// Runs a command on the target, or says why it could not be run.
async fn run(
    ctx: &Context,
    program: &str,
    args: &[&str],
) -> std::result::Result<CommandOutput, String> {
    ctx.executor()
        .execute_command(program, args)
        .await
        .map_err(|error| format!("could not run {program}: {error}"))
}

/// As [`run`], and a non-zero exit is a reason too.
async fn run_ok(
    ctx: &Context,
    program: &str,
    args: &[&str],
) -> std::result::Result<String, String> {
    let output = run(ctx, program, args).await?;
    match output.success() {
        true => Ok(output.stdout),
        false => Err(format!(
            "{program} {} exited {}",
            args.join(" "),
            output.exit_code
        )),
    }
}

/// The distribution family of the target, read from its own `os-release`.
async fn family(ctx: &Context) -> std::result::Result<DistroFamily, String> {
    let content = ctx
        .executor()
        .read_file(Path::new("/etc/os-release"))
        .await
        .map_err(|error| format!("could not read /etc/os-release: {error}"))?;
    Distribution::from_os_release(&content)
        .map(|distribution| distribution.distro_family)
        .map_err(|error| error.to_string())
}

/// The target's own clock, in seconds since the epoch. Asked of the target so
/// that an age is the difference of two readings taken on one machine.
async fn now(ctx: &Context) -> std::result::Result<i64, String> {
    let stdout = run_ok(ctx, "date", &["+%s"]).await?;
    stdout
        .trim()
        .parse()
        .map_err(|_| format!("date +%s printed {:?}", stdout.trim()))
}

/// Whole days from `then` to `now`.
fn days_between(then: i64, now: i64) -> i64 {
    (now - then) / SECONDS_PER_DAY
}

/// Every file in the `repodata` directory of each repository cached under
/// `root`.
async fn repodata_files(ctx: &Context, root: &str) -> Vec<String> {
    let executor = ctx.executor();
    let mut files = Vec::new();
    for repository in executor.read_dir(Path::new(root)).await.unwrap_or_default() {
        let listed = executor.read_dir(&repository.join("repodata")).await;
        files.extend(
            listed
                .unwrap_or_default()
                .iter()
                .map(|file| file.display().to_string()),
        );
    }
    files
}

/// The files whose modification time records a refresh of the package lists.
///
/// Measured on 2026-12-19, with a refresh that found nothing new on the
/// mirror. apt touches `lists/partial` and leaves `lists` alone. dnf touches
/// the primary metadata file of each repository, whose name is a checksum,
/// and leaves `repomd.xml` alone. zypper touches `repomd.xml`. The newest
/// file under `repodata` covers both of the last two.
async fn list_stamps(ctx: &Context, family: DistroFamily) -> Vec<String> {
    match family {
        DistroFamily::Debian => [
            "/var/lib/apt/periodic/update-success-stamp",
            "/var/lib/apt/lists/partial",
            "/var/lib/apt/lists",
        ]
        .map(String::from)
        .to_vec(),
        DistroFamily::RedHat => {
            let mut files = repodata_files(ctx, "/var/cache/dnf").await;
            files.extend(repodata_files(ctx, "/var/cache/libdnf5").await);
            files
        }
        DistroFamily::Suse => repodata_files(ctx, "/var/cache/zypp/raw").await,
        // Both are dated another way: see `last_full_upgrade` and
        // `snapshot_age_days`.
        DistroFamily::Arch | DistroFamily::Gentoo => Vec::new(),
    }
}

/// Days since the package lists were last refreshed.
///
/// The newest stamp decides. `stat` exits non-zero when one of the paths is
/// missing and still prints the others, so its exit code is not read.
async fn list_age_days(
    ctx: &Context,
    family: DistroFamily,
    now: i64,
) -> std::result::Result<i64, String> {
    let stamps = list_stamps(ctx, family).await;
    let mut args = vec!["-c", "%Y", "--"];
    args.extend(stamps.iter().map(String::as_str));
    run(ctx, "stat", &args)
        .await?
        .stdout
        .lines()
        .filter_map(|line| line.trim().parse::<i64>().ok())
        .max()
        .map(|newest| days_between(newest, now))
        .ok_or_else(|| "no record of a package list refresh was found".to_string())
}

/// How many `Inst` lines of an `apt-get -s upgrade` name a security archive.
///
/// Only the bracket holding the new version and its archives is read. The
/// package name before it and the dependants after it can hold any text.
fn apt_security_count(simulation: &str) -> usize {
    simulation
        .lines()
        .filter(|line| line.starts_with("Inst "))
        .filter_map(|line| line.split_once('(')?.1.split_once(')'))
        .filter(|(archives, _)| archives.to_ascii_lowercase().contains("security"))
        .count()
}

/// How many packages a `dnf check-update` lists: the lines of a name, a
/// version and a repository. dnf5 prints a one word heading above them.
fn dnf_package_count(listing: &str) -> usize {
    listing
        .lines()
        .filter(|line| line.split_whitespace().count() == 3)
        .count()
}

/// How many patches of `zypper -x list-patches` are security patches. The XML
/// attributes are not translated, where the summary sentence is.
fn zypper_security_count(xml: &str) -> usize {
    xml.split("<update ")
        .skip(1)
        .filter(|update| {
            update
                .split_once('>')
                .is_some_and(|(attributes, _)| attributes.contains("category=\"security\""))
        })
        .count()
}

/// How many security updates the package manager's local lists say are waiting.
async fn pending_count(ctx: &Context, family: DistroFamily) -> std::result::Result<usize, String> {
    match family {
        DistroFamily::Debian => run_ok(ctx, "apt-get", &["-s", "upgrade"])
            .await
            .map(|simulation| apt_security_count(&simulation)),
        DistroFamily::RedHat => {
            let args = ["-q", "-C", "check-update", "--security"];
            let output = run(ctx, "dnf", &args).await?;
            match output.exit_code {
                0 => Ok(0),
                100 => Ok(dnf_package_count(&output.stdout)),
                code => Err(format!("dnf {} exited {code}", args.join(" "))),
            }
        }
        DistroFamily::Suse => run_ok(ctx, "zypper", &["-n", "--no-refresh", "-x", "list-patches"])
            .await
            .map(|xml| zypper_security_count(&xml)),
        DistroFamily::Arch => Err("pacman labels no package as a security update".to_string()),
        DistroFamily::Gentoo => Err("Gentoo is counted from its GLSAs".to_string()),
    }
}

/// The pending check for a distribution that labels security updates, from
/// its count.
fn pending(count: std::result::Result<usize, String>, lists_are_fresh: bool) -> Outcome {
    match count {
        Ok(0) if lists_are_fresh => Outcome::Clean,
        Ok(0) => Outcome::unknown(
            "the package lists are stale or of unknown age, so a count of nothing pending \
             says nothing"
                .to_string(),
        ),
        Ok(count) => Outcome::Fails {
            current: count.to_string(),
            description: format!(
                "{count} security update{} waiting to be installed{}",
                if count == 1 { " is" } else { "s are" },
                if lists_are_fresh {
                    ""
                } else {
                    ", counted from stale package lists, so the real number may be higher"
                },
            ),
        },
        Err(reason) => Outcome::unknown(reason),
    }
}

/// Where the target keeps the Gentoo repository. It is configuration, and
/// older hosts use `/usr/portage`, so it is asked of Portage.
async fn gentoo_repository(ctx: &Context) -> std::result::Result<String, String> {
    let stdout = run_ok(ctx, "portageq", &["get_repo_path", "/", "gentoo"]).await?;
    match stdout.trim() {
        "" => Err("portageq names no path for the gentoo repository".to_string()),
        path => Ok(path.to_string()),
    }
}

/// Days since the snapshot of the Portage tree the target holds was taken.
///
/// The snapshot time is the mirror's and not the local sync's. It is still
/// the right measure: the GLSAs live in the same tree, so it is how old the
/// host's knowledge of advisories is. `emerge-webrsync` writes nothing to
/// `emerge.log`, so that log is not read. A tree synced from the developer
/// repository has no such file, and that is unchecked, never fresh.
async fn snapshot_age_days(
    ctx: &Context,
    repository: &str,
    now: i64,
) -> std::result::Result<i64, String> {
    let path = format!("{repository}/{GENTOO_SNAPSHOT_STAMP}");
    let text = ctx
        .executor()
        .read_file(Path::new(&path))
        .await
        .map_err(|error| format!("could not read {path}: {error}"))?;
    let taken = time::parse_rfc2822(text.trim())
        .ok_or_else(|| format!("{path} holds no readable time: {:?}", text.trim()))?;
    Ok(days_between(taken.as_second(), now))
}

/// Whether a line of `glsa-check -q -t` output is a GLSA id, such as
/// `202512-01`.
fn is_glsa_id(line: &str) -> bool {
    line.split_once('-').is_some_and(|(month, number)| {
        month.len() == 6
            && !number.is_empty()
            && [month, number]
                .iter()
                .all(|part| part.bytes().all(|byte| byte.is_ascii_digit()))
    })
}

/// How many GLSAs affect the target.
///
/// `glsa-check` answers "not affected" with no advisories at all, so it is
/// trusted only once the repository is shown to hold some. Exit 0 with no
/// id and exit 6 with ids are the only answers read; anything else, including
/// either code with the other's output, is a reason.
async fn glsa_count(ctx: &Context, repository: &str) -> std::result::Result<usize, String> {
    let directory = format!("{repository}/{GENTOO_ADVISORIES}");
    let advisories = ctx
        .executor()
        .read_dir(Path::new(&directory))
        .await
        .unwrap_or_default()
        .iter()
        .filter_map(|path| path.file_name()?.to_str())
        .filter(|name| name.starts_with("glsa-"))
        .count();
    if advisories == 0 {
        return Err(format!(
            "{directory} holds no advisories, so glsa-check would answer \"not affected\" \
             without knowing"
        ));
    }
    let args = ["-q", "-t", "all"];
    let output = run(ctx, "glsa-check", &args).await?;
    let affected = output
        .stdout
        .lines()
        .filter(|line| is_glsa_id(line.trim()))
        .count();
    match (output.exit_code, affected) {
        (0, 0) => Ok(0),
        (GLSA_AFFECTED_EXIT, count) if count > 0 => Ok(count),
        (code, count) => Err(format!(
            "glsa-check {} exited {code} and listed {count} GLSA ids",
            args.join(" ")
        )),
    }
}

/// When pacman last started a full system upgrade, in seconds since the epoch.
async fn last_full_upgrade(ctx: &Context) -> std::result::Result<i64, String> {
    const LOG: &str = "/var/log/pacman.log";
    let log = ctx
        .executor()
        .read_file(Path::new(LOG))
        .await
        .map_err(|error| format!("could not read {LOG}: {error}"))?;
    let line = log
        .lines()
        .rev()
        .find(|line| line.ends_with(FULL_UPGRADE_MARK))
        .ok_or_else(|| format!("{LOG} records no full system upgrade"))?;
    line.strip_prefix('[')
        .and_then(|rest| rest.split_once(']'))
        .and_then(|(stamp, _)| stamp.parse::<Timestamp>().ok())
        .map(Timestamp::as_second)
        .ok_or_else(|| format!("{LOG} has an upgrade line with no readable time: {line}"))
}

/// The value of `key` in an `apt-config dump`, where a line reads `key "value";`.
fn apt_setting<'a>(dump: &'a str, key: &str) -> Option<&'a str> {
    dump.lines().find_map(|line| {
        line.strip_prefix(key)?
            .trim()
            .strip_prefix('"')?
            .strip_suffix("\";")
    })
}

/// Whether apt's periodic job installs upgrades, from the settings in force.
///
/// `apt-config dump` is read and no file under `apt.conf.d`, because two
/// Ubuntu images measured on 2026-11-24 set `APT::Periodic::Enable "0"`
/// somewhere other than `20auto-upgrades`, and that switches the whole job off.
async fn apt_automatic(ctx: &Context) -> Outcome {
    let dump = match run_ok(ctx, "apt-config", &["dump"]).await {
        Ok(dump) => dump,
        Err(reason) => return Outcome::unknown(reason),
    };
    let off = |current: &str, description: &str| Outcome::Fails {
        current: current.to_string(),
        description: description.to_string(),
    };
    if matches!(
        apt_setting(&dump, "APT::Periodic::Unattended-Upgrade"),
        None | Some("" | "0")
    ) {
        return off(
            "APT::Periodic::Unattended-Upgrade is off",
            "apt's periodic job is not set to install upgrades",
        );
    }
    if apt_setting(&dump, "APT::Periodic::Enable") == Some("0") {
        return off(
            "APT::Periodic::Enable \"0\"",
            "APT::Periodic::Enable is 0, which switches apt's whole periodic job off",
        );
    }
    match ctx.executor().command_exists("unattended-upgrade").await {
        Ok(true) => Outcome::Clean,
        Ok(false) => off(
            "unattended-upgrade is not installed",
            "apt's periodic job is set to install upgrades and the program that does it is missing",
        ),
        Err(error) => Outcome::unknown(format!(
            "could not tell whether unattended-upgrade is installed: {error}"
        )),
    }
}

/// Whether the first dnf-automatic config that sets `apply_updates` sets it on.
async fn dnf_applies_updates(ctx: &Context) -> bool {
    for path in DNF_AUTOMATIC_CONFIGS {
        let Ok(Some(content)) = ctx.executor().read_file_optional(Path::new(path)).await else {
            continue;
        };
        let value = content.lines().find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key.trim() == "apply_updates").then(|| value.trim().to_ascii_lowercase())
        });
        if let Some(value) = value {
            return matches!(value.as_str(), "yes" | "true" | "1" | "on");
        }
    }
    false
}

/// Whether a dnf-automatic timer is enabled and installs what it downloads.
async fn dnf_automatic(ctx: &Context) -> Outcome {
    let mut configured_timer_enabled = false;
    for timer in [DNF_INSTALL_TIMER].into_iter().chain(DNF_CONFIGURED_TIMERS) {
        match run(ctx, "systemctl", &["is-enabled", timer]).await {
            Err(reason) => return Outcome::unknown(reason),
            Ok(output) if output.stdout.trim() != "enabled" => {}
            Ok(_) if timer == DNF_INSTALL_TIMER => return Outcome::Clean,
            Ok(_) => configured_timer_enabled = true,
        }
    }
    let (current, description) = match configured_timer_enabled {
        true if dnf_applies_updates(ctx).await => return Outcome::Clean,
        true => (
            "apply_updates is off",
            "A dnf-automatic timer is enabled and apply_updates is not on, \
             so updates are downloaded and not installed",
        ),
        false => (
            "no dnf-automatic timer is enabled",
            "No dnf-automatic timer is enabled",
        ),
    };
    Outcome::Fails {
        current: current.to_string(),
        description: description.to_string(),
    }
}

/// Reports patch latency. Scans only.
pub struct UpdatesLatencyPlugin {}

impl Default for UpdatesLatencyPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl UpdatesLatencyPlugin {
    pub fn new() -> UpdatesLatencyPlugin {
        UpdatesLatencyPlugin {}
    }
}

/// No compliance control is declared, because the frameworks this workspace
/// carries hold no control about installing updates.
pub fn coverage() -> Vec<ComplianceMapping> {
    Vec::new()
}

#[async_trait]
impl HardeningPlugin for UpdatesLatencyPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            plugin_category: FindingCategory::Services,
            plugin_description:
                "Reports pending security updates, automatic updates and stale package lists"
                    .to_string(),
            plugin_id: PluginId::new("updates-latency"),
            plugin_name: "Patch Latency".to_string(),
            plugin_version: env!("CARGO_PKG_VERSION").to_string(),
            plugin_reads: StateSource::Both,
        }
    }

    fn dependencies(&self) -> Vec<PluginId> {
        vec![]
    }

    async fn scan(&self, ctx: &Context, config: &PluginConfig) -> Result<ScanResult> {
        let start_time = Instant::now();
        let mut report = Report::default();

        match family(ctx).await {
            Err(reason) => report
                .unchecked
                .extend([&PENDING, &AUTOMATIC, &METADATA].map(|check| {
                    unchecked_entry(check, reason.clone(), UncheckedBlocker::Unknown)
                })),
            Ok(family) => {
                let now = now(ctx).await;
                let (pending_check, pending, automatic, metadata) = match family {
                    DistroFamily::Arch => {
                        let upgraded = match &now {
                            Ok(now) => last_full_upgrade(ctx)
                                .await
                                .map(|then| days_between(then, *now)),
                            Err(reason) => Err(reason.clone()),
                        };
                        (
                            &UPGRADE_AGE,
                            Outcome::from_age(upgraded, "The last full system upgrade started"),
                            Outcome::manual(
                                "Arch Linux ships no unattended upgrade and advises against one, \
                                 so how this host is kept up to date is for a person to review",
                            ),
                            Outcome::Clean,
                        )
                    }
                    DistroFamily::Gentoo => {
                        let repository = gentoo_repository(ctx).await;
                        let (age, count) = match &repository {
                            Ok(repository) => (
                                match &now {
                                    Ok(now) => snapshot_age_days(ctx, repository, *now).await,
                                    Err(reason) => Err(reason.clone()),
                                },
                                glsa_count(ctx, repository).await,
                            ),
                            Err(reason) => (Err(reason.clone()), Err(reason.clone())),
                        };
                        (
                            &PENDING,
                            pending(count, is_fresh(&age)),
                            Outcome::manual(
                                "Gentoo ships no unattended upgrade, so how this host is kept \
                                 up to date is for a person to review",
                            ),
                            Outcome::from_age(age, "The Portage tree snapshot was taken"),
                        )
                    }
                    labelled => {
                        let age = match &now {
                            Ok(now) => list_age_days(ctx, labelled, *now).await,
                            Err(reason) => Err(reason.clone()),
                        };
                        let fresh = is_fresh(&age);
                        let automatic = match labelled {
                            DistroFamily::Debian => apt_automatic(ctx).await,
                            DistroFamily::RedHat => dnf_automatic(ctx).await,
                            _ => Outcome::manual(
                                "no unattended update route for zypper has been verified, \
                                 so how this host is kept up to date is for a person to review",
                            ),
                        };
                        (
                            &PENDING,
                            pending(pending_count(ctx, labelled).await, fresh),
                            automatic,
                            Outcome::from_age(age, "The package lists were last refreshed"),
                        )
                    }
                };
                report.record(pending_check, pending, family, config);
                report.record(&AUTOMATIC, automatic, family, config);
                report.record(&METADATA, metadata, family, config);
            }
        }

        Ok(ScanResult {
            scan_plugin_id: self.metadata().plugin_id,
            scan_success: true,
            scan_findings: report.findings,
            scan_unchecked: report.unchecked,
            scan_duration_us: start_time.elapsed().as_micros() as u64,
            scan_error: None,
            scan_skipped: None,
        })
    }

    /// Changes nothing. Installing updates, or switching unattended installs
    /// on, changes how a machine behaves every night, and that is left to the
    /// administrator.
    async fn apply(&self, _ctx: &mut Context, _config: &PluginConfig) -> Result<ApplyResult> {
        Ok(ApplyResult {
            apply_plugin_id: self.metadata().plugin_id,
            apply_success: true,
            apply_changes: vec![Change {
                change_description: "Patch latency is reported only: nothing to apply (skipped)"
                    .to_string(),
                change_type: ChangeType::Skipped,
                change_success: true,
                change_error: None,
            }],
            apply_checkpoint_id: None,
            apply_error: None,
        })
    }

    /// Empty, because `apply` writes nothing: no rollback restores a file of
    /// this plugin, so there is nothing for the running system to disagree
    /// with.
    async fn divergences_after_rollback(
        &self,
        _ctx: &Context,
        _restored: &[std::path::PathBuf],
    ) -> Vec<hardener_types::RollbackDivergence> {
        Vec::new()
    }

    async fn validate(&self, _ctx: &Context, _config: &PluginConfig) -> Result<ValidationReport> {
        Ok(ValidationReport {
            validation_report_plugin_id: self.metadata().plugin_id,
            validation_report_is_valid: true,
            validation_report_issues: Vec::new(),
            validation_report_estimated_changes: Vec::new(),
            validation_report_compliant_count: 0,
            validation_report_exceptions: Vec::new(),
        })
    }
}
