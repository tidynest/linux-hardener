//! Shared type definitions for Linux Hardener.
//!
//! This crate contains all types that need to be shared between the native
//! backend (Tauri) and WASM frontend (Leptos). It has minimal dependencies
//! to ensure WASM compatibility.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

pub mod checkpoint;
pub mod config_picker;
pub mod remote;
pub mod scheduler;
pub mod time;
pub use checkpoint::*;
pub use config_picker::*;
pub use remote::*;

// ============================================================================
// Error-text markers read on both sides of the IPC boundary
// ============================================================================

/// What a privileged desktop command returns when the operator dismisses the
/// polkit prompt. Errors cross Tauri IPC as plain strings, so the backend
/// writes this text and the interface matches on it. One definition means a
/// rewording on either side cannot silently turn a dismissed prompt into a
/// reported failure.
pub const AUTH_CANCELLED_MESSAGE: &str =
    "Authentication cancelled. Root privileges are required for this operation.";

/// The `change_error` the PAM plugin records when it refuses to auto-edit a
/// directive that an inline `pam.d` argument already overrides. The interface
/// reads it to render that change as a manual step rather than a failure.
pub const PAM_INLINE_OVERRIDE_MARKER: &str = "inline pam.d override present";

// ============================================================================
// Plugin Types (from hardener-common)
// ============================================================================

/// Unique identifier for a hardening plugin.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub struct PluginId(String);

impl PluginId {
    /// Creates a new PluginId from a string.
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Returns the string representation of the plugin ID.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Whether a plugin filter entry names the plugin with this id: either the
/// full id (`"service-minimisation"`) or the short segment before the first
/// hyphen (`"service"`).
///
/// The hyphen is what makes the short form a whole segment rather than any
/// leading substring. Without it `"serv"` would name `"service-minimisation"`,
/// and `""` would name every plugin there is, so a filter naming nothing would
/// quietly select something. Both name nothing here, which is what lets a
/// caller refuse them.
///
/// The plural `"services"` names nothing either way, which is why it is not the
/// example: it is a real mistake an operator makes and it is refused, but it
/// says nothing about what the hyphen does.
///
/// Lives here, beside [`PluginId`], because four callers ask this question and
/// only one of them can see the CLI: `hardener-cli`'s `--plugin` filter, the
/// desktop's local and remote scans, and the Leptos label lookup, which is
/// WASM. Written out four times it drifted: the label lookup omitted the
/// hyphen. Nothing turned on that yet, because no short form is a prefix of
/// another plugin's id today, and nothing was keeping it that way.
pub fn plugin_id_named_by(plugin_id: &str, entry: &str) -> bool {
    plugin_id
        .strip_prefix(entry)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('-'))
}

impl fmt::Display for PluginId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<&str> for PluginId {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

impl From<String> for PluginId {
    fn from(s: String) -> Self {
        Self(s)
    }
}

/// Severity level for security findings.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
pub enum Severity {
    /// Informational finding, no immediate action required.
    Info,
    /// Low severity, should be addressed eventually.
    Low,
    /// Medium severity, should be addressed soon.
    Medium,
    /// High severity, should be addressed promptly.
    High,
    /// Critical severity, requires immediate action.
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Info => write!(f, "INFO"),
            Severity::Low => write!(f, "LOW"),
            Severity::Medium => write!(f, "MEDIUM"),
            Severity::High => write!(f, "HIGH"),
            Severity::Critical => write!(f, "CRITICAL"),
        }
    }
}

/// Category of security finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FindingCategory {
    /// Audit logging and monitoring.
    Audit,
    /// Authentication and access control (PAM, SSH, etc.).
    Authentication,
    /// Cryptographic settings and algorithms.
    Cryptography,
    /// File system permissions and access controls.
    FileSystem,
    /// Kernel-level security settings.
    Kernel,
    /// Mandatory Access Control (SELinux, AppArmor).
    MandatoryAccessControl,
    /// Network and firewall configuration.
    Network,
    /// Service configuration and minimisation.
    Services,
}

impl fmt::Display for FindingCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FindingCategory::Audit => write!(f, "Audit"),
            FindingCategory::Authentication => write!(f, "Authentication"),
            FindingCategory::Cryptography => write!(f, "Cryptography"),
            FindingCategory::FileSystem => write!(f, "File System"),
            FindingCategory::Kernel => write!(f, "Kernel"),
            FindingCategory::MandatoryAccessControl => write!(f, "MAC"),
            FindingCategory::Network => write!(f, "Network"),
            FindingCategory::Services => write!(f, "Services"),
        }
    }
}

/// Compliance framework identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ComplianceFramework {
    /// Center for Internet Security Benchmarks.
    CIS,
    /// Health Insurance Portability and Accountability Act.
    HIPAA,
    /// International Organisation for Standardisation 27001.
    ISO27001,
    /// National Institute of Standards and Technology.
    NIST,
    /// Payment Card Industry Data Security Standard.
    PCIDSS,
    /// Security Technical Implementation Guides.
    STIG,
    /// General Data Protection Regulation (EU).
    GDPR,
    /// AICPA SOC 2 Trust Services Criteria.
    SOC2,
    /// NIST SP 800-171 protection of Controlled Unclassified Information.
    NIST800171,
    /// FedRAMP Moderate baseline (Rev 5) of NIST SP 800-53 controls.
    FedRAMP,
}

impl fmt::Display for ComplianceFramework {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ComplianceFramework::CIS => write!(f, "CIS"),
            ComplianceFramework::HIPAA => write!(f, "HIPAA"),
            ComplianceFramework::ISO27001 => write!(f, "ISO27001"),
            ComplianceFramework::NIST => write!(f, "NIST"),
            ComplianceFramework::PCIDSS => write!(f, "PCIDSS"),
            ComplianceFramework::STIG => write!(f, "STIG"),
            ComplianceFramework::GDPR => write!(f, "GDPR"),
            ComplianceFramework::SOC2 => write!(f, "SOC 2"),
            ComplianceFramework::NIST800171 => write!(f, "NIST 800-171"),
            ComplianceFramework::FedRAMP => write!(f, "FedRAMP"),
        }
    }
}

impl ComplianceFramework {
    /// Every supported framework, in canonical display order. Single source
    /// for UI pickers and auto-report calls so new frameworks cannot be
    /// silently omitted from hardcoded lists.
    pub const ALL: [ComplianceFramework; 10] = [
        ComplianceFramework::CIS,
        ComplianceFramework::STIG,
        ComplianceFramework::NIST,
        ComplianceFramework::PCIDSS,
        ComplianceFramework::HIPAA,
        ComplianceFramework::GDPR,
        ComplianceFramework::ISO27001,
        ComplianceFramework::SOC2,
        ComplianceFramework::NIST800171,
        ComplianceFramework::FedRAMP,
    ];

    /// Canonical request identifier, as accepted by the CLI `--framework`
    /// flag and the desktop `parse_frameworks` command layer.
    pub fn id(&self) -> &'static str {
        match self {
            ComplianceFramework::CIS => "cis",
            ComplianceFramework::HIPAA => "hipaa",
            ComplianceFramework::ISO27001 => "iso27001",
            ComplianceFramework::NIST => "nist",
            ComplianceFramework::PCIDSS => "pci-dss",
            ComplianceFramework::STIG => "stig",
            ComplianceFramework::GDPR => "gdpr",
            ComplianceFramework::SOC2 => "soc2",
            ComplianceFramework::NIST800171 => "800-171",
            ComplianceFramework::FedRAMP => "fedramp",
        }
    }

    /// Parses a framework request string into its enum value. Normalises
    /// case first, then checks the canonical `id()` table, then a small
    /// alias table for legacy spellings the CLI and desktop command layers
    /// used to hand-maintain separately. Single source of truth so a third
    /// parser cannot drift from either.
    pub fn from_id(s: &str) -> Option<Self> {
        let lower = s.to_lowercase();
        if let Some(framework) = ComplianceFramework::ALL.iter().find(|f| f.id() == lower) {
            return Some(*framework);
        }
        match lower.as_str() {
            "pcidss" | "pci" => Some(ComplianceFramework::PCIDSS),
            "iso" | "iso-27001" => Some(ComplianceFramework::ISO27001),
            "soc-2" => Some(ComplianceFramework::SOC2),
            "nist800171" | "nist-800-171" => Some(ComplianceFramework::NIST800171),
            "fed-ramp" => Some(ComplianceFramework::FedRAMP),
            _ => None,
        }
    }

    /// Returns the full name of the compliance framework.
    pub fn full_name(&self) -> &'static str {
        match self {
            ComplianceFramework::CIS => "CIS Benchmark",
            ComplianceFramework::HIPAA => "HIPAA Security Rule",
            ComplianceFramework::ISO27001 => "ISO/IEC 27001",
            ComplianceFramework::NIST => "NIST 800-53",
            ComplianceFramework::PCIDSS => "PCI-DSS v4.0",
            ComplianceFramework::STIG => "DISA STIG",
            ComplianceFramework::GDPR => "GDPR Article 32",
            ComplianceFramework::SOC2 => "SOC 2 Trust Services Criteria",
            ComplianceFramework::NIST800171 => "NIST SP 800-171",
            ComplianceFramework::FedRAMP => "FedRAMP Moderate Baseline",
        }
    }

    /// Returns a brief description of the compliance framework.
    pub fn description(&self) -> &'static str {
        match self {
            ComplianceFramework::CIS => "Center for Internet Security Benchmarks for Linux",
            ComplianceFramework::HIPAA => "Health Insurance Portability and Accountability Act",
            ComplianceFramework::ISO27001 => "International Organisation for Standardisation 27001",
            ComplianceFramework::NIST => {
                "National Institute of Standards and Technology Special Publication 800-53"
            }
            ComplianceFramework::PCIDSS => "Payment Card Industry Data Security Standard",
            ComplianceFramework::STIG => {
                "Defense Information Systems Agency Security Technical Implementation Guides"
            }
            ComplianceFramework::GDPR => "European Union General Data Protection Regulation",
            ComplianceFramework::SOC2 => {
                "AICPA Trust Services Criteria (2017, with 2022 points of focus)"
            }
            ComplianceFramework::NIST800171 => {
                "NIST SP 800-171 Revision 3 protection of Controlled Unclassified Information"
            }
            ComplianceFramework::FedRAMP => {
                "FedRAMP Moderate baseline (Rev 5) of NIST SP 800-53 controls for federal cloud authorisation"
            }
        }
    }
}

/// OS-specific compliance profile selecting which control identifiers a report renders.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ComplianceProfile {
    /// Canonical plugin identifiers (RHEL 8 baseline for STIG).
    #[default]
    Generic,
    /// DISA RHEL 10 STIG V1R1 / CIS RHEL 10 identifiers.
    Rhel10,
}

impl fmt::Display for ComplianceProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ComplianceProfile::Generic => write!(f, "generic"),
            ComplianceProfile::Rhel10 => write!(f, "rhel10"),
        }
    }
}

impl FromStr for ComplianceProfile {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "generic" => Ok(ComplianceProfile::Generic),
            "rhel10" | "rhel-10" => Ok(ComplianceProfile::Rhel10),
            _ => Err(format!(
                "Unknown profile '{s}'. Valid options: generic, rhel10"
            )),
        }
    }
}

/// Human-readable identifier-scheme label for a report heading, when the
/// (profile, framework) pair warrants one. The generic STIG label names its
/// RHEL 8 baseline honestly instead of implying universality.
///
/// Lives here rather than in `hardener-compliance` (which re-exports it) so
/// the Leptos frontend can label a fleet row with the scheme that scored it
/// without depending on that crate. One copy, because two would drift.
pub fn profile_label(
    profile: ComplianceProfile,
    framework: ComplianceFramework,
) -> Option<&'static str> {
    match (profile, framework) {
        (ComplianceProfile::Rhel10, ComplianceFramework::STIG) => Some("DISA RHEL 10 STIG V1R1"),
        (ComplianceProfile::Rhel10, ComplianceFramework::CIS) => {
            Some("CIS RHEL 10 Benchmark v1.0.1")
        }
        (ComplianceProfile::Generic, ComplianceFramework::STIG) => Some("RHEL 8 baseline IDs"),
        _ => None,
    }
}

/// Mapping of a finding to a specific compliance framework control.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ComplianceMapping {
    /// The compliance framework this mapping belongs to.
    pub compliance_framework: ComplianceFramework,
    /// The control identifier (e.g., "1.5.1" for CIS, "V-230223" for STIG).
    pub compliance_control_id: String,
    /// Human-readable title of the control.
    pub compliance_control_title: String,
    /// Optional section/category within the framework.
    pub compliance_section: Option<String>,
}

/// Status of a compliance control check.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub enum ControlStatus {
    /// Control requirements are met.
    Pass,
    /// Control requirements are not met.
    Fail,
    /// Control is not applicable to this system.
    #[default]
    NotApplicable,
    /// Control requires manual review.
    ManualReview,
}

impl fmt::Display for ControlStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ControlStatus::Pass => write!(f, "Pass"),
            ControlStatus::Fail => write!(f, "Fail"),
            ControlStatus::NotApplicable => write!(f, "N/A"),
            ControlStatus::ManualReview => write!(f, "MANUAL"),
        }
    }
}

/// Policy exception attached to a finding when config allows a deviation.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct FindingPolicyException {
    /// The value that was allowed by policy.
    pub exception_allowed_value: String,
    /// Human-readable reason for the exception.
    pub exception_reason: String,
    /// Who approved this exception.
    pub exception_approved_by: Option<String>,
    /// When this exception was approved (ISO 8601 date).
    pub exception_approved_date: Option<String>,
    /// Reference to approval ticket/issue.
    pub exception_ticket: Option<String>,
    /// When this exception expires (ISO 8601 date).
    pub exception_expires: Option<String>,
    /// Whether the exception has expired.
    pub exception_is_expired: bool,
}

/// Why a configured policy exception did not apply to a finding.
///
/// Each variant carries the values that variant needs rather than sharing one
/// flat set of fields. The four plugins asking a presence question (services,
/// mac, audit, firewall) have no observed value to name, so a shared
/// `observed: Option<String>` would be `None` for every expiry and would mean
/// different things in different arms. See [`EXCEPTION_OBSERVED_UNCHANGED`],
/// which documents the same asymmetry from the other side.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "cause", rename_all = "lowercase")]
pub enum DeclineReason {
    /// The exception documents a value the host does not have.
    ValueMismatch {
        /// The value the exception says the host keeps.
        documented: String,
        /// The value actually read from the host.
        observed: String,
    },
    /// The exception passed its expiry date and stopped applying.
    Expired {
        /// The `expires` date the exception carried, ISO 8601.
        expired_on: String,
    },
}

/// A policy exception that was configured, was allowed, and did not apply.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FindingExceptionDeclined {
    /// Why it did not apply, with the values that reason needs.
    pub exception_declined_reason: DeclineReason,
    /// The operator's own `reason` text, so they can tell which exception of
    /// several this was without opening the config.
    pub exception_reason: String,
}

/// What the configuration had to say about a finding.
///
/// This replaced an `Option<FindingPolicyException>` that had to stand for two
/// situations needing opposite advice: no exception was configured, and an
/// exception was configured and did not apply. Only the first is true of most
/// findings carrying `None`, and an operator whose exception silently did
/// nothing was told nothing at all.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum ExceptionOutcome {
    /// No exception names this check, or one does and sets `allowed = false`,
    /// which is the operator saying not to treat it as an exception.
    #[default]
    NotConfigured,
    /// An exception applied. The finding is a documented deviation.
    Applied(FindingPolicyException),
    /// An exception was configured and did not apply. The finding is live.
    Declined(FindingExceptionDeclined),
}

/// One line saying an exception did not apply, and why.
///
/// Shared for the same reason [`exception_preview_line`] is shared: hand-written
/// copies of one sentence are how one ends up worded differently, or omitted.
pub fn exception_declined_line(declined: &FindingExceptionDeclined) -> String {
    let cause = match &declined.exception_declined_reason {
        DeclineReason::ValueMismatch {
            documented,
            observed,
        } => format!("documents '{documented}', host has '{observed}'"),
        DeclineReason::Expired { expired_on } => format!("expired {expired_on}"),
    };
    format!(
        "exception not applied: {cause} ({}: {})",
        POLICY_EXCEPTION_LABEL, declined.exception_reason
    )
}

/// What `hardener exception add` wrote, as the desktop needs it back.
///
/// The desktop supplies no value: the CLI re-reads the host and pins what it
/// observes, so `value` here is the host's answer rather than an echo of
/// anything the interface held. One definition, shared by the Tauri command and
/// the Leptos front end, because a second copy is a second thing to drift.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WrittenException {
    pub section: String,
    pub key: String,
    pub value: String,
    pub reason: String,
    pub approved_by: Option<String>,
    pub ticket: Option<String>,
    pub expires: Option<String>,
}

// ============================================================================
// Plugin Types (from hardener-core)
// ============================================================================

/// One plugin as a compliance report needs to see it: what it is, and which
/// controls it declares it can assess.
///
/// Here rather than in `hardener-compliance` because `hardener-plugins` builds
/// it and `hardener-compliance` consumes it, and neither crate depends on the
/// other. That independence is deliberate and documented on
/// `ReportGenerator::new`; putting the type in the crate they both already
/// depend on is what keeps it.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PluginCoverage {
    /// Identity, name and category, for the stand-in entry an absent plugin
    /// gets.
    pub metadata: PluginMetadata,
    /// The controls this plugin declares it assesses. A plugin declaring
    /// nothing already sits outside the assessed set, so its controls report
    /// `ManualReview` whether or not it ran.
    pub coverage: Vec<ComplianceMapping>,
}

/// The plugin set a compliance report is scored against.
///
/// `Unavailable` is not a convenience. A caller whose registry could not be
/// enumerated has no plugin left to name, and passing an empty list instead
/// would read exactly like a build registering no plugins: nothing to stand in
/// for, so every control passes on the resulting silence. The variant carries
/// the reason so one entry can stand in for all of them.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum PluginInventory {
    /// Every plugin this build registers, with its declared coverage.
    Known(Vec<PluginCoverage>),
    /// The registry could not be listed, and why.
    Unavailable(String),
}

impl PluginInventory {
    /// The union of every control any plugin can assess.
    ///
    /// This is what a report's assessed set is built from, and it used to
    /// arrive as its own `coverage` parameter beside the per-plugin table.
    /// Deriving it here is what stops the two disagreeing: they were separately
    /// injected, and a caller could pass a union that did not match the plugins
    /// it also passed.
    pub fn assessed_controls(&self) -> Vec<ComplianceMapping> {
        let mut seen = std::collections::HashSet::new();
        match self {
            PluginInventory::Known(plugins) => plugins
                .iter()
                .flat_map(|p| p.coverage.iter().cloned())
                .filter(|m| seen.insert((m.compliance_framework, m.compliance_control_id.clone())))
                .collect(),
            // Nothing is assessed by a run that cannot say which plugins exist.
            PluginInventory::Unavailable(_) => Vec::new(),
        }
    }

    /// The plugins to expect results from, empty when the registry is
    /// unavailable.
    pub fn plugins(&self) -> &[PluginCoverage] {
        match self {
            PluginInventory::Known(plugins) => plugins,
            PluginInventory::Unavailable(_) => &[],
        }
    }
}

/// Metadata describing a hardening plugin.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PluginMetadata {
    /// Category of security controls this plugin implements.
    pub plugin_category: FindingCategory,
    /// Brief description of what this plugin hardens.
    pub plugin_description: String,
    /// Unique identifier for the plugin.
    pub plugin_id: PluginId,
    /// Human-readable name of the plugin.
    pub plugin_name: String,
    /// Semantic version of the plugin (e.g., "0.1.0").
    pub plugin_version: String,
    /// Which state of the host this plugin's checks read, taken together.
    ///
    /// A clean plugin has no finding to carry [`Finding::finding_state_source`],
    /// so without this a pass could not say what it passed on. Defaults to
    /// [`StateSource::Unknown`] so a scan persisted before the field existed
    /// claims nothing.
    #[serde(default)]
    pub plugin_reads: StateSource,
}

/// Which state of the host a check read, defined by what its verdict holds
/// for rather than by which file was opened.
///
/// The operator's next step depends on it. A bad saved config needs an edit; a
/// good saved config that the daemon has not loaded needs a reload; a bad
/// running value that the saved config would fix needs a restart. A verdict
/// that does not say which state it judged leaves the operator to guess, and
/// for SSH the guess is wrong whenever sshd_config was edited and sshd was not
/// reloaded, because the check reads the files and the daemon does not.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub enum StateSource {
    /// The verdict holds for what the host is doing now, such as a
    /// `/proc/sys` value or the live firewall ruleset. Nothing says it
    /// survives a restart or a reboot.
    Running,
    /// The verdict holds for what the host loads at its next start, reload or
    /// boot, such as sshd_config or `systemctl is-enabled`. The running
    /// process may still be using something else.
    Saved,
    /// The verdict holds for both. Either the check read both and they agree,
    /// or there is only one state because nothing caches it: A file mode on
    /// disk, or a PAM file, which every authentication re-reads.
    Both,
    /// The producer did not say. The default, so a scan persisted before this
    /// field existed claims nothing, and renderers print nothing for it.
    #[default]
    Unknown,
}

impl StateSource {
    /// The short label a renderer prints beside a verdict, `None` for
    /// [`StateSource::Unknown`]. One home for the wording so the CLI and the
    /// desktop cannot drift apart.
    pub fn label(self) -> Option<&'static str> {
        match self {
            StateSource::Running => Some("running state"),
            StateSource::Saved => Some("saved config"),
            StateSource::Both => Some("running state and saved config"),
            StateSource::Unknown => None,
        }
    }

    /// One sentence an operator can act on, printed once per scan for each
    /// label that appeared. `None` where the label already says everything.
    pub fn meaning(self) -> Option<&'static str> {
        match self {
            StateSource::Running => {
                Some("running state: Read from the live system; a restart or reboot can change it")
            }
            StateSource::Saved => Some(
                "saved config: Read from files on disk; a running service keeps its old \
                 settings until it is reloaded or restarted",
            ),
            StateSource::Both | StateSource::Unknown => None,
        }
    }
}

/// What stopped a check from being evaluated, as far as the producer could
/// tell.
///
/// This replaced a boolean that had to stand for two situations needing
/// opposite advice: the process was not privileged and a privileged re-run
/// would reach the check, or the process was already privileged and something
/// else blocked it, so a privileged re-run would change nothing. There was
/// nowhere to record the second, and four producers asserted the first
/// unconditionally, so an operator was sent after a remedy that could not work.
///
/// The measurement that settled it: `systemd-nspawn` grants `CAP_NET_ADMIN`
/// only to a container with its own network namespace, so the firewall plugin
/// running as uid 0 reported "requires root" for a check whose real blocker was
/// a missing capability. `CapEff` reads `fdecbfff` with `--network-veth` and
/// `fdecafff` without, one bit apart, and `iptables -L` returns 4 either way to
/// a process that cannot see the tables.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub enum UncheckedBlocker {
    /// The session is not privileged, and a privileged re-run would reach this
    /// check. This is the only variant that makes a renderer offer sudo.
    Privilege,
    /// Privilege is not what is missing. A capability the process does not
    /// hold, a filesystem that cannot express the thing being asked about, a
    /// tool that is not installed, a parameter this kernel does not carry: all
    /// of them survive a privileged re-run unchanged.
    Environment,
    /// The producer did not determine which, so nothing is claimed and no
    /// remedy is offered. The default, deliberately: a wrong remedy costs an
    /// operator more than a missing one.
    #[default]
    Unknown,
}

/// A check the scanner could not evaluate.
///
/// Unchecked entries are not findings: they carry no severity, never enter
/// the security score, and map to `ManualReview` in compliance reports.
/// `unchecked_check_id` equals the `finding_id` the check would produce if it
/// failed, so consumers can correlate the two.
///
/// Privilege is one cause among several, not the definition. A plugin the
/// operator disabled, a filesystem with no POSIX modes and a probe that failed
/// for its own reasons all land here too, and sudo helps with none of them.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct UncheckedCheck {
    /// Stable id, identical to the finding_id the check would produce.
    pub unchecked_check_id: String,
    /// Short human title of the check, e.g. "PAM setting: minlen".
    pub unchecked_title: String,
    /// Category, same domain as Finding.
    pub unchecked_category: FindingCategory,
    /// Why it could not be checked, e.g. "reading /etc/security/pwquality.conf requires root".
    pub unchecked_reason: String,
    /// What stopped the check, as far as the producer could tell.
    ///
    /// The producer is the only place that knows. `unchecked_reason` is prose
    /// for an operator, so a renderer wanting to offer "run with sudo" had to
    /// either assert privilege for every entry, which is what four of them did,
    /// or guess from the wording, which is worse.
    ///
    /// Defaults to [`UncheckedBlocker::Unknown`] on deserialisation, which is
    /// also what a scan persisted under the previous boolean field now reads
    /// as. That is lossy in one direction on purpose: an old entry that said
    /// `true` becomes "not determined" rather than keeping a claim four
    /// producers were making without checking. Claiming nothing costs an
    /// operator a remedy they might have wanted; claiming wrongly costs them a
    /// run that cannot help.
    #[serde(default)]
    pub unchecked_blocker: UncheckedBlocker,
    /// Compliance mappings the check covers (drives ManualReview).
    pub unchecked_compliance: Vec<ComplianceMapping>,
}

/// How many checks a run could not evaluate, and how many of those a
/// privileged re-run could reach.
///
/// The counting is split out from [`unchecked_summary`] because the desktop
/// asks the same question and cannot use a sentence for its answer: it offers a
/// button, and a button must appear only when pressing it would change
/// something.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UncheckedTally {
    /// Every check the run could not evaluate, whatever the cause.
    pub total: usize,
    /// Those whose producer said a privileged re-run would reach them.
    pub needing_privilege: usize,
}

impl UncheckedTally {
    /// Counts a run's unchecked checks.
    ///
    /// Takes an iterator rather than a slice so the scan footer, which
    /// summarises every plugin's entries at once, does not have to collect
    /// them first.
    pub fn from_checks<'a>(unchecked: impl IntoIterator<Item = &'a UncheckedCheck>) -> Self {
        unchecked
            .into_iter()
            .fold(Self::default(), |tally, check| Self {
                total: tally.total + 1,
                // Only `Privilege` counts. `Environment` and `Unknown` are both
                // "sudo will not help", for different reasons, and the tally's
                // one job is deciding whether to offer it.
                needing_privilege: tally.needing_privilege
                    + usize::from(check.unchecked_blocker == UncheckedBlocker::Privilege),
            })
    }

    /// Whether offering a privileged re-run would change anything.
    ///
    /// The one place that decision is made, so a renderer cannot come to
    /// offer sudo for a run sudo cannot help.
    pub fn privilege_would_help(&self) -> bool {
        self.needing_privilege > 0
    }
}

/// The one-line roll-up describing a run's unchecked checks, or `None` when
/// there are none to describe.
///
/// One definition because four renderers each grew their own, and every one of
/// them named root as the cause of every entry. Sudo is offered only for the
/// entries whose producer said it would help, so a run that could not check
/// something for a reason privilege cannot touch no longer sends the operator
/// to a remedy that changes nothing.
pub fn unchecked_summary<'a>(
    unchecked: impl IntoIterator<Item = &'a UncheckedCheck>,
) -> Option<String> {
    let tally = UncheckedTally::from_checks(unchecked);
    match (tally.total, tally.needing_privilege) {
        (0, _) => None,
        (total, 0) => Some(format!("{total} check(s) could not be verified")),
        (total, privileged) if privileged == total => Some(format!(
            "{total} check(s) require root; run with sudo for a full scan"
        )),
        (total, privileged) => Some(format!(
            "{total} check(s) could not be verified, {privileged} of them for want of root; \
             run with sudo for a fuller scan"
        )),
    }
}

/// Why a scan entry ran no checks.
///
/// One variant today, held in an enum rather than a flag because the
/// distinction it names is the entire payload: a plugin the config
/// turned off never ran, which is a different fact from a scan that ran
/// and did not complete, and consumers downstream of the wire need the
/// difference stated rather than inferred from absence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub enum SkipReason {
    /// The configuration disabled the plugin, so it was never asked to
    /// scan. The remedy is an edit to `[global] disabled_plugins`, not a
    /// re-run.
    DisabledByConfig,
}

/// Result of a scan operation.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ScanResult {
    /// Plugin that generated this result.
    pub scan_plugin_id: PluginId,
    /// Whether the scan completed successfully.
    pub scan_success: bool,
    /// List of security findings discovered.
    pub scan_findings: Vec<Finding>,
    /// Checks that could not be evaluated at the current privilege level.
    #[serde(default)]
    pub scan_unchecked: Vec<UncheckedCheck>,
    /// Duration of the scan in microseconds.
    pub scan_duration_us: u64,
    /// Optional error message if scan failed.
    pub scan_error: Option<String>,
    /// Why this entry ran no checks, on an entry that carries no scan.
    /// `None` on every entry a plugin actually produced, failed ones
    /// included: a scan that ran and did not complete is
    /// [`Self::scan_success`] set false, not a skip. Carried in the result
    /// rather than a side channel so a JSON consumer or a persisted
    /// session, which cannot see the runner's stderr, still receives the
    /// reason.
    #[serde(default)]
    pub scan_skipped: Option<SkipReason>,
}

impl ScanResult {
    /// Whether the plugin ran and its scan did not complete. A skip marker
    /// also carries `scan_success: false`, but its plugin never ran, so it is
    /// not a failure.
    pub fn did_not_complete(&self) -> bool {
        self.scan_skipped.is_none() && !self.scan_success
    }
}

/// A single security finding from a scan.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Finding {
    /// Category of the finding.
    pub finding_category: FindingCategory,
    /// Current (insecure) value or configuration.
    pub finding_current_value: String,
    /// Detailed description of the security issue.
    pub finding_description: String,
    /// Explanation of why this is a security issue.
    pub finding_explanation: String,
    /// Unique identifier for this finding.
    pub finding_id: String,
    /// Impact of applying the recommended change.
    pub finding_impact: String,
    /// Recommended secure value or configuration.
    pub finding_recommended_value: String,
    /// Steps to remediate this finding.
    pub finding_remediation_steps: Vec<String>,
    /// Severity level of the finding.
    pub finding_severity: Severity,
    /// Short title describing the issue.
    pub finding_title: String,
    /// Compliance framework mappings for this finding.
    pub finding_compliance: Vec<ComplianceMapping>,
    /// What the configuration had to say about this finding: nothing, an
    /// exception that applied, or an exception that did not.
    pub finding_exception: ExceptionOutcome,
    /// The `exceptions` key an operator writes to accept this finding as a
    /// documented deviation, where one would mean anything.
    ///
    /// [`Finding::finding_id`] cannot serve here: every plugin builds it from
    /// this key with a lossy transform, so `service_some_service` names either
    /// `some-service` or `some_service` and nothing can say which. Deriving
    /// the key back out of an id is therefore impossible, and it has to be
    /// carried.
    ///
    /// `None` where an exception would change nothing, which happens for two
    /// distinct reasons and both are correct. The plugin may consult no
    /// exception for this finding at all, as with the PAM layer-drift
    /// findings, which name a set of masked keys rather than one directive. Or
    /// the finding may not be about a value: PAM reports a directive that is
    /// already set correctly and simply unreadable by anything on the host,
    /// and an exception documents a value an operator accepts, so there is
    /// nothing for one to say.
    pub finding_exception_key: Option<String>,
    /// Which state of the host the check read: What runs now, what loads
    /// next, or both.
    ///
    /// Carried per finding rather than per plugin because one plugin can judge
    /// both: The kernel plugin reads a `/proc/sys` value and, for the same
    /// parameter, a boot override that only takes effect at the next boot.
    /// Defaults to [`StateSource::Unknown`] on deserialisation, so a scan
    /// persisted before this field existed claims nothing.
    #[serde(default)]
    pub finding_state_source: StateSource,
}

/// Label shown in place of a severity when the configuration documents a
/// finding as an accepted deviation.
///
/// A documented deviation is not a violation, so it is never rendered as one.
/// It is still rendered, so a result resting on an exception stays
/// distinguishable from a genuinely clean one. This lives here, in the crate
/// every front end already depends on, because a renderer that quietly drops
/// excepted findings reports a deviation as compliance.
pub const POLICY_EXCEPTION_LABEL: &str = "POLICY EXCEPTION";

/// What stands in the observed slot of [`exception_preview_line`] where the
/// plugin has no host reading to put there.
///
/// For `[services]`, `[mac]`, `[audit]` and `[firewall]` the exception key
/// already names the deviating item and there is no single system value to
/// compare, so the exception's own `value` field is advisory: recorded in the
/// audit trail and never matched against anything. Echoing that field into a
/// slot documented as the value the host keeps prints an operator's own text
/// as a reading taken from their machine, which is false exactly when the
/// declaration is stale. Naming what the run did to the setting claims
/// nothing the plugin cannot vouch for.
///
/// `[firewall]` spells its own stand-in at the site, because a rule that was
/// not applied is a different statement from a state left alone.
pub const EXCEPTION_OBSERVED_UNCHANGED: &str = "unchanged";

/// One line for `validation_report_exceptions`, naming the setting, the value
/// the host keeps, and why.
///
/// Every plugin whose `validate` skips an excepted setting builds its line
/// here. Seven hand-written copies of the same sentence is how one of them ends
/// up worded differently, or omitted altogether, which is the defect this field
/// exists to close.
pub fn exception_preview_line(setting: &str, observed: &str, reason: &str) -> String {
    format!("{setting}: left at '{observed}' ({POLICY_EXCEPTION_LABEL}: {reason})")
}

impl Finding {
    /// Whether the configuration documents this finding as an accepted
    /// deviation rather than a live violation.
    pub fn is_policy_excepted(&self) -> bool {
        matches!(self.finding_exception, ExceptionOutcome::Applied(_))
    }

    /// The label for this finding's evidence line: [`POLICY_EXCEPTION_LABEL`]
    /// for a documented deviation, otherwise the finding's severity.
    ///
    /// Renderers that style the two cases differently, rather than only
    /// labelling them, branch on [`Finding::is_policy_excepted`] and reach for
    /// the constant themselves.
    pub fn evidence_label(&self) -> String {
        if self.is_policy_excepted() {
            POLICY_EXCEPTION_LABEL.to_string()
        } else {
            self.finding_severity.to_string()
        }
    }
}

/// Result of applying hardening changes.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ApplyResult {
    /// Plugin that generated this result.
    pub apply_plugin_id: PluginId,
    /// Whether all changes were applied successfully.
    pub apply_success: bool,
    /// List of changes that were applied.
    pub apply_changes: Vec<Change>,
    /// ID of the checkpoint created before changes (for rollback).
    pub apply_checkpoint_id: Option<String>,
    /// Optional error message if apply failed.
    pub apply_error: Option<String>,
}

impl ApplyResult {
    /// Counts changes that were genuinely applied to the host: real work
    /// (not a [`ChangeType::Skipped`] no-op such as no MAC system present, and
    /// not the [`ChangeType::Checkpoint`] rollback-bookkeeping entry) that also
    /// succeeded. Renderers must use these count helpers, never
    /// `apply_changes.len()` arithmetic, so "N change(s) applied" can only
    /// ever mean N hardening successes.
    pub fn applied_change_count(&self) -> usize {
        self.apply_changes
            .iter()
            .filter(|c| !c.is_skipped() && !c.is_checkpoint() && c.change_success)
            .count()
    }

    /// Counts real (non-skipped, non-checkpoint) changes that were attempted
    /// and failed.
    pub fn failed_change_count(&self) -> usize {
        self.apply_changes
            .iter()
            .filter(|c| !c.is_skipped() && !c.is_checkpoint() && !c.change_success)
            .count()
    }

    /// Counts [`ChangeType::Skipped`] no-op entries. Renderers must use this
    /// for "M skipped", not `len - applied`, which would lump failures in.
    pub fn skipped_change_count(&self) -> usize {
        self.apply_changes.iter().filter(|c| c.is_skipped()).count()
    }

    /// Why this plugin failed, in one line, for a caller that has room for one
    /// line and cannot go and read the host.
    ///
    /// Prefers the plugin's own [`apply_error`](Self::apply_error) and falls
    /// back to the reasons its failed changes recorded about themselves.
    /// Neither invents anything: the fallback text is already in the struct.
    ///
    /// The fallback exists because the first fleet capture to carry per-plugin
    /// rows rendered two of three failures as "no reason given". `pam` and
    /// `ssh` set `apply_success` from a computed boolean with
    /// `apply_error: None` beside it, while each failed change underneath
    /// carried a perfectly good `change_error`. A grep for the literal
    /// `apply_success: false` cannot see a computed one, which is why the
    /// per-plugin sweep that preceded this reported itself complete.
    ///
    /// Derived here rather than in each plugin so the next plugin to
    /// compute its success does not start out silent again.
    pub fn failure_reason(&self) -> Option<String> {
        if let Some(error) = &self.apply_error {
            return Some(error.clone());
        }
        if self.apply_success {
            return None;
        }
        // A failure whose changes all succeeded, or whose failures recorded no
        // reason of their own, genuinely has nothing to say here. `None` lets
        // the renderer print its own honest placeholder rather than an empty
        // string that reads like a plugin which failed for no reason.
        Change::join_failure_reasons(&self.apply_changes)
    }
}

/// Represents a single change made during hardening.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Change {
    /// Description of what was changed.
    pub change_description: String,
    /// Type of change (file, sysctl, service, etc.).
    pub change_type: ChangeType,
    /// Whether this change was successful.
    pub change_success: bool,
    /// Optional error if change failed.
    pub change_error: Option<String>,
}

impl Change {
    /// Whether this entry is a [`ChangeType::Skipped`] no-op rather than a
    /// real change applied to the host.
    pub fn is_skipped(&self) -> bool {
        self.change_type == ChangeType::Skipped
    }

    /// Whether this entry records rollback-checkpoint creation rather than a
    /// hardening change. Excluded from both the applied and the failed counts.
    pub fn is_checkpoint(&self) -> bool {
        self.change_type == ChangeType::Checkpoint
    }

    /// Joins what the genuinely failed changes in `changes` recorded about
    /// themselves, skips and checkpoints excluded.
    ///
    /// `None` where nothing failed, or where the failures recorded no reason
    /// of their own, so a caller can fall back to something honest rather than
    /// print an empty string. Shared rather than inlined because a plugin
    /// composing its own `apply_error` has to derive it the same way
    /// [`ApplyResult::failure_reason`] would, or the two disagree about the
    /// same change list.
    pub fn join_failure_reasons(changes: &[Change]) -> Option<String> {
        let reasons: Vec<&str> = changes
            .iter()
            .filter(|c| !c.is_skipped() && !c.is_checkpoint() && !c.change_success)
            .filter_map(|c| c.change_error.as_deref())
            .collect();
        match reasons.is_empty() {
            true => None,
            false => Some(reasons.join("; ")),
        }
    }
}

/// Type of system change.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum ChangeType {
    /// Configuration file modification.
    ConfigFile,
    /// Firewall rule change.
    FirewallRule,
    /// Kernel parameter (sysctl) modification.
    KernelParameter,
    /// Package installation or removal.
    Package,
    /// File or directory permissions change.
    Permissions,
    /// Service state change (enable/disable/mask).
    Service,
    /// No action was taken; nothing applicable on this host (e.g. no MAC
    /// system present, or the target excepted by policy). Distinct from a
    /// real change so renderers do not count it as one applied.
    Skipped,
    /// A rollback checkpoint was captured before applying. Bookkeeping rather
    /// than a hardening change: renderers still show it (so the admin knows a
    /// rollback point exists), but the count helpers exclude it from both the
    /// applied and the failed totals, so a plugin whose only action was the
    /// checkpoint reads as having hardened nothing.
    Checkpoint,
}

impl fmt::Display for ChangeType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChangeType::ConfigFile => write!(f, "Config File"),
            ChangeType::FirewallRule => write!(f, "Firewall Rule"),
            ChangeType::KernelParameter => write!(f, "Kernel Parameter"),
            ChangeType::Package => write!(f, "Package"),
            ChangeType::Permissions => write!(f, "Permissions"),
            ChangeType::Service => write!(f, "Service"),
            ChangeType::Skipped => write!(f, "Skipped"),
            ChangeType::Checkpoint => write!(f, "Checkpoint"),
        }
    }
}

// ============================================================================
// Rollback Types
// ============================================================================

/// The type of restore action performed on a file during rollback.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum FileRestoreAction {
    /// File content and permissions were restored.
    Restored,
    /// File was removed (it didn't exist at checkpoint time).
    Removed,
    /// Directory permissions were restored (content unchanged).
    PermissionsRestored,
    /// File was skipped (no action needed).
    Skipped,
}

/// Paths a rollback must never delete, whatever a checkpoint records.
///
/// A checkpoint stores an absent path with `file_permissions: 0`, which restore
/// reads as "remove on rollback". Versions up to and including v1.4.0 could
/// record an existing file that way when its metadata could not be read, and
/// upgrading does not rewrite rows already in `checkpoints.db`, so such a row
/// is an untrustworthy record rather than an instruction to delete.
///
/// Membership rule: a path belongs here only when an apply can never create it,
/// which is what makes deleting it never a correct restore. A path some apply
/// can bring into existence must stay deletable, whether that is a file the
/// tool writes without first requiring it to be there, a drop-in of its own, or
/// a directory it creates with `mkdir`; protecting one of those would leave
/// behind the very file the operator asked to be rolled back. Where the source
/// cannot settle the question, the path stays deletable.
///
/// `/etc/sysctl.d`, `/etc/security` and `/etc/audit/rules.d` are the three
/// entries an apply can create, and they carry their own reasoning. None can be
/// recorded absent by the apply that creates it, for two different reasons: the
/// kernel and audit plugins create `/etc/sysctl.d` and `/etc/audit/rules.d`
/// below their own checkpoints and leave a missing one out of the checkpoint
/// with `create_checkpoint_leaving_out`, so no apply writes an absent row for
/// it; the pam plugin creates `/etc/security` from its shared file writer and
/// needs no such care, because no plugin captures that directory at all. All
/// three entries stay as a backstop for a checkpoint that did record one
/// absent, whether taken by an older version or by `checkpoint create`, whose
/// own path list holds all three directories: the host has since gained the
/// directory, and deleting one the distribution shares between packages would
/// be far worse than leaving an empty one behind.
///
/// Exact matches only. `/etc/sudoers.d` the directory is protected; a drop-in
/// file inside it that an apply created stays removable.
pub const UNDELETABLE_ROLLBACK_PATHS: &[&str] = &[
    // Account, boot and auth paths hardened by the permissions plugin, which
    // only ever chmods/chowns what is already there.
    "/root",
    "/boot",
    "/etc/ssh",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/passwd",
    "/etc/group",
    "/etc/shadow",
    "/etc/gshadow",
    // Distribution-owned configuration the plugins edit in place after a read
    // that aborts on absence, or capture without ever writing.
    "/etc/ssh/sshd_config",
    "/etc/sysctl.conf",
    "/etc/audit/auditd.conf",
    "/etc/selinux/config",
    // `/etc/nftables.conf` is deliberately NOT here, and was removed from this
    // list when the nftables backend started rendering its whole ruleset into
    // that file and loading it: an apply creates it on every host that never
    // had one, which is exactly the membership rule's disqualifying condition.
    // Protecting it would leave the rendered ruleset on disk with
    // `nftables.service` enabled by the same apply, so the posture the operator
    // rolled back would return at the next boot. An earlier wording added that
    // the plugin's own `reload_after_rollback` would load it straight back in;
    // that route closed when the checkpoint was scoped to the selected
    // backend's own paths, so the next boot is the reason that stands. Same
    // precedent as the ssh and kernel drop-ins, each of which states the rule
    // at its own checkpoint call.
    // `/etc/linux-hardener/nftables/50-linux-hardener.nft` is excluded for
    // the same reason as `/etc/nftables.conf` above: an apply creates that
    // fragment, so a checkpoint row recording it absent is an instruction to
    // delete it on rollback. Protecting it would leave the applied ruleset
    // sitting on disk after an undo, which is the exact outcome this list
    // exists to prevent. Do not add it here.
    // Directories the plugins write files into, or capture and never touch.
    // `write_file` cannot create a missing parent, so a plugin whose target
    // directory may be absent creates it first: the kernel and audit applies
    // run `mkdir` for /etc/sysctl.d and /etc/audit/rules.d ahead of their
    // checkpoints, the pam apply runs one for /etc/security before creating a
    // file in it, and no other apply creates any of these.
    "/etc/sysctl.d",
    "/etc/pam.d",
    "/etc/security",
    "/etc/audit/rules.d",
    "/etc/apparmor",
    "/etc/apparmor.d",
];

/// Outcome of a single file restore during rollback.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FileRestoreResult {
    /// Path that was restored.
    pub restore_path: String,
    /// What action was taken.
    pub restore_action: FileRestoreAction,
    /// Whether the restore succeeded.
    pub restore_success: bool,
    /// Error message if the restore failed.
    pub restore_error: Option<String>,
}

/// Outcome of asking one plugin to re-read configuration a rollback restored.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ReloadResult {
    /// Plugin that was asked to reload.
    pub reload_plugin_id: String,
    /// What was done, in the operator's words: "sshd restarted".
    pub reload_action: String,
    /// Whether the reload succeeded.
    pub reload_success: bool,
    /// Error message if the reload failed.
    pub reload_error: Option<String>,
}

/// Whether a subject came back, or could not be shown to have come back.
///
/// Two variants and no `Converged`, deliberately. A plugin emits a row for
/// every subject it examined and could not confirm returned, so an empty
/// vector has a defined meaning: everything checkable came back, and
/// everything uncheckable carries an `Unverifiable` row. Silence never
/// stands for "nobody looked", which is the conflation the checkpoint work
/// and the pam-unreadable-config arc both existed to remove.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
pub enum DivergenceState {
    /// Measured: the running system disagrees with the restored configuration.
    Diverged,
    /// The probe could not answer. Not a claim that anything is wrong.
    Unverifiable,
}

/// One thing a rollback knowingly left diverged, or could not check.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RollbackDivergence {
    /// Plugin that took the reading.
    pub divergence_plugin_id: String,
    /// What was examined: "net.ipv4.conf.all.log_martians", "ufw".
    pub divergence_subject: String,
    /// Measured divergence, or an unanswerable probe.
    pub divergence_state: DivergenceState,
    /// The operator's sentence, carrying both values where the probe has them.
    pub divergence_detail: String,
    /// Why this row is the designed consequence of the plugin's own apply plus
    /// a rollback that never starts, stops or writes anything live. `None`
    /// when it is not, which is the loud default: an unmarked row sorts to the
    /// top of every surface.
    ///
    /// Deliberately not defaulted. A ninth plugin must answer this question
    /// rather than inherit an answer nobody gave, which is the remedy #142
    /// applied to the trait default it deleted.
    ///
    /// Orthogonal to `divergence_state`. An `Unverifiable` row can be
    /// expected: `audit-hardening` emits one on every rollback on every
    /// host this project can build, and names #242. `mac-hardening` does the
    /// same only where a MAC system is detected at all; on a host with none,
    /// which is every container this project builds, it emits no row rather
    /// than an unverifiable one.
    pub divergence_expected: Option<String>,
}

/// Results of a full rollback operation.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RollbackResult {
    /// Checkpoint that was rolled back to.
    pub rollback_checkpoint_id: String,
    /// Name of the checkpoint.
    pub rollback_checkpoint_name: String,
    /// Whether all files were restored successfully.
    pub rollback_success: bool,
    /// Per-file restore results.
    pub rollback_files: Vec<FileRestoreResult>,
    /// Per-plugin reload results. Empty when no restored path needed a reload,
    /// and empty when the payload came from a release that predates them.
    #[serde(default)]
    pub rollback_reloads: Vec<ReloadResult>,
    /// What the rollback left diverged from the configuration it restored,
    /// and what it could not check. Empty when every subject examined came
    /// back. Reporting only: nothing may branch on this, because a branch is
    /// how reporting turns into behaviour.
    #[serde(default)]
    pub rollback_divergences: Vec<RollbackDivergence>,
}

impl RollbackResult {
    /// Whether every reload that was attempted succeeded.
    ///
    /// Vacuously true when none was attempted, which is what makes a payload
    /// from an older binary read as "nothing failed" rather than as a failure.
    /// Derived rather than stored: two fields that must agree can disagree.
    pub fn reloads_ok(&self) -> bool {
        self.rollback_reloads.iter().all(|r| r.reload_success)
    }

    /// Splits this rollback's divergence rows into how many were measured
    /// disagreements and how many the probe could not answer at all.
    ///
    /// A tuple rather than two separate methods: the CLI's fleet summary and
    /// the desktop's fleet table both fold this over every host in the run,
    /// and the desktop's single-host rollback modal reads the same pair for
    /// the one host in front of it. Returning both counts together keeps any
    /// of the three from crediting one running total with the other's rows.
    pub fn divergence_counts(&self) -> (usize, usize) {
        let mut diverged = 0;
        let mut unverifiable = 0;
        for row in &self.rollback_divergences {
            match row.divergence_state {
                DivergenceState::Diverged => diverged += 1,
                DivergenceState::Unverifiable => unverifiable += 1,
            }
        }
        (diverged, unverifiable)
    }

    /// Every path this rollback restored or removed without error: the paths
    /// whose plugins reload.
    pub fn restored_paths(&self) -> Vec<PathBuf> {
        self.successful_paths(|_| true)
    }

    /// The paths among [`restored_paths`](Self::restored_paths) this rollback
    /// removed, because its checkpoint recorded them absent. Each reload is
    /// handed these, so it can remove again a path it put back.
    pub fn removed_paths(&self) -> Vec<PathBuf> {
        self.successful_paths(|action| action == FileRestoreAction::Removed)
    }

    fn successful_paths(&self, keep: impl Fn(FileRestoreAction) -> bool) -> Vec<PathBuf> {
        self.rollback_files
            .iter()
            .filter(|file| file.restore_success && keep(file.restore_action))
            .map(|file| PathBuf::from(&file.restore_path))
            .collect()
    }
}

// ============================================================================
// Validation Types
// ============================================================================

/// Validation report for configuration.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ValidationReport {
    /// Plugin that generated this report.
    pub validation_report_plugin_id: PluginId,
    /// Whether the configuration is valid.
    pub validation_report_is_valid: bool,
    /// List of validation issues found.
    pub validation_report_issues: Vec<ValidationIssue>,
    /// Estimated changes if this configuration were applied. Genuinely pending
    /// changes only; settings already at their target are not listed here (see
    /// `validation_report_compliant_count`), so the length is the real
    /// change count.
    pub validation_report_estimated_changes: Vec<String>,
    /// Number of settings the plugin checked that were already compliant (no
    /// change needed). Surfaced separately so renderers can report it without
    /// counting it among the pending `validation_report_estimated_changes`.
    /// Plugins with no compliant-count concept leave this 0.
    #[serde(default)]
    pub validation_report_compliant_count: usize,
    /// Settings this run will leave alone because a policy exception documents
    /// the value the host already has, one line per setting, carrying the
    /// reason.
    ///
    /// Surfaced separately for the same reason as
    /// `validation_report_compliant_count`: an excepted setting is not a
    /// pending change and must not inflate the count, but it is not nothing
    /// either. Dropping it is how a preview came to show "0 changes" and an
    /// empty panel on a host where a directive was deliberately exempt, which
    /// is the one thing a documented deviation must never look like.
    #[serde(default)]
    pub validation_report_exceptions: Vec<String>,
}

impl ValidationReport {
    /// Whether this report carries an issue serious enough to fail a dry run.
    ///
    /// **Critical and High only.** Lower severities are advisory, and promoting
    /// them would turn an informational note into a non-zero exit, which trains
    /// operators to ignore the exit code entirely.
    ///
    /// This is not the same question as `validation_report_is_valid`, which is
    /// `issues.is_empty()` and answers "has this report anything to say". A
    /// renderer deciding whether to show a clean marker wants that one; anything
    /// deciding whether a run **failed** wants this one.
    ///
    /// It lives on the type because the two callers that ask it are in
    /// different command modules and had drifted: the single-host dry run
    /// applied the Critical-or-High rule while the fleet path counted any issue
    /// at all, so one host, one report and two verbs gave exit 0 and exit 1. A
    /// Medium note is not hypothetical: PAM layer drift emits one on every host
    /// whose `/etc` file masks its vendor copy.
    pub fn has_blocking_issue(&self) -> bool {
        self.validation_report_issues.iter().any(|issue| {
            matches!(
                issue.validation_issue_severity,
                Severity::Critical | Severity::High
            )
        })
    }
}

/// A single validation issue.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct ValidationIssue {
    /// Severity of the validation issue.
    pub validation_issue_severity: Severity,
    /// Description of the validation issue.
    pub validation_issue_message: String,
    /// Configuration key related to the issue.
    pub validation_issue_config_key: Option<String>,
}

// ============================================================================
// Compliance Report Types (from hardener-compliance)
// ============================================================================

/// A complete compliance report for a single framework.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ComplianceReport {
    /// The compliance framework this report covers.
    pub report_framework: ComplianceFramework,
    /// The profile whose control identifiers this report renders.
    #[serde(default)]
    pub report_profile: ComplianceProfile,
    /// When this report was generated.
    #[serde(with = "crate::time::rfc3339")]
    pub report_generated_at: time::Timestamp,
    /// Individual control check results.
    pub report_controls: Vec<ControlResult>,
    /// Summary statistics for the report.
    pub report_summary: ComplianceSummary,
    /// What the scan behind this report could not verify, or `None` when it
    /// verified everything.
    ///
    /// The same sentence `scan` prints, from the same [`unchecked_summary`],
    /// because the report runs the same scan and used to publish its score
    /// without a word about the checks that did not run. Those checks are in
    /// the score's denominator, so a privileged re-run produces a different
    /// number and nothing in the document said so (#161).
    ///
    /// `#[serde(default)]` so a report serialised before this field existed
    /// still deserialises.
    #[serde(default)]
    pub report_coverage_note: Option<String>,
}

/// Result of checking a single compliance control.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ControlResult {
    /// The control identifier (e.g., "1.5.1" for CIS).
    pub control_id: String,
    /// Human-readable title of the control.
    pub control_title: String,
    /// Section/category within the framework.
    pub control_section: String,
    /// Whether the control passed or failed.
    pub control_status: ControlStatus,
    /// Findings mapped to this control. An excepted finding is kept as
    /// evidence, so a passing control may still be non-empty.
    pub control_findings: Vec<Finding>,
}

/// Summary statistics for a compliance report.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ComplianceSummary {
    /// Total number of controls checked.
    pub summary_total_controls: usize,
    /// Number of controls that passed.
    pub summary_passing: usize,
    /// Number of controls that failed.
    pub summary_failing: usize,
    /// Number of controls requiring manual review.
    pub summary_manual_review: usize,
    /// Number of controls not applicable to this system.
    pub summary_not_applicable: usize,
    /// Overall compliance score as a percentage.
    pub summary_score_percentage: f64,
}

impl ComplianceSummary {
    /// The score, or `None` when no control applied. Nothing was measured
    /// then, and `summary_score_percentage` still holds a number that a page
    /// would show as a failing or a perfect host.
    pub fn measured_score(&self) -> Option<f64> {
        (self.summary_total_controls > self.summary_not_applicable)
            .then_some(self.summary_score_percentage)
    }

    /// Creates a new summary by calculating statistics from control results.
    pub fn from_controls(controls: &[ControlResult]) -> ComplianceSummary {
        let total = controls.len();
        let passing = controls
            .iter()
            .filter(|c| c.control_status == ControlStatus::Pass)
            .count();
        let failing = controls
            .iter()
            .filter(|c| c.control_status == ControlStatus::Fail)
            .count();
        let not_applicable = controls
            .iter()
            .filter(|c| c.control_status == ControlStatus::NotApplicable)
            .count();
        let manual_review = controls
            .iter()
            .filter(|c| c.control_status == ControlStatus::ManualReview)
            .count();

        let applicable = total.saturating_sub(not_applicable);
        let score = match (applicable, total) {
            // Something was assessed: the ordinary case.
            (applicable, _) if applicable > 0 => (passing as f64 / applicable as f64) * 100.0,
            // Controls exist but every one of them was declared not applicable,
            // which an operator can do from configuration. Nothing was assessed,
            // and an empty denominator reads equally well as full compliance or
            // as none; between those two the one that overstates compliance is
            // the forbidden one, so a wholesale exclusion scores zero.
            (_, total) if total > 0 => 0.0,
            // A genuinely empty report: no controls at all, nothing to overstate.
            _ => 100.0,
        };

        Self {
            summary_total_controls: total,
            summary_passing: passing,
            summary_failing: failing,
            summary_manual_review: manual_review,
            summary_not_applicable: not_applicable,
            summary_score_percentage: score,
        }
    }
}

// ============================================================================
// Fleet Scan Types
// ============================================================================

/// Per-severity finding counts for one host's scan.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
pub struct SeverityTallies {
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub info: u32,
}

impl SeverityTallies {
    /// Counts findings by severity across all of a host's scan results.
    pub fn from_results(results: &[ScanResult]) -> Self {
        let mut tallies = Self::default();
        for finding in results.iter().flat_map(|r| &r.scan_findings) {
            match finding.finding_severity {
                Severity::Critical => tallies.critical += 1,
                Severity::High => tallies.high += 1,
                Severity::Medium => tallies.medium += 1,
                Severity::Low => tallies.low += 1,
                Severity::Info => tallies.info += 1,
            }
        }
        tallies
    }
}

/// Outcome of scanning one host in a fleet scan.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum FleetHostStatus {
    /// Host scanned successfully.
    Ok,
    /// Host could not be reached or scanned; carries the error message.
    Failed(String),
}

/// One control's verdict on a fleet host, without the findings that produced
/// it.
///
/// This is [`ControlResult`] minus `control_findings`, and the omission is the
/// point. A control's findings are selected by a pure filter on each finding's
/// own `finding_compliance` mappings, so a consumer holding the host's
/// `scan_results` can reproduce them exactly with the same filter, and no
/// backend judgement is duplicated by doing so. What cannot be reproduced is
/// the [`ControlStatus`], which needs the exception and coverage logic the
/// report generator owns, so that is what travels.
///
/// Measured on one host across the nine fleet frameworks, 145 controls: these
/// rows are 23 KB where the full `ControlResult`s are 222 KB, against a fleet
/// response already carrying 122 KB of `scan_results` per host. Carrying the
/// findings twice would have roughly tripled a per-host payload that is sent
/// whether or not anyone drills into it.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ControlOutcome {
    /// The control identifier (e.g. "1.5.1" for CIS).
    pub control_id: String,
    /// Human-readable title of the control.
    pub control_title: String,
    /// Section/category within the framework.
    pub control_section: String,
    /// Whether the control passed, failed, or needs manual review.
    pub control_status: ControlStatus,
}

impl From<&ControlResult> for ControlOutcome {
    fn from(result: &ControlResult) -> ControlOutcome {
        ControlOutcome {
            control_id: result.control_id.clone(),
            control_title: result.control_title.clone(),
            control_section: result.control_section.clone(),
            control_status: result.control_status.clone(),
        }
    }
}

/// One plugin's outcome from a fleet apply, slim enough to carry for every
/// plugin on every host.
///
/// The counterpart to [`ControlOutcome`] on the apply path, and deliberately
/// the same shape of decision: the fleet response carries the rows for every
/// plugin rather than a count plus a way to fetch the rest, because the second
/// round trip to a fleet is the expensive one.
///
/// What it does not carry is the change list. `batch apply` reported
/// `5 ok, 3 failed` and nothing else, so an operator could not tell a benign
/// failure (`pam_pwquality.so is not loaded`, so nothing reads the file the
/// plugin would write) from a host left half-hardened. The plugin name, the
/// two counts and the error answer that; the individual changes do not, and
/// carrying them would multiply the payload by the size of the fleet.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PluginOutcome {
    /// Which plugin this row is for.
    pub plugin: PluginId,
    /// Whether the plugin reported overall success.
    pub success: bool,
    /// Real changes applied, excluding skipped no-ops and checkpoint entries.
    pub applied: usize,
    /// Real changes attempted and failed, on the same exclusions.
    pub failed: usize,
    /// The plugin's own reason for failing, where it gave one.
    pub error: Option<String>,
}

impl From<&ApplyResult> for PluginOutcome {
    fn from(result: &ApplyResult) -> PluginOutcome {
        PluginOutcome {
            plugin: result.apply_plugin_id.clone(),
            success: result.apply_success,
            applied: result.applied_change_count(),
            failed: result.failed_change_count(),
            error: result.failure_reason(),
        }
    }
}

impl PluginOutcome {
    /// The plugins in `plugins` that failed, each with its reason, on one line.
    /// Empty when none failed.
    pub fn join_failures(plugins: &[PluginOutcome]) -> String {
        plugins
            .iter()
            .filter(|p| !p.success)
            .map(|p| {
                let reason = p.error.as_deref().unwrap_or("no reason given");
                format!("{}: {reason}", p.plugin.as_str())
            })
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// One framework's compliance posture for a fleet host: the summary, plus one
/// verdict per control so the count can be drilled into.
///
/// The findings behind each verdict are not here. They already travel in
/// `FleetHostScan::scan_results`, and [`ControlOutcome`] says how to get from
/// one to the other.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FleetFrameworkPosture {
    /// The framework this posture is for.
    pub framework: ComplianceFramework,
    /// Pass/fail/manual/NA counts and the overall score.
    pub summary: ComplianceSummary,
    /// One verdict per control the summary counted, in the generator's own
    /// order.
    pub controls: Vec<ControlOutcome>,
}

/// One host's result row in a fleet scan.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FleetHostScan {
    /// Inventory profile name of the host.
    pub host_name: String,
    /// Whether the host scanned or failed.
    pub status: FleetHostStatus,
    /// Per-severity counts (zero when the host failed).
    pub tallies: SeverityTallies,
    /// Per-plugin scan results (as `run_remote_scan` returns); empty when failed.
    pub scan_results: Vec<ScanResult>,
    /// Per-framework compliance posture derived from `scan_results`; empty when
    /// the host failed to scan.
    pub compliance: Vec<FleetFrameworkPosture>,
    /// Identifier scheme the posture above was scored under, resolved from the
    /// host's own `/etc/os-release`; `Generic` for a host that failed to scan.
    /// Carried so a reader can tell which scheme produced the control ids
    /// rather than having to infer it from the distribution.
    pub profile: ComplianceProfile,
}

// ============================================================================
// Fleet Mutation Types
// ============================================================================

/// One host's outcome from a fleet apply (or dry-run validation).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApplyOutcome {
    pub name: String,
    pub target: String,
    pub status: ApplyStatus,
    /// Whether a fresh SSH login to this host worked after the apply. `None`
    /// where the check had no reason to run: A dry run, or an apply that
    /// touched neither SSH nor the firewall. Absent from payloads written
    /// before the check existed, which still read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_check: Option<LoginCheck>,
}

/// What a fresh SSH login, made after an apply, says about the next login.
///
/// The session that ran the apply survives it, because sshd keeps existing
/// connections across a restart and the firewall keeps established traffic.
/// This records whether a new one gets in.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum LoginCheck {
    /// A new login ran a command.
    Verified,
    /// ssh's own log shows the key accepted with a password or second factor
    /// still to come, which a login that cannot answer prompts cannot test.
    KeyStepOnly,
    /// The check could not decide, for example because the host offers this
    /// account no key login, or because a login made before the apply failed
    /// too. A warning, never a pass.
    NotVerified { reason: String },
    /// A login that worked before the apply no longer does.
    Failed { reason: String },
    /// A local apply changed SSH or the firewall, and there is no target to
    /// log in to.
    NotVerifiedLocal,
}

/// Result of applying (or validating) one host.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum ApplyStatus {
    /// Dry-run: `plugins` validated, `would_change` genuinely pending changes,
    /// `compliant` settings already at target (reported, never folded into
    /// `would_change`), `failed` validation errors.
    Validated {
        plugins: usize,
        would_change: usize,
        #[serde(default)]
        compliant: usize,
        failed: usize,
    },
    /// Execute: `ok` plugins applied, `failed` did not, and one
    /// [`PluginOutcome`] row per plugin that ran, naming which was which.
    ///
    /// The counts are kept beside the rows rather than derived from them
    /// because the text renderer and the GUI cells both read them directly,
    /// and because a consumer wanting only the headline should not have to
    /// walk the list to get it.
    ///
    /// A plugin whose `apply()` returns `Err` outright, as one refused for want
    /// of a checkpoint does, has a failed row that carries the error. When
    /// every selected plugin fails that way the fleet path reports `Failed`
    /// with each reason, because no plugin finished anything on that host.
    ///
    /// Wire contract: for anything this version emits, `plugins.len() == ok +
    /// failed`. `#[serde(default)]` lets an older producer's payload, one
    /// with no `plugins` key at all, still parse, so an empty list beside a
    /// non-zero count means the producer predates this field rather than a
    /// genuine zero-plugin host.
    Applied {
        ok: usize,
        failed: usize,
        #[serde(default)]
        plugins: Vec<PluginOutcome>,
    },
    /// Host-level error (connect / not privileged / usage).
    Failed { error: String },
}

/// One host's outcome from a fleet rollback (or dry-run preview).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RollbackOutcome {
    pub name: String,
    pub target: String,
    pub status: RollbackStatus,
}

/// Result of rolling back (or previewing) one host.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum RollbackStatus {
    /// Dry-run: `checkpoints` checkpoints would be restored.
    Previewed { checkpoints: usize },
    /// Execute: `restored` fully restored, `failed` had a restore error.
    /// `reload_failed` is the subset of `failed` whose files came back but
    /// whose plugin would not reload them, so an operator reading the count
    /// can tell that failure apart from a file that never came back at all.
    RolledBack {
        restored: usize,
        failed: usize,
        #[serde(default)]
        reload_failed: usize,
        /// How many rows in `rollback_divergences` were `Diverged`: a
        /// measured disagreement between the running host and what the
        /// rollback restored. A count only: it names no exit code and no
        /// failure, because a divergence is something to look at rather
        /// than something that went wrong.
        #[serde(default)]
        diverged: usize,
        /// How many rows were `Unverifiable`: a probe that could not
        /// answer, not a claim that anything is wrong. Kept apart from
        /// `diverged` so a host whose check merely could not run is never
        /// read the same as one that measurably disagreed.
        #[serde(default)]
        unverifiable: usize,
        /// The rows the two counts above are counts OF.
        ///
        /// A count tells an operator that something is there and gives them
        /// no way to see it short of a second rollback per host, which is not
        /// a thing anyone should run to read a report (#141). The single-host
        /// path has always printed these sentences, and the fleet path is
        /// where they matter most, because that is where the operator is
        /// looking at twenty hosts and has to decide which one to open.
        ///
        /// Inside this variant rather than on `RollbackOutcome`, so that an
        /// empty vector keeps the defined meaning `RollbackDivergence`
        /// documents: everything checkable came back. On the outcome it would
        /// also be empty for a host that failed to connect, and silence
        /// standing for "nobody looked" is the conflation that type exists to
        /// prevent.
        ///
        /// `diverged` and `unverifiable` stay, rather than being derived at
        /// every read: the exit code and both renderers already take them, and
        /// a payload written by a release older than this field still carries
        /// them. `rollback_status_for` builds all three from one pass and a
        /// test holds the counts to the rows, so the two cannot drift.
        #[serde(default)]
        divergences: Vec<RollbackDivergence>,
    },
    /// No matching checkpoint for the selected plugins on this host.
    NothingToDo,
    /// Host-level error (connect / not privileged / selection query / usage).
    Failed { error: String },
}

/// How a fleet rollback names the failed half of a host's outcome.
///
/// One sentence for both surfaces. The CLI's text report and the desktop's
/// fleet table draw the same distinction, because it is the distinction an
/// operator acts on: a file that never came back needs the checkpoint looking
/// at, whereas a file that came back to a service that would not reload it
/// needs the service looking at. Written twice and kept in step by a comment,
/// the two wordings could drift; `hardener-cli` is a binary so the desktop
/// cannot borrow from it, and this crate is the one both already depend on.
pub fn rollback_failed_label(failed: usize, reload_failed: usize) -> String {
    match reload_failed {
        0 => format!("{failed} failed"),
        _ => format!("{failed} failed ({reload_failed} due to reload)"),
    }
}

/// One clause naming how many rollback divergences were measured against
/// how many could not be checked at all, in the shape the CLI's fleet
/// summary and the desktop's fleet table both share: "2 divergences, 1
/// unchecked". The desktop's single-host rollback modal renders the same
/// clause for one host rather than a fleet. Either half is left out
/// entirely when its count is zero, and the clause is empty when both are,
/// so a clean rollback earns no clause on any of the three surfaces.
///
/// Written once for the same reason `rollback_failed_label` is: the CLI and
/// desktop draw the same distinction, `hardener-cli` is a binary so the
/// desktop cannot borrow from it, and this crate is the one both already
/// depend on.
pub fn rollback_divergence_note(diverged: usize, unverifiable: usize) -> String {
    let mut clauses = Vec::new();
    match diverged {
        0 => {}
        1 => clauses.push("1 divergence".to_string()),
        n => clauses.push(format!("{n} divergences")),
    }
    match unverifiable {
        0 => {}
        1 => clauses.push("1 unchecked".to_string()),
        n => clauses.push(format!("{n} unchecked")),
    }
    clauses.join(", ")
}

#[cfg(test)]
mod tests;
