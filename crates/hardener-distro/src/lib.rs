//! Distribution detection.
//!
//! Parses `/etc/os-release` into a [`Distribution`] and maps its ID onto a
//! [`DistroFamily`], which is the whole of what dependent crates take from
//! here.

use serde::{Deserialize, Serialize};

/// Major Linux distribution families.
///
/// Groups distributions by their package management and configuration approaches
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum DistroFamily {
    /// Debian-based distributions (Debian, Ubuntu, Linux Mint, etc.).
    Debian,
    /// Red Hat-based distributions (RHEL, Fedora, CentOS, Rocky, etc.).
    RedHat,
    /// Arch-based distributions (Arch Linux, Manjaro, EndeavourOS, etc.).
    Arch,
    /// SUSE-based distributions (openSUSE, SLES, etc.).
    Suse,
    /// Gentoo, and only Gentoo: its derivatives set their own `ID`.
    Gentoo,
}

/// Information about a detected Linux distribution.
///
/// Contains identifying information parsed from system files like `/etc/os-release`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Distribution {
    /// The distribution family this belongs to.
    pub distro_family: DistroFamily,
    /// Distribution name (e.g. "ubuntu", "fedora", "arch").
    pub distro_name: String,
    /// Distribution version (e.g. "22.04", "39", "rolling").
    pub distro_version: String,
    /// Optional codename (e.g. "jammy", "bookworm").
    pub distro_codename: Option<String>,
}

impl Distribution {
    /// Detects the current Linux distribution.
    ///
    /// Reads `/etc/os-release` to identify the distribution.
    ///
    /// # Errors
    /// Returns an error if the distribution cannot be detected.
    pub fn detect() -> hardener_common::error::Result<Self> {
        let content = std::fs::read_to_string("/etc/os-release")
            .map_err(hardener_common::error::HardeningError::System)?;

        Self::from_os_release(&content)
    }

    /// Parses distribution information from `os-release` formatted content.
    ///
    /// # Errors
    /// Returns an error if required fields are missing or the distribution is unsupported.
    pub fn from_os_release(content: &str) -> hardener_common::error::Result<Self> {
        let os_release_data = parse_os_release(content);
        let distro_name = Self::extract_field(&os_release_data, "ID")?;
        let distro_version = Self::extract_field(&os_release_data, "VERSION_ID")
            .unwrap_or_else(|_| "rolling".to_string());
        let distro_codename = Self::extract_field(&os_release_data, "VERSION_CODENAME").ok();
        let distro_family = Self::map_to_family(&distro_name)?;

        Ok(Self {
            distro_family,
            distro_name,
            distro_version,
            distro_codename,
        })
    }

    /// Leading integer of `distro_version` before any `.` (e.g. "10.0" → 10).
    ///
    /// Returns `None` for non-numeric versions such as "rolling".
    pub fn version_major(&self) -> Option<u32> {
        let version = self.distro_version.as_str();
        let major = version.split_once('.').map_or(version, |(major, _)| major);
        major.parse().ok()
    }

    /// Extracts a field from the os-release data.
    fn extract_field(
        data: &std::collections::HashMap<String, String>,
        field_name: &str,
    ) -> hardener_common::error::Result<String> {
        data.get(field_name).cloned().ok_or_else(|| {
            hardener_common::error::HardeningError::Config(format!(
                "Missing os-release field '{}'",
                field_name
            ))
        })
    }

    /// Maps a distribution ID to its family.
    fn map_to_family(distro_id: &str) -> hardener_common::error::Result<DistroFamily> {
        match distro_id {
            // Debian family
            "debian" | "ubuntu" | "linuxmint" | "pop" | "elementary" => Ok(DistroFamily::Debian),

            // Red Hat family
            "rhel" | "fedora" | "centos" | "rocky" | "almalinux" | "ol" => Ok(DistroFamily::RedHat),

            // Arch family
            "arch" | "manjaro" | "endeavouros" | "garuda" => Ok(DistroFamily::Arch),

            // SUSE family
            "opensuse" | "opensuse-leap" | "opensuse-tumbleweed" | "sles" => Ok(DistroFamily::Suse),

            // Gentoo family
            "gentoo" => Ok(DistroFamily::Gentoo),

            // Unknown distribution
            _ => Err(hardener_common::error::HardeningError::UnsupportedDistro(
                format!("Distribution '{}' is not supported", distro_id),
            )),
        }
    }
}

/// Reads `os-release` content into its `KEY=value` pairs.
///
/// os-release(5) gives values shell quoting, and both kinds occur: Gentoo
/// single-quotes every value, most others double-quote. Lines starting with
/// `#` are comments.
fn parse_os_release(content: &str) -> std::collections::HashMap<String, String> {
    content
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.to_string(), unquote(value)))
        .collect()
}

/// Removes one layer of shell quoting from an os-release value.
///
/// Single quotes are literal. Inside double quotes a backslash escapes
/// `"`, `\`, `$` and `` ` `` and is kept before anything else. A value
/// without a matching pair of quotes is returned as written.
fn unquote(value: &str) -> String {
    let quoted = |quote: char| value.strip_prefix(quote)?.strip_suffix(quote);
    if let Some(inner) = quoted('\'') {
        return inner.to_string();
    }
    let Some(inner) = quoted('"') else {
        return value.to_string();
    };
    let mut chars = inner.chars().peekable();
    let mut out = String::with_capacity(inner.len());
    while let Some(c) = chars.next() {
        let escaped = (c == '\\')
            .then(|| chars.next_if(|next| matches!(next, '"' | '\\' | '$' | '`')))
            .flatten();
        out.push(escaped.unwrap_or(c));
    }
    out
}

#[cfg(test)]
mod tests;
