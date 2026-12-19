//! Validates directive values at config load time.
//!
//! Rejects values containing shell metacharacters, newlines, or patterns
//! that don't match the expected format for each plugin family. This is
//! defence in depth: even if a plugin handles bad values gracefully, the
//! validation layer ensures they never reach plugin code.

use crate::config::HardenerConfig;
use hardener_common::error::{HardeningError, Result};
use hardener_types::ComplianceFramework;
use tracing::warn;

/// Characters that must never appear in any directive value.
const SHELL_METACHARACTERS: &[char] = &[
    ';', '`', '$', '(', ')', '{', '}', '|', '&', '\n', '\r', '\0',
];

/// A plugin's own value check, run after the universal one has passed.
type ValueValidator = fn(&str, &str) -> std::result::Result<(), String>;

/// Validates all directive values in a merged config.
///
/// Returns `Err` listing every invalid directive, not just the first.
///
/// Every section appears in the table below. Listing them as separate calls
/// let three of them be forgotten, and a section absent from the list is not
/// validated leniently, it is not validated at all.
pub fn validate_config(config: &HardenerConfig) -> Result<()> {
    let mut errors: Vec<String> = Vec::new();

    for (section, directives, plugin_validator) in [
        (
            "kernel",
            &config.kernel.directives,
            validate_kernel_value as ValueValidator,
        ),
        ("ssh", &config.ssh.directives, validate_ssh_value),
        (
            "firewall",
            &config.firewall.directives,
            validate_firewall_value,
        ),
        ("pam", &config.pam.directives, validate_pam_value),
        (
            "permissions",
            &config.permissions.directives,
            validate_permissions_value,
        ),
        ("audit", &config.audit.directives, accept_any_value),
        ("mac", &config.mac.directives, accept_any_value),
        ("services", &config.services.directives, accept_any_value),
        ("updates", &config.updates.directives, accept_any_value),
    ] {
        validate_plugin_directives(section, directives, plugin_validator, &mut errors);
    }

    errors.extend(misplaced_password_policies(config));

    for key in unknown_exclusion_frameworks(config) {
        warn!(
            "[compliance.not_applicable.{key}] names no known framework, so every \
             exclusion under it applies to nothing. Accepted: {}",
            ComplianceFramework::ALL
                .iter()
                .map(|framework| framework.id())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(HardeningError::Config(format!(
            "Invalid config directive values:\n  - {}",
            errors.join("\n  - ")
        )))
    }
}

/// A `password_policy` set in a section other than `[pam]`, one error each.
///
/// Every section shares one struct, so the key parses anywhere, and only the PAM
/// plugin reads it. Under `[ssh]` it would load cleanly and do nothing, and an
/// operator who put it there believing they had chosen a policy would get the
/// default one with no word said. Refused rather than warned, unlike an unknown
/// exclusion framework: the cost of the misreading is a password policy the
/// operator did not choose, not merely a score that did not move.
fn misplaced_password_policies(config: &HardenerConfig) -> Vec<String> {
    [
        ("ssh", &config.ssh),
        ("kernel", &config.kernel),
        ("firewall", &config.firewall),
        ("audit", &config.audit),
        ("mac", &config.mac),
        ("permissions", &config.permissions),
        ("services", &config.services),
        ("updates", &config.updates),
    ]
    .into_iter()
    .filter(|(_, plugin)| plugin.password_policy.is_some())
    .map(|(section, _)| {
        format!(
            "[{section}] password_policy: only [pam] has a password policy, so this setting \
             would have no effect here; move it under [pam]"
        )
    })
    .collect()
}

/// `[compliance.not_applicable]` keys that name no framework this tool knows.
///
/// `ReportGenerator` resolves every key through `ComplianceFramework::from_id`
/// and drops the ones that do not resolve, so a misspelt `iso270001` excludes
/// nothing and the score it was written to raise stays exactly where it was.
/// That is the safe direction, and it is precisely why nothing ever reported
/// it: the operator sees a report that looks like the one they asked to change.
///
/// Warned rather than refused. A key naming a framework a later version adds
/// would otherwise stop this version loading the file at all, and the failure
/// mode being warned about costs an unraised score rather than a weakened host.
/// The return type is a list rather than a log call so the decision can be
/// tested without capturing a subscriber.
fn unknown_exclusion_frameworks(config: &HardenerConfig) -> Vec<&str> {
    let mut unknown: Vec<&str> = config
        .compliance
        .not_applicable
        .keys()
        .filter(|key| ComplianceFramework::from_id(key).is_none())
        .map(String::as_str)
        .collect();
    // Hash order is not an order. Two runs of the same config log the same
    // lines, and the test can assert a whole list rather than whichever key the
    // map happened to yield first.
    unknown.sort_unstable();
    unknown
}

/// Iterates a plugin's directives map and applies both universal and
/// plugin-specific validation.
fn validate_plugin_directives(
    section: &str,
    directives: &std::collections::HashMap<String, String>,
    plugin_validator: ValueValidator,
    errors: &mut Vec<String>,
) {
    for (key, value) in directives {
        if let Err(reason) = validate_directive_key(section, key) {
            errors.push(format!("[{section}.directives] {key}: {reason}"));
            continue;
        }
        if let Err(reason) = check_universal(value) {
            errors.push(format!("[{section}.directives] {key}: {reason}"));
        } else if let Err(reason) = plugin_validator(key, value) {
            errors.push(format!("[{section}.directives] {key}: {reason}"));
        }
    }
}

/// The audit, mac, services and updates plugins declare no directive value format of
/// their own, so the universal checks are the whole of their validation. This
/// says that deliberately, where their omission from the table said nothing.
fn accept_any_value(_key: &str, _value: &str) -> std::result::Result<(), String> {
    Ok(())
}

/// Universal check: no shell metacharacters, no control characters.
fn check_universal(value: &str) -> std::result::Result<(), String> {
    if let Some(bad) = value.chars().find(|c| SHELL_METACHARACTERS.contains(c)) {
        let label = match bad {
            '\n' => "newline".to_string(),
            '\r' => "carriage return".to_string(),
            '\0' => "null byte".to_string(),
            c => format!("'{c}'"),
        };
        return Err(format!("contains forbidden character {label}"));
    }
    Ok(())
}

/// Validates directive keys for safe characters. Prevents path traversal
/// via sysctl `.replace('.', "/")` in the kernel plugin.
pub fn validate_directive_key(plugin_id: &str, key: &str) -> std::result::Result<(), String> {
    if key.is_empty() || key.len() > 128 {
        return Err(format!("directive key too long or empty: '{key}'"));
    }
    if !key
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' || c == '/')
    {
        return Err(format!(
            "directive key for '{plugin_id}' contains invalid characters: '{key}'"
        ));
    }
    if key.contains("..") {
        return Err(format!("directive key contains '..': '{key}'"));
    }
    Ok(())
}

// ── Per-plugin validators ──────────────────────────────────────────

/// Kernel: sysctl values must be numeric (possibly space-separated for multi-value params).
fn validate_kernel_value(_key: &str, value: &str) -> std::result::Result<(), String> {
    // Sysctl values can be single integers or space-separated integers
    // (e.g., "0 0 0" for net.ipv4.tcp_rmem)
    if !value.is_empty()
        && value
            .split_whitespace()
            .all(|token| token.parse::<i64>().is_ok())
    {
        Ok(())
    } else {
        Err(format!("expected numeric sysctl value, got '{value}'"))
    }
}

/// The `AuthenticationMethods` values `[ssh.directives]` accepts, which are
/// the second factors the ssh plugin knows how to apply safely (#185).
///
/// Both ask for a key first and the account password through PAM after it.
/// The second spelling pins the prompt to PAM's keyboard-interactive device,
/// which is the only one sshd has on Linux, so the two behave alike. Anything
/// else is refused at load time rather than written: `publickey,password`
/// needs `PasswordAuthentication yes`, which the baseline holds at `no`, and a
/// list the plugin cannot judge is one it cannot keep anyone logged in under.
///
/// One definition, read by this validator and by the plugin that applies it.
pub const SSH_SECOND_FACTOR_POLICIES: &[&str] = &[
    "publickey,keyboard-interactive",
    "publickey,keyboard-interactive:pam",
];

/// SSH: single-line, no whitespace-only, reasonable length.
fn validate_ssh_value(key: &str, value: &str) -> std::result::Result<(), String> {
    if value.is_empty() {
        return Err("empty value".to_string());
    }
    if value.len() > 256 {
        return Err(format!("value too long ({} chars, max 256)", value.len()));
    }
    if key == "AuthenticationMethods" && !SSH_SECOND_FACTOR_POLICIES.contains(&value) {
        return Err(format!(
            "'{value}' is not a second factor this tool can apply; accepted: {}",
            SSH_SECOND_FACTOR_POLICIES.join(", ")
        ));
    }
    Ok(())
}

/// Firewall: compound keys `<rule_id>.<field>`: validate by field.
fn validate_firewall_value(key: &str, value: &str) -> std::result::Result<(), String> {
    let field = key.rsplit('.').next().unwrap_or(key);
    match field {
        "port" => {
            // Single port or range: "22" or "1024-65535"
            if value.split('-').all(|p| p.parse::<u16>().is_ok()) && value.split('-').count() <= 2 {
                Ok(())
            } else {
                Err(format!("expected port or port range, got '{value}'"))
            }
        }
        "protocol" => {
            if matches!(value, "tcp" | "udp" | "any") {
                Ok(())
            } else {
                Err(format!("expected tcp|udp|any, got '{value}'"))
            }
        }
        "action" => {
            if matches!(value, "accept" | "drop" | "reject") {
                Ok(())
            } else {
                Err(format!("expected accept|drop|reject, got '{value}'"))
            }
        }
        "source" => {
            // IP address or CIDR: basic structural check
            if value
                .chars()
                .all(|c| c.is_ascii_digit() || c == '.' || c == '/' || c == ':')
            {
                Ok(())
            } else {
                Err(format!("expected IP/CIDR, got '{value}'"))
            }
        }
        _ => Ok(()),
    }
}

/// PAM: numeric values for password/login directives.
fn validate_pam_value(_key: &str, value: &str) -> std::result::Result<(), String> {
    if value.is_empty() {
        return Err("empty value".to_string());
    }
    // PAM values are either integers or simple tokens (e.g., "sha512")
    if value.parse::<i64>().is_ok() {
        return Ok(());
    }
    // Allow single alphanumeric tokens (e.g., hash algorithm names)
    if value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Ok(());
    }
    Err(format!(
        "expected numeric or single-token value, got '{value}'"
    ))
}

/// Permissions: octal mode string like "700", "0755".
/// Rejects special bits (SUID/SGID/sticky), world-writable, and zero modes.
fn validate_permissions_value(_key: &str, value: &str) -> std::result::Result<(), String> {
    if value.len() < 3 || value.len() > 4 {
        return Err(format!("expected 3-4 digit octal mode, got '{value}'"));
    }
    if !value.chars().all(|c| ('0'..='7').contains(&c)) {
        return Err(format!("expected octal digits (0-7), got '{value}'"));
    }
    let mode =
        u32::from_str_radix(value, 8).map_err(|_| format!("invalid octal mode: '{value}'"))?;
    if mode & 0o7000 != 0 {
        return Err(format!(
            "special bits (SUID/SGID/sticky) not allowed: '{value}'"
        ));
    }
    if mode & 0o002 != 0 {
        return Err(format!("world-writable mode not allowed: '{value}'"));
    }
    if mode == 0 {
        return Err(format!("zero permissions not allowed: '{value}'"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
