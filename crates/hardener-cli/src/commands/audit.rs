//! Audit log commands: `hardener audit verify`.

use std::path::PathBuf;

use anyhow::{Result, anyhow, bail};
use hardener_core::config_write::audit_log_path;
use hardener_state::AuditLogger;

use crate::cli::OutputFormat;
use crate::output;

/// Walks the hash chain of `path`, or of this user's own log, and fails when
/// it does not hold.
///
/// The path is resolved without opening a logger, so verifying on a host that
/// never wrote a log reports the missing file and creates nothing. A broken
/// chain is an error and not only a printed line, so a script can act on the
/// exit status.
pub async fn verify(path: Option<PathBuf>, format: OutputFormat) -> Result<()> {
    let path = path.unwrap_or_else(audit_log_path);
    let report = AuditLogger::verify_chain(&path.to_string_lossy())
        .await
        .map_err(|e| anyhow!("cannot read audit log {}: {e}", path.display()))?;

    output::audit_chain(&format, &path, &report);

    match &report.first_break {
        None => Ok(()),
        Some(found) => bail!(
            "the audit log {} does not verify from line {}",
            path.display(),
            found.line
        ),
    }
}

#[cfg(test)]
mod tests;
