//! Execution context for hardening operations.
//!
//! Provides the executor, state management and audit logging that plugins
//! use during their lifecycle.

use crate::executor::{SystemExecutor, local::LocalExecutor};
use hardener_common::{error::Result, types::PluginId};
use hardener_state::{AuditLogger, CheckpointManager};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, RwLock};

/// Execution context provided to plugins.
///
/// Carries the executor, state management for rollback, and audit logging.
pub struct Context {
    /// Audit log for tracking all operations.
    audit_log: Arc<RwLock<Vec<PluginAuditEntry>>>,
    /// Audit log manager
    audit_logger: Option<Arc<AuditLogger>>,
    /// Checkpoint manager for creating and restoring system state snapshots.
    /// A scan and a dry run need none. An apply without one is refused.
    checkpoint_manager: Option<Arc<CheckpointManager>>,
    /// System executor for file and command operations.
    executor: Arc<dyn SystemExecutor>,
}

/// Plugin audit log entry for tracking plugin operations in context.
///
/// Records plugin operations for in-memory tracking during execution.
/// For persistent tamper-evident auditing, see hardener_state::audit::AuditEntry.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PluginAuditEntry {
    /// Timestamp when the operation occurred (Unix timestamp in seconds).
    pub entry_timestamp: u64,
    /// Plugin that performed the operation.
    pub entry_plugin_id: PluginId,
    /// Type of operation (scan, apply, rollback).
    pub entry_operation: AuditOperation,
    /// Description of what was done.
    pub entry_description: String,
    /// Whether the operation succeeded.
    pub entry_success: bool,
    /// Optional error message if operation failed.
    pub entry_error: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum AuditOperation {
    /// System scan operation.
    Scan,
    /// Apply hardening changes.
    Apply,
    /// Rollback to previous state.
    Rollback,
    /// Configuration validation.
    Validate,
}

impl PluginAuditEntry {
    /// Creates a new audit entry with the current timestamp.
    pub fn new(
        plugin_id: impl Into<String>,
        operation: AuditOperation,
        description: impl Into<String>,
        success: bool,
    ) -> PluginAuditEntry {
        Self {
            entry_timestamp: Self::current_timestamp(),
            entry_plugin_id: PluginId::from(plugin_id.into()),
            entry_operation: operation,
            entry_description: description.into(),
            entry_success: success,
            entry_error: None,
        }
    }

    /// Creates a new audit entry with an error.
    pub fn with_error(
        plugin_id: impl Into<PluginId>,
        operation: AuditOperation,
        description: impl Into<String>,
        error: impl Into<String>,
    ) -> PluginAuditEntry {
        Self {
            entry_timestamp: Self::current_timestamp(),
            entry_plugin_id: plugin_id.into(),
            entry_operation: operation,
            entry_description: description.into(),
            entry_success: false,
            entry_error: Some(error.into()),
        }
    }

    /// Gets the current Unix timestamp in seconds.
    fn current_timestamp() -> u64 {
        use std::time::{SystemTime, UNIX_EPOCH};

        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
}

impl Default for Context {
    fn default() -> Self {
        Self::new()
    }
}

impl Context {
    /// Creates a new Context that runs on the local host.
    ///
    /// This will be used during normal operations.
    pub fn new() -> Context {
        Self::with_executor(Arc::new(LocalExecutor::new()))
    }

    pub fn with_executor(executor: Arc<dyn SystemExecutor>) -> Context {
        Self {
            audit_log: Arc::new(RwLock::new(Vec::new())),
            audit_logger: None,
            checkpoint_manager: None,
            executor,
        }
    }

    /// Creates a new Context with a checkpoint manager.
    ///
    /// Use this for an apply, which is refused without a checkpoint manager.
    pub fn with_checkpoint_manager(checkpoint_manager: CheckpointManager) -> Context {
        let mut ctx = Self::new();
        ctx.checkpoint_manager = Some(Arc::new(checkpoint_manager));
        ctx
    }

    /// Creates a new Context with both a custom executor and checkpoint manager.
    ///
    /// Use this for an apply on another executor, such as a remote host.
    pub fn with_executor_and_checkpoint(
        executor: Arc<dyn SystemExecutor>,
        checkpoint_manager: CheckpointManager,
    ) -> Context {
        let mut ctx = Self::with_executor(executor);
        ctx.checkpoint_manager = Some(Arc::new(checkpoint_manager));
        ctx
    }

    /// Sets the checkpoint manager for this context.
    pub fn set_checkpoint_manager(&mut self, checkpoint_manager: CheckpointManager) {
        self.checkpoint_manager = Some(Arc::new(checkpoint_manager));
    }

    /// Sets the persistent audit logger for this context.
    pub fn set_audit_logger(&mut self, logger: AuditLogger) {
        self.audit_logger = Some(Arc::new(logger));
    }

    /// Returns a reference to the persistent audit logger, if available.
    pub fn audit_logger(&self) -> Option<&Arc<AuditLogger>> {
        self.audit_logger.as_ref()
    }

    /// Returns a reference to the checkpoint manager, if available.
    pub fn checkpoint_manager(&self) -> Option<&Arc<CheckpointManager>> {
        self.checkpoint_manager.as_ref()
    }

    /// Logs an audit entry for tracking operations.
    ///
    /// # Errors
    /// Returns an error if the audit log lock is poisoned.
    pub fn log_audit(&self, entry: PluginAuditEntry) -> Result<()> {
        let mut log = self.audit_log.write().map_err(|e| {
            hardener_common::error::HardeningError::State(format!(
                "Failed to get audit log lock: {}",
                e
            ))
        })?;

        log.push(entry);
        Ok(())
    }

    /// Returns a reference to the system executor.
    pub fn executor(&self) -> &Arc<dyn SystemExecutor> {
        &self.executor
    }
}

#[cfg(test)]
mod tests;
