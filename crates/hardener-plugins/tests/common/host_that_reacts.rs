//! A mock host that changes while an apply runs.
//!
//! Its own file rather than part of `mod.rs`, because every suite that says
//! `mod common;` compiles all of that one, and a suite that never uses this
//! would fail on dead code. A suite takes it with a `#[path]` attribute.

use anyhow::Context as _;
use hardener_core::{CommandOutput, FileMetadata, MockExecutor, SystemExecutor};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

/// A mock host on which a command that succeeded changes what the host
/// answers afterwards.
///
/// A plain `MockExecutor` answers every question from a registry no command
/// ever touches, so it cannot tell "asked before the command" from "asked
/// after it", and a test about that order passes either way. What a command
/// changes is the test's to say, through `react`: a `mkdir` that creates a
/// directory, or an `augenrules --load` that puts rules in the kernel (#211).
pub struct HostThatReacts {
    pub inner: Arc<MockExecutor>,
    /// Called after each command that exited 0, with the host to change.
    pub react: fn(&MockExecutor, &str, &[&str]),
}

#[async_trait::async_trait]
impl SystemExecutor for HostThatReacts {
    fn description(&self) -> String {
        self.inner.description()
    }

    fn is_remote(&self) -> bool {
        self.inner.is_remote()
    }

    /// Adds the context layer the local executor adds, which the mock's own
    /// errors lack, so a test can tell whether a report keeps the cause.
    async fn read_file(&self, path: &Path) -> anyhow::Result<String> {
        self.inner
            .read_file(path)
            .await
            .with_context(|| format!("Failed to read file {}", path.display()))
    }

    async fn read_file_optional(&self, path: &Path) -> anyhow::Result<Option<String>> {
        self.inner.read_file_optional(path).await
    }

    async fn write_file(&self, path: &Path, content: &str) -> anyhow::Result<()> {
        self.inner.write_file(path, content).await
    }

    async fn path_exists(&self, path: &Path) -> anyhow::Result<bool> {
        self.inner.path_exists(path).await
    }

    /// Delegated rather than inherited, like the mock's own override: the
    /// provided body shells out to `readlink`, which no fixture registers.
    async fn read_link(&self, path: &Path) -> anyhow::Result<Option<String>> {
        self.inner.read_link(path).await
    }

    /// Delegated for the same reason as `read_link` above, and it has to be
    /// listed separately: a wrapper that forwards one and inherits the other
    /// runs a command no fixture registered, and fails for a reason that names
    /// neither the test nor the wrapper.
    async fn link_target_as_writer(&self, path: &Path) -> anyhow::Result<Option<PathBuf>> {
        self.inner.link_target_as_writer(path).await
    }

    async fn file_metadata(&self, path: &Path) -> anyhow::Result<FileMetadata> {
        self.inner.file_metadata(path).await
    }

    async fn read_dir(&self, path: &Path) -> anyhow::Result<Vec<PathBuf>> {
        self.inner.read_dir(path).await
    }

    /// Delegated for the same reason: the provided body probes through `sh`,
    /// which the fixtures answer with `with_command_exists` instead.
    async fn command_exists(&self, program: &str) -> anyhow::Result<bool> {
        self.inner.command_exists(program).await
    }

    async fn execute_command(&self, program: &str, args: &[&str]) -> anyhow::Result<CommandOutput> {
        let output = self.inner.execute_command(program, args).await?;
        if output.success() {
            (self.react)(&self.inner, program, args);
        }
        Ok(output)
    }
}
