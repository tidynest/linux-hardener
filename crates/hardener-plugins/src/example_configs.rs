#![cfg(test)]
//
// This file is test support and nothing else. The attribute says so on the
// file's own terms, because several validators decide test context by looking
// for `cfg(test)` in the file they are reading.

//! The example configuration files under `docs/examples`, read the way an
//! operator reads them.
//!
//! An example nobody loads goes stale without a sound: the packaged
//! `config.toml.example` named a password policy the code had renamed, and
//! nothing reported it. Each plugin's tests check its own section of these
//! files through here, against its own baseline table.

use hardener_core::{ConfigLoader, HardenerConfig, PluginConfig};
use std::path::PathBuf;

/// Loads `docs/examples/<name>` through the loader `--config` uses, so the
/// file passes the same parsing and validation it meets on a real host. The
/// system and user files are skipped, so the machine running the tests
/// contributes nothing.
pub(crate) fn load(name: &str) -> HardenerConfig {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/examples")
        .join(name);
    ConfigLoader::new()
        .skip_defaults()
        .with_cli_config(path.clone())
        .load()
        .unwrap_or_else(|e| panic!("{} does not load: {e}", path.display()))
}

/// Asserts that every directive in `section` is one the plugin has, and that
/// it survives the tighten-only clamp as something other than the baseline.
///
/// `baseline_and_target` answers, for a directive name, the plugin's baseline
/// and the target it resolves with this section applied, or `None` for a name
/// the plugin does not manage. A directive that equals the baseline, or that
/// the clamp throws away as a loosening, would sit in an example file and do
/// nothing, which is the failure this is here to catch.
pub(crate) fn assert_directives_tighten(
    section: &PluginConfig,
    baseline_and_target: impl Fn(&str) -> Option<(&'static str, String)>,
) {
    assert!(
        !section.directives.is_empty(),
        "the example sets no directive in this section, so the test checks nothing"
    );
    for (name, value) in &section.directives {
        let (baseline, target) = baseline_and_target(name)
            .unwrap_or_else(|| panic!("{name} is not a directive this plugin manages"));
        assert_ne!(value, baseline, "{name} repeats the baseline");
        assert_eq!(
            &target, value,
            "{name} = {value} does not tighten the baseline {baseline}, so it is ignored"
        );
    }
}
