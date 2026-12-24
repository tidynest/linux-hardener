//! File operation utilities following CODE_PATTERNS.md best practices.
//!
//! This module provides safe file operations with atomic writes and backup support.

use crate::error::Result;
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use tracing::warn;

/// The mode given to a file this tool creates, as against one it rewrites.
///
/// A rewritten file keeps its own mode; only a file that did not exist needs
/// one chosen for it, and the choice cannot be left to the temporary file the
/// content is staged in. `NamedTempFile` creates 0600 so a partly written file
/// is never readable, which is correct for a temporary file and wrong for the
/// configuration file it becomes: at 0600 the ordinary-user tools that read
/// these files cannot, and fall back to their built-in defaults without saying
/// so. That is how this tool's `/etc/security/pwquality.conf` came to sit at
/// 0600 against the vendor's 0644 on openSUSE.
///
/// 0644 is not a guess. It is what every distribution ships these files as,
/// what a remote write through `SshExecutor` already produces (it pipes through
/// `tee`, so the file lands 0644 under the standard umask), and therefore the
/// only value that makes a local apply and a remote apply agree.
///
/// It is deliberately not umask-derived. A hardening tool whose output depends
/// on the shell it was launched from cannot be reasoned about, and under a
/// loose umask an inherited mode would be group writable.
const CREATED_FILE_MODE: u32 = 0o644;

/// Updates a file atomically using a temporary file and atomic rename.
///
/// This function ensures that:
/// 1. The file content is written to a temporary file in the same directory
/// 2. The temporary file is synced to disk
/// 3. The temporary file is atomically renamed to the target path
///
/// This prevents partial writes and ensures the file is either fully updated or not changed at all.
///
/// # Arguments
/// * `path` - The path to the file to update
/// * `content` - The new file content
///
/// # Returns
/// `Ok(())` on success, or an error if the operation fails
///
/// # Example
/// ```ignore
/// update_file_atomically(Path::new("/etc/ssh/sshd_config"), "PermitRootLogin no\n")?;
/// ```
pub fn update_file_atomically(path: &Path, content: &str) -> Result<()> {
    use std::fs;

    let dir = path.parent().ok_or_else(|| {
        crate::error::HardeningError::Plugin(format!(
            "No parent directory for path: {}",
            path.display()
        ))
    })?;

    // Capture original permissions before overwriting. Only a genuinely
    // missing file has none to restore; folding every other stat failure into
    // that case left the rewritten file wearing the temp file's mode instead
    // of the original's, with no error and no log line. This runs before the
    // temp file is created, so refusing here leaves the target untouched.
    let original_permissions = match fs::metadata(path) {
        Ok(metadata) => Some(metadata.permissions()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(crate::error::HardeningError::Plugin(format!(
                "Refusing to rewrite {}: its current permissions could not be read ({}), \
                 and rewriting it would silently change them",
                path.display(),
                e
            )));
        }
    };

    // Create temp file in same directory (same filesystem) for atomic rename
    let mut temp = NamedTempFile::new_in(dir).map_err(|e| {
        crate::error::HardeningError::Plugin(format!("Failed to create temporary file: {}", e))
    })?;

    // Write content
    temp.write_all(content.as_bytes()).map_err(|e| {
        crate::error::HardeningError::Plugin(format!("Failed to write to temporary file: {}", e))
    })?;

    // A file being created has no original mode to put back, and the temporary
    // file it is about to become is 0600: right for a temporary file, wrong for
    // the configuration file it turns into. Set before the rename rather than
    // after, so the target never exists at the temporary file's mode.
    if original_permissions.is_none() {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(CREATED_FILE_MODE))
            .map_err(|e| {
                crate::error::HardeningError::Plugin(format!(
                    "Failed to set the mode of the file being created at {}: {}",
                    path.display(),
                    e
                ))
            })?;
    }

    // Sync to disk before making visible
    temp.as_file().sync_all().map_err(|e| {
        crate::error::HardeningError::Plugin(format!("Failed to sync temporary file: {}", e))
    })?;

    // Atomic rename
    temp.persist(path).map_err(|e| {
        crate::error::HardeningError::Plugin(format!(
            "Failed to persist temporary file to {}: {}",
            path.display(),
            e
        ))
    })?;

    // Restore original permissions (persist() replaces the inode, losing them)
    if let Some(perms) = original_permissions {
        fs::set_permissions(path, perms).map_err(|e| {
            crate::error::HardeningError::Plugin(format!(
                "Failed to restore permissions on {}: {}",
                path.display(),
                e
            ))
        })?;
    }

    Ok(())
}

/// Reads a configuration file with standardised error handling.
///
/// # Arguments
/// * `path` - Path to the configuration file
///
/// # Returns
/// File contents as String, or HardeningError on failure
pub fn read_config_file(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).map_err(|e| {
        crate::error::HardeningError::Plugin(format!("Failed to read {}: {}", path.display(), e))
    })
}

/// Reads a configuration file, returning None if it doesn't exist.
///
/// Useful for optional config files that may not be present on all systems.
pub fn read_config_file_optional(path: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(content) => Ok(Some(content)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(crate::error::HardeningError::Plugin(format!(
            "Failed to read {}: {}",
            path.display(),
            e
        ))),
    }
}

/// Configuration file format for parsing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigFormat {
    /// Space-separated: `Key Value` (e.g., SSH config).
    SpaceSeparated,
    /// Key-Value with equals: `Key = Value` or `Key=Value` (e.g., PAM-config).
    KeyValue,
    /// Auto-detected format (tries both).
    Auto,
}

/// The part of an sshd_config that applies to every connection: everything
/// above the first live `Match` line.
///
/// A directive inside a `Match` block applies only to connections the block
/// selects, so reading one and presenting it as the host's setting is a false
/// pass. `Match Address 10.0.0.0/8` followed by `PermitRootLogin no` says
/// nothing about root login from anywhere else, yet a whole-file read returns
/// `no` and the caller concludes the host is hardened. Worse, apply then sees
/// the target value already in place, writes nothing, and records no change at
/// all, leaving the real global directive at sshd's compiled default.
///
/// The writer already stops at the same boundary. This is its counterpart, so
/// the two agree on what "global" means rather than each deciding separately.
///
/// A commented `Match` opens no block and does not stop anything.
pub fn global_scope(content: &str) -> &str {
    let mut offset = 0;
    for line in content.split_inclusive('\n') {
        let trimmed = line.trim();
        if !trimmed.starts_with('#') {
            let (first, _) = split_directive(trimmed);
            if first.eq_ignore_ascii_case(MATCH_KEYWORD) {
                return &content[..offset];
            }
        }
        offset += line.len();
    }
    content
}

/// Parses a configuration directive value from file content.
///
/// The first definition wins, as it does in sshd. A file whose consumer keeps
/// the last is read with [`parse_last_config_value`].
///
/// Reads the whole content. For sshd_config, where a `Match` block scopes the
/// lines below it to particular connections, wrap the input in
/// [`global_scope`] before calling this.
///
/// # Arguments
/// * `content` - The file content to search
/// * `directive_name` - The directive/key to find
/// * `format` - The config file format
/// * `case_sensitive` - Whether directive names are case-sensitive
///
/// # Returns
/// The value if found, None otherwise
pub fn parse_config_value(
    content: &str,
    directive_name: &str,
    format: ConfigFormat,
    case_sensitive: bool,
) -> Option<String> {
    let first = |format| config_values(content, directive_name, format, case_sensitive).next();
    match format {
        // Try key-value first (it also accepts "key value" with no "="), then
        // fall back to space-separated. Trying space-separated first would
        // split "key = value" into ["key", "="], returning the literal "=" as
        // the value.
        ConfigFormat::Auto => {
            first(ConfigFormat::KeyValue).or_else(|| first(ConfigFormat::SpaceSeparated))
        }
        _ => first(format),
    }
    .map(str::to_string)
}

/// Parses a directive's value the way a reader that overwrites on every line
/// does: The **last** definition wins.
///
/// [`parse_config_value`] returns the first, which is right for sshd and wrong
/// for a file whose consumer keeps going: A compliant line with a weaker one
/// below it reads as a pass while the host enforces the weaker value. Which
/// reader fits is a fact about the consumer, not the file's syntax:
///
/// - `pwquality.conf` through libpwquality (`set_name_value`) keeps the last,
///   and compares names with `strcasecmp`, so read it without regard to case.
/// - `faillock.conf` through `pam_faillock` keeps the last, and compares names
///   with `strcmp`. The man page does not say so; `set_conf_opt` in Linux-PAM
///   1.7.4 stores each line it reads over the one before.
/// - `pwhistory.conf` through `pam_pwhistory`, and `login.defs` through
///   `pam_unix`, keep the **first**, so neither may be read with this: See
///   [`parse_pam_search_key`].
/// - `login.defs` through shadow keeps either, depending on the build, and has
///   a syntax of its own: See [`login_defs_definitions`].
///
/// A line holding the key and no value is not a definition and does not hide
/// one above it. `Auto` is decided line by line, so an earlier `key = value`
/// cannot win over a later `key value`.
pub fn parse_last_config_value(
    content: &str,
    directive_name: &str,
    format: ConfigFormat,
    case_sensitive: bool,
) -> Option<String> {
    config_values(content, directive_name, format, case_sensitive)
        .filter(|value| !value.is_empty())
        .last()
        .map(str::to_string)
}

/// What the value of an entry says once libeconf has added the line below to it.
const JOINED: &str = " joined with the line below";

/// The value `login.defs` gives `name` in each of the two ways it is read: By
/// libeconf, and then by the reader shadow has of its own. `None` where that
/// reader finds no definition.
///
/// The file cannot tell which one the host uses, so a caller judges both:
///
/// - shadow and Linux-PAM built with libeconf, as on Fedora, RHEL 10 and
///   openSUSE, look each key up and get the **first** definition. A line with
///   no space or tab, directly below an entry, becomes part of that entry's
///   value. `PASS_MAX_DAYS 90` above `UMASK=022` then holds no number, and the
///   value given here says that it is joined. A name alone on its line is a
///   definition with no value, given here as an empty string. Read from
///   libeconf 0.5.2 and 0.7.9.
/// - `def_load` in shadow 4.13, 4.17.4 and 4.20.0 without libeconf keeps the
///   **last**.
///
/// Both take `NAME VALUE` only: The name ends at a space or a tab and nowhere
/// else, and is compared with case. So `NAME=90` does not define `NAME`, and
/// `NAME = 90` gives it the value `= 90`, which no reader can use.
///
/// Linux-PAM built without libeconf reads the file in a third way: See
/// [`parse_pam_search_key`].
pub fn login_defs_definitions(content: &str, name: &str) -> [Option<String>; 2] {
    [
        libeconf_definition(content, name),
        def_load_definition(content, name),
    ]
}

/// `name` as libeconf looks it up with a space and a tab as the delimiters.
fn libeconf_definition(content: &str, name: &str) -> Option<String> {
    let mut lines = content.split('\n').peekable();
    let mut below_entry = false;
    while let Some(line) = lines.next() {
        if below_entry && joins_entry_above(line) {
            continue;
        }
        let live = before_comment(line).trim();
        below_entry = !live.is_empty();
        let (key, value) = live.split_once([' ', '\t']).unwrap_or((live, ""));
        if key != name {
            continue;
        }
        let value = value.trim();
        let value = value
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
            .unwrap_or(value);
        let joined = !value.is_empty() && lines.peek().is_some_and(|next| joins_entry_above(next));
        return Some(format!("{value}{}", if joined { JOINED } else { "" }));
    }
    None
}

/// `name` as shadow's own `def_load` stores it: The value is the rest of the
/// line, up to a double quote that closes it, and a `#` in it is part of it.
fn def_load_definition(content: &str, name: &str) -> Option<String> {
    content.lines().rev().find_map(|line| {
        let (key, rest) = line.trim().split_once([' ', '\t'])?;
        let value = rest.trim_start_matches([' ', '\t', '"']);
        (key == name).then(|| value.split('"').next().unwrap_or_default().to_string())
    })
}

/// Whether libeconf adds `line` to the entry directly above it. A line of
/// spaces, or an indented comment, is joined too.
fn joins_entry_above(line: &str) -> bool {
    let live = before_comment(line.strip_suffix('\n').unwrap_or(line));
    !live.is_empty() && !live.trim_start().contains([' ', '\t'])
}

/// The part of `line` in front of a `#`.
fn before_comment(line: &str) -> &str {
    line.split('#').next().unwrap_or_default()
}

/// A number the way shadow reads one from `login.defs`: By C's rule for a
/// constant, so `0x` starts a hexadecimal number and any other leading zero an
/// octal one. `None` where shadow rejects the value and uses its default.
///
/// The range is that of a C `long`, which is what shadow gives the
/// `SHA_CRYPT_` keys. For the others see [`login_defs_int`].
///
/// `090` is rejected at the 9, and `0100000` is 32768. Both `getlong` in shadow
/// 4.13 and `a2si` in 4.17.4 and 4.20.0 call `strtol` with base 0. `pam_unix`
/// reads the same file with base 10, so this is not for the values it takes.
pub fn login_defs_number(value: &str) -> Option<i64> {
    let digits = value.strip_prefix(['-', '+']).unwrap_or(value);
    let hex = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"));
    let (digits, radix) = if let Some(hex) = hex {
        (hex, 16)
    } else if digits.len() > 1 && digits.starts_with('0') {
        (digits, 8)
    } else {
        (digits, 10)
    };
    // `from_str_radix` would take a second sign here.
    if digits.starts_with(['-', '+']) {
        return None;
    }
    let number = i64::from_str_radix(digits, radix).ok()?;
    Some(if value.starts_with('-') {
        -number
    } else {
        number
    })
}

/// [`login_defs_number`] for a key shadow reads with `getdef_num`: The `PASS_`
/// ageing keys and `YESCRYPT_COST_FACTOR`. It rejects a number above `INT_MAX`
/// as well, so `PASS_MIN_DAYS 3000000000` sets no minimum age.
pub fn login_defs_int(value: &str) -> Option<i64> {
    login_defs_number(value).filter(|number| *number <= i64::from(i32::MAX))
}

/// Parses a key the way `pam_modutil_search_key` does, for the files Linux-PAM
/// modules read through it: `pwhistory.conf` on every build, and `login.defs`
/// as `pam_unix` sees it where Linux-PAM is built without libeconf.
///
/// It compares the key without regard to case and stops at the first line
/// naming it, even one with no value, which gives `Some("")`. A `#` starts a
/// comment anywhere on a line. Read from the installed Linux-PAM 1.7.4, which
/// is built without libeconf. A build with it, as on Fedora, RHEL 9 and 10 and
/// openSUSE, sends `/etc/login.defs` and no other file to libeconf instead, so
/// `pam_unix` gets the first value of [`login_defs_definitions`] there. Read
/// from Linux-PAM 1.5.1, 1.5.3 and 1.7.1.
///
/// The value is the rest of the line up to a comment, as libpam returns it, with
/// any white space at its end. That includes the carriage return of a CRLF line.
/// What the end means is up to the module: `pam_pwhistory` ignores it, while
/// `pam_unix` from Linux-PAM 1.6.0 on rejects a number with anything after it.
pub fn parse_pam_search_key(content: &str, key: &str) -> Option<String> {
    // Not `str::lines`, which would drop that carriage return.
    content.split('\n').find_map(|line| {
        let (name, rest) = split_directive(before_comment(line).trim_start());
        name.eq_ignore_ascii_case(key).then(|| {
            rest.trim_start_matches(|c: char| c.is_whitespace() || c == '=')
                .to_string()
        })
    })
}

/// The value of every live line that defines `directive_name`, in file order.
fn config_values<'a>(
    content: &'a str,
    directive_name: &str,
    format: ConfigFormat,
    case_sensitive: bool,
) -> impl Iterator<Item = &'a str> {
    content.lines().map(str::trim).filter_map(move |line| {
        // Skip comments and empty lines.
        //
        // This is defence in depth rather than the thing that stops a
        // commented-out directive being honoured, and mutation testing is what
        // established the difference: replacing the `||` with `&&` makes the
        // condition unsatisfiable, so nothing is skipped, and no test dies.
        // Nothing dies because a comment cannot match anyway. Both arms below
        // compare from the start of the trimmed line, so a comment's key is
        // `#PermitRootLogin` rather than `PermitRootLogin`, and an empty line's
        // key is empty; neither equals a directive name unless the caller asks
        // for one beginning with `#`, which nothing does.
        //
        // Keep the skip. It is what holds if `split_directive` ever learns to
        // strip a leading marker, and it is cheaper than parsing every comment
        // in the file.
        if line.is_empty() || line.starts_with('#') {
            return None;
        }
        value_on_line(line, directive_name, format, case_sensitive)
    })
}

/// The value `line` gives `directive_name`, or `None` when it defines
/// something else. `line` is trimmed and is not a comment.
fn value_on_line<'a>(
    line: &'a str,
    directive_name: &str,
    format: ConfigFormat,
    case_sensitive: bool,
) -> Option<&'a str> {
    match format {
        ConfigFormat::SpaceSeparated => {
            // The key boundary is shared with the writer: A directive the
            // writer rewrites in place must not read as unset here, or the
            // caller acts on a value the file does not hold. That gap is
            // what let a remote root apply "downgrade" an operator's
            // `PermitRootLogin=no` to `prohibit-password`.
            let (key, value_text) = split_directive(line);
            let matches = if case_sensitive {
                key == directive_name
            } else {
                key.eq_ignore_ascii_case(directive_name)
            };
            if matches {
                value_text.split_whitespace().next()
            } else {
                None
            }
        }
        ConfigFormat::KeyValue => {
            let rest = strip_prefix_with_case(line, directive_name, case_sensitive)?;
            // Test the text as it sits after the key. Trimming first destroys
            // the whitespace that separates a key from its value, which is
            // what made a space separated directive invisible to this arm.
            if let Some(value) = rest.trim_start().strip_prefix('=') {
                Some(value.trim())
            } else if rest.starts_with(char::is_whitespace) {
                rest.split_whitespace().next()
            } else {
                None
            }
        }
        // Key-value first, for the reason `parse_config_value` gives.
        ConfigFormat::Auto => [ConfigFormat::KeyValue, ConfigFormat::SpaceSeparated]
            .into_iter()
            .find_map(|format| value_on_line(line, directive_name, format, case_sensitive)),
    }
}

/// Splits a configuration line into its key and the text of its value.
///
/// `sshd_config(5)` and the `security/*.conf` files accept `Key=Value` as
/// readily as `Key Value`, so a key ends at whitespace or at `=`, whichever
/// comes first, and the separator is not part of the value. Splitting on
/// whitespace alone makes `deny=10` a single token that matches no directive:
/// the writer then leaves the operator's line in place and defines the key a
/// second time somewhere else, and the reader calls the directive unset. An
/// empty key means the line opens with a separator and defines nothing; empty
/// value text means the key stands alone, which is not a definition either.
pub fn split_directive(line: &str) -> (&str, &str) {
    let end = line
        .find(|c: char| c.is_whitespace() || c == '=')
        .unwrap_or(line.len());
    let (key, rest) = line.split_at(end);
    let rest = rest.trim_start();
    (key, rest.strip_prefix('=').map_or(rest, str::trim_start))
}

/// Strips `prefix` from `s`, comparing it with or without regard to case.
/// `None` when `s` does not begin with it under the chosen comparison.
///
/// The case-insensitive arm slices at `prefix.len()` bytes, which can land
/// inside a multi-byte character: content from a remote host is not
/// promised UTF-8 text with ASCII line starts, and a replacement character
/// from a lossy decode made that slice panic where no match existed. A
/// true match always ends on a char boundary - equal chars occupy equal
/// bytes - so a non-boundary index answers `None` and loses nothing.
fn strip_prefix_with_case<'a>(s: &'a str, prefix: &str, case_sensitive: bool) -> Option<&'a str> {
    if case_sensitive {
        s.strip_prefix(prefix)
    } else if s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
    {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

/// Whether a second definition of the same directive is meaningful in this
/// file.
///
/// `login.defs` takes one definition per key, so a second is stale and should
/// go. `sshd_config` scopes a repeated directive to its enclosing `Match`
/// block, so removing one would change which hosts a rule applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Duplicates {
    /// Leave every other definition where it is.
    Keep,
    /// Remove other uncommented definitions of this key.
    Remove,
}

/// The keyword that opens a conditional block in `sshd_config`, and so ends
/// the region [`set_config_directive`] treats as global.
///
/// Applied to every file the writer touches rather than being a caller opt-in.
/// The other four are flat: `login.defs(5)`, `pwquality.conf`,
/// `faillock.conf` and `pwhistory.conf` define no directive of this name and
/// have no block syntax at all, so the boundary can never fire in them. A
/// caller that could switch it off would only ever be able to switch off the
/// protection.
const MATCH_KEYWORD: &str = "Match";

/// Sets or updates a directive in configuration content.
///
/// Only the file's global region is considered: the text above the first live
/// `Match` line (see [`MATCH_KEYWORD`]). Within it, a live (uncommented)
/// definition is what the daemon reads, so it is always the line that gets
/// rewritten. A commented line naming the directive is only a target when the
/// region has no live definition at all, which is how a commented default gets
/// activated. If neither exists the directive is inserted just above the
/// boundary, or appended when the file has none.
///
/// # Arguments
/// * `content` - The current file content
/// * `directive_name` - The directive/key to set
/// * `value` - The value to set
/// * `format` - The config file format (affects output format)
/// * `case_sensitive` - Whether to match directive names case-sensitively
/// * `duplicates` - Whether a further live definition of the key is meaningful
///   in this file, or stale and safe to drop
///
/// # Returns
/// New content with the directive set, always newline-terminated, because
/// what a caller does with it is write it to a file and something else will
/// append to that file later.
pub fn set_config_directive(
    content: &str,
    directive_name: &str,
    value: &str,
    format: ConfigFormat,
    case_sensitive: bool,
    duplicates: Duplicates,
) -> String {
    lines_with_directive(
        content,
        directive_name,
        value,
        format,
        case_sensitive,
        duplicates,
    )
    .concat()
}

/// The lines of what [`set_config_directive`] returns, each with its
/// terminator. A removed definition leaves an empty string in its place, so a
/// caller can see which lines the removal brought together.
fn lines_with_directive(
    content: &str,
    directive_name: &str,
    value: &str,
    format: ConfigFormat,
    case_sensitive: bool,
    duplicates: Duplicates,
) -> Vec<String> {
    // Lines are split with their terminators attached rather than through
    // `str::lines`, which eats a `\r` sitting before a `\n`. Rebuilding
    // from stripped lines rewrote the ending of every line a CRLF file
    // held, and a run of bare `\r`s shrank by one byte per application, so
    // the writer kept changing a file whose directive was already correct
    // and reported the byte shuffle as a hardening change. Terminators are
    // whitespace, so the trimming the scan does below is unchanged; only
    // the rebuild differs, because each line now carries its own ending
    // through to the output. An empty content yields no lines rather than
    // one empty one, so appending to an absent file starts the directive
    // at byte zero instead of under a stray separator newline.
    let mut lines: Vec<String> = if content.is_empty() {
        Vec::new()
    } else {
        content.split_inclusive('\n').map(String::from).collect()
    };

    let new_line = match format {
        ConfigFormat::SpaceSeparated | ConfigFormat::Auto => {
            format!("{} {}", directive_name, value)
        }
        ConfigFormat::KeyValue => {
            format!("{} = {}", directive_name, value)
        }
    };

    let mut live: Option<usize> = None;
    let mut commented: Option<usize> = None;
    let mut extra: Vec<usize> = Vec::new();
    let mut boundary: Option<usize> = None;

    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let is_comment = trimmed.starts_with('#');
        let check_line = trimmed.trim_start_matches('#').trim();
        let (first, _) = split_directive(check_line);
        if first.is_empty() {
            continue;
        }
        // Everything below a live `Match` belongs to a conditional block and
        // is not a global setting. Without this stop, the writer would rewrite
        // a block scoped directive when that is the file's only live
        // occurrence, silently narrowing a host wide setting to whatever the
        // block matches while the global one stays at the daemon's compiled
        // default. That is a false pass, not a cosmetic issue: it is how
        // `PermitRootLogin no` ended up applying to one subnet while root
        // login stayed open everywhere else. Do not remove this.
        // A commented `Match` opens no block, so it does not stop anything.
        if !is_comment && first.eq_ignore_ascii_case(MATCH_KEYWORD) {
            boundary = Some(index);
            break;
        }
        let matches = if case_sensitive {
            first == directive_name
        } else {
            first.eq_ignore_ascii_case(directive_name)
        };
        if !matches {
            continue;
        }
        // A live directive is what the daemon reads, so it wins. A comment is
        // only a target when there is no live line to rewrite.
        if is_comment {
            commented.get_or_insert(index);
        } else if live.is_none() {
            live = Some(index);
        } else {
            extra.push(index);
        }
    }

    match (live.or(commented), boundary) {
        (Some(index), _) => {
            // The rewritten line keeps the terminator the original had: a
            // CRLF file must not lose its endings to a rewrite that is
            // about nothing but the value.
            let terminator = line_terminator(&lines[index]);
            lines[index] = format!("{new_line}{terminator}");
        }
        // Appending would drop the directive inside the trailing block, so
        // the new line takes the ending style of the line it lands above.
        (None, Some(index)) => {
            // The ending style of the line the directive is inserted above,
            // so a CRLF file stays uniformly CRLF. An unterminated boundary
            // line can only be the file's final line, and the inserted line
            // is not final: it takes a real newline rather than the
            // boundary's none. Without this the directive glued itself to
            // the Match line ("PermitRootLogin noMatch User deploy"), which
            // the round-trip assertion in the config_directives fuzz target
            // caught on the first run that had an accumulated corpus.
            let terminator = match line_terminator(&lines[index]) {
                "" => "\n",
                terminator => terminator,
            };
            lines.insert(index, format!("{new_line}{terminator}"));
        }
        (None, None) => {
            // The ending style of the line the directive is appended
            // after, so a CRLF file stays uniformly CRLF. An unterminated
            // final line contributes none: the separator below becomes its
            // ending and the final-terminator check closes the file.
            let terminator = lines.last().map_or_else(
                || "\n".to_string(),
                |line| line_terminator(line).to_string(),
            );
            if let Some(last) = lines.last_mut() {
                // The file's final line may be unterminated, and the
                // appended directive has to start on a line of its own.
                if !last.ends_with('\n') {
                    last.push('\n');
                }
            }
            lines.push(format!("{new_line}{terminator}"));
        }
    }

    // Only when the caller says a second definition cannot be meaningful.
    // Emptying a line rather than taking it out keeps every index valid.
    if duplicates == Duplicates::Remove {
        for index in extra {
            lines[index].clear();
        }
    }

    // `str::lines` used to discard the terminator and `join("\n")` did not
    // put one back, so every rewrite came back one byte short: not only an
    // appended directive, but a line rewritten where it already stood.
    // Whatever was appended to that file next landed on the last directive,
    // which is how an sshd_config ended in
    // `MACs ...umac-128-etm@openssh.comMaxAuthTries` and sshd refused to start.
    //
    // The callers concatenate rather than `join`, because every line already
    // carries the terminator it arrived with or was given: A join would add a
    // second newline after each one. A blank line at the end of the input
    // survives as a bare `\n` chunk, so `"a\n\n"` round-trips unchanged.
    // Only one terminator can be missing here - a final line
    // rewritten in place whose original had none - and the writer's output
    // is always newline-terminated, because what a caller does with it is
    // write it to a file and something else will append to that file later.
    if let Some(last) = lines.iter_mut().rfind(|line| !line.is_empty())
        && !last.ends_with('\n')
    {
        last.push('\n');
    }
    lines
}

/// Sets `name` to `value` in `login.defs` content and leaves one definition,
/// which every reader of the file takes: See [`login_defs_definitions`].
///
/// Where the write would let libeconf join a line to the entry above it, a
/// comment goes between the two. That is the line below the one written, and
/// also the line below a removed definition, which can be all that kept it away
/// from the entry of another key. An empty line would end the entry as well,
/// but it would not say why it is there.
///
/// The written line ends in a bare line feed even in a CRLF file, because
/// `pam_unix` counts the carriage return as part of the value: See
/// [`parse_pam_search_key`].
pub fn set_login_defs_directive(
    content: &str,
    name: &str,
    value: &str,
    case_sensitive: bool,
) -> String {
    let lines = lines_with_directive(
        content,
        name,
        value,
        ConfigFormat::SpaceSeparated,
        case_sensitive,
        Duplicates::Remove,
    );
    let written = format!("{name} {value}");
    let mut out = String::with_capacity(content.len() + written.len());
    // The name of the entry the next line could be joined to, and whether this
    // write is what put the two together.
    let mut above: Option<String> = None;
    let mut touched = false;
    for line in lines {
        if line.is_empty() {
            touched = true;
            continue;
        }
        if let Some(entry) = &above
            && joins_entry_above(&line)
        {
            if !touched {
                out.push_str(&line);
                continue;
            }
            out.push_str(&format!("# The line below is not part of {entry}\n"));
        }
        touched = line.trim() == written;
        let live = before_comment(&line).trim();
        above = (!live.is_empty()).then(|| split_directive(live).0.to_string());
        if touched {
            out.push_str(&written);
            out.push('\n');
        } else {
            out.push_str(&line);
        }
    }
    out
}

/// The terminator a `split_inclusive('\n')` line carries: CRLF, LF, or
/// nothing at all for a final line the file never terminated.
fn line_terminator(line: &str) -> &str {
    if line.ends_with("\r\n") {
        "\r\n"
    } else if line.ends_with('\n') {
        "\n"
    } else {
        ""
    }
}

/// Creates a timestamped backup of a file.
///
/// Creates backup at `path` - Path to the file to backup
///
/// # Returns
/// Path to the backup file,
pub fn create_timestamped_backup(path: &Path) -> Result<PathBuf> {
    use std::time::{SystemTime, UNIX_EPOCH};

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| {
            crate::error::HardeningError::Plugin(format!("Failed to get system time: {}", e))
        })?
        .as_secs();

    let backup_path = PathBuf::from(format!("{}.backup.{}", path.display(), timestamp));

    safe_copy_to_new(path, &backup_path)?;

    Ok(backup_path)
}

/// Creates a backup of a file before modification.
///
/// # Arguments
/// * `path` - The path to the file to backup
///
/// # Returns
/// `Ok(PathBuf)` with the backup file path on success, or an error
///
/// # Example
/// ```ignore
/// let backup_path = backup_file(Path::new("/etc/ssh/sshd_config"))?;
/// // ... modify original file ...
/// // If successful, optionally remove backup
/// ```
pub fn backup_file(path: &Path) -> Result<PathBuf> {
    let backup_path = path.with_extension("backup");
    safe_copy_to_new(path, &backup_path)?;
    Ok(backup_path)
}

/// Copies `src` to `dst`, refusing to overwrite or follow symlinks at the destination.
///
/// Uses `O_CREAT | O_EXCL` to atomically create the destination, preventing
/// symlink race attacks on predictable backup paths.
fn safe_copy_to_new(src: &Path, dst: &Path) -> Result<()> {
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Write};
    use std::os::unix::fs::OpenOptionsExt;

    // Reject if destination is an existing symlink or file
    if dst.exists() || dst.is_symlink() {
        return Err(crate::error::HardeningError::Plugin(format!(
            "Backup destination already exists: {}",
            dst.display()
        )));
    }

    let mut src_file = File::open(src).map_err(|e| {
        crate::error::HardeningError::Plugin(format!(
            "Failed to open source {}: {}",
            src.display(),
            e
        ))
    })?;

    // O_CREAT | O_EXCL: fails if path already exists (atomic, no symlink follow)
    let mut dst_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dst)
        .map_err(|e| {
            crate::error::HardeningError::Plugin(format!(
                "Failed to create backup {}: {}",
                dst.display(),
                e
            ))
        })?;

    let mut buf = Vec::new();
    src_file.read_to_end(&mut buf).map_err(|e| {
        crate::error::HardeningError::Plugin(format!("Failed to read {}: {}", src.display(), e))
    })?;

    dst_file.write_all(&buf).map_err(|e| {
        crate::error::HardeningError::Plugin(format!(
            "Failed to write backup {}: {}",
            dst.display(),
            e
        ))
    })?;

    Ok(())
}

/// Safely modifies a file with automatic backup and atomic write.
///
/// This function:
/// 1. Creates a backup of the original file
/// 2. Reads the current content
/// 3. Applies the modifier function
/// 4. Writes the new content atomically
/// 5. Removes the backup on success or restores it on failure
///
/// # Arguments
/// * `path` - The path to the file to modify
/// * `modifier` - A function that takes the current content and returns new content
///
/// # Returns
/// `Ok(())` on success, or an error if the operation fails
///
/// # Example
/// ```ignore
/// safe_modify_file(Path::new("/etc/ssh/sshd_config"), |content| {
///     content.replace("PermitRootLogin yes", "PermitRootLogin no")
/// })?;
/// ```
pub fn safe_modify_file<F>(path: &Path, modifier: F) -> Result<()>
where
    F: FnOnce(&str) -> String,
{
    // Backup
    let backup = backup_file(path)?;

    // Read current content
    let content = std::fs::read_to_string(path).map_err(|e| {
        crate::error::HardeningError::Plugin(format!("Failed to read {}: {}", path.display(), e))
    })?;

    // Modify
    let new_content = modifier(&content);

    // Write atomically
    match update_file_atomically(path, &new_content) {
        Ok(_) => {
            // Success: cleanup backup (non-fatal if this fails)
            if let Err(e) = std::fs::remove_file(backup) {
                warn!("Failed to remove backup file: {}", e);
            }
            Ok(())
        }
        Err(e) => {
            // Failure, restore backup
            std::fs::rename(&backup, path).map_err(|restore_err| {
                crate::error::HardeningError::Plugin(format!(
                    "Failed to update file: {}. Also failed to restore backup: {}",
                    e, restore_err
                ))
            })?;
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod global_scope_tests;
