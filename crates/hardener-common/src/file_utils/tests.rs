#![cfg(test)]
//
// The module declaration that pulls this file in is already gated, so this
// inner attribute changes nothing about what is compiled. It is here so the
// file says what it is on its own terms: several validators decide test
// context by looking for `cfg(test)` in the file they are reading, and a test
// module that moved out of its source file would otherwise be judged as
// production code by every one of them.

//! Unit tests for [`file_utils`](super).
//!
//! Split out of `file_utils.rs`, which carried two top-level test modules.
//! This file holds the first; the second is
//! `file_utils/global_scope_tests.rs`, kept separate because a module that
//! names what it covers says more than a second block inside a generic one.
//! This file sits in the `file_utils/` directory beside its source, which the
//! 2018 path rules allow with no `mod.rs` and no `#[path]`, so `super` still
//! resolves to `crate::file_utils` and every import carried across unchanged,
//! private items included.

use super::*;

/// `update_file_atomically` replaces the inode, so it re-applies the
/// original mode afterwards. A stat failure used to be indistinguishable
/// from "the file did not exist", leaving the rewritten file wearing the
/// temp file's 0600 instead of the original's mode, silently. Refusing is
/// safe here because nothing has been written yet.
#[test]
fn a_stat_failure_refuses_the_write_instead_of_changing_the_mode() {
    let dir = tempfile::tempdir().unwrap();
    // A regular file standing where a directory belongs: stat on a path
    // below it fails with ENOTDIR, which is emphatically not NotFound.
    let not_a_dir = dir.path().join("not-a-dir");
    std::fs::write(&not_a_dir, "regular file").unwrap();
    let target = not_a_dir.join("config");

    let kind = std::fs::metadata(&target).unwrap_err().kind();
    assert_ne!(
        kind,
        std::io::ErrorKind::NotFound,
        "test needs a non-NotFound stat failure, got {kind:?}"
    );

    let err = update_file_atomically(&target, "key = value\n")
        .expect_err("an unreadable mode must not be silently replaced");
    let message = err.to_string();
    assert!(
        message.contains("permissions could not be read"),
        "the refusal must name the cause: {message}"
    );
}

/// The genuinely-absent case still creates the file, since a file that
/// does not exist has no mode to preserve.
#[test]
fn a_missing_file_is_still_created() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("new.conf");

    update_file_atomically(&target, "key = value\n").expect("creating a new file must work");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "key = value\n");
}

/// A created file must not inherit the temporary file's private mode.
///
/// `NamedTempFile` creates 0600 so its contents are never briefly readable,
/// which is right for a temporary file and wrong for the configuration file
/// it becomes. Asserted as the literal 0644 rather than against the
/// constant that holds it, because comparing the value to itself would pass
/// against the 0600 that is the defect.
#[test]
fn a_created_file_is_readable_by_the_tools_that_consume_it() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("created.conf");

    update_file_atomically(&target, "key = value\n").unwrap();

    let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o644,
        "a created configuration file at 0600 is unreadable to every \
             ordinary-user tool that reads it, and to a remote write of the same \
             file, which lands 0644"
    );
}

/// The mode of an existing file survives the inode swap.
#[test]
fn an_existing_files_mode_survives_the_rewrite() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("existing.conf");
    std::fs::write(&target, "old\n").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();

    update_file_atomically(&target, "new\n").unwrap();

    let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644, "the original mode must be restored");
}

#[test]
fn auto_parses_key_equals_value_with_spaces() {
    assert_eq!(
        parse_config_value("minlen = 14\n", "minlen", ConfigFormat::Auto, true),
        Some("14".to_string())
    );
}

#[test]
fn auto_still_parses_space_separated() {
    assert_eq!(
        parse_config_value(
            "PASS_MAX_DAYS 99999\n",
            "PASS_MAX_DAYS",
            ConfigFormat::Auto,
            true
        ),
        Some("99999".to_string())
    );
}

#[test]
fn auto_parses_key_equals_value_without_spaces() {
    assert_eq!(
        parse_config_value("minlen=14\n", "minlen", ConfigFormat::Auto, true),
        Some("14".to_string())
    );
}

/// `sshd_config(5)` accepts `Key=Value`, and `sshd -t` accepts it too, so
/// reading such a line as "not set" reports a directive the host plainly
/// holds as absent.
#[test]
fn space_separated_reads_an_equals_separated_directive() {
    assert_eq!(
        parse_config_value(
            "PermitRootLogin=no\n",
            "PermitRootLogin",
            ConfigFormat::SpaceSeparated,
            false
        ),
        Some("no".to_string()),
    );
}

/// The value is what a caller compares against its target, so the
/// separator must never be returned in its place.
#[test]
fn space_separated_reads_a_spaced_equals_separator() {
    assert_eq!(
        parse_config_value(
            "PermitRootLogin = no\n",
            "PermitRootLogin",
            ConfigFormat::SpaceSeparated,
            false
        ),
        Some("no".to_string()),
    );
}

/// Ending a key at `=` must not end it anywhere else.
#[test]
fn space_separated_does_not_match_a_longer_key_that_starts_the_same() {
    assert_eq!(
        parse_config_value(
            "ClientAliveInterval=300\n",
            "ClientAlive",
            ConfigFormat::SpaceSeparated,
            false
        ),
        None,
    );
}

#[test]
fn space_separated_ignores_a_key_with_no_value() {
    assert_eq!(
        parse_config_value(
            "PermitRootLogin\n",
            "PermitRootLogin",
            ConfigFormat::SpaceSeparated,
            false
        ),
        None,
    );
}

const REAL_LOGIN_DEFS: &str = "\
#\tPASS_MAX_DAYS\tMaximum number of days a password may be used.
#
PASS_MAX_DAYS\t99999
PASS_MIN_DAYS\t0
";

#[test]
fn key_value_reads_a_whitespace_separated_directive() {
    assert_eq!(
        parse_config_value(
            REAL_LOGIN_DEFS,
            "PASS_MAX_DAYS",
            ConfigFormat::KeyValue,
            true
        ),
        Some("99999".to_string()),
    );
}

#[test]
fn key_value_still_reads_an_equals_separated_directive() {
    assert_eq!(
        parse_config_value("minlen = 14\n", "minlen", ConfigFormat::KeyValue, true),
        Some("14".to_string()),
    );
}

#[test]
fn key_value_does_not_match_a_longer_key_that_starts_the_same() {
    assert_eq!(
        parse_config_value(REAL_LOGIN_DEFS, "PASS_MAX", ConfigFormat::KeyValue, true),
        None,
        "the separator test is what enforces the key boundary",
    );
}

#[test]
fn key_value_ignores_a_key_with_no_value() {
    assert_eq!(
        parse_config_value(
            "PASS_MAX_DAYS\n",
            "PASS_MAX_DAYS",
            ConfigFormat::KeyValue,
            true
        ),
        None,
    );
}

#[test]
fn a_damaged_file_reports_the_live_line_not_the_appended_one() {
    let damaged = format!("{REAL_LOGIN_DEFS}PASS_MAX_DAYS = 90\n");
    assert_eq!(
        parse_config_value(&damaged, "PASS_MAX_DAYS", ConfigFormat::Auto, true),
        Some("99999".to_string()),
        "the live line comes first and is what the system enforces",
    );
}

#[test]
fn the_live_line_is_rewritten_not_the_comment_above_it() {
    let out = set_config_directive(
        REAL_LOGIN_DEFS,
        "PASS_MAX_DAYS",
        "90",
        ConfigFormat::SpaceSeparated,
        true,
        Duplicates::Keep,
    );
    assert!(
        out.contains("#\tPASS_MAX_DAYS\tMaximum number of days"),
        "the explanatory comment must survive:\n{out}",
    );
    assert!(
        out.contains("PASS_MAX_DAYS 90"),
        "the live line must carry the new value:\n{out}",
    );
    assert!(
        !out.contains("99999"),
        "and the old value must be gone:\n{out}",
    );
}

#[test]
fn a_commented_default_with_no_live_line_is_still_replaced() {
    let out = set_config_directive(
        "#PermitRootLogin prohibit-password\n",
        "PermitRootLogin",
        "no",
        ConfigFormat::SpaceSeparated,
        true,
        Duplicates::Keep,
    );
    assert_eq!(out.trim(), "PermitRootLogin no");
}

#[test]
fn remove_drops_a_later_definition_of_the_same_key() {
    // The commented occurrence sits BELOW the live line, in the same
    // stretch the removal loop walks. A comment above it could never be a
    // removal candidate, so it proves nothing about the loop.
    let damaged = format!("{REAL_LOGIN_DEFS}#PASS_MAX_DAYS 12345\nPASS_MAX_DAYS = 90\n");
    let out = set_config_directive(
        &damaged,
        "PASS_MAX_DAYS",
        "90",
        ConfigFormat::SpaceSeparated,
        true,
        Duplicates::Remove,
    );
    assert!(out.contains("PASS_MAX_DAYS 90"), "{out}");
    assert!(
        !out.contains("PASS_MAX_DAYS = 90"),
        "the appended line must go:\n{out}"
    );
    assert!(
        out.contains("#\tPASS_MAX_DAYS\tMaximum number of days"),
        "a comment is documentation and is never removed:\n{out}",
    );
    assert!(
        out.contains("#PASS_MAX_DAYS 12345"),
        "a comment below the live line is not a duplicate either:\n{out}",
    );
}

#[test]
fn keep_leaves_a_match_block_directive_alone() {
    let sshd = "\
PermitRootLogin yes
Match Address 10.0.0.0/8
    PermitRootLogin yes
";
    let out = set_config_directive(
        sshd,
        "PermitRootLogin",
        "no",
        ConfigFormat::SpaceSeparated,
        true,
        Duplicates::Keep,
    );
    assert!(out.contains("PermitRootLogin no"), "{out}");
    assert!(
        out.contains("    PermitRootLogin yes"),
        "a Match scoped directive is not a duplicate and must survive:\n{out}",
    );
}

/// The only live occurrence of a directive can sit inside a `Match` block
/// while the global setting exists only as a commented default. Rewriting
/// the block line would leave the global at sshd's compiled default and
/// narrow the new value to the block's scope, so the commented global is
/// the only correct target.
#[test]
fn a_global_directive_is_never_written_inside_a_match_block() {
    let sshd = "\
#PermitRootLogin prohibit-password
Match Address 10.0.0.0/8
    PermitRootLogin yes
";
    let out = set_config_directive(
        sshd,
        "PermitRootLogin",
        "no",
        ConfigFormat::SpaceSeparated,
        true,
        Duplicates::Keep,
    );

    assert_eq!(
        out.lines().next(),
        Some("PermitRootLogin no"),
        "the commented global default is the line to rewrite:\n{out}",
    );
    assert!(
        out.contains("Match Address 10.0.0.0/8\n    PermitRootLogin yes"),
        "the block must survive byte for byte, indentation included:\n{out}",
    );
    assert_eq!(
        out.lines().count(),
        3,
        "no line may be added inside the block:\n{out}",
    );
    assert_eq!(
        out.lines()
            .filter(|l| l.trim() == "PermitRootLogin no")
            .count(),
        1,
        "the new value belongs to the global scope only:\n{out}",
    );
}

/// Appending a brand new directive at the end of the file would land it
/// inside a trailing block, scoping a global setting to whatever that
/// block matches.
#[test]
fn a_new_directive_is_inserted_above_a_trailing_match_block() {
    let sshd = "\
Port 22
Match User deploy
    PasswordAuthentication yes
";
    let out = set_config_directive(
        sshd,
        "PermitRootLogin",
        "no",
        ConfigFormat::SpaceSeparated,
        true,
        Duplicates::Keep,
    );
    assert_eq!(
        out,
        "Port 22\nPermitRootLogin no\nMatch User deploy\n    PasswordAuthentication yes\n",
    );
}

/// A commented `Match` opens no block, so it must not shorten the region
/// the writer may consider.
#[test]
fn a_commented_match_does_not_end_the_global_region() {
    let sshd = "\
#Match Address 10.0.0.0/8
PermitRootLogin yes
";
    let out = set_config_directive(
        sshd,
        "PermitRootLogin",
        "no",
        ConfigFormat::SpaceSeparated,
        true,
        Duplicates::Keep,
    );
    assert_eq!(out, "#Match Address 10.0.0.0/8\nPermitRootLogin no\n");
}

/// `faillock.conf` and its siblings ship their defaults commented out, and
/// an operator writes `deny=10` as readily as `deny = 10`. A key that ends
/// at the `=` rather than at whitespace is still the live definition, so it
/// is the line to rewrite: activating the comment above it would leave the
/// operator's own setting standing below the tool's.
#[test]
fn a_live_key_equals_value_line_beats_the_comment_above_it() {
    let faillock = "\
# deny = 3
deny=10
";
    let out = set_config_directive(
        faillock,
        "deny",
        "5",
        ConfigFormat::KeyValue,
        true,
        Duplicates::Remove,
    );
    assert_eq!(out, "# deny = 3\ndeny = 5\n");
}

/// A file the writer cannot see through is rewritten on every run and never
/// converges: the tool reports the value it wrote while its own reader
/// still returns the one it left in place.
#[test]
fn rewriting_a_key_equals_value_line_converges_in_one_pass() {
    let out = set_config_directive(
        "minlen=8\n",
        "minlen",
        "14",
        ConfigFormat::KeyValue,
        true,
        Duplicates::Remove,
    );
    assert_eq!(out, "minlen = 14\n");
    assert_eq!(
        parse_config_value(&out, "minlen", ConfigFormat::Auto, true),
        Some("14".to_string()),
        "the reader must agree with what the writer just wrote:\n{out}",
    );
}

/// Ending the key at `=` must not end it anywhere else: `PASS_MAX` is not
/// a definition of `PASS_MAX_DAYS`, so the writer appends its own line
/// rather than rewriting the longer key's.
#[test]
fn the_writer_does_not_match_a_longer_key_that_starts_the_same() {
    let out = set_config_directive(
        REAL_LOGIN_DEFS,
        "PASS_MAX",
        "1",
        ConfigFormat::SpaceSeparated,
        true,
        Duplicates::Keep,
    );
    assert!(
        out.contains("PASS_MAX_DAYS\t99999"),
        "the longer key is a different directive and must be untouched:\n{out}",
    );
    assert!(
        out.ends_with("PASS_MAX 1\n"),
        "the new directive is appended as its own line, terminated:\n{out}",
    );
}

/// sshd reads `match` as readily as `Match`, so the boundary is ASCII
/// case insensitive.
#[test]
fn a_lowercase_match_ends_the_global_region_too() {
    let sshd = "\
#PermitRootLogin prohibit-password
match address 10.0.0.0/8
    PermitRootLogin yes
";
    let out = set_config_directive(
        sshd,
        "PermitRootLogin",
        "no",
        ConfigFormat::SpaceSeparated,
        true,
        Duplicates::Keep,
    );
    assert_eq!(
        out.lines().next(),
        Some("PermitRootLogin no"),
        "the commented global default is the line to rewrite:\n{out}",
    );
    assert!(
        out.contains("    PermitRootLogin yes"),
        "the block line must survive:\n{out}",
    );
}

/// The writer's output is a file, and a file ends with a newline.
///
/// It did not. `content.lines()` discards the terminator and `join("\n")` does
/// not put one back, so every rewrite came back one byte short and the next
/// thing appended to that file landed on the last directive. The symptom that
/// found it was sshd refusing `Bad SSH2 mac spec '...umac-128-etm@openssh.comMaxAuthTries'`.
#[test]
fn the_written_content_is_newline_terminated() {
    let out = set_config_directive(
        "Port 22\n",
        "PermitRootLogin",
        "no",
        ConfigFormat::SpaceSeparated,
        true,
        Duplicates::Keep,
    );
    assert!(
        out.ends_with('\n'),
        "an appended directive left the file unterminated:\n{out:?}",
    );

    // The loss was never conditional on appending. A directive rewritten where
    // it already stands took the terminator with it too, which is why a host
    // needed no new directive to end up with a truncated file.
    let rewritten = set_config_directive(
        "PermitRootLogin yes\n",
        "PermitRootLogin",
        "no",
        ConfigFormat::SpaceSeparated,
        true,
        Duplicates::Keep,
    );
    assert_eq!(rewritten, "PermitRootLogin no\n");
}

/// Terminating the output must not accumulate blank lines, or a compliant file
/// grows by one every run and each run reports a change it did not need to
/// make. This is the positive control on the fix: it fails just as loudly for a
/// writer that appends a newline unconditionally as the test above fails for
/// one that appends none.
#[test]
fn an_existing_trailing_blank_line_is_neither_lost_nor_multiplied() {
    let with_blank = "Port 22\n\n";
    let once = set_config_directive(
        with_blank,
        "PermitRootLogin",
        "no",
        ConfigFormat::SpaceSeparated,
        true,
        Duplicates::Keep,
    );
    assert_eq!(
        once, "Port 22\n\nPermitRootLogin no\n",
        "the blank line the file already had must survive unchanged",
    );

    // And the second pass, which is what an operator running apply twice sees.
    let twice = set_config_directive(
        &once,
        "PermitRootLogin",
        "no",
        ConfigFormat::SpaceSeparated,
        true,
        Duplicates::Keep,
    );
    assert_eq!(
        twice, once,
        "a second pass over its own output must be a no-op"
    );
}

// ---------------------------------------------------------------------------
// The file_utils survivors of the 2026-08-11 mutation pass.
//
// Fourteen mutants lived here, on functions that reach disk, which the Phase 4
// triage rule calls bugs rather than notes. `parse_config_value` was already
// exercised thirteen times and two of its mutants still survived, which is the
// reminder that a function having tests is not the same as its behaviour being
// pinned. The other five functions had nothing at all.
// ---------------------------------------------------------------------------

/// `read_config_file` survived returning `Ok(String::new())` and
/// `Ok("xyzzy".into())`: nothing asserted that what comes back is what is on
/// disk. Every plugin's view of a configuration file arrives through here, so
/// a constant would make each of them agree with a file that does not exist.
#[test]
fn reading_a_config_file_returns_what_the_file_holds() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("sshd_config");
    let contents = "PermitRootLogin no\nPort 22\n";
    std::fs::write(&path, contents).expect("write the file");

    assert_eq!(
        read_config_file(&path).expect("a readable file is read"),
        contents,
        "the reader must return the file's bytes, not a value of its own"
    );
}

/// The optional reader survived `Ok(None)`, `Ok(Some(String::new()))` and
/// `Ok(Some("xyzzy".into()))`. Present-and-readable is the case all three
/// constants get wrong.
#[test]
fn the_optional_reader_returns_the_contents_of_a_file_that_is_there() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("faillock.conf");
    let contents = "deny = 5\n";
    std::fs::write(&path, contents).expect("write the file");

    assert_eq!(
        read_config_file_optional(&path).expect("a readable file is read"),
        Some(contents.to_string()),
        "a file that is present must come back with its contents"
    );
}

/// Absent is the one error this reader is allowed to swallow, and the mutants
/// that forced the `NotFound` guard to `false` or flipped its `==` turned that
/// into a hard failure. A plugin asking after an optional file it does not
/// have would then fail its whole scan.
#[test]
fn the_optional_reader_reports_a_missing_file_as_absent_rather_than_failing() {
    let dir = tempfile::tempdir().expect("tempdir");

    assert_eq!(
        read_config_file_optional(&dir.path().join("not-here.conf"))
            .expect("an absent optional file is not an error"),
        None,
        "a file that is not there must read as absent"
    );
}

/// The other side of the same guard, and the case that kills forcing it to
/// `true`. A directory is present and unreadable as text: `read_to_string`
/// fails with `EISDIR`, which is emphatically not `NotFound`, and swallowing
/// it would report a path that exists and cannot be read as one that is simply
/// absent. That conflation is the shape this project has already paid for
/// once, in the pam plugin.
#[test]
fn the_optional_reader_refuses_an_error_that_is_not_absence() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("a-directory");
    std::fs::create_dir(&path).expect("create the directory");

    assert!(
        read_config_file_optional(&path).is_err(),
        "a path that exists and cannot be read as text must fail, not read as absent"
    );
}

/// `parse_config_value` survived `==` becoming `!=` in its case-sensitive key
/// comparison, which inverts the match: every directive except the one asked
/// for would answer. Two directives are needed to see it, because with one the
/// inverted comparison has nothing to return.
#[test]
fn a_case_sensitive_lookup_answers_with_the_directive_that_was_asked_for() {
    let content = "Alpha 1\nBeta 2\n";

    assert_eq!(
        parse_config_value(content, "Beta", ConfigFormat::SpaceSeparated, true),
        Some("2".to_string()),
        "the value must come from the directive whose key matches, not from the \
         first key that does not"
    );
    assert_eq!(
        parse_config_value(content, "beta", ConfigFormat::SpaceSeparated, true),
        None,
        "a case-sensitive lookup must not match a differently-cased key"
    );
}

/// `strip_prefix_with_case` survived `>=` becoming `<` on its length check.
/// The case-insensitive arm is the whole of what that guard protects, so an
/// ordinary case-insensitive hit is what dies.
#[test]
fn a_case_insensitive_prefix_matches_regardless_of_case() {
    assert_eq!(
        strip_prefix_with_case("PermitRootLogin=no", "permitrootlogin", false),
        Some("=no"),
        "the case-insensitive arm must match and return the text after the prefix"
    );
}

/// The same guard survived `&&` becoming `||`, which is the dangerous
/// direction: the length check alone would then pass, the content comparison
/// would never run, and any line at least as long as the directive name would
/// match it. A key of the same length as the one asked for is what shows it.
#[test]
fn a_prefix_of_the_right_length_but_the_wrong_text_does_not_match() {
    assert_eq!(
        strip_prefix_with_case("Bar=1", "Foo", false),
        None,
        "matching on length alone would make every directive of the right width \
         answer for every other"
    );
}

/// `create_timestamped_backup` survived returning `Ok(Default::default())`,
/// which writes no backup and hands back an empty path while reporting
/// success. Every plugin's rollback contract rests on the copy this makes, and
/// a backup that silently is not written is invisible until the rollback that
/// needs it.
#[test]
fn a_timestamped_backup_is_actually_written_and_carries_the_original_bytes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("hardening.rules");
    let contents = "-w /etc/passwd -p wa -k identity\n";
    std::fs::write(&path, contents).expect("write the file");

    let backup = create_timestamped_backup(&path).expect("the backup is taken");

    assert!(
        backup.exists(),
        "the returned path must name a file that exists: {}",
        backup.display()
    );
    assert_eq!(
        std::fs::read_to_string(&backup).expect("read the backup"),
        contents,
        "the backup must hold the bytes of the file it was taken from"
    );
    assert_ne!(
        backup, path,
        "the backup must be a second file, not the original"
    );
}

/// `safe_copy_to_new` survived `||` becoming `&&` in its destination guard,
/// and a dangling symlink is exactly the input that separates the two: it is
/// a symlink that does not exist, so the real guard refuses on the second
/// test while the mutant's conjunction lets it through. The guard is there to
/// stop a symlink race on a predictable backup path, so the distinction is a
/// security one rather than a tidiness one.
///
/// The mutant still fails, because `O_EXCL` refuses too, but it fails with a
/// different message from a later stage. Asserting on which error comes back
/// is what separates them; asserting merely that one did would pass on both.
#[test]
fn copying_refuses_a_destination_that_is_a_dangling_symlink() {
    let dir = tempfile::tempdir().expect("tempdir");
    let source = dir.path().join("sshd_config");
    std::fs::write(&source, "Port 22\n").expect("write the source");

    let destination = dir.path().join("sshd_config.backup.1");
    std::os::unix::fs::symlink(dir.path().join("no-such-target"), &destination)
        .expect("plant a dangling symlink at the backup path");

    let error = safe_copy_to_new(&source, &destination)
        .expect_err("a symlink standing at the destination must be refused");

    assert!(
        error.to_string().contains("already exists"),
        "the destination guard must refuse a symlink before opening anything: got {error}"
    );
}

/// A commented-out directive is not a value, and a live line still wins.
///
/// Reading `#PermitRootLogin yes` as `yes` would report a setting the file
/// does not hold, and this parser feeds scan results an operator acts on. The
/// reader had no test feeding it a comment at all: every case above is a live
/// line, so the whole comment path was covered only by the writer's tests.
///
/// This does **not** kill the `||` to `&&` mutant on the skip above it, and
/// nothing can. With `&&` the condition is unsatisfiable and nothing is
/// skipped, but a comment's key parses as `#PermitRootLogin` and an empty
/// line's key as empty, so neither matches a directive name and the result is
/// identical. The mutant is provably equivalent; the behaviour below is still
/// worth pinning, because it is what stays true if the skip is ever removed as
/// redundant.
#[test]
fn a_commented_directive_is_not_read_as_a_value() {
    assert_eq!(
        parse_config_value(
            "#PermitRootLogin yes\n",
            "PermitRootLogin",
            ConfigFormat::Auto,
            true
        ),
        None,
        "a commented directive must not be reported as set"
    );
    assert_eq!(
        parse_config_value("#minlen = 14\n", "minlen", ConfigFormat::Auto, true),
        None,
        "and the same holds for the key=value form"
    );
    assert_eq!(
        parse_config_value(
            "#PermitRootLogin yes\nPermitRootLogin no\n",
            "PermitRootLogin",
            ConfigFormat::Auto,
            true
        ),
        Some("no".to_string()),
        "a live line below a commented one is the value that counts"
    );
}

/// A file whose final line is a live `Match` with no terminator is the one
/// shape the insert-above-boundary path can glue itself to: the inserted
/// directive took the boundary line's terminator, which was none, and came
/// out as `PermitRootLogin noMatch Address 10.0.0.0/8` - a value sshd
/// refuses, written by the very code that exists to keep the global region
/// separate. Found by the `config_directives` fuzz target's round-trip
/// assertion on the first run that had an accumulated corpus (`MatCh`, no
/// newline, case-insensitive). An inserted line is never the file's final
/// line, so it always takes a real newline.
#[test]
fn an_inserted_directive_never_glues_to_an_unterminated_match_line() {
    // The realistic shape: a trailing Match block the file never terminated.
    let once = set_config_directive(
        "Match Address 10.0.0.0/8",
        "PermitRootLogin",
        "no",
        ConfigFormat::SpaceSeparated,
        true,
        Duplicates::Keep,
    );
    assert_eq!(
        once, "PermitRootLogin no\nMatch Address 10.0.0.0/8\n",
        "the directive and the boundary must be two lines"
    );
    assert_eq!(
        parse_config_value(&once, "PermitRootLogin", ConfigFormat::SpaceSeparated, true),
        Some("no".to_string()),
        "what was set must read back as it was set:\n{once}"
    );
    let twice = set_config_directive(
        &once,
        "PermitRootLogin",
        "no",
        ConfigFormat::SpaceSeparated,
        true,
        Duplicates::Keep,
    );
    assert_eq!(twice, once, "a second pass must be a no-op");

    // The fuzz target's exact input: case-insensitive, boundary-only file.
    let fuzzed = set_config_directive(
        "MatCh",
        "ciii",
        "0",
        ConfigFormat::SpaceSeparated,
        false,
        Duplicates::Keep,
    );
    assert_eq!(fuzzed, "ciii 0\nMatCh\n");
    assert_eq!(
        parse_config_value(&fuzzed, "ciii", ConfigFormat::SpaceSeparated, false),
        Some("0".to_string()),
        "the round trip the target asserts must hold"
    );
}

/// Two replacement characters are six bytes, so the fifth byte of such a
/// string sits inside the second character. The case-insensitive arm of
/// `strip_prefix_with_case` slices at the prefix's byte length before it
/// compares anything, and that slice panicked rather than answering `None`.
/// The input class is remote-host content decoded lossily, and this is the
/// finding the `config_directives` fuzz target produced on its first run:
/// before it, nothing anywhere executed these parsers on hostile bytes.
#[test]
fn a_case_insensitive_prefix_never_slices_inside_a_character() {
    assert_eq!(
        strip_prefix_with_case("\u{FFFD}\u{FFFD}x", "umask", false),
        None,
        "a prefix ending mid-character is not a match, and must not be a panic"
    );
}

/// A CRLF file's endings belong to the file. Rebuilding the content from
/// `str::lines`, which eats a `\r` before a `\n`, rewrote the ending of
/// every line on every pass: a compliant file reported a change each run
/// and the bytes shuffled under a value that never moved.
#[test]
fn a_rewrite_preserves_the_crlf_endings_the_file_already_had() {
    let once = set_config_directive(
        "PermitRootLogin yes\r\nPort 22\r\n",
        "PermitRootLogin",
        "no",
        ConfigFormat::SpaceSeparated,
        true,
        Duplicates::Keep,
    );
    assert_eq!(
        once, "PermitRootLogin no\r\nPort 22\r\n",
        "the rewritten line and the untouched one keep the endings they had"
    );

    let twice = set_config_directive(
        &once,
        "PermitRootLogin",
        "no",
        ConfigFormat::SpaceSeparated,
        true,
        Duplicates::Keep,
    );
    assert_eq!(twice, once, "a second pass must be a no-op");
}

/// An appended line takes the ending style of the file it lands in, so a
/// CRLF file stays uniformly CRLF rather than growing a lone LF line.
#[test]
fn an_appended_directive_keeps_a_crlf_file_uniform() {
    let once = set_config_directive(
        "Port 22\r\n",
        "PermitRootLogin",
        "no",
        ConfigFormat::SpaceSeparated,
        true,
        Duplicates::Keep,
    );
    assert_eq!(once, "Port 22\r\nPermitRootLogin no\r\n");

    let twice = set_config_directive(
        &once,
        "PermitRootLogin",
        "no",
        ConfigFormat::SpaceSeparated,
        true,
        Duplicates::Keep,
    );
    assert_eq!(twice, once, "a second pass must be a no-op");
}

/// A run of bare carriage returns is not a line ending, and rebuilding
/// through `str::lines` ate one `\r` per application wherever a `\r` stood
/// before a `\n`. This is the exact input the `pam_stack_parsing` fuzz
/// target crashed on (`-\r\r\r`): the first application appended the
/// directive, the second ate a byte, and the file never stopped changing.
#[test]
fn a_bare_carriage_return_run_survives_its_own_rewrite() {
    let once = set_config_directive(
        "-\r\r\r",
        "minlen",
        "-",
        ConfigFormat::SpaceSeparated,
        true,
        Duplicates::Keep,
    );
    assert_eq!(
        once, "-\r\r\r\nminlen -\n",
        "nothing is eaten, the directive is appended"
    );

    let twice = set_config_directive(
        &once,
        "minlen",
        "-",
        ConfigFormat::SpaceSeparated,
        true,
        Duplicates::Keep,
    );
    assert_eq!(twice, once, "the second pass must be byte-identical");
}

/// Both readers on one file, in both orders: Each must answer with the line
/// its own consumers obey.
#[test]
fn the_last_reader_takes_the_last_definition_and_the_first_reader_the_first() {
    for (content, first, last) in [
        ("minlen = 14\nminlen = 6\n", "14", "6"),
        ("minlen = 6\nminlen = 14\n", "6", "14"),
    ] {
        for format in [
            ConfigFormat::KeyValue,
            ConfigFormat::SpaceSeparated,
            ConfigFormat::Auto,
        ] {
            assert_eq!(
                parse_config_value(content, "minlen", format, true).as_deref(),
                Some(first),
                "{format:?} on {content:?}"
            );
            assert_eq!(
                parse_last_config_value(content, "minlen", format, true).as_deref(),
                Some(last),
                "{format:?} on {content:?}"
            );
        }
    }
}

/// `Auto` must be decided line by line. Trying one syntax over the whole file
/// before the other would let an earlier line win on its separator alone.
#[test]
fn the_last_definition_wins_whatever_separator_each_line_uses() {
    for (content, last) in [
        ("minlen = 14\nminlen 6\n", "6"),
        ("minlen 14\nminlen=6\n", "6"),
        ("minlen=6\nminlen\t14\n", "14"),
    ] {
        assert_eq!(
            parse_last_config_value(content, "minlen", ConfigFormat::Auto, true).as_deref(),
            Some(last),
            "{content:?}"
        );
    }
}

#[test]
fn a_later_line_that_defines_nothing_does_not_hide_the_definition_above() {
    for later in [
        "#minlen = 6",
        "# minlen 6",
        "minlen",
        "minlen =",
        "minlength = 6",
    ] {
        let content = format!("minlen = 14\n{later}\n");
        assert_eq!(
            parse_last_config_value(&content, "minlen", ConfigFormat::Auto, true).as_deref(),
            Some("14"),
            "{later:?} is not a definition of minlen"
        );
    }
    assert_eq!(
        parse_last_config_value("minlen =\n", "minlen", ConfigFormat::Auto, true),
        None,
        "a key with no value sets nothing"
    );
}

#[test]
fn the_last_reader_honours_case_sensitivity() {
    let content = "minlen = 14\nMINLEN = 6\n";
    for (case_sensitive, expected) in [(true, "14"), (false, "6")] {
        assert_eq!(
            parse_last_config_value(content, "minlen", ConfigFormat::Auto, case_sensitive)
                .as_deref(),
            Some(expected)
        );
    }
}

/// `pam_modutil_search_key` ignores the case of a key and stops at the first
/// line naming it, with or without a value.
#[test]
fn the_pam_reader_stops_at_the_first_line_naming_the_key() {
    for (content, expected) in [
        ("remember = 2\nremember = 10\n", Some("2")),
        ("Remember 2\nremember = 10\n", Some("2")),
        ("remember\nremember = 10\n", Some("")),
        ("remember =\nremember = 10\n", Some("")),
        ("remember # 2\nremember = 10\n", Some("")),
        ("remember = 10 # was 2\n", Some("10 ")),
        ("remember = 10\nremember = 2\n", Some("10")),
        ("remember = 10 \t\n", Some("10 \t")),
        ("remember = 10\r\n", Some("10\r")),
        ("remember\r\n", Some("")),
        (
            "# remember = 2\n\nremembered = 3\nremember=10\n",
            Some("10"),
        ),
        ("retry = 3\n", None),
    ] {
        assert_eq!(
            parse_pam_search_key(content, "remember").as_deref(),
            expected,
            "{content:?}"
        );
    }
}

/// Both readers end a name at a space or a tab and nowhere else, and compare it
/// with case. libeconf comes first here and takes the first definition, and
/// shadow's own reader takes the last.
#[test]
fn login_defs_takes_name_value_and_gives_the_first_and_the_last() {
    for (content, expected) in [
        ("PASS_MAX_DAYS 90\n", [Some("90"), Some("90")]),
        (
            "\tPASS_MAX_DAYS\t99999\nPASS_MAX_DAYS   90  \n",
            [Some("99999"), Some("90")],
        ),
        (
            "PASS_MAX_DAYS 1\nPASS_MAX_DAYS 2\nPASS_MAX_DAYS 3\n",
            [Some("1"), Some("3")],
        ),
        ("PASS_MAX_DAYS = 90\n", [Some("= 90"), Some("= 90")]),
        (
            "PASS_MAX_DAYS 99999\nPASS_MAX_DAYS = 90\n",
            [Some("99999"), Some("= 90")],
        ),
        ("PASS_MAX_DAYS=90\n", [None, None]),
        ("pass_max_days 90\n", [None, None]),
        ("#PASS_MAX_DAYS 90\n# PASS_MAX_DAYS 90\n", [None, None]),
        ("PASS_MAX_DAYS\nPASS_MAX_DAYS 90\n", [Some(""), Some("90")]),
        (
            "PASS_MAX_DAYS \"90\" # quoted\nPASS_MAX_DAYS 90 # note\n",
            [Some("90"), Some("90 # note")],
        ),
        ("PASS_MAX_DAYS \"\"\n", [Some(""), Some("")]),
    ] {
        let found = login_defs_definitions(content, "PASS_MAX_DAYS");
        assert_eq!(
            found.each_ref().map(Option::as_deref),
            expected,
            "{content:?}"
        );
    }
}

/// libeconf adds a line with no space or tab to the entry directly above it,
/// which leaves that entry without a usable value. shadow's own reader does not.
#[test]
fn a_line_with_no_delimiter_spoils_the_login_defs_entry_above_it() {
    for (content, joined) in [
        ("PASS_MAX_DAYS 90\nPASS_MAX_DAYS=60\n", true),
        ("PASS_MAX_DAYS 90\nUMASK=022\n", true),
        ("PASS_MAX_DAYS 90\nUMASK\n", true),
        ("PASS_MAX_DAYS 90\n  \n", true),
        ("PASS_MAX_DAYS 90\n  # indented\n", true),
        ("PASS_MAX_DAYS 90\n", false),
        ("PASS_MAX_DAYS 90\n\nUMASK=022\n", false),
        ("PASS_MAX_DAYS 90\n# note\nUMASK=022\n", false),
        ("PASS_MAX_DAYS 90\nUMASK = 022\n", false),
        ("PASS_MAX_DAYS 90\nUMASK 022\nMAIL_DIR=/x\n", false),
    ] {
        let first = if joined {
            "90 joined with the line below"
        } else {
            "90"
        };
        let found = login_defs_definitions(content, "PASS_MAX_DAYS");
        assert_eq!(
            found.each_ref().map(Option::as_deref),
            [Some(first), Some("90")],
            "{content:?}"
        );
    }
    // The name itself can be what is added to the entry above, and then it
    // defines nothing.
    let [libeconf, _] = login_defs_definitions(
        "UMASK 022\nPASS_MAX_DAYS\nPASS_MAX_DAYS 90\n",
        "PASS_MAX_DAYS",
    );
    assert_eq!(libeconf.as_deref(), Some("90"));
}

/// The writer puts a comment between the two lines, once.
#[test]
fn writing_a_login_defs_entry_keeps_the_line_below_out_of_it() {
    const SEPARATED: &str =
        "PASS_MAX_DAYS 90\n# The line below is not part of PASS_MAX_DAYS\nUMASK=022\n";
    for (content, expected) in [
        ("PASS_MAX_DAYS 99999\nUMASK=022\n", SEPARATED),
        ("PASS_MAX_DAYS 90\nUMASK=022\n", SEPARATED),
        (SEPARATED, SEPARATED),
        ("PASS_MAX_DAYS 90\nPASS_MAX_DAYS=60\n", "PASS_MAX_DAYS 90\n"),
        (
            "PASS_MAX_DAYS 90\n\nUMASK=022\n",
            "PASS_MAX_DAYS 90\n\nUMASK=022\n",
        ),
    ] {
        assert_eq!(
            set_login_defs_directive(content, "PASS_MAX_DAYS", "90", true),
            expected,
            "{content:?}"
        );
    }
}

/// A removed duplicate can be all that stood between another entry and a line
/// with no space or tab, and that entry must keep its value.
#[test]
fn removing_a_login_defs_duplicate_does_not_spoil_the_entry_above_it() {
    for (content, name, value, neighbour, kept, expected) in [
        (
            "PASS_MIN_DAYS 1\nPASS_MAX_DAYS 90\nPASS_MIN_DAYS 0\nUMASK=022\n",
            "PASS_MIN_DAYS",
            "1",
            "PASS_MAX_DAYS",
            "90",
            "PASS_MIN_DAYS 1\nPASS_MAX_DAYS 90\n\
             # The line below is not part of PASS_MAX_DAYS\nUMASK=022\n",
        ),
        // Nothing here ever writes UMASK, so nothing would repair it later.
        (
            "PASS_MAX_DAYS 90\nUMASK 027\nPASS_MAX_DAYS = 90\nPASS_MAX_DAYS 60\nMAIL_DIR=/x\n",
            "PASS_MAX_DAYS",
            "90",
            "UMASK",
            "027",
            "PASS_MAX_DAYS 90\nUMASK 027\n\
             # The line below is not part of UMASK\nMAIL_DIR=/x\n",
        ),
        // The line below the removed one is an entry of its own.
        (
            "PASS_MAX_DAYS 90\nUMASK 027\nPASS_MAX_DAYS 60\nMAIL_DIR /x\n",
            "PASS_MAX_DAYS",
            "90",
            "UMASK",
            "027",
            "PASS_MAX_DAYS 90\nUMASK 027\nMAIL_DIR /x\n",
        ),
    ] {
        let updated = set_login_defs_directive(content, name, value, true);
        assert_eq!(updated, expected, "{content:?}");
        assert_eq!(
            login_defs_definitions(&updated, neighbour)
                .each_ref()
                .map(Option::as_deref),
            [Some(kept), Some(kept)],
            "{content:?}"
        );
        assert_eq!(
            set_login_defs_directive(&updated, name, value, true),
            updated,
            "a second write changes nothing: {content:?}"
        );
    }
}

/// `pam_unix` takes a carriage return as part of the value, so the line written
/// has none. The other lines keep theirs.
#[test]
fn the_written_login_defs_line_has_no_carriage_return() {
    assert_eq!(
        set_login_defs_directive(
            "UMASK 022\r\nPASS_MAX_DAYS 99999\r\nUSERGROUPS_ENAB yes\r\n",
            "PASS_MAX_DAYS",
            "90",
            true
        ),
        "UMASK 022\r\nPASS_MAX_DAYS 90\nUSERGROUPS_ENAB yes\r\n"
    );
}

/// A line that was joined before the write is left as it is: The writer guards
/// against what it causes and does not edit the entries of other keys.
#[test]
fn a_login_defs_line_joined_before_the_write_is_left_alone() {
    let content = "PASS_MAX_DAYS 99999\nUMASK 027\nMAIL_DIR=/x\n";
    assert_eq!(
        set_login_defs_directive(content, "PASS_MAX_DAYS", "90", true),
        "PASS_MAX_DAYS 90\nUMASK 027\nMAIL_DIR=/x\n"
    );
}

/// shadow reads these numbers with `strtol` in base 0.
#[test]
fn a_login_defs_number_follows_c_and_not_decimal() {
    for (value, expected) in [
        ("90", Some(90)),
        ("+90", Some(90)),
        ("-1", Some(-1)),
        ("0", Some(0)),
        ("0100000", Some(32768)),
        ("-010", Some(-8)),
        ("0x5a", Some(90)),
        ("0X5A", Some(90)),
        ("090", None),
        ("0x", None),
        ("0x-5", None),
        ("--5", None),
        ("", None),
        ("-", None),
        ("= 90", None),
        ("90 # note", None),
        ("99999999999999999999", None),
    ] {
        assert_eq!(login_defs_number(value), expected, "{value:?}");
    }
}

/// `getdef_num` stops at `INT_MAX`, and `getdef_long` does not.
#[test]
fn a_login_defs_int_stops_where_c_does() {
    for (value, int, long) in [
        ("90", Some(90), Some(90)),
        ("-1", Some(-1), Some(-1)),
        ("2147483647", Some(2_147_483_647), Some(2_147_483_647)),
        ("2147483648", None, Some(2_147_483_648)),
        ("3000000000", None, Some(3_000_000_000)),
        ("0x80000000", None, Some(2_147_483_648)),
        ("090", None, None),
    ] {
        assert_eq!(login_defs_int(value), int, "{value:?}");
        assert_eq!(login_defs_number(value), long, "{value:?}");
    }
}
