#![cfg(test)]
//
// The module declaration that pulls this file in is already gated, so this
// inner attribute changes nothing about what is compiled. It is here so the
// file says what it is on its own terms: several validators decide test
// context by looking for `cfg(test)` in the file they are reading, and a test
// module that moved out of its source file would otherwise be judged as
// production code by every one of them.

//! Unit tests for [`ssh`](super).
//!
//! Split out of `executor/ssh.rs`. This file sits in the `executor/ssh/`
//! directory beside it, which the 2018 path rules allow with no `mod.rs` and
//! no `#[path]`, so `super` still resolves to `crate::executor::ssh` and
//! every import carried across unchanged, private items included.

use super::*;
use std::os::unix::fs::PermissionsExt;

#[test]
fn connect_error_carries_reason_and_no_hint_on_network_failure() {
    // openssh's `{e:#}` for a closed port; the reason must reach the user
    // and a genuine network fault must never get the auth hint.
    let detail = "failed to connect to the remote host: connect to host 10.0.0.5 port 22: Connection refused";
    let msg = connect_error_message("10.0.0.5", detail);
    assert!(msg.starts_with("Failed to connect to 10.0.0.5: "));
    assert!(msg.contains("Connection refused"), "reason surfaced: {msg}");
    assert!(
        !msg.contains("ssh-add"),
        "network failure must not get the auth hint: {msg}"
    );
}

#[test]
fn connect_error_appends_hint_on_auth_failure() {
    let detail =
        "failed to connect to the remote host: root@10.0.0.5: Permission denied (publickey).";
    let msg = connect_error_message("10.0.0.5", detail);
    assert!(
        msg.contains("Permission denied (publickey)"),
        "reason surfaced: {msg}"
    );
    assert!(
        msg.contains("ssh-add"),
        "auth failure gets the ssh-agent/key hint: {msg}"
    );
}

/// A host that wants a key and then the account password accepts the key
/// and leaves only keyboard-interactive on offer. The key hint would send the
/// operator after a key that already worked (#185).
#[test]
fn connect_error_names_the_second_factor_where_only_a_prompt_is_left() {
    for detail in [
        "failed to connect to the remote host: root@10.0.0.5: Permission denied (keyboard-interactive).",
        "Permission denied (password,keyboard-interactive).",
    ] {
        let msg = connect_error_message("10.0.0.5", detail);
        assert!(msg.contains("--ssh-control-path"), "{msg}");
        assert!(!msg.contains("ssh-add"), "{msg}");
    }
    // Publickey still on offer is a key problem, as before.
    let msg = connect_error_message(
        "10.0.0.5",
        "Permission denied (publickey,keyboard-interactive).",
    );
    assert!(msg.contains("ssh-add"), "{msg}");
    assert!(!msg.contains("--ssh-control-path"), "{msg}");
}

#[test]
fn tee_command_round_trips_newline_terminated_content() {
    // A remote apply→rollback cycle must not grow files: content that
    // already ends in a newline gets no separator before the delimiter.
    let content = "Hello!\n";
    let delim = unique_delimiter(content);
    let cmd = tee_command(Path::new("/tmp/t"), content);
    assert!(
        cmd.ends_with(&format!("<< '{delim}'\n{content}{delim}")),
        "newline-terminated content must not be doubled: {cmd}"
    );
}

#[test]
fn tee_command_terminates_bare_content_with_single_newline() {
    let content = "Hello!";
    let delim = unique_delimiter(content);
    let cmd = tee_command(Path::new("/tmp/t"), content);
    assert!(
        cmd.ends_with(&format!("<< '{delim}'\n{content}\n{delim}")),
        "bare content gains exactly one heredoc newline: {cmd}"
    );
}

#[test]
fn tee_command_writes_empty_content_as_empty_body() {
    let delim = unique_delimiter("");
    let cmd = tee_command(Path::new("/tmp/t"), "");
    assert!(
        cmd.ends_with(&format!("<< '{delim}'\n{delim}")),
        "empty content must produce an empty heredoc body: {cmd}"
    );
}

/// What a host sent back for a probe.
fn host_said(stdout: &str, stderr: &str, exit_code: i32) -> CommandOutput {
    CommandOutput {
        stdout: stdout.to_string(),
        stderr: stderr.to_string(),
        exit_code,
    }
}

/// Lists `path` as `read_dir` does, with a local shell in place of the
/// connection.
fn listing_of(path: &Path) -> Result<Vec<PathBuf>> {
    let output = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(listing_command(path))
        .output()
        .expect("run the listing under a real shell");
    parse_listing(
        path,
        &CommandOutput {
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            exit_code: output.status.code().unwrap_or(-1),
        },
    )
}

/// A path below a file fails for root as well, which a directory with no
/// permission bits does not, so this asks the same question wherever it runs.
#[test]
fn a_listing_that_failed_is_an_error_and_a_missing_directory_is_empty() {
    let dir = ScratchDir::new("listing");
    let file = dir.path().join("10 local.rules");
    std::fs::write(&file, b"-D\n").expect("write fixture file");

    assert_eq!(
        listing_of(dir.path()).expect("the directory lists"),
        [file.clone()]
    );
    assert!(
        listing_of(&dir.path().join("missing"))
            .expect("a missing directory is not an error")
            .is_empty()
    );

    // A linked directory lists as the one it points to, under its own name.
    let link = dir.path().join("linked");
    std::os::unix::fs::symlink(dir.path(), &link).expect("link the directory");
    let mut linked = listing_of(&link).expect("a linked directory lists");
    linked.sort();
    assert_eq!(linked, [link.join("10 local.rules"), link.join("linked")]);

    let dangling = dir.path().join("dangling");
    std::os::unix::fs::symlink(dir.path().join("missing"), &dangling).expect("link to nothing");
    assert!(
        listing_of(&dangling)
            .expect("a link to a missing directory is not an error")
            .is_empty()
    );

    let error = listing_of(&file.join("below")).expect_err("a failed listing is not empty");
    assert!(error.to_string().contains("Not a directory"), "{error}");
}

/// What the dynamic loader prints, for any directory, when `find` lacks a
/// library. It ends in the words `find` uses for a missing directory.
const FIND_CANNOT_START: &str = "find: error while loading shared libraries: libselinux.so.1: \
    cannot open shared object file: No such file or directory\n";

/// Each of these failures once read as the whole content of the directory. The
/// first is the one an unprivileged login meets, and its reason has to survive
/// for a scan to offer root.
#[test]
fn a_listing_reads_as_empty_only_when_find_says_the_directory_is_missing() {
    let path = Path::new("/etc/audit/rules.d");
    let listing = |stdout: &str, stderr: &str, exit_code| {
        parse_listing(
            path,
            &CommandOutput {
                stdout: stdout.to_string(),
                stderr: stderr.to_string(),
                exit_code,
            },
        )
    };

    let refused = listing("", "find: '/etc/audit/rules.d': Permission denied\n", 1)
        .expect_err("a refusal is not an empty directory");
    assert!(
        hardener_common::error::is_permission_denied(&refused),
        "{refused}"
    );
    for (stdout, stderr, exit_code) in [
        ("", "sh: 1: find: not found\n", 127),
        ("", "", -1),
        // A listing cut short is not the whole directory.
        (
            "/etc/audit/rules.d/audit.rules\n",
            "find: '/etc/audit/rules.d': Input/output error\n",
            1,
        ),
        // `find` never started. The loader exits 127 here, and the second row
        // leaves the text alone to settle it.
        ("", FIND_CANNOT_START, 127),
        ("", FIND_CANNOT_START, 1),
        // The code settles this one: `find` exits 1 for a missing directory.
        (
            "",
            "find: '/etc/audit/rules.d': No such file or directory\n",
            127,
        ),
    ] {
        assert!(
            listing(stdout, stderr, exit_code).is_err(),
            "{stderr:?} with exit {exit_code}"
        );
    }

    // The control: A shell that warns about its locale first still leaves a
    // host without the directory readable, and so does BusyBox, which does not
    // quote the path.
    for missing in [
        "bash: warning: setlocale: LC_ALL: cannot change locale (sv_SE.UTF-8)\n\
         find: '/etc/audit/rules.d': No such file or directory\n",
        "find: /etc/audit/rules.d: No such file or directory\n",
    ] {
        assert!(
            listing("", missing, 1)
                .expect("a missing directory is not an error")
                .is_empty(),
            "{missing:?}"
        );
    }
}

#[test]
fn parse_stat_zero_perm_file_is_not_confused_with_missing() {
    // A remote 0000-perm regular file (e.g. Arch's /etc/shadow): rollback reads
    // mode 0 as "did not exist" and deletes it, so an existing file must never
    // parse to mode 0. Parity with local.rs::metadata_of_zero_perm_file_*.
    let meta =
        parse_metadata_probe(&host_said("regular empty file 0 0 0 0\nE\n", "", 0)).expect("parse");
    assert!(meta.exists && meta.is_file);
    assert_ne!(
        meta.mode, 0,
        "existing 0000-perm remote file must not report mode 0"
    );
    assert_eq!(
        meta.mode & 0o777,
        0,
        "permission bits must still read as 0000"
    );
}

#[test]
fn parse_stat_directory_preserves_perms_and_type() {
    let meta =
        parse_metadata_probe(&host_said("directory 755 4096 0 0\nE\n", "", 0)).expect("parse");
    assert!(meta.is_dir);
    assert_eq!(meta.mode & 0o777, 0o755);
    assert_ne!(meta.mode & 0o170000, 0, "type bit present for existing dir");
}

#[test]
fn parse_stat_regular_file_parses_all_fields() {
    // rsplitn from the right: gid=42, uid=0, size=1234, mode=640, type="regular file".
    let meta =
        parse_metadata_probe(&host_said("regular file 640 1234 0 42\nE\n", "", 0)).expect("parse");
    assert_eq!(meta.mode & 0o777, 0o640);
    assert_eq!(meta.size, 1234);
    assert_eq!(meta.uid, 0);
    assert_eq!(meta.gid, 42);
}

/// What GNU `stat` prints for a missing path, copied from a real run.
const STAT_ABSENT: &str = "stat: cannot statx '/etc/gone': No such file or directory\n";

/// What the dynamic loader prints, for any path, when `stat` needs a library
/// the host does not have. Copied from a real run of a `stat` edited to name one.
const STAT_CANNOT_START: &str = "stat: error while loading shared libraries: libq.so.6: \
    cannot open shared object file: No such file or directory\n";

/// What the dynamic loader prints, for any path, when `stat` needs a symbol
/// version that the host's library lacks. It exits 1, as `stat` does for a path
/// it cannot reach. Copied from a real run of a `stat` edited to name one.
const STAT_VERSION_MISSING: &str = "stat: /usr/lib/libc.so.6: version `GLIBC_9.99' not found \
    (required by stat)\n";

/// What the dynamic loader prints before every program when a preload library is
/// gone. The program then runs normally. Copied from a real run.
const PRELOAD_WARNING: &str = "ERROR: ld.so: object '/nonexistent/libgone.so' from LD_PRELOAD \
    cannot be preloaded (cannot open shared object file): ignored.\n";

/// What GNU `stat` prints for a path under a directory the user may not search.
const STAT_DENIED: &str = "stat: cannot statx '/etc/audit/rules.d': Permission denied\n";

#[test]
fn probe_marks_existing_but_unreadable_path_as_unverifiable() {
    // The whole point of the change: `stat` failed on a path that is there.
    // Reporting this as absent is what let rollback delete /etc/passwd.
    let err = parse_metadata_probe(&host_said("E\n", "", 0)).expect_err("must not report absence");
    let message = format!("{err:#}");
    assert!(
        message.contains("could not be read"),
        "error must say the metadata was unreadable, got: {message}"
    );
}

#[test]
fn probe_reports_confirmed_absence_as_ok() {
    // `stat` named the path as missing and printed no metadata: absence is
    // confirmed, and this must stay a non-error so hosts lacking an optional
    // path still work.
    let meta = parse_metadata_probe(&host_said("", STAT_ABSENT, 1))
        .expect("confirmed absence is not an error");
    assert!(!meta.exists);
    assert_eq!(
        meta.mode, 0,
        "absent path keeps the mode-0 'did not exist' sentinel"
    );
}

#[test]
fn probe_trusts_a_parsed_stat_line_over_a_losing_marker() {
    // The path can be removed between the two. A parsed stat line is the
    // stronger evidence.
    let meta = parse_metadata_probe(&host_said("regular file 640 1234 0 42\n", STAT_ABSENT, 1))
        .expect("a stat line wins over the marker");
    assert!(meta.exists);
    assert_eq!(meta.mode & 0o777, 0o640);
}

#[test]
fn probe_rejects_an_unrecognised_marker() {
    // A shell that emitted something else entirely must not be read as absence.
    parse_metadata_probe(&host_said("something unexpected\n", STAT_ABSENT, 1))
        .expect_err("an unrecognised marker must not report absence");
}

#[test]
fn probe_rejects_empty_or_whitespace_only_output() {
    // The original bug's second, unreported arm: completely empty command
    // output (a dropped connection, a shell that printed nothing at all)
    // read as confirmed absence too, not just the `NOTFOUND` sentinel.
    // Only a message from `stat` naming the path missing may confirm absence.
    for stdout in ["", "\n", "   \n", "\n\n   \n"] {
        let err = parse_metadata_probe(&host_said(stdout, "", 0))
            .expect_err("empty or whitespace-only output must not confirm absence");
        let message = format!("{err:#}");
        assert!(
            message.contains("the probe answered \"\""),
            "error must name what was actually received, got: {message}"
        );
    }
}

#[test]
fn path_exists_probe_confirms_presence() {
    for stderr in ["", PRELOAD_WARNING] {
        let exists =
            parse_path_exists_probe(&host_said("E\n", stderr, 0)).expect("a bare E must parse");
        assert!(exists, "E must report presence");
    }
}

#[test]
fn path_exists_probe_confirms_absence() {
    for message in [
        STAT_ABSENT,
        "stat: cannot statx '/etc/hosts/child': Not a directory\n",
        "stat: cannot stat '/etc/gone': No such file or directory (os error 2)\n",
        "stat: cannot stat '/etc/hosts/child': Not a directory (os error 20)\n",
        "stat: can't stat '/etc/gone': No such file or directory\n",
    ] {
        for stderr in [message.to_string(), format!("{PRELOAD_WARNING}{message}")] {
            let exists = parse_path_exists_probe(&host_said("", &stderr, 1))
                .expect("stat named the path as missing");
            assert!(!exists, "must report absence: {stderr}");
        }
    }
}

/// Each of these once read as absence, or could: a permission failure, a `stat`
/// that cannot start, noise ahead of an answer, a path that spells out the
/// reason, a shell that found no `stat` to run, and a `stat` without `-L`. Exit
/// code 1 is used throughout, so that the text alone has to settle each one.
#[test]
fn path_exists_probe_never_reads_an_unanswered_question_as_absence() {
    let banner = "Last login: Tue Jan  1 00:00:00 2026";
    let preloaded = format!("{PRELOAD_WARNING}{STAT_CANNOT_START}");
    let overtaken = format!("{STAT_ABSENT}{STAT_CANNOT_START}");
    let banner_and_marker = format!("{banner}\nE");
    for (stdout, stderr) in [
        ("", STAT_DENIED),
        ("", STAT_CANNOT_START),
        ("", STAT_VERSION_MISSING),
        ("", preloaded.as_str()),
        ("", overtaken.as_str()),
        ("", PRELOAD_WARNING),
        (banner_and_marker.as_str(), ""),
        (banner, STAT_ABSENT),
        (
            "",
            "stat: cannot statx '/a: No such file or directory': Permission denied",
        ),
        ("", "bash: line 1: stat: No such file or directory"),
        ("", "sh: 1: stat: not found"),
        (
            "",
            "stat: invalid option -- 'L'\nTry 'stat --help' for more information.",
        ),
        ("", ""),
    ] {
        let err = parse_path_exists_probe(&host_said(stdout, stderr, 1))
            .expect_err("only an answer from stat may resolve to a boolean");
        let message = format!("{err}");
        assert!(
            message.contains(&format!("{stdout:?}"))
                && message.contains(&format!("{:?}", stderr.trim())),
            "error must name what was actually received, got: {message}"
        );
    }
}

/// The right words with the wrong exit code are not an answer from the probe.
/// A login script can leave such a complaint on stderr before the probe is
/// killed, and a program that never started mostly exits 126 or 127.
#[test]
fn neither_probe_confirms_absence_unless_stat_itself_exited_with_failure() {
    for exit_code in [-1, 0, 126, 127, 137, 255] {
        let output = host_said("", STAT_ABSENT, exit_code);
        parse_path_exists_probe(&output).expect_err("absence needs exit code 1");
        parse_metadata_probe(&output).expect_err("absence needs exit code 1");
    }
}

/// Stdout is not always metadata. Prose of five words or more once parsed as an
/// existing path with mode 0 and owner root, and a banner above a real metadata
/// line would become part of its file type.
#[test]
fn metadata_probe_never_reads_other_text_as_metadata() {
    let banner = "Last login: Tue Jan  1 00:00:00 2026";
    for (stdout, stderr, exit_code) in [
        (banner.to_string(), STAT_DENIED, 1),
        (banner.to_string(), STAT_ABSENT, 1),
        (format!("{banner}\nE"), "", 0),
        (format!("{banner}\nregular file 640 1234 0 42\nE"), "", 0),
    ] {
        let err = parse_metadata_probe(&host_said(&stdout, stderr, exit_code))
            .expect_err("a banner is not metadata");
        assert!(
            format!("{err}").contains(&format!("{stdout:?}")),
            "error must name the text it could not read, got: {err}"
        );
    }
}

/// Callers sort a missing privilege from other failures by the text, so the
/// reason has to survive into the error.
#[test]
fn metadata_probe_reports_a_denied_parent_as_a_permission_failure() {
    let err =
        parse_metadata_probe(&host_said("", STAT_DENIED, 1)).expect_err("denied is not absent");
    assert!(
        hardener_common::error::is_permission_denied(&err),
        "the reason must reach the caller: {err:#}"
    );
}

#[test]
fn metadata_probe_confirms_existence_and_reads_stat_in_one_round_trip() {
    let path = Path::new("/etc/shadow");
    let cmd = metadata_probe_command(path);
    assert!(
        cmd.ends_with(&path_exists_probe_command(path)),
        "the existence probe must run last, so that the exit code is its own: {cmd}"
    );
    assert!(
        cmd.contains("LC_ALL=C stat -c '%F %a %s %u %g'"),
        "the locale pin must sit on `stat` itself, since %F is translated and \
         the parser matches English only (#155): {cmd}"
    );
}

#[test]
fn metadata_probe_escapes_a_path_with_spaces() {
    // Both occurrences of the path must be escaped, or a crafted path could
    // break out of one of them.
    let cmd = metadata_probe_command(Path::new("/etc/my dir/file"));
    assert!(
        !cmd.contains("/etc/my dir/file "),
        "unescaped path leaked into the command: {cmd}"
    );
}

/// No remote command may print its answer with `|| echo`, which gives the same
/// marker for every way a command can fail. Two probes here did, and both read
/// a permission failure as absence. Comments are skipped so they can still name
/// the pattern.
#[test]
fn no_remote_command_prints_its_answer_on_failure() {
    let offenders: Vec<&str> = include_str!("../ssh.rs")
        .lines()
        .filter(|line| !line.trim_start().starts_with("//") && line.contains("|| echo"))
        .collect();
    assert!(
        offenders.is_empty(),
        "read the command's own message or exit code instead: {offenders:?}"
    );
}

// The tests above assert on substrings of the command text. A command
// with `&&`/`||` swapped, or a `stat` gated on the wrong branch, still
// contains every one of those substrings and would still pass them - that
// textual match is exactly how the original `|| echo 'NOTFOUND'` survived
// review. The tests below run the real command through a real shell
// instead, so they exercise the actual branch behaviour.

/// Scratch directory unique to one test run, so parallel test binaries and
/// repeated runs never collide. Removed on drop, including on panic, so a
/// failing assertion never leaks a directory under the system temp dir.
struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(label: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "hardener-ssh-metadata-probe-{label}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs a probe command through a real `/bin/sh -c`,
/// optionally shadowing PATH lookups with `fake_bin_dir` prepended ahead
/// of the real PATH (used to make `stat` resolve to a stand-in that
/// fails on metadata), and returns what the matching parser classifies.
/// The shell itself is located by absolute path so overriding PATH for
/// `stat` resolution never breaks finding `sh`.
fn run_probe(probe: &str, fake_bin_dir: Option<&Path>) -> CommandOutput {
    let mut command = std::process::Command::new("/bin/sh");
    command.arg("-c").arg(probe);
    if let Some(dir) = fake_bin_dir {
        let real_path = std::env::var("PATH").unwrap_or_default();
        command.env("PATH", format!("{}:{real_path}", dir.display()));
    }
    captured(command.output().expect("run the probe under a real shell"))
}

/// Converts a finished process the way `SshExecutor::run_command` does.
fn captured(output: std::process::Output) -> CommandOutput {
    host_said(
        &String::from_utf8_lossy(&output.stdout),
        &String::from_utf8_lossy(&output.stderr),
        output.status.code().unwrap_or(-1),
    )
}

/// Writes `script` as an executable `stat` in a new directory under `dir`, and
/// returns that directory for [`run_probe`] to put first on PATH.
fn fake_stat(dir: &ScratchDir, script: &str) -> PathBuf {
    let fake_bin = dir.path().join("fakebin");
    std::fs::create_dir_all(&fake_bin).expect("create fake bin dir");
    let program = fake_bin.join("stat");
    std::fs::write(&program, script).expect("write fake stat");
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
        .expect("make fake stat executable");
    fake_bin
}

#[test]
fn metadata_probe_execution_confirms_an_existing_readable_path() {
    let dir = ScratchDir::new("exists");
    let file = dir.path().join("target");
    std::fs::write(&file, b"content").expect("write fixture file");

    let output = run_probe(&metadata_probe_command(&file), None);
    assert!(
        output.stdout.ends_with("\nE\n"),
        "an existing path must be positively confirmed, got: {output:?}"
    );
    let meta = parse_metadata_probe(&output).expect("existing readable path must parse");
    assert!(meta.exists, "readable existing path must report exists");
}

#[test]
fn metadata_probe_execution_confirms_an_absent_path() {
    let dir = ScratchDir::new("absent");
    let missing = dir.path().join("does-not-exist");

    let output = run_probe(&metadata_probe_command(&missing), None);
    let meta = parse_metadata_probe(&output).expect("confirmed absence must not be an error");
    assert!(!meta.exists, "absent path must report exists = false");
}

#[test]
fn metadata_probe_execution_flags_an_existing_unreadable_path_as_unverifiable() {
    let dir = ScratchDir::new("stat-fails");
    let file = dir.path().join("target");
    std::fs::write(&file, b"content").expect("write fixture file");

    // Shadow `stat` on PATH with one that answers the existence probe and
    // fails the metadata one, the shape a `stat` without these format
    // letters produces on a real host.
    let fake_bin = fake_stat(&dir, "#!/bin/sh\n[ \"$1\" = -L ] && echo E\n");

    let output = run_probe(&metadata_probe_command(&file), Some(&fake_bin));
    assert_eq!(
        output.stdout.trim(),
        "E",
        "existing path with a failing stat must yield a bare E marker, got: {output:?}"
    );
    let err = parse_metadata_probe(&output)
        .expect_err("a path that exists but cannot be stat'd must never read as absent");
    let message = format!("{err:#}");
    assert!(
        message.contains("could not be read"),
        "error must say the metadata was unreadable, got: {message}"
    );
}

/// A `stat` that cannot start says nothing about the path, so neither probe may
/// call an existing file absent. The stand-in answers as the dynamic loader
/// does: the message on stderr and exit code 127, whatever the arguments.
#[test]
fn probes_refuse_to_call_a_path_absent_when_stat_cannot_start() {
    let dir = ScratchDir::new("loader");
    let file = dir.path().join("target");
    std::fs::write(&file, b"content").expect("write fixture file");
    let script = format!("#!/bin/sh\ncat >&2 <<'EOF'\n{STAT_CANNOT_START}EOF\nexit 127\n");
    let fake_bin = fake_stat(&dir, &script);

    let existence = run_probe(&path_exists_probe_command(&file), Some(&fake_bin));
    let metadata = run_probe(&metadata_probe_command(&file), Some(&fake_bin));
    let errors = [
        parse_path_exists_probe(&existence).expect_err("a stat that never ran is no answer"),
        parse_metadata_probe(&metadata).expect_err("a stat that never ran is not absence"),
    ];
    for err in errors {
        assert!(
            format!("{err}").contains("error while loading shared libraries"),
            "the error must carry what the host said, got: {err}"
        );
    }
}

/// A preload library that is gone makes the dynamic loader warn on stderr before
/// each program and then run it normally, so both probes must still answer.
///
/// The warning is what the test is about, so a system whose loader stays quiet,
/// as musl does, cannot ask the question.
#[test]
fn probes_still_answer_when_the_loader_warns_about_a_missing_preload_library() {
    let dir = ScratchDir::new("preload");
    let file = dir.path().join("target");
    std::fs::write(&file, b"content").expect("write fixture file");

    for (path, present) in [(file, true), (dir.path().join("gone"), false)] {
        let run = |probe: String| {
            run_probe(
                &format!("export LD_PRELOAD=/nonexistent/libgone.so; {probe}"),
                None,
            )
        };
        let existence = run(path_exists_probe_command(&path));
        let metadata = run(metadata_probe_command(&path));
        if !existence.stderr.contains("libgone.so") {
            eprintln!("unaskable: the loader here does not warn about a missing preload library");
            return;
        }

        let exists = parse_path_exists_probe(&existence).expect("a warning is not a failure");
        assert_eq!(exists, present, "path_exists, from {existence:?}");
        let meta = parse_metadata_probe(&metadata).expect("a warning is not a failure");
        assert_eq!(meta.exists, present, "file_metadata, from {metadata:?}");
        assert_eq!(meta.is_file, present, "the metadata line must be read");
    }
}

/// A path below a directory this user may not search is unknown to both
/// probes, through a real shell and the real `stat`.
///
/// Root searches any directory, so the premise is checked first and the test
/// steps aside where it cannot hold.
#[test]
fn probes_refuse_to_call_a_path_under_a_denied_parent_absent() {
    let dir = ScratchDir::new("denied");
    let closed = dir.path().join("closed");
    let file = closed.join("target");
    std::fs::create_dir(&closed).expect("create the directory to close");
    std::fs::write(&file, b"content").expect("write fixture file");
    let set_mode = |mode| {
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(mode))
            .expect("change the directory mode")
    };

    set_mode(0o000);
    let searchable_anyway = std::fs::metadata(&file).is_ok();
    let existence = run_probe(&path_exists_probe_command(&file), None);
    let metadata = run_probe(&metadata_probe_command(&file), None);
    // Reopened before any assertion, so a failing one leaves nothing behind.
    set_mode(0o700);
    if searchable_anyway {
        eprintln!("unaskable: this user searches a 0000 directory, so nothing is denied");
        return;
    }

    let errors = [
        parse_path_exists_probe(&existence).expect_err("a denied path is not absent"),
        parse_metadata_probe(&metadata).expect_err("denied metadata is not absence"),
    ];
    for err in errors {
        assert!(
            hardener_common::error::is_permission_denied(&err),
            "the reason must be the permission failure: {err:#}"
        );
    }
}

/// `path_exists` follows a link, so one that leads nowhere is absent. The
/// metadata probe still sees the link, which is what lets a checkpoint record
/// it as a link rather than as a path to delete.
#[test]
fn a_dangling_link_is_absent_to_one_probe_and_a_link_to_the_other() {
    let dir = ScratchDir::new("dangling");
    let link = dir.path().join("link");
    std::os::unix::fs::symlink("nowhere", &link).expect("create the link");

    let existence = run_probe(&path_exists_probe_command(&link), None);
    assert!(!parse_path_exists_probe(&existence).expect("a dangling link is an answer"));

    let metadata = run_probe(&metadata_probe_command(&link), None);
    let meta = parse_metadata_probe(&metadata).expect("the link itself is readable");
    assert!(meta.exists && !meta.is_file && !meta.is_dir);
}

/// An installed locale under which `stat -c '%F'` answers in another language,
/// or `None` when this machine cannot ask the question.
///
/// The search is the guard as much as the setup. A hard-coded locale name that
/// happens not to be generated would leave `stat` falling back to English, and
/// the test below would then pass without asking anything at all: it would
/// prove the pin works against output the pin was never needed for. Requiring
/// the chosen locale to actually change the answer is what makes the pass mean
/// something, and its absence a stated skip rather than a silent one.
fn a_locale_that_translates_stat(probe_file: &Path) -> Option<String> {
    let listed = std::process::Command::new("locale")
        .arg("-a")
        .output()
        .ok()?;
    let names: Vec<String> = String::from_utf8_lossy(&listed.stdout)
        .lines()
        .map(str::to_string)
        .collect();

    names.into_iter().find(|name| {
        std::process::Command::new("stat")
            .args(["-c", "%F"])
            .arg(probe_file)
            .env("LC_ALL", name)
            .output()
            .is_ok_and(|output| !String::from_utf8_lossy(&output.stdout).contains("regular"))
    })
}

/// The probe answers in English however the remote host is configured (#155).
///
/// `%F` is translated and `parse_stat_fields` matches `regular` and `directory`
/// literally, so without the `LC_ALL=C` pin a Swedish host reports `normal fil`
/// for a file and `katalog` for a directory: `is_file` goes false, checkpoint
/// capture in `hardener-state` skips a path it looked at and found, and the
/// wrong type bit lands in `mode`. `LocalExecutor` reads `std::fs::Metadata`
/// and carries no locale, so this is also what keeps the two executors
/// answering alike.
///
/// This runs the real command through a real shell under an inherited hostile
/// locale, rather than asserting that the command text contains the pin. The
/// text assertion above cannot tell a pin on `stat` from one placed where it
/// does nothing.
#[test]
fn the_metadata_probe_answers_in_english_under_a_translated_locale() {
    let dir = ScratchDir::new("locale");
    let file = dir.path().join("target");
    std::fs::write(&file, b"content").expect("write fixture file");

    let Some(locale) = a_locale_that_translates_stat(&file) else {
        eprintln!(
            "unaskable: no locale installed here translates `stat -c '%F'`, so \
             the pin cannot be exercised on this machine"
        );
        return;
    };

    for (path, is_file, is_dir) in [(file.as_path(), true, false), (dir.path(), false, true)] {
        let output = captured(
            std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(metadata_probe_command(path))
                .env("LC_ALL", &locale)
                .output()
                .expect("run the metadata probe under a translated locale"),
        );

        let meta = parse_metadata_probe(&output)
            .unwrap_or_else(|e| panic!("probe under {locale} must still parse: {e:#}"));
        assert_eq!(
            meta.is_file,
            is_file,
            "is_file for {} under {locale}, from probe output {output:?}",
            path.display()
        );
        assert_eq!(
            meta.is_dir,
            is_dir,
            "is_dir for {} under {locale}, from probe output {output:?}",
            path.display()
        );
    }
}

/// The checkpoint host key is derived by a free function rather than only
/// inside `description`, so a fleet run can predict the key a host will file
/// under before it opens a connection. Deriving it twice would let the
/// prediction and the record drift, which is the drift `host_key_for`'s own
/// documentation exists to prevent, so `description` calls this and nothing
/// else formats the string.
#[test]
fn checkpoint_host_key_names_the_account_the_target_gave() {
    assert_eq!(
        checkpoint_host_key(Some("admin"), "web-01", 22),
        "ssh://admin@web-01:22"
    );
    assert_eq!(
        checkpoint_host_key(Some("admin"), "web-01", 2222),
        "ssh://admin@web-01:2222",
        "the port is part of the key, so one machine on two ports is two keys"
    );
}

/// The defect this used to pin is fixed, and what replaces it is deliberately
/// weaker than "the two forms are always two keys".
///
/// A bare target now resolves through the operator's ssh configuration, so on a
/// host whose config really does say `User root` the two forms agree, and they
/// should: they name the same account on the same machine, and the fleet
/// collision refusal is then right to treat a run selecting both as one target
/// twice. What can no longer happen is the two agreeing because the key
/// *invented* an account nobody named. That case is covered by
/// [`a_bare_target_is_filed_under_the_resolved_user`], which is the one that
/// pins the fix; this one pins only the part that does not depend on whose
/// machine the suite runs on.
#[test]
fn checkpoint_host_key_keeps_the_target_it_was_given() {
    assert_eq!(
        checkpoint_host_key(Some("root"), "web-01", 22),
        "ssh://root@web-01:22",
        "an explicit root is still filed under root"
    );
    assert!(
        checkpoint_host_key(None, "web-01", 22).ends_with("@web-01:22"),
        "however the user resolves, the host and port are still the key's tail"
    );
}

/// An explicitly named user is never resolved: the operator said which account.
#[test]
fn an_explicit_user_is_taken_at_its_word() {
    let key = checkpoint_host_key_with(
        |_| panic!("a target that names its user must not consult ssh"),
        Some("admin"),
        "web-01",
        22,
    );
    assert_eq!(key, "ssh://admin@web-01:22");
}

/// A bare target is filed under the account ssh would actually reach, which is
/// the whole defect: the fabricated `root` made it one key with `root@host`.
#[test]
fn a_bare_target_is_filed_under_the_resolved_user() {
    let key = checkpoint_host_key_with(
        |host| {
            assert_eq!(
                host, "web-01",
                "the resolver is asked about the target host"
            );
            Some("deploy".to_string())
        },
        None,
        "web-01",
        22,
    );
    assert_eq!(key, "ssh://deploy@web-01:22");
    assert_ne!(
        key,
        legacy_checkpoint_host_key("web-01", 22),
        "a resolved bare target must not collide with an explicit root@host"
    );
}

/// A resolver that cannot answer leaves the old fabrication rather than
/// inventing a second one, so the worst case is the behaviour that shipped
/// before, which the fleet collision refusal already guards.
#[test]
fn an_unanswerable_resolver_falls_back_to_the_legacy_key() {
    let key = checkpoint_host_key_with(|_| None, None, "web-01", 22);
    assert_eq!(key, legacy_checkpoint_host_key("web-01", 22));
}

/// The account a caller reports and the account the key files under are one
/// resolution, not two that happen to agree.
///
/// This is the property the fix rests on, and the reason
/// [`effective_ssh_user`](super::effective_ssh_user) exists rather than the
/// desktop calling `resolve_ssh_user` for itself. A second resolution would
/// agree in the resolved case and disagree in the fallback, `root` against the
/// local username, which is the narrow failure that hides longest: correct on
/// every machine whose ssh answers, wrong only where it does not.
///
/// Asserted over the three shapes rather than one, since the halves can only
/// drift in a case some test does not visit.
#[test]
fn the_key_is_the_effective_user_framed_by_the_format() {
    // A plain `fn` rather than `impl Fn`, so the three cases sit in one array
    // instead of needing a binding each. Named because clippy reads the inline
    // spelling as a complex type.
    type Resolver = fn(&str) -> Option<String>;

    let cases: [(Option<&str>, Resolver, u16); 3] = [
        (
            Some("admin"),
            |_| panic!("named users are not resolved"),
            22,
        ),
        (None, |_| Some("deploy".to_string()), 2222),
        (None, |_| None, 22),
    ];

    for (named, resolve, port) in cases {
        let user = effective_ssh_user_with(resolve, named, "web-01");
        assert_eq!(
            checkpoint_host_key_with(resolve, named, "web-01", port),
            format!("ssh://{user}@web-01:{port}"),
            "named {named:?} on port {port}",
        );
    }
}

/// An explicitly named account is reported as named, never looked up.
#[test]
fn effective_ssh_user_takes_a_named_account_at_its_word() {
    assert_eq!(
        effective_ssh_user_with(
            |_| panic!("a target that names its user must not consult ssh"),
            Some("admin"),
            "web-01",
        ),
        "admin",
    );
}

/// A bare target reports the account ssh would actually reach, which is the
/// defect: the desktop's banner reported the *local* account instead, so an
/// operator connecting to a host whose `~/.ssh/config` says `User deploy` was
/// told their own name while every checkpoint went to `ssh://deploy@web-01:22`.
#[test]
fn effective_ssh_user_reports_what_the_operators_config_resolves() {
    assert_eq!(
        effective_ssh_user_with(
            |host| {
                assert_eq!(host, "web-01", "the resolver is asked about the target");
                Some("deploy".to_string())
            },
            None,
            "web-01",
        ),
        "deploy",
    );
}

/// An unanswerable resolver falls back to the account the key falls back to.
///
/// `root`, not the local username. The fallback is what a second resolution
/// would have got wrong: reporting `whoami` here would disagree with the key
/// on exactly the machines where ssh cannot be run, and nowhere else.
#[test]
fn effective_ssh_user_falls_back_to_the_same_account_the_key_does() {
    let user = effective_ssh_user_with(|_| None, None, "web-01");

    assert_eq!(user, ASSUMED_USER);
    assert_eq!(
        legacy_checkpoint_host_key("web-01", 22),
        format!("ssh://{user}@web-01:22"),
    );
}

/// The `user` line is parsed out of what ssh really prints, and the answer is
/// the one ssh gave rather than merely some answer.
///
/// A parse checked only against a hand-written fixture proves the fixture, not
/// the format. `ssh -G` opens no connection, so this costs nothing and needs no
/// host to exist. It is skipped rather than failed where ssh is absent, since
/// then the resolver is correct to answer `None`.
///
/// This asked only whether *a* non-empty user came back, which a body replaced
/// by any constant satisfies: the checkpoint key a bare target is filed under
/// could have been a fabrication and nothing would have gone red. The
/// comparison is against a second, independent reading of the same `ssh -G`
/// output, because only an independent reference can fail a constant. Its
/// ceiling is that both readings look for the same prefix, so a wrong prefix
/// would agree with itself; what it does pin is that the value is ssh's.
#[test]
fn resolve_ssh_user_parses_what_ssh_actually_prints() {
    const HOST: &str = "a-host-that-need-not-exist";

    let Ok(output) = std::process::Command::new("ssh")
        .args(["-G", "--", HOST])
        .output()
    else {
        eprintln!("skipping: no ssh on this machine");
        return;
    };
    let printed = String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| {
            line.strip_prefix("user ")
                .map(|user| user.trim().to_string())
        })
        .expect("ssh -G always reports an effective user, defaulting to the local one");

    assert_eq!(
        resolve_ssh_user(HOST),
        Some(printed),
        "the resolved user must be the one ssh itself would use for this target, \
         since it becomes the checkpoint key a bare target is filed under"
    );
}

/// The heredoc delimiter must be absent from the body it terminates.
///
/// A delimiter the content already contains ends the heredoc early, so the
/// remote write truncates the file at that line: `write_file` would report
/// success having written part of an sshd_config.
#[test]
fn the_heredoc_delimiter_grows_until_the_content_cannot_contain_it() {
    assert_eq!(
        unique_delimiter("PermitRootLogin no\n"),
        "HARDENER_EOF",
        "content that cannot collide keeps the base delimiter"
    );
    assert_eq!(
        unique_delimiter("# a comment saying HARDENER_EOF\n"),
        "HARDENER_EOFX",
        "one collision grows it by exactly one character"
    );

    let adversarial = "HARDENER_EOF and HARDENER_EOFX\n";
    let delimiter = unique_delimiter(adversarial);
    assert_eq!(
        delimiter, "HARDENER_EOFXX",
        "it keeps growing while the grown form still collides"
    );
    assert!(
        !adversarial.contains(&delimiter),
        "and the invariant that matters is the one the loop exists for: the \
         content must not contain what terminates it"
    );
}

/// A stat line short of its five fields, or with a word where a number belongs,
/// parses to nothing, and saying so is the only safe answer.
///
/// `rsplitn(5, ' ')` yields at most five parts, so a length check written the
/// other way round can never fire and the parse indexes past the end of a short
/// line. The complete line beside it is the control: a guard that refused
/// everything would pass the first two assertions on its own.
#[test]
fn a_stat_line_missing_or_garbling_fields_parses_to_nothing() {
    assert!(
        parse_stat_fields("regular file 640").is_none(),
        "three fields cannot fill five, and a partial parse would invent a mode"
    );
    assert!(
        parse_stat_fields("").is_none(),
        "an empty line is the shape a failed `stat` leaves behind"
    );
    for line in [
        "regular file rw- 1234 0 42",
        "regular file 640 big 0 42",
        "regular file 640 1234 root 42",
        "regular file 640 1234 0 shadow",
    ] {
        assert!(
            parse_stat_fields(line).is_none(),
            "a word in a numeric field must not become 0: {line}"
        );
    }
    assert!(
        parse_stat_fields("regular file 640 1234 0 42").is_some(),
        "the control: a complete line still parses"
    );
}

/// `is_file` must mean over ssh what it means locally.
///
/// `LocalExecutor` answers from `std::fs::Metadata::is_file`, which is false for
/// a device. This reader used to accept any `%F` containing the word `file`,
/// which made `character special file` and `block special file` report as files
/// here and not there, and `hardener-state/src/manager.rs:598` gates checkpoint
/// capture on this field, so the two executors disagreed about the same path.
/// The special-file rows are the ones that were wrong; the rest are the control
/// that stops the fix over-correcting into "nothing is a file".
#[test]
fn only_a_regular_file_reads_as_a_file_over_ssh() {
    for (stat_line, is_file, is_dir) in [
        ("regular file 640 1234 0 42", true, false),
        ("regular empty file 0 0 0 0", true, false),
        ("directory 755 4096 0 0", false, true),
        ("character special file 660 0 0 5", false, false),
        ("block special file 660 0 0 5", false, false),
        ("symbolic link 777 7 0 0", false, false),
    ] {
        let meta = parse_stat_fields(stat_line).expect("every line here is complete");
        assert_eq!(
            meta.is_file, is_file,
            "is_file for `{stat_line}` must match what LocalExecutor reports \
             for the same path, since checkpoint capture gates on it"
        );
        assert_eq!(meta.is_dir, is_dir, "is_dir for `{stat_line}`");
        assert_ne!(
            meta.mode, 0,
            "and every existing path keeps a non-zero mode, or rollback reads \
             `{stat_line}` as never having existed and removes it"
        );
    }
}

/// The file-type bit survives a mode field that already carries it.
///
/// `mode` is built as `type_bit | permission_bits`, and the OR is load
/// bearing rather than cosmetic: checkpoint rollback reads `mode == 0` as
/// "did not exist at capture" and removes the path, so any existing file must
/// come back with a non-zero mode.
///
/// Normally the two operands are disjoint, `%a` reaching `0o7777` and the type
/// bit sitting at `0o100000`, which is why an XOR here looks harmless and
/// survived a mutation pass. They stop being disjoint the moment the mode
/// field parses to something overlapping the type bits, and this parser reads
/// text from the remote host rather than a trusted structure. Under XOR the
/// bits cancel, `mode` becomes 0, and a rollback deletes a file that exists.
///
/// `0o100000` is not what `stat -c %a` emits. That is the point: the contract
/// is "an existing path never reports mode 0", and it has to hold for whatever
/// arrives, not only for well-formed output.
#[test]
fn the_type_bit_is_never_cancelled_by_the_permission_field() {
    let meta = parse_stat_fields("regular file 100000 1234 0 42")
        .expect("five fields parse, whatever the mode field holds");

    assert_ne!(
        meta.mode, 0,
        "an existing path reporting mode 0 is read by checkpoint rollback as \
         absent at capture, and the path is then deleted"
    );
    assert_eq!(
        meta.mode & 0o170000,
        0o100000,
        "the regular-file type bit must be set, not cancelled: combining the \
         type bit with the permission field must add bits rather than toggle \
         them"
    );
}
