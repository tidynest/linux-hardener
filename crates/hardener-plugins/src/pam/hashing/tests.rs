#![cfg(test)]
//
// The module declaration that pulls this file in is already gated, so this
// inner attribute changes nothing about what is compiled. It is here so the
// file says what it is on its own terms: several validators decide test
// context by looking for `cfg(test)` in the file they are reading.

//! Unit tests for [`hashing`](super).
//!
//! Every fixture below is shaped on a file a distribution ships, read from its
//! package on 2026-11-15: Ubuntu 24.04 (this machine), Ubuntu 26.04
//! (`login.defs` 1:4.17.4-2ubuntu3, `libpam-runtime` 1.7.0-5ubuntu3.2),
//! CentOS Stream 9 and 10 (`shadow-utils.login.defs`, `authselect`), and
//! openSUSE Factory (`shadow-login_defs-suse.patch`, `common-password.pamd`).

use super::*;
use hardener_core::PolicyException;

const UBUNTU_2404_LOGIN_DEFS: &str =
    "PASS_MAX_DAYS 99999\nENCRYPT_METHOD SHA512\n#YESCRYPT_COST_FACTOR 5\n";
const UBUNTU_2404_COMMON_PASSWORD: &str = "\
# here are the per-package modules (the \"Primary\" block)
password\t[success=1 default=ignore]\tpam_unix.so obscure yescrypt
# here's the fallback if no module succeeds
password\trequisite\t\t\tpam_deny.so
password\trequired\t\t\tpam_permit.so
";
const RHEL9_LOGIN_DEFS: &str = "ENCRYPT_METHOD SHA512\nSHA_CRYPT_MAX_ROUNDS 100000\n";
const RHEL9_SYSTEM_AUTH: &str = "\
auth        sufficient    pam_unix.so yescrypt nullok
password    requisite     pam_pwquality.so local_users_only
password    sufficient    pam_unix.so sha512 shadow nullok use_authtok
password    required      pam_deny.so
";
const RHEL10_LOGIN_DEFS: &str = "ENCRYPT_METHOD YESCRYPT\n#YESCRYPT_COST_FACTOR 5\n";
const RHEL10_SYSTEM_AUTH: &str =
    "password    sufficient    pam_unix.so yescrypt shadow nullok use_authtok\n";
const OPENSUSE_LOGIN_DEFS: &str = "UMASK 022\nENCRYPT_METHOD SHA512\n";
const OPENSUSE_COMMON_PASSWORD: &str = "password\trequired\tpam_unix.so\tnullok\n";

/// A probe from a host that can do everything: yescrypt in all three, a
/// Linux-PAM that reads the cost factor, no FIPS, and no stored hashes.
fn capable() -> HostProbe {
    HostProbe {
        pam_unix_yescrypt: Tri::Yes,
        libcrypt_yescrypt: Tri::Yes,
        shadow_yescrypt: Tri::Yes,
        pam_reads_cost_factor: Tri::Yes,
        fips: Tri::No,
        stored: StoredHashes::Schemes(vec![]),
    }
}

/// Ubuntu 24.04: everything but the cost factor, which PAM 1.5.3 ignores.
fn ubuntu_2404() -> HostProbe {
    HostProbe {
        pam_reads_cost_factor: Tri::No,
        ..capable()
    }
}

/// RHEL 9: pam_unix and libcrypt have yescrypt, shadow 4.9 was built without.
fn rhel9() -> HostProbe {
    HostProbe {
        shadow_yescrypt: Tri::No,
        pam_reads_cost_factor: Tri::No,
        ..capable()
    }
}

fn lines(file: &'static str, content: &str) -> Vec<PamUnixLine> {
    pam_unix_password_lines(file, content)
}

fn config_with(directives: &[(&str, &str)]) -> PluginConfig {
    let mut config = PluginConfig::default();
    for (key, value) in directives {
        config
            .directives
            .insert((*key).to_string(), (*value).to_string());
    }
    config
}

fn exception(value: &str) -> PolicyException {
    PolicyException {
        value: value.to_string(),
        allowed: true,
        reason: "accepted by the security team".to_string(),
        approved_by: None,
        approved_date: None,
        ticket: None,
        expires: None,
    }
}

// --- the stack parser -------------------------------------------------------

#[test]
fn a_bracketed_control_field_with_spaces_does_not_hide_the_module() {
    let found = lines("/etc/pam.d/common-password", UBUNTU_2404_COMMON_PASSWORD);
    assert_eq!(
        found,
        vec![PamUnixLine {
            file: "/etc/pam.d/common-password".to_string(),
            method: Some(HashMethod::Yescrypt),
            rounds: None,
        }]
    );
}

#[test]
fn only_password_lines_count_and_auth_lines_are_ignored() {
    let found = lines("/etc/pam.d/system-auth", RHEL9_SYSTEM_AUTH);
    assert_eq!(found.len(), 1, "the auth line hashes nothing: {found:?}");
    assert_eq!(found[0].method, Some(HashMethod::Sha512));
}

#[test]
fn a_comment_ends_the_line_wherever_it_starts() {
    let found = lines(
        "/etc/pam.d/passwd",
        "password required pam_unix.so shadow # sha512 was here\n",
    );
    assert_eq!(
        found[0].method, None,
        "a commented argument is not an argument"
    );
    assert!(lines("/etc/pam.d/passwd", "# password required pam_unix.so md5\n").is_empty());
}

#[test]
fn a_continued_line_is_one_line_and_the_last_algorithm_wins() {
    let found = lines(
        "/etc/pam.d/passwd",
        "-Password required /usr/lib64/security/pam_unix.so md5 \\\n    yescrypt rounds=4 rounds=7\n",
    );
    assert_eq!(
        found,
        vec![PamUnixLine {
            file: "/etc/pam.d/passwd".to_string(),
            method: Some(HashMethod::Yescrypt),
            rounds: Some("7".to_string()),
        }]
    );
}

#[test]
fn the_password_setting_services_include_newusers() {
    // shadow built with PAM sets newusers' passwords through a service of
    // that name (src/newusers.c), and Arch's shadow 4.13 packaging shipped
    // one naming sha512.
    for service in ["passwd", "chpasswd", "newusers"] {
        let file = format!("/etc/pam.d/{service}");
        assert!(
            HASHING_STACK_FILES.contains(&file.as_str()),
            "{file} is not read"
        );
    }
}

/// Linux-PAM's own order: `/etc/pam.d`, then `/usr/lib/pam.d`, then the
/// vendor directory (`/usr/etc/pam.d` on openSUSE), each only where the one
/// before has no such file.
#[tokio::test]
async fn a_stack_file_is_read_where_linux_pam_looks_for_it() {
    use hardener_common::executor::MockExecutor;
    use std::sync::Arc;

    let read = |executor: MockExecutor| async move {
        let ctx = Context::with_executor(Arc::new(executor));
        read_stack_file(&ctx, "/etc/pam.d/common-password").await
    };
    let found = |path: &str| Ok(Some((path.to_string(), "x\n".to_string())));

    assert_eq!(
        read(
            MockExecutor::new()
                .with_file("/etc/pam.d/common-password", "x\n")
                .with_file("/usr/lib/pam.d/common-password", "y\n")
        )
        .await,
        found("/etc/pam.d/common-password"),
        "the administrator's copy wins"
    );
    assert_eq!(
        read(MockExecutor::new().with_file("/usr/lib/pam.d/common-password", "x\n")).await,
        found("/usr/lib/pam.d/common-password"),
        "openSUSE Factory installs common-password here"
    );
    assert_eq!(
        read(
            MockExecutor::new()
                .with_file("/usr/lib/pam.d/common-password", "x\n")
                .with_file("/usr/etc/pam.d/common-password", "y\n")
        )
        .await,
        found("/usr/lib/pam.d/common-password"),
        "/usr/lib/pam.d comes before the vendor directory"
    );
    assert_eq!(
        read(MockExecutor::new().with_file("/usr/etc/pam.d/common-password", "x\n")).await,
        found("/usr/etc/pam.d/common-password")
    );
    assert_eq!(read(MockExecutor::new()).await, Ok(None));
    assert_eq!(
        read(
            MockExecutor::new()
                .with_read_permission_denied("/etc/pam.d/common-password")
                .with_file("/usr/lib/pam.d/common-password", "x\n")
        )
        .await,
        Err(("/etc/pam.d/common-password".to_string(), true)),
        "an /etc copy that cannot be read is still the one PAM obeys"
    );
}

#[test]
fn another_module_naming_an_algorithm_is_not_pam_unix() {
    assert!(
        lines(
            "/etc/pam.d/passwd",
            "password required pam_unix2.so sha512\n"
        )
        .is_empty()
    );
    assert!(lines("/etc/pam.d/passwd", "password include system-auth\n").is_empty());
}

// --- how each reader takes ENCRYPT_METHOD -----------------------------------

#[test]
fn shadow_takes_the_spelling_exactly_and_pam_unix_takes_it_loosely() {
    assert_eq!(
        HashMethod::from_login_defs("YESCRYPT"),
        Some(HashMethod::Yescrypt)
    );
    assert_eq!(HashMethod::from_login_defs("yescrypt"), None);
    assert_eq!(
        pam_login_defs_method("yescrypt"),
        Some(HashMethod::Yescrypt)
    );
    assert_eq!(pam_login_defs_method("SHA512"), Some(HashMethod::Sha512));
    assert_eq!(
        pam_login_defs_method("DES"),
        None,
        "pam_unix has no DES token"
    );
    assert_eq!(
        pam_login_defs_method("BCRYPT"),
        None,
        "pam_unix calls it blowfish"
    );
}

#[test]
fn the_ranking_runs_weakest_first() {
    assert!(HashMethod::Des < HashMethod::Md5);
    assert!(HashMethod::Bcrypt < HashMethod::Sha512);
    assert!(HashMethod::Sha512 < HashMethod::Yescrypt);
}

// --- the probe ---------------------------------------------------------------

#[test]
fn a_complete_probe_is_read_line_by_line() {
    let probe = parse_host_probe(
        "pam_unix_yescrypt=yes\npam_unix_cost_factor=no\nlibcrypt_yescrypt=yes\n\
         shadow_yescrypt=yes\nfips=no\nshadow=read\nscheme=yescrypt\nscheme=sha512\nend=1\n",
    );
    assert_eq!(probe.yescrypt(), Tri::Yes);
    assert_eq!(probe.pam_reads_cost_factor, Tri::No);
    assert_eq!(probe.fips, Tri::No);
    assert_eq!(
        probe.stored,
        StoredHashes::Schemes(vec!["yescrypt".to_string(), "sha512".to_string()])
    );
}

#[test]
fn a_probe_that_did_not_finish_counts_nothing() {
    let probe = parse_host_probe("pam_unix_yescrypt=yes\nshadow=read\nscheme=md5\n");
    assert!(matches!(probe.stored, StoredHashes::Unknown(_)));
    assert_eq!(probe.yescrypt(), Tri::Unknown);
}

#[test]
fn one_component_without_yescrypt_is_enough_to_say_no() {
    assert_eq!(rhel9().yescrypt(), Tri::No);
    let partial = HostProbe {
        libcrypt_yescrypt: Tri::Unknown,
        ..capable()
    };
    assert_eq!(partial.yescrypt(), Tri::Unknown);
}

#[test]
fn the_real_probe_script_reports_schemes_and_never_a_hash() {
    let dir = std::env::temp_dir().join(format!("hardener-191-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let shadow = dir.join("shadow");
    std::fs::write(
        &shadow,
        "root:$y$j9T$SALTSALTSALTSALT$HASHHASHHASHHASH:20000:0:99999:7:::\n\
         alice:$6$rounds=5000$SALTSALT$HASHHASH:20000:0:99999:7:::\n\
         bob:$1$SALTSALT$HASHHASH:20000:0:99999:7:::\n\
         carol:abCDefGHijKLm:20000:0:99999:7:::\n\
         locked:!$6$SALTSALT$HASHHASH:20000:0:99999:7:::\n\
         daemon:*:20000:0:99999:7:::\n\
         empty::20000:0:99999:7:::\n\
         last:$2b$12$SALTSALTSALTSALTSALTSOHASHHASHHASHHASHHASHHASHHAS:20000:0:99999:7:::",
    )
    .expect("fixture");
    let output = std::process::Command::new("sh")
        .args(["-c", HOST_PROBE_SCRIPT, "sh"])
        .arg(&shadow)
        .output()
        .expect("sh runs");
    let _ = std::fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&output.stdout);

    for leak in ["SALT", "HASH", "abCD", "root", "alice", "$", ":"] {
        assert!(
            !stdout.contains(leak),
            "the probe printed {leak:?}, which only a hash or a user name holds: {stdout}"
        );
    }
    let probe = parse_host_probe(&stdout);
    assert_eq!(
        probe.stored,
        StoredHashes::Schemes(
            ["yescrypt", "sha512", "md5", "des", "bcrypt"]
                .map(str::to_string)
                .to_vec()
        ),
        "locked, disabled and empty fields are not hashes, and a last line with no \
         newline still counts: {stdout}"
    );
}

#[test]
fn the_real_probe_script_says_absent_for_a_missing_shadow() {
    let output = std::process::Command::new("sh")
        .args([
            "-c",
            HOST_PROBE_SCRIPT,
            "sh",
            "/nonexistent/hardener-191/shadow",
        ])
        .output()
        .expect("sh runs");
    let probe = parse_host_probe(&String::from_utf8_lossy(&output.stdout));
    assert_eq!(probe.stored, StoredHashes::Absent);
}

/// A throwaway directory laid out as another distribution's `/`, removed when
/// dropped. Only what a test writes into it exists there.
struct FakeRoot(std::path::PathBuf);

impl FakeRoot {
    fn new(name: &str) -> FakeRoot {
        let dir = std::env::temp_dir().join(format!("hardener-191-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        FakeRoot(dir)
    }

    fn file(&self, path: &str, content: &[u8]) -> &FakeRoot {
        let full = self.0.join(path.trim_start_matches('/'));
        std::fs::create_dir_all(full.parent().expect("a parent")).expect("dirs");
        std::fs::write(full, content).expect("fixture");
        self
    }

    /// The real probe script, with this tree as its root and no shadow file.
    fn probe(&self) -> HostProbe {
        let output = std::process::Command::new("sh")
            .args([
                "-c",
                HOST_PROBE_SCRIPT,
                "sh",
                "/nonexistent/hardener-191/shadow",
            ])
            .arg(&self.0)
            .output()
            .expect("sh runs");
        parse_host_probe(&String::from_utf8_lossy(&output.stdout))
    }
}

impl Drop for FakeRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A `pam_unix.so` stand-in: the strings the probe looks for, between NULs as
/// in a real `.dynstr`, linking the libcrypt soname given.
fn pam_unix_linking(soname: &str) -> Vec<u8> {
    format!("\x7fELF\0libpam.so.0\0{soname}\0yescrypt\0YESCRYPT_COST_FACTOR\0").into_bytes()
}

const LIBCRYPT_WITH_YESCRYPT: &[u8] = b"\0$y$\0$6$\0$5$\0";
const LIBCRYPT_WITHOUT_YESCRYPT: &[u8] = b"\0$6$\0$5$\0";

#[test]
fn fedora_and_rhel_libcrypt_so_2_is_found_through_pam_unix() {
    // libxcrypt.spec (CentOS Stream c9s and c10s): the main package ships only
    // libcrypt.so.2 under %{_libdir}; libcrypt.so.1 is in libxcrypt-compat.
    let root = FakeRoot::new("fedora");
    root.file(
        "/usr/lib64/security/pam_unix.so",
        &pam_unix_linking("libcrypt.so.2"),
    )
    .file("/usr/lib64/libcrypt.so.2", LIBCRYPT_WITH_YESCRYPT);
    let probe = root.probe();
    assert_eq!(probe.pam_unix_yescrypt, Tri::Yes);
    assert_eq!(probe.pam_reads_cost_factor, Tri::Yes);
    assert_eq!(
        probe.libcrypt_yescrypt,
        Tri::Yes,
        "a probe that only knew libcrypt.so.1 said unknown here"
    );
    assert_eq!(probe.fips, Tri::No, "no fips_enabled file means no FIPS");
}

#[test]
fn arch_reads_the_library_pam_unix_links_not_the_compat_one() {
    // Arch's libxcrypt is built with --enable-obsolete-api=no (libcrypt.so.2)
    // and libxcrypt-compat adds libcrypt.so.1. The compat file here lacks $y$,
    // so a yes can only have come from the library pam_unix names.
    let root = FakeRoot::new("arch");
    root.file(
        "/usr/lib/security/pam_unix.so",
        &pam_unix_linking("libcrypt.so.2"),
    )
    .file("/usr/lib/libcrypt.so.2", LIBCRYPT_WITH_YESCRYPT)
    .file("/usr/lib/libcrypt.so.1", LIBCRYPT_WITHOUT_YESCRYPT);
    assert_eq!(root.probe().libcrypt_yescrypt, Tri::Yes);
}

#[test]
fn a_linked_library_without_yescrypt_says_no_whatever_a_compat_copy_holds() {
    let root = FakeRoot::new("linked-no");
    root.file(
        "/usr/lib64/security/pam_unix.so",
        &pam_unix_linking("libcrypt.so.2"),
    )
    .file("/usr/lib64/libcrypt.so.2", LIBCRYPT_WITHOUT_YESCRYPT)
    .file("/usr/lib64/libcrypt.so.1", LIBCRYPT_WITH_YESCRYPT);
    assert_eq!(root.probe().libcrypt_yescrypt, Tri::No);
}

#[test]
fn debian_multiarch_libcrypt_so_1_is_still_found() {
    let root = FakeRoot::new("debian");
    root.file(
        "/usr/lib/x86_64-linux-gnu/security/pam_unix.so",
        &pam_unix_linking("libcrypt.so.1"),
    )
    .file(
        "/usr/lib/x86_64-linux-gnu/libcrypt.so.1",
        LIBCRYPT_WITH_YESCRYPT,
    );
    assert_eq!(root.probe().libcrypt_yescrypt, Tri::Yes);
}

#[test]
fn without_a_pam_unix_both_sonames_are_searched() {
    let root = FakeRoot::new("no-pam");
    root.file("/usr/lib64/libcrypt.so.2", LIBCRYPT_WITH_YESCRYPT);
    let probe = root.probe();
    assert_eq!(probe.pam_unix_yescrypt, Tri::Unknown);
    assert_eq!(probe.libcrypt_yescrypt, Tri::Yes);
    assert_eq!(
        probe.yescrypt(),
        Tri::Unknown,
        "an unconfirmed pam_unix is not a yes"
    );
}

#[test]
fn fips_mode_is_read_from_the_kernel_flag() {
    let root = FakeRoot::new("fips");
    root.file("/proc/sys/crypto/fips_enabled", b"1\n");
    assert_eq!(root.probe().fips, Tri::Yes);
    let off = FakeRoot::new("fips-off");
    off.file("/proc/sys/crypto/fips_enabled", b"0\n");
    assert_eq!(off.probe().fips, Tri::No);
}

// --- the target ---------------------------------------------------------------

#[test]
fn a_capable_host_outside_fips_is_held_to_yescrypt() {
    let (target, why) = method_target(&PluginConfig::default(), &capable());
    assert_eq!(target, HashMethod::Yescrypt);
    assert!(why.is_empty());
}

#[test]
fn fips_mode_holds_the_host_to_sha512_unless_the_operator_chooses_yescrypt() {
    let fips = HostProbe {
        fips: Tri::Yes,
        ..capable()
    };
    assert_eq!(
        method_target(&PluginConfig::default(), &fips).0,
        HashMethod::Sha512
    );
    let chosen = config_with(&[("ENCRYPT_METHOD", "yescrypt")]);
    assert_eq!(method_target(&chosen, &fips).0, HashMethod::Yescrypt);
}

#[test]
fn no_override_can_raise_a_host_that_lacks_yescrypt_to_it() {
    let chosen = config_with(&[("ENCRYPT_METHOD", "YESCRYPT")]);
    assert_eq!(method_target(&chosen, &rhel9()).0, HashMethod::Sha512);
    assert_eq!(
        method_target(&chosen, &HostProbe::unknown(String::new())).0,
        HashMethod::Sha512
    );
}

#[test]
fn an_override_cannot_loosen_the_algorithm() {
    let looser = config_with(&[("ENCRYPT_METHOD", "MD5")]);
    assert_eq!(method_target(&looser, &capable()).0, HashMethod::Yescrypt);
}

// --- the algorithm reading ----------------------------------------------------

#[test]
fn ubuntu_2404_hashes_user_passwords_with_yescrypt_and_group_passwords_with_sha512() {
    let stack = lines("/etc/pam.d/common-password", UBUNTU_2404_COMMON_PASSWORD);
    let reading = read_method(UBUNTU_2404_LOGIN_DEFS, &stack, &ubuntu_2404());
    assert_eq!(reading.weakest, Some(HashMethod::Sha512));
    assert_eq!(reading.display, "SHA512");
    assert_eq!(reading.notes.len(), 1, "{:?}", reading.notes);
    assert!(
        reading.notes[0].contains("shadow's own tools")
            && reading.notes[0].contains("already get yescrypt"),
        "the finding must not read as if passwd made SHA-512 hashes: {}",
        reading.notes[0]
    );
}

#[test]
fn no_shadow_only_note_where_a_stack_line_is_as_weak_as_login_defs() {
    let stack = lines(
        "/etc/pam.d/system-auth",
        "password sufficient pam_unix.so sha512 shadow\n",
    );
    let reading = read_method("ENCRYPT_METHOD SHA512\n", &stack, &capable());
    assert!(
        !reading
            .notes
            .iter()
            .any(|n| n.contains("shadow's own tools")),
        "{:?}",
        reading.notes
    );
}

#[test]
fn rhel10_is_yescrypt_on_every_path() {
    let stack = lines("/etc/pam.d/system-auth", RHEL10_SYSTEM_AUTH);
    let reading = read_method(RHEL10_LOGIN_DEFS, &stack, &capable());
    assert_eq!(reading.weakest, Some(HashMethod::Yescrypt));
    assert!(reading.notes.is_empty(), "{:?}", reading.notes);
}

#[test]
fn a_lowercase_value_is_not_one_shadow_accepts() {
    let reading = read_method("ENCRYPT_METHOD yescrypt\n", &[], &capable());
    assert_eq!(reading.weakest, None);
    assert_eq!(reading.display, "yescrypt");
}

#[test]
fn yescrypt_where_shadow_lacks_it_is_no_algorithm_at_all() {
    let reading = read_method("ENCRYPT_METHOD YESCRYPT\n", &[], &rhel9());
    assert_eq!(reading.weakest, None, "shadow 4.9 falls back to DES here");
}

#[test]
fn a_line_with_no_algorithm_and_no_login_defs_value_is_unknown() {
    let stack = lines("/etc/pam.d/common-password", OPENSUSE_COMMON_PASSWORD);
    let reading = read_method("", &stack, &capable());
    assert_eq!(reading.weakest, None);
    assert_eq!(reading.display, "not set");
}

// --- the cost readings --------------------------------------------------------

#[test]
fn pam_1_5_resets_an_out_of_range_rounds_to_5_and_pam_1_6_clamps_it() {
    let stack = lines(
        "/etc/pam.d/common-password",
        "password required pam_unix.so yescrypt rounds=1\n",
    );
    let new = read_yescrypt_cost("", &stack, &capable(), 5);
    let old = read_yescrypt_cost("", &stack, &ubuntu_2404(), 5);
    assert_eq!(new.lowest, Some(3));
    assert_eq!(old.lowest, Some(5));
    let unknown = HostProbe {
        pam_reads_cost_factor: Tri::Unknown,
        ..capable()
    };
    assert_eq!(
        read_yescrypt_cost("", &stack, &unknown, 5).lowest,
        Some(3),
        "where the release is unknown the lower answer is reported"
    );
}

#[test]
fn pam_1_5_never_reads_the_cost_factor_so_only_rounds_reaches_it() {
    let stack = lines("/etc/pam.d/common-password", UBUNTU_2404_COMMON_PASSWORD);
    let login_defs = "ENCRYPT_METHOD YESCRYPT\nYESCRYPT_COST_FACTOR 8\n";
    let old = read_yescrypt_cost(login_defs, &stack, &ubuntu_2404(), 8);
    assert_eq!(old.lowest, Some(5));
    assert_eq!(old.stack_shortfalls.len(), 1, "{:?}", old.stack_shortfalls);
    let new = read_yescrypt_cost(login_defs, &stack, &capable(), 8);
    assert_eq!(new.lowest, Some(8));
    assert!(new.stack_shortfalls.is_empty());
}

#[test]
fn rhel9_sha512_rounds_come_from_the_maximum() {
    let stack = lines("/etc/pam.d/system-auth", RHEL9_SYSTEM_AUTH);
    let reading = read_sha_rounds(RHEL9_LOGIN_DEFS, &stack, &rhel9(), 100_000);
    assert_eq!(reading.lowest, Some(100_000));
}

#[test]
fn sha_rounds_below_1000_on_the_line_fall_back_to_5000() {
    let stack = lines(
        "/etc/pam.d/system-auth",
        "password sufficient pam_unix.so sha512 rounds=500\n",
    );
    let reading = read_sha_rounds(RHEL9_LOGIN_DEFS, &stack, &rhel9(), 100_000);
    assert_eq!(reading.lowest, Some(5000));
    assert_eq!(reading.stack_shortfalls.len(), 1);
}

#[test]
fn shadow_takes_the_minimum_when_both_bounds_are_set() {
    let reading = read_sha_rounds(
        "SHA_CRYPT_MIN_ROUNDS 5000\nSHA_CRYPT_MAX_ROUNDS 100000\n",
        &[],
        &capable(),
        100_000,
    );
    assert_eq!(reading.lowest, Some(5000));
}

// --- the plan -----------------------------------------------------------------

/// 16 GiB, enough for every cost up to 10, so a test about something else
/// never meets the memory guard by accident.
const ROOMY: Result<u64, String> = Ok(16 * 1024 * 1024);

fn hashing(login_defs: &str, stack: Vec<PamUnixLine>, probe: HostProbe) -> Hashing {
    Hashing::new(
        &PluginConfig::default(),
        login_defs.to_string(),
        stack,
        probe,
        ROOMY,
    )
}

#[test]
fn ubuntu_2404_gets_yescrypt_written_and_nothing_else() {
    let h = hashing(
        UBUNTU_2404_LOGIN_DEFS,
        lines("/etc/pam.d/common-password", UBUNTU_2404_COMMON_PASSWORD),
        ubuntu_2404(),
    );
    let config = PluginConfig::default();
    assert_eq!(
        h.plan_writes(&config),
        vec![("ENCRYPT_METHOD", "YESCRYPT".to_string())]
    );
    assert!(
        h.manual_steps(&config, &h.projected(&h.plan_writes(&config)))
            .is_empty()
    );
}

#[test]
fn rhel9_already_meets_its_sha512_target_and_nothing_is_written() {
    let h = hashing(
        RHEL9_LOGIN_DEFS,
        lines("/etc/pam.d/system-auth", RHEL9_SYSTEM_AUTH),
        rhel9(),
    );
    assert_eq!(h.target, HashMethod::Sha512);
    assert!(!h.method_violated());
    assert!(h.plan_writes(&PluginConfig::default()).is_empty());
}

#[test]
fn opensuse_moves_to_yescrypt_where_it_can() {
    let h = hashing(
        OPENSUSE_LOGIN_DEFS,
        lines("/etc/pam.d/common-password", OPENSUSE_COMMON_PASSWORD),
        capable(),
    );
    let config = PluginConfig::default();
    let writes = h.plan_writes(&config);
    assert_eq!(writes, vec![("ENCRYPT_METHOD", "YESCRYPT".to_string())]);
    let projected = h.projected(&writes);
    assert!(projected.contains("UMASK 022"), "{projected}");
    assert!(h.manual_steps(&config, &projected).is_empty());
}

#[test]
fn opensuse_that_cannot_confirm_yescrypt_gets_sha512_rounds_instead() {
    let h = hashing(
        OPENSUSE_LOGIN_DEFS,
        lines("/etc/pam.d/common-password", OPENSUSE_COMMON_PASSWORD),
        HostProbe::unknown(String::new()),
    );
    let config = PluginConfig::default();
    assert_eq!(
        h.plan_writes(&config),
        vec![
            ("SHA_CRYPT_MIN_ROUNDS", "100000".to_string()),
            ("SHA_CRYPT_MAX_ROUNDS", "100000".to_string()),
        ]
    );
}

#[test]
fn a_fedora_shaped_host_on_sha512_is_moved_to_yescrypt_not_given_sha_rounds() {
    // The case a libcrypt.so.1-only probe got wrong: there it answered
    // unknown, the host was held to SHA-512 and apply wrote SHA rounds.
    let root = FakeRoot::new("fedora-plan");
    root.file(
        "/usr/lib64/security/pam_unix.so",
        &pam_unix_linking("libcrypt.so.2"),
    )
    .file("/usr/lib64/libcrypt.so.2", LIBCRYPT_WITH_YESCRYPT);
    // chpasswd is always this machine's, so the shadow answer is fixed here
    // to the one Fedora's shadow 4.15 (--with-yescrypt) gives.
    let probe = HostProbe {
        shadow_yescrypt: Tri::Yes,
        ..root.probe()
    };
    let h = hashing(
        "ENCRYPT_METHOD SHA512\n",
        lines(
            "/etc/pam.d/system-auth",
            "password sufficient pam_unix.so yescrypt shadow nullok use_authtok\n",
        ),
        probe,
    );
    assert_eq!(h.target, HashMethod::Yescrypt);
    assert_eq!(
        h.plan_writes(&PluginConfig::default()),
        vec![("ENCRYPT_METHOD", "YESCRYPT".to_string())]
    );
}

#[test]
fn only_the_maximum_is_written_where_the_minimum_already_suffices() {
    let h = hashing(
        "ENCRYPT_METHOD SHA512\nSHA_CRYPT_MIN_ROUNDS 200000\n",
        lines("/etc/pam.d/system-auth", RHEL9_SYSTEM_AUTH),
        rhel9(),
    );
    assert_eq!(
        h.plan_writes(&PluginConfig::default()),
        vec![("SHA_CRYPT_MAX_ROUNDS", "100000".to_string())],
        "pam_unix reads only the maximum"
    );
}

#[test]
fn a_fips_host_on_yescrypt_is_never_moved_down_to_sha512() {
    let fips = HostProbe {
        fips: Tri::Yes,
        ..capable()
    };
    let h = hashing(
        RHEL10_LOGIN_DEFS,
        lines("/etc/pam.d/system-auth", RHEL10_SYSTEM_AUTH),
        fips,
    );
    assert_eq!(h.target, HashMethod::Sha512);
    assert!(!h.method_violated());
    assert!(h.plan_writes(&PluginConfig::default()).is_empty());
    assert_eq!(h.cost_method, HashMethod::Yescrypt);
}

#[test]
fn a_lowercase_yescrypt_is_respelled_not_replaced() {
    let h = hashing(
        "ENCRYPT_METHOD yescrypt\n",
        vec![],
        HostProbe::unknown(String::new()),
    );
    assert_eq!(
        h.plan_writes(&PluginConfig::default()),
        vec![("ENCRYPT_METHOD", "YESCRYPT".to_string())]
    );
    let h = hashing("ENCRYPT_METHOD yescrypt\n", vec![], rhel9());
    assert_eq!(
        h.plan_writes(&PluginConfig::default())[0],
        ("ENCRYPT_METHOD", "SHA512".to_string()),
        "a shadow without yescrypt was already failing on it"
    );
}

#[test]
fn a_stack_line_naming_sha512_is_left_as_a_manual_step() {
    let h = hashing(
        RHEL10_LOGIN_DEFS,
        lines(
            "/etc/pam.d/system-auth",
            "password sufficient pam_unix.so sha512 shadow\n",
        ),
        capable(),
    );
    let config = PluginConfig::default();
    assert!(h.method_violated());
    assert!(
        h.plan_writes(&config).is_empty(),
        "login.defs is already right"
    );
    let steps = h.manual_steps(&config, &h.login_defs);
    assert_eq!(steps.len(), 1);
    assert_eq!(steps[0].0, "ENCRYPT_METHOD");
    assert!(
        steps[0].1.contains("change it to yescrypt"),
        "{}",
        steps[0].1
    );
}

#[test]
fn a_raised_cost_on_pam_1_5_needs_rounds_on_the_line() {
    let config = config_with(&[("YESCRYPT_COST_FACTOR", "7")]);
    let h = Hashing::new(
        &config,
        RHEL10_LOGIN_DEFS.to_string(),
        lines("/etc/pam.d/common-password", UBUNTU_2404_COMMON_PASSWORD),
        ubuntu_2404(),
        ROOMY,
    );
    let writes = h.plan_writes(&config);
    assert!(writes.contains(&("YESCRYPT_COST_FACTOR", "7".to_string())));
    let steps = h.manual_steps(&config, &h.projected(&writes));
    assert_eq!(steps.len(), 1, "{steps:?}");
    assert!(steps[0].1.contains("rounds=7"), "{}", steps[0].1);
}

#[test]
fn the_same_raised_cost_needs_nothing_on_the_stack_where_pam_reads_the_factor() {
    let config = config_with(&[("YESCRYPT_COST_FACTOR", "7")]);
    let h = Hashing::new(
        &config,
        RHEL10_LOGIN_DEFS.to_string(),
        lines("/etc/pam.d/system-auth", RHEL10_SYSTEM_AUTH),
        capable(),
        ROOMY,
    );
    let writes = h.plan_writes(&config);
    assert_eq!(writes, vec![("YESCRYPT_COST_FACTOR", "7".to_string())]);
    assert!(h.manual_steps(&config, &h.projected(&writes)).is_empty());
}

#[test]
fn a_cost_override_above_11_is_capped_where_every_tool_stops() {
    let config = config_with(&[("YESCRYPT_COST_FACTOR", "15")]);
    assert_eq!(
        cost_target(&config, YESCRYPT_COST_FACTOR, YESCRYPT_COST_MAX),
        11
    );
    let lower = config_with(&[("YESCRYPT_COST_FACTOR", "3")]);
    assert_eq!(
        cost_target(&lower, YESCRYPT_COST_FACTOR, YESCRYPT_COST_MAX),
        5,
        "an override only tightens"
    );
}

#[test]
fn an_exception_for_the_algorithm_stops_the_write_and_moves_the_cost_check() {
    let mut config = PluginConfig::default();
    config
        .exceptions
        .insert("ENCRYPT_METHOD".to_string(), exception("SHA512"));
    let h = Hashing::new(
        &config,
        OPENSUSE_LOGIN_DEFS.to_string(),
        lines("/etc/pam.d/common-password", OPENSUSE_COMMON_PASSWORD),
        capable(),
        ROOMY,
    );
    assert!(h.method_excepted);
    assert_eq!(h.cost_method, HashMethod::Sha512);
    let writes = h.plan_writes(&config);
    assert!(
        !writes.iter().any(|(key, _)| *key == "ENCRYPT_METHOD"),
        "{writes:?}"
    );
}

// --- the findings ---------------------------------------------------------------

#[test]
fn the_scan_names_the_algorithm_and_the_stored_hashes_but_no_hash() {
    let probe = HostProbe {
        stored: StoredHashes::Schemes(vec![
            "yescrypt".to_string(),
            "sha512".to_string(),
            "sha512".to_string(),
            "md5".to_string(),
        ]),
        ..ubuntu_2404()
    };
    let h = hashing(
        UBUNTU_2404_LOGIN_DEFS,
        lines("/etc/pam.d/common-password", UBUNTU_2404_COMMON_PASSWORD),
        probe,
    );
    let scan = scan_findings(&PluginConfig::default(), &h);
    let ids: Vec<&str> = scan
        .findings
        .iter()
        .map(|f| f.finding_id.as_str())
        .collect();
    assert_eq!(ids, vec!["pam-ENCRYPT_METHOD", STORED_HASHES_ID]);

    let method = &scan.findings[0];
    assert_eq!(method.finding_current_value, "SHA512");
    assert_eq!(method.finding_recommended_value, "YESCRYPT");
    assert_eq!(method.finding_severity, Severity::Low);
    assert_eq!(
        method.finding_exception_key.as_deref(),
        Some("ENCRYPT_METHOD")
    );
    assert!(
        method.finding_compliance.is_empty(),
        "salted SHA-512 is what DISA asks for, so preferring yescrypt fails no \
         framework's control: {:?}",
        method.finding_compliance
    );

    let stored = &scan.findings[1];
    assert_eq!(stored.finding_current_value, "1 md5, 2 sha512");
    assert_eq!(
        stored.finding_severity,
        Severity::High,
        "MD5 is the worst present"
    );
    assert!(stored.finding_compliance.is_empty());
    assert_eq!(stored.finding_exception_key, None);
}

#[test]
fn an_algorithm_below_sha512_keeps_its_compliance_mapping() {
    for (login_defs, weakest) in [
        ("ENCRYPT_METHOD MD5\n", "MD5"),
        ("ENCRYPT_METHOD SHA256\n", "SHA256"),
        ("", "not set"),
    ] {
        let h = hashing(
            login_defs,
            lines("/etc/pam.d/system-auth", RHEL10_SYSTEM_AUTH),
            capable(),
        );
        let scan = scan_findings(&PluginConfig::default(), &h);
        let method = scan
            .findings
            .iter()
            .find(|f| f.finding_id == "pam-ENCRYPT_METHOD")
            .unwrap_or_else(|| panic!("{weakest} is reported"));
        assert_eq!(method.finding_current_value, weakest);
        assert!(
            method
                .finding_compliance
                .iter()
                .any(|m| m.compliance_control_id == "IA-5(1)(d)"),
            "{weakest} is a storage weakness: {:?}",
            method.finding_compliance
        );
    }
}

#[test]
fn a_compliant_host_has_no_hashing_finding() {
    let h = hashing(
        RHEL10_LOGIN_DEFS,
        lines("/etc/pam.d/system-auth", RHEL10_SYSTEM_AUTH),
        capable(),
    );
    let scan = scan_findings(&PluginConfig::default(), &h);
    assert!(scan.findings.is_empty(), "{:?}", scan.findings);
    assert!(scan.unchecked.is_empty());
}

#[test]
fn stored_hashes_at_the_reference_are_not_weaker() {
    let stored = StoredHashes::Schemes(vec!["sha512".to_string(), "yescrypt".to_string()]);
    assert!(matches!(
        stored_hashes_finding(&stored, HashMethod::Sha512),
        StoredOutcome::Nothing
    ));
}

#[test]
fn an_unreadable_shadow_is_unchecked_and_says_root_would_help() {
    match stored_hashes_finding(&StoredHashes::Denied, HashMethod::Yescrypt) {
        StoredOutcome::Unchecked(check) => {
            assert_eq!(check.unchecked_check_id, STORED_HASHES_ID);
            assert_eq!(check.unchecked_blocker, UncheckedBlocker::Privilege);
            assert!(check.unchecked_compliance.is_empty());
        }
        _ => panic!("a denied read must be reported unchecked"),
    }
    assert!(matches!(
        stored_hashes_finding(&StoredHashes::Absent, HashMethod::Yescrypt),
        StoredOutcome::Nothing
    ));
}

// --- the memory guard -----------------------------------------------------------

#[test]
fn ten_checks_must_fit_in_half_the_memory() {
    let gib = 1024 * 1024;
    assert_eq!(max_affordable_cost(gib / 4), 4);
    assert_eq!(max_affordable_cost(gib / 2), 5);
    assert_eq!(max_affordable_cost(gib), 6);
    assert_eq!(max_affordable_cost(4 * gib), 8);
    assert_eq!(max_affordable_cost(16 * gib), 10);
    assert_eq!(
        max_affordable_cost(20 * gib),
        11,
        "1 GiB per check needs 20 GiB"
    );
    assert_eq!(
        max_affordable_cost(512 * gib),
        11,
        "never above what the tools accept"
    );
}

#[test]
fn each_cost_starts_at_ten_times_two_to_the_cost_mib() {
    // The thresholds the documentation states, at both sides of each edge.
    let mib = 1024;
    for (cost, threshold_mib) in [(6, 640), (7, 1280), (8, 2560), (10, 10240), (11, 20480)] {
        assert_eq!(
            max_affordable_cost(threshold_mib * mib),
            cost,
            "{threshold_mib} MiB"
        );
        assert_eq!(
            max_affordable_cost(threshold_mib * mib - mib),
            cost - 1,
            "{} MiB",
            threshold_mib - 1
        );
    }
    assert_eq!(
        max_affordable_cost(20_371_000),
        10,
        "a VM sold as 20 GiB reports less MemTotal and does not reach 11"
    );
}

/// 1 GiB of MemTotal, which affords a cost of 6 and no more.
const ONE_GIB: Result<u64, String> = Ok(1024 * 1024);

/// The manual steps' sentences, for assertions about what they name.
fn step_text(h: &Hashing, config: &PluginConfig) -> Vec<String> {
    h.manual_steps(config, &h.projected(&h.plan_writes(config)))
        .into_iter()
        .map(|(_, step)| step)
        .collect()
}

#[test]
fn an_unaffordable_cost_on_pam_1_5_is_refused_and_never_becomes_a_rounds_step() {
    let config = config_with(&[("YESCRYPT_COST_FACTOR", "9")]);
    let h = Hashing::new(
        &config,
        RHEL10_LOGIN_DEFS.to_string(),
        lines("/etc/pam.d/common-password", UBUNTU_2404_COMMON_PASSWORD),
        ubuntu_2404(),
        ONE_GIB,
    );
    let (cost, message) = h.cost_refusal(&config).expect("9 does not fit in 1 GiB");
    assert_eq!(cost, 9);
    assert!(message.contains("up to a cost of 6"), "{message}");
    assert!(message.contains("aims for 6 instead"), "{message}");
    assert!(message.contains("to 6 or less"), "{message}");
    assert_eq!(h.planned_cost(&config), Some((YESCRYPT_COST_FACTOR, 6)));
    assert_eq!(
        h.plan_writes(&config),
        vec![("YESCRYPT_COST_FACTOR", "6".to_string())],
        "the most this host can carry is still written"
    );
    let steps = step_text(&h, &config);
    assert!(
        !steps.iter().any(|s| s.contains("rounds=9")),
        "rounds=9 on a PAM 1.5 line is the lockout itself: {steps:?}"
    );
    assert!(
        steps.iter().any(|s| s.contains("set rounds=6 there")),
        "PAM 1.5 ignores the factor, so the affordable cost needs the line too: {steps:?}"
    );
}

#[test]
fn the_refusal_is_judged_on_the_target_even_where_login_defs_already_holds_it() {
    // Someone wrote the cost into login.defs by hand; PAM 1.5 ignores it, so
    // the step left on the line names the affordable cost, never the refused 9.
    let config = config_with(&[("YESCRYPT_COST_FACTOR", "9")]);
    let h = Hashing::new(
        &config,
        "ENCRYPT_METHOD YESCRYPT\nYESCRYPT_COST_FACTOR 9\n".to_string(),
        lines("/etc/pam.d/common-password", UBUNTU_2404_COMMON_PASSWORD),
        ubuntu_2404(),
        ONE_GIB,
    );
    assert!(h.cost_refusal(&config).is_some());
    assert!(
        h.plan_writes(&config).is_empty(),
        "login.defs already holds more than 6, and apply never lowers a cost"
    );
    let steps = step_text(&h, &config);
    assert!(!steps.iter().any(|s| s.contains("rounds=9")), "{steps:?}");
    assert!(
        steps.iter().any(|s| s.contains("set rounds=6 there")),
        "{steps:?}"
    );
}

/// The case that made the fallback necessary: without it, an override the
/// host cannot afford planned nothing at all, so a host below the default
/// stayed there, while the same host with no override was raised to 5.
#[test]
fn a_refused_override_never_leaves_the_host_below_what_no_override_gives() {
    let login_defs = "ENCRYPT_METHOD YESCRYPT\nYESCRYPT_COST_FACTOR 3\n";
    let stack = lines(
        "/etc/pam.d/common-password",
        "password [success=1 default=ignore] pam_unix.so obscure yescrypt rounds=3\n",
    );

    let baseline = Hashing::new(
        &PluginConfig::default(),
        login_defs.to_string(),
        stack.clone(),
        ubuntu_2404(),
        ONE_GIB,
    );
    assert_eq!(
        baseline.plan_writes(&PluginConfig::default()),
        vec![("YESCRYPT_COST_FACTOR", "5".to_string())]
    );

    let config = config_with(&[("YESCRYPT_COST_FACTOR", "9")]);
    let h = Hashing::new(
        &config,
        login_defs.to_string(),
        stack.clone(),
        ubuntu_2404(),
        ONE_GIB,
    );
    let (cost, _) = h.cost_refusal(&config).expect("9 does not fit in 1 GiB");
    assert_eq!(cost, 9);
    assert_eq!(
        h.plan_writes(&config),
        vec![("YESCRYPT_COST_FACTOR", "6".to_string())]
    );
    let steps = step_text(&h, &config);
    assert!(
        steps
            .iter()
            .any(|s| s.contains("rounds=3") && s.contains("set rounds=6 there")),
        "{steps:?}"
    );
    assert!(!steps.iter().any(|s| s.contains("rounds=9")), "{steps:?}");

    // Where the memory cannot be read, nothing above the default is shown to
    // be safe, so the plan holds the host to the default, not below it.
    let unknown = Hashing::new(
        &config_with(&[("YESCRYPT_COST_FACTOR", "6")]),
        login_defs.to_string(),
        stack,
        ubuntu_2404(),
        Err("no /proc here".to_string()),
    );
    let config = config_with(&[("YESCRYPT_COST_FACTOR", "6")]);
    let (_, message) = unknown.cost_refusal(&config).expect("refused");
    assert!(
        message.contains("holds it to the default of 5"),
        "{message}"
    );
    assert_eq!(
        unknown.plan_writes(&config),
        vec![("YESCRYPT_COST_FACTOR", "5".to_string())]
    );
    assert!(
        step_text(&unknown, &config)
            .iter()
            .any(|s| s.contains("set rounds=5 there")),
        "{:?}",
        step_text(&unknown, &config)
    );
}

#[test]
fn an_unreadable_memory_refuses_a_raised_cost_and_says_to_drop_the_override() {
    let config = config_with(&[("YESCRYPT_COST_FACTOR", "7")]);
    let h = Hashing::new(
        &config,
        RHEL10_LOGIN_DEFS.to_string(),
        lines("/etc/pam.d/system-auth", RHEL10_SYSTEM_AUTH),
        capable(),
        Err("no /proc here".to_string()),
    );
    let (_, message) = h.cost_refusal(&config).expect("refused");
    assert!(message.contains("could not be read"), "{message}");
    assert!(message.contains("Remove the"), "{message}");
}

#[test]
fn the_default_cost_is_never_refused_however_small_the_host() {
    let h = Hashing::new(
        &PluginConfig::default(),
        "ENCRYPT_METHOD SHA512\n".to_string(),
        lines("/etc/pam.d/system-auth", RHEL10_SYSTEM_AUTH),
        capable(),
        Ok(128 * 1024),
    );
    assert!(h.cost_refusal(&PluginConfig::default()).is_none());
    assert_eq!(
        h.plan_writes(&PluginConfig::default()),
        vec![("ENCRYPT_METHOD", "YESCRYPT".to_string())]
    );
}

#[test]
fn a_hand_set_cost_the_host_cannot_carry_is_reported() {
    let h = Hashing::new(
        &PluginConfig::default(),
        "ENCRYPT_METHOD YESCRYPT\nYESCRYPT_COST_FACTOR 11\n".to_string(),
        lines("/etc/pam.d/system-auth", RHEL10_SYSTEM_AUTH),
        capable(),
        Ok(2 * 1024 * 1024),
    );
    let finding = cost_memory_finding(&PluginConfig::default(), &h).expect("11 needs 20 GiB");
    assert_eq!(finding.finding_id, COST_MEMORY_ID);
    assert_eq!(finding.finding_current_value, "11");
    assert_eq!(finding.finding_recommended_value, "7 or less");
    assert_eq!(finding.finding_severity, Severity::Medium);
    assert!(finding.finding_compliance.is_empty());
    assert_eq!(
        finding.finding_exception_key.as_deref(),
        Some("YESCRYPT_COST_FACTOR")
    );
    assert!(
        h.plan_writes(&PluginConfig::default()).is_empty(),
        "apply never lowers a cost"
    );

    let mut accepted = PluginConfig::default();
    accepted
        .exceptions
        .insert("YESCRYPT_COST_FACTOR".to_string(), exception("11"));
    let finding = cost_memory_finding(&accepted, &h).expect("still listed");
    assert!(matches!(
        finding.finding_exception,
        ExceptionOutcome::Applied(_)
    ));
}

#[test]
fn a_rounds_on_the_stack_line_counts_towards_the_highest_cost() {
    let h = Hashing::new(
        &PluginConfig::default(),
        RHEL10_LOGIN_DEFS.to_string(),
        lines(
            "/etc/pam.d/system-auth",
            "password sufficient pam_unix.so yescrypt rounds=10 shadow\n",
        ),
        capable(),
        Ok(4 * 1024 * 1024),
    );
    let finding = cost_memory_finding(&PluginConfig::default(), &h).expect("10 needs 10 GiB");
    assert_eq!(finding.finding_current_value, "10");
}

#[test]
fn no_memory_finding_at_the_default_or_where_memory_is_unknown() {
    let small = Hashing::new(
        &PluginConfig::default(),
        RHEL10_LOGIN_DEFS.to_string(),
        lines("/etc/pam.d/system-auth", RHEL10_SYSTEM_AUTH),
        capable(),
        Ok(128 * 1024),
    );
    assert!(cost_memory_finding(&PluginConfig::default(), &small).is_none());
    let unknown = Hashing::new(
        &PluginConfig::default(),
        "ENCRYPT_METHOD YESCRYPT\nYESCRYPT_COST_FACTOR 11\n".to_string(),
        lines("/etc/pam.d/system-auth", RHEL10_SYSTEM_AUTH),
        capable(),
        Err("no /proc here".to_string()),
    );
    assert!(cost_memory_finding(&PluginConfig::default(), &unknown).is_none());
}

#[test]
fn mem_total_is_read_in_kib() {
    assert_eq!(
        parse_mem_total_kib("MemTotal:       16384000 kB\nMemFree: 1 kB\n"),
        Some(16_384_000)
    );
    assert_eq!(parse_mem_total_kib("MemFree: 1 kB\n"), None);
}

// --- the table ------------------------------------------------------------------

#[test]
fn every_hashing_directive_has_its_own_mappings_not_the_catch_all() {
    assert_eq!(
        HASHING_DIRECTIVES.len(),
        3,
        "the loop below must have something to check"
    );
    for d in HASHING_DIRECTIVES {
        let mappings = super::super::get_pam_compliance_mappings(d.pam_directive_name);
        assert!(
            !mappings.iter().any(|m| m.compliance_control_id == "5.3.1"),
            "{} fell through to the catch-all: {mappings:?}",
            d.pam_directive_name
        );
        assert!(
            !mappings.iter().any(
                |m| m.compliance_framework == hardener_common::types::ComplianceFramework::STIG
            ),
            "{} must not claim a STIG rule that demands SHA-512",
            d.pam_directive_name
        );
    }
}

#[test]
fn coverage_carries_the_hashing_controls() {
    assert!(
        super::super::coverage()
            .iter()
            .any(|m| m.compliance_control_id == "8.3.2")
    );
}

// --- a key defined twice ----------------------------------------------------

/// shadow obeys the first definition or the last, depending on its build, and
/// pam_unix the first, so whichever line is weak, one path may be weak.
#[test]
fn a_method_defined_twice_is_judged_by_the_weaker_reader_and_collapsed() {
    let stack = || lines("/etc/pam.d/common-password", OPENSUSE_COMMON_PASSWORD);
    let config = PluginConfig::default();
    for login_defs in [
        "ENCRYPT_METHOD YESCRYPT\nENCRYPT_METHOD MD5\n",
        "ENCRYPT_METHOD MD5\nENCRYPT_METHOD YESCRYPT\n",
    ] {
        let h = hashing(login_defs, stack(), capable());
        assert_eq!(h.method.weakest, Some(HashMethod::Md5), "{login_defs:?}");
        assert!(h.method_violated(), "{login_defs:?}");
        let writes = h.plan_writes(&config);
        assert_eq!(
            writes,
            vec![("ENCRYPT_METHOD", "YESCRYPT".to_string())],
            "{login_defs:?}"
        );
        let projected = h.projected(&writes);
        assert_eq!(projected, "ENCRYPT_METHOD YESCRYPT\n", "{login_defs:?}");
        let again = hashing(&projected, stack(), capable());
        assert!(!again.method_violated());
        assert!(again.plan_writes(&config).is_empty());
    }
}

/// Whether a note explains that the readers of `login.defs` disagree.
fn says_readers_differ(reading: &MethodReading) -> bool {
    reading.notes.iter().any(|note| {
        note.contains("gives its readers different ENCRYPT_METHOD values (MD5, YESCRYPT)")
    })
}

/// The finding shows one value, so the note has to say why a file whose last
/// line is strong still falls short. A stack that names its own algorithm does
/// not change that: RHEL 10's shadow is built with libeconf and gets MD5 here.
#[test]
fn a_weak_first_method_is_explained_and_replaced_whatever_the_stack_names() {
    for (file, stack) in [
        ("/etc/pam.d/common-password", OPENSUSE_COMMON_PASSWORD),
        ("/etc/pam.d/system-auth", RHEL10_SYSTEM_AUTH),
    ] {
        let h = hashing(
            "ENCRYPT_METHOD MD5\nENCRYPT_METHOD YESCRYPT\n",
            lines(file, stack),
            capable(),
        );
        assert!(says_readers_differ(&h.method), "{:?}", h.method.notes);
        assert_eq!(h.method.weakest, Some(HashMethod::Md5), "{file}");
        assert_eq!(
            h.plan_writes(&PluginConfig::default()),
            vec![("ENCRYPT_METHOD", "YESCRYPT".to_string())],
            "{file}"
        );
    }
}

/// shadow compares the key with case, so a lowercase line reaches pam_unix
/// alone, and only through a stack line that names no algorithm.
#[test]
fn a_weak_lowercase_method_counts_only_where_pam_unix_reads_it() {
    const LOGIN_DEFS: &str = "encrypt_method MD5\nENCRYPT_METHOD YESCRYPT\n";
    let preset = lines("/etc/pam.d/common-password", OPENSUSE_COMMON_PASSWORD);
    let reading = read_method(LOGIN_DEFS, &preset, &capable());
    assert!(says_readers_differ(&reading), "{:?}", reading.notes);

    let named = lines("/etc/pam.d/system-auth", RHEL10_SYSTEM_AUTH);
    let h = hashing(LOGIN_DEFS, named, capable());
    assert!(!says_readers_differ(&h.method), "{:?}", h.method.notes);
    assert!(!h.method_violated());
    assert!(h.plan_writes(&PluginConfig::default()).is_empty());
}

/// login.defs takes `NAME VALUE` only. shadow does not see a definition in
/// `NAME=VALUE`, and libeconf adds it to the line above. `NAME = VALUE` holds
/// the unusable `= VALUE`. So neither hides the weak line above it nor passes
/// on its own.
#[test]
fn a_method_written_with_an_equals_sign_is_not_a_pass() {
    let stack = || lines("/etc/pam.d/system-auth", RHEL10_SYSTEM_AUTH);
    for (login_defs, weakest, display) in [
        (
            "ENCRYPT_METHOD MD5\nENCRYPT_METHOD=YESCRYPT\n",
            None,
            "MD5 joined with the line below",
        ),
        (
            "ENCRYPT_METHOD MD5\nENCRYPT_METHOD = YESCRYPT\n",
            None,
            "= YESCRYPT",
        ),
        ("ENCRYPT_METHOD = YESCRYPT\n", None, "= YESCRYPT"),
        ("ENCRYPT_METHOD=YESCRYPT\n", None, "not set"),
    ] {
        let h = hashing(login_defs, stack(), capable());
        assert_eq!(h.method.weakest, weakest, "{login_defs:?}");
        assert_eq!(h.method.display, display, "{login_defs:?}");
        assert!(h.method_violated(), "{login_defs:?}");
        let projected = h.projected(&h.plan_writes(&PluginConfig::default()));
        assert_eq!(projected, "ENCRYPT_METHOD YESCRYPT\n", "{login_defs:?}");
    }
}

/// A minimum shadow cannot read is raised even where the maximum is high
/// enough to stand in for it, or the finding would stay after every apply.
#[test]
fn a_sha_minimum_written_with_an_equals_sign_is_replaced() {
    let h = hashing(
        "ENCRYPT_METHOD SHA512\nSHA_CRYPT_MIN_ROUNDS = 100000\nSHA_CRYPT_MAX_ROUNDS 200000\n",
        lines("/etc/pam.d/system-auth", RHEL9_SYSTEM_AUTH),
        rhel9(),
    );
    let config = PluginConfig::default();
    let (_, _, reading) = h
        .cost_on(&config, &h.login_defs)
        .expect("a SHA cost applies");
    assert_eq!(reading.lowest, None);
    assert_eq!(
        h.plan_writes(&config),
        vec![("SHA_CRYPT_MIN_ROUNDS", "200000".to_string())]
    );
}

#[test]
fn sha_rounds_defined_twice_are_judged_by_the_weaker_reader_and_collapsed() {
    let config = PluginConfig::default();
    for (first, last) in [("100000", "5000"), ("5000", "100000")] {
        let login_defs = format!(
            "ENCRYPT_METHOD SHA512\nSHA_CRYPT_MAX_ROUNDS {first}\nSHA_CRYPT_MAX_ROUNDS {last}\n"
        );
        let h = hashing(
            &login_defs,
            lines("/etc/pam.d/system-auth", RHEL9_SYSTEM_AUTH),
            rhel9(),
        );
        let (_, _, reading) = h
            .cost_on(&config, &h.login_defs)
            .expect("a SHA cost applies");
        assert_eq!(reading.lowest, Some(5000), "{login_defs:?}");
        let projected = h.projected(&h.plan_writes(&config));
        assert_eq!(
            projected.matches("SHA_CRYPT_MAX_ROUNDS").count(),
            1,
            "{projected}"
        );
        assert!(
            projected.contains("SHA_CRYPT_MAX_ROUNDS 100000"),
            "{projected}"
        );
    }
}

/// One definition is left, so it must not take from a reader what it had: The
/// higher of the two lines survives, whichever order they come in.
#[test]
fn a_cost_defined_twice_keeps_the_higher_value() {
    let config = PluginConfig::default();
    for (first, last) in [("8", "3"), ("3", "8")] {
        let h = hashing(
            &format!(
                "ENCRYPT_METHOD YESCRYPT\nYESCRYPT_COST_FACTOR {first}\nYESCRYPT_COST_FACTOR {last}\n"
            ),
            lines("/etc/pam.d/system-auth", RHEL10_SYSTEM_AUTH),
            capable(),
        );
        let writes = h.plan_writes(&config);
        assert_eq!(
            writes,
            vec![("YESCRYPT_COST_FACTOR", "8".to_string())],
            "{first} then {last}"
        );
        let projected = h.projected(&writes);
        assert_eq!(
            projected, "ENCRYPT_METHOD YESCRYPT\nYESCRYPT_COST_FACTOR 8\n",
            "{first} then {last}"
        );
        let again = hashing(
            &projected,
            lines("/etc/pam.d/system-auth", RHEL10_SYSTEM_AUTH),
            capable(),
        );
        assert!(again.plan_writes(&config).is_empty());
    }
}

/// Keeping the higher line would write a cost the host cannot carry, and
/// keeping the lower would lower one, so neither is written and the run says so.
#[test]
fn a_higher_duplicate_the_memory_cannot_carry_is_left_and_reported() {
    let config = PluginConfig::default();
    for (first, last) in [("8", "3"), ("3", "8")] {
        let h = Hashing::new(
            &config,
            format!(
                "ENCRYPT_METHOD YESCRYPT\nYESCRYPT_COST_FACTOR {first}\nYESCRYPT_COST_FACTOR {last}\n"
            ),
            lines("/etc/pam.d/system-auth", RHEL10_SYSTEM_AUTH),
            capable(),
            ONE_GIB,
        );
        assert!(h.plan_writes(&config).is_empty(), "{first} then {last}");
        let refusals = h.cost_refusals(&config);
        assert_eq!(refusals.len(), 1, "{refusals:?}");
        let (cost, message) = &refusals[0];
        assert_eq!(*cost, 8);
        assert!(message.contains("not give every reader"), "{message}");
        assert!(message.contains("YESCRYPT_COST_FACTOR 6"), "{message}");
        // The refusal already says what to do. A `rounds=` step beside it would
        // blame a Linux-PAM release the probe has ruled out.
        let steps = h.manual_steps(&config, &h.login_defs);
        assert!(steps.is_empty(), "{first} then {last}: {steps:?}");
    }
}

/// The refusal does not hide a stack line that falls short for its own reason.
#[test]
fn a_low_rounds_argument_is_still_a_manual_step_beside_a_refused_duplicate() {
    const TWO_LINES: &str = "password sufficient pam_unix.so yescrypt shadow\n\
                             password sufficient pam_unix.so yescrypt rounds=3 shadow\n";
    let config = PluginConfig::default();
    let h = Hashing::new(
        &config,
        "ENCRYPT_METHOD YESCRYPT\nYESCRYPT_COST_FACTOR 3\nYESCRYPT_COST_FACTOR 8\n".to_string(),
        lines("/etc/pam.d/system-auth", TWO_LINES),
        capable(),
        ONE_GIB,
    );
    assert_eq!(h.cost_refusals(&config).len(), 1);
    let steps = h.manual_steps(&config, &h.login_defs);
    assert_eq!(steps.len(), 1, "{steps:?}");
    assert!(steps[0].1.contains("sets rounds=3"), "{steps:?}");
}

/// With no minimum set, shadow's maximum stands in for it, so both keys take
/// the higher line, which a reader may already have had.
#[test]
fn a_sha_maximum_defined_twice_keeps_the_higher_value() {
    for (first, last) in [("200000", "5000"), ("5000", "200000")] {
        let h = hashing(
            &format!(
                "ENCRYPT_METHOD SHA512\nSHA_CRYPT_MAX_ROUNDS {first}\nSHA_CRYPT_MAX_ROUNDS {last}\n"
            ),
            lines("/etc/pam.d/system-auth", RHEL9_SYSTEM_AUTH),
            rhel9(),
        );
        assert_eq!(
            h.plan_writes(&PluginConfig::default()),
            vec![
                ("SHA_CRYPT_MIN_ROUNDS", "200000".to_string()),
                ("SHA_CRYPT_MAX_ROUNDS", "200000".to_string()),
            ],
            "{first} then {last}"
        );
    }
}

/// Only shadow reads the minimum, and which line it obeys depends on its
/// build, so the pair is short in either order and the higher one is kept.
#[test]
fn a_sha_minimum_defined_twice_keeps_the_higher_value() {
    for (first, last) in [("200000", "5000"), ("5000", "200000")] {
        let h = hashing(
            &format!(
                "ENCRYPT_METHOD SHA512\nSHA_CRYPT_MIN_ROUNDS {first}\n\
                 SHA_CRYPT_MIN_ROUNDS {last}\nSHA_CRYPT_MAX_ROUNDS 5000\n"
            ),
            lines("/etc/pam.d/system-auth", RHEL9_SYSTEM_AUTH),
            rhel9(),
        );
        assert_eq!(
            h.plan_writes(&PluginConfig::default()),
            vec![
                ("SHA_CRYPT_MIN_ROUNDS", "200000".to_string()),
                ("SHA_CRYPT_MAX_ROUNDS", "100000".to_string()),
            ],
            "{first} then {last}"
        );
    }
}

/// pam_unix has no DES token, so its path is on the built-in default while
/// shadow reads SHA512. The value shown is the one that failed, and an
/// exception for the other line does not cover it.
#[test]
fn an_exception_for_the_last_method_does_not_excuse_an_unusable_first_one() {
    let mut config = PluginConfig::default();
    config
        .exceptions
        .insert("ENCRYPT_METHOD".to_string(), exception("SHA512"));
    let h = Hashing::new(
        &config,
        "ENCRYPT_METHOD DES\nENCRYPT_METHOD SHA512\n".to_string(),
        lines("/etc/pam.d/common-password", OPENSUSE_COMMON_PASSWORD),
        capable(),
        ROOMY,
    );
    assert_eq!(h.method.weakest, None);
    assert_eq!(h.method.display, "DES");
    assert!(!h.method_excepted);
    assert_eq!(h.method_write, Some(HashMethod::Yescrypt));

    // The other way round it is shadow that fails, on the last line.
    let reading = read_method(
        "ENCRYPT_METHOD SHA512\nENCRYPT_METHOD bogus\n",
        &lines("/etc/pam.d/common-password", OPENSUSE_COMMON_PASSWORD),
        &capable(),
    );
    assert_eq!(reading.weakest, None);
    assert_eq!(reading.display, "bogus");
}

/// shadow passes over both first lines and reads YESCRYPT, while pam_unix obeys
/// them: One names MD5 and the other leaves it on its built-in default.
#[test]
fn a_first_method_line_only_pam_unix_obeys_is_judged_and_replaced() {
    let config = PluginConfig::default();
    let stack = || lines("/etc/pam.d/common-password", OPENSUSE_COMMON_PASSWORD);
    for (above, weakest, display) in [
        ("encrypt_method MD5", Some(HashMethod::Md5), "MD5"),
        ("ENCRYPT_METHOD", None, "not set"),
    ] {
        let h = hashing(
            &format!("{above}\nENCRYPT_METHOD YESCRYPT\n"),
            stack(),
            capable(),
        );
        assert_eq!(h.method.weakest, weakest, "{above}");
        assert_eq!(h.method.display, display, "{above}");
        assert!(h.method_violated(), "{above}");
        let projected = h.projected(&h.plan_writes(&config));
        assert_eq!(projected, "ENCRYPT_METHOD YESCRYPT\n", "{above}");
        let again = hashing(&projected, stack(), capable());
        assert!(!again.method_violated(), "{above}");
        assert!(again.plan_writes(&config).is_empty(), "{above}");
    }
}

/// Only pam_unix would take the lowercase line, and on these hosts it never
/// reads the factor. The 8 was never in force, so it is neither a cost to keep
/// nor one to refuse.
#[test]
fn a_higher_lowercase_factor_pam_unix_never_reads_does_not_count() {
    const WITH_ROUNDS: &str = "password sufficient pam_unix.so yescrypt rounds=5 shadow\n";
    let config = PluginConfig::default();
    for (stack, probe) in [
        (UBUNTU_2404_COMMON_PASSWORD, ubuntu_2404()),
        (WITH_ROUNDS, capable()),
    ] {
        let h = Hashing::new(
            &config,
            "ENCRYPT_METHOD YESCRYPT\nyescrypt_cost_factor 8\nYESCRYPT_COST_FACTOR 3\n".to_string(),
            lines("/etc/pam.d/common-password", stack),
            probe,
            ONE_GIB,
        );
        assert_eq!(
            h.plan_writes(&config),
            vec![("YESCRYPT_COST_FACTOR", "5".to_string())],
            "{stack}"
        );
        assert!(h.cost_refusals(&config).is_empty(), "{stack}");
    }
}

/// `pam_unix` reads both lines as 100000 rounds where Linux-PAM is built without
/// libeconf. With it neither defines the key, and pam_unix uses 5000 rounds
/// while shadow takes the good minimum.
#[test]
fn a_sha_maximum_libeconf_does_not_see_is_judged_and_replaced() {
    let config = PluginConfig::default();
    let stack = || lines("/etc/pam.d/system-auth", RHEL9_SYSTEM_AUTH);
    for line in ["sha_crypt_max_rounds 100000", "SHA_CRYPT_MAX_ROUNDS=100000"] {
        let h = hashing(
            &format!("{line}\nENCRYPT_METHOD SHA512\nSHA_CRYPT_MIN_ROUNDS 100000\n"),
            stack(),
            rhel9(),
        );
        let (_, _, reading) = h
            .cost_on(&config, &h.login_defs)
            .expect("a SHA cost applies");
        assert_eq!(reading.lowest, Some(5000), "{line}");
        let writes = h.plan_writes(&config);
        assert_eq!(
            writes,
            vec![("SHA_CRYPT_MAX_ROUNDS", "100000".to_string())],
            "{line}"
        );
        let projected = h.projected(&writes);
        assert_eq!(
            projected,
            "SHA_CRYPT_MAX_ROUNDS 100000\nENCRYPT_METHOD SHA512\nSHA_CRYPT_MIN_ROUNDS 100000\n",
            "{line}"
        );
        let again = hashing(&projected, stack(), rhel9());
        assert!(again.plan_writes(&config).is_empty(), "{line}");
    }
}

/// Built without libeconf, `pam_unix` from Linux-PAM 1.6.0 on does not take such
/// a line as a number and uses 5000 rounds. shadow and libeconf both drop the
/// white space and see 100000.
#[test]
fn a_sha_maximum_with_white_space_after_it_is_judged_and_replaced() {
    let config = PluginConfig::default();
    let stack = || lines("/etc/pam.d/system-auth", RHEL9_SYSTEM_AUTH);
    let fips = || HostProbe {
        fips: Tri::Yes,
        ..capable()
    };
    for end in [" \n", "\t\n", "\r\n"] {
        let h = hashing(
            &format!(
                "SHA_CRYPT_MAX_ROUNDS 100000{end}ENCRYPT_METHOD SHA512\n\
                 SHA_CRYPT_MIN_ROUNDS 100000\n"
            ),
            stack(),
            fips(),
        );
        let (_, _, reading) = h
            .cost_on(&config, &h.login_defs)
            .expect("a SHA cost applies");
        assert_eq!(reading.lowest, Some(5000), "{end:?}");
        let pam_value = pam_search_value(&h.login_defs, SHA_CRYPT_MAX_ROUNDS);
        assert_eq!(
            reader_values(&h.login_defs, SHA_CRYPT_MAX_ROUNDS, pam_value),
            ["100000 followed by white space", "100000"],
            "{end:?}"
        );
        let writes = h.plan_writes(&config);
        assert_eq!(
            writes,
            vec![("SHA_CRYPT_MAX_ROUNDS", "100000".to_string())],
            "{end:?}"
        );
        let projected = h.projected(&writes);
        assert_eq!(
            projected,
            "SHA_CRYPT_MAX_ROUNDS 100000\nENCRYPT_METHOD SHA512\nSHA_CRYPT_MIN_ROUNDS 100000\n",
            "{end:?}"
        );
        let again = hashing(&projected, stack(), fips());
        assert!(again.plan_writes(&config).is_empty(), "{end:?}");
    }
}

/// The first value is what `pam_unix` takes without libeconf.
#[test]
fn a_pam_unix_number_must_end_the_line_from_linux_pam_1_6_on() {
    let unknown = HostProbe {
        pam_reads_cost_factor: Tri::Unknown,
        ..capable()
    };
    for (value, probe, expected) in [
        ("8", capable(), Some(8)),
        ("8 ", capable(), None),
        ("8 ", unknown, None),
        ("8 # note", capable(), None),
        ("8 ", ubuntu_2404(), Some(8)),
        ("2147483647", capable(), Some(2_147_483_647)),
        ("2147483648", capable(), None),
    ] {
        let [plain, _] = pam_login_defs_numbers::<i64>(
            &format!("YESCRYPT_COST_FACTOR {value}\n"),
            YESCRYPT_COST_FACTOR,
            &probe,
        );
        assert_eq!(plain, expected, "{value:?} with {probe:?}");
    }
}

/// Every reader rejects such a factor and uses its default of 5. It counted as
/// the highest cost, 11, and could have been written as one.
#[test]
fn a_cost_factor_that_fits_no_c_int_is_no_cost() {
    let config = PluginConfig::default();
    let h = hashing(
        "ENCRYPT_METHOD YESCRYPT\nYESCRYPT_COST_FACTOR 3000000000\n",
        lines("/etc/pam.d/system-auth", RHEL10_SYSTEM_AUTH),
        capable(),
    );
    let (_, _, reading) = h
        .cost_on(&config, &h.login_defs)
        .expect("a yescrypt cost applies");
    assert_eq!(reading.lowest, None);
    assert_eq!(reading.highest, Some(5));
    assert_eq!(
        h.plan_writes(&config),
        vec![("YESCRYPT_COST_FACTOR", "5".to_string())]
    );
}

/// `pam_unix` matches a method by prefix, so white space after it is harmless
/// and is not a second value.
#[test]
fn a_method_with_white_space_after_it_is_one_value() {
    let h = hashing(
        "ENCRYPT_METHOD YESCRYPT \r\n",
        lines("/etc/pam.d/common-password", OPENSUSE_COMMON_PASSWORD),
        capable(),
    );
    assert_eq!(h.method.weakest, Some(HashMethod::Yescrypt));
    assert!(h.method.notes.is_empty(), "{:?}", h.method.notes);
}

/// Only a `pam_unix` without libeconf reads the lowercase line. Its 8 does not
/// make the file right for the readers that get the default of 5, so the line is
/// respelled for all of them.
#[test]
fn a_lowercase_cost_factor_is_respelled_for_the_readers_that_miss_it() {
    let config = config_with(&[("YESCRYPT_COST_FACTOR", "8")]);
    let h = Hashing::new(
        &config,
        "ENCRYPT_METHOD YESCRYPT\nyescrypt_cost_factor 8\n".to_string(),
        lines("/etc/pam.d/system-auth", RHEL10_SYSTEM_AUTH),
        capable(),
        ROOMY,
    );
    let writes = h.plan_writes(&config);
    assert_eq!(writes, vec![("YESCRYPT_COST_FACTOR", "8".to_string())]);
    assert_eq!(
        h.projected(&writes),
        "ENCRYPT_METHOD YESCRYPT\nYESCRYPT_COST_FACTOR 8\n"
    );
}

/// shadow reads a leading zero as octal, so this minimum is 32768.
#[test]
fn a_sha_minimum_with_a_leading_zero_is_judged_as_shadow_counts_it() {
    let config = PluginConfig::default();
    let h = hashing(
        "ENCRYPT_METHOD SHA512\nSHA_CRYPT_MIN_ROUNDS 0100000\nSHA_CRYPT_MAX_ROUNDS 100000\n",
        lines("/etc/pam.d/system-auth", RHEL9_SYSTEM_AUTH),
        rhel9(),
    );
    let (_, _, reading) = h
        .cost_on(&config, &h.login_defs)
        .expect("a SHA cost applies");
    assert_eq!(reading.lowest, Some(32768));
    assert_eq!(
        h.plan_writes(&config),
        vec![("SHA_CRYPT_MIN_ROUNDS", "100000".to_string())]
    );
}

/// Both files are fine for shadow's own reader. libeconf adds the second line of
/// one to the method, and stops at the name without a value in the other.
#[test]
fn a_method_only_libeconf_misreads_is_judged_and_replaced() {
    let config = PluginConfig::default();
    let stack = || lines("/etc/pam.d/system-auth", RHEL10_SYSTEM_AUTH);
    for (login_defs, display, expected) in [
        (
            "ENCRYPT_METHOD YESCRYPT\nMAIL_DIR=/var/mail\n",
            "YESCRYPT joined with the line below",
            "ENCRYPT_METHOD YESCRYPT\n# The line below is not part of ENCRYPT_METHOD\n\
             MAIL_DIR=/var/mail\n",
        ),
        (
            "ENCRYPT_METHOD\nENCRYPT_METHOD YESCRYPT\n",
            "not set",
            "ENCRYPT_METHOD YESCRYPT\n",
        ),
    ] {
        let h = hashing(login_defs, stack(), capable());
        assert_eq!(h.method.weakest, None, "{login_defs:?}");
        assert_eq!(h.method.display, display, "{login_defs:?}");
        let projected = h.projected(&h.plan_writes(&config));
        assert_eq!(projected, expected, "{login_defs:?}");
        let again = hashing(&projected, stack(), capable());
        assert!(!again.method_violated(), "{login_defs:?}");
        assert!(again.plan_writes(&config).is_empty(), "{login_defs:?}");
    }
}
