//! Patch latency plugin tests using MockExecutor.
//!
//! The command output in these fixtures was captured from throwaway
//! containers on 2026-11-24 and 2026-12-19: debian:13.0, ubuntu noble from
//! April 2024, ubuntu:26.04, fedora:44, rockylinux:10.0 and opensuse/leap:16.0.
//! Long listings are cut to their first lines, and each test counts the lines
//! it holds. Where a fixture was written by hand and not captured, its comment
//! says so.

use hardener_common::types::Severity;
use hardener_core::{
    ChangeType, CommandOutput, Context, ExceptionOutcome, MockExecutor, PluginConfig,
    PolicyException, plugin::HardeningPlugin, plugin::ScanResult,
};
use hardener_plugins::UpdatesLatencyPlugin;
use hardener_types::UncheckedBlocker;
use std::sync::Arc;

const PENDING: &str = "updates_security_pending";
const AUTOMATIC: &str = "updates_automatic_off";
const METADATA: &str = "updates_metadata_stale";

/// The target's clock in every fixture: 2026-12-19T19:30:00+0100.
const NOW: i64 = 1_797_705_000;
const DAY: i64 = 86_400;

const DEBIAN: &str = "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\nVERSION_ID=\"13\"\n";
const UBUNTU: &str = "PRETTY_NAME=\"Ubuntu 24.04 LTS\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n";
const FEDORA: &str = "ID=fedora\nVERSION_ID=44\n";
const ROCKY: &str = "ID=\"rocky\"\nVERSION_ID=\"10.0\"\n";
const LEAP: &str = "ID=\"opensuse-leap\"\nVERSION_ID=\"16.0\"\n";
const ARCH: &str = "ID=arch\n";

/// debian:13.0. One of the four names the security archive.
const DEBIAN_SIMULATION: &str = "\
Inst libc6 [2.41-12] (2.41-12+deb13u5 Debian:13.8/stable [amd64])
Inst base-files [13.8] (13.8+deb13u8 Debian:13.8/stable [amd64])
Inst bash [5.2.37-2+b5] (5.2.37-2+b10 Debian:13.8/stable [amd64])
Inst bsdutils [1:2.41-5] (1:2.41.5-0+deb13u1 Debian:13.8/stable, Debian-Security:13/stable-security [amd64])
";

/// ubuntu noble from April 2024. All four come from the security pocket, and
/// two carry a list of dependants after the bracket.
const UBUNTU_SIMULATION: &str = "\
Inst gcc-14-base [14-20240412-0ubuntu1] (14.2.0-4ubuntu2~24.04.1 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64]) [libstdc++6:amd64 libgcc-s1:amd64 ]
Inst libgcc-s1 [14-20240412-0ubuntu1] (14.2.0-4ubuntu2~24.04.1 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64]) [libstdc++6:amd64 ]
Inst libstdc++6 [14-20240412-0ubuntu1] (14.2.0-4ubuntu2~24.04.1 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst libc6 [2.39-0ubuntu8] (2.39-0ubuntu8.12 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
";

/// debian:13.0 after a real `apt-get upgrade`.
const APT_NOTHING_PENDING: &str = "\
Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
";

/// debian:13.0 after installing unattended-upgrades.
const APT_PERIODIC_ON: &str = "\
APT::Periodic \"\";
APT::Periodic::Update-Package-Lists \"1\";
APT::Periodic::Unattended-Upgrade \"1\";
";

/// Both Ubuntu images after installing unattended-upgrades.
const APT_PERIODIC_DISABLED: &str = "\
APT::Periodic \"\";
APT::Periodic::Update-Package-Lists \"1\";
APT::Periodic::Unattended-Upgrade \"1\";
APT::Periodic::Enable \"0\";
";

/// fedora:44, dnf5, eight packages under a one word heading.
const FEDORA_CHECK_UPDATE: &str = "\
Upgrades
dnf5.x86_64         5.4.8.0-2.fc44 updates
dnf5-plugins.x86_64 5.4.8.0-2.fc44 updates
libdnf5.x86_64      5.4.8.0-2.fc44 updates
libdnf5-cli.x86_64  5.4.8.0-2.fc44 updates
libmodulemd.x86_64  2.15.4-1.fc44  updates
pcre2.x86_64        10.49-1.fc44   updates
pcre2-syntax.noarch 10.49-1.fc44   updates
tpm2-tss.x86_64     4.1.6-1.fc44   updates
";

/// rockylinux:10.0, dnf 4. The first eleven of 55 packages, under a blank line.
const ROCKY_CHECK_UPDATE: &str = "
binutils.x86_64                     2.41-66.el10_3                        baseos
binutils-gold.x86_64                2.41-66.el10_3                        baseos
ca-certificates.noarch              2026.2.92_v9.0.319-100.3.el10_2       baseos
coreutils-single.x86_64             9.5-14.el10_3                         baseos
curl.x86_64                         8.12.1-9.el10_3                       baseos
expat.x86_64                        2.7.3-2.el10_3.8                      baseos
gawk.x86_64                         5.3.0-7.el10                          baseos
glib2.x86_64                        2.80.4-22.el10_3.23                   baseos
glibc.x86_64                        2.39-147.el10_3                       baseos
glibc-common.x86_64                 2.39-147.el10_3                       baseos
glibc-minimal-langpack.x86_64       2.39-147.el10_3                       baseos
";

const FEDORA_PRIMARY: &str = "/var/cache/libdnf5/updates-3cc07c89a20302f2/repodata/\
     44eefde4554daeea64116dceea53a627f958140b369db95d0c71482c0f7a20f0-primary.xml.zck";
const ROCKY_PRIMARY: &str = "/var/cache/dnf/baseos-5b8a90704d474d3e/repodata/\
     2582dbaac6f882d9bfc27d11873c2cd2759ac2ae3a8136a9ffd85fa9ffdc963e-primary.xml.gz";
const LEAP_REPOMD: &str = "/var/cache/zypp/raw/openSUSE:repo-oss/repodata/repomd.xml";

const DNF5_SHIPPED_CONFIG: &str = "/usr/share/dnf5/dnf5-plugins/automatic.conf";
const DNF4_CONFIG: &str = "/etc/dnf/automatic.conf";

/// opensuse/leap:16.0 on 2026-12-19. The opening tags of the first eight of
/// 16 patches, six of them security patches, with the element bodies left out.
const LEAP_PATCHES: &str = "\
<?xml version='1.0'?>
<stream>
<message type=\"info\">Loading repository data...</message>
<message type=\"info\">Reading installed packages...</message>
<update-status version=\"0.6\">
<update-list>
<update kind=\"patch\" name=\"openSUSE-Leap-16.0-2270\" edition=\"1\" arch=\"noarch\" status=\"needed\" category=\"security\" severity=\"moderate\" pkgmanager=\"true\" restart=\"false\" interactive=\"false\"></update>
<update kind=\"patch\" name=\"openSUSE-Leap-16.0-1126\" edition=\"1\" arch=\"noarch\" status=\"needed\" category=\"recommended\" severity=\"moderate\" pkgmanager=\"false\" restart=\"false\" interactive=\"false\"></update>
<update kind=\"patch\" name=\"openSUSE-Leap-16.0-2258\" edition=\"1\" arch=\"noarch\" status=\"needed\" category=\"recommended\" severity=\"moderate\" pkgmanager=\"false\" restart=\"true\" interactive=\"true\"></update>
<update kind=\"patch\" name=\"openSUSE-Leap-16.0-2262\" edition=\"1\" arch=\"noarch\" status=\"needed\" category=\"security\" severity=\"important\" pkgmanager=\"false\" restart=\"false\" interactive=\"false\"></update>
<update kind=\"patch\" name=\"openSUSE-Leap-16.0-2264\" edition=\"1\" arch=\"noarch\" status=\"needed\" category=\"security\" severity=\"important\" pkgmanager=\"false\" restart=\"false\" interactive=\"false\"></update>
<update kind=\"patch\" name=\"openSUSE-Leap-16.0-2276\" edition=\"1\" arch=\"noarch\" status=\"needed\" category=\"security\" severity=\"important\" pkgmanager=\"false\" restart=\"false\" interactive=\"false\"></update>
<update kind=\"patch\" name=\"openSUSE-Leap-16.0-2300\" edition=\"1\" arch=\"noarch\" status=\"needed\" category=\"security\" severity=\"important\" pkgmanager=\"false\" restart=\"false\" interactive=\"false\"></update>
<update kind=\"patch\" name=\"openSUSE-Leap-16.0-2344\" edition=\"1\" arch=\"noarch\" status=\"needed\" category=\"security\" severity=\"important\" pkgmanager=\"false\" restart=\"false\" interactive=\"false\"></update>
</update-list>
</update-status>
</stream>
";

/// The same image after `zypper patch`: one recommended patch is left. Its
/// summary says "Security" in a body, which is not an attribute.
const LEAP_NO_SECURITY_PATCH: &str = "\
<?xml version='1.0'?>
<stream>
<update-status version=\"0.6\">
<update-list>
<update kind=\"patch\" name=\"openSUSE-Leap-16.0-2258\" edition=\"1\" arch=\"noarch\" status=\"needed\" category=\"recommended\" severity=\"moderate\" pkgmanager=\"false\" restart=\"true\" interactive=\"true\"><summary>Recommended update for systemd, category=\"security\" in prose</summary></update>
</update-list>
</update-status>
</stream>
";

fn out(stdout: &str, exit_code: i32) -> CommandOutput {
    CommandOutput {
        stdout: stdout.to_string(),
        stderr: String::new(),
        exit_code,
    }
}

/// A host of the given distribution whose clock reads [`NOW`].
fn host(os_release: &str) -> MockExecutor {
    MockExecutor::new()
        .with_file("/etc/os-release", os_release)
        .with_command("date", &["+%s"], out(&format!("{NOW}\n"), 0))
}

const APT_STAMPS: [&str; 6] = [
    "-c",
    "%Y",
    "--",
    "/var/lib/apt/periodic/update-success-stamp",
    "/var/lib/apt/lists/partial",
    "/var/lib/apt/lists",
];

/// An apt host with unattended upgrades on, whose lists were refreshed
/// `list_age_days` ago. `stat` exits 1 because the stamp file is missing, as
/// it was in every image, and still prints the other two.
fn apt_host(os_release: &str, simulation: &str, list_age_days: i64) -> MockExecutor {
    let refreshed = NOW - list_age_days * DAY;
    host(os_release)
        .with_command(
            "stat",
            &APT_STAMPS,
            out(&format!("{refreshed}\n{}\n", refreshed - 3), 1),
        )
        .with_command("apt-get", &["-s", "upgrade"], out(simulation, 0))
        .with_command("apt-config", &["dump"], out(APT_PERIODIC_ON, 0))
        .with_command_exists("unattended-upgrade", true)
}

/// A dnf or zypper host with one cached repository whose newest `repodata`
/// file is `stamp`, touched `list_age_days` ago.
fn cached_host(os_release: &str, stamp: &str, list_age_days: i64) -> MockExecutor {
    let repository = stamp
        .rsplit_once("/repodata/")
        .expect("the stamp sits in a repodata directory")
        .0;
    host(os_release)
        .with_directory(repository)
        .with_file(stamp, "")
        .with_command(
            "stat",
            &["-c", "%Y", "--", stamp],
            out(&format!("{}\n", NOW - list_age_days * DAY), 0),
        )
}

const DNF_CHECK: [&str; 4] = ["-q", "-C", "check-update", "--security"];

/// What `systemctl is-enabled` printed for each of the three timers.
fn with_timers(executor: MockExecutor, install: &str, dnf4: &str, dnf5: &str) -> MockExecutor {
    [
        ("dnf-automatic-install.timer", install),
        ("dnf-automatic.timer", dnf4),
        ("dnf5-automatic.timer", dnf5),
    ]
    .into_iter()
    .fold(executor, |executor, (timer, state)| {
        // 0 for enabled and alias, 1 for disabled, 4 for not-found, as measured.
        let exit_code = match state {
            "enabled" | "alias" => 0,
            "disabled" => 1,
            _ => 4,
        };
        executor.with_command(
            "systemctl",
            &["is-enabled", timer],
            out(&format!("{state}\n"), exit_code),
        )
    })
}

/// fedora:44 with dnf5-plugin-automatic installed and its timer enabled, as
/// measured, and `apply_updates` switched on by the administrator.
fn fedora_host(check_update: CommandOutput) -> MockExecutor {
    with_timers(
        cached_host(FEDORA, FEDORA_PRIMARY, 0),
        "not-found",
        "alias",
        "enabled",
    )
    .with_command("dnf", &DNF_CHECK, check_update)
    .with_file(DNF5_SHIPPED_CONFIG, "[commands]\napply_updates = no\n")
    .with_file(
        "/etc/dnf/dnf5-plugins/automatic.conf",
        "[commands]\napply_updates = yes\n",
    )
}

/// rockylinux:10.0 with dnf-automatic installed and its install timer enabled.
fn rocky_host(check_update: CommandOutput) -> MockExecutor {
    with_timers(
        cached_host(ROCKY, ROCKY_PRIMARY, 0),
        "enabled",
        "disabled",
        "not-found",
    )
    .with_command("dnf", &DNF_CHECK, check_update)
    .with_file(DNF4_CONFIG, "[commands]\napply_updates = no\n")
}

fn leap_host(patches: &str, list_age_days: i64) -> MockExecutor {
    cached_host(LEAP, LEAP_REPOMD, list_age_days).with_command(
        "zypper",
        &["-n", "--no-refresh", "-x", "list-patches"],
        out(patches, 0),
    )
}

/// An Arch host whose `pacman.log` ends with the given lines, in the form
/// this project's development host writes them.
fn arch_host(log_tail: &str) -> MockExecutor {
    host(ARCH).with_file(
        "/var/log/pacman.log",
        &format!(
            "[2024-12-24T19:56:33+0000] [PACMAN] synchronizing package lists\n\
             [2026-11-19T19:30:00+0100] [PACMAN] starting full system upgrade\n{log_tail}"
        ),
    )
}

async fn scan_with(executor: MockExecutor, config: &PluginConfig) -> ScanResult {
    let ctx = Context::with_executor(Arc::new(executor));
    let result = UpdatesLatencyPlugin::new()
        .scan(&ctx, config)
        .await
        .expect("the scan returns a result");
    assert!(result.scan_success);
    result
}

async fn scan(executor: MockExecutor) -> ScanResult {
    scan_with(executor, &PluginConfig::default()).await
}

/// The current value of the finding with this id, or `None` when the scan
/// raised no such finding.
fn value<'a>(result: &'a ScanResult, id: &str) -> Option<&'a str> {
    result
        .scan_findings
        .iter()
        .find(|finding| finding.finding_id == id)
        .map(|finding| finding.finding_current_value.as_str())
}

/// The blocker of the unchecked entry with this id, or `None` when the scan
/// recorded no such entry.
fn blocker(result: &ScanResult, id: &str) -> Option<UncheckedBlocker> {
    result
        .scan_unchecked
        .iter()
        .find(|entry| entry.unchecked_check_id == id)
        .map(|entry| entry.unchecked_blocker)
}

/// The id of everything the scan reported, findings first. Empty for a host
/// with nothing wrong and nothing left unchecked.
fn reported(result: &ScanResult) -> Vec<&str> {
    let findings = result.scan_findings.iter().map(|f| f.finding_id.as_str());
    let unchecked = result
        .scan_unchecked
        .iter()
        .map(|entry| entry.unchecked_check_id.as_str());
    findings.chain(unchecked).collect()
}

const NOTHING: [&str; 0] = [];

// --- Pending security updates, one family at a time, each beside a control.

#[tokio::test]
async fn debian_counts_the_updates_that_name_the_security_archive() {
    let result = scan(apt_host(DEBIAN, DEBIAN_SIMULATION, 0)).await;
    assert_eq!(value(&result, PENDING), Some("1"));
    let finding = &result.scan_findings[0];
    assert_eq!(finding.finding_severity, Severity::High);
    assert_eq!(finding.finding_recommended_value, "0");
    assert_eq!(result.scan_findings.len(), 1);
}

#[tokio::test]
async fn ubuntu_counts_the_updates_from_the_security_pocket() {
    let result = scan(apt_host(UBUNTU, UBUNTU_SIMULATION, 0)).await;
    assert_eq!(value(&result, PENDING), Some("4"));
}

#[tokio::test]
async fn an_apt_host_with_nothing_pending_is_silent() {
    assert_eq!(
        reported(&scan(apt_host(DEBIAN, APT_NOTHING_PENDING, 0)).await),
        NOTHING
    );
}

/// Written by hand. The word sits in a package name and in a dependant's
/// name, and neither is the archive the new version comes from.
#[tokio::test]
async fn a_package_named_after_security_is_not_a_security_update() {
    let simulation =
        "Inst libsecurity-tools [1.0] (1.1 Debian:13.8/stable [amd64]) [security-base:amd64 ]\n";
    assert_eq!(
        reported(&scan(apt_host(DEBIAN, simulation, 0)).await),
        NOTHING
    );
}

#[tokio::test]
async fn fedora_counts_the_packages_dnf5_lists() {
    let result = scan(fedora_host(out(FEDORA_CHECK_UPDATE, 100))).await;
    assert_eq!(value(&result, PENDING), Some("8"));
    assert_eq!(result.scan_findings.len(), 1);
}

#[tokio::test]
async fn rocky_counts_the_packages_dnf4_lists() {
    let result = scan(rocky_host(out(ROCKY_CHECK_UPDATE, 100))).await;
    assert_eq!(value(&result, PENDING), Some("11"));
}

/// Exit 0 with no output is what both dnf versions printed for a package with
/// nothing pending.
#[tokio::test]
async fn a_dnf_host_with_nothing_pending_is_silent() {
    assert_eq!(reported(&scan(fedora_host(out("", 0))).await), NOTHING);
    assert_eq!(reported(&scan(rocky_host(out("", 0))).await), NOTHING);
}

#[tokio::test]
async fn a_dnf_that_fails_leaves_the_pending_check_unchecked() {
    let result = scan(fedora_host(out("", 1))).await;
    assert_eq!(value(&result, PENDING), None);
    assert_eq!(blocker(&result, PENDING), Some(UncheckedBlocker::Unknown));
}

#[tokio::test]
async fn leap_counts_the_patches_in_the_security_category() {
    let result = scan(leap_host(LEAP_PATCHES, 0)).await;
    assert_eq!(value(&result, PENDING), Some("6"));
}

#[tokio::test]
async fn a_leap_host_with_no_security_patch_raises_no_finding() {
    let result = scan(leap_host(LEAP_NO_SECURITY_PATCH, 0)).await;
    assert!(result.scan_findings.is_empty());
}

#[tokio::test]
async fn arch_goes_by_the_age_of_the_last_full_upgrade() {
    let result = scan(arch_host("")).await;
    assert_eq!(value(&result, PENDING), Some("30 days"));
    let finding = &result.scan_findings[0];
    assert_eq!(finding.finding_severity, Severity::High);
    assert_eq!(finding.finding_recommended_value, "at most 7 days");
    assert_eq!(finding.finding_remediation_steps, ["Run: pacman -Syu"]);
}

/// The last upgrade line decides, and a later line of another kind does not
/// hide it.
#[tokio::test]
async fn an_arch_host_upgraded_yesterday_raises_no_finding() {
    let result = scan(arch_host(
        "[2026-12-18T19:30:00+0100] [PACMAN] starting full system upgrade\n\
         [2026-12-19T17:21:39+0100] [PAMAC] synchronizing package lists\n",
    ))
    .await;
    assert!(result.scan_findings.is_empty());
}

#[tokio::test]
async fn an_arch_upgrade_exactly_a_week_old_is_within_the_limit() {
    let within = "[2026-12-12T19:30:00+0100] [PACMAN] starting full system upgrade\n";
    assert!(scan(arch_host(within)).await.scan_findings.is_empty());
    let over = "[2026-12-11T19:30:00+0100] [PACMAN] starting full system upgrade\n";
    assert_eq!(value(&scan(arch_host(over)).await, PENDING), Some("8 days"));
}

#[tokio::test]
async fn an_arch_log_with_no_upgrade_line_is_unchecked() {
    let executor = host(ARCH).with_file(
        "/var/log/pacman.log",
        "[2024-12-24T19:56:33+0000] [PACMAN] synchronizing package lists\n",
    );
    let result = scan(executor).await;
    assert!(result.scan_findings.is_empty());
    assert_eq!(blocker(&result, PENDING), Some(UncheckedBlocker::Unknown));
}

/// Arch has no list age to report: its sync databases carry the mirror's
/// timestamps.
#[tokio::test]
async fn arch_reports_nothing_about_the_package_lists() {
    let result = scan(arch_host("")).await;
    assert_eq!(value(&result, METADATA), None);
    assert_eq!(blocker(&result, METADATA), None);
}

// --- Stale package lists.

#[tokio::test]
async fn lists_eight_days_old_are_stale_and_seven_are_not() {
    assert_eq!(
        reported(&scan(apt_host(DEBIAN, APT_NOTHING_PENDING, 7)).await),
        NOTHING
    );

    let result = scan(apt_host(DEBIAN, APT_NOTHING_PENDING, 8)).await;
    assert_eq!(value(&result, METADATA), Some("8 days"));
    let finding = &result.scan_findings[0];
    assert_eq!(finding.finding_severity, Severity::Medium);
    assert_eq!(finding.finding_remediation_steps, ["Run: apt-get update"]);
}

/// The reason the stale check exists: an old list answers "nothing pending"
/// for a host that is far behind.
#[tokio::test]
async fn nothing_pending_from_stale_lists_is_unchecked() {
    for executor in [
        apt_host(DEBIAN, APT_NOTHING_PENDING, 8),
        leap_host(LEAP_NO_SECURITY_PATCH, 8),
        cached_host(FEDORA, FEDORA_PRIMARY, 8).with_command("dnf", &DNF_CHECK, out("", 0)),
    ] {
        let result = scan(executor).await;
        assert_eq!(value(&result, PENDING), None);
        assert_eq!(blocker(&result, PENDING), Some(UncheckedBlocker::Unknown));
        assert_eq!(value(&result, METADATA), Some("8 days"));
    }
}

/// Updates an old list already knows about are still waiting, so the count
/// stands and its text says it is a floor.
#[tokio::test]
async fn updates_pending_in_stale_lists_are_still_reported() {
    let result = scan(apt_host(DEBIAN, DEBIAN_SIMULATION, 8)).await;
    assert_eq!(value(&result, PENDING), Some("1"));
    assert_eq!(blocker(&result, PENDING), None);
    let pending = result
        .scan_findings
        .iter()
        .find(|finding| finding.finding_id == PENDING)
        .expect("the pending finding");
    assert!(pending.finding_description.contains("stale package lists"));
}

/// No stamp was found, so the age is unknown: both checks say so and neither
/// passes on silence.
#[tokio::test]
async fn lists_of_unknown_age_leave_both_checks_unchecked() {
    let executor =
        apt_host(DEBIAN, APT_NOTHING_PENDING, 0).with_command("stat", &APT_STAMPS, out("", 1));
    let result = scan(executor).await;
    assert!(result.scan_findings.is_empty());
    assert_eq!(blocker(&result, METADATA), Some(UncheckedBlocker::Unknown));
    assert_eq!(blocker(&result, PENDING), Some(UncheckedBlocker::Unknown));
}

/// The newest stamp decides. Here the older of the two lines is ten days old.
#[tokio::test]
async fn the_newest_stamp_gives_the_age_of_the_lists() {
    let executor = apt_host(DEBIAN, APT_NOTHING_PENDING, 0).with_command(
        "stat",
        &APT_STAMPS,
        out(&format!("{}\n{}\n", NOW - 10 * DAY, NOW - DAY), 1),
    );
    assert_eq!(reported(&scan(executor).await), NOTHING);
}

// --- Automatic updates.

/// debian:13.0 before unattended-upgrades was installed printed no Periodic
/// line at all.
#[tokio::test]
async fn apt_with_no_periodic_setting_has_automatic_updates_off() {
    let executor = apt_host(DEBIAN, APT_NOTHING_PENDING, 0).with_command(
        "apt-config",
        &["dump"],
        out("APT \"\";\nAPT::Architecture \"amd64\";\n", 0),
    );
    let result = scan(executor).await;
    assert_eq!(
        value(&result, AUTOMATIC),
        Some("APT::Periodic::Unattended-Upgrade is off")
    );
    assert_eq!(result.scan_findings[0].finding_severity, Severity::Medium);
}

/// The two Ubuntu images: `20auto-upgrades` says on, and the settings in force
/// switch the whole periodic job off.
#[tokio::test]
async fn apt_with_the_periodic_job_disabled_has_automatic_updates_off() {
    let executor = apt_host(UBUNTU, APT_NOTHING_PENDING, 0).with_command(
        "apt-config",
        &["dump"],
        out(APT_PERIODIC_DISABLED, 0),
    );
    assert_eq!(
        value(&scan(executor).await, AUTOMATIC),
        Some("APT::Periodic::Enable \"0\"")
    );
}

#[tokio::test]
async fn apt_set_to_upgrade_without_the_program_has_automatic_updates_off() {
    let executor =
        apt_host(DEBIAN, APT_NOTHING_PENDING, 0).with_command_exists("unattended-upgrade", false);
    assert_eq!(
        value(&scan(executor).await, AUTOMATIC),
        Some("unattended-upgrade is not installed")
    );
}

#[tokio::test]
async fn an_apt_config_that_cannot_be_dumped_is_unchecked() {
    let executor =
        apt_host(DEBIAN, APT_NOTHING_PENDING, 0).with_command("apt-config", &["dump"], out("", 2));
    let result = scan(executor).await;
    assert!(result.scan_findings.is_empty());
    assert_eq!(blocker(&result, AUTOMATIC), Some(UncheckedBlocker::Unknown));
}

/// fedora:44 and rockylinux:10.0 straight after installing the package: no
/// timer is enabled.
#[tokio::test]
async fn dnf_with_no_timer_enabled_has_automatic_updates_off() {
    let fedora = with_timers(fedora_host(out("", 0)), "not-found", "alias", "disabled");
    let rocky = with_timers(rocky_host(out("", 0)), "disabled", "disabled", "not-found");
    for executor in [fedora, rocky] {
        assert_eq!(
            value(&scan(executor).await, AUTOMATIC),
            Some("no dnf-automatic timer is enabled")
        );
    }
}

/// Both packages ship `apply_updates = no`, so the plain timer downloads and
/// does not install.
#[tokio::test]
async fn a_dnf_timer_that_only_downloads_has_automatic_updates_off() {
    let fedora = fedora_host(out("", 0)).without_file("/etc/dnf/dnf5-plugins/automatic.conf");
    let rocky = with_timers(rocky_host(out("", 0)), "disabled", "enabled", "not-found");
    for executor in [fedora, rocky] {
        assert_eq!(
            value(&scan(executor).await, AUTOMATIC),
            Some("apply_updates is off")
        );
    }
}

/// The administrator's file is read before the shipped one, so a `no` there
/// stands against a `yes` further down the list.
#[tokio::test]
async fn the_first_file_that_sets_apply_updates_decides() {
    let executor = fedora_host(out("", 0))
        .with_file(
            "/etc/dnf/dnf5-plugins/automatic.conf",
            "apply_updates = no\n",
        )
        .with_file(DNF5_SHIPPED_CONFIG, "apply_updates = yes\n");
    assert_eq!(
        value(&scan(executor).await, AUTOMATIC),
        Some("apply_updates is off")
    );
}

#[tokio::test]
async fn a_systemctl_that_cannot_run_leaves_automatic_updates_unchecked() {
    let executor = cached_host(ROCKY, ROCKY_PRIMARY, 0).with_command("dnf", &DNF_CHECK, out("", 0));
    let result = scan(executor).await;
    assert!(result.scan_findings.is_empty());
    assert_eq!(blocker(&result, AUTOMATIC), Some(UncheckedBlocker::Unknown));
}

/// Left to a person on the two families with no unattended route this tool
/// has verified. Sudo would not change that, so no privileged re-run is
/// offered.
#[tokio::test]
async fn automatic_updates_are_a_manual_item_on_arch_and_opensuse() {
    for executor in [arch_host(""), leap_host(LEAP_NO_SECURITY_PATCH, 0)] {
        let result = scan(executor).await;
        assert_eq!(value(&result, AUTOMATIC), None);
        assert_eq!(
            blocker(&result, AUTOMATIC),
            Some(UncheckedBlocker::Environment)
        );
    }
}

// --- Hosts the plugin cannot read.

#[tokio::test]
async fn an_unsupported_distribution_leaves_all_three_checks_unchecked() {
    let result = scan(host("ID=alpine\nVERSION_ID=3.21\n")).await;
    assert!(result.scan_findings.is_empty());
    for id in [PENDING, AUTOMATIC, METADATA] {
        assert_eq!(blocker(&result, id), Some(UncheckedBlocker::Unknown));
    }
    assert_eq!(result.scan_unchecked.len(), 3);
}

#[tokio::test]
async fn a_clock_that_cannot_be_read_leaves_the_age_checks_unchecked() {
    let executor =
        apt_host(DEBIAN, APT_NOTHING_PENDING, 0).with_command("date", &["+%s"], out("", 1));
    let result = scan(executor).await;
    assert!(result.scan_findings.is_empty());
    assert_eq!(blocker(&result, METADATA), Some(UncheckedBlocker::Unknown));
    assert_eq!(blocker(&result, PENDING), Some(UncheckedBlocker::Unknown));

    let result = scan(arch_host("").with_command("date", &["+%s"], out("", 1))).await;
    assert!(result.scan_findings.is_empty());
    assert_eq!(blocker(&result, PENDING), Some(UncheckedBlocker::Unknown));
}

// --- What the plugin must never do.

/// Every command a scan runs, per family. A refresh would show up here as a
/// command that is not on the list, and so would a dnf without `-C` or a
/// zypper without `--no-refresh`.
#[tokio::test]
async fn a_scan_reads_the_local_cache_and_never_refreshes_it() {
    let cases: [(MockExecutor, &[&str]); 5] = [
        (
            apt_host(DEBIAN, DEBIAN_SIMULATION, 0),
            &[
                "date +%s",
                "stat -c %Y -- /var/lib/apt/periodic/update-success-stamp /var/lib/apt/lists/partial /var/lib/apt/lists",
                "apt-config dump",
                "apt-get -s upgrade",
            ],
        ),
        (
            fedora_host(out(FEDORA_CHECK_UPDATE, 100)),
            &[
                "date +%s",
                "stat -c %Y -- /var/cache/libdnf5/updates-3cc07c89a20302f2/repodata/44eefde4554daeea64116dceea53a627f958140b369db95d0c71482c0f7a20f0-primary.xml.zck",
                "systemctl is-enabled dnf-automatic-install.timer",
                "systemctl is-enabled dnf-automatic.timer",
                "systemctl is-enabled dnf5-automatic.timer",
                "dnf -q -C check-update --security",
            ],
        ),
        (
            rocky_host(out(ROCKY_CHECK_UPDATE, 100)),
            &[
                "date +%s",
                "stat -c %Y -- /var/cache/dnf/baseos-5b8a90704d474d3e/repodata/2582dbaac6f882d9bfc27d11873c2cd2759ac2ae3a8136a9ffd85fa9ffdc963e-primary.xml.gz",
                "systemctl is-enabled dnf-automatic-install.timer",
                "dnf -q -C check-update --security",
            ],
        ),
        (
            leap_host(LEAP_PATCHES, 0),
            &[
                "date +%s",
                "stat -c %Y -- /var/cache/zypp/raw/openSUSE:repo-oss/repodata/repomd.xml",
                "zypper -n --no-refresh -x list-patches",
            ],
        ),
        (arch_host(""), &["date +%s"]),
    ];
    for (executor, expected) in cases {
        let executor = Arc::new(executor);
        let ctx = Context::with_executor(executor.clone());
        UpdatesLatencyPlugin::new()
            .scan(&ctx, &PluginConfig::default())
            .await
            .expect("the scan returns a result");
        let log = executor.log();
        let ran: Vec<String> = log
            .commands_executed
            .iter()
            .map(|(program, args)| format!("{program} {}", args.join(" ")))
            .collect();
        assert_eq!(ran, expected);
        assert!(log.files_written.is_empty());
    }
}

#[tokio::test]
async fn apply_and_validate_change_nothing() {
    let executor = Arc::new(apt_host(DEBIAN, DEBIAN_SIMULATION, 8));
    let mut ctx = Context::with_executor(executor.clone());
    let plugin = UpdatesLatencyPlugin::new();
    let config = PluginConfig::default();

    let applied = plugin
        .apply(&mut ctx, &config)
        .await
        .expect("apply returns");
    assert!(applied.apply_success);
    assert_eq!(applied.applied_change_count(), 0);
    assert_eq!(applied.apply_checkpoint_id, None);
    assert!(
        applied
            .apply_changes
            .iter()
            .all(|change| change.change_type == ChangeType::Skipped)
    );

    let report = plugin
        .validate(&ctx, &config)
        .await
        .expect("validate returns");
    assert!(report.validation_report_is_valid);
    assert!(report.validation_report_estimated_changes.is_empty());

    assert!(
        plugin
            .divergences_after_rollback(&ctx, &[])
            .await
            .is_empty()
    );

    let log = executor.log();
    assert!(log.commands_executed.is_empty());
    assert!(log.files_written.is_empty());
}

// --- Exceptions.

/// The finding id is the exception key. An exception annotates the finding
/// and never hides it.
#[tokio::test]
async fn an_exception_under_the_finding_id_is_carried_on_the_finding() {
    let mut config = PluginConfig::default();
    config.exceptions.insert(
        AUTOMATIC.to_string(),
        PolicyException {
            value: "off".to_string(),
            allowed: true,
            reason: "Updates are rolled out by hand after a staging run".to_string(),
            approved_by: None,
            approved_date: None,
            ticket: None,
            expires: None,
        },
    );
    let executor =
        apt_host(DEBIAN, DEBIAN_SIMULATION, 0).with_command_exists("unattended-upgrade", false);
    let result = scan_with(executor, &config).await;

    let by_id = |id: &str| {
        result
            .scan_findings
            .iter()
            .find(|finding| finding.finding_id == id)
            .expect("the finding is still reported")
    };
    assert!(matches!(
        by_id(AUTOMATIC).finding_exception,
        ExceptionOutcome::Applied(_)
    ));
    assert_eq!(
        by_id(AUTOMATIC).finding_exception_key.as_deref(),
        Some(AUTOMATIC)
    );
    assert!(matches!(
        by_id(PENDING).finding_exception,
        ExceptionOutcome::NotConfigured
    ));
}
