//! A package's desktop wrapper has to start the binary where that package installs it.

#[test]
fn rpm_wrapper_runs_the_binary_it_installs() {
    let spec = include_str!("../../../packaging/linux-hardener.spec");
    // The libdir macro is /usr/lib64 on x86_64, so a literal /usr/lib finds nothing there.
    let installed = "%{_libdir}/linux-hardener/linux-hardener-desktop";

    assert!(spec.contains(&format!("%{{buildroot}}{installed}\n")));
    assert!(spec.contains(&format!("\nexec {installed} \"$@\"\n")));
}
