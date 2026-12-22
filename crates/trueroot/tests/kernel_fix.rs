//! Release and version strings to CVE-2026-72110 verdicts, on both sides of
//! every fixed build in the table.

use trueroot::kernel_fix::{self, KernelCheck, Verdict};
use trueroot::probe::{ProbeResult, Tier, TierDecision};

use Verdict::{Affected, Fixed, Unknown};

/// The facts of a host: `uname -r`, `uname -v`, and os-release `ID` and
/// `VERSION_ID`.
fn host(id: &str, version_id: &str, release: &str, version: &str) -> ProbeResult {
    let parts: Vec<u32> = release
        .split(['.', '-'])
        .map_while(|p| p.parse().ok())
        .collect();
    ProbeResult {
        // As `probe::parse_kernel` reads the release.
        kernel: match parts[..] {
            [major, minor] => (major, minor, 0),
            [major, minor, patch, ..] => (major, minor, patch),
            _ => (0, 0, 0),
        },
        kernel_release: release.into(),
        kernel_version: version.into(),
        os_id: id.into(),
        os_version_id: version_id.into(),
        ..ProbeResult::default()
    }
}

fn check_all(cases: &[(&str, &str, &str, &str, Verdict)]) {
    for (id, version_id, release, version, want) in cases {
        let got = kernel_fix::check(&host(id, version_id, release, version));
        assert_eq!(
            got.verdict, *want,
            "{id} {version_id} {release} {version}: {}",
            got.detail
        );
    }
}

#[test]
fn ubuntu_builds() {
    check_all(&[
        (
            "ubuntu",
            "22.04",
            "5.15.0-201-generic",
            "#211-Ubuntu SMP",
            Affected,
        ),
        (
            "ubuntu",
            "22.04",
            "5.15.0-202-generic",
            "#211-Ubuntu SMP",
            Affected,
        ),
        (
            "ubuntu",
            "22.04",
            "5.15.0-202-generic",
            "#212-Ubuntu SMP",
            Fixed,
        ),
        (
            "ubuntu",
            "22.04",
            "5.15.0-1118-aws",
            "#125-Ubuntu SMP",
            Affected,
        ),
        (
            "ubuntu",
            "22.04",
            "5.15.0-1119-aws",
            "#126-Ubuntu SMP",
            Fixed,
        ),
        (
            "ubuntu",
            "22.04",
            "5.15.0-1124-azure",
            "#133-Ubuntu SMP",
            Affected,
        ),
        (
            "ubuntu",
            "22.04",
            "5.15.0-1125-azure",
            "#134-Ubuntu SMP",
            Fixed,
        ),
        (
            "ubuntu",
            "22.04",
            "5.15.0-1119-gcp",
            "#129-Ubuntu SMP",
            Affected,
        ),
        (
            "ubuntu",
            "22.04",
            "5.15.0-1120-gcp",
            "#130-Ubuntu SMP",
            Fixed,
        ),
        (
            "ubuntu",
            "22.04",
            "6.8.0-148-generic",
            "#148~22.04.1-Ubuntu SMP",
            Affected,
        ),
        (
            "ubuntu",
            "22.04",
            "6.8.0-149-generic",
            "#149~22.04.1-Ubuntu SMP",
            Fixed,
        ),
        (
            "ubuntu",
            "22.04",
            "6.8.0-1068-aws",
            "#73~22.04.1-Ubuntu SMP",
            Affected,
        ),
        (
            "ubuntu",
            "22.04",
            "6.8.0-1069-aws",
            "#74~22.04.1-Ubuntu SMP",
            Fixed,
        ),
        (
            "ubuntu",
            "22.04",
            "6.8.0-1072-azure",
            "#81~22.04.1-Ubuntu SMP",
            Affected,
        ),
        (
            "ubuntu",
            "22.04",
            "6.8.0-1073-azure",
            "#82~22.04.1-Ubuntu SMP",
            Fixed,
        ),
        (
            "ubuntu",
            "22.04",
            "6.8.0-1072-gcp",
            "#80~22.04.1-Ubuntu SMP",
            Affected,
        ),
        (
            "ubuntu",
            "22.04",
            "6.8.0-1073-gcp",
            "#81~22.04.1-Ubuntu SMP",
            Fixed,
        ),
        (
            "ubuntu",
            "24.04",
            "6.8.0-146-generic",
            "#146-Ubuntu SMP PREEMPT_DYNAMIC",
            Affected,
        ),
        (
            "ubuntu",
            "24.04",
            "6.8.0-147-generic",
            "#147-Ubuntu SMP PREEMPT_DYNAMIC",
            Fixed,
        ),
        (
            "ubuntu",
            "24.04",
            "6.8.0-1066-aws",
            "#69-Ubuntu SMP",
            Affected,
        ),
        ("ubuntu", "24.04", "6.8.0-1067-aws", "#70-Ubuntu SMP", Fixed),
        (
            "ubuntu",
            "24.04",
            "6.8.0-1070-azure",
            "#78-Ubuntu SMP",
            Affected,
        ),
        (
            "ubuntu",
            "24.04",
            "6.8.0-1071-azure",
            "#79-Ubuntu SMP",
            Fixed,
        ),
        (
            "ubuntu",
            "24.04",
            "6.8.0-1070-gcp",
            "#78-Ubuntu SMP",
            Affected,
        ),
        ("ubuntu", "24.04", "6.8.0-1071-gcp", "#79-Ubuntu SMP", Fixed),
        (
            "ubuntu",
            "24.04",
            "7.0.0-38-generic",
            "#38~24.04.3-Ubuntu SMP",
            Affected,
        ),
        (
            "ubuntu",
            "24.04",
            "7.0.0-38-generic",
            "#38~24.04.4-Ubuntu SMP",
            Fixed,
        ),
        (
            "ubuntu",
            "24.04",
            "7.0.0-39-generic",
            "#39~24.04.1-Ubuntu SMP",
            Fixed,
        ),
        (
            "ubuntu",
            "24.04",
            "7.0.0-1013-aws",
            "#13~24.04.1-Ubuntu SMP",
            Affected,
        ),
        (
            "ubuntu",
            "24.04",
            "7.0.0-1014-aws",
            "#14~24.04.1-Ubuntu SMP",
            Fixed,
        ),
        (
            "ubuntu",
            "24.04",
            "7.0.0-1016-azure",
            "#16~24.04.1-Ubuntu SMP",
            Affected,
        ),
        (
            "ubuntu",
            "24.04",
            "7.0.0-1017-azure",
            "#17~24.04.1-Ubuntu SMP",
            Fixed,
        ),
        (
            "ubuntu",
            "24.04",
            "7.0.0-1013-gcp",
            "#13~24.04.1-Ubuntu SMP",
            Affected,
        ),
        (
            "ubuntu",
            "24.04",
            "7.0.0-1014-gcp",
            "#14~24.04.1-Ubuntu SMP",
            Fixed,
        ),
        // Superseded without the fix, whatever the build number.
        (
            "ubuntu",
            "22.04",
            "5.19.0-50-generic",
            "#50~22.04.1-Ubuntu SMP",
            Affected,
        ),
        (
            "ubuntu",
            "22.04",
            "6.2.0-1018-aws",
            "#18~22.04.1-Ubuntu SMP",
            Affected,
        ),
        (
            "ubuntu",
            "22.04",
            "6.5.0-999-generic",
            "#999~22.04.1-Ubuntu SMP",
            Affected,
        ),
        (
            "ubuntu",
            "24.04",
            "6.11.0-29-generic",
            "#29~24.04.1-Ubuntu SMP",
            Affected,
        ),
        (
            "ubuntu",
            "24.04",
            "6.14.0-999-generic",
            "#999~24.04.1-Ubuntu SMP",
            Affected,
        ),
        (
            "ubuntu",
            "24.04",
            "6.17.0-1020-gcp",
            "#20~24.04.1-Ubuntu SMP",
            Affected,
        ),
        (
            "ubuntu",
            "26.04",
            "7.0.0-37-generic",
            "#37-Ubuntu SMP",
            Affected,
        ),
        (
            "ubuntu",
            "26.04",
            "7.0.0-38-generic",
            "#38-Ubuntu SMP",
            Fixed,
        ),
        (
            "ubuntu",
            "26.04",
            "7.0.0-1013-aws",
            "#13-Ubuntu SMP",
            Affected,
        ),
        ("ubuntu", "26.04", "7.0.0-1014-aws", "#14-Ubuntu SMP", Fixed),
        (
            "ubuntu",
            "26.04",
            "7.0.0-1016-azure",
            "#16-Ubuntu SMP",
            Affected,
        ),
        (
            "ubuntu",
            "26.04",
            "7.0.0-1017-azure",
            "#17-Ubuntu SMP",
            Fixed,
        ),
        (
            "ubuntu",
            "26.04",
            "7.0.0-1013-gcp",
            "#13-Ubuntu SMP",
            Affected,
        ),
        ("ubuntu", "26.04", "7.0.0-1014-gcp", "#14-Ubuntu SMP", Fixed),
    ]);
}

/// A flavour, release or rebuild the table does not list is never `Fixed`,
/// however high its number.
#[test]
fn ubuntu_unlisted_is_unknown() {
    check_all(&[
        (
            "ubuntu",
            "24.04",
            "6.8.0-9999-oracle",
            "#9999-Ubuntu SMP",
            Unknown,
        ),
        (
            "ubuntu",
            "24.04",
            "6.8.0-147-fips",
            "#147+fips1-Ubuntu SMP",
            Unknown,
        ),
        (
            "ubuntu",
            "24.04",
            "6.8.0-1071-azure-fde",
            "#79-Ubuntu SMP",
            Unknown,
        ),
        (
            "ubuntu",
            "24.04",
            "6.8.0-147-lowlatency",
            "#147.1-Ubuntu SMP",
            Unknown,
        ),
        (
            "ubuntu",
            "26.10",
            "7.2.0-10-generic",
            "#10-Ubuntu SMP",
            Unknown,
        ),
        (
            "ubuntu",
            "24.04",
            "7.3.9-custom",
            "#1 SMP PREEMPT_DYNAMIC",
            Unknown,
        ),
        (
            "ubuntu",
            "24.04",
            "6.8.0-147-generic",
            "#1 SMP PREEMPT_DYNAMIC",
            Unknown,
        ),
        (
            "linuxmint",
            "22",
            "6.8.0-147-generic",
            "#147-Ubuntu SMP",
            Unknown,
        ),
    ]);
}

/// Debian's release string names the ABI (`6.1.0-54`); the package version
/// is in the version string.
#[test]
fn debian_builds() {
    let v = |pkg: &str| format!("#1 SMP PREEMPT_DYNAMIC Debian {pkg} (2026-01-01)");
    for (release, pkg, want) in [
        ("6.1.0-52-amd64", "6.1.176-1", Affected),
        ("6.1.0-53-amd64", "6.1.187-0", Affected),
        ("6.1.0-53-amd64", "6.1.187-1", Fixed),
        ("6.1.0-54-cloud-amd64", "6.1.190-1", Fixed),
        ("6.12.99+deb13-amd64", "6.12.99-1", Affected),
        ("6.12.100+deb13-amd64", "6.12.100-1", Fixed),
        ("7.1.4+deb14-amd64", "7.1.4-1", Affected),
        ("7.1.5+deb14-amd64", "7.1.5-1", Fixed),
        ("7.3.10+deb14-amd64", "7.3.10-1", Fixed),
        ("6.16.3+deb14-amd64", "6.16.3-1", Affected),
        // Not a build the tracker lists.
        ("6.12.120+deb12-amd64", "6.12.120-1~bpo12+1", Unknown),
        ("6.12.120+rpt-rpi-v8", "1:6.12.120-1+rpt1", Unknown),
    ] {
        check_all(&[("debian", "12", release, &v(pkg), want)]);
    }
    check_all(&[("debian", "12", "6.1.190", "#1 SMP PREEMPT_DYNAMIC", Unknown)]);
}

#[test]
fn rhel_family_builds() {
    for id in ["rhel", "almalinux", "rocky", "centos"] {
        check_all(&[
            // Red Hat lists 9 as "fix deferred"; the source read does not
            // reach the bug. Neither fixed nor refused.
            (
                id,
                "9.8",
                "5.14.0-687.61.1.el9_8.x86_64",
                "#1 SMP PREEMPT_DYNAMIC",
                Unknown,
            ),
            (
                id,
                "10.3",
                "6.12.0-264.28.1.el10_3.x86_64",
                "#1 SMP PREEMPT_DYNAMIC",
                Affected,
            ),
            (
                id,
                "10",
                "6.12.0-282.el10.x86_64",
                "#1 SMP PREEMPT_DYNAMIC",
                Affected,
            ),
            (
                id,
                "10",
                "6.12.0-283.el10.x86_64",
                "#1 SMP PREEMPT_DYNAMIC",
                Unknown,
            ),
            (
                id,
                "10.3",
                "7.3.9-1.el10.elrepo.x86_64",
                "#1 SMP PREEMPT_DYNAMIC",
                Unknown,
            ),
        ]);
    }
}

#[test]
fn amazon_linux_2023_builds() {
    check_all(&[
        (
            "amzn",
            "2023",
            "6.1.186-227.999.amzn2023.x86_64",
            "#1 SMP",
            Affected,
        ),
        (
            "amzn",
            "2023",
            "6.1.186-228.373.amzn2023.x86_64",
            "#1 SMP",
            Affected,
        ),
        (
            "amzn",
            "2023",
            "6.1.186-228.374.amzn2023.x86_64",
            "#1 SMP",
            Fixed,
        ),
        (
            "amzn",
            "2023",
            "6.1.186-228.374.amzn2023.aarch64",
            "#1 SMP",
            Fixed,
        ),
        (
            "amzn",
            "2023",
            "6.12.100-125.178.amzn2023.x86_64",
            "#1 SMP",
            Affected,
        ),
        (
            "amzn",
            "2023",
            "6.12.100-125.179.amzn2023.x86_64",
            "#1 SMP",
            Fixed,
        ),
        (
            "amzn",
            "2023",
            "6.18.41-94.141.amzn2023.x86_64",
            "#1 SMP",
            Affected,
        ),
        (
            "amzn",
            "2023",
            "6.18.41-94.142.amzn2023.x86_64",
            "#1 SMP",
            Fixed,
        ),
        (
            "amzn",
            "2023",
            "7.4.1-1.1.amzn2023.x86_64",
            "#1 SMP",
            Unknown,
        ),
        ("amzn", "2", "5.15.999-1.1.amzn2.x86_64", "#1 SMP", Unknown),
    ]);
}

#[test]
fn suse_builds() {
    for id in ["sles", "sles_sap"] {
        check_all(&[
            (id, "15.7", "6.4.0-150700.53.89-default", "#1 SMP", Affected),
            (id, "15.7", "6.4.0-150700.53.90-default", "#1 SMP", Fixed),
            (id, "16.0", "6.12.0-160000.39-default", "#1 SMP", Affected),
            (id, "16.0", "6.12.0-160000.40-default", "#1 SMP", Fixed),
            (id, "16.1", "6.12.0-160100.8-default", "#1 SMP", Affected),
            (id, "16.1", "6.12.0-160100.9-default", "#1 SMP", Fixed),
            (id, "15.7", "6.4.0-150700.99.1-rt", "#1 SMP", Unknown),
            (id, "15.6", "6.4.0-150600.99.1-default", "#1 SMP", Unknown),
        ]);
    }
}

/// Distributions that ship upstream stable releases under their own number.
#[test]
fn upstream_builds() {
    for id in ["fedora", "nixos", "arch"] {
        check_all(&[
            (id, "", "5.15.216", "#1 SMP", Affected),
            (id, "", "5.15.217", "#1 SMP", Fixed),
            (id, "", "6.1.183", "#1 SMP", Affected),
            (id, "", "6.1.184", "#1 SMP", Fixed),
            (id, "", "6.6.144", "#1 SMP", Affected),
            (id, "", "6.6.145", "#1 SMP", Fixed),
            (id, "", "6.12.96", "#1 SMP", Affected),
            (id, "", "6.12.97", "#1 SMP", Fixed),
            (id, "", "6.18.39", "#1 SMP", Affected),
            (id, "", "6.18.40", "#1 SMP", Fixed),
            (id, "", "7.1.4-200.fc44.x86_64", "#1 SMP", Affected),
            (id, "", "7.1.5-200.fc44.x86_64", "#1 SMP", Fixed),
            (id, "", "7.2.0-300.fc45.x86_64", "#1 SMP", Fixed),
            (id, "", "7.4.0-rc3", "#1 SMP", Fixed),
            // "arch" is not an rc.
            (id, "", "7.2.0-arch1-1", "#1 SMP", Fixed),
            // The fix is in 7.2-rc2: 7.2-rc1 does not have it.
            (id, "", "7.2.0-rc1", "#1 SMP", Unknown),
            (id, "", "7.2.0-0.rc1.17.fc45.x86_64", "#1 SMP", Unknown),
            // Series that ended without the fix, whatever the patch level.
            (id, "", "6.17.99", "#1 SMP", Affected),
            (id, "", "6.19.14", "#1 SMP", Affected),
            (id, "", "7.0.14", "#1 SMP", Affected),
            // Before the bug.
            (id, "", "5.12.19", "#1 SMP", Fixed),
            (id, "", "5.13.0", "#1 SMP", Affected),
        ]);
    }
}

/// The kernels the CI images boot must not be refused.
#[test]
fn ci_kernels_are_not_affected() {
    check_all(&[
        (
            "ubuntu",
            "24.04",
            "6.8.0-147-generic",
            "#147-Ubuntu SMP PREEMPT_DYNAMIC",
            Fixed,
        ),
        (
            "debian",
            "12",
            "6.1.0-54-cloud-amd64",
            "#1 SMP PREEMPT_DYNAMIC Debian 6.1.190-1 (2026-01-01)",
            Fixed,
        ),
        (
            "almalinux",
            "9.8",
            "5.14.0-687.61.1.el9_8.x86_64",
            "#1 SMP PREEMPT_DYNAMIC",
            Unknown,
        ),
        (
            "fedora",
            "45",
            "7.2.11-300.fc45.x86_64",
            "#1 SMP PREEMPT_DYNAMIC",
            Fixed,
        ),
        (
            "nixos",
            "26.11",
            "6.18.64",
            "#1-NixOS SMP PREEMPT_DYNAMIC",
            Fixed,
        ),
    ]);
}

#[test]
fn malformed_strings_are_unknown() {
    for id in [
        "ubuntu",
        "debian",
        "rhel",
        "almalinux",
        "amzn",
        "sles",
        "fedora",
        "nixos",
        "",
        "gentoo",
    ] {
        for (release, version) in [
            ("", ""),
            ("garbage", "garbage"),
            ("6", "#1"),
            ("6.8.0--generic", "#-Ubuntu"),
            ("6.8.0-99999999999999999999-generic", "#147-Ubuntu SMP"),
            ("-6.8.0", "#147-Ubuntu"),
            ("6.8.0-147-", "Debian"),
        ] {
            let got = kernel_fix::check(&host(id, "24.04", release, version));
            // `6.8.0...` reads as a plain 6.8.0 where the number is upstream's
            // and the version string is not another distribution's.
            if matches!(id, "fedora" | "nixos") && release == "6.8.0-147-" {
                assert_eq!(got.verdict, Affected, "{id} {release:?} {version:?}");
            } else {
                assert_eq!(got.verdict, Unknown, "{id} {release:?} {version:?}");
            }
        }
    }
}

#[test]
fn detail_names_the_cve_and_the_first_fixed_build() {
    let d = |id, v, r, ver| kernel_fix::check(&host(id, v, r, ver)).detail;
    let affected = d("ubuntu", "24.04", "6.8.0-146-generic", "#146-Ubuntu SMP");
    assert!(affected.contains("CVE-2026-72110"), "{affected}");
    assert!(affected.contains("6.8.0-146-generic"), "{affected}");
    assert!(
        affected.contains("first fixed build 6.8.0-147.147"),
        "{affected}"
    );
    let none = d("rhel", "10.3", "6.12.0-264.28.1.el10_3.x86_64", "#1 SMP");
    assert!(none.contains("no fixed build"), "{none}");
    let unknown = d("gentoo", "", "7.3.1-gentoo", "#1 SMP");
    assert!(unknown.contains("CVE-2026-72110"), "{unknown}");
}

/// The gate's tier and check, and whether it ran the probe (which loads the
/// test programs).
fn gate(verdict: Verdict, allow: bool) -> (TierDecision, KernelCheck, bool) {
    let ran = std::cell::Cell::new(false);
    let check = KernelCheck {
        verdict,
        detail: "kernel K is affected by CVE-2026-72110; first fixed build F".into(),
    };
    let (d, check) = kernel_fix::gate(check, allow, || {
        ran.set(true);
        TierDecision {
            tier: Tier::T2,
            reasons: vec!["probed".into()],
        }
    });
    (d, check, ran.get())
}

#[test]
fn an_affected_kernel_loads_nothing() {
    let (d, check, probed) = gate(Affected, false);
    assert_eq!(d.tier, Tier::Tx);
    assert!(!probed, "the test programs were loaded");
    assert_eq!(check.verdict, Affected);
    assert_eq!(d.reasons.len(), 1, "{:?}", d.reasons);
    for want in [
        "CVE-2026-72110",
        "first fixed build F",
        "allow_affected_kernel = true",
        "prevention unavailable",
    ] {
        assert!(d.reasons[0].contains(want), "{want}: {}", d.reasons[0]);
    }
}

#[test]
fn the_override_loads_and_says_so() {
    let (d, check, probed) = gate(Affected, true);
    assert!(probed);
    assert_eq!(d.tier, Tier::T2);
    assert_eq!(check.verdict, Affected);
    assert!(
        check.detail.contains("allow_affected_kernel"),
        "{}",
        check.detail
    );
    // Coverage events carry the tier's reasons.
    assert_eq!(d.reasons, ["probed".to_owned(), check.detail]);
}

#[test]
fn unknown_and_fixed_kernels_load() {
    for verdict in [Unknown, Fixed] {
        for allow in [false, true] {
            let (d, check, probed) = gate(verdict, allow);
            assert!(probed);
            assert_eq!(d.tier, Tier::T2);
            assert_eq!(check.verdict, verdict);
            assert!(!check.detail.contains("allow_affected_kernel"));
        }
    }
}

#[test]
fn the_override_is_off_by_default() {
    assert!(!trueroot::config::Config::default().allow_affected_kernel);
}

/// os-release names a container's distribution, the kernel's strings the
/// host's: upstream's version numbers do not order the host's build.
#[test]
fn a_container_on_another_distribution_is_unknown() {
    let hosts = [
        ("6.8.0-200-generic", "#200-Ubuntu SMP PREEMPT_DYNAMIC"),
        ("6.8.0-200-generic", "#200~22.04.1-Ubuntu SMP"),
        ("6.1.0-54-amd64", "#1 SMP Debian 6.1.190-1 (2026-10-01)"),
        ("5.14.0-611.el9.x86_64", "#1 SMP PREEMPT_DYNAMIC"),
        ("6.1.190-1.2.amzn2023.x86_64", "#1 SMP"),
    ];
    for id in ["fedora", "nixos", "arch"] {
        for (release, version) in hosts {
            check_all(&[(id, "", release, version, Unknown)]);
            let p = host(id, "", release, version);
            assert_eq!(kernel_fix::upstream_version(&p), None, "{id} {release}");
        }
    }
}

/// The patch level upstream's changelogs use, where the strings carry one.
#[test]
fn upstream_version_is_not_the_abi_number() {
    let v = |id, r, ver| kernel_fix::upstream_version(&host(id, "12", r, ver));
    let deb = "#1 SMP PREEMPT_DYNAMIC Debian 6.1.190-1 (2026-01-01)";
    assert_eq!(v("debian", "6.1.0-54-amd64", deb), Some((6, 1, 190)));
    assert_eq!(v("debian", "6.1.0-54-amd64", "#1 SMP"), None);
    assert_eq!(v("ubuntu", "6.1.0-1036-oem", "#36-Ubuntu"), None);
    assert_eq!(v("nixos", "6.1.0", "#1-NixOS SMP"), Some((6, 1, 0)));
    assert_eq!(
        v("amzn", "6.1.50-1.2.amzn2023.x86_64", "#1"),
        Some((6, 1, 50))
    );
}
