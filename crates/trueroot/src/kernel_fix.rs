//! Whether the running kernel has the fix for CVE-2026-72110.
//!
//! On a kernel without it a fork that fails early can corrupt the forking
//! task's BPF task storage, which trueroot uses for every task
//! (`docs/limitations.md`). [`check`] decides from the release and version
//! strings and the distribution; the daemon loads nothing on
//! [`Verdict::Affected`] unless `allow_affected_kernel` is set.
//!
//! The version number alone does not answer it: distributions backport the
//! fix under their own build numbers. Each row of [`TABLE`] is one build
//! numbering, read from that distribution's own tracker. To add a kernel,
//! add a row and a line on each side of its fixed build in
//! `tests/kernel_fix.rs`. A build no row covers is [`Verdict::Unknown`],
//! never fixed.
//!
//! Sources:
//! - upstream: <https://cveawg.mitre.org/api/cve/CVE-2026-72110>
//! - Ubuntu: <https://ubuntu.com/security/CVE-2026-72110>
//! - Debian: <https://security-tracker.debian.org/tracker/CVE-2026-72110>
//! - Red Hat: <https://access.redhat.com/security/cve/CVE-2026-72110>
//!   (AlmaLinux and Rocky Linux list no erratum for it:
//!   <https://errata.almalinux.org/>, <https://apollo.build.resf.org/>)
//! - Amazon: <https://explore.alas.aws.amazon.com/CVE-2026-72110.html>, builds
//!   from ALAS2023-2026-2143, -2057 and -2071
//! - SUSE: <https://www.suse.com/security/cve/CVE-2026-72110.html>

use serde::{Deserialize, Serialize};

use crate::probe::{ProbeResult, Tier, TierDecision};

pub const CVE: &str = "CVE-2026-72110";

/// The first upstream series with the bug, as the CVE record has it. A read of
/// the sources puts the start later (`docs/limitations.md`); the record is
/// the wider of the two.
const FIRST_AFFECTED: (u32, u32, u32) = (5, 13, 0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// The kernel has the fix, or is older than the bug.
    Fixed,
    Affected,
    /// No source says. The daemon loads and warns.
    Unknown,
}

/// The verdict and its one-line explanation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelCheck {
    pub verdict: Verdict,
    pub detail: String,
}

/// What a row says about the builds it covers.
enum Fix {
    /// Fixed from this build on; the name is the package version.
    From(&'static [u32], &'static str),
    /// The series ended, or stands, without a fixed build.
    Never,
    /// Affected below this build, with no fixed build published. From it on
    /// the source has the fix but the vendor's tracker does not say so.
    NotBelow(&'static [u32]),
    /// The vendor's tracker and the source disagree.
    Unclear(&'static str),
}

struct Row {
    ids: &'static [&'static str],
    /// os-release `VERSION_ID`; empty for any.
    version_id: &'static str,
    /// Kernel flavours; empty for any.
    flavours: &'static [&'static str],
    /// The leading numbers of the builds this row covers.
    series: &'static [u32],
    fix: Fix,
}

const UBUNTU: &[&str] = &["ubuntu"];
const DEBIAN: &[&str] = &["debian"];
const RHEL: &[&str] = &["rhel", "almalinux", "rocky", "centos"];
const AMAZON: &[&str] = &["amzn"];
const SUSE: &[&str] = &["sles", "sles_sap"];
/// Distributions whose kernels carry upstream's stable release number.
const UPSTREAM: &[&str] = &["fedora", "nixos", "arch"];

const fn ubuntu(
    version_id: &'static str,
    flavours: &'static [&'static str],
    series: &'static [u32],
    fix: Fix,
) -> Row {
    Row {
        ids: UBUNTU,
        version_id,
        flavours,
        series,
        fix,
    }
}

const fn row(ids: &'static [&'static str], series: &'static [u32], fix: Fix) -> Row {
    Row {
        ids,
        version_id: "",
        flavours: &[],
        series,
        fix,
    }
}

const fn suse(series: &'static [u32], fixed: &'static [u32], name: &'static str) -> Row {
    Row {
        ids: SUSE,
        version_id: "",
        flavours: &["default"],
        series,
        fix: Fix::From(fixed, name),
    }
}

/// The flavours whose build numbers are confirmed for each Ubuntu release.
const UBUNTU_FLAVOURS: &[&str] = &["generic", "aws", "azure", "gcp"];

/// The first row that covers a build decides. The numbers are the ones
/// [`build`] reads for the distribution.
#[rustfmt::skip]
const TABLE: &[Row] = &[
    // Ubuntu: release triple, ABI, upload, then the backport suffix.
    ubuntu("22.04", &["generic"], &[5, 15, 0], Fix::From(&[5, 15, 0, 202, 212], "5.15.0-202.212")),
    ubuntu("22.04", &["aws"], &[5, 15, 0], Fix::From(&[5, 15, 0, 1119, 126], "5.15.0-1119.126")),
    ubuntu("22.04", &["azure"], &[5, 15, 0], Fix::From(&[5, 15, 0, 1125, 134], "5.15.0-1125.134")),
    ubuntu("22.04", &["gcp"], &[5, 15, 0], Fix::From(&[5, 15, 0, 1120, 130], "5.15.0-1120.130")),
    ubuntu("22.04", &["generic"], &[6, 8, 0], Fix::From(&[6, 8, 0, 149, 149, 22, 4, 1], "6.8.0-149.149~22.04.1")),
    ubuntu("22.04", &["aws"], &[6, 8, 0], Fix::From(&[6, 8, 0, 1069, 74, 22, 4, 1], "6.8.0-1069.74~22.04.1")),
    ubuntu("22.04", &["azure"], &[6, 8, 0], Fix::From(&[6, 8, 0, 1073, 82, 22, 4, 1], "6.8.0-1073.82~22.04.1")),
    ubuntu("22.04", &["gcp"], &[6, 8, 0], Fix::From(&[6, 8, 0, 1073, 81, 22, 4, 1], "6.8.0-1073.81~22.04.1")),
    ubuntu("24.04", &["generic"], &[6, 8, 0], Fix::From(&[6, 8, 0, 147, 147], "6.8.0-147.147")),
    ubuntu("24.04", &["aws"], &[6, 8, 0], Fix::From(&[6, 8, 0, 1067, 70], "6.8.0-1067.70")),
    ubuntu("24.04", &["azure"], &[6, 8, 0], Fix::From(&[6, 8, 0, 1071, 79], "6.8.0-1071.79")),
    ubuntu("24.04", &["gcp"], &[6, 8, 0], Fix::From(&[6, 8, 0, 1071, 79], "6.8.0-1071.79")),
    ubuntu("24.04", &["generic"], &[7, 0, 0], Fix::From(&[7, 0, 0, 38, 38, 24, 4, 4], "7.0.0-38.38~24.04.4")),
    ubuntu("24.04", &["aws"], &[7, 0, 0], Fix::From(&[7, 0, 0, 1014, 14, 24, 4, 1], "7.0.0-1014.14~24.04.1")),
    ubuntu("24.04", &["azure"], &[7, 0, 0], Fix::From(&[7, 0, 0, 1017, 17, 24, 4, 1], "7.0.0-1017.17~24.04.1")),
    ubuntu("24.04", &["gcp"], &[7, 0, 0], Fix::From(&[7, 0, 0, 1014, 14, 24, 4, 1], "7.0.0-1014.14~24.04.1")),
    // Superseded hardware-enablement series: the tracker has them as
    // "ignored", and upstream's record has 5.13 up to the fix as affected.
    ubuntu("22.04", UBUNTU_FLAVOURS, &[5, 19, 0], Fix::Never),
    ubuntu("22.04", UBUNTU_FLAVOURS, &[6, 2, 0], Fix::Never),
    ubuntu("22.04", UBUNTU_FLAVOURS, &[6, 5, 0], Fix::Never),
    ubuntu("24.04", UBUNTU_FLAVOURS, &[6, 11, 0], Fix::Never),
    ubuntu("24.04", UBUNTU_FLAVOURS, &[6, 14, 0], Fix::Never),
    ubuntu("24.04", UBUNTU_FLAVOURS, &[6, 17, 0], Fix::Never),
    ubuntu("26.04", &["generic"], &[7, 0, 0], Fix::From(&[7, 0, 0, 38, 38], "7.0.0-38.38")),
    ubuntu("26.04", &["aws"], &[7, 0, 0], Fix::From(&[7, 0, 0, 1014, 14], "7.0.0-1014.14")),
    ubuntu("26.04", &["azure"], &[7, 0, 0], Fix::From(&[7, 0, 0, 1017, 17], "7.0.0-1017.17")),
    ubuntu("26.04", &["gcp"], &[7, 0, 0], Fix::From(&[7, 0, 0, 1014, 14], "7.0.0-1014.14")),

    // Debian: upstream version and Debian revision of the package. The last
    // row is unstable's.
    row(DEBIAN, &[6, 1], Fix::From(&[6, 1, 187, 1], "6.1.187-1")),
    row(DEBIAN, &[6, 12], Fix::From(&[6, 12, 100, 1], "6.12.100-1")),
    row(DEBIAN, &[], Fix::From(&[7, 1, 5, 1], "7.1.5-1")),

    // RHEL 9: Red Hat has it as "fix deferred", but `free_task` in
    // CentOS Stream 9 (read at 5.14.0-570 to -741) does not free task
    // storage: `__put_task_struct` does, which a failed fork never reaches.
    row(RHEL, &[5, 14, 0], Fix::Unclear("Red Hat lists the fix as deferred")),
    // RHEL 10: "fix deferred". CentOS Stream 10 has the fix from
    // 6.12.0-283 (kernel/fork.c read at the tags 282 and 283).
    row(RHEL, &[6, 12, 0], Fix::NotBelow(&[6, 12, 0, 283])),

    // Amazon Linux 2023: the numbers before `.amzn2023`.
    row(AMAZON, &[6, 1], Fix::From(&[6, 1, 186, 228, 374], "6.1.186-228.374.amzn2023")),
    row(AMAZON, &[6, 12], Fix::From(&[6, 12, 100, 125, 179], "6.12.100-125.179.amzn2023")),
    row(AMAZON, &[6, 18], Fix::From(&[6, 18, 41, 94, 142], "6.18.41-94.142.amzn2023")),

    // SUSE: `uname -r` leaves out the package's last number.
    suse(&[6, 4, 0, 150700], &[6, 4, 0, 150700, 53, 90], "6.4.0-150700.53.90.1"),
    suse(&[6, 12, 0, 160000], &[6, 12, 0, 160000, 40], "6.12.0-160000.40.1"),
    suse(&[6, 12, 0, 160100], &[6, 12, 0, 160100, 9], "6.12.0-160100.9.1"),

    // Upstream: every other series ended without the fix.
    row(UPSTREAM, &[5, 15], Fix::From(&[5, 15, 217], "5.15.217")),
    row(UPSTREAM, &[6, 1], Fix::From(&[6, 1, 184], "6.1.184")),
    row(UPSTREAM, &[6, 6], Fix::From(&[6, 6, 145], "6.6.145")),
    row(UPSTREAM, &[6, 12], Fix::From(&[6, 12, 97], "6.12.97")),
    row(UPSTREAM, &[6, 18], Fix::From(&[6, 18, 40], "6.18.40")),
    row(UPSTREAM, &[7, 1], Fix::From(&[7, 1, 5], "7.1.5")),
    row(UPSTREAM, &[], Fix::From(&[7, 2, 0], "7.2")),
];

/// Whether the kernel in `p` has the fix.
pub fn check(p: &ProbeResult) -> KernelCheck {
    let release = &p.kernel_release;
    if p.kernel != (0, 0, 0) && p.kernel < FIRST_AFFECTED {
        return KernelCheck {
            verdict: Verdict::Fixed,
            detail: format!("kernel {release} is older than {CVE}"),
        };
    }
    let unknown = |why: &str| KernelCheck {
        verdict: Verdict::Unknown,
        detail: format!(
            "cannot tell whether kernel {release} has the fix for {CVE} ({why}); \
             check with the distribution"
        ),
    };
    let affected = |first: &str| KernelCheck {
        verdict: Verdict::Affected,
        detail: format!(
            "kernel {release} is affected by {CVE}: a failed fork can corrupt BPF task storage \
             and hang the host; {first}"
        ),
    };
    let Some((flavour, build)) = build(p) else {
        return unknown("not a build number this version knows");
    };
    let covers = |r: &&Row| {
        r.ids.contains(&p.os_id.as_str())
            && (r.version_id.is_empty() || r.version_id == p.os_version_id)
            && (r.flavours.is_empty() || r.flavours.contains(&flavour))
            && build.starts_with(r.series)
    };
    let Some(row) = TABLE.iter().find(covers) else {
        return unknown("not a kernel this version lists");
    };
    match row.fix {
        Fix::From(fixed, name) if build.as_slice() < fixed => {
            affected(&format!("first fixed build {name}"))
        }
        Fix::From(..) => KernelCheck {
            verdict: Verdict::Fixed,
            detail: format!("kernel {release} has the fix for {CVE}"),
        },
        Fix::NotBelow(from) if build.as_slice() >= from => {
            unknown("its source has the fix, but the vendor has published no fixed build")
        }
        Fix::Never | Fix::NotBelow(_) => {
            affected("this version knows of no fixed build in the series")
        }
        Fix::Unclear(why) => unknown(why),
    }
}

/// Tx on a kernel known to lack the fix for the task storage bug, unless
/// the config allows it; `probe`, which loads the test programs, runs only
/// when the kernel is not refused. Also returns what `status` reports.
pub fn gate(
    mut check: KernelCheck,
    allow: bool,
    probe: impl FnOnce() -> TierDecision,
) -> (TierDecision, KernelCheck) {
    let allowed = match check.verdict {
        Verdict::Affected if !allow => {
            // `log_tier` logs the reason, once, as the error.
            let refused = TierDecision {
                tier: Tier::Tx,
                reasons: vec![format!(
                    "{}; no program is loaded: update the kernel and reboot, or set \
                     allow_affected_kernel = true; prevention unavailable",
                    check.detail
                )],
            };
            return (refused, check);
        }
        Verdict::Affected => {
            check
                .detail
                .push_str("; loading because allow_affected_kernel = true");
            log::warn!("{}", check.detail);
            Some(check.detail.clone())
        }
        Verdict::Unknown => {
            log::warn!("{}", check.detail);
            None
        }
        Verdict::Fixed => None,
    };
    let mut decision = probe();
    // The reasons reach the coverage events.
    decision.reasons.extend(allowed);
    (decision, check)
}

/// Upstream's version triple, where the strings carry one. Debian's release
/// string has the ABI number and a patch level of 0; Ubuntu, RHEL and SUSE
/// freeze the patch level at 0.
pub fn upstream_version(p: &ProbeResult) -> Option<(u32, u32, u32)> {
    let id = p.os_id.as_str();
    if DEBIAN.contains(&id) {
        return match debian_package(p)?[..] {
            [major, minor, patch, ..] => Some((major, minor, patch)),
            _ => None,
        };
    }
    let own = AMAZON.contains(&id) || (UPSTREAM.contains(&id) && !other_build(p));
    own.then_some(p.kernel)
}

/// Whether the kernel's strings are those of a distribution with its own
/// numbering: the host's kernel, seen from a container of another one.
fn other_build(p: &ProbeResult) -> bool {
    let word = p.kernel_version.split_whitespace().next();
    word.is_some_and(|w| w.ends_with("-Ubuntu"))
        || p.kernel_version.contains(" Debian ")
        || [".el", ".amzn"]
            .iter()
            .any(|s| p.kernel_release.contains(s))
}

/// The kernel's flavour (empty where the distribution has one numbering for
/// all) and its build number, in the form the distribution's rows use.
/// `None` when the strings do not have the distribution's shape: a kernel
/// built by someone else.
fn build(p: &ProbeResult) -> Option<(&str, Vec<u32>)> {
    let id = p.os_id.as_str();
    let release = p.kernel_release.as_str();
    if UBUNTU.contains(&id) {
        // `6.8.0-1067-aws`, `#70-Ubuntu SMP ...` or `#14~24.04.1-Ubuntu ...`.
        let mut parts = release.splitn(3, '-');
        let (triple, abi, flavour) = (parts.next()?, parts.next()?, parts.next()?);
        let word = p.kernel_version.split_whitespace().next()?;
        let upload = word.strip_prefix('#')?.strip_suffix("-Ubuntu")?;
        let (upload, backport) = match upload.split_once('~') {
            Some((u, b)) => (u, Some(b)),
            None => (upload, None),
        };
        let mut n = numbers(triple)?;
        n.push(abi.parse().ok()?);
        n.push(upload.parse().ok()?);
        n.extend(backport.map(numbers).unwrap_or(Some(Vec::new()))?);
        Some((flavour, n))
    } else if DEBIAN.contains(&id) {
        Some(("", debian_package(p)?))
    } else if RHEL.contains(&id) {
        // `6.12.0-264.28.1.el10_3.x86_64`.
        let (n, _) = release.split_once(".el")?;
        Some(("", numbers(n)?))
    } else if AMAZON.contains(&id) {
        let (n, _) = release.split_once(".amzn2023.")?;
        Some(("", numbers(n)?))
    } else if SUSE.contains(&id) {
        let (n, flavour) = release.rsplit_once('-')?;
        Some((flavour, numbers(n)?))
    } else if UPSTREAM.contains(&id) && p.kernel != (0, 0, 0) && !other_build(p) {
        // The fix went into 7.2-rc2; the string of an rc does not order.
        if p.kernel == (7, 2, 0) && [".rc", "-rc"].iter().any(|rc| release.contains(rc)) {
            return None;
        }
        let (major, minor, patch) = p.kernel;
        Some(("", vec![major, minor, patch]))
    } else {
        None
    }
}

/// `#1 SMP PREEMPT_DYNAMIC Debian 6.1.190-1 (2026-10-20)` -> `[6, 1, 190, 1]`.
/// A backport or a derivative's rebuild (`~bpo12+1`, `+rpt1`) is `None`.
fn debian_package(p: &ProbeResult) -> Option<Vec<u32>> {
    let (_, rest) = p.kernel_version.split_once(" Debian ")?;
    numbers(rest.split_whitespace().next()?)
}

/// `6.12.0-264.28.1` -> `[6, 12, 0, 264, 28, 1]`; `None` when any part is
/// not a number.
fn numbers(s: &str) -> Option<Vec<u32>> {
    s.split(['.', '-']).map(|p| p.parse().ok()).collect()
}
