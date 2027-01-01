//! Capability probe and tier selection.
//!
//! [`read_facts`] gathers kernel facts from files under [`ProbeEnv::root`]
//! (`/` in production, a fake tree in tests). It never fails: a missing,
//! unreadable or malformed fact becomes its conservative value (no BTF,
//! kernel 0.0.0, unprivileged, empty LSM list), which [`select_tier`] then
//! reports as `Tx` with a reason.
//!
//! [`select_tier`] applies the rules in order Tx, demote, T2, T1, T0. Every
//! decision carries at least one reason.
//! - Tx: no BTF, kernel below 5.13, `lockdown == Some("confidentiality")`, or
//!   unprivileged. Every failing condition is listed.
//! - Demote: no cgroup2 gives T0.
//! - T2: `bpf` in the LSM list and kernel 5.14 or later.
//! - T1: BPF-LSM active below 5.14, or built but not active.
//! - T0: everything else (no BPF-LSM in the kernel).
//!
//! [`confirm_tier`] then attaches a minimal program of each kind the tier
//! needs. The facts do not show whether that works: arm64 has no ftrace
//! direct calls before 6.4, so there fentry and LSM programs load and then
//! fail to attach.
//!
//! The kernel floor is 5.13 because lineage lives in task storage used from
//! tracing programs, which needs it (`docs/spikes/taskstorage.md`).
//!
//! Wiring that belongs to the daemon (Task 6), not to this module:
//! - Log WARN at start when the tier is below T2 and ERROR at Tx;
//!   [`status_line`] is the message text.
//! - Write the decision to `run_dir/status.json`. `.tier` must render as
//!   `"T2"`, `"T1"`, `"T0"` or `"Tx"`; [`Tier`]'s `Display` gives that text.
//! - Read and write `/var/lib/trueroot/last-probe.json`, and on
//!   [`kernel_changed`] push [`kernel_changed_reason`] onto the reasons.
//!
//! # Privilege set
//!
//! `privileged` is `CAP_SYS_ADMIN`, or `CAP_BPF` and `CAP_PERFMON` together.
//! Checked against torvalds/linux at tag v6.14:
//! - `kernel/bpf/syscall.c:2782` `bpf_cap = bpf_token_capable(token, CAP_BPF)`;
//!   `:2797` rejects unprivileged callers without it; `:2812` requires
//!   `CAP_PERFMON` when `is_perfmon_prog_type(type)`.
//! - `kernel/bpf/syscall.c:2719-2735` `is_perfmon_prog_type` includes
//!   `BPF_PROG_TYPE_LSM` (`:2728`), so an LSM program needs both.
//! - `kernel/bpf/token.c:11-14` `bpf_ns_capable()` is
//!   `ns_capable(ns, cap) || (cap != CAP_SYS_ADMIN && ns_capable(ns, CAP_SYS_ADMIN))`;
//!   `token.c:16-27` `bpf_token_capable()` calls it. This is the
//!   `CAP_SYS_ADMIN` fallback for both `CAP_BPF` and `CAP_PERFMON`.
//! - Attach: `kernel/bpf/syscall.c:5315-5414` `link_create()` sends LSM
//!   programs (`:5351`) to `bpf_tracing_prog_attach()` (`:3413-3608`). Neither
//!   function contains a `capable()` or `bpf_token_capable()` call (grep of
//!   those line ranges), so attach adds no capability beyond load. Checks made
//!   by other LSMs through `security_bpf_*` hooks are not probed.
//! - Kernels before the token helper (5.8 to 6.8): `include/linux/capability.h:257-265`
//!   at v6.1 defines `perfmon_capable()` as `CAP_PERFMON || CAP_SYS_ADMIN` and
//!   `bpf_capable()` as `CAP_BPF || CAP_SYS_ADMIN`, and `kernel/bpf/syscall.c`
//!   at v6.1 uses them at `:2485`, `:2503` and `:2508` for the same program
//!   load checks. Other tags in between were not read.
//!
//! # Lockdown and cgroup2
//!
//! Confidentiality lockdown. Checked against torvalds/linux at tag v6.14:
//! - `include/linux/security.h:150` defines `LOCKDOWN_BPF_READ_KERNEL`; it sits
//!   after `LOCKDOWN_INTEGRITY_MAX` (`:147`) and before
//!   `LOCKDOWN_CONFIDENTIALITY_MAX` (`:156`), so only the confidentiality
//!   level blocks it.
//! - `security/lockdown/lockdown.c:59-73` `lockdown_is_locked_down()` returns
//!   `-EPERM` when `kernel_locked_down >= what`. At `integrity` the level is
//!   below `LOCKDOWN_BPF_READ_KERNEL`; at `confidentiality` it is not.
//! - `kernel/trace/bpf_trace.c:1482-1484` and `:1487-1489` in `bpf_tracing_func_proto()`
//!   returns NULL instead of `bpf_probe_read_kernel_proto` and
//!   `bpf_probe_read_kernel_str_proto` when
//!   `security_locked_down(LOCKDOWN_BPF_READ_KERNEL) < 0`. `:1491-1496` do the
//!   same for `probe_read` and `probe_read_str` where
//!   `CONFIG_ARCH_HAS_NON_OVERLAPPING_ADDRESS_SPACE` is set.
//! - Reachability: `raw_tp_prog_func_proto()` (`bpf_trace.c:1965-1977`) and
//!   `tracing_prog_func_proto()` (`:1982`, default at `:2042-2046`) fall back
//!   to it, and `kernel/bpf/bpf_lsm.c:223-279` `bpf_lsm_func_proto()` falls
//!   back to `tracing_prog_func_proto()`. So tracing and LSM programs are
//!   affected.
//!
//! The helper is therefore removed at program-load time (the lookup returns
//! NULL, so a program that calls it has no prototype for it), not made to fail
//! at runtime: the verifier then rejects the program ("program of this type
//! cannot use helper", `kernel/bpf/verifier.c:10949` at v6.14). The core
//! programs call `bpf_probe_read_kernel`, so none of them loads: Tx.
//! Read from the sources; no test host runs with this lockdown level.
//!
//! No cgroup2. The DNS-learning and egress programs attach to a cgroup, which
//! needs a cgroup2 hierarchy; without one they cannot attach.
//!
//! `lockdown` values `none` and `integrity`, and an unreadable lockdown file,
//! change nothing.

use std::fmt;
use std::fs;
use std::io;
use std::path::PathBuf;

use aya::Endianness;
use aya_obj::btf::{Btf, BtfKind};

use crate::kernel_fix;

/// Lowest kernel with task storage for tracing programs; below it the
/// daemon cannot run.
const KERNEL_FLOOR: (u32, u32, u32) = (5, 13, 0);
/// Lowest kernel on which BPF-LSM enforcement is supported.
const ENFORCE_FLOOR: (u32, u32, u32) = (5, 14, 0);
/// First upstream release that exempts LSM programs from the recursion check
/// (`docs/limitations.md`): mainline has the exemption from 6.2, and of the
/// older series only 6.1 got it (kernel/bpf/trampoline.c read at v5.14,
/// v5.15.217, v5.16, v5.19.17, v6.0.19, v6.1.53, v6.1.54 and v6.2).
const LSM_NO_SKIP: (u32, u32, u32) = (6, 1, 54);
/// First arm64 kernel with ftrace direct calls.
const ARM64_DIRECT_CALLS: (u32, u32, u32) = (6, 4, 0);
/// BTF FUNC that exists only when the kernel was built with `CONFIG_BPF_LSM`.
const LSM_HOOK_FUNC: &str = "bpf_lsm_bprm_check_security";

/// `BTF_MAGIC` from include/uapi/linux/btf.h.
const BTF_MAGIC: u16 = 0xEB9F;

const CAP_SYS_ADMIN: u64 = 1 << 21;
const CAP_PERFMON: u64 = 1 << 38;
const CAP_BPF: u64 = 1 << 39;

/// Where to read facts from: `/` in production, a tempdir in tests.
#[derive(Debug, Clone)]
pub struct ProbeEnv {
    pub root: PathBuf,
}

/// Facts about the running kernel. See [`read_facts`] for the sources.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeResult {
    pub kernel: (u32, u32, u32),
    pub btf: bool,
    pub lsm_list: Vec<String>,
    pub bpf_lsm_built: bool,
    pub cgroup2: bool,
    pub lockdown: Option<String>,
    pub privileged: bool,
    /// `uname -r`.
    pub kernel_release: String,
    /// `uname -v`: Debian and Ubuntu put the package version here.
    pub kernel_version: String,
    /// `ID` and `VERSION_ID` of os-release; empty when it has none.
    pub os_id: String,
    pub os_version_id: String,
    /// `x86_64`, `aarch64`.
    pub arch: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    T2,
    T1,
    T0,
    Tx,
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Tier::T2 => "T2",
            Tier::T1 => "T1",
            Tier::T0 => "T0",
            Tier::Tx => "Tx",
        })
    }
}

impl std::str::FromStr for Tier {
    type Err = ();

    /// Inverse of `Display`.
    fn from_str(s: &str) -> Result<Self, ()> {
        match s {
            "T2" => Ok(Tier::T2),
            "T1" => Ok(Tier::T1),
            "T0" => Ok(Tier::T0),
            "Tx" => Ok(Tier::Tx),
            _ => Err(()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierDecision {
    pub tier: Tier,
    pub reasons: Vec<String>,
}

/// Read every fact relative to `env.root`:
///
/// - `proc/sys/kernel/osrelease`: kernel release and version triple
/// - `proc/sys/kernel/version`: the kernel's version string
/// - `etc/os-release`, else `usr/lib/os-release`: the distribution
/// - `sys/kernel/security/lsm`: active LSM list
/// - `sys/kernel/btf/vmlinux`: `btf` is true when it parses as BTF;
///   `bpf_lsm_built` when it holds FUNC `bpf_lsm_bprm_check_security`
/// - `sys/kernel/security/lockdown`: the bracketed mode, e.g. `integrity`
/// - `sys/fs/cgroup/cgroup.controllers`: exists only at a cgroup2 root
/// - `proc/self/status` `CapEff`: `CAP_SYS_ADMIN`, or `CAP_BPF` and
///   `CAP_PERFMON` together
pub fn read_facts(env: &ProbeEnv) -> ProbeResult {
    let read = |rel: &str| fs::read_to_string(env.root.join(rel)).ok();
    let proc = |name: &str| match env.root.to_str() {
        Some("/") => trueroot_common::fsid::read_proc(name).ok(),
        _ => read(&format!("proc/{name}")),
    };

    let kernel_release = proc("sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let kernel = parse_kernel(&kernel_release);
    let kernel_version = proc("sys/kernel/version")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let os_release = read("etc/os-release")
        .or_else(|| read("usr/lib/os-release"))
        .unwrap_or_default();

    let lsm_list = read("sys/kernel/security/lsm")
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|e| !e.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    // Native endianness is intentional: the kernel exports vmlinux BTF in the
    // host's byte order. Btf::parse does not check the magic (a zero-filled
    // file parses), so check it first. BTF_MAGIC is 0xEB9F.
    let btf_parsed = fs::read(env.root.join("sys/kernel/btf/vmlinux"))
        .ok()
        .filter(|data| {
            data.first_chunk::<2>()
                .is_some_and(|m| u16::from_ne_bytes(*m) == BTF_MAGIC)
        })
        .and_then(|data| Btf::parse(&data, Endianness::default()).ok());
    let bpf_lsm_built = btf_parsed
        .as_ref()
        .is_some_and(|b| b.id_by_type_name_kind(LSM_HOOK_FUNC, BtfKind::Func).is_ok());

    let lockdown = read("sys/kernel/security/lockdown").and_then(|s| parse_lockdown(&s));
    let cgroup2 = env.root.join("sys/fs/cgroup/cgroup.controllers").is_file();
    let privileged = proc("self/status")
        .and_then(|s| parse_cap_eff(&s))
        .is_some_and(|caps| {
            caps & CAP_SYS_ADMIN != 0 || caps & (CAP_BPF | CAP_PERFMON) == (CAP_BPF | CAP_PERFMON)
        });

    ProbeResult {
        kernel,
        btf: btf_parsed.is_some(),
        lsm_list,
        bpf_lsm_built,
        cgroup2,
        lockdown,
        privileged,
        kernel_release,
        kernel_version,
        os_id: os_release_value(&os_release, "ID"),
        os_version_id: os_release_value(&os_release, "VERSION_ID"),
        arch: std::env::consts::ARCH.to_string(),
    }
}

/// The value of `key` in an os-release file, unquoted; empty when absent.
fn os_release_value(text: &str, key: &str) -> String {
    text.lines()
        .find_map(|l| l.trim().strip_prefix(key)?.strip_prefix('='))
        .map(|v| v.trim_matches(['"', '\'']).to_string())
        .unwrap_or_default()
}

/// The running kernel's version triple, from `/proc/sys/kernel/osrelease`;
/// (0,0,0) when it cannot be read.
pub fn running_kernel() -> (u32, u32, u32) {
    let release = trueroot_common::fsid::read_proc("sys/kernel/osrelease").unwrap_or_default();
    parse_kernel(&release)
}

/// `5.14.0-503.el9.x86_64` -> (5,14,0); `6.1` -> (6,1,0); garbage -> (0,0,0).
fn parse_kernel(release: &str) -> (u32, u32, u32) {
    let numeric: String = release
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let mut parts = numeric
        .split('.')
        .filter(|p| !p.is_empty())
        .map(|p| p.parse::<u32>());
    match (parts.next(), parts.next(), parts.next()) {
        (Some(Ok(major)), Some(Ok(minor)), Some(Ok(patch))) => (major, minor, patch),
        (Some(Ok(major)), Some(Ok(minor)), None) => (major, minor, 0),
        _ => (0, 0, 0),
    }
}

/// `none [integrity] confidentiality` -> `Some("integrity")`.
fn parse_lockdown(raw: &str) -> Option<String> {
    let start = raw.find('[')? + 1;
    let end = start + raw[start..].find(']')?;
    let mode = raw[start..end].trim();
    (!mode.is_empty()).then(|| mode.to_string())
}

fn parse_cap_eff(status: &str) -> Option<u64> {
    let line = status.lines().find_map(|l| l.strip_prefix("CapEff:"))?;
    u64::from_str_radix(line.trim(), 16).ok()
}

fn fmt_kernel(k: (u32, u32, u32)) -> String {
    format!("{}.{}.{}", k.0, k.1, k.2)
}

/// Apply the tier rules in order Tx, demote, T2, T1, T0.
pub fn select_tier(p: &ProbeResult) -> TierDecision {
    let decide = |tier, reasons: Vec<String>| TierDecision { tier, reasons };

    // Tx: the daemon cannot observe at all. Report every failing condition.
    let mut tx = Vec::new();
    if !p.btf {
        tx.push(
            "no BTF at /sys/kernel/btf/vmlinux (CO-RE needs it); prevention unavailable"
                .to_string(),
        );
    }
    if p.kernel < KERNEL_FLOOR {
        tx.push(format!(
            "kernel {} is below 5.13: no task storage for tracing programs; \
             prevention unavailable",
            fmt_kernel(p.kernel)
        ));
    }
    if p.lockdown.as_deref() == Some("confidentiality") {
        tx.push(
            "lockdown=confidentiality: the kernel removes bpf_probe_read_kernel at program \
             load, so no program loads; prevention unavailable"
                .to_string(),
        );
    }
    if !p.privileged {
        tx.push(
            "insufficient privilege: need CAP_SYS_ADMIN, or CAP_BPF and CAP_PERFMON; \
             prevention unavailable"
                .to_string(),
        );
    }
    if !tx.is_empty() {
        return decide(Tier::Tx, tx);
    }

    if !p.cgroup2 {
        return decide(
            Tier::T0,
            vec![
                "cgroup2 is not mounted at /sys/fs/cgroup: cgroup-attached programs \
                 (DNS learning and egress) are unavailable"
                    .to_string(),
            ],
        );
    }

    let bpf_active = p.lsm_list.iter().any(|l| l == "bpf");
    let above_floor = p.kernel >= ENFORCE_FLOOR;

    if bpf_active && above_floor {
        let mut reasons = vec![format!(
            "BPF-LSM active in lsm list and kernel {} >= 5.14: enforcement available",
            fmt_kernel(p.kernel)
        )];
        if let Some(k) = kernel_fix::upstream_version(p)
            && k < LSM_NO_SKIP
        {
            reasons.push(format!(
                "kernel {} can skip an LSM program that is preempted, so a deny can silently \
                 not happen; upstream fixed this in 6.1.54 and 6.2",
                fmt_kernel(k)
            ));
        }
        return decide(Tier::T2, reasons);
    }
    if bpf_active {
        return decide(
            Tier::T1,
            vec![format!(
                "BPF-LSM active but kernel {} is below enforcement floor 5.14",
                fmt_kernel(p.kernel)
            )],
        );
    }
    if p.bpf_lsm_built {
        return decide(
            Tier::T1,
            vec![format!(
                "BPF-LSM is built into the kernel but not active (lsm={}); add \"bpf\" via the \
                 lsm= kernel parameter (e.g. lsm={},bpf) and reboot",
                p.lsm_list.join(","),
                p.lsm_list.join(",")
            )],
        );
    }
    decide(
        Tier::T0,
        vec!["kernel was built without BPF-LSM; observation only".to_string()],
    )
}

/// The program kinds a tier depends on ([`confirm_tier`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachKind {
    /// The core programs, at every tier.
    Fentry,
    /// The rules, at T2.
    Lsm,
}

/// `d` after a test attach of each kind of program its tier depends on
/// (`loader::test_attach` in the daemon): Tx when fentry cannot attach, T1
/// when only LSM programs cannot. Nothing is attached at Tx.
pub fn confirm_tier(
    d: TierDecision,
    p: &ProbeResult,
    attach: impl Fn(AttachKind) -> io::Result<()>,
) -> TierDecision {
    if d.tier == Tier::Tx {
        return d;
    }
    if let Err(e) = attach(AttachKind::Fentry) {
        let why = if p.arch == "aarch64" && p.kernel < ARM64_DIRECT_CALLS {
            " (arm64 has no ftrace direct calls before 6.4)"
        } else {
            ""
        };
        return TierDecision {
            tier: Tier::Tx,
            reasons: vec![format!(
                "test attach of an fentry program failed on {} kernel {}: {e}{why}; \
                 prevention unavailable",
                p.arch,
                fmt_kernel(p.kernel)
            )],
        };
    }
    if d.tier == Tier::T2
        && let Err(e) = attach(AttachKind::Lsm)
    {
        return TierDecision {
            tier: Tier::T1,
            reasons: vec![format!(
                "BPF-LSM is active but the test attach of an LSM program failed on {} kernel \
                 {}: {e}",
                p.arch,
                fmt_kernel(p.kernel)
            )],
        };
    }
    d
}

/// True when `now` differs from the release recorded at the last probe.
/// The first run (`last == None`) is not a change.
pub fn kernel_changed(last: Option<&str>, now: &str) -> bool {
    last.is_some_and(|old| old != now)
}

/// The exact reason text to append to a decision after [`kernel_changed`].
pub fn kernel_changed_reason(old: &str, new: &str) -> String {
    format!("kernel changed {old} → {new}; re-probed")
}

/// One-line status for logs and the CLI. The daemon logs it at WARN below
/// T2 and at ERROR for Tx.
pub fn status_line(d: &TierDecision) -> String {
    let head = match d.tier {
        Tier::T2 => "tier: T2 — enforcement available".to_string(),
        Tier::T1 => "tier: T1 — DEGRADED".to_string(),
        Tier::T0 => "tier: T0 — DEGRADED (observation only)".to_string(),
        Tier::Tx => "tier: Tx — PREVENTION UNAVAILABLE".to_string(),
    };
    if d.reasons.is_empty() {
        head
    } else {
        format!("{head}: {}", d.reasons.join("; "))
    }
}
