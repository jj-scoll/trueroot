//! `cargo xtask vmtest`: run `trueroot-vmtest` scenarios inside Lima VMs.
//!
//! Each leg is a Lima instance `trueroot-<distro>-<tag>` created from
//! `vm/lima/<yaml>`. `<tag>` is 8 hex characters of an FNV-1a hash of the
//! canonical repo-root path, so two worktrees never share instances; set
//! `TRUEROOT_VM_TAG` (`[a-z0-9]{1,12}`) to override it; do not export it globally, or
//! every worktree will share instances. Instances are started
//! if needed and stopped again after their leg; `--jobs N` runs up to N legs
//! at once (default 1), `--keep` leaves them running for a faster next run.
//! `--changed [<base>]` (default `origin/main`) runs only the scenario
//! modules the diff against `git merge-base <base> HEAD` can affect, plus
//! untracked files (`scenarios/claims.rs` decides); a base that cannot be
//! resolved, or any git failure, runs everything.
//! `--shards N` gives each leg N instances `trueroot-<distro>-<tag>-s<k>`
//! that share the scenarios of `all`: a VM that is free asks for the next one
//! (the guest's `--shard queue`); the summary adds the shards' counts per leg.
//! Instances stay on disk; delete them with
//! `limactl delete -f trueroot-<distro>-<tag>`. Only instances carrying this
//! worktree's tag are ever started, stopped or modified; untagged
//! `trueroot-*` instances belong to older runs and are left alone.
//! BPF is only ever loaded inside the guest, never on the host.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, Command, ExitStatus, Output, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, sleep};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};

use crate::claims::{self, Selection};
use crate::{dist, workspace_root};

/// Every Lima leg. Must equal `trueroot_vmtest::scenarios::LEGS` (unit test).
pub const LEGS: &[&str] = &[
    "fedora",
    "debian12",
    "ubuntu2404",
    "ubuntu2404-nolsm",
    "alma9",
    "ubuntu2604",
    "al2023",
    "debian13",
];

/// Env var that overrides the path-derived instance tag.
pub const TAG_ENV: &str = "TRUEROOT_VM_TAG";

/// How a leg's instance is created.
#[derive(Debug, PartialEq, Eq)]
pub struct Leg {
    pub distro: &'static str,
    /// Lima template under `vm/lima/`.
    pub yaml: &'static str,
    /// Run `trueroot enable-bpf-lsm --apply` and reboot once (adds `bpf`
    /// to `lsm=`).
    pub enable_bpf_lsm: bool,
}

pub fn leg(distro: &str) -> Option<Leg> {
    let (distro, yaml, enable_bpf_lsm) = match distro {
        "fedora" => ("fedora", "fedora.yaml", false),
        "debian12" => ("debian12", "debian12.yaml", false),
        "ubuntu2404" => ("ubuntu2404", "ubuntu2404.yaml", true),
        // Same image, BPF-LSM left off: the T1 leg.
        "ubuntu2404-nolsm" => ("ubuntu2404-nolsm", "ubuntu2404.yaml", false),
        "alma9" => ("alma9", "alma9.yaml", false),
        // From 7.0.0-39.39 the kernel's default LSM list has `bpf`.
        "ubuntu2604" => ("ubuntu2604", "ubuntu2604.yaml", false),
        "al2023" => ("al2023", "al2023.yaml", false),
        "debian13" => ("debian13", "debian13.yaml", false),
        _ => return None,
    };
    Some(Leg {
        distro,
        yaml,
        enable_bpf_lsm,
    })
}

impl Leg {
    /// `trueroot-<distro>-<tag>`; `tag` must come from [`validate_tag`].
    pub fn instance(&self, tag: &str) -> String {
        format!("trueroot-{}-{tag}", self.distro)
    }
}

/// Accepts `[a-z0-9]{1,12}` and rejects a tag that would make a tagged name
/// equal an older untagged instance (`ubuntu2404` + `nolsm` would collide with
/// `trueroot-ubuntu2404-nolsm`, which another run may be using).
pub fn validate_tag(tag: &str) -> Result<()> {
    let shape_ok = (1..=12).contains(&tag.len())
        && tag
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if !shape_ok {
        bail!("invalid {TAG_ENV} {tag:?}: expected [a-z0-9]{{1,12}}");
    }
    for d in LEGS {
        let tagged = format!("trueroot-{d}-{tag}");
        if LEGS.iter().any(|e| tagged == format!("trueroot-{e}")) {
            bail!(
                "{TAG_ENV} {tag:?} would name {tagged}, which collides with an untagged instance"
            );
        }
    }
    Ok(())
}

/// 8 lowercase hex characters of an FNV-1a hash of `root` (stable across Rust
/// versions, unlike `DefaultHasher`).
pub fn path_tag(root: &Path) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in root.as_os_str().as_encoded_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{:08x}", (h >> 32) ^ (h & 0xffff_ffff))
}

/// The instance tag: `env` (the value of `TRUEROOT_VM_TAG`, if set) after
/// validation, else the hash of `root`.
pub fn resolve_tag(env: Option<&str>, root: &Path) -> Result<String> {
    match env {
        Some(t) => {
            validate_tag(t)?;
            Ok(t.to_owned())
        }
        None => Ok(path_tag(root)),
    }
}

/// True when the `/sys/kernel/security/lsm` list contains `bpf`.
pub fn lsm_has_bpf(lsm: &str) -> bool {
    lsm.trim().split(',').any(|m| m == "bpf")
}

/// The `N passed, M failed` counts from the guest's
/// `vmtest <distro>: N passed, M failed[, K skipped]` summary line.
pub fn parse_counts(output: &str) -> Option<(u32, u32)> {
    output.lines().rev().find_map(|l| {
        let rest = l.strip_prefix("vmtest ")?;
        let (_, counts) = rest.split_once(": ")?;
        let (p, f) = counts.split_once(" passed, ")?;
        let (f, _) = f.split_once(" failed")?;
        Some((p.parse().ok()?, f.parse().ok()?))
    })
}

/// Timing lines the guest prints (`ok <name> (<ms> ms)`,
/// `FAIL <name> (<ms> ms): <why>`, `daemon-start`, `daemon-ready <ms> ms`).
/// `ready_ms` is a sample (most scenarios never observe readiness), so
/// `starts` counts the `daemon-start` lines separately.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Timings {
    pub scenarios: Vec<(String, u64)>,
    pub ready_ms: Vec<u64>,
    pub starts: usize,
}

/// Whole-line matches only; other guest/Lima output is ignored.
pub fn parse_timings(log: &str) -> Timings {
    let mut t = Timings::default();
    for line in log.lines() {
        let line = line.trim_end();
        if line == "daemon-start" {
            t.starts += 1;
        } else if let Some(ms) = line
            .strip_prefix("daemon-ready ")
            .and_then(|r| r.strip_suffix(" ms"))
        {
            if let Ok(ms) = ms.parse() {
                t.ready_ms.push(ms);
            }
        } else if let Some(rest) = line
            .strip_prefix("ok ")
            .or_else(|| line.strip_prefix("FAIL "))
            && let Some((name, tail)) = rest.split_once(" (")
            && let Some((ms, _)) = tail.split_once(" ms)")
            && let Ok(ms) = ms.parse()
        {
            t.scenarios.push((name.to_string(), ms));
        }
    }
    t
}

/// One leg's timing block, shards merged. `top` caps the scenario list.
/// The start cost is an estimate: starts x median of the ready samples.
pub fn timing_report(leg: &str, shards: &[Timings], top: usize) -> String {
    let mut scenarios: Vec<&(String, u64)> = shards.iter().flat_map(|t| &t.scenarios).collect();
    let mut ready: Vec<u64> = shards
        .iter()
        .flat_map(|t| t.ready_ms.iter().copied())
        .collect();
    let starts: usize = shards.iter().map(|t| t.starts).sum();
    let total: u64 = scenarios.iter().map(|(_, ms)| ms).sum();
    ready.sort_unstable();
    scenarios.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut out = format!(
        "timing {leg} ({} shard(s))\n  scenario total: {total} ms\n  daemon starts: {starts}\n",
        shards.len()
    );
    if ready.is_empty() {
        out.push_str("  ready samples: 0 (no estimate of start cost)\n");
    } else {
        let mid = ready.len() / 2;
        let median = if ready.len() % 2 == 1 {
            ready[mid]
        } else {
            (ready[mid - 1] + ready[mid]) / 2
        };
        let cost = starts as u64 * median;
        let share = if total == 0 {
            "n/a".to_string()
        } else {
            format!("{:.1}%", cost as f64 * 100.0 / total as f64)
        };
        out.push_str(&format!(
            "  ready samples: {}, median {median} ms\n  estimated start cost: {cost} ms ({starts} starts x {median} ms median) = {share} of scenario total\n",
            ready.len()
        ));
    }
    out.push_str(&format!(
        "  top {} scenarios by ms:\n",
        top.min(scenarios.len())
    ));
    for (name, ms) in scenarios.into_iter().take(top) {
        out.push_str(&format!("    {ms} ms  {name}\n"));
    }
    out
}

/// The image's LSM list, saved before the first change
/// (`enable_bpf_lsm_ubuntu` compares against it).
const LSM_ORIG: &str = "/var/lib/trueroot-test/lsm.orig";
const GUEST_STAGING: &str = "/tmp/trueroot-stage";
/// The `trueroot` of an earlier release (x86_64 musl, as `cargo zigbuild`
/// makes it), installed in the guest as [`GUEST_PREV_BIN`] for the
/// by-name-only scenarios `upgrade_over_prev_pins`,
/// `selfprot_own_ids_over_rollback`, `data_over_rollback`,
/// `store_limit_over_rollback`, `opener_across_an_upgrade` and
/// `opener_exec_cost_reported`.
const PREV_BIN_ENV: &str = "TRUEROOT_VMTEST_PREV_BIN";
const GUEST_PREV_BIN: &str = "/usr/local/bin/trueroot-prev";
/// Two release archives (`trueroot-<version>-<target>.tar.gz`), an earlier one
/// and the one under test, for the by-name-only scenarios `install_upgrade_*`
/// and `install_back_to_release`: installed in the guest as `prev.tar.gz` and
/// `new.tar.gz`.
const ARCHIVE_ENVS: &[(&str, &str)] = &[
    ("TRUEROOT_VMTEST_PREV_ARCHIVE", "prev.tar.gz"),
    ("TRUEROOT_VMTEST_NEW_ARCHIVE", "new.tar.gz"),
];
const GUEST_ARCHIVES: &str = "/usr/local/share/trueroot-vmtest";
const REBOOT_TIMEOUT: Duration = Duration::from_secs(600);

/// Rejects a `--scenario` that is not `all` or fully matched by
/// `[A-Za-z0-9][A-Za-z0-9_-]*` (checked bytewise); the value is later
/// interpolated into a guest shell command, and a leading '-' would parse as
/// a flag there.
pub fn validate_scenario(scenario: &str) -> Result<()> {
    let ok = scenario == "all"
        || (scenario
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
            && scenario
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'));
    if !ok {
        bail!("invalid --scenario {scenario:?}: expected `all` or [A-Za-z0-9][A-Za-z0-9_-]*");
    }
    Ok(())
}

/// What `run` will do: the legs, how many VMs at once, and the instance tag.
#[derive(Debug, PartialEq, Eq)]
pub struct Plan {
    pub legs: Vec<Leg>,
    /// Concurrent VMs: `--jobs` legs times `shards`, clamped to the number
    /// of units.
    pub jobs: usize,
    pub tag: String,
    /// VMs per leg (`--shards`), which share the scenarios of `all`.
    pub shards: usize,
    /// `--changed`: run only these scenario modules (guest `--modules`);
    /// `None` runs every module.
    pub modules: Option<Vec<&'static str>>,
    /// `--hold`: the guests put placeholders on the daemon's kernel functions
    /// (`crates/trueroot-vmtest/src/hold.rs`).
    pub hold: bool,
}

/// One VM of a run: number `shard` (1-based) of `leg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unit<'a> {
    pub leg: &'a Leg,
    pub shard: usize,
}

impl Plan {
    /// Every VM, leg-major: each leg's shards 1..=`shards`.
    pub fn units(&self) -> Vec<Unit<'_>> {
        self.legs
            .iter()
            .flat_map(|leg| (1..=self.shards).map(move |shard| Unit { leg, shard }))
            .collect()
    }

    /// `trueroot-<distro>-<tag>`; sharded, `trueroot-<distro>-<tag>-s<k>`.
    /// A tag has no `-`, so `<tag>-s<k>` is never another run's tag, and
    /// [`validate_tag`] already keeps every `trueroot-<distro>-<tag>` prefix
    /// clear of the untagged names.
    pub fn instance(&self, u: &Unit) -> String {
        let base = u.leg.instance(&self.tag);
        if self.shards == 1 {
            base
        } else {
            format!("{base}-s{}", u.shard)
        }
    }

    /// `debian12`; sharded, `debian12 1/2`.
    pub fn label(&self, u: &Unit) -> String {
        if self.shards == 1 {
            u.leg.distro.to_owned()
        } else {
            format!("{} {}/{}", u.leg.distro, u.shard, self.shards)
        }
    }

    /// The guest command that runs `scenario` for `u`; `--shard queue` only
    /// when sharded and `--modules` only under `--changed`, so a plain run
    /// sends exactly what it always has.
    pub fn guest_argv(&self, u: &Unit, scenario: &str) -> Vec<String> {
        // Full path: sudo's secure_path omits /usr/local/bin on Fedora and Alma.
        let mut argv: Vec<String> = [
            "sudo",
            "/usr/local/bin/trueroot-vmtest",
            "run",
            scenario,
            "--distro",
            u.leg.distro,
        ]
        .map(str::to_owned)
        .to_vec();
        if self.shards > 1 {
            argv.push("--shard".to_owned());
            argv.push(if self.hold { "queue-held" } else { "queue" }.to_owned());
        }
        if let Some(modules) = &self.modules {
            argv.push("--modules".to_owned());
            argv.push(modules.join(","));
        }
        argv
    }
}

/// Pure, side-effect-free front half of `run`: validates `scenario`, `jobs`,
/// `shards` (more than one only for `all`) and `tag`, and resolves `distro`
/// (`all`, one leg, or a comma-separated list without repeats) into legs.
/// Tests exercise this, never `run`.
pub fn plan(distro: &str, scenario: &str, jobs: usize, shards: usize, tag: &str) -> Result<Plan> {
    validate_scenario(scenario)?;
    validate_tag(tag)?;
    if jobs == 0 {
        bail!("invalid --jobs 0: expected at least 1");
    }
    if shards == 0 {
        bail!("invalid --shards 0: expected at least 1");
    }
    if shards > 1 && scenario != "all" {
        bail!("--shards {shards} needs --scenario all, not {scenario:?}");
    }
    let legs: Vec<Leg> = if distro == "all" {
        LEGS.iter()
            .map(|d| leg(d).expect("LEGS are known"))
            .collect()
    } else {
        let mut legs: Vec<Leg> = Vec::new();
        for d in distro.split(',') {
            let l = leg(d).with_context(|| {
                format!(
                    "unknown distro {d:?}; expected one of {LEGS:?}, a comma-separated list, or all"
                )
            })?;
            if legs.iter().any(|x| x.distro == l.distro) {
                bail!("distro {d:?} listed twice");
            }
            legs.push(l);
        }
        legs
    };
    let jobs = jobs.saturating_mul(shards).min(legs.len() * shards);
    Ok(Plan {
        legs,
        jobs,
        tag: tag.to_owned(),
        shards,
        modules: None,
        hold: false,
    })
}

/// What `--changed` decided: the lines to print, and the modules to run
/// (`None`: everything; `Some` and empty: nothing).
#[derive(Debug, PartialEq, Eq)]
pub struct ChangedPlan {
    pub report: Vec<String>,
    pub modules: Option<Vec<&'static str>>,
}

/// Paths each module is listed with in the report before "+N more".
const REASON_PATHS: usize = 3;

/// Selects the modules the files changed since `merge-base(base, HEAD)` can
/// affect. `git` runs `git <args>` in the repo and returns its stdout, or
/// `None` when it fails (its stderr is dropped, so no message can carry a
/// remote URL). A missing base (unknown ref, shallow history with no common
/// ancestor), a failing git, or any shared or unclaimed path selects every
/// module; only a diff of ignored files selects none.
pub fn changed_plan(base: &str, git: &dyn Fn(&[&str]) -> Option<String>) -> Result<ChangedPlan> {
    if base.is_empty() || base.starts_with('-') {
        bail!("invalid --changed base {base:?}: expected a ref name");
    }
    let everything = |report: Vec<String>| ChangedPlan {
        report,
        modules: None,
    };
    let Some(mb) = git(&["merge-base", base, "HEAD"]).map(|o| o.trim().to_owned()) else {
        return Ok(everything(vec![
            format!("--changed: base {base} not found; running everything"),
            "--changed: (fetch it, or check out with fetch-depth: 0, to run fewer scenarios)"
                .to_owned(),
        ]));
    };
    if mb.is_empty() {
        return Ok(everything(vec![format!(
            "--changed: base {base} not found; running everything"
        )]));
    }
    let (Some(diff), Some(untracked)) = (
        git(&["diff", "--no-renames", "--name-only", "-z", &mb]),
        git(&["ls-files", "--others", "--exclude-standard", "-z"]),
    ) else {
        return Ok(everything(vec![
            "--changed: could not list the changed files; running everything".to_owned(),
        ]));
    };
    let mut files: Vec<&str> = Vec::new();
    for f in diff.split('\0').chain(untracked.split('\0')) {
        if !f.is_empty() && !files.contains(&f) {
            files.push(f);
        }
    }
    let mut report = vec![format!(
        "--changed: {} changed file(s) since {base} (merge-base {})",
        files.len(),
        &mb[..mb.len().min(12)]
    )];
    match claims::select(&files) {
        Selection::All(why) => {
            report.push(format!("--changed: running everything: {why}"));
            Ok(everything(report))
        }
        Selection::Modules(modules) if modules.is_empty() => {
            report.push("--changed: nothing to run; no changed file can affect a scenario".into());
            Ok(ChangedPlan {
                report,
                modules: Some(modules),
            })
        }
        Selection::Modules(modules) => {
            report.push(format!("--changed: running {}", modules.join(", ")));
            for m in &modules {
                let paths = claims::claiming_paths(m, &files);
                let shown = paths.iter().take(REASON_PATHS).copied().collect::<Vec<_>>();
                let more = paths.len().saturating_sub(REASON_PATHS);
                let more = if more > 0 {
                    format!(", +{more} more")
                } else {
                    String::new()
                };
                report.push(format!("  {m}: {}{more}", shown.join(", ")));
            }
            Ok(ChangedPlan {
                report,
                modules: Some(modules),
            })
        }
    }
}

/// `git <args>` in the workspace; stdout when it exits 0.
fn repo_git(args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .args(args)
        .current_dir(workspace_root())
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Where a leg's output goes: printed as it arrives (`live`, one leg at a
/// time) or only buffered and printed as one block when the leg finishes.
pub(crate) struct Sink {
    live: bool,
    buf: Mutex<String>,
}

impl Sink {
    pub(crate) fn new(live: bool) -> Self {
        Self {
            live,
            buf: Mutex::new(String::new()),
        }
    }

    /// Everything written so far.
    pub(crate) fn into_log(self) -> String {
        self.buf.into_inner().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn line(&self, l: &str) {
        if self.live {
            println!("{l}");
        }
        let mut b = self.buf.lock().unwrap_or_else(|e| e.into_inner());
        b.push_str(l);
        b.push('\n');
    }
}

/// One unit's outcome: shard `shard` of leg `distro`.
struct LegResult {
    distro: &'static str,
    shard: usize,
    instance: String,
    ok: bool,
    counts: Option<(u32, u32)>,
    timings: Timings,
    start: Duration,
    end: Duration,
    start_clock: String,
    end_clock: String,
}

/// UTC wall-clock time of day, `HH:MM:SS`.
fn clock() -> String {
    let s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        % 86_400;
    format!("{:02}:{:02}:{:02}", s / 3600, s % 3600 / 60, s % 60)
}

/// `TRUEROOT_VM_TAG`, if set; a non-UTF-8 value is an error, not ignored.
pub(crate) fn env_tag() -> Result<Option<String>> {
    match std::env::var(TAG_ENV) {
        Ok(v) => Ok(Some(v)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(e) => bail!("invalid {TAG_ENV}: {e}"),
    }
}

/// Where the binaries a run stages come from.
#[derive(Debug, PartialEq, Eq)]
pub enum Binaries {
    /// Built here first, with this profile.
    Build(dist::Profile),
    /// `trueroot` and `trueroot-vmtest` from this directory, built earlier
    /// (CI builds them once for every leg).
    Prebuilt(PathBuf),
}

impl Binaries {
    /// From `--prebuilt <dir>` and `--fast`.
    pub fn from_flags(prebuilt: Option<PathBuf>, fast: bool) -> Result<Self> {
        match (prebuilt, fast) {
            (Some(_), true) => bail!("--fast builds and --prebuilt does not: give one of them"),
            (Some(dir), false) => Ok(Self::Prebuilt(dir)),
            (None, true) => Ok(Self::Build(dist::Profile::VmTest)),
            (None, false) => Ok(Self::Build(dist::Profile::Release)),
        }
    }
}

/// Runs `scenario` on the planned legs, up to `plan.jobs` at a time. Returns
/// true when any leg failed or a scenario asked for by name ran on none; legs
/// keep running after a failure so the report is complete.
/// `changed` is the `--changed` base ref: run only the modules its diff can
/// affect (see [`changed_plan`]); nothing to run is a pass without a VM.
#[expect(clippy::too_many_arguments, reason = "one per flag")]
pub fn run(
    distro: &str,
    scenario: &str,
    jobs: usize,
    shards: usize,
    keep: bool,
    binaries: &Binaries,
    changed: Option<&str>,
    hold: bool,
) -> Result<bool> {
    let root = std::fs::canonicalize(workspace_root()).context("canonicalizing the repo root")?;
    let tag = resolve_tag(env_tag()?.as_deref(), &root)?;
    let mut plan = plan(distro, scenario, jobs, shards, &tag)?;
    if hold && shards == 1 {
        bail!("--hold needs --shards 2 or more");
    }
    plan.hold = hold;
    if let Some(base) = changed {
        if scenario != "all" {
            bail!("--changed needs --scenario all, not {scenario:?}");
        }
        let cp = changed_plan(base, &repo_git)?;
        for line in &cp.report {
            println!("{line}");
        }
        if cp.modules.as_ref().is_some_and(Vec::is_empty) {
            println!("=== vmtest: nothing to run");
            return Ok(false);
        }
        plan.modules = cp.modules;
    }
    let target = dist::host_target()?;
    if target != "x86_64-unknown-linux-musl" {
        bail!("vm/lima/*.yaml pin x86_64 images only; this host builds {target}");
    }
    // The scenarios pass the daemon's `--test-*` switches.
    let bin_dir = match binaries {
        Binaries::Prebuilt(dir) => prebuilt_dir(dir)?,
        Binaries::Build(profile) => {
            match profile {
                dist::Profile::Release => dist::build(target, true)?,
                dist::Profile::VmTest => dist::build_fast(target)?,
            }
            profile.dir(target)
        }
    };

    println!(
        "=== vmtest: tag {tag}, {} leg(s), {} shard(s) each, {} VM(s) at once",
        plan.legs.len(),
        plan.shards,
        plan.jobs
    );
    let t0 = Instant::now();
    let queues: BTreeMap<&str, AtomicUsize> = plan
        .legs
        .iter()
        .map(|l| (l.distro, AtomicUsize::new(0)))
        .collect();
    let results = run_pool(&plan, |u| {
        run_one(
            &plan,
            u,
            &queues[u.leg.distro],
            &bin_dir,
            scenario,
            keep,
            t0,
        )
    });

    let wall = t0.elapsed();
    println!(
        "=== vmtest summary (wall {:.0}s, {} VM(s) at once)",
        wall.as_secs_f64(),
        plan.jobs
    );
    let (text, failed) = summarize(&results, plan.shards);
    println!("{text}");
    let mut legs: Vec<&'static str> = results.iter().map(|r| r.distro).collect();
    legs.dedup();
    for leg in legs {
        let shards: Vec<Timings> = results
            .iter()
            .filter(|r| r.distro == leg)
            .map(|r| r.timings.clone())
            .collect();
        println!("{}", timing_report(leg, &shards, 15));
    }
    let units = plan.units().len();
    if results.len() != units {
        println!("=== vmtest: only {} of {units} VMs reported", results.len());
        return Ok(true);
    }
    Ok(failed || nothing_ran(scenario, &results))
}

/// Runs `f` once per unit on `plan.jobs` worker threads and returns the
/// results in unit order.
fn run_pool(plan: &Plan, f: impl Fn(&Unit) -> LegResult + Sync) -> Vec<LegResult> {
    let units = plan.units();
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<(usize, LegResult)>> = Mutex::new(Vec::new());
    thread::scope(|scope| {
        for _ in 0..plan.jobs {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(u) = units.get(i) else { break };
                    // A panicking leg becomes a FAIL row; it must not take
                    // the summary or the other legs down with it.
                    let r = catch_unwind(AssertUnwindSafe(|| f(u)))
                        .unwrap_or_else(|_| panicked_leg(u, plan.instance(u)));
                    results
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push((i, r));
                }
            });
        }
    });
    let mut results = results.into_inner().unwrap_or_else(|e| e.into_inner());
    results.sort_by_key(|(i, _)| *i);
    results.into_iter().map(|(_, r)| r).collect()
}

fn panicked_leg(u: &Unit, instance: String) -> LegResult {
    let now = clock();
    LegResult {
        distro: u.leg.distro,
        shard: u.shard,
        instance,
        ok: false,
        counts: None,
        timings: Timings::default(),
        start: Duration::ZERO,
        end: Duration::ZERO,
        start_clock: now.clone(),
        end_clock: now,
    }
}

/// One leg's shards merged: whether every shard passed, and the summed
/// counts (`None` when any shard has no summary line).
struct LegTotal {
    distro: &'static str,
    ok: bool,
    counts: Option<(u32, u32)>,
}

/// Per leg, in first-seen order.
fn leg_totals(results: &[LegResult]) -> Vec<LegTotal> {
    let mut totals: Vec<LegTotal> = Vec::new();
    for r in results {
        match totals.iter_mut().find(|t| t.distro == r.distro) {
            Some(t) => {
                t.ok &= r.ok;
                t.counts = t.counts.zip(r.counts).map(|(a, b)| (a.0 + b.0, a.1 + b.1));
            }
            None => totals.push(LegTotal {
                distro: r.distro,
                ok: r.ok,
                counts: r.counts,
            }),
        }
    }
    totals
}

fn counts_text(counts: Option<(u32, u32)>) -> String {
    counts.map_or("no result line".to_owned(), |(p, f)| {
        format!("{p} passed, {f} failed")
    })
}

/// A leg on which every scenario was skipped has not passed anything.
fn verdict(ok: bool, counts: Option<(u32, u32)>) -> &'static str {
    match (ok, counts) {
        (false, _) => "FAIL",
        (true, Some((0, 0))) => "SKIP",
        (true, _) => "PASS",
    }
}

/// The scenario asked for by name does not apply to any leg of the run.
fn nothing_ran(scenario: &str, results: &[LegResult]) -> bool {
    scenario != "all" && results.iter().all(|r| verdict(r.ok, r.counts) == "SKIP")
}

/// The per-VM table, per-leg totals when sharded, and the verdict line,
/// plus whether anything failed.
fn summarize(results: &[LegResult], shards: usize) -> (String, bool) {
    let mut out = String::new();
    for r in results {
        let label = if shards == 1 {
            r.distro.to_owned()
        } else {
            format!("{} {}/{shards}", r.distro, r.shard)
        };
        out.push_str(&format!(
            "  {label:<17} {}  {}  start {} (+{:.0}s)  end {} (+{:.0}s)  [{}]\n",
            verdict(r.ok, r.counts),
            counts_text(r.counts),
            r.start_clock,
            r.start.as_secs_f64(),
            r.end_clock,
            r.end.as_secs_f64(),
            r.instance,
        ));
    }
    let totals = leg_totals(results);
    if shards > 1 {
        for t in &totals {
            out.push_str(&format!(
                "  {:<17} {}  {}  ({shards} shards)\n",
                t.distro,
                verdict(t.ok, t.counts),
                counts_text(t.counts),
            ));
        }
    }
    let with = |v: &str| -> Vec<&str> {
        totals
            .iter()
            .filter(|t| verdict(t.ok, t.counts) == v)
            .map(|t| t.distro)
            .collect()
    };
    let (failed, idle) = (with("FAIL"), with("SKIP"));
    let legs = if totals.len() == 1 { "leg" } else { "legs" };
    if !failed.is_empty() {
        out.push_str(&format!("=== vmtest: failed legs: {}", failed.join(", ")));
    } else if idle.is_empty() {
        out.push_str(&format!("=== vmtest: all {} {legs} passed", totals.len()));
    } else {
        out.push_str(&format!(
            "=== vmtest: {} of {} {legs} passed, nothing ran on: {}",
            totals.len() - idle.len(),
            totals.len(),
            idle.join(", ")
        ));
    }
    (out, !failed.is_empty())
}

fn run_one(
    plan: &Plan,
    u: &Unit,
    queue: &AtomicUsize,
    bin_dir: &Path,
    scenario: &str,
    keep: bool,
    t0: Instant,
) -> LegResult {
    let inst = plan.instance(u);
    let label = plan.label(u);
    let sink = Sink::new(plan.jobs == 1);
    let (start, start_clock) = (t0.elapsed(), clock());
    sink.line(&format!("=== vmtest leg {label} ({inst})"));
    let mut code = None;
    let leg_run = catch_unwind(AssertUnwindSafe(|| {
        run_leg(&sink, plan, u, queue, &inst, bin_dir, scenario)
    }))
    .unwrap_or_else(|_| Err(anyhow::anyhow!("leg panicked")));
    match leg_run {
        Ok(c) => {
            if c != 0 {
                sink.line(&format!("=== leg {label}: exit code {c}"));
            }
            code = Some(c);
        }
        Err(e) => sink.line(&format!("=== leg {label}: harness error: {e:#}")),
    }
    let mut stop_failed = false;
    if !keep && let Err(e) = check(&sink, limactl().args(["stop", &inst]), "limactl stop") {
        sink.line(&format!("=== leg {label}: {e:#}"));
        stop_failed = true;
    }
    let (end, end_clock) = (t0.elapsed(), clock());
    let live = sink.live;
    let log = sink.into_log();
    if !live {
        // One println! call: the block cannot interleave with another leg's.
        println!("{log}=== leg {label} finished");
    }
    let counts = parse_counts(&log);
    LegResult {
        distro: u.leg.distro,
        shard: u.shard,
        counts,
        timings: parse_timings(&log),
        instance: inst,
        ok: code.is_some_and(|c| leg_passed(c, counts)) && !stop_failed,
        start,
        end,
        start_clock,
        end_clock,
    }
}

/// A leg passes when the guest exited 0 and its own summary line is there and
/// reports no failures. The guest writes that line last, so one that exits 0
/// without it ended early, and its scenarios were not all run.
fn leg_passed(code: i32, counts: Option<(u32, u32)>) -> bool {
    code == 0 && counts.is_some_and(|(_, failed)| failed == 0)
}

fn run_leg(
    sink: &Sink,
    plan: &Plan,
    u: &Unit,
    queue: &AtomicUsize,
    inst: &str,
    bin_dir: &Path,
    scenario: &str,
) -> Result<i32> {
    stage(sink, u.leg, inst, bin_dir)?;
    let status = run_queued(sink, guest(inst).args(plan.guest_argv(u, scenario)), queue)
        .context("running trueroot-vmtest in the guest")?;
    // A signal-killed ssh has no code; treat it as a failure.
    Ok(status.code().unwrap_or(1))
}

/// Starts (or creates) the instance, installs both binaries in the guest's
/// `/usr/local/bin`, then enables BPF-LSM where the leg asks for it (with
/// the installed `trueroot`, so the binaries come first).
pub(crate) fn stage(sink: &Sink, leg: &Leg, inst: &str, bin_dir: &Path) -> Result<()> {
    ensure_running(sink, leg, inst)?;

    // Stage both binaries, then install them where the scenarios expect them.
    guest_ok(sink, inst, &["mkdir", "-p", GUEST_STAGING])?;
    let mut copy = limactl();
    copy.arg("copy");
    for bin in ["trueroot", "trueroot-vmtest"] {
        copy.arg(bin_dir.join(bin));
    }
    copy.arg(format!("{inst}:{GUEST_STAGING}/"));
    check(sink, &mut copy, "limactl copy")?;
    guest_ok(
        sink,
        inst,
        &[
            "sudo",
            "install",
            "-m",
            "0755",
            &format!("{GUEST_STAGING}/trueroot"),
            &format!("{GUEST_STAGING}/trueroot-vmtest"),
            "/usr/local/bin/",
        ],
    )?;
    // An earlier build for the by-name-only scenarios, when one is given.
    if let Some(prev) = std::env::var_os(PREV_BIN_ENV) {
        let staged = format!("{GUEST_STAGING}/trueroot-prev");
        let mut copy = limactl();
        copy.arg("copy").arg(&prev).arg(format!("{inst}:{staged}"));
        check(sink, &mut copy, "limactl copy (TRUEROOT_VMTEST_PREV_BIN)")?;
        guest_ok(
            sink,
            inst,
            &["sudo", "install", "-m", "0755", &staged, GUEST_PREV_BIN],
        )?;
    }
    for (env, name) in ARCHIVE_ENVS {
        let Some(archive) = std::env::var_os(env) else {
            continue;
        };
        let staged = format!("{GUEST_STAGING}/{name}");
        let mut copy = limactl();
        copy.arg("copy")
            .arg(&archive)
            .arg(format!("{inst}:{staged}"));
        check(sink, &mut copy, &format!("limactl copy ({env})"))?;
        let to = format!("{GUEST_ARCHIVES}/{name}");
        guest_ok(
            sink,
            inst,
            &["sudo", "install", "-D", "-m", "0644", &staged, &to],
        )?;
    }
    if leg.enable_bpf_lsm {
        ensure_bpf_lsm(sink, inst)?;
    }
    Ok(())
}

/// Starts the instance, creating it from its template when it does not exist.
fn ensure_running(sink: &Sink, leg: &Leg, inst: &str) -> Result<()> {
    let out = capture(limactl().args(["list", "--format", "{{.Name}} {{.Status}}"]))?;
    if !out.status.success() {
        bail!(
            "limactl list failed: {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let status = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split_once(' '))
        .find(|(name, _)| *name == inst)
        .map(|(_, s)| s.trim().to_owned());
    match status.as_deref() {
        Some("Running") => Ok(()),
        Some("Stopped") => start(sink, inst),
        None => {
            // The first create in a fresh LIMA_HOME writes lima's user ssh
            // key; two at once both run ssh-keygen and one fails ("already
            // exists. Overwrite (y/n)?", PR #16's first CI run). Creating
            // takes seconds and boots nothing, so creates take turns and
            // the boots below still overlap.
            static CREATE: Mutex<()> = Mutex::new(());
            let yaml = workspace_root().join("vm/lima").join(leg.yaml);
            let mirror = std::env::var("TRUEROOT_IMAGE_MIRROR")
                .ok()
                .filter(|m| !m.is_empty());
            {
                let _turn = CREATE.lock().unwrap_or_else(|e| e.into_inner());
                check(
                    sink,
                    limactl().args(create_args(inst, &yaml, mirror.as_deref())),
                    "limactl create",
                )?;
            }
            start(sink, inst)
        }
        Some(other) => bail!("instance {inst} is {other}; fix or `limactl delete -f {inst}`"),
    }
}

/// Saves the image's LSM list, runs `trueroot enable-bpf-lsm --apply` and
/// reboots, once; then waits for the guest to come back with `bpf` in the
/// active LSM list.
fn ensure_bpf_lsm(sink: &Sink, inst: &str) -> Result<()> {
    if lsm_has_bpf(&read_lsm(inst)?) {
        return Ok(());
    }
    guest_ok(
        sink,
        inst,
        &[
            "sudo",
            "sh",
            "-c",
            &format!(
                "mkdir -p {dir} && {{ test -e {LSM_ORIG} || cat /sys/kernel/security/lsm > {LSM_ORIG}; }}",
                dir = Path::new(LSM_ORIG)
                    .parent()
                    .unwrap_or(Path::new("/"))
                    .display()
            ),
        ],
    )?;
    guest_ok(
        sink,
        inst,
        &[
            "sudo",
            "/usr/local/bin/trueroot",
            "enable-bpf-lsm",
            "--apply",
        ],
    )?;
    // ssh may drop (255) instead of exiting 0 as the guest goes down.
    let status = run_logged(sink, guest(inst).args(["sudo", "reboot"]))?;
    match status.code() {
        Some(0) | Some(255) | None => {}
        Some(c) => bail!("reboot failed with exit code {c}"),
    }
    let start = Instant::now();
    loop {
        sleep(Duration::from_secs(1));
        // Until it is down the guest answers with the old list, which has no
        // bpf. Errors are expected while it reboots; keep polling.
        if let Ok(lsm) = read_lsm(inst)
            && lsm_has_bpf(&lsm)
        {
            sink.line(&format!(
                "{inst}: BPF-LSM active after reboot: {}",
                lsm.trim()
            ));
            // sshd is up before the boot is over. Fails for `degraded`, which
            // is the image's own business.
            run_logged(
                sink,
                guest(inst).args(["systemctl", "is-system-running", "--wait"]),
            )?;
            return Ok(());
        }
        if start.elapsed() > REBOOT_TIMEOUT {
            bail!(
                "{inst}: bpf not in /sys/kernel/security/lsm {REBOOT_TIMEOUT:?} after provisioning"
            );
        }
    }
}

fn read_lsm(inst: &str) -> Result<String> {
    let out = capture(guest(inst).args(["cat", "/sys/kernel/security/lsm"]))?;
    if !out.status.success() {
        bail!("reading lsm list in {inst}: {}", out.status);
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The directory `--prebuilt` names, made absolute, once it is checked to
/// hold both binaries [`stage`] installs.
fn prebuilt_dir(dir: &Path) -> Result<PathBuf> {
    let abs = std::fs::canonicalize(dir)
        .with_context(|| format!("--prebuilt {}: no such directory", dir.display()))?;
    for bin in ["trueroot", "trueroot-vmtest"] {
        if !abs.join(bin).is_file() {
            bail!("--prebuilt {}: {bin} is missing", abs.display());
        }
    }
    Ok(abs)
}

pub(crate) fn limactl() -> Command {
    Command::new("limactl")
}

/// `limactl create`'s arguments for `inst` from the template `yaml`. With a
/// `mirror` URL (`TRUEROOT_IMAGE_MIRROR`, set in CI only), each image with a
/// digest gets an entry before it at `<mirror>/<algo>/<hex>`: Lima checks
/// the same digest on it and falls back to the upstream entry on any error.
/// CI's `boot-vms.sh` makes the VMs of a leg ahead of time in the same way.
fn create_args(inst: &str, yaml: &Path, mirror: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "create".into(),
        "--tty=false".into(),
        format!("--name={inst}"),
    ];
    if let Some(m) = mirror {
        args.push("--set".into());
        args.push(
            include_str!("../../vm/lima/mirror.yq")
                .trim_end()
                .replace("@MIRROR@", m.trim_end_matches('/')),
        );
    }
    args.push(yaml.display().to_string());
    args
}

/// `limactl shell` with no host mounts, so the guest starts in `/`.
pub(crate) fn guest(inst: &str) -> Command {
    let mut c = limactl();
    c.args(["shell", "--workdir", "/", inst]);
    c
}

pub(crate) fn guest_ok(sink: &Sink, inst: &str, argv: &[&str]) -> Result<()> {
    check(sink, guest(inst).args(argv), &argv.join(" "))
}

/// Runs `cmd` with stdout and stderr piped line by line into `sink`.
pub(crate) fn run_logged(sink: &Sink, cmd: &mut Command) -> Result<ExitStatus> {
    run_piped(sink, cmd.stdin(Stdio::null()), |_| |_: &str| false)
}

/// What a guest prints when it is free (`NEXT` in `trueroot-vmtest`'s
/// `scenarios`, which says what the answer means).
const NEXT: &str = "vmtest: next?";

/// [`run_logged`] for the guest's run: each [`NEXT`] is answered with the next
/// number of `queue`, which the VMs of a leg share. A number goes to one VM
/// only, and a VM that ends well was told a number past the last scenario, so
/// when all of them end well every scenario ran, once. One that dies with a
/// number in hand ends badly or without a result line, which fails the leg
/// ([`leg_passed`]).
fn run_queued(sink: &Sink, cmd: &mut Command, queue: &AtomicUsize) -> Result<ExitStatus> {
    run_piped(sink, cmd.stdin(Stdio::piped()), |stdin| {
        let mut stdin = stdin.expect("stdin is piped");
        move |line: &str| {
            let asked = line == NEXT;
            if asked {
                // A guest that is gone cannot read it; its exit status says so.
                let _ = writeln!(stdin, "{}", queue.fetch_add(1, Ordering::SeqCst));
            }
            asked
        }
    })
}

/// Runs `cmd` with stdout and stderr piped line by line into `sink`, except
/// the lines of stdout that `answer`, made from the child's stdin, takes.
fn run_piped<A: FnMut(&str) -> bool + Send>(
    sink: &Sink,
    cmd: &mut Command,
    answer: impl FnOnce(Option<ChildStdin>) -> A,
) -> Result<ExitStatus> {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning limactl (is it on PATH? use `nix develop`)")?;
    let out = child.stdout.take().expect("stdout is piped");
    let err = child.stderr.take().expect("stderr is piped");
    let mut answer = answer(child.stdin.take());
    fn pump(r: impl Read, sink: &Sink, mut taken: impl FnMut(&str) -> bool) {
        for l in BufReader::new(r).split(b'\n').map_while(|l| l.ok()) {
            let line = String::from_utf8_lossy(&l);
            if !taken(&line) {
                sink.line(&line);
            }
        }
    }
    thread::scope(|s| {
        s.spawn(move || pump(out, sink, &mut answer));
        s.spawn(|| pump(err, sink, |_| false));
    });
    child.wait().context("waiting for limactl")
}

pub(crate) fn check(sink: &Sink, cmd: &mut Command, what: &str) -> Result<()> {
    let status = run_logged(sink, cmd)
        .with_context(|| format!("{what}: spawning (is limactl on PATH? use `nix develop`)"))?;
    if !status.success() {
        bail!("{what} failed: {status}");
    }
    Ok(())
}

/// `limactl start`. When it fails, the reason is in Lima's own logs, which
/// `limactl start` only names; on CI the box and those logs are gone by the
/// time anyone reads the job log, so copy their tails into `sink` first.
/// A start that lost its SSH port ([`lost_ssh_port`]) is tried again.
fn start(sink: &Sink, inst: &str) -> Result<()> {
    let dir = lima_home().join(inst);
    start_retrying(sink, inst, || {
        let r = check(
            sink,
            limactl().args(["start", "--tty=false", inst]),
            "limactl start",
        );
        if r.is_err() {
            lima_log_tails(sink, &dir);
        }
        // Lima recreates ha.stderr.log on every start, so this is this
        // attempt's log only.
        let ha_log = match &r {
            Ok(()) => String::new(),
            Err(_) => std::fs::read_to_string(dir.join("ha.stderr.log")).unwrap_or_default(),
        };
        (r, ha_log)
    })
}

/// Tries to start an instance this many times when it loses its SSH port.
const START_ATTEMPTS: usize = 3;

/// Whether a failed start's hostagent log shows QEMU could not bind the SSH
/// port Lima picked. Lima 2.3 picks that port and the hostagent's TCP DNS
/// port each by binding `127.0.0.1:0` and closing it again
/// (`freeport.TCP()`), so the kernel can hand out the same port twice, or
/// another instance can take it; the DNS server then holds it and QEMU's
/// `hostfwd` fails within a second, before the guest boots (CI run
/// 48270722594: both on 38297). A fresh start picks fresh ports.
fn lost_ssh_port(ha_log: &str) -> bool {
    ha_log.contains("Could not set up host forwarding rule")
}

/// Runs `attempt` (one `limactl start`, returning its result and, if it
/// failed, the hostagent's log) again while it fails only because it lost
/// its SSH port, at most [`START_ATTEMPTS`] times. Every other failure is
/// returned at once.
fn start_retrying(
    sink: &Sink,
    inst: &str,
    mut attempt: impl FnMut() -> (Result<()>, String),
) -> Result<()> {
    let mut n = 1;
    loop {
        let (r, ha_log) = attempt();
        if r.is_ok() || n >= START_ATTEMPTS || !lost_ssh_port(&ha_log) {
            return r;
        }
        sink.line(&format!(
            "=== {inst}: limactl start attempt {n}/{START_ATTEMPTS} lost its SSH port \
             (QEMU: Could not set up host forwarding rule); starting again"
        ));
        n += 1;
    }
}

/// `$LIMA_HOME`, else `~/.lima`, as Lima resolves it.
fn lima_home() -> PathBuf {
    match std::env::var_os("LIMA_HOME").filter(|v| !v.is_empty()) {
        Some(h) => PathBuf::from(h),
        None => PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".lima"),
    }
}

/// Writes the last lines of the hostagent's stderr and the serial consoles
/// in the instance directory `dir` to `sink`.
fn lima_log_tails(sink: &Sink, dir: &Path) {
    const TAIL: usize = 40;
    let mut serial: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("serial") && n.ends_with(".log"))
        })
        .collect();
    serial.sort();
    for p in std::iter::once(dir.join("ha.stderr.log")).chain(serial) {
        match std::fs::read(&p) {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                let lines: Vec<&str> = text.lines().collect();
                let tail = &lines[lines.len().saturating_sub(TAIL)..];
                sink.line(&format!("--- last {} lines of {}", tail.len(), p.display()));
                for l in tail {
                    sink.line(l);
                }
            }
            Err(e) => sink.line(&format!("--- {}: {e}", p.display())),
        }
    }
}

pub(crate) fn capture(cmd: &mut Command) -> Result<Output> {
    cmd.stdin(Stdio::null())
        .output()
        .context("spawning limactl (is it on PATH? use `nix develop`)")
}

#[cfg(test)]
mod tests {
    use super::*;

    const TAG: &str = "abc123";

    #[test]
    fn legs_match_the_scenario_crate() {
        assert_eq!(LEGS, trueroot_vmtest::scenarios::LEGS);
    }

    #[test]
    fn every_leg_has_a_template_on_disk() {
        for d in LEGS {
            let leg = leg(d).unwrap();
            assert_eq!(leg.distro, *d);
            assert_eq!(leg.instance(TAG), format!("trueroot-{d}-{TAG}"));
            let yaml = workspace_root().join("vm/lima").join(leg.yaml);
            assert!(yaml.is_file(), "{} missing", yaml.display());
        }
    }

    #[test]
    fn lima_log_tails_prints_the_end_of_each_log() {
        let d = tempfile::tempdir().unwrap();
        let ha: String = (1..=50).map(|i| format!("ha {i}\n")).collect();
        std::fs::write(d.path().join("ha.stderr.log"), ha).unwrap();
        std::fs::write(d.path().join("serialv.log"), "virtio boot line\n").unwrap();
        std::fs::write(d.path().join("lima.yaml"), "not a log\n").unwrap();
        let sink = Sink::new(false);
        lima_log_tails(&sink, d.path());
        let log = sink.into_log();
        assert!(log.contains("ha 50\n"), "{log}");
        assert!(log.contains("ha 11\n"), "{log}");
        assert!(!log.contains("ha 10\n"), "{log}");
        assert!(log.contains("virtio boot line"), "{log}");
        assert!(!log.contains("not a log"), "{log}");
    }

    #[test]
    fn lima_log_tails_names_a_missing_hostagent_log() {
        let d = tempfile::tempdir().unwrap();
        let sink = Sink::new(false);
        lima_log_tails(&sink, d.path());
        assert!(sink.into_log().contains("ha.stderr.log"));
    }

    /// QEMU's line from CI run 48270722594 (debian12 shard 3), verbatim.
    const HOSTFWD_LOST: &str = r#"{"level":"debug","msg":"qemu[stderr]: qemu-system-x86_64: -netdev user,id=net0,net=192.168.5.0/24,dhcpstart=192.168.5.15,hostfwd=tcp:127.0.0.1:38297-:22: Could not set up host forwarding rule 'tcp:127.0.0.1:38297-:22'","time":"2026-12-09T09:30:16Z"}"#;

    #[test]
    fn only_the_hostfwd_error_counts_as_a_lost_ssh_port() {
        assert!(lost_ssh_port(HOSTFWD_LOST));
        assert!(!lost_ssh_port(""));
        assert!(!lost_ssh_port(
            r#"{"level":"fatal","msg":"did not receive an event with the \"running\" status"}"#
        ));
        assert!(!lost_ssh_port("Could not access KVM kernel module"));
    }

    /// Feeds `start_retrying` one scripted attempt per element: `None` is a
    /// successful start, `Some(log)` a failed one whose hostagent log is `log`.
    fn scripted_start(script: &[Option<&str>]) -> (Result<()>, usize, String) {
        let sink = Sink::new(false);
        let mut calls = 0;
        let r = start_retrying(&sink, "inst", || {
            let step = script[calls];
            calls += 1;
            match step {
                None => (Ok(()), String::new()),
                Some(log) => (Err(anyhow::anyhow!("limactl start failed")), log.into()),
            }
        });
        (r, calls, sink.into_log())
    }

    #[test]
    fn a_lost_ssh_port_is_started_again_and_says_so() {
        let (r, calls, log) = scripted_start(&[Some(HOSTFWD_LOST), None]);
        assert!(r.is_ok(), "{log}");
        assert_eq!(calls, 2);
        assert!(log.contains("inst: limactl start attempt 1/3"), "{log}");
    }

    #[test]
    fn a_lost_ssh_port_is_retried_at_most_three_times_then_fails() {
        let (r, calls, log) = scripted_start(&[Some(HOSTFWD_LOST); 3]);
        assert!(r.is_err());
        assert_eq!(calls, 3);
        assert!(log.contains("attempt 2/3"), "{log}");
        assert!(!log.contains("attempt 3/3"), "{log}");
    }

    #[test]
    fn any_other_start_failure_fails_at_once() {
        let (r, calls, log) = scripted_start(&[Some("some other failure"), None]);
        assert!(r.is_err());
        assert_eq!(calls, 1);
        assert!(log.is_empty(), "{log}");
    }

    #[test]
    fn create_takes_the_template_as_is_without_a_mirror() {
        let args = create_args("i", Path::new("/t.yaml"), None);
        assert_eq!(args, ["create", "--tty=false", "--name=i", "/t.yaml"]);
    }

    #[test]
    fn a_mirror_puts_a_digest_keyed_entry_before_each_image() {
        let args = create_args("i", Path::new("/t.yaml"), Some("https://m.example/"));
        assert_eq!(args[..3], ["create", "--tty=false", "--name=i"]);
        assert_eq!(args[3], "--set");
        assert!(
            args[4].contains(r#""https://m.example/" + (.digest | sub(":"; "/"))"#),
            "{}",
            args[4]
        );
        assert_eq!(args[5], "/t.yaml");
    }

    /// Runs the expression through Lima's own yq, when limactl is on PATH.
    #[test]
    fn lima_reads_the_mirror_entry_first_and_keeps_upstream() {
        let yaml = workspace_root().join("vm/lima/alma9.yaml");
        let set = &create_args("i", &yaml, Some("https://m.example"))[4];
        let expr = format!("{set} | .images[] | .location + \" \" + .digest");
        let Ok(out) = limactl()
            .arg("template")
            .arg("yq")
            .arg(&yaml)
            .arg(expr)
            .output()
        else {
            eprintln!("limactl not on PATH: skipped");
            return;
        };
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let out = String::from_utf8(out.stdout).unwrap();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2, "{out}");
        let digest = lines[1].split_once(' ').unwrap().1;
        assert_eq!(
            lines[0],
            format!(
                "https://m.example/{} {digest}",
                digest.replacen(':', "/", 1)
            )
        );
        assert!(
            lines[1].starts_with("https://vault.almalinux.org/"),
            "{out}"
        );
    }

    #[test]
    fn only_ubuntu2404_enables_bpf_lsm() {
        let enabled: Vec<_> = LEGS
            .iter()
            .filter(|d| leg(d).unwrap().enable_bpf_lsm)
            .collect();
        assert_eq!(enabled, [&"ubuntu2404"]);
        assert_eq!(leg("ubuntu2404-nolsm").unwrap().yaml, "ubuntu2404.yaml");
        assert!(leg("all").is_none());
        assert!(leg("ubuntu").is_none());
    }

    #[test]
    fn t1_legs_leave_bpf_lsm_off() {
        // A leg the scenarios expect at T1 must not have it switched on.
        for d in trueroot_vmtest::scenarios::T1_LEGS {
            assert!(!leg(d).unwrap().enable_bpf_lsm, "{d}");
        }
    }

    /// Each template pins one x86_64 image by digest, so the mirror
    /// (`mirror-images.yml` skips an image without one) and Lima's own check
    /// both cover it, and masks `la57` like every other leg.
    #[test]
    fn every_template_pins_one_x86_64_image_by_digest() {
        for d in LEGS {
            let yaml = workspace_root().join("vm/lima").join(leg(d).unwrap().yaml);
            let text = std::fs::read_to_string(&yaml).unwrap();
            let values = |key: &str| -> Vec<&str> {
                text.lines()
                    .filter_map(|l| l.trim_start_matches("- ").trim().strip_prefix(key))
                    .map(|v| v.trim().trim_matches('"'))
                    .collect()
            };
            let location = values("location:");
            assert_eq!(location.len(), 1, "{d}: {location:?}");
            assert!(location[0].starts_with("https://"), "{d}: {location:?}");
            assert!(!location[0].contains("/latest/"), "{d}: {location:?}");
            assert_eq!(values("arch:"), ["x86_64"], "{d}");
            let digest = values("digest:");
            assert_eq!(digest.len(), 1, "{d}: {digest:?}");
            let (algo, hex) = digest[0].split_once(':').unwrap();
            let want = match algo {
                "sha256" => 64,
                "sha512" => 128,
                other => panic!("{d}: digest algorithm {other}"),
            };
            assert_eq!(hex.len(), want, "{d}");
            assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()), "{d}");
            assert_eq!(values("x86_64:"), ["host,-la57"], "{d}");
        }
    }

    /// Which legs ci.yml runs per event. Every leg is a paid machine per run
    /// (owner rulings): a PR runs one, a push three, and the nightly and
    /// dispatches run every leg. `changed.sh` says which; a leg it leaves
    /// out never runs in CI, and nothing else would tell.
    #[test]
    fn ci_runs_every_leg_nightly_and_few_on_prs_and_pushes() {
        let legs = |event: &str| -> Vec<String> {
            // A pull request that changes code, whatever this checkout holds.
            let out = Command::new("bash")
                .args([
                    "-c",
                    "git() { echo src/a.rs; }; . .github/scripts/changed.sh",
                ])
                .current_dir(workspace_root())
                .env("EVENT", event)
                .env("GITHUB_OUTPUT", "/dev/null")
                .output()
                .unwrap();
            let text = String::from_utf8(out.stdout).unwrap();
            let list = text.lines().find_map(|l| l.strip_prefix("distros="));
            let list = list.unwrap_or_else(|| panic!("{event}: {text}{:?}", out.stderr));
            serde_json::from_str(list).unwrap()
        };
        assert_eq!(legs("pull_request"), ["ubuntu2404"]);
        assert_eq!(legs("push"), ["ubuntu2404", "debian12", "alma9"]);
        for event in ["schedule", "workflow_dispatch"] {
            assert_eq!(legs(event), LEGS, "{event}: a leg is missing in changed.sh");
        }

        let ci =
            std::fs::read_to_string(workspace_root().join(".github/workflows/ci.yml")).unwrap();
        // `changes` and `launch` ask the same script, so there is a box for
        // each leg of the matrix.
        for (n, line) in [
            (2, "run: bash .github/scripts/changed.sh"),
            (1, "distros: ${{ steps.diff.outputs.distros }}"),
            (
                1,
                "DISTROS: ${{ join(fromJSON(steps.diff.outputs.distros), ' ') }}",
            ),
            (1, "distro: ${{ fromJSON(needs.changes.outputs.distros) }}"),
            // main and the nightly start the daemon on a kernel as a user
            // has it, without the placeholders of `--hold`.
            (
                1,
                "HOLD: ${{ github.event_name == 'pull_request' && '--hold' || '' }}",
            ),
        ] {
            let found = ci.lines().filter(|l| l.trim() == line).count();
            assert_eq!(found, n, "ci.yml: {line}");
        }
        assert_eq!(ci.matches("--hold").count(), 1);
    }

    #[test]
    fn lsm_list_parsing() {
        assert!(lsm_has_bpf(
            "lockdown,capability,landlock,yama,apparmor,bpf\n"
        ));
        assert!(lsm_has_bpf(
            "lockdown,capability,yama,selinux,bpf,landlock,ipe"
        ));
        assert!(!lsm_has_bpf(
            "lockdown,capability,landlock,yama,apparmor,ima,evm\n"
        ));
        assert!(!lsm_has_bpf("bpfx,xbpf"));
        assert!(!lsm_has_bpf(""));
    }

    #[test]
    fn scenario_names_are_validated() {
        for ok in ["all", "t1-basic", "T2_x", "a"] {
            assert!(validate_scenario(ok).is_ok(), "{ok:?} should pass");
        }
        for bad in ["", "a b", "x;rm -rf /", "$(id)", "a/b", "a\nb", "-é", "`x`"] {
            assert!(validate_scenario(bad).is_err(), "{bad:?} should fail");
        }
    }

    #[test]
    fn scenario_must_start_alphanumeric() {
        // A leading '-' would parse as a flag in the guest argv.
        for bad in ["-x", "--help", "-", "_x"] {
            assert!(validate_scenario(bad).is_err(), "{bad:?} should fail");
            assert!(
                plan("fedora", bad, 1, 1, TAG).is_err(),
                "plan {bad:?} should fail"
            );
        }
        assert!(validate_scenario("x-_").is_ok());
    }

    #[test]
    fn plan_rejects_a_bad_scenario_and_resolves_legs() {
        let err = plan("fedora", "x;id", 1, 1, TAG).unwrap_err().to_string();
        assert!(err.contains("invalid --scenario"), "{err}");
        assert!(plan("nope", "all", 1, 1, TAG).is_err());
        assert_eq!(
            plan("all", "all", 1, 1, TAG).unwrap().legs.len(),
            LEGS.len()
        );
        assert_eq!(
            plan("alma9", "t1-x", 1, 1, TAG).unwrap().legs[0].distro,
            "alma9"
        );
    }

    #[test]
    fn plan_accepts_a_comma_separated_distro_list() {
        let p = plan("debian12,ubuntu2404", "smoke", 2, 1, TAG).unwrap();
        let names: Vec<_> = p.legs.iter().map(|l| l.distro).collect();
        assert_eq!(names, ["debian12", "ubuntu2404"]);
        assert!(plan("debian12,nope", "smoke", 1, 1, TAG).is_err());
        assert!(plan("debian12,debian12", "smoke", 1, 1, TAG).is_err());
        assert!(plan("debian12,", "smoke", 1, 1, TAG).is_err());
        assert!(plan("all,fedora", "smoke", 1, 1, TAG).is_err());
    }

    #[test]
    fn plan_names_instances_with_the_tag() {
        let p = plan("fedora,alma9", "all", 1, 1, "wt1").unwrap();
        let names: Vec<_> = p.units().iter().map(|u| p.instance(u)).collect();
        assert_eq!(names, ["trueroot-fedora-wt1", "trueroot-alma9-wt1"]);
        // Never the untagged names other runs use.
        assert!(names.iter().all(|n| n != "trueroot-fedora"));
    }

    #[test]
    fn jobs_zero_is_an_error_and_large_jobs_are_clamped() {
        let err = plan("all", "all", 0, 1, TAG).unwrap_err().to_string();
        assert!(err.contains("--jobs"), "{err}");
        assert_eq!(plan("all", "all", 1, 1, TAG).unwrap().jobs, 1);
        assert_eq!(plan("all", "all", 3, 1, TAG).unwrap().jobs, 3);
        assert_eq!(
            plan("all", "all", LEGS.len(), 1, TAG).unwrap().jobs,
            LEGS.len()
        );
        assert_eq!(plan("all", "all", 99, 1, TAG).unwrap().jobs, LEGS.len());
        assert_eq!(plan("fedora", "all", 8, 1, TAG).unwrap().jobs, 1);
        assert_eq!(plan("debian12,alma9", "all", 8, 1, TAG).unwrap().jobs, 2);
    }

    #[test]
    fn shards_zero_is_an_error_and_only_all_is_sharded() {
        let err = plan("debian12", "all", 1, 0, TAG).unwrap_err().to_string();
        assert!(err.contains("--shards"), "{err}");
        let err = plan("debian12", "smoke", 1, 2, TAG)
            .unwrap_err()
            .to_string();
        assert!(err.contains("--shards"), "{err}");
        assert!(plan("debian12", "smoke", 1, 1, TAG).is_ok());
        assert_eq!(plan("debian12", "all", 1, 3, TAG).unwrap().shards, 3);
    }

    fn argv(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn one_shard_keeps_todays_instances_labels_and_guest_argv() {
        let p = plan("fedora,alma9", "all", 1, 1, "wt1").unwrap();
        let units = p.units();
        let got: Vec<_> = units
            .iter()
            .map(|u| (p.instance(u), p.label(u), u.shard))
            .collect();
        assert_eq!(
            got,
            [
                ("trueroot-fedora-wt1".to_owned(), "fedora".to_owned(), 1),
                ("trueroot-alma9-wt1".to_owned(), "alma9".to_owned(), 1),
            ]
        );
        assert_eq!(
            p.guest_argv(&units[0], "all"),
            argv(&[
                "sudo",
                "/usr/local/bin/trueroot-vmtest",
                "run",
                "all",
                "--distro",
                "fedora"
            ])
        );
    }

    /// Two stand-ins for guests: each runs what it is told, ends at a number
    /// past 6, and stops early after `$1` scenarios when that is given.
    #[test]
    fn the_vms_of_a_leg_share_its_queue() {
        let guest = |stop_after: &str| {
            let mut sh = Command::new("sh");
            sh.args(["-c", GUEST, "sh", stop_after]);
            sh
        };
        const GUEST: &str = r#"n=0
            while :; do
              [ "$n" != "$1" ] || exit 3
              echo 'vmtest: next?'
              read -r i || exit 2
              [ "$i" -lt 6 ] || exit 0
              echo "ok s$i"; n=$((n + 1)); sleep 0.05
            done"#;
        let queue = AtomicUsize::new(0);
        let run = |stop_after: &str| {
            let sink = Sink::new(false);
            let status = run_queued(&sink, &mut guest(stop_after), &queue).unwrap();
            (status.code(), sink.into_log())
        };
        let (a, b) = thread::scope(|s| {
            let a = s.spawn(|| run(""));
            let b = run("");
            (a.join().unwrap(), b)
        });
        assert_eq!((a.0, b.0), (Some(0), Some(0)));
        let mut ran: Vec<&str> = a.1.lines().chain(b.1.lines()).collect();
        ran.sort_unstable();
        // Every scenario once, and no request in the log.
        assert_eq!(ran, ["ok s0", "ok s1", "ok s2", "ok s3", "ok s4", "ok s5"]);
        assert!(a.1.contains("ok") && b.1.contains("ok"), "one did it all");

        // One dies: the other goes on, and the leg has a guest that failed.
        queue.store(0, Ordering::SeqCst);
        assert_eq!(run("2").0, Some(3));
        let (code, log) = run("");
        assert_eq!((code, log.lines().count()), (Some(0), 4), "{log}");

        // One that ends well with a number in hand has no result line.
        let sink = Sink::new(false);
        let mut quits = Command::new("sh");
        quits.args(["-c", "echo 'vmtest: next?'; read -r i"]);
        let status = run_queued(&sink, &mut quits, &queue).unwrap();
        assert_eq!(status.code(), Some(0));
        assert!(!leg_passed(0, parse_counts(&sink.into_log())));
    }

    #[test]
    fn a_sharded_leg_runs_each_shard_on_its_own_instance() {
        let p = plan("debian12,alma9", "all", 1, 2, "wt1").unwrap();
        let units = p.units();
        let got: Vec<_> = units.iter().map(|u| (p.instance(u), p.label(u))).collect();
        let want = [
            ("trueroot-debian12-wt1-s1", "debian12 1/2"),
            ("trueroot-debian12-wt1-s2", "debian12 2/2"),
            ("trueroot-alma9-wt1-s1", "alma9 1/2"),
            ("trueroot-alma9-wt1-s2", "alma9 2/2"),
        ]
        .map(|(a, b)| (a.to_owned(), b.to_owned()));
        assert_eq!(got, want);
        assert_eq!(
            p.guest_argv(&units[1], "all"),
            argv(&[
                "sudo",
                "/usr/local/bin/trueroot-vmtest",
                "run",
                "all",
                "--distro",
                "debian12",
                "--shard",
                "queue"
            ])
        );
    }

    #[test]
    fn sharded_instance_names_are_unique_and_never_another_runs() {
        let untagged: Vec<_> = LEGS.iter().map(|l| format!("trueroot-{l}")).collect();
        let tags = ["abc123", "wt1", "s1", "s", "a"];
        // name -> the tag that produced it; one run's names never repeat,
        // and no name is shared by two tags (two worktrees).
        let mut owner: std::collections::HashMap<String, &str> = Default::default();
        for tag in tags {
            for n in 1..=4 {
                let p = plan("all", "all", 1, n, tag).unwrap();
                let names: Vec<_> = p.units().iter().map(|u| p.instance(u)).collect();
                let mut dedup = names.clone();
                dedup.sort();
                dedup.dedup();
                assert_eq!(dedup.len(), LEGS.len() * n, "{tag} n={n}");
                for name in names {
                    assert!(!untagged.contains(&name), "{name}");
                    assert_eq!(*owner.entry(name.clone()).or_insert(tag), tag, "{name}");
                }
            }
        }
        // The one tag that would alias another leg's names stays rejected.
        assert!(plan("ubuntu2404", "all", 1, 2, "nolsm").is_err());
    }

    #[test]
    fn jobs_count_legs_and_each_leg_runs_its_shards_at_once() {
        assert_eq!(plan("debian12", "all", 1, 2, TAG).unwrap().jobs, 2);
        assert_eq!(plan("all", "all", 1, 2, TAG).unwrap().jobs, 2);
        assert_eq!(plan("all", "all", 3, 2, TAG).unwrap().jobs, 6);
        assert_eq!(plan("all", "all", 99, 2, TAG).unwrap().jobs, 2 * LEGS.len());
    }

    #[test]
    fn pool_runs_every_shard_in_unit_order() {
        let p = plan("debian12,alma9", "all", 1, 2, TAG).unwrap();
        let r = run_pool(&p, |u| {
            fake_shard(u.leg.distro, u.shard, true, Some((1, 0)))
        });
        let got: Vec<_> = r.iter().map(|r| (r.distro, r.shard)).collect();
        assert_eq!(
            got,
            [("debian12", 1), ("debian12", 2), ("alma9", 1), ("alma9", 2)]
        );
    }

    #[test]
    fn summary_merges_shard_counts_per_leg() {
        let rs = [
            fake_shard("debian12", 1, true, Some((40, 0))),
            fake_shard("debian12", 2, true, Some((45, 0))),
            fake_shard("alma9", 1, true, Some((40, 0))),
            fake_shard("alma9", 2, false, Some((44, 1))),
        ];
        let (text, failed) = summarize(&rs, 2);
        assert!(failed);
        for row in ["debian12 1/2", "debian12 2/2", "alma9 1/2", "alma9 2/2"] {
            assert!(text.contains(row), "{row}: {text}");
        }
        assert!(text.contains("85 passed, 0 failed"), "{text}");
        assert!(text.contains("84 passed, 1 failed"), "{text}");
        assert!(text.ends_with("failed legs: alma9"), "{text}");

        let (text, failed) = summarize(&rs[..2], 2);
        assert!(!failed);
        assert!(text.ends_with("all 1 leg passed"), "{text}");

        // A shard without a summary line leaves its leg without a total.
        let rs = [
            fake_shard("fedora", 1, true, Some((40, 0))),
            fake_shard("fedora", 2, false, None),
        ];
        let (text, failed) = summarize(&rs, 2);
        assert!(failed);
        let total = text.lines().find(|l| l.contains("(2 shards)")).unwrap();
        assert!(
            total.contains("FAIL") && total.contains("no result line"),
            "{total}"
        );
        assert!(text.ends_with("failed legs: fedora"), "{text}");
    }

    #[test]
    fn tag_validation() {
        for ok in ["a", "abc123", "0", "abcdefghijkl", "12345678"] {
            assert!(validate_tag(ok).is_ok(), "{ok:?} should pass");
        }
        for bad in [
            "",
            "ABC",
            "a-b",
            "a_b",
            "a b",
            "abcdefghijklm",
            "é",
            "a/b",
            "../x",
        ] {
            assert!(validate_tag(bad).is_err(), "{bad:?} should fail");
            assert!(plan("fedora", "all", 1, 1, bad).is_err(), "plan {bad:?}");
        }
    }

    #[test]
    fn tag_may_not_collide_with_an_untagged_instance() {
        // trueroot-ubuntu2404 + "-nolsm" is the untagged nolsm leg's name.
        let err = validate_tag("nolsm").unwrap_err().to_string();
        assert!(err.contains("collides"), "{err}");
    }

    #[test]
    fn path_tag_is_short_hex_stable_and_per_path() {
        let a = path_tag(Path::new("/home/x/repo"));
        assert_eq!(a.len(), 8);
        assert!(
            a.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert_eq!(a, path_tag(Path::new("/home/x/repo")));
        assert_ne!(a, path_tag(Path::new("/home/x/repo2")));
        // Pinned so the tag stays stable across toolchains.
        assert_eq!(a, "8711aed9");
        validate_tag(&a).unwrap();
    }

    #[test]
    fn resolve_tag_prefers_a_valid_env_override() {
        let root = Path::new("/home/x/repo");
        assert_eq!(resolve_tag(None, root).unwrap(), path_tag(root));
        assert_eq!(resolve_tag(Some("mine"), root).unwrap(), "mine");
        assert!(resolve_tag(Some("Bad-Tag"), root).is_err());
        assert!(resolve_tag(Some(""), root).is_err());
    }

    #[test]
    fn counts_are_parsed_from_the_guest_summary() {
        assert_eq!(
            parse_counts("ok a\nFAIL b: x\nvmtest fedora: 2 passed, 1 failed\n"),
            Some((2, 1))
        );
        assert_eq!(
            parse_counts("skip a\nvmtest ubuntu2404-nolsm: 0 passed, 0 failed, 1 skipped\n"),
            Some((0, 0))
        );
        assert_eq!(parse_counts("ok a\n"), None);
        assert_eq!(parse_counts("vmtest fedora: many passed, 1 failed"), None);
    }

    #[test]
    fn parse_timings_reads_ok_fail_and_ready() {
        let log = "lima: booting\r\n\
                   daemon-start\n\
                   ok a (1500 ms)\r\n\
                   daemon-ready 3010 ms\n\
                   FAIL b (250 ms): x\n\
                   skip c\n\
                   some noise ok z (9 ms) trailing\n\
                   daemon-start  \n\
                   daemon-ready 3010 ms\n\
                   vmtest fedora: 1 passed, 1 failed\n";
        let t = parse_timings(log);
        assert_eq!(
            t.scenarios,
            vec![("a".to_string(), 1500), ("b".to_string(), 250)]
        );
        assert_eq!(t.ready_ms, vec![3010, 3010]);
        assert_eq!(t.starts, 2);
    }

    #[test]
    fn timing_report_merges_shards() {
        let s1 = Timings {
            scenarios: vec![("a".into(), 1000), ("b".into(), 3000)],
            ready_ms: vec![3000, 1000],
            starts: 2,
        };
        let s2 = Timings {
            scenarios: vec![("c".into(), 6000)],
            ready_ms: vec![2000],
            starts: 1,
        };
        let r = timing_report("fedora", &[s1, s2], 2);
        assert!(r.contains("fedora"), "{r}");
        assert!(r.contains("scenario total: 10000 ms"), "{r}");
        assert!(r.contains("daemon starts: 3"), "{r}");
        assert!(r.contains("ready samples: 3, median 2000 ms"), "{r}");
        assert!(
            r.contains("estimated start cost: 6000 ms (3 starts x 2000 ms median) = 60.0% of scenario total"),
            "{r}"
        );
        // top 2 only, descending
        let (c, b) = (r.find("6000 ms  c").unwrap(), r.find("3000 ms  b").unwrap());
        assert!(c < b, "{r}");
        assert!(!r.contains("  a"), "{r}");

        let none = Timings {
            scenarios: vec![("a".into(), 5)],
            ready_ms: vec![],
            starts: 1,
        };
        let r = timing_report("ubuntu", &[none], 5);
        assert!(r.contains("ready samples: 0"), "{r}");
        assert!(!r.contains("estimated start cost"), "{r}");
    }

    #[test]
    fn binaries_are_built_with_release_unless_fast_is_given() {
        let dir = PathBuf::from("target/vm");
        assert_eq!(
            Binaries::from_flags(None, false).unwrap(),
            Binaries::Build(dist::Profile::Release)
        );
        assert_eq!(
            Binaries::from_flags(None, true).unwrap(),
            Binaries::Build(dist::Profile::VmTest)
        );
        assert_eq!(
            Binaries::from_flags(Some(dir.clone()), false).unwrap(),
            Binaries::Prebuilt(dir.clone())
        );
        // --prebuilt builds nothing, so --fast with it is a mistake.
        let err = Binaries::from_flags(Some(dir), true)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("--fast") && err.contains("--prebuilt"),
            "{err}"
        );
    }

    #[test]
    fn prebuilt_dir_needs_both_binaries() {
        let dir = std::env::temp_dir().join(format!("xtask-prebuilt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("trueroot-vmtest")).unwrap();
        std::fs::write(dir.join("trueroot"), b"").unwrap();

        // trueroot-vmtest is a directory, not a binary.
        let err = prebuilt_dir(&dir).unwrap_err().to_string();
        assert!(err.contains("trueroot-vmtest"), "{err}");

        std::fs::remove_dir(dir.join("trueroot-vmtest")).unwrap();
        let err = prebuilt_dir(&dir).unwrap_err().to_string();
        assert!(err.contains("trueroot-vmtest"), "{err}");

        std::fs::write(dir.join("trueroot-vmtest"), b"").unwrap();
        std::fs::remove_file(dir.join("trueroot")).unwrap();
        let err = prebuilt_dir(&dir).unwrap_err().to_string();
        assert!(err.contains("trueroot"), "{err}");

        std::fs::write(dir.join("trueroot"), b"").unwrap();
        let got = prebuilt_dir(&dir).unwrap();
        assert!(got.is_absolute());
        assert_eq!(got, std::fs::canonicalize(&dir).unwrap());

        std::fs::remove_dir_all(&dir).unwrap();
        assert!(prebuilt_dir(&dir).is_err(), "a missing directory must fail");
    }

    fn fake(distro: &'static str, ok: bool, counts: Option<(u32, u32)>) -> LegResult {
        fake_shard(distro, 1, ok, counts)
    }

    fn fake_shard(
        distro: &'static str,
        shard: usize,
        ok: bool,
        counts: Option<(u32, u32)>,
    ) -> LegResult {
        LegResult {
            distro,
            shard,
            instance: format!("trueroot-{distro}-{TAG}"),
            ok,
            counts,
            timings: Timings::default(),
            start: Duration::ZERO,
            end: Duration::ZERO,
            start_clock: "00:00:00".into(),
            end_clock: "00:00:01".into(),
        }
    }

    #[test]
    fn pool_returns_every_leg_in_order_even_with_more_jobs_than_legs() {
        let p = plan("fedora,debian12,alma9", "all", 99, 1, TAG).unwrap();
        let r = run_pool(&p, |u| fake(u.leg.distro, true, Some((1, 0))));
        let names: Vec<_> = r.iter().map(|r| r.distro).collect();
        assert_eq!(names, ["fedora", "debian12", "alma9"]);
        let p1 = plan("fedora,debian12,alma9", "all", 1, 1, TAG).unwrap();
        assert_eq!(run_pool(&p1, |u| fake(u.leg.distro, true, None)).len(), 3);
    }

    #[test]
    fn pool_turns_a_panicking_leg_into_a_fail_and_still_runs_the_rest() {
        for jobs in [1, 3] {
            let p = plan("fedora,debian12,alma9", "all", jobs, 1, TAG).unwrap();
            let r = run_pool(&p, |u| {
                assert_ne!(u.leg.distro, "debian12", "boom");
                fake(u.leg.distro, true, Some((1, 0)))
            });
            let verdicts: Vec<_> = r.iter().map(|r| (r.distro, r.ok)).collect();
            assert_eq!(
                verdicts,
                [("fedora", true), ("debian12", false), ("alma9", true)],
                "jobs={jobs}"
            );
            assert_eq!(r[1].instance, format!("trueroot-debian12-{TAG}"));
            let (text, failed) = summarize(&r, 1);
            assert!(failed);
            assert!(text.contains("debian12") && text.contains("failed legs: debian12"));
        }
    }

    #[test]
    fn summary_marks_failures_and_lists_every_leg() {
        let rs = [
            fake("fedora", true, Some((2, 0))),
            fake("debian12", false, Some((1, 1))),
        ];
        let (text, failed) = summarize(&rs, 1);
        assert!(failed);
        assert_eq!(text.lines().count(), 3);
        assert!(text.contains("fedora") && text.contains("PASS"));
        assert!(text.contains("FAIL") && text.contains("1 passed, 1 failed"));
        assert!(text.ends_with("failed legs: debian12"));
        let (text, failed) = summarize(&[fake("fedora", true, Some((2, 0)))], 1);
        assert!(!failed);
        assert!(text.ends_with("all 1 leg passed"), "{text}");
    }

    #[test]
    fn a_leg_that_ran_nothing_is_no_pass() {
        let rs = [
            fake("fedora", true, Some((1, 0))),
            fake("al2023", true, Some((0, 0))),
            fake("debian13", true, Some((0, 0))),
        ];
        let (text, failed) = summarize(&rs, 1);
        assert!(!failed);
        for (line, want) in text.lines().zip(["PASS", "SKIP", "SKIP"]) {
            assert!(line.contains(want), "{text}");
        }
        assert!(
            text.ends_with("=== vmtest: 1 of 3 legs passed, nothing ran on: al2023, debian13"),
            "{text}"
        );
        // One shard without work does not make its leg one.
        let rs = [
            fake_shard("fedora", 1, true, Some((1, 0))),
            fake_shard("fedora", 2, true, Some((0, 0))),
        ];
        let (text, _) = summarize(&rs, 2);
        assert!(text.ends_with("all 1 leg passed"), "{text}");
    }

    #[test]
    fn a_scenario_that_no_leg_ran_is_an_error() {
        let idle = |d| fake(d, true, Some((0, 0)));
        let ran = || fake("fedora", true, Some((1, 0)));
        assert!(nothing_ran("smoke", &[idle("al2023")]));
        assert!(nothing_ran("smoke", &[idle("al2023"), idle("debian13")]));
        // On all legs, some are expected to skip it.
        assert!(!nothing_ran("smoke", &[ran(), idle("al2023")]));
        // `--changed` can leave a leg of an `all` run without work.
        assert!(!nothing_ran("all", &[idle("al2023")]));
        assert!(!nothing_ran("smoke", &[fake("fedora", true, None)]));
    }

    #[test]
    fn a_guest_that_reports_failures_is_not_a_pass() {
        assert!(!leg_passed(0, Some((3, 1))));
        assert!(leg_passed(0, Some((3, 0))));
        assert!(!leg_passed(0, None), "it ended before its result");
        assert!(!leg_passed(1, Some((3, 0))));
    }

    /// A fake `git`: answers `merge-base` with `mb` (None: fails), `diff`
    /// with `diff`, `ls-files` with `untracked`, and records every call.
    struct FakeGit {
        mb: Option<&'static str>,
        diff: Option<&'static str>,
        untracked: Option<&'static str>,
        calls: std::cell::RefCell<Vec<Vec<String>>>,
    }

    impl FakeGit {
        fn new(mb: Option<&'static str>, diff: &'static str, untracked: &'static str) -> Self {
            Self {
                mb,
                diff: Some(diff),
                untracked: Some(untracked),
                calls: Default::default(),
            }
        }

        fn plan(&self, base: &str) -> Result<ChangedPlan> {
            changed_plan(base, &|args: &[&str]| {
                self.calls
                    .borrow_mut()
                    .push(args.iter().map(|a| (*a).to_owned()).collect());
                let out = match args[0] {
                    "merge-base" => self.mb,
                    "diff" => self.diff,
                    "ls-files" => self.untracked,
                    other => panic!("unexpected git {other}"),
                };
                // `git merge-base` ends its answer with a newline.
                out.map(|o| {
                    if args[0] == "merge-base" {
                        format!("{o}\n")
                    } else {
                        o.to_owned()
                    }
                })
            })
        }
    }

    #[test]
    fn changed_plan_prints_reason() {
        let git = FakeGit::new(
            Some("0123456789abcdef0123456789abcdef01234567"),
            "crates/trueroot/src/fim/scan.rs\0docs/x.md\0",
            "crates/trueroot/src/av/new.rs\0",
        );
        let p = git.plan("origin/main").unwrap();
        assert_eq!(p.modules, Some(vec!["av", "fim"]));
        let text = p.report.join("\n");
        assert!(text.contains("3 changed file(s)"), "{text}");
        assert!(text.contains("origin/main"), "{text}");
        assert!(
            text.contains("fim: crates/trueroot/src/fim/scan.rs"),
            "{text}"
        );
        assert!(text.contains("av: crates/trueroot/src/av/new.rs"), "{text}");
        assert!(!text.contains("loader"), "{text}");
        // Both the tracked diff (renames split in two, against the merge
        // base, working tree included) and the untracked files are asked.
        let calls = git.calls.borrow();
        assert_eq!(
            calls[0],
            ["merge-base", "origin/main", "HEAD"].map(str::to_owned)
        );
        assert_eq!(
            calls[1],
            [
                "diff",
                "--no-renames",
                "--name-only",
                "-z",
                "0123456789abcdef0123456789abcdef01234567"
            ]
            .map(str::to_owned)
        );
        assert_eq!(
            calls[2],
            ["ls-files", "--others", "--exclude-standard", "-z"].map(str::to_owned)
        );
    }

    #[test]
    fn a_shared_change_prints_why_everything_runs() {
        let git = FakeGit::new(Some("abc"), "crates/trueroot-ebpf/src/exec.rs\0", "");
        let p = git.plan("origin/main").unwrap();
        assert_eq!(p.modules, None);
        let text = p.report.join("\n");
        assert!(
            text.contains("running everything: crates/trueroot-ebpf/src/exec.rs is shared"),
            "{text}"
        );
    }

    #[test]
    fn a_docs_only_diff_runs_nothing_and_says_so() {
        let git = FakeGit::new(Some("abc"), "docs/a.md\0", "docs/b.md\0");
        let p = git.plan("origin/main").unwrap();
        assert_eq!(p.modules, Some(vec![]));
        assert!(p.report.join("\n").contains("nothing to run"));
    }

    #[test]
    fn missing_base_runs_all() {
        let git = FakeGit::new(None, "", "");
        let p = git.plan("origin/main").unwrap();
        assert_eq!(p.modules, None);
        assert_eq!(
            p.report[0],
            "--changed: base origin/main not found; running everything"
        );
        assert_eq!(git.calls.borrow().len(), 1, "stops at the missing base");
    }

    #[test]
    fn a_failing_diff_or_untracked_listing_runs_all_never_nothing() {
        let mut git = FakeGit::new(Some("abc"), "", "");
        git.diff = None;
        let p = git.plan("origin/main").unwrap();
        assert_eq!(p.modules, None);
        assert!(p.report.join("\n").contains("running everything"));
        let mut git = FakeGit::new(Some("abc"), "docs/a.md\0", "");
        git.untracked = None;
        assert_eq!(git.plan("origin/main").unwrap().modules, None);
    }

    #[test]
    fn a_base_that_looks_like_a_flag_is_refused_before_git_runs() {
        let git = FakeGit::new(Some("abc"), "", "");
        assert!(git.plan("--all").is_err());
        assert!(git.calls.borrow().is_empty());
    }

    #[test]
    fn guest_argv_asks_for_the_placeholders() {
        let mut p = plan("debian12", "all", 1, 2, "wt1").unwrap();
        p.hold = true;
        let argv = p.guest_argv(&p.units()[1], "all");
        assert_eq!(argv[6..], ["--shard", "queue-held"]);
    }

    #[test]
    fn guest_argv_passes_the_selected_modules() {
        let mut p = plan("debian12", "all", 1, 2, "wt1").unwrap();
        p.modules = Some(vec!["av", "fim"]);
        let units = p.units();
        assert_eq!(
            p.guest_argv(&units[1], "all"),
            argv(&[
                "sudo",
                "/usr/local/bin/trueroot-vmtest",
                "run",
                "all",
                "--distro",
                "debian12",
                "--shard",
                "queue",
                "--modules",
                "av,fim"
            ])
        );
    }
}
