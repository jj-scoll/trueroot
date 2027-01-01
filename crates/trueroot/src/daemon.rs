//! `trueroot daemon`: probe, load, pin, apply the catalogue, seed running
//! processes, start the event pipeline and its ring-buffer reader, then
//! beat and write `status.json` every second until SIGTERM or SIGINT.
//!
//! The catalogue is applied before seeding and before the first status
//! write, and refreshed on its own thread on SIGHUP and every
//! [`catalogue::REFRESH_INTERVAL`] (context RULING 11).
//!
//! SIGTERM leaves every pin in place, so a restarted daemon adopts the
//! links without a gap (see `loader::adopt_or_replace`). Apart from the
//! watchdog, the only unpin is a daemon at Tx removing a previous daemon's
//! links (see [`unpin_stale_links`]). Anyone else removing a pin is tamper,
//! caught and repaired every heartbeat (see [`check_link_pins`]).

use std::cell::Cell;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread::{self, JoinHandle, sleep};
use std::time::{Duration, Instant};
use std::{fs, io};

use anyhow::{Context, Result, bail};
use log::Level;
use serde::{Deserialize, Serialize};
use trueroot_events::{Event, Tamper, TamperRecord};

use crate::av::kernel::{self, AvDrops, BpfDenyMap, DenyMap, NoDenyMap};
use crate::av::manager::{JobSender, Manager, spawn_worker};
use crate::av::queue::exec_jobs;
use crate::av::rules::RuleStore;
use crate::boot_assess::{self, Arm};
use crate::canary::{self, Canary, ProcLaunch};
use crate::catalogue::{self, CatalogueMaps, Refresher, ResolvedCatalogue};
use crate::clock::{Clock, SystemClock};
use crate::config::Config;
use crate::coverage::{self, CoverageEmitter, CoverageTracker};
use crate::detect::{self, DetectOpts, Detector};
use crate::entity::{self, EntityCache};
use crate::fim;
use crate::forward;
use crate::heartbeat::{self, Heartbeat, Starting};
use crate::identity::Identity;
use crate::integrity;
use crate::kernel_fix::{self, Verdict};
use crate::kernel_maps::{BpfCatalogueMaps, DropCounters, RingCounters, RingReader, XCounters};
use crate::loader::{self, LoadError, Loaded, PinLayout, TestSwitches};
use crate::pipeline::{self, CanaryTap, EventSink, ExecTap, Pipeline, Taps};
use crate::policy_maps::{self, AyaBackend, MapBackend, PolicyNames, PolicyRuntime};
use crate::probe::{self, ProbeEnv, ProbeResult, Tier, TierDecision};
use crate::procfs::Procfs;
use crate::queue_loss::{Lost, QueueLoss};
use crate::response::skips::ForkSkips;
use crate::secure;
use crate::seed::{self, SeedGaps, SeedProc, SeedRecord, SeedStats};
use crate::side::{self, Side, Watch};
use crate::sink::{EcsSink, EcsStats};
use crate::sink_queue::{BEHIND_AFTER, Limits, QueuedSink, STALL_AFTER, STOP_AFTER};
use crate::status::{
    CatalogueStatus, EcsStatus, EnforcementStatus, PipelineStatus, ResponseStatus, ScannerStatus,
    SigmaStatus, Status, StatusFile,
};
use crate::store::{Store, StoreHandle};
use crate::task_storage::TaskStorageMap;
use crate::watchdog;
use crate::xcheck::{self, XCheck};
// W4 (network).
use crate::net_flows;
use crate::net_names::{Inherited, NameTable, NetUserStats};
use crate::net_resolvers::{self, ResolverPublisher, Resolvers};
use crate::net_stats::{self, EgressView, NetCounters};
use crate::status::{NetStatus, NetUser};
use trueroot_common::net::DnsHashKey;

/// How long a starting daemon waits for `run_dir/lock` (a stopping daemon
/// or a running watchdog pass may hold it briefly).
const LOCK_WAIT: Duration = Duration::from_secs(10);

/// How often the entity cache, once full, may look for processes that are gone
/// although no exit record came.
const PROC_SWEEP_EVERY: Duration = Duration::from_secs(1);

/// Depth of each hand-off queue in the event pipeline.
pub const PIPELINE_QUEUE: usize = 4096;

/// Events that may wait for one file feed: as many as the two pipeline queues
/// hold, so a short freeze of its file system loses none of them.
const FEED_QUEUE: usize = 2 * PIPELINE_QUEUE;
/// What one file feed may hold. The worst case of every queue together is in
/// docs/limitations.md ("Memory of the queues").
pub const FEED: Limits = Limits {
    depth: FEED_QUEUE,
    bytes: 48 << 20,
    stall: STALL_AFTER,
    behind: BEHIND_AFTER,
    stop: STOP_AFTER,
};

/// `--test-alloc-balloon` waits this long before it allocates, so a VM
/// scenario can count the attached programs while the daemon still lives.
#[cfg(feature = "vm-tests")]
const BALLOON_DELAY: Duration = Duration::from_secs(3);

static STOP: AtomicBool = AtomicBool::new(false);
static HUP: AtomicBool = AtomicBool::new(false);
/// Set when a re-pin had to recreate a directory under the pin root: the
/// refresher applies the active policy again, because the `trueroot.self`
/// class keys directories by inode.
static REAPPLY: AtomicBool = AtomicBool::new(false);
/// SIGHUP, for the file-integrity worker: the refresher thread that takes
/// [`HUP`] does not always run.
static FIM_HUP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

extern "C" fn on_hup(_: libc::c_int) {
    HUP.store(true, Ordering::Relaxed);
    detect::RELOAD.store(true, Ordering::Relaxed);
    FIM_HUP.store(true, Ordering::Relaxed);
}

/// `state_dir/last-probe.json`: what the previous start saw.
#[derive(Debug, Serialize, Deserialize)]
struct LastProbe {
    kernel_release: String,
    tier: String,
}

/// The host's pid namespace: `PID_NS_INIT_INO` of `linux/nsfs.h`, the same on
/// every kernel.
const HOST_PID_NAMESPACE: u64 = 0xEFFF_FFFC;

/// The kernel part knows processes by their pid on the host. In another pid
/// namespace the daemon has another one, and what is guarded as the daemon is
/// then some other process: for pid 1 the host's init, with all it has started.
fn check_pid_namespace(own: io::Result<u64>) -> Result<()> {
    match own {
        Ok(HOST_PID_NAMESPACE) => Ok(()),
        Ok(_) => bail!(
            "started in a pid namespace of its own (a container?), where the \
             daemon would guard another process of the host in its own place; \
             start it on the host"
        ),
        // A kernel without pid namespaces.
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => {
            log::warn!("reading the own pid namespace: {e}; taken for the host's");
            Ok(())
        }
    }
}

pub fn run(config_path: &Path, t: &TestSwitches) -> Result<()> {
    no_huge_pages();
    let (cfg, found) = Config::load(config_path)?;
    if !found {
        log::warn!("{} not found; using default config", config_path.display());
    }
    cfg.check()?;
    check_pid_namespace(Procfs::own().and_then(Procfs::pid_namespace))?;
    for dir in [
        &cfg.run_dir,
        &cfg.state_dir,
        &policy_maps::policy_dir(&cfg.state_dir),
    ] {
        prepare_unlisted(dir)?;
    }
    let _lock = acquire_lock(&cfg.lock_path())?;
    // Before the pid file, which only an ordinary stop takes away again.
    for sig in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: the handler only stores to an atomic, which is
        // async-signal-safe.
        unsafe { libc::signal(sig, on_signal as *const () as libc::sighandler_t) };
    }
    let after_crash = cfg.pid_path().exists();
    if after_crash {
        log::warn!("{}", coverage::AFTER_CRASH);
    }
    let pid = std::process::id();
    watchdog::use_own_procfs();
    // Before there is a second thread.
    if let Err(e) = loader::learn_kernel_version() {
        log::warn!("the kernel's version: {e}");
    }
    let record = watchdog::pid_record(pid).context("reading own /proc/self/stat")?;
    secure::write_atomic(&cfg.pid_path(), record.as_bytes())
        .with_context(|| format!("writing {}", cfg.pid_path().display()))?;
    if let Err(e) = watchdog::make_history(&cfg) {
        log::warn!("making the watchdog's file: {e}");
    }
    // SAFETY: as above.
    unsafe { libc::signal(libc::SIGHUP, on_hup as *const () as libc::sighandler_t) };

    if let Err(e) = loader::raise_memlock() {
        log::warn!("raising RLIMIT_MEMLOCK: {e}; loading may fail on kernels before 5.11");
    }
    if let Err(e) = lock_program() {
        log::warn!(
            "the program is not locked in memory: {e}; at its memory cap the daemon can stand still \
             for more than a minute before the kernel ends it"
        );
    }
    // Until the main loop beats.
    let starting = Starting::new(heartbeat::INTERVAL, heartbeat::STEP_MAX);
    let pins = PinLayout::default();
    go_on_beating(&cfg, &pins, &starting);

    let facts = probe::read_facts(&ProbeEnv { root: "/".into() });
    let mut check = kernel_fix::check(&facts);
    if t.affected_kernel {
        check.verdict = Verdict::Affected;
        check.detail = "test: this kernel counts as affected".into();
    }
    let (mut decision, kernel_check) =
        kernel_fix::gate(check, cfg.allow_affected_kernel, || probe_tier(&facts));
    let refused = kernel_check.verdict == Verdict::Affected && !cfg.allow_affected_kernel;
    let last_path = cfg.state_dir.join("last-probe.json");
    let last: Option<LastProbe> = fs::read(&last_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    if let Some(old) = last.as_ref().map(|l| l.kernel_release.as_str())
        && probe::kernel_changed(Some(old), &facts.kernel_release)
    {
        decision
            .reasons
            .push(probe::kernel_changed_reason(old, &facts.kernel_release));
    }

    // W1 Task 12: configured enforcement is armed only while recent boots
    // confirmed; the loader sees the outcome as `enforce_enabled`.
    let boot_path = cfg.state_dir.join(boot_assess::STATE_FILE);
    let arm = if cfg.enforce_enabled {
        match t.boot_id.clone().map_or_else(entity::read_boot_id, Ok) {
            Ok(id) => boot_assess::on_start(&boot_path, &id, true, cfg.boot_assess_max_failed),
            Err(e) => Arm::StateUnreadable(format!("reading boot_id: {e}")),
        }
    } else {
        Arm::NotConfigured
    };
    let armed = arm == Arm::Armed;
    starting.step();
    if !armed || decision.tier == Tier::Tx {
        starting.silence();
    }
    let (enforce, why) = match &arm {
        Arm::NotConfigured => (coverage::Enforce::Off, None),
        Arm::Armed => (coverage::Enforce::Armed, None),
        Arm::Fallback { unconfirmed } => (
            coverage::Enforce::BootFallback {
                unconfirmed: *unconfirmed,
            },
            Some(format!(
                "boot assessment fallback after {unconfirmed} unconfirmed boots"
            )),
        ),
        Arm::StateUnreadable(e) => (
            coverage::Enforce::Unassessed,
            Some(format!("boot assessment state unreadable: {e}")),
        ),
    };
    if let Some(w) = &why {
        log::warn!("enforcement configured but observe-only: {w}; run \"trueroot enforce rearm\"");
    }
    let load_cfg = Config {
        enforce_enabled: armed,
        ..cfg.clone()
    };

    let mut status = Status {
        pid,
        enforcement: Some(EnforcementStatus {
            configured: cfg.enforce_enabled,
            armed,
            reason: why,
        }),
        boot_assess: cfg
            .enforce_enabled
            .then(|| boot_assess::load(&boot_path))
            .flatten(),
        kernel_check: Some(kernel_check),
        after_crash,
        ..Status::default()
    };
    let cat_status = Arc::new(CatalogueCounters::default());
    let mut seeded = Seeded::new();
    let mut self_ids_short = None;
    let starts = || loader::pinned_map_id(&pins, trueroot_common::maps::FOREIGN_CODE);
    let kept_path = cfg.state_dir.join(seed::KEPT_FILE);
    let kept = entity::read_boot_id().and_then(|boot| seed::kept_map(&kept_path, &boot));
    if let Err(e) = &kept {
        log::warn!(
            "{}: {e}; what earlier starts recorded for opener exceptions is not used",
            kept_path.display()
        );
    }
    // Whether every row in the map is one that counts.
    let sound = Cell::new(true);
    // For each try of the load: the second finds the map of the first.
    let on_maps = || {
        sound.set(true);
        if seed::is_kept(&kept, &starts()) {
            return;
        }
        if let Err(e) = seed::forget_starts(&pins.maps()) {
            sound.set(false);
            log::error!("FOREIGN_CODE: not emptied, so an opener exception can count wrongly: {e}");
        }
    };
    let mut loaded = if decision.tier == Tier::Tx {
        if refused {
            // Remove all pinned state when the kernel is refused.
            unpin_stale(&pins.dirs());
        } else {
            unpin_stale(&pins.link_dirs());
        }
        None
    } else {
        let mut on_core = |ebpf: &aya::Ebpf, heartbeat: &Heartbeat| {
            let skips = ForkSkips::of(ebpf);
            let skips = || skips.as_ref().and_then(ForkSkips::read);
            // The loader beats next, and fails if that does.
            let beat = || {
                starting.step();
                drop(heartbeat.beat());
            };
            seeded = Seeded::run(&pins, &cat_status, &skips, &beat);
        };
        match load_or_reprobe(
            &mut decision,
            &load_cfg,
            &pins,
            t,
            &starting,
            &on_maps,
            &mut on_core,
        ) {
            Ok(mut l) => {
                loader::adopt_or_replace(&pins, &mut l)
                    .with_context(|| format!("pinning links under {}", pins.links().display()))?;
                starting.step();
                let keep = || {
                    if !sound.get() {
                        return Ok(());
                    }
                    let id = starts()?.ok_or(io::ErrorKind::NotFound)?;
                    seed::keep_map(&kept_path, &entity::read_boot_id()?, id)
                };
                if let Err(e) = keep() {
                    log::warn!(
                        "{}: {e}; at the next start no opener exception counts for the \
                         processes that run by then",
                        kept_path.display()
                    );
                }
                let ids = loader::write_self_ids(&mut l, &pins);
                starting.step();
                log::info!("self-protection: {} object ids in SELF_IDS", ids.written);
                for what in &ids.missing {
                    log::error!("self-protection: not in SELF_IDS: {what}");
                }
                self_ids_short = ids.reason();
                decision.tier = l.tier;
                decision.reasons.append(&mut l.reasons);
                status.hooks_attached = l.hooks_attached.clone();
                status.hooks_failed = l.hooks_failed.clone();
                status.hook_reasons = l.hook_reasons.clone();
                Some(l)
            }
            Err(e) => {
                decision.tier = Tier::Tx;
                decision.reasons.push(format!(
                    "core program group failed: {e}; prevention unavailable"
                ));
                status.hooks_failed = match e.hook() {
                    Some(hook) => vec![hook.to_string()],
                    None => loader::core_hooks(),
                };
                unpin_stale(&pins.link_dirs());
                None
            }
        }
    };
    status.tier = decision.tier.to_string();
    status.reasons = decision.reasons.clone();
    let self_protection = loader::selfprot_status(
        decision.tier,
        &status.hooks_attached,
        armed,
        self_ids_short.as_deref(),
    );
    // Off already has its reason among the tier's.
    if self_protection.state == "partial" {
        status.reasons.extend(self_ids_short);
    }
    status.self_protection = Some(self_protection);
    log_tier(&decision);
    log::info!(
        "hooks attached: {:?}; failed: {:?}; pins under {}",
        status.hooks_attached,
        status.hooks_failed,
        pins.root.display()
    );

    let record = LastProbe {
        kernel_release: facts.kernel_release.clone(),
        tier: status.tier.clone(),
    };
    if let Err(e) = secure::write_private(&last_path, &serde_json::to_vec_pretty(&record)?) {
        log::warn!("writing {}: {e}", last_path.display());
    }

    if loaded.is_none() {
        // Of a load that failed after its core group ran.
        seeded = Seeded::new();
    }
    let Seeded {
        refresher,
        cat_maps,
        seed,
    } = seeded;
    status.reasons.extend(seed.gaps.reason());
    let mut drops = None;
    if let Some(l) = loaded.as_mut() {
        drops = DropCounters::take(&mut l.ebpf)
            .inspect_err(|e| log::warn!("drop counters unavailable: {e}"))
            .ok();
    }
    // Antivirus: the kernel's mode is written at every start (the map is
    // pinned and reused, so an earlier run's enforce mode would otherwise
    // remain). The deny table goes to the scanner only where the hook
    // that reads it attached.
    let mut av_deny = None;
    let mut av_drops = None;
    if let Some(l) = loaded.as_mut() {
        if let Err(e) = kernel::write_av_config(&mut l.ebpf, &cfg) {
            log::error!("antivirus: writing AV_CONFIG: {e}");
        }
        if l.hooks_attached.iter().any(|h| h == kernel::AV_MMAP_HOOK) {
            av_deny = BpfDenyMap::take(&mut l.ebpf, &cfg.av_dir().join("deny-handles"))
                .inspect_err(|e| log::error!("antivirus: deny table unavailable: {e}"))
                .ok();
            av_drops = AvDrops::take(&mut l.ebpf)
                .inspect_err(|e| log::warn!("antivirus: drop counters unavailable: {e}"))
                .ok();
        }
    }
    // Item 8 C: off when no trampoline program attached (the loader said
    // why in its reasons).
    let mut cross_hook = loaded.as_mut().and_then(|l| {
        let variant = l.cross_hook?;
        let program = (
            loader::CrossHookProgram::of(&l.ebpf, variant),
            loader::CrossHookProgram::tracepoint(&l.ebpf),
        );
        XCounters::take(&mut l.ebpf)
            .inspect_err(|e| log::warn!("cross-hook counters unavailable: {e}"))
            .ok()
            .map(|c| (variant, c, program, XCheck::new(xcheck::threshold(variant))))
    });
    // The tracepoint programs a kernel may skip, for `drops.*_skipped`.
    let mut skips = loaded.as_ref().map(|l| {
        let programs = ["trueroot_exec", "trueroot_fork", "trueroot_exit"]
            .map(|name| loader::CrossHookProgram::named(&l.ebpf, name));
        (
            programs,
            l.exec_recovered_before,
            xcheck::Skipped::default(),
        )
    });
    let fim_maps = loaded.as_mut().filter(|_| cfg.fim_enabled).and_then(|l| {
        fim::maps::FimMaps::take(&mut l.ebpf, &pins)
            .inspect_err(|e| log::error!("file-integrity watch maps unavailable: {e}"))
            .ok()
    });
    let close_observer = loaded
        .as_ref()
        .and_then(|l| l.close_observer)
        .map(str::to_owned);

    // W4: the net counters and what the egress programs act on. Absent
    // with `net_enabled = false`: `status.json` then has no `net` block.
    let net_user = Arc::new(NetUserStats::default());
    let cgroup2 = Path::new(loader::NET_CGROUP)
        .join("cgroup.controllers")
        .exists();
    let mut net_counters = None;
    let mut egress_view = None;
    if let Some(l) = loaded.as_mut().filter(|_| cfg.net_enabled) {
        net_counters = NetCounters::take(&mut l.ebpf)
            .inspect_err(|e| log::warn!("net counters unavailable: {e}"))
            .ok();
        egress_view = EgressView::open(&pins.maps())
            .inspect_err(|e| log::warn!("egress state unreadable: {e}"))
            .ok();
    }
    // The name hash's key must exist before the first policy compile,
    // with or without the net group: the policy lowers its egress names
    // with it. All zero when it could not be read or set; the policy then
    // applies without its egress rules and `policy.last_error` says so.
    let mut hash_key = DnsHashKey { k0: 0, k1: 0 };
    if loaded.is_some() {
        match net_resolvers::ensure_pinned_hash_key(&pins.maps()) {
            Ok(k) => hash_key = k,
            Err(e) => log::warn!("DNS hash key not set: {e}"),
        }
    }
    // The resolvers DNS answers are learned from: published now, and
    // again by the refresh thread on SIGHUP and on its periodic tick.
    let net_resolvers: Arc<Mutex<Resolvers>> = Arc::default();
    let mut resolver_publisher = None;
    if loaded.is_some() && cfg.net_enabled {
        let dnsin = status
            .hooks_attached
            .iter()
            .any(|h| h == "cgroup_skb_ingress");
        match ResolverPublisher::open(&pins.maps(), dnsin) {
            Ok(mut p) => {
                let now = p.refresh(&cfg);
                log::info!("DNS resolvers: {:?}", now.list);
                *net_resolvers.lock().unwrap_or_else(PoisonError::into_inner) = now;
                resolver_publisher = Some(p);
            }
            Err(e) => log::warn!("resolver list not published; DNS learning is off: {e}"),
        }
    }

    let mut inherited = Inherited::new();
    if loaded.is_some() && cfg.net_enabled {
        inherited = net_flows::learned_addrs(&pins.maps())
            .inspect_err(|e| log::warn!("addresses learned earlier: {e}"))
            .unwrap_or_default();
    }
    let net_names = NameTable::inheriting(entity::NET_NAMES_CAP, inherited);

    let policy_names = PolicyNames::default();
    let (policy, policy_unavailable) = match loaded
        .as_mut()
        .map(|l| start_policy(&cfg, config_path, l, &policy_names, hash_key, &starting))
    {
        Some(Ok(p)) => (Some(p), None),
        Some(Err(e)) => (None, Some(e)),
        None => (None, None),
    };
    let policy_status = policy.as_ref().map(PolicyRuntime::status);
    // Decode -> entity -> ECS sink, fed by the ring-buffer reader. A
    // pipeline that cannot start (no boot id) is logged and skipped, never
    // fatal: the sensor's hooks and the heartbeat matter more than the log.
    // The failure is published in `status.json` (`pipeline.started`/
    // `error`). An unwritable `ecs_dir` does not stop the pipeline: the
    // sink starts closed and reports it in `pipeline.ecs`.
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let (store, store_status) = coverage::open_store(&cfg, clock.clone());
    starting.step();
    status.store = store_status;
    let store_handle = store.as_ref().map(Store::handle);
    let (seeded, seed_fixups) = (seed.seeded, seed.fixups);
    // The pipeline wants its tap before it starts and the scanner wants the
    // pipeline's event channel, so the tap is given the scanner afterwards.
    let av_jobs: Arc<OnceLock<JobSender>> = Arc::default();
    // Item 8 D: the canary's matcher sits in the decoder; its rounds are
    // driven by the tick loop once the ring reader runs.
    let (canary_rounds, canary_tap) = match (cfg.canary_interval_s > 0 && loaded.is_some())
        .then(|| canary_matcher(cfg.canary_deadline_ms.saturating_mul(1_000_000)))
    {
        Some(Ok((rounds, m))) => {
            let blind = t.blind_exec;
            let tap: CanaryTap = Box::new(move |raw| {
                blind || m.consume(raw, crate::clock::boottime_ns().unwrap_or(0))
            });
            (Some(rounds), Some(tap))
        }
        Some(Err(e)) => {
            log::error!("canary not started: {e}");
            (None, None)
        }
        None => (None, None),
    };
    let identity = Identity::load(Path::new("/"), &cfg.state_dir);
    // The pipeline still has records from before the ring reader started.
    let catching_up = Arc::new(AtomicBool::new(true));
    let taps = Taps {
        pause: Duration::from_millis(t.pause_decoder_ms),
        exec: cfg.av_enabled.then(|| exec_tap(av_jobs.clone())),
        canary: canary_tap,
        catching_up: Some(catching_up.clone()),
        identity: Some(identity.clone()),
    };
    let fim_chan = cfg.fim_enabled.then(|| fim::channel(fim::FIM_QUEUE));
    let (pipeline, ecs_stats, forward_stats, detector) = match start_pipeline(
        &cfg,
        refresher.current(),
        seed.records,
        seed.procs,
        clock.clone(),
        store_handle.clone(),
        policy_names,
        Duration::from_millis(t.sigma_delay_ms),
        fim_chan.as_ref().map(|(h, _)| h.clone()),
        taps,
        net_names,
        net_user.clone(),
    ) {
        Ok(s) => (Some(s.pipeline), Some(s.ecs), s.forward, s.detector),
        Err(e) => {
            log::error!("event pipeline not started: {e:#}");
            status.pipeline = PipelineStatus::failed(format!("{e:#}"));
            (None, None, None, None)
        }
    };
    starting.step();
    let sigma_stats = detector.as_ref().map(Detector::stats);
    // The control socket is served at every tier: at Tx each command is
    // refused with an event, not met with "daemon not running".
    let response_status = Arc::new(Mutex::new(ResponseStatus::default()));
    spawn_response(
        &cfg,
        decision.tier,
        &pins,
        &status.hooks_attached,
        loaded.as_ref().and_then(|l| ForkSkips::of(&l.ebpf)),
        pipeline.as_ref().map(Pipeline::event_sender),
        response_status.clone(),
    );
    // A scanner that cannot start is reported `down`, never fatal. Without
    // a pipeline it has nowhere to report to, so it is not started.
    let scanner = match &pipeline {
        Some(p) if cfg.av_enabled => start_scanner(
            &cfg,
            p.event_sender(),
            clock.clone(),
            t.av_crash_marker,
            av_deny.take(),
        )
        .inspect_err(|e| log::error!("scanner not started; nothing is scanned: {e:#}"))
        .ok(),
        _ => None,
    };
    if let Some(m) = &scanner {
        let _ = av_jobs.set(m.job_sender());
    }
    starting.step();
    // File integrity: its events go through the pipeline, so without one
    // it does not run. The worker fills the kernel's watch maps and turns
    // the hooks' records on; capture stays `scan_only` until the setattr
    // arguments land (W3 Task 15, the capture rule).
    let fim = match (fim_chan, &pipeline) {
        (Some((handle, rx)), Some(p)) => fim::spawn(
            &handle,
            rx,
            &cfg,
            p.event_sender(),
            clock.clone(),
            fim::Options::host(fim::Capture::ScanOnly, close_observer),
            fim_maps,
        )
        .inspect_err(|e| log::error!("file-integrity worker not started: {e}"))
        .ok()
        .map(|()| handle),
        _ => None,
    };
    let mut fim_ring_drops = 0;
    let queue_drops = Arc::new(AtomicU64::new(0));
    let queue_dropped_alerts = Arc::new(AtomicU64::new(0));
    let mut queue_loss = QueueLoss::new(clock.now_utc());
    let ring_fatal = Arc::new(AtomicBool::new(false));
    // EDR item 4: ring records reserved and never delivered.
    let seq_gap = Arc::new(AtomicU64::new(0));
    let ring_read_ns = Arc::new(AtomicU64::new(0));
    let ring = match (loaded.as_mut(), &pipeline) {
        (Some(l), Some(p)) => RingReader::start_paused(
            &mut l.ebpf,
            p.raw_sender(),
            RingCounters {
                queue_drops: queue_drops.clone(),
                queue_dropped_alerts: queue_dropped_alerts.clone(),
                seq_gap: seq_gap.clone(),
                read_ns: ring_read_ns.clone(),
                fatal: ring_fatal.clone(),
            },
            usize::try_from(cfg.ringbuf_bytes).unwrap_or(usize::MAX),
            Duration::from_millis(t.pause_consumer_ms),
        )
        .inspect_err(|e| log::error!("ring-buffer reader not started; no events: {e}"))
        .ok(),
        _ => None,
    };
    let paused_until = Instant::now() + Duration::from_millis(t.pause_consumer_ms);
    let proc = Procfs::own().context("opening /proc")?;
    let launch = ProcLaunch::new(proc).context("starting the canary's thread")?;
    let mut canary = canary_rounds.filter(|_| ring.is_some()).map(|rounds| {
        Canary::new(
            rounds,
            launch,
            cfg.canary_interval_s.saturating_mul(1_000_000_000),
        )
    });
    // W4: the flow drain feeds the same raw channel as the ring reader.
    let net_stop = Arc::new(AtomicBool::new(false));
    let net_thread = match (loaded.as_mut().filter(|_| cfg.net_enabled), &pipeline) {
        (Some(l), Some(p)) => {
            start_net_drain(&cfg, l, &pins, p, ring_read_ns.clone(), net_stop.clone())
                .inspect_err(|e| log::error!("flow drain not started; no net_flow events: {e:#}"))
                .ok()
        }
        _ => None,
    };
    let refresh_thread = (cat_maps.is_some() || policy.is_some() || resolver_publisher.is_some())
        .then(|| {
            spawn_refresher(
                refresher,
                cat_maps,
                cat_status.clone(),
                policy,
                resolver_publisher.map(|publisher| ResolverRefresh {
                    publisher,
                    cfg: cfg.clone(),
                    shown: net_resolvers.clone(),
                }),
            )
        });

    // Item 8 E: hook-site integrity, on a thread of its own.
    let (integrity, integrity_thread) = (cfg.integrity_interval_s > 0)
        .then(|| {
            integrity::spawn(
                t.integrity_root.clone().unwrap_or_else(|| "/".into()),
                loaded
                    .as_ref()
                    .map(|l| loader::trampoline_sites(&l.hooks_attached))
                    .unwrap_or_default(),
                loaded.as_ref().map(|l| l.integrity_sentinel.clone()),
                Duration::from_secs(cfg.integrity_interval_s),
                clock.clone(),
                &STOP,
            )
        })
        .unzip();

    let mut coverage = CoverageEmitter::new(
        CoverageTracker::new(Duration::from_secs(cfg.coverage_interval_s), clock.clone()),
        pipeline.as_ref().map(Pipeline::event_sender),
        store_handle.clone(),
    )
    .with_identity(identity);
    // What the loop needs done and must not wait for (`side`).
    let status_file = StatusFile::start(&cfg.run_dir).context("starting the status thread")?;
    let confirm = Side::start("trueroot-boot", move |()| {
        match boot_assess::confirm(&boot_path) {
            Ok(()) => log::info!("boot assessment: this boot confirmed with enforcement armed"),
            Err(e) => log::error!(
                "boot assessment: confirming in {}: {e}",
                boot_path.display()
            ),
        }
        boot_assess::load(&boot_path)
    })
    .context("starting the boot assessment's thread")?;
    let stops = cross_hook
        .is_some()
        .then(|| xcheck::Stops::start(proc))
        .transpose()
        .context("starting the cross-hook check's thread")?;
    let scanner = scanner.map(Arc::new);
    status.scanner = cfg.av_enabled.then(|| match &scanner {
        // The quarantine is not counted yet: the thread below does that.
        Some(m) => ScannerStatus::from_snapshot(&m.state(), &cfg),
        None => ScannerStatus::down(&cfg),
    });
    let scanner_look = scanner
        .clone()
        .map(|m| {
            Side::start("trueroot-avstat", move |()| {
                m.drain_outbox();
                m.snapshot()
            })
        })
        .transpose()
        .context("starting the thread that reads the scanner's state")?;
    let mut watch = Watch::default();
    #[cfg(feature = "vm-tests")]
    if t.alloc_balloon {
        spawn_balloon();
    }
    let mut missing_pins = Vec::new();
    // Readiness without a loaded object; the tier (Tx) decides first.
    let no_guard: Result<u64, String> = Err("no programs loaded".into());
    // A boot confirms after `boot_assess_good_after_s` of beats, none failed.
    let good_after = Duration::from_secs(cfg.boot_assess_good_after_s);
    let mut healthy_since = Instant::now();
    let mut confirmed = !armed;
    if loaded.is_some()
        && let Err(e) = secure::write_atomic(&cfg.run_dir.join(heartbeat::RAN_FILE), b"")
    {
        log::warn!("the next daemon does not beat before its programs run: {e}");
    }
    // From here on only the loop may beat: one that hangs must go silent.
    drop(starting);
    #[cfg(feature = "vm-tests")]
    let began = Instant::now();
    while !STOP.load(Ordering::Relaxed) {
        let tick = Instant::now();
        #[cfg(feature = "vm-tests")]
        if t.hang_main_loop_after_s > 0 && began.elapsed().as_secs() >= t.hang_main_loop_after_s {
            log::warn!("test: the main loop hangs from now on");
            loop {
                thread::park();
            }
        }
        let mut link_tamper = Vec::new();
        if let Some(l) = &loaded {
            match l.heartbeat.beat() {
                Ok(ns) => status.heartbeat_ns = ns,
                Err(e) => {
                    log::error!("heartbeat: {e}");
                    healthy_since = Instant::now();
                }
            }
            if !confirmed && healthy_since.elapsed() >= good_after {
                confirmed = true;
                confirm.give(());
            }
            if let Some(state) = confirm.take() {
                status.boot_assess = state;
            }
            link_tamper = check_link_pins(&pins, l, &mut missing_pins);
        }
        if let Some(p) = &pipeline {
            status.pipeline = PipelineStatus::from_snapshot(&p.stats());
            status.pipeline.queue_drops = queue_drops.load(Ordering::Relaxed);
            status.pipeline.queue_dropped_alerts = queue_dropped_alerts.load(Ordering::Relaxed);
            let lost = status.pipeline.lost_at_queue();
            if let Some(line) = queue_loss.check(lost, tick, clock.now_utc()) {
                log::warn!("{line}");
            }
            if let Some(e) = &ecs_stats {
                status.pipeline.ecs = Some(EcsStatus::from_stats(e));
            }
            status.pipeline.forward = forward_stats.as_deref().map(EcsStatus::from_stats);
            status.pipeline.sigma = sigma_stats.as_deref().map(SigmaStatus::from_stats);
        }
        let prev_gap = status.drops.seq_gap;
        if let (Some(m), Some(d)) = (&scanner, &av_drops) {
            m.counters()
                .kernel_record_drops
                .store(d.hit(), Ordering::Relaxed);
        }
        if let Some(d) = &drops {
            status.drops = d.read();
        }
        status.drops.seq_gap = seq_gap.load(Ordering::Relaxed);
        if let Some((programs, before, check)) = skips.as_mut() {
            let [exec, fork, exit] = programs.each_ref().map(|p| {
                p.as_ref()
                    .and_then(|p| p.recursion_misses().ok())
                    .unwrap_or(0)
            });
            // Read after the skips: a recovery in between is no loss.
            let recovered = cross_hook
                .as_ref()
                .and_then(|(_, counters, ..)| counters.recovered().ok())
                .unwrap_or(0)
                .saturating_sub(*before);
            status.drops.exec_skipped = check.observe(exec, recovered);
            status.drops.fork_skipped = fork;
            status.drops.exit_skipped = exit;
        }
        if let Some(f) = &fim {
            status.fim = Some(f.snapshot());
            // A record the ring buffer had no room for: scan to find it.
            if status.drops.file_change > fim_ring_drops {
                fim_ring_drops = status.drops.file_change;
                f.try_send(fim::FimMsg::Lost(fim::LossReason::RingDrop));
            }
            if FIM_HUP.swap(false, Ordering::Relaxed) {
                f.try_send(fim::FimMsg::Request);
            }
        }
        status.catalogue = cat_status.snapshot();
        if let Some(p) = &policy_status {
            status.policy = p.lock().unwrap_or_else(PoisonError::into_inner).clone();
        } else if let Some(e) = &policy_unavailable {
            status.policy.last_error = Some(e.clone());
            status.policy.rejected = Some(true);
        }
        let canary_missing = match canary.as_mut() {
            Some(c) => {
                let d = &status.pipeline.decode_drops;
                let sampled_ns = crate::clock::boottime_ns().unwrap_or(0);
                let noise = canary::Noise {
                    losses: status.drops.exec
                        + status.drops.exit
                        + status.drops.seq_gap
                        + status.pipeline.queue_drops
                        + d.truncated
                        + d.unknown_kind
                        + d.version
                        + d.zero_start,
                    paused: Instant::now() < paused_until || catching_up.load(Ordering::Relaxed),
                    sampled_ns,
                    decoded_ns: pipeline.as_ref().map_or(0, Pipeline::decoded_ns),
                };
                c.tick(sampled_ns, noise);
                if let Some(p) = &pipeline {
                    p.mark(ring_read_ns.load(Ordering::Acquire));
                }
                let r = c.rounds().lock().unwrap_or_else(PoisonError::into_inner);
                status.canary = Some(canary::status(&r.snapshot(), clock.as_ref()));
                r.tamper()
            }
            None => false,
        };
        let integrity_tamper = match &integrity {
            Some(l) => {
                let (latest, tamper) = integrity::latest(l);
                status.integrity = latest;
                tamper
            }
            None => Vec::new(),
        };
        status.tamper = coverage::tamper_of(
            link_tamper,
            &status.policy,
            status.drops.seq_gap > prev_gap,
            canary_missing,
            &integrity_tamper,
        );
        if let Some((variant, counters, program, check)) = cross_hook.as_mut() {
            match counters.read() {
                Ok((exec_ok, exec_tp)) => {
                    let read = |p: &Option<loader::CrossHookProgram>| {
                        p.as_ref()
                            .and_then(|p| p.recursion_misses().ok())
                            .unwrap_or(0)
                    };
                    let misses = xcheck::Misses {
                        trampoline: read(&program.0),
                        tracepoint: read(&program.1),
                    };
                    let verdict = check.observe(exec_ok, exec_tp, misses, || {
                        stops.as_ref().and_then(xcheck::Stops::count)
                    });
                    let block = xcheck::status(variant, &check.snapshot());
                    let was = status.cross_hook.as_ref().map_or(0, |b| b.arming_deferred);
                    if block.arming_deferred > 0 && block.arming_deferred != was {
                        log::warn!(
                            "cross-hook exec count not armed: {} tasks in a tracing stop",
                            block.arming_deferred
                        );
                    } else if block.arming_deferred == 0 && was > 0 {
                        log::info!("cross-hook exec count armed: no task in a tracing stop");
                    }
                    let was = status.cross_hook.as_ref().map_or(0, |b| b.slow_loss);
                    if block.slow_loss > 0 && was == 0 {
                        log::warn!(
                            "cross-hook exec count: {} execs lost in the last 7 days, too \
                             slowly for a tamper verdict",
                            block.slow_loss
                        );
                    }
                    if let Some(t) = verdict {
                        log::error!(
                            "cross-hook exec count: {}: {variant} counted {} execs, \
                             sched_process_exec ran {} times (gap {}, lost {}, \
                             skipped runs {}, skipped tracepoint runs {})",
                            t.as_str(),
                            block.exec_ok,
                            block.exec_tp,
                            block.gap,
                            block.lost_execs,
                            block.recursion_misses,
                            block.tp_recursion_misses
                        );
                        status.tamper.push(t);
                    }
                    status.cross_hook = Some(block);
                }
                Err(e) => log::warn!("cross-hook counters: {e}"),
            }
        }
        if !status.tamper.is_empty() {
            status.last_tamper = Some(TamperRecord {
                kinds: status.tamper.clone(),
                at: clock.now_utc(),
            });
        }
        status.launch_guard = loader::guard_status(&loader::GuardInputs {
            policy_mode: status.policy.launch_mode,
            tier: decision.tier,
            attached: status
                .hooks_attached
                .iter()
                .any(|h| h == "bprm_check_security"),
            readiness: loaded.as_ref().map_or(&no_guard, |l| &l.guard_readiness),
            selftest: loaded.as_ref().and_then(|l| l.guard_selftest),
        });
        if let Some(h) = &store_handle {
            status.store = h.status();
        }
        // As of the tick before: it reads the quarantine, however large.
        if let Some(look) = &scanner_look {
            if let Some(seen) = look.take() {
                status.scanner = Some(ScannerStatus::from_snapshot(&seen, &cfg));
            }
            look.give(());
        }
        let resolvers = net_resolvers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        status.net =
            net_stats::net_state(&status.hooks_attached, cfg.net_enabled, cgroup2).map(|state| {
                let dnsin = status
                    .hooks_attached
                    .iter()
                    .any(|h| h == "cgroup_skb_ingress");
                let rules = egress_view.as_ref().is_some_and(EgressView::rules_loaded);
                let dns_live = egress_view.as_ref().is_some_and(EgressView::dns_live);
                NetStatus {
                    state: state.to_owned(),
                    dns_learning: if dnsin && !resolvers.list.is_empty() {
                        "kernel"
                    } else {
                        "off"
                    }
                    .to_owned(),
                    egress: net_stats::egress_state(rules, dns_live).to_owned(),
                    resolver_grade: net_stats::resolver_grade(
                        net_user.grade_own.load(Ordering::Relaxed),
                        net_user.grade_host.load(Ordering::Relaxed),
                    )
                    .map(str::to_owned),
                    resolvers: resolvers.list,
                    unanswered: resolvers.unanswered,
                    kernel: net_counters
                        .as_ref()
                        .map(NetCounters::read)
                        .unwrap_or_default(),
                    user: NetUser {
                        unattributed: net_user.unattributed.load(Ordering::Relaxed),
                        name_table_evicted: net_user.name_table_evicted.load(Ordering::Relaxed),
                        flow_rows_emitted: net_user.flow_rows_emitted.load(Ordering::Relaxed),
                        net_decode_ns: net_user.net_decode_ns.load(Ordering::Relaxed),
                    },
                }
            });
        status.response = response_status
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        status.stuck = watch.check(&[
            ("writing status.json", status_file.busy_for()),
            ("confirming the boot", confirm.busy_for()),
            (
                "running the canary",
                canary.as_ref().and_then(Canary::busy_for),
            ),
            (
                "counting the tasks in a tracing stop",
                stops.as_ref().and_then(xcheck::Stops::busy_for),
            ),
            (
                "reading the scanner's state",
                scanner_look.as_ref().and_then(Side::busy_for),
            ),
        ]);
        coverage.tick(coverage::snapshot_from_status(
            &status,
            (seeded, seed_fixups),
            cat_status.unmatchable_list(),
            enforce,
        ));
        if ring_fatal.load(Ordering::Relaxed) {
            STOP.store(true, Ordering::Relaxed);
        }
        if let Err(e) = status_file.write(&status) {
            log::warn!("status.json: {e}");
        }
        while !STOP.load(Ordering::Relaxed) && tick.elapsed() < heartbeat::INTERVAL {
            sleep(Duration::from_millis(50));
        }
    }

    log::info!("stopping; pinned links stay attached until the next start or the watchdog");
    let decoded = Instant::now() + pipeline::STOP_MAX;
    let beating = loaded.as_ref().and_then(|l| {
        let heartbeat = l.heartbeat.clone();
        heartbeat::Beating::start(
            move || heartbeat.beat(),
            heartbeat::INTERVAL,
            heartbeat::STOP_MAX,
        )
        .inspect_err(|e| log::warn!("no heartbeat during the stop: {e}"))
        .ok()
    });
    // The reader holds a pipeline sender: stop it first (context RULING 10).
    if let Some(r) = ring {
        r.stop();
        // The counters end here, up to a minute after the last line.
        let lost = Lost {
            records: queue_drops.load(Ordering::Relaxed),
            alerts: queue_dropped_alerts.load(Ordering::Relaxed),
        };
        if let Some(line) = queue_loss.finish(lost, clock.now_utc()) {
            log::warn!("{line}");
        }
    }
    // The drain holds a pipeline sender too. The reader no longer says how far
    // it has read, so rows that still wait for it go out without a process
    // (`net_flows::deliver`): at most those of one drain.
    net_stop.store(true, Ordering::Relaxed);
    if let Some(t) = net_thread {
        pipeline::end_by(t, decoded);
    }
    if let Some(t) = refresh_thread
        && t.join().is_err()
    {
        log::error!("catalogue refresh thread panicked");
    }
    if let Some(t) = integrity_thread
        && t.join().is_err()
    {
        log::error!("hook-site integrity thread panicked");
    }
    // So does the file-integrity worker.
    if let Some(f) = &fim {
        f.shutdown();
    }
    // The scanner and the emitter hold a pipeline sender, like the reader.
    drop(scanner_look);
    if let Some(mut m) = scanner {
        // The thread that reads its state has it until it is done.
        let give_up = Instant::now() + side::STUCK.after;
        loop {
            match Arc::try_unwrap(m) {
                Ok(m) => break m.shutdown(),
                Err(shared) if Instant::now() >= give_up => {
                    shared.give_up();
                    break log::error!("reading the scanner's state is stuck; not waiting for it");
                }
                Err(shared) => m = shared,
            }
            sleep(Duration::from_millis(50));
        }
    }
    let crash_unsaid = after_crash && !coverage.crash_said();
    drop(coverage);
    // The detection thread holds a pipeline sender too: `detect::shutdown`
    // stops it before the pipeline, the only place either is stopped.
    if let Some(p) = pipeline {
        let stats = detect::shutdown(detector, p, decoded);
        log::info!("event pipeline stopped; final counters: {stats:?}");
    }
    // Last: the pipeline's store sink must have drained first.
    drop(store);
    drop(beating);
    // The links stay attached: a process that later gets this pid must not
    // be protected as the daemon.
    if let Some(l) = loaded.as_mut()
        && let Err(e) = loader::clear_daemon_tgid(l, &pins)
    {
        log::warn!("clearing the daemon tgid: {e}");
    }
    // After the last write: a daemon that ends before this is one that the next
    // one reports.
    end(
        &cfg.pid_path(),
        ring_fatal.load(Ordering::Relaxed),
        crash_unsaid,
    )
}

/// The pid file goes with an ordinary stop, unless the crash that this daemon
/// found in it is in no event yet: then the next daemon has to say it. Whoever
/// reads the file compares the start time, so it never stands for a daemon that
/// runs.
fn end(pid_path: &Path, ring_fatal: bool, crash_unsaid: bool) -> Result<()> {
    if ring_fatal {
        bail!("event pipeline disconnected from the ring-buffer reader");
    }
    if !crash_unsaid {
        let _ = fs::remove_file(pid_path);
    }
    Ok(())
}

/// The default feeds are in here. What a feed elsewhere is in is not the
/// daemon's to change.
const LOG_DIR: &str = "/var/log/trueroot";

/// Prepares a directory that the daemon changes before its first beat, so that
/// only root lists it from now on.
fn prepare_unlisted(dir: &Path) -> Result<()> {
    let listed = fs::symlink_metadata(dir).is_ok_and(|md| md.mode() & 0o044 != 0);
    // First: the change waits for whoever is listing it now.
    if listed {
        log::warn!(
            "{}: until now every user could list it, as releases before 0.1.0-rc.5 left it; \
             restart the host once, so that nobody has it open any more",
            dir.display()
        );
    }
    secure::ensure_unlisted_dir(dir, secure::ROOT_UID)
        .with_context(|| format!("preparing {}", dir.display()))
}

/// Takes `NET_FLOWS` and starts the thread that drains it, and sweeps the
/// DNS maps, once per `net_flow_window_s`.
fn start_net_drain(
    cfg: &Config,
    l: &mut Loaded,
    pins: &PinLayout,
    pipeline: &Pipeline,
    ring_read_ns: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
) -> Result<JoinHandle<()>> {
    let name = trueroot_common::maps::NET_FLOWS;
    let flows = l
        .ebpf
        .take_map(name)
        .with_context(|| format!("map {name} not in the object"))?;
    let flows = aya::maps::HashMap::try_from(flows).with_context(|| format!("map {name}"))?;
    let window = Duration::from_secs(cfg.net_flow_window_s.max(1));
    let dns = net_flows::DnsSweep::open(&pins.maps())
        .inspect_err(|e| log::warn!("DNS maps not swept: {e}"))
        .ok();
    let raw = pipeline.raw_sender();
    net_flows::spawn_drain(flows, dns, raw, ring_read_ns, window, stop)
        .context("spawning the trueroot-net thread")
}

/// Beats for what the last daemon left attached, from now until this one beats
/// for its own programs. [`heartbeat::goes_on`] says when it may.
fn go_on_beating(cfg: &Config, pins: &PinLayout, starting: &Starting) {
    use trueroot_common::{config_idx, maps};
    let slot = |map, slot| watchdog::pinned_slot(pins, map, slot);
    let age = slot(maps::HEARTBEAT, 0)
        .zip(crate::clock::boottime_ns().ok())
        .map(|(beat, now)| now.saturating_sub(beat));
    let limit = slot(maps::CONFIG, config_idx::HEARTBEAT_TIMEOUT_NS);
    let ran = cfg.run_dir.join(heartbeat::RAN_FILE);
    if !heartbeat::goes_on(&ran, age, limit) || !cfg.enforce_enabled {
        return;
    }
    match Heartbeat::pinned(&pins.maps().join(maps::HEARTBEAT)) {
        Ok(last) => {
            if let Err(e) = last.beat() {
                log::warn!("the last daemon's heartbeat: {e}");
            }
            starting.beat_with(move || last.beat());
        }
        Err(e) => log::warn!("the last daemon's heartbeat: {e}"),
    }
}

/// The tier the facts give, confirmed by attaching a minimal program of
/// each kind it needs.
fn probe_tier(facts: &ProbeResult) -> TierDecision {
    probe::confirm_tier(probe::select_tier(facts), facts, loader::test_attach)
}

/// [`loader::load_and_attach_with`] at `decision.tier`. Lockdown (or
/// another restriction) can tighten after the probe, so a failure above T0
/// re-probes (context RULING 13): if the tier is now lower, the load is
/// retried once at that tier; the failure's reason is kept either way.
fn load_or_reprobe(
    decision: &mut TierDecision,
    cfg: &Config,
    pins: &PinLayout,
    t: &TestSwitches,
    starting: &Starting,
    on_maps: &dyn Fn(),
    on_core: &mut dyn FnMut(&aya::Ebpf, &Heartbeat),
) -> Result<Loaded, LoadError> {
    let mut load = |tier| {
        loader::load_and_attach_with(tier, cfg, pins, t, starting, on_maps, on_core)
            .inspect_err(|_| starting.silence())
    };
    let first = load(decision.tier);
    let Err(e) = &first else { return first };
    if decision.tier == Tier::T0 {
        return first;
    }
    let again = probe_tier(&probe::read_facts(&ProbeEnv { root: "/".into() }));
    if again.tier == decision.tier || again.tier == Tier::Tx {
        return first;
    }
    log::warn!(
        "loading at {} failed ({e}); re-probed: {}; retrying",
        decision.tier,
        again.tier
    );
    decision.reasons.push(format!(
        "load at {} failed: {e}; re-probed as {}",
        decision.tier, again.tier
    ));
    decision.reasons.extend(again.reasons);
    decision.tier = again.tier;
    load(decision.tier)
}

/// `status.catalogue`, written by the refresh thread.
#[derive(Default)]
struct CatalogueCounters {
    entries: AtomicU64,
    unmatchable: AtomicU64,
    /// The unmatchable entries' messages, for coverage events.
    unmatchable_list: Mutex<Vec<String>>,
    /// [`CatalogueStatus::unanswered`].
    unanswered: Mutex<Vec<String>>,
}

impl CatalogueCounters {
    fn set(&self, c: &ResolvedCatalogue) {
        self.entries
            .store(c.entries.len() as u64, Ordering::Relaxed);
        self.unmatchable
            .store(c.unmatchable.len() as u64, Ordering::Relaxed);
        *self
            .unmatchable_list
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = c.unmatchable.clone();
    }

    fn unmatchable_list(&self) -> Vec<String> {
        self.unmatchable_list
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn snapshot(&self) -> CatalogueStatus {
        CatalogueStatus {
            entries: self.entries.load(Ordering::Relaxed),
            unmatchable: self.unmatchable.load(Ordering::Relaxed),
            unanswered: self
                .unanswered
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone(),
        }
    }
}

/// One refresh from [`catalogue::DEFAULT_PATH`] (the shipped catalogue
/// when it is absent). A failure is logged and returned; the kernel keeps
/// what it had, also for what did not answer.
fn refresh_catalogue(
    r: &mut Refresher,
    maps: &mut dyn CatalogueMaps,
    counters: &CatalogueCounters,
    beat: &dyn Fn(),
) -> Result<(), String> {
    let path = Path::new(catalogue::DEFAULT_PATH);
    let applied = match r.refresh_from(path, maps, Instant::now(), beat) {
        Ok(c) => {
            counters.set(c);
            log::info!("catalogue applied: {} entries", c.entries.len());
            Ok(())
        }
        Err(e) => {
            log::error!("catalogue not applied: {e}");
            Err(e.to_string())
        }
    };
    *counters
        .unanswered
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = r.missing().to_vec();
    applied
}

/// What the refresh thread re-reads the resolver list with, and where
/// `status.json` reads the list in use.
struct ResolverRefresh {
    publisher: ResolverPublisher,
    cfg: Config,
    shown: Arc<Mutex<Resolvers>>,
}

/// Refreshes on SIGHUP and every [`catalogue::REFRESH_INTERVAL`], off the
/// heartbeat thread, until STOP. On SIGHUP it then applies a pending policy
/// (`trueroot policy apply`). The policy is not re-applied on the periodic
/// tick: each apply bumps the generation, so it only happens on request, or once
/// what it names answers that did not ([`PolicyRuntime::retry`]).
fn spawn_refresher(
    mut r: Refresher,
    mut maps: Option<BpfCatalogueMaps>,
    counters: Arc<CatalogueCounters>,
    mut policy: Option<PolicyRuntime<AyaBackend>>,
    mut resolvers: Option<ResolverRefresh>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut next = Instant::now() + catalogue::REFRESH_INTERVAL;
        while !STOP.load(Ordering::Relaxed) {
            let hup = HUP.swap(false, Ordering::Relaxed);
            if hup || Instant::now() >= next {
                if hup {
                    log::info!("SIGHUP: refreshing the catalogue");
                }
                if let Some(r) = resolvers.as_mut() {
                    let now = r.publisher.refresh(&r.cfg);
                    let mut shown = r.shown.lock().unwrap_or_else(PoisonError::into_inner);
                    if *shown != now {
                        log::info!("DNS resolvers: {:?}", now.list);
                        *shown = now;
                    }
                }
                if let Some(m) = maps.as_mut() {
                    // Logged; the next one is a full one.
                    let _ = refresh_catalogue(&mut r, m, &counters, &|| {});
                }
                next = Instant::now() + catalogue::REFRESH_INTERVAL;
            }
            if hup && let Some(p) = policy.as_mut() {
                p.reload_pending();
            }
            if REAPPLY.swap(false, Ordering::Relaxed)
                && let Some(p) = policy.as_mut()
            {
                p.start();
            }
            if let Some(p) = policy.as_mut() {
                p.retry();
            }
            sleep(Duration::from_millis(100));
        }
    })
}

/// Keeps the program in memory, each page from when it is first used. The page
/// cache of the program counts for the unit, and at `MemoryMax=` the kernel takes
/// that back before it ends a process: the daemon then reads its own code again
/// and again and gets nothing else done. On AlmaLinux 9 that took up to 109 s, more
/// than `heartbeat_timeout_s`, and 9 s where a pass of the watchdog ended it.
/// Processes that it starts do not inherit the lock.
fn lock_program() -> std::io::Result<()> {
    program_segments().into_iter().try_for_each(|(start, len)| {
        // SAFETY: changes nothing in the memory that it names.
        let r = unsafe { libc::mlock2(start as *const libc::c_void, len, libc::MLOCK_ONFAULT) };
        if r == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    })
}

/// Address and length of what the program file has in memory and the program
/// cannot write: its code and constants, without its libraries, if any.
fn program_segments() -> Vec<(usize, usize)> {
    unsafe extern "C" fn first(
        object: *mut libc::dl_phdr_info,
        _size: libc::size_t,
        out: *mut libc::c_void,
    ) -> libc::c_int {
        // SAFETY: the C library passes an object that is valid during the call,
        // with that many headers, and `out` as given below.
        let (object, headers, out) = unsafe {
            let object = &*object;
            (
                object,
                std::slice::from_raw_parts(object.dlpi_phdr, object.dlpi_phnum.into()),
                &mut *out.cast::<Vec<(usize, usize)>>(),
            )
        };
        out.extend(
            headers
                .iter()
                .filter(|h| h.p_type == libc::PT_LOAD && h.p_flags & libc::PF_W == 0)
                .map(|h| ((object.dlpi_addr + h.p_vaddr) as usize, h.p_memsz as usize)),
        );
        // The program itself is the first object: enough.
        1
    }
    let mut segments: Vec<(usize, usize)> = Vec::new();
    // SAFETY: `first` matches the signature and gets the vector it casts to.
    unsafe { libc::dl_iterate_phdr(Some(first), (&raw mut segments).cast()) };
    segments
}

/// Where the system gives huge pages to every process (Debian 13, AlmaLinux 9),
/// each thread takes up to three of 2 MiB for its stack and its allocator arena,
/// however little it uses. Holds for the processes that the daemon starts, too.
fn no_huge_pages() {
    // SAFETY: prctl(PR_SET_THP_DISABLE) has no memory arguments.
    if unsafe { libc::prctl(libc::PR_SET_THP_DISABLE, 1, 0, 0, 0) } != 0 {
        log::warn!("huge pages stay on: {}", std::io::Error::last_os_error());
    }
}

/// `--test-alloc-balloon` (VM tests only, `agent_oom_same_as_crash`): after
/// [`BALLOON_DELAY`], fills 1 MiB after another and keeps them until the
/// cgroup's OOM killer ends the process.
#[cfg(feature = "vm-tests")]
fn spawn_balloon() {
    thread::spawn(|| {
        sleep(BALLOON_DELAY);
        // Read before the first block: the start's own doing.
        let events = std::fs::read_to_string("/proc/self/cgroup")
            .ok()
            .and_then(|c| Some(c.lines().find_map(|l| l.strip_prefix("0::"))?.to_owned()))
            .and_then(|c| std::fs::read_to_string(format!("/sys/fs/cgroup{c}/memory.events")).ok())
            .unwrap_or_default()
            .replace('\n', ", ");
        log::warn!("--test-alloc-balloon: allocating until OOM-killed; so far: {events}");
        let mut held: Vec<Vec<u8>> = Vec::new();
        loop {
            held.push(std::hint::black_box(vec![0xA5; 1 << 20]));
        }
    });
}

/// Takes the policy maps, creates the canary object and loads
/// `active.toml` (else the shipped policy). `None` if the maps are missing:
/// then no policy is ever applied, and the error is returned for
/// `policy.last_error`.
fn start_policy(
    cfg: &Config,
    config_path: &Path,
    l: &mut Loaded,
    names: &PolicyNames,
    key: DnsHashKey,
    starting: &Starting,
) -> Result<PolicyRuntime<AyaBackend>, String> {
    if let Err(e) = policy_maps::ensure_canary(&cfg.state_dir) {
        log::warn!("creating the canary under {}: {e}", cfg.state_dir.display());
    }
    // The policy guards these by inode, and their sinks open after it.
    let feeds: Vec<&Path> = std::iter::once(&cfg.ecs_dir)
        .chain(&cfg.forward_dir)
        .map(PathBuf::as_path)
        .collect();
    let log_dir = Path::new(LOG_DIR);
    let ours = feeds.iter().any(|d| d.starts_with(log_dir));
    for dir in ours.then_some(log_dir).into_iter().chain(feeds) {
        if let Err(e) = prepare_unlisted(dir) {
            log::warn!("{e:#}");
        }
    }
    let backend = AyaBackend::take(&mut l.ebpf)
        .inspect_err(|e| log::error!("policy maps unavailable; no policy applies: {e}"))
        .map_err(|e| format!("policy maps unavailable: {e}"))?;
    Ok(start_runtime(backend, cfg, config_path, names, key, || {
        starting.step();
        if let Err(e) = l.heartbeat.beat() {
            log::error!("heartbeat: {e}");
        }
    }))
}

/// The part of [`start_policy`] that needs no kernel. `beat` is called while
/// the policy compiles, however long that takes.
pub fn start_runtime<B: MapBackend>(
    backend: B,
    cfg: &Config,
    config_path: &Path,
    names: &PolicyNames,
    key: DnsHashKey,
    beat: impl Fn() + Send,
) -> PolicyRuntime<B> {
    let mut p = PolicyRuntime::new(backend, names.clone(), &cfg.state_dir, key)
        .with_self_paths(policy_maps::self_paths(cfg, config_path))
        .stopping(|| STOP.load(Ordering::Relaxed));
    p.start_beating(beat);
    p
}

/// What is done as soon as the core programs run.
struct Seeded {
    refresher: Refresher,
    cat_maps: Option<BpfCatalogueMaps>,
    seed: SeedStats,
}

impl Seeded {
    fn new() -> Self {
        Self {
            refresher: Refresher::new(),
            cat_maps: None,
            seed: SeedStats::default(),
        }
    }

    /// The catalogue first: from then on the kernel tags every exec, so
    /// seeding, which matches against it too, need not look for the execs of
    /// a process whose fork is on record.
    /// `skips` reads how often the kernel has skipped the fork program.
    /// `beat` beats the heartbeat.
    fn run(
        pins: &PinLayout,
        cat_status: &CatalogueCounters,
        skips: &dyn Fn() -> Option<u64>,
        beat: &dyn Fn(),
    ) -> Self {
        let mut s = Self::new();
        let applied = match BpfCatalogueMaps::open(&pins.maps()) {
            Ok(mut m) => {
                let applied = refresh_catalogue(&mut s.refresher, &mut m, cat_status, beat);
                s.cat_maps = Some(m);
                applied
            }
            Err(e) => {
                log::error!("catalogue maps unavailable; nothing will be tagged: {e}");
                Err(e.to_string())
            }
        };
        let resolved = s.refresher.current();
        s.seed = seed_running(&pins.maps(), resolved, applied, skips, beat);
        let missing = s.refresher.missing().join(", ");
        if !missing.is_empty() {
            // What runs from there now stays untagged, also when it answers later.
            let gap = format!("programs not looked for in: {missing}");
            s.seed.gaps.failed.get_or_insert(gap);
        }
        s
    }
}

/// Seeds running processes into the kernel's lineage maps (see `seed`).
/// A failure is logged and in the gaps: processes started before the daemon
/// then stay untagged until they exec. `applied` is whether `resolved` is the
/// catalogue: without one nothing matches, which looks like nothing to tag.
/// `skips` reads how often the kernel has skipped the fork program: a fork
/// it was skipped for while it records is not on record either.
fn seed_running(
    maps: &Path,
    resolved: &ResolvedCatalogue,
    applied: Result<(), String>,
    skips: &dyn Fn() -> Option<u64>,
    beat: &dyn Fn(),
) -> SeedStats {
    let before = skips();
    let recording = seed::record_forks(maps);
    let seeded = seed::seed_existing(maps, resolved, beat);
    // Also when seeding failed: nobody empties the record after this.
    let lost = recording.and(seed::stop_recording(maps));
    // Host-wide, so an upper bound; 0 on a kernel without the count.
    let skipped = before.zip(skips()).map_or(0, |(b, a)| a.saturating_sub(b));
    let mut s = seeded.unwrap_or_else(|e| SeedStats {
        gaps: SeedGaps {
            failed: Some(e),
            ..SeedGaps::default()
        },
        ..SeedStats::default()
    });
    s.gaps.forks_skipped = skipped;
    match lost {
        Ok(lost) => s.gaps.forks_lost = lost,
        Err(e) => {
            log::error!("seed: the fork record: {e}");
            s.gaps.failed.get_or_insert(e);
        }
    }
    if let Err(e) = applied {
        s.gaps.failed = Some(format!("matched against no catalogue: {e}"));
    }
    log::info!(
        "seeded {} running processes ({} fix-ups, {} tagged)",
        s.seeded,
        s.fixups,
        s.records.len()
    );
    if let Some(gap) = s.gaps.reason() {
        log::warn!("{gap}");
    }
    if let Some(void) = s.void_line() {
        log::warn!("{void}");
    }
    s
}

/// What [`start_pipeline`] started: the pipeline, the stats of its
/// JSON-lines feeds (`forward` only when `forward_dir` is set), and the
/// detection thread (only when `sigma_rules_dir` is set).
struct Started {
    pipeline: Pipeline,
    ecs: Arc<EcsStats>,
    forward: Option<Arc<EcsStats>>,
    detector: Option<Detector>,
}

/// Starts the decode/entity thread and the ECS JSON-lines sink under
/// `cfg.ecs_dir`, then the forward feed under `cfg.forward_dir` when it is
/// set, then the store (when it opened), then the Sigma tap and its
/// detection thread when `cfg.sigma_rules_dir` is set.
// One argument per thing the entity cache and the sinks are built from.
#[allow(clippy::too_many_arguments)]
fn start_pipeline(
    cfg: &Config,
    resolved: &ResolvedCatalogue,
    seeded: Vec<SeedRecord>,
    seeded_procs: Vec<SeedProc>,
    clock: Arc<dyn Clock>,
    store: Option<StoreHandle>,
    policy_names: PolicyNames,
    sigma_delay: Duration,
    fim: Option<fim::FimHandle>,
    taps: Taps,
    net_names: NameTable,
    net_user: Arc<NetUserStats>,
) -> Result<Started> {
    let boot_id = entity::read_boot_id().context("reading boot_id")?;
    // The sink prepares `ecs_dir` itself and never fails: an unwritable
    // directory leaves it closed (see `pipeline.ecs`), not the pipeline down.
    let sink = EcsSink::new(
        &cfg.ecs_dir,
        secure::ROOT_UID,
        clock.clone(),
        cfg.ecs_limits(),
    );
    let ecs_stats = sink.stats();
    let mut cache = EntityCache::new(boot_id, 65_536);
    let own_procfs = Procfs::own().is_ok_and(Procfs::is_own);
    if !own_procfs {
        log::warn!("events keep relative program paths, and parents are not confirmed");
    }
    cache.look_up_processes(own_procfs, PROC_SWEEP_EVERY);
    cache.set_catalogue(resolved);
    cache.add_seeded(seeded, seed::ns_per_tick());
    cache.set_policy_names(policy_names);
    let own_exe = Procfs::own()
        .and_then(|proc| proc.exe_key(std::process::id(), "exe", &proc.mounts()?))
        .inspect_err(|e| log::warn!("own executable: {e}; the watchdog is not recognised"))
        .ok();
    cache.set_own_exe(own_exe);
    cache.set_net(net_names, net_user);
    let skipped = cache.add_seeded_procs(seeded_procs, seed::ns_per_tick());
    if skipped > 0 {
        log::warn!("{skipped} running processes not cached (entity cache seeding limit)");
    }
    // Again now that the ECS sink has created `ecs_dir`: a `forward_dir`
    // that is a symlink to it is only visible once both exist.
    cfg.check()?;
    // The two file feeds each have a queue and a thread, so that a stuck write
    // to one stops neither the other nor the store.
    let ecs = QueuedSink::spawn("trueroot-ecs", sink, |_| true, ecs_stats.clone(), FEED)
        .context("starting the ECS feed's thread")?;
    let mut sinks: Vec<Box<dyn EventSink + Send>> = vec![Box::new(ecs)];
    // Alerts and coverage only, for a log shipper, so with known secrets
    // masked; like the ECS sink it prepares its directory itself and starts
    // closed if it cannot.
    let mut forward_stats = None;
    if let Some(d) = &cfg.forward_dir {
        let f = EcsSink::new(d, secure::ROOT_UID, clock.clone(), cfg.forward_limits())
            .with_filters(forward::wanted, forward::rate_limited)
            .redacting();
        let stats = f.stats();
        let f = QueuedSink::spawn("trueroot-fwd", f, forward::wanted, stats.clone(), FEED)
            .context("starting the forward feed's thread")?;
        sinks.push(Box::new(f));
        forward_stats = Some(stats);
    }
    if let Some(h) = store {
        sinks.push(Box::new(h));
    }
    // Last, so the tap's `try_send` never delays the ECS feed or the store.
    // An `EventSink` of its own, not W2's decoder-side `Taps` slot.
    let sigma_input = cfg.sigma_rules_dir.as_ref().map(|_| {
        let (tap, input) = detect::channel(detect::QUEUE);
        sinks.push(Box::new(tap));
        input
    });
    let pipeline =
        Pipeline::start_with_taps(cache, sinks, clock.clone(), PIPELINE_QUEUE, fim, taps);
    let detector = cfg
        .sigma_rules_dir
        .as_ref()
        .zip(sigma_input)
        .map(|(dir, input)| {
            Detector::spawn(
                input,
                pipeline.event_sender(),
                detect::engine::default(),
                clock,
                DetectOpts {
                    rules_dir: dir.clone(),
                    delay: sigma_delay,
                    passwd: "/etc/passwd".into(),
                    owner: secure::ROOT_UID,
                    reload: &detect::RELOAD,
                },
            )
        });
    Ok(Started {
        pipeline,
        ecs: ecs_stats,
        forward: forward_stats,
        detector,
    })
}

/// Every exec asks the scanner about its executable and its script. Until
/// the scanner has started, and when it did not, execs pass unscanned.
fn exec_tap(jobs: Arc<OnceLock<JobSender>>) -> ExecTap {
    Box::new(move |raw, event| {
        let Some(tx) = jobs.get() else {
            return;
        };
        let (exe, script) = exec_jobs(raw, event);
        tx.try_send(exe);
        if let Some(script) = script {
            tx.try_send(script);
        }
    })
}

/// Prepares the scanner's root-only directories and starts it. Workers are
/// this binary run as `scan-worker`; one that cannot start or compile the
/// rules is the manager's to report (`scanner.state` goes `down`).
fn start_scanner(
    cfg: &Config,
    events: SyncSender<Event>,
    clock: Arc<dyn Clock>,
    test_crash_marker: bool,
    deny: Option<BpfDenyMap>,
) -> Result<Manager> {
    for dir in [cfg.sigs_dir(), cfg.av_dir()] {
        prepare_unlisted(&dir)?;
    }
    let quarantine = cfg.quarantine_dir();
    secure::ensure_private_dir(&quarantine, secure::ROOT_UID)
        .with_context(|| format!("preparing {}", quarantine.display()))?;
    let sigs = cfg.sigs_dir();
    if let Err(e) = RuleStore::mend(&sigs) {
        log::warn!("scanner: keeping a copy of the rule store's manifest: {e}");
    }
    let store = RuleStore::load(&sigs).with_context(|| format!("opening {}", sigs.display()))?;
    let (uid, gid) = (cfg.av_worker_uid, cfg.av_worker_gid);
    let deny: Box<dyn DenyMap + Send> = match deny {
        Some(d) => Box::new(d),
        None => Box::new(NoDenyMap),
    };
    Ok(Manager::start_with_deny(
        cfg,
        store,
        events,
        clock,
        deny,
        move || {
            // The running binary, even after its file was replaced on disk.
            let exe = Procfs::own()?.command();
            spawn_worker(exe, uid, gid, &sigs, test_crash_marker)
        },
    ))
}

/// Root tamper: a pin under `links/` removed, or replaced by something
/// that is not this daemon's link, while this daemon runs. Each such pin is
/// restored from the link fd this daemon holds (an impostor is removed
/// first), so the hooks never detach; the gap is in crash survival only
/// (until the next heartbeat). Returns the kinds of tamper for this tick's
/// status, which reports them even when the re-pin succeeds. `prev` is the
/// previous tick's finding: a re-pin that keeps failing (bpffs unmounted)
/// logs once per change, not every second, and coverage stays degraded
/// meanwhile.
fn check_link_pins(
    pins: &PinLayout,
    l: &Loaded,
    prev: &mut Vec<(&'static str, Tamper)>,
) -> Vec<Tamper> {
    let found = l.tampered_link_pins(pins);
    if found.is_empty() {
        prev.clear();
        return Vec::new();
    }
    let hooks_of = |kind| -> Vec<&str> {
        found
            .iter()
            .filter(|(_, t)| *t == kind)
            .map(|(h, _)| *h)
            .collect()
    };
    let removed = hooks_of(Tamper::LinksRemoved);
    let replaced = hooks_of(Tamper::LinksReplaced);
    let loud = found != *prev;
    if loud && !removed.is_empty() {
        log::error!(
            "TAMPER links_removed: the pins of {removed:?} under {} were removed; pinning them again",
            pins.links().display()
        );
    }
    if loud && !replaced.is_empty() {
        log::error!(
            "TAMPER links_replaced: the pins of {replaced:?} under {} are not this daemon's links; \
             removing the impostors and pinning them again",
            pins.links().display()
        );
    }
    let hooks: Vec<&str> = found.iter().map(|(h, _)| *h).collect();
    match l.repin(pins, &hooks) {
        Ok(created) => {
            log::warn!("tamper: re-pinned {hooks:?}; the hooks never detached");
            if created {
                log::warn!("tamper: the pin directory was recreated; applying the policy again");
                REAPPLY.store(true, Ordering::Relaxed);
            }
            prev.clear();
        }
        Err(e) => {
            if loud {
                log::error!(
                    "tamper: re-pinning failed ({e}); the hooks stay attached only while this daemon runs"
                );
            }
            *prev = found;
        }
    }
    let mut kinds = Vec::new();
    if !removed.is_empty() {
        kinds.push(Tamper::LinksRemoved);
    }
    if !replaced.is_empty() {
        kinds.push(Tamper::LinksReplaced);
    }
    kinds
}

/// Removes a previous daemon's pinned links when this daemon runs at Tx.
///
/// A Tx daemon must not leave old enforcing links attached: it holds the
/// lock for its whole life, so the watchdog (which reads a held lock as
/// "daemon alive") would never remove them, and nothing would ever beat
/// for them again. Unpinning here, under the lock, is race-free and
/// immediate, and the daemon keeps running so `status.json` reports Tx.
/// (Exiting non-zero instead would leave the links until the heartbeat
/// went stale and the next timer pass, and a systemd restart loop would
/// keep re-taking the lock.)
/// Binds `run_dir/response.sock` and serves it on the `response` thread.
/// Above Tx members are listed from the `LINEAGE_BY_TGID` mirror and
/// lineage is read through `TASK_LINEAGE`; at Tx there is neither, and the
/// executor refuses everything. A socket that cannot be bound is logged:
/// the commands then exit "daemon not running".
/// The marks, signallers, clock and limits an enforced kill uses.
fn kill_parts(
    cfg: &Config,
    pins: &PinLayout,
    fork_skips: Option<ForkSkips>,
) -> std::io::Result<crate::response::exec::KillParts> {
    use crate::response::{Signaller, marks::PinnedMarks, pidfd::PidfdSignaller};
    use aya::maps::MapData;
    use trueroot_common::maps;

    let marks = PinnedMarks::open(pins)?;
    let task_pin = pins.maps().join(maps::TASK_LINEAGE);
    let drops = DropCounters::from_pin(&pins.maps().join(maps::DROPS))
        .inspect_err(|e| log::warn!("response: opening {}: {e}", maps::DROPS))
        .ok();
    Ok(crate::response::exec::KillParts {
        marks: Box::new(marks),
        signaller: Box::new(move |s| {
            let data = MapData::from_pin(&task_pin)
                .map_err(|e| format!("opening {}: {e}", maps::TASK_LINEAGE))?;
            Ok(Box::new(PidfdSignaller::new(s, TaskStorageMap::new(data))) as Box<dyn Signaller>)
        }),
        clock: Box::new(|| {
            crate::clock::boottime_ns().unwrap_or_else(|e| {
                log::warn!("response: CLOCK_BOOTTIME: {e}");
                0
            })
        }),
        sleep: Box::new(thread::sleep),
        // Unknown counts as lossy: a mirror listing is then never `complete`.
        mirror_lossy: Box::new(move || drops.as_ref().is_none_or(|d| d.read().tgid_map_full > 0)),
        fork_skips: Box::new(move || fork_skips.as_ref()?.read()),
        lease_s: cfg.kill_lease_s,
        lease_max_s: cfg.kill_lease_max_s,
        deadline_s: cfg.kill_deadline_s,
        actions: Some(cfg.response_state_path()),
    })
}

fn spawn_response(
    cfg: &Config,
    tier: Tier,
    pins: &PinLayout,
    hooks_attached: &[String],
    fork_skips: Option<ForkSkips>,
    events: Option<SyncSender<Event>>,
    status: Arc<Mutex<ResponseStatus>>,
) {
    use crate::response::{enumerate, exec, sock};
    use aya::maps::MapData;
    use trueroot_common::maps;

    status
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .inheritance = exec::inheritance_of(hooks_attached);
    let path = cfg.run_dir.join(sock::SOCKET);
    let listener = match sock::bind(&path) {
        Ok(l) => l,
        Err(e) => {
            log::error!(
                "response: {}: {e}; response commands are unavailable",
                path.display()
            );
            return;
        }
    };
    let boot_id = match entity::read_boot_id() {
        Ok(b) => b,
        Err(e) => {
            log::error!("response: reading boot_id: {e}; response commands are unavailable");
            return;
        }
    };
    let sensor = tier != Tier::Tx;
    let task = sensor
        .then(|| MapData::from_pin(pins.maps().join(maps::TASK_LINEAGE)))
        .and_then(|r| {
            r.inspect_err(|e| log::warn!("response: opening {}: {e}", maps::TASK_LINEAGE))
                .ok()
        })
        .map(TaskStorageMap::new);
    let enumerator = sensor.then(|| enumerate::best(cfg, pins));
    let enabled = cfg.response_enabled;
    // Enforcing a kill: only with response enabled and a sensor.
    let kill = (enabled && sensor)
        .then(|| kill_parts(cfg, pins, fork_skips))
        .and_then(|r| {
            r.inspect_err(|e| log::warn!("response: kill_lineage cannot be enforced: {e}"))
                .ok()
        });
    let closure = exec::closure_of(hooks_attached);
    let spawned = thread::Builder::new()
        .name("response".into())
        .spawn(move || {
            let procs = Box::new(exec::HostProcs::new(task, boot_id.clone()));
            let mut x =
                exec::Executor::new(enabled, boot_id, closure, events, status, enumerator, procs);
            if let Some(k) = kill {
                x = x.with_kill(k);
            }
            sock::serve(listener, &mut x, Duration::from_secs(1), &STOP);
        });
    if let Err(e) = spawned {
        log::error!("response: thread not started: {e}");
    }
}

/// Removes the pins under `dirs` that a previous daemon left, at Tx.
fn unpin_stale(dirs: &[PathBuf]) {
    if loader::remove_pin_dirs(dirs) {
        log::error!(
            "trueroot daemon at Tx: removed what a previous daemon left pinned; host UNPROTECTED (fail open)"
        );
    }
}

/// Logs the tier at INFO for T2, WARN for T1/T0, ERROR for Tx.
fn log_tier(d: &TierDecision) {
    let level = match d.tier {
        Tier::T2 => Level::Info,
        Tier::T1 | Tier::T0 => Level::Warn,
        Tier::Tx => Level::Error,
    };
    log::log!(level, "{}", probe::status_line(d));
}

/// Takes the single-instance `flock` on `path`, waiting up to [`LOCK_WAIT`].
fn acquire_lock(path: &Path) -> Result<fs::File> {
    let f = secure::open_lock(path, secure::ROOT_UID)
        .with_context(|| format!("opening {}", path.display()))?;
    let deadline = Instant::now() + LOCK_WAIT;
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(f),
            Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                sleep(Duration::from_millis(100));
            }
            Err(fs::TryLockError::WouldBlock) => {
                bail!("another trueroot daemon holds {}", path.display())
            }
            Err(fs::TryLockError::Error(e)) => {
                return Err(e).with_context(|| format!("locking {}", path.display()));
            }
        }
    }
}

/// The canary's shared rounds and its decoder-side matcher, keyed on the
/// inode of the daemon's own executable (item 8 D).
fn canary_matcher(
    deadline_ns: u64,
) -> Result<(Arc<Mutex<canary::Rounds>>, canary::Matcher), String> {
    let exe = trueroot_common::fsid::read_proc_link("self/exe")
        .map_err(|e| format!("own executable: {e}"))?;
    let key = trueroot_common::fsid::inode_key_for(&exe)
        .map_err(|e| format!("own executable {}: {e}", exe.display()))?;
    let rounds = Arc::new(Mutex::new(canary::Rounds::new(deadline_ns)));
    Ok((rounds.clone(), canary::Matcher::new(rounds, key)))
}

#[cfg(test)]
mod tests {
    use std::io;

    use trueroot_common::{ArgKey, CatalogueEntry, FlagKey, InodeKey, WebUnitKey};

    use super::*;
    use crate::catalogue::CatalogueKeys;

    #[test]
    fn the_segments_to_lock_are_code_and_constants() {
        static CONSTANT: [u8; 64] = [7; 64];
        static WRITTEN: AtomicBool = AtomicBool::new(true);
        let segments = program_segments();
        let within = |a: usize| segments.iter().any(|(s, len)| (*s..s + len).contains(&a));
        assert!(within(program_segments as *const () as usize));
        assert!(within(std::hint::black_box(&CONSTANT).as_ptr() as usize));
        assert!(!within((&raw const WRITTEN) as usize));
    }

    /// Maps that the kernel refuses everything on.
    struct Refusing;

    fn refused<T>() -> io::Result<T> {
        Err(io::Error::other("refused"))
    }

    impl CatalogueMaps for Refusing {
        fn put_inode(&mut self, _: &InodeKey, _: &CatalogueEntry) -> io::Result<()> {
            refused()
        }
        fn put_argv(&mut self, _: &ArgKey, _: &CatalogueEntry) -> io::Result<()> {
            refused()
        }
        fn put_flag(&mut self, _: &FlagKey) -> io::Result<()> {
            refused()
        }
        fn remove_inode(&mut self, _: &InodeKey) -> io::Result<()> {
            refused()
        }
        fn remove_argv(&mut self, _: &ArgKey) -> io::Result<()> {
            refused()
        }
        fn remove_flag(&mut self, _: &FlagKey) -> io::Result<()> {
            refused()
        }
        fn put_web_unit(&mut self, _: &WebUnitKey, _: &CatalogueEntry) -> io::Result<()> {
            refused()
        }
        fn remove_web_unit(&mut self, _: &WebUnitKey) -> io::Result<()> {
            refused()
        }
        fn inode(&self, _: &InodeKey) -> io::Result<Option<CatalogueEntry>> {
            refused()
        }
        fn keys(&self) -> io::Result<CatalogueKeys> {
            refused()
        }
    }

    #[test]
    fn starts_only_in_the_pid_namespace_of_the_host() {
        let unread = |kind: io::ErrorKind| check_pid_namespace(Err(kind.into()));
        assert!(check_pid_namespace(Ok(4_026_531_836)).is_ok());
        assert!(unread(io::ErrorKind::NotFound).is_ok(), "no such thing");
        assert!(unread(io::ErrorKind::PermissionDenied).is_ok());
        let e = check_pid_namespace(Ok(4_026_532_201)).unwrap_err();
        assert!(e.to_string().contains("pid namespace"), "{e}");
    }

    #[test]
    fn seeding_without_the_catalogue_is_a_gap() {
        let counters = CatalogueCounters::default();
        let applied = refresh_catalogue(&mut Refresher::new(), &mut Refusing, &counters, &|| {});
        assert!(applied.is_err(), "nothing was applied");

        let dir = tempfile::tempdir().unwrap();
        let pins = PinLayout {
            root: dir.path().into(),
        };
        let gap = Seeded::run(&pins, &counters, &|| None, &|| {})
            .seed
            .gaps
            .reason()
            .unwrap();
        assert!(gap.contains("matched against no catalogue"), "{gap}");
    }

    #[test]
    fn forks_skipped_while_seeding_are_not_recorded_forks() {
        let dir = tempfile::tempdir().unwrap();
        let run = |before: Option<u64>, after: Option<u64>| {
            let counts = std::cell::RefCell::new(vec![after, before]);
            let skips = || counts.borrow_mut().pop().flatten();
            seed_running(
                dir.path(),
                &ResolvedCatalogue::default(),
                Ok(()),
                &skips,
                &|| {},
            )
        };
        assert_eq!(run(Some(2), Some(5)).gaps.forks_skipped, 3);
        assert_eq!(run(Some(5), Some(5)).gaps.forks_skipped, 0);
        assert_eq!(run(None, None).gaps.forks_skipped, 0, "no such count");
    }

    #[test]
    fn the_pid_file_stays_for_a_crash_that_the_next_daemon_has_to_say() {
        let dir = tempfile::tempdir().unwrap();
        let pid_path = dir.path().join("trueroot.pid");
        let ends = |ring_fatal, crash_unsaid| {
            fs::write(&pid_path, "1 1\n").unwrap();
            let ended = end(&pid_path, ring_fatal, crash_unsaid);
            (ended.is_ok(), pid_path.exists())
        };
        assert_eq!(ends(false, false), (true, false), "an ordinary stop");
        assert_eq!(ends(false, true), (true, true), "a crash that no event has");
        assert_eq!(ends(true, false), (false, true), "the pipeline died");
        assert_eq!(ends(true, true), (false, true), "both");
    }
}
