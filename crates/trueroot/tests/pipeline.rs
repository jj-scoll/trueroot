//! Task 8: raw decode, entity cache, ECS JSON-lines sink. Raw records are
//! byte buffers built here; nothing touches BPF.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, TrySendError};
use std::time::{Duration, Instant};

use jiff::Timestamp;
use trueroot::canary::{Canary, Launch, Matcher, Noise, Rounds, Verdict};
use trueroot::clock::{Clock, boottime_ns};
use trueroot::config::Config;
use trueroot::decode::{
    DecodeCounters, DecodeError, DecodeStats, RawEvent, decode, decode_counted,
};
use trueroot::entity::{EntityCache, ProcFs, Procs};
use trueroot::pipeline::{EventSink, Pipeline, PipelineSnapshot, START_DONE, Taps};
use trueroot::policy_maps::{GenNames, PolicyNames};
use trueroot::seed::{SeedOrigin, SeedProc, SeedRecord};
use trueroot::sink::{EcsSink, EcsStats};
use trueroot::sink_queue::{Limits, QueuedSink, STALL_AFTER};
use trueroot_common::{
    AUDIT_UNSET, EventHeader, InodeKey, KIND_EXEC, KIND_EXIT, KIND_FORK, KIND_LAUNCH_GUARD,
    KIND_POLICY_MATCH, KIND_SELF_PROTECTION, RAW_VERSION, RawExec, RawExecTags, RawExit, RawFork,
    RawLaunchGuard, RawPolicyMatch, RawSelfProtection, TaskLineage, dirs, effective, guard_flag,
    hook_bit, match_kind, self_cgroup, self_flag, self_hook, tags,
};
use trueroot_events::{
    ArgvSource, EntityId, Event, FsDirectory, GuardInfo, MatchKind, Mode, SelfProtInfo, Tag,
    TagOrigin, ecs::Effective, severity,
};

const BOOT: &str = "1a2b3c4d-0000-0000-0000-000000000000";

/// A clock the test moves by hand.
struct FakeClock {
    now: Mutex<Timestamp>,
    boot: AtomicU64,
    boot_ok: AtomicBool,
}

impl FakeClock {
    fn at(ts: &str) -> Arc<Self> {
        Arc::new(Self {
            now: Mutex::new(ts.parse().unwrap()),
            boot: AtomicU64::new(1_000_000_000_000),
            boot_ok: AtomicBool::new(true),
        })
    }
    fn set(&self, ts: &str) {
        *self.now.lock().unwrap() = ts.parse().unwrap();
    }
}

impl Clock for FakeClock {
    fn now_utc(&self) -> Timestamp {
        *self.now.lock().unwrap()
    }
    fn boot_ns(&self) -> Option<u64> {
        self.boot_ok
            .load(Ordering::Relaxed)
            .then(|| self.boot.load(Ordering::Relaxed))
    }
}

/// All record types are `repr(C)` integers and byte arrays with no implicit
/// padding, so the all-zero value is valid and every byte is initialised.
fn zeroed<T: Copy>() -> T {
    // SAFETY: see above; only instantiated with the Raw* types.
    unsafe { std::mem::zeroed() }
}

fn bytes_of<T: Copy>(v: &T) -> Vec<u8> {
    // SAFETY: `T` is a padding-free `repr(C)` POD, so all size_of bytes are
    // initialised.
    unsafe { std::slice::from_raw_parts(v as *const T as *const u8, size_of::<T>()) }.to_vec()
}

fn header<T>(kind: u16, tgid: u32, ppid: u32, start_ns: u64, tag_bits: u32) -> EventHeader {
    EventHeader {
        kind,
        version: RAW_VERSION,
        len: size_of::<T>() as u32,
        ts_boot_ns: 999_000_000_000,
        tgid,
        pid: tgid,
        ppid,
        uid: 1000,
        euid: 1000,
        seq: 0,
        start_ns,
        lineage: TaskLineage {
            tags: tag_bits,
            ..zeroed()
        },
    }
}

fn put(dst: &mut [u8], s: &str) {
    dst[..s.len()].copy_from_slice(s.as_bytes());
}

#[allow(clippy::too_many_arguments)]
fn raw_exec(
    tgid: u32,
    ppid: u32,
    start_ns: u64,
    tag_bits: u32,
    added: u32,
    path: &str,
    argv: &[&str],
) -> RawExec {
    let mut e: RawExec = zeroed();
    e.hdr = header::<RawExec>(KIND_EXEC, tgid, ppid, start_ns, tag_bits);
    e.exe = InodeKey { dev: 7, ino: 11 };
    e.tags_added = added;
    e.match_kind = if added != 0 { match_kind::EXE } else { 0 };
    e.catalogue_id = if added != 0 { 1 } else { 0 };
    e.argc = argv.len() as u32;
    put(&mut e.path, path);
    let joined: Vec<u8> = argv.iter().flat_map(|a| a.bytes().chain([0])).collect();
    e.args[..joined.len()].copy_from_slice(&joined);
    e.loginuid = AUDIT_UNSET;
    e.sessionid = AUDIT_UNSET;
    e
}

fn event_pid(e: &Event) -> Option<u32> {
    e.process.as_ref().map(|p| p.pid)
}

fn cache() -> EntityCache {
    EntityCache::new(BOOT.to_owned(), 65536)
}

fn observe(c: &mut EntityCache, e: RawExec, clock: &dyn Clock) -> Event {
    c.observe(RawEvent::Exec(e), clock).unwrap()
}

#[test]
fn decode_exec_roundtrip() {
    let e = raw_exec(
        4242,
        1,
        123_456_789,
        tags::AGENT,
        tags::AGENT,
        "/usr/bin/x",
        &["x", "-y"],
    );
    match decode(&bytes_of(&e)).unwrap() {
        RawEvent::Exec(d) => assert_eq!(d, e),
        other => panic!("wrong variant: {other:?}"),
    }
    // Trailing ring-buffer padding is ignored.
    let mut padded = bytes_of(&e);
    padded.extend([0u8; 24]);
    assert!(matches!(decode(&padded), Ok(RawEvent::Exec(_))));

    let mut x: RawExit = zeroed();
    x.hdr = header::<RawExit>(KIND_EXIT, 4242, 1, 1, 0);
    x.exit_code = -9;
    assert!(matches!(decode(&bytes_of(&x)), Ok(RawEvent::Exit(d)) if d == x));

    let mut m: RawPolicyMatch = zeroed();
    m.hdr = header::<RawPolicyMatch>(KIND_POLICY_MATCH, 4242, 1, 1, 0);
    assert!(matches!(decode(&bytes_of(&m)), Ok(RawEvent::PolicyMatch(d)) if d == m));
}

#[test]
fn decode_truncated_is_error() {
    let e = raw_exec(1, 0, 1, 0, 0, "/a", &["a"]);
    let full = bytes_of(&e);
    assert!(matches!(decode(&[]), Err(DecodeError::Truncated)));
    assert!(matches!(decode(&full[..3]), Err(DecodeError::Truncated)));
    assert!(matches!(
        decode(&full[..full.len() - 1]),
        Err(DecodeError::Truncated)
    ));
    // `hdr.len` shorter than the struct is a lie about the record: dropped.
    let mut short_len = e;
    short_len.hdr.len = 16;
    assert!(matches!(
        decode(&bytes_of(&short_len)),
        Err(DecodeError::Truncated)
    ));
    // `hdr.len` past the buffer is truncation too.
    let mut long_len = e;
    long_len.hdr.len = u32::MAX;
    assert!(matches!(
        decode(&bytes_of(&long_len)),
        Err(DecodeError::Truncated)
    ));
}

fn raw_guard(tgid: u32, start_ns: u64, flags: u32, flag: &str) -> RawLaunchGuard {
    let mut g: RawLaunchGuard = zeroed();
    g.hdr = header::<RawLaunchGuard>(
        KIND_LAUNCH_GUARD,
        tgid,
        1,
        start_ns,
        tags::AGENT | tags::AGENT_UNSAFE_LAUNCH,
    );
    g.flags = flags;
    g.exe = InodeKey { dev: 8, ino: 80 };
    put(&mut g.flag, flag);
    g
}

fn raw_self(tgid: u32, start_ns: u64, hook: u32, target: u32, arg: u32) -> RawSelfProtection {
    let mut s: RawSelfProtection = zeroed();
    s.hdr = header::<RawSelfProtection>(KIND_SELF_PROTECTION, tgid, 1, start_ns, tags::AGENT);
    s.hook = hook;
    s.target = target;
    s.arg = arg;
    s
}

#[test]
fn decodes_launch_guard_and_self_protection_kinds() {
    let g = raw_guard(4242, 7, guard_flag::FLAG_FOUND, "--yolo");
    assert!(matches!(decode(&bytes_of(&g)), Ok(RawEvent::LaunchGuard(d)) if d == g));
    let s = raw_self(4242, 7, self_hook::TASK_KILL, 812, 15);
    assert!(matches!(decode(&bytes_of(&s)), Ok(RawEvent::SelfProtection(d)) if d == s));

    // The same rules as every other kind.
    let full = bytes_of(&g);
    assert_eq!(decode(&full[..full.len() - 1]), Err(DecodeError::Truncated));
    let mut short = s;
    short.hdr.len = 16;
    assert_eq!(decode(&bytes_of(&short)), Err(DecodeError::Truncated));
    let mut old = g;
    old.hdr.version = 1;
    assert_eq!(decode(&bytes_of(&old)), Err(DecodeError::Version(1)));
    let unborn = raw_self(4242, 0, self_hook::BPF, 3, 0);
    assert_eq!(decode(&bytes_of(&unborn)), Err(DecodeError::ZeroStart));

    // The self-protection relief grew the record by 8 (`suppressed`,
    // `flags`) without a `RAW_VERSION` bump: a 128-byte record from a
    // program attached before the upgrade is refused by its length, never
    // read with the new tail.
    let mut before = s;
    before.hdr.len = 128;
    assert_eq!(
        decode(&bytes_of(&before)[..128]),
        Err(DecodeError::Truncated)
    );
}

/// Spec §6: the reason of a launch-guard event names every input of the
/// decision.
#[test]
fn launch_guard_reason_names_every_input() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let names = PolicyNames::default();
    let parent = InodeKey { dev: 8, ino: 81 };
    names.publish(
        5,
        GenNames {
            egress_rule_ids: vec![],
            rule_ids: vec![],
            class_ids: vec![],
            paths: [
                (
                    InodeKey { dev: 8, ino: 80 },
                    "/usr/bin/lt-agent".to_string(),
                ),
                (parent, "/usr/bin/cron".to_string()),
            ]
            .into(),
            units: vec!["ci.service".into(), "gitlab-runner.service".into()],
        },
    );
    c.set_policy_names(names);
    let reason = |c: &mut EntityCache, g: RawLaunchGuard| {
        let ev = c.observe(RawEvent::LaunchGuard(g), &*clock).unwrap();
        ev.lineage.unwrap().reason.unwrap()
    };

    let mut g = raw_guard(10, 100, guard_flag::FLAG_FOUND, "--yolo");
    g.policy_gen = 5;
    g.mode = 1;
    g.effective = 1;
    let ev = c.observe(RawEvent::LaunchGuard(g), &*clock).unwrap();
    assert_eq!(ev.event.action, "launch_guard");
    assert_eq!(ev.event.category, vec!["process"]);
    assert_eq!(ev.event.outcome.as_deref(), Some("failure"));
    assert_eq!(ev.rule.unwrap().id, "launch.unsafe-flags");
    assert!(ev.file.is_none());
    assert_eq!(ev.process.unwrap().pid, 10);
    let l = ev.lineage.unwrap();
    assert_eq!(l.object_class.as_deref(), Some("agent-cli"));
    assert_eq!(l.mode, Some(Mode::Enforce));
    assert_eq!(l.effective, Some(Effective::Denied));
    assert_eq!(l.policy_generation, Some(5));
    assert_eq!(l.tags, Some(vec![Tag::Agent, Tag::AgentUnsafeLaunch]));
    assert_eq!(
        l.launch_guard,
        Some(GuardInfo {
            flag: Some("--yolo".into()),
            interactive: false,
            allowed_parent: None,
            allowed_unit: None,
            scan_complete: true,
            argv_source: ArgvSource::Bprm,
        })
    );
    assert_eq!(
        l.reason.as_deref(),
        Some(
            "deny launch of /usr/bin/lt-agent: flag --yolo; no terminal in 16 ancestors; no \
             allowlisted parent; scan complete; argv from bprm; mode enforce"
        )
    );

    // Audit mode, nobody at a terminal: it would have been denied.
    g.mode = 0;
    g.effective = 0;
    let ev = c.observe(RawEvent::LaunchGuard(g), &*clock).unwrap();
    assert_eq!(ev.event.outcome.as_deref(), Some("success"));
    assert_eq!(
        ev.lineage.unwrap().reason.as_deref(),
        Some(
            "would deny launch of /usr/bin/lt-agent: flag --yolo; no terminal in 16 ancestors; \
             no allowlisted parent; scan complete; argv from bprm; mode audit"
        )
    );
    // Enforce mode that did not deny (stale heartbeat) says the same.
    g.mode = 1;
    g.effective = 2;
    assert!(reason(&mut c, g).starts_with("would deny launch of "));

    // Somebody is at a terminal.
    g.flags = guard_flag::FLAG_FOUND | guard_flag::INTERACTIVE;
    g.effective = 0;
    assert_eq!(
        reason(&mut c, g),
        "allow launch of /usr/bin/lt-agent: flag --yolo; interactive; no allowlisted parent; \
         scan complete; argv from bprm; mode enforce"
    );

    // An allowlisted parent, an unfinished scan and the exec-time argv.
    g.mode = 0;
    g.flags = guard_flag::FLAG_FOUND
        | guard_flag::PARENT_ALLOWED
        | guard_flag::SCAN_INCOMPLETE
        | guard_flag::ARGV_FROM_EXEC;
    g.parent_exe = parent;
    let ev = c.observe(RawEvent::LaunchGuard(g), &*clock).unwrap();
    assert_eq!(ev.event.severity, Some(severity::INFORMATIONAL));
    let l = ev.lineage.unwrap();
    assert_eq!(
        l.reason.as_deref(),
        Some(
            "allow launch of /usr/bin/lt-agent: flag --yolo; no terminal in 16 ancestors; \
             parent /usr/bin/cron allowlisted; scan incomplete; argv from exec; mode audit"
        )
    );
    let info = l.launch_guard.unwrap();
    assert_eq!(info.allowed_parent.as_deref(), Some("/usr/bin/cron"));
    // A record that does not decode was not an allow.
    let mut odd = g;
    odd.effective = 99;
    let ev = c.observe(RawEvent::LaunchGuard(odd), &*clock).unwrap();
    assert_eq!(ev.event.severity, Some(severity::MEDIUM));
    assert_eq!(
        (info.scan_complete, info.argv_source),
        (false, ArgvSource::Exec)
    );

    // K2 6(b): the exec'ing task's systemd unit is allowlisted.
    g.flags = guard_flag::FLAG_FOUND | guard_flag::PARENT_UNIT;
    g.parent_exe = InodeKey { dev: 0, ino: 0 };
    g.unit_idx = 1;
    let ev = c.observe(RawEvent::LaunchGuard(g), &*clock).unwrap();
    let l = ev.lineage.unwrap();
    assert_eq!(
        l.reason.as_deref(),
        Some(
            "allow launch of /usr/bin/lt-agent: flag --yolo; no terminal in 16 ancestors; \
             unit gitlab-runner.service allowlisted; scan complete; argv from bprm; mode audit"
        )
    );
    let info = l.launch_guard.unwrap();
    assert_eq!(info.allowed_unit.as_deref(), Some("gitlab-runner.service"));
    assert_eq!(info.allowed_parent, None);
    // An index the generation has no name for.
    g.unit_idx = 9;
    assert!(reason(&mut c, g).contains("; unit #9 allowlisted; "));
    g.parent_exe = parent;

    // No flag was found (the scan stopped early); paths of a generation the
    // daemon has no names for are reported as inode keys.
    g.flags = guard_flag::SCAN_INCOMPLETE;
    g.flag = [0; trueroot_common::FLAG_BUF];
    g.policy_gen = 99;
    let ev = c.observe(RawEvent::LaunchGuard(g), &*clock).unwrap();
    let l = ev.lineage.unwrap();
    assert_eq!(l.launch_guard.unwrap().flag, None);
    assert_eq!(
        l.reason.as_deref(),
        Some(
            "would deny launch of inode 8:80: no flag found; no terminal in 16 ancestors; no \
             allowlisted parent; scan incomplete; argv from bprm; mode audit"
        )
    );

    g.effective = 77;
    assert_eq!(
        reason(&mut c, g),
        "decode problem: unknown effective value 77"
    );
    g.effective = 0;
    g.mode = 7;
    assert_eq!(reason(&mut c, g), "decode problem: unknown mode value 7");
}

#[test]
fn self_protection_reason_names_hook_and_target() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let mut s = raw_self(10, 100, self_hook::TASK_KILL, 812, 15);
    s.effective = 1;
    let ev = c.observe(RawEvent::SelfProtection(s), &*clock).unwrap();
    assert_eq!(ev.event.action, "self_protection");
    assert_eq!(ev.event.category, vec!["process"]);
    assert_eq!(ev.event.outcome.as_deref(), Some("failure"));
    assert_eq!(ev.rule.unwrap().id, "self.protect");
    let l = ev.lineage.unwrap();
    assert_eq!(l.object_class.as_deref(), Some("trueroot.self"));
    assert_eq!(l.mode, Some(Mode::Enforce));
    assert_eq!(l.effective, Some(Effective::Denied));
    assert_eq!(
        l.self_protection,
        Some(SelfProtInfo {
            hook: "task_kill".into(),
            target: "daemon pid 812, signal 15".into(),
            suppressed: 0,
            probe_shaped: false,
            record_only: false,
        })
    );
    assert_eq!(
        l.reason.as_deref(),
        Some(
            "deny task_kill on daemon pid 812, signal 15 by rule self.protect on class \
             trueroot.self; mode enforce"
        )
    );

    for (hook, effective, category, reason) in [
        (
            self_hook::PTRACE,
            0,
            "process",
            "would deny ptrace_access_check on daemon pid 812, ptrace mode 15 by rule \
             self.protect on class trueroot.self; mode enforce",
        ),
        (
            self_hook::BPF_MAP,
            1,
            "configuration",
            "deny bpf_map on bpf id 812, command 15 by rule self.protect on class \
             trueroot.self; mode enforce",
        ),
        (
            self_hook::BPF,
            2,
            "configuration",
            "would deny bpf on bpf id 812, command 15 by rule self.protect on class \
             trueroot.self; mode enforce",
        ),
    ] {
        s.hook = hook;
        s.effective = effective;
        let ev = c.observe(RawEvent::SelfProtection(s), &*clock).unwrap();
        assert_eq!(ev.event.category, vec![category]);
        assert_eq!(ev.lineage.unwrap().reason.as_deref(), Some(reason));
    }

    // Kernel code: a tracing program load (`BPF_PROG_LOAD`, command 5,
    // target the program type), a module or kexec file, a module from
    // memory, an id with no name, and a module autoload request.
    for (hook, target, arg, category, on) in [
        (
            self_hook::BPF,
            2,
            5,
            "configuration",
            "program load of type kprobe",
        ),
        (
            self_hook::BPF,
            29,
            5,
            "configuration",
            "program load of type lsm",
        ),
        (
            self_hook::BPF,
            6,
            5,
            "configuration",
            "program load of type xdp",
        ),
        (
            self_hook::BPF,
            31,
            5,
            "configuration",
            "program load of type syscall",
        ),
        (
            self_hook::BPF,
            99,
            5,
            "configuration",
            "program load of type 99",
        ),
        (
            self_hook::KERNEL_READ_FILE,
            2,
            0,
            "driver",
            "kernel module file",
        ),
        (
            self_hook::KERNEL_READ_FILE,
            3,
            0,
            "driver",
            "kexec image file",
        ),
        (
            self_hook::KERNEL_READ_FILE,
            4,
            0,
            "driver",
            "kexec initramfs file",
        ),
        (
            self_hook::KERNEL_READ_FILE,
            7,
            0,
            "driver",
            "compressed kernel module file",
        ),
        (
            self_hook::KERNEL_LOAD_DATA,
            2,
            0,
            "driver",
            "kernel module from memory",
        ),
        (
            self_hook::KERNEL_LOAD_DATA,
            3,
            0,
            "driver",
            "kexec image from memory",
        ),
        (
            self_hook::KERNEL_LOAD_DATA,
            8,
            0,
            "driver",
            "kernel data id 8 from memory",
        ),
        (
            self_hook::KERNEL_MODULE_REQUEST,
            0,
            0,
            "driver",
            "module autoload",
        ),
    ] {
        s.hook = hook;
        s.target = target;
        s.arg = arg;
        s.effective = 1;
        let ev = c.observe(RawEvent::SelfProtection(s), &*clock).unwrap();
        assert_eq!(ev.event.category, vec![category], "{on}");
        let name = self_hook::NAMES[hook as usize - 1];
        assert_eq!(
            ev.lineage.unwrap().reason,
            Some(format!(
                "deny {name} on {on} by rule self.protect on class trueroot.self; mode enforce"
            ))
        );
    }

    // The pins' bpffs (target: its kernel `s_dev`, MKDEV 0:52 here) and
    // the daemon's own /proc files (target: the daemon's tgid; arg: the
    // `self_proc` name index, with `self_proc::WRITE` for a write open).
    let dev = 52;
    for (hook, target, arg, category, on) in [
        (
            self_hook::SB_UMOUNT,
            dev,
            2,
            "configuration",
            "the pins' bpffs (dev 0:52), umount flags 0x2",
        ),
        (
            self_hook::MOVE_MOUNT,
            dev,
            1,
            "configuration",
            "the pins' bpffs (dev 0:52), mount moved from it",
        ),
        (
            self_hook::MOVE_MOUNT,
            dev,
            2,
            "configuration",
            "the pins' bpffs (dev 0:52), mount moved onto it",
        ),
        (
            self_hook::SB_MOUNT,
            (8 << 20) | 1,
            0x2000,
            "configuration",
            "the pins' bpffs (dev 8:1), mount onto it, flags 0x2000",
        ),
        (
            self_hook::PROC_FILE_OPEN,
            812,
            1,
            "process",
            "daemon pid 812, /proc file environ",
        ),
        (
            self_hook::PROC_FILE_OPEN,
            812,
            4,
            "process",
            "daemon pid 812, /proc file smaps_rollup",
        ),
        (
            self_hook::PROC_FILE_OPEN,
            812,
            0x100,
            "process",
            "daemon pid 812, /proc file opened for write",
        ),
        (
            self_hook::PROC_FILE_OPEN,
            812,
            0x100 | 2,
            "process",
            "daemon pid 812, /proc file maps opened for write",
        ),
        (
            self_hook::PROC_FILE_OPEN,
            812,
            99,
            "process",
            "daemon pid 812, /proc file 99",
        ),
        (
            self_hook::FILE_SEND_SIGIOTASK,
            812,
            19,
            "process",
            "daemon pid 812, signal 19",
        ),
        (
            self_hook::TASK_SETRLIMIT,
            812,
            0,
            "process",
            "daemon pid 812, limit RLIMIT_CPU",
        ),
        (
            self_hook::TASK_SETRLIMIT,
            812,
            16,
            "process",
            "daemon pid 812, limit 16",
        ),
        (
            self_hook::CGROUP_FILE_OPEN,
            812,
            4,
            "process",
            "daemon pid 812, cgroup.freeze of its cgroup opened for write",
        ),
        (
            self_hook::CGROUP_FILE_OPEN,
            812,
            5 | 2 << self_cgroup::LEVEL_SHIFT,
            "process",
            "daemon pid 812, cgroup.kill 2 above its cgroup opened for write",
        ),
        (
            self_hook::CGROUP_FILE_OPEN,
            812,
            0,
            "process",
            "daemon pid 812, a control file of its cgroup opened for write",
        ),
    ] {
        s.hook = hook;
        s.target = target;
        s.arg = arg;
        s.effective = 1;
        let ev = c.observe(RawEvent::SelfProtection(s), &*clock).unwrap();
        assert_eq!(ev.event.category, vec![category], "{on}");
        let name = self_hook::NAMES[hook as usize - 1];
        assert_eq!(
            ev.lineage.unwrap().reason,
            Some(format!(
                "deny {name} on {on} by rule self.protect on class trueroot.self; mode enforce"
            ))
        );
    }

    // A move is seen once it has happened, and refused to nobody.
    s.hook = self_hook::CGROUP_ATTACH_TASK;
    s.arg = 0;
    s.effective = 0;
    let ev = c.observe(RawEvent::SelfProtection(s), &*clock).unwrap();
    assert_eq!(ev.event.severity, Some(severity::HIGH));
    assert_eq!(
        ev.lineage.unwrap().reason.as_deref(),
        Some(
            "recorded cgroup_attach_task on daemon pid 812, moved to another cgroup by rule \
             self.protect on class trueroot.self; a move is never refused"
        )
    );

    s.hook = 99;
    let ev = c.observe(RawEvent::SelfProtection(s), &*clock).unwrap();
    let l = ev.lineage.unwrap();
    assert_eq!(
        l.reason.as_deref(),
        Some("decode problem: unknown hook value 99")
    );
    assert_eq!(l.self_protection.unwrap().hook, "hook-99");
}

/// Self-protection relief (iii-b, iv): a record the kernel emitted after
/// collapsing repeats carries their count, and a probe-shaped program load
/// (at most 8 instructions, no name) is marked; both in
/// `lineage.self_protection` and in the reason. Neither changes a record
/// without them.
#[test]
fn self_protection_renders_suppressed_count_and_probe_shape() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let mut s = raw_self(10, 100, self_hook::PTRACE, 812, 9);
    s.effective = 1;
    s.suppressed = 140;
    let l = c
        .observe(RawEvent::SelfProtection(s), &*clock)
        .unwrap()
        .lineage
        .unwrap();
    assert_eq!(
        l.self_protection,
        Some(SelfProtInfo {
            hook: "ptrace_access_check".into(),
            target: "daemon pid 812, ptrace mode 9".into(),
            suppressed: 140,
            probe_shaped: false,
            record_only: false,
        })
    );
    assert_eq!(
        l.reason.as_deref(),
        Some(
            "deny ptrace_access_check on daemon pid 812, ptrace mode 9 by rule self.protect on \
             class trueroot.self; mode enforce; 140 repeats since the previous record"
        )
    );

    let mut p = raw_self(10, 100, self_hook::BPF, 2, 5);
    p.effective = 1;
    p.flags = self_flag::PROBE_SHAPED;
    let l = c
        .observe(RawEvent::SelfProtection(p), &*clock)
        .unwrap()
        .lineage
        .unwrap();
    assert_eq!(
        l.self_protection,
        Some(SelfProtInfo {
            hook: "bpf".into(),
            target: "program load of type kprobe, probe-shaped".into(),
            suppressed: 0,
            probe_shaped: true,
            record_only: false,
        })
    );
    assert_eq!(
        l.reason.as_deref(),
        Some(
            "deny bpf on program load of type kprobe, probe-shaped by rule self.protect on \
             class trueroot.self; mode enforce"
        )
    );

    // Neither: the record reads as before.
    p.flags = 0;
    let l = c
        .observe(RawEvent::SelfProtection(p), &*clock)
        .unwrap()
        .lineage
        .unwrap();
    let info = l.self_protection.unwrap();
    assert_eq!((info.suppressed, info.probe_shaped), (0, false));
    assert_eq!(
        l.reason.as_deref(),
        Some(
            "deny bpf on program load of type kprobe by rule self.protect on class \
             trueroot.self; mode enforce"
        )
    );
}

/// `plan` replay needs every input of the evaluator: the opener's key is
/// recorded when the kernel read one, and left out when it sent zero.
#[test]
fn policy_match_records_the_opener_key() {
    let clock = FakeClock::at(&Timestamp::now().to_string());
    let mut c = cache();
    let mut m: RawPolicyMatch = zeroed();
    m.hdr = header::<RawPolicyMatch>(KIND_POLICY_MATCH, 10, 1, 100, tags::AGENT);
    m.class_id = 1;
    m.action = 1;
    m.opener = InodeKey { dev: 3, ino: 77 };
    let l = c
        .observe(RawEvent::PolicyMatch(m), &*clock)
        .unwrap()
        .lineage
        .unwrap();
    let o = l.opener.expect("opener recorded");
    assert_eq!((o.device.as_str(), o.inode.as_str()), ("3", "77"));

    m.opener = InodeKey { dev: 0, ino: 0 };
    let l = c
        .observe(RawEvent::PolicyMatch(m), &*clock)
        .unwrap()
        .lineage
        .unwrap();
    assert_eq!(l.opener, None);
}

/// An open by an excepted program is on record as that, and one whose
/// exception was void says so: the denial names a program the policy lists.
#[test]
fn policy_match_says_excepted_and_when_an_exception_was_void() {
    let clock = FakeClock::at(&Timestamp::now().to_string());
    let mut c = cache();
    let mut m: RawPolicyMatch = zeroed();
    m.hdr = header::<RawPolicyMatch>(KIND_POLICY_MATCH, 10, 1, 100, tags::AGENT);
    m.class_id = 1;
    m.policy_gen = 5;
    m.action = 1;
    m.mode = 1;
    m.opener = InodeKey { dev: 3, ino: 77 };
    let names = PolicyNames::default();
    names.publish(
        5,
        GenNames {
            egress_rule_ids: vec![],
            units: vec![],
            rule_ids: vec!["cred.ssh".into()],
            class_ids: vec!["ssh".into()],
            paths: Default::default(),
        },
    );
    c.set_policy_names(names);
    let mut seen = |effective| {
        m.effective = effective;
        let e = c.observe(RawEvent::PolicyMatch(m), &*clock).unwrap();
        (e.event.severity, e.lineage.unwrap())
    };

    let (severity, l) = seen(effective::EXCEPTED);
    assert_eq!(severity, Some(1));
    assert_eq!(l.effective, Some(Effective::Excepted));
    assert_eq!(
        l.reason.as_deref(),
        Some("excepted from rule cred.ssh on class ssh; mode enforce")
    );
    assert!(!l.opener.unwrap().foreign_code);

    // 1 is a denial; the bit says why the exception did not hold.
    let (severity, l) = seen(1 | effective::EXCEPTION_VOID);
    assert_eq!(severity, Some(73));
    assert_eq!(l.effective, Some(Effective::Denied));
    assert_eq!(
        l.reason.as_deref(),
        Some(
            "deny by rule cred.ssh on class ssh; mode enforce; its exception is void: \
             the process mapped code from a file that not only root can write, changed its exe, \
             or was not seen starting"
        )
    );
    assert!(l.opener.unwrap().foreign_code);
}

/// W1: every kernel `policy_match` names its hook, and one from a hook that
/// has a name also carries the directory the name is in.
#[test]
fn policy_match_names_hook_and_parent_directory() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let names = PolicyNames::default();
    let dir = InodeKey { dev: 3, ino: 40 };
    names.publish(
        5,
        GenNames {
            egress_rule_ids: vec![],
            units: vec![],
            rule_ids: vec!["persist.user-units.agent".into()],
            class_ids: vec!["persist.user-units".into()],
            paths: [
                (dir, "/home/u/.config/systemd/user".to_string()),
                (InodeKey { dev: 3, ino: 41 }, "/home/u/.bashrc".to_string()),
            ]
            .into(),
        },
    );
    c.set_policy_names(names);
    let mut m: RawPolicyMatch = zeroed();
    m.hdr = header::<RawPolicyMatch>(KIND_POLICY_MATCH, 10, 1, 100, tags::AGENT);
    m.class_id = 1;
    m.action = 1;
    m.mode = 1;
    m.effective = 1;
    m.policy_gen = 5;
    m.hook = hook_bit::INODE_CREATE;
    m.parent = dir;
    put(&mut m.path, "evil.service");
    let ev = c.observe(RawEvent::PolicyMatch(m), &*clock).unwrap();
    let file = ev.file.unwrap();
    assert_eq!(
        file.directory.as_deref(),
        Some("/home/u/.config/systemd/user")
    );
    // The file does not exist yet, so compile had no path for it.
    assert_eq!(file.path, "/home/u/.config/systemd/user/evil.service");
    let l = ev.lineage.unwrap();
    assert_eq!(l.hook.as_deref(), Some("inode_create"));
    // The reason sentence is the Phase 1 one.
    assert_eq!(
        l.reason.as_deref(),
        Some("deny by rule persist.user-units.agent on class persist.user-units; mode enforce")
    );

    // A file compile knew keeps its own path.
    m.hook = hook_bit::INODE_UNLINK;
    m.object = InodeKey { dev: 3, ino: 41 };
    m.parent = InodeKey { dev: 3, ino: 99 };
    let ev = c.observe(RawEvent::PolicyMatch(m), &*clock).unwrap();
    let file = ev.file.unwrap();
    assert_eq!(file.path, "/home/u/.bashrc");
    // A directory the names do not cover is left out, not guessed.
    assert_eq!(file.directory, None);
    assert_eq!(ev.lineage.unwrap().hook.as_deref(), Some("inode_unlink"));

    // 0 is what a Phase 1 program wrote: `file_open`, no directory.
    m.hook = 0;
    m.parent = InodeKey { dev: 0, ino: 0 };
    let ev = c.observe(RawEvent::PolicyMatch(m), &*clock).unwrap();
    assert_eq!(ev.file.unwrap().directory, None);
    assert_eq!(ev.lineage.unwrap().hook.as_deref(), Some("file_open"));

    // Two bits are not a hook.
    m.hook = 3;
    let l = c
        .observe(RawEvent::PolicyMatch(m), &*clock)
        .unwrap()
        .lineage
        .unwrap();
    assert_eq!(l.hook, None);
    assert_eq!(
        l.reason.as_deref(),
        Some("decode problem: unknown hook value 3")
    );
}

/// The record of a file guarded by name in any directory: `dirs` as the
/// kernel writes them, nearest first.
fn raw_repo_file(name: &str, dirs: &[&[u8]], info: u32) -> RawPolicyMatch {
    let mut m: RawPolicyMatch = zeroed();
    m.hdr = header::<RawPolicyMatch>(KIND_POLICY_MATCH, 10, 1, 100, tags::AGENT);
    m.class_id = 1;
    m.action = 1;
    m.hook = hook_bit::FILE_WRITE;
    m.object = InodeKey { dev: 3, ino: 50 };
    m.parent = InodeKey { dev: 3, ino: 51 };
    put(&mut m.path, name);
    let joined: Vec<u8> = dirs.iter().flat_map(|d| [d, &[0u8][..]].concat()).collect();
    m.dirs[..joined.len()].copy_from_slice(&joined);
    m.dir_info = dirs.len() as u32 | info;
    m
}

/// A record whose file and directory no compiled path names says where the
/// file is on its filesystem, and whether that is all of the path.
#[test]
fn policy_match_by_bare_name_says_where_the_file_is() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let mut fs_directory = |m| {
        let ev = c.observe(RawEvent::PolicyMatch(m), &*clock).unwrap();
        let file = ev.file.unwrap();
        // Neither ECS field takes a path that is not known to be absolute.
        assert_eq!(file.path, "pre-commit");
        assert_eq!(file.directory, None);
        ev.lineage.unwrap().fs_directory
    };
    let at = |path: &str, truncated| {
        Some(FsDirectory {
            path: path.into(),
            truncated,
        })
    };
    let api: &[&[u8]] = &[b"hooks", b".git", b"api", b"src"];
    assert_eq!(
        fs_directory(raw_repo_file("pre-commit", api, dirs::ROOT)),
        at("src/api/.git/hooks", false)
    );
    // The walk ended below the root: at its bound, or at a failed read.
    assert_eq!(
        fs_directory(raw_repo_file("pre-commit", api, 0)),
        at("src/api/.git/hooks", true)
    );
    // Directly in the root of a filesystem, such as a mounted repository.
    assert_eq!(
        fs_directory(raw_repo_file("pre-commit", &[], dirs::ROOT)),
        at(".", false)
    );
    // Nothing could be read, or the program is from before the field.
    assert_eq!(fs_directory(raw_repo_file("pre-commit", &[], 0)), None);
    // The process chose these bytes. They are kept as they are, but for what
    // is not UTF-8; the writers of each feed escape them.
    assert_eq!(
        fs_directory(raw_repo_file(
            "pre-commit",
            &[b"hooks", b".git", b"a\x1b]0;x\n\xff"],
            dirs::ROOT
        )),
        at("a\x1b]0;x\n\u{fffd}/.git/hooks", false)
    );
    // The longest names the buffer takes, whole.
    let long = [b'd'; 255];
    let m = raw_repo_file("pre-commit", &[&long, &long], 0);
    let d = "d".repeat(255);
    assert_eq!(fs_directory(m), at(&format!("{d}/{d}"), true));
    // More names claimed than the buffer holds: what is there, not "all".
    let mut m = raw_repo_file("pre-commit", &[b"hooks"], dirs::ROOT);
    m.dir_info = 200 | dirs::ROOT;
    assert_eq!(fs_directory(m), at("hooks", true));
}

/// A file opened by handle whose name the kernel does not know: its dentry
/// is called "/" and is its own parent. The record says so, rather than
/// name the root directory.
#[test]
fn policy_match_on_a_file_without_a_place_says_so() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut m = raw_repo_file("/", &[], dirs::ROOT);
    m.policy_gen = 5;
    m.class_id = trueroot_common::CLASS_UNPLACED;
    m.rule_idx = 0;
    m.parent = m.object;
    let ino = m.object.ino.to_string();
    let mut c = cache();
    let names = PolicyNames::default();
    names.publish(
        5,
        GenNames {
            rule_ids: vec!["unplaced.file".into()],
            ..GenNames::default()
        },
    );
    c.set_policy_names(names);
    let ev = c.observe(RawEvent::PolicyMatch(m), &*clock).unwrap();
    let file = ev.file.unwrap();
    assert_eq!(file.path, format!("unplaced:[{ino}]"));
    assert_eq!((file.inode, file.directory), (Some(ino), None));
    let l = ev.lineage.unwrap();
    assert_eq!(l.object_class.as_deref(), Some("trueroot.unplaced"));
    assert_eq!(l.fs_directory, None);
    let reason = l.reason.unwrap();
    assert!(
        reason.contains("by rule unplaced.file on class trueroot.unplaced")
            && reason.ends_with("; the file was reached by handle, so its path is not known"),
        "{reason}"
    );
}

/// The kernel sends the directory names with every policy match. Where a
/// compiled path names the file or its directory, `file.path` is a full path
/// and says where the file is, so they are left out.
#[test]
fn policy_match_with_a_full_path_has_no_fs_directory() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut m = raw_repo_file("pre-commit", &[b"hooks", b".git", b"api"], dirs::ROOT);
    m.policy_gen = 5;
    let full = "/srv/api/.git/hooks/pre-commit";
    for (key, path) in [(m.object, full), (m.parent, "/srv/api/.git/hooks")] {
        let mut c = cache();
        let names = PolicyNames::default();
        names.publish(
            5,
            GenNames {
                egress_rule_ids: vec![],
                units: vec![],
                rule_ids: vec!["r".into()],
                class_ids: vec!["c".into()],
                paths: [(key, path.to_string())].into(),
            },
        );
        c.set_policy_names(names);
        let ev = c.observe(RawEvent::PolicyMatch(m), &*clock).unwrap();
        assert_eq!(ev.file.unwrap().path, full);
        assert_eq!(ev.lineage.unwrap().fs_directory, None, "{path}");
    }
}

/// `dirs` was appended without a `RAW_VERSION` bump: no release has had
/// version 5. A record of the length before it, from a program still
/// attached across an upgrade, keeps its alert and has no directory.
#[test]
fn policy_match_from_before_the_directories_still_decodes() {
    const OLD: usize = 448;
    for version in [3, 4, 5] {
        let mut old = raw_repo_file("pre-commit", &[], 0);
        old.hdr.version = version;
        old.hdr.len = OLD as u32;
        // What follows an old record in its slot is not a directory.
        let mut bytes = bytes_of(&old)[..OLD].to_vec();
        assert_eq!(decode(&bytes), Ok(RawEvent::PolicyMatch(old)), "{version}");
        bytes.resize(OLD + 8, b'x');
        assert_eq!(decode(&bytes), Ok(RawEvent::PolicyMatch(old)), "{version}");
        assert_eq!(decode(&bytes[..OLD - 1]), Err(DecodeError::Truncated));
    }
    // Any other length is neither layout.
    for len in [OLD - 1, OLD + 1, size_of::<RawPolicyMatch>() - 1] {
        let mut cut = raw_repo_file("pre-commit", &[], 0);
        cut.hdr.len = len as u32;
        assert_eq!(decode(&bytes_of(&cut)), Err(DecodeError::Truncated));
    }
}

#[test]
fn decode_unknown_kind_is_error() {
    let mut e = raw_exec(1, 0, 1, 0, 0, "/a", &["a"]);
    e.hdr.kind = 99;
    assert!(matches!(
        decode(&bytes_of(&e)),
        Err(DecodeError::UnknownKind(99))
    ));
    let mut v = raw_exec(1, 0, 1, 0, 0, "/a", &["a"]);
    v.hdr.version = 7;
    assert!(matches!(
        decode(&bytes_of(&v)),
        Err(DecodeError::Version(7))
    ));
}

/// An unguarded lineage's action is recorded, never refused: the event says
/// so, in audit mode, and does not read as a denial or a would-be one.
#[test]
fn record_only_self_protection_reads_as_a_record_not_a_denial() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    for (hook, target, arg, category, sev, words) in [
        (
            self_hook::TASK_KILL,
            812,
            19,
            "process",
            47,
            "task_kill on daemon pid 812, signal 19",
        ),
        (
            self_hook::BPF,
            2,
            5,
            "configuration",
            21,
            "bpf on program load of type kprobe",
        ),
        (
            self_hook::KERNEL_READ_FILE,
            2,
            0,
            "driver",
            21,
            "kernel_read_file on kernel module file",
        ),
        (
            self_hook::KERNEL_LOAD_DATA,
            3,
            0,
            "driver",
            21,
            "kernel_load_data on kexec image from memory",
        ),
    ] {
        let mut s = raw_self(10, 100, hook, target, arg);
        s.hdr.lineage.tags = 0;
        s.flags = self_flag::RECORD_ONLY;
        s.suppressed = 3;
        let ev = c.observe(RawEvent::SelfProtection(s), &*clock).unwrap();
        assert_eq!(ev.event.action, "self_protection", "{words}");
        assert_eq!(ev.event.kind, "alert", "{words}");
        assert_eq!(ev.event.category, vec![category], "{words}");
        assert_eq!(ev.event.types, vec!["info"], "{words}");
        assert_eq!(ev.event.severity, Some(sev), "{words}");
        let l = ev.lineage.unwrap();
        assert_eq!(l.mode, Some(Mode::Audit), "{words}");
        assert_eq!(l.effective, Some(Effective::Audit), "{words}");
        let info = l.self_protection.unwrap();
        assert!(info.record_only, "{words}");
        assert_eq!(info.suppressed, 3, "{words}");
        assert_eq!(
            l.reason.unwrap(),
            format!(
                "recorded {words} by rule self.protect on class trueroot.self; no guarded tag, \
                 never refused; 3 repeats since the previous record"
            )
        );
    }
}

const OWN_EXE: InodeKey = InodeKey { dev: 7, ino: 500 };

/// The severity of the record of an untagged process sending the daemon
/// `sig`.
fn kill_severity(c: &mut EntityCache, tgid: u32, sig: u32) -> Option<u32> {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut s = raw_self(tgid, 100, self_hook::TASK_KILL, 812, sig);
    s.hdr.lineage.tags = 0;
    s.flags = self_flag::RECORD_ONLY;
    let ev = c.observe(RawEvent::SelfProtection(s), &*clock).unwrap();
    ev.event.severity
}

/// A cache that knows its own executable and has seen `tgid` run `argv` from
/// `exe`, always under the path the watchdog has.
fn cache_with(tgid: u32, exe: InodeKey, argv: &[&str]) -> EntityCache {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    c.set_own_exe(Some(OWN_EXE));
    let mut e = raw_exec(tgid, 1, 100, 0, 0, "/usr/local/bin/trueroot", argv);
    e.exe = exe;
    observe(&mut c, e, &*clock);
    c
}

/// Untagged, a signal that ends or freezes the daemon is medium; one that
/// does neither (a reload, a liveness check, a resume) is low.
#[test]
fn a_signal_that_stops_the_daemon_is_medium() {
    let mut c = cache();
    let harmless = [0, 1, 13, 17, 18, 23, 28];
    for sig in 0..=64 {
        let want = if harmless.contains(&sig) { 21 } else { 47 };
        assert_eq!(kill_severity(&mut c, 10, sig), Some(want), "signal {sig}");
    }
}

/// systemd stopping the unit is PID 1 of the host. The record's pids are the
/// initial namespace's, so a container's init has some other one there,
/// whatever it is called.
#[test]
fn only_the_hosts_pid_1_may_stop_the_daemon_at_low() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    for tgid in [1, 4242] {
        let init = "/usr/lib/systemd/systemd";
        let e = raw_exec(tgid, 0, 100, 0, 0, init, &["/sbin/init"]);
        observe(&mut c, e, &*clock);
    }
    for sig in [9, 15, 19] {
        assert_eq!(kill_severity(&mut c, 1, sig), Some(21), "signal {sig}");
        assert_eq!(kill_severity(&mut c, 4242, sig), Some(47), "signal {sig}");
    }
    // Any thread of PID 1: the process id counts, not the thread's.
    let mut s = raw_self(1, 100, self_hook::TASK_KILL, 812, 9);
    s.hdr.pid = 77;
    s.hdr.lineage.tags = 0;
    s.flags = self_flag::RECORD_ONLY;
    let ev = c.observe(RawEvent::SelfProtection(s), &*clock).unwrap();
    assert_eq!(ev.event.severity, Some(21));
}

/// The watchdog is the daemon's own executable, by inode, run as `watchdog`:
/// not a file with its path, and not another subcommand.
#[test]
fn only_the_real_watchdog_may_stop_the_daemon_at_low() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let argv = ["/usr/local/bin/trueroot", "watchdog", "--once"];
    let mut c = cache_with(10, OWN_EXE, &argv);
    assert_eq!(kill_severity(&mut c, 10, 9), Some(21));
    // A process it forked, which has run nothing of its own.
    let mut f: RawFork = zeroed();
    f.hdr = header::<RawFork>(KIND_FORK, 11, 10, 100, 0);
    c.fork(&f);
    assert_eq!(kill_severity(&mut c, 11, 9), Some(47));
    // The same process after it ran something else.
    let e = raw_exec(10, 1, 100, 0, 0, "/bin/kill", &["watchdog", "watchdog"]);
    observe(&mut c, e, &*clock);
    assert_eq!(kill_severity(&mut c, 10, 9), Some(47));

    // A copy on the same device, and one with the same inode number on
    // another.
    for copy in [InodeKey { dev: 7, ino: 501 }, InodeKey { dev: 8, ino: 500 }] {
        let mut c = cache_with(10, copy, &argv);
        assert_eq!(kill_severity(&mut c, 10, 9), Some(47), "{copy:?}");
    }
    for argv in [
        &["trueroot", "scan-worker"][..],
        &["trueroot", "scan-worker", "watchdog"],
        &["trueroot", "watchdog-x"],
        &["watchdog"],
        &[],
    ] {
        let mut c = cache_with(10, OWN_EXE, argv);
        assert_eq!(kill_severity(&mut c, 10, 9), Some(47), "{argv:?}");
    }
    // One that ran before the daemon started: its exec was not seen.
    let mut c = seeded_cache();
    c.set_own_exe(Some(OWN_EXE));
    let mut s = raw_self(200, 20 * SEED_NPT, self_hook::TASK_KILL, 812, 9);
    s.hdr.lineage.tags = 0;
    s.flags = self_flag::RECORD_ONLY;
    let ev = c.observe(RawEvent::SelfProtection(s), &*clock).unwrap();
    assert_eq!(ev.event.severity, Some(47), "seeded");
    // The daemon could not read its own key: nothing passes for it.
    let mut c = cache_with(10, InodeKey { dev: 0, ino: 0 }, &argv);
    c.set_own_exe(None);
    assert_eq!(kill_severity(&mut c, 10, 9), Some(47));
}

/// A tagged sender's record is high, as before, whoever it is.
#[test]
fn a_tagged_signal_to_the_daemon_stays_high() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache_with(10, OWN_EXE, &["trueroot", "watchdog"]);
    for (tgid, effective) in [(1, 1), (10, 1), (10, 0), (12, 1), (12, 0), (12, 2)] {
        for sig in [1, 9, 15, 19] {
            let mut s = raw_self(tgid, 100, self_hook::TASK_KILL, 812, sig);
            s.effective = effective;
            let ev = c.observe(RawEvent::SelfProtection(s), &*clock).unwrap();
            assert_eq!(ev.event.severity, Some(73), "{tgid} {effective} {sig}");
        }
    }
}

/// Web-runtime slice 4 bumped `RAW_VERSION` to 3. A record from a slice 3
/// program still attached (version 2, its 96-byte header, 1168-byte exec)
/// is refused by its version, never read with the new header's layout.
#[test]
fn version_2_records_are_refused() {
    assert_eq!(RAW_VERSION, 5);
    let mut old = raw_exec(1, 0, 1, 0, 0, "/a", &["a"]);
    old.hdr.version = 2;
    old.hdr.len = 1168;
    let bytes = bytes_of(&old);
    assert!(matches!(
        decode(&bytes[..1168]),
        Err(DecodeError::Version(2))
    ));
    let counters = DecodeCounters::default();
    assert!(decode_counted(&bytes[..1168], &counters).is_none());
    assert_eq!(counters.snapshot().version, 1);
}

/// EDR item 4 bumped `RAW_VERSION` to 4 to put the ring sequence in the
/// header's spare word; the layout did not change. A version 3 record (a
/// program from before the bump still attached across an upgrade) still
/// decodes, and carries no sequence; one from a later program is refused.
#[test]
fn version_3_records_still_decode_without_a_sequence() {
    use trueroot::decode::seq_of;
    let mut v3 = raw_exec(1, 0, 1, 0, 0, "/a", &["a"]);
    v3.hdr.version = 3;
    v3.hdr.seq = trueroot_common::seq::pack(2, 9);
    let bytes = bytes_of(&v3);
    assert!(matches!(decode(&bytes), Ok(RawEvent::Exec(_))));
    assert_eq!(seq_of(&bytes), None);
    let mut v4 = v3;
    v4.hdr.version = 4;
    assert_eq!(
        seq_of(&bytes_of(&v4)),
        Some(trueroot_common::seq::pack(2, 9))
    );
    let mut v6 = v3;
    v6.hdr.version = 6;
    assert!(matches!(
        decode(&bytes_of(&v6)),
        Err(DecodeError::Version(6))
    ));
}

/// Version 5 appended the login to the exec record. A program from before
/// it, still attached across an upgrade, writes the first 1184 bytes: the
/// exec is kept, with no login. It must not read as uid 0, root's.
#[test]
fn version_3_and_4_execs_decode_without_a_login() {
    const OLD: usize = 1184;
    for version in [3, 4] {
        let mut old = raw_exec(1, 0, 1, 0, 0, "/a", &["a", "b"]);
        old.hdr.version = version;
        old.hdr.len = OLD as u32;
        let bytes = bytes_of(&old);
        let Ok(RawEvent::Exec(got)) = decode(&bytes[..OLD]) else {
            panic!("version {version}: {:?}", decode(&bytes[..OLD]));
        };
        assert_eq!(got, old, "version {version}");
        let ev = observe(&mut cache(), got, &*FakeClock::at("2026-11-24T12:00:00Z"));
        assert_eq!(ev.user.unwrap().audit, None, "version {version}");
        // What follows an old record in its slot is not a login.
        let mut padded = bytes[..OLD].to_vec();
        padded.resize(OLD + 8, 0);
        let Ok(RawEvent::Exec(got)) = decode(&padded) else {
            panic!("version {version}, padded");
        };
        assert_eq!((got.loginuid, got.sessionid), (AUDIT_UNSET, AUDIT_UNSET));
        assert_eq!(decode(&bytes[..OLD - 1]), Err(DecodeError::Truncated));
    }
    // A current record of the old length is cut, not old.
    let mut cut = raw_exec(1, 0, 1, 0, 0, "/a", &["a"]);
    cut.hdr.len = OLD as u32;
    assert_eq!(decode(&bytes_of(&cut)[..OLD]), Err(DecodeError::Truncated));
}

/// A root shell from `sudo -i` still names who logged in. No login at all
/// (a service) is absent; root's own login is uid 0, not absent.
#[test]
fn an_exec_names_the_login_user() {
    let exec = |loginuid, sessionid| {
        let mut e = raw_exec(1, 0, 1, 0, 0, "/bin/id", &["id"]);
        e.hdr.uid = 0;
        e.loginuid = loginuid;
        e.sessionid = sessionid;
        let user = observe(&mut cache(), e, &*FakeClock::at("2026-11-24T12:00:00Z"))
            .user
            .unwrap();
        (user.id, user.audit.map(|a| (a.id, a.session_id)))
    };
    let root = |audit: Option<(&str, Option<&str>)>| {
        (
            "0".to_string(),
            audit.map(|(id, s)| (id.to_string(), s.map(str::to_string))),
        )
    };
    assert_eq!(exec(1000, 7), root(Some(("1000", Some("7")))));
    assert_eq!(exec(0, 1), root(Some(("0", Some("1")))));
    assert_eq!(exec(1000, AUDIT_UNSET), root(Some(("1000", None))));
    assert_eq!(exec(AUDIT_UNSET, AUDIT_UNSET), root(None));
}

#[test]
fn decode_failures_are_counted_not_fatal() {
    let counters = DecodeCounters::default();
    let good = bytes_of(&raw_exec(1, 0, 1, 0, 0, "/a", &["a"]));
    let mut unk = raw_exec(1, 0, 1, 0, 0, "/a", &["a"]);
    unk.hdr.kind = 0xffff;
    let mut ver = raw_exec(1, 0, 1, 0, 0, "/a", &["a"]);
    ver.hdr.version = RAW_VERSION + 1;
    assert!(decode_counted(&good, &counters).is_some());
    assert!(decode_counted(&good[..10], &counters).is_none());
    assert!(decode_counted(&[], &counters).is_none());
    assert!(decode_counted(&bytes_of(&unk), &counters).is_none());
    assert!(decode_counted(&bytes_of(&ver), &counters).is_none());
    let s = counters.snapshot();
    assert_eq!((s.truncated, s.unknown_kind, s.version), (2, 1, 1));
}

#[test]
fn entity_id_format() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let ev = observe(
        &mut c,
        raw_exec(4242, 1, 123_456_789, 0, 0, "/bin/true", &["true"]),
        &*clock,
    );
    assert_eq!(
        ev.process.unwrap().entity_id.to_string(),
        "1a2b3c4d-4242-123456789"
    );
}

#[test]
fn chain_three_levels_root_first() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let a = observe(
        &mut c,
        raw_exec(10, 1, 100, 0, 0, "/bin/a", &["a"]),
        &*clock,
    );
    let b = observe(
        &mut c,
        raw_exec(20, 10, 200, 0, 0, "/bin/b", &["b"]),
        &*clock,
    );
    let d = observe(
        &mut c,
        raw_exec(30, 20, 300, 0, 0, "/bin/c", &["c"]),
        &*clock,
    );
    let ids = |e: &Event| e.process.as_ref().unwrap().entity_id.clone();
    let want = vec![ids(&a), ids(&b), ids(&d)];
    assert_eq!(d.lineage.as_ref().unwrap().chain, want);
    assert_eq!(c.chain(&ids(&d)), want);
    assert_eq!(c.chain(&ids(&a)), vec![ids(&a)]);
    assert_eq!(d.process.unwrap().parent.unwrap().entity_id, ids(&b));
}

#[test]
fn chain_is_bounded_to_64_hops() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let mut last = None;
    for i in 0..100u32 {
        last = Some(observe(
            &mut c,
            raw_exec(100 + i, 99 + i, 1000 + i as u64, 0, 0, "/bin/x", &["x"]),
            &*clock,
        ));
    }
    assert_eq!(last.unwrap().lineage.unwrap().chain.len(), 64);
}

#[test]
fn tag_origin_is_nearest_adding_ancestor() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let mut names = HashMap::new();
    names.insert(1u32, "claude".to_owned());
    c.set_catalogue_names(names);
    // grandparent adds AGENT
    let g = observe(
        &mut c,
        raw_exec(10, 1, 100, tags::AGENT, tags::AGENT, "/bin/g", &["g"]),
        &*clock,
    );
    // parent inherits AGENT, adds PKG_INSTALL
    let p = observe(
        &mut c,
        raw_exec(
            20,
            10,
            200,
            tags::AGENT | tags::PKG_INSTALL,
            tags::PKG_INSTALL,
            "/bin/p",
            &["p"],
        ),
        &*clock,
    );
    // child adds nothing
    let ch = observe(
        &mut c,
        raw_exec(
            30,
            20,
            300,
            tags::AGENT | tags::PKG_INSTALL,
            0,
            "/bin/c",
            &["c"],
        ),
        &*clock,
    );
    let ent = |e: &Event| e.process.as_ref().unwrap().entity_id.clone();
    let l = ch.lineage.unwrap();
    assert_eq!(l.tags, Some(vec![Tag::Agent, Tag::PkgInstall]));
    let origin = |t: Tag| l.tag_origin.iter().find(|o| o.tag == t).unwrap().clone();
    assert_eq!(origin(Tag::Agent).entity, ent(&g));
    assert_eq!(origin(Tag::Agent).match_kind, MatchKind::Exe);
    assert_eq!(origin(Tag::Agent).catalogue_id.as_deref(), Some("claude"));
    assert_eq!(origin(Tag::PkgInstall).entity, ent(&p));
    // An exec that adds the tag names itself.
    let own = p.lineage.clone().unwrap();
    let own_agent = own.tag_origin.iter().find(|o| o.tag == Tag::Agent).unwrap();
    assert_eq!(own_agent.entity, ent(&g));
    let own_pkg = own
        .tag_origin
        .iter()
        .find(|o| o.tag == Tag::PkgInstall)
        .unwrap();
    assert_eq!(own_pkg.entity, ent(&p));
}

fn seed_record(tgid: u32, start_ticks: u64, tag_bits: u32, origin: (u32, u64)) -> SeedRecord {
    SeedRecord {
        tgid,
        start_ticks,
        lineage: TaskLineage {
            tags: tag_bits,
            ..zeroed()
        },
        catalogue_id: 0,
        origins: vec![SeedOrigin {
            tag: tag_bits,
            tgid: origin.0,
            start_ticks: origin.1,
            catalogue_id: 1,
        }],
    }
}

/// A process seeded before the programs attached execs: its inherited tag
/// has no exec-time origin, so it is reported as `Seed`, naming the seeded
/// process (itself, here: an exec in place keeps the entity).
#[test]
fn seeded_tags_get_a_seed_origin() {
    const NPT: u64 = 10_000_000;
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    c.add_seeded(vec![seed_record(40, 50, tags::AGENT, (40, 50))], NPT);
    // start_ns 500_000_123 is tick 50 (10 ms ticks).
    let e = observe(
        &mut c,
        raw_exec(40, 1, 500_000_123, tags::AGENT, 0, "/bin/true", &["true"]),
        &*clock,
    );
    let me = e.process.unwrap().entity_id;
    let o = &e.lineage.unwrap().tag_origin;
    assert_eq!(o.len(), 1, "{o:?}");
    assert_eq!(o[0].match_kind, MatchKind::Seed);
    assert_eq!(o[0].entity, me);

    // A child forked by a seeded process after attach (never seeded
    // itself) names the seeded origin too, with tick precision.
    c.add_seeded(vec![seed_record(60, 70, tags::AGENT, (55, 65))], NPT);
    let e = observe(
        &mut c,
        raw_exec(
            61,
            60,
            800_000_000,
            tags::AGENT,
            0,
            "/bin/sleep",
            &["sleep"],
        ),
        &*clock,
    );
    let o = &e.lineage.unwrap().tag_origin;
    assert_eq!(o.len(), 1, "{o:?}");
    assert_eq!(o[0].match_kind, MatchKind::Seed);
    assert_eq!(o[0].entity, EntityId::new(BOOT, 55, 65 * NPT));

    // A pid whose start time does not match the seed record is not it.
    c.add_seeded(vec![seed_record(80, 90, tags::AGENT, (80, 90))], NPT);
    let e = observe(
        &mut c,
        raw_exec(80, 1, 5_000_000_000, tags::AGENT, 0, "/bin/true", &["true"]),
        &*clock,
    );
    assert!(e.lineage.unwrap().tag_origin.is_empty());
}

#[test]
fn child_tags_origin_names_the_catalogued_parent() {
    // lt-npm (catalogue id 1, tags empty) hands PKG_INSTALL to its child.
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let mut npm = raw_exec(10, 1, 100, 0, 0, "/bin/npm", &["npm"]);
    npm.catalogue_id = 1;
    npm.match_kind = match_kind::EXE;
    npm.hdr.lineage.child_tags = tags::PKG_INSTALL;
    let n = observe(&mut c, npm, &*clock);
    let ch = observe(
        &mut c,
        raw_exec(20, 10, 200, tags::PKG_INSTALL, 0, "/bin/sh", &["sh"]),
        &*clock,
    );
    let o = &ch.lineage.unwrap().tag_origin;
    assert_eq!(o.len(), 1);
    assert_eq!(o[0].entity, n.process.unwrap().entity_id);
    assert_eq!(o[0].match_kind, MatchKind::ChildTags);
}

#[test]
fn relative_path_is_resolved_via_cwd_or_marked() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    c.set_cwd_resolver(Box::new(|pid, _| (pid == 10).then(|| "/work/dir".into())));
    let ok = observe(
        &mut c,
        raw_exec(10, 1, 1, 0, 0, "./run.sh", &["run.sh"]),
        &*clock,
    );
    assert_eq!(ok.process.as_ref().unwrap().executable, "/work/dir/run.sh");
    assert!(!ok.lineage.unwrap().path_relative);
    let bad = observe(
        &mut c,
        raw_exec(11, 1, 2, 0, 0, "run.sh", &["run.sh"]),
        &*clock,
    );
    assert_eq!(bad.process.as_ref().unwrap().executable, "run.sh");
    assert!(bad.lineage.unwrap().path_relative);
    let abs = observe(
        &mut c,
        raw_exec(12, 1, 3, 0, 0, "/bin/ls", &["ls"]),
        &*clock,
    );
    assert!(!abs.lineage.unwrap().path_relative);
}

#[test]
fn hostile_fields_never_panic() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    // argc larger than the args buffer holds, no NULs, non-UTF-8 path.
    let mut e = raw_exec(10, 1, 1, 0xffff_ffff, 0xffff_ffff, "/x", &["x"]);
    e.argc = u32::MAX;
    e.args = [0xff; 512];
    e.path = [0xfe; 256];
    e.hdr.lineage.agent_session.root_tgid = 5;
    let ev = observe(&mut c, e, &*clock);
    assert!(ev.process.unwrap().args.len() <= 512);
    // Exit and policy match for an entity the cache never saw.
    let mut x: RawExit = zeroed();
    x.hdr = header::<RawExit>(KIND_EXIT, 999, 1, 5, 0);
    c.observe(RawEvent::Exit(x), &*clock).unwrap();
    let mut m: RawPolicyMatch = zeroed();
    m.hdr = header::<RawPolicyMatch>(KIND_POLICY_MATCH, 998, 1, 5, 0);
    m.effective = 77;
    m.rule_idx = 123;
    m.class_id = 456;
    let ev = c.observe(RawEvent::PolicyMatch(m), &*clock).unwrap();
    assert!(ev.rule.is_some());
}

/// W6: the forward feed's allow test agrees with the reason formatter for
/// every decision the formatter writes.
#[test]
fn allow_helper_agrees_with_formatter() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let names = PolicyNames::default();
    names.publish(
        5,
        GenNames {
            egress_rule_ids: vec![],
            units: vec![],
            rule_ids: vec!["audit.canary".into()],
            class_ids: vec!["trueroot-canary".into()],
            paths: Default::default(),
        },
    );
    c.set_policy_names(names);
    observe(
        &mut c,
        raw_exec(10, 1, 100, tags::AGENT, tags::AGENT, "/bin/a", &["a"]),
        &*clock,
    );
    let mut m: RawPolicyMatch = zeroed();
    m.hdr = header::<RawPolicyMatch>(KIND_POLICY_MATCH, 10, 1, 100, tags::AGENT);
    m.class_id = 1;
    m.policy_gen = 5;
    put(&mut m.path, "canary");
    // (action, mode, effective) → is an allow
    let cases = [
        (trueroot_common::action::ALLOW, 0, 0, true),
        (1, 1, 1, false), // enforce deny
        (1, 0, 0, false), // audit
        (1, 0, 2, false), // audit, stale heartbeat
        (1, 1, 4, false), // excepted
    ];
    for (action, mode, effective, allow) in cases {
        m.action = action;
        m.mode = mode;
        m.effective = effective;
        let reason = c
            .observe(RawEvent::PolicyMatch(m), &*clock)
            .unwrap()
            .lineage
            .unwrap()
            .reason
            .unwrap();
        assert_eq!(
            trueroot::entity::policy_match_is_allow(&reason),
            allow,
            "{reason}"
        );
    }
}

#[test]
fn exit_and_policy_match_become_events() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let names = PolicyNames::default();
    names.publish(
        5,
        GenNames {
            egress_rule_ids: vec![],
            units: vec![],
            rule_ids: vec!["audit.canary".into()],
            class_ids: vec!["trueroot-canary".into()],
            paths: [(
                InodeKey { dev: 3, ino: 4 },
                "/var/lib/trueroot/canary".to_string(),
            )]
            .into(),
        },
    );
    // A later generation with different indexes must not rename gen 5's.
    names.publish(
        6,
        GenNames {
            egress_rule_ids: vec![],
            units: vec![],
            rule_ids: vec!["audit.other".into(), "audit.canary".into()],
            class_ids: vec!["other".into(), "trueroot-canary".into()],
            paths: Default::default(),
        },
    );
    c.set_policy_names(names);
    observe(
        &mut c,
        raw_exec(10, 1, 100, tags::AGENT, tags::AGENT, "/bin/a", &["a"]),
        &*clock,
    );
    let mut m: RawPolicyMatch = zeroed();
    m.hdr = header::<RawPolicyMatch>(KIND_POLICY_MATCH, 10, 1, 100, tags::AGENT);
    m.rule_idx = 0;
    // Class ids are 1-based (0 means "in no class").
    m.class_id = 1;
    m.action = 1;
    m.mode = 0;
    m.effective = 2;
    m.policy_gen = 5;
    m.object = InodeKey { dev: 3, ino: 4 };
    // The kernel sends the basename; the full path comes from compile.
    put(&mut m.path, "canary");
    let ev = c.observe(RawEvent::PolicyMatch(m), &*clock).unwrap();
    assert_eq!(ev.event.action, "policy_match");
    assert_eq!(ev.event.outcome.as_deref(), Some("success"));
    assert_eq!(ev.rule.unwrap().id, "audit.canary");
    assert_eq!(ev.file.unwrap().path, "/var/lib/trueroot/canary");
    let l = ev.lineage.unwrap();
    assert_eq!(l.object_class.as_deref(), Some("trueroot-canary"));
    assert_eq!(l.policy_generation, Some(5));
    assert_eq!(l.effective, Some(Effective::AuditStaleHeartbeat));
    // Spec P4: every policy_match carries a deterministic reason.
    assert_eq!(
        l.reason.as_deref(),
        Some(
            "audit (stale heartbeat, fail-open) by rule audit.canary on class trueroot-canary; mode audit"
        )
    );
    assert_eq!(l.chain.len(), 1);

    // A normal audit match.
    m.effective = 0;
    let l = c
        .observe(RawEvent::PolicyMatch(m), &*clock)
        .unwrap()
        .lineage
        .unwrap();
    assert_eq!(
        l.reason.as_deref(),
        Some("audit by rule audit.canary on class trueroot-canary; mode audit")
    );

    // An enforce deny.
    m.mode = 1;
    m.effective = 1;
    let l = c
        .observe(RawEvent::PolicyMatch(m), &*clock)
        .unwrap()
        .lineage
        .unwrap();
    assert_eq!(
        l.reason.as_deref(),
        Some("deny by rule audit.canary on class trueroot-canary; mode enforce")
    );
    m.mode = 0;
    m.effective = 2;

    // N1: an allow match must not claim a deny rule matched.
    m.action = trueroot_common::action::ALLOW;
    m.effective = 0;
    let ev = c.observe(RawEvent::PolicyMatch(m), &*clock).unwrap();
    assert_eq!(ev.event.severity, Some(severity::INFORMATIONAL));
    let l = ev.lineage.unwrap();
    assert_eq!(
        l.reason.as_deref(),
        Some("allow by rule audit.canary on class trueroot-canary; mode audit")
    );
    m.action = 1;
    m.effective = 2;

    // N4: an unknown mode is a decode problem, not "audit".
    m.mode = 7;
    let l = c
        .observe(RawEvent::PolicyMatch(m), &*clock)
        .unwrap()
        .lineage
        .unwrap();
    assert_eq!(
        l.reason.as_deref(),
        Some("decode problem: unknown mode value 7")
    );
    m.mode = 0;

    // Unknown generation: indexes are reported raw, with the basename.
    m.policy_gen = 99;
    let ev = c.observe(RawEvent::PolicyMatch(m), &*clock).unwrap();
    assert_eq!(ev.rule.unwrap().id, "rule-0");
    assert_eq!(ev.file.unwrap().path, "canary");
    let reason = ev.lineage.unwrap().reason.unwrap();
    assert!(reason.starts_with("decode problem: ") && reason.contains("99"));

    let mut x: RawExit = zeroed();
    x.hdr = header::<RawExit>(KIND_EXIT, 10, 1, 100, tags::AGENT);
    let ev = c.observe(RawEvent::Exit(x), &*clock).unwrap();
    assert_eq!(ev.event.action, "exit");
    assert_eq!(ev.process.unwrap().executable, "/bin/a");
}

/// `RawExit.exit_code` is the kernel's wait status: `code << 8` for a
/// normal exit, the signal number for a kill. ECS gets the shell's view
/// (`128 + signal` for a kill). Exec events carry no exit code.
#[test]
fn exit_code_is_decoded_from_the_wait_status() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let ev = observe(
        &mut c,
        raw_exec(10, 1, 100, 0, 0, "/bin/a", &["a"]),
        &*clock,
    );
    assert_eq!(ev.process.unwrap().exit_code, None);
    for (status, want) in [(0, 0), (3 << 8, 3), (9, 137), (15 | 0x80, 143)] {
        let mut x: RawExit = zeroed();
        x.hdr = header::<RawExit>(KIND_EXIT, 10, 1, 100, 0);
        x.exit_code = status;
        let ev = c.observe(RawEvent::Exit(x), &*clock).unwrap();
        assert_eq!(
            ev.process.unwrap().exit_code,
            Some(want),
            "status {status:#x}"
        );
    }
}

#[test]
fn timestamps_use_boot_offset() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    // ts_boot_ns is 1 s before the fake boot_ns.
    let ev = observe(&mut c, raw_exec(10, 1, 1, 0, 0, "/bin/a", &["a"]), &*clock);
    assert_eq!(
        ev.timestamp,
        "2026-11-24T11:59:59Z".parse::<Timestamp>().unwrap()
    );
}

fn sample_events(clock: &FakeClock, n: u32) -> Vec<Event> {
    let mut c = cache();
    (0..n)
        .map(|i| {
            observe(
                &mut c,
                raw_exec(100 + i, 1, 1000 + i as u64, 0, 0, "/bin/a", &["a"]),
                clock,
            )
        })
        .collect()
}

fn ecs_sink(dir: &Path, clock: Arc<FakeClock>) -> EcsSink {
    // SAFETY: `geteuid` has no preconditions.
    let euid = unsafe { libc::geteuid() };
    EcsSink::new(dir, euid, clock, Config::default().ecs_limits())
}

#[test]
fn ecs_sink_one_line_per_event_valid_json() {
    let dir = tempfile::tempdir().unwrap();
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut sink = ecs_sink(dir.path(), clock.clone());
    let events = sample_events(&clock, 3);
    for e in &events {
        sink.write(e).unwrap();
    }
    let text = fs::read_to_string(dir.path().join("events-2026-11-24.0.jsonl")).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3);
    for (line, ev) in lines.iter().zip(&events) {
        let back: Event = serde_json::from_str(line).unwrap();
        assert_eq!(&back, ev);
    }
}

#[test]
fn ecs_sink_rotates_at_utc_midnight() {
    let dir = tempfile::tempdir().unwrap();
    let clock = FakeClock::at("2026-11-24T23:59:59Z");
    let mut sink = ecs_sink(dir.path(), clock.clone());
    let events = sample_events(&clock, 2);
    sink.write(&events[0]).unwrap();
    clock.set("2026-11-25T00:00:01Z");
    sink.write(&events[1]).unwrap();
    let mut names: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["events-2026-11-24.0.jsonl", "events-2026-11-25.0.jsonl"]
    );
    for n in &names {
        assert_eq!(
            fs::read_to_string(dir.path().join(n))
                .unwrap()
                .lines()
                .count(),
            1
        );
    }
}

#[test]
fn ecs_sink_reopen_appends() {
    let dir = tempfile::tempdir().unwrap();
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let events = sample_events(&clock, 2);
    ecs_sink(dir.path(), clock.clone())
        .write(&events[0])
        .unwrap();
    ecs_sink(dir.path(), clock.clone())
        .write(&events[1])
        .unwrap();
    let text = fs::read_to_string(dir.path().join("events-2026-11-24.0.jsonl")).unwrap();
    assert_eq!(text.lines().count(), 2);
}

/// Collects events for pipeline tests.
struct Collect(Arc<Mutex<Vec<Event>>>);

impl EventSink for Collect {
    fn write(&mut self, e: &Event) -> std::io::Result<()> {
        self.0.lock().unwrap().push(e.clone());
        Ok(())
    }
}

#[test]
fn pipeline_decodes_observes_and_fans_out() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let dir = tempfile::tempdir().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sinks: Vec<Box<dyn EventSink + Send>> = vec![
        Box::new(ecs_sink(dir.path(), clock.clone())),
        Box::new(Collect(seen.clone())),
    ];
    let p = Pipeline::start(cache(), sinks, clock.clone(), 16, None);
    let tx = p.raw_sender();
    tx.send(bytes_of(&raw_exec(10, 1, 100, 0, 0, "/bin/a", &["a"])))
        .unwrap();
    tx.send(vec![1, 2, 3]).unwrap(); // garbage: counted, dropped
    tx.send(bytes_of(&raw_exec(20, 10, 200, 0, 0, "/bin/b", &["b"])))
        .unwrap();
    drop(tx);
    let stats = p.shutdown();
    assert_eq!(stats.decode.truncated, 1);
    assert_eq!(seen.lock().unwrap().len(), 2);
    let text = fs::read_to_string(dir.path().join("events-2026-11-24.0.jsonl")).unwrap();
    assert_eq!(text.lines().count(), 2);
}

// ---- review round 1 -------------------------------------------------------

fn exit_of(tgid: u32, ppid: u32, start_ns: u64) -> RawEvent {
    let mut x: RawExit = zeroed();
    x.hdr = header::<RawExit>(KIND_EXIT, tgid, ppid, start_ns, 0);
    RawEvent::Exit(x)
}

fn ent(e: &Event) -> trueroot_events::EntityId {
    e.process.as_ref().unwrap().entity_id.clone()
}

fn exit_at(tgid: u32, start_ns: u64, ts_boot_ns: u64) -> RawEvent {
    let mut x: RawExit = zeroed();
    x.hdr = header::<RawExit>(KIND_EXIT, tgid, 1, start_ns, 0);
    x.hdr.ts_boot_ns = ts_boot_ns;
    RawEvent::Exit(x)
}

/// #40: a child forked from an untagged process (no fork record) that exits
/// without exec'ing, like sshd's pre-auth privsep child, still runs its
/// parent's image, so its exit names the parent's executable.
#[test]
fn exit_of_untracked_fork_child_carries_the_parent_executable() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let sshd = observe(
        &mut c,
        raw_exec(10, 1, 100, 0, 0, "/usr/sbin/sshd", &["sshd"]),
        &*clock,
    );
    let ev = c.observe(exit_of(20, 10, 200), &*clock).unwrap();
    let p = ev.process.unwrap();
    assert_eq!(p.executable, "/usr/sbin/sshd");
    assert_eq!(p.parent.unwrap().entity_id, ent(&sshd));
    // A child forked from a process the cache has never seen stays unknown.
    let ev = c.observe(exit_of(30, 29, 300), &*clock).unwrap();
    assert_eq!(ev.process.unwrap().executable, "");
}

/// #40: kernel threads are children of kthreadd (pid 2) and never exec, so
/// their exits carry nothing; they are not events. A user-mode helper the
/// kernel started under kthreadd exec'd, so its exit is still reported.
#[test]
fn kernel_thread_exit_is_not_an_event() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    assert!(c.observe(exit_of(7, 2, 240), &*clock).is_none());
    observe(
        &mut c,
        raw_exec(40, 2, 400, 0, 0, "/sbin/modprobe", &["modprobe"]),
        &*clock,
    );
    let ev = c.observe(exit_of(40, 2, 400), &*clock).unwrap();
    assert_eq!(ev.process.unwrap().executable, "/sbin/modprobe");
}

/// A program the kernel started itself has kthreadd as its parent, and so has
/// a child that such a program starts with `CLONE_PARENT`. The exec says so,
/// and links to nothing: who made the kernel start it is not known.
#[test]
fn a_kernel_started_helper_names_kthreadd_as_its_parent() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let ev = observe(
        &mut c,
        raw_exec(41, 2, 410, 0, 0, "/tmp/helper", &["/tmp/helper", "x"]),
        &*clock,
    );
    let p = ev.process.unwrap();
    assert_eq!(p.executable, "/tmp/helper");
    assert_eq!(p.args, ["/tmp/helper", "x"]);
    assert_eq!(p.parent.map(|p| p.pid), Some(2));
    let l = ev.lineage.unwrap();
    assert_eq!(l.chain.len(), 1);
    assert!(l.tag_origin.is_empty());
    assert_eq!(l.tags.unwrap_or_default(), []);
    // Any other parent the cache does not hold stays unnamed.
    let ev = observe(
        &mut c,
        raw_exec(42, 77, 420, 0, 0, "/bin/x", &["x"]),
        &*clock,
    );
    assert_eq!(ev.process.unwrap().parent, None);
}

/// N1: pid 500 execs and exits; the pid is then reused by a subshell that
/// never execs (invisible to the cache), whose child execs. The child was
/// forked after the old entity exited, so it must not link to it.
#[test]
fn reused_pid_without_exec_does_not_link_to_the_dead_entity() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    observe(
        &mut c,
        raw_exec(500, 1, 100, tags::AGENT, tags::AGENT, "/bin/old", &["old"]),
        &*clock,
    );
    c.observe(exit_at(500, 100, 200), &*clock).unwrap();
    let mut child = raw_exec(600, 500, 300, 0, 0, "/bin/child", &["child"]);
    child.hdr.lineage.parent_tgid_at_fork = 500;
    let ev = observe(&mut c, child, &*clock);
    assert!(ev.process.as_ref().unwrap().parent.is_none());
    let l = ev.lineage.unwrap();
    assert_eq!(l.chain.len(), 1);
    assert!(l.tag_origin.is_empty());
}

/// N2: a child with an unknown (zero) start time keeps a live parent link.
#[test]
fn zero_start_ns_is_unknown_not_a_rejection() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let p = observe(
        &mut c,
        raw_exec(10, 1, 100, 0, 0, "/bin/p", &["p"]),
        &*clock,
    );
    let ev = observe(&mut c, raw_exec(20, 10, 0, 0, 0, "/bin/c", &["c"]), &*clock);
    assert_eq!(ev.process.unwrap().parent.unwrap().entity_id, ent(&p));
}

struct WallOnly;

impl Clock for WallOnly {
    fn now_utc(&self) -> Timestamp {
        "2026-11-24T12:00:00Z".parse().unwrap()
    }
}

#[test]
fn a_wall_only_clock_needs_no_boot_ns() {
    assert_eq!(WallOnly.boot_ns(), None);
    assert_eq!(WallOnly.wall(5), None);
}

#[test]
fn pipeline_reports_alive_until_shutdown() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let p = Pipeline::start(cache(), vec![], clock, 4, None);
    assert!(p.stats().alive);
    assert!(!p.shutdown().alive);
}

/// W7: per-thread CPU accounting reads thread names from `/proc`, so the two
/// pipeline threads carry names (15 visible bytes at most).
#[test]
fn pipeline_threads_are_named() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let p = Pipeline::start(cache(), vec![], clock, 4, None);
    // A thread names itself after it starts, so allow it a moment.
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        let names: Vec<String> = fs::read_dir("/proc/self/task")
            .unwrap()
            .filter_map(|e| fs::read_to_string(e.ok()?.path().join("comm")).ok())
            .map(|s| s.trim_end().to_owned())
            .collect();
        let named = ["trueroot-decode", "trueroot-sink"]
            .iter()
            .all(|want| names.iter().any(|n| n == want));
        if named {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "pipeline threads not named; found {names:?}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    p.shutdown();
}

/// I1: `lt-agent -c '(sleep 0.5; exec /bin/true) & exit 0'`. The agent has
/// exited and the subshell is reparented to init before `true` execs, so the
/// current ppid (1) is useless; only `parent_tgid_at_fork` finds the agent.
#[test]
fn orphan_after_parent_exit_keeps_chain_and_origin() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    c.set_catalogue_names(HashMap::from([(1u32, "lt-agent".to_owned())]));
    let agent = observe(
        &mut c,
        raw_exec(
            10,
            1,
            100,
            tags::AGENT,
            tags::AGENT,
            "/bin/agent",
            &["agent"],
        ),
        &*clock,
    );
    c.observe(exit_of(10, 1, 100), &*clock).unwrap();
    let mut t = raw_exec(
        20,
        1,
        150,
        tags::AGENT | tags::ORPHAN_OF,
        0,
        "/bin/true",
        &["true"],
    );
    t.hdr.lineage.parent_tgid_at_fork = 10;
    t.hdr.lineage.orphan_of = tags::AGENT;
    let ev = observe(&mut c, t, &*clock);
    let l = ev.lineage.as_ref().unwrap();
    assert_eq!(l.chain, vec![ent(&agent), ent(&ev)]);
    assert_eq!(l.orphan_of, vec![ent(&agent)]);
    let origin = l.tag_origin.iter().find(|o| o.tag == Tag::Agent).unwrap();
    assert_eq!(origin.entity, ent(&agent));
    assert_eq!(origin.catalogue_id.as_deref(), Some("lt-agent"));
    let p = ev.process.unwrap().parent.unwrap();
    assert_eq!((p.entity_id, p.pid), (ent(&agent), 10));
}

#[test]
fn reexec_after_reparent_keeps_original_parent() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let a = observe(
        &mut c,
        raw_exec(10, 1, 100, 0, 0, "/bin/a", &["a"]),
        &*clock,
    );
    let mut first = raw_exec(20, 10, 150, 0, 0, "/bin/b", &["b"]);
    first.hdr.lineage.parent_tgid_at_fork = 10;
    observe(&mut c, first, &*clock);
    c.observe(exit_of(10, 1, 100), &*clock).unwrap();
    // Second exec of the same process: reparented to init, no fork parent.
    let second = observe(
        &mut c,
        raw_exec(20, 1, 150, 0, 0, "/bin/c", &["c"]),
        &*clock,
    );
    assert_eq!(second.process.unwrap().parent.unwrap().entity_id, ent(&a));
}

#[test]
fn pid_link_to_a_newer_process_is_rejected() {
    // pid 10 was reused by a process that started after the child: not its parent.
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    observe(
        &mut c,
        raw_exec(10, 1, 500, 0, 0, "/bin/new", &["new"]),
        &*clock,
    );
    let mut child = raw_exec(30, 10, 300, 0, 0, "/bin/child", &["child"]);
    child.hdr.lineage.parent_tgid_at_fork = 10;
    let ev = observe(&mut c, child, &*clock);
    assert!(ev.process.as_ref().unwrap().parent.is_none());
    assert_eq!(ev.lineage.unwrap().chain.len(), 1);
}

#[test]
fn deleted_or_unverified_cwd_stays_relative() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    c.set_cwd_resolver(Box::new(|_, _| Some("/gone (deleted)".into())));
    let ev = observe(
        &mut c,
        raw_exec(10, 1, 1, 0, 0, "run.sh", &["run.sh"]),
        &*clock,
    );
    assert_eq!(ev.process.as_ref().unwrap().executable, "run.sh");
    assert!(ev.lineage.unwrap().path_relative);
}

#[test]
fn cwd_resolver_is_asked_about_the_exact_process() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    c.set_cwd_resolver(Box::new(move |pid, start| {
        s.lock().unwrap().push((pid, start));
        None
    }));
    observe(
        &mut c,
        raw_exec(77, 1, 12345, 0, 0, "x.sh", &["x"]),
        &*clock,
    );
    assert_eq!(*seen.lock().unwrap(), vec![(77, 12345)]);
}

#[test]
fn stat_start_ticks_survives_hostile_comm() {
    let zeros = "0 ".repeat(18);
    let stat = format!("1 (we ird) x) S {zeros}777 1 2");
    assert_eq!(trueroot::entity::stat_start_ticks(&stat), Some(777));
    assert_eq!(trueroot::entity::stat_start_ticks("garbage"), None);
    assert_eq!(trueroot::entity::stat_start_ticks("1 (x) S 1 2"), None);
}

#[test]
fn clean_cwd_rejects_deleted_and_relative() {
    use std::path::PathBuf;
    use trueroot::entity::clean_cwd;
    assert_eq!(clean_cwd("/a/b".into()), Some(PathBuf::from("/a/b")));
    assert_eq!(clean_cwd("/a/b (deleted)".into()), None);
    assert_eq!(clean_cwd("rel".into()), None);
}

#[test]
fn verified_cwd_checks_the_start_time() {
    let pid = std::process::id();
    let stat = fs::read_to_string("/proc/self/stat").unwrap();
    let ticks = trueroot::entity::stat_start_ticks(&stat).unwrap();
    // SAFETY: no preconditions.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
    let start_ns = ticks * (1_000_000_000 / hz);
    assert_eq!(
        trueroot::entity::verified_cwd(pid, start_ns),
        Some(std::env::current_dir().unwrap())
    );
    // A different start time means a different process: no answer.
    assert_eq!(
        trueroot::entity::verified_cwd(pid, start_ns + 5_000_000_000),
        None
    );
}

/// Accepts 10 bytes of the first write, then fails once, then works.
struct Flaky {
    out: Vec<u8>,
    calls: u32,
}

impl std::io::Write for Flaky {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.calls += 1;
        match self.calls {
            1 => {
                let n = data.len().min(10);
                self.out.extend_from_slice(&data[..n]);
                Ok(n)
            }
            2 => Err(std::io::Error::other("ENOSPC")),
            _ => {
                self.out.extend_from_slice(data);
                Ok(data.len())
            }
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn partial_write_never_merges_into_the_next_line() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let events = sample_events(&clock, 2);
    let mut w = trueroot::sink::JsonLines::new(Flaky {
        out: Vec::new(),
        calls: 0,
    });
    assert!(w.write_event(&events[0]).is_err());
    w.write_event(&events[1]).unwrap();
    let text = String::from_utf8(w.get_ref().out.clone()).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text:?}");
    assert!(serde_json::from_str::<Event>(lines[0]).is_err());
    assert_eq!(serde_json::from_str::<Event>(lines[1]).unwrap(), events[1]);
}

#[test]
fn ecs_file_is_0600_and_symlinks_are_refused() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = tempfile::tempdir().unwrap();
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let f = dir.path().join("events-2026-11-24.0.jsonl");
    fs::write(&f, "").unwrap();
    fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
    ecs_sink(dir.path(), clock.clone());
    assert_eq!(
        fs::metadata(&f).unwrap().permissions().mode() & 0o7777,
        0o600
    );

    let dir2 = tempfile::tempdir().unwrap();
    let target = dir2.path().join("elsewhere");
    fs::write(&target, "").unwrap();
    symlink(&target, dir2.path().join("events-2026-11-24.0.jsonl")).unwrap();
    let sink = ecs_sink(dir2.path(), clock);
    assert!(!sink.stats().open.load(std::sync::atomic::Ordering::Relaxed));
    assert!(fs::read(&target).unwrap().is_empty());
}

struct Failing;

impl EventSink for Failing {
    fn write(&mut self, _: &Event) -> std::io::Result<()> {
        Err(std::io::Error::other("disk gone"))
    }
}

#[test]
fn pipeline_counts_sink_failures_and_decode_drops() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let p = Pipeline::start(cache(), vec![Box::new(Failing)], clock, 8, None);
    let tx = p.raw_sender();
    for i in 0..3u32 {
        tx.send(bytes_of(&raw_exec(
            10 + i,
            1,
            100 + i as u64,
            0,
            0,
            "/bin/a",
            &["a"],
        )))
        .unwrap();
    }
    tx.send(vec![0; 3]).unwrap();
    drop(tx);
    let s = p.shutdown();
    assert_eq!((s.sink_failures, s.decode.truncated), (3, 1));
}

#[test]
fn unreadable_boot_clock_is_counted_not_silent() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    clock.boot_ok.store(false, Ordering::Relaxed);
    let mut c = cache();
    let counter = c.clock_fallbacks();
    let ev = observe(&mut c, raw_exec(10, 1, 1, 0, 0, "/bin/a", &["a"]), &*clock);
    assert_eq!(
        ev.timestamp,
        "2026-11-24T12:00:00Z".parse::<Timestamp>().unwrap()
    );
    assert_eq!(counter.load(Ordering::Relaxed), 1);
}

#[test]
fn status_publishes_pipeline_health_and_reads_old_files() {
    use trueroot::status::{PipelineStatus, Status};
    let snap = trueroot::pipeline::PipelineSnapshot {
        decode: trueroot::decode::DecodeStats {
            truncated: 1,
            unknown_kind: 2,
            version: 3,
            zero_start: 6,
        },
        sink_failures: 4,
        clock_fallbacks: 5,
        live_evicted: 7,
        parents_unchecked: 8,
        alive: true,
    };
    let s = PipelineStatus::from_snapshot(&snap);
    assert!(s.started && s.alive && s.error.is_none());
    // A partial object (older or newer daemon) still parses.
    let partial: PipelineStatus = serde_json::from_str(r#"{"started":true}"#).unwrap();
    assert!(partial.started && !partial.alive && partial.sink_failures == 0);
    assert_eq!(
        (
            s.decode_drops.unknown_kind,
            s.decode_drops.zero_start,
            s.sink_failures,
            s.clock_fallbacks,
            s.live_evicted,
            s.parents_unchecked
        ),
        (2, 6, 4, 5, 7, 8)
    );
    let failed = PipelineStatus::failed("no dir".into());
    assert!(!failed.started);
    assert_eq!(failed.error.as_deref(), Some("no dir"));
    // A status.json from before this field still parses.
    let mut v = serde_json::to_value(Status::default()).unwrap();
    v.as_object_mut().unwrap().remove("pipeline");
    let old: Status = serde_json::from_value(v).unwrap();
    assert_eq!(old.pipeline, PipelineStatus::default());
}

fn seed_proc(tgid: u32, ppid: u32, start_ticks: u64, exe: &str) -> SeedProc {
    SeedProc {
        tgid,
        ppid,
        start_ticks,
        executable: exe.to_owned(),
        read_ns: 0,
        image_ns: 0,
    }
}

fn observe_exit(
    c: &mut EntityCache,
    tgid: u32,
    ppid: u32,
    start_ns: u64,
    clock: &dyn Clock,
) -> Event {
    c.observe(exit_of(tgid, ppid, start_ns), clock).unwrap()
}

const SEED_NPT: u64 = 10_000_000;

/// login (100) -> zsh (200), both started before the daemon.
fn seeded_cache() -> EntityCache {
    let mut c = cache();
    let skipped = c.add_seeded_procs(
        vec![
            seed_proc(200, 100, 20, "/bin/zsh"),
            seed_proc(100, 1, 10, "/bin/login"),
        ],
        SEED_NPT,
    );
    assert_eq!(skipped, 0);
    c
}

/// L1: a process that started before the daemon is an ordinary cache entry:
/// a child exec'd afterwards gets it as `parent` and a multi-level chain.
#[test]
fn seeded_parent_resolves_for_a_child_exec() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = seeded_cache();
    let e = observe(
        &mut c,
        raw_exec(300, 200, 5_000_000_000, 0, 0, "/bin/ls", &["ls"]),
        &*clock,
    );
    let zsh = EntityId::new(BOOT, 200, 20 * SEED_NPT);
    let login = EntityId::new(BOOT, 100, 10 * SEED_NPT);
    let p = e.process.unwrap();
    let parent = p.parent.expect("seeded parent must resolve");
    assert_eq!((parent.entity_id, parent.pid), (zsh.clone(), 200));
    assert_eq!(e.lineage.unwrap().chain, vec![login, zsh, p.entity_id]);
}

/// L1: the exit of a seeded process carries its executable, parent and
/// chain; the kernel's start time has sub-tick precision.
#[test]
fn seeded_process_exit_has_its_executable() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = seeded_cache();
    let x = observe_exit(&mut c, 200, 100, 200_000_123, &*clock);
    let p = x.process.unwrap();
    assert_eq!(p.executable, "/bin/zsh");
    assert_eq!(
        p.parent.unwrap().entity_id,
        EntityId::new(BOOT, 100, 10 * SEED_NPT)
    );
    let chain = x.lineage.unwrap().chain;
    assert_eq!(chain.len(), 2, "{chain:?}");
    assert_eq!(chain[1], p.entity_id);
}

/// A pid link to a seeded process is still rejected when the child started
/// before it (a reused pid), and after the seeded process exited.
#[test]
fn seeded_parent_ordering_still_rejects_reused_pids() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = seeded_cache();
    let early = observe(
        &mut c,
        raw_exec(300, 200, 150_000_000, 0, 0, "/bin/ls", &["ls"]),
        &*clock,
    );
    assert!(early.process.unwrap().parent.is_none());
    observe_exit(&mut c, 200, 100, 200_000_123, &*clock); // exit ts 999_000_000_000
    let late = observe(
        &mut c,
        raw_exec(301, 200, 1_000_000_000_000, 0, 0, "/bin/ls", &["ls"]),
        &*clock,
    );
    assert!(late.process.unwrap().parent.is_none());
}

/// Seeding leaves headroom: at most half the cap, oldest first, so live
/// events never evict seeded entries on their first insert.
#[test]
fn seeding_is_bounded_by_half_the_cap() {
    let mut c = EntityCache::new(BOOT.to_owned(), 10);
    let procs = (1..=30u32)
        .map(|i| seed_proc(i, i.saturating_sub(1), u64::from(i), "/bin/x"))
        .collect();
    assert_eq!(c.add_seeded_procs(procs, SEED_NPT), 25);
    assert_eq!(c.len(), 5);
    // The oldest are kept: pid 1 is cached, pid 30 is not.
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    assert_eq!(
        observe_exit(&mut c, 1, 0, 10_000_000, &*clock)
            .process
            .unwrap()
            .executable,
        "/bin/x"
    );
    assert_eq!(
        observe_exit(&mut c, 30, 29, 300_000_000, &*clock)
            .process
            .unwrap()
            .executable,
        ""
    );
}

// ---- Task 9 review round 1 ------------------------------------------------

/// A fork record for child `tgid` of `parent`, as `fork.rs` writes it: the
/// child's start time, current parent, and inherited lineage.
fn raw_fork(tgid: u32, parent: u32, start_ns: u64, tag_bits: u32) -> RawFork {
    let mut f: RawFork = zeroed();
    f.hdr = header::<RawFork>(KIND_FORK, tgid, parent, start_ns, tag_bits);
    f.hdr.lineage.parent_tgid_at_fork = parent;
    f
}

/// I2 (context RULING 10): lt-agent (10) forks a subshell (20) that never
/// execs; the subshell forks 30, which execs. Through the pipeline (raw
/// bytes, as the ring reader sends them): 30's parent is the subshell, its
/// chain runs through it, and its inherited AGENT names lt-agent. The
/// subshell's exit carries lt-agent's executable (a fork keeps the image).
/// Fork records themselves are not ECS events.
#[test]
fn fork_only_intermediary_keeps_parent_chain_and_origin() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let p = Pipeline::start(
        cache(),
        vec![Box::new(Collect(seen.clone()))],
        clock.clone(),
        16,
        None,
    );
    let tx = p.raw_sender();
    let mut agent = raw_exec(10, 1, 100, tags::AGENT, tags::AGENT, "/bin/agent", &["a"]);
    agent.hdr.lineage.parent_tgid_at_fork = 1;
    let mut leaf = raw_exec(30, 20, 300, tags::AGENT, 0, "/bin/true", &["true"]);
    leaf.hdr.lineage.parent_tgid_at_fork = 20;
    let mut sub_exit: RawExit = zeroed();
    sub_exit.hdr = header::<RawExit>(KIND_EXIT, 20, 10, 200, tags::AGENT);
    for b in [
        bytes_of(&agent),
        bytes_of(&raw_fork(20, 10, 200, tags::AGENT)),
        bytes_of(&raw_fork(30, 20, 300, tags::AGENT)),
        bytes_of(&leaf),
        bytes_of(&sub_exit),
    ] {
        tx.send(b).unwrap();
    }
    drop(tx);
    let stats = p.shutdown();
    assert_eq!(stats.decode, Default::default(), "no record dropped");
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 3, "exec, exec, exit; forks are not events");
    let (a, sub) = (EntityId::new(BOOT, 10, 100), EntityId::new(BOOT, 20, 200));
    let leaf = &seen[1];
    let lp = leaf.process.as_ref().unwrap();
    let parent = lp.parent.as_ref().expect("the subshell is the parent");
    assert_eq!((&parent.entity_id, parent.pid), (&sub, 20));
    let l = leaf.lineage.as_ref().unwrap();
    assert_eq!(l.chain, vec![a.clone(), sub.clone(), lp.entity_id.clone()]);
    let o = l.tag_origin.first().expect("inherited AGENT has an origin");
    assert_eq!(
        (o.tag, &o.entity, o.match_kind),
        (Tag::Agent, &a, MatchKind::Exe)
    );
    let x = seen[2].process.as_ref().unwrap();
    assert_eq!((&x.entity_id, x.executable.as_str()), (&sub, "/bin/agent"));
    assert_eq!(x.parent.as_ref().map(|p| &p.entity_id), Some(&a));
}

/// I2: a fork child inherits through `child_tags` from a catalogued parent
/// that does not hold the tag itself: the origin is that parent
/// (`ChildTags`), as for an exec'd child.
#[test]
fn fork_child_tags_origin_names_the_catalogued_parent() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    // npm matched catalogue entry 1 (child_tags PKG_INSTALL) without
    // adding a tag of its own.
    let mut npm = raw_exec(11, 1, 110, 0, 0, "/bin/npm", &["npm"]);
    npm.catalogue_id = 1;
    npm.match_kind = match_kind::EXE;
    npm.hdr.lineage.child_tags = tags::PKG_INSTALL;
    let npm = observe(&mut c, npm, &*clock);
    c.fork(&raw_fork(20, 11, 200, tags::PKG_INSTALL));
    let mut leaf = raw_exec(30, 20, 300, tags::PKG_INSTALL, 0, "/bin/sh", &["sh"]);
    leaf.hdr.lineage.parent_tgid_at_fork = 20;
    let e = observe(&mut c, leaf, &*clock);
    let l = e.lineage.unwrap();
    assert_eq!(l.chain.len(), 3, "{:?}", l.chain);
    let o = l.tag_origin;
    assert_eq!(o.len(), 1, "{o:?}");
    assert_eq!(o[0].entity, ent(&npm));
    assert_eq!(o[0].match_kind, MatchKind::ChildTags);
}

/// The origins of an event: tag, process and kind.
fn origins_of(e: &Event) -> Vec<(Tag, EntityId, MatchKind)> {
    let l = e.lineage.as_ref().unwrap();
    let o = l.tag_origin.iter();
    o.map(|o| (o.tag, o.entity.clone(), o.match_kind)).collect()
}

/// lt-npm (10, catalogue id 1) hands PKG_INSTALL to its children. Its child
/// (20) becomes an agent by an exec that has no record, and execs again. What
/// the parent gave keeps its origin; AGENT, which the parent never had to give,
/// gets none. The same when the record of the fork is lost too, and at the
/// next exec, when the cache knows the tag.
#[test]
fn a_tag_from_an_exec_without_a_record_does_not_name_the_parent() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    for fork_recorded in [true, false] {
        let mut c = cache();
        let mut npm = raw_exec(10, 1, 100, 0, 0, "/bin/npm", &["npm"]);
        npm.catalogue_id = 1;
        npm.match_kind = match_kind::EXE;
        npm.hdr.lineage.child_tags = tags::PKG_INSTALL;
        let npm = observe(&mut c, npm, &*clock);
        if fork_recorded {
            c.fork(&raw_fork(20, 10, 200, tags::PKG_INSTALL));
        }
        let given = (Tag::PkgInstall, ent(&npm), MatchKind::ChildTags);
        for exec in 1..=2 {
            let both = tags::PKG_INSTALL | tags::AGENT;
            let mut node = raw_exec(20, 10, 200, both, 0, "/bin/node", &["node"]);
            node.hdr.lineage.parent_tgid_at_fork = 10;
            node.hdr.lineage.child_tags = tags::PKG_INSTALL;
            let node = observe(&mut c, node, &*clock);
            let at = format!("fork recorded {fork_recorded}, exec {exec}");
            assert_eq!(origins_of(&node), std::slice::from_ref(&given), "{at}");
        }
    }
}

/// An agent (10) starts a package manager (20) by an exec that has no record.
/// The agent later becomes one itself, with a record. Its origin is not that of
/// the child, which had left it before.
#[test]
fn a_tag_the_parent_got_after_the_fork_is_not_the_childs() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let agent = raw_exec(10, 1, 100, tags::AGENT, tags::AGENT, "/bin/agent", &["a"]);
    let agent = observe(&mut c, agent, &*clock);
    c.fork(&raw_fork(20, 10, 200, tags::AGENT));
    let both = tags::AGENT | tags::PKG_MANAGER;
    let dpkg = |tgid, ppid, start, added| {
        let mut e = raw_exec(tgid, ppid, start, both, added, "/bin/dpkg", &["dpkg"]);
        e.hdr.lineage.parent_tgid_at_fork = ppid;
        e
    };
    observe(&mut c, dpkg(10, 1, 100, tags::PKG_MANAGER), &*clock);
    let child = observe(&mut c, dpkg(20, 10, 200, 0), &*clock);
    let inherited = (Tag::Agent, ent(&agent), MatchKind::Exe);
    assert_eq!(origins_of(&child), [inherited]);
}

/// lt-npm (10) becomes a package manager by an exec that has no record. The
/// children it then has get that tag from it, but not by npm's `child_tags`.
#[test]
fn a_child_of_an_exec_without_a_record_does_not_name_the_program_before_it() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let mut npm = raw_exec(10, 1, 100, 0, 0, "/bin/npm", &["npm"]);
    npm.catalogue_id = 1;
    npm.match_kind = match_kind::EXE;
    npm.hdr.lineage.child_tags = tags::PKG_INSTALL;
    observe(&mut c, npm, &*clock);
    c.fork(&raw_fork(20, 10, 200, tags::PKG_MANAGER));
    let mut sh = raw_exec(20, 10, 200, tags::PKG_MANAGER, 0, "/bin/sh", &["sh"]);
    sh.hdr.lineage.parent_tgid_at_fork = 10;
    assert_eq!(origins_of(&observe(&mut c, sh, &*clock)), []);
}

/// What the kernel's early program sends for the exec `e`.
fn exec_tags(e: &RawExec) -> RawExecTags {
    let mut t: RawExecTags = zeroed();
    t.hdr = e.hdr;
    (t.hdr.kind, t.hdr.len) = (KIND_FORK, size_of::<RawExecTags>() as u32);
    t.tags_added = e.tags_added;
    t.match_kind = e.match_kind;
    t.catalogue_id = e.catalogue_id;
    t
}

/// An agent (10) runs a package manager (20), whose exec has no record. What
/// the early program sent is enough: through the pipeline, its later events
/// and those of its child name it, and AGENT still names the agent. It makes
/// no event itself. The same without the record of the fork.
#[test]
fn an_exec_without_a_record_has_its_origins_from_the_early_one() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    for fork_recorded in [true, false] {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sinks: Vec<Box<dyn EventSink + Send>> = vec![Box::new(Collect(seen.clone()))];
        let p = Pipeline::start(cache(), sinks, clock.clone(), 16, None);
        let both = tags::AGENT | tags::PKG_MANAGER;
        let exec = |tgid, ppid, start, tag_bits, added, path: &str| {
            let mut e = raw_exec(tgid, ppid, start, tag_bits, added, path, &["x"]);
            e.hdr.lineage.parent_tgid_at_fork = ppid;
            e
        };
        let mut records = vec![bytes_of(&exec(
            10,
            1,
            100,
            tags::AGENT,
            tags::AGENT,
            "/bin/a",
        ))];
        if fork_recorded {
            records.push(bytes_of(&raw_fork(20, 10, 200, tags::AGENT)));
        }
        let lost = exec(20, 10, 200, both, tags::PKG_MANAGER, "/bin/dpkg");
        records.push(bytes_of(&exec_tags(&lost)));
        records.push(bytes_of(&exec(20, 10, 200, both, 0, "/bin/sh")));
        records.push(bytes_of(&raw_fork(30, 20, 300, both)));
        records.push(bytes_of(&exec(30, 20, 300, both, 0, "/bin/true")));
        let mut exit: RawExit = zeroed();
        exit.hdr = header::<RawExit>(KIND_EXIT, 20, 10, 200, both);
        records.push(bytes_of(&exit));
        let tx = p.raw_sender();
        for r in records {
            tx.send(r).unwrap();
        }
        drop(tx);
        assert_eq!(p.shutdown().decode, Default::default());
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 4, "three execs and an exit");
        let (agent, dpkg) = (EntityId::new(BOOT, 10, 100), EntityId::new(BOOT, 20, 200));
        let mut want = vec![
            (Tag::Agent, agent, MatchKind::Exe),
            (Tag::PkgManager, dpkg, MatchKind::Exe),
        ];
        want.sort_by_key(|o| Tag::ALL.iter().position(|t| *t == o.0));
        for e in &seen[1..] {
            assert_eq!(origins_of(e), want, "fork recorded {fork_recorded}");
        }
    }
}

/// Why the kernel sends no early record for an exec that gives `ORPHAN_OF`
/// alone: if the daemon has the fork of the process, the events after the exec
/// are the same with one. That tag has no origin, and those of the others are
/// known since the fork. This says nothing about a process whose fork the
/// daemon does not have.
#[test]
fn an_early_record_of_an_orphan_adds_nothing_to_its_fork() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let later = |early: bool| {
        let mut c = cache();
        let agent = raw_exec(10, 1, 100, tags::AGENT, tags::AGENT, "/bin/a", &["a"]);
        observe(&mut c, agent, &*clock);
        c.fork(&raw_fork(20, 10, 200, tags::AGENT));
        let both = tags::AGENT | tags::ORPHAN_OF;
        let mut orphan = raw_exec(20, 1, 200, both, tags::ORPHAN_OF, "/bin/sh", &["sh"]);
        (orphan.match_kind, orphan.catalogue_id) = (0, 0);
        orphan.hdr.lineage.parent_tgid_at_fork = 10;
        orphan.hdr.lineage.orphan_of = tags::AGENT;
        if early {
            c.exec_tags(&exec_tags(&orphan));
        }
        c.fork(&raw_fork(30, 20, 300, both));
        let mut child = raw_exec(30, 20, 300, both, 0, "/bin/true", &["true"]);
        child.hdr.lineage.parent_tgid_at_fork = 20;
        child.hdr.lineage.orphan_of = tags::AGENT;
        let mut exit: RawExit = zeroed();
        exit.hdr = orphan.hdr;
        (exit.hdr.kind, exit.hdr.len) = (KIND_EXIT, size_of::<RawExit>() as u32);
        [
            observe(&mut c, child, &*clock),
            c.observe(RawEvent::Exit(exit), &*clock).unwrap(),
        ]
        .map(|e| (e.process, e.lineage.unwrap()))
    };
    let without = later(false);
    assert_eq!(without, later(true));
    let agent = EntityId::new(BOOT, 10, 100);
    for (_, l) in &without {
        assert_eq!(l.orphan_of, [agent.clone()]);
        let origins: Vec<_> = l.tag_origin.iter().map(|o| (o.tag, &o.entity)).collect();
        assert_eq!(origins, [(Tag::Agent, &agent)]);
    }
}

/// npm adds no tag of its own, but its children have one from it. Without the
/// record of npm's exec the early one names it for them. A second record of
/// what an exec gave, and that exec's own after it, change nothing.
#[test]
fn child_tags_name_a_parent_whose_exec_has_no_record() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    for (fork_recorded, exec_recorded) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        let mut c = cache();
        if fork_recorded {
            c.fork(&raw_fork(10, 1, 100, 0));
        }
        let mut npm = raw_exec(10, 1, 100, 0, 0, "/bin/npm", &["npm"]);
        npm.catalogue_id = 1;
        npm.match_kind = match_kind::EXE;
        npm.hdr.lineage.child_tags = tags::PKG_INSTALL;
        c.exec_tags(&exec_tags(&npm));
        c.exec_tags(&exec_tags(&npm));
        if exec_recorded {
            assert_eq!(origins_of(&observe(&mut c, npm, &*clock)), []);
        }
        c.fork(&raw_fork(20, 10, 200, tags::PKG_INSTALL));
        let mut sh = raw_exec(20, 10, 200, tags::PKG_INSTALL, 0, "/bin/sh", &["sh"]);
        sh.hdr.lineage.parent_tgid_at_fork = 10;
        let by_npm = (
            Tag::PkgInstall,
            EntityId::new(BOOT, 10, 100),
            MatchKind::ChildTags,
        );
        assert_eq!(origins_of(&observe(&mut c, sh, &*clock)), [by_npm]);
    }
}

// ---- web slice 3: the web session key ---------------------------------------

/// A web runtime master (10) exec'd, then enough other execs to push it
/// out of a small cache, then a worker it forks and the shell the worker
/// runs.
fn web_session_after_churn(c: &mut EntityCache, clock: &dyn Clock, others: u32) -> Event {
    let mut master = raw_exec(
        10,
        1,
        100,
        tags::WEB_RUNTIME,
        tags::WEB_RUNTIME,
        "/usr/sbin/webd",
        &["webd"],
    );
    master.hdr.lineage.parent_tgid_at_fork = 1;
    observe(c, master, clock);
    for i in 0..others {
        observe(
            c,
            raw_exec(
                1000 + i,
                1,
                200 + u64::from(i),
                0,
                0,
                "/bin/true",
                &["true"],
            ),
            clock,
        );
    }
    c.fork(&raw_fork(20, 10, 5_000, tags::WEB_RUNTIME));
    // WEB_SPAWN is derived, not a catalogue match: the kernel reports no
    // match kind (its origin is named from `tags_added`).
    let mut sh = raw_exec(
        30,
        20,
        6_000,
        tags::WEB_RUNTIME | tags::WEB_SPAWN,
        tags::WEB_SPAWN,
        "/bin/sh",
        &["sh", "-c", "id"],
    );
    sh.match_kind = 0;
    sh.catalogue_id = 0;
    sh.hdr.lineage.parent_tgid_at_fork = 20;
    observe(c, sh, clock)
}

/// Web-runtime slice 4: the kernel's `web_session` is printed as the
/// master's entity id (`lineage.web_session`), like `agent_session`; a
/// lineage without one has no field.
#[test]
fn web_session_is_printed_as_the_master_entity() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let mut sh = raw_exec(
        30,
        20,
        6_000,
        tags::WEB_RUNTIME | tags::WEB_SPAWN,
        tags::WEB_SPAWN,
        "/bin/sh",
        &["sh", "-c", "id"],
    );
    sh.hdr.lineage.web_session.root_tgid = 10;
    sh.hdr.lineage.web_session.root_start_ns = 100;
    let l = observe(&mut c, sh, &*clock).lineage.unwrap();
    assert_eq!(l.web_session, Some(EntityId::new(BOOT, 10, 100)));
    assert_eq!(l.agent_session, None);
    let plain = observe(
        &mut c,
        raw_exec(31, 1, 7_000, 0, 0, "/bin/ls", &["ls"]),
        &*clock,
    );
    let v = serde_json::to_value(&plain).unwrap();
    assert!(v["lineage"].get("web_session").is_none(), "{v}");
}

/// Web-runtime slice 4: a runtime matched by its unit (`WEB_UNITS`) has a
/// `WEB_RUNTIME` origin of kind `unit`, so its spawns name it.
#[test]
fn unit_match_is_a_tag_origin() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let mut java = raw_exec(
        10,
        1,
        100,
        tags::WEB_RUNTIME,
        tags::WEB_RUNTIME,
        "/usr/bin/java",
        &["java"],
    );
    java.match_kind = match_kind::UNIT;
    let ev = observe(&mut c, java, &*clock);
    let o = ev.lineage.unwrap().tag_origin;
    assert_eq!(o.len(), 1, "{o:?}");
    assert_eq!(
        (o[0].tag, o[0].match_kind, o[0].entity.clone()),
        (
            Tag::WebRuntime,
            MatchKind::Unit,
            EntityId::new(BOOT, 10, 100)
        )
    );
}

/// `WEB_SPAWN` is derived at exec (`tags::web_spawn`), never by a
/// catalogue hit, so the kernel's `match_kind` says nothing about it. Its
/// origin is the exec that added it, of kind `web_spawn`, with no
/// catalogue id: alone (no hit), beside a hit that added another tag, and
/// inherited by a child.
#[test]
fn web_spawn_is_a_tag_origin() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let spawn = |o: &[TagOrigin]| {
        o.iter()
            .find(|o| o.tag == Tag::WebSpawn)
            .map(|o| (o.entity.clone(), o.match_kind, o.catalogue_id.clone()))
    };
    // No catalogue hit: the kernel reports match_kind NONE.
    let mut sh = raw_exec(
        30,
        20,
        6_000,
        tags::WEB_RUNTIME | tags::WEB_SPAWN,
        tags::WEB_SPAWN,
        "/bin/sh",
        &["sh", "-c", "id"],
    );
    sh.match_kind = match_kind::NONE;
    sh.catalogue_id = 0;
    let o = observe(&mut c, sh, &*clock).lineage.unwrap().tag_origin;
    let me = EntityId::new(BOOT, 30, 6_000);
    assert_eq!(
        spawn(&o),
        Some((me.clone(), MatchKind::WebSpawn, None)),
        "{o:?}"
    );
    // A child of the shell inherits the origin naming the shell.
    let id = raw_exec(
        31,
        30,
        7_000,
        tags::WEB_RUNTIME | tags::WEB_SPAWN,
        0,
        "/usr/bin/id",
        &["id"],
    );
    let o = observe(&mut c, id, &*clock).lineage.unwrap().tag_origin;
    assert_eq!(spawn(&o), Some((me, MatchKind::WebSpawn, None)), "{o:?}");
    // A catalogue hit at the same exec (AGENT, kind exe) names AGENT only.
    let agent = raw_exec(
        40,
        20,
        8_000,
        tags::WEB_RUNTIME | tags::WEB_SPAWN | tags::AGENT,
        tags::WEB_SPAWN | tags::AGENT,
        "/usr/bin/claude",
        &["claude"],
    );
    let o = observe(&mut c, agent, &*clock).lineage.unwrap().tag_origin;
    let me = EntityId::new(BOOT, 40, 8_000);
    assert_eq!(
        spawn(&o),
        Some((me.clone(), MatchKind::WebSpawn, None)),
        "{o:?}"
    );
    let a = o.iter().find(|o| o.tag == Tag::Agent).unwrap();
    assert_eq!((&a.entity, a.match_kind), (&me, MatchKind::Exe));
}

/// `HANDOFF` is derived at exec from the taint of the file exec'd, never
/// by a catalogue hit. Its origin is the exec that added it, of kind
/// `handoff`, with no catalogue id: alone (the kernel reports match_kind
/// HANDOFF), beside a catalogue hit that added another tag, and inherited
/// by a child.
#[test]
fn origin_for_handoff() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let handoff = |o: &[TagOrigin]| {
        o.iter()
            .find(|o| o.tag == Tag::Handoff)
            .map(|o| (o.entity.clone(), o.match_kind, o.catalogue_id.clone()))
    };
    let mut p = raw_exec(
        30,
        1,
        6_000,
        tags::HANDOFF,
        tags::HANDOFF,
        "/tmp/p",
        &["/tmp/p"],
    );
    p.match_kind = match_kind::HANDOFF;
    p.catalogue_id = 0;
    let o = observe(&mut c, p, &*clock).lineage.unwrap().tag_origin;
    let me = EntityId::new(BOOT, 30, 6_000);
    assert_eq!(
        handoff(&o),
        Some((me.clone(), MatchKind::Handoff, None)),
        "{o:?}"
    );
    // A child of the payload inherits the origin naming the payload.
    let cat = raw_exec(31, 30, 7_000, tags::HANDOFF, 0, "/usr/bin/cat", &["cat"]);
    let o = observe(&mut c, cat, &*clock).lineage.unwrap().tag_origin;
    assert_eq!(handoff(&o), Some((me, MatchKind::Handoff, None)), "{o:?}");
    // A catalogue hit at the same exec (AGENT, kind exe) names AGENT only.
    let agent = raw_exec(
        40,
        1,
        8_000,
        tags::HANDOFF | tags::AGENT,
        tags::HANDOFF | tags::AGENT,
        "/usr/bin/claude",
        &["claude"],
    );
    let o = observe(&mut c, agent, &*clock).lineage.unwrap().tag_origin;
    let me = EntityId::new(BOOT, 40, 8_000);
    assert_eq!(
        handoff(&o),
        Some((me.clone(), MatchKind::Handoff, None)),
        "{o:?}"
    );
    let a = o.iter().find(|o| o.tag == Tag::Agent).unwrap();
    assert_eq!((&a.entity, a.match_kind), (&me, MatchKind::Exe));
}

/// A payload detached from a web request (`ORPHAN_OF` of `WEB_RUNTIME |
/// WEB_SPAWN`) names the runtime in `lineage.orphan_of`, not the shell that
/// earned `WEB_SPAWN` (`ORPHAN_TRACKED` keeps the web tags for that);
/// its `tag_origin` still names the shell (vmtest `web_runtime_tags`).
#[test]
fn detached_web_payload_is_orphan_of_the_runtime() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let sh = web_session_after_churn(&mut c, &*clock, 0);
    let master = EntityId::new(BOOT, 10, 100);
    let web = tags::WEB_RUNTIME | tags::WEB_SPAWN;
    let mut sleep = raw_exec(
        40,
        1,
        7_000,
        web | tags::ORPHAN_OF,
        0,
        "/bin/sleep",
        &["sleep", "30"],
    );
    sleep.hdr.lineage.parent_tgid_at_fork = 30;
    sleep.hdr.lineage.orphan_of = web;
    let l = observe(&mut c, sleep, &*clock).lineage.unwrap();
    assert_eq!(l.orphan_of, vec![master], "{l:?}");
    let o = l.tag_origin.iter().find(|o| o.tag == Tag::WebSpawn);
    assert_eq!(
        o.map(|o| &o.entity),
        sh.process.as_ref().map(|p| &p.entity_id)
    );
}

fn web_origin(e: &Event) -> Option<EntityId> {
    e.lineage
        .as_ref()?
        .tag_origin
        .iter()
        .find(|o| o.tag == Tag::WebRuntime)
        .map(|o| o.entity.clone())
}

/// The burst detector keys a web session on the spawn's WEB_RUNTIME
/// origin. A live runtime is kept ahead of the cache's FIFO eviction, so a
/// worker forked long after the master still names it; the cache stays
/// within its cap.
#[test]
fn live_web_runtime_outlives_cache_churn() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = EntityCache::new(BOOT.to_owned(), 8);
    let sh = web_session_after_churn(&mut c, &*clock, 20);
    assert_eq!(web_origin(&sh), Some(EntityId::new(BOOT, 10, 100)));
    assert!(c.len() <= 8, "{}", c.len());
    let l = sh.lineage.unwrap();
    assert_eq!(l.chain.first(), Some(&EntityId::new(BOOT, 10, 100)));
}

/// An exited runtime is evicted like anything else: nothing pins it.
#[test]
fn exited_web_runtime_is_evicted_normally() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = EntityCache::new(BOOT.to_owned(), 8);
    let mut master = raw_exec(
        10,
        1,
        100,
        tags::WEB_RUNTIME,
        tags::WEB_RUNTIME,
        "/usr/sbin/webd",
        &["webd"],
    );
    master.hdr.lineage.parent_tgid_at_fork = 1;
    observe(&mut c, master, &*clock);
    let mut exit: RawExit = zeroed();
    exit.hdr = header::<RawExit>(KIND_EXIT, 10, 1, 100, tags::WEB_RUNTIME);
    c.observe(RawEvent::Exit(exit), &*clock);
    for i in 0..20 {
        observe(
            &mut c,
            raw_exec(
                1000 + i,
                1,
                200 + u64::from(i),
                0,
                0,
                "/bin/true",
                &["true"],
            ),
            &*clock,
        );
    }
    assert!(c.chain(&EntityId::new(BOOT, 10, 100)).is_empty());
}

/// More live runtimes than the cache holds: it still never grows past its
/// cap.
#[test]
fn live_web_runtimes_never_grow_the_cache_past_its_cap() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = EntityCache::new(BOOT.to_owned(), 8);
    for i in 0..50u32 {
        let mut m = raw_exec(
            10 + i,
            1,
            100 + u64::from(i),
            tags::WEB_RUNTIME,
            tags::WEB_RUNTIME,
            "/usr/sbin/webd",
            &["webd"],
        );
        m.hdr.lineage.parent_tgid_at_fork = 1;
        observe(&mut c, m, &*clock);
        assert!(c.len() <= 8, "{} after {i}", c.len());
    }
}

/// `n` short-lived processes: each execs and exits.
fn churn(c: &mut EntityCache, clock: &dyn Clock, n: u32) {
    for i in 0..n {
        let start = 1_000 + u64::from(i);
        observe(
            c,
            raw_exec(1000 + i, 1, start, 0, 0, "/bin/true", &["true"]),
            clock,
        );
        observe_exit(c, 1000 + i, 1, start, clock);
    }
}

/// A long-lived process, tagged or not, is not evicted for processes that
/// have come and gone since: its own events keep their executable and
/// origin, and its children their parent.
#[test]
fn a_live_process_outlives_cache_churn() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    for tag in [tags::AGENT, 0] {
        let mut c = EntityCache::new(BOOT.to_owned(), 8);
        let evicted = c.live_evicted();
        let agent = raw_exec(10, 1, 100, tag, tag, "/usr/bin/agent", &["agent"]);
        observe(&mut c, agent, &*clock);
        churn(&mut c, &*clock, 50);
        let me = EntityId::new(BOOT, 10, 100);
        let mut child = raw_exec(20, 10, 5_000, tag, 0, "/bin/cat", &["cat"]);
        child.hdr.lineage.parent_tgid_at_fork = 10;
        let ev = observe(&mut c, child, &*clock);
        let l = ev.lineage.unwrap();
        assert_eq!(l.chain.first(), Some(&me), "tag {tag}: {:?}", l.chain);
        assert_eq!(l.chain.len(), 2);
        if tag != 0 {
            assert_eq!(l.tag_origin[0].entity, me);
        }
        let own = observe_exit(&mut c, 10, 1, 100, &*clock);
        assert_eq!(own.process.unwrap().executable, "/usr/bin/agent");
        assert!(c.len() <= 8, "{}", c.len());
        assert_eq!(evicted.load(Ordering::Relaxed), 0);
    }
}

/// So does one whose exec has no record: with what the early program sent it
/// counts as tagged, although its fork did not.
#[test]
fn a_process_tagged_by_an_exec_without_a_record_is_evicted_last() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = EntityCache::new(BOOT.to_owned(), 8);
    c.fork(&raw_fork(10, 1, 100, 0));
    let agent = raw_exec(10, 1, 100, tags::AGENT, tags::AGENT, "/bin/a", &["a"]);
    c.exec_tags(&exec_tags(&agent));
    for i in 0..10u32 {
        let start = 9_000 + u64::from(i);
        let e = raw_exec(3000 + i, 1, start, 0, 0, "/bin/sleep", &["sleep"]);
        observe(&mut c, e, &*clock);
    }
    let own = observe(
        &mut c,
        raw_exec(10, 1, 100, tags::AGENT, 0, "/bin/b", &["b"]),
        &*clock,
    );
    let me = EntityId::new(BOOT, 10, 100);
    assert_eq!(origins_of(&own), [(Tag::Agent, me, MatchKind::Exe)]);
}

/// With more live processes than the cache holds, some must go: untagged
/// ones first, and each is counted. One that exited is not.
#[test]
fn evicting_a_live_process_is_counted() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = EntityCache::new(BOOT.to_owned(), 8);
    let evicted = c.live_evicted();
    let agent = raw_exec(10, 1, 100, tags::AGENT, tags::AGENT, "/bin/agent", &["a"]);
    observe(&mut c, agent, &*clock);
    churn(&mut c, &*clock, 20);
    assert_eq!(evicted.load(Ordering::Relaxed), 0, "only exited ones went");
    // Fills the cache with live ones; three do not fit.
    for i in 0..10u32 {
        let start = 9_000 + u64::from(i);
        let e = raw_exec(3000 + i, 1, start, 0, 0, "/bin/sleep", &["sleep"]);
        observe(&mut c, e, &*clock);
    }
    assert_eq!(c.len(), 8);
    assert_eq!(evicted.load(Ordering::Relaxed), 3);
    assert!(!c.chain(&EntityId::new(BOOT, 10, 100)).is_empty());
    assert!(c.chain(&EntityId::new(BOOT, 3000, 9_000)).is_empty());
}

/// A pid seen again under another start time: its former owner is gone, even
/// if its exit record was lost. It is evicted first, and not counted.
#[test]
fn a_reused_pid_ends_its_former_owner() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = EntityCache::new(BOOT.to_owned(), 4);
    let evicted = c.live_evicted();
    observe(
        &mut c,
        raw_exec(5, 1, 50, 0, 0, "/bin/init", &["i"]),
        &*clock,
    );
    for i in 0..10u64 {
        // Seconds apart: starts in one clock tick are the same process.
        let start = (i + 1) * 1_000_000_000;
        let e = raw_exec(7, 1, start, tags::AGENT, tags::AGENT, "/bin/a", &["a"]);
        observe(&mut c, e, &*clock);
    }
    assert_eq!(c.len(), 4);
    assert_eq!(evicted.load(Ordering::Relaxed), 0);
    assert!(!c.chain(&EntityId::new(BOOT, 5, 50)).is_empty());
}

/// The processes that run, by pid and start tick, and how often each question
/// was asked.
#[derive(Default)]
struct FakeProc {
    ticks: Mutex<HashMap<u32, u64>>,
    listed: AtomicU64,
    read: AtomicU64,
}

impl FakeProc {
    fn with(ticks: &[(u32, u64)]) -> Arc<Self> {
        Arc::new(Self {
            ticks: Mutex::new(ticks.iter().copied().collect()),
            ..Self::default()
        })
    }
}

struct Proc(Arc<FakeProc>);

impl Procs for Proc {
    fn pids(&self) -> Option<HashSet<u32>> {
        self.0.listed.fetch_add(1, Ordering::Relaxed);
        Some(self.0.ticks.lock().unwrap().keys().copied().collect())
    }
    fn start_ticks(&self, pid: u32) -> std::io::Result<Option<u64>> {
        self.0.read.fetch_add(1, Ordering::Relaxed);
        Ok(self.0.ticks.lock().unwrap().get(&pid).copied())
    }
}

/// The real `/proc`: this process is listed with the start time its own `stat`
/// gives, a child that was waited for is not there.
#[test]
fn proc_tells_who_runs() {
    let me = std::process::id();
    assert!(ProcFs.pids().unwrap().contains(&me));
    let stat = fs::read_to_string("/proc/self/stat").unwrap();
    let ticks = trueroot::entity::stat_start_ticks(&stat);
    assert!(ticks.is_some());
    assert_eq!(ProcFs.start_ticks(me).unwrap(), ticks);
    let mut child = std::process::Command::new("true").spawn().unwrap();
    child.wait().unwrap();
    assert_eq!(ProcFs.start_ticks(child.id()).unwrap(), None);
}

/// A process whose exit record was lost is not kept as if it ran: it goes
/// before one that does, tagged or not, and is not counted. Its pid may belong
/// to another process by then.
#[test]
fn a_lost_exit_record_does_not_push_out_a_live_process() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    for tag in [0, tags::AGENT] {
        let mut c = EntityCache::new(BOOT.to_owned(), 8);
        // Pid 1000 runs too, but as a later process than the one cached.
        let proc = FakeProc::with(&[(10, 100), (1000, 999_999)]);
        c.set_running(Box::new(Proc(proc)), Duration::ZERO);
        let evicted = c.live_evicted();
        let service = raw_exec(10, 1, 100 * SEED_NPT, 0, 0, "/usr/bin/served", &["s"]);
        observe(&mut c, service, &*clock);
        for i in 0..50u32 {
            let start = (200 + u64::from(i)) * SEED_NPT;
            let e = raw_exec(1000 + i, 1, start, tag, 0, "/bin/true", &["true"]);
            observe(&mut c, e, &*clock);
        }
        let own = observe_exit(&mut c, 10, 1, 100 * SEED_NPT, &*clock);
        assert_eq!(own.process.unwrap().executable, "/usr/bin/served", "{tag}");
        assert_eq!(evicted.load(Ordering::Relaxed), 0, "{tag}");
        assert_eq!(c.len(), 8);
    }
}

/// `/proc` is not read for every event, however many processes come and go:
/// not for an eviction, and not for the parent of each new process.
#[test]
fn process_churn_does_not_read_proc_for_every_event() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = EntityCache::new(BOOT.to_owned(), 64);
    // All of them run, so nothing can be marked as ended.
    let all: Vec<(u32, u64)> = (0..20_000)
        .map(|i| (1000 + i, 200 + u64::from(i)))
        .collect();
    let proc = FakeProc::with(&all);
    c.set_running(Box::new(Proc(proc.clone())), Duration::from_secs(3600));
    let unchecked = c.parents_unchecked();
    let begun = Instant::now();
    for (pid, tick) in all {
        // Each is the child of the one before.
        let e = raw_exec(pid, pid - 1, tick * SEED_NPT, 0, 0, "/bin/sh", &["sh"]);
        observe(&mut c, e, &*clock);
    }
    assert_eq!(proc.listed.load(Ordering::Relaxed), 1);
    let read = proc.read.load(Ordering::Relaxed);
    let most = 64 + 1000 * (2 + begun.elapsed().as_secs());
    assert!(read > 0 && read <= most, "{read} reads, at most {most}");
    // Every process but the first has a parent in the cache.
    let unchecked = unchecked.load(Ordering::Relaxed);
    assert!(read + unchecked >= 19_999, "{read} read, {unchecked} not");
}

/// A pid passed from G, whose exit record was lost, to a process that only
/// forks and so has no record: that one's child is not a child of G.
#[test]
fn a_reused_pid_does_not_make_its_former_owner_a_parent() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let g = EntityId::new(BOOT, 7, 100 * SEED_NPT);
    // Whom pid 7 belongs to now, and whether G is the parent of a process
    // started at tick 300. When nobody has it, G ended after that at the
    // latest now: its exit record can still be on the way.
    for (now, expect) in [
        (Some(100), true),
        (Some(200), false),
        (Some(300), true),
        (None, true),
    ] {
        let mut c = cache();
        let proc = FakeProc::with(&now.map(|t| (7, t)).into_iter().collect::<Vec<_>>());
        c.set_running(Box::new(Proc(proc)), Duration::ZERO);
        let e = raw_exec(7, 1, 100 * SEED_NPT, 0, 0, "/bin/g", &["g"]);
        observe(&mut c, e, &*clock);
        let child = raw_exec(20, 7, 300 * SEED_NPT, 0, 0, "/bin/cat", &["cat"]);
        let ev = observe(&mut c, child, &*clock);
        let parent = ev.process.unwrap().parent.map(|p| p.entity_id);
        assert_eq!(parent, expect.then(|| g.clone()), "pid 7 now: {now:?}");
        // The same for a process that is known only by its exit.
        let ev = observe_exit(&mut c, 21, 7, 300 * SEED_NPT, &*clock);
        let parent = ev.process.unwrap().parent.map(|p| p.entity_id);
        assert_eq!(
            parent,
            expect.then(|| g.clone()),
            "exit, pid 7 now: {now:?}"
        );
    }
}

/// A process that cannot be looked up is not one that has ended: the parent
/// stays as it is, and is counted as not checked.
#[test]
fn a_parent_that_cannot_be_looked_up_stays_and_is_counted() {
    struct Unreadable;
    impl Procs for Unreadable {
        fn pids(&self) -> Option<HashSet<u32>> {
            None
        }
        fn start_ticks(&self, _: u32) -> std::io::Result<Option<u64>> {
            Err(std::io::ErrorKind::PermissionDenied.into())
        }
    }
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    c.set_running(Box::new(Unreadable), Duration::ZERO);
    let unchecked = c.parents_unchecked();
    let e = raw_exec(7, 1, 100 * SEED_NPT, 0, 0, "/bin/g", &["g"]);
    observe(&mut c, e, &*clock);
    for (pid, count) in [(20, 1), (21, 2)] {
        let child = raw_exec(pid, 7, 300 * SEED_NPT, 0, 0, "/bin/cat", &["cat"]);
        let parent = observe(&mut c, child, &*clock).process.unwrap().parent;
        let g = EntityId::new(BOOT, 7, 100 * SEED_NPT);
        assert_eq!(parent.map(|p| p.entity_id), Some(g));
        assert_eq!(unchecked.load(Ordering::Relaxed), count);
    }
}

/// Without a procfs of its own the daemon looks nobody up, and the events say
/// so. This process is there, so with one there is an answer.
#[test]
fn without_a_procfs_of_its_own_nobody_is_looked_up() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let me = std::process::id();
    let ticks = ProcFs.start_ticks(me).unwrap().unwrap();
    let npt = trueroot::seed::ns_per_tick();
    let program = std::env::current_dir().unwrap().join("x.sh");
    for (own, path, relative, count) in [
        (true, program.to_str().unwrap(), false, 0),
        (false, "./x.sh", true, 1),
    ] {
        let mut c = cache();
        c.look_up_processes(own, Duration::ZERO);
        let unchecked = c.parents_unchecked();
        let e = raw_exec(me, 1, ticks * npt, 0, 0, "./x.sh", &["x"]);
        let ev = observe(&mut c, e, &*clock);
        assert_eq!(ev.process.unwrap().executable, path);
        assert_eq!(ev.lineage.unwrap().path_relative, relative);
        let child = raw_exec(me + 1, me, (ticks + 1) * npt, 0, 0, "/bin/cat", &["cat"]);
        assert!(
            observe(&mut c, child, &*clock)
                .process
                .unwrap()
                .parent
                .is_some()
        );
        assert_eq!(unchecked.load(Ordering::Relaxed), count, "own: {own}");
    }
}

/// The exit of a pid's later owner says that the former one ended too.
#[test]
fn an_exit_record_ends_the_former_owner_of_its_pid() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let e = raw_exec(7, 1, 100 * SEED_NPT, 0, 0, "/bin/g", &["g"]);
    observe(&mut c, e, &*clock);
    observe_exit(&mut c, 7, 1, 200 * SEED_NPT, &*clock);
    let parent_of = |c: &mut EntityCache, pid, tick| {
        let e = raw_exec(pid, 7, tick * SEED_NPT, 0, 0, "/bin/cat", &["cat"]);
        observe(c, e, &*clock).process.unwrap().parent
    };
    assert!(parent_of(&mut c, 20, 300).is_none());
    assert!(parent_of(&mut c, 21, 150).is_some(), "started before that");
}

/// I4: the new drop counters are optional in `status.json`, so a file
/// written by an older daemon still parses.
#[test]
fn status_drops_without_new_counters_still_parse() {
    use trueroot::status::Drops;
    let d: Drops = serde_json::from_str(
        r#"{"exec":1,"exit":2,"policy_match":3,"scratch_miss":4,"tgid_map_full":5}"#,
    )
    .unwrap();
    assert_eq!((d.exec, d.fork, d.argv_truncated), (1, 0, 0));
    assert_eq!(
        (
            d.guard_scan_incomplete,
            d.guard_argv_unreadable,
            d.ancestor_walk_truncated,
            d.dir_walk_truncated,
            d.file_change,
            d.record_only_limited
        ),
        (0, 0, 0, 0, 0, 0)
    );
    assert_eq!((d.exec_skipped, d.fork_skipped, d.exit_skipped), (0, 0, 0));
}

// ---- W2: the exec tap -----------------------------------------------------

/// Three execs and one exit through a pipeline started by `start`.
fn tap_input(p: &Pipeline) {
    let tx = p.raw_sender();
    tx.send(bytes_of(&raw_exec(10, 1, 100, 0, 0, "/bin/a", &["a"])))
        .unwrap();
    let mut exit: RawExit = zeroed();
    exit.hdr = header::<RawExit>(KIND_EXIT, 10, 1, 100, 0);
    tx.send(bytes_of(&exit)).unwrap();
    tx.send(bytes_of(&raw_exec(20, 1, 200, 0, 0, "/bin/b", &["b"])))
        .unwrap();
    tx.send(bytes_of(&raw_exec(30, 20, 300, 0, 0, "/bin/c", &["c"])))
        .unwrap();
}

#[test]
fn exec_tap_sees_each_exec_with_its_event() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let tapped: Arc<Mutex<Vec<(RawExec, Event)>>> = Arc::default();
    let t = tapped.clone();
    let taps = Taps {
        exec: Some(Box::new(move |raw, ev| {
            t.lock().unwrap().push((*raw, ev.clone()));
        })),
        ..Taps::default()
    };
    let p = Pipeline::start_with_taps(
        cache(),
        vec![Box::new(Collect(seen.clone()))],
        clock,
        16,
        None,
        taps,
    );
    tap_input(&p);
    p.shutdown();
    let seen = seen.lock().unwrap();
    let tapped = tapped.lock().unwrap();
    assert_eq!(seen.len(), 4, "three execs and an exit reach the sinks");
    // The tap saw the execs only, in order, each with the event the sinks got.
    let execs: Vec<&Event> = seen.iter().filter(|e| e.event.action == "exec").collect();
    assert_eq!(tapped.len(), 3);
    for ((raw, ev), sunk) in tapped.iter().zip(execs) {
        assert_eq!(ev, sunk);
        assert_eq!(raw.hdr.tgid, ev.process.as_ref().unwrap().pid);
        assert_eq!(raw.exe, InodeKey { dev: 7, ino: 11 });
    }
}

/// Item 8 D: the canary tap sees each raw record before the entity cache;
/// what it consumes reaches neither the exec tap nor any sink.
#[test]
fn canary_tap_consumes_before_the_cache_and_the_sinks() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let tapped: Arc<Mutex<Vec<u32>>> = Arc::default();
    let t = tapped.clone();
    let offered: Arc<Mutex<Vec<u32>>> = Arc::default();
    let o = offered.clone();
    let taps = Taps {
        exec: Some(Box::new(move |raw, _| t.lock().unwrap().push(raw.hdr.tgid))),
        canary: Some(Box::new(move |raw| {
            let tgid = match raw {
                RawEvent::Exec(e) => e.hdr.tgid,
                RawEvent::Exit(x) => x.hdr.tgid,
                _ => return false,
            };
            o.lock().unwrap().push(tgid);
            tgid == 10
        })),
        ..Taps::default()
    };
    let p = Pipeline::start_with_taps(
        cache(),
        vec![Box::new(Collect(seen.clone()))],
        clock,
        16,
        None,
        taps,
    );
    tap_input(&p);
    p.shutdown();
    assert_eq!(*offered.lock().unwrap(), [10, 10, 20, 30]);
    assert_eq!(*tapped.lock().unwrap(), [20, 30]);
    let pids: Vec<u32> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|e: &Event| e.process.as_ref().unwrap().pid)
        .collect();
    assert_eq!(pids, [20, 30], "pid 10's exec and exit never reach a sink");
}

/// The flag that excuses a late canary round at start is cleared by the
/// decoder when it takes the mark behind the start backlog, not when the
/// mark is queued, and the mark is neither an event nor a decode failure.
#[test]
fn the_start_mark_clears_the_catch_up_after_the_records_before_it() {
    let catching_up = Arc::new(AtomicBool::new(true));
    let at_record: Arc<Mutex<Vec<bool>>> = Arc::default();
    let (a, c) = (at_record.clone(), catching_up.clone());
    let taps = Taps {
        canary: Some(Box::new(move |_| {
            a.lock().unwrap().push(c.load(Ordering::SeqCst));
            true
        })),
        catching_up: Some(catching_up.clone()),
        ..Taps::default()
    };
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let p = Pipeline::start_with_taps(cache(), vec![], clock, 16, None, taps);
    tap_input(&p);
    p.raw_sender().send(START_DONE).unwrap();
    tap_input(&p);
    let stats = p.shutdown();
    assert_eq!(
        *at_record.lock().unwrap(),
        [true, true, true, true, false, false, false, false]
    );
    assert!(!catching_up.load(Ordering::SeqCst));
    assert_eq!(stats.decode, DecodeStats::default());
}

/// `Taps::pause` (`--test-pause-decoder-ms`): the decoder takes nothing
/// while it sleeps, so the queue fills to its last slot, and what was queued
/// is delivered afterwards.
#[test]
fn a_paused_decoder_leaves_the_queue_full() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let p = Pipeline::start_with_taps(
        cache(),
        vec![Box::new(Collect(seen.clone()))],
        FakeClock::at("2026-11-24T12:00:00Z"),
        4,
        None,
        Taps {
            pause: Duration::from_millis(500),
            ..Taps::default()
        },
    );
    let tx = p.raw_sender();
    let exec = |pid: u32| {
        let start_ns = u64::from(pid) * 100;
        bytes_of(&raw_exec(pid, 1, start_ns, 0, 0, "/bin/a", &["a"]))
    };
    for pid in 10..14 {
        tx.try_send(exec(pid)).unwrap();
    }
    // Time for a decoder that does not pause to take them.
    std::thread::sleep(Duration::from_millis(50));
    let fifth = tx.try_send(exec(14));
    assert!(matches!(fifth, Err(TrySendError::Full(_))), "{fifth:?}");
    drop(tx);
    p.shutdown();
    assert_eq!(seen.lock().unwrap().len(), 4);
}

/// What a stop returns, if it ends: the decoder has 30 s.
fn stopped(p: Pipeline) -> Option<PipelineSnapshot> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || tx.send(p.shutdown()));
    rx.recv_timeout(Duration::from_secs(45)).ok()
}

/// What it has delivered by then is written, and the sinks are closed.
#[test]
fn a_stop_does_not_wait_for_a_decoder_that_hangs() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (_let_go, hang) = mpsc::channel::<()>();
    let exec = move |e: &RawExec, _: &Event| {
        if e.hdr.tgid == 11 {
            let _ = hang.recv();
        }
    };
    let p = Pipeline::start_with_taps(
        cache(),
        vec![Box::new(Collect(seen.clone()))],
        FakeClock::at("2026-11-24T12:00:00Z"),
        4,
        None,
        Taps {
            exec: Some(Box::new(exec)),
            ..Taps::default()
        },
    );
    let tx = p.raw_sender();
    for pid in 10..13 {
        let start_ns = u64::from(pid) * 100;
        let e = raw_exec(pid, 1, start_ns, 0, 0, "/bin/a", &["a"]);
        tx.send(bytes_of(&e)).unwrap();
    }
    drop(tx);
    assert!(stopped(p).is_some(), "the stop in time");
    let written: Vec<_> = seen.lock().unwrap().iter().map(event_pid).collect();
    assert_eq!(written, [Some(10)]);
    assert_eq!(Arc::strong_count(&seen), 1, "the sink is dropped");
}

/// Nor for a thread that hangs and has a sender for events, as the one for
/// responses does.
#[test]
fn a_stop_does_not_wait_for_who_keeps_an_event_sender() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let p = Pipeline::start(
        cache(),
        vec![Box::new(Collect(seen.clone()))],
        FakeClock::at("2026-11-24T12:00:00Z"),
        4,
        None,
    );
    let _kept = p.event_sender();
    let e = raw_exec(10, 1, 1000, 0, 0, "/bin/a", &["a"]);
    p.raw_sender().send(bytes_of(&e)).unwrap();
    assert!(stopped(p).is_some(), "the stop in time");
    let written: Vec<_> = seen.lock().unwrap().iter().map(event_pid).collect();
    assert_eq!(written, [Some(10)]);
    assert_eq!(Arc::strong_count(&seen), 1, "the sink is dropped");
}

/// Every kind of event the daemon can write (one golden each), sent the way
/// the scanner, the detector, file integrity and response send theirs, and
/// the kernel's own records: every sink sees the host and the agent, also on
/// an event that came in with someone else's.
#[test]
fn every_event_kind_reaches_the_sinks_with_host_and_agent() {
    let state = tempfile::tempdir().unwrap();
    let identity = trueroot::identity::Identity::load(state.path(), state.path());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let p = Pipeline::start_with_taps(
        cache(),
        vec![Box::new(Collect(seen.clone()))],
        FakeClock::at("2026-11-24T12:00:00Z"),
        64,
        None,
        Taps {
            identity: Some(identity.clone()),
            ..Taps::default()
        },
    );
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../trueroot-events/tests/golden"
    );
    let mut sent = 0;
    for f in std::fs::read_dir(dir).unwrap() {
        let text = std::fs::read_to_string(f.unwrap().path()).unwrap();
        let e: Event = serde_json::from_str(&text).unwrap();
        for host in [None, e.host.clone()] {
            let e = Event {
                host,
                agent: None,
                ..e.clone()
            };
            p.event_sender().send(e).unwrap();
            sent += 1;
        }
    }
    assert!(sent >= 56, "{sent}");
    tap_input(&p);
    p.shutdown();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), sent + 4, "the goldens, three execs and an exit");
    for e in seen.iter() {
        let host = e.host.as_ref().unwrap();
        assert!(!host.name.is_empty(), "{}", e.event.action);
        assert_eq!(host.id, identity.host_id(), "{}", e.event.action);
        assert_eq!(host.os.is_some(), e.event.action == "coverage");
        let agent = e.agent.as_ref().unwrap();
        assert_eq!(agent.r#type, "trueroot");
        assert_eq!(agent.version, trueroot::identity::agent_version());
    }
}

#[test]
fn start_without_taps_is_unchanged() {
    let run = |with_default_taps: bool| {
        let clock = FakeClock::at("2026-11-24T12:00:00Z");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sinks: Vec<Box<dyn EventSink + Send>> = vec![Box::new(Collect(seen.clone()))];
        let p = if with_default_taps {
            Pipeline::start_with_taps(cache(), sinks, clock, 16, None, Taps::default())
        } else {
            Pipeline::start(cache(), sinks, clock, 16, None)
        };
        tap_input(&p);
        let stats = p.shutdown();
        let events = seen.lock().unwrap().clone();
        (stats, events)
    };
    let (plain_stats, plain) = run(false);
    let (tap_stats, tapped) = run(true);
    assert_eq!(plain.len(), 4);
    assert_eq!(plain_stats, tap_stats);
    // Event ids are random; everything else is the same.
    let fixed = plain[0].event.id;
    let strip = |mut v: Vec<Event>| {
        for e in &mut v {
            e.event.id = fixed;
        }
        v
    };
    assert_eq!(strip(plain), strip(tapped));
}

/// W3: the file-integrity worker holds a package manager's changes until
/// the manager exits, so it is told of that exit and of no other; a
/// file-change record goes to it with its writer and is not an event.
#[test]
fn pkg_exit_is_forwarded_only_for_pkg_tagged() {
    use trueroot::fim::{self, FimMsg};
    use trueroot_common::{KIND_FILE_CHANGE, RawFileChange, fim_op};

    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (handle, rx) = fim::channel(16);
    let p = Pipeline::start(
        cache(),
        vec![Box::new(Collect(seen.clone()))],
        clock,
        16,
        Some(handle),
    );
    let tx = p.raw_sender();
    let mut plain: RawExit = zeroed();
    plain.hdr = header::<RawExit>(KIND_EXIT, 10, 1, 100, 0);
    let mut pkg: RawExit = zeroed();
    pkg.hdr = header::<RawExit>(KIND_EXIT, 20, 1, 200, tags::PKG_MANAGER);
    let mut change: RawFileChange = zeroed();
    change.hdr = header::<RawFileChange>(KIND_FILE_CHANGE, 20, 1, 200, tags::PKG_MANAGER);
    change.op = fim_op::OPEN_WRITE;
    let mut close: RawFileChange = zeroed();
    close.hdr = header::<RawFileChange>(KIND_FILE_CHANGE, 0, 0, 0, 0);
    close.op = fim_op::CLOSE_WRITE;
    for b in [
        bytes_of(&raw_exec(
            20,
            1,
            200,
            tags::PKG_MANAGER,
            tags::PKG_MANAGER,
            "/usr/bin/dpkg",
            &["dpkg"],
        )),
        bytes_of(&change),
        bytes_of(&close),
        bytes_of(&plain),
        bytes_of(&pkg),
    ] {
        tx.send(b).unwrap();
    }
    drop(tx);
    p.shutdown();

    let got: Vec<FimMsg> = rx.try_iter().collect();
    assert_eq!(got.len(), 3, "two changes and one exit");
    let FimMsg::Change { raw, writer } = &got[0] else {
        panic!("a change first");
    };
    assert_eq!(raw.op, fim_op::OPEN_WRITE);
    let (process, _, lineage) = &**writer.as_ref().expect("the header names the writer");
    assert_eq!(process.entity_id, EntityId::new(BOOT, 20, 200));
    assert_eq!(lineage.tags, Some(vec![Tag::PkgManager]));
    assert!(matches!(&got[1], FimMsg::Change { writer: None, .. }));
    assert!(matches!(&got[2], FimMsg::Exit(id) if *id == EntityId::new(BOOT, 20, 200)));
    let actions: Vec<String> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|e| e.event.action.clone())
        .collect();
    assert_eq!(actions, ["exec", "exit", "exit"]);
}

fn raw_av_hit(kind: u32, effective: u32) -> trueroot_common::RawAvHit {
    let mut r: trueroot_common::RawAvHit = zeroed();
    r.hdr =
        header::<trueroot_common::RawAvHit>(trueroot_common::KIND_AV_HIT, 10, 1, 100, tags::AGENT);
    r.kind = kind;
    r.effective = effective;
    r.object = InodeKey {
        dev: 259,
        ino: 131_077,
    };
    r.rule_ref = 7;
    put(&mut r.path, "libexample.so");
    r
}

/// W2 Task 17: a kernel hit is an `av_hit` whose `lineage.reason` is the
/// hit kind. The kernel sent the file's name only (`path_full` 0), which
/// is not a path: the event names the file by inode and device.
#[test]
fn av_hit_event_carries_kind_in_reason_and_no_basename_path() {
    use trueroot_common::av_hit_kind;
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    let r = raw_av_hit(av_hit_kind::KNOWN_BAD_MMAP, 1);
    assert!(matches!(decode(&bytes_of(&r)), Ok(RawEvent::AvHit(d)) if d == r));
    let ev = c.observe(RawEvent::AvHit(r), &*clock).expect("an event");
    assert_eq!(ev.event.action, "av_hit");
    assert_eq!(ev.event.kind, "alert");
    assert_eq!(ev.event.category, vec!["malware"]);
    assert_eq!(ev.event.outcome.as_deref(), Some("failure"));
    assert_eq!(ev.process.as_ref().map(|p| p.pid), Some(10));
    assert_eq!(ev.user.as_ref().map(|u| u.id.as_str()), Some("1000"));
    assert!(ev.rule.is_none());
    let f = ev.file.unwrap();
    assert_eq!(f.path, "");
    assert_eq!(
        (f.inode.as_deref(), f.device.as_deref()),
        (Some("131077"), Some("259"))
    );
    let l = ev.lineage.unwrap();
    assert_eq!(l.effective, Some(Effective::Denied));
    assert_eq!(l.reason.as_deref(), Some("known_bad_mmap"));
    assert_eq!(l.tags, Some(vec![Tag::Agent]));
    assert_eq!(l.scan.unwrap().trigger.as_deref(), Some("hit"));

    // An absolute path from the kernel is the event's path; audit is not
    // a failure.
    let mut full = raw_av_hit(av_hit_kind::KNOWN_BAD_MMAP, 0);
    full.path_full = 1;
    full.path = zeroed();
    put(&mut full.path, "/opt/app/libexample.so");
    let ev = c.observe(RawEvent::AvHit(full), &*clock).unwrap();
    assert_eq!(ev.file.unwrap().path, "/opt/app/libexample.so");
    assert_eq!(ev.event.outcome.as_deref(), Some("success"));
    assert_eq!(ev.lineage.unwrap().effective, Some(Effective::Audit));
}

/// A write open is a scan trigger and an unknown kind is nothing this
/// build knows: neither is an event.
#[test]
fn write_open_builds_no_event() {
    use trueroot_common::av_hit_kind;
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let mut c = cache();
    for kind in [av_hit_kind::WRITE_OPEN, 0, 99] {
        let r = raw_av_hit(kind, 0);
        assert!(c.observe(RawEvent::AvHit(r), &*clock).is_none(), "{kind}");
    }
    // An effective value this build does not know is still reported.
    let r = raw_av_hit(av_hit_kind::KNOWN_BAD_MMAP, 9);
    let l = c.observe(RawEvent::AvHit(r), &*clock).unwrap().lineage;
    assert_eq!(
        l.unwrap().reason.as_deref(),
        Some("known_bad_mmap; decode problem: unknown effective value 9")
    );
}

// ---- a queue of its own for each file feed --------------------------------

/// Notes each event it is given, then waits until the test lets go.
struct Stuck {
    seen: Arc<Mutex<Vec<Event>>>,
    release: std::sync::mpsc::Receiver<()>,
}

impl EventSink for Stuck {
    fn write(&mut self, e: &Event) -> std::io::Result<()> {
        self.seen.lock().unwrap().push(e.clone());
        // An error means the test dropped the sender: write on.
        let _ = self.release.recv();
        Ok(())
    }
}

const STALL: Duration = Duration::from_millis(100);

/// Longer than anything here takes, on a busy machine too.
const LONG: Duration = Duration::from_secs(60);

/// A queue of `depth` events for a sink that must not take longer than
/// `stall` for one write.
fn limits(depth: usize, stall: Duration) -> Limits {
    Limits {
        depth,
        bytes: 64 << 20,
        stall,
        behind: LONG,
        stop: LONG,
    }
}

/// True once `ok` holds, false after [`LONG`].
fn eventually(mut ok: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + LONG;
    while !ok() {
        if Instant::now() > end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    true
}

/// Takes `each` for a write, and panics on the pids in `panics`.
struct Slow {
    each: Duration,
    panics: &'static [u32],
    seen: Arc<Mutex<Vec<Event>>>,
}

impl EventSink for Slow {
    fn write(&mut self, e: &Event) -> std::io::Result<()> {
        std::thread::sleep(self.each);
        let pid = e.process.as_ref().unwrap().pid;
        assert!(!self.panics.contains(&pid), "a bug in the sink");
        self.seen.lock().unwrap().push(e.clone());
        Ok(())
    }
}

fn pids(events: &Mutex<Vec<Event>>) -> Vec<u32> {
    let events = events.lock().unwrap();
    events
        .iter()
        .map(|e| e.process.as_ref().unwrap().pid)
        .collect()
}

/// A file feed whose write does not return (a frozen or hung file system)
/// stops neither the other sinks nor the decoder. What its queue has no room
/// for is counted; the queue keeps room for alerts, and goes out when the
/// write returns.
#[test]
fn a_stuck_sink_stops_only_itself() {
    let (stuck, others) = (Arc::default(), Arc::new(Mutex::new(Vec::new())));
    let stats = Arc::new(EcsStats::default());
    let (hold, release) = std::sync::mpsc::channel();
    let sink = Stuck {
        seen: Arc::clone(&stuck),
        release,
    };
    let queued =
        QueuedSink::spawn("test-feed", sink, |_| true, stats.clone(), limits(4, STALL)).unwrap();
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let p = Pipeline::start(
        cache(),
        vec![Box::new(queued), Box::new(Collect(others.clone()))],
        clock.clone(),
        64,
        None,
    );
    let tx = p.raw_sender();
    for pid in 10..50 {
        let e = raw_exec(pid, 1, u64::from(pid), 0, 0, "/bin/a", &["a"]);
        tx.send(bytes_of(&e)).unwrap();
    }
    let all = eventually(|| others.lock().unwrap().len() == 40);
    let mut alert = sample_events(&clock, 1).remove(0);
    alert.event.action = "policy_match".into();
    p.event_sender().send(alert).unwrap();
    let alert_too = eventually(|| others.lock().unwrap().len() == 41);
    let dropped = stats.dropped_queue.load(Ordering::Relaxed);
    // Let go before any assert: a stop waits for the write.
    drop(hold);
    drop(tx);
    p.shutdown();
    assert!(all, "the other sink got the events while one was stuck");
    assert!(alert_too);
    let stuck = stuck.lock().unwrap();
    assert_eq!(dropped, 35, "one being written, four queued");
    assert_eq!(stuck.len(), 6);
    assert_eq!(stuck[5].event.action, "policy_match");
}

/// A coverage event is never counted as a drop, on a stuck feed either; it
/// has a counter of its own.
#[test]
fn a_stuck_sink_does_not_count_coverage_events() {
    let stats = Arc::new(EcsStats::default());
    let (hold, release) = std::sync::mpsc::channel();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Stuck {
        seen: seen.clone(),
        release,
    };
    let mut q =
        QueuedSink::spawn("test-feed", sink, |_| true, stats.clone(), limits(1, STALL)).unwrap();
    let mut e = sample_events(&FakeClock::at("2026-11-24T12:00:00Z"), 1).remove(0);
    e.event.action = "coverage".into();
    for _ in 0..1_100 {
        q.write(&e).unwrap();
        assert!(eventually(|| !seen.lock().unwrap().is_empty()));
    }
    assert_eq!(stats.dropped_queue.load(Ordering::Relaxed), 0);
    let status = trueroot::status::EcsStatus::from_stats(&stats);
    // One is being written, 1 + 1024 are queued.
    assert_eq!(status.dropped_coverage, 74);
    assert_eq!(status.dropped(), 0);
    e.event.action = "policy_match".into();
    q.write(&e).unwrap();
    assert_eq!(stats.dropped_queue.load(Ordering::Relaxed), 1);
    drop(hold);
}

/// A sink that is only slow holds the pipeline back, as it always did, and
/// loses nothing: a backlog at start or stop reaches the file whole.
#[test]
fn a_slow_sink_loses_nothing() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let stats = Arc::new(EcsStats::default());
    let slow = Slow {
        each: Duration::from_millis(1),
        panics: &[],
        seen: seen.clone(),
    };
    let limits = limits(4, LONG);
    let queued = QueuedSink::spawn("test-feed", slow, |_| true, stats.clone(), limits).unwrap();
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let p = Pipeline::start(cache(), vec![Box::new(queued)], clock, 4, None);
    let tx = p.raw_sender();
    for pid in 10..210 {
        let e = raw_exec(pid, 1, u64::from(pid), 0, 0, "/bin/a", &["a"]);
        tx.send(bytes_of(&e)).unwrap();
    }
    drop(tx);
    p.shutdown();
    assert_eq!(pids(&seen), (10..210).collect::<Vec<_>>());
    assert_eq!(stats.dropped_queue.load(Ordering::Relaxed), 0);
}

/// A feed that is too slow for good does not hold the others to its own rate,
/// although no write is stuck and no event waits long in its short queue. What
/// it misses is counted, and its status says so until it has caught up. Then a
/// burst is waited for again.
#[test]
fn a_sink_that_cannot_keep_up_stops_only_itself() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let stats = Arc::new(EcsStats::default());
    let slow = Slow {
        each: Duration::from_millis(50),
        panics: &[],
        seen: seen.clone(),
    };
    // The queue turns over in 200 ms, far below the limit.
    let limits = Limits {
        behind: Duration::from_secs(1),
        ..limits(4, LONG)
    };
    let mut q = QueuedSink::spawn("test-feed", slow, |_| true, stats.clone(), limits).unwrap();
    let stalled = || trueroot::status::EcsStatus::from_stats(&stats).stalled;
    let dropped = || stats.dropped_queue.load(Ordering::Relaxed);
    let event = sample_events(&FakeClock::at("2026-11-24T12:00:00Z"), 1).remove(0);
    let mut sent = 0;
    while !stalled() {
        assert!(sent < 200, "held back for every one of {sent} events");
        q.write(&event).unwrap();
        sent += 1;
    }
    let written = seen.lock().unwrap().len();
    for _ in 0..1000 {
        q.write(&event).unwrap();
        sent += 1;
    }
    let meanwhile = seen.lock().unwrap().len() - written;
    assert!(meanwhile < 500, "held back while {meanwhile} were written");
    let all = |sent| eventually(|| seen.lock().unwrap().len() as u64 + dropped() == sent);
    assert!(all(sent), "each event is written or counted");
    // The last write is noted before the queue is seen to be empty.
    assert!(eventually(|| !stalled()), "it has caught up since");
    let before = dropped();
    for _ in 0..8 {
        q.write(&event).unwrap();
        sent += 1;
    }
    assert!(all(sent));
    assert_eq!(dropped(), before, "a short burst loses nothing");
}

/// While a feed that was too slow gets no more patience, its status says so:
/// not only until half its queue is written.
#[test]
fn a_feed_reads_as_stuck_until_it_may_hold_others_back_again() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let stats = Arc::new(EcsStats::default());
    let (step, release) = std::sync::mpsc::channel();
    let sink = Stuck {
        seen: seen.clone(),
        release,
    };
    let limits = Limits {
        behind: Duration::ZERO,
        ..limits(4, LONG)
    };
    let mut q = QueuedSink::spawn("test-feed", sink, |_| true, stats.clone(), limits).unwrap();
    let behind = || stats.behind.load(Ordering::Relaxed);
    let writes = |n| eventually(|| seen.lock().unwrap().len() == n);
    let event = sample_events(&FakeClock::at("2026-11-24T12:00:00Z"), 1).remove(0);
    q.write(&event).unwrap();
    assert!(writes(1));
    for _ in 0..5 {
        q.write(&event).unwrap();
    }
    assert!(behind(), "the last of them found no room");
    // One is left in the queue.
    for _ in 0..3 {
        step.send(()).unwrap();
    }
    assert!(writes(4));
    assert!(behind(), "the wait is still used up");
    drop(step);
    assert!(eventually(|| !behind()));
}

/// A stop does not wait until a slow feed has written a full queue. What is
/// left is counted.
#[test]
fn a_stop_behind_a_slow_sink_ends_in_time() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let stats = Arc::new(EcsStats::default());
    let slow = Slow {
        each: Duration::from_millis(50),
        panics: &[],
        seen: seen.clone(),
    };
    let limits = Limits {
        stop: Duration::from_millis(500),
        ..limits(400, LONG)
    };
    let mut q = QueuedSink::spawn("test-feed", slow, |_| true, stats.clone(), limits).unwrap();
    for e in sample_events(&FakeClock::at("2026-11-24T12:00:00Z"), 400) {
        q.write(&e).unwrap();
    }
    // All of it takes 20 s.
    drop(q);
    let dropped = stats.dropped_queue.load(Ordering::Relaxed);
    let written = seen.lock().unwrap().len() as u64;
    assert!(written > 0 && dropped > 0, "{written} and {dropped}");
    // The write under way counts as lost, and can have arrived since.
    assert!(
        (400..=401).contains(&(written + dropped)),
        "{written} and {dropped}"
    );
}

/// Its file does not close.
struct StuckClose(std::sync::mpsc::Receiver<()>);

impl EventSink for StuckClose {
    fn write(&mut self, _: &Event) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for StuckClose {
    fn drop(&mut self) {
        let _ = self.0.recv();
    }
}

/// A stop does not wait for good until the sink has closed its file.
#[test]
fn a_stop_does_not_wait_for_a_stuck_close() {
    let stats = Arc::new(EcsStats::default());
    let (hold, release) = std::sync::mpsc::channel();
    let limits = Limits {
        stop: STALL,
        ..limits(4, LONG)
    };
    let sink = StuckClose(release);
    let mut q = QueuedSink::spawn("test-feed", sink, |_| true, stats.clone(), limits).unwrap();
    let event = sample_events(&FakeClock::at("2026-11-24T12:00:00Z"), 1).remove(0);
    q.write(&event).unwrap();
    let stop = std::thread::spawn(move || drop(q));
    let stopped = eventually(|| stop.is_finished());
    drop(hold);
    stop.join().unwrap();
    assert!(stopped);
}

/// On a feed that is stuck an alert finds room as long as telemetry is queued.
/// The oldest goes: the newest is what led to the alert.
#[test]
fn an_alert_takes_the_place_of_queued_telemetry() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let stats = Arc::new(EcsStats::default());
    let (hold, release) = std::sync::mpsc::channel();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Stuck {
        seen: seen.clone(),
        release,
    };
    let mut q =
        QueuedSink::spawn("test-feed", sink, |_| true, stats.clone(), limits(4, STALL)).unwrap();
    for e in sample_events(&clock, 5) {
        q.write(&e).unwrap();
        assert!(eventually(|| !seen.lock().unwrap().is_empty()));
    }
    let mut alert = sample_events(&clock, 1).remove(0);
    alert.event.action = "policy_match".into();
    for _ in 0..1024 + 2 {
        q.write(&alert).unwrap();
    }
    let dropped = stats.dropped_queue.load(Ordering::Relaxed);
    drop(hold);
    drop(q);
    let mut telemetry = pids(&seen);
    assert_eq!(telemetry.len(), 3 + 1024 + 2, "every alert is written");
    telemetry.truncate(3);
    // 100 was being written, 101 to 104 were queued.
    assert_eq!(telemetry, [100, 103, 104]);
    assert_eq!(dropped, 2);
}

/// The queue is bounded by memory too: large events fill it sooner.
#[test]
fn a_feed_queue_is_bounded_by_bytes() {
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let stats = Arc::new(EcsStats::default());
    let (hold, release) = std::sync::mpsc::channel();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Stuck {
        seen: seen.clone(),
        release,
    };
    let limits = Limits {
        bytes: 100_000,
        ..limits(4096, STALL)
    };
    let mut q = QueuedSink::spawn("test-feed", sink, |_| true, stats.clone(), limits).unwrap();
    let mut e = sample_events(&clock, 1).remove(0);
    e.process.as_mut().unwrap().args = vec![String::new(); 512];
    for _ in 0..101 {
        q.write(&e).unwrap();
        assert!(eventually(|| !seen.lock().unwrap().is_empty()));
    }
    let queued = 100 - stats.dropped_queue.load(Ordering::Relaxed);
    drop(hold);
    drop(q);
    // Each takes some 16 KB.
    assert!((4..=7).contains(&queued), "{queued} queued");
}

/// A panic in a sink costs the event that caused it, which is counted. The
/// feed and the others go on.
#[test]
fn a_panic_in_a_queued_sink_is_counted_and_survived() {
    let (seen, others) = (Arc::default(), Arc::new(Mutex::new(Vec::new())));
    let stats = Arc::new(EcsStats::default());
    let sink = Slow {
        each: Duration::ZERO,
        panics: &[12],
        seen: Arc::clone(&seen),
    };
    let limits = limits(4, LONG);
    let queued = QueuedSink::spawn("test-feed", sink, |_| true, stats.clone(), limits).unwrap();
    let clock = FakeClock::at("2026-11-24T12:00:00Z");
    let sinks: Vec<Box<dyn EventSink + Send>> =
        vec![Box::new(queued), Box::new(Collect(others.clone()))];
    let p = Pipeline::start(cache(), sinks, clock, 64, None);
    let tx = p.raw_sender();
    for pid in 10..50 {
        let e = raw_exec(pid, 1, u64::from(pid), 0, 0, "/bin/a", &["a"]);
        tx.send(bytes_of(&e)).unwrap();
    }
    drop(tx);
    p.shutdown();
    assert_eq!(others.lock().unwrap().len(), 40);
    let expect: Vec<u32> = (10..50).filter(|p| *p != 12).collect();
    assert_eq!(pids(&seen), expect);
    let status = trueroot::status::EcsStatus::from_stats(&stats);
    assert_eq!((status.write_errors, status.dropped_queue), (1, 0));
    assert!(!status.stalled);
}

/// A stop does not wait for a write that never returns. That one and what is
/// queued behind it are counted.
#[test]
fn a_stop_with_a_stuck_write_counts_the_queue() {
    let stats = Arc::new(EcsStats::default());
    let (hold, release) = std::sync::mpsc::channel();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Stuck {
        seen: seen.clone(),
        release,
    };
    let limits = Limits {
        stop: STALL,
        ..limits(16, STALL)
    };
    let mut q = QueuedSink::spawn("test-feed", sink, |_| true, stats.clone(), limits).unwrap();
    let mut events = sample_events(&FakeClock::at("2026-11-24T12:00:00Z"), 8);
    events[7].event.action = "coverage".into();
    for e in &events {
        q.write(e).unwrap();
    }
    assert!(eventually(|| !seen.lock().unwrap().is_empty()));
    let stop = std::thread::spawn(move || drop(q));
    let stopped = eventually(|| stop.is_finished());
    let status = trueroot::status::EcsStatus::from_stats(&stats);
    drop(hold);
    stop.join().unwrap();
    assert!(stopped, "the stop did not wait for the write");
    assert_eq!(status.dropped_queue, 7);
    assert_eq!(status.dropped_coverage, 1);
}

/// The status of a feed says that its write is stuck once that has lasted.
#[test]
fn a_write_that_does_not_return_reads_as_stalled() {
    let stats = EcsStats::default();
    let stalled = || trueroot::status::EcsStatus::from_stats(&stats).stalled;
    assert!(!stalled());
    *stats.writing_since.lock().unwrap() = Some(Instant::now());
    assert!(!stalled(), "only just begun");
    *stats.writing_since.lock().unwrap() = Instant::now().checked_sub(STALL_AFTER);
    assert!(stalled());
}

/// Runs the canary's child as the kernel and the ring reader show it: its
/// records are in the pipeline's queue at once, or never when `suppressed`.
struct Kernel {
    tx: std::sync::mpsc::SyncSender<Vec<u8>>,
    suppressed: bool,
}

const CANARY_PID: u32 = 4000;

impl Launch for Kernel {
    fn nonce(&mut self) -> std::io::Result<[u8; 12]> {
        Ok([0xab; 12])
    }

    fn spawn(&mut self, nonce: &[u8; 12]) -> std::io::Result<Option<u32>> {
        if !self.suppressed {
            let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
            let argv = ["/proc/self/exe", "canary", &hex];
            let e = raw_exec(CANARY_PID, 1, 1, 0, 0, "/usr/bin/trueroot", &argv);
            let mut x: RawExit = zeroed();
            x.hdr = header::<RawExit>(KIND_EXIT, CANARY_PID, 1, 1, 0);
            self.tx.send(bytes_of(&e)).unwrap();
            self.tx.send(bytes_of(&x)).unwrap();
        }
        Ok(Some(CANARY_PID))
    }
}

/// The verdict on a canary issued behind a burst that a slow feed works off:
/// for 1.4 s the pipeline cannot take the canary's records, and the deadline
/// is 0.3 s. Nothing is lost.
fn canary_behind_a_slow_feed(suppressed: bool) -> (Verdict, Duration) {
    let limits = Limits {
        behind: Duration::from_secs(4),
        stop: Duration::ZERO,
        ..limits(4, Duration::from_secs(1))
    };
    let slow = Slow {
        each: Duration::from_millis(200),
        panics: &[],
        seen: Arc::default(),
    };
    let feed = QueuedSink::spawn("test-feed", slow, |_| true, Arc::default(), limits).unwrap();
    let rounds = Arc::new(Mutex::new(Rounds::new(300_000_000)));
    let matcher = Matcher::new(rounds.clone(), InodeKey { dev: 7, ino: 11 });
    let taps = Taps {
        canary: Some(Box::new(move |raw| {
            matcher.consume(raw, boottime_ns().unwrap())
        })),
        ..Taps::default()
    };
    let clock = FakeClock::at("2026-12-24T12:00:00Z");
    let p = Pipeline::start_with_taps(cache(), vec![Box::new(feed)], clock, 16, None, taps);
    // The feed holds 5, the threads one each, the queue between them 16: 7
    // wait in front of the canary, in a queue with room for 16.
    for pid in 100..130 {
        let e = raw_exec(pid, 1, 1, 0, 0, "/usr/bin/x", &["x"]);
        p.raw_sender().send(bytes_of(&e)).unwrap();
    }
    let kernel = Kernel {
        tx: p.raw_sender(),
        suppressed,
    };
    let mut canary = Canary::new(rounds, kernel, u64::MAX);
    let begun = Instant::now();
    let verdict = loop {
        // The daemon's tick.
        let sampled_ns = boottime_ns().unwrap();
        let noise = Noise {
            losses: 0,
            paused: false,
            sampled_ns,
            decoded_ns: p.decoded_ns(),
        };
        if let Some(v) = canary.tick(sampled_ns, noise) {
            break v;
        }
        p.mark(sampled_ns);
        assert!(begun.elapsed() < Duration::from_secs(20), "no verdict");
        std::thread::sleep(Duration::from_millis(50));
    };
    let after = begun.elapsed();
    drop(canary);
    p.shutdown();
    (verdict, after)
}

/// The defect: a feed can hold the pipeline back for longer than the canary's
/// deadline, with no loss to excuse the delay.
#[test]
fn a_canary_behind_a_slow_feed_is_late_not_missing() {
    let (verdict, after) = canary_behind_a_slow_feed(false);
    assert_eq!(verdict, Verdict::Late, "after {after:?}");
}

/// The slow feed is no excuse for a canary that never comes.
#[test]
fn a_suppressed_canary_behind_a_slow_feed_is_missing() {
    let (verdict, after) = canary_behind_a_slow_feed(true);
    assert_eq!(verdict, Verdict::Missing, "after {after:?}");
}
