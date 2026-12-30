//! W4: net records through the entity cache.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use trueroot::clock::{Clock, FakeClock};
use trueroot::decode::RawEvent;
use trueroot::entity::EntityCache;
use trueroot::net_names::{NameTable, NetUserStats};
use trueroot::seed::SeedProc;
use trueroot_common::net::{RawDnsLearn, RawNetConn, grade, op, reason, v4_mapped, verdict};
use trueroot_common::{
    KIND_DNS_LEARN, KIND_EXEC, KIND_EXIT, KIND_FORK, KIND_NET_CONN, RAW_VERSION, RawExec, RawExit,
    RawFork, match_kind, tags,
};
use trueroot_events::{Effective, EntityId, Event, Mode, Tag};

const BOOT: &str = "0123456789abcdef0123456789abcdef";

fn zeroed<T: Copy>() -> T {
    // SAFETY: only instantiated with padding-free `repr(C)` PODs.
    unsafe { std::mem::zeroed() }
}

/// A clock that also knows boot time (60 s), so a kernel timestamp maps to
/// a distinct wall time; `FakeClock` alone stamps everything `now`.
struct BootClock(FakeClock);

impl Clock for BootClock {
    fn now_utc(&self) -> jiff::Timestamp {
        self.0.now_utc()
    }

    fn boot_ns(&self) -> Option<u64> {
        Some(60_000_000_000)
    }
}

fn clock() -> BootClock {
    BootClock(FakeClock::new("2026-12-01T10:00:00Z".parse().unwrap()))
}

fn cache(names: usize) -> (EntityCache, Arc<NetUserStats>) {
    let mut c = EntityCache::new(BOOT.into(), 64);
    let stats = Arc::new(NetUserStats::default());
    c.set_net(NameTable::new(names), stats.clone());
    (c, stats)
}

/// Makes pid 4242 known to the cache, tagged `PKG_INSTALL`.
fn exec(c: &mut EntityCache) {
    let mut e: RawExec = zeroed();
    e.hdr.kind = KIND_EXEC;
    e.hdr.version = RAW_VERSION;
    e.hdr.len = size_of::<RawExec>() as u32;
    e.hdr.tgid = 4242;
    e.hdr.pid = 4242;
    e.hdr.start_ns = 1_000;
    e.hdr.lineage.tags = tags::PKG_INSTALL;
    e.path[..8].copy_from_slice(b"/bin/npm");
    c.observe(RawEvent::Exec(e), &clock());
}

fn conn(tgid: u32, addr: [u8; 4], port: u16) -> RawNetConn {
    let mut n: RawNetConn = zeroed();
    n.hdr.kind = KIND_NET_CONN;
    n.hdr.version = RAW_VERSION;
    n.hdr.len = size_of::<RawNetConn>() as u32;
    n.hdr.tgid = tgid;
    n.hdr.pid = tgid;
    n.hdr.uid = 1000;
    n.hdr.euid = 1000;
    n.hdr.ts_boot_ns = 59_000_000_000;
    n.hdr.lineage.tags = tags::PKG_INSTALL;
    n.daddr = v4_mapped(addr);
    n.dport = port;
    n.family = 4;
    n.proto = 6;
    n.op = op::CONNECT;
    n
}

fn learn(c: &mut EntityCache, addr: [u8; 4], wire: &[u8]) {
    let mut d: RawDnsLearn = zeroed();
    d.hdr.kind = KIND_DNS_LEARN;
    d.hdr.version = RAW_VERSION;
    d.hdr.len = size_of::<RawDnsLearn>() as u32;
    d.addr = v4_mapped(addr);
    d.name_len = wire.len() as u16;
    d.name[..wire.len()].copy_from_slice(wire);
    c.dns_learn(&d);
}

fn reason_of(e: &Event) -> &str {
    e.lineage.as_ref().unwrap().reason.as_deref().unwrap()
}

#[test]
fn flow_row_for_unknown_tgid_has_pid_only_and_counts_unattributed() {
    let (mut c, stats) = cache(16);
    let mut n = conn(777, [127, 0, 0, 1], 8080);
    n.op = op::FLOW_ROW;
    n.count = 25;
    n.first_ns = 1_000_000_000;
    n.proto = 17;
    let e = c.observe(RawEvent::NetConn(n), &clock()).unwrap();
    assert_eq!(e.event.action, "net_flow");
    assert_eq!(e.event.kind, "event");
    let p = e.process.as_ref().unwrap();
    assert_eq!(p.pid, 777);
    assert_eq!(p.executable, "");
    assert!(p.parent.is_none());
    assert_eq!(e.user, None, "a flow row has no uid");
    let l = e.lineage.as_ref().unwrap();
    assert_eq!(l.net.unwrap().count, 25);
    assert!(l.chain.is_empty());
    assert!(e.event.start.unwrap() < e.event.end.unwrap());
    assert_eq!(e.timestamp, e.event.end.unwrap());
    let d = e.destination.as_ref().unwrap();
    assert_eq!(
        (d.ip.as_str(), d.port, d.domain.as_deref()),
        ("127.0.0.1", 8080, None)
    );
    let net = e.network.as_ref().unwrap();
    assert_eq!(
        (
            net.transport.as_str(),
            net.ty.as_str(),
            net.direction.as_str()
        ),
        ("udp", "ipv4", "egress")
    );
    assert_eq!(stats.unattributed.load(Ordering::Relaxed), 1);
    assert_eq!(stats.flow_rows_emitted.load(Ordering::Relaxed), 1);

    // A known process is attributed and not counted.
    exec(&mut c);
    let mut n = conn(4242, [127, 0, 0, 1], 8080);
    n.op = op::FLOW_ROW;
    n.count = 1;
    n.first_ns = n.hdr.ts_boot_ns;
    let e = c.observe(RawEvent::NetConn(n), &clock()).unwrap();
    let p = e.process.as_ref().unwrap();
    assert_eq!(p.executable, "/bin/npm");
    assert_eq!(e.lineage.as_ref().unwrap().chain.len(), 1);
    assert_eq!(stats.unattributed.load(Ordering::Relaxed), 1);
    assert_eq!(stats.flow_rows_emitted.load(Ordering::Relaxed), 2);
}

const S: u64 = 1_000_000_000;

fn exec_record(tgid: u32, start_ns: u64, at: u64, path: &str) -> RawExec {
    let mut e: RawExec = zeroed();
    e.hdr.kind = KIND_EXEC;
    e.hdr.version = RAW_VERSION;
    e.hdr.len = size_of::<RawExec>() as u32;
    e.hdr.tgid = tgid;
    e.hdr.pid = tgid;
    e.hdr.start_ns = start_ns;
    e.hdr.ts_boot_ns = at;
    e.path[..path.len()].copy_from_slice(path.as_bytes());
    e
}

/// `tgid`, started at `start_ns`, execs `path` at `at`. Returns its entity.
fn exec_at(c: &mut EntityCache, tgid: u32, start_ns: u64, at: u64, path: &str) -> EntityId {
    let raw = exec_record(tgid, start_ns, at, path);
    let e = c.observe(RawEvent::Exec(raw), &clock()).unwrap();
    e.process.unwrap().entity_id
}

fn exit_at(c: &mut EntityCache, tgid: u32, start_ns: u64, at: u64) {
    let mut e: RawExit = zeroed();
    e.hdr.kind = KIND_EXIT;
    e.hdr.version = RAW_VERSION;
    e.hdr.len = size_of::<RawExit>() as u32;
    e.hdr.tgid = tgid;
    e.hdr.pid = tgid;
    e.hdr.start_ns = start_ns;
    e.hdr.ts_boot_ns = at;
    c.observe(RawEvent::Exit(e), &clock());
}

/// The event of a flow row of untagged `tgid`, with calls from `first` to
/// `last`.
fn flow(c: &mut EntityCache, tgid: u32, first: u64, last: u64) -> Event {
    let mut n = conn(tgid, [127, 0, 0, 1], 8080);
    n.op = op::FLOW_ROW;
    n.count = 2;
    n.hdr.lineage.tags = 0;
    n.first_ns = first;
    n.hdr.ts_boot_ns = last;
    c.observe(RawEvent::NetConn(n), &clock()).unwrap()
}

fn named(e: &Event) -> (&EntityId, &str) {
    let p = e.process.as_ref().unwrap();
    (&p.entity_id, p.executable.as_str())
}

/// An exec keeps the pid and the start time, so only the times of the calls
/// tell which program made them.
#[test]
fn flow_row_names_the_program_that_ran_during_its_calls() {
    let (mut c, stats) = cache(16);
    let me = exec_at(&mut c, 50, 10 * S, 11 * S, "/bin/a");
    exec_at(&mut c, 50, 10 * S, 20 * S, "/bin/b");
    for (first, last, want, why) in [
        (12, 13, "/bin/a", "before the exec of b"),
        (21, 22, "/bin/b", "after the exec of b"),
        (12, 22, "", "a and b share the row"),
        (10, 10, "", "forked, and no exec yet"),
        (10, 13, "", "partly before the first exec"),
        (21, 12, "", "a and b share the row, stored out of order"),
    ] {
        let e = flow(&mut c, 50, first * S, last * S);
        assert_eq!(named(&e), (&me, want), "{why}");
        assert_eq!(e.lineage.unwrap().chain, [me.clone()], "{why}");
    }
    // The same program again is no other program.
    exec_at(&mut c, 50, 10 * S, 25 * S, "/bin/b");
    assert_eq!(
        named(&flow(&mut c, 50, 21 * S, 26 * S)),
        (&me, "/bin/b"),
        "b exec'd itself"
    );
    // Only the last two programs are remembered.
    exec_at(&mut c, 50, 10 * S, 30 * S, "/bin/c");
    let e = flow(&mut c, 50, 12 * S, 13 * S);
    assert_eq!(named(&e), (&me, ""));
    assert_eq!(stats.unattributed.load(Ordering::Relaxed), 0);
}

/// The records that would show another program or holder of the pid may
/// still be in the ring: the cache's answer is not used.
#[test]
fn late_flow_row_names_nobody() {
    let (mut c, stats) = cache(16);
    exec_at(&mut c, 50, 10 * S, 11 * S, "/bin/a");
    let mut n = conn(50, [127, 0, 0, 1], 8080);
    n.op = op::FLOW_ROW_LATE;
    n.count = 1;
    n.first_ns = 12 * S;
    n.hdr.ts_boot_ns = 12 * S;
    let e = c.observe(RawEvent::NetConn(n), &clock()).unwrap();
    assert_eq!(e.event.action, "net_flow");
    assert_eq!(named(&e), (&EntityId::new(BOOT, 50, 0), ""));
    assert_eq!(stats.unattributed.load(Ordering::Relaxed), 1);
    assert_eq!(stats.flow_rows_emitted.load(Ordering::Relaxed), 1);
}

/// Not even the pid's entity is known when another process had the pid.
#[test]
fn flow_row_never_names_another_holder_of_the_pid() {
    let nobody = EntityId::new(BOOT, 50, 0);
    let (mut c, stats) = cache(16);
    exec_at(&mut c, 50, 10 * S, 11 * S, "/bin/a");
    exit_at(&mut c, 50, 10 * S, 20 * S);
    // Given to a process that was forked and never exec'd: no record.
    for (first, last) in [(21, 22), (12, 22)] {
        let e = flow(&mut c, 50, first * S, last * S);
        assert_eq!(named(&e), (&nobody, ""), "{first} to {last}");
        assert!(e.lineage.unwrap().chain.is_empty());
    }
    assert_ne!(*named(&flow(&mut c, 50, 12 * S, 20 * S)).0, nobody);
    // Given to a process that did exec.
    let b = exec_at(&mut c, 50, 25 * S, 26 * S, "/bin/b");
    for (first, last) in [(12, 13), (12, 27)] {
        let e = flow(&mut c, 50, first * S, last * S);
        assert_eq!(named(&e), (&nobody, ""), "{first} to {last}");
    }
    assert_eq!(named(&flow(&mut c, 50, 26 * S, 27 * S)), (&b, "/bin/b"));
    assert_eq!(stats.unattributed.load(Ordering::Relaxed), 4);
}

/// A child of `ppid`, started at `start_ns`, that has not exec'd.
fn fork_at(c: &mut EntityCache, tgid: u32, ppid: u32, start_ns: u64) {
    c.fork(&fork_record(tgid, ppid, start_ns));
}

fn fork_record(tgid: u32, ppid: u32, start_ns: u64) -> RawFork {
    let mut f: RawFork = zeroed();
    f.hdr.kind = KIND_FORK;
    f.hdr.version = RAW_VERSION;
    f.hdr.len = size_of::<RawFork>() as u32;
    f.hdr.tgid = tgid;
    f.hdr.pid = tgid;
    f.hdr.ppid = ppid;
    f.hdr.start_ns = start_ns;
    f.hdr.ts_boot_ns = start_ns;
    f.hdr.lineage.parent_tgid_at_fork = ppid;
    f
}

/// Seeds `(tgid, ppid, executable)`, each started in tick `tgid`, all read
/// just now.
fn seed(c: &mut EntityCache, procs: &[(u32, u32, &str)]) {
    let read_ns = trueroot::clock::boottime_ns().unwrap();
    let procs = procs.iter().map(|&(tgid, ppid, exe)| SeedProc {
        tgid,
        ppid,
        start_ticks: u64::from(tgid),
        executable: exe.into(),
        read_ns,
        image_ns: read_ns,
    });
    assert_eq!(c.add_seeded_procs(procs.collect(), TICK), 0);
}

const TICK: u64 = 10_000_000;

/// A child that never execs keeps the program its parent had at the fork.
#[test]
fn flow_row_of_a_forked_child_names_the_program_it_was_forked_with() {
    let (mut c, _) = cache(16);
    exec_at(&mut c, 50, 10 * S, 11 * S, "/bin/a");
    fork_at(&mut c, 60, 50, 15 * S);
    exec_at(&mut c, 50, 10 * S, 20 * S, "/bin/b");
    let child = EntityId::new(BOOT, 60, 15 * S);
    for (first, last) in [(15, 16), (21, 22)] {
        let e = flow(&mut c, 60, first * S, last * S);
        assert_eq!(named(&e), (&child, "/bin/a"), "{first} to {last}");
    }
}

/// The parent ran a, forked and exec'd b. The seeding saw that, and the ring
/// still held the fork.
#[test]
fn a_fork_from_before_the_seeding_does_not_give_the_parents_later_program() {
    let (mut c, _) = cache(16);
    seed(&mut c, &[(50, 1, "/bin/b"), (60, 50, "/bin/a")]);
    // The kernel's start time is finer than a tick.
    fork_at(&mut c, 60, 50, 60 * TICK + 123);
    // Not seeded: started after `/proc` was read.
    fork_at(&mut c, 70, 50, 70 * TICK + 123);
    let now = trueroot::clock::boottime_ns().unwrap();
    let seeded = EntityId::new(BOOT, 60, 60 * TICK);
    assert_eq!(named(&flow(&mut c, 60, now, now)), (&seeded, "/bin/a"));
    let other = EntityId::new(BOOT, 70, 70 * TICK + 123);
    assert_eq!(named(&flow(&mut c, 70, now, now)), (&other, ""));
}

/// What the fork record says of a seeded child besides its program is kept.
#[test]
fn a_seeded_child_gets_its_tag_origin_from_the_fork_record() {
    let (mut c, _) = cache(16);
    seed(&mut c, &[(50, 1, "/bin/npm"), (60, 50, "/bin/npm")]);
    let mut npm = exec_record(50, 50 * TICK, 50 * TICK + 1, "/bin/npm");
    npm.hdr.lineage.tags = tags::PKG_INSTALL;
    npm.tags_added = tags::PKG_INSTALL;
    npm.match_kind = match_kind::EXE;
    c.observe(RawEvent::Exec(npm), &clock());
    let mut f = fork_record(60, 50, 60 * TICK + 123);
    f.hdr.lineage.tags = tags::PKG_INSTALL;
    c.fork(&f);
    let e = c
        .observe(RawEvent::NetConn(conn(60, [127, 0, 0, 1], 8080)), &clock())
        .unwrap();
    assert_eq!(named(&e).0, &EntityId::new(BOOT, 60, 60 * TICK));
    let origins = e.lineage.unwrap().tag_origin;
    assert_eq!(origins.len(), 1);
    assert_eq!(origins[0].entity, EntityId::new(BOOT, 50, 50 * TICK));
}

/// The ring held the exec of a and had no room for the later one of b, which
/// the seeding saw.
#[test]
fn an_exec_from_before_the_seeding_does_not_replace_a_later_program() {
    let (mut c, _) = cache(16);
    let before = trueroot::clock::boottime_ns().unwrap();
    seed(&mut c, &[(50, 1, "/bin/b")]);
    let me = EntityId::new(BOOT, 50, 50 * TICK);
    exec_at(&mut c, 50, 50 * TICK, before - 10 * S, "/bin/a");
    let now = trueroot::clock::boottime_ns().unwrap();
    assert_eq!(named(&flow(&mut c, 50, now, now)), (&me, "/bin/b"));
    let e = flow(&mut c, 50, before - 5 * S, before - 5 * S);
    assert_eq!(named(&e), (&me, ""), "a or b");
    // An exec after `/proc` was read is newer than what was read.
    exec_at(&mut c, 50, 50 * TICK, now, "/bin/c");
    assert_eq!(named(&flow(&mut c, 50, now, now)), (&me, "/bin/c"));
}

/// An exec between the reading of `/proc` and the start of the cache.
#[test]
fn an_exec_during_the_seeding_replaces_the_program_read_before_it() {
    let (mut c, _) = cache(16);
    let read_ns = trueroot::clock::boottime_ns().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2));
    let b = SeedProc {
        tgid: 50,
        ppid: 1,
        start_ticks: 50,
        executable: "/bin/b".into(),
        read_ns,
        image_ns: read_ns,
    };
    assert_eq!(c.add_seeded_procs(vec![b], TICK), 0);
    exec_at(&mut c, 50, 50 * TICK, read_ns + 1, "/bin/c");
    let now = trueroot::clock::boottime_ns().unwrap();
    assert_eq!(named(&flow(&mut c, 50, now, now)).1, "/bin/c");
}

/// The process ran b, made a call and forked, and exec'd c, all while the
/// seeding read it. What it ran before c is not known.
#[test]
fn an_exec_during_the_read_gives_its_program_to_nothing_before_it() {
    let (mut c, _) = cache(16);
    let read_ns = trueroot::clock::boottime_ns().unwrap() - S;
    let proc = SeedProc {
        tgid: 50,
        ppid: 1,
        start_ticks: 50,
        executable: "/bin/c".into(),
        read_ns,
        image_ns: read_ns + 10,
    };
    assert_eq!(c.add_seeded_procs(vec![proc], TICK), 0);
    fork_at(&mut c, 60, 50, read_ns + 2);
    exec_at(&mut c, 50, 50 * TICK, read_ns + 5, "/bin/c");
    fork_at(&mut c, 70, 50, read_ns + 7);
    let name = |c: &mut EntityCache, pid, at| named(&flow(c, pid, at, at)).1.to_owned();
    assert_eq!(name(&mut c, 50, read_ns + 1), "");
    assert_eq!(name(&mut c, 60, read_ns + 20), "", "forked before the exec");
    assert_eq!(name(&mut c, 50, read_ns + 6), "/bin/c");
    assert_eq!(name(&mut c, 70, read_ns + 20), "/bin/c", "forked after it");
}

/// Programs load between the seeding and the start of the cache, which takes
/// seconds. A process forked meanwhile was not seeded itself.
#[test]
fn a_fork_after_the_seeding_keeps_the_program_the_seeding_read() {
    let (mut c, _) = cache(16);
    let read_ns = trueroot::clock::boottime_ns().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2));
    let server = SeedProc {
        tgid: 50,
        ppid: 1,
        start_ticks: 50,
        executable: "/bin/b".into(),
        read_ns,
        image_ns: read_ns,
    };
    assert_eq!(c.add_seeded_procs(vec![server], TICK), 0);
    fork_at(&mut c, 60, 50, read_ns + 1);
    let now = trueroot::clock::boottime_ns().unwrap();
    let worker = EntityId::new(BOOT, 60, read_ns + 1);
    assert_eq!(named(&flow(&mut c, 60, now, now)), (&worker, "/bin/b"));
    let e = flow(&mut c, 50, read_ns - 1, read_ns - 1);
    assert_eq!(named(&e).1, "", "from before it was read");
}

/// The program of a seeded process is known from the seeding on.
#[test]
fn flow_row_from_before_the_seeding_has_no_program() {
    let (mut c, _) = cache(16);
    seed(&mut c, &[(50, 1, "/bin/b")]);
    let now = trueroot::clock::boottime_ns().unwrap();
    let me = EntityId::new(BOOT, 50, 50 * TICK);
    let e = flow(&mut c, 50, now - S, now - S);
    assert_eq!(named(&e), (&me, ""));
    let e = flow(&mut c, 50, now, now);
    assert_eq!(named(&e), (&me, "/bin/b"));
    // The ring still held the exec that the seeding saw the result of.
    exec_at(&mut c, 50, 50 * TICK, now - 10 * S, "/bin/b");
    let e = flow(&mut c, 50, now - 20 * S, now - 20 * S);
    assert_eq!(named(&e), (&me, ""));
    let e = flow(&mut c, 50, now - S, now - S);
    assert_eq!(named(&e), (&me, "/bin/b"));
}

/// A tag that a later exec added is no origin of the row's tags.
#[test]
fn flow_row_has_no_origin_for_a_tag_it_lacks() {
    let (mut c, _) = cache(16);
    exec_at(&mut c, 50, 10 * S, 11 * S, "/bin/sh");
    let mut npm = exec_record(50, 10 * S, 20 * S, "/bin/npm");
    npm.hdr.lineage.tags = tags::PKG_MANAGER;
    npm.tags_added = tags::PKG_MANAGER;
    npm.match_kind = match_kind::EXE;
    let e = c.observe(RawEvent::Exec(npm), &clock()).unwrap();
    assert_eq!(e.lineage.unwrap().tag_origin.len(), 1);
    let e = flow(&mut c, 50, 12 * S, 13 * S);
    assert_eq!(named(&e).1, "/bin/sh");
    assert!(e.lineage.unwrap().tag_origin.is_empty());
}

/// Real clocks move on between two readings.
#[test]
fn flow_row_start_is_never_after_its_end() {
    struct Ticking(AtomicU64);
    impl Clock for Ticking {
        fn now_utc(&self) -> jiff::Timestamp {
            // The wall clock gains on the boot clock.
            let n = self.0.fetch_add(100, Ordering::Relaxed);
            jiff::Timestamp::from_nanosecond(1_800_000_000_000_000_000 + i128::from(n)).unwrap()
        }
        fn boot_ns(&self) -> Option<u64> {
            Some(60 * S)
        }
    }
    let (mut c, _) = cache(16);
    let clock = Ticking(AtomicU64::new(0));
    for (first, last, span) in [
        (50 * S, 50 * S, 0),
        (40 * S, 50 * S, 10 * S),
        // Two CPUs can store their calls in either order.
        (50 * S + 5, 50 * S, 0),
    ] {
        let mut n = conn(50, [127, 0, 0, 1], 8080);
        n.op = op::FLOW_ROW;
        n.first_ns = first;
        n.hdr.ts_boot_ns = last;
        let e = c.observe(RawEvent::NetConn(n), &clock).unwrap();
        let (start, end) = (e.event.start.unwrap(), e.event.end.unwrap());
        assert_eq!(
            end.as_nanosecond() - start.as_nanosecond(),
            i128::from(span)
        );
    }
}

/// #42: a UDP row whose calls were all connects is `unknown` and marked
/// connect-only; one with an unconnected send, and any TCP row, is
/// `egress` and unmarked.
#[test]
fn udp_row_of_connects_only_is_not_egress() {
    let (mut c, _) = cache(16);
    exec(&mut c);
    let row = |proto: u8, count: u32, connects: u32| {
        let mut n = conn(4242, [127, 0, 0, 1], 80);
        n.op = op::FLOW_ROW;
        n.proto = proto;
        n.count = count;
        n.connects = connects;
        n
    };
    for (proto, count, connects, direction, only) in [
        (17, 2, 2, "unknown", true),
        (17, 3, 1, "egress", false),
        (17, 10, 0, "egress", false),
        (6, 1, 1, "egress", false),
    ] {
        let e = c
            .observe(RawEvent::NetConn(row(proto, count, connects)), &clock())
            .unwrap();
        let what = format!("proto {proto}, {connects} of {count} connects");
        assert_eq!(e.event.action, "net_flow", "{what}");
        assert_eq!(e.network.as_ref().unwrap().direction, direction, "{what}");
        let net = e.lineage.as_ref().unwrap().net.unwrap();
        assert_eq!(
            (net.count, net.connect_only),
            (u64::from(count), only),
            "{what}"
        );
    }
}

#[test]
fn would_deny_becomes_an_alert_with_reason() {
    let (mut c, _) = cache(16);
    exec(&mut c);
    let mut n = conn(4242, [127, 0, 0, 30], 443);
    n.verdict = verdict::WOULD_DENY;
    n.reason = reason::NEVER_LEARNED;
    n.rule_idx = 2;
    n.policy_gen = 3;
    let e = c.observe(RawEvent::NetConn(n), &clock()).unwrap();
    assert_eq!(
        (e.event.kind.as_str(), e.event.action.as_str()),
        ("alert", "egress_match")
    );
    assert_eq!(e.rule.as_ref().unwrap().id, "egress[2]");
    let l = e.lineage.as_ref().unwrap();
    assert_eq!(l.mode, Some(Mode::Audit));
    assert_eq!(l.effective, Some(Effective::Audit));
    assert_eq!(l.policy_generation, Some(3));
    assert_eq!(l.tags.as_deref(), Some(&[Tag::PkgInstall][..]));
    assert_eq!(reason_of(&e), "literal_ip");
    assert_eq!(e.user.as_ref().unwrap().id, "1000");

    learn(&mut c, [127, 0, 0, 30], b"\x05other\x07example\x04test\x00");
    let e = c.observe(RawEvent::NetConn(n), &clock()).unwrap();
    assert_eq!(reason_of(&e), "never_learned,shared_address");
    assert_eq!(
        e.destination.as_ref().unwrap().domain.as_deref(),
        Some("other.example.test")
    );

    for (raw, want) in [
        (reason::PORT, "port"),
        (reason::EXPIRED, "expired"),
        (reason::DNS_UNAVAILABLE, "dns_unavailable"),
    ] {
        n.reason = raw;
        assert_eq!(
            reason_of(&c.observe(RawEvent::NetConn(n), &clock()).unwrap()),
            want
        );
    }

    n.reason = reason::DNS_UNAVAILABLE;
    n.effective = trueroot_common::net::EFF_NO_DNS;
    n.mode = 1;
    let e = c.observe(RawEvent::NetConn(n), &clock()).unwrap();
    let l = e.lineage.as_ref().unwrap();
    assert_eq!(l.effective, Some(Effective::DnsUnavailable));
    assert_eq!(l.mode, Some(Mode::Enforce));
}

/// W4 Task 13a: the rule is named by the generation the kernel stamped;
/// a generation with no published names keeps the index form.
#[test]
fn egress_match_uses_the_published_rule_id() {
    use trueroot::policy_maps::{GenNames, PolicyNames};
    let (mut c, _) = cache(16);
    exec(&mut c);
    let names = PolicyNames::default();
    names.publish(
        3,
        GenNames {
            egress_rule_ids: vec!["pkg-test-egress".into()],
            ..GenNames::default()
        },
    );
    c.set_policy_names(names);
    let mut n = conn(4242, [127, 0, 0, 30], 443);
    n.verdict = verdict::WOULD_DENY;
    n.reason = reason::NEVER_LEARNED;
    n.rule_idx = 0;
    n.policy_gen = 3;
    let e = c.observe(RawEvent::NetConn(n), &clock()).unwrap();
    assert_eq!(e.rule.as_ref().unwrap().id, "pkg-test-egress");
    n.policy_gen = 4;
    let e = c.observe(RawEvent::NetConn(n), &clock()).unwrap();
    assert_eq!(e.rule.as_ref().unwrap().id, "egress[0]");
    // An index the generation does not name.
    n.policy_gen = 3;
    n.rule_idx = 1;
    let e = c.observe(RawEvent::NetConn(n), &clock()).unwrap();
    assert_eq!(e.rule.as_ref().unwrap().id, "egress[1]");
}

/// Once the name table has evicted an address it can no longer say an
/// address was never named: the reason falls back to `never_learned`.
#[test]
fn literal_ip_is_claimed_only_while_the_table_is_complete() {
    let (mut c, stats) = cache(1);
    exec(&mut c);
    learn(&mut c, [10, 0, 0, 1], b"\x01a\x00");
    learn(&mut c, [10, 0, 0, 2], b"\x01b\x00");
    assert_eq!(stats.name_table_evicted.load(Ordering::Relaxed), 1);
    let mut n = conn(4242, [127, 0, 0, 30], 443);
    n.verdict = verdict::WOULD_DENY;
    n.reason = reason::NEVER_LEARNED;
    assert_eq!(
        reason_of(&c.observe(RawEvent::NetConn(n), &clock()).unwrap()),
        "never_learned"
    );
}

#[test]
fn allowed_tagged_connect_is_a_connect_event_with_domain() {
    let (mut c, stats) = cache(16);
    exec(&mut c);
    learn(
        &mut c,
        [127, 0, 0, 20],
        b"\x07Allowed\x07example\x04test\x00",
    );
    let mut n = conn(4242, [127, 0, 0, 20], 443);
    n.verdict = verdict::ALLOWED;
    n.grade = grade::OWN_SOCKET;
    let e = c.observe(RawEvent::NetConn(n), &clock()).unwrap();
    assert_eq!(
        (e.event.kind.as_str(), e.event.action.as_str()),
        ("event", "connect")
    );
    assert_eq!(
        e.destination.as_ref().unwrap().domain.as_deref(),
        Some("allowed.example.test")
    );
    assert!(e.rule.is_none());
    assert_eq!(e.lineage.as_ref().unwrap().reason, None);
    assert_eq!(stats.grade_own.load(Ordering::Relaxed), 1);
    n.grade = grade::HOST_WIDE;
    c.observe(RawEvent::NetConn(n), &clock());
    assert_eq!(stats.grade_host.load(Ordering::Relaxed), 1);

    // IPv6, and a record with no rule at all.
    let mut n = conn(4242, [0, 0, 0, 0], 443);
    n.daddr = std::net::Ipv6Addr::LOCALHOST.octets();
    n.family = 6;
    n.verdict = verdict::NO_RULE;
    let e = c.observe(RawEvent::NetConn(n), &clock()).unwrap();
    assert_eq!(e.event.action, "connect");
    assert_eq!(e.destination.as_ref().unwrap().ip, "::1");
    assert_eq!(e.network.as_ref().unwrap().ty, "ipv6");
}

/// The pinned `DNS_LEARNED` outlives the daemon, and the kernel sends no
/// record for a pair it holds: the new daemon knows the address, not the name.
#[test]
fn an_address_learned_before_a_restart_is_no_literal_ip() {
    let mut c = EntityCache::new(BOOT.into(), 64);
    let inherited = [(v4_mapped([127, 0, 0, 30]), [0].into())].into();
    c.set_net(NameTable::inheriting(16, inherited), Arc::default());
    exec(&mut c);
    let mut n = conn(4242, [127, 0, 0, 30], 443);
    n.verdict = verdict::WOULD_DENY;
    n.reason = reason::NEVER_LEARNED;
    let e = c.observe(RawEvent::NetConn(n), &clock()).unwrap();
    assert_eq!(reason_of(&e), "never_learned,shared_address");
    assert_eq!(e.destination.as_ref().unwrap().domain, None);
    n.daddr = v4_mapped([127, 0, 0, 31]);
    let e = c.observe(RawEvent::NetConn(n), &clock()).unwrap();
    assert_eq!(reason_of(&e), "literal_ip");
}

/// Whoever owns a network namespace can have any name learned for an address
/// there. The host's events do not carry it.
#[test]
fn a_name_from_another_namespace_is_not_the_hosts() {
    let (mut c, _) = cache(16);
    exec(&mut c);
    let mut d: RawDnsLearn = zeroed();
    d.addr = v4_mapped([127, 0, 0, 40]);
    d.name[..5].copy_from_slice(b"\x04name");
    d.name_len = 5;
    d.netns = 1;
    c.dns_learn(&d);
    let mut n = conn(4242, [127, 0, 0, 40], 443);
    n.verdict = verdict::WOULD_DENY;
    n.reason = reason::NEVER_LEARNED;
    let e = c.observe(RawEvent::NetConn(n), &clock()).unwrap();
    assert_eq!(reason_of(&e), "literal_ip");
    assert_eq!(e.destination.as_ref().unwrap().domain, None);
    n.connects = 1;
    let e = c.observe(RawEvent::NetConn(n), &clock()).unwrap();
    assert_eq!(reason_of(&e), "never_learned,shared_address");
    let domain = e.destination.as_ref().unwrap().domain.as_deref();
    assert_eq!(domain, Some("name"));
    // A third namespace: the kernel denies it an allowed name that was
    // learned elsewhere, so the event must not say "another name's address".
    n.connects = 2;
    let e = c.observe(RawEvent::NetConn(n), &clock()).unwrap();
    assert_eq!(reason_of(&e), "never_learned");
    assert_eq!(e.destination.as_ref().unwrap().domain, None);
}

/// The same name and address in many containers: the kernel sends each pair
/// once, so none may lose its name to the others.
#[test]
fn many_namespaces_keep_their_name_for_one_address() {
    let (mut c, _) = cache(16);
    exec(&mut c);
    for netns in 1..=5 {
        let mut d: RawDnsLearn = zeroed();
        d.addr = v4_mapped([127, 0, 0, 40]);
        d.name[..4].copy_from_slice(b"\x03api");
        d.name_len = 4;
        d.netns = netns;
        c.dns_learn(&d);
    }
    for netns in 1..=5 {
        let mut n = conn(4242, [127, 0, 0, 40], 443);
        n.verdict = verdict::ALLOWED;
        n.connects = netns;
        let e = c.observe(RawEvent::NetConn(n), &clock()).unwrap();
        let domain = e.destination.unwrap().domain;
        assert_eq!(domain.as_deref(), Some("api"), "namespace {netns}");
        n.verdict = verdict::WOULD_DENY;
        n.reason = reason::NEVER_LEARNED;
        let e = c.observe(RawEvent::NetConn(n), &clock()).unwrap();
        assert_eq!(reason_of(&e), "never_learned,shared_address");
    }
}

/// A flow row does not say which namespace it is from. A name that another
/// one learned does not take the place of the host's.
#[test]
fn a_flow_row_carries_the_hosts_name_first() {
    let (mut c, _) = cache(16);
    exec(&mut c);
    learn(&mut c, [127, 0, 0, 40], b"\x04host");
    let mut d: RawDnsLearn = zeroed();
    d.addr = v4_mapped([127, 0, 0, 40]);
    d.name[..7].copy_from_slice(b"\x06forged");
    d.name_len = 7;
    d.netns = 1;
    c.dns_learn(&d);
    let mut n = conn(4242, [127, 0, 0, 40], 443);
    n.op = op::FLOW_ROW;
    let e = c.observe(RawEvent::NetConn(n), &clock()).unwrap();
    assert_eq!(e.destination.unwrap().domain.as_deref(), Some("host"));
}

/// The kernel sends the name without a root byte: `name_len` ends at the
/// last label.
#[test]
fn a_learned_name_without_a_root_byte_is_decoded() {
    let (mut c, _) = cache(16);
    exec(&mut c);
    learn(&mut c, [127, 0, 0, 20], b"\x07Allowed\x07example\x04test");
    let n = conn(4242, [127, 0, 0, 20], 443);
    let e = c.observe(RawEvent::NetConn(n), &clock()).unwrap();
    assert_eq!(
        e.destination.as_ref().unwrap().domain.as_deref(),
        Some("allowed.example.test")
    );
}

/// A malformed learned name teaches nothing and does not panic.
#[test]
fn a_malformed_learned_name_is_ignored() {
    let (mut c, _) = cache(16);
    exec(&mut c);
    let mut d: RawDnsLearn = zeroed();
    d.addr = v4_mapped([127, 0, 0, 20]);
    d.name_len = u16::MAX;
    d.name = [0x3f; 256];
    c.dns_learn(&d);
    // A label that runs past the name's end.
    learn(&mut c, [127, 0, 0, 20], b"\x09trunc");
    let n = conn(4242, [127, 0, 0, 20], 443);
    let e = c.observe(RawEvent::NetConn(n), &clock()).unwrap();
    assert_eq!(e.destination.as_ref().unwrap().domain, None);
}
