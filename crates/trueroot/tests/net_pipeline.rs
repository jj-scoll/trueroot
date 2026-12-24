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
    KIND_DNS_LEARN, KIND_EXEC, KIND_EXIT, KIND_NET_CONN, RAW_VERSION, RawExec, RawExit, match_kind,
    tags,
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
    ] {
        let e = flow(&mut c, 50, first * S, last * S);
        assert_eq!(named(&e), (&me, want), "{why}");
        assert_eq!(e.lineage.unwrap().chain, [me.clone()], "{why}");
    }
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

/// The program of a seeded process is known from the seeding on.
#[test]
fn flow_row_from_before_the_seeding_has_no_program() {
    let (mut c, _) = cache(16);
    let seeded = SeedProc {
        tgid: 50,
        ppid: 1,
        start_ticks: 1,
        executable: "/bin/b".into(),
    };
    assert_eq!(c.add_seeded_procs(vec![seeded], 10_000_000), 0);
    let now = trueroot::clock::boottime_ns().unwrap();
    let me = EntityId::new(BOOT, 50, 10_000_000);
    let e = flow(&mut c, 50, now - S, now - S);
    assert_eq!(named(&e), (&me, ""));
    let e = flow(&mut c, 50, now, now);
    assert_eq!(named(&e), (&me, "/bin/b"));
    // The ring still held the exec that the seeding saw the result of.
    exec_at(&mut c, 50, 10_000_000, now - 10 * S, "/bin/b");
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
