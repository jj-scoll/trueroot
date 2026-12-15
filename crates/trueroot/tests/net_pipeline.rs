//! W4: net records through the entity cache.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use trueroot::clock::{Clock, FakeClock};
use trueroot::decode::RawEvent;
use trueroot::entity::EntityCache;
use trueroot::net_names::{NameTable, NetUserStats};
use trueroot_common::net::{RawDnsLearn, RawNetConn, grade, op, reason, v4_mapped, verdict};
use trueroot_common::{KIND_DNS_LEARN, KIND_EXEC, KIND_NET_CONN, RAW_VERSION, RawExec, tags};
use trueroot_events::{Effective, Event, Mode, Tag};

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
    let e = c.observe(RawEvent::NetConn(n), &clock()).unwrap();
    let p = e.process.as_ref().unwrap();
    assert_eq!(p.executable, "/bin/npm");
    assert_eq!(e.lineage.as_ref().unwrap().chain.len(), 1);
    assert_eq!(stats.unattributed.load(Ordering::Relaxed), 1);
    assert_eq!(stats.flow_rows_emitted.load(Ordering::Relaxed), 2);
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
