//! W4: the `network` block of coverage events, and when it makes one due.

use std::sync::Arc;
use std::time::Duration;

use trueroot::clock::{Clock, FakeClock};
use trueroot::coverage::{CoverageTracker, Enforce, Snapshot, snapshot_from_status};
use trueroot::status::{NetStatus, Status};
use trueroot_events::{Coverage, CoverageStatus, Event, NetDrops, NetworkCoverage};

fn tracker() -> (CoverageTracker, Arc<FakeClock>) {
    let clock = Arc::new(FakeClock::new("2026-12-01T12:00:00Z".parse().unwrap()));
    (
        CoverageTracker::new(Duration::from_secs(60), clock.clone()),
        clock,
    )
}

fn advance(clock: &FakeClock) {
    let now = clock.now_utc();
    clock.set(now + jiff::SignedDuration::from_secs(1));
}

fn net() -> NetworkCoverage {
    NetworkCoverage {
        state: "active".into(),
        dns_learning: "kernel".into(),
        egress: "off".into(),
        resolver_grade: None,
        drops: NetDrops::default(),
    }
}

fn t2(network: Option<NetworkCoverage>) -> Snapshot {
    Snapshot {
        tier: "T2".into(),
        network,
        ..Snapshot::default()
    }
}

fn cov(e: &Event) -> &Coverage {
    e.lineage.as_ref().unwrap().coverage.as_ref().unwrap()
}

#[test]
fn a_rise_in_each_net_loss_counter_emits() {
    type Bump = (&'static str, fn(&mut NetDrops));
    let bumps: [Bump; 10] = [
        ("ring_full", |d| d.ring_full += 1),
        ("flow_full", |d| d.flow_full += 1),
        ("dns_full", |d| d.dns_full += 1),
        ("dns_budget", |d| d.dns_budget += 1),
        ("dns_truncated", |d| d.dns_truncated += 1),
        ("dns_malformed", |d| d.dns_malformed += 1),
        ("dns_busy", |d| d.dns_busy += 1),
        ("dns_sock_full", |d| d.dns_sock_full += 1),
        ("unattributed", |d| d.unattributed += 1),
        ("name_table_evicted", |d| d.name_table_evicted += 1),
    ];
    let (mut t, clock) = tracker();
    assert!(t.tick(t2(Some(net()))).is_some(), "the first tick reports");
    let mut n = net();
    for (name, bump) in bumps {
        advance(&clock);
        bump(&mut n.drops);
        let e = t
            .tick(t2(Some(n.clone())))
            .unwrap_or_else(|| panic!("{name}: a rise emits at once"));
        assert_eq!(cov(&e).network.as_ref().unwrap().drops, n.drops, "{name}");
        advance(&clock);
        assert!(
            t.tick(t2(Some(n.clone()))).is_none(),
            "{name}: the same count is quiet"
        );
    }
}

/// `dns_untrusted_source`, `dns_learned` and `egress_would_deny` are in
/// `status.json` only: a status in which only they rose maps to the same
/// coverage block, so nothing is emitted.
#[test]
fn informational_net_counters_do_not_emit() {
    let mut status = Status {
        tier: "T2".into(),
        net: Some(NetStatus {
            state: "active".into(),
            dns_learning: "kernel".into(),
            egress: "audit".into(),
            ..NetStatus::default()
        }),
        ..Status::default()
    };
    let snap = |s: &Status| snapshot_from_status(s, (0, 0), Vec::new(), Enforce::Off);
    let (mut t, clock) = tracker();
    assert!(t.tick(snap(&status)).is_some());
    let k = &mut status.net.as_mut().unwrap().kernel;
    k.dns_untrusted_source = 7;
    k.dns_no_query = 2;
    k.dns_learned = 40;
    k.egress_would_deny = 3;
    k.egress_no_dns = 1;
    k.conn_seen = 1000;
    k.send_seen = 10;
    k.dns_seen = 50;
    let u = &mut status.net.as_mut().unwrap().user;
    u.flow_rows_emitted = 9;
    u.net_decode_ns = 12_345;
    advance(&clock);
    assert!(t.tick(snap(&status)).is_none());
    // A loss counter beside them does emit, and is carried.
    status.net.as_mut().unwrap().kernel.dns_full = 2;
    status.net.as_mut().unwrap().user.unattributed = 1;
    advance(&clock);
    let e = t.tick(snap(&status)).expect("a loss emits");
    let d = &cov(&e).network.as_ref().unwrap().drops;
    assert_eq!((d.dns_full, d.unattributed), (2, 1));
}

#[test]
fn network_state_change_emits() {
    let (mut t, clock) = tracker();
    assert!(t.tick(t2(Some(net()))).is_some());
    let mut n = net();
    for change in [
        (|n: &mut NetworkCoverage| n.state = "partial".into()) as fn(&mut NetworkCoverage),
        |n| n.dns_learning = "off".into(),
        |n| n.egress = "audit-only-no-dns".into(),
    ] {
        advance(&clock);
        change(&mut n);
        let e = t.tick(t2(Some(n.clone()))).expect("a change emits");
        assert_eq!(cov(&e).network.as_ref(), Some(&n));
        advance(&clock);
        assert!(t.tick(t2(Some(n.clone()))).is_none());
    }
    // The grade alone is not a reason to report.
    advance(&clock);
    n.resolver_grade = Some("host-wide".into());
    assert!(t.tick(t2(Some(n))).is_none());
}

/// A gap, not a degradation: a T2 host whose DNS learning is off, or whose
/// net group is not fully attached, reads `partial`.
#[test]
fn dns_learning_off_is_a_gap() {
    for change in [
        (|n: &mut NetworkCoverage| n.dns_learning = "off".into()) as fn(&mut NetworkCoverage),
        |n| n.state = "partial".into(),
        |n| n.state = "unavailable".into(),
    ] {
        let (mut t, _) = tracker();
        let mut n = net();
        change(&mut n);
        let e = t.tick(t2(Some(n))).unwrap();
        assert_eq!(cov(&e).status, CoverageStatus::Partial);
    }
    assert!(trueroot::coverage::net_gap(&NetworkCoverage {
        dns_learning: "off".into(),
        ..net()
    }));
    assert!(trueroot::coverage::net_gap(&NetworkCoverage {
        state: "partial".into(),
        ..net()
    }));
    assert!(!trueroot::coverage::net_gap(&net()));
}

#[test]
fn no_network_block_when_net_is_disabled() {
    let status = Status {
        tier: "T2".into(),
        ..Status::default()
    };
    assert_eq!(status.net, None);
    let json = serde_json::to_string(&status).unwrap();
    assert!(!json.contains("\"net\""), "{json}");
    let (mut t, _) = tracker();
    let e = t
        .tick(snapshot_from_status(
            &status,
            (0, 0),
            Vec::new(),
            Enforce::Off,
        ))
        .unwrap();
    assert_eq!(cov(&e).network, None);
    assert!(!serde_json::to_string(&e).unwrap().contains("network"));
}
