//! W4 Task 9: the egress decision at `connect` and `sendmsg`, driven by
//! rules and sets the harness writes straight into the pinned maps over
//! what the daemon's policy wrote. W4 Task 13a: the same decision driven
//! by the policy file through `trueroot policy apply`, and by the shipped
//! rule.

use std::io::ErrorKind;
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle, sleep};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use aya::Pod;
use aya::maps::{Array, Map};
use trueroot_common::net::{
    DnsKey, DnsVal, EGRESS_RULES_MAX, EGRESS_SETS_MAX, EgressCidr, EgressRule, EgressSet,
    SET_CIDRS_MAX, SET_NAMES_MAX, SET_PORTS_ANY, SET_PORTS_MAX, net_stat as stat,
    reason as reason_code, v4_mapped, verdict,
};
use trueroot_common::{SessionRef, maps, mode, tags};
use trueroot_events::{Effective, Event, Mode};
use trueroot_policy::{CompiledEgress, EgressQuery, compile_egress, evaluate_egress};

use super::lineage::{EV, show};
use super::loader::{fresh, start_ready};
use super::net::{OtherNetns, RESPONDER, ResponderGuard, listener, net_stat};
use super::net_dns::{
    RESOLVER_IP, dns_reply, hash_key, learned, learned_map, name_hash, pinned, question_name,
    resolver_on,
};
use super::net_flows::{begin, client, field, is, pid_of, tagged};
use super::policy::{
    RING_PAUSE, RING_PAUSE_ARGS, SMALL_RING, exec_was_refused, fill_ring, in_pause,
    load_socket_diag, remove_dir, write,
};
use super::{LEGS, Scenario};
use crate::ctx::{CONFIG_PATH, Ctx};

pub const SCENARIOS: &[Scenario] = &[
    s(
        "dns_learn_then_connect_allows",
        dns_learn_then_connect_allows,
    ),
    s("egress_audit_never_learned", egress_audit_never_learned),
    s(
        "egress_names_stay_in_their_netns",
        egress_names_stay_in_their_netns,
    ),
    s(
        "egress_alert_survives_full_ring",
        egress_alert_survives_full_ring,
    ),
    s(
        "egress_alert_overflow_is_counted",
        egress_alert_overflow_is_counted,
    ),
    s("egress_first_connect_no_race", egress_first_connect_no_race),
    s(
        "egress_enforce_branch_is_gated",
        egress_enforce_branch_is_gated,
    ),
    s(
        "egress_shipped_rule_audits_pkg_install",
        egress_shipped_rule_audits_pkg_install,
    ),
    s(
        "egress_policy_file_drives_kernel",
        egress_policy_file_drives_kernel,
    ),
    s("egress_enforce_rejected", egress_enforce_rejected),
];

const fn s(name: &'static str, run: fn(&Ctx) -> Result<()>) -> Scenario {
    Scenario {
        name,
        distros: LEGS,
        run,
    }
}

/// The harness resolver trusted, and the default flow window: the sweep
/// of expired rows then runs once a minute, not once a second.
const CFG: &str = "dns_resolvers = [\"127.0.0.77\"]\n";

const ALLOWED: &str = "allowed.example.test";
const ALLOWED_IP: &str = "127.0.0.20";
/// In the set, resolved only by an untagged process.
const HOSTWIDE: &str = "hostwide.example.test";
const HOSTWIDE_IP: &str = "127.0.0.21";
/// Not in any set.
const OTHER: &str = "other.example.test";
const OTHER_IP: &str = "127.0.0.40";
const CIDR_IP: &str = "127.0.0.9";
const ANY_PORT_IP: &str = "127.0.0.10";
const UNLEARNED_IP: &str = "127.0.0.30";
const RACE: &str = "race.example.test";
/// Names per `egress_first_connect_no_race` batch: what the sets hold.
const BATCH: usize = EGRESS_SETS_MAX * SET_NAMES_MAX - 3;
const BATCHES: usize = 4;
/// More would-deny connects than `ALERTS` holds behind a full `EVENTS`:
/// 1 MiB, or 5,698 records of 184 bytes with the ring's own header.
const CONNECTS_PAST_ROOM: usize = 7500;

/// A listener on every address that accepts and drops, so any number of
/// connects complete.
pub(super) struct Acceptor {
    pub(super) port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for Acceptor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

pub(super) fn acceptor() -> Result<Acceptor> {
    acceptor_on(0)
}

fn acceptor_on(port: u16) -> Result<Acceptor> {
    let l = TcpListener::bind(("0.0.0.0", port)).context("listening on 0.0.0.0")?;
    let port = l.local_addr()?.port();
    l.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let thread = thread::spawn(move || {
        while !flag.load(Ordering::Relaxed) {
            match l.accept() {
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => sleep(Duration::from_millis(1)),
                Err(_) => {}
            }
        }
    });
    Ok(Acceptor {
        port,
        stop,
        thread: Some(thread),
    })
}

fn write_slots<T: Pod>(name: &str, vals: &[T], len: usize, empty: T) -> Result<()> {
    ensure!(vals.len() <= len, "{name}: {} of {len} slots", vals.len());
    let mut map: Array<_, T> =
        Array::try_from(Map::Array(pinned(name)?)).with_context(|| name.to_owned())?;
    for i in 0..len {
        let v = vals.get(i).unwrap_or(&empty);
        map.set(i as u32, v, 0)
            .with_context(|| format!("writing {name}[{i}]"))?;
    }
    Ok(())
}

const NO_CIDR: EgressCidr = EgressCidr {
    addr: [0; 16],
    mask: [0; 16],
};

const EMPTY_SET: EgressSet = EgressSet {
    names: [0; SET_NAMES_MAX],
    n_names: 0,
    n_cidrs: 0,
    n_ports: 0,
    _pad: 0,
    ports: [0; SET_PORTS_MAX],
    cidrs: [NO_CIDR; SET_CIDRS_MAX],
};

/// Writes the same rules and sets to both halves of the pinned maps, so
/// the policy selector does not matter. Unused slots are cleared.
pub(super) fn write_egress(rules: &[EgressRule], sets: &[EgressSet]) -> Result<()> {
    let empty = EgressRule {
        tag_mask: 0,
        mode: 0,
        rule_idx: 0,
        set_mask: 0,
    };
    for name in [maps::EGRESS_SETS_A, maps::EGRESS_SETS_B] {
        write_slots(name, sets, EGRESS_SETS_MAX, EMPTY_SET)?;
    }
    for name in [maps::EGRESS_RULES_A, maps::EGRESS_RULES_B] {
        write_slots(name, rules, EGRESS_RULES_MAX, empty)?;
    }
    Ok(())
}

/// A set of names (hashed with the host's key), IPv4 host addresses and
/// ports; `None` for the ports is every port.
pub(super) fn set(names: &[&str], hosts: &[&str], ports: Option<&[u16]>) -> Result<EgressSet> {
    let mut out = EMPTY_SET;
    ensure!(names.len() <= SET_NAMES_MAX && hosts.len() <= SET_CIDRS_MAX);
    for (i, n) in names.iter().enumerate() {
        out.names[i] = name_hash(n)?;
    }
    out.n_names = names.len() as u32;
    for (i, h) in hosts.iter().enumerate() {
        let ip: Ipv4Addr = h.parse().with_context(|| format!("address {h}"))?;
        out.cidrs[i] = EgressCidr {
            addr: v4_mapped(ip.octets()),
            mask: [0xff; 16],
        };
    }
    out.n_cidrs = hosts.len() as u32;
    match ports {
        None => out.n_ports = SET_PORTS_ANY,
        Some(p) => {
            ensure!(p.len() <= SET_PORTS_MAX);
            out.ports[..p.len()].copy_from_slice(p);
            out.n_ports = p.len() as u32;
        }
    }
    Ok(out)
}

/// The `rule_idx` the harness writes. No policy the daemon loads here has
/// a rule at it, so its events read `egress[7]`, never a policy rule's id.
const HARNESS_RULE: u32 = EGRESS_RULES_MAX as u32 - 1;

/// One rule for `PKG_INSTALL` processes allowing the first `n_sets` sets.
fn rule(mode: u32, n_sets: usize) -> EgressRule {
    EgressRule {
        tag_mask: tags::PKG_INSTALL,
        mode,
        rule_idx: HARNESS_RULE,
        set_mask: (1u32 << n_sets) - 1,
    }
}

/// Set 0: the two names and `127.0.0.9` on `port`. Set 1: `127.0.0.10`
/// on every port.
fn write_standard(mode: u32, port: u16) -> Result<()> {
    write_egress(
        &[rule(mode, 2)],
        &[
            set(&[ALLOWED, HOSTWIDE], &[CIDR_IP], Some(&[port]))?,
            set(&[], &[ANY_PORT_IP], None)?,
        ],
    )
}

/// `n<i>.b<b>.race.example.test` gets `127.1.<b>.<i + 1>`; the fixed
/// names their fixed addresses; all with TTL 300.
fn reply(query: &[u8]) -> Vec<u8> {
    let name = question_name(query);
    let race = || -> Option<Ipv4Addr> {
        let rest = name.strip_suffix(RACE)?;
        let mut parts = rest.split('.');
        let i: u8 = parts.next()?.strip_prefix('n')?.parse().ok()?;
        let b: u8 = parts.next()?.strip_prefix('b')?.parse().ok()?;
        Some(Ipv4Addr::new(127, 1, b, i + 1))
    };
    let ip = match name.as_str() {
        ALLOWED => ALLOWED_IP.parse().ok(),
        HOSTWIDE => HOSTWIDE_IP.parse().ok(),
        OTHER => OTHER_IP.parse().ok(),
        _ => race(),
    };
    dns_reply(query, 0, &ip.into_iter().collect::<Vec<_>>(), &[], 300)
}

fn resolver() -> Result<ResponderGuard> {
    resolver_on(RESPONDER, reply)
}

fn is_match(e: &Event, pid: u32) -> bool {
    e.event.action == "egress_match" && pid_of(e) == Some(pid)
}

fn reason(e: &Event) -> &str {
    e.lineage
        .as_ref()
        .and_then(|l| l.reason.as_deref())
        .unwrap_or_default()
}

fn effective(e: &Event) -> Option<Effective> {
    e.lineage.as_ref().and_then(|l| l.effective)
}

fn mode_of(e: &Event) -> Option<Mode> {
    e.lineage.as_ref().and_then(|l| l.mode)
}

/// One tagged connect to `ip:port`: the client's pid and whether the
/// connect succeeded.
fn tagged_connect(ctx: &Ctx, ip: &str, port: u16) -> Result<(u32, bool)> {
    let addr = format!("{ip}:{port}");
    let (pid, out) = tagged(ctx, &["--connect", &addr])?;
    let ok = field(&out, "connect", "ok=")? == 1;
    if !ok {
        println!(
            "connect {addr}: errno {}",
            field(&out, "connect", "errno=")?
        );
    }
    Ok((pid, ok))
}

/// The `egress_match` of a tagged connect to `ip:port`.
fn would_deny(ctx: &Ctx, ip: &str, port: u16) -> Result<(Event, bool)> {
    let (pid, ok) = tagged_connect(ctx, ip, port)?;
    let e = ctx
        .wait_event(|e| is_match(e, pid), EV)
        .with_context(|| format!("no egress_match for the connect to {ip}:{port}"))?;
    ensure!(
        e.destination
            .as_ref()
            .is_some_and(|d| d.ip == ip && d.port == port),
        "egress_match for another destination: {}",
        show(&e)
    );
    Ok((e, ok))
}

/// A tagged connect to `ip:port` that is allowed: a `connect` event and
/// no `egress_match`.
fn allowed(ctx: &Ctx, ip: &str, port: u16) -> Result<Event> {
    let (pid, _) = tagged_connect(ctx, ip, port)?;
    let e = ctx
        .wait_event(|e| is(e, "connect", pid, port), EV)
        .with_context(|| format!("no connect event for {ip}:{port}"))?;
    no_match(ctx, pid)?;
    Ok(e)
}

/// No `egress_match` for `pid`. Call once a later event of the same
/// process, or of a later one, has arrived: the ring keeps order.
fn no_match(ctx: &Ctx, pid: u32) -> Result<()> {
    let got = ctx.events_matching(|e| is_match(e, pid));
    ensure!(
        got.is_empty(),
        "{} egress_match events for pid {pid}, first: {}",
        got.len(),
        show(&got[0])
    );
    Ok(())
}

/// The tagged client resolves `name` and connects to its address on
/// `port` at once. Returns its pid and whether the connect succeeded.
fn resolve_then_connect(ctx: &Ctx, name: &str, port: u16) -> Result<(u32, bool)> {
    let port_s = port.to_string();
    let (pid, out) = tagged(
        ctx,
        &[
            "--resolve",
            name,
            "--resolver",
            RESOLVER_IP,
            "--then-connect",
            &port_s,
        ],
    )?;
    println!("{}", out.lines().last().unwrap_or_default());
    Ok((pid, out.contains("connect ok")))
}

fn wait_grade(ctx: &Ctx, want: &str) -> Result<()> {
    let deadline = Instant::now() + EV;
    loop {
        let got = ctx.status_json()?["net"]["resolver_grade"].clone();
        if got == want {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "net.resolver_grade {got} (want {want})"
        );
        sleep(Duration::from_millis(200));
    }
}

fn dns_learn_then_connect_allows(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, CFG, &[])?;
    let _r = resolver()?;
    let a = acceptor()?;
    let (_other, other_port) = listener("0.0.0.0:0")?;
    write_standard(mode::AUDIT, a.port)?;

    // The name the process itself resolved: allowed, own-socket grade.
    // Its query to the resolver is allowed too (no egress_match at all).
    let (pid, ok) = resolve_then_connect(ctx, ALLOWED, a.port)?;
    ensure!(ok, "the connect to the learned address failed");
    let e = ctx
        .wait_event(|e| is(e, "connect", pid, a.port), EV)
        .context("no connect event for the learned address")?;
    let dest = e.destination.as_ref();
    ensure!(
        dest.is_some_and(|d| d.ip == ALLOWED_IP && d.domain.as_deref() == Some(ALLOWED)),
        "connect event: {}",
        show(&e)
    );
    no_match(ctx, pid)?;
    wait_grade(ctx, "own-socket")?;

    // A CIDR on its port, and a CIDR of an any-port set on another port.
    allowed(ctx, CIDR_IP, a.port)?;
    allowed(ctx, ANY_PORT_IP, other_port)?;
    allowed(ctx, ANY_PORT_IP, a.port)?;

    // A name an untagged process resolved: allowed, host-wide grade.
    let (_, out) = client(&["--resolve", HOSTWIDE, "--resolver", RESOLVER_IP])?;
    ensure!(out.contains(HOSTWIDE_IP), "untagged resolve: {out}");
    allowed(ctx, HOSTWIDE_IP, a.port)?;
    wait_grade(ctx, "mixed")?;
    drop(d);
    fresh()
}

/// A connect that a rule would deny, made while the ring is full, is still
/// reported, through the overflow ring.
fn egress_alert_survives_full_ring(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, &format!("{CFG}{SMALL_RING}"), RING_PAUSE_ARGS)?;
    let ready = Instant::now();
    let a = acceptor()?;
    write_standard(mode::AUDIT, a.port)?;
    fill_ring(ctx)?;
    let (pid, ok) = tagged_connect(ctx, UNLEARNED_IP, a.port)?;
    ensure!(ok, "an audited connect failed");
    in_pause(ready, RING_PAUSE)?;
    let e = ctx
        .wait_event(
            |e| is_match(e, pid),
            RING_PAUSE.saturating_sub(ready.elapsed()) + EV,
        )
        .context("no egress_match for the connect that met a full ring")?;
    println!("after the pause: {}", show(&e));
    exec_was_refused(ctx, pid)?;
    let s = ctx.status_json()?;
    ensure!(
        s["net"]["kernel"]["would_deny_lost"].as_u64() == Some(0)
            && s["drops"]["seq_gap"].as_u64() == Some(0),
        "want no lost alert and no gap: net {}, drops {}",
        s["net"]["kernel"],
        s["drops"]
    );
    drop(d);
    fresh()
}

/// Past the room of both rings a would-deny connect is still judged by the
/// process's tag and still goes through in audit mode. Only its record is
/// lost, and counted in `would_deny_lost` and nowhere else.
fn egress_alert_overflow_is_counted(ctx: &Ctx) -> Result<()> {
    load_socket_diag();
    let d = begin(ctx, &format!("{CFG}{SMALL_RING}"), RING_PAUSE_ARGS)?;
    let ready = Instant::now();
    let a = acceptor()?;
    write_standard(mode::AUDIT, a.port)?;
    fill_ring(ctx)?;
    let (pid, out) = tagged(
        ctx,
        &[
            "--connect",
            &format!("{UNLEARNED_IP}:{}", a.port),
            "--times",
            &CONNECTS_PAST_ROOM.to_string(),
        ],
    )?;
    ensure!(
        field(&out, "connect", "ok=")? == CONNECTS_PAST_ROOM as i64,
        "an audited connect failed: {out}"
    );
    in_pause(ready, RING_PAUSE)?;

    let deadline = ready + RING_PAUSE + EV;
    let (reported, lost, s) = loop {
        let s = ctx.status_json()?;
        let lost = s["net"]["kernel"]["would_deny_lost"].as_u64().unwrap_or(0);
        let reported = ctx.events_matching(|e| is_match(e, pid)).len();
        if reported + lost as usize >= CONNECTS_PAST_ROOM || Instant::now() >= deadline {
            break (reported, lost, s);
        }
        sleep(Duration::from_millis(500));
    };
    println!("{CONNECTS_PAST_ROOM} connects: {reported} reported, {lost} refused by both rings");
    exec_was_refused(ctx, pid)?;
    ensure!(
        lost > 0 && reported + lost as usize == CONNECTS_PAST_ROOM,
        "want some connects past the room of both rings, and every one reported or counted: \
         {reported} reported, {lost} counted of {CONNECTS_PAST_ROOM}; net {}",
        s["net"]["kernel"]
    );
    ensure!(
        s["net"]["kernel"]["ring_full"].as_u64() == Some(0)
            && s["drops"]["policy_match"].as_u64() == Some(0)
            && s["drops"]["seq_gap"].as_u64() == Some(0)
            && s["pipeline"]["queue_dropped_alerts"].as_u64() == Some(0),
        "want each loss counted once and no gap: net {}, drops {}, pipeline {}",
        s["net"]["kernel"],
        s["drops"],
        s["pipeline"]
    );
    ctx.wait_event(
        |e| {
            super::coverage::coverage(e).is_some_and(|c| {
                c.kernel_drops.policy_match == lost
                    && c.status == trueroot_events::CoverageStatus::Degraded
            })
        },
        EV,
    )
    .with_context(|| format!("no degraded coverage event that counts {lost} lost alerts"))?;
    drop(d);
    fresh()
}

fn egress_audit_never_learned(ctx: &Ctx) -> Result<()> {
    let mut d = begin(ctx, CFG, &[])?;
    let _r = resolver()?;
    let a = acceptor()?;
    let (_other, other_port) = listener("0.0.0.0:0")?;
    write_standard(mode::AUDIT, a.port)?;

    // An untagged process is not evaluated.
    let addr = format!("{UNLEARNED_IP}:{}", a.port);
    let (untagged_pid, _) = client(&["--connect", &addr])?;

    let (e, ok) = would_deny(ctx, UNLEARNED_IP, a.port)?;
    ensure!(ok, "an audited connect failed");
    ensure!(
        e.rule
            .as_ref()
            .is_some_and(|r| r.id == format!("egress[{HARNESS_RULE}]"))
            && mode_of(&e) == Some(Mode::Audit)
            && effective(&e) == Some(Effective::Audit)
            && reason(&e) == "literal_ip",
        "never-learned match: {}",
        show(&e)
    );
    no_match(ctx, untagged_pid)?;

    // Wrong port: a CIDR, then a learned name.
    let (e, _) = would_deny(ctx, CIDR_IP, other_port)?;
    ensure!(reason(&e) == "port", "CIDR on another port: {}", show(&e));
    let (pid, ok) = resolve_then_connect(ctx, ALLOWED, other_port)?;
    ensure!(ok, "an audited connect failed");
    let e = ctx
        .wait_event(|e| is_match(e, pid), EV)
        .context("no egress_match for the learned address on another port")?;
    ensure!(reason(&e) == "port", "name on another port: {}", show(&e));

    // The learned row, expired. The daemon's sweep deletes expired rows
    // once a window; a connect that lost that race is tried again.
    let ip: Ipv4Addr = ALLOWED_IP.parse()?;
    let key = DnsKey {
        name_hash: name_hash(ALLOWED)?,
        addr: v4_mapped(ip.octets()),
    };
    let val = DnsVal {
        expires_ns: 1,
        q_tgid: 0,
        q_tags: 0,
        q_session: SessionRef {
            root_tgid: 0,
            _pad: 0,
            root_start_ns: 0,
        },
    };
    let mut tries = 0;
    loop {
        tries += 1;
        learned_map()?
            .insert(&key, &val, 0)
            .context("rewriting the learned row")?;
        let (e, _) = would_deny(ctx, ALLOWED_IP, a.port)?;
        if reason(&e) == "expired" {
            break;
        }
        ensure!(tries < 3, "expired row: {}", show(&e));
    }

    // An address learned under a name no set holds.
    let (_, out) = client(&["--resolve", OTHER, "--resolver", RESOLVER_IP])?;
    ensure!(out.contains(OTHER_IP), "untagged resolve: {out}");
    let (e, _) = would_deny(ctx, OTHER_IP, a.port)?;
    ensure!(
        reason(&e) == "never_learned,shared_address",
        "address of another name: {}",
        show(&e)
    );

    // After a restart the row is still in the pinned map, and the name is
    // not known: no literal address.
    d.sigterm_and_wait(Duration::from_secs(10))?;
    let (d, _) = start_ready(ctx, CFG, &[])?;
    write_standard(mode::AUDIT, a.port)?;
    let (e, _) = would_deny(ctx, OTHER_IP, a.port)?;
    ensure!(
        reason(&e) == "never_learned,shared_address",
        "address of another name after a restart: {}",
        show(&e)
    );
    let (e, _) = would_deny(ctx, UNLEARNED_IP, a.port)?;
    ensure!(
        reason(&e) == "literal_ip",
        "never-learned address after a restart: {}",
        show(&e)
    );
    drop(d);
    fresh()
}

/// Whoever owns a network namespace can run a resolver at the trusted address
/// in it. What such a resolver says allows connects from that namespace and
/// none from the host. A name the host learned allows in both.
fn egress_names_stay_in_their_netns(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, CFG, &[])?;
    let _r = resolver()?;
    let a = acceptor()?;
    write_standard(mode::AUDIT, a.port)?;
    let (_, out) = client(&["--resolve", HOSTWIDE, "--resolver", RESOLVER_IP])?;
    ensure!(out.contains(HOSTWIDE_IP), "untagged resolve: {out}");

    {
        let _other = OtherNetns::enter()?;
        let _r = resolver_on(RESPONDER, |q| {
            let ip: Ipv4Addr = OTHER_IP.parse().expect("an address");
            dns_reply(q, 0, &[ip], &[], 300)
        })?;
        let _a = acceptor_on(a.port)?;
        let (pid, ok) = resolve_then_connect(ctx, ALLOWED, a.port)?;
        ensure!(ok, "the connect in the namespace failed");
        let e = ctx
            .wait_event(|e| is(e, "connect", pid, a.port), EV)
            .context("no connect event from the namespace")?;
        ensure!(
            e.destination
                .as_ref()
                .is_some_and(|d| d.ip == OTHER_IP && d.domain.as_deref() == Some(ALLOWED)),
            "connect event: {}",
            show(&e)
        );
        no_match(ctx, pid)?;
        allowed(ctx, HOSTWIDE_IP, a.port)
            .context("a name of the host, connected to from the namespace")?;
    }

    {
        // As a container does whose DNS container asked for it.
        let _third = OtherNetns::enter()?;
        let _a = acceptor_on(a.port)?;
        let (e, _) = would_deny(ctx, OTHER_IP, a.port)
            .context("in a third namespace, an address another one learned")?;
        ensure!(
            reason(&e) == "never_learned"
                && e.destination.as_ref().is_some_and(|d| d.domain.is_none()),
            "the third namespace's event: {}",
            show(&e)
        );
    }

    let (e, _) = would_deny(ctx, OTHER_IP, a.port)
        .context("on the host, an address that only the namespace's resolver gave")?;
    ensure!(
        reason(&e) == "literal_ip" && e.destination.as_ref().is_some_and(|d| d.domain.is_none()),
        "the host's event carries the namespace's name: {}",
        show(&e)
    );
    let (pid, _) = resolve_then_connect(ctx, ALLOWED, a.port)?;
    ctx.wait_event(|e| is(e, "connect", pid, a.port), EV)
        .context("no connect event for the host's own answer")?;
    no_match(ctx, pid)?;
    drop(d);
    fresh()
}

/// K-EG-2: a name's row is in `DNS_LEARNED` before the process that
/// asked can connect to its address.
fn egress_first_connect_no_race(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, CFG, &[])?;
    let _r = resolver()?;
    let a = acceptor()?;
    let port_s = a.port.to_string();
    let mut total = 0usize;
    for b in 0..BATCHES {
        let base = format!("b{b}.{RACE}");
        let names: Vec<String> = (0..BATCH).map(|i| format!("n{i}.{base}")).collect();
        let mut sets = Vec::new();
        for chunk in names.chunks(SET_NAMES_MAX) {
            let refs: Vec<&str> = chunk.iter().map(String::as_str).collect();
            sets.push(set(&refs, &[], Some(&[a.port]))?);
        }
        write_egress(&[rule(mode::AUDIT, sets.len())], &sets)?;

        let count = BATCH.to_string();
        let (pid, out) = tagged(
            ctx,
            &[
                "--resolve",
                &base,
                "--resolver",
                RESOLVER_IP,
                "--count",
                &count,
                "--then-connect",
                &port_s,
            ],
        )?;
        let connected = out.lines().filter(|l| l.ends_with("connect ok")).count();
        ensure!(
            connected == BATCH,
            "batch {b}: {connected} of {BATCH} resolved and connected: {}",
            out.lines()
                .find(|l| l.starts_with("resolve") && !l.ends_with("connect ok"))
                .unwrap_or_default()
        );

        let deadline = Instant::now() + EV;
        loop {
            let denied = ctx.events_matching(|e| is_match(e, pid));
            if let Some(e) = denied.first() {
                let ip = e.destination.as_ref().map_or("", |d| d.ip.as_str());
                let name = ip
                    .rsplit('.')
                    .next()
                    .and_then(|y| y.parse::<usize>().ok())
                    .map(|y| format!("n{}.{base}", y - 1))
                    .unwrap_or_default();
                bail!(
                    "K-EG-2 fired: {} egress_match events in batch {b}; first is {name} ({ip}), \
                     reason {}, {} rows learned for it now: {}",
                    denied.len(),
                    reason(e),
                    learned(&name)?.len(),
                    show(e)
                );
            }
            let n = ctx.events_matching(|e| is(e, "connect", pid, a.port)).len();
            if n == BATCH {
                break;
            }
            ensure!(
                n < BATCH && Instant::now() < deadline,
                "batch {b}: {n} connect events (want {BATCH}); ring_full {}",
                net_stat(stat::RING_FULL)?
            );
            sleep(Duration::from_millis(200));
        }
        total += BATCH;
    }
    println!("K-EG-2: {total} first connects, 0 egress_match");
    drop(d);
    fresh()
}

fn egress_enforce_branch_is_gated(ctx: &Ctx) -> Result<()> {
    // An enforce-mode rule without `enforce_enabled`: audited.
    let d = begin(ctx, CFG, &[])?;
    let r = resolver()?;
    let a = acceptor()?;
    write_standard(mode::ENFORCE, a.port)?;
    let (e, ok) = would_deny(ctx, UNLEARNED_IP, a.port)?;
    ensure!(ok, "the connect failed without enforce_enabled");
    ensure!(
        mode_of(&e) == Some(Mode::Enforce) && effective(&e) == Some(Effective::Audit),
        "enforce rule, enforcement off: {}",
        show(&e)
    );
    drop(d);

    // With it: the unlearned connect fails, the learned one does not.
    let cfg = format!("{CFG}enforce_enabled = true\n");
    let d = begin(ctx, &cfg, &[])?;
    write_standard(mode::ENFORCE, a.port)?;
    let (e, ok) = would_deny(ctx, UNLEARNED_IP, a.port)?;
    ensure!(!ok, "the unlearned connect succeeded under enforcement");
    ensure!(
        effective(&e) == Some(Effective::Denied) && reason(&e) == "literal_ip",
        "denied connect: {}",
        show(&e)
    );
    let (pid, ok) = resolve_then_connect(ctx, ALLOWED, a.port)?;
    ensure!(ok, "the learned connect failed under enforcement");
    ctx.wait_event(|e| is(e, "connect", pid, a.port), EV)
        .context("no connect event for the learned address")?;
    no_match(ctx, pid)?;
    drop(d);
    drop(r);

    // DNS learning refused: nothing is denied, and the event says why.
    let d = begin(ctx, &cfg, &["--test-reject-program", "cgroup_skb_ingress"])?;
    write_standard(mode::ENFORCE, a.port)?;
    let before = net_stat(stat::EGRESS_NO_DNS)?;
    let (e, ok) = would_deny(ctx, UNLEARNED_IP, a.port)?;
    ensure!(ok, "the connect failed with DNS learning off");
    ensure!(
        effective(&e) == Some(Effective::DnsUnavailable) && reason(&e) == "dns_unavailable",
        "connect with DNS learning off: {}",
        show(&e)
    );
    let rose = net_stat(stat::EGRESS_NO_DNS)? - before;
    ensure!(rose >= 1, "net.kernel.egress_no_dns did not rise");
    drop(d);
    fresh()
}

// ---------------------------------------------------------------------------
// W4 Task 13a: the policy apply writes the egress maps.

/// The daemon's policy directory; cleared before and after each scenario
/// below, so neither an older `active.toml` nor this one leaks.
const POLICY_DIR: &str = "/var/lib/trueroot/policy";
/// The policy files these scenarios apply.
const EGRESS_WORK: &str = "/var/tmp/trueroot-egress";
/// In no set of the test policy.
const ANY_PORT_OTHER_IP: &str = "127.0.0.41";
const TEST_RULE: &str = "pkg-test-egress";
/// In the `anyport` set of the test policy.
const POLICY_ANY_PORT_IP: &str = "127.0.0.40";

/// The test policy: `named` (the allowed name and `127.0.0.9`, on `port`)
/// and `anyport` (`127.0.0.40`, every port), allowed to `PKG_INSTALL`.
fn test_policy(port: u16, mode: &str) -> String {
    format!(
        "version = 2\n\n\
         [[dest_set]]\nid = \"named\"\nnames = [\"{ALLOWED}\"]\ncidrs = [\"{CIDR_IP}/32\"]\n\
         ports = [{port}]\n\n\
         [[dest_set]]\nid = \"anyport\"\ncidrs = [\"{POLICY_ANY_PORT_IP}/32\"]\nany_port = true\n\n\
         [[egress]]\nid = \"{TEST_RULE}\"\ntags = [\"PKG_INSTALL\"]\nallow = [\"named\", \"anyport\"]\n\
         mode = \"{mode}\"\n"
    )
}

/// Writes `src` under [`EGRESS_WORK`] and runs `trueroot policy apply` on
/// it: its exit code and stderr.
fn apply_file(ctx: &Ctx, name: &str, src: &str) -> Result<(Option<i32>, String)> {
    let path = format!("{EGRESS_WORK}/{name}");
    write(&path, src)?;
    let out = ctx.trueroot_cli(&["policy", "apply", &path, "--config", CONFIG_PATH]);
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    println!(
        "policy apply {name}: exit {:?}: {}{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).trim(),
        stderr.trim()
    );
    Ok((out.status.code(), stderr))
}

/// `status.json` `net.egress`, once it reads `want`.
fn wait_egress(ctx: &Ctx, want: &str) -> Result<serde_json::Value> {
    let deadline = Instant::now() + EV;
    loop {
        let st = ctx.status_json()?;
        if st["net"]["egress"] == want {
            return Ok(st);
        }
        ensure!(
            Instant::now() < deadline,
            "net.egress {} (want {want}); policy {}",
            st["net"]["egress"],
            st["policy"]
        );
        sleep(Duration::from_millis(200));
    }
}

fn rule_id(e: &Event) -> &str {
    e.rule.as_ref().map_or("", |r| r.id.as_str())
}

/// Clean pins, no policy directory, the resolver config and a daemon.
fn begin_policy(ctx: &Ctx) -> Result<crate::ctx::DaemonGuard> {
    remove_dir(POLICY_DIR)?;
    remove_dir(EGRESS_WORK)?;
    begin(ctx, CFG, &[])
}

fn end_policy(d: crate::ctx::DaemonGuard) -> Result<()> {
    drop(d);
    remove_dir(POLICY_DIR)?;
    remove_dir(EGRESS_WORK)?;
    fresh()
}

/// `CLOCK_BOOTTIME`, the clock of `bpf_ktime_get_boot_ns`.
fn boot_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: a valid timespec out-pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// The kernel's verdict and reason for `e` (an `egress_match` or a
/// `connect`) equal `evaluate_egress` over `compiled`, with the pinned
/// `DNS_LEARNED` as read now. An event reason the daemon refined from
/// its name table (`literal_ip`, `never_learned,shared_address`) reads
/// as `NEVER_LEARNED` (Decision 17).
fn parity(compiled: &CompiledEgress, e: &Event, dns_live: bool) -> Result<()> {
    let dest = e
        .destination
        .as_ref()
        .context("event without destination")?;
    let ip: Ipv4Addr = dest.ip.parse().with_context(|| dest.ip.clone())?;
    let resolver: Ipv4Addr = RESOLVER_IP.parse()?;
    let resolvers = [v4_mapped(resolver.octets())];
    let map = learned_map()?;
    let learned = |k: &DnsKey| map.get(k, 0).ok();
    let q = EgressQuery {
        tags: tags::PKG_INSTALL,
        tgid: pid_of(e).unwrap_or(0),
        sessions: [SessionRef {
            root_tgid: 0,
            _pad: 0,
            root_start_ns: 0,
        }; 2],
        scope: 0,
        daddr: v4_mapped(ip.octets()),
        dport: dest.port,
        now_ns: boot_ns(),
        dns_live,
        resolvers: &resolvers,
    };
    let want = evaluate_egress(compiled, &q, &learned);
    let got = match e.event.action.as_str() {
        "egress_match" => (
            verdict::WOULD_DENY,
            match reason(e) {
                "port" => reason_code::PORT,
                "expired" => reason_code::EXPIRED,
                "dns_unavailable" => reason_code::DNS_UNAVAILABLE,
                "literal_ip" | "never_learned" | "never_learned,shared_address" => {
                    reason_code::NEVER_LEARNED
                }
                other => bail!("unknown event reason {other:?}: {}", show(e)),
            },
        ),
        "connect" => (verdict::ALLOWED, reason_code::NONE),
        other => bail!("not an egress decision: {other}"),
    };
    ensure!(
        got == (want.verdict, want.reason),
        "parity: kernel (verdict, reason) {got:?}, evaluate_egress {want:?}, for {}",
        show(e)
    );
    Ok(())
}

/// The shipped `pkg-install-egress` rule is live from daemon start: a
/// package install's connect to a non-loopback address of this host is an
/// audit `egress_match` and still succeeds; one to loopback is allowed.
fn egress_shipped_rule_audits_pkg_install(ctx: &Ctx) -> Result<()> {
    let d = begin_policy(ctx)?;
    let st = wait_egress(ctx, "audit")?;
    ensure!(
        st["policy"]["last_error"].is_null(),
        "policy.last_error: {}",
        st["policy"]["last_error"]
    );
    let a = acceptor()?;
    // The address this host sends from on its default route: a local,
    // non-loopback address, so the connect completes to the acceptor.
    let probe = UdpSocket::bind("0.0.0.0:0").context("binding the probe")?;
    probe
        .connect("192.0.2.1:9")
        .context("no default route to find a local address")?;
    let host_ip = match probe.local_addr()?.ip() {
        std::net::IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => ip.to_string(),
        other => bail!("no non-loopback IPv4 address on the default route: {other}"),
    };
    drop(probe);

    let (e, ok) = would_deny(ctx, &host_ip, a.port)?;
    ensure!(ok, "an audited connect failed");
    ensure!(
        rule_id(&e) == "pkg-install-egress"
            && mode_of(&e) == Some(Mode::Audit)
            && effective(&e) == Some(Effective::Audit),
        "shipped rule match: {}",
        show(&e)
    );
    println!("shipped rule: {host_ip}:{} -> {}", a.port, reason(&e));
    allowed(ctx, "127.0.0.1", a.port)?;

    // The kernel takes the unspecified address for loopback, after the hook.
    let (_lo, lo_port) = listener("127.0.0.1:0")?;
    let (_, ok) = tagged_connect(ctx, "0.0.0.0", lo_port)?;
    ensure!(ok, "a connect to 0.0.0.0 did not reach loopback");
    allowed(ctx, "0.0.0.0", lo_port)?;
    let (_lo6, lo6_port) = listener("[::1]:0")?;
    let (_, ok) = tagged_connect(ctx, "[::]", lo6_port)?;
    ensure!(ok, "a connect to :: did not reach loopback");
    allowed(ctx, "[::]", lo6_port)?;
    end_policy(d)
}

/// A version-2 file applied with `trueroot policy apply` drives the
/// kernel: names, CIDRs, ports and any-port as `evaluate_egress` decides.
fn egress_policy_file_drives_kernel(ctx: &Ctx) -> Result<()> {
    let d = begin_policy(ctx)?;
    let _r = resolver()?;
    let a = acceptor()?;
    let (_other, other_port) = listener("0.0.0.0:0")?;
    let src = test_policy(a.port, "audit");
    let (code, err) = apply_file(ctx, "egress.toml", &src)?;
    ensure!(code == Some(0), "policy apply exited {code:?}: {err}");
    let st = wait_egress(ctx, "audit")?;
    ensure!(
        st["policy"]["last_error"].is_null(),
        "policy.last_error: {}",
        st["policy"]["last_error"]
    );
    let dns_live = st["net"]["dns_learning"] == "kernel";
    ensure!(dns_live, "DNS learning is {}", st["net"]["dns_learning"]);
    let p = trueroot_policy::parse(&src).context("parsing the test policy")?;
    let compiled = compile_egress(&p, &hash_key()?).context("compiling the test policy")?;

    // Never learned: an audit match named by the file's rule.
    let (e, ok) = would_deny(ctx, UNLEARNED_IP, a.port)?;
    ensure!(ok, "an audited connect failed");
    ensure!(
        rule_id(&e) == TEST_RULE
            && mode_of(&e) == Some(Mode::Audit)
            && effective(&e) == Some(Effective::Audit)
            && reason(&e) == "literal_ip",
        "never-learned match: {}",
        show(&e)
    );
    parity(&compiled, &e, dns_live)?;

    // A learned name on its port: allowed; on another port: `port`.
    let (pid, ok) = resolve_then_connect(ctx, ALLOWED, a.port)?;
    ensure!(ok, "the connect to the learned address failed");
    let e = ctx
        .wait_event(|e| is(e, "connect", pid, a.port), EV)
        .context("no connect event for the learned address")?;
    no_match(ctx, pid)?;
    parity(&compiled, &e, dns_live)?;
    let (pid, _) = resolve_then_connect(ctx, ALLOWED, other_port)?;
    let e = ctx
        .wait_event(|e| is_match(e, pid), EV)
        .context("no egress_match for the learned address on another port")?;
    ensure!(
        reason(&e) == "port" && rule_id(&e) == TEST_RULE,
        "name on another port: {}",
        show(&e)
    );
    parity(&compiled, &e, dns_live)?;

    // A CIDR on its port, then on another.
    let e = allowed(ctx, CIDR_IP, a.port)?;
    parity(&compiled, &e, dns_live)?;
    let (e, _) = would_deny(ctx, CIDR_IP, other_port)?;
    ensure!(reason(&e) == "port", "CIDR on another port: {}", show(&e));
    parity(&compiled, &e, dns_live)?;

    // Any-port: two ports allowed; the next address is in no set.
    for port in [a.port, other_port] {
        let e = allowed(ctx, POLICY_ANY_PORT_IP, port)?;
        parity(&compiled, &e, dns_live)?;
    }
    let (e, _) = would_deny(ctx, ANY_PORT_OTHER_IP, a.port)?;
    ensure!(rule_id(&e) == TEST_RULE, "outside the sets: {}", show(&e));
    parity(&compiled, &e, dns_live)?;
    end_policy(d)
}

/// `policy apply` refuses an enforce-mode egress rule; the audit rule in
/// force stays in force.
fn egress_enforce_rejected(ctx: &Ctx) -> Result<()> {
    let d = begin_policy(ctx)?;
    let a = acceptor()?;
    let (code, err) = apply_file(ctx, "audit.toml", &test_policy(a.port, "audit"))?;
    ensure!(code == Some(0), "policy apply exited {code:?}: {err}");
    let gen0 = ctx.status_json()?["policy"]["generation"].as_u64();

    let (code, err) = apply_file(ctx, "enforce.toml", &test_policy(a.port, "enforce"))?;
    ensure!(code == Some(2), "enforce apply exited {code:?}: {err}");
    ensure!(err.contains("K-EG-1"), "stderr names no K-EG-1: {err}");
    let gen1 = ctx.status_json()?["policy"]["generation"].as_u64();
    ensure!(gen1 == gen0, "generation moved: {gen0:?} -> {gen1:?}");

    let (e, ok) = would_deny(ctx, UNLEARNED_IP, a.port)?;
    ensure!(ok, "an audited connect failed");
    ensure!(
        rule_id(&e) == TEST_RULE && effective(&e) == Some(Effective::Audit),
        "the audit rule after a refused enforce: {}",
        show(&e)
    );
    end_policy(d)
}
