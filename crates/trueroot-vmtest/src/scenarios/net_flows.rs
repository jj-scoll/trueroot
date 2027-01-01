//! W4 scenarios: connect and send attribution, and the flow drain.
//!
//! The watched process is `trueroot-vmtest net-client` (`netclient.rs`),
//! run untagged by [`client`] or as a `PKG_INSTALL` child by [`tagged`].

use std::net::UdpSocket;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use aya::maps::{HashMap, Map, MapData};
use trueroot_common::maps;
use trueroot_common::net::{FlowKey, FlowVal, NET_FLOWS_MAX, net_stat as stat};
use trueroot_events::{Event, Tag};

use super::lineage::{
    CATALOGUE, EV, LT_NPM, command, copy_exe, exec_by_pid, install_fixtures, show,
};
use super::loader::{fresh, start_ready};
use super::net::{listener, net_stat, network_of};
use super::{LEGS, Scenario};
use crate::ctx::{Ctx, DaemonGuard, PIN_ROOT};

pub const SCENARIOS: &[Scenario] = &[
    s("net_flow_aggregates_untagged", net_flow_aggregates_untagged),
    s(
        "net_tagged_connect_is_per_event",
        net_tagged_connect_is_per_event,
    ),
    s("net_udp_sendmsg_counted", net_udp_sendmsg_counted),
    s(
        "net_udp_connect_unspec_no_flow",
        net_udp_connect_unspec_no_flow,
    ),
    s("net_udp_connect_only_marked", net_udp_connect_only_marked),
    s(
        "net_udp_connected_cmsg_no_unspec_row",
        net_udp_connected_cmsg_no_unspec_row,
    ),
    s("net_ipv6_connect", net_ipv6_connect),
    s("net_flow_map_full_counted", net_flow_map_full_counted),
    s(
        "net_flow_names_program_before_exec",
        net_flow_names_program_before_exec,
    ),
    s(
        "net_flow_pid_reuse_not_misnamed",
        net_flow_pid_reuse_not_misnamed,
    ),
    s(
        "net_flow_waits_for_exec_records",
        net_flow_waits_for_exec_records,
    ),
];

const fn s(name: &'static str, run: fn(&Ctx) -> Result<()>) -> Scenario {
    Scenario {
        name,
        distros: LEGS,
        run,
    }
}

/// A one-second flow window, so a row reaches the log within the waits.
pub(super) const FAST: &str = "net_flow_window_s = 1\n";

/// Clean pins, the lineage fixtures and catalogue, and a ready daemon.
pub(super) fn begin(ctx: &Ctx, cfg: &str, extra: &[&str]) -> Result<DaemonGuard> {
    fresh()?;
    install_fixtures()?;
    ctx.install_test_catalogue(CATALOGUE);
    let (d, _) = start_ready(ctx, cfg, extra)?;
    Ok(d)
}

fn self_exe() -> Result<String> {
    let exe = std::env::current_exe().context("current_exe")?;
    Ok(exe.to_string_lossy().into_owned())
}

/// The pid `net-client` printed and its whole output.
fn pid_and_output(out: std::process::Output, what: &str) -> Result<(u32, String)> {
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    ensure!(out.status.success(), "{what} exited {}: {text}", out.status);
    let pid = text
        .lines()
        .next()
        .and_then(|l| l.strip_prefix("pid "))
        .and_then(|p| p.parse().ok())
        .with_context(|| format!("{what} printed no pid line: {text:?}"))?;
    Ok((pid, text))
}

/// Runs `net-client` untagged.
pub(super) fn client(args: &[&str]) -> Result<(u32, String)> {
    let out = Command::new(self_exe()?)
        .arg("net-client")
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .context("running net-client")?;
    pid_and_output(out, "net-client")
}

/// Runs `net-client` as a child of `lt-npm`, whose children the test
/// catalogue tags `PKG_INSTALL`.
pub(super) fn tagged(_ctx: &Ctx, args: &[&str]) -> Result<(u32, String)> {
    // `; exit $?` keeps the shell from exec'ing the client in place.
    let script = format!("{} net-client {}; exit $?", self_exe()?, args.join(" "));
    let out = command(&[LT_NPM, "-c", &script])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .output()
        .context("running net-client under lt-npm")?;
    pid_and_output(out, "tagged net-client")
}

/// The number after `key` on the output line starting with `line`.
pub(super) fn field(out: &str, line: &str, key: &str) -> Result<i64> {
    out.lines()
        .find(|l| l.starts_with(line))
        .and_then(|l| l.split_whitespace().find_map(|w| w.strip_prefix(key)))
        .and_then(|v| v.parse().ok())
        .with_context(|| format!("no `{line} ... {key}` in {out:?}"))
}

pub(super) fn pid_of(e: &Event) -> Option<u32> {
    e.process.as_ref().map(|p| p.pid)
}

fn port_of(e: &Event) -> Option<u16> {
    e.destination.as_ref().map(|d| d.port)
}

pub(super) fn is(e: &Event, action: &str, pid: u32, port: u16) -> bool {
    e.event.action == action && pid_of(e) == Some(pid) && port_of(e) == Some(port)
}

pub(super) fn count_of(e: &Event) -> u64 {
    e.lineage
        .as_ref()
        .and_then(|l| l.net)
        .map_or(0, |n| n.count)
}

/// The `net_flow` rows of `pid` to `port`, once their counts add up to
/// `want`. A window boundary can split one burst over two rows.
pub(super) fn wait_flows(ctx: &Ctx, pid: u32, port: u16, want: u64) -> Result<Vec<Event>> {
    let deadline = Instant::now() + EV;
    loop {
        let rows = ctx.events_matching(|e| is(e, "net_flow", pid, port));
        let sum: u64 = rows.iter().map(count_of).sum();
        if sum == want {
            return Ok(rows);
        }
        if sum > want || Instant::now() >= deadline {
            bail!(
                "net_flow rows of pid {pid} to port {port} count {sum} in {} rows (want {want})",
                rows.len()
            );
        }
        sleep(Duration::from_millis(200));
    }
}

fn transport(e: &Event) -> &str {
    e.network.as_ref().map_or("", |n| n.transport.as_str())
}

fn dest_ip(e: &Event) -> &str {
    e.destination.as_ref().map_or("", |d| d.ip.as_str())
}

fn net_type(e: &Event) -> &str {
    e.network.as_ref().map_or("", |n| n.ty.as_str())
}

fn direction(e: &Event) -> &str {
    e.network.as_ref().map_or("", |n| n.direction.as_str())
}

/// `lineage.net.connect_only`, read from the record as a consumer sees it.
fn connect_only(e: &Event) -> bool {
    serde_json::to_value(e)
        .ok()
        .and_then(|v| v["lineage"]["net"]["connect_only"].as_bool())
        .unwrap_or(false)
}

/// A row that claims traffic left: `egress` and not marked connect-only.
fn is_egress(e: &Event) -> bool {
    direction(e) == "egress" && !connect_only(e)
}

/// A row made of UDP connects only: `unknown` and marked (#42).
fn is_connect_only(e: &Event) -> bool {
    direction(e) == "unknown" && connect_only(e)
}

fn net_flow_aggregates_untagged(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, FAST, &[])?;
    let (_l, port) = listener("127.0.0.1:0")?;
    let addr = format!("127.0.0.1:{port}");
    let (pid, out) = client(&["--connect", &addr, "--times", "25"])?;
    ensure!(field(&out, "connect", "ok=")? == 25, "client: {out}");
    let rows = wait_flows(ctx, pid, port, 25)?;
    println!("25 connects: {} net_flow row(s)", rows.len());
    ensure!(rows.len() <= 2, "25 connects in {} rows", rows.len());
    for e in &rows {
        ensure!(transport(e) == "tcp", "transport: {}", show(e));
        ensure!(dest_ip(e) == "127.0.0.1", "destination: {}", show(e));
        let p = e.process.as_ref().context("row without process")?;
        ensure!(
            !p.executable.is_empty(),
            "row not resolved to its entity: {}",
            show(e)
        );
    }
    let per_event = ctx.events_matching(|e| pid_of(e) == Some(pid) && e.event.action == "connect");
    ensure!(
        per_event.is_empty(),
        "an untagged process got {} connect events",
        per_event.len()
    );

    // A process gone before the drain still gets its row.
    let (pid, _) = client(&["--connect", &addr])?;
    let rows = wait_flows(ctx, pid, port, 1)?;
    let p = rows[0].process.as_ref().context("row without process")?;
    let unattributed = ctx.status_json()?["net"]["user"]["unattributed"]
        .as_u64()
        .unwrap_or(0);
    println!(
        "exited before the drain: executable {:?}, net.user.unattributed {unattributed}",
        p.executable
    );
    if p.executable.is_empty() {
        ensure!(
            unattributed >= 1,
            "a pid-only row was emitted and net.user.unattributed is {unattributed}"
        );
    }
    drop(d);
    fresh()
}

fn net_tagged_connect_is_per_event(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, FAST, &[])?;
    let (_l, port) = listener("127.0.0.1:0")?;
    let addr = format!("127.0.0.1:{port}");
    let (pid, out) = tagged(ctx, &["--connect", &addr, "--times", "5"])?;
    ensure!(field(&out, "connect", "ok=")? == 5, "client: {out}");
    wait_flows(ctx, pid, port, 5)?;
    let connects = ctx.events_matching(|e| is(e, "connect", pid, port));
    ensure!(
        connects.len() == 5,
        "{} connect events (want 5)",
        connects.len()
    );
    for e in &connects {
        let tags = e.lineage.as_ref().and_then(|l| l.tags.clone());
        ensure!(
            tags.is_some_and(|t| t.contains(&Tag::PkgInstall)),
            "connect event without PKG_INSTALL: {}",
            show(e)
        );
    }
    drop(d);

    // A tight loop of tagged connects against a paused consumer.
    let d = begin(
        ctx,
        "ringbuf_bytes = 65536\ncoverage_interval_s = 3600\nnet_flow_window_s = 1\n",
        &["--test-pause-consumer-ms", "4000"],
    )?;
    let (closed, port) = listener("127.0.0.1:0")?;
    drop(closed);
    let addr = format!("127.0.0.1:{port}");
    let (_, out) = tagged(ctx, &["--connect", &addr, "--times", "200000"])?;
    println!("flood: {}", out.lines().last().unwrap_or_default());
    // Every connect reached the closed port: refused, never blocked.
    ensure!(
        field(&out, "connect", "err=")? == 200_000 && field(&out, "connect", "errno=")? == 111,
        "flood connects did not all end in ECONNREFUSED: {out}"
    );
    let ring_full = net_stat(stat::RING_FULL)?;
    ensure!(ring_full > 0, "net.kernel.ring_full did not rise");
    println!("ring_full {ring_full}");
    ctx.wait_event(|e| network_of(e).is_some_and(|n| n.drops.ring_full > 0), EV)
        .context("no coverage event with network.drops.ring_full")?;
    // The ring is shared: an exec while it is still full (the consumer
    // may still be paused) is dropped and counted like any other. Once
    // the consumer runs again, exec events flow.
    let deadline = Instant::now() + EV;
    loop {
        let mut child = Command::new("/bin/true").spawn().context("/bin/true")?;
        let true_pid = child.id();
        child.wait()?;
        let seen = ctx.wait_event(
            |e| e.event.action == "exec" && pid_of(e) == Some(true_pid),
            Duration::from_secs(2),
        );
        if seen.is_ok() {
            break;
        }
        ensure!(
            Instant::now() < deadline,
            "no exec event for any process started after the flood"
        );
    }
    drop(d);
    fresh()
}

fn net_udp_sendmsg_counted(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, FAST, &[])?;
    let sink = UdpSocket::bind("127.0.0.1:0")?;
    let port = sink.local_addr()?.port();
    let addr = format!("127.0.0.1:{port}");
    let (pid, out) = client(&["--udp", &addr, "--times", "10"])?;
    ensure!(field(&out, "udp", "ok=")? == 10, "client: {out}");
    let rows = wait_flows(ctx, pid, port, 10)?;
    ensure!(
        transport(&rows[0]) == "udp",
        "transport: {}",
        show(&rows[0])
    );
    for e in &rows {
        ensure!(is_egress(e), "unconnected sends not egress: {}", show(e));
    }

    // G7: a connected socket's sends do not reach the sendmsg hooks.
    let before = net_stat(stat::SEND_SEEN)?;
    let (pid, out) = client(&["--udp", &addr, "--times", "10", "--connected"])?;
    ensure!(field(&out, "udp", "ok=")? == 10, "client: {out}");
    sleep(Duration::from_secs(3));
    let rows = ctx.events_matching(|e| is(e, "net_flow", pid, port));
    let sum: u64 = rows.iter().map(count_of).sum();
    let send_rose = net_stat(stat::SEND_SEEN)? - before;
    println!("connected UDP, 10 sends: flow count {sum}, SEND_SEEN +{send_rose} host-wide");
    ensure!(
        sum == 1,
        "G7: connect() then 10 send() counted {sum} (want 1: the connect only)"
    );
    // No hook sees the sends, so the row is the connect's and is marked
    // like a probe's (#42, option C: labelled, not told apart).
    for e in &rows {
        ensure!(
            is_connect_only(e),
            "connected UDP row not marked connect-only: {}",
            show(e)
        );
    }
    drop(d);
    fresh()
}

/// #42 (option C): a UDP `connect` runs the connect hook and nothing
/// after it does, so a row made of UDP connects only cannot say traffic
/// left: `network.direction` is `unknown` and `lineage.net.connect_only`
/// is set. A row holding an unconnected send (`sendmsg4/6`) and a TCP row
/// stay `egress`. A connect and sends to one destination share one row.
fn net_udp_connect_only_marked(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, FAST, &[])?;
    let sinks = [
        UdpSocket::bind("127.0.0.1:0")?,
        UdpSocket::bind("127.0.0.1:0")?,
        UdpSocket::bind("127.0.0.1:0")?,
    ];
    let port = |s: &UdpSocket| s.local_addr().map(|a| a.port());
    let (probe, sent, mixed) = (port(&sinks[0])?, port(&sinks[1])?, port(&sinks[2])?);
    let (_l, tcp) = listener("127.0.0.1:0")?;
    let at = |p: u16| format!("127.0.0.1:{p}");
    let (pa, sa, ma, ta) = (at(probe), at(sent), at(mixed), at(tcp));
    let (pid, out) = client(&[
        // glibc's getaddrinfo probe: connect, send nothing.
        "--udp",
        &pa,
        "--times",
        "0",
        "--connected",
        "--udp",
        &sa,
        "--times",
        "3",
        "--udp",
        &ma,
        "--times",
        "0",
        "--connected",
        "--udp",
        &ma,
        "--times",
        "2",
        "--connect",
        &ta,
    ])?;
    ensure!(
        field(&out, &format!("udp {pa}"), "err=")? == 0
            && field(&out, &format!("udp {sa}"), "ok=")? == 3
            && out.matches(&format!("udp {ma} ok=")).count() == 2
            && field(&out, "connect", "ok=")? == 1,
        "client: {out}"
    );

    let rows = wait_flows(ctx, pid, probe, 1)?;
    for e in &rows {
        ensure!(
            transport(e) == "udp" && is_connect_only(e),
            "a UDP connect that sent nothing claims egress: {}",
            show(e)
        );
    }
    for e in &wait_flows(ctx, pid, sent, 3)? {
        ensure!(is_egress(e), "unconnected sends not egress: {}", show(e));
    }
    for e in &wait_flows(ctx, pid, tcp, 1)? {
        ensure!(
            transport(e) == "tcp" && is_egress(e),
            "TCP row not egress: {}",
            show(e)
        );
    }
    // One window holds one row of 3, egress. A window boundary between the
    // connect and the sends gives a connect-only row of 1 and an egress row.
    let rows = wait_flows(ctx, pid, mixed, 3)?;
    let only: u64 = rows
        .iter()
        .filter(|e| is_connect_only(e))
        .map(count_of)
        .sum();
    ensure!(
        only <= 1 && rows.iter().any(is_egress),
        "connect + 2 sends to one destination: {}",
        rows.iter().map(show).collect::<Vec<_>>().join("\n")
    );
    println!(
        "probe: connect-only; 3 sendto: egress; connect + 2 sendto: {} row(s), connect-only count {only}",
        rows.len()
    );
    drop(sinks);
    drop(d);
    fresh()
}

/// #36: glibc `getaddrinfo` sorts several results by `connect`ing a UDP
/// socket to each and sending nothing; sshd's passive listen addresses
/// make that a UDP connect to `0.0.0.0:22` and `[::]:22` per login. Such a
/// connect gets no flow row, only `UDP_CONNECT_UNSPEC`. A TCP connect to
/// the unspecified address reaches a local listener, so it keeps its row.
fn net_udp_connect_unspec_no_flow(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, FAST, &[])?;
    let port = UdpSocket::bind("127.0.0.1:0")?.local_addr()?.port();
    let (_l, tcp) = listener("0.0.0.0:0")?;
    let before = net_stat(stat::UDP_CONNECT_UNSPEC)?;
    let (v4, v6, lo) = (
        format!("0.0.0.0:{port}"),
        format!("[::]:{port}"),
        format!("127.0.0.1:{port}"),
    );
    let tcp_addr = format!("0.0.0.0:{tcp}");
    // `--times 0`: connect only, send nothing, as glibc's probe does.
    let mut args = Vec::new();
    for a in [&v4, &v6, &lo] {
        args.extend(["--udp", a.as_str(), "--times", "0", "--connected"]);
    }
    args.extend(["--connect", tcp_addr.as_str()]);
    let (pid, out) = client(&args)?;
    ensure!(
        out.matches("ok=0 err=0").count() == 3 && field(&out, "connect", "ok=")? == 1,
        "client: {out}"
    );
    let tcp_rows = wait_flows(ctx, pid, tcp, 1)?;
    ensure!(
        transport(&tcp_rows[0]) == "tcp" && dest_ip(&tcp_rows[0]) == "0.0.0.0",
        "TCP to the unspecified address: {}",
        show(&tcp_rows[0])
    );
    // Rows of one burst can straddle a window: give the rest time to land.
    sleep(Duration::from_secs(3));
    let rows = ctx.events_matching(|e| is(e, "net_flow", pid, port));
    for e in &rows {
        ensure!(
            dest_ip(e) == "127.0.0.1",
            "UDP connect to the unspecified address got a row: {}",
            show(e)
        );
    }
    let sum: u64 = rows.iter().map(count_of).sum();
    let rose = net_stat(stat::UDP_CONNECT_UNSPEC)? - before;
    println!(
        "UDP connects to 0.0.0.0, [::], 127.0.0.1: flow count {sum}, UDP_CONNECT_UNSPEC +{rose}"
    );
    ensure!(
        sum == 1,
        "UDP connect rows count {sum} (want 1: 127.0.0.1 only)"
    );
    ensure!(
        rose >= 2,
        "UDP_CONNECT_UNSPEC rose by {rose} (want at least 2)"
    );
    drop(d);
    fresh()
}

/// #47: a `send` on a connected UDP socket that carries a control message
/// (here `IP_PKTINFO`/`IPV6_PKTINFO`) and no destination runs the sendmsg
/// hook with an all-zero address and port 0. That is not a flow to the
/// unspecified address: no row and no tagged event to port 0. The
/// connect's row to the real peer stays.
fn net_udp_connected_cmsg_no_unspec_row(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, FAST, &[])?;
    let s4 = UdpSocket::bind("127.0.0.1:0")?;
    let s6 = UdpSocket::bind("[::1]:0")?;
    let (p4, p6) = (s4.local_addr()?.port(), s6.local_addr()?.port());
    let (a4, a6) = (format!("127.0.0.1:{p4}"), format!("[::1]:{p6}"));
    let before = net_stat(stat::SEND_SEEN)?;
    let unspec_before = net_stat(stat::UDP_SEND_UNSPEC)?;
    let mut args = Vec::new();
    for a in [&a4, &a6] {
        args.extend([
            "--udp",
            a.as_str(),
            "--times",
            "3",
            "--connected",
            "--pktinfo",
        ]);
    }
    let (pid, out) = client(&args)?;
    ensure!(out.matches("ok=3 err=0").count() == 2, "client: {out}");
    // A tagged process also runs the egress rules and emits per call.
    let (tpid, tout) = tagged(ctx, &args)?;
    ensure!(
        tout.matches("ok=3 err=0").count() == 2,
        "tagged client: {tout}"
    );
    for p in [pid, tpid] {
        wait_flows(ctx, p, p4, 1)?;
        wait_flows(ctx, p, p6, 1)?;
    }
    // Rows of one burst can straddle a window: give the rest time to land.
    sleep(Duration::from_secs(3));
    let zero = ctx.events_matching(|e| {
        pid_of(e).is_some_and(|p| p == pid || p == tpid) && port_of(e) == Some(0)
    });
    let rose = net_stat(stat::SEND_SEEN)? - before;
    let unspec = net_stat(stat::UDP_SEND_UNSPEC)? - unspec_before;
    println!(
        "connected UDP + IP_PKTINFO, 2x(3 v4 + 3 v6) sends: SEND_SEEN +{rose} host-wide, UDP_SEND_UNSPEC +{unspec}, {} record(s) to port 0",
        zero.len()
    );
    ensure!(
        zero.is_empty(),
        "connected sends with a control message made records to port 0:\n{}",
        zero.iter().map(show).collect::<Vec<_>>().join("\n")
    );
    ensure!(
        unspec >= 12,
        "UDP_SEND_UNSPEC rose by {unspec} (want at least 12)"
    );
    drop((s4, s6));
    drop(d);
    fresh()
}

fn net_ipv6_connect(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, FAST, &[])?;
    let (_l6, p6) = listener("[::1]:0")?;
    let (pid, out) = client(&["--connect", &format!("[::1]:{p6}")])?;
    ensure!(field(&out, "connect", "ok=")? == 1, "client: {out}");
    let rows = wait_flows(ctx, pid, p6, 1)?;
    ensure!(
        net_type(&rows[0]) == "ipv6" && dest_ip(&rows[0]) == "::1",
        "IPv6 row: {}",
        show(&rows[0])
    );

    // G9: a v4-mapped destination shares the plain IPv4 row.
    let (_l4, p4) = listener("127.0.0.1:0")?;
    let (pid, out) = client(&[
        "--connect",
        &format!("127.0.0.1:{p4}"),
        "--connect",
        &format!("[::ffff:127.0.0.1]:{p4}"),
    ])?;
    ensure!(
        out.matches("ok=1").count() == 2,
        "plain and mapped connects: {out}"
    );
    sleep(Duration::from_secs(3));
    let rows = ctx.events_matching(|e| is(e, "net_flow", pid, p4));
    for e in &rows {
        ensure!(
            net_type(e) == "ipv4" && dest_ip(e) == "127.0.0.1",
            "G9: the mapped connect was not folded into IPv4: {}",
            show(e)
        );
    }
    let sum: u64 = rows.iter().map(count_of).sum();
    ensure!(sum == 2, "plain + mapped connects count {sum} (want 2)");
    println!("plain + mapped: {} row(s), count {sum}", rows.len());
    drop(d);
    fresh()
}

fn net_flow_map_full_counted(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, "net_flow_window_s = 3600\n", &[])?;
    let pin = Path::new(PIN_ROOT).join("maps").join(maps::NET_FLOWS);
    let data = MapData::from_pin(&pin).with_context(|| format!("opening {}", pin.display()))?;
    let mut flows: HashMap<MapData, FlowKey, FlowVal> =
        HashMap::try_from(Map::HashMap(data)).context("NET_FLOWS as a hash map")?;
    let val = FlowVal {
        count: 1,
        first_ns: 1,
        last_ns: 1,
        tags: 0,
        connects: 0,
    };
    let mut inserted = 0u32;
    for i in 0..NET_FLOWS_MAX {
        let key = FlowKey {
            tgid: 0x7000_0000 + i,
            dport: 1,
            family: 4,
            proto: 6,
            daddr: [0; 16],
        };
        // Rows other processes made in the meantime take some of the room.
        if flows.insert(&key, &val, 0).is_ok() {
            inserted += 1;
        }
    }
    let before = net_stat(stat::FLOW_FULL)?;
    let (_l, port) = listener("127.0.0.1:0")?;
    let (_, out) = client(&["--connect", &format!("127.0.0.1:{port}")])?;
    ensure!(
        field(&out, "connect", "ok=")? == 1,
        "the connect failed with the flow map full: {out}"
    );
    let rose = net_stat(stat::FLOW_FULL)? - before;
    println!("inserted {inserted} rows; FLOW_FULL +{rose}");
    ensure!(rose >= 1, "net.kernel.flow_full did not rise");
    ctx.wait_event(|e| network_of(e).is_some_and(|n| n.drops.flow_full > 0), EV)
        .context("no coverage event with network.drops.flow_full")?;
    drop(d);
    fresh()
}

/// A copy of `true`: it opens no socket, so no row may name it.
const LATER: &str = "/usr/local/bin/lt-later";

fn exe_of(e: &Event) -> &str {
    e.process.as_ref().map_or("", |p| p.executable.as_str())
}

/// One TCP connect to 127.0.0.1:`port` with plain system calls: it runs
/// between fork and exec, where nothing may allocate.
fn raw_connect(port: u16) -> std::io::Result<()> {
    // SAFETY: a zeroed sockaddr_in is valid; the calls get valid pointers.
    // The exec closes the socket.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        let mut a: libc::sockaddr_in = std::mem::zeroed();
        a.sin_family = libc::AF_INET as libc::sa_family_t;
        a.sin_port = port.to_be();
        a.sin_addr.s_addr = u32::from_be_bytes([127, 0, 0, 1]).to_be();
        let len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        if fd >= 0 && libc::connect(fd, (&raw const a).cast(), len) == 0 {
            return Ok(());
        }
    }
    Err(std::io::Error::last_os_error())
}

/// A process connects and then execs [`LATER`] in place, before the drain.
/// The row carries its entity id, and the program from before the exec: by
/// name when trueroot saw that one start, else none.
fn net_flow_names_program_before_exec(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, FAST, &[])?;
    copy_exe("/bin/true", LATER, 0o755)?;
    let (_l, port) = listener("127.0.0.1:0")?;
    let script = format!("exec 3<>/dev/tcp/127.0.0.1/{port}; exec {LATER}");
    for round in 0..10 {
        let mut bash = Command::new("/bin/bash");
        bash.args(["-c", &script]);
        // A fork of the harness, which has no exec record of its own.
        let mut forked = Command::new(LATER);
        // SAFETY: the closure only makes system calls.
        unsafe { forked.pre_exec(move || raw_connect(port)) };
        for (mut c, want) in [(bash, "/bin/bash"), (forked, "")] {
            let mut child = c.stdin(Stdio::null()).spawn().context("the connector")?;
            let pid = child.id();
            ensure!(child.wait()?.success(), "the connector of {want:?} failed");
            let row = &wait_flows(ctx, pid, port, 1)?[0];
            let exec = exec_by_pid(ctx, pid, "lt-later")?;
            if round == 0 {
                println!("row: {}\nexec: {}", show(row), show(&exec));
            }
            ensure!(
                exe_of(row) == want,
                "round {round}: the row of a connect by {want:?} names {:?}",
                exe_of(row)
            );
            ensure!(
                row.process.as_ref().map(|p| &p.entity_id)
                    == exec.process.as_ref().map(|p| &p.entity_id),
                "the row lost its entity: {}",
                show(row)
            );
            ensure!(
                row.event.start <= row.event.end,
                "the row starts after its end: {}",
                show(row)
            );
        }
    }
    drop(d);
    fresh()
}

/// `struct clone_args` (include/uapi/linux/sched.h), its second version
/// (Linux 5.5).
#[repr(C)]
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
}

/// Gives `pid`, which nobody has any more, to a new process that execs
/// [`LATER`]. By asking the kernel for it: waiting until the pid comes round
/// takes as many forks as there are pids, and how many a second this process
/// makes depends on how much memory it holds by then.
fn reuse(pid: u32) -> Result<()> {
    let path = std::ffi::CString::new(LATER)?;
    let argv = [path.as_ptr(), std::ptr::null()];
    let envp = [std::ptr::null::<libc::c_char>()];
    let args = CloneArgs {
        exit_signal: libc::SIGCHLD as u64,
        set_tid: (&raw const pid) as u64,
        set_tid_size: 1,
        ..CloneArgs::default()
    };
    // SAFETY: `args` is a live `clone_args` of the size given and points to
    // one pid; with no flags the child is a copy on its own stack, as after
    // fork.
    let child =
        unsafe { libc::syscall(libc::SYS_clone3, &raw const args, size_of::<CloneArgs>()) } as i32;
    ensure!(
        child >= 0,
        "a fork with pid {pid}: {}",
        std::io::Error::last_os_error()
    );
    if child == 0 {
        // SAFETY: async-signal-safe calls only; the pointers were made before
        // the fork.
        unsafe {
            libc::execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr());
            libc::_exit(127);
        }
    }
    let mut st = 0;
    // SAFETY: reaping the child just made.
    unsafe { libc::waitpid(child, &raw mut st, 0) };
    ensure!(
        child.cast_unsigned() == pid && st == 0,
        "{LATER} with pid {pid}: pid {child}, wait status {st:#x}"
    );
    Ok(())
}

/// `net-client` connects and exits, and its pid goes to another process
/// before the drain. The row names the client or nobody, and is not the other
/// process's either when it has no name.
fn net_flow_pid_reuse_not_misnamed(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, "net_flow_window_s = 10\n", &[])?;
    copy_exe("/bin/true", LATER, 0o755)?;
    let own = self_exe()?;
    let (mut client_named, mut nobody, mut early) = (0, 0, 0);
    while client_named + nobody < 10 {
        // A port of its own tells this round's row from an earlier one of
        // the same pid.
        let (_l, port) = listener("127.0.0.1:0")?;
        let (pid, _) = client(&["--connect", &format!("127.0.0.1:{port}")])?;
        reuse(pid)?;
        // The daemon knows the new process, and has not drained the row yet:
        // only then can it take the one for the other.
        let later = exec_by_pid(ctx, pid, "lt-later")?;
        if !ctx
            .events_matching(|e| is(e, "net_flow", pid, port))
            .is_empty()
        {
            early += 1;
            println!("pid {pid}: the row was drained before the pid was reused");
            ensure!(early < 5, "{early} rows were drained before the reuse");
            continue;
        }
        // The window is as long as `EV` may be: wait on top of it.
        sleep(Duration::from_secs(10));
        let row = &wait_flows(ctx, pid, port, 1)?[0];
        let entity = |e: &Event| e.process.as_ref().map(|p| p.entity_id.clone());
        ensure!(
            entity(row) != entity(&later),
            "the client's row is given to the next process with pid {pid}: {}",
            show(row)
        );
        match exe_of(row) {
            "" => nobody += 1,
            exe if exe == own => client_named += 1,
            exe => bail!("the client's row, pid {pid}, names {exe}: {}", show(row)),
        }
    }
    println!(
        "pid reuse: {client_named} rows name the client, {nobody} nobody; {early} drained too early"
    );
    drop(d);
    fresh()
}

/// A flow row drained while the ring reader is behind waits for it: the exec
/// record of the program that connected is still in the ring, and until it is
/// read the pid belongs to the shell from before.
fn net_flow_waits_for_exec_records(ctx: &Ctx) -> Result<()> {
    let (_l, port) = listener("127.0.0.1:0")?;
    let script = format!(
        "read x; exec {} net-client --connect 127.0.0.1:{port}",
        self_exe()?
    );
    // Before the daemon, so that the seeding knows it as a shell.
    let mut sh = Command::new("/bin/sh")
        .args(["-c", &script])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .context("/bin/sh")?;
    let pid = sh.id();
    let d = begin(ctx, FAST, &["--test-pause-consumer-ms", "4000"])?;
    std::io::Write::write_all(&mut sh.stdin.take().context("stdin")?, b"\n")?;
    ensure!(sh.wait()?.success(), "net-client failed");
    let row = &wait_flows(ctx, pid, port, 1)?[0];
    println!("row: {}", show(row));
    ensure!(
        exe_of(row) == self_exe()?,
        "the row of net-client names {:?}",
        exe_of(row)
    );
    drop(d);
    fresh()
}
