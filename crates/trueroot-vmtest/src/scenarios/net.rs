//! W4 scenarios: the `net` program group on the root cgroup.
//!
//! All traffic stays on loopback. The DNS responder is a harness thread on
//! `127.0.0.77:53`. Lima legs only: the nixosTest leg's resolver and
//! loopback setup is unread.

use std::fs::File;
use std::net::{Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle, sleep};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use aya::maps::{Map, MapData, PerCpuArray};
use aya::programs::{CgroupAttachMode, CgroupSkb, CgroupSkbAttachType};
use trueroot::ebpf_obj::EBPF_OBJ;
use trueroot::loader::NET_CGROUP;
use trueroot_common::maps;
use trueroot_common::net::net_stat;

use super::loader::{
    HEARTBEAT_TIMEOUT_S, entries, fresh, heartbeat_cfg, links_dir, start_ready, watchdog_settled,
};
use super::{LEGS, Scenario, T2_LEGS};
use crate::ctx::{Ctx, PIN_ROOT, PROG_PREFIX, wait_until};

pub const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "net_programs_attach_on_root_cgroup",
        distros: LEGS,
        run: net_programs_attach_on_root_cgroup,
    },
    Scenario {
        name: "net_ingress_coexists_with_second_program",
        distros: LEGS,
        run: net_ingress_coexists_with_second_program,
    },
    Scenario {
        name: "net_attach_failure_is_coverage",
        distros: LEGS,
        run: net_attach_failure_is_coverage,
    },
    Scenario {
        name: "net_fail_open_on_watchdog",
        distros: LEGS,
        run: net_fail_open_on_watchdog,
    },
];

/// How long a scenario waits for an event the daemon should already have
/// queued.
const EVENT_WAIT: Duration = Duration::from_secs(15);

/// The `network` block of a coverage event, when the event has one.
pub(super) fn network_of(e: &trueroot_events::Event) -> Option<&trueroot_events::NetworkCoverage> {
    e.lineage.as_ref()?.coverage.as_ref()?.network.as_ref()
}

/// One TCP connect to a fresh loopback listener.
fn loopback_connect() -> Result<()> {
    let (_l, p) = listener("127.0.0.1:0")?;
    TcpStream::connect(("127.0.0.1", p)).context("TCP connect to 127.0.0.1")?;
    Ok(())
}

/// A rejected net program costs the network state, never the tier.
fn net_attach_failure_is_coverage(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let (d, status) = start_ready(ctx, "", &["--test-reject-program", "cgroup_connect4"])?;
    let attached = strings(&status["hooks_attached"]);
    let failed = strings(&status["hooks_failed"]);
    println!("hooks_failed: {failed:?}; reasons: {}", status["reasons"]);
    ensure!(
        status["tier"] == leg_tier(ctx),
        "tier {} (want {})",
        status["tier"],
        leg_tier(ctx)
    );
    ensure!(
        failed.iter().any(|h| h == "cgroup_connect4"),
        "cgroup_connect4 not in hooks_failed: {failed:?}"
    );
    for hook in &NET_HOOKS[1..] {
        ensure!(attached.iter().any(|h| h == hook), "{hook} not attached");
    }
    ensure!(
        status["net"]["state"] == "partial",
        "net.state {} (want partial)",
        status["net"]["state"]
    );
    let e = ctx
        .wait_event(
            |e| network_of(e).is_some_and(|n| n.state == "partial"),
            EVENT_WAIT,
        )
        .context("no coverage event with network.state partial")?;
    let cov = e.lineage.as_ref().and_then(|l| l.coverage.as_ref());
    let cov_status = cov.map(|c| c.status.as_str()).unwrap_or_default();
    ensure!(
        cov_status == "degraded",
        "coverage status {cov_status} (want degraded)"
    );
    loopback_connect()?;
    drop(d);
    fresh()
}

fn net_fail_open_on_watchdog(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let (mut d, _) = start_ready(ctx, &heartbeat_cfg(), &[])?;
    let before = net_stat(net_stat::CONN_SEEN)?;
    loopback_connect()?;
    ensure!(
        net_stat(net_stat::CONN_SEEN)? > before,
        "CONN_SEEN did not rise with the daemon alive"
    );

    // G11: the pinned link keeps the program attached with the daemon dead.
    // sigkill() reaps the daemon, so it is dead (its fds closed) on return;
    // no settling sleep is needed before reading the counter.
    d.sigkill();
    let before = net_stat(net_stat::CONN_SEEN)?;
    loopback_connect()?;
    let rose = net_stat(net_stat::CONN_SEEN)? > before;
    println!("daemon dead, links pinned: CONN_SEEN rose = {rose}");
    ensure!(
        rose,
        "G11: CONN_SEEN stopped rising when the daemon died; the pinned cgroup link does not hold the attachment"
    );

    let stats = Path::new(PIN_ROOT).join("maps").join(maps::NET_STATS);
    // Opened before the watchdog runs, in case it removes the map pins too.
    let held: PerCpuArray<MapData, u64> =
        PerCpuArray::try_from(Map::PerCpuArray(MapData::from_pin(&stats)?))?;
    let conn_seen = || -> Result<u64> { Ok(held.get(&net_stat::CONN_SEEN, 0)?.iter().sum()) };
    // Run the watchdog until it has unpinned (it does nothing while the
    // heartbeat is younger than the timeout); the last pass is what is checked.
    let mut out = ctx.trueroot_cli(&["watchdog", "--once"]);
    wait_until(
        "pins gone",
        3 * Duration::from_secs(HEARTBEAT_TIMEOUT_S),
        || {
            if watchdog_settled(&out) {
                return true;
            }
            out = ctx.trueroot_cli(&["watchdog", "--once"]);
            watchdog_settled(&out)
        },
    )?;
    println!(
        "watchdog stderr: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    ensure!(
        out.status.success(),
        "watchdog --once exited {}",
        out.status
    );
    let left: Vec<String> = entries(&links_dir())
        .unwrap_or_default()
        .into_iter()
        .filter(|p| p.starts_with("cgroup_"))
        .collect();
    ensure!(left.is_empty(), "cgroup link pins left: {left:?}");
    let n = super::loader::settle(ctx, |n| n == 0);
    ensure!(n == 0, "{n} trueroot programs still loaded");
    let named: Vec<String> = aya::programs::loaded_programs()
        .filter_map(Result::ok)
        .filter_map(|p| p.name_as_str().map(str::to_owned))
        .filter(|n| n == "trueroot_conn4" || n == "trueroot_dnsin")
        .collect();
    ensure!(named.is_empty(), "still loaded: {named:?}");

    let before = conn_seen()?;
    loopback_connect()?;
    let (_l6, p6) = listener("[::1]:0")?;
    TcpStream::connect((Ipv6Addr::LOCALHOST, p6)).context("TCP connect to ::1")?;
    let guard = responder(RESPONDER.parse()?, |q| q.to_vec())?;
    let reply = exchange("127.0.0.1:0", RESPONDER, b"open")?;
    ensure!(
        reply == b"open",
        "DNS exchange after the watchdog: {reply:?}"
    );
    drop(guard);
    let after = conn_seen()?;
    ensure!(
        after == before,
        "CONN_SEEN rose {before} -> {after} after the watchdog unpinned the links"
    );
    fresh()
}

/// The `net` group's hooks, in attach order.
pub(super) const NET_HOOKS: [&str; 5] = [
    "cgroup_connect4",
    "cgroup_connect6",
    "cgroup_sendmsg4",
    "cgroup_sendmsg6",
    "cgroup_skb_ingress",
];

/// Where the harness's DNS responder listens.
pub(super) const RESPONDER: &str = "127.0.0.77:53";

/// The sum over CPUs of `NET_STATS[idx]`, read from the pinned map.
pub(super) fn net_stat(idx: u32) -> Result<u64> {
    let pin = Path::new(PIN_ROOT).join("maps").join(maps::NET_STATS);
    let data = MapData::from_pin(&pin).with_context(|| format!("opening {}", pin.display()))?;
    let stats: PerCpuArray<MapData, u64> =
        PerCpuArray::try_from(Map::PerCpuArray(data)).context("NET_STATS as PerCpuArray<u64>")?;
    let values = stats
        .get(&idx, 0)
        .with_context(|| format!("reading NET_STATS[{idx}]"))?;
    Ok(values.iter().sum())
}

pub(super) fn strings(v: &serde_json::Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// The tier a leg runs at with every core and LSM program attached.
pub(super) fn leg_tier(ctx: &Ctx) -> &'static str {
    if T2_LEGS.contains(&ctx.distro.as_str()) {
        "T2"
    } else {
        "T1"
    }
}

/// A thread that answers on a socket of its own. Dropping the guard stops
/// and joins it, which frees the address: the scenarios of a shard run in one
/// process, and the next one binds it again.
pub(super) struct ResponderGuard {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ResponderGuard {
    /// Runs `serve`, which returns soon after its flag is set and leaves
    /// nothing behind that holds the socket.
    pub(super) fn run(serve: impl FnOnce(&AtomicBool) + Send + 'static) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        Self {
            stop,
            thread: Some(thread::spawn(move || serve(&flag))),
        }
    }
}

impl Drop for ResponderGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A UDP responder: answers every datagram with `reply(query)`.
pub(super) fn responder(
    bind: SocketAddr,
    reply: impl Fn(&[u8]) -> Vec<u8> + Send + 'static,
) -> Result<ResponderGuard> {
    let sock = UdpSocket::bind(bind).with_context(|| format!("binding responder {bind}"))?;
    sock.set_read_timeout(Some(Duration::from_millis(100)))?;
    Ok(ResponderGuard::run(move |stop| {
        let mut buf = [0u8; 4096];
        while !stop.load(Ordering::Relaxed) {
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                let _ = sock.send_to(&reply(&buf[..n]), from);
            }
        }
    }))
}

/// This thread in a network namespace of its own, with loopback up, until
/// the guard is dropped. Sockets it opens, and processes and threads it
/// starts, are in that namespace and stay there.
pub(super) struct OtherNetns {
    host: File,
}

impl OtherNetns {
    pub(super) fn enter() -> Result<Self> {
        let host = File::open("/proc/thread-self/ns/net").context("this thread's namespace")?;
        // SAFETY: no pointer is passed; only this thread moves.
        if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
            return Err(std::io::Error::last_os_error()).context("unshare(CLONE_NEWNET)");
        }
        let guard = Self { host };
        let sock = UdpSocket::bind("0.0.0.0:0").context("a socket to set lo up with")?;
        // SAFETY: valid when all-zero.
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        req.ifr_name[0] = b'l' as _;
        req.ifr_name[1] = b'o' as _;
        req.ifr_ifru.ifru_flags = libc::IFF_UP as _;
        // SAFETY: `req` is a live `ifreq` that names an interface.
        if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFFLAGS as _, &raw mut req) } != 0 {
            return Err(std::io::Error::last_os_error()).context("setting lo up");
        }
        Ok(guard)
    }
}

impl Drop for OtherNetns {
    fn drop(&mut self) {
        // SAFETY: a live namespace descriptor.
        let r = unsafe { libc::setns(self.host.as_raw_fd(), libc::CLONE_NEWNET) };
        // Every later scenario would run in the wrong namespace.
        assert!(r == 0, "setns: {}", std::io::Error::last_os_error());
    }
}

/// One query to `server` from a fresh socket bound to `bind`; the reply.
pub(super) fn exchange(bind: &str, server: &str, query: &[u8]) -> Result<Vec<u8>> {
    let sock = UdpSocket::bind(bind).with_context(|| format!("binding client {bind}"))?;
    sock.set_read_timeout(Some(Duration::from_secs(2)))?;
    sock.send_to(query, server)
        .with_context(|| format!("send_to {server}"))?;
    let mut buf = [0u8; 4096];
    let (n, _) = sock
        .recv_from(&mut buf)
        .with_context(|| format!("no reply from {server}"))?;
    Ok(buf[..n].to_vec())
}

/// A listener on `addr` (port 0 picks one) and its port. Connections queue
/// in the backlog; nothing accepts them.
pub(super) fn listener(addr: &str) -> Result<(TcpListener, u16)> {
    let l = TcpListener::bind(addr).with_context(|| format!("listening on {addr}"))?;
    let port = l.local_addr()?.port();
    Ok((l, port))
}

/// Loaded `cgroup_skb` programs that are not trueroot's: what the `net`
/// group shares the cgroup hierarchy with (systemd's `IPAddressAllow=`
/// filters, for one).
fn foreign_cgroup_skb() -> usize {
    aya::programs::loaded_programs()
        .filter_map(Result::ok)
        .filter(|p| {
            p.program_type() == aya_obj::generated::bpf_prog_type::BPF_PROG_TYPE_CGROUP_SKB
                && !p.name().starts_with(PROG_PREFIX)
        })
        .count()
}

fn net_programs_attach_on_root_cgroup(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let (d, status) = start_ready(ctx, "", &[])?;
    let attached = strings(&status["hooks_attached"]);
    let failed = strings(&status["hooks_failed"]);
    println!("hooks_attached: {attached:?}; hooks_failed: {failed:?}");
    println!("reasons: {}", status["reasons"]);
    for hook in NET_HOOKS {
        ensure!(
            attached.iter().any(|h| h == hook),
            "{hook} not attached; failed {failed:?}; reasons {}",
            status["reasons"]
        );
        ensure!(!failed.iter().any(|h| h == hook), "{hook} listed as failed");
    }
    ensure!(
        status["tier"] == leg_tier(ctx),
        "tier {} (want {})",
        status["tier"],
        leg_tier(ctx)
    );
    let pins = entries(&links_dir())?;
    for hook in NET_HOOKS {
        ensure!(
            pins.iter().any(|p| p == hook),
            "no pin for {hook}: {pins:?}"
        );
    }

    let before = [
        net_stat(net_stat::CONN_SEEN)?,
        net_stat(net_stat::SEND_SEEN)?,
        net_stat(net_stat::DNS_SEEN)?,
    ];

    let (_l4, p4) = listener("127.0.0.1:0")?;
    TcpStream::connect(("127.0.0.1", p4)).context("TCP connect to 127.0.0.1")?;
    let (_l6, p6) = listener("[::1]:0")?;
    TcpStream::connect((Ipv6Addr::LOCALHOST, p6)).context("TCP connect to ::1")?;

    let sink4 = UdpSocket::bind("127.0.0.1:0")?;
    UdpSocket::bind("127.0.0.1:0")?
        .send_to(b"x", sink4.local_addr()?)
        .context("UDP send_to 127.0.0.1")?;
    let sink6 = UdpSocket::bind("[::1]:0")?;
    UdpSocket::bind("[::1]:0")?
        .send_to(b"x", sink6.local_addr()?)
        .context("UDP send_to ::1")?;

    let guard = responder(RESPONDER.parse()?, |q| q.to_vec())?;
    let reply = exchange("127.0.0.1:0", RESPONDER, b"query")?;
    ensure!(reply == b"query", "responder echoed {reply:?}");
    drop(guard);

    let after = [
        net_stat(net_stat::CONN_SEEN)?,
        net_stat(net_stat::SEND_SEEN)?,
        net_stat(net_stat::DNS_SEEN)?,
    ];
    println!("NET_STATS [conn_seen, send_seen, dns_seen]: {before:?} -> {after:?}");
    ensure!(
        after[0] >= before[0] + 2,
        "CONN_SEEN rose by {} (want at least 2)",
        after[0] - before[0]
    );
    ensure!(
        after[1] >= before[1] + 2,
        "SEND_SEEN rose by {} (want at least 2)",
        after[1] - before[1]
    );
    ensure!(
        after[2] > before[2],
        "DNS_SEEN did not rise for a reply from port 53 over loopback"
    );

    // Three heartbeats: the new pins pass the tamper check. Each status
    // write follows that beat's check, so wait for three of them (the
    // deadline is well past the 4 s once slept).
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut beat = ctx.status_json()?["heartbeat_ns"].as_u64().unwrap_or(0);
    let mut beats = 0;
    let status = loop {
        let s = ctx.status_json()?;
        let now = s["heartbeat_ns"].as_u64().unwrap_or(0);
        if now > beat {
            (beat, beats) = (now, beats + 1);
            if beats == 3 {
                break s;
            }
        }
        ensure!(
            Instant::now() < deadline,
            "{beats} of 3 heartbeats within 15 s"
        );
        sleep(Duration::from_millis(50));
    };
    ensure!(
        status["last_tamper"].is_null(),
        "tamper reported: {}",
        status["last_tamper"]
    );

    let systemd = Command::new("systemctl")
        .arg("--version")
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .next()
                .unwrap_or_default()
                .to_string()
        })
        .unwrap_or_else(|e| format!("systemctl failed: {e}"));
    println!("coexisted with: {systemd}");
    println!(
        "coexisted with: {} cgroup_skb programs not named trueroot_*",
        foreign_cgroup_skb()
    );
    drop(d);
    fresh()
}

/// The client port `test_skb_drop` drops replies to.
const DROPPED_PORT: u16 = 5399;

/// W4's ingress program beside a second one on the same cgroup (W5 will
/// attach an isolation program there). The second program here is
/// `test_skb_drop`, loaded and attached by the harness: it drops a UDP
/// packet from port 53 to port 5399 and passes everything else.
fn net_ingress_coexists_with_second_program(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let (d, _) = start_ready(ctx, "", &[])?;
    let dnsin_attached = || -> Result<()> {
        let attached = strings(&ctx.status_json()?["hooks_attached"]);
        ensure!(
            attached.iter().any(|h| h == "cgroup_skb_ingress"),
            "cgroup_skb_ingress no longer attached: {attached:?}"
        );
        Ok(())
    };
    dnsin_attached()?;

    // The harness's own, unpinned copy of the object. `TASK_LINEAGE` is task
    // storage, which aya has no wrapper for (as in the daemon's loader).
    let mut ebpf = aya::EbpfLoader::new()
        .allow_unsupported_maps()
        .load(EBPF_OBJ)
        .context("loading the eBPF object in the harness")?;
    let prog: &mut CgroupSkb = ebpf
        .program_mut("test_skb_drop")
        .context("program test_skb_drop not found")?
        .try_into()?;
    prog.load().context("loading test_skb_drop")?;
    let cgroup = std::fs::File::open(NET_CGROUP)?;
    // Flags 0, as the daemon attaches (Task 2): a cgroup link is always
    // multi-attach and `bpf_link_create` refuses any flag.
    let link = prog
        .attach(
            &cgroup,
            CgroupSkbAttachType::Ingress,
            CgroupAttachMode::Single,
        )
        .context("attaching a second cgroup_skb ingress program to the root cgroup")?;
    dnsin_attached()?;

    let guard = responder(RESPONDER.parse()?, |q| q.to_vec())?;
    let passed = "127.0.0.1:5400";
    let dropped = format!("127.0.0.1:{DROPPED_PORT}");

    // Case A: both programs pass the reply.
    let before = net_stat(net_stat::DNS_SEEN)?;
    let reply = exchange(passed, RESPONDER, b"case-a")
        .context("case A: no reply with both programs attached")?;
    ensure!(reply == b"case-a", "case A reply {reply:?}");
    let rose = net_stat(net_stat::DNS_SEEN)? - before;
    ensure!(rose >= 1, "case A: DNS_SEEN did not rise");
    println!("case A: reply received, DNS_SEEN +{rose}");

    // Case B: the second program's drop holds with W4 attached.
    let before = net_stat(net_stat::DNS_SEEN)?;
    let got = exchange(&dropped, RESPONDER, b"case-b");
    ensure!(
        got.is_err(),
        "case B: a reply to port {DROPPED_PORT} arrived; test_skb_drop did not drop it"
    );
    let ran = net_stat(net_stat::DNS_SEEN)? > before;
    println!("second-program-drop: trueroot_dnsin ran = {ran}");

    // Without the second program the same client is answered.
    prog.detach(link).context("detaching test_skb_drop")?;
    let reply = exchange(&dropped, RESPONDER, b"after")
        .context("no reply to the dropped port after the second program left")?;
    ensure!(reply == b"after", "reply after detach {reply:?}");
    exchange(passed, RESPONDER, b"case-a").context("case A after detach")?;
    dnsin_attached()?;

    drop(guard);
    drop(d);
    fresh()
}
