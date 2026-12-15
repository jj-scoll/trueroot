//! S3: a `cgroup_skb` link on the root cgroup pins, survives the process
//! that attached it, applies to sockets opened before the attach, and gives
//! the socket's cgroup id on ingress.
//!
//! Only three loopback test ports are ever dropped, so the guest's SSH
//! stays up whatever happens here, and the in-program lease ends the drop.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::MetadataExt;
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use aya::maps::{Array, Map, MapData};
use aya::programs::links::FdLink;
use aya::programs::{CgroupAttachMode, CgroupSkb, CgroupSkbAttachType};

use crate::{banner, load, pipe, read_all, verdict, wait_status, write_fd};

const PIN: &str = "/sys/fs/bpf/w5spike";
const ROOT_CGROUP: &str = "/sys/fs/cgroup";
const RX_CGROUP: &str = "/sys/fs/cgroup/w5spike-rx";
const TX_CGROUP: &str = "/sys/fs/cgroup/w5spike-tx";
/// Egress drops dst == BASE; ingress drops dst == BASE + 1; BASE + 2 is
/// observed and never dropped.
const BASE: u16 = 47990;
const MAPS: [&str; 3] = ["S3_STATE", "S3_STATS", "S3_SEEN"];
const PROGS: [(&str, CgroupSkbAttachType); 6] = [
    ("w5_egress", CgroupSkbAttachType::Egress),
    ("w5_ingress", CgroupSkbAttachType::Ingress),
    ("w5_obs_skb", CgroupSkbAttachType::Ingress),
    ("w5_obs_sk", CgroupSkbAttachType::Ingress),
    ("w5_obs_skf", CgroupSkbAttachType::Ingress),
    ("w5_obs_cur", CgroupSkbAttachType::Ingress),
];

#[repr(C)]
#[derive(Clone, Copy)]
struct S3State {
    until_boot_ns: u64,
    port: u32,
    _pad: u32,
}
// SAFETY: plain integers, no padding.
unsafe impl aya::Pod for S3State {}

fn boot_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is a live timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// The "daemon": writes the lease, loads, attaches, pins links and maps,
/// and exits. Nothing of it stays alive.
pub fn attach(lease_s: u64) -> Result<()> {
    fs::create_dir_all(PIN)?;
    let mut bpf = load(&[])?;
    {
        let mut st: Array<_, S3State> =
            Array::try_from(bpf.map_mut("S3_STATE").context("S3_STATE")?)?;
        // The lease is written before any attach.
        st.set(
            0,
            &S3State {
                until_boot_ns: boot_ns() + lease_s * 1_000_000_000,
                port: u32::from(BASE),
                _pad: 0,
            },
            0,
        )?;
    }
    let root = fs::File::open(ROOT_CGROUP)?;
    for (name, dir) in PROGS {
        let p: &mut CgroupSkb = bpf.program_mut(name).context("program")?.try_into()?;
        if !verdict(&format!("{name} (cgroup_skb/{dir:?})"), p.load()) {
            continue;
        }
        let id = match p.attach(&root, dir, CgroupAttachMode::default()) {
            Ok(id) => id,
            Err(e) => {
                println!("  attach {name} to {ROOT_CGROUP}: FAILED: {e:#}");
                continue;
            }
        };
        let link: FdLink = match p.take_link(id)?.try_into() {
            Ok(l) => l,
            Err(e) => {
                println!("  attach {name}: not a bpf_link ({e}); cannot pin");
                continue;
            }
        };
        match link.pin(format!("{PIN}/link_{name}")) {
            Ok(_) => println!("  attach {name} to {ROOT_CGROUP}: OK, link pinned"),
            Err(e) => println!("  attach {name}: OK, but pinning the link FAILED: {e}"),
        }
    }
    for m in MAPS {
        bpf.map(m)
            .context("map")?
            .pin(format!("{PIN}/{m}"))
            .with_context(|| format!("pinning {m}"))?;
    }
    println!("  attacher pid {} exiting", std::process::id());
    Ok(())
}

pub fn clean() {
    let _ = fs::remove_dir_all(PIN);
    let _ = fs::remove_dir(RX_CGROUP);
    let _ = fs::remove_dir(TX_CGROUP);
}

fn pinned(name: &str) -> Result<Array<MapData, u64>> {
    let data = MapData::from_pin(format!("{PIN}/{name}")).with_context(|| format!("pin {name}"))?;
    Ok(Array::try_from(Map::Array(data))?)
}

fn stats() -> Result<[u64; 4]> {
    let m = pinned("S3_STATS")?;
    Ok([m.get(&0, 0)?, m.get(&1, 0)?, m.get(&4, 0)?, m.get(&5, 0)?])
}

fn show_stats(label: &str) -> Result<()> {
    let s = stats()?;
    println!(
        "    stats after {label}: egress dropped {}, egress passed-lease-over {}, ingress dropped {}, ingress passed-lease-over {}",
        s[0], s[1], s[2], s[3]
    );
    Ok(())
}

/// Sends one datagram and says whether `rx` got it within 700 ms.
fn udp_try(tx: &UdpSocket, rx: &UdpSocket, port: u16) -> String {
    let msg = format!("p{port}-{}", boot_ns());
    if let Err(e) = tx.send_to(msg.as_bytes(), ("127.0.0.1", port)) {
        return format!("send error: {e}");
    }
    let mut buf = [0u8; 64];
    loop {
        match rx.recv(&mut buf) {
            // Skip datagrams queued by an earlier step.
            Ok(n) if buf[..n] != *msg.as_bytes() => {}
            Ok(_) => return "DELIVERED".into(),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return "not delivered (700 ms)".into();
            }
            Err(e) => return format!("recv error: {e}"),
        }
    }
}

fn udp_rx(port: u16) -> Result<UdpSocket> {
    let s = UdpSocket::bind(("127.0.0.1", port)).with_context(|| format!("bind udp {port}"))?;
    s.set_read_timeout(Some(Duration::from_millis(700)))?;
    Ok(s)
}

/// An established loopback TCP pair, server on `port`.
fn tcp_pair(port: u16) -> Result<(TcpStream, TcpStream)> {
    let l = TcpListener::bind(("127.0.0.1", port)).with_context(|| format!("bind tcp {port}"))?;
    let c = TcpStream::connect(("127.0.0.1", port))?;
    let (s, _) = l.accept()?;
    s.set_read_timeout(Some(Duration::from_millis(700)))?;
    c.set_nodelay(true)?;
    Ok((c, s))
}

/// Writes one byte on `c` and says whether `s` reads it within 700 ms.
fn tcp_try(c: &mut TcpStream, s: &mut TcpStream) -> String {
    if let Err(e) = c.write_all(b"x") {
        return format!("write error: {e}");
    }
    let mut b = [0u8; 8];
    match s.read(&mut b) {
        Ok(n) => format!("DELIVERED ({n} byte(s))"),
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            "not delivered (700 ms)".into()
        }
        Err(e) => format!("read error: {e}"),
    }
}

fn cgroup_ino(path: &str) -> u64 {
    fs::metadata(path).map(|m| m.ino()).unwrap_or(0)
}

/// Forks a child that joins `cgroup`, then runs `f` and exits.
fn in_cgroup(cgroup: &str, f: impl FnOnce()) -> Result<i32> {
    // SAFETY: the runner is single-threaded.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        bail!("fork: {}", std::io::Error::last_os_error());
    }
    if pid == 0 {
        let me = std::process::id().to_string();
        if let Err(e) = fs::write(format!("{cgroup}/cgroup.procs"), me) {
            eprintln!("joining {cgroup}: {e}");
        }
        f();
        // SAFETY: leave without unwinding into the parent's state.
        unsafe { libc::_exit(0) };
    }
    Ok(pid)
}

fn cgroup_id_probe() -> Result<()> {
    println!(
        "--- cgroup id seen on ingress (one UDP datagram to port {})",
        BASE + 2
    );
    fs::create_dir_all(RX_CGROUP)?;
    fs::create_dir_all(TX_CGROUP)?;
    let (rx_id, tx_id, root_id) = (
        cgroup_ino(RX_CGROUP),
        cgroup_ino(TX_CGROUP),
        cgroup_ino(ROOT_CGROUP),
    );
    println!(
        "    cgroup directory inodes: receiver {rx_id}, sender {tx_id}, root {root_id}; runner's cgroup: {}",
        fs::read_to_string("/proc/self/cgroup")?.trim()
    );
    {
        let mut seen = pinned("S3_SEEN")?;
        for i in 0..16 {
            seen.set(i, &0, 0)?;
        }
    }
    let (ready_r, ready_w) = pipe()?;
    let (got_r, got_w) = pipe()?;
    // The receiver creates its socket after joining its cgroup.
    let rx = in_cgroup(RX_CGROUP, || {
        let Ok(s) = UdpSocket::bind(("127.0.0.1", BASE + 2)) else {
            return;
        };
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
        write_fd(ready_w, "r");
        let mut b = [0u8; 16];
        let r = s.recv(&mut b);
        write_fd(got_w, if r.is_ok() { "received" } else { "nothing" });
    })?;
    // SAFETY: our copies of the child's write ends.
    unsafe {
        libc::close(ready_w);
        libc::close(got_w);
    }
    let mut b = [0u8; 1];
    // SAFETY: wait for the receiver to be bound.
    unsafe { libc::read(ready_r, b.as_mut_ptr().cast(), 1) };
    let tx = in_cgroup(TX_CGROUP, || {
        if let Ok(s) = UdpSocket::bind(("127.0.0.1", 0)) {
            let _ = s.send_to(b"probe", ("127.0.0.1", BASE + 2));
        }
    })?;
    println!(
        "    receiver pid {rx} (in w5spike-rx): {}; sender pid {tx} (in w5spike-tx)",
        read_all(got_r)
    );
    wait_status(tx);
    wait_status(rx);
    let seen = pinned("S3_SEEN")?;
    for (slot, name) in [
        (0, "bpf_skb_cgroup_id(skb)"),
        (4, "bpf_sk_cgroup_id(skb->sk)"),
        (8, "bpf_sk_cgroup_id(bpf_sk_fullsock(skb->sk))"),
        (12, "bpf_get_current_cgroup_id()"),
    ] {
        let (n, id, pt, port) = (
            seen.get(&slot, 0)?,
            seen.get(&(slot + 1), 0)?,
            seen.get(&(slot + 2), 0)?,
            seen.get(&(slot + 3), 0)?,
        );
        if n == 0 {
            println!("    {name}: no packet recorded (program not attached, or it did not run)");
            continue;
        }
        let which = match id {
            x if x == rx_id => "= RECEIVER cgroup",
            x if x == tx_id => "= sender cgroup",
            x if x == root_id => "= root cgroup",
            u64::MAX => "skb->sk was NULL",
            x if x == u64::MAX - 1 => "sk_fullsock returned NULL",
            _ => "= none of the three",
        };
        println!(
            "    {name}: packets {n}, id {id} {which}; current tgid at the hook {} (dst port {port})",
            pt >> 32
        );
    }
    Ok(())
}

pub fn run() -> Result<()> {
    banner("S3: cgroup_skb link on the root cgroup");
    clean();
    let fstype = Command::new("stat")
        .args(["-f", "-c", "%T", ROOT_CGROUP])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default();
    println!("{ROOT_CGROUP} filesystem type: {fstype}");

    println!("--- before the attach: sockets opened now are reused below");
    let tx = UdpSocket::bind(("127.0.0.1", 0))?;
    let (rx_e, rx_i) = (udp_rx(BASE)?, udp_rx(BASE + 1)?);
    let (mut tc_e, mut ts_e) = tcp_pair(BASE)?;
    let (mut tc_i, mut ts_i) = tcp_pair(BASE + 1)?;
    println!("    udp -> {BASE}: {}", udp_try(&tx, &rx_e, BASE));
    println!("    udp -> {}: {}", BASE + 1, udp_try(&tx, &rx_i, BASE + 1));
    println!("    tcp -> {BASE}: {}", tcp_try(&mut tc_e, &mut ts_e));
    println!("    tcp -> {}: {}", BASE + 1, tcp_try(&mut tc_i, &mut ts_i));

    println!("--- attach in a separate process that then exits (lease 30 s)");
    let exe = std::env::current_exe()?;
    let mut child = Command::new(exe).args(["s3-attach", "30"]).spawn()?;
    let attacher = child.id();
    let st = child.wait()?;
    let t_attach = Instant::now();
    println!(
        "    attacher {attacher} {st}; /proc/{attacher} exists: {}",
        fs::exists(format!("/proc/{attacher}"))?
    );
    let mut pins: Vec<String> = fs::read_dir(PIN)?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    pins.sort();
    println!("    pins in {PIN}: {}", pins.join(" "));
    if !fs::exists(format!("{PIN}/S3_STATS"))? {
        bail!("no pinned stats map; nothing more to observe");
    }

    println!("--- attacher gone: sockets opened BEFORE the attach");
    println!(
        "    udp -> {BASE} (egress drop): {}",
        udp_try(&tx, &rx_e, BASE)
    );
    println!(
        "    udp -> {} (ingress drop): {}",
        BASE + 1,
        udp_try(&tx, &rx_i, BASE + 1)
    );
    println!(
        "    tcp -> {BASE} (egress drop): {}",
        tcp_try(&mut tc_e, &mut ts_e)
    );
    println!(
        "    tcp -> {} (ingress drop): {}",
        BASE + 1,
        tcp_try(&mut tc_i, &mut ts_i)
    );
    show_stats("pre-attach sockets")?;

    println!("--- sockets opened AFTER the attach, and a port that is not listed");
    let tx2 = UdpSocket::bind(("127.0.0.1", 0))?;
    println!(
        "    udp (new socket) -> {BASE}: {}",
        udp_try(&tx2, &rx_e, BASE)
    );
    let rx_o = udp_rx(BASE + 3)?;
    println!(
        "    udp -> {} (not a test port): {}",
        BASE + 3,
        udp_try(&tx2, &rx_o, BASE + 3)
    );
    show_stats("post-attach sockets")?;

    cgroup_id_probe()?;

    let used = t_attach.elapsed();
    println!("--- lease: {used:?} since the attacher exited; waiting for 32 s in total");
    if used < Duration::from_secs(32) {
        sleep(Duration::from_secs(32) - used);
    }
    println!("    (no spike process holds a program or link fd; only bpffs pins)");
    println!("    udp -> {BASE}: {}", udp_try(&tx, &rx_e, BASE));
    println!("    udp -> {}: {}", BASE + 1, udp_try(&tx, &rx_i, BASE + 1));
    // TCP retransmits with backoff, so allow the next retransmission to land.
    ts_e.set_read_timeout(Some(Duration::from_secs(60)))?;
    ts_i.set_read_timeout(Some(Duration::from_secs(60)))?;
    let t_tcp = Instant::now();
    println!("    tcp -> {BASE}: {}", tcp_try(&mut tc_e, &mut ts_e));
    println!("    tcp -> {}: {}", BASE + 1, tcp_try(&mut tc_i, &mut ts_i));
    println!("    (both TCP reads returned within {:?})", t_tcp.elapsed());
    show_stats("lease end")?;

    println!("--- removing the link pins detaches");
    for (name, _) in PROGS {
        let _ = fs::remove_file(format!("{PIN}/link_{name}"));
    }
    sleep(Duration::from_millis(300));
    let before = stats()?;
    println!("    udp -> {BASE}: {}", udp_try(&tx, &rx_e, BASE));
    let after = stats()?;
    println!(
        "    egress passed-lease-over counter moved by {} (0 means the program no longer runs)",
        after[1] - before[1]
    );
    clean();
    println!("    cleaned: {PIN} exists: {}", fs::exists(PIN)?);
    Ok(())
}
