//! W4 scenarios: DNS learning in the kernel.
//!
//! The resolver is a harness thread on `127.0.0.77:53` (and `[::1]:53`),
//! named in the daemon's `dns_resolvers`. The client is `net-client`,
//! a separate process, so the reply crosses the root cgroup's ingress
//! hook on its way to the client's socket.

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::Barrier;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use aya::maps::{Array, HashMap, Map, MapData};
use trueroot::clock::{Clock, SystemClock};
use trueroot_common::SessionRef;
use trueroot_common::maps;
use trueroot_common::net::{
    DNS_LEARNED_MAX, DNS_SOCK_MAX, DnsHashKey, DnsKey, DnsSockVal, DnsVal, dns_name_hash,
    dotted_to_wire, net_stat as stat, sock_row,
};

use super::lineage::EV;
use super::loader::{fresh, start_ready};
use super::net::{
    NET_HOOKS, RESPONDER, ResponderGuard, leg_tier, listener, net_stat, network_of, responder,
    strings,
};
use super::net_flows::{FAST, begin, client, wait_flows};
use super::{LEGS, Scenario};
use crate::ctx::{Ctx, PIN_ROOT};
use crate::netclient::dns_query;

pub const SCENARIOS: &[Scenario] = &[
    s(
        "dns_chain_parses_on_every_leg",
        dns_chain_parses_on_every_leg,
    ),
    s("dns_untrusted_source_ignored", dns_untrusted_source_ignored),
    s("dns_map_full_counted", dns_map_full_counted),
    s(
        "dns_sock_flood_keeps_learning",
        dns_sock_flood_keeps_learning,
    ),
    s(
        "dns_queries_on_every_cpu_learned",
        dns_queries_on_every_cpu_learned,
    ),
    s(
        "dns_sockets_of_two_cpus_get_two_rows",
        dns_sockets_of_two_cpus_get_two_rows,
    ),
    s(
        "connected_resolver_socket_stays_known",
        connected_resolver_socket_stays_known,
    ),
    s("dns_reject_falls_back", dns_reject_falls_back),
];

const fn s(name: &'static str, run: fn(&Ctx) -> Result<()>) -> Scenario {
    Scenario {
        name,
        distros: LEGS,
        run,
    }
}

/// The harness resolver's address, as the daemon's config names it.
pub(super) const RESOLVER_IP: &str = "127.0.0.77";

/// Both harness resolvers trusted, and a one-second window.
pub(super) const CFG: &str = "dns_resolvers = [\"127.0.0.77\", \"::1\"]\nnet_flow_window_s = 1\n";

pub(super) fn pinned(name: &str) -> Result<MapData> {
    let pin = Path::new(PIN_ROOT).join("maps").join(name);
    MapData::from_pin(&pin).with_context(|| format!("opening {}", pin.display()))
}

/// The pinned `DNS_HASH_KEY[0]`.
pub(super) fn hash_key() -> Result<DnsHashKey> {
    let slot: Array<MapData, DnsHashKey> =
        Array::try_from(Map::Array(pinned(maps::DNS_HASH_KEY)?)).context("DNS_HASH_KEY")?;
    slot.get(&0, 0).context("reading DNS_HASH_KEY[0]")
}

/// The pinned `DNS_LEARNED`.
pub(super) fn learned_map() -> Result<HashMap<MapData, DnsKey, DnsVal>> {
    HashMap::try_from(Map::HashMap(pinned(maps::DNS_LEARNED)?)).context("DNS_LEARNED")
}

/// The name's hash under the host's key, lowered as the policy compiler
/// lowers a `[[dest_set]]` name.
pub(super) fn name_hash(name: &str) -> Result<u64> {
    let (wire, len) = dotted_to_wire(name).with_context(|| format!("name {name:?}"))?;
    Ok(dns_name_hash(&hash_key()?, &wire[..len]))
}

/// The rows of `DNS_LEARNED` under `name`.
pub(super) fn learned(name: &str) -> Result<Vec<(DnsKey, DnsVal)>> {
    let hash = name_hash(name)?;
    Ok(learned_map()?
        .iter()
        .filter_map(Result::ok)
        .filter(|(k, _)| k.name_hash == hash)
        .collect())
}

/// The offset after the question (name, QTYPE, QCLASS) of `query`.
fn question_end(query: &[u8]) -> usize {
    let mut off = 12;
    while let Some(&b) = query.get(off) {
        off += 1;
        if b == 0 {
            break;
        }
        off += usize::from(b);
    }
    (off + 4).min(query.len())
}

/// The question name of `query`, lower-cased and dotted.
pub(super) fn question_name(query: &[u8]) -> String {
    let mut out = String::new();
    let mut off = 12;
    while let Some(&b) = query.get(off) {
        if b == 0 {
            break;
        }
        let label = query.get(off + 1..off + 1 + usize::from(b)).unwrap_or(&[]);
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&String::from_utf8_lossy(label).to_ascii_lowercase());
        off += 1 + usize::from(b);
    }
    out
}

/// The header and question of a reply to `query` with `an` answers.
fn reply_head(query: &[u8], an: usize) -> Vec<u8> {
    let mut r = query[..question_end(query)].to_vec();
    r[2] = 0x81;
    r[3] = 0x80;
    r[6..8].copy_from_slice(&(an as u16).to_be_bytes());
    r[8..12].fill(0);
    r
}

fn pointer(r: &mut Vec<u8>, to: usize) {
    r.extend_from_slice(&(0xc000 | to as u16).to_be_bytes());
}

fn fixed(r: &mut Vec<u8>, ty: u16, ttl: u32, rdlen: usize) {
    r.extend_from_slice(&ty.to_be_bytes());
    r.extend_from_slice(&[0, 1]);
    r.extend_from_slice(&ttl.to_be_bytes());
    r.extend_from_slice(&(rdlen as u16).to_be_bytes());
}

/// A reply to `query`, compressed the way a server compresses: a chain
/// of `cnames` CNAME records from the question name (each owner a
/// pointer to the previous target, each target a label and a pointer to
/// the question name), then the `A` and `AAAA` records under the last
/// target.
pub(super) fn dns_reply(
    query: &[u8],
    cnames: usize,
    a: &[Ipv4Addr],
    aaaa: &[Ipv6Addr],
    ttl: u32,
) -> Vec<u8> {
    let mut r = reply_head(query, cnames + a.len() + aaaa.len());
    let mut owner = 12;
    for i in 0..cnames {
        let label = format!("c{i}");
        pointer(&mut r, owner);
        fixed(&mut r, 5, ttl, 1 + label.len() + 2);
        owner = r.len();
        r.push(label.len() as u8);
        r.extend_from_slice(label.as_bytes());
        pointer(&mut r, 12);
    }
    for ip in a {
        pointer(&mut r, owner);
        fixed(&mut r, 1, ttl, 4);
        r.extend_from_slice(&ip.octets());
    }
    for ip in aaaa {
        pointer(&mut r, owner);
        fixed(&mut r, 28, ttl, 16);
        r.extend_from_slice(&ip.octets());
    }
    r
}

/// One `A` answer whose owner is a pointer to itself.
fn reply_self_pointer(query: &[u8]) -> Vec<u8> {
    let mut r = reply_head(query, 1);
    let at = r.len();
    pointer(&mut r, at);
    fixed(&mut r, 1, 5, 4);
    r.extend_from_slice(&[127, 0, 0, 66]);
    r
}

/// One answer whose owner starts with a 63-byte label the packet does
/// not hold.
fn reply_label_past_end(query: &[u8]) -> Vec<u8> {
    let mut r = reply_head(query, 1);
    r.extend_from_slice(&[63, b'x', b'y', b'z']);
    r
}

fn chain_a() -> Vec<Ipv4Addr> {
    (1..=12).map(|i| Ipv4Addr::new(10, 0, 0, i)).collect()
}

fn chain_aaaa() -> Vec<Ipv6Addr> {
    (1..=4)
        .map(|i| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i))
        .collect()
}

/// 8 CNAMEs, 12 `A` and 4 `AAAA` records with TTL 5; the two malformed
/// replies for the names that ask for them.
fn chain_reply(query: &[u8]) -> Vec<u8> {
    let name = question_name(query);
    if name.starts_with("selfptr.") {
        reply_self_pointer(query)
    } else if name.starts_with("pastend.") {
        reply_label_past_end(query)
    } else {
        dns_reply(query, 8, &chain_a(), &chain_aaaa(), 5)
    }
}

/// A resolver thread on `addr`.
pub(super) fn resolver_on(
    addr: &str,
    reply: impl Fn(&[u8]) -> Vec<u8> + Send + 'static,
) -> Result<ResponderGuard> {
    let bind: SocketAddr = addr.parse().with_context(|| format!("address {addr}"))?;
    responder(bind, reply)
}

/// The words after the name on `net-client`'s `resolve <name>` line.
pub(super) fn resolved(out: &str, name: &str) -> Result<Vec<String>> {
    let prefix = format!("resolve {name}");
    let line = out
        .lines()
        .find(|l| l.starts_with(&prefix))
        .with_context(|| format!("no `{prefix}` line in {out:?}"))?;
    Ok(line[prefix.len()..]
        .split_whitespace()
        .map(String::from)
        .collect())
}

/// Resolves `name` through `resolver` from an untagged client; the
/// client must have received the reply. Returns what the client read.
fn resolve(name: &str, resolver: &str) -> Result<Vec<String>> {
    let (_, out) = client(&["--resolve", name, "--resolver", resolver])?;
    let words = resolved(&out, name)?;
    ensure!(
        !words.iter().any(|w| w.starts_with("errno=")),
        "the client got no reply for {name}: {out}"
    );
    Ok(words)
}

const DNS_STATS: &[(&str, u32)] = &[
    ("seen", stat::DNS_SEEN),
    ("learned", stat::DNS_LEARNED),
    ("untrusted_source", stat::DNS_UNTRUSTED_SOURCE),
    ("no_query", stat::DNS_NO_QUERY),
    ("busy", stat::DNS_BUSY),
    ("truncated", stat::DNS_TRUNCATED),
    ("malformed", stat::DNS_MALFORMED),
    ("budget", stat::DNS_BUDGET),
    ("full", stat::DNS_FULL),
    ("ring_full", stat::RING_FULL),
];

/// Every DNS counter, for a failure message.
fn dns_stats() -> String {
    DNS_STATS
        .iter()
        .map(|(name, idx)| format!("{name} {}", net_stat(*idx).unwrap_or(u64::MAX)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Resolves `name` and checks all 16 addresses were learned under it,
/// each for the clamped 60 s. Returns how far `DNS_LEARNED` rose.
fn learn_chain(name: &str, resolver: &str) -> Result<u64> {
    let before = net_stat(stat::DNS_LEARNED)?;
    let got = resolve(name, resolver)?;
    ensure!(got.len() == 16, "the client read {} addresses", got.len());
    let now = SystemClock.boot_ns().context("boot clock")?;
    let rows = learned(&name.to_ascii_lowercase())?;
    ensure!(
        rows.len() == 16,
        "K-NET-2: {} of 16 addresses learned for {name}; counters: {}",
        rows.len(),
        dns_stats()
    );
    for (k, v) in &rows {
        let ahead = v.expires_ns.saturating_sub(now);
        ensure!(
            (58_000_000_000..=60_000_000_000).contains(&ahead),
            "{:?} expires {ahead} ns ahead (want 60 s: TTL 5 clamped)",
            k.addr
        );
    }
    Ok(net_stat(stat::DNS_LEARNED)? - before)
}

fn dns_chain_parses_on_every_leg(ctx: &Ctx) -> Result<()> {
    let mut d = begin(ctx, CFG, &[])?;
    let _r4 = resolver_on(RESPONDER, chain_reply)?;
    let _r6 = resolver_on("[::1]:53", chain_reply)?;

    let rose = learn_chain("Chain.Example.TEST", RESOLVER_IP)?;
    ensure!(rose == 16, "dns_learned rose by {rose} (want 16)");
    let again = learn_chain("Chain.Example.TEST", RESOLVER_IP)?;
    ensure!(again == 0, "a repeated reply raised dns_learned by {again}");
    println!("IPv4 transport: 16 of 16 learned; repeat +0");

    let rose = learn_chain("six.example.test", "::1")?;
    ensure!(rose == 16, "IPv6 transport: dns_learned rose by {rose}");
    println!("IPv6 transport: 16 of 16 learned");

    let label = "a".repeat(63);
    let long = format!("{label}.{label}.{label}.{}", "b".repeat(61));
    ensure!(long.len() == 253, "test name is {} bytes", long.len());
    let rose = learn_chain(&long, RESOLVER_IP)?;
    ensure!(rose == 16, "253-byte name: dns_learned rose by {rose}");
    println!("253-byte name: 16 of 16 learned");

    // Review Focus 1: neither reply teaches anything; both are delivered.
    for name in ["selfptr.example.test", "pastend.example.test"] {
        let before = net_stat(stat::DNS_MALFORMED)? + net_stat(stat::DNS_BUDGET)?;
        let got = resolve(name, RESOLVER_IP)?;
        let rose = net_stat(stat::DNS_MALFORMED)? + net_stat(stat::DNS_BUDGET)? - before;
        println!("{name}: client read {got:?}; malformed+budget +{rose}");
        ensure!(rose == 1, "{name}: malformed+budget rose by {rose}");
        ensure!(learned(name)?.is_empty(), "{name} taught an address");
    }

    // Review Focus 4: rows and the hash key outlive the daemon.
    let key = hash_key()?;
    d.sigterm_and_wait(Duration::from_secs(10))?;
    let (d, _) = start_ready(ctx, CFG, &[])?;
    ensure!(hash_key()? == key, "DNS_HASH_KEY changed over a restart");
    let kept = learned(&long)?.len();
    ensure!(
        kept == 16,
        "{kept} of 16 rows of the last name after a restart"
    );
    println!("restart: hash key unchanged, 16 rows kept");
    let status = ctx.status_json()?;
    println!("status net: {}", status["net"]);
    drop(d);
    fresh()
}

fn dns_untrusted_source_ignored(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, CFG, &[])?;
    let _other = resolver_on("127.0.0.78:53", chain_reply)?;
    let before = net_stat(stat::DNS_UNTRUSTED_SOURCE)?;
    let got = resolve("untrusted.example.test", "127.0.0.78")?;
    ensure!(got.len() == 16, "the client read {} addresses", got.len());
    let rose = net_stat(stat::DNS_UNTRUSTED_SOURCE)? - before;
    println!("reply from 127.0.0.78: dns_untrusted_source +{rose}");
    ensure!(rose >= 1, "dns_untrusted_source did not rise");
    ensure!(
        learned("untrusted.example.test")?.is_empty(),
        "a reply from an unlisted resolver was learned from"
    );
    drop(d);
    fresh()
}

fn dns_map_full_counted(ctx: &Ctx) -> Result<()> {
    // The default window: the sweep would walk the full map every second.
    let d = begin(ctx, "dns_resolvers = [\"127.0.0.77\"]\n", &[])?;
    let _r = resolver_on(RESPONDER, chain_reply)?;
    let mut map = learned_map()?;
    let val = DnsVal {
        expires_ns: u64::MAX / 2,
        q_tgid: 0,
        q_tags: 0,
        q_session: SessionRef {
            root_tgid: 0,
            _pad: 0,
            root_start_ns: 0,
        },
    };
    let mut inserted = 0u32;
    for i in 0..DNS_LEARNED_MAX {
        let key = DnsKey {
            name_hash: u64::from(i),
            addr: [0xfe; 16],
        };
        if map.insert(&key, &val, 0).is_ok() {
            inserted += 1;
        }
    }
    let before = net_stat(stat::DNS_FULL)?;
    let got = resolve("full.example.test", RESOLVER_IP)?;
    ensure!(got.len() == 16, "the client read {} addresses", got.len());
    let rose = net_stat(stat::DNS_FULL)? - before;
    println!("inserted {inserted} rows; dns_full +{rose}");
    ensure!(rose >= 1, "net.kernel.dns_full did not rise");
    ctx.wait_event(|e| network_of(e).is_some_and(|n| n.drops.dns_full > 0), EV)
        .context("no coverage event with network.drops.dns_full")?;
    drop(d);
    fresh()
}

/// Runs `f(cpu)` at the same time on every CPU, each on a thread pinned there.
fn on_every_cpu(f: impl Fn(usize) -> Result<()> + Sync) -> Result<()> {
    let cpus = std::thread::available_parallelism()?.get();
    let gate = Barrier::new(cpus);
    let run = |cpu| {
        // SAFETY: valid when all-zero; `cpu` is below the set's size.
        let pinned = unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            libc::CPU_SET(cpu, &mut set);
            libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &raw const set)
        };
        gate.wait();
        ensure!(pinned == 0, "no thread on CPU {cpu}");
        f(cpu)
    };
    let run = &run;
    std::thread::scope(|sc| {
        let threads: Vec<_> = (0..cpus).map(|c| sc.spawn(move || run(c))).collect();
        threads
            .into_iter()
            .try_for_each(|t| t.join().expect("a client thread panicked"))
    })
}

/// The kernel's number of the socket (`bpf_get_socket_cookie`). Each CPU
/// hands them out from a block of 4096 of its own.
fn cookie(s: &UdpSocket) -> Result<u64> {
    let (mut c, mut len) = (0u64, size_of::<u64>() as libc::socklen_t);
    // SAFETY: eight writable bytes and their length.
    let r = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_COOKIE,
            (&raw mut c).cast(),
            &raw mut len,
        )
    };
    ensure!(r == 0, "SO_COOKIE: {}", std::io::Error::last_os_error());
    Ok(c)
}

/// Opens sockets on every CPU until each is `at` in its block of cookies.
fn level_cookies(at: u64) -> Result<()> {
    on_every_cpu(|_| {
        while cookie(&UdpSocket::bind("127.0.0.1:0")?)? % 4096 != at {}
        Ok(())
    })
}

/// A resolver on `addr` that answers each query `delay` after it came, many
/// at once.
fn slow_resolver(addr: &str, delay: Duration) -> Result<ResponderGuard> {
    let sock = UdpSocket::bind(addr).with_context(|| format!("binding slow resolver {addr}"))?;
    sock.set_read_timeout(Some(Duration::from_millis(100)))?;
    Ok(ResponderGuard::run(move |stop| {
        let sock = &sock;
        // Waits for the thread that sends, which ends when `tx` is gone.
        std::thread::scope(|sc| {
            let (tx, rx) = std::sync::mpsc::channel::<(Instant, SocketAddr, Vec<u8>)>();
            sc.spawn(move || {
                for (due, to, r) in rx {
                    std::thread::sleep(due.saturating_duration_since(Instant::now()));
                    let _ = sock.send_to(&r, to);
                }
            });
            let mut buf = [0u8; 4096];
            while !stop.load(Ordering::Relaxed) {
                if let Ok((n, from)) = sock.recv_from(&mut buf) {
                    let r = dns_reply(&buf[..n], 0, &[Ipv4Addr::new(10, 9, 9, 9)], &[], 300);
                    let _ = tx.send((Instant::now() + delay, from, r));
                }
            }
        });
    }))
}

/// A socket connected to the resolver, as glibc makes one.
fn asker() -> Result<UdpSocket> {
    let s = UdpSocket::bind("127.0.0.1:0")?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    s.connect(RESPONDER)?;
    Ok(s)
}

/// How many of `names` have an address in `DNS_LEARNED`.
fn count_learned(names: impl IntoIterator<Item = String>) -> Result<usize> {
    let rows: HashSet<u64> = learned_map()?
        .keys()
        .filter_map(Result::ok)
        .map(|k| k.name_hash)
        .collect();
    let mut n = 0;
    for name in names {
        n += usize::from(rows.contains(&name_hash(&name)?));
    }
    Ok(n)
}

/// Clients on every CPU, none of them many: each reply is learned, and none
/// is counted as lost. First with every CPU at the same place in its block of
/// socket cookies, near which a machine starts, then as the scheduler has it.
fn dns_queries_on_every_cpu_learned(ctx: &Ctx) -> Result<()> {
    const EACH: usize = 40;
    let d = begin(ctx, "dns_resolvers = [\"127.0.0.77\"]\n", &[])?;
    let _r = slow_resolver(RESPONDER, Duration::from_millis(20))?;
    let ask = |name: &str| -> Result<()> {
        let s = asker()?;
        s.send(&dns_query(7, name))?;
        s.recv(&mut [0u8; 512]).context("no reply")?;
        Ok(())
    };
    let cpus = std::thread::available_parallelism()?.get();

    let full = net_stat(stat::DNS_SOCK_FULL)?;
    level_cookies(100)?;
    on_every_cpu(|c| (0..EACH).try_for_each(|i| ask(&format!("q{i}.level{c}.test"))))?;
    let level = count_learned(
        (0..cpus).flat_map(|c| (0..EACH).map(move |i| format!("q{i}.level{c}.test"))),
    )?;
    let level_full = net_stat(stat::DNS_SOCK_FULL)? - full;

    let (threads, rounds) = (16, 150);
    let client = |t: usize| {
        (0..rounds).try_for_each(|i| {
            std::thread::sleep(Duration::from_millis((t * 7 + i * 13) as u64 % 40));
            ask(&format!("q{i}.free{t}.test"))
        })
    };
    let client = &client;
    std::thread::scope(|sc| {
        let all: Vec<_> = (0..threads).map(|t| sc.spawn(move || client(t))).collect();
        all.into_iter()
            .try_for_each(|t| t.join().expect("a client thread panicked"))
    })?;
    let free = count_learned(
        (0..threads).flat_map(|t| (0..rounds).map(move |i| format!("q{i}.free{t}.test"))),
    )?;
    let free_full = net_stat(stat::DNS_SOCK_FULL)? - full - level_full;

    let asked = (cpus * EACH, threads * rounds);
    println!(
        "{cpus} CPUs level: {level} of {} learned, dns_sock_full +{level_full}",
        asked.0
    );
    println!(
        "{threads} clients: {free} of {} learned, dns_sock_full +{free_full}",
        asked.1
    );
    ensure!(
        (level, free) == asked && level_full + free_full == 0,
        "replies not learned, or counted as lost: see the lines above"
    );
    drop(d);
    fresh()
}

/// Two CPUs connect a socket each at the same moment, and both sockets belong
/// to one group of places that is still empty. Neither may write over the other.
fn dns_sockets_of_two_cpus_get_two_rows(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, "dns_resolvers = [\"127.0.0.77\"]\n", &[])?;
    let lim = libc::rlimit {
        rlim_cur: 8192,
        rlim_max: 8192,
    };
    // SAFETY: a live rlimit.
    let raised = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const lim) };
    ensure!(raised == 0, "RLIMIT_NOFILE");
    let key: Array<MapData, DnsHashKey> = Array::try_from(Map::Array(pinned(maps::DNS_HASH_KEY)?))?;
    let key = key.get(&0, 0)?;
    let mut groups = std::collections::HashMap::<u64, Vec<(u64, UdpSocket)>>::new();
    for _ in 0..4000 {
        let s = UdpSocket::bind("127.0.0.1:0")?;
        let c = cookie(&s)?;
        groups.entry(sock_row(c, &key)).or_default().push((c, s));
    }
    let pairs: Vec<_> = groups.into_values().filter(|g| g.len() >= 2).collect();
    ensure!(pairs.len() > 700, "only {} pairs", pairs.len());
    let at = AtomicUsize::new(0);
    on_every_cpu(|cpu| {
        if cpu > 1 {
            return Ok(());
        }
        for (i, pair) in pairs.iter().enumerate() {
            at.fetch_add(1, Ordering::SeqCst);
            while at.load(Ordering::SeqCst) < 2 * (i + 1) {
                std::hint::spin_loop();
            }
            pair[cpu].1.connect(RESPONDER)?;
        }
        Ok(())
    })?;
    let rows: HashMap<MapData, u64, DnsSockVal> =
        HashMap::try_from(Map::HashMap(pinned(maps::DNS_SOCK)?))?;
    let rows: Vec<DnsSockVal> = rows.iter().filter_map(Result::ok).map(|r| r.1).collect();
    let known = |c: u64| rows.iter().any(|v| v.unmarked(c, &key).is_some());
    let asked = pairs.iter().flat_map(|p| &p[..2]);
    let lost = asked.filter(|(c, _)| !known(*c)).count();
    println!("{} pairs, {lost} sockets without a row", pairs.len());
    ensure!(
        lost == 0,
        "{lost} of {} rows were written over",
        2 * pairs.len()
    );
    drop(d);
    fresh()
}

/// Only the connect of a connected socket runs a hook, so its row must
/// outlast the wait between two queries and the sockets that ask in between:
/// 100 each time, which push it out by chance once in 100,000 times, and in all
/// three times as many as `DNS_SOCK` has rows. A row that is lost all the same
/// is counted at each reply.
fn connected_resolver_socket_stays_known(ctx: &Ctx) -> Result<()> {
    let cfg = format!("{FAST}dns_resolvers = [\"127.0.0.77\"]\n");
    let d = begin(ctx, &cfg, &[])?;
    let _r = slow_resolver(RESPONDER, Duration::ZERO)?;
    let ask = |s: &UdpSocket, name: &str| -> Result<bool> {
        s.send(&dns_query(7, name))?;
        s.recv(&mut [0u8; 512]).context("no reply")?;
        Ok(learned(name)?.len() == 1)
    };
    let s = asker()?;
    ensure!(
        ask(&s, "first.kept.test")?,
        "the first query taught nothing"
    );
    // Many flow windows.
    std::thread::sleep(Duration::from_secs(10));
    ensure!(ask(&s, "idle.kept.test")?, "forgotten after 10 s");
    for i in 0..100 {
        for _ in 0..100 {
            UdpSocket::bind("127.0.0.1:0")?.connect(RESPONDER)?;
        }
        ensure!(
            ask(&s, &format!("q{i}.kept.test"))?,
            "forgotten after {} other sockets; counters: {}",
            (i + 1) * 100,
            dns_stats()
        );
        std::thread::sleep(Duration::from_millis(120));
    }

    let before = net_stat(stat::DNS_SOCK_FULL)?;
    for _ in 0..4 * DNS_SOCK_MAX {
        UdpSocket::bind("127.0.0.1:0")?.connect(RESPONDER)?;
    }
    for name in ["lost1.kept.test", "lost2.kept.test"] {
        ensure!(!ask(&s, name)?, "the flood replaced no row");
    }
    let rose = net_stat(stat::DNS_SOCK_FULL)? - before;
    ensure!(rose == 2, "2 lost replies, dns_sock_full counts {rose}");
    drop(d);
    fresh()
}

/// Every CPU sends queries from many more sockets than `DNS_SOCK` has rows,
/// each closed at once, while sixteen other queries wait for their replies.
/// `dns_sock_full` counts the replies that were lost, and those only. The next
/// answer is learned.
fn dns_sock_flood_keeps_learning(ctx: &Ctx) -> Result<()> {
    // The default window: with a short one the sweep would empty the map.
    let d = begin(ctx, "dns_resolvers = [\"127.0.0.77\", \"::1\"]\n", &[])?;
    let _r = slow_resolver(RESPONDER, Duration::from_secs(3))?;
    // Takes the flood and says nothing.
    let _silent = UdpSocket::bind("[::1]:53")?;
    let before = net_stat(stat::DNS_SOCK_FULL)?;
    let names: Vec<String> = (0..16).map(|i| format!("wait{i}.flood.test")).collect();
    let mut waiting = Vec::new();
    for name in &names {
        let s = asker()?;
        s.send(&dns_query(7, name))?;
        waiting.push(s);
    }
    let each = 4 * DNS_SOCK_MAX as usize / std::thread::available_parallelism()?;
    let query = dns_query(1, "flood.example.test");
    let began = Instant::now();
    on_every_cpu(|_| {
        for _ in 0..each {
            UdpSocket::bind("[::1]:0")?.send_to(&query, "[::1]:53")?;
        }
        Ok(())
    })?;
    let took = began.elapsed();
    ensure!(took < Duration::from_secs(2), "the flood took {took:?}");
    for s in &waiting {
        s.recv(&mut [0u8; 512]).context("no reply")?;
    }
    let lost = names.len() - count_learned(names)?;
    let rose = net_stat(stat::DNS_SOCK_FULL)? - before;
    println!("flood of {took:?}: {lost} of 16 replies not learned, dns_sock_full +{rose}");

    let s = asker()?;
    s.send(&dns_query(7, "after.flood.test"))?;
    s.recv(&mut [0u8; 512]).context("no reply")?;
    ensure!(
        learned("after.flood.test")?.len() == 1,
        "the query after the flood taught nothing; counters: {}",
        dns_stats()
    );
    ensure!(lost > 0, "the flood replaced no row: it tests nothing");
    ensure!(
        rose == lost as u64,
        "{lost} replies were lost and dns_sock_full counts {rose}"
    );
    ctx.wait_event(
        |e| network_of(e).is_some_and(|n| n.drops.dns_sock_full > 0),
        EV,
    )
    .context("no coverage event with network.drops.dns_sock_full")?;
    drop(d);
    fresh()
}

/// A coverage event whose network block says DNS learning is off, with
/// status `want`.
fn learning_off_is_reported(ctx: &Ctx, want: &str) -> Result<()> {
    let e = ctx
        .wait_event(
            |e| network_of(e).is_some_and(|n| n.dns_learning == "off"),
            EV,
        )
        .context("no coverage event with network.dns_learning off")?;
    let cov = e.lineage.as_ref().and_then(|l| l.coverage.as_ref());
    let status = cov.map(|c| c.status.as_str()).unwrap_or_default();
    ensure!(status == want, "coverage status {status} (want {want})");
    Ok(())
}

fn dns_reject_falls_back(ctx: &Ctx) -> Result<()> {
    // Case 1: the ingress program is refused.
    fresh()?;
    let (d, status) = start_ready(ctx, CFG, &["--test-reject-program", "cgroup_skb_ingress"])?;
    let failed = strings(&status["hooks_failed"]);
    let attached = strings(&status["hooks_attached"]);
    println!("hooks_failed: {failed:?}; net: {}", status["net"]);
    ensure!(
        failed.iter().any(|h| h == "cgroup_skb_ingress"),
        "cgroup_skb_ingress not in hooks_failed: {failed:?}"
    );
    for hook in &NET_HOOKS[..4] {
        ensure!(attached.iter().any(|h| h == hook), "{hook} not attached");
    }
    ensure!(
        status["tier"] == leg_tier(ctx),
        "tier {} (want {})",
        status["tier"],
        leg_tier(ctx)
    );
    ensure!(
        status["net"]["state"] == "partial" && status["net"]["dns_learning"] == "off",
        "net: {}",
        status["net"]
    );
    let (_l, port) = listener("127.0.0.1:0")?;
    let (pid, _) = client(&["--connect", &format!("127.0.0.1:{port}")])?;
    wait_flows(ctx, pid, port, 1).context("flows are not aggregated without the DNS program")?;
    learning_off_is_reported(ctx, "degraded")?;
    drop(d);

    // Case 2: every program loads; the configured list has no address.
    let d = begin(
        ctx,
        &format!("dns_resolvers = [\"not-an-ip\"]\n{FAST}"),
        &[],
    )?;
    let status = ctx.status_json()?;
    println!("no usable resolver: net: {}", status["net"]);
    ensure!(
        status["net"]["state"] == "active" && status["net"]["dns_learning"] == "off",
        "net: {}",
        status["net"]
    );
    // No hook failed, so the status is the tier's own: learning being off
    // is a gap (`partial` at T2, where `full` is not reached anyway), and
    // the network block is what says which gap.
    let want = if leg_tier(ctx) == "T2" {
        "partial"
    } else {
        "degraded"
    };
    learning_off_is_reported(ctx, want)?;
    let _r = resolver_on(RESPONDER, chain_reply)?;
    let got = resolve("nolist.example.test", RESOLVER_IP)?;
    ensure!(got.len() == 16, "the client read {} addresses", got.len());
    ensure!(
        learned("nolist.example.test")?.is_empty(),
        "a reply was learned from with no resolver configured"
    );
    let alive = ctx.status_json()?;
    ensure!(
        alive["pid"] == d.pid() && Path::new(&format!("/proc/{}", d.pid())).exists(),
        "the daemon is gone"
    );
    drop(d);
    fresh()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whatever scenario comes next in the process binds the same address.
    #[test]
    fn a_dropped_slow_resolver_frees_its_address() {
        let run = std::thread::spawn(|| {
            // Other tests start programs meanwhile. Such a child has a copy of
            // every descriptor until its exec, and one that has a copy of the
            // resolver's socket holds the address, whatever the guard does.
            // So this thread and those it starts get a table of their own.
            // SAFETY: no pointer is passed, and what it closes are the copies
            // in the new table, which nothing here uses.
            let r = unsafe {
                libc::syscall(
                    libc::SYS_close_range,
                    3,
                    libc::c_uint::MAX,
                    libc::CLOSE_RANGE_UNSHARE,
                )
            };
            assert_eq!(r, 0, "close_range: {}", std::io::Error::last_os_error());
            // An address no other test uses, so that none takes the port.
            let free = UdpSocket::bind("127.7.7.7:0").unwrap();
            let addr = free.local_addr().unwrap().to_string();
            drop(free);
            let r = slow_resolver(&addr, Duration::from_millis(20)).unwrap();
            let s = UdpSocket::bind("127.0.0.1:0").unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            s.send_to(&dns_query(7, "a.test"), &addr).unwrap();
            s.recv(&mut [0u8; 512]).expect("no reply");
            // One more, whose answer is still due when the guard goes.
            s.send_to(&dns_query(7, "b.test"), &addr).unwrap();
            drop(r);
            UdpSocket::bind(&addr).expect("the address is still taken");
        });
        if let Err(e) = run.join() {
            std::panic::resume_unwind(e);
        }
    }
}
