//! W4 scenarios: DNS learning in the kernel.
//!
//! The resolver is a harness thread on `127.0.0.77:53` (and `[::1]:53`),
//! named in the daemon's `dns_resolvers`. The client is `net-client`,
//! a separate process, so the reply crosses the root cgroup's ingress
//! hook on its way to the client's socket.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use aya::maps::{Array, HashMap, Map, MapData};
use trueroot::clock::{Clock, SystemClock};
use trueroot_common::SessionRef;
use trueroot_common::maps;
use trueroot_common::net::{
    DNS_LEARNED_MAX, DnsHashKey, DnsKey, DnsVal, dns_name_hash, dotted_to_wire, net_stat as stat,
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

pub const SCENARIOS: &[Scenario] = &[
    s(
        "dns_chain_parses_on_every_leg",
        dns_chain_parses_on_every_leg,
    ),
    s("dns_untrusted_source_ignored", dns_untrusted_source_ignored),
    s("dns_map_full_counted", dns_map_full_counted),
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
