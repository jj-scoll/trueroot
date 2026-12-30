//! W4 (network): layouts, counter indices and the keyed name hash.
//!
//! Kept apart from `layout.rs` so the Phase 2 workstreams do not all append
//! to one file.

use core::mem::{align_of, size_of};
use std::collections::{HashMap, HashSet};
use trueroot_common::SessionRef;
use trueroot_common::net::{
    DNS_SOCK_MAX, DNS_SOCK_WAYS, DnsHashKey, DnsKey, DnsSockVal, DnsVal, EgressCidr, EgressRule,
    EgressSet, FlowKey, FlowVal, NetCtl, RawDnsLearn, RawNetConn, Sip13, addr_family,
    dns_name_hash, dotted_to_wire, in_scope, net_stat, netns_id, netns_scope, sock_place, sock_row,
    specified, v4_mapped,
};

#[test]
fn net_layouts_are_pinned() {
    assert_eq!(size_of::<FlowKey>(), 24);
    assert_eq!(size_of::<FlowVal>(), 32);
    assert_eq!(size_of::<DnsKey>(), 24);
    assert_eq!(size_of::<DnsVal>(), 32);
    assert_eq!(size_of::<DnsSockVal>(), 32);
    assert_eq!(size_of::<DnsHashKey>(), 16);
    assert_eq!(size_of::<NetCtl>(), 8);
    assert_eq!(size_of::<EgressCidr>(), 32);
    assert_eq!(size_of::<EgressRule>(), 16);
    assert_eq!(size_of::<EgressSet>(), 280);
    // Web-runtime slice 4: 16 bytes more each, the header's `web_session`.
    assert_eq!(size_of::<RawNetConn>(), 176);
    assert_eq!(align_of::<RawNetConn>(), 8);
    assert_eq!(size_of::<RawDnsLearn>(), 400);
}

/// #42: `connects` took the former `_pad` of both records, so the pinned
/// `NET_FLOWS` value and the ring record keep their size and layout. (The
/// record's offsets moved by 16 with the header in web-runtime slice 4.)
#[test]
fn connects_reuse_the_former_pad() {
    use core::mem::offset_of;
    assert_eq!(offset_of!(FlowVal, tags), 24);
    assert_eq!(offset_of!(FlowVal, connects), 28);
    assert_eq!(offset_of!(RawNetConn, count), 168);
    assert_eq!(offset_of!(RawNetConn, connects), 172);
}

/// The host's rows keep the key they had before there were scopes: both
/// versions read them after an upgrade and after a rollback.
#[test]
fn only_other_namespaces_have_a_scope() {
    assert_eq!(netns_scope(7, 7), 0);
    assert_eq!(in_scope(0x1234, 0), 0x1234);
    assert_ne!(netns_scope(8, 7), netns_scope(9, 7));
    assert_ne!(netns_scope(1 << 32 | 7, 7), 0, "never the host's");
    assert_ne!(in_scope(0x1234, 8), 0x1234);
    assert_ne!(in_scope(0x1234, 8), in_scope(0x1234, 9));
    assert_eq!(netns_id(0), 0);
    assert_ne!(netns_id(8), netns_id(9));
    assert_ne!(netns_id(1 << 16), 0, "never the host's");
    assert_ne!(netns_id(u32::MAX), 0, "never the host's");
    // Each CPU makes namespaces from a block of 4096 cookies of its own: with
    // more than 16 CPUs the numbers pass 65,535 at once.
    let scopes = (0..127).flat_map(|cpu| (1..=500).map(move |n| cpu * 4096 + n));
    let ids: HashSet<u16> = scopes.map(netns_id).collect();
    assert_eq!(ids.len(), 127 * 500);
    assert_ne!(netns_id(65_024), 0, "never the host's");
    assert_ne!(netns_id(65_025), 0, "never the host's");
}

/// Against the plain rule, for every mix of words at a boundary.
#[test]
fn family_and_unspecified_need_no_branch() {
    let mapped = u32::from_ne_bytes([0, 0, 0xff, 0xff]);
    let vals = [
        0,
        1,
        mapped,
        mapped ^ 1,
        !mapped,
        0xff,
        1 << 16,
        1 << 31,
        u32::MAX,
    ];
    for i in 0..vals.len().pow(4) {
        let w = [1, 9, 81, 729].map(|d| vals[i / d % 9]);
        let mut a = [0u8; 16];
        for (to, w) in a.chunks_exact_mut(4).zip(w) {
            to.copy_from_slice(&w.to_ne_bytes());
        }
        let ip = std::net::Ipv6Addr::from(a);
        let v4 = ip.to_ipv4_mapped();
        assert_eq!(addr_family(&a), if v4.is_some() { 4 } else { 6 }, "{ip}");
        let none = v4.map_or(ip.is_unspecified(), |v4| v4.is_unspecified());
        assert_eq!(specified(&a) == 0, none, "{ip}");
    }
}

const HASH_KEY: DnsHashKey = DnsHashKey {
    k0: 0x0123_4567_89ab_cdef,
    k1: 0xfedc_ba98_7654_3210,
};

/// New rows never fill `DNS_SOCK`: what is left takes the plain cookies of
/// 0.1.0-rc.4 after a rollback. None of their keys is a cookie.
#[test]
fn dns_sock_keeps_room_for_an_earlier_release() {
    let keys: HashSet<u64> = (1..100_000)
        .flat_map(|c| (0..DNS_SOCK_WAYS).map(move |w| sock_row(c, &HASH_KEY) | w))
        .collect();
    assert_eq!(keys.len(), 3072);
    assert!(keys.len() * 4 <= DNS_SOCK_MAX as usize * 3);
    assert!(keys.iter().all(|k| k >> 63 == 1));
}

/// The key of another host.
fn host_key(k: u64) -> DnsHashKey {
    DnsHashKey {
        k0: k.wrapping_mul(0x9e37_79b9_7f4a_7c15),
        k1: k.wrapping_mul(0xbf58_476d_1ce4_e5b9),
    }
}

/// Whoever knows the number of his own socket and that of another cannot tell
/// whether they share their places: no distance makes it likelier than the one
/// in 768 of chance, on any host.
#[test]
fn no_distance_between_two_sockets_makes_them_share_places() {
    // Within a block of 4096, over its end, and in the blocks of other CPUs.
    let near = (1..=4096u64).filter(|d| d % 96 == 0 || d.is_power_of_two());
    let far = (1..64u64).map(|cpu| cpu * 4096);
    for d in near.chain(far) {
        let shared = (1..3000u64)
            .filter(|k| {
                let (c, key) = (k * 7919, host_key(*k));
                sock_row(c, &key) == sock_row(c + d, &key)
            })
            .count();
        // 3.9 by chance.
        assert!(shared < 20, "{d} apart: on {shared} of 2999 hosts");
        let shared = (1..3000u64)
            .filter(|c| sock_row(c * 7919, &HASH_KEY) == sock_row(c * 7919 + d, &HASH_KEY))
            .count();
        assert!(shared < 20, "{d} apart: {shared} of 2999 pairs on one host");
    }
}

/// Linux gives each CPU 4096 cookies at a time. Neither the sockets of CPUs at
/// the same place in their blocks nor those one CPU opens in a row crowd into
/// the same places.
#[test]
fn sockets_of_many_cpus_spread_over_dns_sock() {
    let most = |cookies: &mut dyn Iterator<Item = u64>, key: &DnsHashKey| {
        let mut at = HashMap::new();
        for c in cookies {
            *at.entry(sock_row(c, key)).or_insert(0) += 1;
        }
        at.into_values().max().unwrap_or(0)
    };
    for k in 1..3000u64 {
        let key = host_key(k);
        // By chance, 5 of 64 in one group happens on one host in 45,000.
        let level = most(&mut (0..64).map(|cpu| cpu * 4096 + 77), &key);
        assert!(level <= DNS_SOCK_WAYS, "key {k}: {level} CPUs in one group");
        let row = most(&mut (0..64).map(|i| k * 4096 + i), &key);
        assert!(
            row <= DNS_SOCK_WAYS + 1,
            "key {k}: {row} sockets in one group"
        );
    }
}

/// Who can read the cookies of his own sockets cannot tell which rows they
/// have.
#[test]
fn the_rows_of_a_socket_depend_on_the_hosts_key() {
    let other = DnsHashKey { k0: 1, k1: 2 };
    let same = (0..1000u64)
        .filter(|c| sock_row(*c, &HASH_KEY) == sock_row(*c, &other))
        .count();
    assert!(same < 20, "{same} of 1000 sockets");
}

/// `DNS_SOCK` as the `connect` and `sendmsg` programs fill it.
#[derive(Default)]
struct Socks(HashMap<u64, DnsSockVal>);

impl Socks {
    /// A query from `cookie` at `ms`. Returns the key of its row.
    fn ask(&mut self, cookie: u64, ms: u64) -> u64 {
        self.put(cookie, owner(cookie as u32 & 0xffff, 0), ms)
    }

    fn put(&mut self, cookie: u64, who: DnsSockVal, ms: u64) -> u64 {
        let (at, free) = sock_place(cookie, &HASH_KEY, |k| self.0.get(&k).copied());
        let old = self.0.insert(at, who.marked(cookie, &HASH_KEY, ms << 20));
        assert_eq!(free, old.is_none());
        at
    }

    fn knows(&self, cookie: u64) -> bool {
        let first = sock_row(cookie, &HASH_KEY);
        (first..first + DNS_SOCK_WAYS).any(|k| {
            let row = self.0.get(&k);
            row.is_some_and(|v| v.unmarked(cookie, &HASH_KEY).is_some())
        })
    }
}

/// Seven sockets that share all their places.
fn group_of_seven() -> Vec<u64> {
    let first = sock_row(1, &HASH_KEY);
    let mates = (1..).filter(|c| sock_row(*c, &HASH_KEY) == first);
    mates.take(7).collect()
}

/// An unconnected socket runs the hook at each send. It must not take a second
/// place: a busy one would push out all others of its group.
#[test]
fn a_socket_that_asks_again_reuses_its_row() {
    let c = group_of_seven();
    let mut socks = Socks::default();
    // While places are free, and from each of the four.
    for (i, own) in c[..4].iter().enumerate() {
        let at = socks.ask(*own, 1 + i as u64);
        for ms in 10..20 {
            assert_eq!(socks.ask(*own, ms), at, "socket {i}");
        }
        assert_eq!(socks.0.len(), i + 1);
    }
    // In a full group, as its oldest and as its newest.
    for ms in 20..40 {
        socks.ask(c[1], ms);
        assert!(c[..4].iter().all(|c| socks.knows(*c)), "at {ms} ms");
    }
}

/// A new socket takes a free place, then that of the socket whose last query
/// is the oldest, and only that one's.
#[test]
fn a_new_socket_takes_the_oldest_place() {
    let c = group_of_seven();
    let mut socks = Socks::default();
    let at: HashSet<u64> = (0..4).map(|i| socks.ask(c[i], 1 + i as u64)).collect();
    assert_eq!(at.len(), 4, "free places first");
    let first = sock_row(c[0], &HASH_KEY);
    assert!(
        at.iter()
            .all(|k| (first..first + DNS_SOCK_WAYS).contains(k))
    );
    // 0 asks again: 1 is the oldest now, then 2, then 3.
    socks.ask(c[0], 10);
    for (new, gone) in [(4, 1), (5, 2), (6, 3)] {
        assert!(socks.knows(c[gone]));
        socks.ask(c[new], 10 + new as u64);
        assert!(socks.knows(c[new]) && !socks.knows(c[gone]), "{new}");
    }
    assert!(socks.knows(c[0]) && socks.0.len() == 4);
}

/// The time of one socket's row written into another's, which took the place
/// just before: it is not read as the first one's, with the other's process.
#[test]
fn a_refresh_over_a_replaced_row_does_not_name_the_wrong_process() {
    let row = |cookie, tgid, now| {
        let who = DnsSockVal {
            tgid,
            tags: 1,
            session: SessionRef {
                root_tgid: tgid - 1,
                _pad: 0,
                root_start_ns: 1,
            },
            last_ns: 0,
        };
        who.marked(cookie, &HASH_KEY, now)
    };
    let (first, second) = (5_000, 5_768);
    let mut at = row(second, 200, 9 << 30);
    at.last_ns = row(first, 100, 10 << 30).last_ns;
    assert_eq!(at.unmarked(first, &HASH_KEY), None);
}

/// The owner of a namespace can pick the pid that asks in it, and the number of
/// his socket. A row put together from his and one of the host's would count his
/// resolver's answers as the host's.
const OWN: u64 = 5_000;
const HOSTS: u64 = 5_001;
const HOST_PID: u32 = 4_321;

fn owner(tgid: u32, scope: u32) -> DnsSockVal {
    DnsSockVal {
        tgid,
        tags: 1,
        session: SessionRef {
            root_tgid: 0,
            _pad: scope,
            root_start_ns: 0,
        },
        last_ns: 0,
    }
}

fn random_key(n: u64) -> DnsHashKey {
    let half = |i| {
        let mut random = Sip13::new(&HASH_KEY);
        random.block(2 * n + i);
        random.finish(0)
    };
    DnsHashKey {
        k0: half(0),
        k1: half(1),
    }
}

/// The host's row with the time that a refresh wrote for his.
fn late(tgid: u32, scope: u32, key: &DnsHashKey) -> DnsSockVal {
    DnsSockVal {
        last_ns: owner(tgid, scope).marked(OWN, key, 10 << 30).last_ns,
        ..owner(HOST_PID, 0).marked(HOSTS, key, 9 << 30)
    }
}

/// The pids whose exclusive or with `scope` is the host's one.
fn pids_that_cancel(scope: u32) -> impl Iterator<Item = u32> {
    (0..4).map(move |high| (scope ^ HOST_PID) | high << 20)
}

#[test]
fn no_choice_of_pid_makes_up_for_the_scope() {
    for scope in [1, 2, 4_096, 4_097, 8_193] {
        for pid in pids_that_cancel(scope) {
            let row = late(pid, scope, &HASH_KEY).unmarked(OWN, &HASH_KEY);
            assert_eq!(row, None, "scope {scope}, pid {pid}");
        }
    }
}

/// As above, with the places of `DNS_SOCK`: a reply finds his row, one query of
/// the host takes the place, and the time for his row goes into the host's.
#[test]
fn one_replacement_does_not_give_the_hosts_scope() {
    let c = group_of_seven();
    for scope in [1, 2, 4_096, 4_097, 8_193] {
        for pid in pids_that_cancel(scope) {
            let mut socks = Socks::default();
            let at = socks.put(c[0], owner(pid, scope), 1);
            for i in 1..4 {
                socks.put(c[i], owner(HOST_PID, 0), 1 + i as u64);
            }
            let his = socks.0[&at].unmarked(c[0], &HASH_KEY).unwrap();
            assert_eq!(socks.put(c[4], owner(HOST_PID, 0), 200), at);
            let time = his.marked(c[0], &HASH_KEY, 201 << 20).last_ns;
            socks.0.get_mut(&at).unwrap().last_ns = time;
            assert!(!socks.knows(c[0]), "scope {scope}, pid {pid}");
        }
    }
}

/// His row, read while the host's is written over it: only the pid is his.
#[test]
fn no_choice_of_pid_makes_up_for_the_socket() {
    let pid = HOST_PID ^ (OWN ^ HOSTS) as u32;
    let torn = DnsSockVal {
        tgid: owner(pid, 1).marked(OWN, &HASH_KEY, 9 << 30).tgid,
        ..owner(HOST_PID, 0).marked(HOSTS, &HASH_KEY, 9 << 30)
    };
    assert_eq!(torn.unmarked(OWN, &HASH_KEY), None);
}

/// A half-written row again: his pid, then the host's scope and time. He can own
/// both sockets and open as many as he likes, so he can choose both cookies. One
/// of his passes at each key. None may do so at many: here for one process
/// whose cookies are 2^20 and more apart, and for pids in a small ratio.
#[test]
fn no_choice_of_cookie_passes_at_many_keys() {
    const KEYS: u64 = 1 << 18;
    for (own, host, far) in [
        (4_321, 4_321, 1 << 20),
        (4_321, 4_321, 1_023 << 20),
        (200_000, 120_000, 0),
        (120_000, 40_000, 0),
        (120_000, 40_000, 1 << 20),
        // The pid and the cookie differ by the same: two halves of the key.
        (4_320, 4_321, 1 << 20),
    ] {
        let mut passes: HashMap<u64, u32> = HashMap::new();
        for n in 0..KEYS {
            let key = random_key(n);
            let torn = |cookie| DnsSockVal {
                tgid: owner(own, 1).marked(cookie, &key, 0).tgid,
                ..owner(host, 0).marked(HOSTS, &key, 0)
            };
            // What the host's mark has more than his own would have.
            let mark = owner(own, 0).marked(far, &key, 0).last_ns;
            let theirs = torn(far).last_ns;
            let fits = [theirs.wrapping_sub(mark), theirs ^ mark]
                .map(|low| far | (low & 0xf_ffff))
                .into_iter()
                .find(|c| torn(*c).unmarked(*c, &key).is_some());
            *passes.entry(fits.expect("one passes")).or_default() += 1;
        }
        let most = passes.values().max().unwrap();
        assert!(*most < 16, "pids {own} and {host}, {far}: {most} of {KEYS}");
    }
}

/// 20 bits cannot tell all pids apart: a few fit any scope. Which ones they are
/// differs from host to host, so nobody can work them out.
#[test]
fn the_pids_that_fit_depend_on_the_hosts_key() {
    let mut fits: Vec<u32> = Vec::new();
    for host in 1..=8 {
        let key = random_key(host);
        let fit = |pid: &u32| late(*pid, 4_096, &key).unmarked(OWN, &key).is_some();
        fits.extend((1..1 << 22).filter(fit));
    }
    let pids: HashSet<&u32> = fits.iter().collect();
    assert!(fits.len() < 100, "{} on 8 hosts", fits.len());
    assert_eq!(pids.len(), fits.len(), "one pid on two hosts: {fits:?}");
}

/// A row says whose it is and gives back what was stored.
#[test]
fn a_dns_sock_row_is_one_sockets() {
    let who = DnsSockVal {
        tgid: (1 << 22) - 1,
        tags: 7,
        session: SessionRef {
            root_tgid: 4_194_303,
            _pad: 9,
            root_start_ns: 5,
        },
        last_ns: 0,
    };
    let now = 0x12_3456_789a;
    let cookie = 0xab_cdef_0123;
    let row = who.marked(cookie, &HASH_KEY, now);
    assert_eq!(
        row.unmarked(cookie, &HASH_KEY),
        Some(DnsSockVal {
            last_ns: row.last_ns,
            ..who
        })
    );
    // Any of the 40 bits it keeps.
    for bit in 0..40 {
        assert_eq!(
            row.unmarked(cookie ^ 1 << bit, &HASH_KEY),
            None,
            "bit {bit}"
        );
    }
    // A row read while another one is written over it.
    let mut torn = row;
    torn.session._pad = 0;
    assert_eq!(torn.unmarked(cookie, &HASH_KEY), None);
    // What 0.1.0-rc.4 takes for a boot time: never more than 1 ms ahead.
    assert!(row.last_ns >> 20 == now >> 20);
    // A socket that sends again later has the newer row.
    assert!(who.marked(cookie, &HASH_KEY, now + (1 << 20)).last_ns > row.last_ns);
}

#[test]
fn net_stat_indices_are_pinned() {
    assert_eq!(net_stat::LEN, 19);
    assert_eq!(net_stat::RING_FULL, 0);
    assert_eq!(net_stat::DNS_SEEN, 15);
    assert_eq!(net_stat::UDP_CONNECT_UNSPEC, 16);
    assert_eq!(net_stat::UDP_SEND_UNSPEC, 17);
    assert_eq!(net_stat::WOULD_DENY_LOST, 18);
}

#[test]
fn v4_mapped_is_the_rfc_4291_form() {
    let m = v4_mapped([127, 0, 0, 1]);
    assert_eq!(&m[..10], &[0u8; 10]);
    assert_eq!(&m[10..], &[0xff, 0xff, 127, 0, 0, 1]);
}

/// SipHash-1-3 over raw bytes through the public block interface, the way
/// `dns_name_hash` drives it but without lower-casing.
fn sip13_raw(key: &DnsHashKey, bytes: &[u8]) -> u64 {
    let mut s = Sip13::new(key);
    let (blocks, rest) = bytes.as_chunks::<8>();
    for c in blocks {
        s.block(u64::from_le_bytes(*c));
    }
    let mut tail = (bytes.len() as u64 & 0xff) << 56;
    for (i, b) in rest.iter().enumerate() {
        tail |= u64::from(*b) << (8 * i);
    }
    s.finish(tail)
}

#[test]
fn sip13_matches_reference_vectors() {
    use core::hash::Hasher;
    let key = DnsHashKey {
        k0: 0x0706050403020100,
        k1: 0x0f0e0d0c0b0a0908,
    };
    let bytes: Vec<u8> = (0..=254u8).collect();
    for n in [0usize, 1, 7, 8, 15, 255] {
        let mut reference = siphasher::sip::SipHasher13::new_with_keys(key.k0, key.k1);
        reference.write(&bytes[..n]);
        assert_eq!(
            sip13_raw(&key, &bytes[..n]),
            reference.finish(),
            "{n} bytes"
        );
    }
}

#[test]
fn dns_name_hash_ignores_case() {
    let k = DnsHashKey { k0: 7, k1: 9 };
    let lower = dns_name_hash(&k, b"\x04pypi\x03org");
    assert_eq!(dns_name_hash(&k, b"\x04PyPI\x03Org"), lower);
    assert_ne!(dns_name_hash(&k, b"\x04pypj\x03org"), lower);
    // Lower-casing is the only difference from the raw hash.
    assert_eq!(lower, sip13_raw(&k, b"\x04pypi\x03org"));
}

/// The kernel parser's walk: all 32 words of a zero-padded 256-byte
/// buffer, a mask deciding whether each is hashed (`dns.rs::hash_name`).
#[test]
fn masked_fixed_length_hash_matches_dns_name_hash() {
    let key = DnsHashKey {
        k0: 0x1122_3344_5566_7788,
        k1: 0x99aa_bbcc_ddee_ff00,
    };
    let bytes: Vec<u8> = (0..254u32).map(|i| b'a' + (i % 26) as u8).collect();
    for l in [0usize, 1, 7, 8, 9, 16, 63, 64, 247, 248, 253, 254] {
        let mut buf = [0u8; 256];
        buf[..l].copy_from_slice(&bytes[..l]);
        let blocks = (l / 8) as u64;
        let mut s = Sip13::new(&key);
        let mut tail = 0u64;
        for (w, c) in buf.as_chunks::<8>().0.iter().enumerate() {
            let word = u64::from_le_bytes(*c);
            let whole = if (w as u64) < blocks { u64::MAX } else { 0 };
            s.block_if(word, whole);
            tail |= word & !whole;
        }
        let got = s.finish(tail | ((l as u64) << 56));
        assert_eq!(got, dns_name_hash(&key, &bytes[..l]), "length {l}");
    }
}

#[test]
fn dotted_to_wire_cases() {
    let wire = |n: &str| dotted_to_wire(n).map(|(b, len)| b[..len].to_vec());
    assert_eq!(wire("PyPI.org"), Some(b"\x04PyPI\x03org".to_vec()));
    assert_eq!(wire("a"), Some(b"\x01a".to_vec()));
    let label64 = format!("{}.test", "a".repeat(64));
    let name256 = vec![
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(62),
        "a".into(),
    ]
    .join(".");
    assert_eq!(name256.len(), 256);
    for bad in ["", "a..b", ".a", label64.as_str(), name256.as_str()] {
        assert_eq!(wire(bad), None, "{bad:?}");
    }
}
