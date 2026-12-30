//! W4 (network): the kernel/userspace contract of the cgroup programs.
//!
//! Addresses are 16 bytes everywhere; IPv4 is stored v4-mapped
//! (`::ffff:a.b.c.d`, [`v4_mapped`]), so an IPv4 destination and its
//! IPv4-mapped IPv6 form share one key. Ports are host order.

use crate::{EventHeader, SessionRef};

/// Index into `NET_STATS` (per-CPU `u64`).
pub mod net_stat {
    /// A `RawDnsLearn`, or a `RawNetConn` that no rule would deny, the ring
    /// buffer had no room for.
    pub const RING_FULL: u32 = 0;
    /// A flow row `NET_FLOWS` had no room for.
    pub const FLOW_FULL: u32 = 1;
    /// An answer `DNS_LEARNED` had no room for.
    pub const DNS_FULL: u32 = 2;
    /// A reply whose parse ran out of steps.
    pub const DNS_BUDGET: u32 = 3;
    /// A reply with the TC bit set.
    pub const DNS_TRUNCATED: u32 = 4;
    /// A reply with a length or pointer outside the packet.
    pub const DNS_MALFORMED: u32 = 5;
    /// A reply skipped because the per-CPU parse state was in use.
    pub const DNS_BUSY: u32 = 6;
    /// A reply from an address that is not a configured resolver.
    pub const DNS_UNTRUSTED_SOURCE: u32 = 7;
    /// A reply to a socket no query was seen from: it has no row, and there
    /// was room for one.
    pub const DNS_NO_QUERY: u32 = 8;
    /// A reply to a socket without a row, all of whose places in `DNS_SOCK`
    /// others have taken: it was not learned. Once some thousand sockets have
    /// asked, every place is taken, and this also counts what was
    /// [`DNS_NO_QUERY`] before: a reply to a socket that asked before the
    /// daemon started, or a packet nobody asked for. Or a query socket that
    /// found no room, because an earlier release had filled the map.
    pub const DNS_SOCK_FULL: u32 = 9;
    /// A new `(name, address)` row in `DNS_LEARNED`.
    pub const DNS_LEARNED: u32 = 10;
    pub const EGRESS_WOULD_DENY: u32 = 11;
    pub const EGRESS_NO_DNS: u32 = 12;
    /// Every `connect4/6` call seen.
    pub const CONN_SEEN: u32 = 13;
    /// Every `sendmsg4/6` call seen.
    pub const SEND_SEEN: u32 = 14;
    /// Every UDP packet from port 53 seen on ingress.
    pub const DNS_SEEN: u32 = 15;
    /// A UDP `connect4/6` to the unspecified address, given no flow row:
    /// glibc `getaddrinfo` probes source addresses this way (RFC 6724
    /// sorting) and sends nothing, e.g. sshd's passive listen addresses.
    pub const UDP_CONNECT_UNSPEC: u32 = 16;
    /// A `sendmsg4/6` with no destination (all zero, port 0), given no flow
    /// row: a send on a connected UDP socket that carries a control
    /// message runs the hook this way (#47).
    pub const UDP_SEND_UNSPEC: u32 = 17;
    /// A `RawNetConn` that a rule would deny, and that neither `EVENTS` nor
    /// `ALERTS` had room for: a lost alert.
    pub const WOULD_DENY_LOST: u32 = 18;
    pub const LEN: u32 = 19;
}

pub const NET_FLOWS_MAX: u32 = 16_384;
pub const DNS_LEARNED_MAX: u32 = 65_536;
pub const DNS_SOCK_MAX: u32 = 4_096;
pub const DNS_RESOLVERS_MAX: u32 = 16;
pub const EGRESS_RULES_MAX: usize = 8;
pub const EGRESS_SETS_MAX: usize = 8;
pub const SET_NAMES_MAX: usize = 16;
pub const SET_CIDRS_MAX: usize = 4;
pub const SET_PORTS_MAX: usize = 4;
pub const DNS_TTL_MIN_S: u32 = 60;
pub const DNS_TTL_MAX_S: u32 = 3_600;
pub const DNS_NAME_MAX: usize = 255;

/// `NET_FLOWS` key: one row per process, destination, port and protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct FlowKey {
    pub tgid: u32,
    pub dport: u16,
    /// 4 or 6. A v4-mapped IPv6 destination is 4.
    pub family: u8,
    /// `IPPROTO_TCP` (6) or `IPPROTO_UDP` (17).
    pub proto: u8,
    pub daddr: [u8; 16],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct FlowVal {
    /// Connects and unconnected sends.
    pub count: u64,
    pub first_ns: u64,
    pub last_ns: u64,
    pub tags: u32,
    /// The connects among `count` (the former `_pad`). A UDP row whose
    /// calls were all connects saw no packet leave: a connected socket's
    /// sends run no hook (#42).
    pub connects: u32,
}

/// `DNS_LEARNED` key: an address the resolver returned for a queried name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct DnsKey {
    /// [`dns_name_hash`] of the question name, [`in_scope`] of the network
    /// namespace that asked.
    pub name_hash: u64,
    pub addr: [u8; 16],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct DnsVal {
    pub expires_ns: u64,
    /// The process whose socket sent the query.
    pub q_tgid: u32,
    pub q_tags: u32,
    /// That process's package session, else its agent session, else zero.
    /// Its `_pad` is the [`netns_scope`] of the socket.
    pub q_session: SessionRef,
}

/// `DNS_SOCK` value, keyed by [`sock_row`]: a socket that sent to a
/// resolver on port 53. In the map it is [`DnsSockVal::marked`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct DnsSockVal {
    pub tgid: u32,
    pub tags: u32,
    /// As `DnsVal.q_session`.
    pub session: SessionRef,
    /// Boot time of the last send, in the map in steps of 2^20 ns (1 ms).
    pub last_ns: u64,
}

/// Rows a socket can be in; a new one takes the oldest.
pub const DNS_SOCK_WAYS: u64 = 4;

/// `4 * 768` is three quarters of `DNS_SOCK`. The rest is for 0.1.0-rc.4,
/// which puts no socket in a full map: after a rollback it has 1024 free rows
/// until its first sweep, one flow window after its start, deletes the old
/// ones. That is enough for about 17 new query sockets a second
/// (docs/limitations.md).
const DNS_SOCK_BUCKETS: u64 = 768;

/// The first of the [`DNS_SOCK_WAYS`] keys of the socket with `cookie`; the
/// others follow. A user can read the cookies of his own sockets and work out
/// those of others, because Linux counts them up. So the place is a keyed hash
/// of the whole cookie: which sockets share places cannot be told from their
/// cookies. What is seen of it says nothing about `key`, which hashes the
/// names too. The top bit keeps the keys apart from the plain cookies that
/// 0.1.0-rc.4 and before used.
#[inline(always)]
pub fn sock_row(cookie: u64, key: &DnsHashKey) -> u64 {
    let mut hash = Sip13::new(key);
    hash.block(cookie);
    // The top byte is the length of a name: none of two words has this one.
    let group = hash.finish(0xff << 56) % DNS_SOCK_BUCKETS;
    (1 << 63) | (group * DNS_SOCK_WAYS)
}

/// The key under which the socket with `cookie` gets its row: its own row's,
/// else that of a free place, else that of the oldest row in its
/// [`DNS_SOCK_WAYS`] places. The second value says that the place was free. `row`
/// looks a key up in `DNS_SOCK`.
#[inline(always)]
pub fn sock_place(
    cookie: u64,
    key: &DnsHashKey,
    row: impl Fn(u64) -> Option<DnsSockVal>,
) -> (u64, bool) {
    let first = sock_row(cookie, key);
    let (mut to, mut oldest) = (first, u64::MAX);
    let mut i = 0;
    while i < DNS_SOCK_WAYS {
        let age = match row(first + i) {
            Some(v) if v.unmarked(cookie, key).is_some() => 0,
            Some(v) => v.last_ns,
            None => 1,
        };
        if age < oldest {
            (to, oldest) = (first + i, age);
        }
        i += 1;
    }
    (to, oldest == 1)
}

/// Linux has no pid of more bits (`PID_MAX_LIMIT`).
const PID_BITS: u32 = 22;
const PID: u32 = (1 << PID_BITS) - 1;

impl DnsSockVal {
    /// This row as the map holds it: with 40 bits of the socket's `cookie`,
    /// 20 below the time and 10 above each pid. The scope, the pid and the upper
    /// 20 of the cookie are added to the lower 20 under `key`. So a row with the
    /// pid or the time of one socket and the scope of another passes as the first
    /// one's with a chance of at most about 1 in 2^19, whatever pids and cookies a
    /// user picks. Some do pass at each `key`, but without it nobody can tell
    /// which. (With an exclusive or in place of the additions a few cookies would
    /// pass at far more keys than the rest.)
    #[inline(always)]
    pub const fn marked(mut self, cookie: u64, key: &DnsHashKey, now_ns: u64) -> Self {
        let who = (self.session._pad as u64) << PID_BITS | self.tgid as u64;
        let high = (cookie >> 20) & 0xf_ffff;
        let low = cookie
            .wrapping_add(who.wrapping_mul(key.k1 | 1) >> 44)
            .wrapping_add(high.wrapping_mul(key.k0 | 1) >> 44);
        self.last_ns = (now_ns & !0xf_ffff) | (low & 0xf_ffff);
        self.tgid |= ((cookie >> 20) as u32) << PID_BITS;
        self.session.root_tgid |= ((cookie >> 30) as u32) << PID_BITS;
        self
    }

    /// The row without its marks, or `None` when it is another socket's.
    #[inline(always)]
    pub const fn unmarked(self, cookie: u64, key: &DnsHashKey) -> Option<Self> {
        let mut row = self;
        row.tgid &= PID;
        row.session.root_tgid &= PID;
        let own = row.marked(cookie, key, self.last_ns);
        let diff = (own.last_ns ^ self.last_ns)
            | (own.tgid ^ self.tgid) as u64
            | (own.session.root_tgid ^ self.session.root_tgid) as u64;
        if diff == 0 { Some(row) } else { None }
    }
}

/// `DNS_HASH_KEY[0]`: the host's key for [`dns_name_hash`]. All zero means
/// "not generated yet".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct DnsHashKey {
    pub k0: u64,
    pub k1: u64,
}

/// `NET_CTL[0]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct NetCtl {
    /// 1 while DNS learning is live: the ingress program is attached and
    /// the resolver list is not empty.
    pub dns_live: u32,
    pub _pad: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct EgressCidr {
    pub addr: [u8; 16],
    pub mask: [u8; 16],
}

/// `EGRESS_RULES_*` value. `tag_mask == 0` is an empty slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct EgressRule {
    pub tag_mask: u32,
    /// [`crate::mode`].
    pub mode: u32,
    pub rule_idx: u32,
    /// Bit `i` set: destination set `i` is allowed.
    pub set_mask: u32,
}

/// `EgressSet.n_ports` of a set that matches every port. Any other value
/// is the number of `ports` in use; 0 matches no port.
pub const SET_PORTS_ANY: u32 = u32::MAX;

/// `EGRESS_SETS_*` value: one destination set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct EgressSet {
    /// [`dns_name_hash`] of each name.
    pub names: [u64; SET_NAMES_MAX],
    pub n_names: u32,
    pub n_cidrs: u32,
    pub n_ports: u32,
    pub _pad: u32,
    pub ports: [u16; SET_PORTS_MAX],
    pub cidrs: [EgressCidr; SET_CIDRS_MAX],
}

/// One connect or unconnected send by a tagged lineage ([`op::CONNECT`],
/// [`op::SENDMSG`]), or one drained `NET_FLOWS` row synthesised by the
/// daemon ([`op::FLOW_ROW`], [`op::FLOW_ROW_LATE`]). `hdr.start_ns` is 0:
/// userspace resolves `hdr.tgid`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct RawNetConn {
    pub hdr: EventHeader,
    pub daddr: [u8; 16],
    pub dport: u16,
    pub family: u8,
    pub proto: u8,
    /// [`op`].
    pub op: u8,
    /// [`grade`].
    pub grade: u8,
    /// [`verdict`].
    pub verdict: u8,
    /// [`reason`].
    pub reason: u8,
    pub rule_idx: u32,
    pub mode: u32,
    /// As `RawPolicyMatch.effective`, plus [`EFF_NO_DNS`].
    pub effective: u32,
    pub policy_gen: u32,
    /// The allowlisted name the address was learned for; 0 when none.
    pub name_hash: u64,
    /// Flow rows: the first call of the window. Else 0.
    pub first_ns: u64,
    /// Flow rows: calls in the window. Else 1.
    pub count: u32,
    /// Flow rows: the connects among `count` (`FlowVal.connects`). Else the
    /// [`netns_scope`] of the socket.
    pub connects: u32,
}

/// A `(name, address)` pair `DNS_LEARNED` did not hold before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct RawDnsLearn {
    pub hdr: EventHeader,
    pub addr: [u8; 16],
    pub name_hash: u64,
    /// The record's TTL as sent, before the clamp.
    pub ttl_s: u32,
    pub name_len: u16,
    /// [`netns_id`] of the socket that asked (the former `_pad`).
    pub netns: u16,
    /// The question name in wire format (length-prefixed labels, no root
    /// byte), as sent: not lower-cased.
    pub name: [u8; 256],
}

/// `RawNetConn.op` values.
pub mod op {
    pub const CONNECT: u8 = 0;
    pub const SENDMSG: u8 = 1;
    pub const FLOW_ROW: u8 = 2;
    /// A flow row sent although the exec and exit records from before its
    /// drain may not have been: nothing can say whose pid it was.
    pub const FLOW_ROW_LATE: u8 = 3;
}

/// `RawNetConn.grade` values: whose socket asked for the learned address.
pub mod grade {
    pub const NONE: u8 = 0;
    pub const OWN_SOCKET: u8 = 1;
    pub const HOST_WIDE: u8 = 2;
}

/// `RawNetConn.verdict` values.
pub mod verdict {
    pub const NO_RULE: u8 = 0;
    pub const ALLOWED: u8 = 1;
    pub const WOULD_DENY: u8 = 2;
}

/// `RawNetConn.reason` values. 4 (`literal_ip`) is userspace-only.
pub mod reason {
    pub const NONE: u8 = 0;
    pub const NEVER_LEARNED: u8 = 1;
    pub const EXPIRED: u8 = 2;
    pub const PORT: u8 = 3;
    pub const DNS_UNAVAILABLE: u8 = 5;
}

/// `RawNetConn.effective`: DNS learning is unavailable, nothing is enforced.
pub const EFF_NO_DNS: u32 = 3;

/// A dotted host name in DNS wire format: `"PyPI.org"` becomes
/// `b"\x04PyPI\x03org"` (case kept; [`dns_name_hash`] lower-cases), and
/// the length used. `None` for an empty name, an empty label, a label over
/// 63 bytes or a result over [`DNS_NAME_MAX`].
pub fn dotted_to_wire(name: &str) -> Option<([u8; DNS_NAME_MAX], usize)> {
    let mut out = [0u8; DNS_NAME_MAX];
    let mut len = 0usize;
    for label in name.split('.') {
        let n = label.len();
        if n == 0 || n > 63 || len + 1 + n > DNS_NAME_MAX {
            return None;
        }
        out[len] = n as u8;
        out[len + 1..len + 1 + n].copy_from_slice(label.as_bytes());
        len += 1 + n;
    }
    Some((out, len))
}

/// Which network namespace a DNS answer counts in: 0 for the host's (the
/// initial one), so that its rows read as those of 0.1.0-rc.4 and before.
/// Whoever owns another namespace can put a resolver of their own at a trusted
/// address in it. The kernel counts namespace cookies up and does not reuse
/// them. No branch: each outcome would be a state of its own to the verifier
/// for the rest of the program (docs/spikes/verifier-counts.md).
#[inline(always)]
pub const fn netns_scope(cookie: u64, host_cookie: u64) -> u32 {
    let d = cookie ^ host_cookie;
    d as u32 | (d >> 32) as u32
}

/// `scope` ([`netns_scope`]) in 16 bits, for the names in events: 0 for the
/// host's and no other. Two others can have the same. Linux counts namespace
/// cookies up in blocks of 4096, one block to a CPU: with this divisor the first
/// 500 of each of 127 CPUs differ.
#[inline(always)]
pub const fn netns_id(scope: u32) -> u16 {
    // The carry of adding 2^32 - 1: 0 when `scope` is 0, else 1.
    let other = ((scope as u64 + 0xffff_ffff) >> 32) as u32;
    ((scope - other) % 65_024 + other) as u16
}

/// `name_hash` as `DNS_LEARNED` keys it for `scope` ([`netns_scope`]).
#[inline(always)]
pub const fn in_scope(name_hash: u64, scope: u32) -> u64 {
    name_hash ^ (scope as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

/// `::ffff:a.b.c.d`.
pub const fn v4_mapped(a: [u8; 4]) -> [u8; 16] {
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a[0], a[1], a[2], a[3],
    ]
}

/// Four bytes of an address.
#[inline(always)]
const fn word(a: &[u8; 16], at: usize) -> u64 {
    u32::from_ne_bytes([a[at], a[at + 1], a[at + 2], a[at + 3]]) as u64
}

/// The third [`word`] of a v4-mapped address.
const MAPPED: u64 = u32::from_ne_bytes([0, 0, 0xff, 0xff]) as u64;

/// 4 for a v4-mapped address, else 6. No branch, for the reason
/// [`netns_scope`] has none.
#[inline(always)]
pub const fn addr_family(a: &[u8; 16]) -> u8 {
    let other = word(a, 0) | word(a, 4) | (word(a, 8) ^ MAPPED);
    // The carry of adding 2^32 - 1: 0 when `other` is 0, else 1.
    4 + 2 * ((other + 0xffff_ffff) >> 32) as u8
}

/// 0 for `::` and for a v4-mapped `0.0.0.0`, and for no other address. No
/// branch: the caller takes one, on this and what else it asks.
#[inline(always)]
pub const fn specified(a: &[u8; 16]) -> u64 {
    let w = word(a, 8);
    word(a, 0) | word(a, 4) | word(a, 12) | (w * (w ^ MAPPED))
}

/// SipHash-1-3 state, fed one 8-byte word at a time so the kernel parser
/// and userspace run the same code.
pub struct Sip13 {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
}

impl Sip13 {
    #[inline(always)]
    pub fn new(key: &DnsHashKey) -> Self {
        Self {
            v0: key.k0 ^ 0x736f_6d65_7073_6575,
            v1: key.k1 ^ 0x646f_7261_6e64_6f6d,
            v2: key.k0 ^ 0x6c79_6765_6e65_7261,
            v3: key.k1 ^ 0x7465_6462_7974_6573,
        }
    }

    #[inline(always)]
    fn round(&mut self) {
        self.v0 = self.v0.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(13);
        self.v1 ^= self.v0;
        self.v0 = self.v0.rotate_left(32);
        self.v2 = self.v2.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(16);
        self.v3 ^= self.v2;
        self.v0 = self.v0.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(21);
        self.v3 ^= self.v0;
        self.v2 = self.v2.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(17);
        self.v1 ^= self.v2;
        self.v2 = self.v2.rotate_left(32);
    }

    /// One 8-byte little-endian word; one compression round.
    #[inline(always)]
    pub fn block(&mut self, m: u64) {
        self.v3 ^= m;
        self.round();
        self.v0 ^= m;
    }

    /// [`Self::block`] when `on` is all ones, nothing when it is zero, with
    /// no branch: the kernel parser hashes a name of unknown length in a
    /// fixed number of words, and a branch per word would give the
    /// verifier one path per possible length.
    #[inline(always)]
    pub fn block_if(&mut self, m: u64, on: u64) {
        let mut next = Self {
            v0: self.v0,
            v1: self.v1,
            v2: self.v2,
            v3: self.v3,
        };
        next.block(m);
        self.v0 = (next.v0 & on) | (self.v0 & !on);
        self.v1 = (next.v1 & on) | (self.v1 & !on);
        self.v2 = (next.v2 & on) | (self.v2 & !on);
        self.v3 = (next.v3 & on) | (self.v3 & !on);
    }

    /// `tail` holds the remaining 0 to 7 bytes in its low end and
    /// `total length & 0xff` in its top byte. Three finalisation rounds.
    #[inline(always)]
    pub fn finish(mut self, tail: u64) -> u64 {
        self.block(tail);
        self.v2 ^= 0xff;
        self.round();
        self.round();
        self.round();
        self.v0 ^ self.v1 ^ self.v2 ^ self.v3
    }
}

/// ASCII lower-case of one name byte. A label length (0 to 63) is below
/// `b'A'`, so a whole wire name can be passed through byte by byte.
#[inline(always)]
pub const fn dns_lower(b: u8) -> u8 {
    if b >= b'A' && b <= b'Z' { b | 0x20 } else { b }
}

/// The keyed hash of a DNS name. `wire`: length-prefixed labels, no root
/// byte, any case; lower-cased here.
pub fn dns_name_hash(key: &DnsHashKey, wire: &[u8]) -> u64 {
    let mut s = Sip13::new(key);
    let mut word = 0u64;
    let mut i = 0usize;
    while i < wire.len() {
        word |= (dns_lower(wire[i]) as u64) << (8 * (i & 7));
        if i & 7 == 7 {
            s.block(word);
            word = 0;
        }
        i += 1;
    }
    s.finish(word | ((wire.len() as u64 & 0xff) << 56))
}

/// SAFETY (all impls): as for the crate's other `Pod` types: `#[repr(C)]`,
/// `Copy`, integers and byte arrays only, no implicit padding.
#[cfg(feature = "user")]
mod pod {
    use super::*;

    macro_rules! pod {
        ($($t:ty),* $(,)?) => { $(unsafe impl aya::Pod for $t {})* };
    }

    pod!(
        FlowKey,
        FlowVal,
        DnsKey,
        DnsVal,
        DnsSockVal,
        DnsHashKey,
        NetCtl,
        EgressCidr,
        EgressRule,
        EgressSet,
        RawNetConn,
        RawDnsLearn,
    );
}
