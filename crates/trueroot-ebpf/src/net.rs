//! W4 (network): the cgroup programs' shared code.
//!
//! The net programs read lineage from `LINEAGE_BY_TGID` only, read no BTF
//! offset global and call no `bpf_probe_read_kernel`, so they load at every
//! tier. All their counters are in `NET_STATS`.

use aya_ebpf::{
    EbpfContext,
    helpers::{
        bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        generated::{bpf_get_socket_cookie, bpf_ktime_get_boot_ns, bpf_skb_load_bytes},
    },
    programs::{SkBuffContext, SockAddrContext},
};
use trueroot_common::net::{
    DnsSockVal, FlowKey, FlowVal, RawNetConn, net_stat, op as net_op, v4_mapped, verdict,
};
use trueroot_common::{KIND_NET_CONN, SessionRef};

use crate::events::{RingId, fill_header_net, reserve_alert_raw, stamp_seq};
use crate::maps::{DNS_RESOLVERS, DNS_SOCK, EVENTS, LINEAGE_BY_TGID, NET_FLOWS, NET_STATS};

const IPPROTO_UDP: u8 = 17;
const DNS_PORT: u16 = 53;
const NO_SESSION: SessionRef = SessionRef {
    root_tgid: 0,
    _pad: 0,
    root_start_ns: 0,
};

/// Adds one to the calling CPU's `NET_STATS[idx]`.
#[inline(always)]
pub fn count(idx: u32) {
    if let Some(p) = NET_STATS.get_ptr_mut(idx) {
        // SAFETY: a per-CPU slot of a live map value.
        unsafe { *p += 1 };
    }
}

/// The destination of a `connect4`/`sendmsg4` call, v4-mapped.
#[inline(always)]
fn dest4(ctx: &SockAddrContext) -> ([u8; 16], u8) {
    // SAFETY: a context field every IPv4 sock_addr attach type may read.
    let ip = unsafe { (*ctx.sock_addr).user_ip4 };
    (v4_mapped(ip.to_ne_bytes()), 4)
}

/// The destination of a `connect6`/`sendmsg6` call. A v4-mapped address
/// is family 4, so it shares the flow row of the plain IPv4 destination.
#[inline(always)]
fn dest6(ctx: &SockAddrContext) -> ([u8; 16], u8) {
    let mut daddr = [0u8; 16];
    let mut i = 0;
    while i < 4 {
        // SAFETY: a context field every IPv6 sock_addr attach type may
        // read, one 4-byte word at a time.
        let w = unsafe { (*ctx.sock_addr).user_ip6[i] }.to_ne_bytes();
        daddr[i * 4] = w[0];
        daddr[i * 4 + 1] = w[1];
        daddr[i * 4 + 2] = w[2];
        daddr[i * 4 + 3] = w[3];
        i += 1;
    }
    let mut mapped = daddr[10] == 0xff && daddr[11] == 0xff;
    let mut j = 0;
    while j < 10 {
        mapped &= daddr[j] == 0;
        j += 1;
    }
    (daddr, if mapped { 4 } else { 6 })
}

/// `0.0.0.0` (v4-mapped) or `::`. Bytes 0..12 of a family-4 address are
/// the fixed v4-mapped prefix, so only its last four are checked.
#[inline(always)]
fn unspecified(daddr: &[u8; 16], family: u8) -> bool {
    let mut zero = (daddr[12] | daddr[13] | daddr[14] | daddr[15]) == 0;
    if family == 6 {
        let mut i = 0;
        while i < 12 {
            zero &= daddr[i] == 0;
            i += 1;
        }
    }
    zero
}

/// `connect4/6` (`op::CONNECT`) and `sendmsg4/6` (`op::SENDMSG`); `family`
/// is the attach type's. 1 (the call proceeds) unless
/// [`crate::egress::evaluate`] says deny, which is 0 (`EPERM`).
///
/// Counts the call, adds it to the process's `NET_FLOWS` row, and for a
/// tagged process evaluates the egress rules and emits one `RawNetConn`
/// carrying the verdict. The row's count is a plain add: two threads of
/// one process on two CPUs can lose one. A denied call is still counted,
/// and is still denied when the ring is full.
#[inline(always)]
pub fn on_sock_addr(ctx: &SockAddrContext, family: u8, op: u8) -> i32 {
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let uid = bpf_get_current_uid_gid() as u32;
    // SAFETY: a helper taking nothing.
    let now = unsafe { bpf_ktime_get_boot_ns() };
    let (daddr, family) = if family == 4 { dest4(ctx) } else { dest6(ctx) };
    // SAFETY: context fields every sock_addr attach type may read. The
    // port is 16 bits in network order.
    let (dport, proto) = unsafe {
        (
            u16::from_be((*ctx.sock_addr).user_port as u16),
            (*ctx.sock_addr).protocol as u8,
        )
    };
    count(if op == net_op::CONNECT {
        net_stat::CONN_SEEN
    } else {
        net_stat::SEND_SEEN
    });
    // A send on a connected UDP socket that carries a control message
    // runs this hook with no address: all zero, port 0 (#47). Its connect
    // was counted and evaluated already, so it is no flow and no verdict.
    if op == net_op::SENDMSG && dport == 0 && unspecified(&daddr, family) {
        count(net_stat::UDP_SEND_UNSPEC);
        return 1;
    }

    // SAFETY: a live map value; copied out at once.
    let lineage = LINEAGE_BY_TGID.get_ptr(&tgid).map(|p| unsafe { *p });
    let tags = lineage.map_or(0, |l| l.tags);

    // A UDP connect sends nothing; to the unspecified address it is
    // glibc's RFC 6724 source probe (#36), not a flow. A tagged process
    // still gets its policy verdict and event below.
    if op == net_op::CONNECT && proto == IPPROTO_UDP && unspecified(&daddr, family) {
        count(net_stat::UDP_CONNECT_UNSPEC);
    } else {
        let key = FlowKey {
            tgid,
            dport,
            family,
            proto,
            daddr,
        };
        // Userspace tells a UDP row of connects only (no packet seen) from
        // one with an unconnected send by `connects == count` (#42).
        let connect = u32::from(op == net_op::CONNECT);
        match NET_FLOWS.get_ptr_mut(&key) {
            // SAFETY: a live map value.
            Some(v) => unsafe {
                (*v).count += 1;
                (*v).connects += connect;
                (*v).last_ns = now;
                (*v).tags = tags;
            },
            None => {
                let v = FlowVal {
                    count: 1,
                    first_ns: now,
                    last_ns: now,
                    tags,
                    connects: connect,
                };
                if NET_FLOWS.insert(&key, &v, 0).is_err() {
                    count(net_stat::FLOW_FULL);
                }
            }
        }
    }

    // A send or connect to a resolver: the socket a reply may be learned
    // from, and who asked.
    if dport == DNS_PORT && DNS_RESOLVERS.get_ptr(&daddr).is_some() {
        // SAFETY: helper taking the program's own context.
        let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
        let session = match lineage {
            Some(l) if l.pkg_session.root_tgid != 0 => l.pkg_session,
            Some(l) => l.agent_session,
            None => NO_SESSION,
        };
        let who = DnsSockVal {
            tgid,
            tags,
            session,
            last_ns: now,
        };
        if DNS_SOCK.insert(&cookie, &who, 0).is_err() {
            count(net_stat::DNS_SOCK_FULL);
        }
    }

    let Some(l) = lineage.filter(|l| l.tags != 0) else {
        return 1;
    };
    let v = crate::egress::evaluate(l.tags, tgid, &l, &daddr, dport, now);
    let ret = if v.deny { 0 } else { 1 };
    // Not `events::reserve` or `reserve_alert`: those count a full ring into
    // `DROPS`, and the net programs count into `NET_STATS` only.
    let alert = v.verdict == verdict::WOULD_DENY;
    let room = if alert {
        reserve_alert_raw::<RawNetConn>()
    } else {
        EVENTS
            .reserve_untyped::<RawNetConn>(0)
            .map(|e| (e, RingId::Events))
    };
    let Some((mut e, ring)) = room else {
        count(if alert {
            net_stat::WOULD_DENY_LOST
        } else {
            net_stat::RING_FULL
        });
        return ret;
    };
    let r = e.as_mut_ptr();
    // SAFETY: the reservation is `size_of::<RawNetConn>()` writable bytes,
    // and the type is valid when all-zero.
    unsafe {
        core::ptr::write_bytes(r, 0, 1);
        fill_header_net(
            &raw mut (*r).hdr,
            KIND_NET_CONN,
            size_of::<RawNetConn>() as u32,
            tgid,
            uid,
            &l,
        );
        stamp_seq(&raw mut (*r).hdr, ring);
        (*r).hdr.ts_boot_ns = now;
        (*r).daddr = daddr;
        (*r).dport = dport;
        (*r).family = family;
        (*r).proto = proto;
        (*r).op = op;
        (*r).grade = v.grade;
        (*r).verdict = v.verdict;
        (*r).reason = v.reason;
        (*r).rule_idx = v.rule_idx;
        (*r).mode = v.mode;
        (*r).effective = v.effective;
        (*r).policy_gen = v.policy_gen;
        (*r).name_hash = v.name_hash;
        (*r).count = 1;
    }
    e.submit(0);
    ret
}

/// One byte of the packet at `off` (the network header is at 0).
#[inline(always)]
fn skb_u8(ctx: &SkBuffContext, off: u32) -> Option<u8> {
    let mut b = 0u8;
    // SAFETY: the destination is one writable byte.
    let r = unsafe { bpf_skb_load_bytes(ctx.as_ptr().cast(), off, (&raw mut b).cast(), 1) };
    (r == 0).then_some(b)
}

/// A big-endian `u16` of the packet at `off`.
#[inline(always)]
fn skb_be16(ctx: &SkBuffContext, off: u32) -> Option<u16> {
    let mut b = [0u8; 2];
    // SAFETY: the destination is two writable bytes.
    let r = unsafe { bpf_skb_load_bytes(ctx.as_ptr().cast(), off, b.as_mut_ptr().cast(), 2) };
    (r == 0).then_some(u16::from_be_bytes(b))
}

/// The offset of the UDP header when the packet is UDP over IPv4 or IPv6.
/// An IPv6 packet with an extension header before UDP is not followed.
#[inline(always)]
fn udp_offset(ctx: &SkBuffContext) -> Option<u32> {
    let first = skb_u8(ctx, 0)?;
    match first >> 4 {
        4 => (skb_u8(ctx, 9)? == IPPROTO_UDP).then_some(u32::from(first & 0xf) * 4),
        6 => (skb_u8(ctx, 6)? == IPPROTO_UDP).then_some(40),
        _ => None,
    }
}

/// The body of `test_skb_drop`: 0 (drop) for a UDP packet from port 53 to
/// port 5399, else 1. Reads no map.
#[inline(always)]
pub fn test_drop(ctx: &SkBuffContext) -> i32 {
    let Some(udp) = udp_offset(ctx) else {
        return 1;
    };
    if skb_be16(ctx, udp) == Some(DNS_PORT) && skb_be16(ctx, udp + 2) == Some(5399) {
        return 0;
    }
    1
}
