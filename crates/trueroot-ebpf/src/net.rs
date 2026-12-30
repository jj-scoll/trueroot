//! W4 (network): the cgroup programs' shared code.
//!
//! The net programs read lineage from `LINEAGE_BY_TGID`, and from task
//! storage where the kernel lets them ([`NET_TASK_STORAGE`]). They read no
//! BTF offset global and call no `bpf_probe_read_kernel`, so they load at
//! every tier. All their counters are in `NET_STATS`.

use aya_ebpf::{
    EbpfContext,
    bindings::BPF_NOEXIST,
    helpers::{
        bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        generated::{
            bpf_get_current_task_btf, bpf_get_netns_cookie, bpf_get_socket_cookie,
            bpf_ktime_get_boot_ns, bpf_skb_load_bytes, bpf_task_storage_get,
        },
    },
    programs::{SkBuffContext, SockAddrContext},
};
use trueroot_common::net::{
    DNS_SOCK_WAYS, DnsSockVal, FlowKey, FlowVal, RawNetConn, addr_family, net_stat, netns_scope,
    op as net_op, sock_place, specified, v4_mapped, verdict,
};
use trueroot_common::{KIND_NET_CONN, SessionRef, TaskLineage};

use crate::events::{RingId, fill_header_net, reserve_alert_raw, stamp_seq};
use crate::maps::{
    DNS_HASH_KEY, DNS_RESOLVERS, DNS_SOCK, EVENTS, LINEAGE_BY_TGID, NET_FLOWS, NET_STATS,
    TASK_LINEAGE,
};
use crate::offsets::off;

/// 1 where a cgroup `sock_addr` program may read task storage, which the
/// loader asks the kernel (7.0 can, 6.12 cannot). At 0 the verifier drops the
/// calls, which it would refuse.
#[unsafe(no_mangle)]
pub static NET_TASK_STORAGE: u64 = 0;

const IPPROTO_UDP: u8 = 17;
const DNS_PORT: u16 = 53;
const NO_SESSION: SessionRef = SessionRef {
    root_tgid: 0,
    _pad: 0,
    root_start_ns: 0,
};
/// A process without a record: no tags, no session.
const NO_LINEAGE: TaskLineage = TaskLineage {
    tags: 0,
    orphan_of: 0,
    child_tags: 0,
    parent_tgid_at_fork: 0,
    agent_session: NO_SESSION,
    pkg_session: NO_SESSION,
    web_session: NO_SESSION,
};

/// Adds one to the calling CPU's `NET_STATS[idx]`.
#[inline(always)]
pub fn count(idx: u32) {
    if let Some(p) = NET_STATS.get_ptr_mut(idx) {
        // SAFETY: a per-CPU slot of a live map value.
        unsafe { *p += 1 };
    }
}

/// The lineage of the calling process `tgid`.
///
/// Its row is written by the fork program, which the kernel can skip on
/// kernels that run it preemptibly. The child's task storage is written
/// before that by another program (`inherit.rs`), so it is read as well where
/// that is possible. A tag that either has counts: a thread's storage lacks
/// what its leader's gained since.
///
/// [`NO_LINEAGE`] without a record, not an `Option`: the fields of a `None`
/// are undefined, the compiler may still save them to the stack, and the
/// verifier then refuses the program (`!read_ok`).
#[inline(always)]
fn lineage_of(tgid: u32) -> TaskLineage {
    let row = match LINEAGE_BY_TGID.get_ptr(&tgid) {
        // SAFETY: a live map value; copied out at once.
        Some(p) => unsafe { *p },
        None => NO_LINEAGE,
    };
    if off(&NET_TASK_STORAGE) == 0 {
        return row;
    }
    // SAFETY: a `bpf_get_current_task_btf` pointer; flags 0 only looks up.
    let stored = unsafe {
        bpf_task_storage_get(
            TASK_LINEAGE.as_ptr(),
            bpf_get_current_task_btf(),
            core::ptr::null_mut(),
            0,
        )
    }
    .cast::<TaskLineage>();
    if stored.is_null() {
        return row;
    }
    // SAFETY: a non-null storage value, valid for this program run.
    let mut l = unsafe { *stored };
    l.tags |= row.tags;
    l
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
    (daddr, addr_family(&daddr))
}

/// The [`netns_scope`] of the calling socket.
#[inline(always)]
fn scope_of(ctx: &SockAddrContext) -> u32 {
    // SAFETY: a helper taking the program's own context, or none: then it
    // answers for the initial namespace.
    unsafe {
        netns_scope(
            bpf_get_netns_cookie(ctx.as_ptr()),
            bpf_get_netns_cookie(core::ptr::null_mut()),
        )
    }
}

/// Writes the row of the socket with `cookie` where [`sock_place`] says,
/// maybe over the oldest of its group. A query is answered within milliseconds,
/// so that one has most likely had its reply. When it has not, the reply counts
/// as `DNS_SOCK_FULL` ([`crate::dns::on_ingress`]).
#[inline(always)]
fn put_sock(cookie: u64, who: DnsSockVal) {
    let Some(key) = DNS_HASH_KEY.get(0) else {
        return;
    };
    let who = who.marked(cookie, key, who.last_ns);
    let (mut to, free) = sock_place(cookie, key, |at| {
        // SAFETY: a live map value; copied out at once.
        DNS_SOCK.get_ptr(&at).map(|p| unsafe { *p })
    });
    // Another CPU can take the same free place at this moment. Its row stays.
    let mut i = 0;
    while free && i < DNS_SOCK_WAYS {
        if DNS_SOCK.insert(&to, &who, BPF_NOEXIST.into()).is_ok() {
            return;
        }
        to = to / DNS_SOCK_WAYS * DNS_SOCK_WAYS + (to + 1) % DNS_SOCK_WAYS;
        i += 1;
    }
    if DNS_SOCK.insert(&to, &who, 0).is_err() {
        count(net_stat::DNS_SOCK_FULL);
    }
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
    // One branch for port and address: 6.1 verifies the rest once for each.
    if op == net_op::SENDMSG && u64::from(dport) | specified(&daddr) == 0 {
        count(net_stat::UDP_SEND_UNSPEC);
        return 1;
    }

    let l = lineage_of(tgid);
    let tags = l.tags;

    // A UDP connect sends nothing; to the unspecified address it is
    // glibc's RFC 6724 source probe (#36), not a flow. A tagged process
    // still gets its policy verdict and event below.
    if op == net_op::CONNECT && proto == IPPROTO_UDP && specified(&daddr) == 0 {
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
        let mut session = if l.pkg_session.root_tgid != 0 {
            l.pkg_session
        } else {
            l.agent_session
        };
        session._pad = scope_of(ctx);
        let who = DnsSockVal {
            tgid,
            tags,
            session,
            last_ns: now,
        };
        put_sock(cookie, who);
    }

    if tags == 0 {
        return 1;
    }
    let scope = scope_of(ctx);
    let v = crate::egress::evaluate(tags, tgid, &l, scope, &daddr, dport, now);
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
        (*r).connects = scope;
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
