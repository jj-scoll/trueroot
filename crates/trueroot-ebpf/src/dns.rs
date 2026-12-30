//! W4 (network): the DNS answer parser of `cgroup_skb/ingress`.
//!
//! A reply is learned from only when it comes from a configured resolver
//! (`DNS_RESOLVERS`) to a socket that sent to one (`DNS_SOCK`). Every `A`
//! and `AAAA` record of the answer section is stored under the hash of
//! the **question** name. Owner names are skipped, not compared: a
//! compression pointer is checked to point backward and is not followed.
//!
//! Shape, from `docs/spikes/dnsparse.md`: the packet is read with
//! `bpf_skb_load_bytes` only, the answer section is walked by one loop of
//! [`MAX_STEPS`], and everything a loop carries lives in the per-CPU
//! `DNS_SCRATCH`, read and written volatile, so the verifier sees unknown
//! scalars at the loop head and the paths of one step converge there.
//!
//! The program returns 1 on every path. What was inserted before a parse
//! stopped stays: each record is valid alone.

use core::ptr::{read_volatile as rv, write_volatile as wv};

use aya_ebpf::{
    EbpfContext,
    helpers::generated::{bpf_get_socket_cookie, bpf_ktime_get_boot_ns, bpf_skb_load_bytes},
    programs::SkBuffContext,
};
use trueroot_common::net::{
    DNS_SOCK_WAYS, DNS_TTL_MAX_S, DNS_TTL_MIN_S, DnsHashKey, DnsKey, DnsSockVal, DnsVal,
    RawDnsLearn, Sip13, in_scope, net_stat, netns_id, sock_row, v4_mapped,
};
use trueroot_common::{KIND_DNS_LEARN, RAW_VERSION};

use crate::maps::{
    DNS_HASH_KEY, DNS_LEARNED, DNS_RESOLVERS, DNS_SCRATCH, DNS_SOCK, DnsScratch, EVENTS,
};
use crate::net::count;

/// Name elements and records one reply may cost. A record whose owner is
/// a pointer is one step; an owner spelt out is one step per label more.
pub const MAX_STEPS: u32 = 256;

/// How old a row gets before a reply makes it new again: longer than most
/// sockets live. Any four newer sockets of its group push a row out, and among
/// 1000 new ones there are four of one group for one row in 20: so not longer
/// than some hundred take to come.
const REFRESH_NS: u64 = 100_000_000;

const IPPROTO_UDP: u8 = 17;
const DNS_PORT: u16 = 53;
const DNS_HEADER: u32 = 12;
/// The longest name without its root byte.
const NAME_MAX: u32 = 254;
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;

/// The parse state, laid over `DnsScratch.rest`.
#[repr(C)]
struct St {
    /// The next unread byte, counted from the network header.
    off: u32,
    /// Answer records not yet read.
    an_left: u32,
    /// The question name's length in `DnsScratch.rec.name`, no root byte.
    name_len: u32,
    /// Where the DNS header starts, counted as `off` is.
    dns: u32,
    /// Where the current record's TYPE starts, counted as `off` is.
    fixed: u32,
    _pad: u32,
    hash: u64,
    /// `DnsKey.name_hash` of this reply's rows.
    key: u64,
    now: u64,
    sock: DnsSockVal,
}

const _: () = assert!(size_of::<St>() <= 336);

/// Where `RawDnsLearn.name` starts: the record is this many bytes of
/// fields, then the 256 of the name, each a whole number of words.
const NAME_AT: usize = core::mem::offset_of!(RawDnsLearn, name);
const _: () = assert!(NAME_AT.is_multiple_of(8) && size_of::<RawDnsLearn>() == NAME_AT + 256);
const _: () = assert!(core::mem::offset_of!(DnsScratch, rec).is_multiple_of(8));

/// How a parse ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    /// Every answer record was read, or the reply has none to learn from.
    Done,
    Malformed,
    Budget,
}

/// `buf.len()` bytes of the packet at `off`.
#[inline(always)]
fn load<const N: usize>(ctx: &SkBuffContext, off: u32, buf: &mut [u8; N]) -> bool {
    // SAFETY: the destination is `N` writable bytes.
    unsafe { bpf_skb_load_bytes(ctx.as_ptr().cast(), off, buf.as_mut_ptr().cast(), N as u32) == 0 }
}

/// `0xff` when `i < n`, else 0, with no branch. Both are below 2^31.
#[inline(always)]
fn below(i: u32, n: u32) -> u8 {
    (0u32.wrapping_sub(i.wrapping_sub(n) >> 31)) as u8
}

/// [`trueroot_common::net::dns_lower`] with no branch.
#[inline(always)]
fn lower(b: u8) -> u8 {
    let t = u32::from(b).wrapping_sub(u32::from(b'A'));
    // 1 exactly when `t < 26`: `t - 26` is negative and `t` is not.
    let upper = (t.wrapping_sub(26) >> 31) & !(t >> 31) & 1;
    b | ((upper as u8) << 5)
}

/// The UDP header's offset and the source address (v4-mapped for IPv4)
/// of a UDP packet. An IPv4 fragment other than the first has no UDP
/// header; an IPv6 packet with an extension header before UDP is not
/// followed.
#[inline(always)]
fn udp_from(ctx: &SkBuffContext) -> Option<(u32, [u8; 16])> {
    let mut first = [0u8; 1];
    if !load(ctx, 0, &mut first) {
        return None;
    }
    match first[0] >> 4 {
        4 => {
            let mut h = [0u8; 20];
            if !load(ctx, 0, &mut h) || h[9] != IPPROTO_UDP {
                return None;
            }
            if u16::from_be_bytes([h[6], h[7]]) & 0x1fff != 0 {
                return None;
            }
            let src = v4_mapped([h[12], h[13], h[14], h[15]]);
            Some((u32::from(h[0] & 0xf) * 4, src))
        }
        6 => {
            let mut h = [0u8; 8];
            let mut src = [0u8; 16];
            if !load(ctx, 0, &mut h) || h[6] != IPPROTO_UDP || !load(ctx, 8, &mut src) {
                return None;
            }
            Some((40, src))
        }
        _ => None,
    }
}

/// `cgroup_skb/ingress`. Always 1: no packet is dropped or changed.
#[inline(always)]
pub fn on_ingress(ctx: &SkBuffContext) -> i32 {
    let Some((udp, src)) = udp_from(ctx) else {
        return 1;
    };
    let mut ports = [0u8; 2];
    if !load(ctx, udp, &mut ports) || u16::from_be_bytes(ports) != DNS_PORT {
        return 1;
    }
    count(net_stat::DNS_SEEN);
    if DNS_RESOLVERS.get_ptr(&src).is_none() {
        count(net_stat::DNS_UNTRUSTED_SOURCE);
        return 1;
    }
    // SAFETY: helper taking the program's own context. On ingress the
    // socket is the receiving one.
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    let Some(key) = DNS_HASH_KEY.get(0) else {
        return 1;
    };
    let first = sock_row(cookie, key);
    // SAFETY: a live map value; copied out at once.
    let row = |at: u64| DNS_SOCK.get_ptr(&at).map(|p| unsafe { *p });
    let (mut at, mut taken, mut i) = (0, 0, 0);
    while i < DNS_SOCK_WAYS {
        if let Some(v) = row(first + i) {
            taken += 1;
            if v.unmarked(cookie, key).is_some() {
                at = first + i;
            }
        }
        i += 1;
    }
    // Read again, so that the parser is verified once and not for each `i`.
    let Some((p, sock)) = DNS_SOCK.get_ptr_mut(&at).and_then(|p| {
        // SAFETY: a live map value; copied out at once.
        Some((p, unsafe { *p }.unmarked(cookie, key)?))
    }) else {
        // No row is ever deleted: with a place free, this socket had none.
        // With none free it may have had none either.
        count(if taken == DNS_SOCK_WAYS {
            net_stat::DNS_SOCK_FULL
        } else {
            net_stat::DNS_NO_QUERY
        });
        return 1;
    };
    // SAFETY: a helper taking nothing.
    let now = unsafe { bpf_ktime_get_boot_ns() };
    // Only the connect of a connected socket runs a hook. While it gets
    // replies its row counts as new, or the sockets after it would take it.
    if now.saturating_sub(sock.last_ns) > REFRESH_NS {
        // SAFETY: a map value, live or replaced just now. A row that takes the
        // place is another element: looked up again, it would get this
        // socket's time. The replaced element can hold a row again after one
        // more update on that CPU. The time then spoils that row (`marked`).
        unsafe { (*p).last_ns = sock.marked(cookie, key, now).last_ns };
    }
    let Some(s) = DNS_SCRATCH.get_ptr_mut(0) else {
        return 1;
    };
    // SAFETY: `s` is this CPU's slot of a live map value. The busy flag
    // keeps a nested run on the same CPU out of it.
    unsafe {
        if rv(&raw const (*s).busy) != 0 {
            count(net_stat::DNS_BUSY);
            return 1;
        }
        wv(&raw mut (*s).busy, 1);
        let st = (&raw mut (*s).rest).cast::<St>();
        wv(&raw mut (*st).sock, sock);
        wv(&raw mut (*st).now, now);
        match parse(ctx, s, st, udp + 8) {
            End::Done => {}
            End::Malformed => count(net_stat::DNS_MALFORMED),
            End::Budget => count(net_stat::DNS_BUDGET),
        }
        wv(&raw mut (*s).busy, 0);
    }
    1
}

/// Reads the reply whose DNS header is at `dns`.
///
/// # Safety
/// `s` and `st` point at this CPU's `DNS_SCRATCH` slot.
#[inline(always)]
unsafe fn parse(ctx: &SkBuffContext, s: *mut DnsScratch, st: *mut St, dns: u32) -> End {
    let mut h = [0u8; DNS_HEADER as usize];
    if !load(ctx, dns, &mut h) {
        return End::Malformed;
    }
    let flags = u16::from_be_bytes([h[2], h[3]]);
    // Not a reply, not a standard query, or an error reply: nothing to
    // learn, and not an error of the packet.
    if flags & 0x8000 == 0 || flags & 0x7800 != 0 || flags & 0x000f != 0 {
        return End::Done;
    }
    let an = u16::from_be_bytes([h[6], h[7]]);
    if an == 0 {
        return End::Done;
    }
    if flags & 0x0200 != 0 {
        // TC: what did fit is still read.
        count(net_stat::DNS_TRUNCATED);
    }
    if u16::from_be_bytes([h[4], h[5]]) != 1 {
        return End::Malformed;
    }
    let Some(key) = DNS_HASH_KEY.get(0) else {
        return End::Done;
    };

    // The question name: up to 256 bytes in one read, then walked in
    // memory.
    let q = dns + DNS_HEADER;
    let len = ctx.len();
    if len <= q {
        return End::Malformed;
    }
    // Through the scratch, so the bounds check below is on a value the
    // compiler knows nothing about and the verifier sees it made. The
    // length is `min(len - q - 1, 255) + 1`, at least 1 by construction:
    // a separate `n == 0` test followed by a clamp lost the lower bound
    // on 6.1 (debian12), which then refused the read as possibly size 0.
    // SAFETY: per the function contract.
    let m = unsafe {
        wv(&raw mut (*st).off, len - q - 1);
        rv(&raw const (*st).off)
    };
    let n = if m > 255 { 255 } else { m } + 1;
    // SAFETY: per the function contract.
    let name = unsafe { (&raw mut (*s).rec.name).cast::<u8>() };
    // SAFETY: `name` is 256 writable bytes and `n` is 1 to 256.
    if unsafe { bpf_skb_load_bytes(ctx.as_ptr().cast(), q, name.cast(), n) } != 0 {
        return End::Malformed;
    }
    // SAFETY: per the function contract, for every access below.
    unsafe {
        let Some(l) = question_len(name, st, n) else {
            return End::Malformed;
        };
        wv(&raw mut (*st).name_len, l);
        let hash = hash_name(name, key, st);
        let scope = rv(&raw const (*st).sock.session._pad);
        wv(&raw mut (*st).hash, hash);
        wv(&raw mut (*st).key, in_scope(hash, scope));
        // Past the root byte, QTYPE and QCLASS.
        wv(&raw mut (*st).off, q + rv(&raw const (*st).name_len) + 5);
        wv(&raw mut (*st).an_left, u32::from(an));
        wv(&raw mut (*st).dns, dns);
        record_fields(s, st);
        answers(ctx, s, st)
    }
}

/// The length of the question name at `name[..n]`, without its root
/// byte. `None`: no root byte within `n` or [`NAME_MAX`], or a byte that
/// is not a label length (a question name is never compressed).
///
/// The walk's cursor and its outcome live in the scratch, and the loop
/// has one way out, so the code after it is verified once and not once
/// per label count.
///
/// # Safety
/// `name` is 256 readable bytes; `st` as for [`parse`].
#[inline(always)]
unsafe fn question_len(name: *const u8, st: *mut St, n: u32) -> Option<u32> {
    const WALKING: u32 = 0;
    const FOUND: u32 = 1;
    const BAD: u32 = 2;
    // SAFETY: per the function contract; the index is masked to 0..=255.
    unsafe {
        wv(&raw mut (*st).off, 0);
        wv(&raw mut (*st).an_left, WALKING);
        let mut i = 0;
        // A 255-byte name has at most 127 labels.
        while i < 128 {
            i += 1;
            if rv(&raw const (*st).an_left) != WALKING {
                continue;
            }
            let p = rv(&raw const (*st).off);
            if p >= n || p > NAME_MAX {
                wv(&raw mut (*st).an_left, BAD);
                continue;
            }
            let b = *name.add((p & 0xff) as usize);
            if b == 0 {
                wv(&raw mut (*st).an_left, FOUND);
            } else if b > 63 {
                wv(&raw mut (*st).an_left, BAD);
            } else {
                wv(&raw mut (*st).off, p + 1 + u32::from(b));
            }
        }
        if rv(&raw const (*st).an_left) != FOUND {
            return None;
        }
        Some(rv(&raw const (*st).off))
    }
}

/// `dns_name_hash` of `name[..st.name_len]`, and zeroes the bytes after
/// the name: what the read brought in there is not part of it.
///
/// Straight-line: every word of the 256 bytes is read, and whether a
/// byte counts and a word is hashed are masks. The length is read from
/// the scratch for each word and never narrowed, because a length the
/// compiler can bound turns each mask into a comparison, and a
/// comparison on a value the verifier tracks gives it one path per
/// possible length.
///
/// # Safety
/// `name` is 256 writable bytes; `st` as for [`parse`], with `name_len`
/// at most [`NAME_MAX`].
#[inline(always)]
unsafe fn hash_name(name: *mut u8, key: &DnsHashKey, st: *const St) -> u64 {
    let mut sip = Sip13::new(key);
    let mut tail = 0u64;
    let mut w = 0u32;
    while w < 32 {
        // SAFETY: per the function contract.
        let l = unsafe { rv(&raw const (*st).name_len) };
        let mut word = 0u64;
        let mut j = 0u32;
        while j < 8 {
            let i = w * 8 + j;
            // SAFETY: `i` is below 256.
            let c = unsafe {
                let p = name.add(i as usize);
                let c = *p & below(i, l);
                *p = c;
                c
            };
            word |= u64::from(lower(c)) << (8 * j);
            j += 1;
        }
        // A word wholly inside the name is hashed here. The word the name
        // ends in is the tail; the words after it are zero.
        let whole = 0u64.wrapping_sub(u64::from(below(w * 8 + 7, l) & 1));
        sip.block_if(word, whole);
        tail |= word & !whole;
        w += 1;
    }
    // SAFETY: per the function contract.
    let l = unsafe { rv(&raw const (*st).name_len) };
    sip.finish(tail | (u64::from(l & 0xff) << 56))
}

/// Walks the answer section from `st.off`.
///
/// # Safety
/// As for [`parse`].
#[inline(always)]
unsafe fn answers(ctx: &SkBuffContext, s: *mut DnsScratch, st: *mut St) -> End {
    let mut step = 0;
    while step < MAX_STEPS {
        step += 1;
        // SAFETY: per the function contract.
        let off = unsafe { rv(&raw const (*st).off) };
        // Two bytes: a pointer is two, a label length has its label after
        // it, and a root byte has the record's fixed fields after it.
        let mut b = [0u8; 2];
        if !load(ctx, off, &mut b) {
            return End::Malformed;
        }
        let kind = b[0] & 0xc0;
        if kind == 0 && b[0] != 0 {
            // A label of the owner name.
            // SAFETY: per the function contract.
            unsafe { wv(&raw mut (*st).off, off + 1 + u32::from(b[0])) };
            continue;
        }
        // The owner name ends here: at its root byte, or at a pointer,
        // which must point backward into the message.
        let fixed = if b[0] == 0 {
            off + 1
        } else if kind == 0xc0 {
            let target = u32::from(u16::from_be_bytes(b) & 0x3fff);
            // SAFETY: per the function contract.
            let dns = unsafe { rv(&raw const (*st).dns) };
            if target < DNS_HEADER || dns + target >= off {
                return End::Malformed;
            }
            off + 2
        } else {
            return End::Malformed;
        };
        // Through the scratch, so the root-byte and pointer paths reach
        // the rest of the step in one state, not two.
        // SAFETY: per the function contract.
        let fixed = unsafe {
            wv(&raw mut (*st).fixed, fixed);
            rv(&raw const (*st).fixed)
        };
        // TYPE, CLASS, TTL, RDLENGTH.
        let mut f = [0u8; 10];
        if !load(ctx, fixed, &mut f) {
            return End::Malformed;
        }
        let ty = u16::from_be_bytes([f[0], f[1]]);
        let class = u16::from_be_bytes([f[2], f[3]]);
        let ttl = u32::from_be_bytes([f[4], f[5], f[6], f[7]]);
        let rdlen = u32::from(u16::from_be_bytes([f[8], f[9]]));
        let data = fixed + 10;
        let v4 = class == CLASS_IN && ty == TYPE_A && rdlen == 4;
        if v4 || (class == CLASS_IN && ty == TYPE_AAAA && rdlen == 16) {
            // Straight into the record, v4-mapped for `A`, so that the
            // two paths meet before `learn`.
            // SAFETY: per the function contract; `addr` is 16 writable
            // bytes of map memory.
            let read = unsafe {
                let addr = (&raw mut (*s).rec.addr).cast::<u8>();
                if v4 {
                    wv(addr.cast::<u64>(), 0);
                    wv(
                        addr.add(8).cast::<u32>(),
                        u32::from_ne_bytes([0, 0, 0xff, 0xff]),
                    );
                    bpf_skb_load_bytes(ctx.as_ptr().cast(), data, addr.add(12).cast(), 4) == 0
                } else {
                    bpf_skb_load_bytes(ctx.as_ptr().cast(), data, addr.cast(), 16) == 0
                }
            };
            if !read {
                return End::Malformed;
            }
            // SAFETY: per the function contract.
            unsafe { learn(s, st, ttl) };
        }
        // SAFETY: per the function contract.
        unsafe {
            wv(&raw mut (*st).off, data + rdlen);
            let left = rv(&raw const (*st).an_left).wrapping_sub(1);
            wv(&raw mut (*st).an_left, left);
            if left == 0 {
                return End::Done;
            }
        }
    }
    End::Budget
}

/// Writes the fields of `s.rec` that every record of this reply shares,
/// and zeroes the rest of its fields. The name is already in place.
///
/// # Safety
/// As for [`parse`], after `st.hash` and `st.name_len` are set.
#[inline(always)]
unsafe fn record_fields(s: *mut DnsScratch, st: *const St) {
    // SAFETY: per the function contract. The words are volatile so that
    // they do not become a call to a byte-loop `memset`.
    unsafe {
        let r = &raw mut (*s).rec;
        let words = r.cast::<u64>();
        let mut i = 0;
        while i < NAME_AT / 8 {
            wv(words.add(i), 0);
            i += 1;
        }
        let sock = rv(&raw const (*st).sock);
        (*r).hdr.kind = KIND_DNS_LEARN;
        (*r).hdr.version = RAW_VERSION;
        (*r).hdr.len = size_of::<RawDnsLearn>() as u32;
        (*r).hdr.ts_boot_ns = rv(&raw const (*st).now);
        (*r).hdr.tgid = sock.tgid;
        (*r).hdr.pid = sock.tgid;
        (*r).hdr.lineage.tags = sock.tags;
        (*r).name_hash = rv(&raw const (*st).hash);
        (*r).name_len = rv(&raw const (*st).name_len) as u16;
        (*r).netns = netns_id(sock.session._pad);
    }
}

/// Stores `s.rec.addr` under the question name until its TTL (clamped) runs
/// out. A pair the map did not hold is counted and sent to userspace
/// with the name; a pair it held gets the new expiry only.
///
/// The record is sent from the scratch with `bpf_ringbuf_output`, not
/// built in a reservation: this runs once per step of the answer loop,
/// and a 256-byte copy there cost the verifier about 1,800 instructions
/// a step, over the 1,000,000 limit on 6.18.
///
/// # Safety
/// As for [`parse`], after [`record_fields`].
#[inline(always)]
unsafe fn learn(s: *mut DnsScratch, st: *mut St, ttl: u32) {
    // SAFETY: per the function contract.
    let (hash, now, sock, a0, a1) = unsafe {
        let addr = (&raw const (*s).rec.addr).cast::<u64>();
        (
            rv(&raw const (*st).key),
            rv(&raw const (*st).now),
            rv(&raw const (*st).sock),
            rv(addr),
            rv(addr.add(1)),
        )
    };
    let mut key = DnsKey {
        name_hash: hash,
        addr: [0; 16],
    };
    key.addr[..8].copy_from_slice(&a0.to_ne_bytes());
    key.addr[8..].copy_from_slice(&a1.to_ne_bytes());
    let kept = ttl.clamp(DNS_TTL_MIN_S, DNS_TTL_MAX_S);
    let val = DnsVal {
        expires_ns: now + u64::from(kept) * 1_000_000_000,
        q_tgid: sock.tgid,
        q_tags: sock.tags,
        q_session: sock.session,
    };
    let held = DNS_LEARNED.get_ptr(&key).is_some();
    if DNS_LEARNED.insert(&key, &val, 0).is_err() {
        count(net_stat::DNS_FULL);
        return;
    }
    if held {
        return;
    }
    count(net_stat::DNS_LEARNED);
    // No ring sequence (`stamp_seq`): `output` copies after the record is
    // built, so a sequence would be taken before knowing the copy fits,
    // and a refused copy would read as a gap. Userspace skips this kind.
    // SAFETY: per the function contract; nothing else writes `rec` while
    // the busy flag is set.
    let sent = unsafe {
        let r = &raw mut (*s).rec;
        (*r).ttl_s = ttl;
        EVENTS.output_untyped::<RawDnsLearn>(&*r, 0)
    };
    if sent.is_err() {
        count(net_stat::RING_FULL);
    }
}
