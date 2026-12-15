//! K-NET-3 measurement prototype (`docs/spikes/k-net-3.md`), built as its
//! own object (`trueroot-knet3`) so the daemon's object is unchanged. The
//! daemon never loads it; only the bench harness's `udpout` arms attach it.
//!
//! `trueroot_udpout` is the fast path of option A2's egress program
//! (`docs/superpowers/specs/2026-12-04-udp-connect-probe-design.md`,
//! 5.A2.1): skip a packet that is positively TCP, else look up the socket's
//! `UDP_PENDING` storage and return when nothing is parked. Nothing ever
//! parks an entry here, so every invocation takes that fast path; the
//! promotion is not implemented.
#![cfg_attr(target_arch = "bpf", no_std)]
#![cfg_attr(target_arch = "bpf", no_main)]

#[cfg(not(target_arch = "bpf"))]
use aya_ebpf as _;
#[cfg(not(target_arch = "bpf"))]
use trueroot_common as _;

/// Licence string the kernel reads from the object's `license` section.
#[unsafe(no_mangle)]
#[unsafe(link_section = "license")]
pub static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

#[cfg(target_arch = "bpf")]
mod programs {
    use core::ptr;

    use aya_ebpf::{
        EbpfContext,
        bindings::__sk_buff,
        btf_maps::SkStorage,
        helpers::generated::bpf_sk_storage_get,
        macros::{btf_map, cgroup_skb},
        programs::SkBuffContext,
    };
    use trueroot_common as _;

    /// Stand-in for A2's `UdpPending` (48 bytes in the design).
    #[repr(C)]
    pub struct UdpPending {
        pub words: [u64; 6],
    }

    #[btf_map]
    static UDP_PENDING: SkStorage<UdpPending> = SkStorage::new();

    const IPPROTO_TCP: u8 = 6;

    /// `cgroup_skb/egress`. Always 1: no packet is dropped or changed.
    #[cgroup_skb(egress)]
    pub fn trueroot_udpout(ctx: SkBuffContext) -> i32 {
        // The protocol check is only a filter: on positive TCP, return
        // before the storage lookup. On cgroup_skb egress `data` is the
        // network header.
        let (data, end) = (ctx.data(), ctx.data_end());
        if data + 10 <= end {
            // SAFETY: bytes 0, 6 and 9 are within [data, end), checked above.
            let proto = unsafe {
                let p = data as *const u8;
                match *p >> 4 {
                    4 => *p.add(9),
                    6 => *p.add(6),
                    _ => 0,
                }
            };
            if proto == IPPROTO_TCP {
                return 1;
            }
        }
        // SAFETY: the context is the program's `__sk_buff`.
        let sk = unsafe { (*ctx.as_ptr().cast::<__sk_buff>()).__bindgen_anon_2.sk };
        if sk.is_null() {
            return 1;
        }
        // SAFETY: helper on our own SK_STORAGE map; the kernel returns NULL
        // for a socket that is not a full socket or has no entry.
        let pending = unsafe {
            bpf_sk_storage_get(
                ptr::from_ref(&UDP_PENDING).cast_mut().cast(),
                sk.cast(),
                ptr::null_mut(),
                0,
            )
        };
        if pending.is_null() {
            return 1;
        }
        // A2 would promote the parked row here; the prototype never parks.
        1
    }
}

#[cfg(target_arch = "bpf")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[cfg(not(target_arch = "bpf"))]
fn main() {}
