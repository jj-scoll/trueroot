//! The compiled eBPF object, embedded at build time by `build.rs`.
//! The file name under `OUT_DIR` is the name of the eBPF crate's bin target.
pub static EBPF_OBJ: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/trueroot"));

/// The K-NET-3 prototype object (`trueroot-ebpf/src/knet3.rs`). The daemon
/// never references it; only the bench harness loads it.
pub static KNET3_OBJ: &[u8] =
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/trueroot-knet3"));
