//! trueroot userspace library.

pub mod boot_assess;
pub mod btf;
pub mod canary;
pub mod catalogue;
mod cgroup;
pub mod cli;
pub mod clock;
pub mod config;
pub mod coverage;
pub mod daemon;
pub mod decode;
pub mod detect;
pub mod ebpf_obj;
pub mod ecs_chunks;
pub mod entity;
pub mod fim;
pub mod forward;
pub mod heartbeat;
pub mod helper;
pub mod host_files;
pub mod identity;
pub mod integrity;
pub mod kallsyms;
pub mod kernel_fix;
pub mod kernel_maps;
pub mod loader;
pub mod net_flows;
pub mod net_names;
pub mod net_resolvers;
pub mod net_stats;
pub mod pipeline;
pub mod policy_maps;
pub mod probe;
mod procfs;
pub mod queue_loss;
pub mod redact;
pub mod replay;
pub mod resources;
pub mod response;
pub mod ring_merge;
pub mod ring_seq;
pub mod secure;
pub mod seed;
pub mod self_ids;
pub mod side;
pub mod sink;
pub mod sink_queue;
pub mod status;
pub mod store;
pub mod task_storage;
pub mod token_bucket;
pub mod watchdog;
pub mod watched;
pub mod xcheck;

pub mod av;

/// This build's version: the workspace version, with the git commit it was
/// built from as semver build metadata (`0.1.0+1c6c922b2122`). Without the
/// commit when the build was not from a git checkout of this repository
/// (the Nix package, a source tarball). Uncommitted changes do not show.
pub const VERSION: &str = env!("TRUEROOT_VERSION");
