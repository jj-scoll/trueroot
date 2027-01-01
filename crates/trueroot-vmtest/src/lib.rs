//! Harness for running kernel/BPF tests inside Lima or QEMU VMs, never on the host.
//!
//! `cargo xtask vmtest` installs the `trueroot-vmtest` binary in each guest and
//! runs `sudo trueroot-vmtest run <scenario|all> --distro <leg>`.

pub mod bench;
pub mod ctx;
pub mod hold;
pub mod netclient;
pub mod ring;
pub mod scenarios;
pub mod soak;
pub mod webd;
