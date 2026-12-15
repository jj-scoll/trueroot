//! The P7 benchmark harness: pure parts (statistics, `status.json`
//! classification, `/proc` parsing, result schema, summary) under a runner
//! that drives arms and workloads through traits.

pub mod arms;
pub mod classify;
pub mod cli;
pub mod procfs;
pub mod result;
pub mod runner;
pub mod stats;
pub mod summary;
pub mod workloads;
