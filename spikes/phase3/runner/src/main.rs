//! Phase 3 spike runner. Run as root inside a VM guest:
//! `p3spike s1 <dir>... | s2 | s3`; on the host, `p3spike stack`.
//! Prints what it observes; it asserts nothing and always tries to clean up.

mod s1;
mod s2;
mod s3;

use std::fs;

use anyhow::{Context, Result, anyhow, bail};
use aya::programs::ProgramError;
use aya::{Ebpf, EbpfLoader};
use trueroot::btf::{RawBtf, VMLINUX, resolve_alternates};

pub static OBJ: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/p3spike"));

type Path = &'static [(&'static str, &'static str)];

/// (global in the spike object, member path), as in `trueroot::btf::OFFSETS`
/// plus `i_generation` and `i_mode`.
const OFFSETS: &[(&str, Path)] = &[
    ("OFF_TASK_MM", &[("task_struct", "mm")]),
    ("OFF_MM_EXE_FILE", &[("mm_struct", "exe_file")]),
    ("OFF_BPRM_FILE", &[("linux_binprm", "file")]),
    ("OFF_BPRM_FILENAME", &[("linux_binprm", "filename")]),
    ("OFF_BPRM_INTERP", &[("linux_binprm", "interp")]),
    ("OFF_BPRM_ARGC", &[("linux_binprm", "argc")]),
    ("OFF_FILE_INODE", &[("file", "f_inode")]),
    ("OFF_FILE_DENTRY", &[("file", "f_path"), ("path", "dentry")]),
    ("OFF_FILE_MODE", &[("file", "f_mode")]),
    ("OFF_FILE_FLAGS", &[("file", "f_flags")]),
    ("OFF_INODE_INO", &[("inode", "i_ino")]),
    ("OFF_INODE_SB", &[("inode", "i_sb")]),
    ("OFF_SB_DEV", &[("super_block", "s_dev")]),
    ("OFF_DENTRY_NAME", &[("dentry", "d_name"), ("qstr", "name")]),
    ("OFF_DENTRY_INODE", &[("dentry", "d_inode")]),
    ("OFF_INODE_GENERATION", &[("inode", "i_generation")]),
    ("OFF_INODE_MODE", &[("inode", "i_mode")]),
];

pub fn raw_btf() -> Result<RawBtf> {
    let data = fs::read(VMLINUX).with_context(|| format!("reading {VMLINUX}"))?;
    RawBtf::parse(data).map_err(|e| anyhow!("parsing kernel BTF: {e}"))
}

/// Loads the spike object (maps created, no program loaded yet).
pub fn load(spike_uid: u64) -> Result<Ebpf> {
    let btf = raw_btf()?;
    let mut values = Vec::new();
    for (global, path) in OFFSETS {
        let v = resolve_alternates(&btf, &[*path]).map_err(|e| anyhow!("offset {global}: {e}"))?;
        values.push((*global, v));
    }
    println!(
        "offsets: {}",
        values
            .iter()
            .map(|(n, v)| format!("{n}={v}"))
            .collect::<Vec<_>>()
            .join(" ")
    );
    let mut loader = EbpfLoader::new();
    // For the hand-declared TASK_STORAGE map (S2) only; aya 0.16 knows
    // INODE_STORAGE (`aya-0.16.0/src/maps/mod.rs:503`).
    loader.allow_unsupported_maps();
    for (name, v) in &values {
        loader.override_global(name, v, true);
    }
    loader.override_global("SPIKE_UID", &spike_uid, true);
    loader.load(OBJ).context("loading the spike object")
}

/// Prints the verdict of one program load; on a verifier rejection, the
/// tail of the verifier log.
pub fn verdict(what: &str, r: Result<(), ProgramError>) -> bool {
    match r {
        Ok(()) => {
            println!("  load {what}: OK");
            true
        }
        Err(ProgramError::LoadError {
            io_error,
            verifier_log,
        }) => {
            println!("  load {what}: REJECTED: {io_error}");
            let log = verifier_log.to_string();
            let lines: Vec<&str> = log.lines().collect();
            for l in &lines[lines.len().saturating_sub(12)..] {
                println!("    | {l}");
            }
            false
        }
        Err(e) => {
            println!("  load {what}: FAILED: {e:#}");
            false
        }
    }
}

/// `verified_insns` and `xlated_prog_len / 8` of a loaded program.
pub fn counts(bpf: &Ebpf, name: &str) -> String {
    match bpf.program(name).map(|p| p.info()) {
        Some(Ok(i)) => format!(
            "verified={} translated={}",
            i.verified_instruction_count()
                .map_or("n/a".into(), |n| n.to_string()),
            i.size_translated()
                .map_or("n/a".into(), |b| (b / 8).to_string())
        ),
        Some(Err(e)) => format!("info: {e}"),
        None => "no such program".into(),
    }
}

pub fn banner(spike: &str) {
    let read = |p: &str| {
        fs::read_to_string(p)
            .map(|s| s.trim().to_owned())
            .unwrap_or_else(|e| format!("<{e}>"))
    };
    println!("=== {spike}");
    println!("kernel: {}", read("/proc/sys/kernel/osrelease"));
    println!("lsm: {}", read("/sys/kernel/security/lsm"));
    println!(
        "os: {}",
        read("/etc/os-release")
            .lines()
            .find(|l| l.starts_with("PRETTY_NAME="))
            .unwrap_or("?")
    );
}

pub fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Kernel `s_dev` encoding (major << 20 | minor) of a userspace `st_dev`.
pub fn kdev(st_dev: u64) -> u64 {
    (u64::from(libc::major(st_dev)) << 20) | u64::from(libc::minor(st_dev))
}

pub fn sh(cmd: &str) -> String {
    match std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(cmd)
        .output()
    {
        Ok(o) => format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
        .trim()
        .to_owned(),
        Err(e) => format!("<{e}>"),
    }
}

/// Host only: each program's stack frame, from the object's instructions
/// (the lowest `r10` offset any load or store uses), and its BPF-to-BPF
/// calls. The verifier's "stack depth" is the sum of the frames on the
/// deepest call chain, each rounded up to 32 (`fim.rs:22-27`).
fn stack() -> Result<()> {
    use object::{Object, ObjectSection, ObjectSymbol, SymbolKind};
    let f = object::File::parse(OBJ)?;
    for sym in f.symbols() {
        if sym.kind() != SymbolKind::Text || sym.size() == 0 {
            continue;
        }
        let Some(idx) = sym.section_index() else {
            continue;
        };
        let sec = f.section_by_index(idx)?;
        let data = sec.data()?;
        let start = (sym.address() - sec.address()) as usize;
        let code = &data[start..start + sym.size() as usize];
        let (mut min, mut calls, mut i) = (0i32, 0, 0);
        while i + 8 <= code.len() {
            let op = code[i];
            let regs = code[i + 1];
            let (dst, src) = (regs & 0xf, regs >> 4);
            let off = i16::from_le_bytes([code[i + 2], code[i + 3]]) as i32;
            match op & 7 {
                1 if src == 10 => min = min.min(off),
                2 | 3 if dst == 10 => min = min.min(off),
                _ => {}
            }
            if op == 0x85 && src == 1 {
                calls += 1;
            }
            i += if op == 0x18 { 16 } else { 8 };
        }
        println!(
            "{:<28} section={:<36} insns={:<6} frame={:<4} (rounded {:<4}) bpf2bpf_calls={calls}",
            sym.name()?,
            sec.name()?,
            code.len() / 8,
            -min,
            (-min + 31) / 32 * 32,
        );
    }
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("s1") => s1::run(&args[1..]),
        Some("s2") => s2::run(),
        Some("s3") => s3::run(),
        Some("stack") => stack(),
        _ => bail!("usage: p3spike s1 <dir>... | s2 | s3 | stack"),
    }
}
