//! S3: at `bprm_check_security`, is `current->mm->exe_file` the exec'ing
//! image for the script round and the interpreter round?
//! H-S1: does an LSM program's write to the exec scratch survive to
//! `sched_process_exec`, or does the fentry's round-0 `insert` overwrite it?
//!
//! Every exec under test runs as uid 65534; the programs log only that uid.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use anyhow::{Context, Result};
use aya::maps::Array;
use aya::programs::links::FdLink;
use aya::programs::{BtfTracePoint, FEntry, Lsm};
use aya::{Btf, Ebpf, Pod};

use crate::{banner, errno, load, sh, verdict};

const UID: u32 = 65534;
const DIR: &str = "/tmp/p3s3";
/// The systemd-run payload lives under /usr/local/bin so SELinux labels
/// it bin_t; init_t may not execute user_tmp_t (alma9 run 1: 203/EXEC).
const UNIT_SCRIPT: &str = "/usr/local/bin/p3s3-unit.sh";

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct InodeKey {
    dev: u64,
    ino: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct Rec {
    kind: u32,
    pid: u32,
    tgid: u32,
    old_pid: u32,
    first_round: u32,
    scratch: u32,
    rounds: u32,
    handoff: u32,
    file: InodeKey,
    exe: InodeKey,
    first: InodeKey,
    ns: u64,
}
// SAFETY: plain repr(C) integers.
unsafe impl Pod for Rec {}

struct Names(BTreeMap<u64, String>);

impl Names {
    fn new() -> Self {
        let mut m = BTreeMap::new();
        let mut cands: Vec<String> = [
            "/usr/local/bin/p3spike",
            "/bin/true",
            "/bin/sh",
            "/bin/bash",
            "/bin/dash",
            "/usr/bin/git",
            "/usr/libexec/git-core/git",
            "/usr/lib/git-core/git",
            "/usr/lib/systemd/systemd",
            "/lib/systemd/systemd",
            "/usr/lib/systemd/systemd-executor",
            "/lib/systemd/systemd-executor",
            "/usr/bin/systemd-run",
            UNIT_SCRIPT,
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        for f in [
            "s.sh",
            "badinterp.sh",
            "noexec.bin",
            "repo/.git/hooks/pre-commit",
        ] {
            cands.push(format!("{DIR}/{f}"));
        }
        for c in cands {
            let real = fs::canonicalize(&c)
                .map(|p| p.display().to_string())
                .unwrap_or(c.clone());
            if let Ok(md) = fs::metadata(&c) {
                let label = if real == c { c } else { format!("{c}->{real}") };
                m.entry(md.ino()).or_insert(label);
            }
        }
        Names(m)
    }

    fn of(&self, k: InodeKey) -> String {
        match self.0.get(&k.ino) {
            Some(n) => n.clone(),
            None if k.ino == 0 => "-".into(),
            None => format!("ino {}", k.ino),
        }
    }
}

fn reset(bpf: &mut Ebpf) -> Result<()> {
    let mut st: Array<_, u64> = Array::try_from(bpf.map_mut("STATS").context("STATS")?)?;
    st.set(8, &0, 0)?;
    st.set(9, &0, 0)?;
    st.set(10, &0, 0)?;
    Ok(())
}

fn dump(bpf: &Ebpf, names: &Names) -> Result<Vec<Rec>> {
    let st: Array<_, u64> = Array::try_from(bpf.map("STATS").context("STATS")?)?;
    let n = st.get(&8, 0)?.min(512) as u32;
    let log: Array<_, Rec> = Array::try_from(bpf.map("S3_LOG").context("S3_LOG")?)?;
    let mut out = Vec::new();
    for i in 0..n {
        let r = log.get(&i, 0)?;
        let kind = match r.kind {
            1 => "fentry",
            2 => "LSM   ",
            3 => "EXEC  ",
            _ => "?",
        };
        println!(
            "    {kind} pid={} tgid={} old_pid={} round0={} scratch={} rounds={} handoff={:#06b} file={} exe={}",
            r.pid,
            r.tgid,
            r.old_pid,
            r.first_round,
            r.scratch,
            r.rounds,
            r.handoff,
            names.of(r.file),
            names.of(r.exe),
        );
        out.push(r);
    }
    println!(
        "    scratch misses: lsm={} exec={}",
        st.get(&9, 0)?,
        st.get(&10, 0)?
    );
    Ok(out)
}

/// Forks a child that drops to uid 65534 and runs `argv` (each element
/// an exec in turn when `chain` holds more than one; a failed exec is
/// reported and the next one tried in the same process).
fn run_as(chain: &[&[&str]], env_home: bool) -> String {
    let progs: Vec<Vec<CString>> = chain
        .iter()
        .map(|a| a.iter().map(|s| CString::new(*s).unwrap()).collect())
        .collect();
    // SAFETY: the runner is single-threaded here.
    let child = unsafe { libc::fork() };
    if child == 0 {
        // SAFETY: the child drops privileges and execs, or exits.
        unsafe {
            libc::setgroups(0, std::ptr::null());
            libc::setgid(UID);
            libc::setuid(UID);
            if env_home {
                let k = c"HOME";
                let v = CString::new(format!("{DIR}/home")).unwrap();
                libc::setenv(k.as_ptr(), v.as_ptr(), 1);
            }
            let cd = CString::new(DIR).unwrap();
            libc::chdir(cd.as_ptr());
            for argv in &progs {
                let mut ptrs: Vec<*const libc::c_char> = argv.iter().map(|c| c.as_ptr()).collect();
                ptrs.push(std::ptr::null());
                libc::execv(ptrs[0], ptrs.as_ptr());
                let e = errno();
                let msg = format!("    child: execv {:?} failed errno {e}\n", argv[0]);
                libc::write(2, msg.as_ptr().cast(), msg.len());
            }
            libc::_exit(127);
        }
    }
    let mut st = 0;
    // SAFETY: our child.
    unsafe { libc::waitpid(child, &mut st, 0) };
    if libc::WIFEXITED(st) {
        format!("exited {}", libc::WEXITSTATUS(st))
    } else {
        format!("status {st:#x}")
    }
}

fn write_exec(path: &str, body: &[u8]) -> Result<()> {
    fs::write(path, body)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

/// H-S1 per exec record: the marker should hold one bit per round.
fn hs1(recs: &[Rec]) {
    for r in recs.iter().filter(|r| r.kind == 3) {
        let want = if r.rounds >= 1 && r.rounds <= 8 {
            (1u32 << r.rounds) - 1
        } else {
            0
        };
        println!(
            "    H-S1 exec pid={} rounds={} handoff={:#06b} want={:#06b}: {}",
            r.pid,
            r.rounds,
            r.handoff,
            want,
            if r.scratch == 0 {
                "NO SCRATCH"
            } else if r.handoff == want {
                "SURVIVED"
            } else {
                "MISMATCH"
            }
        );
    }
}

/// S3 per LSM round: the exe at the round against the exe the exec'ing
/// process had (`expect`).
fn s3(recs: &[Rec], names: &Names, expect: &str) {
    for r in recs.iter().filter(|r| r.kind == 2) {
        let exe = names.of(r.exe);
        println!(
            "    S3 round(pid={} rounds={}) file={} exe={} expected exe~{expect}: {}",
            r.pid,
            r.rounds,
            names.of(r.file),
            exe,
            if exe.contains(expect) {
                "EXEC'ING IMAGE"
            } else {
                "DIFFERENT"
            }
        );
    }
}

fn case(bpf: &mut Ebpf, label: &str, chain: &[&[&str]], home: bool, expect: &str) -> Result<()> {
    reset(bpf)?;
    let names = Names::new();
    let st = run_as(chain, home);
    println!("  [{label}] {st}");
    let recs = dump(bpf, &names)?;
    s3(&recs, &names, expect);
    hs1(&recs);
    Ok(())
}

fn attach(bpf: &mut Ebpf, btf: &Btf, order: &[&str]) -> Result<Vec<FdLink>> {
    let mut links = Vec::new();
    for name in order {
        match *name {
            "fentry" => {
                let p: &mut FEntry = bpf.program_mut("p3_bprm_fentry").context("f")?.try_into()?;
                let id = p.attach()?;
                links.push(p.take_link(id)?.into());
            }
            "lsm" => {
                let p: &mut Lsm = bpf.program_mut("p3_bprm_lsm").context("l")?.try_into()?;
                let id = p.attach()?;
                links.push(p.take_link(id)?.into());
            }
            _ => {
                let p: &mut BtfTracePoint = bpf.program_mut("p3_exec").context("t")?.try_into()?;
                let id = p.attach()?;
                links.push(p.take_link(id)?.into());
            }
        }
    }
    let _ = btf;
    println!("  attached in order {order:?}");
    Ok(links)
}

pub fn run() -> Result<()> {
    banner("S3 + H-S1 bprm_check_security");
    let _ = fs::remove_dir_all(DIR);
    fs::create_dir_all(format!("{DIR}/home"))?;
    fs::set_permissions(DIR, fs::Permissions::from_mode(0o1777))?;
    sh(&format!("chown -R {UID}:{UID} {DIR}"));
    write_exec(&format!("{DIR}/s.sh"), b"#!/bin/sh\nexit 0\n")?;
    write_exec(
        &format!("{DIR}/badinterp.sh"),
        b"#!/nonexistent/interp\nexit 0\n",
    )?;
    write_exec(
        &format!("{DIR}/noexec.bin"),
        b"\x01\x02garbage, neither ELF nor #!\n",
    )?;
    println!("sh is {}", sh("readlink -f /bin/sh"));
    println!("git: {}", sh("command -v git && git --version"));
    println!("systemd: {}", sh("systemctl --version | head -1"));

    let mut bpf = load(u64::from(UID))?;
    let btf = Btf::from_sys_fs()?;
    {
        let p: &mut FEntry = bpf.program_mut("p3_bprm_fentry").context("f")?.try_into()?;
        verdict("p3_bprm_fentry", p.load("security_bprm_check", &btf));
    }
    {
        let p: &mut Lsm = bpf.program_mut("p3_bprm_lsm").context("l")?.try_into()?;
        verdict("p3_bprm_lsm", p.load("bprm_check_security", &btf));
    }
    {
        let p: &mut BtfTracePoint = bpf.program_mut("p3_exec").context("t")?.try_into()?;
        verdict("p3_exec", p.load("sched_process_exec", &btf));
    }

    for order in [["fentry", "lsm", "tp"], ["lsm", "fentry", "tp"]] {
        let links = attach(&mut bpf, &btf, &order)?;
        case(
            &mut bpf,
            "direct /bin/true",
            &[&["/bin/true"]],
            false,
            "p3spike",
        )?;
        case(
            &mut bpf,
            "script s.sh",
            &[&[&format!("{DIR}/s.sh")]],
            false,
            "p3spike",
        )?;
        case(
            &mut bpf,
            "sh -c 's.sh; :' (sh forks, child execs)",
            &[&["/bin/sh", "-c", &format!("{DIR}/s.sh; :")]],
            false,
            "sh",
        )?;
        case(
            &mut bpf,
            "bad interpreter (fails after round 1), then /bin/true in the same pid",
            &[&[&format!("{DIR}/badinterp.sh")], &["/bin/true"]],
            false,
            "p3spike",
        )?;
        case(
            &mut bpf,
            "ENOEXEC (fails after round 1), then /bin/true in the same pid",
            &[&[&format!("{DIR}/noexec.bin")], &["/bin/true"]],
            false,
            "p3spike",
        )?;
        drop(links);
        println!("  detached");
    }

    // Consumers the Phase 3 exe sets name: git running a hook, systemd
    // running a unit's ExecStart.
    let _links = attach(&mut bpf, &btf, &["fentry", "lsm", "tp"])?;
    if sh("command -v git").is_empty() {
        println!("  [git hook] git not installed: skipped");
    } else {
        let repo = format!("{DIR}/repo");
        run_as(
            &[&["/bin/sh", "-c", &format!("git init -q {repo} 2>&1")]],
            true,
        );
        write_exec(
            &format!("{repo}/.git/hooks/pre-commit"),
            b"#!/bin/sh\nexit 0\n",
        )?;
        sh(&format!("chown -R {UID}:{UID} {repo}"));
        case(
            &mut bpf,
            "git commit runs .git/hooks/pre-commit",
            &[&[
                "/bin/sh",
                "-c",
                &format!(
                    "cd {repo} && exec git -c user.name=s -c user.email=s@x commit -q --allow-empty -m x"
                ),
            ]],
            true,
            "git",
        )?;
    }
    {
        write_exec(UNIT_SCRIPT, b"#!/bin/sh\nexit 0\n")?;
        sh(&format!(
            "command -v restorecon >/dev/null && restorecon {UNIT_SCRIPT}"
        ));
        reset(&mut bpf)?;
        let names = Names::new();
        let out = sh(&format!(
            "systemd-run -q --wait --collect -p User=nobody {UNIT_SCRIPT} 2>&1; echo rc=$?"
        ));
        println!("  [systemd-run -p User=nobody {UNIT_SCRIPT}] {out}");
        let _ = fs::remove_file(UNIT_SCRIPT);
        let recs = dump(&bpf, &names)?;
        s3(&recs, &names, "systemd");
        hs1(&recs);
    }
    let _ = fs::remove_dir_all(DIR);
    Ok(())
}
