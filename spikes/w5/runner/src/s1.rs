//! S1: `lsm/task_alloc` attaches, an error return fails the fork, and
//! `bpf_send_signal(SIGKILL)` is accepted from LSM programs.

use std::collections::BTreeMap;

use anyhow::{Context, Result, anyhow};
use aya::Ebpf;
use aya::maps::{Array, HashMap};
use aya::programs::Lsm;

use crate::{banner, errno, load, pipe, read_all, verdict, wait_status, write_fd};

#[derive(Clone, Copy, Debug)]
enum Act {
    /// fork() from the main thread.
    Fork,
    /// Create a thread (clone with CLONE_THREAD).
    Thread,
    /// execve("/bin/true").
    Exec,
}

fn do_fork() -> String {
    // SAFETY: fork in a child that only reports and exits.
    let r = unsafe { libc::fork() };
    if r == 0 {
        // SAFETY: the grandchild exits at once.
        unsafe { libc::_exit(0) };
    }
    let e = if r < 0 { errno() } else { 0 };
    if r > 0 {
        // SAFETY: reap our own child.
        unsafe { libc::waitpid(r, std::ptr::null_mut(), 0) };
    }
    format!(
        "fork() {} errno={e}",
        if r > 0 { "succeeded" } else { "failed" }
    )
}

/// Runs in the test child, after the parent has marked it.
fn act(a: Act) -> String {
    match a {
        Act::Fork => do_fork(),
        Act::Thread => match std::thread::Builder::new().spawn(|| ()) {
            Ok(h) => {
                let _ = h.join();
                "thread create succeeded".to_owned()
            }
            Err(e) => format!("thread create failed: {e}"),
        },
        Act::Exec => {
            let path = c"/bin/true";
            let argv = [path.as_ptr(), std::ptr::null()];
            // SAFETY: NUL-terminated path and argv.
            unsafe { libc::execv(path.as_ptr(), argv.as_ptr()) };
            format!("execv returned, errno={}", errno())
        }
    }
}

fn stats(bpf: &Ebpf) -> Result<Vec<u64>> {
    let m: Array<_, u64> = Array::try_from(bpf.map("S1_STATS").context("S1_STATS")?)?;
    (0..5).map(|i| Ok(m.get(&i, 0)?)).collect()
}

/// Attaches `prog` (if any), forks a child, marks the child (if `mark`),
/// lets it act, and prints what the child said and how it ended.
fn case(bpf: &mut Ebpf, label: &str, prog: Option<&str>, mark: bool, a: Act) -> Result<()> {
    let link = match prog {
        Some(name) => {
            let p: &mut Lsm = bpf.program_mut(name).context("program")?.try_into()?;
            match p.attach() {
                Ok(id) => Some(id),
                Err(e) => {
                    println!("  [{label}] attach {name}: FAILED: {e:#}");
                    return Ok(());
                }
            }
        }
        None => None,
    };
    let before = stats(bpf)?;
    let (go_r, go_w) = pipe()?;
    let (out_r, out_w) = pipe()?;
    // SAFETY: the runner is single-threaded here.
    let child = unsafe { libc::fork() };
    if child < 0 {
        return Err(anyhow!("runner fork failed: errno {}", errno()));
    }
    if child == 0 {
        // SAFETY: close the ends this side does not use, then wait for go.
        unsafe {
            libc::close(go_w);
            libc::close(out_r);
            let mut b = 0u8;
            libc::read(go_r, (&raw mut b).cast(), 1);
        }
        write_fd(out_w, &act(a));
        // SAFETY: leave without running the parent's atexit state.
        unsafe { libc::_exit(0) };
    }
    // SAFETY: close the child's ends.
    unsafe {
        libc::close(go_r);
        libc::close(out_w);
    }
    let pid = child as u32;
    if mark {
        let mut t: HashMap<_, u32, u32> =
            HashMap::try_from(bpf.map_mut("S1_TARGETS").context("S1_TARGETS")?)?;
        t.insert(&pid, &1, 0)?;
    }
    write_fd(go_w, "g");
    let said = read_all(out_r);
    let status = wait_status(child);
    // SAFETY: our pipe end.
    unsafe { libc::close(go_w) };
    if mark {
        let mut t: HashMap<_, u32, u32> =
            HashMap::try_from(bpf.map_mut("S1_TARGETS").context("S1_TARGETS")?)?;
        let _ = t.remove(&pid);
    }
    let after = stats(bpf)?;
    println!(
        "  [{label}] {a:?}: child said {:?}; child {status}",
        if said.is_empty() { "<nothing>" } else { &said }
    );
    println!(
        "      stats delta: ta_deny denied +{}, ta_kill denied +{}, bprm denied +{}; \
         last send_signal rc: task_alloc={}, bprm={}",
        after[0] - before[0],
        after[1] - before[1],
        after[3] - before[3],
        after[2] as i64,
        after[4] as i64
    );
    if let (Some(name), Some(id)) = (prog, link) {
        let p: &mut Lsm = bpf.program_mut(name).context("program")?.try_into()?;
        p.detach(id)?;
    }
    Ok(())
}

pub fn run() -> Result<()> {
    banner("S1: lsm/task_alloc deny + bpf_send_signal(SIGKILL)");
    let btf = aya::Btf::from_sys_fs()?;
    let mut bpf = load(&[])?;
    let mut ok = BTreeMap::new();
    for (name, hook) in [
        ("w5_ta_deny", "task_alloc"),
        ("w5_ta_kill", "task_alloc"),
        ("w5_bprm_kill", "bprm_check_security"),
    ] {
        let p: &mut Lsm = bpf.program_mut(name).context("program")?.try_into()?;
        ok.insert(
            name,
            verdict(&format!("{name} (lsm/{hook})"), p.load(hook, &btf)),
        );
    }

    case(
        &mut bpf,
        "control, nothing attached",
        None,
        false,
        Act::Fork,
    )?;
    if ok["w5_ta_deny"] {
        let p = Some("w5_ta_deny");
        case(
            &mut bpf,
            "deny attached, child NOT marked",
            p,
            false,
            Act::Fork,
        )?;
        case(&mut bpf, "deny attached, child marked", p, true, Act::Fork)?;
        case(
            &mut bpf,
            "deny attached, child marked",
            p,
            true,
            Act::Thread,
        )?;
    }
    if ok["w5_ta_kill"] {
        let p = Some("w5_ta_kill");
        case(
            &mut bpf,
            "deny+SIGKILL attached, child NOT marked",
            p,
            false,
            Act::Fork,
        )?;
        case(
            &mut bpf,
            "deny+SIGKILL attached, child marked",
            p,
            true,
            Act::Fork,
        )?;
        case(
            &mut bpf,
            "deny+SIGKILL attached, child marked",
            p,
            true,
            Act::Thread,
        )?;
    }
    if ok["w5_bprm_kill"] {
        let p = Some("w5_bprm_kill");
        case(
            &mut bpf,
            "bprm deny+SIGKILL attached, child NOT marked",
            p,
            false,
            Act::Exec,
        )?;
        case(
            &mut bpf,
            "bprm deny+SIGKILL attached, child marked",
            p,
            true,
            Act::Exec,
        )?;
    }
    case(
        &mut bpf,
        "control, all detached again",
        None,
        false,
        Act::Fork,
    )?;
    Ok(())
}
