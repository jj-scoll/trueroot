//! What the policy hooks record of a file reached another way than by its
//! path, and of a change that is not made through the attribute the file
//! mode is in. A run whose controls or whose action did not work decides
//! nothing and says `INVALID:`.
//!
//! All of them act on the decoy tree of the W1 scenarios. The actions are
//! in `gap_op.rs`.

use std::os::unix::fs::chown;
use std::os::unix::process::CommandExt;
use std::process::Stdio;

use trueroot_events::EntityId;

use super::*;

pub const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "gap_open_by_handle",
        distros: &[],
        run: gap_open_by_handle,
    },
    Scenario {
        name: "gap_posix_acl",
        distros: &[],
        run: gap_posix_acl,
    },
];

/// The ordinary user of these scenarios; no account needs to exist.
const USER: u32 = 1000;
/// `gap_op.rs`: the action was not reached.
const SETUP: i32 = 250;

/// One command under `lt-agent`, and what came of it.
struct Ran {
    root: EntityId,
    code: i32,
    out: String,
    err: String,
}

fn invalid(why: impl std::fmt::Display) -> anyhow::Error {
    println!("INVALID: {why}");
    anyhow::anyhow!("INVALID: {why}")
}

fn run_as(ctx: &Ctx, uid: u32, script: &str) -> Result<Ran> {
    let child = command(&[AGENT, "-c", &format!("{script}; exit $?")])
        .uid(uid)
        .gid(uid)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {script:?}"))?;
    let pid = child.id();
    let got = child.wait_with_output()?;
    let ran = Ran {
        root: entity(&exec_by_pid(ctx, pid, "lt-agent")?)?,
        code: got.status.code().unwrap_or(-1),
        out: String::from_utf8_lossy(&got.stdout).trim().into(),
        err: String::from_utf8_lossy(&got.stderr).trim().into(),
    };
    println!(
        "uid {uid}: {script}: exit {} {:?} {:?}",
        ran.code, ran.out, ran.err
    );
    Ok(ran)
}

/// The policy record of an action by `ran`, waited for.
fn record(ctx: &Ctx, ran: &Ran) -> Option<Event> {
    let e = ctx
        .wait_event(|e| is_policy(e) && in_chain(e, &ran.root), EV)
        .ok();
    println!("  record: {}", e.as_ref().map_or("none".into(), show));
    e
}

/// What a rule in enforce mode comes to where nothing exempts the process.
fn ruled(ctx: &Ctx) -> Result<Effective> {
    Ok(if ctx.status_json()?["tier"] == "T2" {
        Effective::Denied
    } else {
        Effective::Audit
    })
}

/// Runs `body` against the W1 tree in enforce mode and cleans up after it,
/// whatever it returned.
fn on_w1(ctx: &Ctx, body: impl FnOnce(&Ctx, Effective) -> Result<()>) -> Result<()> {
    let d = w1_begin(ctx, "enforce", &[])?;
    let got = ruled(ctx).and_then(|want| body(ctx, want));
    w1_end(d)?;
    got
}

/// A file opened by handle, once the kernel no longer has its name, is in
/// no directory a rule could match. It is recorded as a file without a
/// place, in audit; with the name still cached the file's own rule decides.
fn gap_open_by_handle(ctx: &Ctx) -> Result<()> {
    on_w1(ctx, |ctx, want| {
        let key = w("cred/key");
        let fs = std::process::Command::new("stat")
            .args(["-f", "-c", "%T", W])
            .output()?;
        println!("filesystem: {}", String::from_utf8_lossy(&fs.stdout).trim());
        let read = |how: &str| run_as(ctx, 0, &format!("{VMTEST} helper gap {how}"));
        for (what, how) in [
            ("a plain read", format!("read {key}")),
            (
                "a read by handle, name cached",
                format!("handle-read {key} cached"),
            ),
        ] {
            let e = record(ctx, &read(&how)?);
            if e.as_ref().and_then(effective) != Some(want)
                || e.as_ref().and_then(rule_id) != Some("w1.cred")
            {
                return Err(invalid(format!("{what} was not {want:?} by w1.cred")));
            }
        }

        let ran = read(&format!("handle-read {key} dropped"))?;
        if ran.code != 0 || !ran.out.contains("opened: ") {
            return Err(invalid("the file was not read by handle"));
        }
        if ran.out.ends_with(&key) {
            return Err(invalid("the kernel still had the file's name"));
        }
        let e = record(ctx, &ran).context("no record of a file opened by handle")?;
        ensure!(
            rule_id(&e) == Some("unplaced.file") && effective(&e) == Some(Effective::Audit),
            "a file opened by handle, name not cached: {}",
            show(&e)
        );
        ensure!(
            file_path(&e).is_some_and(|p| p.starts_with("unplaced:[")),
            "file.path is {:?}",
            file_path(&e)
        );

        // Pipes have no parent directory either, and are not such files.
        let ran = run_as(
            ctx,
            0,
            &format!("echo x | {VMTEST} helper gap read /dev/stdin"),
        )?;
        ensure!(ran.code == 0, "reading a pipe: {}", ran.err);
        std::thread::sleep(std::time::Duration::from_secs(3));
        let wrong = ctx.events_matching(|e| is_policy(e) && in_chain(e, &ran.root));
        ensure!(
            wrong.is_empty(),
            "a pipe was recorded: {:?}",
            wrong.iter().map(show).collect::<Vec<_>>()
        );
        Ok(())
    })
}

/// Setting and removing a POSIX ACL are recorded as the changes of an
/// extended attribute they are, on kernels that ask `inode_set_acl` and
/// `inode_remove_acl` for them and on those that ask the xattr hooks. The
/// file's owner makes them here.
fn gap_posix_acl(ctx: &Ctx) -> Result<()> {
    on_w1(ctx, |ctx, want| {
        let status = ctx.status_json()?;
        print_hooks(&status);
        println!(
            "kernel has security_inode_set_acl: {}",
            kernel_has("security_inode_set_acl")?
        );
        ensure!(
            strings(&status["hooks_failed"]).is_empty(),
            "hooks_failed {}",
            status["hooks_failed"]
        );
        let own = |name: &str| -> Result<String> {
            let path = w(name);
            chown(&path, Some(USER), Some(USER))?;
            Ok(path)
        };
        let (set, remove) = (own("guard/f1")?, own("guard/f2")?);
        let (mode, xattr) = (own("guard/f3")?, own("guard/f14")?);
        for (what, path, by) in [
            ("chmod", &mode, "inode_setattr"),
            ("setxattr", &xattr, "inode_setxattr"),
        ] {
            let ran = run_as(ctx, USER, &format!("{VMTEST} helper fsop {what} {path}"))?;
            let e = record(ctx, &ran);
            if e.as_ref().and_then(effective) != Some(want) || e.as_ref().and_then(hook) != Some(by)
            {
                return Err(invalid(format!("{what} was not {want:?} on {by}")));
            }
        }
        // By this process, which no rule is about.
        let out = command(&[VMTEST, "helper", "gap", "set-acl", &remove]).output()?;
        if !out.status.success() || !has_acl(&remove)? {
            return Err(invalid("the ACL to remove was not set"));
        }
        for (op, path, by, had) in [
            ("set-acl", &set, "inode_setxattr", false),
            ("remove-acl", &remove, "inode_removexattr", true),
        ] {
            let ran = run_as(ctx, USER, &format!("{VMTEST} helper gap {op} {path}"))?;
            if ran.code == SETUP {
                return Err(invalid(format!("{op}: {}", ran.err)));
            }
            let has = has_acl(path)?;
            println!("{op}: ACL on the file before {had}, after {has}");
            let e = record(ctx, &ran).with_context(|| format!("no record of {op}"))?;
            ensure!(
                effective(&e) == Some(want)
                    && hook(&e) == Some(by)
                    && rule_id(&e) == Some("w1.persist"),
                "{op}: want {want:?} on {by}: {}",
                show(&e)
            );
            ensure!(
                has == (had == (want == Effective::Denied)),
                "{op} was {want:?}, ACL on the file: {has}"
            );
        }
        Ok(())
    })
}

fn has_acl(path: &str) -> Result<bool> {
    let path = std::ffi::CString::new(path)?;
    // SAFETY: NUL-terminated strings; a null buffer of size 0 asks for the
    // length only.
    let n = unsafe {
        libc::getxattr(
            path.as_ptr(),
            c"system.posix_acl_access".as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    };
    Ok(n > 0)
}
