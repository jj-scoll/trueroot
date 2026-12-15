//! S1: inode storage from aya 0.16 + aya-ebpf 0.3. Load and attach, reach
//! `bpf_inode_storage_get` from LSM programs, survival across rename, hard
//! link, copy, O_TMPFILE+linkat and `drop_caches`; plus decision 12's two
//! questions (`O_TRUNC` in `f_flags` at `security_file_open`, and
//! `i_generation` on tmpfs).

use std::ffi::CString;
use std::fs;
use std::os::unix::fs::MetadataExt;

use anyhow::{Context, Result};
use aya::Ebpf;
use aya::maps::{Array, HashMap, InodeStorage};
use aya::programs::{FEntry, Lsm};
use aya::{Btf, Pod};

use crate::{banner, errno, load, sh, verdict};

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct Taint {
    tags: u32,
    writes: u32,
    writer_tgid: u32,
    _pad: u32,
    first_ns: u64,
    last_ns: u64,
}
// SAFETY: plain repr(C) integers.
unsafe impl Pod for Taint {}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct Probe {
    seq: u64,
    role: u32,
    present: u32,
    tags: u32,
    writes: u32,
    generation: u32,
    f_flags: u32,
    f_mode: u32,
    i_mode: u32,
    dev: u64,
    ino: u64,
}
// SAFETY: plain repr(C) integers.
unsafe impl Pod for Probe {}

const O_TRUNC: u32 = libc::O_TRUNC as u32;

struct Ctx {
    bpf: Ebpf,
    me: u32,
}

impl Ctx {
    fn role(&mut self, r: Option<u32>) -> Result<()> {
        let mut m: HashMap<_, u32, u32> =
            HashMap::try_from(self.bpf.map_mut("ROLE").context("ROLE")?)?;
        match r {
            Some(r) => m.insert(&self.me, &r, 0)?,
            None => {
                let _ = m.remove(&self.me);
            }
        }
        Ok(())
    }

    fn probe(&self) -> Probe {
        HashMap::<_, u32, Probe>::try_from(self.bpf.map("PROBE").unwrap())
            .ok()
            .and_then(|m| m.get(&self.me, 0).ok())
            .unwrap_or_default()
    }

    fn stat(&self, i: u32) -> u64 {
        Array::<_, u64>::try_from(self.bpf.map("STATS").unwrap())
            .ok()
            .and_then(|m| m.get(&i, 0).ok())
            .unwrap_or(0)
    }

    /// Userspace read of the inode's storage through an fd (`taint show`).
    fn user_get(&self, path: &str) -> String {
        let f = match fs::File::open(path) {
            Ok(f) => f,
            Err(e) => return format!("open: {e}"),
        };
        let m: InodeStorage<_, Taint> = match InodeStorage::try_from(self.bpf.map("TAINT").unwrap())
        {
            Ok(m) => m,
            Err(e) => return format!("typed map: {e}"),
        };
        match m.get(&f, 0) {
            Ok(t) => format!(
                "present tags={} writes={} writer={}",
                t.tags, t.writes, t.writer_tgid
            ),
            Err(e) => format!("absent ({e})"),
        }
    }

    /// Opens `path` with `flags` (and writes a byte when writing), prints
    /// what the LSM program saw.
    fn open(&self, label: &str, path: &str, flags: i32) -> Probe {
        let c = CString::new(path).unwrap();
        // SAFETY: a NUL-terminated path.
        let fd = unsafe { libc::open(c.as_ptr(), flags | libc::O_CLOEXEC, 0o644) };
        if fd < 0 {
            println!(
                "  [{label}] open {path} flags={flags:#x}: errno {}",
                errno()
            );
            return Probe::default();
        }
        if flags & (libc::O_WRONLY | libc::O_RDWR) != 0 {
            // SAFETY: one byte from a live buffer.
            unsafe { libc::write(fd, b"x".as_ptr().cast(), 1) };
        }
        // SAFETY: our fd.
        unsafe { libc::close(fd) };
        let p = self.probe();
        println!(
            "  [{label}] {path}: role={} storage={} tags={} writes={} dev={:#x} ino={} gen={:#010x} f_flags={:#o} O_TRUNC_in_f_flags={} f_mode={:#x} i_mode={:#o}",
            p.role,
            if p.present == 1 { "PRESENT" } else { "absent" },
            p.tags,
            p.writes,
            p.dev,
            p.ino,
            p.generation,
            p.f_flags,
            p.f_flags & O_TRUNC != 0,
            p.f_mode,
            p.i_mode
        );
        p
    }
}

fn fs_type(dir: &str) -> String {
    let c = CString::new(dir).unwrap();
    // SAFETY: zeroed statfs is a valid out-parameter.
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: valid path and out-parameter.
    if unsafe { libc::statfs(c.as_ptr(), &mut s) } != 0 {
        return format!("statfs errno {}", errno());
    }
    let name = match s.f_type as u64 {
        0x0102_1994 => "tmpfs",
        0xEF53 => "ext4",
        0x5846_5342 => "xfs",
        0x9123_683E => "btrfs",
        _ => "other",
    };
    format!("{name} (f_type={:#x})", s.f_type)
}

fn drop_caches() {
    // SAFETY: plain syscall.
    unsafe { libc::sync() };
    let r = fs::write("/proc/sys/vm/drop_caches", "3");
    println!("  drop_caches=3: {r:?}");
}

pub fn run(dirs: &[String]) -> Result<()> {
    banner("S1 inode storage");
    let mut bpf = load(0)?;
    println!(
        "  TAINT map type: {:?}",
        bpf.map("TAINT")
            .map(|m| format!("{m:?}").split('(').next().unwrap_or("").to_owned())
    );
    let btf = Btf::from_sys_fs()?;
    let mut ok = true;
    for (name, hook) in [("p3_s1_fopen", "file_open"), ("p3_s1_link", "inode_link")] {
        let p: &mut Lsm = bpf.program_mut(name).context(name)?.try_into()?;
        ok &= verdict(name, p.load(hook, &btf));
        if ok {
            match p.attach() {
                Ok(_) => println!("  attach {name}: OK"),
                Err(e) => {
                    println!("  attach {name}: FAILED: {e:#}");
                    ok = false;
                }
            }
        }
    }
    {
        let p: &mut FEntry = bpf
            .program_mut("p3_s1_fentry_storage")
            .context("fentry")?
            .try_into()?;
        let r = p.load("security_file_open", &btf);
        println!("  (expected REJECTED: inode storage from fentry)");
        verdict("p3_s1_fentry_storage", r);
    }
    if !ok {
        println!("S1 stops: an LSM program did not load");
        return Ok(());
    }
    let mut c = Ctx {
        bpf,
        me: std::process::id(),
    };

    for dir in dirs {
        let _ = fs::remove_dir_all(dir);
        fs::create_dir_all(dir)?;
        println!("--- dir {dir}: {}", fs_type(dir));
        let a = format!("{dir}/a");
        let b = format!("{dir}/b");
        let l = format!("{dir}/l");
        let cp = format!("{dir}/copy");
        let t = format!("{dir}/tmpf");

        c.role(Some(1))?;
        c.open(
            "write-create",
            &a,
            libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
        );
        c.open("write-trunc", &a, libc::O_WRONLY | libc::O_TRUNC);
        c.open("write-append", &a, libc::O_WRONLY | libc::O_APPEND);
        c.open("rdwr-trunc", &a, libc::O_RDWR | libc::O_TRUNC);

        c.role(Some(2))?;
        c.open("read", &a, libc::O_RDONLY);
        println!("  [user-get a] {}", c.user_get(&a));
        fs::rename(&a, &b)?;
        c.open("after-rename", &b, libc::O_RDONLY);
        fs::hard_link(&b, &l)?;
        println!("  [link hook] hits={} misses={}", c.stat(4), c.stat(5));
        c.open("via-hardlink", &l, libc::O_RDONLY);
        fs::copy(&b, &cp)?;
        c.open("untagged-copy", &cp, libc::O_RDONLY);

        // O_TMPFILE + linkat by a tainting writer (§6.1 row 8).
        c.role(Some(1))?;
        let cd = CString::new(dir.as_str()).unwrap();
        // SAFETY: valid path.
        let fd = unsafe { libc::open(cd.as_ptr(), libc::O_TMPFILE | libc::O_WRONLY, 0o644) };
        if fd < 0 {
            println!("  [o_tmpfile] open: errno {}", errno());
        } else {
            let p = c.probe();
            println!(
                "  [o_tmpfile] open: storage={} f_mode={:#x} ino={}",
                if p.present == 1 { "PRESENT" } else { "absent" },
                p.f_mode,
                p.ino
            );
            let src = CString::new(format!("/proc/self/fd/{fd}")).unwrap();
            let dst = CString::new(t.as_str()).unwrap();
            // SAFETY: valid paths.
            let r = unsafe {
                libc::linkat(
                    libc::AT_FDCWD,
                    src.as_ptr(),
                    libc::AT_FDCWD,
                    dst.as_ptr(),
                    libc::AT_SYMLINK_FOLLOW,
                )
            };
            println!(
                "  [o_tmpfile] linkat: {r} errno {}",
                if r < 0 { errno() } else { 0 }
            );
            // SAFETY: our fd.
            unsafe { libc::close(fd) };
        }
        c.role(Some(2))?;
        c.open("tmpfile-linked", &t, libc::O_RDONLY);

        // Eviction: no fd, cwd or mapping holds b/l now.
        for round in 1..=3 {
            drop_caches();
            let p = c.open(&format!("after-drop_caches-{round}"), &b, libc::O_RDONLY);
            println!("  [user-get b] {}", c.user_get(&b));
            if p.present == 0 {
                break;
            }
        }

        // i_generation and inode-number reuse.
        c.role(None)?;
        c.role(Some(2))?;
        let mut seen = Vec::new();
        for i in 0..4 {
            let g = format!("{dir}/g{i}");
            fs::write(&g, "x")?;
            let p = c.open(&format!("gen-{i}"), &g, libc::O_RDONLY);
            seen.push((p.ino, p.generation));
        }
        for i in 0..4 {
            fs::remove_file(format!("{dir}/g{i}"))?;
        }
        drop_caches();
        for i in 0..4 {
            let g = format!("{dir}/h{i}");
            fs::write(&g, "x")?;
            let p = c.open(&format!("gen-new-{i}"), &g, libc::O_RDONLY);
            if let Some((_, old)) = seen.iter().find(|(ino, _)| *ino == p.ino) {
                println!(
                    "  [reuse] ino {} reused: old gen {:#010x} new gen {:#010x}",
                    p.ino, old, p.generation
                );
            }
        }
        let md = fs::metadata(&b)?;
        println!("  [stat b] dev={:#x} ino={}", md.dev(), md.ino());
        c.role(None)?;
    }
    println!(
        "stats: created={} create_fail={} read_hit={} read_miss={} link_hit={} link_miss={}",
        c.stat(0),
        c.stat(1),
        c.stat(2),
        c.stat(3),
        c.stat(4),
        c.stat(5)
    );
    println!(
        "mounts: {}",
        sh("findmnt -no TARGET,FSTYPE / /tmp /var/tmp /dev/shm | tr '\\n' ';'")
    );
    Ok(())
}
