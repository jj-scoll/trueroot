//! What the `opener` scenarios need and no guest has: libraries without code
//! of their own, and a mount whose server names the owner of its files.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::path::Path;

use anyhow::{Context, Result};

/// How the two segments of a [`fork_library`] are mapped.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Segments {
    /// The first executable, the second writable, as in any library.
    Code,
    /// The first only readable, the second writable.
    Data,
    /// Both only readable: the loader makes them writable for the one
    /// relocation (`DT_TEXTREL`). glibc before 2.35 cannot load it.
    ReadOnly,
}

/// An x86-64 shared library with no code in it: its one initializer is
/// libc's own `fork`, so a program that loads it goes on twice.
pub(super) fn fork_library(kind: Segments) -> Vec<u8> {
    const DATA: u64 = 0x1000;
    let strings = b"\0fork\0libc.so.6\0";
    let (strtab, symtab, rela) = (0x120u64, 0x130u64, 0x160u64);
    let dynamic = DATA + 0x10;
    let textrel = if kind == Segments::ReadOnly { 22 } else { 0 };
    let data = if kind == Segments::ReadOnly { 4 } else { 6 };
    let tags: [(u64, u64); 12] = [
        (1, 6), // DT_NEEDED: libc.so.6
        (5, strtab),
        (6, symtab),
        (7, rela),
        (8, 24), // DT_RELASZ
        (9, 24), // DT_RELAENT
        (10, strings.len() as u64),
        (11, 24),   // DT_SYMENT
        (25, DATA), // DT_INIT_ARRAY
        (27, 8),    // DT_INIT_ARRAYSZ
        (textrel, 0),
        (0, 0),
    ];
    let dynamic_len = 16 * tags.len() as u64;

    let mut f = vec![0u8; DATA as usize];
    let mut put = |at: u64, bytes: &[u8]| {
        let at = at as usize;
        f[at..at + bytes.len()].copy_from_slice(bytes);
    };
    put(0, b"\x7fELF\x02\x01\x01");
    put(16, &[3, 0, 62, 0, 1]); // ET_DYN, EM_X86_64, version 1
    put(32, &64u64.to_le_bytes()); // program headers follow
    put(52, &[64, 0, 56, 0, 4]); // header sizes, four program headers
    put(58, &[64]);
    // type, flags, offset (and address), size, alignment
    let segments: [(u32, u32, u64, u64, u64); 4] = [
        (
            1,
            if kind == Segments::Code { 5 } else { 4 },
            0,
            rela + 24,
            0x1000,
        ),
        (1, data, DATA, 0x10 + dynamic_len, 0x1000),
        (2, data, dynamic, dynamic_len, 8),
        (0x6474_e551, 6, 0, 0, 16), // PT_GNU_STACK
    ];
    for (i, (kind, flags, at, len, align)) in segments.into_iter().enumerate() {
        let h = 64 + 56 * i as u64;
        put(h, &kind.to_le_bytes());
        put(h + 4, &flags.to_le_bytes());
        for (n, v) in [at, at, at, len, len, align].into_iter().enumerate() {
            put(h + 8 + 8 * n as u64, &v.to_le_bytes());
        }
    }
    put(strtab, strings);
    // Symbol 1: `fork`, a global function defined elsewhere.
    put(symtab + 24, &[1, 0, 0, 0, 0x12]);
    // R_X86_64_64 of symbol 1 into the initializer slot.
    put(rela, &DATA.to_le_bytes());
    put(rela + 8, &(1u64 << 32 | 1).to_le_bytes());

    f.extend([0; 0x10]);
    for (tag, value) in tags {
        f.extend(tag.to_le_bytes());
        f.extend(value.to_le_bytes());
    }
    f
}

/// A FUSE mount for `uid`, made as `fusermount3` makes one for that user
/// (`nosuid`, `nodev`, no `allow_other`), and served by a thread here. It
/// holds the same bytes under three names: [`Owned::ROOT`], which the server
/// says uid 0 owns, [`Owned::USER`], which it says `uid` owns, and
/// [`Owned::NUMBER_0`], the user's with inode number 0.
pub(super) struct Owned {
    at: String,
}

impl Owned {
    pub(super) const ROOT: &str = "roots.so";
    pub(super) const USER: &str = "users.so";
    pub(super) const NUMBER_0: &str = "number-0";

    pub(super) fn mount(at: &str, uid: u32, content: Vec<u8>) -> Result<Self> {
        std::fs::create_dir_all(at)?;
        let dev = File::options()
            .read(true)
            .write(true)
            .open("/dev/fuse")
            .context("opening /dev/fuse")?;
        let options = format!(
            "fd={},rootmode=40000,user_id={uid},group_id={uid}",
            dev.as_raw_fd()
        );
        let (dir, options) = (
            std::ffi::CString::new(at)?,
            std::ffi::CString::new(options)?,
        );
        // SAFETY: NUL-terminated strings that outlive the call.
        let r = unsafe {
            libc::mount(
                c"opener".as_ptr(),
                dir.as_ptr(),
                c"fuse".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV,
                options.as_ptr().cast(),
            )
        };
        if r != 0 {
            return Err(std::io::Error::last_os_error()).context("mounting fuse");
        }
        // Ends when the unmount makes its reads fail.
        std::thread::spawn(move || serve(dev, uid, &content));
        Ok(Self { at: at.into() })
    }

    pub(super) fn path(&self, name: &str) -> String {
        Path::new(&self.at).join(name).display().to_string()
    }
}

/// The shell command that shows `mount` through an overlay in `at/all`, for
/// a process that may mount in its own user namespace. `at/seen` then has
/// the owner and the file system type of [`Owned::ROOT`] there. The first
/// `stat` gives the root of `mount` its mode: until then it is 0, and an overlay
/// keeps the one it finds.
pub(super) fn overlay(at: &str, mount: &Owned) -> String {
    let lower = &mount.at;
    format!(
        "mkdir -p {at}/none {at}/all && stat {lower} >{at}/lower \
         && mount -t overlay -o lowerdir={lower}:{at}/none overlay {at}/all \
         && stat -c '%u' {at}/all/{root} >{at}/seen \
         && stat -f -c '%t' {at}/all/{root} >>{at}/seen",
        root = Owned::ROOT
    )
}

impl Drop for Owned {
    fn drop(&mut self) {
        if let Ok(dir) = std::ffi::CString::new(self.at.as_str()) {
            // SAFETY: a NUL-terminated string that outlives the call.
            unsafe { libc::umount2(dir.as_ptr(), libc::MNT_DETACH) };
        }
    }
}

/// `struct fuse_attr` of node 1 (the directory), 2 ([`Owned::ROOT`]), 3
/// ([`Owned::USER`]) or 4 ([`Owned::NUMBER_0`]).
fn attr(node: u64, uid: u32, size: usize) -> Vec<u8> {
    let (mode, size) = if node == 1 {
        (0o040_755u32, 0)
    } else {
        (0o100_755, size as u64)
    };
    let owner = if node == 2 { 0 } else { uid };
    let number = if node == 4 { 0 } else { node };
    let mut a = Vec::new();
    for v in [number, size, size.div_ceil(512), 0, 0, 0] {
        a.extend(v.to_le_bytes());
    }
    for v in [0, 0, 0, mode, 1, owner, owner, 0, 4096, 0] {
        a.extend(v.to_le_bytes());
    }
    a
}

/// Answers the kernel until the mount is gone
/// (`include/uapi/linux/fuse.h`, protocol 7.31).
fn serve(mut dev: File, uid: u32, content: &[u8]) {
    let mut buf = vec![0u8; 1 << 17];
    loop {
        let n = match dev.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.raw_os_error() == Some(libc::ENODEV) => return,
            Err(e) if matches!(e.raw_os_error(), Some(libc::EINTR | libc::ENOENT)) => continue,
            Err(e) => {
                println!("fuse server: {e}");
                return;
            }
        };
        let Some(request) = buf.get(..n).filter(|r| r.len() >= 40) else {
            return;
        };
        let u32_at = |at: usize| {
            let b = request.get(at..at + 4).and_then(|b| b.try_into().ok());
            u32::from_le_bytes(b.unwrap_or_default())
        };
        let u64_at = |at: usize| u64::from(u32_at(at)) | u64::from(u32_at(at + 4)) << 32;
        let (opcode, unique, node) = (u32_at(4), u64_at(8), u64_at(16));
        let body = &request[40..];
        let mut out = Vec::new();
        let mut error = 0i32;
        match opcode {
            // FORGET, INTERRUPT, BATCH_FORGET: no answer.
            2 | 36 | 42 => continue,
            // INIT
            26 => {
                for v in [7u32, 31, u32_at(48), 0, 0, 4096, 1] {
                    out.extend(v.to_le_bytes());
                }
                out.resize(64, 0);
            }
            // LOOKUP
            1 => {
                let name = body.split(|b| *b == 0).next().unwrap_or_default();
                let node = if name == Owned::ROOT.as_bytes() {
                    2
                } else if name == Owned::USER.as_bytes() {
                    3
                } else if name == Owned::NUMBER_0.as_bytes() {
                    4
                } else {
                    0
                };
                if node == 0 {
                    error = -libc::ENOENT;
                } else {
                    for v in [node, 0, 60, 60, 0] {
                        out.extend(u64::to_le_bytes(v));
                    }
                    out.extend(attr(node, uid, content.len()));
                }
            }
            // GETATTR
            3 => {
                for v in [60u64, 0] {
                    out.extend(v.to_le_bytes());
                }
                out.extend(attr(node, uid, content.len()));
            }
            // OPEN
            14 => out.resize(16, 0),
            // READ
            15 => {
                let from = usize::try_from(u64_at(48)).unwrap_or(usize::MAX);
                let from = from.min(content.len());
                let to = from.saturating_add(u32_at(56) as usize);
                out.extend(&content[from..to.min(content.len())]);
            }
            // STATFS, which an overlay asks its lower layer: names of up to
            // 255 bytes, the rest 0.
            17 => {
                out.resize(80, 0);
                out[44] = 255;
            }
            // RELEASE, FLUSH
            18 | 25 => {}
            _ => error = -libc::ENOSYS,
        }
        let mut answer = (16 + out.len() as u32).to_le_bytes().to_vec();
        answer.extend(error.to_le_bytes());
        answer.extend(unique.to_le_bytes());
        answer.extend(out);
        // One write is one answer; an interrupted request has none to take.
        let _ = dev.write(&answer);
    }
}

#[cfg(test)]
mod tests {
    use super::{Owned, Segments, fork_library, overlay};

    /// The library with code and the one without differ in one bit, and a
    /// program that loads any of the three runs on twice.
    #[test]
    fn the_library_forks_its_program() {
        let differ: Vec<_> = fork_library(Segments::Data)
            .into_iter()
            .zip(fork_library(Segments::Code))
            .filter(|(a, b)| a != b)
            .collect();
        assert_eq!(differ, [(4, 5)]);
        let dir = tempfile::tempdir().unwrap();
        let text = dir.path().join("text");
        std::fs::write(&text, "x\n").unwrap();
        for kind in [Segments::Code, Segments::Data, Segments::ReadOnly] {
            let library = dir.path().join("fork.so");
            std::fs::write(&library, fork_library(kind)).unwrap();
            let out = std::process::Command::new("head")
                .args(["-c1"])
                .arg(&text)
                .env("LD_PRELOAD", &library)
                .output()
                .unwrap();
            assert_eq!(out.stdout, b"xx", "{kind:?}: {out:?}");
        }
    }

    /// Mounting needs `CAP_SYS_ADMIN`, which a user namespace gives: run
    /// the test binary under `unshare -Urm` with `--ignored`.
    #[test]
    #[ignore = "mounts: run under unshare -Urm"]
    fn the_fuse_server_serves_a_library() {
        let dir = tempfile::tempdir().unwrap();
        let text = dir.path().join("text");
        std::fs::write(&text, "x\n").unwrap();
        let at = dir.path().join("fuse");
        let mount = Owned::mount(at.to_str().unwrap(), 0, fork_library(Segments::Code)).unwrap();
        let number_0 = std::fs::metadata(mount.path(Owned::NUMBER_0)).unwrap();
        assert_eq!(std::os::unix::fs::MetadataExt::ino(&number_0), 0);
        let over = overlay(&dir.path().join("over").display().to_string(), &mount);
        let script = format!("{over} && cat {}", dir.path().join("over/seen").display());
        let status = std::process::Command::new("sh")
            .args(["-c", &script])
            .status();
        assert!(status.unwrap().success(), "{over}");
        let through = dir.path().join("over/all").join(Owned::ROOT);
        for name in [
            Owned::ROOT,
            Owned::USER,
            Owned::NUMBER_0,
            through.to_str().unwrap(),
        ] {
            let out = std::process::Command::new("head")
                .args(["-c1"])
                .arg(&text)
                .env("LD_PRELOAD", mount.path(name))
                .output()
                .unwrap();
            assert_eq!(out.stdout, b"xx", "{name}: {out:?}");
        }
    }
}
