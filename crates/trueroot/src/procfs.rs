//! The daemon's and the watchdog's own view of procfs.
//!
//! Root can mount something over `/proc/<pid>`, and what is read there is
//! then not the process's. A procfs instance that is mounted nowhere has no
//! path to cover.
//!
//! Nobody else can open the directories of such an instance either, and so
//! nobody can keep the daemon waiting there. What a file in them says can
//! still depend on the process it is about: `cmdline`, `environ`, `maps` and
//! the like are read from its memory ([`crate::helper`]).

use std::ffi::{CStr, CString, OsString};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::thread;

use trueroot_common::fsid::Mounts;

mod walk;

/// `linux/mount.h`.
const FSOPEN_CLOEXEC: libc::c_long = 1;
const FSCONFIG_CMD_CREATE: libc::c_long = 6;
const FSMOUNT_CLOEXEC: libc::c_long = 1;
const MOUNT_ATTR_NOSUID_NODEV_NOEXEC: libc::c_long = 0x2 | 0x4 | 0x8;
const MOVE_MOUNT_F_EMPTY_PATH: libc::c_long = 4;

/// Where `/proc/<pid>/` files are read from.
pub struct Procfs {
    root: OwnedFd,
    is_own: bool,
}

/// Which file a process runs: device and inode, as stat(2) has them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExeId(u64, u64);

/// The name by which [`Procfs::command`] starts this program.
pub fn own_exe() -> String {
    format!("{}/exe", std::process::id())
}

impl Procfs {
    /// The one this process keeps: [`Procfs::detached`], or without it (not
    /// root, a kernel before 5.8) the one at `/proc`, where a lookup can take
    /// as long as a user likes. Making it waits for nobody.
    pub fn own() -> io::Result<&'static Self> {
        static OWN: OnceLock<Procfs> = OnceLock::new();
        if let Some(own) = OWN.get() {
            return Ok(own);
        }
        let made = Self::detached().or_else(|e| {
            log::warn!(
                "no procfs of its own ({e}); reading /proc, where any user can keep it waiting"
            );
            Self::mounted()
        })?;
        Ok(OWN.get_or_init(|| made))
    }

    /// Starts this program again, the file that runs now even if its path
    /// has a new one, without a lookup in the `/proc` that others can open.
    /// The child starts with this procfs as its working directory; one that
    /// goes on for longer goes to `/` first. It is not spared like the daemon
    /// when memory runs out (`OOMScoreAdjust=` in the unit, which it inherits).
    pub fn command(&'static self) -> Command {
        let mut cmd = Command::new(own_exe());
        // SAFETY: runs between fork and exec and makes only async-signal-safe
        // calls, on a descriptor that is never closed and one of its own.
        unsafe {
            cmd.pre_exec(|| {
                if libc::fchdir(self.root.as_raw_fd()) != 0 {
                    return Err(io::Error::last_os_error());
                }
                // Best effort. Not by way of `/proc`: the daemon waits here too.
                let flags = libc::O_WRONLY | libc::O_CLOEXEC;
                let adj = libc::open(c"self/oom_score_adj".as_ptr(), flags);
                if adj >= 0 {
                    libc::write(adj, c"0".as_ptr().cast(), 1);
                    libc::close(adj);
                }
                Ok(())
            });
        }
        cmd
    }

    /// The one at `/proc`.
    pub fn mounted() -> io::Result<Self> {
        File::open("/proc").map(Self::at_dir)
    }

    /// A directory that stands in for it.
    #[cfg(test)]
    pub fn under(dir: &Path) -> io::Result<Self> {
        File::open(dir).map(Self::at_dir)
    }

    fn at_dir(dir: File) -> Self {
        Self {
            root: dir.into(),
            is_own: false,
        }
    }

    /// One of its own; needs `CAP_SYS_ADMIN`. Since 5.8 each procfs mount is
    /// an instance with its own options, so this changes nothing for the one
    /// at `/proc`.
    pub fn detached() -> io::Result<Self> {
        // SAFETY: a NUL-terminated string and flags; returns a new fd or -1.
        let ctx = fd(unsafe { libc::syscall(libc::SYS_fsopen, c"proc".as_ptr(), FSOPEN_CLOEXEC) })?;
        // SAFETY: this command takes no key and no value.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_fsconfig,
                ctx.as_raw_fd(),
                FSCONFIG_CMD_CREATE,
                std::ptr::null::<libc::c_char>(),
                std::ptr::null::<libc::c_void>(),
                0,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: integers only; returns a new fd or -1.
        let root = fd(unsafe {
            libc::syscall(
                libc::SYS_fsmount,
                ctx.as_raw_fd(),
                FSMOUNT_CLOEXEC,
                MOUNT_ATTR_NOSUID_NODEV_NOEXEC,
            )
        })?;
        Ok(Self { root, is_own: true })
    }

    pub fn root(&self) -> BorrowedFd<'_> {
        self.root.as_fd()
    }

    /// The pid namespace of this process, as the inode number of its file. By
    /// `self`: what is mounted at `/proc` can show another namespace, where
    /// this process has another pid.
    pub fn pid_namespace(&self) -> io::Result<u64> {
        let file = self.open_at("self/ns/pid", libc::O_PATH)?;
        Ok(file.metadata()?.ino())
    }

    /// The mounts that this process sees.
    pub fn mounts(&self) -> io::Result<Mounts> {
        let table = self.read(std::process::id(), "mountinfo")?;
        Mounts::of_table(&String::from_utf8_lossy(&table))
    }

    /// Runs `f`, which goes by path, with the path that leads to this procfs: `.`
    /// in a thread that has a working directory of its own.
    pub fn within<T: Send>(&self, f: impl FnOnce(&Path) -> T + Send) -> io::Result<T> {
        let run = || {
            // SAFETY: a flag, and a descriptor that `self` keeps open.
            let r = unsafe {
                match libc::unshare(libc::CLONE_FS) {
                    0 => libc::fchdir(self.root.as_raw_fd()),
                    e => e,
                }
            };
            match r {
                0 => Ok(f(Path::new("."))),
                _ => Err(io::Error::last_os_error()),
            }
        };
        thread::scope(|s| {
            let name = thread::current().name().unwrap_or("trueroot").to_owned();
            let ran = thread::Builder::new().name(name).spawn_scoped(s, run)?;
            ran.join()
                .unwrap_or_else(|_| Err(io::Error::other("its thread panicked")))
        })
    }

    /// Whether nobody else can open or cover its directories.
    pub fn is_own(&self) -> bool {
        self.is_own
    }

    /// `<pid>/<name>`, as bytes: a process chooses its own name.
    pub fn read(&self, pid: u32, name: &str) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.open(pid, name)?.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// For a file that a process can make as long as it likes.
    pub fn open(&self, pid: u32, name: &str) -> io::Result<File> {
        self.at(pid, name, libc::O_RDONLY)
    }

    /// The file `pid` runs, not opened for anything (`O_PATH`).
    pub fn exe_file(&self, pid: u32) -> io::Result<File> {
        self.at(pid, "exe", libc::O_PATH)
    }

    /// The same, as stat(2) has it.
    pub fn exe(&self, pid: u32) -> io::Result<ExeId> {
        let m = self.exe_file(pid)?.metadata()?;
        Ok(ExeId(m.dev(), m.ino()))
    }

    /// Opens the file that this process has open as `file` once more, for
    /// reading, whatever `file` was opened for. `flags` are more ones.
    pub fn reopen(&self, file: BorrowedFd, flags: libc::c_int) -> io::Result<File> {
        let name = format!("fd/{}", file.as_raw_fd());
        self.at(std::process::id(), &name, libc::O_RDONLY | flags)
    }

    /// The path of the file that this process has open as `file`, as the kernel
    /// prints it.
    pub fn path_of(&self, file: BorrowedFd) -> io::Result<PathBuf> {
        let name = format!("fd/{}", file.as_raw_fd());
        let path = self.exe_path(std::process::id(), &name)?;
        Ok(PathBuf::from(OsString::from_vec(path)))
    }

    fn at(&self, pid: u32, name: &str, flags: libc::c_int) -> io::Result<File> {
        self.open_at(&format!("{pid}/{name}"), flags)
    }

    fn open_at(&self, path: &str, flags: libc::c_int) -> io::Result<File> {
        let path = CString::new(path)?;
        let path: &CStr = &path;
        // SAFETY: `path` is NUL-terminated and outlives the call; returns a
        // new fd or -1.
        let r = unsafe {
            libc::openat(
                self.root.as_raw_fd(),
                path.as_ptr(),
                flags | libc::O_CLOEXEC,
            )
        };
        fd(r.into()).map(File::from)
    }
}

/// Moves the calling thread to a mount namespace whose `/proc` no process
/// outside of it can open or cover, for code that goes by path. Needs
/// `CAP_SYS_ADMIN`. What is mounted or unmounted on the host later is so there
/// too. `false` when that cannot be: the `/proc` it had is still there, where a
/// user can keep it waiting, and stderr has the reason. After an error there is
/// none at all, and nothing would be found.
pub fn private() -> io::Result<bool> {
    let done = |r: libc::c_long| match r {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    };
    let none = std::ptr::null();
    // The new one first: what can fail does so while the old one is there.
    let made = Procfs::detached().and_then(|new| {
        // SAFETY: flags, NUL-terminated strings and null pointers where
        // mount(2) takes them.
        unsafe {
            done(libc::unshare(libc::CLONE_NEWNS).into())?;
            let slave = libc::MS_REC | libc::MS_SLAVE;
            done(libc::mount(none, c"/".as_ptr(), none, slave, none.cast()).into())?;
            // Not over it: mounting there can wait for others too. There may be
            // several; `EINVAL` is that there is none left to be unmounted.
            while libc::umount2(c"/proc".as_ptr(), libc::MNT_DETACH) == 0 {}
            match io::Error::last_os_error() {
                e if e.raw_os_error() == Some(libc::EINVAL) => {}
                e => return Err(e),
            }
        }
        Ok(new)
    });
    let new = match made {
        Ok(new) => new,
        Err(e) => {
            eprintln!("trueroot: no /proc of its own, a user can keep it waiting in this one: {e}");
            return Ok(false);
        }
    };
    // SAFETY: an open descriptor, NUL-terminated strings and flags.
    done(unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            new.root.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_FDCWD,
            c"/proc".as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH,
        )
    })?;
    Ok(true)
}

fn fd(r: libc::c_long) -> io::Result<OwnedFd> {
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the caller passes what a call that opens a new fd returned.
    Ok(unsafe { OwnedFd::from_raw_fd(r as RawFd) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_this_process() {
        check(&Procfs::mounted().unwrap());
        match Procfs::detached() {
            Ok(own) => check(&own),
            Err(e) => println!("SKIPPED: a procfs of its own: {e}"),
        }
    }

    #[test]
    fn starts_this_program_again() {
        let own = Procfs::own().unwrap();
        assert!(std::ptr::eq(own, Procfs::own().unwrap()));
        assert_eq!(own.is_own(), Procfs::detached().is_ok());
        let out = own.command().arg("--list").output().unwrap();
        assert!(out.status.success(), "{out:?}");
        let tests = String::from_utf8_lossy(&out.stdout);
        assert!(tests.contains("starts_this_program_again"), "{tests}");
    }

    /// What the unit gives the daemon for that is inherited.
    #[test]
    fn what_it_starts_is_not_spared_when_memory_runs_out() {
        const THIS: &str = "procfs::tests::what_it_starts_is_not_spared_when_memory_runs_out";
        const ADJ: &str = "/proc/self/oom_score_adj";
        if std::env::var_os("STARTED_AGAIN").is_some() {
            println!("it has {}", std::fs::read_to_string(ADJ).unwrap());
            return;
        }
        if let Err(e) = std::fs::write(ADJ, "0") {
            println!("SKIPPED: only root can lower {ADJ} here: {e}");
            return;
        }
        // Not less, as the unit has it: that needs root.
        std::fs::write(ADJ, "100").unwrap();
        let mut again = Procfs::own().unwrap().command();
        let again = again.args([THIS, "--exact", "--nocapture"]);
        let out = again.env("STARTED_AGAIN", "1").output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("it has 0\n"), "{text}");
    }

    /// In namespaces of the test's own, where it may mount. Where a procfs may
    /// not be made, what is at `/proc` must stay there.
    #[test]
    fn a_private_proc_replaces_the_shared_one_or_leaves_it() {
        const THIS: &str = "procfs::tests::a_private_proc_replaces_the_shared_one_or_leaves_it";
        const MARK: &str = "/proc/mark";
        let mounted = |table: &str| {
            let table = std::fs::read_to_string(table)?;
            io::Result::Ok(
                table
                    .lines()
                    .filter(|l| l.split(' ').nth(4) == Some("/proc"))
                    .count(),
            )
        };
        if std::env::var_os("IN_NAMESPACES").is_some() {
            let own = private();
            let marked = std::path::Path::new(MARK).exists();
            // That of this thread. A tmpfs has none.
            let mounted = mounted("/proc/thread-self/mountinfo").unwrap_or_default();
            println!("own {own:?}, marked {marked}, mounted {mounted}");
            return;
        }
        let before = mounted("/proc/self/mountinfo").unwrap();
        let covered = format!("mount -t tmpfs none /proc && : > {MARK} && exec \"$0\" \"$@\"");
        let exe = std::env::current_exe().unwrap();
        let run = |namespaces: &[&str]| {
            let mut cmd = Command::new("unshare");
            cmd.args(namespaces).args(["sh", "-c", &covered]).arg(&exe);
            cmd.args([THIS, "--exact", "--nocapture"]);
            let out = cmd.env("IN_NAMESPACES", "1").output();
            out.map(|o| String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).into_owned())
        };
        if !Command::new("unshare")
            .args(["-Urm", "true"])
            .status()
            .is_ok_and(|s| s.success())
        {
            println!("SKIPPED: no user namespace here");
            return;
        }
        // A procfs shows a pid namespace, and needs rights over that.
        let text = run(&["-Urm"]).unwrap();
        assert!(text.contains("own Ok(false), marked true, "), "{text}");
        let text = run(&["-Urmpf", "--mount-proc"]).unwrap();
        // Neither the two that were on top of it there, nor the tmpfs only.
        let want = format!("own Ok(true), marked false, mounted {}\n", before + 1);
        assert!(text.contains(&want), "{want}{text}");
    }

    fn check(proc: &Procfs) {
        let me = std::process::id();
        let stat = proc.read(me, "stat").unwrap();
        assert!(stat.starts_with(format!("{me} (").as_bytes()));
        // SAFETY: gettid(2) has no preconditions.
        let here = unsafe { libc::gettid() }.cast_unsigned();
        let threads = proc.threads(me).unwrap();
        assert!(
            threads.contains(&me) && threads.contains(&here),
            "{threads:?}, not both {me} and {here}"
        );
        assert!(proc.threads(u32::MAX).is_err());
        let before = std::env::current_dir().unwrap();
        let stat = proc.within(|root| std::fs::read(root.join("self/stat")).unwrap());
        assert!(stat.unwrap().starts_with(format!("{me} (").as_bytes()));
        assert_eq!(std::env::current_dir().unwrap(), before);
        let exe = std::env::current_exe().unwrap().metadata().unwrap();
        assert_eq!(proc.exe(me).unwrap(), ExeId(exe.dev(), exe.ino()));
        let pids = std::fs::metadata("/proc/self/ns/pid").unwrap();
        assert_eq!(proc.pid_namespace().unwrap(), pids.ino());
        assert_eq!(
            proc.read(u32::MAX, "stat").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }
}
