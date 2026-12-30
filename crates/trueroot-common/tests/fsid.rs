//! `fsid`: the kernel `InodeKey` computed in userspace (moved from the
//! catalogue in Task 7's fix round so the policy compiler shares it).

use std::ffi::CString;
use std::fs;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use trueroot_common::fsid::{
    BCACHEFS_SUPER_MAGIC, BTRFS_SUPER_MAGIC, Mounts, ReadLimit, encode_kernel_dev, find_kernel_dev,
    fs_magic, inode_key_for, inode_key_is_unique, kernel_dev_for, parse_mountinfo_dev, statx,
    statx_fd,
};

#[test]
fn parse_mountinfo_dev_uses_field_3() {
    let text = "35 1 8:3 / /boot rw - ext4 /dev/sda3 rw\n\
                36 35 0:31 / / rw,relatime - btrfs /dev/vda3 rw\n";
    assert_eq!(parse_mountinfo_dev(text, 36), Some((0, 31)));
    assert_eq!(parse_mountinfo_dev(text, 35), Some((8, 3)));
    assert_eq!(parse_mountinfo_dev(text, 99), None);
    assert_eq!(parse_mountinfo_dev("36 35 garbage / /", 36), None);
}

#[test]
fn kernel_dev_encoding_is_major_shl_20() {
    assert_eq!(encode_kernel_dev(8, 3), 0x80_0003);
    assert_eq!(encode_kernel_dev(0, 31), 31);
    assert_eq!(encode_kernel_dev(259, 0x1_2345), (259 << 20) | 0x1_2345);
}

/// A key's device comes from the mount table, never from `st_dev`: a table
/// that maps the file's mount to a made-up device yields that device.
#[test]
fn mounts_key_takes_dev_from_the_table() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("x");
    fs::write(&f, "x").unwrap();
    let stx = statx(&f, 0).unwrap();
    let fake = Mounts::parse(&format!(
        "{} 1 7:999 / / rw - fake fake rw\nnot a mount line\n",
        stx.stx_mnt_id
    ));
    let k = fake.inode_key_for(&f).unwrap();
    assert_eq!(k.dev, encode_kernel_dev(7, 999));
    assert_eq!(k.ino, fs::metadata(&f).unwrap().ino());
    // A mount the table does not know is an error, not a zero device.
    assert!(Mounts::parse("").inode_key_for(&f).is_err());
}

/// End to end through statx and the real mountinfo: on filesystems whose
/// stat `st_dev` is the superblock's device (ext4, xfs, tmpfs), the two
/// must agree after decoding. btrfs/overlay/zfs/bcachefs report another
/// device in `st_dev`, which is the reason this module exists.
#[test]
fn kernel_dev_for_matches_st_dev_on_plain_filesystems() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("x");
    fs::write(&f, "x").unwrap();
    let dev = kernel_dev_for(&f).unwrap();
    assert_eq!(inode_key_for(&f).unwrap().dev, dev);
    assert_eq!(Mounts::read().unwrap().inode_key_for(&f).unwrap().dev, dev);
    let fstype = fstype_of(dir.path());
    if ["btrfs", "overlay", "zfs", "bcachefs"].contains(&fstype.as_str()) {
        eprintln!("skipping st_dev comparison on {fstype}");
        return;
    }
    let st = fs::metadata(&f).unwrap().dev();
    let want = encode_kernel_dev(libc::major(st), libc::minor(st));
    assert_eq!(dev, want, "fstype {fstype}");
}

/// Review I2 (Task 7): btrfs and bcachefs number inodes per subvolume
/// under one `s_dev`, so their keys can be forged to collide.
#[test]
fn btrfs_and_bcachefs_inode_keys_are_not_unique() {
    assert!(!inode_key_is_unique(BTRFS_SUPER_MAGIC));
    assert!(!inode_key_is_unique(BCACHEFS_SUPER_MAGIC));
    for plain in [0xEF53, 0x5846_5342, 0x0102_1994] {
        // ext4, xfs, tmpfs
        assert!(inode_key_is_unique(plain), "{plain:#x}");
    }
    let dir = tempfile::tempdir().unwrap();
    let magic = fs_magic(dir.path()).unwrap();
    let fstype = fstype_of(dir.path());
    assert_eq!(
        inode_key_is_unique(magic),
        !["btrfs", "bcachefs"].contains(&fstype.as_str()),
        "{fstype} {magic:#x}"
    );
}

fn fstype_of(p: &Path) -> String {
    let out = std::process::Command::new("stat")
        .args(["-f", "-c", "%T"])
        .arg(p)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// What [`stat_without_the_server`] comes to.
const ANSWERED: libc::c_int = 0;
const NOT_ALLOWED: libc::c_int = 1;
const WAITED: libc::c_int = 2;

/// Opens a directory on a FUSE filesystem, whose server then answers no more,
/// as that of a network mount can, and calls `statx_fd` on it.
///
/// In a forked child, for namespaces of its own. It is the server; a child of
/// its own opens the directory, and `SIGALRM` ends that one if it waits. Only
/// system calls after the fork: the test's other threads are not there.
fn stat_without_the_server(dir: &Path) -> libc::c_int {
    // SAFETY: neither call has preconditions.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let ids = [
        (c"/proc/self/setgroups", "deny".to_string()),
        (c"/proc/self/uid_map", format!("0 {uid} 1")),
        (c"/proc/self/gid_map", format!("0 {gid} 1")),
    ];
    // The mount options name the descriptor, so its number is fixed here.
    let device = fs::File::open("/dev/null").unwrap();
    let fuse = device.as_raw_fd();
    let opts = format!("fd={fuse},rootmode=40000,user_id=0,group_id=0");
    let opts = CString::new(opts).unwrap();
    let dir = CString::new(dir.as_os_str().as_bytes()).unwrap();
    let (server, client) = UnixStream::pair().unwrap();
    let (server, client) = (server.as_raw_fd(), client.as_raw_fd());
    let mut request = vec![0u32; 1 << 15];
    let mut byte = 0u8;
    let byte = (&raw mut byte).cast::<libc::c_void>();
    // SAFETY: the children make system calls only, on memory that was set up
    // before the fork, and end with `_exit`.
    unsafe {
        let child = libc::fork();
        assert!(child >= 0, "{}", std::io::Error::last_os_error());
        if child > 0 {
            let mut status = 0;
            assert_eq!(libc::waitpid(child, &mut status, 0), child);
            assert!(libc::WIFEXITED(status), "the server: {status:#x}");
            return libc::WEXITSTATUS(status);
        }
        libc::alarm(30);
        if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) != 0 {
            libc::_exit(NOT_ALLOWED);
        }
        for (path, text) in &ids {
            let f = libc::open(path.as_ptr(), libc::O_WRONLY);
            if libc::write(f, text.as_ptr().cast(), text.len()) < 0 {
                libc::_exit(NOT_ALLOWED);
            }
        }
        let opened = libc::open(c"/dev/fuse".as_ptr(), libc::O_RDWR);
        let flags = libc::MS_NOSUID | libc::MS_NODEV;
        if opened < 0
            || libc::dup2(opened, fuse) < 0
            || libc::close(opened) != 0
            || libc::mount(
                c"none".as_ptr(),
                dir.as_ptr(),
                c"fuse".as_ptr(),
                flags,
                opts.as_ptr().cast(),
            ) != 0
        {
            libc::_exit(NOT_ALLOWED);
        }
        let user = libc::fork();
        if user == 0 {
            libc::alarm(20);
            let root = libc::open(dir.as_ptr(), libc::O_PATH);
            // The server stops, and says so.
            libc::write(client, byte, 1);
            libc::read(client, byte, 1);
            libc::alarm(3);
            let known = root >= 0
                && statx_fd(BorrowedFd::borrow_raw(root))
                    .is_ok_and(|s| s.stx_ino == 1 && s.stx_mask & libc::STATX_MNT_ID != 0);
            libc::_exit(if known { ANSWERED } else { 3 });
        }
        let poll = |fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let mut ready = [poll(server), poll(fuse)];
        while libc::poll(ready.as_mut_ptr(), 2, -1) > 0 && ready[0].revents == 0 {
            answer(fuse, &mut request);
        }
        libc::write(server, byte, 1);
        let mut status = 0;
        libc::waitpid(user, &mut status, 0);
        libc::_exit(if libc::WIFSIGNALED(status) {
            WAITED
        } else {
            libc::WEXITSTATUS(status)
        });
    }
}

/// Answers one request: the mount's first one, the attributes of the root,
/// and `ENOSYS` to anything else (`linux/fuse.h`).
fn answer(fuse: libc::c_int, request: &mut [u32]) {
    // SAFETY: `request` is writable for its length.
    unsafe { libc::read(fuse, request.as_mut_ptr().cast(), size_of_val(request)) };
    let mut out = [0u32; 30];
    let words = match request[1] {
        // FUSE_INIT: version 7.31, read ahead, background, max_write, time_gran
        26 => {
            out[4..11].copy_from_slice(&[7, 31, 1 << 16, 0, 8 << 16 | 8, 1 << 16, 1]);
            20
        }
        // FUSE_GETATTR: valid for no time; inode, mode, links
        3 => {
            (out[8], out[23], out[24]) = (1, libc::S_IFDIR | 0o755, 2);
            30
        }
        _ => {
            out[1] = (-libc::ENOSYS).cast_unsigned();
            4
        }
    };
    out[0] = words * 4;
    out[2..4].copy_from_slice(&request[2..4]);
    // SAFETY: `out` is readable for `words` words, 30 at most.
    unsafe { libc::write(fuse, out.as_ptr().cast(), words as usize * 4) };
}

#[test]
fn an_open_file_is_known_without_its_server() {
    let dir = tempfile::tempdir().unwrap();
    match stat_without_the_server(dir.path()) {
        ANSWERED => {}
        NOT_ALLOWED => println!("SKIPPED: no FUSE mount in a user namespace here"),
        WAITED => panic!("it waited for the server"),
        other => panic!("not opened, or no inode or mount id ({other})"),
    }
}

/// A table that must not be read further than `left`.
struct Table<R> {
    text: R,
    left: usize,
}

impl<R: Read> Read for Table<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.text.read(buf)?;
        self.left = self.left.checked_sub(n).expect("read on past the limit");
        Ok(n)
    }
}

const MIB: usize = 1 << 20;
const HOUR: Duration = Duration::from_secs(3600);

fn limit(bytes: usize) -> ReadLimit {
    ReadLimit {
        bytes: bytes as u64,
        time: HOUR,
    }
}

/// The device of a mount is found whatever the lines before it are like: a
/// long one, one that is no mount, one with a name that is not UTF-8.
#[test]
fn find_kernel_dev_reads_field_3_of_the_mount() {
    let mut text = b"35 1 8:3 / /".to_vec();
    text.extend(vec![b'a'; 3 * MIB]);
    text.extend(b" rw - ext4 /dev/sda3 rw\nnot a mount\n\n");
    text.extend(b"36 35 0:31 / /\xff\\01237 rw - btrfs /dev/vda3 rw\n");
    text.extend(b"2147483647 2147483647 4095:1048575 / /last rw - ext4 x rw");
    let find = |id| find_kernel_dev(&text[..], id, &mut limit(4 * MIB)).ok();
    assert_eq!(find(35), Some(encode_kernel_dev(8, 3)));
    assert_eq!(find(36), Some(31));
    assert_eq!(
        find(2_147_483_647),
        Some(encode_kernel_dev(4095, 1_048_575))
    );
    assert_eq!(find(37), None);
    let cut = |text: &[u8]| find_kernel_dev(text, 36, &mut limit(MIB)).ok();
    assert_eq!(cut(b"36 35 0:3"), Some(3), "the end of the table");
    assert_eq!(cut(b"36 35 garbage / /\n"), None);
}

/// Nothing after the mount is read, however much there is.
#[test]
fn find_kernel_dev_stops_at_the_mount() {
    let text = b"36 35 0:31 / / rw - btrfs /dev/vda3 rw\n".chain(io::repeat(b'a'));
    let table = Table { text, left: MIB };
    let mut left = limit(8 * MIB);
    assert_eq!(find_kernel_dev(table, 36, &mut left).ok(), Some(31));
    assert!(left.bytes >= 7 * MIB as u64 && left.time < HOUR, "{left:?}");
}

/// One endless line, and endless short ones: no more is read than allowed,
/// and what was read is no longer there for the next table. The second limit
/// is not a whole number of 64 KiB pieces.
#[test]
fn find_kernel_dev_reads_no_more_than_it_may() {
    for (byte, most) in [
        (b'a', 2 * MIB),
        (b'\n', 2 * MIB),
        (b'a', 100_000),
        (b'\n', 100_000),
    ] {
        let text = io::repeat(byte);
        let mut left = limit(most);
        let table = Table { text, left: most };
        assert!(find_kernel_dev(table, 36, &mut left).is_err());
        assert_eq!(left.bytes, 0);
        let table = Table {
            text: &b"36 35 0:31 / / rw\n"[..],
            left: 0,
        };
        assert!(find_kernel_dev(table, 36, &mut left).is_err());
    }
    let mut left = ReadLimit {
        bytes: u64::MAX,
        time: Duration::from_millis(10),
    };
    let table = Table {
        text: io::repeat(b'a'),
        left: 512 * MIB,
    };
    assert!(find_kernel_dev(table, 36, &mut left).is_err());
    assert_eq!(left.time, Duration::ZERO);
}
