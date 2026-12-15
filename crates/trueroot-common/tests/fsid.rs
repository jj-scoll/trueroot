//! `fsid`: the kernel `InodeKey` computed in userspace (moved from the
//! catalogue in Task 7's fix round so the policy compiler shares it).

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use trueroot_common::fsid::{
    BCACHEFS_SUPER_MAGIC, BTRFS_SUPER_MAGIC, Mounts, encode_kernel_dev, fs_magic, inode_key_for,
    inode_key_is_unique, kernel_dev_for, parse_mountinfo_dev, statx,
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
