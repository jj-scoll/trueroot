//! What voids an opener exception (`trueroot_common::foreign`).

use trueroot_common::InodeKey;
use trueroot_common::foreign::start_flag::{FOREIGN, KNOWN};
use trueroot_common::foreign::{
    FUSE_MAGIC, StartRow, is_loadable, may_load, only_root_writes, owners_are_real,
};

const MM: u64 = 0xffff_8881_0000_1000;
const OTHER_MM: u64 = 0xffff_8881_0000_2000;
const GIT: InodeKey = InodeKey { dev: 1, ino: 10 };
const MINE: InodeKey = InodeKey { dev: 7, ino: 10 };
/// What the eBPF side reads for a file with inode number 0.
const NONE: InodeKey = InodeKey { dev: 0, ino: 0 };

fn row(flags: u64, exe: InodeKey) -> StartRow {
    StartRow { mm: MM, flags, exe }
}

#[test]
fn a_program_that_stayed_itself_keeps_its_exception() {
    assert!(!row(KNOWN, GIT).voids(MM, &GIT));
    assert!(row(KNOWN | FOREIGN, GIT).voids(MM, &GIT), "foreign code");
}

#[test]
fn a_changed_exe_voids() {
    assert!(row(KNOWN, MINE).voids(MM, &GIT), "another device");
    let other = InodeKey { dev: 1, ino: 11 };
    assert!(row(KNOWN, other).voids(MM, &GIT), "another inode");
}

/// A FUSE server can give the program it serves inode number 0.
#[test]
fn a_start_as_inode_0_is_a_start_as_another_program() {
    assert!(row(KNOWN, NONE).voids(MM, &GIT));
}

#[test]
fn an_unknown_start_voids() {
    assert!(row(0, NONE).voids(MM, &GIT));
    assert!(row(0, GIT).voids(MM, &GIT), "the flag says it, not the key");
}

/// A row from before an exec that nobody saw says nothing about the program
/// that runs now.
#[test]
fn a_row_about_another_address_space_does_not_vouch() {
    assert!(row(KNOWN, GIT).voids(OTHER_MM, &GIT));
    assert!(!row(KNOWN, GIT).is_about(OTHER_MM));
}

/// Userspace cannot name the address space of a process that was already
/// running.
#[test]
fn a_row_from_userspace_is_about_the_one_there_is() {
    let seeded = StartRow {
        mm: 0,
        ..row(KNOWN, GIT)
    };
    assert!(!seeded.voids(MM, &GIT));
    assert!(seeded.voids(MM, &MINE), "changed since");
}

/// It stood for the program that ran when it was written, so an exec ends it,
/// seen or not. One that fails changes nothing.
#[test]
fn a_row_from_userspace_does_not_outlive_an_exec() {
    let mut seeded = StartRow {
        mm: 0,
        ..row(KNOWN, GIT)
    };
    seeded.before_exec(MM);
    assert!(!seeded.voids(MM, &GIT), "the exec failed");
    assert!(seeded.voids(OTHER_MM, &GIT), "nobody saw the exec");
    // A row from the kernel names its address space already.
    let mut before = row(KNOWN | FOREIGN, GIT);
    before.before_exec(OTHER_MM);
    assert_eq!(before, row(KNOWN | FOREIGN, GIT));
}

#[test]
fn nobody_vouches_for_an_unknown_one() {
    assert!(StartRow::unknown(MM).voids(MM, &GIT));
    assert!(StartRow::unknown(MM).voids(MM, &NONE), "an unreadable exe");
}

/// What was loaded for the new program is on the new address space. An older
/// row, whatever is in it, says only that the start of the exec was seen.
#[test]
fn an_exec_keeps_the_mark_on_what_was_loaded_for_it() {
    let started = row(KNOWN, GIT);
    for had in [true, false] {
        let after = |p: StartRow| started.after_exec(Some(&p), had);
        assert_eq!(after(StartRow::unknown(MM)), row(KNOWN | FOREIGN, GIT));
        assert_eq!(after(StartRow::unknown(OTHER_MM)), started);
        assert_eq!(after(row(KNOWN, MINE).forked(OTHER_MM)), started);
    }
}

/// The start of the exec makes a row for a process with lineage, so without
/// one it began before the sensor's programs ran.
#[test]
fn an_exec_whose_start_nobody_saw_voids() {
    let started = row(KNOWN, GIT);
    assert!(started.after_exec(None, true).voids(MM, &GIT));
    let first = started.after_exec(None, false);
    assert!(!first.voids(MM, &GIT), "it had no lineage");
}

/// The child of a process that changed its exe is no more the new program
/// than its parent; the child of one that did not keeps its exception.
#[test]
fn a_child_was_started_as_its_parent_was() {
    let child = row(KNOWN, GIT).forked(OTHER_MM);
    assert!(!child.voids(OTHER_MM, &GIT));
    assert!(row(KNOWN, MINE).forked(OTHER_MM).voids(OTHER_MM, &GIT));
    let marked = row(KNOWN | FOREIGN, GIT).forked(OTHER_MM);
    assert!(marked.voids(OTHER_MM, &GIT));
    assert!(row(0, NONE).forked(OTHER_MM).voids(OTHER_MM, &GIT));
}

const R: u64 = 1;
const W: u64 = 2;
const X: u64 = 4;
const SHARED: u64 = 0x1;
const PRIVATE: u64 = 0x2;
/// Both bits: the type is a number, not a set of flags.
const SHARED_VALIDATE: u64 = 0x3;
const ANONYMOUS: u64 = 0x20;
const DENYWRITE: u64 = 0x800;
const HUGETLB: u64 = 0x4_0000;
const REGULAR: u16 = 0o100_644;
/// `/dev/zero`.
const DEVICE: u16 = 0o020_666;

fn loads(prot: u64, flags: u64, mode: u16) -> bool {
    may_load(prot, flags) && is_loadable(prot, mode)
}

#[test]
fn a_library_is_known_by_any_of_its_segments() {
    assert!(loads(R | X, PRIVATE, REGULAR), "code");
    assert!(loads(R | W, PRIVATE, REGULAR), "data");
    assert!(loads(R, PRIVATE | DENYWRITE, REGULAR), "read-only");
    assert!(loads(R | X, PRIVATE, DEVICE), "a device's code");
}

#[test]
fn a_programs_own_data_is_not_a_library() {
    assert!(!loads(R, PRIVATE, REGULAR), "git's index");
    assert!(!loads(R | W, SHARED, REGULAR));
    assert!(!loads(R | W, SHARED_VALIDATE, REGULAR), "shared too");
}

/// The kernel makes a file for anonymous huge pages: the caller's, 0777.
#[test]
fn memory_is_not_a_file() {
    let huge = PRIVATE | ANONYMOUS | HUGETLB;
    assert!(!loads(R | W, huge, 0o100_777), "huge pages");
    assert!(!loads(R | X, huge, 0o100_777), "with code in them");
    assert!(!loads(R | W, PRIVATE, DEVICE), "/dev/zero");
}

#[test]
fn only_roots_own_files_on_mounts_that_count_are_roots() {
    assert!(only_root_writes(0, 0o100_755));
    for (uid, mode) in [(1000, 0o100_755), (0, 0o100_775), (0, 0o100_757)] {
        assert!(!only_root_writes(uid, mode), "{uid} {mode:o}");
    }
    const EXT4: u64 = 0xef53;
    const OVERLAY: u64 = 0x794c_7630;
    assert!(owners_are_real(EXT4, 0));
    assert!(owners_are_real(OVERLAY, 0), "a container's");
    assert!(!owners_are_real(FUSE_MAGIC, 0));
    assert!(!owners_are_real(OVERLAY, 1), "made in a user namespace");
    assert!(!owners_are_real(EXT4, -1), "unreadable");
}
