//! Kernel struct field offsets for the eBPF programs, read from raw BTF
//! (`/sys/kernel/btf/vmlinux`).
//!
//! aya has no CO-RE field relocations for Rust eBPF sources, so the loader
//! resolves each global's member path in [`OFFSETS`] here (the first of its
//! alternates that this kernel has) and writes the byte offset into the
//! object's global of the same name
//! (`trueroot-ebpf/src/offsets.rs`) before loading. A member inside an
//! anonymous struct or union (`mm_struct` on 6.x, `qstr`'s `name` after its
//! anonymous union) is found by descending into anonymous members.
//!
//! The parser is bounds-checked throughout: malformed BTF is an error,
//! never a panic.

use std::collections::BTreeMap;
use std::fmt;

/// One member path, as `[(struct, member), ...]`: the offsets of a nested
/// path are summed (`file.f_path` + `path.dentry`).
pub type MemberPath = &'static [(&'static str, &'static str)];

/// Who needs an offset, which decides what happens when no alternate
/// resolves on this kernel ([`resolve_offsets`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// Read by a core, `lsm` or `audit` program: unresolved is a load error.
    Core,
    /// Read only by optional LSM groups: unresolved, the load goes on, the
    /// global is set to [`UNRESOLVED`] and the loader does not attach a
    /// group that requires it.
    Optional,
    /// Read by a program that always loads, through a helper that checks for
    /// [`UNRESOLVED`] first: unresolved, the field it fills reads as unset
    /// and nothing else changes for that program. A group that requires it is
    /// not attached.
    Checked,
}

/// What an unresolved global that is not [`Need::Core`] is set to. No struct is
/// this large, so it cannot be taken for an offset; the object's own default
/// (0) could. It is a marker, not a guard: pointer + `u64::MAX` wraps to one
/// byte before the struct, so a program must never read through it. The
/// loader keeps every program that would from attaching; a
/// [`Need::Checked`] one is compared with it before the read.
pub const UNRESOLVED: u64 = u64::MAX;

/// Each eBPF offset global, who needs it and the member paths that can hold
/// it, as `(global, need, [alternate, ...])`. The alternates are tried in
/// order and the first one whose every step resolves on this kernel wins
/// ([`resolve_alternates`]); most globals have one. Alternates are for a
/// member renamed across kernel versions, so they must all mean the same
/// thing to the program reading the offset: it is told the offset, not
/// which alternate matched.
pub const OFFSETS: &[(&str, Need, &[MemberPath])] = &[
    ("OFF_TASK_PID", Need::Core, &[&[("task_struct", "pid")]]),
    ("OFF_TASK_TGID", Need::Core, &[&[("task_struct", "tgid")]]),
    (
        "OFF_TASK_REAL_PARENT",
        Need::Core,
        &[&[("task_struct", "real_parent")]],
    ),
    (
        "OFF_TASK_GROUP_LEADER",
        Need::Core,
        &[&[("task_struct", "group_leader")]],
    ),
    (
        "OFF_TASK_START_BOOTTIME",
        Need::Core,
        &[&[("task_struct", "start_boottime")]],
    ),
    (
        "OFF_TASK_SIGNAL",
        Need::Core,
        &[&[("task_struct", "signal")]],
    ),
    ("OFF_TASK_MM", Need::Core, &[&[("task_struct", "mm")]]),
    ("OFF_TASK_CRED", Need::Core, &[&[("task_struct", "cred")]]),
    (
        "OFF_TASK_LOGINUID",
        Need::Checked,
        &[&[("task_struct", "loginuid")]],
    ),
    (
        "OFF_TASK_SESSIONID",
        Need::Checked,
        &[&[("task_struct", "sessionid")]],
    ),
    (
        "OFF_TASK_SELF_EXEC_ID",
        Need::Checked,
        &[&[("task_struct", "self_exec_id")]],
    ),
    (
        "OFF_TASK_EXIT_CODE",
        Need::Core,
        &[&[("task_struct", "exit_code")]],
    ),
    (
        "OFF_SIGNAL_LIVE",
        Need::Core,
        &[&[("signal_struct", "live")]],
    ),
    ("OFF_SIGNAL_TTY", Need::Core, &[&[("signal_struct", "tty")]]),
    (
        "OFF_MM_ARG_START",
        Need::Core,
        &[&[("mm_struct", "arg_start")]],
    ),
    ("OFF_MM_ARG_END", Need::Core, &[&[("mm_struct", "arg_end")]]),
    (
        "OFF_MM_EXE_FILE",
        Need::Core,
        &[&[("mm_struct", "exe_file")]],
    ),
    ("OFF_CRED_UID", Need::Core, &[&[("cred", "uid")]]),
    ("OFF_CRED_EUID", Need::Core, &[&[("cred", "euid")]]),
    ("OFF_BPRM_FILE", Need::Core, &[&[("linux_binprm", "file")]]),
    (
        "OFF_BPRM_FILENAME",
        Need::Core,
        &[&[("linux_binprm", "filename")]],
    ),
    (
        "OFF_BPRM_INTERP",
        Need::Core,
        &[&[("linux_binprm", "interp")]],
    ),
    ("OFF_BPRM_ARGC", Need::Core, &[&[("linux_binprm", "argc")]]),
    ("OFF_FILE_INODE", Need::Core, &[&[("file", "f_inode")]]),
    (
        "OFF_FILE_DENTRY",
        Need::Core,
        &[&[("file", "f_path"), ("path", "dentry")]],
    ),
    ("OFF_FILE_MODE", Need::Core, &[&[("file", "f_mode")]]),
    ("OFF_FILE_FLAGS", Need::Core, &[&[("file", "f_flags")]]),
    ("OFF_INODE_INO", Need::Core, &[&[("inode", "i_ino")]]),
    ("OFF_INODE_SB", Need::Core, &[&[("inode", "i_sb")]]),
    ("OFF_SB_DEV", Need::Core, &[&[("super_block", "s_dev")]]),
    (
        "OFF_DENTRY_NAME",
        Need::Core,
        &[&[("dentry", "d_name"), ("qstr", "name")]],
    ),
    (
        "OFF_DENTRY_PARENT",
        Need::Core,
        &[&[("dentry", "d_parent")]],
    ),
    ("OFF_DENTRY_INODE", Need::Core, &[&[("dentry", "d_inode")]]),
    ("OFF_DENTRY_FLAGS", Need::Core, &[&[("dentry", "d_flags")]]),
    // `parent_allow` by unit (K2 6(b)): the exec'ing task's cgroup v2 path.
    // Core because the exec program's terminal walk reads it too.
    (
        "OFF_TASK_CGROUPS",
        Need::Core,
        &[&[("task_struct", "cgroups")]],
    ),
    (
        "OFF_CSS_SET_DFL_CGRP",
        Need::Core,
        &[&[("css_set", "dfl_cgrp")]],
    ),
    ("OFF_CGROUP_KN", Need::Core, &[&[("cgroup", "kn")]]),
    ("OFF_KN_NAME", Need::Core, &[&[("kernfs_node", "name")]]),
    (
        "OFF_KN_PARENT",
        Need::Core,
        &[&[("kernfs_node", "__parent")], &[("kernfs_node", "parent")]],
    ),
    // The launch guard's page walk (W1 Task 9): only the `guard` group.
    ("OFF_BPRM_MM", Need::Optional, &[&[("linux_binprm", "mm")]]),
    ("OFF_BPRM_P", Need::Optional, &[&[("linux_binprm", "p")]]),
    ("OFF_MM_PGD", Need::Optional, &[&[("mm_struct", "pgd")]]),
    // Self-protection's object ids (W1 Task 11): only its `bpf_map` and
    // `bpf_prog` groups.
    ("OFF_BPF_MAP_ID", Need::Optional, &[&[("bpf_map", "id")]]),
    (
        "OFF_BPF_PROG_AUX",
        Need::Optional,
        &[&[("bpf_prog", "aux")]],
    ),
    (
        "OFF_BPF_PROG_AUX_ID",
        Need::Optional,
        &[&[("bpf_prog_aux", "id")]],
    ),
    // Item 5 self-protection: the superblock of an unmounted mount (only
    // the `sb_umount` group), and the task of a procfs inode (only the
    // `proc_file_open` group).
    (
        "OFF_VFSMOUNT_SB",
        Need::Optional,
        &[&[("vfsmount", "mnt_sb")]],
    ),
    (
        "OFF_SB_MAGIC",
        Need::Optional,
        &[&[("super_block", "s_magic")]],
    ),
    ("OFF_KN_ID", Need::Optional, &[&[("kernfs_node", "id")]]),
    (
        "OFF_PROC_INODE_PID",
        Need::Optional,
        &[&[("proc_inode", "pid")]],
    ),
    (
        "OFF_PROC_INODE_VFS",
        Need::Optional,
        &[&[("proc_inode", "vfs_inode")]],
    ),
    ("OFF_PID_TASKS", Need::Optional, &[&[("pid", "tasks")]]),
    (
        "OFF_TASK_PID_LINKS",
        Need::Optional,
        &[&[("task_struct", "pid_links")]],
    ),
    // W3: the mountpoint of `security_sb_mount` / `security_move_mount`.
    ("OFF_PATH_DENTRY", Need::Core, &[&[("path", "dentry")]]),
    // W3: what an `inode_setattr` changes. Read only by that group.
    (
        "OFF_IATTR_VALID",
        Need::Optional,
        &[&[("iattr", "ia_valid")]],
    ),
    ("OFF_IATTR_MODE", Need::Optional, &[&[("iattr", "ia_mode")]]),
    ("OFF_IATTR_UID", Need::Optional, &[&[("iattr", "ia_uid")]]),
    ("OFF_IATTR_GID", Need::Optional, &[&[("iattr", "ia_gid")]]),
    // W2: the antivirus cookie (change time and size). Read only by the
    // `av` group. The change time was a `timespec64` named `i_ctime` to
    // 6.5 and `__i_ctime` from 6.6, and is two plain members from 6.11.
    (
        "OFF_INODE_CTIME_SEC",
        Need::Optional,
        &[
            &[("inode", "i_ctime")],
            &[("inode", "__i_ctime")],
            &[("inode", "i_ctime_sec")],
        ],
    ),
    (
        "OFF_INODE_CTIME_NSEC",
        Need::Optional,
        &[
            &[("inode", "i_ctime"), ("timespec64", "tv_nsec")],
            &[("inode", "__i_ctime"), ("timespec64", "tv_nsec")],
            &[("inode", "i_ctime_nsec")],
        ],
    ),
    ("OFF_INODE_SIZE", Need::Optional, &[&[("inode", "i_size")]]),
    // Who can write a file whose code a process maps.
    ("OFF_INODE_UID", Need::Optional, &[&[("inode", "i_uid")]]),
    ("OFF_INODE_MODE", Need::Optional, &[&[("inode", "i_mode")]]),
    (
        "OFF_SB_USER_NS",
        Need::Optional,
        &[&[("super_block", "s_user_ns")]],
    ),
    (
        "OFF_USER_NS_LEVEL",
        Need::Optional,
        &[&[("user_namespace", "level")]],
    ),
];

/// How an LSM hook argument is picked out of the hook's prototype.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgSel {
    /// The index of the n-th (from 0) parameter that is a pointer to this
    /// struct.
    NthOfStruct(&'static str, u32),
    /// The index of the parameter of this name.
    Named(&'static str),
    /// How many parameters the hook has.
    Count,
}

/// One [`LSM_ARGS`] row: `(name, function, selector, values an eBPF program
/// variant has a read for)`.
pub type LsmArg = (&'static str, &'static str, ArgSel, &'static [u64]);

const FIRST_DENTRY: ArgSel = ArgSel::NthOfStruct("dentry", 0);

/// Each LSM argument position the loader needs: the position of a hook
/// argument that moved between kernel versions, resolved from the
/// function's BTF prototype the way [`OFFSETS`] resolves a member. The
/// function is `bpf_lsm_<hook>` for an LSM program and `security_<hook>` for
/// its fentry twin (the two prototypes changed in different kernel
/// releases). These are not globals in the eBPF object: the loader picks
/// the program variant that reads the position (`loader::ARG_VARIANTS`). A
/// position that does not resolve, or resolves to one no variant reads, is
/// [`UNRESOLVED`] and costs the optional LSM groups that require it, as a
/// [`Need::Optional`] offset does.
///
/// `inode_setattr`, `inode_setxattr` and `inode_removexattr` take a leading
/// user-namespace or idmap parameter on some kernels (what each test leg
/// has is in `docs/spikes/w1-hooks.md`). `*_RET` is the parameter count: a
/// BPF LSM program reads the earlier verdict in the slot after the hook's
/// own arguments.
pub const LSM_ARGS: &[LsmArg] = &[
    (
        "ARG_INODE_SETATTR_DENTRY",
        "bpf_lsm_inode_setattr",
        FIRST_DENTRY,
        &[0, 1],
    ),
    (
        "ARG_INODE_SETATTR_RET",
        "bpf_lsm_inode_setattr",
        ArgSel::Count,
        &[2, 3],
    ),
    (
        "ARG_INODE_SETXATTR_DENTRY",
        "bpf_lsm_inode_setxattr",
        FIRST_DENTRY,
        &[0, 1],
    ),
    (
        "ARG_INODE_SETXATTR_RET",
        "bpf_lsm_inode_setxattr",
        ArgSel::Count,
        &[5, 6],
    ),
    (
        "ARG_INODE_REMOVEXATTR_DENTRY",
        "bpf_lsm_inode_removexattr",
        FIRST_DENTRY,
        &[0, 1],
    ),
    (
        "ARG_INODE_REMOVEXATTR_RET",
        "bpf_lsm_inode_removexattr",
        ArgSel::Count,
        &[2, 3],
    ),
    // One position each: the hooks have had the leading parameter since
    // they exist.
    (
        "ARG_INODE_SET_ACL_DENTRY",
        "bpf_lsm_inode_set_acl",
        FIRST_DENTRY,
        &[1],
    ),
    (
        "ARG_INODE_SET_ACL_RET",
        "bpf_lsm_inode_set_acl",
        ArgSel::Count,
        &[4],
    ),
    (
        "ARG_INODE_REMOVE_ACL_DENTRY",
        "bpf_lsm_inode_remove_acl",
        FIRST_DENTRY,
        &[1],
    ),
    (
        "ARG_INODE_REMOVE_ACL_RET",
        "bpf_lsm_inode_remove_acl",
        ArgSel::Count,
        &[3],
    ),
    (
        "ARG_SEC_INODE_SETATTR_DENTRY",
        "security_inode_setattr",
        FIRST_DENTRY,
        &[0, 1],
    ),
    (
        "ARG_INODE_SETATTR_ATTR",
        "bpf_lsm_inode_setattr",
        ArgSel::NthOfStruct("iattr", 0),
        &[1, 2],
    ),
    (
        "ARG_SEC_INODE_SETATTR_ATTR",
        "security_inode_setattr",
        ArgSel::NthOfStruct("iattr", 0),
        &[1, 2],
    ),
    (
        "ARG_SEC_INODE_SETXATTR_DENTRY",
        "security_inode_setxattr",
        FIRST_DENTRY,
        &[0, 1],
    ),
    (
        "ARG_SEC_INODE_REMOVEXATTR_DENTRY",
        "security_inode_removexattr",
        FIRST_DENTRY,
        &[0, 1],
    ),
    (
        "ARG_SEC_INODE_SET_ACL_DENTRY",
        "security_inode_set_acl",
        FIRST_DENTRY,
        &[1],
    ),
    (
        "ARG_SEC_INODE_REMOVE_ACL_DENTRY",
        "security_inode_remove_acl",
        FIRST_DENTRY,
        &[1],
    ),
    // `mmap_file(file, reqprot, prot, flags)`. One position each: any other
    // prototype leaves the `av` and `foreign_code` hooks unattached.
    (
        "ARG_MMAP_FILE_PROT",
        "bpf_lsm_mmap_file",
        ArgSel::Named("prot"),
        &[2],
    ),
    (
        "ARG_MMAP_FILE_FLAGS",
        "bpf_lsm_mmap_file",
        ArgSel::Named("flags"),
        &[3],
    ),
    (
        "ARG_MMAP_FILE_RET",
        "bpf_lsm_mmap_file",
        ArgSel::Count,
        &[4],
    ),
    // `security_mmap_file(file, prot, flags)`: the protection as asked for.
    (
        "ARG_SEC_MMAP_FILE_PROT",
        "security_mmap_file",
        ArgSel::Named("prot"),
        &[1],
    ),
    (
        "ARG_SEC_MMAP_FILE_FLAGS",
        "security_mmap_file",
        ArgSel::Named("flags"),
        &[2],
    ),
];

pub const VMLINUX: &str = "/sys/kernel/btf/vmlinux";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtfError(pub String);

impl fmt::Display for BtfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BtfError {}

fn err(msg: impl Into<String>) -> BtfError {
    BtfError(msg.into())
}

const KIND_INT: u32 = 1;
const KIND_PTR: u32 = 2;
const KIND_ARRAY: u32 = 3;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;
const KIND_ENUM: u32 = 6;
const KIND_FWD: u32 = 7;
const KIND_TYPEDEF: u32 = 8;
const KIND_VOLATILE: u32 = 9;
const KIND_CONST: u32 = 10;
const KIND_RESTRICT: u32 = 11;
const KIND_FUNC: u32 = 12;
const KIND_FUNC_PROTO: u32 = 13;
const KIND_VAR: u32 = 14;
const KIND_DATASEC: u32 = 15;
const KIND_DECL_TAG: u32 = 17;
const KIND_TYPE_TAG: u32 = 18;
const KIND_ENUM64: u32 = 19;

/// A minimal raw-BTF reader: enough to find a struct member's offset.
pub struct RawBtf {
    data: Vec<u8>,
    str_base: usize,
    str_end: usize,
    /// Byte position of each type record; index = type id, `types[0]` is void.
    types: Vec<usize>,
}

impl RawBtf {
    fn u32_at(&self, p: usize) -> Option<u32> {
        let b = self.data.get(p..p.checked_add(4)?)?;
        Some(u32::from_le_bytes(b.try_into().ok()?))
    }

    /// Parses little-endian raw BTF (the kernel's `/sys/kernel/btf/*`).
    pub fn parse(data: Vec<u8>) -> Result<Self, BtfError> {
        let mut b = RawBtf {
            data,
            str_base: 0,
            str_end: 0,
            types: vec![0],
        };
        let magic = b
            .data
            .get(0..2)
            .ok_or_else(|| err("BTF shorter than its header"))?;
        if magic != [0x9f, 0xeb] {
            return Err(err("not little-endian raw BTF (bad magic)"));
        }
        let field = |b: &RawBtf, p| {
            b.u32_at(p)
                .map(|v| v as usize)
                .ok_or_else(|| err("BTF header truncated"))
        };
        let hdr_len = field(&b, 4)?;
        let type_start = hdr_len + field(&b, 8)?;
        let type_end = type_start + field(&b, 12)?;
        b.str_base = hdr_len + field(&b, 16)?;
        b.str_end = b.str_base + field(&b, 20)?;
        if type_end > b.data.len() || b.str_end > b.data.len() {
            return Err(err("BTF sections run past the end of the data"));
        }
        let mut p = type_start;
        while p < type_end {
            b.types.push(p);
            let info = b.u32_at(p + 4).ok_or_else(|| err("BTF type truncated"))?;
            let vlen = (info & 0xffff) as usize;
            let extra = match (info >> 24) & 0x1f {
                KIND_INT | KIND_VAR | KIND_DECL_TAG => 4,
                KIND_ARRAY => 12,
                KIND_STRUCT | KIND_UNION => 12 * vlen,
                KIND_ENUM | KIND_FUNC_PROTO => 8 * vlen,
                KIND_DATASEC | KIND_ENUM64 => 12 * vlen,
                _ => 0,
            };
            p += 12 + extra;
        }
        Ok(b)
    }

    fn name(&self, off: u32) -> &str {
        let start = self.str_base + off as usize;
        let Some(s) = self.data.get(start..self.str_end) else {
            return "";
        };
        let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
        std::str::from_utf8(&s[..end]).unwrap_or("")
    }

    fn kind(&self, id: usize) -> Option<u32> {
        Some((self.u32_at(*self.types.get(id)? + 4)? >> 24) & 0x1f)
    }

    /// Skips typedef / volatile / const / restrict / type_tag.
    fn resolve(&self, mut id: usize) -> Option<usize> {
        for _ in 0..32 {
            match self.kind(id)? {
                KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_TYPE_TAG => {
                    id = self.u32_at(self.types[id] + 8)? as usize;
                }
                _ => return Some(id),
            }
        }
        None
    }

    /// Bit offset of `member` in composite type `id`, descending into
    /// anonymous struct and union members. `seen` holds the depth at
    /// which each type was searched: one without the member is searched again
    /// only from a smaller depth, where the limit cuts off less. So a type
    /// that holds itself, or many of another, is searched 9 times at most.
    fn member_bits(
        &self,
        id: usize,
        member: &str,
        depth: u32,
        seen: &mut BTreeMap<usize, u32>,
    ) -> Option<u32> {
        if depth > 8 || seen.get(&id).is_some_and(|d| *d <= depth) {
            return None;
        }
        seen.insert(id, depth);
        let p = *self.types.get(id)?;
        let info = self.u32_at(p + 4)?;
        let kflag = info >> 31 == 1;
        for i in 0..(info & 0xffff) as usize {
            let m = p + 12 + 12 * i;
            let (name_off, ty, raw) = (self.u32_at(m)?, self.u32_at(m + 4)?, self.u32_at(m + 8)?);
            let bits = if kflag { raw & 0xff_ffff } else { raw };
            if name_off != 0 && self.name(name_off) == member {
                return Some(bits);
            }
            if name_off == 0 {
                let t = self.resolve(ty as usize)?;
                if matches!(self.kind(t)?, KIND_STRUCT | KIND_UNION)
                    && let Some(inner) = self.member_bits(t, member, depth + 1, seen)
                {
                    return bits.checked_add(inner);
                }
            }
        }
        None
    }

    /// Byte offset of `member` in the first non-empty `struct strukt`
    /// that has it.
    pub fn offset(&self, strukt: &str, member: &str) -> Result<u64, BtfError> {
        for id in 1..self.types.len() {
            let p = self.types[id];
            let (Some(KIND_STRUCT), Some(info), Some(name)) =
                (self.kind(id), self.u32_at(p + 4), self.u32_at(p))
            else {
                continue;
            };
            if info & 0xffff != 0
                && self.name(name) == strukt
                && let Some(bits) = self.member_bits(id, member, 0, &mut BTreeMap::new())
            {
                if bits % 8 != 0 {
                    return Err(err(format!("{strukt}.{member} is a bitfield")));
                }
                return Ok(u64::from(bits / 8));
            }
        }
        Err(err(format!("{strukt}.{member} not found in kernel BTF")))
    }

    /// The name of the struct that type `id` points to, through typedefs
    /// and qualifiers on either side of the pointer; `None` for anything
    /// that is not a pointer to a (possibly forward-declared) struct.
    fn pointee_struct(&self, id: usize) -> Option<String> {
        let ptr = self.resolve(id)?;
        if self.kind(ptr)? != KIND_PTR {
            return None;
        }
        let target = self.resolve(self.u32_at(*self.types.get(ptr)? + 8)? as usize)?;
        if !matches!(self.kind(target)?, KIND_STRUCT | KIND_FWD) {
            return None;
        }
        Some(self.name(self.u32_at(*self.types.get(target)?)?).to_owned())
    }

    /// The name of every function (`BTF_KIND_FUNC`), in type order.
    pub fn func_names(&self) -> impl Iterator<Item = &str> {
        (1..self.types.len()).filter_map(|id| {
            if self.kind(id)? != KIND_FUNC {
                return None;
            }
            Some(self.name(self.u32_at(self.types[id])?))
        })
    }

    /// The parameters of function `func` (a `BTF_KIND_FUNC` and its
    /// `BTF_KIND_FUNC_PROTO`), in order.
    pub fn func_proto(&self, func: &str) -> Result<FuncProto, BtfError> {
        let truncated = || err(format!("prototype of {func} is truncated"));
        for id in 1..self.types.len() {
            let p = self.types[id];
            let (Some(KIND_FUNC), Some(name), Some(proto)) =
                (self.kind(id), self.u32_at(p), self.u32_at(p + 8))
            else {
                continue;
            };
            if self.name(name) != func {
                continue;
            }
            let proto = proto as usize;
            if self.kind(proto) != Some(KIND_FUNC_PROTO) {
                return Err(err(format!("{func} has no prototype in kernel BTF")));
            }
            let q = self.types[proto];
            let vlen = (self.u32_at(q + 4).ok_or_else(truncated)? & 0xffff) as usize;
            let mut params = Vec::with_capacity(vlen);
            for i in 0..vlen {
                let m = q + 12 + 8 * i;
                let name = self.u32_at(m).ok_or_else(truncated)?;
                let ty = self.u32_at(m + 4).ok_or_else(truncated)? as usize;
                params.push((self.name(name).to_owned(), self.pointee_struct(ty)));
            }
            return Ok(FuncProto { params });
        }
        Err(err(format!("function {func} not found in kernel BTF")))
    }
}

/// A function's parameters, from kernel BTF ([`RawBtf::func_proto`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuncProto {
    /// Each parameter's name, and the struct it points to when its type is
    /// a pointer to a struct.
    pub params: Vec<(String, Option<String>)>,
}

/// The value `sel` picks out of `proto`: a parameter index, or the count.
pub fn select_arg(proto: &FuncProto, sel: ArgSel) -> Result<u64, BtfError> {
    let found = match sel {
        ArgSel::Count => Some(proto.params.len()),
        ArgSel::Named(name) => proto.params.iter().position(|(n, _)| n == name),
        ArgSel::NthOfStruct(strukt, nth) => proto
            .params
            .iter()
            .enumerate()
            .filter(|(_, (_, s))| s.as_deref() == Some(strukt))
            .map(|(i, _)| i)
            .nth(nth as usize),
    };
    found.map(|i| i as u64).ok_or_else(|| match sel {
        ArgSel::Named(name) => err(format!("no parameter named {name}")),
        ArgSel::NthOfStruct(strukt, nth) => {
            err(format!("no parameter {nth} of type struct {strukt} *"))
        }
        ArgSel::Count => err("no parameter count"),
    })
}

/// What [`resolve_lsm_args`] found: the shape of [`Offsets`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LsmArgs {
    /// Every global, in table order, with its value for this kernel;
    /// [`UNRESOLVED`] for each one in `unresolved`.
    pub values: Vec<(&'static str, u64)>,
    /// The globals that did not resolve, each with why (the global, the
    /// function and what was looked for).
    pub unresolved: Vec<(&'static str, String)>,
}

/// [`resolve_lsm_args`] over `table`.
pub fn resolve_args(btf: &RawBtf, table: &[LsmArg]) -> LsmArgs {
    let mut out = LsmArgs::default();
    for (global, func, sel, readable) in table {
        let value = btf
            .func_proto(func)
            .and_then(|p| select_arg(&p, *sel))
            .and_then(|v| match readable.contains(&v) {
                true => Ok(v),
                false => Err(err(format!(
                    "{v} is not a position the program reads ({readable:?})"
                ))),
            });
        match value {
            Ok(value) => out.values.push((*global, value)),
            Err(e) => {
                out.values.push((*global, UNRESOLVED));
                out.unresolved
                    .push((*global, format!("{global}: {func}: {e}")));
            }
        }
    }
    out
}

/// Every [`LSM_ARGS`] global with its value for this kernel. None is a load
/// error: each is read only by optional LSM groups.
pub fn resolve_lsm_args(btf: &RawBtf) -> LsmArgs {
    resolve_args(btf, LSM_ARGS)
}

/// The summed offset of the first of `alternates` whose every step
/// resolves. When none does, the error names each alternate and why it
/// failed.
pub fn resolve_alternates(btf: &RawBtf, alternates: &[MemberPath]) -> Result<u64, BtfError> {
    let mut failures = Vec::new();
    for path in alternates {
        let total = path.iter().try_fold(0u64, |acc, (s, m)| {
            Ok::<_, BtfError>(acc + btf.offset(s, m)?)
        });
        match total {
            Ok(t) => return Ok(t),
            Err(e) => failures.push(e.0),
        }
    }
    if failures.is_empty() {
        return Err(err("offset has no member path"));
    }
    Err(err(failures.join("; ")))
}

/// What [`resolve_offsets`] found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Offsets {
    /// Every [`OFFSETS`] global, in order, with its value for this kernel;
    /// [`UNRESOLVED`] for each one in `unresolved`.
    pub values: Vec<(&'static str, u64)>,
    /// The globals nothing resolved, none [`Need::Core`], each with why (the
    /// global and every alternate tried).
    pub unresolved: Vec<(&'static str, String)>,
}

/// Every [`OFFSETS`] global with its value for this kernel. One that does
/// not resolve is an error if it is [`Need::Core`] and is recorded in
/// [`Offsets::unresolved`] otherwise; either way the reason names the global
/// and each alternate tried.
pub fn resolve_offsets(btf: &RawBtf) -> Result<Offsets, BtfError> {
    resolve_offsets_in(btf, OFFSETS)
}

/// [`resolve_offsets`] over `table`.
pub fn resolve_offsets_in(
    btf: &RawBtf,
    table: &[(&'static str, Need, &'static [MemberPath])],
) -> Result<Offsets, BtfError> {
    let mut out = Offsets::default();
    for (global, need, alternates) in table {
        match resolve_alternates(btf, alternates) {
            Ok(value) => out.values.push((*global, value)),
            Err(e) => {
                let why = format!("{global}: {e}");
                if *need == Need::Core {
                    return Err(err(why));
                }
                out.values.push((*global, UNRESOLVED));
                out.unresolved.push((*global, why));
            }
        }
    }
    Ok(out)
}

/// [`resolve_offsets`] for the running kernel.
pub fn kernel_offsets() -> Result<Offsets, BtfError> {
    resolve_offsets(&kernel_btf()?)
}

/// The running kernel's BTF.
pub fn kernel_btf() -> Result<RawBtf, BtfError> {
    let data = std::fs::read(VMLINUX).map_err(|e| err(format!("reading {VMLINUX}: {e}")))?;
    RawBtf::parse(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds raw BTF from `(name, kind, vlen, size_or_type, members)`.
    /// Members are `(name, type id, bit offset)`.
    struct Builder {
        types: Vec<u8>,
        strs: Vec<u8>,
    }

    impl Builder {
        fn new() -> Self {
            Self {
                types: Vec::new(),
                strs: vec![0],
            }
        }

        fn s(&mut self, name: &str) -> u32 {
            if name.is_empty() {
                return 0;
            }
            let off = self.strs.len() as u32;
            self.strs.extend_from_slice(name.as_bytes());
            self.strs.push(0);
            off
        }

        fn int(&mut self, name: &str) {
            let n = self.s(name);
            for v in [n, KIND_INT << 24, 8, 64] {
                self.types.extend_from_slice(&v.to_le_bytes());
            }
        }

        fn composite(&mut self, kind: u32, name: &str, members: &[(&str, u32, u32)]) {
            let n = self.s(name);
            let info = (kind << 24) | members.len() as u32;
            for v in [n, info, 64] {
                self.types.extend_from_slice(&v.to_le_bytes());
            }
            for (mn, ty, bits) in members {
                let o = self.s(mn);
                for v in [o, *ty, *bits] {
                    self.types.extend_from_slice(&v.to_le_bytes());
                }
            }
        }

        fn typedef(&mut self, name: &str, ty: u32) {
            let n = self.s(name);
            for v in [n, KIND_TYPEDEF << 24, ty] {
                self.types.extend_from_slice(&v.to_le_bytes());
            }
        }

        fn ptr(&mut self, ty: u32) {
            for v in [0, KIND_PTR << 24, ty] {
                self.types.extend_from_slice(&v.to_le_bytes());
            }
        }

        fn konst(&mut self, ty: u32) {
            for v in [0, KIND_CONST << 24, ty] {
                self.types.extend_from_slice(&v.to_le_bytes());
            }
        }

        /// A prototype returning `long` (type 1); parameters are
        /// `(name, type id)`.
        fn func_proto(&mut self, params: &[(&str, u32)]) {
            let info = (KIND_FUNC_PROTO << 24) | params.len() as u32;
            for v in [0, info, 1] {
                self.types.extend_from_slice(&v.to_le_bytes());
            }
            for (name, ty) in params {
                let n = self.s(name);
                for v in [n, *ty] {
                    self.types.extend_from_slice(&v.to_le_bytes());
                }
            }
        }

        fn func(&mut self, name: &str, proto: u32) {
            let n = self.s(name);
            for v in [n, KIND_FUNC << 24, proto] {
                self.types.extend_from_slice(&v.to_le_bytes());
            }
        }

        fn build(self) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&[0x9f, 0xeb, 1, 0]);
            for v in [
                24u32,
                0,
                self.types.len() as u32,
                self.types.len() as u32,
                self.strs.len() as u32,
            ] {
                out.extend_from_slice(&v.to_le_bytes());
            }
            out.extend_from_slice(&self.types);
            out.extend_from_slice(&self.strs);
            out
        }
    }

    /// 1 int; 2 struct inner {a, b}; 3 typedef inner_t -> 2;
    /// 4 struct outer {x @0, <anon inner_t> @64, z @256}; 5 union u {name}.
    fn sample() -> RawBtf {
        let mut b = Builder::new();
        b.int("long");
        b.composite(KIND_STRUCT, "inner", &[("a", 1, 0), ("b", 1, 64)]);
        b.typedef("inner_t", 2);
        b.composite(
            KIND_STRUCT,
            "outer",
            &[("x", 1, 0), ("", 3, 64), ("z", 1, 256)],
        );
        b.composite(KIND_UNION, "u", &[("name", 1, 0)]);
        RawBtf::parse(b.build()).unwrap()
    }

    #[test]
    fn finds_direct_and_anonymous_members() {
        let btf = sample();
        assert_eq!(btf.offset("outer", "x"), Ok(0));
        assert_eq!(btf.offset("outer", "z"), Ok(32));
        // Inside the anonymous member at bit 64: b is at 64 + 64.
        assert_eq!(btf.offset("outer", "b"), Ok(16));
        assert_eq!(btf.offset("inner", "b"), Ok(8));
    }

    #[test]
    fn nested_offsets_that_pass_u32_are_an_error() {
        let mut b = Builder::new();
        b.int("long");
        b.composite(KIND_STRUCT, "inner", &[("a", 1, 16)]);
        b.composite(KIND_STRUCT, "outer", &[("", 2, u32::MAX - 7)]);
        let btf = RawBtf::parse(b.build()).unwrap();
        assert!(btf.offset("outer", "a").is_err());
    }

    /// Neither a struct that holds itself nor one that holds many of the
    /// next, level after level, makes the search grow without bound.
    #[test]
    fn repeated_anonymous_members_are_searched_once() {
        let mut b = Builder::new();
        b.composite(KIND_STRUCT, "itself", &[("", 1, 0); 40]);
        for level in 2..8 {
            b.composite(KIND_STRUCT, "nest", &[("", level + 1, 0); 40]);
        }
        b.composite(KIND_STRUCT, "nest", &[("a", 1, 64)]);
        let btf = RawBtf::parse(b.build()).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            tx.send((
                btf.offset("itself", "m").is_err(),
                btf.offset("nest", "m").is_err(),
                btf.offset("nest", "a"),
            ))
        });
        let got = rx.recv_timeout(std::time::Duration::from_secs(5));
        assert_eq!(got, Ok((true, true, Ok(8))));
    }

    /// The first way to a type may reach the depth limit inside it; a
    /// shorter way to the same type still finds the member.
    #[test]
    fn type_met_at_the_depth_limit_is_found_higher_up() {
        let mut b = Builder::new();
        b.int("long");
        b.composite(KIND_STRUCT, "", &[("a", 1, 64)]);
        for inner in 2..10 {
            b.composite(KIND_STRUCT, "", &[("", inner, 0)]);
        }
        // Type 3 holds type 2: at depth 8 through type 10, and at depth 1.
        b.composite(KIND_STRUCT, "outer", &[("", 10, 0), ("", 3, 0)]);
        let btf = RawBtf::parse(b.build()).unwrap();
        assert_eq!(btf.offset("outer", "a"), Ok(8));
    }

    /// `bpf_iter__task {meta, task @task_bits}`, `bpf_iter_meta {seq @seq_bits}`.
    fn iter_btf(task_bits: u32, seq_bits: u32) -> RawBtf {
        let mut b = Builder::new();
        b.int("long");
        b.composite(
            KIND_STRUCT,
            "bpf_iter__task",
            &[("meta", 1, 0), ("task", 1, task_bits)],
        );
        b.composite(
            KIND_STRUCT,
            "bpf_iter_meta",
            &[
                ("session_id", 1, 64 - seq_bits.min(64)),
                ("seq", 1, seq_bits),
            ],
        );
        RawBtf::parse(b.build()).unwrap()
    }

    /// W5 Task 8: the hand-written iterator context is checked against BTF.
    #[test]
    fn iter_ctx_matches_only_the_layout_trueroot_iter_reads() {
        use crate::loader::iter_ctx_matches;
        assert!(iter_ctx_matches(&iter_btf(64, 0)));
        assert!(!iter_ctx_matches(&iter_btf(128, 0)), "task at byte 16");
        assert!(!iter_ctx_matches(&iter_btf(64, 64)), "seq at byte 8");
        assert!(!iter_ctx_matches(&sample()), "no iterator structs");
    }

    #[test]
    fn missing_members_and_structs_are_errors() {
        let btf = sample();
        assert!(btf.offset("outer", "nope").is_err());
        assert!(btf.offset("nope", "x").is_err());
        // A union is not a struct.
        assert!(btf.offset("u", "name").is_err());
    }

    #[test]
    fn malformed_btf_is_an_error_not_a_panic() {
        assert!(RawBtf::parse(Vec::new()).is_err());
        assert!(RawBtf::parse(vec![0x9f, 0xeb]).is_err());
        let mut good = {
            let mut b = Builder::new();
            b.int("long");
            b.build()
        };
        // Claim a type section far larger than the data.
        good[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(RawBtf::parse(good).is_err());
        for n in 0..64 {
            let mut b = Builder::new();
            b.composite(KIND_STRUCT, "s", &[("m", 1, 0)]);
            let mut data = b.build();
            data.truncate(n.min(data.len()));
            let _ = RawBtf::parse(data).map(|b| b.offset("s", "m"));
        }
    }

    #[test]
    fn offset_globals_are_unique_and_well_formed() {
        let mut seen = std::collections::BTreeSet::new();
        for (g, _, alternates) in OFFSETS {
            assert!(g.starts_with("OFF_"), "{g}");
            assert!(seen.insert(*g), "duplicate {g}");
            assert!(!alternates.is_empty(), "{g}");
            for path in *alternates {
                assert!(!path.is_empty(), "{g}");
            }
        }
    }

    #[test]
    fn alternates_are_tried_in_order() {
        let btf = sample();
        // The first alternate that resolves wins, in list order.
        assert_eq!(
            resolve_alternates(&btf, &[&[("outer", "x")], &[("outer", "z")]]),
            Ok(0)
        );
        assert_eq!(
            resolve_alternates(
                &btf,
                &[&[("outer", "nope")], &[("outer", "z")], &[("outer", "x")]]
            ),
            Ok(32)
        );
        // A nested path counts only when every step resolves: the failed
        // alternate's first step (32) does not leak into the result.
        assert_eq!(
            resolve_alternates(
                &btf,
                &[
                    &[("outer", "z"), ("inner", "nope")],
                    &[("outer", "x"), ("inner", "b")]
                ]
            ),
            Ok(8)
        );
    }

    #[test]
    fn alternates_that_all_fail_name_every_one() {
        let btf = sample();
        let e = resolve_alternates(&btf, &[&[("outer", "nope")], &[("gone", "x")]]).unwrap_err();
        assert!(e.0.contains("outer.nope"), "{e}");
        assert!(e.0.contains("gone.x"), "{e}");
        assert!(resolve_alternates(&btf, &[]).is_err());
    }

    /// The case the mechanism exists for (W2's inode change time, not in
    /// [`OFFSETS`] yet): the member was `i_ctime` to 6.5, `__i_ctime` from
    /// 6.6 and `i_ctime_sec` from 6.11.
    #[test]
    fn alternates_follow_a_member_renamed_across_kernels() {
        const CTIME: &[&[(&str, &str)]] = &[
            &[("inode", "i_ctime")],
            &[("inode", "__i_ctime")],
            &[("inode", "i_ctime_sec")],
        ];
        for (member, bits) in [("i_ctime", 64), ("__i_ctime", 128), ("i_ctime_sec", 192)] {
            let mut b = Builder::new();
            b.int("long");
            b.composite(KIND_STRUCT, "inode", &[("i_ino", 1, 0), (member, 1, bits)]);
            let btf = RawBtf::parse(b.build()).unwrap();
            assert_eq!(
                resolve_alternates(&btf, CTIME),
                Ok(u64::from(bits / 8)),
                "{member}"
            );
        }
    }

    /// W2 Task 17: the antivirus cookie's globals. The change time is a
    /// `timespec64` (`i_ctime`, then `__i_ctime`) or two plain members
    /// (`i_ctime_sec`, `i_ctime_nsec`); every layout gives the seconds and
    /// the nanoseconds, and only an optional group may read them.
    #[test]
    fn ctime_seconds_and_nanoseconds_resolve_on_each_layout() {
        let alternates = |global: &str| {
            let (_, need, alts) = OFFSETS
                .iter()
                .find(|(g, _, _)| *g == global)
                .unwrap_or_else(|| panic!("{global} is not in OFFSETS"));
            assert_eq!(*need, Need::Optional, "{global}");
            *alts
        };
        let sec = alternates("OFF_INODE_CTIME_SEC");
        let nsec = alternates("OFF_INODE_CTIME_NSEC");
        let size = alternates("OFF_INODE_SIZE");
        for member in ["i_ctime", "__i_ctime"] {
            // 1 long; 2 timespec64 {tv_sec, tv_nsec @8}; 3 inode.
            let mut b = Builder::new();
            b.int("long");
            b.composite(
                KIND_STRUCT,
                "timespec64",
                &[("tv_sec", 1, 0), ("tv_nsec", 1, 64)],
            );
            b.composite(KIND_STRUCT, "inode", &[("i_size", 1, 0), (member, 2, 64)]);
            let btf = RawBtf::parse(b.build()).unwrap();
            assert_eq!(resolve_alternates(&btf, sec), Ok(8), "{member}");
            assert_eq!(resolve_alternates(&btf, nsec), Ok(16), "{member}");
            assert_eq!(resolve_alternates(&btf, size), Ok(0), "{member}");
        }
        let mut b = Builder::new();
        b.int("long");
        b.composite(
            KIND_STRUCT,
            "inode",
            &[
                ("i_size", 1, 0),
                ("i_ctime_sec", 1, 192),
                ("i_ctime_nsec", 1, 288),
            ],
        );
        let btf = RawBtf::parse(b.build()).unwrap();
        assert_eq!(resolve_alternates(&btf, sec), Ok(24));
        assert_eq!(resolve_alternates(&btf, nsec), Ok(36));
    }

    /// W2 Task 18: the `mmap_file` positions the `av` program reads are
    /// checked against the hook's prototype, and it reads only these.
    #[test]
    fn mmap_file_argument_positions_are_checked() {
        let row = |global: &str| {
            *LSM_ARGS
                .iter()
                .find(|(g, _, _, _)| *g == global)
                .unwrap_or_else(|| panic!("{global} is not in LSM_ARGS"))
        };
        assert_eq!(
            row("ARG_MMAP_FILE_PROT"),
            (
                "ARG_MMAP_FILE_PROT",
                "bpf_lsm_mmap_file",
                ArgSel::Named("prot"),
                &[2][..]
            )
        );
        assert_eq!(
            row("ARG_MMAP_FILE_RET"),
            (
                "ARG_MMAP_FILE_RET",
                "bpf_lsm_mmap_file",
                ArgSel::Count,
                &[4][..]
            )
        );
        // 1 long; 2 the prototype; 3 the function.
        let proto = |params: &[(&str, u32)]| {
            let mut b = Builder::new();
            b.int("long");
            b.func_proto(params);
            b.func("bpf_lsm_mmap_file", 2);
            RawBtf::parse(b.build()).unwrap()
        };
        let table = [row("ARG_MMAP_FILE_PROT"), row("ARG_MMAP_FILE_RET")];
        let known = proto(&[("file", 1), ("reqprot", 1), ("prot", 1), ("flags", 1)]);
        let args = resolve_args(&known, &table);
        assert_eq!(
            args.values,
            [("ARG_MMAP_FILE_PROT", 2), ("ARG_MMAP_FILE_RET", 4)]
        );
        // A prototype with `prot` elsewhere: neither position is read.
        let moved = proto(&[("file", 1), ("prot", 1), ("flags", 1)]);
        let args = resolve_args(&moved, &table);
        assert_eq!(args.unresolved.len(), 2, "{:?}", args.unresolved);
    }

    /// Whether the owner of a file is the kernel's word for it depends on
    /// the mount: what kind it is, and whose user namespace it was made in.
    #[test]
    fn foreign_code_reads_who_answers_for_the_mount() {
        for (global, path) in [
            ("OFF_SB_MAGIC", ("super_block", "s_magic")),
            ("OFF_SB_USER_NS", ("super_block", "s_user_ns")),
            ("OFF_USER_NS_LEVEL", ("user_namespace", "level")),
        ] {
            assert!(
                OFFSETS.contains(&(global, Need::Optional, &[&[path]])),
                "{global}"
            );
        }
    }

    /// What the foreign-code programs read: who owns a mapped file and who
    /// may write it, and where `prot` and `flags` are.
    #[test]
    fn foreign_code_reads_the_owner_the_mode_and_the_mapping() {
        for (global, member) in [("OFF_INODE_UID", "i_uid"), ("OFF_INODE_MODE", "i_mode")] {
            assert!(
                OFFSETS.contains(&(global, Need::Optional, &[&[("inode", member)]])),
                "{global}"
            );
        }
        for (global, name, at) in [
            ("ARG_SEC_MMAP_FILE_PROT", "prot", &[1][..]),
            ("ARG_SEC_MMAP_FILE_FLAGS", "flags", &[2]),
        ] {
            let row = (global, "security_mmap_file", ArgSel::Named(name), at);
            assert!(LSM_ARGS.contains(&row), "{global}");
        }
        assert!(LSM_ARGS.contains(&(
            "ARG_MMAP_FILE_FLAGS",
            "bpf_lsm_mmap_file",
            ArgSel::Named("flags"),
            &[3]
        )));
    }

    #[test]
    fn phase2_shared_offsets_are_listed() {
        for (global, path) in [
            ("OFF_DENTRY_PARENT", ("dentry", "d_parent")),
            ("OFF_DENTRY_INODE", ("dentry", "d_inode")),
            ("OFF_FILE_MODE", ("file", "f_mode")),
        ] {
            assert!(
                OFFSETS
                    .iter()
                    .any(|(g, _, alts)| *g == global && *alts == [&[path][..]]),
                "{global}"
            );
        }
    }

    /// K2 6(b): the launch guard reads the exec'ing task's cgroup v2 path
    /// (`task->cgroups->dfl_cgrp->kn`, then `kn->name` and the kernfs
    /// parents). 6.15 renamed `kernfs_node.parent` to `__parent`. Core: the
    /// exec program walks it too.
    #[test]
    fn cgroup_unit_offsets_are_core() {
        let want: [(&str, &[MemberPath]); 5] = [
            ("OFF_TASK_CGROUPS", &[&[("task_struct", "cgroups")]]),
            ("OFF_CSS_SET_DFL_CGRP", &[&[("css_set", "dfl_cgrp")]]),
            ("OFF_CGROUP_KN", &[&[("cgroup", "kn")]]),
            ("OFF_KN_NAME", &[&[("kernfs_node", "name")]]),
            (
                "OFF_KN_PARENT",
                &[&[("kernfs_node", "__parent")], &[("kernfs_node", "parent")]],
            ),
        ];
        for (global, alts) in want {
            assert!(
                OFFSETS
                    .iter()
                    .any(|(g, need, a)| *g == global && *need == Need::Core && *a == alts),
                "{global}"
            );
        }
    }

    /// W3 Task 14: the mount observers read `path.dentry`.
    #[test]
    fn path_dentry_offset_is_core() {
        assert!(OFFSETS.iter().any(|(g, need, alts)| *g == "OFF_PATH_DENTRY"
            && *need == Need::Core
            && *alts == [&[("path", "dentry")][..]]));
    }

    /// Item 5 self-protection: the bpffs mount guards read `vfsmount.mnt_sb`,
    /// the procfs open guard goes from the inode to its task. All are
    /// optional: a kernel without one loses only that group.
    #[test]
    fn selfprot_mount_and_proc_offsets_are_optional() {
        let want: [(&str, MemberPath); 7] = [
            ("OFF_KN_ID", &[("kernfs_node", "id")]),
            ("OFF_VFSMOUNT_SB", &[("vfsmount", "mnt_sb")]),
            ("OFF_SB_MAGIC", &[("super_block", "s_magic")]),
            ("OFF_PROC_INODE_PID", &[("proc_inode", "pid")]),
            ("OFF_PROC_INODE_VFS", &[("proc_inode", "vfs_inode")]),
            ("OFF_PID_TASKS", &[("pid", "tasks")]),
            ("OFF_TASK_PID_LINKS", &[("task_struct", "pid_links")]),
        ];
        for (global, path) in want {
            assert!(
                OFFSETS
                    .iter()
                    .any(|(g, need, a)| *g == global && *need == Need::Optional && *a == [path]),
                "{global}"
            );
        }
    }

    /// The login fields are under `CONFIG_AUDIT`. A kernel without them
    /// still loads every program: the exec program checks for the marker
    /// ([`Need::Checked`]).
    #[test]
    fn login_offsets_are_checked_and_never_fail_the_load() {
        let login = ["OFF_TASK_LOGINUID", "OFF_TASK_SESSIONID"];
        for (global, member) in login.into_iter().zip(["loginuid", "sessionid"]) {
            assert!(
                OFFSETS.iter().any(|(g, need, a)| *g == global
                    && *need == Need::Checked
                    && *a == [&[("task_struct", member)][..]]),
                "{global}"
            );
        }
        let got = resolve_offsets(&btf_with(|g| !login.contains(&g))).unwrap();
        for global in login {
            assert!(got.values.contains(&(global, UNRESOLVED)), "{global}");
            assert!(got.unresolved.iter().any(|(g, _)| *g == global));
        }
        assert_eq!(got.unresolved.len(), 2, "{:?}", got.unresolved);
    }

    /// `struct iattr` as 6.x has it: `ia_uid` and `ia_gid` each inside an
    /// anonymous union (with `ia_vfsuid`, `ia_vfsgid`). The four W3 globals
    /// are optional and resolve through the unions.
    #[test]
    fn iattr_offsets_resolve_through_an_anonymous_union() {
        let mut b = Builder::new();
        b.int("long");
        b.composite(KIND_UNION, "", &[("ia_uid", 1, 0), ("ia_vfsuid", 1, 0)]);
        b.composite(KIND_UNION, "", &[("ia_gid", 1, 0), ("ia_vfsgid", 1, 0)]);
        b.composite(
            KIND_STRUCT,
            "iattr",
            &[
                ("ia_valid", 1, 0),
                ("ia_mode", 1, 32),
                ("", 2, 64),
                ("", 3, 96),
            ],
        );
        let btf = RawBtf::parse(b.build()).unwrap();
        for (global, want) in [
            ("OFF_IATTR_VALID", 0),
            ("OFF_IATTR_MODE", 4),
            ("OFF_IATTR_UID", 8),
            ("OFF_IATTR_GID", 12),
        ] {
            let (_, need, alts) = OFFSETS
                .iter()
                .find(|(g, ..)| *g == global)
                .unwrap_or_else(|| panic!("{global} not in OFFSETS"));
            assert_eq!(*need, Need::Optional, "{global}");
            assert_eq!(resolve_alternates(&btf, alts), Ok(want), "{global}");
        }
    }

    /// `inode_setattr([idmap,] dentry, attr)`: the `struct iattr *` is
    /// picked from the prototype, for the hook and for its twin.
    #[test]
    fn setattr_attr_arg_is_the_first_iattr() {
        for (global, func) in [
            ("ARG_INODE_SETATTR_ATTR", "bpf_lsm_inode_setattr"),
            ("ARG_SEC_INODE_SETATTR_ATTR", "security_inode_setattr"),
        ] {
            assert!(
                LSM_ARGS.iter().any(|(g, f, sel, readable)| *g == global
                    && *f == func
                    && *sel == ArgSel::NthOfStruct("iattr", 0)
                    && *readable == [1, 2]),
                "{global}"
            );
        }
    }

    /// BTF with the first member path of every [`OFFSETS`] global that
    /// `keep` accepts, and no other member.
    fn btf_with(keep: impl Fn(&str) -> bool) -> RawBtf {
        let mut b = Builder::new();
        b.int("long");
        let kept = || OFFSETS.iter().filter(|(g, ..)| keep(g));
        let mut structs: Vec<&str> = Vec::new();
        for (_, _, alternates) in kept() {
            for (s, _) in alternates[0] {
                if !structs.contains(s) {
                    structs.push(s);
                }
            }
        }
        for s in &structs {
            let mut members: Vec<(&str, u32, u32)> = Vec::new();
            for (_, _, alternates) in kept() {
                for (st, m) in alternates[0] {
                    if st == s && !members.iter().any(|(n, ..)| n == m) {
                        members.push((m, 1, 64 * members.len() as u32));
                    }
                }
            }
            b.composite(KIND_STRUCT, s, &members);
        }
        RawBtf::parse(b.build()).unwrap()
    }

    /// The error for a global nothing resolves names the global (what the
    /// eBPF side knows it by) and each `struct.member` tried.
    #[test]
    fn unresolved_offset_error_names_the_global_and_its_members() {
        let e = resolve_offsets(&btf_with(|g| g != "OFF_TASK_CRED")).unwrap_err();
        assert!(e.0.contains("OFF_TASK_CRED"), "{e}");
        assert!(e.0.contains("task_struct.cred"), "{e}");
    }

    /// `resolve_offsets` goes through the alternates: one entry per
    /// [`OFFSETS`] global, in order, on BTF that has every first path.
    #[test]
    fn resolve_offsets_yields_one_value_per_global() {
        let got = resolve_offsets(&btf_with(|_| true)).unwrap();
        let globals: Vec<&str> = got.values.iter().map(|(g, _)| *g).collect();
        let want: Vec<&str> = OFFSETS.iter().map(|(g, ..)| *g).collect();
        assert_eq!(globals, want);
        assert!(got.unresolved.is_empty());
        assert!(got.values.iter().all(|(_, v)| *v != UNRESOLVED));
    }

    /// Owner ruling 2026-12-01 (third round, item 1): the three offsets the
    /// preparatory change added are read by the core `file_open` program
    /// from W1 on, so they are core like everything older. No global in
    /// [`OFFSETS`] is optional now; what an optional group can lack is an
    /// LSM argument ([`LSM_ARGS`]).
    #[test]
    fn the_phase2_shared_offsets_are_core() {
        for global in ["OFF_FILE_MODE", "OFF_DENTRY_PARENT", "OFF_DENTRY_INODE"] {
            assert!(
                OFFSETS
                    .iter()
                    .any(|(g, need, _)| *g == global && *need == Need::Core),
                "{global}"
            );
        }
    }

    /// An optional offset this kernel lacks does not fail the load: it is
    /// recorded with its global and the members tried, and its value is the
    /// sentinel, never the object's default 0. (A fixture table: no global
    /// in [`OFFSETS`] is optional today.)
    #[test]
    fn unresolved_optional_offset_is_recorded_not_an_error() {
        const TABLE: &[(&str, Need, &[MemberPath])] = &[
            ("OFF_A", Need::Core, &[&[("outer", "x")]]),
            ("OFF_B", Need::Optional, &[&[("outer", "nope")]]),
            ("OFF_C", Need::Optional, &[&[("outer", "z")]]),
        ];
        let got = resolve_offsets_in(&sample(), TABLE).unwrap();
        assert_eq!(
            got.values,
            [("OFF_A", 0), ("OFF_B", UNRESOLVED), ("OFF_C", 32)]
        );
        assert_eq!(got.unresolved.len(), 1, "{:?}", got.unresolved);
        let (global, why) = &got.unresolved[0];
        assert_eq!(*global, "OFF_B");
        assert!(why.contains("OFF_B"), "{why}");
        assert!(why.contains("outer.nope"), "{why}");
    }

    /// A core offset this kernel lacks is still a load error, also when an
    /// optional one is missing too.
    #[test]
    fn unresolved_core_offset_is_an_error() {
        for missing in ["OFF_FILE_INODE", "OFF_FILE_MODE", "OFF_DENTRY_PARENT"] {
            let e = resolve_offsets(&btf_with(|g| g != missing)).unwrap_err();
            assert!(e.0.contains(missing), "{e}");
        }
        const TABLE: &[(&str, Need, &[MemberPath])] = &[
            ("OFF_B", Need::Optional, &[&[("outer", "nope")]]),
            ("OFF_A", Need::Core, &[&[("outer", "gone")]]),
        ];
        let e = resolve_offsets_in(&sample(), TABLE).unwrap_err();
        assert!(e.0.contains("OFF_A"), "{e}");
    }

    /// 1 long; 2 struct dentry; 3 dentry *; 4 struct inode; 5 inode *;
    /// 6 struct mnt_idmap; 7 mnt_idmap *; 8 typedef umode_t; 9 const dentry;
    /// 10 const dentry *; then three prototypes and their functions:
    /// `bpf_lsm_inode_create(dir, dentry, mode)`, `bpf_lsm_two(dentry,
    /// attr)` and `bpf_lsm_three(idmap, dentry, attr)`.
    fn protos() -> RawBtf {
        let mut b = Builder::new();
        b.int("long");
        b.composite(KIND_STRUCT, "dentry", &[("d", 1, 0)]);
        b.ptr(2);
        b.composite(KIND_STRUCT, "inode", &[("i", 1, 0)]);
        b.ptr(4);
        b.composite(KIND_STRUCT, "mnt_idmap", &[("m", 1, 0)]);
        b.ptr(6);
        b.typedef("umode_t", 1);
        b.konst(2);
        b.ptr(9);
        b.func_proto(&[("dir", 5), ("dentry", 3), ("mode", 8)]);
        b.func("bpf_lsm_inode_create", 11);
        b.func_proto(&[("dentry", 10), ("attr", 1)]);
        b.func("bpf_lsm_two", 13);
        b.func_proto(&[("idmap", 7), ("dentry", 3), ("attr", 1)]);
        b.func("bpf_lsm_three", 15);
        RawBtf::parse(b.build()).unwrap()
    }

    #[test]
    fn func_proto_lists_parameter_names_and_pointee_structs() {
        let p = protos().func_proto("bpf_lsm_inode_create").unwrap();
        let s = |n: &str, t: Option<&str>| (n.to_string(), t.map(str::to_string));
        assert_eq!(
            p.params,
            [
                s("dir", Some("inode")),
                s("dentry", Some("dentry")),
                // A typedef of an integer is not a pointer to a struct.
                s("mode", None)
            ]
        );
        // `const struct dentry *` is a pointer to a struct too.
        let two = protos().func_proto("bpf_lsm_two").unwrap();
        assert_eq!(two.params, [s("dentry", Some("dentry")), s("attr", None)]);
    }

    /// Functions only: a struct or a parameter is not listed.
    #[test]
    fn func_names_lists_every_func() {
        let btf = protos();
        let names: Vec<&str> = btf.func_names().collect();
        assert_eq!(
            names,
            ["bpf_lsm_inode_create", "bpf_lsm_two", "bpf_lsm_three"]
        );
    }

    #[test]
    fn func_proto_of_unknown_function_is_an_error() {
        let e = protos().func_proto("bpf_lsm_nope").unwrap_err();
        assert!(e.0.contains("bpf_lsm_nope"), "{e}");
        // A struct of that name is not a function.
        assert!(protos().func_proto("dentry").is_err());
    }

    /// The case the lookup exists for: a hook that gained a leading idmap
    /// argument has its dentry at 0 on one kernel and at 1 on another.
    #[test]
    fn lsm_arg_selects_the_first_dentry_parameter_wherever_it_is() {
        let btf = protos();
        let two = btf.func_proto("bpf_lsm_two").unwrap();
        let three = btf.func_proto("bpf_lsm_three").unwrap();
        let first = ArgSel::NthOfStruct("dentry", 0);
        assert_eq!(select_arg(&two, first), Ok(0));
        assert_eq!(select_arg(&three, first), Ok(1));
        assert_eq!(select_arg(&two, ArgSel::Named("attr")), Ok(1));
        assert_eq!(select_arg(&three, ArgSel::Named("attr")), Ok(2));
        // No second dentry, no parameter of that name.
        assert!(select_arg(&three, ArgSel::NthOfStruct("dentry", 1)).is_err());
        assert!(select_arg(&three, ArgSel::Named("nope")).is_err());
    }

    #[test]
    fn lsm_arg_count_is_the_parameter_count() {
        let btf = protos();
        for (func, n) in [
            ("bpf_lsm_two", 2),
            ("bpf_lsm_three", 3),
            ("bpf_lsm_inode_create", 3),
        ] {
            let p = btf.func_proto(func).unwrap();
            assert_eq!(select_arg(&p, ArgSel::Count), Ok(n), "{func}");
        }
    }

    /// A global whose function or parameter this kernel lacks is recorded
    /// as unresolved with the sentinel, as an optional offset is; the rest
    /// resolve.
    #[test]
    fn unresolved_lsm_args_are_recorded_with_the_sentinel() {
        const TABLE: &[LsmArg] = &[
            ("ARG_A", "bpf_lsm_three", FIRST_DENTRY, &[0, 1]),
            ("ARG_B", "bpf_lsm_missing", ArgSel::Count, &[2, 3]),
            ("ARG_C", "bpf_lsm_two", ArgSel::Named("nope"), &[0]),
            // Resolves, but to a position the program has no read for.
            ("ARG_D", "bpf_lsm_three", ArgSel::Count, &[2]),
            ("ARG_E", "bpf_lsm_three", ArgSel::Count, &[2, 3]),
        ];
        let got = resolve_args(&protos(), TABLE);
        assert_eq!(
            got.values,
            [
                ("ARG_A", 1),
                ("ARG_B", UNRESOLVED),
                ("ARG_C", UNRESOLVED),
                ("ARG_D", UNRESOLVED),
                ("ARG_E", 3)
            ]
        );
        assert_eq!(got.unresolved.len(), 3, "{:?}", got.unresolved);
        assert_eq!(got.unresolved[0].0, "ARG_B");
        assert!(got.unresolved[0].1.contains("ARG_B"));
        assert!(got.unresolved[0].1.contains("bpf_lsm_missing"));
        assert!(got.unresolved[1].1.contains("nope"));
        let (global, why) = &got.unresolved[2];
        assert_eq!(*global, "ARG_D");
        assert!(why.contains("3 is not a position"), "{why}");
    }

    #[test]
    fn lsm_arg_globals_are_unique_and_named_apart_from_offsets() {
        let mut seen = std::collections::BTreeSet::new();
        for (g, func, _, readable) in LSM_ARGS {
            assert!(g.starts_with("ARG_"), "{g}");
            // An LSM program's global is resolved from the hook, its
            // twin's from the function the twin attaches to.
            let prefix = match g.starts_with("ARG_SEC_") {
                true => "security_",
                false => "bpf_lsm_",
            };
            assert!(func.starts_with(prefix), "{g}: {func}");
            assert!(!readable.is_empty(), "{g}");
            assert!(seen.insert(*g), "duplicate {g}");
        }
    }
}
