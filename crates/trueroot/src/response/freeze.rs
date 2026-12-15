//! Freeze with the cgroup v2 freezer (rulings, fifth round, item 6).
//!
//! The frozen cgroup is a child of each member's own cgroup, never the
//! root: make the child, freeze it while it is empty, move the members in,
//! re-list until no member is outside. Thaw moves them back to the parent
//! and removes the child.
//!
//! Every path here is a cgroup path as `/proc/<pid>/cgroup` prints it (`/`
//! is the root cgroup); the [`CgroupFs`] maps it onto the mount.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use trueroot_common::SessionRef;
use trueroot_events::Outcome;

use super::target::Refusal;
use super::{Enumerator, MemberRec};

/// What a [`CgroupFs::move_pid`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Moved {
    /// The member (or a new member that took the number) was moved.
    Member,
    /// The process exited and the number names nobody.
    Gone,
    /// The member exited and the number now names this process, outside
    /// the session; the write moved it.
    Stranger(u32),
}

/// The cgroup files the freezer uses.
pub trait CgroupFs {
    /// The member's cgroup (`/proc/<pid>/cgroup` line `0::<path>`), read
    /// while holding a lineage-checked pidfd; `None` when it is gone.
    fn cgroup_of(&mut self, m: &MemberRec) -> Option<PathBuf>;
    fn mkdir(&mut self, p: &Path) -> io::Result<()>;
    fn rmdir(&mut self, p: &Path) -> io::Result<()>;
    fn read(&mut self, p: &Path) -> io::Result<String>;
    fn write(&mut self, p: &Path, s: &str) -> io::Result<()>;
    /// The only way a pid is written to a `cgroup.procs` file: check the
    /// member's pidfd, write the number, poll the pidfd.
    fn move_pid(&mut self, procs: &Path, m: &MemberRec) -> io::Result<Moved>;
}

/// What a freeze left behind; the action state keeps it until thaw.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HoldState {
    /// The freeze cgroups made (children).
    pub cgroups: Vec<PathBuf>,
    /// The members at freeze time.
    pub members: Vec<MemberRec>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FreezeResult {
    /// The freeze cgroups made (children of the members' cgroups).
    pub cgroups: Vec<PathBuf>,
    /// Members inside a child that reports `frozen 1`.
    pub frozen: u64,
    /// Members inside a child that never reported `frozen 1`.
    pub not_frozen: Vec<MemberRec>,
    /// Without convergence: the members the last listing found outside
    /// every child (moved or not since).
    pub outside: Vec<MemberRec>,
    /// Numbers a move found naming a process outside the session; each was
    /// moved out of the frozen child at once.
    pub strangers: Vec<u32>,
    pub rounds: u32,
    /// The members inside a child at the last listing.
    pub members: Vec<MemberRec>,
    /// A listing found no member outside a freeze cgroup.
    pub converged: bool,
}

impl FreezeResult {
    /// `Complete` only when a listing found every member inside and nothing
    /// was left unfrozen, outside or moved by a reused number.
    pub fn outcome(&self) -> Outcome {
        if self.converged
            && self.not_frozen.is_empty()
            && self.outside.is_empty()
            && self.strangers.is_empty()
        {
            Outcome::Complete
        } else {
            Outcome::Partial
        }
    }
}

/// One held-session check.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeldCheck {
    /// Members found outside a freeze cgroup, moved back in.
    pub thawed: Vec<MemberRec>,
    /// Members inside a freeze cgroup that does not report `frozen 1`.
    pub not_frozen: u64,
    /// Members at freeze time that are no longer listed.
    pub died: Vec<MemberRec>,
    /// Numbers that named a process outside the session when moved back.
    pub strangers: Vec<u32>,
    /// Freeze cgroups this check made, for a member found in a cgroup the
    /// freeze did not use. The caller adds them to the hold state, or thaw
    /// would leave them frozen.
    pub cgroups: Vec<PathBuf>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ThawResult {
    pub moved_back: u64,
    /// Pids left in a child that was unfrozen in place because the move to
    /// the parent failed.
    pub left_in_child: u64,
    /// Children removed.
    pub removed: u64,
    pub gone: u64,
}

/// `trueroot-frz-<root_tgid>-<root_start_ns as lower hex>`.
pub fn child_name(s: SessionRef) -> String {
    format!("trueroot-frz-{}-{:x}", s.root_tgid, s.root_start_ns)
}

/// Tries and pause while waiting for `frozen 1` in `cgroup.events`.
const EVENT_TRIES: u32 = 5;
const EVENT_PAUSE: Duration = Duration::from_millis(50);

/// Why `cgroup` cannot hold a freeze cgroup for member `tgid`, if it cannot.
fn unusable(fs: &mut dyn CgroupFs, tgid: u32, cgroup: &Path) -> Option<String> {
    if cgroup == Path::new("/") {
        return Some(format!("member {tgid} is in the root cgroup"));
    }
    match fs.read(&cgroup.join("cgroup.type")) {
        Ok(t) if t.trim() == "domain" => None,
        Ok(t) => Some(format!(
            "member {tgid} is in {}, a {} cgroup",
            cgroup.display(),
            t.trim()
        )),
        Err(e) => Some(format!(
            "member {tgid}: cannot read {}/cgroup.type: {e}",
            cgroup.display()
        )),
    }
}

/// True when `c` is a freeze cgroup of this session.
fn is_child(c: &Path, child: &str) -> bool {
    c.file_name().is_some_and(|n| n == child)
}

/// Reads `cgroup.events` until the cgroup is frozen or empty.
fn wait_frozen(fs: &mut dyn CgroupFs, child: &Path) -> bool {
    let events = child.join("cgroup.events");
    for i in 0..EVENT_TRIES {
        if let Ok(text) = fs.read(&events) {
            let field = |k: &str| {
                text.lines()
                    .find_map(|l| l.strip_prefix(k)?.trim().parse::<u8>().ok())
            };
            if field("frozen ") == Some(1) || field("populated ") == Some(0) {
                return true;
            }
        }
        if i + 1 < EVENT_TRIES {
            std::thread::sleep(EVENT_PAUSE);
        }
    }
    false
}

/// The distinct cgroups of `members`, refused with the member named when
/// one is the root cgroup, is not a `domain` cgroup, or cannot be read.
pub fn preflight(fs: &mut dyn CgroupFs, members: &[MemberRec]) -> Result<Vec<PathBuf>, Refusal> {
    let mut out: Vec<PathBuf> = Vec::new();
    for m in members {
        let Some(c) = fs.cgroup_of(m) else {
            return Err(Refusal::Placement(format!(
                "cannot read the cgroup of member {}",
                m.tgid
            )));
        };
        if out.contains(&c) {
            continue;
        }
        if let Some(why) = unusable(fs, m.tgid, &c) {
            return Err(Refusal::Placement(why));
        }
        out.push(c);
    }
    Ok(out)
}

/// Freezes every member of `target` (see the module docs).
pub fn freeze(
    fs: &mut dyn CgroupFs,
    e: &mut dyn Enumerator,
    target: SessionRef,
    max_rounds: u32,
) -> FreezeResult {
    let child = child_name(target);
    let mut r = FreezeResult::default();
    // The parents already given a frozen child, and those refused.
    let mut ready: Vec<PathBuf> = Vec::new();
    let mut refused: Vec<PathBuf> = Vec::new();
    let mut inside: Vec<(MemberRec, PathBuf)> = Vec::new();
    let mut last_found: Vec<MemberRec> = Vec::new();
    while r.rounds < max_rounds {
        r.rounds += 1;
        let members = match e.members(target) {
            Ok((l, _)) => l,
            Err(err) => {
                log::warn!("freeze: listing failed: {err}");
                continue;
            }
        };
        inside.clear();
        let mut found_outside = Vec::new();
        for m in members {
            let Some(c) = fs.cgroup_of(&m) else { continue };
            if is_child(&c, &child) {
                inside.push((m, c));
                continue;
            }
            found_outside.push(m);
            let dest = c.join(&child);
            if !ready.contains(&c) {
                if refused.contains(&c) || !make_frozen_child(fs, m.tgid, &c, &dest) {
                    if !refused.contains(&c) {
                        refused.push(c);
                    }
                    continue;
                }
                ready.push(c.clone());
                r.cgroups.push(dest.clone());
            }
            match fs.move_pid(&dest.join("cgroup.procs"), &m) {
                Ok(Moved::Member) => inside.push((m, dest)),
                Ok(Moved::Gone) => {}
                Ok(Moved::Stranger(pid)) => {
                    move_out(fs, &c, pid);
                    r.strangers.push(pid);
                }
                Err(err) => {
                    log::warn!("freeze: moving {} into {}: {err}", m.tgid, dest.display());
                }
            }
        }
        if found_outside.is_empty() {
            r.converged = true;
            break;
        }
        last_found = found_outside;
    }
    if !r.converged {
        // Out of rounds: what the last listing found outside may have been
        // moved since, but no listing showed the session all inside.
        r.outside = last_found;
    }

    let mut frozen_children: Vec<(PathBuf, bool)> = Vec::new();
    for (m, c) in &inside {
        let ok = match frozen_children.iter().find(|(p, _)| p == c) {
            Some((_, ok)) => *ok,
            None => {
                let ok = wait_frozen(fs, c);
                frozen_children.push((c.clone(), ok));
                ok
            }
        };
        if ok {
            r.frozen += 1;
        } else {
            r.not_frozen.push(*m);
        }
        r.members.push(*m);
    }
    r
}

/// Makes `dest` under `cgroup` and freezes it while it is empty. False
/// (logged) when `cgroup` cannot hold it.
fn make_frozen_child(fs: &mut dyn CgroupFs, tgid: u32, cgroup: &Path, dest: &Path) -> bool {
    if let Some(why) = unusable(fs, tgid, cgroup) {
        log::warn!("freeze: {why}");
        return false;
    }
    match fs.mkdir(dest) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => {
            log::warn!("freeze: mkdir {}: {e}", dest.display());
            return false;
        }
    }
    if let Err(e) = fs.write(&dest.join("cgroup.freeze"), "1") {
        log::warn!("freeze: freezing {}: {e}", dest.display());
        return false;
    }
    true
}

/// A number that named a process outside the session was moved into a
/// frozen child: write it to the child's parent at once. Its old cgroup is
/// not known.
fn move_out(fs: &mut dyn CgroupFs, parent: &Path, pid: u32) {
    let procs = parent.join("cgroup.procs");
    match fs.write(&procs, &pid.to_string()) {
        Ok(()) => log::error!(
            "freeze: pid {pid} was not a member when it was moved; moved out to {}",
            parent.display()
        ),
        Err(e) => log::error!(
            "freeze: pid {pid} was not a member when it was moved and could not be moved out to {}: {e}",
            parent.display()
        ),
    }
}

/// Once per tick while held: members found outside a freeze cgroup are
/// moved back and reported as thawed; members gone since the freeze are
/// reported as died.
pub fn check_held(
    fs: &mut dyn CgroupFs,
    e: &mut dyn Enumerator,
    target: SessionRef,
    state: &HoldState,
) -> HeldCheck {
    let child = child_name(target);
    let mut out = HeldCheck::default();
    let Ok((listed, _)) = e.members(target) else {
        return out;
    };
    let same = |a: &MemberRec, b: &MemberRec| a.tgid == b.tgid && a.start_ns == b.start_ns;
    out.died = state
        .members
        .iter()
        .filter(|old| !listed.iter().any(|m| same(m, old)))
        .copied()
        .collect();

    let mut checked: Vec<(PathBuf, bool)> = Vec::new();
    for m in listed {
        let Some(c) = fs.cgroup_of(&m) else { continue };
        if is_child(&c, &child) {
            let frozen = match checked.iter().find(|(p, _)| *p == c) {
                Some((_, f)) => *f,
                None => {
                    let f = frozen_now(fs, &c);
                    checked.push((c, f));
                    f
                }
            };
            if !frozen {
                out.not_frozen += 1;
            }
            continue;
        }
        out.thawed.push(m);
        let dest = c.join(&child);
        let known = state.cgroups.contains(&dest) || out.cgroups.contains(&dest);
        if !known {
            if !make_frozen_child(fs, m.tgid, &c, &dest) {
                continue;
            }
            out.cgroups.push(dest.clone());
        }
        match fs.move_pid(&dest.join("cgroup.procs"), &m) {
            Ok(Moved::Member | Moved::Gone) => {}
            Ok(Moved::Stranger(pid)) => {
                move_out(fs, &c, pid);
                out.strangers.push(pid);
            }
            Err(err) => log::warn!(
                "freeze: moving {} back into {}: {err}",
                m.tgid,
                dest.display()
            ),
        }
    }
    out
}

/// One read of `cgroup.events`: frozen, or empty.
fn frozen_now(fs: &mut dyn CgroupFs, child: &Path) -> bool {
    fs.read(&child.join("cgroup.events")).is_ok_and(|t| {
        t.lines().any(|l| l.trim() == "frozen 1") || t.lines().any(|l| l.trim() == "populated 0")
    })
}

/// Moves every process in each freeze cgroup back to its parent and
/// removes the child.
pub fn thaw(fs: &mut dyn CgroupFs, state: &HoldState) -> ThawResult {
    let mut out = ThawResult::default();
    for c in &state.cgroups {
        let Some(parent) = c.parent() else { continue };
        let parent_procs = parent.join("cgroup.procs");
        let pids: Vec<u32> = match fs.read(&c.join("cgroup.procs")) {
            Ok(t) => t.lines().filter_map(|l| l.trim().parse().ok()).collect(),
            Err(e) => {
                log::warn!("thaw: reading {}/cgroup.procs: {e}", c.display());
                continue;
            }
        };
        for (i, pid) in pids.iter().enumerate() {
            let m = state
                .members
                .iter()
                .find(|m| m.tgid == *pid)
                .copied()
                .unwrap_or(MemberRec {
                    tgid: *pid,
                    start_ns: 0,
                    threads: 0,
                });
            match fs.move_pid(&parent_procs, &m) {
                Ok(Moved::Member) => out.moved_back += 1,
                // A stranger is already where it belongs: the unfrozen parent.
                Ok(Moved::Gone | Moved::Stranger(_)) => out.gone += 1,
                Err(e) => {
                    log::warn!(
                        "thaw: moving {pid} to {}: {e}; unfreezing {} in place",
                        parent.display(),
                        c.display()
                    );
                    if let Err(e) = fs.write(&c.join("cgroup.freeze"), "0") {
                        log::error!("thaw: unfreezing {}: {e}", c.display());
                    }
                    out.left_in_child += (pids.len() - i) as u64;
                    break;
                }
            }
        }
        let empty = fs
            .read(&c.join("cgroup.procs"))
            .is_ok_and(|t| t.trim().is_empty());
        if empty {
            match fs.rmdir(c) {
                Ok(()) => out.removed += 1,
                Err(e) => log::warn!("thaw: removing {}: {e}", c.display()),
            }
        }
    }
    out
}

/// Undoes a freeze that was refused part-way.
pub fn rollback(fs: &mut dyn CgroupFs, cgroups: &[PathBuf]) -> ThawResult {
    thaw(
        fs,
        &HoldState {
            cgroups: cgroups.to_vec(),
            members: Vec::new(),
        },
    )
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::fs;

    use trueroot_events::Enumeration;

    use super::*;

    fn m(tgid: u32) -> MemberRec {
        MemberRec {
            tgid,
            start_ns: u64::from(tgid) * 1000,
            threads: 1,
        }
    }

    fn target() -> SessionRef {
        SessionRef {
            root_tgid: 4200,
            _pad: 0,
            root_start_ns: 0x1234_abcd,
        }
    }

    const CHILD: &str = "trueroot-frz-4200-1234abcd";

    fn p(s: &str) -> PathBuf {
        PathBuf::from(s)
    }

    /// A cgroup tree in a temporary directory. `cgroup.procs` and
    /// `cgroup.events` are computed from `cg`, as the kernel computes them.
    struct FakeFs {
        dir: tempfile::TempDir,
        cg: HashMap<u32, PathBuf>,
        gone: HashSet<u32>,
        log: Vec<String>,
        /// One-shot answers of `move_pid` per member.
        answers: HashMap<u32, Moved>,
        /// `cgroup.procs` files a move into fails with EBUSY.
        busy: HashSet<PathBuf>,
        /// Children that never report `frozen 1`.
        stuck: HashSet<PathBuf>,
    }

    impl FakeFs {
        fn new(cgroups: &[(&str, &str)]) -> Self {
            let mut f = Self {
                dir: tempfile::tempdir().unwrap(),
                cg: HashMap::new(),
                gone: HashSet::new(),
                log: Vec::new(),
                answers: HashMap::new(),
                busy: HashSet::new(),
                stuck: HashSet::new(),
            };
            for (path, ty) in cgroups {
                let d = f.real(Path::new(path));
                fs::create_dir_all(&d).unwrap();
                fs::write(d.join("cgroup.type"), format!("{ty}\n")).unwrap();
                fs::write(d.join("cgroup.freeze"), "0\n").unwrap();
            }
            f
        }

        fn place(mut self, tgid: u32, cgroup: &str) -> Self {
            self.cg.insert(tgid, p(cgroup));
            self
        }

        fn real(&self, cg: &Path) -> PathBuf {
            self.dir.path().join(cg.strip_prefix("/").unwrap_or(cg))
        }

        fn pids_in(&self, dir: &Path) -> Vec<u32> {
            let mut v: Vec<u32> = self
                .cg
                .iter()
                .filter(|(t, c)| c.as_path() == dir && !self.gone.contains(t))
                .map(|(t, _)| *t)
                .collect();
            v.sort_unstable();
            v
        }

        fn frozen(&self, dir: &Path) -> bool {
            !self.stuck.contains(dir)
                && fs::read_to_string(self.real(dir).join("cgroup.freeze"))
                    .is_ok_and(|s| s.trim() == "1")
        }

        fn index(&self, entry: &str) -> usize {
            self.log
                .iter()
                .position(|l| l == entry)
                .unwrap_or_else(|| panic!("{entry:?} not in {:#?}", self.log))
        }
    }

    impl CgroupFs for FakeFs {
        fn cgroup_of(&mut self, m: &MemberRec) -> Option<PathBuf> {
            if self.gone.contains(&m.tgid) {
                return None;
            }
            self.cg.get(&m.tgid).cloned()
        }

        fn mkdir(&mut self, d: &Path) -> io::Result<()> {
            self.log.push(format!("mkdir {}", d.display()));
            let r = self.real(d);
            fs::create_dir(&r)?;
            fs::write(r.join("cgroup.type"), "domain\n")?;
            fs::write(r.join("cgroup.freeze"), "0\n")
        }

        fn rmdir(&mut self, d: &Path) -> io::Result<()> {
            self.log.push(format!("rmdir {}", d.display()));
            if !self.pids_in(d).is_empty() {
                return Err(io::Error::from_raw_os_error(libc::EBUSY));
            }
            fs::remove_dir_all(self.real(d))
        }

        fn read(&mut self, f: &Path) -> io::Result<String> {
            let dir = f.parent().unwrap();
            match f.file_name().and_then(|n| n.to_str()) {
                Some("cgroup.procs") => {
                    Ok(self.pids_in(dir).iter().map(|t| format!("{t}\n")).collect())
                }
                Some("cgroup.events") => Ok(format!(
                    "populated {}\nfrozen {}\n",
                    u8::from(!self.pids_in(dir).is_empty()),
                    u8::from(self.frozen(dir))
                )),
                _ => fs::read_to_string(self.real(f)),
            }
        }

        fn write(&mut self, f: &Path, s: &str) -> io::Result<()> {
            self.log.push(format!("write {} {}", f.display(), s.trim()));
            let dir = f.parent().unwrap().to_owned();
            if f.file_name().and_then(|n| n.to_str()) == Some("cgroup.procs") {
                let pid: u32 = s.trim().parse().unwrap();
                self.cg.insert(pid, dir);
                return Ok(());
            }
            fs::write(self.real(f), s)
        }

        fn move_pid(&mut self, procs: &Path, m: &MemberRec) -> io::Result<Moved> {
            self.log
                .push(format!("move {} {}", m.tgid, procs.display()));
            if self.busy.contains(procs) {
                return Err(io::Error::from_raw_os_error(libc::EBUSY));
            }
            let dir = procs.parent().unwrap().to_owned();
            match self.answers.remove(&m.tgid) {
                Some(Moved::Gone) => {
                    self.gone.insert(m.tgid);
                    Ok(Moved::Gone)
                }
                Some(Moved::Stranger(x)) => {
                    self.gone.insert(m.tgid);
                    self.cg.insert(x, dir);
                    Ok(Moved::Stranger(x))
                }
                _ => {
                    self.cg.insert(m.tgid, dir);
                    Ok(Moved::Member)
                }
            }
        }
    }

    /// Scripted listings, then `tail` forever; gone members drop out.
    struct Script {
        listings: Vec<Vec<u32>>,
        tail: Vec<u32>,
        calls: usize,
    }

    fn script(listings: Vec<Vec<u32>>, tail: Vec<u32>) -> Script {
        Script {
            listings,
            tail,
            calls: 0,
        }
    }

    impl Enumerator for Script {
        fn members(&mut self, _s: SessionRef) -> Result<(Vec<MemberRec>, Enumeration), String> {
            let l = self
                .listings
                .get(self.calls)
                .cloned()
                .unwrap_or_else(|| self.tail.clone());
            self.calls += 1;
            Ok((l.into_iter().map(m).collect(), Enumeration::Iterator))
        }
    }

    fn two_cgroups() -> FakeFs {
        FakeFs::new(&[("/a", "domain"), ("/b", "domain")])
            .place(10, "/a")
            .place(11, "/a")
            .place(20, "/b")
    }

    #[test]
    fn child_name_is_derived_from_the_session() {
        assert_eq!(child_name(target()), CHILD);
    }

    #[test]
    fn freeze_cgroup_is_a_child_of_each_members_own_cgroup() {
        let mut f = two_cgroups();
        let mut e = script(vec![], vec![10, 11, 20]);
        let r = freeze(&mut f, &mut e, target(), 10);
        let want = vec![p(&format!("/a/{CHILD}")), p(&format!("/b/{CHILD}"))];
        let mut got = r.cgroups.clone();
        got.sort();
        assert_eq!(got, want);
        assert!(r.cgroups.iter().all(|c| c.parent() != Some(Path::new("/"))));
        assert_eq!(f.pids_in(&want[0]), vec![10, 11]);
        assert_eq!(f.pids_in(&want[1]), vec![20]);
        assert_eq!(r.frozen, 3);
        assert_eq!(r.outcome(), Outcome::Complete);
    }

    #[test]
    fn freeze_is_written_before_any_member_is_moved() {
        let mut f = two_cgroups();
        let mut e = script(vec![], vec![10, 11, 20]);
        freeze(&mut f, &mut e, target(), 10);
        for c in ["/a", "/b"] {
            let frz = f.index(&format!("write {c}/{CHILD}/cgroup.freeze 1"));
            let first_move = f
                .log
                .iter()
                .position(|l| {
                    l.starts_with("move ") && l.ends_with(&format!("{c}/{CHILD}/cgroup.procs"))
                })
                .unwrap();
            assert!(frz < first_move, "{:#?}", f.log);
            assert!(f.index(&format!("mkdir {c}/{CHILD}")) < frz);
        }
    }

    #[test]
    fn stragglers_are_moved_until_none_is_outside() {
        let mut f = two_cgroups().place(12, "/a");
        let mut e = script(vec![vec![10, 11, 20]], vec![10, 11, 12, 20]);
        let r = freeze(&mut f, &mut e, target(), 10);
        assert_eq!(f.pids_in(&p(&format!("/a/{CHILD}"))), vec![10, 11, 12]);
        assert!(r.outside.is_empty());
        assert_eq!(
            r.rounds, 3,
            "move, move the straggler, a listing with none outside"
        );
        assert_eq!(r.frozen, 4);
        assert_eq!(r.outcome(), Outcome::Complete);
    }

    #[test]
    fn never_converging_tree_reports_outside_and_is_not_complete() {
        let mut f = two_cgroups();
        for t in 100..200 {
            f.cg.insert(t, p("/a"));
        }
        // Every listing has one new member.
        let listings = (0..20).map(|i| vec![10, 100 + i]).collect();
        let mut e = script(listings, vec![]);
        let r = freeze(&mut f, &mut e, target(), 10);
        assert_eq!(r.rounds, 10);
        assert!(!r.outside.is_empty());
        assert_ne!(r.outcome(), Outcome::Complete);
    }

    #[test]
    fn member_in_the_root_cgroup_is_refused_by_name() {
        let mut f = two_cgroups().place(30, "/");
        let err = preflight(&mut f, &[m(10), m(30)]).unwrap_err();
        let text = err.to_string();
        assert!(
            text.contains("30") && text.contains("root cgroup"),
            "{text}"
        );
        assert_eq!(
            preflight(&mut f, &[m(10), m(11), m(20)]),
            Ok(vec![p("/a"), p("/b")])
        );
    }

    #[test]
    fn threaded_cgroup_is_refused_by_name() {
        let mut f = FakeFs::new(&[("/t", "threaded")]).place(40, "/t");
        let text = preflight(&mut f, &[m(40)]).unwrap_err().to_string();
        assert!(
            text.contains("40") && text.contains("/t") && text.contains("threaded"),
            "{text}"
        );
        // An unreadable cgroup is refused too.
        let mut f = FakeFs::new(&[]).place(41, "/nowhere");
        let text = preflight(&mut f, &[m(41)]).unwrap_err().to_string();
        assert!(text.contains("41") && text.contains("/nowhere"), "{text}");
    }

    #[test]
    fn unfrozen_child_is_reported_not_frozen() {
        let mut f = two_cgroups();
        f.stuck.insert(p(&format!("/b/{CHILD}")));
        let mut e = script(vec![], vec![10, 11, 20]);
        let r = freeze(&mut f, &mut e, target(), 10);
        assert_eq!(r.not_frozen, vec![m(20)]);
        assert_eq!(r.frozen, 2);
        assert_eq!(r.outcome(), Outcome::Partial);
    }

    fn frozen_tree() -> (FakeFs, HoldState) {
        let mut f = two_cgroups();
        let mut e = script(vec![], vec![10, 11, 20]);
        let r = freeze(&mut f, &mut e, target(), 10);
        assert_eq!(r.outcome(), Outcome::Complete);
        let state = HoldState {
            cgroups: r.cgroups,
            members: vec![m(10), m(11), m(20)],
        };
        (f, state)
    }

    #[test]
    fn moved_out_member_is_moved_back_and_counted_thawed() {
        let (mut f, state) = frozen_tree();
        f.cg.insert(11, p("/a"));
        let mut e = script(vec![], vec![10, 11, 20]);
        let c = check_held(&mut f, &mut e, target(), &state);
        assert_eq!(c.thawed, vec![m(11)]);
        assert_eq!(f.pids_in(&p(&format!("/a/{CHILD}"))), vec![10, 11]);
        assert!(c.died.is_empty());
        assert_eq!(c.not_frozen, 0);
    }

    #[test]
    fn member_moved_to_a_new_cgroup_gets_a_new_freeze_cgroup_that_thaw_removes() {
        let (mut f, mut state) = frozen_tree();
        f.mkdir(Path::new("/c")).unwrap();
        f.cg.insert(20, p("/c"));
        let mut e = script(vec![], vec![10, 11, 20]);
        let c = check_held(&mut f, &mut e, target(), &state);
        let new = p(&format!("/c/{CHILD}"));
        assert_eq!(c.thawed, vec![m(20)]);
        assert_eq!(c.cgroups, vec![new.clone()]);
        assert!(f.frozen(&new));
        state.cgroups.extend(c.cgroups);
        let t = thaw(&mut f, &state);
        assert_eq!(t.removed, 3);
        assert_eq!(f.pids_in(&p("/c")), vec![20]);
    }

    #[test]
    fn dead_member_is_reported_died_while_frozen() {
        let (mut f, state) = frozen_tree();
        f.gone.insert(20);
        let mut e = script(vec![], vec![10, 11]);
        let c = check_held(&mut f, &mut e, target(), &state);
        assert_eq!(c.died, vec![m(20)]);
        assert!(c.thawed.is_empty());
    }

    #[test]
    fn thaw_moves_back_then_removes_the_child() {
        let (mut f, state) = frozen_tree();
        let t = thaw(&mut f, &state);
        assert_eq!(t.moved_back, 3);
        assert_eq!(t.removed, 2);
        assert_eq!((t.left_in_child, t.gone), (0, 0));
        assert_eq!(f.pids_in(&p("/a")), vec![10, 11]);
        assert_eq!(f.pids_in(&p("/b")), vec![20]);
        for (c, last_move) in state
            .cgroups
            .iter()
            .zip(["move 11 /a/cgroup.procs", "move 20 /b/cgroup.procs"])
        {
            assert!(!f.real(c).exists(), "{} left", c.display());
            assert!(f.index(&format!("rmdir {}", c.display())) > f.index(last_move));
        }
    }

    #[test]
    fn thaw_falls_back_to_unfreezing_in_place() {
        let (mut f, state) = frozen_tree();
        f.busy.insert(p("/a/cgroup.procs"));
        let t = thaw(&mut f, &state);
        assert_eq!(t.left_in_child, 2);
        assert_eq!(t.moved_back, 1);
        assert_eq!(t.removed, 1, "only /b's child is empty");
        let child = p(&format!("/a/{CHILD}"));
        assert!(!f.frozen(&child), "the child was unfrozen in place");
        assert_eq!(f.pids_in(&child), vec![10, 11]);
    }

    #[test]
    fn stranger_moved_by_a_reused_pid_is_moved_out_and_the_freeze_is_not_complete() {
        let mut f = two_cgroups();
        f.answers.insert(11, Moved::Stranger(4242));
        let mut e = script(vec![vec![10, 11, 20]], vec![10, 20]);
        let r = freeze(&mut f, &mut e, target(), 10);
        assert_eq!(r.strangers, vec![4242]);
        assert!(
            f.log.contains(&"write /a/cgroup.procs 4242".to_owned()),
            "{:#?}",
            f.log
        );
        assert_eq!(f.cg[&4242], p("/a"));
        assert_ne!(r.outcome(), Outcome::Complete);
    }

    #[test]
    fn member_gone_after_the_write_is_not_counted_frozen() {
        let mut f = two_cgroups();
        f.answers.insert(11, Moved::Gone);
        let mut e = script(vec![vec![10, 11, 20]], vec![10, 20]);
        let r = freeze(&mut f, &mut e, target(), 10);
        assert_eq!(r.frozen, 2);
        assert!(!r.members.contains(&m(11)));
        assert_eq!(r.outcome(), Outcome::Complete);
    }
}
