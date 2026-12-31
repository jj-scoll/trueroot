//! The double-buffered policy maps and the atomic A/B swap.
//!
//! The kernel reads `POLICY_SEL[0]` once per open and walks only that set
//! (`OBJ_CLASS_{A,B}`, `DIR_CLASS_{A,B}`, `NAMED_{A,B}`, `RULES_{A,B}`,
//! `OPENERS_{A,B}`, `UNTAGGED_OBJ_{A,B}`, and W4's `EGRESS_RULES_{A,B}` and
//! `EGRESS_SETS_{A,B}`).
//! [`PolicyMaps::apply`] writes a whole compiled policy into the other set,
//! then flips the selector, so an open or a connect sees either the old
//! policy or the new one, never a mix.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use aya::Ebpf;
use aya::maps::{Array, HashMap as BpfHashMap, MapData, MapError};
use trueroot_common::net::{
    DnsHashKey, EGRESS_RULES_MAX, EGRESS_SETS_MAX, EgressCidr, EgressRule, EgressSet,
    SET_CIDRS_MAX, SET_NAMES_MAX, SET_PORTS_MAX,
};
use trueroot_common::{
    CLASS_UNPLACED, DirClass, InodeKey, LaunchCfg, NameKey, OpenerKey, RuleSet, UnitKey,
    UntaggedEntry, config_idx, hook_bit, maps,
};
use trueroot_events::ObjectCoverage;
use trueroot_policy::{
    CompiledPolicy, FsResolver, Policy, PolicyError, SelfPaths, UNPLACED_CLASS, Warning,
};

use crate::heartbeat;
#[cfg(doc)]
use crate::host_files::START_MAX;
use crate::host_files::{Compiled, Failed, HostFiles, Source};
use crate::secure;
use crate::status::PolicyStatus;

/// One of the per-set policy maps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyMap {
    ObjClass,
    DirClass,
    Named,
    /// The classes' `names`, guarded in any directory.
    AnyDir,
    Rules,
    Openers,
    /// The `[launch_guard]` table; cleared means "no table" (all zero).
    LaunchCfg,
    LaunchParents,
    LaunchUnits,
    /// W4: cleared means every slot empty (`tag_mask == 0`).
    EgressRules,
    EgressSets,
    /// Issue #83 (B2): the decoys of untagged rules.
    UntaggedObj,
}

/// One entry of one per-set map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    ObjClass(InodeKey, u32),
    DirClass(InodeKey, DirClass),
    Named(NameKey, u32),
    AnyDir(NameKey, u32),
    Rules(u32, RuleSet),
    Opener(OpenerKey),
    LaunchCfg(LaunchCfg),
    LaunchParent(InodeKey),
    /// A `parent_allow` unit and its index in `CompiledLaunch.units`.
    LaunchUnit(UnitKey, u32),
    /// W4: an egress rule at its slot (`CompiledEgress.rules[i]`).
    EgressRule(u32, EgressRule),
    /// W4: a destination set at its slot (`CompiledEgress.sets[j]`).
    EgressSet(u32, EgressSet),
    UntaggedObj(InodeKey, UntaggedEntry),
}

/// An unused `EGRESS_RULES_*` slot.
const EMPTY_RULE: EgressRule = EgressRule {
    tag_mask: 0,
    mode: 0,
    rule_idx: 0,
    set_mask: 0,
};

/// An unused `EGRESS_SETS_*` slot.
const EMPTY_SET: EgressSet = EgressSet {
    names: [0; SET_NAMES_MAX],
    n_names: 0,
    n_cidrs: 0,
    n_ports: 0,
    _pad: 0,
    ports: [0; SET_PORTS_MAX],
    cidrs: [EgressCidr {
        addr: [0; 16],
        mask: [0; 16],
    }; SET_CIDRS_MAX],
};

/// The kernel maps `PolicyMaps` drives. `set` is 0 (A) or 1 (B).
pub trait MapBackend {
    fn insert(&mut self, set: u32, e: &Entry) -> io::Result<()>;
    /// Removes `e`'s key; a missing key is success.
    fn delete(&mut self, set: u32, e: &Entry) -> io::Result<()>;
    fn clear(&mut self, set: u32, map: PolicyMap) -> io::Result<()>;
    fn read_sel(&self) -> io::Result<u32>;
    fn write_sel(&mut self, sel: u32) -> io::Result<()>;
    /// `CONFIG[idx]` (the generation slots, `config_idx::POLICY_GEN*`).
    fn read_config(&self, idx: u32) -> io::Result<u64>;
    fn write_config(&mut self, idx: u32, v: u64) -> io::Result<()>;
}

#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    #[error("policy map {op} failed: {source}")]
    Map {
        op: &'static str,
        #[source]
        source: io::Error,
    },
}

/// The A/B policy sets and their selector.
pub struct PolicyMaps<B: MapBackend> {
    backend: B,
    last_flip: Option<Instant>,
}

impl<B: MapBackend> PolicyMaps<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            last_flip: None,
        }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Time since this process last flipped the selector.
    pub fn since_last_flip(&self) -> Option<Duration> {
        self.last_flip.map(|t| t.elapsed())
    }

    /// Loads `c` into the inactive set and makes it live; returns the new
    /// generation.
    ///
    /// 1. `inactive = 1 - sel`. Waits until [`GRACE`] has passed since this
    ///    process last flipped: a hook that read the old selector just
    ///    before that flip may still be walking `inactive`.
    /// 2. Clears the inactive set's maps and writes every entry, the egress
    ///    rules and sets at their slots (`c.egress.rules[i]` at `i`) last.
    /// 3. Writes the new generation into `CONFIG[POLICY_GEN_A + inactive]`
    ///    (the stamp the kernel copies into `RawPolicyMatch.policy_gen`),
    ///    and the decoy count into `CONFIG[UNTAGGED_N_A + inactive]`.
    /// 4. Flips `POLICY_SEL[0] = inactive`, then `CONFIG[POLICY_GEN] = gen`.
    ///
    /// Any error in steps 1-3 returns before the selector and
    /// `CONFIG[POLICY_GEN]` are touched, so the live set keeps serving. If
    /// the final generation write fails the selector is flipped back.
    pub fn apply(&mut self, c: &CompiledPolicy) -> Result<u64, ApplyError> {
        let sel = self.backend.read_sel().map_err(map("read POLICY_SEL"))? & 1;
        let inactive = 1 - sel;
        if let Some(t) = self.last_flip {
            let since = t.elapsed();
            if since < GRACE {
                std::thread::sleep(GRACE - since);
            }
        }
        for m in [
            PolicyMap::ObjClass,
            PolicyMap::DirClass,
            PolicyMap::Named,
            PolicyMap::AnyDir,
            PolicyMap::Rules,
            PolicyMap::Openers,
            PolicyMap::LaunchCfg,
            PolicyMap::LaunchParents,
            PolicyMap::LaunchUnits,
            PolicyMap::EgressRules,
            PolicyMap::EgressSets,
            PolicyMap::UntaggedObj,
        ] {
            self.backend.clear(inactive, m).map_err(map("clear"))?;
        }
        // Written whether or not the policy has the table: the array entry
        // always exists, and `enabled == 0` is what says "off".
        let launch_cfg = c.launch.as_ref().map(|l| l.cfg).unwrap_or_default();
        let entries = c
            .obj_class
            .iter()
            .map(|&(k, cid)| Entry::ObjClass(k, cid))
            .chain(c.dir_class.iter().map(|&(k, d)| Entry::DirClass(k, d)))
            .chain(c.named.iter().map(|&(k, cid)| Entry::Named(k, cid)))
            .chain(c.any_dir.iter().map(|&(k, cid)| Entry::AnyDir(k, cid)))
            .chain(c.rules.iter().map(|&(cid, set)| Entry::Rules(cid, set)))
            .chain(c.openers.iter().map(|&k| Entry::Opener(k)))
            .chain(
                c.untagged_obj
                    .iter()
                    .map(|&(k, u)| Entry::UntaggedObj(k, u)),
            )
            .chain(std::iter::once(Entry::LaunchCfg(launch_cfg)))
            .chain(
                c.launch
                    .iter()
                    .flat_map(|l| l.parents.iter().map(|&(_, k)| Entry::LaunchParent(k))),
            )
            .chain(c.launch.iter().flat_map(|l| {
                // `check` bounds each name to UNIT_MAX and the units to
                // LAUNCH_UNITS_MAX, the map's capacity.
                l.units
                    .iter()
                    .zip(0u32..)
                    .filter_map(|(u, i)| UnitKey::new(u).map(|k| Entry::LaunchUnit(k, i)))
            }))
            // `check` bounds the rules and sets to the arrays' lengths.
            .chain(
                (0u32..)
                    .zip(&c.egress.rules)
                    .map(|(i, r)| Entry::EgressRule(i, *r)),
            )
            .chain(
                (0u32..)
                    .zip(&c.egress.sets)
                    .map(|(i, v)| Entry::EgressSet(i, *v)),
            );
        for e in entries {
            self.backend.insert(inactive, &e).map_err(map("insert"))?;
        }
        let gen_now = self
            .backend
            .read_config(config_idx::POLICY_GEN)
            .map_err(map("read CONFIG[POLICY_GEN]"))?;
        let next = gen_now.wrapping_add(1).max(1);
        self.backend
            .write_config(config_idx::POLICY_GEN_A + inactive, next)
            .map_err(map("write the set generation"))?;
        self.backend
            .write_config(
                config_idx::UNTAGGED_N_A + inactive,
                c.untagged_obj.len() as u64,
            )
            .map_err(map("write the set's untagged count"))?;
        self.backend
            .write_sel(inactive)
            .map_err(map("write POLICY_SEL"))?;
        self.last_flip = Some(Instant::now());
        if let Err(e) = self.backend.write_config(config_idx::POLICY_GEN, next) {
            let _ = self.backend.write_sel(sel);
            return Err(ApplyError::Map {
                op: "write CONFIG[POLICY_GEN]",
                source: e,
            });
        }
        Ok(next)
    }
}

/// The wait between selector flips (an RCU grace margin: a BPF program
/// runs to completion within one RCU read section, far shorter than this).
pub const GRACE: Duration = Duration::from_secs(1);

fn map(op: &'static str) -> impl Fn(io::Error) -> ApplyError {
    move |source| ApplyError::Map { op, source }
}

/// Coverage of every object class in `p`, as compiled into `c`, sorted by
/// class id:
/// - `enforce`: some enforce-mode deny rule guards it;
/// - `audit`: some deny rule guards it, all audit-mode;
/// - `uncovered`: no deny rule guards it (only allow rules, or none), or
///   it resolved to no files on this host. `reason` says which.
///
/// A class that keeps some files but lost others to a hard-link collision
/// (`Warning::ObjectInTwoClasses`) never reads `enforce` (its excluded
/// inodes are guarded by nothing; `enforce` becomes `audit`), and its
/// `reason` names the excluded paths. Nor does one whose objects did not all
/// fit the kernel maps (`Warning::LeftOut`) or are left to another class
/// (`Warning::KeptByOtherClass`); excluded files that did not fit are
/// guarded, so they are only named in the `reason`.
pub fn object_coverage(p: &Policy, c: &CompiledPolicy) -> Vec<ObjectCoverage> {
    use trueroot_events::{Mode, ObjectState};
    use trueroot_policy::Action;

    let mut out: Vec<ObjectCoverage> = p
        .object_class
        .iter()
        .map(|class| {
            let denies: Vec<Mode> = p
                .rule
                .iter()
                // An untagged rule (issue #83) records untagged reads of its
                // decoys only.
                .filter(|r| {
                    r.object_class == class.id
                        && r.action == Action::Deny
                        && r.untagged_paths.is_empty()
                })
                .map(|r| r.mode)
                .collect();
            let cid = c.class_ids.iter().position(|id| *id == class.id);
            // An inode, a directory or a named file that does not exist yet.
            let resolved = cid.is_some_and(|i| {
                c.obj_class.iter().any(|&(_, x)| x as usize == i + 1)
                    || c.dir_class
                        .iter()
                        .any(|(_, d)| d.class_id as usize == i + 1)
                    // These need no file to exist on this host.
                    || c.any_dir.iter().any(|&(_, x)| x as usize == i + 1)
                    // A suffix row names no file.
                    || c.named.iter().any(|&(k, x)| {
                        k.dir.dev != trueroot_common::SUFFIX_DEV && x as usize == i + 1
                    })
            });
            // This class's paths whose inode a hard link also put in another
            // class: `compile` dropped them from both, so no rule guards them.
            let mut excluded: Vec<&Path> = c
                .warnings
                .iter()
                .filter_map(|w| match w {
                    Warning::ObjectInTwoClasses {
                        first, first_path, ..
                    } if *first == class.id => Some(first_path.as_path()),
                    Warning::ObjectInTwoClasses {
                        second,
                        second_path,
                        ..
                    } if *second == class.id => Some(second_path.as_path()),
                    _ => None,
                })
                .collect();
            excluded.sort_unstable();
            excluded.dedup();
            let left_out: Vec<&Warning> = c
                .warnings
                .iter()
                .filter(|w| left_out_of(w).is_some_and(|id| id == class.id))
                .collect();
            let unguarded = left_out
                .iter()
                .any(|w| !matches!(w, Warning::LeftOut { excluded: true, .. }));
            let (state, mut reason) = if !resolved {
                let why = if !excluded.is_empty() {
                    "all matching objects excluded: inode in two classes"
                } else if unguarded {
                    "the kernel maps hold none of its objects for it"
                } else {
                    "its paths match no files on this host"
                };
                (ObjectState::Uncovered, why.to_owned())
            } else {
                let (state, why) = if denies.contains(&Mode::Enforce) {
                    (ObjectState::Enforce, "enforce-mode deny rule")
                } else if !denies.is_empty() {
                    (ObjectState::Audit, "audit-mode deny rules only")
                } else {
                    (ObjectState::Uncovered, "no deny rule names this class")
                };
                // Some objects are guarded by nothing: the class as a whole
                // cannot claim `enforce` (P3), and says what it lost.
                let lost = !excluded.is_empty() || unguarded;
                let state = if lost && state == ObjectState::Enforce {
                    ObjectState::Audit
                } else {
                    state
                };
                if excluded.is_empty() {
                    (state, why.to_owned())
                } else {
                    let paths: Vec<String> =
                        excluded.iter().map(|p| p.display().to_string()).collect();
                    (
                        state,
                        format!(
                            "{why}; {} object(s) unguarded, excluded: inode in two classes ({})",
                            excluded.len(),
                            paths.join(", ")
                        ),
                    )
                }
            };
            for w in left_out {
                reason.push_str(&format!("; {w}"));
            }
            ObjectCoverage {
                class: class.id.clone(),
                state,
                reason,
            }
        })
        .collect();
    out.sort_by(|a, b| a.class.cmp(&b.class));
    out
}

/// The kernel hooks each class of `c` listens on, by class name, sorted by
/// name. A version 1 class (mask 0) listens on `file_open`; `file_write` and
/// `file_exec` are decided on the `file_open` hook. `exec_target` has its
/// own program (issue #86) and keeps its name.
pub fn class_hooks(c: &CompiledPolicy) -> Vec<(String, Vec<String>)> {
    const ON_OPEN: u32 = hook_bit::FILE_WRITE | hook_bit::FILE_EXEC;
    let mut out: Vec<(String, Vec<String>)> = c
        .class_hooks
        .iter()
        .filter_map(|&(cid, mask)| {
            let mask = match mask {
                0 => hook_bit::FILE_OPEN,
                m if m & ON_OPEN != 0 => (m & !ON_OPEN) | hook_bit::FILE_OPEN,
                m => m,
            };
            let hooks = hook_bit::NAMES
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, n)| (*n).to_owned())
                .collect();
            Some((c.class_name(cid)?.to_owned(), hooks))
        })
        .collect();
    out.sort();
    out
}

/// The loaded object's policy maps and `CONFIG`.
pub struct AyaBackend {
    sel: Array<MapData, u32>,
    config: Array<MapData, u64>,
    obj_class: [BpfHashMap<MapData, InodeKey, u32>; 2],
    dir_class: [BpfHashMap<MapData, InodeKey, DirClass>; 2],
    named: [BpfHashMap<MapData, NameKey, u32>; 2],
    any_dir: [BpfHashMap<MapData, NameKey, u32>; 2],
    rules: [BpfHashMap<MapData, u32, RuleSet>; 2],
    openers: [BpfHashMap<MapData, OpenerKey, u8>; 2],
    launch_cfg: [Array<MapData, LaunchCfg>; 2],
    launch_parents: [BpfHashMap<MapData, InodeKey, u8>; 2],
    launch_units: [BpfHashMap<MapData, UnitKey, u32>; 2],
    egress_rules: [Array<MapData, EgressRule>; 2],
    egress_sets: [Array<MapData, EgressSet>; 2],
    untagged_obj: [BpfHashMap<MapData, InodeKey, UntaggedEntry>; 2],
}

fn take(ebpf: &mut Ebpf, name: &'static str) -> io::Result<aya::maps::Map> {
    ebpf.take_map(name)
        .ok_or_else(|| io::Error::other(format!("map {name} missing from the loaded object")))
}

fn aya_err(name: &'static str) -> impl Fn(MapError) -> io::Error {
    move |e| io::Error::other(format!("map {name}: {e}"))
}

fn hash<K: aya::Pod, V: aya::Pod>(
    ebpf: &mut Ebpf,
    name: &'static str,
) -> io::Result<BpfHashMap<MapData, K, V>> {
    BpfHashMap::try_from(take(ebpf, name)?).map_err(aya_err(name))
}

fn array<V: aya::Pod>(ebpf: &mut Ebpf, name: &'static str) -> io::Result<Array<MapData, V>> {
    Array::try_from(take(ebpf, name)?).map_err(aya_err(name))
}

/// `remove` that treats a missing key as success.
fn removed(r: Result<(), MapError>) -> io::Result<()> {
    match r {
        Err(MapError::KeyNotFound) | Ok(()) => Ok(()),
        Err(MapError::SyscallError(s)) if s.io_error.raw_os_error() == Some(libc::ENOENT) => Ok(()),
        Err(e) => Err(io::Error::other(e.to_string())),
    }
}

fn clear_hash<K: aya::Pod, V: aya::Pod>(
    m: &mut BpfHashMap<MapData, K, V>,
    name: &'static str,
) -> io::Result<()> {
    let keys: Vec<K> = m
        .keys()
        .map(|k| k.map_err(aya_err(name)))
        .collect::<io::Result<_>>()?;
    for k in keys {
        removed(m.remove(&k))?;
    }
    Ok(())
}

impl AyaBackend {
    /// Takes `POLICY_SEL`, `CONFIG` and the per-set maps out of `ebpf`.
    pub fn take(ebpf: &mut Ebpf) -> io::Result<Self> {
        Ok(Self {
            sel: Array::try_from(take(ebpf, maps::POLICY_SEL)?)
                .map_err(aya_err(maps::POLICY_SEL))?,
            config: Array::try_from(take(ebpf, maps::CONFIG)?).map_err(aya_err(maps::CONFIG))?,
            obj_class: [
                hash(ebpf, maps::OBJ_CLASS_A)?,
                hash(ebpf, maps::OBJ_CLASS_B)?,
            ],
            dir_class: [
                hash(ebpf, maps::DIR_CLASS_A)?,
                hash(ebpf, maps::DIR_CLASS_B)?,
            ],
            named: [hash(ebpf, maps::NAMED_A)?, hash(ebpf, maps::NAMED_B)?],
            any_dir: [hash(ebpf, maps::ANY_DIR_A)?, hash(ebpf, maps::ANY_DIR_B)?],
            rules: [hash(ebpf, maps::RULES_A)?, hash(ebpf, maps::RULES_B)?],
            openers: [hash(ebpf, maps::OPENERS_A)?, hash(ebpf, maps::OPENERS_B)?],
            launch_cfg: [
                array(ebpf, maps::LAUNCH_CFG_A)?,
                array(ebpf, maps::LAUNCH_CFG_B)?,
            ],
            launch_parents: [
                hash(ebpf, maps::LAUNCH_PARENTS_A)?,
                hash(ebpf, maps::LAUNCH_PARENTS_B)?,
            ],
            launch_units: [
                hash(ebpf, maps::LAUNCH_UNITS_A)?,
                hash(ebpf, maps::LAUNCH_UNITS_B)?,
            ],
            egress_rules: [
                array(ebpf, maps::EGRESS_RULES_A)?,
                array(ebpf, maps::EGRESS_RULES_B)?,
            ],
            egress_sets: [
                array(ebpf, maps::EGRESS_SETS_A)?,
                array(ebpf, maps::EGRESS_SETS_B)?,
            ],
            untagged_obj: [
                hash(ebpf, maps::UNTAGGED_OBJ_A)?,
                hash(ebpf, maps::UNTAGGED_OBJ_B)?,
            ],
        })
    }
}

impl MapBackend for AyaBackend {
    fn insert(&mut self, set: u32, e: &Entry) -> io::Result<()> {
        let s = set as usize & 1;
        match e {
            Entry::ObjClass(k, c) => self.obj_class[s]
                .insert(k, c, 0)
                .map_err(aya_err("OBJ_CLASS")),
            Entry::DirClass(k, d) => self.dir_class[s]
                .insert(k, d, 0)
                .map_err(aya_err("DIR_CLASS")),
            Entry::Named(k, c) => self.named[s].insert(k, c, 0).map_err(aya_err("NAMED")),
            Entry::AnyDir(k, c) => self.any_dir[s].insert(k, c, 0).map_err(aya_err("ANY_DIR")),
            Entry::Rules(c, r) => self.rules[s].insert(c, r, 0).map_err(aya_err("RULES")),
            Entry::Opener(k) => self.openers[s]
                .insert(k, &1u8, 0)
                .map_err(aya_err("OPENERS")),
            Entry::LaunchCfg(cfg) => self.launch_cfg[s]
                .set(0, cfg, 0)
                .map_err(aya_err("LAUNCH_CFG")),
            Entry::LaunchParent(k) => self.launch_parents[s]
                .insert(k, &1u8, 0)
                .map_err(aya_err("LAUNCH_PARENTS")),
            Entry::LaunchUnit(k, i) => self.launch_units[s]
                .insert(k, i, 0)
                .map_err(aya_err("LAUNCH_UNITS")),
            Entry::EgressRule(i, r) => self.egress_rules[s]
                .set(*i, r, 0)
                .map_err(aya_err("EGRESS_RULES")),
            Entry::EgressSet(i, v) => self.egress_sets[s]
                .set(*i, v, 0)
                .map_err(aya_err("EGRESS_SETS")),
            Entry::UntaggedObj(k, u) => self.untagged_obj[s]
                .insert(k, u, 0)
                .map_err(aya_err("UNTAGGED_OBJ")),
        }
    }

    fn delete(&mut self, set: u32, e: &Entry) -> io::Result<()> {
        let s = set as usize & 1;
        match e {
            Entry::ObjClass(k, _) => removed(self.obj_class[s].remove(k)),
            Entry::DirClass(k, _) => removed(self.dir_class[s].remove(k)),
            Entry::Named(k, _) => removed(self.named[s].remove(k)),
            Entry::AnyDir(k, _) => removed(self.any_dir[s].remove(k)),
            Entry::Rules(c, _) => removed(self.rules[s].remove(c)),
            Entry::Opener(k) => removed(self.openers[s].remove(k)),
            Entry::LaunchCfg(_) => self.clear(set, PolicyMap::LaunchCfg),
            Entry::LaunchParent(k) => removed(self.launch_parents[s].remove(k)),
            Entry::LaunchUnit(k, _) => removed(self.launch_units[s].remove(k)),
            Entry::EgressRule(i, _) => self.egress_rules[s]
                .set(*i, &EMPTY_RULE, 0)
                .map_err(aya_err("EGRESS_RULES")),
            Entry::EgressSet(i, _) => self.egress_sets[s]
                .set(*i, &EMPTY_SET, 0)
                .map_err(aya_err("EGRESS_SETS")),
            Entry::UntaggedObj(k, _) => removed(self.untagged_obj[s].remove(k)),
        }
    }

    fn clear(&mut self, set: u32, map: PolicyMap) -> io::Result<()> {
        let s = set as usize & 1;
        match map {
            PolicyMap::ObjClass => clear_hash(&mut self.obj_class[s], "OBJ_CLASS"),
            PolicyMap::DirClass => clear_hash(&mut self.dir_class[s], "DIR_CLASS"),
            PolicyMap::Named => clear_hash(&mut self.named[s], "NAMED"),
            PolicyMap::AnyDir => clear_hash(&mut self.any_dir[s], "ANY_DIR"),
            PolicyMap::Rules => clear_hash(&mut self.rules[s], "RULES"),
            PolicyMap::Openers => clear_hash(&mut self.openers[s], "OPENERS"),
            PolicyMap::LaunchCfg => self.launch_cfg[s]
                .set(0, &LaunchCfg::default(), 0)
                .map_err(aya_err("LAUNCH_CFG")),
            PolicyMap::LaunchParents => clear_hash(&mut self.launch_parents[s], "LAUNCH_PARENTS"),
            PolicyMap::LaunchUnits => clear_hash(&mut self.launch_units[s], "LAUNCH_UNITS"),
            PolicyMap::EgressRules => (0..EGRESS_RULES_MAX as u32).try_for_each(|i| {
                self.egress_rules[s]
                    .set(i, &EMPTY_RULE, 0)
                    .map_err(aya_err("EGRESS_RULES"))
            }),
            PolicyMap::EgressSets => (0..EGRESS_SETS_MAX as u32).try_for_each(|i| {
                self.egress_sets[s]
                    .set(i, &EMPTY_SET, 0)
                    .map_err(aya_err("EGRESS_SETS"))
            }),
            PolicyMap::UntaggedObj => clear_hash(&mut self.untagged_obj[s], "UNTAGGED_OBJ"),
        }
    }

    fn read_sel(&self) -> io::Result<u32> {
        self.sel.get(&0, 0).map_err(aya_err(maps::POLICY_SEL))
    }

    fn write_sel(&mut self, sel: u32) -> io::Result<()> {
        self.sel.set(0, &sel, 0).map_err(aya_err(maps::POLICY_SEL))
    }

    fn read_config(&self, idx: u32) -> io::Result<u64> {
        self.config.get(&idx, 0).map_err(aya_err(maps::CONFIG))
    }

    fn write_config(&mut self, idx: u32, v: u64) -> io::Result<()> {
        self.config.set(idx, &v, 0).map_err(aya_err(maps::CONFIG))
    }
}

/// One policy set in [`MemBackend`].
#[derive(Clone, Debug, Default)]
pub struct MemSet {
    pub obj_class: BTreeMap<InodeKey, u32>,
    pub dir_class: BTreeMap<InodeKey, DirClass>,
    pub named: BTreeMap<NameKey, u32>,
    pub any_dir: BTreeMap<NameKey, u32>,
    pub rules: BTreeMap<u32, RuleSet>,
    pub openers: Vec<OpenerKey>,
    pub launch_cfg: LaunchCfg,
    pub launch_parents: BTreeSet<InodeKey>,
    pub launch_units: BTreeMap<UnitKey, u32>,
    /// W4: the used slots of `EGRESS_RULES_*`; an absent slot is empty.
    pub egress_rules: BTreeMap<u32, EgressRule>,
    /// W4: the used slots of `EGRESS_SETS_*`.
    pub egress_sets: BTreeMap<u32, EgressSet>,
    /// Issue #83 (B2): `UNTAGGED_OBJ_*`.
    pub untagged_obj: BTreeMap<InodeKey, UntaggedEntry>,
}

/// In-memory [`MapBackend`] for tests.
#[derive(Clone, Debug, Default)]
pub struct MemBackend {
    pub sets: [MemSet; 2],
    pub sel: u32,
    pub config: [u64; config_idx::LEN as usize],
    /// How many times `write_sel` ran.
    pub sel_writes: u32,
    /// Fail the n-th `insert` (1-based) with an I/O error.
    pub fail_on_insert: Option<u32>,
    pub inserts: u32,
    /// Entries each map of a set holds at most (a kernel map's
    /// `max_entries`); an insert of a new key beyond it fails.
    pub capacity: Option<usize>,
}

impl MapBackend for MemBackend {
    fn insert(&mut self, set: u32, e: &Entry) -> io::Result<()> {
        self.inserts += 1;
        if self.fail_on_insert == Some(self.inserts) {
            return Err(io::Error::other("injected insert failure"));
        }
        let s = &mut self.sets[set as usize];
        let (len, new) = match e {
            Entry::ObjClass(k, _) => (s.obj_class.len(), !s.obj_class.contains_key(k)),
            Entry::DirClass(k, _) => (s.dir_class.len(), !s.dir_class.contains_key(k)),
            Entry::Named(k, _) => (s.named.len(), !s.named.contains_key(k)),
            Entry::AnyDir(k, _) => (s.any_dir.len(), !s.any_dir.contains_key(k)),
            Entry::Rules(c, _) => (s.rules.len(), !s.rules.contains_key(c)),
            Entry::Opener(k) => (s.openers.len(), !s.openers.contains(k)),
            Entry::LaunchCfg(_) => (0, false),
            Entry::LaunchParent(k) => (s.launch_parents.len(), !s.launch_parents.contains(k)),
            Entry::LaunchUnit(k, _) => (s.launch_units.len(), !s.launch_units.contains_key(k)),
            Entry::UntaggedObj(k, _) => (s.untagged_obj.len(), !s.untagged_obj.contains_key(k)),
            // Arrays: every slot exists; one past the end is refused below.
            Entry::EgressRule(..) | Entry::EgressSet(..) => (0, false),
        };
        let past_end = match e {
            Entry::EgressRule(i, _) => *i as usize >= EGRESS_RULES_MAX,
            Entry::EgressSet(i, _) => *i as usize >= EGRESS_SETS_MAX,
            _ => false,
        };
        if past_end {
            return Err(io::Error::other("array index out of range (E2BIG)"));
        }
        if new && self.capacity.is_some_and(|cap| len >= cap) {
            return Err(io::Error::other("map full (E2BIG)"));
        }
        match *e {
            Entry::ObjClass(k, c) => {
                s.obj_class.insert(k, c);
            }
            Entry::DirClass(k, d) => {
                s.dir_class.insert(k, d);
            }
            Entry::Named(k, c) => {
                s.named.insert(k, c);
            }
            Entry::AnyDir(k, c) => {
                s.any_dir.insert(k, c);
            }
            Entry::Rules(c, r) => {
                s.rules.insert(c, r);
            }
            Entry::Opener(k) => {
                if !s.openers.contains(&k) {
                    s.openers.push(k);
                }
            }
            Entry::LaunchCfg(cfg) => s.launch_cfg = cfg,
            Entry::LaunchParent(k) => {
                s.launch_parents.insert(k);
            }
            Entry::LaunchUnit(k, i) => {
                s.launch_units.insert(k, i);
            }
            Entry::EgressRule(i, r) => {
                s.egress_rules.insert(i, r);
            }
            Entry::EgressSet(i, v) => {
                s.egress_sets.insert(i, v);
            }
            Entry::UntaggedObj(k, u) => {
                s.untagged_obj.insert(k, u);
            }
        }
        Ok(())
    }

    fn delete(&mut self, set: u32, e: &Entry) -> io::Result<()> {
        let s = &mut self.sets[set as usize];
        match e {
            Entry::ObjClass(k, _) => {
                s.obj_class.remove(k);
            }
            Entry::DirClass(k, _) => {
                s.dir_class.remove(k);
            }
            Entry::Named(k, _) => {
                s.named.remove(k);
            }
            Entry::AnyDir(k, _) => {
                s.any_dir.remove(k);
            }
            Entry::Rules(c, _) => {
                s.rules.remove(c);
            }
            Entry::Opener(k) => s.openers.retain(|o| o != k),
            Entry::LaunchCfg(_) => s.launch_cfg = LaunchCfg::default(),
            Entry::LaunchParent(k) => {
                s.launch_parents.remove(k);
            }
            Entry::LaunchUnit(k, _) => {
                s.launch_units.remove(k);
            }
            Entry::EgressRule(i, _) => {
                s.egress_rules.remove(i);
            }
            Entry::UntaggedObj(k, _) => {
                s.untagged_obj.remove(k);
            }
            Entry::EgressSet(i, _) => {
                s.egress_sets.remove(i);
            }
        }
        Ok(())
    }

    fn clear(&mut self, set: u32, map: PolicyMap) -> io::Result<()> {
        let s = &mut self.sets[set as usize];
        match map {
            PolicyMap::ObjClass => s.obj_class.clear(),
            PolicyMap::DirClass => s.dir_class.clear(),
            PolicyMap::Named => s.named.clear(),
            PolicyMap::AnyDir => s.any_dir.clear(),
            PolicyMap::Rules => s.rules.clear(),
            PolicyMap::Openers => s.openers.clear(),
            PolicyMap::LaunchCfg => s.launch_cfg = LaunchCfg::default(),
            PolicyMap::LaunchParents => s.launch_parents.clear(),
            PolicyMap::LaunchUnits => s.launch_units.clear(),
            PolicyMap::EgressRules => s.egress_rules.clear(),
            PolicyMap::EgressSets => s.egress_sets.clear(),
            PolicyMap::UntaggedObj => s.untagged_obj.clear(),
        }
        Ok(())
    }

    fn read_sel(&self) -> io::Result<u32> {
        Ok(self.sel)
    }

    fn write_sel(&mut self, sel: u32) -> io::Result<()> {
        self.sel_writes += 1;
        self.sel = sel;
        Ok(())
    }

    fn read_config(&self, idx: u32) -> io::Result<u64> {
        Ok(self.config[idx as usize])
    }

    fn write_config(&mut self, idx: u32, v: u64) -> io::Result<()> {
        self.config[idx as usize] = v;
        Ok(())
    }
}

/// Rule, class and object names of one policy generation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GenNames {
    /// By 0-based `rule_idx`.
    pub rule_ids: Vec<String>,
    /// By 1-based class id (`class_ids[id - 1]`).
    pub class_ids: Vec<String>,
    /// Full path of each object inode, where compile knew one, and of each
    /// directory a class names or a named entry is in.
    pub paths: BTreeMap<InodeKey, String>,
    /// `CompiledLaunch.units`: a launch-guard record's `unit_idx` names one.
    pub units: Vec<String>,
    /// W4: `CompiledEgress.rule_ids`, by the net record's `rule_idx`.
    pub egress_rule_ids: Vec<String>,
}

impl GenNames {
    pub fn from_compiled(c: &CompiledPolicy) -> Self {
        Self {
            rule_ids: c.rule_ids.clone(),
            class_ids: c.class_ids.clone(),
            paths: c
                .dir_paths
                .iter()
                .chain(&c.obj_paths)
                .chain(&c.untagged_paths)
                .map(|(k, p)| (*k, p.to_string_lossy().into_owned()))
                // A launch-guard record names its allowlisted parent.
                .chain(c.launch.iter().flat_map(|l| {
                    l.parents
                        .iter()
                        .map(|(p, k)| (*k, p.to_string_lossy().into_owned()))
                }))
                .collect(),
            units: c.launch.iter().flat_map(|l| l.units.clone()).collect(),
            egress_rule_ids: c.egress.rule_ids.clone(),
        }
    }

    /// The id of egress rule `rule_idx` of this generation.
    pub fn egress_rule(&self, rule_idx: u32) -> Option<&str> {
        self.egress_rule_ids
            .get(rule_idx as usize)
            .map(String::as_str)
    }

    pub fn rule(&self, rule_idx: u32) -> Option<&str> {
        self.rule_ids.get(rule_idx as usize).map(String::as_str)
    }

    pub fn class(&self, class_id: u32) -> Option<&str> {
        if class_id == CLASS_UNPLACED {
            return Some(UNPLACED_CLASS);
        }
        let i = class_id.checked_sub(1)? as usize;
        self.class_ids.get(i).map(String::as_str)
    }
}

/// How many generations [`PolicyNames`] keeps: records still in the ring
/// or the pipeline queue after a swap decode with the names they were
/// decided under.
pub const NAME_GENERATIONS: usize = 8;

/// Generation -> names, shared by the policy loader (writer) and the
/// pipeline thread (reader). `RawPolicyMatch.policy_gen` picks the entry,
/// so `rule_idx`/`class_id` are always read against the policy the kernel
/// walked, even across a swap.
#[derive(Clone, Debug, Default)]
pub struct PolicyNames(Arc<RwLock<VecDeque<GenEntry>>>);

type GenEntry = (u64, Arc<GenNames>);

impl PolicyNames {
    pub fn publish(&self, generation: u64, names: GenNames) {
        let mut q = self.0.write().unwrap_or_else(PoisonError::into_inner);
        q.retain(|(g, _)| *g != generation);
        q.push_back((generation, Arc::new(names)));
        while q.len() > NAME_GENERATIONS {
            q.pop_front();
        }
    }

    pub fn get(&self, generation: u64) -> Option<Arc<GenNames>> {
        let q = self.0.read().unwrap_or_else(PoisonError::into_inner);
        q.iter()
            .rev()
            .find(|(g, _)| *g == generation)
            .map(|(_, n)| n.clone())
    }
}

/// The shipped default policy (`assets/policy.toml`).
pub const SHIPPED: &str = include_str!("../assets/policy.toml");

/// `state_dir/policy`: `active.toml` (the policy in force) and
/// `pending.toml` (written by `trueroot policy apply`).
pub fn policy_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("policy")
}

/// Why [`compile_source`] failed.
#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error("cannot read this host's users or mount table: {0}")]
    Host(io::Error),
}

/// Parse, check and compile `src` against this host's filesystem, with one
/// fresh [`FsResolver`] (one mount-table read) per compile.
pub fn compile_source(src: &str, s: &SelfPaths) -> Result<(Policy, CompiledPolicy), SourceError> {
    let policy = trueroot_policy::parse(src)?;
    let resolver = FsResolver::system().map_err(SourceError::Host)?;
    let compiled = trueroot_policy::compile_with(&policy, &resolver, s)?;
    Ok((policy, compiled))
}

/// The tracefs files that define kprobe and uprobe events (`dynamic_events`
/// takes the same definitions). A probe event reads kernel or user memory
/// wherever it is placed, including in the daemon. tracefs keeps its
/// inodes for the life of the kernel (one superblock, pinned by the
/// kernel's own mount), so the keys hold across a remount, and the
/// `/sys/kernel/debug/tracing` automount is the same inode.
const TRACEFS_PROBE_FILES: [&str; 3] = [
    "/sys/kernel/tracing/kprobe_events",
    "/sys/kernel/tracing/uprobe_events",
    "/sys/kernel/tracing/dynamic_events",
];

/// The daemon's systemd unit and its slice, each where it is `installed`.
/// Neither their drop-ins nor the watchdog's units.
pub fn unit_files(installed: impl Fn(&Path) -> bool) -> Vec<PathBuf> {
    ["trueroot.service", "trueroot.slice"]
        .iter()
        .filter_map(|unit| {
            [
                "/etc/systemd/system",
                "/usr/lib/systemd/system",
                "/lib/systemd/system",
            ]
            .iter()
            .map(|dir| Path::new(dir).join(unit))
            .find(|p| installed(p))
        })
        .collect()
}

/// trueroot's own files, which the daemon adds to every policy as the
/// `trueroot.self` class (W1 Task 11): the pin root, the state and run
/// directories and the event feeds as trees (one that does not exist when
/// the policy is compiled is left out); the config file, the catalogue, this
/// executable and the tracefs probe-event files ([`TRACEFS_PROBE_FILES`]) one
/// by one. The compile adds the systemd unit and slice ([`unit_files`]).
pub fn self_paths(cfg: &crate::config::Config, config_path: &Path) -> SelfPaths {
    let mut files = vec![
        config_path.to_path_buf(),
        PathBuf::from(crate::catalogue::DEFAULT_PATH),
    ];
    let exe = trueroot_common::fsid::read_proc_link("self/exe").ok();
    files.extend(exe.clone());
    files.extend(TRACEFS_PROBE_FILES.iter().map(PathBuf::from));
    SelfPaths {
        dirs: [
            Path::new(crate::loader::PIN_ROOT),
            &cfg.state_dir,
            &cfg.run_dir,
            &cfg.ecs_dir,
        ]
        .into_iter()
        .chain(cfg.forward_dir.as_deref())
        .map(PathBuf::from)
        .collect(),
        files,
        exe,
    }
}

/// The class that `w` says is not guarded as the policy file has it, because
/// something did not fit the kernel maps, stays in another class or did not
/// answer.
fn left_out_of(w: &Warning) -> Option<&str> {
    match w {
        Warning::LeftOut { class, .. }
        | Warning::NameNotGuarded { class, .. }
        | Warning::NotRead { class, .. }
        | Warning::KeptByOtherClass { class, .. } => Some(class),
        _ => None,
    }
}

/// Whether an inode of `c` that two classes of `p` reached cost one of them
/// with a deny rule its hold on it, so that a deny is silently not applied.
fn deny_collision(p: &Policy, c: &CompiledPolicy) -> bool {
    use trueroot_policy::Action;
    let denies = |class: &str| {
        p.rule
            .iter()
            .any(|r| r.object_class == class && r.action == Action::Deny)
    };
    c.warnings.iter().any(|w| {
        matches!(w, Warning::ObjectInTwoClasses { first, second, .. }
            if denies(first) || denies(second))
            || matches!(w, Warning::KeptByOtherClass { class, .. } if denies(class))
    })
}

/// Why a policy is loaded.
#[derive(Clone, Copy, PartialEq, Eq)]
enum When {
    /// The daemon starts, and is not ready before.
    First,
    Asked,
    /// [`PolicyRuntime::retry`].
    Again,
}

/// The daemon's policy state: the maps, the names table the pipeline reads,
/// and what `status.json` reports.
pub struct PolicyRuntime<B: MapBackend> {
    maps: PolicyMaps<B>,
    names: PolicyNames,
    status: Arc<Mutex<PolicyStatus>>,
    /// Coverage of the policy in force; replaced by each successful apply.
    coverage: Vec<ObjectCoverage>,
    /// The hooks each class of the policy in force listens on.
    class_hooks: Vec<(String, Vec<String>)>,
    /// The rule signatures of the policy in force (`PolicyStatus::watched`).
    watched: Vec<String>,
    /// The `[launch_guard]` mode of the policy in force.
    launch_mode: Option<u32>,
    /// Whether the policy in force has a deny-class collision.
    collision: bool,
    /// Decoys of the policy in force (issue #83).
    untagged_entries: u64,
    /// Compiled into every policy as the `trueroot.self` class.
    self_paths: SelfPaths,
    /// Looks up what a policy names.
    files: HostFiles,
    /// Why the policy asked for last ([`PENDING`]) was refused.
    refused: Option<String>,
    /// The host's DNS name hash key (`DNS_HASH_KEY[0]`); all zero when it
    /// could not be read or set.
    key: DnsHashKey,
    dir: PathBuf,
}

impl<B: MapBackend> PolicyRuntime<B> {
    /// `key` is what lowers the egress rules' names for the kernel; pass
    /// an all-zero key when it is unknown (egress rules are then not
    /// applied, and `last_error` says so).
    pub fn new(backend: B, names: PolicyNames, state_dir: &Path, key: DnsHashKey) -> Self {
        let generation = backend.read_config(config_idx::POLICY_GEN).unwrap_or(0);
        Self {
            maps: PolicyMaps::new(backend),
            names,
            status: Arc::new(Mutex::new(PolicyStatus {
                generation,
                last_error: None,
                rejected: None,
                objects: Vec::new(),
                class_hooks: Vec::new(),
                watched: Vec::new(),
                launch_mode: None,
                collision: false,
                untagged_entries: 0,
                unanswered: Vec::new(),
            })),
            coverage: Vec::new(),
            class_hooks: Vec::new(),
            watched: Vec::new(),
            launch_mode: None,
            collision: false,
            untagged_entries: 0,
            self_paths: SelfPaths::default(),
            files: HostFiles::new(|| false),
            refused: None,
            key,
            dir: policy_dir(state_dir),
        }
    }

    /// Compiles every policy from now on with `s` as the `trueroot.self`
    /// class ([`self_paths`]).
    pub fn with_self_paths(mut self, s: SelfPaths) -> Self {
        self.self_paths = s;
        self
    }

    /// Waits for no file once `stop` says that the daemon has to stop.
    pub fn stopping(mut self, stop: fn() -> bool) -> Self {
        self.files = HostFiles::new(stop);
        self
    }

    /// The maps, as last written.
    pub fn backend(&self) -> &B {
        self.maps.backend()
    }

    /// What the main loop copies into `status.policy`.
    pub fn status(&self) -> Arc<Mutex<PolicyStatus>> {
        self.status.clone()
    }

    /// Per-class coverage of the policy in force: the latest successful
    /// apply (or `start`). A rejected apply leaves it unchanged; empty until
    /// a policy has applied. The daemon hands it to the coverage tracker
    /// through `status().policy.objects` (see `coverage::snapshot_from_status`).
    pub fn object_coverage(&self) -> &[ObjectCoverage] {
        &self.coverage
    }

    fn set_status(&self, f: impl FnOnce(&mut PolicyStatus)) {
        f(&mut self.status.lock().unwrap_or_else(PoisonError::into_inner));
    }

    /// The policy asked for is not in force, because of `error`.
    fn reject(&self, error: String) {
        self.set_status(|s| {
            s.last_error = Some(error);
            s.rejected = Some(true);
        });
    }

    /// Compile and apply `src`; on success publish its names and clear
    /// `last_error`, unless that is about the policy asked for last and this is
    /// not that one; on failure record it there. Returns the generation.
    fn load(&mut self, src: &str, origin: &Path, when: When) -> Result<u64, String> {
        let mut collisions: Vec<String> = Vec::new();
        let mut left_out: Vec<String> = Vec::new();
        let mut unanswered: Vec<String> = Vec::new();
        let mut egress_skipped = false;
        let mut no_answer = false;
        let key = self.key;
        let source = Source {
            text: src.to_owned(),
            own: self.self_paths.clone(),
            dir: self.dir.clone(),
            first: when == When::First,
        };
        let result = trueroot_policy::parse(src)
            .map_err(|e| Failed::Invalid(e.to_string()))
            .and_then(|p| Ok((p, self.files.compile(source)?)))
            .map_err(|e| {
                no_answer = matches!(e, Failed::NoAnswer(_));
                format!("{}: {}", origin.display(), e.why())
            })
            .and_then(|(p, Compiled { policy, watched })| {
                let mut c = policy;
                // `compile` has no key; the egress rules are lowered here.
                // Without a key the file rules still apply (egress is
                // audit-only; losing the file rules to it is worse).
                match trueroot_policy::compile_egress(&p, &key) {
                    Ok(e) => c.egress = e,
                    Err(PolicyError::EgressHashKeyUnset) => {
                        log::error!("policy {}: {EGRESS_KEY_UNSET}", origin.display());
                        egress_skipped = true;
                    }
                    Err(e) => return Err(format!("{}: {e}", origin.display())),
                }
                for w in &c.warnings {
                    if matches!(w, Warning::ObjectInTwoClasses { .. }) {
                        // Someone linked one inode into two classes; both
                        // classes lose it. Surfaced in `last_error` too.
                        log::error!("policy {}: {w}", origin.display());
                        collisions.push(w.to_string());
                    } else {
                        log::warn!("policy {}: {w}", origin.display());
                        if left_out_of(w).is_some()
                            || matches!(w, Warning::UntaggedPathSkipped { .. })
                        {
                            left_out.push(w.to_string());
                        }
                    }
                    if let Warning::NotRead { path, .. } = w {
                        unanswered.push(path.display().to_string());
                    }
                }
                unanswered.sort();
                unanswered.dedup();
                // Publish names before the flip: the first record decided
                // under the new generation must find them.
                let next = self
                    .maps
                    .backend()
                    .read_config(config_idx::POLICY_GEN)
                    .unwrap_or(0)
                    .wrapping_add(1)
                    .max(1);
                self.names.publish(next, GenNames::from_compiled(&c));
                let g = self
                    .maps
                    .apply(&c)
                    .map_err(|e| format!("{}: {e}", origin.display()))?;
                match watched {
                    Ok(list) => list.keep(&self.dir),
                    Err(e) => crate::watched::done(&self.dir, Err(io::Error::other(e))),
                }
                let coverage = object_coverage(&p, &c);
                log::info!(
                    "policy {} applied: generation {g}, coverage {coverage:?}",
                    origin.display()
                );
                self.coverage = coverage;
                self.class_hooks = class_hooks(&c);
                self.watched = crate::replay::watch_signatures(&p)
                    .into_iter()
                    .map(|(_, signature)| signature)
                    .collect();
                self.watched.sort();
                self.watched.dedup();
                self.launch_mode = c.launch.as_ref().map(|l| l.cfg.mode);
                self.collision = deny_collision(&p, &c);
                self.untagged_entries = c.untagged_obj.len() as u64;
                Ok(g)
            });
        match &result {
            // The lock is taken after the apply, never across it; the
            // generation and its objects change together for the coverage
            // event.
            Ok(g) => self.set_status(|s| {
                s.generation = *g;
                s.objects.clone_from(&self.coverage);
                s.class_hooks.clone_from(&self.class_hooks);
                s.watched.clone_from(&self.watched);
                s.launch_mode = self.launch_mode;
                s.collision = self.collision;
                s.untagged_entries = self.untagged_entries;
                s.unanswered = unanswered;
                // An applied policy that excluded colliding inodes, or left
                // out its egress rules, a decoy or what did not fit, is
                // still reported, so the loss of protection is not silent.
                let mut lost = Vec::new();
                if !collisions.is_empty() {
                    lost.push(format!("{EXCLUDED}{}", collisions.join("; ")));
                }
                if !left_out.is_empty() {
                    lost.push(format!("{LEFT_OUT}{}", left_out.join("; ")));
                }
                if egress_skipped {
                    lost.push(EGRESS_KEY_UNSET.to_owned());
                }
                s.last_error = (!lost.is_empty())
                    .then(|| format!("{}: {}", origin.display(), lost.join("; ")));
                s.rejected = Some(false);
                // This is the one before it, loaded again.
                if self.refused.is_some() {
                    s.last_error.clone_from(&self.refused);
                    s.rejected = Some(true);
                }
            }),
            // What it had is this policy, and the status says what it lacks.
            Err(e) if no_answer && when == When::Again => {
                log::warn!("policy not applied again; the kernel keeps what it had: {e}");
            }
            Err(e) => {
                log::error!("policy not applied; the kernel keeps what it had: {e}");
                self.reject(e.clone());
            }
        }
        result
    }

    /// At daemon start: `active.toml`, else the shipped policy.
    ///
    /// If that fails to compile (for example a btrfs opener on an enforce
    /// rule), the maps keep whatever they hold: after a daemon
    /// restart the pinned maps still carry the previous policy; after a
    /// reboot they are empty, so no policy is in force (fail open) until a
    /// `policy apply` succeeds. Either way the error is in
    /// `policy.last_error`. The shipped policy is not substituted for a
    /// broken `active.toml`: that would silently drop the operator's rules.
    pub fn start(&mut self) {
        self.load_active(When::Asked);
    }

    /// Applies the policy in force again if some of what it names had no answer
    /// and may have one now.
    pub fn retry(&mut self) {
        if self.files.again() {
            log::info!("policy: looking again at what did not answer in time");
            self.load_active(When::Again);
        }
    }

    fn load_active(&mut self, when: When) {
        let active = self.dir.join(ACTIVE);
        match fs::read_to_string(&active) {
            Ok(src) => {
                let _ = self.load(&src, &active, when);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                log::info!("{} not found; using the shipped policy", active.display());
                let _ = self.load(SHIPPED, Path::new("<shipped policy.toml>"), when);
            }
            Err(e) => {
                let msg = format!("reading {}: {e}", active.display());
                log::error!("policy not loaded: {msg}");
                self.reject(msg);
            }
        }
    }

    /// [`Self::start`] with `beat` called meanwhile: what an earlier daemon
    /// left in force stays so while this one compiles. That is over within
    /// [`START_MAX`] whatever a user holds up, but not where no helper can run;
    /// so the log says that it is still loading.
    pub fn start_beating(&mut self, beat: impl Fn() + Send) {
        let report = |since: Duration| {
            log::error!(
                "the first policy load has not ended after {} s; until it does, only what an \
                 earlier daemon left in force is enforced, and the daemon does not get ready",
                since.as_secs()
            );
        };
        heartbeat::beating(
            heartbeat::INTERVAL,
            beat,
            heartbeat::LOAD_OVERDUE,
            report,
            || self.load_active(When::First),
        );
    }

    /// On SIGHUP: apply `pending.toml` if present. Success renames it to
    /// `active.toml`; failure renames it to `rejected.toml` and keeps
    /// `active.toml`. `status` is updated before the rename, so a status
    /// write that starts after `pending.toml` disappears carries the result
    /// (`trueroot policy apply` relies on this). Another `pending.toml` that
    /// comes meanwhile stays for the SIGHUP that comes with it.
    pub fn reload_pending(&mut self) {
        let pending = self.dir.join(PENDING);
        let mut src = String::new();
        let read = fs::File::open(&pending).and_then(|mut file| {
            file.read_to_string(&mut src)?;
            Ok(file)
        });
        let file = match read {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return,
            Err(e) => {
                let msg = format!("reading {}: {e}", pending.display());
                log::error!("policy not applied: {msg}");
                self.reject(msg.clone());
                self.refused = Some(msg);
                return;
            }
        };
        let again = self.files.take_again();
        self.refused = None;
        self.refused = self.load(&src, &pending, When::Asked).err();
        let to = if self.refused.is_none() {
            ACTIVE
        } else {
            self.files.put_back(again);
            REJECTED
        };
        let id = |m: fs::Metadata| (m.dev(), m.ino());
        let loaded = file.metadata().map(id).ok();
        if fs::metadata(&pending).map(id).ok() != loaded {
            if let Err(e) = secure::write_atomic(&self.dir.join(to), src.as_bytes()) {
                log::error!("writing {to}: {e}");
            }
        } else if let Err(e) = fs::rename(&pending, self.dir.join(to)) {
            log::error!("renaming {} to {to}: {e}", pending.display());
            let _ = fs::remove_file(&pending);
        }
    }
}

/// `policy.last_error` of a policy applied without its egress rules.
const EGRESS_KEY_UNSET: &str = "egress rules not applied: the DNS name hash key is not set";
/// The same of one applied without some objects, which follow.
const EXCLUDED: &str = "applied with excluded objects: ";
/// The same of one whose objects do not all fit the kernel maps.
const LEFT_OUT: &str = "applied with objects left out: ";

/// `policy.last_error` of a daemon without `policy.rejected`: the policy is in
/// force, but not all of it. The file it came from is before the first `: `.
pub(crate) fn says_in_force(last_error: &str) -> bool {
    last_error.split_once(": ").is_some_and(|(_, e)| {
        [EXCLUDED, LEFT_OUT, EGRESS_KEY_UNSET]
            .iter()
            .any(|part| e.starts_with(part))
    })
}

pub const ACTIVE: &str = "active.toml";
pub const PENDING: &str = "pending.toml";
pub const REJECTED: &str = "rejected.toml";

/// The canary object of the shipped policy. The daemon creates it (mode
/// 0644, empty) so the trivial audit rule always has an object.
pub fn ensure_canary(state_dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let path = state_dir.join("canary");
    let f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)?;
    f.set_permissions(fs::Permissions::from_mode(0o644))
}
