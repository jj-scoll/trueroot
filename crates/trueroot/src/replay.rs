//! `trueroot plan`: replay of recorded `policy_match` events against a
//! candidate policy, with the reference evaluator.
//!
//! What a stored record gives the evaluator, and what it does not:
//! - the lineage tags, one hook, the object's inode key and the name are
//!   recorded;
//! - the opener's key is recorded by daemons that write `lineage.opener`.
//!   Without it the replay evaluates as "not an exception" and says so;
//! - `file.path` is a full path only when the recording policy knew the
//!   object's or its directory's path. A bare name cannot be placed in a
//!   candidate that keys the file some other way: that record is
//!   **unresolved**, never "no match";
//! - a record names one hook. A write or exec open the recording policy
//!   reported as `file_open`, and the second name of a link or rename, are
//!   not in it;
//! - only matches are recorded. An open no rule of the policy then in force
//!   matched left nothing to replay ([`evidence`] reports what the stored
//!   coverage events say about that).

use std::collections::{BTreeMap, HashMap};

use jiff::Timestamp;
use serde::Serialize;
use sha2::{Digest, Sha256};
use trueroot_common::{
    CLASS_EXCLUDED, DIR_WALK_DEPTH, DirClass, InodeKey, MAX_RULES_PER_CLASS, NameKey,
    UntaggedEntry, hook_bit,
};
use trueroot_events::{Effective, Event, EventId, Mode, Tag, Tamper, TamperRecord};
use trueroot_policy::{
    ACTION_DENY, Action, CompiledPolicy, Decision, MODE_ENFORCE, Policy, SELF_CLASS,
    UNPLACED_CLASS, class_in_any_dir, evaluate_name, evaluate_untagged, expand_web,
};

use crate::loader::policy_hook_of;

/// The key the replay evaluates with when the opener was not recorded: it is
/// in no opener set.
const NO_OPENER: InodeKey = InodeKey { dev: 0, ino: 0 };

/// One stored `policy_match`, reduced to what the replay reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recorded {
    pub id: EventId,
    pub at: Timestamp,
    pub tags: Vec<Tag>,
    /// The [`hook_bit`] of `lineage.hook`; `file_open` when the event
    /// predates the field.
    pub hook: u32,
    /// `None` for a name that had no inode.
    pub object: Option<InodeKey>,
    pub path: String,
    /// `lineage.object_class`.
    pub class: Option<String>,
    pub executable: String,
    pub opener: Option<InodeKey>,
    /// The kernel found the opener's exception void ([`Opener::foreign_code`]).
    ///
    /// [`Opener::foreign_code`]: trueroot_events::Opener::foreign_code
    pub opener_void: bool,
    pub effective: Option<Effective>,
}

/// Why a stored `policy_match` is not replayed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Skip {
    /// The daemon could not decode the kernel record (`decode problem: ...`).
    DecodeProblem,
    /// On the built-in `trueroot.self` class, which no policy file defines.
    SelfClass,
    /// On the built-in `trueroot.unplaced` class: a file whose path is not
    /// known, so no class of the candidate can be tried on it.
    Unplaced,
    /// No tags, no file or an unknown hook name.
    Unreadable,
}

fn key_of(device: Option<&str>, inode: Option<&str>) -> Option<InodeKey> {
    let key = InodeKey {
        dev: device?.parse().ok()?,
        ino: inode?.parse().ok()?,
    };
    (key != NO_OPENER).then_some(key)
}

impl Recorded {
    pub fn from_event(e: &Event) -> Result<Self, Skip> {
        let l = e.lineage.as_ref().ok_or(Skip::Unreadable)?;
        if l.reason
            .as_deref()
            .is_some_and(|r| r.starts_with("decode problem:"))
        {
            return Err(Skip::DecodeProblem);
        }
        if l.object_class.as_deref() == Some(SELF_CLASS) {
            return Err(Skip::SelfClass);
        }
        if l.object_class.as_deref() == Some(UNPLACED_CLASS) {
            return Err(Skip::Unplaced);
        }
        let file = e.file.as_ref().ok_or(Skip::Unreadable)?;
        let hook = match l.hook.as_deref() {
            None => hook_bit::FILE_OPEN,
            Some(name) => hook_bit::NAMES
                .iter()
                .position(|n| *n == name)
                .map(|i| 1 << i)
                .ok_or(Skip::Unreadable)?,
        };
        Ok(Self {
            id: e.event.id,
            at: e.timestamp,
            tags: l.tags.clone().ok_or(Skip::Unreadable)?,
            hook,
            object: key_of(file.device.as_deref(), file.inode.as_deref()),
            path: file.path.clone(),
            class: l.object_class.clone(),
            executable: e
                .process
                .as_ref()
                .map(|p| p.executable.clone())
                .unwrap_or_default(),
            opener: l
                .opener
                .as_ref()
                .and_then(|o| key_of(Some(&o.device), Some(&o.inode))),
            opener_void: l.opener.as_ref().is_some_and(|o| o.foreign_code),
            effective: l.effective,
        })
    }
}

/// Why a record could not be placed in the candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Unresolved {
    /// The record holds a bare name, and the candidate does not key the
    /// recorded inode.
    NameOnly,
    /// Neither the recorded inode nor the recorded path is in a class of
    /// the candidate: the candidate does not class the file, or the file
    /// was replaced or removed since.
    NotInCandidate,
}

/// What the candidate decides for one record. Rules are 0-based `rule_idx`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outcome {
    WouldDeny {
        rule: u32,
    },
    WouldAudit {
        rule: u32,
    },
    Allow {
        rule: u32,
    },
    /// Let through by the `except_openers` of a deny.
    Excepted {
        rule: u32,
    },
    NoMatch,
    Unresolved(Unresolved),
}

/// What the opener input of a decision rests on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum OpenerBasis {
    /// The record holds the opener's key.
    Recorded,
    /// No key recorded, and no rule that could match has `except_openers`.
    NotNeeded,
    /// No key recorded and a rule that could match has `except_openers`:
    /// the outcome assumes the opener was not one of them. `today` is the
    /// outcome for the file `process.executable` names now, when it differs.
    Assumed { today: Option<Outcome> },
    /// The record holds the opener's key, a rule that could match has
    /// `except_openers`, and the key does not fit the file that
    /// `process.executable` names now: the program was replaced since (a
    /// package update gives it a new inode), or the key now belongs to
    /// another file. The candidate's exceptions are today's keys, so the
    /// outcome may be wrong. `today` is the outcome for today's file, when
    /// there is one and it differs.
    Uncertain { today: Option<Outcome> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decided {
    pub outcome: Outcome,
    pub opener: OpenerBasis,
}

/// The hooks one recorded invocation counted as: a record on `file_write`
/// or `file_exec` was a `file_open` too.
fn on_bits(hook: u32) -> u32 {
    if hook & (hook_bit::FILE_WRITE | hook_bit::FILE_EXEC) != 0 {
        hook | hook_bit::FILE_OPEN
    } else {
        hook
    }
}

/// The candidate, indexed for replay.
pub struct Replay<'a> {
    c: &'a CompiledPolicy,
    obj_class: BTreeMap<InodeKey, u32>,
    dir_class: BTreeMap<InodeKey, DirClass>,
    named: BTreeMap<NameKey, u32>,
    obj_by_path: HashMap<String, InodeKey>,
    dir_by_path: HashMap<String, InodeKey>,
    untagged: BTreeMap<InodeKey, UntaggedEntry>,
    untagged_by_path: HashMap<String, InodeKey>,
    /// The rules that apply on a set of hook bits: the candidate with every
    /// other rule's tag mask cleared, so slots keep their index.
    views: HashMap<u32, CompiledPolicy>,
}

fn by_path(v: &[(InodeKey, std::path::PathBuf)]) -> HashMap<String, InodeKey> {
    v.iter()
        .map(|(k, p)| (p.to_string_lossy().into_owned(), *k))
        .collect()
}

impl<'a> Replay<'a> {
    pub fn new(c: &'a CompiledPolicy) -> Self {
        Self {
            c,
            obj_class: c.obj_class.iter().copied().collect(),
            dir_class: c.dir_class.iter().copied().collect(),
            named: c.named.iter().copied().collect(),
            obj_by_path: by_path(&c.obj_paths),
            dir_by_path: by_path(&c.dir_paths),
            untagged: c.untagged_obj.iter().copied().collect(),
            untagged_by_path: by_path(&c.untagged_paths),
            views: HashMap::new(),
        }
    }

    /// The candidate's class of the recorded object, as the kernel's
    /// `class_at` finds it, with paths standing in for the directory chain:
    /// `Ok(None)` is "in no class" (an excluded file).
    fn class_of(&self, r: &Recorded) -> Result<Option<u32>, Unresolved> {
        let member = |id: u32| Ok((id != CLASS_EXCLUDED).then_some(id));
        // The kernel's `file_open` hook does not class a directory it opens.
        let open = on_bits(r.hook) & hook_bit::FILE_OPEN != 0;
        if let Some(key) = r.object {
            if let Some(id) = self.obj_class.get(&key) {
                return member(*id);
            }
            if !open && let Some(d) = self.dir_class.get(&key) {
                return Ok(Some(d.class_id));
            }
        }
        if !r.path.starts_with('/') {
            // A name guarded in any directory is recorded without one.
            return r
                .class
                .as_deref()
                .and_then(|class| {
                    self.c.any_dir.iter().find_map(|&(_, id)| {
                        (self.c.class_name(id) == Some(class)).then_some(Some(id))
                    })
                })
                .ok_or(Unresolved::NameOnly);
        }
        // The inode is not one the candidate keys (the file was replaced,
        // or did not exist when the candidate was compiled): by path.
        if let Some(id) = self
            .obj_by_path
            .get(&r.path)
            .and_then(|k| self.obj_class.get(k))
        {
            return member(*id);
        }
        let dir = |path: &str| {
            self.dir_by_path
                .get(path)
                .and_then(|k| self.dir_class.get(k))
        };
        if !open && let Some(d) = dir(&r.path) {
            return Ok(Some(d.class_id));
        }
        let (parent, name) = r.path.rsplit_once('/').unwrap_or(("", &r.path));
        if !name.is_empty()
            && name.len() < 32
            && let Some(dir) = self.dir_by_path.get(parent)
        {
            let mut key = NameKey {
                dir: *dir,
                name: [0; 32],
            };
            key.name[..name.len()].copy_from_slice(name.as_bytes());
            if let Some(id) = self.named.get(&key) {
                return Ok(Some(*id));
            }
        }
        let mut at = parent;
        for level in 1..=DIR_WALK_DEPTH {
            if let Some(d) = dir(if at.is_empty() { "/" } else { at })
                && d.depth >= level
            {
                return Ok(Some(d.class_id));
            }
            match at.rsplit_once('/') {
                Some((up, _)) => at = up,
                None => break,
            }
        }
        // `names` rows, which the kernel looks up on no read or exec.
        const READS: u32 = hook_bit::FILE_OPEN | hook_bit::FILE_EXEC | hook_bit::EXEC_TARGET;
        if on_bits(r.hook) & !READS != 0
            && let Some(id) = class_in_any_dir(self.c, &r.path)
        {
            return Ok(Some(id));
        }
        Err(Unresolved::NotInCandidate)
    }

    fn view(&mut self, on: u32) -> &CompiledPolicy {
        let c = self.c;
        self.views.entry(on).or_insert_with(|| {
            let mut v = c.clone();
            // The evaluator reads `rules`, `openers` and `named` only.
            v.obj_class.clear();
            v.obj_paths.clear();
            v.dir_class.clear();
            v.dir_paths.clear();
            for (_, set) in &mut v.rules {
                for e in &mut set.rules {
                    let hooks = if e.hooks == 0 {
                        hook_bit::FILE_OPEN
                    } else {
                        e.hooks
                    };
                    if hooks & on == 0 {
                        e.tag_mask = 0;
                    }
                }
            }
            v
        })
    }

    /// What the candidate decides for `r`. `today` gives the keys the path
    /// of an executable has now; it is asked only when the opener was not
    /// recorded and matters.
    pub fn decide(&mut self, r: &Recorded, today: &dyn Fn(&str) -> Vec<InodeKey>) -> Decided {
        let exact = |outcome| Decided {
            outcome,
            opener: OpenerBasis::NotNeeded,
        };
        let on = on_bits(r.hook);
        let c = self.c;
        // What the candidate decides when the opener's key is `opener`.
        let eval: Box<dyn Fn(InodeKey) -> Outcome + '_> = if r.tags.is_empty() {
            // The kernel's untagged branch: decoys, on `file_open` only.
            if on & hook_bit::FILE_OPEN == 0 {
                return exact(Outcome::NoMatch);
            }
            let by_path = || self.untagged_by_path.get(&r.path).copied();
            let Some(object) = r
                .object
                .filter(|k| self.untagged.contains_key(k))
                .or_else(by_path)
            else {
                return exact(Outcome::Unresolved(if r.path.starts_with('/') {
                    Unresolved::NotInCandidate
                } else {
                    Unresolved::NameOnly
                }));
            };
            Box::new(move |opener| match evaluate_untagged(c, object, opener) {
                Some(rule) => Outcome::WouldAudit { rule },
                None => Outcome::NoMatch,
            })
        } else {
            let class = match self.class_of(r) {
                Ok(Some(class)) => class,
                Ok(None) => return exact(Outcome::NoMatch),
                Err(why) => return exact(Outcome::Unresolved(why)),
            };
            let tags = tag_mask(&r.tags);
            let name = r.path.rsplit('/').next().unwrap_or(&r.path);
            let view = self.view(on);
            Box::new(move |opener| outcome(evaluate_name(view, class, tags, opener, Some(name))))
        };
        let assumed = eval(NO_OPENER);
        if r.opener_void {
            // No exception held, whatever the candidate lists.
            return exact(assumed);
        }
        if let Some(opener) = r.opener {
            let got = eval(opener);
            let basis = |opener| Decided {
                outcome: got,
                opener,
            };
            // The candidate's exceptions are the keys its `except_openers`
            // have today, and the record's key is from then. Where an
            // exception could change the answer, the two must be the same
            // file: the one `process.executable` names.
            if got == assumed && c.openers.iter().all(|o| eval(o.exe) == got) {
                return basis(OpenerBasis::Recorded);
            }
            let now = today(&r.executable);
            if now.contains(&opener) {
                return basis(OpenerBasis::Recorded);
            }
            if now.is_empty() {
                // The program is gone, so its key cannot be checked. Its
                // name does not say whether it was an exception: an
                // `except_openers` entry names what it resolves to, and
                // `python3` may have been this `python3.11`.
                return basis(OpenerBasis::Uncertain { today: None });
            }
            return basis(match now.into_iter().map(&eval).find(|o| *o != got) {
                Some(o) => OpenerBasis::Uncertain { today: Some(o) },
                None => OpenerBasis::Recorded,
            });
        }
        // The opener matters when one of the candidate's excepted
        // executables would get another answer.
        if c.openers.iter().all(|o| eval(o.exe) == assumed) {
            return exact(assumed);
        }
        let today = today(&r.executable)
            .into_iter()
            .map(eval)
            .find(|o| *o != assumed);
        Decided {
            outcome: assumed,
            opener: OpenerBasis::Assumed { today },
        }
    }
}

fn tag_mask(tags: &[Tag]) -> u32 {
    tags.iter().fold(0, |m, t| m | t.bit())
}

fn outcome(d: Decision) -> Outcome {
    match d {
        Decision::NoMatch => Outcome::NoMatch,
        Decision::Allow { rule } => Outcome::Allow { rule },
        Decision::Excepted { rule, .. } => Outcome::Excepted { rule },
        Decision::Deny {
            rule,
            mode: Mode::Enforce,
        } => Outcome::WouldDeny { rule },
        Decision::Deny { rule, .. } => Outcome::WouldAudit { rule },
    }
}

// ---------------------------------------------------------------------------
// The report

/// Records of one (executable, file, tags, hook) under one rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Group {
    pub executable: String,
    pub path: String,
    pub tags: Vec<Tag>,
    pub hook: String,
    pub count: u64,
    pub first: Timestamp,
    pub last: Timestamp,
    /// What the kernel did at the time (`lineage.effective`), with counts.
    pub recorded: BTreeMap<String, u64>,
    /// One event of the group, for `trueroot explain`.
    pub example: EventId,
    /// The opener was not recorded and a rule here has `except_openers`:
    /// the rows assume the opener was not an exception.
    pub opener_assumed: bool,
    /// The recorded opener key does not fit today's file at the
    /// executable's path and a rule here has `except_openers`: the rows may
    /// be wrong either way.
    pub opener_uncertain: bool,
    /// With `opener_assumed` or `opener_uncertain`: what the candidate
    /// decides when the opener is the file the executable's path names
    /// today, when that differs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub if_opener_is_todays_executable: Option<String>,
}

/// One deny rule of the candidate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RuleReport {
    pub rule: String,
    pub class: String,
    /// `enforce` or `audit`, as the candidate has it.
    pub mode: Mode,
    /// Recorded operations this rule would have denied (enforce) or
    /// reported (audit).
    pub records: u64,
    pub groups: Vec<Group>,
}

/// Records the candidate could not be asked about.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UnresolvedGroup {
    pub reason: Unresolved,
    pub path: String,
    pub count: u64,
    pub example: EventId,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Skipped {
    /// On the built-in `trueroot.self` class.
    pub self_class: u64,
    /// On the built-in `trueroot.unplaced` class.
    pub unplaced: u64,
    pub decode_problem: u64,
    pub unreadable: u64,
}

/// The replay of every record handed to [`Tally::add`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Replayed {
    /// Stored `policy_match` events read.
    pub records: u64,
    /// Every deny rule of the candidate, with or without records.
    pub rules: Vec<RuleReport>,
    pub allowed: u64,
    /// Let through by the `except_openers` of a deny.
    pub excepted: u64,
    pub no_match: u64,
    pub unresolved: Vec<UnresolvedGroup>,
    pub skipped: Skipped,
    /// Rows whose outcome assumes an opener (`Group::opener_assumed`).
    pub opener_assumed: u64,
    /// Records, whatever their outcome, whose recorded opener key does not
    /// fit today's file where that could change the outcome
    /// ([`OpenerBasis::Uncertain`]).
    pub opener_uncertain: u64,
}

/// Rule, executable, path, tag mask, hook, opener basis.
type GroupKey = (u32, String, String, u32, u32, OpenerBasis);

/// Collects decisions into the report.
#[derive(Default)]
pub struct Tally {
    records: u64,
    groups: BTreeMap<GroupKey, Group>,
    allowed: u64,
    excepted: u64,
    no_match: u64,
    unresolved: BTreeMap<(Unresolved, String), UnresolvedGroup>,
    skipped: Skipped,
    opener_assumed: u64,
    opener_uncertain: u64,
}

/// `deny by rule x`, `no match`, ...: an outcome in words.
fn words(c: &CompiledPolicy, o: Outcome) -> String {
    let name = |rule| c.rule_name(rule).unwrap_or("?").to_owned();
    match o {
        Outcome::WouldDeny { rule } => format!("deny by rule {}", name(rule)),
        Outcome::WouldAudit { rule } => format!("audit by rule {}", name(rule)),
        Outcome::Allow { rule } => format!("allow by rule {}", name(rule)),
        Outcome::Excepted { rule } => format!("excepted from rule {}", name(rule)),
        Outcome::NoMatch => "no match".to_owned(),
        Outcome::Unresolved(_) => "unresolved".to_owned(),
    }
}

impl Tally {
    /// Replays one stored `policy_match` event.
    pub fn add(
        &mut self,
        replay: &mut Replay<'_>,
        e: &Event,
        today: &dyn Fn(&str) -> Vec<InodeKey>,
    ) {
        self.records += 1;
        let r = match Recorded::from_event(e) {
            Ok(r) => r,
            Err(Skip::SelfClass) => return self.skipped.self_class += 1,
            Err(Skip::Unplaced) => return self.skipped.unplaced += 1,
            Err(Skip::DecodeProblem) => return self.skipped.decode_problem += 1,
            Err(Skip::Unreadable) => return self.skipped.unreadable += 1,
        };
        let d = replay.decide(&r, today);
        let uncertain = matches!(d.opener, OpenerBasis::Uncertain { .. });
        self.opener_uncertain += u64::from(uncertain);
        let rule = match d.outcome {
            Outcome::WouldDeny { rule } | Outcome::WouldAudit { rule } => rule,
            Outcome::Allow { .. } => return self.allowed += 1,
            Outcome::Excepted { .. } => return self.excepted += 1,
            Outcome::NoMatch => return self.no_match += 1,
            Outcome::Unresolved(reason) => {
                self.unresolved
                    .entry((reason, r.path.clone()))
                    .or_insert_with(|| UnresolvedGroup {
                        reason,
                        path: r.path.clone(),
                        count: 0,
                        example: r.id,
                    })
                    .count += 1;
                return;
            }
        };
        let assumed = matches!(d.opener, OpenerBasis::Assumed { .. });
        self.opener_assumed += u64::from(assumed);
        let key = (
            rule,
            r.executable.clone(),
            r.path.clone(),
            tag_mask(&r.tags),
            r.hook,
            d.opener,
        );
        let g = self.groups.entry(key).or_insert_with(|| Group {
            executable: r.executable.clone(),
            path: r.path.clone(),
            tags: r.tags.clone(),
            hook: hook_bit::name(r.hook).unwrap_or("?").to_owned(),
            count: 0,
            first: r.at,
            last: r.at,
            recorded: BTreeMap::new(),
            example: r.id,
            opener_assumed: assumed,
            opener_uncertain: uncertain,
            if_opener_is_todays_executable: match d.opener {
                OpenerBasis::Assumed { today: Some(o) }
                | OpenerBasis::Uncertain { today: Some(o) } => Some(words(replay.c, o)),
                _ => None,
            },
        });
        g.count += 1;
        g.first = g.first.min(r.at);
        g.last = g.last.max(r.at);
        let did = r
            .effective
            .map_or_else(|| "unknown".to_owned(), |x| crate::cli::label(&x));
        *g.recorded.entry(did).or_default() += 1;
    }

    /// The report: every deny rule of `c` in rule id order, its groups
    /// largest first.
    pub fn finish(self, c: &CompiledPolicy) -> Replayed {
        let mut rules: BTreeMap<u32, RuleReport> = BTreeMap::new();
        let mut rule = |idx: u32, class_id: u32, enforce: bool| {
            rules.entry(idx).or_insert_with(|| RuleReport {
                rule: c.rule_name(idx).unwrap_or("?").to_owned(),
                class: c.class_name(class_id).unwrap_or("?").to_owned(),
                mode: if enforce { Mode::Enforce } else { Mode::Audit },
                records: 0,
                groups: Vec::new(),
            });
        };
        for (class_id, set) in &c.rules {
            let n = (set.n as usize).min(MAX_RULES_PER_CLASS);
            for e in set.rules[..n].iter().filter(|e| e.action == ACTION_DENY) {
                rule(e.rule_idx, *class_id, e.mode == MODE_ENFORCE);
            }
        }
        for (_, e) in &c.untagged_obj {
            rule(e.rule_idx, e.class_id, false);
        }
        for ((idx, ..), g) in self.groups {
            if let Some(r) = rules.get_mut(&idx) {
                r.records += g.count;
                r.groups.push(g);
            }
        }
        let mut rules: Vec<RuleReport> = rules.into_values().collect();
        for r in &mut rules {
            r.groups.sort_by_key(|g| std::cmp::Reverse(g.count));
        }
        Replayed {
            records: self.records,
            rules,
            allowed: self.allowed,
            excepted: self.excepted,
            no_match: self.no_match,
            unresolved: self.unresolved.into_values().collect(),
            skipped: self.skipped,
            opener_assumed: self.opener_assumed,
            opener_uncertain: self.opener_uncertain,
        }
    }
}

// ---------------------------------------------------------------------------
// Evidence

fn sorted<T: std::fmt::Debug>(v: &[T]) -> Vec<String> {
    let mut v: Vec<String> = v.iter().map(|x| format!("{x:?}")).collect();
    v.sort();
    v.dedup();
    v
}

fn hex8(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// The id, paths, exclusions and names of every class.
fn class_texts(p: &Policy) -> Vec<String> {
    // The patterns the compiler resolves for a `paths` or `exclude` list.
    let web = |v: &[String]| -> Vec<String> {
        let v: Vec<String> = v
            .iter()
            .flat_map(|e| expand_web(e, p.web_roots()))
            .collect();
        sorted(&v)
    };
    let mut classes: Vec<String> = p
        .object_class
        .iter()
        .map(|c| {
            let mut s = format!("{:?} {:?} {:?}", c.id, web(&c.paths), web(&c.exclude));
            // Only where set: a signature from before `names` stays the same.
            if !c.names.is_empty() {
                s += &format!(" names {:?}", sorted(&c.names));
            }
            s
        })
        .collect();
    classes.sort();
    classes
}

/// A digest of what decides which files are in which class, as far as the
/// policy text does: the part of [`watch_signatures`] all rules share.
pub fn class_digest(p: &Policy) -> String {
    hex8(&format!(
        "v2 {}\nclasses {:?}\n",
        p.version >= 2,
        class_texts(p)
    ))
}

/// One signature per file rule of `p`, as `(rule id, signature)` in rule id
/// order.
///
/// A signature is a digest of what decides whether an operation leaves a
/// `policy_match` record under the rule:
/// - which files its class holds: the id, paths, `names` and exclusions of every
///   class of the policy, with `@web/` expanded by `[web] roots` and read
///   as policy version 1 or 2. Every class counts because a file or
///   directory two classes reach is in one of them or in neither, the
///   nearest directory entry of any class takes a file, and an exclusion
///   yields to another class;
/// - its class's hooks and suffixes;
/// - its tags or decoy paths, `suffix_only` and its `except_openers`.
///
/// The rule's id, action and mode are not in it: an allow match is recorded
/// too, and audit records what enforce denies. Two policies whose rules
/// have the same signature record the same operations for it, as far as the
/// policy text decides (the files a glob matches may differ, and so may the
/// daemon's own files, which no class can take).
pub fn watch_signatures(p: &Policy) -> Vec<(String, String)> {
    let classes = class_texts(p);
    let mut out: Vec<(String, String)> = p
        .rule
        .iter()
        .filter_map(|r| {
            let class = p.object_class.iter().find(|c| c.id == r.object_class)?;
            let text = format!(
                "watch 2\nv2 {}\nclasses {:?}\nclass {:?}\nhooks {:?}\nsuffixes {:?}\ntags {:?}\n\
                 untagged {:?}\nsuffix_only {}\nexcept {:?}\n",
                p.version >= 2,
                classes,
                class.id,
                class.hook_set(),
                sorted(&class.suffixes),
                sorted(&r.tags),
                sorted(&r.untagged_paths),
                r.suffix_only,
                sorted(&r.except_openers),
            );
            Some((r.id.clone(), hex8(&text)))
        })
        .collect();
    out.sort();
    out
}

/// What one stored coverage event says about the record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoveragePoint {
    pub at: Timestamp,
    /// The signatures of the file rules then in force (`coverage.watched`);
    /// empty in a report from a daemon that did not write them.
    pub watched: Vec<String>,
    /// `kernel_drops.policy_match`: match records neither ring buffer had
    /// room for, those of the launch guard, of self-protection and of the
    /// egress rules among them.
    pub kernel_lost: u64,
    /// `userspace_drops.alerts`: alerts the pipeline queue had no room for,
    /// or the store's queue refused.
    pub userspace_lost: u64,
    pub store_degraded: bool,
    /// The tier was T2: below it no file hook runs and nothing is recorded.
    pub t2: bool,
    /// The other counters that can stand for a lost match record, in
    /// [`LOSS_COUNTERS`] order.
    pub other_lost: [u64; LOSS_COUNTERS.len()],
    /// `kernel_drops.ancestor_walk_truncated`: not a loss, see
    /// [`Evidence::walks_cut`].
    pub walks_cut: u64,
    /// `tamper`: what the daemon found wrong with itself on that tick.
    pub tamper: Vec<Tamper>,
    /// `last_tamper`: the latest tick with tamper, which may have had no
    /// report of its own.
    pub last_tamper: Option<TamperRecord>,
    /// `hooks_failed`, by hook name.
    pub hooks_failed: Vec<String>,
    /// `after_crash`: a daemon before this one did not stop in order.
    pub after_crash: bool,
}

/// Counters, besides `kernel_drops.policy_match` and
/// `userspace_drops.alerts`, whose rise can stand for a match that left no
/// record though the hooks ran:
///
/// - `seq_gap`: records of either ring reserved and never delivered, of any
///   kind;
/// - `scratch_miss`, `argv_truncated`: an exec decided without all of its
///   inputs, so a process may have gone untagged;
/// - `exec_skipped`: an exec no program decided, so its process kept the
///   tags from before it;
/// - `tgid_map_full`: a process whose lineage has no mirror row, so a thread
///   without storage of its own has no tags;
/// - `telemetry`, less `detection.unevaluated` (exec events detection did
///   not evaluate, which are in it and never on the way to the store):
///   events the daemon dropped; a ring record the decoder could not read is
///   of any kind, a match among them, and so is what a full queue dropped
///   under a daemon from before `pipeline.queue_dropped_alerts`. What is
///   left still holds lines the ECS file refused and telemetry a full queue
///   or the store refused, none of it a match, which no field of the event
///   tells apart.
///
/// Not here: `dir_walk_truncated` (a file below the walk's bound is in no
/// class when the kernel denies as well, and the counter rises on every
/// such open), `ancestor_walk_truncated` (it reads as "no terminal", which
/// adds `AGENT_UNSAFE_LAUNCH`: more is recorded, not less),
/// `fork_skipped` and `exit_skipped` (upper bounds), and the counters of
/// records the replay does not read (`exec`, `exit`, `fork`,
/// `file_change`) or of the launch guard (`guard_*`).
pub const LOSS_COUNTERS: [&str; 6] = [
    "kernel_drops.seq_gap",
    "kernel_drops.scratch_miss",
    "kernel_drops.tgid_map_full",
    "kernel_drops.argv_truncated",
    "kernel_drops.exec_skipped",
    "userspace_drops.telemetry",
];

impl CoveragePoint {
    pub fn from_event(e: &Event) -> Option<Self> {
        let c = e.lineage.as_ref()?.coverage.as_ref()?;
        Some(Self {
            at: e.timestamp,
            watched: c.watched.clone(),
            kernel_lost: c.kernel_drops.policy_match,
            userspace_lost: c.userspace_drops.alerts,
            store_degraded: c.store_degraded,
            t2: c.tier == "T2",
            other_lost: [
                c.kernel_drops.seq_gap,
                c.kernel_drops.scratch_miss,
                c.kernel_drops.tgid_map_full,
                c.kernel_drops.argv_truncated,
                c.kernel_drops.exec_skipped,
                c.userspace_drops
                    .telemetry
                    .saturating_sub(c.detection.as_ref().map_or(0, |d| d.unevaluated)),
            ],
            walks_cut: c.kernel_drops.ancestor_walk_truncated,
            tamper: c.tamper.clone(),
            last_tamper: c.last_tamper.clone(),
            hooks_failed: c.hooks_failed.iter().map(|h| h.hook.clone()).collect(),
            after_crash: c.after_crash,
        })
    }
}

/// A stretch of the window with no coverage report.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Gap {
    pub from: Timestamp,
    pub to: Timestamp,
}

/// A deny rule of the candidate and the signature of what it records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchedRule {
    pub rule: String,
    pub class: String,
    pub signature: String,
}

/// In how many coverage reports a rule of the candidate was being recorded:
/// the policy then in force had a rule on the same class (as written), with
/// the same tags or decoys and the same `except_openers`. In any other
/// report the operations only this rule would match left no record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RuleWatch {
    pub rule: String,
    pub class: String,
    pub recorded_reports: u64,
}

/// A count under a name: a counter's rise, or the reports that say a thing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Count {
    pub name: String,
    pub count: u64,
}

/// How much of the window the record can speak for.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Evidence {
    /// Coverage reports in the window.
    pub reports: u64,
    /// Stretches longer than two coverage intervals with no report: the
    /// daemon was not running, or the store does not reach back that far.
    pub gaps: Vec<Gap>,
    /// Match records the kernel counted as dropped between reports.
    pub kernel_lost: u64,
    /// Alerts the pipeline queue had no room for, or the store's queue
    /// refused, between reports.
    pub userspace_lost: u64,
    /// Reports written while the store was degraded.
    pub store_degraded_reports: u64,
    /// Reports from a host below tier T2, where no file hook runs.
    pub below_t2_reports: u64,
    /// Reports with `after_crash`: what a daemon before had read and not
    /// stored is gone, and no counter has it.
    pub after_crash_reports: u64,
    /// The [`LOSS_COUNTERS`] that rose between reports, and by how much.
    pub other_lost: Vec<Count>,
    /// Rise of `kernel_drops.ancestor_walk_truncated`: execs that got
    /// `AGENT_UNSAFE_LAUNCH` because the walk for a terminal stopped at its
    /// bound. A rule on that tag may have matched more than it should;
    /// nothing is missing, so this does not make the evidence incomplete.
    pub walks_cut: u64,
    /// Reports that carry each tamper kind, or remember one from a tick in
    /// the window. Each kind means records may be missing: hooks detached
    /// or replaced, an inode two classes cancelled out, ring records never
    /// delivered, a canary exec that did not come back, a filtered view of
    /// the kernel.
    pub tamper: Vec<Count>,
    /// Reports in which a hook that a deny rule's class listens on was not
    /// attached, by hook.
    pub hooks_failed: Vec<Count>,
    /// One entry per deny rule of the candidate, untagged rules included.
    pub rules: Vec<RuleWatch>,
}

impl Evidence {
    /// Nothing here says a record is missing: no gap, no counted loss, and
    /// every deny rule of the candidate recorded in every report. A loss is
    /// a counter's rise between two reports, so one report shows none.
    pub fn complete(&self) -> bool {
        self.reports > 1
            && self.gaps.is_empty()
            && self.kernel_lost == 0
            && self.userspace_lost == 0
            && self.store_degraded_reports == 0
            && self.below_t2_reports == 0
            && self.after_crash_reports == 0
            && self.other_lost.is_empty()
            && self.tamper.is_empty()
            && self.hooks_failed.is_empty()
            && self
                .rules
                .iter()
                .all(|r| r.recorded_reports == self.reports)
    }
}

/// Reads `points` (in time order) as evidence for `since..=until`.
/// `rules` are the candidate's deny rules ([`deny_rules`]) and `hooks` the
/// hooks their classes listen on.
pub fn evidence(
    points: &[CoveragePoint],
    since: Timestamp,
    until: Timestamp,
    interval_s: u64,
    rules: &[WatchedRule],
    hooks: &[String],
) -> Evidence {
    let mut points: Vec<&CoveragePoint> = points.iter().collect();
    points.sort_by_key(|p| p.at);
    let limit = jiff::SignedDuration::from_secs(i64::try_from(interval_s).unwrap_or(i64::MAX))
        .saturating_mul(2);
    let mut e = Evidence {
        reports: points.len() as u64,
        rules: rules
            .iter()
            .map(|r| RuleWatch {
                rule: r.rule.clone(),
                class: r.class.clone(),
                recorded_reports: points
                    .iter()
                    .filter(|p| p.watched.contains(&r.signature))
                    .count() as u64,
            })
            .collect(),
        ..Evidence::default()
    };
    let mut gap = |from: Timestamp, to: Timestamp| {
        if to.duration_since(from) > limit {
            e.gaps.push(Gap { from, to });
        }
    };
    let mut prev = since;
    for p in &points {
        gap(prev, p.at);
        prev = p.at;
    }
    gap(prev, until);
    // A counter that went down started again with a new daemon: all of it
    // is new. What was lost before the first report is not known.
    let grew = |before: u64, now: u64| if now >= before { now - before } else { now };
    for pair in points.windows(2) {
        e.kernel_lost += grew(pair[0].kernel_lost, pair[1].kernel_lost);
        e.userspace_lost += grew(pair[0].userspace_lost, pair[1].userspace_lost);
        e.walks_cut += grew(pair[0].walks_cut, pair[1].walks_cut);
    }
    for (i, name) in LOSS_COUNTERS.iter().enumerate() {
        let count = points
            .windows(2)
            .map(|pair| grew(pair[0].other_lost[i], pair[1].other_lost[i]))
            .sum();
        if count > 0 {
            e.other_lost.push(Count {
                name: (*name).to_owned(),
                count,
            });
        }
    }
    let mut tamper: BTreeMap<&str, u64> = BTreeMap::new();
    let mut failed: BTreeMap<&str, u64> = BTreeMap::new();
    for p in &points {
        e.store_degraded_reports += u64::from(p.store_degraded);
        e.below_t2_reports += u64::from(!p.t2);
        e.after_crash_reports += u64::from(p.after_crash);
        let latched = p.last_tamper.as_ref().filter(|t| t.at >= since);
        let mut kinds: Vec<Tamper> = p.tamper.clone();
        kinds.extend(latched.iter().flat_map(|t| &t.kinds));
        kinds.sort_by_key(|k| k.as_str());
        kinds.dedup();
        for k in kinds {
            *tamper.entry(k.as_str()).or_default() += 1;
        }
        for h in hooks {
            if p.hooks_failed.iter().any(|f| policy_hook_of(f) == h) {
                *failed.entry(h).or_default() += 1;
            }
        }
    }
    let counts = |m: BTreeMap<&str, u64>| {
        m.into_iter()
            .map(|(name, count)| Count {
                name: name.to_owned(),
                count,
            })
            .collect()
    };
    e.tamper = counts(tamper);
    e.hooks_failed = counts(failed);
    e
}

/// The deny rules of `p`, tagged and untagged, in rule id order, each with
/// its [`watch_signatures`] entry.
pub fn deny_rules(p: &Policy) -> Vec<WatchedRule> {
    watch_signatures(p)
        .into_iter()
        .filter_map(|(id, signature)| {
            let r = p.rule.iter().find(|r| r.id == id)?;
            (r.action == Action::Deny).then(|| WatchedRule {
                rule: id,
                class: r.object_class.clone(),
                signature,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use trueroot_events::{Coverage, EntityId, File, Lineage, Opener, Process, Rule};
    use trueroot_policy::{Found, Hold, Matches, Resolver, compile, parse};

    use super::*;

    const fn key(ino: u64) -> InodeKey {
        InodeKey { dev: 7, ino }
    }

    const ID: InodeKey = key(10);
    const DECOY: InodeKey = key(11);
    const EXCLUDED: InodeKey = key(12);
    const SSH_DIR: InodeKey = key(20);
    const UNITS: InodeKey = key(21);
    const SSH: InodeKey = key(30);
    const CAT: InodeKey = key(31);
    const PY: InodeKey = key(32);

    /// A filesystem of literal paths.
    struct Fake;

    const FILES: &[(&str, InodeKey)] = &[
        ("/home/u/.ssh/id_ed25519", ID),
        ("/srv/decoy", DECOY),
        ("/etc/systemd/system/keep.conf", EXCLUDED),
    ];
    const DIRS: &[(&str, InodeKey)] = &[("/home/u/.ssh", SSH_DIR), ("/etc/systemd/system", UNITS)];

    impl Fake {
        fn file(&self, path: &str, key: InodeKey) -> Found {
            Found {
                dirs: self.parent_of(Path::new(path)).into_iter().collect(),
                ..Found::new(path, key)
            }
        }
    }

    /// Whether one of `list` matches `path`, or its name if it has no `/`.
    fn hit(list: &[String], path: &str) -> bool {
        list.iter().any(|g| {
            let name = path.rsplit('/').next().unwrap_or(path);
            let on = if g.contains('/') { path } else { name };
            glob::Pattern::new(g).is_ok_and(|p| {
                p.matches_with(
                    on,
                    glob::MatchOptions {
                        require_literal_separator: true,
                        ..Default::default()
                    },
                )
            })
        })
    }

    impl Resolver for Fake {
        fn paths(&self, globs: &[String], exclude: &[String], _hold: &Hold) -> Matches {
            Matches {
                objects: FILES
                    .iter()
                    .filter(|(p, _)| hit(globs, p) && !hit(exclude, p))
                    .map(|(p, k)| self.file(p, *k))
                    .collect(),
                ..Matches::default()
            }
        }

        fn dirs(&self, globs: &[String], _hold: &Hold) -> Matches {
            let found = DIRS
                .iter()
                .filter(|(d, _)| globs.iter().any(|g| g.trim_end_matches('/') == *d))
                .map(|(d, k)| Found::new(d, *k));
            Matches {
                objects: found.collect(),
                ..Matches::default()
            }
        }

        fn excluded_files(
            &self,
            globs: &[(String, u32)],
            exclude: &[String],
            _max: usize,
        ) -> (Vec<Found>, usize) {
            let children: Vec<String> = globs.iter().map(|(g, _)| format!("{g}*")).collect();
            let files = FILES
                .iter()
                .filter(|(p, _)| hit(&children, p) && hit(exclude, p))
                .map(|(p, k)| self.file(p, *k));
            (files.collect(), 0)
        }

        fn parent_of(&self, path: &Path) -> Option<InodeKey> {
            let parent = path.parent()?.to_str()?;
            DIRS.iter().find(|(d, _)| *d == parent).map(|(_, k)| *k)
        }

        fn exe(&self, name: &str) -> Vec<InodeKey> {
            match name {
                "/usr/bin/ssh" => vec![SSH],
                // A name that today links to another version's file.
                "python3" => vec![PY],
                _ => vec![],
            }
        }
    }

    const POLICY: &str = r#"
version = 2

[[object_class]]
id = "keys"
hook = "file_open"
paths = ["/home/u/.ssh/id_ed25519", "/home/u/.ssh/new_key"]

[[object_class]]
id = "units"
hooks = ["namespace", "write"]
paths = ["/etc/systemd/system/**"]
exclude = ["keep.conf"]

[[object_class]]
id = "decoys"
hook = "file_open"
paths = ["/srv/decoy"]

[[rule]]
id = "keys.agent"
object_class = "keys"
tags = ["AGENT"]
action = "deny"
mode = "enforce"
except_openers = ["/usr/bin/ssh"]

[[rule]]
id = "keys.install"
object_class = "keys"
tags = ["PKG_INSTALL"]
action = "deny"

[[rule]]
id = "keys.pm"
object_class = "keys"
tags = ["PKG_MANAGER"]
action = "allow"

[[rule]]
id = "units.agent"
object_class = "units"
tags = ["AGENT"]
action = "deny"
mode = "enforce"

[[rule]]
id = "decoy.read"
object_class = "decoys"
untagged_paths = ["/srv/decoy"]
action = "deny"
"#;

    fn compiled() -> CompiledPolicy {
        compile(&parse(POLICY).unwrap(), &Fake).unwrap()
    }

    fn rule(c: &CompiledPolicy, id: &str) -> u32 {
        c.rule_ids.iter().position(|r| r == id).unwrap() as u32
    }

    /// A record of AGENT opening the key through `cat`, opener recorded.
    fn rec() -> Recorded {
        let at = Timestamp::now();
        Recorded {
            id: EventId::new_at(at),
            at,
            tags: vec![Tag::Agent],
            hook: hook_bit::FILE_OPEN,
            object: Some(ID),
            path: "/home/u/.ssh/id_ed25519".into(),
            class: Some("keys".into()),
            executable: "/usr/bin/cat".into(),
            opener: Some(CAT),
            opener_void: false,
            effective: Some(Effective::Audit),
        }
    }

    /// The program is an exception of the candidate, so the open is one;
    /// unless the kernel had found the exception void, which no key says.
    #[test]
    fn a_void_exception_replays_as_the_rule() {
        let c = compiled();
        let ssh = Recorded {
            executable: "/usr/bin/ssh".into(),
            opener: Some(SSH),
            effective: Some(Effective::Excepted),
            ..rec()
        };
        let rule = rule(&c, "keys.agent");
        let of = |r: &Recorded| Replay::new(&c).decide(r, &|_| vec![SSH]);
        assert_eq!(of(&ssh).outcome, Outcome::Excepted { rule });
        let void = Recorded {
            opener_void: true,
            effective: Some(Effective::Denied),
            ..ssh
        };
        assert_eq!(
            of(&void),
            Decided {
                outcome: Outcome::WouldDeny { rule },
                opener: OpenerBasis::NotNeeded
            }
        );
    }

    fn none(_: &str) -> Vec<InodeKey> {
        Vec::new()
    }

    fn decide(c: &CompiledPolicy, r: &Recorded) -> Decided {
        Replay::new(c).decide(r, &none)
    }

    #[test]
    fn each_decision_of_the_evaluator_has_its_outcome() {
        let c = compiled();
        let with = |tags: Vec<Tag>| decide(&c, &Recorded { tags, ..rec() }).outcome;
        assert_eq!(
            with(vec![Tag::Agent]),
            Outcome::WouldDeny {
                rule: rule(&c, "keys.agent")
            }
        );
        assert_eq!(
            with(vec![Tag::PkgInstall]),
            Outcome::WouldAudit {
                rule: rule(&c, "keys.install")
            }
        );
        assert_eq!(
            with(vec![Tag::PkgManager]),
            Outcome::Allow {
                rule: rule(&c, "keys.pm")
            }
        );
        // Deny beats allow; a tag no rule names matches nothing.
        assert_eq!(
            with(vec![Tag::PkgManager, Tag::PkgInstall]),
            Outcome::WouldAudit {
                rule: rule(&c, "keys.install")
            }
        );
        assert_eq!(with(vec![Tag::WebRuntime]), Outcome::NoMatch);
    }

    #[test]
    fn the_class_is_found_by_key_then_by_path() {
        let c = compiled();
        let deny = Outcome::WouldDeny {
            rule: rule(&c, "keys.agent"),
        };
        // By key, whatever the path says.
        let r = Recorded {
            path: "id_ed25519".into(),
            ..rec()
        };
        assert_eq!(decide(&c, &r).outcome, deny);
        // The file was replaced since: another inode, the same path.
        let r = Recorded {
            object: Some(key(999)),
            ..rec()
        };
        assert_eq!(decide(&c, &r).outcome, deny);
        // A name the class lists that did not exist at compile time.
        let r = Recorded {
            object: Some(key(998)),
            path: "/home/u/.ssh/new_key".into(),
            ..rec()
        };
        assert_eq!(decide(&c, &r).outcome, deny);
        // A name three levels down a tree class, on a hook the class has.
        let units = Outcome::WouldDeny {
            rule: rule(&c, "units.agent"),
        };
        let r = Recorded {
            hook: hook_bit::INODE_CREATE,
            object: None,
            path: "/etc/systemd/system/a/b/evil.service".into(),
            ..rec()
        };
        assert_eq!(decide(&c, &r).outcome, units);
        // The directory a class names is in that class for a non-open hook.
        let r = Recorded {
            hook: hook_bit::INODE_RMDIR,
            object: Some(UNITS),
            path: "/etc/systemd/system".into(),
            ..rec()
        };
        assert_eq!(decide(&c, &r).outcome, units);
        // Deeper than the kernel's walk reaches.
        let r = Recorded {
            hook: hook_bit::INODE_CREATE,
            object: None,
            path: "/etc/systemd/system/a/b/c/d/evil.service".into(),
            ..rec()
        };
        assert_eq!(
            decide(&c, &r).outcome,
            Outcome::Unresolved(Unresolved::NotInCandidate)
        );
    }

    #[test]
    fn an_excluded_file_is_no_match_and_an_unplaceable_one_is_unresolved() {
        let c = compiled();
        let r = Recorded {
            hook: hook_bit::FILE_WRITE,
            object: Some(EXCLUDED),
            path: "/etc/systemd/system/keep.conf".into(),
            ..rec()
        };
        assert_eq!(decide(&c, &r).outcome, Outcome::NoMatch);
        // A bare name whose inode the candidate does not key.
        let r = Recorded {
            object: Some(key(997)),
            path: "evil.service".into(),
            ..rec()
        };
        assert_eq!(
            decide(&c, &r).outcome,
            Outcome::Unresolved(Unresolved::NameOnly)
        );
        // A full path the candidate does not class.
        let r = Recorded {
            object: Some(key(996)),
            path: "/opt/elsewhere".into(),
            ..rec()
        };
        assert_eq!(
            decide(&c, &r).outcome,
            Outcome::Unresolved(Unresolved::NotInCandidate)
        );
    }

    const NAMES: &str = r#"
[[object_class]]
id = "repo"
hooks = ["file_write", "inode_rename"]
paths = []
names = [".git/hooks/"]

[[rule]]
id = "repo.agent"
object_class = "repo"
tags = ["AGENT"]
action = "deny"
"#;

    /// A record of a class of `names` has no directory, only the file's
    /// name: the class it was recorded for places it.
    #[test]
    fn a_name_guarded_in_any_directory_is_replayed() {
        let c = compile(&parse(&(POLICY.to_owned() + NAMES)).unwrap(), &Fake).unwrap();
        let r = Recorded {
            hook: hook_bit::FILE_WRITE,
            object: Some(key(995)),
            path: "pre-commit".into(),
            class: Some("repo".into()),
            ..rec()
        };
        let repo = Outcome::WouldAudit {
            rule: rule(&c, "repo.agent"),
        };
        assert_eq!(decide(&c, &r).outcome, repo);
        // The candidate has no such class, or has it without `names`.
        let unplaced = Outcome::Unresolved(Unresolved::NameOnly);
        assert_eq!(decide(&compiled(), &r).outcome, unplaced);
        let units = Recorded {
            class: Some("units".into()),
            ..r.clone()
        };
        assert_eq!(decide(&c, &units).outcome, unplaced);
        // With a directory, as the kernel looks it up.
        let full = Recorded {
            path: "/opt/r/.git/hooks/pre-commit".into(),
            ..r.clone()
        };
        assert_eq!(decide(&c, &full).outcome, repo);
        let miss = Recorded {
            path: "/opt/r/git/hooks/pre-commit".into(),
            ..r
        };
        assert_eq!(
            decide(&c, &miss).outcome,
            Outcome::Unresolved(Unresolved::NotInCandidate)
        );
    }

    #[test]
    fn a_signature_covers_the_names_of_every_class() {
        let with = POLICY.to_owned() + NAMES;
        let other = with.replacen("[\".git/hooks/\"]", "[\".mcp.json\"]", 1);
        assert_ne!(sig(&with, "repo.agent"), sig(&other, "repo.agent"));
        assert_ne!(sig(&with, "keys.agent"), sig(&other, "keys.agent"));
    }

    #[test]
    fn a_rule_applies_only_on_the_hooks_of_its_class() {
        let c = compiled();
        let on = |hook: u32| {
            decide(
                &c,
                &Recorded {
                    hook,
                    object: None,
                    path: "/etc/systemd/system/x.service".into(),
                    ..rec()
                },
            )
            .outcome
        };
        let units = Outcome::WouldDeny {
            rule: rule(&c, "units.agent"),
        };
        assert_eq!(on(hook_bit::FILE_WRITE), units);
        assert_eq!(on(hook_bit::INODE_UNLINK), units);
        // `units` does not listen on plain opens or on exec.
        assert_eq!(on(hook_bit::FILE_OPEN), Outcome::NoMatch);
        assert_eq!(on(hook_bit::FILE_EXEC), Outcome::NoMatch);
        // A write open is an open: the `file_open` class sees it.
        let r = Recorded {
            hook: hook_bit::FILE_WRITE,
            ..rec()
        };
        assert_eq!(
            decide(&c, &r).outcome,
            Outcome::WouldDeny {
                rule: rule(&c, "keys.agent")
            }
        );
    }

    #[test]
    fn a_recorded_opener_is_exact() {
        let c = compiled();
        let d = Replay::new(&c).decide(&rec(), &|_| vec![CAT]);
        assert_eq!(d.opener, OpenerBasis::Recorded);
        // `ssh` is the rule's exception: nothing else matches AGENT.
        let ssh = Recorded {
            executable: "/usr/bin/ssh".into(),
            opener: Some(SSH),
            ..rec()
        };
        let d = Replay::new(&c).decide(&ssh, &|_| vec![SSH]);
        assert_eq!(
            (d.outcome, d.opener),
            (
                Outcome::Excepted {
                    rule: rule(&c, "keys.agent")
                },
                OpenerBasis::Recorded
            )
        );
    }

    #[test]
    fn a_recorded_opener_that_todays_file_contradicts_is_uncertain() {
        let c = compiled();
        let agent = rule(&c, "keys.agent");
        let deny = Outcome::WouldDeny { rule: agent };
        let excepted = Outcome::Excepted { rule: agent };
        let ask = |r: &Recorded, today: Vec<InodeKey>| {
            let d = Replay::new(&c).decide(r, &|_| today.clone());
            (d.outcome, d.opener)
        };
        // `ssh` was updated in the window: the record has its old inode,
        // which is no exception of the candidate compiled today.
        let old_ssh = Recorded {
            executable: "/usr/bin/ssh".into(),
            opener: Some(key(900)),
            ..rec()
        };
        assert_eq!(
            ask(&old_ssh, vec![SSH]),
            (
                deny,
                OpenerBasis::Uncertain {
                    today: Some(excepted)
                }
            )
        );
        // The excepted program is gone: its key cannot be checked.
        assert_eq!(
            ask(&old_ssh, vec![]),
            (deny, OpenerBasis::Uncertain { today: None })
        );
        // Another program, replaced since: no exception either way, so the
        // answer stands. Removed since, nothing says what it was.
        assert_eq!(ask(&rec(), vec![key(901)]), (deny, OpenerBasis::Recorded));
        assert_eq!(
            ask(&rec(), vec![]),
            (deny, OpenerBasis::Uncertain { today: None })
        );
        // The recorded key is an exception today, and the program that had
        // it is another one: the inode number was reused.
        let reused = Recorded {
            opener: Some(SSH),
            ..rec()
        };
        assert_eq!(
            ask(&reused, vec![CAT]),
            (excepted, OpenerBasis::Uncertain { today: Some(deny) })
        );
        assert_eq!(
            ask(&reused, vec![]),
            (excepted, OpenerBasis::Uncertain { today: None })
        );
        // A rule without exceptions does not read the opener.
        let install = Recorded {
            tags: vec![Tag::PkgInstall],
            ..old_ssh
        };
        assert_eq!(ask(&install, vec![SSH]).1, OpenerBasis::Recorded);
    }

    #[test]
    fn a_recorded_opener_whose_program_is_gone_is_uncertain_whatever_its_name() {
        // `python3` was a link to `python3.11` when the record was written
        // and names `python3.12` today; `python3.11` is gone. Its name is
        // not the exception's, and it may well have been the exception.
        let src = POLICY.replacen("[\"/usr/bin/ssh\"]", "[\"python3\"]", 1);
        assert_ne!(src, POLICY);
        let c = compile(&parse(&src).unwrap(), &Fake).unwrap();
        let old = Recorded {
            executable: "/usr/bin/python3.11".into(),
            opener: Some(key(900)),
            ..rec()
        };
        let d = Replay::new(&c).decide(&old, &none);
        assert_eq!(
            (d.outcome, d.opener),
            (
                Outcome::WouldDeny {
                    rule: rule(&c, "keys.agent")
                },
                OpenerBasis::Uncertain { today: None }
            )
        );
    }

    #[test]
    fn without_a_recorded_opener_a_rule_with_exceptions_is_opener_dependent() {
        let c = compiled();
        let deny = Outcome::WouldDeny {
            rule: rule(&c, "keys.agent"),
        };
        let old = Recorded {
            opener: None,
            executable: "/usr/bin/ssh".into(),
            ..rec()
        };
        // Today's file at the executable's path is the exception.
        let today = |path: &str| {
            assert_eq!(path, "/usr/bin/ssh");
            vec![SSH]
        };
        let d = Replay::new(&c).decide(&old, &today);
        assert_eq!(d.outcome, deny);
        assert_eq!(
            d.opener,
            OpenerBasis::Assumed {
                today: Some(Outcome::Excepted {
                    rule: rule(&c, "keys.agent")
                })
            }
        );
        // Today's file is no exception, or there is none: one answer.
        for keys in [vec![CAT], vec![]] {
            let d = Replay::new(&c).decide(&old, &|_| keys.clone());
            assert_eq!(
                (d.outcome, d.opener),
                (deny, OpenerBasis::Assumed { today: None })
            );
        }
        // No rule that could match has exceptions: the opener is not needed.
        let d = decide(
            &c,
            &Recorded {
                opener: None,
                tags: vec![Tag::PkgInstall],
                ..rec()
            },
        );
        assert_eq!(d.opener, OpenerBasis::NotNeeded);
    }

    #[test]
    fn an_untagged_record_takes_the_decoy_branch() {
        let c = compiled();
        let audit = Outcome::WouldAudit {
            rule: rule(&c, "decoy.read"),
        };
        let r = Recorded {
            tags: vec![],
            object: Some(DECOY),
            path: "/srv/decoy".into(),
            ..rec()
        };
        assert_eq!(decide(&c, &r).outcome, audit);
        // Replaced since: by path.
        let by_path = Recorded {
            object: Some(key(995)),
            ..r.clone()
        };
        assert_eq!(decide(&c, &by_path).outcome, audit);
        // A file that is no decoy of the candidate.
        let other = Recorded {
            object: Some(ID),
            path: "/home/u/.ssh/id_ed25519".into(),
            ..r.clone()
        };
        assert_eq!(
            decide(&c, &other).outcome,
            Outcome::Unresolved(Unresolved::NotInCandidate)
        );
        // The kernel decides decoys on `file_open` only.
        let write = Recorded {
            hook: hook_bit::INODE_UNLINK,
            ..r
        };
        assert_eq!(decide(&c, &write).outcome, Outcome::NoMatch);
    }

    fn event(at: Timestamp, exe: &str, path: &str, object: InodeKey, tags: Vec<Tag>) -> Event {
        let mut l = Lineage::new(tags);
        l.object_class = Some("keys".into());
        l.hook = Some("file_open".into());
        l.opener = Some(Opener {
            device: CAT.dev.to_string(),
            inode: CAT.ino.to_string(),
            foreign_code: false,
        });
        Event::policy_match(
            at,
            EventId::new_at(at),
            Process {
                entity_id: EntityId::new("0123456789abcdef", 1, 1),
                pid: 1,
                executable: exe.into(),
                args: vec![],
                parent: None,
                exit_code: None,
            },
            None,
            File {
                path: path.into(),
                inode: Some(object.ino.to_string()),
                device: Some(object.dev.to_string()),
                ..File::default()
            },
            Rule {
                id: "old.rule".into(),
                name: "old.rule".into(),
                ruleset: None,
                license: None,
                author: None,
            },
            Effective::Audit,
            l,
        )
    }

    #[test]
    fn from_event_reads_every_input_and_names_what_it_skips() {
        let at = Timestamp::now();
        let e = event(
            at,
            "/usr/bin/cat",
            "/home/u/.ssh/id_ed25519",
            ID,
            vec![Tag::Agent],
        );
        let r = Recorded::from_event(&e).unwrap();
        assert_eq!(
            r,
            Recorded {
                id: e.event.id,
                at,
                ..rec()
            }
        );
        // An event from before the hook and opener fields.
        let mut old = e.clone();
        let l = old.lineage.as_mut().unwrap();
        l.hook = None;
        l.opener = None;
        let r = Recorded::from_event(&old).unwrap();
        assert_eq!((r.hook, r.opener), (hook_bit::FILE_OPEN, None));

        let mut bad = e.clone();
        bad.lineage.as_mut().unwrap().reason = Some("decode problem: unknown hook value 3".into());
        assert_eq!(Recorded::from_event(&bad), Err(Skip::DecodeProblem));
        let mut own = e.clone();
        own.lineage.as_mut().unwrap().object_class = Some(SELF_CLASS.into());
        assert_eq!(Recorded::from_event(&own), Err(Skip::SelfClass));
        own.lineage.as_mut().unwrap().object_class = Some("trueroot.unplaced".into());
        assert_eq!(Recorded::from_event(&own), Err(Skip::Unplaced));
        let mut odd = e;
        odd.lineage.as_mut().unwrap().hook = Some("no_such_hook".into());
        assert_eq!(Recorded::from_event(&odd), Err(Skip::Unreadable));
    }

    #[test]
    fn the_tally_groups_records_under_each_deny_rule() {
        let c = compiled();
        let mut replay = Replay::new(&c);
        let mut t = Tally::default();
        let t0 = Timestamp::now() - Duration::from_secs(3600);
        let at = |s: u64| t0 + Duration::from_secs(s);
        let key_path = "/home/u/.ssh/id_ed25519";
        let first = event(at(0), "/usr/bin/cat", key_path, ID, vec![Tag::Agent]);
        t.add(&mut replay, &first, &none);
        t.add(
            &mut replay,
            &event(at(60), "/usr/bin/cat", key_path, ID, vec![Tag::Agent]),
            &none,
        );
        t.add(
            &mut replay,
            &event(at(30), "/usr/bin/npm", key_path, ID, vec![Tag::PkgInstall]),
            &none,
        );
        t.add(
            &mut replay,
            &event(at(40), "/usr/bin/apt", key_path, ID, vec![Tag::PkgManager]),
            &none,
        );
        t.add(
            &mut replay,
            &event(at(50), "/usr/bin/cat", key_path, ID, vec![Tag::WebRuntime]),
            &none,
        );
        t.add(
            &mut replay,
            &event(
                at(55),
                "/usr/bin/cat",
                "/opt/elsewhere",
                key(996),
                vec![Tag::Agent],
            ),
            &none,
        );
        let mut own = event(at(56), "/usr/bin/cat", key_path, ID, vec![Tag::Agent]);
        own.lineage.as_mut().unwrap().object_class = Some(SELF_CLASS.into());
        t.add(&mut replay, &own, &none);

        let r = t.finish(&c);
        assert_eq!((r.records, r.allowed, r.no_match), (7, 1, 1));
        assert_eq!(r.skipped.self_class, 1);
        assert_eq!(r.opener_assumed, 0);
        assert_eq!(
            r.unresolved
                .iter()
                .map(|u| (u.reason, u.path.as_str(), u.count))
                .collect::<Vec<_>>(),
            [(Unresolved::NotInCandidate, "/opt/elsewhere", 1)]
        );
        // Every deny rule is listed, in rule id order, with or without rows.
        assert_eq!(
            r.rules
                .iter()
                .map(|x| (x.rule.as_str(), x.class.as_str(), x.mode, x.records))
                .collect::<Vec<_>>(),
            [
                ("decoy.read", "decoys", Mode::Audit, 0),
                ("keys.agent", "keys", Mode::Enforce, 2),
                ("keys.install", "keys", Mode::Audit, 1),
                ("units.agent", "units", Mode::Enforce, 0),
            ]
        );
        let g = &r.rules[1].groups;
        assert_eq!(g.len(), 1);
        assert_eq!(
            (g[0].executable.as_str(), g[0].path.as_str(), g[0].count),
            ("/usr/bin/cat", key_path, 2)
        );
        assert_eq!((g[0].first, g[0].last), (at(0), at(60)));
        assert_eq!(g[0].example, first.event.id);
        assert_eq!(g[0].hook, "file_open");
        assert_eq!(g[0].recorded, BTreeMap::from([("audit".to_owned(), 2)]));
        assert!(!g[0].opener_assumed);
    }

    #[test]
    fn an_assumed_opener_is_counted_and_shown_with_todays_answer() {
        let c = compiled();
        let mut replay = Replay::new(&c);
        let mut t = Tally::default();
        let mut e = event(
            Timestamp::now(),
            "/usr/bin/ssh",
            "/home/u/.ssh/id_ed25519",
            ID,
            vec![Tag::Agent],
        );
        e.lineage.as_mut().unwrap().opener = None;
        t.add(&mut replay, &e, &|_| vec![SSH]);
        let r = t.finish(&c);
        assert_eq!(r.opener_assumed, 1);
        let g = &r.rules[1].groups[0];
        assert!(g.opener_assumed);
        assert_eq!(
            g.if_opener_is_todays_executable.as_deref(),
            Some("excepted from rule keys.agent")
        );
    }

    #[test]
    fn an_uncertain_opener_is_counted_whatever_the_outcome() {
        let c = compiled();
        let mut replay = Replay::new(&c);
        let mut t = Tally::default();
        let mut by = |exe: &str, opener: InodeKey, today: InodeKey| {
            let mut e = event(
                Timestamp::now(),
                exe,
                "/home/u/.ssh/id_ed25519",
                ID,
                vec![Tag::Agent],
            );
            e.lineage.as_mut().unwrap().opener = Some(Opener {
                device: opener.dev.to_string(),
                inode: opener.ino.to_string(),
                foreign_code: false,
            });
            t.add(&mut replay, &e, &|_| vec![today]);
        };
        // Listed as a deny that today's `ssh` would not get.
        by("/usr/bin/ssh", key(900), SSH);
        // Not listed (excepted), and as uncertain.
        by("/usr/bin/cat", SSH, CAT);
        let r = t.finish(&c);
        assert_eq!((r.excepted, r.no_match), (1, 0));
        assert_eq!(r.opener_uncertain, 2);
        assert_eq!(r.opener_assumed, 0);
        let g = &r.rules[1].groups[0];
        assert!(g.opener_uncertain && !g.opener_assumed);
        assert_eq!(
            g.if_opener_is_todays_executable.as_deref(),
            Some("excepted from rule keys.agent")
        );
    }

    fn sig(policy: &str, rule: &str) -> String {
        watch_signatures(&parse(policy).unwrap())
            .into_iter()
            .find(|(id, _)| id == rule)
            .unwrap_or_else(|| panic!("no signature for {rule}"))
            .1
    }

    #[test]
    fn a_signature_covers_what_decides_whether_a_record_is_written() {
        let all = watch_signatures(&parse(POLICY).unwrap());
        let ids: Vec<&str> = all.iter().map(|(id, _)| id.as_str()).collect();
        // Every file rule, allow and untagged rules included, by id.
        assert_eq!(
            ids,
            [
                "decoy.read",
                "keys.agent",
                "keys.install",
                "keys.pm",
                "units.agent"
            ]
        );
        let base = sig(POLICY, "keys.agent");
        assert!(!base.is_empty() && base.len() <= 32, "{base}");
        // Not the mode, the action or the id.
        let same = POLICY
            .replacen("mode = \"enforce\"", "mode = \"audit\"", 1)
            .replace("id = \"keys.agent\"", "id = \"renamed\"");
        assert_eq!(sig(&same, "renamed"), base);
        // The tags, the exceptions, the class's hooks and its paths.
        for (from, to) in [
            ("tags = [\"AGENT\"]", "tags = [\"AGENT\", \"ORPHAN_OF\"]"),
            ("except_openers = [\"/usr/bin/ssh\"]", "except_openers = []"),
            (
                "id = \"keys\"\nhook = \"file_open\"",
                "id = \"keys\"\nhooks = [\"file_open\", \"write\"]",
            ),
            (
                "\"/home/u/.ssh/new_key\"]",
                "\"/home/u/.ssh/new_key\", \"/home/u/.ssh/more\"]",
            ),
        ] {
            assert!(POLICY.contains(from), "{from}");
            let changed = POLICY.replacen(from, to, 1);
            assert_ne!(sig(&changed, "keys.agent"), base, "{from} -> {to}");
        }
        // Two rules that differ only in their tags differ.
        assert_ne!(sig(POLICY, "keys.install"), base);
        // A path means another thing in policy version 1.
        let v2 = "version = 2\n[[object_class]]\nid = \"c\"\nhook = \"file_open\"\n\
                  paths = [\"/srv/decoy\"]\n[[rule]]\nid = \"r\"\nobject_class = \"c\"\n\
                  tags = [\"AGENT\"]\naction = \"deny\"\n";
        let v1 = v2.replacen("version = 2", "version = 1", 1);
        assert_ne!(sig(&v1, "r"), sig(v2, "r"));
    }

    const WEB_POLICY: &str = r#"
version = 2

[web]
roots = ["/srv/a"]

[[object_class]]
id = "config"
hook = "file_open"
paths = ["@web/wp-config.php"]
exclude = ["@web/cache/*"]

[[rule]]
id = "config.agent"
object_class = "config"
tags = ["AGENT"]
action = "deny"
"#;

    #[test]
    fn a_signature_covers_the_web_roots_its_class_is_expanded_with() {
        let base = sig(WEB_POLICY, "config.agent");
        // One more root is one more path the class reaches.
        let more = WEB_POLICY.replacen("[\"/srv/a\"]", "[\"/srv/a\", \"/srv/b\"]", 1);
        assert_ne!(more, WEB_POLICY);
        assert_ne!(sig(&more, "config.agent"), base);
        let other = WEB_POLICY.replacen("[\"/srv/a\"]", "[\"/srv/b\"]", 1);
        assert_ne!(sig(&other, "config.agent"), base);
        // The same paths, written out or with a root spelt another way.
        let slash = WEB_POLICY.replacen("[\"/srv/a\"]", "[\"/srv/a/\"]", 1);
        assert_eq!(sig(&slash, "config.agent"), base);
        let literal = WEB_POLICY
            .replacen("\"@web/wp-config.php\"", "\"/srv/a/wp-config.php\"", 1)
            .replacen("\"@web/cache/*\"", "\"/srv/a/cache/*\"", 1);
        assert_ne!(literal, WEB_POLICY);
        assert_eq!(sig(&literal, "config.agent"), base);
        // A root no class is expanded with changes nothing.
        let unused = POLICY.to_owned() + "\n[web]\nroots = [\"/srv/a\"]\n";
        assert_eq!(sig(&unused, "keys.agent"), sig(POLICY, "keys.agent"));
    }

    #[test]
    fn a_signature_covers_every_class_that_can_take_a_file_from_its_class() {
        // A second class on the key: the compiler gives the inode to
        // neither, so the policy records nothing for it.
        let shared = "\n[[object_class]]\nid = \"shared\"\nhook = \"file_open\"\n\
                      paths = [\"/home/u/.ssh/id_ed25519\"]\n";
        let overlap = POLICY.to_owned() + shared;
        let c = compile(&parse(&overlap).unwrap(), &Fake).unwrap();
        assert!(
            c.obj_class.iter().all(|(k, _)| *k != ID),
            "{:?}",
            c.obj_class
        );
        assert!(compiled().obj_class.iter().any(|(k, _)| *k == ID));
        // A candidate without the second class watches the key, which the
        // policy with it did not record: not the same signature.
        let base = sig(POLICY, "keys.agent");
        assert_ne!(sig(&overlap, "keys.agent"), base);
        // Any class can take a file from another one: its paths, its
        // exclusions and its id (classes claim in id order) all count.
        for (from, to) in [
            (
                "paths = [\"/etc/systemd/system/**\"]",
                "paths = [\"/etc/systemd/**\"]",
            ),
            ("exclude = [\"keep.conf\"]", "exclude = [\"*.conf\"]"),
            // The id, in the class and in its rule.
            ("\"units\"", "\"a-units\""),
        ] {
            assert!(POLICY.contains(from), "{from}");
            let changed = POLICY.replace(from, to);
            assert_ne!(sig(&changed, "keys.agent"), base, "{from} -> {to}");
        }
        // What decides no membership does not: another class's hooks.
        let hooks = POLICY.replacen(
            "hooks = [\"namespace\", \"write\"]",
            "hooks = [\"namespace\"]",
            1,
        );
        assert_ne!(hooks, POLICY);
        assert_eq!(sig(&hooks, "keys.agent"), base);
    }

    #[test]
    fn deny_rules_lists_tagged_and_untagged_deny_rules_with_their_signatures() {
        let p = parse(POLICY).unwrap();
        let got: Vec<(String, String)> = deny_rules(&p)
            .into_iter()
            .map(|r| {
                assert_eq!(r.signature, sig(POLICY, &r.rule));
                (r.rule, r.class)
            })
            .collect();
        let want = [
            ("decoy.read", "decoys"),
            ("keys.agent", "keys"),
            ("keys.install", "keys"),
            ("units.agent", "units"),
        ]
        .map(|(r, c)| (r.to_owned(), c.to_owned()));
        assert_eq!(got, want);
    }

    fn watched(rule: &str, signature: &str) -> WatchedRule {
        WatchedRule {
            rule: rule.into(),
            class: "keys".into(),
            signature: signature.into(),
        }
    }

    fn point(at: Timestamp, guarded: &[&str], kernel_lost: u64) -> CoveragePoint {
        CoveragePoint {
            at,
            watched: guarded.iter().map(|s| (*s).to_owned()).collect(),
            kernel_lost,
            userspace_lost: 0,
            store_degraded: false,
            t2: true,
            other_lost: [0; LOSS_COUNTERS.len()],
            walks_cut: 0,
            tamper: vec![],
            last_tamper: None,
            hooks_failed: vec![],
            after_crash: false,
        }
    }

    fn counts(of: &[Count]) -> Vec<(&str, u64)> {
        of.iter().map(|c| (c.name.as_str(), c.count)).collect()
    }

    #[test]
    fn evidence_counts_tamper_failed_hooks_and_the_other_loss_counters() {
        let until = Timestamp::now();
        let min = |m: u64| until - Duration::from_secs(60 * (4 - m));
        let since = min(0);
        let rules = [watched("keys.agent", "aa")];
        let hooks = ["file_open".to_owned(), "inode_unlink".to_owned()];
        let clean: Vec<CoveragePoint> = (0..=4).map(|m| point(min(m), &["aa"], 0)).collect();
        assert!(evidence(&clean, since, until, 60, &rules, &hooks).complete());

        let mut points = clean.clone();
        // seq_gap: 5, 8, then a restart and 2. telemetry stands still.
        for (p, gap) in points.iter_mut().zip([5, 8, 2, 2, 2]) {
            p.other_lost[0] = gap;
            p.other_lost[5] = 9;
        }
        let e = evidence(&points, since, until, 60, &rules, &hooks);
        assert_eq!(counts(&e.other_lost), [("kernel_drops.seq_gap", 5)]);
        assert!(!e.complete());

        // A cut ancestor walk is counted and is no loss.
        let mut points = clean.clone();
        points[4].walks_cut = 3;
        let e = evidence(&points, since, until, 60, &rules, &hooks);
        assert_eq!(e.walks_cut, 3);
        assert!(e.complete());

        // A crash that no counter shows.
        let mut points = clean.clone();
        points[2].after_crash = true;
        let e = evidence(&points, since, until, 60, &rules, &hooks);
        assert_eq!((e.after_crash_reports, e.gaps.len()), (1, 0));
        assert!(!e.complete());

        // One report shows no counter's rise.
        let e = evidence(&clean[4..], until, until, 60, &rules, &hooks);
        assert_eq!((e.reports, e.gaps.len()), (1, 0));
        assert!(!e.complete());

        let mut points = clean.clone();
        points[1].tamper = vec![Tamper::RingGap, Tamper::ObjectInTwoClasses];
        points[2].tamper = vec![Tamper::ObjectInTwoClasses];
        // Remembered from a tick in the window, and from one before it.
        points[3].last_tamper = Some(TamperRecord {
            kinds: vec![Tamper::LinksRemoved],
            at: min(2),
        });
        points[4].last_tamper = Some(TamperRecord {
            kinds: vec![Tamper::CanaryMissing],
            at: since - Duration::from_secs(1),
        });
        let e = evidence(&points, since, until, 60, &rules, &hooks);
        assert_eq!(
            counts(&e.tamper),
            [
                ("links_removed", 1),
                ("object_in_two_classes", 2),
                ("ring_gap", 1)
            ]
        );
        assert!(!e.complete());

        // Only a hook a deny rule's class listens on counts.
        let mut points = clean.clone();
        points[0].hooks_failed = vec!["socket_connect".into()];
        assert!(evidence(&points, since, until, 60, &rules, &hooks).complete());
        points[1].hooks_failed = vec!["inode_unlink".into(), "socket_connect".into()];
        let e = evidence(&points, since, until, 60, &rules, &hooks);
        assert_eq!(counts(&e.hooks_failed), [("inode_unlink", 1)]);
        assert!(!e.complete());

        // A class lists an ACL hook by its attribute hook's name. A report
        // with both failed counts once.
        let hooks = ["inode_setxattr".to_owned()];
        let mut points = clean.clone();
        points[0].hooks_failed = vec!["inode_remove_acl".into()];
        assert!(evidence(&points, since, until, 60, &rules, &hooks).complete());
        points[1].hooks_failed = vec!["inode_set_acl".into()];
        assert!(!evidence(&points, since, until, 60, &rules, &hooks).complete());
        points[2].hooks_failed = vec!["inode_setxattr".into(), "inode_set_acl".into()];
        let e = evidence(&points, since, until, 60, &rules, &hooks);
        assert_eq!(counts(&e.hooks_failed), [("inode_setxattr", 2)]);
    }

    #[test]
    fn evidence_is_complete_only_without_gaps_losses_and_unrecorded_rules() {
        let until = Timestamp::now();
        let min = |m: u64| until - Duration::from_secs(60 * (10 - m));
        let since = min(0);
        let classes = [watched("keys.agent", "aa")];
        let every_minute: Vec<CoveragePoint> =
            (0..=10).map(|m| point(min(m), &["aa", "zz"], 5)).collect();
        let e = evidence(&every_minute, since, until, 60, &classes, &[]);
        assert_eq!(e.reports, 11);
        assert_eq!(e.gaps, []);
        // A counter that does not move lost nothing in the window.
        assert_eq!((e.kernel_lost, e.userspace_lost), (0, 0));
        assert_eq!(
            e.rules,
            [RuleWatch {
                rule: "keys.agent".into(),
                class: "keys".into(),
                recorded_reports: 11
            }]
        );
        assert!(e.complete());

        // A rule whose signature no report lists (new tags, new hooks, an
        // untagged rule the record did not have, or reports from a daemon
        // that wrote no signatures) was not being recorded.
        let new = [watched("keys.agent", "aa"), watched("keys.new", "bb")];
        let e = evidence(&every_minute, since, until, 60, &new, &[]);
        assert_eq!(e.gaps, []);
        assert_eq!(
            e.rules
                .iter()
                .map(|r| (r.rule.as_str(), r.recorded_reports))
                .collect::<Vec<_>>(),
            [("keys.agent", 11), ("keys.new", 0)]
        );
        assert!(!e.complete());
        let unsigned: Vec<CoveragePoint> = (0..=10).map(|m| point(min(m), &[], 5)).collect();
        let e = evidence(&unsigned, since, until, 60, &classes, &[]);
        assert_eq!(e.rules[0].recorded_reports, 0);
        assert!(!e.complete());

        // Minutes 3 to 6 are missing: one gap, from report 2 to report 7.
        let holed: Vec<CoveragePoint> = every_minute
            .iter()
            .filter(|p| p.at <= min(2) || p.at >= min(7))
            .cloned()
            .collect();
        let e = evidence(&holed, since, until, 60, &classes, &[]);
        assert_eq!(
            e.gaps,
            [Gap {
                from: min(2),
                to: min(7)
            }]
        );
        assert!(!e.complete());

        // The record starts late and ends early.
        let e = evidence(&every_minute[4..7], since, until, 60, &classes, &[]);
        assert_eq!(
            e.gaps,
            [
                Gap {
                    from: since,
                    to: min(4)
                },
                Gap {
                    from: min(6),
                    to: until
                }
            ]
        );

        // No report at all: the whole window is a gap.
        let e = evidence(&[], since, until, 60, &classes, &[]);
        assert_eq!((e.reports, e.gaps.len()), (0, 1));
        assert!(!e.complete());
    }

    #[test]
    fn evidence_counts_losses_between_reports_and_across_a_restart() {
        let until = Timestamp::now();
        let min = |m: u64| until - Duration::from_secs(60 * (3 - m));
        let classes = [watched("keys.agent", "aa"), watched("units.agent", "bb")];
        let mut points = vec![
            point(min(0), &["aa", "bb"], 5),
            point(min(1), &["aa", "bb"], 8),
            // The daemon restarted: the counter starts again, and 2 is new.
            point(min(2), &["aa"], 2),
            point(min(3), &["aa"], 2),
        ];
        points[3].userspace_lost = 4;
        points[3].store_degraded = true;
        points[0].t2 = false;
        let e = evidence(&points, min(0), until, 60, &classes, &[]);
        assert_eq!(e.kernel_lost, 3 + 2);
        assert_eq!(e.userspace_lost, 4);
        assert_eq!((e.store_degraded_reports, e.below_t2_reports), (1, 1));
        assert_eq!(
            e.rules
                .iter()
                .map(|r| (r.rule.as_str(), r.recorded_reports))
                .collect::<Vec<_>>(),
            [("keys.agent", 4), ("units.agent", 2)]
        );
        assert!(!e.complete());
    }

    #[test]
    fn a_coverage_event_gives_its_rule_signatures_and_counters() {
        let at = Timestamp::now();
        let mut cov = Coverage {
            tier: "T2".into(),
            watched: vec!["aa".into(), "bb".into()],
            ..Coverage::default()
        };
        cov.kernel_drops.policy_match = 9;
        cov.userspace_drops.alerts = 2;
        cov.kernel_drops.seq_gap = 3;
        cov.kernel_drops.scratch_miss = 4;
        cov.kernel_drops.tgid_map_full = 5;
        cov.kernel_drops.argv_truncated = 6;
        cov.kernel_drops.exec_skipped = 11;
        cov.kernel_drops.fork_skipped = 98;
        cov.kernel_drops.ancestor_walk_truncated = 7;
        // 2 of the 10 are exec events detection did not evaluate.
        cov.userspace_drops.telemetry = 10;
        cov.detection = Some(trueroot_events::Detection {
            unevaluated: 2,
            ..Default::default()
        });
        cov.kernel_drops.dir_walk_truncated = 99;
        cov.tamper = vec![Tamper::RingGap];
        let last = TamperRecord {
            kinds: vec![Tamper::LinksRemoved],
            at,
        };
        cov.last_tamper = Some(last.clone());
        cov.after_crash = true;
        cov.hooks_failed = vec![trueroot_events::HookFailure {
            hook: "file_open".into(),
            reason: "did not attach".into(),
        }];
        let p = CoveragePoint::from_event(&Event::coverage(at, EventId::new_at(at), cov)).unwrap();
        assert_eq!(
            p,
            CoveragePoint {
                at,
                watched: vec!["aa".into(), "bb".into()],
                kernel_lost: 9,
                userspace_lost: 2,
                store_degraded: false,
                t2: true,
                other_lost: [3, 4, 5, 6, 11, 8],
                walks_cut: 7,
                tamper: vec![Tamper::RingGap],
                last_tamper: Some(last),
                hooks_failed: vec!["file_open".into()],
                after_crash: true,
            }
        );
    }
}
