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
use trueroot_common::{
    CLASS_EXCLUDED, DIR_WALK_DEPTH, DirClass, InodeKey, MAX_RULES_PER_CLASS, NameKey,
    UntaggedEntry, hook_bit,
};
use trueroot_events::{Effective, Event, EventId, Mode, ObjectState, Tag};
use trueroot_policy::{
    ACTION_DENY, CompiledPolicy, Decision, MODE_ENFORCE, SELF_CLASS, evaluate_name,
    evaluate_untagged,
};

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
    pub executable: String,
    pub opener: Option<InodeKey>,
    pub effective: Option<Effective>,
}

/// Why a stored `policy_match` is not replayed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Skip {
    /// The daemon could not decode the kernel record (`decode problem: ...`).
    DecodeProblem,
    /// On the built-in `trueroot.self` class, which no policy file defines.
    SelfClass,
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
            executable: e
                .process
                .as_ref()
                .map(|p| p.executable.clone())
                .unwrap_or_default(),
            opener: l
                .opener
                .as_ref()
                .and_then(|o| key_of(Some(&o.device), Some(&o.inode))),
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
    WouldDeny { rule: u32 },
    WouldAudit { rule: u32 },
    Allow { rule: u32 },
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
            return Err(Unresolved::NameOnly);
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
        if let Some(opener) = r.opener {
            return Decided {
                outcome: eval(opener),
                opener: OpenerBasis::Recorded,
            };
        }
        let assumed = eval(NO_OPENER);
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
    /// With `opener_assumed`: what the candidate decides when the opener is
    /// the file the executable's path names today, when that differs.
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
    pub no_match: u64,
    pub unresolved: Vec<UnresolvedGroup>,
    pub skipped: Skipped,
    /// Rows whose outcome assumes an opener (`Group::opener_assumed`).
    pub opener_assumed: u64,
}

/// Rule, executable, path, tag mask, hook, opener basis.
type GroupKey = (u32, String, String, u32, u32, OpenerBasis);

/// Collects decisions into the report.
#[derive(Default)]
pub struct Tally {
    records: u64,
    groups: BTreeMap<GroupKey, Group>,
    allowed: u64,
    no_match: u64,
    unresolved: BTreeMap<(Unresolved, String), UnresolvedGroup>,
    skipped: Skipped,
    opener_assumed: u64,
}

/// `deny by rule x`, `no match`, ...: an outcome in words.
fn words(c: &CompiledPolicy, o: Outcome) -> String {
    let name = |rule| c.rule_name(rule).unwrap_or("?").to_owned();
    match o {
        Outcome::WouldDeny { rule } => format!("deny by rule {}", name(rule)),
        Outcome::WouldAudit { rule } => format!("audit by rule {}", name(rule)),
        Outcome::Allow { rule } => format!("allow by rule {}", name(rule)),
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
            Err(Skip::DecodeProblem) => return self.skipped.decode_problem += 1,
            Err(Skip::Unreadable) => return self.skipped.unreadable += 1,
        };
        let d = replay.decide(&r, today);
        let rule = match d.outcome {
            Outcome::WouldDeny { rule } | Outcome::WouldAudit { rule } => rule,
            Outcome::Allow { .. } => return self.allowed += 1,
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
            if_opener_is_todays_executable: match d.opener {
                OpenerBasis::Assumed { today: Some(o) } => Some(words(replay.c, o)),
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
            no_match: self.no_match,
            unresolved: self.unresolved.into_values().collect(),
            skipped: self.skipped,
            opener_assumed: self.opener_assumed,
        }
    }
}

// ---------------------------------------------------------------------------
// Evidence

/// What one stored coverage event says about the record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoveragePoint {
    pub at: Timestamp,
    /// Classes of the policy then in force that a deny rule guarded.
    pub guarded: Vec<String>,
    /// `kernel_drops.policy_match`: match records the ring buffer refused.
    pub kernel_lost: u64,
    /// `userspace_drops.alerts`: alerts the store's queue refused.
    pub userspace_lost: u64,
    pub store_degraded: bool,
    /// The tier was T2: below it no file hook runs and nothing is recorded.
    pub t2: bool,
}

impl CoveragePoint {
    pub fn from_event(e: &Event) -> Option<Self> {
        let c = e.lineage.as_ref()?.coverage.as_ref()?;
        Some(Self {
            at: e.timestamp,
            guarded: c
                .objects
                .iter()
                .filter(|o| o.state != ObjectState::Uncovered)
                .map(|o| o.class.clone())
                .collect(),
            kernel_lost: c.kernel_drops.policy_match,
            userspace_lost: c.userspace_drops.alerts,
            store_degraded: c.store_degraded,
            t2: c.tier == "T2",
        })
    }
}

/// A stretch of the window with no coverage report.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Gap {
    pub from: Timestamp,
    pub to: Timestamp,
}

/// How many coverage reports listed a class as guarded by a deny rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ClassWatch {
    pub class: String,
    pub guarded_reports: u64,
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
    /// Alerts the store's queue refused between reports.
    pub userspace_lost: u64,
    /// Reports written while the store was degraded.
    pub store_degraded_reports: u64,
    /// Reports from a host below tier T2, where no file hook runs.
    pub below_t2_reports: u64,
    /// One entry per class of the candidate that has a deny rule.
    pub classes: Vec<ClassWatch>,
}

impl Evidence {
    /// Nothing here says a record is missing: no gap, no counted loss, and
    /// every class guarded in every report.
    pub fn complete(&self) -> bool {
        self.reports > 0
            && self.gaps.is_empty()
            && self.kernel_lost == 0
            && self.userspace_lost == 0
            && self.store_degraded_reports == 0
            && self.below_t2_reports == 0
            && self
                .classes
                .iter()
                .all(|c| c.guarded_reports == self.reports)
    }
}

/// Reads `points` (in time order) as evidence for `since..=until`.
/// `classes` are the candidate's classes that have a deny rule.
pub fn evidence(
    points: &[CoveragePoint],
    since: Timestamp,
    until: Timestamp,
    interval_s: u64,
    classes: &[String],
) -> Evidence {
    let mut points: Vec<&CoveragePoint> = points.iter().collect();
    points.sort_by_key(|p| p.at);
    let limit = jiff::SignedDuration::from_secs(i64::try_from(interval_s).unwrap_or(i64::MAX))
        .saturating_mul(2);
    let mut e = Evidence {
        reports: points.len() as u64,
        classes: classes
            .iter()
            .map(|class| ClassWatch {
                class: class.clone(),
                guarded_reports: 0,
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
    }
    for p in &points {
        e.store_degraded_reports += u64::from(p.store_degraded);
        e.below_t2_reports += u64::from(!p.t2);
        for c in &mut e.classes {
            c.guarded_reports += u64::from(p.guarded.contains(&c.class));
        }
    }
    e
}

/// The classes of `c` a deny rule guards, in class id order.
pub fn deny_classes(c: &CompiledPolicy) -> Vec<String> {
    let mut ids: Vec<u32> = c
        .rules
        .iter()
        .filter(|(_, set)| {
            let n = (set.n as usize).min(MAX_RULES_PER_CLASS);
            set.rules[..n].iter().any(|e| e.action == ACTION_DENY)
        })
        .map(|(id, _)| *id)
        .collect();
    ids.sort_unstable();
    ids.iter()
        .filter_map(|id| c.class_name(*id).map(str::to_owned))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use trueroot_events::{
        Coverage, EntityId, File, Lineage, ObjectCoverage, Opener, Process, Rule,
    };
    use trueroot_policy::{Matches, Resolver, compile, parse};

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

    /// A filesystem of literal paths.
    struct Fake;

    const FILES: &[(&str, InodeKey)] = &[
        ("/home/u/.ssh/id_ed25519", ID),
        ("/srv/decoy", DECOY),
        ("/etc/systemd/system/keep.conf", EXCLUDED),
    ];
    const DIRS: &[(&str, InodeKey)] = &[("/home/u/.ssh", SSH_DIR), ("/etc/systemd/system", UNITS)];

    impl Resolver for Fake {
        fn paths(&self, globs: &[String], exclude: &[String]) -> Matches {
            let hit = |list: &[String], path: &str| {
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
            };
            Matches {
                objects: FILES
                    .iter()
                    .filter(|(p, _)| hit(globs, p) && !hit(exclude, p))
                    .map(|(p, k)| (PathBuf::from(p), *k))
                    .collect(),
                escaped: Vec::new(),
            }
        }

        fn dirs(&self, globs: &[String]) -> Vec<(PathBuf, InodeKey)> {
            DIRS.iter()
                .filter(|(d, _)| globs.iter().any(|g| g.trim_end_matches('/') == *d))
                .map(|(d, k)| (PathBuf::from(d), *k))
                .collect()
        }

        fn parent_of(&self, path: &Path) -> Option<InodeKey> {
            let parent = path.parent()?.to_str()?;
            DIRS.iter().find(|(d, _)| *d == parent).map(|(_, k)| *k)
        }

        fn exe(&self, name: &str) -> Vec<InodeKey> {
            match name {
                "/usr/bin/ssh" => vec![SSH],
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
            executable: "/usr/bin/cat".into(),
            opener: Some(CAT),
            effective: Some(Effective::Audit),
        }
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
        let d = decide(&c, &rec());
        assert_eq!(d.opener, OpenerBasis::Recorded);
        // `ssh` is the rule's exception: nothing else matches AGENT.
        let d = decide(
            &c,
            &Recorded {
                opener: Some(SSH),
                ..rec()
            },
        );
        assert_eq!(
            (d.outcome, d.opener),
            (Outcome::NoMatch, OpenerBasis::Recorded)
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
                today: Some(Outcome::NoMatch)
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
            Some("no match")
        );
    }

    fn point(at: Timestamp, guarded: &[&str], kernel_lost: u64) -> CoveragePoint {
        CoveragePoint {
            at,
            guarded: guarded.iter().map(|s| (*s).to_owned()).collect(),
            kernel_lost,
            userspace_lost: 0,
            store_degraded: false,
            t2: true,
        }
    }

    #[test]
    fn evidence_is_complete_only_without_gaps_losses_and_unwatched_classes() {
        let until = Timestamp::now();
        let min = |m: u64| until - Duration::from_secs(60 * (10 - m));
        let since = min(0);
        let classes = ["keys".to_owned()];
        let every_minute: Vec<CoveragePoint> =
            (0..=10).map(|m| point(min(m), &["keys"], 5)).collect();
        let e = evidence(&every_minute, since, until, 60, &classes);
        assert_eq!(e.reports, 11);
        assert_eq!(e.gaps, []);
        // A counter that does not move lost nothing in the window.
        assert_eq!((e.kernel_lost, e.userspace_lost), (0, 0));
        assert_eq!(
            e.classes,
            [ClassWatch {
                class: "keys".into(),
                guarded_reports: 11
            }]
        );
        assert!(e.complete());

        // Minutes 3 to 6 are missing: one gap, from report 2 to report 7.
        let holed: Vec<CoveragePoint> = every_minute
            .iter()
            .filter(|p| p.at <= min(2) || p.at >= min(7))
            .cloned()
            .collect();
        let e = evidence(&holed, since, until, 60, &classes);
        assert_eq!(
            e.gaps,
            [Gap {
                from: min(2),
                to: min(7)
            }]
        );
        assert!(!e.complete());

        // The record starts late and ends early.
        let e = evidence(&every_minute[4..7], since, until, 60, &classes);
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
        let e = evidence(&[], since, until, 60, &classes);
        assert_eq!((e.reports, e.gaps.len()), (0, 1));
        assert!(!e.complete());
    }

    #[test]
    fn evidence_counts_losses_between_reports_and_across_a_restart() {
        let until = Timestamp::now();
        let min = |m: u64| until - Duration::from_secs(60 * (3 - m));
        let classes = ["keys".to_owned(), "units".to_owned()];
        let mut points = vec![
            point(min(0), &["keys", "units"], 5),
            point(min(1), &["keys", "units"], 8),
            // The daemon restarted: the counter starts again, and 2 is new.
            point(min(2), &["keys"], 2),
            point(min(3), &["keys"], 2),
        ];
        points[3].userspace_lost = 4;
        points[3].store_degraded = true;
        points[0].t2 = false;
        let e = evidence(&points, min(0), until, 60, &classes);
        assert_eq!(e.kernel_lost, 3 + 2);
        assert_eq!(e.userspace_lost, 4);
        assert_eq!((e.store_degraded_reports, e.below_t2_reports), (1, 1));
        assert_eq!(
            e.classes
                .iter()
                .map(|c| (c.class.as_str(), c.guarded_reports))
                .collect::<Vec<_>>(),
            [("keys", 4), ("units", 2)]
        );
        assert!(!e.complete());
    }

    #[test]
    fn a_coverage_event_gives_its_guarded_classes_and_counters() {
        let at = Timestamp::now();
        let mut cov = Coverage {
            tier: "T2".into(),
            ..Coverage::default()
        };
        cov.kernel_drops.policy_match = 9;
        cov.userspace_drops.alerts = 2;
        cov.objects = vec![
            ObjectCoverage {
                class: "keys".into(),
                state: ObjectState::Audit,
                reason: String::new(),
            },
            ObjectCoverage {
                class: "idle".into(),
                state: ObjectState::Uncovered,
                reason: String::new(),
            },
        ];
        let p = CoveragePoint::from_event(&Event::coverage(at, EventId::new_at(at), cov)).unwrap();
        assert_eq!(
            p,
            CoveragePoint {
                at,
                guarded: vec!["keys".into()],
                kernel_lost: 9,
                userspace_lost: 2,
                store_degraded: false,
                t2: true,
            }
        );
    }

    #[test]
    fn deny_classes_lists_classes_a_deny_rule_guards() {
        // `decoys` has only an untagged rule, which takes no rule slot.
        assert_eq!(deny_classes(&compiled()), ["keys", "units"]);
    }
}
