//! Building the scanner's events. Rule text never reaches an event: a rule
//! is named by its namespace and identifier only.

use std::path::Path;

use jiff::Timestamp;
use trueroot_events::{
    AvAction, Effective, Event, EventId, File, FileHash, Lineage, Rule, Scan, User,
};

use super::cache::SkipReason;
use super::dedup::Summary;
use super::engine::RuleMeta;
use super::quarantine::Sidecar;
use super::queue::Job;
use super::respond::Outcome;
use super::rules::Source;

/// The `rule` of an event: `<namespace>.<identifier>`, with the licence the
/// rule states for itself or, failing that, the one its file was imported
/// under.
pub fn rule_of(meta: &RuleMeta, src: Option<&Source>) -> Rule {
    Rule {
        id: format!("{}.{}", meta.namespace, meta.identifier),
        name: meta.identifier.clone(),
        ruleset: Some(meta.namespace.clone()),
        license: meta
            .license
            .clone()
            .or_else(|| src.map(|s| s.license.clone())),
        author: meta.author.clone(),
    }
}

fn file_of(job: &Job, size: Option<u64>, sha256: Option<String>) -> File {
    // No file system has device 0: this one could not be looked up.
    let known = job.key.dev != 0;
    File {
        path: job.path.display().to_string(),
        inode: known.then(|| job.key.ino.to_string()),
        device: known.then(|| job.key.dev.to_string()),
        size,
        hash: sha256.map(|sha256| FileHash { sha256 }),
        ..File::default()
    }
}

/// One scanner event. The process, user, tags and chain are those of the
/// event that asked for the scan; a sweep has none.
fn build(
    now: Timestamp,
    job: &Job,
    action: AvAction,
    file: File,
    rule: Option<Rule>,
    scan: Scan,
    effective: Effective,
) -> Event {
    let context = job.context.as_deref();
    // `Lineage::new` sets an empty tag list; without a process there is no
    // tags field at all.
    let mut lineage = Lineage::new(Vec::new());
    lineage.tags = None;
    if let Some(from) = context.and_then(|c| c.lineage.as_ref()) {
        lineage.tags = from.tags.clone();
        lineage.chain = from.chain.clone();
    }
    lineage.scan = Some(scan);
    Event::av(
        now,
        EventId::new_at(now),
        action,
        context.and_then(|c| c.process.clone()),
        context.and_then(|c| c.user.clone()),
        file,
        rule,
        effective,
        lineage,
    )
}

fn scan_of(job: &Job, epoch: u64) -> Scan {
    Scan {
        rules_epoch: Some(epoch),
        trigger: Some(job.trigger.as_str().to_owned()),
        ..Scan::default()
    }
}

/// `av_match`: a scan of `job`'s file found `rule`.
pub fn match_event(
    now: Timestamp,
    job: &Job,
    size: u64,
    sha256: Option<String>,
    rule: Rule,
    epoch: u64,
) -> Event {
    build(
        now,
        job,
        AvAction::Match,
        file_of(job, Some(size), sha256),
        Some(rule),
        scan_of(job, epoch),
        Effective::Audit,
    )
}

/// `av_hit`: `job` is an access to a file `rule` is already known to match.
/// The file was not read again, so the event carries no hash.
pub fn hit_event(now: Timestamp, job: &Job, size: u64, rule: Rule, epoch: u64) -> Event {
    build(
        now,
        job,
        AvAction::Hit,
        file_of(job, Some(size), None),
        Some(rule),
        scan_of(job, epoch),
        Effective::Audit,
    )
}

/// `av_skip`: `job`'s file was due a scan and got no verdict.
pub fn skip_event(
    now: Timestamp,
    job: &Job,
    reason: SkipReason,
    size: Option<u64>,
    epoch: u64,
) -> Event {
    let mut scan = scan_of(job, epoch);
    scan.skip_reason = Some(reason.as_str().to_owned());
    build(
        now,
        job,
        AvAction::Skip,
        file_of(job, size, None),
        None,
        scan,
        Effective::Audit,
    )
}

/// `av_quarantine`: the response to a match of `job`'s file went past an
/// alert (`o` says how far). Effective `denied`: the deny entry was the
/// first step.
pub fn quarantine_event(
    now: Timestamp,
    job: &Job,
    size: u64,
    sha256: Option<String>,
    rule: Option<Rule>,
    epoch: u64,
    o: &Outcome,
) -> Event {
    let mut scan = scan_of(job, epoch);
    scan.quarantine_id = o.quarantine_id.clone();
    scan.quarantine_error = o.quarantine_error.clone();
    scan.killed_pids = o.killed_pids.clone();
    scan.holders_remaining = Some(o.holders_remaining);
    build(
        now,
        job,
        AvAction::Quarantine,
        file_of(job, Some(size), sha256),
        rule,
        scan,
        Effective::Denied,
    )
}

/// `av_restore`: the item `sc` describes was put back at `to` by `user`.
pub fn restore_event(now: Timestamp, id: EventId, sc: &Sidecar, to: &Path, user: User) -> Event {
    let mut lineage = Lineage::new(Vec::new());
    lineage.tags = None;
    lineage.chain = sc.chain.clone();
    lineage.scan = Some(Scan {
        quarantine_id: Some(sc.id.clone()),
        ..Scan::default()
    });
    let file = File {
        path: to.display().to_string(),
        ..sidecar_file(sc)
    };
    Event::av(
        now,
        id,
        AvAction::Restore,
        None,
        Some(user),
        file,
        None,
        Effective::Audit,
        lineage,
    )
}

fn sidecar_file(sc: &Sidecar) -> File {
    File {
        path: sc.path.display().to_string(),
        inode: Some(sc.key.ino.to_string()),
        device: Some(sc.key.dev.to_string()),
        size: Some(sc.size),
        hash: Some(FileHash {
            sha256: sc.sha256.clone(),
        }),
        ..File::default()
    }
}

/// What deleted a quarantined item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PurgeTrigger {
    Retention,
    Operator,
}

impl PurgeTrigger {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Retention => "retention",
            Self::Operator => "operator",
        }
    }
}

/// `av_purge`: the item `sc` describes was deleted from the store.
pub fn purge_event(
    now: Timestamp,
    id: EventId,
    sc: &Sidecar,
    trigger: PurgeTrigger,
    user: Option<User>,
) -> Event {
    let mut lineage = Lineage::new(Vec::new());
    lineage.tags = None;
    lineage.chain = sc.chain.clone();
    lineage.scan = Some(Scan {
        trigger: Some(trigger.as_str().to_owned()),
        quarantine_id: Some(sc.id.clone()),
        ..Scan::default()
    });
    Event::av(
        now,
        id,
        AvAction::Purge,
        None,
        user,
        sidecar_file(sc),
        sc.rules.first().cloned(),
        Effective::Audit,
        lineage,
    )
}

/// The event that closes an interval of repeats of `base`.
pub fn summary_event(now: Timestamp, s: &Summary, base: &Event) -> Event {
    let mut e = base.clone();
    e.timestamp = now;
    e.event.id = EventId::new_at(now);
    if let Some(lineage) = &mut e.lineage {
        let scan = lineage.scan.get_or_insert_with(Scan::default);
        scan.repeat_count = Some(s.repeat_count);
        scan.first_event_id = Some(s.first_event_id);
    }
    e
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::av::dedup::DedupKey;
    use crate::av::engine::Engine;
    use crate::av::queue::{Priority, Trigger};
    use crate::av::respond::Action;
    use trueroot_common::InodeKey;
    use trueroot_events::{EntityId, Lineage, Process, Tag, User};

    fn ts(s: i64) -> Timestamp {
        Timestamp::from_second(1_800_000_000 + s).unwrap()
    }

    fn job(trigger: Trigger, context: Option<Event>) -> Job {
        Job {
            key: InodeKey {
                dev: 259,
                ino: 131_077,
            },
            path: "/home/user/Downloads/example".into(),
            trigger,
            priority: Priority::Normal,
            tgid: context.as_ref().map(|_| 4242),
            context: context.map(Box::new),
        }
    }

    fn exec_event() -> Event {
        let parent = EntityId::new("01234567-89ab", 4200, 900_000_000);
        let me = EntityId::new("01234567-89ab", 4242, 1_000_000_000);
        let mut lineage = Lineage::new(vec![Tag::Agent]);
        lineage.chain = vec![parent, me.clone()];
        lineage.policy_generation = Some(9);
        Event::process_exec(
            ts(0),
            EventId::new_at(ts(0)),
            Process {
                entity_id: me,
                pid: 4242,
                executable: "/home/user/Downloads/example".into(),
                args: vec!["example".into(), "--secret-looking-arg".into()],
                parent: None,
                exit_code: None,
            },
            Some(User::new("1000", "1000")),
            lineage,
        )
    }

    fn rule() -> Rule {
        rule_of(
            &RuleMeta {
                identifier: "example_rule".into(),
                namespace: "example-set".into(),
                author: Some("example author".into()),
                license: None,
            },
            None,
        )
    }

    #[test]
    fn sweep_match_has_no_process_and_says_sweep() {
        let e = match_event(
            ts(1),
            &job(Trigger::Sweep, None),
            8192,
            Some("ab".repeat(32)),
            rule(),
            7,
        );
        assert_eq!(e.event.action, "av_match");
        assert_eq!(e.event.kind, "alert");
        assert_eq!(e.event.category, ["malware"]);
        assert_eq!(e.timestamp, ts(1));
        assert!(e.process.is_none() && e.user.is_none());
        let file = e.file.unwrap();
        assert_eq!(file.path, "/home/user/Downloads/example");
        assert_eq!(file.inode.as_deref(), Some("131077"));
        assert_eq!(file.device.as_deref(), Some("259"));
        assert_eq!(file.size, Some(8192));
        assert_eq!(file.hash.unwrap().sha256, "ab".repeat(32));
        let lineage = e.lineage.unwrap();
        assert_eq!(lineage.tags, None, "no process, so no tags field");
        assert!(lineage.chain.is_empty());
        assert_eq!(lineage.effective, Some(Effective::Audit));
        let scan = lineage.scan.unwrap();
        assert_eq!(scan.trigger.as_deref(), Some("sweep"));
        assert_eq!(scan.rules_epoch, Some(7));
        assert_eq!(scan.skip_reason, None);
    }

    #[test]
    fn exec_match_copies_chain_from_context() {
        let ctx = exec_event();
        let e = match_event(
            ts(1),
            &job(Trigger::Exec, Some(ctx.clone())),
            1,
            None,
            rule(),
            7,
        );
        assert_eq!(e.process, ctx.process);
        assert_eq!(e.user, ctx.user);
        assert_ne!(e.event.id, ctx.event.id, "its own id");
        let (got, want) = (e.lineage.unwrap(), ctx.lineage.unwrap());
        assert_eq!(got.tags, want.tags);
        assert_eq!(got.chain, want.chain);
        assert_eq!(got.policy_generation, None, "not a policy decision");
        assert_eq!(got.scan.unwrap().trigger.as_deref(), Some("exec"));
        assert!(e.file.unwrap().hash.is_none());
    }

    #[test]
    fn skip_event_names_the_reason_and_has_no_rule() {
        let e = skip_event(
            ts(1),
            &job(Trigger::Sweep, None),
            SkipReason::Size,
            Some(1 << 29),
            7,
        );
        assert_eq!(e.event.action, "av_skip");
        assert_eq!(e.event.kind, "event", "no rule matched: not an alert");
        assert_eq!(e.event.category, ["malware"]);
        assert!(e.rule.is_none());
        assert_eq!(e.file.unwrap().size, Some(1 << 29));
        let scan = e.lineage.unwrap().scan.unwrap();
        assert_eq!(scan.skip_reason.as_deref(), Some("size"));
        assert_eq!(scan.trigger.as_deref(), Some("sweep"));
    }

    #[test]
    fn summary_repeats_the_base_event_with_the_count() {
        let base = match_event(ts(1), &job(Trigger::Sweep, None), 1, None, rule(), 7);
        let s = Summary {
            key: DedupKey::Rule {
                key: InodeKey { dev: 259, ino: 1 },
                file: 0,
                rule: 0,
                done: Action::AlertOnly,
                item: None,
            },
            repeat_count: 349,
            first_event_id: base.event.id,
        };
        let e = summary_event(ts(61), &s, &base);
        assert_eq!(e.timestamp, ts(61));
        assert_ne!(e.event.id, base.event.id);
        assert_eq!(e.event.action, "av_match");
        assert_eq!(e.rule, base.rule);
        assert_eq!(e.file, base.file);
        let scan = e.lineage.unwrap().scan.unwrap();
        assert_eq!(scan.repeat_count, Some(349));
        assert_eq!(scan.first_event_id, Some(base.event.id));
        assert_eq!(scan.rules_epoch, Some(7));
    }

    #[test]
    fn rule_licence_falls_back_to_the_source() {
        let src = Source {
            name: "example-set".into(),
            license: "Apache-2.0".into(),
            origin: "/root/example-set.yar".into(),
            sha256: "00".into(),
            imported_at: ts(0),
        };
        let mut meta = RuleMeta {
            identifier: "example_rule".into(),
            namespace: "example-set".into(),
            author: None,
            license: None,
        };
        let r = rule_of(&meta, Some(&src));
        assert_eq!(r.id, "example-set.example_rule");
        assert_eq!(r.name, "example_rule");
        assert_eq!(r.ruleset.as_deref(), Some("example-set"));
        assert_eq!(r.license.as_deref(), Some("Apache-2.0"));
        assert_eq!(r.author, None);
        meta.license = Some("MIT".into());
        meta.author = Some("someone".into());
        let r = rule_of(&meta, Some(&src));
        assert_eq!(r.license.as_deref(), Some("MIT"), "the rule's own wins");
        assert_eq!(r.author.as_deref(), Some("someone"));
        assert_eq!(rule_of(&meta, None).license.as_deref(), Some("MIT"));
        meta.license = None;
        assert_eq!(rule_of(&meta, None).license, None);
    }

    #[test]
    fn no_rule_text_in_any_event() {
        let text = "rule example_rule { meta: author = \"example author\" \
             description = \"UNIQUE-DESCRIPTION-TEXT\" \
             strings: $needle = \"TRUEROOT-AV-TEST-MARKER\" condition: $needle }";
        let engine = Engine::compile(&[("example-set".into(), text.into())]).unwrap();
        let rule = rule_of(&engine.rules()[0], None);
        let base = match_event(
            ts(1),
            &job(Trigger::Exec, Some(exec_event())),
            1,
            None,
            rule,
            7,
        );
        let s = Summary {
            key: DedupKey::Rule {
                key: InodeKey { dev: 259, ino: 1 },
                file: 0,
                rule: 0,
                done: Action::AlertOnly,
                item: None,
            },
            repeat_count: 2,
            first_event_id: base.event.id,
        };
        let events = [
            summary_event(ts(61), &s, &base),
            skip_event(
                ts(1),
                &job(Trigger::Sweep, None),
                SkipReason::Timeout,
                None,
                7,
            ),
            base,
        ];
        for e in events {
            let json = serde_json::to_string(&e).unwrap();
            for part in [
                "TRUEROOT-AV-TEST-MARKER",
                "UNIQUE-DESCRIPTION-TEXT",
                "$needle",
                "condition",
                "strings",
            ] {
                assert!(!json.contains(part), "{part} in {json}");
            }
        }
    }
}
