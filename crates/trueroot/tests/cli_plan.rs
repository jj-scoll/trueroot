//! `trueroot plan` against a fixture store, run as the real binary. Every
//! time is derived from the clock at the start of the test.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::Arc,
    time::{Duration, SystemTime},
};

use jiff::Timestamp;
use trueroot::{
    clock::FakeClock,
    policy_maps::compile_source,
    store::{Store, StoreConfig},
    watched,
};
use trueroot_common::{DIR_WALK_DEPTH, InodeKey, OBJ_CLASS_MAX, fsid};
use trueroot_events::{
    Coverage, Detection, EntityId, Event, EventId, HookFailure, Lineage, ObjectCoverage,
    ObjectState, Opener, Process, Tag, Tamper, TamperRecord,
    ecs::{Effective, File, Rule},
};
use trueroot_policy::FsResolver;

struct Env {
    dir: tempfile::TempDir,
    now: Timestamp,
}

/// What one fixture record says.
struct Match<'a> {
    ago_s: u64,
    exe: &'a str,
    path: &'a str,
    object: Option<InodeKey>,
    tags: Vec<Tag>,
    opener: Option<InodeKey>,
}

impl Env {
    /// A state and run directory, a guarded file, an excepted tool, and a
    /// candidate with one enforce rule on the file.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for d in ["state", "run", "guarded", "bin"] {
            fs::create_dir(root.join(d)).unwrap();
        }
        for (file, text) in [("guarded/secret", "s"), ("bin/tool", "t"), ("bin/cat", "c")] {
            fs::write(root.join(file), text).unwrap();
        }
        let env = Self {
            dir,
            now: Timestamp::now(),
        };
        env.configure("30");
        fs::write(env.candidate(), env.policy("enforce")).unwrap();
        env
    }

    fn configure(&self, retention_days: &str) {
        let root = self.dir.path();
        let cfg = format!(
            "state_dir = {:?}\nrun_dir = {:?}\nretention_days = {retention_days}\n",
            root.join("state"),
            root.join("run"),
        );
        fs::write(root.join("config.toml"), cfg).unwrap();
    }

    fn path(&self, rel: &str) -> String {
        self.dir.path().join(rel).to_str().unwrap().to_owned()
    }

    fn candidate(&self) -> PathBuf {
        self.dir.path().join("candidate.toml")
    }

    fn policy(&self, mode: &str) -> String {
        format!(
            r#"version = 2

[[object_class]]
id = "secrets"
hook = "file_open"
paths = [{secret:?}]

[[rule]]
id = "secrets.agent"
object_class = "secrets"
tags = ["AGENT"]
action = "deny"
mode = "{mode}"
except_openers = [{tool:?}]
"#,
            secret = self.path("guarded/secret"),
            tool = self.path("bin/tool"),
        )
    }

    fn key(&self, rel: &str) -> InodeKey {
        fsid::inode_key_for(&self.dir.path().join(rel)).unwrap()
    }

    fn at(&self, ago_s: u64) -> Timestamp {
        self.now - Duration::from_secs(ago_s)
    }

    fn event(&self, m: &Match) -> Event {
        let at = self.at(m.ago_s);
        let mut l = Lineage::new(m.tags.clone());
        l.object_class = Some("secrets".into());
        l.hook = Some("file_open".into());
        l.opener = m.opener.map(|k| Opener {
            device: k.dev.to_string(),
            inode: k.ino.to_string(),
            foreign_code: false,
        });
        Event::policy_match(
            at,
            EventId::new_at(at),
            Process {
                entity_id: EntityId::new("0123456789abcdef", 7, 1_007),
                pid: 7,
                executable: m.exe.into(),
                args: vec![],
                parent: None,
                exit_code: None,
            },
            None,
            File {
                path: m.path.into(),
                inode: m.object.map(|k| k.ino.to_string()),
                device: m.object.map(|k| k.dev.to_string()),
                ..File::default()
            },
            Rule {
                id: "recorded.rule".into(),
                name: "recorded.rule".into(),
                ruleset: None,
                license: None,
                author: None,
            },
            Effective::Audit,
            l,
        )
    }

    /// A coverage report every minute of the last `minutes`, at tier T2,
    /// from a daemon whose policy was the usual one in audit mode.
    fn coverage(&self, minutes: u64) -> Vec<Event> {
        self.coverage_of(&self.policy("audit"), minutes)
    }

    /// What the daemon writes down when it applies `policy`, as of `ago_s`
    /// ago.
    fn applied(&self, policy: &str, ago_s: u64) {
        let dir = self.dir.path().join("state/policy");
        let (p, c) = compile_source(policy, &Default::default()).unwrap();
        let files = FsResolver::new(Vec::new()).unwrap();
        watched::record(&dir, &p, &c, &files);
        let file = dir.join(watched::FILE);
        let text = fs::read_to_string(&file).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let (now, then) = (&v["applied_at"], self.at(ago_s).to_string());
        fs::write(&file, text.replace(now.as_str().unwrap(), &then)).unwrap();
    }

    /// Another file at `rel`, as an editor saves one.
    fn replace(&self, rel: &str) {
        let new = self.dir.path().join("new");
        fs::write(&new, "new").unwrap();
        fs::rename(&new, self.dir.path().join(rel)).unwrap();
    }

    /// As [`Self::coverage`], from a daemon whose policy was `recorded`,
    /// applied two hours ago.
    fn coverage_of(&self, recorded: &str, minutes: u64) -> Vec<Event> {
        self.applied(recorded, 7200);
        let recorded = trueroot_policy::parse(recorded).unwrap();
        let watched: Vec<String> = trueroot::replay::watch_signatures(&recorded)
            .into_iter()
            .map(|(_, signature)| signature)
            .collect();
        (0..=minutes)
            .map(|m| {
                let at = self.at(60 * m);
                Event::coverage(
                    at,
                    EventId::new_at(at),
                    Coverage {
                        tier: "T2".into(),
                        watched: watched.clone(),
                        objects: vec![ObjectCoverage {
                            class: "secrets".into(),
                            state: ObjectState::Audit,
                            reason: String::new(),
                        }],
                        ..Coverage::default()
                    },
                )
            })
            .collect()
    }

    fn fill(&self, events: Vec<Event>) {
        let store = Store::open(
            StoreConfig {
                dir: self.dir.path().join("state/store"),
                retention_days: 30,
                max_bytes: u64::MAX,
            },
            Arc::new(FakeClock::new(self.now)),
        )
        .unwrap();
        let h = store.handle();
        for e in events {
            h.submit(e);
        }
        store.flush();
    }

    /// Three AGENT opens of the secret through `cat` with the opener
    /// recorded, one open by a tag no rule names, and an hour of coverage.
    fn fill_usual(&self) -> EventId {
        let secret = self.path("guarded/secret");
        let cat = self.path("bin/cat");
        let agent = |ago_s| Match {
            ago_s,
            exe: &cat,
            path: &secret,
            object: Some(self.key("guarded/secret")),
            tags: vec![Tag::Agent],
            opener: Some(self.key("bin/cat")),
        };
        let first = self.event(&agent(1800));
        let id = first.event.id;
        let mut events = vec![
            first,
            self.event(&agent(1200)),
            self.event(&agent(600)),
            self.event(&Match {
                tags: vec![Tag::PkgInstall],
                ..agent(900)
            }),
        ];
        events.extend(self.coverage(61));
        self.fill(events);
        id
    }

    fn plan(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_trueroot"))
            .arg("plan")
            .args(args)
            .arg("--config")
            .arg(self.dir.path().join("config.toml"))
            .output()
            .unwrap()
    }
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8(o.stderr.clone()).unwrap()
}

#[test]
fn plan_lists_what_the_candidate_would_deny_by_rule() {
    let env = Env::new();
    let first = env.fill_usual();
    let candidate = env.candidate();
    let out = env.plan(&["--since", "1h", "--policy", candidate.to_str().unwrap()]);
    let s = stdout(&out);
    assert_eq!(code(&out), 0, "stdout: {s}\nstderr: {}", stderr(&out));
    assert!(
        s.contains("rule secrets.agent (class secrets, enforce): would deny 3"),
        "{s}"
    );
    assert!(s.contains(&env.path("bin/cat")), "{s}");
    assert!(s.contains(&env.path("guarded/secret")), "{s}");
    assert!(s.contains("[AGENT] file_open"), "{s}");
    assert!(s.contains("recorded then: audit 3"), "{s}");
    assert!(s.contains(&format!("trueroot explain {first}")), "{s}");
    assert!(s.contains("no rule matched: 1"), "{s}");
    assert!(s.contains("as written"), "{s}");
    assert!(s.contains("Evidence is complete"), "{s}");
    assert!(s.contains("Limits of this replay"), "{s}");
    println!("{s}");
}

#[test]
fn plan_json_carries_the_same_data() {
    let env = Env::new();
    let first = env.fill_usual();
    let candidate = env.candidate();
    let out = env.plan(&[
        "--since",
        "1h",
        "--json",
        "--policy",
        candidate.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["complete"], true, "{v:#}");
    assert_eq!(v["records"], 4);
    assert_eq!(v["no_match"], 1);
    let rule = &v["rules"][0];
    assert_eq!(rule["rule"], "secrets.agent");
    assert_eq!(rule["mode"], "enforce");
    assert_eq!(rule["records"], 3);
    let g = &rule["groups"][0];
    assert_eq!(g["count"], 3);
    assert_eq!(g["executable"], env.path("bin/cat"));
    assert_eq!(g["example"], first.to_string());
    assert_eq!(g["recorded"]["audit"], 3);
    // One report a minute; the one exactly an hour old is just outside.
    assert_eq!(v["evidence"]["reports"], 60);
    assert_eq!(v["evidence"]["rules"][0]["rule"], "secrets.agent");
    assert_eq!(v["evidence"]["rules"][0]["recorded_reports"], 60);
    assert_eq!(v["opener_uncertain"], 0);
}

#[test]
fn plan_without_a_policy_file_promotes_the_policy_in_force() {
    let env = Env::new();
    env.fill_usual();
    // The policy in force audits; as written it would only report.
    let active = env.dir.path().join("state/policy/active.toml");
    fs::create_dir_all(active.parent().unwrap()).unwrap();
    fs::write(&active, env.policy("audit")).unwrap();

    let out = env.plan(&["--since", "1h", "--policy", active.to_str().unwrap()]);
    let s = stdout(&out);
    assert_eq!(code(&out), 0, "stdout: {s}\nstderr: {}", stderr(&out));
    assert!(
        s.contains("rule secrets.agent (class secrets, audit): would audit 3"),
        "{s}"
    );

    let out = env.plan(&["--since", "1h"]);
    let s = stdout(&out);
    assert_eq!(code(&out), 0, "stdout: {s}\nstderr: {}", stderr(&out));
    assert!(s.contains("promoted to enforce"), "{s}");
    assert!(
        s.contains("rule secrets.agent (class secrets, enforce): would deny 3"),
        "{s}"
    );
}

#[test]
fn plan_exits_1_and_says_where_the_evidence_is_incomplete() {
    let env = Env::new();
    let secret = env.path("guarded/secret");
    let tool = env.path("bin/tool");
    env.fill(vec![
        // Recorded by a daemon that did not store the opener, by the tool
        // the rule excepts.
        env.event(&Match {
            ago_s: 600,
            exe: &tool,
            path: &secret,
            object: Some(env.key("guarded/secret")),
            tags: vec![Tag::Agent],
            opener: None,
        }),
        // A bare name on an inode the candidate does not key.
        env.event(&Match {
            ago_s: 500,
            exe: "/usr/bin/cat",
            path: "ghost",
            object: Some(InodeKey { dev: 1, ino: 2 }),
            tags: vec![Tag::Agent],
            opener: Some(InodeKey { dev: 1, ino: 1 }),
        }),
    ]);
    let candidate = env.candidate();
    let out = env.plan(&["--since", "1h", "--policy", candidate.to_str().unwrap()]);
    let s = stdout(&out);
    assert_eq!(code(&out), 1, "stdout: {s}\nstderr: {}", stderr(&out));
    assert!(s.contains("would deny 1"), "{s}");
    assert!(s.contains("opener not recorded"), "{s}");
    assert!(
        s.contains("today's file at that path: excepted from rule secrets.agent"),
        "the tool is the rule's exception today: {s}"
    );
    assert!(s.contains("unresolved: 1"), "{s}");
    assert!(s.contains("ghost"), "{s}");
    assert!(s.contains("Evidence is INCOMPLETE"), "{s}");
    assert!(s.contains("no coverage report"), "{s}");
}

/// The usual candidate plus `more` (rules and classes), as a file.
fn candidate_with(env: &Env, more: &str) -> PathBuf {
    let file = env.dir.path().join("more.toml");
    fs::write(&file, env.policy("enforce") + more).unwrap();
    file
}

#[test]
fn a_rule_the_record_did_not_watch_is_not_replayable() {
    let env = Env::new();
    env.fill_usual();
    // The class existed all along; this rule's tags were never recorded.
    let file = candidate_with(
        &env,
        r#"
[[rule]]
id = "secrets.web"
object_class = "secrets"
tags = ["WEB_RUNTIME"]
action = "deny"
mode = "enforce"
"#,
    );
    let out = env.plan(&["--since", "1h", "--policy", file.to_str().unwrap()]);
    let s = stdout(&out);
    assert_eq!(code(&out), 1, "stdout: {s}\nstderr: {}", stderr(&out));
    assert!(
        s.contains("rule secrets.web (class secrets, enforce): would deny 0"),
        "{s}"
    );
    assert!(
        s.contains("NOT RECORDED in 60 of 60 coverage reports"),
        "{s}"
    );
    assert!(
        s.contains("rule secrets.web: recorded in 0 of 60 reports"),
        "{s}"
    );
    // The rule that was recorded is still replayed, and says so.
    assert!(s.contains("would deny 3"), "{s}");
    assert!(
        s.contains("rule secrets.agent: recorded in 60 of 60 reports"),
        "{s}"
    );
    assert!(s.contains("Evidence is INCOMPLETE"), "{s}");
    assert!(
        s.contains("rule secrets.web was being recorded in 0 of 60 coverage reports"),
        "{s}"
    );

    let out = env.plan(&[
        "--since",
        "1h",
        "--json",
        "--policy",
        file.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 1);
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["complete"], false);

    // Other hooks on the class change what the usual rule records too.
    let hooks = env.dir.path().join("hooks.toml");
    let src = env
        .policy("enforce")
        .replace("hook = \"file_open\"", "hooks = [\"file_open\", \"write\"]");
    assert_ne!(src, env.policy("enforce"));
    fs::write(&hooks, src).unwrap();
    let out = env.plan(&["--since", "1h", "--policy", hooks.to_str().unwrap()]);
    let s = stdout(&out);
    assert_eq!(code(&out), 1, "stdout: {s}\nstderr: {}", stderr(&out));
    assert!(
        s.contains("rule secrets.agent: recorded in 0 of 60 reports"),
        "{s}"
    );
}

#[test]
fn an_untagged_rule_the_record_did_not_watch_is_not_replayable() {
    let env = Env::new();
    env.fill_usual();
    fs::write(env.dir.path().join("guarded/decoy"), "d").unwrap();
    let file = candidate_with(
        &env,
        &format!(
            r#"
[[object_class]]
id = "decoys"
hook = "file_open"
paths = [{decoy:?}]

[[rule]]
id = "decoy.read"
object_class = "decoys"
untagged_paths = [{decoy:?}]
action = "deny"
"#,
            decoy = env.path("guarded/decoy")
        ),
    );
    let out = env.plan(&["--since", "1h", "--policy", file.to_str().unwrap()]);
    let s = stdout(&out);
    assert_eq!(code(&out), 1, "stdout: {s}\nstderr: {}", stderr(&out));
    assert!(
        s.contains("rule decoy.read (class decoys, audit): would audit 0"),
        "{s}"
    );
    assert!(
        s.contains("rule decoy.read: recorded in 0 of 60 reports"),
        "{s}"
    );
    assert!(s.contains("Evidence is INCOMPLETE"), "{s}");
}

#[test]
fn reports_without_rule_signatures_do_not_count_as_recorded() {
    let env = Env::new();
    // What a daemon from before the signatures wrote.
    let mut events = env.coverage(61);
    for e in &mut events {
        let c = e.lineage.as_mut().unwrap().coverage.as_mut().unwrap();
        c.watched.clear();
    }
    env.fill(events);
    let candidate = env.candidate();
    let out = env.plan(&["--since", "1h", "--policy", candidate.to_str().unwrap()]);
    let s = stdout(&out);
    assert_eq!(code(&out), 1, "stdout: {s}\nstderr: {}", stderr(&out));
    assert!(
        s.contains("rule secrets.agent: recorded in 0 of 60 reports"),
        "{s}"
    );
}

/// `plan` of `candidate` over an hour recorded under `recorded`, with no
/// match in it: the exit code and the output.
fn plan_after(env: &Env, recorded: &str, candidate: &str) -> (i32, String) {
    env.fill(env.coverage_of(recorded, 61));
    let file = env.dir.path().join("after.toml");
    fs::write(&file, candidate).unwrap();
    let out = env.plan(&["--since", "1h", "--policy", file.to_str().unwrap()]);
    let s = stdout(&out);
    (code(&out), format!("{s}\nstderr: {}", stderr(&out)))
}

#[test]
fn a_web_root_the_record_did_not_have_is_not_replayable() {
    let env = Env::new();
    fs::create_dir(env.dir.path().join("more")).unwrap();
    fs::write(env.dir.path().join("more/secret"), "s").unwrap();
    // The class is written relative to the web roots, and the candidate
    // differs from the recording policy in one more root only.
    let policy = |roots: &[&str]| {
        let roots: Vec<String> = roots.iter().map(|r| env.path(r)).collect();
        format!("{}\n[web]\nroots = {roots:?}\n", env.policy("enforce")).replace(
            &format!("{:?}", env.path("guarded/secret")),
            "\"@web/secret\"",
        )
    };
    let recorded = policy(&["guarded"]);
    assert!(recorded.contains("paths = [\"@web/secret\"]"), "{recorded}");
    let (code, s) = plan_after(&env, &recorded, &policy(&["guarded", "more"]));
    assert_eq!(code, 1, "{s}");
    assert!(
        s.contains("rule secrets.agent: recorded in 0 of 60 reports"),
        "{s}"
    );
    assert!(s.contains("Evidence is INCOMPLETE"), "{s}");
}

#[test]
fn the_same_web_roots_are_replayable() {
    let env = Env::new();
    let recorded = format!(
        "{}\n[web]\nroots = [{:?}]\n",
        env.policy("audit"),
        env.path("guarded")
    )
    .replace(
        &format!("{:?}", env.path("guarded/secret")),
        "\"@web/secret\"",
    );
    let candidate = recorded.replace("mode = \"audit\"", "mode = \"enforce\"");
    assert_ne!(candidate, recorded);
    let (code, s) = plan_after(&env, &recorded, &candidate);
    assert_eq!(code, 0, "{s}");
    assert!(
        s.contains("rule secrets.agent: recorded in 60 of 60 reports"),
        "{s}"
    );
}

#[test]
fn a_class_the_candidate_drops_is_not_replayable() {
    let env = Env::new();
    // The recording policy had a second class on the secret, so the file
    // was in neither class and nothing on it was recorded.
    let recorded = format!(
        "{}\n[[object_class]]\nid = \"shared\"\nhook = \"file_open\"\npaths = [{:?}]\n",
        env.policy("audit"),
        env.path("guarded/secret"),
    );
    let (code, s) = plan_after(&env, &recorded, &env.policy("enforce"));
    assert_eq!(code, 1, "{s}");
    assert!(
        s.contains("rule secrets.agent: recorded in 0 of 60 reports"),
        "{s}"
    );
    assert!(s.contains("Evidence is INCOMPLETE"), "{s}");
}

/// `plan --since 1h` of the usual candidate after an hour of coverage
/// reports, each changed by `change`, which gets the report's age in
/// minutes (0 is the newest).
fn plan_with(change: impl Fn(u64, &mut Coverage)) -> (i32, String) {
    let env = Env::new();
    let mut events = env.coverage(61);
    for (age, e) in events.iter_mut().enumerate() {
        change(
            age as u64,
            e.lineage.as_mut().unwrap().coverage.as_mut().unwrap(),
        );
    }
    env.fill(events);
    let candidate = env.candidate();
    let out = env.plan(&["--since", "1h", "--policy", candidate.to_str().unwrap()]);
    let s = stdout(&out);
    (code(&out), format!("{s}\nstderr: {}", stderr(&out)))
}

#[test]
fn an_unchanged_hour_of_reports_is_complete() {
    let (code, s) = plan_with(|_, _| {});
    assert_eq!(code, 0, "{s}");
}

#[test]
fn a_report_with_tamper_is_incomplete_and_named() {
    // A hard link had one inode in two classes while the record was made,
    // so neither class held it: a candidate with the same text has the same
    // signatures and would watch the file once the link is gone.
    for kind in [
        Tamper::ObjectInTwoClasses,
        Tamper::RingGap,
        Tamper::LinksRemoved,
        Tamper::LinksReplaced,
        Tamper::CanaryMissing,
        Tamper::TraceViewFiltered,
        Tamper::SymbolViewFiltered,
    ] {
        let (code, s) = plan_with(|age, c| {
            if (10..13).contains(&age) {
                c.tamper = vec![kind];
            }
        });
        assert_eq!(code, 1, "{kind:?}: {s}");
        assert!(s.contains("Evidence is INCOMPLETE"), "{kind:?}: {s}");
        assert!(
            s.contains(&format!(
                "3 coverage report(s) with tamper {}",
                kind.as_str()
            )),
            "{kind:?}: {s}"
        );
    }
}

#[test]
fn a_tamper_the_daemon_latched_in_the_window_is_incomplete() {
    // No report carries the tamper itself; the newer ones remember it.
    let at = Timestamp::now() - Duration::from_secs(20 * 60);
    let (code, s) = plan_with(|age, c| {
        if age < 20 {
            c.last_tamper = Some(TamperRecord {
                kinds: vec![Tamper::LinksRemoved],
                at,
            });
        }
    });
    assert_eq!(code, 1, "{s}");
    assert!(
        s.contains("20 coverage report(s) with tamper links_removed"),
        "{s}"
    );

    // One from before the window says nothing about it.
    let at = Timestamp::now() - Duration::from_secs(3 * 3600);
    let (code, s) = plan_with(|_, c| {
        c.last_tamper = Some(TamperRecord {
            kinds: vec![Tamper::LinksRemoved],
            at,
        });
    });
    assert_eq!(code, 0, "{s}");
}

#[test]
fn a_crash_in_the_window_is_incomplete_and_named() {
    // Every minute has its report and no counter moves: only the first
    // report of the daemon after the crash tells.
    let (code, s) = plan_with(|age, c| c.after_crash = age == 20);
    assert_eq!(code, 1, "{s}");
    assert!(s.contains("Evidence is INCOMPLETE"), "{s}");
    assert!(s.contains("1 coverage report(s) with after_crash"), "{s}");

    // The report of 61 minutes ago is not in the window.
    let (code, s) = plan_with(|age, c| c.after_crash = age == 61);
    assert_eq!(code, 0, "{s}");
}

#[test]
fn a_kernel_or_daemon_counter_of_lost_records_that_rises_is_incomplete() {
    type Field = fn(&mut Coverage) -> &mut u64;
    let counters: [(&str, Field); 6] = [
        ("kernel_drops.seq_gap", |c| &mut c.kernel_drops.seq_gap),
        ("kernel_drops.scratch_miss", |c| {
            &mut c.kernel_drops.scratch_miss
        }),
        ("kernel_drops.tgid_map_full", |c| {
            &mut c.kernel_drops.tgid_map_full
        }),
        ("kernel_drops.argv_truncated", |c| {
            &mut c.kernel_drops.argv_truncated
        }),
        ("kernel_drops.exec_skipped", |c| {
            &mut c.kernel_drops.exec_skipped
        }),
        ("userspace_drops.telemetry", |c| {
            &mut c.userspace_drops.telemetry
        }),
    ];
    for (name, field) in counters {
        // 7 before the report 30 minutes old, 10 from it on.
        let (code, s) = plan_with(|age, c| *field(c) = if age > 30 { 7 } else { 10 });
        assert_eq!(code, 1, "{name}: {s}");
        assert!(s.contains(&format!("3 {name}")), "{name}: {s}");

        // A counter that stands still lost nothing in the window.
        let (code, s) = plan_with(|_, c| *field(c) = 7);
        assert_eq!(code, 0, "{name}: {s}");
    }
}

#[test]
fn exec_events_detection_did_not_evaluate_are_no_lost_match() {
    // They are in `telemetry` and never on the way to the store.
    let sigma = |age: u64, c: &mut Coverage, more: u64| {
        let unevaluated = 800 + (61 - age);
        c.detection = Some(Detection {
            unevaluated,
            ..Detection::default()
        });
        c.userspace_drops.telemetry = unevaluated + if age > 30 { 0 } else { more };
    };
    let (code, s) = plan_with(|age, c| sigma(age, c, 0));
    assert_eq!(code, 0, "{s}");
    // What rose beside them still counts.
    let (code, s) = plan_with(|age, c| sigma(age, c, 3));
    assert_eq!(code, 1, "{s}");
    assert!(s.contains("3 userspace_drops.telemetry"), "{s}");
}

#[test]
fn a_truncated_ancestor_walk_is_noted_and_not_a_loss() {
    // It leaves "no terminal", which adds a tag: more is recorded, not less.
    let (code, s) = plan_with(|age, c| {
        c.kernel_drops.ancestor_walk_truncated = if age > 30 { 7 } else { 10 };
    });
    assert_eq!(code, 0, "{s}");
    assert!(
        s.contains("3 exec(s) whose ancestor walk stopped at its bound"),
        "{s}"
    );
}

#[test]
fn a_window_with_one_coverage_report_is_incomplete() {
    // One report spans a 90 s window without a gap, and no counter's rise
    // can be read from it.
    let env = Env::new();
    env.fill(env.coverage(0));
    let candidate = env.candidate();
    let out = env.plan(&["--since", "90s", "--policy", candidate.to_str().unwrap()]);
    let s = stdout(&out);
    assert!(s.contains("coverage reports: 1\n"), "{s}");
    assert!(!s.contains("no coverage report from"), "{s}");
    assert_eq!(code(&out), 1, "{s}");
    assert!(s.contains("1 coverage report in the window only"), "{s}");
}

#[test]
fn counters_that_bind_enforcement_as_well_do_not_make_it_incomplete() {
    // A walk the kernel bounds by design ends the same way when it denies.
    let (code, s) = plan_with(|age, c| {
        c.kernel_drops.dir_walk_truncated = 1_000 - age;
        c.kernel_drops.exec = 1_000 - age;
        c.kernel_drops.exit = 1_000 - age;
        c.kernel_drops.fork = 1_000 - age;
        c.kernel_drops.guard_scan_incomplete = 1_000 - age;
        c.kernel_drops.guard_argv_unreadable = 1_000 - age;
        c.kernel_drops.file_change = 1_000 - age;
    });
    assert_eq!(code, 0, "{s}");
}

#[test]
fn a_failed_hook_of_a_deny_rules_class_is_incomplete() {
    let failed = |hook: &str| {
        let hook = hook.to_owned();
        plan_with(move |age, c| {
            if age < 5 {
                c.hooks_failed = vec![HookFailure {
                    hook: hook.clone(),
                    reason: "did not attach".into(),
                }];
            }
        })
    };
    let (code, s) = failed("file_open");
    assert_eq!(code, 1, "{s}");
    assert!(
        s.contains("5 coverage report(s) in which hook file_open"),
        "{s}"
    );
    // A hook no deny rule's class listens on.
    let (code, s) = failed("inode_unlink");
    assert_eq!(code, 0, "{s}");
}

#[test]
fn an_except_openers_name_that_resolves_to_nothing_is_incomplete() {
    let env = Env::new();
    // The tool was the exception while the record was made and is gone
    // today: the candidate's exception is empty, and the tool's own opens
    // read as denials decided on a recorded opener.
    let secret = env.path("guarded/secret");
    let tool = env.path("bin/tool");
    let mut events = vec![env.event(&Match {
        ago_s: 600,
        exe: &env.path("bin/cat"),
        path: &secret,
        object: Some(env.key("guarded/secret")),
        tags: vec![Tag::Agent],
        opener: Some(env.key("bin/cat")),
    })];
    events.extend(env.coverage(61));
    env.fill(events);
    fs::remove_file(&tool).unwrap();
    let candidate = env.candidate();
    let out = env.plan(&["--since", "1h", "--policy", candidate.to_str().unwrap()]);
    let s = stdout(&out);
    assert_eq!(code(&out), 1, "stdout: {s}\nstderr: {}", stderr(&out));
    assert!(s.contains("Evidence is INCOMPLETE"), "{s}");
    assert!(
        s.contains(&format!(
            "except_openers entry {tool:?} of rule secrets.agent names no file today"
        )),
        "{s}"
    );
}

#[test]
fn a_replaced_excepted_opener_is_uncertain_and_incomplete() {
    let env = Env::new();
    let secret = env.path("guarded/secret");
    let tool = env.path("bin/tool");
    // The excepted tool opened the secret before an update gave it a new
    // inode: the record has the old key.
    let now = env.key("bin/tool");
    let mut events = vec![env.event(&Match {
        ago_s: 600,
        exe: &tool,
        path: &secret,
        object: Some(env.key("guarded/secret")),
        tags: vec![Tag::Agent],
        opener: Some(InodeKey {
            dev: now.dev,
            ino: now.ino.wrapping_add(1_000_000_007),
        }),
    })];
    events.extend(env.coverage(61));
    env.fill(events);
    let candidate = env.candidate();
    let out = env.plan(&["--since", "1h", "--policy", candidate.to_str().unwrap()]);
    let s = stdout(&out);
    assert_eq!(code(&out), 1, "stdout: {s}\nstderr: {}", stderr(&out));
    assert!(s.contains("would deny 1"), "{s}");
    assert!(s.contains("opener uncertain"), "{s}");
    assert!(
        s.contains("with today's file at that path: excepted from rule secrets.agent"),
        "{s}"
    );
    assert!(s.contains("Evidence is INCOMPLETE"), "{s}");
    assert!(
        s.contains("1 record(s) whose recorded opener does not fit today's file"),
        "{s}"
    );
}

#[test]
fn the_window_reaches_today_whatever_the_retention() {
    let env = Env::new();
    env.fill_usual();
    let candidate = env.candidate();
    // The store keeps today's file with `retention_days = 0`.
    env.configure("0");
    let out = env.plan(&["--since", "1h", "--policy", candidate.to_str().unwrap()]);
    let s = stdout(&out);
    assert_eq!(code(&out), 0, "stdout: {s}\nstderr: {}", stderr(&out));
    assert!(s.contains("would deny 3"), "{s}");
    assert!(!stderr(&out).contains("longer than the store keeps"));

    // Numbers no clock reaches are clamped, not a crash.
    env.configure("18446744073709551615");
    let out = env.plan(&[
        "--since",
        "213503982334601d",
        "--policy",
        candidate.to_str().unwrap(),
    ]);
    let s = stdout(&out);
    assert_eq!(code(&out), 1, "stdout: {s}\nstderr: {}", stderr(&out));
    assert!(s.contains("would deny 3"), "{s}");
}

#[test]
fn plan_rejects_a_bad_candidate_a_bad_duration_and_a_missing_store() {
    let env = Env::new();
    // No store yet.
    let candidate = env.candidate();
    let out = env.plan(&["--policy", candidate.to_str().unwrap()]);
    assert_eq!(code(&out), 4, "stderr: {}", stderr(&out));

    env.fill_usual();
    let out = env.plan(&["--since", "soon", "--policy", candidate.to_str().unwrap()]);
    assert_eq!(code(&out), 2, "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("\"soon\" is not a duration"));

    let bad = env.dir.path().join("bad.toml");
    fs::write(&bad, "version = 2\n[[rule]]\nid = \"r\"\n").unwrap();
    let out = env.plan(&["--policy", bad.to_str().unwrap()]);
    assert_eq!(code(&out), 2, "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("bad.toml"), "{}", stderr(&out));
    assert_eq!(stdout(&out), "");
}

#[test]
fn plan_clamps_since_to_the_retention() {
    let env = Env::new();
    env.fill_usual();
    let candidate = env.candidate();
    let out = env.plan(&["--since", "90d", "--policy", candidate.to_str().unwrap()]);
    let s = stdout(&out);
    // Thirty days back there is no coverage report: incomplete.
    assert_eq!(code(&out), 1, "stdout: {s}\nstderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("retention_days = 30"),
        "{}",
        stderr(&out)
    );
    assert!(s.contains("would deny 3"), "{s}");
}

/// `plan --since <since>` of the usual candidate.
fn plan_since(env: &Env, since: &str) -> (i32, String) {
    let candidate = env.candidate();
    let out = env.plan(&["--since", since, "--policy", candidate.to_str().unwrap()]);
    (
        code(&out),
        format!("{}\nstderr: {}", stdout(&out), stderr(&out)),
    )
}

/// Issue 1: the kernel watches the inode a path had at the apply. What opens
/// the file that is there now leaves no record.
#[test]
fn a_file_replaced_since_the_apply_makes_the_evidence_incomplete() {
    let env = Env::new();
    env.fill_usual();
    // Written in place it is the same inode, still watched.
    fs::write(env.dir.path().join("guarded/secret"), "other").unwrap();
    let (code, s) = plan_since(&env, "1h");
    assert_eq!(code, 0, "{s}");

    env.replace("guarded/secret");
    let (code, s) = plan_since(&env, "1h");
    assert_eq!(code, 1, "{s}");
    assert!(!s.contains("Evidence is complete"), "{s}");
    let line = s
        .lines()
        .find(|l| l.contains("are not watched") && l.contains("class secrets"))
        .unwrap_or_else(|| panic!("{s}"));
    assert!(line.contains(&env.path("guarded/secret")), "{line}");
    assert!(line.contains("`trueroot policy apply <file>`"), "{line}");
    let candidate = env.candidate();
    let args = ["--since", "1h", "--json", "--policy"];
    let out = env.plan(&[&args[..], &[candidate.to_str().unwrap()]].concat());
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["complete"], false);
    assert_eq!(v["unwatched"][0]["class"], "secrets");
    assert_eq!(v["unwatched"][0]["path"], env.path("guarded/secret"));
}

/// The next apply keys the new file. A window from before it still holds the
/// time when the file was not watched; one from after it does not.
#[test]
fn a_file_replaced_between_two_applies_counts_for_the_window_it_is_in() {
    let env = Env::new();
    env.fill_usual();
    env.replace("guarded/secret");
    env.applied(&env.policy("audit"), 1800);
    // Applied again with nothing changed: that is no news.
    env.applied(&env.policy("audit"), 900);
    let (code, s) = plan_since(&env, "1h");
    assert_eq!(code, 1, "{s}");
    let line = s
        .lines()
        .find(|l| l.contains("were not watched") && l.contains("class secrets"))
        .unwrap_or_else(|| panic!("{s}"));
    assert!(line.contains(&env.path("guarded/secret")), "{line}");
    assert!(!s.contains("are not watched"), "{s}");
    let (code, s) = plan_since(&env, "20m");
    assert_eq!(code, 0, "{s}");
}

/// A daemon from before the list, or one that could not write it: what was
/// watched is not known, and `plan` says that.
#[test]
fn without_the_list_of_watched_files_the_evidence_is_not_complete() {
    let env = Env::new();
    env.fill_usual();
    fs::remove_file(env.dir.path().join("state/policy").join(watched::FILE)).unwrap();
    let (code, s) = plan_since(&env, "1h");
    assert_eq!(code, 1, "{s}");
    assert!(s.contains("which files were watched is not known"), "{s}");
    // The list begins at the first apply that writes it.
    env.applied(&env.policy("audit"), 1800);
    let (code, s) = plan_since(&env, "1h");
    assert_eq!(code, 1, "{s}");
    assert!(
        s.contains("which files were watched is not known before"),
        "{s}"
    );
    let (code, s) = plan_since(&env, "20m");
    assert_eq!(code, 0, "{s}");
}

/// `plan` after `change`, with the class on `paths` (in the fixture's
/// directory).
fn plan_paths(paths: &[&str], change: impl Fn(&Env)) -> (i32, String) {
    let env = Env::new();
    let paths: Vec<String> = paths.iter().map(|p| env.path(p)).collect();
    let policy = |mode: &str| {
        env.policy(mode).replace(
            &format!("[{:?}]", env.path("guarded/secret")),
            &format!("{paths:?}"),
        )
    };
    env.fill(env.coverage_of(&policy("audit"), 61));
    fs::write(env.candidate(), policy("enforce")).unwrap();
    change(&env);
    let (code, s) = plan_since(&env, "1h");
    (code, s)
}

/// Files the kernel finds by their directory or name need no apply.
#[test]
fn new_files_the_kernel_finds_by_directory_or_name_are_watched() {
    let new = |env: &Env| {
        env.replace("guarded/secret");
        fs::write(env.dir.path().join("guarded/more"), "m").unwrap();
    };
    let (code, s) = plan_paths(&["guarded/"], new);
    assert_eq!(code, 0, "{s}");
    let (code, s) = plan_paths(&["guarded/**"], |env| {
        new(env);
        fs::create_dir_all(env.dir.path().join("guarded/a/b")).unwrap();
        fs::write(env.dir.path().join("guarded/a/b/c"), "c").unwrap();
    });
    assert_eq!(code, 0, "{s}");
    // Named, and absent at the apply.
    let (code, s) = plan_paths(&["guarded/later"], |env| {
        fs::write(env.dir.path().join("guarded/later"), "l").unwrap();
        env.replace("guarded/later");
    });
    assert_eq!(code, 0, "{s}");
}

/// A home that is made after the apply is in no map.
#[test]
fn a_home_made_after_the_apply_is_not_watched() {
    for paths in ["homes/*/key", "homes/*/keys/"] {
        let (code, s) = plan_paths(&[paths], |env| {
            let home = env.dir.path().join("homes/new");
            fs::create_dir_all(home.join("keys")).unwrap();
            fs::write(home.join("key"), "k").unwrap();
        });
        assert_eq!(code, 1, "{paths}: {s}");
        assert!(s.contains("homes/new/key"), "{paths}: {s}");
    }
}

/// `count` files at `guarded/f<n>`.
fn many(env: &Env, count: usize) {
    for i in 0..count {
        fs::write(env.dir.path().join(format!("guarded/f{i:05}")), "x").unwrap();
    }
}

/// The kernel map holds `OBJ_CLASS_MAX` files. What opens one that did not
/// fit leaves no record.
#[test]
fn files_that_did_not_fit_the_kernel_map_make_the_evidence_incomplete() {
    let env = Env::new();
    many(&env, OBJ_CLASS_MAX + 104);
    let policy = |mode: &str| {
        env.policy(mode).replace(
            &format!("[{:?}]", env.path("guarded/secret")),
            &format!("[{:?}]", env.path("guarded/f*")),
        )
    };
    env.fill(env.coverage_of(&policy("audit"), 61));
    fs::write(env.candidate(), policy("enforce")).unwrap();
    let (code, s) = plan_since(&env, "1h");
    assert_eq!(code, 1, "{s}");
    assert!(!s.contains("Evidence is complete"), "{s}");
    let line = s
        .lines()
        .find(|l| l.contains("did not fit the kernel map OBJ_CLASS"))
        .unwrap_or_else(|| panic!("{s}"));
    assert!(line.contains("104 file(s)"), "{line}");
    assert!(line.contains("class secrets"), "{line}");
    // Everything fits today, and what did not at the apply is not watched yet.
    for i in 0..200 {
        fs::remove_file(env.dir.path().join(format!("guarded/f{i:05}"))).unwrap();
    }
    let (code, s) = plan_since(&env, "1h");
    assert!(!s.contains("did not fit the kernel map OBJ_CLASS"), "{s}");
    assert_eq!(code, 1, "{s}");
    assert!(
        s.contains("104 file(s) of class secrets are not watched"),
        "{s}"
    );
}

/// The kernel looks for a directory of a class `DIR_WALK_DEPTH` directories
/// up from a file and no further, also when the file is in a tree.
#[test]
fn a_new_directory_in_a_tree_is_watched_as_far_down_as_the_kernel_looks() {
    // `up`: how many directories up from the new file the tree is.
    for (up, want) in [(DIR_WALK_DEPTH, 0), (DIR_WALK_DEPTH + 1, 1)] {
        let above: String = (1..up - 1).map(|i| format!("{i}/")).collect();
        let dir = format!("guarded/{above}new/");
        // The new file by its own name, and by the directory it is in.
        for own in [format!("{dir}f*"), format!("guarded/{above}*/")] {
            let (code, s) = plan_paths(&["guarded/**", &own], |env| {
                fs::create_dir_all(env.dir.path().join(&dir)).unwrap();
                fs::write(env.dir.path().join(&dir).join("file"), "f").unwrap();
            });
            assert_eq!(code, want, "{up} directories, {own}: {s}");
        }
    }
}

/// A tree in a tree reaches further down than the outer one does.
#[test]
fn a_tree_made_in_another_tree_is_not_watched_to_its_end() {
    let (code, s) = plan_paths(&["guarded/**", "guarded/*/htdocs/**"], |env| {
        let dir = env.dir.path().join("guarded/new/htdocs/a/b/c");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("deep"), "d").unwrap();
    });
    assert_eq!(code, 1, "{s}");
    assert!(s.contains("guarded/new/htdocs"), "{s}");
}

/// Only what a deny rule could have matched is missing from the record.
#[test]
fn a_class_without_a_deny_rule_does_not_make_the_evidence_incomplete() {
    let env = Env::new();
    fs::create_dir(env.dir.path().join("other")).unwrap();
    fs::write(env.dir.path().join("other/file"), "o").unwrap();
    let policy = |mode: &str| {
        format!(
            "{}\n[[object_class]]\nid = \"other\"\nhook = \"file_open\"\npaths = [{:?}, {:?}]\n",
            env.policy(mode),
            // By its name: it has its place in the map before the rest.
            env.path("other/file"),
            env.path("guarded/f*"),
        )
    };
    many(&env, OBJ_CLASS_MAX + 104);
    env.fill(env.coverage_of(&policy("audit"), 61));
    fs::write(env.candidate(), policy("enforce")).unwrap();
    env.replace("other/file");
    let (code, s) = plan_since(&env, "1h");
    assert!(s.contains("did not fit"), "a warning says so: {s}");
    assert_eq!(code, 0, "{s}");
}

/// A decoy is keyed by its inode, also in a class that holds its directory.
#[test]
fn a_replaced_decoy_makes_the_evidence_incomplete() {
    let env = Env::new();
    fs::create_dir(env.dir.path().join("decoys")).unwrap();
    fs::write(env.dir.path().join("decoys/a"), "d").unwrap();
    let policy = |mode: &str| {
        format!(
            "{}\n[[object_class]]\nid = \"decoys\"\nhook = \"file_open\"\npaths = [{:?}]\n\
             [[rule]]\nid = \"decoy.read\"\nobject_class = \"decoys\"\nuntagged_paths = [{:?}]\n\
             action = \"deny\"\n",
            env.policy(mode),
            env.path("decoys/"),
            env.path("decoys/a"),
        )
    };
    env.fill(env.coverage_of(&policy("audit"), 61));
    fs::write(env.candidate(), policy("enforce")).unwrap();
    let (code, s) = plan_since(&env, "1h");
    assert_eq!(code, 0, "{s}");
    env.replace("decoys/a");
    let (code, s) = plan_since(&env, "1h");
    assert_eq!(code, 1, "{s}");
    assert!(
        s.contains("1 file(s) of class decoys are not watched"),
        "{s}"
    );
}

/// The list is of the classes that were applied. What it lacks for another
/// class was not replaced or made since.
#[test]
fn a_list_of_other_classes_names_no_file() {
    let env = Env::new();
    fs::write(env.dir.path().join("guarded/more"), "m").unwrap();
    let candidate = env.policy("enforce").replace(
        &format!("[{:?}]", env.path("guarded/secret")),
        &format!("[{:?}]", env.path("guarded/*")),
    );
    let (code, s) = plan_after(&env, &env.policy("audit"), &candidate);
    assert_eq!(code, 1, "{s}");
    assert!(s.contains("has other classes than the candidate"), "{s}");
    assert!(!s.contains("are not watched"), "{s}");
}

/// Every file under `dir`: its bytes and modification time.
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, (Vec<u8>, SystemTime)> {
    let mut out = BTreeMap::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for entry in fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::metadata(&path).unwrap();
            if meta.is_dir() {
                todo.push(path.clone());
                out.insert(path, (Vec::new(), meta.modified().unwrap()));
            } else {
                out.insert(
                    path.clone(),
                    (fs::read(&path).unwrap(), meta.modified().unwrap()),
                );
            }
        }
    }
    out
}

#[test]
fn plan_changes_nothing_on_disk() {
    let env = Env::new();
    env.fill_usual();
    let active = env.dir.path().join("state/policy/active.toml");
    fs::create_dir_all(active.parent().unwrap()).unwrap();
    fs::write(&active, env.policy("audit")).unwrap();
    let before = snapshot(env.dir.path());

    let candidate = env.candidate();
    for args in [
        vec!["--since", "1h"],
        vec!["--since", "1h", "--json"],
        vec!["--since", "1h", "--policy", candidate.to_str().unwrap()],
    ] {
        let out = env.plan(&args);
        assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    }
    let mut after = snapshot(env.dir.path());
    // SQLite itself puts an empty `-wal` and a `-shm` index next to a
    // WAL-mode day file no other process has open, for a read-only
    // connection too (as `explain` and `coverage` do). Nothing else may
    // appear, and no file that existed may change.
    let store = env.dir.path().join("state/store");
    after.retain(|path, (bytes, _)| {
        let name = path.to_str().unwrap();
        let sidecar = path.parent() == Some(store.as_path())
            && (name.ends_with(".db-wal") || name.ends_with(".db-shm"));
        assert!(!name.ends_with(".db-wal") || bytes.is_empty(), "{name}");
        !sidecar
    });
    // The store directory's own time moves when a sidecar appears.
    let (mut before, mut after) = (before, after);
    before.remove(&store);
    after.remove(&store);
    assert_eq!(
        before.keys().collect::<Vec<_>>(),
        after.keys().collect::<Vec<_>>(),
        "no file appears or disappears"
    );
    assert!(before == after, "no file or directory is modified");
    // No pending policy was handed to a daemon.
    assert!(!env.dir.path().join("state/policy/pending.toml").exists());
}

/// The way `cred.ssh` is written: a directory with exclusions. The kernel goes
/// by the inode, which was excluded at the apply.
#[test]
fn an_excluded_file_that_got_a_guarded_name_makes_the_evidence_incomplete() {
    let env = Env::new();
    let policy = |mode: &str| {
        env.policy(mode).replace(
            &format!("[{:?}]", env.path("guarded/secret")),
            &format!("[\"{}/\"]\nexclude = [\"config*\"]", env.path("guarded")),
        )
    };
    fs::write(env.path("guarded/config.new"), "c").unwrap();
    env.fill(env.coverage_of(&policy("audit"), 61));
    fs::write(env.candidate(), policy("enforce")).unwrap();
    let named = || {
        let (code, s) = plan_since(&env, "1h");
        assert_eq!(code, 1, "{s}");
        let line = s.lines().find(|l| l.contains("are not watched"));
        let line = line.unwrap_or_else(|| panic!("{s}"));
        assert!(line.contains(&env.path("guarded/id_new")), "{line}");
        assert!(!s.contains("Evidence is complete"), "{s}");
    };
    // A second name, with the first one still there.
    fs::hard_link(env.path("guarded/config.new"), env.path("guarded/id_new")).unwrap();
    named();
    fs::remove_file(env.path("guarded/id_new")).unwrap();
    let mv = |from: &str, to: &str| fs::rename(env.path(from), env.path(to)).unwrap();
    mv("guarded/config.new", "guarded/config");
    let (code, s) = plan_since(&env, "1h");
    assert_eq!(code, 0, "{s}");
    mv("guarded/config", "guarded/id_new");
    named();
}

/// A class of `guarded/config` alone.
fn other_class(env: &Env) -> String {
    format!(
        "[[object_class]]\nid = \"other\"\nhook = \"file_open\"\npaths = [{:?}]\n",
        env.path("guarded/config")
    )
}

/// The usual policy on all of `guarded/` but `config*`.
fn tree_policy(env: &Env, mode: &str) -> String {
    env.policy(mode).replace(
        &format!("[{:?}]", env.path("guarded/secret")),
        &format!("[\"{}/\"]\nexclude = [\"config*\"]", env.path("guarded")),
    )
}

/// The daemon does not search the directories at an apply, so it does not know
/// where a file is that it had keyed under another path: `plan` says that. A
/// class of files alone is not concerned, nor is the time after the apply.
#[test]
fn a_file_that_was_gone_at_an_apply_leaves_the_time_before_it_unknown() {
    let files = |env: &Env, mode: &str| env.policy(mode) + &other_class(env);
    let policies: [(&dyn Fn(&Env, &str) -> String, bool); 2] =
        [(&tree_policy, false), (&files, true)];
    for (policy, known) in policies {
        let env = Env::new();
        fs::write(env.path("guarded/config"), "c").unwrap();
        env.fill(env.coverage_of(&policy(&env, "audit"), 61));
        fs::write(env.candidate(), policy(&env, "enforce")).unwrap();
        fs::rename(env.path("guarded/config"), env.path("guarded/id_new")).unwrap();
        env.applied(&policy(&env, "audit"), 1800);
        let (code, s) = plan_since(&env, "1h");
        let line = format!(
            "which files were watched is not known before {}",
            env.at(1800)
        );
        assert_eq!(s.contains(&line), !known, "{s}");
        assert_eq!(s.contains("Evidence is complete"), known, "{s}");
        assert_eq!(code == 0, known, "{s}");
        let (code, s) = plan_since(&env, "20m");
        assert_eq!(code, 0, "{s}");
    }
}

/// Of the classes of several rules, the one known for the shortest time counts.
#[test]
fn one_class_that_was_not_searched_leaves_the_time_before_it_unknown() {
    let env = Env::new();
    let policy = |mode: &str| {
        let rule = "[[rule]]\nid = \"other.agent\"\nobject_class = \"other\"\ntags = [\"AGENT\"]\n";
        tree_policy(&env, mode)
            + &other_class(&env)
            + &format!("{rule}action = \"deny\"\nmode = \"{mode}\"\n")
    };
    fs::write(env.path("guarded/config"), "c").unwrap();
    env.fill(env.coverage_of(&policy("audit"), 61));
    fs::write(env.candidate(), policy("enforce")).unwrap();
    fs::rename(env.path("guarded/config"), env.path("guarded/id_new")).unwrap();
    env.applied(&policy("audit"), 1800);
    let (_, s) = plan_since(&env, "1h");
    let at = env.at(1800);
    let line = format!("which files were watched is not known before {at}");
    assert!(s.contains(&line), "{s}");
}

/// An excluded file that did not fit is watched like any other in its
/// directory: too much is recorded, and nothing is missing.
#[test]
fn excluded_files_that_did_not_fit_the_kernel_map_leave_the_evidence_complete() {
    let env = Env::new();
    many(&env, OBJ_CLASS_MAX + 104);
    let policy = |mode: &str| {
        env.policy(mode).replace(
            &format!("[{:?}]", env.path("guarded/secret")),
            &format!("[\"{}/\"]\nexclude = [\"f*\"]", env.path("guarded")),
        )
    };
    env.fill(env.coverage_of(&policy("audit"), 61));
    fs::write(env.candidate(), policy("enforce")).unwrap();
    let (code, s) = plan_since(&env, "1h");
    assert!(s.contains("did not fit"), "a warning says so: {s}");
    assert_eq!(code, 0, "{s}");
}

/// What a wildcard would find in a directory that cannot be read is not known.
#[test]
fn a_directory_that_cannot_be_read_makes_the_evidence_incomplete() {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: plain syscall.
    if unsafe { libc::geteuid() } == 0 {
        println!("SKIPPED: root reads every directory");
        return;
    }
    // Closed, and with names that can be listed and lead nowhere.
    let ways = [0, 0o400].into_iter().flat_map(|mode| {
        [
            ("guarded/*/key", 1),
            ("guarded/locked/k*", 1),
            ("guarded/locked/*/", 1),
            ("guarded/**/k*", 1),
            ("guarded/secret", 0),
        ]
        .map(|(paths, code)| (mode, paths, code))
    });
    for (locked_mode, paths, code) in ways {
        let env = Env::new();
        let locked = env.dir.path().join("guarded/locked");
        let mode = |m| fs::set_permissions(&locked, fs::Permissions::from_mode(m)).unwrap();
        fs::create_dir(&locked).unwrap();
        fs::write(locked.join("key"), "k").unwrap();
        let policy = |mode: &str| {
            let paths = env.path(paths);
            env.policy(mode)
                .replace(&env.path("guarded/secret"), &paths)
        };
        mode(locked_mode);
        env.fill(env.coverage_of(&policy("audit"), 61));
        fs::write(env.candidate(), policy("enforce")).unwrap();
        let (got, s) = plan_since(&env, "1h");
        mode(0o700);
        assert_eq!(got, code, "{locked_mode:o} {paths}: {s}");
        assert_eq!(s.contains("Evidence is complete"), code == 0, "{s}");
        let named = s
            .lines()
            .any(|l| l.contains("could not be read") && l.contains(&env.path("guarded/locked")));
        assert_eq!(named, code == 1, "{paths}: {s}");
    }
}
