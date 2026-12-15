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
    store::{Store, StoreConfig},
};
use trueroot_common::{InodeKey, fsid};
use trueroot_events::{
    Coverage, EntityId, Event, EventId, Lineage, ObjectCoverage, ObjectState, Opener, Process, Tag,
    ecs::{Effective, File, Rule},
};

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
        fs::write(root.join("guarded/secret"), "s").unwrap();
        fs::write(root.join("bin/tool"), "t").unwrap();
        let cfg = format!(
            "state_dir = {:?}\nrun_dir = {:?}\nretention_days = 30\n",
            root.join("state"),
            root.join("run"),
        );
        fs::write(root.join("config.toml"), cfg).unwrap();
        let env = Self {
            dir,
            now: Timestamp::now(),
        };
        fs::write(env.candidate(), env.policy("enforce")).unwrap();
        env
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

    /// A coverage report every minute of the last `minutes`, each listing
    /// `secrets` as guarded, at tier T2.
    fn coverage(&self, minutes: u64) -> Vec<Event> {
        (0..=minutes)
            .map(|m| {
                let at = self.at(60 * m);
                Event::coverage(
                    at,
                    EventId::new_at(at),
                    Coverage {
                        tier: "T2".into(),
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
        let agent = |ago_s| Match {
            ago_s,
            exe: "/usr/bin/cat",
            path: &secret,
            object: Some(self.key("guarded/secret")),
            tags: vec![Tag::Agent],
            opener: Some(InodeKey { dev: 1, ino: 1 }),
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
    assert!(s.contains("/usr/bin/cat"), "{s}");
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
    assert_eq!(g["executable"], "/usr/bin/cat");
    assert_eq!(g["example"], first.to_string());
    assert_eq!(g["recorded"]["audit"], 3);
    // One report a minute; the one exactly an hour old is just outside.
    assert_eq!(v["evidence"]["reports"], 60);
    assert_eq!(v["evidence"]["classes"][0]["guarded_reports"], 60);
}

#[test]
fn plan_without_a_policy_file_promotes_the_policy_in_force() {
    let env = Env::new();
    env.fill_usual();
    // The policy in force audits; as written it would only report.
    let active = env.dir.path().join("state/policy/active.toml");
    fs::create_dir(active.parent().unwrap()).unwrap();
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
        s.contains("today's file at that path: no match"),
        "the tool is the rule's exception today: {s}"
    );
    assert!(s.contains("unresolved: 1"), "{s}");
    assert!(s.contains("ghost"), "{s}");
    assert!(s.contains("Evidence is INCOMPLETE"), "{s}");
    assert!(s.contains("no coverage report"), "{s}");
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
    fs::create_dir(active.parent().unwrap()).unwrap();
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
