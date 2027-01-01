//! `trueroot status | coverage | explain` against a fixture store and status
//! file, run as the real binary.

use std::{
    fs,
    io::Read,
    os::{fd::AsRawFd, unix::fs::PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::Arc,
};

use jiff::Timestamp;
use trueroot::{
    canary::UNPROVEN_MAX,
    clock::{FakeClock, boottime_ns},
    status::{CanaryStatus, EcsStatus, ScannerStatus, SigmaStatus, Status, Stuck},
    store::{Store, StoreConfig},
};
use trueroot_events::{
    ArgvSource, Coverage, EntityId, Event, EventId, FsDirectory, GuardInfo, Lineage, MatchKind,
    Mode, Parent, Process, SelfProtInfo, Tag, TagOrigin,
    ecs::{AvAction, Effective, File, FileHash, Rule, Scan},
};

const POLICY_MATCH_ID: &str = "01a20d6d-65b8-7000-8000-000000000001";
const UNKNOWN_ID: &str = "01a20d6d-65b8-7000-8000-0000000000ff";

fn ts(s: &str) -> Timestamp {
    s.parse().unwrap()
}

fn entity(pid: u32) -> EntityId {
    EntityId::new("0123456789abcdef", pid, 1_000 + u64::from(pid))
}

fn proc(pid: u32, exe: &str, args: &[&str], parent: Option<u32>) -> Process {
    Process {
        entity_id: entity(pid),
        pid,
        executable: exe.into(),
        args: args.iter().map(|s| (*s).to_string()).collect(),
        parent: parent.map(|p| Parent {
            entity_id: entity(p),
            pid: p,
        }),
        exit_code: None,
    }
}

struct Env {
    dir: tempfile::TempDir,
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("state")).unwrap();
        fs::create_dir(dir.path().join("run")).unwrap();
        let cfg = format!(
            "state_dir = {:?}\nrun_dir = {:?}\nretention_days = 30\n",
            dir.path().join("state"),
            dir.path().join("run"),
        );
        fs::write(dir.path().join("config.toml"), cfg).unwrap();
        Self { dir }
    }

    fn store_dir(&self) -> PathBuf {
        self.dir.path().join("state/store")
    }

    fn state_dir(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    fn run_dir(&self) -> PathBuf {
        self.dir.path().join("run")
    }

    fn trueroot(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_trueroot"))
            .args(args)
            .arg("--config")
            .arg(self.dir.path().join("config.toml"))
            .output()
            .unwrap()
    }

    /// 3-process chain claude -> bash -> lt-agent, then one policy match
    /// from the last, plus two coverage events.
    fn fill_store(&self) {
        let clock = Arc::new(FakeClock::new(ts("2026-11-24T12:00:00Z")));
        let store = Store::open(
            StoreConfig {
                dir: self.store_dir(),
                retention_days: 30,
                max_bytes: u64::MAX,
            },
            clock,
        )
        .unwrap();
        let h = store.handle();
        let at = |s: &str| ts(&format!("2026-11-24T{s}Z"));
        let exec = |t: Timestamp, p: Process, tags: Vec<Tag>| {
            Event::process_exec(t, EventId::new_at(t), p, None, Lineage::new(tags))
        };
        h.submit(exec(
            at("12:00:00"),
            proc(100, "/usr/bin/claude", &["claude", "--resume"], None),
            vec![Tag::Agent],
        ));
        h.submit(exec(
            at("12:00:01"),
            proc(
                200,
                "/usr/bin/bash",
                &["bash", "-c", "lt-agent --run"],
                Some(100),
            ),
            vec![Tag::Agent],
        ));
        h.submit(exec(
            at("12:00:02"),
            proc(
                300,
                "/usr/local/bin/lt-agent",
                &["lt-agent", "--run"],
                Some(200),
            ),
            vec![Tag::Agent],
        ));
        let mut lin = Lineage::new(vec![Tag::Agent]);
        lin.chain = vec![entity(100), entity(200), entity(300)];
        lin.tag_origin = vec![TagOrigin {
            tag: Tag::Agent,
            entity: entity(100),
            match_kind: MatchKind::Exe,
            catalogue_id: Some("claude-code".into()),
        }];
        lin.object_class = Some("credential_store".into());
        lin.mode = Some(Mode::Audit);
        lin.reason = Some("credential file read by an agent-tagged lineage".into());
        let id: EventId = POLICY_MATCH_ID.parse().unwrap();
        h.submit(Event::policy_match(
            at("12:00:03"),
            id,
            proc(
                300,
                "/usr/local/bin/lt-agent",
                &["lt-agent", "--run"],
                Some(200),
            ),
            None,
            File {
                path: "/home/u/.ssh/id_ed25519".into(),
                inode: None,
                device: None,
                size: None,
                hash: None,
                directory: None,
                ..File::default()
            },
            Rule {
                id: "audit.canary".into(),
                name: "canary".into(),
                ruleset: Some("trueroot-canary".into()),
                license: Some("MIT".into()),
                author: None,
            },
            Effective::Audit,
            lin,
        ));
        for (when, id, tier, backlog) in [
            ("11:00:00", "01a20d36-6b80-7000-8000-000000000002", "T2", 7),
            ("12:30:00", "01a20d88-d140-7000-8000-000000000003", "T1", 42),
        ] {
            h.submit(Event::coverage(
                at(when),
                id.parse().unwrap(),
                Coverage {
                    hooks_attached: vec!["bprm_check_security".into()],
                    tier: tier.into(),
                    scan_backlog: Some(backlog),
                    skipped_by_size: Some(0),
                    permanent_gaps: vec!["~/.config/gh".into()],
                    ..Coverage::default()
                },
            ));
        }
        store.flush();
    }

    /// Writes the T1 fixture as the daemon's status with the given pid and a
    /// fresh heartbeat.
    fn write_status(&self, fixture: &str, pid: u32) {
        self.write_status_with(fixture, pid, 2_000_000_000, |_| {});
    }

    fn write_status_with(
        &self,
        fixture: &str,
        pid: u32,
        heartbeat_age_ns: u64,
        edit: impl FnOnce(&mut Status),
    ) {
        let mut st: Status = serde_json::from_str(fixture).unwrap();
        st.pid = pid;
        // A healthy pipeline by default; tests for the unhealthy cases edit it.
        st.pipeline.started = true;
        st.pipeline.alive = true;
        st.pipeline.ecs = Some(EcsStatus {
            open: true,
            ..EcsStatus::default()
        });
        // Saturate at 1, not 0: 0 means "no heartbeat yet", and a freshly booted
        // CI runner can have less uptime than the requested age.
        st.heartbeat_ns = boottime_ns()
            .unwrap()
            .saturating_sub(heartbeat_age_ns)
            .max(1);
        edit(&mut st);
        fs::write(
            self.run_dir().join("status.json"),
            serde_json::to_vec(&st).unwrap(),
        )
        .unwrap();
    }

    /// One policy match and one coverage event whose every printed string
    /// carries terminal escapes and newlines.
    fn fill_hostile_store(&self) {
        let clock = Arc::new(FakeClock::new(ts("2026-11-24T12:00:00Z")));
        let store = Store::open(
            StoreConfig {
                dir: self.store_dir(),
                retention_days: 30,
                max_bytes: u64::MAX,
            },
            clock,
        )
        .unwrap();
        let h = store.handle();
        let t = ts("2026-11-24T12:00:00Z");
        let evil = EntityId::new("\x1b[31mAAAAAAAA", 100, 1);
        let p = Process {
            entity_id: evil.clone(),
            pid: 100,
            executable: "/bin/a\x1b[31m".into(),
            args: vec!["x\ny\rz\x07".into()],
            parent: None,
            exit_code: None,
        };
        h.submit(Event::process_exec(
            t,
            EventId::new_at(t),
            p.clone(),
            None,
            Lineage::new(vec![]),
        ));
        let mut lin = Lineage::new(vec![Tag::Agent]);
        lin.chain = vec![evil];
        lin.object_class = Some("cls\x1b[2J".into());
        lin.mode = Some(Mode::Audit);
        lin.reason = Some("why\x1b]0;pwned\x07".into());
        h.submit(Event::policy_match(
            t,
            POLICY_MATCH_ID.parse().unwrap(),
            p,
            None,
            File {
                path: "/home/u/foo\x1b[2J\nbar".into(),
                inode: None,
                device: None,
                size: None,
                hash: None,
                directory: None,
                ..File::default()
            },
            Rule {
                id: "id\x1b[31m".into(),
                name: "n\x1b[31m".into(),
                ruleset: Some("rs\x1b[31m".into()),
                license: Some("lic\x1b[31m".into()),
                author: None,
            },
            Effective::Audit,
            lin,
        ));
        h.submit(Event::coverage(
            ts("2026-11-24T12:30:00Z"),
            "01a20d88-d140-7000-8000-000000000003".parse().unwrap(),
            Coverage {
                hooks_attached: vec!["hook\x1b[31m".into()],
                tier: "T1\x1b[31m".into(),
                scan_backlog: Some(1),
                skipped_by_size: Some(0),
                permanent_gaps: vec!["~/\x1b[2Jgh".into()],
                ..Coverage::default()
            },
        ));
        store.flush();
    }
}

const STATUS_T1: &str = include_str!("fixtures/status-t1.json");

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn code(o: &Output) -> i32 {
    o.status.code().expect("exited normally")
}

#[test]
fn explain_matches_golden() {
    let env = Env::new();
    env.fill_store();
    let out = env.trueroot(&["explain", POLICY_MATCH_ID]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), include_str!("fixtures/explain.golden.txt"));
}

/// `explain` of an alert at 12:00:03 with the ancestor 100, which is in the
/// store or not, and with coverage reports at these times: store full or not.
fn explain_with_reports(ancestor: bool, reports: &[(&str, bool)]) -> String {
    explain_in(&Env::new(), ancestor, reports)
}

fn explain_in(env: &Env, ancestor: bool, reports: &[(&str, bool)]) -> String {
    let store = Store::open(
        StoreConfig {
            dir: env.store_dir(),
            retention_days: 30,
            max_bytes: u64::MAX,
        },
        Arc::new(FakeClock::new(ts("2026-11-24T12:00:00Z"))),
    )
    .unwrap();
    let h = store.handle();
    let agent = || proc(300, "/usr/local/bin/lt-agent", &["lt-agent"], Some(100));
    let started = ts("2026-11-24T12:00:02Z");
    h.submit(Event::process_exec(
        started,
        EventId::new_at(started),
        agent(),
        None,
        Lineage::new(vec![Tag::Agent]),
    ));
    if ancestor {
        let at = ts("2026-11-24T12:00:01Z");
        let parent = proc(100, "/usr/bin/claude", &["claude"], None);
        let lin = Lineage::new(vec![Tag::Agent]);
        h.submit(Event::process_exec(
            at,
            EventId::new_at(at),
            parent,
            None,
            lin,
        ));
    }
    let mut lin = Lineage::new(vec![Tag::Agent]);
    lin.chain = vec![entity(100), entity(300)];
    h.submit(Event::policy_match(
        ts("2026-11-24T12:00:03Z"),
        POLICY_MATCH_ID.parse().unwrap(),
        agent(),
        None,
        File {
            path: "/home/u/.ssh/id_ed25519".into(),
            ..File::default()
        },
        Rule {
            id: "audit.canary".into(),
            name: "canary".into(),
            ruleset: None,
            license: None,
            author: None,
        },
        Effective::Audit,
        lin,
    ));
    for (at, store_degraded) in reports {
        let at = ts(&format!("2026-11-24T{at}Z"));
        h.submit(Event::coverage(
            at,
            EventId::new_at(at),
            Coverage {
                store_degraded: *store_degraded,
                ..Coverage::default()
            },
        ));
    }
    store.flush();
    let out = env.trueroot(&["explain", POLICY_MATCH_ID]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let s = stdout(&out);
    assert_eq!(!ancestor, s.contains("(process not in store)"), "{s}");
    s
}

/// Day files that are no database: `explain` answers from the others, and
/// says which day it could not read when it did not find a process.
#[test]
fn explain_answers_beside_a_day_file_that_is_no_database() {
    const NOTE: &str = "could not be read";
    for ancestor in [false, true] {
        let env = Env::new();
        fs::create_dir_all(env.store_dir()).unwrap();
        // The later one is asked before the day that has them.
        for day in ["2026-11-20", "2026-11-25"] {
            let file = env.store_dir().join(format!("events-{day}.db"));
            fs::write(file, vec![0x5a; 8192]).unwrap();
        }
        let s = explain_in(&env, ancestor, &[]);
        let notes: Vec<&str> = s.lines().filter(|l| l.contains(NOTE)).collect();
        if ancestor {
            assert!(notes.is_empty(), "nothing is missing: {s}");
        } else {
            assert_eq!(notes.len(), 2, "one line for each day: {s}");
            assert!(notes[0].contains("2026-11-20"), "{s}");
            assert!(notes[1].contains("2026-11-25"), "{s}");
        }
        // Whether such an event was ever there is not known.
        let out = env.trueroot(&["explain", UNKNOWN_ID]);
        assert_eq!(code(&out), 70, "{}", stderr(&out));
    }
}

const FULL_NOTE: &str = "the store was full";

/// A full store keeps the alert and refuses the rows of processes.
#[test]
fn explain_says_that_the_store_was_full_when_an_ancestor_is_missing() {
    let s = explain_with_reports(false, &[("12:00:33", true)]);
    let line = s
        .lines()
        .find(|l| l.contains(FULL_NOTE))
        .unwrap_or_else(|| panic!("{s}"));
    assert!(line.contains("2026-11-24T12:00:33Z"), "{line}");
    let s = explain_with_reports(false, &[("12:00:33", false)]);
    assert!(!s.contains(FULL_NOTE), "{s}");
}

/// The report before the alert counts as well: the store can have room again
/// by the next one, the daemon can start anew, or no report can follow.
#[test]
fn explain_says_that_the_store_was_full_just_before_the_alert() {
    let reports: [&[(&str, bool)]; 3] = [
        &[("11:58:50", false), ("11:59:50", true), ("12:00:23", false)],
        &[("11:59:50", true), ("12:00:05", false), ("12:00:06", true)],
        &[("11:59:50", true)],
    ];
    for reports in reports {
        let s = explain_with_reports(false, reports);
        let line = s.lines().find(|l| l.contains(FULL_NOTE));
        let line = line.unwrap_or_else(|| panic!("{reports:?}: {s}"));
        assert!(line.contains("2026-11-24T11:59:50Z"), "{line}");
    }
}

/// Only the reports next to the alert say something about it, and only a
/// missing ancestor needs a reason.
#[test]
fn explain_does_not_blame_a_store_that_was_full_at_another_time() {
    let reports: [&[(&str, bool)]; 4] = [
        &[("12:00:33", false), ("12:01:33", true)],
        &[("11:58:50", true), ("11:59:50", false), ("12:00:33", false)],
        &[("12:10:00", true)],
        &[("11:50:00", true)],
    ];
    for reports in reports {
        let s = explain_with_reports(false, reports);
        assert!(!s.contains(FULL_NOTE), "{reports:?}: {s}");
    }
    let s = explain_with_reports(true, &[("11:59:50", true), ("12:00:33", true)]);
    assert!(!s.contains(FULL_NOTE), "{s}");
}

#[test]
fn explain_malformed_id_exit_2() {
    let env = Env::new();
    let out = env.trueroot(&["explain", "not-an-id"]);
    assert_eq!(code(&out), 2);
    assert!(
        stderr(&out).contains("invalid event id"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn explain_unknown_id_exit_4() {
    let env = Env::new();
    env.fill_store();
    let out = env.trueroot(&["explain", UNKNOWN_ID]);
    assert_eq!(code(&out), 4);
    assert_eq!(
        stderr(&out).trim(),
        format!("no event {UNKNOWN_ID} in store (retention 30 days)")
    );
}

#[test]
fn explain_unreadable_store_names_the_permission_problem() {
    if unsafe { libc::geteuid() } == 0 {
        return; // root reads everything; the check needs an unprivileged user
    }
    let env = Env::new();
    env.fill_store();
    fs::set_permissions(env.store_dir(), fs::Permissions::from_mode(0o000)).unwrap();
    let out = env.trueroot(&["explain", POLICY_MATCH_ID]);
    fs::set_permissions(env.store_dir(), fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(code(&out), 77, "stderr: {}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("permission denied"), "{err}");
    assert!(err.contains("root"), "{err}");
    assert!(!err.contains("no event"), "{err}");
}

#[test]
fn explain_missing_store_is_not_an_empty_result() {
    let env = Env::new();
    let out = env.trueroot(&["explain", UNKNOWN_ID]);
    assert_eq!(code(&out), 4);
    assert!(stderr(&out).contains("does not exist"), "{}", stderr(&out));
}

#[test]
fn coverage_prints_the_latest_event() {
    let env = Env::new();
    env.fill_store();
    let out = env.trueroot(&["coverage"]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let s = stdout(&out);
    assert!(s.contains("tier:"), "{s}");
    assert!(s.contains("T1"), "{s}");
    assert!(s.contains("42"), "latest backlog: {s}");
    assert!(s.contains("~/.config/gh"), "{s}");
    assert!(!s.contains("T2"), "older event leaked: {s}");

    let out = env.trueroot(&["coverage", "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["lineage"]["coverage"]["scan_backlog"], 42);
}

#[test]
fn coverage_says_after_a_crash() {
    let printed = |after_crash| {
        let at = ts("2026-11-24T12:00:00Z");
        let coverage = Coverage {
            after_crash,
            ..Coverage::default()
        };
        trueroot::cli::coverage::render(&Event::coverage(at, EventId::new_at(at), coverage))
    };
    let line = format!(
        "\n  after a crash:        {}\n",
        trueroot::coverage::AFTER_CRASH
    );
    assert!(printed(true).contains(&line), "{}", printed(true));
    assert!(!printed(false).contains("crash"), "{}", printed(false));
}

#[test]
fn status_exit_3_without_daemon() {
    let env = Env::new();
    let out = env.trueroot(&["status"]);
    assert_eq!(code(&out), 3);
    assert!(stdout(&out).contains("not running"), "{}", stdout(&out));
}

#[test]
fn status_exit_3_when_pid_is_dead() {
    let env = Env::new();
    let mut child = Command::new("true").spawn().unwrap();
    let pid = child.id();
    child.wait().unwrap();
    env.write_status(STATUS_T1, pid);
    let out = env.trueroot(&["status"]);
    assert_eq!(code(&out), 3, "{}", stdout(&out));
}

#[test]
fn status_t1_first_line_loud() {
    let env = Env::new();
    env.write_status(STATUS_T1, std::process::id());
    let out = env.trueroot(&["status"]);
    assert_eq!(code(&out), 1, "stderr: {}", stderr(&out));
    let s = stdout(&out);
    assert!(s.starts_with("tier: T1 — DEGRADED"), "{s}");
    // The reason is repeated as structured text below the headline.
    assert!(s.contains("\nreason: "), "{s}");
    assert!(s.contains("catalogue: 12 entries, 1 unmatchable"), "{s}");
}

#[test]
fn status_t2_exit_0_and_json() {
    let env = Env::new();
    env.write_status(&STATUS_T1.replace("\"T1\"", "\"T2\""), std::process::id());
    let out = env.trueroot(&["status", "--json"]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["running"], true);
    assert_eq!(v["status"]["tier"], "T2");
    assert!(Path::new(&env.run_dir()).join("status.json").exists());
}

/// Exit code of `status --expect-tier <want>` against a status at `tier`.
fn expect_tier_code(tier: &str, want: &str, age_ns: u64, edit: impl FnOnce(&mut Status)) -> i32 {
    let env = Env::new();
    let fixture = STATUS_T1.replace("\"T1\"", &format!("\"{tier}\""));
    env.write_status_with(&fixture, std::process::id(), age_ns, edit);
    code(&env.trueroot(&["status", "--expect-tier", want]))
}

#[test]
fn expect_tier_accepts_that_tier_or_better() {
    for (tier, t0, t1, t2) in [
        ("T2", 0, 0, 0),
        ("T1", 0, 0, 1),
        ("T0", 0, 1, 1),
        ("Tx", 1, 1, 1),
        // Not a tier this version knows: read as Tx.
        ("T9", 1, 1, 1),
    ] {
        for (want, exit) in [("T0", t0), ("T1", t1), ("T2", t2)] {
            assert_eq!(
                expect_tier_code(tier, want, 2_000_000_000, |_| {}),
                exit,
                "tier {tier}, --expect-tier {want}"
            );
        }
    }
}

#[test]
fn expect_tier_still_fails_an_unhealthy_daemon() {
    let fresh = 2_000_000_000;
    let stale = 3_600_000_000_000;
    assert_eq!(expect_tier_code("T2", "T0", stale, |_| {}), 1);
    assert_eq!(
        expect_tier_code("T1", "T1", fresh, |st| st.pipeline.alive = false),
        1
    );
    assert_eq!(
        expect_tier_code("T1", "T1", fresh, |st| {
            st.pipeline.ecs.as_mut().unwrap().open = false;
        }),
        1
    );
}

/// The daemon has written its status but not beaten yet.
#[test]
fn expect_tier_needs_a_first_heartbeat() {
    assert_eq!(expect_tier_code("T1", "T1", 0, |st| st.heartbeat_ns = 0), 1);
}

#[test]
fn expect_tier_exits_3_when_the_daemon_is_not_running() {
    let env = Env::new();
    assert_eq!(code(&env.trueroot(&["status", "--expect-tier", "T0"])), 3);
    let mut child = Command::new("true").spawn().unwrap();
    let pid = child.id();
    child.wait().unwrap();
    env.write_status(STATUS_T1, pid);
    assert_eq!(code(&env.trueroot(&["status", "--expect-tier", "T0"])), 3);
}

/// These functions of `packaging/install.sh`, as they are in it.
fn install_sh_functions(names: &[&str]) -> String {
    let script = include_str!("../../../packaging/install.sh");
    names
        .iter()
        .map(|name| {
            let from = script.find(&format!("\n{name}() {{\n")).expect(name) + 1;
            let len = script[from..].find("\n}\n").expect(name) + 3;
            &script[from..from + len]
        })
        .collect()
}

/// What `packaging/install.sh` reads from this binary's `status --json` about
/// the tier and the policy.
#[test]
fn install_sh_reads_the_tier_and_the_policy_error() {
    let read = |env: &Env| {
        let names = ["status_tier", "policy_error", "policy_rejected"];
        let functions = install_sh_functions(&names);
        let json = env.dir.path().join("json");
        fs::write(&json, stdout(&env.trueroot(&["status", "--json"]))).unwrap();
        names.map(|f| {
            let out = Command::new("sh")
                .args(["-c", &format!("{functions}{f}")])
                .stdin(fs::File::open(&json).unwrap())
                .output()
                .unwrap();
            stdout(&out)
        })
    };
    let env = Env::new();
    assert_eq!(read(&env), ["", "", ""], "no daemon");
    for tier in ["T0", "T1", "T2"] {
        env.write_status_with(STATUS_T1, std::process::id(), 2_000_000_000, |st| {
            st.tier = tier.into();
        });
        assert_eq!(read(&env), [&format!("{tier}\n"), "", "null\n"]);
    }
    env.write_status_with(STATUS_T1, std::process::id(), 2_000_000_000, |st| {
        st.policy.last_error = Some("active.toml: bad \"names\"\nline 2".into());
        st.policy.rejected = Some(true);
    });
    let want = "active.toml: bad \\\"names\\\"\\nline 2\n";
    assert_eq!(read(&env), ["T1\n", want, "true\n"]);
}

/// `packaging/install.sh` undoes an upgrade at one look that says Tx. A daemon
/// that is not running, or that names no tier it knows, is not that.
#[test]
fn install_sh_tells_tier_tx_from_no_answer() {
    let script = install_sh_functions(&["at_tx"]) + "at_tx";
    let env = Env::new();
    let at_tx = || {
        let json = env.dir.path().join("json");
        fs::write(&json, stdout(&env.trueroot(&["status", "--json"]))).unwrap();
        let sh = Command::new("sh")
            .args(["-c", &script])
            .stdin(fs::File::open(&json).unwrap())
            .status();
        sh.unwrap().success()
    };
    assert!(!at_tx(), "no daemon");
    for (tier, want) in [("T0", false), ("T1", false), ("", false), ("Tx", true)] {
        env.write_status_with(STATUS_T1, std::process::id(), 2_000_000_000, |st| {
            st.tier = tier.into();
        });
        assert_eq!(at_tx(), want, "{tier:?}");
    }
    let mut child = Command::new("true").spawn().unwrap();
    let pid = child.id();
    child.wait().unwrap();
    env.write_status_with(STATUS_T1, pid, 2_000_000_000, |st| st.tier = "Tx".into());
    assert!(!at_tx(), "left by a daemon that has ended");
}

/// An old daemon's status file is there until the new one writes its own. The
/// old one's pid can be another process by then: that is not the daemon.
#[test]
fn a_leftover_status_file_whose_pid_is_in_use_again_is_not_running() {
    let env = Env::new();
    let running = |pid: u32, pid_file: u32| {
        env.write_status_with(STATUS_T1, pid, 2_000_000_000, |st| st.tier = "Tx".into());
        let record = trueroot::watchdog::pid_record(pid_file).unwrap();
        fs::write(env.run_dir().join("trueroot.pid"), record).unwrap();
        let out = stdout(&env.trueroot(&["status", "--json"]));
        serde_json::from_str::<serde_json::Value>(&out).unwrap()["running"] == true
    };
    let mut other = Command::new("sleep").arg("60").spawn().unwrap();
    let (own, new) = (std::process::id(), other.id());
    let got = [running(own, own), running(own, new)];
    other.kill().unwrap();
    other.wait().unwrap();
    assert_eq!(got, [true, false]);
}

/// Whether `call` succeeds, among the health gate's functions of
/// `packaging/install.sh`, with this binary and `env`'s config.
fn install_sh_gate(env: &Env, tier: &str, call: &str) -> bool {
    let gate = install_sh_functions(&[
        "policy_rejected",
        "rules_lost",
        "catalogue_waits",
        "status_json_healthy",
        "healthy",
    ]);
    // `install.sh` has no config to name: a wrapper adds this one.
    let bin = env.dir.path().join("trueroot");
    let wrapper = format!(
        "#!/bin/sh\necho \"$*\" >>{0:?}/calls\nexec {1:?} \"$@\" --config {0:?}/config.toml\n",
        env.dir.path(),
        env!("CARGO_BIN_EXE_trueroot"),
    );
    fs::write(&bin, wrapper).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    Command::new("sh")
        .args(["-c", &format!("{gate}{call}")])
        .env("BIN", &bin)
        .env("TIER", tier)
        .status()
        .unwrap()
        .success()
}

/// A policy that is not in force fails `status`, but not the health gate: the
/// script judges it on its own. What else is wrong still fails the gate.
#[test]
fn install_sh_health_gate_leaves_the_policy_out() {
    let env = Env::new();
    for (tier, alive, want) in [
        ("T1", true, true),
        ("T2", true, false),
        ("T1", false, false),
    ] {
        env.write_status_with(STATUS_T1, std::process::id(), 2_000_000_000, |st| {
            st.policy.last_error = Some("active.toml: line 1".into());
            st.policy.rejected = Some(true);
            st.pipeline.alive = alive;
        });
        assert_eq!(code(&env.trueroot(&["status", "--expect-tier", tier])), 1);
        assert_eq!(
            install_sh_gate(&env, tier, "healthy"),
            want,
            "{tier}, alive {alive}"
        );
    }
}

/// Missing or damaged rule files fail `status`, but not the health gate: they
/// are no fault of the version, and undoing an upgrade does not bring them
/// back. What else is wrong still fails the gate.
#[test]
fn install_sh_health_gate_leaves_lost_rule_files_out() {
    let env = Env::new();
    let lost = |missing: &[&str], damaged: &[&str]| ScannerStatus {
        rules_missing: missing.iter().map(|&n| n.into()).collect(),
        rules_damaged: damaged.iter().map(|&n| n.into()).collect(),
        ..ScannerStatus::default()
    };
    for sc in [
        lost(&["gone"], &[]),
        lost(&[], &["cut"]),
        lost(&["gone"], &["cut"]),
    ] {
        for (tier, state, unproven, want) in [
            ("T1", "running", 0, true),
            ("T2", "running", 0, false),
            ("T1", "down", 0, false),
            ("T1", "running", UNPROVEN_MAX, false),
        ] {
            env.write_status_with(STATUS_T1, std::process::id(), 2_000_000_000, |st| {
                st.scanner = Some(ScannerStatus {
                    state: state.into(),
                    ..sc.clone()
                });
                st.canary = Some(CanaryStatus {
                    unproven,
                    ..CanaryStatus::default()
                });
            });
            assert_eq!(code(&env.trueroot(&["status", "--expect-tier", tier])), 1);
            assert_eq!(
                install_sh_gate(&env, tier, "healthy"),
                want,
                "{tier}, {sc:?}, scanner {state}, {unproven} canary rounds unproven"
            );
        }
    }
}

fn some_stuck() -> Stuck {
    Stuck {
        work: "the event store".into(),
        seconds: 40,
    }
}

/// A user decides whether their directories answer, so that must not undo an
/// upgrade. What else is wrong still fails the gate.
#[test]
fn install_sh_health_gate_leaves_directories_without_an_answer_out() {
    let env = Env::new();
    for (tier, alive, stuck, age_s, want, of) in [
        ("T1", true, false, 2, true, "catalogue"),
        ("T1", true, false, 2, true, "policy"),
        ("T1", true, false, 2, true, "net"),
        ("T2", true, false, 2, false, "catalogue"),
        ("T1", false, false, 2, false, "catalogue"),
        ("T1", true, true, 2, false, "catalogue"),
        ("T1", true, false, 15, false, "catalogue"),
    ] {
        env.write_status_with(STATUS_T1, std::process::id(), age_s * 1_000_000_000, |st| {
            let list = match of {
                "policy" => &mut st.policy.unanswered,
                "net" => &mut st.net.get_or_insert_default().unanswered,
                _ => &mut st.catalogue.unanswered,
            };
            *list = vec!["/home/u".into()];
            st.pipeline.alive = alive;
            st.stuck = stuck.then(some_stuck).into_iter().collect();
        });
        assert_eq!(code(&env.trueroot(&["status", "--expect-tier", tier])), 1);
        assert_eq!(
            install_sh_gate(&env, tier, "healthy"),
            want,
            "{tier}, alive {alive}, stuck {stuck}, {age_s} s old, {of}"
        );
    }
}

/// The health gate of `packaging/install.sh`, run against this binary: both
/// the way that uses `--expect-tier`, and the way for older binaries that
/// reads `status --json`, agree with `status --expect-tier`.
#[test]
fn install_sh_health_gate_agrees_with_status() {
    let agree = |what: &str, env: &Env, tier: &str| {
        let sh = |call: &str| install_sh_gate(env, tier, call);
        let want = code(&env.trueroot(&["status", "--expect-tier", tier])) == 0;
        assert_eq!(sh("healthy"), want, "{what}, {tier}: healthy");
        let calls = fs::read_to_string(env.dir.path().join("calls")).unwrap();
        assert!(
            calls.contains(&format!("status --expect-tier {tier}\n"))
                && !(want && calls.contains("--json")),
            "healthy did not use --expect-tier: {calls}"
        );
        assert_eq!(sh("status_json_healthy"), want, "{what}, {tier}: json");
        want
    };

    type Edit = fn(&mut Status);
    let cases: &[(&str, u64, Edit)] = &[
        ("healthy", 2, |_| {}),
        ("stale", 45, |_| {}),
        ("not current", 15, |_| {}),
        ("stuck work", 2, |st| st.stuck.push(some_stuck())),
        ("no heartbeat", 2, |st| st.heartbeat_ns = 0),
        ("dead pipeline", 2, |st| st.pipeline.alive = false),
        ("rules loaded", 2, |st| {
            st.pipeline.sigma = Some(SigmaStatus {
                alive: true,
                ..SigmaStatus::default()
            });
        }),
        ("a failed rule", 2, |st| {
            st.pipeline.sigma = Some(SigmaStatus {
                alive: true,
                rules_failed: 1,
                ..SigmaStatus::default()
            });
        }),
        ("no rules directory", 2, |st| {
            st.pipeline.sigma = Some(SigmaStatus {
                alive: true,
                load_error: Some("/etc/trueroot/sigma: not found".into()),
                ..SigmaStatus::default()
            });
        }),
        ("scanner stopped", 2, |st| {
            st.scanner = Some(ScannerStatus {
                state: "failed".into(),
                ..ScannerStatus::default()
            });
        }),
        ("late canary", 2, |st| {
            st.canary = Some(CanaryStatus {
                unproven: UNPROVEN_MAX - 1,
                ..CanaryStatus::default()
            });
        }),
        ("unproven canary", 2, |st| {
            st.canary = Some(CanaryStatus {
                unproven: UNPROVEN_MAX,
                ..CanaryStatus::default()
            });
        }),
    ];
    let mut healthy = Vec::new();
    for (what, age_s, edit) in cases {
        for tier in ["T0", "T1", "T2"] {
            let env = Env::new();
            env.write_status_with(STATUS_T1, std::process::id(), age_s * 1_000_000_000, edit);
            if agree(what, &env, tier) {
                healthy.push(format!("{what} {tier}"));
            }
        }
    }
    assert_eq!(
        healthy,
        [
            "healthy T0",
            "healthy T1",
            "rules loaded T0",
            "rules loaded T1",
            "late canary T0",
            "late canary T1"
        ]
    );
    assert!(!agree("no daemon", &Env::new(), "T0"));
}

#[test]
fn expect_tier_takes_only_the_working_tiers() {
    let env = Env::new();
    for bad in ["Tx", "t1", "T3", ""] {
        let out = env.trueroot(&["status", "--expect-tier", bad]);
        assert_eq!(code(&out), 2, "{bad:?}: {}", stderr(&out));
    }
}

#[test]
fn status_prints_the_kernel_check() {
    use trueroot::kernel_fix::{KernelCheck, Verdict};
    let env = Env::new();
    let show = |verdict| {
        env.write_status_with(STATUS_T1, std::process::id(), 2_000_000_000, |st| {
            st.kernel_check = Some(KernelCheck {
                verdict,
                detail: "why\x1b[31m".into(),
            });
        });
        stdout(&env.trueroot(&["status"]))
    };
    let s = show(Verdict::Affected);
    assert!(
        s.contains("kernel check: AFFECTED: why\\u{1b}[31m\n"),
        "{s}"
    );
    let s = show(Verdict::Unknown);
    assert!(s.contains("kernel check: unknown: why"), "{s}");
}

fn assert_no_raw_controls(what: &str, text: &str) {
    for c in text.chars() {
        assert!(
            !c.is_control() || c == '\n',
            "{what}: raw control char {:?} in {text:?}",
            c
        );
    }
}

#[test]
fn explain_escapes_control_characters() {
    let env = Env::new();
    env.fill_hostile_store();
    let out = env.trueroot(&["explain", POLICY_MATCH_ID]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let s = stdout(&out);
    assert_no_raw_controls("explain", &s);
    assert!(s.contains("\\u{1b}[31m"), "{s}");
    // A newline inside one field must not start a new output line.
    assert!(s.contains("foo\\u{1b}[2J\\u{a}bar"), "{s}");
    assert!(s.contains("x\\u{a}y\\u{d}z\\u{7}"), "{s}");
}

#[test]
fn coverage_escapes_control_characters() {
    let env = Env::new();
    env.fill_hostile_store();
    let out = env.trueroot(&["coverage"]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let s = stdout(&out);
    assert_no_raw_controls("coverage", &s);
    assert!(s.contains("T1\\u{1b}[31m"), "{s}");
}

#[test]
fn status_escapes_control_characters() {
    let env = Env::new();
    env.write_status_with(STATUS_T1, std::process::id(), 2_000_000_000, |st| {
        st.hooks_attached = vec!["h\x1b[31m".into()];
        st.hooks_failed = vec!["f\x1b[2J".into()];
        st.policy.last_error = Some("e\x1b[31m".into());
    });
    let out = env.trueroot(&["status"]);
    let s = stdout(&out);
    assert_no_raw_controls("status", &s);
    assert!(s.contains("h\\u{1b}[31m"), "{s}");
    assert!(s.contains("f\\u{1b}[2J"), "{s}");
}

#[test]
fn status_lines_report_every_field() {
    let env = Env::new();
    env.write_status(STATUS_T1, std::process::id());
    let s = stdout(&env.trueroot(&["status"]));
    assert!(s.contains(&format!("pid: {}\n", std::process::id())), "{s}");
    assert!(s.contains("heartbeat: 2s ago\n"), "{s}");
    assert!(
        s.contains("policy: generation 3, last error: none\n"),
        "{s}"
    );
    assert!(
        s.contains("hooks attached: sched_process_exec, sched_process_exit\n"),
        "{s}"
    );
    assert!(s.contains("hooks failed: none\n"), "{s}");
    assert!(
        s.contains("tgid_map_full 0, fork 0, argv_truncated 0, file_change 0\n"),
        "{s}"
    );
    assert!(s.contains("drops: exec 0, exit 0, policy_match 0"), "{s}");
    assert!(s.contains("pipeline: running"), "{s}");
}

#[test]
fn status_stale_heartbeat_is_below_t2() {
    let env = Env::new();
    env.write_status_with(
        &STATUS_T1.replace("\"T1\"", "\"T2\""),
        std::process::id(),
        3_600_000_000_000,
        |_| {},
    );
    let out = env.trueroot(&["status"]);
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    assert!(stdout(&out).contains("STALE"), "{}", stdout(&out));
}

fn status_code_with(edit: impl FnOnce(&mut Status)) -> (i32, String) {
    let env = Env::new();
    env.write_status_with(
        &STATUS_T1.replace("\"T1\"", "\"T2\""),
        std::process::id(),
        2_000_000_000,
        edit,
    );
    let out = env.trueroot(&["status"]);
    (code(&out), stdout(&out))
}

/// What the full queue lost is in the text, and changes no exit code.
#[test]
fn status_says_what_the_full_queue_lost() {
    let line = |s: &str| s.lines().find(|l| l.starts_with("LOST")).map(str::to_owned);
    let (rc, s) = status_code_with(|_| {});
    assert_eq!((rc, line(&s)), (0, None), "{s}");
    // Losses elsewhere have their own places.
    let (rc, s) = status_code_with(|st| st.drops.exec = 40);
    assert_eq!((rc, line(&s)), (0, None), "{s}");

    let (rc, s) = status_code_with(|st| {
        st.drops.exec = 40;
        st.pipeline.queue_drops = 2086;
        st.pipeline.queue_dropped_alerts = 408;
    });
    let l = line(&s).expect(&s);
    assert_eq!(rc, 0, "{s}");
    assert!(
        l.starts_with("LOST since the daemon started: 2086 records of ")
            && l.contains(", and 408 alerts. "),
        "{s}"
    );
    // Without the ECS state, as an older daemon wrote it.
    let (_, s) = status_code_with(|st| {
        st.pipeline.queue_drops = 1;
        st.pipeline.ecs = None;
    });
    assert!(line(&s).expect(&s).contains(": 1 record of "), "{s}");
}

/// The daemon counts from its start, which the pid file has.
#[test]
fn status_says_since_when_the_queue_lost() {
    let env = Env::new();
    let me = std::process::id();
    env.write_status_with(STATUS_T1, me, 2_000_000_000, |st| {
        st.pipeline.queue_drops = 5;
    });
    let record = trueroot::watchdog::pid_record(me).unwrap();
    fs::write(env.run_dir().join("trueroot.pid"), record).unwrap();
    let s = stdout(&env.trueroot(&["status"]));
    let (_, rest) = s.split_once("\nLOST since the daemon started (").expect(&s);
    let (at, rest) = rest.split_once("): 5 records of ").expect(&s);
    assert!(rest.ends_with(" For the times see its journal\n"), "{s}");
    let ago = Timestamp::now().duration_since(ts(at)).as_secs();
    assert!((0..3600).contains(&ago), "{ago} s ago: {s}");
}

/// One write, also with a loss: `trueroot status | head -1` can close the pipe
/// after the first one, and a second one would then panic.
#[test]
fn status_with_a_loss_is_one_write() {
    let env = Env::new();
    env.write_status_with(STATUS_T1, std::process::id(), 2_000_000_000, |st| {
        st.pipeline.queue_drops = 5;
    });
    let (mut read, write) = std::io::pipe().unwrap();
    // Packet mode: each read returns what one write wrote.
    let set = unsafe { libc::fcntl(write.as_raw_fd(), libc::F_SETFL, libc::O_DIRECT) };
    assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
    let mut child = Command::new(env!("CARGO_BIN_EXE_trueroot"))
        .arg("status")
        .arg("--config")
        .arg(env.dir.path().join("config.toml"))
        .stdout(write)
        .spawn()
        .unwrap();
    let mut writes = Vec::new();
    let mut buf = [0; 2 * libc::PIPE_BUF];
    loop {
        let n = read.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        // The kernel splits a longer write.
        assert!(n < libc::PIPE_BUF, "too long for this test: {n} bytes");
        writes.push(String::from_utf8(buf[..n].to_vec()).unwrap());
    }
    assert_eq!(child.wait().unwrap().code(), Some(1), "T1");
    assert_eq!(writes.len(), 1, "{writes:#?}");
    let last = writes[0].lines().last().unwrap();
    assert!(last.starts_with("LOST since "), "{writes:#?}");
    assert!(writes[0].ends_with(" its journal\n"), "{writes:#?}");
}

/// An older daemon's file lacks the newest counters, a newer one's has some
/// that this program does not know. What is missing is not called 0.
#[test]
fn status_reads_queue_counters_of_other_versions() {
    let show = |edit: fn(&mut serde_json::Map<String, serde_json::Value>)| {
        let env = Env::new();
        env.write_status_with(STATUS_T1, std::process::id(), 2_000_000_000, |st| {
            st.pipeline.queue_drops = 5;
        });
        let path = env.run_dir().join("status.json");
        let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        edit(v["pipeline"].as_object_mut().unwrap());
        fs::write(&path, v.to_string()).unwrap();
        let out = env.trueroot(&["status"]);
        assert_eq!(code(&out), 1, "T1: {}", stderr(&out));
        stdout(&out)
    };
    // It counted alerts in `queue_drops` too: no word about alerts.
    let s = show(|p| assert!(p.remove("queue_dropped_alerts").is_some()));
    let l = s.lines().find(|l| l.starts_with("LOST")).expect(&s);
    assert!(l.contains(": 5 records of ") && !l.contains("alert"), "{s}");
    let s = show(|p| {
        p.remove("queue_drops");
        p.remove("queue_dropped_alerts");
    });
    assert!(!s.contains("LOST"), "{s}");
    let s = show(|p| {
        p.insert("queue_dropped_dreams".into(), 9.into());
    });
    assert!(s.contains("LOST") && s.contains(": 5 records of "), "{s}");
}

/// Exit 1 only for a policy that is not in force. A status without
/// `policy.rejected` is an older daemon's; `None` here writes it as one.
#[test]
fn status_exits_1_only_when_the_policy_is_not_in_force() {
    const EXCLUDED: &str = "/p/active.toml: applied with excluded objects: /a in \"x\" and \"y\"";
    const LEFT_OUT: &str = "/p/active.toml: applied with objects left out: 3 of class \"x\"";
    const NO_EGRESS: &str =
        "<shipped policy.toml>: egress rules not applied: the DNS name hash key is not set";
    const BROKEN: &str = "/p/active.toml: line 1: applied with excluded objects: is no key";
    for (rejected, error, want) in [
        (Some(true), Some(BROKEN), 1),
        (Some(true), Some(EXCLUDED), 1),
        (Some(false), None, 0),
        (Some(false), Some(EXCLUDED), 0),
        (Some(false), Some("a text of a later version"), 0),
        (None, None, 0),
        (None, Some(EXCLUDED), 0),
        (None, Some(LEFT_OUT), 0),
        (None, Some(NO_EGRESS), 0),
        (None, Some(BROKEN), 1),
        (None, Some("policy maps unavailable: no such map"), 1),
    ] {
        let env = Env::new();
        let base = STATUS_T1.replace("\"T1\"", "\"T2\"");
        env.write_status_with(&base, std::process::id(), 2_000_000_000, |st| {
            st.policy.last_error = error.map(str::to_owned);
            st.policy.rejected = rejected;
        });
        if rejected.is_none() {
            let path = env.dir.path().join("run/status.json");
            let mut v: serde_json::Value =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            v["policy"].as_object_mut().unwrap().remove("rejected");
            fs::write(&path, v.to_string()).unwrap();
        }
        let out = env.trueroot(&["status"]);
        let s = stdout(&out);
        let what = format!("{rejected:?}, {error:?}:\n{s}");
        assert_eq!(code(&out), want, "{what}");
        assert_eq!(s.contains("policy: REJECTED"), want == 1, "{what}");
        let warned = want == 0 && error.is_some();
        assert_eq!(s.contains("policy: warning"), warned, "{what}");
    }
}

#[test]
fn status_text_shows_the_boot_fallback() {
    let (_, s) = status_code_with(|st| {
        st.enforcement = Some(trueroot::status::EnforcementStatus {
            configured: true,
            armed: false,
            reason: Some("boot assessment fallback after 3 unconfirmed boots".into()),
        });
        st.boot_assess = Some(trueroot::boot_assess::BootState {
            boot_id: "b4".into(),
            unconfirmed: 3,
            armed: false,
            confirmed: false,
            latched: true,
        });
    });
    assert!(
        s.contains(
            "enforcement: observe-only (boot assessment fallback after 3 unconfirmed boots; \
             run \"trueroot enforce rearm\")\n"
        ),
        "{s}"
    );
    let (_, s) = status_code_with(|st| {
        st.enforcement = Some(trueroot::status::EnforcementStatus {
            configured: true,
            armed: true,
            reason: None,
        });
    });
    assert!(s.contains("enforcement: armed\n"), "{s}");
    let (_, s) = status_code_with(|st| {
        st.enforcement = Some(trueroot::status::EnforcementStatus {
            configured: false,
            armed: false,
            reason: None,
        });
    });
    assert!(
        s.contains("enforcement: off (enforce_enabled = false)\n"),
        "{s}"
    );
}

#[test]
fn enforce_rearm_clears_the_state() {
    let env = Env::new();
    let state = env.state_dir().join(trueroot::boot_assess::STATE_FILE);
    fs::write(
        &state,
        br#"{"boot_id":"b4","unconfirmed":3,"armed":false,"confirmed":false,"latched":true}"#,
    )
    .unwrap();
    let out = env.trueroot(&["enforce", "rearm"]);
    assert_eq!(code(&out), 0, "{}", stdout(&out));
    assert!(stdout(&out).contains("restart"), "{}", stdout(&out));
    let s = trueroot::boot_assess::load(&state).unwrap();
    assert!(!s.latched && s.unconfirmed == 0, "{s:?}");
}

#[test]
fn status_exit_1_when_ecs_closed() {
    let (c, s) = status_code_with(|st| {
        st.pipeline.ecs = Some(EcsStatus {
            open: false,
            error: Some("EACCES: \x1b[31mdenied".into()),
            ..EcsStatus::default()
        });
    });
    assert_eq!(c, 1, "{s}");
    assert!(s.contains("ecs: CLOSED"), "{s}");
    assert!(!s.contains('\x1b'), "unsanitized error: {s}");
}

#[test]
fn status_exit_1_when_ecs_last_write_full() {
    let (c, s) = status_code_with(|st| {
        st.pipeline.ecs = Some(EcsStatus {
            open: true,
            last_write_full: true,
            ..EcsStatus::default()
        });
    });
    assert_eq!(c, 1, "{s}");
    assert!(s.contains("ecs: LAST WRITE FAILED: disk full"), "{s}");
}

#[test]
fn status_exits_1_when_a_feed_is_stuck() {
    let stuck = EcsStatus {
        open: true,
        stalled: true,
        dropped_queue: 9,
        dropped_coverage: 3,
        ..EcsStatus::default()
    };
    let (c, s) = status_code_with(|st| st.pipeline.ecs = Some(stuck.clone()));
    assert_eq!(c, 1, "{s}");
    assert!(s.contains("ecs: STUCK"), "{s}");
    assert!(s.contains("queue 9, coverage 3"), "{s}");
    let (c, s) = status_code_with(|st| st.pipeline.forward = Some(stuck.clone()));
    assert_eq!(c, 1, "{s}");
    assert!(s.contains("forward: STUCK"), "{s}");
}

/// What the daemon before this one lost is no fault of the one that runs.
#[test]
fn status_says_after_a_crash_and_still_exits_0() {
    let (c, s) = status_code_with(|_| {});
    assert_eq!(c, 0, "{s}");
    assert!(!s.contains("did not stop in order"), "{s}");
    let (c, s) = status_code_with(|st| st.after_crash = true);
    assert_eq!(c, 0, "{s}");
    let line = format!("after a crash: {}\n", trueroot::coverage::AFTER_CRASH);
    assert!(s.contains(&line), "{s}");
}

/// The daemon lives and its last heartbeat is within the timeout, but the file
/// no longer says how it is.
#[test]
fn status_exits_1_when_its_file_is_old_or_work_is_stuck() {
    let env = Env::new();
    let t2 = STATUS_T1.replace("\"T1\"", "\"T2\"");
    let status = |age_s: u64, stuck: &[&str]| {
        env.write_status_with(&t2, std::process::id(), age_s * 1_000_000_000, |st| {
            st.stuck = stuck
                .iter()
                .map(|work| Stuck {
                    work: (*work).to_owned(),
                    seconds: 12,
                })
                .collect();
        });
        let text = env.trueroot(&["status"]);
        let json: serde_json::Value =
            serde_json::from_str(&stdout(&env.trueroot(&["status", "--json"]))).unwrap();
        (code(&text), stdout(&text), json["current"].clone())
    };
    let (c, s, current) = status(2, &[]);
    assert_eq!((c, current), (0, true.into()), "{s}");
    let (c, s, current) = status(20, &[]);
    assert_eq!((c, current), (1, false.into()), "{s}");
    assert!(s.starts_with("NOT CURRENT: "), "{s}");
    let (c, s, current) = status(2, &["confirming the boot"]);
    assert_eq!((c, current), (1, true.into()), "{s}");
    assert!(s.contains("STUCK: confirming the boot, for 12s\n"), "{s}");
}

/// Losses can explain each round, so there is no tamper; that no round has
/// come back for so long still has to show.
#[test]
fn status_exits_1_when_the_canary_proves_nothing_for_long() {
    let canary = |unproven| {
        status_code_with(|st| {
            st.canary = Some(CanaryStatus {
                state: "late".into(),
                unproven,
                ..CanaryStatus::default()
            });
        })
    };
    let (c, s) = canary(9);
    assert_eq!(c, 0, "{s}");
    assert!(
        s.contains("\ncanary: late, 9 rounds in a row not proven\n"),
        "{s}"
    );
    let (c, s) = canary(10);
    assert_eq!(c, 1, "{s}");
    assert!(
        s.contains(
            "\ncanary: late, NOT PROVEN for 10 rounds in a row: exec telemetry may be blind\n"
        ),
        "{s}"
    );
    let (c, s) = canary(0);
    assert_eq!(c, 0, "{s}");
    assert!(s.contains("\ncanary: late\n"), "{s}");
    assert!(!status_code_with(|_| ()).1.contains("canary:"));
}

#[test]
fn status_exits_1_when_forward_closed() {
    let (c, s) = status_code_with(|st| {
        st.pipeline.ecs = Some(EcsStatus {
            open: true,
            ..EcsStatus::default()
        });
        st.pipeline.forward = Some(EcsStatus {
            open: false,
            error: Some("EACCES: \x1b[31mdenied".into()),
            ..EcsStatus::default()
        });
    });
    assert_eq!(c, 1, "{s}");
    assert!(s.contains("forward: CLOSED"), "{s}");
    assert!(!s.contains('\x1b'), "unsanitized error: {s}");
}

#[test]
fn status_exits_1_when_forward_full() {
    let (c, s) = status_code_with(|st| {
        st.pipeline.ecs = Some(EcsStatus {
            open: true,
            ..EcsStatus::default()
        });
        st.pipeline.forward = Some(EcsStatus {
            open: true,
            last_write_full: true,
            ..EcsStatus::default()
        });
    });
    assert_eq!(c, 1, "{s}");
    assert!(s.contains("forward: LAST WRITE FAILED: disk full"), "{s}");
}

fn sigma_status_code(sigma: Option<SigmaStatus>) -> (i32, String) {
    status_code_with(|st| {
        st.pipeline.ecs = Some(EcsStatus {
            open: true,
            ..EcsStatus::default()
        });
        st.pipeline.sigma = sigma;
    })
}

fn sigma_ok() -> SigmaStatus {
    SigmaStatus {
        rules_loaded: 2,
        alive: true,
        ..SigmaStatus::default()
    }
}

#[test]
fn status_exits_1_when_sigma_thread_dead() {
    let (c, s) = sigma_status_code(Some(SigmaStatus {
        rules_loaded: 0,
        alive: false,
        ..sigma_ok()
    }));
    assert_eq!(c, 1, "{s}");
    assert!(s.contains("sigma: THREAD DEAD"), "{s}");
}

#[test]
fn status_exits_1_when_sigma_rules_failed() {
    let (c, s) = sigma_status_code(Some(SigmaStatus {
        rules_failed: 1,
        ..sigma_ok()
    }));
    assert_eq!(c, 1, "{s}");
    assert!(s.contains("1 failed"), "{s}");
}

#[test]
fn status_exits_1_when_sigma_load_error() {
    let (c, s) = sigma_status_code(Some(SigmaStatus {
        load_error: Some("/etc/x: \x1b[31mwritable by group or other".into()),
        ..sigma_ok()
    }));
    assert_eq!(c, 1, "{s}");
    assert!(s.contains("sigma: RULES NOT LOADED"), "{s}");
    assert!(!s.contains('\x1b'), "unsanitized error: {s}");
}

#[test]
fn status_exits_0_when_sigma_clear_or_absent() {
    let (c, s) = sigma_status_code(Some(sigma_ok()));
    assert_eq!(c, 0, "{s}");
    assert!(s.contains("sigma: running, 2 rules loaded"), "{s}");
    let (c, s) = sigma_status_code(None);
    assert_eq!(c, 0, "{s}");
    assert!(!s.contains("sigma:"), "{s}");
}

#[test]
fn status_exits_0_when_forward_absent() {
    let (c, s) = status_code_with(|st| {
        st.pipeline.ecs = Some(EcsStatus {
            open: true,
            ..EcsStatus::default()
        });
        st.pipeline.forward = None;
    });
    assert_eq!(c, 0, "{s}");
    assert!(!s.contains("forward:"), "{s}");
}

#[test]
fn status_old_daemon_without_ecs_section_is_not_an_ecs_failure() {
    let env = Env::new();
    env.write_status_with(
        &STATUS_T1.replace("\"T1\"", "\"T2\""),
        std::process::id(),
        2_000_000_000,
        |_| {},
    );
    // A pre-W8 daemon wrote no `pipeline.ecs`.
    let path = env.run_dir().join("status.json");
    let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    v["pipeline"].as_object_mut().unwrap().remove("ecs");
    fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();

    let out = env.trueroot(&["status"]);
    let s = stdout(&out);
    assert!(s.contains("ecs: not reported (older daemon)"), "{s}");
    assert!(!s.contains("ecs: CLOSED"), "{s}");
    assert_eq!(code(&out), 0, "{s}");
}

#[test]
fn status_exit_1_when_pipeline_not_started() {
    let (c, s) = status_code_with(|st| st.pipeline.started = false);
    assert_eq!(c, 1, "{s}");
}

#[test]
fn status_exit_1_when_pipeline_thread_died() {
    let (c, s) = status_code_with(|st| {
        st.pipeline.started = true;
        st.pipeline.alive = false;
    });
    assert_eq!(c, 1, "{s}");
}

#[test]
fn status_exit_0_with_rate_drops() {
    let (c, s) = status_code_with(|st| {
        st.pipeline.ecs = Some(EcsStatus {
            open: true,
            dropped_rate: 5000,
            ..EcsStatus::default()
        });
    });
    assert_eq!(c, 0, "{s}");
    assert!(s.contains("dropped rate 5000"), "{s}");
}

fn scanner(state: &str) -> ScannerStatus {
    ScannerStatus {
        state: state.into(),
        mode: "audit".into(),
        strict: "off".into(),
        ..ScannerStatus::default()
    }
}

/// Review focus 5: a scanner that is configured and not running is not a
/// healthy daemon. Without a scanner section (av off) nothing changes.
#[test]
fn status_exits_1_when_scanner_not_running() {
    let (c, s) = status_code_with(|_| {});
    assert_eq!(c, 0, "{s}");
    assert!(!s.contains("scanner:"), "{s}");
    // O-4: off is said, and is not a failure.
    assert!(
        s.contains("antivirus: disabled (av_enabled = false); its kernel hook is not attached\n"),
        "{s}"
    );

    let (c, s) = status_code_with(|st| st.scanner = Some(scanner("running")));
    assert_eq!(c, 0, "{s}");
    assert!(
        s.contains(
            "scanner: running, mode audit, strict off, backlog 0, unscanned 0, \
             quarantine failed 0, unsettled 0\n"
        ),
        "{s}"
    );
    assert!(!s.contains("antivirus: disabled"), "{s}");

    for state in ["down", "starting", "off", "x\x1b[31m"] {
        let (c, s) = status_code_with(|st| st.scanner = Some(scanner(state)));
        assert_eq!(c, 1, "{state}: {s}");
        assert_no_raw_controls("status", &s);
    }
    let (_, s) = status_code_with(|st| st.scanner = Some(scanner("down")));
    assert!(s.contains("scanner: DOWN, "), "{s}");
}

/// A scanner that runs without some of the imported rules says which, and is
/// not healthy.
#[test]
fn status_names_missing_rule_files_and_exits_1() {
    let (c, s) = status_code_with(|st| {
        let mut sc = scanner("running");
        sc.rules_missing = vec!["set-a".into(), "x\x1b[31m".into()];
        st.scanner = Some(sc);
    });
    assert_eq!(c, 1, "{s}");
    assert!(s.contains("scanner: running, "), "{s}");
    assert!(
        s.contains("RULE FILES MISSING: set-a, x\\u{1b}[31m; files are scanned without them"),
        "{s}"
    );
    assert_no_raw_controls("status", &s);
}

#[test]
fn status_names_directories_without_an_answer_and_exits_1() {
    let (c, s) = status_code_with(|st| {
        st.catalogue.unanswered = vec!["/home/u".into(), "/home/x\x1b[31m".into()];
    });
    assert_eq!(c, 1, "{s}");
    let line = "catalogue: NOT COMPLETE: no answer from /home/u, /home/x\\u{1b}[31m; \
                new programs there are not known\n";
    assert!(s.contains(line), "{s}");
    assert_no_raw_controls("status", &s);
}

/// Other than what is left out for good, which is a warning only.
#[test]
fn status_exits_1_while_a_directory_of_the_policy_has_no_answer() {
    const LEFT_OUT: &str = "/p/active.toml: applied with objects left out: keys: \"/etc/ssh\" ...";
    for (unanswered, want) in [(vec![], 0), (vec!["/etc/ssh".into()], 1)] {
        let (c, s) = status_code_with(|st| {
            st.policy.rejected = Some(false);
            st.policy.last_error = Some(LEFT_OUT.into());
            st.policy.unanswered = unanswered;
        });
        assert_eq!(c, want, "{s}");
        assert!(
            s.contains("/etc/ssh") && s.contains("policy: warning"),
            "{s}"
        );
        assert_eq!(s.contains("policy: NOT COMPLETE"), want == 1, "{s}");
    }
}

/// The last error is then the refusal, which does not name the directory.
#[test]
fn status_names_the_policys_directory_without_an_answer_after_a_refusal() {
    let (c, s) = status_code_with(|st| {
        st.policy.rejected = Some(true);
        st.policy.last_error = Some("/p/active.toml: line 1".into());
        st.policy.unanswered = vec!["/etc/ssh".into(), "/srv/x\x1b[31m".into()];
    });
    assert_eq!(c, 1, "{s}");
    let line = "policy: NOT COMPLETE: no answer from /etc/ssh, /srv/x\\u{1b}[31m \
                when the policy in force was loaded\n";
    assert!(s.contains(line), "{s}");
    assert_no_raw_controls("status", &s);
}

/// Also while the resolvers of before are in use: they need not be the host's.
#[test]
fn status_names_a_resolver_file_without_an_answer_and_exits_1() {
    for (list, said) in [(vec!["127.0.0.77".into()], "127.0.0.77"), (vec![], "none")] {
        let (c, s) = status_code_with(|st| {
            let net = st.net.get_or_insert_default();
            net.unanswered = vec!["/etc/resolv.conf".into()];
            net.resolvers = list;
        });
        assert_eq!(c, 1, "{s}");
        let line = format!(
            "resolvers: NOT READ: no answer from /etc/resolv.conf; in use as before: {said}\n"
        );
        assert!(s.contains(&line), "{s}");
    }
}

#[test]
fn status_names_damaged_rule_files_and_exits_1() {
    let (c, s) = status_code_with(|st| {
        let mut sc = scanner("running");
        sc.rules_damaged = vec!["set-a".into(), "x\x1b[31m".into()];
        st.scanner = Some(sc);
    });
    assert_eq!(c, 1, "{s}");
    assert!(
        s.contains("RULE FILES DAMAGED: set-a, x\\u{1b}[31m; files are scanned without them"),
        "{s}"
    );
    assert!(!s.contains("MISSING"), "{s}");
    assert_no_raw_controls("status", &s);
}

#[test]
fn status_exit_ignores_scanner_counters() {
    let (c, s) = status_code_with(|st| {
        let mut sc = scanner("running");
        sc.backlog = 7;
        sc.skipped_by_size = 2;
        sc.unscanned.size = 2;
        sc.unscanned.worker_crash = 3;
        sc.unscanned.kernel_record_drops = 4;
        sc.quarantine.failed = 1;
        sc.quarantine.unsettled = 2;
        st.scanner = Some(sc);
    });
    assert_eq!(c, 0, "{s}");
    let end = "backlog 7, unscanned 9, quarantine failed 1, unsettled 2\n";
    assert!(s.contains(end), "{s}");
}

#[test]
fn explain_prints_author_and_scan_block() {
    let env = Env::new();
    let clock = Arc::new(FakeClock::new(ts("2026-11-24T12:00:00Z")));
    let store = Store::open(
        StoreConfig {
            dir: env.store_dir(),
            retention_days: 30,
            max_bytes: u64::MAX,
        },
        clock,
    )
    .unwrap();
    let t = ts("2026-11-24T12:00:03Z");
    let mut lin = Lineage::new(vec![]);
    lin.scan = Some(Scan {
        rules_epoch: Some(4),
        trigger: Some("exec".into()),
        repeat_count: Some(348),
        first_event_id: Some(UNKNOWN_ID.parse().unwrap()),
        ..Scan::default()
    });
    store.handle().submit(Event::av(
        t,
        POLICY_MATCH_ID.parse().unwrap(),
        AvAction::Match,
        None,
        None,
        File {
            path: "/var/lib/trueroot-avtest/m1".into(),
            inode: None,
            device: None,
            size: Some(2048),
            hash: Some(FileHash {
                sha256: "ab".repeat(32),
            }),
            ..File::default()
        },
        Some(Rule {
            id: "marker.trueroot_av_test_marker".into(),
            name: "trueroot_av_test_marker".into(),
            ruleset: Some("marker".into()),
            license: Some("MIT".into()),
            author: Some("trueroot\x1b[31m tests".into()),
        }),
        Effective::Audit,
        lin,
    ));
    store.flush();
    drop(store);

    let out = env.trueroot(&["explain", POLICY_MATCH_ID]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let s = stdout(&out);
    assert_no_raw_controls("explain", &s);
    assert!(s.contains("  action:   av_match\n"), "{s}");
    assert!(
        s.contains(
            "  source:   marker (license MIT)\n  author:   trueroot\\u{1b}[31m tests\n  file:     /var/lib/trueroot-avtest/m1\n"
        ),
        "{s}"
    );
    assert!(s.contains("  size:     2048 bytes\n"), "{s}");
    assert!(
        s.contains(&format!("  sha256:   {}\n", "ab".repeat(32))),
        "{s}"
    );
    assert!(
        s.contains(&format!(
            "\nScan\n  trigger:  exec\n  rules epoch: 4\n  repeats:  348 (of event {UNKNOWN_ID})\n"
        )),
        "{s}"
    );
    assert!(
        !s.contains("skip reason"),
        "unset fields are not printed: {s}"
    );
}

#[test]
fn status_pid_file_guards_pid_reuse() {
    let env = Env::new();
    let t2 = STATUS_T1.replace("\"T1\"", "\"T2\"");
    env.write_status(&t2, std::process::id());
    // A pid file whose recorded start time is not this process's: the pid
    // was recycled.
    fs::write(
        env.run_dir().join("trueroot.pid"),
        format!("{} 1\n", std::process::id()),
    )
    .unwrap();
    assert_eq!(code(&env.trueroot(&["status"])), 3);
    // The matching record is alive.
    fs::write(
        env.run_dir().join("trueroot.pid"),
        trueroot::watchdog::pid_record(std::process::id()).unwrap(),
    )
    .unwrap();
    assert_eq!(code(&env.trueroot(&["status"])), 0);
}

#[test]
fn unreadable_day_file_is_a_permission_error() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let env = Env::new();
    env.fill_store();
    let day = env.store_dir().join("events-2026-11-24.db");
    fs::set_permissions(&day, fs::Permissions::from_mode(0o000)).unwrap();
    let out = env.trueroot(&["explain", POLICY_MATCH_ID]);
    fs::set_permissions(&day, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(code(&out), 77, "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("events-2026-11-24.db"),
        "{}",
        stderr(&out)
    );
}

/// W1: `explain` shows what a launch-guard or self-protection event decided
/// on, and the hook and directory of a policy match that has them.
#[test]
fn explain_renders_launch_guard_and_self_protection() {
    let env = Env::new();
    let clock = Arc::new(FakeClock::new(ts("2026-11-24T12:00:00Z")));
    let store = Store::open(
        StoreConfig {
            dir: env.store_dir(),
            retention_days: 30,
            max_bytes: u64::MAX,
        },
        clock,
    )
    .unwrap();
    let h = store.handle();
    let at = |s: &str| ts(&format!("2026-11-24T{s}Z"));
    let rule = |id: &str| Rule {
        id: id.into(),
        name: id.into(),
        ruleset: None,
        license: None,
        author: None,
    };
    let agent = || {
        proc(
            300,
            "/usr/local/bin/lt-agent",
            &["lt-agent", "--yolo"],
            None,
        )
    };

    let mut lin = Lineage::new(vec![Tag::Agent, Tag::AgentUnsafeLaunch]);
    lin.object_class = Some("agent-cli".into());
    lin.mode = Some(Mode::Audit);
    lin.effective = Some(Effective::Audit);
    lin.launch_guard = Some(GuardInfo {
        flag: Some("--yolo".into()),
        interactive: false,
        allowed_parent: Some("/usr/bin/cron".into()),
        allowed_unit: None,
        scan_complete: false,
        argv_source: ArgvSource::Exec,
    });
    lin.reason = Some("allow launch of /usr/local/bin/lt-agent: flag --yolo".into());
    let guard_id = EventId::new_at(at("12:00:04"));
    h.submit(Event::launch_guard(
        at("12:00:04"),
        guard_id,
        agent(),
        None,
        lin,
        rule("launch.unsafe-flags"),
    ));

    let mut lin = Lineage::new(vec![Tag::Agent]);
    lin.object_class = Some("trueroot.self".into());
    lin.mode = Some(Mode::Enforce);
    lin.effective = Some(Effective::Denied);
    lin.self_protection = Some(SelfProtInfo {
        hook: "task_kill".into(),
        target: "daemon pid 812, signal 15".into(),
        suppressed: 0,
        probe_shaped: false,
        record_only: false,
    });
    let self_id = EventId::new_at(at("12:00:05"));
    h.submit(Event::self_protection(
        at("12:00:05"),
        self_id,
        agent(),
        None,
        lin,
        rule("self.protect"),
    ));

    let mut lin = Lineage::new(vec![Tag::Agent]);
    lin.object_class = Some("persist.user-units".into());
    lin.mode = Some(Mode::Enforce);
    lin.hook = Some("inode_create".into());
    let match_id = EventId::new_at(at("12:00:06"));
    h.submit(Event::policy_match(
        at("12:00:06"),
        match_id,
        agent(),
        None,
        File {
            path: "/home/u/.config/systemd/user/evil.service".into(),
            inode: None,
            device: None,
            size: None,
            hash: None,
            directory: Some("/home/u/.config/systemd/user".into()),
            ..File::default()
        },
        rule("persist.user-units.agent"),
        Effective::Denied,
        lin,
    ));
    // A file guarded by name: where it is, and whether that is all of the
    // path. The process chose the names.
    let by_name = [false, true].map(|truncated| {
        let mut lin = Lineage::new(vec![Tag::Agent]);
        lin.fs_directory = Some(FsDirectory {
            path: "src/a\x1b]0;x\n/.git/hooks".into(),
            truncated,
        });
        let id = EventId::new_at(at("12:00:07"));
        h.submit(Event::policy_match(
            at("12:00:07"),
            id,
            agent(),
            None,
            File {
                path: "pre-commit".into(),
                ..File::default()
            },
            rule("persist.repo-hooks.agent"),
            Effective::Audit,
            lin,
        ));
        id
    });
    store.flush();
    drop(store);

    let out = env.trueroot(&["explain", &guard_id.to_string()]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let s = stdout(&out);
    for line in [
        "  action:   launch_guard\n",
        "  id:       launch.unsafe-flags\n",
        "  class:    agent-cli\n",
        "  mode:     audit (effective: audit)\n",
        "  flag:     --yolo\n",
        "  terminal: no\n",
        "  parent:   /usr/bin/cron (allowlisted)\n",
        "  scan:     incomplete\n",
        "  argv:     from exec\n",
    ] {
        assert!(s.contains(line), "missing {line:?} in:\n{s}");
    }

    let out = env.trueroot(&["explain", &self_id.to_string()]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let s = stdout(&out);
    for line in [
        "  action:   self_protection\n",
        "  outcome:  failure\n",
        "  id:       self.protect\n",
        "  class:    trueroot.self\n",
        "  mode:     enforce (effective: denied)\n",
        "  hook:     task_kill\n",
        "  target:   daemon pid 812, signal 15\n",
    ] {
        assert!(s.contains(line), "missing {line:?} in:\n{s}");
    }

    let out = env.trueroot(&["explain", &match_id.to_string()]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let s = stdout(&out);
    for line in [
        "  hook:     inode_create\n",
        "  file:     /home/u/.config/systemd/user/evil.service\n",
        "  directory: /home/u/.config/systemd/user\n",
    ] {
        assert!(s.contains(line), "missing {line:?} in:\n{s}");
    }

    for (id, what) in by_name.iter().zip([
        "from the root of its filesystem",
        "cut: there are more directories above",
    ]) {
        let out = env.trueroot(&["explain", &id.to_string()]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        let s = stdout(&out);
        let line = format!("  fs directory: src/a\\u{{1b}}]0;x\\u{{a}}/.git/hooks ({what})\n");
        assert!(s.contains(&line), "missing {line:?} in:\n{s}");
    }
}

#[test]
fn help_documents_exit_codes() {
    for (cmd, codes) in [
        ("status", &["0", "1", "3", "70", "77"][..]),
        ("coverage", &["0", "4", "70", "77"][..]),
        ("explain", &["0", "2", "4", "70", "77"][..]),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_trueroot"))
            .args([cmd, "--help"])
            .output()
            .unwrap();
        let s = stdout(&out);
        let table = s
            .split("Exit codes:")
            .nth(1)
            .unwrap_or_else(|| panic!("{cmd}: {s}"));
        for c in codes {
            assert!(
                table
                    .lines()
                    .any(|l| l.trim_start().starts_with(&format!("{c} "))),
                "{cmd} help lacks exit code {c}: {s}"
            );
        }
    }
}

// --- `trueroot sigma check` (W6 Task 11), with the real Sigma engine ---

const SIGMA_MARKER: &str = "title: Marker
id: 7f0c
license: MIT
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    Image|endswith: /marker
  condition: selection
";

const SIGMA_RE: &str = "title: Regex
id: 7f0d
license: MIT
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    CommandLine|re: 'x[0-9]'
  condition: selection
";

/// A 0755 rules directory holding `files`, each 0644.
fn sigma_dir(files: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("rules");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    for (name, text) in files {
        let p = dir.join(name);
        fs::write(&p, text).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    }
    (d, dir)
}

fn sigma_check(dir: &Path, json: bool) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_trueroot"));
    c.args(["sigma", "check"]).arg(dir);
    if json {
        c.arg("--json");
    }
    c.output().unwrap()
}

fn euid_of(p: &Path) -> u32 {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(p).unwrap().uid()
}

#[test]
fn sigma_check_exit_0_all_loaded() {
    let (_d, dir) = sigma_dir(&[("m.yml", SIGMA_MARKER)]);
    let out = sigma_check(&dir, false);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let first = stdout.lines().next().unwrap_or_default();
    assert_eq!(
        first,
        format!("ownership checked against uid {}", euid_of(&dir))
    );
    assert!(stdout.contains("loaded"), "{stdout}");
    assert!(stdout.contains("7f0c"), "{stdout}");
    assert!(stdout.contains("Marker"), "{stdout}");
}

#[test]
fn sigma_check_warns_without_licence() {
    let (_d, dir) = sigma_dir(&[("m.yml", &SIGMA_MARKER.replace("license: MIT\n", ""))]);
    let out = sigma_check(&dir, false);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(
        stdout.contains("no licence (rule key or ruleset.toml)"),
        "{stdout}"
    );
}

#[test]
fn sigma_check_exit_2_on_failed() {
    let (_d, dir) = sigma_dir(&[("m.yml", SIGMA_MARKER), ("bad.yml", "title: [\n")]);
    let out = sigma_check(&dir, false);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(2), "{stdout}");
    assert!(stdout.contains("failed"), "{stdout}");

    // The directory check: refused whole, exit 2 with the reason.
    let (_d, dir) = sigma_dir(&[("m.yml", SIGMA_MARKER)]);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o775)).unwrap();
    let out = sigma_check(&dir, false);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("writable by group or other"), "{stderr}");
}

#[test]
fn sigma_check_json_has_expressible() {
    let (_d, dir) = sigma_dir(&[("m.yml", SIGMA_MARKER), ("r.yml", SIGMA_RE)]);
    let out = sigma_check(&dir, true);
    assert_eq!(out.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["owner_uid"], euid_of(&dir));
    assert_eq!(v["expressible"]["headline"], 1, "{v}");
    assert_eq!(v["expressible"]["denominator"], 2, "{v}");
    assert_eq!(v["totals"]["loaded"], 2, "{v}");
    assert_eq!(v["totals"]["failed"], 0, "{v}");
    let rules = v["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 2);
    assert!(
        rules
            .iter()
            .any(|r| r["id"] == "7f0c" && r["class"] == "loaded"),
        "{v}"
    );
}

/// `sigs add | list | remove` against a store under the build's own
/// temporary directory (rule files never go to `/tmp`).
#[test]
fn sigs_list_prints_name_licence_epoch() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let config = dir.path().join("config.toml");
    fs::write(
        &config,
        format!(
            "state_dir = {:?}\nrun_dir = {:?}\n",
            dir.path().join("state"),
            dir.path().join("run")
        ),
    )
    .unwrap();
    fs::create_dir(dir.path().join("state")).unwrap();
    let sigs = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_trueroot"))
            .arg("sigs")
            .args(args)
            .arg("--config")
            .arg(&config)
            .output()
            .unwrap()
    };

    // Before anything is imported: epoch 0 and the built-in rules, and
    // listing creates nothing.
    let out = sigs(&["list"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(stdout(&out), "rules epoch 0\ntrueroot  MIT  (built in)\n");
    assert!(!dir.path().join("state/sigs").exists());

    let rule = dir.path().join("marker.yar");
    fs::write(
        &rule,
        "rule marker { strings: $m = \"TRUEROOT-AV-TEST-MARKER\" condition: $m }",
    )
    .unwrap();
    let rule = rule.to_str().unwrap();

    let out = sigs(&["add", rule]);
    assert_eq!(code(&out), 2, "a licence is required by the parser");
    let out = sigs(&["add", rule, "--licence", "Apache-2.0"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(stdout(&out), "added marker (rules epoch 1)\n");

    let out = sigs(&["list"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3, "{text}");
    assert_eq!(lines[0], "rules epoch 1");
    assert!(
        lines[2].starts_with("marker  Apache-2.0  sha256:"),
        "{text}"
    );
    assert!(lines[2].ends_with(&format!("from {rule}")), "{text}");

    // What `list` says of a rule file that is not as imported.
    let stored = dir.path().join("state/sigs/marker.yar");
    let imported = fs::read(&stored).unwrap();
    fs::write(&stored, "").unwrap();
    assert!(stdout(&sigs(&["list"])).ends_with(&format!("from {rule}  DAMAGED\n")));
    fs::remove_file(&stored).unwrap();
    assert!(stdout(&sigs(&["list"])).ends_with(&format!("from {rule}  MISSING\n")));
    fs::write(&stored, imported).unwrap();
    assert_eq!(stdout(&sigs(&["list"])), text);
    let manifest = dir.path().join("state/sigs/manifest.json");
    let aside = dir.path().join("aside.json");
    fs::rename(&manifest, &aside).unwrap();
    let out = sigs(&["list"]);
    assert_eq!((code(&out), stdout(&out)), (0, text));
    assert!(
        stderr(&out).contains("manifest.json: No such file or directory"),
        "{}",
        stderr(&out)
    );
    fs::rename(&aside, &manifest).unwrap();

    // A file that does not compile: exit 2 with the compiler's message.
    let broken = dir.path().join("broken.yar");
    fs::write(&broken, "rule broken { condition: no_such_thing }").unwrap();
    let out = sigs(&["add", broken.to_str().unwrap(), "--licence", "MIT"]);
    assert_eq!(code(&out), 2);
    assert!(
        stderr(&out).contains("does not compile"),
        "{}",
        stderr(&out)
    );
    assert_eq!(
        stdout(&sigs(&["list"])).lines().next(),
        Some("rules epoch 1")
    );

    let out = sigs(&["remove", "nope"]);
    assert_eq!(code(&out), 2, "{}", stderr(&out));
    let out = sigs(&["remove", "marker"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(stdout(&out), "removed marker (rules epoch 2)\n");
    assert_eq!(
        stdout(&sigs(&["list"])),
        "rules epoch 2\ntrueroot  MIT  (built in)\n"
    );
}

/// A power cut can leave an older version's manifest empty. Each `sigs` command
/// still works on that store, and says what is wrong.
#[test]
fn sigs_commands_work_without_a_readable_manifest() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let config = dir.path().join("config.toml");
    let state = dir.path().join("state");
    fs::write(&config, format!("state_dir = {state:?}\n")).unwrap();
    let rule = dir.path().join("set.yar");
    fs::write(&rule, "rule set { condition: false }").unwrap();
    for args in [
        &["list"][..],
        &["remove", "set"],
        &["add", "--licence", "MIT", rule.to_str().unwrap()],
    ] {
        fs::create_dir_all(state.join("sigs")).unwrap();
        fs::copy(&rule, state.join("sigs/set.yar")).unwrap();
        fs::write(state.join("sigs/manifest.json"), "").unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_trueroot"))
            .arg("sigs")
            .args(args)
            .arg("--config")
            .arg(&config)
            .output()
            .unwrap();
        assert_eq!(code(&out), 0, "{args:?}: {}", stderr(&out));
        assert!(
            stderr(&out).contains("sigs/manifest.json: not a manifest: "),
            "{args:?}: {}",
            stderr(&out)
        );
        assert_eq!(
            args[0] == "list",
            stdout(&out).ends_with("  from unknown  DAMAGED\n"),
            "{}",
            stdout(&out)
        );
        fs::remove_dir_all(&state).unwrap();
    }
}

/// Each of several `sigs add` at once says "added": every set is there then.
#[test]
fn sigs_commands_at_once_keep_every_set() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let config = dir.path().join("config.toml");
    let state = dir.path().join("state");
    fs::create_dir(&state).unwrap();
    fs::write(&config, format!("state_dir = {state:?}\n")).unwrap();
    let names: Vec<String> = (0..8).map(|n| format!("set{n}")).collect();
    let running: Vec<_> = names
        .iter()
        .map(|name| {
            let rule = dir.path().join(format!("{name}.yar"));
            fs::write(&rule, format!("rule {name} {{ condition: false }}")).unwrap();
            Command::new(env!("CARGO_BIN_EXE_trueroot"))
                .args(["sigs", "add", "--licence", "MIT", "--config"])
                .args([&config, &rule])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    for child in running {
        let out = child.wait_with_output().unwrap();
        assert_eq!(code(&out), 0, "{}", stderr(&out));
    }
    let store = trueroot::av::rules::RuleStore::load(&state.join("sigs")).unwrap();
    let mut kept: Vec<&str> = store.list().iter().map(|s| s.name.as_str()).collect();
    kept.sort_unstable();
    assert_eq!(
        (store.epoch(), kept),
        (8, names.iter().map(String::as_str).collect())
    );
}

/// W3: every finding is named; nothing accepts them all.
#[test]
fn there_is_no_accept_all() {
    let env = Env::new();
    for args in [
        &["fim", "accept", "--all"][..],
        &["fim", "accept"],
        &["fim", "accept", POLICY_MATCH_ID, "--txn", "t"],
        &[
            "fim",
            "accept",
            "--txn",
            "t",
            "--rebuild-baseline-after-break",
            POLICY_MATCH_ID,
        ],
    ] {
        let out = env.trueroot(args);
        assert_eq!(code(&out), 2, "{args:?}: {}", stderr(&out));
        assert!(
            stderr(&out).contains("Usage:"),
            "{args:?}: {}",
            stderr(&out)
        );
    }
    let out = env.trueroot(&["fim", "accept", "--help"]);
    assert!(!stdout(&out).contains("--all"), "{}", stdout(&out));
}

/// W3: `explain` on a file change names the path, what happened to it, the
/// verdict, the set, the truth source and who wrote it.
#[test]
fn explain_renders_file_change() {
    use trueroot_events::{Fim, FimMode, FimOp, FimStrength, FimTruth, FimVerdict, User};

    let env = Env::new();
    let clock = Arc::new(FakeClock::new(ts("2026-12-01T12:00:00Z")));
    let store = Store::open(
        StoreConfig {
            dir: env.store_dir(),
            retention_days: 30,
            max_bytes: u64::MAX,
        },
        clock,
    )
    .unwrap();
    let h = store.handle();
    let at = |s: &str| ts(&format!("2026-12-01T{s}Z"));
    let shell = proc(400, "/usr/bin/bash", &["bash"], None);
    let editor = proc(401, "/usr/bin/vim", &["vim", "/etc/sudoers"], Some(400));
    h.submit(Event::process_exec(
        at("12:00:01"),
        EventId::new_at(at("12:00:01")),
        shell,
        None,
        Lineage::new(vec![]),
    ));
    h.submit(Event::process_exec(
        at("12:00:02"),
        EventId::new_at(at("12:00:02")),
        editor.clone(),
        None,
        Lineage::new(vec![]),
    ));
    let fim = |verdict| Fim {
        op: FimOp::CloseWrite,
        set: "auth".into(),
        verdict,
        mode: FimMode::Alert,
        previous: None,
        truth: Some(FimTruth {
            source: "dpkg".into(),
            strength: FimStrength::Weak,
            package: Some("sudo".into()),
        }),
        txn: None,
        baseline_seq: Some(41),
        redacted: true,
        skipped_by_size: false,
        adopted: None,
    };
    let file = || File {
        path: "/etc/sudoers".into(),
        ..File::default()
    };
    let mut lin = Lineage::new(vec![Tag::Agent]);
    lin.chain = vec![entity(400), entity(401)];
    let finding = EventId::new_at(at("12:00:03"));
    h.submit(Event::file_change(
        at("12:00:03"),
        finding,
        Some((editor, User::new("0", "0"), lin)),
        file(),
        fim(FimVerdict::Finding),
        Some(Rule {
            id: "fim.truth_mismatch".into(),
            name: "fim.truth_mismatch".into(),
            ruleset: None,
            license: None,
            author: None,
        }),
        Some("differs from what dpkg recorded".into()),
    ));
    let scanned = EventId::new_at(at("12:00:04"));
    h.submit(Event::file_change(
        at("12:00:04"),
        scanned,
        None,
        file(),
        Fim {
            op: FimOp::Reconcile,
            truth: None,
            redacted: false,
            ..fim(FimVerdict::AcceptedTruth)
        },
        None,
        None,
    ));
    store.flush();
    drop(store);

    let out = env.trueroot(&["explain", &finding.to_string()]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let s = stdout(&out);
    for line in [
        "  action:   file_change\n",
        "  id:       fim.truth_mismatch\n",
        "  class:    auth\n",
        "  reason:   differs from what dpkg recorded\n",
        "  path:     /etc/sudoers\n",
        "  op:       close_write\n",
        "  verdict:  finding\n",
        "  set:      auth\n",
        "  mode:     alert\n",
        "  truth:    dpkg (weak, package sudo)\n",
        "  baseline: record 41\n",
        "  hashes:   redacted (they stay in the root-only baseline)\n",
        "/usr/bin/bash  bash\n",
        "/usr/bin/vim  vim /etc/sudoers\n",
    ] {
        assert!(s.contains(line), "missing {line:?} in:\n{s}");
    }
    assert!(!s.contains("(not a policy match)"), "{s}");
    assert!(!s.contains("writer:   unknown"), "{s}");

    let out = env.trueroot(&["explain", &scanned.to_string()]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let s = stdout(&out);
    for line in [
        "  (not a finding)\n",
        "  op:       reconcile\n",
        "  verdict:  accepted_truth\n",
        "  truth:    (no source knows this path)\n",
        "  writer:   unknown (found by a scan, not seen as it happened)\n",
        "  (event has no process)\n",
    ] {
        assert!(s.contains(line), "missing {line:?} in:\n{s}");
    }
    assert!(!s.contains("(not a policy match)"), "{s}");
}

// ---- W2 Task 16: `trueroot quarantine list | add | restore | purge` ----

const QMARKER: &str = "TRUEROOT-AV-TEST-MARKER";

/// A config, state_dir and quarantine store under the build's own
/// temporary directory.
struct Q {
    dir: tempfile::TempDir,
    cfg: trueroot::config::Config,
}

impl Q {
    fn new() -> Self {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        fs::create_dir(dir.path().join("state")).unwrap();
        fs::create_dir(dir.path().join("run")).unwrap();
        fs::create_dir(dir.path().join("files")).unwrap();
        let text = format!(
            "state_dir = {:?}\nrun_dir = {:?}\n",
            dir.path().join("state"),
            dir.path().join("run")
        );
        fs::write(dir.path().join("config.toml"), &text).unwrap();
        let cfg = trueroot::config::Config::parse(&text).unwrap();
        Self { dir, cfg }
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_env(args, &[])
    }

    fn run_env(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_trueroot"))
            .arg("quarantine")
            .args(args)
            .arg("--config")
            .arg(self.dir.path().join("config.toml"))
            .envs(env.iter().copied())
            .output()
            .unwrap()
    }

    fn store(&self) -> trueroot::av::quarantine::QuarantineStore {
        trueroot::av::quarantine::QuarantineStore::open(
            &self.cfg.quarantine_dir(),
            self.cfg.quarantine_max_bytes,
        )
        .unwrap()
    }

    fn file(&self, name: &str, body: &str) -> PathBuf {
        let p = self.dir.path().join("files").join(name);
        fs::write(&p, body).unwrap();
        p
    }

    /// Puts `body` (written as `files/<name>`) in the store; its id.
    fn item(&self, name: &str, body: &str) -> String {
        use std::os::fd::AsFd;
        let p = self.file(name, body);
        let key = trueroot_common::fsid::inode_key_for(&p).unwrap();
        let sc = trueroot::av::quarantine::Sidecar {
            id: String::new(),
            path: p.clone(),
            key,
            uid: 0,
            gid: 0,
            mode: 0,
            mtime_ns: 0,
            size: 0,
            sha256: String::new(),
            nlink: 0,
            rules: vec![Rule {
                id: "testset.marker".into(),
                name: "marker".into(),
                ruleset: Some("testset".into()),
                license: None,
                author: None,
            }],
            rules_epoch: 1,
            chain: Vec::new(),
            killed_pids: vec![],
            holders_remaining: 0,
            action: "quarantined".into(),
            at: Timestamp::now(),
        };
        let f = fs::File::open(&p).unwrap();
        let id = self.store().put(f.as_fd(), sc).unwrap();
        fs::remove_file(&p).unwrap();
        id
    }

    fn outbox(&self) -> PathBuf {
        self.cfg.outbox_dir()
    }

    /// Every event spooled in the outbox, in name order.
    fn spooled(&self) -> Vec<Event> {
        let Ok(rd) = fs::read_dir(self.outbox()) else {
            return Vec::new();
        };
        let mut names: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .collect();
        names.sort();
        names
            .iter()
            .map(|p| serde_json::from_slice(&fs::read(p).unwrap()).unwrap())
            .collect()
    }

    fn add_marker_rule(&self) {
        let rule = self.dir.path().join("marker.yar");
        fs::write(
            &rule,
            format!("rule marker {{ strings: $m = \"{QMARKER}\" condition: $m }}"),
        )
        .unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_trueroot"))
            .args(["sigs", "add"])
            .arg(&rule)
            .args(["--licence", "MIT", "--config"])
            .arg(self.dir.path().join("config.toml"))
            .output()
            .unwrap();
        assert_eq!(code(&out), 0, "{}", stderr(&out));
    }
}

fn scan_of_event(e: &Event) -> &Scan {
    e.lineage.as_ref().unwrap().scan.as_ref().unwrap()
}

fn my_uid() -> String {
    // SAFETY: getuid has no failure mode.
    unsafe { libc::getuid() }.to_string()
}

#[test]
fn quarantine_list_shows_id_path_rule() {
    let q = Q::new();
    let id = q.item("listed", "some bytes");
    let out = q.run(&["list"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    let line = text.lines().find(|l| l.starts_with(&id)).expect(&text);
    assert!(line.contains("files/listed"), "{line}");
    assert!(line.contains("testset.marker"), "{line}");
}

#[test]
fn restore_unknown_id_exits_4() {
    let q = Q::new();
    let out = q.run(&["restore", "01a20d6d-65b8-7000-8000-0000000000ff"]);
    assert_eq!(code(&out), 4, "{}", stderr(&out));
    assert!(q.spooled().is_empty());
}

#[test]
fn add_refuses_the_trueroot_binary() {
    let q = Q::new();
    let out = q.run(&["add", env!("CARGO_BIN_EXE_trueroot")]);
    assert_eq!(code(&out), 2, "{}", stderr(&out));
    assert!(
        stderr(&out).contains("the trueroot binary"),
        "{}",
        stderr(&out)
    );
    assert!(Path::new(env!("CARGO_BIN_EXE_trueroot")).exists());
    assert!(q.spooled().is_empty());
}

#[test]
fn restore_rescans_in_a_worker_not_in_process() {
    let q = Q::new();
    q.add_marker_rule();
    let id = q.item("marked", &format!("x {QMARKER} y"));
    let pid_file = q.dir.path().join("worker.pid");
    let out = q.run_env(
        &["restore", &id],
        &[("TRUEROOT_TEST_WORKER_PID_FILE", pid_file.to_str().unwrap())],
    );
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    assert!(stderr(&out).contains("still matches"), "{}", stderr(&out));
    let pid: u32 = fs::read_to_string(&pid_file)
        .expect("the CLI started a scan-worker")
        .trim()
        .parse()
        .unwrap();
    assert!(pid > 1);
    assert!(!q.dir.path().join("files/marked").exists(), "not restored");
    assert!(q.spooled().is_empty(), "no event for a refused restore");
}

/// The rule set that flagged the file may be the one that is gone or damaged,
/// so a clean answer from the rest does not let it go.
#[test]
fn restore_refuses_while_rule_files_are_lost() {
    let q = Q::new();
    q.add_marker_rule();
    let id = q.item("marked", &format!("x {QMARKER} y"));
    let sigs = q.dir.path().join("state/sigs");
    let rule = fs::read_dir(&sigs)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|x| x == "yar"))
        .unwrap();
    fs::write(&rule, "").unwrap();
    let out = q.run(&["restore", &id]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    let text = stderr(&out);
    assert!(text.contains("rule files damaged: "), "{text}");
    fs::remove_file(&rule).unwrap();
    let out = q.run(&["restore", &id]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    let text = stderr(&out);
    assert!(text.contains("rule files missing: "), "{text}");
    assert!(!q.dir.path().join("files/marked").exists(), "restored");
}

#[test]
fn restore_spools_av_restore_with_uid() {
    let q = Q::new();
    let id = q.item("benign", "nothing to see");
    let out = q.run(&["restore", &id]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        fs::read_to_string(q.dir.path().join("files/benign")).unwrap(),
        "nothing to see"
    );
    let ev = q.spooled();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].event.action, "av_restore");
    assert_eq!(ev[0].user.as_ref().unwrap().id, my_uid());
    assert_eq!(
        scan_of_event(&ev[0]).quarantine_id.as_deref(),
        Some(id.as_str())
    );
}

#[test]
fn purge_spools_av_purge_with_operator_trigger() {
    let q = Q::new();
    let id = q.item("old", "bytes");
    let out = q.run_env(&["purge", &id], &[("SUDO_UID", "4242")]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(q.store().get(&id).is_none());
    let ev = q.spooled();
    assert_eq!(ev.len(), 1);
    let e = &ev[0];
    assert_eq!(e.event.action, "av_purge");
    let s = scan_of_event(e);
    assert_eq!(s.quarantine_id.as_deref(), Some(id.as_str()));
    assert_eq!(s.trigger.as_deref(), Some("operator"));
    assert!(s.quarantine_error.is_none());
    assert_eq!(e.user.as_ref().unwrap().id, "4242", "SUDO_UID wins");
}

#[test]
fn purge_all_spools_one_event_per_item() {
    let q = Q::new();
    let a = q.item("a", "aa");
    let b = q.item("b", "bb");
    let out = q.run(&["purge", "--all"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(q.store().usage(), (0, 0));
    let mut ids: Vec<String> = q
        .spooled()
        .iter()
        .map(|e| scan_of_event(e).quarantine_id.clone().unwrap())
        .collect();
    ids.sort();
    let mut want = vec![a, b];
    want.sort();
    assert_eq!(ids, want);
}

/// `quarantine add` did all it can: an ordinary user cannot look into the
/// processes of others, and the command fails for that alone.
fn added(out: &Output) -> bool {
    let err = stderr(out);
    // Pid 1 is another user's, and there all the time.
    if my_uid() != "0" && fs::read("/proc/1/maps").is_err() {
        assert_eq!(code(out), 70, "a process was not read: {err}");
    }
    code(out) == 0
        || (my_uid() != "0"
            && code(out) == 70
            && err.contains("not killed: ")
            && err.contains("that could not be read"))
}

#[test]
fn add_spools_av_quarantine() {
    let q = Q::new();
    let p = q.file("suspicious", "operator says so");
    let out = q.run(&["add", p.to_str().unwrap()]);
    assert!(added(&out), "{}", stderr(&out));
    assert!(!p.exists(), "the name is removed");
    let ev = q.spooled();
    assert_eq!(ev.len(), 1);
    let e = &ev[0];
    assert_eq!(e.event.action, "av_quarantine");
    let s = scan_of_event(e);
    let id = s.quarantine_id.clone().expect("quarantine id");
    assert!(q.store().get(&id).is_some());
    assert_eq!(s.trigger.as_deref(), Some("operator"));
    assert_eq!(e.user.as_ref().unwrap().id, my_uid());
}

#[test]
fn emit_failure_exits_70_and_keeps_the_action() {
    let q = Q::new();
    let id = q.item("x", "bytes");
    fs::create_dir_all(q.outbox().parent().unwrap()).unwrap();
    fs::write(q.outbox(), b"not a directory").unwrap();
    let out = q.run(&["purge", &id]);
    assert_eq!(code(&out), 70, "{}", stderr(&out));
    assert!(
        stderr(&out).contains("event not recorded"),
        "{}",
        stderr(&out)
    );
    assert!(q.store().get(&id).is_none(), "the purge stands");
}

#[test]
fn cli_never_opens_the_store() {
    let q = Q::new();
    let id = q.item("y", "bytes");
    let p = q.file("z", "more");
    for args in [
        vec!["list"],
        vec!["add", p.to_str().unwrap()],
        vec!["restore", id.as_str()],
        vec!["purge", "--all"],
    ] {
        let out = q.run(&args);
        let ok = code(&out) == 0 || args[0] == "add" && added(&out);
        assert!(ok, "{args:?}: {}", stderr(&out));
    }
    let store = q.dir.path().join("state/store");
    assert!(
        !store.exists() || fs::read_dir(&store).unwrap().next().is_none(),
        "the event store was opened"
    );
}

#[test]
fn response_commands_exit_3_without_a_daemon() {
    let env = Env::new();
    for args in [
        &["kill-lineage", "0a1b2c3d-4200-900"][..],
        &["kill-lineage", "--pid", "4200", "--dry-run"],
        &["freeze", "0a1b2c3d-4200-900", "--for", "15m"],
        &["thaw", "--pid", "4200"],
        &["isolate", "--dry-run"],
        &["isolate", "--renew", "--for", "4h"],
        &["isolate", "--release"],
    ] {
        let out = env.trueroot(args);
        assert_eq!(code(&out), 3, "{args:?}: {}", stderr(&out));
        assert!(stderr(&out).contains("not running"), "{}", stderr(&out));
    }
}

#[test]
fn duration_arguments_parse() {
    let env = Env::new();
    for good in ["90", "90s", "15m", "4h"] {
        let out = env.trueroot(&["isolate", "--for", good]);
        assert_eq!(code(&out), 3, "{good}: {}", stderr(&out));
    }
    for bad in ["", "15x", "m", "-5", "1.5h", "99999999999999999999h"] {
        let out = env.trueroot(&["isolate", "--for", bad]);
        assert_eq!(code(&out), 2, "{bad:?}: {}", stderr(&out));
    }
    // Neither a session nor --pid, or both: a usage error.
    assert_eq!(code(&env.trueroot(&["kill-lineage"])), 2);
    assert_eq!(code(&env.trueroot(&["kill-lineage", "x", "--pid", "1"])), 2);
    assert_eq!(code(&env.trueroot(&["isolate", "--renew", "--release"])), 2);
}

/// Serves one request on `run_dir/response.sock` with a fixed answer and
/// returns the request the CLI sent.
fn serve_once(
    env: &Env,
    answer: trueroot_events::Response,
) -> std::thread::JoinHandle<trueroot::response::sock::Request> {
    use trueroot::response::sock::{self, Handler, Peer, Request};
    struct Fixed(trueroot_events::Response, Option<Request>);
    impl Handler for Fixed {
        fn handle(
            &mut self,
            req: &Request,
            _: Peer,
            progress: &mut dyn FnMut(&str),
        ) -> trueroot_events::Response {
            self.1 = Some(req.clone());
            progress("listing members");
            self.0.clone()
        }
        fn tick(&mut self) {}
    }
    let l = sock::bind(&env.run_dir().join(sock::SOCKET)).unwrap();
    std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let mut h = Fixed(answer, None);
        sock::handle_conn(s, Peer { pid: 1, uid: 0 }, &mut h).unwrap();
        h.1.unwrap()
    })
}

fn answer(phase: trueroot_events::Phase, reason: Option<&str>) -> trueroot_events::Response {
    let mut r = trueroot::response::sock::refused_unread(
        trueroot::response::sock::Peer { pid: 1, uid: 0 },
        String::new(),
    );
    r.phase = phase;
    r.reason = reason.map(str::to_owned);
    r.members = Some(1);
    r.member_sample = vec![trueroot_events::Member {
        pid: 4200,
        entity_id: entity(4200),
        executable: "/usr/bin/sleep".into(),
        state: "S".into(),
    }];
    r
}

#[test]
fn response_cli_prints_progress_and_members() {
    let env = Env::new();
    let server = serve_once(&env, answer(trueroot_events::Phase::Completed, None));
    let out = env.trueroot(&["freeze", "--pid", "4200", "--for", "15m", "--dry-run"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("listing members"), "{text}");
    assert!(
        text.contains("freeze_lineage completed (audit): 1 members"),
        "{text}"
    );
    assert!(text.contains("4200 S /usr/bin/sleep"), "{text}");
    let req = server.join().unwrap();
    assert_eq!(req.pid, Some(4200));
    assert_eq!(req.lease_s, Some(900));
    assert!(req.dry_run);
}

#[test]
fn response_refusal_exits_1_with_the_reason() {
    let env = Env::new();
    let server = serve_once(
        &env,
        answer(
            trueroot_events::Phase::Refused,
            Some("requester is inside a tagged session"),
        ),
    );
    let out = env.trueroot(&["kill-lineage", "--pid", "4200", "--json"]);
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("requester is inside a tagged session")
            || stdout(&out).contains("requester is inside a tagged session"),
        "{}",
        stderr(&out)
    );
    let v: serde_json::Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    assert_eq!(v["phase"], "refused");
    server.join().unwrap();
}

/// The canary child (item 8 D) exits 0 at once, silently, without reading a
/// config: the daemon spawns it every 30 s and waits for its exec record.
#[test]
fn canary_exits_zero_silently_without_a_config() {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_trueroot"))
        .args(["canary", "0123456789abcdef01234567"])
        .current_dir(dir.path())
        .env_remove("RUST_LOG")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{out:?}");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}
