//! Web-runtime slice 3: the `web_burst` alert and `lineage.burst`. Additive
//! under `SCHEMA_VERSION = 1`: the goldens that existed before stay
//! byte-identical and never mention the field.

mod common;

use common::stamped;
use jiff::Timestamp;
use trueroot_events::{
    BurstTrigger, EntityId, Event, EventId, Lineage, MatchKind, Mode, Parent, Process, Rule, Tag,
    TagOrigin, User, WebBurst,
};

const BOOT: &str = "0123456789abcdef0123456789abcdef";

fn ts() -> Timestamp {
    "2026-11-24T12:00:00.123Z".parse().unwrap()
}

fn id(n: u8) -> EventId {
    format!("01a20d6d-5a7b-7000-8000-00000000002{n}")
        .parse()
        .unwrap()
}

fn master() -> EntityId {
    EntityId::new(BOOT, 4100, 800_000_000)
}

fn worker() -> EntityId {
    EntityId::new(BOOT, 4200, 900_000_000)
}

fn me() -> EntityId {
    EntityId::new(BOOT, 4242, 1_000_000_000)
}

/// The shell a web worker ran: WEB_RUNTIME from the master, WEB_SPAWN of
/// its own.
fn spawn_exec() -> Event {
    let process = Process {
        entity_id: me(),
        pid: 4242,
        executable: "/bin/sh".into(),
        args: vec!["sh".into(), "-c".into(), "uname -a".into()],
        parent: Some(Parent {
            entity_id: worker(),
            pid: 4200,
        }),
        exit_code: None,
    };
    let mut l = Lineage::new(vec![Tag::WebRuntime, Tag::WebSpawn]);
    l.chain = vec![master(), worker(), me()];
    l.tag_origin = vec![TagOrigin {
        tag: Tag::WebRuntime,
        entity: master(),
        match_kind: MatchKind::Exe,
        catalogue_id: Some("php-fpm".into()),
    }];
    Event::process_exec(ts(), id(0), process, Some(User::new("33", "33")), l)
}

fn rule() -> Rule {
    Rule {
        id: "trueroot.web.burst".into(),
        name: "web-runtime command burst".into(),
        ruleset: None,
        license: None,
        author: None,
    }
}

fn burst() -> WebBurst {
    WebBurst {
        trigger: BurstTrigger::DistinctCommands,
        session: Some(master()),
        count: 20,
        window_s: 60,
        first_command_line: "sh -c id".into(),
        last_command_line: "sh -c uname -a".into(),
        sample: vec!["sh -c id".into(), "id".into(), "sh -c uname -a".into()],
    }
}

fn burst_event() -> Event {
    Event::web_burst(ts(), id(1), &spawn_exec(), rule(), burst())
}

fn pretty(e: &Event) -> String {
    format!("{}\n", serde_json::to_string_pretty(e).unwrap())
}

#[test]
fn golden_web_burst_byte_exact() {
    assert_eq!(
        pretty(&stamped(burst_event())),
        include_str!("golden/web_burst.json")
    );
}

#[test]
fn golden_web_burst_roundtrips() {
    let golden = include_str!("golden/web_burst.json");
    let e: Event = serde_json::from_str(golden).unwrap();
    assert_eq!(pretty(&e), golden);
}

/// An audit alert about the exec that raised it: it copies the exec's
/// process, user and lineage, and carries nothing a policy decision sets.
#[test]
fn web_burst_copies_exec_and_marks_audit() {
    let exec = spawn_exec();
    let e = burst_event();
    assert_eq!(e.event.kind, "alert");
    assert_eq!(e.event.category, ["process"]);
    assert_eq!(e.event.types, ["indicator"]);
    assert_eq!(e.event.action, "web_burst");
    assert_eq!(e.event.outcome, None);
    assert_eq!(e.process, exec.process);
    assert_eq!(e.user, exec.user);
    assert_eq!(e.rule, Some(rule()));
    let (l, x) = (e.lineage.unwrap(), exec.lineage.unwrap());
    assert_eq!(l.tags, x.tags);
    assert_eq!(l.chain, x.chain);
    assert_eq!(l.tag_origin, x.tag_origin);
    assert_eq!(l.mode, Some(Mode::Audit));
    assert_eq!(
        l.reason.as_deref(),
        Some("web burst: 20 distinct command lines in 60 s")
    );
    assert_eq!(l.effective, None);
    assert_eq!(l.burst, Some(burst()));
}

#[test]
fn marker_trigger_reason_and_unknown_session() {
    let mut b = burst();
    b.trigger = BurstTrigger::MarkerBatches;
    b.session = None;
    b.count = 5;
    b.window_s = 900;
    let e = Event::web_burst(ts(), id(2), &spawn_exec(), rule(), b);
    let v = serde_json::to_value(&e).unwrap();
    assert_eq!(v["lineage"]["burst"]["trigger"], "marker_batches");
    assert!(v["lineage"]["burst"].get("session").is_none());
    assert_eq!(
        v["lineage"]["reason"],
        "web burst: 5 marker batches in 900 s, session unknown"
    );
}

/// `lineage.burst` is additive: no other golden mentions it.
#[test]
fn other_goldens_do_not_mention_burst() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden");
    let mut n = 0;
    for f in std::fs::read_dir(dir).unwrap() {
        let p = f.unwrap().path();
        if p.file_name().is_some_and(|n| n == "web_burst.json") {
            continue;
        }
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(!text.contains("\"burst\""), "{}", p.display());
        n += 1;
    }
    assert!(n >= 20, "only {n} goldens read");
}
