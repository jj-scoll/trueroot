//! Host and agent identity, `event.severity`, `threat.*` and the daemon's
//! own resource use. All additive: events stored before them (`stored/`)
//! still parse and are written back unchanged.

mod common;

use common::stamped;
use trueroot_events::{Event, Resources, Threat, severity};

const STORED: [(&str, &str); 6] = [
    ("process_exec", include_str!("stored/process_exec.json")),
    ("policy_match", include_str!("stored/policy_match.json")),
    ("sigma_match", include_str!("stored/sigma_match.json")),
    ("coverage", include_str!("stored/coverage.json")),
    ("file_change", include_str!("stored/file_change.json")),
    ("av_match", include_str!("stored/av_match.json")),
];

fn goldens() -> Vec<(String, serde_json::Value)> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden");
    let mut all: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|f| {
            let path = f.unwrap().path();
            let text = std::fs::read_to_string(&path).unwrap();
            (
                path.file_stem().unwrap().to_str().unwrap().to_owned(),
                serde_json::from_str(&text).unwrap(),
            )
        })
        .collect();
    all.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(all.len() >= 28, "{} goldens", all.len());
    all
}

fn text<'a>(v: &'a serde_json::Value, pointer: &str) -> &'a str {
    v.pointer(pointer).and_then(|x| x.as_str()).unwrap_or("")
}

#[test]
fn an_event_stored_before_the_new_fields_still_parses() {
    for (name, old) in STORED {
        let e: Event = serde_json::from_str(old).unwrap();
        assert_eq!((&e.host, &e.agent, &e.threat), (&None, &None, &None));
        assert_eq!(e.event.severity, None, "{name}");
        let back = format!("{}\n", serde_json::to_string_pretty(&e).unwrap());
        assert_eq!(back, old, "{name}");
    }
}

/// The current goldens only add to the stored forms: every line of an old
/// event is still there, in order.
#[test]
fn goldens_only_add_lines_to_the_stored_events() {
    for (name, old) in STORED {
        let path = format!("{}/tests/golden/{name}.json", env!("CARGO_MANIFEST_DIR"));
        let new = std::fs::read_to_string(path).unwrap();
        let mut lines = new.lines();
        for l in old.lines() {
            assert!(lines.any(|n| n == l), "{name}: lost {l:?}");
        }
    }
}

#[test]
fn every_golden_names_the_host_and_the_agent() {
    for (name, v) in goldens() {
        for p in ["/host/name", "/host/id", "/agent/type", "/agent/version"] {
            assert!(!text(&v, p).is_empty(), "{name}: {p}");
        }
        let coverage = v["event"]["action"] == "coverage";
        for p in ["/host/architecture", "/host/os/kernel"] {
            assert_eq!(!text(&v, p).is_empty(), coverage, "{name}: {p}");
        }
    }
}

/// An alert always says how severe it is; telemetry and state never do.
#[test]
fn severity_is_on_alerts_only() {
    for (name, v) in goldens() {
        let alert = v["event"]["kind"] == "alert";
        assert_eq!(v["event"].get("severity").is_some(), alert, "{name}");
    }
}

#[test]
fn derived_severities() {
    let got: Vec<(String, u64)> = goldens()
        .into_iter()
        .filter_map(|(n, v)| Some((n, v["event"]["severity"].as_u64()?)))
        .collect();
    let want = [
        ("av_hit", 73),
        ("av_match", 73),
        ("av_purge", 21),
        ("av_quarantine", 73),
        ("av_restore", 21),
        ("egress_match", 47),
        ("file_change", 47),
        ("launch_guard", 73),
        ("policy_match", 73),
        ("response_freeze_lineage", 21),
        ("response_isolate_host", 21),
        ("response_kill_lineage", 21),
        ("response_release_host", 47),
        ("response_thaw_lineage", 21),
        ("self_protection", 73),
        ("self_protection_probe", 21),
        ("self_protection_record_only", 21),
        ("sigma_match", 73),
        ("web_burst", 73),
    ];
    let want: Vec<(String, u64)> = want.iter().map(|(n, s)| ((*n).to_owned(), *s)).collect();
    assert_eq!(got, want);
}

#[test]
fn sigma_levels_map_to_severity() {
    for (level, want) in [
        ("informational", Some(1)),
        ("low", Some(21)),
        ("medium", Some(47)),
        ("high", Some(73)),
        ("critical", Some(99)),
        ("unknown", None),
        ("", None),
        ("HIGH!", None),
    ] {
        assert_eq!(severity::of_sigma_level(level), want, "{level:?}");
    }
    // The match itself follows the level; an unknown one gives no field.
    let exec: Event = serde_json::from_str(STORED[0].1).unwrap();
    let sigma: Event = serde_json::from_str(STORED[2].1).unwrap();
    let rule = sigma.rule.unwrap();
    let of = |level: &str| {
        Event::sigma_match(exec.timestamp, exec.event.id, &exec, rule.clone(), level)
            .event
            .severity
    };
    assert_eq!(of("critical"), Some(99));
    assert_eq!(of("unknown"), None);
}

#[test]
fn only_valid_technique_tags_become_threat() {
    let json = |tags: &[&str]| serde_json::to_value(Threat::from_sigma_tags(tags)).unwrap();
    assert_eq!(
        json(&["attack.execution", "attack.t1059", "attack.T1552.005"]),
        serde_json::json!({"technique": {
            "id": ["T1059", "T1552"], "subtechnique": {"id": ["T1552.005"]}
        }})
    );
    // A parent named twice is listed once; no sub-technique, no field.
    assert_eq!(
        json(&["attack.t1059", "attack.t1059", "attack.t1059.004"])["technique"]["id"],
        serde_json::json!(["T1059"])
    );
    assert_eq!(
        json(&["attack.t1059"]),
        serde_json::json!({"technique": {"id": ["T1059"]}})
    );
    for bad in [
        "",
        "attack.",
        "attack.t",
        "attack.t105",
        "attack.t10590",
        "attack.t1059.",
        "attack.t1059.04",
        "attack.t1059.0041",
        "attack.t1059.004.1",
        "attack.t\u{0661}\u{0662}\u{0663}\u{0664}",
        "attack.ta0002",
        "attack.g0016",
        "attack.s0002",
        "t1059",
        "car.2013-07-001",
        "cve.2021.44228",
        "attack.credential-access",
    ] {
        assert!(json(&[bad]).is_null(), "{bad:?}");
    }
    assert!(json(&[]).is_null());
}

#[test]
fn coverage_reports_the_daemons_resources() {
    let golden: Event = serde_json::from_str(include_str!("golden/coverage.json")).unwrap();
    let c = golden.lineage.unwrap().coverage.unwrap();
    assert_eq!(
        c.resources,
        Some(Resources {
            anonymous_bytes: 50_331_648,
            rss_bytes: 73_400_320,
            cpu_time_ms: 1_250,
            open_files: 64,
        })
    );
}

/// What the identity adds to each stored event, for the docs and the PR.
#[test]
fn identity_adds_a_bounded_number_of_bytes() {
    for (name, old) in STORED {
        let e: Event = serde_json::from_str(old).unwrap();
        let before = serde_json::to_vec(&e).unwrap().len();
        let after = serde_json::to_vec(&stamped(e)).unwrap().len();
        println!("{name}: {before} + {} bytes", after - before);
        assert!(after - before < 256, "{name}");
    }
}
