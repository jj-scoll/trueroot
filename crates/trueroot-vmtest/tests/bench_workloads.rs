//! The host-testable parts of the P7 workloads: pinned inputs, which leg
//! runs what, and the output parsers (W7 Tasks 11 and 12).

use std::collections::BTreeSet;

use serde_json::Value;
use trueroot_vmtest::bench::result::Kind;
use trueroot_vmtest::bench::stats::Direction;
use trueroot_vmtest::bench::workloads::pgbench::{p95_latency_ms, parse_tps};
use trueroot_vmtest::bench::workloads::pinned::PINNED;
use trueroot_vmtest::bench::workloads::{npm, workloads_for};

fn names(distro: &str, selector: &str) -> Vec<&'static str> {
    workloads_for(distro, selector)
        .unwrap()
        .iter()
        .map(|w| w.name())
        .collect()
}

#[test]
fn pinned_entries_are_https_with_a_sha256() {
    assert!(!PINNED.is_empty());
    let mut seen = BTreeSet::new();
    for p in PINNED {
        assert!(p.url.starts_with("https://"), "{}: {}", p.name, p.url);
        assert!(
            p.sha256.len() == 64
                && p.sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "{}: {:?} is not a lowercase SHA-256",
            p.name,
            p.sha256
        );
        assert!(seen.insert(p.name), "{} is pinned twice", p.name);
    }
}

#[test]
fn p7_workloads_are_fedora_only_and_default_to_five_reps() {
    for name in ["kernel_build", "cargo_build", "npm_ci"] {
        let w = workloads_for("fedora", name).unwrap().remove(0);
        assert_eq!(w.name(), name);
        assert_eq!(w.kind(), Kind::P7, "{name}");
        assert_eq!(w.legs(), ["fedora"], "{name}");
        assert_eq!(w.default_reps(), 5, "{name}");
    }
}

#[test]
fn groups_select_the_right_workloads() {
    let p7 = names("fedora", "p7");
    for name in ["kernel_build", "cargo_build", "npm_ci"] {
        assert!(p7.contains(&name), "{name} missing from {p7:?}");
    }
    assert!(!p7.iter().any(|n| n.ends_with("_storm")), "{p7:?}");
    assert_eq!(names("fedora", "calibration"), ["exec_storm", "open_storm"]);
    assert_eq!(names("alma9", "all"), ["exec_storm", "open_storm"]);
    assert!(workloads_for("alma9", "kernel_build").is_err());
    assert!(workloads_for("fedora", "no_such_workload").is_err());
    assert!(workloads_for("plan9", "all").is_err());
}

#[test]
fn npm_fixture_lock_has_integrity_for_every_package() {
    let lock: Value = serde_json::from_str(npm::PACKAGE_LOCK).unwrap();
    let packages = lock["packages"].as_object().unwrap();
    assert!(packages.len() > 1, "the lock pins no dependency");
    for (path, entry) in packages {
        if path.is_empty() {
            continue; // the root project
        }
        if entry["inBundle"].as_bool() == Some(true) {
            // Shipped inside its parent's tarball, which has the integrity.
            assert!(entry["resolved"].is_null(), "{path}: bundled yet fetched");
            continue;
        }
        let integrity = entry["integrity"].as_str().unwrap_or_default();
        assert!(
            integrity.starts_with("sha512-"),
            "{path}: integrity {integrity:?}"
        );
    }
    let manifest: Value = serde_json::from_str(npm::PACKAGE_JSON).unwrap();
    assert!(manifest["dependencies"].is_object());
}

#[test]
fn tps_is_parsed_from_pgbench_output() {
    let stdout = "transaction type: <builtin: TPC-B (sort of)>\n\
                  scaling factor: 10\n\
                  number of clients: 8\n\
                  latency average = 6.480 ms\n\
                  initial connection time = 9.011 ms\n\
                  tps = 1234.567890 (without initial connection time)\n";
    assert_eq!(parse_tps(stdout), Some(1234.56789));
    assert_eq!(
        parse_tps("scaling factor: 10\nlatency average = 6 ms\n"),
        None
    );
}

#[test]
fn p95_latency_from_the_transaction_log() {
    // client_id transaction_no time script_no time_epoch time_us
    let log: String = (1..=20)
        .map(|i| format!("0 {i} {} 0 1700000000 {i}\n", i * 1000))
        .collect();
    assert_eq!(p95_latency_ms(&log), Some(19.0));
    assert_eq!(p95_latency_ms(""), None);
}

#[test]
fn pgbench_is_higher_is_better() {
    let w = workloads_for("fedora", "pgbench").unwrap().remove(0);
    assert_eq!(w.metric().direction, Direction::HigherIsBetter);
    assert_eq!(w.kind(), Kind::P7);
}

#[test]
fn firefox_and_pgbench_are_fedora_only() {
    for name in ["pgbench", "firefox_cold"] {
        let w = workloads_for("fedora", name).unwrap().remove(0);
        assert_eq!(w.legs(), ["fedora"], "{name}");
        assert!(workloads_for("alma9", name).is_err(), "{name}");
    }
}
