//! K-NET-3: the `udpout` arms, the `net_storm` workload's selection and its
//! per-program arithmetic (`docs/spikes/k-net-3.md`).

use serde_json::json;
use trueroot_vmtest::bench::arms::arm;
use trueroot_vmtest::bench::result::{ArmDef, Kind};
use trueroot_vmtest::bench::workloads::net_storm::{ProgStat, ns_per_run};
use trueroot_vmtest::bench::workloads::workloads_for;

#[test]
fn udpout_arms_attach_the_prototype_with_and_without_the_daemon() {
    let alone = arm("udpout").unwrap();
    assert!(!alone.daemon && alone.udpout, "{alone:?}");
    let with = arm("audit+udpout").unwrap();
    assert!(with.daemon && with.udpout, "{with:?}");
    for name in ["off", "audit"] {
        assert!(!arm(name).unwrap().udpout, "{name}");
    }
}

#[test]
fn a_result_file_without_udpout_reads_as_false() {
    let a: ArmDef = serde_json::from_value(json!({
        "name": "audit", "daemon": true, "config": "", "policy": null
    }))
    .unwrap();
    assert!(!a.udpout);
    // And an arm without it is written as before.
    let v = serde_json::to_value(&a).unwrap();
    assert!(v.get("udpout").is_none(), "{v}");
}

#[test]
fn net_storm_runs_by_name_on_the_lima_legs_and_in_no_group() {
    for leg in ["debian12", "alma9", "fedora"] {
        let w = workloads_for(leg, "net_storm").unwrap().remove(0);
        assert_eq!(w.name(), "net_storm");
        assert_eq!(w.kind(), Kind::Calibration);
        for group in ["all", "calibration", "p7"] {
            let names: Vec<_> = workloads_for(leg, group)
                .unwrap()
                .iter()
                .map(|w| w.name())
                .collect();
            assert!(!names.contains(&"net_storm"), "{leg} {group}: {names:?}");
        }
    }
}

#[test]
fn ns_per_run_is_the_delta_ratio_and_none_without_runs() {
    let before = ProgStat {
        ns: 1_000,
        runs: 10,
    };
    let after = ProgStat {
        ns: 31_000,
        runs: 1_010,
    };
    assert_eq!(ns_per_run(before, after), Some(30.0));
    assert_eq!(ns_per_run(after, after), None);
    // A counter that went backwards (the program was replaced) is no reading.
    assert_eq!(ns_per_run(after, before), None);
}
