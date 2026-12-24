use std::path::PathBuf;
use std::time::Duration;

use trueroot::config::{Config, IsoAllowCfg};
use trueroot::watchdog::{DaemonState, Look, Recent, WatchdogAction, decide};

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

const TIMEOUT: Duration = Duration::from_secs(30);

fn look(daemon: DaemonState, stale: bool, resumed: bool) -> Look {
    Look {
        links: true,
        daemon,
        silent: Some(Duration::from_secs(if stale { 40 } else { 5 })),
        beating: false,
        resumed,
    }
}

/// Every heartbeat age, process state and recent resume, with no earlier
/// freeze or restart.
#[test]
fn watchdog_decides_every_combination() {
    use DaemonState::*;
    use WatchdogAction::*;
    // daemon -> [fresh, stale, fresh after a resume, stale after a resume]
    let table = [
        (Running, [Nothing, Alert, Nothing, Nothing]),
        (Stopped, [Resume, Resume, Nothing, Nothing]),
        (CgroupFrozen, [Resume, Resume, Nothing, Nothing]),
        (Traced, [Nothing, Alert, Nothing, Nothing]),
        // A dead daemon fails open on time, resume or not.
        (Zombie, [Nothing, Unpin, Nothing, Unpin]),
        (Dead, [Nothing, Unpin, Nothing, Unpin]),
    ];
    for (daemon, want) in table {
        for (i, want) in want.into_iter().enumerate() {
            let l = look(daemon, i % 2 == 1, i >= 2);
            assert_eq!(decide(&l, TIMEOUT, &Recent::default()), want, "{l:?}");
        }
    }
}

/// A beat during the look proves the daemon runs, whatever the clocks say:
/// a paused VM or a clock jump makes a beat old, not absent. A daemon that
/// is stopped at both ends of the look is stopped, beat or not.
#[test]
fn watchdog_leaves_a_beating_daemon_alone_unless_stopped() {
    use WatchdogAction::*;
    let worst = Recent {
        thaws: 99,
        stalled_passes: 99,
        restarted: false,
    };
    for (daemon, first, again) in [
        (DaemonState::Running, Nothing, Nothing),
        (DaemonState::Traced, Nothing, Nothing),
        (DaemonState::Stopped, Resume, Restart),
        (DaemonState::CgroupFrozen, Resume, Restart),
    ] {
        let l = Look {
            beating: true,
            ..look(daemon, true, false)
        };
        assert_eq!(decide(&l, TIMEOUT, &Recent::default()), first, "{l:?}");
        assert_eq!(decide(&l, TIMEOUT, &worst), again, "{l:?}");
    }
}

/// Without links, or with an unreadable heartbeat, a silent daemon may be
/// healthy (at tier Tx none beats), but a stopped or traced one is frozen.
#[test]
fn watchdog_without_a_heartbeat_goes_by_the_process_state() {
    use DaemonState::*;
    use WatchdogAction::*;
    for (links, daemon, want) in [
        (false, Running, Nothing),
        (false, Traced, Alert),
        (false, Stopped, Resume),
        (false, CgroupFrozen, Resume),
        (false, Dead, Nothing),
        (true, Running, Nothing),
        (true, Traced, Alert),
        (true, Stopped, Resume),
        (true, CgroupFrozen, Resume),
        (true, Dead, Unpin),
    ] {
        let l = Look {
            links,
            silent: None,
            ..look(daemon, true, false)
        };
        assert_eq!(decide(&l, TIMEOUT, &Recent::default()), want, "{l:?}");
    }
}

#[test]
fn watchdog_restarts_rarely() {
    use DaemonState::*;
    use WatchdogAction::*;
    let recent = |thaws, stalled_passes, restarted| Recent {
        thaws,
        stalled_passes,
        restarted,
    };
    for (daemon, r, want) in [
        // Paused again after three resumes: a new process.
        (Stopped, recent(2, 0, false), Resume),
        (Stopped, recent(3, 0, false), Restart),
        (Stopped, recent(3, 0, true), Resume),
        (CgroupFrozen, recent(3, 0, false), Restart),
        // Slow, hung or traced: about five minutes of silence first.
        (Running, recent(0, 29, false), Alert),
        (Running, recent(0, 30, false), Restart),
        (Running, recent(0, 30, true), Alert),
        (Traced, recent(0, 30, false), Restart),
        (Traced, recent(0, 30, true), Alert),
    ] {
        assert_eq!(
            decide(&look(daemon, true, false), TIMEOUT, &r),
            want,
            "{daemon:?} {r:?}"
        );
    }
}

#[test]
fn config_tolerates_unknown_keys() {
    let cfg = Config::parse(
        "heartbeat_timeout_s = 5\n\
         some_future_key = \"x\"\n\
         enforce_enabled = true\n\
         [future_table]\n\
         nested = 1\n",
    )
    .expect("unknown keys and tables are ignored");
    assert_eq!(cfg.heartbeat_timeout_s, 5);
    assert!(cfg.enforce_enabled);
    // Everything not named keeps its default.
    assert_eq!(cfg.coverage_interval_s, 60);
    assert_eq!(cfg.run_dir, PathBuf::from("/run/trueroot"));
}

#[test]
fn config_defaults() {
    let d = Config::default();
    assert_eq!(d.heartbeat_timeout_s, 30);
    assert_eq!(d.coverage_interval_s, 60);
    assert_eq!(d.ringbuf_bytes, 8 * MIB);
    assert_eq!(d.retention_days, 30);
    assert_eq!(d.store_max_bytes, 2 * GIB);
    assert_eq!(d.state_dir, PathBuf::from("/var/lib/trueroot"));
    assert_eq!(d.ecs_dir, PathBuf::from("/var/log/trueroot/ecs"));
    assert_eq!(d.run_dir, PathBuf::from("/run/trueroot"));
    assert!(!d.enforce_enabled);
    assert_eq!(d.sigma_rules_dir, None);
    assert_eq!(d.forward_dir, None);
    assert_eq!(d.forward_max_bytes, 64 << 20);
    assert_eq!(d.forward_rate_bytes_per_s, 64 << 10);
    // W5 (response). Rulings, sixth round, item 2: kill 60 s, freeze 600 s,
    // isolation 4 h.
    assert_eq!(d.kill_lease_s, 60);
    assert_eq!(d.kill_lease_max_s, 600);
    assert_eq!(d.kill_deadline_s, 5);
    assert_eq!(d.freeze_lease_s, 600);
    assert_eq!(d.freeze_lease_max_s, 3600);
    assert_eq!(d.isolation_lease_s, 4 * 3600);
    assert_eq!(d.isolation_lease_max_s, 86400);
    assert!(!d.response_enabled);
    assert!(d.isolation_allow.is_empty());
    assert_eq!(
        d.response_sock_path(),
        PathBuf::from("/run/trueroot/response.sock")
    );
    assert_eq!(
        d.response_state_path(),
        PathBuf::from("/var/lib/trueroot/response/actions.json")
    );
    // An empty file is the defaults.
    assert_eq!(Config::parse("").unwrap(), d);
    // A bad value for a known key is an error, not a silent default.
    assert!(Config::parse("heartbeat_timeout_s = \"soon\"\n").is_err());
}

#[test]
fn config_forward_limits_are_derived() {
    let base = "forward_dir = \"/var/log/trueroot/forward\"\n\
                forward_max_bytes = 8388608\n\
                ecs_retention_days = 5\n";
    let cfg = Config::parse(&format!("{base}forward_rate_bytes_per_s = 1024\n")).unwrap();
    assert_eq!(
        cfg.forward_dir,
        Some(PathBuf::from("/var/log/trueroot/forward"))
    );
    let l = cfg.forward_limits();
    assert_eq!(l.max_bytes, 8 * MIB);
    assert_eq!(l.chunk_bytes, MIB);
    // 16 × 1 KiB is under the 64 KiB floor.
    assert_eq!(l.burst_bytes, 65_536);
    assert_eq!(l.rate_bytes_per_s, 1024);
    assert_eq!(l.retention_days, 5);

    let cfg = Config::parse(&format!("{base}forward_rate_bytes_per_s = 8192\n")).unwrap();
    // 16 × rate once that is over the floor.
    assert_eq!(cfg.forward_limits().burst_bytes, 131_072);
}

/// Review item 3: the two feeds in one directory would resume the same
/// `events-*` chunk and the forward sweep would cut ECS history.
#[test]
fn config_refuses_forward_dir_equal_to_ecs_dir() {
    let cfg = |ecs: &str, fwd: Option<&str>| {
        let mut c = Config::default();
        c.ecs_dir = ecs.into();
        c.forward_dir = fwd.map(PathBuf::from);
        c
    };
    assert!(cfg("/var/log/trueroot/ecs", None).check().is_ok());
    assert!(
        cfg("/var/log/trueroot/ecs", Some("/var/log/trueroot/forward"))
            .check()
            .is_ok()
    );
    for fwd in [
        "/var/log/trueroot/ecs",
        "/var/log/trueroot/ecs/",
        "/var/log/trueroot/./ecs",
        "/var/log//trueroot/ecs",
    ] {
        let e = cfg("/var/log/trueroot/ecs", Some(fwd)).check().unwrap_err();
        assert!(e.to_string().contains("forward_dir"), "{fwd}: {e}");
    }
    // The same directory under two names, once both exist.
    let d = tempfile::tempdir().unwrap();
    let ecs = d.path().join("ecs");
    std::fs::create_dir(&ecs).unwrap();
    let alias = d.path().join("alias");
    std::os::unix::fs::symlink(&ecs, &alias).unwrap();
    let c = cfg(ecs.to_str().unwrap(), Some(alias.to_str().unwrap()));
    assert!(c.check().is_err());
}

/// Out-of-range leases are clamped with a warning, never fatal.
#[test]
fn response_leases_are_clamped() {
    let cfg = Config::parse(
        "kill_lease_s = 1\n\
         freeze_lease_s = 999999\n\
         isolation_lease_s = 1\n\
         kill_deadline_s = 900\n",
    )
    .expect("out-of-range leases are clamped, not refused");
    assert_eq!(cfg.kill_lease_s, 5);
    assert_eq!(cfg.freeze_lease_s, cfg.freeze_lease_max_s);
    assert_eq!(cfg.freeze_lease_s, 3600);
    assert_eq!(cfg.isolation_lease_s, 5);
    assert_eq!(cfg.kill_deadline_s, cfg.kill_lease_s);

    // Each maximum has its own bounds; a kill lease above its maximum raises
    // the maximum (up to 3600), as `kill_lease_max_s` is clamped to
    // `[kill_lease_s, 3600]`.
    let cfg = Config::parse(
        "kill_lease_s = 900\n\
         freeze_lease_max_s = 1\n\
         isolation_lease_max_s = 99999999\n",
    )
    .unwrap();
    assert_eq!((cfg.kill_lease_s, cfg.kill_lease_max_s), (900, 900));
    assert_eq!((cfg.freeze_lease_s, cfg.freeze_lease_max_s), (5, 5));
    assert_eq!(cfg.isolation_lease_max_s, 604800);
    assert_eq!(cfg.isolation_lease_s, 4 * 3600);
    let cfg = Config::parse("kill_lease_s = 99999\n").unwrap();
    assert_eq!((cfg.kill_lease_s, cfg.kill_lease_max_s), (3600, 3600));
}

#[test]
fn isolation_allow_parses() {
    let cfg = Config::parse(
        "[[isolation_allow]]\n\
         cgroup = \"system.slice/sshd.service\"\n\
         remote = \"10.0.0.0/8\"\n\
         port = 22\n\
         proto = \"tcp\"\n\
         [[isolation_allow]]\n\
         remote = \"192.0.2.53\"\n\
         proto = \"udp\"\n",
    )
    .unwrap();
    assert_eq!(
        cfg.isolation_allow,
        vec![
            IsoAllowCfg {
                cgroup: Some("system.slice/sshd.service".into()),
                remote: "10.0.0.0/8".into(),
                port: 22,
                proto: "tcp".into(),
            },
            IsoAllowCfg {
                cgroup: None,
                remote: "192.0.2.53".into(),
                port: 0,
                proto: "udp".into(),
            },
        ]
    );
    // The rest of the response keys keep their defaults.
    assert_eq!(cfg.kill_lease_s, 60);
}
