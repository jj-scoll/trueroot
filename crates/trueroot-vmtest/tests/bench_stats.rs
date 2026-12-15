//! Benchmark statistics and run order (W7 Task 3).

use trueroot_vmtest::bench::stats::{
    Direction, Spread, Verdict, noise_floor, overhead, run_order, spread, verdict,
};

fn close(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-12
}

fn at(median: f64) -> Spread {
    Spread {
        median,
        min: median,
        max: median,
    }
}

#[test]
fn median_of_odd_and_even_counts() {
    let s = spread(&[3.0, 1.0, 2.0]).unwrap();
    assert_eq!((s.median, s.min, s.max), (2.0, 1.0, 3.0));
    let s = spread(&[4.0, 1.0, 3.0, 2.0]).unwrap();
    assert_eq!((s.median, s.min, s.max), (2.5, 1.0, 4.0));
    assert_eq!(spread(&[]), None);
}

#[test]
fn overhead_for_time_and_throughput() {
    let o = overhead(&at(100.0), &at(103.0), Direction::LowerIsBetter);
    assert!(close(o, 0.03), "{o}");
    let o = overhead(&at(1000.0), &at(950.0), Direction::HigherIsBetter);
    assert!(close(o, 0.05), "{o}");
}

#[test]
fn noise_floor_is_relative_spread_of_off() {
    let off = spread(&[98.0, 100.0, 103.0]).unwrap();
    assert!(close(noise_floor(&off), 0.05), "{}", noise_floor(&off));
}

#[test]
fn verdict_boundary_is_within_noise() {
    assert_eq!(verdict(0.05, 0.05), Verdict::WithinNoise);
    assert_eq!(verdict(0.0501, 0.05), Verdict::Overhead);
    assert_eq!(verdict(-0.06, 0.05), Verdict::Overhead);
    assert_eq!(verdict(-0.04, 0.05), Verdict::WithinNoise);
}

#[test]
fn run_order_rotates_the_starting_arm() {
    assert_eq!(run_order(2, 4), [0, 1, 1, 0, 0, 1, 1, 0]);
    assert_eq!(run_order(3, 3), [0, 1, 2, 1, 2, 0, 2, 0, 1]);
    for (arms, reps) in [(2, 4), (3, 3), (2, 5), (4, 3)] {
        let order = run_order(arms, reps);
        for slot in 0..arms {
            assert_eq!(
                order.iter().filter(|&&s| s == slot).count(),
                reps,
                "slot {slot} of {arms} arms, {reps} reps: {order:?}"
            );
        }
    }
}
