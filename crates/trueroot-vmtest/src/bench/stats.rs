//! Median, overhead, noise floor and run order.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    LowerIsBetter,
    HigherIsBetter,
}

/// The values of one arm in one workload.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Spread {
    pub median: f64,
    pub min: f64,
    pub max: f64,
}

/// `None` when empty; an even count takes the mean of the two middle values.
pub fn spread(values: &[f64]) -> Option<Spread> {
    let mut v = values.to_vec();
    v.sort_by(f64::total_cmp);
    let (min, max) = (*v.first()?, *v.last()?);
    let mid = v.len() / 2;
    let median = if v.len() % 2 == 1 {
        v[mid]
    } else {
        (v[mid - 1] + v[mid]) / 2.0
    };
    Some(Spread { median, min, max })
}

/// The cost of `on` relative to `off`, as a fraction: positive is worse.
pub fn overhead(off: &Spread, on: &Spread, d: Direction) -> f64 {
    match d {
        Direction::LowerIsBetter => on.median / off.median - 1.0,
        Direction::HigherIsBetter => 1.0 - on.median / off.median,
    }
}

/// The relative spread of the `off` runs in the same session.
pub fn noise_floor(off: &Spread) -> f64 {
    (off.max - off.min) / off.median
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Overhead,
    WithinNoise,
}

/// `Overhead` only when the overhead exceeds the noise floor in absolute
/// value. A number that is not a number is never "within noise".
pub fn verdict(overhead: f64, noise: f64) -> Verdict {
    if overhead.abs() <= noise {
        Verdict::WithinNoise
    } else {
        Verdict::Overhead
    }
}

/// `reps` rounds, each visiting every arm slot once, rotated left by the
/// round index, so no slot always goes first. Arms are slots, not names, so
/// an A/A run (`off,off`) works.
pub fn run_order(arms: usize, reps: usize) -> Vec<usize> {
    (0..reps)
        .flat_map(|round| (0..arms).map(move |i| (i + round) % arms))
        .collect()
}
