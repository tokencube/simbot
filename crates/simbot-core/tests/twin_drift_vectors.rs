//! Row-by-row check of `compare_drift` against `spec/vectors/twin_drift_v1.csv`.
//! The same table is read by the cloud (Python) side, so both apply one rule.

use simbot_core::{Band, Observation, compare_drift};

const VECTORS: &str = include_str!("../../../spec/vectors/twin_drift_v1.csv");

#[test]
fn rust_rule_matches_twin_drift_vectors() {
    let mut rows = 0;
    for (lineno, line) in VECTORS.lines().enumerate().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split(',').collect();
        assert_eq!(f.len(), 9, "line {}", lineno + 1);
        let band = (f[0] == "1").then(|| Band {
            lo: f[1].parse().unwrap(),
            hi: f[2].parse().unwrap(),
        });
        let obs = (f[3] == "1").then(|| Observation {
            value: f[4].parse().unwrap(),
            observed_ms: f[5].parse().unwrap(),
        });
        let got = compare_drift(band, obs, f[6].parse().unwrap(), f[7].parse().unwrap());
        assert_eq!(got.code(), f[8], "line {}: {line}", lineno + 1);
        rows += 1;
    }
    assert_eq!(rows, 85);
}
