//! Exhaustive 65-row cross-check of `decide_pin_facts` against `spec/vectors/pin_check_v1.csv`.

use simbot_core::decide_pin_facts;

const VECTORS: &str = include_str!("../../../spec/vectors/pin_check_v1.csv");

#[test]
fn rust_rule_matches_pin_check_vectors() {
    let mut rows = 0;
    for (lineno, line) in VECTORS.lines().enumerate().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split(',').collect();
        assert_eq!(f.len(), 8, "line {}", lineno + 1);
        let got = decide_pin_facts(
            f[0].parse().unwrap(),
            f[1] == "1",
            f[2] == "1",
            f[3] == "1",
            f[4] == "1",
            f[5] == "1",
            f[6] == "1",
        );
        assert_eq!(got.code(), f[7], "line {}: {line}", lineno + 1);
        rows += 1;
    }
    assert_eq!(rows, 65);
}
