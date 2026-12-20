//! Exhaustive 32-row cross-check of `decide_mcap_facts` against `spec/vectors/mcap_check_v1.csv`.

use simbot_core::decide_mcap_facts;

const VECTORS: &str = include_str!("../../../spec/vectors/mcap_check_v1.csv");

#[test]
fn rust_rule_matches_mcap_check_vectors() {
    let mut rows = 0;
    for (lineno, line) in VECTORS.lines().enumerate().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split(',').collect();
        assert_eq!(f.len(), 6, "line {}", lineno + 1);
        let got = decide_mcap_facts(
            f[0] == "1",
            f[1] == "1",
            f[2].parse().unwrap(),
            f[3] == "1",
            f[4].parse().unwrap(),
        );
        assert_eq!(got.code(), f[5], "line {}: {line}", lineno + 1);
        rows += 1;
    }
    assert_eq!(rows, 32);
}
