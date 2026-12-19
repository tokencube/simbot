//! Row-by-row check of `decide_probe_facts` against vectors exported from
//! `formal/pio_probe/PioProbe.lean` (`tools/export_pio_vectors.py` in the upstream repo).

use simbot_core::decide_probe_facts;

const VECTORS: &str = include_str!("../../../spec/vectors/pio_probe_decide_v1.csv");

#[test]
fn rust_decision_matches_lean_vectors() {
    let mut rows = 0;
    for (lineno, line) in VECTORS.lines().enumerate().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split(',').collect();
        assert_eq!(f.len(), 6, "line {}", lineno + 1);
        let got = decide_probe_facts(
            f[0].parse().unwrap(),
            f[1].parse().unwrap(),
            f[2] == "1",
            f[3].parse().unwrap(),
            f[4].parse().unwrap(),
        );
        assert_eq!(got.code(), f[5], "line {}: {line}", lineno + 1);
        rows += 1;
    }
    assert_eq!(rows, 180);
}
