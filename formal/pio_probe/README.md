# `formal/pio_probe`

Lean 4.22.0 model of the gate PWM decision step `decide_probe_facts` in
[`pio_probe.rs`](../../crates/simbot-core/src/pio_probe.rs). Eight theorems (pass if and only if
all guards hold, shoot-through dominates, unsafe idle vetoed, no edges never pass, short deadband
never passes, and three worked examples). No `sorry`.

The file also prints a 180-row table (`#eval` at the end). That table is committed as
[`spec/vectors/pio_probe_decide_v1.csv`](../../spec/vectors/pio_probe_decide_v1.csv) and every row
is compared with the Rust function in `crates/simbot-core/tests/pio_probe_vectors.rs`. CI fails if
Lean output and the committed table differ.

```sh
cd formal/pio_probe && lean PioProbe.lean
```

Scope: the model covers the decision over extracted facts (overlap count, idle mask, deadband).
Edge extraction from samples is tested in Rust, not proven.
