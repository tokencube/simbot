# `formal/benevolent_io`

Lean 4.22.0 model of the 64-byte port descriptor power-enable gate in
[`benevolent_io.rs`](../../crates/simbot-core/src/benevolent_io.rs): soundness, completeness and
non-compensable vetoes (floating charger voltage, missing measurement, under-voltage short,
polarity mismatch, unhealthy BKIN). Integer model only (`Int`, `Bool`), no `sorry`.

```sh
cd formal/benevolent_io && lean BenevolentIo.lean
```

The proof covers the decision logic only. It does not replace testing a real circuit with a
current-limited supply. The Rust side uses `u32`; the correspondence is by inspection, not
generated.
