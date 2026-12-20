# simbot

**English** · [简体中文](README.zh-CN.md) · [`llms.txt`](llms.txt)

`simbot pwm-check` reads a logic-analyzer capture of a motor driver's gate signals and tells you
whether the bridge is safe to power: no shoot-through, no switch conducting while brake or enable
is off, and deadband at least as long as you require. When something is wrong it prints the time
of the first violating edge, so you can find it in your analyzer.

```sh
cargo install --git https://github.com/tokencube/simbot simbot
simbot pwm-check examples/pwm/short_deadband_200ns.vcd --spec examples/pwm/bridge.toml
```

```json
{"ok":false,"verdict":"VETO_DEADBAND_TOO_SHORT","first_violation_ns":1200,"min_deadband_ns":200,"required_min_deadband_ns":500, ...}
```

Exit code `0` means pass, `1` means a violation or not enough edges to decide, `2` means bad input.

## Capture and spec

Export the capture as VCD (for example `sigrok-cli -i capture.sr -O vcd`). Describe the bridge in a
small TOML file that names the VCD signals:

```toml
low_side_polarity = "active_low"   # or "active_high"
min_deadband_ns = 500

[pins]          # use any of uh ul vh vl wh wl bkin_ok moe_en
uh = "UH"
ul = "UL"
bkin_ok = "BKIN"  # 1 = no fault; omit if not captured (reported under "assumed")
moe_en = "MOE"    # 1 = outputs enabled
```

Undefined levels (`x`, `z`), signals that never get an initial value, and captures with no
deadband edge are reported as errors or `HOLD_NO_EDGES`, never as a pass.

## What is checked, and how

The decision step is a few comparisons in `simbot-core` (`decide_probe_facts`). The same rule is
written in Lean 4 (`formal/pio_probe/PioProbe.lean`), which exports a 180-row table; a Rust test
compares every row (`crates/simbot-core/tests/pio_probe_vectors.rs`).

The example captures in `examples/pwm` are synthetic. Results from this tool are a pre-power check
on recorded signals; they do not replace measuring the real board.

## Other commands

```sh
simbot vd-verify <48-hex>      # decode a 24-byte VD v1 frame (CRC-8 plus sanity checks)
simbot twin-drift rows.json    # compare device values with twin bands (spec/vectors/twin_drift_v1.csv)
simbot trust status            # local envelope tools (offline)
simbot ui --once-json          # local read-only status snapshot
simbot doctor --origin https://simbot.io
simbot commands --json         # the full command table
```

## Layout

- `crates/simbot-core`: `no_std`, zero dependencies, `forbid(unsafe_code)`.
- `crates/simbot`: the CLI. HTTPS calls (only `doctor`) go through the system `curl`.
- `formal/`: Lean 4.22.0 models (`pio_probe`, `benevolent_io`, `trust_vault`).
- `spec/vectors/`: tables exported from the Lean models.

## Status

`0.1.0`, not yet on crates.io. Missing before a release: real bench captures from at least one
external STM32 TIM1 board, and signed release artifacts.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT)
at your option.
