# simbot

**English** · [简体中文](README.zh-CN.md) · [`llms.txt`](llms.txt)

Zero-dependency Rust CLI (`forbid(unsafe_code)`, `#![no_std]` core) for offline hardware preflight
checks before power-on:

- **`simbot pwm-check`**: stream-checks logic-analyzer `.vcd` and Saleae/PulseView `.csv` gate-drive
  captures with constant memory for shoot-through, unsafe brake/enable idle, and deadband below spec.
- **`simbot pin-check`**: checks board wiring TOML against built-in voltage, capability, strapping,
  and hardware `BKIN` tables (`xiao-esp32c5`, `stm32f103c8`).
- **`simbot mcap-check`**: stream-checks `.mcap` v0 sensor recordings for framing, IEEE CRC-32,
  monotonic physical clock non-regression, and sensor dropout gaps.

```sh
cargo install --git https://github.com/tokencube/simbot simbot
simbot pwm-check examples/pwm/short_deadband_200ns.vcd --spec examples/pwm/bridge.toml
simbot pwm-check examples/pwm/saleae_pass.csv --spec examples/pwm/bridge.toml
simbot pin-check examples/pins/xiao_c5_5v_veto.toml
simbot mcap-check examples/mcap/clock_rollback_veto.mcap --max-gap-ms 50
```

```json
{"ok":false,"schema":"simbot-pwm-check/1","verdict":"VETO_DEADBAND_TOO_SHORT","first_violation_ns":1200,"min_deadband_ns":200,"required_min_deadband_ns":500,"evidence_tier":"bench_preflight","physical_acceptance":"not_evaluated"}
```

Exit codes across all checkers: `0` pass, `1` violation or undecidable (`HOLD_*`), `2` bad input.

## GitHub Actions

```yaml
- uses: tokencube/simbot@main
  with:
    command: pwm-check
    args: examples/pwm/compliant_750ns.vcd --spec examples/pwm/bridge.toml
```

## What is checked, and how

- `pwm-check`: `simbot-core::decide_probe_facts` is cross-checked row by row against 180 vectors
  exported from Lean 4 (`formal/pio_probe/PioProbe.lean`, `spec/vectors/pio_probe_decide_v1.csv`).
- `pin-check`: `simbot-core::decide_pin_facts` is cross-checked against `spec/vectors/pin_check_v1.csv`.
- `mcap-check`: `simbot-core::decide_mcap_facts` is cross-checked against `spec/vectors/mcap_check_v1.csv`.
- `twin-drift`: `simbot-core::compare_drift` is cross-checked against `spec/vectors/twin_drift_v1.csv`.

Examples under `examples/` are synthetic. Offline software checks never replace bench measurement
(`physical_acceptance: not_evaluated`).

## Other commands

```sh
simbot vd-verify <48-hex>      # decode a 24-byte VD v1 frame (CRC-8 plus sanity checks)
simbot twin-drift rows.json    # compare device values with twin bands
simbot trust status            # local zero-knowledge envelope tools (offline)
simbot ui --once-json          # local read-only status snapshot
simbot doctor --origin https://simbot.io
simbot commands --json         # full command table from the dispatch table
```

## Layout

- `crates/simbot-core`: `#![no_std]`, zero dependencies, `#![forbid(unsafe_code)]`, compiles to host, `wasm32`, and `riscv32imac`.
- `crates/simbot`: the CLI binary. HTTPS calls (only `doctor`) go through system `curl`.
- `formal/`: Lean 4.22.0 models (`pio_probe`, `benevolent_io`, `trust_vault`).
- `spec/vectors/`: exhaustive CSV tables verified by Rust tests.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT)
at your option.
