# simbot

**English** · [简体中文](README.zh-CN.md) · [`llms.txt`](llms.txt) · [Zero-Login Web Workbench (`simbot.io/connect`)](https://simbot.io/connect)

Single-binary, zero-dependency Rust CLI (`#![forbid(unsafe_code)]`, `#![no_std]` core) for offline
hardware safety verification before power-on:

- **`simbot pwm-check`**: stream-checks logic-analyzer `.vcd` and Saleae/PulseView `.csv` gate-drive
  captures in constant memory for shoot-through, unsafe brake/enable idle, and deadband below spec.
- **`simbot pin-check`**: checks board wiring TOML against built-in voltage, capability, strapping,
  and hardware `BKIN` tables (`xiao-esp32c5`, `xiao-esp32s3`, `stm32f103c8`, `stm32f405`).
- **`simbot mcap-check`**: stream-checks `.mcap` v0 sensor recordings for framing, IEEE CRC-32,
  monotonic physical clock non-regression, and sensor dropout gaps.
- **`simbot ui`**: launches the offline embedded `/connect` hardware digital twin UI + token-protected
  `127.0.0.1` USB serial proxy (or one-shot headless `simbot ui --rpc board.inspect`).

## Install

```sh
# Ed25519 + SHA-256 verified single binary (macOS arm64/x86_64, Linux x86_64)
curl -fsSL https://simbot.io/install/simbot.sh | sh

# Or build from source (0 external crate dependencies)
cargo install --git https://github.com/tokencube/simbot simbot
```

## Quick Start

```sh
simbot pwm-check examples/pwm/short_deadband_200ns.vcd --spec examples/pwm/bridge.toml
simbot pwm-check examples/pwm/saleae_pass.csv --spec examples/pwm/bridge.toml --human
simbot pin-check examples/pins/xiao_c5_5v_veto.toml
simbot mcap-check examples/mcap/clock_rollback_veto.mcap --max-gap-ms 50
simbot <command> --help   # per-command schema & minimal TOML/JSON example
```

```json
{"ok":false,"schema":"simbot-pwm-check/1","verdict":"VETO_DEADBAND_TOO_SHORT","first_violation_ns":1200,"violating_phases":["U"],"min_deadband_ns":200,"required_min_deadband_ns":500,"evidence_tier":"bench_preflight","physical_acceptance":"not_evaluated"}
```

Exit codes across all checkers: `0` pass, `1` violation / drift / undecidable (`HOLD_*`), `2` malformed CLI or spec input.

## Measured Footprint (Apple/Linux Release Binary)

| Metric | Measured Result |
| :--- | :--- |
| Single binary size (incl. embedded `/connect` UI + AES-256-GCM + self-updater) | **~730 KB** (0 external crates) |
| Cold start (`simbot --version`) | **5.7 ms** median |
| 100,000-edge (`1.38 MB`) VCD streaming `pwm-check` | **27.6 ms** core (~3.6M edges/s), **840 KB** peak RSS |

## GitHub Actions

```yaml
- uses: tokencube/simbot@main
  with:
    command: pwm-check
    args: examples/pwm/compliant_750ns.vcd --spec examples/pwm/bridge.toml
```

## Formal Grounding & Evidence Honesty

- `pwm-check`: `simbot-core::decide_probe_facts` is cross-checked row by row against 180 vectors
  exported from Lean 4 (`formal/pio_probe/PioProbe.lean`, `spec/vectors/pio_probe_decide_v1.csv`).
- `pin-check`: `simbot-core::decide_pin_facts` is cross-checked against `spec/vectors/pin_check_v1.csv`.
- `mcap-check`: `simbot-core::decide_mcap_facts` is cross-checked against `spec/vectors/mcap_check_v1.csv`.
- `twin-drift`: `simbot-core::compare_drift` is cross-checked against `spec/vectors/twin_drift_v1.csv`.

Examples under `examples/` are synthetic. Offline software checks never replace physical bench
measurement (`physical_acceptance: not_evaluated`).

## All Commands

```sh
simbot ui --offline                 # offline /connect workbench + token-protected USB serial proxy
simbot ui --rpc board.inspect       # one-shot headless XIAO-C5 hardware & partition inspect
simbot self update --check          # verify Ed25519 + SHA-256 against pinned offline release pubkey
simbot vd-verify <48-hex>           # decode a 24-byte VD v1 frame (CRC-8 plus sanity checks)
simbot twin-drift rows.json         # compare device observations with twin bands
simbot trust status                 # offline pure-Rust AES-256-GCM v2 envelope tools
simbot doctor --origin https://simbot.io
simbot commands --json              # machine-readable command table
simbot --ai-help                    # concise Agent reference
```

## Repository Layout

- `crates/simbot-core`: `#![no_std]`, zero dependencies, `#![forbid(unsafe_code)]`, compiles to host, `wasm32`, and `riscv32imac`.
- `crates/simbot`: the single CLI binary (embeds `assets/connect/` zero-login, zero-CDN workbench served at `https://simbot.io/connect`).
- `formal/`: Lean 4.22.0 models (`pio_probe`, `benevolent_io`, `trust_vault`).
- `spec/vectors/`: exhaustive CSV tables verified by Rust tests.

## Contributing & License

See [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under either of
[Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
