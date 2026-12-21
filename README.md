# simbot

**English** · [简体中文](README.zh-CN.md) · [`llms.txt`](llms.txt) · [Web workbench (`simbot.io/connect`)](https://simbot.io/connect)

Offline preflight checks for hardware captures, wiring tables, and sensor logs. Built in Rust with
no third-party crates, `#![forbid(unsafe_code)]`, and a core library (`simbot-core`) that supports
`no_std` with `--no-default-features` (tested on host, `wasm32`, and `riscv32imac`).

Offline checks inspect recorded files and declarations only. They never replace physical bench
measurement (`physical_acceptance: not_evaluated`).

- **`simbot pwm-check`**: stream-checks logic-analyzer `.vcd` and Saleae/PulseView `.csv` gate-drive
  captures in constant memory for shoot-through, unsafe brake/enable idle, and deadband below spec.
- **`simbot pin-check`**: checks board wiring TOML against built-in voltage, capability, strapping,
  and hardware `BKIN` tables across **15 built-in classic boards** (`xiao-esp32c5`, `xiao-esp32s3`, `esp32-s3-devkitc`, `esp32-devkit-v1`, `stm32f103c8`, `stm32f405`, `stm32g431cb`, `nucleo-f446re`, `rp2040-pico`, `rp2350-pico2`, `arduino-uno-r3`, `teensy-4.1`, `rpi-4b`, `jetson-orin-nano`, `hd-rk3506-evb`).
- **`simbot mcap-check`**: stream-checks `.mcap` v0 sensor recordings for framing, IEEE CRC-32,
  backwards timestamps, and sensor dropout gaps.
- **`simbot ui`**: serves the offline embedded `/connect` workbench and a token-protected
  `127.0.0.1` USB serial proxy (or one-shot headless `simbot ui --rpc board.inspect`).

## Install

```sh
# Ed25519 + SHA-256 verified release binary (macOS arm64/x86_64, Linux x86_64)
curl -fsSL https://simbot.io/install/simbot.sh | sh

# Or build from source (Rust 1.85+, no third-party crates)
cargo install --locked --git https://github.com/tokencube/simbot simbot
```

## Quick Start

The synthetic fixtures live in this repository. Clone it first to run the examples:

```sh
git clone --depth 1 https://github.com/tokencube/simbot && cd simbot

# 1. Passing gate-drive capture -> PASS_SAFE_DEADBAND (exit 0)
simbot pwm-check examples/pwm/compliant_750ns.vcd --spec examples/pwm/bridge.toml
simbot pwm-check examples/pwm/saleae_pass.csv --spec examples/pwm/bridge.toml --human

# 2. Intentional short deadband -> VETO_DEADBAND_TOO_SHORT (exit 1)
simbot pwm-check examples/pwm/short_deadband_200ns.vcd --spec examples/pwm/bridge.toml

# 3. Wiring 5V into a 3.3V-only pin -> VETO_OVER_VOLTAGE (exit 1)
simbot pin-check examples/pins/xiao_c5_5v_veto.toml

# 4. Backwards sensor timestamp -> VETO_CLOCK_ROLLBACK (exit 1)
simbot mcap-check examples/mcap/clock_rollback_veto.mcap --max-gap-ms 50

# Per-command usage and minimal TOML/JSON schema
simbot <command> --help
```

Example failure output (`short_deadband_200ns.vcd`, exit `1`):

```json
{"ok":false,"schema":"simbot-pwm-check/1","verdict":"VETO_DEADBAND_TOO_SHORT","first_violation_ns":1200,"violating_phases":["U"],"min_deadband_ns":200,"required_min_deadband_ns":500,"evidence_tier":"bench_preflight","physical_acceptance":"not_evaluated"}
```

Exit codes across all checkers: `0` pass, `1` violation / drift / undecidable (`HOLD_*`), `2` invalid CLI or input file.

## Measured Footprint

Measured on macOS `x86_64` (`Intel Core i5-8259U`, `rustc 1.100.1`, `--release` with `lto = true`, `strip = true`):

| Metric | Result | Command / Fixture |
| :--- | :--- | :--- |
| Release binary size | **741 KB** | `cargo build --release --locked --bin simbot` (includes embedded `/connect` HTML) |
| Cold start | **5.7 ms** median | `simbot --version` (20 runs) |
| 100,000-edge (`1.38 MB`) VCD `pwm-check` | **27.6 ms** core, **840 KB** peak RSS | `/usr/bin/time -l simbot pwm-check <100k.vcd> --spec examples/pwm/bridge.toml` |
| Sample `.mcap` check | **69 µs** core, **796 KB** peak RSS | `/usr/bin/time -l simbot mcap-check examples/mcap/compliant_imu_100hz.mcap --max-gap-ms 50` |

## GitHub Actions

Pin a commit SHA for reproducible CI builds (the action builds the pinned action checkout):

```yaml
- uses: tokencube/simbot@<commit-sha>
  with:
    command: pwm-check
    args: examples/pwm/compliant_750ns.vcd --spec examples/pwm/bridge.toml
```

## Model Cross-Checks and Limitations

- `pwm-check`: `simbot-core::decide_probe_facts` is cross-checked row by row against 180 decision
  vectors exported from Lean 4.22 (`formal/pio_probe/PioProbe.lean`, `spec/vectors/pio_probe_decide_v1.csv`).
- `pin-check`, `mcap-check`, and `twin-drift`: their core decision functions are cross-checked
  against fixed CSV vector tables under `spec/vectors/`.
- Scope boundary: vector cross-checks verify the decision functions over those enumerated domains;
  they do not prove end-to-end parser correctness or physical hardware safety.

## Other Commands

```sh
simbot ui --offline                 # offline /connect workbench + token-protected USB serial proxy
simbot ui --rpc board.inspect       # one-shot headless XIAO-C5 hardware & partition inspect
simbot self update --check          # verify Ed25519 + SHA-256 against pinned offline release pubkey
simbot vd-verify <48-hex>           # decode a 24-byte VD v1 frame (CRC-8 plus range checks)
simbot twin-drift rows.json         # compare device observations with twin bands
simbot trust status                 # offline AES-256-GCM v2 envelope tools
simbot doctor --origin https://simbot.io
simbot commands --json              # machine-readable command table
simbot --ai-help                    # concise CLI reference
```

## Repository Layout

- `crates/simbot-core`: core checks (no third-party crates, `no_std` with `--no-default-features`).
- `crates/simbot`: CLI binary (depends only on `simbot-core`, embeds `assets/connect/`).
- `formal/`: Lean 4.22.0 models (`pio_probe`, `benevolent_io`, `trust_vault`).
- `spec/vectors/`: CSV decision tables checked by Rust tests.
- `examples/`: synthetic VCD, CSV, TOML, and MCAP fixtures.

## Contributing & License

See [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under either of
[Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
