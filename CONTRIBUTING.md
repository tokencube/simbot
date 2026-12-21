# Contributing to `simbot`

Thank you for helping make physical hardware verification fast, honest, and open.

## Design Rules

1. **Zero external crate dependencies** in `crates/simbot-core` and `crates/simbot`, and `#![forbid(unsafe_code)]` everywhere.
2. **`#![no_std]` core**: safety decision rules live in `crates/simbot-core` so host CLI, browser `wasm32`, and RISC-V/ARM MCUs run the exact same code.
3. **Strict evidence honesty**: missing data stays `unknown`; software checks always emit `physical_acceptance: not_evaluated`.
4. **Adding a new board to `pin-check`**: add the pin table in `crates/simbot-core/src/pin_check.rs`, expose it in `crates/simbot/src/pin_check.rs`, and include both a passing wiring test and an overvoltage / strapping / missing-BKIN counterexample test in `crates/simbot/tests/cli_contract.rs`.

## Local Check (< 5 seconds, 0 network required)

```sh
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo check -p simbot-core --no-default-features --locked
```

All contributions are dual-licensed under `MIT OR Apache-2.0`.
