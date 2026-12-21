# Contributing to `simbot`

## Prerequisites

- Rust `1.85+` (MSRV set in `Cargo.toml`) with `clippy` and `rustfmt` (`rustup component add clippy rustfmt`).
- No third-party crates are fetched during build or test; after cloning, `cargo test --workspace --locked` works offline.
- Optional: Lean `4.22.0` via `elan` if you edit files under `formal/`.

## Design Rules

1. **No third-party crate dependencies** in `crates/simbot-core` or `crates/simbot`, and `#![forbid(unsafe_code)]` everywhere.
2. **`no_std` core**: safety decision rules live in `crates/simbot-core` and must compile with `--no-default-features` so host CLI, `wasm32`, and RISC-V/ARM targets share one implementation.
3. **Handling missing data**: missing or uninitialized inputs must stay `unknown` or `HOLD_*` (never silently pass). Software checks always emit `physical_acceptance: not_evaluated`.
4. **Adding a new board to `pin-check`**: add the pin table in `crates/simbot-core/src/pin_check.rs`, expose it in `crates/simbot/src/pin_check.rs`, and include both a passing wiring test and an overvoltage / strapping / missing-BKIN counterexample test in `crates/simbot/tests/cli_contract.rs`.

## Local Checks (Match CI)

```sh
# Format check
cargo fmt --all -- --check

# Full workspace test suite (cold build takes ~10-20s depending on CPU; incremental runs are a few seconds)
cargo test --workspace --locked

# Run a single integration test file
cargo test -p simbot --test cli_contract --locked

# Lint, no_std, and package checks
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo check -p simbot-core --no-default-features --locked
cargo package -p simbot-core --allow-dirty --locked
cargo package -p simbot --list --allow-dirty --locked
```

All contributions are dual-licensed under `MIT OR Apache-2.0`.
