# simbot

Offline hardware preflight CLI for gate-drive PWM captures (`.vcd` / `.csv`), board pin wiring
(`.toml`), `.mcap` v0 sensor logs, and local device inspection. No third-party crates.

```sh
simbot pwm-check capture.vcd --spec bridge.toml
simbot pin-check wiring.toml
simbot mcap-check recording.mcap --max-gap-ms 50
simbot <command> --help
```

Minimal `bridge.toml`:

```toml
low_side_polarity = "active_low" # or "active_high"
min_deadband_ns = 500

[pins]
uh = "UH"
ul = "UL"
```

Exit codes: `0` pass, `1` veto / drift / `HOLD_*`, `2` invalid input. Software checks always emit
`physical_acceptance: not_evaluated`.

Licensed under MIT OR Apache-2.0.
