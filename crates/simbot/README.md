# simbot

Check gate-drive PWM captures from a logic analyzer:

```sh
simbot pwm-check capture.vcd --spec bridge.toml
```

Reports shoot-through, unsafe brake idle and short deadband, with the time of the first violating
edge. Single binary, no runtime dependencies. See the repository README for the spec format.

MIT OR Apache-2.0.
