# simbot-core

Zero-dependency `#![no_std]` checks used by the `simbot` CLI.

The main entry point is `analyze_pio_gate_capture`: given gate-drive edges (from a logic analyzer
or an RP2040 PIO sampler) it reports shoot-through, a switch conducting while brake/enable is
deasserted, and deadband below a required minimum, together with the tick of the first violating
edge. Its decision step `decide_probe_facts` is checked row by row against vectors exported from a
Lean 4 model (`formal/pio_probe/PioProbe.lean` in the repository).

Also included: a 24-byte `VD v1` frame codec (CRC-8 plus sanity checks), a 64-byte port descriptor
with a power-enable gate, and OTA pre-flash policy checks.

MIT OR Apache-2.0.
