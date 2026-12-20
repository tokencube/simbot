# simbot

[English](README.md) · **简体中文** · [`llms.txt`](llms.txt)

零外部依赖的纯 Rust 硬件上电前离线预检 CLI（`#![forbid(unsafe_code)]`，核心库 `#![no_std]`，同源支持本机、`wasm32` 与 `riscv32imac`）：

- **`simbot pwm-check`**：常数内存流式扫描逻辑分析仪 `.vcd` 与 Saleae/PulseView `.csv` 门极波形，定位直通、空闲导通与死区不足的首个违规边沿。
- **`simbot pin-check`**：按内置板级电气表（`xiao-esp32c5`、`stm32f103c8`）离线拦截 5V 灌入 3.3V 脚、重复接线、能力错配、Strapping 冲突与缺硬件 `BKIN`。
- **`simbot mcap-check`**：常数内存流式核验 `.mcap` v0 传感器录制帧界、IEEE CRC-32、物理时钟单调不倒退与传感器断帧超限。

```sh
cargo install --git https://github.com/tokencube/simbot simbot
simbot pwm-check examples/pwm/short_deadband_200ns.vcd --spec examples/pwm/bridge.toml
simbot pwm-check examples/pwm/saleae_pass.csv --spec examples/pwm/bridge.toml
simbot pin-check examples/pins/xiao_c5_5v_veto.toml
simbot mcap-check examples/mcap/clock_rollback_veto.mcap --max-gap-ms 50
```

所有检查命令统一退出码：`0` 通过，`1` 触发否决或信息不足挂起（`HOLD_*`），`2` 输入错误。

所有示例均为合成样例；离线软件预检不替代真实台架量测（`physical_acceptance: not_evaluated`）。

## 其他命令

```sh
simbot vd-verify <48-hex>      # 校验 24 字节 VD v1 帧（CRC-8 与守恒检查）
simbot twin-drift rows.json    # 对照设备观测与孪生区间
simbot trust status            # 本地零知识信封检查（离线）
simbot ui --once-json          # 本地只读状态快照
simbot doctor --origin https://simbot.io
simbot commands --json         # 机器可读完整命令表
```

## 许可证

采用 [Apache-2.0](LICENSE-APACHE) 或 [MIT](LICENSE-MIT) 双许可。
