# simbot

[English](README.md) · **简体中文** · [`llms.txt`](llms.txt) · [网页工作台（`simbot.io/connect`）](https://simbot.io/connect)

面向硬件波形、接线表与传感器录制的离线预检 CLI。纯 Rust 实现，无第三方 crate 依赖，`#![forbid(unsafe_code)]`，核心库 `simbot-core` 在关闭默认特性（`--no-default-features`）时支持 `no_std`（已验证本机、`wasm32` 与 `riscv32imac`）。

离线预检仅检查录制文件与声明配置，绝不替代真实台架量测（输出固定标注 `physical_acceptance: not_evaluated`）。

- **`simbot pwm-check`**：常数内存流式扫描逻辑分析仪 `.vcd` 与 Saleae/PulseView `.csv` 门极波形，定位直通、空闲导通与死区不足的首个违规边沿。
- **`simbot pin-check`**：内置 **15 块全球经典开发板**电气表（`xiao-esp32c5`、`xiao-esp32s3`、`esp32-s3-devkitc`、`esp32-devkit-v1`、`stm32f103c8`、`stm32f405`、`stm32g431cb`、`nucleo-f446re`、`rp2040-pico`、`rp2350-pico2`、`arduino-uno-r3`、`teensy-4.1`、`rpi-4b`、`jetson-orin-nano`、`hd-rk3506-evb`），离线拦截 5V/3.3V 越限灌入（含 RK3506 1.8V SARADC 混压保护与 Teensy/RPi 3.3V 红线）、重复接线、非 ADC 脚错配、Strapping 冲突与缺硬件 `BKIN`。
- **`simbot mcap-check`**：常数内存流式核验 `.mcap` v0 传感器录制帧界、IEEE CRC-32、时间戳倒退与传感器断帧超限。
- **`simbot ui`**：启动内嵌离线 `/connect` 硬件工作台与令牌保护的 `127.0.0.1` USB 串口代理（亦支持单次无头调用 `simbot ui --rpc board.inspect`）。

## 安装

```sh
# Ed25519 + SHA-256 签验发布二进制（macOS arm64/x86_64、Linux x86_64）
curl -fsSL https://simbot.io/install/simbot.sh | sh

# 或从源码编译（Rust 1.85+，无第三方 crate 依赖）
cargo install --locked --git https://github.com/tokencube/simbot simbot
```

## 快速上手

示例文件位于本仓库 `examples/` 目录，需先克隆仓库后运行：

```sh
git clone --depth 1 https://github.com/tokencube/simbot && cd simbot

# 1. 合规门极波形 -> PASS_SAFE_DEADBAND（退出码 0）
simbot pwm-check examples/pwm/compliant_750ns.vcd --spec examples/pwm/bridge.toml
simbot pwm-check examples/pwm/saleae_pass.csv --spec examples/pwm/bridge.toml --human

# 2. 死区不足反例 -> VETO_DEADBAND_TOO_SHORT（退出码 1）
simbot pwm-check examples/pwm/short_deadband_200ns.vcd --spec examples/pwm/bridge.toml

# 3. 5V 灌入 3.3V 引脚反例 -> VETO_OVER_VOLTAGE（退出码 1）
simbot pin-check examples/pins/xiao_c5_5v_veto.toml

# 4. 时间戳倒退反例 -> VETO_CLOCK_ROLLBACK（退出码 1）
simbot mcap-check examples/mcap/clock_rollback_veto.mcap --max-gap-ms 50

# 查看各命令参数与最小合法 TOML/JSON 示例
simbot <command> --help
```

所有检查命令统一退出码：`0` 通过，`1` 触发否决/漂移或不可判定（`HOLD_*`），`2` 参数或输入文件格式错误。

## 实测体积与性能

测于 macOS `x86_64`（`Intel Core i5-8259U`，`rustc 1.100.1`，`--release` 开启 `lto = true`、`strip = true`）：

| 指标 | 实测结果 | 命令与样本 |
| :--- | :--- | :--- |
| 发布二进制体积 | **741 KB** | `cargo build --release --locked --bin simbot`（含内嵌 `/connect` 页面） |
| 冷启动耗时 | **5.7 ms** 中位数 | `simbot --version`（连续 20 次） |
| 10 万边沿（`1.38 MB`）VCD `pwm-check` | 核心 **27.6 ms**，峰值内存 **840 KB** | `/usr/bin/time -l simbot pwm-check <100k.vcd> --spec examples/pwm/bridge.toml` |
| 样例 `.mcap` 检查 | 核心 **69 µs**，峰值内存 **796 KB** | `/usr/bin/time -l simbot mcap-check examples/mcap/compliant_imu_100hz.mcap --max-gap-ms 50` |

## 形式化模型与验证范围

- `pwm-check`：`simbot-core::decide_probe_facts` 与 Lean 4.22 导出的 180 条决策向量逐行对拍（`formal/pio_probe/PioProbe.lean`、`spec/vectors/pio_probe_decide_v1.csv`）。
- `pin-check`、`mcap-check`、`twin-drift`：核心决策函数与 `spec/vectors/` 下的固定 CSV 向量表逐行回归。
- 边界说明：向量对拍只验证枚举输入域上的决策核心，不构成对解析器全链路或物理硬件安全的证明。

## 其他命令

```sh
simbot ui --offline                 # 启动离线 /connect 工作台与本地串口代理
simbot ui --rpc board.inspect       # 无头采集 XIAO-C5 芯片与真实分区表
simbot self update --check          # 用固定离线公钥核验 Ed25519 签名与 SHA-256
simbot vd-verify <48-hex>           # 校验 24 字节 VD v1 帧（CRC-8 与范围检查）
simbot twin-drift rows.json         # 对照设备观测与孪生区间
simbot trust status                 # 离线 AES-256-GCM v2 信封工具
simbot doctor --origin https://simbot.io
simbot commands --json              # 机器可读完整命令表
simbot --ai-help                    # 面向 Agent 的紧凑速查卡
```

## 贡献与许可证

贡献指南见 [CONTRIBUTING.md](CONTRIBUTING.md)。采用 [Apache-2.0](LICENSE-APACHE) 或 [MIT](LICENSE-MIT) 双许可。
