# simbot

[English](README.md) · **简体中文** · [`llms.txt`](llms.txt) · [免登录网页工作台（`simbot.io/connect`）](https://simbot.io/connect)

零外部依赖的纯 Rust 硬件上电前离线预检 CLI（`#![forbid(unsafe_code)]`，核心库 `#![no_std]`，同源支持本机、`wasm32` 与 `riscv32imac`）：

- **`simbot pwm-check`**：常数内存流式扫描逻辑分析仪 `.vcd` 与 Saleae/PulseView `.csv` 门极波形，定位直通、空闲导通与死区不足的首个违规边沿。
- **`simbot pin-check`**：按内置板级电气表（`xiao-esp32c5`、`xiao-esp32s3`、`stm32f103c8`、`stm32f405`）离线拦截 5V 灌入 3.3V 脚、重复接线、能力错配、Strapping 冲突与缺硬件 `BKIN`。
- **`simbot mcap-check`**：常数内存流式核验 `.mcap` v0 传感器录制帧界、IEEE CRC-32、物理时钟单调不倒退与传感器断帧超限。
- **`simbot ui`**：启动内嵌的离线 `/connect` 硬件数字孪生工作台与令牌保护的 `127.0.0.1` USB 串口代理（亦支持单次无头调用 `simbot ui --rpc board.inspect`）。

## 安装

```sh
# Ed25519 + SHA-256 签验单文件二进制（macOS arm64/x86_64、Linux x86_64）
curl -fsSL https://simbot.io/install/simbot.sh | sh

# 或从源码编译（零外部 crate 依赖）
cargo install --git https://github.com/tokencube/simbot simbot
```

## 快速上手

```sh
simbot pwm-check examples/pwm/short_deadband_200ns.vcd --spec examples/pwm/bridge.toml
simbot pwm-check examples/pwm/saleae_pass.csv --spec examples/pwm/bridge.toml --human
simbot pin-check examples/pins/xiao_c5_5v_veto.toml
simbot mcap-check examples/mcap/clock_rollback_veto.mcap --max-gap-ms 50
simbot <command> --help   # 查看各命令 Schema 与最小合法 TOML/JSON 示例
```

所有检查命令统一退出码：`0` 通过，`1` 触发否决/漂移或信息不足挂起（`HOLD_*`），`2` 参数或格式错误。

## 实测体积与性能（Release 单二进制）

| 指标 | 实测结果 |
| :--- | :--- |
| 单二进制体积（含内嵌 `/connect` UI + AES-256-GCM + 自更新器） | **~730 KB**（零外部依赖） |
| 冷启动耗时（`simbot --version`） | **5.7 ms** 中位数 |
| 10 万边沿（`1.38 MB`）VCD 流式 `pwm-check` | 核心 **27.6 ms**（~360 万边/秒），峰值内存 **840 KB** |

## 形式化真源与证据诚实边界

- `pwm-check`：`simbot-core::decide_probe_facts` 与 Lean 4 导出的 180 条真值向量逐行对拍（`formal/pio_probe/PioProbe.lean`、`spec/vectors/pio_probe_decide_v1.csv`）。
- `pin-check` / `mcap-check` / `twin-drift`：分别与 `spec/vectors/` 下的完备真值表逐行回归。

`examples/` 下示例均为合成样例；离线软件预检不替代真实台架量测（`physical_acceptance: not_evaluated`）。

## 全部命令

```sh
simbot ui --offline                 # 启动离线 /connect 工作台与本地串口代理
simbot ui --rpc board.inspect       # 无头采集 XIAO-C5 芯片与真实分区表
simbot self update --check          # 用固定离线公钥核验 Ed25519 签名与 SHA-256
simbot vd-verify <48-hex>           # 校验 24 字节 VD v1 帧（CRC-8 与守恒检查）
simbot twin-drift rows.json         # 对照设备观测与孪生区间
simbot trust status                 # 离线纯 Rust AES-256-GCM v2 信封工具
simbot doctor --origin https://simbot.io
simbot commands --json              # 机器可读完整命令表
simbot --ai-help                    # 面向 Agent 的紧凑速查卡
```

## 贡献与许可证

贡献规范见 [CONTRIBUTING.md](CONTRIBUTING.md)。采用 [Apache-2.0](LICENSE-APACHE) 或 [MIT](LICENSE-MIT) 双许可。
