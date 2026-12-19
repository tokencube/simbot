# simbot

[English](README.md) · **简体中文** · [`llms.txt`](llms.txt)

`simbot pwm-check` 读取逻辑分析仪抓到的电机驱动门极波形，判断这块桥能不能上电：有没有上下管直通、刹车或使能关闭时有没有管子仍在导通、死区够不够长。出问题时给出第一个违规边沿的时间，方便回到分析仪里定位。

```sh
cargo install --git https://github.com/tokencube/simbot simbot
simbot pwm-check examples/pwm/short_deadband_200ns.vcd --spec examples/pwm/bridge.toml
```

退出码：`0` 通过，`1` 有违规或边沿不足以判断，`2` 输入有误。

## 抓波与规格文件

抓波导出为 VCD（例如 `sigrok-cli -i capture.sr -O vcd`），再用一个小 TOML 写明信号名和要求，格式见英文 README。未定义电平（`x`、`z`）、没有初值的信号、没有死区边沿的抓波，一律报错或判 `HOLD_NO_EDGES`，不会判通过。

## 怎么判、怎么对拍

判定只有几条比较，写在 `simbot-core` 的 `decide_probe_facts`。同一条规则在 Lean 4（`formal/pio_probe/PioProbe.lean`）里也写了一份，导出 180 行向量表，Rust 测试逐行比对。

`examples/pwm` 里的三份抓波是合成的。本工具是对已录波形的上电前检查，不替代实板测量。

## 状态

`0.1.0`，尚未发布到 crates.io。发布前还缺：至少一块外部 STM32 TIM1 板的真实抓波，以及签名的发布产物。

## 许可

采用 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE) 双许可（任选其一）。
