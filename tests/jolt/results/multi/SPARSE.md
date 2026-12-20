# 稀疏碰撞通知实验

2026-12-18，沿用[多世界压力测试环境](PERFORMANCE.md)，1504 实体，游戏自带 Lua。
仓库 `9e65e7d8`、Bullet `b00f8cc2`，均有本地改动。两版使用同一 Release 宿主，
不是与历史 Bullet 样本比较。`--multi-bench` 全量，`--multi-sparse` 只筛通知。

## 过滤规则

每个世界在扫描输入时按槽位记录带 `CF_CUSTOM_MATERIAL_CALLBACK` 标志的当前代次。
这是基于此前[注册正控](../events/REPORT.md)的启发式，不是正式订阅表。
每个子步重新采集。任一方代次命中时保留双方、所有点及法向，包括持续接触；
双方均未命中时，在 Jolt 工作线程生成事件副本前返回，避免排序、跨 ABI 复制及派发。
不改变碰撞层、接触约束和求解器；调度仍读取过滤前的接触点数。游戏回调的副作用
可能改变后续物理输入。未证明所有原生消费者或 Mod 都设置此位，本轮为显式选项。
后续 `--multi` 采用此策略，见[订阅时序与限制](CONTACT_AUDIT.md)。

## 计时

固定出生 0,0，预热 180 ticks，观测 300 ticks。稀疏/全量，再全量/稀疏。
每局独立进程。两对样本不足以判定小幅性能差异。[计时摘要](sparse.json)

| 指标 | 全量 | 稀疏 |
|---|---:|---:|
| 窗口内原生通知，两轮 | 1707254 / 1719473 | 0 / 0 |
| 从建世界起的队列峰值，两轮 | 57408 / 57429 | 344 / 344 |
| 平均 ms/子步 | 2.511 | 2.570 |
| 平均 TPS | 27.23 | 27.29 |
| 平均进程 CPU ms/tick | 53.65 | 55.23 |

稀疏两轮过滤前分别有 1705896、1725604 个物理接触点，窗口内没有命中标志的接触。
每轮窗口前均已发出 5676 条通知。不能把窗口的 100% 过滤率推广到加载期或其他场景。
配对耗时变化 +5.80%、-0.84%，TPS -0.61%、+1.06%，CPU +3.44%、+2.49%。
队列峰值大幅降低，但没有稳定的速度收益。窗口里 1504 个测试实体均存活。

## Lua 正控

另开两局，各给前 64 个测试实体注册计数回调，观测 90 ticks，不计入性能对照。
[正控摘要](sparse-control.json)

| 模式 | 子步 | 原生通知 | Lua 回调 |
|---|---:|---:|---:|
| 全量 | 179 | 510340 | 58531 |
| 稀疏 | 180 | 64807 | 57203 |

稀疏本局 528512 个物理接触点只生成 64807 条原生通知，过滤 87.74%。
两局不是同一接触流，不能把 Lua 计数差解释为漏报率，也不能证明完全等价。
6 局均由夹具主动结束（-9）。原生测试另覆盖仅一方、双方、过期代次、取消订阅、
恢复全量以及无通知时仍有物理响应。

## 复现

按[多世界构建说明](REPORT.md)在新目录 `builds/jolt-sparse-v1` 构建宿主。
本轮宿主 SHA256 `528d78e4beef6e40e413ad47088bd500bc2f73b3b22490eb1ee25a2ec1a78a1e`。
模块、日志和存档 SHA256 见摘要。新运行须换输出目录；去掉 `--run` 可复核旧数据。

```sh
lib=builds/jolt-sparse-v1/libdj_backend.dylib
python3.12 -B tests/jolt/tools/build_capture.py builds/full-v1 --multi-bench "$lib"
python3.12 -B tests/jolt/tools/build_capture.py builds/sparse-v1 --multi-sparse "$lib"
python3.12 -B tests/jolt/tools/multi_bench.py builds/sparse-ab-v1 \
  builds/full-v1/libbullet282_stock.so builds/sparse-v1/libbullet282_stock.so \
  --sparse --scene 1504 --run
python3.12 -B tests/jolt/tools/multi_bench.py builds/sparse-control-v1 \
  builds/full-v1/libbullet282_stock.so builds/sparse-v1/libbullet282_stock.so \
  --sparse --scene 1504 --control --run
```
