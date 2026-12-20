# 多世界接管压力复测

2026-12-18，Apple M4，macOS arm64 托管 Android 2.3.1 Mac.apk，游戏自带 Lua。
仓库 `9e65e7d8`、Bullet 子模块 `b00f8cc2`，均含本地改动。
当前对比的是两条游戏内集成路径，不是纯求解器、Android 真机或独立服务器跑分。

## 结果

8 局均通过，开始、预热后及结束时测试实体全部存活。数值为两局均值，
百分比为同轮 Jolt 相对 Bullet 的变化取中位数。每档仅两对，不做显著性推断。

| 实体 | ms/子步 Bullet → Jolt | 耗时变化 | TPS Bullet → Jolt | TPS 变化 | CPU ms/tick Bullet → Jolt |
|---|---:|---:|---:|---:|---:|
| 1504 | 6.898 → 2.510 | -63.61% | 21.75 → 27.37 | +25.81% | 56.73 → 53.40 |
| 1060 | 2.487 → 1.088 | -56.24% | 29.32 → 29.36 | +0.14% | 32.50 → 30.29 |

1504 两对 TPS 分别提升 25.67%、25.95%，300 ticks 平均用时 13.79 → 10.98 秒。
每局超过 100 ms 的帧由 7 降到 3，但 Jolt 仍有 247、262 ms 的长帧。
1060 两对 TPS 分别变化 +0.38%、-0.10%，没有稳定提升。
进程 CPU ms/tick 两档分别降低 5.85%、6.75%，不能将物理墙钟降幅当作 CPU 节省。
四局 Jolt 被测世界截至快照的队列峰值依次为 57403、57409、40863、31010，
均未触及旧阈值。所有进程均由夹具主动结束（-9），不证明正常退出或长时稳定性。

## 口径

每档使用同一存档快照、固定出生点、独立进程，串行 Jolt/Bullet、Bullet/Jolt。
1504 预热 180、观测 300 ticks；1060 预热 60、观测 150 ticks。
多世界版从加载期即接管，每个世界独立推进，不参与游戏 RPC。
夹具只计量其中一个世界的物理调用；不按构造编号推测角色，也不把三个世界的步数相加。
`step_us_total / substeps` 包括零子步调用的成本。`--multi-bench` 从查找世界前
计时到完成派发后，包含扫描、求解、写回、查询代理维护和通知，不含加载及预热。
关闭逐步船和地形日志，保留运行时检查。不同求解器会改变后续工作量。

## 队列

旧 `--multi-events` 在 `builds/multi-perf-1504-events-v1/logs/stock-round0.log`
记录 `JCTX 3 JTAKE_ERROR 64 queue`，失败不计时。临时固定 262144 条的 v2
只跑了一对 1504，6.998 → 2.880 ms/子步、22.06 → 27.09 TPS，不与 v3 合并。

v3 所有事件模式按世界懒分配，容量从 256 起翻倍；每个子步在释放宿主输出前
复制通知，外层步末顺序派发。快照不释放缓存，最终结束时释放。数量或字节数
溢出、内存不足仍会明确中止，不静默丢弃。宿主的物体对、接触约束容量没有改变。
`jolt_guest_queue` 使用真实适配器和 Bullet 回调入口，跨批累计 262145 条，
销毁输入后再逐条校验对象、位置、法向和顺序，检查快照保留与最终释放。
这不是游戏中实际发生了同样大的峰值。

## 复现

使用[生命周期报告](REPORT.md)的 Release 宿主和已有 stock 模块，在仓库根目录运行。
使用新的模块目录、输出目录和摘要路径；去掉 `--run` 可只复核已有输出。

```sh
python3.12 -B tests/jolt/tools/build_capture.py builds/multi-perf-mod-v3 \
  --multi-bench builds/jolt-multi-v1/libdj_backend.dylib
python3.12 -B tests/jolt/tools/multi_bench.py builds/multi-ab-v3 \
  builds/matrix-v3/stock/libbullet282_stock.so builds/multi-perf-mod-v3/libbullet282_stock.so \
  --run --summary tests/jolt/results/multi/summary.json
```

宿主 SHA256 `e23a1a53bb968cc2ec61dd004fcea14bd9209674c7a11589cfc1817358cb2c28`。
模块、快照、日志哈希及原始指标见 [summary.json](summary.json)。
原始目录 `builds/multi-ab-v3/<场景>-<执行器>-<轮号>/`。
两边夹具均使用 stock 标签，按模块路径、哈希、映射日志和计数区分。
按 `JWORLD_WINDOW` 所属实例对累计计数做差，核对 `JWINDOW_END`、`JEVENTS`、
`JLIVE_DONE` 和夹具步数。通知数是原生派发数，不是 Lua 订阅回调数。
