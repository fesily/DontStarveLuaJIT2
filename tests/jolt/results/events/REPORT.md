# 步末碰撞通知与压力对照

2026-12-18，macOS arm64 托管 Android 2.3.1 Mac.apk，游戏自带 Lua。宿主 Jolt v5.3.0 Release，Android 模块用同一个 stock 构建器，`-O2`。仓库 `9e65e7d8`，Bullet 子模块 `b00f8cc2`，均含未提交内容，复核以 [summary.json](summary.json) 中的产物、快照和日志哈希为准。不是 Android 真机或独立服务器。

## 结果

16 次计时均通过，开始和结束时测试实体全部存活。正控和计时窗口均由夹具主动结束进程（-9），不证明正常退出。下表耗时和 TPS 是两轮均值，括号为两轮相对同轮 Bullet 的降幅。

| 场景 | 执行器 | ms/子步 | 平均降幅（两轮） | TPS | CPU ms/tick |
|---|---|---:|---:|---:|---:|
| 1504 | Bullet | 6.946 | 基准 | 21.57 | 57.04 |
| 1504 | Jolt 1 | 3.336 | 51.97%（51.14 / 52.80） | 25.84 | 49.35 |
| 1504 | Jolt 4 | 2.366 | 65.93%（65.96 / 65.90） | 25.89 | 54.54 |
| 1504 | Jolt auto | 2.433 | 64.97%（63.76 / 66.18） | 26.00 | 54.37 |
| 1060 | Bullet | 2.518 | 基准 | 29.23 | 32.69 |
| 1060 | Jolt 1 | 1.069 | 57.54%（57.11 / 57.96） | 29.16 | 30.99 |
| 1060 | Jolt 4 | 1.044 | 58.47%（55.91 / 61.03） | 28.92 | 32.46 |
| 1060 | Jolt auto | 1.090 | 56.68%（55.63 / 57.72） | 29.32 | 31.68 |

1504 每轮 auto 都先串行 2 步，随后四线程预算 598 步；1060 每轮 300 步全部串行。1504 多线程进一步缩短物理等待，但相对 Jolt 单线程没有明显 TPS 增益，且总 CPU 更高。1060 单、四线程快慢在两轮互换，三种模式均未明显改变 TPS。建议保留 auto 和显式单线程，下一步扩大可接管范围，优先验证有网格和约束的窗口。

## 正控

1504 预热 180 ticks，另测 90 ticks。`builds/event-control-v1` 和 `builds/matrix-v2/1504-4-control` 都在第一步触发输入保护，退出 191。第二次定位到标志 8（`CF_CUSTOM_MATERIAL_CALLBACK`）。仅事件模式增加对此位的允许，不重现自定义材质效果。

`builds/matrix-v3/1504-4-control` 给前 64 个实体注册计数回调。180 子步，105 次外层调用，477,029 条原生通知，47,228 次 Lua 回调。原生入口按订阅分发，两种计数不要求相同。没有验证双方参数逐项一致、持续点寿命、删除或重入。正控不计入计时样本。

## 计时口径

每个场景独立进程依次运行 Bullet 2.82 stock、Jolt 1、4、auto，再逆序重复。1504 预热 180 ticks、测 300；1060 预热 60、测 150。每局在测量开始前仍用 Bullet。模块文件名和夹具标签均为 stock，按实际模块哈希、阶段计数、`JEVENTS` 和 `JLIVE_DONE` 区分。

主指标是原生 `step_us_total / substeps`，含零子步调用、首步建世界、扫描、求解、写回、宽相维护、位置同步和步末派发。没有逐步日志或正控订阅，保留夹具常规阶段计时和接管安全检查。`update_budget` 是执行器允许的并发数（含调用线程），不是实际占用核心数。TPS、CPU ms/tick 来自游戏夹具。每轮对同轮 Bullet 算耗时变化，再取两轮算术平均；样本不足以做显著性推断。

对照的是两条集成路径，非纯引擎比较。Jolt 使用中点和 B→A 法向，外层步后派发；Bullet 在接触刷新时派发。网格仅留作查询代理，适用范围见[接管诊断](../takeover/REPORT.md)。这两条路径可产生不同后续负载。

## 复现

从仓库根目录运行，使用新目录和新摘要文件名，准备好 `builds/fixture-v2` 的两个快照。不要与其他游戏夹具并行。

```sh
cmake -S tests/jolt -B builds/jolt-events-v1 -G Ninja -DCMAKE_BUILD_TYPE=Release -DDJ_ADAPTER_TESTS=ON
cmake --build builds/jolt-events-v1 -j 8
root=builds/matrix-v3
lib=builds/jolt-events-v1/libdj_backend.dylib
python3.12 -B tests/android/build_bullet282_full.py --profile stock --output "$root/stock" --jobs 8
python3.12 -B tests/jolt/tools/build_capture.py "$root/1" --events-1 "$lib"
python3.12 -B tests/jolt/tools/build_capture.py "$root/4" --events-4 "$lib"
python3.12 -B tests/jolt/tools/build_capture.py "$root/auto" --events-auto "$lib"
python3.12 -B tests/jolt/tools/event_matrix.py "$root" --control
python3.12 -B tests/jolt/tools/event_matrix.py "$root"
python3.12 -B tests/jolt/tools/summarize_events.py "$root" "$lib" "$root/summary.json"
```
