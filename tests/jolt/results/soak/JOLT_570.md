# Jolt 5.7.0：真实游戏速度越界与 C100 回放

2026-12-20，macOS 托管 Android DST 2.3.1，工作区 HEAD `85b7e29` 加未提交的
`3rd/jolt_adapter` 和 `tests/jolt`。Jolt `cf16769bb0ede9c45d57d06068ff0689e9702f5c`。
1504 实体，种子 123456，预热 180 ticks，LuaJIT 2.1.ROLLING，JIT 关闭。

## 诊断局

沿用[历史异常录制](FLIGHT_RUN.md)的场景，不开 `--awake-rocks`。录制不计入性能对照。

```sh
ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py builds/j57-soak-flight1 \
  --android-root builds/jolt-wall-template-v1/android --measurement-only --protect-player \
  --ticks 18000 --span 3000 --timeout 1800 --module builds/j57-flight-guest/libbullet282_stock.so \
  --flight-host builds/j57-flight/libdj_backend.dylib
```

`builds/j57-soak-flight1/game.log:21100`：第二窗，最后心跳累计 4500 ticks。
世界序号 3，epoch 9998，句柄 `556:1`，质量 50，步前速度约 4.79，未提交额外力。
与 `903:1`、`1110:1` 的法向冲量分别从 310.21、558.11 升至 351198.59、343025.97。
限速前速度 1495.91，限速后 500，超过适配层 200 的边界，触发 `JTAKE_ERROR 9998 bounds`。
游戏退出 191，宿主映射已核实，输入未改变。不是关机超时。

| 文件 | SHA-256 |
|---|---|
| 诊断宿主 | `3a2925c5e156a4af7bccffd5040e606886c040bd18e6f17a48e3d83b3004d5cf` |
| 诊断模块 | `82311b625ceeebf64f18dcd0e79f35312f99397f41b8af412585e600856dea25` |
| `flight-3.gz` 与 `replay-1.gz` | `07b9ed8d7f7eca231b67573bd0bb30f4449fdb9e2af8fc92b9f2672796b6f54e` |

## 同输入回放

```sh
run=builds/j57-soak-flight1
exe=builds/j57-flight/dj_replay
DJ_FLIGHT_PREFIX="$PWD/$run/replay" "$exe" "$run/flight-3.gz"
cmp "$run/flight-3.gz" "$run/replay-1.gz"
"$exe" "$run/flight-3.gz" --trial 9998 baseline 556 1
"$exe" "$run/flight-3.gz" --trial 9998 C 556 1
"$exe" "$run/flight-3.gz" --trial 1 C 556 1
```

| 策略 | 首次输出差异 | 9998 目标速度 | 9998 目标法向冲量之和 | 统计范围内越界帧 |
|---|---:|---:|---:|---:|
| 原版 | 无 | 500.000 | 694257.903 | 1 |
| 仅末步 C100 | 9998 | 3.926 | 285.119 | 0 |
| 从第一步 C100 | 122 | 2.777 | 1128.561 | 0 |

原版逐步校验一致，触发流逐字节相同。仅末步 C100 改变了 2178 个点中的 44 个，
但目标自身 3 个点均未改变。干预其他接触即可消除本次越界，尚不能确定具体传播路径。
全程 C100 修改 47322 / 23981922 个点，最高输出速度 34.37。回放固定了游戏输入，
不能代表反馈到游戏后的长期行为；5.7 的共享摩擦处理见[适配层说明](../../../../3rd/jolt_adapter/README.md)。

## 公开接口局部恢复实验

同一条录制，`dj_replay` 仅在 `DJ_FLIGHT` 构建中提供。前五项从 9998 开始，
后两项从 9900 开始。命令格式为 `dj_replay flight-3.gz --trial 起始步 策略 556 1`。

| 策略 | 操作 | 9998 最终目标速度 |
|---|---|---:|
| `F` | 内部对照，仅清目标的 3 个接触点 | 500.000 |
| `filter-control` | 保存并恢复全部接触，不过滤 | 500.000 |
| `filter-target` | 去掉目标的 4 条缓存对记录 | 500.000 |
| `invalidate-ring` | 对目标与直接动态邻居调用 `InvalidateContactCache` | 500.000 |
| `filter-ring` | 去掉上述两个刚体涉及的 10 条缓存对记录 | 9.253 |
| `retry-control` | 速度越界后恢复全世界，原样再算一次 | 500.000 |
| `retry-ring` | 速度越界后恢复全世界，过滤邻域再算一次 | 9.253 |

在 5.7.0 `PhysicsSystem.cpp:1098` 中，缓存失效标志跳过的是刚体对快速路径。
重新检测仍可在 `ContactConstraintManager.cpp:1166` 查找旧流形，调用
`OnContactPersisted` 后才在 `:1272` 按局部位置匹配并继承历史冲量。
`ContactSettings` 不公开逐点历史冲量或继承比例，不能直接表达 C100。

`retry-ring` 在应用命令后、Update 前用 `SaveState` 保存完整快照。第一次解算后，
以公开线速度检测第一个速度不小于 200 的动态刚体，不用命令行指定的目标作决策。
恢复快照后用 `WereBodiesInContact` 选上一子步的直接动态邻居，保存
`EStateRecorderState::Contacts` 时用 `StateRecorderFilter::ShouldSaveContact`
排除涉及这些刚体的缓存对，再恢复接触。丢弃首次事件及探针记录，整世界仅重算一次。
缓存对可能不含实际接触点；过滤会丢弃整个流形，可能使持续接触变为新增。

首次输出差异为 9998，重算后该步全世界最高速度为 15.175。另将同一回放器及
适配层对象文件直接链接到 `DJ_FLIGHT=OFF`、`DJ_WARM_CLEAR100=OFF` 的原版
5.7.0 `libJolt.a`，从 9998 开始复测 `retry-control` 和 `retry-ring`，
分别仍为 500 和 9.253。无探针版本只能比较输出，不能解读其冲量或限速前计数。

这是单次故障恢复证据，不是逐点 C100 等价实现。每个受保护子步需要完整快照和
速度检查，异常时还需遍历接触缓存及重算整个世界。仅用于单子步离线实验，
没有测量运行时开销，也没有验证多处同时越界或后续游戏反馈；默认运行版未开启。

## 运行版长测

顺序 B1、C1、A1、A2、C2、B2。各局新进程，保守版 `build_runtime.py`，
不开优化、不录制、不启用阶段计时。相同快照、游戏 ELF 和测量脚本。以
`builds/j57-soak-<局号>/summary.json` 的首窗开始到末窗结束外部墙钟为分母，
测量整个游戏而非单独的物理耗时。每局 6 × 3000 ticks。复现示例：

```sh
ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py builds/j57-soak-C1 \
  --android-root builds/jolt-wall-template-v1/android --measurement-only --protect-player \
  --ticks 18000 --span 3000 --timeout 1800 --external-wall --awake-rocks \
  --module builds/j57-wall-C/libbullet282_stock.so --host builds/j57-c100/libdj_backend.dylib
```

| 组 | 宿主目录 | 第 1 局秒 / TPS | 第 2 局秒 / TPS | 总 ticks / 总秒 |
|---|---|---:|---:|---:|
| A 5.3.0 C100 | j53-test | 699.986 / 25.715 | 728.375 / 24.713 | 25.204 |
| B 5.7.0 原版 | j57-test | bounds 中止 | 700.256 / 25.705 | 不合并 |
| C 5.7.0 C100 | j57-c100 | 699.680 / 25.726 | 778.334 / 23.126 | 24.357 |

C/A 逐轮 +0.044%、-6.419%，合并 -3.359%。每组仅两局，第二轮两版均减速，
无法将差异单独归因于求解器。四局均 `validated_measurement=true`、`anomalies=[]`，
原始 `validated_windows=false`，缺失仅为正常消失的 156 只蝴蝶。四局均在测量完成后
请求关机超时，由控制器终止，游戏退出 -9、驱动退出 1，未验证正常析构。

B 为 5.7.0 原版（`j57-test`）。B1 在第一窗最后心跳 300 ticks 后，
`game.log:20564` 出现 `JCTX 3 JTAKE_ERROR 1348 bounds`，退出 191。运行版不记录
越界字段，不能仅据此确定与诊断局完全同因。未完成的测量不参与 TPS 计算。
B2 完成全部窗口，测量有效，仅蝴蝶缺失，关机超时退出 -9。不能用唯一成功局估算
C100 的成本。六局均验证宿主映射及输入未变。当前证据支持保留 C100 选项，
不支持仅靠升级移除保护，也不足以证明 C100 能消除所有异常。

| 组 | 宿主 SHA-256 | 游戏模块 SHA-256 |
|---|---|---|
| A | `421adfc3982f20c9528506d5e9b37c2402bfecb6a2cd2fac887fff57952636b3` | `1ad8e914bb50c1efe04a6d050e41548a452de1fc0fd783b0f9c94af6745faed6` |
| B | `b460cf8e7fa2c50f20496ac2fe23b715b68aaecea785ad3aa1b27d3423f4a2e4` | `201bc49be6bf946143d19d46863c7b78ec25f4fc7be46fefc438cae878a2c5ee` |
| C | `405a0b6f73f8c40c6d83e75cecd315f29610ac9c4112df64d629571ad7f1751f` | `f1d0b37dafe296e9f4bb2d23785b25647cab945bc59d9acd39c1bf9606b810d9` |

## 标准补丁回归（2026-12-21）

使用同一份 `flight-3.gz` 做 9998 步离线回放。Flight 基线校验全部匹配，
最后一步 `556:1` 限速前 1495.906，限速后 500。仅末步启用 C 时，
2178 个接触点中清除 44 个，目标速度 3.926。

全程启用保护时，将同一回放器及后端对象分别链接至仅应用
[0001](../../../../3rd/jolt_adapter/patches/5.7.0/0001-contact-warm-start-guard.patch)
的 Jolt 静态库和叠加 `0002` 的 Flight 库，使用 `--trial 1 C 556 1`。
两次输出的 `epoch`、目标 `speed`（六位小数）和 `hit` 序列一致；
相对录制首次差异均在第 122 步，全场最高速度均为 34.370507，零限速后越界。
仅 Flight 有限速前探针，记录到零次越界。未比较所有刚体的逐位状态，未重跑游戏。
