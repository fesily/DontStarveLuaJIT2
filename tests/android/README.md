# DST Android 2.3.1 测试工具

**[Bullet 独立 A/B 夹具](bullet/README.md)** 包含构建器、运行器、原生模块、诊断补丁、离线测试和历史实验记录。不需要构建主项目、Jolt 或 LuaJIT。

从仓库根目录运行：

```sh
python3 -B tests/android/bullet/test_fixture.py
python3 -B tests/android/bullet/build.py --help
python3 -B tests/android/bullet/run.py --help
```

本目录保留共享的 Mac.apk 启动和世界准备工具：

| 文件 | 用途 |
|---|---|
| `enter_game.py`、`fixture_console.cc` | 构建控制台预加载模块，启动游戏，发送脚本 |
| `fixture.lua` | 创建托管世界，进入游戏并关闭弹窗 |
| `world_snapshot.lua`、`scene_origin.lua` | 捕获与回放世界，确定压力场景出生区 |

旧命令 `tests/android/build_bullet282_full.py`、`tests/android/stress_ab.py` 和 `tests/android/test_stress_ab.py` 仍可用。前两个入口也保留供现有工具导入的 Python 模块接口。Jolt 的构建、运行和测试见 [tests/jolt](../jolt/README.md)。

## 30 FPS 自适应 GC 实验

仅限当前 SHA 校验通过的 Android 2.3.1 arm64 游戏和 Mac.apk。沿用已有的
SDK Loader、世界快照和预热模板。串行运行，每次指定新目录；原生基线去掉
`--adaptive-gc`，保留 `--frame-trace`。`builtin` 是 APK 内置 Bullet，
`stock` 则加载重编译的替换模块。

`soak.py` 的 1504 测量默认在主模拟端先开启玩家无敌，再以玩家位置为圆心。
若出生区不能容纳完整陆地场景，先验证 `(0,0)` 周围可通行并把玩家传送到
该中心，再生成实体。`summary.json` 中的 `player_spawn`、`player_at_scene`、
`scene_center` 分别记录原位置、生成时玩家位置与压测中心。初始实体仍沿用
共享脚本的强制唤醒；后续炮弹默认由游戏管理，不需要 `--awake-rocks`。
`--life-probe` 的 `near` 以压测中心为基准。复现旧的远场长测时显式使用
`--legacy-origin --protect-player`；`--runtime-smoke` 仍使用旧固定坐标。
近场包含玩家周围的模拟与渲染，不能把旧远场 TPS 直接用作性能基线。

```sh
ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py builds/gc-trial \
  --arm builtin --adaptive-gc --frame-trace --android-root builds/jolt-wall-template-v1/android \
  --measurement-only --protect-player --external-wall --ticks 1800 --span 1800 --timeout 300
```

`FIXTURE_ADAPTIVE_GC` 默认关闭。实验夹具记录 `cGame::Update` 入口的单调时间，
仅拦截 `IncrementalGarbageCollect` 内两个 `lua_gc` 返回点：
`0x7808a4` 把自动 Full GC 转为增量请求，`0x780930` 执行当帧剩余任务或告知
引擎停止循环，不重复消费预算。其他调用透传，包括脚本主动回收和退出。
同一进程跟踪最多 16 个游戏实例地址，未匹配的上下文透传。

算法参考 `3rd/luajit/src/lj_gc.c` 的 `lj_gc_step_timelimit`。APK 的内置 VM
不支持定制的 `GCSTEP2`，因此在外层执行 `STEP` 并检查截止时间。相对最近一次
观测到的增量周期结束时的堆大小，增长 0 到 128 MiB 对应剩余时间的 50% 到 80%，
已超时则用 1 到 4 ms 保底。自动 Full GC 请求对应 50 到 300 MiB 的累计 STEP
参数，按 32 KiB 拆分，重复请求取较大值，完成周期后清零；这不是实际释放量。
周期结束后堆增长不足 1 MiB 时不主动开启下一轮。单个 VM 步骤无法抢占，
预算是软上限。计时不包括 Update 之前的工作，也无法预知后续渲染开销。

`game.log` 内 `GC_SLICE` 记录重定向、周期完成或超预算超过 5 ms 的切片。
`GC_BATCH` 每 120 个活跃切片按实例汇总，`late` 为进入 GC 前已超时的次数，
`cycles` 只统计显式 STEP 返回完成的次数。不要把跨预热边界的整批计入稳态。
`summary.json` 的 `guest_swap` 仅统计完整落入测量窗的已输出帧间隔，检查
`covered_s` 和 `samples`。`external_wall_tps` 是逻辑 tick 吞吐，不是呈现 FPS。
