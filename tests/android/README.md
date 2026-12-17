# DST Android 2.3.1 压力测试与 Bullet A/B 夹具

在 macOS 上通过 `macapk-runtime` 启动 DST 2.3.1 APK，使用引擎控制台加载夹具脚本，在托管世界中执行 `tests/performance` 的压力场景。夹具不安装仓库内的 Mod 或 LuaJIT。这里测量的是 Mac.apk 上托管游戏进程的模拟速率和物理耗时，不是独立服务器或 Android 实机性能。

## 前置条件

- macOS，已构建并可使用 `~/mac.apk/runtime/build/bin/macapk-runtime`
- DST 2.3.1 APK，默认路径 `~/Downloads/dont-starve-together-mod_2.3.1-an1.com1.apk`
- Android root 缓存已预热，默认路径 `~/Library/Application Support/MacApk/com.playdigious.dst/android`
- `clang++` 支持 `aarch64-linux-android21`，并有 `ld.lld`
- `3rd/bullet282` 已检出 `fesily/bullet2` 的 `bullet-2.82-parallel`；也可以给构建脚本传 `--source`。两组应使用同一份源码。
- 需要支持 `cp -cR` 的 APFS 卷，临时目录与 Android 缓存位于同一卷。每次启动克隆一次缓存，不直接写入原始游戏目录。
- 运行测试时设置 `ORCA_BACKGROUND_LAUNCH=1`，避免抢焦点

路径可通过 `enter_game.py` / `stress_ab.py` 的参数覆盖。

## 文件

| 文件 | 作用 |
|---|---|
| `enter_game.py` | 启动 Mac.apk 里的 DST，编译并预加载控制台夹具，发送控制台脚本 |
| `fixture.lua` | 主机创建、固定种子世界生成、进入游戏和关闭弹窗的 Lua 自动化 |
| `world_snapshot.lua` | 捕获或回放托管世界第一次序列化的完整数据 |
| `scene_origin.lua` | 检查指定出生区是否可通行，或确定性搜索可通行区域 |
| `fixture_console.cc` | Android arm64 预加载库：只让 Client0 读取 stdin，并固定世界生成种子 |
| `stress_ab.py` | Android 版压力 A/B 入口；复用 `tests/performance/stress_scenes.py` |
| `build_bullet282_full.py` | 构建 Bullet 2.82 全量替换模块，支持 `stock` / `parallel` |
| `bullet_full_replace.cc` | 全量替换 ELF 的 PLT/GOT、数据重定位和 vtable，并输出阶段计时 |
| `bullet282_module.cc` | 轻量 `predictUnconstraintMotion` 并行模块，旧默认 treatment |
| `bullet_parallel_for.cc` | 并行模块的 Android pthread 版 `btParallelFor282` |

## 构建

```bash
# stock：未启用并行阶段的 Bullet 2.82 全量替换模块
python3 tests/android/build_bullet282_full.py \
  --profile stock --output builds/android-bullet282-stock --jobs 8

# parallel：启用 predict / collision / islands / integrate 四阶段
python3 tests/android/build_bullet282_full.py \
  --profile parallel --output builds/android-bullet282-parallel --jobs 8
```

产物：

- `builds/android-bullet282-stock/libbullet282_stock.so`
- `builds/android-bullet282-parallel/libbullet282_parallel.so`

## 运行 A/B

先做 A/A。未指定 `--snapshot` 时，先在单独的未替换进程捕获世界，保存为输出目录下的 `world.snapshot`。随后每个进程仍会走世界生成流程，但在实例化前改用同一份序列化世界。必须看到 `DS_WORLD_REPLAYED`，并且进游戏后的会话 ID、种子和出生坐标必须匹配。只使用可信的本地快照，快照和游戏缓存不提交到 Git。

```bash
ORCA_BACKGROUND_LAUNCH=1 python3 tests/android/stress_ab.py \
  --arms stock,stock_repeat \
  --stock-module builds/android-bullet282-stock/libbullet282_stock.so \
  --scene 1504 --warmup 10 --window 15 --output builds/android-aa-v2

ORCA_BACKGROUND_LAUNCH=1 python3 tests/android/stress_ab.py \
  --arms stock,bullet282 \
  --stock-module builds/android-bullet282-stock/libbullet282_stock.so \
  --bullet-module builds/android-bullet282-parallel/libbullet282_parallel.so \
  --scene 1504 --snapshot builds/android-aa-v2/world.snapshot \
  --rounds 2 --warmup 10 --window 15 \
  --output builds/android-ab-v2
```

常用参数：

- `--arms baseline,stock,bullet282`：baseline 不预加载 Bullet 模块；stock 使用 stock 替换模块；bullet282 使用 `--bullet-module` 指定的模块
- `--scene 1060|1504`：压力场景
- `--seed 123456`：固定世界生成种子
- `--fixed-spawn X,Z`：要求该坐标附近的采样网格可通行，否则失败；默认从原点向外确定性搜索
- `--rounds --warmup --window`：轮次、预热时间和测量窗口
- `--ticks N`：用游戏任务在指定模拟 tick 后结束，取代 `--window`；`progress_ticks` 独立校验实际进度。`tick_delta` 仍沿用公共脚本的首末帧差，不等于整个窗口的 tick 数。
- `--bullet-module PATH`：显式传入时要求新版 `parallel` 全量模块。不传时使用 `bullet282_module.cc` 的轻量并行 predict 模块，只有区间近似值，不报告窗口最大值。

每次使用新的空 `--output` 目录：

- `android_stress_results.json`
- `android_stress_results.csv`
- `logs/<arm>-round<N>.log`

## 结果判读

日志和 JSON 中关注：

- `server_tps`、`cpu_ms_per_tick`
- `step_us_mean` 是每次外层 `stepSimulation` 的耗时。`step_us_per_substep` 是整个外层累计耗时除以实际子步数，包含外层及采样开销。各阶段的 `*_us_mean` 分别除以该阶段的调用数。
- `predict_bodies_mean`、`active_mean`、`manifolds_mean` 是窗口内均值。`world_*` 是最后一次碰撞后的快照，不用于归一化。
- `*_submissions`、`*_tasks` 是该阶段向线程池成功提交的次数和工作项数。`solve` 包含独立岛求解，`islands` 只指岛构建。编译开关不等于实际并行。

日志标记：

- `[bullet-full-replace] installed profile=...`：另需 world vtable、step、predict 命中凭据以及完整窗口数据。
- `[bullet282-metrics]`：新版全量模块由 Lua 在窗口开始清零、结束时输出一次。检查五个阶段调用数、实际任务、单一世界和 Lua/native 时长差（不超过 50 ms）。
- `DS_PERF_CHECK_INIT/START/END`：生成后必须完整，预热后和结束时至少保留 99%。同轮存活数、刚体、活跃体、流形及战斗数分别检查；超限整轮排除，保留错误与日志。详见 `validate_pair()`。

## 已知结果与注意

- 旧 `1504c` 批次虽然固定了种子和坐标，但是地图、存活数及子步数不匹配，不能用于推断等负载性能。
- 2026-12-17，Bullet `b00f8cc2`，快照 SHA-256 `ae1bbb29f98477b9591efef2755ae344a73341a795ece2cedd449a1f684070e5`，1504 场景，原点，10 s 预热、15 s 窗口。`builds/fixture-v2/aa` 两个 stock 进程 TPS 21.35 / 21.55。`builds/fixture-v2/ab` 两轮交错配对，TPS 变化 -0.71%，每子步耗时 +2.00%。预测、岛求解分别提交了 1,322 次，碰撞、积分均为 0。仅为该快照下的小样本，不代表其他场景。
- 少数启动会出现 `timed out waiting for the frontend` 且日志没有引擎启动信息；这是 Mac.apk 启动瞬时失败，重试同一命令即可。
- 运行离线检查：`python3 tests/android/test_stress_ab.py`。跨平台测试的可用性取决于本机编译工具。
