# DST Android 2.3.1 压力测试与 Bullet A/B 夹具

在 macOS 上通过 `macapk-runtime` 启动 DST 2.3.1 APK，使用引擎控制台加载夹具脚本，在托管世界中执行 `tests/performance` 的压力场景。夹具不安装仓库内的 Mod 或 LuaJIT。这里测量的是 Mac.apk 上托管游戏进程的模拟速率和物理耗时，不是独立服务器或 Android 实机性能。

## 前置条件

- macOS，已构建并可使用 `~/mac.apk/runtime/build/bin/macapk-runtime`
- DST 2.3.1 APK，默认路径 `~/Downloads/dont-starve-together-mod_2.3.1-an1.com1.apk`
- Android root 缓存已预热，默认路径 `~/Library/Application Support/MacApk/com.playdigious.dst/android`
- `clang++` 支持 `aarch64-linux-android21`，并有 `ld.lld`
- `sdk-android` 已生成 Android 契约到 `builds/sdk-android/android-contracts`，并已构建 Guest Loader 到 `builds/sdk-android-guest/libdst_sdk_android_loader.so`（见 `sdk-android/README.md`）
- `3rd/bullet282` 已检出 `fesily/bullet2` 的 `bullet-2.82-parallel`；也可以给构建脚本传 `--source`。两组应使用同一份源码。
- 需要支持 `cp -cR` 的 APFS 卷，临时目录与 Android 缓存位于同一卷。每次启动克隆一次缓存，不直接写入原始游戏目录。
- 运行测试时设置 `ORCA_BACKGROUND_LAUNCH=1`，避免抢焦点

路径可通过 `../enter_game.py` / `run.py` 的参数覆盖。所有命令从仓库根目录运行，不需要配置主项目或安装 Jolt。

## 快速开始

```bash
git submodule update --init 3rd/bullet282
python3 -B tests/android/bullet/test_fixture.py

# 首次运行自动构建两个替换模块并捕获一次世界，三个测试组都回放它。
ORCA_BACKGROUND_LAUNCH=1 python3 -B tests/android/bullet/run.py \
  --build-modules --arms baseline,stock,pair_cache \
  --scene 1504 --warmup-ticks 180 --ticks 300 --rounds 2 \
  --output builds/bullet-ab-1504
```

`baseline` 是游戏自带物理，`stock` 是未启用优化的全量替换，`pair_cache` 是串行优化。第一组为比较基准；`baseline` 没有原生 Bullet 分段计时，仍可比较 TPS、CPU 和墙钟。复测可指定 `--snapshot builds/bullet-ab-1504/world.snapshot` 和新的 `--output`。

`--build-modules` 在启动任何游戏前将各组模块构建到输出目录的 `modules/<profile>/`，`stock_repeat` 复用 `stock`，`bullet282` 对应 `parallel`。诊断开关随构建传递。不要同时指定模块路径或设置 `DST_ANDROID_BULLET_MODULE`、`DST_ANDROID_STOCK_MODULE`。下面的分步命令适合重复使用同一份 ELF 或传入自定义源码。

## 文件

| 文件 | 作用 |
|---|---|
| [共享启动工具](../README.md) | 控制台、创建世界、快照回放和出生区选择 |
| `test_fixture.py` | 离线校验模块选择、测量、配对、原生实现和补丁 |
| `run.py` | Android 版压力 A/B 入口；复用 `tests/performance/stress_scenes.py` |
| `build.py` | 构建全量替换模块，支持 `stock`、`parallel`、`single_child`、`compound_leaf`、`pair_cache`、`neon_capsule`、`combined`、`dst_direct`、`dst_motion` |
| `bullet_dst_batch.h` / `test_dst_batch.cc` | DST 同线程位置队列适配与独立主机差分、重入、并发隔离和压力测试；目标全局、vtable 与函数地址由 SDK 绑定，函数代码签名由 SDK `sig()` 在加载时校验 |
| `bullet_full_replace.cc` | 由 `AndroidHook` 遍历 `libDontStarve.so` 的 dynsym、虚表、PLT/GOT 和数据重定位完成全量替换，并输出阶段计时；SDK 模块由 loader 绑定世界虚表、console 虚表和全局符号，并用生成头提供自身 Bullet 符号 |
| `bullet282_module.cc` | 轻量 `predictUnconstraintMotion` 并行 SDK 模块：通过 `sdk-android/declarations/bullet.bro` 与 `bindings/android64/bullet.bro` 导入 `btRigidBody` 方法、`btDiscreteDynamicsWorld` vtable 和布局字段；旧默认 treatment |
| `bullet_parallel_for.cc` | 并行模块的 Android pthread 版 `btParallelFor282` |

## 构建

```bash
# stock：未启用并行阶段的 Bullet 2.82 全量替换模块
python3 tests/android/bullet/build.py \
  --profile stock --output builds/android-bullet282-stock --jobs 8

# parallel：启用 predict / collision / islands / integrate 四阶段
python3 tests/android/bullet/build.py \
  --profile parallel --output builds/android-bullet282-parallel --jobs 8
```

产物：

- `builds/android-bullet282-stock/libbullet282_stock.so`
- `builds/android-bullet282-parallel/libbullet282_parallel.so`

## 运行 A/B

先做 A/A。未指定 `--snapshot` 时，先在单独的未替换进程捕获世界，保存为输出目录下的 `world.snapshot`。随后每个进程仍会走世界生成流程，但在实例化前改用同一份序列化世界。必须看到 `DS_WORLD_REPLAYED`，并且进游戏后的会话 ID、种子和出生坐标必须匹配。只使用可信的本地快照，快照和游戏缓存不提交到 Git。

```bash
ORCA_BACKGROUND_LAUNCH=1 python3 tests/android/bullet/run.py \
  --arms stock,stock_repeat \
  --stock-module builds/android-bullet282-stock/libbullet282_stock.so \
  --scene 1504 --warmup 10 --window 15 --output builds/android-aa-v2

ORCA_BACKGROUND_LAUNCH=1 python3 tests/android/bullet/run.py \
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
- `--warmup-ticks N`：配合 `--ticks`，从实体生成完成起按模拟 tick 预热，与 `--warmup` 互斥。用于活跃刚体数快速变化的短场景；启动与结束时分别检查 `DS_WARMUP_TICKS` 和 `DS_WINDOW_TICKS`。
- `--ticks N`：用游戏任务在指定模拟 tick 后结束，取代 `--window`；`progress_ticks` 独立校验实际进度。`tick_delta` 仍沿用公共脚本的首末帧差，不等于整个窗口的 tick 数。
- `--bullet-module PATH`：显式传入时要求新版 `parallel` 全量模块。未指定路径且未设置 `--build-modules` 时，`bullet282` 使用 `bullet282_module.cc` 的轻量并行 predict 模块，只有区间近似值，不报告窗口最大值。

每次使用新的空 `--output` 目录：

- `android_stress_results.json`
- `android_stress_results.csv`
- `logs/<arm>-round<N>.log`

## 结果判读

日志和 JSON 中关注：

- `server_tps` 按游戏 dt 计算，`ticks_per_s` 按墙钟计算。`cpu_ms_per_tick` 和 `cpu_ms_per_update` 分别将窗口的 `os.clock()` 增量分摊到模拟 tick 和 WallUpdate，均不是逐帧主线程 CPU 采样。`wall_p95_ms` 和 `wall_p99_ms` 是帧间隔分位数。
- `step_us_mean` 是每次外层 `stepSimulation` 的耗时。`step_us_per_substep` 是整个外层累计耗时除以实际子步数，包含外层及采样开销。各阶段的 `*_us_mean` 分别除以该阶段的调用数。
- `predict_bodies_mean`、`active_mean`、`manifolds_mean` 是窗口内均值。`world_*` 是最后一次碰撞后的快照，不用于归一化。
- `*_submissions`、`*_tasks` 是该阶段向线程池成功提交的次数和工作项数。`solve` 包含独立岛求解，`islands` 只指岛构建。编译开关不等于实际并行。

日志标记：

- `[bullet-full-replace] installed profile=...`：另需 world vtable、step、predict 命中凭据以及完整窗口数据。
- `[bullet282-metrics]`：新版全量模块由 Lua 在窗口开始清零、结束时输出一次。检查五个阶段调用数、实际任务、单一世界和 Lua/native 时长差（不超过 50 ms）。
- `DS_PERF_CHECK_INIT/START/END`：生成后必须完整，预热后和结束时至少保留 99%。同轮存活数、刚体、活跃体、流形及战斗数分别检查；超限整轮排除，保留错误与日志。详见 `validate_pair()`。

## 碰撞诊断

`--collision-diagnostics` 仅用于归因。构建时向输出目录复制 4 个 Bullet 翻译单元，并对副本应用 `collision_diag.patch`。不会改动子模块。两个模块和 runner 必须同时启用，且使用单独的输出目录。

```bash
python3 tests/android/bullet/build.py --profile stock \
  --collision-diagnostics --output builds/diag-stock
python3 tests/android/bullet/build.py --profile parallel \
  --collision-diagnostics --output builds/diag-parallel
ORCA_BACKGROUND_LAUNCH=1 python3 tests/android/bullet/run.py \
  --collision-diagnostics --arms stock,bullet282 \
  --stock-module builds/diag-stock/libbullet282_stock_diag.so \
  --bullet-module builds/diag-parallel/libbullet282_parallel_diag.so \
  --snapshot builds/android-aa-v2/world.snapshot --scene 1504 \
  --warmup 10 --ticks 300 --output builds/diag-1504
```

- `aabb_us_mean`、`overlap_us_mean`、`dispatch_us_mean`：每次离散碰撞的包围盒更新、重叠对维护、窄相分发。DBVT 的即时更新也会在 AABB 阶段发生。`pairs_mean` 是分发入口的重叠对数，不是接触点数。
- `diag_steps` 必须等于 `collision_calls`。每次分发只计第一个阻止并行的条件，或 `no_run`（未找到足够长的连续段）、`scheduled`（进入任务调度），stock 单独计数。全部字段见 `run.py` 的 `DISPATCH_OUTCOMES`。`diag_processed` 表示普通 processed 回调阻断，不是 Lua 调用次数。更晚的门槛没有被检查时，计数为零不代表已通过。
- `diag_longest` 为实际扫描到的最长连续合格段。`diag_uncached` 至 `diag_duplicate` 是资格检查失败次数，前瞻可能重复检查同一对。`diag_short_pairs` 为短段内对数，`diag_tail` 为余量不足的串行对数。`diag_runs` 必须等于 `collision_submissions + diag_busy`。
- 第 1 个子步起每 17 步详细抽样一次，`sample_dispatch_us_mean` 与 `plain_dispatch_us_mean` 分别统计抽样和非抽样子步。形状直方图只覆盖整次退回串行遍历的 `processOverlap`，其中 `capsules` 指双方均为单叶 Compound 胶囊，`compounds` 指其他涉及 Compound 的组合，`primitive` 为其余双凸体。`diag_new_pairs` 表示尚无缓存算法的对。
- `diag_callback_ns` 为抽样时在这些对内执行 processed 回调的耗时，嵌套于形状组与窄相总时间，不可相加。计时调用本身有成本，不能把抽样时间当成无探针基线。常规 A/B 请关闭诊断。
- `BULLET282_TEST_OVERLAY=1 python3 tests/android/bullet/test_fixture.py`：在临时目录编译同一补丁，运行窄相差分测试、盒体正向命中、回调回退和跨线程/嵌套世界隔离测试。

2026-12-17，Mac.apk 2.3.1，Bullet `b00f8cc2`，每场景各一对。1504 同快照、原点、10 秒预热、300 tick；1060 另一快照、`(-16,-16)`、2 秒预热、5 秒窗口。下表只列 parallel 诊断值，时间单位为微秒/子步。

| 场景 | processed 回退 | AABB | 重叠对维护 | 非抽样分发 | 抽样分发 | 抽样双单叶胶囊对 |
|---|---:|---:|---:|---:|---:|---:|
| 1504 | 602/602 | 896 | 229 | 4875 | 7842 | 53.4% |
| 1060 | 306/306 | 262 | 17 | 1524 | 3741 | 28.8% |

原始数据：`builds/collision-v3/scoped1504` 和 `builds/collision-v3/scoped1060`。早期 `scene1504` 轮次的全局探针计数不一致，已排除；新版限定调用线程与目标世界。

## 串行碰撞优化

`single_child` 只启用 `BULLET282_SINGLE_CHILD`，`neon_capsule` 只启用 `BULLET282_NEON_CAPSULE`，`combined` 同时启用两者。`compound_leaf` 在 `single_child` 上叠加 `BULLET282_COMPOUND_LEAF`，不启用 NEON 或平面支撑点特化。这些版本都与 `stock` 一样不使用并行线程池。用独立输出目录构建，每个 `--variant-module` 必须对应一个同名的 `--arms` 项。

```bash
for profile in stock single_child neon_capsule combined; do
  python3 tests/android/bullet/build.py --profile "$profile" \
    --output "builds/variants/$profile"
done
ORCA_BACKGROUND_LAUNCH=1 python3 tests/android/bullet/run.py \
  --arms stock,single_child,neon_capsule,combined \
  --stock-module builds/variants/stock/libbullet282_stock.so \
  --variant-module single_child=builds/variants/single_child/libbullet282_single_child.so \
  --variant-module neon_capsule=builds/variants/neon_capsule/libbullet282_neon_capsule.so \
  --variant-module combined=builds/variants/combined/libbullet282_combined.so \
  --scene 1504 --snapshot builds/android-aa-v2/world.snapshot \
  --rounds 2 --warmup 10 --ticks 300 --output builds/variants/ab1504
```

在 `--collision-diagnostics` 下，按目标世界每次碰撞调用前后的线程局部计数差记录 `single_child_hits`（双 DBVT 叶节点遍历）、`compound_leaf_hits`（单侧复合体的单叶遍历）、`pair_cache_hits`（缓存只有一项且两个子索引均匹配）和 `neon_capsule_hits`（胶囊计算分支）。所选路径未命中即拒绝样本。不同计数不一定对应同一组对象，不能相加或直接除以形状抽样对数。正式计时不编译测试计数器。

### Lua 入口验证

```bash
python3 tests/android/bullet/build.py --profile combined \
  --collision-diagnostics --trace-lua-contacts --output builds/variants/probe
ORCA_BACKGROUND_LAUNCH=1 python3 tests/android/bullet/run.py \
  --arms combined --collision-diagnostics --trace-lua-contacts \
  --variant-module combined=builds/variants/probe/libbullet282_combined_diag_lua.so \
  --snapshot builds/android-aa-v2/world.snapshot --scene 1504 \
  --warmup 10 --ticks 180 --output builds/variants/trace
```

另用新输出目录加 `--lua-contact-control` 做正向对照。该选项仅允许单臂，在一次性世界前 64 个可用的目标实体上注册测试回调，改变工作负载，不得混入实测。

`--trace-lua-contacts` 只在 1/17 详细抽样子步的串行 processed 回调内检查同步 12 参数 `lua_pcall`，用 Lua 函数身份匹配窗口开始时的 `OnPhysicsCollision`，不替换这个全局函数。`lua_contact_callbacks` 统计至少一次匹配的 processed 回调，`lua_contact_matches` 为匹配的调用次数；`lua_contact_pct` 以 `diag_callbacks` 为分母，不是 `diag_processed`。未知目标或存在未匹配的 12 参数调用时，不报告比例。此计数不覆盖异步派发、其他 VM 入口或 `OnPhysicsCollision2`。

2026-12-17，`builds/capsule-v4/scene1504`，同一快照、原点、10 秒预热、300 tick、两轮交错，8 个进程结束时均保留 1504 个实体。相对 stock 的配对几何平均变化如下：

| 配置 | 碰撞耗时 | 每物理子步 | TPS | 300 tick 墙钟耗时 |
|---|---:|---:|---:|---:|
| single_child | -26.93% | -20.66% | +4.48% | -4.35% |
| neon_capsule | +3.90% | +3.20% | -1.77% | +1.79% |
| combined | -31.20% | -23.67% | +4.71% | -4.53% |

`combined` 相对 `single_child` 的 TPS 两轮分别 +4.14% 和 -3.55%，不能断定 NEON 有稳定增益。`diag1504` 三个候选各跑 180 tick，抽样合计 240855 次 processed 回调，未观察到匹配调用；`control` 单独注册 64 个回调后，40443 次抽样中 3650 次匹配。不能据此跳过游戏回调。

1060 场景 `scene1060` 的 2 秒预热批次因活跃刚体差异超过 5% 被整轮排除。`ticks1060` 复用另一份快照（`builds/fixture-v2/auto1060/world.snapshot`），使用 `--fixed-spawn=-16,-16 --warmup-ticks 60 --ticks 150 --rounds 1`。四组均保留 1060 个实体。相对 stock，`single_child` 碰撞耗时 -35.41%、每子步 -28.99%、TPS -2.54%；`combined` 分别为 -34.53%、-27.34%、-1.97%。这轮只说明物理阶段变快，不能据此断言整体游戏变快。

### 单侧复合体复测

在上述 `stock` 和 `single_child` 构建基础上，单独构建候选。将 `single_child` 放在首位，直接测量新增路径的收益。

```bash
python3 tests/android/bullet/build.py --profile compound_leaf \
  --output builds/variants/compound_leaf
ORCA_BACKGROUND_LAUNCH=1 python3 tests/android/bullet/run.py \
  --arms single_child,compound_leaf,stock \
  --variant-module single_child=builds/variants/single_child/libbullet282_single_child.so \
  --variant-module compound_leaf=builds/variants/compound_leaf/libbullet282_compound_leaf.so \
  --stock-module builds/variants/stock/libbullet282_stock.so \
  --scene 1504 --snapshot builds/fixture-v2/world --fixed-spawn 0,0 \
  --warmup-ticks 180 --ticks 300 --rounds 2 --output builds/variants/leaf1504
```

2026-12-17，Mac.apk 托管 Android 2.3.1，Bullet `b00f8cc2` 加本地单侧单叶优化。`builds/leaf-v5/scene1504` 两轮正反序共 6 个进程全部通过，均保留 1504 个实体。下表为同轮比值的几何平均。`stock` 是全量替换对照，不是游戏自带物理引擎；固定 tick 预热与此前 10 秒预热的结果不合并。

| 候选 / 对照 | 碰撞耗时 | 每物理子步 | TPS | 墙钟耗时 | CPU 每 tick |
|---|---:|---:|---:|---:|---:|
| compound_leaf / single_child | -14.25% | -10.55% | +2.11% | -2.06% | -1.35% |
| compound_leaf / stock | -43.22% | -33.64% | +12.52% | -11.17% | -10.31% |

相对 `single_child` 的两轮碰撞耗时分别变化 -9.90% 和 -18.39%，TPS 分别变化 +1.56% 和 +2.67%。这是该快照下的小样本，不能据此推断 Android 手机上的收益。

`builds/leaf-v5/scene1060` 仅跑 `single_child,compound_leaf`，使用 `--scene 1060 --snapshot builds/fixture-v2/auto1060/world.snapshot --fixed-spawn=-16,-16 --warmup-ticks 60 --ticks 150 --rounds 2`。4 个进程全部通过，配对内活跃刚体均值差异均小于 1%。相对 `single_child`，碰撞耗时 -32.24%，每子步 -25.15%，TPS +1.08%，墙钟耗时 -0.72%，CPU 每 tick -2.40%。第二轮墙钟耗时只缩短约 4 毫秒，整体收益有限。

独立诊断 `builds/leaf-v5/final-hits1504`：1504 场景预热 180 tick、测量 180 tick，360 个子步中 `compound_leaf_hits=677773`、`single_child_hits=898287`。正式计时的三个 ELF 均与最终源码重建的文件 SHA-256 一致，未混入诊断数据。

### 双复合体子算法缓存

`pair_cache` 在 `compound_leaf` 上仅增加 `BULLET282_PAIR_CACHE`，仍为串行。沿用上一节的 `compound_leaf` 模块：

```bash
python3 tests/android/bullet/build.py --profile pair_cache \
  --output builds/variants/pair_cache
ORCA_BACKGROUND_LAUNCH=1 python3 tests/android/bullet/run.py \
  --arms compound_leaf,pair_cache \
  --variant-module compound_leaf=builds/variants/compound_leaf/libbullet282_compound_leaf.so \
  --variant-module pair_cache=builds/variants/pair_cache/libbullet282_pair_cache.so \
  --scene 1504 --snapshot builds/fixture-v2/world --fixed-spawn 0,0 \
  --warmup-ticks 180 --ticks 300 --rounds 2 --output builds/variants/cache1504
```

独立诊断 `builds/cache-v6/hits1504`：预热和测量各 180 tick，360 个物理子步中 `pair_cache_hits=705955`。这个计数只证明单项查找命中，不代表这段时间分配或释放了多少缓存。多个孩子也可能只有一项缓存。

2026-12-17，Mac.apk 托管 Android 2.3.1，Bullet `b00f8cc2` 加本地修改。正式 `compound_leaf` 重建后与上一批 SHA-256 一致（`5dbecc2a` 前缀），`pair_cache` 为 `cfd1a583`，两者的动态定义符号集合相同。以同轮 `pair_cache / compound_leaf` 比值取几何平均：

| 场景 | 合格配对 / 总配对 | 碰撞耗时 | 每物理子步 | TPS | 墙钟耗时 | CPU 每 tick |
|---|---:|---:|---:|---:|---:|---:|
| 1504 | 2/2 | -6.95% | -3.66% | -0.16% | +0.19% | +0.83% |
| 1060 | 2/3 | -5.27% | -5.73% | +0.26% | -0.55% | -0.25% |

- `builds/cache-v6/scene1504`：两轮碰撞分别 -9.11%、-4.74%，TPS +2.31%、-2.57%。
- `builds/cache-v6/scene1060`：沿用上一节 1060 参数，正序第 0 轮活跃刚体均值 655.11 和 585.55，超过 5% 阈值，整轮排除。保留反序第 1 轮，并用原参数在 `builds/cache-v6/repeat1060` 补一次正序。按此顺序，两轮碰撞分别 -7.12%、-3.40%，TPS -2.94%、+3.56%。

四组有效配对的碰撞和每子步耗时都降低，但两个场景的 TPS 与墙钟变化均随轮次反向，暂不能认定游戏整体加速。开关默认关闭。

### DST 同线程位置批量提交

`dst_direct` 和 `dst_motion` 都使用 `pair_cache` 串行配置。`dst_motion.patch` 只应用到构建目录中的 `btDiscreteDynamicsWorld.cpp` 副本。两组均从 `synchronizeMotionStates()` 入口计到退出，`motion_us_mean` 包含插值和写回，已经包含在 `step_us_per_substep` 中，不能重复相加。即使 `stepSimulation` 没有推进子步也会同步一次，故按实际 `motion_sync_calls` 归一化。

- `dst_direct` 保留原 `setWorldTransform` 虚调用。`dst_motion` 仅在测量窗口、目标世界物理步内、发起测量的 Lua 线程上，借用 DST 的 `motionStates`、原生 vector 追加和 `FlushMotionStates()`。两组预热均走直接写回，首次队列扩容计入候选成本。全程只读 `gUseThreadedPhysics`，不创建物理线程。
- 只处理已核对的 `MyMotionState`，按原序记录每个位置。遇到其他实现先刷新，再调用原 setter；每次同步返回前刷新，不合并同一对象多次通知，不跨子步。队列异常、线程或同步次数不符、未真正批量提交、入队与清空条数不一致均拒绝样本。`motion_flushed` 由原生刷新前的记录数和刷新后空队列确认，不是 `SetPosition` 函数探针。
- 参考[物理线程生命周期](../../../docs/bullet282-android-2.3.1.md#物理线程生命周期)。本夹具锁定 APK 内 `lib/arm64-v8a/libDontStarve.so` SHA-256 `72d5ef2ef13b5db14041f897858762f9d7e4d1c89c144e94fd370c3a3f71f478`，与历史静态分析样本不同。核对实际入口后再校验运行时指令及队列布局。
- `SetPosition` 副作用延至本次同步的刷新点，若它修改后续对象，读写交错顺序可能不同。实验不证明任意 Mod 行为等价。`FlushContacts` 只给 `OnPhysicsCollision2` 两个 ID，不能替代 12 参数同步回调，因此两组均保持原碰撞处理。

```bash
python3 tests/android/bullet/build.py --profile dst_direct --output builds/variants/direct
python3 tests/android/bullet/build.py --profile dst_motion --output builds/variants/motion
ORCA_BACKGROUND_LAUNCH=1 python3 tests/android/bullet/run.py \
  --arms dst_direct,dst_motion \
  --variant-module dst_direct=builds/variants/direct/libbullet282_dst_direct.so \
  --variant-module dst_motion=builds/variants/motion/libbullet282_dst_motion.so \
  --scene 1504 --snapshot builds/fixture-v2/world --fixed-spawn 0,0 \
  --warmup-ticks 180 --ticks 300 --rounds 2 --output builds/variants/motion1504
```

2026-12-18，Mac.apk 托管 Android 2.3.1，Bullet `b00f8cc2` 加本地修改。`builds/motion-v7/scene1504` 使用上述参数，`scene1060` 改为 `--scene 1060 --snapshot builds/fixture-v2/auto1060/world.snapshot --fixed-spawn=-16,-16 --warmup-ticks 60 --ticks 150`。正式模块 SHA-256 前缀 `dst_direct=2c2701dd`、`dst_motion=40a44f12`，与原 `pair_cache` 的动态定义符号集合相同。下表为同轮 `dst_motion / dst_direct` 比值的几何平均，耗时为负表示更快。

| 场景 | 合格配对 | 每次位置同步 | 每物理子步 | TPS | 墙钟耗时 | CPU 每 tick |
|---|---:|---:|---:|---:|---:|---:|
| 1504 | 2/2 | +7.28% | +4.81% | +1.35% | -1.16% | -1.55% |
| 1060 | 2/2 | -1.31% | -3.75% | +1.17% | -0.90% | -2.30% |

- 1504：位置同步正序 514.79 → 552.76 µs，反序 502.83 → 538.94 µs。候选 1200 次刷新共 1,323,559 条记录。TPS 分别 +3.46%、-0.73%。
- 1060：位置同步正序 318.67 → 310.72 µs，反序 323.92 → 323.54 µs。候选 600 次刷新共 364,524 条记录。活跃刚体均值分别变化 -1.94%、+0.70%，TPS 分别 -0.95%、+3.34%。

8 个进程均完成指定 tick，终场实体完整，五阶段并行提交均为零。1504 的位置同步稳定变慢，1060 改善较小。两场景的 TPS、墙钟及 CPU 每 tick 都随轮次反向；其他物理阶段也在波动，不能把整步差值全归因于位置队列。仅保留实验，不默认启用。

离线 `BULLET282_TEST_OVERLAY=1 python3 -B tests/android/bullet/test_fixture.py` 编译两臂的同步补丁，运行独立队列测试。后者包含 512 批共 721,600 条位置记录，最大批次 4097，校验位模式、重复组件、顺序、跨线程竞争与重入；它模拟游戏队列，不验证真实 `SetPosition` 的所有副作用。

## 已知结果与注意

- 旧 `1504c` 批次虽然固定了种子和坐标，但是地图、存活数及子步数不匹配，不能用于推断等负载性能。
- 2026-12-17，Bullet `b00f8cc2`，快照 SHA-256 `ae1bbb29f98477b9591efef2755ae344a73341a795ece2cedd449a1f684070e5`，1504 场景，原点，10 s 预热、15 s 窗口。`builds/fixture-v2/aa` 两个 stock 进程 TPS 21.35 / 21.55。`builds/fixture-v2/ab` 两轮交错配对，TPS 变化 -0.71%，每子步耗时 +2.00%。预测、岛求解分别提交了 1,322 次，碰撞、积分均为 0。仅为该快照下的小样本，不代表其他场景。
- 少数启动会出现 `timed out waiting for the frontend` 且日志没有引擎启动信息；这是 Mac.apk 启动瞬时失败，重试同一命令即可。
- 运行离线检查：`python3 tests/android/bullet/test_fixture.py`。跨平台测试的可用性取决于本机编译工具。
