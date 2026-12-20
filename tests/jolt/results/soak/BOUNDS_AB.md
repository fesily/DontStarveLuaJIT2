# Jolt bounds 诊断与未接管 Bullet 长稳对照

2026-12-19 独占 macOS Android DST 2.3.1 测试环境，先 Jolt 后 stock，串行。
沿用 [首轮](REPORT.md) 的 APK、宿主、世界快照、种子 123456、原点 (0,0)、
1504 压力场景及 180 ticks 预热。每臂六个连续 3000-tick 窗口，同一 PID、
同一世界；单臂测量超时 2400 秒。两臂均从独立 APFS 克隆根开始，
以 `ORCA_BACKGROUND_LAUNCH=1` 和 `caffeinate -diu` 运行，不修改用户存档。
两臂都使用 APK 原装 Lua，不部署仓库 LuaJIT；预热日志必须确认
`Lua 5.1`、`LuaJIT 2.1.ROLLING`、`jit.status() == false`。
不做测后 churn，避免把额外负载混入两臂；完整窗口结束后仍请求游戏正常退出。

## 诊断及构建

`3rd/jolt_adapter/replace_live.hpp` 在 `commit` 原 `bounds` 分支内增加
`JBOUNDS*` 日志，保留原判据、常数、第一违规时中止以及 `stop("bounds")` trap。
逐项报告 active、omega、rotation、speed、X/Y/Z、floor 违规；输出 epoch、
槽及代次、Bullet broadphase UID、原生对象地址（不等同 Lua GUID），
当前 Bullet 位姿/速度/角速度/激活/合力/力矩、Jolt 解算后对应状态、
原始及叶形状、尺寸、局部 AABB、质量、组/掩码、碰撞标志、
本子步提交的命令及力、前一已提交的基线位置/速度。诊断仅在失败分支读状态。
它不能直接证明实体 prefab、Jolt 内部逐碰撞冲量或上一帧宿主内部状态。

使用原 `force-v1` host，不重建 dylib。仓库 `9e65e7d8edfae5d65ddc7cc89e029b11871584bd`，
Bullet 子模块 `b00f8cc203bac530975f0bd6f0efbf6c9cfe2b91`，工作树均有本地修改。
新旧 Jolt 的 132 个 core TU 对象逐字节相同，生成的 `capture.cc` 及其它
适配器头文件相同；仅 `replace_live.hpp` 新增诊断。
新 stock 与新 Jolt 的 core TU 对象逐字节比较只差
`btDiscreteDynamicsWorld.o`（Jolt 的构造、析构接管 overlay）。
两臂均按同一 builder 的 `--profile stock` 编译（Android arm64, `-O2`,
`-DNDEBUG`, `-DBT_NO_PROFILE`），stock 没有启用 `COLLISION_VARIANTS`、并行、
motion batching 或 Lua trace 变体。
**stock 是本地重编的未接管 Bullet 2.82 全量替换夹具，不是 APK 自带 Bullet。**
它的最终 ELF 位级一致于先前 `builds/matrix-v3/stock`、
`builds/fixture-v2/stock` 和 `builds/events-stock-v1` 的既有模块。
保留编译时本地差异于 `builds/jolt-soak-stock-mod-v2/bullet-local-changes.patch`
（compound、compound-compound、pair cache、allocator 等）及 `fixture-local-changes.patch`；
绝不把重编归为上游原版。

| 文件 | SHA-256 |
|---|---|
| `builds/jolt-soak-bounds-mod-v2/libbullet282_stock.so` | `f5b537d080a8ce83817ac1ac063bc86ee5584731ccd98a4764f21dacd49e99a3` |
| `builds/jolt-soak-stock-mod-v2/libbullet282_stock.so` | `62d40ee2b6b7268559eb43fa20421ea5e66f0b426e883f6b7f681ef491363e8c` |
| `builds/jolt-force-v1/libdj_backend.dylib` | `3629fa5adb2792f94c547fb0ca7546858a9dcea4ff5dc569b5d896f7a2a6856b` |
| `builds/fixture-v2/world` | `ae1bbb29f98477b9591efef2755ae344a73341a795ece2cedd449a1f684070e5` |
| APK | `ef07f3211f74145e291475717b5b80e56750b99aca0a53d9e047a8fbc7751aa0` |
| APK 游戏 ELF | `72d5ef2ef13b5db14041f897858762f9d7e4d1c89c144e94fd370c3a3f71f478` |

## 复现

目录均为独立新路径，重跑请用其它不存在的目录。构建及原生反例测试：

```sh
python3.12 -B tests/jolt/tools/build_capture.py builds/jolt-soak-bounds-mod-v2 \
  --multi builds/jolt-force-v1/libdj_backend.dylib
python3.12 -B tests/android/build_bullet282_full.py --profile stock \
  --output builds/jolt-soak-stock-mod-v2 --jobs 8
clang++ -std=c++17 -O2 -I3rd/bullet282/src -I3rd/jolt_adapter -I3rd/jolt_adapter/include \
  tests/jolt/adapter/tests/soak_bounds_test.cpp \
  builds/jolt-force-v1/adapter/BulletDynamics/libBulletDynamics.a \
  builds/jolt-force-v1/adapter/BulletCollision/libBulletCollision.a \
  builds/jolt-force-v1/adapter/LinearMath/libLinearMath.a \
  -o builds/jolt-soak-bounds-mod-v2/soak_bounds_test
python3.12 -B tests/jolt/tools/soak_bounds_check.py \
  builds/jolt-soak-bounds-mod-v2/soak_bounds_test \
  builds/jolt-soak-bounds-mod-v2/diagnostic-tests
```

原生反例 9/9 通过，分别触发非法 active、omega、rotation、speed、X/Y/Z、
floor 及 NaN；每个新进程报告预期条件及真实原生输入、合力、尺寸，并以 SIGTRAP
（-5）终止，确认实际 `commit` 分支而非单测独立 logger，有意 trap 不当作产品崩溃。
Lua 探针替换模板后由 PUC Lua 5.1.5 `loadstring` 仅语法检查通过。

```sh
ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/jolt-soak-20261219-jolt --arm jolt \
  --module builds/jolt-soak-bounds-mod-v2/libbullet282_stock.so \
  --timeout 2400 --measurement-only
ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/jolt-soak-20261219-stock --arm stock \
  --module builds/jolt-soak-stock-mod-v2/libbullet282_stock.so \
  --timeout 2400 --measurement-only
python3.12 -B tests/jolt/tools/soak_compare.py \
  builds/jolt-soak-20261219-jolt builds/jolt-soak-20261219-stock \
  tests/jolt/results/soak/bounds-ab.json
```

每臂独有 `game.log`、`samples.jsonl`、`summary.json`、`mapped-text-files.txt`
以及保留的运行根目录。只有共同闭合且原生与 Lua 边界对账的连续窗口进入对比。
RSS/线程采样口径同首轮。每个边界按场景初始实体引用和初始 prefab 统计失效
（包括零失效项目），不是按现存世界中同名实体数；和总数/存活检查逐项对账。
每 300 ticks 多一个两臂相同的低频进度标记，使失败时可界定最后一个实际观测 tick；
不可把未闭合窗口计为完整。性能差值仅描述两个独立进程的单次同口径观测，
场景存活和战斗状态随时间变化，不能等价为纯求解器性能比。

## Jolt 实测：复现 bounds trap

PID 40525，正式 Lua tick 245 开始，`JCTX 3`，180 预热及开场均 1504/1504。
完整闭合两个窗口（6000 ticks、12000 子步），耗时 **261.019 秒**；
0/16 个初始 butterfly 分别失效，其余 14 类均为零。第 3 窗起点
Lua tick 6245、累计 6000、物理 epoch 12492；未出现该窗首次 300-tick 心跳。
失败 epoch 13048（窗口起点之后 556 个子步，约 278 个 tick 的换算，并非
实际观测 Lua tick）。控制器总用时 311.912 秒，进程自己 `_exit(191)`，
没有控制器信号或超时。末次采样距第 3 窗开始约 10 秒，RSS 1100 MiB、82 线程。
该未闭合窗不计入性能比较。

| 累计 tick | 段墙钟 s | 墙钟 TPS / 游戏 TPS | 存活 | 物理 ms/子步 / 最大外层 ms | 段末 RSS MiB / 线程范围 |
|---:|---:|---:|---:|---:|---|
| 3000 | 119.71 | 25.06 / 25.09 | 1504 | 2.217 / 12.107 | 1104 / 82–85 |
| 6000 | 141.31 | 21.23 / 21.21 | 1488 | 2.135 / 8.102 | 1047 / 82 |

两窗原生 `invalid=0`，物理过滤前点数 15,735,094 / 13,341,466，
稀疏通知增量均为 0。RSS 开测 1219 MiB，第 1 窗采样范围 1051–1219，
第 2 窗 1032–1128；第 3 窗最后采样 1100，不能由此判断内存长期无泄漏。

### 第一个违规刚体

`builds/jolt-soak-20261219-jolt/game.log:21365` 起：

```
JCTX 3 JBOUNDS 13048 slot=1502 generation=1 uid=13306 body=0xc568df010 active=0 angular=0 rotation=0 speed=1 x=0 y=0 z=0 floor=0
JCTX 3 JBOUNDS_POST pos=(12.9044371,0,-7.66044712) rot=(0,0,0,1) vel=(-67.7122345,4.16595425e-10,-495.393829) omega=(0,0,0) active=1 speed2=250000
JCTX 3 JBOUNDS_PRE pos=(14.0392485,0,0.595259428) rot=(0,0,0,1) vel=(0.129811734,-1.29469235e-08,1.05717194) omega=(0,0,0) active=1 activation=1 force=(0,-40,0) torque=(0,0,0)
JCTX 3 JBOUNDS_SHAPE outer=31 leaf=10 radius=0.5 half_height=0.5 offset_y=1 aabb_min=(-0.540000021,-0.0399999619,-0.540000021) aabb_max=(0.540000021,2.03999996,0.540000021) mass=1 inv_mass=1 group=1024 mask=26336 flags=0 proxy_uid=13306
JCTX 3 JBOUNDS_FORCE commands=0 submitted=(0,0,0)
JCTX 3 JBOUNDS_PREVIOUS pos=(14.0392485,0,0.595259428) vel=(0.129811734,-1.29469235e-08,1.05717194) active=1
JCTX 3 JTAKE_ERROR 13048 bounds
```

唯一失败判据 `speed2 < 40000`。该 compound/capsule 质量 1、半径 .5、
柱段半高 .5、偏移 Y=1，解算前速度约 1.065，解算后速度 500；位置在一个
1/60 子步内变化约 8.33。角速度、旋转、active、位置界限和 floor 均通过。
未找到本刚体在此子步的任何 `DJCommand`，合力为正常重力 `(0,-40,0)`，
没有额外的 `DJ_FORCE`；前一基线与当前 Bullet 输入相同。
这将问题定位到宿主解算或内部状态输出的异常加速，尚不能证明哪对接触、
何种冲量或哪一历史输入触发。没有可靠的 Bullet UID 到 Lua GUID 对应表，
不能断言该刚体的具体 prefab。

该宿主使用的 Jolt 源 `0373ec0dd762e4bc2f6acdb08371ee84fa23c6db`
中 `BodyCreationSettings.h` 默认 `mMaxLinearVelocity = 500.0f`，
`MotionProperties.inl::ClampLinearVelocity()` 将过大速度裁到该上限；
当前 `3rd/jolt_adapter/src/jolt_backend.cpp` 创建时未覆写此项。
所以此次输出精准落在 500，与 Jolt 默认速度上限吻合，提示裁限以前
可能有更大的速度，但日志未捕获裁限前值。这不是把 adapter 阈值放宽
到 500 即可修复的证据。

本次 guest ELF 映射基址 `0x443fbc000`，trap PC `0x4440f7c80`，
`0x13bc80` 反汇编是 `takeover::Solver::stop(char const*)` 的 `brk #0x1`。
返回地址 `0x13db5c` 为 `Solver::commit`，随后 `replace_integrate_probe`；
与原始回溯对账，确认保留 trap。克隆根内未找到 dump/tombstone。
日志、反汇编、符号回溯保留在本局目录。日志 SHA-256
`fdacc563701f2acaac70fb4a4917b28681503b5ab923a190b3f317c580ebf3c7`；
`summary.json` SHA-256 `03d8c7d18ebbdb8b8f7870ceaf4e5fab4abdaa30900e2a9120ee3d29079e6e10`。

## stock 实测：原世界因游戏死亡重置，未完成 18000

PID 41297，正式 tick 214 开始；前五个窗口完整闭合，共 **15000 ticks**、
30000 子步，墙钟 825.30 秒。第六段最后有效心跳为游戏 tick 16714、
累计 **16500 ticks**，从开测约 909.8 秒。所有已闭合窗口均有真实 Bullet
manifold（末端 3414/3217/2847/2765/2698），原生 `invalid=0`，
无 `JCTX`/`JTAKE_ERROR` 或 Lua 脚本异常；模块映射日志和 `lsof` 均确认
未接管、未加载 Jolt host。

| 累计 tick | 段墙钟 s | 墙钟 TPS / 游戏 TPS | 存活 / 时段 | 物理 ms/子步 / 最大外层 ms | RSS MiB 起→末（范围） / 线程 |
|---:|---:|---:|---|---|---|
| 3000 | 155.55 | 19.29 / 19.30 | 1504 / day | 7.005 / 21.641 | 1399→1096 (1027–1399) / 74–77 |
| 6000 | 171.86 | 17.46 / 17.45 | 1499 / day | 6.340 / 131.352 | 1096→1029 (840–1134) / 74–76 |
| 9000 | 169.38 | 17.71 / 17.74 | 1348 / dusk | 5.398 / 15.272 | 1029→1114 (1029–1114) / 76 |
| 12000 | 167.79 | 17.88 / 17.88 | 1348 / dusk | 4.925 / 26.448 | 1114→1049 (1014–1115) / 76 |
| 15000 | 160.72 | 18.67 / 18.68 | 1348 / day | 4.488 / 13.333 | 1049→1087 (1047–1109) / 76 |
| 第六段未闭合 | 心跳至 16500 | 无有效窗 | 最后已知 1348 | 无有效窗 | 16500 心跳 1093 / 76 |

第六段的原游戏状态改变并非适配器 trap：`game.log:22361` 在游戏日志
`00:12:30` 宣告本地玩家被 Darkness 杀死，变成幽灵；下一秒启动 120 秒的世界重置倒计时。
`game.log:22847` 在 `00:15:37` 打出最后的 16500 心跳，
`game.log:22876` 在 `00:15:48` 接受 world reset 请求，
`22889` 重启 `instance_0` 的 Lua。随后 `lua_close`、新世界加载及新 session
`05D6D4E2875D0033`（旧 `D9A8E0CB75A7AFC8`）出现，新服务器自动暂停。
原本的场景引用和任务已释放，无法在同一世界继续补足正式 tick。

确认控制器及 runtime 的 PID、命令行和私有根路径后，手动发送 `SIGINT` 给
控制器 PID 41261，由其 `finally` 对自己的 PID 41297 执行 `SIGKILL` 清理。
驱动退出 130、游戏进程为 `-9`，总用时 1095.77 秒（另含新世界加载后观察与
清理）。不算正常退出、超时证据或 physics crash，不计新世界的进度。独立
`controller-stop.txt` 记录此操作，未改原始 `summary.json`。最终版本的
`soak.py` 新增开测后 world-reset 日志的拒绝判定，复跑发生同类事件时会提前
终止，而非一直等待已销毁的 Lua 测量状态。本轮只启动批准的两局，没有换负载
另起第三局。

stock 原始 `game.log` SHA-256
`69fc71e7fd6a446b3b2b7b5943c891f146ea118210239caeb5296b4d8fb12a97`；
`summary.json` SHA-256 `34a3d6154d4df47d2944a4f9af3bcfa0bdf2d9fd73661e8a63b1236ee00827b8`。

## 共同窗口：只对比前两段（6000 ticks）

`bounds-ab.json` 由实际 `summary.json` 与逐 5 秒/边界采样生成，确认两臂
VM 状态、APK、游戏 ELF、runtime、快照、固定种子、原点、夹具 preload 哈希、
生成及预热的 prefab 分布均一致，原始测量输入在两局前后未变。
两段均完整 3000 ticks、6000 子步；没有将 Jolt 的半段或 stock 第 3–5 段混入。

| 量 | 3000 | 6000 | 共同 6000 ticks 加权/累计 |
|---|---:|---:|---:|
| 物理 ms/子步 stock → Jolt | 7.005 → 2.217 | 6.340 → 2.135 | 6.672 → 2.176 |
| 物理耗时变化 | -68.35% | -66.33% | -67.39% |
| 墙钟 TPS stock → Jolt | 19.29 → 25.06 | 17.46 → 21.23 | 18.33 → 22.99 |
| 墙钟 TPS 变化 | +29.94% | +21.62% | +25.43% |
| 墙钟秒 stock → Jolt | 155.55 → 119.71 | 171.86 → 141.31 | 327.41 → 261.02 |
| 运行时长变化 | -23.04% | -17.78% | -20.28% |

对照两臂 `IsValid()` 统计（失效的是原始场景中的对象，而非现存世界 prefab 数）：

| 边界 | Jolt 失效 | stock 失效 |
|---:|---|---|
| 生成/预热 | 15 类全零 | 15 类全零 |
| 3000 | 全零 | 全零 |
| 6000 | butterfly 16，其他 14 类全零 | butterfly 5，其他 14 类全零 |
| 9000/12000/15000 | 未完成 | butterfly 156（初始全数），其他 14 类全零 |

初始主体分布：bee 125、berrybush 125、butterfly 156、dragonflyfurnace 50、
eyeturret 50、flower 75、hound 94、killerbee 125、merm 156、pigman 156、
rabbit 94、spider 156、spider_warrior 94、winona_battery_high 10、winona_catapult 38。
两边都出现 butterfly 移除，且 stock 到黄昏时全部失效，证明该失效现象不专属于
Jolt；不能由此证明两臂相同移除原因或否定时机差异，也不能回推首轮所有缺失 prefab。

## 判定及局限

- **Jolt 同类崩溃再次复现（直接退出 191）**：异常加速和适配器速度边界已定位；
  精确接触/约束输入和产生过大速度的解算根因尚未知，不能仅放宽阈值结案。
- stock 未发生同类 trap，并推进超过两次 Jolt 的失败位置，但玩家死亡和自动重置
  中止原世界第六段，因此不能宣称 stock 通过 18000 ticks 或正常退出。
  下一轮若获批准，应对两臂统一防止本地玩家死亡/自动重置，仍保留其他压力场景行为，
  并独立记录接触对和解算冲量；不可将新配置数据拼接到本轮。
- 共同窗口的 Jolt 物理均摊明显更短，同时线程数更多（约 82 对 74–77），整体 TPS
  提升约 25%，但只有一对先后运行，战斗和存活状态有差异，不能推断统计显著性、
  Jolt 独立内存泄漏或 Android 真机收益。
- 尚未定位具体 Jolt 内部裁限前速度、异常刚体的 Lua GUID、接触对及冲量。
  第五/第六段的未闭合窗均无有效段均物理数据；stock 重置后采样不用于原世界 RSS。
- 代码检查：9/9 原生诊断反例及 SIGTRAP 通过；Lua 5.1 语法检查通过；
  `tests/performance/test_performance.py` 40 个（2 skip），
  `tests/android/test_stress_ab.py` 15 个（2 skip）均成功完成；
  `soak_test.py` 的两项 world-reset 检测反例及 Python 语法检查通过。
