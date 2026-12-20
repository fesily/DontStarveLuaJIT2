# Android Jolt 长稳实测

## 配置和复现

2026-12-18，macOS 26.7.1（25G241），Mac.apk 托管 Android DST 2.3.1，
主机 PID 内运行 APK 自带的 Lua。Lua 自报 `Lua 5.1`、`LuaJIT 2.1.ROLLING`，
预热结束 `jit.status()` 为 `false`。没有安装仓库 LuaJIT 或游戏 Mod。
仓库 `9e65e7d8edfae5d65ddc7cc89e029b11871584bd`，Bullet 子模块
`b00f8cc203bac530975f0bd6f0efbf6c9cfe2b91`，工作树已有本地修改，未重建候选。
回放既有快照 `D9A8E0CB75A7AFC8`，种子 123456，原点 `(0,0)`，
1504 场景先预热 180 个模拟 tick。保持一个游戏进程及一个测量世界，
目标是连续 18000 ticks，共六段，每段 3000 ticks，同一 tick 结束前段并启动下一段。
使用 `ORCA_BACKGROUND_LAUNCH=1` 和 `caffeinate -diu`，测量超时 1200 秒。
仅对克隆的 Android 根目录写入；每次运行有独立输出，禁止并发启动夹具。

```sh
ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py builds/jolt-soak-20261218-b
```

复跑须改为不存在的输出目录。原始证据在 `builds/jolt-soak-20261218-b/`：
`game.log`、`samples.jsonl`、`summary.json`、`mapped-text-files.txt`，及克隆的
`android/`（连同实际下发的探针）。`game.log` 确认 ELF preload；
`lsof -a -p 20675 -d txt -Fn` 确认 PID 20675 映射了指定 host dylib。

| 输入 | SHA-256 |
|---|---|
| `builds/jolt-force-mod-v1/libbullet282_stock.so` | `f0a8da1ac6fb2bd2cac537c3266070c57bb90cd0c771c049d2b8c0474d8a33d7` |
| `builds/jolt-force-v1/libdj_backend.dylib` | `3629fa5adb2792f94c547fb0ca7546858a9dcea4ff5dc569b5d896f7a2a6856b` |
| `builds/fixture-v2/world` | `ae1bbb29f98477b9591efef2755ae344a73341a795ece2cedd449a1f684070e5` |
| `macapk-runtime` | `13c44561c4c1f1c90f92f8f155113774535bc736fd8b554cdc44b1b93ae30ff5` |
| DST 2.3.1 APK | `ef07f3211f74145e291475717b5b80e56750b99aca0a53d9e047a8fbc7751aa0` |
| APK 内 `libDontStarve.so`（arm64） | `72d5ef2ef13b5db14041f897858762f9d7e4d1c89c144e94fd370c3a3f71f478` |

## 读数口径

- RSS 和线程数来自 macOS `proc_pidinfo(PROC_PIDTASKINFO)`，每 5 秒和边界采样。
  它们是整个托管进程的读数，包括 JVM、渲染、Lua 和物理，不是 Jolt 自身占用；
  也不包含子进程，无法由此证明无泄漏。
- 墙钟 TPS 使用两个日志边界间的 tick 差和主机单调钟，含至多约一个轮询周期的观察偏差。
  游戏 `server_tps` 单独取自既有 `stress_scenes` 探针（tick 差除以 `dt` 之和）。
- 物理耗时为模块的外层 `stepSimulation` 总计时除以子步数，包含同步和接触派发，
  不是纯 Jolt 求解耗时。`JWORLD_WINDOW`、`JWINDOW_END` 与原生计数必须对账。
  `JEVENTS 0` 表示自动预算；`JSPARSE` 报告过滤前物理点数。
- 存活表示 1504 个原始场景实体的 `IsValid()`，不是所有物理刚体都不曾删除，也不验证
  每个实体的行为正确。`JSLOTS` 是被选中物理世界建成以来的累计计数。
- 不做原生 Bullet A/B、Android 实机性能对照或逐分配的内存归因。Lua `walltime`
  经过引擎提供；无独立按线程的 CPU 时钟或设备端测量。

## 游戏长稳结果：未通过

PID 20675、物理上下文 `JCTX 3` 从游戏 tick 222 连续到确认完成的 tick 12222，
共 **12000/18000** 个有完整边界对账的 tick、24000 个子步，用时 **598.72 秒**。
第 5 段运行约 149 秒时异常退出，游戏日志起点 `00:00:27` 至最后日志
`00:12:55` 约 748 秒；驱动总用时 **781.52 秒**（含克隆、启动和预热）。
进程退出码 **191**，控制器没有发终止信号，不是超时或夹具的 `-9`。

| 累计模拟 tick | 段墙钟 s | 墙钟 TPS / 游戏 TPS | 存活 / 时段 | RSS MiB，起→末（采样范围） | 线程范围 | 物理 ms/子步 / 最长外层调用 ms |
|---:|---:|---:|---|---|---|---:|
| 3000 | 126.96 | 23.63 / 23.63 | 1504 / day | 1589→1037 (1006–1589) | 80–82 | 2.472 / 12.404 |
| 6000 | 144.11 | 20.82 / 20.80 | 1481 / day | 1037→1013 (972–1058) | 81–83 | 2.226 / 24.376 |
| 9000 | 155.09 | 19.34 / 19.36 | 1351 / dusk | 1013→1020 (963–1060) | 82 | 1.923 / 8.253 |
| 12000 | 172.55 | 17.39 / 17.39 | 1349 / dusk | 1020→1055 (739–1055) | 82 | 1.971 / 64.399 |
| 第 5 段，未闭合 | 约 149 | 无有效窗口 | 最后已知 1349 | 1055→1068（末次采样；969–1108） | 82 | 无有效窗口 |
| 第 6 段 | 未开始 | 无 | 无 | 无 | 无 | 无 |

四个完整窗均为每段 6000 子步且原生 `invalid=0`；相邻窗 tick 边界相等。
过滤前物理点数依次为 15,305,028 / 13,363,954 / 11,656,235 / 10,370,909；
这四段均无派发增量，未人为安装订阅。自动预算在每个正式闭合段的 6000 子步均选
并行，加载期有串行子步。到 12000 ticks 的动态刚体数从第一段末的 1170 降到
1007；场景存活减少 155 个（10.31%）。不清楚失效项的 prefab 和移除原因：
按 prefab 的探针只在完整长测结束后运行，进程在这之前已退出。没有对照，不能把
这个差额归因于 Jolt。到第 4 段末，`JSLOTS` 自建世界累计 17,221 次创建、
15,813 次销毁、15,542 次槽复用；四段的槽高水位均为 1679。

墙钟 TPS 首尾降低约 26.4%，而物理均摊从 2.472 降至 1.971 ms/子步。
WallUpdate p99 从 286.8 升至 319.9 ms，第 4 段最大值约 1076 ms。
日志有周期性 GC（约 0.2–0.3 秒）和第 2 段开始时一条容器内存压力警告，
未做因果归因。首段 RSS 从开场高位回落，之后边界 RSS 抬升到最后采样 1068 MiB，
线程数没有单向增长；不能由此证明不存在泄漏。

### 退出位置

本地日志 `builds/jolt-soak-20261218-b/game.log` 第 22389 行：
`JCTX 3 JTAKE_ERROR 30044 bounds`，随后 guest `SIGTRAP`，最后为 `_exit(191)`。
第 5 段从 epoch 24446 开始，失败 epoch 比该窗口起点多 5598 个子步；
初始正式窗口 epoch 446。约相当于正式测量后 14799 ticks，但最后一个窗口没有
Lua tick 或原生 stop 证据，不能把此换算当作实际测到的最后 tick。

预加载日志的模块基址为 `0x487388000`，陷阱 PC `0x4874c37c0` 对应 ELF 偏移
`0x13b7c0`。按同一 SHA-256 的 ELF 反汇编是 `takeover::Solver::stop(char const*)`
的 `brk #0x1`，上层 `0x13d68c` 落在 `takeover::Solver::commit(void*)`，
下一层为 `replace_integrate_probe`。`bounds` 合并多个判据：运动状态标志、
角速度、四元数、速度平方 `<40000`、各轴位置绝对值 `<1024`、及 `y>=-2`。
日志没有违规对象身份或字段值，无法判断哪个判据失败或原因。证据为目录内
`trap-disassembly.txt`、`trap-symbols.txt` 和两条 guest 回溯。克隆根内未找到
`.dmp`、`.mdmp`、`.ips` 或 `tombstone*`。原始长测日志 SHA-256：
`7d9e093e1d600e69c112493405142686b42bebd3fb4d1daf43e161f9c21c3d36`。

## 生命周期补测

**游戏内，PID 24083。** 单独的新进程及克隆根 `builds/jolt-soak-20261218-c`。
300-tick 窗用时 11.15 秒、1504/1504 存活，原生窗口对账通过。接着以 30 批
每批 16 对相互接触的库存球测试稀疏订阅：17.60 秒内创建 960 个对象、逐个确认
删除后失效，收到 11,472 次已核验对端的 Lua 回调。然后 `DoRestart(false)`；
日志记录 `lua_close`、`JCTX 3 JDESTROY ... 1454 2118`，游戏开始 `Recreating game instance: 0`。
但 60 秒内没有再次看到 MainScreen/MOTD 就绪标记，也没有新的 `JNEW`；因此
**释放已验证，游戏内重建没有验证**。短局总用时 128.37 秒，控制器超时后发
`SIGKILL`，退出码 `-9`，不能视为正常退出。短局 `game.log` SHA-256：
`0cbe2e486b807c961672397ebe4aadad28978f6f56517c806dd6771b46af7e49`。

```sh
ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/jolt-soak-20261218-c --ticks 300 --span 300 --timeout 120 --rehost
```

**游戏主动退出补测，PID 24905。** `builds/jolt-soak-20261218-d` 的 300-tick
窗口用时 11.97 秒，1504/1504 存活，随后再完成 960 次创建及删除、11,584 次
Lua 回调。`c_shutdown(false)` 被执行，日志记录 `Ending the sim now!`、`lua_close`
及 `JCTX 3 JDESTROY ... 1207 1945`，但托管进程在 20 秒内未退出。
控制器强制清理得 `-9`；游戏世界已释放，**托管进程未观察到正常退出**。
总用时 83.47 秒。`game.log` SHA-256：
`2ad633bb08c1bc850088b7a39499e6a6c8264cc270d386cf6043ef1bd6f5a6ed`。

```sh
ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/soak.py \
  builds/jolt-soak-20261218-d --ticks 300 --span 300 --timeout 120
```

**原生 ABI，PID 24746，出口 0。** `dlopen` 同一哈希的 host dylib，串行销毁和重建
64 个世界，auto 和 fixed-4 各 32 个。反复使用同一槽位的不同代次，检查旧代次监听无
通知、当前代次有通知、运动输出和接触使用当前句柄，并在每次成功调用后释放输出。
98,304 次动态球体创建和删除、18,432 子步（串行/并行各 9216）、
20,032 次输出释放。过滤前 1,179,648 个物理点，589,824 条通知。原生计时
0.552 秒；进程 RSS 起点 2.44 MiB，最后一次销毁后 6.78 MiB；活动世界采到
4 线程，部分销毁瞬时采样仍为 2 至 4，最后一次销毁后为 1。该测试只覆盖原生 ABI
的高频周转，不运行 Android、游戏 Lua 或 guest Bullet 适配器，不能替代游戏重建或长稳。

```sh
mkdir builds/jolt-soak-native-20261218-a
clang++ -std=c++17 -O2 -Wall -Wextra -Werror -I builds/jolt-force-mod-v1 \
  tests/jolt/tools/soak_native.cpp -o builds/jolt-soak-native-20261218-a/soak_native
ORCA_BACKGROUND_LAUNCH=1 caffeinate -diu builds/jolt-soak-native-20261218-a/soak_native \
  "$PWD/builds/jolt-force-v1/libdj_backend.dylib" > builds/jolt-soak-native-20261218-a/native.log 2>&1
```

`soak_native` SHA-256 `e163b0b59b10465264477a9c24c5e3098affb6016a659de182f5f4b61e0e7c47`，
`native.log` SHA-256 `4ff7ab375e73151cb48e04343ca0d31807d50bed2ea37a46627b54e6ba25f30d`。

## 保留的首轮失败

`builds/jolt-soak-20261218-a/`：PID 20091 已到 HUD 并生成 1504 个实体，但
`game.log:20336` 在启动后 22 游戏日志秒报 `dst_soak.lua:5: assertion failed!`。
早版探针误用「全局无 `jit` 表」判定原装 VM。没有进入任何正式测量窗口，
等待预热标记超时，控制器发 `SIGKILL`，进程码 `-9`；不是游戏正常退出，也不是
Jolt 自发崩溃。保留该轮命令、实际下发探针、日志和环境；原始日志 SHA-256
`ad74159692bc2f161e940eefdd6cd16d65391e2f3bcfab9f1602e51f58f824fd`。

## 判定

候选未通过 18000-tick 游戏长稳门槛。适配器主动 trap 是已定位的直接退出点，
触发它的具体运动字段和根因未定位。游戏 churn 与释放有正证据，但同进程重建、
托管进程正常退出仍未验证；原生 64 世界周转通过不改变这个判定。
复查建议是在保持同一快照和场景的情况下输出首个违规刚体的句柄、形状、
坐标、旋转和速度，并串行补一局原始 Bullet 对照来区分场景正常移除及适配器行为。
